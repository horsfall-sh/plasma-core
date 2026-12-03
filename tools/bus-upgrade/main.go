// Command bus-upgrade is the A-151 upgrade driver.
//
//	bus-upgrade plan     <run file>             read only
//	bus-upgrade apply    <run file> <records>   --yes-i-confirm=<run id> --go=<message id>
//	                                            --shadow-record=<state.json> | --shadow
//	                                            --quiesce-helper=<program> (also rollback)
//	bus-upgrade rollback <run file> <records>   --yes-i-confirm=<run id> --go=<message id>
//	bus-upgrade teardown <run file> <records>   --yes-i-confirm=<run id> --go=<message id>
//	bus-upgrade status   <run file> <records>   read only
//
// rehearse is not implemented. apply and rollback stop until a quiesce client
// exists. teardown deletes only the idle backend a finished swap recorded.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "bus-upgrade:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: bus-upgrade plan|apply|rollback|teardown|status <run file> [records] [flags]")
	}
	phase := args[0]
	flags := flag.NewFlagSet(phase, flag.ContinueOnError)
	confirm := flags.String("yes-i-confirm", "", "the run id")
	goID := flags.String("go", "", "bus message id of the lead's GO")
	shadow := flags.String("shadow-record", "", "state.json of the shadow rollback of this image and tool")
	helper := flags.String("quiesce-helper", "", "program that makes the signed quiesce calls")
	rehearsal := flags.Bool("shadow", false, "this apply is the shadow rehearsal; the namespace name must contain shadow")
	positional := []string{}
	rest := args[1:]
	for len(rest) > 0 {
		if err := flags.Parse(rest); err != nil {
			return err
		}
		if rest = flags.Args(); len(rest) > 0 {
			positional, rest = append(positional, rest[0]), rest[1:]
		}
	}
	want := 2
	if phase == "plan" {
		want = 1
	}
	if len(positional) != want {
		return fmt.Errorf("%s takes %d path arguments", phase, want)
	}
	data, err := os.ReadFile(positional[0])
	if err != nil {
		return err
	}
	rf, sum, err := ParseRunFile(data)
	if err != nil {
		return err
	}
	d := &Driver{Run: rf, Exec: Run, Sleep: time.Sleep, Now: time.Now,
		Log: func(r Result) { fmt.Println(r) }}
	if *helper != "" {
		tick := time.NewTicker(reassertEach)
		defer tick.Stop()
		d.Quiesce = helperQuiesce(d, *helper, tick.C)
	}
	live, err := d.LiveSlot(ctx)
	if err != nil {
		return err
	}
	if phase == "plan" {
		fmt.Printf("run %s sha256=%s\nlive slot %s; apply would: scale %s to %d, check it, quiesce %s, point %s at %s, scale %s to 0\n",
			rf.RunID, sum, live, rf.App(other(live)), rf.Replicas, live, rf.Service, other(live), rf.App(live))
		return nil
	}
	records := positional[1]
	st, found, err := LoadState(records, rf.RunID)
	if err != nil {
		return err
	}
	if found && st.RunFileSHA != sum {
		return fmt.Errorf("the run file differs from the one in the state file")
	}
	switch phase {
	case "status":
		fmt.Printf("recorded=%v phase=%q from=%q to=%q live=%q\n", found, st.Phase, st.From, st.To, live)
		return nil
	case "apply", "rollback", "teardown":
	default:
		return fmt.Errorf("phase %q is not implemented", phase)
	}
	if *confirm != rf.RunID || *goID == "" {
		return fmt.Errorf("%s needs --yes-i-confirm=%s and --go=<message id>", phase, rf.RunID)
	}
	if phase == "teardown" {
		if !found {
			return fmt.Errorf("no record of this run: nothing to tear down")
		}
		if err := d.Teardown(ctx, st); err != nil {
			return err
		}
		st.Phase = "torn-down"
		return SaveState(records, st)
	}
	check := d.Upgrade
	if phase == "apply" {
		if found && st.Phase == "applied" && st.To == live {
			fmt.Println("no-op: already applied")
			return nil
		}
		if found {
			return fmt.Errorf("state is %q: a new apply needs a new run id", st.Phase)
		}
		st = State{RunID: rf.RunID, RunFileSHA: sum, From: live, To: other(live),
			Namespace: rf.Namespace, Tool: toolRevision()}
	} else {
		if found && st.Phase == "rolled-back" && st.From == live {
			fmt.Println("no-op: already rolled back")
			return nil
		}
		if !found || st.To != live {
			return fmt.Errorf("nothing to roll back: no record that this run moved traffic to %s", live)
		}
		// The old backend is the target, so the run file's new version does not apply.
		check = func(_, back BackendInfo, to string) error {
			return d.check(Evaluate("back:slot", Value, to, Read{Out: *back.Slot}))
		}
	}
	// Refuse before the state file records a start that cannot happen.
	if d.Quiesce == nil {
		return fmt.Errorf("no quiesce client yet: %s is not available", phase)
	}
	if phase == "apply" {
		results, err := d.PreFlip(ctx, *goID)
		if err != nil {
			return err
		}
		for _, r := range results {
			st.Checks = append(st.Checks, r.String())
		}
		if st.Image, err = d.SameSpecs(ctx, live); err != nil {
			return err
		}
		// The shadow rehearsal is what produces the record, so it cannot need one.
		if *rehearsal {
			if !strings.Contains(rf.Namespace, "shadow") {
				return fmt.Errorf("--shadow needs a shadow namespace, not %q", rf.Namespace)
			}
		} else if err := ShadowRolledBack(*shadow, rf.Namespace, st.Image, st.Tool); err != nil {
			return err
		}
	} else if st.Tool != toolRevision() {
		st.Tool = "" // two builds: this record proves nothing for C3
	}
	old, err := d.Record(ctx, live)
	if err != nil {
		return err
	}
	st.Objects = []Object{old}
	st.Phase = phase + "-started"
	if err := SaveState(records, st); err != nil {
		return err
	}
	took, err := d.Swap(ctx, live, check)
	outcome := "ok"
	if err != nil {
		outcome = "failed"
	}
	fmt.Printf("run-record run=%s phase=%s from=%s outcome=%s ended_at=%d\n", rf.RunID, phase, live, outcome, d.Now().Unix())
	if err != nil {
		return err
	}
	st.Phase = map[string]string{"apply": "applied", "rollback": "rolled-back"}[phase]
	st.FlipMillis = took.Milliseconds()
	fmt.Printf("%s: switch time %d ms\n", st.Phase, st.FlipMillis)
	fmt.Printf("predicted (message %s): %s\n", rf.Prediction.Msg, rf.Prediction.Text)
	return SaveState(records, st)
}
