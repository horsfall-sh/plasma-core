package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const slotLabel = "plasma-core.io/slot"

// BackendInfo is the part of GET /v1/info the driver reads.
type BackendInfo struct {
	CrateVersion string  `json:"crate_version"`
	WireMajor    *int    `json:"wire_major"`
	BusID        string  `json:"bus_id"`
	Slot         *string `json:"slot"`
	StoreSchema  *int    `json:"store_schema"`
	Quiesced     *bool   `json:"quiesced"`
	Build        *string `json:"build"`
	Trust
}

// Driver runs the S4 swap. Exec and Sleep are fields so tests need no cluster.
type Driver struct {
	Run RunFile
	// TargetFile creates the slot that takes traffic. RestoreFile creates the
	// old slot again once it has been deleted.
	TargetFile, RestoreFile string
	Exec                    func(ctx context.Context, name string, args ...string) Read
	// Get is a plain HTTP GET of a bus, from where this tool runs.
	Get   func(ctx context.Context, url string) Read
	Sleep func(time.Duration)
	Now   func() time.Time
	// Quiesce holds the live slot. A nil Quiesce stops
	// the swap: the single-writer rule (A-139 S5) is not optional.
	Quiesce func(ctx context.Context, slot string) (Hold, error)
	Log     func(Result)
	// FailAfterOldGone makes Swap fail once the old slot is deleted, so that a
	// rehearsal can time the flip back. main sets it for a shadow apply only.
	FailAfterOldGone bool
	// Say shows the operator something while the tool is still running. Nil: stderr.
	Say func(string)
}

func (d *Driver) say(s string) {
	if d.Say != nil {
		d.Say(s)
		return
	}
	fmt.Fprintln(os.Stderr, s)
}

func (d *Driver) kubectl(ctx context.Context, args ...string) Read {
	return d.Exec(ctx, "kubectl", append([]string{"-n", d.Run.Namespace, "--request-timeout=10s"}, args...)...)
}

// check logs a result and turns anything but PASS into an error.
func (d *Driver) check(res Result) error {
	if d.Log != nil {
		d.Log(res)
	}
	if res.Verdict != Pass {
		return errors.New(res.String())
	}
	return nil
}

// LiveSlot reads which slot the stable Service selects.
func (d *Driver) LiveSlot(ctx context.Context) (string, error) {
	rd := d.kubectl(ctx, "get", "service", d.Run.Service,
		"-o", `jsonpath={.spec.selector.plasma-core\.io/slot}`)
	slot := strings.TrimSpace(rd.Out)
	if rd.Err != nil {
		return "", fmt.Errorf("UNREADABLE service selector: %w", rd.Err)
	}
	if slot != "blue" && slot != "green" {
		return "", fmt.Errorf("service selects slot %q, want blue or green", slot)
	}
	return slot, nil
}

// info reads /v1/info straight from the bus, so the NetworkPolicies must let
// this tool's pod reach the slots on the bus port.
func (d *Driver) info(ctx context.Context, resource, host string) (BackendInfo, error) {
	var in BackendInfo
	rd := d.Get(ctx, "http://"+net.JoinHostPort(host, strconv.Itoa(d.Run.Port))+"/v1/info")
	if rd.Err != nil {
		return in, fmt.Errorf("UNREADABLE info of %s: %w", resource, rd.Err)
	}
	if err := json.Unmarshal([]byte(rd.Out), &in); err != nil {
		return in, fmt.Errorf("UNREADABLE info of %s: %w", resource, err)
	}
	if in.BusID == "" || in.WireMajor == nil || in.StoreSchema == nil || in.Slot == nil {
		return in, fmt.Errorf("UNREADABLE info of %s: a key is missing", resource)
	}
	return in, nil
}

// ServiceInfo reads whatever the stable Service routes to.
func (d *Driver) ServiceInfo(ctx context.Context) (BackendInfo, error) {
	return d.info(ctx, "services/"+d.Run.Service, d.Run.Service+"."+d.Run.Namespace+".svc")
}

// PodInfo reads a slot through its one pod, never through the Service (S2).
func (d *Driver) PodInfo(ctx context.Context, slot string) (BackendInfo, error) {
	rd := d.kubectl(ctx, "get", "pods", "-l",
		"app.kubernetes.io/name="+d.Run.AppLabel+","+slotLabel+"="+slot, "-o", "name")
	if rd.Err != nil {
		return BackendInfo{}, fmt.Errorf("UNREADABLE pods of %s: %w", slot, rd.Err)
	}
	pods := strings.Fields(rd.Out)
	if len(pods) != 1 {
		return BackendInfo{}, fmt.Errorf("slot %s has %d pods, want 1", slot, len(pods))
	}
	rd = d.kubectl(ctx, "get", pods[0], "-o", "jsonpath={.status.podIP}")
	ip := strings.TrimSpace(rd.Out)
	if rd.Err != nil {
		return BackendInfo{}, fmt.Errorf("UNREADABLE address of %s: %w", pods[0], rd.Err)
	}
	// An empty host would dial this pod itself.
	if net.ParseIP(ip) == nil {
		return BackendInfo{}, fmt.Errorf("%s has no pod IP", pods[0])
	}
	return d.info(ctx, "pods/"+strings.TrimPrefix(pods[0], "pod/"), ip)
}

// Compatible applies S2 and S3: a different wire_major or bus_id is a bus move,
// and a different store_schema needs a rehearsal this swap does not do.
func (d *Driver) Compatible(live, idle BackendInfo, slot string) error {
	build := ""
	if idle.Build != nil {
		build = *idle.Build
	}
	for _, c := range []struct{ name, want, got string }{
		{"idle:wire_major", fmt.Sprint(*live.WireMajor), fmt.Sprint(*idle.WireMajor)},
		{"idle:bus_id", live.BusID, idle.BusID},
		{"idle:store_schema", fmt.Sprint(*live.StoreSchema), fmt.Sprint(*idle.StoreSchema)},
		{"idle:slot", slot, *idle.Slot},
		{"idle:crate_version", d.Run.Version, idle.CrateVersion},
		{"idle:build", d.Run.Build, build},
	} {
		if err := d.check(Evaluate(c.name, Value, c.want, Read{Out: c.got})); err != nil {
			return err
		}
	}
	return nil
}

// wait retries until probe succeeds. The deadline is a failure, never a pass.
func (d *Driver) wait(what string, probe func() error) error {
	return d.waitWhile(what, func() error { return nil }, probe)
}

// waitWhile is wait that also gives up as soon as alive fails: a quiesce can end
// long before the deadline does.
func (d *Driver) waitWhile(what string, alive, probe func() error) error {
	deadline := d.Now().Add(time.Duration(d.Run.WaitS) * time.Second)
	for {
		err := probe()
		if err == nil {
			return nil
		}
		if lost := alive(); lost != nil {
			return fmt.Errorf("FAIL stopped waiting for %s: %w", what, errors.Join(lost, err))
		}
		if !d.Now().Before(deadline) {
			return fmt.Errorf("FAIL timeout waiting for %s: %w", what, err)
		}
		d.Sleep(time.Second)
	}
}

func (d *Driver) flip(ctx context.Context, slot string) error {
	rd := d.kubectl(ctx, "patch", "service", d.Run.Service, "--type=merge",
		"-p", fmt.Sprintf(`{"spec":{"selector":{%q:%q}}}`, slotLabel, slot))
	if rd.Err != nil {
		return fmt.Errorf("flip to %s: %w", slot, rd.Err)
	}
	return nil
}

func (d *Driver) servedBy(ctx context.Context, slot string) error {
	in, err := d.ServiceInfo(ctx)
	if err != nil {
		return err
	}
	if *in.Slot != slot {
		return fmt.Errorf("service answers from %s, want %s", *in.Slot, slot)
	}
	return nil
}

// Swap runs S4 steps 1 to 6 from slot `from` to the other one. check decides
// whether the target may take traffic. Any failure after the flip flips back.
// It returns the time from the quiesce to the first answer from the new slot.
func (d *Driver) Swap(ctx context.Context, from string, check func(live, idle BackendInfo, to string) error) (time.Duration, error) {
	to := other(from)
	if d.Quiesce == nil {
		return 0, errors.New("no quiesce client: refusing to swap (A-139 S5)")
	}
	if d.TargetFile == "" || d.RestoreFile == "" {
		return 0, errors.New("no manifest to start or restore a slot: refusing to swap")
	}
	live, err := d.PodInfo(ctx, from)
	if err != nil {
		return 0, err
	}
	// Whatever is already there was not made by this run: leave it alone.
	if err := d.stopped(ctx, to); err != nil {
		return 0, fmt.Errorf("the idle slot must be absent before a swap: %w", err)
	}
	// Until the quiesce holds, a failure deletes the idle slot again.
	stopIdle := func(cause error) (time.Duration, error) {
		return 0, errors.Join(cause, d.stop(context.WithoutCancel(ctx), to))
	}
	if err := d.start(ctx, to, d.TargetFile); err != nil {
		// The object appeared after the stopped read: it is not this run's to delete.
		// Any other failure may have landed (a timed-out create), so it is deleted.
		if strings.Contains(err.Error(), "AlreadyExists") {
			return 0, err
		}
		return stopIdle(err)
	}
	if err := d.wait(to+" ready", func() error { _, err := d.PodInfo(ctx, to); return err }); err != nil {
		return stopIdle(err)
	}
	idle, err := d.PodInfo(ctx, to)
	if err != nil {
		return stopIdle(err)
	}
	if err := check(live, idle, to); err != nil {
		return stopIdle(err)
	}
	start := d.Now()
	hold, err := d.Quiesce(ctx, from)
	if err != nil {
		return stopIdle(fmt.Errorf("quiesce %s: %w", from, err))
	}
	flipBack := func(cause error) (time.Duration, error) {
		// A cancelled run must still be able to put things back.
		return 0, d.flipBack(context.WithoutCancel(ctx), from, hold, cause)
	}
	if err := hold.Check(); err != nil {
		return flipBack(err)
	}
	if err := d.flip(ctx, to); err != nil {
		return flipBack(err)
	}
	if err := d.waitWhile("service on "+to, hold.Check, func() error { return d.servedBy(ctx, to) }); err != nil {
		return flipBack(err)
	}
	took := d.Now().Sub(start)
	// A probe can succeed late: no further step starts past the switch deadline.
	if err := hold.Check(); err != nil {
		return flipBack(err)
	}
	// The old slot stops before its quiesce is released, so it never writes again.
	if err := d.stop(ctx, from); err != nil {
		return flipBack(err)
	}
	if err := d.waitWhile(from+" gone", hold.Check, func() error { return d.stopped(ctx, from) }); err != nil {
		return flipBack(err)
	}
	if d.FailAfterOldGone {
		return flipBack(errors.New("injected failure after the old slot was gone (--fail-after-old-gone)"))
	}
	if err := hold.Check(); err != nil {
		return flipBack(err)
	}
	// A release error means the quiesce had a gap or its end is unconfirmed.
	if err := hold.Release(); err != nil {
		return flipBack(err)
	}
	return took, nil
}

// flipBack routes to the old slot, stops the new one, then starts and unquiesces
// the old one. The old slot is started or released only once the new one is
// gone. While both still have pods it keeps the quiesce renewed and waits. Once
// the grant has ended (the server caps a session) it prints the manual steps and
// returns. The result is never nil.
func (d *Driver) flipBack(ctx context.Context, from string, hold Hold, cause error) error {
	to := other(from)
	// The patch may report an error and still take effect, so go on and verify.
	flipErr := d.flip(ctx, from)
	stopErr := d.stop(ctx, to)
	// A failed delete can still have landed: the object and pod reads decide.
	gone := func() error { return d.stopped(ctx, to) }
	// An old slot with no pods cannot write, so then the quiesce does not matter.
	alive := func() error {
		if err := hold.Held(); err != nil && d.stopped(ctx, from) != nil {
			return err
		}
		return nil
	}
	if err := d.waitWhile(to+" gone", alive, gone); err != nil {
		stuck := errors.Join(cause, flipErr, stopErr, err)
		// With no old pods there is nothing a lapsed quiesce could let write.
		if d.stopped(ctx, from) == nil {
			return errors.Join(stuck, d.manual(from, "The old slot is deleted and has no pods."))
		}
		lapsed := func(err error) error {
			return errors.Join(stuck, d.manual(from, fmt.Sprintf("QUIESCE LOST, %s CAN WRITE AGAIN (the server caps a session at 120 s and the quiesced time at 180 s): %v.", from, err)))
		}
		if err := hold.Held(); err != nil {
			return lapsed(err)
		}
		d.say(errors.Join(stuck, d.manual(from, "This tool is STILL RUNNING and renewing the quiesce: do not stop it. It finishes by itself once step 2 shows none. If the grant ends first (120 s session cap), it prints QUIESCE LOST and exits: then run the steps.")).Error())
		for gone() != nil {
			if err := hold.Held(); err != nil {
				return lapsed(err)
			}
			// An operator or a later delete may be what stops it.
			stopErr = d.stop(ctx, to)
			d.Sleep(time.Second)
		}
	}
	// The old slot may be deleted, half deleted or untouched.
	var startErr error
	back := func() error {
		if startErr = d.ensure(ctx, from, d.RestoreFile); startErr != nil {
			return startErr
		}
		return d.servedBy(ctx, from)
	}
	if err := d.wait("service back on "+from, back); err != nil {
		// The new slot is gone, so releasing the old one is safe.
		return errors.Join(cause, flipErr, startErr, err, hold.Release(), d.manual(from, "The new slot is gone and the old one was asked to unquiesce. It may already be released; a grant left over expires by itself."))
	}
	return errors.Join(fmt.Errorf("FLIPPED BACK to %s: %w", from, cause), hold.Release())
}

// manual is the way back when flipBack could not finish. The order matters.
func (d *Driver) manual(from, state string) error {
	to, n := other(from), d.Run.Namespace
	return fmt.Errorf(`FLIP BACK FAILED. RING orchestrator URGENT NOW (this tool does not send it).
%[3]s
Run in this order:
  1. kubectl -n %[4]s delete spinapp %[5]s --ignore-not-found --cascade=foreground --wait=true
  2. kubectl -n %[4]s get pods -l app.kubernetes.io/name=%[6]s,%[7]s=%[2]s   (wait until none)
  3. kubectl -n %[4]s patch service %[8]s --type=merge -p '{"spec":{"selector":{"%[7]s":"%[1]s"}}}'
  4. kubectl -n %[4]s get spinapp %[9]s   (only if NotFound: kubectl -n %[4]s create -f %[10]s)`,
		from, to, state, n, d.Run.App(to), d.Run.AppLabel, slotLabel, d.Run.Service, d.Run.App(from), d.RestoreFile)
}

func (d *Driver) noPods(ctx context.Context, slot string) error {
	return d.check(Evaluate("old:pods", Absent, "", d.kubectl(ctx, "get", "pods", "-l",
		"app.kubernetes.io/name="+d.Run.AppLabel+","+slotLabel+"="+slot, "-o", "name")))
}
