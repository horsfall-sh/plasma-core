package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const trusted = `"ledger_key_fp":"l","checkpoint_key_fp":"c","witness_key_fps":["w"],"admin_fps":["a","b"],"admin_threshold":2,"admins_seq":3,"admins_head":"h"`

// gateExec answers the pod read of gate 4 and the pod lookup of gate 6.
func gateExec(pod string, podErr error) func(context.Context, string, ...string) Read {
	return func(_ context.Context, _ string, args ...string) Read {
		line := strings.Join(args, " ")
		switch {
		case strings.Contains(line, "get service"):
			return Read{Out: "blue"}
		case strings.Contains(line, "get pods") && !strings.Contains(line, " -l "):
			return Read{Out: "pod/p\n"}
		case strings.Contains(line, "get pods"):
			return Read{Out: "pod/p-blue\n"}
		case strings.Contains(line, "podIP"):
			return Read{Out: "192.0.2.1"}
		}
		return Read{Out: pod, Err: podErr}
	}
}

func TestPreFlip(t *testing.T) {
	no, yes, zero, one := false, true, 0, 1
	onClaim := `{"spec":{"containers":[{"volumeMounts":[{"name":"home","mountPath":"/home/user"}]}],"volumes":[{"name":"home","persistentVolumeClaim":{}}]}}`
	emptyDir := `{"spec":{"containers":[{"volumeMounts":[{"name":"home","mountPath":"/home/user"},{"name":"tmp","mountPath":"/home/user/j"}]}],"volumes":[{"name":"home","persistentVolumeClaim":{}},{"name":"tmp","emptyDir":{}}]}}`
	for name, c := range map[string]struct {
		edit func(*Driver)
		pod  string
		err  error
		goID string
		ok   bool
		// empty means trusted
		trust string
	}{
		"all pass":       {pod: onClaim, goID: "m", ok: true},
		"rotates a key":  {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Declares.RotatesKey = &yes }},
		"clones":         {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Declares.ClonesStore = &yes }},
		"threshold one":  {pod: onClaim, goID: "m", trust: strings.Replace(trusted, `"admin_threshold":2`, `"admin_threshold":1`, 1)},
		"no key print":   {pod: onClaim, goID: "m", trust: strings.Replace(trusted, `"ledger_key_fp":"l",`, "", 1)},
		"chain moved":    {pod: onClaim, goID: "m", trust: strings.Replace(trusted, `"admins_seq":3`, `"admins_seq":4`, 1)},
		"no pin":         {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.AdminsPin = AdminsPin{} }},
		"declared admin": {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Declares.AdminKeyHeld = &yes }},
		"silent":         {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Declares = nil }},
		"no prediction":  {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Prediction.Text = "" }},
		"unlisted pod":   {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Agents[0].Pod = "q" }},
		"no agents":      {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Agents = nil }},
		"no report":      {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Agents[0].AtRisk = nil }},
		"items at risk":  {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Agents[0].AtRisk = &one }},
		"emptyDir wins":  {pod: emptyDir, goID: "m"},
		"pod unreadable": {pod: onClaim, goID: "m", err: errors.New("403")},
		"no GO":          {pod: onClaim},
	} {
		if c.trust == "" {
			c.trust = trusted
		}
		d := &Driver{Run: RunFile{
			AdminsPin: AdminsPin{Seq: 3, Head: "h"}, Port: 80,
			Declares:   &Declares{RotatesKey: &no, ClonesStore: &no, AdminKeyHeld: &no, AdminThreshold: &one},
			Prediction: Prediction{Text: "swap under 5 s", Msg: "p1"},
			Agents: []Agent{{Name: "a", Namespace: "n", Pod: "p", JournalPath: "/home/user/j/log",
				AtRisk: &zero, ReportMsg: "r1"}},
		}, Exec: gateExec(c.pod, c.err), Get: func(context.Context, string) Read {
			return Read{Out: `{"wire_major":1,"bus_id":"id","slot":"blue","store_schema":3,` + c.trust + `}`}
		}}
		if c.edit != nil {
			c.edit(d)
		}
		if _, err := d.PreFlip(context.Background(), c.goID); (err == nil) != c.ok {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

func TestUpgradeNeedsEqualTrust(t *testing.T) {
	two, seq := 2, 3
	in := func() BackendInfo {
		wire, schema, slot, build := 1, 3, "blue", "b"
		return BackendInfo{WireMajor: &wire, StoreSchema: &schema, Slot: &slot, BusID: "id", CrateVersion: "v", Build: &build, Trust: Trust{
			LedgerKey: "l", CheckpointKey: "c", WitnessKeys: []string{"w"}, Admins: []string{"a", "b"},
			AdminThreshold: &two, AdminsSeq: &seq, AdminsHead: "h"}}
	}
	d := &Driver{Run: RunFile{Version: "v", Build: "b", AdminsPin: AdminsPin{Seq: 3, Head: "h"}}}
	if err := d.Upgrade(in(), in(), "blue"); err != nil {
		t.Fatal(err)
	}
	moved := in()
	moved.LedgerKey = "x"
	if err := d.Upgrade(in(), moved, "blue"); err == nil {
		t.Error("a different ledger key was accepted")
	}
	missing := in()
	missing.WitnessKeys = nil
	if err := d.Upgrade(missing, missing, "blue"); err == nil {
		t.Error("missing witness keys were accepted")
	}
}
