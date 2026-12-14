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
			return Read{Out: `{"items":[{"metadata":{"name":"p"}}]}`}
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
		"waived": {pod: onClaim, goID: "m", ok: true, edit: func(d *Driver) {
			d.Run.Agents[0].AtRisk, d.Run.Agents[0].ReportMsg, d.Run.Agents[0].SelfReportWaiver = nil, "", "31d8c9835039"
		}},
		"waiver, report": {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Agents[0].SelfReportWaiver = "31d8c9835039" }},
		"waiver, junk": {pod: onClaim, goID: "m", edit: func(d *Driver) {
			d.Run.Agents[0].AtRisk, d.Run.Agents[0].ReportMsg, d.Run.Agents[0].SelfReportWaiver = nil, "", "yes"
		}},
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

// podList renders a kubectl pod list: each entry is name, owner kind, owner name.
func podList(pods ...[3]string) string {
	var items []string
	for _, p := range pods {
		o := ""
		if p[1] != "" {
			o = `,"ownerReferences":[{"kind":"` + p[1] + `","name":"` + p[2] + `","controller":true}]`
		}
		items = append(items, `{"metadata":{"name":"`+p[0]+`"`+o+`}}`)
	}
	return `{"items":[` + strings.Join(items, ",") + `]}`
}

// A new pod hash, a new timestamped Job, and the driver's own Job pod must not
// break coverage; an unknown pod, or a controller outside the list, still must.
func TestCoverageByController(t *testing.T) {
	run := func(list string, ctrls ...string) Result {
		d := &Driver{Run: RunFile{
			Agents:               []Agent{{Name: "a", Namespace: "n", Pod: "agent-0"}},
			NoSidecar:            []string{"n/store-0"},
			NoSidecarControllers: ctrls,
		}, Exec: func(context.Context, string, ...string) Read { return Read{Out: list} }}
		return d.coverage(context.Background())[0]
	}
	ctrls := []string{"n/shadow-bus-blue", "n/mint-blue", "n/fence-arm-*", "n/driver-r1"}
	base := [][3]string{{"agent-0", "", ""}, {"store-0", "StatefulSet", "store"}}
	for _, c := range []struct {
		name  string
		extra [][3]string
		ctrls []string
		ok    bool
	}{
		{"exact names only", nil, nil, true},
		{"replicaset hash changes", [][3]string{{"shadow-bus-blue-5f5d55987-v48vs", "ReplicaSet", "shadow-bus-blue-5f5d55987"}, {"shadow-bus-blue-d7cc47798-tbwsn", "ReplicaSet", "shadow-bus-blue-d7cc47798"}}, ctrls, true},
		{"job pod suffix changes", [][3]string{{"mint-blue-zzgkm", "Job", "mint-blue"}}, ctrls, true},
		{"timestamped job", [][3]string{{"fence-arm-023759-hhdrn", "Job", "fence-arm-023759"}}, ctrls, true},
		{"driver pod by its job", [][3]string{{"driver-r1-bcz7j", "Job", "driver-r1"}}, ctrls, true},
		{"unknown pod", [][3]string{{"stray", "", ""}}, ctrls, false},
		{"controller not listed", [][3]string{{"other-x1", "Job", "other"}}, ctrls, false},
		{"prefix is not a substr", [][3]string{{"xfence-arm-1-q", "Job", "xfence-arm-1"}}, ctrls, false},
		{"other namespace", [][3]string{{"mint-blue-q", "Job", "mint-blue"}}, []string{"m/mint-blue"}, false},
		{"owner not the controller", [][3]string{{"mint-blue-q", "", ""}}, ctrls, false},
		{"no controllers listed", [][3]string{{"mint-blue-q", "Job", "mint-blue"}}, nil, false},
	} {
		got := run(podList(append(append([][3]string{}, base...), c.extra...)...), c.ctrls...)
		if (got.Verdict == Pass) != c.ok {
			t.Errorf("%s: %v %s", c.name, got.Verdict, c.extra)
		}
	}
	if got := run("not json", ctrls...); got.Verdict == Pass {
		t.Errorf("unparsable list passed: %s", got.Read)
	}
}
