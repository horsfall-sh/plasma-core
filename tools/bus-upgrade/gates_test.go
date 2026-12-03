package main

import (
	"context"
	"errors"
	"testing"
)

func threshold(n int, err error) func(context.Context) (int, error) {
	return func(context.Context) (int, error) { return n, err }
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
	}{
		"all pass":       {pod: onClaim, goID: "m", ok: true},
		"rotates a key":  {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Declares.RotatesKey = &yes }},
		"clones":         {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Declares.ClonesStore = &yes }},
		"threshold one":  {pod: onClaim, goID: "m", edit: func(d *Driver) { d.AdminThreshold = threshold(1, nil) }},
		"unread admins":  {pod: onClaim, goID: "m", edit: func(d *Driver) { d.AdminThreshold = threshold(2, errors.New("no pin")) }},
		"no reader":      {pod: onClaim, goID: "m", edit: func(d *Driver) { d.AdminThreshold = nil }},
		"declared admin": {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Declares.AdminKeyHeld = &yes }},
		"silent":         {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Declares = nil }},
		"no prediction":  {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Prediction.Text = "" }},
		"no agents":      {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Agents = nil }},
		"no report":      {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Agents[0].AtRisk = nil }},
		"items at risk":  {pod: onClaim, goID: "m", edit: func(d *Driver) { d.Run.Agents[0].AtRisk = &one }},
		"emptyDir wins":  {pod: emptyDir, goID: "m"},
		"pod unreadable": {pod: onClaim, goID: "m", err: errors.New("403")},
		"no GO":          {pod: onClaim},
	} {
		d := &Driver{AdminThreshold: threshold(2, nil), Run: RunFile{
			Declares:   &Declares{RotatesKey: &no, ClonesStore: &no, AdminKeyHeld: &no, AdminThreshold: &one},
			Prediction: Prediction{Text: "swap under 5 s", Msg: "p1"},
			Agents: []Agent{{Name: "a", Namespace: "n", Pod: "p", JournalPath: "/home/user/j/log",
				AtRisk: &zero, ReportMsg: "r1"}},
		}, Exec: func(context.Context, string, ...string) Read { return Read{Out: c.pod, Err: c.err} }}
		if c.edit != nil {
			c.edit(d)
		}
		if _, err := d.PreFlip(context.Background(), c.goID); (err == nil) != c.ok {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}
