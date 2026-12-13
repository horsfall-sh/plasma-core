package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTeardown(t *testing.T) {
	rf, _, err := ParseRunFile([]byte(goodRun))
	if err != nil {
		t.Fatal(err)
	}
	good := State{Phase: "applied", From: "blue", To: "green",
		Objects: []Object{{Kind: "spinapp", Name: "bus-blue", UID: "u1"}}}
	for name, c := range map[string]struct {
		live, uid, pods string
		readErr         bool
		phase           string
		deletes         int
		ok              bool
	}{
		"deletes the recorded one": {live: "green", uid: "u1", phase: "applied", deletes: 1, ok: true},
		"slot is live":             {live: "blue", uid: "u1", phase: "applied"},
		"other uid":                {live: "green", uid: "u2", phase: "applied"},
		"has pods":                 {live: "green", uid: "u1", pods: "pod/x", phase: "applied"},
		"unreadable":               {live: "green", uid: "u1", readErr: true, phase: "applied"},
		"unfinished swap":          {live: "green", uid: "u1", phase: "apply-started"},
	} {
		deletes := 0
		exec := func(_ context.Context, _ string, args ...string) Read {
			line := strings.Join(args, " ")
			switch {
			case strings.Contains(line, "get service"):
				return Read{Out: c.live}
			case strings.Contains(line, "get pods"):
				return Read{Out: c.pods}
			case strings.Contains(line, "--ignore-not-found"):
				if c.readErr {
					return Read{Err: errors.New("503")}
				}
				if deletes > 0 {
					return Read{}
				}
				return Read{Out: "spinapp/bus-blue"}
			case strings.Contains(line, "metadata.uid"):
				return Read{Out: c.uid}
			case strings.Contains(line, "delete spinapp bus-blue"):
				deletes++
				return Read{}
			}
			return Read{Err: errors.New("unexpected: " + line)}
		}
		now := time.Unix(0, 0)
		d := &Driver{Run: rf, Exec: exec, Sleep: func(s time.Duration) { now = now.Add(s) },
			Now: func() time.Time { return now }}
		st := good
		st.Phase = c.phase
		err := d.Teardown(context.Background(), st)
		if (err == nil) != c.ok || deletes != c.deletes {
			t.Errorf("%s: err=%v deletes=%d", name, err, deletes)
		}
	}
}

// After a rollback traffic is back on From, so the idle slot to delete is To.
func TestTeardownAfterRollback(t *testing.T) {
	rf, _, err := ParseRunFile([]byte(goodRun))
	if err != nil {
		t.Fatal(err)
	}
	rolled := State{Phase: "rolled-back", From: "blue", To: "green",
		Objects: []Object{{Kind: "spinapp", Name: "bus-green", UID: "u1"}}}
	for name, c := range map[string]struct {
		live    string
		objects []Object
		deletes int
		ok      bool
	}{
		"deletes the slot the rollback left idle": {live: "blue", objects: rolled.Objects, deletes: 1, ok: true},
		"the rolled-back-from slot is still live":  {live: "green", objects: rolled.Objects},
		"record names the live slot":               {live: "blue", objects: []Object{{Kind: "spinapp", Name: "bus-blue", UID: "u1"}}},
	} {
		deletes := 0
		exec := func(_ context.Context, _ string, args ...string) Read {
			line := strings.Join(args, " ")
			switch {
			case strings.Contains(line, "get service"):
				return Read{Out: c.live}
			case strings.Contains(line, "get pods"):
				return Read{}
			case strings.Contains(line, "--ignore-not-found"):
				if deletes > 0 {
					return Read{}
				}
				return Read{Out: "spinapp/bus-green"}
			case strings.Contains(line, "metadata.uid"):
				return Read{Out: "u1"}
			case strings.Contains(line, "delete spinapp bus-green"):
				deletes++
				return Read{}
			}
			return Read{Err: errors.New("unexpected: " + line)}
		}
		now := time.Unix(0, 0)
		d := &Driver{Run: rf, Exec: exec, Sleep: func(s time.Duration) { now = now.Add(s) },
			Now: func() time.Time { return now }}
		st := rolled
		st.Objects = c.objects
		err := d.Teardown(context.Background(), st)
		if (err == nil) != c.ok || deletes != c.deletes {
			t.Errorf("%s: err=%v deletes=%d", name, err, deletes)
		}
	}
}
