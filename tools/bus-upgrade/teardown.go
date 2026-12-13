package main

import (
	"context"
	"fmt"
	"strings"
)

// Object is one named object a run may later delete (A-151 §1, §4).
type Object struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// Record reads the SpinApp of a slot by name and uid.
func (d *Driver) Record(ctx context.Context, slot string) (Object, error) {
	o := Object{Kind: "spinapp", Name: d.Run.App(slot)}
	rd := d.kubectl(ctx, "get", o.Kind, o.Name, "-o", "jsonpath={.metadata.uid}")
	o.UID = strings.TrimSpace(rd.Out)
	if rd.Err != nil || o.UID == "" {
		return Object{}, fmt.Errorf("UNREADABLE uid of %s %s: %v", o.Kind, o.Name, rd.Err)
	}
	return o, nil
}

// Teardown deletes the idle backend the state file names, and nothing else.
// There is no selector delete. It refuses when the slot is live, has pods, or
// the object's uid is not the recorded one. kubectl has no uid precondition on
// delete, so the uid check is a read just before it.
func (d *Driver) Teardown(ctx context.Context, st State) error {
	if st.Phase != "applied" && st.Phase != "rolled-back" && st.Phase != "torn-down" {
		return fmt.Errorf("teardown needs a finished swap, state is %q", st.Phase)
	}
	// After an apply traffic is on To and From is idle. After a rollback it is
	// the other way round: traffic is back on From and the slot the rollback
	// removed from service is To. The record's Objects entry names that idle
	// slot in both cases (it is the slot that was live when the swap began).
	wantLive, idle := st.To, st.From
	if st.Phase == "rolled-back" {
		wantLive, idle = st.From, st.To
	}
	live, err := d.LiveSlot(ctx)
	if err != nil {
		return err
	}
	if live != wantLive || live == idle {
		return fmt.Errorf("live slot is %s, the record says %s: not deleting", live, wantLive)
	}
	if len(st.Objects) != 1 || st.Objects[0].Kind != "spinapp" || st.Objects[0].Name != d.Run.App(idle) {
		return fmt.Errorf("the state file does not name the idle backend: not deleting")
	}
	want := st.Objects[0]
	// Only a successful empty read counts as absence.
	absent := func() (bool, error) {
		rd := d.kubectl(ctx, "get", want.Kind, want.Name, "--ignore-not-found", "-o", "name")
		if rd.Err != nil {
			return false, fmt.Errorf("UNREADABLE %s %s: %w", want.Kind, want.Name, rd.Err)
		}
		return strings.TrimSpace(rd.Out) == "", nil
	}
	if gone, err := absent(); err != nil || gone {
		return err
	}
	if err := d.noPods(ctx, idle); err != nil {
		return err
	}
	got, err := d.Record(ctx, idle)
	if err != nil {
		return err
	}
	if got.UID != want.UID {
		return fmt.Errorf("%s %s has uid %s, recorded %s: not deleting", want.Kind, want.Name, got.UID, want.UID)
	}
	fmt.Printf("deleting %s %s uid=%s\n", want.Kind, want.Name, want.UID)
	if rd := d.kubectl(ctx, "delete", want.Kind, want.Name, "--wait=true"); rd.Err != nil {
		return fmt.Errorf("delete %s %s: %w", want.Kind, want.Name, rd.Err)
	}
	return d.wait(want.Name+" absent", func() error {
		gone, err := absent()
		if err == nil && !gone {
			err = fmt.Errorf("still present")
		}
		return err
	})
}
