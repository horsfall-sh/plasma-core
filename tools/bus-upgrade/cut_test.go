package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSameSpecs(t *testing.T) {
	app := func(slot, image, memory string) string {
		return `{"spec":{"image":"` + image + `","replicas":1,"podLabels":{"plasma-core.io/slot":"` + slot +
			`"},"variables":[{"name":"slot","value":"` + slot + `"}],"resources":{"memory":"` + memory + `"}}}`
	}
	for _, c := range []struct {
		green string
		ok    bool
	}{{app("green", "b", "1"), true}, {app("green", "b", "2"), false}, {"{}", false}} {
		calls := 0
		d := &Driver{Exec: func(context.Context, string, ...string) Read {
			calls++
			if calls == 1 {
				return Read{Out: app("blue", "a", "1")}
			}
			return Read{Out: c.green}
		}}
		image, err := d.SameSpecs(context.Background(), "blue")
		if (err == nil) != c.ok || c.ok && image != "b" {
			t.Fatalf("%s: image %q err %v", c.green, image, err)
		}
	}
}

func TestShadowRolledBack(t *testing.T) {
	good := State{Phase: "rolled-back", Namespace: "shadow", Image: "r/bus@sha256:aa", Tool: "t1"}
	path := filepath.Join(t.TempDir(), "state.json")
	for i, c := range []struct {
		edit func(*State)
		ok   bool
	}{
		{func(*State) {}, true},
		{func(s *State) { s.Phase = "applied" }, false},
		{func(s *State) { s.Namespace = "live" }, false},
		{func(s *State) { s.Image = "r/bus@sha256:bb" }, false},
		{func(s *State) { s.Tool = "" }, false},
	} {
		s := good
		c.edit(&s)
		data, _ := json.Marshal(s)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ShadowRolledBack(path, "live", "other/bus@sha256:aa", "t1"); (err == nil) != c.ok {
			t.Fatalf("case %d: %v", i, err)
		}
	}
	if ShadowRolledBack(path+".absent", "live", "r/bus@sha256:aa", "t1") == nil {
		t.Fatal("absent record accepted")
	}
}

// C4, tool side only: the driver changes no traffic before the quiesce holds.
func TestNoTrafficChangeBeforeQuiesce(t *testing.T) {
	f := newFake("2")
	d, _ := driver(t, f)
	var mutations []string
	inner := d.Exec
	d.Exec = func(ctx context.Context, name string, args ...string) Read {
		if line := strings.Join(args, " "); strings.Contains(line, " patch ") {
			mutations = append(mutations, line)
		}
		return inner(ctx, name, args...)
	}
	d.Quiesce = func(context.Context, string) (Hold, error) {
		if len(mutations) != 1 || !strings.Contains(mutations[0], "spinapp") {
			t.Fatalf("before the quiesce: %q", mutations)
		}
		return Hold{}, errors.New("refused")
	}
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err == nil {
		t.Fatal("swapped without a quiesce")
	}
	// The only later change stops the idle slot again.
	if len(mutations) != 2 || !strings.Contains(mutations[1], `"replicas":0`) {
		t.Fatalf("after a failed quiesce: %q", mutations)
	}
}
