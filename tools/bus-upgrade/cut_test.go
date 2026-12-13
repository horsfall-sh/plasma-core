package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestSameSpecs(t *testing.T) {
	app := func(name, slot, image, memory string, replicas int) string {
		return fmt.Sprintf(`{"kind":"SpinApp","metadata":{"name":%q,"namespace":"shadow"},"spec":{"image":%q,"replicas":%d,`+
			`"podLabels":{"plasma-core.io/slot":%q},"variables":[{"name":"slot","value":%q}],"resources":{"memory":%q}}}`,
			name, image, replicas, slot, slot, memory)
	}
	rf, _, err := ParseRunFile([]byte(goodRun))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		manifest string
		ok       bool
	}{
		"same":       {app("bus-green", "green", "b", "1", 1), true},
		"other spec": {app("bus-green", "green", "b", "2", 1), false},
		"live slot":  {app("bus-green", "blue", "b", "1", 1), false},
		"other name": {app("bus-blue", "green", "b", "1", 1), false},
		"replicas":   {app("bus-green", "green", "b", "1", 2), false},
		"empty":      {"{}", false},
	} {
		d := &Driver{Run: rf, Exec: func(_ context.Context, _ string, args ...string) Read {
			if strings.Contains(strings.Join(args, " "), "--dry-run=server") {
				return Read{Out: c.manifest}
			}
			return Read{Out: app("bus-blue", "blue", "a", "1", 1)}
		}}
		image, err := d.SameSpecs(context.Background(), "blue", "m")
		if (err == nil) != c.ok || c.ok && image != "b" {
			t.Errorf("%s: image %q err %v", name, image, err)
		}
	}
}

func TestSameSpecsSlotToken(t *testing.T) {
	app := func(name, slot, tokenSecret string) string {
		return fmt.Sprintf(`{"kind":"SpinApp","metadata":{"name":%q,"namespace":"shadow"},"spec":{"image":"i","replicas":1,`+
			`"podLabels":{"plasma-core.io/slot":%q},"variables":[{"name":"slot","value":%q}],`+
			`"runtimeConfig":{"sqliteDatabases":[{"name":"default","options":[{"name":"token","valueFrom":{"secretKeyRef":{"name":%q,"key":"token"}}}]}]}}}`,
			name, slot, slot, tokenSecret)
	}
	rf, _, err := ParseRunFile([]byte(goodRun))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		live, manifest string
		ok             bool
	}{
		"own token per slot": {"shadow-slot-blue-token", "shadow-slot-green-token", true},
		"same token":         {"shadow-slot-blue-token", "shadow-slot-blue-token", false},
		"other prefix":       {"shadow-slot-blue-token", "prod-slot-green-token", false},
		"unnamed slot":       {"shadow-token", "shadow-slot-green-token", false},
		"both unnamed":       {"shadow-token", "shadow-token", true},
	} {
		d := &Driver{Run: rf, Exec: func(_ context.Context, _ string, args ...string) Read {
			if strings.Contains(strings.Join(args, " "), "--dry-run=server") {
				return Read{Out: app("bus-green", "green", c.manifest)}
			}
			return Read{Out: app("bus-blue", "blue", c.live)}
		}}
		if _, err := d.SameSpecs(context.Background(), "blue", "m"); (err == nil) != c.ok {
			t.Errorf("%s: err %v", name, err)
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
		if line := strings.Join(args, " "); strings.Contains(line, " patch ") || strings.Contains(line, " create ") || strings.Contains(line, " delete ") {
			mutations = append(mutations, line)
		}
		return inner(ctx, name, args...)
	}
	d.Quiesce = func(context.Context, string) (Hold, error) {
		if len(mutations) != 1 || !strings.Contains(mutations[0], "create -f") {
			t.Fatalf("before the quiesce: %q", mutations)
		}
		return Hold{}, errors.New("refused")
	}
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err == nil {
		t.Fatal("swapped without a quiesce")
	}
	// The only later change deletes the idle slot again.
	if len(mutations) != 2 || !strings.Contains(mutations[1], "delete spinapp bus-green") {
		t.Fatalf("after a failed quiesce: %q", mutations)
	}
}

func TestRevisionFrom(t *testing.T) {
	sha := strings.Repeat("a1", 20)
	other := strings.Repeat("b2", 20)
	stamp := func(rev, modified string) []debug.BuildSetting {
		return []debug.BuildSetting{{Key: "vcs.revision", Value: rev}, {Key: "vcs.modified", Value: modified}}
	}
	for i, c := range []struct {
		settings []debug.BuildSetting
		injected string
		want     string
	}{
		{nil, "", ""},
		{nil, sha, sha},
		{nil, sha[:12], ""},
		{nil, strings.ToUpper(sha), ""},
		{nil, sha[:39] + "-", ""},
		{stamp(sha, "false"), "", sha},
		{stamp(sha, "false"), sha, sha},
		{stamp(sha, "false"), other, ""},
		{stamp(sha, "true"), sha, ""},
	} {
		if got := revisionFrom(c.settings, c.injected); got != c.want {
			t.Errorf("case %d: got %q, want %q", i, got, c.want)
		}
	}
}
