package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTimeFloor(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	w := 6 * time.Hour
	for name, c := range map[string]struct {
		floor time.Time
		want  Verdict
	}{
		"inside window": {now.Add(-time.Hour), Pass},
		"a year early":  {now.AddDate(-1, 0, 0), Fail},
		"future":        {now.Add(time.Minute), Fail},
		"missing":       {time.Time{}, Unreadable},
	} {
		if got := TimeFloor(c.floor, now, w).Verdict; got != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
	}
}

func TestHeadAndDigest(t *testing.T) {
	yes := func(string) (bool, error) { return true, nil }
	no := func(string) (bool, error) { return false, nil }
	bad := func(string) (bool, error) { return false, errors.New("refused") }
	head := strings.Repeat("a", 64)
	ref := "registry.example/bus@sha256:" + head
	for _, c := range []struct {
		check func(string, Lookup) Result
		value string
		look  Lookup
		want  Verdict
	}{
		{Head, head, yes, Pass},
		{Head, head, no, Fail},
		{Head, head[:12], yes, Fail},
		{Head, "", yes, Fail},
		{Head, head, bad, Unreadable},
		{Head, head, nil, Unreadable},
		{Digest, ref, yes, Pass},
		{Digest, ref, no, Fail},
		{Digest, "registry.example/bus:latest", yes, Fail},
		{Digest, "", yes, Fail},
		{Digest, ref, bad, Unreadable},
	} {
		if got := c.check(c.value, c.look).Verdict; got != c.want {
			t.Errorf("value %q: got %s, want %s", c.value, got, c.want)
		}
	}
}
