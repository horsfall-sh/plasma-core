package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestHelperQuiesce(t *testing.T) {
	now := time.Unix(1000, 0)
	for name, c := range map[string]struct {
		answer string
		ok     bool
	}{
		"ok":         {`{"ok":true,"until":1030,"drain_ms":2000}`, true},
		"long drain": {`{"ok":true,"until":1030,"drain_ms":600000}`, false},
		"refused":    {`{"ok":false,"error":"acl_denied"}`, false},
		"expired":    {`{"ok":true,"until":999}`, false},
		"garbage":    {"x", false},
	} {
		var calls []string
		var slept time.Duration
		d := &Driver{Now: func() time.Time { return now }, Sleep: func(x time.Duration) { slept += x },
			Exec: func(_ context.Context, _ string, args ...string) Read {
				calls = append(calls, args[0])
				return Read{Out: c.answer}
			}}
		hold, err := helperQuiesce(d, "h", nil)(context.Background(), "blue")
		if (err == nil) != c.ok {
			t.Fatalf("%s: %v", name, err)
		}
		if !c.ok {
			if calls[len(calls)-1] != "unquiesce" {
				t.Fatalf("%s: left without unquiesce: %q", name, calls)
			}
			continue
		}
		if slept != 2*time.Second || hold.Check() != nil || hold.Release() != nil {
			t.Fatalf("%s: slept %v, calls %q", name, slept, calls)
		}
	}
}

// A failed renewal fails Check for good, but the grant is held until it expires.
func TestHeldAcrossFailedRenewal(t *testing.T) {
	now := time.Unix(1000, 0)
	calls := 0
	d := &Driver{Now: func() time.Time { return now }, Sleep: func(time.Duration) {}, Say: func(string) {},
		Exec: func(context.Context, string, ...string) Read {
			if calls++; calls > 1 {
				return Read{Err: errors.New("down")}
			}
			return Read{Out: `{"ok":true,"until":1030}`}
		}}
	tick := make(chan time.Time)
	hold, err := helperQuiesce(d, "h", tick)(context.Background(), "blue")
	if err != nil {
		t.Fatal(err)
	}
	// The second send is received only after the first renewal has finished.
	tick <- now
	tick <- now
	if hold.Check() == nil || hold.Held() != nil {
		t.Fatalf("check=%v held=%v", hold.Check(), hold.Held())
	}
	_ = hold.Release() // stops the renewals before the clock moves
	now = time.Unix(1030, 0)
	if hold.Held() == nil {
		t.Fatal("held after expiry")
	}
}

// Renewals still succeed, but no switch step may start 90 s after the quiesce.
func TestSwitchDeadline(t *testing.T) {
	now := time.Unix(1000, 0)
	d := &Driver{Now: func() time.Time { return now }, Sleep: func(time.Duration) {}, Say: func(string) {},
		Exec: func(context.Context, string, ...string) Read {
			return Read{Out: `{"ok":true,"until":1120}`}
		}}
	hold, err := helperQuiesce(d, "h", nil)(context.Background(), "blue")
	if err != nil {
		t.Fatal(err)
	}
	now = time.Unix(1089, 0)
	if err := hold.Check(); err != nil {
		t.Fatalf("before the deadline: %v", err)
	}
	now = time.Unix(1090, 0)
	if hold.Check() == nil || hold.Held() != nil {
		t.Fatalf("check=%v held=%v", hold.Check(), hold.Held())
	}
	// Past the deadline a gap-free release is still clean: the flip back uses it.
	if err := hold.Release(); err != nil {
		t.Fatalf("release: %v", err)
	}
}
