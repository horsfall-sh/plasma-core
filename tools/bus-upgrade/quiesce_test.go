package main

import (
	"context"
	"strings"
	"sync/atomic"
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

// scripted starts a hold whose renewals get the given answers in turn (the last one
// repeats). Each renewal is reported on the returned channel before it is answered.
func scripted(t *testing.T, now *atomic.Int64, answers ...string) (Hold, chan time.Time, chan int) {
	t.Helper()
	old := retryEach
	retryEach = time.Millisecond
	t.Cleanup(func() { retryEach = old })
	calls := 0
	seen := make(chan int)
	quit := make(chan struct{})
	d := &Driver{Now: func() time.Time { return time.Unix(now.Load(), 0) }, Sleep: func(time.Duration) {}, Say: func(string) {},
		Exec: func(_ context.Context, _ string, args ...string) Read {
			if args[0] == "unquiesce" {
				return Read{Out: `{"ok":true}`}
			}
			n := calls
			calls++
			if n == 0 {
				return Read{Out: `{"ok":true,"until":1030}`}
			}
			select {
			case seen <- n:
			case <-quit:
			}
			return Read{Out: answers[min(n-1, len(answers)-1)]}
		}}
	tick := make(chan time.Time)
	hold, err := helperQuiesce(d, "h", tick)(context.Background(), "blue")
	if err != nil {
		t.Fatal(err)
	}
	// Runs before the retryEach restore: no renewal is left running.
	t.Cleanup(func() { close(quit); _ = hold.Release() })
	return hold, tick, seen
}

// What the helper prints when the Service has no backend.
const noBackend = `{"ok":false,"until":0,"error":"http: connection refused"}`

// A renewal with no backend is retried inside the grant, without waiting for a tick,
// and loses nothing. The loss comes when the grant expires, and names it.
func TestRenewalWithoutBackend(t *testing.T) {
	var now atomic.Int64
	now.Store(1000)
	hold, tick, seen := scripted(t, &now, noBackend)
	tick <- time.Time{}
	<-seen
	<-seen // a retry: no second tick was sent
	<-seen
	if err := hold.Check(); err != nil || hold.Held() != nil {
		t.Fatalf("inside the grant: check=%v held=%v", err, hold.Held())
	}
	now.Store(1030)
	err := hold.Check()
	if err == nil || hold.Held() == nil {
		t.Fatalf("after expiry: check=%v held=%v", err, hold.Held())
	}
	for _, want := range []string{"slot blue", "expired at 1030", "connection refused"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q does not name %q", err, want)
		}
	}
}

func TestRenewalRecovers(t *testing.T) {
	var now atomic.Int64
	now.Store(1000)
	hold, tick, seen := scripted(t, &now, noBackend, `{"ok":true,"until":1060}`)
	tick <- time.Time{}
	<-seen
	<-seen
	tick <- time.Time{} // received only after the successful renewal was recorded
	<-seen
	now.Store(1045)
	if err := hold.Check(); err != nil {
		t.Fatalf("renewed grant: %v", err)
	}
}

// A renewal that succeeds only after the old grant ran out is a gap.
func TestLateRenewalIsAGap(t *testing.T) {
	var now atomic.Int64
	now.Store(1000)
	hold, tick, seen := scripted(t, &now, `{"ok":true,"until":1060}`)
	now.Store(1031)
	tick <- time.Time{}
	<-seen
	tick <- time.Time{}
	<-seen
	if hold.Check() == nil || hold.Held() != nil {
		t.Fatalf("check=%v held=%v", hold.Check(), hold.Held())
	}
}

// A refusal that says the grant is gone is a loss at once.
func TestEndedGrant(t *testing.T) {
	var now atomic.Int64
	now.Store(1000)
	hold, tick, seen := scripted(t, &now, `{"ok":false,"error":"bus: acl_denied: quiesce: session ended"}`)
	tick <- time.Time{}
	<-seen
	tick <- time.Time{}
	<-seen
	if err := hold.Check(); err == nil || !strings.Contains(err.Error(), "ended") || hold.Held() == nil {
		t.Fatalf("check=%v held=%v", err, hold.Held())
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
