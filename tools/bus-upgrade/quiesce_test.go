package main

import (
	"context"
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
