package main

import (
	"fmt"
	"regexp"
	"time"
)

// Pins are checked for plausibility before any phase uses them (sauron F3): a
// wrong pin can pass its own check.

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Lookup reports whether a value exists where it is claimed to. An error means
// the question could not be answered, which is not the same as "no".
type Lookup func(value string) (bool, error)

// TimeFloor passes only for a floor in the past and no older than window.
func TimeFloor(floor, now time.Time, window time.Duration) Result {
	res := Result{Name: "pin:time-floor", Read: floor.UTC().Format(time.RFC3339)}
	if floor.IsZero() || window <= 0 {
		res.Read = "invalid pin: no floor or no window declared"
		return res
	}
	res.Verdict = verdict(floor.Before(now) && now.Sub(floor) <= window)
	return res
}

// Head passes only for a whole 64-hex head that the store contains.
func Head(head string, inStore Lookup) Result {
	res := Result{Name: "pin:head", Read: head}
	if !hex64.MatchString(head) {
		res.Verdict = Fail
		return res
	}
	return looked(res, head, inStore)
}

var imageDigest = regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-f]{64}$`)

// Digest passes only for an image pinned by digest that resolves.
func Digest(ref string, resolves Lookup) Result {
	res := Result{Name: "pin:digest", Read: ref}
	if !imageDigest.MatchString(ref) {
		res.Verdict = Fail
		return res
	}
	return looked(res, ref, resolves)
}

func looked(res Result, value string, look Lookup) Result {
	if look == nil {
		res.Read = "invalid check: no lookup"
		return res
	}
	found, err := look(value)
	if err != nil {
		res.Read = fmt.Sprintf("%s: lookup failed: %v", value, err)
		return res
	}
	res.Verdict = verdict(found)
	return res
}
