// Evidence rule (A-151 §2): a check never reports PASS for something it did not read.
package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// Verdict is three-valued on purpose: there is no bare boolean.
type Verdict int

// The zero value is Unreadable, so an unset verdict can never read as PASS.
const (
	Unreadable Verdict = iota
	Fail
	Pass
)

func (v Verdict) String() string {
	switch v {
	case Pass:
		return "PASS"
	case Fail:
		return "FAIL"
	}
	return "UNREADABLE"
}

// Expect is the declared expected state of a check.
type Expect int

const (
	Present Expect = iota + 1
	Absent
	Value
)

// Read is what a child command returned. Err is set for any failure to read.
type Read struct {
	Out string
	Err error
}

// Result is one check line.
type Result struct {
	Name    string
	Verdict Verdict
	Read    string // the value read, or why nothing could be read
}

func (r Result) String() string {
	return fmt.Sprintf("%s %s read=%q", r.Verdict, r.Name, r.Read)
}

// Evaluate judges a read against the expectation. Absence is believed only from a
// successful, empty read (sauron F1); every read error is Unreadable.
func Evaluate(name string, exp Expect, want string, rd Read) Result {
	res := Result{Name: name}
	if rd.Err != nil {
		res.Read = "read failed: " + rd.Err.Error()
		return res
	}
	got := strings.TrimSpace(rd.Out)
	res.Read = got
	switch exp {
	case Present:
		res.Verdict = verdict(got != "")
	case Absent:
		res.Verdict = verdict(got == "")
		if got == "" {
			res.Read = "empty answer, rc=0"
		}
	case Value:
		// An empty want would let an empty read pass.
		if want == "" {
			res.Read = "invalid check: empty expected value"
			return res
		}
		res.Verdict = verdict(got == want)
	default:
		res.Read = "invalid check: no expectation declared"
	}
	return res
}

func verdict(ok bool) Verdict {
	if ok {
		return Pass
	}
	return Fail
}

// firstError is the first stderr line that is neither blank nor a server warning: a
// warning printed ahead of the error (or a blank line after it) would hide its reason.
func firstError(stderr string) string {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	for _, l := range lines {
		if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "Warning:") {
			return l
		}
	}
	return lines[0]
}

// Run executes one child without a shell, so the exit status is the command's own.
func Run(ctx context.Context, name string, args ...string) Read {
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		first := firstError(errb.String())
		return Read{Out: out.String(), Err: fmt.Errorf("%w: %s", err, first)}
	}
	return Read{Out: out.String()}
}
