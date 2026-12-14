package main

import (
	"context"
	"errors"
	"testing"
)

func TestEvaluate(t *testing.T) {
	bad := errors.New("forbidden")
	cases := []struct {
		name string
		exp  Expect
		want string
		rd   Read
		v    Verdict
	}{
		{"present", Present, "", Read{Out: "svc/a\n"}, Pass},
		{"present-missing", Present, "", Read{}, Fail},
		{"present-unreadable", Present, "", Read{Err: bad}, Unreadable},
		{"absent", Absent, "", Read{}, Pass},
		{"absent-present", Absent, "", Read{Out: "job/x"}, Fail},
		{"absent-unreadable", Absent, "", Read{Err: bad}, Unreadable},
		{"value", Value, "blue", Read{Out: "blue"}, Pass},
		{"value-wrong", Value, "blue", Read{Out: "green"}, Fail},
		{"value-empty", Value, "blue", Read{}, Fail},
		{"value-unreadable", Value, "blue", Read{Out: "blue", Err: bad}, Unreadable},
		{"empty-want", Value, "", Read{}, Unreadable},
		{"no-expectation", 0, "", Read{Out: "x"}, Unreadable},
	}
	for _, c := range cases {
		if got := Evaluate(c.name, c.exp, c.want, c.rd); got.Verdict != c.v {
			t.Errorf("%s: got %s", c.name, got)
		}
	}
}

func TestRunFailureIsAnError(t *testing.T) {
	if rd := Run(context.Background(), "false"); rd.Err == nil {
		t.Fatal("non-zero rc read as success")
	}
}

func TestFirstErrorSkipsBlankLines(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"Warning: slow\n\nError from server (AlreadyExists): x", "Error from server (AlreadyExists): x"},
		{"Warning: slow\n \t\nError: y", "Error: y"},
		{"Error: first\nError: second", "Error: first"},
		{"Warning: only", "Warning: only"},
	} {
		if got := firstError(c.in); got != c.want {
			t.Errorf("firstError(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
