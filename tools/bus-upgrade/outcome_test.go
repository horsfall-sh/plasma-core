package main

import "testing"

func TestCountOutcomes(t *testing.T) {
	plain := "service/a created\ndeployment.apps/b configured\nconfigmap/c unchanged\n"
	dry := "service/a created (server dry run)\ndeployment.apps/b configured (server dry run)\nconfigmap/c unchanged (server dry run)\n"
	want := Outcomes{1, 1, 1}
	for out, suffix := range map[string]string{plain: "", dry: ServerDryRun} {
		got, err := CountOutcomes(out, suffix)
		if err != nil || got != want {
			t.Errorf("suffix %q: got %+v, %v", suffix, got, err)
		}
	}
	for _, c := range []struct{ out, suffix string }{
		{"", ""},
		{dry, ""},
		{plain, ServerDryRun},
		{"service/a created\nerror: forbidden\n", ""},
	} {
		if got, err := CountOutcomes(c.out, c.suffix); err == nil {
			t.Errorf("%q suffix %q: want error, got %+v", c.out, c.suffix, got)
		}
	}
}
