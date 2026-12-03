package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCapture(t *testing.T) {
	rf, _, err := ParseRunFile([]byte(goodRun))
	if err != nil {
		t.Fatal(err)
	}
	app := `{"apiVersion":"v1","kind":"SpinApp","metadata":{"name":"bus-blue","namespace":"shadow","uid":"u1",` +
		`"resourceVersion":"7"},"spec":{"replicas":1},"status":{"readyReplicas":1}}`
	d := &Driver{Run: rf, Exec: func(context.Context, string, ...string) Read { return Read{Out: app} }}
	path := filepath.Join(t.TempDir(), "run", "slot-blue.json")
	if err := d.Capture(context.Background(), "blue", path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(got), "uid") || strings.Contains(string(got), "resourceVersion") ||
		strings.Contains(string(got), "status") {
		t.Fatalf("recorded %s %v", got, err)
	}
	app = strings.Replace(app, `"replicas":1}`, `"replicas":2}`, 1)
	if d.Capture(context.Background(), "blue", path) == nil {
		t.Fatal("recorded a slot at 2 replicas")
	}
}

func TestPinManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "m.yaml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := RunFile{Manifest: "m.yaml", ManifestSHA: "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"}
	out := filepath.Join(dir, "rec", "slot-green.json")
	if err := r.PinManifest(dir, out); err != nil {
		t.Fatal(err)
	}
	r.ManifestSHA = strings.Repeat("0", 64)
	if r.PinManifest(dir, out) == nil {
		t.Fatal("accepted other bytes")
	}
}
