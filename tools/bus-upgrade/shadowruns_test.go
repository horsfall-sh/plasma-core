package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runJSON returns the run.json block of a rendered ConfigMap.
func runJSON(t *testing.T, file string) []byte {
	t.Helper()
	return keyBlock(t, file, "run.json")
}

// keyBlock returns the block scalar under one data key of a rendered ConfigMap.
func keyBlock(t *testing.T, file, key string) []byte {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	in := false
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case line == "  "+key+": |":
			in = true
		case in && strings.HasPrefix(line, "    "):
			out = append(out, line[4:])
		case in && line == "":
			out = append(out, "")
		case in:
			in = false
		}
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		t.Fatalf("%s: no %s block", file, key)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// TestShadowRunFiles holds the A-167 shadow run files, as checked in with an
// empty pin and prediction, to the driver's own parser and to the gates that need
// no cluster.
func TestShadowRunFiles(t *testing.T) {
	files, err := filepath.Glob("../../deploy/a167-shadow-runs/cm-*.yaml")
	if err != nil || len(files) != 6 {
		t.Fatalf("want 6 run files (R1 to R6), got %d: %v", len(files), err)
	}
	seen := map[string]bool{}
	for _, f := range files {
		r, _, err := ParseRunFile(runJSON(t, f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if seen[r.RunID] {
			t.Errorf("%s: duplicate run id %s", f, r.RunID)
		}
		seen[r.RunID] = true
		if !strings.Contains(f, "cm-"+r.RunID+".yaml") {
			t.Errorf("%s: file name does not match run id %s", f, r.RunID)
		}
		if !strings.Contains(r.Namespace, "shadow") {
			t.Errorf("%s: namespace %q lacks shadow", f, r.Namespace)
		}
		// The driver pod mounts the whole ConfigMap at /config, so the manifest
		// must be a key of it, named by that absolute path, with a matching sha.
		if !strings.HasPrefix(r.Manifest, "/config/") {
			t.Errorf("%s: manifest %q is not under /config", f, r.Manifest)
		} else {
			sum := sha256.Sum256(keyBlock(t, f, strings.TrimPrefix(r.Manifest, "/config/")))
			if hex.EncodeToString(sum[:]) != r.ManifestSHA {
				t.Errorf("%s: embedded manifest sha does not match manifest_sha256", f)
			}
		}
		if err := refuseDeferred(r.Declares); err != nil {
			t.Errorf("%s: %v", f, err)
		}
		if len(r.Agents) == 0 {
			t.Errorf("%s: gate 4 would fail on an empty agent list", f)
		}
	}
}
