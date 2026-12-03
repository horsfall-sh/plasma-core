// A stopped slot is an absent SpinApp: the server refuses replicas 0 (A-167).
// Stop deletes the object, start creates it from a manifest file.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// object reads the uid and deletion time of a slot's SpinApp. Only a successful
// empty read counts as absence.
func (d *Driver) object(ctx context.Context, slot string) (present, terminating bool, err error) {
	rd := d.kubectl(ctx, "get", "spinapp", d.Run.App(slot), "--ignore-not-found",
		"-o", "jsonpath={.metadata.uid}/{.metadata.deletionTimestamp}")
	if rd.Err != nil {
		return false, false, fmt.Errorf("UNREADABLE spinapp %s: %w", slot, rd.Err)
	}
	out := strings.TrimSpace(rd.Out)
	if out == "" {
		return false, false, nil
	}
	_, deleted, ok := strings.Cut(out, "/")
	if !ok {
		return false, false, fmt.Errorf("UNREADABLE spinapp %s: %q", slot, out)
	}
	return true, deleted != "", nil
}

// stop deletes a slot's SpinApp and waits for its dependents. An absent one is
// not an error. It does not prove there are no pods: stopped does.
func (d *Driver) stop(ctx context.Context, slot string) error {
	// Not d.kubectl: its request timeout would cut the wait short.
	rd := d.Exec(ctx, "kubectl", "-n", d.Run.Namespace, "delete", "spinapp", d.Run.App(slot),
		"--ignore-not-found", "--cascade=foreground", "--wait=true", "--timeout=30s")
	if rd.Err != nil {
		return fmt.Errorf("stop %s: %w", slot, rd.Err)
	}
	return nil
}

func (d *Driver) start(ctx context.Context, slot, manifest string) error {
	if manifest == "" {
		return fmt.Errorf("start %s: no manifest", slot)
	}
	if rd := d.kubectl(ctx, "create", "-f", manifest); rd.Err != nil {
		return fmt.Errorf("start %s: %w", slot, rd.Err)
	}
	return nil
}

// ensure leaves a slot with a SpinApp that is not being deleted. It returns an
// error until a later read shows that.
func (d *Driver) ensure(ctx context.Context, slot, manifest string) error {
	present, terminating, err := d.object(ctx, slot)
	switch {
	case err != nil:
		return err
	case terminating:
		return fmt.Errorf("%s is still being deleted", slot)
	case present:
		return nil
	}
	if err := d.start(ctx, slot, manifest); err != nil {
		return err
	}
	return fmt.Errorf("%s was just created", slot)
}

// stopped reads a slot as having no SpinApp and no pods.
func (d *Driver) stopped(ctx context.Context, slot string) error {
	present, _, err := d.object(ctx, slot)
	if err != nil {
		return err
	}
	if present {
		return fmt.Errorf("spinapp %s is still present", slot)
	}
	return d.noPods(ctx, slot)
}

func slotFile(records, id, slot string) string {
	return filepath.Join(records, id, "slot-"+slot+".json")
}

func writeRecord(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// Capture writes what a slot runs now, without server-set fields, so that a
// flip back or a rollback can create exactly that again.
func (d *Driver) Capture(ctx context.Context, slot, path string) error {
	rd := d.kubectl(ctx, "get", "spinapp", d.Run.App(slot), "-o", "json")
	if rd.Err != nil {
		return fmt.Errorf("UNREADABLE spinapp %s: %w", slot, rd.Err)
	}
	var app struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Name        string            `json:"name"`
			Namespace   string            `json:"namespace"`
			Labels      map[string]string `json:"labels,omitempty"`
			Annotations map[string]string `json:"annotations,omitempty"`
		} `json:"metadata"`
		Spec map[string]any `json:"spec"`
	}
	if err := json.Unmarshal([]byte(rd.Out), &app); err != nil {
		return fmt.Errorf("UNREADABLE spinapp %s: %w", slot, err)
	}
	if app.APIVersion == "" || app.Kind != "SpinApp" || app.Metadata.Name != d.Run.App(slot) ||
		app.Metadata.Namespace != d.Run.Namespace || app.Spec["replicas"] != float64(d.Run.Replicas) {
		return fmt.Errorf("spinapp %s cannot be re-created as read: not recording it", slot)
	}
	data, err := json.Marshal(app)
	if err != nil {
		return err
	}
	return writeRecord(path, data)
}

// PinManifest copies the run file's target manifest to path, only if its bytes
// are the ones the run file names. Later steps read the copy.
func (r RunFile) PinManifest(dir, path string) error {
	src := r.Manifest
	if !filepath.IsAbs(src) {
		src = filepath.Join(dir, src)
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("refused: manifest not read: %w", err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != r.ManifestSHA {
		return errors.New("refused: the manifest differs from manifest_sha256 of the run file")
	}
	return writeRecord(path, data)
}
