package main

// Conditions C1 and C3 of red-keep's review of the v1.2 cut.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime/debug"
	"strings"
)

// toolRevision is the commit this binary was built from, or "" when that is not
// known or the tree had local changes.
func toolRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	set := map[string]string{}
	for _, s := range info.Settings {
		set[s.Key] = s.Value
	}
	if set["vcs.modified"] != "false" {
		return ""
	}
	return set["vcs.revision"]
}

type spinApp struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec map[string]any `json:"spec"`
}

// spec returns a SpinApp, its image and its spec with the permitted differences
// removed: slot, image and replicas.
func spec(what string, rd Read) (spinApp, string, error) {
	var app spinApp
	if rd.Err != nil {
		return app, "", fmt.Errorf("UNREADABLE %s: %w", what, rd.Err)
	}
	if err := json.Unmarshal([]byte(rd.Out), &app); err != nil || len(app.Spec) == 0 {
		return app, "", fmt.Errorf("UNREADABLE %s: no spec (%v)", what, err)
	}
	image, _ := app.Spec["image"].(string)
	delete(app.Spec, "image")
	delete(app.Spec, "replicas")
	if labels, ok := app.Spec["podLabels"].(map[string]any); ok {
		delete(labels, slotLabel)
	}
	if vars, ok := app.Spec["variables"].([]any); ok {
		kept := []any{}
		for _, v := range vars {
			if m, ok := v.(map[string]any); !ok || m["name"] != "slot" {
				kept = append(kept, v)
			}
		}
		app.Spec["variables"] = kept
	}
	return app, image, nil
}

// slotOf reads the slot label and slot variable of a SpinApp spec.
func slotOf(s map[string]any) (label, variable string) {
	labels, _ := s["podLabels"].(map[string]any)
	label, _ = labels[slotLabel].(string)
	vars, _ := s["variables"].([]any)
	for _, v := range vars {
		if m, ok := v.(map[string]any); ok && m["name"] == "slot" {
			variable, _ = m["value"].(string)
		}
	}
	return label, variable
}

// SameSpecs is C1: the manifest to be created for the other slot, as the server
// would store it, against the live SpinApp. It returns the manifest's image.
func (d *Driver) SameSpecs(ctx context.Context, from, manifest string) (string, error) {
	to := other(from)
	live, _, err := spec("spinapp "+from, d.kubectl(ctx, "get", "spinapp", d.Run.App(from), "-o", "json"))
	if err != nil {
		return "", err
	}
	rd := d.kubectl(ctx, "create", "--dry-run=server", "-o", "json", "-f", manifest)
	// Read the slot before spec removes it.
	var raw spinApp
	_ = json.Unmarshal([]byte(rd.Out), &raw)
	label, variable := slotOf(raw.Spec)
	replicas := raw.Spec["replicas"]
	next, image, err := spec("manifest of "+to, rd)
	if err != nil {
		return "", err
	}
	if next.Kind != "SpinApp" || next.Metadata.Name != d.Run.App(to) || next.Metadata.Namespace != d.Run.Namespace ||
		label != to || variable != to || replicas != float64(d.Run.Replicas) {
		return "", fmt.Errorf("refused: the manifest is not slot %s (%s in %s) at %d replicas", to, d.Run.App(to), d.Run.Namespace, d.Run.Replicas)
	}
	if !reflect.DeepEqual(live.Spec, next.Spec) {
		return "", errors.New("refused: the live SpinApp spec and the manifest differ beyond slot, image and replicas")
	}
	return image, nil
}

// ShadowRolledBack is C3: a state file showing that this tool build swapped to
// this image digest and rolled back, in another namespace.
func ShadowRolledBack(path, namespace, image, tool string) error {
	if !strings.Contains(image, "@sha256:") {
		return fmt.Errorf("refused: image %q is not pinned by digest", image)
	}
	if tool == "" {
		return errors.New("refused: this binary does not know a clean commit it was built from")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("refused: shadow rollback record not read: %w", err)
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("refused: shadow rollback record not parsed: %w", err)
	}
	_, got, _ := strings.Cut(s.Image, "@")
	_, want, _ := strings.Cut(image, "@")
	switch {
	case s.Phase != "rolled-back":
		return fmt.Errorf("refused: shadow record phase is %q, not rolled-back", s.Phase)
	case s.Namespace == "" || s.Namespace == namespace:
		return errors.New("refused: the shadow record is not from another namespace")
	case got != want:
		return errors.New("refused: the shadow rollback used a different image digest")
	case s.Tool != tool:
		return errors.New("refused: the shadow rollback used a different tool build")
	}
	return nil
}
