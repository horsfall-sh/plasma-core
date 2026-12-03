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

// spec reads one SpinApp spec and returns its image and the spec with the three
// permitted differences removed: slot, image and replicas.
func (d *Driver) spec(ctx context.Context, slot string) (string, map[string]any, error) {
	rd := d.kubectl(ctx, "get", "spinapp", d.Run.App(slot), "-o", "json")
	var app struct {
		Spec map[string]any `json:"spec"`
	}
	if rd.Err != nil {
		return "", nil, fmt.Errorf("UNREADABLE spinapp %s: %w", slot, rd.Err)
	}
	if err := json.Unmarshal([]byte(rd.Out), &app); err != nil || len(app.Spec) == 0 {
		return "", nil, fmt.Errorf("UNREADABLE spinapp %s: no spec (%v)", slot, err)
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
	return image, app.Spec, nil
}

// SameSpecs is C1. It returns the target's image.
func (d *Driver) SameSpecs(ctx context.Context, from string) (string, error) {
	_, live, err := d.spec(ctx, from)
	if err != nil {
		return "", err
	}
	image, idle, err := d.spec(ctx, other(from))
	if err != nil {
		return "", err
	}
	if !reflect.DeepEqual(live, idle) {
		return "", errors.New("refused: the live and idle SpinApp specs differ beyond slot, image and replicas")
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
