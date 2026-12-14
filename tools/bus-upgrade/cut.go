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

// revision is set by image builds that have no .git:
// -ldflags "-X main.revision=<full commit sha>". The recipe vouches for it.
var revision string

// toolRevision is the commit this binary was built from, or "" when that is not
// known or the tree had local changes.
func toolRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return revisionFrom(info.Settings, revision)
}

// revisionFrom prefers Go's VCS stamp. injected counts only when there is no
// stamp at all, and only as a full lower-case commit sha.
func revisionFrom(settings []debug.BuildSetting, injected string) string {
	set := map[string]string{}
	for _, s := range settings {
		set[s.Key] = s.Value
	}
	vcs, modified := set["vcs.revision"], set["vcs.modified"]
	if vcs == "" && modified == "" {
		if len(injected) == 40 && strings.Trim(injected, "0123456789abcdef") == "" {
			return injected
		}
		return ""
	}
	if modified != "false" || (injected != "" && injected != vcs) {
		return ""
	}
	return vcs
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
// removed: slot, image and replicas. A secretKeyRef whose Secret name ends in
// "-<slot>-token" is also compared with the slot name replaced by "SLOT": the
// store accepts a write only from a token whose slot claim equals the fence
// slot, so each slot needs its own token Secret (shadow-slot-blue-token,
// shadow-slot-green-token). A Secret name that carries the OTHER slot's name
// is not normalised, so it differs and the swap is refused.
func spec(what, slot string, rd Read) (spinApp, string, error) {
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
	normaliseTokenRefs(app.Spec, slot)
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

// tokenSuffix is how a per-slot token Secret name ends: "<prefix>-<slot>-token".
const tokenSuffix = "-token"

// normaliseTokenRefs rewrites, in place and at any depth, the name of each
// secretKeyRef that ends in "-<slot>-token" to end in "-SLOT-token".
func normaliseTokenRefs(v any, slot string) {
	switch t := v.(type) {
	case map[string]any:
		if ref, ok := t["secretKeyRef"].(map[string]any); ok && slot != "" {
			if name, ok := ref["name"].(string); ok && strings.HasSuffix(name, "-"+slot+tokenSuffix) {
				ref["name"] = strings.TrimSuffix(name, slot+tokenSuffix) + "SLOT" + tokenSuffix
			}
		}
		for _, c := range t {
			normaliseTokenRefs(c, slot)
		}
	case []any:
		for _, c := range t {
			normaliseTokenRefs(c, slot)
		}
	}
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
	live, _, err := spec("spinapp "+from, from, d.kubectl(ctx, "get", "spinapp", d.Run.App(from), "-o", "json"))
	if err != nil {
		return "", err
	}
	rd := d.kubectl(ctx, "create", "--dry-run=server", "-o", "json", "-f", manifest)
	// Read the slot before spec removes it.
	var raw spinApp
	_ = json.Unmarshal([]byte(rd.Out), &raw)
	label, variable := slotOf(raw.Spec)
	replicas := raw.Spec["replicas"]
	next, image, err := spec("manifest of "+to, to, rd)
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
