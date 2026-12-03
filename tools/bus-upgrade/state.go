package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// State is records/<run id>/state.json (A-151 §4).
type State struct {
	RunID      string   `json:"run_id"`
	RunFileSHA string   `json:"run_file_sha256"`
	Namespace  string   `json:"namespace"`
	Image      string   `json:"image"` // the swap target's image
	Tool       string   `json:"tool_revision"`
	Phase      string   `json:"phase"`
	From       string   `json:"from_slot"`
	To         string   `json:"to_slot"`
	FlipMillis int64    `json:"flip_ms"`
	Checks     []string `json:"checks"`
	Objects    []Object `json:"objects"`
}

func statePath(records, id string) string { return filepath.Join(records, id, "state.json") }

// LoadState returns found=false only when the file does not exist. Any other
// failure to read or parse is an error, never "no state".
func LoadState(records, id string) (State, bool, error) {
	var s State
	data, err := os.ReadFile(statePath(records, id))
	if errors.Is(err, fs.ErrNotExist) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return State{}, false, err
	}
	return s, true, nil
}

// SaveState writes through a temporary file, so a crash leaves the old state.
func SaveState(records string, s State) error {
	path := statePath(records, s.RunID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
