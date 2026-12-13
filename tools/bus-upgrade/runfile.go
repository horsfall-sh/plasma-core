package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
)

// RunFile is the whole intent of one swap (A-151 §1). It is JSON, which is also
// valid YAML, so that the driver needs only the standard library.
type RunFile struct {
	RunID     string `json:"run_id"`
	Namespace string `json:"namespace"`
	Service   string `json:"service"`
	Port      int    `json:"port"`
	AppLabel  string `json:"app_label"` // value of app.kubernetes.io/name
	Blue      string `json:"blue"`      // SpinApp name
	Green     string `json:"green"`     // SpinApp name
	Version   string `json:"version"`   // crate_version the new backend must report
	Build     string `json:"build"`     // build id the new backend must report
	Image     string `json:"image"`     // new backend, by digest
	Replicas  int    `json:"replicas"`  // replicas of the serving slot
	// The SpinApp apply creates: a path (relative to the run file) and its sha256.
	Manifest    string   `json:"manifest"`
	ManifestSHA string   `json:"manifest_sha256"`
	WaitS       int      `json:"wait_s"` // deadline of every wait
	Reviewers   []string `json:"reviewers"`
	// The gate inputs. apply refuses when they are missing (gates.go).
	Declares   *Declares  `json:"declares"`
	Prediction Prediction `json:"prediction"`
	Agents     []Agent    `json:"agents"`
	AdminsPin  AdminsPin  `json:"admins_pin"`
	// Pods ("namespace/pod") of an agent namespace that hold no sidecar journal.
	NoSidecar []string `json:"pods_without_sidecar"`
	// Controllers ("namespace/name") whose pods hold no sidecar journal. A pod is
	// matched by its owning controller, never by its generated name: a Job pod by
	// the Job, a ReplicaSet pod by the Deployment (the pod-template hash is dropped).
	// A trailing "*" matches a name prefix (Jobs named with a timestamp).
	NoSidecarControllers []string `json:"controllers_without_sidecar"`
}

// Prediction is gate 2: what goldcloaks wrote before the run, and in which message.
type Prediction struct {
	Text string `json:"text"`
	Msg  string `json:"msg"`
}

var (
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	kubeName  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	runID     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,40}$`)
)

// ParseRunFile refuses unknown keys, trailing data and any missing field. It
// returns the sha256 a reviewer approves.
func ParseRunFile(data []byte) (RunFile, string, error) {
	var r RunFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return RunFile{}, "", fmt.Errorf("run file: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return RunFile{}, "", fmt.Errorf("run file: data after the object")
	}
	if !runID.MatchString(r.RunID) {
		return RunFile{}, "", fmt.Errorf("run file: bad run_id %q", r.RunID)
	}
	for key, v := range map[string]string{
		"namespace": r.Namespace, "service": r.Service, "app_label": r.AppLabel,
		"blue": r.Blue, "green": r.Green,
	} {
		if !kubeName.MatchString(v) {
			return RunFile{}, "", fmt.Errorf("run file: bad %s %q", key, v)
		}
	}
	// A backend named like the stable Service would collide with the Service
	// SpinKube generates for it (A-139 S1).
	if r.Blue == r.Green || r.Blue == r.Service || r.Green == r.Service {
		return RunFile{}, "", fmt.Errorf("run file: service, blue and green must differ")
	}
	if r.Port < 1 || r.Port > 65535 || r.Replicas != 1 || r.WaitS < 1 || r.WaitS > 600 {
		return RunFile{}, "", fmt.Errorf("run file: port, replicas (must be 1, A-139 S5) or wait_s out of range")
	}
	if r.Version == "" || r.Build == "" || len(r.Reviewers) == 0 {
		return RunFile{}, "", fmt.Errorf("run file: version, build and reviewers are required")
	}
	if r.Manifest == "" || !sha256Hex.MatchString(r.ManifestSHA) {
		return RunFile{}, "", fmt.Errorf("run file: manifest and manifest_sha256 are required")
	}
	if !imageDigest.MatchString(r.Image) {
		return RunFile{}, "", fmt.Errorf("run file: image is not pinned by digest")
	}
	sum := sha256.Sum256(data)
	return r, hex.EncodeToString(sum[:]), nil
}

// App returns the SpinApp of a slot.
func (r RunFile) App(slot string) string {
	if slot == "blue" {
		return r.Blue
	}
	return r.Green
}

func other(slot string) string {
	if slot == "blue" {
		return "green"
	}
	return "blue"
}
