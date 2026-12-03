package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const slotLabel = "plasma-core.io/slot"

// BackendInfo is the part of GET /v1/info the driver reads.
type BackendInfo struct {
	CrateVersion string  `json:"crate_version"`
	WireMajor    *int    `json:"wire_major"`
	BusID        string  `json:"bus_id"`
	Slot         *string `json:"slot"`
	StoreSchema  *int    `json:"store_schema"`
	Quiesced     *bool   `json:"quiesced"`
	Build        *string `json:"build"`
}

// Driver runs the S4 swap. Exec and Sleep are fields so tests need no cluster.
type Driver struct {
	Run   RunFile
	Exec  func(ctx context.Context, name string, args ...string) Read
	Sleep func(time.Duration)
	Now   func() time.Time
	// Quiesce holds the live slot. A nil Quiesce stops
	// the swap: the single-writer rule (A-139 S5) is not optional.
	Quiesce func(ctx context.Context, slot string) (Hold, error)
	// AdminThreshold reads the admin threshold from the live bus (gate 6), from
	// a verified chain. A nil reader fails the gate.
	AdminThreshold func(ctx context.Context) (int, error)
	Log            func(Result)
}

func (d *Driver) kubectl(ctx context.Context, args ...string) Read {
	return d.Exec(ctx, "kubectl", append([]string{"-n", d.Run.Namespace, "--request-timeout=10s"}, args...)...)
}

// check logs a result and turns anything but PASS into an error.
func (d *Driver) check(res Result) error {
	if d.Log != nil {
		d.Log(res)
	}
	if res.Verdict != Pass {
		return errors.New(res.String())
	}
	return nil
}

// LiveSlot reads which slot the stable Service selects.
func (d *Driver) LiveSlot(ctx context.Context) (string, error) {
	rd := d.kubectl(ctx, "get", "service", d.Run.Service,
		"-o", `jsonpath={.spec.selector.plasma-core\.io/slot}`)
	slot := strings.TrimSpace(rd.Out)
	if rd.Err != nil {
		return "", fmt.Errorf("UNREADABLE service selector: %w", rd.Err)
	}
	if slot != "blue" && slot != "green" {
		return "", fmt.Errorf("service selects slot %q, want blue or green", slot)
	}
	return slot, nil
}

func (d *Driver) info(ctx context.Context, resource string) (BackendInfo, error) {
	var in BackendInfo
	rd := d.Exec(ctx, "kubectl", "get", "--request-timeout=10s", "--raw",
		fmt.Sprintf("/api/v1/namespaces/%s/%s:%d/proxy/v1/info", d.Run.Namespace, resource, d.Run.Port))
	if rd.Err != nil {
		return in, fmt.Errorf("UNREADABLE info of %s: %w", resource, rd.Err)
	}
	if err := json.Unmarshal([]byte(rd.Out), &in); err != nil {
		return in, fmt.Errorf("UNREADABLE info of %s: %w", resource, err)
	}
	if in.BusID == "" || in.WireMajor == nil || in.StoreSchema == nil || in.Slot == nil {
		return in, fmt.Errorf("UNREADABLE info of %s: a key is missing", resource)
	}
	return in, nil
}

// PodInfo reads a slot through its one pod, never through the Service (S2).
func (d *Driver) PodInfo(ctx context.Context, slot string) (BackendInfo, error) {
	rd := d.kubectl(ctx, "get", "pods", "-l",
		"app.kubernetes.io/name="+d.Run.AppLabel+","+slotLabel+"="+slot, "-o", "name")
	if rd.Err != nil {
		return BackendInfo{}, fmt.Errorf("UNREADABLE pods of %s: %w", slot, rd.Err)
	}
	pods := strings.Fields(rd.Out)
	if len(pods) != 1 {
		return BackendInfo{}, fmt.Errorf("slot %s has %d pods, want 1", slot, len(pods))
	}
	return d.info(ctx, "pods/"+strings.TrimPrefix(pods[0], "pod/"))
}

// Compatible applies S2 and S3: a different wire_major or bus_id is a bus move,
// and a different store_schema needs a rehearsal this swap does not do.
func (d *Driver) Compatible(live, idle BackendInfo, slot string) error {
	build := ""
	if idle.Build != nil {
		build = *idle.Build
	}
	for _, c := range []struct{ name, want, got string }{
		{"idle:wire_major", fmt.Sprint(*live.WireMajor), fmt.Sprint(*idle.WireMajor)},
		{"idle:bus_id", live.BusID, idle.BusID},
		{"idle:store_schema", fmt.Sprint(*live.StoreSchema), fmt.Sprint(*idle.StoreSchema)},
		{"idle:slot", slot, *idle.Slot},
		{"idle:crate_version", d.Run.Version, idle.CrateVersion},
		{"idle:build", d.Run.Build, build},
	} {
		if err := d.check(Evaluate(c.name, Value, c.want, Read{Out: c.got})); err != nil {
			return err
		}
	}
	return nil
}

// wait retries until probe succeeds. The deadline is a failure, never a pass.
func (d *Driver) wait(what string, probe func() error) error {
	deadline := d.Now().Add(time.Duration(d.Run.WaitS) * time.Second)
	for {
		err := probe()
		if err == nil {
			return nil
		}
		if !d.Now().Before(deadline) {
			return fmt.Errorf("FAIL timeout waiting for %s: %w", what, err)
		}
		d.Sleep(time.Second)
	}
}

func (d *Driver) scale(ctx context.Context, slot string, n int) error {
	rd := d.kubectl(ctx, "patch", "spinapp", d.Run.App(slot), "--type=merge",
		"-p", fmt.Sprintf(`{"spec":{"replicas":%d}}`, n))
	if rd.Err != nil {
		return fmt.Errorf("scale %s to %d: %w", slot, n, rd.Err)
	}
	return nil
}

func (d *Driver) flip(ctx context.Context, slot string) error {
	rd := d.kubectl(ctx, "patch", "service", d.Run.Service, "--type=merge",
		"-p", fmt.Sprintf(`{"spec":{"selector":{%q:%q}}}`, slotLabel, slot))
	if rd.Err != nil {
		return fmt.Errorf("flip to %s: %w", slot, rd.Err)
	}
	return nil
}

func (d *Driver) servedBy(ctx context.Context, slot string) error {
	in, err := d.info(ctx, "services/"+d.Run.Service)
	if err != nil {
		return err
	}
	if *in.Slot != slot {
		return fmt.Errorf("service answers from %s, want %s", *in.Slot, slot)
	}
	return nil
}

// Swap runs S4 steps 1 to 6 from slot `from` to the other one. check decides
// whether the target may take traffic. Any failure after the flip flips back.
// It returns the time from the quiesce to the first answer from the new slot.
func (d *Driver) Swap(ctx context.Context, from string, check func(live, idle BackendInfo, to string) error) (time.Duration, error) {
	to := other(from)
	if d.Quiesce == nil {
		return 0, errors.New("no quiesce client: refusing to swap (A-139 S5)")
	}
	live, err := d.PodInfo(ctx, from)
	if err != nil {
		return 0, err
	}
	if err := d.scale(ctx, to, d.Run.Replicas); err != nil {
		return 0, err
	}
	if err := d.wait(to+" ready", func() error { _, err := d.PodInfo(ctx, to); return err }); err != nil {
		return 0, err
	}
	idle, err := d.PodInfo(ctx, to)
	if err != nil {
		return 0, err
	}
	if err := check(live, idle, to); err != nil {
		return 0, err
	}
	start := d.Now()
	hold, err := d.Quiesce(ctx, from)
	if err != nil {
		return 0, fmt.Errorf("quiesce %s: %w", from, err)
	}
	flipBack := func(cause error) (time.Duration, error) {
		// The patch may have taken effect even when it reported an error.
		if err := d.flip(ctx, from); err != nil {
			return 0, errors.Join(cause, fmt.Errorf("FLIP BACK FAILED, the operator must act: %w", err))
		}
		back := d.wait("service back on "+from, func() error { return d.servedBy(ctx, from) })
		return 0, errors.Join(cause, back, hold.Release())
	}
	if err := hold.Check(); err != nil {
		return 0, errors.Join(err, hold.Release())
	}
	if err := d.flip(ctx, to); err != nil {
		return flipBack(err)
	}
	if err := d.wait("service on "+to, func() error { return d.servedBy(ctx, to) }); err != nil {
		return flipBack(err)
	}
	took := d.Now().Sub(start)
	// The old slot stops before its quiesce is released, so it never writes again.
	// If it cannot be stopped, nothing unquiesces it: the caller is told the way
	// back, and the bus ends the quiesce only by its own limits.
	stuck := func(cause error) (time.Duration, error) {
		return took, fmt.Errorf("%w\nOLD SLOT %s NOT STOPPED and left quiesced; the quiesce EXPIRES by itself and %s can then write again.\nROLL BACK NOW: bus-upgrade rollback <run file> <records> --yes-i-confirm=%s --go=<message id> --quiesce-helper=<program>",
			cause, from, from, d.Run.RunID)
	}
	if err := d.scale(ctx, from, 0); err != nil {
		return stuck(err)
	}
	if err := d.wait(from+" gone", func() error { return d.noPods(ctx, from) }); err != nil {
		return stuck(err)
	}
	return took, hold.Release()
}

func (d *Driver) noPods(ctx context.Context, slot string) error {
	return d.check(Evaluate("old:pods", Absent, "", d.kubectl(ctx, "get", "pods", "-l",
		"app.kubernetes.io/name="+d.Run.AppLabel+","+slotLabel+"="+slot, "-o", "name")))
}
