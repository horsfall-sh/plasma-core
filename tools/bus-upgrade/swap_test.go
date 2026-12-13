package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var goodRun = fmt.Sprintf(`{"run_id":"run-1","namespace":"shadow","service":"bus","port":80,
"app_label":"bus","blue":"bus-blue","green":"bus-green","version":"2","build":"b2",
"image":"r/bus@sha256:%[1]s","replicas":1,"manifest":"m.yaml","manifest_sha256":"%[1]s","wait_s":3,"reviewers":["x"]}`, strings.Repeat("a", 64))

func TestRunFile(t *testing.T) {
	if _, sum, err := ParseRunFile([]byte(goodRun)); err != nil || len(sum) != 64 {
		t.Fatalf("good run file: %v", err)
	}
	for name, bad := range map[string]string{
		"unknown key": strings.Replace(goodRun, `"port"`, `"extra":1,"port"`, 1),
		"trailing":    goodRun + "{}",
		"two writers": strings.Replace(goodRun, `"replicas":1`, `"replicas":2`, 1),
		"collision":   strings.Replace(goodRun, `"bus-blue"`, `"bus"`, 1),
		"tag image":   strings.Replace(goodRun, "@sha256:", ":", 1),
		"no manifest": strings.Replace(goodRun, `"m.yaml"`, `""`, 1),
		"empty":       "",
	} {
		if _, _, err := ParseRunFile([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// fake answers kubectl from two slots and a selector.
type fake struct {
	selector     string
	up           map[string]bool
	version      map[string]string
	serviceBroke bool
	createRace   bool // another writer creates the slot first
	calls        []string
	fence        string // the fence row's slot
	epoch        uint64
	noAdvance    bool // every advance is refused
}

func (f *fake) exec(_ context.Context, _ string, args ...string) Read {
	line := strings.Join(args, " ")
	f.calls = append(f.calls, line)
	slotOf := func() string {
		if strings.Contains(line, "green") {
			return "green"
		}
		return "blue"
	}
	switch {
	case strings.Contains(line, "podIP"):
		return Read{Out: map[string]string{"blue": "192.0.2.1", "green": "192.0.2.2"}[slotOf()]}
	case strings.Contains(line, "get pods"):
		if f.up[slotOf()] {
			return Read{Out: "pod/p-" + slotOf() + "\n"}
		}
		return Read{}
	case strings.Contains(line, "get spinapp"):
		if f.up[slotOf()] {
			return Read{Out: "u-" + slotOf() + "/"}
		}
		return Read{}
	case strings.Contains(line, "delete spinapp"):
		f.up[slotOf()] = false
		return Read{}
	case strings.Contains(line, "create -f"):
		if f.createRace {
			f.up[slotOf()] = true
		}
		if f.up[slotOf()] {
			return Read{Err: errors.New("AlreadyExists")}
		}
		f.up[slotOf()] = true
		return Read{}
	case strings.Contains(line, "patch service"):
		f.selector = slotOf()
		return Read{}
	}
	return Read{Err: errors.New("unexpected: " + line)}
}

// get answers /v1/info at the two pod IPs and at the Service name.
func (f *fake) get(_ context.Context, url string) Read {
	f.calls = append(f.calls, url)
	var s string
	switch url {
	case "http://192.0.2.1:80/v1/info":
		s = "blue"
	case "http://192.0.2.2:80/v1/info":
		s = "green"
	case "http://bus.shadow.svc:80/v1/info":
		if f.serviceBroke && f.selector == "green" {
			return Read{Err: errors.New("503")}
		}
		s = f.selector
	default:
		return Read{Err: errors.New("unexpected: " + url)}
	}
	return Read{Out: fmt.Sprintf(`{"crate_version":%q,"wire_major":1,"bus_id":"id","slot":%q,"store_schema":3,"build":"b%s","fence_slot":%q,"fence_epoch":%d}`,
		f.version[s], s, f.version[s], f.fence, f.epoch)}
}

func driver(t *testing.T, f *fake) (*Driver, *int) {
	rf, _, err := ParseRunFile([]byte(goodRun))
	if err != nil {
		t.Fatal(err)
	}
	now, released := time.Unix(0, 0), 0
	return &Driver{Run: rf, Exec: f.exec, Get: f.get, TargetFile: "target-green", RestoreFile: "restore-blue",
		Now:   func() time.Time { return now },
		Sleep: func(d time.Duration) { now = now.Add(d) },
		Quiesce: func(context.Context, string) (Hold, error) {
			return Hold{Check: func() error { return nil },
				Held: func() error { return nil },
				Advance: func(_ context.Context, to string, epoch uint64) error {
					if f.noAdvance || to == f.fence || epoch != f.epoch {
						return errors.New("advance refused")
					}
					f.fence, f.epoch = to, epoch+1
					return nil
				},
				HandedOver: func() {},
				Release:    func() error { released++; return nil }}, nil
		}}, &released
}

func newFake(version string) *fake {
	return &fake{selector: "blue", fence: "blue", epoch: 1, up: map[string]bool{"blue": true},
		version: map[string]string{"blue": "1", "green": version}}
}

func TestSwap(t *testing.T) {
	f := newFake("2")
	d, released := driver(t, f)
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err != nil {
		t.Fatal(err)
	}
	if f.selector != "green" || f.up["blue"] || !f.up["green"] || *released != 1 {
		t.Fatalf("after swap: %+v released=%d", f, *released)
	}
}

func TestSwapWrongVersionDoesNotFlip(t *testing.T) {
	f := newFake("9")
	d, _ := driver(t, f)
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err == nil {
		t.Fatal("want error")
	}
	if f.selector != "blue" {
		t.Fatal("traffic moved")
	}
}

func TestSwapFlipsBackWhenServiceDoesNotAnswer(t *testing.T) {
	f := newFake("2")
	f.serviceBroke = true
	d, released := driver(t, f)
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err == nil {
		t.Fatal("want error")
	}
	if f.selector != "blue" || !f.up["blue"] || f.up["green"] || *released != 1 {
		t.Fatalf("after failed swap: %+v released=%d", f, *released)
	}
}

func TestSwapInjectedFailureAfterOldGoneFlipsBack(t *testing.T) {
	f := newFake("2")
	d, released := driver(t, f)
	d.FailAfterOldGone = true
	_, err := d.Swap(context.Background(), "blue", d.Compatible)
	if err == nil || !strings.Contains(err.Error(), "FLIPPED BACK") || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("want an injected flip back, got %v", err)
	}
	if f.selector != "blue" || !f.up["blue"] || f.up["green"] || *released != 1 {
		t.Fatalf("after injected failure: %+v released=%d", f, *released)
	}
}

func TestInjectRefusedOutsideShadowApply(t *testing.T) {
	for _, args := range [][]string{
		{"apply", "run.json", "records", "--fail-after-old-gone"},
		{"rollback", "run.json", "records", "--shadow", "--fail-after-old-gone"},
	} {
		if err := run(context.Background(), args); err == nil || !strings.Contains(err.Error(), "only for apply --shadow") {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

func TestSwapNeedsQuiesce(t *testing.T) {
	f := newFake("2")
	d, _ := driver(t, f)
	d.Quiesce = nil
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err == nil || len(f.calls) != 0 {
		t.Fatalf("want a refusal before any call, got %v after %d", err, len(f.calls))
	}
}

// failPatch makes every call containing want fail without taking effect.
func failPatch(d *Driver, want string) {
	inner := d.Exec
	d.Exec = func(ctx context.Context, name string, args ...string) Read {
		if strings.Contains(strings.Join(args, " "), want) {
			return Read{Err: errors.New("403")}
		}
		return inner(ctx, name, args...)
	}
}

func TestSwapOldSlotNotStoppedFlipsBack(t *testing.T) {
	f := newFake("2")
	d, released := driver(t, f)
	failPatch(d, "delete spinapp "+d.Run.App("blue"))
	_, err := d.Swap(context.Background(), "blue", d.Compatible)
	if err == nil || !strings.Contains(err.Error(), "FLIPPED BACK") {
		t.Fatalf("err=%v", err)
	}
	if f.selector != "blue" || !f.up["blue"] || f.up["green"] || *released != 1 {
		t.Fatalf("after flip back: %+v released=%d", f, *released)
	}
}

// The grant is lost while the new slot will not stop: the tool says so and exits.
func TestSwapNewSlotNotStoppedStaysQuiesced(t *testing.T) {
	f := newFake("2")
	f.noAdvance = true
	d, released := driver(t, f)
	failPatch(d, "delete spinapp "+d.Run.App("green"))
	said := ""
	d.Say = func(s string) { said += s }
	quiesce := d.Quiesce
	d.Quiesce = func(ctx context.Context, slot string) (Hold, error) {
		h, err := quiesce(ctx, slot)
		polls := 0
		h.Held = func() error {
			if polls++; polls > 8 {
				return errors.New("refused")
			}
			return nil
		}
		return h, err
	}
	_, err := d.Swap(context.Background(), "blue", d.Compatible)
	if err == nil || !strings.Contains(err.Error(), "QUIESCE LOST") || *released != 0 {
		t.Fatalf("released=%d err=%v", *released, err)
	}
	if !strings.Contains(said, "STILL RUNNING") {
		t.Fatalf("said %q", said)
	}
}

// The grant ends inside the first wait for the new slot: no waiting out wait_s.
func TestSwapGrantEndsBeforeWaitDeadline(t *testing.T) {
	f := newFake("2")
	f.noAdvance = true
	d, released := driver(t, f)
	d.Run.WaitS = 600
	failPatch(d, "delete spinapp "+d.Run.App("green"))
	said, lapsed := "", false
	d.Say = func(s string) { said += s }
	quiesce, sleep := d.Quiesce, d.Sleep
	var slept time.Duration
	d.Sleep = func(n time.Duration) { slept += n; sleep(n) }
	d.Quiesce = func(ctx context.Context, slot string) (Hold, error) {
		h, err := quiesce(ctx, slot)
		h.Held = func() error {
			// Ends 5 s into the wait for the new slot to stop.
			if slept > 5*time.Second {
				lapsed = true
				return errors.New("session ended")
			}
			return nil
		}
		return h, err
	}
	_, err := d.Swap(context.Background(), "blue", d.Compatible)
	if err == nil || !strings.Contains(err.Error(), "QUIESCE LOST") || !lapsed || *released != 0 {
		t.Fatalf("released=%d err=%v", *released, err)
	}
	if said != "" || slept > 20*time.Second {
		t.Fatalf("slept %v, said %q", slept, said)
	}
}

// The new slot stops late: the tool waits, then finishes the flip back.
func TestSwapStuckThenGoneFinishesFlipBack(t *testing.T) {
	f := newFake("2")
	f.noAdvance = true
	d, released := driver(t, f)
	d.Say = func(string) {}
	stop := "delete spinapp " + d.Run.App("green")
	start := "create -f restore-blue"
	inner, failures, startedEarly := d.Exec, 10, false
	d.Exec = func(ctx context.Context, name string, args ...string) Read {
		line := strings.Join(args, " ")
		if strings.Contains(line, stop) && failures > 0 {
			failures--
			return Read{Err: errors.New("403")}
		}
		if strings.Contains(line, start) && f.up["green"] {
			startedEarly = true
		}
		return inner(ctx, name, args...)
	}
	_, err := d.Swap(context.Background(), "blue", d.Compatible)
	if err == nil || !strings.Contains(err.Error(), "FLIPPED BACK") {
		t.Fatalf("err=%v", err)
	}
	if startedEarly || f.up["green"] || !f.up["blue"] || *released != 1 {
		t.Fatalf("early=%v %+v released=%d", startedEarly, f, *released)
	}
}

func TestRollbackChecksTheTarget(t *testing.T) {
	d, _ := driver(t, newFake("2"))
	wire, schema, slot, other, two, one, seq := 1, 3, "blue", 4, 2, 1, 1
	live := BackendInfo{BusID: "id", WireMajor: &wire, StoreSchema: &schema, Slot: &slot,
		Trust: Trust{LedgerKey: "l", CheckpointKey: "c", WitnessKeys: []string{"w"},
			Admins: []string{"a", "b", "c", "d"}, AdminThreshold: &two, AdminsSeq: &seq, AdminsHead: "h"}}
	if err := d.Return(live, live, "blue"); err != nil {
		t.Fatalf("same backend: %v", err)
	}
	for name, change := range map[string]func(*BackendInfo){
		"bus_id":       func(b *BackendInfo) { b.BusID = "elsewhere" },
		"wire_major":   func(b *BackendInfo) { b.WireMajor = &other },
		"store_schema": func(b *BackendInfo) { b.StoreSchema = &other },
		"trust":        func(b *BackendInfo) { b.AdminThreshold = &other },
	} {
		back := live
		change(&back)
		if err := d.Return(live, back, "blue"); err == nil {
			t.Errorf("%s differs: accepted", name)
		}
	}
	// Equal on both sides is not enough: absent or weak values are refused.
	for name, trust := range map[string]Trust{
		"empty":       {},
		"threshold 1": func() Trust { w := live.Trust; w.AdminThreshold = &one; return w }(),
	} {
		weak := live
		weak.Trust = trust
		if err := d.Return(weak, weak, "blue"); err == nil {
			t.Errorf("both %s: accepted", name)
		}
	}
}

// The old slot is already deleted when the flip back starts: it is created again, and
// the fence goes back to it before the new slot is deleted.
func TestSwapFlipBackRecreatesDeletedSlot(t *testing.T) {
	f := newFake("2")
	d, released := driver(t, f)
	d.FailAfterOldGone = true
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err == nil {
		t.Fatal("want error")
	}
	calls := strings.Join(f.calls, "\n")
	again, gone := strings.Index(calls, "create -f restore-blue"), strings.Index(calls, "delete spinapp bus-green")
	if again < 0 || gone < 0 || again > gone {
		t.Fatalf("blue not re-created before green was deleted: %q", f.calls)
	}
	if f.fence != "blue" || f.epoch != 3 || f.selector != "blue" || f.up["green"] || *released != 1 {
		t.Fatalf("after flip back: %+v released=%d", f, *released)
	}
}

func TestSwapRefusesUnarmedFence(t *testing.T) {
	f := newFake("2")
	f.fence = "green"
	d, _ := driver(t, f)
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err == nil {
		t.Fatal("want error")
	}
	if calls := strings.Join(f.calls, "\n"); strings.Contains(calls, "create -f") {
		t.Fatalf("changed: %q", f.calls)
	}
}

// The advance takes effect but its answer is lost: the row decides, and the switch goes on.
func TestSwapLostAdvanceAnswerFollowsTheRow(t *testing.T) {
	f := newFake("2")
	d, _ := driver(t, f)
	quiesce := d.Quiesce
	d.Quiesce = func(ctx context.Context, slot string) (Hold, error) {
		h, err := quiesce(ctx, slot)
		advance := h.Advance
		h.Advance = func(ctx context.Context, to string, epoch uint64) error {
			return errors.Join(advance(ctx, to, epoch), errors.New("timeout"))
		}
		return h, err
	}
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err != nil {
		t.Fatal(err)
	}
	if f.fence != "green" || f.selector != "green" {
		t.Fatalf("%+v", f)
	}
}

// The fence cannot be handed back: the route stays with the row and nothing is deleted.
func TestSwapNoHandBackKeepsTheNewSlot(t *testing.T) {
	f := newFake("2")
	f.serviceBroke = true
	d, _ := driver(t, f)
	quiesce := d.Quiesce
	d.Quiesce = func(ctx context.Context, slot string) (Hold, error) {
		h, err := quiesce(ctx, slot)
		handed := h.HandedOver
		h.HandedOver = func() { f.noAdvance = true; handed() }
		return h, err
	}
	_, err := d.Swap(context.Background(), "blue", d.Compatible)
	if err == nil || !strings.Contains(err.Error(), "NEEDS A PERSON") {
		t.Fatalf("err=%v", err)
	}
	if f.fence != "green" || f.selector != "green" || !f.up["green"] {
		t.Fatalf("%+v", f)
	}
}

// A new slot that cannot hand back: the driver store token moves the fence instead.
func TestSwapDeadNewSlotFlipsBackByStoreToken(t *testing.T) {
	f := newFake("2")
	f.serviceBroke = true
	d, _ := driver(t, f)
	quiesce := d.Quiesce
	d.Quiesce = func(ctx context.Context, slot string) (Hold, error) {
		h, err := quiesce(ctx, slot)
		handed := h.HandedOver
		h.HandedOver = func() { f.noAdvance = true; handed() }
		return h, err
	}
	used := 0
	d.StoreFlipback = func(_ context.Context, to string, epoch uint64) error {
		used++
		if to == f.fence || epoch != f.epoch {
			return errors.New("flipback refused")
		}
		f.fence, f.epoch = to, epoch+1
		return nil
	}
	_, err := d.Swap(context.Background(), "blue", d.Compatible)
	if err == nil || strings.Contains(err.Error(), "NEEDS A PERSON") {
		t.Fatalf("err=%v", err)
	}
	if used != 1 || f.fence != "blue" || f.up["green"] || !f.up["blue"] {
		t.Fatalf("used=%d %+v", used, f)
	}
}

// An idle slot this run did not create is neither used nor deleted.
func TestSwapRefusesPresentIdleSlot(t *testing.T) {
	f := newFake("2")
	f.up["green"] = true
	d, _ := driver(t, f)
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err == nil {
		t.Fatal("want error")
	}
	calls := strings.Join(f.calls, "\n")
	if strings.Contains(calls, "delete spinapp") || strings.Contains(calls, "create -f") {
		t.Fatalf("changed: %q", f.calls)
	}
}

func TestSwapKeepsASlotItDidNotCreate(t *testing.T) {
	f := newFake("2")
	f.createRace = true
	d, _ := driver(t, f)
	if _, err := d.Swap(context.Background(), "blue", d.Compatible); err == nil {
		t.Fatal("want error")
	}
	if calls := strings.Join(f.calls, "\n"); strings.Contains(calls, "delete spinapp") {
		t.Fatalf("deleted: %q", f.calls)
	}
}

func TestRevisionTakesNoArguments(t *testing.T) {
	for _, args := range [][]string{{"revision", "x"}, {"revision", "--go=abc"}, {"revision", "a", "b"}} {
		if err := run(context.Background(), args); err == nil || !strings.Contains(err.Error(), "revision takes no arguments") {
			t.Errorf("%v: want the no-arguments refusal, got %v", args, err)
		}
	}
}
