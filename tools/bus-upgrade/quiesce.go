package main

// The driver's half of quiesce wire format v1 (A-139 S5). A helper program makes
// each signed call; this file keeps the session.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
)

const (
	quiesceFor   = 30 * time.Second
	reassertEach = 10 * time.Second
	// The drain runs before the first renewal, so it must end well inside the grant.
	maxDrain = quiesceFor - reassertEach
	// One hung renewal must leave room for another inside the grant.
	renewTimeout = reassertEach - time.Second
	// The server ends a session 120 s after its first quiesce. The switch is done,
	// or the flip back has started, by this long after it (order 66047623fe77).
	switchBy = 90 * time.Second
)

// Hold is a quiesce in force.
type Hold struct {
	Check   func() error // nil only before the switch deadline, with no gap and unexpired
	Held    func() error // nil while a grant is unexpired, even after a gap
	Release func() error
}

type quiesceReply struct {
	OK      bool   `json:"ok"`
	Until   int64  `json:"until"`
	DrainMs int64  `json:"drain_ms"`
	Error   string `json:"error"`
}

// helperQuiesce returns a Driver.Quiesce that calls `helper quiesce|unquiesce`.
// Anything but an ok answer means "not quiesced".
func helperQuiesce(d *Driver, helper string, tick <-chan time.Time) func(context.Context, string) (Hold, error) {
	return func(ctx context.Context, slot string) (Hold, error) {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return Hold{}, err
		}
		session := hex.EncodeToString(id)
		// A cancelled run must still be able to renew and release.
		kept := context.WithoutCancel(ctx)
		assert := func(ctx context.Context) (quiesceReply, error) {
			var r quiesceReply
			rd := d.Exec(ctx, helper, "quiesce", "--slot", slot, "--session", session,
				"--until", strconv.FormatInt(d.Now().Add(quiesceFor).Unix(), 10))
			if rd.Err != nil {
				return r, fmt.Errorf("quiesce call: %w", rd.Err)
			}
			if err := json.Unmarshal([]byte(rd.Out), &r); err != nil {
				return r, fmt.Errorf("quiesce answer not parsed: %w", err)
			}
			if !r.OK || r.Until <= d.Now().Unix() {
				return r, fmt.Errorf("not quiesced: %q until %d", r.Error, r.Until)
			}
			return r, nil
		}
		unquiesce := func() error {
			rd := d.Exec(kept, helper, "unquiesce", "--slot", slot, "--session", session)
			var r quiesceReply
			if rd.Err != nil || json.Unmarshal([]byte(rd.Out), &r) != nil || !r.OK {
				return fmt.Errorf("unquiesce not confirmed (the slot may already be released; a grant left over expires by itself): %v %q", rd.Err, r.Error)
			}
			return nil
		}
		// Taken before the call, so never later than the server's session start.
		deadline := d.Now().Add(switchBy)
		first, err := assert(ctx)
		if err != nil {
			// The call may have taken effect even when its answer was lost.
			return Hold{}, errors.Join(err, unquiesce())
		}
		// Part of the run record the applier quotes.
		d.say(fmt.Sprintf("run-record run=%s slot=%s session=%s quiesced_at=%d", d.Run.RunID, slot, session, d.Now().Unix()))
		if first.DrainMs < 0 || first.DrainMs > maxDrain.Milliseconds() {
			return Hold{}, errors.Join(fmt.Errorf("drain_ms %d out of range", first.DrainMs), unquiesce())
		}
		d.Sleep(time.Duration(first.DrainMs) * time.Millisecond)

		var mu sync.Mutex
		until, lost := first.Until, error(nil)
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case <-stop:
					return
				case <-tick:
				}
				one, cancel := context.WithTimeout(kept, renewTimeout)
				r, err := assert(one)
				cancel()
				mu.Lock()
				if err != nil {
					lost = err // sticky: a gap means the old slot may have written
				} else {
					until = r.Until
				}
				mu.Unlock()
			}
		}()
		unbroken := func() error {
			mu.Lock()
			defer mu.Unlock()
			if lost != nil {
				return fmt.Errorf("quiesce lost: %w", lost)
			}
			if d.Now().Unix() >= until {
				return errors.New("quiesce lost: expired")
			}
			return nil
		}
		check := func() error {
			if !d.Now().Before(deadline) {
				return fmt.Errorf("switch deadline passed (%s after the quiesce)", switchBy)
			}
			return unbroken()
		}
		held := func() error {
			mu.Lock()
			defer mu.Unlock()
			if d.Now().Unix() >= until {
				return fmt.Errorf("grant expired: %v", lost)
			}
			return nil
		}
		var once sync.Once
		var released error
		release := func() error {
			once.Do(func() {
				close(stop)
				<-done
				released = errors.Join(unbroken(), unquiesce())
			})
			return released
		}
		return Hold{Check: check, Held: held, Release: release}, nil
	}
}
