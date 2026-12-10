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
	"strings"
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

// A failed renewal is retried this often, not at the next tick. A test shortens it.
var retryEach = time.Second

// grantGone reports a refusal that says the grant no longer exists. Any other failure
// (no backend behind the Service, a timeout) leaves it in force until it expires.
func grantGone(answer string) bool {
	return strings.Contains(answer, "quiesce: session ended") ||
		strings.Contains(answer, "quiesce: another session holds the slot")
}

// Hold is a quiesce in force.
type Hold struct {
	Check   func() error // nil only before the switch deadline, with no gap and unexpired
	Held    func() error // nil while a grant is unexpired and not ended, even after a gap
	Release func() error
	// Advance asks the active slot to move the store fence to `to`, expecting `epoch`.
	Advance func(ctx context.Context, to string, epoch uint64) error
	// HandedOver is called once the row shows the advance: renewals stop, Check keeps
	// only the switch deadline and Release only unquiesces (A-167).
	HandedOver func()
}

type quiesceReply struct {
	OK      bool   `json:"ok"`
	Until   int64  `json:"until"`
	DrainMs int64  `json:"drain_ms"`
	Error   string `json:"error"`
	Epoch   uint64 `json:"epoch"`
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
		// gap and ended are sticky; renewal is the latest failure, cleared by a success.
		until := first.Until
		var gap, ended, renewal error
		grant := func() string { return fmt.Sprintf("grant on slot %s (session %s)", slot, session) }
		expired := func() error {
			return fmt.Errorf("%s expired at %d; last renewal error: %v", grant(), until, renewal)
		}
		stop, done := make(chan struct{}), make(chan struct{})
		var stopping sync.Once
		stopRenewals := func() {
			stopping.Do(func() { close(stop) })
			<-done
		}
		handed := false
		go func() {
			defer close(done)
			var retry <-chan time.Time
			for {
				select {
				case <-stop:
					return
				case <-tick:
				case <-retry:
				}
				retry = nil
				one, cancel := context.WithTimeout(kept, renewTimeout)
				r, err := assert(one)
				cancel()
				mu.Lock()
				switch {
				case err == nil:
					// Renewed only after the old grant ran out: the slot may have written.
					if gap == nil && d.Now().Unix() >= until {
						gap = expired()
					}
					until, renewal = r.Until, nil
				case grantGone(r.Error):
					ended, renewal = fmt.Errorf("the bus ended the %s: %w", grant(), err), err
				default:
					renewal = err
					retry = time.After(retryEach)
				}
				mu.Unlock()
			}
		}()
		unbroken := func() error {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case ended != nil:
				return fmt.Errorf("quiesce lost: %w", ended)
			case gap != nil:
				return fmt.Errorf("quiesce lost: %w", gap)
			case d.Now().Unix() >= until:
				return fmt.Errorf("quiesce lost: %w", expired())
			}
			return nil
		}
		check := func() error {
			if !d.Now().Before(deadline) {
				return fmt.Errorf("switch deadline passed (%s after the quiesce)", switchBy)
			}
			mu.Lock()
			fenced := handed
			mu.Unlock()
			// The held slot is fenced out of the store: its grant no longer matters.
			if fenced {
				return nil
			}
			return unbroken()
		}
		held := func() error {
			mu.Lock()
			defer mu.Unlock()
			if ended != nil {
				return ended
			}
			if d.Now().Unix() >= until {
				return expired()
			}
			return nil
		}
		var once sync.Once
		var released error
		release := func() error {
			once.Do(func() {
				stopRenewals()
				mu.Lock()
				fenced := handed
				mu.Unlock()
				if fenced {
					released = unquiesce()
					return
				}
				released = errors.Join(unbroken(), unquiesce())
			})
			return released
		}
		advance := func(ctx context.Context, to string, epoch uint64) error {
			one, cancel := context.WithTimeout(ctx, renewTimeout)
			defer cancel()
			var r quiesceReply
			rd := d.Exec(one, helper, "advance", "--slot", to, "--epoch", strconv.FormatUint(epoch, 10))
			if rd.Err != nil {
				return fmt.Errorf("advance call: %w", rd.Err)
			}
			if err := json.Unmarshal([]byte(rd.Out), &r); err != nil {
				return fmt.Errorf("advance answer not parsed: %w", err)
			}
			if !r.OK || r.Epoch != epoch+1 {
				return fmt.Errorf("advance not confirmed: %q epoch %d", r.Error, r.Epoch)
			}
			return nil
		}
		handedOver := func() {
			mu.Lock()
			handed = true
			mu.Unlock()
			stopRenewals()
		}
		return Hold{Check: check, Held: held, Release: release, Advance: advance, HandedOver: handedOver}, nil
	}
}
