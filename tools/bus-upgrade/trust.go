package main

// Gate 6 and its twin on the target (red-keep's cut review): the loaded keys
// and the admin set are read from each backend pod's /v1/info, never declared.
// A missing value refuses.

import (
	"errors"
	"fmt"
	"reflect"
)

// Trust is the public trust part of /v1/info. Fingerprints are the hex SHA-256
// of a raw Ed25519 public key.
type Trust struct {
	LedgerKey      string   `json:"ledger_key_fp"`
	CheckpointKey  string   `json:"checkpoint_key_fp"`
	WitnessKeys    []string `json:"witness_key_fps"`
	Admins         []string `json:"admin_fps"`
	AdminThreshold *int     `json:"admin_threshold"`
	AdminsSeq      *int     `json:"admins_seq"`
	AdminsHead     string   `json:"admins_head"`
}

// AdminsPin is the reviewed state of the admins chain. The info read gives only
// the head, so a longer chain cannot be shown to contain the pinned entry: the
// pin must match exactly, and a changed chain needs a new reviewed run file.
type AdminsPin struct {
	Seq  int    `json:"seq"`
	Head string `json:"head"`
}

func (t Trust) check(pin AdminsPin) error {
	switch {
	case t.LedgerKey == "" || t.CheckpointKey == "" || len(t.WitnessKeys) == 0:
		return errors.New("a loaded-key fingerprint is missing")
	case len(t.Admins) == 0 || t.AdminThreshold == nil || t.AdminsSeq == nil || t.AdminsHead == "":
		return errors.New("an admin value is missing")
	case *t.AdminThreshold < 2 || *t.AdminThreshold > len(t.Admins):
		return fmt.Errorf("threshold %d of %d admins: want at least 2 and no more than the admins", *t.AdminThreshold, len(t.Admins))
	case pin.Seq < 1 || pin.Head == "":
		return errors.New("the run file has no admins_pin")
	case *t.AdminsSeq != pin.Seq || t.AdminsHead != pin.Head:
		return fmt.Errorf("admins chain at seq %d head %s, run file pins seq %d head %s", *t.AdminsSeq, t.AdminsHead, pin.Seq, pin.Head)
	}
	return nil
}

// Upgrade is the apply check of the target: Compatible, then the same trust
// values as the live backend.
func (d *Driver) Upgrade(live, idle BackendInfo, slot string) error {
	if err := d.Compatible(live, idle, slot); err != nil {
		return err
	}
	res := Result{Name: "idle:trust", Verdict: Pass, Read: "equal to live"}
	if err := idle.Trust.check(d.Run.AdminsPin); err != nil {
		res.Verdict, res.Read = Fail, err.Error()
	} else if !reflect.DeepEqual(live.Trust, idle.Trust) {
		res.Verdict, res.Read = Fail, "keys or admin set differ from the live backend"
	}
	return d.check(res)
}
