// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"plasma-core/conformance/goverify/internal/cbor"
)

var (
	idRE         = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	codeRE       = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	kidLbRE      = regexp.MustCompile(`^kid-[0-9a-f]{28}$`)
	ledgerEvents = map[string]bool{"send": true, "deliver": true, "ack": true, "nack": true, "lease_expired": true,
		"dead": true, "hold": true, "failover": true, "deny": true, "deny_summary": true, "security": true, "registry": true,
		"checkin": true, "checkpoint": true}
)

func isID(s string) bool { return idRE.MatchString(s) }

// field helpers over a decoded payload map; each failure is bad_header naming the field.
type fields struct {
	m      *cbor.Map
	prefix string
}

func (f fields) bad(name, format string, a ...any) error {
	return &perr{"bad_header", f.prefix + name + ": " + fmt.Sprintf(format, a...)}
}
func (f fields) get(k int64) (any, bool) { return f.m.Get(cbor.Int(k)) }

func (f fields) uint(k int64, name string, nullable bool) (uint64, bool, error) {
	v, ok := f.get(k)
	if !ok {
		return 0, false, f.bad(name, "missing")
	}
	if v == nil && nullable {
		return 0, false, nil
	}
	u, ok := v.(uint64)
	if !ok {
		return 0, false, f.bad(name, "not a uint")
	}
	return u, true, nil
}

func (f fields) bstr(k int64, name string, n int, nullable bool) ([]byte, error) {
	v, ok := f.get(k)
	if !ok {
		return nil, f.bad(name, "missing")
	}
	if v == nil && nullable {
		return nil, nil
	}
	b, ok := v.([]byte)
	if !ok || (n >= 0 && len(b) != n) {
		return nil, f.bad(name, "not a bstr(%d)", n)
	}
	return b, nil
}

func (f fields) tstr(k int64, name string, nullable bool) (string, bool, error) {
	v, ok := f.get(k)
	if !ok {
		return "", false, f.bad(name, "missing")
	}
	if v == nil && nullable {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, f.bad(name, "not a tstr")
	}
	return s, true, nil
}

// LedgerEntry is a validated §10.1 entry.
type LedgerEntry struct {
	Bytes, Hash []byte
	I           uint64
	Prev        []byte
	Ev, Actor   string
	Ref         []byte
	Claimed     string
	HasClaimed  bool
	Count       uint64
	HasCount    bool
	Labels      []string
	Outcome     string
}

// parseLedgerEntry verifies the ledger key's COSE_Sign1 and the §10.1 field rules.
func parseLedgerEntry(b []byte, busID string, ledgerPK []byte) (*LedgerEntry, error) {
	s, err := parseSign1(b, contentType("ledger"))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(s.Kid, edKid(ledgerPK)) {
		return nil, pe("unknown_kid", "entry kid is not the ledger key's")
	}
	if err := verifySign1(s, ledgerPK, domain(busID, "ledger")); err != nil {
		return nil, err
	}
	pv, err := cbor.Decode(s.Payload)
	if err != nil {
		return nil, pe("bad_cbor", "entry payload: %v", err)
	}
	m, ok := pv.(*cbor.Map)
	if !ok {
		return nil, pe("bad_cbor", "entry payload is not a map")
	}
	f := fields{m, "ledger: "}
	for _, p := range m.Pairs {
		k, ok := p.K.(uint64)
		if !ok || k < 1 || k > 18 {
			return nil, f.bad("key", "unknown key %s", cbor.Diag(p.K))
		}
	}
	e := &LedgerEntry{Bytes: b}
	h := sha256.Sum256(b)
	e.Hash = h[:]
	if v, _, err := f.uint(1, "v", false); err != nil {
		return nil, err
	} else if v != 1 {
		return nil, f.bad("v", "not 1")
	}
	if e.I, _, err = f.uint(2, "i", false); err != nil {
		return nil, err
	}
	if e.Prev, err = f.bstr(3, "prev", 32, false); err != nil {
		return nil, err
	}
	if e.I == 0 && !bytes.Equal(e.Prev, make([]byte, 32)) {
		return nil, f.bad("prev", "entry 0 must have an all-zero prev")
	}
	if ts, ok := f.get(4); !ok {
		return nil, f.bad("ts", "missing")
	} else if _, isU := ts.(uint64); !isU {
		if _, isN := ts.(cbor.Neg); !isN {
			return nil, f.bad("ts", "not an int")
		}
	}
	if e.Ev, _, err = f.tstr(5, "ev", false); err != nil {
		return nil, err
	}
	if !ledgerEvents[e.Ev] {
		return nil, f.bad("ev", "unknown event %q", e.Ev)
	}
	if e.Actor, _, err = f.tstr(6, "actor", false); err != nil {
		return nil, err
	}
	if e.Actor != "unauthenticated" && !isID(e.Actor) {
		return nil, f.bad("actor", "%q is neither an id nor unauthenticated", e.Actor)
	}
	if peer, ok, err := f.tstr(7, "peer", true); err != nil {
		return nil, err
	} else if ok {
		if !(strings.HasPrefix(peer, "inbox:") && isID(peer[6:])) && !(strings.HasPrefix(peer, "topic:") && validKey(peer[6:]) == nil) {
			return nil, f.bad("peer", "%q is not inbox:<id> or topic:<key>", peer)
		}
	}
	if _, err := f.bstr(8, "txn", 16, true); err != nil {
		return nil, err
	}
	if _, _, err := f.uint(9, "step", true); err != nil {
		return nil, err
	}
	if _, _, err := f.uint(10, "seq", true); err != nil {
		return nil, err
	}
	if _, err := f.bstr(11, "msg", 32, true); err != nil {
		return nil, err
	}
	if _, err := f.bstr(12, "bh", 32, true); err != nil {
		return nil, err
	}
	if _, _, err := f.uint(13, "blen", true); err != nil {
		return nil, err
	}
	if e.Outcome, _, err = f.tstr(14, "outcome", false); err != nil {
		return nil, err
	} else if e.Outcome != "ok" && e.Outcome != "bootstrap" && !codeRE.MatchString(e.Outcome) {
		return nil, f.bad("outcome", "%q is not ok, bootstrap or an error code", e.Outcome)
	}
	lv, ok := f.get(15)
	la, isArr := lv.([]any)
	if !ok || !isArr {
		return nil, f.bad("labels", "not an array")
	}
	if len(la) > 8 {
		return nil, f.bad("labels", "%d labels, at most 8", len(la))
	}
	for _, l := range la {
		s, ok := l.(string)
		if !ok || len(s) > 32 {
			return nil, f.bad("labels", "label is not a tstr of at most 32 bytes")
		}
		e.Labels = append(e.Labels, s)
	}
	if e.Ref, err = f.bstr(16, "ref", 32, true); err != nil {
		return nil, err
	}
	if e.Claimed, e.HasClaimed, err = f.tstr(17, "claimed", true); err != nil {
		return nil, err
	}
	if e.HasClaimed && !((e.Ev == "deny_summary" || e.Ev == "security") && e.Actor == "unauthenticated") {
		return nil, f.bad("claimed", "claimed only on deny_summary/security with actor = unauthenticated")
	}
	if e.Count, e.HasCount, err = f.uint(18, "count", true); err != nil {
		return nil, err
	}
	if e.HasCount && e.Ev != "deny_summary" && e.Ev != "checkpoint" {
		return nil, f.bad("count", "count is for deny_summary and checkpoint only")
	}
	// Label shape rules on deny_summary and on security with an unauthenticated actor.
	if e.Ev == "deny_summary" || (e.Ev == "security" && e.Actor == "unauthenticated") {
		kids, capped, uncounted := 0, false, false
		for _, l := range e.Labels {
			switch {
			case strings.HasPrefix(l, "kid-"):
				if !kidLbRE.MatchString(l) {
					return nil, f.bad("labels", "kid- label is not 28 lowercase hex digits")
				}
				kids++
			case l == "capped":
				capped = true
			case l == "uncounted":
				uncounted = true
			}
		}
		if kids > 1 {
			return nil, f.bad("labels", "more than one kid- label")
		}
		if capped && uncounted {
			return nil, f.bad("labels", "both capped and uncounted")
		}
		if (capped || uncounted) && (e.HasClaimed || kids > 0) {
			return nil, f.bad("labels", "a capped/uncounted summary carries no claimed and no kid- label")
		}
	}
	// §10.1 The bootstrap entry (F-215 cond 6): outcome bootstrap only at index 0, as a security
	// entry by unauthenticated, no labels, every optional field but ref null; else bad_header.
	if e.Outcome == "bootstrap" {
		switch {
		case e.I != 0:
			return nil, f.bad("bootstrap", "outcome bootstrap at index %d, valid only at 0", e.I)
		case e.Ev != "security" || e.Actor != "unauthenticated":
			return nil, f.bad("bootstrap", "a bootstrap entry is security by unauthenticated")
		case len(e.Labels) != 0:
			return nil, f.bad("bootstrap", "a bootstrap entry carries no labels")
		case e.Ref == nil:
			return nil, f.bad("bootstrap", "a bootstrap entry names its anchor in ref")
		}
		for _, k := range []int64{7, 8, 9, 10, 11, 12, 13, 17, 18} {
			if v, _ := f.get(k); v != nil {
				return nil, f.bad("bootstrap", "field %d is not null", k)
			}
		}
	}
	return e, nil
}

// bootstrapAnchor is the ref of entry 0 (§10.1, F-215 cond 6).
func bootstrapAnchor(hs [][]byte) []byte {
	h := sha256.New()
	h.Write([]byte("plasma-core f215 bootstrap anchor v1"))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(hs)))
	h.Write(n[:])
	for _, x := range hs {
		h.Write(x)
	}
	return h.Sum(nil)
}

// expectCodeField compares the verdict and, when the vector names one, the field.
func expectCodeField(err error, ex V) error {
	if e := expectCode(err, ex.Str("error")); e != nil {
		return e
	}
	if ex.Has("field") && ex.Str("field") != "" {
		var p *perr
		if errors.As(err, &p) && !strings.HasPrefix(p.Why, ex.Str("field")+":") && p.Why != ex.Str("field") {
			return fmt.Errorf("right code, wrong field: got %q, vector names %q", p.Why, ex.Str("field"))
		}
	}
	return nil
}

func checkEntries(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			bus, lpk := in.Str("bus_id"), in.Hex("ledger_pk")
			if v.Neg() {
				_, err := parseLedgerEntry(in.Hex("entry"), bus, lpk)
				return expectCodeField(err, ex)
			}
			if in.Has("entry") { // a single entry with derived facts
				e, err := parseLedgerEntry(in.Hex("entry"), bus, lpk)
				if err != nil {
					return err
				}
				if in.Has("bootstrap_hashes") || ex.Has("ev") || ex.Has("i") {
					return checkOneEntry(e, in, ex)
				}
				kid := in.Hex("claimed_kid")
				lbl := "kid-" + hexs(kid)[:28]
				if len(e.Labels) != 1 || e.Labels[0] != lbl || lbl != ex.Str("label") || hexs(kid)[:28] != ex.Str("claimed_kid") {
					return fmt.Errorf("labels %v, want [%s]", e.Labels, ex.Str("label"))
				}
				if e.Claimed != ex.Str("claimed") || e.Count != uint64(ex.Num("count")) || e.Actor != "unauthenticated" {
					return fmt.Errorf("claimed/count/actor differ")
				}
				return nil
			}
			if err := eqHex("ledger_kid", edKid(lpk), in.Str("ledger_kid")); err != nil {
				return err
			}
			var leaves [][]byte
			var hashes [][]byte
			var es []*LedgerEntry
			for i, x := range in.List("entries") {
				e, err := parseLedgerEntry(mustHex(x.(string)), bus, lpk)
				if err != nil {
					return fmt.Errorf("entry %d: %v", i, err)
				}
				if e.I != uint64(i) {
					return fmt.Errorf("entry %d has i = %d", i, e.I)
				}
				if i > 0 && !bytes.Equal(e.Prev, es[i-1].Hash) {
					return fmt.Errorf("entry %d: prev does not link", i)
				}
				es = append(es, e)
				leaves = append(leaves, e.Bytes)
				hashes = append(hashes, e.Hash)
			}
			if err := eqHexList("entry_hashes", hashes, ex.List("entry_hashes")); err != nil {
				return err
			}
			root := mth(leaves)
			if err := eqHex("root", root, ex.Str("root")); err != nil {
				return err
			}
			// ack's ref is the SHA-256 of the kept request.
			req := sha256.Sum256(in.Hex("request"))
			ackOK := false
			for _, e := range es {
				if e.Ev == "ack" {
					ackOK = bytes.Equal(e.Ref, req[:])
				}
			}
			if ackOK != ex.Bool("ack_ref_is_request_hash") {
				return fmt.Errorf("ack ref is request hash: %v, vector says %v", ackOK, ex.Bool("ack_ref_is_request_hash"))
			}
			// The note: origin, size, root, ts, head; signed by the checkpoint key.
			note := ex.Str("note")
			text, _, err := splitNote(note)
			if err != nil {
				return err
			}
			lines := strings.Split(text, "\n")
			if len(lines) < 4 || !strings.HasPrefix(lines[3], "ts ") {
				return errors.New("note has no ts extension")
			}
			if _, err := strconv.ParseUint(lines[3][3:], 10, 64); err != nil {
				return errors.New("note ts is not a number")
			}
			want := checkpointText("plasma-core/"+bus+"/ledger", uint64(len(es)), root,
				[]string{lines[3], "head " + b64.EncodeToString(es[len(es)-1].Hash)})
			if text != want {
				return fmt.Errorf("note text: got %q want %q", text, want)
			}
			if _, err := verifyNote(note, []noteKey{{name: in.Str("checkpoint_name"), pk: in.Hex("checkpoint_pk")}}); err != nil {
				return err
			}
			return nil
		})
	}
}

// checkOneEntry holds a single entry to the facts its vector names: the F-215 bootstrap anchor
// (ref over bootstrap_hashes) and the recovered entries (ev, actor, claimed, labels, outcome).
func checkOneEntry(e *LedgerEntry, in, ex V) error {
	if ex.Has("i") && e.I != uint64(ex.Num("i")) {
		return fmt.Errorf("i = %d, vector says %d", e.I, ex.Num("i"))
	}
	if in.Has("bootstrap_hashes") {
		var hs [][]byte
		for _, x := range in.List("bootstrap_hashes") {
			hs = append(hs, mustHex(x.(string)))
		}
		if e.Outcome != "bootstrap" {
			return fmt.Errorf("outcome %q, want bootstrap", e.Outcome)
		}
		if err := eqHex("ref (computed anchor)", bootstrapAnchor(hs), ex.Str("ref")); err != nil {
			return err
		}
	}
	if err := eqHex("ref", e.Ref, ex.Str("ref")); err != nil {
		return err
	}
	if ex.Has("ev") && e.Ev != ex.Str("ev") {
		return fmt.Errorf("ev %q, vector says %q", e.Ev, ex.Str("ev"))
	}
	if ex.Has("actor") && e.Actor != ex.Str("actor") {
		return fmt.Errorf("actor %q, vector says %q", e.Actor, ex.Str("actor"))
	}
	if ex.Has("outcome") && e.Outcome != ex.Str("outcome") {
		return fmt.Errorf("outcome %q, vector says %q", e.Outcome, ex.Str("outcome"))
	}
	if ex.Has("claimed") {
		c, isNull := ex["claimed"], ex["claimed"] == nil
		if isNull != !e.HasClaimed || (!isNull && c != e.Claimed) {
			return fmt.Errorf("claimed %q (present %v), vector says %v", e.Claimed, e.HasClaimed, c)
		}
	}
	if ex.Has("labels") {
		want := ex.List("labels")
		if len(want) != len(e.Labels) {
			return fmt.Errorf("labels %v, vector says %v", e.Labels, want)
		}
		for i, w := range want {
			if e.Labels[i] != w {
				return fmt.Errorf("labels %v, vector says %v", e.Labels, want)
			}
		}
	}
	return nil
}
