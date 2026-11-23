// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"plasma-core/conformance/goverify/internal/cbor"
)

// §10.4 canaries: the first verification check that turns red.

func canaryEnvelope(in V) string {
	env := in.Hex("envelope")
	s, err := parseSign1(env, contentType("msg"))
	if err != nil {
		return "envelope"
	}
	known := false
	for _, k := range in.List("known_kids") {
		if strings.EqualFold(k.(string), hexs(s.Kid)) {
			known = true
		}
	}
	if !known {
		return "kid"
	}
	pk := in.Hex("pk")
	if !bytes.Equal(edKid(pk), s.Kid) || verifySign1(s, pk, domain(in.Str("bus_id"), "msg")) != nil {
		return "signature"
	}
	hv, err := cbor.Decode(s.Payload)
	if err != nil {
		return "envelope"
	}
	h, ok := hv.(*cbor.Map)
	if !ok {
		return "envelope"
	}
	if snd, _ := h.Get(cbor.Int(3)); snd != any(in.Str("owner")) {
		return "sender"
	}
	return ""
}

func canaryNote(in V) string {
	note := in.Str("note")
	if _, err := verifyNote(note, []noteKey{{name: in.Str("checkpoint_name"), pk: in.Hex("checkpoint_pk")}}); err != nil {
		return "signature"
	}
	text, _, _ := splitNote(note)
	lines := strings.Split(text, "\n")
	if len(lines) < 3 || lines[0] != "plasma-core/"+in.Str("bus_id")+"/ledger" {
		return "origin"
	}
	leaves := hexList(in.List("leaves"))
	if n, err := strconv.Atoi(lines[1]); err != nil || n != len(leaves) {
		return "size"
	}
	if lines[2] != b64.EncodeToString(mth(leaves)) {
		return "root"
	}
	return ""
}

func canaryEntries(in V) string {
	var prev *LedgerEntry
	for i, x := range in.List("entries") {
		e, err := parseLedgerEntry(mustHex(x.(string)), in.Str("bus_id"), in.Hex("ledger_pk"))
		if err != nil {
			if codeOf(err) == "bad_signature" {
				return "signature"
			}
			return "entry"
		}
		if e.I != uint64(i) {
			return "index"
		}
		if prev != nil && !bytes.Equal(e.Prev, prev.Hash) {
			return "prev"
		}
		prev = e
	}
	return ""
}

func checkCanary(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in := v.In()
			if !v.Neg() {
				return errors.New("a canary must be negative")
			}
			var red string
			switch {
			case in.Has("envelope"):
				red = canaryEnvelope(in)
			case in.Has("note"):
				red = canaryNote(in)
			case in.Has("entries"):
				red = canaryEntries(in)
			default:
				return errUnchecked("unknown canary kind")
			}
			if red == "" {
				return errors.New("canary verifies GREEN: the verifier is broken")
			}
			if red != v.Exp().Str("red") {
				return fmt.Errorf("red at %q, vector says %q", red, v.Exp().Str("red"))
			}
			return nil
		})
	}
}
