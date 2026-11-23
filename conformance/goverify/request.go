// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"plasma-core/conformance/goverify/internal/cbor"
)

// §7 requests: the payload (§7, §7.1 argument rules) and the bus validation order (§7.4).

var (
	subHexRE      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	checkinStatus = map[string]bool{"working": true, "idle": true, "blocked": true, "paused": true}
)

// argSpec is one op's argument rule: the exact key set and a check per key.
type argSpec struct {
	keys  []int64
	check func(f fields) error
}

func channelOK(s string) bool {
	switch {
	case s == "inbox":
		return true
	case strings.HasPrefix(s, "sub:"):
		return subHexRE.MatchString(s[4:])
	case strings.HasPrefix(s, "queue:"):
		return isID(s[6:])
	}
	return false
}

func argTstr(f fields, k int64, name string, ok func(string) bool) error {
	s, _, err := f.tstr(k, name, false)
	if err != nil {
		return err
	}
	if !ok(s) {
		return f.bad(name, "%q out of range", s)
	}
	return nil
}

func argUint(f fields, k int64, name string, lo, hi uint64) (uint64, error) {
	u, _, err := f.uint(k, name, false)
	if err != nil {
		return 0, err
	}
	if u < lo || u > hi {
		return 0, f.bad(name, "%d not in [%d, %d]", u, lo, hi)
	}
	return u, nil
}

func argBstr(f fields, k int64, name string, n int) error {
	_, err := f.bstr(k, name, n, false)
	return err
}

func argBstrLen(f fields, k int64, name string, lo, hi int) error {
	b, err := f.bstr(k, name, -1, false)
	if err != nil {
		return err
	}
	if len(b) < lo || len(b) > hi {
		return f.bad(name, "%d bytes, want %d..%d", len(b), lo, hi)
	}
	return nil
}

func lenIn(lo, hi int) func(string) bool {
	return func(s string) bool { return len(s) >= lo && len(s) <= hi }
}

const maxU = ^uint64(0)

var ops = map[string]argSpec{
	// send: the args map is the Message itself, {1: Envelope, 2: body} (§7.1). Its §5 rules
	// are step 7, not here.
	"send": {nil, nil},
	"pickup": {[]int64{1, 2, 3}, func(f fields) error {
		return first(argTstr(f, 1, "channel", channelOK), func() error { _, e := argUint(f, 2, "max", 1, 16); return e }(),
			func() error { _, e := argUint(f, 3, "wait_ms", 0, 30000); return e }())
	}},
	"ack": {[]int64{1, 2, 3}, func(f fields) error {
		return first(argTstr(f, 1, "channel", channelOK), argBstr(f, 2, "msg_id", 32),
			func() error { _, e := argUint(f, 3, "delivery", 1, maxU); return e }())
	}},
	"nack": {[]int64{1, 2, 3, 4}, func(f fields) error {
		return first(argTstr(f, 1, "channel", channelOK), argBstr(f, 2, "msg_id", 32),
			func() error { _, e := argUint(f, 3, "delivery", 1, maxU); return e }(), argTstr(f, 4, "reason", lenIn(1, 64)))
	}},
	// hold: the claimant has the entry journaled and is still processing it (v5.3, §7.1, §8.5).
	// The spec gives it the same checks as `ack`.
	"hold": {[]int64{1, 2, 3}, func(f fields) error {
		return first(argTstr(f, 1, "channel", channelOK), argBstr(f, 2, "msg_id", 32),
			func() error { _, e := argUint(f, 3, "delivery", 1, maxU); return e }())
	}},
	"txn_state": {[]int64{1}, func(f fields) error { return argBstr(f, 1, "txn", 16) }},
	"subscribe": {[]int64{1, 2}, func(f fields) error {
		return first(argTstr(f, 1, "pattern", func(s string) bool { return validPattern(s) == nil }),
			argTstr(f, 2, "mode", func(s string) bool { return s == "fanout" || s == "queue" }))
	}},
	"unsubscribe":   {[]int64{1}, func(f fields) error { return argBstr(f, 1, "sub_id", 16) }},
	"topic_put":     {[]int64{1}, func(f fields) error { return argBstr(f, 1, "entry", -1) }},
	"topic_key_put": {[]int64{1, 2}, func(f fields) error { return first(argTstr(f, 1, "topic", topicOK), argBstr(f, 2, "wrapped", -1)) }},
	"topic_key_get": {[]int64{1}, func(f fields) error { return argTstr(f, 1, "topic", topicOK) }},
	"topic_key_shred": {[]int64{1, 2}, func(f fields) error {
		return first(argTstr(f, 1, "topic", topicOK), argTstr(f, 2, "reason", lenIn(1, 64)))
	}},
	"audit_key_put":   {[]int64{1, 2}, func(f fields) error { return first(argBstr(f, 1, "akid", 16), argBstr(f, 2, "wrapped", -1)) }},
	"audit_key_get":   {[]int64{1}, func(f fields) error { return argBstr(f, 1, "akid", 16) }},
	"audit_key_shred": {[]int64{1, 2}, func(f fields) error { return first(argBstr(f, 1, "akid", 16), argTstr(f, 2, "reason", lenIn(1, 64))) }},
	"audit_key_info":  {[]int64{}, func(fields) error { return nil }},
	"checkin": {[]int64{1, 2}, func(f fields) error {
		return first(argTstr(f, 1, "status", func(s string) bool { return checkinStatus[s] }),
			argTstr(f, 2, "task_class", tokenRE.MatchString))
	}},
	"inbox_summary": {[]int64{}, func(fields) error { return nil }},
	"registry_get": {[]int64{1}, func(f fields) error {
		return argTstr(f, 1, "subject", func(s string) bool { return isID(s) || validPattern(s) == nil })
	}},
	"verify": {[]int64{1}, func(f fields) error { return argBstr(f, 1, "envelope", -1) }},
	"enrol":  {[]int64{1}, func(f fields) error { return argBstr(f, 1, "entry", -1) }},
	"admin":  {[]int64{1}, func(f fields) error { return argBstr(f, 1, "entry", -1) }},
	"ledger_get": {[]int64{1, 2}, func(f fields) error {
		from, _, err := f.uint(1, "from", false)
		if err != nil {
			return err
		}
		to, _, err := f.uint(2, "to", false)
		if err != nil {
			return err
		}
		if !(from < to && to-from <= 256) {
			return f.bad("range", "need from < to <= from + 256, got [%d, %d)", from, to)
		}
		return nil
	}},
	"checkpoint_put": {[]int64{1}, func(f fields) error {
		return argTstr(f, 1, "note", func(s string) bool { return len(s) >= 1 && len(s) <= 4096 && utf8.ValidString(s) })
	}},
}

// topicOK: a topic is named by its §12.1 routing key.
func topicOK(s string) bool { return validKey(s) == nil }

// Request is a decoded §7 request payload.
type Request struct {
	Op, Snd string
	Nonce   []byte
	Ts      int64
	Args    *cbor.Map
}

// parseRequestPayload applies the payload rules: keys exactly 1–7, v = 1, the field types.
func parseRequestPayload(payload []byte) (*Request, error) {
	v, err := cbor.Decode(payload)
	if err != nil {
		return nil, pe("bad_cbor", "request payload: %v", err)
	}
	m, ok := v.(*cbor.Map)
	if !ok {
		return nil, pe("bad_cbor", "request payload is not a map")
	}
	for _, p := range m.Pairs {
		if k, ok := p.K.(uint64); !ok || k < 1 || k > 7 {
			return nil, hbad("request: unknown key", "%s", cbor.Diag(p.K))
		}
	}
	f := fields{m, ""}
	q := &Request{}
	if v, _, err := f.uint(1, "v", false); err != nil {
		return nil, err
	} else if v != 1 {
		return nil, hbad("v", "%d, want 1", v)
	}
	if q.Op, _, err = f.tstr(2, "op", false); err != nil {
		return nil, err
	} else if _, ok := ops[q.Op]; !ok {
		return nil, hbad("op", "unknown op %q", q.Op)
	}
	if q.Snd, _, err = f.tstr(3, "snd", false); err != nil {
		return nil, err
	} else if !isID(q.Snd) {
		return nil, hbad("snd", "%q is not an id", q.Snd)
	}
	if q.Nonce, err = f.bstr(4, "nonce", 16, false); err != nil {
		return nil, err
	}
	tsv, ok := f.get(5)
	if !ok {
		return nil, hbad("ts", "missing")
	}
	if q.Ts, ok = intOf(tsv); !ok || q.Ts < 0 {
		return nil, hbad("ts", "not an int >= 0")
	}
	av, ok := f.get(6)
	if !ok {
		return nil, hbad("args", "missing")
	}
	if q.Args, ok = av.(*cbor.Map); !ok {
		return nil, hbad("args", "not a map")
	}
	if m.Has(cbor.Int(7)) {
		if err := argBstrLen(f, 7, "att", 1, 2048); err != nil {
			return nil, err
		}
	}
	return q, nil
}

// checkArgs is §7.4 step 6's decoding and range part.
func checkArgs(q *Request) error {
	spec := ops[q.Op]
	if q.Op == "send" {
		if _, err := parseMessage(cbor.MustEncode(q.Args)); err != nil {
			return hbad("send.args", "not a Message: %v", err)
		}
		return nil
	}
	f := fields{q.Args, q.Op + "."}
	if !labelSet(q.Args, spec.keys...) {
		return f.bad("args", "keys are not exactly %v", spec.keys)
	}
	return spec.check(f)
}

func checkRequestBasic(dir string, f File, r *Result) {
	var sendArgs []byte
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			bus := in.Str("bus_id")
			if err := eqHex("external_aad", domain(bus, "req"), in.Str("external_aad")); err != nil {
				return err
			}
			if v.Neg() {
				s, err := parseSign1(in.Hex("request"), contentType("req"))
				if err == nil {
					err = verifySign1(s, in.Hex("pk"), domain(bus, "req"))
				}
				var q *Request
				if err == nil {
					q, err = parseRequestPayload(s.Payload)
				}
				if err == nil {
					err = checkArgs(q)
				}
				return expectCodeField(err, ex)
			}
			pk := ex.Hex("pk")
			seed := seedFor(pk)
			if seed == nil {
				return errUnchecked("signing seed is not in the vector and pk is not an RFC 8032 test key")
			}
			payload := ex.Hex("payload")
			pv, err := cbor.Decode(payload)
			if err != nil {
				return err
			}
			if err := eqHex("payload (re-encoded)", cbor.MustEncode(pv), ex.Str("payload")); err != nil {
				return err
			}
			q, err := parseRequestPayload(payload)
			if err == nil {
				err = checkArgs(q)
			}
			if err != nil {
				return fmt.Errorf("payload fails §7: %v", err)
			}
			if q.Op != ex.Str("op") || contentType("req") != ex.Str("content_type") {
				return fmt.Errorf("op or content_type mismatch")
			}
			req, _, kid, _ := sign1(seed, bus, "req", payload)
			if err := first(eqHex("request", req, ex.Str("request")), eqHex("kid", kid, ex.Str("kid"))); err != nil {
				return err
			}
			if q.Op == "send" {
				sendArgs = cbor.MustEncode(q.Args)
			}
			return nil
		})
	}
	// req-send's note: args is the Message of envelope/basic.json msg-sealed-request.
	r.runExtra("(req-send args = envelope/basic msg-sealed-request message)", func() error {
		eb, err := loadJSON(dir + "/envelope/basic.json")
		if err != nil {
			return err
		}
		for _, v := range eb.Vectors() {
			if v.Name() == "msg-sealed-request" {
				if !bytes.Equal(sendArgs, v.Exp().Hex("message")) {
					return fmt.Errorf("req-send args differ from msg-sealed-request's message")
				}
				return nil
			}
		}
		return fmt.Errorf("msg-sealed-request not found")
	})
}

// busKey is one key of the §7.4 stub registry view.
type busKey struct {
	kid, pk, owner         string
	validFrom              int64
	retiredAt, revokedAt   int64
	hasRetired, hasRevoked bool
}

// busVerdict is the §7.4 steps 2–5 outcome.
type busVerdict struct {
	err           error
	authenticated bool
	claimed       any // the payload's snd once step 2 has passed, else nil
	security      bool
	q             *Request
}

func optNum(v V, k string) (int64, bool) {
	if v.IsNull(k) {
		return 0, false
	}
	return v.Num(k), true
}

// busValidate runs §7.4 steps 2–5 (and step 6's argument rules) as a pure function of the
// request bytes, the bus clock, the nonce store epoch and the stub registry view.
func busValidate(req []byte, bus string, now, epoch int64, view V) busVerdict {
	// Step 2: strict decoding and the §4 header rules.
	s, err := parseSign1(req, contentType("req"))
	if err != nil {
		return busVerdict{err: err}
	}
	q, err := parseRequestPayload(s.Payload)
	if err != nil {
		return busVerdict{err: err}
	}
	out := busVerdict{claimed: q.Snd, q: q}
	// Step 3: key lookup, identity status, key validity at ts.
	var key *busKey
	for _, k := range view.List("keys") {
		kv := asV(k)
		if strings.EqualFold(kv.Str("kid"), hexs(s.Kid)) {
			bk := &busKey{kid: kv.Str("kid"), pk: kv.Str("pk"), owner: kv.Str("owner"), validFrom: kv.Num("valid_from")}
			bk.retiredAt, bk.hasRetired = optNum(kv, "retired_at")
			bk.revokedAt, bk.hasRevoked = optNum(kv, "revoked_at")
			if kv.Num("alg") != -8 {
				return busVerdict{err: pe("bad_alg", "view key alg"), claimed: q.Snd}
			}
			key = bk
		}
	}
	if key == nil || key.validFrom > q.Ts {
		out.err = pe("unknown_kid", "kid not known at ts")
		return out
	}
	status := ""
	for _, id := range view.List("identities") {
		if iv := asV(id); iv.Str("id") == key.owner {
			status = iv.Str("status")
		}
	}
	switch status {
	case "active":
	case "suspended", "frozen", "revoked":
		out.err = pe("identity_"+status, "owner %s is %s", key.owner, status)
		return out
	default:
		out.err = pe("unknown_kid", "owner %s not in the view", key.owner)
		return out
	}
	// §7.4 step 3 (Q2-15, A-119 F1): a revoked kid is refused whatever the request ts says,
	// because the caller chooses ts; it is judged at the bus's now. A retired kid is judged at ts.
	if key.hasRevoked && key.revokedAt <= now {
		out.err = pe("key_revoked", "revoked at %d <= now %d", key.revokedAt, now)
		return out
	}
	if key.hasRetired && key.retiredAt <= q.Ts {
		out.err = pe("key_retired", "retired at %d <= ts %d", key.retiredAt, q.Ts)
		return out
	}
	// Step 4: signature with the req domain; snd owns the kid.
	if err := verifySign1(s, mustHex(key.pk), domain(bus, "req")); err != nil {
		out.err = err
		return out
	}
	if !bytes.Equal(edKid(mustHex(key.pk)), s.Kid) {
		out.err = pe("unknown_kid", "view pk does not hash to the kid")
		return out
	}
	if q.Snd != key.owner {
		out.err, out.security = pe("forged_sender", "snd %s, kid owned by %s", q.Snd, key.owner), true
		return out
	}
	// Step 5: authenticated from here on.
	out.authenticated = true
	if d := now - q.Ts; d > 60 || d < -60 {
		out.err = pe("stale_ts", "ts %d is %+d s from the bus clock", q.Ts, -d)
		return out
	}
	if q.Ts < epoch+60 {
		out.err = pe("store_warming", "ts %d < store_epoch %d + 60", q.Ts, epoch)
		return out
	}
	// The nonce store and attestation are not in the vectors' view (a fresh nonce, att none).
	// Step 6: argument rules (ownership and membership need state the view does not carry).
	if err := checkArgs(q); err != nil {
		out.err = err
	}
	return out
}

func checkRequestBus(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			req := in.Hex("request")
			bv := busValidate(req, in.Str("bus_id"), in.Num("now"), in.Num("store_epoch"), in.Map("view"))
			if !v.Neg() {
				if bv.err != nil {
					return fmt.Errorf("spec rule rejects (%v), vector accepts", bv.err)
				}
				h := sha256.Sum256(req)
				if !ex.Bool("ok") || bv.q.Snd != ex.Str("caller") || bv.q.Op != ex.Str("op") {
					return fmt.Errorf("caller/op/ok mismatch")
				}
				return eqHex("request_hash", h[:], ex.Str("request_hash"))
			}
			if err := expectCode(bv.err, ex.Str("error")); err != nil {
				return err
			}
			if bv.authenticated != ex.Bool("authenticated") || bv.security != ex.Bool("security") {
				return fmt.Errorf("authenticated/security: got %v/%v, vector %v/%v", bv.authenticated, bv.security,
					ex.Bool("authenticated"), ex.Bool("security"))
			}
			if want := ex["claimed"]; want != bv.claimed {
				return fmt.Errorf("claimed: got %v, vector %v", bv.claimed, want)
			}
			return nil
		})
	}
}
