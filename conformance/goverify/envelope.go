// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"plasma-core/conformance/goverify/internal/cbor"
	"plasma-core/conformance/goverify/internal/wcrypto"
)

// §5 envelopes: the Message wrapper, the header field rules (§5.1), the body checks (§5.2),
// msg_id (§5.3) and the limits (§5.4).

const (
	maxEnvelope = 4096
	maxBody     = 262144
)

var (
	tokenRE   = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	headerTyp = map[string]bool{"msg": true, "pub": true, "ctl": true}
	kinds     = map[string]bool{"request": true, "reply": true, "fyi": true, "urgent": true, "handoff": true,
		"notice": true, "receipt": true}
)

// Header is a validated §5.1 header.
type Header struct {
	Typ, Snd, Rcp, Kind string
	Txn, Nonce, Bh, Psh []byte
	Step, Seq, Blen     uint64
	Ts                  int64
	Enc, Tpc            *cbor.Map
}

// hbad is a header rejection naming the vector's field (the Why starts with "<field>:").
func hbad(field, format string, a ...any) error {
	return &perr{"bad_header", field + ": " + fmt.Sprintf(format, a...)}
}

func intOf(v any) (int64, bool) {
	switch x := v.(type) {
	case uint64:
		if x <= 1<<62 {
			return int64(x), true
		}
	case cbor.Neg:
		if x <= 1<<62 {
			return -1 - int64(x), true
		}
	}
	return 0, false
}

// validRcp applies the §5.1 rcp rule for a typ.
func validRcp(typ, rcp string) bool {
	switch {
	case strings.HasPrefix(rcp, "inbox:"):
		return (typ == "msg" || typ == "ctl") && isID(rcp[len("inbox:"):])
	case strings.HasPrefix(rcp, "topic:"):
		return (typ == "pub" || typ == "ctl") && validKey(rcp[len("topic:"):]) == nil
	}
	return false
}

// parseHeader decodes the COSE payload strictly and applies every §5.1 field rule.
func parseHeader(payload []byte) (*Header, error) {
	v, err := cbor.Decode(payload)
	if err != nil {
		return nil, pe("bad_cbor", "header: %v", err)
	}
	m, ok := v.(*cbor.Map)
	if !ok {
		return nil, pe("bad_cbor", "header is not a map")
	}
	for _, p := range m.Pairs {
		if k, ok := p.K.(uint64); !ok || k < 1 || k > 22 {
			return nil, hbad("unknown key", "%s", cbor.Diag(p.K))
		}
	}
	f := fields{m, ""}
	h := &Header{}
	if v, _, err := f.uint(1, "v", false); err != nil {
		return nil, err
	} else if v != 1 {
		return nil, hbad("v", "%d, want 1", v)
	}
	if h.Typ, _, err = f.tstr(2, "typ", false); err != nil {
		return nil, err
	} else if !headerTyp[h.Typ] {
		return nil, hbad("typ", "%q", h.Typ)
	}
	if h.Snd, _, err = f.tstr(3, "snd", false); err != nil {
		return nil, err
	} else if !isID(h.Snd) {
		return nil, hbad("snd", "%q is not an id", h.Snd)
	}
	if h.Rcp, _, err = f.tstr(4, "rcp", false); err != nil {
		return nil, err
	} else if !validRcp(h.Typ, h.Rcp) {
		return nil, hbad("rcp", "%q not allowed for typ %s", h.Rcp, h.Typ)
	}
	if h.Txn, err = f.bstr(5, "txn", 16, false); err != nil {
		return nil, err
	}
	if h.Step, _, err = f.uint(6, "step", false); err != nil {
		return nil, err
	} else if h.Step < 1 {
		return nil, hbad("step", "0")
	}
	if h.Seq, _, err = f.uint(7, "seq", false); err != nil {
		return nil, err
	} else if h.Seq < 1 || h.Seq > h.Step {
		return nil, hbad("seq", "%d not in [1, step=%d]", h.Seq, h.Step)
	}
	if h.Nonce, err = f.bstr(8, "nonce", 16, false); err != nil {
		return nil, err
	}
	tsv, ok := f.get(9)
	if !ok {
		return nil, hbad("ts", "missing")
	}
	if h.Ts, ok = intOf(tsv); !ok || h.Ts < 0 {
		return nil, hbad("ts", "not an int >= 0")
	}
	if h.Kind, _, err = f.tstr(10, "kind", false); err != nil {
		return nil, err
	} else if !kinds[h.Kind] {
		return nil, hbad("kind", "%q", h.Kind)
	}
	if m.Has(cbor.Int(11)) {
		if c, _, err := f.tstr(11, "class", false); err != nil {
			return nil, err
		} else if !tokenRE.MatchString(c) {
			return nil, hbad("class", "%q is not a token", c)
		}
	}
	if h.Bh, err = f.bstr(12, "bh", 32, false); err != nil {
		return nil, err
	}
	if h.Blen, _, err = f.uint(13, "blen", false); err != nil {
		return nil, err
	}
	if h.Blen > maxBody {
		return nil, pe("body_too_large", "blen: %d > %d", h.Blen, maxBody)
	}
	if bytes.Equal(h.Bh, make([]byte, 32)) != (h.Blen == 0) {
		return nil, hbad("bh", "all-zero exactly when blen = 0")
	}
	if h.Typ == "msg" && h.Blen < 16 {
		return nil, hbad("blen", "a msg body is at least 16 bytes")
	}
	if h.Psh, err = f.bstr(14, "psh", 32, true); err != nil {
		return nil, err
	} else if (h.Psh == nil) != (h.Step == 1) {
		return nil, hbad("psh", "null exactly when step = 1")
	}
	// enc (§5.1, §6.2, §6.4)
	ev, ok := f.get(15)
	if !ok {
		return nil, hbad("enc", "missing")
	}
	if h.Typ != "msg" {
		if ev != nil {
			return nil, hbad("enc", "must be null for typ %s", h.Typ)
		}
	} else {
		if h.Enc, ok = ev.(*cbor.Map); !ok {
			return nil, hbad("enc", "a msg needs an enc map")
		}
		if err := checkEnc(h.Enc); err != nil {
			return nil, err
		}
	}
	if m.Has(cbor.Int(16)) {
		if b, _, err := f.tstr(16, "bct", false); err != nil {
			return nil, err
		} else if len(b) < 1 || len(b) > 64 {
			return nil, hbad("bct", "%d bytes, want 1..64", len(b))
		}
	}
	if rv, ok := f.get(17); ok {
		if err := checkRef(rv); err != nil {
			return nil, err
		}
	}
	if dv, ok := f.get(18); ok {
		d, ok := intOf(dv)
		if !ok {
			return nil, hbad("deadline", "not an int")
		}
		if h.Kind != "request" {
			return nil, hbad("deadline", "only for kind = request")
		}
		if d < h.Ts+300 || d > h.Ts+604800 {
			return nil, hbad("deadline", "%d not in [ts+300, ts+604800]", d)
		}
	}
	needReply := h.Kind == "reply" || h.Kind == "receipt"
	if m.Has(cbor.Int(19)) {
		if !needReply {
			return nil, hbad("reply_to", "forbidden for kind %s", h.Kind)
		}
		if _, err := f.bstr(19, "reply_to", 32, false); err != nil {
			return nil, err
		}
	} else if needReply {
		return nil, hbad("reply_to", "required for kind %s", h.Kind)
	}
	if h.Kind == "receipt" && (h.Typ != "ctl" || h.Blen != 0) {
		return nil, hbad("kind", "a receipt is a ctl envelope with blen = 0")
	}
	if m.Has(cbor.Int(20)) {
		if a, err := f.bstr(20, "att", -1, false); err != nil {
			return nil, err
		} else if len(a) < 1 || len(a) > 2048 {
			return nil, hbad("att", "%d bytes, want 1..2048", len(a))
		}
	}
	if rv, ok := f.get(21); ok && rv != any(true) {
		return nil, hbad("rcpt", "encoded only as true")
	}
	if tv, ok := f.get(22); ok {
		if h.Typ != "pub" {
			return nil, hbad("tpc", "only on a pub")
		}
		if h.Tpc, ok = tv.(*cbor.Map); !ok {
			return nil, hbad("tpc", "not a map")
		}
		if err := checkTpc(h.Tpc); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// checkEnc is the stateless part of the enc rule: one of the shapes {1,2,3} or {1,3,4}.
// The audit_mode = off case and the frame's rkid need deployment state the vectors do not carry.
func checkEnc(e *cbor.Map) error {
	for _, p := range e.Pairs {
		if k, ok := p.K.(uint64); !ok || k < 1 || k > 4 {
			return hbad("enc", "unknown key %s", cbor.Diag(p.K))
		}
	}
	if !labelSet(e, 1, 2, 3) && !labelSet(e, 1, 3, 4) {
		return hbad("enc", "keys are neither {1,2,3} nor {1,3,4}")
	}
	f := fields{e, "enc."}
	if s, _, err := f.uint(1, "suite", false); err != nil {
		return err
	} else if s != 1 {
		return hbad("enc.suite", "%d, want 1", s)
	}
	if e.Has(cbor.Int(2)) {
		b, err := f.bstr(2, "enc", -1, false)
		if err != nil {
			return err
		}
		if len(b) != wcrypto.XWingCTSize {
			return pe("bad_enc", "enc.enc: %d bytes, want %d", len(b), wcrypto.XWingCTSize)
		}
	}
	if _, err := f.bstr(3, "rkid", 16, false); err != nil {
		return err
	}
	if e.Has(cbor.Int(4)) {
		if _, err := f.bstr(4, "akid", 16, false); err != nil {
			return err
		}
	}
	return nil
}

// checkTpc is the stateless part of the §12.3 tpc rule: {1: suite, 2: tent, 3: nw, 4: aud}.
func checkTpc(t *cbor.Map) error {
	if !labelSet(t, 1, 2, 3, 4) {
		return hbad("tpc", "keys are not {1,2,3,4}")
	}
	f := fields{t, "tpc."}
	if s, _, err := f.uint(1, "suite", false); err != nil {
		return err
	} else if s != 1 {
		return hbad("tpc.suite", "%d, want 1", s)
	}
	if _, err := f.bstr(2, "tent", 16, false); err != nil {
		return err
	}
	if _, _, err := f.uint(3, "nw", false); err != nil {
		return err
	}
	if _, err := f.bstr(4, "aud", 16, true); err != nil {
		return err
	}
	return nil
}

func checkRef(v any) error {
	m, ok := v.(*cbor.Map)
	if !ok {
		return hbad("ref", "not a map")
	}
	if len(m.Pairs) > 8 {
		return hbad("ref", "%d entries, at most 8", len(m.Pairs))
	}
	for _, p := range m.Pairs {
		k, ok := p.K.(string)
		if !ok || len(k) < 1 || len(k) > 32 {
			return hbad("ref", "key must be a tstr of 1..32 bytes")
		}
		switch x := p.V.(type) {
		case string:
			if len(x) > 128 {
				return hbad("ref", "value of %d bytes, at most 128", len(x))
			}
		case []byte:
			if len(x) > 128 {
				return hbad("ref", "value of %d bytes, at most 128", len(x))
			}
		default:
			return hbad("ref", "value is not a string")
		}
	}
	return nil // unique keys: strict decoding already rejects duplicates
}

// Message is a decoded §5 Message {1: Envelope, 2: body}.
type Message struct {
	Env     []byte
	Body    []byte
	HasBody bool
}

func parseMessage(b []byte) (*Message, error) {
	v, err := cbor.Decode(b)
	if err != nil {
		return nil, pe("bad_cbor", "message: %v", err)
	}
	m, ok := v.(*cbor.Map)
	if !ok || !(labelSet(m, 1) || labelSet(m, 1, 2)) {
		return nil, pe("bad_cbor", "message is not {1: env, ?2: body}")
	}
	msg := &Message{}
	e, _ := m.Get(cbor.Int(1))
	if msg.Env, ok = e.([]byte); !ok {
		return nil, pe("bad_cbor", "message key 1 is not a bstr")
	}
	if bv, has := m.Get(cbor.Int(2)); has {
		if msg.Body, ok = bv.([]byte); !ok {
			return nil, pe("bad_cbor", "message key 2 is not a bstr")
		}
		msg.HasBody = true
	}
	return msg, nil
}

// acceptMessage is the stateless §5 check of a received Message under the sender's key:
// limits, the COSE_Sign1, the header rules and then the body binding.
func acceptMessage(b []byte, busID string, pk []byte) (*Message, *Header, error) {
	msg, err := parseMessage(b)
	if err != nil {
		return nil, nil, err
	}
	if len(msg.Env) > maxEnvelope {
		return nil, nil, hbad("envelope", "%d bytes > 4 KiB", len(msg.Env))
	}
	s, err := parseSign1(msg.Env, contentType("msg"))
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(s.Kid, edKid(pk)) {
		return nil, nil, pe("unknown_kid", "kid is not the given key's")
	}
	if err := verifySign1(s, pk, domain(busID, "msg")); err != nil {
		return nil, nil, err
	}
	h, err := parseHeader(s.Payload)
	if err != nil {
		return nil, nil, err
	}
	if msg.HasBody != (h.Blen > 0) || uint64(len(msg.Body)) != h.Blen {
		return nil, nil, pe("body_mismatch", "blen: header %d, body %d (present %v)", h.Blen, len(msg.Body), msg.HasBody)
	}
	if h.Blen > 0 {
		if d := sha256.Sum256(msg.Body); !bytes.Equal(d[:], h.Bh) {
			return nil, nil, pe("body_mismatch", "bh: SHA-256(body) differs")
		}
	}
	return msg, h, nil
}

// rfc8032Seeds are the RFC 8032 §7.1 TEST 1 and TEST 2 secret keys. The generated envelope
// vectors give the public key, not the seed; the seed is found by matching the public key.
var rfc8032Seeds = []string{
	"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
	"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
}

func seedFor(pk []byte) []byte {
	for _, s := range rfc8032Seeds {
		seed := mustHex(s)
		if bytes.Equal(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), pk) {
			return seed
		}
	}
	return nil
}

func checkEnvelopeBasic(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			bus := in.Str("bus_id")
			if !v.Neg() {
				return envelopePositive(bus, in, ex)
			}
			_, _, err := acceptMessage(in.Hex("message"), bus, in.Hex("pk"))
			if err := expectCodeField(err, ex); err != nil {
				return err
			}
			// The inputs' envelope is the message's key 1.
			if msg, err := parseMessage(in.Hex("message")); err == nil && !bytes.Equal(msg.Env, in.Hex("envelope")) {
				return errors.New("inputs.envelope is not the message's envelope")
			}
			return nil
		})
	}
}

func envelopePositive(bus string, in, ex V) error {
	if err := eqHex("external_aad", domain(bus, "msg"), in.Str("external_aad")); err != nil {
		return err
	}
	pk := ex.Hex("pk")
	seed := seedFor(pk)
	if seed == nil {
		return errUnchecked("signing seed is not in the vector and pk is not an RFC 8032 test key")
	}
	header := ex.Hex("header")
	h, err := parseHeader(header)
	if err != nil {
		return fmt.Errorf("header fails §5.1: %v", err)
	}
	hv, _ := cbor.Decode(header)
	if err := eqHex("header (re-encoded)", cbor.MustEncode(hv), ex.Str("header")); err != nil {
		return err
	}
	env, _, kid, _ := sign1(seed, bus, "msg", header)
	var body []byte
	if ex.Has("body") {
		body = ex.Hex("body")
	}
	var mm *cbor.Map
	if body != nil {
		mm = cbor.M(cbor.Int(1), env, cbor.Int(2), body)
	} else {
		mm = cbor.M(cbor.Int(1), env)
	}
	id := sha256.Sum256(env)
	if err := first(eqHex("envelope", env, ex.Str("envelope")), eqHex("kid", kid, ex.Str("kid")),
		eqHex("message", cbor.MustEncode(mm), ex.Str("message")), eqHex("msg_id", id[:], ex.Str("msg_id"))); err != nil {
		return err
	}
	if _, _, err := acceptMessage(cbor.MustEncode(mm), bus, pk); err != nil {
		return fmt.Errorf("own message rejected: %v", err)
	}
	if h.Typ != "msg" {
		return nil
	}
	// The sealed body: §6.2 info and slot aad, the recipient key and rkid, the seal and the open.
	kemPK, err := wcrypto.XWingPublicKey(ex.Hex("kem_seed"))
	if err != nil {
		return err
	}
	rkid := kidOf(coseKeyKEM(kemPK))
	info := sealInfo(bus, h.Snd, h.Rcp, rkid)
	aad := slotAAD(h.Txn, h.Step, h.Seq, h.Snd, h.Rcp)
	encB, ct, err := wcrypto.SealDerand(kemPK, info, aad, ex.Hex("plaintext"), ex.Hex("eseed"))
	if err != nil {
		return err
	}
	hEnc, _ := h.Enc.Get(cbor.Int(2))
	hRkid, _ := h.Enc.Get(cbor.Int(3))
	if err := first(eqHex("kem_pk", kemPK, ex.Str("kem_pk")), eqHex("rkid", rkid, ex.Str("rkid")),
		eqHex("header enc.rkid", rkid, hexs(hRkid.([]byte))), eqHex("seal_info", info, ex.Str("seal_info")),
		eqHex("seal_aad", aad, ex.Str("seal_aad")), eqHex("header enc.enc", encB, hexs(hEnc.([]byte))),
		eqHex("body", ct, ex.Str("body"))); err != nil {
		return err
	}
	pt, err := wcrypto.Open(ex.Hex("kem_seed"), encB, info, aad, body)
	if err != nil {
		return fmt.Errorf("open: %v", err)
	}
	return eqHex("plaintext", pt, ex.Str("plaintext"))
}
