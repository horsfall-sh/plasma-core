// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"

	"plasma-core/conformance/goverify/internal/cbor"
	"plasma-core/conformance/goverify/internal/wcrypto"
)

// perr is a protocol rejection with its §15 error code.
type perr struct{ Code, Why string }

func (e *perr) Error() string { return e.Code + ": " + e.Why }

func pe(code, format string, a ...any) error { return &perr{code, fmt.Sprintf(format, a...)} }

// codeOf returns the §15 code of an error, or "" when it is not a protocol rejection.
func codeOf(err error) string {
	var p *perr
	if errors.As(err, &p) {
		return p.Code
	}
	return ""
}

// expectCode compares a verdict with a vector's expected error code (or acceptance).
func expectCode(err error, want string) error {
	got := codeOf(err)
	if err != nil && got == "" {
		return fmt.Errorf("checker error (no code): %v", err)
	}
	if got != want {
		if want == "" {
			return fmt.Errorf("spec rule rejects (%v), vector accepts", err)
		}
		if err == nil {
			return fmt.Errorf("spec rule accepts, vector expects %s", want)
		}
		return fmt.Errorf("spec rule gives %v, vector expects %s", err, want)
	}
	return nil
}

func domain(busID, purpose string) []byte { return []byte("plasma-core/1/" + busID + "/" + purpose) }
func contentType(purpose string) string   { return "application/plasma-core-" + purpose + "+cbor" }

const wverLabel = -70001

// coseKeyEd25519 is the deterministic COSE_Key {1: 1 (OKP), -1: 6 (Ed25519), -2: x}.
func coseKeyEd25519(pk []byte) []byte {
	return cbor.MustEncode(cbor.M(cbor.Int(1), cbor.Int(1), cbor.Int(-1), cbor.Int(6), cbor.Int(-2), pk))
}

// coseKeyKEM is the §9.2 X-Wing COSE_Key {1: -70010, -1: pub}.
func coseKeyKEM(pub []byte) []byte {
	return cbor.MustEncode(cbor.M(cbor.Int(1), cbor.Int(-70010), cbor.Int(-1), pub))
}

// kidOf is SHA-256(COSE_Key bytes)[0:16].
func kidOf(coseKey []byte) []byte { h := sha256.Sum256(coseKey); return h[:16] }

func edKid(pk []byte) []byte { return kidOf(coseKeyEd25519(pk)) }

// Sign1 is a parsed COSE_Sign1.
type Sign1 struct {
	Protected []byte // as received
	Kid       []byte
	Payload   []byte
	Signature []byte
}

func sigStructure1(protected, aad, payload []byte) []byte {
	return cbor.MustEncode([]any{"Signature1", protected, aad, payload})
}

// labelSet reports whether a map's keys are exactly the given integer labels.
func labelSet(m *cbor.Map, labels ...int64) bool {
	if len(m.Pairs) != len(labels) {
		return false
	}
	for _, l := range labels {
		if !m.Has(cbor.Int(l)) {
			return false
		}
	}
	return true
}

func checkAlg(m *cbor.Map) error {
	a, ok := m.Get(cbor.Int(1))
	if !ok {
		return pe("bad_header", "alg missing")
	}
	if n, ok := a.(cbor.Neg); !ok || n != 7 {
		return pe("bad_alg", "alg is %v, only -8 (EdDSA) is allowed", a)
	}
	return nil
}

func checkKid(m *cbor.Map) ([]byte, error) {
	k, _ := m.Get(cbor.Int(4))
	kb, ok := k.([]byte)
	if !ok || len(kb) != 16 {
		return nil, pe("bad_header", "kid is not bstr(16)")
	}
	return kb, nil
}

func decodeProtectedMap(b []byte) (*cbor.Map, error) {
	v, err := cbor.Decode(b)
	if err != nil {
		return nil, pe("bad_cbor", "protected header: %v", err)
	}
	m, ok := v.(*cbor.Map)
	if !ok {
		return nil, pe("bad_cbor", "protected header is not a map")
	}
	return m, nil
}

func emptyMap(v any) error {
	m, ok := v.(*cbor.Map)
	if !ok {
		return pe("bad_cbor", "unprotected header is not a map")
	}
	if len(m.Pairs) != 0 {
		return pe("bad_header", "unprotected header is not empty")
	}
	return nil
}

// parseSign1 applies §2 (strict decoding) and §4 (headers) to a COSE_Sign1 of the given
// content type. It does not verify the signature.
func parseSign1(env []byte, ct string) (*Sign1, error) {
	v, err := cbor.Decode(env)
	if err != nil {
		return nil, pe("bad_cbor", "%v", err)
	}
	t, ok := v.(cbor.Tag)
	if !ok || t.Num != 18 {
		return nil, pe("bad_cbor", "not a tag-18 COSE_Sign1")
	}
	arr, ok := t.Content.([]any)
	if !ok || len(arr) != 4 {
		return nil, pe("bad_cbor", "COSE_Sign1 is not a 4-array")
	}
	prot, ok1 := arr[0].([]byte)
	payload, ok2 := arr[2].([]byte)
	sig, ok3 := arr[3].([]byte)
	if !ok1 || !ok2 || !ok3 {
		return nil, pe("bad_cbor", "COSE_Sign1 element types")
	}
	m, err := decodeProtectedMap(prot)
	if err != nil {
		return nil, err
	}
	if m.Has(cbor.Int(1)) {
		if err := checkAlg(m); err != nil {
			return nil, err
		}
	}
	if !labelSet(m, 1, 3, 4, wverLabel) {
		return nil, pe("bad_header", "protected labels are not exactly {1, 3, 4, -70001}")
	}
	kid, err := checkKid(m)
	if err != nil {
		return nil, err
	}
	if c, _ := m.Get(cbor.Int(3)); c != any(ct) {
		return nil, pe("bad_header", "content type %v, want %q", c, ct)
	}
	if w, _ := m.Get(cbor.Int(wverLabel)); w != any(uint64(1)) {
		return nil, pe("bad_header", "wver %v, want 1", w)
	}
	if err := emptyMap(arr[1]); err != nil {
		return nil, err
	}
	return &Sign1{Protected: prot, Kid: kid, Payload: payload, Signature: sig}, nil
}

// verifySign1 checks the signature over the rebuilt Sig_structure with the §4 rule.
func verifySign1(s *Sign1, pk, aad []byte) error {
	if err := wcrypto.VerifyStrict(pk, sigStructure1(s.Protected, aad, s.Payload), s.Signature); err != nil {
		return pe("bad_signature", "%v", err)
	}
	return nil
}

// protectedHeader1 is the deterministic §4 protected header for a COSE_Sign1.
func protectedHeader1(kid []byte, purpose string) []byte {
	return cbor.MustEncode(cbor.M(cbor.Int(1), cbor.Int(-8), cbor.Int(3), contentType(purpose), cbor.Int(4), kid, cbor.Int(wverLabel), uint64(1)))
}

// sign1 produces a COSE_Sign1 by the Ed25519 seed sk.
func sign1(seed []byte, busID, purpose string, payload []byte) (env, pk, kid, prot []byte) {
	sk := ed25519.NewKeyFromSeed(seed)
	pk = sk.Public().(ed25519.PublicKey)
	kid = edKid(pk)
	prot = protectedHeader1(kid, purpose)
	sig := ed25519.Sign(sk, sigStructure1(prot, domain(busID, purpose), payload))
	env = cbor.MustEncode(cbor.Tag{Num: 18, Content: []any{prot, cbor.M(), payload, sig}})
	return
}

func checkCOSE(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			if !v.Neg() {
				env, pk, kid, prot := sign1(in.Hex("sk"), in.Str("bus_id"), in.Str("purpose"), in.Hex("payload"))
				if err := first(eqHex("envelope", env, ex.Str("envelope")), eqHex("pk", pk, ex.Str("pk")),
					eqHex("kid", kid, ex.Str("kid")), eqHex("protected", prot, ex.Str("protected")),
					eqHex("verify_aad", domain(in.Str("bus_id"), in.Str("purpose")), in.Str("verify_aad"))); err != nil {
					return err
				}
				s, err := parseSign1(env, contentType(in.Str("purpose")))
				if err == nil {
					err = verifySign1(s, pk, in.Hex("verify_aad"))
				}
				if (err == nil) != ex.Bool("verify") {
					return fmt.Errorf("verify %v (%v), vector says %v", err == nil, err, ex.Bool("verify"))
				}
				return nil
			}
			s, err := parseSign1(in.Hex("envelope"), in.Str("expect_content_type"))
			if err == nil {
				err = verifySign1(s, in.Hex("pk"), in.Hex("verify_aad"))
			}
			return expectCode(err, ex.Str("error"))
		})
	}
}

func checkNoncanonical(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			if !v.Neg() {
				bus, purpose := in.Str("bus_id"), in.Str("purpose")
				env, pk, kid, prot := sign1(in.Hex("sk"), bus, purpose, in.Hex("payload"))
				id := sha256.Sum256(env)
				if err := first(eqHex("envelope", env, ex.Str("envelope")), eqHex("pk", pk, ex.Str("pk")),
					eqHex("kid", kid, ex.Str("kid")), eqHex("protected", prot, ex.Str("protected")),
					eqHex("external_aad", domain(bus, purpose), ex.Str("external_aad")),
					eqHex("msg_id", id[:], ex.Str("msg_id"))); err != nil {
					return err
				}
				if contentType(purpose) != ex.Str("content_type") {
					return fmt.Errorf("content_type mismatch")
				}
				s, err := parseSign1(env, contentType(purpose))
				if err == nil {
					err = verifySign1(s, pk, domain(bus, purpose))
				}
				return err
			}
			// The purpose is the last segment of the domain string.
			aad := in.Hex("external_aad")
			purpose := string(aad[bytes.LastIndexByte(aad, '/')+1:])
			s, err := parseSign1(in.Hex("envelope"), contentType(purpose))
			if err == nil {
				err = verifySign1(s, in.Hex("pk"), aad)
			}
			return expectCode(err, ex.Str("error"))
		})
	}
}
