// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"plasma-core/conformance/goverify/internal/cbor"
	"plasma-core/conformance/goverify/internal/wcrypto"
)

// §9 registry: COSE_Sign entries (tag 98), the admins chain from a pinned bootstrap, and one
// identity's chain verified entry by entry into derived facts (status, keys, head).
//
// The Why of each rejection starts with a short reason ("threshold", "bad_signature",
// "signature rule", "chain: prev", "bad_pop", "entry: by order", ...) that the checker
// compares with the vector's `detail`, so a negative passes only for the right reason.

type regSig struct {
	Prot, Kid, Sig []byte
}

type regEntry struct {
	Bytes, Hash       []byte
	BodyProt, Payload []byte
	Op, Subject       string
	Body              *cbor.Map
	Prev              []byte // nil for null
	Ts                int64
	By                []string
	Sigs              []regSig
}

func rbad(format string, a ...any) error { return pe("bad_header", format, a...) }

var regOps = map[string]bool{"admins": true, "enrol": true, "rotate_sig": true, "rotate_kem": true,
	"recover": true, "revoke_key": true, "suspend": true, "reactivate": true, "revoke": true,
	"group": true, "acl": true, "policy": true, "subscribe": true, "unsubscribe": true, "audit_key": true, "topic": true}

func parseRegEntry(b []byte) (*regEntry, error) {
	v, err := cbor.Decode(b)
	if err != nil {
		return nil, pe("bad_cbor", "entry: %v", err)
	}
	t, ok := v.(cbor.Tag)
	if !ok || t.Num != 98 {
		return nil, pe("bad_cbor", "entry: not a tag-98 COSE_Sign")
	}
	arr, ok := t.Content.([]any)
	if !ok || len(arr) != 4 {
		return nil, pe("bad_cbor", "entry: COSE_Sign is not a 4-array")
	}
	e := &regEntry{Bytes: b}
	h := sha256.Sum256(b)
	e.Hash = h[:]
	var ok1, ok2 bool
	e.BodyProt, ok1 = arr[0].([]byte)
	e.Payload, ok2 = arr[2].([]byte)
	sigs, ok3 := arr[3].([]any)
	if !ok1 || !ok2 || !ok3 {
		return nil, pe("bad_cbor", "entry: COSE_Sign element types")
	}
	pm, err := decodeProtectedMap(e.BodyProt)
	if err != nil {
		return nil, err
	}
	if !labelSet(pm, 3, wverLabel) {
		return nil, rbad("entry: body protected labels are not exactly {3, -70001}")
	}
	if c, _ := pm.Get(cbor.Int(3)); c != any(contentType("reg")) {
		return nil, rbad("entry: content type %v", c)
	}
	if w, _ := pm.Get(cbor.Int(wverLabel)); w != any(uint64(1)) {
		return nil, rbad("entry: wver %v", w)
	}
	if err := emptyMap(arr[1]); err != nil {
		return nil, err
	}
	if len(sigs) == 0 {
		return nil, rbad("entry: no signatures")
	}
	for _, s := range sigs {
		sa, ok := s.([]any)
		if !ok || len(sa) != 3 {
			return nil, pe("bad_cbor", "entry: COSE_Signature is not a 3-array")
		}
		sp, ok1 := sa[0].([]byte)
		sg, ok2 := sa[2].([]byte)
		if !ok1 || !ok2 {
			return nil, pe("bad_cbor", "entry: COSE_Signature element types")
		}
		m, err := decodeProtectedMap(sp)
		if err != nil {
			return nil, err
		}
		if err := checkAlg(m); err != nil {
			return nil, err
		}
		if !labelSet(m, 1, 4) {
			return nil, rbad("entry: signature protected labels are not exactly {1, 4}")
		}
		kid, err := checkKid(m)
		if err != nil {
			return nil, err
		}
		if err := emptyMap(sa[1]); err != nil {
			return nil, err
		}
		e.Sigs = append(e.Sigs, regSig{sp, kid, sg})
	}
	pv, err := cbor.Decode(e.Payload)
	if err != nil {
		return nil, pe("bad_cbor", "entry payload: %v", err)
	}
	m, ok := pv.(*cbor.Map)
	if !ok || !labelSet(m, 1, 2, 3, 4, 5, 6, 7) {
		return nil, rbad("entry: payload keys are not exactly 1–7")
	}
	f := fields{m, "entry."}
	if ver, _, err := f.uint(1, "v", false); err != nil {
		return nil, err
	} else if ver != 1 {
		return nil, rbad("entry: v %d", ver)
	}
	if e.Op, _, err = f.tstr(2, "op", false); err != nil {
		return nil, err
	} else if !regOps[e.Op] {
		return nil, rbad("entry: op %q", e.Op)
	}
	if e.Subject, _, err = f.tstr(3, "subject", false); err != nil {
		return nil, err
	}
	bv, _ := f.get(4)
	if e.Body, ok = bv.(*cbor.Map); !ok {
		return nil, rbad("entry: body is not a map")
	}
	if e.Prev, err = f.bstr(5, "prev", 32, true); err != nil {
		return nil, err
	}
	tv, _ := f.get(6)
	if e.Ts, ok = intOf(tv); !ok {
		return nil, rbad("entry: ts is not an int")
	}
	byv, _ := f.get(7)
	byArr, ok := byv.([]any)
	if !ok {
		return nil, rbad("entry: by is not an array")
	}
	for _, x := range byArr {
		s, ok := x.(string)
		if !ok {
			return nil, rbad("entry: by holds a non-tstr")
		}
		e.By = append(e.By, s)
	}
	return e, nil
}

func (e *regEntry) verifySig(s regSig, pk []byte, bus string) error {
	tbs := cbor.MustEncode([]any{"Signature", e.BodyProt, s.Prot, domain(bus, "reg"), e.Payload})
	if err := wcrypto.VerifyStrict(pk, tbs, s.Sig); err != nil {
		return pe("bad_signature", "bad_signature: %v", err)
	}
	return nil
}

// signer is a key an entry may be signed by.
type signer struct {
	name string
	pk   []byte
}

// resolveSigs verifies every signature against the allowed signers (kid → signer); any other
// kid, or a kid used twice, is bad_signature. It returns the signer names in order and checks
// them against `by`.
func (e *regEntry) resolveSigs(bus string, allowed map[string]signer) ([]string, error) {
	seen := map[string]bool{}
	var names []string
	for _, s := range e.Sigs {
		k := hexs(s.Kid)
		sg, ok := allowed[k]
		if !ok {
			return nil, pe("bad_signature", "bad_signature: kid %s is neither the subject's current key nor a current admin", k)
		}
		if seen[k] {
			return nil, pe("bad_signature", "bad_signature: kid %s signs twice", k)
		}
		seen[k] = true
		if err := e.verifySig(s, sg.pk, bus); err != nil {
			return nil, err
		}
		names = append(names, sg.name)
	}
	if len(names) != len(e.By) {
		return nil, rbad("entry: by order: %v, signatures %v", e.By, names)
	}
	for i := range names {
		if names[i] != e.By[i] {
			return nil, rbad("entry: by order: %v, signatures %v", e.By, names)
		}
	}
	return names, nil
}

// bodyKeys checks a body's text keys are exactly the given set.
func bodyKeys(m *cbor.Map, keys ...string) error {
	if len(m.Pairs) != len(keys) {
		return rbad("body: keys")
	}
	for _, k := range keys {
		if !m.Has(k) {
			return rbad("body: missing %s", k)
		}
	}
	return nil
}

func bodyBstr(m *cbor.Map, k string) ([]byte, error) {
	v, _ := m.Get(k)
	b, ok := v.([]byte)
	if !ok {
		return nil, rbad("body: %s is not a bstr", k)
	}
	return b, nil
}

// edCOSEKey reads a §9.2 Ed25519 COSE_Key and applies the registry key rule (canonical,
// not small order, torsion-free: bad_pop).
func edCOSEKey(b []byte) ([]byte, error) {
	v, err := cbor.Decode(b)
	if err != nil {
		return nil, pe("bad_cbor", "sig_key: %v", err)
	}
	m, ok := v.(*cbor.Map)
	if !ok {
		return nil, rbad("sig_key: not a map")
	}
	x, _ := m.Get(cbor.Int(-2))
	pk, ok := x.([]byte)
	if !ok || len(pk) != 32 || !bytes.Equal(coseKeyEd25519(pk), b) {
		return nil, rbad("sig_key: not the COSE_Key {1: 1, -1: 6, -2: x(32)}")
	}
	if err := wcrypto.CheckEnrolKey(pk); err != nil {
		return nil, pe("bad_pop", "bad_pop: signing key: %v", err)
	}
	return pk, nil
}

func kemCOSEKey(b []byte) error {
	v, err := cbor.Decode(b)
	if err != nil {
		return pe("bad_cbor", "kem_key: %v", err)
	}
	m, ok := v.(*cbor.Map)
	if !ok {
		return rbad("kem_key: not a map")
	}
	x, _ := m.Get(cbor.Int(-1))
	pub, ok := x.([]byte)
	if !ok || len(pub) != 1216 || !bytes.Equal(coseKeyKEM(pub), b) {
		return rbad("kem_key: not the COSE_Key {1: -70010, -1: pub(1216)}")
	}
	return nil
}

// checkPop verifies a pop COSE_Sign1 by pk over [subject, sigKid, kemKid, ts].
func checkPop(pop, pk []byte, bus, subject string, sigKid, kemKid []byte, ts int64) error {
	s, err := parseSign1(pop, contentType("pop"))
	if err != nil {
		return pe("bad_pop", "bad_pop: %v", err)
	}
	if !bytes.Equal(s.Kid, edKid(pk)) {
		return pe("bad_pop", "bad_pop: pop kid is not the proving key's")
	}
	if err := verifySign1(s, pk, domain(bus, "pop")); err != nil {
		return pe("bad_pop", "bad_pop: %v", err)
	}
	want := cbor.MustEncode([]any{subject, sigKid, kemKid, cbor.Int(ts)})
	if !bytes.Equal(s.Payload, want) {
		return pe("bad_pop", "bad_pop: pop statement is not [subject, kid(sig), kid(kem), ts]")
	}
	return nil
}

// adminSet is one admins entry's membership, in force from its ts.
type adminSet struct {
	ts      int64
	t       int
	members map[string]signer // kid hex → member
}

func parseAdminsBody(b *cbor.Map) (*adminSet, error) {
	if err := bodyKeys(b, "t", "members"); err != nil {
		return nil, err
	}
	tv, _ := b.Get("t")
	t, ok := tv.(uint64)
	mv, _ := b.Get("members")
	ms, ok2 := mv.([]any)
	if !ok || !ok2 || t < 1 || int(t) > len(ms) {
		return nil, rbad("admins: need 1 <= t <= len(members)")
	}
	as := &adminSet{t: int(t), members: map[string]signer{}}
	ids := map[string]bool{}
	for _, x := range ms {
		m, ok := x.(*cbor.Map)
		if !ok || len(m.Pairs) != 2 {
			return nil, rbad("admins: member is not {id, sig_key}")
		}
		iv, _ := m.Get("id")
		id, ok := iv.(string)
		if !ok || !isID(id) || ids[id] {
			return nil, rbad("admins: member id")
		}
		ids[id] = true
		kb, err := bodyBstr(m, "sig_key")
		if err != nil {
			return nil, err
		}
		pk, err := edCOSEKey(kb)
		if err != nil {
			return nil, err
		}
		as.members[hexs(kidOf(kb))] = signer{id, pk}
	}
	return as, nil
}

// verifyAdmins verifies the admins chain from the pinned bootstrap and returns its sets.
func verifyAdmins(bus string, chain [][]byte, pin []byte) ([]*adminSet, error) {
	var sets []*adminSet
	var prev *regEntry
	for i, b := range chain {
		e, err := parseRegEntry(b)
		if err != nil {
			return nil, err
		}
		if e.Subject != "admins" || (e.Op != "admins" && e.Op != "audit_key") {
			return nil, rbad("admins chain: entry %d is %s/%s", i, e.Op, e.Subject)
		}
		if i == 0 {
			if e.Op != "admins" || e.Prev != nil {
				return nil, rbad("admins chain: the bootstrap is an admins entry with prev null")
			}
			if !bytes.Equal(e.Hash, pin) {
				return nil, rbad("admins chain: bootstrap is not the pinned entry")
			}
			as, err := parseAdminsBody(e.Body)
			if err != nil {
				return nil, err
			}
			names, err := e.resolveSigs(bus, as.members)
			if err != nil {
				return nil, err
			}
			if len(names) != len(as.members) {
				return nil, pe("threshold", "threshold: the bootstrap is signed by all its members")
			}
			as.ts = e.Ts
			sets = append(sets, as)
			prev = e
			continue
		}
		if !bytes.Equal(e.Prev, prev.Hash) {
			return nil, rbad("chain: prev")
		}
		if e.Ts < prev.Ts {
			return nil, rbad("chain: ts decreases")
		}
		cur := sets[len(sets)-1]
		names, err := e.resolveSigs(bus, cur.members)
		if err != nil {
			return nil, err
		}
		if len(names) < cur.t {
			return nil, pe("threshold", "threshold: %d of %d", len(names), cur.t)
		}
		if e.Op == "admins" {
			as, err := parseAdminsBody(e.Body)
			if err != nil {
				return nil, err
			}
			as.ts = e.Ts
			sets = append(sets, as)
		} else if err := bodyKeys(e.Body, "pk", "blob_hash", "auditor_master", "retiring"); err != nil {
			return nil, err // audit_key: the §9.4 body shape (no vector carries one)
		}
		prev = e
	}
	if len(sets) == 0 {
		return nil, rbad("admins chain: empty")
	}
	return sets, nil
}

func adminsAt(sets []*adminSet, ts int64) *adminSet {
	cur := sets[0]
	for _, s := range sets {
		if s.ts <= ts {
			cur = s
		}
	}
	return cur
}

type regKey struct {
	kid, kind            string
	pk                   []byte
	validFrom            int64
	retired, revoked     bool
	retiredAt, revokedAt int64
}

type identityState struct {
	status   string
	keys     []*regKey
	sig, kem *regKey // current
	head     []byte
	lastTs   int64
}

func (st *identityState) add(kind string, cose, pk []byte, ts int64) *regKey {
	k := &regKey{kid: hexs(kidOf(cose)), kind: kind, pk: pk, validFrom: ts}
	st.keys = append(st.keys, k)
	return k
}

func retire(k *regKey, ts int64) {
	if k != nil && !k.retired && !k.revoked {
		k.retired, k.retiredAt = true, ts
	}
}

// verifyIdentity verifies one subject's chain under the admin sets.
func verifyIdentity(bus, subject string, chain [][]byte, sets []*adminSet) (*identityState, error) {
	st := &identityState{}
	for i, b := range chain {
		e, err := parseRegEntry(b)
		if err != nil {
			return nil, err
		}
		if e.Subject != subject {
			return nil, rbad("chain: entry %d is for %q", i, e.Subject)
		}
		// The chain rules: prev links, ts order, enrol first and only first, revoke final.
		if i == 0 {
			if e.Prev != nil {
				return nil, rbad("chain: prev")
			}
		} else {
			if !bytes.Equal(e.Prev, st.head) {
				return nil, rbad("chain: prev")
			}
			if e.Ts < st.lastTs {
				return nil, rbad("chain: ts decreases")
			}
			if st.status == "revoked" {
				return nil, rbad("chain: revoke is final")
			}
		}
		if (i == 0) != (e.Op == "enrol") {
			return nil, rbad("chain: the first entry is enrol and enrol is only first")
		}
		// Signatures: the subject's current signing key or the admin set current at ts.
		as := adminsAt(sets, e.Ts)
		allowed := map[string]signer{}
		for k, m := range as.members {
			allowed[k] = m
		}
		if st.sig != nil {
			allowed[st.sig.kid] = signer{subject, st.sig.pk}
		}
		names, err := e.resolveSigs(bus, allowed)
		if err != nil {
			return nil, err
		}
		self, admins := false, 0
		for _, n := range names {
			if n == subject && st.sig != nil {
				self = true
			} else {
				admins++
			}
		}
		if err := signatureRule(e, st, self, admins, as.t); err != nil {
			return nil, err
		}
		if err := applyEntry(bus, e, st); err != nil {
			return nil, err
		}
		st.head, st.lastTs = e.Hash, e.Ts
	}
	return st, nil
}

// signatureRule is the §9.3 per-op rule. Too few admins where admins are required is
// `threshold`; any other shape (a missing or forbidden subject signature) is "signature rule".
func signatureRule(e *regEntry, st *identityState, self bool, admins, t int) error {
	quorum := admins >= t
	thr := func() error { return pe("threshold", "threshold: %d admin signatures, t = %d", admins, t) }
	rule := func(want string) error { return rbad("signature rule: %s needs %s", e.Op, want) }
	switch e.Op {
	case "enrol", "reactivate", "revoke":
		if self {
			return rule("t admins")
		}
		if !quorum {
			return thr()
		}
	case "rotate_sig":
		if !self {
			return rule("the subject and t admins")
		}
		if !quorum {
			return thr()
		}
	case "rotate_kem":
		if !self || admins > 0 {
			return rule("the subject alone")
		}
	case "recover":
		if self {
			return rule("t admins without the subject")
		}
		if !quorum {
			return thr()
		}
	case "suspend":
		if self && admins == 0 {
			return nil
		}
		if self {
			return rule("t admins or the subject alone")
		}
		if !quorum {
			return thr()
		}
	case "revoke_key":
		kv, _ := e.Body.Get("kid")
		kid, _ := kv.([]byte)
		ownKEM := st.kem != nil && hexs(kid) == st.kem.kid
		if self && admins == 0 && ownKEM {
			return nil
		}
		if self {
			return rule("t admins, or the subject alone for its own KEM key")
		}
		if !quorum {
			return thr()
		}
	default:
		return fmt.Errorf("op %s on an identity chain is not modelled by this checker", e.Op)
	}
	return nil
}

func applyEntry(bus string, e *regEntry, st *identityState) error {
	b := e.Body
	switch e.Op {
	case "enrol", "recover":
		keys := []string{"sig_key", "kem_key", "att", "pop"}
		if e.Op == "recover" {
			keys = []string{"sig_key", "kem_key", "pop", "reason"}
		}
		if err := bodyKeys(b, keys...); err != nil {
			return err
		}
		sk, err := bodyBstr(b, "sig_key")
		if err != nil {
			return err
		}
		kk, err := bodyBstr(b, "kem_key")
		if err != nil {
			return err
		}
		pop, err := bodyBstr(b, "pop")
		if err != nil {
			return err
		}
		pk, err := edCOSEKey(sk)
		if err != nil {
			return err
		}
		if err := kemCOSEKey(kk); err != nil {
			return err
		}
		if err := checkPop(pop, pk, bus, e.Subject, kidOf(sk), kidOf(kk), e.Ts); err != nil {
			return err
		}
		for _, k := range st.keys {
			retire(k, e.Ts)
		}
		st.sig, st.kem = st.add("sig", sk, pk, e.Ts), st.add("kem", kk, nil, e.Ts)
		st.status = "active"
	case "rotate_sig", "rotate_kem":
		if err := bodyKeys(b, "new_key", "pop"); err != nil {
			return err
		}
		nk, err := bodyBstr(b, "new_key")
		if err != nil {
			return err
		}
		pop, err := bodyBstr(b, "pop")
		if err != nil {
			return err
		}
		if e.Op == "rotate_sig" {
			pk, err := edCOSEKey(nk)
			if err != nil {
				return err
			}
			if st.kem == nil {
				return rbad("rotate_sig: no current KEM key for the pop")
			}
			if err := checkPop(pop, pk, bus, e.Subject, kidOf(nk), mustHex(st.kem.kid), e.Ts); err != nil {
				return err
			}
			retire(st.sig, e.Ts)
			st.sig = st.add("sig", nk, pk, e.Ts)
		} else {
			if err := kemCOSEKey(nk); err != nil {
				return err
			}
			if err := checkPop(pop, st.sig.pk, bus, e.Subject, mustHex(st.sig.kid), kidOf(nk), e.Ts); err != nil {
				return err
			}
			retire(st.kem, e.Ts)
			st.kem = st.add("kem", nk, nil, e.Ts)
		}
	case "revoke_key":
		if err := bodyKeys(b, "kid", "reason"); err != nil {
			return err
		}
		kid, err := bodyBstr(b, "kid")
		if err != nil || len(kid) != 16 {
			return rbad("revoke_key: kid is not bstr(16)")
		}
		var hit *regKey
		for _, k := range st.keys {
			if k.kid == hexs(kid) {
				hit = k
			}
		}
		if hit == nil || hit.revoked {
			return rbad("revoke_key: kid is not a live key of the subject")
		}
		hit.revoked, hit.revokedAt = true, e.Ts
		if st.sig == hit {
			st.sig = nil
		}
		if st.kem == hit {
			st.kem = nil
		}
	case "suspend", "reactivate", "revoke":
		if len(b.Pairs) > 0 {
			if err := bodyKeys(b, "reason"); err != nil {
				return err
			}
		}
		st.status = map[string]string{"suspend": "suspended", "reactivate": "active", "revoke": "revoked"}[e.Op]
	}
	return nil
}

func hexStrings(a []any) [][]byte {
	var out [][]byte
	for _, x := range a {
		out = append(out, mustHex(x.(string)))
	}
	return out
}

// regDetail maps the vector's `detail` to the reason this checker gives (its Why prefix).
func regExpect(err error, ex V) error {
	if err == nil {
		return errors.New("accepted, want a rejection")
	}
	detail, code := ex.Str("detail"), ex.Str("error")
	var p *perr
	if !errors.As(err, &p) {
		return fmt.Errorf("non-protocol error %v", err)
	}
	if len(p.Why) < len(detail) || p.Why[:len(detail)] != detail {
		return fmt.Errorf("rejected for %q, vector detail %q", p.Why, detail)
	}
	if p.Code != code {
		// The reason is right but the code is not the one §9.4 / §15 names.
		return errDisagree(fmt.Sprintf("code %s per §9.4/§15, vector says %s (detail %q)", p.Code, code, detail))
	}
	return nil
}

func checkRegistry(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			bus := in.Str("bus_id")
			sets, err := verifyAdmins(bus, hexStrings(in.List("admins_chain")), in.Hex("pinned_bootstrap"))
			var st *identityState
			if err == nil {
				st, err = verifyIdentity(bus, in.Str("subject"), hexStrings(in.List("chain")), sets)
			}
			if v.Neg() {
				return regExpect(err, ex)
			}
			if err != nil {
				return err
			}
			if st.status != ex.Str("status") {
				return fmt.Errorf("status %s, want %s", st.status, ex.Str("status"))
			}
			if err := eqHex("last_hash", st.head, ex.Str("last_hash")); err != nil {
				return err
			}
			for _, c := range []struct {
				name string
				k    *regKey
			}{{"current_sig", st.sig}, {"current_kem", st.kem}} {
				if c.k == nil {
					if !ex.IsNull(c.name) {
						return fmt.Errorf("%s: none, want %s", c.name, ex.Str(c.name))
					}
				} else if ex.IsNull(c.name) || c.k.kid != ex.Str(c.name) {
					return fmt.Errorf("%s: %s, want %v", c.name, c.k.kid, ex[c.name])
				}
			}
			keys := ex.List("keys")
			if len(keys) != len(st.keys) {
				return fmt.Errorf("%d keys, want %d", len(st.keys), len(keys))
			}
			for i, x := range keys {
				kv, k := asV(x), st.keys[i]
				if kv.Str("kid") != k.kid || kv.Str("kind") != k.kind || kv.Num("valid_from") != k.validFrom {
					return fmt.Errorf("key %d: %s/%s/%d, want %s/%s/%d", i, k.kid, k.kind, k.validFrom,
						kv.Str("kid"), kv.Str("kind"), kv.Num("valid_from"))
				}
				for _, tm := range []struct {
					name string
					set  bool
					at   int64
				}{{"retired_at", k.retired, k.retiredAt}, {"revoked_at", k.revoked, k.revokedAt}} {
					if tm.set != !kv.IsNull(tm.name) || (tm.set && kv.Num(tm.name) != tm.at) {
						return fmt.Errorf("key %d %s: %v@%d, want %v", i, tm.name, tm.set, tm.at, kv[tm.name])
					}
				}
			}
			return nil
		})
	}
}
