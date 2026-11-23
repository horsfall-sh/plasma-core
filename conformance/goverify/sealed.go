// SPDX-License-Identifier: AGPL-3.0-only

package main

// topics/sealed.json: §9.5 topic entries, §12.3 sealed publish frames and §12.4 audited topics.
// The file has no vectors array; each part it carries is checked as a synthetic vector, named
// after the part.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"sort"

	"plasma-core/conformance/goverify/internal/cbor"
	"plasma-core/conformance/goverify/internal/wcrypto"
)

const sealedSeedPrefix = "plasma-core-conformance/topics-sealed/"

func labelSeed(l string) []byte { h := sha256.Sum256([]byte(sealedSeedPrefix + l)); return h[:] }
func labelEseed(l string) []byte {
	return append(labelSeed(l+"/0"), labelSeed(l+"/1")...)
}

// eseed64 is §6.4's eseed(lbl) = HKDF-SHA256(ikm = ms, salt = "", info = "plasma-core/1/eseed/" ‖ lbl, 64).
func eseed64(ms []byte, lbl string) []byte {
	b, err := hkdf.Key(sha256.New, ms, nil, "plasma-core/1/eseed/"+lbl, 64)
	if err != nil {
		panic(err)
	}
	return b
}

// kemKey is an X-Wing key from its seed, with its COSE_Key and kid.
type kemKey struct {
	seed, pk, cose, kid []byte
}

func kemFrom(v V) (*kemKey, error) {
	k := &kemKey{seed: v.Hex("seed")}
	pk, err := wcrypto.XWingPublicKey(k.seed)
	if err != nil {
		return nil, err
	}
	k.pk, k.cose = pk, coseKeyKEM(pk)
	k.kid = kidOf(k.cose)
	if err := eqHex("cose_key", k.cose, v.Str("cose_key")); err != nil {
		return nil, err
	}
	if err := eqHex("kid", k.kid, v.Str("kid")); err != nil {
		return nil, err
	}
	return k, nil
}

type sealedIdent struct {
	id    string
	kem   *kemKey
	sigPk []byte
	kid   []byte
}

// topicEntry is a parsed §9.5 topic entry.
type topicEntry struct {
	e                 *regEntry
	key, owner, mode  string
	members           []string
	sealed, audited   bool
	auditorPk, master []byte
	wrap              []byte
	fixed             []byte // the encoding of the fields fixed for the topic's life
	auditorKid, tent  []byte
}

func bodyGet(m *cbor.Map, k string) any { v, _ := m.Get(k); return v }

func parseTopicEntry(b []byte, bus string, ids map[string]*sealedIdent) (*topicEntry, error) {
	e, err := parseRegEntry(b)
	if err != nil {
		return nil, err
	}
	if e.Op != "topic" {
		return nil, rbad("topic entry: op %q", e.Op)
	}
	t := &topicEntry{e: e, tent: e.Hash[:16]}
	req := []string{"topic", "members", "mode", "sealed", "audited", "auditor_pk", "auditor_master", "wrap"}
	for _, k := range req {
		if !e.Body.Has(k) {
			return nil, rbad("topic body: %s missing", k)
		}
	}
	for _, p := range e.Body.Pairs {
		k, _ := p.K.(string)
		switch k {
		case "topic", "members", "mode", "sealed", "audited", "auditor_pk", "auditor_master", "wrap", "max_age", "max_count":
		default:
			return nil, rbad("topic body: key %v", p.K)
		}
	}
	var ok bool
	if t.key, ok = bodyGet(e.Body, "topic").(string); !ok || validKey(t.key) != nil {
		return nil, rbad("topic body: topic")
	}
	if e.Subject != "topic:"+t.key {
		return nil, rbad("topic entry: subject %q", e.Subject)
	}
	ma, ok := bodyGet(e.Body, "members").([]any)
	if !ok {
		return nil, rbad("topic body: members")
	}
	for _, x := range ma {
		s, ok := x.(string)
		if !ok {
			return nil, rbad("topic body: member")
		}
		t.members = append(t.members, s)
	}
	if t.mode, ok = bodyGet(e.Body, "mode").(string); !ok || (t.mode != "fanout" && t.mode != "queue") {
		return nil, rbad("topic body: mode")
	}
	if t.sealed, ok = bodyGet(e.Body, "sealed").(bool); !ok {
		return nil, rbad("topic body: sealed")
	}
	if t.audited, ok = bodyGet(e.Body, "audited").(bool); !ok {
		return nil, rbad("topic body: audited")
	}
	nb := func(k string, n int) ([]byte, error) {
		v := bodyGet(e.Body, k)
		if v == nil {
			return nil, nil
		}
		b, ok := v.([]byte)
		if !ok || (n > 0 && len(b) != n) {
			return nil, rbad("topic body: %s", k)
		}
		return b, nil
	}
	if t.auditorPk, err = nb("auditor_pk", 0); err != nil {
		return nil, err
	}
	if t.master, err = nb("auditor_master", 16); err != nil {
		return nil, err
	}
	if t.wrap, err = nb("wrap", 32); err != nil {
		return nil, err
	}
	if t.audited {
		if !t.sealed {
			return nil, rbad("topic body: audited requires sealed (§12.4)")
		}
		if t.auditorPk == nil || t.master == nil || t.wrap == nil {
			return nil, rbad("topic body: an audited topic needs auditor_pk, auditor_master and wrap")
		}
		if err := kemCOSEKey(t.auditorPk); err != nil {
			return nil, err
		}
		t.auditorKid = kidOf(t.auditorPk)
	} else if t.auditorPk != nil || t.master != nil || t.wrap != nil {
		return nil, rbad("topic body: auditor fields on an unaudited topic")
	}
	t.fixed = cbor.MustEncode([]any{t.key, t.mode, t.sealed, t.audited, bodyGet(e.Body, "auditor_pk"),
		bodyGet(e.Body, "auditor_master"), bodyGet(e.Body, "wrap")})
	// Signed by the owner alone, who must be in members.
	if len(e.By) != 1 {
		return nil, pe("bad_signature", "topic entry: signed by %v, not the owner alone", e.By)
	}
	t.owner = e.By[0]
	o := ids[t.owner]
	if o == nil {
		return nil, pe("bad_signature", "topic entry: owner %q unknown", t.owner)
	}
	if _, err := e.resolveSigs(bus, map[string]signer{hexs(o.kid): {o.id, o.sigPk}}); err != nil {
		return nil, err
	}
	in := false
	for _, m := range t.members {
		in = in || m == t.owner
	}
	if !in {
		return nil, rbad("topic body: owner is not in members")
	}
	return t, nil
}

// topicChain verifies a topic's chain (prev links, one owner, fixed fields) and returns its entries.
func topicChain(signed [][]byte, bus string, ids map[string]*sealedIdent) ([]*topicEntry, error) {
	var out []*topicEntry
	for i, b := range signed {
		t, err := parseTopicEntry(b, bus, ids)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			if t.e.Prev != nil {
				return nil, rbad("topic chain: first entry has a prev")
			}
		} else {
			p := out[i-1]
			if !bytes.Equal(t.e.Prev, p.e.Hash) {
				return nil, rbad("topic chain: prev")
			}
			if t.owner != p.owner {
				return nil, pe("bad_signature", "topic chain: owner changed")
			}
			if !bytes.Equal(t.fixed, p.fixed) {
				return nil, rbad("topic chain: a fixed field changed (§9.5)")
			}
			if t.e.Ts < p.e.Ts {
				return nil, rbad("topic chain: ts decreases")
			}
		}
		out = append(out, t)
	}
	return out, nil
}

type frameWrap struct{ rkid, enc, ct []byte }

// parseFrame decodes [bstr, bstr, [[bstr 16, bstr, bstr], ...]] with wraps strictly ascending by rkid.
func parseFrame(body []byte) (encC, ctC []byte, wraps []frameWrap, err error) {
	v, derr := cbor.Decode(body)
	if derr != nil {
		return nil, nil, nil, pe("bad_tpc", "frame: %v", derr)
	}
	a, ok := v.([]any)
	if !ok || len(a) != 3 {
		return nil, nil, nil, pe("bad_tpc", "frame: not a 3-array")
	}
	encC, ok1 := a[0].([]byte)
	ctC, ok2 := a[1].([]byte)
	wl, ok3 := a[2].([]any)
	if !ok1 || !ok2 || !ok3 {
		return nil, nil, nil, pe("bad_tpc", "frame: element types")
	}
	for i, x := range wl {
		w, ok := x.([]any)
		if !ok || len(w) != 3 {
			return nil, nil, nil, pe("bad_tpc", "frame: wrap %d is not a 3-array", i)
		}
		rk, ok1 := w[0].([]byte)
		en, ok2 := w[1].([]byte)
		ct, ok3 := w[2].([]byte)
		if !ok1 || !ok2 || !ok3 || len(rk) != 16 {
			return nil, nil, nil, pe("bad_tpc", "frame: wrap %d is not [bstr 16, bstr, bstr]", i)
		}
		if i > 0 && bytes.Compare(wraps[i-1].rkid, rk) >= 0 {
			return nil, nil, nil, pe("bad_tpc", "frame: wraps not strictly ascending by rkid")
		}
		wraps = append(wraps, frameWrap{rk, en, ct})
	}
	return encC, ctC, wraps, nil
}

// busCheckPublish is what §12.3/§12.4/§12.5 have the bus check on a sealed pub, from public data:
// bh/blen, tpc shape, the frame, nw, tent current, aud, and the rkid set.
func busCheckPublish(chain []*topicEntry, ids map[string]*sealedIdent, tpcB, body, bh []byte, blen int64) error {
	h := sha256.Sum256(body)
	if !bytes.Equal(h[:], bh) || int64(len(body)) != blen {
		return pe("body_mismatch", "bh/blen do not match the body (§5.2)")
	}
	tv, err := cbor.Decode(tpcB)
	if err != nil {
		return pe("bad_cbor", "tpc: %v", err)
	}
	tm, ok := tv.(*cbor.Map)
	if !ok {
		return hbad("tpc", "not a map")
	}
	if err := checkTpc(tm); err != nil {
		return err
	}
	tent, _ := tm.Get(cbor.Int(2))
	nw, _ := tm.Get(cbor.Int(3))
	aud, _ := tm.Get(cbor.Int(4))
	_, _, wraps, err := parseFrame(body)
	if err != nil {
		return err
	}
	if uint64(len(wraps)) != nw.(uint64) {
		return pe("bad_tpc", "tpc.nw %d, frame carries %d wraps", nw, len(wraps))
	}
	cur := chain[len(chain)-1]
	if !bytes.Equal(tent.([]byte), cur.tent) {
		return pe("stale_membership", "tpc.tent is not the current entry")
	}
	if cur.audited {
		if ab, ok := aud.([]byte); !ok || !bytes.Equal(ab, cur.auditorKid) {
			return pe("bad_tpc", "tpc.aud is not kid(auditor_pk)")
		}
	} else if aud != nil {
		return pe("bad_tpc", "tpc.aud is not null on an unaudited topic")
	}
	want := map[string]bool{}
	for _, m := range cur.members {
		id := ids[m]
		if id == nil {
			return pe("membership_mismatch", "member %q has no KEM key", m)
		}
		want[hexs(id.kem.kid)] = true
	}
	if cur.audited {
		want[hexs(cur.auditorKid)] = true
	}
	got := map[string]bool{}
	for _, w := range wraps {
		got[hexs(w.rkid)] = true
	}
	if len(got) != len(want) {
		return pe("membership_mismatch", "rkid set has %d kids, want %d", len(got), len(want))
	}
	for k := range want {
		if !got[k] {
			return pe("membership_mismatch", "no wrap for %s", k)
		}
	}
	return nil
}

func checkSealed(dir string, f File, r *Result) {
	if V(f).Has("vectors") {
		r.fail("(file)", "topics/sealed.json now has a vectors array; the checker reads its own parts")
	}
	fv := V(f)
	bus := fv.Str("bus_id")
	key := fv.Str("topic")
	ids := map[string]*sealedIdent{}
	syn := func(name string) V { return V{"name": name} }

	// Identities: seeds follow the file's label rule and rebuild the published keys.
	for _, a := range fv.List("identities") {
		iv := asV(a)
		id := iv.Str("id")
		r.runVec(syn("identity/"+id), func(V) error {
			k, err := kemFrom(iv.Map("kem"))
			if err != nil {
				return err
			}
			if err := eqHex("kem seed label", labelSeed(id+"/kem"), iv.Map("kem").Str("seed")); err != nil {
				return err
			}
			seed := iv.Hex("sig_seed")
			if err := eqHex("sig seed label", labelSeed(id+"/sig"), iv.Str("sig_seed")); err != nil {
				return err
			}
			pk := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
			if err := eqHex("sig_cose_key", coseKeyEd25519(pk), iv.Str("sig_cose_key")); err != nil {
				return err
			}
			if err := eqHex("sig_kid", edKid(pk), iv.Str("sig_kid")); err != nil {
				return err
			}
			ids[id] = &sealedIdent{id, k, pk, edKid(pk)}
			return nil
		})
	}
	var auditor, master *kemKey
	r.runVec(syn("auditor"), func(V) error {
		k, err := kemFrom(fv.Map("auditor"))
		if err == nil {
			err = eqHex("auditor seed label", labelSeed("topic-auditor"), hexs(k.seed))
		}
		auditor = k
		return err
	})
	r.runVec(syn("auditor_master"), func(V) error {
		k, err := kemFrom(fv.Map("auditor_master"))
		if err == nil {
			err = eqHex("auditor_master seed label", labelSeed("auditor-master"), hexs(k.seed))
		}
		master = k
		return err
	})

	// Topic entries: each verifies alone, and 1 → 2 is a chain.
	var entries []*topicEntry
	var signedAll [][]byte
	for i, a := range fv.List("topic_entries") {
		ev := asV(a)
		signedAll = append(signedAll, ev.Hex("signed"))
		r.runVec(syn(fmt.Sprintf("topic_entries[%d]", i)), func(V) error {
			t, err := parseTopicEntry(ev.Hex("signed"), bus, ids)
			if err != nil {
				return err
			}
			if err := eqHex("payload", t.e.Payload, ev.Str("payload")); err != nil {
				return err
			}
			if err := eqHex("entry_hash", t.e.Hash, ev.Str("entry_hash")); err != nil {
				return err
			}
			if err := eqHex("tent", t.tent, ev.Str("tent")); err != nil {
				return err
			}
			if t.key != key {
				return fmt.Errorf("topic %q", t.key)
			}
			if t.audited {
				if auditor == nil || master == nil {
					return fmt.Errorf("auditor keys did not check")
				}
				if !bytes.Equal(t.auditorPk, auditor.cose) || !bytes.Equal(t.master, master.kid) {
					return fmt.Errorf("auditor_pk/auditor_master are not the file's auditor keys")
				}
				if err := eqHex("wrap", t.wrap, fv.Map("wrapped_auditor_key").Str("wrap")); err != nil {
					return err
				}
			}
			entries = append(entries, t)
			return nil
		})
	}
	r.runVec(syn("topic_entries chain [0,1]"), func(V) error {
		c, err := topicChain(signedAll[:2], bus, ids)
		if err != nil {
			return err
		}
		if len(c[1].members) != 1 || c[1].members[0] != "alice" {
			return fmt.Errorf("entry 2 members %v", c[1].members)
		}
		return nil
	})

	// §12.4 wrapped auditor key.
	wv := fv.Map("wrapped_auditor_key")
	r.runVec(syn("wrapped_auditor_key"), func(V) error {
		if auditor == nil || master == nil || len(entries) == 0 {
			return fmt.Errorf("prerequisites did not check")
		}
		owner := entries[0].owner
		info := "plasma-core/1/" + bus + "/topic-auditor/" + owner + "/" + key
		if wv.Str("info_a") != info {
			return fmt.Errorf("info_a %q, want %q", wv.Str("info_a"), info)
		}
		aad := cbor.MustEncode([]any{key, owner, auditor.kid})
		if err := eqHex("aad_a", aad, wv.Str("aad_a")); err != nil {
			return err
		}
		if err := eqHex("eseed label", labelEseed("eseed/auditor-key"), wv.Str("eseed")); err != nil {
			return err
		}
		enc, ct, err := wcrypto.SealDerand(master.pk, []byte(info), aad, auditor.seed, wv.Hex("eseed"))
		if err != nil {
			return err
		}
		if err := eqHex("enc", enc, wv.Str("enc")); err != nil {
			return err
		}
		if err := eqHex("ct", ct, wv.Str("ct")); err != nil {
			return err
		}
		blob := cbor.MustEncode([]any{enc, ct})
		if err := eqHex("blob", blob, wv.Str("blob")); err != nil {
			return err
		}
		h := sha256.Sum256(blob)
		if err := eqHex("wrap", h[:], wv.Str("wrap")); err != nil {
			return err
		}
		pt, err := wcrypto.Open(master.seed, enc, []byte(info), aad, ct)
		if err != nil {
			return err
		}
		k, err := wcrypto.XWingPublicKey(pt)
		if err != nil || !bytes.Equal(kidOf(coseKeyKEM(k)), auditor.kid) {
			return fmt.Errorf("the unwrapped seed does not re-derive the auditor kid")
		}
		return nil
	})

	// §12.3 publish, rebuilt byte for byte.
	pv := fv.Map("publish")
	var ms []byte
	var body []byte
	snd := pv.Str("snd")
	aad := []byte(nil)
	r.runVec(syn("publish/content"), func(V) error {
		mk, err := kemFrom(pv.Map("message_key"))
		if err != nil {
			return err
		}
		if err := eqHex("ms label", labelSeed("message"), hexs(mk.seed)); err != nil {
			return err
		}
		ms = mk.seed
		if pv.Str("rcp") != "topic:"+key {
			return fmt.Errorf("rcp %q", pv.Str("rcp"))
		}
		aad = cbor.MustEncode([]any{pv.Hex("txn"), uint64(anyUint(pv["step"])), uint64(anyUint(pv["seq"])), snd, pv.Str("rcp")})
		if err := eqHex("aad", aad, pv.Str("aad")); err != nil {
			return err
		}
		info := "plasma-core/1/" + bus + "/topic-content/" + snd + "/" + key + "/" + hexs(entries[0].tent)
		if pv.Str("info_c") != info {
			return fmt.Errorf("info_c %q, want %q", pv.Str("info_c"), info)
		}
		if err := eqHex("eseed_c = eseed(ms, topic-content)", eseed64(ms, "topic-content"), pv.Str("eseed_c")); err != nil {
			return err
		}
		enc, ct, err := wcrypto.SealDerand(mk.pk, []byte(info), aad, pv.Hex("plaintext"), pv.Hex("eseed_c"))
		if err != nil {
			return err
		}
		if err := eqHex("enc_c", enc, pv.Str("enc_c")); err != nil {
			return err
		}
		return eqHex("ct_c", ct, pv.Str("ct_c"))
	})
	var wraps []frameWrap
	for _, a := range pv.List("wraps") {
		w := asV(a)
		reader := w.Str("reader")
		r.runVec(syn("publish/wrap/"+reader), func(V) error {
			var pk, rkid []byte
			if reader == "auditor" {
				pk, rkid = auditor.pk, auditor.kid
			} else if id := ids[reader]; id != nil {
				pk, rkid = id.kem.pk, id.kem.kid
			} else {
				return fmt.Errorf("unknown reader %q", reader)
			}
			if err := eqHex("rkid", rkid, w.Str("rkid")); err != nil {
				return err
			}
			info := "plasma-core/1/" + bus + "/topic-wrap/" + snd + "/" + key + "/" + hexs(rkid)
			if w.Str("info_w") != info {
				return fmt.Errorf("info_w %q, want %q", w.Str("info_w"), info)
			}
			if err := eqHex("eseed = eseed(ms, wrap/rkid)", eseed64(ms, "wrap/"+hexs(rkid)), w.Str("eseed")); err != nil {
				return err
			}
			enc, ct, err := wcrypto.SealDerand(pk, []byte(info), aad, ms, w.Hex("eseed"))
			if err != nil {
				return err
			}
			if err := eqHex("enc", enc, w.Str("enc")); err != nil {
				return err
			}
			if err := eqHex("ct", ct, w.Str("ct")); err != nil {
				return err
			}
			wraps = append(wraps, frameWrap{rkid, enc, ct})
			return nil
		})
	}
	r.runVec(syn("publish/frame"), func(V) error {
		sort.Slice(wraps, func(i, j int) bool { return bytes.Compare(wraps[i].rkid, wraps[j].rkid) < 0 })
		wl := []any{}
		for _, w := range wraps {
			wl = append(wl, []any{w.rkid, w.enc, w.ct})
		}
		body = cbor.MustEncode([]any{pv.Hex("enc_c"), pv.Hex("ct_c"), wl})
		if err := eqHex("body", body, pv.Str("body")); err != nil {
			return err
		}
		h := sha256.Sum256(body)
		if err := eqHex("bh", h[:], pv.Str("bh")); err != nil {
			return err
		}
		if int64(len(body)) != anyUint(pv["blen"]) {
			return fmt.Errorf("blen %v, body is %d", pv["blen"], len(body))
		}
		tpc := cbor.MustEncode(cbor.M(cbor.Int(1), uint64(1), cbor.Int(2), entries[0].tent,
			cbor.Int(3), uint64(len(wraps)), cbor.Int(4), auditor.kid))
		return eqHex("tpc", tpc, pv.Str("tpc"))
	})
	// §6.4/§12.3: every encapsulation is derived from ms, so a member can re-create the
	// auditor wrap byte for byte; checked again here as one vector.
	r.runVec(syn("publish/eseeds derived from ms (§6.4, §12.3)"), func(V) error {
		var bad []string
		if !bytes.Equal(eseed64(ms, "topic-content"), pv.Hex("eseed_c")) {
			bad = append(bad, "eseed_c")
		}
		for _, a := range pv.List("wraps") {
			w := asV(a)
			if !bytes.Equal(eseed64(ms, "wrap/"+w.Str("rkid")), w.Hex("eseed")) {
				bad = append(bad, "wrap/"+w.Str("reader"))
			}
		}
		if len(bad) > 0 {
			return fmt.Errorf("eseeds %v are not HKDF(ms, \"plasma-core/1/eseed/\" ‖ lbl); a member re-sealing the auditor wrap from ms gets other bytes and must refuse audit_wrap_invalid", bad)
		}
		return nil
	})
	// Opens: each reader finds its rkid, opens its wrap, rebuilds sk_m and opens ct_c.
	for _, a := range fv.List("opens") {
		o := asV(a)
		reader := o.Str("reader")
		r.runVec(syn("opens/"+reader), func(V) error {
			encC, ctC, fw, err := parseFrame(body)
			if err != nil {
				return err
			}
			var w *frameWrap
			for i := range fw {
				if hexs(fw[i].rkid) == o.Str("rkid") {
					w = &fw[i]
				}
			}
			if w == nil {
				return pe("unknown_rkid", "no wrap for %s", o.Str("rkid"))
			}
			info := "plasma-core/1/" + bus + "/topic-wrap/" + snd + "/" + key + "/" + o.Str("rkid")
			// opens[].seed is the seed the reader recovers (ms); the reader opens with its own KEM key.
			var own []byte
			if reader == "auditor" {
				own = auditor.seed
			} else if id := ids[reader]; id != nil {
				own = id.kem.seed
			} else {
				return fmt.Errorf("unknown reader %q", reader)
			}
			seed, err := wcrypto.Open(own, w.enc, []byte(info), aad, w.ct)
			if err != nil {
				return fmt.Errorf("open wrap: %v", err)
			}
			if err := eqHex("recovered seed", seed, o.Str("seed")); err != nil {
				return err
			}
			if pk, err := wcrypto.XWingPublicKey(seed); err != nil || !bytes.Equal(coseKeyKEM(pk), pv.Map("message_key").Hex("cose_key")) {
				return fmt.Errorf("pk_m != KeyGenDerand(seed)")
			}
			infoC := "plasma-core/1/" + bus + "/topic-content/" + snd + "/" + key + "/" + hexs(entries[0].tent)
			pt, err := wcrypto.Open(seed, encC, []byte(infoC), aad, ctC)
			if err != nil {
				return fmt.Errorf("open ct_c: %v", err)
			}
			return eqHex("plaintext", pt, o.Str("plaintext"))
		})
	}
	// The bus's checks: the positive publish is accepted, each negative refused with its code.
	r.runVec(syn("publish accepted by the bus checks"), func(V) error {
		c, err := topicChain(signedAll[:1], bus, ids)
		if err != nil {
			return err
		}
		return busCheckPublish(c, ids, pv.Hex("tpc"), pv.Hex("body"), pv.Hex("bh"), anyUint(pv["blen"]))
	})
	for _, a := range fv.List("negatives") {
		n := asV(a)
		r.runVec(n, func(n V) error {
			var signed [][]byte
			for _, s := range n.List("topic_chain") {
				signed = append(signed, mustHex(s.(string)))
			}
			c, err := topicChain(signed, bus, ids)
			if err != nil {
				return fmt.Errorf("topic_chain: %v", err)
			}
			err = busCheckPublish(c, ids, n.Hex("tpc"), n.Hex("body"), n.Hex("bh"), anyUint(n["blen"]))
			return expectCode(err, n.Str("code"))
		})
	}
	r.Parts = true
	r.note("no vectors array; checked as parts. Absent cases: unknown_rkid, audit_wrap_invalid, not_member, topic_reserved, topic_taken; the unaudited-topic deployment akid (§6.4) is not in the file, so its rkid set is the members alone")
}

func anyUint(x any) int64 {
	var s string
	switch v := x.(type) {
	case string:
		s = v
	case fmt.Stringer:
		s = v.String()
	default:
		panic(fmt.Sprintf("not a uint: %v", x))
	}
	var n int64
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n < 0 {
		panic(fmt.Sprintf("not a uint: %q", s))
	}
	return n
}
