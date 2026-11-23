// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"plasma-core/conformance/goverify/internal/cbor"
)

// §8 send plan: the request (§7.4 steps 2–6), then step 7 for the Message it carries, the
// §8.4 classification against the step already stored at (txn, step), the envelope ts window
// (after the classification), the body binding, and the §8.2 chain checks.

type planVerdict struct {
	outcome string // fresh, exact_retry, step_taken, fork
	msgID   []byte
	other   []byte
	resign  bool
}

// headerExceptNonceTs is the header payload map without nonce (8) and ts (9), re-encoded
// deterministically, so two headers compare as "one statement" (§8.4).
func headerExceptNonceTs(payload []byte) ([]byte, error) {
	v, err := cbor.Decode(payload)
	if err != nil {
		return nil, err
	}
	m, ok := v.(*cbor.Map)
	if !ok {
		return nil, errors.New("header is not a map")
	}
	m = m.Clone()
	m.Del(cbor.Int(8))
	m.Del(cbor.Int(9))
	return cbor.Encode(m)
}

func viewKey(view V, kid []byte, owner string) []byte {
	for _, k := range view.List("keys") {
		kv := asV(k)
		if kv.Str("owner") == owner && bytes.Equal(mustHex(kv.Str("kid")), kid) {
			return mustHex(kv.Str("pk"))
		}
	}
	return nil
}

func sendPlan(in V) (*planVerdict, error) {
	bus, now, view, ch := in.Str("bus_id"), in.Num("now"), in.Map("view"), in.Map("chain")
	req := in.Hex("request")
	// The vectors carry no store_epoch: the nonce store is taken as warm.
	bv := busValidate(req, bus, now, -1<<40, view)
	if bv.err != nil {
		return nil, bv.err
	}
	if bv.q.Op != "send" {
		return nil, fmt.Errorf("request op is %q, not send", bv.q.Op)
	}
	rs, _ := parseSign1(req, contentType("req"))
	// §7.4 step 6: transaction membership needs the envelope's txn, so it is read from the
	// Message here; the step-1 opener may be anyone.
	msgBytes := cbor.MustEncode(bv.q.Args)
	msg, err := parseMessage(msgBytes)
	if err != nil {
		return nil, err
	}
	if len(msg.Env) > maxEnvelope {
		return nil, hbad("envelope", "%d bytes > 4 KiB", len(msg.Env))
	}
	es, err := parseSign1(msg.Env, contentType("msg"))
	if err != nil {
		return nil, err
	}
	h, err := parseHeader(es.Payload)
	if err != nil {
		return nil, err
	}
	parties := map[string]bool{}
	for _, p := range ch.List("parties") {
		parties[p.(string)] = true
	}
	lastStep := ch.Num("last_step")
	if lastStep > 0 && !parties[bv.q.Snd] {
		return nil, pe("not_party", "%s is not a party", bv.q.Snd)
	}
	// Step 7: caller_mismatch, then the envelope kid and signature (msg domain).
	if h.Snd != bv.q.Snd || !bytes.Equal(es.Kid, rs.Kid) {
		return nil, pe("caller_mismatch", "request %s, envelope %s", bv.q.Snd, h.Snd)
	}
	pk := viewKey(view, es.Kid, h.Snd)
	if pk == nil {
		return nil, pe("unknown_kid", "envelope kid")
	}
	if err := verifySign1(es, pk, domain(bus, "msg")); err != nil {
		return nil, err
	}
	id := sha256.Sum256(msg.Env)
	out := &planVerdict{msgID: id[:]}
	// §8.4 classification against the stored step, before the ts window.
	if !ch.IsNull("existing") {
		ex := ch.Map("existing")
		exEnv := ex.Hex("envelope")
		exID := sha256.Sum256(exEnv)
		if err := eqHex("existing.msg_id", exID[:], ex.Str("msg_id")); err != nil {
			return nil, err
		}
		if bytes.Equal(exID[:], id[:]) {
			out.outcome = "exact_retry"
			return out, nil
		}
		if ex.Str("sender") != h.Snd {
			out.outcome = "step_taken"
			return out, nil
		}
		xs, err := parseSign1(exEnv, contentType("msg"))
		if err != nil {
			return nil, fmt.Errorf("existing envelope: %v", err)
		}
		a, err1 := headerExceptNonceTs(xs.Payload)
		b, err2 := headerExceptNonceTs(es.Payload)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("header compare: %v %v", err1, err2)
		}
		if bytes.Equal(a, b) {
			out.outcome, out.resign = "step_taken", true
			return out, nil
		}
		out.outcome, out.other = "fork", exID[:]
		return out, nil
	}
	if d := now - h.Ts; d > 60 || d < -60 {
		return nil, pe("stale_ts", "envelope ts %+d s from the bus clock", -d)
	}
	if msg.HasBody != (h.Blen > 0) || uint64(len(msg.Body)) != h.Blen {
		return nil, pe("body_mismatch", "blen")
	}
	if h.Blen > 0 {
		if d := sha256.Sum256(msg.Body); !bytes.Equal(d[:], h.Bh) {
			return nil, pe("body_mismatch", "bh")
		}
	}
	// Step 8: the §8.2 chain checks.
	if int64(h.Step) != lastStep+1 {
		return nil, pe("bad_step", "step %d, head %d", h.Step, lastStep)
	}
	if ch.IsNull("last_step_hash") {
		if h.Psh != nil {
			return nil, pe("bad_prev", "psh set at step 1")
		}
	} else if !bytes.Equal(h.Psh, ch.Hex("last_step_hash")) {
		return nil, pe("bad_prev", "psh is not the head's step hash")
	}
	if int64(h.Seq) != ch.Num("last_seq_of_sender")+1 {
		return nil, pe("seq_gap", "seq %d, last %d", h.Seq, ch.Num("last_seq_of_sender"))
	}
	out.outcome = "fresh"
	return out, nil
}

func checkChain(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			ex := v.Exp()
			pv, err := sendPlan(v.In())
			if v.Neg() {
				if ex.Bool("security") {
					return errors.New("no §8 negative here is a security event; vector says one is")
				}
				return expectCode(err, ex.Str("error"))
			}
			if err != nil {
				return err
			}
			if pv.outcome != ex.Str("outcome") {
				return fmt.Errorf("outcome %s, want %s", pv.outcome, ex.Str("outcome"))
			}
			if err := eqHex("msg_id", pv.msgID, ex.Str("msg_id")); err != nil {
				return err
			}
			if ex.Has("resign") && ex.Bool("resign") != pv.resign {
				return fmt.Errorf("resign %v, want %v", pv.resign, ex.Bool("resign"))
			}
			if pv.resign && !ex.Has("resign") {
				return errors.New("resign set, vector has none")
			}
			if ex.Has("other") {
				return eqHex("other", pv.other, ex.Str("other"))
			} else if pv.other != nil {
				return errors.New("other set, vector has none")
			}
			return nil
		})
	}
}
