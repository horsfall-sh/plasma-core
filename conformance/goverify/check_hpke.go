// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"fmt"
	"strconv"

	"plasma-core/conformance/goverify/internal/cbor"
	"plasma-core/conformance/goverify/internal/wcrypto"
)

// sealInfo is the §6.2 info string.
func sealInfo(busID, snd, rcp string, rkid []byte) []byte {
	return []byte("plasma-core/1/" + busID + "/seal/" + snd + "/" + rcp + "/" + hexs(rkid))
}

// slotAAD is the §6.2 slot aad: deterministic CBOR of [txn, step, seq, snd, rcp].
func slotAAD(txn []byte, step, seq uint64, snd, rcp string) []byte {
	return cbor.MustEncode([]any{txn, step, seq, snd, rcp})
}

func checkHPKEGenerated(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			step, err := strconv.ParseUint(in.Str("step"), 10, 64)
			if err != nil {
				return err
			}
			seq, err := strconv.ParseUint(in.Str("seq"), 10, 64)
			if err != nil {
				return err
			}
			pk, err := wcrypto.XWingPublicKey(in.Hex("kem_seed"))
			if err != nil {
				return err
			}
			info := sealInfo(in.Str("bus_id"), in.Str("snd"), in.Str("rcp"), in.Hex("rkid"))
			aad := slotAAD(in.Hex("txn"), step, seq, in.Str("snd"), in.Str("rcp"))
			enc, ct, err := wcrypto.SealDerand(pk, info, aad, in.Hex("pt"), in.Hex("eseed"))
			if err != nil {
				return err
			}
			pt, err := wcrypto.Open(in.Hex("kem_seed"), enc, info, aad, ct)
			if err != nil {
				return fmt.Errorf("open: %v", err)
			}
			if !bytes.Equal(pt, in.Hex("pt")) {
				return fmt.Errorf("open: plaintext differs")
			}
			return first(eqHex("kem_pk", pk, ex.Str("kem_pk")), eqHex("info", info, ex.Str("info")),
				eqHex("aad", aad, ex.Str("aad")), eqHex("enc", enc, ex.Str("enc")), eqHex("ct", ct, ex.Str("ct")))
		})
	}
}
