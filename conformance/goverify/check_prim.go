// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha3"
	"fmt"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"

	"plasma-core/conformance/goverify/internal/mlkem"
	"plasma-core/conformance/goverify/internal/wcrypto"
)

func checkRFC(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			switch {
			case strings.HasPrefix(v.Name(), "x25519-"):
				a, err := wcrypto.X25519(in.Hex("alice_priv"), nil)
				if err != nil {
					return err
				}
				b, err := wcrypto.X25519(in.Hex("bob_priv"), nil)
				if err != nil {
					return err
				}
				s1, err := wcrypto.X25519(in.Hex("alice_priv"), b)
				if err != nil {
					return err
				}
				s2, err := wcrypto.X25519(in.Hex("bob_priv"), a)
				if err != nil {
					return err
				}
				if !bytes.Equal(s1, s2) {
					return fmt.Errorf("shared secrets differ")
				}
				return first(eqHex("alice_pub", a, ex.Str("alice_pub")), eqHex("bob_pub", b, ex.Str("bob_pub")), eqHex("shared", s1, ex.Str("shared")))
			case strings.HasPrefix(v.Name(), "ed25519-"):
				sk := ed25519.NewKeyFromSeed(in.Hex("sk"))
				pk := sk.Public().(ed25519.PublicKey)
				sig := ed25519.Sign(sk, in.Hex("msg"))
				if err := wcrypto.VerifyStrict(pk, in.Hex("msg"), sig); err != nil {
					return fmt.Errorf("own signature fails the §4 rule: %v", err)
				}
				return first(eqHex("pk", pk, ex.Str("pk")), eqHex("sig", sig, ex.Str("sig")))
			case strings.HasPrefix(v.Name(), "hkdf-sha256-"):
				l := int(in.Hex("L")[0])
				prk, err := hkdf.Extract(sha256.New, in.Hex("ikm"), in.Hex("salt"))
				if err != nil {
					return err
				}
				okm, err := hkdf.Expand(sha256.New, prk, string(in.Hex("info")), l)
				if err != nil {
					return err
				}
				return first(eqHex("prk", prk, ex.Str("prk")), eqHex("okm", okm, ex.Str("okm")))
			case strings.HasPrefix(v.Name(), "chacha20poly1305-"):
				a, err := chacha20poly1305.New(in.Hex("key"))
				if err != nil {
					return err
				}
				out := a.Seal(nil, in.Hex("nonce"), in.Hex("pt"), in.Hex("aad"))
				ct, tag := out[:len(out)-16], out[len(out)-16:]
				return first(eqHex("ct_prefix16", ct[:16], ex.Str("ct_prefix16")), eqHex("tag", tag, ex.Str("tag")))
			}
			return errUnchecked("unknown primitive vector")
		})
	}
	// There is no sha3 vector file (§14 lists primitives/sha3.json as pending); X-Wing and
	// ML-KEM below exercise SHA3-256/512 and SHAKE. A FIPS 202 known answer guards the stdlib.
	if hexs(func() []byte { s := sha3.Sum256([]byte("abc")); return s[:] }()) != "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" {
		r.fail("(sha3 self-test)", "SHA3-256(abc) known answer")
	}
}

func first(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func checkEdEdge(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in := v.In()
			err := wcrypto.VerifyStrict(in.Hex("pk"), in.Hex("msg"), in.Hex("sig"))
			want := v.Exp().Bool("verify")
			if (err == nil) != want {
				return fmt.Errorf("§4 rule gives verify=%v (%v), vector says %v", err == nil, err, want)
			}
			if v.Neg() == want {
				return fmt.Errorf("negative flag %v inconsistent with verify %v", v.Neg(), want)
			}
			return nil
		})
	}
}

func checkMLKEM(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			switch {
			case strings.HasPrefix(v.Name(), "keygen-"):
				var d, z [32]byte
				copy(d[:], in.Hex("d"))
				copy(z[:], in.Hex("z"))
				dk := mlkem.GenerateKeyInternal768(&d, &z)
				return first(eqHex("ek", dk.EncapsulationKey().Bytes(), ex.Str("ek")),
					eqHex("dk", mlkem.TestingOnlyExpandedBytes768(dk), ex.Str("dk")))
			case strings.HasPrefix(v.Name(), "encaps-"):
				ek, err := mlkem.NewEncapsulationKey768(in.Hex("ek"))
				if err != nil {
					return err
				}
				var m [32]byte
				copy(m[:], in.Hex("m"))
				k, c := ek.EncapsulateInternal(&m)
				return first(eqHex("c", c, ex.Str("c")), eqHex("k", k, ex.Str("k")))
			case strings.HasPrefix(v.Name(), "decaps-"):
				dk, err := mlkem.TestingOnlyNewDecapsulationKey768(in.Hex("dk"))
				if err != nil {
					return err
				}
				k, err := dk.Decapsulate(in.Hex("c"))
				if err != nil {
					return err
				}
				return eqHex("k", k, ex.Str("k"))
			case strings.HasPrefix(v.Name(), "ekcheck-"):
				// FIPS 203 §7.2: length, and ByteEncode12(ByteDecode12(t)) == t (every
				// coefficient < q). Done here on the raw bytes, independently of the parser.
				ek := in.Hex("ek")
				valid := len(ek) == 1184 && coeffsBelowQ(ek[:1152])
				_, perr := mlkem.NewEncapsulationKey768(ek)
				if valid != (perr == nil) {
					return fmt.Errorf("modulus check %v but parser says %v", valid, perr)
				}
				if valid != ex.Bool("valid") {
					return fmt.Errorf("ek check gives %v, vector says %v", valid, ex.Bool("valid"))
				}
				return nil
			case strings.HasPrefix(v.Name(), "dkcheck-"):
				// FIPS 203 §7.3: length, and H(ek) == the stored hash.
				dk := in.Hex("dk")
				valid := len(dk) == 2400
				if valid {
					h := sha3.Sum256(dk[1152 : 1152+1184])
					valid = bytes.Equal(h[:], dk[1152+1184:1152+1184+32])
				}
				if valid != ex.Bool("valid") {
					return fmt.Errorf("dk check gives %v, vector says %v", valid, ex.Bool("valid"))
				}
				return nil
			}
			return errUnchecked("unknown ML-KEM vector kind")
		})
	}
}

func coeffsBelowQ(b []byte) bool {
	for i := 0; i+3 <= len(b); i += 3 {
		d1 := uint16(b[i]) | uint16(b[i+1]&0x0f)<<8
		d2 := uint16(b[i+1]>>4) | uint16(b[i+2])<<4
		if d1 >= 3329 || d2 >= 3329 {
			return false
		}
	}
	return true
}

func checkXWing(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			pk, err := wcrypto.XWingPublicKey(in.Hex("seed"))
			if err != nil {
				return err
			}
			ss, ct, err := wcrypto.XWingEncapDerand(pk, in.Hex("eseed"))
			if err != nil {
				return err
			}
			ss2, err := wcrypto.XWingDecap(ex.Hex("sk"), ex.Hex("ct"))
			if err != nil {
				return err
			}
			return first(eqHex("pk", pk, ex.Str("pk")), eqHex("sk", in.Hex("seed"), ex.Str("sk")),
				eqHex("ct", ct, ex.Str("ct")), eqHex("ss", ss, ex.Str("ss")), eqHex("decapsulated ss", ss2, ex.Str("ss")))
		})
	}
}

func checkHPKESuite1(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			skR := wcrypto.DeriveKeyPairSeed(in.Hex("ikmR"))
			if err := eqHex("skRm", skR, ex.Str("skRm")); err != nil {
				return err
			}
			pkR, err := wcrypto.XWingPublicKey(skR)
			if err != nil {
				return err
			}
			if err := eqHex("pkRm", pkR, ex.Str("pkRm")); err != nil {
				return err
			}
			if err := eqHex("suite_id", wcrypto.HPKESuiteID, ex.Str("suite_id")); err != nil {
				return err
			}
			enc, sctx, err := wcrypto.SetupBaseS(pkR, in.Hex("info"), in.Hex("ikmE"))
			if err != nil {
				return err
			}
			rctx, err := wcrypto.SetupBaseR(enc, skR, in.Hex("info"))
			if err != nil {
				return err
			}
			if err := first(eqHex("enc", enc, ex.Str("enc")), eqHex("shared_secret", sctx.SharedSecret, ex.Str("shared_secret")),
				eqHex("key", sctx.Key, ex.Str("key")), eqHex("base_nonce", sctx.BaseNonce, ex.Str("base_nonce")),
				eqHex("exporter_secret", sctx.ExporterSecret, ex.Str("exporter_secret")),
				eqHex("receiver key", rctx.Key, ex.Str("key"))); err != nil {
				return err
			}
			for i, e := range ex.List("encryptions") {
				e := asV(e)
				if err := eqHex(fmt.Sprintf("encryption %d nonce", i), sctx.Nonce(), e.Str("nonce")); err != nil {
					return err
				}
				ct := sctx.Seal(e.Hex("aad"), e.Hex("pt"))
				if err := eqHex(fmt.Sprintf("encryption %d ct", i), ct, e.Str("ct")); err != nil {
					return err
				}
				pt, err := rctx.Open(e.Hex("aad"), e.Hex("ct"))
				if err != nil {
					return fmt.Errorf("open %d: %v", i, err)
				}
				if !bytes.Equal(pt, e.Hex("pt")) {
					return fmt.Errorf("open %d: plaintext differs", i)
				}
			}
			for i, e := range ex.List("exports") {
				e := asV(e)
				got := sctx.Export(e.Hex("exporter_context"), int(e.Num("L")))
				if err := eqHex(fmt.Sprintf("export %d", i), got, e.Str("exported_value")); err != nil {
					return err
				}
			}
			return nil
		})
	}
}
