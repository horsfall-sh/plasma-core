// SPDX-License-Identifier: AGPL-3.0-only

// Package wcrypto holds the cryptography goverify needs beyond the Go standard library and
// x/crypto: the protocol §4 Ed25519 verification rule, X-Wing and HPKE suite 1. Written from
// spec/protocol.md, RFC 8032, RFC 9180, draft-connolly-cfrg-xwing-kem and draft-ietf-hpke-pq;
// it shares no code with the Rust crates.
package wcrypto

import (
	"crypto/ed25519"
	"errors"
	"math/big"
)

var (
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edL = func() *big.Int {
		l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
		return l
	}()
	edD = func() *big.Int {
		n := big.NewInt(-121665)
		d := new(big.Int).ModInverse(big.NewInt(121666), edP)
		n.Mul(n, d)
		return n.Mod(n, edP)
	}()
	sqrtM1 = new(big.Int).Exp(big.NewInt(2), new(big.Int).Div(new(big.Int).Sub(edP, big.NewInt(1)), big.NewInt(4)), edP)
)

type edPoint struct{ x, y *big.Int }

func leInt(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(r)
}

// decodePoint decodes an RFC 8032 §5.1.3 point, failing on y >= p (non-canonical), on a
// point not on the curve and on x = 0 with the sign bit set.
func decodePoint(enc []byte) (edPoint, error) {
	if len(enc) != 32 {
		return edPoint{}, errors.New("point length")
	}
	b := append([]byte(nil), enc...)
	sign := b[31] >> 7
	b[31] &= 0x7f
	y := leInt(b)
	if y.Cmp(edP) >= 0 {
		return edPoint{}, errors.New("non-canonical point encoding (y >= p)")
	}
	y2 := new(big.Int).Mul(y, y)
	u := new(big.Int).Sub(y2, big.NewInt(1))
	u.Mod(u, edP)
	v := new(big.Int).Mul(edD, y2)
	v.Add(v, big.NewInt(1)).Mod(v, edP)
	x2 := new(big.Int).Mul(u, new(big.Int).ModInverse(v, edP))
	x2.Mod(x2, edP)
	x := new(big.Int).Exp(x2, new(big.Int).Div(new(big.Int).Add(edP, big.NewInt(3)), big.NewInt(8)), edP)
	chk := new(big.Int).Mul(x, x)
	chk.Mod(chk, edP)
	if chk.Cmp(x2) != 0 {
		x.Mul(x, sqrtM1).Mod(x, edP)
		chk.Mul(x, x).Mod(chk, edP)
		if chk.Cmp(x2) != 0 {
			return edPoint{}, errors.New("not on curve")
		}
	}
	if x.Sign() == 0 && sign == 1 {
		return edPoint{}, errors.New("x = 0 with sign bit set")
	}
	if uint(x.Bit(0)) != uint(sign) {
		x.Sub(edP, x)
	}
	return edPoint{x, y}, nil
}

func (a edPoint) add(b edPoint) edPoint {
	x1y2 := new(big.Int).Mul(a.x, b.y)
	y1x2 := new(big.Int).Mul(a.y, b.x)
	x1x2 := new(big.Int).Mul(a.x, b.x)
	y1y2 := new(big.Int).Mul(a.y, b.y)
	t := new(big.Int).Mul(edD, x1x2)
	t.Mul(t, y1y2).Mod(t, edP)
	dx := new(big.Int).Add(big.NewInt(1), t)
	dy := new(big.Int).Sub(big.NewInt(1), t)
	dx.Mod(dx, edP)
	dy.Mod(dy, edP)
	x3 := new(big.Int).Add(x1y2, y1x2)
	x3.Mul(x3, new(big.Int).ModInverse(dx, edP)).Mod(x3, edP)
	y3 := new(big.Int).Add(y1y2, x1x2)
	y3.Mul(y3, new(big.Int).ModInverse(dy, edP)).Mod(y3, edP)
	return edPoint{x3, y3}
}

func (a edPoint) isIdentity() bool { return a.x.Sign() == 0 && a.y.Cmp(big.NewInt(1)) == 0 }

func (a edPoint) mul(k *big.Int) edPoint {
	r := edPoint{big.NewInt(0), big.NewInt(1)}
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = r.add(r)
		if k.Bit(i) == 1 {
			r = r.add(a)
		}
	}
	return r
}

func smallOrder(p edPoint) bool { return p.mul(big.NewInt(8)).isIdentity() }

// CheckPublicKey applies the §4 per-signature checks to a public key: canonical encoding and
// not of small order.
func CheckPublicKey(pk []byte) error {
	A, err := decodePoint(pk)
	if err != nil {
		return err
	}
	if smallOrder(A) {
		return errors.New("small-order public key")
	}
	return nil
}

// CheckEnrolKey is the §4 registry rule for a signing key: canonical, not small order and
// torsion-free ([L]A = identity).
func CheckEnrolKey(pk []byte) error {
	if err := CheckPublicKey(pk); err != nil {
		return err
	}
	A, _ := decodePoint(pk)
	if !A.mul(edL).isIdentity() {
		return errors.New("public key is not torsion-free")
	}
	return nil
}

// VerifyStrict is the protocol §4 Ed25519 rule: reject S >= L, non-canonical R or A,
// small-order R or A (all on the raw bytes, before the library call), then the cofactorless
// RFC 8032 equation (Go's crypto/ed25519 is cofactorless and compares the encoding of R).
func VerifyStrict(pk, msg, sig []byte) error {
	if len(pk) != 32 {
		return errors.New("public key length")
	}
	if len(sig) != 64 {
		return errors.New("signature length")
	}
	if leInt(sig[32:]).Cmp(edL) >= 0 {
		return errors.New("S >= L")
	}
	R, err := decodePoint(sig[:32])
	if err != nil {
		return errors.New("R: " + err.Error())
	}
	if smallOrder(R) {
		return errors.New("R of small order")
	}
	if err := CheckPublicKey(pk); err != nil {
		return errors.New("A: " + err.Error())
	}
	if !ed25519.Verify(ed25519.PublicKey(pk), msg, sig) {
		return errors.New("signature equation fails")
	}
	return nil
}
