// SPDX-License-Identifier: AGPL-3.0-only

package wcrypto

import (
	"crypto/ecdh"
	"crypto/sha3"
	"errors"

	"plasma-core/conformance/goverify/internal/mlkem"
)

// X-Wing (draft-connolly-cfrg-xwing-kem, the version the spec names in §6.1): X25519 +
// ML-KEM-768 with the SHA3-256 combiner.

const (
	XWingPKSize = 1216
	XWingCTSize = 1120
)

var xwingLabel = []byte(`\.//^\`)

func x25519(priv, pub []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if pub == nil {
		return k.PublicKey().Bytes(), nil
	}
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return k.ECDH(p)
}

// X25519 returns X25519(priv, pub), or the public key when pub is nil.
func X25519(priv, pub []byte) ([]byte, error) { return x25519(priv, pub) }

type xwingKeys struct {
	dk  *mlkem.DecapsulationKey768
	skX []byte
	pkM []byte
	pkX []byte
}

func xwingExpand(seed []byte) (*xwingKeys, error) {
	if len(seed) != 32 {
		return nil, errors.New("x-wing seed must be 32 bytes")
	}
	e := sha3.SumSHAKE256(seed, 96)
	var d, z [32]byte
	copy(d[:], e[0:32])
	copy(z[:], e[32:64])
	dk := mlkem.GenerateKeyInternal768(&d, &z)
	skX := e[64:96]
	pkX, err := x25519(skX, nil)
	if err != nil {
		return nil, err
	}
	return &xwingKeys{dk: dk, skX: skX, pkM: dk.EncapsulationKey().Bytes(), pkX: pkX}, nil
}

// XWingPublicKey is GenerateKeyPairDerand(seed)'s public key (pk_M || pk_X, 1216 bytes).
func XWingPublicKey(seed []byte) ([]byte, error) {
	k, err := xwingExpand(seed)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(nil), k.pkM...), k.pkX...), nil
}

func combiner(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write(xwingLabel)
	return h.Sum(nil)
}

// XWingEncapDerand encapsulates to pk with the 64-byte eseed (m || ek_X).
func XWingEncapDerand(pk, eseed []byte) (ss, ct []byte, err error) {
	if len(pk) != XWingPKSize || len(eseed) != 64 {
		return nil, nil, errors.New("x-wing encap: bad lengths")
	}
	pkM, pkX := pk[:1184], pk[1184:]
	ek, err := mlkem.NewEncapsulationKey768(pkM)
	if err != nil {
		return nil, nil, err
	}
	var m [32]byte
	copy(m[:], eseed[:32])
	ssM, ctM := ek.EncapsulateInternal(&m)
	ekX := eseed[32:64]
	ctX, err := x25519(ekX, nil)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := x25519(ekX, pkX)
	if err != nil {
		return nil, nil, err
	}
	return combiner(ssM, ssX, ctX, pkX), append(append([]byte(nil), ctM...), ctX...), nil
}

// XWingDecap decapsulates ct with the 32-byte seed.
func XWingDecap(seed, ct []byte) ([]byte, error) {
	if len(ct) != XWingCTSize {
		return nil, errors.New("x-wing decap: bad ciphertext length")
	}
	k, err := xwingExpand(seed)
	if err != nil {
		return nil, err
	}
	ctM, ctX := ct[:1088], ct[1088:]
	ssM, err := k.dk.Decapsulate(ctM)
	if err != nil {
		return nil, err
	}
	ssX, err := x25519(k.skX, ctX)
	if err != nil {
		return nil, err
	}
	return combiner(ssM, ssX, ctX, k.pkX), nil
}
