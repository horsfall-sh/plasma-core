// SPDX-License-Identifier: AGPL-3.0-only

package wcrypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// HPKE (RFC 9180) base mode for suite 1 of spec §6.1: KEM X-Wing / MLKEM768-X25519 0x647a
// (draft-ietf-hpke-pq: the KEM shared secret is used as is), KDF HKDF-SHA256 0x0001,
// AEAD ChaCha20-Poly1305 0x0003.

var (
	HPKESuiteID = []byte{'H', 'P', 'K', 'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x03}
	kemSuiteID  = []byte{'K', 'E', 'M', 0x64, 0x7a}
	hpkeV1      = []byte("HPKE-v1")
)

func i2osp2(n int) []byte { return []byte{byte(n >> 8), byte(n)} }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func labeledExtract(salt []byte, label string, ikm []byte) []byte {
	prk, err := hkdf.Extract(sha256.New, cat(hpkeV1, HPKESuiteID, []byte(label), ikm), salt)
	if err != nil {
		panic(err)
	}
	return prk
}

func labeledExpand(prk []byte, label string, info []byte, l int) []byte {
	out, err := hkdf.Expand(sha256.New, prk, string(cat(i2osp2(l), hpkeV1, HPKESuiteID, []byte(label), info)), l)
	if err != nil {
		panic(err)
	}
	return out
}

// DeriveKeyPairSeed is the hpke-pq DeriveKeyPair for 0x647a:
// SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32) with suite_id "KEM" || 0x647a. The
// result is the 32-byte X-Wing seed (skRm).
func DeriveKeyPairSeed(ikm []byte) []byte {
	label := []byte("DeriveKeyPair")
	in := cat(ikm, hpkeV1, kemSuiteID, i2osp2(len(label)), label, i2osp2(32))
	return sha3.SumSHAKE256(in, 32)
}

// Context is an HPKE encryption context.
type Context struct {
	Key, BaseNonce, ExporterSecret, SharedSecret []byte
	seq                                          uint64
}

// KeySchedule runs RFC 9180 §5.1 in base mode.
func KeySchedule(sharedSecret, info []byte) *Context {
	pskIDHash := labeledExtract(nil, "psk_id_hash", nil)
	infoHash := labeledExtract(nil, "info_hash", info)
	ksc := cat([]byte{0}, pskIDHash, infoHash)
	secret := labeledExtract(sharedSecret, "secret", nil)
	return &Context{
		Key:            labeledExpand(secret, "key", ksc, 32),
		BaseNonce:      labeledExpand(secret, "base_nonce", ksc, 12),
		ExporterSecret: labeledExpand(secret, "exp", ksc, 32),
		SharedSecret:   sharedSecret,
	}
}

func (c *Context) nonce() []byte {
	n := append([]byte(nil), c.BaseNonce...)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], c.seq)
	for i := 0; i < 8; i++ {
		n[4+i] ^= s[i]
	}
	return n
}

// Nonce returns the nonce of the next operation.
func (c *Context) Nonce() []byte { return c.nonce() }

// Seal encrypts the next message.
func (c *Context) Seal(aad, pt []byte) []byte {
	a, err := chacha20poly1305.New(c.Key)
	if err != nil {
		panic(err)
	}
	ct := a.Seal(nil, c.nonce(), pt, aad)
	c.seq++
	return ct
}

// Open decrypts the next message.
func (c *Context) Open(aad, ct []byte) ([]byte, error) {
	a, err := chacha20poly1305.New(c.Key)
	if err != nil {
		return nil, err
	}
	pt, err := a.Open(nil, c.nonce(), ct, aad)
	if err != nil {
		return nil, err
	}
	c.seq++
	return pt, nil
}

// Export is RFC 9180 §5.3.
func (c *Context) Export(ctx []byte, l int) []byte {
	return labeledExpand(c.ExporterSecret, "sec", ctx, l)
}

// SetupBaseS encapsulates with the given eseed.
func SetupBaseS(pkR, info, eseed []byte) (enc []byte, ctx *Context, err error) {
	ss, enc, err := XWingEncapDerand(pkR, eseed)
	if err != nil {
		return nil, nil, err
	}
	return enc, KeySchedule(ss, info), nil
}

// SetupBaseR decapsulates with the recipient's X-Wing seed.
func SetupBaseR(enc, seedR, info []byte) (*Context, error) {
	ss, err := XWingDecap(seedR, enc)
	if err != nil {
		return nil, err
	}
	return KeySchedule(ss, info), nil
}

// SealDerand is single-shot HPKE.Seal with a fixed eseed.
func SealDerand(pkR, info, aad, pt, eseed []byte) (enc, ct []byte, err error) {
	enc, ctx, err := SetupBaseS(pkR, info, eseed)
	if err != nil {
		return nil, nil, err
	}
	return enc, ctx.Seal(aad, pt), nil
}

// Open is single-shot HPKE.Open.
func Open(seedR, enc, info, aad, ct []byte) ([]byte, error) {
	if len(enc) != XWingCTSize {
		return nil, errors.New("bad_enc: enc length")
	}
	ctx, err := SetupBaseR(enc, seedR, info)
	if err != nil {
		return nil, err
	}
	return ctx.Open(aad, ct)
}
