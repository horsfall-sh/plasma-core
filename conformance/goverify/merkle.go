// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
)

// RFC 6962 §2.1 hashing (spec §10.2).

func leafHash(b []byte) []byte {
	h := sha256.Sum256(append([]byte{0}, b...))
	return h[:]
}

func nodeHash(l, r []byte) []byte {
	h := sha256.Sum256(append(append([]byte{1}, l...), r...))
	return h[:]
}

// split is the largest power of two smaller than n (n > 1).
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

// mth is the Merkle Tree Hash of the leaf bytes.
func mth(d [][]byte) []byte {
	switch len(d) {
	case 0:
		h := sha256.Sum256(nil)
		return h[:]
	case 1:
		return leafHash(d[0])
	}
	k := split(len(d))
	return nodeHash(mth(d[:k]), mth(d[k:]))
}

// auditPath is RFC 6962 §2.1.1 PATH(m, D[n]).
func auditPath(m int, d [][]byte) [][]byte {
	if len(d) <= 1 {
		return nil
	}
	k := split(len(d))
	if m < k {
		return append(auditPath(m, d[:k]), mth(d[k:]))
	}
	return append(auditPath(m-k, d[k:]), mth(d[:k]))
}

// consProof is RFC 6962 §2.1.2 PROOF(m, D[n]).
func consProof(m int, d [][]byte) [][]byte { return subproof(m, d, true) }

func subproof(m int, d [][]byte, b bool) [][]byte {
	n := len(d)
	if m == n {
		if b {
			return nil
		}
		return [][]byte{mth(d)}
	}
	k := split(n)
	if m <= k {
		return append(subproof(m, d[:k], b), mth(d[k:]))
	}
	return append(subproof(m-k, d[k:], false), mth(d[:k]))
}

// verifyInclusion is RFC 9162 §2.1.3.2.
func verifyInclusion(index, size uint64, leaf []byte, path [][]byte, root []byte) error {
	if index >= size {
		return errors.New("index >= size")
	}
	fn, sn := index, size-1
	r := leafHash(leaf)
	for _, p := range path {
		if sn == 0 {
			return errors.New("path too long")
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || !bytes.Equal(r, root) {
		return errors.New("inclusion proof does not verify")
	}
	return nil
}

// verifyConsistency is RFC 9162 §2.1.4.2.
func verifyConsistency(first, second uint64, proof [][]byte, firstRoot, secondRoot []byte) error {
	if first > second {
		return errors.New("first > second")
	}
	if first == second {
		if len(proof) != 0 || !bytes.Equal(firstRoot, secondRoot) {
			return errors.New("equal sizes need an empty proof and equal roots")
		}
		return nil
	}
	if first == 0 {
		return errors.New("first = 0")
	}
	if first&(first-1) == 0 { // a power of two
		proof = append([][]byte{firstRoot}, proof...)
	}
	if len(proof) == 0 {
		return errors.New("empty proof")
	}
	fn, sn := first-1, second-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return errors.New("proof too long")
		}
		if fn&1 == 1 || fn == sn {
			fr = nodeHash(c, fr)
			sr = nodeHash(c, sr)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			sr = nodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || !bytes.Equal(fr, firstRoot) || !bytes.Equal(sr, secondRoot) {
		return errors.New("consistency proof does not verify")
	}
	return nil
}

func hexList(a []any) [][]byte {
	var out [][]byte
	for _, x := range a {
		out = append(out, mustHex(x.(string)))
	}
	return out
}

func eqHexList(what string, got [][]byte, want []any) error {
	if len(got) != len(want) {
		return fmt.Errorf("%s: %d hashes, vector has %d", what, len(got), len(want))
	}
	for i := range got {
		if err := eqHex(fmt.Sprintf("%s[%d]", what, i), got[i], want[i].(string)); err != nil {
			return err
		}
	}
	return nil
}

// entryLeaves are the leaves the generated proof vectors are over: "entry-0" … "entry-(n-1)"
// (the root-N vectors list them; the proof vectors name only sizes).
func entryLeaves(n int) [][]byte {
	var d [][]byte
	for i := 0; i < n; i++ {
		d = append(d, []byte(fmt.Sprintf("entry-%d", i)))
	}
	return d
}

func checkMerkle(dir string, f File, r *Result) {
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			switch {
			case strings.HasPrefix(v.Name(), "root-"):
				d := hexList(in.List("leaves"))
				for i, l := range d {
					if string(l) != fmt.Sprintf("entry-%d", i) {
						return fmt.Errorf("leaf %d is not entry-%d; the proof vectors assume it is", i, i)
					}
				}
				return eqHex("root", mth(d), ex.Str("root"))
			case strings.HasPrefix(v.Name(), "inclusion-"):
				idx, size := in.Num("leaf_index"), in.Num("tree_size")
				d := entryLeaves(int(size))
				if !bytes.Equal(d[idx], in.Hex("leaf")) {
					return fmt.Errorf("leaf is not entry-%d", idx)
				}
				path := auditPath(int(idx), d)
				if err := first(eqHexList("path", path, ex.List("path")), eqHex("root", mth(d), ex.Str("root"))); err != nil {
					return err
				}
				if err := verifyInclusion(uint64(idx), uint64(size), in.Hex("leaf"), hexList(ex.List("path")), ex.Hex("root")); err != nil {
					return err
				}
				// A wrong leaf must not verify.
				if verifyInclusion(uint64(idx), uint64(size), []byte("not-a-leaf"), path, mth(d)) == nil {
					return errors.New("inclusion verifier accepts a wrong leaf")
				}
				return nil
			case strings.HasPrefix(v.Name(), "consistency-"):
				m, n := in.Num("first"), in.Num("second")
				d := entryLeaves(int(n))
				p := consProof(int(m), d)
				if err := first(eqHexList("proof", p, ex.List("proof")), eqHex("first_root", mth(d[:m]), ex.Str("first_root")),
					eqHex("second_root", mth(d), ex.Str("second_root"))); err != nil {
					return err
				}
				return verifyConsistency(uint64(m), uint64(n), hexList(ex.List("proof")), ex.Hex("first_root"), ex.Hex("second_root"))
			}
			return errUnchecked("unknown merkle vector kind")
		})
	}
}
