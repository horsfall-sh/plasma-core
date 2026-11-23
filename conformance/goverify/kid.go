// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"plasma-core/conformance/goverify/internal/cbor"
)

// protocol §1: `kid = SHA-256(COSE_Key)[0..16]` over the DETERMINISTIC COSE_Key encoding.
// `kid()` hashes the bytes it is given and validates nothing, so producing the deterministic
// encoding is the caller's job -- which is why every case here is checked for its encoding and
// its shape as well as its hash. A checker that only hashed would pass a vector whose key is
// encoded any way at all, or is not a key.
//
// kidOf is cose.go's: the same §1 helper the envelope, registry and topics checkers use, so a
// kid vector is checked by the code the rest of the file checks kids with, not by a second copy.

// canonical reports how b departs from the deterministic encoding, if it does. It wraps
// cbor.ErrNonCanonical for a departure and returns the decoder's own error for bytes that are
// not CBOR at all. That distinction is load-bearing for the informative entry below: "valid
// CBOR in the wrong encoding" is the case the spec describes, and garbage is not it.
func canonical(b []byte) error {
	_, err := cbor.Decode(b)
	return err
}

// mapHeader is the deterministic header for a map of n pairs. Only the two shortest forms are
// written, which is all a COSE_Key needs; a longer form is by definition not the deterministic
// encoding, and reorder() reports it as such by rebuilding with this one.
func mapHeader(n int) []byte {
	if n < 24 {
		return []byte{byte(0xa0 | n)}
	}
	return []byte{0xb8, byte(n)}
}

// reorder decides whether cose is `want` with its map pairs in a different order, AND NOTHING
// ELSE. That is the claim the informative entry makes ("the same key, with its map keys in a
// non-deterministic order"), and `errors.Is(cbor.ErrNonCanonical)` cannot make it: that error also
// covers trailing bytes, a non-shortest argument, an indefinite length and a duplicate key, so
// four different wrong entries satisfy "it is not deterministic" while showing nothing.
//
// It cannot be done by decoding either -- the strict reader refuses these bytes, which is the
// entry's whole point. So the pairs are split out one strict item at a time, re-encoded, and
// rebuilt twice: once in the file's order, which must give back exactly the bytes in the file
// (anything else means the departure is not an ordering), and once sorted, which must give the
// named case's key. Sorting is bytes.Compare over the encoded key, as the encoder orders maps.
func reorder(cose, want []byte) error {
	if len(cose) == 0 {
		return errors.New("cose_key is empty")
	}
	major, ai := cose[0]>>5, cose[0]&0x1f
	if major != 5 {
		return fmt.Errorf("cose_key is not a CBOR map (major type %d), so it is not a key in any order", major)
	}
	var n int
	rest := cose[1:]
	switch {
	case ai < 24:
		n = int(ai)
	case ai == 24:
		if len(cose) < 2 {
			return errors.New("cose_key: the map header is truncated")
		}
		n, rest = int(cose[1]), cose[2:]
	default:
		return fmt.Errorf("cose_key: a map header with additional info %d is longer than this check reads", ai)
	}
	type pair struct{ k, v []byte }
	pairs := make([]pair, 0, n)
	for i := 0; i < n; i++ {
		kv, after, err := cbor.DecodeFirst(rest)
		if err != nil {
			return fmt.Errorf("cose_key: pair %d's key: %v", i, err)
		}
		kb, err := cbor.Encode(kv)
		if err != nil {
			return fmt.Errorf("cose_key: pair %d's key: re-encode: %v", i, err)
		}
		vv, after, err := cbor.DecodeFirst(after)
		if err != nil {
			return fmt.Errorf("cose_key: pair %d's value: %v", i, err)
		}
		vb, err := cbor.Encode(vv)
		if err != nil {
			return fmt.Errorf("cose_key: pair %d's value: re-encode: %v", i, err)
		}
		pairs, rest = append(pairs, pair{kb, vb}), after
	}
	if len(rest) != 0 {
		return fmt.Errorf("cose_key: %d byte(s) follow the map, so the departure is not the order of its keys", len(rest))
	}
	join := func(ps []pair) []byte {
		out := mapHeader(len(ps))
		for _, p := range ps {
			out = append(append(out, p.k...), p.v...)
		}
		return out
	}
	if !bytes.Equal(join(pairs), cose) {
		return errors.New("cose_key's own pairs, re-serialised in the file's order, are not the bytes in the file: the departure is something other than the order of its map keys")
	}
	sorted := append([]pair(nil), pairs...)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i].k, sorted[j].k) < 0 })
	switch got := join(sorted); {
	case bytes.Equal(got, cose):
		return errors.New("sorting cose_key's map keys changes nothing, so this is already the deterministic encoding")
	case !bytes.Equal(got, want):
		return fmt.Errorf("sorting cose_key's map keys gives %x, which is not the named case's key %x", got, want)
	}
	return nil
}

// shape checks the COSE_Key against the shape the vector's own `alg` declares, through the
// helpers the registry checker already uses: each rebuilds the deterministic encoding from the
// public key and compares, so a key of the wrong algorithm, the wrong length or with an extra
// map entry fails -- and no second parser enters the tree. Without this, `alg` was read by
// nothing: an ed25519 key labelled xwing passed, and so did {1: 2} with a recomputed kid.
func shape(alg string, cose []byte) error {
	switch alg {
	case "ed25519":
		if _, err := edCOSEKey(cose); err != nil {
			return fmt.Errorf("alg ed25519: %v", err)
		}
	case "xwing":
		if err := kemCOSEKey(cose); err != nil {
			return fmt.Errorf("alg xwing: %v", err)
		}
	default:
		return fmt.Errorf("alg %q: no shape is defined for it, so the key would be unchecked", alg)
	}
	return nil
}

func checkKidBasic(dir string, f File, r *Result) {
	// A5: no two keys share a kid, held across the file so a duplicate fails the second case
	// naming the first. byName and coseOf are the inverse, for the informative entry's `of`.
	seen, byName, coseOf := map[string]string{}, map[string][]byte{}, map[string][]byte{}
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			cose, want := v.Hex("cose_key"), v.Hex("kid")
			if len(want) != 16 {
				return fmt.Errorf("kid is %d bytes, want 16", len(want))
			}
			if err := canonical(cose); err != nil {
				return fmt.Errorf("cose_key: %v", err)
			}
			if err := shape(v.Str("alg"), cose); err != nil {
				return fmt.Errorf("cose_key: %v", err)
			}
			if got := kidOf(cose); !bytes.Equal(got, want) {
				return fmt.Errorf("kid is %x, want %x", got, want)
			}
			if prev, dup := seen[hexs(want)]; dup {
				return fmt.Errorf("kid %x is also %q's (A5)", want, prev)
			}
			seen[hexs(want)], byName[v.Name()], coseOf[v.Name()] = v.Name(), want, cose
			return nil
		})
	}
	// The informative cases are CHECKED, not skipped: the same key in a non-deterministic
	// encoding must be valid CBOR that is not the deterministic encoding, must hash to the
	// bytes the file records, and must name -- through `of` -- a case checked above whose kid
	// it reports and whose kid its own hash differs from. Skipping them would leave the one
	// entry that states the rule as the only unverified thing in the file; and `kid_of_the_key`
	// unverified was a number compared only against itself (00*16 passed).
	for i, a := range f.List("not_deterministic") {
		m, ok := a.(map[string]any)
		if !ok {
			r.fail("(file)", fmt.Sprintf("not_deterministic[%d] is not an object (%T)", i, a))
			continue
		}
		v := V(m)
		name := v.Name()
		if name == "" {
			name = fmt.Sprintf("not_deterministic[%d]", i)
		}
		r.runExtra(name, func() error {
			cose := v.Hex("cose_key")
			switch err := canonical(cose); {
			case err == nil:
				return errors.New("cose_key IS the deterministic encoding, so it is not this case")
			case !errors.Is(err, cbor.ErrNonCanonical):
				return fmt.Errorf("cose_key is not CBOR at all (%v): that is a different case from a non-deterministic encoding of a key", err)
			}
			if got, want := kidOf(cose), v.Hex("sha256_16"); !bytes.Equal(got, want) {
				return fmt.Errorf("sha256_16 is %x, want %x", want, got)
			}
			// Read `of` tolerantly: V.Str panics on a missing field, and a panic recovered
			// into "field \"of\" is not a string (<nil>)" fails closed but tells a reader
			// nothing. A missing tie deserves a sentence, not a stack unwind.
			of, _ := v["of"].(string)
			if of == "" {
				return errors.New(`the entry has no "of", so nothing names the case it is about`)
			}
			kid, ok := byName[of]
			if !ok {
				return fmt.Errorf("of %q names no case in this file, so nothing ties the entry to a checked key", of)
			}
			if claim := v.Hex("kid_of_the_key"); !bytes.Equal(claim, kid) {
				return fmt.Errorf("kid_of_the_key is %x, but %q's kid is %x", claim, of, kid)
			}
			if bytes.Equal(v.Hex("sha256_16"), kid) {
				return errors.New("the non-deterministic hash equals the key's kid, so the case shows nothing")
			}
			// R5: and the bytes really are that key in another order -- the claim the entry
			// makes in its own note. Without this, four wrong entries passed: a canonical key
			// with a trailing byte, an unrelated unsorted map, ANOTHER case's key reordered,
			// and this key under a non-shortest map length. Each is non-deterministic, and
			// none of them shows what the entry says it shows.
			if err := reorder(cose, coseOf[of]); err != nil {
				return err
			}
			return nil
		})
	}
}

// List is File's read of a named array; V.List is the same for a vector.
func (f File) List(k string) []any { arr, _ := f[k].([]any); return arr }
