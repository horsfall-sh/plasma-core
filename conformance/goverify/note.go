// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"plasma-core/conformance/goverify/internal/wcrypto"
)

// C2SP signed notes (c2sp.org/signed-note), tlog-checkpoint bodies and witness
// cosignature/v1 (c2sp.org/tlog-cosignature), as spec §10.3–10.4 uses them.

const (
	sigTypeEd25519     = 0x01
	sigTypeCosignature = 0x04
	emDash             = "— "
)

var b64 = base64.StdEncoding

// noteKeyID is SHA-256(name ‖ "\n" ‖ type ‖ pk)[:4].
func noteKeyID(name string, typ byte, pk []byte) []byte {
	h := sha256.Sum256(append(append([]byte(name+"\n"), typ), pk...))
	return h[:4]
}

// verifierKey is the Go sumdb/note verifier key text: name+hex(id)+base64(0x01 ‖ pk).
func verifierKey(name string, pk []byte) string {
	return name + "+" + hexs(noteKeyID(name, sigTypeEd25519, pk)) + "+" + b64.EncodeToString(append([]byte{sigTypeEd25519}, pk...))
}

// parseVerifierKey reads a verifier key and checks its id against the key.
func parseVerifierKey(s string) (name string, pk []byte, err error) {
	parts := strings.Split(strings.TrimSpace(s), "+")
	if len(parts) != 3 {
		return "", nil, errors.New("verifier key is not name+id+key")
	}
	k, err := b64.DecodeString(parts[2])
	if err != nil || len(k) != 33 || k[0] != sigTypeEd25519 {
		return "", nil, errors.New("verifier key: not an Ed25519 key")
	}
	if parts[1] != hexs(noteKeyID(parts[0], sigTypeEd25519, k[1:])) {
		return "", nil, errors.New("verifier key: id does not match the key")
	}
	return parts[0], k[1:], nil
}

func checkpointText(origin string, size uint64, root []byte, ext []string) string {
	t := origin + "\n" + strconv.FormatUint(size, 10) + "\n" + b64.EncodeToString(root) + "\n"
	for _, e := range ext {
		t += e + "\n"
	}
	return t
}

func cosignedMessage(ts uint64, text string) []byte {
	return []byte("cosignature/v1\ntime " + strconv.FormatUint(ts, 10) + "\n" + text)
}

func noteSigLine(name string, id, sig []byte) string {
	return emDash + name + " " + b64.EncodeToString(append(append([]byte(nil), id...), sig...)) + "\n"
}

type sigLine struct {
	name string
	blob []byte
}

// splitNote separates a signed note into its text and signature lines.
func splitNote(note string) (text string, sigs []sigLine, err error) {
	i := strings.LastIndex(note, "\n\n")
	if i < 0 {
		return "", nil, errors.New("note has no blank line")
	}
	text, rest := note[:i+1], note[i+2:]
	if !strings.HasSuffix(rest, "\n") || rest == "\n" || rest == "" {
		return "", nil, errors.New("signature block malformed")
	}
	for _, l := range strings.Split(strings.TrimSuffix(rest, "\n"), "\n") {
		if !strings.HasPrefix(l, emDash) {
			return "", nil, errors.New("signature line without em dash")
		}
		f := strings.Split(strings.TrimPrefix(l, emDash), " ")
		if len(f) != 2 || f[0] == "" {
			return "", nil, errors.New("signature line fields")
		}
		blob, err := b64.DecodeString(f[1])
		if err != nil || len(blob) < 5 {
			return "", nil, errors.New("signature base64")
		}
		sigs = append(sigs, sigLine{f[0], blob})
	}
	return text, sigs, nil
}

// noteKey is a pinned verifier.
type noteKey struct {
	name    string
	pk      []byte
	witness bool // cosignature/v1, otherwise an Ed25519 note signature
}

// verifyNote returns the names of the known keys whose lines verify. Lines by unknown keys
// are ignored (signed-note rule); a known key whose line fails, or no known key verifying,
// rejects the note.
func verifyNote(note string, keys []noteKey) ([]string, error) {
	text, sigs, err := splitNote(note)
	if err != nil {
		return nil, pe("bad_checkpoint", "%v", err)
	}
	var ok []string
	for _, s := range sigs {
		for _, k := range keys {
			typ := byte(sigTypeEd25519)
			if k.witness {
				typ = sigTypeCosignature
			}
			if s.name != k.name || !bytes.Equal(s.blob[:4], noteKeyID(k.name, typ, k.pk)) {
				continue
			}
			var msg, sig []byte
			if k.witness {
				if len(s.blob) != 4+8+64 {
					return nil, pe("bad_signature", "cosignature length")
				}
				msg, sig = cosignedMessage(binary.BigEndian.Uint64(s.blob[4:12]), text), s.blob[12:]
			} else {
				msg, sig = []byte(text), s.blob[4:]
			}
			if err := wcrypto.VerifyStrict(k.pk, msg, sig); err != nil {
				return nil, pe("bad_signature", "%s: %v", k.name, err)
			}
			ok = append(ok, k.name)
		}
	}
	if len(ok) == 0 {
		return nil, pe("bad_signature", "no known key verifies the note")
	}
	return ok, nil
}

func checkCheckpoint(dir string, f File, r *Result) {
	var good V
	for _, v := range f.Vectors() {
		r.runVec(v, func(v V) error {
			in, ex := v.In(), v.Exp()
			if v.Neg() {
				var keys []noteKey
				if in.Has("known") {
					// An explicit key list: the note is checked against exactly these.
					if in.Has("checkpoint_pk") || in.Has("witness_pk") {
						return errors.New("inputs give both known and checkpoint_pk/witness_pk")
					}
					for i, a := range in.List("known") {
						k := asV(a)
						if k == nil {
							return fmt.Errorf("known[%d] is not an object", i)
						}
						keys = append(keys, noteKey{name: k.Str("name"), pk: k.Hex("pk"), witness: k.Bool("witness")})
					}
				} else if !in.Has("checkpoint_pk") && !in.Has("witness_pk") {
					return errors.New("a negative gives no keys: known, checkpoint_pk or witness_pk")
				}
				if in.Has("checkpoint_pk") {
					keys = append(keys, noteKey{name: "plasma-core-checkpoint", pk: in.Hex("checkpoint_pk")})
				}
				if in.Has("witness_pk") {
					keys = append(keys, noteKey{name: "witness.test", pk: in.Hex("witness_pk"), witness: true})
				}
				_, err := verifyNote(in.Str("note"), keys)
				return expectCode(err, ex.Str("error"))
			}
			good = v
			ck := ed25519.NewKeyFromSeed(in.Hex("checkpoint_key_seed"))
			wk := ed25519.NewKeyFromSeed(in.Hex("witness_seed"))
			cpk, wpk := ck.Public().(ed25519.PublicKey), wk.Public().(ed25519.PublicKey)
			cname, wname := in.Str("checkpoint_key_name"), in.Str("witness_name")
			var ext []string
			for _, e := range in.List("extensions") {
				ext = append(ext, e.(string))
			}
			text := checkpointText(in.Str("origin"), uint64(in.Num("size")), in.Hex("root"), ext)
			cid, wid := noteKeyID(cname, sigTypeEd25519, cpk), noteKeyID(wname, sigTypeCosignature, wpk)
			wts := uint64(in.Num("witness_ts"))
			var tsb [8]byte
			binary.BigEndian.PutUint64(tsb[:], wts)
			note := text + "\n" + noteSigLine(cname, cid, ed25519.Sign(ck, []byte(text))) +
				noteSigLine(wname, append(wid, tsb[:]...), ed25519.Sign(wk, cosignedMessage(wts, text)))
			if text != ex.Str("text") {
				return fmt.Errorf("text mismatch: got %q want %q", text, ex.Str("text"))
			}
			if note != ex.Str("note") {
				return fmt.Errorf("note mismatch: got %q want %q", note, ex.Str("note"))
			}
			if vk := verifierKey(cname, cpk); vk != ex.Str("go_verifier_key") {
				return fmt.Errorf("go_verifier_key: got %s want %s", vk, ex.Str("go_verifier_key"))
			}
			if err := first(eqHex("checkpoint_pk", cpk, ex.Str("checkpoint_pk")), eqHex("witness_pk", wpk, ex.Str("witness_pk")),
				eqHex("checkpoint_key_id", cid, ex.Str("checkpoint_key_id")), eqHex("witness_key_id", wid, ex.Str("witness_key_id"))); err != nil {
				return err
			}
			names, err := verifyNote(note, []noteKey{{cname, cpk, false}, {wname, wpk, true}})
			if err != nil || len(names) != 2 {
				return fmt.Errorf("own note does not verify with both keys: %v %v", names, err)
			}
			// The origin and root must be what §10.3 says: plasma-core/<bus>/ledger, a 32-byte root.
			if !strings.HasPrefix(in.Str("origin"), "plasma-core/") || !strings.HasSuffix(in.Str("origin"), "/ledger") || len(in.Hex("root")) != 32 {
				return fmt.Errorf("origin or root not in the §10.3 form")
			}
			return nil
		})
	}
	// Companions: checkpoint.note is the valid note verbatim, checkpoint.gokey its verifier key.
	r.runExtra("(companion checkpoint.note + .gokey)", func() error {
		if good == nil {
			return errors.New("no valid checkpoint vector")
		}
		nb, err := os.ReadFile(filepath.Join(dir, "ledger/checkpoint.note"))
		if err != nil {
			return err
		}
		if string(nb) != good.Exp().Str("note") {
			return errors.New("checkpoint.note differs from the vector's note")
		}
		kb, err := os.ReadFile(filepath.Join(dir, "ledger/checkpoint.gokey"))
		if err != nil {
			return err
		}
		if strings.TrimRight(string(kb), "\n") != good.Exp().Str("go_verifier_key") {
			return errors.New("checkpoint.gokey differs from the vector's go_verifier_key")
		}
		name, pk, err := parseVerifierKey(string(kb))
		if err != nil {
			return err
		}
		if _, err := verifyNote(string(nb), []noteKey{{name: name, pk: pk}}); err != nil {
			return fmt.Errorf("checkpoint.note does not verify under checkpoint.gokey: %v", err)
		}
		return nil
	})
}
