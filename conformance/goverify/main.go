// SPDX-License-Identifier: AGPL-3.0-only

// goverify is an independent checker for the Plasma Core test vectors (spec/protocol.md §14).
// It is written in Go from spec/protocol.md and the vector files alone, and shares no code
// with the Rust crates (proto/, crypto/, core/, sdk/, conformance/gen-topics).
//
//	go run . <spec/vectors directory>
//
// It prints a pass count per file and exits 1 when any vector mismatches, when any vector is
// left unchecked, when a known disagreement with the spec is hit, or when a file under the
// directory is not one it knows (so a new vector family cannot slip in unchecked), when a
// known file is missing, or when an entry of a file's vectors array is not a named object that
// a checker ran.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"plasma-core/conformance/goverify/internal/cbor"
)

// V is one vector object.
type V map[string]any

// File is a decoded vector file.
type File map[string]any

// Vectors returns the file's vectors array.
func (f File) Vectors() []V {
	arr, _ := f["vectors"].([]any)
	var out []V
	for _, a := range arr {
		if m, ok := a.(map[string]any); ok {
			out = append(out, V(m))
		}
	}
	return out
}

func (v V) Name() string      { s, _ := v["name"].(string); return s }
func (v V) In() V             { m, _ := v["inputs"].(map[string]any); return V(m) }
func (v V) Exp() V            { m, _ := v["expected"].(map[string]any); return V(m) }
func (v V) Neg() bool         { b, _ := v["negative"].(bool); return b }
func (v V) Has(k string) bool { _, ok := v[k]; return ok }
func (v V) Str(k string) string {
	s, ok := v[k].(string)
	if !ok {
		panic(fmt.Sprintf("field %q is not a string (%T)", k, v[k]))
	}
	return s
}
func (v V) Hex(k string) []byte {
	s := v.Str(k)
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintf("field %q: bad hex: %v", k, err))
	}
	return b
}
func (v V) Bool(k string) bool {
	b, ok := v[k].(bool)
	if !ok {
		panic(fmt.Sprintf("field %q is not a bool (%T)", k, v[k]))
	}
	return b
}
func (v V) Num(k string) int64 {
	switch x := v[k].(type) {
	case json.Number:
		n, err := x.Int64()
		if err != nil {
			panic(fmt.Sprintf("field %q: %v", k, err))
		}
		return n
	}
	panic(fmt.Sprintf("field %q is not a number (%T)", k, v[k]))
}
func (v V) Map(k string) V {
	m, ok := v[k].(map[string]any)
	if !ok {
		panic(fmt.Sprintf("field %q is not an object (%T)", k, v[k]))
	}
	return V(m)
}
func (v V) List(k string) []any {
	a, ok := v[k].([]any)
	if !ok {
		panic(fmt.Sprintf("field %q is not an array (%T)", k, v[k]))
	}
	return a
}
func (v V) IsNull(k string) bool { x, ok := v[k]; return ok && x == nil }

func asV(a any) V { m, _ := a.(map[string]any); return V(m) }

// Result tallies one file.
type Result struct {
	File                         string
	Total, Pass, Fail, Unchecked int
	Disagree                     int
	Notes                        []string
	// Parts is set by a checker whose file has no vectors array and is checked as parts.
	Parts bool
	// Extra counts cross-checks that are not vectors on disk (companion files, one vector
	// against another). They can fail the file but are not in Total or Pass.
	Extra, ExtraPass int
	ran              map[string]bool
}

func (r *Result) ok(name string) { r.Pass++ }
func (r *Result) fail(name, why string) {
	r.Fail++
	r.Notes = append(r.Notes, fmt.Sprintf("FAIL %s: %s", name, why))
}
func (r *Result) skip(name, why string) {
	r.Unchecked++
	r.Notes = append(r.Notes, fmt.Sprintf("UNCHECKED %s: %s", name, why))
}
func (r *Result) disagree(name, why string) {
	r.Disagree++
	r.Notes = append(r.Notes, fmt.Sprintf("DISAGREE %s: %s (see DISAGREEMENTS.md)", name, why))
}
func (r *Result) note(s string) { r.Notes = append(r.Notes, "note: "+s) }

// errUnchecked marks a vector the checker could not check.
type errUnchecked string

func (e errUnchecked) Error() string { return string(e) }

// errDisagree marks a known vector/spec disagreement.
type errDisagree string

func (e errDisagree) Error() string { return string(e) }

// runVec runs one vector check, turning a panic (a malformed field) into a failure.
func (r *Result) runVec(v V, f func(V) error) {
	r.Total++
	name := v.Name()
	if r.ran == nil {
		r.ran = map[string]bool{}
	}
	r.ran[name] = true
	if r.run(v, f) {
		r.ok(name)
	}
}

// runExtra runs a cross-check that is not a vector on disk; see Result.Extra.
func (r *Result) runExtra(name string, f func() error) {
	r.Extra++
	if r.run(V{"name": name}, func(V) error { return f() }) {
		r.ExtraPass++
	}
}

// run calls f, records a failure, skip or disagreement, and reports whether it passed.
func (r *Result) run(v V, f func(V) error) bool {
	name := v.Name()
	err := func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("panic: %v", p)
			}
		}()
		return f(v)
	}()
	switch e := err.(type) {
	case nil:
		return true
	case errUnchecked:
		r.skip(name, string(e))
	case errDisagree:
		r.disagree(name, string(e))
	default:
		r.fail(name, err.Error())
	}
	return false
}

// Checker checks one file.
type Checker func(dir string, f File, r *Result)

// known maps every file under spec/vectors to its checker. A file not listed here fails.
var known = map[string]Checker{
	"primitives/rfc.json":          checkRFC,
	"primitives/ed25519-edge.json": checkEdEdge,
	"kem/ml-kem-768.json":          checkMLKEM,
	"kem/xwing.json":               checkXWing,
	"hpke/suite-1.json":            checkHPKESuite1,
	"hpke/generated.json":          checkHPKEGenerated,
	"envelope/basic.json":          checkEnvelopeBasic,
	"envelope/noncanonical.json":   checkNoncanonical,
	"envelope/cose.json":           checkCOSE,
	"request/basic.json":           checkRequestBasic,
	"request/bus.json":             checkRequestBus,
	"chain/basic.json":             checkChain,
	"registry/basic.json":          checkRegistry,
	"ledger/merkle.json":           checkMerkle,
	"ledger/checkpoint.json":       checkCheckpoint,
	"ledger/entries.json":          checkEntries,
	"canary/basic.json":            checkCanary,
	"topics/sealed.json":           checkSealed,
	"kid/basic.json":               checkKidBasic,
}

// companions are non-JSON files read by a checker above, never on their own.
var companions = map[string]string{
	"ledger/checkpoint.note":  "ledger/checkpoint.json",
	"ledger/checkpoint.gokey": "ledger/checkpoint.json",
	"README.md":               "",
}

// deferred are vector files whose checkers are the next batch (Q2-14, lead order
// 1b5d9f3e7a20): the RC gate covers the files above and lists these as an explicit SKIP
// row. An entry here that names a missing file fails the run, so the list cannot go
// stale silently; a file with a checker must not also be deferred.
var deferred = map[string]string{
	"call/forward.json":     "Q2-14",
	"call/gen_path.py":      "Q2-14",
	"call/ledger.json":      "Q2-14",
	"call/path.json":        "Q2-14",
	"call/registry.json":    "Q2-14",
	"call/request.json":     "Q2-14",
	"call/revoked.json":     "Q2-14",
	"space/cases.json":      "Q2-14",
	"space/decision.json":   "Q2-14",
	"space/gen_cases.py":    "Q2-14",
	"space/gen_decision.py": "Q2-14",
	"space/gen_matrix.py":   "Q2-14",
	"space/header.json":     "Q2-14",
	"space/ledger.json":     "Q2-14",
	"space/matrix.json":     "Q2-14",
	"space/versions.json":   "Q2-14",
}

func loadJSON(path string) (File, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	d := json.NewDecoder(fh)
	d.UseNumber()
	var f File
	if err := d.Decode(&f); err != nil {
		return nil, err
	}
	return f, nil
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "-dump" {
		dump(os.Args[2])
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: goverify <spec/vectors directory>")
		os.Exit(2)
	}
	dir := os.Args[1]
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	sort.Strings(files)
	bad := false
	var tot, pass int
	present := map[string]bool{}
	seenDeferred := map[string]bool{}
	var skipped []string
	for _, rel := range files {
		if _, ok := companions[rel]; ok {
			continue
		}
		if why, ok := deferred[rel]; ok {
			seenDeferred[rel] = true
			if _, dup := known[rel]; dup {
				fmt.Printf("%-30s DEFERRED AND KNOWN: drop it from deferred\n", rel)
				bad = true
			}
			skipped = append(skipped, rel+" ("+why+")")
			continue
		}
		chk, ok := known[rel]
		if !ok {
			fmt.Printf("%-30s UNKNOWN FILE: no checker, refusing to pass\n", rel)
			bad = true
			continue
		}
		present[rel] = true
		r := &Result{File: rel}
		f, err := loadJSON(filepath.Join(dir, rel))
		if err != nil {
			fmt.Printf("%-30s LOAD ERROR: %v\n", rel, err)
			bad = true
			continue
		}
		if s, _ := f["suite"].(string); s != "plasma-core/1" {
			r.fail("(file)", fmt.Sprintf("suite is %q, want plasma-core/1", s))
		}
		if s, _ := f["file"].(string); s != rel {
			r.fail("(file)", fmt.Sprintf("file field is %q, want %q", s, rel))
		}
		chk(dir, f, r)
		// Every entry of the raw vectors array must be an object with a unique name that a
		// checker ran: Vectors() drops non-objects, and a skipped entry must not pass silently.
		// Checkers also run synthetic cross-checks, so Total alone cannot prove this.
		if raw, ok := f["vectors"].([]any); ok {
			names := map[string]bool{}
			for i, a := range raw {
				m, ok := a.(map[string]any)
				if !ok {
					r.fail("(file)", fmt.Sprintf("vectors[%d] is not an object (%T)", i, a))
					continue
				}
				n := V(m).Name()
				switch {
				case n == "":
					r.fail("(file)", fmt.Sprintf("vectors[%d] has no name", i))
				case names[n]:
					r.fail("(file)", fmt.Sprintf("vectors[%d] repeats the name %q", i, n))
				case !r.ran[n]:
					r.fail("(file)", fmt.Sprintf("vectors[%d] %q was never checked", i, n))
				}
				names[n] = true
			}
		} else if !r.Parts {
			r.fail("(file)", "no vectors array, and the checker does not check it as parts")
		}
		status := "ok"
		if r.Fail > 0 || r.Unchecked > 0 || r.Disagree > 0 || r.Total == 0 {
			status = "FAILED"
			bad = true
		}
		extra := ""
		if r.Extra > 0 {
			extra = fmt.Sprintf("  cross-checks %d/%d", r.ExtraPass, r.Extra)
		}
		fmt.Printf("%-30s %3d/%-3d passed  fail=%d unchecked=%d disagree=%d%s  %s\n",
			rel, r.Pass, r.Total, r.Fail, r.Unchecked, r.Disagree, extra, status)
		for _, n := range r.Notes {
			fmt.Println("    " + n)
		}
		tot += r.Total
		pass += r.Pass
	}
	var absent []string
	for rel := range known {
		if !present[rel] {
			absent = append(absent, rel)
		}
	}
	sort.Strings(absent)
	for _, rel := range absent {
		fmt.Printf("%-30s MISSING: a known vector file is not in the tree\n", rel)
		bad = true
	}
	for rel, owner := range companions {
		if owner == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			fmt.Printf("%-30s MISSING companion of %s\n", rel, owner)
			bad = true
		}
	}
	var stale []string
	for rel := range deferred {
		if !seenDeferred[rel] {
			stale = append(stale, rel)
		}
	}
	sort.Strings(stale)
	for _, rel := range stale {
		fmt.Printf("%-30s MISSING: a deferred file is not in the tree; drop it from deferred\n", rel)
		bad = true
	}
	fmt.Printf("TOTAL %d/%d vectors passed\n", pass, tot)
	if len(skipped) > 0 {
		fmt.Printf("SKIP %d files, not checked, next batch: %s\n", len(skipped), strings.Join(skipped, ", "))
	}
	if bad {
		fmt.Println("RESULT: FAIL")
		os.Exit(1)
	}
	fmt.Println("RESULT: PASS")
}

func hexs(b []byte) string { return hex.EncodeToString(b) }

func eqHex(what string, got []byte, want string) error {
	if !strings.EqualFold(hexs(got), want) {
		g, w := hexs(got), strings.ToLower(want)
		if len(g) > 80 {
			g = g[:80] + "…"
		}
		if len(w) > 80 {
			w = w[:80] + "…"
		}
		return fmt.Errorf("%s mismatch: got %s want %s", what, g, w)
	}
	return nil
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintf("bad hex %q: %v", s, err))
	}
	return b
}

// dump prints hex CBOR in diagnostic form, descending into a COSE payload (a debugging aid).
func dump(h string) {
	b := mustHex(h)
	v, err := cbor.Decode(b)
	if err != nil {
		fmt.Println("decode:", err)
		v, _, err = cbor.DecodeFirst(b)
		if err != nil {
			return
		}
	}
	fmt.Println(cbor.Diag(v))
	if t, ok := v.(cbor.Tag); ok {
		if a, ok := t.Content.([]any); ok && len(a) >= 3 {
			for _, i := range []int{0, 2} {
				if p, ok := a[i].([]byte); ok {
					if pv, err := cbor.Decode(p); err == nil {
						fmt.Printf("[%d] = %s\n", i, cbor.Diag(pv))
					}
				}
			}
		}
	}
}
