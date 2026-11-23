# Contract: conformance suite and vectors

Owner: the maintainers. Written from the code and kept up to date with it; where this file and the
code disagree, the code is what runs and this file is the defect.

## What this module does

It answers one question for every other module: **does an implementation do what
`spec/protocol.md` and `spec/client-api.md` say, byte for byte?** It answers it with three
things:

1. **Test vectors** (`spec/vectors/**`): fixed inputs and their exact expected outputs, as
   JSON with all bytes in lowercase hex (`protocol.md` §14). A vector is either *external*
   (copied from an RFC, a NIST ACVP set or a draft's appendix, with its source named in
   `spec/vectors/README.md`) or *generated* (written by our own generator from fixed seeds).
2. **Independent checkers** (`conformance/goverify/`, `conformance/note-go/`): code that
   shares nothing with the Rust crates and must reach the same answer on the same vectors.
   `goverify` is the one `protocol.md` §14 names; `pyverify` is retired, never written.
3. **The conformance matrix** (`conformance/matrix.md`): one row per spec rule and error code,
   each naming the test that proves it, or saying that none does.

## Inputs

| input | from |
|---|---|
| `spec/protocol.md`, `spec/client-api.md`, `spec/threat-model.md` | the protocol and bus modules |
| external vector sources (RFC 7748/8032/5869/8439, NIST ACVP FIPS 203, draft-connolly-cfrg-xwing-kem, draft-ietf-hpke-pq-04 A.5, "Taming the many EdDSAs") | upstream, fetched once and committed; never fetched at test time |
| the generators `plasma-core-crypto --example gen-vectors` and `plasma-core-proto --example gen-proto-vectors` | the proto and crypto modules; their output is a vector file here |
| the generator `conformance/gen-topics` (uses only `plasma-core-crypto`'s public API, never `plasma-core-proto`) | this module; writes `topics/sealed.json` and `kid/basic.json` |

## Outputs

| output | consumed by |
|---|---|
| `spec/vectors/primitives/{rfc,ed25519-edge}.json`, `kem/{xwing,ml-kem-768}.json`, `hpke/suite-1.json`, `envelope/{cose,noncanonical}.json`, `ledger/merkle.json` | `crypto/plasma-core-crypto/tests/vectors.rs` (and `src/{sign,kem,seal}.rs` unit tests) |
| `spec/vectors/envelope/basic.json`, `request/{basic,bus}.json`, `hpke/generated.json`, `chain/basic.json`, `registry/basic.json`, `canary/basic.json`, `ledger/{entries,checkpoint}.json`, `ledger/checkpoint.note` | `proto/plasma-core-proto/tests/vectors.rs` |
| `ledger/checkpoint.note` + `ledger/checkpoint.gokey` | `conformance/note-go` (Go's reference `sumdb/note` verifier), from `ci.sh` |
| `topics/sealed.json` | `gen-topics --check` only; its 3 topic entries were round-tripped through `plasma-core-proto` `registry::parse_entry` by hand. No crate test reads it yet: known gap 3 |
| `kid/basic.json` (8 kids: alice/bob/mallory sig+kem, topic-auditor, auditor-master, plus one informative non-deterministic encoding) | `gen-topics --check`; checked independently with Python hashlib (8/8). No crate reader yet: known gap 3 |
| a verdict per matrix row: COVERED, PARTIAL, PLANNED or MISSING | milestone sign-off: a milestone passes only when every row tagged with it is COVERED |

Every vector file had at least one reader before the first release; `topics/sealed.json` and `kid/basic.json`,
added since, have no reader in a crate yet (known gap 3). A vector file with no reader is a defect of this module.

## Guarantees

- **A generated vector is reproducible.** `ci.sh` regenerates every file the generators emit
  into a scratch directory and diffs it against the committed one (`gen-topics --check` for its
  own); any byte of difference fails CI. A committed file a generator stops emitting is not
  compared (known gap 6).
- **A generated vector is not trusted until an independent checker reproduces it**
  (`spec/vectors/README.md`, last line). `goverify` is that checker and a `ci.sh` gate; a
  vector it does not reproduce, or one it finds against the spec
  (`conformance/goverify/DISAGREEMENTS.md`), stays *unconfirmed*, and the matrix must say so.
- **External vectors are never edited.** A disagreement with an upstream vector is a bug in
  our code or a spec question, never a reason to change the vector.
- **Refusals are asserted by their code** (`protocol.md` §15, `client-api.md` §8), never by
  English text: the English may change; the code is the contract.
- **No vector or checker needs the network, a cluster or a credential.** (The one exception
  is the first `go run` of `note-go`, which fetches `golang.org/x/mod` once into the module
  cache.)

## Errors: how this module fails

| symptom | meaning | whose move |
|---|---|---|
| `ci.sh` diff on a generated vector | the generator's output changed | the generator's owner: either a bug, or a deliberate format change that also updates the spec and the vector in the same commit |
| a Rust `tests/vectors.rs` failure on an external vector | our implementation disagrees with upstream | the consuming crate's owner |
| `note-go` exits 1 | Go's reference verifier rejects our checkpoint note | the proto owner; the note format is wrong |
| `note-go` exits 2 | usage or file error | this module |
| a matrix row with no named test | an untested rule | this module raises it as a work order to the rule's module owner |

## What this module does NOT do

- **It does not own the code that reads the vectors.** The readers are tests inside the crates
  they test (`plasma-core-crypto`, `plasma-core-proto`), owned by those modules. A change there is a
  request to their owner.
- **It does not own the store conformance harness.** `store/plasma-core-store/src/conformance.rs`
  (queue, registry, ledger, payload, blob, counter, no-write-on-reject) belongs to the store
  module. This module lists it in the matrix as evidence; it does not edit it.
- **It does not own tests in other crates, even ones it writes.** Conformance tests for
  `bus_fetch` and the tool schemas live in `sdk/plasma-core-sidecar/tests/schema.rs` and are owned by the sidecar module; a change there is a request to
  its owner.
- **It does not implement the protocol.** No production code lives here or depends on here.
- **It does not test the deployed bus.** Live behaviour (latency, reachability, enrolment) is
  the bus and installer modules' concern; this module tests code against spec.
- **It does not decide what the spec says.** A gap or contradiction in the spec is a question
  to the spec maintainers, asked before a vector or test assumes an answer.

## How to test this module

From the repo root:

```sh
# 1. every vector file is read by some test, and every reader passes
cargo test -p plasma-core-crypto --test vectors                           # 8 tests (default KEM backend)
cargo test -p plasma-core-crypto --test vectors --features kem-rustcrypto # 13: both backends + cross-decapsulation
cargo test -p plasma-core-proto  --test vectors                           # 9 tests

# 2. generated vectors are reproducible (this is the ci.sh step)
gen=$(mktemp -d)
cargo run -q -p plasma-core-crypto --example gen-vectors       -- "$gen"
cargo run -q -p plasma-core-proto  --example gen-proto-vectors -- "$gen"
for f in $(cd "$gen" && find . -name '*.json'); do diff -u "spec/vectors/$f" "$gen/$f"; done
cargo run -q -p gen-topics -- --check .

# 3. the checkpoint note verifies under Go's reference implementation
(cd conformance/note-go && go run . ../../spec/vectors/ledger/checkpoint.note \
   "$(cat ../../spec/vectors/ledger/checkpoint.gokey)")   # prints "verified: plasma-core-checkpoint"
```

`ci.sh` runs all three. Steps 1 and 3 were run on 2026-11-11 and passed; step 1
(all three lines: 8, 13, 9 passed) and `gen-topics --check` again on 2026-11-12.

## Known gaps (the work queue for this module)

1. **Closed 2026-11-22 by `conformance/goverify/`** (Go, stdlib + `x/crypto`), which re-checks
   every file under `spec/vectors/`. Left open: the disagreements in its `DISAGREEMENTS.md`
   fail the gate until the spec or the vector is fixed; `topics/match.json`, `topics/acl.json`,
   `audit/inbox.json` and `negative/` do not exist (`RUN.md` has the counts).
2. **`spec/vectors/README.md`'s status table is stale.** It lists `chain/`, `registry/` and
   `ledger/` as TODO; all three exist and are read by `plasma-core-proto/tests/vectors.rs`.
3. **`topics/sealed.json` and `kid/basic.json` have no reader in a crate.** The vectors exist (generated by
   `gen-topics`, status "cross-checked (entries only)"); the reader test belongs in
   `plasma-core-proto/tests/vectors.rs` once `RegOp::Topic` and `tpc` exist (topics are not built yet).
4. **No `negative/` vector directory.** Matrix rule 3 says negative tests use committed
   vectors so `pyverify` can replay them; today the negatives live as Rust test code.
5. **The matrix is at draft 1.** A second draft was started before the first release and is
   not in this tree.
6. **No reverse check on generated files.** The `ci.sh` loop walks what a generator emits, so a
   committed file it stops emitting is never compared. Fix: fail on a committed generated file
   with no fresh counterpart.
