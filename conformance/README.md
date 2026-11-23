# Conformance
- `store/plasma-core-store/src/conformance.rs`: the store conformance harness. Every backend
  must pass it; the in-memory reference passes it in CI.
- `goverify/`: the independent checker `protocol.md` §14 names. Go, stdlib +
  `golang.org/x/crypto`, offline; it re-checks every file under `spec/vectors/` (canonical
  CBOR, COSE, X-Wing/ML-KEM/HPKE, envelopes, requests, chains, registry, RFC 6962, C2SP
  checkpoint, sealed topics) and shares nothing with the Rust crates. A `ci.sh` gate.
  `RUN.md` is the last run; `DISAGREEMENTS.md` lists vectors that contradict the spec.
- `pyverify/`: retired; never written. Python here has no `cryptography` module.
- The protocol behaviour matrix (one row per `protocol.md` rule and error code) lives in
  `conformance/matrix.md` (TODO).

## Licence

AGPL-3.0-only, as the repository root: see [LICENSE](../LICENSE) and
[NOTICE](../NOTICE). That covers the Go modules here (`goverify`, `note-go`),
which are part of this repository and not vendored copies of anyone else's work;
their dependencies are the Go standard library and `golang.org/x/*`, fetched and
never vendored, under their own licences.
