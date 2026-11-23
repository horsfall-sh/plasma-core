---
date: 2026-11-08
type: adr
tags: [adr, crypto]
status: accepted
topic: crypto
decision-date: 2026-11-08
deciders: [architect]
related: []
---

# ADR 0002: the hybrid KEM is X-Wing; ML-KEM comes from libcrux behind a trait, with RustCrypto as the cross-check

> **Status: ACCEPTED.** Decided 2026-11-08; its security review is still open (see Follow-ups).

## Context
The security model requires hybrid X25519 + ML-KEM-768 sealing from version 1. "RustCrypto
and dalek crates only, no custom primitives" is an operator constraint, not a preference of
this document — per operator ruling 2026-11-08, relayed by the project lead, and recorded in
`spec/protocol.md` §0.1 — and the same ruling asked for libcrux to be evaluated as an audited
ML-KEM alternative. The research notes flagged: RustCrypto `ml-kem` is explicitly
unaudited; wasm32 builds, randomness and constant-time behaviour in Wasm were unverified.

## What was measured (2026-11-08, this host, Rust 1.96, target wasm32-wasip2)

| crate | version | builds wasm32-wasip2 | notes |
|---|---|---|---|
| `x-wing` (RustCrypto) | 0.1.1 | yes | implements draft-connolly-cfrg-xwing-kem; ships the draft test vectors |
| `ml-kem` (RustCrypto) | 0.3.4 | yes | README: "has never been independently audited" |
| `hpke` (rozbb) | 0.15.1 | yes (needs the `chacha` feature) | has an X-Wing KEM (`kem/xwing.rs`, KEM id `0x647a`, per draft-ietf-hpke-pq-03), built on `x-wing` + `x25519-dalek` |
| `libcrux-ml-kem` (Cryspen) | 0.0.11 | yes | formally verified with hax/F* (README, proofs/verification_status.md) |
| `libcrux-kem` | 0.0.10 | yes | `Algorithm::XWingKemDraft06`, derandomised keygen and encaps APIs |
| `hpke-rs` (Cryspen) | 0.8.0 | yes | KEM enum has no X-Wing entry in the release read |
| `ed25519-dalek`, `x25519-dalek`, `hkdf`, `chacha20poly1305`, `sha3`, `coset`, `ciborium` | 3.0 / 3.0 / 0.13 / 0.11 / 0.12 / 0.4 / 0.2 | yes | |

**Interoperability test:** the three X-Wing draft vectors (seed, eseed, pk, ct, ss) were run
through both implementations with derandomised APIs: `x-wing` 0.1.1 **3/3**, `libcrux-kem`
0.0.10 **3/3**, and cross-decapsulation (ciphertext from one, decapsulated by the other)
**3/3**. The two crates produce identical public keys and ciphertexts from the same seeds.

Randomness: both use `rand_core`/`getrandom`; on wasm32-wasip2 `getrandom` 0.3 maps to the
WASI `random` interface, which Spin provides. Constant-time behaviour inside a Wasm runtime
is not guaranteed by any crate (the runtime may JIT differently); this is a known, stated
residual for every Wasm crypto deployment, and the sealing happens in the **native** signer
sidecar anyway. The bus (Wasm) only verifies Ed25519 and hashes.

## Decision
1. **The KEM is X-Wing** (draft-connolly-cfrg-xwing-kem), used as the HPKE KEM (`0x647a`) in
   RFC 9180 base mode with HKDF-SHA256 and ChaCha20-Poly1305. No home-made combiner.
2. **`plasma-core-crypto` defines a `HybridKem` trait** with two implementations selected by Cargo
   feature:
   - `kem-libcrux` (**default**): ML-KEM-768 and the X-Wing combiner from `libcrux-kem` /
     `libcrux-ml-kem` (formally verified), X25519 from `x25519-dalek`;
   - `kem-rustcrypto`: `x-wing` 0.1.1 on `ml-kem` 0.3.4.
   The HPKE layer (`hpke` 0.15) is used with its generic KEM trait over whichever backend is
   enabled. Signatures, HKDF, AEAD and hashes stay RustCrypto/dalek in both builds.
3. **Both backends must pass the same vectors in CI** (`kem/xwing.json`, the NIST ACVP
   ML-KEM-768 vectors, `hpke/suite-1.json`), and a cross-decapsulation test runs when both
   features are on. A disagreement fails the build.
4. libcrux's crates are pre-1.0 (`0.0.x`); the API surface we touch is pinned and wrapped in
   one module, so a breaking release is a one-file change.

## Consequences
- The audited-ML-KEM goal is met by default, and the RustCrypto path remains available for
  comparison and as a fallback.
- The scaffold's `plasma-core-crypto` crate carries both features; the X-Wing vector test is the
  first test in the repository.
- Revisit when `ml-kem` is audited or when libcrux reaches 1.0.

## Addendum 2026-11-09 (M1)

draft-ietf-hpke-pq-04 registers the KEM as MLKEM768-X25519 (0x647a) and its Appendix A.5 is
exactly protocol suite 1. Both backends, and the hpke 0.15.1 key schedule over them through
`plasma_core_crypto::seal::Kem<K>`, reproduce that vector byte for byte (`spec/vectors/hpke/suite-1.json`,
`tests/vectors.rs`). The libcrux default therefore extends to sealing, and X-Wing draft-06 and the
hpke-pq name are one wire format for this suite. The measurement and the decision on sealing
through the hpke crate over our KEM trait are kept in the maintainers' notes, not in this repository.

## Follow-ups

- [ ] Security review of the KEM choice: the X-Wing combiner, libcrux ML-KEM as the default, and the RustCrypto cross-check (owner: security reviewer)
