# CONTRACT: plasma-core-crypto

The protocol's cryptography: deterministic CBOR, hashes and key ids, Ed25519 COSE signing,
X-Wing KEM, HPKE sealing and RFC 6962 Merkle proofs (spec/protocol.md §1, §2, §4, §6, §10).

## Promises
1. Every primitive is a direct call into a RustCrypto, dalek or libcrux crate. This crate
   adds no cryptography of its own, only the encodings the spec defines byte for byte. No
   `unsafe`. Proof: `src/lib.rs` (`#![forbid(unsafe_code)]`), and `deny.toml` bans other
   crypto crates.
2. `canonical::encode` emits RFC 8949 §4.2.1 deterministic CBOR: map keys are sorted by
   their encoded bytes, recursively, and floats and duplicate keys are refused.
   `decode_strict` refuses any input that is not already in that form. Proof:
   `sorts_keys_by_encoded_bytes_recursively`,
   `rejects_floats_and_duplicates_and_non_canonical_input`.
3. `hash::kid(cose_key)` returns the first 16 bytes of SHA-256 over the key's
   deterministic COSE_Key bytes. `src/hash.rs:10`; known-answer test
   `kid_known_answer_rfc8032_test1_cose_key` (RFC 8032 TEST 1 key, expected value computed
   outside the crate).
4. Ed25519 verification follows the §4 rule: `S < L`; `R` and `A` must be canonically
   encoded and not of small order; verification is cofactorless (`verify_strict`).
   `check_public_key` also demands a torsion-free key. Proof:
   `ed25519_edge_cases_follow_the_rule`.
5. A COSE_Sign1 (`sign`) or COSE_Sign (`multisig`) is accepted only with the §4 protected
   header: alg −8, kid, content type and `wver` = 1. A wrapper whose encoding is not
   canonical is refused even when its signature is valid. Proof: `header_rules_are_enforced`,
   `envelope_noncanonical_rewraps_are_rejected`, `envelope_cose_negatives`, `header_rules`.
6. Signatures are domain-separated: `domain(bus_id, purpose)` =
   `plasma-core/1/<bus_id>/<purpose>` is the external AAD, so a signature made for one purpose
   or bus does not verify for another. Proof:
   `sign_parse_verify_roundtrip_and_domain_separation`. `verify` does not check that the
   protected content type matches the purpose; that is the CALLER'S duty (Q1-08), and
   a caller compares `Sign1::content_type` with `sign::content_type(purpose)` before trusting
   the payload, as the proto registry does (`registry.rs:984`).
7. Both X-Wing backends (libcrux, RustCrypto) pass the draft's KATs and interoperate: a
   ciphertext from either decapsulates in the other. The same holds for ML-KEM-768 ACVP and
   HPKE suite 1. Proof: `xwing_backends_interoperate`, `hpke_backends_interoperate`,
   `ml_kem_768_acvp_*`.
8. `seal` is deterministic given its 64-byte `eseed`. It never draws randomness itself: a
   second draw is `Error::Rng`, never zeros. Proof: `hpke_suite1_*` (fixed-seed vectors).
9. Private key seeds, the encapsulation seed and Ed25519 signing keys are zeroed on drop.
   The KEM trait returns the decapsulation seed and the shared secret as `Zeroizing`, and
   the adapter wipes the copies it makes (the encoded key and secret, the seed draws).
   Proof: `tests/zeroize.rs`. Limit: what a backend keeps inside its own types. The
   RustCrypto backend (`x-wing` with `zeroize`) wipes its key on drop. `libcrux-kem` 0.0.10
   has no zeroize support, so its `PrivateKey` and shared-secret values are freed unwiped.
   Moves of a value can leave stack copies that no destructor sees.
10. Merkle inclusion and consistency proofs follow RFC 6962, and a rewritten prefix fails
    consistency. Proof: `ledger_merkle_vectors`, `a_rewritten_prefix_is_caught`.
11. `frame` (protocol §6.4, §12.3) seals the content once to `KeyGenDerand(ms)` and wraps
   `ms` to each reader; every encapsulation uses `eseed(ms, label)` = HKDF-SHA256 over `ms`,
   so the frame is a pure function of `ms` and its inputs. `open_frame_unchecked` re-creates the
   content seal and `check_wrap` re-creates a wrap; either difference is `AuditWrapInvalid`. A
   recipient MUST open with `open_frame_checked`, which always runs both, so a missing or
   forged auditor wrap never yields plaintext. It does not check the wrap set itself: the
   recipient MUST first check `Frame::wraps_exactly(my_rkid, akid)` (exactly its own wrap and
   the auditor's), as `sdk` `signer.rs` and `core` `bus.rs` do. Decoding
   refuses wraps that are not strictly ascending by `rkid`, including duplicates.

## Inputs
- KEM public key: 1 216 B. Decapsulation seed: 32 B. `enc`: 1 120 B. `eseed`: 64 B.
- Ed25519 public key: 32 B. Signature: 64 B. kid: 16 B.
- CBOR values: any size the caller holds. Size limits belong to plasma-core-proto, not here.
- Features: `kem-libcrux` (default), `kem-rustcrypto`, `seal` (default). plasma-core-core builds
  without `seal` because the bus never seals or opens.

## Outputs
- Bytes and booleans only: encodings, hashes, kids, signatures, `(enc, ct)`, plaintext,
  proof paths. No I/O, no clock, no OS randomness, no global state.

## Errors
| error | cause | the caller should |
|---|---|---|
| `BadCbor` | not deterministic CBOR, a float, a duplicate key, or undecodable | refuse the input as `bad_cbor` |
| `BadHeader` | a missing or wrong protected-header field | refuse as `bad_header` |
| `BadAlg` | alg is not −8 | refuse as `bad_alg` |
| `BadSignature` | the §4 rule or the signature check failed | refuse as `bad_signature`, and never retry with another key order |
| `BadEnc` | `enc` is the wrong length or shape | refuse as `bad_enc` |
| `BadKey` | a malformed, small-order or torsioned key | refuse as `bad_key` / `bad_pop` |
| `Open` | HPKE open failed | map it to `decrypt_fail` (known key) or `unknown_rkid` (wrong key) |
| `Rng` | `seal` needed more than its one seed (an internal bug) | report as `internal`, report it as a bug |

## Owner
The maintainers own this module, and anyone may propose a change in a pull request. A change to
`## Promises`, or a new dependency, needs a reviewer other than the author (see [CONTRIBUTING.md](../../CONTRIBUTING.md)). A new primitive also needs a decision row and a vector file under
`spec/vectors/`.

## Not promised
- Constant-time comparison of public values (`lt_le` on `S`, `y` is not constant time,
  because both are public).
- Any primitive outside suite 1. There is no algorithm negotiation and no second suite.
- Which backend is in use. Callers must not depend on libcrux-specific behaviour.
