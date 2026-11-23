---
date: 2026-11-08
type: adr
tags: [adr, core-wire]
status: accepted
topic: core-wire
decision-date: 2026-11-08
deciders: [architect]
related: []
---

# ADR 0001: envelopes are COSE_Sign1 over deterministic CBOR, not JWS

> **Status: ACCEPTED.** Decided 2026-11-08; the adversarial review is still open (see Follow-ups).

## Decision
Every signed protocol object (envelope header, request, registry entry, ledger entry) is a
COSE_Sign1 (RFC 9052; COSE_Sign for threshold registry entries) whose payload and
protected header are encoded in CBOR Core Deterministic Encoding (RFC 8949 §4.2.1).
Domain separation uses the standard `external_aad` slot of `Sig_structure`. JSON appears
only as a derived, read-only view.

## Options
- **JWS** (RFC 7515) with JSON payloads canonicalised by JCS (RFC 8785).
- **COSE** (RFC 9052) with deterministic CBOR. Chosen.

## Reasons
1. Binary fields everywhere: X-Wing ciphertexts (1120 B), AEAD bodies, 32-byte hashes.
   JWS base64url costs +33 % on every message and ledger entry; CBOR carries bytes natively.
2. Deterministic encoding is in the CBOR standard. JCS is an extra scheme with edge cases
   (numbers, Unicode); with CBOR the bytes received are the bytes signed.
3. `Sig_structure` gives a context string and `external_aad`: domain separation without
   inventing a prefix scheme.
4. COSE_Sign carries multiple signatures: threshold-signed registry entries need no custom
   container.
5. Algorithm agility and PQ: ML-DSA registrations for COSE are in progress
   (draft-ietf-cose-dilithium); `alg`/`kid` are standard headers.
6. Maintained Rust crates exist for both the format (`coset`, Google; `ciborium`) and the
   signatures (`ed25519-dalek`), with no new primitives.

## Consequences
- Humans need a decoder (`plasma-core decode`, the console JSON view). Accepted.
- MCP/JSON clients never touch envelopes; the sidecar does (`spec/client-api.md`).
- Test vectors are hex-encoded byte strings, which is the right form for a signed-bytes
  protocol anyway.

## Follow-ups

- [ ] Adversarial review of this decision (owner: security reviewer)
