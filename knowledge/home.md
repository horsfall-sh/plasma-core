---
date: 2026-11-23
type: moc
tags: [moc]
---

# Knowledge store: home

The map of content. Every note in the store is reachable from this page
(`kb audit` fails on an orphan). The design is
[docs/design/knowledge-store.md](../docs/design/knowledge-store.md).

## Normative documents

The specifications, contracts and user documents that stay where they are,
because code or tools cite them, are listed in [anchors.md](anchors.md).

## Topics

The topics are fixed in [kb.toml](kb.toml). Each one gets a section here
when its first note lands.

- core-wire: envelope, wire format, protocol, bus core
- crypto: primitives, KEM and HPKE, key ids, vectors

## core-wire

- [ADR 0001: envelopes are COSE_Sign1 over deterministic CBOR](core-wire/adr-0001-envelope-format.md)
- [Spaces v0 errata (shelved)](core-wire/finding-spaces-errata.md)

## crypto

- [ADR 0002: the hybrid KEM is X-Wing, ML-KEM from libcrux](crypto/adr-0002-kem-crates.md)

## store-fence

- [ADR 0003: each bus slot holds its own store token (proposed)](store-fence/proposed/adr-0003-per-slot-store-token.md)

## Other topics

- store: storage engines, ledger, store server
- sidecar: the client SDK and sidecar
- console: the console and its verifier
- conformance: the conformance contract, matrix, checkers
- release: release records, exit criteria, the export, process
- security: threat model, findings, security model
