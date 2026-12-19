---
date: 2026-12-13
type: adr
tags: [adr, store-fence, a167]
status: proposed
topic: store-fence
decision-date: 2026-12-13
deciders: [hand]
related: [docs/design/a167-store-fence.md]
---

# ADR 0003: each bus slot holds its own store token, and the switch driver allows that one difference

> **Status: PROPOSED.** Needs red-keep's PASS on the exact sha. Found by the A-167 shadow rehearsal (R2).

## Context

The store accepts a write only when the token's `slot` claim equals the fence slot. The shadow
rehearsal gave both bus slots one token per store (slot blue), so once the fence named green the
green bus's quiesce write was refused ("not the active writer") and the swap stopped fail-closed.
The switch driver's C1 check (`SameSpecs`) compares the live SpinApp with the new manifest and
allows only slot, image and replicas to differ, so it also refused a manifest that named a
different token Secret.

## Decision

- Each slot has its own token Secret for the store, named `<prefix>-<slot>-token`, minted from the
  same seed and identity (they differ only by `--slot`).
- C1 compares a `secretKeyRef` named `<prefix>-<slot>-token` with the slot name normalised. A Secret
  that names the other slot, or has another prefix, still differs and is refused.
- No store, token-format or bus change.

## Consequences

- A slot started with a Secret of the wrong slot is refused at C1, before anything is created.
- Production needs the same two Secrets before the first fence-armed switch.
- Rehearsal runs R1 and R3 (green as the new slot) and R2 now have a green token that the store accepts.

## Follow-ups

- Rehearsal kit: two-token mint and reset (ops-repo kit branch).
- Re-render the run ConfigMaps with the green manifest naming the green token.
