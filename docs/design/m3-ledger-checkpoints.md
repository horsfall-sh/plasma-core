# M3 design: ledger tree, checkpoints, witness

Status: 2026-11-09. Implements protocol §10.2–10.4 on the M2 bus
(`docs/design/m2-bus-core.md`). Decisions continue that document's numbering (D1–D8 there).

## 1. What M3 adds

The ledger is already an append-only, hash-linked, ledger-key-signed log (§10.1, M2). M3 makes
it *verifiable by someone who does not trust the bus*: an RFC 6962 tree over the entries, a
checkpoint note signed by a key the bus never holds, a witness that cosigns only consistent
histories, and proofs handed to clients against the witnessed checkpoint.

```
[Bus] --ledger_get (signed request by the checkpointer identity)--> [plasma-core-checkpoint (native)]
  ^                                                                   | verifies entries, mirrors them,
  |                                                                   | computes the root, signs the note
  +--checkpoint_put (the note; bus recomputes the root) <-------------+--> [witness plugin] cosigns
```

## 2. Decisions

### D9. The signer uses the front door, as an identity, with two ops

The checkpoint signer reads the ledger with `ledger_get` and submits notes with
`checkpoint_put` (§7.1), both ordinary signed requests from an enrolled identity (the
`checkpointer`) that is listed in the deployment's **auditors** set. The checkpoint key signs
notes only; the identity key signs requests only.

Why: one authenticated surface (replay protection, rate limits, `deny` entries, the request
store as evidence) instead of a second transport; the auditors set is a plain deployment pin
until M5 moves it into registry ACLs, and an empty set fails closed. Rejected: reading the
SQLite file or Redis directly (crosses B4: the signer would need the operator's store
credentials and would be useless against Redis stores in a cluster); an unauthenticated
`GET /v1/ledger` (entries carry no content but do carry metadata: actors, peers, txn ids, and
a general primitive does not publish those by default); signing requests with the checkpoint
key (it is "distinct from every identity" by §10.3 for a reason: compromise of the request
path must not be compromise of the checkpoint key).

### D10. The bus recomputes the root before accepting a note

`checkpoint_put` verifies the note with the pinned checkpoint key, requires this bus's origin,
`0 < size ≤` ledger size, and then computes its own RFC 6962 root over entries `[0, size)`.
A different root is `checkpoint_mismatch`, a **security** entry: the signer and the bus hold
different ledgers, which is exactly the tampering the design exists to detect. The size never
goes down (`checkpoint_stale`); at an equal size a note replaces the stored one only with at
least as many verified signatures, so a witnessed copy can follow an unwitnessed one and not
the reverse. The `checkpoint` ledger entry records `count` = covered size and `ref` = the
request hash (the note is inside the kept request), with label `witnessed`/`unwitnessed`.
The recording entry's index is ≥ `size` by construction.

Cost: O(size) entry reads per `checkpoint_put`, every 5 minutes. Acceptable for the MVP;
a cached tree or tile store (c2sp.org/tlog-tiles) computes the same hashes later without any
protocol change.

### D11. Witnessed, or nothing

A stored note is *witnessed* when it verifies with the checkpoint key and at least one pinned
witness key (`witness_keys`, cosignature/v1). Proofs in `pickup`, `registry_get` and `verify`
are computed only against the witnessed checkpoint; with no witness configured, or none
cosigning yet, they are null. The bus never offers a proof against its own say-so (§10.4).

### D12. The stored note lives in the LedgerStore

`LedgerStore::{checkpoint, set_checkpoint}` keep the latest accepted note (SQLite `meta`
table, Redis `ledger:checkpoint`, a field in memory). Not the blob store: its `put` is
put-once by content hash, so a fixed key could not be replaced. Not a new store: the note
belongs with the ledger it covers, and the conformance harness covers it in the ledger test.

### D13. Proofs need ref → ledger index (next step)

`registry_get` and `pickup` must find the ledger leaf for a registry entry or a message.
Plan: at `append` time, record `ref`/`msg` → index under a blob key
`SHA-256("plasma-core/ledger-index/" ‖ hash)` (put-once is right here: an index never changes),
then `inclusion_proof` over `range(0, size)` of the witnessed checkpoint. `verify` returns the
checks plus the proof. Also the per-item cost is O(size) for the MVP (see D10).

### D14. The signer binary

`tools/plasma-core-checkpoint` (native, Rust, one binary): `keygen` (checkpoint key, witness key,
identity key; prints verifier-key strings), `run` (loop every `interval`, default 300 s) and
`once` (for cron and tests). Per round: `ledger_get` head → fetch new entries in pages → verify
each (ledger-key signature with the pinned ledger public key, next index, `prev` linkage
across the mirror boundary) → append to the **mirror** (`mirror.bin`: length-prefixed signed
entries, the auditor's own copy) → root over all leaves → consistency with the last signed
root → note with `ts` and `head` extensions → sign → witness plugin → `checkpoint_put`.
Any verification failure: no signature, non-zero exit, the previous checkpoint stands.
Growth consisting only of `checkpoint` records is not signed (else every accepted note would
trigger the next one); the records are covered by the next checkpoint over real activity.
The witness plugin is a command that reads a note on stdin and writes the cosigned note on
stdout (the git-repo witness is the first one); no plugin means unwitnessed notes.
Transport: plain HTTP (TLS is a deployment duty, threat-model B2); the bus link is a trait so
the signer's logic is tested against an in-process bus.

### D15. The witness exchange and the reference witness

Spec §10.4 now fixes the signer→witness message (`old <size>`, consistency-proof hashes, blank
line, the note) and the witness's duties: pinned origins and checkpoint keys, `conflict <size>`
when `old` is not what it last cosigned (the signer resends from that size), first sight with
`old = 0` and no proof, RFC 9162 consistency verification otherwise, `fork` for a smaller size
or a different root at the same size, idempotent re-signing, and durable state **before** the
cosignature leaves. `tools/plasma-core-witness` is that witness as a `--witness-cmd` plugin (stdin →
stdout, exit 0 / 3 conflict / 4 fork / 1 refused) with an optional git record: one commit per
cosignature, so the witnessed history is itself append-only and independently hosted. An HTTP
tlog-witness carries the same data over `POST /add-checkpoint`; the plugin form was chosen
first because it has no network surface and runs from cron beside the signer or on another host
over ssh. Not yet: a threshold of witnesses (version 1 accepts any pinned one), witness
rotation, the signer retrying a cosignature for an idle size.

## 3. Status

| step | state |
|---|---|
| Merkle proofs (RFC 6962 / 9162), `ledger/merkle.json` | done (A3.1 tree part) |
| C2SP signed-note codec, cosignature/v1, Go `sumdb/note` cross-check in ci | done (A3.2 note part) |
| `ledger_get` / `checkpoint_put`, pins, stored note in every backend, bus test | done 2026-11-09 |
| `plasma-core-checkpoint` binary (D14) | done 2026-11-09: keygen/show/once/run, mirror, witness command, 4 round tests, smoke under `spin up`, live note Go-verified |
| proofs in `registry_get` / `pickup`, `verify` (D13) | done 2026-11-09: ref→index mapping at append, one tree read per response, proof `{index,size,path}` + the witnessed note; `verify` reports envelope/kid/sender/status/validity/signature + index/proof |
| witness exchange (§10.4) + `plasma-core-witness` plugin with git record (D15) | done 2026-11-09: 2 tests (growth/conflict/bad proof/fork/idempotent/unknown origin+key/durable state; git commits) |
| canary set (§10.4), A3.3–A3.5 | done 2026-11-09: `canary/basic.json` six named red checks; A3.5 as a ledger-dump assertion |
| R3 (the security reviewer) | requested 2026-11-09 (`plasma-core / the protocol author R3 request`, Q1–Q8) |
| ledger/entries.json vectors + the conformance maintainer pyverify replay; M6 console verify path; enrolled `canary` identity | open |

## 4. Open questions for R3 (the security reviewer)

- Cadence: 5 minutes means an operator can rewrite up to 5 minutes of history before a witness
  sees it; the deployment guide must state the window.
- Should `checkpoint_put` by the same identity be rate-limited below the general limit? (The
  root recomputation is O(size).)
- Witness policy: one of N, or a threshold? Version 1 accepts any pinned witness.
- An unwitnessed checkpoint (witness down) is not retried for a cosignature at the same size;
  the next real activity gets a witnessed one. Should the signer retry witnessing idle sizes?
