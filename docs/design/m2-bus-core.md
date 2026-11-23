# M2 design: the bus core (send, pickup, ack, nack, txn_state, registry, ledger entries)

Status: design, 2026-11-09, before code. Protocol references are to `spec/protocol.md`
draft 2. Every decision below has a knowledge note; the acceptance tests are A2.1–A2.17.

> Removed by A-137, 2026-11-18: the Redis and SQLite store crates are removed and the bus runs on the Turso store only. What this design says about the Redis and SQLite backends is kept as history.

## 1. Shape

```
HTTP (Spin)  ->  bus::handle(op, bytes, now, transport)        thin: decode op, call, encode §13 response
                   |
                   v
             validate::request(bytes, &view, now)              PURE: §7.4 steps 2-6 over a registry snapshot
                   |            -> Validated { request, caller, kid } | Reject { code, authenticated, claimed }
                   v
             send::plan(validated, &view, &head, now)          PURE: §7.4 step 7 + §8.4 classification
                   |            -> Plan { msg_id, header, writes } | Reject
                   v
             commit(plan, stores)                               the one atomic point: QueueStore::record_step
                   |            then idempotent writes (blobs, enqueue, ledger entry)
                   v
             §13 response
```

Everything above `commit` is a pure function of its inputs and is covered by vectors
(`request/bus.json`) with a **stub registry view** inside the vector; everything in `commit` is
covered by the conformance harness on the in-memory stores and, in M2b, on Redis and SQLite.

## 2. Decisions

**D1. Validation is pure over a registry view.** `RegistryView` is a trait with two reads:
`key(kid) -> Option<KeyInfo { owner, alg, valid_from, retired_at, revoked_at }>` and
`status(id) -> IdentityStatus`. The bus builds the view from the registry log (the materialised
state is a cache that must re-verify, §9.1); the validator never touches a store. So the §7.4
order is testable step by step from a JSON vector, and the signer can run the same validator
against its own view (§9.6) to pre-check what the bus will say.

**D2. The acceptance point is `record_step`.** A `send` is accepted exactly when the atomic
step-chain write succeeds (§8.2: `(txn, step)` unused, `step = last + 1`, `psh = last hash`,
`seq = last_seq[snd] + 1`). Writes before it (envelope and body blobs) are content-addressed
and idempotent, so a crash before the point leaves harmless orphans that expire. Writes after
it (enqueue, ledger `send` entry) are idempotent by `msg_id`; a crash after the point is
repaired when the sender retries: the exact-retry path (§8.4) finds the step recorded with the
same `msg_id`, completes any missing enqueue or ledger entry, and returns the original
response. So "accepted" has one meaning in every store and no two-phase protocol is needed.

**D3. Envelopes and requests live in a content-addressed blob store.** `BlobStore` keys by
hash: envelopes by `msg_id` (pickup and `verify` need the bytes; the ledger entry names only
the id), requests whose effect is ledgered by their SHA-256 (§10.1 "requests are evidence").
Bodies stay in `PayloadStore` because they carry retention classes, legal hold and shredding
(§12.2, threat-model I7); blobs follow the ledger's retention. Two small traits, not one
overloaded one.

**D4. Nonce store epoch.** `QueueStore::nonce_epoch()` returns when the nonce set was last
(re)initialised. The in-memory store answers its construction time; Redis keeps `nonce:epoch`
and sets it to `now` whenever the key is missing (a flush or a cold start without AOF). The bus
refuses `ts < epoch + 60` with `store_warming` (§7.2). A replica with a private nonce set cannot
pass the harness: the harness asks two handles to the same backend and expects one epoch.

**D5. Fork classification needs the recorded step's header.** `record_step` returning
`step_taken` is not enough to tell an exact retry from a re-sign from a fork (§8.4). The
`QueueStore` gains `step_at(txn, step) -> Option<(sender, msg_id)>`; the bus loads the recorded
envelope from the blob store by that `msg_id`, decodes its header and compares field by field
(everything but `nonce` and `ts`). The comparison is a pure function in `plasma-core-proto`
(`Header::differs_except_nonce_ts`) with vectors (`chain/*.json`).

**D6. Unauthenticated failures are counted, not written.** `CounterStore::bump(code, caller,
minute)` records them; a `deny_summary` ledger entry per minute per code is written lazily by
the first request that observes a closed minute, with a cron trigger as the backstop so a quiet
bus still flushes. The per-caller detail stays in counters (threat-model §7.8). The counter key also holds the
key id the request claimed; the flush writes it as a `kid-…` label for the 8 most frequent key
ids per minute, code and claimed name and folds the rest (protocol §10.1). `rows(minute)` is
read before each bump: at 256 rows the failure is counted by code and transport caller alone,
so invented key ids and names cannot grow a minute without bound. The flush appends the
entries and then clears the minute; a failure between the two writes the same entries again
on the next flush, so a reader may see a minute's summaries twice and must not add them up
blindly.

**D7. Responses are built after the ledger entry.** `index` in `send`/`enrol`/`admin` results is
the ledger index, so the entry is written before the response is formed; if the ledger append
hits a CAS conflict it is retried on the new head, never skipped (§10.1).

**D8. Everything in M2 is in-process first.** `Bus<S>` is generic over the store traits and
runs against the in-memory stores in plain `cargo test`; the Spin HTTP layer is a thin wrapper.
Redis and SQLite (M2b) must pass the same harness and the same bus-level tests through a
feature-gated runner against a real server in a QA namespace (matrix §G).

## 3. Trait changes (store/plasma-core-store)

| trait | change | why |
|---|---|---|
| `QueueStore` | `nonce_epoch()`; `step_at(txn, step)`; `record_step` unchanged | D4, D5 |
| `BlobStore` (new) | `put(hash, bytes, expires)`, `get(hash)`, `expire(now)` | D3 |
| `CounterStore` (new) | `bump(code, caller, minute) -> u64`, `closed_minutes(now) -> Vec<(minute, code, claimed, count)>`, `clear(minute)` | D6 |
| `RegistryStore` | unchanged; the view is built in core | D1 |
| `LedgerStore` | unchanged | D7 |

Conformance rows added: blob put/get/expire idempotence; counter bump/close; `nonce_epoch`
stable across handles and reset on `reset_for_test`; `step_at` after `record_step`; and the
A0.9 rule: every rejected operation leaves the store digest unchanged (`Digest` trait on each
store: a hash over its visible state, for tests only).

## 4. Order of work

1. Store traits + in-memory reference + harness rows (this commit).
2. `plasma-core-core::validate` (pure, §7.4 steps 2–6) with `request/bus.json` vectors and a stub view.
3. `plasma-core-core::send` (pure step 7 + §8.4 classification; `Header::differs_except_nonce_ts`),
   `chain/*.json` vectors.
4. `commit`, `pickup`, `ack`, `nack`, `txn_state`, `inbox_summary` over the traits; bus-level
   tests for A2.3, A2.5, A2.6, A2.11–A2.15 on the in-memory stores.
5. Registry: `enrol`, `admin`, `registry_get` with the COSE_Sign codec (threshold), the `admins`
   bootstrap pin, the view builder with re-verification (`registry_tamper`); A2.8, A2.16.
6. Ledger entries (§10.1) signed by the ledger key; `deny_summary`; A2.11, A2.15.
7. The Spin HTTP wrapper; the single-box example; A2.10.
8. M2b: Redis (Lua scripts) and SQLite; A2.1, A2.4, A2.14 on the rig.

## 5. Status (2026-11-09)

| step | state |
|---|---|
| 1 store traits + reference + harness | done; traits are `async fn` (spin-sdk 6 hosts are async; `plasma_core_store::block_on` for native code) |
| 2 pure validator | done, `request/bus.json` |
| 3 pure send plan | done, `chain/basic.json` |
| 4 bus over the traits | done; 13 bus tests on the in-memory stores, the happy path on SQLite |
| 5 registry | done; `multisig`, `registry` codec + chain verifiers, `LogView`, enrol/admin/registry_get; `registry/basic.json` |
| 6 Spin component | done; `core::spin_store` over hosted SQLite, variables, one-time bootstrap; single-box smoke under `spin up` 4.2.6 (A2.10) |
| 7a SQLite backend | done (`native` feature), in ci.sh |
| 7b Redis backend | designed (§6), waits for the QA rig |
| 8 vectors | envelope/request/chain/registry/hpke done; bus-state cases are bus tests by design |

Known gaps for M2 close-out: lease expiry and dead-lettering happen only when the recipient
picks up (a cron trigger should sweep channels, D6 also wants one for `deny_summary`); `pub`
is `acl_denied` until M5's ACLs; `verify`, `subscribe`, `checkin` answer `not_implemented`;
`registry_get` proofs and `verify` landed with M3 (docs/design/m3-ledger-checkpoints.md); R2 (the security reviewer against the single-box
deployment) is owed.

## 6. Redis backend (design, for 7b)

One Lua script per atomic operation behind `trait RedisExec { eval, cmd }` with a native
implementation (the `redis` crate; harness and the rig's racers) and a Spin one
(`spin_sdk::redis::Connection::execute`), so the Lua text is the single source of atomicity:
`claim`, `ack`, `nack`, `dead_letter`, `record_step` (idempotency key, head, seq, parties in one
script), `nonce_once` (SET NX PX), ledger and registry `append` (head check and append in one
script). `nonce:epoch` is SET NX to `now` whenever missing: a flush or a cold start yields a new
epoch and the bus refuses `ts < epoch + 60` (§7.2). Keys: `q:<channel>` (ZSET by not_before),
`qe:<channel>:<msg_id>` (HASH entry), `dead:<channel>`, `step:<txn>:<n>`, `head:<txn>`,
`seq:<txn>`, `parties:<txn>`, `nonce:<sender>:<nonce>`, `ledger` (LIST) + `ledger:hash:<i>`,
`reg:<subject>` (LIST), `regstate:<subject>`, `frozen` (SET), `blob:<hash>`, `pl:<bh>`,
`ctr:<minute>:<code>:<caller>`. Certified only on the rig (knowledge/decision-redis-backend-shape).
