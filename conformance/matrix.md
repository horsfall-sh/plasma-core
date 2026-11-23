# plasma-core conformance and test matrix (draft 1)

Owner: the conformance maintainer (QA). Against `spec/protocol.md` v1 draft and `spec/threat-model.md` as
first drafted. This file is the sign-off artefact for each milestone: a milestone passes only when
every row tagged with that milestone is **COVERED**.

> Removed by A-137, 2026-11-18: the Redis and SQLite store crates are removed and the bus runs on the Turso store only. Rows and rig notes that name Redis or the SQLite backend (RP4, DP1, SC2, C1, C2, C9, section G, A2.14) are kept as history and are no longer planned work; the store harness runs on the in-memory reference and the Turso store (both ciphers).

Status legend:
- **COVERED**: a named test exists at the stated commit and proves the row.
- **PARTIAL**: a test exists but does not prove the whole row (the gap is stated).
- **PLANNED**: no test yet; the acceptance id that will own it is named.
- **MISSING**: no test and no acceptance id. Each one is a proposal for a test.

Acceptance ids (`A<milestone>.<n>`, milestones `M0`–`M5`) are the criteria of the project's
pre-release build plan, which is not shipped. Code comments cite them by id; this matrix maps
each id that has a row to its tests.

Rules for evidence:
1. Every rejection row asserts all three effects: the error code, the ledger entry kind
   (`deny` or `security`, or none for transient codes) and the counter increment.
2. Every rejection row also asserts **no write**. The queue, step state, nonce set and
   registry are byte-identical before and after (§8.2 "a failed check writes nothing").
3. Negative tests use committed vectors (`spec/vectors/…`), so the independent checker replays them too.
4. A test that only checks names (op or error tables) is never evidence of behaviour.

## A. Security properties

### A1. Forged sender (G1)

| # | Attack | Expected | Test | Status |
|---|---|---|---|---|
| FS1 | Envelope signed by A's key with `snd = b` | `forged_sender`, security, counter | A2.9 | PLANNED (M2) |
| FS2 | `kid` unknown to the registry | `unknown_kid`, deny | — | MISSING (M2: add to A1.3 negatives) |
| FS3 | Key retired before `ts` / revoked (whatever `ts`, A-119 F1) | `key_retired` / `key_revoked`, deny | — | MISSING (M2) |
| FS4 | Retired key signs a **backdated** envelope (`ts` inside its validity) | rejected unless inclusion proofs put its `send` entry before the status change, by ledger index (§9.3) | — | MISSING (M3; decide with the security reviewer's Q5 answer) |
| FS5 | Signature over another bus-id or purpose (domain separation) | `bad_signature` | `sign_parse_verify_roundtrip_and_domain_separation` | COVERED (crypto level); PARTIAL at the bus (M1 vector) |
| FS6 | `alg` other than -8, or a key of the wrong type for -8 | `bad_alg` | `header_rules_are_enforced` | PARTIAL (alg -7 only; wrong key type untested) |
| FS7 | `token` mode: missing / invalid / not bound to the kid (`cnf` ≠ kid) | `att_missing` / `att_invalid` / `att_unbound` | — | MISSING (M2, plugin `oidc`) |
| FS8 | Caller reaches the bus off-mesh with a forged XFCC / identity header | refused at the transport; never reaches `send` | — | MISSING (deployment test, M2 rig) |
| FS9 | Enrolment without `t` admin signatures, or with a bad `pop` | `threshold` / `bad_pop`, security | A2.8 | PLANNED (M2) |
| FS10 | Registry entry edited in the store (hash chain broken) | `registry_tamper`, security; the identity is not usable | `a_corrupted_registry_log_is_registry_tamper`, `a_tamper_refusal_is_the_same_whether_or_not_its_security_entry_was_written` | COVERED (core, in-memory registry; the store harness `registry` case is still M2) |
| FS11 | Suspended / frozen / revoked identity sends, picks up, acks, checks in | `identity_suspended` / `identity_frozen` / `identity_revoked` on **every** op | — | MISSING (M2: one test per op) |
| FS12 | `send` to an inbox recipient that is suspended, frozen, revoked or unknown, with hooks in warn and in enforce; a sender the ACL denies, to a suspended recipient (an unknown inbox can have no list: §10.2 refuses one); an exact retry, sent after the recipient went inactive, of a send accepted while it was active | `recipient_inactive` with an empty detail, one `deny` entry charged to the sender labelled `rcp-<status>`, nothing queued or held, the same in warn and enforce; the ACL-denied sender gets `acl_denied`; the exact retry gets its original response | — | MISSING (F-254) |

### A2. Tampered payload or header

| # | Attack | Expected | Test | Status |
|---|---|---|---|---|
| TP1 | Detached body bytes changed (bh no longer matches) | `body_mismatch`, deny, checked **before** anything else (§5.2) | — | MISSING (M1 vector + M2 bus ordering; `tampered_payload_or_header_fails` flips the signed header, not the body) |
| TP2 | `blen` ≠ len(body); body over the limit | `body_mismatch`; `body_too_large` | A1.5 | PLANNED (M1) |
| TP3 | Any signed header field changed | `bad_signature` | `tampered_payload_or_header_fails` | PARTIAL (one byte of one field; add a vector per field) |
| TP4 | Extra protected label; non-empty unprotected header | `bad_header` | — | MISSING (M1; `header_rules_are_enforced` tests only alg -7 → `bad_alg`) |
| TP5 | Protected header re-encoded non-canonically (same meaning, different bytes) | the verifier rebuilds Sig_structure from the **received** bytes (§4), so verify fails or `bad_cbor` | `rejects_floats_and_duplicates_and_non_canonical_input` | PARTIAL (decoder only; add an envelope-level vector) |
| TP6 | Ciphertext replayed into another slot `[txn, step, seq, snd, rcp]` | open fails; signer reports `decrypt_fail` as a security event | A1.4 | PLANNED (M1) |
| TP7 | `enc` 1119 / 1121 bytes | `bad_enc` | A1.5 | PLANNED (M1) |
| TP8 | Validly signed body that fails to open | `decrypt_fail`, security, at the signer, never silently dropped | — | MISSING (M4, client-api) |
| TP9 | Header at 4 KiB + 1 with maximal fields | `bad_header` | A1.5 | PLANNED (M1) |

### A3. Re-ordered or replayed step (G2)

| # | Attack | Expected | Test | Status |
|---|---|---|---|---|
| RP1 | Same `(snd, nonce)` within 120 s | `nonce_reused`, deny, **no freeze** | A2.7; harness `queue` nonces | PARTIAL (store level only) |
| RP2 | Same nonce after 120 s with a fresh `ts` | accepted (the window is the only replay guard) | harness nonce expiry | PARTIAL |
| RP3 | `ts` at ±60 s accepted; ±61 s rejected | `stale_ts` | A2.7 | PLANNED (M2) |
| RP4 | Nonce set after a store **restart** (Redis without AOF) | a replay inside 120 s across the restart is still `nonce_reused`, **or** the bus refuses traffic for 120 s after a cold start | — | MISSING (chaos C2; protocol must say which) |
| RP5 | Step n+2 before n+1; wrong `psh`; `seq` skip | `bad_step` / `bad_prev` / `seq_gap`, deny, not security, nothing written | harness `queue` step chain | PARTIAL (store level; bus-level A2.2) |
| RP6 | Exact retry (same bytes) | original response, nothing written, no counter | `exact_retry_returns_the_original_response_and_writes_nothing`, `an_exact_retry_of_a_flagged_send_counts_once` | COVERED (core) |
| RP7 | Same sender re-signs the same content for the same step | `step_taken`, **not** `fork` | A2.3 | PLANNED (M2) |
| RP8 | A different sender races for the same `(txn, step)` | one winner; the loser gets `step_taken` | A2.4 | PLANNED (M2) |
| RP9 | A non-party adds a step | `not_party` | — | MISSING (M2) |
| RP10 | Full-chain re-verification by a third party from the envelopes alone | pass; then fail at the exact index after one byte is flipped anywhere | A2.2 | PLANNED (M2; the independent checker must reproduce it) |

### A4. Duplicate pickup and isolation (G3 at the queue)

| # | Attack | Expected | Test | Status |
|---|---|---|---|---|
| DP1 | 20 concurrent pickups of one entry (real Redis) | exactly 1 claimant; 19 see empty | A2.4 | PLANNED (M2, rig in §G) |
| DP2 | A claimed entry picked up again before lease expiry | not returned | harness `queue` | COVERED (in-memory) |
| DP3 | Identity B picks up from `inbox:a` | empty / `not_holder`; never a body | harness isolation; A2.6 | PARTIAL (in-memory only) |
| DP4 | Ack by a non-claimant; stale ack after redelivery; unknown msg | `not_holder` / `stale_delivery` / `unknown_msg` | harness `queue` | PARTIAL (store level; codes asserted at the bus in M2) |
| DP5 | Fanout: each subscriber gets one copy with its own lease; no subscriber can ack another's copy | per subscription | A5.2 | PLANNED (M5) |

### A5. Audit tamper

| # | Attack | Expected | Test | Status |
|---|---|---|---|---|
| AT1 | Edit any stored ledger entry | `verify` fails at that index | A3.3 | PLANNED (M3) |
| AT2 | Delete the tail; reorder two entries; insert one | `verify` fails against the last checkpoint | A3.3 | PLANNED (M3) |
| AT3 | Rewrite the log and re-sign a checkpoint with the bus-held key | the witness cosignature does not match, so the verifier shows red | A3.2 + A6.2 | PLANNED (M3/M6) |
| AT4 | Plaintext or key bytes in a full ledger dump | none (grep for every test body and key) | A3.5 | PLANNED (M3) |
| AT5 | Canary identity with planted bad entries | always red in the console **and** in the off-cluster verifier | A3.4 | PLANNED (M3) |
| AT6 | The console verify trusts nothing from the store: checkpoint key pinned in the verifier build | test: swap the key in the store; verify still uses the pinned key and goes red | — | MISSING (M6, see §D) |
| AT7 | RFC 6962 roots for sizes 1..8 match the independent checker | equal | A3.1; `empty_and_single_leaf`, `split_point_…` | PARTIAL (Rust only) |

### A6. Fork freeze

| # | Case | Expected | Test | Status |
|---|---|---|---|---|
| FK1 | Same `(snd, txn, step)`, different `bh` | `fork`, security entry with both msg_ids, status → `frozen` | `fork_freezes_the_sender_and_nothing_else_does` | COVERED (core) |
| FK2 | …different `rcp` only; different `psh` only | `fork` each | — | MISSING (M2) |
| FK3 | After a fork, every op from the identity | `identity_frozen` (send, pickup, ack, checkin, subscribe) | `fork_freezes_the_sender_and_nothing_else_does`, `a_found_recover_does_not_lift_a_later_freeze` | PARTIAL (core: checked on `inbox_summary` and after a recover; one test per op is M2) |
| FK4 | **Not** forks: replay, stale ts, bad sig, unknown kid, seq gap, bad prev, re-signed identical content, a different sender | rejected and counted; status stays `active` | — | MISSING (M2: one negative per cause; proves 'nothing else freezes') |
| FK5 | Unfreeze needs a threshold admin entry that rotates the keys; the old key stays dead | only that path reactivates | A2.8 | PLANNED (M2) |
| FK6 | An attacker without the key cannot trigger a freeze of a victim (DoS) | no input from another identity, and no replay, ends in `fork` | — | MISSING (M2: fuzz the same-slot cases from a second identity) |

### A7. Lease expiry and delivery

| # | Case | Expected | Test | Status |
|---|---|---|---|---|
| LE1 | No ack within `lease_s` | redelivered to the **same channel**, `delivery += 1`, ledger `lease_expired` | harness `queue`; A2.5 | PARTIAL (no ledger assertion) |
| LE2 | nack backoff `min(60·2^(d−1), 3600)` at d = 1..8 | not deliverable before `not_before`, deliverable at it | harness `queue` (nack) | PARTIAL (one value; test the table and the cap) |
| LE3 | `max_deliveries` 5; `dead_after` 24 h | dead letter + ledger `dead`; visible as Stuck | harness `queue` (dead) | PARTIAL (count only, not age) |
| LE4 | Exactly-once processing at the client across 3 redeliveries | processed once (journal) | A4.2 | PLANNED (M4) |
| LE5 | Shared queue failover only after `3 × lease_s`, ledger `failover` | never sooner | — | MISSING (v1.x) |
| LE6 | Retention below `5 × lease_s`; a trim that would drop a claimed entry | refused | A5.4 | PLANNED (M5) |

### A8. Clock skew

| # | Case | Expected | Test | Status |
|---|---|---|---|---|
| CS1 | Client clock +90 s | every send `stale_ts`; check-ins go stale, then lost; nothing frozen | chaos C3 | MISSING |
| CS2 | Key validity is judged at the envelope `ts`, not at bus time | a key retired at T rejects ts ≥ T, accepts ts < T **only** under FS4's rule; at the bus a revoked key is rejected whatever `ts` (A-119 F1) | — | MISSING (M2) |
| CS3 | Leases and backoff use the bus clock only; a client `ts` never moves a lease | — | — | MISSING (M2) |
| CS4 | Checkpoints are monotonic in size and time; a regressed checkpoint is refused by the verifier | — | A3.2 | PLANNED (M3) |

### A9. Store conformance

| # | Case | Expected | Test | Status |
|---|---|---|---|---|
| SC1 | in-memory: `queue`, `registry`, `ledger`, `payload` | pass | `reference_stores_pass_the_harness` | COVERED |
| SC2 | Redis, SQLite pass the same harness | pass | A2.1 | REMOVED by A-137 (2026-11-18): both crates are gone; the Turso store passes the harness in `ci.sh` gate `tests: store turso` |
| SC3 | Atomicity under concurrency (step chain and claim), against the real backend | 1 winner, no partial write | A2.4 | PLANNED (M2) |
| SC4 | A backend not certified for a store kind (Kafka as QueueStore) | config refuses to start | — | MISSING (M2) |
| SC5 | Durability: leases, nonces and the step state survive a store restart (or the bus fails closed) | as declared per backend | chaos C1/C2 | MISSING |
| SC6 | `payload` legal hold beats crypto-shred beats retention | precedence holds | harness `payload` | PARTIAL (legal hold only) |

## B. Error-code coverage (§15)

Behaviour tests only; `every_error_code_is_in_the_spec_table` proves names, not behaviour.

| Codes | Rows | Status (pre-release) |
|---|---|---|
| `bad_cbor`, `bad_header`, `bad_alg`, `bad_enc` | TP4, TP5, FS6, TP7 | `bad_alg` PARTIAL, `bad_cbor` PARTIAL (decoder), `bad_header` MISSING, `bad_enc` PLANNED A1.5 |
| `unknown_kid`, `key_retired`, `key_revoked` | FS2, FS3 | MISSING |
| `bad_signature` | TP3, FS5 | PARTIAL (crypto, one field) |
| `forged_sender` | FS1 | PLANNED A2.9 |
| `stale_ts`, `nonce_reused` | RP1-RP4 | PARTIAL |
| `att_missing`, `att_invalid`, `att_unbound` | FS7 | MISSING |
| `identity_suspended`, `identity_frozen`, `identity_revoked` | FS11, FK3 | PARTIAL (`identity_frozen` only, FK3) |
| `recipient_inactive` | FS12 | MISSING (F-254) |
| `not_party`, `bad_step`, `bad_prev`, `seq_gap`, `step_taken` | RP5-RP9 | PARTIAL (store level) |
| `fork` | FK1-FK6 | PARTIAL (FK1 covered) |
| `body_mismatch`, `body_too_large` | TP1, TP2 | MISSING / PLANNED A1.5 |
| `acl_denied`, `policy_denied` | A5.3, A5.5 | PLANNED (M5) |
| `not_holder`, `stale_delivery`, `unknown_msg` | DP3, DP4 | PARTIAL |
| `bad_pattern`, `bad_key`, `not_member` | A5.1, A5.3 | PARTIAL (`normative_cases_from_the_spec`, `grammar`) |
| `threshold`, `registry_tamper`, `bad_pop` | FS9, FS10 | PLANNED / COVERED (`registry_tamper`, FS10) |
| `store_unavailable`, `rate_limited` | C1, C6 | MISSING: must assert **fail closed** (no accept, no partial write) and `retry_after` set |

## C. Chaos suite (A7.1, run before real traffic, then monthly)

Each case states the injection, the expected fail-closed behaviour, and the observable proof.

| # | Injection | Expected | Proof |
|---|---|---|---|
| C1 | `kill -9` Redis during a claim Lua script and during a step-chain send | no duplicate claim, no lost entry, no half-written step; clients see `store_unavailable` with `retry_after` | queue + step state diffed before/after; ledger has no orphan |
| C2 | Redis restart without AOF; with AOF | nonces/leases either survive, or the bus refuses sends for 120 s after a cold start (RP4) | a replay inside 120 s across the restart is rejected |
| C3 | Skew one client clock ±90 s; skew the bus pod ±90 s | client: `stale_ts`, check-ins stale → lost, alert; bus skew: detected (NTP check) and alerting, never silent acceptance | counters + alerts fire |
| C4 | Kill the signer sidecar between the outbox commit and the HTTP send (A4.1) | resent with the **same bytes** after restart; no duplicate step, no `step_taken` | journal + ledger |
| C5 | Delete the signer's journal / ratchet state | client resyncs via `txn_state`; never re-signs an old step with new content (that would be a fork) | no `fork` in the ledger |
| C6 | Revoke a key mid-transaction | later steps `key_revoked`; earlier accepted steps stay valid; the transaction can be continued after rotation | chain re-verify |
| C7 | Witness or checkpoint signer unreachable for 3 intervals | the ledger keeps appending; `checkpoint_age` alert pages; the console shows the age, never green | alert + console |
| C8 | Network partition bus ↔ store; two bus replicas racing the same step | one winner (store atomicity), never two | step state |
| C9 | Disk full (SQLite backend) | `store_unavailable`, no corrupted entries after recovery | harness re-run after recovery |
| C10 | Flood: 10× normal send rate from one identity | `rate_limited` for that identity only; others unaffected | per-identity counters |

## D. Observability and verify-button trust

- Every §15 code is a counter. Alerts: page on any `fork`, `registry_tamper`, `threshold`, `forged_sender`, `decrypt_fail`; page on `checkpoint_age > 2 × interval`; warn on `stale_ts` or `nonce_reused` bursts per identity and on `store_unavailable`.
- Verify button (A6.2, AT3, AT5, AT6): it recomputes from raw entries against the latest **witness-cosigned** checkpoint, with the checkpoint and witness keys **pinned in the verifier build** and never read from the store. It displays range, count, checkpoint id and age.
- An off-cluster verifier runs the same check; a disagreement pages.
- Canary identity: planted bad entries that must always show red. If the canary is green, the verifier is broken (page).
- TV chip / console: checkpoint age is always shown; "0 security events" alone is never rendered as healthy.

## E. M0 evidence review (the protocol author's question 4)

- **Name-parity tests** (`every_error_code_is_in_the_spec_table`, `every_op_is_in_the_spec_table`) satisfy A0.6 only. They are not evidence of any property.
- **`reference_stores_pass_the_harness`**: in-memory, single-threaded, no ledger or counter assertions. Good for A0.5. The Redis (9 lines) and SQLite (4 lines) crates are stubs, so nothing about real atomicity is shown yet (fine for M0, blocking for M2).
- **`tampered_payload_or_header_fails` and `header_rules_are_enforced`**: crypto level. Each should become a committed negative **vector**, so the independent checker replays it (A1.3).
- **X-Wing**: 3 draft vectors plus cross-decapsulation is fine for A0.2; ACVP (A1.2) is required before any real key.
- **Proposed A0 additions**:
  - A0.7: an envelope-level non-canonical protected-header vector (TP5).
  - A0.8: `cargo deny` / `cargo audit` in `ci.sh` (supply chain), and an MSRV 1.87 build.
  - A0.9: the harness asserts "a failed check writes nothing" by diffing the store (rule 2 above).
- **Independent reproduction** (the conformance maintainer, 2026-11-08 ~21:55Z, `--locked`): `cargo test --workspace` (libcrux default) 16 passed, and `cargo test -p plasma-core-crypto --features kem-rustcrypto` 12 passed (incl. the 2 feature-gated X-Wing tests). All 18 distinct tests pass, 0 fail. fmt, clippy and the wasm32-wasip2 build were not re-run.
- **Verdict for M0 as defined: PASS.** A0.1-A0.6 are met by the evidence. The gaps above are M1/M2 work, not M0 defects.

## F. Independent checker plan (first draft)

This was the first plan, a Python checker. The release checker is being built in Go instead
(see [`CONTRACT.md`](CONTRACT.md)); the principles below still hold.


The conformance maintainer writes it, because independence is the point: a second implementation by the same author is a weaker check.
- Python 3.11 stdlib only, plus pure-Python reference code written from the RFCs and FIPS texts:
  - canonical CBOR (RFC 8949 §4.2.1);
  - Ed25519 (RFC 8032 reference);
  - HKDF, SHA-256, ChaCha20-Poly1305 (RFC 8439);
  - ML-KEM-768 (FIPS 203);
  - X-Wing;
  - HPKE base mode;
  - RFC 6962 trees and C2SP notes.
- It reads `spec/vectors/**.json`, recomputes every `generated` value byte for byte, and checks every negative vector's expected error class.
- It shares no code or dependency with the Rust crates. It runs in CI as a separate job.
- Order: CBOR, Sig_structure and Ed25519 first (M1, for A1.3), then HPKE/X-Wing (A1.1), then the tree and notes (M3).

## G. Rig for A2.4 and the chaos suite

- A throwaway QA namespace (created by an administrator; the conformance tests only read the cluster).
- Two Redis 7 pods there: one without persistence, one with AOF `everysec`.
- No access from any other namespace.
- A Rust test binary (tokio, 20 tasks) runs as a Job in that namespace, so the race is real network concurrency rather than threads against one socket.
- Chaos uses `kill -9`, `DEBUG SLEEP` mid-Lua and `tc netem` on the bus pod.
- The rig is torn down after each run, and results are attached to the milestone's matrix status.

## H. The protocol author's answers at R0 (2026-11-09; protocol draft 2)

The matrix's open questions and proposals, answered. The spec text is authoritative; the
dispositions of the security reviewer's findings are in the R0 review record (not published).

| item | answer | spec |
|---|---|---|
| RP4 / C2 (nonce set after a store restart) | **Refuse.** One shared atomic nonce store records `store_epoch`; after any loss the bus refuses `ts < store_epoch + 60` with `store_warming` (transient, `retry_after`), at most 120 s. AOF makes the window rare, never optional. | §7.2; A2.14 |
| SC4 (uncertified backend) | Accepted as A2.17: a backend configured for a store kind it is not certified for refuses to start with a named error. | acceptance A2.17 |
| FS4 (backdated retired-key envelopes) | Resolved with the security reviewer's H3: envelope `ts` is bounded at `send`; the submitter must be the sender (`caller_mismatch`); a receiver accepts a retired or revoked kid **only** when inclusion proofs under a witnessed checkpoint put the envelope's `send` entry before the `registry` entry of the status change, by ledger index (not by any `ts`). FS4's expected result is therefore: `key_retired` at the receiver without such a proof, whatever the bus accepted. | §7.4, §9.3; A2.8, A2.12 |
| A0.7 (non-canonical envelope vector) | Accepted; `envelope/noncanonical.json`, M1 (A1.7). The rule is now the whole-object strict decoding of §2. | §2; A1.7 |
| A0.8 (`cargo deny`/`audit`, MSRV build) | Accepted into `ci.sh` for M1. | acceptance A0.8 |
| A0.9 (store diff proves "writes nothing") | Accepted; the harness gains a before/after store digest around every rejected call. | acceptance A0.9; §7.4 |
| Independent checker ownership | The conformance maintainer writes it; the protocol author's generator and vectors land first in M1 so there is something to reproduce. | §14 |
| rig (§G) | Agreed. A deployment administrator creates the QA namespace; the protocol author supplies the tokio Job image. | |

New rows the findings require (the conformance maintainer to add; the security reviewer asked for H1–H6, M2, M6 as
attack → expected code → incident):

- **H1 / A2.16**: a bus that substitutes a KEM key in its materialised view cannot change what the client seals to; `registry_regressed` when the chain shrinks or diverges.
- **H2 / A5.3**: a non-member on `#` receives no `group.g.*` key (`acl_filtered`), is not a party (`not_party`); ACL precedence vectors `topics/acl.json`.
- **H3 / A2.12**: `caller_mismatch`; envelope `ts` 61 s old at `send` is `stale_ts`.
- **H4 / A4.1b**: kill the signer between reservation and signature, and between signature and outbox commit: never a second signature for the step (`resign_refused`); journal deleted: `txn_abandoned`, no continuation; a lower `txn_state` never lowers `my_hwm`.
- **H5 / A1.7, A1.8**: every re-wrapping of a valid envelope is `bad_cbor`; the Ed25519 edge vectors give one verdict in Rust and in the independent checker.
- **H6 / A2.11**: validation order; failures before the signature produce no individual entry, one `deny_summary` per minute per code with `actor = unauthenticated` and `claimed`.
- **H6 / A2.11, claimed key id**: a rejection names the key id once the COSE_Sign1 parsed and never before (`tests/vectors.rs::a_rejection_names_the_key_id_once_the_cose_sign1_parsed`); a `deny_summary` with a `kid-` label verifies (vector `ledger-deny-summary-claimed-kid`); key ids sharing a label share one entry; a full minute (256 rows) counts the rest on one row per code with the total exact.
- **M2 / A2.13**: channel-bound acks; `pickup` on another's `sub:<id>` is `not_holder`; `txn_state` by a non-party is `not_party`.
- **M6 / A2.14**: `store_warming` after a Redis restart without AOF; a pre-restart replay is never accepted.
- **M1 / A2.15**: the `ref` of an `ack`/`nack`/`subscribe`/`checkin` entry fetches the stored signed request and its signature verifies against the actor's key.
- **M5 / A2.8**: `rotate_kem` subject alone; `rotate_sig` subject + `t`; `recover` admins alone and a `security` entry; any other entry for X without X's signature is `threshold`. **A4.1c**: own-subject watch raises `registry_unexpected` within 10 min.
- **M8 / A4.1d**: receipts; `undelivered` at the deadline when the recipient's copy is dropped.
- **Fork definition (M3) / A2.2**: one fork vector per differing header field; the nonce/ts-only re-sign is `step_taken` + `resign`.
- **L4**: `unknown_rkid` (counter) is distinct from `decrypt_fail` (security) at the signer.
- **L5**: `dead_after` = max(24 h, `deadline`): a request with a 7-day deadline is not dead-lettered at 24 h.
