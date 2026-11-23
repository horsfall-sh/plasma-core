# plasma-core threat model (STRIDE)

Status: draft 2, after the security reviewer's review #1 (R0; dispositions in
the R0 review record (not published), mapping in §6b). Written 2026-11-08.
Companion to `protocol.md`; section numbers like §8.6 refer to it. Every control names the
protocol rule or the deployment duty that provides it, and every finding of the v8
seven-agent design review (not published) is mapped in §6.

## 1. What is protected, against whom

**Assets:** identity private keys (signing, KEM); message plaintext; the integrity and
order of transaction chains; the ledger's completeness and order; registry state (keys,
status, groups, ACLs, policies); availability of delivery; metadata (who talks to whom).

**Guarantees claimed** (`security-model.md` goals 1–5): no impersonation without the keys;
no undetected forge/alter/insert/remove/reorder of a step; plaintext readable only by the
recipient; a verifiable, witnessed record; hybrid-PQ confidentiality from version 1.

**Adversaries, strongest first:**

| adversary | can |
|---|---|
| **Malicious bus operator** (A2) | read, drop, delay, reorder, replay, duplicate, forge, rewrite stored data, run hooks, see all metadata |
| **Network attacker** inside the deployment | intercept and inject traffic between signer and bus (TLS/mTLS is a deployment duty; the protocol assumes it may be absent) |
| **Compromised peer agent** | act as itself with full rights; try to act as others, read others' mail, alter chains it is party to |
| **Compromised registry admin (below threshold)** | sign entries alone |
| **Future quantum adversary** | break X25519 and Ed25519 on recorded traffic |
| **Malicious or buggy hook** | act inside the bus with whatever capabilities it was granted |

**Out of scope (deployment duties, §5):** an attacker who controls an agent's host, runtime,
or signer process (A1); metadata hiding; availability against a bus operator who simply
refuses service (detectable, not preventable); physical and supply-chain attacks on the
platform.

## 2. Components and trust boundaries

```
[Agent LLM] --plain--> [Signer sidecar: keys, seal/open, journal] --signed CBOR over HTTP--> [Bus (Spin)]
                                                                                           |  |  |  |
                                                                            [QueueStore][RegistryStore][LedgerStore][PayloadStore]
                                                                                           |
                                                                             [Checkpoint signer (native, own key)] --> [Witness (external)]
[Console] --read API--> [Bus]      [Admins: threshold keys] --registry entries--> [Bus]
```

Boundaries: B1 agent↔signer (same host; A1); B2 signer↔bus (untrusted network); B3
bus↔stores (the operator's domain; untrusted under A2); B4 bus↔checkpoint signer (key held
outside the bus); B5 checkpoint↔witness (external, pinned keys); B6 hooks↔bus (sandbox).

## 3. STRIDE table

Each row: threat → control (protocol §) → residual risk.

### Spoofing
| threat | control | residual |
|---|---|---|
| S1 Forge an envelope as another identity | Ed25519 signature over `Sig_structure` with domain string; `snd` must equal the kid's owner (`forged_sender`, §4–5) | none under A1/A5 |
| S2 Replay a captured request or envelope | single-use nonce ≥ 120 s, `ts` ±60 s (§7.2); idempotency `(txn, step)` and content-addressed `msg_id` (§8.4) | an exact retry is a no-op by design |
| S3 Use a stolen attestation token | token bound to the signing kid (§7.3, `att_unbound`); enrolment needs proof of possession (`pop`, §9.2) | a stolen token **and** signer = A1 violated |
| S4 Enrol a fake identity | attestation plugin + `t` admin signatures + pop (§9.2, §9.4) | a colluding threshold of admins |
| S5 Pose as the bus to a signer, or lie in a response | responses are untrusted by rule (§7.5): the signer trusts signatures, chains and inclusion proofs only, and never lowers its own record on a response (§8.7); deployment TLS/mTLS for the wire | a MITM or the bus can withhold (D-class) but cannot forge chain or registry state the signer will accept |
| S6 Pose as a witness or checkpoint signer | pinned witness and checkpoint public keys in the verifier (§10.3–10.4) | key pinning is a deployment duty |
| S7 Cross-bus replay | the bus id in every domain string and checkpoint origin (§4, §10.3) | none |
| S8 **KEM-key substitution**: the bus answers `registry_get` with its own KEM key for B, opens and re-seals every message (review #1 H1) | `registry_get` returns signed entries and inclusion proofs, never materialised state; the signer verifies every entry against the pinned admin bootstrap, keeps a monotonic view and seals only to a verified key (§7.1, §9.6) | a provisional (not yet checkpointed) rotation is authentic by signature but could be hidden from the log; the signer re-checks it at the next checkpoint (`registry_unexpected`) |
| S9 **Pre-signed or backdated envelopes** submitted after a revocation, by a colluder or the bus (H3) | envelope `ts` bounded at `send` (§7.4); the submitter must be the sender (`caller_mismatch`); receivers demand an inclusion proof under a checkpoint older than the status change for any retired or revoked kid (§9.3) | none: a forgery under a dead key can be accepted by nobody |

### Tampering
| threat | control | residual |
|---|---|---|
| T1 Alter a body in transit or at rest | `bh` and `blen` in the signed header (§5.2); AEAD tag; slot `aad` (§6.2) | none |
| T2 Alter a header | the signature; `protected` bytes verified as received (§4) | none |
| T3 Insert, remove, reorder steps | `step`, `psh` chain, per-sender `seq`, atomic checks (§8.2) | none for a verifier holding the envelopes |
| T4 Move a ciphertext to another slot or txn | `aad = [txn, step, seq, snd, rcp]` (§6.2) plus `bh` | none |
| T5 Rewrite ledger history (operator) | hash-linked entries, RFC 6962 tree, checkpoints signed by a key outside the bus and cosigned by an independent witness; verifiers use pinned keys (§10) | history **before the first witnessed checkpoint** is unprotected; the window between checkpoints (default 5 min) is the operator's rewrite window and is detectable at the next consistency proof |
| T6 Tamper with registry state in the store | the materialised state is a cache of the signed entry log; disagreement → `registry_tamper` (§9.1); entries are ledgered | an operator who deletes *both* log and ledger entries is caught by the witness consistency proof |
| T7 Re-enable a revoked key by restoring a backup | the registry log is authoritative and ledgered (§9.1, §9.3); the bus judges validity at the envelope's `ts`, which it accepts only within ±60 s of its clock (§7.4); a receiver accepts a revoked kid only with an inclusion proof older than the revocation (§9.3); signers hold their own monotonic view of the chain (§9.6) | a rollback of the whole store before the revocation is caught by checkpoint consistency and by every signer's `registry_regressed` |
| T8 A malicious hook rewrites a verdict or label | hooks return verdicts; the core applies them; labels are ledgered with the hook id (§10.1 `labels`) | a hook granted write capability to a store can damage that store: grant none (§5) |
| T9 **Re-wrap a valid signature** (non-canonical COSE wrapper) so the same step has two valid `msg_id`s/`psh`s and parties see different chains (H5) | strict decoding of the whole object, re-encode and compare (§2); a fixed Ed25519 verification rule with edge-case vectors so no two verifiers split (§4) | none |

### Repudiation
| threat | control | residual |
|---|---|---|
| R1 "I never sent that" | the signature plus ledger inclusion proof against a witnessed checkpoint | none; signatures are deliberately **not** deniable |
| R2 "The bus never delivered it" | `deliver`, `ack`, `lease_expired`, `dead` ledger events with `msg_id` | the operator can fail to write; the sender's `send` entry proves submission, and a missing `deliver` within SLA is itself the evidence |
| R3 "That policy was never in force" | policies are threshold-signed registry entries, ledgered with time (§9.5) | none |
| R4 An auditor cannot verify without plaintext | content-free entries with `bh`; inclusion and consistency proofs (§10.2) | none |
| R5 **The bus fabricates an agent's action** (an ack, a subscription, a check-in) in the trail (M1) | request-caused entries carry SHA-256 of the signed request in `ref`, and the request is kept in the request store, so the auditor verifies the agent's own signature (§10.1) | the bus can omit an action, never invent one |
| R6 **A dropped transaction is invisible** to the recipient (M8) | optional recipient-signed receipts as a chain step (`rcpt`, §8.8); the sender surfaces `undelivered` by the deadline | off by default; the sender must ask |

### Information disclosure
| threat | control | residual |
|---|---|---|
| I1 The bus reads message plaintext | HPKE sealing to the recipient's KEM key, done in the signer (§6) | signed-only topics (§12.2) are plaintext by design and policy-marked `inspectable` only where intended |
| I2 Harvest now, decrypt later | X-Wing: X25519 + ML-KEM-768 (§6.1); secure if either holds | Ed25519 signatures are not PQ: a future quantum adversary could *forge* new signatures, not read old plaintext; the ML-DSA hybrid is on the roadmap and `alg` agility exists |
| I3 A stolen KEM key opens past messages | version 1 has no forward secrecy (§6.3): mitigated by weekly KEM rotation and short payload retention; version 2 ratchet | **accepted residual for v1**, stated in the docs |
| I4 Metadata leaks (who, to whom, when, sizes) | not hidden (non-goal); the console is operator-authenticated; `task_class` is an enum, never free text (§11); `ref` values are bounded | metadata is personal data under GDPR |
| I5 Keys or plaintext in ledger, logs, errors | entries have no content fields (§10.1); error details name fields and codes, never values; the signer runs content rules before sealing | a client hook can still leak locally; client-hook capabilities are the deployment's |
| I6 Backups expose keys | signers never store keys in the bus or its stores; ratchet state (v2) stays in the signer; the signer's own disk is the deployment's to encrypt | |
| I7 The payload store outlives the need | per-class retention; crypto-shredding (destroying message keys, which only endpoints hold); precedence legal hold > escrow > shred > TTL | escrow (optional, per class, visible per message) defeats shredding for that class by design |
| I8 An audited topic's auditor key is read by someone who should not hold it | one auditor KEM key **per topic**, minted at creation and immutable (§12.4); its private half exists only as a blob sealed to the auditor master key, in a mutable store the bus cannot read; `topic_key_get` is auditors-only | a **topic** key opens that one topic's whole history — there is no forward secrecy (§6.3) to bound it. The **deployment auditor seed** (§6.4) has the same shape at a larger reach: it opens every inbox and unaudited-topic body under its `akid`. It exists in plaintext only in the one-shot minting process and, for one open, in the console proxy's memory; rotation plus `audit_key_shred` bounds it. **Not built in this release:** `audit_mode` `accept` and `required` and the `audit_key_*` ops refuse (protocol §6.4), so no deployment auditor seed is in use and its half of this row does not yet apply; neither does `audit_key_shred` as its bound |
| I9 The auditor **master** key is compromised | minted in-cluster, private half only in the console's Secret, used solely to unwrap topic keys and the deployment auditor key in the proxy; never on an agent, never an enrolled identity | **the worst single-key exposure in the design**: it opens every audited topic whose wrapped key still exists, past and future, and there is no retroactive revocation — destroying the wrapped keys (`topic_key_shred`, `audit_key_shred`) is the only control. **Since D83 (not built in this release, protocol §6.4) it also opens every inbox message and every unaudited sealed topic body sealed under a deployment auditor key whose blob still exists** — all sealed traffic, bounded only by payload retention and by shredding rotated `akid`s. Accepted deliberately as the price of operator auditing (D76, D78, D83). **In development mode the Secret holding it is unencrypted in etcd** — accepted by the operator (D82), so on such a deployment this row's mitigation is "only the operator can read etcd", not key storage; etcd encryption is a prerequisite for production and for regulated deployments |
| I10 Auditing is turned on and nobody can tell | `audited` is in the topic's owner-signed registry entry, so turning it on is a ledgered act; `tpc.aud` marks **every** publish inside the signed header, so a member sees per message that this message is readable by an auditor and which key it names | a member must choose to look; a topic's audited flag cannot change after creation, so there is no silent switch to notice |
| I11 Audit coverage is assumed rather than enforced | **not built in this release**: only `audit_mode = off` runs (protocol §6.4), so no coverage is enforced yet. As designed, since D83, in `audit_mode = required`, every sealed body carries exactly one auditor wrap and the signed mark (§6.4); the bus enforces the wrap set from public data, and every recipient re-creates the auditor wrap from the message seed and refuses a message whose wrap differs (`audit_wrap_invalid`) | in `off` and `accept` the old unaudited form still routes; bodies sealed before the cut-over stay unreadable for ever; a colluding sender and recipient can super-encrypt inside the plaintext, so audit proves what was sent, not that it was legible |
| I12 A publisher shows the auditor one plaintext and the members another | impossible by construction: every reader decapsulates the same message key and opens the same ciphertext (§12.3, D77) | a publisher can still publish a *lie*, and a sender and recipient who collude can super-encrypt inside the plaintext; auditing proves what was sent, never that it was true or legible. The ciphertext is the same for every reader, and the auditor's **wrap** is checked by every recipient (§6.4) |
| I13 A publisher quietly drops a member's wrap, or the auditor's | the **bus** compares the wrap rkid set against the topic's current members plus its auditor and refuses the publish (`membership_mismatch`); `stale_membership` stops sealing to a removed member | a recipient cannot perform this check on its own copy, so it depends on an honest bus — the auditor's own wrap is also checked by the ledger reader, since a missing one means the message never routed |
| I14 The audit verifier (§6.5 E1) is compromised, or agents bypass the audit from inside their pods | *Not built in v0.1.0* (deployment audit is `off` only; this row is the design for when it is built): since D84, verification runs outside every agent pod: in `required` the verifier gates delivery and signs verdicts that are ledgered; the sidecar is pinned by digest and enforced at admission, and agents cannot read Secrets; NetworkPolicy isolates agents and covers node and LoadBalancer addresses; topics with their own key and mode changes are operator acts; checkpoints, the mode and the verdicts are witnessed off-cluster and counted there | the verifier holds the deployment auditor seed for its whole life, so its compromise reads all deployment-audited traffic until a rotation and shred; **before Y-a nothing inside the cluster binds a cluster-admin (E1–E3 included)**, and only the off-cluster check of E5 detects it (rewrite, suppression, a delivery without a verdict); `required` waits for Y-a unless the operator overrides by ADR; git, memory and external egress are side channels that are logged, not sealed |

### Denial of service
| threat | control | residual |
|---|---|---|
| D1 Freeze an honest identity by sending junk in its name | **only a cryptographic fork freezes** (§8.6); every other anomaly is a rejection with a counter; anomalies are counted against the *transport caller*, not the claimed sender | none |
| D1b **Lead an honest signer into a fork** (crash after a lost response, a lying `txn_state`, a lost journal; H4) | signer invariants (§8.7): write-ahead high-water mark before the signature is released, own record over the bus, abandon a transaction after journal loss, rotate only after the last send is checkpointed | a signer defect still freezes; that is intended |
| D8 **Ledger flood and framing**: unauthenticated garbage writes one `deny` entry each through the single ledger head and names the claimed sender (H6) | rate limit before signature verification; unauthenticated failures are counters plus one `deny_summary` entry per minute per code with `actor = unauthenticated` and the claimed name in `claimed` (§7.4, §10.1) | authenticated failures are individual entries, bounded by the caller's rate limit |
| D9 Nonce set lost (restart, flush, failover) reopens the replay window (M6) | one shared atomic nonce store; after a loss the bus refuses `ts < store_epoch + 60` with `store_warming` (§7.2) | up to 120 s of refusals after a loss |
| D2 Exhaust an inbox or topic | per-identity rate limits (hook pack), body ≤ 256 KiB, retention caps; `rate_limited` with `retry_after` | a malicious operator can drop anything (out of scope: detectable via R2) |
| D3 Steal a lease / starve a consumer | leases belong to the claimant; ack bound to `(msg_id, delivery)`; redelivery to the same identity only; failover only in shared queues after 3× lease and ledgered (§8.5) | |
| D4 Stall the fleet when the bus is down | clients degrade: journal locally, keep working, resync later (`client-api.md`); `store_unavailable` is retryable | |
| D5 Clock skew rejects everyone | ±60 s window; `stale_ts` is a counter, not a freeze; NTP is a deployment duty (A4) | |
| D6 Witness unreachable | checkpoints still sign; `checkpoint_age` alert; verification of new entries waits, old proofs stay valid | |
| D7 Nonce store growth | nonces expire at 2× window; a full store returns `store_unavailable`, never accepts a reuse | |

### Elevation of privilege
| threat | control | residual |
|---|---|---|
| E1 One admin changes keys, groups or policy alone | threshold `t` signatures on COSE_Sign entries; the admin set is itself threshold-governed (§9.4) | a colluding threshold |
| E2 Publish or subscribe without rights, including a wildcard (`#`, `*.*.x`) that matches group keys (H2) | ACL default deny for publishing **and** receiving; the subscribe ACL is evaluated per delivered key at publish time, so a pattern is a filter and never a right; filtered subscribers are not parties (§9.5, §12.2); most-specific precedence with vectors (M4) | |
| E3 A hook reaches stores, network or keys | WASI component sandbox; capabilities granted per hook in a threshold-signed policy entry; server hooks never see plaintext | capability grants are policy, so E1 applies |
| E4 A peer reads another's inbox, picks up another's subscription, or reads a transaction it is not in (M7) | pickup is the caller's own channel only (`not_holder`, ownership checked for public `sub_id`s); `txn_state` is parties-only (`not_party`); inbox entries never leave their recipient (§7.1, §8.5) | |
| E5 The bus operator acts as an identity | no private keys in the bus; registry entries need identity and admin signatures the operator lacks; the operator cannot submit a pre-signed envelope through the front door (`caller_mismatch`) nor fabricate an action in the trail (R5) | the operator can **withhold** and **drop**, not act |
| E7 **An admin threshold enrols a new key for X** and speaks as X (M5) | every entry for X except `enrol`, `recover`, `suspend`, `revoke`, `revoke_key` carries X's own signature; `recover` is a `security` event; X's signer watches its own chain and alarms on an entry it did not sign (§9.3, §9.6) | a colluding threshold can still `recover`; the event is loud, which is the most a threshold scheme offers |
| E6 Prompt injection through a message | the SDK returns bodies to the agent as fenced, untrusted data; the doorbell never shows message **bodies** — sender id and `kind` it does show, sanitised through the fence's `attr()` filter (`client-api.md` §2) | the agent's own prompt discipline |

## 4. Attack trees for the three headline guarantees

**G1 Impersonate X.** Need X's signing key (A1) **or** an admin threshold to enrol a new key
for X (E1) **or** a signature forgery (A5). Each path is a stated assumption, not a protocol
gap.

**G2 Hijack a transaction** (insert, alter, reorder a step unnoticed). Need a valid signature
on the forged step (G1) **and** the right `psh` **and** the bus to accept a second step for
the slot: §8.2 atomicity gives one winner; a second valid signature from the same key on a
different statement is a fork and freezes the key (§8.6), and §8.7 ensures an honest key
never produces one. A re-wrapped envelope is not a second statement (§2, T9). After the
fact, any party or auditor re-verifies the chain from the envelopes. A key stolen and used
after revocation is caught at the receiver without an inclusion proof (S9).

**G3 Read X's mail.** Need X's KEM decapsulation key (A1) **or** break both X25519 and
ML-KEM-768 (A5) **or** the message was on an `inspectable` signed-only topic (policy) **or**
make the sender seal to a key you hold: that needs a registry entry for X with X's own
signature and `t` admin signatures (E7), since the sender verifies the chain itself and
never a materialised key (S8).

## 5. Deployment assumptions (what the bus assumes of its host, and cannot do itself)

plasma-core is a general primitive (`protocol.md` §0.1). Findings about a particular host's
security conditions are recorded here as assumptions that deployment must meet, never as
protocol changes and never as blocks on the protocol's progress — **per operator ruling
2026-11-09, relayed by the project lead**. The bus exists to enforce the primitives that make
such conditions fixable: per-agent identity, key custody, a signed log. A row in this table is
therefore not a defect in the protocol; it is a duty owed to it by whoever runs the deployment.

| assumption | why | checklist item |
|---|---|---|
| Each agent has its own runtime identity: own service account, no shared admin, no `exec` or filesystem access to others' pods; signing and KEM seeds live only in the signer sidecar (or a KMS/HSM), never in a shared store | A1 and A6; without it any peer reads any key and the cryptography separates nobody. A deployment that shares admin credentials across agents does not meet this (H7); it is that deployment's condition to fix, not a protocol change | per-agent identity and seed custody verified before that deployment issues real keys |
| Admin and checkpoint keys are the operator's, held offline or in hardware, never on an agent pod | E1, E7, T5 | enrolment ceremony documented; no pod can sign a registry change alone |
| One shared, atomic nonce store for all bus replicas; durable where possible | S2, D9 | a replica with a private nonce set fails the conformance harness |
| TLS or mTLS between signer and bus | S5, metadata on the wire | mesh or TLS termination; the protocol is secure without it but the network attacker gains D-class powers |
| Time sync (NTP) | A4 | |
| Pin witness and checkpoint keys in verifiers; run at least one verifier outside the operator's control | T5, S6 | a canary identity with planted bad entries must always verify red |
| Store durability and backup, with the registry log authoritative | T7, D4 | restore never re-enables revoked keys |
| Key custody for the checkpoint key and admin keys (hardware-bound) | E1, T5 | enrolment ceremony and break-glass documented |
| Hook capability review | E3, T8 | hooks get no network, no stores, unless a signed policy grants it |
| Console authentication | I4 | operator-only |
| Payload retention and legal-hold configuration | I7 | precedence documented |
| Chaos and observability | D-class | counters, alerts on freeze and checkpoint age, chaos suite before traffic |

**Host compromise is out of scope.** If an attacker controls an agent's host or signer, they
are that agent, and every guarantee about that agent's messages from that moment on is void.
Past messages stay protected only as far as I3 allows.

## 6. The v8 review findings, mapped

| v8 # | finding | where it lands |
|---|---|---|
| 1 | least privilege before traffic | §5 duty 1; A6 |
| 2 | signer sidecar holds keys, runs content rules, journals, checks in | A1; `client-api.md`; I5, I6 |
| 3 | at-least-once delivery, exactly-once processing; lease ~30 min; same identity only; dead-letter; `inbox_summary` | §8.5; D3; `client-api.md` |
| 4 | no DoS freeze; identity freezes only on a fork; seq gap = resync; nonces ≥ 2× window | §8.3, §8.6, §7.2; D1 |
| 5 | threshold registry admin; ceremony; break-glass; ledgered changes | §9.4; E1; §5 duty 6 |
| 6 | doorbell without keystroke injection; fenced payloads | `client-api.md`; E6 |
| 7 | check-ins from the signer; idle ≠ lost; a named evaluator | §11 |
| 8 | ops-visible header, private body | §5 (header is signed cleartext; body sealed) |
| 9 | identity at the application layer: envelope signature + bound token | §4, §7.3; S3 |
| 10 | durability: documented single points, AOF, authoritative registry | T7; §5 duty 5 |
| 11 | bus down ⇒ agents keep working | D4; `client-api.md` |
| 12 | witnessed checkpoints, pinned keys, independent verifier, canary | §10.4; T5, S6; §5 duty 4 |
| 13 | counters and chaos | §15 (every code is a counter); §5 duty 10 |
| 14 | metadata privacy: operator console, class not free text, no bodies shown | I4 |
| 15 | console design (Needs you / Stuck / Security) | out of protocol scope; `docs/policy-and-hooks.md` |
| 16 | storage caveats (Kafka ledger-only, SigV4, retention precedence, escrow visible) | I7; `client-api.md` store notes; §12.2 retention |
| 17 | group keys sealed by the sender; re-key on removal; rate-limited re-handshake | version 2 (`enc.suite` agility, §6.3); carried forward |
| 18 | spec housekeeping | this document and `protocol.md` supersede the earlier bus specs |

## 6b. Review #1 (the security reviewer, R0), mapped

| # | finding | where it lands |
|---|---|---|
| H1 | KEM-key substitution through unsigned `registry_get` | S8; §7.1, §9.6 |
| H2 | wildcard subscribe bypasses group privacy and makes outsiders parties | E2; §9.5, §12.2 |
| H3 | pre-signed and backdated envelopes outlive revocation | S9; §7.4 step 7, `caller_mismatch`, §9.3 validity at receipt |
| H4 | an honest agent can be led into a fork | D1b; §8.7 |
| H5 | malleable `msg_id`/`psh`; Ed25519 verification variant unspecified | T9; §2 strict decoding, §4 rule, §14 edge vectors |
| H6 | ledger flood through the single head; framing the claimed sender | D8; §7.4, §10.1 `deny_summary`, `claimed` |
| H7 | A6 may be false in a given deployment | a deployment assumption (§5), not a protocol change: each deployment checks it |
| M1 | the bus can fabricate agent actions in the trail | R5; §10.1 request store |
| M2 | ack is ambiguous across channels | §7.1, §8.5 `ack(channel, msg_id, delivery)` |
| M3 | fork definition too narrow | §8.4, §8.6 (any field but `nonce`, `ts`) |
| M4 | ACL precedence unspecified | §9.5 most-specific, ties must all grant; `topics/acl.json` |
| M5 | key hygiene: `rotate_kem` too heavy, no self-suspend, no self-monitoring, admin keys on pods | §9.3, §9.6, E7; §5 duty |
| M6 | nonce store loss reopens the replay window | D9; §7.2 `store_warming` |
| M7 | unauthenticated reads (`txn_state`, `pickup sub:`); which responses are trusted | E4; §7.1, §7.5 |
| M8 | drops are undetectable | R6; §8.8 receipts |
| L1–L5 | header metadata visibility; bus id charset; COSE_Sign header rule; `unknown_rkid`; `dead_after` vs `deadline` | §5.1, §1, §4, §6.2, §8.5 |

## 7. Residual risks, stated

1. **Version 1 has no forward secrecy** for sealed messages (I3). Rotation and retention
   bound the exposure; the ratchet is version 2.
2. **Signatures are classical.** A quantum adversary can later forge, not read. The ledger's
   long-lived trust rests on witnessed checkpoints whose keys move to SLH-DSA; envelopes move
   to the Ed25519 + ML-DSA-65 hybrid. Both are scheduled before the NIST 2030 deprecation.
3. **The checkpoint cadence is a rewrite window** (T5). Shorter cadence costs witness traffic;
   5 minutes is the default and a deployment knob.
4. **The bus can always withhold.** Detectable through the ledger (R2) and presence (§11), not
   preventable.
5. **A2 is partially trusted for availability and for the `labels` hooks add.** Labels are
   advisory metadata, never evidence.
6. **The `single-box` profile runs with `att = none`**, so a stolen signing key is the whole
   identity there. Every other profile adds a runtime-bound token, and none of it matters
   while the deployment assumptions of §5 are unmet.
7. **A provisional registry entry** (signed, not yet checkpointed) is trusted for up to one
   checkpoint interval on its signatures alone; a bus that shows it to one party and hides
   it from the log is caught at the next checkpoint, not before.
8. **`deny_summary` trades per-failure forensics for a flood-proof ledger.** Per-caller
   counters keep the detail; the ledger keeps one line per minute per code.
