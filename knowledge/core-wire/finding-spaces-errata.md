---
date: 2026-11-14
type: finding
tags: [finding, core-wire]
status: shelved
topic: core-wire
related: [docs/spaces-spec.md]
code: []
---

# Spaces v0 errata

> **Status: SHELVED.** The roadmap shelves the spaces work. These rulings stand, and the next
> v0.x fold takes them in when the work resumes.

v0 is FROZEN at draft 18. An erratum corrects text that is wrong or in conflict. It
does not change a rule, and changes to a rule go to v0.1. The architect rules
each erratum, and the next v0.x fold takes it into the text.

## Erratum 1: §6 R6.1 cites the audit ceremony

R6.1 describes the audit master key as the security reviewer's design, but cites no
ceremony text. It now cites the internal ceremony text (not published), which v0.1 also
takes. Two points apply to v0:
- a space record's field 12 (`audit_master`) must equal the kid of the LIVE `audit-reader`
  master in the registry, else `bad_record`;
- the op set of `audit-reader` is limited to the audit read path, and every other op answers
  `acl_denied`.

The re-key (a `space_change` by `audit-reader` on fields 12 and 13) stays v0.1, as the freeze
line says.

## Erratum 2: the default of `notice` for a topic

§2 field 9 says `parties` is the default. §4 ("Who gets one") says `subscribers` is "the
default for a topic". These conflict.

RULED: §4 holds for the class `topic`, and §2 field 9 holds for every other class. The v0.x
fold will make §2 field 9 read: "`parties` (default; for a topic, `subscribers`), `subscribers`
or `none` (§4)". The reasons:
- §2 rule 3 already ties `*` (which only topics hold widely) to `subscribers` or `none`;
- a wide topic that woke every reader by default is the cost §5.10 F5 rules out.

Until the fold, a topic record states `notice` explicitly. Stage 1's topic `qa` states
`parties` (the internal stage 1 plan, §3), so stage 1 does not depend on either reading.

## Erratum 3: the topic class's witness setting (§2 field 5, §7.6)

§2 field 5 says the record repeats "the class's witness setting", and §7.6 states the
setting for a conversation (`none`). v0 states none for a topic.

RULED (K2 review, 2026-11-14): a topic's witness setting is `none` in v0, the same as a
conversation's. A topic's writes are already ledgered one by one and checked by the
verifier, and v0 defines no witness. A `required` setting, for any class, comes with the
witness design in v0.1 and is a rule change, not an erratum.

## Erratum 4: how the wrapped audit seed reaches the bus (§2 rule 5, R6.1)

§2 rule 5 and R6.1 say the bus stores the wrapped seed and that field 13 is its SHA-256,
but `create` takes only "the record of §2". There is no path for the seed.

RULED (K4 design, 2026-11-14): the `create` body is the record plus one top-level key,
`audit_seed`, holding the hex of the deterministic CBOR `[enc_a, ct_a]` (the protocol §12.4
wrap). It is at most 2 KiB. It is required exactly when the record is sealed and refused
when the record is unsealed. The bus checks SHA-256(bytes) against field 13 and answers
`bad_record` if they differ. The seed is stripped before the record is stored, so the
`space_create` entry holds the record only. The seed is stored durably in the same write
as the space; if that write fails, no space exists (`store_unavailable`).

## Erratum 5: the `audit_read` entry's keys (§5.5, §7.3)

§7.3 names the `audit_read` entry's contents. §5.5 neither lists `audit_read` among the
space kinds nor pins its integer keys.

RULED (K4 design, 2026-11-14): `audit_read` is a space kind. Its field 19 keys, in §7.3's
order, are:
1 space (32 bytes), 2 reader (text), 3 act (`key` | `read`),
4 range (`[since, upto]` for read, `[seq, seq]` for get, null for key and list),
5 served_hash (32 bytes: SHA-256 of the answer bytes served),
6 head (uint, recorded and never checked), 7 reason (text, 1..=256 bytes),
8 req_hash (32 bytes), 9 time (int).
The outcome is `ok`. The entry is durable before the answer leaves; if the write fails,
nothing is served (`store_unavailable`).

## Erratum 6: outcome is field 14 (§5.5; F-204)

§5.5 says a space kind's "outcome (field 15) is `ok`". In the ledger entry map (security
architecture §6.1, as built) field 14 is `outcome` and field 15 is `labels`.

RULED (2026-11-14): read "outcome (field 14)" in §5.5 and wherever v0 gives outcome field 15.
Nothing else changes: a space kind's outcome is `ok`, and its labels stay labels (field 15),
never keys of field 19.

## Erratum 7: `options_other` has an outcome, and a refusal is never one (R5.2, C-N10; F-111)

R5.2 says `options_other` "has no outcome field". §5.5 says every space kind records what
landed, with outcome `ok`, and that a refusal stays a folded `call` entry; §7.3 agrees.
C-N10 says a refused one "is recorded too", which contradicts both. The text is the security
reviewer's, with the field number corrected by erratum 6.

RULED (2026-11-14):
- R5.2: replace "Its fields are those of §7.3: who asked, about whom, the space. It has no
  outcome field, because the entry exists only when an answer was decided; the answer
  itself is not stored and is a function of the records at the entry's own ledger index."
  with: "Its fields are those of §7.3: who asked (field 6, the actor), about whom and the
  space (field 19). Like every space kind (§5.5), its outcome (field 14) is `ok`: the entry
  exists only when an answer was decided. Field 19 has no outcome key. A refused `options`
  about another identity (`limit`, or a caller outside `inspectors`) is never an
  `options_other` entry; it is a folded `call` refusal like any other (§5.5, §7.3). The
  answer itself is not stored; it is a function of the records at the entry's own ledger
  index."
- §5.5 pins `options_other`'s field 19 keys: 1 `space` (32 bytes); 2 `subject` (the
  identity name, text). The asker is field 6 and is not repeated.
- C-N10: replace "(asker, subject, space, outcome), and that a refused one (`limit`, not an
  inspector) is recorded too" with "(asker = field 6; subject and space = field 19; outcome
  field 14 always `ok`), and that a refused one (`limit`, not an inspector) is recorded as a
  folded `call` refusal, not as `options_other`".
- A-G15 and C-G11 already match, so they do not change.

## Erratum 8: R-G11's `mark` with `lane` = `ask` cells (F-114)

Draft 13a already gives `not_found` in both `mark` rows for another asker's `aseq`.
R-G11 does not test it.

RULED (2026-11-14): R-G11, after the sentence ending "(`mark`, `leave`)", insert:
"It has the `mark` with `lane` = `ask` rows: with `ask` and no `read`, allowed, and it moves
only the caller's lane cursor; with `read` and no `ask`, refused as the R3.2 block says;
under a squire name, refused (R2.5); with an `aseq` of another asker's ask, `not_found`,
byte-identical to the answer for an `aseq` that does not exist. The last is a sequence on
one space: asker A asks; B, with `ask`, marks A's `aseq` and gets `not_found`; then A's
lane cursor and B's lane cursor are both unchanged, and B learns nothing that tells A's ask
from no ask."
The sequence case needs a store. It is QA's (T-SP-1), and the step from args to
need is the caller's, as in F-143. This tests an existing rule and adds none.

## Erratum 9: `space_create` and `role_change` field 19 keys; the registry pair (§5.5, R2.2; F-203)

§5.5 makes `space_create` a space kind whose field 19 "holds the whole record and the
caller", but pins no keys. R2.2 says a role record's ledger entry MUST name the role, the
members added and removed, and the signers, one entry per change, and §5.9 answers "yes".
§5.5 leaves the form PROPOSED. K4 as built writes neither: a create leaves a folded-style
`call` entry, and a role record leaves only `registry` (found in review). That is a gap
in the build against v0. This erratum pins the keys and adds no rule.

RULED (2026-11-14):
1. **`space_create`, field 19:** 1 `space` (32 bytes, the space id the `space` row holds;
   for a `create`, the request hash); 2 `record` (the §2 record as stored: the
   deterministic CBOR map with §2's TEXT names as keys (rev 2: see below), `audit_seed`
   stripped (erratum 4), the DECODED map and never the signed request bytes); 3 `entry` (32 bytes
   or null: the registry entry hash when the space was made by registry op `space`, null
   for a `create`). The caller is field 6 and is not repeated (as in erratum 7). Field 12
   is null (§5.5). The outcome is `ok`.
2. **One entry per create.** For a `create`, the `space_create` entry REPLACES the `call`
   entry. The space row's ledger index names it. A refused create stays a folded `call`
   refusal.
3. **The registry pair** (the PROPOSED form of §5.5, now RULED for both kinds): a registry
   write that makes a space (op `space`) or changes a role (op `group`) writes its
   `registry` entry and then its `space_create` or `role_change` entry, in one transaction
   and at neighbouring indexes (`registry` at i, the space kind at i+1). Key 3 or key 6
   equals the `registry` entry's field 16. Neither is written without the other. R-G12
   counts the kind `role_change` only.
4. **`role_change`, field 19:** 1 `role` (text, `group:<name>`); 2 `added` (array of
   identity names, strictly ascending, may be empty); 3 `removed` (the same); 4 `signers`
   (array of key ids, 16 bytes each, strictly ascending bytewise: the kids whose
   signatures the registry entry carries); 5 `read_only` (bool, the record's flag after the
   change, always present); 6 `entry` (32 bytes, the registry entry hash). The actor is
   field 6. A group's first record has every member in `added`. A retirement (no members)
   has every former member in `removed`. A record that changes nothing is refused (R2.2)
   and writes neither entry.
5. **Stage 1:** both kinds are written in stage 1 (A by op `space`; `qa` and `agents` by
   op `group`). Vectors: rows in `spec/vectors/space/ledger.json` with positive and
   negative cases for both, and the verifier pins both from this text. R-G12 itself is not a stage 1 gate.

RULED rev 2 (2026-11-14, review questions on items 1 and 3):
6. **Key 2 is keyed by §2's TEXT names**, not integers. Item 1's "integer field numbers"
   could not be built: §2 row 10 is two names (`nonce`, `time`), and the record the registry
   already carries (op `space` body) is deterministic CBOR with text keys. So key 2 is that
   same encoding, and a registry-made space's key 2 equals its registry body byte for byte.
   The key set is closed: the 14 names `v`, `class`, `name`, `parties`, `auditor`, `sealed`,
   `retention`, `indexer`, `notice`, `nonce`, `time`, `audit_pk`, `audit_master`,
   `audit_seed_hash`. `v` (= 0), `class`, `parties` and `auditor` are required. An absent
   field stays absent, never null. Values are as the record writes them (hex stays text).
   `audit_seed`, an unknown name, a name twice, an integer key, a float or a map out of
   deterministic order is `bad`. There is ONE encoding of the record; no integer form exists.
7. **The pair is one store transaction.** The ledger store gets a required two-entry
   append, done in one transaction by every backend. It has no default, so no backend can
   be non-atomic by accident. Two single appends do not meet item 3.
8. **A registry-made topic's row names the space kind at i+1**, as a create's row names its
   `space_create` (item 2). Key 1 is the topic id (its first registry entry hash) and key 3
   is that same hash.
9. **What "makes" means.** `space_create` is written once per space: for op `space`, only
   for a subject with no live record. A later op `space` that changes the record writes
   `registry` only in v0. `role_change` is written for every op `group` that changes the
   members or `read_only`. Signers are the kids of the signatures the verified registry
   entry carries, sorted bytewise.
10. **Out of scope here; open before live, not a stage 1 gate.** The registry store's write
    and the ledger append are not one transaction today (a failure between them leaves a
    registry record with no ledger entry). That predates F-203 and goes to QA as its
    own finding. Likewise, a reader cannot see a registry op with no space kind after it,
    because the 18-field registry entry does not name its op. Closing that changes the
    registry entry, so it is v0.1. For stage 1, the builder hands QA the registry indexes
    S1 writes, and a create's lack of an `ok` `call` entry is checked by hand (V0.4).

## Erratum 10: a restore's lost head and its recall index rows; 10.4's index source; 10.7's note (F-112)

Text by the builder. It was checked against the frozen text, which already has `mid` on the `lost` row,
the `space_lost` rows in the `restore` transaction, and `source`, `m` and `approver`, so none
of those is repeated. §8.2 already deletes a lost head's index rows; 7.8 and 5.2 did not
say so.

RULED (2026-11-14):
1. §7.8 step 4, append: "In the same transaction, the restore deletes that memory's recall
   index rows (the three `DROP` statements of §8.2: the `vec`, `term` and `term_len` rows
   of each (space, `seq`) of a version of that `mid` the backup holds). If this is not
   done, nothing wrong is served (recall joins every index row to the current head), but
   the rows stay stored until the next write or shred of that memory. So it is a MUST for
   storage, not for correctness."
2. §5.2, the `space_lost` row: "which also deletes the `space_memory` row whose key has
   that `mid`" becomes "…and that memory's recall index rows (7.8 step 4)".
3. A-G6, expected column, add: "after a restore with one lost head, no `vec`, `term` or
   `term_len` row for that `mid` remains."
4. §10.4 bullet 4: "the index the operator reads from the console's last record" becomes
   "an index taken from outside both the store's volume and the mirror's volume: a console
   record kept on either volume rolls back with it and does not count; the `restore`
   entry's `source` names where the index came from (7.3)" (QA's ruling (a)).
5. §10.7: the draft 8 editor's note ("the builder replaces it with their own text") becomes: "Way A
   is chosen in writing, and the path to live's embedder is given, each with its conditions
   (§12 items 14.1 and 14.2). Its cluster side is the deployment's store-resilience spec (internal),
   whose rev 2 puts QA's review items W1 to W6 in their places. They stay OPEN until
   QA re-reads rev 2. Way A does not run before that." §12's sentence on way A takes
   the same pointer.

## Erratum 11: where the mirror lives (§10.4, rev 2)

The frozen text asks 10.4 to place the durable deployment that §7.8 depends on. The builder's
rev 2 places it. It replaces §10.4's five bullets:

- The mirror MUST exist before any restore is called tested. Where it lives: the signer
  runs as a workload of its own, Deployment `signer` in `ns-shadow-a`, with 1 replica,
  `strategy: Recreate`, the image pinned by digest, no service-account token, non-root, a
  read-only root, all capabilities dropped. Its state directory is on a volume of its own:
  PVC `signer-mirror`, 1 Gi, RWO, a replicated storage class, 2 replicas, no backup label. Every
  object carries the shadow and spike labels. Its NetworkPolicy is default-deny:
  no ingress; egress only to the shadow bus Service on its port, plus DNS. The signer
  mounts only `signer-mirror` and never the store's volume, and the store never mounts
  `signer-mirror`. The plan check reads both renders and refuses any pod that mounts both
  claims; T-A120-MOUNTS holds the same on what is installed. The cluster side is the
  deployment's store-resilience spec (internal), §2.2.
- "Other storage" in v0 means another volume, with its own replicas, restored and rolled
  back independently of the store's. That covers the case §7.8 is about: the store rolled
  back, the mirror not. It does NOT cover losing the cluster's storage as a whole, because
  both volumes are on the same disks. PROPOSED for live at the switch, and the operator's
  to decide (it adds a volume to the backups): the mirror in a backup group of its
  own.
- The mirror is content-free (it holds ledger entries only) and holds no key that signs
  for the bus. In shadow it is disposable: `remove` deletes it together with the shadow
  signer's state. A live mirror is not v0's.
- Rolling back the MIRROR is the dangerous direction, because the replay would then stop
  early and call itself complete. MUST: the restore compares the mirror's last index with
  an index taken from outside both volumes. That is the newest counter-signed checkpoint
  it can fetch from the witness; where the witness is `none`, it is an index the operator
  reads from a console record that is not on the store's volume or the mirror's volume (a
  record on either rolls back with it and does not count). A mirror behind that index
  stops the restore. The `restore` entry records the index as `m` and where it came from
  as `source` (7.3). With `source` `none`, the restore needs the operator's explicit yes
  at the time (`approver`), and the space's log reads "restored, not checked" for good,
  never green (7.8 step 5).
- Open for W1 to W6: see erratum 10 item 5. They gate way A, not the mirror.

This places what v0 already requires and adds no rule. Nothing is applied by it: the
shadow deployment is the builder's, spec first.

## Erratum 12: Q-G12's refusal cases name the existence oracle (F-152)

The security reviewer accepted F-152 against the frozen text (draft 18: the §3 info row, the §6 rights
row, §8.3, Q-G12, C-N12) and asked for two tighter gate cases. They add no rule; they make
Q-G12 test what §6 already says (a non-party learns nothing, the same bytes as a space that
does not exist).

RULED (2026-11-14):
1. In Q-G12, the case "any other identity that is not a party is refused" also requires
   **the same bytes as for a space that does not exist**, so the test proves there is no
   existence oracle.
2. Q-G12 gains a case: the bus auditor identity asking `info` on a space id that does not
   exist gets a **refusal**, with the same code as any other caller, never an empty index
   object. So an empty index part always means "exists, nothing unindexed".

## Erratum 13: who makes the shadow throwaway master

R6.1's custody bullet says "Shadow uses a throwaway master that the operator makes." That
conflicts with the later ruling in the internal stage 1 plan (rev 2, §2): the
throwaway master is `audit-reader`'s own enrolled KEM key, made in the S1 ceremony, and **no
operator key is involved**. The spec sentence is stale, so it is corrected and no rule changes.

RULED (2026-11-15): R6.1 reads "Shadow uses a throwaway master, `audit-reader`'s own KEM key,
made in the S1 ceremony with no operator key; it is destroyed at stage 1 takedown (S6)." Live
custody is unchanged: the operator alone holds the live master, off the cluster.

## Erratum 14: the inbox 7-day boundary (F-107 cases)

§1 ("stops counting 7 days after its last version"), §5.2 ("whose `t` is older than 7 days"),
§6 R3.1 and R3.3 do not say whether an ask whose last version is exactly 7 days old still
counts. The F-107 cases step around it with plus or minus 1 s. The handler line is the most
exact of the four, so the others follow it. No rule changes.

RULED (2026-11-15): an ask stops counting when `now - t > 604800` s (strictly **older than**
7 days). An ask exactly 7 days old (`now - t = 604800`) **still counts**. `t` is the bus's own
time for the ask's last version, and `now` is the bus's own clock, read once before the ledger head (§5.2, 5.4). The
F-107 cases gain the exact-boundary case: at `t + 604800` it counts, at `t + 604801` it does not.

## Erratum 15: which record repairs an ownerless space (R2.4)

R2.4 says "for a topic, a queue or an inbox the admin threshold repairs it with one record"
but does not name the kind of record. The console and the S1 handler need the kinds so they
can show the repair and test it. The security reviewer gave the console engineer a provisional reading, and it is ruled
here. No rule changes: each kind below is a record the admin threshold can already write.

RULED (2026-11-15): an ownerless topic, queue or inbox is repaired by exactly one accepted
record that makes at least one of its `write` grants resolve to a live identity again. That
record is one of:
1. **a new version of the space record** whose `write` grants name a live identity, directly
   or through a role with a live member;
2. **a new version of a `group` record** that adds a live member to a role that a `write`
   grant of the space names;
3. **a `reactivate` or `recover` that makes live again an identity** that a `write` grant
   names, directly or through a role. A suspended identity is made live by either one (a
   `recover` also sets the status to active). A **frozen** identity counts as not live (it is
   refused every request, `identity_frozen`), and only a `recover` makes it live: the bus
   sets `frozen` on a fork (§8 of the protocol), and a `reactivate` does not lift it.

A `revoke` is never repaired: a revoked identity stays revoked, and only kinds 1 and 2 can
repair a space whose last writer was revoked. Enrolling a new identity repairs nothing until
a record of kind 1 or 2 names it: a record can name only an identity that is already in the
registry (§2 rule 3), so a brand-new identity is never already named. If an identity that a
`write` grant already names becomes live by any other accepted registry record, that is kind 3
in substance, and the console follows the live check (the console engineer's question, RULED 2026-11-15). In
every case the console shows what the bus's live check answers, computed from verified chains;
the bus never latches the state. A record that leaves every `write` grant resolving to no
live identity is not a repair, and the space stays ownerless.

The console derives ownerless **only from verified chains**: the space record chain, and the
`group` and identity chains it names, each verified from the pinned bootstrap (R9). A record
that has not verified neither starts nor ends the state. `frozen` is the bus's own state, not a
registry entry: the console reads it from the ledger `security` (fork) entries, and reads its
end from the verified `recover`. When a space leaves the state, the
console shows the repairing entry (its kind and entry hash) beside the ledger entry that
recorded the space becoming ownerless (§7.3).

**Conversations (RULED 2026-11-15, the console engineer's question).** "Closed for good" in R2.4 means the
case that can never be undone, reading (a): every party that holds `write` has left or has
been revoked. Ownerless itself is computed live for a conversation as for any space (R2.4: an
identity that is not live counts as absent), so the bus's live answer is correct and nothing
latches; there is no core finding. While at least one `write` party is only suspended or
frozen, the conversation is ownerless but not closed. Kinds 1 and 2 cannot repair it, because
its parties are fixed identities (§2 field 4, R4.3). Kind 3 can: a `reactivate` lifts a
suspend, and only a `recover` lifts frozen. A suspend is a pause (§9.6), so it never closes a
conversation for good. The console shows two states, each derived from verified chains only:
**ownerless (repairable)**, which names the suspended or frozen parties, and **closed for
good**, where every `write` party has left or is revoked. A party that has left is no longer a
party and cannot be brought back by any record.

## Erratum 16: §9.5 compares bodies by `body_hash`, which is salted (console)

§9.5 says a body brought back is named by "same body hash", and that a difference with nothing
in it "shows that the two `body_hash` values are equal". But `body_hash` is
`SHA-256(salt ‖ body)` (§7.2 table), and the salt belongs to each version (§1 "The salt"). Two
versions with the same bytes therefore have equal hashes only if the writer reused a salt. The
text conflicts with §1, so it is corrected and no rule changes. Found in the review
of the console's §9.5 code.

RULED (2026-11-15, architect; text by the console engineer, approved in review): in §9.5,
- the third bullet ends "…the page says which older version it equals: the same body bytes,
  compared in the browser after the check of C2 (the two `body_hash` values need not be equal,
  since each version has its own salt, §1). That is an ordinary write and carries no mark." It
  also says "a version after a tombstone shows the whole version as added", since the rule does
  not depend on direction;
- the "states what it compared" bullet reads "…says 'no change in content' and says the two
  bodies are the same bytes (their `body_hash` and `version` values may still differ: the salt,
  author, time and `prev` are part of them)."

The comparison is made in the browser on bodies that each passed the check, and it is a display
(§9.5, last bullet). No unsalted digest of a body is made, kept or shown.

## Erratum 18: a model outlives its last `vec` row (§8.2, §8.3, §3 `info`; F-152)

§8.3 fixes a model's vector length in a space with "the first `index` of a model in a space
fixes it", and `info` lists "the space's models". Neither says what a model is once its rows
are gone. Both reference stores read the models off `vec`, so when the
last row of a model leaves (a newer version, a tombstone, a `lost` row, a shred) the model
leaves `info`, F-152 stops counting its unindexed heads, and its length is free to be fixed
again by the next `index`, possibly at another length. The harness wrote this down as OPEN
(`store/plasma-core-store/src/conformance.rs`, `space_index`). Asked in review.

RULED (2026-11-15, option (B); confirmed by the lead):
1. **A per-space models record.** One row per (space, model name): the vector length and the
   ledger index of the `index` entry that fixed it. It is written in the transaction of the
   first `index` of that model in that space, and **never updated or deleted** in v0. It is
   derived data like the three tables of 8.2 (it could be rebuilt from the `index` ledger
   entries, but v0 has no rebuild path and needs none: no v0 store predates the record) and
   holds no body, term or vector: a model name and a length say nothing of any entry, so a
   shred (§7.7) leaves it, and Q-G5/A-G5 do not count it.
2. **The length is fixed for good.** `index` compares a vector's length with the record, not
   with the rows that happen to remain, and refuses another length (`conflict`) whether or not
   any row of the model is left. Changing the length means a new model name (as 8.3's last
   bullet already says of a new embedding model). `text` is recorded with length 0.
3. **`info` and F-152 read the record.** The index part lists every model in the record, each
   once, with its count of heads that have no `vec` row of that model and the oldest such
   `seq`; a model with no row left is listed with every eligible head counted. A space whose
   record is empty has `{"index": {"models": []}}`, as before (Erratum 12 item 2 unchanged).
4. **Out of scope:** retiring a model. 8.3's admin call that drops an old model's rows drops
   rows only; the record stays, so that model keeps counting unindexed heads, visibly. A
   retire step that removes the record (and its count) is later, its own erratum.

Store change: one more table, `models` (space, model, len, fixed_at), and two statements in
`core/plasma-core-recall/src/sql.rs` (`MODEL_GET`, `MODEL_PUT`); `MODELS` reads it instead of
`vec`. The harness case turns from OPEN into an assertion of item 3. Nothing is applied: the
shadow store is the builder's, spec first.

## Erratum 19: §9.6 routes name a space by its id, not its name (stage 1 plan Q1)

The §9.6 table keys three routes by `?name=`. A name is not unique and is not bound to the
space id (§5.2), while every ledger entry carries the id. A route keyed by name can therefore
show a different space than the entries it folds. That conflicts with §5.2, so the text is
corrected and no rule changes. Agreed as Q1 of the stage 1 plan review;
stage 1 already uses `?space=`.

RULED (2026-11-15, architect; text by the console engineer, agreed in review): in the §9.6 table,
- `/api/space?name=` reads `/api/space?space=`;
- `/api/space/history?name=&memory=` reads `/api/space/history?space=&memory=`;
- `/api/space/version?name=&memory=&version=` reads `/api/space/version?space=&memory=&version=`.

`space` is the space id (32 bytes) and `memory` is the `mid` (32 bytes, §1), each written as 64
lower-case hex characters. Any other form is malformed. A malformed id and an id that names no
space or memory both get the same plain 404 with no body that tells them apart, so a route is
not an existence oracle (Erratum 12). A name is shown only as a label, from the space record.

## Erratum 20: what `unindexed` carries for a body (§8.3)

§8.3's `unindexed` row says each head carries its "body", which leaves bytes that are not
UTF-8 and a shredded body unsaid. Asked after a review of the index
handlers.

RULED (2026-11-15): a head carries exactly one of these, as `get`
does (§7.3):
- `"body"`: the body, when it is valid UTF-8;
- `"body_hex"`: the body in lower-case hex, for any other bytes;
- `"body": null`: the body was shredded.

A head whose body is null is not a head to index. The indexer skips it and writes nothing for
it. This is a clarification: no rule changes.

## Erratum 21: the indexer is one enrolled agent (§2 field 8)

§2 field 8 says the indexer is an "identity", but it does not say which subjects are excluded.
Asked after a review (N3).

RULED (2026-11-15, with a later correction): field 8 names **one
enrolled agent identity**. It may not be a group, `*`, any reserved or squire subject, or the
space's own name. A record that breaks this is refused at create, and at any record change, as
`bad_record`. That is the class of the existing field-8 refusal: a sealed space that names an
indexer. This is a clarification: field 8 already says "identity", and a group is not one.

Barred as indexer: the reserved ids (`space`, `noscope`), `audit-reader`, any bus auditor, the
bus's own id, and any squire subject. (The early v0.1 item "reserved ids at enrol" says what
"reserved" means here.)

## Erratum 22: a close withdraws the open asks (§3 close row)

§3's leave row withdraws a leaver's asks, but the close row does not say what becomes of asks
that are still unanswered when the space closes. Asked in review (Q4) of the
open-asks plan.

RULED (2026-11-15): a close withdraws every unanswered ask in the space
at the close entry, the same as the §3 leave row does for a leaver's asks.
- The withdrawal is derived from the close entry. No extra entry is written.
- The open-asks view lists none of them after the close.
- The history still shows each ask, and that it ended withdrawn at that close.
- An answer that races the close and lands after it is refused like any append after a close,
  so the ask stays withdrawn.
- If a later version adds a reopen, the withdrawn asks stay withdrawn. A new ask is a new entry.

Test, when the ask lane lands: ask, close, then answer. The answer is refused, and the view
shows the ask withdrawn at the close.

## Erratum 23: the shape of an indexer row in `mine` (§3 mine row)

§3's `mine` row lists "the spaces the caller holds a right on, and those it is the indexer of",
but does not say what an indexer row carries. The indexer holds no right on the space (§6 R4.1),
so its row would show an empty rights list. That reads the same as a party row with no rights.
Asked in the review of its code.

Clarified:
- An indexer row is `{name, class, rights: [], indexer: true}`.
- A party row carries no `indexer` key. The record check already refuses an indexer that is
  also a party, so a space gives the caller at most one row.
- `changed_only` drops indexer rows. The indexer has no read cursor, and §3 gives it no `info`
  part yet (Q-G12), so nothing in its row can change.
- A barred indexer (Erratum 21: a reserved id, `audit-reader`, an auditor, or the bus's own id)
  gets no indexer row, the same as `decide_space` treats it as a stranger.
- After a close (Erratum 22) the indexer row is still listed, with no closed marker, as a
  party row is. `unindexed` and `index` still serve a closed space, so the heads written before
  the close get indexed. No head can follow a close, so the indexer needs no signal of it; it
  finds nothing more to index. (Pinned by the test
  `the_indexer_finishes_a_closed_space`.)

This is a clarification. The row already lists indexed spaces, and this names their key.

## Erratum 24: in S1 the space's auditor is a key, not a caller (§3 info row, Q-G12)

§3's `info` row gives the index part to two callers with no right: the bus's auditor identity,
and "the space's auditor". In S1 the record's auditor field (§2) is a ledger kid and a witness
setting. That is a verifying key, not an identity that signs requests. Asked in the
review of the index part's code (Q1).

RULED (2026-11-15): in S1 the space's auditor is a key, not a caller;
the index part goes to the bus's auditor identity alone. The third-party caller arrives with an
identity field in the record (v0.1). No calling identity is mapped to the kid: that would turn
a ledger key into a credential, which is a new grant and needs a threat-model row first.
Q-G12's gate row takes the same sentence.

RULED (2026-11-15; Q2): rights add, never subtract. A caller that is
both gets both: the bus's auditor identity that is also a party holding `ask` alone gets the
short form and the index part. "No other key" in §3's info row is for the caller with no right.
Test: `an_auditor_that_may_ask_gets_the_short_form_and_the_index_part`.

Known gap: §3 gives a holder of `ask` alone the space's limits in the short form. The code does
not send a `limits` key yet. The short form's limits key ships with the kept-bytes item; until
then it is absent.

Known gap, MUST close in v0.1 (N1): `info` checks `read` against the
caller's own party entry only. A caller who holds `read` through a group (§2 field 6) passes R5
for `read` and `get`, but `info` gives them the short form. The fix reads the rights R5 grants,
with groups resolved. Its test, `a_group_reader_gets_info_s_full_form`, lands with the fix.
Until then the gap fails closed: the caller gets less, never more.

Test: a caller that is neither the bus's auditor nor a party is refused, the same as for a
missing space (`the_bus_s_auditor_gets_info_s_index_part_alone`, its first assert). A create
refuses any auditor kid other than the bus's ledger kid (`bad_records_and_bad_args_write_nothing`),
so no S1 record can name a caller's key.

## Erratum 25: `limit` at noscope recall, its status and what it sums (§8.1, §8.4)

§8.1 names a `limit` refusal for a noscope recall whose readable set is too large, and gives
it no status. §8.4 bounds the set at the 64 readable spaces with the newest head ledger, and
does not say whether the `limit` sum is taken before that cut or after it. Found
while writing the noscope recall, and agreed in review.

Adopted: `limit` is status 400. The caller can fix it ("name a space"), the same class as
`bad_args`. The sum is the indexed versions of the searched spaces, that is the 64 or fewer
kept after the cut, not of every readable space: the refusal is about the work this answer
would do. Bound: 50 000 indexed versions. Test:
`recall_over_the_limit_of_indexed_versions_is_refused` (50 000 is reached by no fixture; the
test calls the shared search with a bound of 1 and of 2, and 2 versions are not over 2).

Fail closed: a hit names its space by head ledger. If two searched spaces ever share one (a
store fault), the answer is `store_unavailable`, never hits from the wrong space (review
S1; `recall_over_two_spaces_on_one_head_ledger_fails_closed`).

RULED (2026-11-15; review question 2): a readable space (rights
decided by the bus at call time) competes for the 64 slots only if its text index holds at least
one indexed version at call time, read from the space's own index count (§9). A sealed space is
never eligible, because in v0 it cannot name an indexer (§2, §8.6). The cut is the 64 eligible
spaces with the newest head ledger, newest first; the ledger index is unique, so there is no tie.
`readable` counts every readable space, eligible or not; `searched` counts the spaces searched,
so `searched` == 64 with `readable` > 64 may be a cut, and `readable` - `searched` counts the
unindexed spaces plus the cut ones. The `limit` sum above is over the searched spaces. Why:
S-G5 constrains unreadable spaces only, and this reads only the index count of a space the
caller can already read, so it widens no right. Tests: `noscope_recall_skips_readable_spaces_with_no_index` (64
newer spaces with no index and one older hit: the hit comes back, readable 65, searched 1) and
`noscope_recall_searches_the_newest_64_indexed_spaces`.

Known cost (review N1): every candidate from `mine` costs a row read and a state read
before the cut, and `mine("*")` can be large. No bound yet; a cap on candidates is a later
round.

## Adopted early from v0.1

These items ADD a rule, so they are not errata. The v0 text stays frozen, and the items are
listed here so that the claim of a frozen v0 stays honest. Each is adopted early only because
its sole user is ours and runs in-cluster.

### v0.1 item "reserved ids at enrol" (registry)

Before this item, the registry would enrol an identity named `space` or `noscope`, and the
bus's own id. Each would then collide with a name the space service gives a meaning:
`noscope` is the scope of the no-space tools, `space` is the service, and the bus's own id
would let the bus act as its own witness.

ADOPTED EARLY (2026-11-15; the code approved in review):
- A new enrol whose subject is a reserved id (`space`, `noscope`), or the bus's own id, is
  refused as `bad_header`. Existing entries still verify. The list is `RESERVED_IDS`.
- The check is at write time only. Chain verification does not know the rule, so a registry
  that already holds such a subject still verifies, instead of failing closed on the whole
  view.
- Enrol is the only op that brings an identity in: a subject's chain starts with enrol and
  holds no other, and revoked is final, so there is no re-enrol. Other subjects (the admins,
  `topic:`, the svc kinds) have their own grammar.
- `audit-reader` is not on the list: §6 R6.1 needs it enrolled. It is barred as an indexer
  instead (Erratum 21).

Tests: a new enrol of `space`, `noscope` and the bus's id is refused and enrols nothing; an
old `space` entry still verifies and speaks; an ordinary id enrols.

Before live (CLOSED 2026-11-15): neither the shadow registry nor the LIVE registry holds such a
subject. Each was read read-only for the subjects `space` and `noscope` and the bus's own id.
All three returned no entries and no proofs. As a control, an ordinary enrolled identity
returned its enrol entry. Nothing was written.

### v0.1 item "index model and width bounds" (§8.3)

Before this item, an `index` call's model name was any non-empty text, a space held any number
of models, and the first row of a model could fix any vector width the frame allowed. Models are
sticky (Erratum 18), and every model is named in each auditor's index part. So one indexer could
grow the index part for good, use the model name as free text to an auditor, or lock a space to
a huge width. It was raised in review (S1 and S2).

ADOPTED EARLY (2026-11-15; the code waits on review):
- A model name is an id (`[a-z0-9][a-z0-9._-]{0,62}`). The ledger's `index` entry already
  requires this, so this rule is a clarification: until now the handler passed a bad name on,
  and signing refused it as an internal error. It is now `bad_args`.
- A space holds **at most 8 models**, `text` among them. An `index` call for a ninth model is
  `conflict`. No model and no row is written; the refusal is audited like any other refusal. A model the space already holds still indexes.
- A vector has **at most 4096 numbers**. More is `bad_args`, and a refused first row fixes no
  width.

Tests:
`a_model_name_is_a_token_and_a_space_holds_eight_models` and
`a_vector_has_at_most_4096_numbers`. Each fails when its check is taken out.

### v0.1 item "index term bounds" (§8.3)

Before this item, the terms of an `index` row were bounded only by the call's body limit.
It was raised in review.

ADOPTED EARLY (2026-11-15):
- An `index` row carries **at most 1024 terms**.
- Each term is **1 to 64 bytes** of UTF-8. Bytes are counted, not characters.
- An empty term is `bad_args`, and so is anything over either bound. The whole call is refused,
  and no row is written.

Tests:
- 1024 terms is accepted, and 1025 is refused.
- A 64-byte term is accepted, and a 65-byte term is refused.
- A term of 62 ASCII bytes plus one 4-byte character (66 bytes, 63 characters) is refused.
- An empty term is refused.
