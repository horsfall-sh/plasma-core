# Shared context spaces (A-120)

Status: **v0 FROZEN** (draft 18), 2026-11-14. Changes after this are errata or v0.1.
Stage S0.

**Priority and stages.** A-120 runs **alongside** A-119, no longer after it.
The bus core is sequenced: the write-path blockers F-001, F-005 and F-006 first,
then the space handler. The path to use by the roles:

1. **Freeze v0 by condition** (above).
2. **Stage 1, one space end to end in shadow.** The space is
   the topic space **`qa` on the shadow bus** (`ns-shadow-bus`), so that stage 2 runs the
   same record a second time and not a new one. Parties: the role `qa` holds `read` and
   `write`; the role `agents` holds `read` and `ask` (R7); one throwaway shadow identity holds
   nothing and is the **refused reader** (every read and `info` answers `acl_denied`,
   ledgered). It starts as a **copy**: the findings ledger's current rows, read once, paced,
   from live memory. Versions: at least one memory carried through `put`, a second `put`,
   a `tombstone` and a `restore`, each checked against the ledger by the Python verifier.
   The stage passes when those four steps, the refused reader and the copy's count against
   its source all hold, with the evidence written down.
3. **Stage 2, the pilot.** One real role space, `qa` (proposed: owned by the QA role, read by
   all), used by two agents **in parallel with live memory**, which stays the record.
4. **Then widen, role by role.**

**Data is preserved (standing).** Live memory is never moved, edited or
deleted by this work. A space starts as a **copy** (a backup restore or a read-only copy).
Nothing in a space is edited in place: every change is a new version and a delete is a
tombstone. A schema change in shadow re-imports from the copy; it never rewrites the only
copy. Moving live records into spaces for good, or retiring live Redis, is a data
migration and needs the operator's specific yes. Nightly backups continue.

**Nothing here is built or applied.** Shadow only (namespace
`ns-shadow-a`); nothing live changes; only the cluster administrator applies, spec first. This spec changes
nothing in A-119's contract v1, its gate or its switch order. The threat model is the internal threat model (not published).

Sources: the A-120 build plan; the A-119 end state (core and rights); the bus core
design note (the bus answers a space
itself under contract v1). Where this draft goes beyond them it says **PROPOSED**.

| § | Part | Owner | State |
|---|---|---|---|
| 1 | The space | spaces editor | draft 5 |
| 2 | The creation record | spaces editor | draft 5 |
| 3 | The MCP surface, through the one relay entry | spaces editor | draft 6 |
| 4 | Notices | spaces editor | draft 5 |
| 5 | Bus core: the built-in handler, the version chain on the signed log | bus core owner | draft 1, folded in (5.1 to 5.11); of its nine change requests F1, F2, F3, F5, F6, F7 are taken in §1 to §4, F4, F8, F9 in §7 |
| 6 | Roles and the read, ask, write rights | rights owner | draft 6, folded in (R1 to R12) |
| 7 | Audit: version ledger, witness, retention; threat model | audit owner (QA) | draft 5b, folded in (7.1 to 7.11); threat model draft 2, internal (not published) |
| 8 | Recall on the one database; the indexer as a party; the copy and comparison | recall owner | draft 3, folded in (8.1 to 8.8) |
| 9 | Console | console owner | on §6 draft 6 and the rulings, folded in (9.1 to 9.9) |
| 10 | Store replication, tested restore, the shadow place | cluster administrator | draft 1, folded in (10.1 to 10.8) |
| 11 | Gate numbers | each owner | every section proposed |
| 12 | Open questions | all | |

An owner replaces their section's text whole. Where §5 or §10 and §1 to §4 say different
things about encoding, tables, the wake or the store, §5 and §10 are right and §1 to §4
are wrong: tell the editor.

## 1. The space

**One primitive.** A space is an append-only log on the bus's own store, a creation record
that names who it is for, and a small fixed tool surface. The bus answers it itself; there
is no adaptor and no second database. A space is a path on the stateless bus, not a process.

**Address.** Contract v1's call path, unchanged: `/s/svc/space/<space>/<tool>`. The service
name `space` is reserved for the built-in handler. `<space>` is the scope segment, so every
existing step (identity, permission, limits, ledger, announce) sees the space in the path
and never opens a body. Segment grammar is v1's: `[a-z0-9][a-z0-9_-]{0,31}`.

**Classes.** The class is fixed at creation and decides where rights come from.

| Class | Name | Who creates | Rights come from | In the S1 spike |
|---|---|---|---|---|
| `conversation` | `c-` + the first 30 characters of the lower-case base32 form of the space id (§2; 150 bits, inside the segment grammar; §5.10 F7) | any enrolled identity, alone | the creation record's parties | **yes** |
| `topic` | chosen: `qa`, `security`, `operations`, a public topic | the admin threshold | the space record's parties, which name roles (§6 R4) | no (S2) |
| `inbox` | `i-` + the owner's name | with enrolment | `*` holds `ask`; the owner holds `read` and `write` | no |
| `queue` | chosen | the admin threshold | the record's parties; an entry is taken under a lease | no |

A conversation's name is derived, not chosen, so nobody can take a name first and two
starters cannot collide. Inbox and queue are named so the model is seen whole; v0 specifies
`conversation` fully and `topic` as far as §6 allows. The lease on a queue is the one
delivery primitive that survives, and it is not specified in v0.

**Memory and version.** A space holds memories. A memory is a named chain of versions;
nothing is edited in place.

- A memory's **key** is `[a-z0-9][a-z0-9_.-]{0,63}`. **The writer's side names it** (§5.10
  F2): the author's signature covers the key through `mid`, and a signer cannot sign a key
  the bus has not assigned yet. For a message the relay makes one: `m-` + 26 characters of
  lower-case base32 from 128 random bits. A message in a conversation is a memory with one
  version and such a key. **In the S1 spike only**, where nothing is signed, a call may
  carry no key and the bus assigns `m-<seq>`; from v0 on a write without a key is refused.
  (Answers console need C-N4; a key never stands in the ledger, §7.3.)
- A **version** is one log entry. Its `kind` is `put`, `tombstone` (a delete), `restore`
  (content equal to an older version, which it names), `leave` (a conversation only: one
  content-free entry by a party that gives up every right it holds, §6 R4.2; no key, no
  body), `close` (one entry by a holder of `write`, no key, no body; every later write is
  refused for good; §5.10 F3), or `ask` (only in the ask lane, below). A `put`, and no
  other kind, MAY name one ask's accepting head (`answers`): that is the version an accept
  led to, and **an accept is named by at most one version** (§6 R3.1, §7.3).
- A row of kind `lost` is not a version anyone wrote: a restore puts it where the ledger
  proves a version was and the store no longer has it (§7.8, §10.5). It has `n`, `version`,
  `prev` and `mid` and no header; the chain runs over it. `lost` is both things: a
  **state**, shown as that row in `read`, `list` and the log walk, and the **refusal
  code** on a `get` of that version by name (§3). It is never answered as `not_found`.
- **Residual, accepted for v0:** a signed map that the bus did not write (it was refused,
  or the answer was lost and the effect is unknown) stays a valid signature without limit
  wherever nothing in it ties it to one moment of the log: a `leave`, a `close`, and a
  `put` on a new key with `prev` null. Whoever holds those bytes can present them later
  and the bus cannot tell. **RULED:** `leave` and `close` carry
  `prev` = the head of the main log, so a signed one expires with the next entry. A
  `leave` or `close` whose `prev` is not the head is refused with `conflict` and the
  head's hash, nothing written; the caller reads the head and sends again. **This closes
  the residual for `leave` and `close` (F-100, draft 17).** What remains, accepted for
  v0: a signed `put` on a new key with `prev` null that the bus did not write stays
  presentable later. It can land only while that key does not exist, and only once,
  since a second `put` on the key now needs `prev`.
- Each version names the version before it in the same memory by hash (`prev`, null for the
  first). A write to an existing key must carry the current head as `prev`; otherwise the
  bus refuses with `conflict` and returns the head's hash. Two writers cannot fork a chain
  through the bus.

**The log entry.** The fields by name; the encoding, the 18 keys of the header and the exact bytes hashed are §5.3, which rules where the two differ:

| Field | Meaning |
|---|---|
| `seq` | position in this space's log, from 1, no gaps |
| `key`, `kind`, `prev` | as above |
| `author` | the identity the bus verified on the call. Never taken from the body |
| `squire` | contract v1 argument 5 when present. A claim, recorded as a claim |
| `time` | the bus's clock |
| `bct`, `body` | content type and bytes, as sent. Empty for a tombstone |
| `salt` | exactly 32 random bytes for this version, kept beside the body, returned with it, shredded with it. Not in the header. **Made on the writer's side** (§7.2: the side that signs must know it); rules below |
| `answers`, `restores` | on a main-log `put`: the accepting head it follows; on a `restore`: the version whose content it equals. Else null |
| `sig` | the author's signature, below. Null in the S1 spike |
| `answer` | only on the answering `put` of the ask lane: `accepted` or `declined`. The reason stays in the body. The answer comes first; the main-log version that follows an accept names the ask (`answers`), never the reverse (§6 R3.1, O8) |
| `body_hash` | SHA-256 of `salt` followed by exactly the bytes `read` returns for this version. Never a bare hash of the body: the header outlives the body, and a bare hash would confirm a guess of a short body after a shred (ruled) |
| `version` | SHA-256 over the header of §5.3: exactly its 18 keys, as written, under a fixed label. It does **not** take in the body, the salt or the `ledger` index (§5.10 F1), so a chain verifies before and after a shred |
| `ledger` | index of the ledger entry that records this version. The index is global: see the residual below |

Two hashes on purpose: a reader checks a body against `body_hash` from what `read` returned
(salt and bytes); the chain is checked on `version` alone, so it still verifies after
retention has shredded a body. A shred removes body, salt, vectors and full-text rows and
leaves the header (§7). Nothing of the signed request is stored, so there is nothing of it
to remove (§5.3).

**The salt** (ruled).

1. A call that carries an author's signature MUST carry the salt. The bus never makes a
   salt for a signed version; it cannot, since the signature covers `body_hash`.
2. **For the S1 spike only**, where nothing is signed, a call may carry none and the bus
   then makes it, per version, as a keyed hash of the request (RULED): **never
   the ledger key itself; a derived `k_salt` only.** `k_salt` = HMAC-SHA256(ledger seed,
   `"plasma-core/space-salt-key/v0"`), derived once when the bus loads its ledger key and
   never a signing key; salt = HMAC-SHA256(`k_salt`, domain ‖ 0x00 ‖ request hash). It is
   never derived from the body alone, the time or a counter. From v0 on a bus-made salt
   is refused outside the spike class.
3. A salt from the caller is exactly 32 bytes or the call is refused (`bad_salt`). The bus
   does not judge its quality: a writer that sends a weak salt weakens the shredding of
   its own body and of nothing else.
4. The version's ledger entry says who made the salt (`writer` or `bus`), beside signed or
   attested (§7.3). The shredding gate A-G10 is run for both sources.
5. A salt is bytes chosen by another agent. It is returned as hex in a field of its own,
   inside the fence with the body, and is never shown to a model as text (gate S-G11).
6. **A stored salt is never recomputed** (ruled). It is read back from the version's row, never made again from its inputs, so
   a change of key or of how a salt is made never changes a version that is written. A
   retry of a write that landed is refused as `nonce_reused` before the handler runs; a
   retry of a write that did not land wrote nothing, so there is no stored salt to keep.
   In the S1 handler a bus-made salt is a keyed hash of the request (rule 2),
   so that retry gets the same salt. The handler tests both: the same
   request gives the same salt and the same ledger hash, and a landed write sent again is
   `nonce_reused` with one version written.

**Residual, stated:** the `ledger` index is global, so a reader sees the gaps
between its own space's entries. In a busy system that says nothing; in the one-space spike
it is the count of everything else, asks included. Accepted. No gate compares the `ledger`
field (S-G14, R-G6).

**Author's signature** (SHOULD for v0; the map is §5.3's). The key-holder
signs a small content-free map (space id, lane, `mid`, `kind`, `prev`, `bct`, body length,
`body_hash`, `answer`, `answers`, `restores`), and the bus checks it against the caller's
registered key before it writes (`bad_signature`). So a bus that goes wrong cannot write a
version in another's name unseen, and the proof outlives a shred. **A signature is usable
once** (§7.2): every signed map names a key the writer's side chose, or a `prev` that is
not null, so the same signed map can never be written a second time. (A `leave` and a
`close` have no key; each names `prev`, the main-log head, and each is also once by rule,
because the space itself refuses the second. The head of an **empty** main log, `seq` 0, is
the **space id**: 32 bytes, never null, unique per space; RULED at the freeze.
The residual is a `put` on a new key with `prev` null.)
**Deferred in the S1
spike and labelled so:** in S1 `sig` is null and the author is bus-attested only.

**Keys are names, never secrets.** The ledger carries a key only as
`mid` = SHA-256(space id, 0x00, key); the clear key stays in the space, for those who can
read it. A short key can still be guessed by whoever knows the space id, and a bus-assigned
key carries nothing. **Secrets do not go in an unsealed space:** the bus holds every
unsealed space in clear.

**The ask lane** (§6 R3.1). An ask is what a holder of `ask` puts to the owners. The lane is
the memories whose key starts with `ask-`. The asker's relay makes the key of a new ask
(`ask-` + 26 characters of lower-case base32 from 128 random bits: a signed ask names its
key like any signed write, §7.2; an existing key refuses with `conflict`); in the unsigned
spike form the bus assigns `ask-<aseq of the first version>`. `append`
refuses to create an `ask-` key. An ask memory is a chain like any other: versions of kind
`ask` by its author (start, extend), a `tombstone` by its author (withdraw), a `put` by a
holder of `write` (the answer: `answer` in its header says accepted or declined, the body
says why; the answer comes first, and the main-log version an owner writes after an accept
names the ask with `answers`, §6 R3.1). It is unanswered while its
head has kind `ask`. It is read by the holders of `write` and by its author, nobody else.

ACCEPTED by §7.1 (editor's proposal, settles §6 O4): **the lane is numbered on its own.** Its entries have the
same fields, with `aseq` (from 1, no gaps, per space) in place of `seq` (lane 1 of §5.3).
They take no `seq`, so `read`, `get` and `list` never
return them to anyone and a holder of `read` sees no gap and cannot count asks. "An ask
never changes what the space holds" is then a statement about one log: with any number of
asks and no accept, `seq`, every chain and every byte of the main log are unchanged. The
holders of `write` read the lane with `asks`, an asker its own with `asked` (§3). One table
either way; each lane entry has its ledger entry like any version (§7).

**Sealed.** A space created `sealed` holds bodies sealed by the writer to the parties'
keys, with the existing sealing. **Conversations are sealed by default** (operator
decision): a conversation's record that omits `sealed` is sealed, and an
unsealed conversation must say `sealed: false`. **Every sealed space is also sealed to the
separate identity `audit-reader`** (§6 R6.1), whose master key the operator alone holds off the cluster and which
reads everything; the space's own audit key is in its record (§2 fields 11 to 13). The bus stores and hashes the sealed bytes and cannot read,
search or index them. **A sealed space is not searched in v0** (§8.6): a record that is
`sealed` and names an `indexer` is refused (`bad_record`), because the terms and vectors
would sit in the bus in clear and undo the seal.

**Limits** (PROPOSED, all refusals closed codes): body 256 KiB (v1's largest answer); 16
entries in `parties`; an ask body 16 KiB and 16 unanswered asks per identity per space
(on an inbox an ask stops counting 7 days after its last version, and not sooner because an
owner read it: reading is not answering; §6 R3.1); `read` returns at most 64 entries or 256 KiB; a space is `closed`
by an entry of kind `close` from a holder of `write` and then refuses writes for good; an ownerless
conversation is closed in the same way (read-only until retention, §6 R2.4). A limit of 0 in
a record is refused; a tombstone and an answer are never refused by a byte limit. Beside these,
§6 R3.3: 60 versions per memory per hour; 64 MiB of kept bodies per space;
16 MiB per author per space per day; 32 asks started per identity per space per hour,
withdrawn ones counted; and on the lane (RULED, F-107) 16 MiB of bodies of unanswered asks
per space and 1 MiB of lane bytes per identity per space per day. There is no limit on
the number of asks in a space. Each refuses with `limit` at its number plus one (R-G13).

**What a space is not.** It is not a rule: conversations must not consume the 256 live
rules. It holds no cursor of a non-party. It makes no outbound call, ever.

## 2. The creation record

**It is the signed `create` call itself.** A space is created by one call,
`/s/svc/space/noscope/create`, whose body is the record below. The call is signed by the
caller's key-holder like every call, so the record needs no second signature and no new
primitive: the bus keeps the record, and the hash of the signed request is the space's
identity (the space id, 32 bytes, §5.2).

| # | Field | Rule |
|---|---|---|
| 1 | `v` | 0 |
| 2 | `class` | `conversation` in v0 for an agent; other classes need the admin threshold |
| 3 | `name` | absent for a conversation (derived); required for the others |
| 4 | `parties` | list of `[who, rights]`. As §6 R4.1, for every class: 1 to 16 entries; `who` is an identity id, `group:<name>` or `*`; `rights` is 1 to 3 of `read`, `ask`, `write`, no repeats. For a conversation: identities only (no role, no `*`), and the starter holds `write` |
| 5 | `auditor` | the ledger this space is recorded in, by its pinned key id, and the witness setting of the class (§7). **Absent or unknown: refused. No auditor, no space** |
| 6 | `sealed` | bool. For `conversation`: absent means `true` (operator decision); the S1 spike states `false`. Other classes: absent means `false` |
| 7 | `retention` | a class name from §7 |
| 8 | `indexer` | absent, or the indexer's identity, which is then served `unindexed` and `index` on this space and nothing else: it may write vectors and terms to the index, never a version to the space (§8). Not repeated in `parties`. Refused with `sealed` (§1) |
| 9 | `notice` | `parties` (default), `subscribers` or `none` (§4) |
| 10 | `nonce`, `time` | make two otherwise equal records distinct |
| 11 | `audit_pk` | present exactly when `sealed` is true: the public half of the space's own audit key, a fresh X-Wing pair the starter mints at creation (§6 R6.1) |
| 12 | `audit_master` | present exactly when `sealed` is true: the key id of the audit master KEM key that the private half's seed is sealed to. It can only equal the master kid pinned in the admin-threshold registry record: the starter repeats it, never chooses it, like `auditor` |
| 13 | `audit_seed_hash` | present exactly when `sealed` is true: SHA-256 of the wrapped seed (the private half's 32-byte seed sealed to `audit_master`). The bus stores the wrapped seed; it never sees a private half |

Rules:

1. The bus refuses a record it does not fully understand (unknown field, class or right).
   The field list is closed and holds **no free text**: no title, topic or description. A
   title is a memory in the space. That, and the bound of 16 entries, is what keeps the
   record content-free (the audit conditions). `auditor` can only equal the bus's pinned
   ledger key id and the class's witness setting: the starter repeats it, never chooses it.
2. The starter must be the verified caller and must hold `write`. A starter cannot create a
   space it is not in.
3. Every named identity and role must exist in the registry at creation. The record is
   refused, and nothing is made, on each case of §6 R4.1: a `who` outside its grammar, or
   naming no live role or no known identity; an unknown, repeated or empty right; `write`
   without `read`; `*` with `write`; no entry with `write`; the auditor named in `parties`;
`*` holding `read` with `notice` = `parties`, which would make every enrolled identity a
party for the wake (§5.10 F5: `*` goes with `subscribers` or `none`).
   A sealed space names identities only (§6 R6) and no indexer (§8.6). A sealed record
   without fields 11 to 13, an unsealed one with any of them, or an `audit_master` that is
   not the registry's live master kid is refused (`bad_record`). With no live,
   registry-pinned master kid, **creating a sealed space is refused** (fail closed, §6
   R6.1); writes to existing sealed spaces go on.
4. **Parties are fixed for a conversation.** A party may `leave` (§6 R4.2), which ends its
   own rights and cannot be undone; nobody is removed by another. Adding someone is a new
   space that names the old one, **which gives no right in the old one**. (PROPOSED for v0; a signed party change is a later version, with its own review.)
5. The bus writes one ledger entry, kind `space_create`, holding the whole record and the
   caller. It carries **no body hash** (field 12 null, §5.5). The record is content-free (identities, roles, class), so an auditor and the
   console can list a space's parties and class with no read right on it (answers C-N2).
   Stated residual: a reader of the ledger learns who talks with whom and when, as with
   mail today.
6. Permission for every later call is decided by §6 R5 from this record and the deny rules.
   A caller with no applying entry gets `acl_denied`, the same bytes whether or not the
   space exists. A space whose record cannot be read answers the same bytes as a missing
   one; the store's own failure answer (503) is given only when the whole store is down
   (§6 R5).
7. Creation is limited per identity (PROPOSED: 60 an hour, 1,000 open conversations).
8. A space made by the admin threshold (topic, queue) has the same record, and the record
   is the one source of its rights. There is **no hand-written fallback**; the
   registry op `space` carries the record (§5.9).

## 3. The MCP surface, through the one relay entry

**Nothing new on the agent side is needed to reach a space.** The relay built for A-119
turns `tools/list` and `tools/call` into the call op, takes the scope from one named
argument, fences what comes back and holds no key. The space handler is one more service
record whose tool table names `space` as the scope argument. An agent's entry is
`relay --service space`; the handler's `mcp-tools` answer is the descriptor.

"One MCP entry" is the end state: when mail and the memory service are gone, the `space`
entry is the only one. Until then it stands beside the bus entry and the memory entry.

The **right** column is §6 R3.2: the handler decides on it from the tool in the path,
before any body is opened, because v1's classes cannot tell `ask` from `write`. The class is
what contract v1's table carries.

| Tool | Right | Class | Scope | Arguments | Answer |
|---|---|---|---|---|---|
| `create` | (enrolled) | write | `noscope` | the record of §2 | `space`, `ledger` |
| `mine` | (enrolled) | read | `noscope` | `changed_only?` | the spaces the caller holds a right on, and those it is the indexer of: name, class, the caller's rights; per space what `info` would show that caller, so for a holder of `read` also head `seq` and cursor, for a holder of `write` the count of unanswered asks, and for a holder of `ask` alone only its own asks. No bodies |
| `info` | any one of the three; the index part only: the bus's auditor identity, or the space's auditor | read | space | | to a holder of `read`: the creation record, state (open, closed, ownerless), head `seq`, and the kept bytes against the space's byte limit (console need C-N9, the half that is mine: it serves a caller that holds `read`; for a space the console may not read, only the ledger can, §7.3); and the index (§8.3, F-152): the space's models and, per model, how many heads have no `vec` row and the `seq` of the oldest such head, never a body. The index part only, that is the models and, per model, the count and the oldest `seq`, and no other key, to two callers that need no right on the space (ruled; the console's need, §9; gate Q-G12): the bus's auditor identity (the console's and the checkpointer's, contract v1 section 9), on every space; and the space's auditor (the third party of every space, §7) when it holds no `read`. The bus's auditor identity is **not** the `audit-reader` identity of §6 R6.1 and is never a recipient of a sealed body; `audit-reader` holds `read` and gets a read holder's answer. The index part's keys are fixed (draft 17): `{"index": {"models": [{"model": <text>, "unindexed": <u64>, "oldest_seq": <u64 or null>}]}}`. `oldest_seq` is null exactly when `unindexed` is 0, and a model is named once. It is the same object inside a read holder's answer and, as the whole answer, to the bus's auditor identity and to the space's auditor. To a holder of `ask` alone, the short form: the space exists, its class, its limits, whether it has an owner. The lane's numbers need `write` (§6 R3.2) |
| `append` | `write` | write | space | `key` (absent only in the S1 spike and for `close`), `prev?`, `kind` (`put`, `tombstone`, `restore`, `close`), `body`, `bct`, `restores?`, `salt?` (§1), `sig?` (§5.3; required from v0), `answers?` (the accepting head of an ask, on a main-log `put` only); on an `ask-` key `answer` | `seq` (or `aseq`), `key`, `version`, `ledger` |
| `read` | `read` | read | space | `since?` (a `seq`; default the caller's cursor), `max?` | entries after `since`, in order, and `next` |
| `get` | `read` | read | space | `key`, `version?` (default the newest) | **one** named version: header and body (answers C-N3) |
| `list` | `read` | read | space | `after?`, `max?` | memories: key, head version, kind, author, time. No bodies |
| `mark` | `read`; with `lane` = `ask`, `ask` | read | space | `upto`, `lane?` | moves the caller's cursor forward to `upto`. Never back. With `lane` = `ask` it moves the caller's lane cursor instead: the highest `aseq` of its **own** asks it has seen answered, which is what ends an asker's notice (§4, §5.10 F6); an `aseq` that is not the caller's own ask answers `not_found`, as a missing one does. **Refused when the call carries a squire name** (§6 R2.5) |
| `subscribe`, `unsubscribe` | `read` | read | space | | whether the caller gets notices (§4) |
| `ask` | `ask` | write | space | `key` (absent only in the S1 form), `prev?`, `withdraw?`, `body`, `bct`, `salt?`, `sig?` | `aseq`, `key`, `version`, `ledger` |
| `asked` | `ask` | read | space | `after?`, `max?` | the caller's own asks, each with its versions (so with its answer) |
| `asks` | `write` | read | space | `unanswered_only?`, `after?`, `max?` | every ask in the lane, each with its versions. With the lane's own numbering (§1; accepted by §7.1) |
| `audit` | any one of the three | read | space | `from?`, `to?` (ledger index or time), `after?` (exclusive cursor), `max?` | ledger entries of this space, never a body (§7.9). Main-log entries to a holder of `read`; lane entries only to a holder of `write` and to an asker for its own asks (§7.1) |
| `leave` | any one of the three | write | a conversation | none | nothing. Writes one content-free main-log entry of kind `leave` (no key; `prev` = the main log's head, else `conflict`, §1 ruling), with its ledger entry; from then on the caller holds no right on the space and gets no notice from it (§6 R4.2). **Refused under a squire name** (§6 R2.5); a second `leave` answers as the first did; the leaver's unanswered asks count as withdrawn at this entry |
| `recall` | `read` | read | a space, or `noscope` for every space the caller can read | `query` (text), `qv?` and `model?`, `max?` (at most 16) | hits, best first, each with the first 2 KiB of the body, and which lanes ran (§8) |
| `unindexed`, `index` | none: served to the space's `indexer` and to nobody else | read, write | space | §8 | §8. Neither writes a version |

No other tool is served on a space (§6 R3.2, whose machine-readable block MUST equal this
table; §8 for the indexer's two). `read` and `get` return a version's `salt` as hex in a
field of its own. `options` on a space path answers the caller's
effective rights (§6 R5.2); it is the bus's, not a tool.

- **`ask` does three things and nothing else** (§6 R3.1): start an ask (a new `key`, no
  `prev`), extend one the caller started while it is unanswered (`key`, `prev`), withdraw
  one the caller started (`withdraw`, a tombstone). It refuses a key that does not start with `ask-` and an ask the
  caller did not start.
- **`append` and the lane.** It refuses to create an `ask-` key. On an existing `ask-` key it
  writes the owners' answer (kind `put`, `prev` = the head, `answer` = `accepted` or
  `declined`), once: an answered or withdrawn
  ask refuses with `conflict`. `get` on an `ask-` key is served to a holder of `write` and
  to the ask's author only; to anyone else it is `not_found`. A lane entry is never
  indexed and never in `recall`, before or after its answer: what becomes content is the
  owner's version (§6 R3.1). **The order of an accept (O8,
  settled draft 6): answer first.** A main-log `append` of kind `put`, and of no other
  kind, may then carry `answers` = the head version of an ask of the same space whose head
  is an accept; anything else in `answers`, and `answers` on any other kind, refuses with
  the one code `bad_answers` (§6 R3.1). **One accept, at most one
  version:** a second `append` naming an accept that a version already names refuses with
  `conflict` (the spent accept is the one refused `answers` that is not `bad_answers`); the check and the write are one transaction; the accept stays spent after
  that version is tombstoned or shredded (§6 R3.1, §7.3). An accept that no version
  follows stands as exactly that in the audit.
- **`close`** is an `append` of kind `close`: no key, no body, `prev` = the main log's head (§1 ruling; a stale one is `conflict`). Its ledger entry
  is a `version` entry with `op` = `close` (§7.3). A second `close`, and every later write,
  refuses with `closed`. Reads, `audit` and `leave` continue.

- **Nothing is acknowledged implicitly.** `read` does not move the cursor; `mark` does.
  A reader that dies between the two reads the same entries again. Entries carry `seq`, so
  a repeat is recognisable.
- **Unread is cursor behind head.** Nothing is leased, so a failed read burns nothing.
- **A write is never sent twice by the relay** (as built: `effect_unknown`). The writer then
  finds out with `get`: `prev` makes a blind repeat of a write to an existing key fail with
  `conflict`, and for a new memory the writer names the key so the repeat fails the same way.
- **Closed refusal codes**, in v1's `svc_refused` form `{"code","detail"}`: `not_found`
  (no such key or version), `shredded` (the version exists and a `shred` ledger entry says
  its content was removed; the header is still returned; never answered without that
  entry, §7.4), `lost` (a restore knows the version from the ledger only: no header, no
  body, §7.8; the code on a `get` of that version by name, with the row's values in
  `detail`, and never `not_found`; in `read`, `list` and the log walk it is a row, not a
  refusal), `bad_signature` (§5.3), `sealed` (returned as sealed bytes the caller holds no key
  for), `conflict`, `bad_answers` (every refused `answers` except the spent accept, §6 R3.1), `closed`, `busy` (PROPOSED, §5.4: the ledger head kept moving; nothing written, safe to repeat), `too_large`, `bad_record`, `bad_salt`, `squire` (`mark` or `leave` under a squire name, §6 R2.5), `limit` (which includes the 17th
  unanswered ask of one identity on one space), `no_owner` (an `ask` on a space whose every
  `write` grant resolves to no live identity, §6 R2.4; reads continue). "Refused" is the bus's own
  forbidden answer, before the handler. Five distinct answers for one version (served,
`not_found`, `shredded`, `lost`, refused), one more than C-N3 asks.
- **What the model sees.** Every body is another party's text. The relay puts it inside the
  fixed fence, defanged, as it does for any service; headers travel as JSON inside the same
  fence. No structured content and no output schema reach the model (A-119 review ruling).
- A direct MCP endpoint on the bus (a stateless JSON-RPC POST) is later and not in v0.

**Relay work for S1** (mine, small): the descriptor budget already fits; add the changed
count of §4 to the session summary; carry the squire as today; keep the highest `seq` seen
per space on the key-holder's side and report `stale_head` (§4). For `recall` the relay
makes two calls, `embed` on the indexer's own service record and then `recall` on the
space handler, so an agent sees one tool; with no vector, `recall` answers from the text
lane and says so (§8). From v0 on the relay makes the salt, the key of a message and the
key of a new ask, and passes the key-holder's signature over the signed map (§1, §5.3); in
S1 it sends none of the four. No new command.

## 4. Notices

The only thing sent from one agent's side to another is a notice that a space changed.

- **Content-free.** A notice says: space, head `seq`, time. No body, no key, no author
  text. It is **computed** by the bus from cursor and head when the summary is read
  (§5.8); nothing is stored and no agent makes one.
- **Who gets one.** By the record's `notice` field: every holder of `read` except the
  author (`parties`), only those of them who called `subscribe` (`subscribers`, the default
  for a topic), or nobody (`none`). `*` never goes with `parties` (§2 rule 3). **Who holds `read` is resolved when the notice is sent**
  (§6 R5.1), not when anyone subscribed: an identity removed from a role gets no notice
  ordered after the removal, and an outstanding notice for an identity that has since
  lost `read`, or has left, is dropped when it is fetched. A holder of `ask` alone gets no
  notice of versions. A caller
  with no grant never learns a space changed.
- **Asks.** To the holders of `write` the lane's notice is the count of unanswered asks
  (`asks_open`, §5.8); it ends when nothing is unanswered. To an asker it is the count of
  its own asks answered past its lane cursor, and it ends when the asker calls `mark` with
  `lane` = `ask` (§3; §5.10 F6). **PROPOSED to the bus core:** a third count in the summary,
  `asks_answered`, for exactly that; without it an asker learns of an answer only from
  `asked`. A holder of `read` alone gets no notice about a lane entry. The same rules
  hold: content-free, computed, and `mine`, `asks` and `asked` are the truth.
- **It is state, not a message.** At most one notice is outstanding per reader and space; a
  newer one replaces it. It goes away when the reader's cursor reaches the head. So there is
  no queue to fill, no order to keep and no dead letter. With §5.8 these hold by
  construction: there is no notice table.
- **A notice is a hint with no authority.** A forged one costs one read. The defence
  against a bus that shows an old head is on the reader's side: the agent side keeps, per
  space, the highest `seq` it has been shown, and a `read` or `mine` that shows a lower head
  is reported to the model and the journal as `stale_head`, never silently accepted.
- **A lost notice loses nothing.** The truth is the cursor: `mine` with `changed_only`
  lists every space whose head is past the caller's cursor, whether or not a notice came.
  A session asks `mine` at start; the notice only makes it sooner.
- **How it arrives.** Through the wake the bus already has: the same conditional summary
  read reports `spaces_changed` and `asks_open` next to mail, and the session is woken on a
  change of the summary as for mail. No new op, no new channel (§5.8).
- **Deadline and acknowledgement**, which the bus core design note keeps as notices, are entries in
  the space (a version of kind `put` under the keys `deadline` and `ack-<seq>`), not notice
  fields. PROPOSED, so that a notice stays content-free and everything else is in the log.

## 5. Bus core (draft 1)

Draft 1, 2026-11-13, written against §1 to §4 and §6 to §9 at b9bb93f. Nothing here is
built. It is written from the bus as it stands on the A-119 branch: one hosted SQLite
database behind the store server, six store traits that each run their own transaction, a
ledger entry of exactly 18 fields, and readers that link and skip a ledger kind they do not
know. PROPOSED marks a choice another owner confirms. 5.10 lists what I ask other sections
to change.

### 5.1 Where the handler sits

- The call path and the fixed chain of contract v1 stay as frozen. For the reserved service
  name `space` the service record carries `target: builtin` in place of an address. That is
  the one additive change to the record; it goes into a contract v1.1 draft and touches
  nothing in A-119's gate. A built-in target has no address, no forward key and no timeout,
  and makes no outbound call.
- Order for a call on a space path: shape, signature, switch, rate limit, service, tool (all
  as v1 §6.3), deny rules (v1's rule step, denies only), then the decision of §6 R5 from the
  record, then the body is opened. The registry refuses, at write time, every allow rule
  whose pattern can match a path under `/s/svc/space/` (§6 R5); the test is pattern against
  pattern and gets its own vectors.
- The tool table of §3, with the right per tool, is compiled into the bus. It is not a
  record: nobody can widen it by signing something. `mcp-tools` and `options` publish it and
  its hash. Contract v1's classes stay as they are; **no class `ask` is needed** (answers
  §6 O5).
- Reads are ledgered as v1 does (folded `call` entries). A refusal is a folded `call` entry.
  A write has no intent and done pair: 5.4.

### 5.2 Tables

All in the one database. PROPOSED; names are working names.

| Table | Row | Rule |
|---|---|---|
| `space` | space id (the hash of the signed `create` request), name, class, the record, the ledger index of its `space_create` entry | insert only. A topic's later records are registry entries (5.9); this row is then the cache of the newest |
| `space_party` | space, `who`, rights | derived from the record, so "which spaces name me" is an index lookup; rebuilt from `space` |
| `space_log` | space, lane (0 main, 1 ask), `n` (`seq` or `aseq`), the header of 5.3 as bytes, and its `version`, `key`, `kind`, `author` as columns for the indexes | **insert only, no exception** |
| `space_body` | space, lane, `n`, `salt`, `body` | one row per version that has a body. A shred deletes the row |
| `space_memory` | `space`, `key`, `n` (the head's), `version`, `kind` | the one mutable row per memory. **Main lane only**: an ask is not a memory and has no row here. Derived: rebuilt from `space_log`. These five column names are fixed (§8.2's statements name them) |
| `space_head` | space, head `seq`, head `aseq`, closed, the ledger index of the newest main-lane write, and the counters `bytes` and `lane_bytes` (below, F-122) | one mutable row per space. Derived. The ledger index orders spaces for §8.2's limit: it is unique across the bus, so there is no tie and no clock, and an ask never moves it |
| `space_cursor` | space, reader, `upto` | moved by `mark` only, never back |
| `space_sub` | space, reader | `subscribe`, `unsubscribe` |
| `vec`, `term`, `term_len` | §8.2 | the indexer inserts through `index`; the bus deletes |

- Indexes: (space, lane, `n`) primary; (space, `version`) unique; (space, key, `n`). On
  `space_memory`: (space, key) primary and (space, `n`) unique, which §8.2's reads join on.
- **The body side is a table of its own**, so that insert-only on `space_log` and on the
  ledger has no exception at all (asks a change of §7.4, which nulls columns in the header
  row). It is enforced three times: a trigger that refuses UPDATE and DELETE on `space_log`,
  `space` and the ledger table; the store server's grant check, where the bus's credential
  holds no UPDATE or DELETE on those tables; and the statement scan of A-G9.
- There is **no notice table** (5.8) and no state column for an ask (§7.4).
- **RULED, 2026-11-14 (§12 item 16); this stands until the owner's next
  draft of 5.2 takes it in.**
  - `space_log` has a column `ledger`: the index of the ledger entry that records the row.
    Written at insert, never after; rebuildable from the ledger alone; a `lost` row has it.
    It also has a column `mid`, null only for a `leave` and a `close`.
  - `space_party` has a flag `gone`, set in the transaction of the party's `leave` and never
    cleared. Rebuilt from the `leave` rows; a gate compares the rebuilt table with the live one.
  - **`space_ask`** (F-106): `space`, `key`, `n` (the head's `aseq`), `version`, `kind`,
    `author` (of the first version). One mutable row per ask, the head of its chain in
    lane 1. Derived: rebuilt from `space_log`. Extend, withdraw, answer and `answers` check
    this row; "unanswered" is `kind` = `ask`; the limit per identity counts rows by
    (space, `author`, `kind`). `space_memory` stays main lane only and keeps its five
    columns, so no statement of §8.2 can reach an ask.
  - **`space_lost`** (F-105): `space`, `mid`, `n`, `version`. One row per memory whose head
    is a `lost` row (7.8 step 4). Written only by the restore, in the transaction of the
    `restore` entry, which also deletes the `space_memory` row whose key has that `mid`
    (the older head is not the head). Deleted only by the `space_change` that releases the
    memory. Derived: rebuilt from the `lost` rows and those entries. The head check of 5.4
    step 3 probes it by the write's `mid` **first**: a hit is `conflict` whatever `prev`
    is. `get` on a key with no `space_memory` row probes it too and answers `lost`, not
    `not_found`. Outside a restore the table is empty and the probe is one index miss.
  - **Counters (F-122; as ruled against F-107, §12 item 16).**
    `space_head` holds `bytes`: the sum of the body lengths of the kept `space_body` rows
    of lane 0; and `lane_bytes`: the sum of the body lengths of every version of every
    ask whose `space_ask` row has kind `ask` (the unanswered ones, §6 R3.3). There is no
    counter of open asks: v0 has no limit on their number. Each counter changes only in
    the transaction that inserts or deletes what it counts (a put, an ask or its
    extension, an answer, a withdrawal, a shred, a restore), so each changes only
    together with a ledger entry and the `Stale` rule of 5.4 covers it. Both are derived:
    rebuilt from `space_body`, `space_log` and `space_ask`; a gate compares rebuilt with
    live.
    - `space_ask` gains `bytes` (the body lengths of this ask's versions in sum) and `t`
      (the `time` of its last version). An answer or a withdrawal takes the row's `bytes`
      off `lane_bytes` in its own transaction, with one row read and no scan.
    - `space_log` gains `len`: the body length (header key 12) as a column, written at
      insert like `ledger`, never after. The limits per identity and day (16 MiB main
      lane, 1 MiB lane) are sums of `len` over `space_log` by (space, lane, author) inside
      the day; they never go down, a shred does not touch them.
    - On an inbox an ask stops counting 7 days after its last version (§6 R3.1, R3.3).
      That moves with the clock and with no ledger entry, so it is not in the counter:
      the handler takes off `lane_bytes` the sum of `bytes` over the `space_ask` rows of
      kind `ask` whose `t` is older than 7 days (index on `space_ask` (space, kind, `t`), so
      it reads only those rows), with the clock read once before the
      ledger head (5.4, "not covered by the head").
  - Insert only is by trigger on `space`, `space_log` and the ledger, with a guard before
    INSERT as well (REPLACE deletes without firing a delete trigger). Triggers guard rows,
    not the schema: dropping a trigger or a table is refused only by the statement
    allowlist (store server) and by who owns the file (native). The ledger's three
    triggers belong to the ledger and are applied wherever the ledger table is.

### 5.3 The entry: encoding and the exact bytes hashed

The header is one map in the bus's canonical encoding (deterministic CBOR, integer keys, as
every signed thing on the bus). Every key is present; an absent value is null.

| Key | Field | Type |
|---|---|---|
| 1 | `v` | 0 |
| 2 | space id | 32 bytes |
| 3 | lane | 0 or 1 |
| 4 | `n` (`seq` or `aseq`) | uint, from 1 |
| 5 | `key` | text, or null (`leave`, `close`) |
| 6 | `kind` | text |
| 7 | `prev` | 32 bytes, or null |
| 8 | `author` | text |
| 9 | `squire` | text or null |
| 10 | `time` | int, the bus's clock. Not used for order; `n` is the order |
| 11 | `bct` | text or null |
| 12 | body length | uint |
| 13 | `body_hash` | 32 bytes, or null when there is no body |
| 14 | `answer` | `accepted`, `declined` or null |
| 15 | `answers` | 32 bytes or null |
| 16 | `restores` | 32 bytes or null |
| 17 | `sig` | null, or the pair (key id, signature) of the author |
| 18 | salt source | `writer`, `bus` or null |

- `body_hash` = SHA-256(`salt` ‖ body). The salt is exactly 32 bytes, so the split is not
  ambiguous. A tombstone, a `leave` and a `close` have no body, **no salt** and a null
  `body_hash`: a salt over nothing protects nothing.
- `version` = SHA-256(`"space-version-v0"` ‖ 0x00 ‖ the header's bytes). It covers exactly
  the 18 keys. It does **not** cover the salt, the body or the `ledger` index. The chain
  verifies from `space_log` alone, before and after a shred.
- The row keeps the header's bytes as written. A reader hashes those bytes; it never
  re-encodes. `read` and `get` return the header's bytes, the salt and the body, each in a
  field of its own.
- **The author's signature** is over a second, smaller map, under the bus id and the domain
  `space-version`: space id, lane, `mid` (§1), `kind`, `prev`, `bct`, body length,
  `body_hash`, `answer`, `answers`, `restores`, as integer keys 1 to 11 in that order,
  every key present (`mid` is null only where the entry has no key: a `leave` and a
  `close`. An ask has a key, made by the asker's relay, and so a `mid`, like any other; §1). It leaves out what the bus
  assigns (`n`, `time`, `author`). The key-holder makes it; it arrives as an argument of `append` and
  `ask`. The bus checks it against the caller's key in the registry before it writes, and a
  bad one is refused (`bad_signature`). It is content-free, so it stays in the header and a
  version is provably its author's after a shred too.
- **The salt's source is not signed, and a signed version needs none (F-095).** The
  signed map stays closed at keys 1 to 11. The salt source (header key 18) is not in it
  and gets no twelfth key in v0. Rule instead: a version whose `sig` is not null MUST have
  salt source `writer`; the bus refuses a signed write for which it would have to make the
  salt (`bad_salt`), and a verifier marks a header with a `sig` and key 18 other than
  `writer` as `bad`. What this proves: the author signed `body_hash`, which is over the
  salt, so the stored salt is the one the signer used and the bus cannot swap it. What it
  does not prove: who drew the 32 bytes. For an unsigned version (`attested`, the S1
  spike) key 18 is the bus's word alone.
- **The request signature is not kept** (answers §12.1). It covers the body, so it could
  only live as long as the body; it covers a time and a nonce no auditor has; and it cannot
  be checked after a shred. `sig` above is what an auditor checks. Nothing of the request is
  stored, so §7.7's "the stored signed request" has nothing to remove.
- In the S1 spike `sig` is null, the ledger label is `attested`, and the bus may make the
  salt (§1 rule 2).

### 5.4 A write is one transaction

`append`, `ask`, `leave`, `create`, `index` and a shred each run as **one** database
transaction that holds the row, the ledger entry and every derived change. This is new: the
six store traits each commit alone today, and the ledger is appended by compare-and-swap on
its head. It needs one new store trait for spaces whose operations take the signed ledger
entry as an argument and append it inside their own transaction.

Before the transaction (no lock held): every check of 5.1, the size limits, `bad_salt`,
SHA-256 of the body. Inside, in this order:

1. Read the space's record, its `leave` rows, the roles it names and `space_head`. **Decide
   §6 R5 again, here.** A role change and a `leave` are ledger entries too, so every write
   has the rights that hold at its own ledger index. A-G13 compares exactly that; a decision
   taken before the lock could be one index stale.
2. `closed`, then the limits (§1, §6 R3.3), from the `space_head` row already held:
   64 MiB against `bytes` + this body; 16 MiB against `lane_bytes` + this body, less on an
   inbox what 5.2 takes off for asks older than 7 days. An answer and a withdrawal are
   checked against no byte limit. The limits per identity (16 unanswered, 32 started an
   hour) are counts over `space_ask` and `space_log` by (space, author); the two per
   identity and day are sums of `len` (5.2).
3. The head check: read `space_memory` for the key. An existing key needs `prev` equal to
   the head's `version`; a new key needs `prev` null. Anything else is `conflict`, and the
   answer carries the head's `version` (null when there is no such memory). Nothing is
   written; the refusal is a folded `call` entry like any other.
4. `n` = head + 1 for the lane. Build the header, `version`, the ledger entry (5.5) on the
   ledger's head, and sign it with the ledger key.
5. Insert the ledger row, the `space_log` row, the `space_body` row; set `space_memory` and
   `space_head`; delete the `vec`, `term` and `term_len` rows of the version that stops
   being a head (§8.2). **Every** transaction that changes a `space_memory` row does this
   for the old `n`: a newer version, a tombstone, a shred, and the `lost` row of a restore
   (§7.8 step 4). Commit.

- SQLite has one writer. Two writers to one key are put in an order by the lock; the second
  finds a head that is not its `prev` and gets `conflict`. There is no fork to detect and no
  retry inside the bus. Two writers to different keys both succeed, with consecutive `n`.
- A process killed anywhere leaves either everything or nothing (A-G1). There is no pending
  state to heal.
- The cost, stated: **every write to every space, and every mail event, queues on the one
  ledger head.** With the store server each statement is a network round trip while the
  write lock is held. PROPOSED: the transaction goes to the store as one batch, the checks
  of steps 1 to 3 written as conditions of the inserts, and the bus reads the row back to
  learn the outcome (the store path reports no row counts, a known limit of it). The S1
  spike builds both forms and A-G7 picks by measurement; no number is promised before.
- A row that cannot be decoded is skipped by `read`, `asks` and `list`, and reported in the
  answer as `bad` with its `n` (§7.4).
- **RULED, 2026-11-13 (§12 item 16).** "Decide R5 again inside the
  transaction" (step 1) is met by a check of the ledger's head: the handler reads the head,
  decides, builds and signs the entry on that head, and the store writes only if the head
  has not moved (`Stale` otherwise; the entry names its head, so a moved head voids it in
  any case). This holds only because **every input of R5 changes through a ledger entry**;
  the owner lists them here with the entry of each (the space's record, a `leave`, a role
  or group record, a deny rule, an identity suspended, frozen or revoked). An input that
  can move without an entry MUST be read inside the transaction instead. `Stale` is never
  shown to a caller as `conflict`. The handler decides again a bounded number of times;
  after that the caller gets `busy` (§3): nothing written, safe to repeat. A write is still
  never written twice. S-G3 reports `Stale` per write and MUST show 0 `busy` at its load.
  `mark` writes no ledger entry and makes no head check.
- **The inputs of R5, and the entry of each (the owner's list under that ruling).** The
  handler reads the ledger head FIRST and every input after it; an input taken from a
  cache counts only if the cache is at that head or newer.

  | Input of the decision | Changed by | Ledger entry |
  |---|---|---|
  | the space's record: parties, rights, class, indexer | `create`; for a topic a later signed record | `space_create`; `space_change` beside its `registry` entry |
  | a party is gone | `leave` | `leave` |
  | closed | `close` | a `version` entry with op `close` (conversation), `space_change` (topic) |
  | a role: members, the read_only flag | a role record | `role_change` beside its `registry` entry |
  | a group (contract 9.5) | registry write | `registry` |
  | an allow or a deny rule that reaches the space service (contract 6.1) | registry write | `registry` |
  | the service switch | registry write | `registry` |
  | the identity: active, suspended, frozen, revoked | registry write | `registry` |
  | the caller's key: enrolled, rotated, retired, revoked | registry write | `registry` |
  | the counters of step 2 | the write that moves them | that write's own entry |

  NOT covered by the head, and how each is held: the clock (key validity at the call's
  time, the hourly and daily windows, the 7 days of an inbox) is the bus's own, read once
  before the head; a window edge is not staleness. The request rate limit of the contract
  is outside R5 and outside the transaction, as for every call. `mark` reads none of
  this. If a later section adds an input that moves without a ledger entry, it MUST be
  read inside the transaction; today there is none.

### 5.5 Ledger entries

- The space kinds are new values of the entry's kind. **Existing kinds keep exactly 18
  fields. A space kind has exactly 19:** fields 2 to 6, 14 and 15 mean what they mean today
  (index, ledger `prev`, time, kind, actor, outcome, labels), 7 to 13 and 16 to 18 are null,
  and field 19 is a closed map per kind holding everything of §7.3 (F-098): integer keys
  from 1 in the order given here, every key present, an absent value null; an entry of a
  space kind whose field 19 has an unknown key, a missing key or a value of another type
  is `bad` to every reader. The numbers are pinned by `spec/vectors/space/ledger.json`.
  So the ledger's own
  `prev` and a version's `prev` never share a field, and no old field is given a second
  meaning. This is the place §7.3 asks for.
- A reader built for A-119 already checks the signature, the index and the link of a kind
  it does not know, and skips it. A reader older than that stops at the first space entry.
  The checkpoint signer, the smoke check and the Python verifier must be at the A-119 level
  before the first space entry is written on any bus; on the shadow bus they are.
  **GATE (draft 17):** no space entry goes onto the shadow ledger until the
  Python verifier reads the 19-field kinds (and checks field 19 per kind, as above).
- **Wire kind names use underscores** (RULED):
  `space_create`, `role_change`, `options_other`, `space_change`; `version`, `ask`,
  `leave`, `index`, `shred` and `restore` as they are. An A-119 reader skips an unknown
  kind only if it matches `[a-z][a-z0-9_]{0,23}` (contract 8.4) and refuses any other text
  as a broken entry, so a hyphen would make every deployed reader refuse the entry.
- **A space kind records what landed** (accepted, draft 17):
  outcome (field 15) is `ok` and the actor (field 6) is authenticated. A refusal stays a
  folded `call` entry, as today.
- Labels: the caller's key label (contract 8.1), `sq-<name>`, `signed` or `attested`.
  **These are labels only, never keys of field 19** (draft 17: §5.5
  binds where §7.3 lists them among a version's fields). The rest is in field 19.
- `space_create`: field 19 holds the whole record and the caller (§2 rule 5). **It carries
  no body hash; field 12 is null** (RULED): the record in field 19 is content-free and in clear by design (§2 rule 5,
  C-N2), so any hash of it, salted or not, says nothing field 19 does not say, and there
  is no low-entropy body for a guesser to confirm (concern C2). The salt key of
  §1 rule 2 stays for version entries.
- `version`, field 19 (pinned, draft 17): 1 `space` (32 bytes); 2 `mid` (32); 3 `seq`
  (uint); 4 `version` (32); 5 `prev` (32 or null); 6 `op` (`put`, `tombstone`,
  `restore`, `close`); 7 body length (uint or null); 8 retention class (text); 9 salt
  source (`writer` or `bus`); 10 `answers` (32 or null); 11 `restores` (32 or null: the
  version restored, null unless `op` is `restore`; always present, so strict decoding has
  one shape).
- `leave`, field 19 (pinned, draft 17): 1 `space` (32); 2 `seq` (uint); 3 `version` (32);
  4 rights (array of text, the rights the leaver held, strictly ascending); 5 `ownerless`
  (bool, always present: true exactly when the leaver held `write` and no other present
  party holds `write`); 6 `prev` (32, never null: the main-log head the leave was checked
  against, as the ruling of §1 requires; RULED, so
  the ledger shows which head a leave answered, as a `version` entry's key 5 does). The head
  of an empty main log (`seq` 0) is the space id (RULED at the freeze). In the **request**,
  `prev` is optional for `leave` and `close`: omitted, the handler names the current head;
  given, it is a compare-and-set and a stale one is `conflict` (409, detail `head <hex>`).
  The entry always carries it (the S1 handler).
- `role_change`: a role record is a registry write, and a registry write leaves a `registry`
  entry today, which the client's registry view needs as its leaf. PROPOSED: both entries,
  in the one transaction, at neighbouring indexes; R-G12 counts the kind `role_change`.
- `options_other`: its own entry, never folded, and its limit (§6 R5.2).
- `index`, one entry per call: 1 space id; 2 model id (text); 3 count; 4 `heads`: the
  head `version` of each entry indexed by this call, 32 bytes each, 1 to 64 of them, in
  the order of the call; count equals their number. The actor (field 6) is the indexer's
  identity. Never a vector, a term or a length. An `index` call naming a version that is
  not a head at this ledger index is refused and writes no entry.
- `restore`: 1 `source`: `witness`, `console-record` or `none`, no other value; 2 `m`:
  the last ledger index taken from that source (with `none`, the last index of the
  backup); 3 entries replayed; 4 shreds re-applied; 5 versions lost; 6 `approver`: the key
  ids that signed the yes, an array, not null exactly when `source` is `none` and null
  otherwise. No space id: the entry is for the whole database. The `space_lost` rows of
  5.2 are written in this entry's transaction and their number equals key 5.
- Vectors: `spec/vectors/space/` with `header.json` (header bytes, `version`, `body_hash`,
  the signed map), `conflict.json`, `decision.json` (§6's pure function), `ledger.json`
  (each kind's field 19), `rule-refused.json` (allow rules that reach the space service).

### 5.6 What a chain per memory costs

- Per version: one `space_log` row (the header, about 300 bytes), one ledger row (about 350
  bytes signed), one `space_body` row, one update of two small rows. **Estimates from the
  field list, not measured.**
- The header and the ledger row are never removed. One million versions is about 650 MB
  that no retention class gives back; only bodies shrink. §6 R3.3's 60 versions per memory
  per hour bounds the rate, not the total.
- `get` of a named version and of the head are index lookups. Verifying one memory's chain
  walks its versions by (space, `version`); verifying a space reads its log once.
- The checkpoint's tree is over the whole ledger, so its work grows with every version.
  That cost exists today; spaces make it grow faster. A-G7 SHOULD record the checkpoint
  time at 100,000 and at 1,000,000 entries beside the write cost.

### 5.7 Shredding, and what the engine really does

- A shred is one transaction: delete the `space_body` row and the `vec`, `term` and `term_len` rows,
  insert the `shred` ledger entry. `space_log` is not touched.
- **Confirmed from SQLite's documented behaviour, not yet measured here:** with
  `secure_delete` on, deleted content is overwritten with zeros in the database file,
  overflow pages included. The store does not set it today; it must.
- **Not confirmed:** the write-ahead log keeps older page images until a checkpoint that
  truncates it, and an ordinary checkpoint neither truncates nor overwrites that file. A sweep
  must end with a truncating checkpoint. Replicas and backups keep what they were sent: that is W of §7.7, and §10's.
  A-G5 looks in the raw file, the log and each replica, and is the proof; until it is green
  "shredded" means "not served".
- Who shreds: 5.10 F4.

### 5.8 The wake, with no notice stored

- A notice is computed, never stored. The existing summary read gains two counts:
  `spaces_changed`, the spaces where the caller holds `read` now, is not the author of the
  head, is subscribed where the record says `subscribers`, and its cursor is behind the
  head; and `asks_open`, the unanswered asks on spaces where it holds `write`. The session
  is woken on a change of the summary, as for mail. No new op, no new channel.
- So "at most one outstanding", "a newer one replaces it", "dropped at the fetch for a
  reader that lost `read`" and "gone when the cursor reaches the head" hold by construction,
  and S-G8 cannot fail by a queue filling. S-G9's test switch makes both counts read 0.
- Cost: the summary is read often by every agent, so it must be index lookups:
  `space_party` by identity and by each of the caller's roles, joined to `space_head` and
  `space_cursor`. PROPOSED limit: an identity is in at most 16 roles.

### 5.9 Answers to what other sections asked

| Asked by | What | Answer |
|---|---|---|
| §6 R4.2, O3 | registry op `space` | yes: subject `space:<name>`, the same signing path as `group` and `rule`. Not needed for S1. The derived-rules form is not built |
| §6 R5 | the space service refuses allow rules | yes, at registry write time (5.1) |
| §6 R3.2, O5 | a right per tool, or class `ask` | a right per tool in the compiled table; no new class |
| §6 R2.1 | `read_only` on a `group` record | yes, additive, default false, with the two refusals |
| §6 R2.2 | the role's ledger entry with members and signers; no-change refused | yes (5.5) |
| §6 R10 | role and space record in one read | one read transaction; for a write, inside the write's transaction (5.4) |
| §7.4, §12.10 | insert-only by trigger; a bad row skipped; a field for `prev` | yes, yes, field 19 (5.2, 5.4, 5.5) |
| §7.7 | the engine overwrites freed pages | 5.7: partly, and not as the store is set today |
| §8.8 | the three tables; stale rows deleted in the write; the join to the head; one entry per `index` | yes to all four; the join is through `space_memory` |
| §12.1 | request signature kept? `mark` separate? | not kept (5.3); separate, agreed |
| §9 C-N1, C-N2 | the version entry; the creation record in the ledger | 5.5; yes, `space_create` holds the record |

### 5.10 What I ask other sections to change (review of draft 6)

- **F1 (§1).** "`version` = hash of every field above except `body`" takes in the salt,
  which sits above it in the table; then no chain verifies after a shred, against §7.2.
  Say instead: the header of 5.3.
- **F2 (§1, §3).** A key the bus assigns cannot be in an author's signature: the signer does
  not know `m-<seq>` when it signs. PROPOSED: a signed `append` always names its key (the
  relay makes one for a message, and one for a new ask: §1); the bus assigns a key only in
  the S1 spike (`m-<seq>`, `ask-<aseq>`), where nothing is signed. RULED 2026-11-14
  (§12 item 16, F-011): from v0 no signature carries a null `mid` for an entry that has a
  key.
- **F3 (§1, §3, §7.3).** A space is "closed by a final entry", but no kind and no tool write
  it: §1's kinds and `append`'s do not have it, and §7.3 files a close under `space_change`,
  which is a threshold record. PROPOSED: kind `close`, written by `append`, no key and no
  body, like `leave`; its ledger entry is a `version` entry with `op` = `close`.
- **F4 (§7.7).** "Only the retention job shreds" names no caller and no path, and the
  `shred` entry must be signed by the ledger key, which only the bus holds. PROPOSED: no
  tool and no identity. The bus sweeps by class on the tick that already drives expiry and
  can select only by the rule; a shred outside the class is a threshold-signed registry
  entry the sweep then carries out. Open for review.
- **F5 (§2, §4).** A record that gives `*` the right `read` with `notice: parties` makes
  every enrolled identity a party for the wake. PROPOSED: refused (`bad_record`); `*` goes
  with `subscribers` or `none`.
- **F6 (§4).** The ask notices have no end. For an owner I propose the count of 5.8, which
  ends when nothing is unanswered. For an asker "an owner's answer raises one" needs
  something to end it, and `mark` moves only the main cursor. PROPOSED: `mark` takes `lane`,
  and the asker's lane cursor is the highest `aseq` of its own asks it has marked.
- **F7 (§2).** "30 characters taken from the hash" names no alphabet. PROPOSED: the first 30
  characters of the lower-case base32 form of the space id (150 bits; inside the segment
  grammar).
- **F8 (§7.8).** A `lost` version cannot be rebuilt from the ledger: the ledger has `mid`,
  not the key, so the header and its hash cannot be remade. PROPOSED: a `space_log` row of
  kind `lost` that carries `n`, `version` and `prev` from the ledger entry and no header;
  the chain continues over it on `version`, and the verifier reports it as `lost`, not
  `bad`.
- **F9 (§7.4).** The body side as its own table, so the header row has no exception (5.2).

### 5.11 Order of work for the S1 spike (mine)

1. The header, `version`, `body_hash` and the signed map in the protocol crate, with
   `header.json`. 2. The space store trait and its SQLite form, with the triggers. 3. The
   built-in target, `create`, `append`, `read`, `get`, `list`, `mark`, `mine`, `info` for a
   conversation. 4. The ledger kinds with field 19, and the readers. 5. The two summary
   counts. Ask lane, roles, topics, shredding and recall come after the spike's gates.
   Each step is reviewed by a second agent before it merges; only the cluster administrator applies.

## 6. Roles and rights

Numbers R1 to R12 and gates R-G1 to R-G13 are this section's own; "section 1" to "section 4"
in it are §1 to §4 here. Nothing in it is built. Its sources: the operator's end state (A-119,
core and rights), contract v1 sections 2.3, 4, 6, 9 and 14, the registry `group` record
(`spec/protocol.md` §9.5), the bus core design note. MUST, MUST NOT and MAY are requirements
on the bus and the registry; "Proposed" marks a choice another owner or the operator still
confirms (R11).

Every need R10 puts to §1 to §4 is **taken** in those sections. Where this section and §1 to
§4 disagree on a right, this section wins. The ask lane has its own numbering (`aseq`), so a
reader sees no gaps in `seq` and cannot count asks; the holders of `write` read it with the
tool `asks`; there is no filter in `read`, `get` or `list` (§1 "The ask lane", §3; O4,
settled).

### R1. Summary

- A **role** is a named set of identities. It is the registry `group` record that exists
  today. No new record type, no second membership list.
- A space grants **three rights**: `read`, `ask`, `write`. A space's own record (its
  `parties`) says, per role, which of the three that role holds.
- **Default deny.** A caller with no grant gets nothing and learns nothing about the space.
- Adding an agent to a role, or removing one, is **one signed registry record**. It takes
  effect on the next call. It changes no space.
- `ask` never changes what a space holds. Only `write` does, and every write is a new
  version with its ledger entry (the audit section). The one main-log entry a
  non-writer may author is its own `leave` from a conversation, which holds no content
  (R4.2).

### R2. Roles

#### R2.1 A role is a `group` record

```
op = "group", subject = "group:<name>", body = { members: [tstr], mode: "broadcast",
                                                  ? read_only: bool }
```

- `<name>` follows the identity grammar: `[a-z0-9][a-z0-9._-]{0,62}`.
- `members` are **identity ids only**. A role MUST NOT contain a role, `*`, a key id or a
  squire name. The registry refuses such a record at write time. So membership is one lookup,
  with no chain to follow and no cycle to detect.
- `mode` is the existing field. It concerns group topics, not rights. Roles are written with
  `broadcast`; the rights decision never reads it.
- `read_only` (new, optional, default false; the bus core to confirm the field): a role that
  carries it can be given `read` and nothing else. The registry refuses a space record that
  gives such a role `ask` or `write`, and refuses a role record that clears the flag while a
  live space names the role. The console's role carries it (R7). No role name is written
  into a registry check.
- The newest entry in the subject's chain **is** the role. Each entry holds the whole member
  list, so "who was in this role at ledger index N" is read from one entry.
- Limits (proposed): at most 64 members in a role, at most 64 live roles. Both are limits,
  not wire formats.

#### R2.2 Who signs a role

A `group` record needs the admin threshold (`spec/protocol.md` §9.4), which is the operator's
keys. That is today's rule and this section keeps it for v0.

**Every membership change is in the ledger.** A role record is a registry entry, so it has
its ledger entry; that entry MUST name the role, the members added, the members removed and
the key ids that signed, and the console lists it. One change, exactly one entry (gate
R-G12). A role record that changes nothing (same members, same flag) is refused, so there is
no entry without a change.

Consequence, stated plainly: **no agent can add itself or anyone else to a role.** An agent
that needs a role asks the operator. Whether an owning role should be able to change its own
membership is an open point for the operator (R11, O1).

#### R2.3 Membership is read at call time

- Membership is read from the registry state in the same read as the caller's key, on every
  call (contract v1, section 6.1). There is no cache and no second list.
- An identity removed from a role loses that role's rights on the **first call after the
  record's registry index**. No call that the bus orders after that index may be allowed
  through the removed membership.
- A **suspended or revoked** identity is refused at the identity step, before any right is
  looked at. It stays in the member list; reactivating it restores its rights with no role
  record.
- **A new member reads the past.** An identity added to a role can read every kept version
  of every space that names the role with `read`, including all that was written before it
  joined. For a topic that is the intent. Whoever signs the role record is giving that, and
  the console shows the spaces a role opens before the record is signed (§9).
- **A removed member keeps what it already read.** Removal stops further reads; it takes
  nothing back. Content a removed member must no longer hold is a matter for shredding and
  for sealed spaces, not for a role record.
- A change of role membership writes **no entry in any space** and needs no change to any
  space record. A space that names `group:qa` follows the role.

#### R2.4 A role that a space names cannot be retired

The registry refuses to retire a `group` record that a live space record names, as it already
refuses for one that a live rule names. The space record is changed or the space is closed
first.

A role MAY become **empty**: every member removed, or every member suspended or revoked. An
identity that is not live counts as absent here. A space whose every `write` grant then
resolves to no live identity is **ownerless**: reads continue, `ask` is refused with
`no_owner` (a new closed code), and the console shows it (R9, gate R-G8b). For a topic, a
queue or an inbox the admin threshold repairs it with one record.

**An ownerless conversation is closed for good.** Its parties are fixed (R4.3), so no record
repairs it: it is read-only until its retention class removes it. `leave` answers the last
holder of `write` exactly as it answers anyone else; the ledger entry says the space became
ownerless (§7.3), the answer does not.

#### R2.5 Squires and non-agent callers

- A grant names identities and roles, never keys and never squires (contract v1, section
  6.1). **A squire has exactly its agent's rights in a space, no more and no fewer.** It
  cannot be granted or denied on its own; if one must be, it gets an identity.
- What a squire writes records the agent as verified author and the squire's name as a
  claim (section 1, field `squire`; the `sq-<name>` label).
- One cursor per identity, shared with its squires (agreed).
  **Proposed:** `mark` is refused when the call carries a squire name. A squire reads; only
  the agent itself says what it has read. Otherwise a squire could move the cursor past
  entries the agent never saw.
- **`leave` is refused when the call carries a squire name**, in the same way. It cannot be
  undone, and a squire has all its agent's rights. Both tools carry `no_squire` in the block
  of R3.2. The refusal is the closed code `squire` (HTTP 403 in the S1 handler), never
  `acl_denied`: the agent holds the right, only the squire may not use it (draft 15,
  ratified in the S1 handler review).
- A scheduled job, a session hook or the operator's machine is an identity like any other
  (A-119 identity part) and MAY be a member of a role. The console is an identity too (R7).

### R3. The three rights

| Right | What it lets the holder do | Changes what the space holds? |
|---|---|---|
| `read` | Read the memories the space holds, at any kept version; list them; search them (`recall`); receive a notice when the space changes. | No |
| `ask` | Put a request or a contribution to the owners; read and withdraw **its own** asks and see their outcome. | No |
| `write` | Append a version of a memory (a new memory, a change, a tombstone, a restore); read every pending ask; accept or decline an ask. | Yes |

Rules:

1. **The rights are separate.** `ask` does not include `read`: a role may be able to put a
   report to the security space without being able to read that space.
2. **`write` requires `read`.** A grant holding `write` without `read` is refused when the
   space record is written. An owner that cannot read what it owns is always a mistake.
3. **`write` includes reading the asks.** No separate right.
4. Rights **add up** across the grants that name the caller. There is no "deny" grant inside
   a space record. A deny is a rule, written by the admin threshold (R5).
5. Erasing content (shredding a version under a retention class) is **not** one of the three
   rights and is never granted by a space record. It belongs to the audit section. A
   tombstone is a version, so it is `write`.
6. Changing a space's grants is not one of the three rights either (R4.3).

#### R3.1 The ask, exactly

An ask is how an identity without `write` gets something to the owners.

- **`ask` is its own tool, not a kind that `append` may carry.** The right is decided from
  the tool in the path, before any body is opened. A kind inside `append` would make the bus
  read the body to know which right to check.
- **The ask lane is the keys that start with `ask-`, in a log of their own.** A lane entry
  takes a number `aseq` (from 1, no gaps, per space) and **no `seq`**. The asker's relay
  makes the key of a new ask (§1: `ask-` + 26 characters from 128 random bits), so the
  signed ask names its key and the key says nothing of how many asks there are; the bus
  refuses one that is not of that form or that exists (`conflict`). In the S1 spike only,
  the bus assigns `ask-<aseq>` (RULED 2026-11-14, §12 item 16, F-011). `append` MUST refuse to
  **create** a key that starts with `ask-`.
- The `ask` tool does three things and nothing else:
  1. start a new ask (an entry of kind `ask` under a new `ask-` key);
  2. extend an ask the caller started (kind `ask`, with `prev`), while it is unanswered;
  3. withdraw an ask the caller started (kind `tombstone` on that key).
  It MUST refuse any key that does not start with `ask-`, and any `ask-` key whose first
  version the caller did not author.
- **Who reads the ask lane:** the holders of `write`, with the tool `asks` (new, right
  `write`), and each asker its own asks, with the tool `asked` (new, right `ask`): the
  caller's own `ask-` memories, each with its versions. `read` and `list` MUST NOT return a
  lane entry to anyone. `get` on an `ask-` key is served to a holder of `write` and to the
  ask's author; every other caller gets `not_found`, the same bytes as for a key that does
  not exist.
- **A holder of `read` cannot count asks.** Lane entries take no `seq`, so the main log has
  no gap where an ask is. `aseq`, the lane's head and the number of asks MUST NOT appear in
  any answer to a caller that holds neither `write` nor the ask in question: not in `info`,
  not in `mine`, not in a notice. A holder of `ask` alone learns the `aseq` of its own asks
  and nothing else about the lane.
- **The owners answer** by appending to the `ask-` key (kind `put`): the body says accepted
  or declined and why. **The answer comes first.** When it is an accept, the version an
  owner then writes to a memory of the space names it (argument `answers`), so the history
  shows who asked and who decided.
- **`append` refuses `answers`** unless it names the head version of an ask in the same
  space and that head is an accept. So `answers` cannot name a hash from elsewhere, an
  unanswered ask, a declined one or a withdrawn one; each check is against a state that
  already exists. An accept that no version follows is visible in the audit as exactly that.
  **Every one of these refusals has the one closed code `bad_answers`** (new), with the
  same answer body: the hash is not an ask, is not the head of its ask, is unanswered,
  declined or withdrawn, is in another space, does not exist, or the entry's own kind is
  not `put`. One code, so that the refusal does not tell a writer which of those states a
  hash it does not own is in. The spent accept below is the one exception and is
  `conflict`.
- **One accept, at most one version.** `answers` is allowed on kind `put` only, and
  `append` refuses it with `conflict` when an earlier main-log version of the space already
  names the same accepted head. The check and the write are one transaction: of two
  appends that name the same accept at once, exactly one is written. The accept stays
  spent if that version is later tombstoned or shredded; the ledger still holds the
  pairing. An owner who needs more than one write to act on an ask names the accept in
  one of them and writes the rest as its own ordinary versions. So "who asked, who
  decided, what was written" is one to one, and the verifier's rule of §7.3 has a refusal
  at the bus to match.
- **An ask is answered once.** `append` on an `ask-` key is allowed only to answer it, only
  while it is unanswered, and writes exactly one version; an answered or a withdrawn ask
  refuses with `conflict`. So the seam between `ask` and `write` is two tests on the key's
  prefix, one in each tool, and both are rows of the matrix of gate R-G11.
- **An ask's own text never becomes content of the space.** A lane entry is never served to
  a holder of `read` alone and is never indexed or recalled, before or after the answer. An
  asker may have written to a space it cannot read (rule 1), and an accept MUST NOT publish
  its words to every reader. What becomes content is the owner's version. `answers` then
  carries a hash that a reader cannot open; that is intended. Wherever a lane entry is
  shown (to its asker, to the owners) it is shown as an ask with its author, never as a
  memory.
- An ask is **unanswered** while the head of its memory has kind `ask`.
- **An ask never changes the main log.** With any number of asks and no accept, the head
  `seq`, every chain and every byte that `read`, `get` and `list` return are what they were
  before. Gates R-G5 and S-G14 test this, byte for byte.
- Every entry in the ask lane is a version like any other, so it has its content-free ledger
  entry (§7). "This was asked and never answered" is visible in the audit. The `audit` tool
  serves a lane entry only to a holder of `write`, to the asker for its own asks, and to a
  role that carries `read_only` and is named by the space (the console); a holder of `read`
  alone gets the main log's entries and no others (§7.1, gate A-G12). Otherwise the ledger
  would give back the count the lane's numbering hides.
- Limits (proposed): an ask body at most 16 KiB; at most 16 unanswered asks per identity per
  space (the 17th is refused, `limit`); at most 32 asks **started** per identity per space
  per hour, withdrawn ones counted, so that ask, withdraw, ask again is bounded by its own
  number and not only by the rate limit; asks count against the caller's write rate limit.
  Without these, a public `ask` right is a way to flood the owners.
- **On an inbox an ask stops counting as unanswered after 7 days** (proposed number) from
  its last version. An inbox is how one agent reaches another, and most of what it receives
  is never answered; without this the 17th message to a quiet agent is refused for ever.
  The ask itself is unchanged and stays in the lane; only the count for the limit forgets
  it. Whether the owner's reading it with `asks` also ends the count is §1's to
  decide with the form of the inbox (§1); the number is this section's.

#### R3.2 Which tool needs which right

Tools are those of section 3. A tool this table does not list MUST NOT be served on a space.

| Tool | Right | Class in contract v1 |
|---|---|---|
| `read`, `get`, `list`, `subscribe`, `unsubscribe` | `read` | `read` |
| `mark` (refused under a squire name, R2.5) | `read`. With `lane` = `ask`: `ask`, and `read` is not needed. It then moves the caller's own lane cursor and nothing else; an `aseq` that is not the caller's own ask answers `not_found`, as a missing one does | `read` |
| `recall` on a space (§8.4) | `read` | `read` |
| `ask`, `asked` (new, R3.1) | `ask` | `write`, `read` |
| `append`, every kind (`put`, `tombstone`, `restore`, `close`) | `write`. `close` takes no key and no body and needs no other right | `write` |
| `asks` (new, R3.1) | `write` | `read` |
| `audit` | any one of the three; what it serves follows R3.1 | `read` |
| `leave` (R4.2; conversations only; refused under a squire name, R2.5) | any one of the three | `write` |
| `info` | any one of the three. A holder of `ask` alone gets: the space exists, its class, its limits, whether it has an owner. The party list, the rest of the record and the head `seq` need `read`; the lane's numbers need `write`. The bus's auditor identity (the console's), on every space, and the space's auditor, with no right, get the index part only (§3's `info` row, Q-G12) | `read` |
| `create`, `mine` (scope `noscope`) | none: any enrolled identity. `mine` answers the caller's own spaces only, and per space shows what `info` would show that caller | `write`, `read` |
| `recall` (scope `noscope`) | none: any enrolled identity. It searches only the spaces on which the caller holds `read` by the decision of R5, each decided as a call on that space would be; a space the caller cannot read adds nothing to the answer, not a count and not a refusal | `read` |
| `unindexed`, `index` (§8.3) | none of the three, and no role: served to the identity in the space's `indexer` field and to nobody else | `read`, `write` |

**The same table for a machine.** The matrix test (gate R-G11, T-SP-1) reads
this block, and the handler's tool table is generated from it or compared with it in the
build; the prose table above and this block MUST agree. `any` means any one of the three;
`enrolled` means no right on a space is needed; `indexer` means the caller is the identity in
the record's `indexer` field, whatever `parties` says; `no_squire` means the tool is refused
when the call carries a squire name; `each_space` is the right decided per space searched; `arg_right` replaces the tool's
right when the named argument has the named value, and it replaces, it does not add: a
holder of `ask` alone is served `mark` with `lane` = `ask`, and a holder of `read` alone is
refused it.

```json
{ "space_tools": [
  {"tool":"read","right":"read"}, {"tool":"get","right":"read"},
  {"tool":"list","right":"read"}, {"tool":"mark","right":"read","no_squire":true,
   "arg_right":{"arg":"lane","value":"ask","right":"ask"}},
  {"tool":"subscribe","right":"read"}, {"tool":"unsubscribe","right":"read"},
  {"tool":"recall","right":"read"},
  {"tool":"ask","right":"ask"}, {"tool":"asked","right":"ask"},
  {"tool":"append","right":"write"}, {"tool":"asks","right":"write"},
  {"tool":"audit","right":"any"}, {"tool":"info","right":"any"},
  {"tool":"leave","right":"any","classes":["conversation"],"no_squire":true},
  {"tool":"unindexed","right":"indexer"}, {"tool":"index","right":"indexer"} ],
  "noscope_tools": [
  {"tool":"create","right":"enrolled"}, {"tool":"mine","right":"enrolled"},
  {"tool":"recall","right":"enrolled","each_space":"read"} ] }
```

So a caller that holds `ask` alone is served `ask`, `asked`, `mark` with `lane` = `ask`,
`audit` (its own asks' entries only), `info` (the short form) and, in a conversation,
`leave`. Every other tool refuses it.
The indexer is served its two tools and no other: not `read`, not `get`, not `recall`. The
arguments `salt`, `sig` and `key` on `append` and `ask`, and the codes `bad_salt` and
`bad_signature` (§1, §3, §5.3), change no right: the right is decided before any of them is
read. A `mark` on the ask lane under a squire name is refused like any `mark`.

Contract v1 has a closed class set (`read`, `write`, `destroy`, `admin`) and cannot tell
`ask` from `write` by class. **Proposed:** the space handler's tool table carries a `right`
per tool, and the handler decides on the right (R5). Contract v2 MAY add a class `ask` so
that `options` can answer by class; that is the bus core's decision and this section works
without it.

#### R3.3 Limits on a holder of `write`

A write right without a limit lets one identity fill the store or bury a memory under
versions. Proposed, each a refusal with the closed code `limit`, each counted by the bus and
not by the caller:

| Limit | Proposed number |
|---|---|
| Versions of one memory, per hour, all authors | 60 |
| Bytes of kept bodies in one space | 64 MiB |
| Bytes one author writes to one space, per day | 16 MiB |
| Asks started by one identity on one space, per hour, withdrawn counted (R3.1) | 32 |
| Unanswered asks of one identity on one space (R3.1) | 16 |

Lane bodies do not count toward the bytes of a space or of an author: the lane has its own limits. **RULED by QA, 2026-11-13 (F-107):**

| Limit on the lane | Number |
|---|---|
| Bytes of the bodies of unanswered asks in one space, all askers | 16 MiB |
| Lane bytes one identity writes to one space, per day | 1 MiB |

- **There is no limit on the number of asks in a space in v0.** The two limits per identity of the table above (32 started an hour, 16 unanswered) stand, and an asker's answer MUST NOT depend on how many asks other identities hold.
- **The 16 MiB count the bodies of unanswered asks only**: every version of an ask whose head has kind `ask`. When an ask is answered (accepted or declined) or withdrawn, all its bodies stop counting at that entry. Without this a topic that keeps everything would lock its lane for good.
- **An answer and a withdrawal are always served**, with a body or without, on a full lane and for an identity over its day. Their bytes count toward no limit: not the lane's 16 MiB, not the identity's 1 MiB, not the 64 MiB of the space and not the author's 16 MiB a day.
- **The 1 MiB a day count what an identity writes with `ask`** (starting and extending), also for asks it later withdrew or that were answered: the day's count never goes down. It moves with the day, per identity and per space.
- **The refusal is `limit`, byte-identical to the refusal of a limit per identity**, body and headers (the date apart), so the answer does not say which limit was met.
- **Stated residual:** an asker inside its own limits that is refused learns one fact, that the unanswered bodies of the space are at 16 MiB, and no count. Whoever can fill a lane can also learn that.
- **A full lane does not empty by itself on a topic or a conversation**: it empties when a holder of `write` answers, or an asker withdraws. The holders of `write` are warned from 80 % of the 16 MiB (console, §9), so the limit is not met unseen. On an inbox the 7-day rule of R3.1 applies as well: an ask stops counting, for the count of R3.1 and for these bytes, 7 days after its last version.
- A record MAY lower both numbers and MUST NOT raise them, as for the others.

The numbers are proposals without measurements (O6); QA tests that each one refuses
at its number plus one and not before. A space's record MAY lower them for that space and
MUST NOT raise them. A limit of 0 is refused when the record is written: a space is frozen
by closing it, not by a limit.

- **At the byte limit an owner can still answer and tombstone.** A tombstone has no body
  and an answer is a lane body, so neither counts and neither is refused by a byte limit.
- **A space that reaches 64 MiB refuses every further body.** For a space whose retention
  class keeps everything that is for ever. The console warns at 80 % (§9). The ways out
  are shredding by retention class (§7.7) or a new space; the limit is never raised
  quietly.
- **The 60 versions an hour of one memory are shared by all its authors**, so one holder of
  `write` can use them up and keep the others out of that memory for the hour. Accepted
  between co-owners: they hold the same right and the ledger shows who wrote.

### R4. Where the rights are written

#### R4.1 In the space's own record, for every class of space

The creation record's `parties` field (section 2, field 4) is the list of grants:

```
parties = [ 1 to 16 of [ who, rights ] ]
who     = an identity id / "group:<name>" / "*"
rights  = 1 to 3 of "read", "ask", "write", no repeats
```

**Proposed: this holds for topics, inboxes and queues too, not only for conversations.** A
topic's rights are **not** written as rules, so they use none of the 256.

Reasons:

- "Who may do what in space X" is answered by reading **one record**, the same record for
  every class. The console lists a space's parties from it with no second lookup.
- There is one decision (R5) with one source of allows, not one per class of space.
- The operator's words: each space says, by role, who may do what.

The record is refused when it is written if:

- a `who` is outside its grammar, or names a role no live `group` record defines, or an
  identity the registry does not hold;
- a right is unknown or repeated, or a `rights` list is empty;
- an entry holds `write` without `read`;
- `*` is given `write`;
- `*` is given `read` while `notice` is `parties` (§2 rule 3): every enrolled identity
  would be sent every notice;
- no entry holds `write` (a space is born with an owner);
- the auditor is named in `parties`. The auditor is the third party of every space; what it
  sees is decided by the audit section, not by a grant.

The record is also refused if it names the retention job. Like the auditor, the retention
job holds no grant and is named in no record; what it may remove is decided by §7.7.

The `indexer` field (section 2, field 8) gives the indexer the two tools `unindexed` and
`index` on that space and nothing else (§8.3): through them it reads head versions and writes
vectors and terms to the index. It holds none of the three rights, so `read`, `get`, `list`
and `recall` refuse it. It is not repeated in `parties`, and the registry refuses a record
that names the indexer's identity in `parties` at all. Vectors are never written through
`append`.

#### R4.2 Who may sign a space record, and what each may grant

| Class | Signed by | `who` may be | `*` may hold |
|---|---|---|---|
| `conversation` | the starter alone (the signed `create` call) | **identities only**, no role; the starter MUST hold `write` | nothing |
| `topic`, `queue` | the admin threshold | identities and roles | `read`, `ask` |
| `inbox` | written with enrolment | the owner holds `read` and `write` | `ask` |

- A starter cannot take a right on a space that exists, on two conditions that §1 and §2
  carry: the bus computes a conversation's name from the hash of its record and refuses a
  name the caller supplies; and that hash covers the whole record and a nonce. So a starter
  never chooses the name of a topic or of another conversation.
- **What a starter does gain is a channel** to whoever it names: each named party gets
  notices and, when it reads, the starter's text. Nobody is asked first. Three things bound
  that. A conversation names identities only, so a starter cannot reach a whole role with
  one record. The creation limit of §2 bounds how many it starts. And **a named party may
  leave**: the tool `leave` (new, taken into §3) writes one content-free
  entry of kind `leave` to the main log, with its ledger entry. From that entry on the
  leaver holds no right on the space and gets no notice from it; it cannot come back, since
  a conversation's parties are fixed (R4.3). A holder of `write` may leave too; if it was
  the last, the space is ownerless (R2.4).
- **`leave` is the one exception to "the author of a main-log entry holds `write`"**, and
  it is exactly this (§7.3 carries the verifier's rule): kind `leave`, no key, no body, in a
  conversation, by an author the creation record names, at most one per identity per space.
  A second `leave` and a `leave` by a non-party are refused with `acl_denied`, the same
  bytes (R5, steps 2 and 5), and write nothing. A `leave` under a squire name is refused
  (R2.5).
- **The leaver's unanswered asks count as withdrawn at the `leave` entry.** One rule, no
  entry per ask: the owners' count of unanswered asks, the lane's state and the leaver's
  own limit all read it from the `leave` entry.
- `*` means every enrolled, live identity, as in contract v1. It is never given `write`.
- Being named in a conversation costs the named party one notice. The creation limit of
  section 2 (60 an hour) bounds that.

**How the admin threshold signs a topic's record (proposed, the bus core to confirm):** a
registry entry, op `space`, subject `space:<name>`, body = the creation record. It is
additive and it is the same signing path as `group` and `rule`. The newest valid entry in
the subject's chain is the record.

**There is no hand-written fallback.** Draft 2 offered contract v1's path form (three allow
rules per topic). It is withdrawn, for these reasons (F2): `ask` and `append` share
the class `write`, so one edit of a pattern gives every asker `append` and no check sees it;
an allow on `/*` with class `read` gives a reader `asked`; a deny on class `write` cannot
tell `ask` from `write`; and with rules and records both in force nothing says which wins.

If op `space` cannot be had in time for the pilot, the only other form allowed is this: the
record is still the one source; **the bus derives** the rules from it in memory, when it
loads the record and on every change of it. **Derived rules are never stored** and nobody
signs them, so there is nothing to compare at start and nothing that can drift from the
record. The handler's checks of R3.1 and the right per tool of R3.2 hold in both forms, and
the matrix of gate R-G11 must give the same answers in both.

#### R4.3 Changing the rights of a space

- Topics and queues: a new entry in the space record's chain, signed by the admin threshold.
- Conversations: **parties are fixed at creation** (section 2, rule 4). This keeps "who could
  read this conversation" a constant, which is what an auditor wants.
- Every change is a signed registry entry, so it is in the ledger already.
- A change of **role membership** is not a change of the space (R2.3).

### R5. The decision

For an authenticated, live caller `c`, a space `S` (its newest valid record), a tool whose
right is `r`, the role memberships `G` and the live rules `D`:

1. If a **deny rule** in `D` applies to the path (contract v1, section 6.2): refuse,
   `policy_denied`, with the rule id. An admin deny beats every grant. The canary identity's
   deny on `/s/**` therefore holds for every space with no extra work.
2. Else, if `S` is a conversation and its log holds a `leave` entry by `c`: refuse,
   `acl_denied`.
3. Else, if the tool's right is `indexer`: allow when `c` is the identity in the record's
   `indexer` field, and refuse with `acl_denied` otherwise. `parties` is not read.
4. Else an entry of `parties` **applies** when its `who` names `c` (by id, by a role `c` is
   in, or `*`) and its `rights` holds `r`. If any applies: allow. (A tool whose right is
   `any` is allowed when any entry names `c`.) A `who` is compared with the caller's roles
   only when it begins `group:`, and with the caller's id only when it does not; an id never
   begins `group:` (the identity grammar has no colon), and the comparison does not rely on
   that alone.
5. Else refuse, `acl_denied`. Default deny.

- **Allow rules do not grant rights on a space.** The registry refuses every allow rule
  whose pattern can match a path under the reserved space service, from any signer. Rules
  the bus derives from a space record (R4.2) are never in the registry. So there is one
  place a right can come from (the space record) and one place a deny can come from (the
  rule table).
- The decision is a **pure function** of (space record, the space's `leave` entries, roles,
  deny rules, caller, right). It
  is specified by vectors and tested as one, in the same way as `spec/vectors/call/path.json`.
- **Fail closed, without telling.** The bus never decides on a partial set. If the space
  record, a role it names or the rules cannot be read, or an entry among them fails
  verification, then the caller cannot be shown to be a party, and the answer is
  `acl_denied`, the same bytes as for a space that does not exist. Answering 503 there would
  tell a non-party that the space exists. 503 `store_unavailable` is given only when the
  whole store is down, and then it is the same for every name, existing or not. The failure
  itself is reported where the operator sees it (a ledger entry and the console), not to the
  caller. That report is **one ledger entry per cause, folded**, not one per refused call:
  otherwise a non-party could write to the ledger at will by calling an unreadable space.
- **A non-party learns nothing.** A caller with no applying grant gets `acl_denied` whether
  the space exists or not, with the same answer body. Spaces that give `*` a right are the
  exception, by intent.
- Order of checks: as contract v1 section 6.3 (shape, rate limit, service, tool), then this
  decision. A refusal counts against the caller's rate limit, so probing is not free.

Five readings, stated in draft 6 because the decision vectors need them (A1 to
A5; each is a yes):

- **A caller that is not live never reaches this decision.** It is refused at the bus's
  identity step with the protocol's own codes (`spec/protocol.md` §7.4, vectors
  `request/bus.json`): `identity_suspended`, `identity_frozen`, `identity_revoked`,
  `unknown_kid`, `key_retired`, `key_revoked`. This section adds no code there and the
  answer is the same for every space, existing or not.
- **A deny rule is decided before the record is read** (step 1). A denied caller gets
  `policy_denied` for a space that does not exist, too; it learns nothing from it, since
  the answer does not depend on the space.
- **A role the record names that no live `group` record defines makes the record
  unreadable as a whole**: `acl_denied` for every caller on that space, one granted by id
  included. R4.1 and R2.4 keep that state from being written; if it is found, the grants
  cannot be trusted piecemeal. It is reported as the fail-closed case above.
- **`no_owner` is given only to a caller this decision allows, and only on the tool `ask`.**
  A non-party gets `acl_denied` on an ownerless space as on any other. `asked` is still
  served.
- **A party that left is not a live owner.** When the last holder of `write` in a
  conversation leaves, the space is ownerless and `ask` answers `no_owner`.

#### R5.1 Notices

Only notices travel, and a notice says that a space changed. So a notice is itself
information.

- A notice of a new version goes to the identities that hold `read` **at the moment it is
  sent** (and, by the record's `notice` field, only those subscribed). Role membership is
  resolved then, not when the caller subscribed.
- A notice caused by an entry in the ask lane goes to the holders of `write`. A notice caused
  by an owner's answer goes to the asker.
- A holder of `ask` alone gets no notice of other versions.
- A notice of an ask says: the space, the count of unanswered asks, the time. Nothing else,
  and to holders of `write` only.
- An identity removed from a role gets no notice ordered after the removal. **A notice is
  addressed when it is sent and checked again when it is fetched:** a notice still
  outstanding for an identity that has since lost `read` is dropped at the fetch and never
  delivered, and `mine` stops listing the space at the first call after the removal. The
  same holds for a party that left a conversation.

#### R5.2 What `options` answers

`options` on a space path answers the caller's effective rights there:

```
{ rights: ["read", "ask"], via: [ { who: "group:agents", rights: ["read"] },
                                   { who: "agent-b", rights: ["ask"] } ],
  denied_by: null }
```

A caller asks about itself only. Contract v1 (section 9) lets "an auditor identity" ask
about another; that is **not** the auditor of §7, which is the ledger and no identity. Here
it is named: a member of the role `inspectors` (the name stands, ruling 14.6 of §12),
written by the admin threshold like every role, whose members the operator enrols. The
role gives no right on any space. Membership is a role record and nothing else: **no
identity is an inspector by default**, in the code or in this file, the console's
included. **Each `options` call about another identity writes its own ledger entry**
(`options_other`, §7.3), not folded with reads. Its fields are those of §7.3: who asked,
about whom, the space. It has no outcome field, because the entry exists only when an
answer was decided; the answer itself is not stored and is a function of the records at
the entry's own ledger index.
The console's "effective permissions" page is drawn from this answer while the console's
identity is a member, and says that the bus was not asked when it is not.

Conditions (ruled):

- **One call is one identity on one space, asked on demand.** The page MUST NOT sweep: a
  view that drew N identities times M spaces would write N times M entries on the one
  ledger head every write waits for. The console asks for the pair the operator opened.
  `options` about another identity has its own limit, proposed **60 calls per inspector per
  hour**, refused with `limit` (R-G13).
- **No agent identity is in `inspectors` except one a ruling names, and this file names
  it.** For the shadow pilot the members are the console's identity and a QA identity
  (ruling 14.6); the QA identity is the one agent, as the reviewer of this section's gates.
  The registry does not enforce the rule. The console shows the role's member list and
  every `options_other` entry; an agent member that no ruling names is shown as a finding,
  and the ruled one is shown with its ruling ("by ruling 14.6"), not as a finding and not
  unmarked (gate C-G12).
- **Deny rules.** A deny rule on the identity asked about shows in the answer
  (`denied_by`). A deny rule that applies to the inspector itself on that path refuses the
  call, `policy_denied`, like any other call of that identity.
- A caller outside `inspectors` that asks about another identity is refused and gets no
  answer; the refusal is ledgered as any refusal is, folded (§7.3). So is an inspector's
  call past its limit (`limit`). Both are therefore recorded, as refusals and not as
  `options_other` entries: an `options_other` entry always means an answer was decided.
  The fold keeps the caller, the code and the count per minute; it does not keep whom each
  refused call asked about. If the console needs that for a non-member (C-N10), it is a
  change to the fold and open for review; I do not ask for it, since an unfolded entry
  per refused call would let a non-member write to the ledger at will.

### R6. Sealed spaces

A sealed space's content is readable only by the keys it is sealed to. A grant of `read` on
a sealed space to a role is only real if the content is sealed to every member, and a role
change then needs a new epoch key. That mechanism is not in this section.

**Proposed for v0:** a sealed space names **identities only**, no roles and no `*`. Roles on
sealed spaces wait until the key rotation on membership change is specified (§5,
§7). Two consequences, stated so they are not found later: the parties of a sealed
conversation cannot be removed in v0 (a party may `leave`, which stops its calls and its
notices, not its key); and a suspended party still holds the key to everything written
before the suspension.

#### R6.1 The audit identity reads everything (operator decision; drafts 16 and 17)

The operator: "the audit role can read everything, so every sealed conversation is also
sealed to the audit identity." The key design follows protocol §12.3 and §12.4
(audited sealed topics, no new primitive; threat rows C-I9, C-S12, C-R9 and C-T17):

- **It is one separate identity, `audit-reader`** (draft 17; C-S12). It is **not** the bus's auditor identity of §3 and
  Q-G12: that one is the console's and the checkpointer's, its key is a request-signing key
  that lives in the cluster, and it keeps request signing and the `info` index part only.
  It is never a recipient of a sealed body. (Draft 16 said `audit-reader` was that identity. Then
  a key on the bus side would have opened every sealed space, and the seal would have
  meant nothing against the bus operator.) `audit-reader` is not a role, so R6's rule (a sealed
  space names identities only) holds.
- **Custody (C-I9).** The operator alone holds the private half of the **audit master**
  KEM key, off the cluster. It is never in an agent pod, the bus pod, a bus Secret, a
  ConfigMap or `/dev/shm/a119-boot`. Shadow uses a throwaway master that the operator
  makes. An audit read happens only in a session the operator starts: for example, a
  reader in its own namespace that no agent's service account has a RoleBinding to, with
  the key mounted for that session only. Not the cluster administrator, not the console, not the bus operator.
- It holds **`read` on every space**, sealed or not, without being named in `parties`.
  It never shows in `parties` or in any party's `mine`. It never holds `ask` or `write`,
  receives no notice, and has no cursor that `mark` moves.
- **A per-space audit key** (1). The starter mints a fresh X-Wing pair at
  creation. The public half is the record's `audit_pk` (§2 field 11). The private half's
  32-byte seed is sealed to the audit master. The master's kid is the record's
  `audit_master` (field 12), which the starter repeats and cannot choose, like `auditor`.
  The bus stores the wrapped seed, and the record carries its SHA-256 (field 13). The bus
  never sees a private half. A per-space key never rotates, because a rotation would split
  one space across two keys (§12.4's reason).
- **How a writer learns the key** (2).
  From the creation record. The writer's relay checks that `audit_master` equals the
  master kid in an admin-threshold-signed registry record. It does not take the bus's word
  for it.
- **How the bus checks bytes it cannot read** (3). A sealed body uses the
  §12.3 frame `[enc_c, ct_c, [[rkid, enc, ct]...]]`. The bus decodes only the frame's
  shape, and refuses with `membership_mismatch` (as for topics) unless the set of wrap
  `rkid`s is **exactly** the parties' current KEM kids plus kid(`audit_pk`). Every reader
  opens the same `ct_c`, so `audit-reader` cannot be shown a different plaintext. **Residual,
  stated (C-T17):** a garbage audit wrap passes. That is detection, not prevention: the
  signed frame is evidence against its writer when `audit-reader` first reads.
- **Every audit read is a ledger entry** (5; C-R9). Protocol `topic_key_get` is
  not ledgered, and that does not carry over. Each fetch of a space's wrapped audit key,
  and each read by `audit-reader`, is its own entry, **never folded** (not even per minute). The
  bus writes the entry **before** returning bytes: no entry, no bytes. The entry holds the
  space, `seq` or `body_hash`, the `audit-reader` identity, the time and a reason (§7.3).
  **Residual, stated:** a master holder with a copy of the store or a backup can read
  offline, with no bus. So a backup keeps the wrapped audit keys apart from the bodies, or
  encrypts them to another key (§10). The operator accepts the rest.
- **Rotation of the master** (6). An admin-signed registry record rotates it. New
  spaces wrap to the new kid. For old spaces, the master holder re-wraps each 32-byte seed
  offline, opening it with the old key and sealing it to the new one. No body is
  re-sealed. The old master is destroyed when the re-wrap is done. On a compromise:
  rotate at once and record the exposed spaces. R6's limit holds: nothing sealed before a
  change can be taken back.
- **Shred** (7). Destroying a space's wrapped seed is the audit's crypto-shred of
  that space. It is ledgered like `topic_key_shred`, and retention does it per space.
- **Fail closed** (8). With no live, registry-pinned master kid, **creating a
  sealed space is refused**. Writes to existing spaces go on, since they use the per-space
  key.
- **Aligned in draft 17** (the passages draft 16 listed as superseded): §7.1 now says that
  "never sees a body" holds for the space's auditor and the bus's auditor identity, not for
  `audit-reader`. The `audit` call still serves ledger entries only. §9's "no auditor escrow" and
  "a sealed space is never readable by the console" stay true: the console is not `audit-reader`.
  Q-G12a and C-G5/C-G5a are the gate rows. The threat rows are in the threat model.
- RULED: "no live master" at creation is `bad_record`. A
  sealed record cannot be valid without a live master to name, and one code keeps the
  callers' table short.
- RULED (freeze): the identity is renamed **`audit-reader`**, so the Security and Calls
  screens never show the caller `audit` beside the tool `audit`). The tool `audit` (§3) keeps its name,
  which is in the wire contract.
- RULED (freeze): **re-keying the audit
  master** (the operator re-wraps each space's 32-byte seed offline) is a
  ledgered `space_change` that only `audit-reader` may write, that changes record fields 12
  (`audit_master`) and 13 (`audit_seed_hash`) and nothing else, and that names `prev` (the
  main-log head). The creation record is never edited; the change is a new version. Not in
  stage 1: its vectors and code come with v0.1.
- **A consequence, stated:** a sealed space names no indexer (§8.6), so conversations are
  not searched by default.

### R7. Standing roles (proposed set)

The admin threshold writes these. Members are the operator's decision; this table proposes
names and purposes only.

| Role | Purpose | Typical grant |
|---|---|---|
| `agents` | every agent identity | `read` and `ask` on subject spaces |
| `qa` | the QA agents (plural) | `write` on the qa space |
| `security` | the security owners | `write` on the security space |
| `operations` | those who apply to the cluster | `write` on the operations space |
| `console-readers` | the console's identity; carries `read_only` (R2.1) | `read` only, and **not granted by default** (§9) |
| `inspectors` | who may ask `options` about another identity (R5.2) | none on any space |

- The indexer is not a role and holds none of the three rights. A space names it in its
  `indexer` field (section 2), which serves it `unindexed` and `index` there and nothing else
  (R4.1); it writes vectors and terms to the index, never to the space. A space that does
  not name it cannot be searched.
- The console is in `console-readers`, and a space shows content in the console only if its
  `parties` gives that role `read`. It can never hold `ask` or `write`: the role carries
  `read_only`, and the registry refuses a record that gives such a role either (R2.1). A
  second read-only role needs a record, not a code change.
- No role is implied by another. `qa` members hold `read` on other spaces because they are
  also in `agents`, not because of `qa`.

### R8. From the A-119 interim to roles

The interim (the memory service behind the bus) uses contract v1 rules. When a memory scope
becomes a space, its rights map like this:

| Contract v1, on a memory scope | Space right |
|---|---|
| allow, class `read` | `read` |
| allow, class `write` or `destroy` (tombstone) | `write` |
| a deny rule | stays a deny rule, unchanged |
| nothing today | `ask` (new) |

`group` records written for A-119 (for example `agents`) are roles as they stand. Nothing is
migrated for roles.

### R9. Gate numbers proposed for this section

Restated in draft 3 so that a runner can count each one (F9). "The fixture" is
one enumerated list of spaces, one of each class (conversation, topic, queue, inbox, a
sealed conversation), with named identities for each right set.

| Gate | Passes when |
|---|---|
| R-G1 | The decision vectors are one file, `spec/vectors/space/decision.json` (95 vectors, PROPOSED; every expected answer written by hand). Two implementations answer it: the Rust decision and an independent reference. Pass = 0 disagreements between them and 0 with the file. At least 60 cases: every right against no grant, a grant by id, by role, by `*`; a deny rule over a grant; a caller in two roles; an empty role; a role whose members are all suspended; an unknown role; suspended and revoked callers; a party that left; a `who` of each form against a caller of each form. |
| R-G2 | The registry refuses every bad record of R2.1 and R4.1 (each has a vector), and a refused record leaves the previous state in force. |
| R-G3 | A member is removed by a role record whose **ledger entry** has index L. 1,000 calls are raced against the removal. The race uses only calls that each have a ledger entry of their own: `append`, or reads on a fixture space whose class has `reads: each` (folded reads have none and cannot be counted). Pass = 0 allowed calls whose own ledger index is above L. |
| R-G4 | A member is added by a role record whose ledger entry has index L. Calls of the same kind as in R-G3. Pass = every call whose own ledger index is above L is allowed, the first one included, with no restart and no bus release between. |
| R-G5 | A holder of `ask` alone makes 10,000 generated calls over every tool **except `leave`**. A digest over the space's main log and every head is taken before and after. Pass = the two digests are equal; the lane changed only by the caller's own asks; and 0 bodies of memories or of others' asks appear in any answer it got. Then `leave`, tested apart, in a conversation: pass = the main log gained exactly 1 entry, of kind `leave`, with no key and no body; every head is unchanged; the caller's unanswered asks count as withdrawn; and every tool it calls afterwards, a second `leave` included, refuses with `acl_denied` and writes nothing. |
| R-G6 | A holder of `read` alone appends 0 versions and reads 0 asks; and with 0, 1 and 1,000 asks made by others, every answer it gets from every tool and from `mine` is byte-identical (it cannot count them), and 0 notices caused by an ask reach it. The global `ledger` index returned with a version is set aside in the comparison: it is a stated residual (on a system with one busy space its gaps count everything else, asks included), accepted. Timing and size are not gated in v0. |
| R-G7 | A non-party calls every tool of R3.2 (the indexer's two included), `mine`, `options`, `recall` on the space and at `noscope`, and listens on the notice stream, against three spaces: one that exists, one that does not, one whose record cannot be read (R5). Pass = status, body and headers (the date apart) are byte-identical across the three, and 0 notices arrive. Also: a holder of `read` alone calls `get` on `ask-1` to `ask-N` in a space with N asks and in one with none; pass = byte-identical, `not_found`. Also: with one ask accepted and named by a main-log version, that reader's `recall` for a marker in the ask's text returns 0 hits and `get` on the ask still answers `not_found`. |
| R-G8a | Every allowed write and every refusal has its ledger entry; reads and repeated refusals are folded as contract v1 section 8.3 folds them, and the runner counts with that fold. |
| R-G8b | An ownerless space refuses `ask` with `no_owner`, still serves reads, and is listed by the console. Both ways of becoming ownerless are run: every member removed, every member suspended. |
| R-G9 | The canary identity calls every tool on every space of the fixture. Pass = refused count equals spaces times tools (the conformance run). |
| R-G10 | A notice of a version reaches 0 identities that do not hold `read` when it is sent, and a notice outstanding for an identity removed since is not delivered at the fetch. |
| R-G11 | The matrix. For every class in the fixture, every right set (none, `read`, `ask`, `read`+`ask`, `read`+`write`, all three, and the space's indexer) and every tool of the R3.2 block: the answer is allow or refuse exactly as the block says. Pass = 0 cells differ. It has a squire column: each cell is run by the agent and under a squire name, and the two differ only for the tools marked `no_squire` (`mark`, `leave`). It has the row "any tool after `leave`" (all refuse). It includes the prefix tests of R3.1 (`ask` on a key not starting `ask-`; `append` creating an `ask-` key; `append` answering an answered ask) and the `answers` tests (a hash from another space, an unanswered ask, a declined one, a withdrawn one: each refused with `bad_answers` and with byte-identical answers; a second `append` naming an accept that a version already names: `conflict`; two such appends at once: exactly one written; `answers` on a `tombstone`, a `restore` or a `close`: `bad_answers`). QA writes it (T-SP-1). If the derived-rule form of R4.2 is in use, it is run in both forms. |
| R-G12 | One member is added to a role and one removed, by two records. Pass = each leaves exactly 1 ledger entry, naming the role, the member and the signers; a record that changes nothing is refused and leaves 0. |
| R-G13 | Each limit of R3.3 refuses at its number plus one with `limit`, and not before; so does the limit on `options` about another identity (R5.2). A record with a limit of 0 is refused. A tombstone and an answer are served at the byte limit. On an inbox, a 17th ask is served once one of the 16 is older than 7 days. |

### R10. Needs from other sections

- **Sections 1 to 4:** `parties` for every class, with the refusals of R4.1;
  `*` as a `who`; the `ask` tool narrowed as in R3.1 and `append` refusing to create `ask-`
  keys; the tools `asked` and `asks`; the argument `answers` on `append`; the ask lane
  numbered on its own (`aseq`) and absent from `read` and `list`; the code `no_owner`; `mark` refused for a squire (R2.5); notices resolved
  against `read` when sent (R5.1). **New in draft 3:** the tool `leave` and the entry kind
  `leave` (R4.2); a conversation's `parties` hold identities only; `info` in the short form
  for a holder of `ask` alone, and `mine` likewise (R3.2); an unreadable record answers
  `acl_denied` like a missing one (R5); an outstanding notice dropped at the fetch (R5.1);
  the limits of R3.3 beside those of §1; the tool block of R3.2 kept equal to the table of
  §3 (it has `audit`, which draft 2 of this section lacked). **New in draft 4:** the order
  of an accept is answer first, then the version that names it; so `append`'s argument
  `accepted` in §3 (the version of a main-log entry that already named the ask) goes, and
  `answers` is checked as R3.1 says; `leave` refused under a squire name; `leave` and a
  second `leave` answer alike; the inbox count of unanswered asks forgets an ask after 7
  days, and whether the owner's reading ends it sooner; lane entries never indexed and never
  in `recall`, after an accept too.
- **Bus core (§5):** the registry op `space` for threshold-signed records, or, only
  if that cannot be had in time, rules the bus derives from the record in memory and never
  stores (R4.2); the field `read_only` on a `group` record (R2.1); a role record's ledger
  entry naming members added, removed and signers, and a no-change record refused (R2.2); an
  own ledger entry for `options` about another identity (R5.2); the reserved space service refuses allow rules (R5); a right per tool, or
  contract v2 adds class `ask` (R3.2); role membership and the space record read in one
  registry read; the registry checks of R2.1, R2.4 and R4.1.
- **Audit, threat model (§7):** what the auditor sees, since it holds no grant
  (R4.1); roles on sealed spaces (R6); the matrix (R-G11) and the comparison of R-G7, once the block
  of R3.2 stands; the reference implementation for R-G1; a test of each number of R3.3;
  review of draft 3 as the second reviewer.
- **Console (§9):** `console-readers` is the role asked for (R7, answers C-N5); the
  effective-rights page reads R5.2, one identity and one space per call, on demand, never a
  sweep; the member list of `inspectors` and each `options_other` entry shown; ownerless
  spaces listed (R2.4); a warning at 80 % of a space's byte limit (R3.3).
- **Recall (§8):** the indexer holds none of the three rights and is served
  `unindexed` and `index` through the `indexer` field (R4.1, R5 step 3); `unindexed` and
  `index` MUST NOT return or accept a lane entry (R3.1); `recall` at `noscope` decides each
  space as a call on it would and says nothing of the spaces left out (R3.2).
- **Store and shadow place (§10):** nothing to apply for this section in S0. The console needs an identity of its
  own before it can be in a role.

### R11. Open points

For the operator:

- **O1.** Role membership needs the admin threshold, that is, the operator's keys, for every
  change. Is that the intended friction, or should a role have an owner who may change its
  members? Recommended: keep the threshold for the pilot; decide with real numbers after it.
- **O2.** May a public topic give `ask` to everyone, or only `read`? Recommended: allow it,
  with the limits of R3.1.

For the other owners:

- **O3.** Narrowed in draft 3. The record is the one source in either case. What the bus core
  decides is only how it is carried: a registry op `space` (recommended), or rules the bus
  derives from the record in memory and never stores (R4.2). Hand-written rules for a topic
  are no longer an option.
- **O4.** SETTLED and accepted (§7.1, review F1): the ask lane is numbered on
  its own. Its leftovers are in this draft: `get` on an `ask-` key (R-G7), `audit` (R3.1),
  the ask notice (R5.1).
- **O5.** The class `ask` in contract v2 (R3.2).
- **O6.** The limits of R2.1, R3.1 and R3.3 are proposals without measurements. The two limits on a lane as a whole (R3.3) are ruled 2026-11-13 (F-107); the numbers are still without measurements.
- **O7.** RULED (§12 item 14.6): the role name `inspectors` stands; in shadow its members are the console's identity and a QA identity (R5.2). The operator enrols them.
- **O8.** New in draft 4, for §1 to §4 and §7: the order of an accept. This
  section and §7's L3 say answer first, then the version that names it (`answers`
  checked against an accepted head). §3 as folded said the version first, then an answer
  that points back at it (`accepted` = that version). **SETTLED, draft 6:
  answer first; §1 and §3 changed, `accepted` is gone. Left for §7: §7.2's proposed
  addition and the `ask` row of §7.3 still give the answer a `version`.**

### R12. What this section does not decide

The creation record's other fields; how a version is hashed and ledgered; retention and
shredding; the auditor's view; sealing; the lease on a queue; where the console's identity
lives. Each belongs to the owner named in R10.

## 7. Audit and threat model

Draft 5c, 2026-11-13. New in 5c, from the check of draft 9: the `restore` entry carries its source, M and the approver (7.3, 7.8, A-G6); an `index` row (7.3); `term_len` in a shred (7.7, A-G5); `leave` is the one entry accepted after a `close` (7.3, A-G14); `bad_answers`, the `close` case and the order of the two checks (7.3, A-G16); two rewordings (7.1, 7.2). 5b, from the whole-file review of draft 7: the `lost` row
carries `mid` and a lost head is matched by `mid` (7.8 step 4, A-G6). 5a: `answers` on op
`put` only (A-G16). Draft 5 was written against §1 to §4, §6 (draft 4), §8 and §9 of this spec at
61e43ec and §5 draft 1, in their names. New in draft 5, from §5: the body
side is a table of its own and the log has no exception (7.4); the author's signature is
over the content-free map of §5.3 and nothing of the request is stored (7.2, 7.7); the bus
sweeps, nobody holds a right to shred, and every shred is justified from the ledger (7.7);
the sweep's clock (7.7); the `lost` row (7.8); gates A-G17 and A-G18. New in draft 4: the order of an accept is answer first (O8), so
the answer carries no version and the link is the later version's `answers` (7.2, 7.3,
A-G16). New in draft 3: the salt's source, and the ledger kinds `leave`,
`role_change` and `options_other` (7.3); who could read *until* when (7.1); the
ledger-index residual (7.6); gates A-G13 to A-G15. Background and reasons are in
`docs/spaces-spec-audit.md` (draft 1, AU numbers); where the two differ, this text wins.
The threat model is the internal threat model (not published). Nothing here is built. MUST and
SHOULD are requirements on the bus; PROPOSED marks a choice another owner confirms.

### 7.1 What the audit claims, and what it does not

For every space the ledger can show, with no read right on the space and no content:
who could read and write it, since when and until when (7.3: `space_create`,
`space_change`, `role_change`, `leave`); every version and every ask-lane entry (ask,
extension, withdrawal, answer), by whom and when; every shred, by which rule; and that none of this was changed after a
witnessed checkpoint.

It does not show what was read by the bus itself, or what was withheld from one reader
(7.6). The audit proves what was written. It does not prove who drew the salt. For a signed version the signature covers body_hash, so the stored salt is the one the signer used (§1, F-095); for an unsigned version (attested) the salt and its source are the bus's word alone.

**The auditor is the ledger.** It is not an agent, holds no grant (§6 R4.1) and never
sees a body. Reading content for an inquiry is done by a named identity with a `read`
grant, which is itself in the record. The `auditor` field of the creation record (§2
field) MUST equal the bus's pinned ledger key id and the witness setting of the class.
The starter repeats it and cannot choose it.

**The `audit-reader` identity is not the auditor** (draft 17; operator decision, §6 R6.1). "Never
sees a body" holds for the space's auditor, the ledger, and for the bus's auditor identity
(the console's and checkpointer's). It does not hold for the separate `audit-reader` identity,
which holds `read` on every space and to which every sealed space is also sealed. That
reading is the "named identity with a `read` grant" above, made standing by the operator:
each of its reads and each fetch of a space's wrapped audit key is its own ledger entry,
never folded, written before any bytes return (7.3). The `audit` call (§3) still serves
ledger entries and never a body, to every caller including `audit-reader`.

**What a caller sees of the audit** (answers §12 item 9). The `audit` call of 7.9 serves a
holder of `read` the entries of the main log only; lane entries go to the holders of `write` and to an asker for its own asks, and to nobody else. The console is not served lane entries by `audit`: it reads the ledger itself (§9.2), under `console-readers` (§6 R7). Otherwise the ledger
would give back the count of asks that the lane's own numbering hides. That numbering
(§1, settles §6 O4) is ACCEPTED. A sealed space is audited exactly as an open one: the
ledger never held content, and `body_hash` is over the sealed bytes.

### 7.2 Changes this section asks of the log entry (§1)

| Field | Change | Why |
|---|---|---|
| `body_hash` | MUST be `SHA-256(salt ‖ body)`. `salt` is 32 bytes, made by the writer's relay; by the bus only in the S1 spike (§1 "The salt", five rules). Stored beside the body, returned by `read` and `get` with it | the entry outlives the body. A bare hash confirms any guess of a short body after a shred |
| `salt` | new; part of the body side, never hashed into `version` except through `body_hash` | shredded with the body |
| `sig` | SHOULD in v0: the author's signature over the signed map of §5.3 (content-free, so it stays after a shred), made by the key-holder. MUST be usable once: every signed map that has a key names a `mid` the writer chose, or a non-null `prev`; a `leave` and a `close` have no key; each carries `prev`, the main-log head (a stale one is `conflict`, §12 item 15), so it cannot be written again once the head moves, and each is also once by rule (one `leave` per author, one `close` per space, 7.3); the residual §1 states is a `put` on a new key with `prev` null; an `ask` therefore signs a key its relay made, never a null `mid` (else a faulty bus can write the same ask again in its author's name). The S1 spike MAY run without it; its versions are then labelled `attested` and never shown as signed | without it a faulty bus can write a version in any author's name and no witness can tell |
| `time` | stays the bus's clock | one clock for order |

- The signed request is not stored (§5.3). `sig` is what an auditor checks, before and
  after a shred. Nothing of the request outlives the call.
- The same holds for every entry of the ask lane.
- All three are already in §1 at afd5bf1. The chain verifies on `version` alone, before
  and after a shred. Agreed.
- The answering `put` in the ask lane carries `answer` = `accepted` or `declined` in its
  header, and **no version** (O8, answer first; §3, §6 R3.1). The reason stays in the
  body. Without `answer` the ledger cannot tell an accept from a decline.
- The link from an accept to the content it led to runs one way only: the later main-log
  version names the accepting head with `answers`. An accept that no version names is a
  valid state (the owner agreed and has not written yet, or never does); the audit shows
  it as accepted, not acted on. It is not a fault and never red.

### 7.3 Ledger entries

One entry per event, written in the **same database transaction** as the row it records.
No entry, no row; no pending state; a failure writes nothing and the caller is refused.
The A-119 pair (intent, then done) and its stuck state do not exist for a space.

| Kind | When | Fields beyond the common ones (actor, time, outcome) |
|---|---|---|
| `space_create` | §2 rule 5 | the whole record; the space's identity (hash of the signed call). No body hash: field 12 is null (§5.5, draft 17) |
| `version` | every main-log entry | space, `mid`, `seq`, `version`, `prev`, `op`, body length, retention class, how the author's key is held (contract 8.1 label), `signed` or `attested`, salt source `writer` or `bus`; `answers` (the accepting head's version) when the entry carries it; `restores` (the version a restore restores). The key label and `signed`/`attested` are labels, not field 19; the key numbers are §5.5's (draft 17) |
| `ask` | every ask-lane entry | as `version`, with `aseq` for `seq`; `op` = `ask`, `tombstone` (withdrawn) or `put` (answered); for an answer, `answer` (`accepted` or `declined`) and nothing more: no version (O8). Never the reason |
| `leave` | a party leaves a conversation (§6 R4.2) | space, `seq`, `version`; the rights the leaver held at that entry; `ownerless: true` if it was the last holder of `write`. `prev` (the main log's head it named, §1 ruling). No `mid`, no body length: the entry has no key and no body |
| `role_change` | a role record is accepted (§6 R2.2) | role, members added, members removed, the flag if it changed, the key ids that signed, hash of the signed record. One change, exactly one entry; a record that changes nothing is refused and so has none |
| `options_other` | `options` about another identity (§6 R5.2) | who asked, about whom, the space. One entry per call, never folded. The answer is not stored: it is a function of the records at that ledger index |
| `index` | every `index` call (§8.3) | space, model id, count, and the head `version` of each indexed entry (at most 64). The actor is the indexer's identity. Never a vector, a term or a length |
| `shred` | 7.7 | space, the `version` or `ask` shredded, and the rule: `class` with the class name and the entry that made it due, or `order` with the hash and ledger index of the threshold-signed order |
| `restore` | 7.8 step 5 | `source`: `witness`, `console-record` or `none`, a closed set; `m`: the last ledger index taken from that source (with `none`, the last index of the backup); counts of entries replayed, shreds re-applied and versions lost; `approver`: present exactly when `source` is `none`, the key ids that signed the yes for an unchecked restore. No space field: the entry is for the whole database |
| `space_change` | a topic's grants, class, retention, hold, or a close | space, hash of the signed record, what changed |
| audit read (§6 R6.1; draft 17) | every read by the `audit-reader` identity, and every fetch of a space's wrapped audit key | one entry per call, **never folded**, written **before** any bytes are returned (no entry, no bytes): space, `seq` or `body_hash`, the `audit-reader` identity, time, and a reason. RULED at the freeze: kind `audit_read`; keys `space`, `reader`, `act` (`key` or `read`), `range`, `served_hash`, `head` (recorded, never checked), `reason` (text, at most 256 bytes, required), `req_hash`, `time`. The reader signs the request; the bus signs the entry; durable before the bytes leave |
| checkpoint, witness counter-signature | as today | as today |

- `mid` = `SHA-256(space id, 0x00, key)` as §1 has it. **A key never stands in the
  ledger in clear** (C-N4). A key is a name, not a secret: a low-entropy key can be
  guessed by whoever knows the space's identity. Stated residual.
- `op` = `put`, `tombstone`, `restore` or `close` (§5.10 F3). After a `close` the verifier accepts exactly one kind of later entry in that space: a `leave` that meets the four conditions below. Every other later entry, in either lane, is `bad`. A restore carries the `version` it restores (C-N6). That is an author's content restore and has no source; the store restore of 7.8 writes no `version` entry. Told apart in the entry, never by the body.
- **`leave` is the one main-log entry whose author need not hold `write`.** The verifier
  MUST accept it only when: the space is a conversation; the author is a party by the
  creation record; the author has no earlier `leave` in that log; the entry has no key and
  no body. Any other main-log entry by a non-writer stays a `bad` verdict. From the `leave`
  on, an entry by that author in either lane is `bad` too.
- A leaver's unanswered asks count as withdrawn at its `leave` entry, for the state of the
  lane and for retention (7.7). No entry is written per ask: the `leave` entry is the
  record, and the verifier derives the rest.
- **Rights over time are replayed, never stored.** Who could read a space at ledger index
  N is the pure function of §6 R5 over the creation record, the `space_change`,
  `role_change` and `leave` entries up to N. So `role_change` MUST carry the members, not
  only a hash: without them the ledger cannot answer "who could read this topic then"
  for a grant to a role. A member's identity in the ledger is no new residual: the
  registry already publishes it.
- `options_other` by a caller outside `inspectors` is a refusal, ledgered as any refusal
  (folded). The role's holders are few and each call is an entry, so a sweep shows as a
  run of entries; the rate limit is §6's. QA's own membership of `inspectors` is ruled for the shadow pilot only and ends with it; a member who reviews the gate is still a subject of A-G15 and C-G12.
- **`answers` is checked by the verifier, not only by the bus.** A `version` entry with
  `answers` is good only when the value is the head version of an ask of the same space,
  that head is an accept, the accept is earlier in the ledger, no earlier `version`
  entry of the space names the same accept, and the entry's own `op` is `put`. One
  accept, at most one version; a tombstone, a restore or a close never carries `answers`
  (§6 R3.1 refuses it at the bus, the verifier calls it `bad`). Anything else is a `bad`
  verdict, whatever the bus served. An accept stays spent when its version is later
  tombstoned or shredded: a shred removes a body and its salt, never a ledger entry
  (7.7), so the pairing is still there to check. The verifier needs only the ledger for
  this: `answer` on the `ask` entry and `answers` on the `version` entry.
- `body_hash` is not repeated in the entry. `version` covers it.
- The place of all of this is field 19 of §5.5: a closed map per kind. A verifier MUST
  refuse a space kind with 18 fields, an old kind with 19, and a member of field 19 that
  the kind does not list. A reader that skips a kind it does not know MUST say how many
  it skipped and of which kind, and MUST NOT give a verdict on a space from a ledger it
  skipped entries of.
- `role_change` stands beside its `registry` entry at the neighbouring index (§5.5). The
  verifier pairs them by the hash of the record: either without the other is `bad`.
- SHA-256 everywhere (C-N1). The hash a reader checks is over the salt and the exact
  bytes `read` returns.
- A refused call is ledgered as contract 8.3 does, folded per minute.
- The `space_create` entry is content-free only while the record has a closed field
  list and no free text. A title is a memory. MUST stay so in every later version.
- Stated residual: the ledger shows who shares a space with whom, when and how much.

### 7.4 Nothing is edited in place

- Log rows (both lanes), the space row and ledger rows: insert only, **no exception**
  (§5.2). MUST be enforced three times: a database trigger that refuses update and
  delete, the bus's credential holding neither on those tables, and a test that scans
  the statements.
- The body side is a table of its own. A body row is never updated. It is deleted only
  by a shred, and the trigger on it MUST refuse a delete unless the `shred` ledger entry
  for that version is already in the same transaction: the entry is inserted first.
- **A body row that is missing means `shredded` only when a `shred` entry names the
  version.** Missing with no such entry is `bad` (or `lost` by 7.8), never `shredded`.
- The derived rows (head per memory, head per space, the party index) are caches. No
  verdict is taken from them; the reconcile (A-G2) rebuilds them from the log and
  compares. An ask has no state column: its state is the kind of its head (§1).
- One row that cannot be decoded MUST NOT stop `read` or `asks`: it is skipped, reported
  as `bad` with its `seq`, and the reader continues.

### 7.5 Reads

A read is ledgered as contract v1 does: folded per caller, path and minute. A class MAY
set `reads: each` (PROPOSED for a security topic). An entry proves the bus served a
read; nothing can prove the bus did not read. Hence the rule for §1: **secrets do not go
in a space that is not sealed.**

### 7.6 The witness

- The checkpoint signer and the witness already cover the whole ledger, so every entry
  of 7.3. No new mechanism. Checkpoints and counter-signatures are ledger entries
  (C-N7): a page can say "witnessed up to `seq` N".
- Setting per class: `none` or `required`. The witness is **not** a write gate. For
  `required`, a newest witnessed checkpoint older than 15 minutes is an alarm.
- Verdict per version, computed by the verifier, never taken from the bus: `witnessed`,
  `unwitnessed` (never shown green), `bad`.
- Independence, by stage. S1: own namespace and account; key not in the store, not in
  the bus's namespace, in no agent pod; each counter-signed head recorded durably
  outside the database before it answers. Pilot: the key is not in a cluster Secret
  while those are unencrypted at rest.
- **Not caught**, stated: (1) a stale head served to one reader. Defence is the reader:
  the relay keeps the highest `seq` seen per space and reports a lower head as
  `stale_head`; a notice (space, head `seq`, time) is a hint with no authority.
  (2) history newer than the last witnessed checkpoint. (3) anything before the first.
  (4) an append the bus drops: only its author sees it.
- **Stated residual, the ledger index.** The index is global (§1). A reader of one space
  sees the gaps between its own entries, which is the count of everything else in that
  interval, asks included. In a busy system that says nothing; in the one-space spike it
  is exact. Accepted. No gate compares the `ledger` field (S-G14, R-G6, A-G12). An index
  per space would hide it and is not v0: one ledger, one order, one witness.

### 7.7 Retention and shredding

| Class | Superseded versions | Tombstoned memory | Head |
|---|---|---|---|
| `keep` | kept | kept | kept |
| `keep-head-<days>` | body shredded `<days>` after it is superseded | every body shredded `<days>` after the tombstone | kept |
| `ttl-<days>` | body shredded `<days>` after it was written | same | same |

- PROPOSED defaults, the operator's to set: topics `keep`; conversations `ttl-90`.
  The ask lane follows the class of its space; a declined or withdrawn ask counts as
  tombstoned from its last entry, and an ask left open by a leaver from the `leave`
  entry. A `leave` entry has no body and is never shredded. Order, for the bus and the verifier alike: the kind is checked first. `answers` on a `tombstone`, a `restore` or a `close` is `bad_answers` whatever it names, a spent accept included; only on a `put` is a spent accept `conflict`.
- **A shred** removes, for one version or ask: the body row (body and salt) and
  everything derived (the `vec`, `term` and `term_len` rows, any cache), in one transaction (§5.7). The
  header, its `sig` and its ledger entries stay for good: who wrote which key, when and
  how long remains known. The
  entry row and its ledger entries stay, and one `shred` entry is added (C-N8). After
  it `read` and `get` answer `shredded` with the entry and no body. The chain verifies.
- **Nobody holds a right to shred** (§5.10 F4, agreed). There is no tool and no identity.
  The bus sweeps by class on its own tick and can select only by the rule. A shred
  outside the class is an order: a threshold-signed registry entry naming exactly the
  versions, which the sweep carries out. An owner can tombstone; it cannot shred.
- **Every shred is justified from the ledger, and the verifier checks it.** For `class`:
  the version was due under the class in force at that index, by the times of the ledger
  entries, and no hold covered it. For `order`: the order is an earlier entry, the
  threshold is met, it names that version; an order on a held space MUST name the hold.
  A `shred` entry that fails this is `bad`. It cannot be undone; it must be seen.
- **The sweep does not trust one clock.** A shred is the one thing here no restore gives
  back, and a clock set forward makes everything due. MUST: a version is due only when it
  is due both by the bus's clock and by the time in the newest counter-signed checkpoint
  (the checkpoint signer's where the class has witness `none`). No such checkpoint in the
  last hour: the sweep does nothing and raises the alarm. PROPOSED: at most 1,000 shreds
  per tick, so a wrong rule is slow.
- The sweep runs only when the store answers that it overwrites deleted content
  (`secure_delete` read back at start), and ends with a truncating checkpoint of the
  write-ahead log (§5.7). If the setting does not read back, no sweep: fail closed.
- **Hold**: a `space_change` by the admin threshold that stops shredding for a space or
  key. A class change that would shred more applies only to later versions, unless the
  admin threshold signs the backdated form.
- **The honest limit.** A deleted row leaves bytes in the file, the write-ahead log,
  replicas and backups unless the engine is made to remove them (§5.7: not set today,
  not yet measured). **Until A-G5 is green, `shredded` means "not served" and no page or
  answer may say more.** Shredded content is gone from the running system at once
  and gone for good after the backup window **W** (§10). A class shorter than W is
  refused. A class that needs "gone everywhere at once" needs a key per period held
  outside the database; that is not v0.

### 7.8 A restore is a ledger rollback (§10 MUST carry this)

A restore brings back an older ledger and undoes every shred since the backup. The
witness will, correctly, refuse the next checkpoint. The tested restore MUST be:

1. Restore the database. Do not serve.
2. Replay ledger entries from the signer's mirror, which is on other storage, until the
   ledger equals it. Entries are content-free.
3. Re-apply every replayed `shred`.
4. A version whose entry was replayed but whose row the backup lacks gets a log row of
   kind `lost` carrying `n`, `version`, `prev` **and `mid`** from its ledger entry and no
   header (§5.10 F8, agreed: the ledger has `mid`, not the key, so the header cannot be
   remade). The chain continues over it on `version`. The row MUST carry `mid`: the
   memory table is keyed by the clear key, which is gone, so without `mid` the bus cannot
   know that a key's head is lost, and a write to that key with `prev` null would be taken
   as a new key (two first versions under one `mid`, a forked chain). The head check
   therefore matches a lost head by `mid`: a write whose key hashes to the `mid` of a lost
   head is refused with `conflict` whatever its `prev`, until the `space_change` named
   below. `list` shows such a memory by its
   `mid`, with no key. Only the restore writes such a row, in the
   transaction of the `restore` entry. The verifier accepts it only when the three values
   (and `mid`) equal the replayed `version` entry and a `restore` entry covers it; then the verdict
   is `lost`, never green, never `shredded`. Any other row without a header is `bad`.
   Writing on top of a lost head needs a `space_change` by the admin threshold.
5. Serve. Write one `restore` entry (7.3): the source, M, the counts, and the approver when the source is `none`. It is the only record of the restore; no version entry is written or changed, because replayed entries are the signed bytes they were. From that entry's ledger index a reader marks every space that has an entry at or before it, a closed space included: `restored, checked against the witness`, `restored, checked against the console's record`, or `restored, not checked` for `none`. The mark is on the space's log from that point, not on one version (§9.5, C-G15), and later versions do not clear it. A `restore` entry with source `none` and no approver is `bad`.

Not recoverable: entries after the mirror's last checkpoint (one interval).

### 7.9 How it is checked

- An `audit` call per space: entries by ledger range or time, paged with an exclusive
  cursor; who is served what is in 7.1. PROPOSED as a tool beside `history`.
- A reconcile patrol, read-only: every difference between ledger and log. Expected 0.
- Five canaries, each red in every verifier run: a wrong `prev`; a body that does not
  match `body_hash`; a `version` entry with no row; a shredded body still served; a
  checkpoint smaller than the last.

### 7.10 Gates (PROPOSED; S1 unless marked)

| # | Check | Pass |
|---|---|---|
| A-G1 | process killed at each write point, 1,000 appends per point; the write points include `leave`, a role record and `options_other` | 0 rows without an entry, 0 entries without a row |
| A-G2 | reconcile over the spike space | 0 differences |
| A-G3 | the five canaries | 5 of 5 red, console and patrol |
| A-G4 | witness: a rollback and a fork offered in test | both refused; `unwitnessed` never green |
| A-G5 | a marker body, then shred | 0 hits through every tool and the console; 0 hits in the raw file, log and each replica; chain verifies; 0 rows in `vec`, `term` and `term_len` for that entry |
| A-G6 | restore of 7.8 in shadow (S2); the fixture holds one closed space | next checkpoint accepted; shredded stays shredded; lost count matches the `restore` entry; each `lost` row verifies as `lost`; a planted row with no header and no `restore` entry is red; after a restore with one lost head, a `put` to that key with `prev` null is refused with `conflict` and writes 0 rows, and `list` shows the memory by `mid`; the `restore` entry carries the source and M; a planted `restore` entry with source `none` and no approver is red; after a restore with source `none` and two later versions, the space still shows `restored, not checked` at the restore point; the closed space carries the mark too (7.8 step 5) and its log gained no entry |
| A-G7 | cost of the ledger entry at 20 writers | measured first; the number is fixed after |
| A-G8 | markers planted in bodies, keys, ask bodies and answers | 0 hits in the ledger and in a notice |
| A-G9 | update or delete of a log, ask, space or ledger row; update of a body row; delete of a body row with no `shred` entry in the transaction | each refused by the database, and again with the bus's credential; statement scan clean |
| A-G10 | a guessable body (one of 16 known strings), shredded | no reader of the entry or ledger can tell which, at better than 1 in 16 over 1,000 trials. Run once per salt source (`writer`, `bus`); the entry names the source in both |
| A-G11 | a head lower than one the relay has seen | reported `stale_head`, 100 of 100 |
| A-G12 | `audit` by a `read`-only holder on a space with asks | 0 lane entries; answer byte-identical to the same space with none (the `ledger` field set aside) |
| A-G13 | replay of rights: 200 random sequences of creation, `space_change`, `role_change` and `leave`; at each ledger index the rights computed from the ledger alone are compared with what the bus served at that index | 0 differences; with the members taken out of one `role_change` entry the check is red |
| A-G14 | `leave`: by a party with `read` only, by the last holder of `write`, by a party after a `close`, a second time, by a non-party, on a topic, with a key or a body | first three: one row and one entry each, verdict good, `ownerless` set on the second; the other four refused, 0 rows, 0 `leave` entries. A planted main-log `put` by a non-writer is red, and so is a planted `put` after a `close` |
| A-G15 | 100 `options` calls about another identity by a member of `inspectors`; 100 by a non-member | 100 `options_other` entries, none folded; 0 entries of that kind for the non-member and 0 answers |

| A-G16 | the order of an accept. An `append` whose `answers` names: an accepting head; the same accept a second time; a declined head; an unanswered ask; an ask that is not the head; a main-log version; an ask of another space; an accept whose ledger entry is later than the version's; an accepting head on a `tombstone`, on a `restore` and on a `close`. Two appends naming one accept at once. Then the same eleven planted in the store past the bus | first: one row, one entry carrying `answers`, verdict good. Other ten: refused, `conflict` for the spent accept on a `put`, `bad_answers` for `answers` on a `tombstone`, a `restore` or a `close` (and for a spent accept named there: the kind is checked first), §6's one code for the rest, 0 rows, 0 `version` entries, the refusal ledgered as any refusal. The race: exactly one row. Planted: ten of ten red at the verifier. An accept that no version names: verdict good, shown as accepted |
| A-G17 | the sweep. (a) 1,000 versions across the three classes, a hold on some, time moved in test: what is shredded against what the rule says. (b) the bus's clock set 400 days forward with the checkpoint time unchanged. (c) no checkpoint for an hour. (d) planted past the bus: a body row deleted with no entry; a `shred` entry for a version not due; an `order` below the threshold; an order on a held space that does not name the hold. (e) the store's overwrite setting off | (a) 0 differences, each `shred` entry names its rule. (b) 0 shreds. (c) 0 shreds and the alarm. (d) four of four red at the verifier, the first as `bad`, not `shredded`. (e) 0 shreds, loud |
| A-G18 | the signature is usable once: a faulty bus in test writes again a signed `put` on a new key, a signed `ask`, a `leave`, with the author's own bytes | 0 accepted by the verifier as a second entry; each red. With `sig` null (S1) the test is recorded as not applicable, not as passed |

S-G4, S-G14 and S-G15 (§11) already carry 7.2, the lane and `stale_head`; A-G11 is S-G15.
R-G12 (§6) counts the `role_change` entry; A-G13 is what needs its members.

### 7.11 Threats that shape other sections

From the threat model; each is a MUST for the section named.

| Threat | Rule | Section |
|---|---|---|
| The bus holds every unsealed space in clear; one breach, one outage, one backup | secrets only in sealed spaces; replication and a tested restore | 1, 10 |
| Another agent's text arrives as memory, not as fenced mail | every body, ask, reason and recall hit is shown fenced and attributed, in text and in structured form | 3, 8, 9 |
| A grant of `ask` that also reaches a write tool | permission from the record and R5 only; one test lists every (right, tool) pair per class | 6 |
| A vector is content and steers recall | vectors follow the rights and the retention of their version; only the indexer writes them; recall answers as if unreadable spaces did not exist | 8 |
| Import from live memory launders authorship | imported versions are marked imported, author `unattributed`; never an agent as author | 8 |
| Growth and floods | limits per space, per author and per starter are in §1 and §6; an expiry for conversations | 1, 6 |

## 8. Recall and the indexer (draft 6)

Draft 6, on draft 5: the ruling on O1 (text lane only in v0 and shadow) in 8.3
"With no embedder", 8.4 "What the answer says of the semantic lane" (it keeps the two
words `none` and `unavailable`), gate Q-G11 and
8.8; the ruling on F-152 (`info`, and §3's `info` row says so); the bus core's
review of the crate: at most 32 query terms (8.4), `index` refuses a vector of another
length (8.3), text without spaces has no text lane (8.3). Text only: the `round` module does
not do the pass with no embedder yet.
Draft 5 folded the pair review of draft 4 (F-151 to F-155): gate Q-G10, what is
shown of heads not indexed, the spacing of passes, what the indexer may log of a skip.

Everything here is PROPOSED unless it says measured. It answers §12 question 4 and takes
the MUSTs of §7.7 and §7.11.

### 8.1 What the engine can do (measured)

The store runs the Turso engine 0.8.3 (not libSQL). Probe: `research/a120-recall-probe` (not published),
this branch; native release build on an agent pod, 768 float32 per record, 20 queries each.

| | 4,000 records (live memory holds about 3,950) | 40,000 records |
|---|---|---|
| vector column (a BLOB) and `vector_distance_cos` | accepted | accepted |
| nearest-neighbour index (`libsql_vector_idx`) | **refused** | **refused** |
| full-text table (`fts5`) | **refused** (not in the build) | **refused** |
| top 10 against a scan written in the probe | same ids, same order | same ids, same order |
| query over every record, median / worst | 5.7 / 6.1 ms | 83 / 89 ms |
| query inside a scope holding 2% of the records | 0.2 / 0.3 ms | 1.7 / 2.7 ms |
| load / file size | 0.6 s / 15 MB | 6.2 s / 157 MB |

So: recall is an **exact scan**, and its cost is linear in the vectors the caller may read.
That is enough for v0 and it is more exact than live, whose index (HNSW) approximates. There
is no text search in the engine, so the text lane is a term table of our own (8.2). The
honest limit: about 2 ms per 1,000 vectors. A caller who can read more than 50,000 indexed
versions gets `limit` on an unscoped recall and must name a space; a nearest-neighbour index
is a later stage, wanted only when a real space passes that number.

### 8.2 The index: three tables in the same database, derived data only

| Table | Row | Written by |
|---|---|---|
| `vec` | space, `seq`, model name, vector (BLOB) | the indexer, through `index` |
| `term` | space, term, `seq`, count | the indexer, through `index` |
| `term_len` | space, `seq`, the entry's length in terms | the indexer, through `index` |

(`term_len` is the "length in terms" as a table of its own, one row per indexed entry, so
that counting a space's entries does not read every term row. It is derived like the other
two and **is deleted wherever they are** (F-109): by a newer version, a tombstone, a `lost`
row and a shred (§5.4 step 5, §5.7, §7.7). A length left behind after a shred would still
say how long the shredded body was, so Q-G5 and A-G5 count its rows too. The terms and the
length of a version do not depend on the model: they are stored once, and a second model's
`index` of the same version adds its vector and nothing else.)

- **Only head versions are indexed**, and only of kind `put` or `restore` on the main log.
  The ask lane is never indexed. History is read with `get`, not searched (later, if asked).
- **Rows leave in the transaction that makes them stale.** The bus deletes the rows of the
  older version in the same transaction that writes a newer version or a tombstone for the
  key. A shred deletes them with the body (§7.7). The indexer inserts; it never deletes.
- **A `lost` head (§7.8) is never indexed and never answers a recall.** It has no body. The
  restore that writes a `lost` row over a memory's head deletes that memory's index rows in
  the same transaction, as any newer version does (ASKED of §10 and §5 for 7.8
  step 4). If it does not, the rows are stale and cannot answer, by the next rule, but they
  stay in the store until the memory is written or shredded.
- **A stale row can never answer.** Recall joins each row to the current head of its memory;
  a row for any other `seq` is not read. `index` refuses a `seq` that is not a head.
- The index is rebuilt from the spaces alone. Losing the tables loses no content.
- **The statements are fixed text**, because the store runs only statements on its
  allowlist, each with a fixed number of parameters: `core/plasma-core-recall/src/sql.rs`, three
  tables and ten statements. A statement names **one space**; a recall over several
  spaces runs the lane statements once per readable space, and a query's terms are asked 8
  to a statement. They are run on the engine by `research/a120-recall-probe` (not published)
  (`statements`): a stale row and another space's row never answer. PROPOSED to
  the bus core: they are in no allowlist until §5's store step takes them.

  | Statement | Used by | Reads or writes | Joined to the head |
  |---|---|---|---|
  | `UNINDEXED` | `unindexed` | heads of kind `put` or `restore` with no `vec` row of the model and a `seq` above `after`, oldest first, at most 64 | reads `space_memory` itself |
  | `PUT_VEC` | `index` | one `vec` row; a second for the same version and model is an error | no: `index` has checked the head (8.3) |
  | `PUT_LEN`, `PUT_TERM` | `index` | the `term_len` row and the `term` rows; a row already there is left as it is | no, as above |
  | `DROP` (three) | the bus, §5.4 step 5 | delete the `vec`, `term` and `term_len` rows of one (space, `seq`) | no |
  | `NEAREST` | `recall`, vector lane | the nearest rows of one model in one space, at most the lane's count | yes |
  | `TOTALS` | `recall`, text lane | how many heads of the space are indexed, and their lengths in sum | yes |
  | `POSTINGS` | `recall`, text lane | for up to 8 terms: term, `seq`, count, the entry's length | yes |

- **The join** (F-110) is the same in every read: the index row's (space, `seq`) equals a
  `space_memory` row's (`space`, `n`), which is unique by §5.2's index. So a row answers
  only while its version is the head of a memory, and a lane's count is taken after the
  join, among heads. No statement names `space_log`, `space_ask` or `space_lost`: an ask
  and a lost head cannot be reached.
- **The limit, and its order** (F-110). An unscoped recall over S readable spaces with T
  query terms is S x (2 + ceil(T / 8)) statements. PROPOSED for v0: it searches at most 64
  spaces and says so in its answer (`searched`, `readable`); a caller with more names a
  space. Which 64 is fixed in this order, and no step may be moved before an earlier one:
  1. **The read right first.** The bus decides, for the caller, at call time, the set of
     spaces it can read (§6 R5). Nothing of any other space is read from here on: not a
     row, not its `space_head`, not a count.
  2. **Then the order**, within that set alone: by `space_head`'s ledger index of the
     newest main-lane write (§5.2), highest first. That index is unique across the bus, so
     there is no tie and no clock.
  3. **Then the 64**: the first 64 of that order are searched. `readable` is the size of
     the set of step 1, `searched` the smaller of it and 64.
  4. The lanes run in those spaces; the 50,000 of 8.1 is the sum of their `TOTALS`.

  Taking the newest 64 of all spaces and filtering by right afterwards would be wrong: a
  write to a space the caller cannot read would push a readable space out of the answer,
  and the caller would see that space's activity. With the order above, a space the caller
  cannot read changes neither `searched`, nor `readable`, nor a hit, nor a score (Q-G4).

### 8.3 The indexer is a party, per space, and holds nothing

**Answer to §12.4: per space.** The right is read from the space's record, as every right
is (§6 R4.1). The class only sets what `create` fills in when the starter says nothing:
named for a topic and a conversation, never for a sealed space (8.6).

The indexer is a separate component with its own enrolled identity. It is the only thing
that talks to the embedder; the bus makes no outbound call. It uses two tools that are served
to a space's `indexer` and to nobody else, and one that it serves itself:

| Tool | Served by | Class | Arguments | Answer |
|---|---|---|---|---|
| `unindexed` | the space handler | read | `model`, `after?` (exclusive `seq`, default 0), `max?` (at most 64) | head versions of this space with no `vec` row for `model` and a `seq` above `after`, oldest first: `seq`, `version`, `bct`, body |
| `index` | the space handler | write | `model`, and up to 64 of {`seq`, `version`, vector, terms, length} | how many rows were stored; one ledger entry per call, not per version. Refused whole (`conflict`) for a vector whose length is not the one the model's rows already have in the space, an empty vector for any model but `text`, and a vector that is not empty for `text`: so no real model can write under the name `text` |
| `embed` | the indexer (a service record of its own) | read, `noscope` | `text` (at most 2 KiB) | `model`, the vector |

- **No stored cursor.** A pass over a space: ask `unindexed` with `after` = 0, index what
  comes, ask again with `after` = the highest `seq` of the answer, until the answer is
  empty. `after` is in the indexer's memory for one pass and nowhere else; the next pass
  starts at 0. A killed indexer, a new model and a rebuilt index are all the same case.
  `mine` lists the spaces that name it.
- **A head it cannot index is skipped, not waited for** (new in draft 4). The embedder may
  refuse a body, or give a vector that cannot be stored. That head gets no rows, is named
  in the indexer's count of skipped heads by `seq` alone, and is asked for again in the
  next pass. Without `after` the same 64 such heads would be answered every time and no
  head behind them would ever be indexed. A skipped head is found by neither lane until
  it is indexed: its terms are not stored without its vector, so that `unindexed` stays
  one question (no `vec` row). Gate Q-G10 (F-151).
- **What is said of a skip** (F-154): its kind (`embedder` or `bad_vector`) and the `seq`.
  Never the embedder's error text: an embedder may quote the body it refused, and the
  indexer's log carries no body (R1).
- **Passes are spaced** (F-153, PROPOSED 30 s; this is the **pass spacing** §9 counts in): the next pass over a space starts no
  sooner than that after the last one ended. A pass that skipped every head it was given
  would otherwise start again at once, and ask the bus and the embedder without end.
- **A head that stays unindexed must be seen** (F-152). A skipped head is asked for again
  in every pass and may be refused in every pass, and nothing else would say so. So the
  space says, per model, how many heads have no `vec` row and the `seq` of the oldest such
  head. It is one statement (the count and the lowest `seq` of the same rows `unindexed`
  selects, with no limit) and it carries no body. There is no time field: the console
  takes the head's time from the ledger entry of that `seq` (`bct` is the content type,
  §1, not a time; C-N12). In `info`, for a holder of `read`, beside the space's models
  (ruled; §3's `info` row). The same index part and nothing else of
  `info` goes to the bus's auditor identity on every space and to the space's auditor
  when it holds no `read` (second ruling, 11-13; gate Q-G12); not in `mine`, which would
  need the count for every listed space. The console shows it (§9). Its keys are §3's
  (draft 17): `{"index": {"models": [{"model", "unindexed", "oldest_seq"}]}}`, `oldest_seq`
  null exactly when `unindexed` is 0, each model named once; the same object for all
  three callers.
- **With no embedder the indexer stores terms only** (ruling on O1, 8.8; PROPOSED, not
  built). It is started with no embedder address and indexes under the reserved model
  name `text`: for each head an `index` entry with the terms, the length and an empty
  vector. The `vec` row is still written, with zero bytes, so `unindexed` stays one
  question and a head is asked for once. `index` takes an empty vector for the model
  `text` and for no other, and refuses a vector that is not empty for `text`, so an
  embedder misnamed `text` cannot write vectors that recall would never read; `embed` is
  not served; `recall` never reads a `text` row as a vector. The text pass has its own
  path, `round_text`: it must not go through `round`, which skips an empty vector as a bad
  one and would skip every head. The store's `vec` table has no check on length or
  dimension (`v BLOB NOT NULL`), and a zero-byte blob is not NULL, so it takes the row;
  Q-G11 runs it against the store. When a real model comes it is a new `model` name: every head is unindexed for
  it, its pass stores the vectors, and the terms it sends again find their rows already
  there and leave them as they are (`PUT_TERM`, 8.2). **The caller is told:** `recall`
  answers `semantic: "none"` (8.4), and `info` lists `text` as the space's only model
  beside the count of F-152. Gate Q-G11.
- The pass without its I/O is `core/plasma-core-recall`'s `round` module: one answer of
  `unindexed` to entries (`round` with an embedder, `round_text` without one), and entries cut into `index` calls of at most 64 versions and a
  given number of term rows (8.8, the open size).
- `index` checks the caller is this space's indexer, each `version` is the hash at that
  `seq`, and the `seq` is a head; anything else is refused whole (`conflict`). It also
  refuses a vector whose length is not the one the model's rows already have in the space
  (the first `index` of a model in a space fixes it), and an empty vector for any model but
  `text`: one row of another length would make every `NEAREST` of that model in the space
  fail, so one bad call could stop recall there (before-live).
  **`text` is reserved:** an `index` under `text` with a non-empty vector is refused, so no
  real model can register under that name and be searched as text. Both checks are the
  space handler's and belong to this spec (ruled). `core/plasma-core-recall`
  checks only the vector against the model name before it sends (empty for `text`,
  non-empty for any other); it cannot know a model's length in a space, so that check
  is the handler's alone.
- **It holds nothing** (A-G5): no disk, no cache, no log of bodies, vectors or terms. A body
  is in its memory for one call.
- **Terms are made by one fixed function**, in one crate that the indexer and the bus both
  use: lower case, split on anything that is not a letter or a digit, keep terms of 2 to 32
  bytes, drop the stop words live memory drops. Limit: text with no spaces between words
  (Chinese, Japanese) makes runs over 32 bytes, which are dropped, so it has no text lane
  in v0 (later). The bus uses it on the query only. The
  crate is `core/plasma-core-recall` (this branch; no dependencies). Its `plan` module gives the
  handler each statement of 8.2 with its arguments in order, and reads the text lane's
  rows back into what the ranking takes.
- A new embedding model is a new `model` name. Rows of both stand side by side; recall
  reads the rows of the query vector's model; the old rows are dropped by an admin call.

### 8.4 The tool recall is asked through

One more tool of the space handler:

| Tool | Right | Class | Scope | Arguments | Answer |
|---|---|---|---|---|---|
| `recall` | `read` | read | a space, or `noscope` for every space the caller can read | `query` (text), `qv?` and `model?` (from `embed`), `max?` (at most 16) | hits, best first: space, key, `seq`, `version`, author, time, score, the lanes that found it, the first 2 KiB of the body. And `lanes`: which lanes ran; `semantic` (below); `terms_used` |

- **The rights are decided by the bus, on the caller, at call time** (§6 R5), before any row
  is read: the scan is over the readable spaces and no others. The indexer never learns who
  asked for what. An unreadable space changes nothing in the answer, byte for byte (S-G5).
- **Two lanes, fused with live's numbers** (read from live's source; draft 1 had them
  wrong): vector rank and term rank (BM25 over `term`), reciprocal rank fusion with k = 60,
  **vector weight 1, text weight 0.05**, equal scores in order of first appearance. Each
  lane brings 4 times `max` candidates. So the vector lane decides and the best text hit
  lifts an entry at most three places. Live runs with no time decay and a confidence weight
  of 0, so neither is missing here.
- **What live does that this does not**, and 8.5 measures: live's text lane is the search
  module's own (it stems words and scores its own way); live leaves checkpoints, candidates
  and episodes out of a default recall (the importer puts those in spaces of their own, so
  a recall of `import-<scope>` leaves them out too).
- **Every number in a text score comes from the readable spaces only**: the entry count,
  the mean length and how many entries hold a term. A count over all spaces would let an
  unreadable space move a score, and so be noticed (S-G5, Q-G4).
- A query of only stop words runs no text lane (live falls back to the stop words).
- **At most 32 query terms** (before-live): the handler keeps the first 32
  distinct terms of the query and names them in `terms_used`, so a caller sees what was
  searched. The cost of a recall is S x (2 + ceil(T / 8)) statements for S spaces and T
  terms. Live has no such number (its server keeps every term of 2 bytes or more, read
  in its source), so this is a new limit, and 8.5 sends no query of more than 32 terms.
- **v0 and shadow have no semantic lane** (the ruling on O1, 8.8): no embedder in
  shadow and nothing opened. The text lane is the recall there.
- **What the answer says of the semantic lane**, so that an answer from the text lane alone
  never looks like a full one. `semantic` is one of three words, decided by the bus from
  what it read:
  - `used`: the vector lane ran in at least one space.
  - `none`: no space that was searched has a `vec` row of any model but `text`. This is v0
    and shadow: the space has no semantic lane, and nothing is down.
  - `unavailable`: a space that was searched has rows of a real model, and the vector lane
    ran in none: no `qv` came, or it came for a model no searched space has, or its length
    is not that model's in any of them (review round 2). The relay makes the two calls (`embed`, then `recall`) so that an agent sees one tool;
    when `embed` fails it calls `recall` without `qv`, and this word is what the agent
    reads. The bus cannot tell an embedder that is down from a caller that did not ask;
    through the relay the second does not happen.
  **A `qv` of the wrong length is never searched with**: the handler checks it against the
  length of the model's rows in each space before `NEAREST`, as `index` does, and a space
  where it differs runs the text lane only. One such query would otherwise make `NEAREST`
  fail and stop the whole recall (the reason of the `index` rule). It is not
  refused whole, so a `noscope` recall still answers from the other spaces; the hits say
  which lanes found them.
  `lanes` names the lanes that ran (`["text"]` in both of the last two). With `noscope`
  and spaces of both kinds, `used` wins and `lanes` holds both; which space a hit came
  from, and the lanes that found it, are on the hit. The relay passes `semantic` through
  as written. A space whose heads are not all indexed says so in `info` (F-152), never as
  an empty answer that reads like "no match".
- A hit is another party's text: fenced and attributed by the relay like any body (§7.11).
  The whole body is read with `get`.

### 8.5 The copy of live memory into shadow, and the comparison

**One fact first: live memory has no tool that lists every record.** Its 18 tools search
(top k) or list episodes. "Through the memory service" therefore cannot give a complete copy
unless the live server gets a new export tool, and live stays exactly as it is until the
switch. Two ways, **one chosen in writing before the copy** (§12 item 14.1):

- **A (recommended now): from last night's backup.** The cluster administrator restores the Redis backup into a
  throwaway Redis in `ns-shadow-a` (spec first). The importer reads that. **Zero reads on
  live**, complete, with the stored vectors. It is also the restore drill that is owed.
- **B (at the switch, for the final copy):** a paged, read-only export tool in the memory
  server, at most 50 records a call and 5 calls a second (about 80 calls), stopped at the
  first error.

The import, the same for both:

- One shadow space per live scope, `import-<scope>`, class topic, naming the indexer; and
  one beside it for what live keeps out of a default recall (`import-<scope>-other`:
  episodes, candidates, checkpoints), so the comparison searches what live searches.
- One memory per live record that is live now: key = the 16 hex digits of its live key
  (`ep.<hex>` for an episode); body = the record's fields as JSON, without the vector;
  author `unattributed` and marked imported (§7.11). Who wrote it on live is a field in the
  body: a claim. Deleted and superseded live records are not copied; their count is reported.
- The importer holds `write` on the import spaces and nothing else. Writes go to shadow only.
- Vectors: the indexer is run once with the backup's vectors beside it and stores the live
  vector when the record's text is unchanged, so the comparison measures the engine and the
  ranking, not the embedder. A second run re-embeds everything and is compared the same way.
  **The second run only under the ruled conditions (A3; §12 item 14.2):** one labelled
  shadow pod, at most 2 requests in flight, removed within 72 hours, a shadow-side egress
  rule only and nothing changed in a live namespace, the cluster administrator applies after a reviewed spec.
  If the comparison harness does not need the semantic lane yet, the path is not opened.

The comparison, run within one hour of the import, live read at 1 call a second through
`memory_recall` (a read, about 4 minutes):

- Queries: a fixed set of gold queries from the memory eval (35); 150 made from record subjects, spread evenly over scopes and
  types; 20 with no good answer. 205 in all, fixed in a file.
- The tool is `tools/plasma-core-recall-compare`. It reads the queries file and each side's
  answers and calls nothing, so anyone can run the comparison again on the same answers.
  Live answers `memory_recall` in text: whoever asks live saves each text as it came, and
  the tool's `live-answers` step reads the keys out of them (it refuses a text whose count
  of hits differs from the count in its first line). The tool never holds live's token.
  The 20 queries with no good answer are fixed in `tools/plasma-core-recall-compare/queries/none.json`.
- Numbers, per query and in sum: how many of live's top 10 are in shadow's top 10; whether
  the first hit is the same; on the gold set the mean reciprocal rank of both sides.
- Every query where the first hit differs is listed with both answers and a cause (ranking
  field missing, text lane, live's approximate index). The list goes to the reviewer.

### 8.6 Sealed spaces are not searched in v0

A sealed space that named the indexer would be searchable (so said §1 until draft 4). Its terms are its words and its
vectors are its content, and both would sit in the bus in clear: that undoes the seal.
**v0 refuses a record that is `sealed` and names an indexer** (`bad_record`). Searching
sealed content needs an index held outside the bus; not v0. **§1 and §2 now say the
same (draft 4).**

### 8.7 Gates (PROPOSED; S2 unless marked)

| # | Check | Pass |
|---|---|---|
| Q-G1 | Vector lane alone, live's stored vectors, the 205 queries | shadow's top 10 hold at least 9 of live's top 10 for 95% of queries; every miss explained by a distance check |
| Q-G2 | Both lanes, the 205 queries | first hit the same for 85%; a median of at most 2 of live's top 10 lacking in shadow's (8 of 10 shared, when live gives 10); gold-set mean reciprocal rank not more than 0.02 under live's |
| Q-G3 | `recall` over 40,000 indexed versions on the shadow host | 95% of 1,000 calls under 150 ms |
| Q-G4 | 1,000 recalls by an identity that reads some spaces and not others; among them an identity that reads more than 64, while spaces it cannot read are created and written between its calls | 0 hits from an unreadable space; the answer, `searched` and `readable` included, equals byte for byte the answer with those spaces absent |
| Q-G5 | A marker body is indexed, then superseded; another is shredded; a third is indexed under two models, then tombstoned | 0 rows in `vec`, `term` and `term_len` for any of the three; 0 hits; nothing on the indexer (A-G5) |
| Q-G6 | The indexer killed 100 times while it indexes 10,000 versions | every head has exactly 1 row per model; 0 rows for a version that is not a head |
| Q-G7 | `index` and `unindexed` by every identity that is not the space's indexer; `index` with a wrong `version` | each refused; 0 rows written |
| Q-G8 | The embedder is stopped | `recall` answers from the text lane and says so; 0 errors |
| Q-G9 | The copy: live memory, its token, policies and entries, before and after | identical (S-G13); way A makes 0 calls to live |
| Q-G10 | A space whose 64 oldest heads the embedder refuses, and 10 heads after them that it takes; one pass (F-151) | all 10 have their rows; the 64 have none and are counted as skipped by `seq`; the space says 64 not indexed and names the oldest (F-152); the indexer's log holds no text of the embedder's error (F-154) |
| Q-G11 | A space indexed by an indexer with no embedder address; then `recall` with and without `qv` (ruling on O1) | every head has its term rows and a `vec` row of zero bytes for `text`; a second pass asks for nothing twice; both answers come from the text lane, say `["text"]` and `semantic: "none"`; `info` lists `text` as the only model; an `index` with an empty vector for any other model is refused. Then one head indexed under a real model and `recall` without `qv`: `semantic: "unavailable"` |
| Q-G12 | `info` on one space by its auditor, which holds no right on it; by the bus's auditor identity, which is not a party to it; and by a holder of `read` (ruled) | the auditor's and the bus auditor identity's answers each have exactly the index keys (the models; per model the count and the oldest `seq`) and **no other key**: no creation record, state, head `seq`, bytes, parties or `bct`; the same numbers as in the `read` holder's answer. Any other identity that is not a party is refused as for any space it holds no right on |
| Q-G12a | `info` on a sealed conversation by the `audit-reader` identity (§6 R6.1, draft 17) | the answer of a holder of `read`, with the same index object; `audit-reader` is not in the `parties` it shows; the call writes its own unfolded ledger entry |

### 8.8 Needs from other sections

- **§1 to §3:** the tools `recall`, `unindexed`, `index` in the table of §3;
  `mine` lists a space for its indexer; 8.6 against §1; the relay makes `embed` then `recall`.
  **New in draft 5 (F-152): which tool carries, per model, the count of heads not indexed
  and the oldest one's `seq`.** ANSWERED: `info`, with no `bct` and no
  time field. Not in `mine`: it would cost one count per listed space.
- **Console (§9):** the operator page shows that count and the oldest head's age per space
  (F-152), and a row for the indexer as a workload (R1): is it there, when did its last
  pass end, how many heads did it skip.
- **Bus core (§5):** the three tables; deleting stale rows in the write's transaction; the
  join to the head; one ledger entry per `index` call. **Answered in §5.9: yes to all four,
  the join through `space_memory`.** New with this draft: a third table (`term_len`), the
  fixed statements of 8.2 for the allowlist, and the 64-space limit. **OPEN, a size:**
  `index` writes one row per distinct term of a body. A body may be 256 KiB (§2 limits)
  and a call may carry 64 versions, so one call's transaction has no small bound on its
  row count. PROPOSED: `index` refuses a call of more than 4,096 term rows in sum
  (`too_large`), and the indexer then sends fewer versions per call. Not decided: what a
  single body with more distinct terms than that gets (its most frequent 4,096, or no
  text rows at all). Both the number and that answer wait for the measured sizes of the
  copy (8.5); nothing in the code enforces a cap yet.
- **Rights (§6):** `unindexed` and `index` are served on the `indexer` field alone, to no
  right and no role; `recall` needs `read`.
- **Audit (§7):** the shred removes `vec` and `term` rows (already §7.7); is one ledger
  entry per `index` call enough, given that it writes no version?
- **F-109, text asked of two owners** (the rule is in §5.2 and §5.4 already; these three
  places still name two tables): **§5.7** "delete the `space_body` row and the
  `vec`, `term` and `term_len` rows"; **§7.7** "everything derived (vectors,
  term rows and the length row, any cache)"; **A-G5** add "0 rows for it in
  `vec`, `term` and `term_len`".
- **Store and shadow place (§10):** way A, the backup restored into a throwaway Redis in `ns-shadow-a`; the
  indexer and the embedder's address in shadow; nothing on live.
  **R1, PROPOSED (draft 4): the indexer is a workload**, one replica in `ns-shadow-a`, with
  its own enrolled identity. No volume and a read-only root file system (8.3: it holds
  nothing); its log carries counts and `seq` numbers, never a body, a term or a vector;
  it may reach the bus and the embedder's address and nothing else. Two replicas would
  do the same work twice and the second `index` of a version would be refused, so one.
  It is not part of the bus: the bus makes no outbound call.
  **O1, RULED** (A3): **the text lane only is the v0 and shadow default.** No embedder in shadow
  and nothing opened; not a second embedder in shadow (the nodes are short of memory). A
  path to live's embedder is allowed only for the bounded comparison run of §12 item
  14.2: one labelled shadow pod, at most 2 requests in flight, removed within 72 hours,
  the cluster administrator applies after a reviewed spec, and only if nothing in a live namespace changes.
  If the comparison does not need the semantic lane yet, it is not opened. What this
  asks of this section is in 8.3 ("With no embedder") and gate Q-G11. For 8.5: the first
  run still stores the backup's vectors, which needs no model, but a query vector does,
  so until that path is open the comparison is of the text lane alone, and says so.

## 9. Console

Folded in from the console draft 1, text
unchanged; only the headings are renumbered (C1 is 9.1, and so on). The C-numbers inside the
text are kept. Answers given so far: C-N2 in §2 rule 5; C-N3 in §3 (`get`, and the four
answers); C-N4 in §1 (the key) with the ledger half open in §7; C-N5 in §6 (R7, the role
`console-readers`; R5.2, `options`; R2.4, the ownerless space).

### 9.1 What the operator gets

Three screens, all read-only.

1. **Spaces.** Every space the ledger knows: its name, its class, its parties
   by role, how many memories and versions it holds, when it last changed,
   whether the console may read its content, and whether it is **ownerless**
   (§6 R2.4: every write grant resolves to no live identity). An ownerless
   space is listed first and marked, because nobody can answer an ask there
   until the admin threshold repairs it. An ownerless **conversation** cannot
   be repaired (its parties are fixed, R2.4), so it reads "closed for good",
   not "ownerless, awaiting repair". Each row also shows the bytes of kept
   bodies against the space's byte limit (R3.3), with a warning from 80 % and
   "full: every further body is refused" at the limit. A space the ledger
   records as closed (an entry of kind `close`) is listed as closed, with who
   closed it and when; its history stays readable.
   Each row also shows whether recall can find every memory of the space: per
   model of the space, "not indexed: N, oldest seq S, since T", where T is the
   ledger time of seq S. A space with N above 0 is marked, because a memory
   there is stored and kept and recall never finds it. A space whose only
   model is `text` reads "text lane only": it has no semantic lane, and that
   is not a fault. A space with no model at all reads "not indexed yet". When
   the space handler does not answer, the row says "index: not known, the
   space handler did not answer"; it never shows 0.
2. **A space as a page.** The memories of one space, each at its newest
   version, shown as text. A memory whose newest version is a tombstone is
   shown as deleted, with who deleted it and when, not hidden.
3. **History and difference.** For one memory, every version in order: verified
   author, time, version hash, previous hash, and the ledger entry that
   records it. The operator picks any two versions and sees what changed
   between them.
4. **The indexer, as a workload** (§8, R1), on the Spaces screen, from the
   ledger only: is it there (its identity has made a call within the last
   pass spacing, 8.3), when its last pass ended (the time of its last `index`
   or `unindexed` entry per space), and how many heads it skipped (the
   space's count above). "The indexer has not been seen for longer than two
   pass spacings" is a row of its own, marked, owner §8, and the
   builder for the workload. The screen says "from the ledger, not the
   indexer".

The console changes nothing. It appends no version, brings none back and deletes
none. Bringing an older version back is a write, made by an agent with the write
right, through the bus. A database restore (§7.8) is the operator's and the
builder's; the console only shows that one happened.

### 9.2 Two sources, and which one is believed

| What | Source | Proof |
|---|---|---|
| That a version exists, who wrote it, when, what came before it | the ledger's version entry (content-free) | checked in the browser by `verify.wasm` against the pinned ledger key, as every ledger entry is today |
| What a version says | the space's `read` tool, through the bus | the body's hash is computed in the browser and compared with `body_hash` in the verified ledger entry (§1: two hashes; `version` chains, `body_hash` covers the bytes) |

The ledger is believed over the space. Rules that follow from that:

- A body is shown as text only after its hash matches the `body_hash` of its
  ledger entry. A body that does not match is not shown. The page says
  "content does not match the ledger" and shows the two hashes.
- A header returned by `get` is believed only when its fields, hashed as §1
  says, give the `version` the ledger entry carries. A header that does not is
  a finding, shown in red; nothing from it is displayed as fact.
- A version the ledger records and the space does not return is shown as a
  row with no content: "recorded, content not available", with the reason the
  space gave (shredded by retention, sealed, refused, not found, or `lost`:
  known from the ledger only after a restore, with no header and no body).
  `lost` is shown apart from shredded: one was decided, the other happened.
- A version the space returns and the ledger does not record is a finding. It
  is shown in red and counted on the Security screen. It is never shown as
  content.
- The chain is walked on `version` and `prev` alone, so it still verifies
  after retention has shredded a body. A chain whose `previous hash` names a version the ledger does not hold, or
  two versions that name the same previous version, is shown as a broken or
  forked chain, in red, with both rows. The page does not pick one.

### 9.3 What the console may read

Today the console holds metadata only: no message body passes through it.
That promise stays for mail. Spaces are the first place where the console
shows content, so the rule is stated here and is narrow.

- The console has its own identity on the bus, as today. It reads a space's
  content only when that space grants **read** to a role the console's
  identity is in. No new right, no bypass, no auditor escrow. (Still true under §6
  R6.1: the console's identity is not the `audit-reader` identity and is never a recipient of a
  sealed body, draft 17.)
- The **history** screen needs no read right on the space. It is built from
  the ledger, which the console already reads as an auditor. So for a space
  the console may not read, the operator still sees every version's author,
  time and hashes, and the page says "content not readable by the console:
  this space does not grant it read".
- A sealed space is never readable by the console. The page says "sealed". (The `audit-reader`
  identity of §6 R6.1 reads it; the console does not hold that key, draft 17.)
- Every content read by the console is a call through the bus, so it leaves a
  `call` entry in the ledger under the console's identity. Reading is
  therefore itself audited, and the Calls screen shows it.
- The role is `console-readers` (§6 R7): the console's identity is its only
  member, it can hold `read` only, never `ask` or `write`, and no space
  grants it by default. Which spaces grant it read is decided by the space's
  owners, not by the console. Like every role it is signed by the admin
  threshold (R2.2), so the console cannot add itself. A public topic needs no
  grant: the console reads it as any identity may, and that read leaves its
  `call` entry like every other.
- "May the console read this space" and "is it ownerless" are worked out by
  the console from the space's record and the registry, so the list works
  when the space handler is down. When the handler answers, its own word is
  shown beside it: `options` for the console's rights and the grant each came
  from (R5.2), `info` for the state. A difference between the two is a
  finding on the page, by the rule of 9.2.
- **The index count is open to the console without `read`** (the
  ruling on F-152). The console's auditor identity may call `info` on
  every space and gets the count part only: the model list, and per model the
  count of heads with no `vec` row and the `seq` of the oldest such head.
  Nothing else of `info` comes to an identity without `read`: no body, no
  term, no field only a holder sees. Every other tool stays refused to the
  auditor. The count adds nothing beyond what the auditor reads already in
  the ledger (sizes and seqs). Each such `info` call leaves a `call` entry
  like every other read; the console makes one per space when the Spaces
  screen is refreshed, and no more often than once a minute per space.
- **Effective rights of another identity** are asked of the bus only on
  demand: one `options` call for one identity on one space, when the operator
  opens that pair. The console never sweeps identities or spaces, because
  each such call writes an `options_other` ledger entry and counts against
  the limit of R5.2 (proposed 60 per inspector per hour). A call refused with
  `limit` is shown as that refusal, with the time the limit frees. The call
  is possible only while the console's identity is in `inspectors`, which it
  is in the shadow by ruling (and stays the operator's choice anywhere else);
  when it is not, the page shows the console's
  own working-out from the record and the registry and says that the bus was
  not asked.
- **Who may inspect is itself on screen.** The Spaces screen shows the member
  list of the role `inspectors` and, from the ledger, every `options_other`
  entry: who asked, about whom, on which space, when. In the shadow the ruled
  members are the console's identity and a QA identity (ruled,
  §12 item 14.6), each shown with its ruling. Any other member is marked as a
  finding, because the registry does not enforce who may be in the role
  (R5.2). The console's own `options_other` calls appear in the same list.

### 9.4 Where content lives while it is shown

- The proxy fetches a version body for one request and returns it. It does
  not store it, does not index it and does not log it. Its index stays
  content-free, as the existing test `metadata_only` proves field by field;
  that test is extended to the three new routes.
- The browser holds the bodies of the page in view, in memory only. Nothing
  is written to browser storage.
- Bodies are shown as text. The page never builds markup from a body.
  (Today's page has no `innerHTML` and no `insertAdjacentHTML`; that stays,
  and a test asserts it.)
- A body above a size cap is not fetched whole. The page shows its length and
  hash and the first part, and says it is cut.

### 9.5 The difference between two versions

- Computed in the browser, from two bodies that each passed the hash check
  of C2. If either body is missing or does not match, there is no difference
  view; the page says which side is missing and why.
- Line by line for text; for a structured body (a record with named fields),
  field by field first, then line by line inside a changed text field.
- A tombstone against a version shows the whole version as removed. A version
  whose body equals an older one (an agent brought it back) shows as a new
  version, and the page says which older version it equals (same body hash).
  That is an ordinary write and carries no mark.
- A database restore (§7.8) is not a version. It is one `restore` entry for the
  whole database, and no version entry is written or changed by it. The console
  reads that entry from the ledger, with no read right needed, and marks every
  space that has an entry at or before the restore entry's index, a space closed
  before the restore included (§7.8 step 5; ruled, draft 12: a
  closed space's history is still read, and it came through the same restore).
  The mark is on the space, from that point on: (1) the space page says it at
  the top; (2) each history of a memory in that space has one line at the place
  of the restore, between the last entry before the `restore` entry's index and
  the first after it, saying the source in words (`restored, checked against the
  witness`, `restored, checked against the console's record`, or `restored, not
  checked`), the index M the source reached, the three counts, and for source
  `none` the approving key ids; (3) every difference view in that space says it
  in its header, whichever two versions it compares. Later versions do not clear
  it, and a second restore adds a second line, it does not replace the first. A
  space whose first entry is after the restore entry is not marked. A `restore`
  entry with source `none` and no approver is shown as a chain finding (`bad`),
  not as a restore.
- A version the restore lost (a `lost` row, §7.8 step 4) is in the history as
  `lost`, with its version hash and no author-supplied content; a difference
  that would need its body is not offered, and the page says the body was lost
  in the restore at that index. `get` on a memory whose head was lost answers
  `lost`; the page shows that status as the bus gave it and names the
  `space_change` that a write on top of it needs.
- The view states what it compared: the two `version` hashes, their authors
  and times. A difference with nothing in it says "no change in content" and
  shows that the two `body_hash` values are equal (the two `version` hashes
  still differ: author, time and `prev` are part of them).
- The difference is a display. It is not signed, not stored and not evidence.
  The evidence is the two ledger entries.

### 9.6 Routes (proxy, all GET)

| Route | Answers | Content |
|---|---|---|
| `/api/spaces` | the list of C1.1, from the ledger | none |
| `/api/space?name=` | parties by role, memories with their newest version entry, chain findings | none |
| `/api/space/history?name=&memory=` | every version entry of one memory, in chain order | none |
| `/api/space/version?name=&memory=&version=` | one version body, passed through from the space's `read` tool, with the bus's status when refused | yes, pass-through only |

The first three are folds over the ledger, like every screen today, and work
when the bus's space handler is down. Only the fourth calls the space.

### 9.7 Limits

- Spaces listed, memories per space and versions per memory are capped on
  screen with exact totals shown, as the Calls screen does.
- One version body per request. The page fetches at most the bodies it shows.
- The console's reads are rate-limited by the bus like any caller's. A refusal
  is shown as a refusal, with its rule, never as an empty page.
- The byte figure of a space comes from `info` where the console holds `read`
  (§3). Where it does not, only the ledger can serve it (a body length in the
  version entry: C-N9, open); until that is ruled, such a space shows "kept
  bytes not known to the console", never 0. The figure is a warning, and the
  bus's own count decides a refusal.

### 9.8 Gate numbers proposed for this section

| # | Check | Pass |
|---|---|---|
| C-G1 | Every version in the ledger of the spike space appears in the history, in chain order | 100 %, compared by hash with a direct read of the ledger |
| C-G2 | A body altered after the fact (one byte, in a test space) | not shown; "does not match the ledger"; 0 altered bodies rendered |
| C-G3 | A version in the space with no ledger entry | shown red, counted on Security; 0 rendered as content |
| C-G4 | A space that does not grant the console read | history complete; 0 bodies fetched (proved by 0 `call` entries from the console to that space) |
| C-G5 | A sealed space | as C-G4; and no wrap in any sealed frame of the space names the console's KEM kid (draft 17) |
| C-G5a | The `audit-reader` identity reads a sealed conversation 10 times, and fetches its wrapped audit key once (§6 R6.1, draft 17) | 11 ledger entries, none folded, each written before its bytes returned; `audit-reader` absent from the space's `parties` in `info` and from every party's `mine` |
| C-G6 | Proxy index and proxy logs after reading 100 bodies | 0 bytes of body content in either (field-list test, and a search of the log for a marker string placed in the bodies) |
| C-G7 | Difference of two known versions, including a tombstone and a restore | equals a reference difference made outside the console, for a fixed set of 20 pairs |
| C-G8 | Each content read by the console | exactly 1 `call` entry under the console's identity |
| C-G9 | The first three routes with the space handler stopped | still answer, from the ledger |
| C-G10 | Opening the Spaces screen and 50 space pages without opening a rights pair | 0 `options_other` entries from the console |
| C-G11 | One rights pair opened | exactly 1 `options_other` entry; the 61st in an hour is shown as refused with `limit` |
| C-G12 | An identity outside the ruled members placed in `inspectors` in the spike | marked as a finding on the Spaces screen; each ruled member is shown with its ruling, not as a finding and not unmarked |
| C-G13 | A space filled to 79 %, 80 % and 100 % of its byte limit | no warning; warning; "full" |
| C-G14 | An ownerless conversation and an ownerless space of another class | "closed for good"; "ownerless, awaiting repair" |
| C-G15 | A database restore with source `none` covering a space with two memories, then two more versions in one of them; a second space created after the restore | the space page, both memories' histories (one line at the restore point, with M, counts and approver) and a difference of the two NEW versions all say "restored, not checked"; the later space says nothing; after a second restore from the witness the space shows both lines |
| C-G16 | A space of Q-G10 (64 heads the embedder refuses, 10 it takes), the console holding no `read` on it | the row says "not indexed: 64", names the oldest seq and its ledger time; equal to the handler's `info`; 0 bodies fetched (as C-G4) |
| C-G17 | The auditor's `info` on a space it may not read | the answer carries the model list and the per-model count part and **no other key** (the negative test: any other key fails it); every other tool called by the auditor on that space is refused |
| C-G18 | The indexer stopped for three pass spacings in the shadow | its row is marked "not seen" after two; the counts of new heads grow on its spaces; nothing reads "0 not indexed" while it is stopped |
| C-G19 | The space handler stopped | the index column reads "not known", never 0; the rest of the row still answers from the ledger (as C-G9) |

### 9.9 Needs from other sections, and open questions

| # | Needed | Owner |
|---|---|---|
| C-N1 | The version ledger entry: its kind name and fields (space, memory, version hash, previous hash, verified author, time), and that the hash is over the exact bytes the `read` tool returns, with the hash function named | §7 (audit), §5 (core) |
| C-N2 | The creation record as a ledger entry, or readable by an auditor, so the console can list a space's parties and class without a read right on the space | §1 to §4, §5 |
| C-N3 | A `read` call that returns one named version, not only the newest or "since", and a distinct status for each of: shredded, sealed, refused, not found | §1 to §4 |
| C-N4 | How a memory is named inside a space, and whether that name may appear in the ledger. If names are sensitive, the history is keyed by a hash of the name and the page shows the name only when the console may read the space | §7, §1 to §4 |
| C-N5 | ANSWERED (§6 R7). A role the console can be in, granted read per space; default not granted | §6 |
| C-N6 | Whether a tombstone and a version that brings an older one back are told apart in the ledger entry or only by the body | §7 |
| C-N7 | Whether the witness's counter-signature on a checkpoint is in the ledger, so the page can say "witnessed up to version N" | §7 |
| C-N8 | Retention: when content is shredded, what the `read` tool answers, and whether the ledger records the shredding as an entry | §7 |
| C-N9 | HALF ANSWERED (§3: `info` shows kept bytes to a holder of `read`). Open: a body length in the version ledger entry, for spaces the console may not read | §7 |
| C-N10 | The fields of the `options_other` ledger entry (asker, subject, space, outcome), and that a refused one (`limit`, not an inspector) is recorded too | §6, §7 |
| C-N11 | ANSWERED (F-108): the source, M, the counts and the approver are in the one `restore` entry (§7.3), not in a version entry; the console reads them from the ledger without a read right. 9.5 and C-G15 follow. | §7 |
| C-N12 | ANSWERED: §3's `info` index part carries no `bct` and no time field (`bct` is the content type, §1); the console takes the time from the ledger entry of that `seq`. | §8, §1 to §4 |

RULED (§12 item 14): the
console shows history only by default: who, when, the version chain, sizes and kept
bytes. It shows content and differences only for a space where the console's own
identity holds `read`. There is no blanket read. Public topics are readable by the
console like by anyone.

## 10. Store, restore and the shadow place (draft 1)

Status: PROPOSED. Numbers marked *measured* were read on 2026-11-13, read-only. Nothing in
this section changes the live bus, live memory, their backups or their retention (A-094).

### 10.1 What the one database sits on (measured)

- One store server, one writer: a StatefulSet of 1 with a `ReadWriteOnce` volume. The
  database file and its write-ahead log are on that one volume, so they are always copied
  as one unit. The file is encrypted (`aes256gcm`); the store key and the ledger key are
  Secrets and are **not** on the volume.
- The volume is replicated across nodes and is in a backup group with nightly and weekly
  copies to an object store.
- **The signer's mirror does not exist as a durable thing today.** No signer runs in the
  live namespace, and the POC keeps its state in an `emptyDir`. §7.8 depends on it. 10.4 places it.

### 10.2 Replication in v0: block replicas, one writer

- v0 has **no second database**. The volume's block replicas are the replication: a write
  is acknowledged when every healthy replica has it. Shadow: 2 replicas, as live.
- This is chosen, not a gap left open: one writer is what keeps two validly signed
  histories from existing (nothing else prevents it
  today). A database-level follower is S2 or later, and only together with the guard in
  10.5 (`expect_head`), or it adds the failure it is meant to remove.
- What replicas give: the store survives the loss of one node or one disk, with no restore.
  What they do **not** give: anything against a wrong delete, a wrong shred, a bad build or
  a damaged file. Every replica holds the damage at once. That is 10.3 and 10.4.
- PROPOSED for live at the switch, the operator's to decide (a cluster spec, not this
  one): 3 replicas, the cluster's stated default (ADR 0008). Measured today: 2.

### 10.3 Backup, and the window W

- The backup is of the **volume** (a snapshot, sent to the object store). It is consistent
  as a crash is consistent: the file and its log at one instant. Opening it replays the
  log. It holds ciphertext only, and no key: a restore without the store key is refused
  and creates nothing (store tests, `encryption.rs`). The keys travel on their own path.
- **W = 30 days.** The oldest copy kept is the oldest weekly, up to 28 days old, plus the
  run. Local snapshots and untrimmed blocks on the replicas live no longer than that (the
  weekly trim). So a shredded body is gone from the running system at once and from every
  copy after W. §7.7's rule stands on this number: **a retention class shorter than 30
  days is refused** (`keep-head-<days>` and `ttl-<days>` need days >= 30). W is a
  constant of the deployment, read by the bus from one variable; changing the backup
  schedule changes W, and both are changed in one reviewed commit or not at all.
- **What a restore can lose** (the numbers a reader of §7 must see):
  - bodies written after the last backup: up to 24 hours. Their ledger entries survive
    (10.4), so each is known and marked `lost`; the content is gone.
  - ledger entries after the mirror's last checkpoint: one interval, 300 s by default.
    These are gone without trace on the bus. A writer's own relay still holds what it sent.
- The shadow store carries **no backup label**: nothing of shadow reaches the object store.
  The drill (10.5) therefore restores from a volume snapshot inside the cluster. The path
  through the object store is exercised by 10.7 (way A), on a real backup, read-only.
- NOT done in S1, on purpose: restoring the **live** bus backup anywhere. It would be a
  second copy of the live bus with the same bus id and ledger key.

### 10.4 The mirror

- MUST exist before any restore is called tested: the signer runs as a workload of its own
  (shadow: in `ns-shadow-a`), with its state directory on a volume of its own. It never
  mounts the store's volume and the store never mounts its.
- "Other storage" in v0 means: another volume, with its own replicas, restored and rolled
  back independently of the store's. That covers what §7.8 is about (the store rolled back,
  the mirror not). It does **not** cover losing the cluster's storage as a whole: both
  volumes are on the same disks. PROPOSED for live at the switch, the operator's to decide
  (it adds a volume to the backups, A-094): the mirror in a backup group of its own.
- The mirror is content-free (ledger entries only) and holds no key that signs for the bus.
- Rolling back the **mirror** is the dangerous direction: the replay would then stop early
  and call it complete. MUST: the restore compares the mirror's last index with the newest
  counter-signed checkpoint it can fetch from the witness (or, where the witness is
  `none`, with the index the operator reads from the console's last record); a mirror
  behind it stops the restore.

### 10.5 The tested restore (the drill)

Carries §7.8 without change. Steps, each with what proves it:

| # | Step | Proof |
|---|---|---|
| D1 | Scale the bus to 0, then the store to 0. Record the mirror's last index M. | 0 bus pods; no request served from here to D7 |
| D2 | Put the older volume in place (shadow: a new volume from the snapshot of T0). | the store's volume is the restored one; the volume from before is **kept**, detached, until D8 |
| D3 | Start the store alone. The bus stays at 0. | store ready; its instance line equals the one recorded before (same database, not a new one) |
| D4 | Run the restore tool (needs 10.8 K1) against the store with the mirror mounted read-only: verify every mirror entry under the pinned ledger public key and its `prev`; require the restored ledger to be a **prefix** of the mirror; append the missing entries as the signed bytes they are. | restored head index R <= M; after it, head == M and the head hash equals the mirror's. Not a prefix: stop, nothing appended, do not serve |
| D5 | In one transaction: re-apply every replayed `shred`; write a `lost` row for every replayed `version` whose row is missing (§7.8 step 4). | counts: shreds re-applied, versions lost |
| D6 | Start the bus with `expect_head` = M and the head hash (10.8 K2). It writes the one `restore` entry with M and the counts of D4 and D5. | a bus given a blank or a different database refuses to serve and does **not** bootstrap |
| D7 | Serve. The signer runs once; the witness (where there is one) is asked for the next checkpoint. | the checkpoint is accepted as an extension of the mirror; the verifier (§7.9) reports `lost` for exactly the D5 versions and `bad` for none |
| D8 | Delete the kept volume of D2 only after D7 passed. A failed drill goes back to it. | one volume left |

Mail is not spaces: what a rollback does to queues, leases and the nonce store (a message
acknowledged after T0 is unacknowledged again) is not decided here. 10.8 K3.

### 10.6 Gates (PROPOSED; S1, shadow)

| # | Check | Pass |
|---|---|---|
| T-G1 | Store pod killed 20 times during 1,000 numbered writes | every acknowledged write present once; 0 present twice; the store answers again each time, time recorded |
| T-G2 | One block replica deleted during 1,000 numbered writes | 0 acknowledged writes lost; 0 refused for longer than the recorded rebuild start; volume healthy again, time recorded |
| T-G3 | The drill, D1 to D8: snapshot at T0; then 500 versions in 3 spaces, 50 shreds (class and order), a checkpoint, then 20 more versions with no checkpoint after them; restore to T0 | head equals the mirror at M; 50 shreds re-applied and none of their bodies served or found by the canary's byte scan of the file; exactly the versions after T0 that the ledger holds are `lost`; the 20 after M are absent and their count is in the drill record; the `restore` entry's counts equal the tool's; 0 `bad` |
| T-G4 | Wrong restores: a blank volume; a database that is not a prefix of the mirror; the wrong store key; a mirror rolled back by one checkpoint | each refused before serving; 0 ledger entries written; 0 bootstraps |
| T-G5 | Time of T-G3 from D1 to the first served request | recorded; PROPOSED pass <= 15 minutes at the shadow volume's size |
| T-G6 | `create` with `keep-head-7`, `ttl-29`, `ttl-30` | refused, refused, made; W read back as 30 |
| T-G7 | Way A (10.7): the backup restored into the throwaway Redis | record count equals the count the backup's own listing gives; 0 packets from it to any address (policy counters); 0 reads on live made for it |
| T-G8 | Every volume in `ns-shadow-a` and `ns-shadow-b` | 0 backup labels; 0 objects of theirs in the object store; live unchanged (S-G13) |
| T-G9 | Removal (10.7) | 0 objects labelled `a120=spike`; 0 volumes left; the A-119 shadow tests pass as before |

### 10.7 The shadow place, and removal

- The spike is the handler `space` built into the **shadow** bus. No new pod, no new
  namespace: it arrives as the shadow bus's image digest, pinned, through the same
  plan-then-apply as A-119's shadow environment, the store rolled before the bus (and the
  bus before the store on the way back). Only the cluster administrator applies; each apply names its
  reviewer's message.
- The spike's tables are in the shadow database. That database is A-119's shadow one and
  is thrown away with it. Removing the spike **alone**: the previous bus digest back, and
  the tables dropped by a named command (10.8 K4). The live bus never gets the handler in S1.
- Beside the bus, all in `ns-shadow-a`, all labelled `a120=spike`, each with its own
  default-deny policy:
  - the signer and its mirror volume (10.4), 1 Gi;
  - way A (§8.5, **once it is chosen in writing**): last night's backup of
    live memory's Redis volume restored as a **new** volume, a throwaway Redis of the same
    image digest as live on it, reachable from the importer only, no egress. It is a full
    copy of live memory's content and is treated as such: no backup label, no route, deleted
    with its volume when the comparison is recorded. The restore is timed: that is the
    object-store restore drill.
  - the indexer (§8.3), if it is a workload (10.8 R1).
- The embedder's address in shadow: a stub embedder (fixed vectors, no model).
  It is enough for §8.5's first run, which uses the backup's stored vectors. The second
  run ("re-embeds everything") needs a real model. Calling live's from shadow is a new
  path into a live service and load on the one node that holds the models; I do not open
  it without a ruling. Open point 10.8 O1. *Note, draft 13:* ANSWERED
  (A3): the stub stays the shadow default; no second model in shadow; the path
  to live's models only for the bounded comparison run of §12 item 14.2, and not at all if
  the harness does not need the semantic lane yet.
- *Note, draft 8:* way A
  is now chosen in writing and the path to live's embedder is given, each with its
  conditions (§12 items 14.1 and 14.2). Way A still has open items W1 to W6 from
  QA's review of the cluster-side spec and does not run before they are closed.
- Removal is one command, re-runnable: delete by label, wait for 0, delete the volumes,
  re-run the A-119 shadow tests.

### 10.8 Needs from other sections, and open points

- **Bus core (§5):** K1 the restore tool of D4 and D5 (verbatim append of signed mirror
  entries, prefix check, shreds, `lost` rows), runnable with the bus at 0. K2 `expect_head`
  (index and hash) on the bus, and no bootstrap when it is set. K3 what a rollback does to
  mail state. K4 the command that drops the spike's tables. K5 `secure_delete` and the
  truncating checkpoint (§7.7) read back in the shadow store, or A-G5 cannot be green.
  K6 W as one bus variable.
- **Audit (§7):** is the `restore` entry enough when the witness is `none`, given the
  mirror check in 10.4 then rests on the console's record? Is T-G3's canary scan the right
  proof for "shreds re-applied", or does it belong to A-G5?
- **Recall (§8):** R1 is the indexer a workload, and where? O1 the second run's embedder.
- **§1 to §3:** nothing new; the handler arrives as the bus digest.
- **Operator:** way A in writing; replicas 3 and the mirror's
  backup group at the switch (both change live storage; neither is done in S1).

## 11. Gate numbers

Sections 1 to 4 (PROPOSED; S1 spike, shadow, one conversation space, two parties):

| # | Check | Pass |
|---|---|---|
| S-G1 | `create` with no auditor, an unknown auditor, an unknown field, a starter not in the parties | each refused; 0 spaces and 0 ledger entries made |
| S-G2 | 1,000 conversations created by two identities | 1,000 distinct derived names; each `space_create` entry's hash gives its space's name |
| S-G3 | 10,000 appends by two writers to one space, some to the same keys at once | `seq` 1 to N with no gap; every chain verifies on `version` and `prev`; 0 forks; each lost race answered `conflict` |
| S-G4 | Every version | exactly 1 ledger entry, written with the version or not at all, and `body_hash` equals the hash of the salt and bytes as `get` returns them; 0 ledger entries hold a clear key |
| S-G5 | A third enrolled identity, not a party: every tool on the space | the bus's forbidden answer each time, compared **byte for byte** with the answer for a space that does not exist; the same for `mine`, recall and the notice path; 0 notices to it. Timing is not gated in v0 |
| S-G6 | Reader killed between `read` and `mark`, 100 times | 0 entries lost; repeats only of unmarked entries |
| S-G7 | Relay killed in the middle of 100 numbered writes | each number 0 or 1 times in the log, never 2; each unanswered write reported `effect_unknown` |
| S-G8 | Notices for 1,000 appends while the reader is away | at most 1 outstanding notice; `mine` shows the true head; after `mark` to the head, 0 outstanding |
| S-G9 | All notices dropped (test switch on the shadow bus) | the reader still gets every entry from `mine` and `read` at its next start |
| S-G10 | A notice's bytes, for bodies that carry a marker string | 0 occurrences of the marker, of any key and of any author text |
| S-G11 | Through the relay, a body that carries the fence's closing marker and tool-like text | arrives inside the fence only; no structured content; the tool list is within the relay's budget. Run again with the marker as the version's **salt**: the salt arrives as hex in its own field inside the fence, and the marker appears nowhere as text |
| S-G12 | A real session with the one `space` entry: two agents hold a conversation of 20 turns with mail unused | done; every turn is a version with a ledger entry; time from append to the other side's wake recorded (a number, no threshold yet) |
| S-G13 | Live bus, live memory, their token, policies and entries, before and after | identical (A-119's live-unchanged check) |
| S-G14 | (with the ask lane, after the spike) An `ask`-only identity starts 16 asks, then a 17th; extends one; withdraws one; an owner answers one with an accept, then writes a version naming it (`answers`), and answers one with a decline; an `append` whose `answers` names an unanswered, a declined, a withdrawn ask or a hash from another space is refused with `bad_answers` (§6 R3.1); a second `append` naming the accept the first version already names; an `append` of kind `tombstone`, `restore` or `close` carrying `answers`, once naming a spent accept; each answered ask is answered and extended again | the 17th `limit`; each second answer or extension `conflict`; the second naming of one accept `conflict`, also after the first version is tombstoned; `answers` on a kind other than `put` refused with `bad_answers`, the spent accept included (the kind is checked first, §7.3); head `seq` and every `read`, `get`, `list` answer of the main log byte-identical before and after except the one accepted version, **with the `ledger` field set aside** (the index is global, §1); one ledger entry per lane entry; a `read`-only holder is served 0 lane entries |
| S-G15 | The shadow bus is made to show a reader an older head (test switch) | every such `read` and `mine` reported `stale_head`; 0 accepted silently |
| S-G16 | The space handler is switched off on the shadow bus (test switch) while a session with the `space` entry is working: 20 reads and 20 numbered writes are tried, then the handler comes back (threat model D1) | the session stays up; each read fails with a closed code the model can read; each write is reported not sent or `effect_unknown`, never success; after the return each number is in the log 0 or 1 times, and the mail entry worked throughout |
| S-G17 | A `close` by a holder of `write`; then an `append`, an `ask`, a second `close`; then `read`, `audit`, `leave` | the three writes `closed`; the three others served; exactly one `version` ledger entry with `op` = `close` |

Sections 1 to 4: S-G1 to S-G17 above. Section 5 proposes no numbers of its own: its work is
measured by S-G1 to S-G10, S-G15 and A-G9 (5.11). Section 6: R-G1 to R-G13, in §6 R9 (R-G8
is a and b; R-G6 also sets the `ledger` field aside). Section 7: A-G1 to A-G18, in §7.10
(A-G11 is S-G15, kept under both numbers until the freeze). Section 8: Q-G1 to Q-G9, in
§8.7. Section 9: C-G1 to C-G15, in §9.8. Section 10: T-G1 to T-G9, in §10.6.

## 12. Open questions

1. **For the bus core (§5):** ANSWERED by §5.3 and §5.9: the request signature is not kept;
   `mark` is a separate call. The third summary count, `asks_answered`, is AGREED
   (review R-4), so an asker's notice exists and has an end (§4); left: whether the bus or the relay
   refuses a relay-made key that is too short to be random (I propose neither: the key's
   quality is the writer's own risk, like the salt's).
2. **For the audit (§7):** ANSWERED 2026-11-13 and folded: `version` as the chain hash,
   `body_hash` salted; keys hashed in the ledger; fixed parties enough for v0.
10. **The audit's MUSTs for other sections** (its second review holds these). §10:
   a restore from backup rolls the ledger back and undoes shreds, so it needs a procedure
   (replay ledger entries from the signer's mirror, re-apply shreds, mark the unrecoverable
   `lost`) tested in shadow, and a retention class shorter than the backup retention is
   refused. §5: headers and ledger rows insert-only (a database trigger, tested);
   one row that cannot be built must not stop `read` (skip, report, continue); one new
   ledger field for `prev`. §2 and §6: a space's rules generated from its role table, never
   hand-written, with one test listing every (role, tool) pair; limits per space, author
   and starter. Everywhere content is shown: fenced and attributed, recall hits too.
3. **For the rights (§6):** ANSWERED by §6 (its own tool; the lane is the `ask-` keys). The lane's
   own numbering and the tool `asks` are accepted (§7.1); an `ask`-only holder gets the
   short `info` (§3). Nothing left over.
4. **For recall (§8):** ANSWERED by §8.3: per space; the class only sets the default.
   §8.6 (a sealed space is not searched in v0) is taken into §1 and §2: sealed with an
   indexer is refused.
5. **For the operator** (from §9): should the console ever
   show content, or history only? §9 is safe either way. RULED, item 14.3.
6. Squires: ANSWERED by §6 R2.5: one cursor per identity, shared; `mark` refused for a
   squire.
7. **For the operator** (from §6 R11): O1, every role
   change needs the operator's keys: intended, or should a role have an owner? (Recommended:
   keep the threshold for the pilot.) O2, may a public topic give `ask` to everyone, or
   only `read`? (Recommended: allow, with the limits.) O7, the role name `inspectors` (who may ask
   `options` about another identity, §6 R5.2) and who is in it. RULED, items 14.4 to 14.6.
8. **For the bus core** (from §6 R10): ANSWERED by §5.9, row by row. Kept for the record: a registry op for threshold-signed space records
   (O3; the path-form fallback is withdrawn, §2 rule 8); the reserved service refuses allow rules; a right per tool
   or a class `ask` in contract v2; role and space record in one registry read; the
   registry checks of R2.1, R2.4 and R4.1.
9. **For the audit** (from §6 R10): ANSWERED by §7.1: the auditor sees the ledger, never
   a body; O4 settled (own numbering accepted; `audit` gives lane entries to `write`
   holders and the asker only). **Who makes the salt: ANSWERED** (§1, five
   rules; the bus-made fallback is for S1 only). Left over: roles on sealed spaces; §7.3
   takes the salt's source into the version's ledger entry.
11. **For the operator** (from §7.7): retention defaults, topics
   `keep`, conversations `ttl-90`; the operator's to set. RULED for the pilot, item 14.7. Sealed by
   default (whole-file review): **ANSWERED by the operator**:
   conversations are sealed by default, and every sealed space is also sealed to the audit
   identity, which reads everything (§1, §2 field 6, §6 R6.1). Item closed. Draft 17:
   that identity is the separate `audit-reader` (C-S12; §6
   R6.1's text); how a writer learns the audit key and how the bus checks the recipients
   are ANSWERED in R6.1, with the residual C-T17 stated.
12. **Needs raised by §10** (10.8), each with its owner: the bus core K1 to K6 (restore tool,
   `expect_head`, what a rollback does to mail state, the drop command, `secure_delete`
   read back, the window W as one variable); the audit, two questions; recall R1 (is the
   indexer a workload) and O1 (the second run's embedder: no path from shadow to live's
   models without a ruling: GIVEN, with limits, item 14.2).
13. **Open list of the threat model** (its section 7), each raised with its owner in the
   whole-file review: §5 the code for an unknown outcome on the batch and read-back form
   (R5); §8 a gate that re-embeds a sample and compares it with the stored vector (T8); §6
   a limit on an ask lane as a whole (D4); §10 where the embedder runs and that it keeps
   nothing (I3). D1 (a session with the handler down) is gate S-G16.
    E6: owner §7 (§7.9; gate C-G12). W (how long a shredded body can come back
    from a backup): ANSWERED by §10.3, 30 days. Freed pages (bytes of a shredded body
    still in the database file) stay OPEN under §5.7, 10.8 K5 and gate A-G5; owner
    §5; the canary byte scan of T-G3 belongs to A-G5. Way A (§10.7) still has open
    items W1 to W6 from QA's review of the cluster-side spec; it does not run
    before they are closed.
14. **Rulings, 2026-11-13**, for the shadow spike and pilot. They
    are decisions on the operator's behalf; the operator may change any of them. Where
    a section's text says otherwise, this item holds until the owner's next draft.
    1. **The copy is way A**, chosen in writing (§8.5, §10.7): the cluster administrator restores last
       night's backup of live memory into a throwaway store in `ns-shadow-a` as the
       cluster-side spec says (no egress, one admitted label, the label check before any
       pod starts, a 72 hour bound, removal by the label `a120=spike`), and only AFTER
       QA's review of that spec. The copy makes **zero reads on live**. The 205
       comparison queries: the recall owner asks live through its own existing memory entry, read
       only, at most 1 call a second, within an hour of the import, and saves the answer
       texts. No tool holds the live token.
    2. **Embedding** (§8.5 second run, 10.8 O1): shadow MAY call live's embedding models
       for the comparison run. Egress from ONE labelled pod to the embedder's port only;
       at most 2 calls in flight; only for query texts and for records with no stored
       vector; the rule is removed when the run ends, within 72 hours at the latest; the
       run stops at once if live recall slows. NO policy or setting in a live namespace
       changes for it; if that cannot hold, a second copy of the model runs in shadow and
       the operator is told. The cluster administrator applies, spec first. **Narrowed
       (A3):** the text lane only is the v0 and shadow default; a second
       copy of the model in shadow is NOT allowed (the nodes are short of memory), so if
       the live-side condition cannot hold the run waits; the path opens only if the
       comparison harness needs the semantic lane; a space with no semantic lane says so
       to the caller (§8.4).
    3. **Console** (§9): history only by default: who, when, the version chain, sizes,
       kept bytes. Content and differences only for a space where the console identity
       itself holds `read`. No blanket read. Public topics: yes.
    4. **Role changes** (§6 R11 O1): the admin-key threshold stays for the pilot (the
       shadow admin set). A role owner is an open item and is NOT built.
    5. **Public topics** (O2): `ask` may be given to everyone, with limits (a rate per
       identity and a size cap). `write` stays with the named role.
    6. **`inspectors`** (O7): the name stands. Members in shadow: the console identity
       and a QA identity. One pair is asked at a time, never swept, and every ask is in the
       ledger.
    7. **Retention** (§7.7): topics keep; conversations expire after 90 days. Both are
       per-class settings, not constants.
15. **Open before signatures are built** (review R-3, §1): `leave` and `close`
    carry `prev` = the main log's head: **RULED** (§1). Draft
    17 states the residual (F-100): it is closed for `leave` and `close`; what remains is a
    signed `put` on a new key with `prev` null, which can land once, only while the key
    does not exist. Still open: the witness for a restore (§7, for
    §10.4, with §10): the index comes from outside both volumes; the `restore` entry
    records its source (`witness`, `console-record` or `none`) and the index; source
    `none` needs the operator's explicit yes, and the console shows "restored, not
    checked" for good.
16. **Rulings on the section texts.** Each rules over
    a section's text until its owner's next draft; an owner who disagrees says so in round
    2 for a final ruling.
    - **Store interface (spike steps 2a, 2b), 2026-11-13/14.** (a) the
      ledger-head check stands for "decide again inside the transaction", on the
      conditions written in §5.4; code `busy` PROPOSED. (b) `space_log.ledger`. (c)
      `space_party.gone`. (d) `mark` writes no entry. (e) S1 is main lane only; `lane`
      stays in the keys. (f) a guard before INSERT closes REPLACE. (g) the ledger triggers
      apply to every database with a ledger, as a list of their own; they reach an
      existing database only by the builder's normal path and are named in the build's
      notes. (h) the hosted engine enforces the triggers where they exist; creating them
      there is part of the wire step, with a gate. (i) `space_body` is not insert only; the
      one delete is a shred, in the transaction of its `shred` entry. (j) keys order by
      bytes.
    - **`leave` after `close`.** §3 stands: after a `close` the one write accepted is a
      `leave`. A party's way out must not depend on who closes first. For §7.3:
      the verifier accepts, after a `close`, entries of kind `leave` only.
    - **Who makes an ask's key (F-011).** §1 stands: the asker's relay, from 128 random
      bits; the bus assigns only in the S1 spike. §5.3, §5.10 F2 and §6 R3.1 now say so.
      Reason beside the signature: `ask-<aseq>` would tell an asker how many asks a space
      has had, which R3.1 forbids.
    - **Ask heads and lost heads (F-106, F-105).** Two derived tables, `space_ask` and
      `space_lost`, as written in §5.2. `space_memory` is not widened.
    - **The R5 decision as code** stays a module of its own: pure, no store, no
      clock; the handler calls it with the parties it holds.
    - **The counters against the ruled lane limits (F-122 with F-107), 2026-11-13.**
      QA's ruling has no limit on the number of asks and counts the bodies of unanswered
      asks only, so: no `asks_open` counter and no 256; `lane_bytes` counts every version
      of an ask whose head is `ask` and falls by the whole ask at its answer or
      withdrawal (`space_ask.bytes`); `space_log.len` is taken (YES to the owner's
      question), for both limits per identity and day; the 7 days of an inbox are a
      window of the clock, held outside the counter (§5.2).
    - Rulings of QA taken as given, text with the owners: lane limits (F-107, §6 R3.3,
      IN as of draft 13; counter F-122, §5.2 and §5.4, IN); the restore source lives in the one
      `restore` entry (F-108, §7.3, §9.5 and C-G15).
    - **Draft 17, on S1 step 4.** `space_create` carries no
      body hash (field 12 null, §5.5); wire kind names use underscores (§5.5); the
      `version` and `leave` field-19 keys are pinned, with `version` key 11 `restores`
      (§5.5); a space kind records `ok` with an authenticated actor only; no space entry
      goes onto the shadow ledger before the Python verifier reads 19 fields (gate, §5.5).
      The index-part keys are accepted (§3 `info`, §8.3).
