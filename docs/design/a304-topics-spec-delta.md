# A-304 spec delta: topics with consent and epoch keys

Status: proposed. Includes the second operator amendment (order d5d95d21a740): membership is one-way, forks replace removal, and every vote is sealed to the auditor. Round 2 (order b7eadc2ac1ed) answers the review CHANGES ac6e74ed; §D12 lists each item. Governing decision: `docs/adr/0002-00-topics-consent-and-epoch-keys.yaml`.
This is the text to merge into `spec/protocol.md` once the ADR is accepted. Nothing here is
built. Sections are numbered as they would land (§9.4a, §9.5a, §12.7 to §12.13, §15).

## D1. Why not MLS, and why not pairwise sender keys (answers "MLS vs sender keys")

For 6 to 20 agents (hard cap 64, §5.4):

| | Pairwise sender keys (Signal) | MLS (RFC 9420) | Epoch key + derived sender chains (chosen) |
|---|---|---|---|
| Cost of one add or remove | every sender sends its chain key to every member: n² wraps | O(log n) update path | one committer sends n wraps |
| Who must be online | every sender | the committer | the committer (any member) |
| Group key secrecy after removal | yes, after all senders rotate | yes, by the tree | yes, by the new epoch secret |
| Healing after a leaked member state | on rotation | built in (update path) | needs KEM rotation + new epoch (§D2) |
| New code | little | a tree, credentials, key packages, welcomes | one key schedule and one commit object |
| PQ | X-Wing already ([draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)) | cipher suites are a draft ([draft-ietf-mls-pq-ciphersuites](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/)) | X-Wing already (§6.1) |
| Interop | none | yes ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) | none |

Choice: **epoch key + derived sender chains.** It is the shape of MLS with the tree removed:
an epoch, a commit, a confirmation tag, and a per-sender key chain. The bus orders commits as
it orders registry entries (a `prev` chain), so MLS's delivery-service job is already done.
Reopen MLS if a topic must exceed 64 members, if third-party interop is wanted, or when the IETF
MLS PQ cipher suites draft (`draft-ietf-mls-pq-ciphersuites`) is final.

## D2. Epoch keys (§12.7)

A topic entry gains `keying: "per-publish" | "epoch"`, fixed for the topic's life. `per-publish`
is today's §12.3 and keeps owner-only membership (§12.5). Everything below is for `epoch`.

```
epoch secret   E_n = 32 fresh bytes from the committer's OS generator
wrap_i         = HPKE.Seal(kem_i, info_e, aad_e, E_n)      ; info_e = "plasma-core/1/" ‖ bus_id ‖ "/topic-epoch/" ‖ topic ‖ "/" ‖ n ‖ "/" ‖ hex(rkid_i)
                                                          ; to each member and to the auditor kid when audited
epoch_hash     = SHA-256(deterministic CBOR of the topic_epoch entry)
conf           = HKDF-Expand(E_n, "plasma-core/1/topic-conf" ‖ transcript_hash, 32)
sender root    S(snd) = HKDF-Expand(E_n, "plasma-core/1/topic-sender" ‖ topic ‖ n ‖ snd, 32)
chain          CK_0 = S(snd);  mk_i = HKDF-Expand(CK_i, "msg", 32);  CK_(i+1) = HKDF-Expand(CK_i, "chain", 32)
body           = deterministic CBOR of [epoch_hash, i, ct]     ; ct = ChaCha20-Poly1305(mk_i, nonce = 0, aad, pt)
```

A message key is used once, so a zero nonce is safe; `aad` is the §12.3 aad. The envelope carries
`tpc.ep = epoch_hash`. Rules:

- The sidecar derives the sender roots for every member, deletes `E_n`, and advances each chain
  as messages arrive, keeping a bounded cache (at most 1000 per sender) of skipped keys.
- The bus checks `tpc.ep` equals the topic's current `epoch_hash` (`stale_epoch`), the publish
  ACL and the body size. It never holds a key and never opens `ct`.
- The auditor opens the wrap in each `topic_epoch` entry, derives the same chains, and reads the
  same ciphertext as a member. Forward secrecy against the auditor key is therefore the
  auditor key's own secrecy and shred (§12.4), and nothing more.
- **Confirmation.** Each member recomputes `conf` from its `E_n` and the transcript hash and
  compares it with the entry's. A committer that wraps different secrets to different members
  fails this for all but one group. A failing member posts a signed `epoch_reject` and does not
  use the epoch. The cost of this check is that a malicious committer can split a topic, which is
  now visible and can be left (§D6), not silent.
- **Every member verifies every epoch itself.** The bus's acceptance is not trusted. Before it
  uses epoch `n+1` a member sidecar checks, from public data and its own wrap: (a) `prev_epoch_hash`
  is the epoch it holds; (b) the wrap set is exactly the new members' current KEM kids plus the
  auditor kid; (c) `conf`; (d) the cited approval artifact: for n ≤ 10 every ballot signature, each
  reveal against its commit, and the XOR of the reveals is zero, for n > 10 the k distinct approval
  signatures over `proposal_hash`; (e) that `proposal_hash` names this subject and the current
  members hash; (f) for a leave, the cited `topic_leave` signature; (g) that the electorate used is
  the members of the previous epoch. A failure posts a signed `epoch_reject` and the member keeps
  its previous epoch.
- **Healing.** A passive thief of a member's stored state reads every later epoch wrapped to
  the stolen KEM key. Healing needs `rotate_kem` (§9.3) and then a new epoch. Any member MAY
  commit a `rekey` (no membership change; it does not lapse an open proposal, §D4) and sidecars SHOULD issue one every 24 hours or 1000
  publishes, and after any `rotate_kem` in the topic.

## D3. The topic chain and its new entry kinds (§9.5a)

The `topic:<key>` chain (§9.5) carries these kinds. Each is a ledger entry (`registry`) holding
hashes and ids only.

| kind | signed by | body (all hashes or ids) |
|---|---|---|
| `topic` (genesis) | owner | as §9.5, plus `keying`, `charter_hash`, `quorum_floor` (k floor, default 2n/3+1) |
| `topic_epoch` | the committer's current signing key | `n`, `prev_epoch_hash`, `change` (add / leave / rekey / found), `members_after`, `proof_ref`, `wraps`, `auditor_wrap`, `conf` |
| `topic_expect` | a member (signing key) | `reservation_id`, `identity`, `epoch`, `ttl` |
| `topic_accept` | the invitee (signing key) | `reservation_id`, `charter_hash` or `proposal_hash`, `kem_kid`, `approval_kid` |
| `topic_propose` | a member (signing key) | `proposal_id`, `proposal_hash` over `[topic, members_hash, op, subject, reservation_id, accept_hash, ttl]` (`members_hash` = hash of the sorted member ids of the epoch, so a rekey keeps it) |
| `topic_ballot` | the voter's **approval key** | `proposal_hash`, `phase` (pad_key / pad / commit / reveal), `value` |
| `topic_leave` | the leaver (signing key) | `epoch` |
| `topic_vote_record` | the voter's **approval key**, sealed to the auditor escrow key | `proposal_hash`, outer: `voter`, `sealed_hash`; inner (auditor only): `choice`, and for n ≤ 10 the value `v_i` and every pad seed used |
| `topic_audit_ack` | the auditor | `proposal_hash` or `epoch_hash`, `records_checked` (hashes), `result` |
| `approval_recover` | the member's signing key | `new_approval_kid`, `effective_at` (at least 72 hours later) |
| `topic_fork` | the creator (signing key) | `source_topic`, `source_epoch_hash`, `charter_hash`, recipients, `snapshot_hash` or none |

Rules: one accepted `topic_epoch` per `prev_epoch_hash` (the first wins, the next is
`epoch_conflict`); a revoked or retired key signs none (§9.5 `topic_put_key` rule); `by` matches
signature kids (`bad_header`).

## D4. Consent and reservation (§12.8)

Order of an add (the diagram in `a304-topics-summary.md` shows it):

1. **Reserve.** A member writes `topic_expect` for one identity. At most 3 open per member, each
   lives at most 72 hours, each is consumed by one accept. The bus can read the identity and
   nothing else; that is the cost of enforcing it without reading bodies.
2. **Invite.** `topic_invite` is delivered to the invitee's inbox only when a live reservation
   names it, and only through the invitee's own publisher allow-list (a FEATURES.md row that
   already exists). With no reservation the answer is `no_reservation`, whoever asks.
3. **Accept.** The invitee signs `topic_accept` over the exact charter or proposal. An
   unaccepted invite never becomes a member (`not_accepted`). A decline changes nothing.
4. **Propose.** A member writes `topic_propose` against the current `members_hash`. It lapses at
   24 hours or when the member list changes. One open proposal per subject; a denied or lapsed subject waits 24 hours.
5. **Vote** (§D5).
6. **Audit ack.** On an audited topic the auditor opens every vote record and the epoch's wrap set and posts `topic_audit_ack`; with no ack the bus refuses the commit (`audit_ack_missing`).
7. **Commit.** Any member builds `topic_epoch` for `n+1` citing the approval artifact.
8. **Snapshot** (§D7).

**Proposals and rekeys.** A proposal is bound to `members_hash`, not to the epoch hash. A `rekey`
commit keeps the member list, so it does not change `members_hash` and an open proposal stays
valid; any change in the member list (add, leave) lapses it. Pad seeds are wrapped to ephemeral
keys (§D5), so a rekey or a KEM rotation does not disturb a vote in flight.

**Founding.** `create_topic` names the recipients. The creator is member 0 of epoch 0. Every
recipient signs `topic_accept` over the same `charter_hash` (members list, keying, auditing,
quorum floor, snapshot policy), so each founder sees who else is in. The `found` commit needs no
vote: the accepts are the consent. A recipient that declines is simply not in the charter.

**Recipients count as reservations.** Each recipient of `create_topic` or `topic_fork` is a
reservation held by the creator (72 hours, consumed by its accept), so no recipient gets past the
rule that nobody is reached without one. Caps: at most 10 recipients per call and 10 open founding
reservations per creator, over both calls. Each invite goes through the recipient's own publisher
allow-list. Fork and found are therefore not a way round the 3-open limit of an add, nor a way to
flood an inbox.

`create_topic` keeps the §9.5 rules (`topic_reserved`, `topic_taken`).

## D5. Voting (§12.9)

New registry role: **approval key** (`approval_key`, subject = identity). Ed25519 in version 1
with a `suite` field so a hybrid PQ signature can replace it when that FEATURES.md row lands.
The first key for an identity is bound by an entry that needs `t` admin signatures. After that **no
admin can replace it**: the registry refuses an admin-signed entry for an identity that has an
approval key. Rotation needs a signature by the old approval key and by the member's own signing
key. If the approval key is lost, the member posts `approval_recover` signed by its signing key; it
takes effect 72 hours later, is visible in the ledger (and so to the auditor), and the old approval
key can cancel it in that time. The new key does not vote on a proposal opened before it took
effect. A member that has lost both keys leaves and is re-invited. It signs ballots and approvals
only. A stolen signing key therefore cannot approve anyone. The sidecar releases an approval
signature only on an explicit vote call from the agent and logs each one.

### n ≤ 10: unanimous, anonymous veto

Electorate = members of epoch `n`, with their current approval keys. Three rounds, each phase
signed by the approval key and posted to the bus; each phase closes when every voter has posted
or at the deadline (a missing post is a denial).

```
pad_key     each voter posts a one-time X-Wing public key for this proposal, signed by its approval key
pad round   for each pair i<j: i draws seed_ij, wraps it (X-Wing HPKE) to j's one-time key and posts it
commit      pad_ij = HKDF(seed_ij, "plasma-core/1/topic-veto" ‖ topic ‖ proposal_id ‖ proposal_hash ‖ id_i ‖ id_j, 16)
            v_i    = 16 zero bytes (approve)  or  16 fresh nonzero random bytes (veto)
            x_i    = v_i XOR (XOR of pad_ij over all j != i)
            voter posts H(x_i)
reveal      voter posts x_i
result      XOR of all x_i == 0  =>  approved ;  otherwise denied
```

Pairwise pads cancel in the XOR, so the result is the XOR of the `v_i`. Properties:

- **Who learns who declined.** No member. Every `x_i` is uniformly random to anyone who lacks the
  voter's pads; the bus and a non-member see only the result. The auditor sees every vote by
  design (§D8), so the veto is anonymous among members only. A voter who approved
  and sees a denial knows the vetoer is one of the other n-1; with two members that is one person,
  which is inherent to unanimity and not a leak of this protocol.
- **Colluders.** The set hidden among is the honest voters; a vetoer stays hidden if at least
  two honest voters remain. Colluding members can veto but cannot unmask the others' pads.
- **Cancelling a veto.** A cheater would have to know the vetoer's random value, which the pads
  hide, so it cannot be cancelled except with probability 2^-128. A cheater who posts noise
  only vetoes, which it could do anyway. So unanimity cannot be forged upward or downward by a
  voter; the worst a voter does is deny.
- **Last mover.** The commit round fixes every `x_i` before anyone reveals, so no one chooses
  after seeing the others.
- **Strength of the hiding.** The pads are derived by HKDF from seeds, so the hiding is
  computational: it holds as long as the seeds are secret and HKDF-SHA-256 is a good PRF. It is not
  information-theoretic, and this document does not claim that. Each seed travels in an X-Wing wrap
  to a one-time key that is deleted when the reveal phase closes, so stealing a member's long-term
  KEM key later does not open an old vote, and a recorded transcript gains nothing from a future
  quantum computer unless X-Wing itself breaks. The label names the topic, proposal id, proposal
  hash and both members, so a pad cannot be reused for another proposal or pair.
- **Bus.** It checks signatures, one post per voter per phase, that each reveal hashes to its
  commit, and the XOR. Nothing in that needs a key or a vote's meaning.
- **Cost.** At n = 10, 45 wraps of about 1.2 KB (about 54 KB) per proposal, plus 20 small posts.

**Compared with AV-net (Hao and Zielinski, *A 2-round anonymous veto protocol*, Security Protocols 2006).** AV-net needs a prime-order group, a Schnorr proof
per voter per round, and gives anonymity that a future quantum computer breaks retroactively
(discrete-log based). The pad version needs HKDF and XOR and one extra round, and its anonymity
holds against that computer. AV-net's advantage, no pairwise setup, does not matter at 10.
**Compared with a plain n-of-n aggregated signature**, which names the dissenter (the one signer
missing), the pad version names nobody.

### n > 10: k of n signatures

`k = min(n, max(quorum_floor, floor(2n/3) + 1))`, with `n` the live member count. The clamp matters
after leaves: a `quorum_floor` fixed at creation can never exceed the members left, or the topic
would be unable to add anyone. The artifact is the list of approval-key signatures
over `proposal_hash` from `k` distinct members; the bus checks them with the same count-the-
signatures code as the admin threshold (§9.4, `threshold`), against the electorate instead of
the admin set. Who approved is public; non-signers are indistinguishable from absent members,
so a decliner is not named. **FROST ([RFC 9591](https://www.rfc-editor.org/rfc/rfc9591)) is not used in version 1:** it would give a single
signature that hides the signer set, but its key shares belong to one member set, so every
membership change needs a new DKG or a resharing (the RFC leaves key generation to a trusted dealer
or a DKG), it is not post-quantum, and at 64 members the list costs at most 4 KiB. Revisit if churn is
rare and the artifact size matters.

### The bus and the approval

The bus verifies the artifact from public data. It learns *that* a proposal passed or failed and
who voted, not how any one voted (n ≤ 10) or who declined (n > 10). The key change (epoch `n+1`)
is accepted only when `proof_ref` points to a valid artifact for this exact `proposal_hash`,
`epoch` and `subject`; replay fails because both are in the hash.

## D6. Membership is one-way, and the fork (§12.10)

**No member removes another, ever.** Not by vote, petition, equivocation proof or admin
signature. The bus refuses any `topic_epoch` that drops a member unless it cites that member's
own `topic_leave` (`membership_requires_approval`).

| exit | who acts | what the bus checks | what each member checks |
|---|---|---|---|
| `leave` (unsubscribe) | the leaver only | `topic_leave` signed by the leaver | the same |

A leave starts epoch `n+1` with a fresh `E_{n+1}` wrapped to the others and the
auditor only. The leaver's vote is dropped: it leaves every open electorate, and every open
proposal lapses with the epoch (the lapse does not start the 24-hour wait on its subject). A
topic left with fewer than 2 members closes. The leaver keeps every epoch it held; no protocol
takes that back.

**Who commits.** The leaver cannot commit its own exit without holding the group's attention,
so after a `topic_leave` the lowest `rkid` among remaining members commits;
if it does not within 1 hour, the next does. The first accepted commit wins (`epoch_conflict`
for the others). **There is no idle age-out in version 1** (pending James, §D11 item 4): an idle member stays in
the electorate until it leaves. A revoked identity is refused by the bus (it receives nothing new)
and stays a member until it leaves. The cost is that an idle member that never votes denies every
n ≤ 10 add (a missing ballot is a denial), which the group answers with a fork.

**Fork to a new topic.** When a group keeps vetoing adds, members start a new topic and invite
whom they choose. `topic_fork` is `create_topic` with a link to the source:

1. The creator signs `topic_fork` naming the recipients and citing `source_topic` and
   `source_epoch_hash`. Creation is cheap: no vote anywhere, no reservation.
2. Each recipient signs `topic_accept` over the new `charter_hash`, as in founding (§D4). The
   founding set is the creator plus those who accept within 72 hours; a later acceptor joins by
   the normal add flow of the new topic.
3. If the charter's snapshot policy allows, the creator posts a signed snapshot (§D7) of the
   work log or state into epoch 1 and the founders countersign it. Only what the creator picks
   is carried.
4. The source topic is untouched. Nothing from it travels: no ballot, pad seed, vote record or
   epoch secret. The fork reveals nothing about who vetoed, but an excluded member can see it
   was left out.

The bus MAY cap forks (suggested 5 per member per 24 hours; open question) so a fork is cheap
and not a flood. The link is kept in the ledger, so the auditor sees "veto then fork" (§D8).

## D7. History snapshot (§12.11)

A new epoch hides old messages from a joiner, so a readmitted agent has no work log. Fix: **a
member posts a snapshot into the new epoch.** It is a message, signed by the poster, holding a
compact work log (for the first topic, the fleet work log) and `snapshot_digest`. Other members
may countersign the digest after recomputing it from their own copy. The joiner treats it as
trusted only with 2 countersigns (all members if the topic has 3 or fewer). The snapshot is a
claim by members, not proof of what was said, and a snapshot policy in the charter
(`none` / `work_log`) says what members may include. The joiner learns nothing the posting
member did not choose to give.

## D8. Audit, auditor-visible votes and the ledger (§12.12)

Epoch entries carry the auditor wrap, so the auditor reads exactly what the members read (same
chains, same ciphertext); `membership_mismatch` as in §12.3. From the start the auditor also
sees **who voted what**; members never do (n ≤ 10) or see only the public approvals (n > 10).

### The vote record

Each voter posts, with its ballot or approval, a `topic_vote_record`: a blob sealed (X-Wing
HPKE, as the epoch auditor wrap) to the auditor escrow key, wrapped in an outer envelope signed
by the voter's approval key. The bus verifies the outer signature and stores the blob; it cannot
open it and puts only `{proposal_hash, voter, sealed_hash, ts}` in the ledger. A ballot or
approval does not count unless its record hash is in the ledger, so a voter cannot hide a vote.
**The auditor opens every record, and every `topic_epoch` wrap set, and posts a `topic_audit_ack`
before the bus accepts the commit.** A record the auditor cannot open or verify (sealed to the wrong
key, or a wrap to a wrong key) counts as a denial for that voter, so a voter cannot hide its vote
by sealing garbage, and a committer cannot hide an epoch from the auditor by a wrong auditor wrap.
A voter that does not vote is recorded as absent (a denial).

Inner content, auditor only:

- **n ≤ 10:** `choice` (approve or veto), `v_i`, and every pad seed `seed_ij` the voter used.
- **n > 10:** `choice` (approve or deny), and for approvals the same signature that is in the
  public list.

### How the auditor checks the tally

For n ≤ 10, for each voter `i` the auditor recomputes `pad_ij` from `seed_ij`, then
`x_i' = v_i XOR (XOR of pad_ij)`, and compares with the public revealed `x_i` and the committed
`H(x_i)`. It checks that each `seed_ij` in `i`'s record equals the one in `j`'s record. Then the
public result (XOR of all `x_i` is zero) must equal "every record says approve". Any single
voter whose record does not reproduce its public ballot, or whose seed disagrees with its
partner, is flagged. What escapes: two voters lying in step on every shared seed. That needs
collusion and is flagged if any third record shares a seed with either.

For n > 10 the auditor counts approve records, checks each against the public signature list,
and checks the count against `k`. A flag is an alert to the auditor and does not undo the vote.

### What the ledger must retain (for later analysis, none built here)

| signal | recorded for | field |
|---|---|---|
| proposals by one member | every `topic_propose` | proposer, subject, epoch, ts |
| serial vetoes | every proposal | voter, choice (sealed), phase times |
| veto then fork | every `topic_fork` | creator, `source_topic`, recipients, ts, ids of proposals denied in the source in the last 30 days |
| veto then leave | every `topic_leave` | member, proposals denied or lapsed before it |
| same subject re-proposed | denied or lapsed proposals | subject, ts, who proposed again |
| reservation behaviour | every `topic_expect` | member, identity, ts, consumed or expired |
| accept and decline | invites | invitee, charter or proposal, outcome, delay |
| electorate and absences | every vote | electorate list, absent voters |
| epoch history | every `topic_epoch` | `n`, change, committer, members_after, ts |
| record integrity | every vote record | `sealed_hash`, auditor check result when run |

Entries hold hashes, ids, counts and times, never a body, an epoch secret or a ballot preimage.
Vote records are kept as long as the audit ledger keeps its entries. Shredding a topic's auditor
key (§12.4) stops the auditor reading every epoch of that topic **and** its vote records;
members still read theirs. The auditor key is therefore a single point of trust for vote privacy,
and an unavailable auditor stops commits on an audited topic (`audit_ack_missing`).

## D9. Errors added (§15)

`no_reservation`, `reservation_expired`, `reservation_limit`, `not_accepted`, `approval_invalid`,
`approval_incomplete`, `not_electorate`, `stale_epoch`, `epoch_conflict`, `audit_ack_missing`,
`membership_requires_approval`, `vote_record_missing`, `approval_recover_pending`, `fork_limit`, `topic_closed`.

## D10. FEATURES.md rows this touches

- **Topics, subscriptions and shared queues** (PLANNED): the design is now written. Status stays
  PLANNED until `subscribe`, `unsubscribe` and the `topic_*` ops are implemented.
- **Session ratchet and sender keys** (PLANNED): this design covers sender keys for topics only.
  The 1:1 session ratchet stays planned; the row stays PLANNED.
- **Topic record and sealed-publish formats** (PARTIAL): unchanged. The epoch body is new and
  has no vector yet.
- **Post-quantum or hybrid signatures** (PLANNED): the approval key's `suite` field is the hook.
- **Publisher allow-list for an inbox** (IMPLEMENTED): used as written for invites.
- **Hybrid post-quantum sealing** and **one frame readable by the recipient and the auditor**
  (IMPLEMENTED): reused for the epoch wraps.

No row changes status. Only the notes on the first two name this design.

## D11. Open questions for review and the operator

1. Should `epoch` become the only keying for new sealed topics with more than 2 members?
2. (Closed with item 4 while there is no idle rule.)
3. Is a 24-hour proposal window right when a member may be offline?
4. **Pending James.** Idle age-out. Round 2 default: **no idle age-out in version 1**; an idle member stays until it leaves, consistent with "no removal, self-unsubscribe only". Cost: an idle or lost member denies every n ≤ 10 add until it leaves. The alternative is the 7-day ledger-provable rule of round 1, which red-keep flagged as removal by a censoring bus.
5. Snapshot policy for the fleet work log: who may be the poster?
6. Test vectors needed: epoch wraps, chain keys, a pad round for n = 3 with one veto, a rekey that keeps an open proposal, an `approval_recover` with a cancel.
7. Fork cap: is 5 per member per 24 hours right, and should a fork be visible to the members of the source topic?
9. **Pending James.** Approval-key loss. Round 2 default: **no admin replacement** of an approval key; recovery needs the member's own signing key plus a 72-hour visible delay, cancellable by the old key; a member that loses both keys leaves and is re-invited. The alternative, admin replacement, lets t admins swap a vote key and so cast a member's vote.
8. The auditor sees every vote. Does the operator accept that the auditor key is the single point of trust for vote privacy?

## D12. Round 2 changes, per review item (CHANGES ac6e74ed)

| # | Item | Change | Where |
|---|---|---|---|
| 1 | Idle age-out is removal | Removed. No idle age-out in version 1. **Pending James.** | §D6, §D11 item 4, ADR |
| 2 | Members verify consent proofs | Every member checks every epoch itself (wraps, artifact, leave, electorate, prev hash, `conf`) | §D2, ADR spec |
| 3 | Auditor view can be hidden | Auditor opens every record and wrap set; unreadable record = denial; commit needs `topic_audit_ack` | §D8, §D4 step 6, ADR spec |
| 4 | Fork and founding bypass reservations | Recipients count as reservations, cap 10 per call and 10 open per creator, via the allow-list | §D4 |
| 5 | Approval-key replace path | No admin replacement; recovery by own signing key + 72 h delay; both lost = leave. **Pending James.** | §D5, §D11 item 9 |
| 6 | A free rekey lapses proposals | Proposal bound to `members_hash`; only a member-list change lapses it | §D3, §D4 |
| 7 | "Information-theoretic" wrong | Reworded as computational; pad label carries topic, proposal id, hash and both ids | §D5 |
| 8 | Citations | Linked RFC 9420, RFC 9591, X-Wing draft, MLS PQ draft; AV-net named; FROST claim reworded to "new shares by DKG or resharing" | §D1, §D5, ADR |
| 9 | FIPS wording | None in any topic text (checked by search) | all |
| n1 | Ephemeral KEM keys for pad seeds | One-time X-Wing key per proposal, deleted at close of reveal | §D5 |
| n2 | Clamp `quorum_floor` | `k = min(n, max(floor, floor(2n/3)+1))` for live n | §D5 |
