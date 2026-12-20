# A-304 spec delta: topics with consent and epoch keys

Status: proposed. Governing decision: `docs/adr/0002-00-topics-consent-and-epoch-keys.yaml`.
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
| PQ | X-Wing already | cipher suite is a draft | X-Wing already (§6.1) |
| Interop | none | yes | none |

Choice: **epoch key + derived sender chains.** It is the shape of MLS with the tree removed:
an epoch, a commit, a confirmation tag, and a per-sender key chain. The bus orders commits as
it orders registry entries (a `prev` chain), so MLS's delivery-service job is already done.
Reopen MLS if a topic must exceed 64 members, if third-party interop is wanted, or when an
IETF X-Wing cipher suite is final.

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
  now visible and removable (§D6), not silent.
- **Healing.** A passive thief of a member's stored state reads every later epoch wrapped to
  the stolen KEM key. Healing needs `rotate_kem` (§9.3) and then a new epoch. Any member MAY
  commit a `rekey` (no membership change) and sidecars SHOULD issue one every 24 hours or 1000
  publishes, and after any `rotate_kem` in the topic.

## D3. The topic chain and its new entry kinds (§9.5a)

The `topic:<key>` chain (§9.5) carries these kinds. Each is a ledger entry (`registry`) holding
hashes and ids only.

| kind | signed by | body (all hashes or ids) |
|---|---|---|
| `topic` (genesis) | owner | as §9.5, plus `keying`, `charter_hash`, `quorum_floor` (k floor, default 2n/3+1) |
| `topic_epoch` | the committer's current signing key | `n`, `prev_epoch_hash`, `change` (add / remove / rekey / found), `members_after`, `proof_ref`, `wraps`, `auditor_wrap`, `conf` |
| `topic_expect` | a member (signing key) | `reservation_id`, `identity`, `epoch`, `ttl` |
| `topic_accept` | the invitee (signing key) | `reservation_id`, `charter_hash` or `proposal_hash`, `kem_kid`, `approval_kid` |
| `topic_propose` | a member (signing key) | `proposal_hash` over `[topic, epoch, op, subject, reservation_id, accept_hash, ttl]` |
| `topic_ballot` | the voter's **approval key** | `proposal_hash`, `phase` (pad / commit / reveal), `value` |
| `topic_leave` | the leaver (signing key) | `epoch` |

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
4. **Propose.** A member writes `topic_propose` for epoch `n`. It lapses at 24 hours or when
   the epoch changes. One open proposal per subject; a denied or lapsed subject waits 24 hours.
5. **Vote** (§D5).
6. **Commit.** Any member builds `topic_epoch` for `n+1` citing the approval artifact.
7. **Snapshot** (§D7).

**Founding.** `create_topic` names the recipients. The creator is member 0 of epoch 0. Every
recipient signs `topic_accept` over the same `charter_hash` (members list, keying, auditing,
quorum floor, snapshot policy), so each founder sees who else is in. The `found` commit needs no
vote: the accepts are the consent. A recipient that declines is simply not in the charter.

`create_topic` keeps the §9.5 rules (`topic_reserved`, `topic_taken`).

## D5. Voting (§12.9)

New registry role: **approval key** (`approval_key`, subject = identity). Ed25519 in version 1
with a `suite` field so a hybrid PQ signature can replace it when that FEATURES.md row lands.
It is bound by an entry that needs `t` admin signatures, and rotated by an entry that needs `t`
admin signatures **and** a signature by the key being replaced. It signs ballots and approvals
only. A stolen signing key therefore cannot approve anyone. The sidecar releases an approval
signature only on an explicit vote call from the agent and logs each one.

### n ≤ 10: unanimous, anonymous veto

Electorate = members of epoch `n`, with their current approval keys. Three rounds, each phase
signed by the approval key and posted to the bus; each phase closes when every voter has posted
or at the deadline (a missing post is a denial).

```
pad round   for each pair i<j: i draws seed_ij, wraps it (X-Wing HPKE) to j and posts it
commit      pad_ij = HKDF(seed_ij, "plasma-core/1/topic-veto" ‖ proposal_hash, 16)
            v_i    = 16 zero bytes (approve)  or  16 fresh nonzero random bytes (veto)
            x_i    = v_i XOR (XOR of pad_ij over all j != i)
            voter posts H(x_i)
reveal      voter posts x_i
result      XOR of all x_i == 0  =>  approved ;  otherwise denied
```

Pairwise pads cancel in the XOR, so the result is the XOR of the `v_i`. Properties:

- **Who learns who declined.** Nobody. Every `x_i` is uniformly random to anyone who lacks the
  voter's pads; the bus, the auditor and a non-member see only the result. A voter who approved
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
- **PQ.** The pads come from X-Wing wraps and the combining is XOR, so the hiding is
  information-theoretic once the pads are secret; a recorded transcript gains nothing from a
  future quantum computer unless X-Wing itself breaks.
- **Bus.** It checks signatures, one post per voter per phase, that each reveal hashes to its
  commit, and the XOR. Nothing in that needs a key or a vote's meaning.
- **Cost.** At n = 10, 45 wraps of about 1.2 KB (about 54 KB) per proposal, plus 20 small posts.

**Compared with AV-net (Hao and Zielinski).** AV-net needs a prime-order group, a Schnorr proof
per voter per round, and gives anonymity that a future quantum computer breaks retroactively
(discrete-log based). The pad version needs HKDF and XOR and one extra round, and its anonymity
holds against that computer. AV-net's advantage, no pairwise setup, does not matter at 10.
**Compared with a plain n-of-n aggregated signature**, which names the dissenter (the one signer
missing), the pad version names nobody.

### n > 10: k of n signatures

`k = max(quorum_floor, floor(2n/3) + 1)`. The artifact is the list of approval-key signatures
over `proposal_hash` from `k` distinct members; the bus checks them with the same count-the-
signatures code as the admin threshold (§9.4, `threshold`), against the electorate instead of
the admin set. Who approved is public; non-signers are indistinguishable from absent members,
so a decliner is not named. **FROST (RFC 9591) is not used in version 1:** it would give a single
signature that hides the signer set, but needs a DKG and key resharing on every membership
change, is not post-quantum, and at 64 members the list costs at most 4 KiB. Revisit if churn is
rare and the artifact size matters.

### The bus and the approval

The bus verifies the artifact from public data. It learns *that* a proposal passed or failed and
who voted, not how any one voted (n ≤ 10) or who declined (n > 10). The key change (epoch `n+1`)
is accepted only when `proof_ref` points to a valid artifact for this exact `proposal_hash`,
`epoch` and `subject`; replay fails because both are in the hash.

## D6. Removal (§12.10)

A removal needs no vote and no signature of the removed member, so a bad member cannot block its
own eviction. Any current member (other than the accused) commits it, with exactly one proof:

| proof | what the bus checks | what each member checks |
|---|---|---|
| `leave` | `topic_leave` signed by the leaver | the same |
| `idle` | its own ledger: the member's last entry as sender, acker or check-in is at least 604800 s before the bus clock | the cited ledger entry and checkpoint (§10), so a lying bus cannot evict |
| `registry` | an `suspend` or `revoke` entry for the member | the same entry |
| `equivocation` | two envelopes by the member with the same `(snd, seq)` and different `bh` | the same two envelopes |
| `petition` | approval-key signatures from a majority of the members other than the accused | the same |
| `admins` | `t` signatures of the current admin set (§9.4) | the same |

**Timer authority.** Idleness is defined by the ledger's clock, which every member can replay,
not by a member's timer. Sidecars MUST evict automatically: after 7 days the lowest `rkid` among
active members commits; if it does not within 1 hour, the next does. The first accepted commit
wins (`epoch_conflict` for the others). Admins are the backstop.

The commit draws a fresh `E_{n+1}` and wraps it to the remaining members only. A removed member
keeps what it already had; no protocol can take that back. Readmission is the full add flow
(§D4), with a new reservation, a new accept and a new vote. It gets only the new epoch.

## D7. History snapshot (§12.11)

A new epoch hides old messages from a joiner, so a readmitted agent has no work log. Fix: **a
member posts a snapshot into the new epoch.** It is a message, signed by the poster, holding a
compact work log (for the first topic, the fleet work log) and `snapshot_digest`. Other members
may countersign the digest after recomputing it from their own copy. The joiner treats it as
trusted only with 2 countersigns (all members if the topic has 3 or fewer). The snapshot is a
claim by members, not proof of what was said, and a snapshot policy in the charter
(`none` / `work_log`) says what members may include. The joiner learns nothing the posting
member did not choose to give.

## D8. Audit and ledger (§12.12)

- Every `topic_epoch` of an audited topic carries the auditor wrap, so the auditor reads exactly
  what the members read (same chains, same ciphertext). `membership_mismatch` as in §12.3.
- Ballots, pad seeds and approval keys are never wrapped to the auditor. Auditing covers topic
  traffic, not who vetoed. The ledger entries for ballots carry only hashes and the result.
- The ledger shows who proposed, who was on the electorate, the pass/fail result and the epoch
  change. It never shows a body, a secret, a pad seed or a veto.
- Shredding a topic's auditor key (§12.4) stops the auditor reading every epoch of that topic;
  members still read theirs.

## D9. Errors added (§15)

`no_reservation`, `reservation_expired`, `reservation_limit`, `not_accepted`, `approval_invalid`,
`approval_incomplete`, `not_electorate`, `stale_epoch`, `epoch_conflict`, `idle_not_proven`,
`removal_unproven`, `membership_requires_approval`.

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
2. Is 7 days of ledger inactivity the right idle definition (a pure reader acks, so it is not idle)?
3. Is a 24-hour proposal window right when a member may be offline?
4. Does the operator want the `petition` removal, or only leave, idle, registry, equivocation and admins?
5. Snapshot policy for the fleet work log: who may be the poster?
6. Test vectors needed: epoch wraps, chain keys, a pad round for n = 3 with one veto, an idle proof.
