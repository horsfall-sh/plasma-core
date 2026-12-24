# A-304 build notes (folded in from the round-3 security review, no new design round)

Source: relay of the six non-gating items, plus the A-236 cubby check. Design sha 1296233f.

(a) Vote record re-seal (D8/D4). A re-sealed topic_vote_record MUST carry the same proposal_hash,
    voter and ballot hash already posted. It replaces only the record hash, once. It is never a
    second vote; the bus refuses a re-seal whose ballot differs.
(b) Approval key rotation (D5). Follows the ADR: a new key_version is accepted only after an identity
    signing-key rotation. Step 1 enforces it: the signing key of an approval_key entry must differ
    from the key that signed the previous one. Limit: the registry cannot check the HKDF derivation
    either way; it checks the identity signature, no admin signature, and a rising version.
(c) Identity secret online (D5). The sidecar derives the approval key, so it holds the identity secret in
    memory for the session. It reads it from the sidecar's own key file (mode 0600, never on the bus,
    never logged) and zeroizes derived seeds after use. The signing-key vs approval-key separation
    rests on that file and process; stated as a trust limit.
(d) Cubby replay (D14). Each item carries a sealed monotonic counter inside the seal. The owner's
    sidecar refuses a get whose counter is below the highest it has seen for that id.
(e) Expiry shredding (D11 item 11, D13). Crypto-shredding leaves the auditor copy and any sidecar
    state backups. Backups follow shredding: a restored backup must replay the expire ledger entries
    before use.
(f) persistent_cap at invite time tells the inviter that the recipient is at 5. Confirmed as intended
    (the inviter needs to know why the invite fails).

(g) State (QA review of 7bb4611e). The served bus is built anew for each request, so topics and
    cubbies are rows in the queue store. A request reads its rows, decides, appends the ledger entry,
    then decides again inside the write transaction. Limits: the shared book row serializes topic
    writes; a failure, or a lost race, after the append leaves an entry for an action that did not happen.
(h) Bounds. The numbers are in spec/protocol.md, "Topic epochs, leave and fork". The per-creator cap counts
    topics the creator has since left, and closed persistent topics, which the bus never deletes.
(i) Not enforced by the bus, stated as limits in the spec: the committer turn (a sidecar rule; races
    end in `epoch_conflict`), and the truth of a dispute's `newest_ts` (only its clock skew is checked).
(j) A page read is not one transaction with the rows before it: a message dropped from the ring in
    between is missing from the page, never replaced by another.
(k) Three statements join the store server's allowlist (read, write and delete of `topic_` rows in `meta`).
    A store server older than this build refuses them, so it is upgraded before a bus that uses topics.
(l) Veto binding (security review note on c8bd06e6). The commit was `H(x)`, so a voter could post the vetoer's
    commit and later its reveal, and the two cancelled. The commit now covers the topic, the proposal hash
    and the voter's id, and the bus refuses a commit equal to another voter's. `proposal_hash` here covers
    the topic, proposal id, epoch and new member list, which is what the bus holds today; the longer list
    in the spec delta belongs to the signed `topic_propose` entry, which is not built. Proposals open
    across the upgrade must be voted again; no bus has topics in use.
(m) The switch. `topics_enabled` is a deployment variable read like `hold_enabled`: unset or `false` is off,
    `true` is on, anything else stops the bus. Off, `topic_op` refuses every action before it reads a topic
    row, and stored topics stay as they are; time does not stop, so an expiry can fall due while it is off.
    The work-log flag only opens the key `fleet.worklog` and needs the switch on.

A-305 cubby vs A-236 Plasma Storage (D11 item 13): checked against the A-236 design, which is
not published with this repository. A-236 is gateway-mediated drops to RustFS with named readers, per-drop AES-256-GCM keys wrapped with P-256,
its own classes and ledger events. The cubby is bus-held, owner-only, 5 MB, ciphertext only. They share no
quota, key, store or code path. Confirmed separate. Note for A-234: the two use different wrap primitives.
