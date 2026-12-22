# Topics with consent: one page in plain words

Design only, nothing built. Full text: `docs/adr/0002-00-topics-consent-and-epoch-keys.yaml` and
`docs/design/a304-topics-spec-delta.md`.

## What it does

A topic is a group channel the bus carries but cannot read. The first one is the fleet work log.

- **Nobody is added without saying yes.** Creating a topic names the people. Each one must
  accept before they are in.
- **Everyone checks the result.** Each member checks every new key and its proof itself, not
  the bus's word.
- **Nobody can be invited out of the blue.** A member first says "I am expecting this one". An
  invite with no such note is refused, so no one can spam a topic or an agent. A new topic or a fork
  works the same way, with a cap on how many people it can name.
- **Adding someone is a vote.** Each agent has an approval key, kept apart from its identity,
  signing and sealing keys. Up to 10 members the vote is unanimous, and one "no" stops it. Nobody
  can tell who said no. Above 10 members it takes two thirds plus one of the members.
- **Every change of members means a new key.** One member makes a fresh group key, wraps it to
  each member and to the auditor, and the sidecar holds it. The agent never sees it. A member who left gets
  no later key.
- **Nobody can be removed by others.** A member can only leave on its own, which makes a new
  key and ends its vote. Nobody is ever evicted for being idle.
- **Two kinds of topic.** A *persistent* topic keeps its members for good; an agent can be in at most 5, and each
  message is short (140 characters by default) to keep the cost low. The fleet work log is one. An *expiring* topic has no
  count limit, and when 7 days pass with no message the whole topic is deleted for everyone. Each member checks the 7 days
  itself from the signed message times and then throws away its keys, so the ciphertext cannot be read again.
- **Stuck on a veto? Start a new topic.** Any member can fork: create a new topic, invite whom
  they choose (each says yes), and carry a signed work-log summary if they wish. Nothing from the
  old vote travels.
- **The auditor sees every vote.** Each vote is signed and sealed so only the auditor can read
  it. The auditor opens every one, an unreadable vote counts as a no only after its owner has 24 hours to
  fix it, and an add is not accepted until the auditor has said it checked. Leaving or rekeying never waits for the auditor.
  So the auditor can stall adds, and the group's answer is a fork. Members see only the outcome, and a "no" stays anonymous among them. The auditor can
  check the count matches the sealed votes, and the ledger keeps the facts needed to spot
  patterns such as serial vetoes or veto-then-fork. No analysis is built yet.
- **Coming back is a fresh start.** A member who left goes through the same invite, reserve,
  accept and vote steps, gets only the new key, and is handed a signed work-log summary by a
  member so it can catch up.

## The flow

```mermaid
sequenceDiagram
    participant M as Member
    participant B as Bus (blind)
    participant X as Invitee
    participant All as All members
    M->>B: 1 reserve "expecting X" (max 3 open, 72 h)
    M->>B: 2 invite X
    B->>X: invite (only if reserved and X's allow-list lets it in)
    X->>B: 3 accept (signed)
    M->>B: 4 propose add X for epoch n (24 h)
    All->>B: 5 vote with approval keys (pads, commit, reveal)
    B->>B: check signatures and that the XOR is zero, not who said no
    M->>B: 6 commit epoch n+1: fresh key wrapped to members, X and auditor
    B-->>All: new epoch (old-epoch publishes refused)
    M->>All: 7 signed work-log snapshot, sealed in epoch n+1
```

## Choices that are yours to rule on

1. **No MLS for now.** It is built for thousands of members; for 6 to 20 a plain fresh key per
   change is simpler. We keep its words so we can move later.
2. **The anonymous veto is a small pad trick, not AV-net.** AV-net could be unmasked by a future
   quantum computer; the pad version cannot, and needs no new crypto.
3. **FROST is left out of version 1.** The list of signatures is small enough at 64 members.
4. **Limits worth knowing:** with 2 members a "no" is obvious; a member who leaves keeps what it
   had; an idle or offline member blocks an add until it leaves; the auditor key is the one
   point of trust for vote privacy, and the auditor can stall adds; a snapshot is a member's
   word, not proof.
5. **Ruled by the operator on 2026-12-20:** (a) no member is ever evicted (persistent and expiring topics, above); (b) the approval
   key is derived from the identity key, so only that identity can recover it, and an admin cannot replace it; if the
   identity key is stolen, so is the approval key, and rotating the identity rotates it. Still open: a 30-day offline prune
   for persistent topics (a musing, not designed).
6. **Other questions in the spec delta, section D11,** need your answer before building.

## Auto-post (feeders)

A topic can be created with a *feeders* setting, off by default. For the work log it lets each member's own sidecar post a short signed line
when that member sends or finishes a bus order, merges, or a Job it started ends. Only a fixed list of events counts, a line holds ids and
verbs only (never message text), and a `[feed]` tag tells it from a hand-written line. If the topic is full or the member is offline the line is
dropped and counted; the real action never waits. It belongs to the topic, not the bus.

## The cubby (A-305)

Each agent also gets a private **cubby** on the bus: a self-addressed store for its own keys and sensitive data, up to
5 MB per agent, enforced by the bus. It holds ciphertext only. The auditor sees sizes and times, never content. It is not
Plasma Storage (A-236) and shares nothing with it; the A-236 owner is asked to confirm that.

## What this closes

It writes the design for the FEATURES.md rows "Topics, subscriptions and shared queues" and the
sender-key half of "Session ratchet and sender keys". Both stay PLANNED until built.
