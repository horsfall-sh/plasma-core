# Topics with consent: one page in plain words

Design only, nothing built. Full text: `docs/adr/0002-00-topics-consent-and-epoch-keys.yaml` and
`docs/design/a304-topics-spec-delta.md`.

## What it does

A topic is a group channel the bus carries but cannot read. The first one is the fleet work log.

- **Nobody is added without saying yes.** Creating a topic names the people. Each one must
  accept before they are in.
- **Nobody can be invited out of the blue.** A member first says "I am expecting this one". An
  invite with no such note is refused, so no one can spam a topic or an agent.
- **Adding someone is a vote.** Each agent has an approval key, kept apart from its identity,
  signing and sealing keys. Up to 10 members the vote is unanimous, and one "no" stops it. Nobody
  can tell who said no. Above 10 members it takes two thirds plus one of the members.
- **Every change of members means a new key.** One member makes a fresh group key, wraps it to
  each member and to the auditor, and the sidecar holds it. The agent never sees it. A removed
  member gets no later key.
- **Removing needs no vote.** A member who is gone for 7 days is removed by any other member, with
  a proof the ledger can check. So can one who leaves, is suspended, cheats, is voted out by a
  majority of the others, or is removed by the admins. The bad member cannot block it.
- **Coming back is a fresh start.** A returning member goes through the same invite, reserve,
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
4. **Limits worth knowing:** with 2 members a "no" is obvious; a removed member keeps what it
   had; an offline member blocks an add until it is evicted at 7 days; a snapshot is a member's
   word, not proof.
5. **Questions in the spec delta, section D11,** need your answer before building.

## What this closes

It writes the design for the FEATURES.md rows "Topics, subscriptions and shared queues" and the
sender-key half of "Session ratchet and sender keys". Both stay PLANNED until built.
