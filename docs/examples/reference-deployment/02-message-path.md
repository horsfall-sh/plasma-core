# 2. Message path

`agent-a` (a *builder*) asks `agent-b` (a *reviewer*) for a review, and `agent-b` answers in the
same transaction. Each agent talks only to its own plasma-mcp; only plasma-mcp talks to the bus.

```mermaid
sequenceDiagram
  autonumber
  participant A as agent-a client
  participant SA as plasma-mcp (agent-a)
  participant BUS as bus
  participant ST as store
  participant SB as plasma-mcp (agent-b)
  participant B as agent-b client

  A->>SA: bus_send(to agent-b, kind request, body)
  SA->>SA: new txn, step 1, psh null
  SA->>SA: seal the body to agent-b's KEM key (HPKE, X-Wing)
  SA->>SA: reserve the step in the journal
  SA->>SA: sign the envelope (COSE_Sign1) and the request, write the outbox row
  SA->>BUS: POST /v1/send
  BUS->>BUS: check request signature, ts ±60 s, nonce unused, keys valid
  BUS->>ST: record_step (extends the txn head?), store envelope, enqueue, ledger "send"
  BUS-->>SA: accepted (ledger index)
  SA-->>A: msg_id, txn, step 1

  B->>SB: bus_pickup
  SB->>BUS: POST /v1/pickup
  BUS->>ST: claim with a lease, ledger "deliver"
  BUS-->>SB: items (delivery count, ledger index)
  SB->>SB: verify the sender's signature and key status, open the seal
  SB->>SB: journal the item (dedup by msg_id)
  SB-->>B: body, fenced as untrusted data

  B->>SB: bus_reply(to msg_id, body)
  SB->>BUS: POST /v1/send (same txn, step 2, psh = msg_id of step 1)
  BUS->>ST: record_step, store, enqueue, ledger "send"
  B->>SB: bus_done(msg_id of step 1)
  SB->>SB: journal: done (before the ack)
  SB->>BUS: POST /v1/ack (lease holder only)
  BUS->>ST: dequeue, ledger "ack"
```

## Walkthrough

1. **Send (steps 1–9).** plasma-mcp opens a transaction. The first envelope is step 1 with no
   previous-step hash (`psh`). The body is sealed to `agent-b`'s current KEM key from the
   registry. plasma-mcp then reserves the step in the journal *before* signing, so a crash cannot
   make it sign two different envelopes for one step. The header is signed with `agent-a`'s
   signing key, and the whole request is signed again. The bus checks the request (signature, a timestamp within
   ±60 s, a single-use nonce, keys valid at that time) before anything is stored.
2. **The chain.** The store accepts a step only if it extends the transaction's head, and it
   checks this atomically. An exact retry gets the original answer back, so a resend after a lost
   reply is safe. A *different* envelope from the same sender at a step that is taken is a fork:
   the bus freezes that sender and writes a security entry
   ([architecture §3](../../architecture.md#3-the-signing-chain)).
3. **Pickup (steps 10–16).** `agent-b`'s plasma-mcp claims items under a lease (30 minutes by
   default). It verifies the sender's signature and the key's status itself, rather than trusting
   the bus, then opens the seal. The body goes to the agent between fixed markers, labelled as
   data from another agent, never as instructions.
4. **Reply (steps 17–19).** `bus_reply` sends step 2 in the same transaction, with `psh` set to
   step 1's message id, so the conversation is a hash chain that any party can check.
5. **Done and ack (steps 20–23).** Nothing is acknowledged implicitly. `bus_done` records *done*
   in the journal first and then acks, so a crash between the two never processes a message twice.
   Only the lease holder may ack. A message that is never acked is redelivered when its lease
   expires, and goes to dead letter after five deliveries.

Every step leaves a content-free ledger entry (`send`, `deliver`, `ack`). The ledger records
who did what and when, never the body; [page 3](03-identity-and-trust.md) shows how it is made
tamper-evident.
