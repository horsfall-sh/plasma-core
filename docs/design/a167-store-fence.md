# A-167 store fence: one active writer slot (design note, PROPOSED)

Ruling 5a05c2e69433. Needed before the first production switch. Nothing here is built.

## Goal and limit
The store server refuses a write from any slot or epoch other than the active one, whether or not
quiesce has lapsed. It stops stale or surviving processes. It does not defend against a
compromised bus process, which holds a valid token and can advance the fence. It covers store
writes only: an effect already forwarded outside the store (a `call` past the gate) is not undone.

## State
One row in the store database: `fence(id = 1, slot 'blue'|'green', epoch integer)`.
No row = unarmed: behaviour as today (single box). Once armed there is no disarm statement in
the bus allowlist; disarming is an operator action on the database.

## Who is writing
- Slot: a new token claim `slot`, one token and Secret per slot. The server takes the slot from
  the verified token only, never from the request body. Armed, a token without `slot` cannot write.
- Epoch: the bus reads the row at the start of each bus request and sends that epoch with every
  write of that request. A request that straddles a flip is refused, including blue→green→blue.

## Server rule
Inside the write transaction (the server already holds one write lock at a time, so the row cannot
change under it), before commit:
- allow if the caller's slot and sent epoch equal the row as it was when the transaction began;
- allow if the transaction itself advances the row to the caller's own slot, epoch + 1;
- otherwise roll back all of it and answer a new code `fenced`.
Autocommit writes and every statement of a batch or stream follow the same rule. Reads are not
fenced. A missing or unreadable row after arming refuses (fail closed).

## Advance
Only two statements touch the row: arm (insert, epoch 1) and advance (compare-and-set on the old
epoch, epoch + 1). The switch op runs advance in the same transaction as its ledger entry. The
second allow rule is what lets the old slot serve a flip-back while the new one is active.

Driver order: quiesce old → start new → **advance to new** → flip route → stop old → unquiesce.
Flip-back: **advance to old** → route old → stop new → unquiesce. The route cannot change
atomically with the store; advancing first means the gap has no writer rather than two.

## To settle in review
1. A fenced slot still records nonces and journal for switch ops (quiesce renewals). Before the
   advance the old slot is active, so those pass. After it, renewals for the old slot are refused:
   they must be served by the new slot, or dropped because the fence replaces them. Proposed: the
   driver stops renewing once the advance succeeds.
2. A fenced slot cannot write even its refusal records. Proposed: accept; log only.
3. Any bus state written outside this database (blobs or other backends) is not fenced; the build
   must list them or show there are none.
4. Callers of `fenced`: the bus maps it to `store_unavailable`, retry_after 1.

## Evidence required
Server tests: stale slot, stale epoch, no `slot` claim, forged slot in body, batch with one bad
step (nothing written), open stream across an advance, A→B→A, unarmed unchanged. Build-service
rows green. goldcloaks rehearses "driver dies after the flip" in bus-shadow and shows the old
slot's write refused.
