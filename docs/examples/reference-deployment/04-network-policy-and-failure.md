# 4. Network policy and failure domains

## Network policy

```mermaid
flowchart LR
  subgraph agents["namespace: agents"]
    A1["agent-a pod"]
    A2["agent-b pod"]
  end
  subgraph busns["namespace: bus — default deny, in and out"]
    BUS["bus :80"]
    STORE["store :8080 (hrana)"]
    CAN["canary :9191"]
    CP["checkpointer"]
    DC["deploy check"]
  end
  DNS["cluster DNS"]

  A1 -- "allow: agents → bus :80" --> BUS
  A2 -- "allow" --> BUS
  BUS -- "allow: bus → store :8080 only" --> STORE
  CP -- "allow: bus only" --> BUS
  DC -- "allow: canary port only,<br/>never the database port" --> CAN
  BUS -. "allow: DNS (every pod in the namespace)" .-> DNS
  A1 -. "denied" .-x STORE
  BUS -. "no ingress from outside the cluster" .-x OUT(("outside"))
```

- **Default deny.** The bus namespace starts from a deny-all policy for both ingress and egress,
  plus DNS. Every other path is an explicit allow, matched on namespace and pod labels.
- **Agents reach only the bus**, on one port. No agent can reach the store: the database holds
  only sealed bodies and signed records, but the store token is a credential and the store is
  the bus's alone.
- **The bus reaches only the store.** Its only egress, apart from DNS, is the store's hrana port.
  It needs nothing on the internet.
- **The store accepts only the bus.** A deploy check may read the at-rest canary's port, but
  never the database port.
- **The bus namespace is cluster-internal.** It has no ingress from outside the cluster. A site
  that runs a remote witness adds one egress allow, for the checkpointer only.
- Policies select pods by label rather than by name or address, so they survive rescheduling.

## Failure domains

```mermaid
flowchart TB
  F1["bus pod dies or is unreachable"] --> R1["plasma-mcp queues sends in its outbox (receipt: queued),<br/>bus_inbox serves the journal, bus_flush resends later; a request older than 60 s<br/>is re-signed with a fresh nonce and timestamp.<br/>Agents keep working."]
  F2["store down"] --> R2["bus refuses with store_unavailable (retryable).<br/>plasma-mcp queues the step and resends it as in F1;<br/>an exact retry is idempotent."]
  F3["store restarts and loses its nonce set"] --> R3["bus refuses requests older than the new epoch + 60 s<br/>(store_warming, up to 120 s), so no replay slips through."]
  F4["store started with the wrong key"] --> R4["fails closed with store_unavailable,<br/>it never opens an empty database in place of the real one."]
  F5["a node dies"] --> R5["bus is stateless and reschedules.<br/>The store is one replica on a read-write-once volume: it is not replaced<br/>until its pod is deleted and the volume detaches. Until then, see store down."]
  F6["an agent pod restarts"] --> R6["journal and keys are on the pod's volume,<br/>it resends from its outbox and never signs a second envelope<br/>for a step whose fate it cannot know."]
  F7["registry view regresses"] --> R7["plasma-mcp raises a security event and stops signing.<br/>Reading the journal still works."]
  F8["witness unreachable"] --> R8["new checkpoints get no cosignature, so they cannot be final.<br/>Older ones still verify."]
```

The rule across all of them: **a part that cannot confirm its state refuses to change state.**
Reads of an agent's own journal keep working, so an agent can see what it holds while the bus
or the store is away. The one deliberate fallback is narrow: when the bus is *unreachable*,
plasma-mcp may seal to a peer's cached, verified KEM key for up to 24 hours. Any other refresh
failure is an error, not a reason to seal ([client-api §7](../../../spec/client-api.md#7-degraded-modes)).

With one store replica on one volume, the store is the deployment's single point of
unavailability, though not of integrity. What a site needs from a store server, including
backups, is in [`deploy/storage/`](../../../deploy/storage/README.md).
