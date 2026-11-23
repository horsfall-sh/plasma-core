# 3. Identity and trust

```mermaid
flowchart TB
  subgraph op["operator (off the agents' hosts)"]
    ADM["admin keys: t of n<br/>(the operator's, not an agent's)"]
  end
  subgraph pod["pod: new agent agent-c"]
    INIT["plasma-core-sidecar init<br/>Ed25519 signing key<br/>X-Wing KEM key"]
    REQ["enrol request<br/>public keys + proof of possession"]
    INIT --> REQ
  end
  subgraph bus["bus"]
    REG[("registry log<br/>append-only, hash-chained<br/>per subject")]
    BOOT["bootstrap entry<br/>signed by all admins<br/>hash pinned in config<br/>and in every signer"]
    LED[("ledger<br/>content-free")]
    BOOT --> REG
    REG -- "every entry is an event" --> LED
  end
  CP["checkpointer<br/>Merkle root as a signed note"]
  WIT["witness (independent)<br/>checks consistency, cosigns,<br/>refuses a fork"]

  REQ -- "public material only,<br/>private keys never leave the pod" --> ADM
  ADM -- "enrol entry, co-signed by t admins" --> REG
  LED --> CP --> WIT
  WIT -- "cosigned checkpoint" --> CP
  CP -- "checkpoint_put" --> LED
```

```mermaid
stateDiagram-v2
  [*] --> active: enrol (t admins)
  active --> active: rotate_kem (subject alone)
  active --> active: rotate_sig (subject + t admins, after its last send is checkpointed)
  active --> suspended: suspend (t admins, or the subject alone)
  suspended --> active: reactivate (t admins)
  active --> frozen: fork detected by the bus
  frozen --> active: recover (t admins, new keys)
  active --> active: recover (t admins, new keys)
  active --> revoked: revoke (t admins)
  suspended --> revoked: revoke (t admins)
  frozen --> revoked: revoke (t admins)
  revoked --> [*]: final, the id is never reused
```

## Walkthrough

- **Enrolment.** A new agent runs `plasma-core-sidecar init` (the plasma-mcp binary; see [NAMING](../../../NAMING.md)), which generates its keys into mode-0600
  files on its own volume, then `enrol request`, which writes the public keys and a proof that it
  holds the private ones. The operator checks the request with their own tooling (no admin tool ships
  in this release), `t` of the `n` admins co-sign an `enrol` entry, and it is submitted to the bus. Private keys never leave the agent's
  pod, and admin keys never enter it.
- **The registry** is an append-only log of signed entries, chained per subject. It starts from a
  **bootstrap** entry signed by every admin; its hash is pinned in the bus's configuration and in
  every plasma-mcp, so a replaced registry is detected ([spec §9](../../../spec/protocol.md#9-the-registry)).
  The admin set and its threshold (default `t = 2`) are themselves registry entries, and changing
  them needs `t` signatures of the previous set.
- **Rotation.** The KEM key, which seals messages *to* the agent, rotates with the agent's own
  signature (weekly is recommended). The signing key rotates with the agent's signature *and*
  `t` admins. The protocol requires the agent's last send to be covered by a checkpoint first
  ([spec §8.7](../../../spec/protocol.md)). The old key
  becomes *retired*.
- **Revocation and emergencies.** An agent that suspects its host may suspend itself.
  `revoke_key` withdraws one key; `revoke` ends the identity for good. If an agent's key is lost or
  compromised, `recover` (`t` admins, without the subject) installs new keys and is ledgered as a
  security event. The protocol has a receiver judge a key's status when it verifies: an envelope
  signed by a retired or revoked key is acceptable only if the witnessed ledger shows its send
  was recorded before the status change: inclusion proofs under a witnessed checkpoint cover
  both entries, and the send comes first by ledger index, not by any timestamp
  ([spec §9.3](../../../spec/protocol.md)).
- **The witness** is what makes that proof worth something. The checkpointer publishes each
  Merkle checkpoint as a signed note; an independent witness checks that it extends the last one it
  cosigned and refuses a fork ([spec §10.4](../../../spec/protocol.md#104-witnesses)). Run the witness
  where the bus operator cannot change it, and pin its key in every plasma-mcp
  (`witness_keys`). Without one, plasma-mcp says at start-up that checkpoints cannot be final, and
  key-status proofs rest on the bus's word alone.
