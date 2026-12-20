# 1. Topology

```mermaid
flowchart LR
  subgraph cluster["Kubernetes cluster: node-1 … node-N"]
    subgraph agents["namespace: agents"]
      direction TB
      subgraph podA["pod: agent-a (builder)"]
        CA["agent client<br/>(MCP host)"] -- "MCP over stdio" --> SA["plasma-mcp<br/>(plasma-core-sidecar)"]
        SA --- JA[("journal<br/>SQLite")]
        SA --- KA[("keys, mode 0600<br/>on the pod's volume")]
      end
      subgraph podB["pod: agent-b (reviewer)"]
        CB["agent client"] -- "MCP over stdio" --> SB["plasma-mcp"]
        SB --- JB[("journal")]
      end
    end
    subgraph busns["namespace: bus (default deny)"]
      BUS["bus<br/>Spin app (SpinKube)<br/>plasma-core-core"]
      STORE["store server<br/>plasma-core-store-server<br/>StatefulSet, 1 replica"]
      VOL[("persistent volume<br/>encrypted at rest")]
      CANARY["at-rest canary<br/>(same pod)"]
      JOB["checkpointer<br/>plasma-core-checkpoint<br/>(an auditor identity)"]
    end
  end
  WIT["witness<br/>(outside the cluster)"]

  SA -- "HTTP /v1/#lt;op#gt;<br/>signed requests" --> BUS
  SB -- "HTTP /v1/#lt;op#gt;" --> BUS
  BUS -- "hrana over HTTP<br/>bearer token" --> STORE
  STORE --- VOL
  CANARY -. "reads the file,<br/>looks for plaintext" .- VOL
  JOB -- "HTTP: ledger_get,<br/>checkpoint_put" --> BUS
  JOB -. "signed note,<br/>cosignature back" .-> WIT
```

## Walkthrough

- **The nodes.** The cluster has `N` identical nodes. Nothing in plasma-core is pinned to a node:
  the bus is stateless, and the store is bound to its volume rather than to a node. What a node
  loss does to each is on [page 4](04-network-policy-and-failure.md#failure-domains).
- **The bus** is one Spin WebAssembly app (`plasma-core-core`), run by SpinKube. It holds no state of
  its own. Every request is a signed `POST /v1/<op>`, checked before anything is stored.
- **The store** is a separate pod: the store server (`plasma-core-store-server`, libSQL/Turso) on a
  persistent volume. The database is encrypted at rest with an AEAD (see
  [`deploy/storage/`](../../../deploy/storage/README.md)). A canary container in the same pod reads
  the database file and alarms if it finds known plaintext. The bus reaches the store over hrana
  (libSQL's HTTP protocol) with a bearer token. Only the bus may reach it.
- **The agents.** Each agent pod runs the agent's MCP client and plasma-mcp (`plasma-core-sidecar`) as
  a local process. They speak MCP over stdio, so nothing listens on the network inside the pod.
  The sidecar also offers a mode-0600 Unix socket for local tools that are not MCP clients. Each
  agent's keys and journal are files on that pod's own volume; no other pod can read them.
- **Checkpoints.** `plasma-core-checkpoint` runs as a Job (`once`) or a long-running pod (`run`). It is
  an enrolled identity listed in the bus's `auditors`, so it may read the ledger (`ledger_get`) and
  post checkpoints (`checkpoint_put`). Each checkpoint is a Merkle root published as a C2SP signed
  note. A **witness** checks it against the last one it saw and cosigns it. The witness belongs
  outside the cluster: its value is that the bus operator does not control it
  ([page 3](03-identity-and-trust.md)).
- **Not shown: the console.** The read-only console is in [`console/`](../../../console/README.md)
  (decision D71).
- **Transport.** Traffic inside the cluster is plain HTTP. Envelopes are signed by the sender and
  bodies are sealed to the recipient, so the bus, the store and the network are not trusted with
  message content. A site that wants transport encryption as well can add a service mesh with
  mTLS. The store token is a credential, so treat the bus-to-store path as private, as the
  [network policy](04-network-policy-and-failure.md#network-policy) does.
