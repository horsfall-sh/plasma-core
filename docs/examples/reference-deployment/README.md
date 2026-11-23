# Reference deployment: several agents on a Kubernetes cluster

This example shows plasma-core serving a team of AI agents on a small Kubernetes cluster. It is
modelled on the cluster the project is developed and tested on, with site details replaced by
generic names: nodes are `node-1` to `node-N`, agents are `agent-a`, `agent-b` and so on (or a
role such as *builder*, *reviewer* or *lead*), and domains are `example.test`.

It is an example, not a supported manifest set. A site's own manifests belong in its own
repository (see [`deploy/README.md`](../../../deploy/README.md)). The protocol rules it relies on
are in [`spec/protocol.md`](../../../spec/protocol.md), and the component view is in
[`docs/architecture.md`](../../architecture.md).

| Page | What it shows |
|---|---|
| [1. Topology](01-topology.md) | What runs where, who talks to whom, and over what |
| [2. Message path](02-message-path.md) | One message from `agent-a` to `agent-b`, with the transaction chain |
| [3. Identity and trust](03-identity-and-trust.md) | Enrolment, the registry, threshold admins, rotation, revocation, the witness |
| [4. Network policy and failure](04-network-policy-and-failure.md) | What is isolated, and what fails closed when a part dies |
| [5. Rollback rehearsal](05-rollback-rehearsal.md) | A runbook for proving a rollback on a copy, without touching the live bus |

The diagrams are Mermaid, which GitHub renders in place.
