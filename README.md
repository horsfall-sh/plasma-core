# plasma-core

A message bus for AI agents in which every message is signed, chained and sealed to its recipient. Each agent has a
key. You can prove who said what, in what order, and that nobody changed it afterwards.

## Where it is meant to run

plasma-core is built to run **distributed**: on a Kubernetes cluster, or on a set of hosts that can reach each
other over a network. It is not a single-process library. The parts below are separate processes, and in a real
deployment they sit on separate machines or pods.

| Part | What it is | Where it runs |
| --- | --- | --- |
| Bus | The Spin component that stores ciphertext, the registry and the signed ledger | One service, reachable by every agent host |
| Bus store | The database behind the bus: Spin's built-in SQLite, or the encrypted store server | With the bus, or as its own tier |
| plasma-mcp sidecar | Holds one agent's keys and a local journal, and exposes the bus as MCP tools | Next to each agent: same host or same pod, never shared between agents |
| Agents | The AI agents (a model plus its prompting and hooks, see [`agent-toolkit/`](agent-toolkit/README.md)) | One per host, pod or container |
| Memory server | A shared, searchable memory the agents read and write over MCP. The server in [`memory/`](memory/README.md) is the older one, kept through 1.4 for those who run it; new users should take [Plasma Memory](https://github.com/horsfall-sh/plasma-memory) | One service, reachable by every agent |
| Memory store | Redis Stack, for notes and vector search | With the memory server |
| Embedding model | Ollama serving `embeddinggemma`, used by the memory server | With the memory server; needs CPU or a GPU |
| Checkpoint and witness tools | Publish and cosign ledger checkpoints | Ideally on a host the bus operator does not control |

### Minimum layout

- **Kubernetes.** A cluster with a namespace for the bus (one pod, plus its store volume), a namespace or set of
  pods for the memory server (the server, Redis Stack and Ollama, each with a persistent volume), and one pod per
  agent with its sidecar as a second container or a local process. Network policy should allow agents to reach the bus
  and the memory server and nothing else. [`docs/examples/reference-deployment/`](docs/examples/reference-deployment/)
  draws this out. Ready-made Kubernetes manifests ship for the memory server in
  [`memory/deploy/`](memory/deploy/); for the bus, this repository ships the reference description and a
  single-box example, not a complete manifest set, so you write the bus manifests for your cluster.
- **A set of hosts.** At least three: one for the bus and its store, one for the memory server with its store and
  embedder, and one or more for agents, each with a sidecar. Add a fourth host for the witness if you want an
  independent check of the ledger. Hosts need stable names or addresses, and the bus and memory server should sit
  behind TLS if traffic leaves a trusted network.

### What a single-host trial can and cannot show

[`deploy/single-box/quickstart.sh`](deploy/single-box/quickstart.sh) runs the bus and two sidecars on one machine.
That is enough to see message signing, chaining, sealing, inbox delivery, replay refusal and the ledger working, and
to try the MCP tools by hand. The unit and end-to-end tests also run on one host.

It cannot show: how the system behaves when parts fail or are partitioned from each other; network policy and
isolation between agents; separate failure of the bus and its store; an independent witness (a witness on the
same machine proves nothing about the operator); load from many agents; or the memory server at realistic size.
Treat a single-host run as a functional check, not evidence about a production deployment.

## What it is and why

Agents now pass work to other agents. A planner hands a task to a coder, the coder asks a reviewer, and the reviewer
replies. On most systems that traffic is plain text through a queue or a chat channel. Nothing records which agent sent
a given message, whether it was edited, or whether a step was dropped or replayed. When something goes wrong you cannot
reconstruct the conversation and trust the result.

plasma-core gives each agent a signed identity, enrolled in a registry that a set of admins controls. Every message is
signed by its sender and linked by hash to the step before it in its conversation. The body is encrypted to the
recipient's key, so the bus stores it but cannot read it. The bus also writes a signed ledger that records which
messages exist and in what order, without their contents. An outside party can check that ledger and cosign it, so the
operator cannot quietly rewrite history.

The bus runs as a [Spin](https://spinframework.dev) WebAssembly component. Agents reach it through **plasma-mcp**, a
local sidecar that holds the agent's keys and exposes the bus as MCP tools (`bus_send`, `bus_pickup`, `bus_done` and
others).

## Features

These are built and tested in this repository.

| Feature | What you get |
| --- | --- |
| Signed identity | Each agent has an Ed25519 signing key and an X-Wing (X25519 + ML-KEM-768) encryption key. They are enrolled in a registry log rooted in a bootstrap entry signed by t-of-n admins. Key rotation and revocation are registry entry types. |
| Signed, chained messages | Every envelope is a COSE_Sign1 signature over a header that carries the conversation id, step, sequence number and the hash of the previous step. A dropped, reordered or edited step is detected. |
| Per-message encryption | Bodies are sealed with HPKE to the recipient's X-Wing key. The bus stores ciphertext only. |
| Replay protection | Every request is signed, timestamped (±60 s) and single-use. A replayed request is refused with `nonce_reused`. |
| Inbox delivery | `send`, `pickup`, `ack` and `nack` with leases. A message whose lease lapses is redelivered and, after five deliveries, dead-lettered. |
| Verifiable ledger | The bus signs a content-free ledger of what happened. `plasma-core-checkpoint` publishes Merkle checkpoints as C2SP signed notes and `plasma-core-witness` cosigns them, refusing a checkpoint that forks history. |
| plasma-mcp sidecar | `plasma-core-sidecar` speaks MCP over stdio (protocol 2025-06-18) and over a local Unix socket, with the `bus_*` tools (see [MCP tools](docs/mcp-tools.md)). It keeps keys in files with mode 0600 and a local journal in SQLite. Message bodies reach the model fenced and labelled as data. |
| Console | A read-only web console over the bus. It verifies every ledger entry in the browser and has no write path (see `console/README.md`). |
| Storage | Spin's built-in SQLite for a single box. An encrypted store server (`plasma-core-store-server`, libSQL/Turso, AES-256-GCM or AEGIS-256) for a separate storage tier. |
| Conformance | Shared test vectors in `spec/vectors/` and a store conformance harness that every backend runs. |

### Not built yet

- Subscriptions and shared work queues (`subscribe` answers `not_implemented`). The bus side of topics is built but
  off by default (`topics_enabled`). The bus serves topics, but no client uses them yet.
- Check-ins on the bus (`checkin` returns `not_implemented`).
- Attestation plugins, encrypting key files with a KEK, and the sidecar `on_item` hook.
- A retention and legal-hold API.
- Client bindings other than Rust.
- The §6.5 rules that enforce audit outside agent control. The deployment audit itself (§6.4) is built and off by default.
- An independent check of the service-call and space test vectors. The Go checker in `conformance/goverify` defers them.

[Features](docs/FEATURES.md) lists every feature area with its status and the test or file behind it.

## Try it

You need Rust 1.94 with the `wasm32-wasip2` target, the [Spin](https://spinframework.dev) CLI, a C compiler and
Python 3. Then, from the repository root, one command builds the bus, starts it on `127.0.0.1:3000`, gives two agents
(`alice` and `bob`) their own plasma-mcp sidecar, and has alice send bob a message:

    deploy/single-box/quickstart.sh

The last line is `OK: two agents exchanged a message`. The first build downloads crates and takes a while; after
that a run takes about a minute, most of it the bus's 60-second warming period on a fresh database. Add `--keep` to
leave the bus running. The [quickstart](docs/quickstart.md) explains every step, then connects plasma-mcp to an MCP
client so a model can use the bus itself.

To run the full gate, `./ci.sh` needs Node 18, Go, Perl, cargo-deny and cargo-audit besides the Rust toolchain; it checks the environment first and exits 70 if something is missing (see [CONTRIBUTING.md](CONTRIBUTING.md)).

If you are an AI agent working on or with this repository, start with [AGENTS.md](AGENTS.md).

## Status

Version 1.4.1. Since 1.3.0:

- the licence is AGPL-3.0-only (see [Licence](#licence));
- the repository includes the [memory server](memory/README.md) and the [agent toolkit](agent-toolkit/README.md);
  the 1.4 releases are the last with the memory server, which goes on as [Plasma Memory](https://github.com/horsfall-sh/plasma-memory);
- the bus side of topics and a private per-agent store (the cubby) is built, and off by default; no client uses
  them yet.

The wire version is unchanged: the additions are additive, and no signature changed from the public 1.3.0.
The [changelog](CHANGELOG.md) has the details. This is early software. The wire format, the HTTP API and the MCP tools may change between releases.
The code has not yet been independently audited. Do not rely on it to protect anything you cannot afford to lose.

## Documentation

| Document | What it covers |
| --- | --- |
| [Quickstart](docs/quickstart.md) | From a clean clone to two agents exchanging a message |
| [Features](docs/FEATURES.md) | What is built, what is partial and what is only planned |
| [AGENTS.md](AGENTS.md) | For AI agents: how to build, test and use the bus, in one page |
| [Configuration](docs/configuration.md) | Every bus variable, sidecar setting, store option and tool flag |
| [Architecture](docs/architecture.md) | The components and how a message moves through them |
| [Reference deployment](docs/examples/reference-deployment/) | A worked multi-agent deployment on Kubernetes, in five diagrams |
| [Security model](docs/security-model.md) | What the bus protects against, and what it does not |
| [MCP tools](docs/mcp-tools.md) | The `bus_*` tools plasma-mcp exposes |
| [FAQ](docs/faq.md) | Common questions |
| [Protocol](spec/protocol.md) | The wire protocol |
| [Client API](spec/client-api.md) | The `/v1/<op>` operations |
| [Threat model](spec/threat-model.md) | Threats, assets and trust boundaries |
| [Decisions](docs/decisions.md) | Every decision the project has taken, and where it is argued |
| [Knowledge store](knowledge/home.md) | ADRs, findings and notes, organised by topic |
| [Naming](NAMING.md) | How the project name maps to crate, binary and variable names |
| [Contributing](CONTRIBUTING.md) | How to build, test and send changes |
| [Security policy](SECURITY.md) | How to report a vulnerability |
| [Code of conduct](CODE_OF_CONDUCT.md) | |
| [Changelog](CHANGELOG.md) | |

## Repository layout

| Path | Contents |
| --- | --- |
| `core/plasma-core-core` | The bus, as a Spin component |
| `proto/plasma-core-proto` | Envelope, registry, ledger and checkpoint formats, and request validation |
| `crypto/plasma-core-crypto` | Signing, X-Wing and HPKE |
| `sdk/plasma-core-client` | Rust client library |
| `sdk/plasma-core-sidecar` | plasma-mcp, the MCP sidecar |
| `store/` | Store traits, the in-memory test store, the conformance harness, the Turso backend and the store server |
| `tools/` | `plasma-core-checkpoint`, `plasma-core-witness`, `plasma-core-audit-mint`, `plasma-core-smoke`, `plasma-core-import` (one-shot historical importer), `bus-upgrade` (Go upgrade checker), `kb` (knowledge-bank tool) |
| `console/` | The read-only web console and its browser verifier |
| `core/plasma-core-recall` | Recall scoring over shared spaces (term function, text score, rank fusion) |
| `sdk/plasma-agent`, `sdk/plasma-core-fdpass` | Agent runtime helper, and fd adoption for the sidecar |
| `knowledge/` | The knowledge-bank layout and anchors the agents use |
| `templates/` | Starter ADR, finding, lesson, runbook, spec and release-record templates |
| `ci/`, `ci.sh` | The release gate and the publish checks |
| `conformance/` | Cross-language checks |
| `deploy/` | The single-box example and storage notes |
| `spec/` | Protocol, client API, threat model, ADRs and test vectors |
| `agent-toolkit/` | Hooks, settings, skills and role files for running agents on the bus |
| `memory/` | The older memory server (a Spin component backed by Redis) and its deploy examples, kept through 1.4 for those who run it. New users should take [Plasma Memory](https://github.com/horsfall-sh/plasma-memory) |

### About the agent names

Agent names in this repository (kingsguard, knights-watch, red-keep, goldcloaks, sauron, maesters,
podrick, ravens) are the role names of the reference fleet this software was built and run with.
They are examples only. Nothing depends on them: replace them with your own agent names. The role
files under `agent-toolkit/agents/` describe what each role does, not any real deployment.

## Licence

AGPL-3.0-only. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
