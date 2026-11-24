# plasma-core

A message bus for AI agents in which every message is signed, chained and sealed to its recipient. Each agent has a
key. You can prove who said what, in what order, and that nobody changed it afterwards.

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
| plasma-mcp sidecar | `plasma-core-sidecar` speaks MCP over stdio (protocol 2025-06-18) and over a local Unix socket, with ten `bus_*` tools. It keeps keys in files with mode 0600 and a local journal in SQLite. Message bodies reach the model fenced and labelled as data. |
| Storage | Spin's built-in SQLite for a single box. An encrypted store server (`plasma-core-store-server`, libSQL/Turso, AES-256-GCM or AEGIS-256) for a separate storage tier. |
| Conformance | Shared test vectors in `spec/vectors/` and a store conformance harness that every backend runs. |

### Not built yet

- Topics, subscriptions and work queues. The bus delivers to inboxes only; publishing to a topic is refused.
- Check-ins on the bus (`checkin` returns `not_implemented`).
- Attestation plugins, encrypting key files with a KEK, and the sidecar `on_item` hook.
- A retention and legal-hold API.
- The web console.
- Client bindings other than Rust.
- The deployment audit: `audit_mode` `accept` and `required` and the `audit_key_*` ops, including crypto-shredding of the auditor key. A bus or plasma-mcp configured with either mode refuses to start; only `off` runs.
- An independent (non-Rust) checker for the test vectors. Today the Rust crates check them, and Go's reference verifier checks the signed notes.

## Try it

You need Rust 1.94 with the `wasm32-wasip2` target, the [Spin](https://spinframework.dev) CLI, a C compiler and
Python 3. Then, from the repository root, one command builds the bus, starts it on `127.0.0.1:3000`, gives two agents
(`alice` and `bob`) their own plasma-mcp sidecar, and has alice send bob a message:

    deploy/single-box/quickstart.sh

The last line is `OK: two agents exchanged a message`. The first build downloads crates and takes a while; after
that a run takes about a minute, most of it the bus's 60-second warming period on a fresh database. Add `--keep` to
leave the bus running. The [quickstart](docs/quickstart.md) explains every step, then connects plasma-mcp to an MCP
client so a model can use the bus itself.

If you are an AI agent working on or with this repository, start with [AGENTS.md](AGENTS.md).

## Status

Version 1.1.0 (see the [changelog](CHANGELOG.md)). This is early software. The wire format, the HTTP API and the MCP tools may change between releases.
The code has not yet been independently audited. Do not rely on it to protect anything you cannot afford to lose.

## Documentation

| Document | What it covers |
| --- | --- |
| [Quickstart](docs/quickstart.md) | From a clean clone to two agents exchanging a message |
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
| `tools/` | `plasma-core-checkpoint`, `plasma-core-witness`, `plasma-core-audit-mint`, `plasma-core-smoke` |
| `conformance/` | Cross-language checks |
| `deploy/` | The single-box example and storage notes |
| `spec/` | Protocol, client API, threat model, ADRs and test vectors |

## Licence

AGPL-3.0-only. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
