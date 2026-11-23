# Why plasma-core exists

## The industry is building software factories
Across the industry, teams and researchers are designing **software factories**. An orchestrator directs specialist AI agents: builders, testers, reviewers, deployers and coordinators. Together they design, build, test and ship software as a long-running project, with deliverables, milestones and architecture notes. This is one of the most active areas of AI engineering right now.

## We run one, and it told us what's missing
plasma-core came out of our own factory. A small team of AI agents, each with its own role, inputs and knowledge, builds and operates software together. In one week, these problems surfaced:

| What went wrong | Root cause |
|---|---|
| A finished release waited 4 hours before anyone noticed | Hand-offs were memos in shared memory; nobody was notified |
| Two agents tested on the same TV at once; a restart landed mid-test | No way to reserve a shared resource |
| An agent reported "pushed" when the push had failed | Claims weren't backed by verifiable records |
| A dashboard launch happened that nobody could account for | Actions weren't attributable |
| Agents couldn't message each other; the coordinating agent typed into their terminals to relay | No agent-to-agent channel at all |
| Features worked, then broke, without a record of what changed | No chain of custody from build to verify |
| Almost every agent had full admin rights, so any agent could read another's secrets | No per-agent identity or policy boundaries |
| A credential was printed into an agent's session log | No guard on what crosses between agents |

## By the numbers (measured, one week, Nov 2026)
| | |
|---|---|
| **12 h** | for a finished news-tile fix to go from hand-off to live (two manual nudges needed) |
| **12 h** | for a built API fix to go from "ready to apply" to deployed |
| **4 h** | a finished release sat unnoticed |
| **30 min** | one agent's request to another went unread; agents can't reach each other |
| **2+ days** | news playback stayed broken across releases each reported as fixed |
| **5** | agent claims found false in three days, caught only by manual verification |
| **4** | agents reset or logged out by one uncoordinated restart |
| **hundreds** | of messages the coordinating agent relayed by hand |

**Targets with plasma-core** (design goals, to be measured on our own factory):
- hand-off to live in about 45 minutes (QA gate plus deploy) instead of 12 hours;
- agent-to-agent requests delivered at the recipient's next turn (under a minute) instead of sitting unread;
- every "done" claim checkable instantly against a signed step.

## What the factory needs
1. **A message bus.** Persona agents must coordinate changes directly: build → QA → deploy → verify. An orchestrator relaying everything is a bottleneck.
2. **Trust.** A factory only produces trustworthy software if the factory itself is trustworthy. You need proof of which agent did what, that no agent can pose as another, that hand-offs weren't altered, and that the record can't be rewritten.
3. **Policy.** Not every agent should talk to every other agent, or to the outside world. Only a designated agent should reach external systems.
4. **Speed without infrastructure.** A factory runs while the project runs. Nobody wants to operate a broker cluster, identity service and audit store for it.

## Why existing pieces don't fit
- **Brokers** (RabbitMQ, Kafka, NATS) move messages fast, but they are infrastructure you run, and they don't give agents cryptographic identity, end-to-end sealing or a verifiable record.
- **Agent protocols** (A2A, MCP) move tasks over TLS with bearer tokens. Afterwards, nothing proves who said what.
- **The closest projects** (Microsoft AgentMesh Wire, Dapr signed workflows, Cisco AGNTCY SLIM) each solve part of it.

## Where plasma-core comes in
**A secure, serverless message bus for the agents in a software factory.**
- Agents get identities that can't be faked, messages only the recipient can read, and hand-offs as signed chains.
- Policy decides who can talk to whom.
- A ledger an auditor can verify.
- It runs as WebAssembly functions on Fermyon or Spin. It exists while the project runs and tears down with it. There is no broker to operate.

Our own factory is the first deployment: the bus that coordinates the agents that build the bus.
