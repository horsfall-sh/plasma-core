# Hooks, policy and the live flow map

> Inspired by Perl **Moose** method modifiers (`before`, `after`, `around`) and by **Guardicore**-style microsegmentation: see every flow, then enforce policy on it.

## Hook model
Every bus function is hookable: `enrol`, `rotate`, `revoke`, `send`, `reply`, `pickup`, `ack`, `publish`, `subscribe`, `unsubscribe`, `checkin`, `verify`.

| Modifier | Runs | Can | Typical use |
|---|---|---|---|
| `before` | before the function, in **reverse** registration order | inspect metadata, add tags, **deny with a reason** | policy, rate limits, classification |
| `around` | wraps the function | time, retry, short-circuit | tracing spans, circuit breakers |
| `after` | after the function, in registration order | observe the outcome | metrics, flow stream, ledger writer, alerts |

Hooks are **Wasm components** implementing a WIT interface, for example:
```wit
interface hook {
  record call-context { function: string, identity: string, peer: option<string>,
                        topic: option<string>, txn: option<string>, step: option<u64>,
                        class: option<string>, size: u64, labels: list<string> }
  variant verdict { allow, allow-with-tags(list<string>), deny(string) }
  before: func(ctx: call-context) -> verdict;
  after:  func(ctx: call-context, outcome: string, latency-us: u64);
}
```
- **Sandboxed:** a hook gets no network, no filesystem and no keys unless explicitly granted.
- **Polyglot:** write hooks in Rust, Go, JS, Python or anything else that compiles to a component.
- **Hot-pluggable:** register, version and roll back hooks without redeploying the bus.

## Two hook sites, matching the encryption
- **Server hooks** run in the bus and see **metadata only**: identities, topic, transaction, class, size, verdicts. They can never see plaintext.
- **Client hooks** run in the agent's signer sidecar **before sealing and after opening**. They see plaintext locally, for DLP, redaction and content classification. A classification becomes a signed `class` label in the header, which server policy can act on without seeing content.

## Built-in hook packs
- **observe:** OpenTelemetry spans and metrics; live flow events for the console and SIEM.
- **policy:** allow and deny by identity, group, label, topic, class and time window.
- **limits:** per-identity and per-topic rate limits and quotas.
- **compliance:** the ledger writer (itself just an `after` hook), retention tagging, legal-hold enforcement.
- **alerts:** blip-cycle alerting (raise after N of M cycles, clear after sustained OK) for check-ins and anomalies.

## Policy language (sketch)
```yaml
- name: no-pii-export-from-marketing
  match: { from_group: marketing, class: pii, to_not_group: crm-core }
  action: deny
  alert: true
- name: only-deployer-announces-releases
  match: { function: publish, topic: "release.*.applied", from_not: deployer }
  action: deny
```
Policies are **threshold-signed registry objects**, so every change is in the ledger: who approved it, when, and the diff.

## Live flow map (console)
- **Nodes** are identities (shaped by type, coloured by group and label); **edges** are live conversations (thickness = volume, colour = verdict).
- **Policy overlay:** allowed flows in neutral, denied in red, alerted in amber, never-seen-before edges highlighted.
- **What-if:** draft a policy, replay N days of ledger metadata against it, and see what would have been blocked before enforcing.
- **Drill-down:** edge → transactions → step chain, with verified badges checked against the witness.
- **Home page:** *Needs you* (hand-offs and asks waiting on a human), *Stuck* (expired leases, unanswered threads, lost check-ins), *Security* (only when non-zero).

## Why this matters
The bus already sees every interaction, because it *is* the interaction layer. Adding policy there is natural: the same position that gives you visibility gives you control. It is microsegmentation for agent conversations, cryptographically attributable, with an audit trail of the policy itself.
