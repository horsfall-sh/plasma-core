---
date: 2026-11-23
type: meta
tags: [meta]
---

# Anchored documents

These documents are indexed in place and never moved, because tracked code,
tests, CI or tools cite them, or many documents do
([design §8.1](../docs/design/knowledge-store.md)). They carry no front
matter. Their topic, type and status are recorded here. A document's own
wording that is not in the vocabulary is mapped here, not edited in the
document. `kb audit` fails on a row whose path does not exist.

| Document | Topic | Type | Status |
|---|---|---|---|
| [spec/protocol.md](../spec/protocol.md) | core-wire | spec | accepted |
| [spec/client-api.md](../spec/client-api.md) | sidecar | spec | accepted |
| [spec/threat-model.md](../spec/threat-model.md) | security | spec | accepted |
| [spec/vectors/](../spec/vectors/) | crypto, conformance | vectors | (none) |
| [docs/decisions.md](../docs/decisions.md) | (all) | decision log | (each row stays a row) |
| [docs/a119-contract.md](../docs/a119-contract.md) | core-wire | spec | accepted |
| [docs/spaces-spec.md](../docs/spaces-spec.md) | core-wire | spec | accepted |
| [docs/a135-hook-contract.md](../docs/a135-hook-contract.md) | sidecar | spec | accepted |
| [docs/design/storage-libsql.md](../docs/design/storage-libsql.md) | store | spec | accepted |
| [docs/design/m2-bus-core.md](../docs/design/m2-bus-core.md) | core-wire | spec | accepted (built; keeps its removal banner) |
| [docs/design/m3-ledger-checkpoints.md](../docs/design/m3-ledger-checkpoints.md) | store | spec | accepted (built) |
| [docs/design/m4-sidecar.md](../docs/design/m4-sidecar.md) | sidecar | spec | accepted (built) |
| [docs/design/store-instance-identity.md](../docs/design/store-instance-identity.md) | store | spec | accepted (built and tested) |
| [docs/design/store-server-l1.md](../docs/design/store-server-l1.md) | store | spec | accepted (built and tested) |
| [docs/design/console-audit-views.md](../docs/design/console-audit-views.md) | console | spec | accepted (built) |
| [conformance/CONTRACT.md](../conformance/CONTRACT.md) | conformance | spec | accepted |
| [conformance/matrix.md](../conformance/matrix.md) | conformance | spec | accepted |
| [CHANGELOG.md](../CHANGELOG.md) | release | changelog | (none) |
| [docs/quickstart.md](../docs/quickstart.md) | sidecar | user doc | (none) |
| [docs/configuration.md](../docs/configuration.md) | sidecar | user doc | (none) |
| [docs/mcp-tools.md](../docs/mcp-tools.md) | sidecar | user doc | (none) |
| [docs/faq.md](../docs/faq.md) | (all) | user doc | (none) |
| [docs/architecture.md](../docs/architecture.md) | core-wire | user doc | (none) |
| [docs/security-model.md](../docs/security-model.md) | security | user doc | (none) |
| [docs/policy-and-hooks.md](../docs/policy-and-hooks.md) | sidecar | user doc | (none) |
| [docs/why.md](../docs/why.md) | (all) | user doc | (none) |
| [docs/scenarios.md](../docs/scenarios.md) | (all) | user doc | (none) |
