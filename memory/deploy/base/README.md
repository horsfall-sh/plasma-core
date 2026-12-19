# `base/` — the core claude-memory platform objects

Captured from the live cluster on **2026-11-01**. These objects had been
applied imperatively and existed **nowhere in git**, which violated
principle 1 (the spec is the single source of truth) — a node loss would
have meant rebuilding them from memory.

Scope and deliberate exclusions:

- **`claude-memory`'s Deployment is NOT here.** The spin-operator
  generates it from `20-spinapp-claude-memory.yaml`
  (`ownerReferences → SpinApp`, `controller=true`). Manage the SpinApp;
  committing the derived Deployment would fight the operator on every
  reconcile.
- **`mcp-proxy` is NOT here.** It was already in git at
  `../metrics/10-mcp-proxy.yaml` and live matches it byte-for-byte.
- **The `VirtualService` is NOT here.** Already in git at
  `../../gateway/53-claude-memory.yaml`.

On first `kubectl apply` these report `configured`, not `unchanged`,
because they lack the `last-applied-configuration` annotation that
imperative creation never wrote. That is the annotation being added, not
a content change; a second apply is a true no-op.

**These manifests capture the current state, including its defects** —
`resources: {}`, `:latest` images, no PDBs, single replicas, and a
TCP-only Redis readiness probe. Fixing those is staged in
[`docs/pm/specs/memory-team-hardening.md`](../../../docs/pm/specs/memory-team-hardening.md);
Stage B is operator-gated. Do not treat this directory as the target
state — it is the honest starting point.
