# `base/` — the core claude-memory platform objects

Example manifests for the platform objects, so they live in git rather than only in a cluster.

Scope and deliberate exclusions:

- **`claude-memory`'s Deployment is NOT here.** The spin-operator
  generates it from `20-spinapp-claude-memory.yaml`
  (`ownerReferences → SpinApp`, `controller=true`). Manage the SpinApp;
  committing the derived Deployment would fight the operator on every
  reconcile.
- **`mcp-proxy` is NOT here.** It was already in git at
  `../metrics/10-mcp-proxy.yaml` and live matches it byte-for-byte.
- **The `VirtualService` is NOT here.** Add your own ingress for the service.

On first `kubectl apply` these report `configured`, not `unchanged`,
because they lack the `last-applied-configuration` annotation that
imperative creation never wrote. That is the annotation being added, not
a content change; a second apply is a true no-op.

**These manifests are a starting point, not a hardened deployment.** Redis
and Ollama are digest-pinned, Redis has limits and a readiness probe, and
`70-pdbs.yaml` adds disruption budgets. Still open: Redis has no password
(`61-netpol-redis-ingress.yaml` is the only rule on who may call it, and it
needs a network plugin that enforces NetworkPolicy), single replicas, no
limits on some pods, and volumes that depend on node placement.
