# Deployment examples

- `single-box/`: `spin up` on one machine with Spin's built-in SQLite store. The
  [quickstart](../docs/quickstart.md) walks through it.
- `storage/`: what a deployment must provide for a database encrypted at rest, and why there is
  no `sqld` manifest. Its §6 is the store server's configuration.

[`docs/examples/reference-deployment/`](../docs/examples/reference-deployment/) describes a
multi-node Kubernetes deployment, with diagrams. A site-specific deployment profile belongs in that
deployment's own repository, not here.
