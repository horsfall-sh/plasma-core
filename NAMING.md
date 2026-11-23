# Naming

The project is called **plasma-core**. The MCP sidecar is **plasma-mcp**.

The code was written under an earlier working name, `plasma-mcp` / `plasma-core`, and some identifiers
still carry it in v0.1.0. This page lists every one of them, and why it has not been renamed yet.
Nothing on this page is a separate product.

## What is renamed

All prose: the README, the docs, the CHANGELOG and the release notes say plasma-core and plasma-mcp.

## What keeps the old spelling in v0.1.0, and why

| Identifier | Where | Why it stays for now |
|---|---|---|
| Crate names `plasma-core-core`, `plasma-core-proto`, `plasma-core-crypto`, `plasma-core-client`, `plasma-core-sidecar`, `plasma-core-store`, `plasma-core-store-server`, `plasma-core-store-turso`, `plasma-core-checkpoint`, `plasma-core-witness`, `plasma-core-audit-mint`, `plasma-core-smoke` | every `Cargo.toml` | No crate is published yet. A crate rename touches every `use` path, so it is done once, together with publishing. |
| Binary names, e.g. `plasma-core-sidecar`, `plasma-core-checkpoint`, `plasma-core-witness`, `plasma-core-store-server` | `cargo run -p ...`, MCP client config | They follow the crate names. |
| MCP server name `plasma-mcp` and tool names `bus_*` (`bus_send`, `bus_pickup`, ...) | the sidecar's MCP surface | Agents' prompts and MCP client configs refer to these names. A client config may register the server under any key (the quickstart uses `plasma-mcp`); the server itself reports `plasma-core-sidecar` in `serverInfo`. The `bus_` prefix is a description, not a brand, and will stay. |
| Environment variables `PLASMA_CORE_*` (e.g. `PLASMA_CORE_ID`, `PLASMA_CORE_BUS_URL`, `PLASMA_CORE_HOME`, `PLASMA_CORE_STORE_DB`) | sidecar, store server, tools | They are configuration names that deployments already set. |
| Signature and hash domain labels `plasma-core/1/...` (and `plasma-core/response/`, `plasma-core/ledger-index/`, `plasma-core/identity-seed/`), and the envelope content type `application/plasma-core-msg+cbor` | `proto/`, `crypto/`, `core/` | **Wire format.** These strings are inside every signature and hash. Changing one changes every envelope, every test vector in `spec/vectors/` and every recorded ledger, so it is a protocol version change, not a rename. They stay for protocol version 1. |
| Signer and origin names inside the test vectors, such as `plasma-core-checkpoint` | `spec/vectors/`, `proto/plasma-core-proto/tests/vectors.rs` | A signed-note key id is computed from the signer name, so renaming one changes the published vectors. They are regenerated together with the domain labels, not one by one. |

## Rule for new code

New crates, binaries, environment variables and docs use `plasma` names. Do not add new
`plasma-mcp` identifiers except where an existing wire-format label requires one.
