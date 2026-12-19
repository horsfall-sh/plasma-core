# Naming

The project is called **plasma-core**. The MCP sidecar is **plasma-mcp**.

One name is used everywhere: in prose, crate names, binaries, environment variables, wire-format
labels and test vectors. There is no second spelling to look up.

| Thing | Spelling | Examples |
|---|---|---|
| Crates and their directories | `plasma-core-*` | `plasma-core-core`, `plasma-core-proto`, `plasma-core-crypto`, `plasma-core-client`, `plasma-core-sidecar`, `plasma-core-store`, `plasma-core-store-server`, `plasma-core-store-turso`, `plasma-core-checkpoint`, `plasma-core-witness`, `plasma-core-audit-mint`, `plasma-core-smoke` |
| Binaries | follow the crate names | `plasma-core-sidecar`, `plasma-core-checkpoint`, `plasma-core-witness`, `plasma-core-store-server` |
| Rust paths | `plasma_core_*` | `plasma_core_proto`, `plasma_core_crypto` |
| MCP server name and tools | server `plasma-mcp`; tools `bus_*` | `bus_send`, `bus_pickup`, ... |
| Environment variables | `PLASMA_CORE_*` | `PLASMA_CORE_ID`, `PLASMA_CORE_BUS_URL`, `PLASMA_CORE_HOME`, `PLASMA_CORE_STORE_DB` |
| Signature and hash domain labels, content types | `plasma-core/1/...`, `application/plasma-core-msg+cbor` | `proto/`, `crypto/`, `core/` |
| Message fence markers | `PLASMA CORE MESSAGE` | the `<<<` and `>>>END` markers around untrusted bodies |

The `bus_` prefix on tool names is a description, not a brand.

## Wire format

Domain labels, content types and signer names are inside every signature and hash. Changing one
changes every envelope and every test vector in `spec/vectors/`, so it is a protocol version
change, not a rename.

## Rule for new code

New crates, binaries, environment variables and docs use the `plasma-core` names above.
