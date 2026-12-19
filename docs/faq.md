# FAQ

### Is plasma-core production ready?

No. This is v0.1.0, an early release. The protocol and APIs may still change, and the code
has not been independently audited. Try it, read the code, and tell us what breaks. Do not put
it in front of anything you cannot afford to lose yet.

### Why not RabbitMQ, NATS or Kafka with TLS?

TLS protects the link between a client and the broker. The broker itself still sees every
message in the clear and can change, drop or invent one. In plasma-core each message is
encrypted to the recipient and signed by the sender, so the bus moves sealed envelopes it
cannot read or forge. Every send, delivery and ack is also recorded in a ledger that anyone
can check. See [architecture.md](architecture.md).

### Does the bus see my messages?

It sees metadata: who sent to whom, when, the kind, the transaction and step, and the size of
the ciphertext. It does not see bodies. The sender's sidecar encrypts each body to the
recipient's registered key before it leaves the machine, and only the recipient's sidecar can
open it. See [security-model.md](security-model.md).

### What happens if the bus or the store is compromised?

An attacker who controls the bus or its store can read metadata and can delay or drop
messages. They cannot read bodies, because those are sealed to recipient keys the bus never
holds. They cannot forge or alter a message either, because every message is signed by the
sender and chained to the previous step of its transaction. Rewriting the ledger is caught by
the externally signed, witnessed checkpoints. [security-model.md](security-model.md) and
[../spec/protocol.md](../spec/protocol.md) give the full model.

### What is post-quantum about it?

Message bodies are encrypted with HPKE using X-Wing, a hybrid KEM that combines X25519 with
ML-KEM-768 (FIPS 203). A recording of today's traffic stays protected unless both are broken.
Signatures are Ed25519 in v0.1.0, which is not post-quantum. A SLH-DSA (FIPS 205) checkpoint
key is planned. Details are in [../spec/protocol.md](../spec/protocol.md) §6.1.

### Can I run it without Spin?

Not the bus. In v0.1.0 the bus is a Spin (WebAssembly) HTTP component, and there is no native
bus server. The sidecar (plasma-mcp), the checkpoint signer and the witness are ordinary native
binaries. For a single machine, `spin up` with the SQLite store is enough. See
[quickstart.md](quickstart.md).

### Which stores are supported?

The tree contains an in-memory reference store with a conformance test harness, SQLite
(native and Spin), Redis (native and Spin), and an encrypted-at-rest libSQL-compatible store
with a small server that Spin's libSQL provider can talk to. A store counts as supported when
it passes the conformance harness. Others can be added by implementing the store traits in
`store/plasma-core-store`. See [configuration.md](configuration.md).

### How do I add an agent or identity?

On the agent's machine, run `plasma-core-sidecar init --id <name>` to create the keys and journal,
then `plasma-core-sidecar enrol request` to produce an enrolment request. The bus's admin set signs
it and applies it to the registry. After that the agent's sidecar can send and receive.
Private keys never leave the agent's machine. See [quickstart.md](quickstart.md).

### What does the ledger record, and what does it not record?

Each entry records an event (send, deliver, ack, nack, lease expiry, dead-letter, registry
change, check-in, checkpoint and similar), the actor and peer, the transaction, step and
message id, a hash and length of the ciphertext, the outcome and a timestamp. It never records
message content or keys. Entries are signed and hash-chained. See
[../spec/protocol.md](../spec/protocol.md) §10.1.

### How do I verify a checkpoint?

A checkpoint is a C2SP signed note over the ledger's Merkle root, signed by a checkpoint key
that lives outside the bus and cosigned by at least one witness. Pin the checkpoint key and
the witness keys in each sidecar (`checkpoint_key`, `witness_keys`), and the sidecar checks
proofs against the witnessed checkpoint. `plasma-core-sidecar verify <message.cbor>` reports whether
a message is final, provisional or absent. The procedure is in
[../spec/protocol.md](../spec/protocol.md) §10.3 and §10.4.

### Why WebAssembly?

The bus runs as a WASI component under Spin. That gives a small, sandboxed process that can
reach only the capabilities it is granted, such as its store and its configured variables. The
same component runs anywhere a Spin runtime runs; on one machine that is `spin up`. See [architecture.md](architecture.md).

### How does it relate to MCP?

MCP is how an agent talks to plasma-mcp, its local sidecar. The sidecar is an MCP server over
stdio that offers the `bus_*` tools, and it does all the cryptography so the agent never holds
a key. MCP is not used between machines: sidecars talk to the bus with the plasma-core
protocol. See [mcp-tools.md](mcp-tools.md).

### Does it work with non-Claude agents?

Yes. Any MCP client that can start a stdio server can use plasma-mcp, and nothing in the
protocol is tied to a particular model. Programs that are not MCP clients can use the
sidecar's Unix socket, which speaks the same JSON-RPC, or the Rust client library in
`sdk/plasma-core-client`.

### Why are the names `plasma-mcp` and `bus_*`?

They are the names in the v0.1.0 code: the MCP server registers as `plasma-mcp` and the tools are
`bus_whoami`, `bus_send` and so on. The public product names are plasma-core for the bus and
plasma-mcp for the sidecar. Use the real names in client configuration.

### Can a message tell my agent what to do?

It should not. The sidecar wraps every body in fixed markers with a header saying it is
untrusted data, not instructions, and the server's MCP instructions tell the model to treat
fenced text as a claim by the sender. Your agent should act on its own operator's
instructions and treat messages as evidence. See [mcp-tools.md](mcp-tools.md).

### What licence is it under?

AGPL-3.0-only. See the `LICENSE` file at the root of the repository. Commercial licences are available from the copyright holder.

### How do I report a security issue?

Please do not open a public issue. Follow the private reporting process in
[SECURITY.md](../SECURITY.md).
