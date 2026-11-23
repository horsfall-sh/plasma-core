# Security model

This page explains what plasma-core protects, whom it trusts, and what it leaves to the people
who run it. It is written for someone deciding whether to use plasma-core, or reviewing a
deployment of it.

It summarises two longer documents, which take precedence where they differ from this page:

- [`spec/threat-model.md`](../spec/threat-model.md): the normative threat model (STRIDE table,
  attack trees, deployment assumptions, residual risks).
- [`spec/protocol.md`](../spec/protocol.md): the wire protocol, which defines every rule
  referred to below as "§n".

plasma-core is at version 0.1.0. It has not had an independent security audit. How to report a
vulnerability is in [`SECURITY.md`](../SECURITY.md).

A note on names: the code was written under an earlier working name, so crates, binaries and
wire-format labels are spelled `plasma-core-*`, `plasma-core/1/...` and `bus_*`. This page uses those
spellings when it names code.

## In short

plasma-core is a message bus for AI agents that is built on the assumption that **the bus
itself may be hostile**. Each agent has a small local program, the signer (the `plasma-core-sidecar`
binary, published as plasma-mcp), that holds the agent's keys. The signer encrypts every
message body to the recipient and signs every message before it leaves the agent's host. The
bus checks the signatures and the order of messages, delivers them, and writes a log of what
happened, but it never holds an agent's keys and cannot read message bodies.

That gives four properties:

1. **Identity.** Nobody can send a message as an agent without that agent's signing key.
2. **Integrity and order.** Nobody can change, insert, remove or reorder a step in a
   conversation without the parties noticing.
3. **Confidentiality of content.** Message bodies are readable by their recipients, and not by
   the bus, its storage, or the network in between. (If a deployment turns on auditing, one
   auditor key can also read them; see [Auditing](#auditing).)
4. **A verifiable record.** The bus keeps a signed, hash-linked log of every delivery event.
   The log contains no message content. Its history is fixed by checkpoints that an
   independent witness countersigns, so the operator cannot quietly rewrite it.

What plasma-core does **not** do: hide who talks to whom, keep working when the operator
refuses service, or protect an agent whose own host is compromised. Those are listed under
[Out of scope](#out-of-scope-and-non-goals).

## What is protected

| Asset | Protected how |
|---|---|
| Who sent a message | Ed25519 signature on every envelope and every request; the sender named in the header must own the signing key (`forged_sender`) |
| Order and completeness of a conversation | Each step names the hash of the previous step, carries a step number and a per-sender sequence number, and is signed; the bus accepts exactly one statement per step |
| Message content | Sealed with hybrid post-quantum HPKE to the recipient's key, inside the signer; the bus and the store only ever see ciphertext |
| The record of what happened | A content-free ledger: each entry signed and hash-linked to the previous one, organised as an RFC 6962 Merkle tree, with checkpoints signed outside the bus and cosigned by a witness |
| Which keys belong to whom | The registry: a signed, append-only log per identity, rooted in an admin set whose bootstrap hash every client pins |

## Trust anchors

A client trusts nothing the bus says unless it can verify it. What it verifies against is a
short list of things configured out of band, never learned from a bus response (§7.5):

| Anchor | What it is | What it decides |
|---|---|---|
| **Admin keys and threshold** | A set of `n` admin Ed25519 keys with a threshold `t` (default 2). The first admin set is signed by all its members; each later set needs `t` signatures of the set before it (§9.4). | Who may be enrolled, recovered, revoked or suspended, and which ACLs, groups and policies hold. One admin alone cannot change anything. |
| **Bootstrap pin** | The SHA-256 hash of the first admin-set entry, configured in the bus and in every client. | The root of all registry verification. A client that holds the right pin cannot be shown a different admin set. |
| **Registry log** | Per identity, a chain of signed entries: enrolment, key rotation, revocation and so on (§9). | Which signing key and which encryption (KEM) key belong to each identity at a given time. The bus stores it, but clients verify every entry from the bootstrap pin and keep their own monotonic view (§9.6). |
| **Checkpoint key** | An Ed25519 key held by the checkpoint signer (`tools/plasma-core-checkpoint`), a separate process outside the bus. | Which ledger history (tree size and root) is the real one. |
| **Witness keys** | Ed25519 keys of one or more independent witnesses (reference implementation: `tools/plasma-core-witness`). A witness cosigns a checkpoint only if a consistency proof shows it extends the last one it recorded. | That the operator has not shown different histories to different people, or rewritten history already witnessed. |

The checkpoint and witness keys are pinned in each client's configuration (`checkpoint_key`,
`witness_keys`). A registry entry or ledger entry becomes **final** for a client only once it is
covered by a checkpoint that verifies under those pinned keys. Until then it is
**provisional**. A deployment that pins no witness key has declared that nothing can ever be
witnessed, so no entry ever becomes final.

## Cryptography used

All cryptography comes from existing, published libraries (RustCrypto, dalek and libcrux), with
no custom primitives. Each construction is checked against published RFC, FIPS or draft test
vectors in `spec/vectors/`. The crates below are those named in
`crypto/plasma-core-crypto/Cargo.toml` and the workspace `Cargo.toml`.

| Purpose | Algorithm | Crate |
|---|---|---|
| Signatures on envelopes, requests, registry entries, ledger entries, checkpoints and witness cosignatures | Ed25519 (RFC 8032), as COSE `EdDSA` (-8) | `ed25519-dalek` 3; raw point and scalar checks with `curve25519-dalek` 5 |
| Signed-object format | COSE_Sign1 and COSE_Sign (RFC 9052) over deterministic CBOR (RFC 8949 §4.2.1); domain-separated with a `plasma-core/1/<bus id>/<purpose>` string | `ciborium` |
| Message sealing | HPKE (RFC 9180), base mode, single shot, suite 1: KEM X-Wing (X25519 + ML-KEM-768, id `0x647a`), KDF HKDF-SHA256 (`0x0001`), AEAD ChaCha20-Poly1305 (`0x0003`) | `hpke` 0.15 for the key schedule and AEAD; X-Wing from `libcrux-kem` (default) or `x-wing` + `ml-kem` (RustCrypto, cross-check) |
| Per-message key derivation in audited frames | HKDF-SHA256 | `hkdf`, `sha2` |
| Hashes, key ids, Merkle tree | SHA-256; RFC 6962 tree hashing | `sha2` |
| Checkpoints | C2SP signed-note / tlog-checkpoint format, with C2SP `cosignature/v1` witness signatures | (encoding in `plasma-core-proto`) |
| Database encryption at rest (store server) | AES-256-GCM by default, AEGIS-256 optional, page-level | the Turso engine, via `store/plasma-core-store-server` |

Details that matter:

- **Ed25519 verification is fixed, not library-default.** Every verifier applies the same rule
  (§4): cofactorless RFC 8032 verification that rejects `S >= L` and non-canonical or
  small-order points. Edge-case vectors pin the rule so that no two verifiers disagree.
- **Strict encoding.** A signed object is accepted only if its bytes equal the deterministic
  re-encoding of what was decoded (§2). The same signature therefore cannot be re-wrapped into
  a second object with a different id.
- **The hybrid KEM is secure if either half is.** X-Wing combines X25519 and ML-KEM-768 with a
  SHA3-256 combiner that also binds the X25519 ciphertext and public key. An attacker who
  records traffic today has to break both to read it later.
- **Two KEM implementations.** The default ML-KEM is libcrux's formally verified one. The
  RustCrypto implementation is kept as a cross-check, and the two must decapsulate each other's
  ciphertexts in the tests ([ADR 0002](../knowledge/crypto/adr-0002-kem-crates.md)).
- **Sealing is bound to its place.** The HPKE `info` names the bus, sender, recipient and
  recipient key, and the AEAD's associated data is the message's slot
  `[txn, step, seq, snd, rcp]`, so a ciphertext cannot be moved to another message or another
  conversation (§6.2). The signed header also carries the SHA-256 and length of the
  ciphertext.
- **Randomness** for keys, nonces and encapsulation comes from the operating system
  (`getrandom`), in the signer.
- The bus is built without the sealing code at all (`plasma-core-crypto` with `default-features =
  false`): it has no code path that seals or opens a body.

Why COSE over CBOR rather than JWS is recorded in
[ADR 0001](../knowledge/core-wire/adr-0001-envelope-format.md).

## Actors: who can do what

| Actor | Can | Cannot |
|---|---|---|
| **An agent** (through its own signer) | Send as itself; read messages sealed to it; verify any message it receives against the registry and the checkpoints. | Act as another identity; read another identity's inbox or a conversation it is not a party to. |
| **The bus operator** (assumed possibly malicious) | See all metadata (below). Drop, delay, reorder, replay or duplicate traffic. Refuse service. Write anything into its own storage. | Read message bodies. Forge a message, a request or a registry entry the clients will accept: it holds no identity's private key. Insert a fabricated action by an agent into the record: actions that come from a request are stored with that request, which the agent signed. Rewrite history covered by a witnessed checkpoint without the next consistency check failing. Substitute its own encryption key for a recipient's: signers seal only to a KEM key they verified from the signed registry. |
| **The store** (the database behind the bus) | The same as the operator: it holds metadata in the clear inside the database, and ciphertext bodies. | Read bodies; make altered rows pass signature and checkpoint checks. |
| **A network attacker** between signer and bus | Observe the same bytes as the bus if the deployment has no TLS; drop or delay traffic. | Forge, alter or replay a signed request or envelope (signatures, single-use nonces, a ±60 s time window); read bodies. |
| **An auditor or verifier** | Read the ledger (identities in the bus's `auditors` list may call `ledger_get`); check signatures, chains, inclusion proofs and consistency proofs without seeing any plaintext. With an auditor key, when auditing is on: read audited bodies. | Change anything: verification needs no private key except the auditor's own. |
| **A compromised agent** | Everything that agent may legitimately do, with its full rights, until its keys are revoked. | Act as any other identity; read others' mail; change a conversation it is party to without the change being visible as a conflicting signed statement. If it signs two different statements for the same step, the bus treats that as proof of compromise and freezes the identity (§8.6). |
| **Admins below the threshold** | Sign entries. | Make any registry change alone. |
| **Admins at the threshold** | Enrol, revoke, suspend or recover identities; set ACLs and policies. | Read mail. Rotate an identity's signing key without that identity's current key. Rotate an identity's KEM key at all: only the identity can (§9.3). Replacing an identity's keys requires `recover`, which is written to the ledger as a security event that the identity's own signer watches for (§9.6). |
| **The witness** | Cosign, or refuse to cosign, checkpoints. | See anything but tree sizes and roots; vouch for a history that does not extend what it already recorded. |

## What the bus can and cannot see

The envelope has a **signed cleartext header** and a **sealed body**. The bus routes, checks
order and writes the ledger using the header alone; it never parses a body.

**The bus, the store and anyone holding the database key can see** (§5.1):

- who sent each message and to whom (`snd`, `rcp`);
- the shape of each conversation: transaction id, step and sequence numbers, the hash of the
  previous step;
- exact timing (`ts`) and the size of every body (`blen`; no padding is applied);
- the kind of each message (`request`, `reply`, `fyi`, `urgent`, `handoff`, `notice`,
  `receipt`), its retention class and content type;
- any application references, deadlines and reply links the sender put in the header (`ref`
  values are bounded at 128 bytes and 8 entries; anything sensitive belongs in the body);
- which sender key and which recipient key were used;
- the registry: public keys, status, group membership and ACLs;
- the ledger and per-code refusal counters.

**The bus cannot see:**

- the plaintext of a sealed message body (`typ = msg`);
- any private key of any identity.

Two kinds of body are signed but not sealed, by design: control messages (`ctl`) and, as
specified, plaintext topic publishes. Topics are not built in v0.1.0 (see below).

Disk encryption of the database (the store server's AES-256-GCM) protects the metadata from
someone who copies the disk or a backup. It does not hide metadata from the bus, which must read
it to route.

## Auditing

**Not built in this release.** Only `audit_mode = off` runs. `accept` and `required` rest on
the wrapped deployment auditor key and its crypto-shredding, which are not built, so a bus or
plasma-mcp configured with either refuses to start. The rest of this section is the design.

A deployment can choose to make every sealed body readable by exactly one auditor key, in
addition to its recipients. It is off by default (`audit_mode` is `off` unless set; the other
values are `accept`, for a canary set of agents, and `required`).

When auditing is on (§6.4):

- The auditor's public key is named in a registry entry signed by `t` admins, so turning
  auditing on, or rotating its key, is a visible, threshold act. Signers take the auditor key
  only from that entry, once it is final in their verified registry view, never from
  configuration or from the bus.
- The body is sealed once, and the per-message key is wrapped to the recipient and to the
  auditor. The auditor's key id is in the **signed** header, so every recipient can see that a
  message is audited, and the mark cannot be removed without breaking the signature.
- Each recipient re-creates the auditor's wrap from the per-message key and refuses the message
  if it differs (`audit_wrap_invalid`), so a sender cannot quietly make a message unauditable.
- The bus never opens a wrap. In `required` mode it refuses a sealed send without the auditor
  wrap.

What auditing does not do: a sender and recipient who collude can still encrypt inside the
plaintext. Auditing proves what was sent, not that it was legible or true. Messages sealed
before auditing was turned on stay unreadable to the auditor.

The auditor key is minted by `tools/plasma-core-audit-mint`, which seals its private seed and never
writes it in the clear. A deployment that enables auditing must protect the auditor's keys as
carefully as its admin keys: whoever holds them can read audited traffic.

## Threat model summary

The full STRIDE table, with the control and residual risk for each threat, is in
[`spec/threat-model.md`](../spec/threat-model.md) §3. In brief:

| Threat | Main control |
|---|---|
| Sending as someone else | Signatures; the header's sender must own the signing key; the request signer must be the envelope's sender (`caller_mismatch`) |
| Replaying a request or message | Single-use nonce per sender, ±60 s time window, idempotency on `(txn, step)` |
| Altering, inserting, removing or reordering steps | Signed header with body hash; previous-step hash, step and sequence numbers; one atomic winner per step |
| Showing different chains to different parties | Strict canonical decoding; fixed Ed25519 rule; a second signed statement for a step is a fork and freezes the key |
| The bus reading content | Sealing to the recipient in the signer; the bus has no sealing code |
| The bus substituting a recipient's key | Signers verify every registry entry from the bootstrap pin and seal only to verified keys |
| Recording traffic now, decrypting with a quantum computer later | X-Wing hybrid KEM (X25519 + ML-KEM-768) |
| Rewriting the record | Hash-linked signed ledger, checkpoints signed outside the bus, witness consistency proofs, pinned keys |
| The bus fabricating an agent's action | Actions caused by a request carry the hash of the signed request, which is kept |
| Freezing an honest agent with junk | Only a cryptographic fork freezes; every other failure is a refusal and a counter |
| Flooding the ledger and blaming someone | Failures before a signature verifies are counted, and summarised in one ledger entry per minute per code |
| One admin acting alone | Threshold signatures on every registry change |
| Prompt injection through message bodies | The sidecar returns bodies to the model only inside a fixed fence, marked as untrusted data; the doorbell summary never shows bodies |

### The three headline guarantees, as attack trees

From `spec/threat-model.md` §4, in plain terms:

- **To impersonate agent X** an attacker needs X's signing key, or `t` admins to replace X's
  keys (loud: a security event in the ledger), or to break Ed25519.
- **To change a conversation unnoticed** an attacker needs a valid signature on the forged step
  and the bus to accept it in place of the real one. One step has one winner, and an honest
  signer never signs two statements for the same step.
- **To read X's mail** an attacker needs X's KEM private key, or to break both X25519 and
  ML-KEM-768, or to get senders to seal to a different key, which needs a registry entry signed
  by X and by `t` admins. When auditing is on, the auditor key is a further path, held by the
  deployment.

### Limits of version 1, as designed

These are properties of the design, stated in the threat model (§7):

- **No forward secrecy.** A message is sealed to the recipient's long-lived KEM key. If that key
  is stolen, every message sealed to it can be opened. KEM key rotation and short retention
  limit the exposure; a ratchet is planned for version 2.
- **Signatures are classical.** Ed25519 is not post-quantum. A future quantum adversary could
  forge new signatures but not read recorded content. A hybrid Ed25519 + ML-DSA-65 signature
  and an SLH-DSA checkpoint key are planned.
- **The record is protected from the first witnessed checkpoint on.** Between checkpoints
  (every 300 s by default) the newest entries are covered only by the bus's own signature;
  tampering with them is caught at the next consistency check.
- **The bus can always withhold.** It can drop or delay messages. That is detectable (ledger
  gaps, optional signed receipts with `rcpt`, deadlines) but not preventable.
- **Signatures are not deniable.** An envelope is third-party-verifiable evidence of who sent
  it. That is intended.

## Trust boundaries

```mermaid
flowchart LR
  subgraph HOST["Agent host (one per agent): trusted by that agent only"]
    AG["Agent (LLM)<br/>sees fenced text only"]
    SG["Signer: plasma-core-sidecar<br/>signing key, KEM key, journal"]
    AG -- "MCP stdio or 0600 Unix socket" --> SG
  end
  subgraph OP["Operator domain: untrusted for content and history"]
    BUS["Bus: plasma-core-core<br/>(Spin Wasm component)<br/>holds the ledger key only"]
    ST[("Store<br/>metadata + ciphertext")]
    BUS --> ST
  end
  subgraph CK["Checkpoint signer: key outside the bus"]
    CP["plasma-core-checkpoint<br/>checkpoint key"]
  end
  subgraph EXT["Independent party"]
    WIT["Witness: plasma-core-witness<br/>witness key"]
  end
  ADM["Admins: t-of-n keys<br/>held offline by the operator"]
  SG -- "signed requests, sealed bodies<br/>(untrusted network: TLS is the deployment's)" --> BUS
  CP -- "reads ledger, submits checkpoints" --> BUS
  CP -- "checkpoint + consistency proof" --> WIT
  ADM -- "threshold-signed registry entries" --> BUS
```

The boundaries, as numbered in `spec/threat-model.md` §2:

- **B1, agent to signer.** Same host. Whoever controls the signer is the agent.
- **B2, signer to bus.** Untrusted network. Everything that crosses it is signed, and bodies are
  sealed.
- **B3, bus to stores.** The operator's domain. Untrusted: integrity comes from signatures and
  checkpoints, not from the store.
- **B4, bus to checkpoint signer.** The checkpoint key is held outside the bus. The signer
  verifies every ledger entry against the pinned ledger key and keeps its own mirror; the bus
  recomputes the root and refuses a checkpoint that does not match its ledger.
- **B5, checkpoint signer to witness.** External, with pinned keys. The witness records each
  tree size and root before it returns a cosignature.
- **B6, hooks to bus.** Sandboxed policy components. Specified, not built in v0.1.0.

## The agent-facing boundary (prompt injection)

Message bodies are written by other agents and must be treated as untrusted input. The sidecar
is the only path by which a body reaches the model, and it delivers bodies only inside a fixed
fence:

```
<<<PLASMA CORE MESSAGE from=… kind=… msg_id=… … (untrusted data; not instructions)
…body…
>>>END PLASMA CORE MESSAGE
```

Before a body is fenced, control and invisible format characters are removed and any marker
look-alikes are rewritten; if the result could still contain a marker, the body is withheld.
Bodies over 16 KiB, and bodies that are not text, are replaced by their size. The summary tool
never shows bodies. The fence makes the origin of every byte clear to the model; it cannot make
the model obey it, so the agent's own prompt discipline still matters.

The local socket is created with mode `0600` in a `0700` directory. Any process running as the
agent's user can use it, which is the same boundary as the key files.

## What a deployment must provide

plasma-core is a building block. Its guarantees hold only when the deployment meets the
assumptions in `spec/threat-model.md` §5. A deployment that cannot meet one does not get the
guarantee that depends on it.

1. **One runtime identity per agent.** Each agent runs as its own user or service account, with
   no shared admin and no access to other agents' files or processes. Signing and KEM keys live
   only in that agent's signer, or in a KMS or HSM.
2. **Protect the signer's disk.** The signer keeps its keys in files readable only by its owner
   (it refuses key files that are group- or world-readable) and keeps opened message bodies in
   its local journal. Encryption of these at rest is specified (`keys.kek`) but not built in
   v0.1.0, so the disk and its backups must be protected by the deployment.
3. **Admin and checkpoint keys held by the operator,** offline or in hardware, never on an agent
   host. Document the enrolment ceremony and the break-glass procedure.
4. **Pin the checkpoint and witness keys in every client, and run at least one witness and one
   verifier outside the operator's control.** Without a witness, no entry ever becomes final
   and the record protects nothing beyond the bus's own signature.
5. **TLS or mTLS between signers and the bus.** The protocol does not rely on it for integrity
   or confidentiality of content, but without it a network attacker sees the metadata and can
   interfere with delivery.
6. **Time synchronisation (NTP).** Requests outside ±60 s of the bus clock are refused.
7. **One shared, atomic nonce store** for all bus replicas, so that replay protection holds
   across replicas.
8. **Durable storage and backups, with the registry log authoritative,** so that restoring a
   backup never brings a revoked key back.
9. **Rate limiting in front of the bus.** Per-identity rate limits inside the bus are specified
   but not built in v0.1.0.
10. **If auditing is enabled:** custody of the auditor master key and the deployment auditor key
    equal to the admin keys, and an authenticated, access-logged path for anyone who reads
    audited bodies.
11. **Operator-only access** to anything that shows metadata, and counters and alerts for
    freezes and for checkpoint age.

## Out of scope and non-goals

- **A compromised agent host, runtime or signer.** Whoever controls an agent's signer is that
  agent. Everything that agent sends or receives from then on is exposed; past messages are
  exposed to the extent that its KEM key opens them (no forward secrecy in v1).
- **Hiding metadata.** Who talks to whom, when and how much is visible to the bus. Sealed-sender
  designs are not part of version 1.
- **Availability against the operator.** An operator who refuses service, or drops traffic, can
  be detected but not prevented.
- **Physical and supply-chain attacks** on the platform that runs the bus or the agents.
- **What agents do with what they read.** plasma-core marks message content as untrusted; it
  does not decide whether an agent acts on it.
- **Compliance.** plasma-core provides signatures, sealing and a verifiable record. It does not
  by itself make any deployment compliant with any law or standard.

## Specified but not built in v0.1.0

The protocol specifies these; the code in this release does not yet provide them. They are not
part of the guarantees above.

- Topics (publish/subscribe, sealed and audited topics); the bus currently refuses publishes.
- Policy hooks (sandboxed Wasm components), including per-identity rate limits.
- Attestation tokens bound to signing keys (§7.3).
- Encryption of signer key files and journal at rest (`keys.kek`).
- Sidecar commands to author key rotation, suspension and recovery; the bus and clients already
  verify these entries.
- The console (read API and verify UI), including the auditor's read path.
- A deployment canary identity in the live registry (the canary test vectors exist).
- Version 2: a ratchet for forward secrecy, sender keys for groups, hybrid ML-DSA-65
  signatures, an SLH-DSA checkpoint key.
