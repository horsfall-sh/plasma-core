# Deploying the encrypted store (spec only — nothing here is applied by plasma-core)

What a deployment must provide for a bus whose database is encrypted at rest, and the one thing
it must **not** do. Design and evidence: `docs/design/storage-libsql.md`. A worked multi-node layout is in
`docs/examples/reference-deployment/`; a site's own manifests belong in its own repository.

## 1. There is no `libsql-server` (sqld) manifest here, on purpose

The operator's rule is a 256-bit AEAD at rest. `sqld` encrypts with `Cipher::Aes256Cbc` and
offers nothing else — CBC with no HMAC, so a tampered page decrypts to plaintext instead of an
error (`docs/design/storage-libsql.md` §2.1, measured before release). A
manifest for it would be a manifest for the thing we were told not to run, so there isn't one.
Its namespace metastore also stays plaintext, and its log does not say whether the key took
effect.

What a deployment runs instead: the engine plasma-core's encrypted backend uses
(`store/plasma-core-store-turso`, Turso 0.8.3, `aes256gcm`). For a Spin component under SpinKube that
means a small store server of our own in front of it, because Spin's `type = "libsql"` can only
talk to an HTTP(S) hrana endpoint and the host under `executor: containerd-shim-spin` is not ours
to change (§7 of the design note). The reference deployment
([`docs/examples/reference-deployment/`](../../docs/examples/reference-deployment/README.md)) runs it that way.

## 2. The database key

| | |
|---|---|
| what | 32 bytes, hex, one per bus database — never shared between buses, namespaces or environments |
| where | a `Secret`, mounted as a file, mode 0400 or 0600, readable only by the workload that opens the database |
| not | not in `spin.toml`, not in a Spin runtime-config file, not in a manifest, not an env var written into a manifest, not in a log line, not in this repository |
| loaded by | `DbKey::from_file` (refuses a group- or world-readable file) or `DbKey::from_env` |
| rotation | offline copy under the new key, verified against the ledger's Merkle head and checkpoint note before the swap; the old file and key are kept until a full retention window has passed (design note §5) |
| backups | hold ciphertext. The key belongs in the restore runbook, or the backup is landfill |

## 3. Storage

* One writer per database: a single replica, and a volume that cannot be mounted twice. The
  engine's multi-process WAL is experimental; we do not rely on it.
* A persistent volume that your backup system covers, because the ledger is the audit
  record. Verify restores by restoring, with the key to hand.
* Resource requests *and* limits on the workload. A store that is OOM-killed mid-transaction is
  safe (the transaction rolls back) but unavailable, and the bus answers `store_unavailable`,
  which clients retry — so limits that are too tight turn into a slow bus, not a corrupt one.

## 4. Access

* One credential per bus identity on any store server — one JWT per identity, never a shared
  token. A shared token makes the store's audit trail useless and the blast radius the
  whole bus.
* The store listens inside the namespace only. Default-deny network policy, with the bus as the
  only client.

## 5. What the bus does if the store is wrong

Fail closed, in this order:

1. A plaintext database file → refused by its magic bytes, with a message that says so, and the
   file is left exactly as it was.
2. A wrong key, or the wrong cipher for the file → an error on open; never an empty database and
   never a fresh one beside it.
3. A file that is not a database → refused, never overwritten.
4. A tampered page → an error from the AEAD tag, not wrong data.
5. A wiped database → the nonce epoch becomes the time of the loss (§7.2), so every nonce minted
   before the wipe is refused rather than quietly replayable.

Each of those is a test in `store/plasma-core-store-turso/tests/encryption.rs`; a deployment that
cannot reproduce them is not running what we think it is.

## 6. Running the store server (what a StatefulSet needs)

The server is `plasma-core-store-server` (`store/plasma-core-store-server`; design and refusal list in
`docs/design/store-server-l1.md`). It serves one database to one bus over the hrana subset Spin's
provider uses, and it is configured by environment only — every value that matters is a path to a
mounted Secret or a name, and a flag in a manifest is a value in a manifest.

| variable | value |
|---|---|
| `PLASMA_CORE_STORE_DB` | the database file, on a persistent volume your backups cover |
| `PLASMA_CORE_STORE_KEY_FILE` | the 64-hex database key, mounted from a Secret at 0400/0600. Refused if group- or world-readable |
| `PLASMA_CORE_STORE_IDENTITIES` | one `identity <64 hex Ed25519 public key>` line per bus identity. Public keys, so a ConfigMap is fine |
| `PLASMA_CORE_STORE_DATABASE` | this database's name. It is the first part of the audience a token must name — `<database>@<instance>/<epoch>`, the rest read from the file itself — so a token minted for another bus, or for another copy of this one, is refused |
| `PLASMA_CORE_STORE_LISTEN` | `0.0.0.0:8080` in a pod; the NetworkPolicy is what keeps it private |
| `PLASMA_CORE_STORE_CIPHER` | `aes256gcm` (default) or `aegis256`. Any other value refuses to start |
| `PLASMA_CORE_STORE_MAX_STREAMS` | optional; the bound on concurrently open transactions (default 64) |

* **Probes**: `GET /health` returns `200 ok`, needs no token, touches no database and says nothing
  else. Use it for both readiness and liveness.
* **The bus's side**: Spin's `runtimeConfig` gets `type = "libsql"`, `url = "http://<service>:8080"`
  and `token` from a Secret — one token per bus identity, minted by whoever holds the issuer key
  (`cargo run -p plasma-core-store-server --example mint-token -- --key-file <key> --identity bus
  --audience <aud> --caps bus` shows the shape; it is an example, not an issuer). The audience is
  copied from the store's startup line, so the token is minted after the store's first start, and
  the host holding the signing key never needs the database key.
* **One writer, still**: the server holds the only connections to the database, and the engine's
  write lock is queued rather than stolen — a second writer waits `BUSY_TIMEOUT` and is then told
  `SQLITE_BUSY`, which the bus retries. A second *replica* would be a second writer on the same
  file, so the StatefulSet stays at one.
* **Transport**: plain HTTP inside the namespace for the POC, behind a default-deny NetworkPolicy,
  with the JWT as the credential. TLS (a cert-manager certificate, `https://` in the runtime config,
  no code change) is the first step beyond that, and is written down rather than implied
  (`docs/design/store-server-l1.md` §8).
* **What it logs**: one line per request — identity, route, status, body size, duration. Never an
  argument (those carry channel names, message ids and sealed bodies) and never a token.
