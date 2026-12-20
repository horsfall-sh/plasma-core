# Storage: libSQL, sqld and the Turso engine — encryption at rest and atomicity

Status: design + first implementation, 2026-11-10. Step L0 of the storage
plan. Protocol references are to `spec/protocol.md` draft 2.

Every claim below was checked against the source of the versions we would pin, or measured in
a test environment. The probes and their recorded outputs were kept with the project's pre-release history
and are not part of this repository; the findings that matter are quoted inline below.

---

## 1. The short answer

| question | answer |
|---|---|
| Can we have a libSQL-family storage backend encrypted at rest with a 256-bit AEAD? | **Yes, on one path**: a local database on the **Turso engine** with `aes256gcm`. Shipped here as `store/plasma-core-store-turso`, which passes the full store conformance harness. |
| Does the C libSQL fork or its server (`sqld`) offer a 256-bit AEAD? | **No.** `libsql_sys::Cipher` has exactly one variant, `Aes256Cbc` — CBC with no HMAC — and `sqld` hardcodes it. Not authenticated, so it is out under the operator's rule. |
| Can Spin's `sqlite_database type = "libsql"` path get a 256-bit AEAD at rest? | **Not as it stands.** It can only point at an HTTP(S) hrana endpoint, and the only self-hostable hrana server is `sqld`. The smallest change is a small hrana-subset server of our own over this backend — §7. |
| Is the current Spin-hosted store atomic, and would it stay atomic on remote libSQL? | Today: yes, a real SQLite write transaction per request. On remote libSQL: also yes — a transaction does span separate `execute` calls — but a *stolen* one: a second writer takes the write lock after 5 s and the holder's transaction is discarded. Never partially committed; frequently refused under contention. §3. |

Decision: **the encrypted path is the Turso engine with AES-256-GCM, local file, one key per bus
database.** No backend is shipped for `sqld`, because it cannot meet the cipher rule, and nothing
in this crate can open an unencrypted database.

---

## 2. What each engine can actually do at rest

### 2.1 The C libSQL fork and `sqld` — AES-256-CBC only

`libsql-sys/src/connection.rs` (main, 2026-11):

```rust
#[derive(Clone, Debug, Default)]
pub enum Cipher {
    // AES 256 Bit CBC - No HMAC (wxSQLite3)
    #[default]
    Aes256Cbc,
}
```

One variant; `FromStr` accepts the single string `"aes256cbc"`. `libsql-server/src/main.rs`
builds its `EncryptionConfig` with `cipher: Cipher::Aes256Cbc` and no way to choose. The
underlying codec is wxSQLite3's inside the bundled SQLite3MultipleCiphers, whose other ciphers
(ChaCha20-Poly1305, Ascon-128, SQLCipher, RC4) are not reachable through the Rust API at all.

Measured (probe record `sqld-canary`, sqld 0.24.32 release binary):

* With `SQLD_ENCRYPTION_KEY` set, the database pages **are** encrypted: `dbs/default/data`,
  `data-wal` and `wallog` show no canary and no SQLite magic. The unencrypted control leaks the
  message body, the channel name and the table name in its WAL. So the released binary does have
  the `encryption` cargo feature compiled in, even though it is not a default feature.
* Two things that matter even if the cipher were acceptable: the namespace **metastore stays
  plaintext** (`metastore/data` is a normal SQLite file), and the server's log says nothing about
  whether encryption is on — there is no way to tell from the outside that the key took effect.

Verdict: unauthenticated CBC, so a tampered page decrypts to attacker-influenced plaintext
rather than an error. Out, per the operator's rule, and not a close call.

### 2.2 The Turso engine — AES-256-GCM and AEGIS, and this is the one we use

`core/storage/encryption.rs` in `tursodatabase/turso`:

```rust
pub enum CipherMode { None, Aes128Gcm, Aes256Gcm, Aegis256, Aegis128L, Aegis128X2,
                      Aegis128X4, Aegis256X2, Aegis256X4 }
```

* **Cipher: `aes256gcm`.** 32-byte key. Page-level AEAD: every page is encrypted on its own with
  a **freshly generated random 96-bit nonce** (`generate_secure_nonce`, `aead::OsRng`) and a
  128-bit tag, both stored in that page's reserved bytes — 12 + 16 = **28 reserved bytes per
  page** for AES-GCM (AEGIS-256 reserves 48: a 32-byte nonce and the same 16-byte tag).
* **Page 1** keeps the first 100 bytes (the SQLite header) in the clear because the connection
  needs them before the encryption context exists, and uses them as **associated data**, so the
  cleartext header is still covered against tampering. Its magic becomes
  `"Turso"` + version byte + cipher id + 9 unused bytes instead of `"SQLite format 3\0"`, which
  is what makes "is this file encrypted?" answerable from the first 5 bytes.
* **Every other page is authenticated with *empty* associated data.** Read in
  `turso_core-0.8.3/storage/encryption.rs`: `encrypt_page` calls `encrypt_raw(payload)`, and
  `encrypt_raw` sets `const AD: &[u8] = b""`. Only `encrypt_page_1` passes the 100-byte header as
  AD. Nothing binds a page's ciphertext to **which** page it is or to **when** it was written, so
  page rollback (restore an old page), page swap (copy page *n* over page *m*) and truncation all
  authenticate correctly — the AEAD tag is valid, because it was valid for those bytes. A
  whole-file rollback authenticates too, since page 1's cleartext header travels with it. This is
  an engine property at 0.8.3, not a bug we introduced and not one we patch:
  R-STORE-L1 S6 (review record, not published) confirms it from the source, a
  characterization test pins the engine's acceptance so an upgrade that changes it is visible, and
  the compensating control is the ledger's hash chain plus the signed checkpoint — with M5's
  freeze record pinning the ledger head hash, so a rolled-back copy fails at resume instead of
  serving quietly (D53). **Confidentiality is unaffected; integrity against an attacker who can
  write the volume is bounded by the ledger, not by the page AEAD.**
* **Engine version: `turso` / `turso_core` 0.8.3** (released 2026-10-12, MIT). Encryption is in
  the crate's default (`baseline`) feature set but is gated at run time behind
  `experimental_encryption(true)`: the engine calls it experimental, and we must treat it as
  young code (§8).
* `aes128gcm` is refused by our `Cipher` type and by the engine for a 32-byte key
  (`Invalid key size for Aes128Gcm: expected 16 bytes, got 32`). `aes256cbc` and
  `chacha20poly1305` are not cipher names the engine knows (probe record `turso-encryption` §7).

**Why `aes256gcm` is the default here and `aegis256` is an option, not the default.** The
operator set AES-256-GCM as the default and allowed AEGIS-256 with a reason. The reason worth
recording is the nonce: GCM's 96-bit random per-page nonce has a birthday bound, and nonce reuse
under one key is catastrophic for GCM (it leaks the authentication key, not just one page). With
N page writes under one key the collision probability is about N²/2⁹⁷ — ~10⁻¹⁰ at 2³² page
writes, ~10⁻⁵ at 2⁴⁰. A bus database that is rewritten hard for years is nearer the second number
than the first, and AEGIS-256's 256-bit nonce removes the question entirely (and is faster).
That is a reason to *offer* AEGIS-256 — `Cipher::Aegis256`, which passes the same conformance
harness — not yet a reason to override the operator's default, since AES-256-GCM is the
standardised, FIPS-approved construction and AEGIS is a CFRG draft. **Revisit if a deployment's
rekey interval cannot keep page writes under ~2³² per key.**

### 2.2a What the engine writes *outside* the encrypted file

The database, its WAL and its `-shm` are encrypted. Two other paths are not, and both are the
engine's, not ours (R-STORE-L1 S4, D51):

* **A temp database** — what `CREATE TEMP TABLE` and the temp schema use. `make_temp_database_opts()`
  in `turso_core` 0.8.3 carries **no encryption options at all**, so a temp database is a plain
  file. With `temp_store` at its compile-time default (`FILE`) it is created under
  `TURSO_TMPDIR` / `SQLITE_TMPDIR` / the system temp directory as `tursodb-temp.db`.
* **Sorter spill chunks** — what a large `ORDER BY`, `GROUP BY` or index build writes when it
  exceeds its memory budget. These honour the same `temp_store`, but they are created by
  `TempFile::new`, which calls `tempfile::tempdir()` directly and therefore **ignores
  `TURSO_TMPDIR` and `SQLITE_TMPDIR`** — only `TMPDIR` moves them.

So the environment alone cannot guarantee where plaintext lands. The rule is therefore in the
code: **`PRAGMA temp_store = MEMORY` on every connection** (both `open_database` and `connect`),
which routes both paths through `MemoryIO` and writes no file at all. The deployment also mounts
`/tmp` as `emptyDir: {medium: Memory}` and mounts it into the canary, so that a missed pragma
cannot put plaintext on a node's disk and the canary can see the one place it would appear
(review items D1 and D5). Ten `WIRE` statements carry an `ORDER BY`; most order by a primary-key
prefix, so the engine walks an index rather than sorting, and none of them sorts enough rows to
spill at today's data volume. That last clause is a fact about volume, not about code — exactly
the kind of fact that stops being true without anyone editing a file, which is why the pragma is
unconditional rather than reasoned about per statement.

### 2.3 The Spin runtime-config path

`crates/sqlite/src/lib.rs` (Spin 4.2.6) takes exactly `url` and `token` for
`type = "libsql"`, with `deny_unknown_fields`, and rejects any URL that is not `http(s)://`.
There is no key, no cipher and no path option: at-rest encryption on this path is entirely the
server's business. The only self-hostable server speaking that protocol is `sqld` (§2.1). The
Turso repository ships no hrana server — it has a sync server for embedded replicas, an MCP
server and a Postgres wire frontend, none of which Spin's sqlite factor speaks — and Turso Cloud
is an external service, which the in-house rule forbids.

So: **this path cannot do 256-bit AEAD at rest today.** §7 has the smallest change that fixes it.

---

## 3. Atomicity: how the Spin-hosted store gets it, and what remote libSQL does to it

This was the original risk in the operator's ask, and it is worth keeping even though the cipher
rule rules out `sqld`: the same questions return for any remote store.

### 3.1 Today, in-process (what `deploy/single-box` runs)

`spin-sqlite-inproc`'s `InProcConnection` holds one `rusqlite::Connection` in a `OnceLock`, and
Spin's `ConnectionCreator` for `type = "spin"` builds **a new `InProcConnection` per guest
`open()`** ("The connection should be a new connection, not a reused one" — the trait's own
contract). Our component opens `default` once per request, so each request gets its own SQLite
connection to the file, and `BEGIN IMMEDIATE` … `COMMIT` is a genuine SQLite write transaction
serialised against every other connection by the file lock. The comment at the top of
`core/plasma-core-core/src/spin_store.rs` was right, and now it is checked rather than assumed.

### 3.2 Over a remote libSQL connection

Measured with the libSQL client Spin pins (probe record `libsql-remote-atomicity`) and at the
protocol level (probe record `hrana-transactions`):

1. **A transaction does span separate `execute` calls.** `BEGIN IMMEDIATE`, `INSERT`, `COMMIT`
   as three calls on one `libsql::Connection` committed the row. The transaction lives in the
   hrana *stream*, which the client carries from request to request with a baton; Spin's
   provider creates one `LazyLibSqlConnection` per guest `open()` and then one `libsql::Connection`
   inside it, so one request = one stream. Statements sent **without** the baton land in a
   different stream and autocommit, bypassing the open transaction entirely — a trap for any
   future pooling.
2. **An abandoned transaction rolls back.** Dropping the connection after `BEGIN IMMEDIATE` +
   `INSERT` left the row absent.
3. **But the write lock is stealable.** A second writer that wanted the lock waited **exactly
   5.00 s** and then committed its own write, and the holder's next statement (or its `COMMIT`)
   failed with `TRANSACTION_TIMEOUT`; everything it had written was discarded. Two connections
   could both be inside `BEGIN IMMEDIATE` at once — `IMMEDIATE` is not the SQLite lock you think
   you took.
4. **After that failure the connection is in autocommit**, and says so only indirectly:
   `COMMIT` answers `cannot commit - no transaction is active`. Any store code that logs an
   error inside a transaction and carries on would commit the rest of its writes one at a time.
   Our three backends all abort the whole operation on the first error and roll back explicitly
   (`bail!`), which is now a rule with a reason, not a style.
5. **Multi-statement strings do not work and do not say so.** Raw hrana refuses
   `BEGIN IMMEDIATE; INSERT …; COMMIT` with `SQL_MANY_STATEMENTS`; the libSQL *client* returned
   `ok(0)` for the same string and the row never landed — a silent no-op. And Spin's guest
   interface (`spin:sqlite@3.1.0`) exposes only single-statement `execute`: no batch, no
   transaction resource. So "batch the transaction into one atomic round trip" is not available
   from inside a component.
6. **Streams expire.** An idle connection failed with `STREAM_EXPIRED`; a fresh one worked. Fine
   for one-connection-per-request, fatal for a cached handle.

**What that means for the protocol.** Nothing has to change. Operations are never partially
committed, which is what §8.2 needs; a stolen transaction surfaces as an error, which the bus
reports as `store_unavailable`, which the client already retries (`RETRY_CODES` in
`sdk/plasma-core-client/src/signer.rs`); the CAS appends (`LedgerStore::append`,
`RegistryStore::append_entry`) and `record_step`'s guards re-check on the retry. The costs are
liveness under write contention and 4–8 round trips per operation — both deployment properties,
recorded in §8, not protocol problems.

---

## 4. The backend we built: `store/plasma-core-store-turso`

* `TursoStores::open(path, cipher, &DbKey, now)` — the only constructor. It is impossible to
  open or create an unencrypted database with this crate: there is no parameter for it.
* Schema and statements are `plasma_core_store::sql::SCHEMA` and the same SQL the
  Spin-hosted backend issues, so the two stay one schema (the rusqlite backend was removed by A-137). The one difference the engine forced:
  `PRAGMA journal_mode=WAL` answers with a row, so it goes through `query` rather than `execute`.
* Transactions are `BEGIN IMMEDIATE` with explicit `ROLLBACK` on every early return, because the
  engine is async and has no drop-time rollback (and because of §3.4).
* `Digest` for the harness's no-write checks hashes every row of every table the queue can write.

Conformance (`cargo test -p plasma-core-store-turso`, 12 tests, all passing):

| harness function | AES-256-GCM | AEGIS-256 |
|---|---|---|
| `conformance::queue` (enqueue, claim, lease expiry, ack/nack, dead-letter, stats, `record_step`, `txn_head`, `step_at`, nonces) | pass | pass |
| `conformance::registry` | pass | not run (one cipher is enough for the schema; the queue and ledger cover the engine) |
| `conformance::ledger` (CAS append, range, checkpoint) | pass | pass |
| `conformance::payload` | pass | — |
| `conformance::blob` | pass | — |
| `conformance::counter` (`ON CONFLICT … RETURNING`) | pass | — |
| `conformance::no_write_on_reject` (a rejected operation changes nothing) | pass | pass |

Encryption and fail-closed tests (`tests/encryption.rs`):

| test | what it pins |
|---|---|
| `the_files_on_disk_carry_no_plaintext_canary` | a message body, a channel name, blob bytes, a table name and the SQLite magic are absent from the database **and** its WAL; the file starts with `Turso` |
| `a_wrong_key_is_refused_and_never_opens_an_empty_database` | wrong key → `store_unavailable`; the right key still reads every row afterwards |
| `the_same_database_under_a_different_cipher_is_refused` | the cipher is part of the key material, not a hint |
| `a_plaintext_sqlite_database_is_refused_before_the_engine_touches_it` | a real plaintext database (made by the Turso engine with no cipher since A-137; by the rusqlite backend before) is refused by its magic bytes, with a message that says why, and is left untouched |
| `an_empty_or_missing_path_is_created_encrypted` | a missing or zero-length path is created encrypted; a file that is not a database is refused, never overwritten |
| `a_tampered_page_is_an_error_and_not_wrong_data` | one flipped bit → an error. This is what the AEAD tag is for, and it is the whole reason CBC was refused |
| `a_key_is_rejected_unless_it_is_thirty_two_bytes_of_hex` | 16-byte keys and non-hex are refused at the door |
| `a_key_file_must_be_private_and_a_key_never_prints_itself` | a group-readable key file is refused; `Debug` is `DbKey(<redacted>)`; a failed open's message contains no key material |
| `an_encrypted_database_is_not_readable_by_the_plain_sqlite_backend` | the file is not a SQLite database to anything else |
| `a_fresh_or_wiped_database_reports_the_nonce_epoch_as_the_time_of_the_loss` | §7.2: a wipe moves the epoch forward to the loss; reopening never moves it back |

Both guards were mutation-checked: disabling the plaintext pre-flight fails the plaintext test
(after the assertion itself was tightened — it had been passing on the directory name, which the
mutation found), and opening without `experimental_encryption` fails six tests.

---

## 5. Keys

* **One 32-byte key per bus database.** Never shared between buses, namespaces or environments.
* **Supplied at startup** from a file (`DbKey::from_file`, refused unless mode 0600) or an
  environment variable (`DbKey::from_env`). Hex, 64 characters; whitespace tolerated so a
  Kubernetes Secret's trailing newline is not a footgun.
* **Never** in `spin.toml`, a Spin runtime-config file, a Kubernetes manifest, a log line, an
  error message, a test fixture or this repository. `DbKey` zeroes itself on drop and prints
  `<redacted>`. **Correction (2026-11-11, R-STORE-L1 S3):** the hex it hands the engine is *not*
  zeroized, and as of this pass the code no longer suggests otherwise. The old `DbKey::hex()`
  returned a `Zeroizing<String>` and then `hexkey: key.hex().to_string()` copied out of it,
  leaving that copy in the heap until the allocator reused the page — a protection on paper only.
  The review verified this by execution. The fix keeps the copy and drops the pretence:
  `hexkey_for_engine()` returns the single `String` the engine's `EncryptionOpts` takes by value,
  and its doc comment says why that copy cannot be zeroized (the engine owns it, and nothing in
  this crate can reach it again). Shortening its life is M5 work on the engine's API, not a
  wrapper we can write here. Test keys are derived
  at run time from the test name, the clock and the pid (`tests/rig/mod.rs`) — there is no key in
  git, and `grep -r` for one should stay empty.
* **Rotation / rekey.** The engine has no `PRAGMA rekey`: rotation is an offline copy, and that
  is a property of the deployment, not of the protocol.
  1. Stop the writer (the bus; a store server, when §7 exists). Nothing else holds the file.
  2. Open the old database with the old key, create the new one under the new key, copy every
     table, `COMMIT`.
  3. Verify before swapping: the ledger's own Merkle head and checkpoint note must match across
     the copy (`plasma-core-checkpoint`), and `txn_head` for a sample of transactions must agree.
  4. Swap the files; keep the old one, still encrypted under the old key, until the new one has
     served a full retention window. Destroy the old key only then.
  5. Because message bodies are sealed to their recipients end-to-end (§6 of the protocol),
     rotation never touches payload confidentiality — it protects the metadata, the ledger bytes
     and the queue, which is exactly what is in the clear in those columns.
* **Compromise.** A leaked key means the metadata of every message in that database is readable
  (bodies stay sealed). The response is a rekey as above plus whatever the registry requires for
  the identities involved; there is no way to re-encrypt in place.

---

## 6. What is supported, and what is not

| | state |
|---|---|
| local encrypted database, one process, AES-256-GCM | **supported** (this crate) |
| AEGIS-256 instead | supported, opt-in, same harness |
| the sidecar's journal host, tests, any native tool | supported — the same `open` |
| remote `sqld`, encrypted | **not supported**: CBC only (§2.1). No backend is shipped |
| remote `sqld`, unencrypted | **not supported**: it would be a path that opens a plaintext bus |
| Spin's hosted SQLite (`type = "spin"`), encrypted | not possible: rusqlite's bundled SQLite has no cipher |
| Spin → remote hrana, encrypted | not yet — §7 |
| two processes on one encrypted file | not supported; multi-process WAL is experimental in the engine. One writer per database |
| embedded replica / sync | later. The engine has a sync server for replicas; nothing in the protocol needs it yet |
| `PRAGMA journal_mode` via `execute` | returns a row; use `query` |

---

## 7. The smallest change that gives the Spin path a 256-bit AEAD

Recommendation, for P1 and for the cluster administrator's review: **a small store server of our own that speaks
the hrana subset Spin uses, over `plasma-core-store-turso`.**

* Spin keeps `type = "libsql"`, `url` pointing at the server inside the namespace, `token` from a
  Secret. No Spin fork, and — this is the deciding constraint — no requirement to replace the
  host, which under SpinKube's `executor: containerd-shim-spin` we do not control.
* The surface is small, and **step L1 has now measured it rather than inferring it**: `POST /v3/cursor`
  for every statement, `POST /v3/pipeline` for a batch and for the stream's closing request, one
  engine connection per baton, plus `/health` for the pod probes. Five request types, one condition
  form, everything else refused. The capture, the refusal list, the SQL allowlist, the JWT rule and
  the test plan are in [store-server-l1.md](store-server-l1.md) — which also corrects this bullet's
  first draft, where I had written v2 and `execute`: the client sends neither.
* It fixes §3 as a side effect: we choose the lock behaviour (no 5-second theft), we can add a
  real batch call later, and the key stays in one process that nothing else talks to.
* Cost: a new binary and its tests; the hrana wire types; the key in one more place. Perhaps
  600 lines. It must be written to the same bar as the rest (vectors, conformance, fail closed).

Alternatives, and why not:

* **Fork Spin's libsql provider / build our own Spin host** — impossible in the cluster, where
  the host is the containerd shim.
* **Turso's Postgres frontend + Spin's outbound-pg factor** — a different wire protocol, a very
  new frontend, and our SQL is SQLite-flavoured (`INSERT OR IGNORE/REPLACE`, pragmas): a large
  rewrite of three backends for no gain in confidentiality.
* **Encrypt the volume instead** (LUKS, an encrypted StorageClass) — LUKS2's default is
  AES-XTS, not an AEAD, and it protects a stolen disk rather than a compromised node. It is a
  reasonable *additional* layer, never the one the operator asked for.
* **Application-level AES-256-GCM over values** — we already have the crypto, and it works on
  every path including Spin's in-process SQLite. But the columns that must stay queryable are
  exactly the metadata worth protecting (`channel`, `msg_id`, `txn`, `bh`, `hash`, `idx`), so it
  would seal bodies that are *already* sealed end-to-end and leave the index in the clear. Worth
  keeping in mind for a future "bus on an untrusted store" mode; not an answer here.

---

## 8. Deployment assumptions (threat-model §5, not protocol)

These are conditions of a deployment, recorded here per the operator's general-primitive rule.

1. **The key is a Secret readable only by the workload that opens the database**, mounted as a
   file at mode 0400/0600, one per bus database, never an environment variable in a manifest
  . The crate refuses a key file that is group- or world-readable.
2. **One writer per database.** A StatefulSet of 1, and a PVC that cannot be mounted twice.
3. **A PVC with the `bk-data` backup label**, because the ledger is the audit record; the backup
   holds ciphertext, so the key must be in the restore runbook or the backup is landfill.
4. **Per-identity credentials** on any store server (§7): one JWT per bus identity, never a
   shared token.
5. **The engine's encryption is marked experimental upstream** (`experimental_encryption`, and
   0.8.3 is a young release). Mitigations: the tamper test above, the ledger's own Merkle chain
   and signed checkpoints (M3) — which detect at-rest corruption independently of the engine —
   and backups that are verified by restoring, not by existing.
6. **Supply chain**: `turso` adds a large tree (the workspace is 409 crates with it) including
   SimSIMD, a C library we never call, which the binding's dependency on `turso_core` pulls in.
   `cargo deny check` (advisories, bans, licences, sources) and `cargo audit` pass, the page
   codec is RustCrypto's `aes-gcm` and the `aegis` crate (`pure-rust-crypto`, so no `ring` and no
   OpenSSL — both banned), the dependency licences are permissive and checked by `cargo deny`, and the MSRV check at 1.94 passes.
   A dependency this size on a young engine is the real cost of this decision; it is paid for by
   being the only path to an authenticated 256-bit cipher at rest.

---

## 9. Order of work

| step | state |
|---|---|
| L0a: verify the ciphers and the atomicity semantics against the real thing | done 2026-11-10 (pre-release probes, not shipped) |
| L0b: `store/plasma-core-store-turso`, conformance + at-rest + fail-closed tests, in `ci.sh` | done 2026-11-10 |
| L0c: this note and the knowledge note | done 2026-11-10 |
| P1: a cluster deployment, including the §7 store server | done; see `docs/examples/reference-deployment/` |
| later: the sidecar's journal host moves onto this backend where a journal must be encrypted | M4 step 6 territory |
| later: embedded replica / read replicas | not needed by the protocol yet |
