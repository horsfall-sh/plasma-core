# The store's three missing names: instance, key binding, capability

What this note answers: the four findings of the L1 store review
(the review record `r-store-l1.md` (not published), the security reviewer) that are **one
problem wearing four hats** —

| Finding | As the review states it |
|---|---|
| **S1** HIGH | The bearer token carries `sub`, `aud`, `exp` and nothing else. Any identity the store trusts can run **any** allowlisted statement over the **whole** database: read every `payload.body`, append forged `ledger` rows, rewrite `heads`, delete another channel's `queue` rows. |
| **S7** MED | Nothing binds a database file to the key that encrypts it, or to the volume it lives on. A wrong-but-valid key is not detected; a restored file is not recognised as the wrong lineage. |
| **S8** MED | There is no `SIGTERM` handler. `http::serve` loops on a `stop` flag nothing ever sets, so every shutdown is a `SIGKILL` with a live WAL and open transactions. |
| **B6** move blocker | `aud` is the **database name**, so a copy of the file carried to another cluster accepts the original's tokens. |

They are one problem because each is a missing *name*. The store cannot say **which instance it
is** (S7, B6), **which statements a caller may issue** (S1), or **when it has stopped** (S8). M5's
freeze-and-move needs all three before a procedure can be written, which is why they are designed
together here rather than fixed one at a time: `aud` cannot become instance-scoped without an
instance id, the instance id is worthless unless a mismatch refuses, and a refusal is only sound
if the previous process actually finished its WAL. Status: **accepted, unbuilt** at the time of
writing; the sections below are what the code must do, and §11 is how it is tested.

Decisions: [D42–D50](../decisions.md). Code: `store/plasma-core-store-server/`,
`store/plasma-core-store-turso/`.

## 0. The short answer

1. A database carries a random, immutable **instance id** in `meta.instance`, stamped once at
   create and *adopted* (never rewritten) on every later open.
2. It carries a **key fingerprint** in `meta.key_fp`. The server computes the fingerprint of the
   key it was given; a disagreement is a refusal to serve, not a warning.
3. A cleartext **manifest** beside the file repeats both, so a restore can identify a database
   *before* its key is in hand. It is unauthenticated, `meta` wins on disagreement, and a
   disagreement is a refusal.
4. `aud` becomes `<database>@<instance>/<epoch>`, computed after the database is open. A token
   minted for one instance is useless against another, and a move re-mints.
5. A token must carry a **`cap`** claim listing what it may do (`<table>:read`, `<table>:write`,
   `tx`, `schema`). No `cap` is a refusal. Capabilities are **derived from the parsed statement**
   the allowlist already matched, not from a hand-kept parallel table.
6. `SIGTERM`/`SIGINT` stops accepting, drains, rolls back open transactions, truncates the WAL and
   exits 0.

## 1. What the code does today (measured, not inferred)

- `main.rs` calls `Keys::load(path, &database_name)` **before** `Server::open`, so the audience is
  fixed from an environment variable (`PLASMA_CORE_STORE_DATABASE`) with no knowledge of the file.
- `auth.rs::verify` checks `alg`, the signature, `aud == self.audience`, `exp`, `nbf`, `iat` — and
  returns `Identity(sub)`. There is no authorisation step after it anywhere in the request path.
- `Server::run_stmt` calls `self.allow.check(&stmt.sql, stmt.args.len())` and nothing else. The
  allowlist is a property of the *server*, not of the caller: every identity shares it.
- `Allowlist::new()` is built from `templates::WIRE` **and** `SCHEMA.split(';')` — so the schema's
  `CREATE TABLE IF NOT EXISTS …` statements are on the wire allowlist too, because the Spin store
  applies them at open. Any trusted identity can therefore issue DDL (today harmless, because the
  only DDL accepted is the schema we ship, re-run idempotently).
- `open_database` seeds `meta.nonce_epoch` and nothing else about identity. `preflight()` reads the
  main file's magic only (`SQLITE_MAGIC` refused, `TURSO_MAGIC` accepted) and ignores the WAL.
- `http::serve(server, listener, stop)` is handed `Arc::new(AtomicBool::new(false))` by `main.rs`.
  Nothing in the binary ever sets it. There is no signal handler.

## 2. `meta.instance` — the instance id

A 16-byte value from the OS CSPRNG, stored as 32 lowercase hex characters in
`meta(key='instance')`.

- **Created** by `open_database` when the row is absent *and* the database was created by this
  call. Stamped inside the same transaction that applies the schema.
- **Adopted** when the row is present: read, held in `Config`, never written again. There is no
  code path that updates `meta.instance` — rewriting it is the operation that forks a lineage, and
  it belongs to a deliberate admin tool (M5), not to a server start.
- **Absent on a non-empty database** is a refusal: `instance missing from a database that already
  has a schema`. That is the "restored from before this change, or truncated by hand" case, and
  guessing is exactly what principle 5 forbids. The migration path is the one-shot adopt tool in
  §10, run by an operator, not an implicit stamp on first open.

The id is deliberately meaningless — not a hostname, not a PVC name, not the database name. It
identifies a *lineage of bytes*: this file and every honest copy of it. Anything meaningful would
be a second source of truth to drift.

## 3. `meta.key_fp` — the key binding (S7, move blocker B5)

```
key_fp = SHA-256( b"plasma-core-store-key-fp\0" || key_bytes )[..16]   // 32 hex characters
```

- `sha2` is already in the dependency tree (0.11.1). BLAKE3 is not in the offline registry, and
  adding a dependency for a fingerprint is not worth a flag day.
- The domain-separating prefix exists so this value can never collide with any other hash the
  project takes over key material.
- 128 bits of a preimage-resistant hash over a 256-bit key is a fingerprint, not an oracle: it
  confirms "the key I was handed is the key this file was built with" and tells an attacker who
  reads the file nothing he could not get by trying his candidate key against the ciphertext.
- Written by `open_database` at create, beside `meta.instance`, in the same transaction.
- On a later open: computed from the key in hand, compared against `meta.key_fp`, and a mismatch
  is `RefusedToServe { reason: "key fingerprint does not match this database" }` **before** any
  request is accepted.
- **Where this comparison is and is not reachable.** `meta` lives inside the encrypted database, so
  the ordinary wrong-key case never reaches it: the engine fails decrypting page 1 while opening
  the file, and the error is the engine's, not ours. The comparison earns its keep in the case the
  engine cannot see — a file **rekeyed** without rewriting `meta.key_fp`, or two databases whose
  key files were swapped between two servers that can open both. There the new key decrypts
  perfectly and only the fingerprint says the lineage and the key no longer belong together.
- The *cleartext manifest* is what turns the common case into a sentence an operator can act on:
  `key_hint` reads it after an engine open error and names the fingerprint in hand beside the one
  the manifest asks for, stating that the manifest is unauthenticated — a hint, not a verdict
  (§4). The authenticated check is `meta`'s; the legible one is the manifest's.

What it does **not** do: it does not bind the file to a *volume*. The review's suggestion of a PVC
label is adopted as a deployment check (see D-row for the deployment one-liners), not as a server
rule, because a server that refuses to start on a renamed volume is a server that cannot be
restored.

## 4. The manifest — identifying a database without its key

A cleartext file beside the database, `<db-path>.manifest.json`, written at create and never
rewritten:

```json
{"v":1,"instance":"<32 hex>","key_fp":"<32 hex>","cipher":"aes256gcm","database":"example","created":"2026-11-11T00:00:00Z","epoch":1}
```

It exists for exactly one job: a restore operator holding a PVC snapshot and a box of wrapped keys
must be able to answer "which key does this file want, and is this the lineage I think it is?"
without first decrypting anything. That job is a real one in M5 and B4 (the key travels out of
band), and `meta` cannot do it, because reading `meta` needs the key.

Rules, stated so that nobody mistakes it for a trust root:

- **It is not authenticated.** Anyone who can write the volume can write the manifest. It is a
  label on a box, not a seal.
- **`meta` wins.** If the manifest and `meta` disagree, the server refuses to serve and names both
  values. It does not "repair" the manifest: a disagreement means someone moved a file, swapped a
  key, or edited a label, and all three deserve a human.
- A **missing** manifest is a warning, not a refusal (a snapshot restore may legitimately drop
  it), and the server logs that it is proceeding without one.
- It carries **no key material and no token** — the fingerprint is not a key, and that is the only
  key-derived value in it.

## 5. `aud = <database>@<instance>/<epoch>` (B6), and the epoch the fence will use

The audience becomes a three-part name, computed **after** the database is open:

```
example@6b1f…c3/1
```

Consequences, all of them mechanical:

- `Keys::load(path)` loses its `audience` argument; the audience is held by `Server` and passed to
  `verify(token, now, audience)`. `main.rs` therefore opens the database **first** and loads keys
  second — the opposite of today's order.
- `Keys::from_pairs` loses it too, so `tests/rig/mod.rs`, `negatives.rs` and `wire.rs` must build
  the audience from the rig's instance. The rig gains a `fn audience(&self)`.
- `examples/mint_token.rs` takes the audience string rather than the database name (§7).
- The server **prints its audience at startup**, because an operator who cannot see the instance
  cannot mint a working token. The instance id is not a secret: it identifies a lineage and grants
  nothing.

`meta.epoch` is an integer, stamped `1` at create, read at open, and included in the audience.
**Nothing in this change increments it.** The field exists now so that M5's witnessed
freeze-and-thaw — which must make the old copy's tokens worthless at the destination — is an
increment and a re-mint rather than a second flag day. Honest limits, since the explainer tabs
make a claim close to this one:

- An instance-scoped audience stops a token minted for **another database** (a dev instance, a
  fork, a restored-elsewhere copy that was re-stamped) from being replayed here. That is B6.
- It does **not** stop a leftover token from working against a byte-identical copy of the *same*
  instance at the same epoch. Two copies of one lineage both serving is the split-brain problem,
  and it is solved by the epoch bump plus the freeze record, which is M5. Until then the tabs'
  "a fence epoch so the old copy refuses to serve" stays in the *not built* column.

## 6. The `cap` claim (S1)

### The grammar

`cap` is a JSON array of lowercase strings. Four shapes, and no others:

| Grant | Means |
|---|---|
| `<table>:read` | may appear as a read source in a statement (`SELECT … FROM <table>`) |
| `<table>:write` | may be the target of `INSERT`/`UPDATE`/`DELETE` on `<table>` |
| `tx` | `BEGIN IMMEDIATE`, `COMMIT`, `ROLLBACK` |
| `schema` | the `CREATE TABLE IF NOT EXISTS …` statements of `SCHEMA` |

No wildcard exists. `"*"`, `"<table>:*"` and an unknown shape are all **refused at verification**,
not ignored: a token whose grants cannot be understood is a token whose power cannot be bounded,
and `deny_unknown_fields` is already this file's habit for the header. One good entry beside one
bad one is refused too — a list understood in part is a list whose author and whose reader
disagree about what it says.

A `<table>` is checked for **shape only**, not against `SCHEMA` (D57): `not_a_table:read` is a
valid grant that opens no statement, because no statement the allowlist serves reads that table.
Checking grants against the schema at verification would couple the token parser to the schema —
a token minted before a table existed would stop verifying the day the table was added.

An **absent or empty `cap` is a refusal** (`AuthError::NoCapabilities`). This is the fail-closed
choice and it costs nothing extra: moving `aud` to the instance already invalidates every existing
token, so there is no deployment that keeps working by accident.

### Where it is checked

`Allowlist::check` already parses the statement and finds the matching template. It returns the
template's **required grants** — derived from the parsed statement, computed once at startup when
the allowlist is built:

- `SELECT` → `<t>:read` for every table in its `FROM`.
- `INSERT` / `UPDATE` / `DELETE` → `<t>:write` for the target. A `RETURNING` clause adds no read
  grant: the row returned is the row just written (`counters` is the only template that uses one).
- `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK` → `tx`.
- `CREATE TABLE` → `schema`.
- A statement whose tables cannot be determined is a **template build failure at startup**, not a
  request-time pass. `Allowlist::new()` already refuses a template that would fail its own shape
  check; this is the same rule one step further.

The check is then a **whole-request gate** (D58), not a test inside `run_stmt`: every statement in
a cursor batch or a pipeline is matched against the identity's grants before the first one runs. A
missing grant is a refusal that names **the grant**, never the statement and never the identity
list (S16's concern): `not permitted: payload:read`. It maps to **403**, separating "I do not know
you" from "I know you and you may not do that" in the log line an operator reads. Doing it per
statement would leave a batch half-applied for a permission reason, which is a different class
from a step that failed on data: a request the caller was never entitled to make should not have
happened at all.

Derivation rather than a hand-kept `WIRE_CAPS` array is deliberate (D47): a parallel table of 60
entries ordered by hand is a silent-failure machine, and `tests/sql_templates.rs` already proves
the cost of keeping two lists aligned. The derivation is testable in the other direction — §11
asserts the exact grant set of every template.

### What it does not do

`payload:read` grants **every** body. There is no row-level or channel-level scoping here, and
pretending otherwise would be worse than the gap: the bus is a single trusted component that
legitimately touches every row, so per-row scoping would have no subject today. What the claim
buys is that a *second* identity — a console, a verifier, a canary, a metrics scraper, the next
thing somebody adds — can be given `ledger:read, meta:read` and provably not read a body or write
a row. The review's own framing: the token is no longer a master key.

The bus's own grant set is therefore broad. Measured from the built allowlist rather than counted
by hand: **15 reads, 15 writes, `tx` and `schema` — 32 grants**, every table in `SCHEMA` in both
directions. (An earlier draft of this paragraph said "reads 14"; the derivation says 15, and
`dead:read` is the one it missed.) That is not a weakness of the design; it is the measured
surface of one component, now written down, and `mint-token --caps bus` is the only place the 32
are spelled out together.

## 7. Minting, lifetime and revocation (S2, partially)

S2's full answer is rotation (`kid`, a key set, D37) and stays with M5. Three parts of it are in
this pass because capability tokens are unusable without them:

1. **`mint-token` must stop destroying the signing key.** It generates a new identity on every
   run, signs, and drops the key — so the bus's token cannot be re-minted today, which the review
   noted and which an instance-scoped audience turns from awkward into blocking. It takes
   `--key-file <path>` (0600, created if absent) and `--caps <grant,…>`, with a named role
   (`--caps bus`) expanding **at mint time** into the explicit list the token carries (D48). The
   expansion is never stored in the store: a role whose meaning can change behind an old token is
   the ambient-authority problem again. The audience comes in as `--audience <aud>`, copied from
   the line the server prints at startup, rather than being derived here: deriving it would mean
   opening the database, and the host that holds the signing key would then also hold the database
   key. One line copied by hand is a better trade than two keys on one host. A key file whose mode
   lets anyone but its owner read it is refused, and so is a `--seconds` past the 90 days below —
   a tool that can mint what the door will not open teaches the operator to distrust the door.
2. **A maximum lifetime.** `exp > now + 90 days` is refused at verification. An `exp` of 2099 is
   not a token, it is a key.
3. **Reload without an outage.** `Keys::load` runs once at startup, so revoking an identity costs
   a restart — which, even with S8 fixed by §8, drops every open stream. `SIGHUP` re-reads the
   identities file and swaps the map; a file that fails to parse leaves the old map in place and
   logs the error, because a typo must not disarm the door. Revocation is then: remove the line,
   `SIGHUP`. (The same `sigaction` machinery as §8, so it is one unsafe block, not two.)

## 8. Clean shutdown (S8, B1, and S15)

On `SIGTERM` or `SIGINT`:

1. Stop accepting. The flag `main.rs` already passes to `http::serve` is finally set — by a signal
   handler that does nothing else. The listener becomes non-blocking so `accept` returns and the
   loop can notice the flag (~100 ms poll); every **accepted** socket is explicitly set back to
   blocking, because the request path is written against blocking reads.
2. Drain in-flight requests for a short grace period.
3. `close_all_streams()`, issuing an explicit `ROLLBACK` on every open transaction. This also
   fixes **S15**: `streams::take()`'s comment claims a rollback that the code does not perform, and
   after this change the comment is true rather than removed.
4. `PRAGMA wal_checkpoint(TRUNCATE)`, so the file a snapshot or a move picks up is complete and
   the `-wal` is empty. This is what makes B3 ("copy db + `-wal` + `-shm` together") a statement
   about crash copies rather than about every copy.
5. Exit 0.

The handler is one of the project's `unsafe` sites, all listed with their counts in
`ci/unsafe-sites.txt` and checked by ci (D87; the fd adoption in `sdk/plasma-core-fdpass`, a139 S14,
is another): a documented `libc::sigaction` in `main.rs` whose
handler writes one `AtomicBool` and returns. No `signal-hook` and no `nix` are in the offline
registry, and both would be a dependency for twenty lines. The libraries forbid or deny
`unsafe_code`; the store binary's `main.rs` carries this allowance, with the reason in a
comment, and `plasma-core-fdpass` carries `#![deny(unsafe_code)]` with one `#[allow]` on one fn (D87).

Deployment side, and the reason the Kubernetes default is wrong for this pod:
`terminationGracePeriodSeconds` must exceed the drain grace, and a `preStop` sleep gives the
NetworkPolicy and endpoint removal time to land before the server stops accepting — otherwise a
clean shutdown produces failed requests instead of `SIGKILL`ed ones.

## 9. The one-flag-day argument

Each of §2–§6 changes the token format or refuses something that is accepted today. Shipped
separately they would mean three re-mints and three windows in which a half-applied rule is the
only thing standing between a restored file and the wrong key. Shipped together they are one
operator action — re-mint every token — on a POC deployment with two identities. That trade only
exists while the deployment is this small, which is the argument for doing it now rather than
after M5 builds on top of the old shape.

Order of operations, so a reviewer can check it:

1. `plasma-core-store-turso`: stamp and verify `instance`, `key_fp`, `epoch`; write the manifest;
   compare it; refuse on mismatch. Zeroize the hex copy on the way past (S3).
2. `plasma-core-store-server`: audience from the open database, `cap` in `verify`, grants out of
   `Allowlist::check`, the 403 path, `SIGHUP`, max lifetime.
3. `main.rs`: open first, keys second, signal handler, drain, print the audience.
4. `mint-token`: key file, caps, roles.
5. Tests and the rig; the docs in §11.
6. **An adopt tool** (`cargo run --example adopt-instance`) that stamps `instance`, `key_fp` and
   `epoch` into an existing database and writes its manifest — run once, by an operator, against
   the live `example` file while the server is stopped, because §2 refuses to guess.

Built, and three details the order above did not settle (D56). The logic is a public
`adopt_instance` in the crate and the example is a handle over it, because an example cannot be
tested except through the public API, and this is the one tool whose failure mode is adopting the
wrong file. It therefore takes the **server's own environment** — `PLASMA_CORE_STORE_DB`,
`PLASMA_CORE_STORE_KEY_FILE`, `PLASMA_CORE_STORE_DATABASE`, `PLASMA_CORE_STORE_CIPHER` — rather than flags, so
the operator runs it with the values the server already runs with. And the lineage is *not*
always minted: `meta.instance` wins if it is there (that run is the no-op), then the manifest
beside the file, because a label naming instance X is exactly the history a fresh mint would fork
away from, and only then 16 fresh bytes. `meta` keeps precedence over the label throughout: an
existing `meta.epoch` is kept, and a manifest that disagrees with it refuses rather than being
overwritten. A missing or empty file is refused before the engine is asked to open anything, so a
mistyped path leaves nothing behind.

## 10. What stays open after this

- **B2** — there is still no freeze endpoint; the procedure is `kubectl scale … --replicas=0`,
  which is now at least a *clean* stop. A witnessed freeze record is M5.
- **B8** — no rekey. Changing the database key means a new instance by definition, so rekey and
  `epoch` land together.
- **D37** — `kid` and a key set; revocation is a file edit and a `SIGHUP` until then.
- The fence epoch's *increment*, per §5.

## 11. Acceptance criteria (what the re-test should check)

1. A fresh database has `meta.instance`, `meta.key_fp`, `meta.epoch` and a manifest; the hex id in
   the manifest equals the one in `meta`, and the startup line prints the audience.
2. Opening the same file twice gives the **same** instance (adopt, not re-stamp), and the second
   open writes nothing to the manifest (compare mtime).
3. Opening it with a **different** key fails, and the error names **both** fingerprints — the one
   in hand and the one the manifest asks for — and says the manifest is unauthenticated. It is the
   engine's page-1 decrypt failure underneath, enriched by `key_hint`, **not** the `meta.key_fp`
   refusal: `meta` is inside the encryption and a wrong key never gets that far (§3). The
   `meta.key_fp` refusal is for a rekeyed file or a swapped key, which this criterion does not
   cover.
4. Editing the manifest's `instance` by one character makes the server refuse to serve and name
   both values.
5. A database with a schema but no `meta.instance` refuses to open; the adopt tool makes it open,
   and running the adopt tool twice is a no-op.
6. A token for `example` (no instance) is refused with `Audience`; a token for
   `example@<other-instance>/1` likewise; a token for the right instance at `epoch` 2 is
   refused.
7. A token with no `cap`, an empty `cap`, `cap: ["*"]`, `cap: ["payload:*"]` or
   `cap: ["nonsense"]` is refused at verification — five distinct cases, all 401. So is a list
   with one good entry beside one bad one.
8. A token with `cap: ["ledger:read","meta:read"]` can run `SELECT hash, bytes FROM ledger …` and
   is refused **403** on `SELECT body FROM payload WHERE bh = ?1`, on
   `INSERT INTO ledger(…)`, and on `BEGIN IMMEDIATE`. The refusal text names the grant and nothing
   else.
9. Every `WIRE` template's derived grant set is asserted explicitly in a test table, so a future
   statement cannot quietly acquire or lose a grant; the test fails if a template has no grants.
10. The full bus grant set, run through the real Spin client, passes the conformance suite
    unchanged (the bus must keep working with a correctly scoped token — this is the proof that
    the scoping is not theatre).
11. `SIGTERM` to a server with an open transaction and a non-empty WAL: exits 0 within the grace
    period, the transaction is rolled back, `-wal` is 0 bytes afterwards, and the database opens
    cleanly with no recovery. Under `strace`/`dmesg` there is no `SIGKILL`.
12. `SIGHUP` after removing an identity from the file: that identity's next request is 401, the
    other identity's request succeeds, and the process did not restart (same pid). A corrupt
    identities file leaves both working and logs the parse error.
13. No token, no key and no body ever appears in a log line (unchanged from L1, re-asserted
    because the 403 path is new).

### Where each one is checked

Criteria 1–5 are the turso crate's (`store/plasma-core-store-turso/tests/identity.rs`, 14
tests), because the file on disk is what they are about. Criteria 6, 7, 8, 9, 13 and the
reload half of 12 are `store/plasma-core-store-server/tests/capabilities.rs`, 8 tests. Criterion 9's
table is written out in full there: 73 statements — 58 wire templates and the 15 `CREATE TABLE`s —
each with its derived grants, asserted in both directions, so a template that acquires or loses a
grant cannot land without changing the table.

Three are **not** in the suite, deliberately. Criterion 10 is the recorded run of the real pinned
Spin client, made with a pre-release probe that is run by hand and not shipped. Criterion 11 and the "same pid"
half of 12 are about a process receiving a signal: a test that sent itself a `SIGTERM` would be
testing the harness. Both are run against the built binary by the re-test, and the server-side
halves they rest on — the drain, the checkpoint, the rollback, the reload — are covered above.

## Versions behind this note

- Review: the review record `r-store-l1.md` (not published), the security reviewer.
- Code read for §1: `main.rs`, `lib.rs`, `auth.rs`, `http.rs`, `sql.rs`, and
  `plasma-core-store-turso/src/lib.rs`, as of the review.
- Engine: `turso_core` / `turso_parser` 0.8.3; `sha2` 0.11.1; `ed25519-dalek` as elsewhere.
- Written 2026-11-11, against the review's own numbering.
