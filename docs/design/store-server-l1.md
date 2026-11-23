# L1 verification: is there an upstream server to use, and if not, exactly what must ours serve?

Step L1, substep 1 (verification only — no server code is written yet). 2026-11-10.

Context: [storage-libsql.md](storage-libsql.md) established that plasma-core's encrypted store
backend is the Turso engine with AES-256-GCM (`store/plasma-core-store-turso`), that `sqld` offers only
unauthenticated AES-256-CBC, and that Spin's `type = "libsql"` provider can only talk to an HTTP
endpoint. P1's cluster POC therefore needs something between the Spin component and the encrypted
engine. This note answers two questions before any of it is built: does that something already
exist upstream, and if we write it, what exactly is the surface?

Everything here is from pinned source or from a recorded measurement. The measurement is a
capture of the real Spin client's wire traffic, taken through a byte-faithful relay that parses
nothing. The probe, the relay and the capture were kept with the project's pre-release history and
are not part of this repository; the parts that matter are quoted below.

## 0. The short answer

1. **There is no upstream server we can use.** Turso's own `tursodb --sync-server` serves
   `POST /v2/pipeline` and `POST /pull-updates`, has *no authentication of any kind*, and opens
   its database with no encryption option. Spin's pinned client speaks neither of those routes.
2. **So we write ours, and it is smaller than §7 of the earlier note assumed in one way and
   larger in another.** Spin's client never sends an `execute` request and never uses
   `/v2/pipeline`: it sends `POST /v3/cursor` for *every* statement, and `POST /v3/pipeline` only
   for a batch and for the stream's closing request. Two endpoints, five request types, one
   condition form. Everything else in the protocol is surface we refuse.
3. **Two engine defaults are already on our side**: the Rust SDK's builder has
   `enable_attach: false` and never enables `load_extension` (only the C API can). The SQL
   allowlist still matters, because both features exist in the engine behind those flags.

## 1. The upstream survey (the project lead's condition 1)

| candidate | what it actually is | why it does not serve |
|---|---|---|
| **`tursodb --sync-server`** (`cli/sync_server.rs`, tag `v0.8.3`, same on `main`) | a sync/test server for local development, Rocket + threads, one request at a time, 4 KiB pages only | routes are `POST /v2/pipeline`, `POST /pull-updates`, `/db/{name}/…`; **no `/v3/pipeline`, no `/v3/cursor`** — Spin's client hardcodes v3 and would 404 on every request. **No auth at all**: no `Authorization` header is ever read, and it answers `Access-Control-Allow-Origin: *`. `open_db_handle` → `Database::open_new` with no cipher, key or encryption option, so **its file is plaintext** |
| **`libsql-server` (`sqld`) 0.24.32** | the C fork's server, speaks v2 *and* v3 | `Cipher::Aes256Cbc` hardcoded, no HMAC — the thing the operator's amendment rules out (earlier note §2.1) |
| **`igk1972/turso-sync-server`** (third party) | wraps the same sync protocol and adds a bearer token and S3 backups | not Turso's, not pinnable to anything we have reviewed, and still the v2 sync surface rather than v3. Taking an unreviewed third-party server as the component that holds the bus's only key is strictly worse than writing 600 lines ourselves |
| **`serverless/PROTOCOL.md`** (in the Turso repo, `v0.8.3`) | **the normative spec** for "The SQL over HTTP protocol", version 3: `POST /v3/pipeline`, `POST /v3/cursor`, bearer auth, batons, tagged values | a specification, not an implementation. Useful: it is the document our server conforms to, and it confirms the v2 route is a compatibility shim whose `get_autocommit` a server may reject |

Verdict: build ours. Note the shape of the gap — it is not only encryption. Even if `tursodb`'s
sync server gained an encrypted file tomorrow, it would still not answer the routes Spin's pinned
client sends. Any future upstream server becomes interesting only when it serves v3 *and*
authenticates; this note's §4 is what to compare it against when it does.

## 2. The surface Spin actually uses, measured

Spin 4.2.6's `spin-sqlite-libsql` calls a deliberately small part of libsql 0.5: `Builder::new_remote`,
`db.connect()`, `Connection::query`, `Rows::column_count`/`column_name`/`next`, `Row::get_value`,
`Connection::execute_batch`, `Connection::changes`, `Connection::last_insert_rowid`. It never calls
`execute`, `prepare` or `transaction`. The probe makes exactly those calls; the capture is the
result. Twelve requests, two endpoints:

| # | from | endpoint | body |
|---|---|---|---|
| 1 | `execute_batch` | `POST /v3/pipeline` | `{"baton":null,"requests":[{"type":"batch","batch":{"steps":[…]}},{"type":"get_autocommit"},{"type":"close"}]}` |
| 2–11 | every `query` | `POST /v3/cursor` | `{"baton":…,"batch":{"steps":[{"condition":null,"stmt":{"sql":…,"args":[…],"named_args":[],"want_rows":true,"replication_index":null}}],"replication_index":null}}` |
| 12 | dropping the connection | `POST /v3/pipeline` | `{"baton":"…","requests":[{"type":"close"}]}` |

Request headers, verbatim and complete:

```
POST /v3/cursor HTTP/1.1
authorization: Bearer <token from the Spin runtime config>
x-libsql-client-version: libsql-remote-0.5.0
host: <host:port>
content-length: <n>
```

The pipeline response is `application/json`:
`{"baton":…,"base_url":null,"results":[{"type":"ok","response":{…}}|{"type":"error","error":{…}}]}`.
The cursor response is `content-type: text/plain`, `transfer-encoding: chunked`, newline-delimited:
first a `{"baton":…,"base_url":…}` line, then `step_begin` (with `cols[].name`/`decltype`), `row`,
`step_end`, optionally `step_error`, and a trailing `replication_index` line.

Values are tagged, and the tags are not symmetric with Rust types: `{"type":"integer","value":"-9223372036854775808"}`
(a **decimal string**), `{"type":"float","value":1.5}` (a JSON number), `{"type":"text","value":"…"}`,
`{"type":"blob","base64":"3q2+7w"}` (**unpadded** standard base64), `{"type":"null"}`.

## 3. Nine measured facts that change how the server is written

1. **The client parses and rewrites the SQL before sending it.** `SELECT FROM WHERE` never left the
   process: it failed as `sqlite3 parser error: near FROM`. What does arrive is reprinted —
   `COUNT(*)` → `COUNT (*)`, `x'00ff'` → `X'00ff'`, `-9223372036854775808` → `- 9223372036854775808`,
   and every statement gains a trailing `;`. Our SQL allowlist must therefore match the *client's*
   normalisation, which is another reason to check an AST rather than strings.
2. **`/v3/cursor` is the main path, not a side path.** Every guest statement — `BEGIN IMMEDIATE`,
   `INSERT`, `SELECT`, `COMMIT` — arrives as a one-step cursor batch with `want_rows: true`.
3. **A statement error arrives mid-stream, after a successful HTTP 200.** The UNIQUE violation came
   back as `{"type":"step_error","step":0,"error":{"message":"SQLite error: UNIQUE constraint failed: probe.name","code":"SQLITE_CONSTRAINT"}}`,
   and the client surfaced it from `rows.next()`, not from `query()`. Our server must emit
   `step_error` with a `code`, and our store code must keep treating row iteration as fallible.
4. **`changes()` and `last_insert_rowid()` are always 0 on this path.** The client only updates
   those counters on the pipeline path; the cursor path never touches them. Verified in the probe
   output after an insert that really did insert. Nothing in the store may depend on an affected-row
   count (it does not today — no backend has a `changes()` call), and no future CAS may.
5. **The baton rotates on every response** and is the whole of the stream's identity: return a new
   one each time, accept the last one issued, and a `null` baton makes the client drop the stream —
   which on this path means dropping an open transaction.
6. **Any status other than 200 becomes an opaque string** (`HranaError::Api(body)`) in the guest.
   So a 401 body is operator-facing text, not a structured error: keep it short, unambiguous, and
   free of anything about keys.
7. **One TCP connection per request, mostly** — the client's pool reused a connection twice out of
   twelve. The server must be correct with keep-alive and without it.
8. **`execute_batch` sends conditional steps**, and only one condition form: step 0 has
   `"condition":null`, step *n* has `{"type":"ok","step":n-1}` (`Batch::from_iter`). `Batch::transactional`,
   which would add `not`/`error` conditions, is never used by Spin. We implement `null` and `ok` and
   refuse the rest.
9. **`get_autocommit` is always sent with a batch**, never alone, and the client stores the answer.
   It is how a guest would notice that a failed statement left the connection outside a transaction
   (earlier note §3.2) — so it must be truthful, not hardcoded.

## 4. What our server implements, and what it refuses

| | |
|---|---|
| **serve** | `POST /v3/pipeline` with request types `batch`, `get_autocommit`, `close`; `POST /v3/cursor`; `GET /health` (for the pod probes, not for the client) |
| **refuse, with an error result rather than a crash** | request types `execute`, `sequence`, `describe`, `store_sql`, `close_sql`; conditions other than `null`/`ok`; `sql_id` (stored SQL) in any statement; `named_args`; `replication_index` other than null; batches with more than one step on `/v3/cursor`; the `/v2/*`, `/db/{name}/*` and `/pull-updates` routes; protobuf (`/v3-protobuf`); any method other than POST (and GET on `/health`) |
| **never implement** | replication, namespaces, multi-tenancy, schema migrations, CORS, an anonymous path, a "default" database |

Refusing `named_args` and `sql_id` is not pedantry: both are reachable code paths in a client we do
not control, and neither is used by Spin. Every branch we do not serve is a branch we do not have to
make safe.

## 5. The SQL surface, and where the allowlist has to sit

What the store sends (all three backends share the statement set): `SELECT`, `INSERT` (with
`OR IGNORE` / `OR REPLACE`), `UPDATE`, `DELETE`, `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`, and at
open time the `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` of
`plasma_core_store::sql::SCHEMA`. No `ALTER`, no `DROP`, no savepoints, no temp tables, no triggers,
no views.

Two engine facts decide the shape of the check:

* `turso::Builder::new_local` sets `enable_attach: false`, and only `experimental_attach(true)`
  changes it. We never call it. ATTACH is therefore off at the database level.
* `load_extension` is a connection flag inherited from `DatabaseOpts::enable_load_extension`,
  which the Rust SDK's builder never sets — only `turso_sdk_kit`'s C API exposes a toggle. It is
  unreachable on our path.

But `attach` and `load_extension` exist in the engine as **scalar functions** (`turso_core/function.rs`),
not only as statements, so a verb-prefix filter would be the wrong check even with the flags off.
The allowlist belongs on the parsed statement: parse with `turso_parser` (same family and version as
the engine, MIT), accept only the statement kinds above, walk expressions and reject any call to
`attach`, `detach`, `load_extension`, `readfile`, `writefile`; reject any schema-qualified name
(`main.`, `temp.`, anything else); reject `PRAGMA` outright (the backend sets `journal_mode` and
`synchronous` itself, in-process, at open); reject more than one statement per `sql` string; and
reject `VACUUM`, `ALTER`, `DROP`, `ATTACH`, `DETACH`, `REINDEX`, `ANALYZE`. A statement the parser
cannot parse is refused, not passed through.

The key never appears in SQL at all: the server opens the database from its own key file at
startup, and no protocol request can change a cipher or a key.

## 6. Authentication

Mandatory, with no anonymous path and no "disabled in dev" flag — the thing on the other side of
this socket is the only guard on the bus's whole store.

* One **JWT per bus identity**, as the earlier note's deployment assumption 4 requires,
  verified with Ed25519 — the same primitive and the same rule the protocol already uses, so the
  verifier is `plasma-core-proto`'s, not a new one.
* Checked on **every** request, before the body is parsed; `exp` enforced, `iat`/`nbf` honoured,
  audience bound to the database *instance* (`<database>@<instance>/<epoch>`, D45), a required
  non-empty `cap` grant list, subject = the bus identity, and the identity recorded in the
  server's log line for the request (the audit point: a shared token makes the audit trail
  useless).
* Failure is `401` with a one-line body and nothing else — see §3 fact 6.
* Spin supplies the token from a Secret through the runtime config (`token`), so nothing about this
  is visible in a manifest.

## 7. Limits and the lock (the project lead's condition 2, last clause)

| bound | value to start from | why |
|---|---|---|
| request body | **8 MiB** (`limits::MAX_BODY_BYTES`) | *Corrected 2026-11-11 (R-STORE-L1 S18): this row said 1 MiB; the code has always said 8 MiB, and 8 is right — a `blobs` row carries up to 4 MiB as hex. The cap is now applied **after** authentication (D52), so an unauthenticated caller cannot make the server allocate it.* The largest real request is a schema batch; message bodies are sealed blobs written through `payload`, so the ceiling is the store's own payload limit, checked against it in the build substep |
| SQL string | 64 KiB, one statement | the schema is the longest thing we send |
| steps per batch | 32 on `/v3/pipeline`, 1 on `/v3/cursor` | the schema batch is the only multi-step caller |
| open streams | bounded, with the oldest idle one closed on pressure | a baton is a held engine connection and, inside a transaction, a held write lock |
| idle stream timeout | 30 s, then the stream is closed and its transaction rolled back | matches `sqld`'s `STREAM_EXPIRED` behaviour the client already handles |
| request timeout | 30 s | so a wedged statement cannot hold a worker forever |
| **the write lock** | **queue, do not steal** | `sqld` hands the lock to a second writer after exactly 5 s and discards the holder's writes (earlier note §3.2). We refuse instead, with a retryable error the client's `store_unavailable` path already handles. Never a silent discard |

## 8. Transport (the project lead's condition 3)

For the POC: **plain HTTP inside the namespace, with a default-deny NetworkPolicy and the JWT as the
only credential.** Written down as a deployment assumption rather than left implied, because it means
a pod that gets into the namespace and past the policy sees ciphertext-at-rest but plaintext in
flight.

The plan beyond the POC, in preference order: (1) TLS on the server with a cert-manager-issued
certificate and the bus trusting that issuer — no code change, since Spin's provider accepts
`https://` and libsql's connector does TLS; (2) mesh mTLS if the cluster grows one, which also gives
the per-identity identity we currently get from the JWT. Either way the JWT stays: transport
authentication is not request authorisation.

## 9. How it gets tested (the project lead's condition 2)

* **Conformance through the real client**: run the same six-trait store harness that
  `plasma-core-store-turso` passes, but driven over HTTP by libsql 0.5 — the exact client Spin pins — so
  the test exercises our server rather than our idea of it. Plus the plaintext-canary grep on the
  server's own database file, and a wrong-key start that must fail closed.
* **Fixtures from the capture**: the twelve recorded requests become the parser's golden inputs, and
  the recorded responses become the shapes our responses are compared against.
* **Negative corpus, each case asserting a refusal and no state change**: malformed JSON; unknown
  request type; unknown condition type; `sql_id`/`named_args` present; two steps on `/v3/cursor`;
  33 steps on a pipeline batch; a body over the limit; a baton that was never issued, one that was
  retired, and one from another identity's stream; a missing, unsigned, wrongly-signed, expired and
  wrong-audience JWT; `ATTACH`, `PRAGMA key`, `PRAGMA cipher`, `load_extension('…')`,
  `SELECT attach('…')`, `VACUUM INTO`, `main.queue` and two statements in one string; a second
  writer against a held lock.
* **Fuzzing the parser**: a `cargo-fuzz` target over the pipeline and cursor request bodies seeded
  with the capture, asserting that every input either parses to a request we then refuse or returns
  an error — never a panic, never an executed statement. Run in CI with a fixed corpus and a time
  budget, and on demand for longer.
* **The adversarial review** (condition 4): the security reviewer, via the project lead, once the server exists
  — with this note, the capture, and the refusal list as the brief.

## 9a. What was built (substep 2), and the decisions taken while building it

`store/plasma-core-store-server`: a library and one binary, ~1,500 lines with its tests, no new crates in
the dependency tree that were not already there (`turso_parser` and `base64` arrive with the engine;
there is still no runtime and no libsql dependency in anything plasma-core ships).

| file | what it holds |
|---|---|
| `src/protocol.rs` | the v3 subset as `deny_unknown_fields` types: two request bodies, three request types, one condition form, the tagged values, and the response and cursor-entry shapes |
| `src/sql.rs` | the allowlist: parse to one statement, check its shape, compare it to a template |
| `src/auth.rs` | the Ed25519 JWT, the identities file, and the claim checks |
| `src/streams.rs` | the baton table: 32 random bytes, bound to an identity, rotated per response, expiring |
| `src/exec.rs` | one statement on one connection, and the engine's errors as hrana codes |
| `src/http.rs` | HTTP/1.1, as little as the pinned client needs, with every bound in `limits` |
| `src/lib.rs` | the routes, the request order (auth *then* parse), and the stream lifetime |
| `src/main.rs` | configuration from the environment, with no default that weakens anything |
| `examples/mint_token.rs` | an identity line and a capability token for one audience, from a kept key file, for a local run or a POC |

Five decisions worth recording, because none of them was forced by the protocol:

1. **The allowlist is a list of the store's own statements, not of statement kinds** (the
   project lead's call, taken before the security reviewer's review rather than after it). The table is
   `plasma_core_store::sql::templates::WIRE` — a compile-time constant in the crate that owns
   the schema (the store traits crate since A-137), so the server and the backends cannot drift — and
   `store/plasma-core-store/tests/sql_templates.rs` re-derives the set from the backends'
   sources and fails CI if the table is missing a statement, carries one no backend issues, or
   files a wire statement as local-only. **A store change that adds SQL fails CI until the table is
   updated.** The expression walk stays as the second layer, and `Allowlist::new` proves at startup
   that no template of ours trips it.
2. **Comparison ignores the column labels SQLite derives from source text.** An unaliased result
   column carries an `ImplicitColumnName` holding the expression *as written*, so `COUNT(*)` and the
   client's `COUNT (*)` are different ASTs. Those labels are blanked before comparison — they decide
   what a column is called, never what runs, and the bus reads columns by position. Explicit `AS`
   aliases are untouched. Removing this normalisation makes the reprinted-SQL test fail, which is
   how we know it is doing something.
3. **A stream lives only while it is holding something.** At the end of a request the server asks
   the engine whether the connection is in autocommit; if it is, the connection is dropped and the
   answer carries a null baton. The cost is a connection per autocommit statement; what it buys is a
   server whose memory is bounded by the number of genuinely open transactions rather than by how
   politely clients return their batons. `sqld` parks every stream until it expires; this is the
   part of its behaviour we are not copying either.
4. **Cursor responses carry a `Content-Length` instead of being chunked**, and emit no
   `replication_index` entry. The client reads lines from the body either way, the pinned client has
   no such entry variant, and a server that implements no chunked encoder cannot get one wrong.
5. **The HTTP parser is ours.** Two routes did not justify a general stack and a runtime (about a
   hundred crates); this parser refuses what it does not understand — no chunked requests, no
   `Transfer-Encoding`, headers and body to a cap, only `HTTP/1.x` — and `tests/fuzz.rs` throws
   mutated bytes at exactly it.

### Tests: 40, and the four mutations that prove they bite

`cargo test -p plasma-core-store-server` (in `ci.sh`): 15 wire, 8 negative, 7 allowlist, 3 CAS/lock, 2
fuzz, 1 unit — plus the template table's own tests in `plasma-core-store`. Covered: the schema applied
one statement per request; the client's reprinted forms; values (including blobs, nulls and
negatives) round-tripping; a transaction spanning three requests and invisible until it commits;
baton rotation retiring the previous baton; another identity refused the stream; a constraint
violation arriving as a step error with a code while the stream survives; `get_autocommit` telling
the truth; conditional batch steps running and skipping; close and idle expiry rolling a transaction
back; the stream table bounded and refusing *before* it runs anything; eleven ways of not having a
valid token; thirty-two statements a bus never sends, each refused with the database unchanged
afterwards; the protocol features we do not serve; the framing cases (411, 413, 431, 405, 404, a
chunked body, `HTTP/0.9`); and the fuzzer's 1,500 mutated bodies plus 1,500 mutated framings, after
which the canary row is still there.

Mutation-checked (each reverted): dropping the allowlist check fails 2 negative tests; making
authentication always succeed fails both token tests; removing the baton's identity binding fails
the stream test; removing the label normalisation fails the reprinted-SQL test.

**The hard invariant the project lead asked for** — that nothing depends on `changes()` or
`last_insert_rowid()`, which are always 0 on this path — is structural rather than a comment: the
test rig discards both fields from every answer, so no test can read them. `tests/cas_invariant.rs`
then drives the ledger's compare-and-set and the queue's claim through that keyhole (reads and error
codes only) and the write lock behaviour: a second writer waits for `busy_timeout` and is refused
with `SQLITE_BUSY` while the holder's commit still succeeds. That is the `sqld` behaviour (lock
stolen at 5 s, holder's writes discarded) measured in L0 and deliberately not reproduced.

### Two things the cluster bundle (P1) found that the tests could not

Running the whole stack — bus Wasm under Spin, its SQLite bound to this server, the database
encrypted — turned up two defects that no unit test was going to catch, because both live in the
*gap* between a client we do not control and a store we do.

1. **The client upper-cases an identifier that is a SQL keyword.** `meta(key, value)` arrives as
   `meta (KEY, value)`, so comparing parsed statements refused the bus's own schema statement. SQL
   identifiers are case-insensitive, so the fix is to case-fold the text outside its quotes before
   parsing (string literals keep their case: `'checkpoint'` is not `'CHECKPOINT'`). Found on the
   first request of the first end-to-end run, which is the argument for having made that run before
   writing any manifest.
2. **The bus depended on an affected-row count, and on this path there isn't one.** `nonce_once`
   decided whether a nonce was fresh from the rows an `INSERT OR IGNORE` changed. Through Spin's
   libsql provider that number is always 0 (§3 fact 4), so *every* request came back
   `nonce_reused` — a bus that works under `spin up` on one box and refuses everything against a
   store server. Four more places had the same shape (`parties`, the payload delete, two expiry
   counts). The fix is not to use the count carefully but to make it unavailable: the Spin
   backend's `exec` no longer returns one, the four call sites read the row back instead, and
   `store/plasma-core-store/tests/sql_templates.rs` fails if `changes(` reappears in that
   backend. The four read-back statements went into `templates::WIRE`, which is the table doing its
   job: a store change that adds SQL fails CI until the table is updated.

The second one is worth keeping in view beyond this bundle: it is exactly the invariant the
project lead asked to be made structural, it had already been violated before anyone asked, and the
violation was invisible to a test suite that only ever ran in-process.

### Conformance through the real client

A recorded run (pre-release probe, not shipped) of the actual libsql 0.5 remote
client — the one Spin 4.2.6 pins — driven through the same API `spin-sqlite-libsql` calls, against
this server on an AES-256-GCM database. The schema applies, the transaction spans requests, blobs
round-trip, a duplicate key comes back as `SQLITE_CONSTRAINT`, `execute_batch` works over the
pipeline route, refusals arrive as `PLASMA_CORE_REFUSED`, an unauthenticated connection is refused, and
the raw database file contains no plaintext canary. Two new findings from that run:

* **The client refuses `PRAGMA` itself** ("unsupported statement"), before the request leaves the
  process — so the server's own `PRAGMA` refusal is a second line of defence on this path, not the
  first.
* **A statement that differs from a template only by a literal where the bus binds a parameter is
  refused, and writes nothing.** `INSERT OR IGNORE INTO frozen(id) VALUES ('x')` is not
  `… VALUES (?1)`. This is the behaviour a kind-based filter would not have.

## 10. Open questions for that review

1. Is the baton the right place to carry an open transaction, given that a dropped TCP connection
   must roll one back and a stolen baton would be a stolen transaction? (Our answer: a baton is a
   256-bit random value bound to the authenticated identity and to one stream; a baton presented by
   another identity is refused, not resumed.)
2. Is `turso_parser` an acceptable allowlist oracle, or must the allowlist be a positive list of
   *statement templates* (the store's own statements, matched by shape) rather than statement kinds?
   The second is stricter and we can build it — the store's statement set is finite and known.
3. Does anything in the store's behaviour change if the server, not the engine, decides lock
   fairness?
4. Is one process holding both the key and the network listener acceptable, or should the key live
   in a child process with a narrow pipe? (Our view: not for the POC, but it is the right question.)

## 11. What this corrects in the earlier note

`storage-libsql.md` §7 said the surface was "`POST /v2/pipeline` with `execute` / `close`
requests". That was inferred from the protocol documentation, and it is wrong in three ways: the
client uses **v3**, it uses **`/v3/cursor`** for every statement, and it never sends an `execute`
request at all. §7 now points here. The conclusion it reached — write a small server of our own —
is unchanged, and the measured surface is if anything smaller.

## Versions behind this note

| thing | version |
|---|---|
| Spin | 4.2.6 (`spin-sqlite-libsql`, `spin:sqlite@3.1.0` guest WIT) |
| libsql client | 0.5.0, `remote` feature (what Spin pins) |
| protocol types | `libsql-hrana` 0.2.0 (MIT); spec `serverless/PROTOCOL.md` at `tursodatabase/turso` `v0.8.3` |
| Turso engine | `turso` / `turso_core` / `turso_parser` 0.8.3 (MIT) |
| `tursodb --sync-server` | `cli/sync_server.rs` at `v0.8.3`, re-checked on `main` 2026-11-10 |
| libsql-server (`sqld`) | 0.24.32, the recorded server behind the capture |
