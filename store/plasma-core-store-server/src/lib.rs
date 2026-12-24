// SPDX-License-Identifier: AGPL-3.0-only

//! The plasma-core store server: the hrana subset a Spin-hosted bus uses, over a database encrypted
//! at rest.
//!
//! Why it exists: Spin's `type = "libsql"` provider can only reach an HTTP endpoint, the host under
//! SpinKube is not ours to replace, and the only self-hostable server that speaks that protocol
//! (`sqld`) encrypts with AES-256-CBC and no HMAC — not the 256-bit AEAD this product requires.
//! So the bus keeps its unchanged SQLite SQL, and this server puts the encrypted Turso engine
//! behind the protocol the pinned client already speaks. Design, measurements and refusal list:
//! `docs/design/store-server-l1.md`.
//!
//! What it serves: `POST /v3/cursor`, `POST /v3/pipeline` (request types `batch`,
//! `get_autocommit`, `close`) and `GET /health`. Everything else — `execute`, `sequence`,
//! `describe`, stored SQL, named arguments, replication, the v2 routes, protobuf — is refused.
//!
//! What it enforces, in this order, on every request: a bounded read; a JWT per bus identity
//! (`auth`) *before the body is parsed*; a strict parse of the subset (`protocol`); a positive
//! allowlist of the store's own statements, matched on the parsed statement (`sql`); and a stream
//! table where a baton is 32 random bytes bound to one identity and rotated on every response
//! (`streams`).
//!
//! What it will not do: take a write lock away from its holder. `sqld` hands the lock to a second
//! writer after five seconds and discards the holder's writes; here a second writer waits for
//! `busy_timeout` and is then told `SQLITE_BUSY`, which the bus's `store_unavailable` path already
//! retries. Refusing is not a failure mode; a silently discarded commit is.
#![forbid(unsafe_code)]

pub mod auth;
pub mod exec;
pub mod http;
pub mod protocol;
pub mod sql;
pub mod streams;

use auth::{Authenticated, Identity, Keys};
use plasma_core_store_turso::{Cipher, DbKey};
use protocol::{
    Batch, BatchResult, Col, Cond, CursorEntry, CursorHead, CursorReq, Error, PipelineReq, PipelineResp, Stmt,
    StreamReq, StreamResp, StreamResult, Value,
};
use sql::{Allowlist, FenceClass, Grant, ReadOnlyClass, TxWord};
use std::path::PathBuf;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};
use streams::{BatonError, Stream, Streams};

/// The bounds, in one place, so a review can read them without reading the server.
pub mod limits {
    /// A request body. It must stay above the bus's largest payload insert, which travels as
    /// base64 (about 1.37× the bytes).
    pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
    /// Request headers, together.
    pub const MAX_HEADER_BYTES: usize = 8 * 1024;
    /// One statement. The schema's longest `CREATE TABLE` is a few hundred bytes.
    pub const MAX_SQL_BYTES: usize = 64 * 1024;
    /// Steps in one pipeline batch.
    pub const MAX_BATCH_STEPS: usize = 32;
    /// Steps in one cursor batch. The client sends exactly one.
    pub const MAX_CURSOR_STEPS: usize = 1;
    /// Rows in one answer. The bus reads the ledger, which has no bound, in pages below this.
    pub const MAX_ROWS: usize = 50_000;
    const _: () = assert!(plasma_core_store::LEDGER_PAGE <= MAX_ROWS as u64);
    /// How long a socket may be silent mid-request.
    pub const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
    /// How long an unused stream keeps its connection, and its transaction. The serving loop
    /// sweeps while it waits, so an idle holder is closed within this plus `ACCEPT_POLL`.
    pub const STREAM_IDLE: std::time::Duration = std::time::Duration::from_secs(30);
    /// How long a writer waits for the write lock before being told `SQLITE_BUSY`.
    pub const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    /// Streams held at once; each one is an engine connection.
    pub const MAX_STREAMS: usize = 64;
    /// Connections being served at once.
    pub const MAX_CONNECTIONS: usize = 64;
    /// How often a stopping server looks at its shutdown flag between `accept` attempts. The
    /// listener is non-blocking while serving precisely so this number exists.
    pub const ACCEPT_POLL: std::time::Duration = std::time::Duration::from_millis(100);
    /// How long a stopping server waits for in-flight requests before closing their streams. It
    /// must stay under the pod's `terminationGracePeriodSeconds`, or the kubelet finishes the job
    /// with a `SIGKILL` and the drain was theatre.
    pub const DRAIN: std::time::Duration = std::time::Duration::from_secs(5);
}

/// Where the identities allowed to use this store come from.
///
/// The distinction is not cosmetic: a file can be edited and re-read on `SIGHUP`, and a set handed
/// over in process cannot, because there is nothing to re-read. A test therefore has no reload
/// path rather than a reload path that reads a file it does not own.
pub enum Identities {
    /// Read after the database is open, and read again on `SIGHUP`.
    File(PathBuf),
    /// Supplied in process. No reload.
    Fixed(Keys),
}

/// Everything the server needs to open: where to listen, which database, whose keys.
pub struct Config {
    pub listen: String,
    pub db_path: String,
    pub cipher: Cipher,
    /// Consumed by the open and then dropped (and zeroized): the engine keeps what it needs.
    pub key: DbKey,
    /// The identities allowed to use this store. Resolved *after* the database is open, so the
    /// first thing a misconfigured server complains about is the database it cannot serve rather
    /// than the door it cannot staff.
    pub identities: Identities,
    pub database_name: String,
    pub max_streams: usize,
    /// A-167: arm the fence regardless of the database, so a lost marker cannot disarm it.
    pub require_fence: bool,
}

pub struct Server {
    require_fence: bool,
    db: turso::Database,
    allow: Allowlist,
    /// Swapped wholesale by `SIGHUP`, so revoking an identity costs a signal rather than a
    /// restart — which, on a live WAL, used to cost a `SIGKILL` (§7).
    keys: RwLock<Keys>,
    identities_path: Option<PathBuf>,
    streams: Mutex<Streams>,
    database_name: String,
    /// This database's identity, read at open: the lineage, the key fingerprint and the epoch.
    identity: plasma_core_store_turso::Identity,
    /// `<database>@<instance>/<epoch>` — the only audience a token may claim (B6). Computed once,
    /// after the database is open, because two of its three parts come out of the database.
    audience: String,
}

/// Opening failed. Each case is fatal on purpose: a store server that starts without a key, or
/// without the identities that may use it, is worse than one that does not start.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("database: {0}")]
    Database(String),
    #[error("allowlist: {0}")]
    Allowlist(String),
    #[error("identities: {0}")]
    Identities(String),
}

impl Server {
    /// Open the encrypted database, build the allowlist, and be ready to serve.
    ///
    /// The database is opened through `plasma_core_store_turso::open_database`, the one path in this
    /// product that opens a store — so the plaintext refusal, the cipher and the key rules are
    /// the same here as for an in-process bus, and there is still no unencrypted option.
    pub fn open(cfg: Config) -> Result<Server, OpenError> {
        let now = now_secs();
        let (db, identity) = drive(plasma_core_store_turso::open_database(
            &cfg.db_path,
            cfg.cipher,
            &cfg.key,
            now,
            &cfg.database_name,
        ))
        .map_err(|e| OpenError::Database(e.to_string()))?;
        drop(cfg.key);
        // A fence table from an earlier slice lacks a column the driver paths need; repair it here
        // so no one has to remember to re-arm. Fatal on failure: a store that cannot flip back
        // should not start.
        let conn = db.connect().map_err(|e| OpenError::Database(e.to_string()))?;
        ensure_fence_shape(&conn).map_err(|e| OpenError::Database(format!("fence table: {}", e.message)))?;
        drop(conn);
        let allow = Allowlist::new().map_err(|e| OpenError::Allowlist(e.to_string()))?;
        // Keys second, and only now: a database that refuses to open has nothing to guard, and the
        // audience a token must name is not knowable until the file has told us its lineage.
        let (keys, identities_path) = match cfg.identities {
            Identities::File(path) => {
                let keys = Keys::load(&path).map_err(|e| OpenError::Identities(e.to_string()))?;
                (keys, Some(path))
            }
            Identities::Fixed(keys) => (keys, None),
        };
        Ok(Server {
            db,
            audience: identity.audience(&cfg.database_name),
            identity,
            allow,
            keys: RwLock::new(keys),
            identities_path,
            streams: Mutex::new(Streams::new(cfg.max_streams)),
            database_name: cfg.database_name,
            require_fence: cfg.require_fence,
        })
    }

    /// Operator path (never on the wire): make `slot` the active writer and set the marker.
    /// `epoch` must be higher than any this database has used.
    pub fn fence_arm(&self, slot: &str, epoch: i64) -> Result<(), Error> {
        if slot != "blue" && slot != "green" {
            return Err(Error::new("fenced", "slot must be blue or green"));
        }
        let conn = self.db.connect().map_err(|e| exec::engine_error(&e))?;
        control(
            &conn,
            "CREATE TABLE IF NOT EXISTS fence (id INTEGER PRIMARY KEY, slot TEXT NOT NULL, epoch INTEGER NOT NULL, prev TEXT, advanced_at INTEGER, flipback_used_at INTEGER)",
        )?;
        ensure_fence_columns(&conn)?;
        // arming may be the first thing to touch a new database: the epoch read and the marker need `meta`
        control(
            &conn,
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value NOT NULL)",
        )?;
        control(&conn, "BEGIN IMMEDIATE")?;
        let done = (|| {
            let used = first(
                &conn,
                "SELECT MAX(epoch) FROM (SELECT epoch FROM fence UNION ALL SELECT value FROM meta WHERE key = 'fence_epoch')",
                &[],
            )?;
            if matches!(used, Some(Value::Integer(used)) if used >= epoch) {
                return Err(Error::new("fenced", "epoch already used"));
            }
            let args = [Value::Text(slot.into()), Value::Integer(epoch)];
            exec::run(
                &conn,
                "INSERT OR REPLACE INTO fence(id, slot, epoch) VALUES (1, ?1, ?2)",
                &args,
                false,
            )?;
            control(
                &conn,
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('fence_armed', 1)",
            )
        })();
        control(&conn, if done.is_ok() { "COMMIT" } else { "ROLLBACK" })?;
        done
    }

    /// Operator path: remove the marker and the row, keeping the highest epoch used.
    pub fn fence_disarm(&self) -> Result<(), Error> {
        let conn = self.db.connect().map_err(|e| exec::engine_error(&e))?;
        control(&conn, "BEGIN IMMEDIATE")?;
        // A database that was never armed has no fence table: disarming it only clears the marker.
        let steps: &[&str] = if table_exists(&conn, "fence")? {
            &[
                "INSERT OR REPLACE INTO meta(key, value) SELECT 'fence_epoch', epoch FROM fence WHERE id = 1",
                "DELETE FROM fence",
                "DELETE FROM meta WHERE key = 'fence_armed'",
            ]
        } else {
            &["DELETE FROM meta WHERE key = 'fence_armed'"]
        };
        let done = steps.iter().try_for_each(|sql| control(&conn, sql));
        control(&conn, if done.is_ok() { "COMMIT" } else { "ROLLBACK" })?;
        done
    }

    /// The audience every token presented to this server must carry.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// How many identities the door currently knows. Changes on a reload.
    pub fn identities(&self) -> usize {
        self.keys.read().expect("identities").identities()
    }

    /// Re-read the identities file and swap the map. Called from the `SIGHUP` path.
    ///
    /// A file that fails to parse leaves the old map in place and returns the error for the caller
    /// to log: a typo in the identities file must not disarm the door. The swap is all-or-nothing
    /// for the same reason — a half-applied key file is a door whose state nobody can state.
    pub fn reload_identities(&self) -> Result<usize, auth::AuthError> {
        let Some(path) = self.identities_path.as_deref() else {
            return Err(auth::AuthError::Keys("no identities file to reload".into()));
        };
        let fresh = Keys::load(path)?;
        let count = fresh.identities();
        *self.keys.write().expect("identities") = fresh;
        Ok(count)
    }

    /// This database's identity, for the startup line and the health endpoint.
    pub fn identity(&self) -> &plasma_core_store_turso::Identity {
        &self.identity
    }

    pub fn database_name(&self) -> &str {
        &self.database_name
    }

    pub fn allowlist_len(&self) -> usize {
        self.allow.len()
    }

    pub fn open_streams(&self) -> usize {
        self.streams.lock().expect("stream table").len()
    }

    /// Close idle streams; called between requests.
    pub fn sweep(&self) -> usize {
        self.sweep_idle(limits::STREAM_IDLE)
    }

    /// Close streams idle for longer than `idle`. The bound is a parameter so a test can prove
    /// expiry rolls a transaction back without waiting out the real one.
    pub fn sweep_idle(&self, idle: Duration) -> usize {
        self.streams.lock().expect("stream table").expire(idle)
    }

    pub fn close_all_streams(&self) {
        self.streams.lock().expect("stream table").close_all();
    }

    /// Fold the WAL back into the database and truncate it, on a connection of our own.
    ///
    /// Run once, after the last stream is closed, so the file a snapshot or a move picks up next
    /// is complete and its `-wal` is empty. This is what makes "copy the database, the `-wal` and
    /// the `-shm` together" (B3) a rule about *crash* copies rather than about every copy. It
    /// cannot checkpoint past a reader, which is why it is the last thing the process does.
    pub fn checkpoint(&self) -> Result<(), String> {
        let conn = drive(plasma_core_store_turso::connect(&self.db)).map_err(|e| e.to_string())?;
        // A pragma that answers with a row, so it is a query: `execute` would discard the answer
        // and, in this engine family, not all of the work. The work happens when the row is
        // stepped — `query` alone only prepares it — and a checkpoint that could not finish still
        // answers Ok with `busy = 1`, so the row is the only place a failure shows.
        let mut rows = drive(conn.query("PRAGMA wal_checkpoint(TRUNCATE)", ())).map_err(|e| e.to_string())?;
        let row = drive(rows.next())
            .map_err(|e| e.to_string())?
            .ok_or("PRAGMA wal_checkpoint(TRUNCATE) answered no row")?;
        match row.get_value(0).map_err(|e| e.to_string())? {
            turso::Value::Integer(0) => Ok(()),
            turso::Value::Integer(busy) => Err(format!("the WAL checkpoint did not complete (busy = {busy})")),
            other => Err(format!("PRAGMA wal_checkpoint(TRUNCATE) answered {other:?} for busy")),
        }
    }

    /// A new connection for a new stream, with the pragmas and the busy timeout set.
    fn new_stream(&self, identity: &Identity, slot: Option<&str>) -> Result<Stream, Error> {
        if self.streams.lock().expect("stream table").is_full() {
            return Err(Error::new("PLASMA_CORE_REFUSED", BatonError::TooMany.message()));
        }
        let conn = drive(plasma_core_store_turso::connect(&self.db))
            .map_err(|e| Error::new("PLASMA_CORE_UNAVAILABLE", e.to_string()))?;
        conn.busy_timeout(limits::BUSY_TIMEOUT)
            .map_err(|e| Error::new("PLASMA_CORE_UNAVAILABLE", e.to_string()))?;
        Ok(Stream {
            conn,
            identity: identity.clone(),
            slot: slot.map(str::to_string),
            fenced: Default::default(),
            read_only: Default::default(),
            advanced: Default::default(),
            last_used: Instant::now(),
        })
    }

    /// Route one already-authenticated request.
    pub fn handle(&self, method: &str, path: &str, body: &[u8], who: &Authenticated) -> http::Response {
        match (method, path) {
            ("POST", "/v3/pipeline") => self.pipeline(body, who),
            ("POST", "/v3/cursor") => self.cursor(body, who),
            _ => http::Response::text(404, "not found"),
        }
    }

    // ---- /v3/pipeline ----------------------------------------------------------------------

    fn pipeline(&self, body: &[u8], who: &Authenticated) -> http::Response {
        let req: PipelineReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return http::Response::text(400, &format!("malformed request: {e}")),
        };
        if req.requests.is_empty() {
            return self.one_error(Error::new("PLASMA_CORE_REFUSED", "a pipeline with no requests"));
        }
        if req.requests.len() > limits::MAX_BATCH_STEPS {
            return self.one_error(Error::new("PLASMA_CORE_REFUSED", "too many requests in a pipeline"));
        }

        // Authorization is a gate on the whole request, before any of it runs: a pipeline whose
        // third step is not permitted must not have committed its first two. It also makes the
        // refusal an HTTP status rather than one step error among several, which is what an
        // operator reading a log line needs it to be.
        if let Some(grant) = self.unpermitted(&req, who) {
            return http::Response::text(403, &format!("not permitted: {grant}"));
        }

        let stream = match self.resume(req.baton.as_deref(), who) {
            Ok(s) => s,
            Err(e) => return self.one_error(e),
        };

        let mut results = Vec::with_capacity(req.requests.len());
        let mut closed = false;
        for request in &req.requests {
            if closed {
                results.push(StreamResult::Error {
                    error: Error::new("PLASMA_CORE_REFUSED", "the stream was closed by an earlier request"),
                });
                continue;
            }
            match request {
                StreamReq::Batch { batch } => match self.run_batch(&stream, batch, who) {
                    Ok(result) => results.push(StreamResult::Ok {
                        response: StreamResp::Batch { result },
                    }),
                    Err(e) => results.push(StreamResult::Error { error: e }),
                },
                StreamReq::GetAutocommit {} => match stream.conn.is_autocommit() {
                    Ok(is_autocommit) => results.push(StreamResult::Ok {
                        response: StreamResp::GetAutocommit { is_autocommit },
                    }),
                    Err(e) => results.push(StreamResult::Error {
                        error: exec::engine_error(&e),
                    }),
                },
                StreamReq::Close {} => {
                    closed = true;
                    results.push(StreamResult::Ok {
                        response: StreamResp::Close {},
                    });
                }
            }
        }

        let baton = match self.park_or_close(stream, closed) {
            Ok(baton) => baton,
            Err(e) => return self.one_error(e),
        };
        http::Response::json(
            200,
            &PipelineResp {
                baton,
                base_url: None,
                results,
            },
        )
    }

    fn run_batch(&self, stream: &Stream, batch: &Batch, who: &Authenticated) -> Result<BatchResult, Error> {
        if batch.replication_index.is_some() {
            return Err(Error::new("PLASMA_CORE_REFUSED", "replication is not served"));
        }
        if batch.steps.len() > limits::MAX_BATCH_STEPS {
            return Err(Error::new("PLASMA_CORE_REFUSED", "too many steps in a batch"));
        }
        let mut step_results: Vec<Option<protocol::StmtResult>> = Vec::new();
        let mut step_errors: Vec<Option<Error>> = Vec::new();
        for (i, step) in batch.steps.iter().enumerate() {
            let run = match &step.condition {
                None => true,
                Some(Cond::Ok { step: n }) => {
                    let n = *n as usize;
                    n < i && step_results.get(n).map(Option::is_some).unwrap_or(false)
                }
            };
            if !run {
                step_results.push(None);
                step_errors.push(None);
                continue;
            }
            match self.run_stmt(stream, &step.stmt, who) {
                Ok(done) => {
                    step_results.push(Some(done.into_stmt_result()));
                    step_errors.push(None);
                }
                Err(e) => {
                    step_results.push(None);
                    step_errors.push(Some(e));
                }
            }
        }
        Ok(BatchResult {
            step_results,
            step_errors,
        })
    }

    // ---- /v3/cursor ------------------------------------------------------------------------

    fn cursor(&self, body: &[u8], who: &Authenticated) -> http::Response {
        let req: CursorReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return http::Response::text(400, &format!("malformed request: {e}")),
        };
        if let Some(grant) = self.permission_gap(req.batch.steps.iter().map(|s| &s.stmt), who) {
            return http::Response::text(403, &format!("not permitted: {grant}"));
        }
        let stream = match self.resume(req.baton.as_deref(), who) {
            Ok(s) => s,
            Err(e) => return self.cursor_body(None, vec![CursorEntry::Error { error: e.message }]),
        };

        let entries = if req.batch.replication_index.is_some() {
            vec![CursorEntry::Error {
                error: "replication is not served".into(),
            }]
        } else if req.batch.steps.len() != limits::MAX_CURSOR_STEPS {
            vec![CursorEntry::Error {
                error: "a cursor batch must hold exactly one statement".into(),
            }]
        } else {
            let step = &req.batch.steps[0];
            if step.condition.is_some() {
                vec![CursorEntry::Error {
                    error: "a condition on a single step".into(),
                }]
            } else {
                match self.run_stmt(&stream, &step.stmt, who) {
                    Ok(done) => {
                        let mut out = vec![CursorEntry::StepBegin {
                            step: 0,
                            cols: done.cols,
                        }];
                        for row in done.rows {
                            out.push(CursorEntry::Row { row });
                        }
                        out.push(CursorEntry::StepEnd {
                            affected_row_count: done.affected,
                            last_inserted_rowid: done.last_rowid.map(|i| i.to_string()),
                        });
                        out
                    }
                    // The client surfaces this from `rows.next()`, not from `query()`: a step
                    // error is a 200 with an error entry, never a transport failure.
                    Err(error) => vec![
                        CursorEntry::StepBegin {
                            step: 0,
                            cols: Vec::<Col>::new(),
                        },
                        CursorEntry::StepError { step: 0, error },
                    ],
                }
            }
        };

        let baton = match self.park_or_close(stream, false) {
            Ok(baton) => baton,
            Err(e) => {
                return self.cursor_body(None, vec![CursorEntry::Error { error: e.message }]);
            }
        };
        self.cursor_body(baton, entries)
    }

    /// A cursor response: the baton line, then one line per entry.
    ///
    /// Sent with a `Content-Length` rather than chunked. The pinned client reads lines from the
    /// body either way, and a server that does not implement chunked encoding cannot get it wrong.
    /// No `replication_index` entry is emitted: the client has no such variant, and a server that
    /// sends one is betting the client stops reading first.
    fn cursor_body(&self, baton: Option<String>, entries: Vec<CursorEntry>) -> http::Response {
        let mut body =
            serde_json::to_string(&CursorHead { baton, base_url: None }).expect("the head always serializes");
        body.push('\n');
        for entry in &entries {
            body.push_str(&serde_json::to_string(entry).expect("an entry always serializes"));
            body.push('\n');
        }
        http::Response {
            status: 200,
            content_type: "text/plain",
            body: body.into_bytes(),
        }
    }

    // ---- shared ----------------------------------------------------------------------------

    /// Keep the stream only while it is holding something, and say so with the baton.
    ///
    /// A stream in autocommit is holding nothing: no transaction, no write lock, nothing the next
    /// request needs. Closing it and answering with a null baton costs a connection per
    /// autocommit statement and buys a server whose memory is bounded by how many transactions are
    /// genuinely open rather than by how politely clients return their batons. The protocol allows
    /// it — a null baton means the stream is closed, and the pinned client simply starts a new one
    /// — and `sqld`, which parks every stream until it expires, is the version we are not copying.
    fn park_or_close(&self, mut stream: Stream, closed: bool) -> Result<Option<String>, Error> {
        if closed {
            streams::rollback_and_drop(stream);
            return Ok(None);
        }
        match stream.conn.is_autocommit() {
            Ok(true) => Ok(None), // nothing held: the connection goes with the answer
            Ok(false) => {
                // after an advance the holder is no longer the writer: nothing extends its hold
                if !stream.advanced.get() {
                    stream.last_used = Instant::now();
                }
                self.streams
                    .lock()
                    .expect("stream table")
                    .park(stream)
                    .map(Some)
                    .map_err(|e| Error::new("PLASMA_CORE_REFUSED", e.message()))
            }
            // We cannot tell whether it holds a transaction, so we do not keep it.
            Err(e) => {
                streams::rollback_and_drop(stream);
                Err(exec::engine_error(&e))
            }
        }
    }

    /// Resume the stream a baton names, or open a new one when there is no baton.
    fn resume(&self, baton: Option<&str>, who: &Authenticated) -> Result<Stream, Error> {
        let slot = who.slot.as_deref();
        match baton {
            Some(baton) => {
                let mut table = self.streams.lock().expect("stream table");
                table
                    .take(baton, &who.identity, slot)
                    .map_err(|e: BatonError| Error::new("PLASMA_CORE_NO_STREAM", e.message()))
            }
            None => self.new_stream(&who.identity, slot),
        }
    }

    /// The first grant a pipeline asks for and this token does not hold.
    ///
    /// Only the statements the allowlist *accepts* are checked: one it refuses is refused on its
    /// own terms, per step, as it was before capabilities existed — a statement we will not serve
    /// to anybody is not a permission question.
    fn unpermitted(&self, req: &PipelineReq, who: &Authenticated) -> Option<Grant> {
        let stmts = req.requests.iter().flat_map(|r| match r {
            StreamReq::Batch { batch } => batch.steps.iter().map(|s| &s.stmt).collect::<Vec<_>>(),
            // `get_autocommit` and `close` run no SQL, so they need no grant. `tx` is asked for by
            // the `BEGIN`/`COMMIT`/`ROLLBACK` statements themselves, not by closing a stream.
            _ => Vec::new(),
        });
        self.permission_gap(stmts, who)
    }

    /// The same question for any run of statements, so the cursor route and the pipeline route
    /// cannot drift into asking it differently.
    ///
    /// The grant is returned owned: it is borrowed from the allowlist, which the caller stops
    /// borrowing the moment this returns, and a token by definition does not hold the grant it is
    /// missing — so there is nothing longer-lived to point at.
    fn permission_gap<'a>(&self, stmts: impl Iterator<Item = &'a Stmt>, who: &Authenticated) -> Option<Grant> {
        // A flipback token is that grant alone, with no slot, and reaches one statement.
        let flipback = who.grants.contains(&Grant::Flipback);
        let pure = who.grants.len() == 1 && who.slot.is_none();
        for stmt in stmts {
            let Ok(needed) = self.allow.check(&stmt.sql, stmt.args.len()) else {
                continue;
            };
            let missing = if flipback {
                let permitted = pure && self.allow.is_advance(&stmt.sql);
                if !permitted {
                    eprintln!("store flipback REFUSED identity={:?}: not permitted", who.identity);
                }
                (!permitted).then(|| needed.first()).flatten()
            } else {
                who.missing(needed)
            };
            if let Some(missing) = missing {
                // Found by identity, named by grant: the request log says who, the body says only
                // what was wanted, and neither says what else the token holds (S16).
                return Some(missing.clone());
            }
        }
        None
    }

    /// One statement: refuse what we do not serve, then run what we do.
    fn run_stmt(&self, stream: &Stream, stmt: &Stmt, who: &Authenticated) -> Result<exec::Executed, Error> {
        if stmt.sql_id.is_some() {
            return Err(Error::new("PLASMA_CORE_REFUSED", "stored SQL is not served"));
        }
        if !stmt.named_args.is_empty() {
            return Err(Error::new("PLASMA_CORE_REFUSED", "named arguments are not served"));
        }
        if stmt.replication_index.is_some() {
            return Err(Error::new("PLASMA_CORE_REFUSED", "replication is not served"));
        }
        if let Err(refused) = self.allow.check(&stmt.sql, stmt.args.len()) {
            // The statement goes to the log, not to the answer: it is our own SQL (the allowlist
            // is a list of it), it carries no arguments, and an operator chasing a refusal needs
            // to see which statement was refused rather than only that one was.
            eprintln!("store refused ({} args): {}", stmt.args.len(), stmt.sql);
            return Err(Error::new("PLASMA_CORE_REFUSED", refused.0));
        }
        let want_rows = stmt.want_rows.unwrap_or(true);
        let advance = self.allow.is_advance(&stmt.sql);
        if advance
            && !who.grants.contains(&Grant::Flipback)
            && !matches!(stmt.args.first(), Some(Value::Text(s)) if s == "blue" || s == "green")
        {
            return Err(Error::new("fenced", "slot must be blue or green"));
        }
        if who.grants.contains(&Grant::Flipback) {
            // the gate let only the advance through; checked again where it runs
            if !advance {
                return Err(Error::new("flipback", "flipback: statement not permitted"));
            }
            let from = active_slot(&stream.conn).ok().flatten();
            let out = flipback(&stream.conn, stmt, want_rows, now_secs());
            match &out {
                Ok(_) => eprintln!(
                    "store flipback USED identity={:?} from={from:?} args={:?}",
                    who.identity, stmt.args
                ),
                Err(e) => eprintln!(
                    "store flipback REFUSED identity={:?} from={from:?} args={:?}: {}",
                    who.identity, stmt.args, e.message
                ),
            }
            return out;
        }
        self.run_fenced(stream, stmt, want_rows)
    }

    /// A-167 store fence. Unarmed (no `meta.fence_armed` and no `fence` row) runs as before.
    /// Armed, a write needs the stream's slot to be the row's slot, decided under the write lock:
    /// an open transaction holds it (`BEGIN IMMEDIATE`), an autocommit write is wrapped in one.
    fn run_fenced(&self, stream: &Stream, stmt: &Stmt, want_rows: bool) -> Result<exec::Executed, Error> {
        let run = || {
            let done = exec::run(&stream.conn, &stmt.sql, &stmt.args, want_rows)?;
            if self.allow.is_advance(&stmt.sql) {
                // An advance that moves nothing is refused, so what shares its transaction is
                // never committed without it. A guest cannot count rows, so it is done here.
                if done.affected != 1 {
                    stream.fenced.set(true);
                    return Err(Error::new(
                        "fenced",
                        "fenced: the epoch is not the expected one, or the slot is already active",
                    ));
                }
                stream.advanced.set(true);
                // the server's clock, in the same transaction, starts the flip-back window
                let at = [Value::Integer(now_secs())];
                let stamp = "UPDATE fence SET advanced_at = ?1, flipback_used_at = NULL WHERE id = 1";
                if let Err(e) = exec::run(&stream.conn, stamp, &at, false) {
                    stream.fenced.set(true);
                    return Err(e);
                }
            }
            Ok(done)
        };
        // a rollback is always allowed
        let word = self.allow.tx_word(&stmt.sql);
        if word == Some(TxWord::Rollback) {
            return run();
        }
        if stream.fenced.get() {
            return Err(Error::new(
                "fenced",
                "fenced: an earlier statement on this stream was refused",
            ));
        }
        let in_tx = !stream.conn.is_autocommit().map_err(|e| exec::engine_error(&e))?;
        if !in_tx {
            stream.read_only.set(false);
            stream.advanced.set(false);
        }
        if stream.advanced.get() && word != Some(TxWord::Commit) {
            stream.fenced.set(true);
            control(&stream.conn, "ROLLBACK")?;
            return Err(Error::new("fenced", "fenced: only COMMIT may follow an advance"));
        }
        if stream.read_only.get() {
            return self.run_read_only(stream, stmt, want_rows);
        }
        if !in_tx && word == Some(TxWord::Begin) {
            let done = run()?;
            self.release_if_not_writer(stream)?;
            return Ok(done);
        }
        let class = self.allow.fence_class(&stmt.sql);
        if class == FenceClass::Free {
            return run();
        }
        let own_tx = !in_tx;
        if own_tx {
            control(&stream.conn, "BEGIN IMMEDIATE")?;
        }
        // armed and the row are both read under the write lock, so arming cannot slip in between
        let allowed = (|| -> Result<bool, Error> {
            if !(self.require_fence || fence_armed(&stream.conn)?) {
                // an unarmed store has no row to advance (and may have no fence table)
                return Ok(!self.allow.is_advance(&stmt.sql));
            }
            if let FenceClass::Index(name) = &class
                && index_exists(&stream.conn, name)?
            {
                return Ok(true);
            }
            Ok(stream.slot.is_some() && active_slot(&stream.conn)? == stream.slot)
        })();
        let out = match allowed {
            Ok(true) => run(),
            Ok(false) => {
                stream.fenced.set(true);
                Err(Error::new("fenced", "fenced: this slot is not the active writer"))
            }
            // unreadable fence state refuses
            Err(e) => {
                stream.fenced.set(true);
                Err(e)
            }
        };
        if stream.fenced.get() {
            // nothing of a refused transaction is committed
            control(&stream.conn, "ROLLBACK")?;
        } else if own_tx {
            let end = control(&stream.conn, if out.is_ok() { "COMMIT" } else { "ROLLBACK" });
            if out.is_ok() {
                end?;
            }
        }
        out
    }

    /// A-167: only the active writer keeps the write lock a `BEGIN IMMEDIATE` took. The row is
    /// read under that lock; any other slot's transaction is restarted as a deferred one, so it
    /// holds no write lock however long it lives.
    fn release_if_not_writer(&self, stream: &Stream) -> Result<(), Error> {
        let writer = (|| -> Result<bool, Error> {
            if !(self.require_fence || fence_armed(&stream.conn)?) {
                return Ok(true);
            }
            Ok(stream.slot.is_some() && active_slot(&stream.conn)? == stream.slot)
        })();
        // unreadable fence state is not the writer
        if !matches!(writer, Ok(true)) {
            control(&stream.conn, "ROLLBACK")?;
            control(&stream.conn, "BEGIN")?;
            stream.read_only.set(true);
        }
        Ok(())
    }

    /// One statement of a non-writer's transaction. Reads and `COMMIT` run; the open path's
    /// no-op statements are answered without running, because running one takes the write lock;
    /// everything else is refused.
    fn run_read_only(&self, stream: &Stream, stmt: &Stmt, want_rows: bool) -> Result<exec::Executed, Error> {
        let noop = match self.allow.read_only_class(&stmt.sql) {
            ReadOnlyClass::Run => return exec::run(&stream.conn, &stmt.sql, &stmt.args, want_rows),
            ReadOnlyClass::Table(name) => table_exists(&stream.conn, &name)?,
            ReadOnlyClass::Index(name) => index_exists(&stream.conn, &name)?,
            ReadOnlyClass::Stamp(key) => is_stamped(&stream.conn, key)?,
            ReadOnlyClass::Refuse => false,
        };
        if noop {
            return Ok(exec::Executed {
                cols: Vec::new(),
                rows: Vec::new(),
                affected: 0,
                last_rowid: None,
            });
        }
        stream.fenced.set(true);
        control(&stream.conn, "ROLLBACK")?;
        Err(Error::new("fenced", "fenced: this slot is not the active writer"))
    }

    fn one_error(&self, error: Error) -> http::Response {
        http::Response::json(
            200,
            &PipelineResp {
                baton: None,
                base_url: None,
                results: vec![StreamResult::Error { error }],
            },
        )
    }

    /// Verify a request's `Authorization` header.
    pub fn authenticate(&self, header: Option<&str>) -> Result<Authenticated, auth::AuthError> {
        self.keys
            .read()
            .expect("identities")
            .verify_header(header, now_secs(), &self.audience)
    }
}

// ---- small shared helpers ------------------------------------------------------------------

/// A fence table made by an earlier slice has no `flipback_used_at`, and `CREATE TABLE IF NOT
/// EXISTS` leaves it alone, so every advance and flip back would be refused. Add the column when
/// a probe read fails; a second call finds it and does nothing. Any other failure is returned.
fn ensure_fence_columns(conn: &turso::Connection) -> Result<(), Error> {
    repair_column(
        || first(conn, "SELECT flipback_used_at FROM fence LIMIT 1", &[]).is_ok(),
        || control(conn, "ALTER TABLE fence ADD COLUMN flipback_used_at INTEGER"),
    )
}

/// Add a column that a probe read says is missing. The probe cannot tell a missing column from a
/// read that failed for another reason, so a failed ALTER is not final: the column is probed
/// once more, and if it reads now the table was good and nothing is wrong. Only a column that is
/// still unreadable after a failed ALTER is an error, and that stops the store from starting.
fn repair_column(mut present: impl FnMut() -> bool, alter: impl FnOnce() -> Result<(), Error>) -> Result<(), Error> {
    if present() {
        return Ok(());
    }
    match alter() {
        Ok(()) => Ok(()),
        Err(_) if present() => Ok(()),
        Err(e) => Err(e),
    }
}

/// At open: bring an existing fence table up to the current shape. No table means the fence was
/// never armed, and nothing is created.
fn ensure_fence_shape(conn: &turso::Connection) -> Result<(), Error> {
    if table_exists(conn, "fence")? {
        ensure_fence_columns(conn)?;
    }
    Ok(())
}

fn control(conn: &turso::Connection, sql: &str) -> Result<(), Error> {
    exec::run(conn, sql, &[], false).map(|_| ())
}

fn first(conn: &turso::Connection, sql: &str, args: &[Value]) -> Result<Option<Value>, Error> {
    let done = exec::run(conn, sql, args, true)?;
    Ok(done.rows.into_iter().next().and_then(|r| r.into_iter().next()))
}

/// Longest time after an advance in which the driver token may undo it.
const FLIPBACK_WINDOW_SECS: i64 = 900;

/// Why the driver token may not move the row to `target`; `Ok` when it may.
fn flipback_rule(target: &Value, prev: &Value, advanced_at: &Value, now: i64) -> Result<(), &'static str> {
    let (Value::Text(target), Value::Text(prev)) = (target, prev) else {
        return Err("no advance to undo");
    };
    if target != prev {
        return Err("not the previous slot");
    }
    match advanced_at {
        Value::Integer(at) if (0..=FLIPBACK_WINDOW_SECS).contains(&(now - at)) => Ok(()),
        _ => Err("outside the window after the last advance"),
    }
}

/// The driver token's advance, in its own transaction. Success clears `prev`, so it cannot be
/// used to flip again.
fn flipback(conn: &turso::Connection, stmt: &Stmt, want_rows: bool, now: i64) -> Result<exec::Executed, Error> {
    let refuse = |why: &str| Error::new("flipback", format!("flipback: {why}"));
    if !conn.is_autocommit().map_err(|e| exec::engine_error(&e))? {
        return Err(refuse("not inside a transaction"));
    }
    control(conn, "BEGIN IMMEDIATE")?;
    let done = (|| {
        if !table_exists(conn, "fence")? {
            return Err(refuse("the fence is not armed"));
        }
        let sql = "SELECT prev, advanced_at FROM fence WHERE id = 1";
        let row = exec::run(conn, sql, &[], true)?.rows.into_iter().next();
        let (Some(row), Some(target)) = (row, stmt.args.first()) else {
            return Err(refuse("the fence is not armed"));
        };
        let [prev, advanced_at] = row.as_slice() else {
            return Err(refuse("unreadable fence row"));
        };
        flipback_rule(target, prev, advanced_at, now).map_err(refuse)?;
        let done = exec::run(conn, &stmt.sql, &stmt.args, want_rows)?;
        if done.affected != 1 {
            return Err(refuse("epoch is not the expected one"));
        }
        // the restored slot reads this and records that the driver token was used
        let used = "UPDATE fence SET prev = NULL, advanced_at = NULL, flipback_used_at = ?1 WHERE id = 1";
        exec::run(conn, used, &[Value::Integer(now)], false)?;
        Ok(done)
    })();
    match done {
        Ok(done) => {
            control(conn, "COMMIT")?;
            Ok(done)
        }
        Err(e) => {
            control(conn, "ROLLBACK")?;
            Err(e)
        }
    }
}

fn schema_has(conn: &turso::Connection, kind: &str, name: &str) -> Result<bool, Error> {
    let sql = "SELECT 1 FROM sqlite_schema WHERE type = ?1 AND name = ?2";
    let args = [Value::Text(kind.into()), Value::Text(name.into())];
    Ok(first(conn, sql, &args)?.is_some())
}

fn table_exists(conn: &turso::Connection, name: &str) -> Result<bool, Error> {
    schema_has(conn, "table", name)
}

fn index_exists(conn: &turso::Connection, name: &str) -> Result<bool, Error> {
    schema_has(conn, "index", name)
}

/// The row's slot; `None` when there is no readable row.
fn active_slot(conn: &turso::Connection) -> Result<Option<String>, Error> {
    if !table_exists(conn, "fence")? {
        return Ok(None);
    }
    Ok(match first(conn, "SELECT slot FROM fence WHERE id = 1", &[])? {
        Some(Value::Text(value)) => Some(value),
        _ => None,
    })
}

/// Armed when the marker or the row is there: a marker with no row refuses every write.
fn fence_armed(conn: &turso::Connection) -> Result<bool, Error> {
    if table_exists(conn, "meta")? && first(conn, "SELECT 1 FROM meta WHERE key = 'fence_armed'", &[])?.is_some() {
        return Ok(true);
    }
    Ok(active_slot(conn)?.is_some())
}

/// Seconds since the Unix epoch. A clock that is before the epoch is a broken clock, and token
/// checks would be meaningless, so it is treated as 0 and every token then looks expired.
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Drive one engine future to completion on this thread.
///
/// The engine's futures make progress when polled — it does its own IO — so this is all the
/// runtime the server needs, and the repository stays free of one. The first polls spin, then it
/// sleeps in short naps so a slow statement does not burn a core.
pub fn drive<F: Future>(fut: F) -> F::Output {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = pin!(fut);
    let mut spins = 0u32;
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        spins += 1;
        if spins < 64 {
            std::thread::yield_now();
        } else {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}

/// Standard base64, unpadded on the way out (what the client emits), padding tolerated on the way
/// in (what it accepts).
pub fn b64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes)
}

pub fn b64_decode(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(text.trim_end_matches('='))
        .ok()
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(text: &str) -> Result<Vec<u8>, auth::AuthError> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| auth::AuthError::Malformed)
}

/// Make `Value` reachable for tests that build requests.
pub use protocol::Value as WireValue;

/// Whether `meta` holds `key`. A fresh store has no `meta` yet: that is "not stamped" (fenced),
/// not a SQL error.
fn is_stamped(conn: &turso::Connection, key: &str) -> Result<bool, Error> {
    let args = [Value::Text(key.into())];
    Ok(table_exists(conn, "meta")? && first(conn, "SELECT 1 FROM meta WHERE key = ?1", &args)?.is_some())
}

#[cfg(test)]
mod flipback_rule_tests {
    use super::*;

    #[test]
    fn only_to_the_previous_slot_within_the_window() {
        let blue = Value::Text("blue".into());
        let green = Value::Text("green".into());
        let at = Value::Integer(1000);
        assert!(flipback_rule(&blue, &blue, &at, 1000).is_ok());
        assert!(flipback_rule(&blue, &blue, &at, 1900).is_ok());
        assert!(flipback_rule(&blue, &blue, &at, 1901).is_err());
        assert!(flipback_rule(&blue, &blue, &at, 999).is_err());
        assert!(flipback_rule(&green, &blue, &at, 1000).is_err());
        assert!(flipback_rule(&blue, &Value::Null, &at, 1000).is_err());
        assert!(flipback_rule(&blue, &blue, &Value::Null, 1000).is_err());
    }
}

#[cfg(test)]
mod fence_state_tests {
    use super::*;

    #[test]
    fn a_marker_with_no_row_is_armed_with_no_writer() {
        let db = drive(turso::Builder::new_local(":memory:").build()).expect("db");
        let conn = db.connect().expect("conn");
        control(&conn, "CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER)").expect("meta");
        assert!(!fence_armed(&conn).expect("read"));
        control(&conn, "INSERT INTO meta(key, value) VALUES ('fence_armed', 1)").expect("marker");
        assert!(fence_armed(&conn).expect("read"));
        assert_eq!(active_slot(&conn).expect("read"), None);
    }

    #[test]
    fn a_stamp_is_absent_on_a_store_with_no_meta_table() {
        let db = drive(turso::Builder::new_local(":memory:").build()).expect("db");
        let conn = db.connect().expect("conn");
        assert!(!is_stamped(&conn, "schema_v").expect("no meta is not an error"));
        control(&conn, "CREATE TABLE meta (key TEXT PRIMARY KEY, value NOT NULL)").expect("meta");
        assert!(!is_stamped(&conn, "schema_v").expect("read"));
        control(&conn, "INSERT INTO meta(key, value) VALUES ('schema_v', 53)").expect("stamp");
        assert!(is_stamped(&conn, "schema_v").expect("read"));
        assert!(!is_stamped(&conn, "nonce_epoch").expect("read"));
    }

    #[test]
    fn a_fence_table_from_an_earlier_slice_gains_the_flipback_column() {
        let db = drive(turso::Builder::new_local(":memory:").build()).expect("db");
        let conn = db.connect().expect("conn");
        control(
            &conn,
            "CREATE TABLE fence (id INTEGER PRIMARY KEY, slot TEXT NOT NULL, epoch INTEGER NOT NULL, prev TEXT, advanced_at INTEGER)",
        )
        .expect("old shape");
        control(&conn, "INSERT INTO fence(id, slot, epoch) VALUES (1, 'blue', 1)").expect("row");
        assert!(control(&conn, "UPDATE fence SET flipback_used_at = 5 WHERE id = 1").is_err());
        ensure_fence_columns(&conn).expect("add");
        control(&conn, "UPDATE fence SET flipback_used_at = 5 WHERE id = 1").expect("column is there");
        ensure_fence_columns(&conn).expect("second call is a no-op");
        let kept = first(&conn, "SELECT slot FROM fence WHERE id = 1", &[]).expect("read");
        assert_eq!(kept, Some(Value::Text("blue".into())));
    }

    #[test]
    fn open_repairs_an_old_fence_table_and_leaves_a_missing_one_alone() {
        let db = drive(turso::Builder::new_local(":memory:").build()).expect("db");
        let conn = db.connect().expect("conn");
        ensure_fence_shape(&conn).expect("no table is fine");
        assert!(!table_exists(&conn, "fence").expect("read"), "nothing is created");
        control(
            &conn,
            "CREATE TABLE fence (id INTEGER PRIMARY KEY, slot TEXT NOT NULL, epoch INTEGER NOT NULL, prev TEXT, advanced_at INTEGER)",
        )
        .expect("old shape");
        ensure_fence_shape(&conn).expect("repair");
        control(&conn, "UPDATE fence SET flipback_used_at = 5 WHERE id = 1").expect("column is there");
    }

    /// The unit test above calls the helper; this one proves `Server::open` calls it, through a
    /// real close and reopen of an encrypted file.
    #[test]
    fn a_reopened_server_repairs_an_old_fence_table() {
        use sha2::{Digest as _, Sha256};
        let dir = std::env::temp_dir().join(format!("plasma-core-fence-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("test dir");
        // removed on every exit, a failed assert included
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let path = dir.join("bus.db").to_string_lossy().into_owned();
        // derived per run, never a committed key
        let mut h = Sha256::new();
        h.update(b"fence open test");
        h.update(std::process::id().to_be_bytes());
        h.update(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
                .to_be_bytes(),
        );
        let key = hex::encode(h.finalize());
        let open = || {
            Server::open(Config {
                listen: "127.0.0.1:0".to_string(),
                db_path: path.clone(),
                cipher: Cipher::Aes256Gcm,
                key: DbKey::from_hex(&key).expect("key"),
                identities: Identities::Fixed(Keys::from_pairs(&[])),
                database_name: "fence-open-test".to_string(),
                max_streams: 1,
                require_fence: false,
            })
            .expect("the server opens")
        };
        let server = open();
        let conn = server.db.connect().expect("conn");
        control(&conn, "DROP TABLE IF EXISTS fence").expect("drop");
        control(
            &conn,
            "CREATE TABLE fence (id INTEGER PRIMARY KEY, slot TEXT NOT NULL, epoch INTEGER NOT NULL, prev TEXT, advanced_at INTEGER)",
        )
        .expect("old shape");
        control(&conn, "INSERT INTO fence(id, slot, epoch) VALUES (1, 'blue', 1)").expect("row");
        assert!(control(&conn, "UPDATE fence SET flipback_used_at = 5 WHERE id = 1").is_err());
        drop(conn);
        drop(server);

        let server = open();
        let conn = server.db.connect().expect("conn");
        control(&conn, "UPDATE fence SET flipback_used_at = 5 WHERE id = 1").expect("open added the column");
        let kept = first(&conn, "SELECT slot FROM fence WHERE id = 1", &[]).expect("read");
        assert_eq!(kept, Some(Value::Text("blue".into())));
        drop(conn);
        drop(server);
    }

    /// The failed-repair path that stops `Server::open`: a column that is missing and cannot be
    /// added (a read-only or restored file) is an error, and a probe that failed for another
    /// reason on a good table is not. The open path maps this error to `OpenError::Database`.
    #[test]
    fn a_repair_that_cannot_add_the_column_fails_and_a_false_alarm_does_not() {
        use std::cell::Cell;
        let refused = || {
            Err(Error::new(
                "PLASMA_CORE_UNAVAILABLE",
                "attempt to write a readonly database",
            ))
        };
        assert!(
            repair_column(|| false, refused).is_err(),
            "still missing after a failed ALTER"
        );
        assert!(repair_column(|| true, || panic!("no ALTER on a good table")).is_ok());
        assert!(repair_column(|| false, || Ok(())).is_ok(), "added");
        let probes = Cell::new(0);
        let flaky = || {
            probes.set(probes.get() + 1);
            probes.get() > 1
        };
        assert!(
            repair_column(flaky, refused).is_ok(),
            "the probe failed once; the column was there"
        );
        assert_eq!(probes.get(), 2);
    }
}

/// R8 of the shadow rehearsal, without a shadow database: a store file with the pre-v1.3 fence
/// table is built with raw SQL and put through `Server::open`, once writable and once not.
#[cfg(test)]
mod old_shape_open_tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    /// Removes the test directory on every exit, a failed assert included.
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Ok(entries) = std::fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ = std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o600));
                }
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Fixture {
        _cleanup: Cleanup,
        path: String,
        key: String,
    }

    impl Fixture {
        fn new(label: &str) -> Fixture {
            let dir = std::env::temp_dir().join(format!("plasma-core-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("test dir");
            let path = dir.join("bus.db").to_string_lossy().into_owned();
            // derived per run, never a committed key
            let mut h = Sha256::new();
            h.update(label.as_bytes());
            h.update(std::process::id().to_be_bytes());
            h.update(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
                    .to_be_bytes(),
            );
            Fixture {
                _cleanup: Cleanup(dir),
                path,
                key: hex::encode(h.finalize()),
            }
        }

        fn open(&self) -> Result<Server, OpenError> {
            Server::open(Config {
                listen: "127.0.0.1:0".to_string(),
                db_path: self.path.clone(),
                cipher: Cipher::Aes256Gcm,
                key: DbKey::from_hex(&self.key).expect("key"),
                identities: Identities::Fixed(Keys::from_pairs(&[])),
                database_name: "old-shape-test".to_string(),
                max_streams: 1,
                require_fence: false,
            })
        }

        /// Create the file, then rewrite its fence table to the pre-v1.3 shape (no
        /// `flipback_used_at`) holding an armed row, all with raw SQL.
        fn build_old_shape(&self) {
            let Ok(server) = self.open() else {
                panic!("first open creates the file");
            };
            let conn = server.db.connect().expect("conn");
            control(&conn, "DROP TABLE IF EXISTS fence").expect("drop");
            control(
                &conn,
                "CREATE TABLE fence (id INTEGER PRIMARY KEY, slot TEXT NOT NULL, epoch INTEGER NOT NULL, prev TEXT, advanced_at INTEGER)",
            )
            .expect("old shape");
            control(
                &conn,
                "INSERT INTO fence(id, slot, epoch, prev, advanced_at) VALUES (1, 'green', 7, 'blue', 1234)",
            )
            .expect("armed row");
            assert!(
                control(&conn, "UPDATE fence SET flipback_used_at = 1 WHERE id = 1").is_err(),
                "the fixture really lacks the column"
            );
            drop(conn);
            drop(server);
        }
    }

    /// R8(a): a writable pre-v1.3 file is repaired at open, the armed row is untouched, and a
    /// further open is a no-op.
    #[test]
    fn a_writable_pre_v13_store_is_repaired_at_open_and_keeps_its_row() {
        let fx = Fixture::new("old-shape-rw");
        fx.build_old_shape();
        for round in 0..2 {
            let Ok(server) = fx.open() else {
                panic!("open {round} repairs and starts");
            };
            let conn = server.db.connect().expect("conn");
            control(&conn, "UPDATE fence SET flipback_used_at = 5 WHERE id = 1").expect("column present");
            for (col, want) in [
                ("slot", Value::Text("green".into())),
                ("epoch", Value::Integer(7)),
                ("prev", Value::Text("blue".into())),
                ("advanced_at", Value::Integer(1234)),
                ("flipback_used_at", Value::Integer(5)),
            ] {
                let got = first(&conn, &format!("SELECT {col} FROM fence WHERE id = 1"), &[]).expect("read");
                assert_eq!(got, Some(want), "{col} after open {round}");
            }
        }
    }

    /// R8(b): a pre-v1.3 file that cannot be written does not start. Skipped where the file stays
    /// writable despite the permission bits (a build run as root).
    #[test]
    fn a_read_only_pre_v13_store_refuses_to_open() {
        let fx = Fixture::new("old-shape-ro");
        fx.build_old_shape();
        let mut perms = std::fs::metadata(&fx.path).expect("file").permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&fx.path, perms).expect("chmod");
        // Fail loudly, never skip: a root runner ignores the mode bits, and a silent early return
        // would show this test green without having tested anything.
        assert!(
            std::fs::OpenOptions::new().write(true).open(&fx.path).is_err(),
            "R8b cannot run: the file is still writable (a root runner ignores the read-only bit); \
             run this test as a non-root user"
        );
        match fx.open().err() {
            // The build service ran this as non-root and the refusal came from opening the file
            // itself (permission denied), before any fence repair. The repair's own read-only
            // branch is covered directly by the repair_column tests above.
            Some(OpenError::Database(msg)) => assert!(
                msg.to_lowercase().contains("permission denied"),
                "a read-only store must be refused because the file cannot be opened for writing: {msg}"
            ),
            Some(_) => panic!("wrong error kind: the open must fail as a database error"),
            None => panic!("a store that cannot flip back must not start"),
        }
    }
}
