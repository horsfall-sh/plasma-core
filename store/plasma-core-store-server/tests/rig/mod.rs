// SPDX-License-Identifier: AGPL-3.0-only

//! The shared test rig: a real server on a real socket, driven by a hand-written hrana client.
//!
//! Two deliberate choices.
//!
//! **The client is ours, not libsql's.** The tests speak the bytes the recorded capture shows, so
//! the suite proves the server against the measured protocol rather than against a client's idea
//! of it — and plasma-core keeps shipping no libsql dependency. The end-to-end check against the real
//! pinned client is a pre-release probe, run by hand with its output recorded; it is not shipped.
//!
//! **The rig throws away `affected_row_count` and `last_inserted_rowid`.** The pinned client never
//! reports them to a guest on this path (measured: `docs/design/store-server-l1.md` §3 fact 4), so
//! a test that read them would be testing something no bus can see. Every helper here blanks them,
//! which makes the hard invariant — the store is correct without affected-row counts — a property
//! of the harness rather than a promise in a comment.
#![allow(dead_code)]

use ed25519_dalek::{Signer as _, SigningKey};
use plasma_core_store_server::auth::Keys;
use plasma_core_store_server::sql::Allowlist;
use plasma_core_store_server::{Config, Identities, Server, http};
use plasma_core_store_turso::{Cipher, DbKey};
use sha2::{Digest as _, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

pub const DATABASE: &str = "test-bus";
pub const IDENTITY: &str = "bus-a";
pub const OTHER_IDENTITY: &str = "bus-b";

pub struct World {
    pub dir: PathBuf,
    pub addr: String,
    /// The same server the socket serves, so a test can look at its stream table directly.
    pub server: Arc<Server>,
    pub signer: SigningKey,
    pub other_signer: SigningKey,
    pub db_path: String,
    pub max_streams: usize,
    /// Set only for a world whose identities came from a file, which is what a reload needs.
    pub identities_path: Option<PathBuf>,
    stop: Arc<AtomicBool>,
}

/// 32 bytes derived from the test name and the clock: a database key is never a committed fixture.
fn key_hex(name: &str) -> String {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
            .to_be_bytes(),
    );
    h.update(std::process::id().to_be_bytes());
    hex::encode(h.finalize())
}

fn signing_key(seed: &str) -> SigningKey {
    let mut h = Sha256::new();
    h.update(b"plasma-core-store-server test identity");
    h.update(seed.as_bytes());
    let bytes: [u8; 32] = h.finalize().into();
    SigningKey::from_bytes(&bytes)
}

/// Start a server on an ephemeral port with a fresh encrypted database and two known identities.
pub fn world(name: &str) -> World {
    world_with(name, 8)
}

/// The same, with a chosen bound on the stream table.
pub fn world_with(name: &str, max_streams: usize) -> World {
    spawn(name, max_streams, false, false)
}

/// The same, with the two identities written to a file the server reads — the only shape in which
/// a reload means anything, because `Identities::Fixed` has no file to re-read.
pub fn world_on_disk(name: &str) -> World {
    spawn(name, 8, true, false)
}

/// A server configured with `require_fence`.
#[allow(dead_code)]
pub fn world_requiring_fence(name: &str) -> World {
    spawn(name, 8, false, true)
}

fn spawn(name: &str, max_streams: usize, on_disk: bool, require_fence: bool) -> World {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test dir");
    let db_path = dir.join("bus.db").to_string_lossy().into_owned();

    let signer = signing_key(&format!("{name}-a"));
    let other_signer = signing_key(&format!("{name}-b"));
    let keys = Keys::from_pairs(&[
        (IDENTITY, signer.verifying_key()),
        (OTHER_IDENTITY, other_signer.verifying_key()),
    ]);

    let identities_path = on_disk.then(|| {
        let path = dir.join("identities");
        std::fs::write(
            &path,
            identities_file(&[(IDENTITY, &signer), (OTHER_IDENTITY, &other_signer)]),
        )
        .expect("identities file");
        path
    });

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let server = Arc::new(
        Server::open(Config {
            listen: addr.clone(),
            db_path: db_path.clone(),
            cipher: Cipher::Aes256Gcm,
            key: DbKey::from_hex(&key_hex(name)).expect("key"),
            identities: match &identities_path {
                Some(path) => Identities::File(path.clone()),
                None => Identities::Fixed(keys),
            },
            database_name: DATABASE.to_string(),
            max_streams,
            require_fence,
        })
        .expect("the server opens"),
    );
    let stop = Arc::new(AtomicBool::new(false));
    {
        let server = server.clone();
        let stop = stop.clone();
        std::thread::spawn(move || http::serve(server, listener, stop));
    }
    World {
        dir,
        addr,
        server,
        signer,
        other_signer,
        db_path,
        stop,
        max_streams,
        identities_path,
    }
}

/// The `identity <64 hex>` lines `Keys::load` parses.
pub fn identities_file(pairs: &[(&str, &SigningKey)]) -> String {
    pairs
        .iter()
        .map(|(id, k)| format!("{id} {}\n", hex::encode(k.verifying_key().to_bytes())))
        .collect()
}

impl World {
    /// The audience this server's tokens must name: `test-bus@<instance>/<epoch>`, read off the
    /// open database rather than assembled here, because assembling it here would be a second
    /// implementation of the thing under test.
    pub fn audience(&self) -> String {
        self.server.audience().to_string()
    }

    /// Every grant the wire protocol needs — what a bus holds, and what `mint-token --caps bus`
    /// expands to. Derived from the allowlist, so a template that gains a table gains its grant
    /// here too and the suite does not quietly stop exercising it.
    pub fn bus_caps() -> Vec<String> {
        Allowlist::new()
            .expect("the allowlist builds")
            .bus_role()
            .iter()
            .map(|g| g.to_string())
            .collect()
    }

    /// A token for the main identity, valid for an hour, with the full bus grant set.
    pub fn token(&self) -> String {
        self.jwt(&self.signer, IDENTITY, &self.audience(), now() + 3600, None)
    }

    pub fn other_token(&self) -> String {
        self.jwt(&self.other_signer, OTHER_IDENTITY, &self.audience(), now() + 3600, None)
    }

    /// A token holding exactly `caps` and nothing else.
    pub fn token_with(&self, caps: &[&str]) -> String {
        let caps: Vec<String> = caps.iter().map(|c| (*c).to_string()).collect();
        self.jwt_caps(&self.signer, IDENTITY, &self.audience(), now() + 3600, None, &caps)
    }

    /// A compact EdDSA JWS, so the tests mint exactly what the deployment will. The bus grant set,
    /// because that is the token almost every test wants.
    pub fn jwt(&self, signer: &SigningKey, sub: &str, aud: &str, exp: i64, nbf: Option<i64>) -> String {
        self.jwt_caps(signer, sub, aud, exp, nbf, &Self::bus_caps())
    }

    /// The same, with the `cap` claim spelled out.
    pub fn jwt_caps(
        &self,
        signer: &SigningKey,
        sub: &str,
        aud: &str,
        exp: i64,
        nbf: Option<i64>,
        caps: &[String],
    ) -> String {
        let header = b64url(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let cap = serde_json::to_string(caps).expect("caps serialize");
        let claims = match nbf {
            Some(nbf) => format!(r#"{{"sub":"{sub}","aud":"{aud}","exp":{exp},"nbf":{nbf},"cap":{cap}}}"#),
            None => format!(r#"{{"sub":"{sub}","aud":"{aud}","exp":{exp},"cap":{cap}}}"#),
        };
        let claims = b64url(claims.as_bytes());
        let signing_input = format!("{header}.{claims}");
        let sig = signer.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64url(&sig.to_bytes()))
    }

    /// A JWT with a header or claim set the caller controls entirely (for the negative corpus).
    pub fn raw_jwt(&self, signer: &SigningKey, header_json: &str, claims_json: &str) -> String {
        let header = b64url(header_json.as_bytes());
        let claims = b64url(claims_json.as_bytes());
        let signing_input = format!("{header}.{claims}");
        let sig = signer.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64url(&sig.to_bytes()))
    }

    // ---- raw HTTP ---------------------------------------------------------------------------

    /// One request, one connection, no interpretation: the status and the body.
    pub fn send(&self, raw: &[u8]) -> (u16, String) {
        let mut socket = TcpStream::connect(&self.addr).expect("connect");
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(20)))
            .expect("timeout");
        socket.write_all(raw).expect("write");
        socket.flush().expect("flush");
        let mut reader = BufReader::new(socket);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).expect("status line");
        let status: u16 = status_line
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("no status in {status_line:?}"));
        let mut length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("header");
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = v.trim().parse().expect("content-length");
            }
        }
        let mut body = vec![0u8; length];
        reader.read_exact(&mut body).expect("body");
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    pub fn post(&self, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
        let mut raw = format!(
            "POST {path} HTTP/1.1\r\nhost: {}\r\nx-libsql-client-version: libsql-remote-0.5.0\r\ncontent-length: {}\r\n",
            self.addr,
            body.len()
        );
        if let Some(token) = token {
            raw.push_str(&format!("authorization: Bearer {token}\r\n"));
        }
        raw.push_str("\r\n");
        raw.push_str(body);
        self.send(raw.as_bytes())
    }

    pub fn get(&self, path: &str) -> (u16, String) {
        self.send(format!("GET {path} HTTP/1.1\r\nhost: {}\r\n\r\n", self.addr).as_bytes())
    }

    // ---- the protocol, as the tests use it --------------------------------------------------

    /// A cursor request with one statement. Returns the new baton and the entries.
    pub fn cursor(&self, baton: Option<&str>, sql: &str, args: &[Arg]) -> Cursor {
        self.cursor_as(&self.token(), baton, sql, args)
    }

    pub fn cursor_as(&self, token: &str, baton: Option<&str>, sql: &str, args: &[Arg]) -> Cursor {
        let body = cursor_body(baton, sql, args);
        let (status, text) = self.post("/v3/cursor", Some(token), &body);
        assert_eq!(status, 200, "cursor: {text}");
        Cursor::parse(&text)
    }

    /// `BEGIN IMMEDIATE`, then the statements, then `COMMIT`, on one stream.
    pub fn transaction(&self, statements: &[(&str, Vec<Arg>)]) -> Cursor {
        let mut cursor = self.cursor(None, "BEGIN IMMEDIATE", &[]);
        for (sql, args) in statements {
            cursor = self.cursor(Some(&cursor.baton.clone().expect("baton")), sql, args);
            assert!(cursor.error().is_none(), "{sql}: {:?}", cursor.error());
        }
        self.cursor(Some(&cursor.baton.expect("baton")), "COMMIT", &[])
    }

    /// Apply the schema the way a Spin-hosted bus does: one statement per request.
    ///
    /// Each one runs in autocommit, so no stream survives it — see `park_or_close`.
    pub fn apply_schema(&self) {
        let mut baton: Option<String> = None;
        for stmt in plasma_core_store::sql::SCHEMA.iter().copied() {
            let cursor = self.cursor(baton.as_deref(), stmt, &[]);
            assert!(cursor.error().is_none(), "{stmt}: {:?}", cursor.error());
            baton = cursor.baton;
        }
    }

    pub fn server_streams_are_bounded_by(&self) -> usize {
        self.max_streams
    }

    /// A pipeline request, returned as JSON so a test can read the results it cares about.
    pub fn pipeline(&self, baton: Option<&str>, requests: &str) -> serde_json::Value {
        self.pipeline_as(&self.token(), baton, requests)
    }

    pub fn pipeline_as(&self, token: &str, baton: Option<&str>, requests: &str) -> serde_json::Value {
        let body = format!(
            r#"{{"baton":{},"requests":{requests}}}"#,
            baton.map(json_string).unwrap_or_else(|| "null".into())
        );
        let (status, text) = self.post("/v3/pipeline", Some(token), &body);
        assert_eq!(status, 200, "pipeline: {text}");
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("pipeline response {text:?}: {e}"))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        // Wake the accept loop so the thread notices the flag.
        let _ = TcpStream::connect(&self.addr);
    }
}

/// An argument, in the wire's own terms.
pub enum Arg {
    Null,
    Int(i64),
    Float(f64),
    Text(&'static str),
    Owned(String),
    Blob(Vec<u8>),
}

impl Arg {
    fn json(&self) -> String {
        match self {
            Arg::Null => r#"{"type":"null"}"#.to_string(),
            Arg::Int(i) => format!(r#"{{"type":"integer","value":"{i}"}}"#),
            Arg::Float(f) => format!(r#"{{"type":"float","value":{f}}}"#),
            Arg::Text(s) => format!(r#"{{"type":"text","value":{}}}"#, json_string(s)),
            Arg::Owned(s) => format!(r#"{{"type":"text","value":{}}}"#, json_string(s)),
            Arg::Blob(b) => {
                format!(
                    r#"{{"type":"blob","base64":"{}"}}"#,
                    plasma_core_store_server::b64_encode(b)
                )
            }
        }
    }
}

fn json_string(s: &str) -> String {
    serde_json::to_string(s).expect("a string always serializes")
}

pub fn cursor_body(baton: Option<&str>, sql: &str, args: &[Arg]) -> String {
    let args: Vec<String> = args.iter().map(Arg::json).collect();
    format!(
        r#"{{"baton":{},"batch":{{"steps":[{{"condition":null,"stmt":{{"sql":{},"sql_id":null,"args":[{}],"named_args":[],"want_rows":true,"replication_index":null}}}}],"replication_index":null}}}}"#,
        baton.map(json_string).unwrap_or_else(|| "null".into()),
        json_string(sql),
        args.join(",")
    )
}

/// What the client would see from a cursor response, minus the counters it never reports.
pub struct Cursor {
    pub baton: Option<String>,
    pub cols: Vec<String>,
    pub rows: Vec<Vec<Cell>>,
    pub step_error: Option<(String, String)>,
    pub stream_error: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum Cell {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Cursor {
    fn parse(text: &str) -> Cursor {
        let mut lines = text.lines();
        let head: serde_json::Value =
            serde_json::from_str(lines.next().expect("a baton line")).expect("the baton line");
        let mut cursor = Cursor {
            baton: head["baton"].as_str().map(str::to_string),
            cols: Vec::new(),
            rows: Vec::new(),
            step_error: None,
            stream_error: None,
        };
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let entry: serde_json::Value = serde_json::from_str(line).expect("an entry");
            match entry["type"].as_str().expect("an entry type") {
                "step_begin" => {
                    cursor.cols = entry["cols"]
                        .as_array()
                        .expect("cols")
                        .iter()
                        .map(|c| c["name"].as_str().unwrap_or_default().to_string())
                        .collect();
                }
                "row" => {
                    let row = entry["row"].as_array().expect("row").iter().map(cell).collect();
                    cursor.rows.push(row);
                }
                // Deliberately ignored: a bus never sees these (see the module comment).
                "step_end" => {}
                "step_error" => {
                    cursor.step_error = Some((
                        entry["error"]["code"].as_str().unwrap_or_default().to_string(),
                        entry["error"]["message"].as_str().unwrap_or_default().to_string(),
                    ));
                }
                "error" => {
                    cursor.stream_error = Some(entry["error"].as_str().unwrap_or_default().to_string());
                }
                other => panic!("unexpected cursor entry {other}"),
            }
        }
        cursor
    }

    /// Either kind of failure, as one option.
    pub fn error(&self) -> Option<String> {
        match (&self.step_error, &self.stream_error) {
            (Some((code, message)), _) => Some(format!("{code}: {message}")),
            (None, Some(message)) => Some(message.clone()),
            _ => None,
        }
    }

    pub fn code(&self) -> Option<&str> {
        self.step_error.as_ref().map(|(code, _)| code.as_str())
    }

    pub fn one_int(&self) -> i64 {
        match &self.rows[0][0] {
            Cell::Int(i) => *i,
            other => panic!("expected an integer, got {other:?}"),
        }
    }

    pub fn one_text(&self) -> String {
        match &self.rows[0][0] {
            Cell::Text(s) => s.clone(),
            other => panic!("expected text, got {other:?}"),
        }
    }
}

fn cell(v: &serde_json::Value) -> Cell {
    match v["type"].as_str().expect("a value type") {
        "null" => Cell::Null,
        "integer" => Cell::Int(v["value"].as_str().expect("decimal string").parse().expect("i64")),
        "float" => Cell::Float(v["value"].as_f64().expect("f64")),
        "text" => Cell::Text(v["value"].as_str().expect("text").to_string()),
        "blob" => {
            Cell::Blob(plasma_core_store_server::b64_decode(v["base64"].as_str().expect("base64")).expect("base64"))
        }
        other => panic!("unexpected value type {other}"),
    }
}

pub fn b64url(bytes: &[u8]) -> String {
    plasma_core_store_server::b64url_encode(bytes)
}

pub fn now() -> i64 {
    plasma_core_store_server::now_secs()
}
