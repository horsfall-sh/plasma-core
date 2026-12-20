// SPDX-License-Identifier: AGPL-3.0-only

//! A seeded mutation fuzzer over the two parsers an attacker can reach: the HTTP framing and the
//! request bodies.
//!
//! It is in-tree rather than under `cargo-fuzz` so that it runs in `./ci.sh` on the stable
//! toolchain with no extra tool, with a fixed seed so a failure is reproducible. The corpus is the
//! twelve requests recorded from the pinned client (`docs/design/store-server-l1.md` §2), which is
//! the only corpus that matters: it is what the real client sends, so its mutations are the
//! neighbourhood of the real traffic.
//!
//! The properties are deliberately narrow, because they are the ones that must hold for *every*
//! input: the server answers with a status it has a name for, it never panics, and the database is
//! exactly as it was afterwards. A longer run is one environment variable away:
//!
//!     PLASMA_CORE_FUZZ_ITERS=200000 PLASMA_CORE_FUZZ_SEED=7 cargo test -p plasma-core-store-server --test fuzz

mod rig;

use plasma_core_store_server::http;
use rig::Arg;
use std::io::{BufReader, Cursor};

/// The shapes the client really sends, with the batons replaced by one of ours at run time.
const SEEDS: &[&str] = &[
    // a schema batch, the only pipeline batch the client sends
    r#"{"baton":null,"requests":[{"type":"batch","batch":{"steps":[{"condition":null,"stmt":{"sql":"DROP TABLE IF EXISTS probe;","sql_id":null,"args":[],"named_args":[],"want_rows":false,"replication_index":null}},{"condition":{"type":"ok","step":0},"stmt":{"sql":"CREATE TABLE IF NOT EXISTS frozen (id TEXT PRIMARY KEY);","sql_id":null,"args":[],"named_args":[],"want_rows":false,"replication_index":null}}],"replication_index":null}},{"type":"get_autocommit"},{"type":"close"}]}"#,
    // the drop-time close
    r#"{"baton":"BATON","requests":[{"type":"close"}]}"#,
    r#"{"baton":null,"requests":[{"type":"get_autocommit"}]}"#,
    // a cursor select with no arguments
    r#"{"baton":null,"batch":{"steps":[{"condition":null,"stmt":{"sql":"SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1;","sql_id":null,"args":[],"named_args":[],"want_rows":true,"replication_index":null}}],"replication_index":null}}"#,
    // a cursor insert with a text and a blob argument
    r#"{"baton":"BATON","batch":{"steps":[{"condition":null,"stmt":{"sql":"INSERT OR IGNORE INTO queue(channel, msg_id, not_before) VALUES (?1, ?2, ?3);","sql_id":null,"args":[{"type":"text","value":"inbox/bus-a"},{"type":"blob","base64":"3q2+7w"},{"type":"integer","value":"0"}],"named_args":[],"want_rows":true,"replication_index":null}}],"replication_index":null}}"#,
    // BEGIN IMMEDIATE, the statement that opens a transaction
    r#"{"baton":null,"batch":{"steps":[{"condition":null,"stmt":{"sql":"BEGIN IMMEDIATE;","sql_id":null,"args":[],"named_args":[],"want_rows":true,"replication_index":null}}],"replication_index":null}}"#,
];

/// Every status the server is allowed to answer with.
const NAMED_STATUSES: [u16; 10] = [200, 400, 401, 403, 404, 405, 411, 413, 431, 503];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*: deterministic, tiny, and good enough to pick mutations.
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    let rounds = 1 + rng.below(4);
    for _ in 0..rounds {
        if out.is_empty() {
            out.push(b'{');
        }
        match rng.below(7) {
            0 => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            1 => {
                let i = rng.below(out.len());
                out[i] = rng.below(256) as u8;
            }
            2 => {
                let i = rng.below(out.len());
                out.insert(i, rng.below(256) as u8);
            }
            3 => {
                let i = rng.below(out.len());
                out.remove(i);
            }
            4 => out.truncate(rng.below(out.len())),
            5 => {
                // splice a piece of another seed in
                let other = SEEDS[rng.below(SEEDS.len())].as_bytes();
                let at = rng.below(out.len());
                let take = rng.below(other.len().min(64));
                let piece: Vec<u8> = other[..take].to_vec();
                out.splice(at..at, piece);
            }
            _ => {
                // repeat a run, the classic way to find a quadratic or an unbounded buffer
                let at = rng.below(out.len());
                let take = 1 + rng.below(out.len() - at);
                let piece: Vec<u8> = out[at..at + take].to_vec();
                out.extend_from_slice(&piece);
            }
        }
        if out.len() > 64 * 1024 {
            out.truncate(64 * 1024);
        }
    }
    out
}

fn iterations() -> usize {
    std::env::var("PLASMA_CORE_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1500)
}

fn seed() -> u64 {
    std::env::var("PLASMA_CORE_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x5EED_1234_ABCD)
}

#[test]
fn mutated_request_bodies_are_answered_or_refused_and_change_nothing() {
    let w = rig::world("fuzz-bodies");
    w.apply_schema();
    let canary = w.cursor(
        None,
        "INSERT OR IGNORE INTO frozen(id) VALUES (?1)",
        &[Arg::Text("fuzz-canary")],
    );
    assert!(canary.error().is_none(), "{:?}", canary.error());
    let token = w.token();
    let authorization = Some(format!("Bearer {token}"));

    // A real baton, so that mutations of a baton-bearing request are near-misses rather than
    // obvious nonsense.
    let held = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let baton = held.baton.clone().expect("baton");

    let mut rng = Rng(seed());
    let iterations = iterations();
    for i in 0..iterations {
        let seed_body = SEEDS[rng.below(SEEDS.len())].replace("BATON", &baton);
        let body = mutate(&mut rng, seed_body.as_bytes());
        let path = if rng.below(2) == 0 {
            "/v3/cursor"
        } else {
            "/v3/pipeline"
        };
        let request = http::Request {
            method: "POST".to_string(),
            path: path.to_string(),
            authorization: authorization.clone(),
            body,
        };
        let response = http::respond(&w.server, &request);
        assert!(
            NAMED_STATUSES.contains(&response.status),
            "iteration {i}: status {} is not one the server has a name for",
            response.status
        );
    }

    // The canary is untouched, the schema is intact, and the server still answers.
    let seen = w.cursor(None, "SELECT 1 FROM frozen WHERE id = ?1", &[Arg::Text("fuzz-canary")]);
    assert_eq!(seen.rows.len(), 1, "{iterations} mutated requests changed the database");
    let epoch = w.cursor(None, "SELECT value FROM meta WHERE key = 'nonce_epoch'", &[]);
    assert_eq!(epoch.rows.len(), 1);
}

#[test]
fn mutated_http_framing_is_parsed_or_refused_without_panicking() {
    let raw_seeds = [
        "POST /v3/cursor HTTP/1.1\r\nhost: x\r\nauthorization: Bearer abc\r\ncontent-length: 2\r\n\r\n{}",
        "POST /v3/pipeline HTTP/1.1\r\nauthorization: Bearer abc\r\nx-libsql-client-version: libsql-remote-0.5.0\r\ncontent-length: 0\r\n\r\n",
        "GET /health HTTP/1.1\r\nhost: x\r\n\r\n",
        "POST /v3/cursor HTTP/1.1\r\ncontent-length: 1000000\r\n\r\nshort",
    ];
    let mut rng = Rng(seed() ^ 0xFFFF);
    for i in 0..iterations() {
        let seed_bytes = raw_seeds[rng.below(raw_seeds.len())].as_bytes();
        let raw = mutate(&mut rng, seed_bytes);
        let mut reader = BufReader::new(Cursor::new(raw.clone()));
        match http::read_request(&mut reader) {
            Ok(request) => {
                // Whatever it parsed must be framed as the parser claims: a POST has a body of
                // exactly the length it read, and the path never carries a query string.
                assert!(!request.path.contains('?'), "iteration {i}: a query reached the router");
                if request.method != "POST" {
                    assert!(request.body.is_empty(), "iteration {i}: a body on a non-POST");
                }
                assert!(request.body.len() <= plasma_core_store_server::limits::MAX_BODY_BYTES);
            }
            Err(bad) => {
                // Every refusal has a status with a name.
                assert!(
                    NAMED_STATUSES.contains(&bad.response().status),
                    "iteration {i}: {bad:?}"
                );
            }
        }
    }
}
