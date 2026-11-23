// SPDX-License-Identifier: AGPL-3.0-only

//! The negative corpus: every case asserts a refusal *and* that nothing changed.
//!
//! The project's condition for building this server at all was that it refuse everything it
//! does not serve. These are those refusals, written as the attempts an attacker or a mistake
//! would actually make.

mod rig;

use rig::Arg;

// ---- authentication ------------------------------------------------------------------------

#[test]
fn every_way_of_not_having_a_token_is_a_401() {
    let w = rig::world("negative-auth");
    let body = rig::cursor_body(None, "COMMIT", &[]);

    assert_eq!(w.post("/v3/cursor", None, &body).0, 401, "no authorization header");
    assert_eq!(w.post("/v3/cursor", Some(""), &body).0, 401, "an empty bearer token");
    assert_eq!(
        w.post("/v3/cursor", Some("not-a-jwt"), &body).0,
        401,
        "not a token at all"
    );
    assert_eq!(
        w.post("/v3/cursor", Some("a.b.c"), &body).0,
        401,
        "three pieces of nothing"
    );
    assert_eq!(
        w.post("/v3/cursor", Some(&format!("{}.extra", w.token())), &body).0,
        401,
        "a fourth segment"
    );

    // An unsigned token, which is the classic one.
    let unsigned = w.raw_jwt(
        &w.signer,
        r#"{"alg":"none","typ":"JWT"}"#,
        &format!(
            r#"{{"sub":"{}","aud":"{}","exp":{}}}"#,
            rig::IDENTITY,
            w.audience(),
            rig::now() + 60
        ),
    );
    assert_eq!(w.post("/v3/cursor", Some(&unsigned), &body).0, 401, "alg none");

    let hs256 = w.raw_jwt(
        &w.signer,
        r#"{"alg":"HS256","typ":"JWT"}"#,
        &format!(
            r#"{{"sub":"{}","aud":"{}","exp":{}}}"#,
            rig::IDENTITY,
            w.audience(),
            rig::now() + 60
        ),
    );
    assert_eq!(
        w.post("/v3/cursor", Some(&hs256), &body).0,
        401,
        "a symmetric algorithm"
    );

    // A header field we do not know could be one that changes what the signature covers.
    let odd_header = w.raw_jwt(
        &w.signer,
        r#"{"alg":"EdDSA","typ":"JWT","crit":["b64"],"b64":false}"#,
        &format!(
            r#"{{"sub":"{}","aud":"{}","exp":{}}}"#,
            rig::IDENTITY,
            w.audience(),
            rig::now() + 60
        ),
    );
    assert_eq!(
        w.post("/v3/cursor", Some(&odd_header), &body).0,
        401,
        "an unknown header field"
    );
}

#[test]
fn a_token_that_is_real_but_not_for_this_store_is_a_401() {
    let w = rig::world("negative-claims");
    let body = rig::cursor_body(None, "COMMIT", &[]);

    let expired = w.jwt(&w.signer, rig::IDENTITY, &w.audience(), rig::now() - 1, None);
    assert_eq!(w.post("/v3/cursor", Some(&expired), &body).0, 401, "expired");

    let early = w.jwt(
        &w.signer,
        rig::IDENTITY,
        &w.audience(),
        rig::now() + 3600,
        Some(rig::now() + 3600),
    );
    assert_eq!(w.post("/v3/cursor", Some(&early), &body).0, 401, "not valid yet");

    let elsewhere = w.jwt(&w.signer, rig::IDENTITY, "another-bus", rig::now() + 3600, None);
    assert_eq!(
        w.post("/v3/cursor", Some(&elsewhere), &body).0,
        401,
        "another database's audience"
    );

    let stranger = w.jwt(&w.signer, "bus-c", &w.audience(), rig::now() + 3600, None);
    assert_eq!(
        w.post("/v3/cursor", Some(&stranger), &body).0,
        401,
        "an identity we were not told"
    );

    // B's key, A's name: the signature is the only thing that separates this from a real token.
    let impostor = w.jwt(&w.other_signer, rig::IDENTITY, &w.audience(), rig::now() + 3600, None);
    assert_eq!(
        w.post("/v3/cursor", Some(&impostor), &body).0,
        401,
        "signed by the wrong key"
    );
}

// ---- SQL -----------------------------------------------------------------------------------

/// Everything a bus never sends. Each must be refused, and the loop below proves the database is
/// untouched afterwards.
const REFUSED_SQL: &[&str] = &[
    "DROP TABLE queue",
    "DROP TABLE IF EXISTS queue",
    "ALTER TABLE queue ADD COLUMN sneaky TEXT",
    "PRAGMA journal_mode=DELETE",
    "PRAGMA key = 'hunter2'",
    "PRAGMA cipher = 'none'",
    "ATTACH DATABASE 'other.db' AS other",
    "DETACH DATABASE other",
    "VACUUM",
    "VACUUM INTO 'copy.db'",
    "REINDEX",
    "ANALYZE",
    "SAVEPOINT s1",
    "ROLLBACK TO SAVEPOINT s1",
    "CREATE TABLE evil (x)",
    "CREATE INDEX evil ON queue(channel)",
    "CREATE TRIGGER t AFTER INSERT ON queue BEGIN SELECT 1; END",
    "CREATE VIEW v AS SELECT 1",
    "EXPLAIN SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1",
    "SELECT load_extension('/tmp/evil.so')",
    "SELECT attach('/tmp/other.db', 'other')",
    "SELECT readfile('/etc/passwd')",
    "SELECT 1 FROM main.frozen WHERE id = ?1",
    "SELECT value FROM meta WHERE key = 'something-else'",
    "SELECT bytes FROM blobs WHERE hash = (SELECT hash FROM blobs LIMIT 1)",
    "SELECT * FROM payload",
    "DELETE FROM ledger",
    "UPDATE meta SET value = ?1 WHERE key = 'checkpoint'",
    "SELECT 1 FROM frozen WHERE id = ?1; DROP TABLE frozen",
    "SELECT 1 FROM frozen WHERE id = ?1 -- ; DROP TABLE frozen\nUNION SELECT 1",
    "this is not sql",
    "",
];

#[test]
fn statements_the_bus_never_sends_are_refused_and_change_nothing() {
    let w = rig::world("negative-sql");
    w.apply_schema();
    let put = w.cursor(
        None,
        "INSERT OR IGNORE INTO frozen(id) VALUES (?1)",
        &[Arg::Text("canary")],
    );
    assert!(put.error().is_none(), "{:?}", put.error());

    for sql in REFUSED_SQL {
        // One argument is supplied, so a refusal cannot be mistaken for an argument-count error on
        // the statements that take one.
        let answer = w.cursor(None, sql, &[Arg::Text("canary")]);
        let error = answer.error().unwrap_or_else(|| panic!("{sql:?} was not refused"));
        assert!(
            error.starts_with("PLASMA_CORE_REFUSED") || answer.stream_error.is_some(),
            "{sql:?} failed for the wrong reason: {error}"
        );
    }

    // The canary is still there, and the tables it needs are still the tables.
    let seen = w.cursor(None, "SELECT 1 FROM frozen WHERE id = ?1", &[Arg::Text("canary")]);
    assert_eq!(seen.rows.len(), 1, "a refusal must not have touched the database");
    let epoch = w.cursor(None, "SELECT value FROM meta WHERE key = 'nonce_epoch'", &[]);
    assert_eq!(epoch.rows.len(), 1, "the store still works after every refusal");
}

#[test]
fn an_argument_count_that_does_not_match_the_statement_is_refused() {
    let w = rig::world("negative-args");
    w.apply_schema();
    let none = w.cursor(None, "SELECT 1 FROM frozen WHERE id = ?1", &[]);
    assert!(none.error().is_some(), "a statement with one parameter and no argument");
    let two = w.cursor(
        None,
        "SELECT 1 FROM frozen WHERE id = ?1",
        &[Arg::Text("a"), Arg::Text("b")],
    );
    assert!(
        two.error().is_some(),
        "a statement with one parameter and two arguments"
    );
}

// ---- the protocol --------------------------------------------------------------------------

#[test]
fn protocol_features_we_do_not_serve_are_refused() {
    let w = rig::world("negative-protocol");
    let token = w.token();

    // Stored SQL, named arguments and replication: reachable in the client, never used by us.
    let stored = r#"{"baton":null,"batch":{"steps":[{"condition":null,"stmt":{"sql":"COMMIT","sql_id":7,"args":[],"named_args":[],"want_rows":true,"replication_index":null}}],"replication_index":null}}"#;
    let (status, text) = w.post("/v3/cursor", Some(&token), stored);
    assert_eq!(status, 200);
    assert!(text.contains("stored SQL is not served"), "{text}");

    let named = r#"{"baton":null,"batch":{"steps":[{"condition":null,"stmt":{"sql":"COMMIT","args":[],"named_args":[{"name":"x","value":{"type":"null"}}],"want_rows":true}}],"replication_index":null}}"#;
    let (_, text) = w.post("/v3/cursor", Some(&token), named);
    assert!(text.contains("named arguments are not served"), "{text}");

    let replicated = r#"{"baton":null,"batch":{"steps":[{"condition":null,"stmt":{"sql":"COMMIT","args":[],"want_rows":true}}],"replication_index":"7"}}"#;
    let (_, text) = w.post("/v3/cursor", Some(&token), replicated);
    assert!(text.contains("replication") || text.contains("malformed"), "{text}");

    // A cursor carries exactly one statement.
    let two_steps = r#"{"baton":null,"batch":{"steps":[{"condition":null,"stmt":{"sql":"COMMIT","args":[],"want_rows":true}},{"condition":null,"stmt":{"sql":"COMMIT","args":[],"want_rows":true}}],"replication_index":null}}"#;
    let (_, text) = w.post("/v3/cursor", Some(&token), two_steps);
    assert!(text.contains("exactly one statement"), "{text}");

    // A condition on that one step is meaningless, and meaningless is refused.
    let conditioned = r#"{"baton":null,"batch":{"steps":[{"condition":{"type":"ok","step":0},"stmt":{"sql":"COMMIT","args":[],"want_rows":true}}],"replication_index":null}}"#;
    let (_, text) = w.post("/v3/cursor", Some(&token), conditioned);
    assert!(text.contains("condition"), "{text}");
}

#[test]
fn request_types_and_fields_we_do_not_model_do_not_parse() {
    let w = rig::world("negative-shapes");
    let token = w.token();
    let cases: [(&str, &str); 7] = [
        (
            "/v3/pipeline",
            r#"{"baton":null,"requests":[{"type":"execute","stmt":{"sql":"COMMIT"}}]}"#,
        ),
        (
            "/v3/pipeline",
            r#"{"baton":null,"requests":[{"type":"sequence","sql":"COMMIT"}]}"#,
        ),
        (
            "/v3/pipeline",
            r#"{"baton":null,"requests":[{"type":"describe","sql":"COMMIT"}]}"#,
        ),
        (
            "/v3/pipeline",
            r#"{"baton":null,"requests":[{"type":"store_sql","sql":"COMMIT","sql_id":1}]}"#,
        ),
        (
            "/v3/pipeline",
            r#"{"baton":null,"requests":[{"type":"close_sql","sql_id":1}]}"#,
        ),
        (
            "/v3/pipeline",
            r#"{"baton":null,"requests":[{"type":"close"}],"extra":1}"#,
        ),
        (
            "/v3/cursor",
            r#"{"baton":null,"batch":{"steps":[{"condition":{"type":"not","cond":{"type":"ok","step":0}},"stmt":{"sql":"COMMIT","args":[]}}],"replication_index":null}}"#,
        ),
    ];
    for (path, body) in cases {
        let (status, text) = w.post(path, Some(&token), body);
        assert_eq!(status, 400, "{body} should not parse, got {status}: {text}");
    }

    // Malformed JSON, and a pipeline with nothing in it.
    assert_eq!(w.post("/v3/pipeline", Some(&token), "{not json").0, 400);
    let (status, text) = w.post("/v3/pipeline", Some(&token), r#"{"baton":null,"requests":[]}"#);
    assert_eq!(status, 200);
    assert!(text.contains("no requests"), "{text}");

    // More steps than we serve.
    let step = r#"{"condition":null,"stmt":{"sql":"COMMIT","args":[],"want_rows":false}}"#;
    let steps = vec![step; 33].join(",");
    let (_, text) = w.post(
        "/v3/pipeline",
        Some(&token),
        &format!(
            r#"{{"baton":null,"requests":[{{"type":"batch","batch":{{"steps":[{steps}],"replication_index":null}}}}]}}"#
        ),
    );
    assert!(text.contains("too many steps"), "{text}");
}

#[test]
fn a_baton_that_was_never_issued_is_refused() {
    let w = rig::world("negative-baton");
    let fabricated = rig::b64url(&[9u8; 32]);
    let answer = w.cursor(Some(&fabricated), "COMMIT", &[]);
    assert_eq!(answer.stream_error.as_deref(), Some("unknown or expired stream"));
    assert!(answer.baton.is_none(), "a refused resume must not hand out a stream");
}

// ---- HTTP ----------------------------------------------------------------------------------

#[test]
fn the_socket_layer_refuses_what_it_does_not_serve() {
    let w = rig::world("negative-http");
    let token = w.token();
    let body = rig::cursor_body(None, "COMMIT", &[]);

    // Routes and methods.
    assert_eq!(w.post("/v2/pipeline", Some(&token), &body).0, 404, "the v2 route");
    assert_eq!(
        w.post("/db/other/v3/pipeline", Some(&token), &body).0,
        404,
        "a named database"
    );
    assert_eq!(w.post("/pull-updates", Some(&token), &body).0, 404, "replication");
    assert_eq!(w.post("/v3-protobuf/pipeline", Some(&token), &body).0, 404, "protobuf");
    assert_eq!(w.get("/v3/cursor").0, 405, "GET on a POST route");
    assert_eq!(w.get("/").0, 405, "GET anywhere but /health");

    // Framing.
    let no_length = format!("POST /v3/cursor HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n\r\n");
    assert_eq!(w.send(no_length.as_bytes()).0, 411, "a POST with no content-length");

    let chunked = format!(
        "POST /v3/cursor HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
    );
    assert_eq!(w.send(chunked.as_bytes()).0, 400, "a chunked request body");

    let too_big = format!(
        "POST /v3/cursor HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\ncontent-length: {}\r\n\r\n",
        plasma_core_store_server::limits::MAX_BODY_BYTES + 1
    );
    assert_eq!(w.send(too_big.as_bytes()).0, 413, "a body over the limit");

    let mut big_headers = "POST /v3/cursor HTTP/1.1\r\nhost: x\r\n".to_string();
    for i in 0..600 {
        big_headers.push_str(&format!("x-filler-{i}: {}\r\n", "y".repeat(64)));
    }
    big_headers.push_str("\r\n");
    assert_eq!(w.send(big_headers.as_bytes()).0, 431, "headers over the limit");

    let ancient = format!(
        "POST /v3/cursor HTTP/0.9\r\nhost: x\r\nauthorization: Bearer {token}\r\ncontent-length: 2\r\n\r\n{{}}"
    );
    assert_eq!(w.send(ancient.as_bytes()).0, 400, "a version we do not serve");

    // The store still answers afterwards.
    assert_eq!(w.get("/health").0, 200);
}

/// K1: a line ends in CRLF, and nothing else. A bare LF is the classic request-smuggling seam — a
/// proxy that frames on CRLF and a server that also frames on LF disagree about where a header,
/// and therefore a request, ends — so it is refused rather than tolerated.
#[test]
fn a_line_that_does_not_end_in_crlf_is_refused() {
    let w = rig::world("negative-bare-lf");
    let token = w.token();
    let body = rig::cursor_body(None, "SELECT value FROM meta WHERE key = 'nonce_epoch'", &[]);
    let lines = [
        "POST /v3/cursor HTTP/1.1".to_string(),
        "host: x".to_string(),
        format!("authorization: Bearer {token}"),
        format!("content-length: {}", body.len()),
    ];
    // Line i ends with ends[i]; the last entry ends the blank line that closes the head.
    let request = |ends: [&str; 5]| {
        let mut raw = String::new();
        for (line, end) in lines.iter().zip(ends) {
            raw.push_str(line);
            raw.push_str(end);
        }
        raw.push_str(ends[4]);
        raw.push_str(&body);
        raw
    };

    let crlf = request(["\r\n"; 5]);
    assert_eq!(
        w.send(crlf.as_bytes()).0,
        200,
        "the CRLF request is the control: it is served"
    );

    let all_lf = request(["\n"; 5]);
    assert_eq!(w.send(all_lf.as_bytes()).0, 400, "every line ended by a bare LF");

    let lf_terminator = request(["\r\n", "\r\n", "\r\n", "\r\n", "\n"]);
    assert_eq!(w.send(lf_terminator.as_bytes()).0, 400, "headers closed by a bare LF");

    let mixed = request(["\r\n", "\n", "\r\n", "\r\n", "\r\n"]);
    assert_eq!(w.send(mixed.as_bytes()).0, 400, "one header line ended by a bare LF");

    let lf_request_line = request(["\n", "\r\n", "\r\n", "\r\n", "\r\n"]);
    assert_eq!(
        w.send(lf_request_line.as_bytes()).0,
        400,
        "the request line ended by a bare LF"
    );

    // A CR that ends no line is not a terminator either.
    let bare_cr = "GET /health HTTP/1.1\rhost: x\r\n\r\n".to_string();
    assert_eq!(w.send(bare_cr.as_bytes()).0, 400, "a bare CR inside the request line");

    assert_eq!(w.get("/health").0, 200);
}
