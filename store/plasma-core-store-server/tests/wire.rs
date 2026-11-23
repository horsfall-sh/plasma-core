// SPDX-License-Identifier: AGPL-3.0-only

//! The protocol as a bus uses it: the schema, values, a transaction across requests, batons, and
//! the two routes. Every statement here is one the bus really sends — the allowlist leaves the
//! tests no other choice, which is the point.

mod rig;

use rig::{Arg, Cell};

#[test]
fn health_answers_without_a_token_and_says_nothing_else() {
    let w = rig::world("health");
    assert_eq!(w.get("/health"), (200, "ok".to_string()));
}

#[test]
fn the_schema_applies_one_statement_per_request_as_a_spin_bus_does() {
    let w = rig::world("schema");
    w.apply_schema();
    // `open_database` seeded the nonce epoch, so the schema landed on a database that was already
    // there and the idempotent DDL changed nothing.
    let epoch = w.cursor(None, "SELECT value FROM meta WHERE key = 'nonce_epoch'", &[]);
    assert!(epoch.error().is_none(), "{:?}", epoch.error());
    assert_eq!(epoch.rows.len(), 1);
}

#[test]
fn the_client_s_reprinted_sql_is_accepted() {
    let w = rig::world("reprinted");
    w.apply_schema();
    // What the pinned client actually puts on the wire for `SELECT COUNT(*) …`: a space before the
    // star and a trailing semicolon. Text comparison would refuse this; AST comparison does not.
    let counted = w.cursor(
        None,
        "SELECT COUNT (*) FROM dead WHERE channel = ?1;",
        &[Arg::Text("inbox/a")],
    );
    assert!(counted.error().is_none(), "{:?}", counted.error());
    assert_eq!(counted.one_int(), 0);
}

#[test]
fn values_survive_the_round_trip() {
    let w = rig::world("values");
    w.apply_schema();
    let hash = vec![0u8, 255, 1, 254, 0];
    let bytes = vec![0xde, 0xad, 0xbe, 0xef, 0x00];
    let put = w.cursor(
        None,
        "INSERT OR IGNORE INTO blobs(hash, bytes, expires) VALUES (?1, ?2, ?3)",
        &[Arg::Blob(hash.clone()), Arg::Blob(bytes.clone()), Arg::Null],
    );
    assert!(put.error().is_none(), "{:?}", put.error());

    let got = w.cursor(None, "SELECT bytes FROM blobs WHERE hash = ?1", &[Arg::Blob(hash)]);
    assert_eq!(got.rows.len(), 1, "{:?}", got.error());
    assert_eq!(got.rows[0][0], Cell::Blob(bytes));

    // A text column, an integer and a null in one row, read back through the queue table.
    let msg = vec![7u8; 32];
    let queued = w.cursor(
        None,
        "INSERT OR IGNORE INTO queue(channel, msg_id, not_before) VALUES (?1, ?2, ?3)",
        &[Arg::Text("inbox/bus-a"), Arg::Blob(msg.clone()), Arg::Int(-1)],
    );
    assert!(queued.error().is_none(), "{:?}", queued.error());
    let row = w.cursor(
        None,
        "SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
        &[Arg::Text("inbox/bus-a"), Arg::Blob(msg)],
    );
    assert_eq!(row.rows[0][0], Cell::Null, "an unclaimed row has no claimant");
    assert_eq!(row.rows[0][1], Cell::Int(0));
    assert_eq!(row.cols, vec!["claimant".to_string(), "delivery".to_string()]);
}

#[test]
fn a_transaction_spans_requests_and_is_invisible_until_it_commits() {
    let w = rig::world("transaction");
    w.apply_schema();

    let begun = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    assert!(begun.error().is_none(), "{:?}", begun.error());
    let inserted = w.cursor(
        Some(begun.baton.as_deref().expect("baton")),
        "INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)",
        &[Arg::Int(0), Arg::Blob(vec![1; 32]), Arg::Blob(b"entry".to_vec())],
    );
    assert!(inserted.error().is_none(), "{:?}", inserted.error());

    // Another stream — a second connection — must not see it yet.
    let outside = w.cursor(None, "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1", &[]);
    assert!(
        outside.rows.is_empty(),
        "an uncommitted row was visible to another stream"
    );

    let committed = w.cursor(inserted.baton.as_deref(), "COMMIT", &[]);
    assert!(committed.error().is_none(), "{:?}", committed.error());

    let after = w.cursor(None, "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1", &[]);
    assert_eq!(after.rows.len(), 1);
    assert_eq!(after.rows[0][0], Cell::Int(0));
}

#[test]
fn the_baton_rotates_so_the_one_just_used_is_spent() {
    let w = rig::world("baton-rotation");
    w.apply_schema();
    let first = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let old = first.baton.clone().expect("baton");
    let second = w.cursor(
        Some(&old),
        "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1",
        &[],
    );
    let new = second.baton.clone().expect("a rotated baton");
    assert_ne!(old, new, "the baton must change on every response");

    let replayed = w.cursor(Some(&old), "COMMIT", &[]);
    assert_eq!(
        replayed.stream_error.as_deref(),
        Some("unknown or expired stream"),
        "a spent baton must not resume a stream"
    );
}

#[test]
fn another_identity_cannot_resume_a_stream() {
    let w = rig::world("baton-identity");
    w.apply_schema();
    let mine = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let baton = mine.baton.clone().expect("baton");
    let theirs = w.cursor_as(
        &w.other_token(),
        Some(&baton),
        "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1",
        &[],
    );
    assert_eq!(theirs.stream_error.as_deref(), Some("unknown or expired stream"));
    // And the baton is spent either way: the holder cannot carry on with it.
    let mine_again = w.cursor(Some(&baton), "COMMIT", &[]);
    assert!(
        mine_again.stream_error.is_some(),
        "a leaked baton is retired, not kept serving"
    );
}

#[test]
fn a_constraint_violation_is_a_step_error_with_a_code_and_the_stream_survives() {
    let w = rig::world("constraint");
    w.apply_schema();
    let sql = "INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)";
    let args = |n: i64| vec![Arg::Int(n), Arg::Blob(vec![2; 32]), Arg::Blob(b"x".to_vec())];
    let first = w.cursor(None, sql, &args(0));
    assert!(first.error().is_none(), "{:?}", first.error());

    let again = w.cursor(first.baton.as_deref(), sql, &args(0));
    assert_eq!(again.code(), Some("SQLITE_CONSTRAINT"), "{:?}", again.error());

    // The store still works, and the second row never landed.
    let rows = w.cursor(
        again.baton.as_deref(),
        "SELECT idx, hash, bytes FROM ledger WHERE idx >= ?1 AND idx < ?2 ORDER BY idx",
        &[Arg::Int(0), Arg::Int(10)],
    );
    assert_eq!(rows.rows.len(), 1);

    // And a failure inside a transaction leaves the stream usable, which is what the client's
    // `get_autocommit` is for: the transaction is gone, the stream is not.
    let begun = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let failed = w.cursor(begun.baton.as_deref(), sql, &args(0));
    assert_eq!(failed.code(), Some("SQLITE_CONSTRAINT"));
    assert!(
        failed.baton.is_some(),
        "a failed statement must not cost an open transaction"
    );
    let rolled = w.cursor(failed.baton.as_deref(), "ROLLBACK", &[]);
    assert!(rolled.error().is_none(), "{:?}", rolled.error());
}

#[test]
fn get_autocommit_tells_the_truth_about_the_stream() {
    let w = rig::world("autocommit");
    w.apply_schema();
    let begun = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let baton = begun.baton.clone().expect("baton");

    let answer = w.pipeline(Some(&baton), r#"[{"type":"get_autocommit"}]"#);
    assert_eq!(answer["results"][0]["response"]["is_autocommit"], false);

    let baton = answer["baton"].as_str().expect("a rotated baton").to_string();
    let after = w.pipeline(
        Some(&baton),
        r#"[{"type":"batch","batch":{"steps":[{"condition":null,"stmt":{"sql":"COMMIT","args":[],"want_rows":false}}],"replication_index":null}},{"type":"get_autocommit"}]"#,
    );
    assert_eq!(after["results"][1]["response"]["is_autocommit"], true);
}

#[test]
fn a_pipeline_batch_runs_conditional_steps_and_close_ends_the_stream() {
    let w = rig::world("pipeline-batch");
    w.apply_schema();
    let answer = w.pipeline(
        None,
        r#"[{"type":"batch","batch":{"steps":[
             {"condition":null,"stmt":{"sql":"INSERT OR IGNORE INTO frozen(id) VALUES (?1)","args":[{"type":"text","value":"id-1"}],"want_rows":false}},
             {"condition":{"type":"ok","step":0},"stmt":{"sql":"INSERT OR IGNORE INTO frozen(id) VALUES (?1)","args":[{"type":"text","value":"id-2"}],"want_rows":false}}
           ],"replication_index":null}},{"type":"get_autocommit"},{"type":"close"}]"#,
    );
    let batch = &answer["results"][0]["response"]["result"];
    assert!(batch["step_results"][0].is_object(), "step 0 ran: {answer}");
    assert!(
        batch["step_results"][1].is_object(),
        "step 1's condition was met: {answer}"
    );
    assert!(batch["step_errors"][0].is_null() && batch["step_errors"][1].is_null());
    assert_eq!(answer["results"][2]["response"]["type"], "close");
    assert!(answer["baton"].is_null(), "a closed stream returns no baton");

    for id in ["id-1", "id-2"] {
        let seen = w.cursor(None, "SELECT 1 FROM frozen WHERE id = ?1", &[Arg::Text(id)]);
        assert_eq!(seen.rows.len(), 1, "{id} should have been written");
    }
}

#[test]
fn a_step_whose_condition_was_not_met_is_skipped_rather_than_run() {
    let w = rig::world("pipeline-skip");
    w.apply_schema();
    let answer = w.pipeline(
        None,
        r#"[{"type":"batch","batch":{"steps":[
             {"condition":null,"stmt":{"sql":"INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)","args":[{"type":"integer","value":"0"},{"type":"blob","base64":"AQ"},{"type":"blob","base64":"AQ"}],"want_rows":false}},
             {"condition":null,"stmt":{"sql":"INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)","args":[{"type":"integer","value":"0"},{"type":"blob","base64":"AQ"},{"type":"blob","base64":"AQ"}],"want_rows":false}},
             {"condition":{"type":"ok","step":1},"stmt":{"sql":"INSERT OR IGNORE INTO frozen(id) VALUES (?1)","args":[{"type":"text","value":"should-not-exist"}],"want_rows":false}}
           ],"replication_index":null}}]"#,
    );
    let batch = &answer["results"][0]["response"]["result"];
    assert!(
        batch["step_errors"][1].is_object(),
        "step 1 duplicates step 0's key: {answer}"
    );
    assert!(batch["step_results"][2].is_null(), "step 2 must be skipped");
    assert!(batch["step_errors"][2].is_null(), "a skipped step is not an error");
    let seen = w.cursor(
        None,
        "SELECT 1 FROM frozen WHERE id = ?1",
        &[Arg::Text("should-not-exist")],
    );
    assert!(seen.rows.is_empty(), "a skipped step must not have run");
}

#[test]
fn closing_a_stream_rolls_back_what_it_held() {
    let w = rig::world("close-rolls-back");
    w.apply_schema();
    let begun = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let inserted = w.cursor(
        begun.baton.as_deref(),
        "INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)",
        &[Arg::Int(0), Arg::Blob(vec![3; 32]), Arg::Blob(b"gone".to_vec())],
    );
    let answer = w.pipeline(inserted.baton.as_deref(), r#"[{"type":"close"}]"#);
    assert!(answer["baton"].is_null());

    let rows = w.cursor(None, "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1", &[]);
    assert!(rows.rows.is_empty(), "closing a stream must roll its transaction back");
}

#[test]
fn an_idle_stream_is_closed_and_its_transaction_rolled_back() {
    let w = rig::world("idle-sweep");
    w.apply_schema();
    let begun = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let held = w.cursor(
        begun.baton.as_deref(),
        "INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)",
        &[Arg::Int(0), Arg::Blob(vec![4; 32]), Arg::Blob(b"abandoned".to_vec())],
    );
    let baton = held.baton.clone().expect("baton");

    let closed = w.server.sweep_idle(std::time::Duration::ZERO);
    assert!(closed >= 1, "the idle stream should have been closed");
    assert_eq!(
        w.server.open_streams(),
        0,
        "every idle stream goes, including the schema's"
    );

    let resumed = w.cursor(Some(&baton), "COMMIT", &[]);
    assert_eq!(resumed.stream_error.as_deref(), Some("unknown or expired stream"));
    let rows = w.cursor(None, "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1", &[]);
    assert!(rows.rows.is_empty(), "an expired stream's writes must be gone");
}

#[test]
fn the_stream_table_is_bounded_and_refuses_before_it_runs_anything() {
    // One slot, so the bound is reachable: only an open transaction keeps a stream, and only one
    // writer can hold `BEGIN IMMEDIATE` at a time.
    let w = rig::world_with("stream-bound", 1);
    w.apply_schema();
    assert_eq!(w.server.open_streams(), 0, "autocommit statements keep no stream");

    let held = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    assert!(held.baton.is_some());
    assert_eq!(w.server.open_streams(), 1);

    let refused = w.cursor(None, "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1", &[]);
    assert_eq!(refused.stream_error.as_deref(), Some("too many open streams"));
    assert_eq!(
        w.server.open_streams(),
        1,
        "a refused request must not have taken a slot"
    );
}

#[test]
fn a_statement_in_autocommit_keeps_no_stream() {
    let w = rig::world("no-leak");
    w.apply_schema();
    for _ in 0..20 {
        let answer = w.cursor(None, "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1", &[]);
        assert!(answer.error().is_none(), "{:?}", answer.error());
        assert!(
            answer.baton.is_none(),
            "nothing was held, so there is no stream to name"
        );
    }
    assert_eq!(
        w.server.open_streams(),
        0,
        "a polite client and an impolite one cost the same"
    );
}
