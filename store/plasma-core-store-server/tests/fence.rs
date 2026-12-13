// SPDX-License-Identifier: AGPL-3.0-only

//! A-167 store fence (docs/design/a167-store-fence.md): only the slot the fence row names writes.

mod rig;

use rig::{Arg, Cursor, IDENTITY, World, now, world, world_requiring_fence};

const WRITE: &str =
    "INSERT INTO meta(key, value) VALUES ('checkpoint', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value";
const READ: &str = "SELECT value FROM meta WHERE key = 'checkpoint'";

fn token(w: &World, slot: Option<&str>) -> String {
    let cap = serde_json::to_string(&World::bus_caps()).expect("caps");
    let slot = slot.map(|s| format!(r#","slot":"{s}""#)).unwrap_or_default();
    let claims = format!(
        r#"{{"sub":"{IDENTITY}","aud":"{}","exp":{},"cap":{cap}{slot}}}"#,
        w.audience(),
        now() + 3600
    );
    w.raw_jwt(&w.signer, r#"{"alg":"EdDSA","typ":"JWT"}"#, &claims)
}

fn run(w: &World, token: &str, baton: Option<&str>, sql: &str, args: &[Arg]) -> Cursor {
    w.cursor_as(token, baton, sql, args)
}

fn write(w: &World, token: &str, value: i64) -> Cursor {
    run(w, token, None, WRITE, &[Arg::Int(value)])
}

fn stored(w: &World, token: &str) -> i64 {
    run(w, token, None, READ, &[]).one_int()
}

fn armed(name: &str) -> (World, String, String) {
    let w = world(name);
    w.apply_schema();
    let blue = token(&w, Some("blue"));
    let green = token(&w, Some("green"));
    assert_eq!(write(&w, &blue, 1).error(), None);
    w.server.fence_arm("blue", 1).expect("arm");
    (w, blue, green)
}

#[test]
fn unarmed_writes_are_unchanged() {
    let w = world("fence_unarmed");
    w.apply_schema();
    let plain = token(&w, None);
    assert_eq!(write(&w, &plain, 7).error(), None);
    assert_eq!(stored(&w, &plain), 7);
}

#[test]
fn only_the_row_slot_writes() {
    let (w, blue, green) = armed("fence_row_slot");
    assert_eq!(write(&w, &blue, 2).error(), None);
    assert_eq!(write(&w, &green, 3).code(), Some("fenced"));
    assert_eq!(write(&w, &token(&w, None), 4).code(), Some("fenced"));
    assert_eq!(stored(&w, &green), 2);
}

#[test]
fn a_fenced_slot_still_opens_and_reads() {
    let (w, _, green) = armed("fence_open");
    for sql in plasma_core_store::sql::SCHEMA {
        assert_eq!(run(&w, &green, None, sql, &[]).error(), None, "{sql}");
    }
    let stamp = "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_v', 53)";
    assert_eq!(run(&w, &green, None, stamp, &[]).error(), None);
    let stamp = "INSERT OR IGNORE INTO meta(key, value) VALUES ('nonce_epoch', ?1)";
    assert_eq!(run(&w, &green, None, stamp, &[Arg::Int(1)]).error(), None);
    let begun = run(&w, &green, None, "BEGIN IMMEDIATE", &[]);
    assert_eq!(begun.error(), None);
    let baton = begun.baton.expect("baton");
    assert_eq!(run(&w, &green, Some(&baton), "COMMIT", &[]).error(), None);
}

#[test]
fn a_refused_write_leaves_the_transaction_uncommitted() {
    let (w, _, green) = armed("fence_tx");
    let begun = run(&w, &green, None, "BEGIN IMMEDIATE", &[]);
    let refused = run(&w, &green, begun.baton.as_deref(), WRITE, &[Arg::Int(9)]);
    assert_eq!(refused.code(), Some("fenced"));
    if let Some(baton) = refused.baton {
        assert!(run(&w, &green, Some(&baton), "COMMIT", &[]).error().is_some());
    }
    assert_eq!(stored(&w, &green), 1);
}

/// A-167: what `info` sends for the fence. A fenced slot is answered, and an unarmed store has the
/// schema question answered without a fence table to select from.
#[test]
fn both_slots_read_the_fence_row() {
    const TABLE: &str = "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'fence'";
    const ROW: &str = "SELECT slot, epoch FROM fence WHERE id = 1";
    let w = world("fence_info");
    let green = token(&w, Some("green"));
    assert_eq!(run(&w, &green, None, TABLE, &[]).error(), None);
    w.server.fence_arm("blue", 1).expect("arm");
    for sql in [TABLE, ROW] {
        assert_eq!(run(&w, &green, None, sql, &[]).error(), None, "{sql}");
    }
}

#[test]
fn the_row_is_read_at_each_write() {
    let (w, blue, green) = armed("fence_flip");
    w.server.fence_arm("green", 2).expect("flip");
    assert_eq!(write(&w, &blue, 5).code(), Some("fenced"));
    assert_eq!(write(&w, &green, 6).error(), None);
}

#[test]
fn a_baton_belongs_to_its_slot() {
    let (w, blue, green) = armed("fence_baton");
    let begun = run(&w, &blue, None, "BEGIN IMMEDIATE", &[]);
    // the cursor route answers 200 and refuses in the body
    let other = run(&w, &green, begun.baton.as_deref(), "COMMIT", &[]);
    assert!(other.error().is_some());
    let again = run(&w, &blue, begun.baton.as_deref(), "COMMIT", &[]);
    assert!(again.error().is_some(), "a baton seen by the other slot is dropped");
}

#[test]
fn an_epoch_is_never_reused() {
    let (w, blue, _) = armed("fence_epoch");
    assert!(w.server.fence_arm("green", 1).is_err());
    w.server.fence_disarm().expect("disarm");
    assert_eq!(write(&w, &token(&w, None), 8).error(), None);
    assert!(w.server.fence_arm("blue", 1).is_err());
    w.server.fence_arm("blue", 2).expect("re-arm");
    assert_eq!(write(&w, &blue, 9).error(), None);
}

#[test]
fn disarming_a_never_armed_database_is_a_no_op() {
    let w = world("fence_disarm_unarmed");
    w.server.fence_disarm().expect("disarm of a never-armed database");
    w.server.fence_disarm().expect("and again");
    assert_eq!(write(&w, &token(&w, None), 3).error(), None);
}

#[test]
fn an_unknown_slot_claim_is_no_token() {
    let w = world("fence_bad_slot");
    let body = rig::cursor_body(None, READ, &[]);
    let (status, _) = w.post("/v3/cursor", Some(&token(&w, Some("red"))), &body);
    assert_eq!(status, 401);
}

// ---- the advance and the driver token (2bc1b419) -------------------------------------------

use plasma_core_store::sql::FENCE_ADVANCE;

fn driver(w: &World, cap: &str, slot: &str) -> String {
    let claims = format!(
        r#"{{"sub":"{IDENTITY}","aud":"{}","exp":{},"cap":{cap}{slot}}}"#,
        w.audience(),
        now() + 3600
    );
    w.raw_jwt(&w.signer, r#"{"alg":"EdDSA","typ":"JWT"}"#, &claims)
}

fn advance(w: &World, token: &str, to: &str, epoch: i64) -> Cursor {
    run(w, token, None, FENCE_ADVANCE, &[Arg::Owned(to.into()), Arg::Int(epoch)])
}

fn status(w: &World, token: &str, sql: &str) -> u16 {
    w.post("/v3/cursor", Some(token), &rig::cursor_body(None, sql, &[])).0
}

#[test]
fn only_the_active_slot_advances() {
    let (w, blue, green) = armed("fence_advance");
    assert_eq!(advance(&w, &green, "green", 1).code(), Some("fenced"));
    assert_eq!(advance(&w, &blue, "red", 1).code(), Some("fenced"));
    // a stale epoch changes nothing
    assert_eq!(advance(&w, &blue, "green", 0).code(), Some("fenced"));
    assert_eq!(write(&w, &blue, 2).error(), None);
    assert_eq!(advance(&w, &blue, "green", 1).error(), None);
    assert_eq!(write(&w, &blue, 3).code(), Some("fenced"));
    assert_eq!(write(&w, &green, 4).error(), None);
}

#[test]
fn the_driver_token_flips_back_once() {
    let (w, blue, green) = armed("fence_flipback");
    let driver = driver(&w, r#"["flipback"]"#, "");
    // nothing has advanced yet
    assert_eq!(advance(&w, &driver, "green", 1).code(), Some("flipback"));
    assert_eq!(advance(&w, &blue, "green", 1).error(), None);
    // not the previous slot, then the wrong epoch
    assert_eq!(advance(&w, &driver, "green", 2).code(), Some("flipback"));
    assert_eq!(advance(&w, &driver, "blue", 1).code(), Some("flipback"));
    assert_eq!(write(&w, &green, 5).error(), None);
    const USED: &str = "SELECT flipback_used_at FROM fence WHERE id = 1 AND flipback_used_at IS NOT NULL";
    assert!(run(&w, &blue, None, USED, &[]).rows.is_empty());
    assert_eq!(advance(&w, &driver, "blue", 2).error(), None);
    assert!(run(&w, &blue, None, USED, &[]).one_int() > 0);
    assert_eq!(write(&w, &green, 6).code(), Some("fenced"));
    assert_eq!(write(&w, &blue, 7).error(), None);
    assert_eq!(advance(&w, &driver, "green", 3).code(), Some("flipback"));
    // a forward advance clears the mark
    assert_eq!(advance(&w, &blue, "green", 3).error(), None);
    assert!(run(&w, &green, None, USED, &[]).rows.is_empty());
}

#[test]
fn the_driver_token_reaches_nothing_else() {
    let (w, blue, _) = armed("fence_driver_only");
    let alone = driver(&w, r#"["flipback"]"#, "");
    for sql in [READ, "BEGIN IMMEDIATE", "COMMIT"] {
        assert_eq!(status(&w, &alone, sql), 403, "{sql}");
    }
    let wider = driver(&w, r#"["flipback","fence:write"]"#, "");
    let slotted = driver(&w, r#"["flipback"]"#, r#","slot":"blue""#);
    for token in [wider, slotted] {
        let body = rig::cursor_body(None, FENCE_ADVANCE, &[Arg::Text("green"), Arg::Int(1)]);
        assert_eq!(w.post("/v3/cursor", Some(&token), &body).0, 403);
    }
    assert_eq!(write(&w, &blue, 8).error(), None);
}

#[test]
fn the_driver_token_does_nothing_unarmed() {
    let w = world("fence_driver_unarmed");
    w.apply_schema();
    let driver = driver(&w, r#"["flipback"]"#, "");
    assert_eq!(advance(&w, &driver, "blue", 1).code(), Some("flipback"));
}

#[test]
fn the_server_flag_arms_without_a_row() {
    let w = world_requiring_fence("fence_required");
    for sql in plasma_core_store::sql::SCHEMA {
        if sql.trim_start().starts_with("CREATE TABLE") {
            let any = token(&w, None);
            assert_eq!(run(&w, &any, None, sql, &[]).error(), None, "{sql}");
        }
    }
    assert_eq!(write(&w, &token(&w, Some("blue")), 1).code(), Some("fenced"));
    w.server.fence_arm("blue", 1).expect("arm");
    assert_eq!(write(&w, &token(&w, Some("blue")), 2).error(), None);
}

/// A non-writer's open stamp on a fresh `require_fence` store (no `meta` table yet) is fenced,
/// not a raw "no such table" error, and the stream is fenced.
#[test]
fn a_stamp_on_a_fresh_required_store_says_fenced() {
    let w = world_requiring_fence("fence_required_stamp");
    let any = token(&w, None);
    for stamp in [
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_v', 53)",
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('nonce_epoch', ?1)",
    ] {
        let args: &[Arg] = if stamp.contains("?1") { &[Arg::Int(1)] } else { &[] };
        let answer = run(&w, &any, None, stamp, args);
        assert_eq!(answer.code(), Some("fenced"), "{stamp}: {:?}", answer.error());
    }
}

/// Arming a database that has no `meta` table yet creates it instead of failing closed.
#[test]
fn arming_a_database_without_meta_creates_it() {
    let w = world_requiring_fence("fence_arm_no_meta");
    w.server.fence_arm("blue", 1).expect("arm on a database with no tables");
    w.apply_schema();
    assert_eq!(write(&w, &token(&w, Some("blue")), 1).error(), None);
    assert_eq!(write(&w, &token(&w, Some("green")), 2).code(), Some("fenced"));
}

#[test]
fn a_refused_write_in_a_pipeline_batch_commits_nothing() {
    let (w, _, green) = armed("fence_pipeline_batch");
    let step = |sql: &str, args: &str| {
        let sql = serde_json::to_string(sql).expect("sql");
        format!(
            r#"{{"condition":null,"stmt":{{"sql":{sql},"sql_id":null,"args":[{args}],"named_args":[],"want_rows":false,"replication_index":null}}}}"#
        )
    };
    let five = r#"{"type":"integer","value":"5"}"#;
    // a stamp the fence lets through (a no-op: the server stamped the row at create),
    // then a refused write, then COMMIT
    let steps = [
        step("BEGIN IMMEDIATE", ""),
        step(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('nonce_epoch', ?1)",
            five,
        ),
        step(WRITE, five),
        step("COMMIT", ""),
    ]
    .join(",");
    let requests =
        format!(r#"[{{"type":"batch","batch":{{"steps":[{steps}],"replication_index":null}}}},{{"type":"close"}}]"#);
    let answer = w.pipeline_as(&green, None, &requests).to_string();
    // the write is refused, and so is the COMMIT behind it
    assert_eq!(answer.matches("not the active writer").count(), 1, "{answer}");
    assert_eq!(
        answer.matches("an earlier statement on this stream").count(),
        1,
        "{answer}"
    );
    assert_eq!(stored(&w, &green), 1);
}

// ---- review findings on 6304e193..72ad32d2 (420e2c97) ---------------------------------------

fn execute(sql: &str, args: &str) -> String {
    let sql = serde_json::to_string(sql).expect("sql");
    format!(
        r#"{{"type":"batch","batch":{{"steps":[{{"condition":null,"stmt":{{"sql":{sql},"sql_id":null,"args":[{args}],"named_args":[],"want_rows":false,"replication_index":null}}}}],"replication_index":null}}}}"#
    )
}

/// (c) a slot that may not write must not keep the active writer out by holding the write lock.
#[test]
fn a_fenced_slot_does_not_block_the_active_writer() {
    let (w, blue, green) = armed("fence_lock_holder");
    let begun = run(&w, &green, None, "BEGIN IMMEDIATE", &[]);
    assert_eq!(begun.error(), None);
    let held = run(&w, &green, begun.baton.as_deref(), READ, &[]);
    assert_eq!(held.error(), None);
    assert!(held.baton.is_some(), "the transaction is still open");
    assert_eq!(write(&w, &blue, 2).error(), None);
}

/// (d) refuted: a refused transaction leaves no stream, so no latched baton outlives it.
#[test]
fn a_refused_stream_is_not_kept() {
    let (w, _, green) = armed("fence_latch");
    let five = r#"{"type":"integer","value":"5"}"#;
    let begun = w.pipeline_as(&green, None, &format!("[{}]", execute("BEGIN IMMEDIATE", "")));
    let baton = begun["baton"]
        .as_str()
        .expect("an open transaction is kept")
        .to_string();
    let refused = w.pipeline_as(&green, Some(&baton), &format!("[{}]", execute(WRITE, five)));
    assert!(refused.to_string().contains("not the active writer"), "{refused}");
    assert!(refused["baton"].is_null(), "{refused}");
    w.server.fence_arm("green", 2).expect("flip");
    assert_eq!(write(&w, &green, 5).error(), None);
    assert_eq!(stored(&w, &green), 5);
}

/// (e) an advance on a store that was never armed is refused as the fence, not as a missing table.
#[test]
fn an_advance_on_an_unarmed_store_says_fenced() {
    let w = world("fence_unarmed_advance");
    w.apply_schema();
    let answer = advance(&w, &token(&w, Some("blue")), "green", 1);
    assert_eq!(answer.code(), Some("fenced"), "{:?}", answer.error());
}

/// (c) continued reads and the open path's no-ops never give a fenced slot the write lock.
#[test]
fn a_fenced_slot_that_keeps_reading_holds_no_write_lock() {
    let (w, blue, green) = armed("fence_lock_reader");
    let begun = run(&w, &green, None, "BEGIN IMMEDIATE", &[]);
    let mut baton = begun.baton.expect("baton");
    let stamp = "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_v', 53)";
    let mut statements = plasma_core_store::sql::SCHEMA.to_vec();
    statements.extend([stamp, READ, READ]);
    for (n, sql) in statements.into_iter().enumerate() {
        let held = run(&w, &green, Some(&baton), sql, &[]);
        assert_eq!(held.error(), None, "{sql}");
        baton = held.baton.expect("still open");
        assert_eq!(write(&w, &blue, 10 + n as i64).error(), None, "{sql}");
    }
    assert_eq!(run(&w, &green, Some(&baton), "COMMIT", &[]).error(), None);
}

/// (c) the slot that advanced may only commit: it cannot keep the lock by reading.
#[test]
fn only_commit_follows_an_advance_in_a_transaction() {
    let (w, blue, green) = armed("fence_lock_advanced");
    let begun = run(&w, &blue, None, "BEGIN IMMEDIATE", &[]);
    let args = [Arg::Owned("green".into()), Arg::Int(1)];
    let moved = run(&w, &blue, begun.baton.as_deref(), FENCE_ADVANCE, &args);
    assert_eq!(moved.error(), None);
    let read = run(&w, &blue, moved.baton.as_deref(), READ, &[]);
    assert_eq!(read.code(), Some("fenced"));
    // rolled back: the row did not move, and the lock is free
    assert_eq!(write(&w, &green, 3).code(), Some("fenced"));
    assert_eq!(write(&w, &blue, 4).error(), None);
}

/// (c) a comment in front of `BEGIN` does not keep the write lock.
#[test]
fn a_commented_begin_from_a_fenced_slot_holds_no_write_lock() {
    let (w, blue, green) = armed("fence_lock_comment");
    for (n, sql) in ["/*x*/ BEGIN IMMEDIATE", "-- x\nBEGIN IMMEDIATE"]
        .into_iter()
        .enumerate()
    {
        let begun = run(&w, &green, None, sql, &[]);
        assert_eq!(begun.error(), None, "{sql:?}");
        let held = run(&w, &green, begun.baton.as_deref(), READ, &[]);
        assert!(held.baton.is_some(), "{sql:?}");
        assert_eq!(write(&w, &blue, 20 + n as i64).error(), None, "{sql:?}");
    }
}

/// What shares a transaction with an advance that moves nothing is not committed.
#[test]
fn an_advance_that_moves_nothing_takes_its_transaction_with_it() {
    let (w, blue, _) = armed("fence_advance_noop");
    let begun = run(&w, &blue, None, "BEGIN IMMEDIATE", &[]);
    let wrote = run(&w, &blue, begun.baton.as_deref(), WRITE, &[Arg::Int(9)]);
    assert_eq!(wrote.error(), None);
    let args = [Arg::Owned("green".into()), Arg::Int(0)];
    let stale = run(&w, &blue, wrote.baton.as_deref(), FENCE_ADVANCE, &args);
    assert_eq!(stale.code(), Some("fenced"));
    if let Some(baton) = stale.baton {
        assert!(run(&w, &blue, Some(&baton), "COMMIT", &[]).error().is_some());
    }
    assert_eq!(stored(&w, &blue), 1);
}

/// With no connection arriving at all, the accept loop's own sweep closes an idle holder.
/// Takes the real idle bound: nothing else drives that path.
#[test]
fn an_idle_holder_is_swept_with_no_traffic() {
    let (w, blue, _) = armed("fence_idle_sweep");
    let begun = run(&w, &blue, None, "BEGIN IMMEDIATE", &[]);
    let baton = begun.baton.expect("baton");
    assert_eq!(run(&w, &blue, Some(&baton), WRITE, &[Arg::Int(2)]).error(), None);
    std::thread::sleep(plasma_core_store_server::limits::STREAM_IDLE + std::time::Duration::from_secs(2));
    assert_eq!(w.server.sweep(), 0, "the loop left the idle stream for us");
    assert_eq!(stored(&w, &blue), 1, "rolled back");
    assert_eq!(write(&w, &blue, 3).error(), None, "the write lock is free");
}
