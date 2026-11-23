// SPDX-License-Identifier: AGPL-3.0-only

//! `Server::checkpoint` is the last thing the process does, and it must leave a `-wal` a copy can
//! ignore (B3). The pragma answers with a row; until that row is stepped the engine has done no
//! work, so a checkpoint that only *prepares* the query is a no-op that reports success.

mod rig;

use rig::Arg;

fn wal_len(w: &rig::World) -> u64 {
    std::fs::metadata(format!("{}-wal", w.db_path))
        .map(|m| m.len())
        .unwrap_or(0)
}

#[test]
fn checkpoint_truncates_the_wal() {
    let w = rig::world("checkpoint-truncates");
    w.apply_schema();
    for i in 0..50 {
        let c = w.cursor(
            None,
            "INSERT INTO meta(key, value) VALUES ('checkpoint', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            &[Arg::Int(i)],
        );
        assert!(c.error().is_none(), "{:?}", c.error());
    }
    assert!(wal_len(&w) > 0, "the writes should have left frames in the WAL");

    w.server.close_all_streams();
    w.server
        .checkpoint()
        .expect("nothing reads, so the checkpoint completes");
    assert_eq!(wal_len(&w), 0, "a TRUNCATE checkpoint leaves a zero-length -wal");
}

#[test]
fn a_checkpoint_that_cannot_finish_says_so() {
    let w = rig::world("checkpoint-blocked");
    w.apply_schema();
    // An open write transaction holds the WAL: TRUNCATE cannot complete past it. The engine
    // reports that as `busy = 1` on an Ok row, and the server must turn it into an error so the
    // shutdown path can say the copy is not clean.
    let open = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let baton = open.baton.expect("an open transaction keeps its stream");
    let c = w.cursor(
        Some(&baton),
        "INSERT INTO meta(key, value) VALUES ('checkpoint', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        &[Arg::Int(1)],
    );
    assert!(c.error().is_none(), "{:?}", c.error());
    assert!(
        w.server.checkpoint().is_err(),
        "a checkpoint blocked by a writer must not report success"
    );
}
