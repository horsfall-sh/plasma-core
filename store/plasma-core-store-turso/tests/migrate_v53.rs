// SPDX-License-Identifier: AGPL-3.0-only

//! `migrate-queue-v53` (F4 schema B, protocol §8.5): a v52 file is refused by a server start,
//! planned without a write, applied once, re-applied as a no-op, and rolled back only with the
//! holds' loss accepted. The tool under test is the library function the example wraps.

mod rig;

use plasma_core_store::block_on;
use plasma_core_store_turso::{Cipher, V53Mode, V53Report, connect, migrate_queue_v53, open_database};
use rig::world;

const NOW: i64 = 1_000_000;
const DEAD_AFTER: i64 = 86_400;
const LATE: i64 = NOW + 10 * DEAD_AFTER;

/// The test's envelope reader: `[1]` has a late deadline, `[2]` none, anything else does not parse.
fn deadline_of(b: &[u8]) -> Result<Option<i64>, String> {
    match b {
        [1] => Ok(Some(LATE)),
        [2] => Ok(None),
        _ => Err("bad envelope".into()),
    }
}

fn sql(w: &rig::World, path: &str, stmts: &[&str]) {
    block_on(async {
        let (db, _) = open_database(path, Cipher::Aes256Gcm, &w.key(), NOW, "plasma-core-test")
            .await
            .unwrap();
        let c = connect(&db).await.unwrap();
        for s in stmts {
            c.execute(*s, ()).await.unwrap();
        }
    });
}

/// Rows of `(channel, strikes, ever_held, dead_at)`, read on a raw connection after a v53 open.
fn side(w: &rig::World, path: &str) -> Vec<(String, i64, i64, i64)> {
    block_on(async {
        let (db, _) = open_database(path, Cipher::Aes256Gcm, &w.key(), NOW, "plasma-core-test")
            .await
            .unwrap();
        let c = connect(&db).await.unwrap();
        let mut rs = c
            .query(
                "SELECT channel, strikes, ever_held, dead_at FROM queue_f4 ORDER BY channel",
                (),
            )
            .await
            .unwrap();
        let mut out = Vec::new();
        while let Some(r) = rs.next().await.unwrap() {
            let t = |i| match r.get_value(i).unwrap() {
                turso::Value::Text(s) => s,
                v => panic!("{v:?}"),
            };
            let n = |i| match r.get_value(i).unwrap() {
                turso::Value::Integer(n) => n,
                v => panic!("{v:?}"),
            };
            out.push((t(0), n(1), n(2), n(3)));
        }
        out
    })
}

fn opens(w: &rig::World, path: &str) -> Result<(), String> {
    block_on(open_database(
        path,
        Cipher::Aes256Gcm,
        &w.key(),
        NOW,
        "plasma-core-test",
    ))
    .map(|_| ())
    .map_err(|e| e.to_string())
}

fn tool(w: &rig::World, path: &str, mode: V53Mode) -> Result<V53Report, String> {
    block_on(migrate_queue_v53(
        path,
        Cipher::Aes256Gcm,
        &w.key(),
        NOW,
        DEAD_AFTER,
        &deadline_of,
        mode,
    ))
    .map_err(|e| e.to_string())
}

/// A v52 file holding: `inbox:a` with a late-deadline envelope and 2 deliveries, `inbox:b` with
/// no deadline and no delivery, `inbox:c` whose envelope is not in `blobs`, and `held:x`.
fn v52(w: &rig::World, name: &str, bad_envelope: bool) -> String {
    let path = w.path(name);
    let b = if bad_envelope { "X'09'" } else { "X'02'" };
    let blob_b = format!("INSERT INTO blobs(hash, bytes, expires) VALUES (X'0B', {b}, NULL)");
    sql(
        w,
        &path,
        &[
            "INSERT INTO queue(channel, msg_id, delivery, not_before) VALUES ('inbox:a', X'0A', 2, 0)",
            "INSERT INTO queue(channel, msg_id, delivery, not_before) VALUES ('inbox:b', X'0B', 0, 0)",
            "INSERT INTO queue(channel, msg_id, delivery, not_before) VALUES ('inbox:c', X'0C', 1, 0)",
            "INSERT INTO queue(channel, msg_id, delivery, not_before) VALUES ('held:x', X'0D', 5, 0)",
            "INSERT INTO blobs(hash, bytes, expires) VALUES (X'0A', X'01', NULL)",
            &blob_b,
            "DROP TABLE queue_f4",
            "DELETE FROM meta WHERE key = 'schema_v'",
        ],
    );
    path
}

#[test]
fn a_fresh_file_is_v53_and_a_v52_file_is_refused_by_a_server_start() {
    let w = world("v53-gate", Cipher::Aes256Gcm);
    let path = w.path("fresh");
    opens(&w, &path).unwrap();
    opens(&w, &path).expect("a fresh file was stamped v53 and reopens");
    let old = v52(&w, "old", false);
    let e = opens(&w, &old).unwrap_err();
    assert!(e.contains("migrate-queue-v53"), "{e}");
}

#[test]
fn plan_writes_nothing_apply_fills_inbox_side_rows_once_and_a_second_apply_is_a_no_op() {
    let w = world("v53-apply", Cipher::Aes256Gcm);
    let path = v52(&w, "q", false);

    let p = tool(&w, &path, V53Mode::Plan).unwrap();
    assert_eq!(
        (p.from_v, p.inbox_entries, p.side_rows, p.no_envelope, p.changed),
        (None, 3, 3, 1, false)
    );
    assert!(opens(&w, &path).is_err(), "plan left the file v52");

    let a = tool(&w, &path, V53Mode::Apply).unwrap();
    assert_eq!((a.side_rows, a.anomalies, a.changed), (3, 0, true));
    let floor = NOW + DEAD_AFTER;
    assert_eq!(
        side(&w, &path),
        vec![
            ("inbox:a".into(), 2, 0, LATE),  // strikes = delivery; the later deadline wins
            ("inbox:b".into(), 0, 0, floor), // no deadline: now + dead_after
            ("inbox:c".into(), 1, 0, floor), // no envelope: now + dead_after, counted
        ],
        "held:x gets no side row"
    );

    let again = tool(&w, &path, V53Mode::Apply).unwrap();
    assert_eq!((again.from_v, again.side_rows, again.changed), (Some(53), 0, false));
}

#[test]
fn an_envelope_that_does_not_parse_fails_the_apply_and_nothing_is_written() {
    let w = world("v53-bad", Cipher::Aes256Gcm);
    let path = v52(&w, "q", true);
    let e = tool(&w, &path, V53Mode::Apply).unwrap_err();
    assert!(e.contains("does not parse"), "{e}");
    assert!(opens(&w, &path).is_err(), "still v52");
}

#[test]
fn rollback_refuses_while_an_entry_has_been_held_unless_the_loss_is_accepted() {
    let w = world("v53-down", Cipher::Aes256Gcm);
    let path = v52(&w, "q", false);
    tool(&w, &path, V53Mode::Apply).unwrap();
    sql(
        &w,
        &path,
        &["UPDATE queue_f4 SET ever_held = 1 WHERE channel = 'inbox:a'"],
    );

    let e = tool(
        &w,
        &path,
        V53Mode::Rollback {
            force_lose_holds: false,
        },
    )
    .unwrap_err();
    assert!(e.contains("--force-lose-holds"), "{e}");
    opens(&w, &path).expect("a refused rollback left the file v53");

    let r = tool(&w, &path, V53Mode::Rollback { force_lose_holds: true }).unwrap();
    assert_eq!((r.side_rows, r.held, r.changed), (3, 1, true));
    assert!(opens(&w, &path).is_err(), "back to v52");
    let e = tool(&w, &path, V53Mode::Rollback { force_lose_holds: true }).unwrap_err();
    assert!(e.contains("v52"), "a second rollback refuses: {e}");
    tool(&w, &path, V53Mode::Apply).expect("and the file migrates up again");
}
