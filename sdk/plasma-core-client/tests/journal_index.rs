// SPDX-License-Identifier: AGPL-3.0-only

//! The inbox is looked up by transaction once for every sent message the journal is asked about
//! (`unanswered_sends`, so every `summary`, `inbox` and `pickup`). Without an index on
//! `(txn, step)` each look-up reads the whole inbox: over 3 s on a journal of 1540 inbox and 2224
//! outbox rows.

use plasma_core_client::journal::{Journal, SCHEMA_VERSION};
use rusqlite::types::Value;
use rusqlite::{Connection, params};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const T0: i64 = 1_800_000_000;
const WEEK: i64 = 7 * 86_400;
const INBOX: u32 = 1540;
const OUTBOX: u32 = 2224;
const TXNS: u32 = 1781;
const INDEX: &str = "CREATE INDEX IF NOT EXISTS inbox_txn ON inbox(txn, step)";

fn path(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("plasma-core-journal-index-test-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join(format!("{tag}.sqlite"));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(d.join(format!("{tag}.sqlite{suffix}")));
    }
    p
}

fn id<const N: usize>(n: u32) -> [u8; N] {
    let mut b = [0u8; N];
    b[..4].copy_from_slice(&n.to_be_bytes());
    b
}

/// A journal as the client before the index left it, filled to the size where the fault showed.
fn old_journal(p: &Path) {
    drop(Journal::open(p).unwrap());
    let mut c = Connection::open(p).unwrap();
    c.execute_batch("DROP INDEX IF EXISTS inbox_txn").unwrap();
    let tx = c.transaction().unwrap();
    for t in 0..TXNS {
        tx.execute(
            "INSERT INTO txn(txn, opened) VALUES (?1, ?2)",
            params![id::<16>(t), T0 - WEEK],
        )
        .unwrap();
    }
    for i in 0..OUTBOX {
        tx.execute(
            "INSERT INTO outbox(txn, step, msg_id, envelope, state, created, updated) \
             VALUES (?1, ?2, ?3, zeroblob(2000), 'acked_by_bus', ?4, ?4)",
            params![id::<16>(i % TXNS), 1 + i / TXNS, id::<32>(i), T0 - 3600 - i64::from(i)],
        )
        .unwrap();
    }
    for i in 0..INBOX {
        tx.execute(
            "INSERT INTO inbox(channel, msg_id, txn, step, sender, kind, delivery, lease_until, state, \
             envelope, body_plain, received) \
             VALUES ('inbox', ?1, ?2, ?3, 'bob', 'reply', 1, 0, 'done', zeroblob(2200), zeroblob(1500), ?4)",
            params![
                id::<32>(100_000 + i),
                id::<16>((i * 7) % TXNS),
                1 + i % 3,
                T0 - i64::from(i)
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

/// Every row of the three tables the look-up reads, in storage order.
fn everything(p: &Path) -> Vec<Vec<Value>> {
    let c = Connection::open(p).unwrap();
    let mut all = Vec::new();
    for table in ["inbox", "outbox", "txn"] {
        let mut st = c
            .prepare(&format!("SELECT rowid, * FROM {table} ORDER BY rowid"))
            .unwrap();
        let n = st.column_count();
        let rows = st
            .query_map([], |r| {
                (0..n).map(|i| r.get(i)).collect::<rusqlite::Result<Vec<Value>>>()
            })
            .unwrap();
        all.extend(rows.map(Result::unwrap));
    }
    all
}

#[test]
#[allow(clippy::explicit_write)] // `eprintln!` is captured on a pass, and the time is wanted then too
fn the_look_up_is_quick_on_a_large_journal() {
    let p = path("large");
    old_journal(&p);
    let j = Journal::open(&p).unwrap();
    let start = Instant::now();
    let rows = j.unanswered_sends(T0 - WEEK, T0 - 1800, 50).unwrap();
    let took = start.elapsed();
    // written to stderr itself, so the row's log has the time when the test passes too
    writeln!(
        std::io::stderr(),
        "journal_index: unanswered_sends, {INBOX} inbox and {OUTBOX} outbox rows: {took:?}"
    )
    .unwrap();
    assert_eq!(rows.len(), 50);
    assert!(
        took < Duration::from_millis(500),
        "{took:?}: the inbox is read in full once per sent message"
    );
}

#[test]
fn an_old_journal_gets_the_index_and_keeps_every_row_in_order() {
    let p = path("upgrade");
    old_journal(&p);
    let before = everything(&p);
    let j = Journal::open(&p).unwrap();
    let columns: Vec<String> = Connection::open(&p)
        .unwrap()
        .prepare("SELECT name FROM pragma_index_info('inbox_txn') ORDER BY seqno")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(columns, ["txn", "step"]);
    assert_eq!(SCHEMA_VERSION, 1);
    assert_eq!(j.meta("schema_version").unwrap(), Some(b"1".to_vec()));
    assert!(everything(&p) == before, "a row was lost, changed or moved");
    // the answer itself does not depend on the index
    let with = j.unanswered_sends(T0 - WEEK, T0 - 1800, 50).unwrap();
    Connection::open(&p)
        .unwrap()
        .execute_batch("DROP INDEX inbox_txn")
        .unwrap();
    let without = j.unanswered_sends(T0 - WEEK, T0 - 1800, 50).unwrap();
    assert!(with == without, "the index changed the answer");
}

/// The way back. On the client from before the index this runs that client's own `open` against a
/// journal that has it.
#[test]
fn a_journal_that_has_the_index_opens_and_reads() {
    let p = path("back");
    old_journal(&p);
    Connection::open(&p).unwrap().execute_batch(INDEX).unwrap();
    let before = everything(&p);
    let j = Journal::open(&p).unwrap();
    assert_eq!(j.meta("schema_version").unwrap(), Some(b"1".to_vec()));
    assert_eq!(j.unanswered_sends(T0 - WEEK, T0 - 1800, 50).unwrap().len(), 50);
    assert!(everything(&p) == before, "a row was lost, changed or moved");
}
