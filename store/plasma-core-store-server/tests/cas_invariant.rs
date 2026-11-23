// SPDX-License-Identifier: AGPL-3.0-only

//! The hard invariant: the store is correct although the bus can never see an affected-row count.
//!
//! Measured in L1 (`docs/design/store-server-l1.md` §3 fact 4): on the libsql path every statement
//! travels as a cursor batch, and the client updates `changes()` / `last_insert_rowid()` only on
//! the pipeline path — so a Spin-hosted bus reads 0 for both, always. Anything in the store that
//! decided an outcome by counting affected rows would be silently wrong there.
//!
//! The rig makes that structural: it discards `affected_row_count` and `last_inserted_rowid` from
//! every answer, so these tests *cannot* read them even by accident. What is left is what the bus
//! really has: the rows a `SELECT` returns, and the error code of a statement that failed. Both
//! compare-and-set patterns the bus relies on are exercised through that keyhole.
//!
//! The second half of the file is the write lock: we queue for it and then refuse, where `sqld`
//! hands it to the next writer after five seconds and throws the holder's committed-looking work
//! away.

mod rig;

use rig::{Arg, Cell};
use std::time::Instant;

const HEAD: &str = "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1";
const APPEND: &str = "INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)";
const RANGE: &str = "SELECT idx, hash, bytes FROM ledger WHERE idx >= ?1 AND idx < ?2 ORDER BY idx";

fn entry(n: i64) -> Vec<Arg> {
    vec![
        Arg::Int(n),
        Arg::Blob(vec![n as u8; 32]),
        Arg::Blob(format!("entry-{n}").into_bytes()),
    ]
}

#[test]
fn the_ledger_cas_is_decided_by_reads_and_error_codes_alone() {
    let w = rig::world("cas-ledger");
    w.apply_schema();

    // Appender A: read the head inside a transaction, append the next index, commit.
    let a = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let head = w.cursor(a.baton.as_deref(), HEAD, &[]);
    assert!(head.rows.is_empty(), "a fresh ledger has no head");
    let appended = w.cursor(head.baton.as_deref(), APPEND, &entry(0));
    assert!(appended.error().is_none(), "{:?}", appended.error());
    let committed = w.cursor(appended.baton.as_deref(), "COMMIT", &[]);
    assert!(committed.error().is_none(), "{:?}", committed.error());

    // Appender B, with a stale idea of the head: the primary key refuses it, and the refusal is a
    // code — not a row count — so B can tell the difference between "someone beat me" and "it
    // worked".
    let b = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let collision = w.cursor(b.baton.as_deref(), APPEND, &entry(0));
    assert_eq!(collision.code(), Some("SQLITE_CONSTRAINT"), "{:?}", collision.error());
    let rolled = w.cursor(collision.baton.as_deref(), "ROLLBACK", &[]);
    assert!(rolled.error().is_none(), "{:?}", rolled.error());

    // B re-reads, finds the real head, and appends at the next index.
    let b2 = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let head = w.cursor(b2.baton.as_deref(), HEAD, &[]);
    assert_eq!(head.rows[0][0], Cell::Int(0), "the head is read, never counted");
    let appended = w.cursor(head.baton.as_deref(), APPEND, &entry(1));
    assert!(appended.error().is_none(), "{:?}", appended.error());
    let committed = w.cursor(appended.baton.as_deref(), "COMMIT", &[]);
    assert!(committed.error().is_none(), "{:?}", committed.error());

    // Exactly two entries, in order, and the chain has no gap — all established by reading.
    let rows = w.cursor(None, RANGE, &[Arg::Int(0), Arg::Int(10)]);
    assert_eq!(rows.rows.len(), 2);
    assert_eq!(rows.rows[0][0], Cell::Int(0));
    assert_eq!(rows.rows[1][0], Cell::Int(1));
}

#[test]
fn a_claim_is_decided_by_reading_the_row_back() {
    let w = rig::world("cas-claim");
    w.apply_schema();
    let msg = vec![11u8; 32];
    let queued = w.cursor(
        None,
        "INSERT OR IGNORE INTO queue(channel, msg_id, not_before) VALUES (?1, ?2, ?3)",
        &[Arg::Text("inbox/bus-a"), Arg::Blob(msg.clone()), Arg::Int(0)],
    );
    assert!(queued.error().is_none(), "{:?}", queued.error());

    // The claim: find the row, update it, then read it back. The update's own row count is not
    // available, so the read-back is the proof — which is how the store is written.
    let found = w.cursor(
        None,
        "SELECT ord, msg_id, delivery, claimant IS NOT NULL FROM queue WHERE channel = ?1 AND (claimant IS NULL OR lease_until <= ?2) AND not_before <= ?2 ORDER BY ord LIMIT ?3",
        &[Arg::Text("inbox/bus-a"), Arg::Int(100), Arg::Int(10)],
    );
    assert_eq!(found.rows.len(), 1, "{:?}", found.error());
    let ord = match found.rows[0][0] {
        Cell::Int(i) => i,
        ref other => panic!("ord should be an integer, got {other:?}"),
    };

    let claimed = w.cursor(
        None,
        "UPDATE queue SET claimant = ?1, delivery = ?2, lease_until = ?3 WHERE ord = ?4",
        &[Arg::Text("bus-a"), Arg::Int(1), Arg::Int(200), Arg::Int(ord)],
    );
    assert!(claimed.error().is_none(), "{:?}", claimed.error());
    let back = w.cursor(
        None,
        "SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
        &[Arg::Text("inbox/bus-a"), Arg::Blob(msg.clone())],
    );
    assert_eq!(
        back.rows[0][0],
        Cell::Text("bus-a".into()),
        "the read-back decides the claim"
    );
    assert_eq!(back.rows[0][1], Cell::Int(1));

    // An update that matches nothing is indistinguishable from one that matched, *until* the
    // read-back: with no row count, this is the only honest check, and it holds.
    let missed = w.cursor(
        None,
        "UPDATE queue SET claimant = ?1, delivery = ?2, lease_until = ?3 WHERE ord = ?4",
        &[Arg::Text("bus-b"), Arg::Int(9), Arg::Int(300), Arg::Int(999_999)],
    );
    assert!(
        missed.error().is_none(),
        "an update that matches nothing is not an error"
    );
    let back = w.cursor(
        None,
        "SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
        &[Arg::Text("inbox/bus-a"), Arg::Blob(msg)],
    );
    assert_eq!(
        back.rows[0][0],
        Cell::Text("bus-a".into()),
        "nobody else took the claim"
    );
    assert_eq!(back.rows[0][1], Cell::Int(1));
}

#[test]
fn the_write_lock_is_queued_and_then_refused_never_taken_from_its_holder() {
    let w = rig::world("write-lock");
    w.apply_schema();

    // A holds the write lock with an uncommitted append.
    let a = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let a = w.cursor(a.baton.as_deref(), APPEND, &entry(0));
    assert!(a.error().is_none(), "{:?}", a.error());

    // B asks for it. It waits for the busy timeout and is refused — and A's work is untouched.
    let started = Instant::now();
    let b = w.cursor(None, "BEGIN IMMEDIATE", &[]);
    let waited = started.elapsed();
    assert_eq!(b.code(), Some("SQLITE_BUSY"), "{:?}", b.error());
    assert!(
        waited >= plasma_core_store_server::limits::BUSY_TIMEOUT / 2,
        "the second writer should have waited for the lock, not been refused instantly ({waited:?})"
    );

    let committed = w.cursor(a.baton.as_deref(), "COMMIT", &[]);
    assert!(
        committed.error().is_none(),
        "the holder's commit must still succeed: {:?}",
        committed.error()
    );
    let rows = w.cursor(None, RANGE, &[Arg::Int(0), Arg::Int(10)]);
    assert_eq!(rows.rows.len(), 1, "the holder's write survived the contention");
}
