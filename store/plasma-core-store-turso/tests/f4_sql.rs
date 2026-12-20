// SPDX-License-Identifier: AGPL-3.0-only

//! F4 schema B (protocol §8.5): the side-table statements, run as `templates::WIRE` spells them,
//! on the Turso engine with no cipher (moved from the removed rusqlite crate by A-137).
//!
//! The Spin store and the Turso backend send these exact strings (`sql_templates.rs` holds them to
//! it). This file runs the same text on a bare in-memory Turso database, so a statement that does
//! not parse, or a `dead_letter` selection that picks the wrong rows, fails here first.
//!
//! A separate test file on purpose, as `space_schema.rs` is: the scaffolding statements below
//! must never look like statements a backend issues.

use plasma_core_store::block_on;
use plasma_core_store::sql::{NO_DEAD_AT, SCHEMA, SCHEMA_V, templates::WIRE};
use turso::Value;

/// The one `WIRE` entry that starts with `head`.
fn wire(head: &str) -> &'static str {
    let hits: Vec<_> = WIRE.iter().filter(|s| s.starts_with(head)).collect();
    assert_eq!(hits.len(), 1, "{head}: {hits:?}");
    hits[0]
}

/// A bare connection with blocking calls, so the cases below read as the rusqlite ones did.
struct Connection(turso::Connection);

impl Connection {
    fn execute(&self, sql: &str, p: Vec<Value>) -> Result<u64, turso::Error> {
        block_on(self.0.execute(sql, p))
    }

    fn rows(&self, sql: &str, p: Vec<Value>) -> Vec<Vec<Value>> {
        block_on(async {
            let mut rs = self.0.query(sql, p).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
            let mut out = Vec::new();
            while let Some(r) = rs.next().await.unwrap() {
                out.push((0..r.column_count()).map(|i| r.get_value(i).unwrap()).collect());
            }
            out
        })
    }

    fn first(&self, sql: &str, p: Vec<Value>) -> Option<Vec<Value>> {
        self.rows(sql, p).into_iter().next()
    }
}

fn i(v: &Value) -> i64 {
    match v {
        Value::Integer(n) => *n,
        other => panic!("not an integer: {other:?}"),
    }
}

fn b(v: &Value) -> Vec<u8> {
    match v {
        Value::Blob(x) => x.clone(),
        other => panic!("not a blob: {other:?}"),
    }
}

fn t(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn n(x: i64) -> Value {
    Value::Integer(x)
}

fn bl(x: &[u8]) -> Value {
    Value::Blob(x.to_vec())
}

fn db() -> Connection {
    let c = block_on(async {
        turso::Builder::new_local(":memory:")
            .build()
            .await
            .unwrap()
            .connect()
            .unwrap()
    });
    let c = Connection(c);
    for s in SCHEMA {
        c.execute(s, vec![]).unwrap_or_else(|e| panic!("{s}: {e}"));
    }
    c
}

const CH: &str = "inbox:a";

fn id(n: u8) -> Vec<u8> {
    vec![n; 32]
}

fn enqueue_until(c: &Connection, m: &[u8], now: i64, dead_at: i64) {
    c.execute(wire("INSERT OR IGNORE INTO queue("), vec![t(CH), bl(m), n(now)])
        .unwrap();
    c.execute(wire("INSERT OR IGNORE INTO queue_f4("), vec![t(CH), bl(m), n(dead_at)])
        .unwrap();
}

/// `claim`: the queue update, then the strike.
fn claim(c: &Connection, m: &[u8], now: i64, lease_s: i64) {
    let r = c
        .first(
            "SELECT ord, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
            vec![t(CH), bl(m)],
        )
        .unwrap();
    let (ord, d) = (i(&r[0]), i(&r[1]));
    c.execute(
        wire("UPDATE queue SET claimant = ?1"),
        vec![t("bob"), n(d + 1), n(now + lease_s), n(ord)],
    )
    .unwrap();
    c.execute(wire("UPDATE queue_f4 SET strikes"), vec![t(CH), bl(m)])
        .unwrap();
}

/// `hold` after its checks: the lease, then the upsert; `true` when this is the first hold.
fn hold(c: &Connection, m: &[u8], now: i64, lease_s: i64) -> bool {
    c.execute(
        wire("UPDATE queue SET lease_until"),
        vec![t(CH), bl(m), n(now + lease_s)],
    )
    .unwrap();
    let ever = i(&c
        .first(wire("INSERT INTO queue_f4("), vec![t(CH), bl(m), n(NO_DEAD_AT)])
        .unwrap()[0]);
    ever == 0
}

fn due(c: &Connection, max: u32, now: i64) -> Vec<Vec<u8>> {
    c.rows(
        wire("SELECT q.msg_id FROM queue q LEFT JOIN queue_f4"),
        vec![t(CH), n(max.into()), n(now)],
    )
    .iter()
    .map(|r| b(&r[0]))
    .collect()
}

fn side(c: &Connection, m: &[u8]) -> Option<(i64, i64, i64)> {
    c.first(
        "SELECT strikes, ever_held, dead_at FROM queue_f4 WHERE channel = ?1 AND msg_id = ?2",
        vec![t(CH), bl(m)],
    )
    .map(|r| (i(&r[0]), i(&r[1]), i(&r[2])))
}

#[test]
fn a_claim_strikes_a_hold_resets_and_the_first_hold_is_reported_once() {
    let c = db();
    let m = id(1);
    enqueue_until(&c, &m, 0, 1_000);
    assert_eq!(side(&c, &m), Some((0, 0, 1_000)));
    claim(&c, &m, 10, 30);
    claim(&c, &m, 50, 30);
    assert_eq!(side(&c, &m).unwrap().0, 2, "two claims, two strikes");

    assert!(hold(&c, &m, 60, 30), "first hold");
    assert_eq!(side(&c, &m), Some((0, 0, 1_000)), "strikes reset, dead_at kept");
    c.execute(wire("UPDATE queue_f4 SET ever_held"), vec![t(CH), bl(&m)])
        .unwrap();
    assert!(!hold(&c, &m, 70, 30), "a hold after mark_held is not first");
    assert_eq!(side(&c, &m), Some((0, 1, 1_000)));
}

#[test]
fn dead_letter_takes_strikes_off_lease_and_dead_at_even_under_lease() {
    let c = db();
    let (a, b) = (id(1), id(2));
    enqueue_until(&c, &a, 0, 1_000);
    enqueue_until(&c, &b, 0, 1_000);
    claim(&c, &a, 10, 30); // a: strikes 1, leased to 40
    assert!(due(&c, 1, 20).is_empty(), "under a live lease strikes do not count");
    assert_eq!(due(&c, 1, 40), vec![a.clone()], "lease over: strikes 1 >= max 1");

    assert!(hold(&c, &a, 41, 30));
    assert!(due(&c, 1, 100).is_empty(), "a hold reset the strikes");

    claim(&c, &b, 900, 5_000); // b leased far past its dead_at
    assert_eq!(due(&c, 9, 999), Vec::<Vec<u8>>::new());
    assert_eq!(
        due(&c, 9, 1_000),
        vec![a.clone(), b.clone()],
        "dead_at binds under a lease, in queue order"
    );
}

#[test]
fn an_entry_without_a_side_row_reads_as_strikes_equal_delivery_and_no_age_bound() {
    let c = db();
    let m = id(3);
    c.execute(wire("INSERT OR IGNORE INTO queue("), vec![t(CH), bl(&m), n(0)])
        .unwrap();
    claim(&c, &m, 10, 30); // the strike update touches no row
    assert_eq!(side(&c, &m), None);
    assert!(due(&c, 2, 100).is_empty());
    assert!(due(&c, 1, i64::MAX - 1).contains(&m), "delivery 1 >= max 1");
    assert!(due(&c, 2, i64::MAX - 1).is_empty(), "no age bound without a side row");

    assert!(hold(&c, &m, 100, 30), "a first hold makes the side row");
    assert_eq!(side(&c, &m), Some((0, 0, NO_DEAD_AT)));
    assert!(
        due(&c, 1, i64::MAX - 1).is_empty(),
        "now it counts strikes, which the hold reset"
    );
}

#[test]
fn ack_and_burial_take_the_side_row_with_them() {
    let c = db();
    let m = id(4);
    enqueue_until(&c, &m, 0, 1_000);
    c.execute(wire("DELETE FROM queue WHERE"), vec![t(CH), bl(&m)]).unwrap();
    c.execute(wire("DELETE FROM queue_f4 WHERE"), vec![t(CH), bl(&m)])
        .unwrap();
    assert_eq!(side(&c, &m), None);
    // mark_held of a gone entry is a no-op
    assert_eq!(
        c.execute(wire("UPDATE queue_f4 SET ever_held"), vec![t(CH), bl(&m)])
            .unwrap(),
        0
    );
}

#[test]
fn the_v53_stamp_on_the_wire_names_schema_v() {
    let c = db();
    assert_eq!(i(&c.first(wire("SELECT COUNT(*) FROM queue"), vec![]).unwrap()[0]), 0);
    c.execute(
        wire("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_v'"),
        vec![],
    )
    .unwrap();
    let v = i(&c
        .first(wire("SELECT value FROM meta WHERE key = 'schema_v'"), vec![])
        .unwrap()[0]);
    assert_eq!(v, SCHEMA_V, "the literal in the wire stamp must be SCHEMA_V");
}

#[test]
fn v53_creates_the_acked_tombstone_table_keyed_per_channel() {
    // F23b DDL only (docs/decisions.md O24): the same id on another channel is its own tombstone.
    let c = db();
    let ins = "INSERT OR IGNORE INTO acked(channel, msg_id) VALUES (?1, ?2)";
    assert_eq!(c.execute(ins, vec![t("inbox:t"), bl(&id(200))]).unwrap(), 1);
    assert_eq!(
        c.execute(ins, vec![t("inbox:t"), bl(&id(200))]).unwrap(),
        0,
        "one tombstone per (channel, msg_id)"
    );
    assert_eq!(
        c.execute(ins, vec![t("inbox:u"), bl(&id(200))]).unwrap(),
        1,
        "another channel is its own entry"
    );
}
