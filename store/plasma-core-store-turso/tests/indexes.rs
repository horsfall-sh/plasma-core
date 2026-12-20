// SPDX-License-Identifier: AGPL-3.0-only

//! Q3-21: the claim read and the nonce sweep use an index, not a scan and a sort. Run on a bare
//! in-memory Turso database with the exact `templates::WIRE` text the backends send (moved from
//! the removed rusqlite crate by A-137; the plan is now the engine's that serves them).

use plasma_core_store::block_on;
use plasma_core_store::sql::{SCHEMA, templates::WIRE};
use turso::Value;

fn wire(head: &str) -> &'static str {
    let hits: Vec<_> = WIRE.iter().filter(|s| s.starts_with(head)).collect();
    assert_eq!(hits.len(), 1, "{head}: {hits:?}");
    hits[0]
}

/// Every text column of `EXPLAIN QUERY PLAN`, one line per step.
fn plan(sql: &str, n: usize) -> String {
    block_on(async {
        let c = turso::Builder::new_local(":memory:")
            .build()
            .await
            .unwrap()
            .connect()
            .unwrap();
        for s in SCHEMA {
            c.execute(*s, ()).await.unwrap_or_else(|e| panic!("{s}: {e}"));
        }
        let args: Vec<Value> = (0..n as i64).map(Value::Integer).collect();
        let q = format!("EXPLAIN QUERY PLAN {sql}");
        let mut rs = c.query(&q, args).await.unwrap_or_else(|e| panic!("{q}: {e}"));
        let mut out = Vec::new();
        while let Some(r) = rs.next().await.unwrap() {
            let cols: Vec<String> = (0..r.column_count())
                .filter_map(|i| match r.get_value(i).unwrap() {
                    Value::Text(t) => Some(t),
                    _ => None,
                })
                .collect();
            out.push(cols.join(" "));
        }
        out.join("\n")
    })
}

#[test]
fn the_claim_read_walks_queue_channel_ord_with_no_sort() {
    let p = plan(wire("SELECT ord, msg_id, delivery, claimant IS NOT NULL FROM queue"), 3);
    assert!(p.contains("queue_channel_ord"), "{p}");
    assert!(!p.contains("TEMP B-TREE"), "a sort per claim: {p}");
}

#[test]
fn the_nonce_sweep_uses_nonces_expires() {
    let p = plan(wire("DELETE FROM nonces WHERE expires"), 1);
    assert!(p.contains("nonces_expires"), "{p}");
    assert!(!p.contains("SCAN"), "a full scan per nonce check: {p}");
}
