// SPDX-License-Identifier: AGPL-3.0-only

//! The console's Calls view, computed from a recorded run file instead of a running bus.
//!
//! A run file (`docs/runs/*.json`, written by the builder) holds the signed ledger entries of a
//! stage demo with the bus id, the ledger's public key, the first index, the size and the head
//! hash. This example passes them through the same two steps the console takes: the verifier
//! (`plasma-core-console-verify`, which the browser runs as wasm) and the Calls fold. Only a verified
//! entry is folded. It reads one file and calls nothing.
//!
//! Usage: cargo run -p plasma-core-console --example calls_from_run -- <run.json> [now]
//! `now` (Unix seconds) decides what counts as stuck; it defaults to the last entry's time.

use plasma_core_console::calls::Calls;
use plasma_core_console_verify::{VerifyRequest, verify};
use serde::Deserialize;

#[derive(Deserialize)]
struct RunFile {
    bus_id: String,
    ledger_pk: String,
    n0: u64,
    size: u64,
    head_hash: Option<String>,
    entries: Vec<String>,
}

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("usage: calls_from_run <run.json> [now]");
    let run: RunFile = serde_json::from_slice(&std::fs::read(&path).expect("read the run file")).expect("a run file");
    // The run file holds entries from index 0; n0 is where the demo's own entries begin.
    let result = verify(&VerifyRequest {
        bus_id: run.bus_id.clone(),
        ledger_pk: run.ledger_pk,
        entries: run.entries,
        first_index: 0,
        size: run.size,
        head_hash: run.head_hash,
        note: None,
        checkpoint_keys: vec![],
        witness_keys: vec![],
    });
    let mut calls = Calls::default();
    for e in result.entries.iter().filter(|e| e.verified && e.index >= run.n0) {
        calls.fold(e);
    }
    // The kinds of the demo's own entries, so that an entry the fold skipped is seen.
    let mut kinds = std::collections::BTreeMap::<String, u64>::new();
    for e in result.entries.iter().filter(|e| e.index >= run.n0) {
        // An entry that decodes but fails its signature still has a kind; it counts as not verified.
        let kind = match (&e.ev, e.verified) {
            (Some(ev), true) => ev.clone(),
            _ => "not verified".to_string(),
        };
        *kinds.entry(kind).or_default() += 1;
    }
    let last_ts = result.entries.iter().filter_map(|e| e.ts).max().unwrap_or(0);
    let now = args
        .next()
        .map(|s| s.parse().expect("now in Unix seconds"))
        .unwrap_or(last_ts);
    let out = serde_json::json!({
        "bus_id": run.bus_id,
        "chain_ok": result.chain_ok,
        // `verified` and `failed` count the whole file from index 0; the fold starts at n0.
        "verified": result.verified_count,
        "failed": result.failed_count,
        "head_hash_matches": result.head_hash_matches,
        "folded_from_index": run.n0,
        "note": "verified and failed count the whole file from index 0; the Calls fold starts at folded_from_index",
        "kinds_from_index": kinds,
        "calls": calls.view(now),
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("json"));
}
