// SPDX-License-Identifier: AGPL-3.0-only

//! A-253 (ravens 18211113 finding 3): `bus_status_set` with `idle` and a ref is refused in the
//! tool, before the signer spends a status sequence number or the bus sees a request.

#[path = "../../plasma-core-client/tests/rig/mod.rs"]
mod rig;

use rig::*;
use serde_json::{Value, json};
use std::io::BufReader;
use plasma_core_sidecar::Service;

fn call(svc: &mut Service<InProc>, args: Value) -> Value {
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "bus_status_set", "arguments": args}});
    let mut out: Vec<u8> = Vec::new();
    plasma_core_sidecar::serve(svc, BufReader::new(format!("{req}\n").as_bytes()), &mut out).unwrap();
    serde_json::from_slice(&out).unwrap()
}

#[test]
fn idle_with_a_ref_is_refused_before_any_send() {
    let w = world("status-idle-ref");
    let mut svc = Service::new(signer(&w, "alice", 1));
    let before = w.link.status_sets.get();
    let resp = call(&mut svc, json!({"state": "idle", "ref": "A-253"}));
    assert_eq!(resp["result"]["isError"], json!(true), "{resp}");
    assert_eq!(w.link.status_sets.get(), before, "nothing reached the bus");
    // the refusal spent no sequence number: a legal idle goes through next
    let ok = call(&mut svc, json!({"state": "idle"}));
    assert_ne!(ok["result"]["isError"], json!(true), "{ok}");
    assert_eq!(w.link.status_sets.get(), before + 1);
}
