// SPDX-License-Identifier: AGPL-3.0-only

//! Q5 MUST 3: a tool call's arguments are checked against the schema the tool advertises.
//!
//! Every schema says `additionalProperties: false`, and until this fix nothing enforced it: a
//! `bus_send` with its body under `text` signed and delivered an empty message and reported
//! success. One table over the six tools that change state, each through `tools/call` exactly
//! as an agent makes it: an unknown key and a missing (or ill-typed) field are refused as
//! invalid params **with nothing signed**, and the well-formed call goes through.

#[path = "../../plasma-core-client/tests/rig/mod.rs"]
mod rig;

use rig::*;
use serde_json::{Value, json};
use std::io::BufReader;
use plasma_core_client::Kind;
use plasma_core_sidecar::Service;

fn call(svc: &mut Service<InProc>, tool: &str, args: Value) -> Value {
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": tool, "arguments": args}});
    let mut out: Vec<u8> = Vec::new();
    plasma_core_sidecar::serve(svc, BufReader::new(format!("{req}\n").as_bytes()), &mut out).unwrap();
    serde_json::from_slice(&out).unwrap()
}

/// bob's sidecar holding one request from alice, and that request's msg_id.
fn bob_holding(tag: &'static str) -> (World, Service<InProc>, String) {
    let w = world(tag);
    let mut alice = signer(&w, "alice", 1);
    alice
        .send("bob", Kind::Request, b"please", request_opts(None, T0 + 1800))
        .unwrap();
    let mut svc = Service::new(signer(&w, "bob", 2));
    let r = call(&mut svc, "bus_pickup", json!({}));
    let id = r["result"]["structuredContent"]["items"][0]["msg_id"]
        .as_str()
        .unwrap_or_else(|| panic!("bob holds alice's request: {r}"))
        .to_string();
    (w, svc, id)
}

/// The call is refused as invalid params, and the ledger did not move: nothing was signed.
fn refused(w: &World, svc: &mut Service<InProc>, tool: &str, args: Value, why: &str) {
    let before = ledger_len(w);
    let resp = call(svc, tool, args.clone());
    assert_eq!(resp["error"]["code"], json!(-32602), "{tool} {why} {args}: {resp}");
    assert!(resp.get("result").is_none(), "{tool} {why}: {resp}");
    assert_eq!(ledger_len(w), before, "{tool} {why}: a refused call signed something");
}

fn with(mut v: Value, k: &str, x: Value) -> Value {
    v[k] = x;
    v
}

#[test]
fn every_state_changing_tool_refuses_unknown_and_missing_arguments_and_signs_nothing() {
    // (tool, a well-formed call, the same call with a field missing or ill-typed)
    type Row = (&'static str, fn(&str) -> Value, Option<fn(&str) -> Value>);
    let rows: [Row; 6] = [
        (
            "bus_send",
            |_| json!({"to": "alice", "kind": "fyi", "body": "hello"}),
            Some(|_| json!({"to": "alice", "kind": "fyi"})),
        ),
        (
            "bus_reply",
            |id| json!({"to_msg": id, "body": "done"}),
            Some(|id| json!({"to_msg": id})),
        ),
        ("bus_done", |id| json!({"msg_id": id}), Some(|_| json!({}))),
        (
            "bus_defer",
            |id| json!({"msg_id": id, "reason": "later"}),
            Some(|id| json!({"msg_id": id})),
        ),
        (
            "bus_txn_open",
            |_| json!({"kind": "request", "parties": ["alice"]}),
            Some(|_| json!({"parties": "alice"})),
        ),
        // bus_flush takes no arguments, so only the unknown key applies.
        ("bus_flush", |_| json!({}), None),
    ];
    let tags = [
        "args-send",
        "args-reply",
        "args-done",
        "args-defer",
        "args-txn",
        "args-flush",
    ];
    for ((tool, good, missing), tag) in rows.into_iter().zip(tags) {
        let (w, mut svc, id) = bob_holding(tag);
        refused(&w, &mut svc, tool, with(good(&id), "bogus", json!(1)), "unknown key");
        if let Some(missing) = missing {
            refused(&w, &mut svc, tool, missing(&id), "missing field");
        }
        let resp = call(&mut svc, tool, good(&id));
        assert_eq!(resp["result"]["isError"], json!(false), "{tool} well-formed: {resp}");
    }
}

#[test]
fn a_send_with_its_body_under_the_wrong_key_is_refused_not_sent_empty() {
    let (w, mut svc, _) = bob_holding("args-text");
    refused(
        &w,
        &mut svc,
        "bus_send",
        json!({"to": "alice", "kind": "fyi", "text": "the body, misnamed"}),
        "body under text",
    );
    refused(
        &w,
        &mut svc,
        "bus_send",
        json!({"to": "alice", "kind": "fyi", "body": "a", "body_hex": "00"}),
        "both bodies",
    );
    // an empty message is still possible, by saying so
    let before = ledger_len(&w);
    let resp = call(&mut svc, "bus_send", json!({"to": "alice", "kind": "fyi", "body": ""}));
    assert_eq!(resp["result"]["isError"], json!(false), "{resp}");
    assert!(ledger_len(&w) > before, "an explicit empty body is sent");
}
