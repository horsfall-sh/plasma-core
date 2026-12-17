// SPDX-License-Identifier: AGPL-3.0-only

//! A-283: the audit tools through the MCP surface. A blank reason or a bad id is refused in the
//! tool with nothing sent; a non-reader gets the bus's `acl_denied` and no bytes; the read-only
//! stage of an update never serves them.

#[path = "../../plasma-core-client/tests/rig/mod.rs"]
mod rig;

use rig::*;
use serde_json::{Value, json};
use std::io::BufReader;
use plasma_core_sidecar::Service;

fn call(svc: &mut Service<InProc>, name: &str, args: Value) -> Value {
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": name, "arguments": args}});
    let mut out: Vec<u8> = Vec::new();
    plasma_core_sidecar::serve(svc, BufReader::new(format!("{req}\n").as_bytes()), &mut out).unwrap();
    serde_json::from_slice(&out).unwrap()
}

#[test]
fn a_blank_reason_or_a_short_id_is_refused_in_the_tool() {
    let w = world("audit-tools-args");
    let mut svc = Service::new(signer(&w, "alice", 1));
    let id = "ab".repeat(32);
    let r = call(&mut svc, "bus_audit_get", json!({"msg_id": id, "reason": "  "}));
    assert_eq!(r["error"]["code"], json!(-32602), "{r}");
    let r = call(&mut svc, "bus_audit_get", json!({"msg_id": "abcd", "reason": "x"}));
    assert_eq!(r["error"]["code"], json!(-32602), "{r}");
    let r = call(&mut svc, "bus_audit_key_get", json!({"akid": "abcd"}));
    assert_eq!(r["error"]["code"], json!(-32602), "{r}");
}

#[test]
fn a_non_reader_is_refused_acl_denied_and_gets_no_bytes() {
    let w = world("audit-tools-denied");
    let mut svc = Service::new(signer(&w, "alice", 1));
    let id = "ab".repeat(32);
    for (name, args) in [
        ("bus_audit_get", json!({"msg_id": id, "reason": "curious"})),
        ("bus_audit_key_get", json!({"akid": "a1".repeat(16)})),
    ] {
        let r = call(&mut svc, name, args);
        assert_eq!(r["result"]["isError"], json!(true), "{name}: {r}");
        assert_eq!(
            r["result"]["structuredContent"]["error"],
            json!("acl_denied"),
            "{name}: {r}"
        );
        assert!(!r.to_string().contains("envelope_hex"), "{name} returned bytes: {r}");
    }
}

#[test]
fn audit_window_args_are_checked_and_a_non_reader_is_refused() {
    let w = world("audit-tools-window");
    let mut svc = Service::new(signer(&w, "alice", 1));
    let ok = json!({"since": 0, "until": 4_000_000_000u64, "max": 10, "reason": "curious"});
    let r = call(&mut svc, "bus_audit_window", ok);
    assert_eq!(r["result"]["isError"], json!(true), "{r}");
    assert_eq!(r["result"]["structuredContent"]["error"], json!("acl_denied"), "{r}");
    assert!(!r.to_string().contains("\"rows\""), "a non-reader got rows: {r}");
    for bad in [
        json!({"since": 0, "until": 9, "max": 10, "reason": " "}),
        json!({"since": 0, "until": 9, "max": 0, "reason": "x"}),
        json!({"since": 9, "until": 3, "max": 10, "reason": "x"}),
        json!({"until": 9, "max": 10, "reason": "x"}),
    ] {
        let r = call(&mut svc, "bus_audit_window", bad.clone());
        assert_eq!(r["error"]["code"], json!(-32602), "{bad}: {r}");
    }
}
