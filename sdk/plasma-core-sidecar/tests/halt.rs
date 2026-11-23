// SPDX-License-Identifier: AGPL-3.0-only

//! Q5 MUST 1: a halt reaches the agent as its §8 code alone.
//!
//! A halt's detail can quote the bus's own refusal text (`note_code` keeps it), and that text
//! is not fenced. So the agent is told the code and the detail goes to the sidecar's log. The
//! fix is `bus_summary.halted`; the refusal of a call made while halted was already reduced to
//! its code by `mcp`, and is pinned here so the two paths cannot drift apart.

#[path = "../../plasma-core-client/tests/rig/mod.rs"]
mod rig;

use rig::*;
use serde_json::{Value, json};
use std::io::{BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use plasma_core_sidecar::{Service, socket};

fn call(svc: &mut Service<InProc>, tool: &str, args: Value) -> Value {
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": tool, "arguments": args}});
    let mut out: Vec<u8> = Vec::new();
    plasma_core_sidecar::serve(svc, BufReader::new(format!("{req}\n").as_bytes()), &mut out).unwrap();
    serde_json::from_slice(&out).unwrap()
}

/// bob, halted by an admin revoke of his own subject: the bus's refusal is the news.
fn halted_bob(tag: &'static str) -> (World, Service<InProc>, String) {
    let w = world(tag);
    let mut svc = Service::new(signer(&w, "bob", 2));
    admin_revoke(&w, "bob", "key compromise", T0 + 5);
    w.link.clock.set(T0 + 10);
    svc.tick();
    let (code, detail) = svc.signer.halted().expect("halted");
    assert_eq!(code, "stopped_signing");
    // the detail quotes the bus: that is what must not reach the agent
    assert!(detail.contains("identity_revoked"), "{detail}");
    let detail = detail.to_string();
    (w, svc, detail)
}

#[test]
fn bus_summary_names_a_halt_by_its_code_and_never_carries_its_detail() {
    let (_w, mut svc, detail) = halted_bob("halt-summary");
    let resp = call(&mut svc, "bus_summary", json!({}));
    let r = &resp["result"];
    assert_eq!(r["isError"], json!(false), "{resp}");
    assert_eq!(r["structuredContent"]["halted"], json!("stopped_signing"), "{r}");
    // neither half of the result, nor anything else in the response, quotes the detail
    let all = resp.to_string();
    assert!(!all.contains(&detail), "{all}");
    assert!(!all.contains("identity_revoked"), "{all}");
}

#[test]
fn a_call_refused_while_halted_names_the_code_and_never_the_detail() {
    let (_w, mut svc, detail) = halted_bob("halt-refusal");
    let resp = call(
        &mut svc,
        "bus_send",
        json!({"to": "alice", "kind": "fyi", "body": "after"}),
    );
    let all = resp.to_string();
    assert_eq!(resp["result"]["isError"], json!(true), "{all}");
    assert!(
        resp["result"]["structuredContent"]["error"].is_string(),
        "a §8 code: {all}"
    );
    assert!(!all.contains(&detail), "{all}");
    assert!(!all.contains("identity_revoked"), "{all}");
}

#[test]
fn an_unhalted_summary_says_halted_null() {
    let w = world("halt-none");
    let mut svc = Service::new(signer(&w, "bob", 2));
    let resp = call(&mut svc, "bus_summary", json!({}));
    assert_eq!(resp["result"]["structuredContent"]["halted"], Value::Null, "{resp}");
}

/// pair review's S-new on MUST 1: the same refusal over a real `AF_UNIX` socket. Both transports
/// dispatch into one `Service`, so the split `mcp` makes must hold here too; this pins it.
#[test]
fn over_the_socket_a_halt_reaches_the_caller_as_its_code_alone() {
    let (w, mut svc, detail) = halted_bob("halt-socket");
    let path = w.dir.join("run").join("sidecar.sock");
    let listener = socket::bind(&path).unwrap();
    let reqs = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "bus_send", "arguments": {"to": "alice", "kind": "fyi", "body": "after"}}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "bus_summary", "arguments": {}}}),
    ];
    let client = std::thread::spawn(move || {
        let stream = UnixStream::connect(&path).unwrap();
        for r in &reqs {
            (&stream).write_all(format!("{r}\n").as_bytes()).unwrap();
        }
        stream.shutdown(Shutdown::Write).unwrap();
        let mut back = String::new();
        (&stream).read_to_string(&mut back).unwrap();
        back
    });
    let (conn, _) = listener.accept().unwrap();
    socket::serve_conn(&mut svc, conn).unwrap();
    let back = client.join().unwrap();
    let lines: Vec<Value> = back.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 2, "{back}");
    assert_eq!(lines[0]["result"]["isError"], json!(true), "{back}");
    assert_eq!(
        lines[1]["result"]["structuredContent"]["halted"],
        json!("stopped_signing"),
        "{back}"
    );
    assert!(!back.contains(&detail), "{back}");
    assert!(!back.contains("identity_revoked"), "{back}");
}

/// Lead order (clear-halt): the operator's way out of a halt that survives a restart.
/// `clear-halt` clears it through `Signer::clear_halt` and keeps who cleared it and when in the
/// journal (the host may keep no log), never the detail. A second run is a no-op, and the clear
/// holds across a restart.
#[test]
fn the_operator_clear_lifts_the_halt_and_records_who_and_when() {
    use plasma_core_sidecar::admin::{self, Cleared, HALT_CLEARED_KEY};
    let (w, mut svc, detail) = halted_bob("halt-clear");
    let got = admin::clear_halt_on(&mut svc.signer, "operator", 1000, T0 + 20).ok();
    assert_eq!(got, Some(Cleared::Code("stopped_signing")));
    assert!(svc.signer.halted().is_none());
    let rec = svc
        .signer
        .journal()
        .meta(HALT_CLEARED_KEY)
        .unwrap()
        .expect("the clear is recorded");
    let rec = String::from_utf8(rec).unwrap();
    assert_eq!(
        rec,
        format!("at={}\nby=operator\nuid=1000\ncode=stopped_signing", T0 + 20)
    );
    assert!(!rec.contains(&detail) && !rec.contains("identity_revoked"), "{rec}");

    // again: nothing to clear, and the record is not overwritten
    let again = admin::clear_halt_on(&mut svc.signer, "someone-else", 0, T0 + 30).ok();
    assert_eq!(again, Some(Cleared::NotHalted));
    let kept = svc.signer.journal().meta(HALT_CLEARED_KEY).unwrap().unwrap();
    assert_eq!(String::from_utf8(kept).unwrap(), rec);

    // the restart: a new process on the same journal starts unhalted
    drop(svc);
    assert!(signer(&w, "bob", 2).halted().is_none(), "the clear is durable");
}

/// The clear is the operator's, never the model's: no MCP tool and no method reaches it.
#[test]
fn clear_halt_is_not_a_tool_or_a_method() {
    let (_w, mut svc, _detail) = halted_bob("halt-clear-unreachable");
    let listed = call(&mut svc, "bus_summary", json!({}));
    assert_eq!(
        listed["result"]["structuredContent"]["halted"],
        json!("stopped_signing")
    );
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});
    let mut out: Vec<u8> = Vec::new();
    plasma_core_sidecar::serve(&mut svc, BufReader::new(format!("{req}\n").as_bytes()), &mut out).unwrap();
    let tools: Value = serde_json::from_slice(&out).unwrap();
    for t in tools["result"]["tools"].as_array().expect("tools") {
        let n = t["name"].as_str().unwrap();
        assert!(!n.contains("halt") && !n.contains("clear"), "{n}");
    }
    for name in ["clear_halt", "clear-halt", "bus_clear_halt"] {
        let r = call(&mut svc, name, json!({}));
        assert!(
            r["error"].is_object() || r["result"]["isError"] == json!(true),
            "{name}: {r}"
        );
    }
    for method in ["clear_halt", "clear-halt", "tools/clear_halt"] {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}});
        let mut out: Vec<u8> = Vec::new();
        plasma_core_sidecar::serve(&mut svc, BufReader::new(format!("{req}\n").as_bytes()), &mut out).unwrap();
        let r: Value = serde_json::from_slice(&out).unwrap();
        assert!(r["error"].is_object(), "{method}: {r}");
    }
    assert!(
        svc.signer.halted().is_some(),
        "still halted: only the operator clears it"
    );
}
