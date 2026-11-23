// SPDX-License-Identifier: AGPL-3.0-only

//! M4 step 6c: the ticker's wiring, from the MCP surface down (D29, D31).
//!
//! Step 6b proved `Signer::tick` itself (`plasma-core-client/tests/upkeep.rs`). What is left to show
//! is that the sidecar hands it the right facts and reaches it the right way:
//!
//! - a tool call is what marks the agent *working*, so the status a check-in carries is derived
//!   from the MCP surface and not from a timer's imagination;
//! - the tick is **not** an RPC method, so no local caller can make this signer check in,
//!   self-watch or flush by naming one.
//!
//! The clock is the rig's, so the periods are exercised by moving it rather than by sleeping.

#[path = "../../plasma-core-client/tests/rig/mod.rs"]
mod rig;

use rig::*;
use serde_json::{Value, json};
// The health record speaks protocol §11's `Status`, not the client crate's serde twin of it;
// the two coexist until one of M5's steps picks one (noted, not fixed here).
use plasma_core_proto::request::Status;
use plasma_core_sidecar::Service;
use plasma_core_sidecar::rpc::{Dispatch, METHOD_NOT_FOUND};

fn bob(tag: &'static str) -> (World, Service<InProc>) {
    let w = world(tag);
    let s = signer(&w, "bob", 2);
    (w, Service::new(s))
}

fn call(svc: &mut Service<InProc>, name: &str) -> Result<Value, plasma_core_sidecar::rpc::RpcError> {
    svc.call("tools/call", json!({"name": name, "arguments": {}}))
}

#[test]
fn a_tool_call_is_what_makes_the_agent_working() {
    let (w, mut svc) = bob("tick-working");
    assert_eq!(svc.signer.health().last_activity, None, "nothing has happened yet");
    assert_eq!(svc.signer.health().status(T0), Status::Idle);

    call(&mut svc, "bus_summary").unwrap();
    assert_eq!(svc.signer.health().last_activity, Some(T0));
    assert_eq!(svc.signer.health().status(T0), Status::Working);

    // The check-in that falls due inside the activity window carries `working`; the one after
    // the window has passed carries `idle`, with no further calls in between (D29).
    w.link.clock.set(T0 + 30);
    assert_eq!(svc.tick().checked_in, Some(Status::Working));
    w.link.clock.set(T0 + 200);
    assert_eq!(svc.tick().checked_in, Some(Status::Idle));
}

#[test]
fn a_call_counts_as_activity_even_when_the_tool_refuses_or_does_not_exist() {
    let (_w, mut svc) = bob("tick-refused");
    // An unknown tool is a JSON-RPC error, not a result...
    assert!(call(&mut svc, "no_such_tool").is_err());
    // ...and the agent was still working when it asked (D31).
    assert_eq!(svc.signer.health().status(T0), Status::Working);
}

#[test]
fn a_call_that_names_no_tool_at_all_is_not_activity() {
    let (_w, mut svc) = bob("tick-nameless");
    assert!(svc.call("tools/call", json!({"arguments": {}})).is_err());
    assert_eq!(
        svc.signer.health().last_activity,
        None,
        "transport garbage is not the agent working"
    );
}

#[test]
fn the_tick_is_not_reachable_as_a_method_or_a_tool() {
    let (_w, mut svc) = bob("tick-unreachable");
    for method in ["$/tick", "tick", "tools/tick", "upkeep", "checkin"] {
        let e = svc.call(method, json!({})).expect_err("no such method");
        assert_eq!(e.code, METHOD_NOT_FOUND, "{method} must not be served");
    }
    let tools = svc.call("tools/list", json!({})).unwrap();
    let names: Vec<String> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    for n in &names {
        assert!(
            !n.contains("tick") && !n.contains("checkin"),
            "the maintenance pass is the host's, not the agent's: {n}"
        );
    }
    // Nothing above reached the signer, so nothing above checked anything in either.
    assert_eq!(svc.signer.health().last_checkin, None);
}
