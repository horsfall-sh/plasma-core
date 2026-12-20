// SPDX-License-Identifier: AGPL-3.0-only

//! The tool schemas an agent reads from `tools/list` say what the code and the bus accept.
//!
//! An agent cannot see the code: the schema is its whole contract. A schema that advertises a
//! value the bus refuses produces a failure the agent cannot explain, and these tests exist
//! because two of them did (a review, 2026-11-11):
//!
//! - `bus_pickup` advertised `max` up to 255 while the bus refuses anything over
//!   `MAX_PICKUP` (16), and the refusal reached the agent as `bus_unreachable`, the code for a
//!   dead link. A healthy agent calling `bus_pickup {"max": 32}` concluded the bus was down.
//!   This is R4 finding 3 again; that fix covered `bus_inbox` and not `bus_pickup`.
//! - `bus_send` advertised kinds `ack` and `nack`, which `Kind::parse` refuses, and left out
//!   `urgent` and `notice`, which it accepts (found in review).
//!
//! - `bus_inbox` takes the filter state `in_flight` but reports an item's state as
//!   `inflight` (serde's lowercase of `ItemState::InFlight`), so an agent that filters on what
//!   it was shown gets nothing back.
//!
//! The two `bus_pickup` cases were fixed before the first release and the other two under
//! F-219; all four run as regressions. `bus_inbox`'s state list comes from `ItemState::ALL`.
//! F-219 had `bus_send` advertise all of `Kind::ALL`; the list-A batch then added `send_kind`,
//! which refuses `notice` and `receipt`, so the advertised list is `KINDS` filtered by
//! `agent_sends` and the test below asserts exactly that subset: advertising a kind the tool
//! refuses is the same bug as omitting one it takes.

#[path = "../../plasma-core-client/tests/rig/mod.rs"]
mod rig;

use plasma_core_proto::Kind;
use plasma_core_proto::request::MAX_PICKUP;
use plasma_core_sidecar::Service;
use rig::*;
use serde_json::{Value, json};
use std::io::BufReader;

fn rpc(svc: &mut Service<InProc>, method: &str, params: Value) -> Value {
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let mut out: Vec<u8> = Vec::new();
    plasma_core_sidecar::serve(svc, BufReader::new(format!("{req}\n").as_bytes()), &mut out).unwrap();
    serde_json::from_slice(&out).unwrap()
}

fn schema_of(svc: &mut Service<InProc>, tool: &str) -> Value {
    let listed = rpc(svc, "tools/list", json!({}));
    listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == json!(tool))
        .unwrap_or_else(|| panic!("{tool} is not listed"))["inputSchema"]
        .clone()
}

/// Bob's sidecar; keep the world alive for as long as the service is used.
fn bob(tag: &'static str) -> (World, Service<InProc>) {
    let w = world(tag);
    let svc = Service::new(signer(&w, "bob", 2));
    (w, svc)
}

#[test]
fn bus_pickup_advertises_no_larger_max_than_the_bus_accepts() {
    let (_w, mut svc) = bob("schema-pickup-max");
    let max = &schema_of(&mut svc, "bus_pickup")["properties"]["max"];
    assert_eq!(max["maximum"], json!(MAX_PICKUP), "{max}");
}

#[test]
fn a_pickup_asking_for_more_than_the_bus_allows_is_never_reported_as_an_unreachable_bus() {
    let (_w, mut svc) = bob("schema-pickup-greedy");
    let resp = rpc(
        &mut svc,
        "tools/call",
        json!({"name": "bus_pickup", "arguments": {"max": MAX_PICKUP + 16}}),
    );
    let r = &resp["result"];
    // Either clamp it (like bus_inbox) or refuse it with a code that names the argument;
    // what an agent must never see is the code for a dead link while the bus is answering.
    assert_ne!(r["structuredContent"]["error"], json!("bus_unreachable"), "{resp}");
}

#[test]
fn bus_send_advertises_exactly_the_kinds_it_accepts() {
    let (_w, mut svc) = bob("schema-send-kinds");
    let advertised: Vec<String> = schema_of(&mut svc, "bus_send")["properties"]["kind"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_string())
        .collect();
    for k in &advertised {
        assert!(Kind::parse(k).is_some(), "bus_send advertises {k:?}, which it refuses");
    }
    // The kinds an agent may send. `send_kind` refuses `notice` and `receipt` with a params
    // error, so advertising them would advertise what the tool rejects.
    for k in ["request", "reply", "fyi", "urgent", "handoff"] {
        assert!(Kind::parse(k).is_some(), "the accepted list here is stale: {k}");
        assert!(
            advertised.iter().any(|a| a == k),
            "bus_send accepts {k:?} but does not say so"
        );
    }
    for k in ["notice", "receipt"] {
        assert!(
            !advertised.iter().any(|a| a == k),
            "bus_send advertises {k:?}, which send_kind refuses"
        );
    }
}

#[test]
fn bus_inbox_reports_states_in_the_spelling_its_filter_takes() {
    use plasma_core_client::signer::SendOpts;
    let (w, mut svc) = bob("schema-state-names");
    let mut alice = signer(&w, "alice", 1);
    let opts = SendOpts {
        deadline: Some(T0 + 1800),
        ..Default::default()
    };
    alice.send("bob", Kind::Request, b"ping", opts).unwrap();
    let call = |svc: &mut Service<InProc>, name: &str, args: Value| {
        rpc(svc, "tools/call", json!({"name": name, "arguments": args}))["result"].clone()
    };
    call(&mut svc, "bus_pickup", json!({"max": 1}));
    let listed = call(&mut svc, "bus_inbox", json!({}));
    let id = listed["structuredContent"]["items"][0]["msg_id"].clone();
    call(&mut svc, "bus_reply", json!({"to_msg": id, "body": "on it"}));

    let filter: Vec<Value> = schema_of(&mut svc, "bus_inbox")["properties"]["states"]["items"]["enum"]
        .as_array()
        .unwrap()
        .clone();
    let all = call(&mut svc, "bus_inbox", json!({"states": filter}));
    let reported = all["structuredContent"]["items"][0]["state"].clone();
    assert!(
        filter.contains(&reported),
        "reported {reported}, filter takes {filter:?}"
    );
}

/// The page that made agents spin: the bus said `more` and showed nothing. Bob holds A unacked
/// past its lease, so the bus redelivers A first, the signer drops it as a duplicate, and B is
/// still waiting. One `bus_pickup` must show B, or say why not: never `[]` with `more: true`.
#[test]
fn a_pickup_that_says_more_always_shows_something() {
    use plasma_core_client::signer::SendOpts;
    let (w, mut svc) = bob("schema-pickup-empty-more");
    let mut alice = signer(&w, "alice", 1);
    for body in [b"first".as_slice(), b"second".as_slice()] {
        let opts = SendOpts {
            deadline: Some(T0 + 7200),
            ..Default::default()
        };
        alice.send("bob", Kind::Request, body, opts).unwrap();
    }
    let pickup = |svc: &mut Service<InProc>| {
        rpc(
            svc,
            "tools/call",
            json!({"name": "bus_pickup", "arguments": {"max": 1}}),
        )["result"]["structuredContent"]
            .clone()
    };
    let first = pickup(&mut svc);
    assert_eq!(first["items"].as_array().unwrap().len(), 1, "{first}");
    w.link.clock.set(T0 + 1801); // A's lease lapses; bob never acked it
    let page = pickup(&mut svc);
    let items = page["items"].as_array().unwrap();
    if page["more"] == json!(true) {
        assert!(!items.is_empty(), "more:true with an empty page: {page}");
    }
    assert!(
        !items.is_empty() || page["reason"] == json!("bus_pending"),
        "an empty page must say why: {page}"
    );
}
