// SPDX-License-Identifier: AGPL-3.0-only

//! A-282: the recipient's client renews the bus lease (`hold`, protocol §8.5) on what it still
//! holds open, so that work longer than the lease is not redelivered into the delivery limit and
//! dead-lettered while the agent is on it. The bus here is the real one, in process.

mod rig;

use plasma_core_client::signer::{RENEW_OFF_S, SendOpts, Signer};
use plasma_core_proto::Kind;
use plasma_core_store::{LedgerStore, block_on};
use rig::*;

const LEASE_S: i64 = 1800;
const DEAD_AFTER_S: i64 = 86_400;
/// How far apart the ticks of these tests are: less than the lease, more than the renewal point.
const STEP_S: i64 = 900;

fn hold_on(w: &World) {
    w.link.bus.borrow_mut().cfg.hold_enabled = true;
}

/// How many ledger entries read `ev:outcome`.
fn ledgered(w: &World, what: &str) -> usize {
    let bus = w.link.bus.borrow();
    let n = block_on(bus.ledger.head()).unwrap().map(|(i, _)| i + 1).unwrap_or(0);
    block_on(bus.ledger.range(0, n))
        .unwrap()
        .into_iter()
        .filter(|(_, _, bytes)| {
            let e = plasma_core_proto::ledger::parse(bytes).unwrap().1;
            format!("{}:{}", e.ev.as_str(), e.outcome) == what
        })
        .count()
}

fn send_one(alice: &mut Signer<InProc>, body: &[u8]) -> [u8; 32] {
    alice.send("bob", Kind::Fyi, body, SendOpts::default()).unwrap().msg_id
}

/// `(state, ack_state)` of bob's journal row.
fn state(bob: &Signer<InProc>, id: &[u8; 32]) -> (String, String) {
    bob.journal().inbox_state("inbox", id).unwrap().unwrap()
}

/// One tick at `t`: how many leases it renewed. A renewal that fails is a test failure.
fn tick_at(w: &World, bob: &mut Signer<InProc>, t: i64) -> usize {
    w.link.clock.set(t);
    let up = bob.tick();
    assert!(
        !up.trouble.iter().any(|s| s.starts_with("renew")),
        "at {t}: {:?}",
        up.trouble
    );
    up.renewed
}

/// A running sidecar from `from` to `to`.
fn tick_until(w: &World, bob: &mut Signer<InProc>, from: i64, to: i64) -> usize {
    let mut renewed = 0;
    let mut t = from;
    while t <= to {
        renewed += tick_at(w, bob, t);
        t += STEP_S;
    }
    renewed
}

/// Held for three hours, well past five lapsed leases: never redelivered, and `done` still lands.
#[test]
fn work_longer_than_the_delivery_limit_keeps_its_message() {
    let w = world("hold-long");
    hold_on(&w);
    let mut alice = signer(&w, "alice", 1);
    let id = send_one(&mut alice, b"long work");
    let mut bob = signer(&w, "bob", 2);
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);

    let end = T0 + 6 * LEASE_S;
    assert!(tick_until(&w, &mut bob, T0 + STEP_S, end) >= 6);
    assert!(
        bob.pickup(8, 0).unwrap().items.is_empty(),
        "nothing was delivered again"
    );
    assert_eq!(ledgered(&w, "hold:ok"), 1, "only the first renewal is ledgered");
    assert_eq!(ledgered(&w, "dead:ok"), 0);
    bob.done(id).unwrap();
    assert_eq!(state(&bob, &id), ("done".into(), "ok".into()));
}

/// The control: the same three hours with no ticks, and the message is gone.
#[test]
fn without_renewal_the_delivery_limit_takes_the_message() {
    let w = world("hold-control");
    hold_on(&w);
    let mut alice = signer(&w, "alice", 1);
    let id = send_one(&mut alice, b"long work");
    let mut bob = signer(&w, "bob", 2);
    for round in 0..=6 {
        w.link.clock.set(T0 + round * (LEASE_S + 1));
        bob.pickup(8, 0).unwrap();
    }
    bob.done(id).unwrap();
    assert_eq!(state(&bob, &id), ("done".into(), "unknown_msg".into()));
}

/// A bus with `hold` switched off: no error, nothing ledgered, and it is left alone for a while.
#[test]
fn a_bus_with_hold_off_is_left_as_it_was() {
    let w = world("hold-off");
    let mut alice = signer(&w, "alice", 1);
    let id = send_one(&mut alice, b"work");
    let mut bob = signer(&w, "bob", 2);
    bob.pickup(8, 0).unwrap();

    assert_eq!(tick_at(&w, &mut bob, T0 + STEP_S), 0);
    assert_eq!(bob.health().renew_after, T0 + STEP_S + RENEW_OFF_S);
    assert_eq!(ledgered(&w, "hold:ok"), 0);
    assert_eq!(ledgered(&w, "deny:not_implemented"), 0);
    bob.done(id).unwrap();
    assert_eq!(state(&bob, &id), ("done".into(), "ok".into()));
}

/// Renewal does not outlast the age limit, and the one refusal that follows is the last asked.
#[test]
fn a_held_message_still_dies_at_the_age_limit() {
    let w = world("hold-age");
    hold_on(&w);
    let mut alice = signer(&w, "alice", 1);
    let id = send_one(&mut alice, b"forgotten");
    let mut bob = signer(&w, "bob", 2);
    bob.pickup(8, 0).unwrap();

    let last = T0 + DEAD_AFTER_S - STEP_S;
    tick_until(&w, &mut bob, T0 + STEP_S, last);
    assert!(bob.pickup(8, 0).unwrap().items.is_empty());
    assert_eq!(ledgered(&w, "dead:ok"), 0, "alive short of the limit");

    w.link.clock.set(T0 + DEAD_AFTER_S + 1);
    bob.pickup(8, 0).unwrap();
    assert_eq!(ledgered(&w, "dead:ok"), 1);
    assert_eq!(tick_at(&w, &mut bob, T0 + DEAD_AFTER_S + STEP_S), 0);
    assert_eq!(tick_at(&w, &mut bob, T0 + DEAD_AFTER_S + 3 * STEP_S), 0);
    assert_eq!(ledgered(&w, "deny:unknown_msg"), 1, "asked once, then not again");
    bob.done(id).unwrap();
    assert_eq!(state(&bob, &id), ("done".into(), "unknown_msg".into()));
}

/// Seen-not-yet, read and in progress are all renewed; a finished item is not.
#[test]
fn every_open_item_is_renewed_and_a_done_one_is_not() {
    let w = world("hold-states");
    hold_on(&w);
    let mut alice = signer(&w, "alice", 1);
    let _new = send_one(&mut alice, b"one");
    let read = send_one(&mut alice, b"two");
    let busy = send_one(&mut alice, b"three");
    let mut bob = signer(&w, "bob", 2);
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 3);
    bob.journal_mut().mark_read(&read).unwrap();
    bob.journal_mut().mark_in_flight(&busy).unwrap();

    assert_eq!(tick_at(&w, &mut bob, T0 + STEP_S), 3);
    bob.done(busy).unwrap();
    assert_eq!(tick_at(&w, &mut bob, T0 + 2 * STEP_S), 2);
}

/// A put-off item is not renewed while the bus has it, and is again once it is redelivered.
#[test]
fn a_put_off_item_is_renewed_once_it_is_delivered_again() {
    let w = world("hold-defer");
    hold_on(&w);
    let mut alice = signer(&w, "alice", 1);
    let id = send_one(&mut alice, b"later");
    let mut bob = signer(&w, "bob", 2);
    bob.pickup(8, 0).unwrap();
    bob.defer(id, "later", None).unwrap();

    assert_eq!(tick_at(&w, &mut bob, T0 + STEP_S), 0);
    assert_eq!(ledgered(&w, "deny:not_holder"), 0, "not even asked");

    let back = T0 + 2 * LEASE_S;
    w.link.clock.set(back);
    assert!(
        bob.pickup(8, 0).unwrap().items.is_empty(),
        "a redelivery is not a new item"
    );
    assert_eq!(tick_at(&w, &mut bob, back + 60), 1, "held again at once");
    let end = back + 6 * LEASE_S;
    assert!(tick_until(&w, &mut bob, back + STEP_S, end) >= 6);
    assert!(bob.pickup(8, 0).unwrap().items.is_empty());
    assert_eq!(ledgered(&w, "dead:ok"), 0);
    bob.done(id).unwrap();
    assert_eq!(state(&bob, &id), ("done".into(), "ok".into()));
}

/// A restarted client renews from its journal, a lapsed lease included.
#[test]
fn a_restarted_client_renews_what_its_journal_holds() {
    let w = world("hold-restart");
    hold_on(&w);
    let mut alice = signer(&w, "alice", 1);
    let id = send_one(&mut alice, b"work");
    {
        let mut bob = signer(&w, "bob", 2);
        bob.pickup(8, 0).unwrap();
    }
    let mut bob = signer(&w, "bob", 2);
    assert_eq!(tick_at(&w, &mut bob, T0 + LEASE_S + STEP_S), 1);
    bob.done(id).unwrap();
    assert_eq!(state(&bob, &id), ("done".into(), "ok".into()));
}
