// SPDX-License-Identifier: AGPL-3.0-only

//! A-282: the pair counter, end to end. A send answers what waits between the sender and the
//! recipient, and a pickup leaves the same line for `summary`. The bus here is the real one.

mod rig;

use plasma_core_client::signer::{SendOpts, SendReceipt, Signer};
use plasma_core_proto::Kind;
use rig::*;

const DEAD_AFTER_S: i64 = 86_400;

fn send_one(from: &mut Signer<InProc>, to: &str, body: &[u8]) -> SendReceipt {
    from.send(to, Kind::Fyi, body, SendOpts::default()).unwrap()
}

/// `peer: w waiting, p in progress, e expired since your last send`, then the age if any.
fn line(peer: &str, w: u64, p: u64, e: u64, oldest: Option<&str>) -> String {
    let age = oldest.map(|a| format!(", oldest waiting {a}")).unwrap_or_default();
    format!("{peer}: {w} waiting, {p} in progress, {e} expired since your last send{age}")
}

fn summary_lines(s: &Signer<InProc>) -> Vec<(String, i64)> {
    s.summary()
        .unwrap()
        .pairs
        .into_iter()
        .map(|p| (p.line, p.age_s))
        .collect()
}

#[test]
fn a_send_answers_what_waits_without_counting_itself() {
    let w = world("pairs-send");
    let mut alice = signer(&w, "alice", 1);
    let first = send_one(&mut alice, "bob", b"one");
    assert_eq!(first.pair, Some(line("bob", 0, 0, 0, None)));

    w.link.clock.set(T0 + 7_200);
    let second = send_one(&mut alice, "bob", b"two");
    assert_eq!(second.pair, Some(line("bob", 1, 0, 0, Some("2 h"))));

    // the other side reads the same waiting and oldest
    let mut bob = signer(&w, "bob", 2);
    let back = send_one(&mut bob, "alice", b"three");
    assert_eq!(back.pair, Some(line("alice", 2, 0, 0, Some("2 h"))));
}

#[test]
fn a_pickup_leaves_the_line_for_the_summary_and_done_clears_it() {
    let w = world("pairs-summary");
    let mut alice = signer(&w, "alice", 1);
    let a = send_one(&mut alice, "bob", b"one").msg_id;
    let b = send_one(&mut alice, "bob", b"two").msg_id;
    assert!(summary_lines(&alice).is_empty(), "no reading before a pickup");

    let mut bob = signer(&w, "bob", 2);
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 2);
    assert_eq!(summary_lines(&bob), [(line("alice", 0, 2, 0, None), 0)]);

    alice.pickup(8, 0).unwrap();
    w.link.clock.set(T0 + 60);
    assert_eq!(summary_lines(&alice), [(line("bob", 0, 2, 0, None), 60)]);

    bob.done(a).unwrap();
    bob.done(b).unwrap();
    alice.pickup(8, 0).unwrap();
    assert!(summary_lines(&alice).is_empty(), "nothing to report, no line");
    assert_eq!(
        send_one(&mut alice, "bob", b"three").pair,
        Some(line("bob", 0, 0, 0, None))
    );
}

#[test]
fn an_uncleared_message_past_its_age_is_expired_once() {
    let w = world("pairs-expired");
    let mut alice = signer(&w, "alice", 1);
    send_one(&mut alice, "bob", b"nobody reads this");

    // bob never picks up, so the bus has cleared nothing
    w.link.clock.set(T0 + DEAD_AFTER_S + 1);
    assert_eq!(
        send_one(&mut alice, "bob", b"two").pair,
        Some(line("bob", 0, 0, 1, None))
    );
    assert_eq!(
        send_one(&mut alice, "bob", b"three").pair,
        Some(line("bob", 1, 0, 0, Some("0 s")))
    );
}

#[test]
fn an_answered_message_is_in_no_count() {
    let w = world("pairs-answered");
    let mut alice = signer(&w, "alice", 1);
    let asked = send_one(&mut alice, "bob", b"question").msg_id;
    let mut bob = signer(&w, "bob", 2);
    bob.pickup(8, 0).unwrap();
    bob.reply(asked, b"answer", SendOpts::default()).unwrap();

    // never marked done, long past every limit: still not expired; only the reply waits
    w.link.clock.set(T0 + DEAD_AFTER_S - 60);
    let next = send_one(&mut alice, "bob", b"thanks");
    assert_eq!(next.pair, Some(line("bob", 1, 0, 0, Some("23 h"))));
}

#[test]
fn a_receipt_is_not_counted_as_a_message() {
    let w = world("pairs-receipt");
    let mut alice = signer(&w, "alice", 1);
    let opts = SendOpts {
        receipt: true,
        ..SendOpts::default()
    };
    alice.send("bob", Kind::Fyi, b"tell me", opts).unwrap();
    let mut bob = signer(&w, "bob", 2);
    bob.pickup(8, 0).unwrap();

    // bob's receipt is in alice's inbox, not picked up, and counts for nothing
    assert_eq!(
        send_one(&mut alice, "bob", b"two").pair,
        Some(line("bob", 0, 1, 0, None))
    );
}

#[test]
fn a_queued_send_has_no_line() {
    let w = world("pairs-queued");
    let mut alice = signer(&w, "alice", 1);
    send_one(&mut alice, "bob", b"one");
    w.link.knob.set(Knob::Down);
    assert_eq!(send_one(&mut alice, "bob", b"two").pair, None);
}

fn states(s: &mut Signer<InProc>, peer: &str) -> Vec<(String, &'static str, i64)> {
    s.sent_status(peer)
        .unwrap()
        .into_iter()
        .map(|r| (r.msg_id, r.state, r.at))
        .collect()
}

#[test]
fn the_status_call_follows_each_message_and_answers_its_sender_only() {
    let w = world("pairs-status");
    let mut alice = signer(&w, "alice", 1);
    let mut bob = signer(&w, "bob", 2);
    assert!(states(&mut alice, "bob").is_empty());
    let done = send_one(&mut alice, "bob", b"one").msg_id;
    let asked = send_one(&mut alice, "bob", b"two").msg_id;
    let held = send_one(&mut alice, "bob", b"three").msg_id;
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 3);
    w.link.clock.set(T0 + 30);
    bob.done(done).unwrap();
    bob.reply(asked, b"answer", SendOpts::default()).unwrap();
    let unread = send_one(&mut alice, "bob", b"four").msg_id;

    let id = |m: [u8; 32]| hex::encode(m);
    assert_eq!(
        states(&mut alice, "bob"),
        [
            (id(unread), "waiting", T0 + 30),
            (id(held), "picked_up", T0),
            (id(asked), "answered", T0 + 30),
            (id(done), "done", T0 + 30),
        ]
    );
    // bob sees his own reply and nothing of alice's
    let mine = states(&mut bob, "alice");
    assert_eq!(mine.len(), 1);
    assert_eq!((mine[0].1, mine[0].2), ("waiting", T0 + 30));

    // past the age limit: the two never answered or acked expire, the answered one does not
    w.link.clock.set(T0 + DEAD_AFTER_S + 60);
    let after: Vec<&str> = states(&mut alice, "bob").into_iter().map(|r| r.1).collect();
    assert_eq!(after, ["expired", "expired", "answered", "done"]);
}
