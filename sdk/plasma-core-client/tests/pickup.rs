// SPDX-License-Identifier: AGPL-3.0-only

//! The signer's receiving half against an in-process bus (design D18, D23 P3, protocol §8.5,
//! §8.6, §8.8; acceptance A4.2 and A4.1d): an item is verified, opened, recorded and returned once
//! however many times the bus delivers it; `done` is durable before the ack is attempted and the
//! ack survives a crash; a receipt goes out before the agent sees the item; a second copy of a
//! held step is a refresh or a fork and never a second item; and an envelope this signer cannot
//! vouch for leaves no trace in the journal.
//!
//! Some of these cases need a bus that behaves badly — delivering two statements for one step is
//! exactly what §8.6 is about — so a few tests serve crafted items through [`Crafted`] instead of
//! asking the real bus to misbehave.

mod rig;

use ciborium::Value;
use plasma_core_client::bus::{self, BusLink};
use plasma_core_client::journal::Journal;
use plasma_core_client::keys::{KEM_FILE, Keys, SIG_FILE};
use plasma_core_client::signer::{Chain, Error, KillPoint, SendOpts, Signer, chain_verdict};
use plasma_core_client::summary::InboxFilter;
use plasma_core_core::testkit;
use plasma_core_proto::message::parse_envelope;
use plasma_core_proto::{Kind, Message, Typ};
use plasma_core_store::{LedgerStore, RegistryStore, block_on};
use rig::*;
use std::cell::RefCell;
use std::rc::Rc;

const LEASE_S: i64 = 1800;

/// The ledger's events as `ev:outcome`, which is how the bus's own tests read it.
fn events(w: &World) -> Vec<String> {
    let bus = w.link.bus.borrow();
    let n = block_on(bus.ledger.head()).unwrap().map(|(i, _)| i + 1).unwrap_or(0);
    block_on(bus.ledger.range(0, n))
        .unwrap()
        .into_iter()
        .map(|(_, _, bytes)| {
            let e = plasma_core_proto::ledger::parse(&bytes).unwrap().1;
            format!("{}:{}", e.ev.as_str(), e.outcome)
        })
        .collect()
}

/// A link that answers `pickup` with items of our own making and passes everything else to the
/// real bus. A bus that delivers two statements for one step is a bus under attack or in error;
/// the point of D23 P3 is that the recipient does not need to trust it either way.
#[derive(Clone)]
struct Crafted {
    inner: InProc,
    items: Rc<RefCell<Vec<Message>>>,
    ops: Rc<RefCell<Vec<String>>>,
    /// A `registry_get` whose request names this subject fails this way instead.
    fault: Option<(&'static str, Fault)>,
    /// What the pickup reply carries as `more` (§7.1 field 2): a bool from an honest bus.
    more: Value,
}

/// How a faulted `registry_get` fails.
#[derive(Clone, Copy)]
enum Fault {
    /// No reply at all: the bus dropped.
    Http,
    /// A reply that is not a registry answer.
    Garbage,
}

impl Crafted {
    fn new(w: &World, messages: Vec<Message>) -> Crafted {
        Crafted {
            inner: w.link.clone(),
            items: Rc::new(RefCell::new(messages)),
            fault: None,
            more: Value::Bool(false),
            ops: Rc::new(RefCell::new(Vec::new())),
        }
    }
}

impl BusLink for Crafted {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
        self.ops.borrow_mut().push(op.to_string());
        if op == "registry_get"
            && let Some((who, fault)) = self.fault
            && request.windows(who.len()).any(|w| w == who.as_bytes())
        {
            return match fault {
                Fault::Http => Err(bus::Error::Http("connection reset".into())),
                Fault::Garbage => Ok(cbor(&Value::Map(vec![(int(1), Value::Bool(true)), (int(2), int(5))]))),
            };
        }
        if op != "pickup" {
            return self.inner.call(op, request);
        }
        let items: Vec<Value> = self
            .items
            .borrow()
            .iter()
            .enumerate()
            .map(|(n, m)| {
                let encoded = m.encode().unwrap();
                Value::Map(vec![
                    (int(1), Value::Bytes(plasma_core_proto::msg_id(&m.envelope).to_vec())),
                    (int(2), int(1)),
                    (int(3), int((T0 + LEASE_S) as i128)),
                    (int(4), plasma_core_crypto::canonical::decode_strict(&encoded).unwrap()),
                    (int(5), int(n as i128)),
                ])
            })
            .collect();
        self.items.borrow_mut().clear();
        Ok(cbor(&Value::Map(vec![
            (int(1), Value::Bool(true)),
            (
                int(2),
                Value::Map(vec![
                    (int(1), Value::Array(items)),
                    (int(2), self.more.clone()),
                    (int(3), Value::Null),
                ]),
            ),
        ])))
    }
}

/// Bob, on a link that serves the given messages once.
fn bob_on_crafted(w: &World, messages: Vec<Message>) -> Signer<Crafted> {
    let keys = keys_for(&w.dir, "bob", 2);
    let journal = Journal::open(&w.dir.join("bob.sqlite")).unwrap();
    let mut s = Signer::new(Crafted::new(w, messages), keys, "bob", w.pins.clone(), journal).unwrap();
    let clock = w.link.clock.clone();
    s.set_clock(Box::new(move || clock.get()));
    s
}

/// A plain `ctl` message from alice to bob's inbox, with the nonce and body we choose: the
/// building block for a refresh and a fork.
fn alice_ctl(txn: [u8; 16], step: u64, seq: u64, psh: Option<[u8; 32]>, body: &[u8], nonce: u8, ts: i64) -> Message {
    let alice = testkit::ident("alice", 1);
    testkit::ctl(BUS, &alice, "bob", txn, step, seq, psh, body, nonce, ts)
}

/// A4.2: three deliveries of one message give the agent one item.
#[test]
fn an_item_is_verified_opened_recorded_and_returned_exactly_once() {
    let w = world("pickup-once");
    let mut alice = signer(&w, "alice", 1);
    let sent = alice
        .send("bob", Kind::Request, b"the only copy", request_opts(None, T0 + 3600))
        .unwrap();

    let mut bob = signer(&w, "bob", 2);
    let first = bob.pickup(8, 0).unwrap();
    assert_eq!(first.items.len(), 1, "{:?}", first);
    let item = &first.items[0];
    assert_eq!(item.msg_id, sent.msg_id.to_vec());
    assert_eq!(item.from, "alice");
    assert_eq!(item.kind, Kind::Request);
    assert_eq!(item.step, 1);
    assert_eq!(
        item.body.as_data().bytes,
        b"the only copy".to_vec(),
        "the body was opened"
    );
    // nothing printable carries the peer's bytes: Debug of the pickup, the item and the body
    // names the content type and length only (Q4-09)
    let plain = b"the only copy";
    for shown in [format!("{first:?}"), format!("{item:?}"), format!("{:?}", item.body)] {
        assert!(shown.contains("len: 13"), "{shown}");
        assert!(
            shown.contains(&format!("{:?}", item.body.as_data().content_type)),
            "{shown}"
        );
        assert!(!shown.contains("the only copy"), "{shown}");
        assert!(!shown.contains(&format!("{:?}", plain.to_vec())), "{shown}");
        assert!(!shown.contains(&format!("{:?}", &plain[..4])[1..10]), "{shown}");
        assert!(!shown.contains(&hex::encode(plain)), "{shown}");
    }
    assert!(first.forks.is_empty() && first.gaps.is_empty());

    // the lease lapses twice and the bus delivers again: the agent is told once (§8.5)
    for round in 2..=3u64 {
        w.link.clock.set(T0 + (round as i64 - 1) * (LEASE_S + 1));
        let again = bob.pickup(8, 0).unwrap();
        assert!(
            again.items.is_empty(),
            "delivery {round} should have been dropped as a duplicate: {again:?}"
        );
    }
    // one row, and its ack is owed because a duplicate is finished on arrival
    assert_eq!(
        bob.journal().open_items().unwrap().len(),
        1,
        "the first copy is still the agent's"
    );
    let state = bob.journal().inbox_state("inbox", &sent.msg_id).unwrap().unwrap();
    assert_eq!(state.0, "new", "the agent has not finished it yet");
}

/// `done` is committed before the ack is attempted, so a crash in between leaves an ack owed and
/// a restart pays it — the agent is never asked to process the message twice.
#[test]
fn done_is_durable_before_the_ack_and_a_restart_pays_it() {
    let w = world("pickup-done");
    let mut alice = signer(&w, "alice", 1);
    let sent = alice.send("bob", Kind::Fyi, b"work", SendOpts::default()).unwrap();

    let msg_id: [u8; 32] = sent.msg_id;
    {
        let mut bob = signer(&w, "bob", 2);
        assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);
        bob.set_kill(kill_at(KillPoint::AfterMarkDone));
        let err = bob.done(msg_id).unwrap_err();
        assert!(matches!(err, Error::Killed(KillPoint::AfterMarkDone)), "{err}");
        let (state, ack) = bob.journal().inbox_state("inbox", &msg_id).unwrap().unwrap();
        assert_eq!((state.as_str(), ack.as_str()), ("done", "pending"));
    }
    assert!(
        !events(&w).iter().any(|e| e.starts_with("ack:")),
        "no ack reached the bus yet"
    );

    let mut bob = signer(&w, "bob", 2);
    assert_eq!(bob.journal().pending_acks().unwrap().len(), 1, "the ack is still owed");
    assert_eq!(bob.retry_acks().unwrap(), 1);
    assert!(events(&w).contains(&"ack:ok".to_string()), "{:?}", events(&w));
    assert_eq!(bob.journal().pending_acks().unwrap().len(), 0);
    // and a second retry is a no-op rather than a second ack
    assert_eq!(bob.retry_acks().unwrap(), 0);
}

/// A4.1d: when the sender asked for one, the §8.8 receipt is a signed step of the same
/// transaction and it leaves before the agent sees the item.
#[test]
fn a_receipt_is_signed_and_posted_before_the_item_is_returned() {
    let w = world("pickup-receipt");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
    let sent = alice
        .send(
            "bob",
            Kind::Request,
            b"please confirm",
            SendOpts {
                txn: Some(txn),
                deadline: Some(T0 + 3600),
                receipt: true,
                ..Default::default()
            },
        )
        .unwrap();

    let mut bob = signer(&w, "bob", 2);
    let picked = bob.pickup(8, 0).unwrap();
    assert_eq!(picked.items.len(), 1);

    // the receipt is on the bus already: send, deliver, then the receipt's own send
    let evs = events(&w);
    assert_eq!(
        evs.iter().filter(|e| *e == "send:ok").count(),
        2,
        "the message and the receipt: {evs:?}"
    );
    assert_eq!(
        evs.last().unwrap(),
        "send:ok",
        "the receipt is the latest thing on the ledger"
    );

    // and it says what §8.8 requires, read the way a sender really learns it: alice picks the
    // receipt up as the next step of her own transaction, which means it verified and chained.
    assert!(
        bob.journal().pending_outbox().unwrap().is_empty(),
        "the receipt was acked by the bus, not left pending"
    );
    let got = alice.pickup(8, 0).unwrap();
    assert_eq!(got.items.len(), 1, "{got:?}");
    let receipt = &got.items[0];
    assert_eq!(receipt.kind, Kind::Receipt);
    assert_eq!(receipt.from, "bob");
    assert_eq!(receipt.step, 2);
    assert!(receipt.body.as_data().bytes.is_empty(), "a receipt carries no body");
    assert!(
        got.forks.is_empty() && got.gaps.is_empty(),
        "it chains onto her own step 1"
    );

    let (_, env) = alice.journal().held_step(&txn, 2, "bob").unwrap().unwrap();
    let h = parse_envelope(&env).unwrap().header;
    assert_eq!(h.typ, Typ::Ctl);
    assert_eq!(h.kind, Kind::Receipt);
    assert_eq!(h.snd, "bob");
    assert_eq!(h.txn, txn);
    assert_eq!(h.step, 2, "a receipt is the next step of the same transaction");
    assert_eq!(h.psh, Some(sent.msg_id), "and it chains onto the step it acknowledges");
    assert_eq!(h.reply_to, Some(sent.msg_id));
    assert_eq!((h.blen, h.bh), (0, [0u8; 32]), "an empty body");
    assert!(!h.rcpt, "a receipt never asks for a receipt");
}

/// Q4-05: a kill between recording the item and the writes that follow it (the head, the
/// receipt) is settled by the redelivery, and settled once: the head moves, the receipt is signed
/// a single time and chains onto the step, and the agent is still told about the item once.
#[test]
fn a_kill_after_record_inbox_is_settled_by_the_redelivery_once() {
    let w = world("pickup-kill-record");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
    let sent = alice
        .send(
            "bob",
            Kind::Request,
            b"please confirm",
            SendOpts {
                txn: Some(txn),
                deadline: Some(T0 + 86_400),
                receipt: true,
                ..Default::default()
            },
        )
        .unwrap();
    {
        let mut bob = signer(&w, "bob", 2);
        bob.set_kill(kill_at(KillPoint::AfterRecordInbox));
        let err = bob.pickup(8, 0).unwrap_err();
        assert!(matches!(err, Error::Killed(KillPoint::AfterRecordInbox)), "{err}");
    }
    let sends = |w: &World| events(w).iter().filter(|e| *e == "send:ok").count();
    assert_eq!(sends(&w), 1, "no receipt went out before the kill");
    let mut bob = signer(&w, "bob", 2);
    let row = bob.journal().txn(&txn).unwrap().unwrap();
    assert_eq!((row.last_step, row.my_hwm), (0, 0), "the head and the receipt are owed");

    w.link.clock.set(T0 + LEASE_S + 1);
    let again = bob.pickup(8, 0).unwrap();
    assert!(again.items.is_empty(), "the agent is not told twice: {again:?}");
    assert!(again.gaps.is_empty() && again.forks.is_empty());
    let row = bob.journal().txn(&txn).unwrap().unwrap();
    assert!(row.last_step >= 1, "the head moved past the step received");
    assert_eq!(row.my_hwm, 2, "the receipt was reserved as step 2");
    assert_eq!(sends(&w), 2, "the receipt went out");
    assert!(bob.journal().pending_outbox().unwrap().is_empty());

    // a further redelivery owes nothing: no second receipt
    w.link.clock.set(T0 + 2 * (LEASE_S + 1));
    assert!(bob.pickup(8, 0).unwrap().items.is_empty());
    assert_eq!(sends(&w), 2, "the receipt is signed once");
    assert_eq!(bob.journal().txn(&txn).unwrap().unwrap().my_hwm, 2);
    let (state, _) = bob.journal().inbox_state("inbox", &sent.msg_id).unwrap().unwrap();
    assert_eq!(state, "new", "the item is still the agent's to read");

    // and alice reads it as the next step of her own transaction
    let got = alice.pickup(8, 0).unwrap();
    assert_eq!(got.items.len(), 1, "{got:?}");
    assert_eq!((got.items[0].kind, got.items[0].step), (Kind::Receipt, 2));
    assert!(got.forks.is_empty() && got.gaps.is_empty(), "it chains onto her step 1");
}

/// F-003 (protocol §8.7 rule 2, mutation C6): while a sequence number is in doubt the signer
/// sends no §8.8 receipt in that transaction. A lying bus stores alice's step 2 and refuses it;
/// bob answers it asking for a receipt. Alice's pickup still hands the answer to the agent, but
/// signs nothing: no step reserved, no number used, nothing posted, nothing for bob to pick up.
#[test]
fn a_pickup_while_a_number_is_in_doubt_signs_no_receipt() {
    let w = world("pickup-receipt-doubt");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
    let opts = || SendOpts {
        txn: Some(txn),
        deadline: Some(T0 + 3600),
        ..Default::default()
    };
    alice.send("bob", Kind::Request, b"step one", opts()).unwrap();
    w.link.knob.set(Knob::Lying);
    let err = alice.send("bob", Kind::Request, b"step two", opts()).unwrap_err();
    assert!(
        matches!(&err, Error::Refused { code, .. } if code == "step_taken"),
        "{err}"
    );
    w.link.knob.set(Knob::Live);
    assert_eq!(alice.journal().seq_in_doubt(&txn).unwrap(), Some((2, 2)));

    // bob holds both of alice's steps (the bus did store the refused one) and answers step 2
    let mut bob = signer(&w, "bob", 2);
    let held = bob.pickup(8, 0).unwrap();
    assert_eq!(held.items.len(), 2, "{held:?}");
    let two: [u8; 32] = held.items[1].msg_id.as_slice().try_into().unwrap();
    let answer = bob
        .reply(
            two,
            b"an answer",
            SendOpts {
                receipt: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(answer.step, 3);

    let sends = |w: &World| events(w).iter().filter(|e| *e == "send:ok").count();
    let before = sends(&w);
    let got = alice.pickup(8, 0).unwrap();
    assert_eq!(got.items.len(), 1, "the agent still gets the answer: {got:?}");
    assert_eq!((got.items[0].from.as_str(), got.items[0].step), ("bob", 3));
    // a step-3 statement is not proof for step 2: the number is still in doubt
    assert_eq!(alice.journal().seq_in_doubt(&txn).unwrap(), Some((2, 2)));
    let row = alice.journal().txn(&txn).unwrap().unwrap();
    assert_eq!(
        (row.my_last_seq, row.my_hwm),
        (2, 2),
        "no receipt step was reserved or signed"
    );
    assert!(
        alice.journal().pending_outbox().unwrap().is_empty(),
        "none queued either"
    );
    assert_eq!(sends(&w), before, "nothing was posted");
    assert!(bob.pickup(8, 0).unwrap().items.is_empty(), "bob gets no receipt");
}

/// A receipt the bus cannot take does not cost the agent its message: the item is still
/// returned, and the receipt waits in the outbox like any other step.
#[test]
fn a_receipt_the_bus_refuses_is_queued_and_the_item_still_arrives() {
    let w = world("pickup-receipt-queued");
    let mut alice = signer(&w, "alice", 1);
    alice
        .send(
            "bob",
            Kind::Request,
            b"confirm me",
            SendOpts {
                deadline: Some(T0 + 3600),
                receipt: true,
                ..Default::default()
            },
        )
        .unwrap();

    let mut bob = signer(&w, "bob", 2);
    w.link.knob.set(Knob::ForceSend("store_unavailable"));
    let picked = bob.pickup(8, 0).unwrap();
    w.link.knob.set(Knob::Live);
    assert_eq!(picked.items.len(), 1, "the item is the agent's regardless");
    let pending = bob.journal().pending_outbox().unwrap();
    assert_eq!(pending.len(), 1, "the receipt is queued: {pending:?}");
    assert_eq!(pending[0].step, 2);
    // and the ordinary flush carries it once the bus is back
    assert_eq!(bob.flush().unwrap(), 1);
}

/// D23 P3: a second envelope for a held step is the sender's refresh when it differs only in
/// `nonce` and `ts` — dropped, not delivered twice — and a fork when anything else differs.
#[test]
fn a_second_copy_of_a_held_step_is_a_refresh_or_a_fork_and_never_a_second_item() {
    let w = world("pickup-p3");
    let txn = [0x5a; 16];
    let original = alice_ctl(txn, 1, 1, None, b"the statement", 1, T0);
    let refreshed = alice_ctl(txn, 1, 1, None, b"the statement", 9, T0 + 600);
    let forked = alice_ctl(txn, 1, 1, None, b"a different statement", 9, T0 + 600);
    let original_id = plasma_core_proto::msg_id(&original.envelope);

    let mut bob = bob_on_crafted(&w, vec![original.clone()]);
    let first = bob.pickup(8, 0).unwrap();
    assert_eq!(first.items.len(), 1);
    assert_eq!(first.items[0].body.as_data().bytes, b"the statement".to_vec());

    // the refresh: same statement, new nonce and ts
    bob.link().items.replace(vec![refreshed.clone()]);
    let second = bob.pickup(8, 0).unwrap();
    assert!(second.items.is_empty(), "a refresh is the same message: {second:?}");
    assert!(second.forks.is_empty(), "and it is not a fork");
    assert_eq!(
        bob.journal().pending_acks().unwrap().len(),
        1,
        "the refreshed copy is finished on arrival so its ack goes out"
    );

    // the fork: a different statement for the same step
    bob.link().items.replace(vec![forked.clone()]);
    let third = bob.pickup(8, 0).unwrap();
    assert!(third.items.is_empty(), "a fork is never handed to the agent");
    assert_eq!(third.forks.len(), 1, "{third:?}");
    let f = &third.forks[0];
    assert_eq!((f.txn, f.step, f.sender.as_str()), (txn, 1, "alice"));
    assert_eq!(f.held, original_id, "the statement we hold");
    assert_eq!(f.other, plasma_core_proto::msg_id(&forked.envelope));
    assert_eq!(
        bob.journal().open_items().unwrap().len(),
        1,
        "only the first statement is the agent's"
    );
}

/// A gap is not a fork: a bus may drop a step (§8.5, A2), and §8.8 receipts are how a sender
/// finds out. The item still arrives, and the gap is reported beside it.
#[test]
fn a_missing_step_is_reported_as_a_gap_and_the_item_still_arrives() {
    let w = world("pickup-gap");
    let txn = [0x6b; 16];
    let step_three = alice_ctl(txn, 3, 3, Some([0x11; 32]), b"third", 3, T0);
    let mut bob = bob_on_crafted(&w, vec![step_three]);
    let picked = bob.pickup(8, 0).unwrap();
    assert_eq!(picked.items.len(), 1, "{picked:?}");
    assert_eq!(picked.gaps.len(), 1);
    assert_eq!(picked.gaps[0].arrived, 3);
    assert_eq!(picked.gaps[0].held_step, 0);
    assert!(picked.forks.is_empty());
}

/// `defer` records the decision before it nacks, and the bus hears the reason and writes it
/// to the ledger as outcome `deferred` (hook contract, the nack row).
#[test]
fn defer_records_the_decision_and_nacks_the_bus() {
    let w = world("pickup-defer");
    let mut alice = signer(&w, "alice", 1);
    let sent = alice.send("bob", Kind::Fyi, b"later", SendOpts::default()).unwrap();
    let mut bob = signer(&w, "bob", 2);
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);

    bob.defer(sent.msg_id, "busy", None).unwrap();
    let (state, _) = bob.journal().inbox_state("inbox", &sent.msg_id).unwrap().unwrap();
    assert_eq!(state, "deferred");
    assert!(events(&w).contains(&"nack:deferred".to_string()), "{:?}", events(&w));
}

/// A nack that fails leaves the row `deferred`, and the caller's retry re-sends it rather than
/// being refused: the decision is in the journal, the bus has not heard it yet.
#[test]
fn a_defer_whose_nack_fails_can_be_retried() {
    let w = world("pickup-defer-retry");
    let mut alice = signer(&w, "alice", 1);
    let sent = alice.send("bob", Kind::Fyi, b"later", SendOpts::default()).unwrap();
    let mut bob = signer(&w, "bob", 2);
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);

    w.link.knob.set(Knob::Down);
    let err = bob.defer(sent.msg_id, "busy", None).unwrap_err();
    assert_eq!(err.code(), "bus_unreachable", "{err}");
    let (state, _) = bob.journal().inbox_state("inbox", &sent.msg_id).unwrap().unwrap();
    assert_eq!(state, "deferred", "the decision is recorded before the nack");
    assert!(!events(&w).contains(&"nack:deferred".to_string()), "{:?}", events(&w));

    w.link.knob.set(Knob::Live);
    bob.defer(sent.msg_id, "busy", None).unwrap();
    assert!(events(&w).contains(&"nack:deferred".to_string()), "{:?}", events(&w));
}

/// An envelope this signer cannot vouch for is not an item, and leaves nothing behind.
#[test]
fn an_envelope_that_does_not_verify_is_refused_and_not_recorded() {
    let w = world("pickup-bad-signature");
    let txn = [0x7c; 16];
    let mut tampered = alice_ctl(txn, 1, 1, None, b"trust me", 1, T0);
    let last = tampered.envelope.len() - 1;
    tampered.envelope[last] ^= 0x01; // one bit of the signature

    let tampered_env = tampered.envelope.clone();
    let mut bob = bob_on_crafted(&w, vec![tampered]);
    let p = bob.pickup(8, 0).unwrap();
    assert!(p.items.is_empty());
    assert_eq!(p.rejected.len(), 1, "{:?}", p.rejected);
    assert_eq!(p.rejected[0].code, "bad_signature", "{:?}", p.rejected);
    assert_eq!(p.rejected[0].msg_id, Some(plasma_core_proto::msg_id(&tampered_env)));
    assert!(!p.rejected[0].journaled);
    assert!(bob.journal().open_items().unwrap().is_empty(), "nothing was recorded");
    assert_eq!(bob.journal().pending_acks().unwrap().len(), 0, "and nothing was acked");
}

/// Journal or return (A-107 A2, A1.4): one item that does not verify never hides the good ones
/// in the same reply. The good items are returned and recorded; the bad one is named.
#[test]
fn one_bad_item_does_not_hide_the_good_ones() {
    let w = world("pickup-one-bad");
    let good1 = alice_ctl([0x91; 16], 1, 1, None, b"first", 1, T0);
    let mut bad = alice_ctl([0x92; 16], 1, 1, None, b"trust me", 2, T0);
    let last = bad.envelope.len() - 1;
    bad.envelope[last] ^= 0x01;
    let bad_id = plasma_core_proto::msg_id(&bad.envelope);
    let good2 = alice_ctl([0x93; 16], 1, 1, None, b"third", 3, T0);

    let mut bob = bob_on_crafted(&w, vec![good1, bad, good2]);
    let p = bob.pickup(8, 0).unwrap();
    assert_eq!(p.items.len(), 2, "both good items are returned");
    assert_eq!(p.rejected.len(), 1, "{:?}", p.rejected);
    assert_eq!(p.rejected[0].msg_id, Some(bad_id));
    assert_eq!(p.rejected[0].code, "bad_signature");
    assert!(!p.rejected[0].journaled);
    assert_eq!(
        bob.journal().open_items().unwrap().len(),
        2,
        "and both are in the journal"
    );
}

/// F1: one bad item does not cost the batch. The tampered item comes first; the good one after it
/// is still verified, recorded and returned, and the bad one is reported with its code.
#[test]
fn a_rejected_item_does_not_stop_the_rest_of_the_batch() {
    let w = world("pickup-reject-continues");
    let mut tampered = alice_ctl([0x7d; 16], 1, 1, None, b"trust me", 1, T0);
    let last = tampered.envelope.len() - 1;
    tampered.envelope[last] ^= 0x01;
    let bad = plasma_core_proto::msg_id(&tampered.envelope);
    let good = alice_ctl([0x7e; 16], 1, 1, None, b"real", 2, T0);
    let good_id = plasma_core_proto::msg_id(&good.envelope);

    let mut bob = bob_on_crafted(&w, vec![tampered, good]);
    let picked = bob.pickup(8, 0).expect("a rejected item must not fail the pickup");
    assert_eq!(picked.items.len(), 1, "the good item after the bad one still arrives");
    assert_eq!(picked.items[0].msg_id, good_id.to_vec());
    assert_eq!(picked.rejected.len(), 1);
    assert_eq!(
        (picked.rejected[0].msg_id, picked.rejected[0].code.as_str()),
        (Some(bad), "bad_signature")
    );
    let open = bob.journal().open_items().unwrap();
    assert_eq!(open.len(), 1, "only the good item is recorded");
}

/// A body sealed to a key this signer does not hold is a routing mistake, not a security event:
/// `unknown_rkid`, and the item is not recorded.
#[test]
fn a_body_sealed_to_another_key_is_unknown_rkid() {
    let w = world("pickup-rkid");
    let mut alice = signer(&w, "alice", 1);
    alice
        .send("bob", Kind::Fyi, b"for the real bob", SendOpts::default())
        .unwrap();

    // bob's signer, with his enrolled *signing* key and a KEM key that is not the enrolled one:
    // the bus accepts his requests, and the body is sealed to a kid he does not hold.
    let dir = w.dir.join("wrong-kem");
    std::fs::create_dir_all(&dir).unwrap();
    for (file, seed) in [(SIG_FILE, 2u8), (KEM_FILE, 3u8)] {
        let path = dir.join(file);
        std::fs::write(&path, hex::encode([seed; 32])).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let keys = Keys::load(&dir).unwrap();
    let journal = Journal::open(&w.dir.join("bob-wrong-kem.sqlite")).unwrap();
    let mut bob = Signer::new(w.link.clone(), keys, "bob", w.pins.clone(), journal).unwrap();
    let clock = w.link.clock.clone();
    bob.set_clock(Box::new(move || clock.get()));

    let p = bob.pickup(8, 0).unwrap();
    assert!(p.items.is_empty());
    assert_eq!(p.rejected.len(), 1, "{:?}", p.rejected);
    assert_eq!(p.rejected[0].code, "unknown_rkid", "{:?}", p.rejected);
    assert!(!p.rejected[0].journaled);
    // a real queued item: the bus took the nack, so it backs off and dead-letters, not lingers
    assert!(p.rejected[0].nacked);
    // every nack is recorded as the recipient's defer at the bus (A-135 M4)
    assert!(events(&w).contains(&"nack:deferred".to_string()), "{:?}", events(&w));
    assert!(bob.journal().open_items().unwrap().is_empty());
}

/// The chain rule and the journal agree: what `held_step` returns is what `chain_verdict` judges.
#[test]
fn the_journal_and_the_chain_rule_see_the_same_held_step() {
    let w = world("pickup-held");
    let txn = [0x8d; 16];
    let original = alice_ctl(txn, 1, 1, None, b"one", 1, T0);
    let mut bob = bob_on_crafted(&w, vec![original.clone()]);
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);

    let (held_id, held_env) = bob.journal().held_step(&txn, 1, "alice").unwrap().unwrap();
    assert_eq!(held_id, plasma_core_proto::msg_id(&original.envelope));
    let held = parse_envelope(&held_env).unwrap().header;
    let refreshed = parse_envelope(&alice_ctl(txn, 1, 1, None, b"one", 7, T0 + 9).envelope)
        .unwrap()
        .header;
    let row = bob.journal().txn(&txn).unwrap();
    assert_eq!(chain_verdict(row.as_ref(), Some(&held), &refreshed), Chain::Refresh);
}

/// An argument outside the protocol's bounds (§7.1: `pickup.max` 1–16, `wait_ms` ≤ 30000) is
/// refused by our own codec before anything is sent. The caller must hear `bad_header`, the
/// code the bus would have used, not `bus_unreachable`: the bus was never asked, and "the bus
/// is down" sends whoever reads it after the wrong fault.
#[test]
fn an_out_of_range_pickup_reports_bad_header_not_bus_unreachable() {
    let w = world("pickup-out-of-range");
    let mut bob = signer(&w, "bob", 2);
    let err = bob.pickup(17, 0).unwrap_err();
    assert_eq!(err.code(), "bad_header", "{err}");
    assert!(err.to_string().contains("pickup.max"), "{err}");
    let err = bob.pickup(8, 30_001).unwrap_err();
    assert_eq!(err.code(), "bad_header", "{err}");
    assert!(err.to_string().contains("pickup.wait_ms"), "{err}");
}

/// A bus link whose `pickup` answers with bytes that are not a §13 reply: the bus WAS reached
/// and answered, just not in a shape we can read.
struct Garbled {
    inner: InProc,
}

impl BusLink for Garbled {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
        if op == "pickup" {
            return Ok(b"this is not CBOR".to_vec());
        }
        self.inner.call(op, request)
    }
}

/// A malformed reply reports `bad_reply`, not `bus_unreachable`: something answered, so
/// "the bus is down" would send whoever reads it after the wrong fault.
#[test]
fn a_malformed_reply_reports_bad_reply_not_bus_unreachable() {
    let w = world("pickup-garbled");
    let keys = keys_for(&w.dir, "bob", 2);
    let journal = Journal::open(&w.dir.join("bob.sqlite")).unwrap();
    let link = Garbled { inner: w.link.clone() };
    let mut bob = Signer::new(link, keys, "bob", w.pins.clone(), journal).unwrap();
    let err = bob.pickup(8, 0).unwrap_err();
    assert_eq!(err.code(), "bad_reply", "{err}");
}

/// Append an admin entry to `who`'s chain on the world's bus, as the operator's admin keys would.
fn admin_on(
    w: &World,
    who: &'static str,
    body: plasma_core_proto::registry::Body,
    prev: [u8; 32],
    ts: i64,
) -> [u8; 32] {
    let adm = testkit::admins(BUS, T0 - 86_400);
    let e = testkit::admin_entry(BUS, &adm, who, body, prev, ts);
    let h = plasma_core_proto::registry::entry_hash(&e);
    block_on(w.link.bus.borrow_mut().registry.append_entry(who, h, e, Some(prev))).unwrap();
    h
}

/// F1 S1: a sender chain cached while alice was suspended does not refuse her after she is
/// reactivated. The refusal from the stale cache triggers one refresh, and the item is judged
/// against the fresh chain, so an honest message is not nacked into the dead letters.
#[test]
fn a_stale_cached_sender_is_refreshed_once_and_judged_again() {
    use plasma_core_proto::registry::Body;
    let w = world("pickup-stale-sender");
    let adm = testkit::admins(BUS, T0 - 86_400);
    let enrol = testkit::enrol_entry(BUS, &adm, &testkit::ident("alice", 1), T0 - 3600);
    let suspended = admin_on(
        &w,
        "alice",
        Body::Suspend { reason: "test".into() },
        plasma_core_proto::registry::entry_hash(&enrol),
        T0 - 120,
    );

    let first = alice_ctl([0x91; 16], 1, 1, None, b"while suspended", 1, T0);
    let mut bob = bob_on_crafted(&w, vec![first]);
    let picked = bob.pickup(8, 0).unwrap();
    assert_eq!(picked.rejected.len(), 1);
    assert_eq!(
        picked.rejected[0].code, "identity_inactive",
        "bob now caches alice as suspended"
    );
    assert!(
        !picked.rejected[0].security,
        "a suspended sender is not a security event"
    );

    admin_on(
        &w,
        "alice",
        Body::Reactivate { reason: "test".into() },
        suspended,
        T0 - 60,
    );
    let second = alice_ctl([0x92; 16], 1, 1, None, b"after reactivate", 2, T0);
    let second_id = plasma_core_proto::msg_id(&second.envelope);
    bob.link().items.borrow_mut().push(second);
    let picked = bob.pickup(8, 0).expect("pickup");
    assert!(
        picked.rejected.is_empty(),
        "the stale cache must not refuse her: {:?}",
        picked.rejected
    );
    assert_eq!(picked.items.len(), 1);
    assert_eq!(picked.items[0].msg_id, second_id.to_vec());
}

/// F1 N1: a bad signature is reported as a security event, not only as a code.
#[test]
fn a_bad_signature_is_flagged_as_a_security_event() {
    let w = world("pickup-security-flag");
    let mut tampered = alice_ctl([0x93; 16], 1, 1, None, b"trust me", 1, T0);
    let last = tampered.envelope.len() - 1;
    tampered.envelope[last] ^= 0x01;
    let mut bob = bob_on_crafted(&w, vec![tampered]);
    let picked = bob.pickup(8, 0).unwrap();
    assert_eq!(picked.rejected.len(), 1);
    assert_eq!(picked.rejected[0].code, "bad_signature");
    assert!(picked.rejected[0].security);
}

/// A failure that is not about the item stops the batch (a review finding on the pickup fix): when the
/// refresh of a sender not yet in the view cannot be answered, or comes back unreadable, the
/// rest of the batch would meet the same bus. `pickup` returns `Err`, the item before it stays
/// recorded and comes back from `inbox()`, and nothing after it is taken or reported rejected.
#[test]
fn a_failed_sender_refresh_stops_the_batch_and_keeps_what_came_before() {
    for (label, fault) in [("http", Fault::Http), ("garbage", Fault::Garbage)] {
        let w = world(&format!("pickup-refresh-{label}"));
        let first = alice_ctl([0x41; 16], 1, 1, None, b"first", 1, T0);
        let carol = testkit::ident("carol", 3);
        let middle = testkit::ctl(BUS, &carol, "bob", [0x42; 16], 1, 1, None, b"from carol", 2, T0);
        let last = alice_ctl([0x43; 16], 1, 1, None, b"last", 3, T0);
        let ids = [&first, &middle, &last].map(|m| plasma_core_proto::msg_id(&m.envelope));

        let mut bob = bob_on_crafted(&w, vec![first, middle, last]);
        bob.link_mut().fault = Some(("carol", fault));
        let err = bob.pickup(8, 0).unwrap_err();
        assert!(
            matches!(err, Error::View(_)),
            "{label}: the refresh failure stops the batch: {err:?}"
        );
        assert!(
            bob.journal().inbox_state("inbox", &ids[0]).unwrap().is_some(),
            "{label}: the item before it stays recorded"
        );
        for id in &ids[1..] {
            assert!(
                bob.journal().inbox_state("inbox", id).unwrap().is_none(),
                "{label}: nothing from the failure on is taken"
            );
        }
        let held = bob.inbox(InboxFilter::open()).unwrap();
        assert_eq!(held.len(), 1, "{label}: the agent gets the first item from inbox()");
        assert_eq!(
            bob.journal().pending_acks().unwrap().len(),
            0,
            "{label}: and nothing was acked"
        );
    }
}

/// Crafted pickups, and every `nack` refused as `identity_revoked`: the first refusal halts the
/// signer in the middle of a batch.
struct RevokedOnNack(Crafted);

impl BusLink for RevokedOnNack {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
        if op == "nack" {
            return Ok(cbor(&Value::Map(vec![
                (int(1), Value::Bool(false)),
                (
                    int(2),
                    Value::Map(vec![
                        (int(1), Value::Text("identity_revoked".into())),
                        (int(2), Value::Text("forced".into())),
                    ]),
                ),
            ])));
        }
        self.0.call(op, request)
    }
}

/// A halt raised mid-batch (the nack of one bad item is refused `identity_revoked`) does not fail
/// the pickup (A-107 A2): the items around it are still returned and journaled, the next bad
/// item is reported un-nacked because the halt refuses to sign its nack (Q4-02), and the signer
/// is halted afterwards.
#[test]
fn a_halt_in_the_middle_of_a_batch_does_not_hide_the_batch() {
    let w = world("pickup-halt-mid-batch");
    let good1 = alice_ctl([0xa1; 16], 1, 1, None, b"first", 1, T0);
    let mut bad1 = alice_ctl([0xa2; 16], 1, 1, None, b"trust me", 2, T0);
    let l = bad1.envelope.len() - 1;
    bad1.envelope[l] ^= 0x01;
    let mut bad2 = alice_ctl([0xa3; 16], 1, 1, None, b"me too", 3, T0);
    let l = bad2.envelope.len() - 1;
    bad2.envelope[l] ^= 0x01;
    let good2 = alice_ctl([0xa4; 16], 1, 1, None, b"last", 4, T0);

    let keys = keys_for(&w.dir, "bob", 2);
    let journal = Journal::open(&w.dir.join("bob.sqlite")).unwrap();
    let link = RevokedOnNack(Crafted::new(&w, vec![good1, bad1, bad2, good2]));
    let mut bob = Signer::new(link, keys, "bob", w.pins.clone(), journal).unwrap();
    let clock = w.link.clock.clone();
    bob.set_clock(Box::new(move || clock.get()));

    let p = bob.pickup(8, 0).expect("a mid-batch halt must not fail the pickup");
    assert_eq!(p.items.len(), 2, "both good items are returned: {p:?}");
    assert_eq!(p.rejected.len(), 2, "{:?}", p.rejected);
    assert!(p.rejected.iter().all(|r| !r.nacked), "{:?}", p.rejected);
    assert_eq!(
        bob.journal().open_items().unwrap().len(),
        2,
        "and both are in the journal"
    );
    assert_eq!(bob.halted().map(|(c, _)| c), Some("stopped_signing"));
    assert_eq!(bob.pickup(8, 0).unwrap_err().code(), "stopped_signing");
}

/// Q2-10 (pair review MUST, 20e76caf): the §9.3 guard is this signer's own pin fault. With other
/// than exactly one pinned witness (the rig pins none) a message signed under a key revoked
/// *after* its `ts` needs a two-note comparison the reference SDK will not make, so it is
/// refused `config_invalid`: reported, not nacked, and the rest of the batch still arrives.
/// Before the fix the code was handed back as the pickup's error, so one such message stalled
/// every later item in the inbox until the bus dead-lettered it.
#[test]
fn a_pin_fault_on_one_item_does_not_stop_the_rest_of_the_batch() {
    use plasma_core_proto::registry::Body;
    let w = world3("pickup-pin-fault-continues");
    assert_ne!(
        w.pins.witness_keys.len(),
        1,
        "the case needs a pin set the §9.3 guard refuses"
    );
    let adm = testkit::admins(BUS, T0 - 86_400);
    let alice = testkit::ident("alice", 1);
    let enrol = testkit::enrol_entry(BUS, &adm, &alice, T0 - 3600);
    admin_on(
        &w,
        "alice",
        Body::RevokeKey {
            kid: alice.kid,
            reason: "test".into(),
        },
        plasma_core_proto::registry::entry_hash(&enrol),
        T0 - 60,
    );

    // signed while the kid was still valid, revoked since: §9.3 territory
    let before = alice_ctl([0x94; 16], 1, 1, None, b"sent before the revoke", 1, T0 - 120);
    let before_id = plasma_core_proto::msg_id(&before.envelope);
    let carol = testkit::ident("carol", 3);
    let good = testkit::ctl(BUS, &carol, "bob", [0x95; 16], 1, 1, None, b"unrelated", 2, T0);
    let good_id = plasma_core_proto::msg_id(&good.envelope);

    let mut bob = bob_on_crafted(&w, vec![before, good]);
    let ops = bob.link().ops.clone();
    let picked = bob
        .pickup(8, 0)
        .expect("a pin fault on one item must not fail the pickup");
    assert_eq!(picked.rejected.len(), 1, "{:?}", picked.rejected);
    let r = &picked.rejected[0];
    assert_eq!((r.msg_id, r.code.as_str()), (Some(before_id), "config_invalid"));
    assert!(!r.nacked, "our pin fault must not nack an honest item");
    assert!(!r.security, "a pin fault is not a security event");
    assert_eq!(picked.items.len(), 1, "the item after it still arrives");
    assert_eq!(picked.items[0].msg_id, good_id.to_vec());
    assert!(
        !events(&w).iter().any(|e| e.starts_with("nack")),
        "no nack reached the bus: {:?}",
        events(&w)
    );
    // the bus refuses a nack for an item it never leased, so the ledger alone cannot see one:
    // the link's own record of what it was asked is what shows no nack was attempted
    assert!(
        !ops.borrow().iter().any(|o| o == "nack"),
        "no nack was even attempted: {:?}",
        ops.borrow()
    );
}

/// Q5 hole 2: `more` that is not a bool makes the pickup reply malformed. Reading it as `false`
/// would tell the agent its inbox is drained on the word of a reply the signer could not read.
#[test]
fn a_pickup_whose_more_is_not_a_bool_is_an_error_not_drained() {
    let w = world("pickup-more-not-bool");
    let mut bob = bob_on_crafted(&w, vec![]);
    for bad in [Value::Null, int(0), Value::Text("false".into())] {
        bob.link_mut().more = bad.clone();
        match bob.pickup(8, 0) {
            Err(Error::Bus(bus::Error::Reply(r))) => assert!(r.contains("more"), "{bad:?}: {r}"),
            other => panic!("{bad:?} must be a malformed reply, got {other:?}"),
        }
    }
    bob.link_mut().more = Value::Bool(true);
    assert!(bob.pickup(8, 0).unwrap().more, "a real true still says more");
    bob.link_mut().more = Value::Bool(false);
    assert!(!bob.pickup(8, 0).unwrap().more, "a real false still says drained");
}

/// Q4-17: a later step that chains correctly (right step and psh) but comes from someone who is
/// not a party to the transaction is refused as not_party. It is not an item, the chain head does
/// not move, and the sender is not added as a party. The bus refuses this too (send.rs), but the
/// client does not trust the bus to have done it (section 7.5).
#[test]
fn a_later_step_from_a_non_party_is_refused_and_the_chain_does_not_move() {
    let w = world3("pickup-not-party");
    let txn = [0x7c; 16];
    let first = alice_ctl(txn, 1, 1, None, b"first", 1, T0);
    let head = plasma_core_proto::msg_id(&first.envelope);
    let carol = testkit::ident("carol", 3);
    let intruder = testkit::ctl(BUS, &carol, "bob", txn, 2, 1, Some(head), b"second", 2, T0);
    let mut bob = bob_on_crafted(&w, vec![first, intruder]);
    let picked = bob.pickup(8, 0).unwrap();
    assert_eq!(picked.items.len(), 1, "only alice's step is an item: {picked:?}");
    assert_eq!(picked.items[0].from, "alice");
    assert_eq!(picked.rejected.len(), 1, "{:?}", picked.rejected);
    assert_eq!(picked.rejected[0].code, "not_party", "{:?}", picked.rejected);
    assert!(!picked.rejected[0].journaled, "{:?}", picked.rejected);
    assert!(picked.forks.is_empty() && picked.gaps.is_empty(), "{picked:?}");
    let row = bob.journal().txn(&txn).unwrap().expect("alice's step opened the txn");
    assert_eq!(row.last_step, 1, "the chain head did not move");
    assert!(!row.parties.iter().any(|p| p == "carol"), "{:?}", row.parties);
}

/// Bob's journal already holds `txn` at step 1, as a transaction on another bus.
fn bob_holds_txn_on_another_bus(w: &World, txn: [u8; 16]) {
    let mut j = Journal::open(&w.dir.join("bob.sqlite")).unwrap();
    j.adopt_bus("otherbus").unwrap();
    j.open_txn(&txn, &["alice", "bob"], None, T0).unwrap();
    j.observe_head(&txn, 1, &[0x21; 32], T0).unwrap();
    assert_eq!(j.txn(&txn).unwrap().unwrap().bus_id, "otherbus");
}

/// A-139 S7: chains and gaps are per bus. Step 3 of a transaction this journal holds at step 1
/// on another bus would be a gap if the two buses' chains met in one row; it is refused
/// `txn_other_bus` instead, so a merged pickup reports no gap and no fork, and the row is
/// untouched. A transaction of this bus in the same reply is delivered as usual.
#[test]
fn a_step_for_a_transaction_on_another_bus_is_refused_not_a_gap() {
    let w = world("pickup-other-bus");
    let (theirs, ours) = ([0x5a; 16], [0x5b; 16]);
    bob_holds_txn_on_another_bus(&w, theirs);
    let crossing = alice_ctl(theirs, 3, 3, Some([0x11; 32]), b"third", 3, T0);
    let first = alice_ctl(ours, 1, 1, None, b"first", 1, T0);
    let mut bob = bob_on_crafted(&w, vec![crossing, first]);
    let picked = bob.pickup(8, 0).unwrap();
    assert!(picked.gaps.is_empty() && picked.forks.is_empty(), "{picked:?}");
    assert_eq!(picked.rejected.len(), 1, "{:?}", picked.rejected);
    let r = &picked.rejected[0];
    assert_eq!(r.code, "txn_other_bus", "{r:?}");
    assert!(!r.journaled && !r.security, "{r:?}");
    assert_eq!(picked.items.len(), 1, "{picked:?}");
    assert_eq!(picked.items[0].txn, ours.to_vec());
    let row = bob.journal().txn(&theirs).unwrap().unwrap();
    assert_eq!(
        (row.last_step, row.bus_id.as_str()),
        (1, "otherbus"),
        "the other bus's chain did not move"
    );
    assert_eq!(
        bob.journal().txn(&ours).unwrap().unwrap().bus_id,
        "",
        "this journal is not adopted here"
    );
}

/// A-139 S10: a step stays on its transaction's bus. A send into a transaction held on another
/// bus is refused before anything is reserved or signed: the high-water mark does not move.
#[test]
fn a_send_into_a_transaction_on_another_bus_is_refused_before_signing() {
    let w = world("send-other-bus");
    let txn = [0x5c; 16];
    bob_holds_txn_on_another_bus(&w, txn);
    let mut bob = bob_on_crafted(&w, vec![]);
    let opts = SendOpts {
        txn: Some(txn),
        ..SendOpts::default()
    };
    let err = bob.send("alice", Kind::Fyi, b"x", opts).unwrap_err();
    assert!(matches!(err, Error::OtherBus(t) if t == txn), "{err:?}");
    assert_eq!(err.code(), "txn_other_bus");
    let row = bob.journal().txn(&txn).unwrap().unwrap();
    assert_eq!((row.my_last_seq, row.my_hwm), (0, 0), "nothing was reserved");
}

/// A-201: an ordinary `rcpt=true` step on a transaction this signer abandoned must not stop the
/// pickup. The receipt is skipped (nothing is signed on an abandoned txn), the item still
/// reaches the agent, the second item in the batch is delivered, and a redelivery repeats no
/// error.
#[test]
fn a_receipt_step_on_an_abandoned_txn_does_not_stop_the_batch() {
    let w = world("pickup-abandoned-rcpt");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
    alice
        .send(
            "bob",
            Kind::Request,
            b"please confirm",
            SendOpts {
                txn: Some(txn),
                deadline: Some(T0 + 3600),
                receipt: true,
                ..Default::default()
            },
        )
        .unwrap();
    alice.send("bob", Kind::Fyi, b"second", Default::default()).unwrap();

    let mut bob = signer(&w, "bob", 2);
    bob.journal_mut().abandon_txn(&txn, T0).unwrap();
    let picked = bob.pickup(8, 0).expect("one abandoned txn must not fail the batch");
    assert_eq!(picked.items.len(), 2, "both items are delivered");
    assert!(picked.rejected.is_empty(), "nothing is rejected: {:?}", picked.rejected);
    let row = bob.journal().txn(&txn).unwrap().unwrap();
    assert!(row.abandoned, "the txn stays abandoned");
    assert_eq!(row.my_last_seq, 0, "bob signed nothing on the abandoned txn");
}
