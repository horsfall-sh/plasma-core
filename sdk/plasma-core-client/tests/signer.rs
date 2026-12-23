// SPDX-License-Identifier: AGPL-3.0-only

//! The signer's sending half against an in-process bus (design D18/D24, acceptance A4.1 and
//! A4.1b): the ordered writes survive a kill at each point, a restart resends the persisted
//! bytes and never re-signs a reserved step, the bus's word never lowers our own marks, a
//! deleted journal abandons transactions rather than continuing them, and bytes that went
//! stale while queued are refreshed (protocol §8.4, D23 P2) or fail inside their deadline.

mod rig;

use plasma_core_client::journal::InboxItem;
use plasma_core_client::signer::{Error, KillPoint, RESYNC_BUS_AHEAD, RESYNC_BUS_BEHIND, SendOpts};
use plasma_core_proto::Kind;
use plasma_core_proto::message::{self as message, parse_envelope};
use plasma_core_proto::registry::Body;
use rig::*;

/// Q4-04: once the step is persisted, nothing short of the bus's own refusal is an error. Here
/// the bus accepts the step and its reply is unreadable: an `Err` would send a caller who retries
/// without the txn into a fresh transaction and a duplicate, so the step is queued instead, and
/// the flush that follows is the exact resend the bus answers from its original response.
#[test]
fn an_unreadable_reply_to_a_persisted_step_is_queued_and_delivered_once() {
    let w = world("garbage-reply");
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"warm", Default::default()).unwrap();
    let before = ledger_len(&w);

    w.link.knob.set(Knob::GarbageSend);
    let sent = alice.send("bob", Kind::Fyi, b"once", Default::default()).unwrap();
    assert_eq!(sent.state, "queued", "an unreadable reply is not an error");
    assert_eq!(
        alice.journal().pending_outbox().unwrap().len(),
        1,
        "the row stays pending"
    );
    assert_eq!(ledger_len(&w), before + 1, "the bus did accept the step");

    // recover() meets the same reply and keeps the row: it does not fail after its commits
    let r = alice.recover().unwrap();
    assert_eq!(r.flushed, 0);
    assert_eq!(alice.journal().pending_outbox().unwrap().len(), 1);

    // the reply becomes readable: the resend is answered, not re-entered
    w.link.knob.set(Knob::Live);
    assert_eq!(alice.flush().unwrap(), 1);
    assert!(alice.journal().pending_outbox().unwrap().is_empty());
    assert!(alice.journal().all_acked().unwrap());
    assert_eq!(ledger_len(&w), before + 1, "one send entry, not two");
    let mut bob = signer(&w, "bob", 2);
    assert_eq!(
        bob.pickup(8, 0).unwrap().items.len(),
        2,
        "bob holds warm and once, once each"
    );
}

/// A4.1: the bytes persisted before the POST are what goes out after a restart, and a step the
/// bus already accepted is answered from its original response without a second ledger entry.
#[test]
fn a_restart_resends_the_persisted_bytes_and_an_accepted_step_is_answered_again() {
    let w = world("restart");
    // killed after the bytes were persisted: the bus never saw them
    let txn = {
        let mut alice = signer(&w, "alice", 1);
        alice.set_kill(kill_at(KillPoint::AfterPersistOutbox));
        let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
        let err = alice
            .send("bob", Kind::Request, b"step one", request_opts(Some(txn), T0 + 3600))
            .unwrap_err();
        assert!(matches!(err, Error::Killed(KillPoint::AfterPersistOutbox)), "{err}");
        txn
    };
    let before = ledger_len(&w);
    let persisted = {
        let alice = signer(&w, "alice", 1);
        let pending = alice.journal().pending_outbox().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].step, 1);
        pending[0].clone()
    };
    {
        // restart: flush sends exactly those bytes
        let mut alice = signer(&w, "alice", 1);
        let r = alice.recover().unwrap();
        assert_eq!((r.flushed, r.abandoned.len(), r.refused.len()), (1, 0, 0));
        assert!(alice.journal().pending_outbox().unwrap().is_empty());
        assert!(alice.journal().all_acked().unwrap());
    }
    let id = persisted.msg_id.unwrap();
    assert_eq!(
        stored_envelope(&w, &id).as_deref(),
        persisted.envelope.as_deref(),
        "the bus holds the bytes the journal persisted, unchanged"
    );
    assert_eq!(ledger_len(&w), before + 1, "one send entry");

    // killed after the POST: the bus accepted step 2, our journal still says pending
    {
        let mut alice = signer(&w, "alice", 1);
        alice.set_kill(kill_at(KillPoint::AfterPost));
        let err = alice
            .send(
                "bob",
                Kind::Fyi,
                b"step two",
                SendOpts {
                    txn: Some(txn),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::Killed(KillPoint::AfterPost)), "{err}");
    }
    let after_two = ledger_len(&w);
    {
        let mut alice = signer(&w, "alice", 1);
        let pending = alice.journal().pending_outbox().unwrap();
        assert_eq!(pending.len(), 1, "step 2 is still pending");
        // the resend is an exact retry: the original response, and nothing written (§8.4)
        assert_eq!(alice.flush().unwrap(), 1);
        assert!(alice.journal().all_acked().unwrap());
    }
    assert_eq!(ledger_len(&w), after_two, "an exact retry writes nothing");
}

/// A4.1b: a reservation that survives a restart is burned — the step is never signed, the
/// transaction is abandoned, and the agent is told. Both kill points behave the same way.
#[test]
fn a_burned_reservation_is_never_signed_and_its_transaction_is_abandoned() {
    for point in [KillPoint::AfterReserve, KillPoint::AfterSign] {
        let w = world(&format!("burned-{point:?}"));
        let txn = {
            let mut alice = signer(&w, "alice", 1);
            alice.set_kill(kill_at(point));
            let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
            let err = alice
                .send(
                    "bob",
                    Kind::Fyi,
                    b"never sent",
                    SendOpts {
                        txn: Some(txn),
                        ..Default::default()
                    },
                )
                .unwrap_err();
            assert!(matches!(err, Error::Killed(p) if p == point), "{err}");
            txn
        };
        {
            // before any recovery: the step is at the high-water mark, so it cannot be signed
            let mut alice = signer(&w, "alice", 1);
            assert_eq!(alice.journal().burned().unwrap(), vec![(txn, 1)]);
            let err = alice
                .send(
                    "bob",
                    Kind::Fyi,
                    b"same step",
                    SendOpts {
                        txn: Some(txn),
                        ..Default::default()
                    },
                )
                .unwrap_err();
            assert_eq!(err.code(), "resign_refused", "{err}");
        }
        {
            let mut alice = signer(&w, "alice", 1);
            let r = alice.recover().unwrap();
            assert_eq!(r.abandoned, vec![txn]);
            assert_eq!(r.flushed, 0);
            let err = alice
                .send(
                    "bob",
                    Kind::Fyi,
                    b"after recovery",
                    SendOpts {
                        txn: Some(txn),
                        ..Default::default()
                    },
                )
                .unwrap_err();
            assert_eq!(err.code(), "txn_abandoned", "{err}");
            assert_eq!(ledger_len(&w), 0, "nothing of that transaction ever reached the bus");
            // Q4-07: burned is terminal. It is owed to no one, so neither count holds it
            assert!(alice.journal().burned().unwrap().is_empty());
            assert_eq!(alice.journal().queued_out().unwrap(), 0);
            assert!(alice.journal().all_acked().unwrap(), "§8.7 rule 4 can be met again");
        }
        {
            // and it is reported once: a second restart has nothing to abandon
            let mut alice = signer(&w, "alice", 1);
            assert_eq!(alice.recover().unwrap(), Default::default());
            assert_eq!(alice.summary().unwrap().queued_out, 0);
        }
    }
}

/// Q4-07: a step that fails between `reserve` and `persist_outbox` without a crash can never be
/// signed either, so it is burned at once, in-process: the next send on that transaction is told
/// it is abandoned (not `resign_refused` until a restart), nothing is counted as owed, and other
/// transactions carry on.
#[test]
fn a_failure_after_reserve_burns_the_step_in_process() {
    for point in [KillPoint::AfterReserve, KillPoint::AfterSign] {
        let w = world(&format!("burned-live-{point:?}"));
        let mut alice = signer(&w, "alice", 1);
        alice.set_kill(Box::new(move |p| {
            if p == point {
                Err(Error::State("injected failure"))
            } else {
                Ok(())
            }
        }));
        let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
        let opts = |t| SendOpts {
            txn: Some(t),
            ..Default::default()
        };
        let err = alice.send("bob", Kind::Fyi, b"fails", opts(txn)).unwrap_err();
        assert!(matches!(err, Error::State("injected failure")), "{err}");
        assert!(alice.journal().burned().unwrap().is_empty(), "already terminal");
        assert_eq!(alice.journal().queued_out().unwrap(), 0);
        assert!(alice.journal().all_acked().unwrap());

        alice.set_kill(Box::new(|_| Ok(())));
        let err = alice.send("bob", Kind::Fyi, b"same txn", opts(txn)).unwrap_err();
        assert_eq!(err.code(), "txn_abandoned", "{err}");
        let other = alice.txn_open(None, &["alice", "bob"]).unwrap();
        let ok = alice.send("bob", Kind::Fyi, b"other txn", opts(other)).unwrap();
        assert_eq!(ok.state, "acked_by_bus");
        assert_eq!(ledger_len(&w), 1, "only the other transaction reached the bus");
        assert_eq!(alice.recover().unwrap(), Default::default(), "nothing left to abandon");
    }
}

/// §8.7 rule 2: `txn_state` is the bus's word about the others. It moves the head forward and
/// never lowers our own high-water mark or `seq`.
#[test]
fn a_bus_claiming_a_lower_head_never_lowers_our_marks() {
    let w = world("lower-head");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    let r = alice
        .send(
            "bob",
            Kind::Fyi,
            b"step one",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!((r.step, r.state), (1, "acked_by_bus"));
    let before = alice.journal().txn(&txn).unwrap().unwrap();
    assert_eq!((before.last_step, before.my_hwm, before.my_last_seq), (1, 1, 1));

    w.link.knob.set(Knob::FakeTxnState);
    let row = alice.resync(&txn).unwrap();
    assert_eq!(row, before, "a lower head changes nothing");
    w.link.knob.set(Knob::Live);
    // and the next step still follows step 1, not step 0
    let r = alice
        .send(
            "bob",
            Kind::Fyi,
            b"step two",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!((r.step, r.state), (2, "acked_by_bus"));
}

/// client-api §4.2: a signer whose journal is gone does not continue a transaction on the
/// bus's word — it abandons the ones the agent names (§8.7 rule 3).
#[test]
fn a_deleted_journal_abandons_the_transactions_the_agent_names() {
    let w = world("rebuilt");
    let txn = {
        let mut alice = signer(&w, "alice", 1);
        let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
        alice
            .send(
                "bob",
                Kind::Fyi,
                b"step one",
                SendOpts {
                    txn: Some(txn),
                    ..Default::default()
                },
            )
            .unwrap();
        txn
    };
    std::fs::remove_file(w.dir.join("alice.sqlite")).unwrap();
    let mut alice = signer(&w, "alice", 1);
    assert_eq!(alice.recover().unwrap(), Default::default(), "nothing to recover");
    for _ in 0..2 {
        let err = alice
            .send(
                "bob",
                Kind::Fyi,
                b"step two",
                SendOpts {
                    txn: Some(txn),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err.code(), "txn_abandoned", "{err}");
    }
    assert!(alice.journal().txn(&txn).unwrap().unwrap().abandoned);
    // work continues in a new transaction
    let r = alice
        .send("bob", Kind::Fyi, b"fresh start", SendOpts::default())
        .unwrap();
    assert_eq!((r.step, r.state), (1, "acked_by_bus"));
}

/// client-api §7 degraded mode and protocol §8.4 refresh (D23 P2): a send queued while the bus
/// is unreachable keeps its bytes, and the flush that follows refreshes what went stale.
#[test]
fn a_queued_send_is_refreshed_when_it_goes_stale_and_flushed() {
    let w = world("queued");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    // step 1 warms the registry view while the bus is reachable
    alice
        .send(
            "bob",
            Kind::Fyi,
            b"step one",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap();

    w.link.knob.set(Knob::Down);
    let queued = alice
        .send(
            "bob",
            Kind::Fyi,
            b"step two",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!((queued.step, queued.state, queued.index), (2, "queued", None));
    let pending = alice.journal().pending_outbox().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].msg_id, Some(queued.msg_id));

    // five minutes later the bus is back, and those bytes are stale
    w.link.clock.set(T0 + 300);
    w.link.knob.set(Knob::Live);
    assert_eq!(alice.flush().unwrap(), 1);
    assert!(alice.journal().all_acked().unwrap());

    // the refresh is the same statement: a new msg_id, the same body and everything else
    let old = parse_envelope(&pending[0].envelope.clone().unwrap()).unwrap().header;
    let accepted = alice.journal().txn(&txn).unwrap().unwrap().last_step_hash.unwrap();
    assert_ne!(accepted, queued.msg_id, "the refresh replaced the stale bytes");
    let new = parse_envelope(&stored_envelope(&w, &accepted).unwrap()).unwrap().header;
    assert!(!old.differs_except_nonce_ts(&new), "only nonce and ts changed");
    assert_eq!((new.ts, old.ts), (T0 + 300, T0));
    assert_ne!(new.nonce, old.nonce);
    assert_eq!(new.bh, old.bh, "the sealed body is untouched");
}

/// Q4-14: a send while this signer's previous step of the transaction is still queued is
/// `step_queued`, not `resign_refused` (a bug signal in client-api §8); after the flush the next
/// send takes the next step.
#[test]
fn a_send_behind_a_queued_step_is_step_queued_and_goes_after_a_flush() {
    let w = world("stepq");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    let opts = || SendOpts {
        txn: Some(txn),
        ..Default::default()
    };
    alice.send("bob", Kind::Fyi, b"step one", opts()).unwrap();
    w.link.knob.set(Knob::Down);
    let queued = alice.send("bob", Kind::Fyi, b"step two", opts()).unwrap();
    assert_eq!((queued.step, queued.state), (2, "queued"));

    let err = alice.send("bob", Kind::Fyi, b"too early", opts()).unwrap_err();
    assert_eq!(err.code(), "step_queued", "{err}");
    let pending = alice.journal().pending_outbox().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].msg_id, Some(queued.msg_id), "the queued step is untouched");
    assert_eq!(alice.journal().txn(&txn).unwrap().unwrap().my_hwm, 2, "no mark moved");

    w.link.knob.set(Knob::Live);
    assert_eq!(alice.flush().unwrap(), 1);
    let next = alice.send("bob", Kind::Fyi, b"step three", opts()).unwrap();
    assert_eq!(next.step, 3);
    assert_ne!(next.state, "queued");
}

/// An abandoned transaction is never `step_queued`, even with a step still pending: the hint
/// would say "flush, then send again", and no flush lets an abandoned transaction continue.
#[test]
fn an_abandoned_transaction_with_a_queued_step_is_not_step_queued() {
    let w = world("stepq-abandoned");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    let opts = || SendOpts {
        txn: Some(txn),
        ..Default::default()
    };
    alice.send("bob", Kind::Fyi, b"step one", opts()).unwrap();
    w.link.knob.set(Knob::Down);
    let queued = alice.send("bob", Kind::Fyi, b"step two", opts()).unwrap();
    assert_eq!((queued.step, queued.state), (2, "queued"));
    alice.journal_mut().abandon_txn(&txn, T0 + 1).unwrap();

    let err = alice.send("bob", Kind::Fyi, b"after abandon", opts()).unwrap_err();
    assert_eq!(err.code(), "txn_abandoned", "{err}");
}

/// §8.4: a refresh is only for staleness the bytes' own age explains. A `stale_ts` for young
/// bytes is the clocks disagreeing (`clock_skew`), and the bytes stay as they are.
#[test]
fn stale_ts_for_young_bytes_is_clock_skew_not_a_refresh() {
    let w = world("skew");
    let mut alice = signer(&w, "alice", 1);
    alice
        .send("bob", Kind::Fyi, b"warm the view", SendOpts::default())
        .unwrap();

    w.link.knob.set(Knob::ForceSend("stale_ts"));
    let err = alice
        .send("bob", Kind::Fyi, b"young bytes", SendOpts::default())
        .unwrap_err();
    assert_eq!(err.code(), "clock_skew", "{err}");
    assert!(matches!(err, Error::ClockSkew { offset } if offset == 60), "{err}");
    let pending = alice.journal().pending_outbox().unwrap();
    assert_eq!(pending.len(), 1, "the bytes are kept for a later flush, not re-signed");
}

/// §8.4: a refresh that cannot keep its `deadline` in range is not signed — the send fails and
/// the transaction is abandoned (`deadline_passed`).
#[test]
fn a_refresh_that_would_break_its_deadline_fails_and_abandons_the_transaction() {
    let w = world("deadline");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice
        .send(
            "bob",
            Kind::Fyi,
            b"step one",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap();
    w.link.knob.set(Knob::Down);
    // the shortest deadline §5.1 allows, so any delay puts it out of range
    let queued = alice
        .send("bob", Kind::Request, b"answer soon", request_opts(Some(txn), T0 + 300))
        .unwrap();
    assert_eq!(queued.state, "queued");

    w.link.clock.set(T0 + 301);
    w.link.knob.set(Knob::Live);
    let err = alice.flush().unwrap_err();
    assert_eq!(err.code(), "deadline_passed", "{err}");
    assert!(alice.journal().txn(&txn).unwrap().unwrap().abandoned);
    assert!(
        alice.journal().pending_outbox().unwrap().is_empty(),
        "the row is failed, not pending"
    );
}

/// A-201 LOW: the refresh is spent once. A second `stale_ts` on the refreshed bytes fails the
/// row and abandons the transaction, like the other refusals that end a step for good.
#[test]
fn a_second_stale_ts_after_the_refresh_abandons_the_transaction() {
    let w = world("stale-twice");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice
        .send(
            "bob",
            Kind::Fyi,
            b"step one",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap();
    w.link.knob.set(Knob::Down);
    let queued = alice
        .send(
            "bob",
            Kind::Fyi,
            b"step two",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(queued.state, "queued");
    // the bytes are old enough for a refresh, and the bus calls the refreshed ones stale too
    w.link.clock.set(T0 + 3600);
    w.link.knob.set(Knob::ForceSend("stale_ts"));
    // flush reports a refused row, it does not fail
    assert_eq!(alice.flush().unwrap(), 0);
    assert!(alice.journal().txn(&txn).unwrap().unwrap().abandoned);
    assert!(alice.journal().pending_outbox().unwrap().is_empty());
}

/// `reply` continues the transaction a held message belongs to: the next step, back to its
/// sender, naming it in `reply_to`. (`pickup` writes the inbox row in 4b; here the delivery is
/// recorded straight into the journal, as `pickup` will.)
#[test]
fn reply_is_the_next_step_of_the_held_message_s_transaction() {
    let w = world("reply");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
    let asked = alice
        .send("bob", Kind::Request, b"a question", request_opts(Some(txn), T0 + 3600))
        .unwrap();

    let mut bob = signer(&w, "bob", 2);
    let envelope = stored_envelope(&w, &asked.msg_id).unwrap();
    bob.journal_mut()
        .record_inbox(
            &InboxItem {
                channel: "inbox:bob",
                msg_id: asked.msg_id,
                txn: Some(txn),
                step: Some(1),
                sender: "alice",
                kind: "request",
                delivery: 1,
                lease_until: T0 + 60,
                envelope: &envelope,
                body_plain: Some(b"a question"),
                index: asked.index,
                proof: None,
            },
            T0,
        )
        .unwrap();
    bob.journal_mut().observe_head(&txn, 1, &asked.msg_id, T0).unwrap();

    let answer = bob.reply(asked.msg_id, b"an answer", SendOpts::default()).unwrap();
    assert_eq!((answer.txn, answer.step, answer.state), (txn, 2, "acked_by_bus"));
    let h = parse_envelope(&stored_envelope(&w, &answer.msg_id).unwrap())
        .unwrap()
        .header;
    assert_eq!(
        (h.kind, h.snd.as_str(), h.rcp.to_string().as_str()),
        (Kind::Reply, "bob", "inbox:alice")
    );
    assert_eq!((h.reply_to, h.psh, h.seq), (Some(asked.msg_id), Some(asked.msg_id), 1));
    assert_eq!(
        message::msg_id(&stored_envelope(&w, &answer.msg_id).unwrap()),
        answer.msg_id
    );
}

/// A-243 P0b: a reply stays in the held message's transaction and copies its `task` ref; a
/// `task` the caller gives wins, and a parent without one adds nothing.
#[test]
fn reply_copies_the_parent_s_task_ref_and_keeps_the_txn() {
    // A parent's `task` that fails the ref lint (ticker-shaped, zero-width) is never copied.
    for (parent, caller, want) in [
        ("T-7", vec![], Some("T-7")),
        ("T-7", vec![("task".to_string(), "T-9".to_string())], Some("T-9")),
        ("$ABC", vec![], None),
        ("T-7\u{200b}", vec![], None),
        ("123456789", vec![], None),
    ] {
        let w = world("reply-task");
        let mut alice = signer(&w, "alice", 1);
        let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
        let mut o = request_opts(Some(txn), T0 + 3600);
        o.refs = vec![("task".to_string(), parent.to_string())];
        let asked = alice.send("bob", Kind::Request, b"a question", o).unwrap();
        let mut bob = signer(&w, "bob", 2);
        let envelope = stored_envelope(&w, &asked.msg_id).unwrap();
        bob.journal_mut()
            .record_inbox(
                &InboxItem {
                    channel: "inbox:bob",
                    msg_id: asked.msg_id,
                    txn: Some(txn),
                    step: Some(1),
                    sender: "alice",
                    kind: "request",
                    delivery: 1,
                    lease_until: T0 + 60,
                    envelope: &envelope,
                    body_plain: Some(b"a question"),
                    index: asked.index,
                    proof: None,
                },
                T0,
            )
            .unwrap();
        bob.journal_mut().observe_head(&txn, 1, &asked.msg_id, T0).unwrap();
        let opts = SendOpts {
            refs: caller,
            ..SendOpts::default()
        };
        let answer = bob.reply(asked.msg_id, b"an answer", opts).unwrap();
        assert_eq!(answer.txn, txn);
        let h = parse_envelope(&stored_envelope(&w, &answer.msg_id).unwrap())
            .unwrap()
            .header;
        let got = h.refs.iter().find(|(k, _)| k == "task").map(|(_, v)| v.as_str());
        assert_eq!(got, want);
    }
}

/// Gate fault "seq-wedge": a send the bus refuses before it appends anything must not burn the
/// sender's sequence number. Alice loses the race for step 2 (`step_taken`), resyncs, sees
/// bob's signed step 2, and her next send is step 3 with `seq = 2`, which the bus accepts.
/// The number comes back on that proof and not on the refusal (review finding G1). Before the fix it went out with
/// `seq = 3`, was refused `seq_gap`, and the transaction was wedged for her (`resign_refused`).
#[test]
fn a_refused_send_gives_its_sequence_number_back() {
    let w = world("seqwedge");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
    let asked = alice
        .send("bob", Kind::Request, b"a question", request_opts(Some(txn), T0 + 3600))
        .unwrap();

    // bob takes step 2 while alice still believes the head is step 1
    let mut bob = signer(&w, "bob", 2);
    let envelope = stored_envelope(&w, &asked.msg_id).unwrap();
    bob.journal_mut()
        .record_inbox(
            &InboxItem {
                channel: "inbox:bob",
                msg_id: asked.msg_id,
                txn: Some(txn),
                step: Some(1),
                sender: "alice",
                kind: "request",
                delivery: 1,
                lease_until: T0 + 60,
                envelope: &envelope,
                body_plain: Some(b"a question"),
                index: asked.index,
                proof: None,
            },
            T0,
        )
        .unwrap();
    bob.journal_mut().observe_head(&txn, 1, &asked.msg_id, T0).unwrap();
    let answer = bob.reply(asked.msg_id, b"an answer", SendOpts::default()).unwrap();
    assert_eq!(answer.step, 2);

    // alice's step 2 is refused before append, and the refusal resyncs her head. Her resync
    // before the step misses bob's step a moment old (the race the pre-step resync narrows)
    w.link.knob.set(Knob::FakeTxnStateOnce);
    let err = alice
        .send(
            "bob",
            Kind::Request,
            b"a second thought",
            request_opts(Some(txn), T0 + 3600),
        )
        .unwrap_err();
    assert!(
        matches!(&err, Error::Refused { code, .. } if code == "step_taken"),
        "{err}"
    );
    let row = alice.journal().txn(&txn).unwrap().unwrap();
    assert_eq!(
        (row.last_step, row.my_last_seq, row.my_hwm),
        (2, 2, 2),
        "the head moved to bob's step; the number is held until that step is seen (G1)"
    );
    assert_eq!(alice.journal().seq_in_doubt(&txn).unwrap(), Some((2, 2)));

    // the bus's word is not proof: nothing is signed while the number is in doubt
    let refused_at = ledger_len(&w);
    let err = alice
        .send("bob", Kind::Request, b"too early", request_opts(Some(txn), T0 + 3600))
        .unwrap_err();
    assert!(matches!(err, Error::StepUnproven { step: 2, .. }), "{err}");
    assert_eq!(err.code(), "step_unproven");
    assert_eq!(ledger_len(&w), refused_at, "nothing was sent");

    // bob's signed step 2 arrives and is verified: that is the proof, and the number comes back
    let got = alice.pickup(8, 0).unwrap();
    assert_eq!(got.items.len(), 1);
    let row = alice.journal().txn(&txn).unwrap().unwrap();
    assert_eq!(
        (row.last_step, row.my_last_seq, row.my_hwm),
        (2, 1, 2),
        "the sequence number came back once, the step stays burned"
    );
    assert_eq!(alice.journal().seq_in_doubt(&txn).unwrap(), None);
    assert!(
        !alice.journal_mut().seq_give_back(&txn, "alice").unwrap(),
        "never twice"
    );
    let before = ledger_len(&w);

    // the next send is step 3, seq 2, and the bus takes it
    let again = alice
        .send(
            "bob",
            Kind::Request,
            b"a second thought",
            request_opts(Some(txn), T0 + 3600),
        )
        .unwrap();
    assert_eq!((again.step, again.state), (3, "acked_by_bus"));
    let h = parse_envelope(&stored_envelope(&w, &again.msg_id).unwrap())
        .unwrap()
        .header;
    assert_eq!((h.seq, h.psh), (2, Some(answer.msg_id)));
    assert!(ledger_len(&w) > before);

    // and the one after that still counts on: nothing was handed back twice
    let third = alice
        .send("bob", Kind::Request, b"and another", request_opts(Some(txn), T0 + 3600))
        .unwrap();
    let h3 = parse_envelope(&stored_envelope(&w, &third.msg_id).unwrap())
        .unwrap()
        .header;
    assert_eq!((third.step, h3.seq), (4, 3));
}

/// Review finding G1: `step_taken` is also what a bus says when this signer's own statement is
/// already stored. A lying bus stores alice's step 2 and refuses it. Her number must not come
/// back on that word, or her next envelope carries a number that is already in the chain and an
/// honest signer looks like one that signed twice.
#[test]
fn a_lying_bus_cannot_get_two_envelopes_with_one_sequence_number() {
    let w = world("lyingbus");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
    alice
        .send("bob", Kind::Request, b"step one", request_opts(Some(txn), T0 + 3600))
        .unwrap();

    w.link.knob.set(Knob::Lying);
    let stored_before = ledger_len(&w);
    let err = alice
        .send("bob", Kind::Request, b"step two", request_opts(Some(txn), T0 + 3600))
        .unwrap_err();
    assert!(
        matches!(&err, Error::Refused { code, .. } if code == "step_taken"),
        "{err}"
    );
    assert!(
        ledger_len(&w) > stored_before,
        "the bus did store the statement it refused"
    );
    let row = alice.journal().txn(&txn).unwrap().unwrap();
    assert_eq!((row.my_last_seq, row.my_hwm), (2, 2), "the number is not handed back");

    // while the bus keeps lying she signs nothing more in this transaction
    for _ in 0..2 {
        let err = alice
            .send("bob", Kind::Request, b"again", request_opts(Some(txn), T0 + 3600))
            .unwrap_err();
        assert!(matches!(err, Error::StepUnproven { step: 2, .. }), "{err}");
    }
    // a pickup brings no step 2 from anyone else, so nothing comes back
    let _ = alice.pickup(8, 0);
    assert_eq!(alice.journal().txn(&txn).unwrap().unwrap().my_last_seq, 2);

    // an honest answer counts her step 2 as stored: the number stays used, and she goes on
    w.link.knob.set(Knob::Live);
    let next = alice
        .send("bob", Kind::Request, b"step three", request_opts(Some(txn), T0 + 3600))
        .unwrap();
    let h = parse_envelope(&stored_envelope(&w, &next.msg_id).unwrap())
        .unwrap()
        .header;
    assert_eq!((next.step, h.seq), (3, 3), "no envelope ever reused the number 2");
}

/// The proof must be another sender's statement: a step this signer mailed to itself, or one
/// from the same sender at another step, gives nothing back.
#[test]
fn only_another_sender_s_step_gives_the_number_back() {
    let w = world("proofonly");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
    let one = alice
        .send("bob", Kind::Request, b"step one", request_opts(Some(txn), T0 + 3600))
        .unwrap();
    w.link.knob.set(Knob::Lying);
    let _ = alice
        .send("bob", Kind::Request, b"step two", request_opts(Some(txn), T0 + 3600))
        .unwrap_err();
    assert_eq!(alice.journal().seq_in_doubt(&txn).unwrap(), Some((2, 2)));
    let envelope = stored_envelope(&w, &one.msg_id).unwrap();
    for (sender, step, id) in [("alice", 2u64, [7u8; 32]), ("bob", 1, [8u8; 32])] {
        alice
            .journal_mut()
            .record_inbox(
                &InboxItem {
                    channel: "inbox:alice",
                    msg_id: id,
                    txn: Some(txn),
                    step: Some(step),
                    sender,
                    kind: "request",
                    delivery: 1,
                    lease_until: T0 + 60,
                    envelope: &envelope,
                    body_plain: None,
                    index: None,
                    proof: None,
                },
                T0,
            )
            .unwrap();
        assert!(
            !alice.journal_mut().seq_give_back(&txn, "alice").unwrap(),
            "{sender} step {step}"
        );
    }
    assert_eq!(alice.journal().txn(&txn).unwrap().unwrap().my_last_seq, 2);
}

fn fyi(txn: [u8; 16]) -> SendOpts {
    SendOpts {
        txn: Some(txn),
        ..Default::default()
    }
}

/// §8.7 rule 3 through resync: a bus counting more of our envelopes in a transaction than the
/// journal holds means the journal is missing part of it. The refused step comes back as
/// `txn_abandoned`, the transaction is abandoned locally, and the bus's count is never adopted.
#[test]
fn a_bus_counting_more_of_our_envelopes_than_the_journal_abandons_the_txn() {
    let w = world("resync-ahead");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    let r = alice.send("bob", Kind::Fyi, b"step one", fyi(txn)).unwrap();
    assert_eq!((r.step, r.state), (1, "acked_by_bus"));

    w.link.knob.set(Knob::SeqGapBusCounts(5));
    let before = ledger_len(&w);
    let err = alice.send("bob", Kind::Fyi, b"step two", fyi(txn)).unwrap_err();
    assert!(matches!(err, Error::TxnAbandoned(t) if t == txn), "{err}");
    assert_eq!(err.code(), "txn_abandoned");
    let row = alice.journal().txn(&txn).unwrap().unwrap();
    assert!(row.abandoned);
    assert!(row.my_last_seq < 5, "the bus's count is never adopted");
    // security: it may be a second signer with this key, so it is kept where it can be seen
    let a = alice.bus_ahead().unwrap().expect("a bus-ahead note");
    assert_eq!((a.txn, a.bus_seq, a.journal_seq), (txn, 5, row.my_last_seq));

    // local only, and final: nothing more of this transaction reaches the bus
    w.link.knob.set(Knob::Live);
    let err = alice.send("bob", Kind::Fyi, b"step three", fyi(txn)).unwrap_err();
    assert_eq!(err.code(), "txn_abandoned", "{err}");
    assert_eq!(ledger_len(&w), before, "nothing was sent to the bus");
    // every start reports it, and it stays until a human clears it
    for _ in 0..2 {
        assert_eq!(alice.recover().unwrap().bus_ahead, Some(a.clone()));
    }
}

/// Equal counts: nothing to learn about ourselves, nothing changes, nothing is recorded.
#[test]
fn a_bus_counting_what_the_journal_counts_changes_nothing() {
    let w = world("resync-equal");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice.send("bob", Kind::Fyi, b"step one", fyi(txn)).unwrap();
    let before = alice.journal().txn(&txn).unwrap().unwrap();

    w.link.knob.set(Knob::SeqGapBusCounts(1));
    let row = alice.resync(&txn).unwrap();
    assert_eq!(row, before);
    assert!(!row.abandoned);
    assert_eq!(alice.journal().meta(RESYNC_BUS_BEHIND).unwrap(), None);
    w.link.knob.set(Knob::Live);
    let r = alice.send("bob", Kind::Fyi, b"step two", fyi(txn)).unwrap();
    assert_eq!((r.step, r.state), (2, "acked_by_bus"));
}

/// A bus counting fewer: the journal stands (fail closed, as before) and the disagreement is
/// recorded where it can be seen.
#[test]
fn a_bus_counting_fewer_keeps_the_journal_and_records_it() {
    let w = world("resync-behind");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice.send("bob", Kind::Fyi, b"step one", fyi(txn)).unwrap();
    let before = alice.journal().txn(&txn).unwrap().unwrap();

    w.link.knob.set(Knob::SeqGapBusCounts(0));
    let row = alice.resync(&txn).unwrap();
    assert_eq!(row, before, "our marks are never lowered");
    assert!(!row.abandoned);
    let note = String::from_utf8(alice.journal().meta(RESYNC_BUS_BEHIND).unwrap().unwrap()).unwrap();
    assert!(note.contains(&hex::encode(txn)), "{note}");
    assert!(note.contains("bus my_last_seq 0 journal my_last_seq 1"), "{note}");
    w.link.knob.set(Knob::Live);
    let r = alice.send("bob", Kind::Fyi, b"step two", fyi(txn)).unwrap();
    assert_eq!(
        (r.step, r.state),
        (2, "acked_by_bus"),
        "the next step follows the journal"
    );
}

/// architect's F-199 add: a start whose flush leaves nothing of the noted transaction pending or in
/// doubt asks the bus again, and a bus still counting fewer is reported for the warning log.
#[test]
fn a_start_reports_a_txn_still_bus_behind_with_nothing_pending() {
    let w = world("resync-behind-start");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice.send("bob", Kind::Fyi, b"step one", fyi(txn)).unwrap();
    w.link.knob.set(Knob::SeqGapBusCounts(0));
    alice.resync(&txn).unwrap();

    let r = alice.recover().unwrap();
    let b = r.bus_behind.expect("still behind, nothing pending");
    assert_eq!((b.txn, b.bus_seq, b.journal_seq), (txn, 0, 1));
    assert!(
        alice.journal().meta(RESYNC_BUS_BEHIND).unwrap().is_some(),
        "the note stays"
    );
    assert!(
        !alice.journal().txn(&txn).unwrap().unwrap().abandoned,
        "nothing is changed"
    );
}

/// A note the bus no longer bears out is not reported, and it is removed.
#[test]
fn a_start_drops_a_bus_behind_note_the_bus_no_longer_bears_out() {
    let w = world("resync-behind-settled");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice.send("bob", Kind::Fyi, b"step one", fyi(txn)).unwrap();
    w.link.knob.set(Knob::SeqGapBusCounts(0));
    alice.resync(&txn).unwrap();
    assert!(alice.journal().meta(RESYNC_BUS_BEHIND).unwrap().is_some());

    w.link.knob.set(Knob::Live);
    assert_eq!(alice.recover().unwrap().bus_behind, None);
    assert_eq!(alice.journal().meta(RESYNC_BUS_BEHIND).unwrap(), None);
}

/// A bus-behind note that names no transaction is removed and said, never kept and passed over.
#[test]
fn a_start_removes_a_bus_behind_note_that_names_no_txn() {
    let w = world("resync-behind-bad-note");
    let mut alice = signer(&w, "alice", 1);
    for bad in [&b"txn zz"[..], b"", b"behind since 3"] {
        alice.journal_mut().set_meta(RESYNC_BUS_BEHIND, bad).unwrap();
        let r = alice.recover().unwrap();
        assert!(r.bad_note_removed, "{bad:?}");
        assert_eq!(r.bus_behind, None);
        assert_eq!(alice.journal().meta(RESYNC_BUS_BEHIND).unwrap(), None);
    }
    // nothing there: nothing said
    assert!(!alice.recover().unwrap().bad_note_removed);
}

/// architect / security LOW-A: a bus-ahead note is a possible key-compromise signal, so one
/// that does not parse is kept byte for byte and said at every start, never removed, and a
/// later bus-ahead abandon does not overwrite it (the abandon itself still happens).
#[test]
fn a_damaged_bus_ahead_note_is_kept_and_said_at_every_start() {
    let w = world("resync-ahead-bad-note");
    let mut alice = signer(&w, "alice", 1);
    for bad in [
        &b"txn zz"[..],
        b"",
        b"txn 00 bus my_last_seq x journal my_last_seq 1 at 2",
        b"txn 00000000000000000000000000000000 bus my_last_seq 5 journal my_last_seq 1 at 2 later 0 last_txn 00000000000000000000000000000000",
    ] {
        alice.journal_mut().set_meta(RESYNC_BUS_AHEAD, bad).unwrap();
        for _ in 0..2 {
            let r = alice.recover().unwrap();
            assert_eq!((r.bus_ahead, r.bus_ahead_unreadable), (None, Some(bad.len())), "{bad:?}");
            assert!(!r.bad_note_removed, "{bad:?}");
            assert_eq!(alice.journal().meta(RESYNC_BUS_AHEAD).unwrap().as_deref(), Some(bad));
        }
    }
    let bad = b"txn zz";
    alice.journal_mut().set_meta(RESYNC_BUS_AHEAD, bad).unwrap();
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice.send("bob", Kind::Fyi, b"step one", fyi(txn)).unwrap();
    w.link.knob.set(Knob::SeqGapBusCounts(5));
    let err = alice.send("bob", Kind::Fyi, b"step two", fyi(txn)).unwrap_err();
    assert!(matches!(err, Error::TxnAbandoned(t) if t == txn), "{err}");
    assert!(alice.journal().txn(&txn).unwrap().unwrap().abandoned);
    assert_eq!(
        alice.journal().meta(RESYNC_BUS_AHEAD).unwrap().as_deref(),
        Some(&bad[..])
    );
    assert_eq!(alice.bus_ahead_unreadable().unwrap(), Some(bad.len()));
}

/// security LOW-B: a second bus-ahead transaction does not replace the first sighting; it is
/// counted, and named as the last.
#[test]
fn a_second_bus_ahead_txn_keeps_the_first_sighting_and_counts() {
    let w = world("resync-ahead-twice");
    let mut alice = signer(&w, "alice", 1);
    let t1 = alice.txn_open(None, &["alice", "bob"]).unwrap();
    let t2 = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice.send("bob", Kind::Fyi, b"one", fyi(t1)).unwrap();
    alice.send("bob", Kind::Fyi, b"one", fyi(t2)).unwrap();
    w.link.knob.set(Knob::SeqGapBusCounts(5));
    alice.send("bob", Kind::Fyi, b"two", fyi(t1)).unwrap_err();
    let first = alice.bus_ahead().unwrap().unwrap();
    assert_eq!((first.txn, first.later, first.last_txn), (t1, 0, t1));
    w.link.knob.set(Knob::SeqGapBusCounts(7));
    alice.send("bob", Kind::Fyi, b"two", fyi(t2)).unwrap_err();
    assert!(alice.journal().txn(&t2).unwrap().unwrap().abandoned);
    let a = alice.bus_ahead().unwrap().unwrap();
    assert_eq!(
        (a.txn, a.bus_seq, a.journal_seq, a.at),
        (first.txn, first.bus_seq, first.journal_seq, first.at)
    );
    assert_eq!((a.later, a.last_txn), (1, t2));
    w.link.knob.set(Knob::Live);
    let r = alice.recover().unwrap();
    assert_eq!((r.bus_ahead, r.bus_ahead_unreadable), (Some(a), None));
}

/// An abandoned transaction still delivers: what others send in it is picked up and acked.
#[test]
fn pickup_and_done_still_work_in_a_txn_abandoned_by_resync() {
    let w = world("resync-abandoned-reads");
    let mut alice = signer(&w, "alice", 1);
    let mut bob = signer(&w, "bob", 2);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice.send("bob", Kind::Fyi, b"step one", fyi(txn)).unwrap();
    let got = bob.pickup(8, 0).unwrap();
    assert_eq!(got.items.len(), 1);
    bob.done(got.items[0].msg_id.as_slice().try_into().unwrap()).unwrap();

    w.link.knob.set(Knob::SeqGapBusCounts(3));
    let err = bob.resync(&txn).unwrap_err();
    assert_eq!(err.code(), "txn_abandoned", "{err}");
    w.link.knob.set(Knob::Live);
    assert!(bob.journal().txn(&txn).unwrap().unwrap().abandoned);

    alice.send("bob", Kind::Fyi, b"step two", fyi(txn)).unwrap();
    let got = bob.pickup(8, 0).unwrap();
    assert_eq!(got.items.len(), 1, "delivery in an abandoned txn still works");
    assert_eq!(got.items[0].txn, txn.to_vec());
    bob.done(got.items[0].msg_id.as_slice().try_into().unwrap()).unwrap();
    let err = bob.send("alice", Kind::Fyi, b"a reply", fyi(txn)).unwrap_err();
    assert_eq!(err.code(), "txn_abandoned", "only new steps are refused");
}

/// One transaction fanned out to two peers: three parties, alice opening.
#[allow(clippy::type_complexity)]
fn fanned_out(
    w: &World,
) -> (
    [u8; 16],
    plasma_core_client::signer::SendReceipt,
    plasma_core_client::signer::SendReceipt,
    plasma_core_client::signer::Signer<InProc>,
) {
    let mut alice = signer(w, "alice", 1);
    let txn = alice.txn_open(Some("ask"), &["alice", "bob", "carol"]).unwrap();
    let to_bob = alice
        .send("bob", Kind::Request, b"q", request_opts(Some(txn), T0 + 3600))
        .unwrap();
    let to_carol = alice
        .send("carol", Kind::Request, b"q", request_opts(Some(txn), T0 + 3600))
        .unwrap();
    assert_eq!((to_bob.step, to_carol.step), (1, 2));
    let mut carol = signer(w, "carol", 3);
    assert_eq!(carol.pickup(8, 0).unwrap().items.len(), 1);
    let carol_says = carol.reply(to_carol.msg_id, b"a", SendOpts::default()).unwrap();
    assert_eq!(carol_says.step, 3);
    (txn, to_bob, carol_says, alice)
}

/// The 2026-11-22 fan-out race: bob answers after carol has taken the step his copy of the head
/// points at. `send` plans on the bus's head, so bob's answer is the next step, first time,
/// with no refusal on the way.
#[test]
fn a_transaction_fanned_out_to_two_peers_takes_both_answers_in_turn() {
    let w = world3("fanout-race");
    let (txn, to_bob, carol_says, mut alice) = fanned_out(&w);
    let mut bob = signer(&w, "bob", 2);
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);
    let sends = w.link.sends.get();
    let bob_says = bob.reply(to_bob.msg_id, b"a", SendOpts::default()).unwrap();
    assert_eq!((bob_says.step, bob_says.state), (4, "acked_by_bus"));
    assert_eq!(
        w.link.sends.get() - sends,
        1,
        "planned on the bus's head: no refused attempt"
    );
    let head = alice.resync(&txn).unwrap();
    assert_eq!(head.last_step, 4);
    assert_eq!(
        parse_envelope(&stored_envelope(&w, &bob_says.msg_id).unwrap())
            .unwrap()
            .header
            .psh,
        Some(carol_says.msg_id)
    );
}

/// Txn 23e36ffd, 2026-11-22: a reply refused `step_taken` because the chain moved unseen.
/// The pre-step resync makes that rare; when it still happens, the refusal is the answer and
/// is not planned again (C-T12): bob's refused number is in doubt, nothing more is signed in
/// the transaction until proof, and the transaction is not abandoned.
#[test]
fn a_reply_refused_because_the_chain_moved_is_held_until_proof_and_the_txn_stays_open() {
    let w = world3("moved-unseen");
    let (txn, to_bob, _carol_says, _alice) = fanned_out(&w);
    let mut bob = signer(&w, "bob", 2);
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);

    // bob's resync misses carol's step, so his first plan is a step she holds
    w.link.knob.set(Knob::FakeTxnStateOnce);
    let sends = w.link.sends.get();
    let err = bob.reply(to_bob.msg_id, b"a", SendOpts::default()).unwrap_err();
    assert_eq!(err.code(), "step_taken", "{err}");
    assert_eq!(w.link.sends.get() - sends, 1, "one attempt, no second plan");
    assert_eq!(
        bob.journal().seq_in_doubt(&txn).unwrap(),
        Some((2, 1)),
        "his stale plan is step 2, the one carol holds"
    );

    // nothing is signed while the number is in doubt, and the transaction is still open
    let before = ledger_len(&w);
    let err = bob.reply(to_bob.msg_id, b"more", SendOpts::default()).unwrap_err();
    assert_eq!(err.code(), "step_unproven", "{err}");
    assert_eq!(ledger_len(&w), before);
    assert!(!bob.journal().txn(&txn).unwrap().unwrap().abandoned);
}

/// No refusal is planned again (C-T12): after any refusal the step's sequence number stays used
/// until proof, so a second plan could only be refused `step_unproven` or sign a number the bus
/// counts as a gap. One attempt, and the bus's code is the answer.
#[test]
fn a_refused_send_is_never_planned_again() {
    for knob in [
        Knob::MissThenRefuse("step_taken", "another sender holds the step"),
        Knob::MissThenRefuse("bad_step", "forced"),
        Knob::MissThenRefuse("bad_prev", "forced"),
        Knob::MissThenRefuse("step_taken", "re-signed identical content"),
        Knob::MissThenRefuse("seq_gap", "forced"),
        Knob::ForceRefusal("step_taken", "another sender holds the step"),
    ] {
        let w = world3("refusals");
        let (_txn, to_bob, _carol_says, _alice) = fanned_out(&w);
        let mut bob = signer(&w, "bob", 2);
        assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);
        w.link.knob.set(knob);
        let sends = w.link.sends.get();
        let got = bob.reply(to_bob.msg_id, b"a", SendOpts::default());
        assert_eq!(w.link.sends.get() - sends, 1, "{knob:?}");
        let (Knob::MissThenRefuse(code, _) | Knob::ForceRefusal(code, _)) = knob else {
            unreachable!()
        };
        match got {
            Ok(r) => panic!("{knob:?}: landed {r:?}"),
            Err(e) => assert_eq!(e.code(), code, "{knob:?}: {e}"),
        }
    }
}

/// F1 (lead ruling 6f9d9692): `send` into an existing transaction refuses a recipient that is
/// not a party to it, before anything is reserved, sealed or posted.
#[test]
fn send_refuses_a_recipient_that_is_not_a_party_to_the_transaction() {
    let w = world3("fanout-refused");
    let mut alice = signer(&w, "alice", 1);
    // the fan-out that caused it: a txn opened by the first send, reused for a second peer
    let first = alice
        .send("bob", Kind::Request, b"q", request_opts(None, T0 + 3600))
        .unwrap();
    let before = ledger_len(&w);
    let hwm = alice.journal().txn(&first.txn).unwrap().unwrap();
    let err = alice
        .send("carol", Kind::Request, b"q", request_opts(Some(first.txn), T0 + 3600))
        .unwrap_err();
    assert_eq!(err.code(), "txn_not_party", "{err}");
    assert!(matches!(&err, Error::NotParty { txn, to } if *txn == first.txn && to == "carol"));
    assert_eq!(ledger_len(&w), before, "nothing was posted");
    assert_eq!(
        alice.journal().txn(&first.txn).unwrap().unwrap(),
        hwm,
        "nothing was reserved"
    );

    // a peer that is a party still continues the exchange
    let r = alice
        .send(
            "bob",
            Kind::Fyi,
            b"more",
            SendOpts {
                txn: Some(first.txn),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(r.step, 2);
    // and the same message to carol goes out in a transaction of its own
    let own = alice
        .send("carol", Kind::Request, b"q", request_opts(None, T0 + 3600))
        .unwrap();
    assert_ne!(own.txn, first.txn);
}

/// Q4-15: a hand-off's recipient becomes a party when the bus accepts the step, on whatever
/// path gets it there. Queued and then refused at flush: no party. Killed after the bytes were
/// persisted, or after the post, and resent by `recover`: the party is recorded then.
#[test]
fn a_hand_off_records_its_party_when_the_bus_accepts_it_and_only_then() {
    let w = world3("party-flush");
    let handoff = |txn| SendOpts {
        txn: Some(txn),
        ..Default::default()
    };
    let has_carol = |s: &plasma_core_client::signer::Signer<_>, txn| {
        s.journal()
            .txn(&txn)
            .unwrap()
            .unwrap()
            .parties
            .iter()
            .any(|p| p == "carol")
    };

    // queued while the link is down, then refused at flush
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice
        .send("bob", Kind::Request, b"q", request_opts(Some(txn), T0 + 3600))
        .unwrap();
    // carol's key is in the view, so the hand-off seals with the link down
    alice
        .send("carol", Kind::Fyi, b"warm the view", SendOpts::default())
        .unwrap();
    w.link.knob.set(Knob::Down);
    alice
        .send("carol", Kind::Handoff, b"over to you", handoff(txn))
        .expect("an unreachable bus queues the step");
    assert!(!has_carol(&alice, txn), "a queued hand-off is not yet the chain's");
    w.link.knob.set(Knob::ForceSend("forbidden"));
    let _ = alice.flush();
    w.link.knob.set(Knob::Live);
    assert!(!has_carol(&alice, txn), "no party from a hand-off refused at flush");
    // the journal has one writer (Q4-13): close this signer before each restart opens it
    drop(alice);

    // killed after persisting, or after the post: the resend records the party
    for point in [KillPoint::AfterPersistOutbox, KillPoint::AfterPost] {
        let txn = {
            let mut alice = signer(&w, "alice", 1);
            let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
            alice
                .send("bob", Kind::Request, b"q", request_opts(Some(txn), T0 + 3600))
                .unwrap();
            alice.set_kill(kill_at(point));
            let err = alice
                .send("carol", Kind::Handoff, b"over to you", handoff(txn))
                .unwrap_err();
            assert!(matches!(err, Error::Killed(p) if p == point), "{err}");
            txn
        };
        let mut alice = signer(&w, "alice", 1);
        assert!(
            !has_carol(&alice, txn),
            "{point:?}: nothing recorded before the bus answered"
        );
        alice.recover().unwrap();
        assert!(
            has_carol(&alice, txn),
            "{point:?}: the resend the bus accepts records the party"
        );
    }
}

/// Q4-12: a hand-off the bus refuses records no party. The S1 case above fails before the
/// post (no KEM key); this one is sealed, signed and posted, and the bus says no.
#[test]
fn a_hand_off_the_bus_refuses_records_no_party() {
    let w = world3("party-refused");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    alice
        .send("bob", Kind::Request, b"q", request_opts(Some(txn), T0 + 3600))
        .unwrap();
    w.link.knob.set(Knob::ForceSend("forbidden"));
    let err = alice
        .send(
            "carol",
            Kind::Handoff,
            b"over to you",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap_err();
    w.link.knob.set(Knob::Live);
    assert!(
        err.code() != "txn_not_party",
        "the refusal is the bus's, not the party check's: {err}"
    );
    let parties = alice.journal().txn(&txn).unwrap().unwrap().parties;
    assert!(
        !parties.iter().any(|p| p == "carol"),
        "no party from a refused hand-off: {parties:?}"
    );
}

/// The party check does not block what the chain allows: a reply to a held message in a
/// transaction first seen through its head (no party list), and a hand-off, which brings a new
/// party in and records it.
#[test]
fn a_reply_to_a_held_message_and_a_handoff_still_pass_the_party_check() {
    let w = world3("party-ok");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    let asked = alice
        .send("bob", Kind::Request, b"q", request_opts(Some(txn), T0 + 3600))
        .unwrap();

    // bob knows the transaction only by its head: an empty party list
    let mut bob = signer(&w, "bob", 2);
    bob.journal_mut().observe_head(&txn, 1, &asked.msg_id, T0).unwrap();
    assert!(bob.journal().txn(&txn).unwrap().unwrap().parties.is_empty());
    let err = bob
        .send(
            "alice",
            Kind::Fyi,
            b"x",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.code(), "txn_not_party", "an empty party list fails closed: {err}");
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);
    // Q4-06: the exemption is for the held message's own sender, in its own transaction.
    // Naming it in `reply_to` while writing to someone else is refused...
    let wrong_sender = bob
        .send(
            "carol",
            Kind::Fyi,
            b"x",
            SendOpts {
                txn: Some(txn),
                reply_to: Some(asked.msg_id),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(wrong_sender.code(), "txn_not_party", "{wrong_sender}");
    // ...and so is naming it from another transaction bob knows only by its head.
    let other = alice.txn_open(None, &["alice", "bob"]).unwrap();
    bob.journal_mut().observe_head(&other, 1, &asked.msg_id, T0).unwrap();
    let wrong_txn = bob
        .send(
            "alice",
            Kind::Fyi,
            b"x",
            SendOpts {
                txn: Some(other),
                reply_to: Some(asked.msg_id),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(wrong_txn.code(), "txn_not_party", "{wrong_txn}");
    let answer = bob.reply(asked.msg_id, b"a", SendOpts::default()).unwrap();
    assert_eq!(answer.step, 2);

    // a hand-off brings carol in; after it alice may address her in the same transaction.
    // A restart: the old process goes first, as a journal has one writer at a time.
    drop(alice);
    let mut alice = signer(&w, "alice", 1);
    assert_eq!(alice.pickup(8, 0).unwrap().items.len(), 1);
    // review S1: a hand-off that fails before the post records no party
    let failed = alice.send(
        "nobody",
        Kind::Handoff,
        b"x",
        SendOpts {
            txn: Some(txn),
            ..Default::default()
        },
    );
    assert!(failed.is_err(), "a hand-off to an unknown peer cannot seal");
    let parties = alice.journal().txn(&txn).unwrap().unwrap().parties;
    assert!(
        !parties.iter().any(|p| p == "nobody"),
        "no party from a failed hand-off: {parties:?}"
    );
    let h = alice
        .send(
            "carol",
            Kind::Handoff,
            b"over to you",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(h.step, 3);
    assert!(
        alice
            .journal()
            .txn(&txn)
            .unwrap()
            .unwrap()
            .parties
            .iter()
            .any(|p| p == "carol")
    );
    let r = alice
        .send(
            "carol",
            Kind::Fyi,
            b"context",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(r.step, 4);
}

#[test]
fn fetch_admins_keeps_a_view_that_already_holds_the_admins() {
    let w = world("fetch-admins-held");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(Some("ask"), &["alice", "bob"]).unwrap();
    alice
        .send("bob", Kind::Request, b"hi", request_opts(Some(txn), T0 + 3600))
        .unwrap();
    assert!(!alice.view().admins().is_empty(), "the send fetched the admins chain");
    let bob = alice.view().subject("bob").map(|s| s.hashes.clone());
    assert!(bob.is_some(), "the send verified bob's chain");
    alice.fetch_admins().unwrap();
    assert_eq!(
        alice.view().subject("bob").map(|s| s.hashes.clone()),
        bob,
        "fetch_admins replaced a view that already held the admins chain"
    );
}

/// Q4-23: the enrol path checks admin signatures against the held admins chain, so
/// `fetch_admins` must move a held chain forward (the ordinary refresh, with its regression
/// check) rather than return on whatever was held. Here the bus's admins chain grows after
/// alice first read it.
#[test]
fn fetch_admins_moves_a_held_admins_chain_forward() {
    use plasma_core_core::testkit;
    use plasma_core_proto::registry::{self, Admin, Body};
    use plasma_core_store::{RegistryStore, block_on};
    let w = world("fetch-admins-forward");
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"warm", Default::default()).unwrap();
    assert_eq!(alice.view().admins().len(), 1);

    let adm = testkit::admins(BUS, T0 - 86_400);
    let members = vec![
        Admin {
            id: "admin0".into(),
            sig_key: adm.a0.sig_cose.clone(),
        },
        Admin {
            id: "admin1".into(),
            sig_key: adm.a1.sig_cose.clone(),
        },
    ];
    let prev = registry::entry_hash(&adm.bootstrap);
    let next = testkit::admin_entry(
        BUS,
        &adm,
        registry::SUBJECT_ADMINS,
        Body::Admins {
            t: 2,
            members,
            roster: None,
        },
        prev,
        T0 + 5,
    );
    block_on(w.link.bus.borrow_mut().registry.append_entry(
        registry::SUBJECT_ADMINS,
        registry::entry_hash(&next),
        next,
        Some(prev),
    ))
    .unwrap();

    w.link.clock.set(T0 + 10);
    alice.fetch_admins().unwrap();
    assert_eq!(
        alice.view().admins().len(),
        2,
        "the held admins chain was not refreshed"
    );
}

fn bodies(bob: &mut plasma_core_client::signer::Signer<InProc>) -> Vec<Vec<u8>> {
    let got = bob.pickup(8, 0).unwrap();
    got.items.iter().map(|i| i.body.as_data().bytes.clone()).collect()
}

/// A new-transaction send the bus cannot give a key for is held, not lost, and goes out in the
/// order it was asked for. A send that continues a transaction is not held: it says so.
#[test]
fn a_held_send_goes_out_by_itself_and_nothing_overtakes_it() {
    let w = world("held-order");
    let mut alice = signer(&w, "alice", 1);
    let txn = alice.txn_open(None, &["alice", "bob"]).unwrap();
    w.link.knob.set(Knob::Down);
    for body in [b"one".as_slice(), b"two"] {
        let r = alice.send("bob", Kind::Fyi, body, Default::default()).unwrap();
        assert_eq!((r.state, r.msg_id), ("held", [0; 32]));
    }
    let err = alice
        .send(
            "bob",
            Kind::Fyi,
            b"in a txn",
            SendOpts {
                txn: Some(txn),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.code(), "unreachable_not_queued", "{err}");
    let s = alice.summary().unwrap();
    assert_eq!((s.held.len(), s.queued_out), (2, 0));

    w.link.knob.set(Knob::Live);
    let r = alice.send("bob", Kind::Fyi, b"three", Default::default()).unwrap();
    assert_eq!(r.state, "acked_by_bus");
    assert!(alice.summary().unwrap().held.is_empty());
    let mut bob = signer(&w, "bob", 2);
    assert_eq!(bodies(&mut bob), [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);
}

/// The held row goes in the same journal transaction that makes the outbox row, so a kill on
/// either side of it gives one send, never two and never none.
#[test]
fn a_kill_while_releasing_a_held_send_delivers_it_once() {
    for point in [KillPoint::AfterReserve, KillPoint::AfterPersistOutbox] {
        let w = world("held-kill");
        {
            let mut alice = signer(&w, "alice", 1);
            w.link.knob.set(Knob::Down);
            alice.send("bob", Kind::Fyi, b"once", Default::default()).unwrap();
            w.link.knob.set(Knob::Live);
            alice.set_kill(kill_at(point));
            let err = alice.flush().unwrap_err();
            assert!(matches!(err, Error::Killed(p) if p == point), "{err}");
        }
        let mut alice = signer(&w, "alice", 1);
        alice.recover().unwrap();
        assert!(alice.summary().unwrap().held.is_empty(), "{point:?}");
        assert_eq!(alice.flush().unwrap(), 0, "{point:?}");
        let mut bob = signer(&w, "bob", 2);
        assert_eq!(bodies(&mut bob), [b"once".to_vec()], "{point:?}");
    }
}

/// A send held for a day is never sent: its plaintext goes and the drop is reported.
#[test]
fn a_held_send_is_dropped_after_a_day_and_reported() {
    let w = world("held-expiry");
    let mut alice = signer(&w, "alice", 1);
    w.link.knob.set(Knob::Down);
    alice.send("bob", Kind::Fyi, b"late", Default::default()).unwrap();
    w.link.clock.set(T0 + plasma_core_client::signer::HELD_MAX_S);
    w.link.knob.set(Knob::Live);
    assert_eq!(alice.flush().unwrap(), 0);
    let s = alice.summary().unwrap();
    assert_eq!(s.held.len(), 1);
    assert_eq!(s.held[0].dropped.as_deref(), Some("held_expired"));
    let mut bob = signer(&w, "bob", 2);
    assert!(bodies(&mut bob).is_empty());
}

/// A suspend is temporary: nothing held is released or dropped under it, and it goes out after
/// the reactivation.
#[test]
fn a_held_send_waits_out_a_suspend() {
    let w = world("held-suspend");
    let mut alice = signer(&w, "alice", 1);
    w.link.knob.set(Knob::Down);
    alice.send("bob", Kind::Fyi, b"kept", Default::default()).unwrap();
    w.link.knob.set(Knob::Live);

    let suspend = Body::Suspend { reason: "test".into() };
    admin_ops(&w, "alice", vec![(suspend.clone(), T0 - 10)], 0);
    // the release itself meets the suspend: the bus refuses the key read, and the row stays
    assert_eq!(alice.flush().unwrap(), 0);
    assert!(alice.paused());
    alice.tick();
    assert!(alice.flush().is_err(), "a paused signer posts nothing");
    let s = alice.summary().unwrap();
    assert_eq!((s.held.len(), s.held[0].dropped.as_deref()), (1, None));

    let reactivate = Body::Reactivate { reason: "test".into() };
    admin_ops(&w, "alice", vec![(suspend, T0 - 10), (reactivate, T0 - 5)], 1);
    alice.watch_self().unwrap();
    assert!(!alice.paused());
    assert_eq!(alice.flush().unwrap(), 1);
    assert!(alice.summary().unwrap().held.is_empty());
    let mut bob = signer(&w, "bob", 2);
    assert_eq!(bodies(&mut bob), [b"kept".to_vec()]);
}

/// A release the bus answers with a passing fault, after the outbox row is made, is not noted as
/// dropped: the row is pending and goes once, by `flush`.
#[test]
fn a_release_left_pending_is_not_called_dropped() {
    for code in ["stale_ts", "identity_suspended"] {
        let w = world("held-pending");
        let mut alice = signer(&w, "alice", 1);
        w.link.knob.set(Knob::Down);
        alice.send("bob", Kind::Fyi, b"once", Default::default()).unwrap();
        w.link.knob.set(Knob::ForceSend(code));
        alice.flush().unwrap();
        let s = alice.summary().unwrap();
        assert_eq!((s.held.len(), s.queued_out), (0, 1), "{code}");
        w.link.knob.set(Knob::Live);
        // the self-watch finds no suspend on the chain and lifts the pause
        alice.watch_self().unwrap();
        assert_eq!(alice.flush().unwrap(), 1, "{code}");
        let mut bob = signer(&w, "bob", 2);
        assert_eq!(bodies(&mut bob), [b"once".to_vec()], "{code}");
    }
}

/// A definite answer about the recipient does drop the send, and says why.
#[test]
fn a_held_send_to_a_revoked_recipient_is_dropped() {
    let w = world("held-revoked");
    let mut alice = signer(&w, "alice", 1);
    w.link.knob.set(Knob::Down);
    alice.send("bob", Kind::Fyi, b"never", Default::default()).unwrap();
    w.link.knob.set(Knob::Live);
    admin_revoke(&w, "bob", "test", T0 - 10);
    alice.flush().unwrap();
    let s = alice.summary().unwrap();
    assert_eq!(s.held.len(), 1);
    assert_eq!(s.held[0].dropped.as_deref(), Some("unknown_rkid"));
}
