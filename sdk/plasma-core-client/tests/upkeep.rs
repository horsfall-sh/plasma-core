// SPDX-License-Identifier: AGPL-3.0-only

//! The periodic jobs and degraded-mode bookkeeping (acceptance A4.6/A4.7, design D29).
//!
//! D29's claim is that **time is a job, not a second signer**: one ticker submits a tick to the
//! same queue as the transports, and `tick` decides what is *due*. These tests are what makes
//! that testable — the clock is injected (D24), so nothing here sleeps: the rig's clock is set
//! forward and the tick is called.
//!
//! What is deliberately **not** asserted: that anyone is `stale` or `lost`. That verdict is the
//! M5 evaluator's half of A4.6; the client's half is the signed check-in and the local record,
//! and M4 claims no more than that.

mod rig;

use plasma_core_client::health::{
    CHECKIN_PERIOD_S, INBOX_POLL_PERIOD_S, REFRESH_PERIOD_S, REGISTRY_FRESH_S, REGISTRY_MAX_AGE_S,
};
use plasma_core_client::journal::Journal;
use plasma_core_client::registry_view::SelfWatch;
use plasma_core_proto::Kind;
use plasma_core_proto::request::Status;
use rig::*;

/// A4.7: the outage is the record, not a guess, and the bus coming back owes exactly one flush.
#[test]
fn an_outage_is_recorded_and_its_end_flushes_once() {
    let w = world("upkeep-outage");
    let mut alice = signer(&w, "alice", 1);

    // warm the registry view while the bus is reachable, and prove the optimistic reading is
    // gone: `bus_reachable` is now what the link reported, not what nothing-has-failed-yet says
    alice.send("bob", Kind::Fyi, b"one", Default::default()).unwrap();
    let s = alice.summary().unwrap();
    assert!(s.bus_reachable && s.bus_unreachable_since.is_none());
    assert_eq!(s.registry_checked_at, Some(T0));
    assert!(!s.registry_stale);

    w.link.knob.set(Knob::Down);
    w.link.clock.set(T0 + 10);
    let queued = alice.send("bob", Kind::Fyi, b"two", Default::default()).unwrap();
    assert_eq!(queued.state, "queued");
    let s = alice.summary().unwrap();
    assert!(!s.bus_reachable, "a transport failure is the record");
    assert_eq!(s.bus_unreachable_since, Some(T0 + 10));
    assert_eq!(s.queued_out, 1);

    // a tick during the outage checks in (locally — the row is the point) and flushes nothing
    w.link.clock.set(T0 + 20);
    let up = alice.tick();
    // `idle`, not `working`: activity is a tool call *the host records* (D29). This client has
    // only been sending on its own behalf, and the signer does not infer the agent's status from
    // its own traffic — otherwise upkeep would report an agent that has gone home as working.
    assert_eq!(up.checked_in, Some(Status::Idle));
    assert_eq!(
        (up.flushed, up.acks_settled),
        (0, 0),
        "nothing flushes into a bus that is down"
    );
    // and the self-watch cannot run against a down bus: that is trouble reported, not a failure
    assert_eq!(up.self_watch, None);
    assert!(
        up.trouble.iter().any(|t| t.starts_with("self_watch:")),
        "{:?}",
        up.trouble
    );
    assert_eq!(alice.summary().unwrap().bus_unreachable_since, Some(T0 + 10));

    // the bus comes back: the next check-in is the probe that finds it, and the edge it crosses
    // owes the flush — in the same tick, so queued work does not wait for a second period
    w.link.knob.set(Knob::Live);
    w.link.clock.set(T0 + 20 + CHECKIN_PERIOD_S);
    let up = alice.tick();
    assert_eq!(up.flushed, 1, "the edge from unreachable to reachable flushes");
    assert!(up.trouble.is_empty(), "{:?}", up.trouble);
    let s = alice.summary().unwrap();
    assert!(s.bus_reachable && s.bus_unreachable_since.is_none());
    assert_eq!(s.queued_out, 0);

    // and owes it exactly once: a later tick with nothing due does nothing at all
    w.link.clock.set(T0 + 30 + CHECKIN_PERIOD_S);
    let up = alice.tick();
    assert_eq!(up, Default::default(), "an idle tick makes no bus call");
}

/// A4.6's client half: the check-in is signed, periodic, and journalled whatever the bus says —
/// and the bus says `not_implemented` until M5, which is still the bus answering.
#[test]
fn a_check_in_is_journalled_whatever_the_bus_answers() {
    let w = world("upkeep-checkin");
    let mut alice = signer(&w, "alice", 1);

    let status = alice.check_in().unwrap();
    assert_eq!(status, Status::Idle, "no tool call has arrived");
    let (ts, status, class) = alice.journal().last_checkin().unwrap().unwrap();
    assert_eq!((ts, status.as_str(), class.as_str()), (T0, "idle", "none"));
    assert_eq!(alice.summary().unwrap().last_checkin, Some((T0, "idle".into())));

    // the agent's own declaration is repeated, not overruled, and carries its task class
    alice.health_mut().declare(Status::Blocked, Some("qa"));
    alice.health_mut().saw_activity(T0 + 1);
    w.link.clock.set(T0 + 1);
    assert_eq!(alice.check_in().unwrap(), Status::Blocked);
    assert_eq!(alice.journal().last_checkin().unwrap().unwrap().2, "qa");

    // not due yet: this tick checks in on nothing. It does take the startup self-watch, because
    // nothing has confirmed this host's own chain yet — the first tick of a process always does
    // (§9.6), which is how a signer that was revoked while it was down finds out before it signs.
    let up = alice.tick();
    assert_eq!(up.checked_in, None);
    assert_eq!(up.self_watch, Some(SelfWatch::Ok));
    assert_eq!(alice.tick(), Default::default(), "and then nothing at all is due");

    w.link.clock.set(T0 + 1 + CHECKIN_PERIOD_S);
    assert_eq!(alice.tick().checked_in, Some(Status::Blocked));

    // and an unreachable bus does not lose the record: the local row is why it exists
    w.link.knob.set(Knob::Down);
    w.link.clock.set(T0 + 1 + 2 * CHECKIN_PERIOD_S);
    let up = alice.tick();
    assert_eq!(up.checked_in, Some(Status::Blocked));
    assert!(up.trouble.is_empty(), "an unreachable bus is not a failed check-in");
    assert_eq!(
        alice.journal().last_checkin().unwrap().unwrap().0,
        T0 + 1 + 2 * CHECKIN_PERIOD_S
    );
}

/// The §9.6 self-watch on a timer, and the staleness ladder under it: a verified cached key
/// stands for 24 h with the bus down, and then sealing refuses rather than guesses.
#[test]
fn a_cached_key_stands_for_a_day_and_then_sealing_refuses() {
    let w = world("upkeep-stale");
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"one", Default::default()).unwrap();

    // the refresh period moves `registry_checked_at` with nothing being sent
    w.link.clock.set(T0 + REFRESH_PERIOD_S);
    let up = alice.tick();
    assert_eq!(up.self_watch, Some(SelfWatch::Ok));
    assert_eq!(
        alice.summary().unwrap().registry_checked_at,
        Some(T0 + REFRESH_PERIOD_S)
    );

    // inside the day, with the bus down, the cached key still seals: that is the degraded case
    w.link.knob.set(Knob::Down);
    w.link.clock.set(T0 + REGISTRY_MAX_AGE_S - 1);
    assert_eq!(
        alice.send("bob", Kind::Fyi, b"two", Default::default()).unwrap().state,
        "queued"
    );
    assert!(!alice.summary().unwrap().registry_stale);

    // past it, nothing has confirmed bob's key for a day: nothing is sealed, the send is held
    w.link.clock.set(T0 + REFRESH_PERIOD_S + REGISTRY_MAX_AGE_S);
    let held = alice.send("bob", Kind::Fyi, b"three", Default::default()).unwrap();
    assert_eq!(held.state, "held");
    assert!(alice.summary().unwrap().registry_stale);

    // with the bus back the chain is refreshed and both go out
    w.link.knob.set(Knob::Live);
    assert_eq!(alice.flush().unwrap(), 2);
    assert!(alice.summary().unwrap().held.is_empty());
    assert!(!alice.summary().unwrap().registry_stale);
}

/// D36, client-api §7 "the two registry ages": a cached peer chain older than ten minutes is
/// refreshed **before** sealing while the bus is up. The 24-hour window is what a *failing*
/// refresh buys, and running it unconditionally — which is what the code did — would hide a
/// revoke for a day with the bus answering every request.
#[test]
fn a_peer_chain_older_than_the_refresh_period_is_refreshed_before_sealing() {
    let w = world("upkeep-refresh");
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"one", Default::default()).unwrap();

    // the operator revokes bob at the bus, which alice has no way to know yet
    admin_revoke(&w, "bob", "laptop lost", T0 + 1);

    // inside the ten minutes the cached key seals with no registry call: that is the window,
    // and it is bounded on purpose. The revoke is already at the bus, so alice seals and posts,
    // and it is the bus that refuses (protocol §7.4 step 7, F-254): `recipient_inactive`, not
    // the `unknown_rkid` a refreshed view would give before anything was sealed.
    w.link.clock.set(T0 + REGISTRY_FRESH_S - 1);
    let err = alice.send("bob", Kind::Fyi, b"two", Default::default()).unwrap_err();
    assert_eq!(err.code(), "recipient_inactive", "{err}");

    // past it, the send must ask first — so the revoke lands here, not 24 h from now
    w.link.clock.set(T0 + REGISTRY_FRESH_S);
    let err = alice.send("bob", Kind::Fyi, b"three", Default::default()).unwrap_err();
    assert_eq!(err.code(), "unknown_rkid", "{err}"); // bob has no unrevoked KEM key

    // and the refusal is not a staleness guess: with the view now holding a revoked bob and the
    // bus unreachable, there is no verified key left to fall back on. It says what happened, the
    // bus did not answer, not that a chain was bad (F-161)
    w.link.knob.set(Knob::Down);
    w.link.clock.set(T0 + REGISTRY_FRESH_S + 1);
    // no answer is not a refusal: the send is held, and the release meets the revoke
    let held = alice.send("bob", Kind::Fyi, b"four", Default::default()).unwrap();
    assert_eq!(held.state, "held");
    w.link.knob.set(Knob::Live);
    assert_eq!(alice.flush().unwrap(), 0);
    let s = alice.summary().unwrap();
    assert_eq!(s.held[0].dropped.as_deref(), Some("unknown_rkid"));
    // the ladder the other way — a *good* cached chain standing for 24 h with the bus down — is
    // `a_cached_key_stands_for_a_day_and_then_sealing_refuses` above.
}

/// §9.6: an admin op on **my own** subject stops me signing — and in the one case that matters
/// most the news arrives as the bus's refusal, not as a chain I can read (D29). The sidecar keeps
/// serving the journal: the agent's held work does not vanish because the operator revoked its
/// keys, but nothing new is signed until a human clears it (client-api §8 `stopped_signing`).
#[test]
fn an_admin_revoke_on_my_own_subject_stops_me_signing() {
    let w = world("upkeep-halt");
    let mut alice = signer(&w, "alice", 1);
    let before = alice.send("bob", Kind::Fyi, b"before", Default::default()).unwrap();
    assert_eq!(before.state, "acked_by_bus");
    assert!(alice.halted().is_none());

    // the operator revokes alice with both admin keys. Note what this does *not* do: the
    // self-watch cannot see it, because from here on the bus refuses alice every request —
    // the registry read included. The refusal is the event.
    admin_revoke(&w, "alice", "key compromise", T0 + 5);
    w.link.clock.set(T0 + 10);
    let up = alice.tick();
    // the check-in is the call that finds out — it is the first one due — and it is still
    // journalled, because what this host reports about itself is a local record (A4.6).
    assert_eq!(up.checked_in, Some(Status::Idle));
    assert_eq!(alice.journal().last_checkin().unwrap().unwrap().0, T0 + 10);
    // the self-watch never runs: the signer is already halted, and the chain that would carry
    // the §9.6 verdict is exactly what a revoked identity can no longer read
    assert_eq!(up.self_watch, None);

    // and the signer has stopped: it signs nothing new, naming the state rather than the
    // symptom, and the tick stays quiet instead of re-trying the self-watch forever
    let (code, detail) = alice.halted().expect("halted");
    assert_eq!(code, "stopped_signing");
    assert!(detail.contains("identity_revoked"), "{detail}");
    let err = alice.send("bob", Kind::Fyi, b"after", Default::default()).unwrap_err();
    assert_eq!(err.code(), "stopped_signing", "{err}");
    let s = alice.summary().unwrap();
    assert_eq!(s.halted.as_ref().map(|(c, _)| c.as_str()), Some("stopped_signing"));

    // the journal still answers, which is the whole point of halting rather than dying: the
    // bus is reachable (it answered, with an error), and `summary` still reports the record
    assert!(s.bus_reachable);
    assert!(alice.inbox(Default::default()).is_ok());

    // a restart does not clear it: the halt is kept in the journal (Q5-01c), and the new
    // process's first ask is refused the same way (only the operator clears a halt). The old
    // process goes first: a journal has one writer at a time.
    drop(alice);
    let mut again = signer(&w, "alice", 1);
    assert_eq!(
        again.halted().map(|(c, _)| c),
        Some("stopped_signing"),
        "kept across a restart"
    );
    w.link.clock.set(T0 + 20);
    again.tick();
    assert_eq!(again.halted().map(|(c, _)| c), Some("stopped_signing"));
    assert_eq!(
        again
            .send("bob", Kind::Fyi, b"after the restart", Default::default())
            .unwrap_err()
            .code(),
        "stopped_signing"
    );
}

/// §9.6 (Q5-01c): a halt survives a restart. A new process on the same journal starts
/// halted, so `recover` posts none of the rows signed before the halt even though the bus would
/// take them; only the operator's clear lets them go. A stored code this build does not know
/// still halts.
#[test]
fn a_halt_is_kept_across_a_restart_until_the_operator_clears_it() {
    let w = world("upkeep-halt-restart");
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"warm", Default::default()).unwrap();
    w.link.knob.set(Knob::Down);
    w.link.clock.set(T0 + 10);
    let queued = alice
        .send("bob", Kind::Fyi, b"signed before the halt", Default::default())
        .unwrap();
    assert_eq!(queued.state, "queued");
    w.link.knob.set(Knob::ForceSend("identity_revoked"));
    w.link.clock.set(T0 + 20);
    assert!(alice.send("bob", Kind::Fyi, b"refused", Default::default()).is_err());
    assert_eq!(alice.halted().map(|(c, _)| c), Some("stopped_signing"));
    drop(alice);

    // the restart: the bus takes anything now, and the new process must still not offer it
    w.link.knob.set(Knob::Live);
    w.link.clock.set(T0 + 30);
    let mut again = signer(&w, "alice", 1);
    let (code, detail) = again.halted().expect("halted after the restart");
    assert_eq!(code, "stopped_signing");
    assert!(detail.contains("identity_revoked"), "{detail}");
    let rec = again.recover().unwrap();
    assert_eq!(rec.flushed, 0, "no pre-signed row goes out");
    assert_eq!(again.summary().unwrap().queued_out, 1, "the row stays queued");

    // the operator's clear: the halt is gone here and in the journal, and the row goes out
    again.clear_halt().unwrap();
    assert!(again.halted().is_none());
    assert_eq!(again.recover().unwrap().flushed, 1);
    drop(again);
    assert!(signer(&w, "alice", 1).halted().is_none(), "the clear is durable");

    // a damaged stored halt fails closed under its own code
    let mut j = Journal::open(&w.dir.join("alice.sqlite")).unwrap();
    j.set_meta("halted", b"no_such_code\nwhatever").unwrap();
    drop(j);
    let damaged = signer(&w, "alice", 1);
    assert_eq!(damaged.halted().map(|(c, _)| c), Some("halt_unreadable"));
}

/// §9.6, F-238: an admin `suspend` pauses me, and it is not sticky. The bus refuses a suspended
/// identity every request, the registry read included, so the refusal is what pauses the signer;
/// the self-watch keeps asking, and the first read after an admin `reactivate` resumes signing
/// with no restart and no operator step. A pause never becomes a halt.
#[test]
fn an_admin_suspend_pauses_me_and_a_reactivate_resumes_me() {
    use plasma_core_proto::registry::Body;
    let w = world("upkeep-pause");
    let mut alice = signer(&w, "alice", 1);
    assert_eq!(
        alice
            .send("bob", Kind::Fyi, b"before", Default::default())
            .unwrap()
            .state,
        "acked_by_bus"
    );
    let ops = || {
        vec![
            (
                Body::Suspend {
                    reason: "host suspect".into(),
                },
                T0 + 5,
            ),
            (
                Body::Reactivate {
                    reason: "host cleared".into(),
                },
                T0 + 5 + REFRESH_PERIOD_S,
            ),
        ]
    };
    admin_ops(&w, "alice", ops()[..1].to_vec(), 0);
    w.link.clock.set(T0 + 10);
    alice.tick();
    assert!(alice.paused(), "the bus's identity_suspended pauses the signer");
    let s = alice.summary().unwrap();
    assert!(s.paused && s.halted.is_none(), "summary reports the pause, not a halt");
    assert!(alice.halted().is_none(), "a suspend is not a halt");
    let err = alice
        .send("bob", Kind::Fyi, b"while suspended", Default::default())
        .unwrap_err();
    assert_eq!(err.code(), "identity_suspended", "{err}");

    // the self-watch still runs while paused; it is refused and the pause holds
    w.link.clock.set(T0 + 10 + REFRESH_PERIOD_S);
    alice.tick();
    assert!(alice.paused() && alice.halted().is_none());
    assert!(alice.summary().unwrap().paused, "the pause holds in summary too");

    // the admin reactivates: the next self-watch reads the chain and resumes signing
    admin_ops(&w, "alice", ops(), 1);
    w.link.clock.set(T0 + 10 + 2 * REFRESH_PERIOD_S);
    let up = alice.tick();
    assert_eq!(up.self_watch, Some(SelfWatch::Ok), "{:?}", up.trouble);
    assert!(!alice.paused() && alice.halted().is_none());
    assert!(!alice.summary().unwrap().paused, "the reactivate clears it in summary");
    assert_eq!(
        alice
            .send("bob", Kind::Fyi, b"after", Default::default())
            .unwrap()
            .state,
        "acked_by_bus"
    );
}

/// §9.6 (Q4-02): a halted signer posts **nothing**, including bytes it signed before the
/// halt. Here the bus still accepts alice: the halt comes from one refusal, so only the signer's
/// own gate stands between the queued row and the bus. flush and recover refuse, the tick does
/// not flush, and the row stays queued (never dropped), its flush still owed.
#[test]
fn a_halted_signer_posts_nothing_not_even_its_queued_rows() {
    let w = world("upkeep-halt-queued");
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"warm", Default::default()).unwrap();
    // an item alice holds and has not finished: its ack is a signed request too
    let mut bob = signer(&w, "bob", 2);
    let held = bob.send("alice", Kind::Fyi, b"for alice", Default::default()).unwrap();
    assert_eq!(alice.pickup(8, 0).unwrap().items.len(), 1);

    // a row signed while the bus is down: pending, owed a flush when the bus comes back
    w.link.knob.set(Knob::Down);
    w.link.clock.set(T0 + 10);
    let queued = alice
        .send("bob", Kind::Fyi, b"signed before the halt", Default::default())
        .unwrap();
    assert_eq!(queued.state, "queued");
    assert_eq!(alice.summary().unwrap().queued_out, 1);

    // the bus is back, and one refusal of alice's own request halts her (§9.6)
    w.link.knob.set(Knob::ForceSend("identity_revoked"));
    w.link.clock.set(T0 + 20);
    assert!(
        alice
            .send("bob", Kind::Fyi, b"the refused one", Default::default())
            .is_err()
    );
    assert_eq!(alice.halted().map(|(c, _)| c), Some("stopped_signing"));

    // from here the bus would take anything; the signer must not offer it
    w.link.knob.set(Knob::Live);
    w.link.clock.set(T0 + 30);
    assert_eq!(alice.flush().unwrap_err().code(), "stopped_signing");
    // recover runs its local part and posts nothing (§9.6)
    let rec = alice.recover().unwrap();
    assert_eq!(rec.flushed, 0);
    assert!(rec.refused.is_empty());
    // no other op is signed: pickup, registry_get (the self-watch), txn_state
    assert_eq!(alice.pickup(8, 0).unwrap_err().code(), "stopped_signing");
    assert_eq!(alice.watch_self().unwrap_err().code(), "stopped_signing");
    assert_eq!(alice.resync(&queued.txn).unwrap_err().code(), "stopped_signing");
    // defer needs a nack it cannot sign, so it refuses before it marks the item
    let before = alice.journal().inbox_state("inbox", &held.msg_id).unwrap();
    assert_eq!(
        alice.defer(held.msg_id, "later", None).unwrap_err().code(),
        "stopped_signing"
    );
    assert_eq!(
        alice.journal().inbox_state("inbox", &held.msg_id).unwrap(),
        before,
        "nothing marked"
    );
    // done is recorded, and its ack stays owed rather than going out
    alice.done(held.msg_id).unwrap();
    assert_eq!(
        alice.journal().pending_acks().unwrap().len(),
        1,
        "the ack is owed, not sent"
    );
    // the one exception: checkin, as blocked
    assert_eq!(alice.check_in().unwrap(), Status::Blocked);
    assert_eq!(
        alice.journal().last_checkin().unwrap().map(|c| c.1),
        Some("blocked".to_string())
    );
    let up = alice.tick();
    assert_eq!(up.flushed, 0, "{:?}", up.trouble);
    assert_eq!(up.acks_settled, 0, "{:?}", up.trouble);
    assert_eq!(alice.summary().unwrap().queued_out, 1, "the row stays queued");
    assert_eq!(
        alice.journal().pending_acks().unwrap().len(),
        1,
        "and the ack stays owed"
    );

    // and bob never sees it: only the warm-up arrived
    let got = bob.pickup(8, 0).unwrap();
    let bodies: Vec<Vec<u8>> = got.items.iter().map(|i| i.body.as_data().bytes.clone()).collect();
    assert_eq!(bodies, vec![b"warm".to_vec()], "posted while halted");
}

/// Q5 port: a poll that fails clears the bus's counts. They are then absent, never last-known.
#[test]
fn a_failed_inbox_poll_clears_the_bus_counts() {
    let w = world("upkeep-poll-fail");
    let mut alice = signer(&w, "alice", 1);
    assert!(alice.tick().inbox_polled);
    assert!(alice.summary().unwrap().on_bus.is_some());

    w.link.knob.set(Knob::Down);
    w.link.clock.set(T0 + INBOX_POLL_PERIOD_S);
    let up = alice.tick();
    assert!(!up.inbox_polled);
    assert!(alice.summary().unwrap().on_bus.is_none(), "absent, not last-known");

    // a direct poll the same: an answer fills the cache, a failure empties it
    w.link.knob.set(Knob::Live);
    alice.poll_inbox().unwrap();
    assert!(alice.summary().unwrap().on_bus.is_some());
    w.link.knob.set(Knob::Down);
    assert!(alice.poll_inbox().is_err());
    assert!(alice.summary().unwrap().on_bus.is_none());
}

/// Q5 port: a halted signer does not poll. The poll is a signed request, and a halt signs nothing.
#[test]
fn a_halted_signer_does_not_poll_the_inbox() {
    let w = world("upkeep-halt-poll");
    let mut alice = signer(&w, "alice", 1);
    admin_revoke(&w, "alice", "key compromise", T0 + 5);
    w.link.clock.set(T0 + 10);
    let up = alice.tick();
    assert_eq!(alice.halted().map(|(c, _)| c), Some("stopped_signing"));
    assert!(!up.inbox_polled);
    assert!(
        !up.trouble.iter().any(|t| t.starts_with("inbox_summary")),
        "{:?}",
        up.trouble
    );

    w.link.clock.set(T0 + 10 + INBOX_POLL_PERIOD_S);
    let up = alice.tick();
    assert!(!up.inbox_polled);
    assert!(
        !up.trouble.iter().any(|t| t.starts_with("inbox_summary")),
        "{:?}",
        up.trouble
    );
    let e = alice.poll_inbox().unwrap_err();
    assert!(e.to_string().contains("stopped_signing"), "{e}");
}

/// Q5 port: a drained pickup clears the cached counts, because its own claim has just moved
/// them; the next poll fills them again.
#[test]
fn a_drained_pickup_clears_the_bus_counts() {
    let w = world("upkeep-drain");
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"one", Default::default()).unwrap();
    let mut bob = signer(&w, "bob", 2);
    bob.poll_inbox().unwrap();
    let ob = bob.summary().unwrap().on_bus.unwrap();
    assert_eq!((ob.deliverable, ob.in_flight), (1, 0), "{ob:?}");

    let p = bob.pickup(8, 0).unwrap();
    assert_eq!(p.items.len(), 1);
    assert!(!p.more);
    assert!(
        bob.summary().unwrap().on_bus.is_none(),
        "the in-flight count it held is wrong now"
    );

    bob.poll_inbox().unwrap();
    let ob = bob.summary().unwrap().on_bus.unwrap();
    assert_eq!((ob.deliverable, ob.in_flight), (0, 1), "{ob:?}");
}

/// A send whose recipient-key read fails at the transport seals nothing. It must not report
/// `queued` or `bus_unreachable`, which say signed bytes are in the outbox: it is held.
#[test]
fn a_send_whose_key_read_fails_at_the_transport_is_held_not_queued() {
    let w = world("upkeep-kem-down");
    let mut alice = signer(&w, "alice", 1);
    // no cached key for bob, and the bus is down
    w.link.knob.set(Knob::Down);
    let r = alice.send("bob", Kind::Fyi, b"kept", Default::default()).unwrap();
    assert_eq!(r.state, "held");
    let s = alice.summary().unwrap();
    assert_eq!((s.queued_out, s.held.len()), (0, 1), "nothing signed, one held");
}

/// A-253: an idle host says so, and repeats it every IDLE_REFRESH_PERIOD_S (under the bus's 1800 s
/// silent bound), not every check-in period.
#[test]
fn an_idle_status_is_resent_every_idle_period_not_every_checkin() {
    use plasma_core_client::health::IDLE_REFRESH_PERIOD_S;
    let w = world("upkeep-status-idle");
    let mut alice = signer(&w, "alice", 1);
    assert_eq!(alice.tick().checked_in, Some(Status::Idle));
    assert_eq!(w.link.status_sets.get(), 1, "the first row goes out");
    for i in 1..=5 {
        w.link.clock.set(T0 + i * CHECKIN_PERIOD_S);
        alice.tick();
    }
    assert_eq!(w.link.status_sets.get(), 1, "idle is not repeated every check-in");
    w.link.clock.set(T0 + IDLE_REFRESH_PERIOD_S - CHECKIN_PERIOD_S);
    alice.tick();
    assert_eq!(w.link.status_sets.get(), 1, "not yet");
    w.link.clock.set(T0 + IDLE_REFRESH_PERIOD_S);
    alice.tick();
    assert_eq!(w.link.status_sets.get(), 2, "re-sent at the idle period");
    const { assert!(IDLE_REFRESH_PERIOD_S < 1800, "under the bus's silent bound") };
}

/// A-253 (ravens 18211113 finding 1): a set that hit a down link is not marked sent, so the next
/// check-in sends it again rather than waiting out a refresh period.
#[test]
fn a_status_set_lost_to_a_down_link_is_sent_again_at_the_next_checkin() {
    let w = world("upkeep-status-down");
    let mut alice = signer(&w, "alice", 1);
    w.link.knob.set(Knob::Down);
    assert!(alice.task_seen(&[7u8; 16]).is_err(), "the link is down");
    let after_fail = w.link.status_sets.get();
    w.link.knob.set(Knob::Live);
    w.link.clock.set(T0 + CHECKIN_PERIOD_S);
    alice.tick();
    assert_eq!(w.link.status_sets.get(), after_fail + 1, "the lost set goes out again");
}

/// A-253: a pickup that returned work sets `working` on its txn at once; the refresh runs every
/// REFRESH_PERIOD_S only while a task event is under 15 min old, then one `idle` and no more.
#[test]
fn working_refreshes_only_while_a_task_event_is_recent() {
    use plasma_core_client::health::TASK_EVENT_WINDOW_S;
    let w = world("upkeep-status-working");
    let mut alice = signer(&w, "alice", 1);
    alice.task_seen(&[7u8; 16]).unwrap();
    assert_eq!(w.link.status_sets.get(), 1, "working is set on the pickup itself");
    // under the refresh period: nothing is sent
    w.link.clock.set(T0 + CHECKIN_PERIOD_S);
    alice.tick();
    assert_eq!(w.link.status_sets.get(), 1);
    // at the refresh period and still inside the window: one refresh
    w.link.clock.set(T0 + REFRESH_PERIOD_S);
    alice.tick();
    assert_eq!(w.link.status_sets.get(), 2, "refresh while the task event is recent");
    // past the window: one idle row; it is re-sent only at the idle period, and never as working
    use plasma_core_client::health::IDLE_REFRESH_PERIOD_S;
    let idle_at = T0 + TASK_EVENT_WINDOW_S + 1;
    w.link.clock.set(idle_at);
    alice.tick();
    assert_eq!(w.link.status_sets.get(), 3, "one idle after the window");
    w.link.clock.set(idle_at + REFRESH_PERIOD_S);
    alice.tick();
    assert_eq!(w.link.status_sets.get(), 3, "idle is not re-sent at the working period");
    w.link.clock.set(idle_at + IDLE_REFRESH_PERIOD_S);
    alice.tick();
    assert_eq!(w.link.status_sets.get(), 4, "idle re-sent at the idle period");
}

/// A-253: a lost sequence counter. The next number restarts at 1, and the bus keeps the higher
/// stored row, so the set is refused `conflict`; the signer does not loop on it: the next send
/// is a period away, and the counter is restored by the operator.
#[test]
fn a_lost_status_counter_is_refused_and_does_not_retry_hot() {
    use plasma_core_client::signer::STATUS_SEQ_KEY;
    let w = world("upkeep-status-lost-seq");
    let mut alice = signer(&w, "alice", 1);
    alice.task_seen(&[7u8; 16]).unwrap(); // seq 1
    alice.set_status(Status::Idle, "").unwrap(); // seq 2
    alice.journal_mut().set_meta(STATUS_SEQ_KEY, b"0").unwrap(); // the counter is lost
    let before = w.link.status_sets.get();
    assert!(
        alice.task_seen(&[8u8; 16]).is_err(),
        "seq 1 is not above the stored row: conflict"
    );
    assert_eq!(w.link.status_sets.get(), before + 1, "one attempt, not a loop");
}

/// A-253 (excluded-agent-2 900f5b7a, Hand 52fcc01e434c): an explicit blocked or idle holds across check-ins
/// until the next explicit set or task event; it is not overwritten by the derived row.
#[test]
fn an_explicit_status_holds_until_the_next_set_or_task_event() {
    let w = world("upkeep-status-explicit");
    let mut alice = signer(&w, "alice", 1);
    alice.task_seen(&[7u8; 16]).unwrap();
    alice.set_status(Status::Blocked, "quota").unwrap();
    let sent = w.link.status_sets.get();
    for i in 1..=3 {
        w.link.clock.set(T0 + i * CHECKIN_PERIOD_S);
        alice.tick();
    }
    let now = T0 + 3 * CHECKIN_PERIOD_S;
    assert_eq!(
        alice.health_mut().wire_status(now, false),
        (Status::Blocked, "quota".to_string()),
        "blocked is held while the task event is still recent"
    );
    assert_eq!(w.link.status_sets.get(), sent, "nothing new to say yet");
    // an explicit idle holds too, even with a recent task event
    alice.set_status(Status::Idle, "").unwrap();
    w.link.clock.set(now + CHECKIN_PERIOD_S);
    alice.tick();
    assert_eq!(
        alice.health_mut().wire_status(now + CHECKIN_PERIOD_S, false),
        (Status::Idle, String::new())
    );
    // a task event hands the row back
    alice.task_seen(&[8u8; 16]).unwrap();
    assert_eq!(
        alice.health_mut().wire_status(now + CHECKIN_PERIOD_S, false).0,
        Status::Working
    );
}

/// A bus that answers "my store is busy" is reachable, so no outage ends and no edge owes a
/// flush. The row it leaves in the outbox goes out by the tick all the same: the same bytes, so
/// the same message id, and one delivery.
#[test]
fn a_send_kept_on_a_busy_store_goes_out_by_itself_once() {
    let w = world("upkeep-busy-store");
    let mut alice = signer(&w, "alice", 1);
    let mut bob = signer(&w, "bob", 2);

    w.link.knob.set(Knob::ForceSend("store_unavailable"));
    let queued = alice.send("bob", Kind::Fyi, b"kept", Default::default()).unwrap();
    assert_eq!(queued.state, "queued");
    let s = alice.summary().unwrap();
    assert!(s.bus_reachable, "a busy store is an answer, not an outage");
    assert_eq!(s.queued_out, 1);

    // still busy: the row stays, and the ticks after it do not hammer the bus
    let sends = w.link.sends.get();
    for t in (5..=25).step_by(5) {
        w.link.clock.set(T0 + t);
        assert_eq!(alice.tick().flushed, 0);
    }
    let tries = w.link.sends.get() - sends;
    assert!((1..=3).contains(&tries), "{tries} tries in 25 s");
    assert_eq!(alice.summary().unwrap().queued_out, 1);

    // the store is free again, well inside the window in which the bytes are still good
    w.link.knob.set(Knob::Live);
    w.link.clock.set(T0 + 40);
    let up = alice.tick();
    assert_eq!(up.flushed, 1, "{:?}", up.trouble);
    assert_eq!(alice.summary().unwrap().queued_out, 0);

    let got = bob.pickup(8, 0).unwrap();
    let ids: Vec<Vec<u8>> = got.items.iter().map(|i| i.msg_id.clone()).collect();
    assert_eq!(
        ids,
        vec![queued.msg_id.to_vec()],
        "one delivery, under the id the sender was given"
    );

    // and nothing more is posted once the outbox is empty
    let sends = w.link.sends.get();
    w.link.clock.set(T0 + 60);
    assert_eq!(alice.tick().flushed, 0);
    assert_eq!(w.link.sends.get(), sends);
}

/// The bus took the step and its answer was lost on the way (a proxy's page). The row is still
/// `pending`, so the tick posts it again; the bus knows the bytes and the peer gets one message.
#[test]
fn a_resend_of_a_send_the_bus_already_has_is_not_a_second_delivery() {
    let w = world("upkeep-lost-answer");
    let mut alice = signer(&w, "alice", 1);
    let mut bob = signer(&w, "bob", 2);

    w.link.knob.set(Knob::GarbageSend);
    let queued = alice.send("bob", Kind::Fyi, b"once", Default::default()).unwrap();
    assert_eq!(queued.state, "queued");

    w.link.knob.set(Knob::Live);
    w.link.clock.set(T0 + 20);
    let up = alice.tick();
    assert_eq!(up.flushed, 1, "{:?}", up.trouble);
    assert_eq!(alice.summary().unwrap().queued_out, 0);

    let got = bob.pickup(8, 0).unwrap();
    let ids: Vec<Vec<u8>> = got.items.iter().map(|i| i.msg_id.clone()).collect();
    assert_eq!(ids, vec![queued.msg_id.to_vec()]);
    assert!(bob.pickup(8, 0).unwrap().items.is_empty(), "no second copy behind it");
}

/// A suspended signer's kept row waits. Posting it would be refused `identity_suspended`, which
/// fails the row for good; it goes out after the reactivate instead.
#[test]
fn a_kept_send_waits_out_a_suspend() {
    use plasma_core_proto::registry::Body;
    let w = world("upkeep-busy-suspend");
    let mut alice = signer(&w, "alice", 1);
    let mut bob = signer(&w, "bob", 2);
    let ops = || {
        vec![
            (
                Body::Suspend {
                    reason: "host suspect".into(),
                },
                T0 + 5,
            ),
            (
                Body::Reactivate {
                    reason: "host cleared".into(),
                },
                T0 + 5 + REFRESH_PERIOD_S,
            ),
        ]
    };
    w.link.knob.set(Knob::ForceSend("store_unavailable"));
    let queued = alice.send("bob", Kind::Fyi, b"kept", Default::default()).unwrap();
    assert_eq!(queued.state, "queued");
    w.link.knob.set(Knob::Live);

    admin_ops(&w, "alice", ops()[..1].to_vec(), 0);
    let sends = w.link.sends.get();
    for t in [10, 30, 50] {
        w.link.clock.set(T0 + t);
        alice.tick();
        assert!(alice.paused());
    }
    assert_eq!(w.link.sends.get(), sends, "nothing is posted while suspended");
    assert_eq!(
        alice.summary().unwrap().queued_out,
        1,
        "and the row is kept, not failed"
    );

    admin_ops(&w, "alice", ops(), 1);
    let back = T0 + 10 + 2 * REFRESH_PERIOD_S;
    w.link.clock.set(back);
    alice.tick();
    assert!(!alice.paused());
    w.link.clock.set(back + 20);
    let up = alice.tick();
    assert_eq!(up.flushed, 1, "{:?}", up.trouble);
    assert_eq!(alice.summary().unwrap().queued_out, 0);
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);
}
