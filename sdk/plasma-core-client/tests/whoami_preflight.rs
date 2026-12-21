// SPDX-License-Identifier: AGPL-3.0-only

//! a139 T3-d2b1, §S14 step 2: the `whoami` check ([`Signer::preflight_whoami`]) a self-update's
//! `selfcheck` child runs on `send_on` beside the live writer. It refetches the own chain and
//! verifies it to the pinned root (a halt kept in the journal, a stop or a suspend fails), and a
//! fresh nonce signed by this signer's key must verify against the chain's current signing key
//! (a key rotated after the signer was provisioned fails closed). It writes nothing: it runs
//! over the read-only inspector, and neither the journal files nor the bus ledger change.
//!
//! An honest bus refuses a revoked, suspended or rotated-away signer's read itself, so each of
//! those cases runs twice: against the bus (its refusal), and against a bus that answers anyway ([`Answering`]), where the check's own half must catch
//! it from the chain.

mod rig;

use plasma_core_client::bus::{self, BusLink, Identity};
use plasma_core_client::journal::Journal;
use plasma_core_client::registry_view;
use plasma_core_client::signer::Signer;
use plasma_core_core::testkit;
use plasma_core_proto::Kind;
use plasma_core_proto::registry::{self, Body, Entry, KeyState, RegOp, SubjectState};
use plasma_core_proto::request::Args;
use plasma_core_proto::validate::{IdentityStatus, KeyKind};
use plasma_core_store::{RegistryStore, block_on};
use rig::*;
use std::path::Path;

/// A bus that answers alice's `registry_get` whatever her state: it asks the real bus as bob
/// (active, so served) and hands alice that reply. A stand-in for a bus that should have refused.
struct Answering(InProc);

impl BusLink for Answering {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
        if op != "registry_get" {
            return self.0.call(op, request);
        }
        as_bob(&mut self.0)
    }
}

/// Bob's `registry_get` of alice's chain: the raw reply.
fn as_bob(link: &mut InProc) -> Result<Vec<u8>, bus::Error> {
    let bob = Identity::new("bob", testkit::ident("bob", 2).sk);
    let args = Args::RegistryGet {
        subject: "alice".into(),
    };
    let asked = bus::sign_request(&bob, BUS, args, link.clock.get()).unwrap();
    link.call("registry_get", &asked)
}

/// The rig puts an admin entry straight into the registry store, which the bus reads as a write
/// whose ledger append was lost and repairs at its next request. Have that request be bob's, so
/// the repair is not counted against the check.
fn heal(w: &World) {
    as_bob(&mut w.link.clone()).unwrap();
}

/// A signer over the read-only inspector of alice's journal, as `selfcheck` opens it.
fn inspector<L: BusLink>(w: &World, link: L) -> Signer<L> {
    let keys = keys_for(&w.dir, "alice", 1);
    let journal = Journal::open_inspect(&w.dir.join("alice.sqlite")).unwrap();
    let mut s = Signer::new(link, keys, "alice", w.pins.clone(), journal).unwrap();
    let clock = w.link.clock.clone();
    s.set_clock(Box::new(move || clock.get()));
    s
}

/// The journal files of alice (name and a hash of the bytes; the -shm read mark moves by
/// design).
fn journal_files(dir: &Path) -> Vec<(String, Option<u64>)> {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let hash = |b: Vec<u8>| {
        let mut h = DefaultHasher::new();
        b.hash(&mut h);
        h.finish()
    };
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("alice.sqlite"))
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let bytes = (!name.ends_with("-shm")).then(|| hash(std::fs::read(&p).unwrap()));
            (name, bytes)
        })
        .collect();
    v.sort();
    v
}

/// Alice's preflight over the inspector, against the bus or [`Answering`], checked to write
/// nothing; its verdict.
///
/// The bus ledger is exactly as it was, pass or refusal. A journal file the inspector adds is
/// only ever an empty -wal or an -shm where none was (a cold journal: SQLite's read-only WAL
/// open); every file that was there is unchanged.
fn preflight(w: &World, answering: bool) -> Result<(), plasma_core_client::signer::Error> {
    let (files, len) = (journal_files(&w.dir), ledger_len(w));
    let r = if answering {
        inspector(w, Answering(w.link.clone())).preflight_whoami()
    } else {
        inspector(w, w.link.clone()).preflight_whoami()
    };
    assert_eq!(ledger_len(w), len, "the bus ledger: {r:?}");
    let after = journal_files(&w.dir);
    for f in &files {
        assert!(after.contains(f), "{} changed or went", f.0);
    }
    for (name, _) in after.iter().filter(|f| !files.contains(f)) {
        let p = w.dir.join(name);
        assert!(
            (name.ends_with("-wal") || name.ends_with("-shm"))
                && !files.iter().any(|f| f.0 == *name)
                && (name.ends_with("-shm") || std::fs::metadata(&p).unwrap().len() == 0),
            "the whoami check wrote {name}"
        );
    }
    r
}

/// The writer `alice` has sent once (so her journal holds the chains), then stopped.
fn warm(w: &World) {
    let mut alice = signer(w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"warm", Default::default()).unwrap();
}

#[test]
fn a_good_signer_passes_and_writes_nothing() {
    for answering in [false, true] {
        let w = world(&format!("whoami-good-{answering}"));
        warm(&w);
        preflight(&w, answering).unwrap();
    }
}

/// No chain held yet: the `admins` chain is fetched first, in memory only.
#[test]
fn a_fresh_journal_passes_and_writes_nothing() {
    let w = world("whoami-fresh");
    drop(Journal::open(&w.dir.join("alice.sqlite")).unwrap());
    preflight(&w, false).unwrap();
}

/// Beside a live writer that has not stopped: the inspector reads, the writer carries on.
#[test]
fn beside_the_live_writer_it_passes() {
    let w = world("whoami-live");
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"one", Default::default()).unwrap();
    inspector(&w, w.link.clone()).preflight_whoami().unwrap();
    let sent = alice.send("bob", Kind::Fyi, b"two", Default::default()).unwrap();
    assert_eq!(sent.state, "acked_by_bus");
}

fn revoked(tag: &str) -> World {
    let w = world(tag);
    warm(&w);
    admin_revoke(&w, "alice", "key lost", T0 + 5);
    w.link.clock.set(T0 + 10);
    heal(&w);
    w
}

#[test]
fn an_admin_revoke_on_my_subject_fails_and_halts_nothing() {
    let e = preflight(&revoked("whoami-revoked-bus"), false).unwrap_err();
    assert_eq!(e.code(), "identity_revoked", "{e}");
    let w = revoked("whoami-revoked-answering");
    let e = preflight(&w, true).unwrap_err();
    assert_eq!(e.code(), "stopped_signing", "{e}");
    assert!(
        signer(&w, "alice", 1).halted().is_none(),
        "the whoami check kept a halt"
    );
}

#[test]
fn a_halt_kept_in_the_journal_fails_before_anything_is_sent() {
    let w = revoked("whoami-halted");
    {
        let mut alice = signer(&w, "alice", 1);
        let _ = alice.watch_self();
        assert!(alice.halted().is_some());
    }
    // refused before any request: the link panics if it is called at all
    let e = inspector(&w, Unreachable).preflight_whoami().unwrap_err();
    assert_eq!(e.code(), "stopped_signing", "{e}");
}

/// A link the check must never reach.
struct Unreachable;

impl BusLink for Unreachable {
    fn call(&mut self, op: &str, _: &[u8]) -> Result<Vec<u8>, bus::Error> {
        panic!("a halted signer sent {op}");
    }
}

fn suspended(tag: &str) -> World {
    let w = world(tag);
    warm(&w);
    let suspend = Body::Suspend {
        reason: "host suspect".into(),
    };
    admin_ops(&w, "alice", vec![(suspend, T0 + 5)], 0);
    w.link.clock.set(T0 + 10);
    heal(&w);
    w
}

#[test]
fn an_admin_suspend_on_my_subject_fails() {
    let e = preflight(&suspended("whoami-suspended-bus"), false).unwrap_err();
    assert_eq!(e.code(), "identity_suspended", "{e}");
    let w = suspended("whoami-suspended-answering");
    let e = preflight(&w, true).unwrap_err();
    assert_eq!(e.code(), "identity_suspended", "{e}");
    assert!(signer(&w, "alice", 1).halted().is_none());
}

/// Alice's chain with a cosigned `rotate_sig` to a second key, after the successor's signer was
/// provisioned with her first.
fn rotated(tag: &str) -> World {
    let w = world(tag);
    warm(&w);
    let adm = testkit::admins(BUS, T0 - 86_400);
    let alice = testkit::ident("alice", 1);
    let alice2 = testkit::ident("alice", 11);
    let enrol = testkit::enrol_entry(BUS, &adm, &alice, T0 - 3600);
    let pop = registry::make_pop(
        &alice2.sk,
        "alice",
        &alice2.kid,
        &registry::kid_of(&alice.kem_cose),
        T0 + 5,
        BUS,
    )
    .unwrap();
    let e = Entry {
        op: RegOp::RotateSig,
        subject: "alice".into(),
        body: Body::RotateSig {
            new_key: alice2.sig_cose.clone(),
            pop,
        },
        prev: Some(registry::entry_hash(&enrol)),
        ts: T0 + 5,
        by: vec!["alice".into(), "admin0".into(), "admin1".into()],
    };
    let rot = registry::sign_entry(
        &e,
        BUS,
        &[
            (&alice.sk, alice.kid),
            (&adm.a0.sk, adm.a0.kid),
            (&adm.a1.sk, adm.a1.kid),
        ],
    )
    .unwrap();
    block_on(w.link.bus.borrow_mut().registry.append_entry(
        "alice",
        registry::entry_hash(&rot),
        rot,
        Some(registry::entry_hash(&enrol)),
    ))
    .unwrap();
    w.link.clock.set(T0 + 10);
    heal(&w);
    w
}

/// The bus refuses the retired key's read; a bus that answers hands back a chain whose current
/// key is not this signer's, and the nonce half fails closed.
#[test]
fn a_key_rotated_after_the_signer_was_provisioned_fails_closed() {
    let e = preflight(&rotated("whoami-rotated-bus"), false).unwrap_err();
    assert_eq!(e.code(), "key_retired", "{e}");
    let e = preflight(&rotated("whoami-rotated-answering"), true).unwrap_err();
    assert_eq!(e.code(), "whoami_failed", "{e}");
    assert!(e.to_string().contains("not the chain's current one"), "{e}");
}

/// The nonce half on its own, over a chain state whose signing key rotated: the old key fails,
/// the new one passes. (Over the bus, the bus may refuse the old key's read first.)
#[test]
fn the_nonce_must_verify_against_the_current_signing_key() {
    let old = testkit::ident("alice", 1);
    let new = testkit::ident("alice", 11);
    let key = |id: &testkit::Id, from: i64, retired: Option<i64>| KeyState {
        kid: id.kid,
        kind: KeyKind::Sig,
        public: id.sk.verifying_key().to_bytes().to_vec(),
        valid_from: from,
        retired_at: retired,
        revoked_at: None,
    };
    let state = |keys| SubjectState {
        id: "alice".into(),
        status: IdentityStatus::Active,
        keys,
        approval: None,
        last_hash: None,
        last_ts: T0,
    };
    let me = Identity::new("alice", old.sk.clone());
    registry_view::signs_as_current(&state(vec![key(&old, T0 - 3600, None)]), &me).unwrap();
    let rotated = state(vec![key(&old, T0 - 3600, Some(T0)), key(&new, T0, None)]);
    let e = registry_view::signs_as_current(&rotated, &me).unwrap_err();
    assert!(e.contains("not the chain's current one"), "{e}");
    registry_view::signs_as_current(&rotated, &Identity::new("alice", new.sk.clone())).unwrap();
    let e = registry_view::signs_as_current(&state(vec![]), &me).unwrap_err();
    assert!(e.contains("no current signing key"), "{e}");
}
