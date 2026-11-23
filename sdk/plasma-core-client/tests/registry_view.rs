// SPDX-License-Identifier: AGPL-3.0-only

//! The client's registry view against an in-process bus (design D19, acceptance A4.1c): chains
//! verify from the pinned bootstrap, entries are provisional until a witnessed checkpoint covers
//! them, a proof's leaf must be this entry's registry record, a shorter answer is
//! `registry_regressed`, and the view reloads from the journal.

use ciborium::Value;
use ed25519_dalek::SigningKey;
use plasma_core_client::bus::{self, BusLink, Identity};
use plasma_core_client::journal::Journal;
use plasma_core_client::registry_view::{self, ClientView, Pins, SelfWatch, ViewError};
use plasma_core_core::testkit::{self, TestBus};
use plasma_core_proto::checkpoint::{self, Checkpoint, Known};
use plasma_core_proto::registry;
use plasma_core_proto::request::Args;
use plasma_core_store::{LedgerStore, RegistryStore, block_on};

const BUS: &str = "testbus";
const T0: i64 = 1_800_000_000;

/// In-process link; `drop_last` makes `registry_get` answer with one entry fewer.
struct InProc<'a> {
    bus: &'a mut TestBus,
    drop_last: bool,
}

impl BusLink for InProc<'_> {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
        let r = block_on(self.bus.handle(op, request, T0, "test"));
        let mut bytes = r.to_cbor();
        if self.drop_last && op == "registry_get" {
            let mut v: Value = ciborium::de::from_reader(bytes.as_slice()).unwrap();
            if let Value::Map(m) = &mut v
                && let Value::Map(body) = &mut m[1].1
            {
                for k in [0, 1] {
                    if let Value::Array(a) = &mut body[k].1 {
                        a.pop();
                    }
                }
            }
            bytes.clear();
            ciborium::ser::into_writer(&v, &mut bytes).unwrap();
        }
        Ok(bytes)
    }
}

/// In-process link that passes each `registry_get` answer body through `edit` first.
struct Edited<'a, F: FnMut(&mut Vec<(Value, Value)>)> {
    bus: &'a mut TestBus,
    edit: F,
}

impl<F: FnMut(&mut Vec<(Value, Value)>)> BusLink for Edited<'_, F> {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
        let mut bytes = block_on(self.bus.handle(op, request, T0, "test")).to_cbor();
        if op == "registry_get" {
            let mut v: Value = ciborium::de::from_reader(bytes.as_slice()).unwrap();
            if let Value::Map(m) = &mut v
                && let Value::Map(body) = &mut m[1].1
            {
                (self.edit)(body);
            }
            bytes.clear();
            ciborium::ser::into_writer(&v, &mut bytes).unwrap();
        }
        Ok(bytes)
    }
}

/// In-process link that leaves the entries alone and changes only the length of the
/// `registry_get` proofs array: `Empty` sends none, `Short` drops the last, `Long` adds a null.
#[derive(Clone, Copy, Debug)]
enum Cut {
    Empty,
    Short,
    Long,
}

struct CutProofs<'a> {
    bus: &'a mut TestBus,
    cut: Cut,
}

impl BusLink for CutProofs<'_> {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
        let r = block_on(self.bus.handle(op, request, T0, "test"));
        let mut bytes = r.to_cbor();
        if op == "registry_get" {
            let mut v: Value = ciborium::de::from_reader(bytes.as_slice()).unwrap();
            if let Value::Map(m) = &mut v
                && let Value::Map(body) = &mut m[1].1
                && let Value::Array(a) = &mut body[1].1
            {
                match self.cut {
                    Cut::Empty => a.clear(),
                    Cut::Short => {
                        a.pop();
                    }
                    Cut::Long => a.push(Value::Null),
                }
            }
            bytes.clear();
            ciborium::ser::into_writer(&v, &mut bytes).unwrap();
        }
        Ok(bytes)
    }
}

#[test]
fn chains_verify_proofs_bind_entries_and_regression_is_refused() {
    let adm = testkit::admins(BUS, T0 - 86_400);
    let alice = testkit::ident("alice", 1);
    let bob = testkit::ident("bob", 2);
    let carol = testkit::ident("carol", 3);
    let auditor = testkit::ident("auditor", 7);
    let mut bus = block_on(testkit::bus_with(
        BUS,
        &adm,
        &[&alice, &bob, &auditor],
        T0 - 3600,
        T0 - 3600,
    ));
    let ck = SigningKey::from_bytes(&[0xc1; 32]);
    let wk = SigningKey::from_bytes(&[0xc2; 32]);
    let ck_known = Known {
        name: "ck".into(),
        pubkey: ck.verifying_key().to_bytes(),
        sig_type: checkpoint::SIG_TYPE_ED25519,
    };
    let w_known = Known {
        name: "w1".into(),
        pubkey: wk.verifying_key().to_bytes(),
        sig_type: checkpoint::SIG_TYPE_COSIGNATURE_V1,
    };
    bus.cfg.auditors = vec!["auditor".into()];
    bus.cfg.checkpoint_key = Some(ck_known.clone());
    bus.cfg.witness_keys = vec![w_known.clone()];
    // carol enrols through the bus, so her registry entry is in the ledger
    let r = block_on(bus.handle(
        "enrol",
        &testkit::request(
            BUS,
            &alice,
            Args::Enrol {
                entry: testkit::enrol_entry(BUS, &adm, &carol, T0),
            },
            1,
            T0,
        ),
        T0,
        "t",
    ));
    assert!(r.ok, "{r:?}");

    let pins = Pins {
        bus_id: BUS.into(),
        bootstrap: registry::entry_hash(&adm.bootstrap),
        checkpoint_key: Some(ck_known),
        witness_keys: vec![w_known],
    };
    let me = Identity::new("alice", alice.sk.clone());
    let mut journal = Journal::in_memory().unwrap();
    let mut view = ClientView::load(&journal, &pins).unwrap();
    assert!(view.admins().is_empty());

    // bob: verified from the bootstrap (admins fetched first), two keys, all provisional
    {
        let mut link = InProc {
            bus: &mut bus,
            drop_last: false,
        };
        let s = view.refresh(&mut link, &me, &pins, "bob", &mut journal, T0).unwrap();
        let st = s.state.as_ref().unwrap();
        assert_eq!(st.keys.len(), 2);
        assert_eq!(s.provisional.len(), 1, "no witnessed checkpoint yet");
        assert_eq!(view.admins().len(), 1);
    }
    // a wrong bootstrap pin is a chain failure, not a view
    let mut wrong = pins.clone();
    wrong.bootstrap[0] ^= 1;
    {
        let mut link = InProc {
            bus: &mut bus,
            drop_last: false,
        };
        let mut fresh = ClientView::default();
        let mut j2 = Journal::in_memory().unwrap();
        let err = fresh.refresh(&mut link, &me, &wrong, "bob", &mut j2, T0).unwrap_err();
        assert!(matches!(err, ViewError::Chain { .. }), "{err}");
    }

    // the auditor checkpoints the ledger, witnessed
    let leaves: Vec<Vec<u8>> = {
        let n = block_on(bus.ledger.head()).unwrap().map(|(i, _)| i + 1).unwrap();
        block_on(bus.ledger.range(0, n))
            .unwrap()
            .into_iter()
            .map(|(_, _, b)| b)
            .collect()
    };
    let refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
    let cp = Checkpoint {
        origin: Checkpoint::origin_for(BUS),
        size: leaves.len() as u64,
        root: plasma_core_crypto::hash::merkle_root(&refs),
        extensions: vec![],
    };
    let note = checkpoint::cosign(&checkpoint::sign(&cp.text(), "ck", &ck).unwrap(), "w1", &wk, T0 as u64).unwrap();
    let r = block_on(bus.handle(
        "checkpoint_put",
        &testkit::request(BUS, &auditor, Args::CheckpointPut { note }, 2, T0),
        T0,
        "t",
    ));
    assert!(r.ok, "{r:?}");

    // one proof slot per entry: a proofs array of any other length is refused, and a fresh
    // view keeps nothing for the subject (Q4-01). carol is the subject that has a proof
    // to lose; bob's case covers a subject whose answer the truncation used to cut short.
    for (subject, cut) in [
        ("carol", Cut::Empty),
        ("carol", Cut::Short),
        ("carol", Cut::Long),
        ("bob", Cut::Empty),
        ("bob", Cut::Short),
        ("bob", Cut::Long),
    ] {
        let mut link = CutProofs { bus: &mut bus, cut };
        let mut fresh = ClientView::default();
        let mut j2 = Journal::in_memory().unwrap();
        let err = fresh
            .refresh(&mut link, &me, &pins, subject, &mut j2, T0 + 1)
            .unwrap_err();
        assert!(matches!(err, ViewError::BadProof { .. }), "{subject} {cut:?}: {err}");
        assert!(fresh.subject(subject).is_none(), "{subject} {cut:?}");
        assert!(
            ClientView::load(&j2, &pins).unwrap().subject(subject).is_none(),
            "{subject} {cut:?}: stored in the journal"
        );
    }

    // carol's entry is in the ledger: proven, final; bob's was written straight into the
    // store by the test bootstrap: still provisional
    {
        let mut link = InProc {
            bus: &mut bus,
            drop_last: false,
        };
        let s = view
            .refresh(&mut link, &me, &pins, "carol", &mut journal, T0 + 1)
            .unwrap();
        assert!(s.provisional.is_empty(), "{:?}", s.provisional);
        assert!(s.is_final(&s.hashes[0]));
        let s = view
            .refresh(&mut link, &me, &pins, "bob", &mut journal, T0 + 1)
            .unwrap();
        assert_eq!(s.provisional.len(), 1);
    }
    // the same view rebuilt from the journal holds the same chains
    let reloaded = ClientView::load(&journal, &pins).unwrap();
    assert_eq!(reloaded.admins().len(), 1);
    assert_eq!(
        reloaded.subject("carol").unwrap().hashes,
        view.subject("carol").unwrap().hashes
    );
    assert!(reloaded.subject("carol").unwrap().provisional.is_empty());
    assert_eq!(reloaded.subject("bob").unwrap().provisional.len(), 1);

    // bob is held provisional: a shorter answer for him is a vanished provisional entry
    {
        let mut link = InProc {
            bus: &mut bus,
            drop_last: true,
        };
        let err = view
            .refresh(&mut link, &me, &pins, "bob", &mut journal, T0 + 2)
            .unwrap_err();
        assert!(matches!(err, ViewError::Unexpected { .. }), "{err}");
    }
    // self-watch: alice's own chain is her enrolment only
    assert_eq!(view.self_watch("alice").unwrap(), SelfWatch::Ok);
    // a bus that answers with fewer entries than we hold: refused, nothing changes
    {
        let mut link = InProc {
            bus: &mut bus,
            drop_last: true,
        };
        let err = view
            .refresh(&mut link, &me, &pins, "carol", &mut journal, T0 + 2)
            .unwrap_err();
        assert!(matches!(err, ViewError::Regressed { .. }), "{err}");
        assert_eq!(view.subject("carol").unwrap().hashes.len(), 1);
    }
}

/// §9.6 self-watch as a pure rule over entries (F-238): suspend pauses until a reactivate;
/// recover, revoke and a revoke_key of the current signing kid stop the signer; a revoke_key of
/// a KEM or retired kid changes nothing; anything else not signed by the subject is unexpected.
#[test]
fn self_watch_rule() {
    use plasma_core_proto::registry::{Body, Entry as RegEntry, RegOp, entry_hash, sign_entry};
    let adm = testkit::admins(BUS, T0 - 86_400);
    let alice = testkit::ident("alice", 1);
    let enrol = testkit::enrol_entry(BUS, &adm, &alice, T0);
    let admin_entry = |op: RegOp, body: Body, prev: &[u8]| {
        let e = RegEntry {
            op,
            subject: "alice".into(),
            body,
            prev: Some(entry_hash(prev)),
            ts: T0 + 1,
            by: vec!["admin0".into(), "admin1".into()],
        };
        sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap()
    };
    let suspend = admin_entry(
        RegOp::Suspend,
        Body::Suspend {
            reason: "host suspect".into(),
        },
        &enrol,
    );
    assert_eq!(
        registry_view::self_watch_entries("alice", &[enrol.clone(), suspend.clone()]).unwrap(),
        SelfWatch::Paused
    );
    let revoke = admin_entry(
        RegOp::Revoke,
        Body::Revoke {
            reason: "decommissioned".into(),
        },
        &suspend,
    );
    assert_eq!(
        registry_view::self_watch_entries("alice", &[enrol.clone(), suspend.clone(), revoke]).unwrap(),
        SelfWatch::StopSigning(RegOp::Revoke)
    );
    // F-238 orderings: the verdict is the latest state over the chain, read in order
    let reactivate = admin_entry(
        RegOp::Reactivate,
        Body::Reactivate {
            reason: "cleared".into(),
        },
        &suspend,
    );
    assert_eq!(
        registry_view::self_watch_entries("alice", &[enrol.clone(), suspend.clone(), reactivate.clone()]).unwrap(),
        SelfWatch::Ok,
        "suspend, reactivate: signing resumes"
    );
    let suspend2 = admin_entry(RegOp::Suspend, Body::Suspend { reason: "again".into() }, &reactivate);
    assert_eq!(
        registry_view::self_watch_entries("alice", &[enrol.clone(), suspend.clone(), reactivate.clone(), suspend2])
            .unwrap(),
        SelfWatch::Paused,
        "suspend, reactivate, suspend: paused again"
    );
    let revoke_after = admin_entry(RegOp::Revoke, Body::Revoke { reason: "gone".into() }, &reactivate);
    assert_eq!(
        registry_view::self_watch_entries(
            "alice",
            &[enrol.clone(), suspend.clone(), revoke_after.clone(), reactivate.clone()]
        )
        .unwrap(),
        SelfWatch::StopSigning(RegOp::Revoke),
        "a reactivate never clears a stop"
    );
    // revoke_key: my current signing kid stops me; a KEM kid does not
    let revoke_kid = |kid: [u8; 16], prev: &[u8]| {
        admin_entry(
            RegOp::RevokeKey,
            Body::RevokeKey {
                kid,
                reason: "suspect".into(),
            },
            prev,
        )
    };
    assert_eq!(
        registry_view::self_watch_entries("alice", &[enrol.clone(), revoke_kid(alice.kid, &enrol)]).unwrap(),
        SelfWatch::StopSigning(RegOp::RevokeKey),
        "revoke_key of my current signing kid"
    );
    assert_eq!(
        registry_view::self_watch_entries(
            "alice",
            &[enrol.clone(), revoke_kid(registry::kid_of(&alice.kem_cose), &enrol)]
        )
        .unwrap(),
        SelfWatch::Ok,
        "revoke_key of my KEM kid: report and continue"
    );
    // ORDER (kw 2ef0a845): self_watch_entries trusts `by`, so it runs only on a chain that is
    // already verified from the pinned bootstrap, where `by` matches the signature kids in order
    // (§9.4). ClientView::self_watch reads `subjects`, which `accept` fills only after
    // verify_subject_chain passes. These raw entries test the rule alone, not that order.
    // F-236: an entry the subject cosigned with the admins is its own: a rotate_sig on any
    // subject, a rotate_kem on audit-reader, in any signature order
    let signed = |subject: &str, op: RegOp, body: Body, prev: &[u8], by: &[(&str, &SigningKey, [u8; 16])]| {
        let e = RegEntry {
            op,
            subject: subject.into(),
            body,
            prev: Some(entry_hash(prev)),
            ts: T0 + 1,
            by: by.iter().map(|(id, _, _)| id.to_string()).collect(),
        };
        let sg: Vec<(&SigningKey, [u8; 16])> = by.iter().map(|(_, sk, kid)| (*sk, *kid)).collect();
        sign_entry(&e, BUS, &sg).unwrap()
    };
    let pop = |k: &testkit::Id, subject: &str, kem: &[u8]| {
        registry::make_pop(&k.sk, subject, &k.kid, &registry::kid_of(kem), T0 + 1, BUS).unwrap()
    };
    let alice2 = testkit::ident("alice", 11);
    let rot_sig = signed(
        "alice",
        RegOp::RotateSig,
        Body::RotateSig {
            new_key: alice2.sig_cose.clone(),
            pop: pop(&alice2, "alice", &alice.kem_cose),
        },
        &enrol,
        &[
            ("alice", &alice.sk, alice.kid),
            ("admin0", &adm.a0.sk, adm.a0.kid),
            ("admin1", &adm.a1.sk, adm.a1.kid),
        ],
    );
    assert_eq!(
        registry_view::self_watch_entries("alice", &[enrol.clone(), rot_sig.clone()]).unwrap(),
        SelfWatch::Ok,
        "a cosigned rotate_sig is my own"
    );
    // F-238: the current signing kid follows the rotate_sig
    assert_eq!(
        registry_view::self_watch_entries(
            "alice",
            &[enrol.clone(), rot_sig.clone(), revoke_kid(alice.kid, &rot_sig)]
        )
        .unwrap(),
        SelfWatch::Ok,
        "revoke_key of my retired signing kid"
    );
    assert_eq!(
        registry_view::self_watch_entries(
            "alice",
            &[enrol.clone(), rot_sig.clone(), revoke_kid(alice2.kid, &rot_sig)]
        )
        .unwrap(),
        SelfWatch::StopSigning(RegOp::RevokeKey),
        "revoke_key of the signing kid the rotate_sig made current"
    );
    // a revoke_key of a kid before it became current is not retroactive
    assert_eq!(
        registry_view::self_watch_entries(
            "alice",
            &[enrol.clone(), revoke_kid(alice2.kid, &enrol), rot_sig.clone()]
        )
        .unwrap(),
        SelfWatch::Ok,
        "revoke_key of a kid that was not current at that entry"
    );
    let ar = registry::AUDIT_READER;
    let aud = testkit::ident(ar, 9);
    let aud_enrol = testkit::enrol_entry(BUS, &adm, &aud, T0);
    let aud2 = testkit::ident(ar, 12);
    let rot_kem = |by: &[(&str, &SigningKey, [u8; 16])]| {
        signed(
            ar,
            RegOp::RotateKem,
            Body::RotateKem {
                new_key: aud2.kem_cose.clone(),
                pop: pop(&aud, ar, &aud2.kem_cose),
            },
            &aud_enrol,
            by,
        )
    };
    let late = rot_kem(&[
        ("admin1", &adm.a1.sk, adm.a1.kid),
        ("admin0", &adm.a0.sk, adm.a0.kid),
        (ar, &aud.sk, aud.kid),
    ]);
    assert_eq!(
        registry_view::self_watch_entries(ar, &[aud_enrol.clone(), late]).unwrap(),
        SelfWatch::Ok,
        "audit-reader's cosigned rotate_kem, subject signing last"
    );
    // an admin rotate_kem without me is still not mine
    let adm_only = rot_kem(&[("admin0", &adm.a0.sk, adm.a0.kid), ("admin1", &adm.a1.sk, adm.a1.kid)]);
    let err = registry_view::self_watch_entries(ar, &[aud_enrol.clone(), adm_only]).unwrap_err();
    assert!(matches!(err, ViewError::Unexpected { .. }), "{err}");
    // F-238 (kw 0ac8453c): my own emergency self-suspend (§9.3, signed by me alone) pauses me,
    // as an admin suspend does
    let self_suspend = signed(
        "alice",
        RegOp::Suspend,
        Body::Suspend {
            reason: "my host is suspect".into(),
        },
        &enrol,
        &[("alice", &alice.sk, alice.kid)],
    );
    assert_eq!(
        registry_view::self_watch_entries("alice", &[enrol.clone(), self_suspend.clone()]).unwrap(),
        SelfWatch::Paused,
        "a self-suspend pauses"
    );
    // a recover that names me in `by` still stops the signer
    let rec = signed(
        "alice",
        RegOp::Recover,
        Body::Recover {
            sig_key: alice2.sig_cose.clone(),
            kem_key: alice2.kem_cose.clone(),
            pop: pop(&alice2, "alice", &alice2.kem_cose),
            reason: "key lost".into(),
        },
        &enrol,
        &[("alice", &alice.sk, alice.kid), ("admin0", &adm.a0.sk, adm.a0.kid)],
    );
    assert_eq!(
        registry_view::self_watch_entries("alice", &[enrol.clone(), rec.clone()]).unwrap(),
        SelfWatch::StopSigning(RegOp::Recover)
    );
    assert_eq!(
        registry_view::self_watch_entries("alice", &[enrol.clone(), suspend.clone(), rec]).unwrap(),
        SelfWatch::StopSigning(RegOp::Recover),
        "paused, then recover: stop"
    );
    // another subject's entry in my chain
    let bob = testkit::ident("bob", 2);
    let err = registry_view::self_watch_entries("alice", &[testkit::enrol_entry(BUS, &adm, &bob, T0)]).unwrap_err();
    assert!(matches!(err, ViewError::Unexpected { .. }), "{err}");
}

/// Q4-19: `proofs` must be an array with one item per entry (§6). Absent, not an array, or
/// short is `Reply("proofs")`; a short array used to leave the uncovered entries out of
/// `provisional`, so an unproven chain read as final.
#[test]
fn a_malformed_proofs_field_is_refused() {
    let adm = testkit::admins(BUS, T0 - 86_400);
    let alice = testkit::ident("alice", 1);
    let bob = testkit::ident("bob", 2);
    let mut bus = block_on(testkit::bus_with(BUS, &adm, &[&alice, &bob], T0 - 3600, T0 - 3600));
    let pins = Pins {
        bus_id: BUS.into(),
        bootstrap: registry::entry_hash(&adm.bootstrap),
        checkpoint_key: None,
        witness_keys: vec![],
    };
    let me = Identity::new("alice", alice.sk.clone());
    let mut journal = Journal::in_memory().unwrap();
    let mut view = ClientView::load(&journal, &pins).unwrap();
    // the admins chain first, unedited, so each case below edits only bob's answer
    {
        let mut link = InProc {
            bus: &mut bus,
            drop_last: false,
        };
        view.refresh(&mut link, &me, &pins, registry::SUBJECT_ADMINS, &mut journal, T0)
            .unwrap();
    }
    let proofs_at = |body: &Vec<(Value, Value)>| {
        body.iter()
            .position(|(k, _)| k.as_integer() == Some(2.into()))
            .expect("the bus sends field 2")
    };
    // One way to damage a bus body before the view reads it.
    type BodyEdit = Box<dyn Fn(&mut Vec<(Value, Value)>)>;
    let cases: [(&str, BodyEdit); 3] = [
        (
            "absent",
            Box::new(move |b| {
                b.remove(proofs_at(b));
            }),
        ),
        (
            "not an array",
            Box::new(move |b| {
                let i = proofs_at(b);
                b[i].1 = Value::Null;
            }),
        ),
        (
            "short",
            Box::new(move |b| {
                let i = proofs_at(b);
                if let Value::Array(a) = &mut b[i].1 {
                    assert!(a.pop().is_some(), "bob has an entry to drop the proof of");
                }
            }),
        ),
    ];
    for (what, edit) in cases {
        let mut link = Edited {
            bus: &mut bus,
            edit: |b: &mut Vec<(Value, Value)>| edit(b),
        };
        let err = view
            .refresh(&mut link, &me, &pins, "bob", &mut journal, T0)
            .map(|s| s.provisional.len())
            .unwrap_err();
        // a non-array is a malformed reply; an array of the wrong length is the merge head's
        // proof-count refusal (BadProof). Either way the unproven chain is not read as final.
        if what == "short" {
            assert!(matches!(&err, ViewError::BadProof { .. }), "{what}: {err}");
        } else {
            assert!(matches!(&err, ViewError::Reply(d) if d == "proofs"), "{what}: {err}");
        }
    }
    // the well-formed answer (one null per entry, unwitnessed) still verifies, all provisional
    let mut link = Edited {
        bus: &mut bus,
        edit: |_: &mut Vec<(Value, Value)>| {},
    };
    let s = view.refresh(&mut link, &me, &pins, "bob", &mut journal, T0).unwrap();
    assert_eq!(s.provisional.len(), s.entries.len());
    assert!(!s.provisional.is_empty());
}

/// F-238 (kw 45c69afe): a pause is cleared only by a reactivate on the chain verified from the
/// pinned bootstrap. A bus that serves a reactivate the admins did not sign is refused, and the
/// verdict it would have changed stands.
#[test]
fn a_forged_reactivate_does_not_end_a_pause() {
    use plasma_core_proto::registry::Body;
    let adm = testkit::admins(BUS, T0 - 86_400);
    let alice = testkit::ident("alice", 1);
    let bob = testkit::ident("bob", 2);
    let mut bus = block_on(testkit::bus_with(BUS, &adm, &[&alice, &bob], T0 - 3600, T0 - 3600));
    let pins = Pins {
        bus_id: BUS.into(),
        bootstrap: registry::entry_hash(&adm.bootstrap),
        checkpoint_key: None,
        witness_keys: vec![],
    };
    let me = Identity::new("alice", alice.sk.clone());
    let mut journal = Journal::in_memory().unwrap();
    let mut view = ClientView::load(&journal, &pins).unwrap();
    let append = |bus: &mut TestBus, e: &[u8], prev: &[u8]| {
        block_on(bus.registry.append_entry(
            "bob",
            registry::entry_hash(e),
            e.to_vec(),
            Some(registry::entry_hash(prev)),
        ))
        .unwrap();
    };
    let enrol = testkit::enrol_entry(BUS, &adm, &bob, T0 - 3600);
    let suspend = testkit::admin_entry(
        BUS,
        &adm,
        "bob",
        Body::Suspend {
            reason: "host suspect".into(),
        },
        registry::entry_hash(&enrol),
        T0,
    );
    append(&mut bus, &suspend, &enrol);
    {
        let mut link = InProc {
            bus: &mut bus,
            drop_last: false,
        };
        view.refresh(&mut link, &me, &pins, "bob", &mut journal, T0 + 1)
            .unwrap();
    }
    assert_eq!(view.self_watch("bob").unwrap(), SelfWatch::Paused);

    // two keys that are not the pinned admins sign a reactivate, and the bus serves it
    let forger = testkit::Admins {
        a0: testkit::ident("admin0", 0x51),
        a1: testkit::ident("admin1", 0x52),
        bootstrap: vec![],
    };
    let forged = testkit::admin_entry(
        BUS,
        &forger,
        "bob",
        Body::Reactivate {
            reason: "trust me".into(),
        },
        registry::entry_hash(&suspend),
        T0 + 2,
    );
    append(&mut bus, &forged, &suspend);
    {
        let mut link = InProc {
            bus: &mut bus,
            drop_last: false,
        };
        // the test bus re-verifies its own store and refuses first (registry_tamper); the
        // client's own refusal of a chain not from the pinned bootstrap is the wrong-pin case
        // in chains_verify_proofs_bind_entries_and_regression_is_refused. Either way: an error,
        // and nothing is accepted into the view.
        let err = view
            .refresh(&mut link, &me, &pins, "bob", &mut journal, T0 + 3)
            .unwrap_err();
        assert!(err.to_string().contains("bad_signature"), "{err}");
    }
    assert_eq!(
        view.self_watch("bob").unwrap(),
        SelfWatch::Paused,
        "the forged reactivate is not held"
    );
    // and a view rebuilt from the journal agrees
    let reloaded = ClientView::load(&journal, &pins).unwrap();
    assert_eq!(reloaded.self_watch("bob").unwrap(), SelfWatch::Paused);
}

/// Q2-10 (pair review S1): `refresh` proves a registry entry only through
/// `plasma_core_proto::receipt::proven_index`. A hostile bus answers `registry_get` for carol with a
/// witnessed one-leaf tree whose leaf is a `denied` registry record of carol's entry: the path
/// walks to the root and the leaf names the entry, but it is not an `ok` record, so it proves
/// nothing and the answer is refused. The old inline check (no outcome, no `i`) accepted it.
#[test]
fn a_witnessed_proof_of_a_denied_registry_record_is_refused() {
    use plasma_core_proto::ledger::{self, Ev};

    /// Replaces carol's proofs and note with a crafted witnessed tree when `hostile`.
    struct Hostile<'a> {
        bus: &'a mut TestBus,
        hostile: bool,
        ck: SigningKey,
        wk: SigningKey,
    }
    impl BusLink for Hostile<'_> {
        fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
            let r = block_on(self.bus.handle(op, request, T0, "test"));
            let mut bytes = r.to_cbor();
            if !(self.hostile && op == "registry_get") {
                return Ok(bytes);
            }
            let mut v: Value = ciborium::de::from_reader(bytes.as_slice()).unwrap();
            let Value::Map(m) = &mut v else { panic!("reply") };
            let Value::Map(body) = &mut m[1].1 else { panic!("body") };
            let entries = match &body.iter().find(|(k, _)| *k == Value::Integer(1.into())).unwrap().1 {
                Value::Array(a) => a.clone(),
                _ => panic!("entries"),
            };
            let h = registry::entry_hash(entries.last().unwrap().as_bytes().unwrap());
            let leaf = ledger::Entry {
                i: 0,
                prev: [0; 32],
                ts: T0,
                ev: Ev::Registry,
                actor: "alice".into(),
                peer: None,
                txn: None,
                step: None,
                seq: None,
                msg: None,
                bh: None,
                blen: None,
                outcome: "denied".into(),
                labels: vec![],
                ref_: Some(h),
                claimed: None,
                count: None,
            }
            .sign(&SigningKey::from_bytes(&[0x7e; 32]), &[0x7e; 16], BUS)
            .unwrap();
            let cp = Checkpoint {
                origin: Checkpoint::origin_for(BUS),
                size: 1,
                root: plasma_core_crypto::hash::merkle_root(&[leaf.as_slice()]),
                extensions: vec![],
            };
            let note = checkpoint::cosign(
                &checkpoint::sign(&cp.text(), "ck", &self.ck).unwrap(),
                "w1",
                &self.wk,
                T0 as u64,
            )
            .unwrap();
            let int = |n: u64| Value::Integer(n.into());
            let proof = Value::Map(vec![
                (int(1), int(0)),
                (int(2), int(1)),
                (int(3), Value::Array(vec![])),
                (int(4), Value::Bytes(leaf)),
            ]);
            body.retain(|(k, _)| *k != Value::Integer(2.into()) && *k != Value::Integer(3.into()));
            body.push((int(2), Value::Array(vec![proof; entries.len()])));
            body.push((int(3), Value::Text(note)));
            bytes.clear();
            ciborium::ser::into_writer(&v, &mut bytes).unwrap();
            Ok(bytes)
        }
    }

    let adm = testkit::admins(BUS, T0 - 86_400);
    let alice = testkit::ident("alice", 1);
    let carol = testkit::ident("carol", 3);
    let mut bus = block_on(testkit::bus_with(BUS, &adm, &[&alice, &carol], T0 - 3600, T0 - 3600));
    let ck = SigningKey::from_bytes(&[0xc1; 32]);
    let wk = SigningKey::from_bytes(&[0xc2; 32]);
    let pins = Pins {
        bus_id: BUS.into(),
        bootstrap: registry::entry_hash(&adm.bootstrap),
        checkpoint_key: Some(Known {
            name: "ck".into(),
            pubkey: ck.verifying_key().to_bytes(),
            sig_type: checkpoint::SIG_TYPE_ED25519,
        }),
        witness_keys: vec![Known {
            name: "w1".into(),
            pubkey: wk.verifying_key().to_bytes(),
            sig_type: checkpoint::SIG_TYPE_COSIGNATURE_V1,
        }],
    };
    let me = Identity::new("alice", alice.sk.clone());
    let mut journal = Journal::in_memory().unwrap();
    let mut view = ClientView::load(&journal, &pins).unwrap();
    let mut link = Hostile {
        bus: &mut bus,
        hostile: false,
        ck,
        wk,
    };
    // the admins chain, honestly
    view.refresh(&mut link, &me, &pins, registry::SUBJECT_ADMINS, &mut journal, T0)
        .unwrap();
    link.hostile = true;
    let err = view
        .refresh(&mut link, &me, &pins, "carol", &mut journal, T0)
        .map(|s| s.provisional.len())
        .unwrap_err();
    assert!(matches!(err, ViewError::BadProof { .. }), "{err}");
    assert!(view.subject("carol").is_none(), "nothing accepted");
}
