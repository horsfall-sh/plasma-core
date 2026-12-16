// SPDX-License-Identifier: AGPL-3.0-only

//! protocol §6.4: audited inbox sends through the signer. A framed send opens for the
//! recipient and for the auditor; the signer fails closed without a pin; `accept` frames only
//! inside the canary; and a recipient refuses a frame it should not trust, each with its code.

mod rig;

use rig::*;
use plasma_core_client::audit::{AuditMode, AuditPin, AuditPins, AuditPolicy};
use plasma_core_client::signer::SendOpts;
use plasma_core_crypto::frame::{self, Frame};
use plasma_core_crypto::kem::{Default as Kem, HybridKem};
use plasma_core_crypto::seal;
use plasma_core_proto::Kind;
use plasma_core_proto::header::EncForm;
use plasma_core_proto::message::parse_envelope;
use plasma_core_store::{KeyStore, LedgerStore, PayloadStore, block_on};

/// The deployment auditor key pair for these tests, and its pin.
fn auditor(seed: u8, akid: u8) -> ([u8; 32], AuditPins) {
    let (dk, ek) = Kem::keygen_derand(&[seed; 32]);
    let pin = AuditPin {
        akid: [akid; 16],
        pk: ek,
    };
    (
        *dk,
        AuditPins {
            current: pin,
            retiring: None,
        },
    )
}

/// A world whose bus is in `accept` with alice and bob in its canary and both test auditor keys
/// current, so the bus routes their frames and the signer's own checks are what these tests see.
fn audited_world(tag: &str) -> World {
    let w = world(tag);
    {
        let mut bus = w.link.bus.borrow_mut();
        bus.cfg.audit_mode = plasma_core_core::bus::AuditMode::Accept;
        bus.cfg.audit_canary = ["alice".to_string(), "bob".to_string()].into();
        bus.set_audit_akids_for_test(vec![[0xa1; 16], [0xb2; 16]]);
    }
    store_auditor_key(&w, [0xa1; 16]);
    store_auditor_key(&w, [0xb2; 16]);
    w
}

/// The bus seals only to a key whose wrapped seed is stored (§6.4); any non-empty blob will do.
fn store_auditor_key(w: &World, akid: [u8; 16]) {
    block_on(w.link.bus.borrow_mut().registry.key_put_once(&akid, vec![1])).unwrap();
}

fn policy(mode: AuditMode, canary: &[&str]) -> AuditPolicy {
    AuditPolicy {
        mode,
        canary: canary.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn a_framed_send_opens_for_the_recipient_and_for_the_auditor() {
    let w = audited_world("audit-roundtrip");
    let (aud_dk, pins) = auditor(0xa1, 0xa1);
    let mut alice = signer(&w, "alice", 1);
    alice.set_audit_policy(policy(AuditMode::Required, &[]));
    alice.set_audit_pins(Some(pins.clone()));
    let sent = alice
        .send("bob", Kind::Fyi, b"seen by two", SendOpts::default())
        .unwrap();

    // the signed header carries the mark, and the body is a frame
    let env = stored_envelope(&w, &sent.msg_id).unwrap();
    let h = parse_envelope(&env).unwrap().header;
    let enc = h.enc.as_ref().unwrap();
    assert_eq!(enc.form, EncForm::Framed { akid: [0xa1; 16] });

    let mut bob = signer(&w, "bob", 2);
    bob.set_audit_policy(policy(AuditMode::Required, &[]));
    bob.set_audit_pins(Some(pins));
    let got = bob.pickup(8, 0).unwrap();
    assert_eq!(got.items.len(), 1, "{got:?}");
    assert_eq!(got.items[0].body.as_data().bytes, b"seen by two".to_vec());

    // the auditor opens the same body with its own wrap
    let body = block_on(w.link.bus.borrow().payloads.get(&h.bh)).unwrap().unwrap();
    let fr = Frame::decode(&body).unwrap();
    let rcp = h.rcp.to_string();
    let aad = seal::slot_aad(&h.txn, h.step, h.seq, &h.snd, &rcp).unwrap();
    let info_c = frame::inbox_content_info(BUS, &h.snd, &rcp, &[0xa1; 16]);
    let info_w = frame::inbox_wrap_info(BUS, &h.snd, &rcp, &[0xa1; 16]);
    let (_ms, pt) =
        frame::open_frame_unchecked::<Kem>(&aud_dk, &[0xa1; 16], &fr, &info_c, "content", &info_w, &aad).unwrap();
    assert_eq!(pt.as_slice(), b"seen by two");
    assert_eq!(fr.wraps.len(), 2, "exactly the recipient and the auditor");
}

#[test]
fn without_a_verified_pin_the_signer_refuses_to_seal() {
    let w = audited_world("audit-missing");
    let mut alice = signer(&w, "alice", 1);
    alice.set_audit_policy(policy(AuditMode::Required, &[]));
    let err = alice.send("bob", Kind::Fyi, b"x", SendOpts::default()).unwrap_err();
    assert_eq!(err.code(), "auditor_missing", "{err}");
    assert_eq!(
        ledger_len(&w),
        ledger_len(&world("audit-missing-baseline")),
        "nothing reached the bus"
    );
}

#[test]
fn accept_frames_only_inside_the_canary() {
    let w = audited_world("audit-canary");
    let (_, pins) = auditor(0xa1, 0xa1);
    let mut alice = signer(&w, "alice", 1);
    alice.set_audit_policy(policy(AuditMode::Accept, &["alice"]));
    alice.set_audit_pins(Some(pins));
    let sent = alice.send("bob", Kind::Fyi, b"old form", SendOpts::default()).unwrap();
    let h = parse_envelope(&stored_envelope(&w, &sent.msg_id).unwrap())
        .unwrap()
        .header;
    assert!(
        matches!(h.enc.unwrap().form, EncForm::Direct { .. }),
        "bob is outside the canary"
    );

    // bob, still on audit_mode off, reads it as before
    let mut bob = signer(&w, "bob", 2);
    let got = bob.pickup(8, 0).unwrap();
    assert_eq!(got.items[0].body.as_data().bytes, b"old form".to_vec());
}

/// Alice frames under `alice_pins`; bob receives with `bob` settings; the item is refused with
/// `code` (F1: a refused item is reported in `rejected` and does not fail the pickup).
fn refused(tag: &str, alice_pins: AuditPins, bob_mode: AuditMode, bob_pins: Option<AuditPins>, code: &str) {
    let w = audited_world(tag);
    let mut alice = signer(&w, "alice", 1);
    alice.set_audit_policy(policy(AuditMode::Required, &[]));
    alice.set_audit_pins(Some(alice_pins));
    alice.send("bob", Kind::Fyi, b"x", SendOpts::default()).unwrap();
    let mut bob = signer(&w, "bob", 2);
    bob.set_audit_policy(policy(bob_mode, &[]));
    bob.set_audit_pins(bob_pins);
    let got = bob.pickup(8, 0).unwrap();
    assert!(got.items.is_empty(), "never returned");
    assert_eq!(got.rejected.len(), 1);
    assert_eq!(got.rejected[0].code, code);
    assert!(bob.journal().open_items().unwrap().is_empty(), "never delivered");
}

#[test]
fn a_frame_while_the_recipient_is_off_is_bad_header() {
    let (_, pins) = auditor(0xa1, 0xa1);
    refused("audit-off", pins, AuditMode::Off, None, "bad_header");
}

#[test]
fn a_frame_naming_an_unpinned_auditor_is_auditor_mismatch() {
    let (_, alice_pins) = auditor(0xa1, 0xa1);
    let (_, bob_pins) = auditor(0xb2, 0xb2);
    refused(
        "audit-mismatch",
        alice_pins,
        AuditMode::Required,
        Some(bob_pins),
        "auditor_mismatch",
    );
}

#[test]
fn a_retiring_pin_still_matches() {
    let (_, old) = auditor(0xa1, 0xa1);
    let (_, new) = auditor(0xb2, 0xb2);
    let both = AuditPins {
        current: new.current,
        retiring: Some(old.current.clone()),
    };
    let w = audited_world("audit-retiring");
    let mut alice = signer(&w, "alice", 1);
    alice.set_audit_policy(policy(AuditMode::Required, &[]));
    alice.set_audit_pins(Some(old));
    alice
        .send("bob", Kind::Fyi, b"under the old key", SendOpts::default())
        .unwrap();
    let mut bob = signer(&w, "bob", 2);
    bob.set_audit_policy(policy(AuditMode::Required, &[]));
    bob.set_audit_pins(Some(both));
    assert_eq!(bob.pickup(8, 0).unwrap().items.len(), 1);
}

#[test]
fn a_forged_auditor_wrap_is_audit_wrap_invalid_through_the_signer() {
    // S1 negative through the signer path: alice wraps ms to a key that is NOT the pinned
    // auditor's but labels it with the pinned akid. Bob re-creates the wrap to the real pin.
    let (_, real) = auditor(0xa1, 0xa1);
    let (_, fake_key) = auditor(0xee, 0xa1);
    refused(
        "audit-forged",
        fake_key,
        AuditMode::Required,
        Some(real),
        "audit_wrap_invalid",
    );
}

#[test]
fn a_direct_body_while_the_recipient_requires_audit_is_audit_required() {
    // C1(b): the downgrade. Alice (off) seals the old form; bob (required) refuses it unopened.
    let w = audited_world("audit-downgrade");
    let (_, pins) = auditor(0xa1, 0xa1);
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"x", SendOpts::default()).unwrap();
    let mut bob = signer(&w, "bob", 2);
    bob.set_audit_policy(policy(AuditMode::Required, &[]));
    bob.set_audit_pins(Some(pins));
    let got = bob.pickup(8, 0).unwrap();
    assert!(got.items.is_empty(), "never returned");
    assert_eq!(got.rejected.len(), 1);
    assert_eq!(got.rejected[0].code, "audit_required");
    assert!(bob.journal().open_items().unwrap().is_empty(), "never delivered");
}

/// §6.4 pin source: the signer pins the auditor key only from an `audit_key` entry that is final
/// under a witnessed checkpoint, then checks it against the bus's `audit_key_info` set, and a
/// key outside that set stops sealed sends with `auditor_mismatch`.
#[test]
fn the_signer_pins_the_auditor_key_from_a_final_entry_and_checks_the_bus_set() {
    use ed25519_dalek::SigningKey;
    use plasma_core_core::testkit;
    use plasma_core_proto::checkpoint::{self, Checkpoint, Known};
    use plasma_core_proto::registry::{self, AuditKeyBody, Body, SUBJECT_ADMINS, cose_key_xwing, entry_hash};
    use plasma_core_proto::request::Args;

    let mut w = world("audit-pin");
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
    w.pins.checkpoint_key = Some(ck_known.clone());
    w.pins.witness_keys = vec![w_known.clone()];
    let adm = testkit::admins(BUS, T0 - 86_400);
    let alice_id = testkit::ident("alice", 1);
    let raw = Kem::keygen_derand(&[0x61; 32]).1;
    let pk = cose_key_xwing(&raw);
    {
        let mut bus = w.link.bus.borrow_mut();
        bus.cfg.audit_mode = plasma_core_core::bus::AuditMode::Accept;
        bus.cfg.audit_canary = ["alice".to_string(), "bob".to_string()].into();
        bus.cfg.auditors = vec!["alice".into()];
        bus.cfg.checkpoint_key = Some(ck_known);
        bus.cfg.witness_keys = vec![w_known];
        let k1 = testkit::admin_entry(
            BUS,
            &adm,
            SUBJECT_ADMINS,
            Body::AuditKey(AuditKeyBody {
                pk: pk.clone(),
                blob_hash: [0x61; 32],
                auditor_master: [0x77; 16],
                retiring: None,
            }),
            entry_hash(&adm.bootstrap),
            T0,
        );
        let r = block_on(bus.handle(
            "admin",
            &testkit::request(BUS, &alice_id, Args::Admin { entry: k1 }, 41, T0),
            T0,
            "t",
        ));
        assert!(r.ok, "{r:?}");
    }
    let mut alice = signer(&w, "alice", 1);
    alice.set_audit_policy(policy(AuditMode::Accept, &["alice", "bob"]));

    // the entry is in the chain but not yet under a witnessed checkpoint: nothing is pinned
    alice.pin_audit_keys().unwrap();
    assert!(
        alice.audit_pins().is_none(),
        "a provisional entry is never a pin source"
    );
    let err = alice.send("bob", Kind::Fyi, b"x", SendOpts::default()).unwrap_err();
    assert_eq!(err.code(), "auditor_missing");

    // the auditor checkpoints the ledger, witnessed: now the entry is final and pinned
    {
        let mut bus = w.link.bus.borrow_mut();
        let n = block_on(bus.ledger.head()).unwrap().map(|(i, _)| i + 1).unwrap();
        let leaves: Vec<Vec<u8>> = block_on(bus.ledger.range(0, n))
            .unwrap()
            .into_iter()
            .map(|(_, _, b)| b)
            .collect();
        let refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
        let cp = Checkpoint {
            origin: Checkpoint::origin_for(BUS),
            size: n,
            root: plasma_core_crypto::hash::merkle_root(&refs),
            extensions: vec![],
        };
        let note = checkpoint::cosign(&checkpoint::sign(&cp.text(), "ck", &ck).unwrap(), "w1", &wk, T0 as u64).unwrap();
        let r = block_on(bus.handle(
            "checkpoint_put",
            &testkit::request(BUS, &alice_id, Args::CheckpointPut { note }, 42, T0),
            T0,
            "t",
        ));
        assert!(r.ok, "{r:?}");
    }
    alice.pin_audit_keys().unwrap();
    let pins = alice.audit_pins().cloned().expect("pinned from the final entry");
    assert_eq!(pins.current.akid, registry::kid_of(&pk));
    store_auditor_key(&w, pins.current.akid);
    assert_eq!(pins.current.pk, raw.to_vec());
    assert!(pins.retiring.is_none());
    let sent = alice.send("bob", Kind::Fyi, b"audited", SendOpts::default()).unwrap();
    let env = stored_envelope(&w, &sent.msg_id).unwrap();
    let enc = parse_envelope(&env).unwrap().header.enc.unwrap();
    assert_eq!(
        enc.form,
        EncForm::Framed {
            akid: pins.current.akid
        }
    );

    // a bus whose set lacks the pin: reported at once, and sealed sends refuse
    w.link.knob.set(Knob::EmptyAuditSet);
    let err = alice.pin_audit_keys().unwrap_err();
    assert_eq!(err.code(), "auditor_mismatch");
    let err = alice.send("bob", Kind::Fyi, b"y", SendOpts::default()).unwrap_err();
    assert_eq!(err.code(), "auditor_mismatch");
    // an unreachable bus changes nothing; the bus's set again holding the pin clears it
    w.link.knob.set(Knob::Down);
    assert!(alice.pin_audit_keys().is_err());
    w.link.knob.set(Knob::Live);
    alice.pin_audit_keys().unwrap();
    alice.send("bob", Kind::Fyi, b"z", SendOpts::default()).unwrap();
}
