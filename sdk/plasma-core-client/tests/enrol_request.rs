// SPDX-License-Identifier: AGPL-3.0-only

//! The enrol-request file, and the entry an administrator builds from one.
//!
//! The file is a hand-off between two hosts that share nothing else: the subject's host writes
//! it with `plasma-core-sidecar enrol request`, and `plasma-core-smoke enrol` signs an entry from it with
//! keys the subject never sees. So the tests here are of both
//! halves of that seam — that a file survives the trip byte for byte, that every refusal
//! `check` owes happens *before* a signature could exist, and that the entry built from a good
//! file is one the §9.3 chain verifier accepts and leaves the subject active with those keys.

use ciborium::Value;
use ed25519_dalek::SigningKey;
use plasma_core_client::enrol_request::{EnrolRequest, FUTURE_SLACK, RequestError};
use plasma_core_client::keys::Keys;
use plasma_core_crypto::canonical;
use plasma_core_proto::IdentityStatus;
use plasma_core_proto::registry::{
    self, Admin, AdminSet, Body, Entry, RegOp, SUBJECT_ADMINS, entry_hash, kid_of, sign_entry, verify_admins_chain,
    verify_subject_chain,
};

const BUS: &str = "test-bus";
const T0: i64 = 1_762_000_000;

struct AdminKey {
    id: String,
    sk: SigningKey,
    kid: [u8; 16],
    cose: Vec<u8>,
}

fn admin(n: u8) -> AdminKey {
    let sk = SigningKey::from_bytes(&[n; 32]);
    let cose = registry::cose_key_ed25519(&sk.verifying_key().to_bytes());
    AdminKey {
        id: format!("admin{n}"),
        kid: kid_of(&cose),
        sk,
        cose,
    }
}

/// A one-entry admins chain at threshold 2, and the pin an operator would hold for it.
fn admins(a0: &AdminKey, a1: &AdminKey) -> (Vec<AdminSet>, Vec<u8>) {
    let e = Entry {
        op: RegOp::Admins,
        subject: SUBJECT_ADMINS.into(),
        body: Body::Admins {
            roster: None,
            t: 2,
            members: vec![
                Admin {
                    id: a0.id.clone(),
                    sig_key: a0.cose.clone(),
                },
                Admin {
                    id: a1.id.clone(),
                    sig_key: a1.cose.clone(),
                },
            ],
        },
        prev: None,
        ts: T0,
        by: vec![a0.id.clone(), a1.id.clone()],
    };
    let signed = sign_entry(&e, BUS, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).expect("the admins entry signs");
    let pin = entry_hash(&signed);
    let sets = verify_admins_chain(std::slice::from_ref(&signed), &pin, BUS).expect("the admins chain verifies");
    (sets, signed)
}

fn subject_keys(seed: u8) -> Keys {
    Keys::from_master(&[seed; 32])
}

/// What `plasma-core-sidecar enrol request` writes, as this crate's type.
fn request(k: &Keys, subject: &str, ts: i64) -> EnrolRequest {
    EnrolRequest {
        bus_id: BUS.to_string(),
        subject: subject.to_string(),
        sig_key: k.sig_cose(),
        kem_key: k.kem_cose(),
        kid_sig: k.kid_sig(),
        kid_kem: k.kid_kem(),
        att: vec![0],
        ts,
        pop: k.pop(subject, ts, BUS).expect("the subject can prove its own key"),
    }
}

/// The admin side of `plasma-core-smoke enrol`, as the tool builds it.
fn enrol_entry(a0: &AdminKey, a1: &AdminKey, r: &EnrolRequest) -> Vec<u8> {
    let e = Entry {
        op: RegOp::Enrol,
        subject: r.subject.clone(),
        body: Body::Enrol {
            sig_key: r.sig_key.clone(),
            kem_key: r.kem_key.clone(),
            att: r.att.clone(),
            pop: r.pop.clone(),
        },
        prev: None,
        ts: r.ts,
        by: vec![a0.id.clone(), a1.id.clone()],
    };
    sign_entry(&e, BUS, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).expect("the enrol entry signs")
}

fn status_entry(a0: &AdminKey, a1: &AdminKey, subject: &str, body: Body, prev: [u8; 32], ts: i64) -> Vec<u8> {
    let e = Entry {
        op: body.op(),
        subject: subject.to_string(),
        body,
        prev: Some(prev),
        ts,
        by: vec![a0.id.clone(), a1.id.clone()],
    };
    sign_entry(&e, BUS, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).expect("the status entry signs")
}

fn check(r: &EnrolRequest) -> Result<(), RequestError> {
    r.check(BUS, T0, 86_400)
}

fn why(r: &EnrolRequest) -> String {
    match check(r) {
        Ok(()) => panic!("this request should have been refused"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn a_request_survives_the_file_byte_for_byte() {
    let k = subject_keys(7);
    let r = request(&k, "bob", T0);
    let bytes = r.encode().expect("a request encodes");
    let back = EnrolRequest::parse(&bytes).expect("and parses");
    assert_eq!(back, r, "every field must come back as it went in");
    assert_eq!(
        back.encode().expect("and re-encodes"),
        bytes,
        "canonical means the same pairs give the same bytes, so a re-encode is the same file"
    );
    check(&back).expect("a request this crate wrote is one it will sign");
}

#[test]
fn the_entry_built_from_a_request_enrols_the_subject_with_those_keys() {
    let (a0, a1) = (admin(1), admin(2));
    let (sets, _) = admins(&a0, &a1);
    let k = subject_keys(7);
    let r = request(&k, "bob", T0);
    check(&r).expect("the request checks out");

    let signed = enrol_entry(&a0, &a1, &r);
    let st = verify_subject_chain("bob", std::slice::from_ref(&signed), &sets, BUS).expect("§9.3 accepts the entry");

    assert_eq!(st.status, IdentityStatus::Active);
    assert_eq!(st.last_hash, Some(entry_hash(&signed)));
    assert_eq!(
        st.current_sig().expect("an active subject has a signing key").public,
        k.sig_public().to_vec(),
        "the subject's own key, not one the admin chose"
    );
    assert_eq!(st.current_sig().unwrap().kid, r.kid_sig);
    assert_eq!(st.current_kem().expect("and a KEM key").public, k.kem_public().to_vec());
    assert_eq!(st.current_kem().unwrap().kid, r.kid_kem);
}

#[test]
fn suspend_then_reactivate_moves_the_status_and_puts_it_back() {
    let (a0, a1) = (admin(1), admin(2));
    let (sets, _) = admins(&a0, &a1);
    let k = subject_keys(9);
    let r = request(&k, "bob", T0);
    let enrolled = enrol_entry(&a0, &a1, &r);

    let suspended = status_entry(
        &a0,
        &a1,
        "bob",
        Body::Suspend {
            reason: "operator".into(),
        },
        entry_hash(&enrolled),
        T0 + 10,
    );
    let chain = vec![enrolled.clone(), suspended.clone()];
    let st = verify_subject_chain("bob", &chain, &sets, BUS).expect("a suspend by both admins is §9.3-legal");
    assert_eq!(st.status, IdentityStatus::Suspended);
    assert_eq!(st.last_hash, Some(entry_hash(&suspended)));

    let back = status_entry(
        &a0,
        &a1,
        "bob",
        Body::Reactivate {
            reason: "rolled back".into(),
        },
        entry_hash(&suspended),
        T0 + 20,
    );
    let chain = vec![enrolled, suspended, back.clone()];
    let st = verify_subject_chain("bob", &chain, &sets, BUS).expect("and a reactivate lifts it");
    assert_eq!(st.status, IdentityStatus::Active);
    assert_eq!(st.last_hash, Some(entry_hash(&back)));
    assert_eq!(
        st.current_sig().expect("the keys are untouched by a suspend").kid,
        r.kid_sig
    );
}

#[test]
fn a_request_for_another_bus_is_refused() {
    let k = subject_keys(7);
    let mut r = request(&k, "bob", T0);
    r.bus_id = "other-bus".into();
    // The PoP is bound to the bus id too, but the bus id is checked first: the operator needs to
    // be told they have the wrong file, not that a signature failed.
    assert!(why(&r).contains("names bus"), "{}", why(&r));
}

#[test]
fn a_kid_that_is_not_its_key_is_refused() {
    let k = subject_keys(7);
    let other = subject_keys(8);

    let mut r = request(&k, "bob", T0);
    r.kid_sig = other.kid_sig();
    assert!(why(&r).contains("kid_sig is"), "{}", why(&r));

    let mut r = request(&k, "bob", T0);
    r.kid_kem = other.kid_kem();
    assert!(why(&r).contains("kid_kem is"), "{}", why(&r));

    // And a key swapped for another real key, leaving the kid behind: the same disagreement
    // seen from the other side, which is what a tampered file looks like.
    let mut r = request(&k, "bob", T0);
    r.sig_key = other.sig_cose();
    assert!(why(&r).contains("kid_sig is"), "{}", why(&r));
}

#[test]
fn a_pop_for_another_subject_is_refused() {
    let k = subject_keys(7);
    let mut r = request(&k, "bob", T0);
    r.pop = k.pop("eve", T0, BUS).expect("eve's pop under bob's key");
    assert!(why(&r).contains("pop does not verify"), "{}", why(&r));

    // Nor may a stale request be re-dated into range: the PoP covers `ts`.
    let mut r = request(&k, "bob", T0 - 200_000);
    r.ts = T0;
    assert!(why(&r).contains("pop does not verify"), "{}", why(&r));
}

#[test]
fn a_request_that_is_too_old_or_from_the_future_is_refused() {
    let k = subject_keys(7);

    let stale = request(&k, "bob", T0 - 86_401);
    assert!(why(&stale).contains("old (limit"), "{}", why(&stale));
    // `--max-age 0` turns the age limit off, and nothing else about the file changes.
    stale.check(BUS, T0, 0).expect("no limit means no age refusal");
    // A negative limit is a mistake, not a second way to say "off".
    let neg = stale
        .check(BUS, T0, -1)
        .expect_err("a negative limit is refused")
        .to_string();
    assert!(neg.contains("is negative"), "{neg}");

    let ahead = request(&k, "bob", T0 + FUTURE_SLACK + 1);
    assert!(why(&ahead).contains("ahead of this clock"), "{}", why(&ahead));
    // Inside the slack a subject's clock may differ from the admin's without a ceremony.
    request(&k, "bob", T0 + FUTURE_SLACK)
        .check(BUS, T0, 86_400)
        .expect("a few minutes of clock skew is not a refusal");
}

#[test]
fn a_subject_name_the_protocol_will_not_take_is_refused() {
    let k = subject_keys(7);
    for name in ["", "admins", "has a space", "../etc/passwd"] {
        let r = request(&k, name, T0);
        assert!(
            why(&r).contains("not a usable identity"),
            "{name:?} must be refused: {}",
            why(&r)
        );
    }
}

#[test]
fn a_file_that_is_not_the_canonical_encoding_is_refused() {
    let k = subject_keys(7);
    let r = request(&k, "bob", T0);
    let bytes = r.encode().expect("a request encodes");

    // The same pairs, written in the wrong order. Strict decoding is what makes the file's bytes
    // a function of its contents, which is what lets two hosts compare them at all.
    let Value::Map(mut pairs) = canonical::decode_strict(&bytes).expect("the canonical file decodes") else {
        panic!("a request is a map")
    };
    pairs.reverse();
    let mut scrambled = Vec::new();
    ciborium::ser::into_writer(&Value::Map(pairs), &mut scrambled).expect("ciborium writes it as given");
    assert_ne!(scrambled, bytes, "the reversed order must be different bytes");
    match EnrolRequest::parse(&scrambled) {
        Err(RequestError::Codec(_)) => {}
        other => panic!("a non-canonical file must be a codec refusal, got {other:?}"),
    }

    // And a truncated file, which is what a half-written copy looks like.
    assert!(EnrolRequest::parse(&bytes[..bytes.len() / 2]).is_err());
    assert!(EnrolRequest::parse(&[]).is_err());
}

#[test]
fn a_request_missing_a_field_or_from_another_version_is_refused() {
    let k = subject_keys(7);
    let r = request(&k, "bob", T0);
    let bytes = r.encode().expect("a request encodes");
    let Value::Map(pairs) = canonical::decode_strict(&bytes).expect("decodes") else {
        panic!("a request is a map")
    };

    let rewrite = |pairs: Vec<(Value, Value)>| {
        let raw = canonical::encode(&Value::Map(pairs)).expect("re-encodes canonically");
        EnrolRequest::parse(&raw)
    };

    for drop in ["pop", "sig_key", "ts", "subject"] {
        let kept: Vec<_> = pairs
            .iter()
            .filter(|(k, _)| k.as_text() != Some(drop))
            .cloned()
            .collect();
        let e = rewrite(kept).expect_err("a missing field is a refusal");
        assert!(e.to_string().contains(drop), "the refusal must name {drop}: {e}");
    }

    let bumped: Vec<_> = pairs
        .iter()
        .map(|(k, v)| {
            if k.as_text() == Some("v") {
                (k.clone(), Value::Integer(2.into()))
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect();
    let e = rewrite(bumped).expect_err("a version this crate does not write is a refusal");
    assert!(e.to_string().contains('2'), "{e}");
}

/// Moving the codec out of `plasma-core-sidecar` must not change one byte of the
/// file, because a request written by an older sidecar is still a request an admin must be able
/// to sign. The map below is the hand-written one this module replaced, copied verbatim from
/// `sdk/plasma-core-sidecar/src/admin.rs` as it stood before the move.
#[test]
fn the_file_is_the_same_bytes_the_hand_written_map_wrote() {
    let k = subject_keys(7);
    let (id, bus_id, att, ts) = ("bob", BUS, vec![0u8], T0);
    let pop = k.pop(id, ts, bus_id).expect("the pop");

    let text = |s: &str| Value::Text(s.to_string());
    let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
    let before = canonical::encode(&Value::Map(vec![
        (text("v"), Value::Integer(1u8.into())),
        (text("bus_id"), text(bus_id)),
        (text("subject"), text(id)),
        (text("sig_key"), bytes(&k.sig_cose())),
        (text("kem_key"), bytes(&k.kem_cose())),
        (text("kid_sig"), bytes(&k.kid_sig())),
        (text("kid_kem"), bytes(&k.kid_kem())),
        (text("att"), bytes(&att)),
        (text("ts"), Value::Integer(ts.into())),
        (text("pop"), bytes(&pop)),
    ]))
    .expect("the old encoder");

    let after = EnrolRequest {
        bus_id: bus_id.to_string(),
        subject: id.to_string(),
        sig_key: k.sig_cose(),
        kem_key: k.kem_cose(),
        kid_sig: k.kid_sig(),
        kid_kem: k.kid_kem(),
        att,
        ts,
        pop,
    }
    .encode()
    .expect("the shared encoder");

    assert_eq!(
        hex::encode(&after),
        hex::encode(&before),
        "the request file's bytes are frozen: same fields, same types, same canonical order"
    );
}
