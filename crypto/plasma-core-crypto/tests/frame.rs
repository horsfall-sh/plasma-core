// SPDX-License-Identifier: AGPL-3.0-only

//! Sealed frames (protocol §6.4, §12.3): round trips, the recipient's auditor-wrap check, and
//! the negatives review findings F1/F9 asked for.
#![cfg(feature = "seal")]

use plasma_core_crypto::Error;
use plasma_core_crypto::frame::{self, Frame, Reader};
use plasma_core_crypto::kem::{Default as K, HybridKem};
use plasma_core_crypto::seal;

fn kp(b: u8) -> ([u8; 32], Vec<u8>, [u8; 16]) {
    let (dk, ek) = K::keygen_derand(&[b; 32]);
    (*dk, ek, [b; 16])
}

const BUS: &str = "testbus";
const SND: &str = "alice";
const RCP: &str = "inbox:bob";

struct Fx {
    bob: ([u8; 32], Vec<u8>, [u8; 16]),
    aud: ([u8; 32], Vec<u8>, [u8; 16]),
    ms: [u8; 32],
    aad: Vec<u8>,
    info_c: Vec<u8>,
}

fn fx() -> Fx {
    let aud = kp(0xa1);
    Fx {
        bob: kp(0x0b),
        info_c: frame::inbox_content_info(BUS, SND, RCP, &aud.2),
        aud,
        ms: [7; 32],
        aad: seal::slot_aad(&[9; 16], 1, 1, SND, RCP).unwrap(),
    }
}

fn wi(rkid: &[u8; 16]) -> Vec<u8> {
    frame::inbox_wrap_info(BUS, SND, RCP, rkid)
}

fn seal_ok(f: &Fx, pt: &[u8]) -> Frame {
    let readers = [
        Reader {
            rkid: f.bob.2,
            ek: &f.bob.1,
        },
        Reader {
            rkid: f.aud.2,
            ek: &f.aud.1,
        },
    ];
    frame::seal_frame::<K>(&f.ms, &readers, &f.info_c, "content", wi, &f.aad, pt).unwrap()
}

#[test]
fn both_readers_open_the_same_plaintext_and_the_frame_round_trips() {
    let f = fx();
    let fr = seal_ok(&f, b"hello");
    assert_eq!(Frame::decode(&fr.encode().unwrap()).unwrap(), fr);
    for (dk, rkid) in [(&f.bob.0, &f.bob.2), (&f.aud.0, &f.aud.2)] {
        let (ms, pt) =
            frame::open_frame_unchecked::<K>(dk, rkid, &fr, &f.info_c, "content", &wi(rkid), &f.aad).unwrap();
        assert_eq!(pt.as_slice(), b"hello");
        assert_eq!(*ms, f.ms);
    }
}

#[test]
fn sealing_is_deterministic_in_ms() {
    let f = fx();
    assert_eq!(seal_ok(&f, b"x").encode().unwrap(), seal_ok(&f, b"x").encode().unwrap());
}

#[test]
fn recipient_accepts_an_honest_auditor_wrap() {
    let f = fx();
    let fr = seal_ok(&f, b"hi");
    let (ms, _) =
        frame::open_frame_unchecked::<K>(&f.bob.0, &f.bob.2, &fr, &f.info_c, "content", &wi(&f.bob.2), &f.aad).unwrap();
    frame::check_wrap::<K>(
        &ms,
        &fr,
        &Reader {
            rkid: f.aud.2,
            ek: &f.aud.1,
        },
        &wi(&f.aud.2),
        &f.aad,
    )
    .unwrap();
}

#[test]
fn auditor_wrap_with_another_seed_is_caught_by_the_recipient() {
    // F1: the true seed for bob, a different seed for the auditor.
    let f = fx();
    let mut fr = seal_ok(&f, b"hi");
    let other = [8u8; 32];
    let (enc, ct) = seal::seal::<K>(
        &f.aud.1,
        &wi(&f.aud.2),
        &f.aad,
        &other,
        &frame::eseed(&other, &frame::wrap_label(&f.aud.2)),
    )
    .unwrap();
    let w = fr.wraps.iter_mut().find(|w| w.rkid == f.aud.2).unwrap();
    (w.enc, w.ct) = (enc, ct);
    let (ms, pt) =
        frame::open_frame_unchecked::<K>(&f.bob.0, &f.bob.2, &fr, &f.info_c, "content", &wi(&f.bob.2), &f.aad).unwrap();
    assert_eq!(pt.as_slice(), b"hi", "bob still reads it");
    let r = frame::check_wrap::<K>(
        &ms,
        &fr,
        &Reader {
            rkid: f.aud.2,
            ek: &f.aud.1,
        },
        &wi(&f.aud.2),
        &f.aad,
    );
    assert_eq!(r, Err(Error::AuditWrapInvalid));
}

#[test]
fn auditor_wrap_randomly_encapsulated_is_caught() {
    // the right seed, but not derived from ms: still refused, the rule is byte equality
    let f = fx();
    let mut fr = seal_ok(&f, b"hi");
    let (enc, ct) = seal::seal::<K>(&f.aud.1, &wi(&f.aud.2), &f.aad, &f.ms, &[3; 64]).unwrap();
    let w = fr.wraps.iter_mut().find(|w| w.rkid == f.aud.2).unwrap();
    (w.enc, w.ct) = (enc, ct);
    let (ms, _) =
        frame::open_frame_unchecked::<K>(&f.bob.0, &f.bob.2, &fr, &f.info_c, "content", &wi(&f.bob.2), &f.aad).unwrap();
    assert_eq!(
        frame::check_wrap::<K>(
            &ms,
            &fr,
            &Reader {
                rkid: f.aud.2,
                ek: &f.aud.1
            },
            &wi(&f.aud.2),
            &f.aad
        ),
        Err(Error::AuditWrapInvalid)
    );
}

#[test]
fn missing_auditor_wrap_is_caught() {
    let f = fx();
    let mut fr = seal_ok(&f, b"hi");
    fr.wraps.retain(|w| w.rkid != f.aud.2);
    let (ms, _) =
        frame::open_frame_unchecked::<K>(&f.bob.0, &f.bob.2, &fr, &f.info_c, "content", &wi(&f.bob.2), &f.aad).unwrap();
    assert_eq!(
        frame::check_wrap::<K>(
            &ms,
            &fr,
            &Reader {
                rkid: f.aud.2,
                ek: &f.aud.1
            },
            &wi(&f.aud.2),
            &f.aad
        ),
        Err(Error::AuditWrapInvalid)
    );
}

#[test]
fn content_not_derived_from_ms_is_refused() {
    let f = fx();
    let mut fr = seal_ok(&f, b"hi");
    let (_dk, pk_m) = K::keygen_derand(&f.ms);
    let (enc_c, ct_c) = seal::seal::<K>(&pk_m, &f.info_c, &f.aad, b"hi", &[4; 64]).unwrap();
    (fr.enc_c, fr.ct_c) = (enc_c, ct_c);
    let r = frame::open_frame_unchecked::<K>(&f.bob.0, &f.bob.2, &fr, &f.info_c, "content", &wi(&f.bob.2), &f.aad);
    assert_eq!(r.unwrap_err(), Error::AuditWrapInvalid);
}

#[test]
fn domain_separation_topic_content_info_does_not_open() {
    let f = fx();
    let readers = [Reader {
        rkid: f.bob.2,
        ek: &f.bob.1,
    }];
    let topic_info = format!(
        "{}{BUS}/topic-content/{SND}/k/00",
        String::from_utf8(plasma_core_crypto::domain_prefix()).unwrap()
    );
    let fr = frame::seal_frame::<K>(&f.ms, &readers, topic_info.as_bytes(), "content", wi, &f.aad, b"x").unwrap();
    let r = frame::open_frame_unchecked::<K>(&f.bob.0, &f.bob.2, &fr, &f.info_c, "content", &wi(&f.bob.2), &f.aad);
    assert_eq!(r.unwrap_err(), Error::Open);
}

#[test]
fn wrong_slot_aad_does_not_open() {
    let f = fx();
    let fr = seal_ok(&f, b"x");
    let aad2 = seal::slot_aad(&[9; 16], 2, 1, SND, RCP).unwrap();
    assert_eq!(
        frame::open_frame_unchecked::<K>(&f.bob.0, &f.bob.2, &fr, &f.info_c, "content", &wi(&f.bob.2), &aad2)
            .unwrap_err(),
        Error::Open
    );
}

#[test]
fn decode_refuses_bad_shapes() {
    let f = fx();
    let fr = seal_ok(&f, b"x");
    let mut unsorted = fr.clone();
    unsorted.wraps.reverse();
    let mut dup = fr.clone();
    dup.wraps[1] = dup.wraps[0].clone();
    let mut none = fr.clone();
    none.wraps.clear();
    for bad in [unsorted, dup, none] {
        assert!(matches!(Frame::decode(&bad.encode().unwrap()), Err(Error::BadFrame(_))));
    }
    assert!(Frame::decode(&[0x80]).is_err());
}

#[test]
fn reader_without_a_wrap_is_bad_frame() {
    let f = fx();
    let fr = seal_ok(&f, b"x");
    let eve = kp(0xee);
    assert!(matches!(
        frame::open_frame_unchecked::<K>(&eve.0, &eve.2, &fr, &f.info_c, "content", &wi(&eve.2), &f.aad),
        Err(Error::BadFrame(_))
    ));
}

#[test]
fn eseed_labels_are_distinct() {
    let ms = [1u8; 32];
    assert_ne!(*frame::eseed(&ms, "content"), *frame::eseed(&ms, "topic-content"));
    assert_ne!(*frame::eseed(&ms, "wrap/00"), *frame::eseed(&ms, "wrap/01"));
}

#[test]
fn the_checked_open_refuses_a_missing_or_forged_auditor_wrap() {
    let f = fx();
    let aud = Reader {
        rkid: f.aud.2,
        ek: &f.aud.1,
    };
    let open =
        |fr: &Frame| frame::open_frame_checked::<K>(&f.bob.0, &f.bob.2, fr, &f.info_c, "content", wi, &f.aad, &aud);
    assert_eq!(open(&seal_ok(&f, b"hi")).unwrap().as_slice(), b"hi");

    let mut missing = seal_ok(&f, b"hi");
    missing.wraps.retain(|w| w.rkid != f.aud.2);
    assert_eq!(open(&missing), Err(Error::AuditWrapInvalid));

    let mut forged = seal_ok(&f, b"hi");
    let other = [8u8; 32];
    let (enc, ct) = seal::seal::<K>(
        &f.aud.1,
        &wi(&f.aud.2),
        &f.aad,
        &other,
        &frame::eseed(&other, &frame::wrap_label(&f.aud.2)),
    )
    .unwrap();
    let w = forged.wraps.iter_mut().find(|w| w.rkid == f.aud.2).unwrap();
    (w.enc, w.ct) = (enc, ct);
    assert_eq!(open(&forged), Err(Error::AuditWrapInvalid));
}

#[test]
fn an_auditor_wrap_transplanted_from_another_frame_is_caught() {
    // N3: frame A's auditor wrap is a valid wrap of A's ms; moved into frame B it must not pass.
    let f = fx();
    let mut g = fx();
    g.ms = [9; 32];
    let a = seal_ok(&g, b"hi");
    let mut b = seal_ok(&f, b"hi");
    let from_a = a.wraps.iter().find(|w| w.rkid == f.aud.2).unwrap().clone();
    let w = b.wraps.iter_mut().find(|w| w.rkid == f.aud.2).unwrap();
    *w = from_a;
    let aud = Reader {
        rkid: f.aud.2,
        ek: &f.aud.1,
    };
    let (ms, _) =
        frame::open_frame_unchecked::<K>(&f.bob.0, &f.bob.2, &b, &f.info_c, "content", &wi(&f.bob.2), &f.aad).unwrap();
    assert_eq!(
        frame::check_wrap::<K>(&ms, &b, &aud, &wi(&f.aud.2), &f.aad),
        Err(Error::AuditWrapInvalid)
    );
    assert_eq!(
        frame::open_frame_checked::<K>(&f.bob.0, &f.bob.2, &b, &f.info_c, "content", wi, &f.aad, &aud),
        Err(Error::AuditWrapInvalid)
    );
}
