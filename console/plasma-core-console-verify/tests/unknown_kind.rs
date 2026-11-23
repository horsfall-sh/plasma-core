// SPDX-License-Identifier: AGPL-3.0-only

//! A-119 contract 8.4: a signed entry of a kind this build does not know is verified, chained
//! and shown as `unknown`. It is never a red row, and it never hides a real fault.

use ciborium::Value;
use ed25519_dalek::SigningKey;
use plasma_core_console_verify::{UNKNOWN_KIND, VerifyRequest, VerifyResult, verify};
use plasma_core_crypto::{canonical, sign};
use plasma_core_proto::ledger::{self, Entry, Ev};

const BUS: &str = "bus";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn entry(i: u64, prev: [u8; 32]) -> Entry {
    Entry {
        i,
        prev,
        ts: 1_800_000_000 + i as i64,
        ev: Ev::Send,
        actor: "sara".into(),
        peer: Some("inbox:quinn".into()),
        txn: Some([1; 16]),
        step: Some(1),
        seq: Some(i + 1),
        msg: Some([2; 32]),
        bh: Some([3; 32]),
        blen: Some(29),
        outcome: "ok".into(),
        labels: vec![],
        ref_: None,
        claimed: None,
        count: None,
    }
}

fn known(i: u64, prev: [u8; 32]) -> Vec<u8> {
    entry(i, prev).sign(&key(), &[9; 16], BUS).unwrap()
}

/// An entry the ledger key signed whose kind is `kind`, which `Entry` itself refuses to write.
fn of_kind(kind: &str, i: u64, prev: [u8; 32]) -> Vec<u8> {
    let Value::Map(mut fields) = entry(i, prev).to_value() else {
        unreachable!("an entry is a map")
    };
    let ev = fields.iter_mut().find(|(k, _)| *k == Value::Integer(5.into())).unwrap();
    ev.1 = Value::Text(kind.into());
    let payload = canonical::encode(&Value::Map(fields)).unwrap();
    let aad = plasma_core_crypto::domain(BUS, "ledger");
    sign::sign1(&key(), &[9; 16], &sign::content_type("ledger"), &aad, &payload).unwrap()
}

fn verified(entries: &[Vec<u8>]) -> VerifyResult {
    verify(&VerifyRequest {
        bus_id: BUS.into(),
        ledger_pk: hex::encode(key().verifying_key().to_bytes()),
        entries: entries.iter().map(hex::encode).collect(),
        first_index: 0,
        size: entries.len() as u64,
        head_hash: None,
        note: None,
        checkpoint_keys: vec![],
        witness_keys: vec![],
    })
}

#[test]
fn an_unknown_kind_verifies_and_keeps_the_chain() {
    let e0 = known(0, [0; 32]);
    let e1 = of_kind("a_kind_from_the_future", 1, ledger::entry_hash(&e0));
    let e2 = known(2, ledger::entry_hash(&e1));
    let r = verified(&[e0, e1, e2]);

    assert!(r.chain_ok, "the page is sound: {:?}", r.entries[1].error);
    assert_eq!((r.verified_count, r.unknown_count, r.failed_count), (3, 1, 0));

    let unknown = &r.entries[1];
    assert!(unknown.verified);
    assert_eq!(unknown.ev.as_deref(), Some(UNKNOWN_KIND));
    assert_eq!(unknown.prev_ok, Some(true));
    assert_eq!(unknown.ts, Some(1_800_000_001));
    assert!(
        unknown.actor.is_none() && unknown.peer.is_none() && unknown.outcome.is_none(),
        "fields whose meaning is not known here are not read"
    );
    assert_eq!(r.entries[2].prev_ok, Some(true), "the entry after it links to its hash");
}

#[test]
fn an_unknown_kind_with_a_broken_link_is_still_red() {
    let e0 = known(0, [0; 32]);
    let e1 = of_kind("a_kind_from_the_future", 1, [4; 32]);
    let r = verified(&[e0, e1]);

    assert!(!r.chain_ok);
    assert_eq!(r.entries[1].prev_ok, Some(false));
    assert_eq!(r.failed_count, 0, "its signature is good; the link is what failed");
}

#[test]
fn an_unknown_kind_under_another_key_does_not_verify() {
    let e0 = known(0, [0; 32]);
    let mut e1 = of_kind("a_kind_from_the_future", 1, ledger::entry_hash(&e0));
    let last = e1.len() - 1;
    e1[last] ^= 1;
    let r = verified(&[e0, e1]);

    assert!(!r.chain_ok);
    assert!(!r.entries[1].verified);
    assert_eq!((r.unknown_count, r.failed_count), (0, 1));
}
