// SPDX-License-Identifier: AGPL-3.0-only

//! F-198: on the integration proto, a ledger page carries the space kinds of the A-120 spaces spec
//! (§5.5). The console verifies and chains them and shows each by its kind, and never puts any
//! of a space entry's body in the view.

use ed25519_dalek::SigningKey;
use plasma_core_console_verify::{UNKNOWN_KIND, VerifyRequest, VerifyResult, verify};
use plasma_core_proto::ledger::space::{Body, Leave, SpKind, SpaceEntry};
use plasma_core_proto::ledger::{self, Entry, Ev};

const BUS: &str = "bus";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn send(i: u64, prev: [u8; 32]) -> Vec<u8> {
    let e = Entry {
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
    };
    e.sign(&key(), &[9; 16], BUS).unwrap()
}

fn leave(i: u64, prev: [u8; 32]) -> Vec<u8> {
    let e = SpaceEntry {
        i,
        prev,
        ts: 1_800_000_000 + i as i64,
        actor: "quinn".into(),
        outcome: "ok".into(),
        labels: vec![],
        body: Body::Leave(Leave {
            space: [4; 32],
            seq: 7,
            version: [5; 32],
            rights: vec!["read".into()],
            ownerless: false,
            prev: [6; 32],
        }),
    };
    e.sign(&key(), &[9; 16], BUS).unwrap()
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
fn a_space_entry_verifies_keeps_the_chain_and_shows_only_its_header() {
    let e0 = send(0, [0; 32]);
    let e1 = leave(1, ledger::entry_hash(&e0));
    let e2 = send(2, ledger::entry_hash(&e1));
    let r = verified(&[e0, e1, e2]);

    assert!(r.chain_ok, "the page is sound: {:?}", r.entries[1].error);
    assert_eq!(
        (r.verified_count, r.unknown_count, r.failed_count),
        (3, 0, 0),
        "a known kind"
    );

    let v = &r.entries[1];
    assert!(v.verified);
    assert_eq!(v.prev_ok, Some(true));
    assert_eq!(v.ev.as_deref(), Some("leave"));
    assert_eq!(
        (v.ts, v.actor.as_deref(), v.outcome.as_deref()),
        (Some(1_800_000_001), Some("quinn"), Some("ok"))
    );
    assert!(
        v.peer.is_none() && v.txn.is_none() && v.seq.is_none() && v.msg.is_none() && v.r#ref.is_none(),
        "nothing of the body is put in the view"
    );
    assert_eq!(r.entries[2].prev_ok, Some(true), "the entry after it links to its hash");
}

/// The index tells traffic from activity by the `ev` string alone, and space kinds share that
/// string with the main kinds. If a space kind were ever named like a main kind ("send",
/// "deliver", "call" ...), the index would count it as traffic. This keeps the two name sets
/// apart.
#[test]
fn no_space_kind_is_named_like_a_main_kind() {
    for space_kind in SpKind::ALL {
        for main_kind in Ev::ALL {
            assert_ne!(
                space_kind.as_str(),
                main_kind.as_str(),
                "a space kind shares its name with a main kind"
            );
        }
    }
}

/// The console shows a signed entry of a kind it does not know as [`UNKNOWN_KIND`]. If a known
/// kind, space or main, were ever named so, the page could not tell it from one this build
/// does not know.
#[test]
fn no_known_kind_is_named_like_the_unknown_kind() {
    let space = SpKind::ALL.iter().map(|k| k.as_str());
    let main = Ev::ALL.iter().map(|k| k.as_str());
    for name in space.chain(main) {
        assert_ne!(name, UNKNOWN_KIND, "a known kind is named like the unknown kind");
    }
}
