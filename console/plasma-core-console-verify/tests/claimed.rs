// SPDX-License-Identifier: AGPL-3.0-only

//! An unauthenticated caller's name reaches the page only as a claim.
//!
//! When a message fails before its signature verifies, the bus writes one `deny_summary` with
//! `actor = unauthenticated` and the name the caller gave in `claimed`. The Security tab needs
//! that name, and it must never mistake it for who acted.

use ed25519_dalek::SigningKey;
use plasma_core_console_verify::{VerifyRequest, verify};
use plasma_core_proto::ledger::{Entry, Ev, UNAUTHENTICATED};

const BUS: &str = "single-box";

fn deny_summary(claimed: &str, count: u64) -> Entry {
    Entry {
        i: 0,
        prev: [0; 32],
        ts: 1_800_000_000,
        ev: Ev::DenySummary,
        actor: UNAUTHENTICATED.into(),
        peer: None,
        txn: None,
        step: None,
        seq: None,
        msg: None,
        bh: None,
        blen: None,
        outcome: "bad_signature".into(),
        labels: vec![],
        ref_: None,
        claimed: Some(claimed.into()),
        count: Some(count),
    }
}

#[test]
fn a_claimed_name_is_reported_as_a_claim_and_never_as_the_actor() {
    let sk = SigningKey::from_bytes(&[7; 32]);
    let signed = deny_summary("sara", 3).sign(&sk, &[9; 16], BUS).unwrap();
    let result = verify(&VerifyRequest {
        bus_id: BUS.into(),
        ledger_pk: hex::encode(sk.verifying_key().to_bytes()),
        entries: vec![hex::encode(&signed)],
        first_index: 0,
        size: 1,
        head_hash: None,
        note: None,
        checkpoint_keys: vec![],
        witness_keys: vec![],
    });

    let e = &result.entries[0];
    assert!(e.verified, "the fixture must verify: {:?}", e.error);
    assert_eq!(e.claimed.as_deref(), Some("sara"));
    assert_eq!(
        e.actor.as_deref(),
        Some(UNAUTHENTICATED),
        "the claim must not become the actor"
    );
    assert_eq!(e.count, Some(3), "a summary stands for `count` denials, not one");
}
