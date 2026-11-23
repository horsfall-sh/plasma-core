// SPDX-License-Identifier: AGPL-3.0-only

//! `spec/vectors/canary/basic.json` (protocol §10.4): a planted artefact must never read green in
//! the console.
//!
//! The six canary vectors split by who can see the fault. Four are ENVELOPE faults
//! (`envelope`, `signature`, `sender`, `kid`), decided by the bus's `verify` op — the console
//! renders that verdict and holds no registry of its own, so they are exercised end-to-end
//! against a live bus and recorded in `console/README.md`, not here. Two are LEDGER faults that
//! the browser verifier itself must catch, and those are the ones asserted below.
//!
//! `canary-note-wrong-root` cannot be fed to `verify()` as it stands: its `leaves` are opaque
//! strings (`"entry-0"`), while this verifier recomputes the root from signed entry bytes. The
//! root check is therefore asserted the way the vector means it — a validly signed note over a
//! root that is not the root of the leaves.

use std::path::PathBuf;
use plasma_core_console_verify::{KeyPin, VerifyRequest, verify};

fn vectors() -> serde_json::Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/canary/basic.json");
    serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
        .expect("canary/basic.json parses")
}

fn vector(name: &str) -> serde_json::Value {
    let f = vectors();
    let v = f["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("no vector {name}"))
        .clone();
    assert_eq!(v["negative"], true, "{name} must be a negative vector");
    v
}

fn s(v: &serde_json::Value, k: &str) -> String {
    v[k].as_str().unwrap().to_string()
}

fn entries(v: &serde_json::Value) -> Vec<String> {
    v["inputs"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap().to_string())
        .collect()
}

fn req(bus_id: &str, ledger_pk: &str, entries: Vec<String>) -> VerifyRequest {
    let size = entries.len() as u64;
    VerifyRequest {
        bus_id: bus_id.into(),
        ledger_pk: ledger_pk.into(),
        entries,
        first_index: 0,
        size,
        head_hash: None,
        note: None,
        checkpoint_keys: vec![],
        witness_keys: vec![],
    }
}

/// `canary-entry-broken-prev`: both entries carry valid ledger-key signatures and entry 1's `prev`
/// is not SHA-256(entry 0). Every signature green, the chain red — the case a per-entry signature
/// check alone would pass.
#[test]
fn canary_entry_broken_prev_reads_red() {
    let v = vector("canary-entry-broken-prev");
    let i = &v["inputs"];
    let r = verify(&req(&s(i, "bus_id"), &s(i, "ledger_pk"), entries(&v)));

    assert_eq!(r.verified_count, 2, "both signatures are valid in this vector");
    assert_eq!(r.failed_count, 0);
    assert!(!r.chain_ok, "the broken prev link must make the page red");
    assert_eq!(r.entries[0].prev_ok, Some(true), "entry 0 is the genesis link");
    assert_eq!(
        r.entries[1].prev_ok,
        Some(false),
        "entry 1's prev does not match entry 0"
    );
    assert!(r.error.is_none(), "this is a verdict, not a crash");
}

/// A flipped byte inside an otherwise valid entry must fail its signature, and must NOT be
/// reported as a broken chain link: `prev_ok` is null, because an entry that did not verify
/// cannot be used to check the next one's `prev`. "Not checked" and "wrong" are different reds.
#[test]
fn a_flipped_byte_fails_the_signature_and_does_not_guess_the_link() {
    let v = vector("canary-entry-broken-prev");
    let i = &v["inputs"];
    let mut e = entries(&v);
    let mid = e[0].len() / 2;
    let c = e[0].as_bytes()[mid];
    let repl = if c == b'0' { '1' } else { '0' };
    e[0].replace_range(mid..mid + 1, &repl.to_string());

    let r = verify(&req(&s(i, "bus_id"), &s(i, "ledger_pk"), e));
    assert!(!r.chain_ok);
    assert_eq!(r.failed_count, 1, "exactly the tampered entry fails");
    assert!(!r.entries[0].verified);
    assert_eq!(
        r.entries[1].prev_ok, None,
        "the previous entry did not verify, so this link is NOT CHECKED, not OK and not broken"
    );
}

/// `canary-note-wrong-root`: the note is validly signed by the pinned checkpoint key over a root
/// that is not the root of the leaves. The note must read SIGNED (the signature is genuine) and
/// the root must read MISMATCHED — and, with no witness pinned, never witnessed.
#[test]
fn canary_note_wrong_root_reads_signed_but_root_mismatched() {
    use plasma_core_crypto::hash::merkle_root;
    use plasma_core_proto::checkpoint::{self, Known};

    let v = vector("canary-note-wrong-root");
    let i = &v["inputs"];
    let known = Known {
        name: s(i, "checkpoint_name"),
        pubkey: hex::decode(s(i, "checkpoint_pk")).unwrap().try_into().unwrap(),
        sig_type: checkpoint::SIG_TYPE_ED25519,
    };
    let (cp, verified) = checkpoint::verify(&s(i, "note"), std::slice::from_ref(&known))
        .expect("the note's signature is genuine; only its root is a lie");
    assert_eq!(verified.signers, vec![known.name.clone()], "signed by the pinned key");
    assert!(
        verified.witnesses.is_empty(),
        "no witness is pinned, so never witnessed"
    );

    let leaves: Vec<Vec<u8>> = i["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| hex::decode(l.as_str().unwrap()).unwrap())
        .collect();
    let refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
    assert_eq!(cp.size, leaves.len() as u64, "the note covers exactly these leaves");
    assert_ne!(
        merkle_root(&refs),
        cp.root,
        "the recomputed root must not match the signed one: this is the red the console shows"
    );

    // And the console's own rule: a signed-but-unwitnessed note is never rendered as verified.
    let r = verify(&VerifyRequest {
        bus_id: s(i, "bus_id"),
        ledger_pk: "00".repeat(32),
        entries: vec![],
        first_index: 0,
        size: cp.size,
        head_hash: None,
        note: Some(s(i, "note")),
        checkpoint_keys: vec![KeyPin {
            name: known.name.clone(),
            pubkey: s(i, "checkpoint_pk"),
            sig_type: checkpoint::SIG_TYPE_ED25519,
        }],
        witness_keys: vec![],
    });
    assert!(r.checkpoint.present && r.checkpoint.signed);
    assert!(!r.checkpoint.witnessed, "signed is not witnessed");
    assert_eq!(
        r.checkpoint.root_matches, None,
        "no entries were given, so the root is NOT CHECKED — which must never read as agreement"
    );
}

/// The four envelope canaries are the bus's verdict to give, not this crate's. Assert that
/// plainly, so the gap is a documented boundary rather than a hole someone finds later.
#[test]
fn the_envelope_canaries_belong_to_the_bus_not_to_this_verifier() {
    let f = vectors();
    let names: Vec<&str> = f["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "canary-envelope-truncated",
            "canary-envelope-bad-signature",
            "canary-envelope-forged-sender",
            "canary-envelope-unknown-kid",
            "canary-note-wrong-root",
            "canary-entry-broken-prev",
        ],
        "if a canary is added, decide which side of the boundary it falls on"
    );
    for n in &names[..4] {
        let v = vector(n);
        assert!(v["inputs"]["envelope"].is_string());
        assert!(
            v["inputs"].get("entries").is_none() && v["inputs"].get("note").is_none(),
            "{n} is an envelope fault: the console posts it to the bus's verify op"
        );
    }
}
