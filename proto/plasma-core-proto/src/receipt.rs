// SPDX-License-Identifier: AGPL-3.0-only

//! §9.3 validity at receipt (Q2-10). A receiver judges a kid's status when it verifies, not at
//! the envelope's `ts`. An envelope under a kid that is now retired or revoked verifies only when
//! the witnessed ledger puts its `send` entry before the registry entry that changed the kid's
//! status. The order of two entries in a witnessed log is fixed, so a key that leaked after the
//! change cannot place a backdated envelope before it.
//!
//! The pieces are kept here, in a crate with no I/O, so the rule is tested where it is written.
//! The signer feeds it the `pickup` proof and note and the registry view's proven indices.

use crate::Error;
use crate::checkpoint::{self, Known};
use crate::ledger::{self, Ev};
use ciborium::Value;
use plasma_core_crypto::merkle::verify_inclusion;

/// The `(size, root)` of a note that verifies with the pinned checkpoint key **and** at least
/// one pinned witness key (§10.4), or `None` when it does not. The pins must keep their roles:
/// the checkpoint key is a plain Ed25519 key, every witness is a cosignature key, and no witness
/// is the checkpoint key itself, so the log cannot witness its own note.
pub fn witnessed(note: &str, ck: &Known, witnesses: &[Known]) -> Option<(u64, [u8; 32])> {
    if witnesses.is_empty()
        || ck.sig_type != checkpoint::SIG_TYPE_ED25519
        || witnesses
            .iter()
            .any(|w| w.sig_type != checkpoint::SIG_TYPE_COSIGNATURE_V1 || w.pubkey == ck.pubkey)
    {
        return None;
    }
    let known: Vec<Known> = std::iter::once(ck.clone()).chain(witnesses.iter().cloned()).collect();
    match checkpoint::verify(note, &known) {
        Ok((cp, v)) if v.signers.contains(&ck.name) && !v.witnesses.is_empty() => Some((cp.size, cp.root)),
        _ => None,
    }
}

/// What the leaf of a proof must be about (§10.2).
#[derive(Debug, Clone, Copy)]
pub enum Leaf<'a> {
    /// The `send` entry of the message with this `msg_id`.
    Send(&'a [u8; 32]),
    /// The `registry` entry recording the registry entry with this hash.
    Registry(&'a [u8; 32]),
}

fn field(m: &[(Value, Value)], k: i128) -> Option<&Value> {
    m.iter()
        .find(|(kk, _)| matches!(kk, Value::Integer(i) if i128::from(*i) == k))
        .map(|(_, v)| v)
}

fn uint(m: &[(Value, Value)], k: i128) -> Option<u64> {
    match field(m, k)? {
        Value::Integer(i) => u64::try_from(i128::from(*i)).ok(),
        _ => None,
    }
}

/// Check a §10.2 proof `{1: index, 2: size, 3: path, 4: leaf}` against a witnessed
/// `(size, root)` and return the ledger index it proves. The proof's size must be the note's,
/// the leaf must be an `ok` ledger entry about `want` whose own `i` is the proof's index, and the
/// path must walk from the leaf to the root.
pub fn proven_index(proof: &Value, tree: (u64, [u8; 32]), want: Leaf<'_>) -> Result<u64, Error> {
    let bad = |d: &str| Error::BadHeader(format!("proof: {d}"));
    let Value::Map(m) = proof else {
        return Err(bad("not a map"));
    };
    let index = uint(m, 1).ok_or_else(|| bad("index"))?;
    let size = uint(m, 2).ok_or_else(|| bad("size"))?;
    let path: Vec<[u8; 32]> = match field(m, 3) {
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_bytes().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()))
            .collect::<Option<_>>()
            .ok_or_else(|| bad("path"))?,
        _ => return Err(bad("path")),
    };
    let leaf = field(m, 4).and_then(|v| v.as_bytes()).ok_or_else(|| bad("leaf"))?;
    if size != tree.0 {
        return Err(bad("size is not the note's"));
    }
    let (_, e) = ledger::parse(leaf)?;
    let about = match want {
        Leaf::Send(m) => e.ev == Ev::Send && e.msg == Some(*m),
        Leaf::Registry(h) => e.ev == Ev::Registry && e.ref_ == Some(*h),
    };
    if !about || e.outcome != "ok" {
        return Err(bad("the leaf is not the entry in hand"));
    }
    if e.i != index {
        return Err(bad("the leaf's index is not the proof's"));
    }
    if !verify_inclusion(leaf, index, size, &path, &tree.1) {
        return Err(bad("inclusion"));
    }
    Ok(index)
}

/// The §9.3 decision once both indices are proven: the `send` came first.
pub fn sent_before_change(send_index: u64, change_index: u64) -> bool {
    send_index < change_index
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::{Checkpoint, SIG_TYPE_COSIGNATURE_V1, SIG_TYPE_ED25519};
    use ed25519_dalek::SigningKey;

    const BUS: &str = "bus";

    fn entry(i: u64, prev: [u8; 32], ev: Ev, msg: Option<[u8; 32]>, ref_: Option<[u8; 32]>) -> ledger::Entry {
        let send = ev == Ev::Send;
        ledger::Entry {
            i,
            prev,
            ts: 1_800_000_000 + i as i64,
            ev,
            actor: "heidi".into(),
            peer: send.then(|| "inbox:ivan".into()),
            txn: send.then_some([1; 16]),
            step: send.then_some(1),
            seq: send.then_some(1),
            msg,
            bh: send.then_some([3; 32]),
            blen: send.then_some(29),
            outcome: "ok".into(),
            labels: vec![],
            ref_,
            claimed: None,
            count: None,
        }
    }

    /// A ledger of: send m1, the registry record of entry hash R, send m2. Then a witnessed
    /// note over all three, and the proof for each leaf.
    struct Fixture {
        leaves: Vec<Vec<u8>>,
        note: String,
        ck: Known,
        w: Known,
    }

    const M1: [u8; 32] = [0x11; 32];
    const M2: [u8; 32] = [0x22; 32];
    const R: [u8; 32] = [0xee; 32];

    fn fixture() -> Fixture {
        signed_tree(
            [
                (Ev::Send, Some(M1), None),
                (Ev::Registry, None, Some(R)),
                (Ev::Send, Some(M2), None),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, (ev, msg, r))| entry(i as u64, [0; 32], ev, msg, r))
            .collect(),
        )
    }

    /// Sign `entries` as a hash-chained ledger (each `prev` is set here) and a witnessed note
    /// over all of them. The entries' own `i` is left as given, so a test can make it lie.
    fn signed_tree(entries: Vec<ledger::Entry>) -> Fixture {
        let lk = SigningKey::from_bytes(&[7; 32]);
        let mut leaves: Vec<Vec<u8>> = Vec::new();
        let mut prev = [0; 32];
        for mut e in entries {
            e.prev = prev;
            let signed = e.sign(&lk, &[9; 16], BUS).unwrap();
            prev = ledger::entry_hash(&signed);
            leaves.push(signed);
        }
        let refs: Vec<&[u8]> = leaves.iter().map(|b| b.as_slice()).collect();
        let cp = Checkpoint {
            origin: Checkpoint::origin_for(BUS),
            size: leaves.len() as u64,
            root: plasma_core_crypto::hash::merkle_root(&refs),
            extensions: vec![],
        };
        let (cks, wks) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
        let signed = checkpoint::sign(&cp.text(), "ck", &cks).unwrap();
        let note = checkpoint::cosign(&signed, "w1", &wks, 1_800_000_100).unwrap();
        let known = |name: &str, sk: &SigningKey, t: u8| Known {
            name: name.into(),
            pubkey: sk.verifying_key().to_bytes(),
            sig_type: t,
        };
        Fixture {
            leaves,
            note,
            ck: known("ck", &cks, SIG_TYPE_ED25519),
            w: known("w1", &wks, SIG_TYPE_COSIGNATURE_V1),
        }
    }

    fn proof(leaves: &[Vec<u8>], index: usize) -> Value {
        let refs: Vec<&[u8]> = leaves.iter().map(|b| b.as_slice()).collect();
        let path = plasma_core_crypto::merkle::inclusion_proof(&refs, index).unwrap();
        let int = |n: u64| Value::Integer(n.into());
        Value::Map(vec![
            (int(1), int(index as u64)),
            (int(2), int(leaves.len() as u64)),
            (
                int(3),
                Value::Array(path.iter().map(|h| Value::Bytes(h.to_vec())).collect()),
            ),
            (int(4), Value::Bytes(leaves[index].clone())),
        ])
    }

    #[test]
    fn a_send_before_the_status_change_is_proven_and_one_after_it_is_not_accepted() {
        let f = fixture();
        let tree = witnessed(&f.note, &f.ck, std::slice::from_ref(&f.w)).expect("witnessed");
        let change = proven_index(&proof(&f.leaves, 1), tree, Leaf::Registry(&R)).unwrap();
        let early = proven_index(&proof(&f.leaves, 0), tree, Leaf::Send(&M1)).unwrap();
        let late = proven_index(&proof(&f.leaves, 2), tree, Leaf::Send(&M2)).unwrap();
        assert_eq!((early, change, late), (0, 1, 2));
        assert!(sent_before_change(early, change));
        assert!(!sent_before_change(late, change), "ledgered after the change");
        assert!(!sent_before_change(change, change));
    }

    #[test]
    fn a_proof_for_another_entry_or_a_bad_path_is_refused() {
        let f = fixture();
        let tree = witnessed(&f.note, &f.ck, std::slice::from_ref(&f.w)).unwrap();
        // m1's proof offered for m2: the leaf is not the entry in hand
        assert!(proven_index(&proof(&f.leaves, 0), tree, Leaf::Send(&M2)).is_err());
        // the registry record offered as a send
        assert!(proven_index(&proof(&f.leaves, 1), tree, Leaf::Send(&M1)).is_err());
        // a send offered as the registry record
        assert!(proven_index(&proof(&f.leaves, 0), tree, Leaf::Registry(&R)).is_err());
        // a later leaf claiming an earlier index: the path no longer walks to the root
        let Value::Map(mut m) = proof(&f.leaves, 2) else {
            panic!()
        };
        m[0].1 = Value::Integer(0.into());
        assert!(proven_index(&Value::Map(m), tree, Leaf::Send(&M2)).is_err());
        // a size that is not the note's
        let Value::Map(mut m) = proof(&f.leaves, 0) else {
            panic!()
        };
        m[1].1 = Value::Integer(2.into());
        assert!(proven_index(&Value::Map(m), tree, Leaf::Send(&M1)).is_err());
        // another root
        assert!(proven_index(&proof(&f.leaves, 0), (tree.0, [0; 32]), Leaf::Send(&M1)).is_err());
        // null is not a proof
        assert!(proven_index(&Value::Null, tree, Leaf::Send(&M1)).is_err());
    }

    #[test]
    fn only_a_note_with_the_checkpoint_key_and_a_pinned_witness_counts() {
        let f = fixture();
        assert!(witnessed(&f.note, &f.ck, &[]).is_none(), "no witness pinned");
        let other = Known {
            name: "w1".into(),
            pubkey: SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes(),
            sig_type: SIG_TYPE_COSIGNATURE_V1,
        };
        assert!(witnessed(&f.note, &f.ck, &[other]).is_none(), "another witness key");
        let unwitnessed = f
            .note
            .lines()
            .filter(|l| !l.starts_with("— w1 "))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        assert!(witnessed(&unwitnessed, &f.ck, std::slice::from_ref(&f.w)).is_none());
    }

    #[test]
    fn a_registry_record_that_is_not_ok_or_lies_about_its_index_is_refused() {
        // a denied record of R at 0, an ok record of R whose own `i` says 5 at 1, and an ok
        // record of R that tells the truth at 2. Every path walks to the root.
        let mut denied = entry(0, [0; 32], Ev::Registry, None, Some(R));
        denied.outcome = "denied".into();
        let f = signed_tree(vec![
            denied,
            entry(5, [0; 32], Ev::Registry, None, Some(R)),
            entry(2, [0; 32], Ev::Registry, None, Some(R)),
        ]);
        let tree = witnessed(&f.note, &f.ck, std::slice::from_ref(&f.w)).unwrap();
        assert!(
            proven_index(&proof(&f.leaves, 0), tree, Leaf::Registry(&R)).is_err(),
            "not ok"
        );
        assert!(
            proven_index(&proof(&f.leaves, 1), tree, Leaf::Registry(&R)).is_err(),
            "i is not the index"
        );
        assert_eq!(proven_index(&proof(&f.leaves, 2), tree, Leaf::Registry(&R)).unwrap(), 2);
    }

    #[test]
    fn the_checkpoint_key_pinned_as_its_own_witness_does_not_count() {
        let f = fixture();
        let cks = SigningKey::from_bytes(&[1; 32]);
        let signed = f
            .note
            .lines()
            .filter(|l| !l.starts_with("— w1 "))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let self_cosigned = checkpoint::cosign(&signed, "w-self", &cks, 1_800_000_100).unwrap();
        let self_w = Known {
            name: "w-self".into(),
            pubkey: f.ck.pubkey,
            sig_type: SIG_TYPE_COSIGNATURE_V1,
        };
        assert!(
            witnessed(&self_cosigned, &f.ck, &[self_w]).is_none(),
            "the log witnessed itself"
        );
        // the roles are fixed: a checkpoint key pinned as a cosigner, or a witness pinned as plain
        let ck_as_cosig = Known {
            sig_type: SIG_TYPE_COSIGNATURE_V1,
            ..f.ck.clone()
        };
        assert!(witnessed(&f.note, &ck_as_cosig, std::slice::from_ref(&f.w)).is_none());
        let w_as_plain = Known {
            sig_type: SIG_TYPE_ED25519,
            ..f.w.clone()
        };
        assert!(witnessed(&f.note, &f.ck, &[w_as_plain]).is_none());
        // and the honest note still counts
        assert!(witnessed(&f.note, &f.ck, std::slice::from_ref(&f.w)).is_some());
    }
}
