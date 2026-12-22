// SPDX-License-Identifier: AGPL-3.0-only

//! Voting rules for topic membership changes (A-304 D5, protocol §12.9). Pure functions: the bus
//! checks public data (signatures, one post per phase, reveal against commit, the XOR) and never
//! sees a vote's meaning.

use plasma_core_crypto::hash::sha256;

/// Electorates of this size or smaller vote by anonymous unanimous veto; larger ones by k of n.
pub const VETO_MAX_N: usize = 10;

/// The k-of-n threshold for `n > 10`: `min(n, max(quorum_floor, floor(2n/3) + 1))`, with `n` the
/// live member count. The clamp keeps a creation-time floor from ever exceeding the members left.
pub fn threshold_k(n: usize, quorum_floor: usize) -> usize {
    n.min(quorum_floor.max(2 * n / 3 + 1))
}

/// Which mechanism applies to an electorate of `n` members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    AnonymousVeto,
    Threshold,
}

pub fn mechanism(n: usize) -> Mechanism {
    if n <= VETO_MAX_N {
        Mechanism::AnonymousVeto
    } else {
        Mechanism::Threshold
    }
}

const PROPOSAL_LABEL: &[u8] = b"plasma-core/1/topic-proposal";
const VETO_COMMIT_LABEL: &[u8] = b"plasma-core/1/topic-veto-commit";

/// `len(b) as u32 big-endian || b`, so no two field lists hash the same bytes.
fn field(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

/// The 16-byte id a member votes under: the first 16 bytes of SHA-256 of its name.
pub fn member_id(name: &str) -> [u8; 16] {
    let h = sha256(name.as_bytes());
    let mut o = [0u8; 16];
    o.copy_from_slice(&h[..16]);
    o
}

/// What a membership proposal says: SHA-256 over the label, the topic, the proposal id, the epoch
/// it was made in and the member list it asks for, in name order. Every voter computes it from
/// what it votes on; the bus's copy is never needed.
pub fn proposal_hash(topic: &str, id: u64, epoch: u64, after: &[String]) -> [u8; 32] {
    let mut names: Vec<&str> = after.iter().map(String::as_str).collect();
    names.sort_unstable();
    let mut m = Vec::new();
    field(&mut m, PROPOSAL_LABEL);
    field(&mut m, topic.as_bytes());
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&epoch.to_be_bytes());
    m.extend_from_slice(&(names.len() as u32).to_be_bytes());
    for n in names {
        field(&mut m, n.as_bytes());
    }
    sha256(&m)
}

/// The commit a voter posts for a reveal: SHA-256 over the label, the topic, the proposal hash, the
/// voter's [`member_id`] and `x_i`. Naming the voter is what stops one voter from passing off
/// another's commit and reveal as its own, which would cancel that voter's value in the XOR.
pub fn veto_commit(topic: &str, proposal_hash: &[u8; 32], voter: &[u8; 16], x: &[u8; 16]) -> [u8; 32] {
    let mut m = Vec::new();
    field(&mut m, VETO_COMMIT_LABEL);
    field(&mut m, topic.as_bytes());
    m.extend_from_slice(proposal_hash);
    m.extend_from_slice(voter);
    m.extend_from_slice(x);
    sha256(&m)
}

/// A voter's two posts. A missing post is `None` and counts as a denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VetoPosts {
    /// The voter's [`member_id`].
    pub voter: [u8; 16],
    pub commit: Option<[u8; 32]>,
    pub reveal: Option<[u8; 16]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tally {
    Approved,
    Denied,
}

/// The unanimous-veto result: approved only when every voter committed and revealed, no two commits
/// are equal, every reveal hashes to its own voter's commit, and the XOR of all reveals is zero.
/// Anything missing, copied or mismatching is a denial.
pub fn veto_tally(topic: &str, proposal_hash: &[u8; 32], voters: &[VetoPosts]) -> Tally {
    if voters.is_empty() {
        return Tally::Denied;
    }
    let mut acc = [0u8; 16];
    for (i, v) in voters.iter().enumerate() {
        let (Some(c), Some(x)) = (v.commit, v.reveal) else {
            return Tally::Denied;
        };
        if voters[..i].iter().any(|w| w.commit == Some(c)) || veto_commit(topic, proposal_hash, &v.voter, &x) != c {
            return Tally::Denied;
        }
        for (a, b) in acc.iter_mut().zip(&x) {
            *a ^= b;
        }
    }
    if acc == [0u8; 16] {
        Tally::Approved
    } else {
        Tally::Denied
    }
}

/// The k-of-n result from the count of valid signatures from distinct electorate members over
/// the proposal hash. The caller has already checked each signature and removed duplicates.
pub fn threshold_tally(valid_distinct: usize, n: usize, quorum_floor: usize) -> Tally {
    if n > 0 && valid_distinct >= threshold_k(n, quorum_floor) {
        Tally::Approved
    } else {
        Tally::Denied
    }
}

/// The audit-ack gate (D8) applies to adds only: a leave or a fork needs no ack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Add,
    Leave,
    Fork,
}

/// `audit_ack_missing` is raised for an add whose auditor has not acknowledged the vote record.
pub fn audit_ack_ok(change: Change, acked: bool) -> bool {
    change != Change::Add || acked
}

#[cfg(test)]
mod tests {
    use super::*;
    use plasma_core_crypto::hash::{veto_pad, veto_share};

    #[test]
    fn threshold_values_and_clamp() {
        assert_eq!(threshold_k(11, 0), 8); // floor(22/3)+1
        assert_eq!(threshold_k(12, 0), 9);
        assert_eq!(threshold_k(64, 0), 43);
        assert_eq!(threshold_k(11, 10), 10);
        assert_eq!(threshold_k(11, 50), 11); // clamped to the live members
        assert_eq!(threshold_k(3, 50), 3);
        assert_eq!(mechanism(10), Mechanism::AnonymousVeto);
        assert_eq!(mechanism(11), Mechanism::Threshold);
        assert_eq!(threshold_tally(8, 11, 0), Tally::Approved);
        assert_eq!(threshold_tally(7, 11, 0), Tally::Denied);
    }

    const PH: [u8; 32] = [8; 32];

    fn tally(r: &[VetoPosts]) -> Tally {
        veto_tally("t", &PH, r)
    }

    fn round(vetoes: &[bool]) -> Vec<VetoPosts> {
        let n = vetoes.len();
        let ids: Vec<[u8; 16]> = (0..n).map(|i| [i as u8 + 1; 16]).collect();
        let pid = [9u8; 16];
        // seed_ij drawn by i for i<j, shared by both ends
        let seed = |i: usize, j: usize| [(i * 16 + j) as u8; 32];
        (0..n)
            .map(|i| {
                let pads: Vec<[u8; 16]> = (0..n)
                    .filter(|&j| j != i)
                    .map(|j| {
                        let (lo, hi) = (i.min(j), i.max(j));
                        *veto_pad(&seed(lo, hi), b"t", &pid, &PH, &ids[lo], &ids[hi])
                    })
                    .collect();
                let v = if vetoes[i] { [0xa5u8 ^ i as u8; 16] } else { [0u8; 16] }; // vetoes are fresh random values, never equal
                let x = veto_share(&v, &pads);
                VetoPosts {
                    voter: ids[i],
                    commit: Some(veto_commit("t", &PH, &ids[i], &x)),
                    reveal: Some(x),
                }
            })
            .collect()
    }

    #[test]
    fn veto_unanimous_and_one_veto() {
        assert_eq!(tally(&round(&[false; 10])), Tally::Approved);
        assert_eq!(tally(&round(&[false, false, true, false])), Tally::Denied);
        assert_eq!(tally(&round(&[true, true, false])), Tally::Denied);
    }

    #[test]
    fn veto_missing_or_mismatched_is_denial() {
        let mut r = round(&[false; 4]);
        assert_eq!(tally(&r), Tally::Approved);
        let keep = r[2];
        r[2].reveal = None;
        assert_eq!(tally(&r), Tally::Denied);
        r[2] = keep;
        r[1].commit = None;
        assert_eq!(tally(&r), Tally::Denied);
        let mut r = round(&[false; 4]);
        r[0].reveal = Some([1u8; 16]); // does not hash to the commit
        assert_eq!(tally(&r), Tally::Denied);
        assert_eq!(tally(&[]), Tally::Denied);
    }

    /// A voter that copies the vetoer's commit and reveal would cancel the veto when the others
    /// collude (with two voters, on its own). The copy is a denial.
    #[test]
    fn a_copied_commit_is_a_denial() {
        let mut r = round(&[true, false]);
        assert_eq!(tally(&r), Tally::Denied);
        (r[1].commit, r[1].reveal) = (r[0].commit, r[0].reveal);
        // the XOR alone would approve
        assert_eq!(r[0].reveal, r[1].reveal);
        assert_eq!(tally(&r), Tally::Denied);
        // the same reveal under the copier's own commit takes knowing x before the commit round
        // closes; the copied commit itself does not open for the copier
        let x = r[0].reveal.unwrap();
        assert_ne!(r[0].commit, Some(veto_commit("t", &PH, &r[1].voter, &x)));
        // equal commits are a denial even if both entries carry the same voter id
        assert_eq!(tally(&[r[0], r[0]]), Tally::Denied);
    }

    #[test]
    fn the_commit_is_bound_to_topic_proposal_and_voter() {
        let (v, x) = ([1u8; 16], [5u8; 16]);
        let c = veto_commit("t", &PH, &v, &x);
        assert_eq!(c, veto_commit("t", &PH, &v, &x));
        assert_ne!(c, veto_commit("u", &PH, &v, &x));
        assert_ne!(c, veto_commit("t", &[7; 32], &v, &x));
        assert_ne!(c, veto_commit("t", &PH, &[2; 16], &x));
        assert_ne!(c, veto_commit("t", &PH, &v, &[6; 16]));
        // a round made for another topic or proposal does not count here
        let r = round(&[false; 3]);
        assert_eq!(tally(&r), Tally::Approved);
        assert_eq!(veto_tally("u", &PH, &r), Tally::Denied);
        assert_eq!(veto_tally("t", &[7; 32], &r), Tally::Denied);
    }

    #[test]
    fn the_proposal_hash_covers_every_field_and_not_the_order() {
        let l = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let h = proposal_hash("t", 1, 2, &l(&["a", "b"]));
        assert_eq!(h, proposal_hash("t", 1, 2, &l(&["b", "a"])));
        for other in [
            proposal_hash("u", 1, 2, &l(&["a", "b"])),
            proposal_hash("t", 2, 2, &l(&["a", "b"])),
            proposal_hash("t", 1, 3, &l(&["a", "b"])),
            proposal_hash("t", 1, 2, &l(&["a"])),
            proposal_hash("t", 1, 2, &l(&["ab"])),
        ] {
            assert_ne!(h, other);
        }
    }

    #[test]
    fn audit_gate_is_adds_only() {
        assert!(!audit_ack_ok(Change::Add, false));
        assert!(audit_ack_ok(Change::Add, true));
        assert!(audit_ack_ok(Change::Leave, false));
        assert!(audit_ack_ok(Change::Fork, false));
    }
}
