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

/// The commit a voter posts for a reveal: `H(x_i)`.
pub fn veto_commit(x: &[u8; 16]) -> [u8; 32] {
    sha256(x)
}

/// A voter's two posts. A missing post is `None` and counts as a denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VetoPosts {
    pub commit: Option<[u8; 32]>,
    pub reveal: Option<[u8; 16]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tally {
    Approved,
    Denied,
}

/// The unanimous-veto result: approved only when every voter committed and revealed, every reveal
/// hashes to its commit, and the XOR of all reveals is zero. Anything missing or mismatching is a
/// denial (a voter can deny, never forge approval).
pub fn veto_tally(voters: &[VetoPosts]) -> Tally {
    if voters.is_empty() {
        return Tally::Denied;
    }
    let mut acc = [0u8; 16];
    for v in voters {
        let (Some(c), Some(x)) = (v.commit, v.reveal) else {
            return Tally::Denied;
        };
        if veto_commit(&x) != c {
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

    fn round(vetoes: &[bool]) -> Vec<VetoPosts> {
        let n = vetoes.len();
        let ids: Vec<[u8; 16]> = (0..n).map(|i| [i as u8 + 1; 16]).collect();
        let (pid, ph) = ([9u8; 16], [8u8; 32]);
        // seed_ij drawn by i for i<j, shared by both ends
        let seed = |i: usize, j: usize| [(i * 16 + j) as u8; 32];
        (0..n)
            .map(|i| {
                let pads: Vec<[u8; 16]> = (0..n)
                    .filter(|&j| j != i)
                    .map(|j| {
                        let (lo, hi) = (i.min(j), i.max(j));
                        *veto_pad(&seed(lo, hi), b"t", &pid, &ph, &ids[lo], &ids[hi])
                    })
                    .collect();
                let v = if vetoes[i] { [0xa5u8 ^ i as u8; 16] } else { [0u8; 16] }; // vetoes are fresh random values, never equal
                let x = veto_share(&v, &pads);
                VetoPosts {
                    commit: Some(veto_commit(&x)),
                    reveal: Some(x),
                }
            })
            .collect()
    }

    #[test]
    fn veto_unanimous_and_one_veto() {
        assert_eq!(veto_tally(&round(&[false; 10])), Tally::Approved);
        assert_eq!(veto_tally(&round(&[false, false, true, false])), Tally::Denied);
        assert_eq!(veto_tally(&round(&[true, true, false])), Tally::Denied);
    }

    #[test]
    fn veto_missing_or_mismatched_is_denial() {
        let mut r = round(&[false; 4]);
        assert_eq!(veto_tally(&r), Tally::Approved);
        let keep = r[2];
        r[2].reveal = None;
        assert_eq!(veto_tally(&r), Tally::Denied);
        r[2] = keep;
        r[1].commit = None;
        assert_eq!(veto_tally(&r), Tally::Denied);
        let mut r = round(&[false; 4]);
        r[0].reveal = Some([1u8; 16]); // does not hash to the commit
        assert_eq!(veto_tally(&r), Tally::Denied);
        assert_eq!(veto_tally(&[]), Tally::Denied);
    }

    #[test]
    fn audit_gate_is_adds_only() {
        assert!(!audit_ack_ok(Change::Add, false));
        assert!(audit_ack_ok(Change::Add, true));
        assert!(audit_ack_ok(Change::Leave, false));
        assert!(audit_ack_ok(Change::Fork, false));
    }
}
