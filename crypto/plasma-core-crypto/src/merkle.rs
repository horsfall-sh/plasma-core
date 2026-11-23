// SPDX-License-Identifier: AGPL-3.0-only

//! RFC 6962 §2.1 Merkle tree proofs over the ledger (protocol §10.2): inclusion proofs
//! (§2.1.1 audit paths) and consistency proofs (§2.1.2), with the verification algorithms of
//! RFC 9162 §2.1.3.2 and §2.1.4.2. Hashing is `hash::merkle_leaf` / `hash::merkle_node`.
//!
//! Generation here is the recursive reference definition over the full leaf list (the bus and
//! the verifier hold the entries); tile-based storage (c2sp.org/tlog-tiles) would compute the
//! same hashes.

use crate::hash::{merkle_leaf, merkle_node, merkle_root};

pub type Hash = [u8; 32];

/// Largest power of two strictly less than `n` (n > 1).
fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// `PATH(m, D[n])`: the audit path for leaf `m` of `n` leaves (RFC 6962 §2.1.1), bottom-up.
pub fn inclusion_proof(leaves: &[&[u8]], m: usize) -> Option<Vec<Hash>> {
    if m >= leaves.len() {
        return None;
    }
    fn path(m: usize, d: &[&[u8]], out: &mut Vec<Hash>) {
        let n = d.len();
        if n <= 1 {
            return;
        }
        let k = split(n);
        if m < k {
            path(m, &d[..k], out);
            out.push(merkle_root(&d[k..]));
        } else {
            path(m - k, &d[k..], out);
            out.push(merkle_root(&d[..k]));
        }
    }
    let mut out = Vec::new();
    path(m, leaves, &mut out);
    Some(out)
}

/// `PROOF(m, D[n])`: the consistency proof from the first `m` leaves to all `n` (RFC 6962 §2.1.2).
pub fn consistency_proof(leaves: &[&[u8]], m: usize) -> Option<Vec<Hash>> {
    let n = leaves.len();
    if m == 0 || m > n {
        return None;
    }
    fn sub(m: usize, d: &[&[u8]], b: bool, out: &mut Vec<Hash>) {
        let n = d.len();
        if m == n {
            if !b {
                out.push(merkle_root(d));
            }
            return;
        }
        let k = split(n);
        if m <= k {
            sub(m, &d[..k], b, out);
            out.push(merkle_root(&d[k..]));
        } else {
            sub(m - k, &d[k..], false, out);
            out.push(merkle_root(&d[..k]));
        }
    }
    let mut out = Vec::new();
    sub(m, leaves, true, &mut out);
    Some(out)
}

/// RFC 9162 §2.1.3.2: does `path` prove that `leaf` is leaf `leaf_index` of a tree of
/// `tree_size` leaves with root `root`?
pub fn verify_inclusion(leaf: &[u8], leaf_index: u64, tree_size: u64, path: &[Hash], root: &Hash) -> bool {
    if leaf_index >= tree_size {
        return false;
    }
    let mut fnode = leaf_index;
    let mut snode = tree_size - 1;
    let mut r = merkle_leaf(leaf);
    for p in path {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            r = merkle_node(p, &r);
            while fnode & 1 == 0 && fnode != 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            r = merkle_node(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && r == *root
}

/// RFC 9162 §2.1.4.2: does `proof` show that the tree of `first` leaves with root `first_root`
/// is a prefix of the tree of `second` leaves with root `second_root`?
pub fn verify_consistency(first: u64, second: u64, first_root: &Hash, second_root: &Hash, proof: &[Hash]) -> bool {
    if first == second {
        return proof.is_empty() && first_root == second_root;
    }
    if first == 0 || first > second || proof.is_empty() {
        return false;
    }
    let mut proof: Vec<Hash> = proof.to_vec();
    if first.is_power_of_two() {
        proof.insert(0, *first_root);
    }
    let mut fnode = first - 1;
    let mut snode = second - 1;
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }
    let mut fr = proof[0];
    let mut sr = proof[0];
    for c in &proof[1..] {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            fr = merkle_node(c, &fr);
            sr = merkle_node(c, &sr);
            while fnode & 1 == 0 && fnode != 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            sr = merkle_node(&sr, c);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && fr == *first_root && sr == *second_root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("entry-{i}").into_bytes()).collect()
    }

    #[test]
    #[allow(clippy::needless_range_loop)] // m is both the index and the leaf number under test
    fn inclusion_proofs_verify_for_every_leaf_of_every_size_up_to_20() {
        for n in 1..=20 {
            let data = leaves(n);
            let refs: Vec<&[u8]> = data.iter().map(|v| v.as_slice()).collect();
            let root = merkle_root(&refs);
            for m in 0..n {
                let path = inclusion_proof(&refs, m).unwrap();
                assert!(
                    verify_inclusion(&data[m], m as u64, n as u64, &path, &root),
                    "n={n} m={m}"
                );
                // wrong leaf, wrong index, wrong root, truncated path all fail
                assert!(!verify_inclusion(b"other", m as u64, n as u64, &path, &root));
                if n > 1 {
                    assert!(
                        !verify_inclusion(&data[m], ((m + 1) % n) as u64, n as u64, &path, &root),
                        "n={n} m={m} wrong index"
                    );
                    assert!(!verify_inclusion(
                        &data[m],
                        m as u64,
                        n as u64,
                        &path[..path.len() - 1],
                        &root
                    ));
                }
                let mut bad = root;
                bad[0] ^= 1;
                assert!(!verify_inclusion(&data[m], m as u64, n as u64, &path, &bad));
            }
            assert!(inclusion_proof(&refs, n).is_none());
        }
    }

    #[test]
    fn consistency_proofs_verify_for_every_prefix_up_to_16() {
        for n in 1..=16 {
            let data = leaves(n);
            let refs: Vec<&[u8]> = data.iter().map(|v| v.as_slice()).collect();
            let root_n = merkle_root(&refs);
            for m in 1..=n {
                let root_m = merkle_root(&refs[..m]);
                let proof = consistency_proof(&refs, m).unwrap();
                assert!(
                    verify_consistency(m as u64, n as u64, &root_m, &root_n, &proof),
                    "m={m} n={n}"
                );
                if m < n {
                    let mut bad = root_n;
                    bad[31] ^= 1;
                    assert!(
                        !verify_consistency(m as u64, n as u64, &root_m, &bad, &proof),
                        "m={m} n={n} tampered second root"
                    );
                    let mut bad_first = root_m;
                    bad_first[0] ^= 1;
                    assert!(
                        !verify_consistency(m as u64, n as u64, &bad_first, &root_n, &proof),
                        "m={m} n={n} tampered first root"
                    );
                    // a different history of the same size n: the proof from the honest m must fail
                    let mut other = data.clone();
                    other[m] = b"rewritten".to_vec();
                    let orefs: Vec<&[u8]> = other.iter().map(|v| v.as_slice()).collect();
                    let other_root = merkle_root(&orefs);
                    assert!(
                        !verify_consistency(m as u64, n as u64, &root_m, &other_root, &proof),
                        "m={m} n={n} rewritten tail"
                    );
                }
            }
            assert!(consistency_proof(&refs, 0).is_none());
            assert!(consistency_proof(&refs, n + 1).is_none());
        }
    }

    #[test]
    fn a_rewritten_prefix_is_caught() {
        // the operator rewrites entry 2 after a checkpoint at size 5 was published
        let honest = leaves(8);
        let hrefs: Vec<&[u8]> = honest.iter().map(|v| v.as_slice()).collect();
        let checkpointed = merkle_root(&hrefs[..5]);
        let mut rewritten = honest.clone();
        rewritten[2] = b"forged".to_vec();
        let rrefs: Vec<&[u8]> = rewritten.iter().map(|v| v.as_slice()).collect();
        let new_root = merkle_root(&rrefs);
        let proof = consistency_proof(&rrefs, 5).unwrap();
        assert!(!verify_consistency(5, 8, &checkpointed, &new_root, &proof));
    }
}
