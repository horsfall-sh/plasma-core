// SPDX-License-Identifier: AGPL-3.0-only

//! Hashes and identifiers (protocol §1, §5.3, §10.2).

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HMAC-SHA256 (RFC 2104). The caller zeroizes `key` if it is a secret.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use hmac::{KeyInit, Mac};
    let mut m = hmac::Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    m.update(msg);
    m.finalize().into_bytes().into()
}

/// HKDF salt for the approval key (A-304 D5).
pub const APPROVAL_SALT: &[u8] = b"plasma-core/1/approval-key";
/// HKDF info prefix for the approval key (A-304 D5).
pub const APPROVAL_INFO: &[u8] = b"plasma-core/1/approval/v";

/// The Ed25519 seed of a member's approval key (A-304 D5):
/// `HKDF-Expand(HKDF-Extract(salt = "plasma-core/1/approval-key", IKM = identity secret key),
/// info = "plasma-core/1/approval/v" ‖ key_version(8, big-endian) ‖ identity kid, 32)`.
/// Run by the member's sidecar only; the registry cannot check the derivation.
pub fn approval_seed(identity_secret: &[u8; 32], key_version: u64, identity_kid: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let info = [APPROVAL_INFO, &key_version.to_be_bytes(), identity_kid.as_slice()].concat();
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(APPROVAL_SALT), identity_secret)
        .expand(&info, out.as_mut())
        .expect("32 bytes is within HKDF-SHA256's limit");
    out
}

const VETO_INFO: &[u8] = b"plasma-core/1/topic-veto";

/// A-304 D5 veto pad: `HKDF(seed_ij, "plasma-core/1/topic-veto" || topic || proposal_id ||
/// proposal_hash || id_i || id_j, 16)`. The label names the topic, proposal and both members, so a
/// pad is never reused for another proposal or pair. `seed` is the pairwise seed `i` drew.
pub fn veto_pad(
    seed: &[u8; 32],
    topic: &[u8],
    proposal_id: &[u8; 16],
    proposal_hash: &[u8; 32],
    id_i: &[u8; 16],
    id_j: &[u8; 16],
) -> Zeroizing<[u8; 16]> {
    let info = [VETO_INFO, topic, proposal_id, proposal_hash, id_i, id_j].concat();
    let mut out = Zeroizing::new([0u8; 16]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(&info, out.as_mut())
        .expect("16 bytes is within HKDF-SHA256's limit");
    out
}

/// `x_i = v_i XOR (XOR of the pads over all j != i)`. `v` is 16 zero bytes (approve) or 16 fresh
/// nonzero random bytes (veto); the caller draws it. Pairwise pads cancel in the XOR over all voters.
pub fn veto_share(v: &[u8; 16], pads: &[[u8; 16]]) -> [u8; 16] {
    let mut x = *v;
    for p in pads {
        for (a, b) in x.iter_mut().zip(p) {
            *a ^= b;
        }
    }
    x
}

/// A key id: the first 16 bytes of SHA-256 over the key's deterministic COSE_Key bytes (§1).
pub fn kid(cose_key_bytes: &[u8]) -> [u8; 16] {
    let h = sha256(cose_key_bytes);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    out
}

/// RFC 6962 §2.1 leaf hash: SHA-256(0x00 ‖ data).
pub fn merkle_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(data);
    h.finalize().into()
}

/// RFC 6962 §2.1 node hash: SHA-256(0x01 ‖ left ‖ right).
pub fn merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// RFC 6962 §2.1 Merkle tree hash over leaf data, recursively on the largest power of two
/// smaller than n. The empty tree hashes to SHA-256 of the empty string.
pub fn merkle_root(leaves: &[&[u8]]) -> [u8; 32] {
    match leaves.len() {
        0 => sha256(b""),
        1 => merkle_leaf(leaves[0]),
        n => {
            // k = the largest power of two strictly less than n (RFC 6962 §2.1)
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            merkle_node(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231 test case 2.
    #[test]
    fn hmac_sha256_is_rfc_4231() {
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    /// A-304 D5 vector: ikm = 00..1f, kid = 00..0f, version 1; the other tests vary one input.
    #[test]
    fn approval_seed_is_pinned_and_separated() {
        let ikm: [u8; 32] = core::array::from_fn(|i| i as u8);
        let kid: [u8; 16] = core::array::from_fn(|i| i as u8);
        let s1 = approval_seed(&ikm, 1, &kid);
        assert_eq!(
            hex::encode(*s1),
            "2fb336bdc1dc197af426976a0546ea701d44c77b098f0112c5d57c04c3dc5966"
        );
        assert_ne!(*s1, *approval_seed(&ikm, 2, &kid));
        let mut kid2 = kid;
        kid2[0] ^= 1;
        assert_ne!(*s1, *approval_seed(&ikm, 1, &kid2));
        let mut ikm2 = ikm;
        ikm2[0] ^= 1;
        assert_ne!(*s1, *approval_seed(&ikm2, 1, &kid));
    }

    #[test]
    fn veto_pads_cancel_and_are_separated() {
        let (si, ti) = ([7u8; 32], [9u8; 32]);
        let (a, b, c) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        let pid = [4u8; 16];
        // pairs ab, ac, bc; the pad for a pair is the same for both ends
        let ab = *veto_pad(&si, b"t", &pid, &ti, &a, &b);
        let ac = *veto_pad(&ti, b"t", &pid, &ti, &a, &c);
        let bc = *veto_pad(&si, b"t", &pid, &ti, &b, &c);
        let zero = [0u8; 16];
        let xa = veto_share(&zero, &[ab, ac]);
        let xb = veto_share(&zero, &[ab, bc]);
        let xc = veto_share(&zero, &[ac, bc]);
        let all = xa.iter().zip(&xb).zip(&xc).all(|((p, q), r)| p ^ q ^ r == 0);
        assert!(all, "an all-approve round XORs to zero");
        let veto = [0x5au8; 16];
        let xb2 = veto_share(&veto, &[ab, bc]);
        let nonzero = xa.iter().zip(&xb2).zip(&xc).any(|((p, q), r)| p ^ q ^ r != 0);
        assert!(nonzero, "one veto leaves a nonzero XOR");
        // separation: another proposal, another pair order, another topic
        assert_ne!(ab, *veto_pad(&si, b"t", &[5u8; 16], &ti, &a, &b));
        assert_ne!(ab, *veto_pad(&si, b"t", &pid, &ti, &b, &a));
        assert_ne!(ab, *veto_pad(&si, b"u", &pid, &ti, &a, &b));
    }

    #[test]
    fn empty_and_single_leaf() {
        assert_eq!(
            hex::encode(merkle_root(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // RFC 6962 single-leaf: SHA-256(0x00) for the empty leaf
        assert_eq!(
            hex::encode(merkle_root(&[b""])),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
    }

    /// Known-answer test for `kid` (Q1-03). The input is the RFC 9053 §2.1 Ed25519
    /// COSE_Key `{1: 1, -1: 6, -2: x}` for the RFC 8032 §7.1 TEST 1 public key, written out
    /// by hand in deterministic CBOR (keys in bytewise order 0x01, 0x20, 0x21). The expected
    /// kid was computed outside this crate (Python hashlib, sha256 of those 40 bytes, first
    /// 16 bytes), so the test does not check the code against itself.
    #[test]
    fn kid_known_answer_rfc8032_test1_cose_key() {
        let cose = hex::decode(concat!(
            "a301012006215820",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        ))
        .unwrap();
        assert_eq!(cose.len(), 40);
        assert_eq!(hex::encode(kid(&cose)), "866eefbd6718c8846cd7ddfe43fc74ab");
        // the hand-written bytes are exactly what the canonical encoder emits for that map,
        // so the vector is the kid every component derives for this key
        use ciborium::Value;
        let pk = cose[8..].to_vec();
        let enc = crate::canonical::encode(&Value::Map(vec![
            (Value::Integer((-2).into()), Value::Bytes(pk)),
            (Value::Integer(1.into()), Value::Integer(1.into())),
            (Value::Integer((-1).into()), Value::Integer(6.into())),
        ]))
        .unwrap();
        assert_eq!(enc, cose, "canonical encoder disagrees with the hand-written COSE_Key");
        // the empty input: the first 16 bytes of SHA-256("")
        assert_eq!(hex::encode(kid(b"")), "e3b0c44298fc1c149afbf4c8996fb924");
        // one flipped byte changes the kid
        let mut bad = cose.clone();
        bad[39] ^= 1;
        assert_ne!(kid(&bad), kid(&cose));
    }

    #[test]
    fn split_point_is_largest_power_of_two_below_n() {
        // n=3 -> left 2, right 1; n=5 -> 4|1; n=6 -> 4|2; n=8 -> 4|4
        let l: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d", b"e", b"f", b"g", b"h"];
        let r3 = merkle_node(&merkle_root(&l[..2]), &merkle_root(&l[2..3]));
        assert_eq!(merkle_root(&l[..3]), r3);
        let r6 = merkle_node(&merkle_root(&l[..4]), &merkle_root(&l[4..6]));
        assert_eq!(merkle_root(&l[..6]), r6);
        let r8 = merkle_node(&merkle_root(&l[..4]), &merkle_root(&l[4..8]));
        assert_eq!(merkle_root(&l), r8);
    }
}
