// SPDX-License-Identifier: AGPL-3.0-only

//! The deployment auditor key mint (protocol §6.4 Custody, §6.5 E1).
//!
//! One run makes one deployment auditor key and seals its 32-byte seed twice:
//! - `blob_d` to the auditor master, for break-glass and sampling only;
//! - `blob_v` to the verifier's own X-Wing key, so the verifier can open it at start.
//!
//! The seed exists in plaintext only inside [`mint`] and is zeroized before it returns. What
//! leaves is public or sealed: the auditor public key, `akid`, `pk_hash`, the master's kid and
//! the two blobs with their hashes. The admins sign `{pk, blob_hash, auditor_master}` as the
//! `audit_key` entry; nothing here signs or talks to the bus.
//!
//! [`mint`] takes its randomness as arguments so that it is deterministic under test; the
//! binary fills them from the OS and zeroizes them.

use ciborium::Value;
use plasma_core_crypto::kem::{DK_SEED_LEN, Default as Kem, ESEED_LEN, HybridKem};
use plasma_core_crypto::{canonical, hash, seal};
use plasma_core_proto::registry::{cose_key_xwing, kid_of};
use zeroize::Zeroize;

/// What a mint produces. Every field is public or sealed; the seed is not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minted {
    /// The auditor public key as COSE_Key bytes: the `pk` of the `audit_key` entry.
    pub pk: Vec<u8>,
    /// `kid(pk)`.
    pub akid: [u8; 16],
    /// SHA-256 of the raw X-Wing public key, as `audit_key_info` reports it.
    pub pk_hash: [u8; 32],
    /// The kid of the auditor master the seed is sealed to: the entry's `auditor_master`.
    pub auditor_master: [u8; 16],
    /// `blob_d`: deterministic CBOR `[enc_d, ct_d]`, sealed to the master.
    pub blob_d: Vec<u8>,
    /// SHA-256 of `blob_d`: the entry's `blob_hash`.
    pub blob_hash: [u8; 32],
    /// `blob_v` and `vekid`, the verifier encryption key's kid, when a verifier key was given.
    pub blob_v: Option<(Vec<u8>, [u8; 16])>,
}

/// `info_d` (§6.4): `"<bus>mq/1/" ‖ bus_id ‖ "/deploy-auditor/" ‖ hex(akid)`.
pub fn info_d(bus_id: &str, akid: &[u8; 16]) -> Vec<u8> {
    info(bus_id, "deploy-auditor", akid)
}

/// `aad_d` (§6.4): deterministic CBOR of `["deploy-auditor", bus_id, akid, auditor_master]`.
pub fn aad_d(bus_id: &str, akid: &[u8; 16], master: &[u8; 16]) -> Result<Vec<u8>, String> {
    aad("deploy-auditor", bus_id, akid, master)
}

/// `info_v` (§6.5 E1): `"<bus>mq/1/" ‖ bus_id ‖ "/verifier-auditor/" ‖ hex(akid)`.
pub fn info_v(bus_id: &str, akid: &[u8; 16]) -> Vec<u8> {
    info(bus_id, "verifier-auditor", akid)
}

/// `aad_v` (§6.5 E1): deterministic CBOR of `["verifier-auditor", bus_id, akid, vekid]`, where
/// `vekid` is the kid of the verifier's X-Wing **encryption** key (not `vkid`, its verdict
/// signing key).
pub fn aad_v(bus_id: &str, akid: &[u8; 16], vekid: &[u8; 16]) -> Result<Vec<u8>, String> {
    aad("verifier-auditor", bus_id, akid, vekid)
}

fn info(bus_id: &str, label: &str, akid: &[u8; 16]) -> Vec<u8> {
    format!(
        "plasma-core/{}/{bus_id}/{label}/{}",
        plasma_core_crypto::PROTOCOL_VERSION,
        hex::encode(akid)
    )
    .into_bytes()
}

fn aad(label: &str, bus_id: &str, akid: &[u8; 16], to: &[u8; 16]) -> Result<Vec<u8>, String> {
    canonical::encode(&Value::Array(vec![
        Value::Text(label.into()),
        Value::Text(bus_id.into()),
        Value::Bytes(akid.to_vec()),
        Value::Bytes(to.to_vec()),
    ]))
    .map_err(|e| format!("aad: {e:?}"))
}

/// Seal `seed` to the raw X-Wing key `to_pk` and return deterministic CBOR `[enc, ct]`.
fn seal_blob(to_pk: &[u8], info: &[u8], aad: &[u8], seed: &[u8], eseed: &[u8; ESEED_LEN]) -> Result<Vec<u8>, String> {
    let (enc, ct) = seal::seal::<Kem>(to_pk, info, aad, seed, eseed).map_err(|e| format!("seal: {e:?}"))?;
    canonical::encode(&Value::Array(vec![Value::Bytes(enc), Value::Bytes(ct)])).map_err(|e| format!("blob: {e:?}"))
}

/// The kids the custody record says the inputs must have. A key file swapped on the mint host
/// would otherwise receive the seed, and the only sign would be a different hex line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expect {
    pub master: [u8; 16],
    /// Required exactly when a verifier key is given.
    pub verifier: Option<[u8; 16]>,
}

/// Check the input keys against the custody record. Runs before any randomness is drawn.
pub fn check_inputs(master_pk: &[u8], verifier_pk: Option<&[u8]>, expect: &Expect) -> Result<(), String> {
    let got = kid_of(&cose_key_xwing(master_pk));
    if got != expect.master {
        return Err(format!(
            "master key kid {} is not the expected {}",
            hex::encode(got),
            hex::encode(expect.master)
        ));
    }
    match (verifier_pk, expect.verifier) {
        (None, None) => Ok(()),
        (Some(_), None) => Err("a verifier key needs its expected kid".into()),
        (None, Some(_)) => Err("an expected verifier kid without a verifier key".into()),
        (Some(v), Some(want)) => {
            let got = kid_of(&cose_key_xwing(v));
            if got == want {
                Ok(())
            } else {
                Err(format!(
                    "verifier key kid {} is not the expected {}",
                    hex::encode(got),
                    hex::encode(want)
                ))
            }
        }
    }
}

/// Mint one deployment auditor key. `master_pk` and `verifier_pk` are raw X-Wing public keys.
/// `seed`, `eseed_d` and `eseed_v` are zeroized before this returns, whatever the outcome.
pub fn mint(
    bus_id: &str,
    master_pk: &[u8],
    verifier_pk: Option<&[u8]>,
    expect: &Expect,
    seed: &mut [u8; DK_SEED_LEN],
    eseed_d: &mut [u8; ESEED_LEN],
    eseed_v: &mut [u8; ESEED_LEN],
) -> Result<Minted, String> {
    let out = check_inputs(master_pk, verifier_pk, expect)
        .and_then(|()| mint_inner(bus_id, master_pk, verifier_pk, seed, eseed_d, eseed_v));
    seed.zeroize();
    eseed_d.zeroize();
    eseed_v.zeroize();
    out
}

fn mint_inner(
    bus_id: &str,
    master_pk: &[u8],
    verifier_pk: Option<&[u8]>,
    seed: &[u8; DK_SEED_LEN],
    eseed_d: &[u8; ESEED_LEN],
    eseed_v: &[u8; ESEED_LEN],
) -> Result<Minted, String> {
    if bus_id.is_empty() {
        return Err("bus_id is empty".into());
    }
    let (mut dk, raw) = Kem::keygen_derand(seed);
    dk.zeroize();
    let pk = cose_key_xwing(&raw);
    let akid = kid_of(&pk);
    let auditor_master = kid_of(&cose_key_xwing(master_pk));
    let blob_d = seal_blob(
        master_pk,
        &info_d(bus_id, &akid),
        &aad_d(bus_id, &akid, &auditor_master)?,
        seed,
        eseed_d,
    )
    .map_err(|e| format!("master key: {e}"))?;
    let blob_v = match verifier_pk {
        None => None,
        Some(v) => {
            let vekid = kid_of(&cose_key_xwing(v));
            if vekid == auditor_master {
                return Err("the verifier key is the master key: blob_v would be a second blob_d".into());
            }
            let b = seal_blob(v, &info_v(bus_id, &akid), &aad_v(bus_id, &akid, &vekid)?, seed, eseed_v)
                .map_err(|e| format!("verifier key: {e}"))?;
            Some((b, vekid))
        }
    };
    Ok(Minted {
        pk_hash: hash::sha256(&raw),
        blob_hash: hash::sha256(&blob_d),
        pk,
        akid,
        auditor_master,
        blob_d,
        blob_v,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(b: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let Value::Array(v) = ciborium::from_reader::<Value, _>(b).unwrap() else {
            panic!("not an array")
        };
        let mut it = v.into_iter().map(|x| x.into_bytes().unwrap());
        (it.next().unwrap(), it.next().unwrap())
    }

    fn run(verifier: bool) -> ([u8; 32], [u8; 32], Minted) {
        let (m_dk, m_pk) = Kem::keygen_derand(&[0x11; 32]);
        let (v_dk, v_pk) = Kem::keygen_derand(&[0x22; 32]);
        let mut seed = [0x33; 32];
        let (mut ed, mut ev) = ([0x44; 64], [0x55; 64]);
        let expect = Expect {
            master: kid_of(&cose_key_xwing(&m_pk)),
            verifier: verifier.then(|| kid_of(&cose_key_xwing(&v_pk))),
        };
        let m = mint(
            "bus-1",
            &m_pk,
            verifier.then_some(&v_pk[..]),
            &expect,
            &mut seed,
            &mut ed,
            &mut ev,
        )
        .unwrap();
        assert_eq!((seed, ed, ev), ([0; 32], [0; 64], [0; 64]), "randomness zeroized");
        (*m_dk, *v_dk, m)
    }

    /// The master opens blob_d, re-derives the key from the seed and gets the same akid and
    /// pk_hash; the entry's blob_hash and auditor_master follow from the inputs.
    #[test]
    fn the_master_opens_blob_d_and_re_derives_the_key() {
        let (m_dk, _, m) = run(false);
        assert!(m.blob_v.is_none());
        assert_eq!(m.blob_hash, hash::sha256(&m.blob_d));
        let m_pk = Kem::keygen_derand(&[0x11; 32]).1;
        assert_eq!(m.auditor_master, kid_of(&cose_key_xwing(&m_pk)));
        let (enc, ct) = blob(&m.blob_d);
        let aad = aad_d("bus-1", &m.akid, &m.auditor_master).unwrap();
        let seed: [u8; 32] = seal::open::<Kem>(&m_dk, &enc, &info_d("bus-1", &m.akid), &aad, &ct)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(seed, [0x33; 32]);
        let raw = Kem::keygen_derand(&seed).1;
        assert_eq!(kid_of(&cose_key_xwing(&raw)), m.akid);
        assert_eq!(hash::sha256(&raw), m.pk_hash);
        assert_eq!(m.pk, cose_key_xwing(&raw));
    }

    /// The verifier opens blob_v under its own domain, and neither blob opens under the other's
    /// label or with a swapped akid.
    #[test]
    fn the_verifier_opens_blob_v_and_the_domains_do_not_cross() {
        let (m_dk, v_dk, m) = run(true);
        let (bv, vekid) = m.blob_v.clone().unwrap();
        let (enc, ct) = blob(&bv);
        let aad = aad_v("bus-1", &m.akid, &vekid).unwrap();
        let seed = seal::open::<Kem>(&v_dk, &enc, &info_v("bus-1", &m.akid), &aad, &ct).unwrap();
        assert_eq!(seed, vec![0x33; 32]);
        // blob_v under the deploy-auditor label, and blob_d with a swapped akid, both fail
        let aad_wrong = aad_d("bus-1", &m.akid, &vekid).unwrap();
        assert!(seal::open::<Kem>(&v_dk, &enc, &info_d("bus-1", &m.akid), &aad_wrong, &ct).is_err());
        let (enc, ct) = blob(&m.blob_d);
        let other = [0xee; 16];
        let aad = aad_d("bus-1", &other, &m.auditor_master).unwrap();
        assert!(seal::open::<Kem>(&m_dk, &enc, &info_d("bus-1", &other), &aad, &ct).is_err());
    }

    /// Refusals, each with the randomness zeroized: the verifier key is the master key, a bad
    /// master key, an empty bus id, and an input key that is not the custody record's.
    #[test]
    fn refusals() {
        let m_pk = Kem::keygen_derand(&[0x11; 32]).1;
        let v_pk = Kem::keygen_derand(&[0x22; 32]).1;
        let mk = kid_of(&cose_key_xwing(&m_pk));
        let vk = kid_of(&cose_key_xwing(&v_pk));
        let ok = Expect {
            master: mk,
            verifier: None,
        };
        let try_ = |master: &[u8], ver: Option<&[u8]>, ex: Expect, bus: &str| {
            let (mut s, mut a, mut b) = ([1; 32], [2; 64], [3; 64]);
            let r = mint(bus, master, ver, &ex, &mut s, &mut a, &mut b);
            assert_eq!((s, a, b), ([0; 32], [0; 64], [0; 64]), "zeroized on refusal too");
            r.unwrap_err()
        };
        let both = Expect {
            master: mk,
            verifier: Some(mk),
        };
        assert!(try_(&m_pk, Some(&m_pk), both, "bus-1").contains("master key"));
        assert!(try_(&[0; 7], None, ok, "bus-1").contains("not the expected"));
        assert!(!try_(&m_pk, None, ok, "").is_empty());
        // swapped files: the master or the verifier is not the custody record's key
        assert!(try_(&v_pk, None, ok, "bus-1").contains("master key kid"));
        let ex = Expect {
            master: mk,
            verifier: Some([0xee; 16]),
        };
        assert!(try_(&m_pk, Some(&v_pk), ex, "bus-1").contains("verifier key kid"));
        assert!(try_(&m_pk, Some(&v_pk), ok, "bus-1").contains("needs its expected kid"));
        let ex = Expect {
            master: mk,
            verifier: Some(vk),
        };
        assert!(try_(&m_pk, None, ex, "bus-1").contains("without a verifier key"));
    }
}
