// SPDX-License-Identifier: AGPL-3.0-only

//! Known-answer tests from `spec/vectors/` (protocol §14). These run on every enabled KEM
//! backend; with both backends on, ciphertexts are cross-decapsulated (ADR 0002).

use serde::Deserialize;
use std::path::PathBuf;
use plasma_core_crypto::kem::{CT_LEN, EK_LEN, HybridKem};

#[derive(Deserialize)]
struct File {
    vectors: Vec<Vector>,
}
#[derive(Deserialize)]
struct Vector {
    name: String,
    inputs: serde_json::Value,
    expected: serde_json::Value,
}

fn load(rel: &str) -> File {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors")
        .join(rel);
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}
fn h(v: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

fn xwing_kats<K: HybridKem>(label: &str) {
    for v in load("kem/xwing.json").vectors {
        let seed: [u8; 32] = h(&v.inputs, "seed").try_into().unwrap();
        let eseed: [u8; 64] = h(&v.inputs, "eseed").try_into().unwrap();
        let (dk, ek) = K::keygen_derand(&seed);
        assert_eq!(ek.len(), EK_LEN);
        assert_eq!(dk.to_vec(), h(&v.expected, "sk"), "{label} {} sk", v.name);
        assert_eq!(ek, h(&v.expected, "pk"), "{label} {} pk", v.name);
        let (ct, ss) = K::encaps_derand(&ek, &eseed).unwrap();
        assert_eq!(ct.len(), CT_LEN);
        assert_eq!(ct, h(&v.expected, "ct"), "{label} {} ct", v.name);
        assert_eq!(ss.to_vec(), h(&v.expected, "ss"), "{label} {} ss", v.name);
        assert_eq!(
            K::decaps(&dk, &ct).unwrap().to_vec(),
            h(&v.expected, "ss"),
            "{label} {} decaps",
            v.name
        );
    }
}

#[cfg(feature = "kem-libcrux")]
#[test]
fn xwing_vectors_libcrux() {
    xwing_kats::<plasma_core_crypto::kem::libcrux::XWing>("libcrux");
}

#[cfg(feature = "kem-rustcrypto")]
#[test]
fn xwing_vectors_rustcrypto() {
    xwing_kats::<plasma_core_crypto::kem::rustcrypto::XWing>("rustcrypto");
}

#[cfg(all(feature = "kem-libcrux", feature = "kem-rustcrypto"))]
#[test]
fn xwing_backends_interoperate() {
    use plasma_core_crypto::kem::{libcrux::XWing as L, rustcrypto::XWing as R};
    for v in load("kem/xwing.json").vectors {
        let seed: [u8; 32] = h(&v.inputs, "seed").try_into().unwrap();
        let eseed: [u8; 64] = h(&v.inputs, "eseed").try_into().unwrap();
        let (dk_l, ek_l) = L::keygen_derand(&seed);
        let (dk_r, ek_r) = R::keygen_derand(&seed);
        assert_eq!(ek_l, ek_r);
        let (ct_l, ss_l) = L::encaps_derand(&ek_l, &eseed).unwrap();
        let (ct_r, ss_r) = R::encaps_derand(&ek_r, &eseed).unwrap();
        assert_eq!(ct_l, ct_r);
        assert_eq!(ss_l, ss_r);
        assert_eq!(
            R::decaps(&dk_r, &ct_l).unwrap(),
            ss_l,
            "libcrux ct -> rustcrypto decaps"
        );
        assert_eq!(
            L::decaps(&dk_l, &ct_r).unwrap(),
            ss_r,
            "rustcrypto ct -> libcrux decaps"
        );
    }
}

#[test]
fn primitive_rfc_vectors() {
    use chacha20poly1305::{
        ChaCha20Poly1305, KeyInit,
        aead::{Aead, Payload},
    };
    use ed25519_dalek::{Signer, SigningKey};
    for v in load("primitives/rfc.json").vectors {
        match v.name.as_str() {
            "ed25519-rfc8032-7.1-test1" => {
                let sk = SigningKey::from_bytes(&h(&v.inputs, "sk").try_into().unwrap());
                assert_eq!(sk.verifying_key().to_bytes().to_vec(), h(&v.expected, "pk"));
                assert_eq!(sk.sign(&h(&v.inputs, "msg")).to_bytes().to_vec(), h(&v.expected, "sig"));
            }
            "hkdf-sha256-rfc5869-A.1" => {
                let (prk, hk) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(&h(&v.inputs, "salt")), &h(&v.inputs, "ikm"));
                let mut okm = vec![0u8; usize::from_str_radix(v.inputs["L"].as_str().unwrap(), 16).unwrap()];
                hk.expand(&h(&v.inputs, "info"), &mut okm).unwrap();
                assert_eq!(prk.to_vec(), h(&v.expected, "prk"));
                assert_eq!(okm, h(&v.expected, "okm"));
            }
            "chacha20poly1305-rfc8439-2.8.2" => {
                let c = ChaCha20Poly1305::new_from_slice(&h(&v.inputs, "key")).unwrap();
                let nonce = chacha20poly1305::Nonce::try_from(h(&v.inputs, "nonce").as_slice()).unwrap();
                let ct = c
                    .encrypt(
                        &nonce,
                        Payload {
                            msg: &h(&v.inputs, "pt"),
                            aad: &h(&v.inputs, "aad"),
                        },
                    )
                    .unwrap();
                assert_eq!(ct[..16].to_vec(), h(&v.expected, "ct_prefix16"));
                assert_eq!(ct[ct.len() - 16..].to_vec(), h(&v.expected, "tag"));
            }
            "x25519-rfc7748-6.1" => {
                // x25519-dalek is exercised through the KEM backends; the X-Wing vectors cover it.
            }
            other => panic!("unknown vector {other}"),
        }
    }
}

/// draft-ietf-hpke-pq-04 Appendix A.5 is exactly protocol suite 1. The whole chain is checked:
/// DeriveKeyPair(ikmR) -> (skRm, pkRm); Encap with ikmE as the X-Wing seed -> (enc, shared_secret);
/// the receiver context opens all encryptions and reproduces every export; the sender context
/// with the same seed produces the same ciphertexts; and our `seal`/`open` wrapper round-trips
/// and binds the slot aad (acceptance A1.1, A1.4).
#[cfg(feature = "seal")]
fn hpke_suite1<K: HybridKem>(label: &str) {
    use hpke::aead::ChaCha20Poly1305;
    use hpke::kdf::HkdfSha256;
    use hpke::{Kem as _, OpModeR, OpModeS, Serializable};
    use plasma_core_crypto::seal::{self, Kem, SeedRng};
    for v in load("hpke/suite-1.json").vectors {
        let ikmr = h(&v.inputs, "ikmR");
        let ikme: [u8; 64] = h(&v.inputs, "ikmE").try_into().unwrap();
        let info = h(&v.inputs, "info");
        let (sk, pk) = Kem::<K>::derive_keypair(&ikmr);
        assert_eq!(
            sk.to_bytes().to_vec(),
            h(&v.expected, "skRm"),
            "{label} {} skRm",
            v.name
        );
        assert_eq!(
            pk.to_bytes().to_vec(),
            h(&v.expected, "pkRm"),
            "{label} {} pkRm",
            v.name
        );
        let (ss, enc) = Kem::<K>::encap_with_rng(&pk, None, &mut SeedRng::new(&ikme)).unwrap();
        assert_eq!(ss.0.to_vec(), h(&v.expected, "shared_secret"), "{label} shared_secret");
        assert_eq!(enc.to_bytes().to_vec(), h(&v.expected, "enc"), "{label} enc");
        let encs = v.expected["encryptions"].as_array().unwrap();
        let exps = v.expected["exports"].as_array().unwrap();
        let mut rx =
            hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem<K>>(&OpModeR::Base, &sk, &enc, &info).unwrap();
        let (enc2, mut tx) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem<K>>(
            &OpModeS::Base,
            &pk,
            &info,
            &mut SeedRng::new(&ikme),
        )
        .unwrap();
        assert_eq!(enc2.to_bytes(), enc.to_bytes());
        for (i, e) in encs.iter().enumerate() {
            let pt = rx
                .open(&h(e, "ct"), &h(e, "aad"))
                .unwrap_or_else(|x| panic!("{label} open #{i}: {x}"));
            assert_eq!(pt, h(e, "pt"), "{label} pt #{i}");
            assert_eq!(
                tx.seal(&h(e, "pt"), &h(e, "aad")).unwrap(),
                h(e, "ct"),
                "{label} ct #{i}"
            );
        }
        for (i, x) in exps.iter().enumerate() {
            let mut out = vec![0u8; x["L"].as_u64().unwrap() as usize];
            rx.export(&h(x, "exporter_context"), &mut out).unwrap();
            assert_eq!(out, h(x, "exported_value"), "{label} export #{i}");
        }
        // The single-shot wrapper (protocol §6.2) over the same keys and the vector's first message.
        let e0 = &encs[0];
        let (enc3, ct3) = seal::seal::<K>(&pk.0, &info, &h(e0, "aad"), &h(e0, "pt"), &ikme).unwrap();
        assert_eq!(enc3, h(&v.expected, "enc"));
        assert_eq!(ct3, h(e0, "ct"), "{label} single-shot seal == first vector ciphertext");
        assert_eq!(
            seal::open::<K>(&sk.0, &enc3, &info, &h(e0, "aad"), &ct3).unwrap(),
            h(e0, "pt")
        );
        // Slot binding (A1.4): any other aad, info or enc fails to open; nothing else about the bytes changes.
        let txn = [7u8; 16];
        let aad = seal::slot_aad(&txn, 3, 2, "heidi", "inbox:ivan").unwrap();
        let aad_other_step = seal::slot_aad(&txn, 4, 2, "heidi", "inbox:ivan").unwrap();
        let aad_other_rcp = seal::slot_aad(&txn, 3, 2, "heidi", "inbox:judy").unwrap();
        let inf = seal::info("example", "heidi", "inbox:ivan", &[1u8; 16]);
        let (enc4, ct4) = seal::seal::<K>(&pk.0, &inf, &aad, b"the body", &ikme).unwrap();
        assert_eq!(seal::open::<K>(&sk.0, &enc4, &inf, &aad, &ct4).unwrap(), b"the body");
        assert_eq!(
            seal::open::<K>(&sk.0, &enc4, &inf, &aad_other_step, &ct4),
            Err(plasma_core_crypto::Error::Open)
        );
        assert_eq!(
            seal::open::<K>(&sk.0, &enc4, &inf, &aad_other_rcp, &ct4),
            Err(plasma_core_crypto::Error::Open)
        );
        let other_info = seal::info("example", "heidi", "inbox:ivan", &[2u8; 16]);
        assert_eq!(
            seal::open::<K>(&sk.0, &enc4, &other_info, &aad, &ct4),
            Err(plasma_core_crypto::Error::Open)
        );
        let mut bad_enc = enc4.clone();
        bad_enc[0] ^= 1;
        assert_eq!(
            seal::open::<K>(&sk.0, &bad_enc, &inf, &aad, &ct4),
            Err(plasma_core_crypto::Error::Open)
        );
        assert_eq!(
            seal::open::<K>(&sk.0, &enc4[..1119], &inf, &aad, &ct4),
            Err(plasma_core_crypto::Error::BadEnc)
        );
    }
}

#[cfg(all(feature = "seal", feature = "kem-libcrux"))]
#[test]
fn hpke_suite1_libcrux() {
    hpke_suite1::<plasma_core_crypto::kem::libcrux::XWing>("libcrux");
}

#[cfg(all(feature = "seal", feature = "kem-rustcrypto"))]
#[test]
fn hpke_suite1_rustcrypto() {
    hpke_suite1::<plasma_core_crypto::kem::rustcrypto::XWing>("rustcrypto");
}

#[cfg(all(feature = "seal", feature = "kem-libcrux", feature = "kem-rustcrypto"))]
#[test]
fn hpke_backends_interoperate() {
    use plasma_core_crypto::kem::{libcrux::XWing as L, rustcrypto::XWing as R};
    use plasma_core_crypto::seal;
    let seed = [9u8; 32];
    let eseed = [5u8; 64];
    let (dk, ek) = L::keygen_derand(&seed);
    let aad = seal::slot_aad(&[1u8; 16], 1, 1, "a", "inbox:b").unwrap();
    let inf = seal::info("bus", "a", "inbox:b", &[0u8; 16]);
    let (enc, ct) = seal::seal::<L>(&ek, &inf, &aad, b"x", &eseed).unwrap();
    assert_eq!(
        seal::open::<R>(&dk, &enc, &inf, &aad, &ct).unwrap(),
        b"x",
        "libcrux seal -> rustcrypto open"
    );
    let (enc, ct) = seal::seal::<R>(&ek, &inf, &aad, b"y", &eseed).unwrap();
    assert_eq!(
        seal::open::<L>(&dk, &enc, &inf, &aad, &ct).unwrap(),
        b"y",
        "rustcrypto seal -> libcrux open"
    );
}

/// The twelve edge cases of "Taming the many EdDSAs" with the verdicts the §4 rule fixes
/// (acceptance A1.8). Only case 3 (mixed-order A and R, cofactorless equation holds) is accepted.
#[test]
fn ed25519_edge_cases_follow_the_rule() {
    use plasma_core_crypto::sign::{check_point, check_public_key, check_scalar, verify_raw};
    let f = load("primitives/ed25519-edge.json");
    assert_eq!(f.vectors.len(), 12);
    for (i, v) in f.vectors.iter().enumerate() {
        let pk: [u8; 32] = h(&v.inputs, "pk").try_into().unwrap();
        let sig: [u8; 64] = h(&v.inputs, "sig").try_into().unwrap();
        let msg = h(&v.inputs, "msg");
        let want = v.expected["verify"].as_bool().unwrap();
        let got = verify_raw(&pk, &msg, &sig).is_ok();
        assert_eq!(got, want, "{} (#{i}): {}", v.name, v.expected);
        // The raw-byte checks alone explain every rejection the table attributes to S, A or R.
        let s: [u8; 32] = sig[32..].try_into().unwrap();
        let r: [u8; 32] = sig[..32].try_into().unwrap();
        match i {
            6..=7 => assert!(check_scalar(&s).is_err(), "case {i}: S out of bounds"),
            0 | 1 | 10 | 11 => assert!(check_point(&pk).is_err(), "case {i}: small or non-canonical A"),
            2 | 8..=9 => assert!(check_point(&r).is_err(), "case {i}: small or non-canonical R"),
            3..=5 => {
                assert!(check_scalar(&s).is_ok() && check_point(&pk).is_ok() && check_point(&r).is_ok());
                // mixed-order A: the registry would refuse it at enrolment (torsion component)
                assert!(
                    check_public_key(&pk).is_err(),
                    "case {i}: mixed-order A is not torsion-free"
                );
            }
            _ => unreachable!(),
        }
    }
    // RFC 8032 test-1 public key passes the registry check.
    let pk: [u8; 32] = hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        .unwrap()
        .try_into()
        .unwrap();
    check_public_key(&pk).unwrap();
}

/// A1.7: the same valid signature re-wrapped in any non-deterministic CBOR is rejected and
/// never yields a msg_id; the canonical form parses, verifies and hashes to the recorded id.
#[test]
fn envelope_noncanonical_rewraps_are_rejected() {
    use ed25519_dalek::VerifyingKey;
    use plasma_core_crypto::{Error, hash, sign};
    let f = load("envelope/noncanonical.json");
    let base = &f.vectors[0];
    assert_eq!(base.name, "canonical-envelope");
    let env = h(&base.expected, "envelope");
    let pk: [u8; 32] = h(&base.expected, "pk").try_into().unwrap();
    let aad = h(&base.expected, "external_aad");
    let (s, _) = sign::parse(&env).unwrap();
    assert_eq!(s.protected, h(&base.expected, "protected").as_slice());
    assert_eq!(s.kid.to_vec(), h(&base.expected, "kid"));
    assert_eq!(s.content_type, base.expected["content_type"].as_str().unwrap());
    sign::verify(&s, &VerifyingKey::from_bytes(&pk).unwrap(), &aad).unwrap();
    assert_eq!(hash::sha256(&env).to_vec(), h(&base.expected, "msg_id"));
    let mut n = 0;
    for v in &f.vectors[1..] {
        let bytes = h(&v.inputs, "envelope");
        assert_ne!(bytes, env);
        let want = v.expected["error"].as_str().unwrap();
        match sign::parse(&bytes) {
            Err(Error::BadCbor(_)) => assert_eq!(want, "bad_cbor", "{}", v.name),
            Err(Error::BadHeader(_)) => assert_eq!(want, "bad_header", "{}", v.name),
            Ok(_) => panic!("{}: expected {want}, but it parsed", v.name),
            Err(e) => panic!("{}: expected {want}, got {e:?}", v.name),
        }
        n += 1;
    }
    assert!(n >= 10, "{n} negative vectors");
}

/// `envelope/cose.json` (A1.3, COSE level): header rules of §4 fail at parse with the named
/// code; domain and signature faults fail at verify with `bad_signature`.
#[test]
fn envelope_cose_negatives() {
    use ed25519_dalek::VerifyingKey;
    use plasma_core_crypto::{Error, sign};
    let f = load("envelope/cose.json");
    let mut n = 0;
    for v in &f.vectors {
        let env = if v.expected.get("envelope").is_some() {
            h(&v.expected, "envelope")
        } else {
            h(&v.inputs, "envelope")
        };
        let pk: [u8; 32] = if v.expected.get("pk").is_some() {
            h(&v.expected, "pk")
        } else {
            h(&v.inputs, "pk")
        }
        .try_into()
        .unwrap();
        let aad = h(&v.inputs, "verify_aad");
        let vk = VerifyingKey::from_bytes(&pk).unwrap();
        let result: Result<(), Error> = sign::parse(&env).and_then(|(s, _)| {
            if let Some(ct) = v.inputs.get("expect_content_type")
                && s.content_type != ct.as_str().unwrap()
            {
                return Err(Error::BadHeader("content type".into()));
            }
            sign::verify(&s, &vk, &aad)
        });
        match v.expected.get("error").and_then(|e| e.as_str()) {
            None => result.unwrap_or_else(|e| panic!("{}: {e}", v.name)),
            Some(code) => {
                let got = match &result {
                    Ok(()) => panic!("{}: expected {code}, but it verified", v.name),
                    Err(Error::BadCbor(_)) => "bad_cbor",
                    Err(Error::BadHeader(_)) => "bad_header",
                    Err(Error::BadAlg) => "bad_alg",
                    Err(Error::BadSignature) => "bad_signature",
                    Err(e) => panic!("{}: {e}", v.name),
                };
                assert_eq!(got, code, "{}", v.name);
                n += 1;
            }
        }
    }
    assert!(n >= 15, "{n} negatives");
}

/// A1.2: NIST ACVP FIPS 203 vectors for ML-KEM-768 (`kem/ml-kem-768.json`: 25 keyGen, 25 encaps,
/// 10 decaps incl. implicit rejection, 10 + 10 key checks) on the libcrux implementation that
/// X-Wing uses by default.
#[cfg(feature = "kem-libcrux")]
#[test]
fn ml_kem_768_acvp_libcrux() {
    use libcrux_ml_kem::mlkem768::{
        MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey, decapsulate, encapsulate, generate_key_pair,
        validate_private_key, validate_public_key,
    };
    // FIPS 203 §7.3 checks the dk's stored H(ek) and the ciphertext length; a zero ciphertext of
    // the right length lets the hash check run on its own (`validate_private_key_only` is not public).
    let zero_ct = MlKem768Ciphertext::from([0u8; 1088]);
    let mut counts = [0usize; 5];
    for v in load("kem/ml-kem-768.json").vectors {
        let kind = v.name.split('-').next().unwrap();
        match kind {
            "keygen" => {
                let mut r = [0u8; 64];
                r[..32].copy_from_slice(&h(&v.inputs, "d"));
                r[32..].copy_from_slice(&h(&v.inputs, "z"));
                let kp = generate_key_pair(r);
                assert_eq!(kp.pk().to_vec(), h(&v.expected, "ek"), "{} ek", v.name);
                assert_eq!(kp.sk().to_vec(), h(&v.expected, "dk"), "{} dk", v.name);
                counts[0] += 1;
            }
            "encaps" => {
                let ek = MlKem768PublicKey::try_from(h(&v.inputs, "ek").as_slice()).unwrap();
                let m: [u8; 32] = h(&v.inputs, "m").try_into().unwrap();
                let (c, k) = encapsulate(&ek, m);
                assert_eq!(c.as_slice().to_vec(), h(&v.expected, "c"), "{} c", v.name);
                assert_eq!(k.to_vec(), h(&v.expected, "k"), "{} k", v.name);
                counts[1] += 1;
            }
            "decaps" => {
                let dk = MlKem768PrivateKey::try_from(h(&v.inputs, "dk").as_slice()).unwrap();
                let c = MlKem768Ciphertext::try_from(h(&v.inputs, "c").as_slice()).unwrap();
                assert_eq!(decapsulate(&dk, &c).to_vec(), h(&v.expected, "k"), "{} k", v.name);
                counts[2] += 1;
            }
            "ekcheck" => {
                let want = v.expected["valid"].as_bool().unwrap();
                let got = MlKem768PublicKey::try_from(h(&v.inputs, "ek").as_slice())
                    .map(|ek| validate_public_key(&ek))
                    .unwrap_or(false);
                assert_eq!(got, want, "{}", v.name);
                counts[3] += 1;
            }
            "dkcheck" => {
                let want = v.expected["valid"].as_bool().unwrap();
                let got = MlKem768PrivateKey::try_from(h(&v.inputs, "dk").as_slice())
                    .map(|dk| validate_private_key(&dk, &zero_ct))
                    .unwrap_or(false);
                assert_eq!(got, want, "{}", v.name);
                counts[4] += 1;
            }
            other => panic!("unknown vector kind {other}"),
        }
    }
    assert_eq!(counts, [25, 25, 10, 10, 10]);
}

/// A1.2 on the RustCrypto implementation (the cross-check backend). The ACVP decapsulation and
/// key-check vectors give the FIPS 203 expanded `dk`, not a seed, so the (deprecated in 0.3)
/// expanded encoding is the only way to load them.
#[cfg(feature = "kem-rustcrypto")]
#[test]
#[allow(deprecated)]
fn ml_kem_768_acvp_rustcrypto() {
    use ml_kem::kem::Decapsulate;
    use ml_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, KeyExport, MlKem768, Seed};
    type Dk = DecapsulationKey<MlKem768>;
    type Ek = EncapsulationKey<MlKem768>;
    let mut counts = [0usize; 5];
    for v in load("kem/ml-kem-768.json").vectors {
        let kind = v.name.split('-').next().unwrap();
        match kind {
            "keygen" => {
                let mut seed = Seed::default();
                seed[..32].copy_from_slice(&h(&v.inputs, "d"));
                seed[32..].copy_from_slice(&h(&v.inputs, "z"));
                let dk = Dk::from_seed(seed);
                assert_eq!(
                    dk.encapsulation_key().to_bytes().to_vec(),
                    h(&v.expected, "ek"),
                    "{} ek",
                    v.name
                );
                assert_eq!(dk.to_expanded_bytes().to_vec(), h(&v.expected, "dk"), "{} dk", v.name);
                counts[0] += 1;
            }
            "encaps" => {
                let ek = Ek::new(&h(&v.inputs, "ek").as_slice().try_into().unwrap()).unwrap();
                let m = h(&v.inputs, "m").as_slice().try_into().unwrap();
                let (c, k) = ek.encapsulate_deterministic(&m);
                assert_eq!(c.to_vec(), h(&v.expected, "c"), "{} c", v.name);
                assert_eq!(k.to_vec(), h(&v.expected, "k"), "{} k", v.name);
                counts[1] += 1;
            }
            "decaps" => {
                let dk = Dk::from_expanded_bytes(&h(&v.inputs, "dk").as_slice().try_into().unwrap()).unwrap();
                let c: Ciphertext<MlKem768> = h(&v.inputs, "c").as_slice().try_into().unwrap();
                assert_eq!(dk.decapsulate(&c).to_vec(), h(&v.expected, "k"), "{} k", v.name);
                counts[2] += 1;
            }
            "ekcheck" => {
                let want = v.expected["valid"].as_bool().unwrap();
                let got = h(&v.inputs, "ek")
                    .as_slice()
                    .try_into()
                    .ok()
                    .and_then(|k| Ek::new(&k).ok())
                    .is_some();
                assert_eq!(got, want, "{}", v.name);
                counts[3] += 1;
            }
            "dkcheck" => {
                let want = v.expected["valid"].as_bool().unwrap();
                let got = h(&v.inputs, "dk")
                    .as_slice()
                    .try_into()
                    .ok()
                    .and_then(|k| Dk::from_expanded_bytes(&k).ok())
                    .is_some();
                assert_eq!(got, want, "{}", v.name);
                counts[4] += 1;
            }
            other => panic!("unknown vector kind {other}"),
        }
    }
    assert_eq!(counts, [25, 25, 10, 10, 10]);
}

/// `ledger/merkle.json` (A3.1): roots, every inclusion proof and every consistency proof for
/// sizes up to 8 verify with the RFC 9162 algorithms; the leaves are the file's own inputs.
#[test]
fn ledger_merkle_vectors() {
    use plasma_core_crypto::merkle::{verify_consistency, verify_inclusion};
    let f = load("ledger/merkle.json");
    let leaves: Vec<Vec<u8>> = (0..8).map(|i| format!("entry-{i}").into_bytes()).collect();
    let (mut roots, mut incl, mut cons) = (0, 0, 0);
    for v in &f.vectors {
        if v.name.starts_with("root-") {
            let ls: Vec<Vec<u8>> = v.inputs["leaves"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| hex::decode(x.as_str().unwrap()).unwrap())
                .collect();
            let refs: Vec<&[u8]> = ls.iter().map(|x| x.as_slice()).collect();
            assert_eq!(
                plasma_core_crypto::hash::merkle_root(&refs).to_vec(),
                h(&v.expected, "root"),
                "{}",
                v.name
            );
            roots += 1;
        } else if v.name.starts_with("inclusion-") {
            let leaf = h(&v.inputs, "leaf");
            let idx = v.inputs["leaf_index"].as_u64().unwrap();
            let n = v.inputs["tree_size"].as_u64().unwrap();
            assert_eq!(leaf, leaves[idx as usize]);
            let path: Vec<[u8; 32]> = v.expected["path"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| hex::decode(x.as_str().unwrap()).unwrap().try_into().unwrap())
                .collect();
            let root: [u8; 32] = h(&v.expected, "root").try_into().unwrap();
            assert!(verify_inclusion(&leaf, idx, n, &path, &root), "{}", v.name);
            incl += 1;
        } else if v.name.starts_with("consistency-") {
            let m = v.inputs["first"].as_u64().unwrap();
            let n = v.inputs["second"].as_u64().unwrap();
            let proof: Vec<[u8; 32]> = v.expected["proof"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| hex::decode(x.as_str().unwrap()).unwrap().try_into().unwrap())
                .collect();
            let r1: [u8; 32] = h(&v.expected, "first_root").try_into().unwrap();
            let r2: [u8; 32] = h(&v.expected, "second_root").try_into().unwrap();
            assert!(verify_consistency(m, n, &r1, &r2, &proof), "{}", v.name);
            cons += 1;
        } else {
            panic!("unknown vector {}", v.name);
        }
    }
    assert_eq!((roots, incl, cons), (9, 36, 36));
}
