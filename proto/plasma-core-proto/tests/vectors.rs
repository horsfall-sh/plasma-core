// SPDX-License-Identifier: AGPL-3.0-only

//! `spec/vectors/envelope/basic.json` (protocol §14; acceptance A1.3, A1.5): every positive parses,
//! verifies, re-encodes to the same bytes and opens; every negative fails with the named code
//! and field, on the first rule it breaks.

use plasma_core_crypto::kem::{Default as Kem, HybridKem};
use plasma_core_crypto::{seal, sign};
use plasma_core_proto::message::{check_body, parse_envelope};
use plasma_core_proto::{EncForm, Error, Header, Message, msg_id};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Deserialize)]
struct File {
    vectors: Vec<Vector>,
}
#[derive(Deserialize)]
struct Vector {
    name: String,
    inputs: serde_json::Value,
    expected: serde_json::Value,
    negative: bool,
}

fn load(rel: &str) -> File {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors")
        .join(rel);
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}
fn h(v: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap_or_else(|| panic!("missing {k}"))).unwrap()
}

#[test]
fn envelope_basic_vectors() {
    let f = load("envelope/basic.json");
    let mut positives = 0;
    let mut negatives = 0;
    for v in &f.vectors {
        let aad = plasma_core_crypto::domain(v.inputs["bus_id"].as_str().unwrap(), "msg");
        if !v.negative {
            let env = h(&v.expected, "envelope");
            let p = parse_envelope(&env).unwrap_or_else(|e| panic!("{}: {e}", v.name));
            assert_eq!(
                p.sign1.payload,
                h(&v.expected, "header").as_slice(),
                "{} header bytes",
                v.name
            );
            assert_eq!(p.sign1.kid.to_vec(), h(&v.expected, "kid"), "{} kid", v.name);
            let pk: [u8; 32] = h(&v.expected, "pk").try_into().unwrap();
            sign::verify(&p.sign1, &ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap(), &aad).unwrap();
            assert_eq!(p.header.encode().unwrap(), p.sign1.payload, "{} re-encode", v.name);
            assert_eq!(Header::decode(p.sign1.payload).unwrap(), p.header);
            assert_eq!(msg_id(&env).to_vec(), h(&v.expected, "msg_id"), "{} msg_id", v.name);
            let m = Message::decode(&h(&v.expected, "message")).unwrap();
            assert_eq!(m.envelope, env);
            let body = v.expected.get("body").map(|_| h(&v.expected, "body"));
            assert_eq!(m.body, body, "{} body", v.name);
            check_body(&p.header, m.body.as_deref()).unwrap();
            if v.name == "msg-sealed-request" {
                let seed: [u8; 32] = h(&v.expected, "kem_seed").try_into().unwrap();
                let (dk, ek) = Kem::keygen_derand(&seed);
                assert_eq!(ek, h(&v.expected, "kem_pk"));
                let e = p.header.enc.as_ref().unwrap();
                assert_eq!(e.rkid.to_vec(), h(&v.expected, "rkid"));
                let info = seal::info(
                    v.inputs["bus_id"].as_str().unwrap(),
                    &p.header.snd,
                    &p.header.rcp.to_string(),
                    &e.rkid,
                );
                assert_eq!(info, h(&v.expected, "seal_info"));
                let slot = seal::slot_aad(
                    &p.header.txn,
                    p.header.step,
                    p.header.seq,
                    &p.header.snd,
                    &p.header.rcp.to_string(),
                )
                .unwrap();
                assert_eq!(slot, h(&v.expected, "seal_aad"));
                let EncForm::Direct { enc } = &e.form else {
                    panic!("vector is a single seal")
                };
                let pt = seal::open::<Kem>(&dk, enc, &info, &slot, m.body.as_ref().unwrap()).unwrap();
                assert_eq!(pt, h(&v.expected, "plaintext"), "opened plaintext");
            }
            positives += 1;
        } else {
            let env = h(&v.inputs, "envelope");
            let m = Message::decode(&h(&v.inputs, "message")).unwrap();
            assert_eq!(m.envelope, env);
            // Every negative is validly signed, so the code it names is the rule it breaks and
            // not a signature failure that happens to come first (Q2-24).
            let (s1, _) = sign::parse(&env).unwrap_or_else(|e| panic!("{}: COSE: {e}", v.name));
            let pk: [u8; 32] = h(&v.inputs, "pk").try_into().unwrap();
            sign::verify(&s1, &ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap(), &aad)
                .unwrap_or_else(|e| panic!("{}: negative is not validly signed: {e}", v.name));
            let want_code = v.expected["error"].as_str().unwrap();
            let want_field = v.expected["field"].as_str().unwrap();
            let got: Error = match parse_envelope(&env) {
                Err(e) => e,
                Ok(p) => check_body(&p.header, m.body.as_deref())
                    .err()
                    .unwrap_or_else(|| panic!("{}: expected {want_code}, but it passed", v.name)),
            };
            assert_eq!(got.code(), want_code, "{}: {got}", v.name);
            if !want_field.is_empty() {
                let detail = match &got {
                    Error::BadHeader(s) | Error::BadCbor(s) => s.as_str(),
                    _ => "",
                };
                assert!(
                    detail.is_empty() || detail.starts_with(want_field),
                    "{}: field {want_field:?} vs detail {detail:?}",
                    v.name
                );
            }
            negatives += 1;
        }
    }
    assert_eq!(positives, 4);
    assert!(negatives >= 46, "{negatives} negatives");
}

/// `spec/vectors/request/basic.json` (§7, §7.1): every op's request parses, verifies with purpose
/// `req`, round-trips to the same bytes; every negative names the argument it breaks.
#[test]
fn request_basic_vectors() {
    use plasma_core_proto::request::Request;
    let f = load("request/basic.json");
    let mut pos = 0;
    let mut neg = 0;
    for v in &f.vectors {
        let aad = plasma_core_crypto::domain(v.inputs["bus_id"].as_str().unwrap(), "req");
        assert_eq!(aad, h(&v.inputs, "external_aad"));
        if !v.negative {
            let signed = h(&v.expected, "request");
            let (s, _) = sign::parse(&signed).unwrap();
            assert_eq!(s.content_type, sign::content_type("req"));
            let pk: [u8; 32] = h(&v.expected, "pk").try_into().unwrap();
            sign::verify(&s, &ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap(), &aad).unwrap();
            assert_eq!(s.payload, h(&v.expected, "payload").as_slice(), "{} payload", v.name);
            let r = Request::decode(s.payload).unwrap_or_else(|e| panic!("{}: {e}", v.name));
            assert_eq!(r.op().as_str(), v.expected["op"].as_str().unwrap(), "{} op", v.name);
            assert_eq!(r.encode().unwrap(), s.payload, "{} re-encode", v.name);
            pos += 1;
        } else {
            let signed = h(&v.inputs, "request");
            let (s, _) = sign::parse(&signed).unwrap();
            let pk: [u8; 32] = h(&v.inputs, "pk").try_into().unwrap();
            sign::verify(&s, &ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap(), &aad)
                .unwrap_or_else(|e| panic!("{}: negative is not validly signed: {e}", v.name));
            let want_field = v.expected["field"].as_str().unwrap();
            match Request::decode(s.payload) {
                Err(Error::BadHeader(d)) => assert!(d.starts_with(want_field), "{}: {d:?} vs {want_field:?}", v.name),
                Err(e) => panic!("{}: {e}", v.name),
                Ok(_) => panic!("{}: expected bad_header {want_field}, but it parsed", v.name),
            }
            neg += 1;
        }
    }
    // the two service ops have their own file, `call/request.json`
    let base_ops = plasma_core_proto::request::Op::ALL
        .iter()
        .filter(|o| {
            !o.is_svc() && !o.is_switch() && !o.is_status() && !o.is_pair() && !o.is_audit_store() && !o.is_topic()
        })
        .count();
    assert_eq!(pos, base_ops);
    assert!(neg >= 25, "{neg} negatives");
}

/// `hpke/generated.json` (A1.1): from seeds to ciphertext through the §6.2 builders; the body
/// opens with the derived decapsulation seed, and any other slot fails.
#[test]
fn hpke_generated_vectors() {
    let f = load("hpke/generated.json");
    assert!(f.vectors.len() >= 6);
    for v in &f.vectors {
        let kem_seed: [u8; 32] = h(&v.inputs, "kem_seed").try_into().unwrap();
        let eseed: [u8; 64] = h(&v.inputs, "eseed").try_into().unwrap();
        let rkid: [u8; 16] = h(&v.inputs, "rkid").try_into().unwrap();
        let txn: [u8; 16] = h(&v.inputs, "txn").try_into().unwrap();
        let step: u64 = v.inputs["step"].as_str().unwrap().parse().unwrap();
        let seq: u64 = v.inputs["seq"].as_str().unwrap().parse().unwrap();
        let snd = v.inputs["snd"].as_str().unwrap();
        let rcp = v.inputs["rcp"].as_str().unwrap();
        let pt = h(&v.inputs, "pt");
        let (dk, ek) = Kem::keygen_derand(&kem_seed);
        assert_eq!(ek, h(&v.expected, "kem_pk"), "{} pk", v.name);
        let info = seal::info(v.inputs["bus_id"].as_str().unwrap(), snd, rcp, &rkid);
        let aad = seal::slot_aad(&txn, step, seq, snd, rcp).unwrap();
        assert_eq!(info, h(&v.expected, "info"), "{} info", v.name);
        assert_eq!(aad, h(&v.expected, "aad"), "{} aad", v.name);
        let (enc, ct) = seal::seal::<Kem>(&ek, &info, &aad, &pt, &eseed).unwrap();
        assert_eq!(enc, h(&v.expected, "enc"), "{} enc", v.name);
        assert_eq!(ct, h(&v.expected, "ct"), "{} ct", v.name);
        assert_eq!(
            seal::open::<Kem>(&dk, &enc, &info, &aad, &ct).unwrap(),
            pt,
            "{} open",
            v.name
        );
        let other = seal::slot_aad(&txn, step, seq.wrapping_add(1), snd, rcp).unwrap();
        assert!(
            seal::open::<Kem>(&dk, &enc, &info, &other, &ct).is_err(),
            "{} slot binding",
            v.name
        );
    }
}

/// The stub registry view a vector carries.
fn static_view(vj: &serde_json::Value) -> plasma_core_proto::validate::StaticView {
    use plasma_core_proto::validate::{IdentityStatus, KeyInfo, KeyKind, StaticView};
    StaticView {
        keys: vj["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                (
                    hex::decode(k["kid"].as_str().unwrap()).unwrap().try_into().unwrap(),
                    KeyInfo {
                        owner: k["owner"].as_str().unwrap().into(),
                        kind: KeyKind::Sig,
                        alg: k["alg"].as_i64().unwrap(),
                        pk: hex::decode(k["pk"].as_str().unwrap()).unwrap().try_into().unwrap(),
                        valid_from: k["valid_from"].as_i64().unwrap(),
                        retired_at: k["retired_at"].as_i64(),
                        revoked_at: k["revoked_at"].as_i64(),
                    },
                )
            })
            .collect(),
        identities: vj["identities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                let s = match i["status"].as_str().unwrap() {
                    "active" => IdentityStatus::Active,
                    "suspended" => IdentityStatus::Suspended,
                    "frozen" => IdentityStatus::Frozen,
                    "revoked" => IdentityStatus::Revoked,
                    _ => IdentityStatus::Unknown,
                };
                (i["id"].as_str().unwrap().into(), s)
            })
            .collect(),
    }
}

/// `request/bus.json` (§7.4 steps 2–5; design D1): the validator's verdict on each request, given
/// the stub registry view in the vector, matches, including the two ordering cases.
#[test]
fn request_bus_vectors() {
    use plasma_core_proto::validate::{authenticate, time_window};
    let f = load("request/bus.json");
    assert!(f.vectors.len() >= 18);
    for v in &f.vectors {
        let view = static_view(&v.inputs["view"]);
        let bytes = h(&v.inputs, "request");
        let now = v.inputs["now"].as_i64().unwrap();
        let epoch = v.inputs["store_epoch"].as_i64().unwrap();
        let bus = v.inputs["bus_id"].as_str().unwrap();
        let got = match authenticate(&bytes, &view, bus) {
            Err(r) => Err(r),
            Ok(auth) => match time_window(&auth, now, epoch) {
                Err(r) => Err(r),
                Ok(()) => Ok((
                    auth.caller.clone(),
                    auth.request.op().as_str().to_string(),
                    auth.request_hash,
                )),
            },
        };
        match (&got, v.expected.get("error")) {
            (Err(r), Some(code)) => {
                assert_eq!(r.code, code.as_str().unwrap(), "{}", v.name);
                assert_eq!(
                    r.authenticated,
                    v.expected["authenticated"].as_bool().unwrap(),
                    "{} authenticated",
                    v.name
                );
                assert_eq!(
                    r.claimed.as_deref(),
                    v.expected["claimed"].as_str(),
                    "{} claimed",
                    v.name
                );
                assert_eq!(
                    r.security,
                    v.expected["security"].as_bool().unwrap(),
                    "{} security",
                    v.name
                );
            }
            (Ok((caller, op, hash)), None) => {
                assert_eq!(caller, v.expected["caller"].as_str().unwrap(), "{}", v.name);
                assert_eq!(op, v.expected["op"].as_str().unwrap(), "{}", v.name);
                assert_eq!(hash.to_vec(), h(&v.expected, "request_hash"), "{}", v.name);
            }
            (Err(r), None) => panic!("{}: expected ok, got {}", v.name, r.code),
            (Ok(_), Some(code)) => panic!("{}: expected {code}, got ok", v.name),
        }
    }
}

/// A rejection names the key id exactly when the COSE_Sign1 parsed (§10.1 "the claimed key id"),
/// whatever went wrong after that: content type, payload, registry state or signature.
#[test]
fn a_rejection_names_the_key_id_once_the_cose_sign1_parsed() {
    use ed25519_dalek::SigningKey;
    use plasma_core_proto::validate::{StaticView, authenticate};
    let nobody = StaticView {
        keys: vec![],
        identities: vec![],
    };
    let kid_named = |request: &[u8]| authenticate(request, &nobody, "testbus").unwrap_err().claimed_kid;

    // bytes that are no COSE_Sign1 name no key id
    assert_eq!(kid_named(b"\x00\x01"), None);
    assert_eq!(kid_named(b""), None);

    let sk = SigningKey::from_bytes(&[9; 32]);
    let kid = [0xc4; 16];
    let signed = |content_type: &str, payload: &[u8]| {
        sign::sign1(
            &sk,
            &kid,
            &sign::content_type(content_type),
            &plasma_core_crypto::domain("testbus", "req"),
            payload,
        )
        .unwrap()
    };
    // a wrong content type, and a payload that is not a request: both parsed, both name it
    assert_eq!(kid_named(&signed("ledger", b"\xa0")), Some(kid));
    assert_eq!(kid_named(&signed("req", b"\x00")), Some(kid));

    // every rejection in the request vectors names the key id its COSE_Sign1 carries
    let mut named = std::collections::BTreeSet::new();
    for v in &load("request/bus.json").vectors {
        let request = h(&v.inputs, "request");
        let view = static_view(&v.inputs["view"]);
        let Err(r) = authenticate(&request, &view, v.inputs["bus_id"].as_str().unwrap()) else {
            continue;
        };
        let carried = sign::parse(&request).unwrap().0.kid;
        assert_eq!(r.claimed_kid, Some(carried), "{}", v.name);
        named.insert(r.code);
    }
    for code in [
        "bad_header",
        "unknown_kid",
        "bad_signature",
        "key_revoked",
        "key_retired",
        "forged_sender",
    ] {
        assert!(named.contains(code), "no request vector is rejected with {code}");
    }
}

/// The registry view (every identity active) and chain state a `chain/basic.json` case carries.
fn chain_case(
    v: &Vector,
) -> (
    plasma_core_proto::validate::StaticView,
    plasma_core_proto::send::ChainState,
) {
    use plasma_core_proto::send::{ChainState, Existing};
    use plasma_core_proto::validate::{IdentityStatus, KeyInfo, KeyKind, StaticView};
    let vj = &v.inputs["view"];
    let view = StaticView {
        keys: vj["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                (
                    hex::decode(k["kid"].as_str().unwrap()).unwrap().try_into().unwrap(),
                    KeyInfo {
                        owner: k["owner"].as_str().unwrap().into(),
                        kind: KeyKind::Sig,
                        alg: k["alg"].as_i64().unwrap(),
                        pk: hex::decode(k["pk"].as_str().unwrap()).unwrap().try_into().unwrap(),
                        valid_from: k["valid_from"].as_i64().unwrap(),
                        retired_at: k["retired_at"].as_i64(),
                        revoked_at: k["revoked_at"].as_i64(),
                    },
                )
            })
            .collect(),
        identities: vj["identities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| (i["id"].as_str().unwrap().into(), IdentityStatus::Active))
            .collect(),
    };
    let c = &v.inputs["chain"];
    let chain = ChainState {
        last_step: c["last_step"].as_u64().unwrap(),
        last_step_hash: c["last_step_hash"]
            .as_str()
            .map(|h| hex::decode(h).unwrap().try_into().unwrap()),
        last_seq_of_sender: c["last_seq_of_sender"].as_u64().unwrap(),
        parties: c["parties"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().into())
            .collect(),
        existing: c["existing"].as_object().map(|e| Existing {
            sender: e["sender"].as_str().unwrap().into(),
            msg_id: hex::decode(e["msg_id"].as_str().unwrap()).unwrap().try_into().unwrap(),
            envelope: hex::decode(e["envelope"].as_str().unwrap()).unwrap(),
        }),
    };
    (view, chain)
}

/// §15: the send plan names the sender's status with its own code, as the request validator
/// does (Q2-24): a frozen or revoked sender is not `identity_suspended`.
#[test]
fn the_send_plan_names_each_sender_status() {
    use plasma_core_proto::send::plan;
    use plasma_core_proto::validate::{IdentityStatus, authenticate};
    let f = load("chain/basic.json");
    let v = f.vectors.iter().find(|v| v.expected.get("error").is_none()).unwrap();
    let (active, chain) = chain_case(v);
    let bus = v.inputs["bus_id"].as_str().unwrap();
    let now = v.inputs["now"].as_i64().unwrap();
    let request = h(&v.inputs, "request");
    let auth = authenticate(&request, &active, bus).unwrap();
    plan(&auth, &active, bus, now, &chain).unwrap();
    for (status, code) in [
        (IdentityStatus::Suspended, "identity_suspended"),
        (IdentityStatus::Frozen, "identity_frozen"),
        (IdentityStatus::Revoked, "identity_revoked"),
        (IdentityStatus::Unknown, "unknown_kid"),
    ] {
        let mut view = active.clone();
        for (id, s) in view.identities.iter_mut() {
            if *id == auth.caller {
                *s = status;
            }
        }
        let r = plan(&auth, &view, bus, now, &chain).unwrap_err();
        assert_eq!(r.code, code, "{status:?}");
    }
}

/// `chain/basic.json` (A2.2, §8): the send plan's verdict for every chain case, judged against
/// the chain state and view carried in the vector.
#[test]
fn chain_basic_vectors() {
    use plasma_core_proto::send::{Classification, plan};
    use plasma_core_proto::validate::authenticate;
    let f = load("chain/basic.json");
    assert!(f.vectors.len() >= 24);
    let mut fresh = 0;
    let mut forks = 0;
    for v in &f.vectors {
        let (view, chain) = chain_case(v);
        let bus = v.inputs["bus_id"].as_str().unwrap();
        let now = v.inputs["now"].as_i64().unwrap();
        let request = h(&v.inputs, "request");
        let auth = authenticate(&request, &view, bus).unwrap_or_else(|r| panic!("{}: {}", v.name, r.code));
        match (plan(&auth, &view, bus, now, &chain), v.expected.get("error")) {
            (Err(r), Some(code)) => {
                assert_eq!(r.code, code.as_str().unwrap(), "{}", v.name);
                assert_eq!(
                    r.security,
                    v.expected["security"].as_bool().unwrap(),
                    "{} security",
                    v.name
                );
            }
            (Ok(p), None) => {
                assert_eq!(p.msg_id.to_vec(), h(&v.expected, "msg_id"), "{} msg_id", v.name);
                let want = v.expected["outcome"].as_str().unwrap();
                match (&p.classification, want) {
                    (Classification::Fresh, "fresh") => fresh += 1,
                    (Classification::ExactRetry, "exact_retry") => {}
                    (Classification::StepTaken { resign }, "step_taken") => {
                        assert_eq!(*resign, v.expected["resign"].as_bool().unwrap(), "{} resign", v.name)
                    }
                    (Classification::Fork { other }, "fork") => {
                        assert_eq!(other.to_vec(), h(&v.expected, "other"), "{} other", v.name);
                        forks += 1;
                    }
                    (got, want) => panic!("{}: got {got:?}, want {want}", v.name),
                }
            }
            (Err(r), None) => panic!("{}: expected {}, got {}", v.name, v.expected["outcome"], r.code),
            (Ok(p), Some(code)) => panic!("{}: expected {code}, got {:?}", v.name, p.classification),
        }
    }
    assert_eq!(fresh, 4, "the four steps of the happy path");
    assert!(forks >= 11, "{forks} fork vectors");
}

/// `registry/basic.json` (§9, A2.8): the chain verifier's facts after every accepted entry and
/// its verdict on each broken chain.
#[test]
fn registry_basic_vectors() {
    use plasma_core_proto::registry::{verify_admins_chain, verify_subject_chain};
    let f = load("registry/basic.json");
    let mut pos = 0;
    let mut neg = 0;
    for v in &f.vectors {
        let bus = v.inputs["bus_id"].as_str().unwrap();
        let pin: [u8; 32] = h(&v.inputs, "pinned_bootstrap").try_into().unwrap();
        let ac: Vec<Vec<u8>> = v.inputs["admins_chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| hex::decode(x.as_str().unwrap()).unwrap())
            .collect();
        let sc: Vec<Vec<u8>> = v.inputs["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| hex::decode(x.as_str().unwrap()).unwrap())
            .collect();
        let subject = v.inputs["subject"].as_str().unwrap();
        let verdict = match verify_admins_chain(&ac, &pin, bus) {
            Err(e) => Err(e),
            Ok(sets) => verify_subject_chain(subject, &sc, &sets, bus),
        };
        if v.negative {
            let e = verdict.err().unwrap_or_else(|| panic!("{}: expected an error", v.name));
            let (code, detail) = match &e {
                Error::BadSignature => ("bad_signature", "bad_signature".to_string()),
                Error::BadHeader(d) => (e.registry_code(), d.clone()),
                other => ("other", other.to_string()),
            };
            assert_eq!(code, v.expected["error"].as_str().unwrap(), "{}", v.name);
            assert_eq!(detail, v.expected["detail"].as_str().unwrap(), "{}", v.name);
            neg += 1;
        } else {
            let st = verdict.unwrap_or_else(|e| panic!("{}: {e}", v.name));
            assert_eq!(
                format!("{:?}", st.status).to_lowercase(),
                v.expected["status"].as_str().unwrap(),
                "{} status",
                v.name
            );
            assert_eq!(
                st.current_sig().map(|k| hex::encode(k.kid)),
                v.expected["current_sig"].as_str().map(String::from),
                "{} current_sig",
                v.name
            );
            assert_eq!(
                st.current_kem().map(|k| hex::encode(k.kid)),
                v.expected["current_kem"].as_str().map(String::from),
                "{} current_kem",
                v.name
            );
            assert_eq!(
                st.last_hash.map(hex::encode),
                v.expected["last_hash"].as_str().map(String::from),
                "{} last_hash",
                v.name
            );
            let keys = v.expected["keys"].as_array().unwrap();
            assert_eq!(keys.len(), st.keys.len(), "{} key count", v.name);
            for (k, kj) in st.keys.iter().zip(keys) {
                assert_eq!(hex::encode(k.kid), kj["kid"].as_str().unwrap());
                assert_eq!(
                    k.retired_at,
                    kj["retired_at"].as_i64(),
                    "{} retired_at of {}",
                    v.name,
                    hex::encode(k.kid)
                );
                assert_eq!(
                    k.revoked_at,
                    kj["revoked_at"].as_i64(),
                    "{} revoked_at of {}",
                    v.name,
                    hex::encode(k.kid)
                );
            }
            pos += 1;
        }
    }
    assert_eq!(pos, 7);
    assert_eq!(neg, 9);
}

/// `ledger/checkpoint.json` (A3.2): the note verifies with both known keys, the tampered note
/// and the no-known-key case are rejected, and the key ids match.
#[test]
fn checkpoint_vectors() {
    use plasma_core_proto::checkpoint::{Checkpoint, Known, SIG_TYPE_COSIGNATURE_V1, SIG_TYPE_ED25519, key_id, verify};
    let f = load("ledger/checkpoint.json");
    let pos = &f.vectors[0];
    let ck: [u8; 32] = h(&pos.expected, "checkpoint_pk").try_into().unwrap();
    let wk: [u8; 32] = h(&pos.expected, "witness_pk").try_into().unwrap();
    let known = vec![
        Known {
            name: "plasma-core-checkpoint".into(),
            pubkey: ck,
            sig_type: SIG_TYPE_ED25519,
        },
        Known {
            name: "witness.test".into(),
            pubkey: wk,
            sig_type: SIG_TYPE_COSIGNATURE_V1,
        },
    ];
    let note = pos.expected["note"].as_str().unwrap();
    let (cp, v) = verify(note, &known).unwrap();
    assert_eq!(cp.size, pos.inputs["size"].as_u64().unwrap());
    assert_eq!(cp.root.to_vec(), h(&pos.inputs, "root"));
    assert_eq!(cp.text(), pos.expected["text"].as_str().unwrap());
    assert_eq!(v.signers, vec!["plasma-core-checkpoint".to_string()]);
    assert_eq!(
        v.witnesses,
        vec![("witness.test".to_string(), pos.inputs["witness_ts"].as_u64().unwrap())]
    );
    assert_eq!(
        hex::encode(key_id("plasma-core-checkpoint", SIG_TYPE_ED25519, &ck)),
        pos.expected["checkpoint_key_id"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(key_id("witness.test", SIG_TYPE_COSIGNATURE_V1, &wk)),
        pos.expected["witness_key_id"].as_str().unwrap()
    );
    // the raw note file equals the vector's note
    let raw = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/ledger/checkpoint.note"),
    )
    .unwrap();
    assert_eq!(raw, note);
    let tampered = &f.vectors[1];
    assert_eq!(
        verify(tampered.inputs["note"].as_str().unwrap(), &known).unwrap_err(),
        Error::BadSignature
    );
    let unknown = &f.vectors[2];
    assert_eq!(
        verify(unknown.inputs["note"].as_str().unwrap(), &[]).unwrap_err(),
        Error::BadSignature
    );
    let _ = Checkpoint::parse(pos.expected["text"].as_str().unwrap()).unwrap();
}

/// `canary/basic.json` (§10.4): every planted artefact verifies red at the named check.
#[test]
fn canary_vectors_all_verify_red() {
    use ed25519_dalek::VerifyingKey;
    use plasma_core_proto::checkpoint::{self, Known};
    use plasma_core_proto::ledger;
    use plasma_core_proto::message::parse_envelope;
    let f = load("canary/basic.json");
    let mut reds = Vec::new();
    for v in &f.vectors {
        assert!(v.negative);
        let bus = v.inputs["bus_id"].as_str().unwrap();
        let red = v.expected["red"].as_str().unwrap();
        let vk = |k: &str| VerifyingKey::from_bytes(&h(&v.inputs, k).try_into().unwrap()).unwrap();
        let is_red = match red {
            "envelope" => parse_envelope(&h(&v.inputs, "envelope")).is_err(),
            "signature" => {
                let env = h(&v.inputs, "envelope");
                let p = parse_envelope(&env).unwrap();
                sign::verify(&p.sign1, &vk("pk"), &plasma_core_crypto::domain(bus, "msg")).is_err()
            }
            "sender" => {
                let env = h(&v.inputs, "envelope");
                let p = parse_envelope(&env).unwrap();
                sign::verify(&p.sign1, &vk("pk"), &plasma_core_crypto::domain(bus, "msg")).unwrap();
                p.header.snd != v.inputs["owner"].as_str().unwrap()
            }
            "kid" => {
                let env = h(&v.inputs, "envelope");
                let p = parse_envelope(&env).unwrap();
                let known: Vec<String> = v.inputs["known_kids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|k| k.as_str().unwrap().to_string())
                    .collect();
                !known.contains(&hex::encode(p.sign1.kid))
            }
            "root" => {
                let known = Known {
                    name: v.inputs["checkpoint_name"].as_str().unwrap().into(),
                    pubkey: h(&v.inputs, "checkpoint_pk").try_into().unwrap(),
                    sig_type: checkpoint::SIG_TYPE_ED25519,
                };
                let (cp, _) = checkpoint::verify(v.inputs["note"].as_str().unwrap(), &[known]).unwrap();
                let leaves: Vec<Vec<u8>> = v.inputs["leaves"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|l| hex::decode(l.as_str().unwrap()).unwrap())
                    .collect();
                let refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
                cp.size == leaves.len() as u64 && plasma_core_crypto::hash::merkle_root(&refs) != cp.root
            }
            "prev" => {
                let entries: Vec<Vec<u8>> = v.inputs["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| hex::decode(e.as_str().unwrap()).unwrap())
                    .collect();
                let lpk = vk("ledger_pk");
                let e0 = ledger::verify(&entries[0], &lpk, bus).unwrap();
                let e1 = ledger::verify(&entries[1], &lpk, bus).unwrap();
                e0.i == 0 && e1.i == 1 && e1.prev != plasma_core_crypto::sha256(&entries[0])
            }
            other => panic!("{}: unknown check {other}", v.name),
        };
        assert!(is_red, "{}: must verify red at {red}", v.name);
        reds.push(red.to_string());
    }
    assert_eq!(reds, ["envelope", "signature", "sender", "kid", "root", "prev"]);
}

/// `ledger/entries.json` (§10.1–10.3): signatures, prev linkage, hashes, root, the note; and the
/// §10.1 rules each negative breaks.
#[test]
fn ledger_entry_vectors() {
    use ed25519_dalek::VerifyingKey;
    use plasma_core_proto::checkpoint::{self, Known};
    use plasma_core_proto::ledger::{self, Ev};
    let f = load("ledger/entries.json");
    let (mut pos, mut neg) = (0, 0);
    for v in &f.vectors {
        let bus = v.inputs["bus_id"].as_str().unwrap();
        let lpk = VerifyingKey::from_bytes(&h(&v.inputs, "ledger_pk").try_into().unwrap()).unwrap();
        if v.negative {
            let b = h(&v.inputs, "entry");
            let want = v.expected["field"].as_str().unwrap();
            match ledger::verify(&b, &lpk, bus) {
                Err(Error::BadHeader(d)) => assert!(d.starts_with(want), "{}: {d:?} vs {want:?}", v.name),
                other => panic!("{}: expected bad_header {want}, got {other:?}", v.name),
            }
            neg += 1;
            continue;
        }
        if v.name == "ledger-bootstrap-anchor" {
            // F-215 cond 6: the anchor verifies, has the exact shape, and its ref is the digest
            let e = ledger::verify(&h(&v.inputs, "entry"), &lpk, bus).unwrap();
            assert!(e.is_bootstrap_anchor());
            let applied: Vec<[u8; 32]> = v.inputs["bootstrap_hashes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| hex::decode(x.as_str().unwrap()).unwrap().try_into().unwrap())
                .collect();
            assert_eq!(e.ref_, Some(ledger::bootstrap_digest(&applied)));
            assert_eq!(hex::encode(e.ref_.unwrap()), v.expected["ref"].as_str().unwrap());
            pos += 1;
            continue;
        }
        if v.name.starts_with("ledger-recovered-") {
            // F-215: a late entry verifies under the unchanged rules; its shape is pinned
            let e = ledger::verify(&h(&v.inputs, "entry"), &lpk, bus).unwrap();
            let x = &v.expected;
            assert_eq!(e.i, x["i"].as_u64().unwrap());
            assert_eq!(e.ev.as_str(), x["ev"].as_str().unwrap());
            assert_eq!(e.actor, x["actor"].as_str().unwrap());
            assert_eq!(e.outcome, x["outcome"].as_str().unwrap());
            assert_eq!(hex::encode(e.ref_.unwrap()), x["ref"].as_str().unwrap());
            let want: Vec<&str> = x["labels"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| l.as_str().unwrap())
                .collect();
            assert_eq!(e.labels, want);
            assert_eq!(e.labels.last().map(String::as_str), Some("recovered"));
            assert!(e.claimed.is_none() && x["claimed"].is_null());
            assert!(!e.is_bootstrap_anchor());
            pos += 1;
            continue;
        }
        if v.name == "ledger-deny-summary-claimed-kid" {
            // an old reader meets a `kid-` label as one more label: the entry verifies as before
            let e = ledger::verify(&h(&v.inputs, "entry"), &lpk, bus).unwrap();
            assert_eq!(e.ev, Ev::DenySummary);
            assert_eq!(e.labels, [v.expected["label"].as_str().unwrap()]);
            assert_eq!(e.claimed_kid(), v.expected["claimed_kid"].as_str());
            assert_eq!(e.claimed.as_deref(), v.expected["claimed"].as_str());
            assert_eq!(e.count, v.expected["count"].as_u64());
            let full_kid: [u8; 16] = h(&v.inputs, "claimed_kid").try_into().unwrap();
            assert_eq!(e.labels, [ledger::kid_label(&full_kid)]);
            pos += 1;
            continue;
        }
        let entries: Vec<Vec<u8>> = v.inputs["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| hex::decode(e.as_str().unwrap()).unwrap())
            .collect();
        let mut prev = [0u8; 32];
        let mut parsed = Vec::new();
        for (i, b) in entries.iter().enumerate() {
            let e = ledger::verify(b, &lpk, bus).unwrap();
            assert_eq!((e.i, e.prev), (i as u64, prev), "{}: entry {i}", v.name);
            assert_eq!(
                hex::encode(ledger::entry_hash(b)),
                v.expected["entry_hashes"][i].as_str().unwrap()
            );
            prev = ledger::entry_hash(b);
            parsed.push(e);
        }
        assert_eq!(parsed[0].ev, Ev::Send);
        assert_eq!(
            (parsed[1].ev, parsed[1].actor.as_str(), parsed[1].count),
            (Ev::DenySummary, ledger::UNAUTHENTICATED, Some(17))
        );
        assert_eq!(parsed[2].ev, Ev::Ack);
        assert_eq!(
            parsed[2].ref_,
            Some(plasma_core_crypto::sha256(&h(&v.inputs, "request")))
        );
        let refs: Vec<&[u8]> = entries.iter().map(|b| b.as_slice()).collect();
        let root = plasma_core_crypto::hash::merkle_root(&refs);
        assert_eq!(hex::encode(root), v.expected["root"].as_str().unwrap());
        let known = Known {
            name: v.inputs["checkpoint_name"].as_str().unwrap().into(),
            pubkey: h(&v.inputs, "checkpoint_pk").try_into().unwrap(),
            sig_type: checkpoint::SIG_TYPE_ED25519,
        };
        let (cp, _) = checkpoint::verify(v.expected["note"].as_str().unwrap(), &[known]).unwrap();
        assert_eq!((cp.size, cp.root), (3, root));
        assert!(
            cp.extensions
                .iter()
                .any(|x| x == &format!("head {}", checkpoint::base64(&prev)))
        );
        pos += 1;
    }
    assert_eq!((pos, neg), (5, 8));
}

/// `spec/vectors/space/header.json` (spaces spec §5.3): each positive's header bytes, `version`,
/// `body_hash`, `mid` and signed map are rebuilt from its inputs, and the stored bytes decode to
/// the same fields; each negative is refused with the code it names.
#[test]
fn space_header_vectors() {
    use plasma_core_proto::space::{self, Answer, Header, Kind, Lane, SaltSource, Sig};
    let f = load("space/header.json");
    let opt32 =
        |v: &serde_json::Value| -> Option<[u8; 32]> { v.as_str().map(|s| hex::decode(s).unwrap().try_into().unwrap()) };
    let text = |v: &serde_json::Value| v.as_str().map(str::to_string);
    let (mut pos, mut neg) = (0, 0);
    for v in &f.vectors {
        if v.negative {
            let err = Header::decode(&h(&v.inputs, "header")).expect_err(&v.name);
            assert_eq!(err.code(), v.expected["error"].as_str().unwrap(), "{}", v.name);
            neg += 1;
            continue;
        }
        let i = &v.inputs;
        let header = Header {
            space: opt32(&i["space"]).unwrap(),
            lane: Lane::parse(i["lane"].as_u64().unwrap()).unwrap(),
            n: i["n"].as_u64().unwrap(),
            key: text(&i["key"]),
            kind: Kind::parse(i["kind"].as_str().unwrap()).unwrap(),
            prev: opt32(&i["prev"]),
            author: text(&i["author"]).unwrap(),
            squire: text(&i["squire"]),
            time: i["time"].as_i64().unwrap(),
            bct: text(&i["bct"]),
            blen: i["blen"].as_u64().unwrap(),
            body_hash: i["salt"].as_str().map(|s| {
                let salt: [u8; 32] = hex::decode(s).unwrap().try_into().unwrap();
                space::body_hash(&salt, &h(i, "body"))
            }),
            answer: i["answer"].as_str().map(|a| Answer::parse(a).unwrap()),
            answers: opt32(&i["answers"]),
            restores: opt32(&i["restores"]),
            sig: i["sig"].as_object().map(|_| Sig {
                kid: h(&i["sig"], "kid").try_into().unwrap(),
                sig: h(&i["sig"], "sig").try_into().unwrap(),
            }),
            salt_source: i["salt_source"].as_str().map(|s| SaltSource::parse(s).unwrap()),
        };
        assert_eq!(header.blen as usize, h(i, "body").len(), "{}", v.name);
        let bytes = header.encode().unwrap();
        let e = &v.expected;
        assert_eq!(bytes, h(e, "header"), "{}", v.name);
        assert_eq!(Header::decode(&bytes).unwrap(), header, "{}", v.name);
        assert_eq!(space::version(&bytes).to_vec(), h(e, "version"), "{}", v.name);
        assert_eq!(header.body_hash, opt32(&e["body_hash"]), "{}", v.name);
        assert_eq!(
            header.key.as_ref().map(|k| space::mid(&header.space, k)),
            opt32(&e["mid"]),
            "{}",
            v.name
        );
        assert_eq!(header.signed_map().unwrap(), h(e, "signed_map"), "{}", v.name);
        pos += 1;
    }
    assert!(pos >= 12 && neg >= 26, "{pos} positives, {neg} negatives");
}
