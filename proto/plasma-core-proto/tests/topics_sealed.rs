// SPDX-License-Identifier: AGPL-3.0-only

//! `spec/vectors/topics/sealed.json` (protocol §12.3-§12.5, Q2-17): a reader of the committed
//! file, not the generator. The topic entries parse and hash; every reader opens the one
//! publish to the same plaintext; and each negative gets the code the spec's own rules give it.
//!
//! No crate implements the publish-side topic checks yet (`membership_mismatch` and
//! `stale_membership` are specified, not implemented, and only the frame-shape part of
//! `bad_tpc` is in `plasma-core-core`). So `verdict` below is written from §5.1 `tpc`, §12.3 and
//! §12.5 as test code. It is the reference the bus implementation will be held to, and it holds
//! the vectors to the spec in the meantime.

use ciborium::Value;
use plasma_core_crypto::hash::kid;
use plasma_core_crypto::kem::{Default as XWing, HybridKem};
use plasma_core_crypto::{canonical, seal, sha256};
use plasma_core_proto::registry::{Body, entry_hash, parse_entry};
use std::collections::BTreeSet;
use std::path::PathBuf;

type J = serde_json::Value;

fn load() -> J {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/topics/sealed.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn hx(v: &J) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
fn h16(v: &J) -> [u8; 16] {
    hx(v).try_into().unwrap()
}
fn h32(v: &J) -> [u8; 32] {
    hx(v).try_into().unwrap()
}
fn num(v: &J) -> u64 {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap()
}

/// The KEM kid of every enrolled identity (public directory data), checked against its key.
fn directory(d: &J) -> Vec<(String, [u8; 16])> {
    d["identities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            let k = h16(&i["kem"]["kid"]);
            assert_eq!(kid(&hx(&i["kem"]["cose_key"])), k, "{} kem kid", i["id"]);
            (i["id"].as_str().unwrap().to_string(), k)
        })
        .collect()
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Ok,
    Deny(&'static str),
}

/// What the bus decides for a sealed publish (§5.1 `tpc`, §12.3, §12.5), with `audit_mode = off`
/// as in the vectors: given the topic's chain (oldest first), the frame bytes and the `tpc`
/// bytes. Order: frame shape, rkid order, `nw`, current entry, `aud`, then the wrap set.
fn verdict(chain: &[Vec<u8>], frame: &[u8], tpc: &[u8], dir: &[(String, [u8; 16])]) -> Verdict {
    use Verdict::Deny;
    // §12.3: [bstr, bstr, [[bstr 16, bstr, bstr], ...]]
    let Ok(Value::Array(f)) = canonical::decode_strict(frame) else {
        return Deny("bad_tpc");
    };
    let [Value::Bytes(_), Value::Bytes(_), Value::Array(ws)] = f.as_slice() else {
        return Deny("bad_tpc");
    };
    let mut rkids = Vec::new();
    for w in ws {
        let Value::Array(w) = w else { return Deny("bad_tpc") };
        let [Value::Bytes(r), Value::Bytes(_), Value::Bytes(_)] = w.as_slice() else {
            return Deny("bad_tpc");
        };
        let Ok(r) = <[u8; 16]>::try_from(r.as_slice()) else {
            return Deny("bad_tpc");
        };
        rkids.push(r);
    }
    if rkids.windows(2).any(|p| p[0] >= p[1]) {
        return Deny("bad_tpc");
    }
    // §5.1: tpc = {1: suite, 2: tent, 3: nw, 4: aud / null}
    let Ok(Value::Map(m)) = canonical::decode_strict(tpc) else {
        return Deny("bad_tpc");
    };
    let get = |k: i64| m.iter().find(|(x, _)| *x == Value::Integer(k.into())).map(|(_, v)| v);
    let Some(Value::Bytes(tent)) = get(2) else {
        return Deny("bad_tpc");
    };
    let Some(Value::Integer(nw)) = get(3) else {
        return Deny("bad_tpc");
    };
    if i128::from(*nw) != rkids.len() as i128 {
        return Deny("bad_tpc");
    }
    // §12.5: tent names the current (last) entry of the topic's chain.
    let head = chain.last().unwrap();
    if tent.as_slice() != &entry_hash(head)[..16] {
        return Deny("stale_membership");
    }
    let (_, e) = parse_entry(head).unwrap();
    let Body::Topic(tb) = e.body else {
        panic!("chain head is not a topic entry")
    };
    let audit_kid = tb.auditor.as_ref().map(|a| kid(&a.pk));
    // §5.1: aud = kid(auditor_pk) on an audited topic; null on an unaudited one in mode off.
    let aud = match get(4) {
        Some(Value::Bytes(a)) => Some(a.as_slice()),
        Some(Value::Null) | None => None,
        _ => return Deny("bad_tpc"),
    };
    if aud != audit_kid.as_ref().map(|k| k.as_slice()) {
        return Deny("bad_tpc");
    }
    // §12.3: the wrap rkid set is exactly the members' current KEM kids plus the auditor kid.
    let mut want: BTreeSet<[u8; 16]> = tb
        .members
        .iter()
        .map(|id| dir.iter().find(|(n, _)| n == id).expect("member enrolled").1)
        .collect();
    want.extend(audit_kid);
    if rkids.into_iter().collect::<BTreeSet<_>>() != want {
        return Deny("membership_mismatch");
    }
    Verdict::Ok
}

#[test]
fn topic_entries_parse_and_hash_to_their_tent() {
    let d = load();
    for e in d["topic_entries"].as_array().unwrap() {
        let signed = hx(&e["signed"]);
        let (s, en) = parse_entry(&signed).unwrap();
        assert_eq!(s.payload, hx(&e["payload"]), "{}", e["note"]);
        assert!(matches!(en.body, Body::Topic(_)), "{}", e["note"]);
        let h = entry_hash(&signed);
        assert_eq!(h, h32(&e["entry_hash"]), "{}", e["note"]);
        assert_eq!(h[..16], h16(&e["tent"]), "{}", e["note"]);
    }
}

#[test]
fn every_reader_opens_the_one_publish_to_the_same_plaintext() {
    let d = load();
    let p = &d["publish"];
    let (txn, step, seq) = (h16(&p["txn"]), num(&p["step"]), num(&p["seq"]));
    let (snd, rcp) = (p["snd"].as_str().unwrap(), p["rcp"].as_str().unwrap());
    let aad = seal::slot_aad(&txn, step, seq, snd, rcp).unwrap();
    assert_eq!(aad, hx(&p["aad"]));
    let body = hx(&p["body"]);
    assert_eq!(sha256(&body), h32(&p["bh"]));
    assert_eq!(body.len() as u64, num(&p["blen"]));

    let Value::Array(f) = canonical::decode_strict(&body).unwrap() else {
        panic!("frame")
    };
    let [Value::Bytes(enc_c), Value::Bytes(ct_c), Value::Array(ws)] = f.as_slice() else {
        panic!("frame")
    };
    assert_eq!(*enc_c, hx(&p["enc_c"]));
    assert_eq!(*ct_c, hx(&p["ct_c"]));
    let info_c = p["info_c"].as_str().unwrap().as_bytes();
    let msg_kid = h16(&p["message_key"]["kid"]);

    // A reader holds only its own KEM seed (identity or auditor) and the public frame.
    let mut seeds: Vec<(&str, [u8; 32])> = d["identities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["id"].as_str().unwrap(), h32(&i["kem"]["seed"])))
        .collect();
    seeds.push(("auditor", h32(&d["auditor"]["seed"])));
    let opens = d["opens"].as_array().unwrap();
    assert_eq!(opens.len(), 3);
    let mut opened = BTreeSet::new();
    for (who, seed) in seeds {
        let (dk, ek) = XWing::keygen_derand(&seed);
        let rkid = kid(&plasma_core_proto::registry::cose_key_xwing(&ek));
        let mine = ws.iter().find_map(|w| match w {
            Value::Array(w) if w[0] == Value::Bytes(rkid.to_vec()) => Some(w),
            _ => None,
        });
        let Some(w) = mine else {
            assert_eq!(who, "mallory", "{who} has no wrap");
            continue; // unknown_rkid at this reader: she is enrolled, not a member
        };
        let (Value::Bytes(e), Value::Bytes(c)) = (&w[1], &w[2]) else {
            panic!("wrap")
        };
        let (bus, topic) = (d["bus_id"].as_str().unwrap(), d["topic"].as_str().unwrap());
        let info_w = format!("plasma-core/1/{bus}/topic-wrap/{snd}/{topic}/{}", hex::encode(rkid));
        let s: [u8; 32] = seal::open::<XWing>(&dk, e, info_w.as_bytes(), &aad, c)
            .unwrap()
            .try_into()
            .unwrap();
        let (dk_m, ek_m) = XWing::keygen_derand(&s);
        let m_kid = kid(&plasma_core_proto::registry::cose_key_xwing(&ek_m));
        assert_eq!(m_kid, msg_kid, "{who}: the seed rebuilds the message key");
        let pt = seal::open::<XWing>(&dk_m, enc_c, info_c, &aad, ct_c).unwrap();
        assert_eq!(pt, hx(&p["plaintext"]), "{who}");
        let o = opens
            .iter()
            .find(|o| o["reader"] == who)
            .expect("an opens row per reader");
        assert_eq!(h16(&o["rkid"]), rkid, "{who}");
        assert_eq!(h32(&o["seed"]), s, "{who}");
        assert_eq!(hx(&o["plaintext"]), pt, "{who}");
        opened.insert(who);
    }
    assert_eq!(opened, BTreeSet::from(["alice", "bob", "auditor"]));
}

#[test]
fn the_good_publish_is_accepted_and_each_negative_gets_its_code() {
    let d = load();
    let dir = directory(&d);
    let e = |i: usize| hx(&d["topic_entries"][i]["signed"]);
    let p = &d["publish"];
    assert_eq!(verdict(&[e(0)], &hx(&p["body"]), &hx(&p["tpc"]), &dir), Verdict::Ok);

    let negs = d["negatives"].as_array().unwrap();
    assert_eq!(negs.len(), 9);
    for n in negs {
        let name = n["name"].as_str().unwrap();
        let body = hx(&n["body"]);
        assert_eq!(sha256(&body), h32(&n["bh"]), "{name} bh");
        assert_eq!(body.len() as u64, num(&n["blen"]), "{name} blen");
        let chain: Vec<Vec<u8>> = n["topic_chain"].as_array().unwrap().iter().map(hx).collect();
        let got = verdict(&chain, &body, &hx(&n["tpc"]), &dir);
        assert_eq!(
            got,
            Verdict::Deny(match n["code"].as_str().unwrap() {
                "bad_tpc" => "bad_tpc",
                "membership_mismatch" => "membership_mismatch",
                "stale_membership" => "stale_membership",
                c => panic!("{name}: unexpected code {c}"),
            }),
            "{name}: {}",
            n["why"]
        );
    }
}
