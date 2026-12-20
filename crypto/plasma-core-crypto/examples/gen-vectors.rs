// SPDX-License-Identifier: AGPL-3.0-only

//! Vector generator (protocol §14, milestone M1). Writes the `generated` vector files under the
//! directory given as the first argument, deterministically from fixed seeds, so that
//! `ci.sh` can regenerate into a scratch directory and `diff` against `spec/vectors/`.
//!
//!     cargo run -p plasma-core-crypto --example gen-vectors -- spec/vectors
//!
//! Every file written here must be reproduced byte for byte by the independent checker before a
//! release (the independent checker shares no code with this crate).

use ciborium::Value;
use ed25519_dalek::SigningKey;
use plasma_core_crypto::{canonical, hash, sign};
use serde_json::json;
use std::path::Path;

const GENERATOR: &str = concat!(
    "plasma-core-crypto ",
    env!("CARGO_PKG_VERSION"),
    " examples/gen-vectors"
);

/// RFC 8032 §7.1 test 1 secret key: a fixed, public, well-known seed.
const RFC8032_TEST1_SK: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

fn hex(b: &[u8]) -> String {
    ::hex::encode(b)
}

/// The COSE_Key of an Ed25519 public key (RFC 9053 §2.1): {1: OKP(1), -1: Ed25519(6), -2: x}.
fn cose_key_ed25519(pk: &[u8; 32]) -> Vec<u8> {
    canonical::encode(&Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(1.into())),
        (Value::Integer((-1).into()), Value::Integer(6.into())),
        (Value::Integer((-2).into()), Value::Bytes(pk.to_vec())),
    ]))
    .expect("static")
}

/// Position of the first byte of the array head (right after the tag) in a canonical
/// COSE_Sign1, and the protected bstr head: used to rewrite the wrapper without touching the
/// signed bytes.
struct Layout {
    protected_len: usize,
    payload_len: usize,
}

fn head_len(n: usize) -> usize {
    match n {
        0..=23 => 1,
        24..=255 => 2,
        256..=65535 => 3,
        _ => 5,
    }
}

/// Re-wrap the same protected bytes, payload and signature with a different (non-deterministic)
/// CBOR wrapper. Returns None if the variant does not apply to this layout.
fn rewrap(name: &str, bytes: &[u8], l: &Layout) -> Option<Vec<u8>> {
    let p_off = 2 + head_len(l.protected_len);
    let protected = &bytes[p_off..p_off + l.protected_len];
    let pl_off = p_off + l.protected_len + 1 + head_len(l.payload_len);
    let payload = &bytes[pl_off..pl_off + l.payload_len];
    let sig = &bytes[bytes.len() - 64..];
    let bstr = |b: &[u8]| -> Vec<u8> {
        let mut v = canonical::encode(&Value::Bytes(b.to_vec())).unwrap();
        v.truncate(v.len());
        v
    };
    let body =
        |arr_head: &[u8], protected_item: &[u8], map_item: &[u8], payload_item: &[u8], sig_item: &[u8], tail: &[u8]| {
            let mut v = Vec::new();
            v.extend_from_slice(arr_head);
            v.extend_from_slice(protected_item);
            v.extend_from_slice(map_item);
            v.extend_from_slice(payload_item);
            v.extend_from_slice(sig_item);
            v.extend_from_slice(tail);
            v
        };
    let tagged = |inner: Vec<u8>| {
        let mut v = vec![0xd2];
        v.extend(inner);
        v
    };
    let std = (bstr(protected), vec![0xa0u8], bstr(payload), bstr(sig));
    Some(match name {
        "array-length-non-shortest" => tagged(body(&[0x98, 0x04], &std.0, &std.1, &std.2, &std.3, &[])),
        "array-indefinite" => tagged(body(&[0x9f], &std.0, &std.1, &std.2, &std.3, &[0xff])),
        "protected-bstr-length-non-shortest" => {
            if l.protected_len > 255 {
                return None;
            }
            let mut item = vec![0x59, 0x00, l.protected_len as u8];
            item.extend_from_slice(protected);
            tagged(body(&[0x84], &item, &std.1, &std.2, &std.3, &[]))
        }
        "payload-bstr-indefinite" => {
            let mut item = vec![0x5f];
            item.extend(bstr(payload));
            item.push(0xff);
            tagged(body(&[0x84], &std.0, &std.1, &item, &std.3, &[]))
        }
        "unprotected-map-length-non-shortest" => tagged(body(&[0x84], &std.0, &[0xb8, 0x00], &std.2, &std.3, &[])),
        "signature-bstr-length-non-shortest" => {
            let mut item = vec![0x59, 0x00, 0x40];
            item.extend_from_slice(sig);
            tagged(body(&[0x84], &std.0, &std.1, &std.2, &item, &[]))
        }
        "no-tag" => body(&[0x84], &std.0, &std.1, &std.2, &std.3, &[]),
        "double-tag" => tagged(tagged(body(&[0x84], &std.0, &std.1, &std.2, &std.3, &[]))),
        "wrong-tag-98" => {
            let mut v = vec![0xd8, 0x62];
            v.extend(body(&[0x84], &std.0, &std.1, &std.2, &std.3, &[]));
            v
        }
        "trailing-byte" => {
            let mut v = bytes.to_vec();
            v.push(0x00);
            v
        }
        "unprotected-map-non-empty" => {
            // {4: kid} in the unprotected header: deterministic but forbidden (bad_header, §4)
            let m = canonical::encode(&Value::Map(vec![(
                Value::Integer(4.into()),
                Value::Bytes(vec![0u8; 16]),
            )]))
            .unwrap();
            tagged(body(&[0x84], &std.0, &m, &std.2, &std.3, &[]))
        }
        _ => return None,
    })
}

fn envelope_noncanonical(bus_id: &str) -> serde_json::Value {
    let sk = SigningKey::from_bytes(&::hex::decode(RFC8032_TEST1_SK).unwrap().try_into().unwrap());
    let pk = sk.verifying_key().to_bytes();
    let kid = hash::kid(&cose_key_ed25519(&pk));
    let dom = plasma_core_crypto::domain(bus_id, "msg");
    let ct = sign::content_type("msg");
    // A small but realistic payload: a header map with a few fields (not a full §5.1 header yet).
    let payload = canonical::encode(&Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(1.into())),
        (Value::Integer(2.into()), Value::Text("msg".into())),
        (Value::Integer(3.into()), Value::Text("heidi".into())),
    ]))
    .unwrap();
    let envelope = sign::sign1(&sk, &kid, &ct, &dom, &payload).unwrap();
    let protected = sign::protected_header(&kid, &ct).unwrap();
    let layout = Layout {
        protected_len: protected.len(),
        payload_len: payload.len(),
    };
    let mut vectors = vec![json!({
        "name": "canonical-envelope",
        "source": "generated",
        "inputs": {"sk": RFC8032_TEST1_SK, "bus_id": bus_id, "purpose": "msg", "payload": hex(&payload)},
        "expected": {"pk": hex(&pk), "kid": hex(&kid), "protected": hex(&protected), "external_aad": hex(&dom),
                      "content_type": ct, "envelope": hex(&envelope), "msg_id": hex(&hash::sha256(&envelope))},
        "negative": false,
        "note": "RFC 8032 §7.1 test-1 key; kid = SHA-256(COSE_Key)[0..16]; the only valid encoding of this signed content"
    })];
    for name in [
        "array-length-non-shortest",
        "array-indefinite",
        "protected-bstr-length-non-shortest",
        "payload-bstr-indefinite",
        "unprotected-map-length-non-shortest",
        "signature-bstr-length-non-shortest",
        "no-tag",
        "double-tag",
        "wrong-tag-98",
        "trailing-byte",
        "unprotected-map-non-empty",
    ] {
        let bytes = rewrap(name, &envelope, &layout).expect("variant applies");
        assert_ne!(bytes, envelope);
        let code = if name == "unprotected-map-non-empty" {
            "bad_header"
        } else {
            "bad_cbor"
        };
        vectors.push(json!({
            "name": name,
            "source": "generated",
            "inputs": {"pk": hex(&pk), "external_aad": hex(&dom), "envelope": hex(&bytes)},
            "expected": {"error": code},
            "negative": true,
            "note": "same protected bytes, payload and signature as canonical-envelope, re-wrapped; a verifier MUST reject it (§2) and MUST NOT derive a msg_id from it"
        }));
    }
    json!({"suite": "plasma-core/1", "file": "envelope/noncanonical.json", "generator": GENERATOR, "vectors": vectors})
}

/// `envelope/cose.json`: COSE-level negatives (protocol §4). Each is a well-formed, deterministic
/// COSE_Sign1 whose protected header, signature or domain breaks one rule; `parse` or `verify`
/// MUST fail with the named code. The positive is the same envelope signed correctly.
fn envelope_cose(bus_id: &str) -> serde_json::Value {
    let sk = SigningKey::from_bytes(&::hex::decode(RFC8032_TEST1_SK).unwrap().try_into().unwrap());
    let pk = sk.verifying_key().to_bytes();
    let kid = hash::kid(&cose_key_ed25519(&pk));
    let dom = plasma_core_crypto::domain(bus_id, "msg");
    let ct = sign::content_type("msg");
    let payload = canonical::encode(&Value::Map(vec![(Value::Integer(1.into()), Value::Integer(1.into()))])).unwrap();
    let good_protected = sign::protected_header(&kid, &ct).unwrap();
    let good = sign::sign1(&sk, &kid, &ct, &dom, &payload).unwrap();
    let hdr = |entries: Vec<(i64, Value)>| -> Vec<u8> {
        canonical::encode(&Value::Map(
            entries
                .into_iter()
                .map(|(k, v)| (Value::Integer(k.into()), v))
                .collect(),
        ))
        .unwrap()
    };
    let std = |alg: i64, ct: Value, kid: Value, wver: i64| {
        hdr(vec![
            (1, Value::Integer(alg.into())),
            (3, ct),
            (4, kid),
            (-70001, Value::Integer(wver.into())),
        ])
    };
    let i = |n: i64| Value::Integer(n.into());
    let mut vectors = vec![json!({
        "name": "valid-envelope", "source": "generated",
        "inputs": {"sk": RFC8032_TEST1_SK, "bus_id": bus_id, "purpose": "msg", "payload": hex(&payload), "verify_aad": hex(&dom)},
        "expected": {"pk": hex(&pk), "kid": hex(&kid), "protected": hex(&good_protected), "envelope": hex(&good), "verify": true},
        "negative": false, "note": "protected = {1: -8, 3: content type, 4: kid, -70001: 1}; verifies under its own bus id and purpose"
    })];
    let other_bus = plasma_core_crypto::domain("other-bus", "msg");
    let other_purpose = plasma_core_crypto::domain(bus_id, "req");
    // (name, protected bytes, signing aad, verifying aad, expected code, note)
    type Case<'a> = (&'a str, Vec<u8>, Vec<u8>, Vec<u8>, &'a str, &'a str);
    let cases: Vec<Case> = vec![
        (
            "alg-es256",
            std(-7, Value::Text(ct.clone()), Value::Bytes(kid.to_vec()), 1),
            dom.clone(),
            dom.clone(),
            "bad_alg",
            "alg -7 (ES256) instead of -8",
        ),
        (
            "alg-eddsa-as-text",
            hdr(vec![
                (1, Value::Text("EdDSA".into())),
                (3, Value::Text(ct.clone())),
                (4, Value::Bytes(kid.to_vec())),
                (-70001, i(1)),
            ]),
            dom.clone(),
            dom.clone(),
            "bad_alg",
            "alg as a text string",
        ),
        (
            "unknown-protected-label",
            hdr(vec![
                (1, i(-8)),
                (3, Value::Text(ct.clone())),
                (4, Value::Bytes(kid.to_vec())),
                (5, Value::Bytes(vec![0; 12])),
                (-70001, i(1)),
            ]),
            dom.clone(),
            dom.clone(),
            "bad_header",
            "an extra label 5 (IV)",
        ),
        (
            "missing-wver",
            hdr(vec![
                (1, i(-8)),
                (3, Value::Text(ct.clone())),
                (4, Value::Bytes(kid.to_vec())),
            ]),
            dom.clone(),
            dom.clone(),
            "bad_header",
            "three labels only",
        ),
        (
            "wver-2",
            std(-8, Value::Text(ct.clone()), Value::Bytes(kid.to_vec()), 2),
            dom.clone(),
            dom.clone(),
            "bad_header",
            "wver 2",
        ),
        (
            "kid-15-bytes",
            std(-8, Value::Text(ct.clone()), Value::Bytes(kid[..15].to_vec()), 1),
            dom.clone(),
            dom.clone(),
            "bad_header",
            "kid of 15 bytes",
        ),
        (
            "kid-as-text",
            std(-8, Value::Text(ct.clone()), Value::Text(hex(&kid)), 1),
            dom.clone(),
            dom.clone(),
            "bad_header",
            "kid as hex text",
        ),
        (
            "content-type-as-int",
            std(-8, i(60), Value::Bytes(kid.to_vec()), 1),
            dom.clone(),
            dom.clone(),
            "bad_header",
            "content type as a CoAP number",
        ),
        (
            "wrong-bus-id",
            good_protected.clone(),
            other_bus.clone(),
            dom.clone(),
            "bad_signature",
            "signed for bus other-bus, verified for this bus",
        ),
        (
            "wrong-purpose",
            good_protected.clone(),
            other_purpose.clone(),
            dom.clone(),
            "bad_signature",
            "signed with purpose req, verified as msg",
        ),
        (
            "content-type-of-another-purpose",
            sign::protected_header(&kid, &sign::content_type("req")).unwrap(),
            dom.clone(),
            dom.clone(),
            "bad_header",
            "content type says req inside an envelope; the envelope parser demands msg",
        ),
    ];
    for (name, protected, sign_aad, verify_aad, code, note) in cases {
        let env = sign::sign1_with_protected(&sk, &protected, &sign_aad, &payload).unwrap();
        vectors.push(json!({
            "name": name, "source": "generated",
            "inputs": {"pk": hex(&pk), "envelope": hex(&env), "verify_aad": hex(&verify_aad), "expect_content_type": ct},
            "expected": {"error": code}, "negative": true, "note": note
        }));
    }
    // signature-level negatives on the good envelope
    let mut tampered_payload = good.clone();
    let off = tampered_payload.len() - 64 - payload.len() - 2; // payload bstr content starts here (head 0x43)
    tampered_payload[off + 1] ^= 0x01;
    let mut flipped_sig = good.clone();
    let n = flipped_sig.len();
    flipped_sig[n - 1] ^= 0x01;
    let mut s_ge_l = good.clone();
    s_ge_l[n - 1] |= 0x10; // top byte of S becomes >= 0x10: S >= L
    let mut short_sig = good.clone();
    short_sig.truncate(n - 1);
    short_sig[n - 65] = 0x3f; // bstr head 0x58 0x40 -> 0x58 0x3f
    for (name, env, code, note) in [
        (
            "payload-tampered",
            tampered_payload,
            "bad_signature",
            "one payload byte changed; the signature no longer covers it",
        ),
        (
            "signature-bit-flipped",
            flipped_sig,
            "bad_signature",
            "last signature byte changed",
        ),
        (
            "signature-s-not-reduced",
            s_ge_l,
            "bad_signature",
            "S >= L (§4 rule), rejected before the library call",
        ),
        ("signature-63-bytes", short_sig, "bad_signature", "a 63-byte signature"),
    ] {
        vectors.push(json!({
            "name": name, "source": "generated",
            "inputs": {"pk": hex(&pk), "envelope": hex(&env), "verify_aad": hex(&dom), "expect_content_type": ct},
            "expected": {"error": code}, "negative": true, "note": note
        }));
    }
    json!({"suite": "plasma-core/1", "file": "envelope/cose.json", "generator": GENERATOR, "vectors": vectors})
}

/// `ledger/merkle.json` (A3.1): RFC 6962 roots for sizes 0–8 over the leaves `entry-<i>`, every
/// inclusion proof for sizes 1–8, and every consistency proof for 1 ≤ m ≤ n ≤ 8, so an
/// independent implementation reproduces the whole tree algebra.
fn ledger_merkle() -> serde_json::Value {
    use plasma_core_crypto::merkle::{consistency_proof, inclusion_proof};
    let data: Vec<Vec<u8>> = (0..8).map(|i| format!("entry-{i}").into_bytes()).collect();
    let refs: Vec<&[u8]> = data.iter().map(|v| v.as_slice()).collect();
    let mut vectors = Vec::new();
    for n in 0..=8usize {
        vectors.push(json!({
            "name": format!("root-{n}"), "source": "generated",
            "inputs": {"leaves": refs[..n].iter().map(|l| hex(l)).collect::<Vec<_>>()},
            "expected": {"root": hex(&hash::merkle_root(&refs[..n]))},
            "negative": false, "note": "RFC 6962 §2.1 MTH over the leaf bytes"
        }));
    }
    for n in 1..=8usize {
        for m in 0..n {
            vectors.push(json!({
                "name": format!("inclusion-{m}-of-{n}"), "source": "generated",
                "inputs": {"leaf": hex(refs[m]), "leaf_index": m, "tree_size": n},
                "expected": {"path": inclusion_proof(&refs[..n], m).unwrap().iter().map(|h| hex(h)).collect::<Vec<_>>(), "root": hex(&hash::merkle_root(&refs[..n]))},
                "negative": false, "note": "RFC 6962 §2.1.1 PATH; verify with RFC 9162 §2.1.3.2"
            }));
        }
    }
    for n in 1..=8usize {
        for m in 1..=n {
            vectors.push(json!({
                "name": format!("consistency-{m}-to-{n}"), "source": "generated",
                "inputs": {"first": m, "second": n},
                "expected": {"proof": consistency_proof(&refs[..n], m).unwrap().iter().map(|h| hex(h)).collect::<Vec<_>>(),
                             "first_root": hex(&hash::merkle_root(&refs[..m])), "second_root": hex(&hash::merkle_root(&refs[..n]))},
                "negative": false, "note": "RFC 6962 §2.1.2 PROOF; verify with RFC 9162 §2.1.4.2"
            }));
        }
    }
    json!({"suite": "plasma-core/1", "file": "ledger/merkle.json", "generator": GENERATOR, "vectors": vectors})
}

fn write(dir: &Path, rel: &str, v: &serde_json::Value) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = serde_json::to_string_pretty(v).unwrap();
    s.push('\n');
    std::fs::write(&p, s).unwrap();
    eprintln!("wrote {}", p.display());
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| "spec/vectors".into());
    let dir = Path::new(&dir);
    write(dir, "envelope/noncanonical.json", &envelope_noncanonical("vectors"));
    write(dir, "envelope/cose.json", &envelope_cose("vectors"));
    write(dir, "ledger/merkle.json", &ledger_merkle());
}
