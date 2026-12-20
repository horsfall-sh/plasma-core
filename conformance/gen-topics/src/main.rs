// SPDX-License-Identifier: AGPL-3.0-only

//! An independent generator for `spec/vectors/topics/sealed.json` (protocol §12.3–§12.5).
//!
//! It is owned by the conformance module and uses **only** `plasma-core-crypto`'s public API
//! (HPKE suite 1, X-Wing, deterministic CBOR, COSE_Sign, kids). It does not depend on
//! `plasma-core-proto`: the topic entry, the `tpc` map and the wrap frame are built here by hand from
//! the spec text, so that when `plasma-core-proto` grows `RegOp::Topic` and `tpc`, the two builds can
//! be compared byte for byte (review ruling Q1, 2026-11-12).
//!
//! It also writes `spec/vectors/kid/basic.json`: the kid of every key it uses (protocol §1).
//!
//! Usage: `gen-topics <out-dir>` writes `<out-dir>/topics/sealed.json` and `<out-dir>/kid/basic.json`;
//!        `gen-topics --check <repo-root>` regenerates both and fails if a committed file differs.
//!
//! Rulings it encodes (review, 2026-11-12): Q2 entry body text-keyed,
//! `T?` omitted, `T / null` always present; Q3 `tent = SHA-256(signed entry)[0..16]`; Q4 auditor
//! `aad = [key, owner, kid(auditor_pk)]`; Q5 `tpc = {1,2,3,4}`, key 4 always present, `nw`
//! counts the auditor wrap; Q6 `rkid = kid(COSE_Key)`, lowercase hex. And (a second review
//! round): Q7 the wrapped auditor key is deterministic CBOR `[enc_a, ct_a]` and `wrap` is
//! its SHA-256; Q8 `auditor_pk` is a bstr of the deterministic COSE_Key bytes, as enrol's
//! `kem_key`; Q9 a `tpc.aud` that is not `kid(auditor_pk)`, or is non-null on an unaudited topic,
//! is `bad_tpc`.

use ciborium::Value;
use ed25519_dalek::SigningKey;
use plasma_core_crypto::kem::{Default as XWing, HybridKem};
use plasma_core_crypto::{canonical, domain, frame, hash, multisig, seal, sha256, sign};
use serde_json::{Value as J, json};
use std::path::{Path, PathBuf};

const BUS: &str = "vectors";
const KEY: &str = "audit.release.display";
const TS: i64 = 1_794_441_600; // 2026-11-12T00:00:00Z
const PT: &[u8] = b"release r-46681414b6 applied on host-2 and host-3";

type R<T> = Result<T, Box<dyn std::error::Error>>;

fn seed32(label: &str) -> [u8; 32] {
    sha256(format!("plasma-core-conformance/topics-sealed/{label}").as_bytes())
}
fn seed64(label: &str) -> [u8; 64] {
    let mut s = [0u8; 64];
    s[..32].copy_from_slice(&seed32(&format!("{label}/0")));
    s[32..].copy_from_slice(&seed32(&format!("{label}/1")));
    s
}
fn i(v: i64) -> Value {
    Value::Integer(v.into())
}
fn t(s: &str) -> Value {
    Value::Text(s.into())
}
fn b(v: &[u8]) -> Value {
    Value::Bytes(v.to_vec())
}
fn x(v: &[u8]) -> J {
    J::String(hex::encode(v))
}
fn cbor(v: &Value) -> R<Vec<u8>> {
    Ok(canonical::encode(v)?)
}

/// `{1: OKP, -1: Ed25519, -2: x}` (§9.2), written here from the spec rather than taken from proto.
fn cose_ed25519(pk: &[u8; 32]) -> R<Vec<u8>> {
    cbor(&Value::Map(vec![(i(1), i(1)), (i(-1), i(6)), (i(-2), b(pk))]))
}
/// `{1: -70010, -1: pub}` (§9.2).
fn cose_xwing(pk: &[u8]) -> R<Vec<u8>> {
    cbor(&Value::Map(vec![(i(1), i(-70010)), (i(-1), b(pk))]))
}

struct Kem {
    seed: [u8; 32],
    dk: [u8; 32],
    ek: Vec<u8>,
    cose: Vec<u8>,
    kid: [u8; 16],
}
fn kem(label: &str) -> R<Kem> {
    let seed = seed32(label);
    let (dk, ek) = XWing::keygen_derand(&seed);
    let cose = cose_xwing(&ek)?;
    let kid = hash::kid(&cose);
    Ok(Kem {
        seed,
        dk: *dk,
        ek,
        cose,
        kid,
    })
}
fn kem_json(k: &Kem) -> J {
    json!({"seed": x(&k.seed), "cose_key": x(&k.cose), "kid": x(&k.kid)})
}

struct Ident {
    id: &'static str,
    sig_seed: [u8; 32],
    sk: SigningKey,
    sig_cose: Vec<u8>,
    sig_kid: [u8; 16],
    kem: Kem,
}
fn ident(id: &'static str) -> R<Ident> {
    let sig_seed = seed32(&format!("{id}/sig"));
    let sk = SigningKey::from_bytes(&sig_seed);
    let sig_cose = cose_ed25519(&sk.verifying_key().to_bytes())?;
    let sig_kid = hash::kid(&sig_cose);
    Ok(Ident {
        id,
        sig_seed,
        sk,
        sig_cose,
        sig_kid,
        kem: kem(&format!("{id}/kem"))?,
    })
}

/// A `topic` registry entry (§9.5, Q2): `{1: v, 2: op, 3: subject, 4: body, 5: prev, 6: ts, 7: by}`,
/// signed by the owner alone with purpose `reg`. Returns (payload, signed, entry_hash).
/// `audit` is (auditor key, master kid, wrap) on an audited topic; `None` makes all three null.
fn topic_entry(
    owner: &Ident,
    members: &[&str],
    audit: Option<(&Kem, &[u8; 16], &[u8; 32])>,
    prev: Option<[u8; 32]>,
    ts: i64,
) -> R<(Vec<u8>, Vec<u8>, [u8; 32])> {
    let or_null = |v: Option<Value>| v.unwrap_or(Value::Null);
    let body = Value::Map(vec![
        (t("audited"), Value::Bool(audit.is_some())),
        (t("auditor_master"), or_null(audit.map(|a| b(a.1)))),
        (t("auditor_pk"), or_null(audit.map(|a| b(&a.0.cose)))),
        (t("members"), Value::Array(members.iter().map(|m| t(m)).collect())),
        (t("mode"), t("fanout")),
        (t("sealed"), Value::Bool(true)),
        (t("topic"), t(KEY)),
        (t("wrap"), or_null(audit.map(|a| b(a.2)))),
    ]);
    let entry = Value::Map(vec![
        (i(1), i(1)),
        (i(2), t("topic")),
        (i(3), t(&format!("topic:{KEY}"))),
        (i(4), body),
        (i(5), prev.map_or(Value::Null, |p| b(&p))),
        (i(6), i(ts)),
        (i(7), Value::Array(vec![t(owner.id)])),
    ]);
    let payload = cbor(&entry)?;
    let unsigned = multisig::unsigned(&sign::content_type("reg"), &payload)?;
    let signed = multisig::add_signature(&unsigned, &owner.sk, &owner.sig_kid, &domain(BUS, "reg"))?;
    let h = sha256(&signed);
    Ok((payload, signed, h))
}

fn tent(h: &[u8; 32]) -> [u8; 16] {
    h[..16].try_into().unwrap()
}

/// `tpc = {1: suite, 2: tent, 3: nw, 4: aud / null}` (§5.1, Q5).
fn tpc(tent: &[u8; 16], nw: usize, aud: Option<&[u8; 16]>) -> R<Vec<u8>> {
    cbor(&Value::Map(vec![
        (i(1), i(1)),
        (i(2), b(tent)),
        (i(3), i(nw as i64)),
        (i(4), aud.map_or(Value::Null, |a| b(a))),
    ]))
}

type Wrap = ([u8; 16], Vec<u8>, Vec<u8>);
fn frame(enc_c: &[u8], ct_c: &[u8], wraps: &[Wrap]) -> R<Vec<u8>> {
    cbor(&Value::Array(vec![
        b(enc_c),
        b(ct_c),
        Value::Array(
            wraps
                .iter()
                .map(|(r, e, c)| Value::Array(vec![b(r), b(e), b(c)]))
                .collect(),
        ),
    ]))
}

fn build() -> R<J> {
    let alice = ident("alice")?; // the owner, and a member (§9.5: the owner MUST be in members)
    let bob = ident("bob")?;
    let mallory = ident("mallory")?; // enrolled, not a member
    let auditor = kem("topic-auditor")?; // per-topic auditor key (§12.4)
    let master = kem("auditor-master")?; // the console's auditor master key

    // §12.4: the owner seals the auditor key's seed to the master key.
    let info_a = format!("plasma-core/1/{BUS}/topic-auditor/{}/{KEY}", alice.id);
    let aad_a = cbor(&Value::Array(vec![t(KEY), t(alice.id), b(&auditor.kid)]))?;
    let eseed_a = seed64("eseed/auditor-key");
    let (enc_a, ct_a) = seal::seal::<XWing>(&master.ek, info_a.as_bytes(), &aad_a, &auditor.dk, &eseed_a)?;
    let blob = cbor(&Value::Array(vec![b(&enc_a), b(&ct_a)]))?;
    let wrap = sha256(&blob);
    let back = seal::open::<XWing>(&master.dk, &enc_a, info_a.as_bytes(), &aad_a, &ct_a)?;
    assert_eq!(back, auditor.dk, "the master key must recover the auditor seed");

    let members = [alice.id, bob.id];
    let (payload1, signed1, h1) = topic_entry(&alice, &members, Some((&auditor, &master.kid, &wrap)), None, TS)?;
    let tent1 = tent(&h1);
    // A later membership change that removes bob; used only by the stale_membership negative.
    let (payload2, signed2, h2) = topic_entry(
        &alice,
        &[alice.id],
        Some((&auditor, &master.kid, &wrap)),
        Some(h1),
        TS + 60,
    )?;
    // The same members on a topic that is NOT audited; used only by the aud-on-unaudited negative.
    let (payload_u, signed_u, h_u) = topic_entry(&alice, &members, None, None, TS)?;

    // §12.3: seal once to a fresh message key pair, then wrap its seed to every reader.
    let msg = kem("message")?;
    let txn: [u8; 16] = seed32("txn")[..16].try_into().unwrap();
    let (step, seq, rcp) = (1u64, 1u64, format!("topic:{KEY}"));
    let aad = seal::slot_aad(&txn, step, seq, alice.id, &rcp)?;
    let info_c = format!(
        "plasma-core/1/{BUS}/topic-content/{}/{KEY}/{}",
        alice.id,
        hex::encode(tent1)
    );
    // §6.4/§12.3: every encapsulation is derived from ms, so a member can re-seal any wrap.
    let eseed_c = *frame::eseed(&msg.dk, "topic-content");
    let (enc_c, ct_c) = seal::seal::<XWing>(&msg.ek, info_c.as_bytes(), &aad, PT, &eseed_c)?;

    let readers: [(&str, &Kem); 3] = [(alice.id, &alice.kem), (bob.id, &bob.kem), ("auditor", &auditor)];
    let mut wraps: Vec<Wrap> = Vec::new();
    let mut wrap_json = Vec::new();
    for (who, k) in readers {
        let info_w = format!(
            "plasma-core/1/{BUS}/topic-wrap/{}/{KEY}/{}",
            alice.id,
            hex::encode(k.kid)
        );
        let es = *frame::eseed(&msg.dk, &frame::wrap_label(&k.kid));
        let (e, c) = seal::seal::<XWing>(&k.ek, info_w.as_bytes(), &aad, &msg.dk, &es)?;
        wrap_json.push(
            json!({"reader": who, "rkid": x(&k.kid), "info_w": info_w, "eseed": x(&es), "enc": x(&e), "ct": x(&c)}),
        );
        wraps.push((k.kid, e, c));
    }
    wraps.sort_by_key(|a| a.0); // strictly ascending by rkid (§12.3)
    let body = frame(&enc_c, &ct_c, &wraps)?;
    let tpc_ok = tpc(&tent1, wraps.len(), Some(&auditor.kid))?;

    // Every reader opens the same ciphertext (§12.3): find my wrap, recover the seed, open ct_c.
    let mut opens = Vec::new();
    for (who, k) in readers {
        let (_, e, c) = wraps.iter().find(|w| w.0 == k.kid).expect("own wrap");
        let info_w = format!(
            "plasma-core/1/{BUS}/topic-wrap/{}/{KEY}/{}",
            alice.id,
            hex::encode(k.kid)
        );
        let s = seal::open::<XWing>(&k.dk, e, info_w.as_bytes(), &aad, c)?;
        let s: [u8; 32] = s.as_slice().try_into()?;
        let (dk_m, ek_m) = XWing::keygen_derand(&s);
        assert_eq!(ek_m, msg.ek, "{who}: the recovered seed must rebuild the message key");
        let pt = seal::open::<XWing>(&dk_m, &enc_c, info_c.as_bytes(), &aad, &ct_c)?;
        assert_eq!(pt, PT, "{who} must open the publisher's plaintext");
        opens.push(json!({"reader": who, "rkid": x(&k.kid), "seed": x(&s), "plaintext": x(&pt)}));
    }
    // The bus never opens; mallory cannot: no wrap carries her rkid (unknown_rkid at a reader).
    assert!(!wraps.iter().any(|w| w.0 == mallory.kem.kid));

    // Negatives: each changes exactly one thing in the good publish. The bus never opens a wrap,
    // so a variant needs no re-sealing; `body` and `tpc` are the bytes the bus decodes.
    let without = |kid: &[u8; 16]| wraps.iter().filter(|w| &w.0 != kid).cloned().collect::<Vec<_>>();
    let mut neg = Vec::new();
    let mut push = |name: &str, code: &str, why: &str, entries: Vec<&Vec<u8>>, f: Vec<u8>, tp: Vec<u8>| {
        neg.push(json!({
            "name": name, "code": code, "why": why,
            "topic_chain": entries.iter().map(|e| x(e)).collect::<Vec<_>>(),
            "body": x(&f), "bh": x(&sha256(&f)), "blen": f.len(), "tpc": x(&tp),
        }));
    };
    let ws = without(&bob.kem.kid);
    push(
        "member-left-out",
        "membership_mismatch",
        "bob is a current member and has no wrap; nw agrees with the frame",
        vec![&signed1],
        frame(&enc_c, &ct_c, &ws)?,
        tpc(&tent1, ws.len(), Some(&auditor.kid))?,
    );
    let ws = without(&auditor.kid);
    push(
        "audited-without-auditor-wrap",
        "membership_mismatch",
        "an audited topic's publish carries no auditor wrap; tpc.aud = kid(auditor_pk) and nw \
         agree with the entry and the frame, so the wrap set is the one rule broken",
        vec![&signed1],
        frame(&enc_c, &ct_c, &ws)?,
        tpc(&tent1, ws.len(), Some(&auditor.kid))?,
    );
    let mut ws = wraps.clone();
    let (e, c) = (ws[0].1.clone(), ws[0].2.clone());
    ws.push((mallory.kem.kid, e, c));
    ws.sort_by_key(|a| a.0);
    push(
        "non-member-wrap",
        "membership_mismatch",
        "an extra wrap for mallory, who is enrolled but not a member",
        vec![&signed1],
        frame(&enc_c, &ct_c, &ws)?,
        tpc(&tent1, ws.len(), Some(&auditor.kid))?,
    );
    push(
        "aud-names-a-member",
        "bad_tpc",
        "tpc.aud is bob's rkid, not kid(auditor_pk); the rkid set itself is right (Q9)",
        vec![&signed1],
        body.clone(),
        tpc(&tent1, wraps.len(), Some(&bob.kem.kid))?,
    );
    let ws = without(&auditor.kid);
    push(
        "aud-on-an-unaudited-topic",
        "bad_tpc",
        "the topic is not audited, so tpc.aud must be null; the frame wraps exactly the members (Q9)",
        vec![&signed_u],
        frame(&enc_c, &ct_c, &ws)?,
        tpc(&tent(&h_u), ws.len(), Some(&auditor.kid))?,
    );
    push(
        "stale-membership",
        "stale_membership",
        "tpc.tent names entry 1, but entry 2 (bob removed) is current",
        vec![&signed1, &signed2],
        body.clone(),
        tpc_ok.clone(),
    );
    let mut ws = wraps.clone();
    ws.swap(0, 1);
    push(
        "wraps-out-of-rkid-order",
        "bad_tpc",
        "the first two wraps are swapped, so rkids are not strictly ascending",
        vec![&signed1],
        frame(&enc_c, &ct_c, &ws)?,
        tpc_ok.clone(),
    );
    push(
        "nw-disagrees",
        "bad_tpc",
        "tpc.nw is 2 while the frame carries 3 wraps",
        vec![&signed1],
        body.clone(),
        tpc(&tent1, wraps.len() - 1, Some(&auditor.kid))?,
    );
    let ws = &wraps;
    let bad_shape = cbor(&Value::Array(vec![
        b(&enc_c),
        b(&ct_c),
        Value::Array(
            ws.iter()
                .enumerate()
                .map(|(n, (r, e, c))| Value::Array(vec![b(if n == 1 { &r[..15] } else { &r[..] }), b(e), b(c)]))
                .collect(),
        ),
    ]))?;
    push(
        "rkid-not-16-bytes",
        "bad_tpc",
        "the second wrap's rkid is 15 bytes; the frame shape is [bstr, bstr, [[bstr 16, bstr, bstr], ...]]",
        vec![&signed1],
        bad_shape,
        tpc_ok.clone(),
    );

    let id_json = |p: &Ident| json!({"id": p.id, "sig_seed": x(&p.sig_seed), "sig_cose_key": x(&p.sig_cose), "sig_kid": x(&p.sig_kid), "kem": kem_json(&p.kem)});
    Ok(json!({
        "file": "topics/sealed.json",
        "generator": "conformance/gen-topics (independent of plasma-core-proto)",
        "suite": "plasma-core/1",
        "spec": "spec/protocol.md §5.1, §9.5, §12.3-§12.5 (protocol v1), with the review rulings Q1-Q9 (2026-11-12)",
        "status": "cross-checked (entries only): a reviewer decoded all 3 topic_entries[].signed with plasma-core-proto registry::parse_entry on a pre-release topics branch, validated and re-encoded them byte for byte; tpc, frames, wraps and opens are unconfirmed until an independent reader exists",
        "seeds": "every 32-byte seed is SHA-256(\"plasma-core-conformance/topics-sealed/\" + label); the auditor-key eseed is two of those with labels <label>/0 and <label>/1; the publish eseeds are eseed(ms, lbl) of §6.4 with lbl topic-content and wrap/<hex rkid>",
        "bus_id": BUS,
        "topic": KEY,
        "identities": [id_json(&alice), id_json(&bob), id_json(&mallory)],
        "auditor": kem_json(&auditor),
        "auditor_master": kem_json(&master),
        "wrapped_auditor_key": {"info_a": info_a, "aad_a": x(&aad_a), "eseed": x(&eseed_a), "enc": x(&enc_a), "ct": x(&ct_a), "blob": x(&blob), "wrap": x(&wrap)},
        "topic_entries": [
            {"note": "creation: members alice, bob; audited", "payload": x(&payload1), "signed": x(&signed1), "entry_hash": x(&h1), "tent": x(&tent1)},
            {"note": "membership change: bob removed (prev = entry 1)", "payload": x(&payload2), "signed": x(&signed2), "entry_hash": x(&h2), "tent": x(&tent(&h2))},
            {"note": "a separate, unaudited creation with the same members (aud-on-an-unaudited-topic only)", "payload": x(&payload_u), "signed": x(&signed_u), "entry_hash": x(&h_u), "tent": x(&tent(&h_u))},
        ],
        "publish": {
            "snd": alice.id, "rcp": rcp, "txn": x(&txn), "step": step, "seq": seq,
            "plaintext": x(PT),
            "message_key": kem_json(&msg),
            "aad": x(&aad),
            "info_c": info_c, "eseed_c": x(&eseed_c), "enc_c": x(&enc_c), "ct_c": x(&ct_c),
            "wraps": wrap_json,
            "body": x(&body), "bh": x(&sha256(&body)), "blen": body.len(),
            "tpc": x(&tpc_ok),
        },
        "opens": opens,
        "negatives": neg,
    }))
}

/// `spec/vectors/kid/basic.json` (protocol §1): `kid = SHA-256(COSE_Key)[0..16]` over the
/// deterministic COSE_Key bytes, for every key `topics/sealed.json` uses, so a checker can confirm
/// each kid there from its COSE_Key alone. One informative case shows that the same key in a
/// non-deterministic encoding hashes to bytes that are not its kid: `kid()` hashes what it is
/// given and validates nothing, so producing the deterministic encoding is the caller's job.
fn build_kid() -> R<J> {
    let mut cases = Vec::new();
    let mut seen: Vec<[u8; 16]> = Vec::new();
    let mut push = |name: String, alg: &str, cose: &[u8], kid: [u8; 16]| {
        assert_eq!(kid, hash::kid(cose));
        assert_eq!(kid[..], sha256(cose)[..16]);
        assert!(!seen.contains(&kid), "two keys share a kid (A5): {name}");
        seen.push(kid);
        cases.push(json!({"name": name, "alg": alg, "cose_key": x(cose), "kid": x(&kid)}));
    };
    for id in ["alice", "bob", "mallory"] {
        let p = ident(id)?;
        push(format!("{id}/sig"), "ed25519", &p.sig_cose, p.sig_kid);
        push(format!("{id}/kem"), "xwing", &p.kem.cose, p.kem.kid);
    }
    for label in ["topic-auditor", "auditor-master"] {
        let k = kem(label)?;
        push(label.into(), "xwing", &k.cose, k.kid);
    }
    // alice's signing key with its map keys in reverse order: the same key, not deterministic
    // CBOR (RFC 8949 §4.2.1 orders keys 1, -1, -2), so its hash is not alice's kid.
    let alice = ident("alice")?;
    let pk = alice.sk.verifying_key().to_bytes();
    let mut reordered = Vec::new();
    ciborium::into_writer(
        &Value::Map(vec![(i(-2), b(&pk)), (i(-1), i(6)), (i(1), i(1))]),
        &mut reordered,
    )?;
    assert_ne!(reordered, alice.sig_cose);
    let not_kid = hash::kid(&reordered);
    assert_ne!(not_kid, alice.sig_kid);
    Ok(json!({
        // The §14 envelope, not just the cases: `goverify` checks `suite` and `file` for every
        // file it knows, and walks `vectors` to prove every entry was named and run. Written as
        // `cases` with no envelope, this file could not be registered there at all -- it was
        // UNKNOWN FILE, and the independent Go gate refused the whole release rather than pass a
        // vector nobody checks. That refusal is right; the envelope is what was missing.
        "file": "kid/basic.json",
        "generator": "conformance/gen-topics (independent of plasma-core-proto)",
        "suite": "plasma-core/1",
        "spec": "spec/protocol.md §1, §2 (protocol v1): kid = SHA-256(COSE_Key)[0..16] over the deterministic COSE_Key encoding",
        // R3: the status line said "unconfirmed until pyverify reproduces it", which stopped
        // being true when the independent Go checker gained a kid checker. A status line that
        // is stale by a release is how a reader learns to stop reading status lines.
        "description": "kid = SHA-256(COSE_Key)[0..16] over the deterministic COSE_Key encoding \
                        (protocol §1, §2). Keys from the seeds of topics/sealed.json; generated by \
                        conformance/gen-topics; status: checked independently by \
                        conformance/goverify (hash, deterministic encoding, and the COSE_Key \
                        shape for the declared alg); pyverify does not read this file.",
        "vectors": cases,
        "not_deterministic": [{
            "name": "alice/sig with its map keys in a non-deterministic order",
            // `of` names the case this entry is about, so a checker can tie `kid_of_the_key`
            // to a key it has already verified instead of trusting the number: the bytes
            // below cannot be decoded to re-derive it, because a strict CBOR reader refuses a
            // non-deterministic encoding -- which is the whole point of the entry.
            "of": "alice/sig",
            "cose_key": x(&reordered),
            "sha256_16": x(&not_kid),
            "kid_of_the_key": x(&alice.sig_kid),
            "note": "the same key, but not deterministic CBOR: its hash names no key; a kid is \
                     only ever computed over the deterministic encoding",
        }],
    }))
}

fn pretty(v: &J) -> R<String> {
    Ok(serde_json::to_string_pretty(v)? + "\n")
}

/// Every file this generator owns, as (path under spec/vectors, contents).
fn render() -> R<Vec<(&'static str, String)>> {
    Ok(vec![
        ("topics/sealed.json", pretty(&build()?)?),
        ("kid/basic.json", pretty(&build_kid()?)?),
    ])
}

fn main() -> R<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [flag, root] if flag == "--check" => {
            let mut bad = false;
            for (rel, fresh) in render()? {
                let path = Path::new(root).join("spec/vectors").join(rel);
                if std::fs::read_to_string(&path).ok().as_deref() != Some(fresh.as_str()) {
                    eprintln!("{}: missing or differs from a fresh generation", path.display());
                    bad = true;
                } else {
                    println!("ok: {}", path.display());
                }
            }
            if bad {
                std::process::exit(1);
            }
        }
        [out] => {
            for (rel, fresh) in render()? {
                let path: PathBuf = Path::new(out).join(rel);
                std::fs::create_dir_all(path.parent().expect("a file under a directory"))?;
                std::fs::write(path, fresh)?;
            }
        }
        _ => {
            eprintln!("usage: gen-topics <out-dir> | gen-topics --check <repo-root>");
            std::process::exit(2);
        }
    }
    Ok(())
}
