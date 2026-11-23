// SPDX-License-Identifier: AGPL-3.0-only

//! Vectors for a space's log entry (spaces spec §5.3, §5.5): `space/header.json`, and the space
//! kinds of the ledger (§5.5): `space/ledger.json`. Deterministic:
//! `ci.sh` regenerates and diffs against `spec/vectors/`.
//!
//!     cargo run -p plasma-core-proto --example gen-space-vectors -- spec/vectors
//!
//! Each positive gives the fields, the salt and the body, and expects the header's bytes, its
//! `version`, `body_hash`, `mid` and the map an author signs. Each negative is header bytes a
//! reader must refuse, built by changing one thing in a positive.

use ciborium::Value;
use serde_json::{Value as Json, json};
use std::path::Path;
use plasma_core_crypto::canonical;
use plasma_core_proto::ledger::{self, space as lsp};
use plasma_core_proto::space::{self, Answer, Header, Kind, Lane, SaltSource, Sig};

const GENERATOR: &str = concat!(
    "plasma-core-proto ",
    env!("CARGO_PKG_VERSION"),
    " examples/gen-space-vectors"
);
const SPACE: [u8; 32] = [0x5a; 32];
const TS: i64 = 1_800_000_000;

fn hex(b: &[u8]) -> String {
    ::hex::encode(b)
}
fn opt_hex(b: &Option<[u8; 32]>) -> Json {
    b.as_ref().map_or(Json::Null, |b| json!(hex(b)))
}

fn base(n: u64, key: &str, kind: Kind) -> Header {
    Header {
        space: SPACE,
        lane: Lane::Main,
        n,
        key: Some(key.into()),
        kind,
        prev: None,
        author: "trent".into(),
        squire: None,
        time: TS + n as i64,
        bct: None,
        blen: 0,
        body_hash: None,
        answer: None,
        answers: None,
        restores: None,
        sig: None,
        salt_source: None,
    }
}

fn with_body(mut h: Header, salt: &[u8; 32], body: &[u8], source: SaltSource) -> Header {
    h.bct = Some("text/plain".into());
    h.blen = body.len() as u64;
    h.body_hash = Some(space::body_hash(salt, body));
    h.salt_source = Some(source);
    h
}

fn positive(name: &str, note: &str, h: &Header, salt: Option<&[u8; 32]>, body: &[u8]) -> Json {
    let bytes = h.encode().unwrap();
    assert_eq!(&Header::decode(&bytes).unwrap(), h);
    json!({
        "name": name, "source": "generated", "negative": false, "note": note,
        "inputs": {
            "space": hex(&h.space), "lane": h.lane.as_u64(), "n": h.n, "key": h.key,
            "kind": h.kind.as_str(), "prev": opt_hex(&h.prev), "author": h.author,
            "squire": h.squire, "time": h.time, "bct": h.bct, "blen": h.blen,
            "answer": h.answer.map(|a| a.as_str()), "answers": opt_hex(&h.answers),
            "restores": opt_hex(&h.restores),
            "sig": h.sig.as_ref().map(|s| json!({"kid": hex(&s.kid), "sig": hex(&s.sig)})),
            "salt_source": h.salt_source.map(|s| s.as_str()),
            "salt": salt.map(|s| hex(s)), "body": hex(body),
        },
        "expected": {
            "header": hex(&bytes),
            "version": hex(&space::version(&bytes)),
            "body_hash": opt_hex(&h.body_hash),
            "mid": h.key.as_ref().map(|k| hex(&space::mid(&h.space, k))),
            "signed_map": hex(&h.signed_map().unwrap()),
        },
    })
}

fn negative(name: &str, note: &str, bytes: &[u8]) -> Json {
    assert!(Header::decode(bytes).is_err(), "{name} must be refused");
    json!({
        "name": name, "source": "generated", "negative": true, "note": note,
        "inputs": {"header": hex(bytes)},
        "expected": {"error": "bad_header"},
    })
}

/// A positive's header as a map, one change applied, encoded deterministically.
fn changed(h: &Header, f: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
    let Value::Map(mut m) = canonical::decode_strict(&h.encode().unwrap()).unwrap() else {
        unreachable!()
    };
    f(&mut m);
    canonical::encode(&Value::Map(m)).unwrap()
}
fn set(m: &mut [(Value, Value)], key: i64, v: Value) {
    let k = Value::Integer(key.into());
    m.iter_mut().find(|(mk, _)| *mk == k).expect("key").1 = v;
}

fn main() {
    let dir = std::env::args().nth(1).expect("usage: gen-space-vectors <vectors dir>");
    let dir = Path::new(&dir);
    let salt_a = [0xa1u8; 32];
    let salt_b = [0xb2u8; 32];
    let mut vectors = Vec::new();

    // A memory's life: first version, a second, a restore of the first, a tombstone.
    let v1 = with_body(base(1, "m-1", Kind::Put), &salt_a, b"hello", SaltSource::Bus);
    let ver1 = space::version(&v1.encode().unwrap());
    vectors.push(positive(
        "put-first",
        "the spike's form: no signature, the bus made the salt, the bus named the key",
        &v1,
        Some(&salt_a),
        b"hello",
    ));
    let mut v2 = with_body(base(2, "m-1", Kind::Put), &salt_b, b"hello again", SaltSource::Bus);
    v2.prev = Some(ver1);
    v2.squire = Some("scribe".into());
    let ver2 = space::version(&v2.encode().unwrap());
    vectors.push(positive(
        "put-second",
        "prev is the version of put-first; a squire is a claim, recorded",
        &v2,
        Some(&salt_b),
        b"hello again",
    ));
    let mut v3 = with_body(base(3, "m-1", Kind::Restore), &salt_a, b"hello", SaltSource::Bus);
    v3.prev = Some(ver2);
    v3.restores = Some(ver1);
    let ver3 = space::version(&v3.encode().unwrap());
    vectors.push(positive(
        "restore",
        "same salt and body as put-first, so the same body_hash; a new version all the same",
        &v3,
        Some(&salt_a),
        b"hello",
    ));
    let mut v4 = base(4, "m-1", Kind::Tombstone);
    v4.prev = Some(ver3);
    vectors.push(positive(
        "tombstone",
        "no body: no salt, null body_hash, length 0, null bct",
        &v4,
        None,
        b"",
    ));
    let empty = with_body(base(5, "notes.empty_1", Kind::Put), &salt_b, b"", SaltSource::Writer);
    vectors.push(positive(
        "put-empty-body",
        "an empty body is a body: body_hash is the hash of the salt alone",
        &empty,
        Some(&salt_b),
        b"",
    ));
    let mut signed = with_body(base(6, "signed", Kind::Put), &salt_a, b"signed", SaltSource::Writer);
    signed.sig = Some(Sig {
        kid: [0x33; 16],
        sig: [0x44; 64],
    });
    vectors.push(positive(
        "put-with-sig-field",
        "the shape of key 17 only: these 64 bytes are not a signature of anything",
        &signed,
        Some(&salt_a),
        b"signed",
    ));
    let mut answered = with_body(base(7, "plan", Kind::Put), &salt_b, b"agreed", SaltSource::Bus);
    answered.answers = Some([0x77; 32]);
    vectors.push(positive(
        "put-answers",
        "a main-log put that names the accepting head it follows",
        &answered,
        Some(&salt_b),
        b"agreed",
    ));
    // A leave and a close name the main log's head as prev (draft 16, the lead's ruling).
    let mut leave = base(8, "x", Kind::Leave);
    leave.key = None;
    leave.prev = Some(space::version(&answered.encode().unwrap()));
    vectors.push(positive(
        "leave",
        "no key, no body; prev is the main log's head; mid is null in the signed map",
        &leave,
        None,
        b"",
    ));
    let mut close = base(9, "x", Kind::Close);
    close.key = None;
    close.prev = Some(space::version(&leave.encode().unwrap()));
    vectors.push(positive(
        "close",
        "no key, no body; prev is the main log's head",
        &close,
        None,
        b"",
    ));

    // The ask lane, numbered on its own.
    let mut ask = with_body(base(1, "m-ask", Kind::Ask), &salt_a, b"may I?", SaltSource::Bus);
    ask.lane = Lane::Ask;
    ask.author = "peggy".into();
    let ask_ver = space::version(&ask.encode().unwrap());
    vectors.push(positive("ask", "lane 1, n is aseq", &ask, Some(&salt_a), b"may I?"));
    let mut yes = with_body(base(2, "m-ask", Kind::Put), &salt_b, b"yes", SaltSource::Bus);
    yes.lane = Lane::Ask;
    yes.prev = Some(ask_ver);
    yes.answer = Some(Answer::Accepted);
    vectors.push(positive(
        "ask-answered",
        "the owners' answer, on the ask lane",
        &yes,
        Some(&salt_b),
        b"yes",
    ));
    let mut withdrawn = base(2, "m-ask", Kind::Tombstone);
    withdrawn.lane = Lane::Ask;
    withdrawn.author = "peggy".into();
    withdrawn.prev = Some(ask_ver);
    vectors.push(positive(
        "ask-withdrawn",
        "a tombstone by the asker",
        &withdrawn,
        None,
        b"",
    ));

    // What a reader refuses. Each is deterministic CBOR; one thing is wrong.
    let null = Value::Null;
    let neg = [
        (
            "neg-17-keys",
            "key 18 is absent: every key is present, an absent value is null",
            changed(&v1, |m| {
                m.pop();
            }),
        ),
        (
            "neg-19-keys",
            "a key 19: the header is exactly 18 keys",
            changed(&v1, |m| m.push((Value::Integer(19.into()), Value::Null))),
        ),
        ("neg-v", "v is 1", changed(&v1, |m| set(m, 1, Value::Integer(1.into())))),
        (
            "neg-n-zero",
            "n is from 1",
            changed(&v1, |m| set(m, 4, Value::Integer(0.into()))),
        ),
        (
            "neg-lane",
            "lane 2",
            changed(&v1, |m| set(m, 3, Value::Integer(2.into()))),
        ),
        (
            "neg-kind",
            "kind lost is a row, never a header",
            changed(&v1, |m| set(m, 6, Value::Text("lost".into()))),
        ),
        (
            "neg-key-grammar",
            "an upper-case key",
            changed(&v1, |m| set(m, 5, Value::Text("M-1".into()))),
        ),
        (
            "neg-put-no-key",
            "a put with a null key",
            changed(&v1, |m| set(m, 5, null.clone())),
        ),
        (
            "neg-space-31",
            "a space id of 31 bytes",
            changed(&v1, |m| set(m, 2, Value::Bytes(vec![0x5a; 31]))),
        ),
        (
            "neg-put-no-body-hash",
            "a put with a null body_hash",
            changed(&v1, |m| set(m, 13, null.clone())),
        ),
        (
            "neg-put-no-salt-source",
            "a put that does not say who made the salt",
            changed(&v1, |m| set(m, 18, null.clone())),
        ),
        (
            "neg-tombstone-body-hash",
            "a tombstone with a body_hash: a salt over nothing protects nothing",
            changed(&v4, |m| set(m, 13, Value::Bytes(vec![1; 32]))),
        ),
        (
            "neg-tombstone-length",
            "a tombstone with a body length",
            changed(&v4, |m| set(m, 12, Value::Integer(1.into()))),
        ),
        (
            "neg-leave-no-prev",
            "a leave with a null prev: it names the main log's head (draft 16)",
            changed(&leave, |m| set(m, 7, Value::Null)),
        ),
        (
            "neg-close-no-prev",
            "a close with a null prev: it names the main log's head (draft 16)",
            changed(&close, |m| set(m, 7, Value::Null)),
        ),
        (
            "neg-ask-on-main",
            "an ask on the main log",
            changed(&ask, |m| set(m, 3, Value::Integer(0.into()))),
        ),
        (
            "neg-answer-on-main",
            "answer on a main-log put",
            changed(&v1, |m| set(m, 14, Value::Text("accepted".into()))),
        ),
        (
            "neg-answer-missing",
            "an ask-lane put with no answer",
            changed(&yes, |m| set(m, 14, null.clone())),
        ),
        (
            "neg-answer-word",
            "answer is accepted or declined",
            changed(&yes, |m| set(m, 14, Value::Text("maybe".into()))),
        ),
        (
            "neg-answers-on-ask-lane",
            "answers on the ask lane",
            changed(&yes, |m| set(m, 15, Value::Bytes(vec![1; 32]))),
        ),
        (
            "neg-restore-no-restores",
            "a restore that names nothing",
            changed(&v3, |m| set(m, 16, null.clone())),
        ),
        (
            "neg-restores-on-put",
            "restores on a put",
            changed(&v1, |m| set(m, 16, Value::Bytes(vec![1; 32]))),
        ),
        (
            "neg-sig-bus-salt",
            "a signature with a bus-made salt: the signer must have made the salt it signs",
            changed(&signed, |m| set(m, 18, Value::Text("bus".into()))),
        ),
        (
            "neg-sig-shape",
            "sig is the pair (16-byte key id, 64-byte signature)",
            changed(&signed, |m| set(m, 17, Value::Bytes(vec![0x44; 64]))),
        ),
        (
            "neg-time-text",
            "time as text",
            changed(&v1, |m| set(m, 10, Value::Text("1800000001".into()))),
        ),
    ];
    for (name, note, bytes) in &neg {
        vectors.push(negative(name, note, bytes));
    }
    // Not deterministic: the same 18 keys, written last key first. A reader hashes stored
    // bytes, so it must not accept a second encoding of one header.
    let Value::Map(mut m) = canonical::decode_strict(&v1.encode().unwrap()).unwrap() else {
        unreachable!()
    };
    m.reverse();
    let mut raw = Vec::new();
    ciborium::ser::into_writer(&Value::Map(m), &mut raw).unwrap();
    let mut n = negative("neg-key-order", "the keys of put-first in reverse order", &raw);
    n["expected"]["error"] = json!("bad_cbor");
    vectors.push(n);
    let mut tail = v1.encode().unwrap();
    tail.push(0xf6);
    let mut n = negative("neg-trailing", "put-first followed by one more item", &tail);
    n["expected"]["error"] = json!("bad_cbor");
    vectors.push(n);

    let out = json!({
        "suite": "plasma-core/1", "file": "space/header.json", "generator": GENERATOR,
        "label": "space-version-v0", "vectors": vectors,
    });
    write(dir, "space/header.json", &out);
    ledger_vectors(dir);
}

fn write(dir: &Path, file: &str, out: &Json) {
    let p = dir.join(file);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = serde_json::to_string_pretty(out).unwrap();
    s.push('\n');
    std::fs::write(&p, s).unwrap();
    eprintln!("wrote {}", p.display());
}

// --- space/ledger.json (§5.5): each space kind's field 19, the 19-field entry around it, and
// the shapes every reader must call `bad`.

const LEDGER_SEED: [u8; 32] = [0x1e; 32];
const LEDGER_KID: [u8; 16] = [0x2d; 16];
const LEDGER_BUS: &str = "vectors";

fn lentry(i: u64, body: lsp::Body) -> lsp::SpaceEntry {
    lsp::SpaceEntry {
        i,
        prev: [0x3c; 32],
        ts: TS + i as i64,
        actor: "trent".into(),
        outcome: "ok".into(),
        labels: vec!["id-sig".into(), "attested".into()],
        body,
    }
}

fn lversion(op: Kind, f: impl FnOnce(&mut lsp::Version)) -> lsp::Body {
    let mut v = lsp::Version {
        space: SPACE,
        mid: Some(space::mid(&SPACE, "m-1")),
        seq: 1,
        version: [0x71; 32],
        prev: None,
        op,
        blen: Some(5),
        class: "short".into(),
        salt: Some(SaltSource::Bus),
        answers: None,
        restores: None,
    };
    f(&mut v);
    lsp::Body::Version(v)
}

/// A record as JSON for the reader of a vector: text keys, integers and texts as they are.
fn cbor_json(v: &Value) -> Json {
    match v {
        Value::Text(t) => json!(t),
        Value::Integer(i) => json!(i128::from(*i) as i64),
        Value::Bool(b) => json!(b),
        Value::Null => Json::Null,
        Value::Array(a) => Json::Array(a.iter().map(cbor_json).collect()),
        Value::Map(m) => Json::Object(
            m.iter()
                .map(|(k, v)| match k {
                    Value::Text(t) => (t.clone(), cbor_json(v)),
                    _ => unreachable!("a record has text keys"),
                })
                .collect(),
        ),
        _ => unreachable!("a record holds no bytes, tags or floats"),
    }
}

fn field19_json(b: &lsp::Body) -> Json {
    match b {
        lsp::Body::Version(v) => json!({
            "1_space": hex(&v.space), "2_mid": opt_hex(&v.mid), "3_seq": v.seq,
            "4_version": hex(&v.version), "5_prev": opt_hex(&v.prev), "6_op": v.op.as_str(),
            "7_blen": v.blen, "8_class": v.class, "9_salt_source": v.salt.map(|s| s.as_str()),
            "10_answers": opt_hex(&v.answers), "11_restores": opt_hex(&v.restores),
        }),
        lsp::Body::Leave(l) => json!({
            "1_space": hex(&l.space), "2_seq": l.seq, "3_version": hex(&l.version),
            "4_rights": l.rights, "5_ownerless": l.ownerless, "6_prev": hex(&l.prev),
        }),
        // the keys of §7.3 in its order (architect's ruling D3, erratum 5)
        lsp::Body::AuditRead(a) => json!({
            "1_space": hex(&a.space), "2_reader": a.reader, "3_act": a.act.as_str(),
            "4_range": a.range.map(|(x, y)| [x, y]), "5_served_hash": hex(&a.served_hash),
            "6_head": a.head, "7_reason": a.reason, "8_req_hash": hex(&a.req_hash), "9_time": a.time,
        }),
        // erratum 9 item 1: the record decoded, text names as keys, the seed stripped
        lsp::Body::SpaceCreate(c) => json!({
            "1_space": hex(&c.space), "2_record": cbor_json(&c.record),
            "2_record_cbor": hex(&canonical::encode(&c.record).unwrap()), "3_entry": opt_hex(&c.entry),
        }),
        // erratum 9 item 4
        lsp::Body::RoleChange(r) => json!({
            "1_role": r.role, "2_added": r.added, "3_removed": r.removed,
            "4_signers": r.signers.iter().map(|k| hex(k)).collect::<Vec<_>>(),
            "5_read_only": r.read_only, "6_entry": hex(&r.entry),
        }),
    }
}

fn lpositive(name: &str, note: &str, e: &lsp::SpaceEntry) -> Json {
    let payload = e.encode().unwrap();
    let back = lsp::SpaceEntry::from_value(&canonical::decode_strict(&payload).unwrap()).unwrap();
    assert_eq!(&back, e, "{name}");
    let sk = ed25519_dalek::SigningKey::from_bytes(&LEDGER_SEED);
    let signed = e.sign(&sk, &LEDGER_KID, LEDGER_BUS).unwrap();
    assert!(matches!(
        ledger::read(&signed, &sk.verifying_key(), LEDGER_BUS).unwrap(),
        ledger::Read::Space(_)
    ));
    json!({
        "name": name, "source": "generated", "negative": false, "note": note,
        "inputs": {
            "i": e.i, "prev": hex(&e.prev), "ts": e.ts, "kind": e.kind().as_str(),
            "actor": e.actor, "outcome": e.outcome, "labels": e.labels,
            "field19": field19_json(&e.body),
        },
        "expected": {"payload": hex(&payload), "signed": hex(&signed)},
    })
}

/// A payload a reader must refuse: as a space kind if its field 5 names one, else as an
/// 18-field kind.
fn lnegative(name: &str, note: &str, m: Vec<(Value, Value)>) -> Json {
    let v = Value::Map(m);
    let refused = match lsp::SpaceEntry::from_value(&v) {
        Ok(e) => e.validate().is_err(),
        Err(_) => true,
    } && ledger::Entry::from_value(&v).and_then(|e| e.validate()).is_err();
    assert!(refused, "{name} must be refused");
    json!({
        "name": name, "source": "generated", "negative": true, "note": note,
        "inputs": {"payload": hex(&canonical::encode(&v).unwrap())},
        "expected": {"error": "bad"},
    })
}

type CborMap = Vec<(Value, Value)>;

fn lmap(e: &lsp::SpaceEntry) -> Vec<(Value, Value)> {
    let Value::Map(m) = e.to_value() else { unreachable!() };
    m
}
fn lset(m: &mut [(Value, Value)], k: i64, v: Value) {
    m.iter_mut()
        .find(|(key, _)| *key == Value::Integer(k.into()))
        .expect("key")
        .1 = v;
}
fn l19(m: &mut [(Value, Value)]) -> &mut Vec<(Value, Value)> {
    match m.iter_mut().find(|(k, _)| *k == Value::Integer(19.into())) {
        Some((_, Value::Map(b))) => b,
        _ => unreachable!(),
    }
}

fn record_in(e: &lsp::SpaceEntry) -> Value {
    match &e.body {
        lsp::Body::SpaceCreate(c) => c.record.clone(),
        _ => unreachable!(),
    }
}
fn lset_text(m: &mut [(Value, Value)], k: &str, v: Value) {
    m.iter_mut()
        .find(|(key, _)| *key == Value::Text(k.into()))
        .expect("name")
        .1 = v;
}

fn ledger_vectors(dir: &Path) {
    let put = lentry(5, lversion(Kind::Put, |_| {}));
    let second = lentry(6, lversion(Kind::Put, |v| (v.seq, v.prev) = (2, Some([0x71; 32]))));
    let answers = lentry(7, lversion(Kind::Put, |v| (v.seq, v.answers) = (3, Some([0x88; 32]))));
    let tomb = lentry(
        8,
        lversion(Kind::Tombstone, |v| {
            (v.seq, v.prev, v.blen, v.salt) = (4, Some([0x72; 32]), None, None);
        }),
    );
    let close = lentry(
        9,
        lversion(Kind::Close, |v| {
            (v.seq, v.mid, v.blen, v.salt, v.prev) = (5, None, None, None, Some([0x73; 32]));
        }),
    );
    let restore = lentry(
        12,
        lversion(Kind::Restore, |v| {
            (v.seq, v.prev, v.restores) = (4, Some([0x72; 32]), Some([0x71; 32]));
        }),
    );
    let leave = |i, rights: &[&str], ownerless| {
        lentry(
            i,
            lsp::Body::Leave(lsp::Leave {
                space: SPACE,
                seq: i - 4,
                version: [0x90 + i as u8; 32],
                rights: rights.iter().map(|r| r.to_string()).collect(),
                ownerless,
                prev: [0x80 + i as u8; 32],
            }),
        )
    };
    let bob = leave(10, &["ask", "read"], false);
    let last = leave(11, &["read", "write"], true);
    let audit = |i, act, range| {
        let mut e = lentry(
            i,
            lsp::Body::AuditRead(lsp::AuditRead {
                space: SPACE,
                reader: "audit-reader".into(),
                act,
                range,
                served_hash: [0xa0 + i as u8; 32],
                head: 4,
                reason: "stage 1 P5".into(),
                req_hash: [0xb0 + i as u8; 32],
                time: TS + i as i64,
            }),
        );
        e.actor = "audit-reader".into();
        e
    };
    let a_key = audit(13, lsp::AuditAct::Key, None);
    let a_read = audit(14, lsp::AuditAct::Read, Some((1, 4)));
    let a_list = audit(15, lsp::AuditAct::Read, None);
    let t = |s: &str| Value::Text(s.into());
    let int = |n: i64| Value::Integer(n.into());
    let record = |class: &str, extra: Vec<(Value, Value)>| {
        let mut m = vec![
            (t("v"), int(0)),
            (t("class"), t(class)),
            (
                t("parties"),
                Value::Array(vec![
                    Value::Array(vec![t("judy"), Value::Array(vec![t("read")])]),
                    Value::Array(vec![t("trent"), Value::Array(vec![t("read"), t("write")])]),
                ]),
            ),
            (
                t("auditor"),
                Value::Map(vec![(t("kid"), t(&hex(&LEDGER_KID))), (t("witness"), t("none"))]),
            ),
            (t("retention"), t("keep")),
        ];
        m.extend(extra);
        lsp::SpaceCreate::record_of(&Value::Map(m)).unwrap()
    };
    let create = |i, space: [u8; 32], record: Value, entry| {
        let mut e = lentry(i, lsp::Body::SpaceCreate(lsp::SpaceCreate { space, record, entry }));
        e.labels = vec![];
        e
    };
    let c_open = create(
        16,
        [0xc1; 32],
        record(
            lsp::CREATE_CLASS,
            vec![
                (t("sealed"), Value::Bool(false)),
                (t("nonce"), t("n-1")),
                (t("time"), int(TS)),
            ],
        ),
        None,
    );
    // what a sealed create stores: the record with its seed stripped (erratum 4)
    let c_sealed = create(
        17,
        [0xc2; 32],
        record(
            lsp::CREATE_CLASS,
            vec![
                (t("audit_pk"), t(&hex(&[0xd1; 32]))),
                (t("audit_master"), t(&hex(&[0xd2; 16]))),
                (t("audit_seed_hash"), t(&hex(&[0xd3; 32]))),
                (t("audit_seed"), t(&hex(&[0xd4; 64]))),
            ],
        ),
        None,
    );
    let c_topic = create(
        19,
        [0xc3; 32],
        record(
            "topic",
            vec![
                (t("name"), t("qa")),
                (t("sealed"), Value::Bool(false)),
                (t("notice"), t("subscribers")),
            ],
        ),
        Some([0xe1; 32]),
    );
    let role = |i, added: &[&str], removed: &[&str], read_only| {
        let names = |v: &[&str]| v.iter().map(|n| n.to_string()).collect();
        let mut e = lentry(
            i,
            lsp::Body::RoleChange(lsp::RoleChange {
                role: "group:qa".into(),
                added: names(added),
                removed: names(removed),
                signers: vec![[0x2d; 16], [0x2e; 16]],
                read_only,
                entry: [0xe0 + i as u8; 32],
            }),
        );
        e.labels = vec![];
        e
    };
    let r_first = role(21, &["judy", "trent"], &[], false);
    let r_move = role(23, &["peggy"], &["judy"], false);
    let r_flip = role(25, &[], &[], true);
    let r_retire = role(27, &[], &["peggy", "trent"], true);
    let mut vectors = vec![
        lpositive(
            "version-put-first",
            "a memory's first put: no prev, the bus made the salt",
            &put,
        ),
        lpositive("version-put-second", "a second put names the first as prev", &second),
        lpositive(
            "version-put-answers",
            "a put that carries the accepting ask's head version",
            &answers,
        ),
        lpositive("version-tombstone", "no body: body length and salt source null", &tomb),
        lpositive(
            "version-close",
            "the space's close: no key, no body; prev is the main log's head",
            &close,
        ),
        lpositive(
            "version-restore",
            "a restore names the version whose content it equals",
            &restore,
        ),
        lpositive("leave", "a party that held ask and read leaves", &bob),
        lpositive("leave-ownerless", "the last holder of write leaves", &last),
        lpositive(
            "audit-read-key",
            "the audit reader fetches a sealed space's wrapped seed: no range",
            &a_key,
        ),
        lpositive(
            "audit-read-read",
            "the audit reader reads seq 1 to 4, both ends inclusive",
            &a_read,
        ),
        lpositive(
            "audit-read-list",
            "a list, or info on an unsealed space: act read, no range",
            &a_list,
        ),
        lpositive(
            "space-create-conversation",
            "a create: the record as stored, no registry entry; it replaces the call entry",
            &c_open,
        ),
        lpositive(
            "space-create-sealed",
            "a sealed create: fields 11 to 13 kept, audit_seed stripped",
            &c_sealed,
        ),
        lpositive(
            "space-create-topic",
            "registry op space made it: the registry entry at i - 1, its field 16 at key 3",
            &c_topic,
        ),
        lpositive(
            "role-change-first",
            "a group's first record: every member added",
            &r_first,
        ),
        lpositive("role-change-move", "one member added, one removed", &r_move),
        lpositive(
            "role-change-read-only",
            "read_only set, no member moved: still a change",
            &r_flip,
        ),
        lpositive(
            "role-change-retire",
            "a retirement: every former member removed",
            &r_retire,
        ),
    ];
    let null = Value::Null;
    let mut neg: Vec<(String, String, CborMap)> = vec![];
    let mut push = |n: &str, note: &str, m| neg.push((n.into(), note.into(), m));
    let mut m = lmap(&put);
    m.retain(|(k, _)| *k != Value::Integer(19.into()));
    push("neg-space-kind-18-fields", "a space kind with no field 19", m);
    let mut m = lmap(&put);
    lset(&mut m, 5, Value::Text("send".into()));
    push("neg-old-kind-19-fields", "an 18-field kind given a field 19", m);
    for (k, note) in [
        (7, "peer"),
        (12, "body hash"),
        (13, "body length"),
        (16, "ref"),
        (18, "count"),
    ] {
        let mut m = lmap(&put);
        lset(&mut m, k, Value::Integer(1.into()));
        push(
            &format!("neg-field-{k}-set"),
            &format!("field {k} ({note}) is null in a space kind"),
            m,
        );
    }
    let mut m = lmap(&put);
    l19(&mut m).push((Value::Integer(12.into()), null.clone()));
    push("neg-19-unknown-key", "version's field 19 with a key 12", m);
    let mut m = lmap(&put);
    l19(&mut m).retain(|(k, _)| *k != Value::Integer(11.into()));
    push("neg-19-missing-restores", "restores absent rather than null", m);
    let mut m = lmap(&bob);
    l19(&mut m).push((Value::Integer(7.into()), null.clone()));
    push("neg-leave-unknown-key", "leave's field 19 with a key 7", m);
    let mut m = lmap(&put);
    l19(&mut m).retain(|(k, _)| *k != Value::Integer(10.into()));
    push("neg-19-missing-key", "answers absent rather than null", m);
    let mut m = lmap(&put);
    lset(l19(&mut m), 3, Value::Text("1".into()));
    push("neg-19-seq-text", "seq as text", m);
    let mut m = lmap(&put);
    lset(l19(&mut m), 1, Value::Bytes(vec![0x5a; 31]));
    push("neg-19-space-short", "a 31-byte space id", m);
    let mut m = lmap(&put);
    lset(l19(&mut m), 6, Value::Text("ask".into()));
    push("neg-version-op-ask", "an ask is not a main-log op", m);
    let mut m = lmap(&put);
    lset(l19(&mut m), 2, null.clone());
    push("neg-version-put-no-mid", "a put with no mid", m);
    let mut m = lmap(&put);
    lset(l19(&mut m), 7, null.clone());
    push("neg-version-put-no-blen", "a put with no body length", m);
    let mut m = lmap(&tomb);
    lset(l19(&mut m), 10, Value::Bytes(vec![0x88; 32]));
    push("neg-version-answers-on-tombstone", "answers only on a put", m);
    let mut m = lmap(&close);
    lset(l19(&mut m), 5, null.clone());
    push("neg-version-close-no-prev", "a close names the main log's head", m);
    let mut m = lmap(&put);
    lset(l19(&mut m), 11, Value::Bytes(vec![0x71; 32]));
    push("neg-version-restores-on-put", "restores only on a restore", m);
    let mut m = lmap(&restore);
    lset(l19(&mut m), 11, null.clone());
    push("neg-version-restore-no-restores", "a restore names what it restores", m);
    let mut m = lmap(&put);
    lset(l19(&mut m), 9, Value::Text("bus-made".into()));
    push("neg-version-salt-word", "salt source is writer or bus", m);
    let mut m = lmap(&bob);
    lset(
        l19(&mut m),
        4,
        Value::Array(vec![Value::Text("read".into()), Value::Text("ask".into())]),
    );
    push("neg-leave-rights-order", "rights in ascending order", m);
    let mut m = lmap(&bob);
    lset(l19(&mut m), 5, Value::Bool(true));
    push(
        "neg-leave-ownerless-no-write",
        "ownerless by a leaver that held no write",
        m,
    );
    let mut m = lmap(&bob);
    lset(l19(&mut m), 5, null.clone());
    push("neg-leave-ownerless-null", "ownerless is always a bool", m);
    let mut m = lmap(&bob);
    lset(l19(&mut m), 6, null.clone());
    push("neg-leave-prev-null", "a leave names the main log's head", m);
    // what a refused create (`call`) and the registry half of a pair (`registry`) write: 18
    // fields, never 19
    for ev in ["call", "registry"] {
        let mut m = lmap(&put);
        lset(&mut m, 5, Value::Text(ev.into()));
        push(
            &format!("neg-{ev}-19-fields"),
            &format!("a {ev} entry given a field 19"),
            m,
        );
    }
    let rec_with = |e: &lsp::SpaceEntry, f: &dyn Fn(&mut CborMap)| {
        let mut m = lmap(e);
        let Some((_, Value::Map(r))) = l19(&mut m).iter_mut().find(|(k, _)| *k == Value::Integer(2.into())) else {
            unreachable!()
        };
        f(r);
        m
    };
    push(
        "neg-create-seed-kept",
        "the record keeps audit_seed",
        rec_with(&c_sealed, &|r| r.push((t("audit_seed"), t(&hex(&[0xd4; 64]))))),
    );
    push(
        "neg-create-unknown-name",
        "a name outside §2",
        rec_with(&c_open, &|r| r.push((t("title"), t("x")))),
    );
    push(
        "neg-create-v1",
        "v is 0",
        rec_with(&c_open, &|r| lset_text(r, "v", int(1))),
    );
    for k in ["v", "class", "parties", "auditor"] {
        push(
            &format!("neg-create-no-{k}"),
            &format!("{k} is required"),
            rec_with(&c_open, &|r| r.retain(|(n, _)| *n != t(k))),
        );
    }
    let mut m = lmap(&c_open);
    lset(l19(&mut m), 2, Value::Map(vec![(int(1), int(0))]));
    push("neg-create-integer-keys", "the record's keys are §2's names", m);
    let mut m = lmap(&c_open);
    lset(
        l19(&mut m),
        2,
        Value::Bytes(canonical::encode(&record_in(&c_open)).unwrap()),
    );
    push("neg-create-record-bytes", "the record decoded, never bytes", m);
    let mut m = lmap(&c_open);
    lset(l19(&mut m), 3, Value::Bytes(vec![0xe1; 32]));
    push("neg-create-entry-on-create", "a create has no registry entry", m);
    let mut m = lmap(&c_topic);
    lset(l19(&mut m), 3, null.clone());
    push(
        "neg-create-topic-no-entry",
        "a registry-made space names its registry entry",
        m,
    );
    let mut m = lmap(&c_topic);
    lset(l19(&mut m), 3, Value::Bytes(vec![0xe1; 31]));
    push("neg-create-entry-short", "a 31-byte registry entry hash", m);
    let mut m = lmap(&c_open);
    l19(&mut m).push((int(4), null.clone()));
    push("neg-create-unknown-key", "space_create's field 19 with a key 4", m);
    let mut m = lmap(&c_open);
    lset(&mut m, 12, Value::Bytes(vec![0; 32]));
    push("neg-create-body-hash", "field 12 is null: a record has no body hash", m);
    let mut m = lmap(&r_move);
    lset(l19(&mut m), 1, t("qa"));
    push("neg-role-no-prefix", "the role is group:<name>", m);
    let mut m = lmap(&r_first);
    lset(l19(&mut m), 2, Value::Array(vec![t("trent"), t("judy")]));
    push("neg-role-added-order", "added strictly ascending", m);
    let mut m = lmap(&r_retire);
    lset(l19(&mut m), 3, Value::Array(vec![t("peggy"), t("peggy")]));
    push("neg-role-removed-repeat", "removed strictly ascending: no repeat", m);
    let mut m = lmap(&r_move);
    lset(l19(&mut m), 3, Value::Array(vec![t("peggy")]));
    push("neg-role-added-and-removed", "a name both added and removed", m);
    let mut m = lmap(&r_move);
    lset(l19(&mut m), 4, Value::Array(vec![]));
    push(
        "neg-role-no-signer",
        "the registry entry carries at least one signature",
        m,
    );
    let mut m = lmap(&r_move);
    lset(
        l19(&mut m),
        4,
        Value::Array(vec![Value::Bytes(vec![0x2e; 16]), Value::Bytes(vec![0x2d; 16])]),
    );
    push("neg-role-signers-order", "signers strictly ascending bytewise", m);
    let mut m = lmap(&r_move);
    lset(l19(&mut m), 4, Value::Array(vec![Value::Bytes(vec![0x2d; 15])]));
    push("neg-role-signer-short", "a 15-byte key id", m);
    let mut m = lmap(&r_move);
    lset(l19(&mut m), 5, null.clone());
    push("neg-role-read-only-null", "read_only always present, a bool", m);
    let mut m = lmap(&r_move);
    l19(&mut m).retain(|(k, _)| *k != int(6));
    push("neg-role-no-entry", "the registry entry's hash is key 6", m);
    let mut m = lmap(&a_key);
    l19(&mut m).push((Value::Integer(10.into()), null.clone()));
    push("neg-audit-unknown-key", "audit_read's field 19 with a key 10", m);
    let mut m = lmap(&a_read);
    l19(&mut m).retain(|(k, _)| *k != Value::Integer(4.into()));
    push("neg-audit-missing-range", "range absent rather than null", m);
    let mut m = lmap(&a_key);
    lset(
        l19(&mut m),
        4,
        Value::Array(vec![Value::Integer(1.into()), Value::Integer(1.into())]),
    );
    push("neg-audit-key-with-range", "a key fetch serves no range", m);
    let mut m = lmap(&a_read);
    lset(
        l19(&mut m),
        4,
        Value::Array(vec![Value::Integer(4.into()), Value::Integer(1.into())]),
    );
    push("neg-audit-range-backwards", "a range runs forward", m);
    let mut m = lmap(&a_read);
    lset(l19(&mut m), 4, Value::Array(vec![Value::Integer(1.into())]));
    push("neg-audit-range-one-end", "a range has both ends", m);
    let mut m = lmap(&a_read);
    lset(l19(&mut m), 3, Value::Text("write".into()));
    push("neg-audit-act-word", "act is key or read", m);
    let mut m = lmap(&a_read);
    lset(l19(&mut m), 7, Value::Text(String::new()));
    push("neg-audit-reason-empty", "a reason is 1 to 256 bytes", m);
    let mut m = lmap(&a_read);
    lset(l19(&mut m), 7, Value::Text("x".repeat(lsp::MAX_REASON + 1)));
    push("neg-audit-reason-long", "a reason is 1 to 256 bytes", m);
    let mut m = lmap(&a_read);
    lset(l19(&mut m), 2, Value::Text("Not An Id!".into()));
    push("neg-audit-reader-bad", "the reader is a valid identity", m);
    let mut m = lmap(&a_read);
    lset(l19(&mut m), 5, Value::Bytes(vec![0xa0; 31]));
    push("neg-audit-served-short", "a 31-byte served hash", m);
    let mut m = lmap(&put);
    lset(&mut m, 14, Value::Text("acl_denied".into()));
    push("neg-outcome", "a space entry records an accepted event", m);
    let mut m = lmap(&put);
    lset(&mut m, 6, Value::Text(ledger::UNAUTHENTICATED.into()));
    push(
        "neg-actor-unauthenticated",
        "a space entry has an authenticated actor",
        m,
    );
    for (name, note, m) in neg {
        vectors.push(lnegative(&name, &note, m));
    }
    let out = json!({
        "suite": "plasma-core/1", "file": "space/ledger.json", "generator": GENERATOR,
        "ledger_seed": hex(&LEDGER_SEED), "ledger_kid": hex(&LEDGER_KID), "bus_id": LEDGER_BUS,
        "keys": {
            "version": ["space", "mid", "seq", "version", "prev", "op", "blen", "class", "salt_source", "answers", "restores"],
            "leave": ["space", "seq", "version", "rights", "ownerless", "prev"],
            "audit_read": ["space", "reader", "act", "range", "served_hash", "head", "reason", "req_hash", "time"],
            "space_create": ["space", "record", "entry"],
            "role_change": ["role", "added", "removed", "signers", "read_only", "entry"],
        },
        "vectors": vectors,
    });
    write(dir, "space/ledger.json", &out);
}
