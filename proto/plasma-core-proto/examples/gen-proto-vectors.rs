// SPDX-License-Identifier: AGPL-3.0-only

//! Protocol-level vector generator (protocol §14, acceptance A1.3/A1.5). Deterministic from the
//! fixed seeds below; `ci.sh` regenerates and diffs against `spec/vectors/`.
//!
//!     cargo run -p plasma-core-proto --example gen-proto-vectors -- spec/vectors
//!
//! `envelope/basic.json`: three valid envelopes (a sealed `msg`, a `pub`, a `ctl` receipt) with
//! their header bytes, envelope bytes, `msg_id` and `Message`, and one signed negative per §5.1
//! field rule, plus body negatives (§5.2) and an oversize envelope (§5.4).

use ciborium::Value;
use ed25519_dalek::SigningKey;
use plasma_core_crypto::kem::{Default as Kem, HybridKem};
use plasma_core_crypto::{canonical, hash, seal, sign};
use plasma_core_proto::header::{DEADLINE_MAX, ENC_LEN, MAX_ATT, MAX_BODY, Tpc};
use plasma_core_proto::{Enc, EncForm, Header, Kind, Message, Rcp, Typ, msg_id};
use serde_json::json;
use std::path::Path;

const GENERATOR: &str = concat!(
    "plasma-core-proto ",
    env!("CARGO_PKG_VERSION"),
    " examples/gen-proto-vectors"
);
const BUS: &str = "vectors";
/// RFC 8032 §7.1 test 1 (heidi's signing key in these vectors) and test 2 (ivan's).
const SK_HEIDI: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const SK_IVAN: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
/// RFC 8032 §7.1 test 3 (judy).
const SK_JUDY: &str = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";
const KEM_SEED_IVAN: [u8; 32] = [0x5a; 32];
const ESEED: [u8; 64] = [0x7e; 64];
const TS: i64 = 1_800_000_000;

fn hex(b: &[u8]) -> String {
    ::hex::encode(b)
}

fn cose_key_ed25519(pk: &[u8; 32]) -> Vec<u8> {
    canonical::encode(&Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(1.into())),
        (Value::Integer((-1).into()), Value::Integer(6.into())),
        (Value::Integer((-2).into()), Value::Bytes(pk.to_vec())),
    ]))
    .unwrap()
}

/// COSE_Key for an X-Wing public key (§9.2): kty private-use -70010, 1: kty, -1: pub.
fn cose_key_xwing(pk: &[u8]) -> Vec<u8> {
    canonical::encode(&Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer((-70010).into())),
        (Value::Integer((-1).into()), Value::Bytes(pk.to_vec())),
    ]))
    .unwrap()
}

struct Signer {
    sk: SigningKey,
    kid: [u8; 16],
}

impl Signer {
    fn new(hex_sk: &str) -> Signer {
        let sk = SigningKey::from_bytes(&::hex::decode(hex_sk).unwrap().try_into().unwrap());
        let kid = hash::kid(&cose_key_ed25519(&sk.verifying_key().to_bytes()));
        Signer { sk, kid }
    }
    fn envelope(&self, payload: &[u8]) -> Vec<u8> {
        sign::sign1(
            &self.sk,
            &self.kid,
            &sign::content_type("msg"),
            &plasma_core_crypto::domain(BUS, "msg"),
            payload,
        )
        .unwrap()
    }
}

fn positive(
    name: &str,
    note: &str,
    signer: &Signer,
    h: &Header,
    body: Option<&[u8]>,
    extra: serde_json::Value,
) -> serde_json::Value {
    let header = h.encode().unwrap();
    let envelope = signer.envelope(&header);
    let id = msg_id(&envelope);
    let message = Message {
        envelope: envelope.clone(),
        body: body.map(|b| b.to_vec()),
    }
    .encode()
    .unwrap();
    let mut expected = json!({
        "header": hex(&header),
        "envelope": hex(&envelope),
        "msg_id": hex(&id),
        "message": hex(&message),
        "kid": hex(&signer.kid),
        "pk": hex(&signer.sk.verifying_key().to_bytes()),
    });
    if let Some(b) = body {
        expected["body"] = json!(hex(b));
    }
    for (k, v) in extra.as_object().unwrap() {
        expected[k] = v.clone();
    }
    json!({
        "name": name, "source": "generated",
        "inputs": {"bus_id": BUS, "external_aad": hex(&plasma_core_crypto::domain(BUS, "msg"))},
        "expected": expected, "negative": false, "note": note,
    })
}

fn negative(
    name: &str,
    signer: &Signer,
    payload: &[u8],
    body: Option<&[u8]>,
    code: &str,
    field: &str,
) -> serde_json::Value {
    let envelope = signer.envelope(payload);
    let message = Message {
        envelope: envelope.clone(),
        body: body.map(|b| b.to_vec()),
    }
    .encode()
    .unwrap();
    json!({
        "name": name, "source": "generated",
        "inputs": {"bus_id": BUS, "pk": hex(&signer.sk.verifying_key().to_bytes()), "envelope": hex(&envelope), "message": hex(&message)},
        "expected": {"error": code, "field": field},
        "negative": true,
        "note": "validly signed; the header (or body) breaks exactly one §5 rule",
    })
}

fn mutate_value(h: &Header, f: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
    let mut v = h.to_value();
    let Value::Map(m) = &mut v else { unreachable!() };
    f(m);
    canonical::encode(&v).unwrap()
}

/// `request/basic.json`: one valid request per op (§7.1) signed with purpose `req`, and
/// negatives for the argument rules. Requests are signed by heidi's test key.
/// Q2-15: the verdict each case is meant to get, written here from the spec, not computed.
/// `request/bus.json` and `chain/basic.json` record what `validate` and `send::plan` return,
/// so without this a regression in that code would regenerate as the new expected answer.
/// Generation stops if any computed verdict differs, or if a case is missing from the table.
/// `"ok"` is an accepted request; otherwise it is the `error` or `outcome` code.
fn check_intended(file: &str, vectors: &[serde_json::Value], intended: &[(&str, &str)]) {
    let names: Vec<&str> = vectors.iter().map(|v| v["name"].as_str().unwrap()).collect();
    let listed: Vec<&str> = intended.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names, listed,
        "{file}: the intended table must list every case, in order"
    );
    for (v, (name, want)) in vectors.iter().zip(intended) {
        let e = &v["expected"];
        let ok = if e["ok"] == true { "ok" } else { "?" };
        let got = e["error"].as_str().or(e["outcome"].as_str()).unwrap_or(ok);
        assert_eq!(
            got, *want,
            "{file} {name}: the code computed this verdict, the spec intends another"
        );
    }
}

/// §7.4 steps 2-5. A not-yet-valid kid is `unknown_kid`: §15 groups "unknown, or not valid at ts".
const REQUEST_BUS_INTENDED: &[(&str, &str)] = &[
    ("ok-pickup", "ok"),
    ("stale-ts-61", "stale_ts"),
    ("stale-ts-plus-61", "stale_ts"),
    ("ts-edge-60-ok", "ok"),
    ("store-warming", "store_warming"),
    ("wrong-bus-signature", "bad_signature"),
    ("envelope-content-type", "bad_header"),
    ("forged-sender", "forged_sender"),
    ("unknown-kid", "unknown_kid"),
    ("key-retired-at-ts", "key_retired"),
    ("key-retired-after-ts-ok", "ok"),
    ("key-revoked", "key_revoked"),
    ("key-revoked-ts-backdated", "key_revoked"),
    ("key-not-yet-valid", "unknown_kid"),
    ("identity-suspended", "identity_suspended"),
    ("identity-frozen", "identity_frozen"),
    ("identity-revoked", "identity_revoked"),
    ("order-stale-and-unsigned", "bad_signature"),
    ("order-stale-and-suspended", "identity_suspended"),
    ("signature-flipped", "bad_signature"),
];
/// §7.4 step 5 runs only once the caller is authenticated, so exactly the time-window refusals
/// are charged to an authenticated caller.
const REQUEST_BUS_AUTHENTICATED: &[&str] = &["stale-ts-61", "stale-ts-plus-61", "store-warming"];

/// §8.3-§8.5 and §7.1.
const CHAIN_BASIC_INTENDED: &[(&str, &str)] = &[
    ("step1-ivan-opens", "fresh"),
    ("step2-heidi-replies", "fresh"),
    ("step3-ivan-fyi", "fresh"),
    ("step4-heidi-handoff", "fresh"),
    ("exact-retry-step2", "exact_retry"),
    ("step-taken-other-sender", "step_taken"),
    ("step-taken-resigned-same-content", "step_taken"),
    ("fork-bh", "fork"),
    ("fork-rcp", "fork"),
    ("fork-psh", "fork"),
    ("fork-kind", "fork"),
    ("fork-reply_to", "fork"),
    ("fork-seq", "fork"),
    ("fork-class", "fork"),
    ("fork-ref", "fork"),
    ("fork-bct", "fork"),
    ("fork-rcpt", "fork"),
    ("fork-att", "fork"),
    ("bad-step-skips-3", "bad_step"),
    ("bad-prev", "bad_prev"),
    ("seq-gap", "seq_gap"),
    ("not-party", "not_party"),
    ("not-party-probes-taken-step", "not_party"),
    ("caller-mismatch", "caller_mismatch"),
    ("envelope-stale-ts", "stale_ts"),
    ("exact-retry-of-a-stale-envelope", "exact_retry"),
    ("body-mismatch", "body_mismatch"),
];

fn request_vectors(dir: &Path, heidi: &Signer, message: &Message) {
    use plasma_core_proto::request::{Args, Channel, Op, Request, Status, SubMode};
    let dom = plasma_core_crypto::domain(BUS, "req");
    let ct = sign::content_type("req");
    let base = |args: Args| Request {
        snd: "heidi".into(),
        nonce: [0x88; 16],
        ts: TS + 10,
        args,
        att: None,
    };
    let positives: Vec<(&str, Request, &str)> = vec![
        (
            "send",
            base(Args::Send {
                message: message.clone(),
            }),
            "args is the Message map of msg-sealed-request",
        ),
        (
            "pickup",
            base(Args::Pickup {
                channel: Channel::Inbox,
                max: 4,
                wait_ms: 20_000,
            }),
            "long poll on the caller's inbox",
        ),
        (
            "ack",
            base(Args::Ack {
                channel: Channel::Inbox,
                msg_id: [0x99; 32],
                delivery: 1,
            }),
            "ack names the channel (§8.5)",
        ),
        (
            "nack",
            base(Args::Nack {
                channel: Channel::Sub([0x12; 16]),
                msg_id: [0x99; 32],
                delivery: 2,
                reason: "busy".into(),
            }),
            "nack on a subscription copy",
        ),
        (
            "txn_state",
            base(Args::TxnState { txn: [0x11; 16] }),
            "parties only (§7.1)",
        ),
        (
            "subscribe",
            base(Args::Subscribe {
                pattern: "release.#".into(),
                mode: SubMode::Fanout,
            }),
            "",
        ),
        ("unsubscribe", base(Args::Unsubscribe { sub_id: [0x12; 16] }), ""),
        (
            "checkin",
            base(Args::Checkin {
                status: Status::Working,
                task_class: "qa_gate".into(),
            }),
            "task_class is a token, never free text (§11)",
        ),
        ("inbox_summary", base(Args::InboxSummary), "empty args map"),
        (
            "registry_get",
            base(Args::RegistryGet { subject: "ivan".into() }),
            "returns signed entries and proofs (§7.1)",
        ),
        (
            "verify",
            base(Args::Verify {
                envelope: message.envelope.clone(),
            }),
            "",
        ),
        (
            "enrol",
            base(Args::Enrol {
                entry: vec![0xd8, 0x62, 0x84],
            }),
            "entry bytes are opaque here; the COSE_Sign codec is M2",
        ),
        (
            "admin",
            base(Args::Admin {
                entry: vec![0xd8, 0x62, 0x84],
            }),
            "",
        ),
        (
            "ledger_get",
            base(Args::LedgerGet { from: 0, to: 256 }),
            "auditors only (§10.3); a full page of 256",
        ),
        (
            "checkpoint_put",
            base(Args::CheckpointPut {
                note:
                    "plasma-core/testbus/ledger\n1\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n\n\u{2014} ck AAAAAAAA\n"
                        .into(),
            }),
            "the note itself is verified by the bus (§10.3); here only the argument rule",
        ),
        ("audit_key_info", base(Args::AuditKeyInfo), "empty args map (§6.4)"),
        (
            "hold",
            base(Args::Hold {
                channel: Channel::Inbox,
                msg_id: [0x99; 32],
                delivery: 5,
            }),
            "hold keeps a journaled entry: same args as ack (§8.5, F4)",
        ),
    ];
    // The two service ops (call, options) have their own set, `call/request.json` (F-169).
    assert_eq!(
        positives.len(),
        Op::ALL
            .iter()
            .filter(|o| !o.is_svc()
                && !o.is_switch()
                && !o.is_status()
                && !o.is_pair()
                && !o.is_audit_store()
                && !o.is_topic())
            .count()
    );
    let mut vectors = Vec::new();
    for (name, r, note) in &positives {
        let payload = r.encode().unwrap();
        let signed = sign::sign1(&heidi.sk, &heidi.kid, &ct, &dom, &payload).unwrap();
        vectors.push(json!({
            "name": format!("req-{name}"), "source": "generated",
            "inputs": {"bus_id": BUS, "external_aad": hex(&dom)},
            "expected": {"op": name, "payload": hex(&payload), "request": hex(&signed), "pk": hex(&heidi.sk.verifying_key().to_bytes()), "kid": hex(&heidi.kid), "content_type": ct},
            "negative": false, "note": note,
        }));
    }
    // Negatives: mutate the CBOR of a valid payload; each names the argument it breaks.
    let set_arg = |r: &Request, k: i128, v: Value| -> Vec<u8> {
        let Value::Map(mut m) = r.to_value().unwrap() else {
            unreachable!()
        };
        if let Value::Map(am) = &mut m[5].1 {
            am.retain(|(kk, _)| *kk != Value::Integer(k.try_into().unwrap()));
            am.push((Value::Integer(k.try_into().unwrap()), v));
        }
        canonical::encode(&Value::Map(m)).unwrap()
    };
    let del_arg = |r: &Request, k: i128| -> Vec<u8> {
        let Value::Map(mut m) = r.to_value().unwrap() else {
            unreachable!()
        };
        if let Value::Map(am) = &mut m[5].1 {
            am.retain(|(kk, _)| *kk != Value::Integer(k.try_into().unwrap()));
        }
        canonical::encode(&Value::Map(m)).unwrap()
    };
    let set_top = |r: &Request, k: i128, v: Value| -> Vec<u8> {
        let Value::Map(mut m) = r.to_value().unwrap() else {
            unreachable!()
        };
        m.retain(|(kk, _)| *kk != Value::Integer(k.try_into().unwrap()));
        m.push((Value::Integer(k.try_into().unwrap()), v));
        canonical::encode(&Value::Map(m)).unwrap()
    };
    let i = |n: i128| Value::Integer(n.try_into().unwrap());
    let pickup = &positives[1].1;
    let ack = &positives[2].1;
    let hold = &positives.iter().find(|p| p.0 == "hold").unwrap().1;
    let sub = &positives[5].1;
    let chk = &positives[7].1;
    let txs = &positives[4].1;
    let lg = &positives[13].1;
    let cpp = &positives[14].1;
    let negatives: Vec<(&str, Vec<u8>, &str)> = vec![
        ("op-unknown", set_top(pickup, 2, Value::Text("fetch".into())), "op"),
        ("v-2", set_top(pickup, 1, i(2)), "v"),
        ("snd-bad-id", set_top(pickup, 3, Value::Text("Red".into())), "snd"),
        ("nonce-15-bytes", set_top(pickup, 4, Value::Bytes(vec![1; 15])), "nonce"),
        ("ts-negative", set_top(pickup, 5, i(-5)), "ts"),
        ("att-empty", set_top(pickup, 7, Value::Bytes(vec![])), "att"),
        ("unknown-top-key-8", set_top(pickup, 8, i(1)), "request: unknown key"),
        ("pickup-max-17", set_arg(pickup, 2, i(17)), "pickup.max"),
        ("pickup-max-0", set_arg(pickup, 2, i(0)), "pickup.max"),
        ("pickup-wait-30001", set_arg(pickup, 3, i(30_001)), "pickup.wait_ms"),
        (
            "pickup-channel-with-id",
            set_arg(pickup, 1, Value::Text("inbox:heidi".into())),
            "pickup.channel",
        ),
        (
            "pickup-channel-sub-short",
            set_arg(pickup, 1, Value::Text("sub:abcd".into())),
            "pickup.channel",
        ),
        ("pickup-extra-arg", set_arg(pickup, 4, i(1)), "pickup.args"),
        ("pickup-without-wait_ms", del_arg(pickup, 3), "pickup.args"),
        ("ack-delivery-0", set_arg(ack, 3, i(0)), "ack.delivery"),
        ("hold-delivery-0", set_arg(hold, 3, i(0)), "hold.delivery"),
        ("hold-extra-arg", set_arg(hold, 4, i(1)), "hold.args"),
        (
            "ack-msg_id-31-bytes",
            set_arg(ack, 2, Value::Bytes(vec![9; 31])),
            "ack.msg_id",
        ),
        (
            "subscribe-bad-pattern",
            set_arg(sub, 1, Value::Text("a.**".into())),
            "subscribe.pattern",
        ),
        (
            "subscribe-bad-mode",
            set_arg(sub, 2, Value::Text("multicast".into())),
            "subscribe.mode",
        ),
        (
            "checkin-free-text-class",
            set_arg(chk, 2, Value::Text("Fixing the TV".into())),
            "checkin.task_class",
        ),
        (
            "checkin-bad-status",
            set_arg(chk, 1, Value::Text("busy".into())),
            "checkin.status",
        ),
        (
            "txn_state-txn-15-bytes",
            set_arg(txs, 1, Value::Bytes(vec![3; 15])),
            "txn_state.txn",
        ),
        ("ledger_get-empty-range", set_arg(lg, 2, i(0)), "ledger_get.range"),
        ("ledger_get-page-257", set_arg(lg, 2, i(257)), "ledger_get.range"),
        (
            "checkpoint_put-empty-note",
            set_arg(cpp, 1, Value::Text(String::new())),
            "checkpoint_put.note",
        ),
    ];
    for (name, payload, field) in negatives {
        let signed = sign::sign1(&heidi.sk, &heidi.kid, &ct, &dom, &payload).unwrap();
        vectors.push(json!({
            "name": format!("req-{name}"), "source": "generated",
            "inputs": {"bus_id": BUS, "external_aad": hex(&dom), "pk": hex(&heidi.sk.verifying_key().to_bytes()), "request": hex(&signed)},
            "expected": {"error": "bad_header", "field": field},
            "negative": true, "note": "validly signed; the payload breaks exactly one §7.1 rule",
        }));
    }
    let out =
        json!({"suite": "plasma-core/1", "file": "request/basic.json", "generator": GENERATOR, "vectors": vectors});
    let p = dir.join("request/basic.json");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = serde_json::to_string_pretty(&out).unwrap();
    s.push('\n');
    std::fs::write(&p, s).unwrap();
    eprintln!("wrote {}", p.display());
}

/// `hpke/generated.json`: single-shot suite-1 seals from fixed seeds with the protocol's `info`
/// and slot `aad` builders (§6.2), so pyverify reproduces the whole path from seeds to
/// ciphertext, not only the raw HPKE of the official A.5 vector.
fn hpke_generated(dir: &Path) {
    let mut vectors = Vec::new();
    // (name, txn, step, seq, snd, rcp, plaintext length)
    type Case<'a> = (&'a str, [u8; 16], u64, u64, &'a str, &'a str, usize);
    let cases: [Case; 6] = [
        ("step1-empty-body", [0x01; 16], 1, 1, "heidi", "inbox:ivan", 0),
        ("step2-short", [0x02; 16], 2, 1, "heidi", "inbox:ivan", 13),
        ("step7-seq3", [0x03; 16], 7, 3, "judy", "inbox:heidi", 100),
        (
            "long-ids",
            [0x04; 16],
            3,
            2,
            "a-very-long-identity-name-with-63-chars-exactly-abcdefghijklmnop",
            "inbox:b",
            1000,
        ),
        ("max-step", [0x05; 16], u64::MAX, u64::MAX, "x", "inbox:y", 7),
        ("body-4k", [0x06; 16], 2, 2, "ivan", "inbox:heidi", 4096),
    ];
    for (i, (name, txn, step, seq, snd, rcp, len)) in cases.iter().enumerate() {
        let kem_seed = [0x10 + i as u8; 32];
        let eseed = [0x20 + i as u8; 64];
        let rkid = [0x30 + i as u8; 16];
        let (_dk, ek) = Kem::keygen_derand(&kem_seed);
        let pt: Vec<u8> = (0..*len).map(|j| (j % 251) as u8).collect();
        let info = seal::info(BUS, snd, rcp, &rkid);
        let aad = seal::slot_aad(txn, *step, *seq, snd, rcp).unwrap();
        let (enc, ct) = seal::seal::<Kem>(&ek, &info, &aad, &pt, &eseed).unwrap();
        vectors.push(json!({
            "name": name, "source": "generated",
            "inputs": {"bus_id": BUS, "kem_seed": hex(&kem_seed), "eseed": hex(&eseed), "rkid": hex(&rkid), "txn": hex(txn), "step": step.to_string(), "seq": seq.to_string(), "snd": snd, "rcp": rcp, "pt": hex(&pt)},
            "expected": {"kem_pk": hex(&ek), "info": hex(&info), "aad": hex(&aad), "enc": hex(&enc), "ct": hex(&ct)},
            "negative": false,
            "note": "HPKE base mode, suite 1 (X-Wing 0x647a, HKDF-SHA256, ChaCha20-Poly1305); eseed is the 64-byte X-Wing encapsulation randomness; step/seq are decimal strings because they may exceed 2^53"
        }));
    }
    let out =
        json!({"suite": "plasma-core/1", "file": "hpke/generated.json", "generator": GENERATOR, "vectors": vectors});
    let p = dir.join("hpke/generated.json");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = serde_json::to_string_pretty(&out).unwrap();
    s.push('\n');
    std::fs::write(&p, s).unwrap();
    eprintln!("wrote {}", p.display());
}

/// `request/bus.json`: §7.4 steps 2–5 as a pure function over a stub registry view carried in
/// the file. Two identities: heidi (active, key valid) and ivan (keys in various states).
fn bus_validate_vectors(dir: &Path, heidi: &Signer, ivan: &Signer) {
    use plasma_core_proto::request::{Args, Channel, Request};
    use plasma_core_proto::validate::{IdentityStatus, KeyInfo, KeyKind, StaticView, authenticate, time_window};
    let dom = plasma_core_crypto::domain(BUS, "req");
    let ct = sign::content_type("req");
    let now: i64 = TS + 10;
    let epoch: i64 = TS - 3600;
    let key = |s: &Signer, owner: &str, valid_from: i64, retired_at: Option<i64>, revoked_at: Option<i64>| {
        (
            s.kid,
            KeyInfo {
                owner: owner.into(),
                kind: KeyKind::Sig,
                alg: -8,
                pk: s.sk.verifying_key().to_bytes(),
                valid_from,
                retired_at,
                revoked_at,
            },
        )
    };
    let view_json = |v: &StaticView| {
        json!({
            "keys": v.keys.iter().map(|(k, i)| json!({"kid": hex(k), "owner": i.owner, "alg": i.alg, "pk": hex(&i.pk),
                "valid_from": i.valid_from, "retired_at": i.retired_at, "revoked_at": i.revoked_at})).collect::<Vec<_>>(),
            "identities": v.identities.iter().map(|(i, s)| json!({"id": i, "status": format!("{s:?}").to_lowercase()})).collect::<Vec<_>>(),
        })
    };
    let base_view = StaticView {
        keys: vec![key(heidi, "heidi", 0, None, None), key(ivan, "ivan", 0, None, None)],
        identities: vec![
            ("heidi".into(), IdentityStatus::Active),
            ("ivan".into(), IdentityStatus::Active),
        ],
    };
    let req = |snd: &str, ts: i64| Request {
        snd: snd.into(),
        nonce: [0x55; 16],
        ts,
        args: Args::Pickup {
            channel: Channel::Inbox,
            max: 1,
            wait_ms: 0,
        },
        att: None,
    };
    let signed = |s: &Signer, r: &Request, ct: &str, dom: &[u8]| {
        sign::sign1(&s.sk, &s.kid, ct, dom, &r.encode().unwrap()).unwrap()
    };
    let mut vectors = Vec::new();
    // (name, signed request, view, now, store_epoch, note)
    type Case<'a> = (&'a str, Vec<u8>, StaticView, i64, i64, &'a str);
    let mut cases: Vec<Case> = vec![
        (
            "ok-pickup",
            signed(heidi, &req("heidi", now), &ct, &dom),
            base_view.clone(),
            now,
            epoch,
            "a valid request from an active identity",
        ),
        (
            "stale-ts-61",
            signed(heidi, &req("heidi", now - 61), &ct, &dom),
            base_view.clone(),
            now,
            epoch,
            "ts 61 s behind the bus: stale_ts, charged to the authenticated caller",
        ),
        (
            "stale-ts-plus-61",
            signed(heidi, &req("heidi", now + 61), &ct, &dom),
            base_view.clone(),
            now,
            epoch,
            "ts 61 s ahead",
        ),
        (
            "ts-edge-60-ok",
            signed(heidi, &req("heidi", now - 60), &ct, &dom),
            base_view.clone(),
            now,
            epoch,
            "exactly 60 s behind is still inside the window",
        ),
        (
            "store-warming",
            signed(heidi, &req("heidi", now), &ct, &dom),
            base_view.clone(),
            now,
            now - 30,
            "nonce set reinitialised 30 s ago: ts < epoch + 60",
        ),
        (
            "wrong-bus-signature",
            signed(
                heidi,
                &req("heidi", now),
                &ct,
                &plasma_core_crypto::domain("other-bus", "req"),
            ),
            base_view.clone(),
            now,
            epoch,
            "signed for another bus",
        ),
        (
            "envelope-content-type",
            signed(heidi, &req("heidi", now), &sign::content_type("msg"), &dom),
            base_view.clone(),
            now,
            epoch,
            "a request with the envelope content type",
        ),
        (
            "forged-sender",
            signed(heidi, &req("ivan", now), &ct, &dom),
            base_view.clone(),
            now,
            epoch,
            "heidi's key, snd = ivan: forged_sender, a security entry, unauthenticated",
        ),
        (
            "unknown-kid",
            signed(heidi, &req("heidi", now), &ct, &dom),
            StaticView {
                keys: vec![key(ivan, "ivan", 0, None, None)],
                identities: base_view.identities.clone(),
            },
            now,
            epoch,
            "the kid is not in the view",
        ),
        (
            "key-retired-at-ts",
            signed(heidi, &req("heidi", now), &ct, &dom),
            StaticView {
                keys: vec![key(heidi, "heidi", 0, Some(now - 1), None)],
                identities: base_view.identities.clone(),
            },
            now,
            epoch,
            "retired one second before ts",
        ),
        (
            "key-retired-after-ts-ok",
            signed(heidi, &req("heidi", now), &ct, &dom),
            StaticView {
                keys: vec![key(heidi, "heidi", 0, Some(now + 1), None)],
                identities: base_view.identities.clone(),
            },
            now,
            epoch,
            "retirement after ts: still valid at ts (the bus side; receivers add the proof rule)",
        ),
        (
            "key-revoked",
            signed(heidi, &req("heidi", now), &ct, &dom),
            StaticView {
                keys: vec![key(heidi, "heidi", 0, None, Some(now - 100))],
                identities: base_view.identities.clone(),
            },
            now,
            epoch,
            "revoked before ts",
        ),
        (
            "key-revoked-ts-backdated",
            signed(ivan, &req("ivan", now - 30), &ct, &dom),
            StaticView {
                keys: vec![key(ivan, "ivan", 0, None, Some(now - 10))],
                identities: base_view.identities.clone(),
            },
            now,
            epoch,
            "revoked after the request ts but before the bus handles it: refused, the caller chooses ts (A-119 F1)",
        ),
        (
            "key-not-yet-valid",
            signed(heidi, &req("heidi", now), &ct, &dom),
            StaticView {
                keys: vec![key(heidi, "heidi", now + 5, None, None)],
                identities: base_view.identities.clone(),
            },
            now,
            epoch,
            "valid_from after ts",
        ),
        (
            "identity-suspended",
            signed(heidi, &req("heidi", now), &ct, &dom),
            StaticView {
                keys: base_view.keys.clone(),
                identities: vec![("heidi".into(), IdentityStatus::Suspended)],
            },
            now,
            epoch,
            "",
        ),
        (
            "identity-frozen",
            signed(heidi, &req("heidi", now), &ct, &dom),
            StaticView {
                keys: base_view.keys.clone(),
                identities: vec![("heidi".into(), IdentityStatus::Frozen)],
            },
            now,
            epoch,
            "after a fork (§8.6)",
        ),
        (
            "identity-revoked",
            signed(heidi, &req("heidi", now), &ct, &dom),
            StaticView {
                keys: base_view.keys.clone(),
                identities: vec![("heidi".into(), IdentityStatus::Revoked)],
            },
            now,
            epoch,
            "",
        ),
        (
            "order-stale-and-unsigned",
            signed(
                heidi,
                &req("heidi", now - 500),
                &ct,
                &plasma_core_crypto::domain("other-bus", "req"),
            ),
            base_view.clone(),
            now,
            epoch,
            "both stale and badly signed: the signature (step 4) is judged before the window (step 5), so bad_signature, unauthenticated",
        ),
        (
            "order-stale-and-suspended",
            signed(heidi, &req("heidi", now - 500), &ct, &dom),
            StaticView {
                keys: base_view.keys.clone(),
                identities: vec![("heidi".into(), IdentityStatus::Suspended)],
            },
            now,
            epoch,
            "status (step 3) before the window (step 5)",
        ),
    ];
    // a flipped signature byte
    let mut flipped = signed(heidi, &req("heidi", now), &ct, &dom);
    let n = flipped.len();
    flipped[n - 1] ^= 1;
    cases.push((
        "signature-flipped",
        flipped,
        base_view.clone(),
        now,
        epoch,
        "last signature byte changed",
    ));
    for (name, bytes, view, now, epoch, note) in cases {
        let expected = match authenticate(&bytes, &view, BUS) {
            Err(r) => {
                json!({"error": r.code, "authenticated": r.authenticated, "claimed": r.claimed, "security": r.security})
            }
            Ok(auth) => match time_window(&auth, now, epoch) {
                Err(r) => {
                    json!({"error": r.code, "authenticated": r.authenticated, "claimed": r.claimed, "security": r.security})
                }
                Ok(()) => {
                    json!({"ok": true, "caller": auth.caller, "op": auth.request.op().as_str(), "request_hash": hex(&auth.request_hash)})
                }
            },
        };
        let negative = expected.get("error").is_some();
        vectors.push(json!({
            "name": name, "source": "generated",
            "inputs": {"bus_id": BUS, "request": hex(&bytes), "now": now, "store_epoch": epoch, "view": view_json(&view)},
            "expected": expected, "negative": negative, "note": note,
        }));
    }
    check_intended("request/bus.json", &vectors, REQUEST_BUS_INTENDED);
    for v in &vectors {
        let name = v["name"].as_str().unwrap();
        let auth = v["expected"]["authenticated"] == true;
        assert_eq!(
            auth,
            REQUEST_BUS_AUTHENTICATED.contains(&name),
            "request/bus.json {name}: authenticated"
        );
    }
    let out = json!({"suite": "plasma-core/1", "file": "request/bus.json", "generator": GENERATOR, "vectors": vectors});
    let p = dir.join("request/bus.json");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = serde_json::to_string_pretty(&out).unwrap();
    s.push('\n');
    std::fs::write(&p, s).unwrap();
    eprintln!("wrote {}", p.display());
}

/// `chain/basic.json` (A2.2, §8): a 4-step, 2-party transaction of signed-only `ctl` envelopes
/// accepted in order, then every chain verdict from the state after step 2: exact retry,
/// step_taken (another sender; the same sender re-signing), one fork per differing header
/// field, bad_step, bad_prev, seq_gap, not_party, caller_mismatch, stale envelope ts,
/// body_mismatch. Each vector carries the chain state and the view it is judged against.
fn chain_vectors(dir: &Path, heidi: &Signer, ivan: &Signer, judy: &Signer) {
    use plasma_core_proto::request::{Args, Request};
    use plasma_core_proto::send::{ChainState, Classification, Existing, plan};
    use plasma_core_proto::validate::{IdentityStatus, KeyInfo, KeyKind, StaticView, authenticate};
    let now: i64 = TS + 20;
    let req_dom = plasma_core_crypto::domain(BUS, "req");
    let req_ct = sign::content_type("req");
    let key = |s: &Signer, owner: &str| {
        (
            s.kid,
            KeyInfo {
                owner: owner.into(),
                kind: KeyKind::Sig,
                alg: -8,
                pk: s.sk.verifying_key().to_bytes(),
                valid_from: 0,
                retired_at: None,
                revoked_at: None,
            },
        )
    };
    let view = StaticView {
        keys: vec![key(heidi, "heidi"), key(ivan, "ivan"), key(judy, "judy")],
        identities: vec![
            ("heidi".into(), IdentityStatus::Active),
            ("ivan".into(), IdentityStatus::Active),
            ("judy".into(), IdentityStatus::Active),
        ],
    };
    let view_json = json!({
        "keys": view.keys.iter().map(|(k, i)| json!({"kid": hex(k), "owner": i.owner, "alg": i.alg, "pk": hex(&i.pk),
            "valid_from": i.valid_from, "retired_at": i.retired_at, "revoked_at": i.revoked_at})).collect::<Vec<_>>(),
        "identities": view.identities.iter().map(|(i, s)| json!({"id": i, "status": format!("{s:?}").to_lowercase()})).collect::<Vec<_>>(),
    });
    let txn = [0xc4u8; 16];
    let body_of = |s: &str| canonical::encode(&Value::Text(s.into())).unwrap();
    let hdr = |snd: &str,
               rcp: &str,
               step: u64,
               seq: u64,
               nonce: u8,
               kind: Kind,
               psh: Option<[u8; 32]>,
               body: &[u8],
               reply_to: Option<[u8; 32]>,
               deadline: Option<i64>| Header {
        typ: Typ::Ctl,
        snd: snd.into(),
        rcp: Rcp::Inbox(rcp.into()),
        txn,
        step,
        seq,
        nonce: [nonce; 16],
        ts: now,
        kind,
        class: None,
        bh: hash::sha256(body),
        blen: body.len() as u64,
        psh,
        enc: None,
        bct: Some("text/plain".into()),
        refs: vec![],
        deadline,
        reply_to,
        att: None,
        rcpt: false,
        tpc: None,
    };
    // a signed send request from `signer` carrying `message`
    let send_req = |signer: &Signer, message: &Message, nonce: u8| -> Vec<u8> {
        let r = Request {
            snd: if signer.kid == heidi.kid {
                "heidi".into()
            } else if signer.kid == ivan.kid {
                "ivan".into()
            } else {
                "judy".into()
            },
            nonce: [nonce; 16],
            ts: now,
            args: Args::Send {
                message: message.clone(),
            },
            att: None,
        };
        sign::sign1(&signer.sk, &signer.kid, &req_ct, &req_dom, &r.encode().unwrap()).unwrap()
    };
    let envelope_of = |signer: &Signer, h: &Header| -> Vec<u8> { signer.envelope(&h.encode().unwrap()) };
    let message_of = |env: &[u8], body: &[u8]| Message {
        envelope: env.to_vec(),
        body: Some(body.to_vec()),
    };
    let chain_json = |c: &ChainState| {
        json!({
            "last_step": c.last_step, "last_step_hash": c.last_step_hash.map(|h| hex(&h)), "last_seq_of_sender": c.last_seq_of_sender,
            "parties": c.parties,
            "existing": c.existing.as_ref().map(|e| json!({"sender": e.sender, "msg_id": hex(&e.msg_id), "envelope": hex(&e.envelope)})),
        })
    };
    let mut vectors = Vec::new();
    let mut push = |name: &str, request: &[u8], chain: &ChainState, note: &str| -> Option<[u8; 32]> {
        let auth = authenticate(request, &view, BUS).expect("request authenticates");
        let (expected, accepted) = match plan(&auth, &view, BUS, now, chain) {
            Err(r) => (json!({"error": r.code, "security": r.security}), None),
            Ok(p) => {
                let e = match &p.classification {
                    Classification::Fresh => json!({"outcome": "fresh", "msg_id": hex(&p.msg_id)}),
                    Classification::ExactRetry => json!({"outcome": "exact_retry", "msg_id": hex(&p.msg_id)}),
                    Classification::StepTaken { resign } => {
                        json!({"outcome": "step_taken", "resign": resign, "msg_id": hex(&p.msg_id)})
                    }
                    Classification::Fork { other } => {
                        json!({"outcome": "fork", "other": hex(other), "msg_id": hex(&p.msg_id)})
                    }
                };
                let acc = if p.classification == Classification::Fresh {
                    Some(p.msg_id)
                } else {
                    None
                };
                (e, acc)
            }
        };
        let negative = expected.get("error").is_some();
        vectors.push(json!({
            "name": name, "source": "generated",
            "inputs": {"bus_id": BUS, "now": now, "request": hex(request), "chain": chain_json(chain), "view": view_json},
            "expected": expected, "negative": negative, "note": note,
        }));
        accepted
    };
    // the happy path: 4 steps
    let b1 = body_of("please verify fix 3");
    let h1 = hdr(
        "ivan",
        "heidi",
        1,
        1,
        0xa1,
        Kind::Request,
        None,
        &b1,
        None,
        Some(now + 3600),
    );
    let e1 = envelope_of(ivan, &h1);
    let m1 = message_of(&e1, &b1);
    let mut chain = ChainState::default();
    let id1 = push(
        "step1-ivan-opens",
        &send_req(ivan, &m1, 0xb1),
        &chain,
        "step 1 opens the transaction; anyone may; psh null",
    )
    .unwrap();
    chain = ChainState {
        last_step: 1,
        last_step_hash: Some(id1),
        last_seq_of_sender: 0,
        parties: vec!["ivan".into(), "heidi".into()],
        existing: None,
    };
    let b2 = body_of("verified: live on upstairs");
    let h2 = hdr(
        "heidi",
        "ivan",
        2,
        1,
        0xa2,
        Kind::Reply,
        Some(id1),
        &b2,
        Some(id1),
        None,
    );
    let e2 = envelope_of(heidi, &h2);
    let m2 = message_of(&e2, &b2);
    let r2 = send_req(heidi, &m2, 0xb2);
    let id2 = push("step2-heidi-replies", &r2, &chain, "heidi's seq 1; psh = step 1's id").unwrap();
    let after2 = ChainState {
        last_step: 2,
        last_step_hash: Some(id2),
        last_seq_of_sender: 1,
        parties: vec!["ivan".into(), "heidi".into()],
        existing: None,
    };
    let b3 = body_of("thanks, closing");
    let h3 = hdr("ivan", "heidi", 3, 2, 0xa3, Kind::Fyi, Some(id2), &b3, None, None);
    let e3 = envelope_of(ivan, &h3);
    let m3 = message_of(&e3, &b3);
    let id3 = push("step3-ivan-fyi", &send_req(ivan, &m3, 0xb3), &after2, "ivan's seq 2").unwrap();
    let chain3 = ChainState {
        last_step: 3,
        last_step_hash: Some(id3),
        last_seq_of_sender: 1,
        parties: vec!["ivan".into(), "heidi".into()],
        existing: None,
    };
    let b4 = body_of("handing the follow-up to judy");
    let h4 = hdr("heidi", "judy", 4, 2, 0xa4, Kind::Handoff, Some(id3), &b4, None, None);
    let e4 = envelope_of(heidi, &h4);
    let m4 = message_of(&e4, &b4);
    let _id4 = push(
        "step4-heidi-handoff",
        &send_req(heidi, &m4, 0xb4),
        &chain3,
        "a handoff to a third identity makes it a party",
    )
    .unwrap();
    // verdicts from the state after step 2, for heidi (last_seq_of_sender 1) and ivan (1)
    let after2_ivan = ChainState {
        last_seq_of_sender: 1,
        ..after2.clone()
    };
    let taken2 = ChainState {
        last_step: 2,
        last_step_hash: Some(id2),
        last_seq_of_sender: 1,
        parties: after2.parties.clone(),
        existing: Some(Existing {
            sender: "heidi".into(),
            msg_id: id2,
            envelope: e2.clone(),
        }),
    };
    // the retry is judged against the state where step 2 is taken by itself: last_step 2
    let retry_state = ChainState {
        existing: taken2.existing.clone(),
        last_step: 1,
        last_step_hash: Some(id1),
        last_seq_of_sender: 0,
        parties: after2.parties.clone(),
    };
    push(
        "exact-retry-step2",
        &r2,
        &retry_state,
        "identical bytes resent: exact_retry, nothing written (§8.4)",
    );
    let h2_other = hdr("ivan", "heidi", 2, 2, 0xa5, Kind::Fyi, Some(id1), &b3, None, None);
    let m2_other = message_of(&envelope_of(ivan, &h2_other), &b3);
    push(
        "step-taken-other-sender",
        &send_req(ivan, &m2_other, 0xb5),
        &ChainState {
            last_seq_of_sender: 1,
            ..retry_state.clone()
        },
        "ivan races for step 2 after heidi took it: step_taken, resign false",
    );
    let mut h2_resign = h2.clone();
    h2_resign.nonce = [0xa6; 16];
    h2_resign.ts = now + 1;
    let m2_resign = message_of(&envelope_of(heidi, &h2_resign), &b2);
    push(
        "step-taken-resigned-same-content",
        &send_req(heidi, &m2_resign, 0xb6),
        &retry_state,
        "same statement, new nonce/ts: step_taken with resign (a signer defect, §8.7), not a fork",
    );
    // forks: one per differing field
    let forks: Vec<(&str, Header, Vec<u8>)> = vec![
        (
            "fork-bh",
            hdr(
                "heidi",
                "ivan",
                2,
                1,
                0xa7,
                Kind::Reply,
                Some(id1),
                &body_of("NOT verified"),
                Some(id1),
                None,
            ),
            body_of("NOT verified"),
        ),
        (
            "fork-rcp",
            hdr(
                "heidi",
                "judy",
                2,
                1,
                0xa7,
                Kind::Reply,
                Some(id1),
                &b2,
                Some(id1),
                None,
            ),
            b2.clone(),
        ),
        (
            "fork-psh",
            hdr(
                "heidi",
                "ivan",
                2,
                1,
                0xa7,
                Kind::Reply,
                Some([0x11; 32]),
                &b2,
                Some(id1),
                None,
            ),
            b2.clone(),
        ),
        (
            "fork-kind",
            hdr("heidi", "ivan", 2, 1, 0xa7, Kind::Fyi, Some(id1), &b2, None, None),
            b2.clone(),
        ),
        (
            "fork-reply_to",
            hdr(
                "heidi",
                "ivan",
                2,
                1,
                0xa7,
                Kind::Reply,
                Some(id1),
                &b2,
                Some([0x22; 32]),
                None,
            ),
            b2.clone(),
        ),
        (
            "fork-seq",
            hdr(
                "heidi",
                "ivan",
                2,
                2,
                0xa7,
                Kind::Reply,
                Some(id1),
                &b2,
                Some(id1),
                None,
            ),
            b2.clone(),
        ),
        (
            "fork-class",
            {
                let mut h = hdr(
                    "heidi",
                    "ivan",
                    2,
                    1,
                    0xa7,
                    Kind::Reply,
                    Some(id1),
                    &b2,
                    Some(id1),
                    None,
                );
                h.class = Some("sensitive".into());
                h
            },
            b2.clone(),
        ),
        (
            "fork-ref",
            {
                let mut h = hdr(
                    "heidi",
                    "ivan",
                    2,
                    1,
                    0xa7,
                    Kind::Reply,
                    Some(id1),
                    &b2,
                    Some(id1),
                    None,
                );
                h.refs = vec![("ask".into(), "A-072".into())];
                h
            },
            b2.clone(),
        ),
        (
            "fork-bct",
            {
                let mut h = hdr(
                    "heidi",
                    "ivan",
                    2,
                    1,
                    0xa7,
                    Kind::Reply,
                    Some(id1),
                    &b2,
                    Some(id1),
                    None,
                );
                h.bct = Some("application/json".into());
                h
            },
            b2.clone(),
        ),
        (
            "fork-rcpt",
            {
                let mut h = hdr(
                    "heidi",
                    "ivan",
                    2,
                    1,
                    0xa7,
                    Kind::Reply,
                    Some(id1),
                    &b2,
                    Some(id1),
                    None,
                );
                h.rcpt = true;
                h
            },
            b2.clone(),
        ),
        (
            // Q2-22: att is a header field like any other, so a refresh that carries a new
            // attestation token is a second statement, not a re-sign (§8.4)
            "fork-att",
            {
                let mut h = hdr(
                    "heidi",
                    "ivan",
                    2,
                    1,
                    0xa7,
                    Kind::Reply,
                    Some(id1),
                    &b2,
                    Some(id1),
                    None,
                );
                h.att = Some(vec![0x61; 32]);
                h
            },
            b2.clone(),
        ),
    ];
    for (name, h, body) in forks {
        let m = message_of(&envelope_of(heidi, &h), &body);
        push(
            name,
            &send_req(heidi, &m, 0xb7),
            &retry_state,
            "same sender, same (txn, step), a different statement: fork, security, freeze (§8.6)",
        );
    }
    // chain negatives from the state after step 2 (nothing recorded at step 3)
    let h_skip = hdr("ivan", "heidi", 4, 2, 0xa8, Kind::Fyi, Some(id2), &b3, None, None);
    push(
        "bad-step-skips-3",
        &send_req(ivan, &message_of(&envelope_of(ivan, &h_skip), &b3), 0xb8),
        &after2_ivan,
        "step 4 when the head is 2",
    );
    let h_prev = hdr("ivan", "heidi", 3, 2, 0xa9, Kind::Fyi, Some(id1), &b3, None, None);
    push(
        "bad-prev",
        &send_req(ivan, &message_of(&envelope_of(ivan, &h_prev), &b3), 0xb9),
        &after2_ivan,
        "psh names step 1 instead of step 2",
    );
    let h_gap = hdr("ivan", "heidi", 3, 3, 0xaa, Kind::Fyi, Some(id2), &b3, None, None);
    push(
        "seq-gap",
        &send_req(ivan, &message_of(&envelope_of(ivan, &h_gap), &b3), 0xba),
        &after2_ivan,
        "ivan's next seq is 2, not 3",
    );
    let h_np = hdr("judy", "heidi", 3, 1, 0xab, Kind::Fyi, Some(id2), &b3, None, None);
    push(
        "not-party",
        &send_req(judy, &message_of(&envelope_of(judy, &h_np), &b3), 0xbb),
        &ChainState {
            last_seq_of_sender: 0,
            ..after2.clone()
        },
        "judy is not yet a party (it becomes one at step 4)",
    );
    // Q2-08: a non-party probing a step that is already taken learns nothing about it
    let h_probe = hdr("judy", "heidi", 2, 1, 0xac, Kind::Fyi, Some(id1), &b3, None, None);
    push(
        "not-party-probes-taken-step",
        &send_req(judy, &message_of(&envelope_of(judy, &h_probe), &b3), 0xbc),
        &ChainState {
            last_seq_of_sender: 0,
            ..retry_state.clone()
        },
        "judy sends step 2, which heidi took: not_party, never step_taken (§7.4 step 6 before 8)",
    );
    push(
        "caller-mismatch",
        &send_req(heidi, &m3, 0xbd),
        &after2,
        "heidi submits ivan's step-3 envelope: caller_mismatch (§7.1)",
    );
    let mut h_stale = h3.clone();
    h_stale.ts = now - 61;
    push(
        "envelope-stale-ts",
        &send_req(ivan, &message_of(&envelope_of(ivan, &h_stale), &b3), 0xbe),
        &after2_ivan,
        "request ts fine, envelope signed 61 s ago: stale_ts (H3)",
    );
    // the same stale envelope, already accepted at step 3: an exact retry is answered whatever
    // its age (§7.4 step 7, §8.4), so a signer that lost the response learns the outcome
    let e_stale = envelope_of(ivan, &h_stale);
    let stale_id = hash::sha256(&e_stale);
    push(
        "exact-retry-of-a-stale-envelope",
        &send_req(ivan, &message_of(&e_stale, &b3), 0xc0),
        &ChainState {
            existing: Some(Existing {
                sender: "ivan".into(),
                msg_id: stale_id,
                envelope: e_stale.clone(),
            }),
            ..after2_ivan.clone()
        },
        "envelope signed 61 s ago but already accepted: exact_retry, not stale_ts (§8.4)",
    );
    let mut b3_bad = b3.clone();
    b3_bad[1] ^= 1;
    push(
        "body-mismatch",
        &send_req(ivan, &message_of(&e3, &b3_bad), 0xbf),
        &after2_ivan,
        "body bytes differ from bh",
    );
    check_intended("chain/basic.json", &vectors, CHAIN_BASIC_INTENDED);
    let out = json!({"suite": "plasma-core/1", "file": "chain/basic.json", "generator": GENERATOR, "vectors": vectors});
    let p = dir.join("chain/basic.json");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = serde_json::to_string_pretty(&out).unwrap();
    s.push('\n');
    std::fs::write(&p, s).unwrap();
    eprintln!("wrote {}", p.display());
}

/// `registry/basic.json` (§9, A2.8): an admins bootstrap (t = 2 of 3) and one identity's chain
/// grown one entry at a time (enrol, rotate_sig, rotate_kem, self-suspend, reactivate, recover,
/// revoke_key), each prefix a positive vector with the derived facts; then negative chains, one
/// per rule (threshold, outsider signature, missing subject signature, broken prev, bad pop,
/// retired key signing, `by` out of order, enrol twice, wrong pin).
fn registry_vectors(dir: &Path) {
    use plasma_core_proto::registry::{
        Admin, Body, Entry, RegOp, SUBJECT_ADMINS, entry_hash, kid_of, make_pop, sign_entry, verify_admins_chain,
        verify_subject_chain,
    };
    use plasma_core_proto::validate::IdentityStatus;
    let bus = BUS;
    struct K {
        sk: SigningKey,
        kid: [u8; 16],
        cose: Vec<u8>,
    }
    let key = |seed: u8| {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let cose = plasma_core_proto::registry::cose_key_ed25519(&sk.verifying_key().to_bytes());
        K {
            kid: kid_of(&cose),
            sk,
            cose,
        }
    };
    let (a0, a1, a2) = (key(0xa1), key(0xa2), key(0xa3));
    let admins_entry =
        |t: u64, members: &[(&str, &K)], prev: Option<[u8; 32]>, ts: i64, signers: &[(&str, &K)]| -> Vec<u8> {
            let e = Entry {
                op: RegOp::Admins,
                subject: SUBJECT_ADMINS.into(),
                body: Body::Admins {
                    roster: None,
                    t,
                    members: members
                        .iter()
                        .map(|(id, k)| Admin {
                            id: id.to_string(),
                            sig_key: k.cose.clone(),
                        })
                        .collect(),
                },
                prev,
                ts,
                by: signers.iter().map(|(id, _)| id.to_string()).collect(),
            };
            let sg: Vec<(&SigningKey, [u8; 16])> = signers.iter().map(|(_, k)| (&k.sk, k.kid)).collect();
            sign_entry(&e, bus, &sg).unwrap()
        };
    let boot = admins_entry(
        2,
        &[("admin0", &a0), ("admin1", &a1), ("admin2", &a2)],
        None,
        1000,
        &[("admin0", &a0), ("admin1", &a1), ("admin2", &a2)],
    );
    let pin = entry_hash(&boot);
    let admins_chain: Vec<Vec<u8>> = std::iter::once(boot.clone()).collect();
    let sets = verify_admins_chain(&admins_chain, &pin, bus).unwrap();
    let kem_cose = |seed: u8| plasma_core_proto::registry::cose_key_xwing(&Kem::keygen_derand(&[seed; 32]).1);
    let red = key(0x10);
    let kem1 = kem_cose(0x50);
    let entry = |op: RegOp, body: Body, prev: Option<[u8; 32]>, ts: i64, by: &[&str], signers: &[&K]| -> Vec<u8> {
        let e = Entry {
            op,
            subject: "heidi".into(),
            body,
            prev,
            ts,
            by: by.iter().map(|s| s.to_string()).collect(),
        };
        let sg: Vec<(&SigningKey, [u8; 16])> = signers.iter().map(|k| (&k.sk, k.kid)).collect();
        sign_entry(&e, bus, &sg).unwrap()
    };
    let enrol = |k: &K, kem: &[u8], ts: i64, by: &[&str], signers: &[&K]| -> Vec<u8> {
        let pop = make_pop(&k.sk, "heidi", &k.kid, &kid_of(kem), ts, bus).unwrap();
        entry(
            RegOp::Enrol,
            Body::Enrol {
                sig_key: k.cose.clone(),
                kem_key: kem.to_vec(),
                att: vec![0],
                pop,
            },
            None,
            ts,
            by,
            signers,
        )
    };
    // the happy chain
    let e1 = enrol(&red, &kem1, 1100, &["admin0", "admin1"], &[&a0, &a1]);
    let red2 = key(0x11);
    let pop2 = make_pop(&red2.sk, "heidi", &red2.kid, &kid_of(&kem1), 1200, bus).unwrap();
    let e2 = entry(
        RegOp::RotateSig,
        Body::RotateSig {
            new_key: red2.cose.clone(),
            pop: pop2,
        },
        Some(entry_hash(&e1)),
        1200,
        &["heidi", "admin0", "admin1"],
        &[&red, &a0, &a1],
    );
    let kem2 = kem_cose(0x51);
    let pop3 = make_pop(&red2.sk, "heidi", &red2.kid, &kid_of(&kem2), 1300, bus).unwrap();
    let e3 = entry(
        RegOp::RotateKem,
        Body::RotateKem {
            new_key: kem2.clone(),
            pop: pop3,
        },
        Some(entry_hash(&e2)),
        1300,
        &["heidi"],
        &[&red2],
    );
    let e4 = entry(
        RegOp::Suspend,
        Body::Suspend {
            reason: "host suspect".into(),
        },
        Some(entry_hash(&e3)),
        1400,
        &["heidi"],
        &[&red2],
    );
    let e5 = entry(
        RegOp::Reactivate,
        Body::Reactivate {
            reason: "cleared".into(),
        },
        Some(entry_hash(&e4)),
        1500,
        &["admin1", "admin2"],
        &[&a1, &a2],
    );
    let red3 = key(0x12);
    let kem3 = kem_cose(0x52);
    let pop6 = make_pop(&red3.sk, "heidi", &red3.kid, &kid_of(&kem3), 1600, bus).unwrap();
    let e6 = entry(
        RegOp::Recover,
        Body::Recover {
            sig_key: red3.cose.clone(),
            kem_key: kem3.clone(),
            pop: pop6,
            reason: "key lost".into(),
        },
        Some(entry_hash(&e5)),
        1600,
        &["admin0", "admin2"],
        &[&a0, &a2],
    );
    let e7 = entry(
        RegOp::RevokeKey,
        Body::RevokeKey {
            kid: kid_of(&kem3),
            reason: "laptop stolen".into(),
        },
        Some(entry_hash(&e6)),
        1700,
        &["heidi"],
        &[&red3],
    );
    let chain = [
        e1.clone(),
        e2.clone(),
        e3.clone(),
        e4.clone(),
        e5.clone(),
        e6.clone(),
        e7.clone(),
    ];
    let mut vectors = Vec::new();
    let status_str = |s: IdentityStatus| format!("{s:?}").to_lowercase();
    for (i, name) in [
        "enrol",
        "rotate_sig",
        "rotate_kem",
        "suspend-self",
        "reactivate",
        "recover",
        "revoke_key-own-kem",
    ]
    .iter()
    .enumerate()
    {
        let prefix: Vec<Vec<u8>> = chain[..=i].to_vec();
        let st = verify_subject_chain("heidi", &prefix, &sets, bus).unwrap();
        vectors.push(json!({
            "name": format!("chain-{}-{name}", i + 1), "source": "generated",
            "inputs": {"bus_id": bus, "pinned_bootstrap": hex(&pin), "admins_chain": admins_chain.iter().map(|b| hex(b)).collect::<Vec<_>>(),
                       "subject": "heidi", "chain": prefix.iter().map(|b| hex(b)).collect::<Vec<_>>()},
            "expected": {"status": status_str(st.status),
                         "current_sig": st.current_sig().map(|k| hex(&k.kid)), "current_kem": st.current_kem().map(|k| hex(&k.kid)),
                         "keys": st.keys.iter().map(|k| json!({"kid": hex(&k.kid), "kind": format!("{:?}", k.kind).to_lowercase(), "valid_from": k.valid_from, "retired_at": k.retired_at, "revoked_at": k.revoked_at})).collect::<Vec<_>>(),
                         "last_hash": st.last_hash.map(|h| hex(&h))},
            "negative": false, "note": format!("the chain through entry {} ({name})", i + 1),
        }));
    }
    let one_admin = enrol(&red, &kem1, 1100, &["admin0"], &[&a0]);
    let outsider = key(0x99);
    let outsider_sig = enrol(&red, &kem1, 1100, &["admin0", "admin1"], &[&a0, &outsider]);
    let no_subject = entry(
        RegOp::RotateSig,
        Body::RotateSig {
            new_key: red2.cose.clone(),
            pop: make_pop(&red2.sk, "heidi", &red2.kid, &kid_of(&kem1), 1200, bus).unwrap(),
        },
        Some(entry_hash(&e1)),
        1200,
        &["admin0", "admin1"],
        &[&a0, &a1],
    );
    let broken_prev = entry(
        RegOp::Suspend,
        Body::Suspend { reason: "x".into() },
        Some([7; 32]),
        1250,
        &["heidi"],
        &[&red2],
    );
    let bad_pop = {
        let wrong = make_pop(&red.sk, "heidi", &red.kid, &kid_of(&kem1), 1101, bus).unwrap(); // ts differs from the entry's
        entry(
            RegOp::Enrol,
            Body::Enrol {
                sig_key: red.cose.clone(),
                kem_key: kem1.clone(),
                att: vec![0],
                pop: wrong,
            },
            None,
            1100,
            &["admin0", "admin1"],
            &[&a0, &a1],
        )
    };
    let retired_signs = entry(
        RegOp::Suspend,
        Body::Suspend { reason: "x".into() },
        Some(entry_hash(&e2)),
        1250,
        &["heidi"],
        &[&red],
    );
    let by_order = enrol(&red, &kem1, 1100, &["admin1", "admin0"], &[&a0, &a1]);
    let enrol_twice = {
        // a correctly linked second enrol, so the rule that fires is "enrol is only first"
        let pop = make_pop(&red.sk, "heidi", &red.kid, &kid_of(&kem1), 1150, bus).unwrap();
        entry(
            RegOp::Enrol,
            Body::Enrol {
                sig_key: red.cose.clone(),
                kem_key: kem1.clone(),
                att: vec![0],
                pop,
            },
            Some(entry_hash(&e1)),
            1150,
            &["admin0", "admin1"],
            &[&a0, &a1],
        )
    };
    // (name, admins chain, pin, subject chain, expected detail prefix, note)
    type Neg<'a> = (&'a str, Vec<Vec<u8>>, [u8; 32], Vec<Vec<u8>>, &'a str, &'a str);
    let negs: Vec<Neg> = vec![
        (
            "threshold-one-admin",
            admins_chain.clone(),
            pin,
            vec![one_admin],
            "threshold",
            "enrol with one of two required admin signatures",
        ),
        (
            "outsider-signature",
            admins_chain.clone(),
            pin,
            vec![outsider_sig],
            "bad_signature",
            "a signature by a kid that is neither the subject's nor an admin's",
        ),
        (
            "rotate_sig-without-subject",
            admins_chain.clone(),
            pin,
            vec![e1.clone(), no_subject],
            "signature rule",
            "two admins but no subject signature on rotate_sig",
        ),
        (
            "broken-prev",
            admins_chain.clone(),
            pin,
            vec![e1.clone(), e2.clone(), broken_prev],
            "chain: prev",
            "prev names no entry",
        ),
        (
            "bad-pop",
            admins_chain.clone(),
            pin,
            vec![bad_pop],
            "bad_pop",
            "pop signed over a different ts",
        ),
        (
            "retired-key-signs",
            admins_chain.clone(),
            pin,
            vec![e1.clone(), e2.clone(), retired_signs],
            "bad_signature",
            "the key retired at step 2 tries to self-suspend",
        ),
        (
            "by-out-of-order",
            admins_chain.clone(),
            pin,
            vec![by_order],
            "entry: by order",
            "`by` lists the signers in the wrong order",
        ),
        (
            "enrol-twice",
            admins_chain.clone(),
            pin,
            vec![e1.clone(), enrol_twice],
            "chain: the first entry is enrol",
            "a second enrol in the chain",
        ),
        (
            "wrong-pin",
            admins_chain.clone(),
            [0; 32],
            vec![e1.clone()],
            "admins chain: bootstrap is not the pinned entry",
            "the admins bootstrap does not match the pin",
        ),
    ];
    for (name, ac, p, sc, detail, note) in negs {
        // compute the actual verdict so the file records what the verifier says
        let verdict = match verify_admins_chain(&ac, &p, bus) {
            Err(e) => Err(e),
            Ok(sets) => verify_subject_chain("heidi", &sc, &sets, bus).map(|_| ()),
        };
        let err = verdict.expect_err("negative must fail");
        let (code, d) = match &err {
            plasma_core_proto::Error::BadSignature => ("bad_signature", String::new()),
            // §15: threshold and bad_pop are their own codes on the wire, not bad_header details.
            plasma_core_proto::Error::BadHeader(d) => (err.registry_code(), d.clone()),
            other => ("other", other.to_string()),
        };
        let shown = if code == "bad_signature" {
            "bad_signature".to_string()
        } else {
            d.clone()
        };
        assert!(shown.starts_with(detail), "{name}: {shown:?} vs {detail:?}");
        vectors.push(json!({
            "name": name, "source": "generated",
            "inputs": {"bus_id": bus, "pinned_bootstrap": hex(&p), "admins_chain": ac.iter().map(|b| hex(b)).collect::<Vec<_>>(), "subject": "heidi", "chain": sc.iter().map(|b| hex(b)).collect::<Vec<_>>()},
            "expected": {"error": code, "detail": shown},
            "negative": true, "note": note,
        }));
    }
    let out =
        json!({"suite": "plasma-core/1", "file": "registry/basic.json", "generator": GENERATOR, "vectors": vectors});
    let p = dir.join("registry/basic.json");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = serde_json::to_string_pretty(&out).unwrap();
    s.push('\n');
    std::fs::write(&p, s).unwrap();
    eprintln!("wrote {}", p.display());
}

/// `ledger/checkpoint.json` + `ledger/checkpoint.note` (A3.2): a checkpoint body, the note signed
/// by a fixed checkpoint key and cosigned by a fixed witness (cosignature/v1), the Go
/// `sumdb/note` verifier key string, and negatives (tampered text, unknown signer only).
/// `canary/basic.json` (§10.4 canary): planted bad artefacts that every verifier MUST show red
/// for, each naming the check that must fail. A verifier that shows green for any of them is
/// broken, and its green results mean nothing.
fn canary_vectors(dir: &Path, heidi: &Signer, ivan: &Signer, envelope: &[u8]) {
    use plasma_core_proto::checkpoint::{Checkpoint, sign as sign_note};
    use plasma_core_proto::ledger::{Entry, Ev};
    use plasma_core_proto::message::parse_envelope;
    let pk = |s: &Signer| hex(&s.sk.verifying_key().to_bytes());
    let known_kids = json!([hex(&heidi.kid), hex(&ivan.kid)]);
    let mut vectors = Vec::new();
    let mut push = |name: &str, inputs: serde_json::Value, red: &str, note: &str| {
        vectors.push(json!({
            "name": format!("canary-{name}"), "source": "generated",
            "inputs": inputs, "expected": {"red": red}, "negative": true, "note": note,
        }));
    };
    let env_inputs = |env: &[u8], pk_hex: String| json!({"bus_id": BUS, "envelope": hex(env), "pk": pk_hex, "owner": "heidi", "known_kids": known_kids});
    // 1. truncated: the strict parse fails
    let mut trunc = envelope.to_vec();
    trunc.truncate(trunc.len() - 7);
    push(
        "envelope-truncated",
        env_inputs(&trunc, pk(heidi)),
        "envelope",
        "7 bytes cut from the end of a valid envelope",
    );
    // 2. one signature byte flipped
    let mut flipped = envelope.to_vec();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    push(
        "envelope-bad-signature",
        env_inputs(&flipped, pk(heidi)),
        "signature",
        "the last signature byte flipped; structure intact",
    );
    // 3. forged sender: heidi's key signs a header that claims snd = ivan
    let parsed = parse_envelope(envelope).unwrap();
    let mut forged_h = parsed.header.clone();
    forged_h.snd = "ivan".into();
    let forged = heidi.envelope(&forged_h.encode().unwrap());
    push(
        "envelope-forged-sender",
        env_inputs(&forged, pk(heidi)),
        "sender",
        "a valid signature by heidi's kid under a header whose snd is ivan: the kid's owner is heidi",
    );
    // 4. unknown kid: a key no registry knows signs a correct header
    let stranger = Signer::new(SK_JUDY);
    let unknown = stranger.envelope(&parsed.header.encode().unwrap());
    push(
        "envelope-unknown-kid",
        env_inputs(&unknown, pk(&stranger)),
        "kid",
        "signed by a key outside the registry (known_kids lists the registry's)",
    );
    // 5. a checkpoint note whose root is not the tree's
    let leaves: Vec<Vec<u8>> = (0..5).map(|i| format!("entry-{i}").into_bytes()).collect();
    let refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
    let mut wrong = plasma_core_crypto::hash::merkle_root(&refs);
    wrong[0] ^= 0x80;
    let ck = SigningKey::from_bytes(&[0xc1; 32]);
    let note = sign_note(
        &Checkpoint {
            origin: Checkpoint::origin_for(BUS),
            size: 5,
            root: wrong,
            extensions: vec![],
        }
        .text(),
        "ck",
        &ck,
    )
    .unwrap();
    push(
        "note-wrong-root",
        json!({"bus_id": BUS, "note": note, "checkpoint_pk": hex(&ck.verifying_key().to_bytes()), "checkpoint_name": "ck", "leaves": leaves.iter().map(|l| hex(l)).collect::<Vec<_>>()}),
        "root",
        "a validly signed note over a root that is not the root of the leaves given",
    );
    // 6. a ledger entry whose prev does not link
    let lsk = SigningKey::from_bytes(&[0xee; 32]);
    let lkid = hash::kid(&cose_key_ed25519(&lsk.verifying_key().to_bytes()));
    let e0 = Entry {
        i: 0,
        prev: [0; 32],
        ts: TS,
        ev: Ev::Deliver,
        actor: "ivan".into(),
        peer: Some("inbox:ivan".into()),
        txn: None,
        step: None,
        seq: None,
        msg: Some([0x44; 32]),
        bh: None,
        blen: None,
        outcome: "ok".into(),
        labels: vec!["delivery-1".into()],
        ref_: None,
        claimed: None,
        count: None,
    };
    let s0 = e0.sign(&lsk, &lkid, BUS).unwrap();
    let mut e1 = e0.clone();
    e1.i = 1;
    e1.prev = [0x42; 32];
    let s1 = e1.sign(&lsk, &lkid, BUS).unwrap();
    push(
        "entry-broken-prev",
        json!({"bus_id": BUS, "ledger_pk": hex(&lsk.verifying_key().to_bytes()), "entries": [hex(&s0), hex(&s1)]}),
        "prev",
        "both entries carry valid ledger-key signatures; entry 1's prev is not SHA-256(entry 0)",
    );
    let out =
        json!({"suite": "plasma-core/1", "file": "canary/basic.json", "generator": GENERATOR, "vectors": vectors});
    let p = dir.join("canary/basic.json");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = serde_json::to_string_pretty(&out).unwrap();
    s.push('\n');
    std::fs::write(&p, s).unwrap();
    eprintln!("wrote {}", p.display());
}

/// `ledger/entries.json` (§10.1–10.3): three signed entries with `prev` linkage (a `send`, a
/// `deny_summary` with `claimed` and `count`, an `ack` whose `ref` is a stored request's hash),
/// their hashes, the tree root, and a checkpoint note over them; one `deny_summary` that names a
/// claimed key id; negatives break one §10.1 rule.
fn ledger_entry_vectors(dir: &Path) {
    use plasma_core_proto::checkpoint::{Checkpoint, sign as sign_note};
    use plasma_core_proto::ledger::{Entry, Ev, UNAUTHENTICATED, entry_hash};
    let lsk = SigningKey::from_bytes(&[0xee; 32]);
    let lkid = hash::kid(&cose_key_ed25519(&lsk.verifying_key().to_bytes()));
    let request = b"a stored signed request, kept by its SHA-256 (\xa710.1)".to_vec();
    let base = Entry {
        i: 0,
        prev: [0; 32],
        ts: TS,
        ev: Ev::Send,
        actor: "heidi".into(),
        peer: Some("inbox:ivan".into()),
        txn: Some([0x11; 16]),
        step: Some(2),
        seq: Some(1),
        msg: Some([0x44; 32]),
        bh: Some([0x55; 32]),
        blen: Some(1216),
        outcome: "ok".into(),
        labels: vec!["kind-request".into()],
        ref_: None,
        claimed: None,
        count: None,
    };
    let mut e1 = base.clone();
    e1.i = 1;
    e1.ts = TS + 60;
    e1.ev = Ev::DenySummary;
    e1.actor = UNAUTHENTICATED.into();
    e1.peer = None;
    e1.txn = None;
    e1.step = None;
    e1.seq = None;
    e1.msg = None;
    e1.bh = None;
    e1.blen = None;
    e1.outcome = "bad_signature".into();
    e1.labels = vec![];
    e1.claimed = Some("mallory".into());
    e1.count = Some(17);
    let mut e2 = base.clone();
    e2.i = 2;
    e2.ts = TS + 61;
    e2.ev = Ev::Ack;
    e2.actor = "ivan".into();
    e2.peer = Some("inbox:ivan".into());
    e2.txn = None;
    e2.step = None;
    e2.seq = None;
    e2.bh = None;
    e2.blen = None;
    e2.labels = vec![];
    e2.ref_ = Some(hash::sha256(&request));
    let mut signed: Vec<Vec<u8>> = Vec::new();
    let mut prev = [0u8; 32];
    for e in [base.clone(), e1, e2] {
        let mut e = e;
        e.prev = prev;
        let b = e.sign(&lsk, &lkid, BUS).unwrap();
        prev = entry_hash(&b);
        signed.push(b);
    }
    let refs: Vec<&[u8]> = signed.iter().map(|b| b.as_slice()).collect();
    let root = plasma_core_crypto::hash::merkle_root(&refs);
    let ck = SigningKey::from_bytes(&[0xc1; 32]);
    let note = sign_note(
        &Checkpoint {
            origin: Checkpoint::origin_for(BUS),
            size: 3,
            root,
            extensions: vec![
                format!("ts {}", TS + 120),
                format!("head {}", plasma_core_proto::checkpoint::base64(&prev)),
            ],
        }
        .text(),
        "ck",
        &ck,
    )
    .unwrap();
    let mut vectors = vec![json!({
        "name": "ledger-chain-of-three", "source": "generated",
        "inputs": {"bus_id": BUS, "ledger_pk": hex(&lsk.verifying_key().to_bytes()), "ledger_kid": hex(&lkid), "entries": signed.iter().map(|b| hex(b)).collect::<Vec<_>>(), "request": hex(&request), "checkpoint_pk": hex(&ck.verifying_key().to_bytes()), "checkpoint_name": "ck"},
        "expected": {"entry_hashes": signed.iter().map(|b| hex(&entry_hash(b))).collect::<Vec<_>>(), "root": hex(&root), "note": note, "ack_ref_is_request_hash": true},
        "negative": false,
        "note": "send (i=0, prev zero), deny_summary (unauthenticated actor, claimed, count), ack whose ref is SHA-256 of the kept request; the note covers all three with a head extension",
    })];
    // a deny_summary that names the key id its refused requests claimed (§10.1): one `kid-` label
    let claimed_kid = hash::kid(&cose_key_ed25519(
        &SigningKey::from_bytes(&[0x5a; 32]).verifying_key().to_bytes(),
    ));
    let mut named = base.clone();
    named.i = 1;
    named.prev = entry_hash(&signed[0]);
    named.ts = TS + 60;
    named.ev = Ev::DenySummary;
    named.actor = UNAUTHENTICATED.into();
    named.peer = None;
    named.txn = None;
    named.step = None;
    named.seq = None;
    named.msg = None;
    named.bh = None;
    named.blen = None;
    named.outcome = "unknown_kid".into();
    named.labels = vec![plasma_core_proto::ledger::kid_label(&claimed_kid)];
    named.claimed = Some("ivan".into());
    named.count = Some(324);
    vectors.push(json!({
        "name": "ledger-deny-summary-claimed-kid", "source": "generated",
        "inputs": {"bus_id": BUS, "ledger_pk": hex(&lsk.verifying_key().to_bytes()), "entry": hex(&named.sign(&lsk, &lkid, BUS).unwrap()), "claimed_kid": hex(&claimed_kid)},
        "expected": {"label": named.labels[0], "claimed_kid": hex(&claimed_kid)[..plasma_core_proto::ledger::KID_LABEL_HEX], "claimed": "ivan", "count": 324},
        "negative": false,
        "note": "a deny_summary with one label, kid- and the first 28 hex digits of the 16-byte key id the refused requests named. The key id is the sender's word and identifies no one; a reader that does not know the label still verifies the entry",
    }));
    // negatives: each breaks exactly one §10.1 rule; the bytes are signed so only the rule fails
    let mut neg = |name: &str, e: Entry, field: &str, note: &str| {
        // sign around validate(): encode the raw value and wrap it ourselves
        let payload = canonical::encode(&e.to_value()).unwrap();
        let b = sign::sign1(
            &lsk,
            &lkid,
            &sign::content_type("ledger"),
            &plasma_core_crypto::domain(BUS, "ledger"),
            &payload,
        )
        .unwrap();
        vectors.push(json!({
            "name": format!("ledger-{name}"), "source": "generated",
            "inputs": {"bus_id": BUS, "ledger_pk": hex(&lsk.verifying_key().to_bytes()), "entry": hex(&b)},
            "expected": {"error": "bad_header", "field": field}, "negative": true, "note": note,
        }));
    };
    let mut c = base.clone();
    c.count = Some(1);
    neg(
        "count-on-send",
        c,
        "ledger: count",
        "count is for deny_summary and checkpoint only",
    );
    let mut p = base.clone();
    p.prev = [7; 32];
    neg("prev-nonzero-at-0", p, "ledger: prev", "entry 0 has an all-zero prev");
    let mut cl = base.clone();
    cl.claimed = Some("mallory".into());
    neg(
        "claimed-with-authenticated-actor",
        cl,
        "ledger: claimed",
        "claimed only with actor = unauthenticated",
    );
    let mut l = base.clone();
    l.labels = (0..9).map(|i| format!("l{i}")).collect();
    neg("nine-labels", l, "ledger: labels", "at most 8 labels");
    let mut a = base.clone();
    a.actor = "Heidi X".into();
    neg(
        "actor-not-an-id",
        a,
        "ledger: actor",
        "actor is an id or `unauthenticated`",
    );
    // F-215 cond 6 (§10.1 "The `bootstrap` entry"): the anchor at entry 0 over two applied
    // bootstrap registry entries, and the same anchor in a place or shape where it is refused
    let applied = [
        plasma_core_crypto::sha256(b"bootstrap admins entry"),
        plasma_core_crypto::sha256(b"bootstrap enrol entry"),
    ];
    let anchor = Entry {
        i: 0,
        prev: [0; 32],
        ts: TS,
        ev: Ev::Security,
        actor: UNAUTHENTICATED.into(),
        peer: None,
        txn: None,
        step: None,
        seq: None,
        msg: None,
        bh: None,
        blen: None,
        outcome: plasma_core_proto::ledger::BOOTSTRAP.into(),
        labels: vec![],
        ref_: Some(plasma_core_proto::ledger::bootstrap_digest(&applied)),
        claimed: None,
        count: None,
    };
    let mut at1 = anchor.clone();
    at1.i = 1;
    at1.prev = entry_hash(&anchor.sign(&lsk, &lkid, BUS).unwrap());
    neg(
        "bootstrap-at-1",
        at1,
        "ledger: bootstrap",
        "the anchor is valid only at index 0",
    );
    let mut bc = anchor.clone();
    bc.claimed = Some("mallory".into());
    neg(
        "bootstrap-claimed",
        bc,
        "ledger: bootstrap",
        "every optional field but ref is null on the anchor; claimed is otherwise legal here",
    );
    let mut bl = anchor.clone();
    bl.labels = vec!["x".into()];
    neg("bootstrap-labels", bl, "ledger: bootstrap", "the anchor has no labels");
    vectors.push(json!({
        "name": "ledger-bootstrap-anchor", "source": "generated",
        "inputs": {"bus_id": BUS, "ledger_pk": hex(&lsk.verifying_key().to_bytes()),
                   "entry": hex(&anchor.sign(&lsk, &lkid, BUS).unwrap()),
                   "bootstrap_hashes": applied.iter().map(|h| hex(h)).collect::<Vec<_>>()},
        "expected": {"i": 0, "ref": hex(&anchor.ref_.unwrap())},
        "negative": false,
        "note": "ref = SHA-256(\"plasma-core f215 bootstrap anchor v1\" || u64be(n) || h_1 .. h_n), n = 2, in applied order",
    }));
    // F-215 (§10.1 "The `recovered` entry"): a registry write ledgered late, after the anchor.
    // The actor is by[0] of the registry entry, ref its hash, ts the repair time, no claimed; it
    // verifies under the unchanged rules, as an old reader sees it
    // both by an admin: erratum 17 (after F-227) makes suspend and revoke admin-only
    for (op, ev, signer) in [
        ("recover", Ev::Security, "admin-a"),
        ("suspend", Ev::Registry, "admin-b"),
    ] {
        let reg = plasma_core_crypto::sha256(format!("registry {op} entry for alice").as_bytes());
        let e = Entry {
            i: 1,
            prev: entry_hash(&anchor.sign(&lsk, &lkid, BUS).unwrap()),
            ts: TS + 90,
            ev,
            actor: signer.into(),
            peer: None,
            txn: None,
            step: None,
            seq: None,
            msg: None,
            bh: None,
            blen: None,
            outcome: "ok".into(),
            labels: vec![format!("op-{op}"), "subject-alice".into(), "recovered".into()],
            ref_: Some(reg),
            claimed: None,
            count: None,
        };
        vectors.push(json!({
            "name": format!("ledger-recovered-{op}"), "source": "generated",
            "inputs": {"bus_id": BUS, "ledger_pk": hex(&lsk.verifying_key().to_bytes()),
                       "entry": hex(&e.sign(&lsk, &lkid, BUS).unwrap())},
            "expected": {"i": 1, "ev": ev.as_str(), "actor": signer, "outcome": "ok",
                         "ref": hex(&reg), "labels": e.labels, "claimed": null},
            "negative": false,
            "note": "a late entry for a registry write whose ledger entry was lost: ref = the registry entry hash, actor = its by[0], ts = the repair time, last label `recovered`; no rule changes",
        }));
    }
    let out =
        json!({"suite": "plasma-core/1", "file": "ledger/entries.json", "generator": GENERATOR, "vectors": vectors});
    let p = dir.join("ledger/entries.json");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = serde_json::to_string_pretty(&out).unwrap();
    s.push('\n');
    std::fs::write(&p, s).unwrap();
    eprintln!("wrote {}", p.display());
}

fn checkpoint_vectors(dir: &Path) {
    use plasma_core_proto::checkpoint::{
        Checkpoint, SIG_TYPE_COSIGNATURE_V1, SIG_TYPE_ED25519, cosign, go_verifier_key, key_id, sign,
    };
    let ck = SigningKey::from_bytes(&[0xc1; 32]);
    let w = SigningKey::from_bytes(&[0xc2; 32]);
    let cp = Checkpoint {
        origin: Checkpoint::origin_for(BUS),
        size: 7,
        root: plasma_core_crypto::hash::merkle_root(
            &(0..7)
                .map(|i| format!("entry-{i}").into_bytes())
                .collect::<Vec<_>>()
                .iter()
                .map(|v| v.as_slice())
                .collect::<Vec<_>>(),
        ),
        extensions: vec!["ts 1800000000".into()],
    };
    let text = cp.text();
    let signed = sign(&text, "plasma-core-checkpoint", &ck).unwrap();
    let cosigned = cosign(&signed, "witness.test", &w, 1_800_000_030).unwrap();
    let gokey = go_verifier_key("plasma-core-checkpoint", &ck.verifying_key().to_bytes());
    let tampered = cosigned.replacen("\n7\n", "\n8\n", 1);
    let vectors = vec![
        json!({
            "name": "checkpoint-signed-and-cosigned", "source": "generated",
            "inputs": {"origin": cp.origin, "size": cp.size, "root": hex(&cp.root), "extensions": cp.extensions,
                       "checkpoint_key_seed": hex(&[0xc1u8; 32]), "checkpoint_key_name": "plasma-core-checkpoint",
                       "witness_seed": hex(&[0xc2u8; 32]), "witness_name": "witness.test", "witness_ts": 1_800_000_030u64},
            "expected": {"text": text, "note": cosigned, "go_verifier_key": gokey,
                         "checkpoint_pk": hex(&ck.verifying_key().to_bytes()), "witness_pk": hex(&w.verifying_key().to_bytes()),
                         "checkpoint_key_id": hex(&key_id("plasma-core-checkpoint", SIG_TYPE_ED25519, &ck.verifying_key().to_bytes())),
                         "witness_key_id": hex(&key_id("witness.test", SIG_TYPE_COSIGNATURE_V1, &w.verifying_key().to_bytes()))},
            "negative": false,
            "note": "c2sp.org/signed-note + tlog-checkpoint; the Ed25519 signature line is verified independently by conformance/note-go (Go sumdb/note); cosignature/v1 per tlog-cosignature"
        }),
        json!({
            "name": "checkpoint-tampered-size", "source": "generated",
            "inputs": {"note": tampered, "checkpoint_pk": hex(&ck.verifying_key().to_bytes()), "witness_pk": hex(&w.verifying_key().to_bytes())},
            "expected": {"error": "bad_signature"}, "negative": true, "note": "the tree size changed after signing"
        }),
        json!({
            "name": "checkpoint-unknown-signers-only", "source": "generated",
            "inputs": {"note": cosigned, "known": []},
            "expected": {"error": "bad_signature"}, "negative": true, "note": "no known key verifies: rejected (signed-note rule)"
        }),
    ];
    let out =
        json!({"suite": "plasma-core/1", "file": "ledger/checkpoint.json", "generator": GENERATOR, "vectors": vectors});
    std::fs::create_dir_all(dir.join("ledger")).unwrap();
    let mut s = serde_json::to_string_pretty(&out).unwrap();
    s.push('\n');
    std::fs::write(dir.join("ledger/checkpoint.json"), s).unwrap();
    std::fs::write(dir.join("ledger/checkpoint.note"), &cosigned).unwrap();
    std::fs::write(dir.join("ledger/checkpoint.gokey"), format!("{gokey}\n")).unwrap();
    eprintln!("wrote {}", dir.join("ledger/checkpoint.{json,note,gokey}").display());
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| "spec/vectors".into());
    let dir = Path::new(&dir);

    let heidi = Signer::new(SK_HEIDI);
    let ivan = Signer::new(SK_IVAN);
    let (_kem_dk, kem_ek) = Kem::keygen_derand(&KEM_SEED_IVAN);
    let rkid = hash::kid(&cose_key_xwing(&kem_ek));

    // 1. A sealed `msg`, step 2 of a transaction opened by ivan.
    let txn = [0x11u8; 16];
    let psh1 = [0x33u8; 32]; // step 1's hash, as if accepted by the bus
    let plaintext = b"hello, ivan: please verify fix 3";
    let info = seal::info(BUS, "heidi", "inbox:ivan", &rkid);
    let aad = seal::slot_aad(&txn, 2, 1, "heidi", "inbox:ivan").unwrap();
    let (enc, ct) = seal::seal::<Kem>(&kem_ek, &info, &aad, plaintext, &ESEED).unwrap();
    let msg = Header {
        typ: Typ::Msg,
        snd: "heidi".into(),
        rcp: Rcp::Inbox("ivan".into()),
        txn,
        step: 2,
        seq: 1,
        nonce: [0x22; 16],
        ts: TS,
        kind: Kind::Request,
        class: None,
        bh: hash::sha256(&ct),
        blen: ct.len() as u64,
        psh: Some(psh1),
        enc: Some(Enc {
            suite: 1,
            rkid,
            form: EncForm::Direct { enc: enc.clone() },
        }),
        bct: Some("text/plain".into()),
        refs: vec![("ask".into(), "A-072".into())],
        deadline: Some(TS + 3600),
        reply_to: None,
        att: None,
        rcpt: true,
        tpc: None,
    };
    let mut vectors = vec![positive(
        "msg-sealed-request",
        "step 2 (seq 1 for heidi) of a transaction ivan opened; body sealed to ivan's X-Wing key with info/aad of §6.2; rcpt asked",
        &heidi,
        &msg,
        Some(&ct),
        json!({
            "plaintext": hex(plaintext),
            "kem_seed": hex(&KEM_SEED_IVAN), "kem_pk": hex(&kem_ek), "rkid": hex(&rkid), "eseed": hex(&ESEED),
            "seal_info": hex(&info), "seal_aad": hex(&aad),
        }),
    )];
    let msg_envelope = heidi.envelope(&msg.encode().unwrap());
    let msg_id1 = msg_id(&msg_envelope);

    // 2. ivan's receipt for it: step 3, ivan's seq 2, ctl, empty body.
    let receipt = Header {
        typ: Typ::Ctl,
        snd: "ivan".into(),
        rcp: Rcp::Inbox("heidi".into()),
        txn,
        step: 3,
        seq: 2,
        nonce: [0x44; 16],
        ts: TS + 5,
        kind: Kind::Receipt,
        class: None,
        bh: [0; 32],
        blen: 0,
        psh: Some(msg_id1),
        enc: None,
        bct: None,
        refs: vec![],
        deadline: None,
        reply_to: Some(msg_id1),
        att: None,
        rcpt: false,
        tpc: None,
    };
    vectors.push(positive(
        "ctl-receipt",
        "the recipient signer's receipt (§8.8): ctl, kind receipt, reply_to and psh = the msg_id of msg-sealed-request, no body",
        &ivan,
        &receipt,
        None,
        json!({}),
    ));

    // 3. A signed-only publish, step 1 of a new transaction.
    let pub_body = canonical::encode(&Value::Map(vec![(
        Value::Text("build".into()),
        Value::Text("r-77".into()),
    )]))
    .unwrap();
    let publ = Header {
        typ: Typ::Pub,
        snd: "heidi".into(),
        rcp: Rcp::Topic("release.display.applied".into()),
        txn: [0x66; 16],
        step: 1,
        seq: 1,
        nonce: [0x77; 16],
        ts: TS + 60,
        kind: Kind::Fyi,
        class: Some("standard".into()),
        bh: hash::sha256(&pub_body),
        blen: pub_body.len() as u64,
        psh: None,
        enc: None,
        bct: None,
        refs: vec![],
        deadline: None,
        reply_to: None,
        att: None,
        rcpt: false,
        tpc: None,
    };
    vectors.push(positive(
        "pub-signed-only",
        "topic publish (§12.2): plaintext CBOR body, enc null, step 1 so psh null",
        &heidi,
        &publ,
        Some(&pub_body),
        json!({}),
    ));
    // 4. The same publish carrying `tpc` (key 22), as a sealed topic's would. Only the header's
    // shape is checked here: whether the body is a §12.3 frame and `tpc` agrees with the topic
    // entry is `bad_tpc`, which needs the entry and is covered by topics/sealed.json.
    let sealed_pub = Header {
        tpc: Some(Tpc {
            suite: 1,
            tent: [0x88; 16],
            nw: 3,
            aud: Some([0x99; 16]),
        }),
        ..publ.clone()
    };
    vectors.push(positive(
        "pub-with-tpc",
        "a pub with tpc {suite 1, tent, nw, aud}: the header shape of a sealed, audited publish",
        &heidi,
        &sealed_pub,
        Some(&pub_body),
        json!({}),
    ));

    // Negatives: one per rule. Each mutates a valid header, is signed, and names the field.
    let set = |m: &mut Vec<(Value, Value)>, k: i128, v: Value| {
        m.retain(|(kk, _)| *kk != Value::Integer(k.try_into().unwrap()));
        m.push((Value::Integer(k.try_into().unwrap()), v));
    };
    let del = |m: &mut Vec<(Value, Value)>, k: i128| m.retain(|(kk, _)| *kk != Value::Integer(k.try_into().unwrap()));
    let i = |n: i128| Value::Integer(n.try_into().unwrap());
    let t = |s: &str| Value::Text(s.into());
    let b = |n: usize, x: u8| Value::Bytes(vec![x; n]);
    type Mut = Box<dyn Fn(&mut Vec<(Value, Value)>)>;
    let cases: Vec<(&str, Mut, &str, &str)> = vec![
        (
            "unknown-key-23",
            Box::new(move |m| m.push((i(23), i(1)))),
            "bad_header",
            "unknown key",
        ),
        ("v-2", Box::new(move |m| set(m, 1, i(2))), "bad_header", "v"),
        (
            "typ-unknown",
            Box::new(move |m| set(m, 2, t("dm"))),
            "bad_header",
            "typ",
        ),
        (
            "snd-uppercase",
            Box::new(move |m| set(m, 3, t("Heidi"))),
            "bad_header",
            "snd",
        ),
        (
            "rcp-no-prefix",
            Box::new(move |m| set(m, 4, t("ivan"))),
            "bad_header",
            "rcp",
        ),
        (
            "rcp-topic-for-msg",
            Box::new(move |m| set(m, 4, t("topic:a.b"))),
            "bad_header",
            "rcp",
        ),
        (
            "txn-15-bytes",
            Box::new(move |m| set(m, 5, b(15, 0x11))),
            "bad_header",
            "txn",
        ),
        ("step-0", Box::new(move |m| set(m, 6, i(0))), "bad_header", "step"),
        (
            "step-as-text",
            Box::new(move |m| set(m, 6, t("2"))),
            "bad_header",
            "step",
        ),
        ("seq-0", Box::new(move |m| set(m, 7, i(0))), "bad_header", "seq"),
        (
            "seq-above-step",
            Box::new(move |m| set(m, 7, i(3))),
            "bad_header",
            "seq",
        ),
        ("nonce-missing", Box::new(move |m| del(m, 8)), "bad_header", "nonce"),
        ("ts-negative", Box::new(move |m| set(m, 9, i(-1))), "bad_header", "ts"),
        (
            "kind-unknown",
            Box::new(move |m| set(m, 10, t("ping"))),
            "bad_header",
            "kind",
        ),
        (
            "class-bad-token",
            Box::new(move |m| set(m, 11, t("Std"))),
            "bad_header",
            "class",
        ),
        (
            "bh-31-bytes",
            Box::new(move |m| set(m, 12, b(31, 0xab))),
            "bad_header",
            "bh",
        ),
        (
            "bh-zero-with-body",
            Box::new(move |m| set(m, 12, b(32, 0))),
            "bad_header",
            "bh",
        ),
        (
            "blen-over-limit",
            Box::new(move |m| set(m, 13, i(MAX_BODY as i128 + 1))),
            "body_too_large",
            "blen",
        ),
        (
            "psh-null-at-step-2",
            Box::new(move |m| set(m, 14, Value::Null)),
            "bad_header",
            "psh",
        ),
        (
            "enc-null-for-msg",
            Box::new(move |m| set(m, 15, Value::Null)),
            "bad_header",
            "enc",
        ),
        (
            "enc-1119-bytes",
            Box::new(move |m| {
                set(
                    m,
                    15,
                    Value::Map(vec![(i(1), i(1)), (i(2), b(ENC_LEN - 1, 0x44)), (i(3), b(16, 0x55))]),
                )
            }),
            "bad_enc",
            "enc.enc",
        ),
        (
            "enc-suite-2",
            Box::new(move |m| {
                set(
                    m,
                    15,
                    Value::Map(vec![(i(1), i(2)), (i(2), b(ENC_LEN, 0x44)), (i(3), b(16, 0x55))]),
                )
            }),
            "bad_header",
            "enc.suite",
        ),
        (
            "enc-rkid-15-bytes",
            Box::new(move |m| {
                set(
                    m,
                    15,
                    Value::Map(vec![(i(1), i(1)), (i(2), b(ENC_LEN, 0x44)), (i(3), b(15, 0x55))]),
                )
            }),
            "bad_header",
            "enc.rkid",
        ),
        ("bct-empty", Box::new(move |m| set(m, 16, t(""))), "bad_header", "bct"),
        (
            "ref-9-entries",
            Box::new(move |m| {
                set(
                    m,
                    17,
                    Value::Map((0..9).map(|n| (t(&format!("k{n}")), t("v"))).collect()),
                )
            }),
            "bad_header",
            "ref",
        ),
        (
            "ref-value-129-bytes",
            Box::new(move |m| set(m, 17, Value::Map(vec![(t("k"), t(&"v".repeat(129)))]))),
            "bad_header",
            "ref",
        ),
        (
            "deadline-too-soon",
            Box::new(move |m| set(m, 18, i((TS + 299) as i128))),
            "bad_header",
            "deadline",
        ),
        (
            "deadline-too-far",
            Box::new(move |m| set(m, 18, i((TS + DEADLINE_MAX + 1) as i128))),
            "bad_header",
            "deadline",
        ),
        (
            "deadline-on-fyi",
            Box::new(move |m| set(m, 10, t("fyi"))),
            "bad_header",
            "deadline",
        ),
        (
            "reply-without-reply_to",
            Box::new(move |m| {
                set(m, 10, t("reply"));
                del(m, 18);
            }),
            "bad_header",
            "reply_to",
        ),
        (
            "reply_to-on-request",
            Box::new(move |m| set(m, 19, b(32, 0x99))),
            "bad_header",
            "reply_to",
        ),
        (
            "reply_to-31-bytes",
            Box::new(move |m| {
                set(m, 10, t("reply"));
                del(m, 18);
                set(m, 19, b(31, 0x99));
            }),
            "bad_header",
            "reply_to",
        ),
        ("att-empty", Box::new(move |m| set(m, 20, b(0, 0))), "bad_header", "att"),
        (
            "rcpt-false",
            Box::new(move |m| set(m, 21, Value::Bool(false))),
            "bad_header",
            "rcpt",
        ),
        ("rcpt-as-int", Box::new(move |m| set(m, 21, i(1))), "bad_header", "rcpt"),
        ("unsorted-header-map", Box::new(move |_m| {}), "bad_cbor", ""),
    ];
    for (name, f, code, field) in cases {
        let payload = if name == "unsorted-header-map" {
            // the same map with its first two entries swapped, hand-encoded: not deterministic
            let Value::Map(mut m) = msg.to_value() else {
                unreachable!()
            };
            m.swap(0, 1);
            let mut out = vec![0xa0 | (m.len() as u8)];
            for (k, v) in &m {
                out.extend(canonical::encode(k).unwrap());
                out.extend(canonical::encode(v).unwrap());
            }
            out
        } else {
            mutate_value(&msg, |m| f(m))
        };
        vectors.push(negative(name, &heidi, &payload, Some(&ct), code, field));
    }
    // tpc negatives (§5.1): each breaks one rule of `tpc` and nothing else.
    let tpc = |suite: i128, tent: usize, aud: Value| {
        Value::Map(vec![(i(1), i(suite)), (i(2), b(tent, 0x88)), (i(3), i(3)), (i(4), aud)])
    };
    let tpc_cases: Vec<(&str, &Header, Value, &str)> = vec![
        ("tpc-on-msg", &msg, tpc(1, 16, b(16, 0x99)), "tpc"),
        ("tpc-suite-2", &publ, tpc(2, 16, b(16, 0x99)), "tpc.suite"),
        ("tpc-tent-15-bytes", &publ, tpc(1, 15, Value::Null), "tpc.tent"),
        ("tpc-aud-15-bytes", &publ, tpc(1, 16, b(15, 0x99)), "tpc.aud"),
        (
            "tpc-without-nw",
            &publ,
            Value::Map(vec![(i(1), i(1)), (i(2), b(16, 0x88)), (i(4), Value::Null)]),
            "tpc",
        ),
    ];
    for (name, base, value, field) in tpc_cases {
        let payload = mutate_value(base, |m| m.push((i(22), value)));
        let body = if base.typ == Typ::Msg { &ct } else { &pub_body };
        vectors.push(negative(name, &heidi, &payload, Some(body), "bad_header", field));
    }
    // Body negatives (§5.2) and the envelope size cap (§5.4).
    let good = msg.encode().unwrap();
    let mut other_body = ct.clone();
    other_body[0] ^= 1;
    vectors.push(negative(
        "body-bytes-changed",
        &heidi,
        &good,
        Some(&other_body),
        "body_mismatch",
        "bh",
    ));
    vectors.push(negative("body-missing", &heidi, &good, None, "body_mismatch", "blen"));
    // blen < 16 on a msg (§5.1) with an 8-byte body that matches `bh` and `blen`, so the
    // header rule is the only one broken whichever check runs first.
    let short_body = [0x5a_u8; 8];
    let blen_under_16 = mutate_value(&msg, |m| {
        set(m, 12, Value::Bytes(hash::sha256(&short_body).to_vec()));
        set(m, 13, i(8));
    });
    vectors.push(negative(
        "msg-blen-under-16",
        &heidi,
        &blen_under_16,
        Some(&short_body),
        "bad_header",
        "blen",
    ));
    let short = &ct[..ct.len() - 1];
    vectors.push(negative(
        "body-length-changed",
        &heidi,
        &good,
        Some(short),
        "body_mismatch",
        "blen",
    ));
    vectors.push(negative(
        "body-present-for-receipt",
        &ivan,
        &receipt.encode().unwrap(),
        Some(b"x"),
        "body_mismatch",
        "blen",
    ));
    // att at its cap plus a maximal ref map plus the 1120-byte enc takes the envelope past 4 KiB
    let oversize = mutate_value(&msg, |m| {
        set(m, 20, b(MAX_ATT, 0x01));
        set(
            m,
            17,
            Value::Map((0..8).map(|n| (t(&format!("k{n}")), t(&"v".repeat(128)))).collect()),
        );
    });
    vectors.push(negative(
        "envelope-over-4kib",
        &heidi,
        &oversize,
        Some(&ct),
        "bad_header",
        "envelope",
    ));

    let out =
        json!({"suite": "plasma-core/1", "file": "envelope/basic.json", "generator": GENERATOR, "vectors": vectors});
    let p = dir.join("envelope/basic.json");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = serde_json::to_string_pretty(&out).unwrap();
    s.push('\n');
    std::fs::write(&p, s).unwrap();
    eprintln!("wrote {}", p.display());

    hpke_generated(dir);
    registry_vectors(dir);
    checkpoint_vectors(dir);
    ledger_entry_vectors(dir);
    canary_vectors(dir, &heidi, &ivan, &msg_envelope);
    bus_validate_vectors(dir, &heidi, &ivan);
    chain_vectors(dir, &heidi, &ivan, &Signer::new(SK_JUDY));
    request_vectors(
        dir,
        &heidi,
        &Message {
            envelope: msg_envelope.clone(),
            body: Some(ct.clone()),
        },
    );
}
