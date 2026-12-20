// SPDX-License-Identifier: AGPL-3.0-only

//! Development bootstrap for the single-box example (docs/design/m2-bus-core.md step 6; acceptance
//! A2.10): two admin keys (t = 2), the `admins` bootstrap entry, two dev identities (alice, bob)
//! with enrol entries, and a few signed requests to POST at the bus with curl. Everything is
//! derived from fixed seeds: **development only, never real keys**.
//!
//!     cargo run -p plasma-core-proto --example gen-bootstrap -- <out dir> [bus_id]
//!
//! Writes `bootstrap.env` (the Spin variables), `*.req` (request bodies) and `keys.txt`.

use ed25519_dalek::SigningKey;
use plasma_core_crypto::kem::{Default as Kem, HybridKem};
use plasma_core_crypto::sign;
use plasma_core_proto::header::Header;
use plasma_core_proto::registry::{
    Admin, Body, Entry, RegOp, SUBJECT_ADMINS, cose_key_ed25519, cose_key_xwing, entry_hash, kid_of, make_pop,
    sign_entry,
};
use plasma_core_proto::request::{Args, Channel, Request};
use plasma_core_proto::{Kind, Message, Rcp, Typ};
use std::path::Path;

struct Id {
    name: &'static str,
    sk: SigningKey,
    kid: [u8; 16],
    sig_cose: Vec<u8>,
    kem_cose: Vec<u8>,
    kem_seed: [u8; 32],
}

fn ident(name: &'static str, seed: u8) -> Id {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let sig_cose = cose_key_ed25519(&sk.verifying_key().to_bytes());
    let kem_seed = [seed ^ 0x55; 32];
    let (_dk, kem_pk) = Kem::keygen_derand(&kem_seed);
    Id {
        name,
        kid: kid_of(&sig_cose),
        sk,
        sig_cose,
        kem_cose: cose_key_xwing(&kem_pk),
        kem_seed,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = Path::new(args.get(1).map(String::as_str).unwrap_or("deploy/single-box/dev"));
    let bus = args.get(2).map(String::as_str).unwrap_or("single-box");
    std::fs::create_dir_all(dir).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // registry entries use a fixed timestamp so the bootstrap pin is stable across runs
    let fixed: i64 = 1_700_000_000;

    let a0 = ident("admin0", 0xa1);
    let a1 = ident("admin1", 0xa2);
    let boot = Entry {
        op: RegOp::Admins,
        subject: SUBJECT_ADMINS.into(),
        body: Body::Admins {
            roster: None,
            t: 2,
            members: vec![
                Admin {
                    id: "admin0".into(),
                    sig_key: a0.sig_cose.clone(),
                },
                Admin {
                    id: "admin1".into(),
                    sig_key: a1.sig_cose.clone(),
                },
            ],
        },
        prev: None,
        ts: fixed,
        by: vec!["admin0".into(), "admin1".into()],
    };
    let boot_bytes = sign_entry(&boot, bus, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap();
    let pin = entry_hash(&boot_bytes);

    let alice = ident("alice", 0x11);
    let bob = ident("bob", 0x22);
    // the checkpoint signer's identity, from one master seed (registry::seeds_from_master), as
    // `plasma-core-checkpoint` derives it; and the dev checkpoint key (both fixed dev seeds)
    let ck_master = [0xcc; 32];
    let (ck_sig, ck_kem) = plasma_core_proto::registry::seeds_from_master(&ck_master);
    let checkpointer = {
        let sk = SigningKey::from_bytes(&ck_sig);
        let sig_cose = cose_key_ed25519(&sk.verifying_key().to_bytes());
        let (_dk, kem_pk) = Kem::keygen_derand(&ck_kem);
        Id {
            name: "checkpointer",
            kid: kid_of(&sig_cose),
            sk,
            sig_cose,
            kem_cose: cose_key_xwing(&kem_pk),
            kem_seed: ck_kem,
        }
    };
    let checkpoint_seed = [0xc1; 32];
    let checkpoint_sk = SigningKey::from_bytes(&checkpoint_seed);
    let mut entries = vec![hex::encode(&boot_bytes)];
    for id in [&alice, &bob, &checkpointer] {
        let pop = make_pop(&id.sk, id.name, &id.kid, &kid_of(&id.kem_cose), fixed, bus).unwrap();
        let e = Entry {
            op: RegOp::Enrol,
            subject: id.name.into(),
            body: Body::Enrol {
                sig_key: id.sig_cose.clone(),
                kem_key: id.kem_cose.clone(),
                att: vec![0],
                pop,
            },
            prev: None,
            ts: fixed,
            by: vec!["admin0".into(), "admin1".into()],
        };
        entries.push(hex::encode(
            sign_entry(&e, bus, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap(),
        ));
    }
    // the ledger key: a dev seed, passed as a secret variable
    let ledger_seed = [0xee; 32];
    let checkpoint_pin = plasma_core_proto::checkpoint::verifier_key(&plasma_core_proto::checkpoint::Known {
        name: format!("{bus}-ck"),
        pubkey: checkpoint_sk.verifying_key().to_bytes(),
        sig_type: plasma_core_proto::checkpoint::SIG_TYPE_ED25519,
    });
    // the dev witness key (fixed seed) and its pin for the bus
    let witness_seed = [0xc2; 32];
    let witness_pin = plasma_core_proto::checkpoint::verifier_key(&plasma_core_proto::checkpoint::Known {
        name: format!("{bus}-witness"),
        pubkey: SigningKey::from_bytes(&witness_seed).verifying_key().to_bytes(),
        sig_type: plasma_core_proto::checkpoint::SIG_TYPE_COSIGNATURE_V1,
    });
    std::fs::write(dir.join("witness.seed"), format!("{}\n", hex::encode(witness_seed))).unwrap();
    let env = format!(
        "SPIN_VARIABLE_BUS_ID={bus}\nSPIN_VARIABLE_BOOTSTRAP_PIN={}\nSPIN_VARIABLE_LEDGER_KEY={}\nSPIN_VARIABLE_BOOTSTRAP_ENTRIES={}\nSPIN_VARIABLE_AUDITORS=checkpointer\nSPIN_VARIABLE_CHECKPOINT_KEY={checkpoint_pin}\nSPIN_VARIABLE_WITNESS_KEYS={witness_pin}\n",
        hex::encode(pin),
        hex::encode(ledger_seed),
        entries.join(",")
    );
    // what the signer needs on its side: its master seed, the checkpoint key, the ledger public key
    std::fs::write(dir.join("checkpointer.seed"), format!("{}\n", hex::encode(ck_master))).unwrap();
    std::fs::write(
        dir.join("checkpoint.seed"),
        format!("{}\n", hex::encode(checkpoint_seed)),
    )
    .unwrap();
    std::fs::write(
        dir.join("ledger.pub"),
        format!(
            "{}\n",
            hex::encode(SigningKey::from_bytes(&ledger_seed).verifying_key().to_bytes())
        ),
    )
    .unwrap();
    std::fs::write(dir.join("bootstrap.env"), env).unwrap();

    // signed requests to replay with curl (request nonces/ts are fixed at generation time, so
    // each file is valid for ±60 s around `now` and exactly once)
    let req = |id: &Id, args: Args, nonce: u8| -> Vec<u8> {
        // a fresh nonce per generation: derived from the time, so re-running the generator
        // never replays
        let mut n = [0u8; 16];
        n.copy_from_slice(&plasma_core_crypto::sha256(&[now.to_be_bytes().as_slice(), &[nonce]].concat())[..16]);
        let r = Request {
            snd: id.name.into(),
            nonce: n,
            ts: now,
            args,
            att: None,
        };
        sign::sign1(
            &id.sk,
            &id.kid,
            &sign::content_type("req"),
            &plasma_core_crypto::domain(bus, "req"),
            &r.encode().unwrap(),
        )
        .unwrap()
    };
    std::fs::write(dir.join("alice-inbox_summary.req"), req(&alice, Args::InboxSummary, 1)).unwrap();
    let body = b"hello bob, from the single-box example".to_vec();
    let h = Header {
        typ: Typ::Ctl,
        snd: "alice".into(),
        rcp: Rcp::Inbox("bob".into()),
        txn: [0x77; 16],
        step: 1,
        seq: 1,
        nonce: [0x10; 16],
        ts: now,
        kind: Kind::Fyi,
        class: None,
        bh: plasma_core_crypto::sha256(&body),
        blen: body.len() as u64,
        psh: None,
        enc: None,
        bct: Some("text/plain".into()),
        refs: vec![],
        deadline: None,
        reply_to: None,
        att: None,
        rcpt: false,
        tpc: None,
    };
    let env_bytes = sign::sign1(
        &alice.sk,
        &alice.kid,
        &sign::content_type("msg"),
        &plasma_core_crypto::domain(bus, "msg"),
        &h.encode().unwrap(),
    )
    .unwrap();
    let message = Message {
        envelope: env_bytes,
        body: Some(body),
    };
    std::fs::write(dir.join("alice-send.req"), req(&alice, Args::Send { message }, 2)).unwrap();
    std::fs::write(
        dir.join("bob-pickup.req"),
        req(
            &bob,
            Args::Pickup {
                channel: Channel::Inbox,
                max: 4,
                wait_ms: 0,
            },
            3,
        ),
    )
    .unwrap();
    std::fs::write(dir.join("bob-inbox_summary.req"), req(&bob, Args::InboxSummary, 4)).unwrap();
    std::fs::write(
        dir.join("keys.txt"),
        format!(
            "DEVELOPMENT KEYS, fixed seeds, never for real use\nalice sig seed 11.. kid {}\nbob   sig seed 22.. kid {}\nalice kem seed {}\nbob   kem seed {}\nbootstrap pin {}\n",
            hex::encode(alice.kid),
            hex::encode(bob.kid),
            hex::encode(alice.kem_seed),
            hex::encode(bob.kem_seed),
            hex::encode(pin)
        ),
    )
    .unwrap();
    eprintln!(
        "wrote {} (bootstrap.env, *.req, keys.txt); requests valid until {}",
        dir.display(),
        now + 60
    );
}
