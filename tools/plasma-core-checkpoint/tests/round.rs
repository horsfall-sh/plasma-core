// SPDX-License-Identifier: AGPL-3.0-only

//! The signer round against an in-process bus (design D14): it signs only what it verified, it
//! stops when the only growth is its own checkpoint records, it refuses a tampered entry and a
//! cut ledger, and a witness cosignature makes the bus report `witnessed`.

use ciborium::Value;
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use plasma_core_checkpoint::Error;
use plasma_core_checkpoint::mirror::Mirror;
use plasma_core_checkpoint::signer::{self, Outcome, Pins, WitnessReply};
use plasma_core_client::bus::{self as bus, BusLink, Identity};
use plasma_core_core::bus::{Bus, Config};
use plasma_core_crypto::kem::{Default as Kem, HybridKem};
use plasma_core_proto::checkpoint::{self, Known, WitnessRequest};
use plasma_core_proto::registry::{
    self, Admin, Body, Entry as RegEntry, RegOp, cose_key_ed25519, cose_key_xwing, kid_of, make_pop, seeds_from_master,
    sign_entry,
};
use plasma_core_proto::request::{Args, Request};
use plasma_core_store::mem::{MemBlob, MemCounter, MemLedger, MemPayload, MemQueue, MemRegistry};
use plasma_core_store::{RegistryStore, block_on};

const BUS: &str = "testbus";
const T0: i64 = 1_800_000_000;

struct Id {
    name: &'static str,
    sk: SigningKey,
    kid: [u8; 16],
    sig_cose: Vec<u8>,
    kem_cose: Vec<u8>,
}

fn ident_from(name: &'static str, sig_seed: [u8; 32], kem_seed: [u8; 32]) -> Id {
    let sk = SigningKey::from_bytes(&sig_seed);
    let sig_cose = cose_key_ed25519(&sk.verifying_key().to_bytes());
    let (_dk, kem_pk) = Kem::keygen_derand(&kem_seed);
    Id {
        name,
        kid: kid_of(&sig_cose),
        sk,
        sig_cose,
        kem_cose: cose_key_xwing(&kem_pk),
    }
}

fn ident(name: &'static str, seed: u8) -> Id {
    ident_from(name, [seed; 32], [seed ^ 0x55; 32])
}

type TestBus = Bus<MemQueue, MemBlob, MemPayload, MemLedger, MemCounter, MemRegistry>;

struct World {
    bus: TestBus,
    alice: Id,
    pins: Pins,
    witness_key: SigningKey,
}

const MASTER: [u8; 32] = [0xcc; 32];

fn world() -> World {
    let a0 = ident("admin0", 0xa1);
    let a1 = ident("admin1", 0xa2);
    let alice = ident("alice", 0x11);
    let (sig_seed, kem_seed) = seeds_from_master(&MASTER);
    let auditor = ident_from("checkpointer", sig_seed, kem_seed);
    let boot = RegEntry {
        op: RegOp::Admins,
        subject: registry::SUBJECT_ADMINS.into(),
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
        ts: T0 - 86_400,
        by: vec!["admin0".into(), "admin1".into()],
    };
    let boot_bytes = sign_entry(&boot, BUS, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap();
    let mut reg = MemRegistry::default();
    // the bootstrap entries, exempt from the ledger mapping as the bus's start would make them
    let mut exempt = vec![registry::entry_hash(&boot_bytes)];
    block_on(reg.append_entry(
        registry::SUBJECT_ADMINS,
        registry::entry_hash(&boot_bytes),
        boot_bytes.clone(),
        None,
    ))
    .unwrap();
    for id in [&alice, &auditor] {
        let ts = T0 - 3600;
        let pop = make_pop(&id.sk, id.name, &id.kid, &kid_of(&id.kem_cose), ts, BUS).unwrap();
        let e = RegEntry {
            op: RegOp::Enrol,
            subject: id.name.into(),
            body: Body::Enrol {
                sig_key: id.sig_cose.clone(),
                kem_key: id.kem_cose.clone(),
                att: vec![0],
                pop,
            },
            prev: None,
            ts,
            by: vec!["admin0".into(), "admin1".into()],
        };
        let bytes = sign_entry(&e, BUS, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap();
        exempt.push(registry::entry_hash(&bytes));
        block_on(reg.append_entry(id.name, registry::entry_hash(&bytes), bytes, None)).unwrap();
    }
    let ledger_key = SigningKey::from_bytes(&[0xee; 32]);
    let checkpoint_key = SigningKey::from_bytes(&[0xc1; 32]);
    let witness_key = SigningKey::from_bytes(&[0xc2; 32]);
    let mut cfg = Config::new(BUS, registry::entry_hash(&boot_bytes));
    cfg.bootstrap_exempt = exempt;
    cfg.auditors = vec!["checkpointer".into()];
    cfg.checkpoint_key = Some(Known {
        name: "ck".into(),
        pubkey: checkpoint_key.verifying_key().to_bytes(),
        sig_type: checkpoint::SIG_TYPE_ED25519,
    });
    cfg.witness_keys = vec![Known {
        name: "w1".into(),
        pubkey: witness_key.verifying_key().to_bytes(),
        sig_type: checkpoint::SIG_TYPE_COSIGNATURE_V1,
    }];
    let bus = Bus::new(
        cfg,
        ledger_key.clone(),
        (
            MemQueue::with_epoch(T0 - 3600),
            MemBlob::default(),
            MemPayload::default(),
            MemLedger::default(),
            MemCounter::default(),
            reg,
        ),
    );
    let pins = Pins {
        bus_id: BUS.into(),
        identity: Identity::new("checkpointer", auditor.sk.clone()),
        checkpoint_name: "ck".into(),
        checkpoint_key,
        ledger_pk: ledger_key.verifying_key(),
    };
    World {
        bus,
        alice,
        pins,
        witness_key,
    }
}

/// The in-process link; `tamper` flips a byte of one entry in every `ledger_get` reply.
struct InProc<'a> {
    bus: &'a mut TestBus,
    tamper: Option<usize>,
}

impl BusLink for InProc<'_> {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
        let r = block_on(self.bus.handle(op, request, T0, "test"));
        let mut bytes = r.to_cbor();
        if let (Some(i), "ledger_get") = (self.tamper, op) {
            let mut v: Value = ciborium::de::from_reader(bytes.as_slice()).unwrap();
            if let Value::Map(m) = &mut v
                && let Value::Map(body) = &mut m[1].1
                && let Value::Array(entries) = &mut body[0].1
                && let Some(Value::Bytes(b)) = entries.get_mut(i)
            {
                let last = b.len() - 1;
                b[last] ^= 0x01;
            }
            bytes.clear();
            ciborium::ser::into_writer(&v, &mut bytes).unwrap();
        }
        Ok(bytes)
    }
}

fn request(id: &Id, args: Args, nonce: u8) -> Vec<u8> {
    let r = Request {
        snd: id.name.into(),
        nonce: [nonce; 16],
        ts: T0,
        args,
        att: None,
    };
    plasma_core_crypto::sign::sign1(
        &id.sk,
        &id.kid,
        &plasma_core_crypto::sign::content_type("req"),
        &plasma_core_crypto::domain(BUS, "req"),
        &r.encode().unwrap(),
    )
    .unwrap()
}

/// Grow the ledger by one `deny` entry: alice is not an auditor.
fn grow(w: &mut World, nonce: u8) {
    let req = request(&w.alice, Args::LedgerGet { from: 0, to: 1 }, nonce);
    let r = block_on(w.bus.handle("ledger_get", &req, T0, "test"));
    assert_eq!(r.code().as_deref(), Some("acl_denied"));
}

fn ledger_len(w: &mut World) -> u64 {
    use plasma_core_store::LedgerStore;
    block_on(w.bus.ledger.head()).unwrap().map(|(i, _)| i + 1).unwrap_or(0)
}

fn state_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("plasma-core-checkpoint-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn signs_what_it_verified_then_stops_on_its_own_records() {
    let mut w = world();
    let dir = state_dir("basic");
    let mut mirror = Mirror::open(&dir).unwrap();
    // an empty ledger: nothing to sign
    let out = signer::round(
        &mut InProc {
            bus: &mut w.bus,
            tamper: None,
        },
        &w.pins,
        &mut mirror,
        None,
        T0,
    )
    .unwrap();
    assert_eq!(out, Outcome::Unchanged { size: 0 });
    for n in 1..=3 {
        grow(&mut w, n);
    }
    let out = signer::round(
        &mut InProc {
            bus: &mut w.bus,
            tamper: None,
        },
        &w.pins,
        &mut mirror,
        None,
        T0,
    )
    .unwrap();
    let Outcome::Signed {
        size,
        root,
        witnessed,
        index,
    } = out
    else {
        panic!("{out:?}")
    };
    assert_eq!(
        (size, witnessed, index),
        (3, false, 3),
        "the checkpoint entry lands at index 3 = size"
    );
    assert_eq!(mirror.len(), 3);
    assert_eq!(mirror.signed(), Some((3, root)));
    assert_eq!(ledger_len(&mut w), 4);
    // the ledger grew only by our own checkpoint record: no new checkpoint, but it is mirrored
    let out = signer::round(
        &mut InProc {
            bus: &mut w.bus,
            tamper: None,
        },
        &w.pins,
        &mut mirror,
        None,
        T0,
    )
    .unwrap();
    assert_eq!(out, Outcome::Unchanged { size: 4 });
    assert_eq!(mirror.len(), 4);
    assert_eq!(ledger_len(&mut w), 4, "no cascade of checkpoints");
    // real activity: the next checkpoint covers everything, including the earlier record
    grow(&mut w, 4);
    let out = signer::round(
        &mut InProc {
            bus: &mut w.bus,
            tamper: None,
        },
        &w.pins,
        &mut mirror,
        None,
        T0,
    )
    .unwrap();
    assert!(matches!(out, Outcome::Signed { size: 5, .. }), "{out:?}");
    // the mirror reopens from disk with the same view and the same last-signed state
    let again = Mirror::open(&dir).unwrap();
    assert_eq!(again.entries(), mirror.entries());
    assert_eq!(again.signed(), mirror.signed());
    let note = std::fs::read_to_string(dir.join("checkpoint.note")).unwrap();
    let (cp, v) = checkpoint::verify(&note, &[w.pins.known()]).unwrap();
    assert_eq!((cp.size, v.signers), (5, vec!["ck".to_string()]));
    assert!(cp.extensions.iter().any(|e| e.starts_with("head ")));
}

#[test]
fn a_tampered_entry_stops_the_round_before_it() {
    let mut w = world();
    let dir = state_dir("tamper");
    let mut mirror = Mirror::open(&dir).unwrap();
    for n in 1..=3 {
        grow(&mut w, n);
    }
    let err = signer::round(
        &mut InProc {
            bus: &mut w.bus,
            tamper: Some(1),
        },
        &w.pins,
        &mut mirror,
        None,
        T0,
    )
    .unwrap_err();
    assert!(matches!(err, Error::Ledger(_)), "{err}");
    assert_eq!(mirror.len(), 1, "entry 0 verified and was mirrored; entry 1 did not");
    assert_eq!(mirror.signed(), None);
    assert_eq!(ledger_len(&mut w), 3, "nothing was submitted");
    // the honest ledger then signs from where the mirror stopped
    let out = signer::round(
        &mut InProc {
            bus: &mut w.bus,
            tamper: None,
        },
        &w.pins,
        &mut mirror,
        None,
        T0,
    )
    .unwrap();
    assert!(matches!(out, Outcome::Signed { size: 3, .. }), "{out:?}");
}

#[test]
fn a_cut_ledger_is_refused() {
    let mut w = world();
    let dir = state_dir("cut");
    let mut mirror = Mirror::open(&dir).unwrap();
    for n in 1..=3 {
        grow(&mut w, n);
    }
    signer::round(
        &mut InProc {
            bus: &mut w.bus,
            tamper: None,
        },
        &w.pins,
        &mut mirror,
        None,
        T0,
    )
    .unwrap();
    // a bus that lost its history (a fresh one here) is shorter than the mirror
    let mut fresh = world();
    grow(&mut fresh, 1);
    let err = signer::round(
        &mut InProc {
            bus: &mut fresh.bus,
            tamper: None,
        },
        &w.pins,
        &mut mirror,
        None,
        T0,
    )
    .unwrap_err();
    assert!(
        matches!(&err, Error::Ledger(m) if m.contains("history was cut")),
        "{err}"
    );
}

#[test]
fn a_witness_cosignature_is_carried_and_a_swapped_note_is_refused() {
    let mut w = world();
    let dir = state_dir("witness");
    let mut mirror = Mirror::open(&dir).unwrap();
    grow(&mut w, 1);
    let wk = w.witness_key.clone();
    let mut seen: Vec<(u64, usize)> = Vec::new();
    let mut good = |msg: &str| -> Result<WitnessReply, Error> {
        let r = WitnessRequest::parse(msg).unwrap();
        seen.push((r.old, r.proof.len()));
        Ok(WitnessReply::Cosigned(
            checkpoint::cosign(&r.note, "w1", &wk, T0 as u64).unwrap(),
        ))
    };
    let out = signer::round(
        &mut InProc {
            bus: &mut w.bus,
            tamper: None,
        },
        &w.pins,
        &mut mirror,
        Some(&mut good),
        T0,
    )
    .unwrap();
    assert!(
        matches!(
            out,
            Outcome::Signed {
                witnessed: true,
                size: 1,
                ..
            }
        ),
        "{out:?}"
    );
    // the first message said old 0 with no proof (first sight)
    assert_eq!(seen, vec![(0, 0)]);
    // a witness that returns a different checkpoint: refused, nothing recorded or submitted
    grow(&mut w, 2);
    let before = mirror.signed();
    let ck = SigningKey::from_bytes(&[0xc1; 32]);
    let mut swap = |_msg: &str| -> Result<WitnessReply, Error> {
        let other = checkpoint::Checkpoint {
            origin: checkpoint::Checkpoint::origin_for(BUS),
            size: 99,
            root: [7; 32],
            extensions: vec![],
        };
        Ok(WitnessReply::Cosigned(
            checkpoint::sign(&other.text(), "ck", &ck).unwrap(),
        ))
    };
    let len_before = ledger_len(&mut w);
    let err = signer::round(
        &mut InProc {
            bus: &mut w.bus,
            tamper: None,
        },
        &w.pins,
        &mut mirror,
        Some(&mut swap),
        T0,
    )
    .unwrap_err();
    assert!(matches!(err, Error::Witness(_)), "{err}");
    assert_eq!(mirror.signed(), before);
    assert_eq!(ledger_len(&mut w), len_before);
}
