// SPDX-License-Identifier: AGPL-3.0-only

//! The finality pins, from `config.toml` to a verdict (client-api §4.3.1, D33).
//!
//! The sidecar used to build its [`Pins`] with `checkpoint_key: None, witness_keys: vec![]`
//! regardless of configuration, so a shipped sidecar verified checkpoints against nothing and
//! every registry entry it held stayed `provisional` forever — silently, because nothing in the
//! happy path mentions finality. These tests hold the wiring down at both ends:
//!
//! * with both pins in `config.toml`, an entry covered by a witnessed checkpoint becomes final;
//! * with no pins, the same entry stays provisional and the sidecar *says* finality is
//!   unreachable rather than looking healthy;
//! * a well-formed pin naming a key that did not sign the note leaves the entry provisional —
//!   it is never "signed by somebody";
//! * a pin that does not parse refuses at `resolve`, naming which pin.

use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use plasma_core_client::bus::{self, BusLink, Identity};
use plasma_core_client::journal::Journal;
use plasma_core_client::registry_view::{ClientView, Pins};
use plasma_core_core::testkit::{self, TestBus};
use plasma_core_proto::checkpoint::{self, Checkpoint, Known};
use plasma_core_proto::registry;
use plasma_core_proto::request::Args;
use plasma_core_sidecar::settings::{Flags, Settings};
use plasma_core_store::{LedgerStore, block_on};

const BUS: &str = "testbus";
const T0: i64 = 1_800_000_000;

struct InProc<'a> {
    bus: &'a mut TestBus,
}

impl BusLink for InProc<'_> {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
        Ok(block_on(self.bus.handle(op, request, T0, "test")).to_cbor())
    }
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("plasma-core-sidecar-pins-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A home whose `config.toml` carries exactly the pins given — the file an operator writes, read
/// back through the real strict-TOML parser rather than a struct the test fills in.
fn home_with(tag: &str, boot: [u8; 32], ck: Option<&str>, witnesses: &[&str]) -> PathBuf {
    let home = tmp(tag);
    let mut toml = format!(
        "id = \"alice\"\nbus = \"http://127.0.0.1:1\"\nbus_id = {BUS:?}\nbootstrap = {:?}\n",
        hex::encode(boot)
    );
    if let Some(k) = ck {
        toml.push_str(&format!("checkpoint_key = {k:?}\n"));
    }
    if !witnesses.is_empty() {
        let list = witnesses
            .iter()
            .map(|w| format!("{w:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        toml.push_str(&format!("witness_keys = [{list}]\n"));
    }
    std::fs::write(home.join("config.toml"), toml).unwrap();
    home
}

/// The refusal text from a `resolve` that must fail. `Settings` is not `Debug` — it holds a
/// whole config — so `unwrap_err` is not available.
fn refusal(r: Result<Settings, String>) -> String {
    match r {
        Ok(_) => panic!("expected a refusal"),
        Err(e) => e,
    }
}

fn pins_of(home: &Path) -> Pins {
    Settings::resolve(home.to_path_buf(), &Flags::default()).unwrap().pins()
}

/// A bus with carol enrolled through the ledger and a witnessed checkpoint over it, plus the two
/// keys that signed the note and one key of the same shape that did not.
struct Rig {
    bus: TestBus,
    boot: [u8; 32],
    me: Identity,
    ck: String,
    witness: String,
    impostor: String,
}

fn rig() -> Rig {
    let adm = testkit::admins(BUS, T0 - 86_400);
    let alice = testkit::ident("alice", 1);
    let carol = testkit::ident("carol", 3);
    let auditor = testkit::ident("auditor", 7);
    let mut bus = block_on(testkit::bus_with(BUS, &adm, &[&alice, &auditor], T0 - 3600, T0 - 3600));

    let ck = SigningKey::from_bytes(&[0xc1; 32]);
    let wk = SigningKey::from_bytes(&[0xc2; 32]);
    // Same name, same shape, never signed anything here: what a stale or mistyped-but-well-formed
    // pin looks like from the sidecar's side.
    let other = SigningKey::from_bytes(&[0xc3; 32]);
    let known = |name: &str, sk: &SigningKey, t: u8| Known {
        name: name.into(),
        pubkey: sk.verifying_key().to_bytes(),
        sig_type: t,
    };
    let ck_known = known("ck", &ck, checkpoint::SIG_TYPE_ED25519);
    let w_known = known("w1", &wk, checkpoint::SIG_TYPE_COSIGNATURE_V1);
    let impostor = known("ck", &other, checkpoint::SIG_TYPE_ED25519);
    bus.cfg.auditors = vec!["auditor".into()];
    bus.cfg.checkpoint_key = Some(ck_known.clone());
    bus.cfg.witness_keys = vec![w_known.clone()];

    let r = block_on(bus.handle(
        "enrol",
        &testkit::request(
            BUS,
            &alice,
            Args::Enrol {
                entry: testkit::enrol_entry(BUS, &adm, &carol, T0),
            },
            1,
            T0,
        ),
        T0,
        "t",
    ));
    assert!(r.ok, "{r:?}");

    // The auditor checkpoints the ledger; the witness cosigns, so the note is witnessable.
    let leaves: Vec<Vec<u8>> = {
        let n = block_on(bus.ledger.head()).unwrap().map(|(i, _)| i + 1).unwrap();
        block_on(bus.ledger.range(0, n))
            .unwrap()
            .into_iter()
            .map(|(_, _, b)| b)
            .collect()
    };
    let refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
    let cp = Checkpoint {
        origin: Checkpoint::origin_for(BUS),
        size: leaves.len() as u64,
        root: plasma_core_crypto::hash::merkle_root(&refs),
        extensions: vec![],
    };
    let note = checkpoint::cosign(&checkpoint::sign(&cp.text(), "ck", &ck).unwrap(), "w1", &wk, T0 as u64).unwrap();
    let r = block_on(bus.handle(
        "checkpoint_put",
        &testkit::request(BUS, &auditor, Args::CheckpointPut { note }, 2, T0),
        T0,
        "t",
    ));
    assert!(r.ok, "{r:?}");

    Rig {
        boot: registry::entry_hash(&adm.bootstrap),
        me: Identity::new("alice", alice.sk.clone()),
        ck: checkpoint::verifier_key(&ck_known),
        witness: checkpoint::verifier_key(&w_known),
        impostor: checkpoint::verifier_key(&impostor),
        bus,
    }
}

/// `provisional` for carol's chain under the given pins: empty means final.
fn provisional_for_carol(bus: &mut TestBus, me: &Identity, pins: &Pins) -> usize {
    let mut journal = Journal::in_memory().unwrap();
    let mut view = ClientView::load(&journal, pins).unwrap();
    let mut link = InProc { bus };
    let s = view
        .refresh(&mut link, me, pins, "carol", &mut journal, T0 + 1)
        .unwrap();
    assert_eq!(s.hashes.len(), 1, "carol's chain is her enrolment");
    assert_eq!(s.is_final(&s.hashes[0]), s.provisional.is_empty());
    s.provisional.len()
}

#[test]
fn an_entry_is_final_only_under_a_pinned_checkpoint() {
    let mut r = rig();
    let pinned = home_with("pinned", r.boot, Some(&r.ck), &[&r.witness]);
    let set = Settings::resolve(pinned.clone(), &Flags::default()).unwrap();
    assert_eq!(set.checkpoint_key.as_ref().unwrap().name, "ck");
    assert_eq!(set.witness_keys.len(), 1);
    assert!(!set.finality_note().contains("UNREACHABLE"), "{}", set.finality_note());
    assert_eq!(
        provisional_for_carol(&mut r.bus, &r.me, &pins_of(&pinned)),
        0,
        "with both pins, the witnessed checkpoint covers carol's entry"
    );

    // The old behaviour, now only reachable by configuring it: nothing to verify a note against,
    // so the same entry under the same bus stays provisional — and the sidecar says so.
    let bare = home_with("bare", r.boot, None, &[]);
    let set = Settings::resolve(bare.clone(), &Flags::default()).unwrap();
    assert!(set.checkpoint_key.is_none() && set.witness_keys.is_empty());
    assert!(set.finality_note().contains("UNREACHABLE"), "{}", set.finality_note());
    assert_eq!(provisional_for_carol(&mut r.bus, &r.me, &pins_of(&bare)), 1);

    // Half-pinned is unreachable too, and says which half is missing.
    let half = home_with("half", r.boot, Some(&r.ck), &[]);
    let note = Settings::resolve(half.clone(), &Flags::default())
        .unwrap()
        .finality_note();
    assert!(
        note.contains("UNREACHABLE") && note.contains("no witness_keys"),
        "{note}"
    );
    assert_eq!(provisional_for_carol(&mut r.bus, &r.me, &pins_of(&half)), 1);
}

#[test]
fn a_wrong_pin_fails_closed() {
    let mut r = rig();

    // Well-formed, right name, wrong key: the note is signed, but not by the key this sidecar
    // trusts. The entry stays provisional; it is never accepted as "signed by somebody".
    let wrong = home_with("wrong-ck", r.boot, Some(&r.impostor), &[&r.witness]);
    let set = Settings::resolve(wrong.clone(), &Flags::default()).unwrap();
    assert!(!set.finality_note().contains("UNREACHABLE"), "a pin is configured");
    assert_eq!(
        provisional_for_carol(&mut r.bus, &r.me, &pins_of(&wrong)),
        1,
        "a checkpoint key that did not sign the note must not make anything final"
    );

    // The same on the witness side: the checkpoint key signed, but the pinned witness did not
    // cosign, so the note is unwitnessed as far as this sidecar is concerned.
    let wrong_w = home_with("wrong-w", r.boot, Some(&r.ck), &[&r.impostor]);
    assert_eq!(provisional_for_carol(&mut r.bus, &r.me, &pins_of(&wrong_w)), 1);

    // A pin that does not parse is a refusal at resolve time, naming the pin — a typo must not
    // degrade quietly into "no finality configured".
    let typo = {
        let mut k = r.ck.clone();
        let last = k.pop().unwrap();
        k.push(if last == 'A' { 'B' } else { 'A' });
        k
    };
    let e = refusal(Settings::resolve(
        home_with("typo", r.boot, Some(&typo), &[&r.witness]),
        &Flags::default(),
    ));
    assert!(e.contains("checkpoint_key"), "{e}");
    let e = refusal(Settings::resolve(
        home_with("typo-w", r.boot, Some(&r.ck), &["w1+00+AAAA"]),
        &Flags::default(),
    ));
    assert!(e.contains("witness_keys"), "{e}");
}

/// The strict-TOML parser refuses the new keys with the wrong shape rather than ignoring them:
/// a `witness_keys = "one"` that was silently dropped would read as "no witness pinned".
#[test]
fn the_pins_are_typed_in_config_toml() {
    let home = tmp("typed");
    std::fs::write(home.join("config.toml"), "witness_keys = \"w1\"\n").unwrap();
    let e = refusal(Settings::resolve(home, &Flags::default()));
    assert!(e.contains("witness_keys") && e.contains("list"), "{e}");

    let home = tmp("typed2");
    std::fs::write(home.join("config.toml"), "checkpoint_key = [\"ck\"]\n").unwrap();
    let e = refusal(Settings::resolve(home, &Flags::default()));
    assert!(e.contains("checkpoint_key") && e.contains("string"), "{e}");
}
