// SPDX-License-Identifier: AGPL-3.0-only

//! The shared rig for the signer's tests: one in-process bus on one clock, two enrolled
//! identities from the testkit's fixed seeds, key files at 0600, and a `Signer` that can be
//! restarted on the same journal file — which is how a crash is tested without crashing.
#![allow(dead_code)]

use ciborium::Value;
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use plasma_core_client::bus::{self, BusLink};
use plasma_core_client::journal::Journal;
use plasma_core_client::keys::{KEM_FILE, Keys, SIG_FILE};
use plasma_core_client::registry_view::Pins;
use plasma_core_client::signer::{Error, KillPoint, SendOpts, Signer};
use plasma_core_core::testkit::{self, TestBus};
use plasma_core_proto::registry;
use plasma_core_store::{BlobStore, LedgerStore, RegistryStore, block_on};

pub const BUS: &str = "testbus";
pub const T0: i64 = 1_800_000_000;

/// What the link does with the next call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Knob {
    Live,
    /// No reply at all (the bus is unreachable).
    Down,
    /// Answer `send` with this error code, whatever the bus would have said.
    ForceSend(&'static str),
    /// Answer `send` with this error code and this detail.
    ForceRefusal(&'static str, &'static str),
    /// `FakeTxnState` until the next `send`, which is answered as `ForceRefusal`; then `Live`.
    /// The chain really moved, the first plan missed it, and the bus says why it refused.
    MissThenRefuse(&'static str, &'static str),
    /// Answer `txn_state` with "nothing has happened in this transaction".
    FakeTxnState,
    /// A lying bus: it stores what it is sent and answers `step_taken`, and its `txn_state`
    /// says nothing has happened.
    Lying,
    /// Answer `send` with `seq_gap`, and answer `txn_state` from the live bus with its count of
    /// the caller's own envelopes (key 3) replaced by this number.
    SeqGapBusCounts(u64),
    /// `FakeTxnState` for the next `txn_state` only, then `Live`: a resync that missed a step
    /// another party took a moment ago.
    FakeTxnStateOnce,
    /// Answer `audit_key_info` with an empty set, as a bus whose auditor keys differ would.
    EmptyAuditSet,
    /// Let the bus handle `send` as usual, then answer with bytes that are not CBOR: a step the
    /// bus accepted whose reply the client cannot read (a proxy's 5xx page, a torn body).
    GarbageSend,
}

/// An in-process link to one shared bus, on one shared clock.
#[derive(Clone)]
pub struct InProc {
    pub bus: Rc<RefCell<TestBus>>,
    pub clock: Rc<Cell<i64>>,
    pub knob: Rc<Cell<Knob>>,
    /// The transport verdict of the last call, as [`HttpLink`](plasma_core_client::bus::HttpLink)
    /// keeps it: the health record is only authoritative over a link that reports one.
    pub reachable: Rc<Cell<Option<bool>>>,
    /// How many `send` calls reached the link, refused or not.
    pub sends: Rc<Cell<u32>>,
    /// A-253: how many `status_set` calls reached the link.
    pub status_sets: Rc<Cell<u32>>,
}

pub fn cbor(v: &Value) -> Vec<u8> {
    let mut b = Vec::new();
    ciborium::ser::into_writer(v, &mut b).unwrap();
    b
}
pub fn int(i: i128) -> Value {
    Value::Integer(i.try_into().unwrap())
}

impl BusLink for InProc {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, bus::Error> {
        self.reachable.set(Some(self.knob.get() != Knob::Down));
        if op == "status_set" {
            self.status_sets.set(self.status_sets.get() + 1);
        }
        if op == "send" {
            self.sends.set(self.sends.get() + 1);
        }
        match self.knob.get() {
            Knob::Down => return Err(bus::Error::Http("link down".into())),
            k @ (Knob::ForceSend(_) | Knob::ForceRefusal(..) | Knob::MissThenRefuse(..)) if op == "send" => {
                let (code, detail) = match k {
                    Knob::ForceRefusal(code, detail) => (code, detail),
                    Knob::MissThenRefuse(code, detail) => {
                        self.knob.set(Knob::Live);
                        (code, detail)
                    }
                    Knob::ForceSend(code) => (code, "forced"),
                    _ => unreachable!(),
                };
                return Ok(cbor(&Value::Map(vec![
                    (int(1), Value::Bool(false)),
                    (
                        int(2),
                        Value::Map(vec![
                            (int(1), Value::Text(code.into())),
                            (int(2), Value::Text(detail.into())),
                        ]),
                    ),
                ])));
            }
            Knob::Lying if op == "send" => {
                let now = self.clock.get();
                let _ = block_on(self.bus.borrow_mut().handle(op, request, now, "test"));
                return Ok(cbor(&Value::Map(vec![
                    (int(1), Value::Bool(false)),
                    (
                        int(2),
                        Value::Map(vec![
                            (int(1), Value::Text("step_taken".into())),
                            (int(2), Value::Text("race".into())),
                        ]),
                    ),
                ])));
            }
            k @ (Knob::FakeTxnState | Knob::FakeTxnStateOnce | Knob::MissThenRefuse(..) | Knob::Lying)
                if op == "txn_state" =>
            {
                if k == Knob::FakeTxnStateOnce {
                    self.knob.set(Knob::Live);
                }
                return Ok(cbor(&Value::Map(vec![
                    (int(1), Value::Bool(true)),
                    (
                        int(2),
                        Value::Map(vec![
                            (int(1), int(0)),
                            (int(2), Value::Null),
                            (int(3), int(0)),
                            (
                                int(4),
                                Value::Array(vec![Value::Text("alice".into()), Value::Text("bob".into())]),
                            ),
                            (int(5), Value::Null),
                        ]),
                    ),
                ])));
            }
            Knob::SeqGapBusCounts(_) if op == "send" => {
                return Ok(cbor(&Value::Map(vec![
                    (int(1), Value::Bool(false)),
                    (
                        int(2),
                        Value::Map(vec![
                            (int(1), Value::Text("seq_gap".into())),
                            (int(2), Value::Text("forced".into())),
                        ]),
                    ),
                ])));
            }
            Knob::SeqGapBusCounts(n) if op == "txn_state" => {
                let now = self.clock.get();
                let live = block_on(self.bus.borrow_mut().handle(op, request, now, "test")).to_cbor();
                let mut v: Value = ciborium::de::from_reader(live.as_slice()).unwrap();
                let Value::Map(top) = &mut v else {
                    panic!("reply is not a map")
                };
                let Some((_, Value::Map(m))) = top.iter_mut().find(|(k, _)| *k == int(2)) else {
                    panic!("txn_state reply has no result map")
                };
                let slot = m.iter_mut().find(|(k, _)| *k == int(3)).expect("key 3");
                slot.1 = int(n as i128);
                return Ok(cbor(&v));
            }
            Knob::EmptyAuditSet if op == "audit_key_info" => {
                return Ok(cbor(&Value::Map(vec![
                    (int(1), Value::Bool(true)),
                    (int(2), Value::Map(vec![(int(1), Value::Array(vec![]))])),
                ])));
            }
            _ => {}
        }
        let now = self.clock.get();
        let mut b = self.bus.borrow_mut();
        let reply = block_on(b.handle(op, request, now, "test")).to_cbor();
        if self.knob.get() == Knob::GarbageSend && op == "send" {
            return Ok(b"<html>502 Bad Gateway</html>".to_vec());
        }
        Ok(reply)
    }

    fn last_reachable(&self) -> Option<bool> {
        self.reachable.get()
    }
}

pub struct World {
    pub link: InProc,
    pub pins: Pins,
    pub dir: PathBuf,
}

/// A bus with alice and bob enrolled from the testkit's fixed seeds, and a clean directory for
/// their key files and journals.
pub fn world(tag: &str) -> World {
    world_of(tag, false)
}

/// The same bus with carol (seed 3) enrolled as well: a transaction with three parties.
#[allow(dead_code)] // each test binary compiles the rig; not every one fans out
pub fn world3(tag: &str) -> World {
    world_of(tag, true)
}

fn world_of(tag: &str, carol: bool) -> World {
    let adm = testkit::admins(BUS, T0 - 86_400);
    let alice = testkit::ident("alice", 1);
    let bob = testkit::ident("bob", 2);
    let carol_id = testkit::ident("carol", 3);
    let mut who = vec![&alice, &bob];
    if carol {
        who.push(&carol_id);
    }
    let bus = block_on(testkit::bus_with(BUS, &adm, &who, T0 - 3600, T0 - 3600));
    let dir = std::env::temp_dir().join(format!("plasma-core-signer-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    World {
        link: InProc {
            bus: Rc::new(RefCell::new(bus)),
            clock: Rc::new(Cell::new(T0)),
            knob: Rc::new(Cell::new(Knob::Live)),
            reachable: Rc::new(Cell::new(None)),
            sends: Rc::new(Cell::new(0)),
            status_sets: Rc::new(Cell::new(0)),
        },
        pins: Pins {
            bus_id: BUS.into(),
            bootstrap: registry::entry_hash(&adm.bootstrap),
            checkpoint_key: None,
            witness_keys: vec![],
        },
        dir,
    }
}

/// The key files for a testkit identity (`ident` uses one byte for both seeds), 0600.
pub fn keys_for(dir: &Path, who: &str, seed: u8) -> Keys {
    let d = dir.join(who);
    if !d.join(SIG_FILE).exists() {
        std::fs::create_dir_all(&d).unwrap();
        for f in [SIG_FILE, KEM_FILE] {
            let p = d.join(f);
            std::fs::write(&p, format!("{}\n", hex::encode([seed; 32]))).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
    }
    Keys::load(&d).unwrap()
}

/// Start (or restart) a signer on its own journal file; the clock is the world's.
pub fn signer(w: &World, who: &'static str, seed: u8) -> Signer<InProc> {
    let keys = keys_for(&w.dir, who, seed);
    let journal = Journal::open(&w.dir.join(format!("{who}.sqlite"))).unwrap();
    let mut s = Signer::new(w.link.clone(), keys, who, w.pins.clone(), journal).unwrap();
    let clock = w.link.clock.clone();
    s.set_clock(Box::new(move || clock.get()));
    s
}

/// Land an admin `revoke` on `who`'s own chain, as the operator's two admin keys would (§9.2).
///
/// It is appended straight to the bus's registry store rather than driven through an `admin`
/// request, because the admin path is M5's: what a client test needs is the *entry* being there
/// the next time it refreshes its own subject (§9.6 self-watch).
pub fn admin_revoke(w: &World, who: &'static str, reason: &str, ts: i64) {
    let adm = testkit::admins(BUS, T0 - 86_400);
    let id = testkit::ident(who, if who == "alice" { 1 } else { 2 });
    let enrol = testkit::enrol_entry(BUS, &adm, &id, T0 - 3600);
    let e = testkit::admin_entry(
        BUS,
        &adm,
        who,
        registry::Body::Revoke { reason: reason.into() },
        registry::entry_hash(&enrol),
        ts,
    );
    block_on(w.link.bus.borrow_mut().registry.append_entry(
        who,
        registry::entry_hash(&e),
        e,
        Some(registry::entry_hash(&enrol)),
    ))
    .unwrap();
}

/// Admin entries on `who`'s chain after its enrolment, in order, each signed by both admins.
/// The chain is rebuilt from the enrolment (signing is deterministic) and only `ops[from..]`
/// are appended, so a test can add to a chain it built earlier.
pub fn admin_ops(w: &World, who: &'static str, ops: Vec<(registry::Body, i64)>, from: usize) {
    let adm = testkit::admins(BUS, T0 - 86_400);
    let id = testkit::ident(who, if who == "alice" { 1 } else { 2 });
    let mut prev = testkit::enrol_entry(BUS, &adm, &id, T0 - 3600);
    for (i, (body, ts)) in ops.into_iter().enumerate() {
        let e = testkit::admin_entry(BUS, &adm, who, body, registry::entry_hash(&prev), ts);
        if i < from {
            prev = e;
            continue;
        }
        block_on(w.link.bus.borrow_mut().registry.append_entry(
            who,
            registry::entry_hash(&e),
            e.clone(),
            Some(registry::entry_hash(&prev)),
        ))
        .unwrap();
        prev = e;
    }
}

pub fn kill_at(point: KillPoint) -> Box<dyn FnMut(KillPoint) -> Result<(), Error>> {
    Box::new(move |p| if p == point { Err(Error::Killed(p)) } else { Ok(()) })
}

pub fn ledger_len(w: &World) -> u64 {
    block_on(w.link.bus.borrow().ledger.head())
        .unwrap()
        .map(|(i, _)| i + 1)
        .unwrap_or(0)
}

pub fn stored_envelope(w: &World, msg_id: &[u8; 32]) -> Option<Vec<u8>> {
    block_on(w.link.bus.borrow().blobs.get(msg_id)).unwrap()
}

pub fn request_opts(txn: Option<[u8; 16]>, deadline: i64) -> SendOpts {
    SendOpts {
        txn,
        deadline: Some(deadline),
        ..Default::default()
    }
}
