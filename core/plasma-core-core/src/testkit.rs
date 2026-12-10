// SPDX-License-Identifier: AGPL-3.0-only

//! Test fixtures shared by the bus's own tests and by clients that need an in-process bus
//! (the checkpoint signer, the sidecar): development identities from fixed seeds, an admin set
//! with its bootstrap entry, enrolments, a bus over the in-memory stores, signed requests and
//! plain `ctl` envelopes. Feature `testkit`; never part of a deployment build.

use crate::bus::{Bus, Config};
use ed25519_dalek::SigningKey;
use plasma_core_crypto::kem::{Default as Kem, HybridKem};
use plasma_core_proto::header::{Enc, Header};
use plasma_core_proto::registry::{
    self, Admin, Body, Entry as RegEntry, RegOp, cose_key_ed25519, cose_key_xwing, kid_of, make_pop, sign_entry,
};
use plasma_core_proto::request::{Args, Request};
use plasma_core_proto::{Kind, Message, Rcp, Typ};
use plasma_core_store::mem::{MemBlob, MemCounter, MemLedger, MemPayload, MemQueue, MemRegistry};
use plasma_core_store::{BlobStore, CounterStore, LedgerStore, QueueStore, RegistryStore};

/// A development identity: signing key, its kid, the COSE keys it enrols with.
pub struct Id {
    pub name: &'static str,
    pub sk: SigningKey,
    pub kid: [u8; 16],
    pub sig_cose: Vec<u8>,
    pub kem_cose: Vec<u8>,
}

/// An identity from explicit seeds (the signing seed and the X-Wing seed).
pub fn ident_from(name: &'static str, sig_seed: [u8; 32], kem_seed: [u8; 32]) -> Id {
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

/// An identity from one byte: `[seed; 32]` signs, `[seed; 32]` also seeds the KEM key.
pub fn ident(name: &'static str, seed: u8) -> Id {
    ident_from(name, [seed; 32], [seed; 32])
}

/// The operator's two admin keys (t = 2) and the pinned bootstrap entry.
pub struct Admins {
    pub a0: Id,
    pub a1: Id,
    pub bootstrap: Vec<u8>,
}

pub fn admins(bus_id: &str, ts: i64) -> Admins {
    admins_with_roster(bus_id, ts, None)
}

/// [`admins`], with the bootstrap pinning an A-139 S8 roster hash (a moved bus).
pub fn admins_with_roster(bus_id: &str, ts: i64, roster: Option<[u8; 32]>) -> Admins {
    let a0 = ident("admin0", 0xa1);
    let a1 = ident("admin1", 0xa2);
    let e = RegEntry {
        op: RegOp::Admins,
        subject: registry::SUBJECT_ADMINS.into(),
        body: Body::Admins {
            roster,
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
        ts,
        by: vec!["admin0".into(), "admin1".into()],
    };
    let bootstrap = sign_entry(&e, bus_id, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap();
    Admins { a0, a1, bootstrap }
}

/// An `enrol` entry for `id`, signed by both admins.
pub fn enrol_entry(bus_id: &str, adm: &Admins, id: &Id, ts: i64) -> Vec<u8> {
    let pop = make_pop(&id.sk, id.name, &id.kid, &kid_of(&id.kem_cose), ts, bus_id).unwrap();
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
    sign_entry(&e, bus_id, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap()
}

/// A `carry` entry for `id` under `roster` (A-139 S8), signed by both admins and no PoP.
pub fn carry_entry(bus_id: &str, adm: &Admins, id: &Id, roster: [u8; 32], ts: i64) -> Vec<u8> {
    let e = RegEntry {
        op: RegOp::Carry,
        subject: id.name.into(),
        body: Body::Carry {
            sig_key: id.sig_cose.clone(),
            kem_key: id.kem_cose.clone(),
            roster,
        },
        prev: None,
        ts,
        by: vec!["admin0".into(), "admin1".into()],
    };
    sign_entry(&e, bus_id, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap()
}

/// An admin-signed entry on an existing subject's chain — a `suspend`, `revoke`, `revoke_key`
/// or `recover` (§9.2). `prev` is the hash of the entry it follows, because a chain is a chain:
/// the caller knows which entry it is extending, and the verifier will not take a guess.
///
/// This is what lets a client test the §9.6 self-watch: an entry on *my own* subject that I did
/// not sign is the one registry event a signer must stop signing over.
pub fn admin_entry(bus_id: &str, adm: &Admins, subject: &str, body: Body, prev: [u8; 32], ts: i64) -> Vec<u8> {
    let e = RegEntry {
        op: body.op(),
        subject: subject.into(),
        body,
        prev: Some(prev),
        ts,
        by: vec!["admin0".into(), "admin1".into()],
    };
    sign_entry(&e, bus_id, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap()
}

/// A bus over the in-memory stores, but for the counters, which a test may replace.
pub type BusOver<C> = Bus<MemQueue, MemBlob, MemPayload, MemLedger, C, MemRegistry>;
pub type TestBus = BusOver<MemCounter>;

/// A bus over the in-memory stores whose registry log holds the admins bootstrap and one
/// enrol entry per identity (enrolled at `enrol_ts`), with the queue's nonce epoch at `epoch`.
pub async fn bus_with(bus_id: &str, adm: &Admins, ids: &[&Id], enrol_ts: i64, epoch: i64) -> TestBus {
    bus_over(bus_id, adm, ids, enrol_ts, epoch, MemCounter::default()).await
}

/// [`bus_with`], counting unauthenticated failures in `counters`.
pub async fn bus_over<C: CounterStore>(
    bus_id: &str,
    adm: &Admins,
    ids: &[&Id],
    enrol_ts: i64,
    epoch: i64,
    counters: C,
) -> BusOver<C> {
    let stores = (
        MemQueue::with_epoch(epoch),
        MemBlob::default(),
        MemLedger::default(),
        counters,
    );
    bus_stores(bus_id, adm, ids, enrol_ts, stores).await
}

/// [`bus_with`] over the given queue, blob, ledger and counter stores (payloads and registry stay
/// in memory): the seam for tests that put a fault in front of a store.
pub async fn bus_stores<Q: QueueStore, B: BlobStore, L: LedgerStore, C: CounterStore>(
    bus_id: &str,
    adm: &Admins,
    ids: &[&Id],
    enrol_ts: i64,
    (queue, blobs, ledger, counters): (Q, B, L, C),
) -> Bus<Q, B, MemPayload, L, C, MemRegistry> {
    let mut reg = MemRegistry::default();
    // F-215 D2: what testkit writes straight to the registry is its bootstrap, exempt the
    // same way the deployment's bootstrap_entries are
    let mut exempt = vec![registry::entry_hash(&adm.bootstrap)];
    reg.append_entry(
        registry::SUBJECT_ADMINS,
        registry::entry_hash(&adm.bootstrap),
        adm.bootstrap.clone(),
        None,
    )
    .await
    .unwrap();
    for id in ids {
        let e = enrol_entry(bus_id, adm, id, enrol_ts);
        exempt.push(registry::entry_hash(&e));
        reg.append_entry(id.name, registry::entry_hash(&e), e, None)
            .await
            .unwrap();
    }
    let mut cfg = Config::new(bus_id, registry::entry_hash(&adm.bootstrap));
    cfg.bootstrap_exempt = exempt;
    // the per-request tick is off in the fixture so that a test's own sweeps and store
    // counts are the only ones; the tick's tests turn it on
    cfg.tick_period_s = 0;
    Bus::new(
        cfg,
        SigningKey::from_bytes(&[0xee; 32]),
        (queue, blobs, MemPayload::default(), ledger, counters, reg),
    )
}

/// A signed §7 request from `id` with a fixed nonce byte (tests choose distinct ones).
pub fn request(bus_id: &str, id: &Id, args: Args, nonce: u8, ts: i64) -> Vec<u8> {
    request_att(bus_id, id, args, nonce, ts, None)
}

/// [`request`] with an `att` field (§7.3).
pub fn request_att(bus_id: &str, id: &Id, args: Args, nonce: u8, ts: i64, att: Option<Vec<u8>>) -> Vec<u8> {
    request_under(bus_id, id, args, nonce, ts, att, None)
}

/// [`request_att`] signed under `purpose` instead of the op's own domain label (`None` keeps it).
/// For tests that cross a domain label on purpose (A-253).
pub fn request_under(
    bus_id: &str,
    id: &Id,
    args: Args,
    nonce: u8,
    ts: i64,
    att: Option<Vec<u8>>,
    purpose: Option<&str>,
) -> Vec<u8> {
    let r = Request {
        snd: id.name.into(),
        nonce: [nonce; 16],
        ts,
        args,
        att,
    };
    plasma_core_crypto::sign::sign1(
        &id.sk,
        &id.kid,
        &plasma_core_crypto::sign::content_type("req"),
        &plasma_core_crypto::domain(
            bus_id,
            purpose.unwrap_or_else(|| plasma_core_proto::request::request_purpose(r.op())),
        ),
        &r.encode().unwrap(),
    )
    .unwrap()
}

/// A plain (unsealed) `ctl` message from `from` to `to`'s inbox.
#[allow(clippy::too_many_arguments)]
pub fn ctl(
    bus_id: &str,
    from: &Id,
    to: &str,
    txn: [u8; 16],
    step: u64,
    seq: u64,
    psh: Option<[u8; 32]>,
    body: &[u8],
    nonce: u8,
    ts: i64,
) -> Message {
    ctl_with(bus_id, from, to, txn, step, seq, psh, body, nonce, ts, |_| {})
}

/// As [`ctl`], with the header edited before it is signed (kind, refs, deadline).
#[allow(clippy::too_many_arguments)]
pub fn ctl_with(
    bus_id: &str,
    from: &Id,
    to: &str,
    txn: [u8; 16],
    step: u64,
    seq: u64,
    psh: Option<[u8; 32]>,
    body: &[u8],
    nonce: u8,
    ts: i64,
    edit: impl FnOnce(&mut Header),
) -> Message {
    signed_with(
        bus_id,
        from,
        to,
        txn,
        step,
        seq,
        psh,
        body,
        nonce,
        ts,
        Typ::Ctl,
        None,
        edit,
    )
}

/// A `msg` (always sealed, §6.2) carrying `enc` as given; the body bytes are not checked here,
/// so a test can hand the bus a well-formed or a malformed frame.
#[allow(clippy::too_many_arguments)]
pub fn msg(bus_id: &str, from: &Id, to: &str, txn: [u8; 16], enc: Enc, body: &[u8], nonce: u8, ts: i64) -> Message {
    signed(bus_id, from, to, txn, 1, 1, None, body, nonce, ts, Typ::Msg, Some(enc))
}

/// As [`msg`], with the header edited before it is signed (kind, refs).
#[allow(clippy::too_many_arguments)]
pub fn msg_with(
    bus_id: &str,
    from: &Id,
    to: &str,
    txn: [u8; 16],
    enc: Enc,
    body: &[u8],
    nonce: u8,
    ts: i64,
    edit: impl FnOnce(&mut Header),
) -> Message {
    signed_with(
        bus_id,
        from,
        to,
        txn,
        1,
        1,
        None,
        body,
        nonce,
        ts,
        Typ::Msg,
        Some(enc),
        edit,
    )
}

/// `m` re-signed with its header's `enc` stripped (`null`), bypassing the strict encoder: the
/// shape header validation must refuse.
pub fn strip_enc(bus_id: &str, from: &Id, m: Message) -> Message {
    let mut h = plasma_core_proto::message::parse_envelope(&m.envelope).unwrap().header;
    h.enc = None;
    let env = plasma_core_crypto::sign::sign1(
        &from.sk,
        &from.kid,
        &plasma_core_crypto::sign::content_type("msg"),
        &plasma_core_crypto::domain(bus_id, "msg"),
        &plasma_core_crypto::canonical::encode(&h.to_value()).unwrap(),
    )
    .unwrap();
    Message { envelope: env, ..m }
}

#[allow(clippy::too_many_arguments)]
fn signed(
    bus_id: &str,
    from: &Id,
    to: &str,
    txn: [u8; 16],
    step: u64,
    seq: u64,
    psh: Option<[u8; 32]>,
    body: &[u8],
    nonce: u8,
    ts: i64,
    typ: Typ,
    enc: Option<Enc>,
) -> Message {
    signed_with(bus_id, from, to, txn, step, seq, psh, body, nonce, ts, typ, enc, |_| {})
}

/// The one signer both `ctl_with` and `signed` end in: the header is built, handed to `edit`,
/// then signed. A-135 kept the edit hook; §6.2 added `typ`/`enc`, so the merged helper takes both.
#[allow(clippy::too_many_arguments)]
fn signed_with(
    bus_id: &str,
    from: &Id,
    to: &str,
    txn: [u8; 16],
    step: u64,
    seq: u64,
    psh: Option<[u8; 32]>,
    body: &[u8],
    nonce: u8,
    ts: i64,
    typ: Typ,
    enc: Option<Enc>,
    edit: impl FnOnce(&mut Header),
) -> Message {
    let mut h = Header {
        typ,
        snd: from.name.into(),
        rcp: Rcp::Inbox(to.into()),
        txn,
        step,
        seq,
        nonce: [nonce; 16],
        ts,
        kind: Kind::Fyi,
        class: None,
        bh: plasma_core_crypto::sha256(body),
        blen: body.len() as u64,
        psh,
        enc,
        bct: Some("text/plain".into()),
        refs: vec![],
        deadline: None,
        reply_to: None,
        att: None,
        rcpt: false,
        tpc: None,
    };
    edit(&mut h);
    let env = plasma_core_crypto::sign::sign1(
        &from.sk,
        &from.kid,
        &plasma_core_crypto::sign::content_type("msg"),
        &plasma_core_crypto::domain(bus_id, "msg"),
        &h.encode().unwrap(),
    )
    .unwrap();
    Message {
        envelope: env,
        body: Some(body.to_vec()),
    }
}
