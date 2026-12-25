// SPDX-License-Identifier: AGPL-3.0-only

//! The bus functions over the store traits (design docs/design/m2-bus-core.md): `send`,
//! `pickup`, `ack`, `nack`, `txn_state`, `inbox_summary`, with every §7.4 effect (counters,
//! `deny`/`security`/`deny_summary` entries) and the §8.5 lease rules. Pure decisions come from
//! `plasma_core_proto::{validate, send}`; this module owns the writes and their order (D2).
//!
//! Scope: inboxes only (subscriptions and shared queues are M5 / 1.x); the registry view is
//! rebuilt from the registry log on every request (see `Bus`); M3 added `ledger_get`,
//! `checkpoint_put`, `verify` and proofs; `subscribe`/`unsubscribe`/`checkin` answer
//! `not_implemented` until M5.

use crate::call::{Forward, NoForward};
use crate::pairs;
use crate::quiesce::{self, Journal, Row, Slot, Who};
use crate::refusals::{self, Source};
use crate::space_call::NoSpaces;
use crate::view::{LogView, ViewError};
use ciborium::Value;
use ed25519_dalek::SigningKey;
use plasma_core_crypto::framing::Frame;
use plasma_core_proto::checkpoint::{self, Checkpoint, Known};
use plasma_core_proto::header::{EncForm, Header};
use plasma_core_proto::ledger::space as lsp;
use plasma_core_proto::ledger::{self, Entry, Ev, UNAUTHENTICATED};
use plasma_core_proto::message::parse_envelope;
use plasma_core_proto::registry::{self, RegOp};
use plasma_core_proto::request::{Args, Channel};
use plasma_core_proto::send::{self as sendp, ChainState, Classification, Existing};
use plasma_core_proto::svc;
use plasma_core_proto::validate::{self, Authenticated, IdentityStatus, RegistryView, Reject};
use plasma_core_proto::{Message, Rcp};
use plasma_core_store::SpaceStore;
use plasma_core_store::{
    BlobStore, ChannelStats, ClosedCounter, CounterStore, LedgerStore, PayloadStore, QueueStore, QuiesceWrite,
    RegistryStore, RowWrite, StepRecord, StoreError, StoredKey,
};

/// Deployment settings with the protocol defaults (§8.5, §7.2).
#[derive(Debug, Clone)]
pub struct Config {
    pub bus_id: String,
    pub lease_s: i64,
    pub nonce_ttl_s: i64,
    pub max_deliveries: u32,
    /// §8.5 `dead_after` from `send` (default 24 h); extended to the envelope's `deadline` when later.
    pub dead_after_s: i64,
    /// F4 cutover gate: `hold` answers `not_implemented` (v5.2 behaviour) until this is set.
    /// Flipped last, after every ledger verifier is on v5.3 (contract v5.3 note, protocol.md).
    pub hold_enabled: bool,
    /// A-304: `topic_op` refuses every topic and cubby action with `not_implemented` until this is
    /// set. The work-log flag opens one topic key and does nothing without it.
    pub topics_enabled: bool,
    /// `entry_hash` of the `admins` bootstrap entry (§9.4), pinned in deployment config.
    pub bootstrap_pin: [u8; 32],
    /// Identities allowed to call `ledger_get` and `checkpoint_put` (§10.3). Empty admits nobody.
    pub auditors: Vec<String>,
    /// A-167: identities allowed to call `quiesce`, `unquiesce` and `advance`. Empty admits nobody.
    pub switchers: Vec<String>,
    /// A-167: the slot this backend serves; the gate reads its row. `None` is never gated.
    pub slot: Option<Slot>,
    /// The pinned checkpoint key (§10.3). `None` means no checkpoint is ever accepted.
    pub checkpoint_key: Option<Known>,
    /// Pinned witness keys (§10.4). Empty means no checkpoint is ever witnessed.
    pub witness_keys: Vec<Known>,
    /// The key that signs what the bus forwards to an adaptor (A-119 contract §5.2). Used for
    /// nothing else and never the ledger key; `None` means no call is ever forwarded.
    pub forward_key: Option<SigningKey>,
    /// `(service, adaptor address)`. Deployment config, never a registry field (contract §12).
    pub services: Vec<(String, String)>,
    /// Contract §10: calls a minute per identity per service, and calls in flight per service.
    pub call_reads_per_min: u64,
    pub call_writes_per_min: u64,
    pub call_in_flight: u64,
    /// F-215 D2: the `entry_hash` of every registry entry applied at bootstrap, hashed as
    /// applied. They have no ledger entry by design, so the reconcile skips their mapping
    /// only (cond 7: every chain check still runs). Exact hashes, never a subject.
    pub bootstrap_exempt: Vec<[u8; 32]>,
    /// A-135: the mode of each before-hook check. Every check ships warn-only.
    pub hook_modes: crate::hooks::Modes,
    /// A-135: senders the sender check and the freeze never stop, besides the admins.
    pub hook_pinned: Vec<String>,
    /// A-135 M4: seconds an accepted work message may sit with no ack and no defer before
    /// its sender is told it is stuck.
    /// A-135 M5: the least seconds between two runs of the host's housekeeping
    /// ([`Bus::tick`]): the timer sweep and the freeze record check. 0 turns it off.
    pub tick_period_s: i64,
    /// The most batches of 64 one tick sweeps per timer list: the tick rides somebody's
    /// request, so a long backlog is worked off over several periods, not in one call.
    pub tick_batches: usize,
    pub ack_timer_s: i64,
    /// A-135 M4: seconds a picked-up work message may stay unacked before its sender is told.
    pub read_timer_s: i64,
    /// §6.4: how the bus treats audited inbox sends. The only audit knob in deployment config.
    pub audit_mode: AuditMode,
    /// §6.4: who may call `audit_key_get` and `audit_get`; a subset of `auditors`, empty by
    /// default.
    pub audit_readers: Vec<String>,
    /// §6.4 `audit_canary`: in `accept`, the agents whose signers frame. A framed inbox send whose
    /// sender or recipient is outside it is `bad_header`. Empty in `accept` frames nothing.
    /// Ignored in `off` and `required`.
    pub audit_canary: std::collections::BTreeSet<String>,
    /// A-253: seconds after which a status row counts as silent (default 1800).
    pub status_silent_s: i64,
}

/// §6.4 `audit_mode`. `Off` is today's behaviour and the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditMode {
    /// The old form is routed; the audited form is `bad_header`.
    #[default]
    Off,
    /// Canary: the old form is routed; the audited form is fully checked.
    Accept,
    /// The old form of a sealed send is `audit_required`; the audited form is fully checked.
    Required,
}

impl AuditMode {
    /// Deployment config's `audit_mode` (§6.4). Unset is `off`; anything but the three words
    /// is a typo and refuses.
    pub fn from_config(word: &str) -> Result<AuditMode, Response> {
        match word.trim() {
            "" | "off" => Ok(AuditMode::Off),
            "accept" => Ok(AuditMode::Accept),
            "required" => Ok(AuditMode::Required),
            other => Err(Response::error(
                "config_invalid",
                &format!("audit_mode: {other:?} is not off, accept or required"),
                None,
            )),
        }
    }

    /// The config word, as `audit_key_info` reports it (§6.4).
    pub fn as_str(self) -> &'static str {
        match self {
            AuditMode::Off => "off",
            AuditMode::Accept => "accept",
            AuditMode::Required => "required",
        }
    }
}

/// A-135 §3: the registry-overlay key of the bus-wide freeze. Not a valid identity name.
pub const BUS_FREEZE: &str = "*bus";
/// A-135: every held message, in arrival order across recipients; thaw walks this list.
pub const HELD_ALL: &str = "held:*bus";
/// The floor for a timer set from the host's variables: a zero or negative timer would
/// report every work message at the first sweep, and a negative period means nothing.
pub fn timer_var(name: &str, v: i64) -> Result<i64, String> {
    let floor = if name == "tick_period_s" { 0 } else { 60 };
    if v < floor {
        return Err(format!("{name}: at least {floor}"));
    }
    Ok(v)
}

/// A-283 `audit_window`: rows per call at most, and ledger entries walked per call at most.
const AUDIT_WINDOW_MAX: u64 = 500;
const AUDIT_WINDOW_SCAN: u64 = 20_000;

/// The caller name the tick claims its period under: no identity can be named so.
const TICK_CALLER: &str = "plasma-core/tick";

/// The caller name a `registry_tamper` entry claims its period under (Q3-14): no identity can
/// be named so. A tampered registry is refused on every request, but written to the ledger at
/// most once per subject per [`TAMPER_LATCH_S`], so a broken store cannot grow the ledger by a
/// security entry per request.
const TAMPER_CALLER: &str = "plasma-core/tamper";
const TAMPER_LATCH_S: i64 = 3600;

/// The caller name a refused request's `deny` entry claims its hour under (Q3-16, F16): no
/// identity can be named so. A byte-identical replay of a request that `admit` refuses
/// (`stale_ts`, `store_warming`, `nonce_reused`) writes one `deny` entry per caller, code and
/// [`REPLAY_LATCH_S`]; the repeats are counted per minute under [`REPLAY_COUNTER`] and refused
/// the same way, so a captured request replayed in a loop cannot grow the ledger.
const REPLAY_CALLER: &str = "plasma-core/replay";
const REPLAY_LATCH_S: i64 = 3600;
/// The sender counter (`id:<caller>`) a latched replay refusal bumps instead of its entry: a
/// sender counter, so the flush clears it and never summarises it as unauthenticated (F-244).
const REPLAY_COUNTER: &str = "replayed";

/// A-135 M4: work messages waiting for their first ack or defer, in acceptance order.
pub const WATCH_ACK: &str = "watch:*ack";
/// A-135 M4: work messages picked up and not yet acked, in first-pickup order.
pub const WATCH_READ: &str = "watch:*read";

impl Config {
    pub fn new(bus_id: &str, bootstrap_pin: [u8; 32]) -> Config {
        Config {
            bus_id: bus_id.into(),
            lease_s: 1800,
            nonce_ttl_s: validate::NONCE_TTL_MIN_S,
            max_deliveries: 5,
            dead_after_s: 86_400,
            hold_enabled: false,
            topics_enabled: false,
            bootstrap_pin,
            auditors: vec![],
            switchers: vec![],
            slot: None,
            checkpoint_key: None,
            witness_keys: vec![],
            forward_key: None,
            services: vec![],
            call_reads_per_min: 600,
            call_writes_per_min: 60,
            call_in_flight: 8,
            bootstrap_exempt: vec![],
            hook_modes: crate::hooks::Modes::default(),
            hook_pinned: vec![],
            tick_period_s: 60,
            tick_batches: 4,
            ack_timer_s: 1800,
            read_timer_s: 3600,
            audit_mode: AuditMode::Off,
            audit_readers: vec![],
            audit_canary: Default::default(),
            status_silent_s: 1800,
        }
    }

    /// The first `auditors` entry that is a reserved name (identity §5.6 A7, §5.7 A8), if any.
    /// `audit-reader` holds the audit KEM key and reads sealed audit fields only; listed here it
    /// would also read the whole ledger and every rule and group record (§10.3, F-009). `shared`
    /// is never an identity. Deployment config naming either is refused at load, fail closed.
    pub fn reserved_auditor(&self) -> Option<&str> {
        self.auditors.iter().map(String::as_str).find(|a| is_reserved_name(a))
    }
}

/// `audit-reader` or `shared`: names deployment config may never grant a right to.
fn is_reserved_name(name: &str) -> bool {
    name == registry::AUDIT_READER || name == registry::RESERVED_SHARED
}

/// A §13 response: `{1: ok, 2: result | error}`.
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    pub ok: bool,
    pub body: Value,
}

impl Response {
    pub fn result(v: Value) -> Response {
        Response { ok: true, body: v }
    }
    pub fn error(code: &str, detail: &str, retry_after: Option<u64>) -> Response {
        let mut m = vec![(int(1), Value::Text(code.into())), (int(2), Value::Text(detail.into()))];
        if let Some(r) = retry_after {
            m.push((int(3), int(r as i128)));
        }
        Response {
            ok: false,
            body: Value::Map(m),
        }
    }
    pub fn code(&self) -> Option<String> {
        if self.ok {
            return None;
        }
        match &self.body {
            Value::Map(m) => m
                .iter()
                .find(|(k, _)| *k == int(1))
                .and_then(|(_, v)| v.as_text().map(String::from)),
            _ => None,
        }
    }
    /// An error's detail text (key 2), if any.
    pub fn detail(&self) -> Option<String> {
        if self.ok {
            return None;
        }
        match &self.body {
            Value::Map(m) => m
                .iter()
                .find(|(k, _)| *k == int(2))
                .and_then(|(_, v)| v.as_text().map(String::from)),
            _ => None,
        }
    }
    pub fn to_cbor(&self) -> Vec<u8> {
        let v = Value::Map(vec![(int(1), Value::Bool(self.ok)), (int(2), self.body.clone())]);
        plasma_core_crypto::canonical::encode(&v).expect("response values are canonical")
    }
}

pub(crate) fn int(v: i128) -> Value {
    Value::Integer(v.try_into().expect("fits"))
}
pub(crate) fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

/// The bus over concrete stores. `view` is rebuilt from the registry log on every request
/// (§9.1: the log is authoritative); the §8.6 freeze is an overlay kept in the registry store.
pub struct Bus<Q, B, P, L, C, R> {
    // `cfg`, `blobs`, `payloads`, `ledger` and `registry` stay `pub`: the SDK, sidecar and
    // checkpoint-tool tests set the config and read those stores through the testkit bus.
    pub cfg: Config,
    pub(crate) view: Option<LogView>,
    pub(crate) queue: Q,
    pub blobs: B,
    pub payloads: P,
    pub ledger: L,
    pub(crate) counters: C,
    pub registry: R,
    /// This minute's counters as they stood when the request arrived (the `call/` counters
    /// are read from here; see `call.rs`).
    pub(crate) live: Vec<ClosedCounter>,
    pub(crate) ledger_key: SigningKey,
    pub(crate) ledger_kid: [u8; 16],
    /// The space salt key, derived from the ledger key once, here (F-177).
    pub(crate) salt_key: crate::space_call::SaltKey,
    /// §6.4: the auditor key ids the bus accepts now (current and, in a rotation window,
    /// retiring). Refreshed from the verified `audit_key` entries on every request; with none in
    /// the registry it stays as constructed, empty, which refuses every audited send. Tests
    /// without an `audit_key` entry set it through `set_audit_akids_for_test` (testkit only).
    pub(crate) audit_akids: Vec<[u8; 16]>,
    /// A-304: the work-log topic flag, read once at start (see `topics.rs`).
    pub(crate) worklog_on: bool,
}

/// Deterministic key of the stored response for an accepted send (exact retries return it).
/// §8.5: a pickup reply carries at most this many bytes of messages and proofs. What does not
/// fit stays queued, untouched, and the reply says `more`.
pub const MAX_PICKUP_REPLY: usize = 1024 * 1024;
/// Per-item allowance for the id, the counters and the response index.
const PICKUP_ITEM_OVERHEAD: usize = 256;

/// A-135: where one of cell 2's put-once role records is kept.
fn role_key(key: &str) -> [u8; 32] {
    let mut d = b"plasma-core/a135/role:".to_vec();
    d.extend_from_slice(key.as_bytes());
    plasma_core_crypto::sha256(&d)
}

/// A-135 M4: the timer marks of one work message. `acc` and `read` hold the second the
/// timer started (8 bytes, big-endian); `done` says the recipient acked or deferred it, or
/// it went dead.
fn watch_key(tag: &str, msg_id: &[u8; 32]) -> [u8; 32] {
    let mut d = format!("plasma-core/a135/watch:{tag}:").into_bytes();
    d.extend_from_slice(msg_id);
    plasma_core_crypto::sha256(&d)
}

fn is_work(kind: plasma_core_proto::Kind) -> bool {
    matches!(
        kind,
        plasma_core_proto::Kind::Request | plasma_core_proto::Kind::Handoff
    )
}

/// A-135: where a send was placed (hold or inbox), decided once.
fn placed_key(msg_id: &[u8; 32]) -> [u8; 32] {
    let mut d = b"plasma-core/a135/placed:".to_vec();
    d.extend_from_slice(msg_id);
    plasma_core_crypto::sha256(&d)
}

/// A-135: thaw released this held message; a retry of its send must not hold it again.
fn released_key(msg_id: &[u8; 32]) -> [u8; 32] {
    let mut d = b"plasma-core/a135/released:".to_vec();
    d.extend_from_slice(msg_id);
    plasma_core_crypto::sha256(&d)
}

fn response_key(msg_id: &[u8; 32]) -> [u8; 32] {
    let mut d = b"plasma-core/response/".to_vec();
    d.extend_from_slice(msg_id);
    plasma_core_crypto::sha256(&d)
}

/// What the freeze check makes of its input, the bus freeze flag: `(frozen, unread)`.
/// A flag that cannot be read fails closed in enforce and is flagged in warn. A pinned
/// sender passes the freeze whatever the flag says, so an unreadable flag neither stops it
/// nor leaves anything unchecked for it: no flag and no `would_hold` count (QA L1).
fn freeze_read<E>(flag: Result<bool, E>, enforce: bool, pinned: bool) -> Result<(bool, bool), E> {
    match flag {
        Ok(f) => Ok((f, false)),
        Err(e) if enforce && !pinned => Err(e),
        Err(_) => Ok((false, !pinned)),
    }
}

/// `sender_valid` reads the inbox lists from the bus's own registry view (A-107 §10.2).
struct RecordsAcl<'a>(&'a crate::view::Records);

impl crate::hooks::AclView for RecordsAcl<'_> {
    fn inbox_acl(&self, channel: &str) -> Result<Option<crate::hooks::InboxAcl>, crate::hooks::Unavailable> {
        // a record chain that failed leaves a partial set, and a list missing from it would
        // read as "no list, everyone may send"
        if self.0.err.is_some() {
            return Err(crate::hooks::Unavailable);
        }
        Ok(channel
            .strip_prefix(svc::INBOX_SUBJECT_PREFIX)
            .and_then(|i| self.0.inbox_senders(i))
            .map(|(version, senders)| crate::hooks::InboxAcl { version, senders }))
    }
}

/// Where the ledger index of a `send` (by msg_id) or `registry` (by entry hash) entry is kept,
/// for inclusion proofs (design D13). Put-once is right: an index never changes.
/// The space kind a registry write pairs with its `registry` entry (erratum 9 items 3, 4, 6
/// and 9), or `None` for a write that makes no space and changes no role. `prior` is the
/// subject's entry before this one. An `Err` is a refusal, decided before anything is written.
///
/// - op `space` with no earlier record: `space_create`, key 1 and key 3 both this entry's hash
///   (the topic id is its first registry entry hash), key 2 the registry body as written. A
///   space record is never retired, so "no live record" is "no earlier entry". A later op
///   `space` writes `registry` only in v0.
/// - op `group` that changes the members: `role_change`. The first record adds every member;
///   a retirement removes every former one. Signers are the verified entry's kids, sorted
///   bytewise. `read_only` (R2.1) is not in the stage 1 group record, so it is false and a
///   change of it cannot arise yet. A record identical to the one before is refused (R2.2). A
///   change of the mode alone changes no member: `registry` only (item 9's reading; asked of
///   architect with F-203 B2).
fn paired_kind(
    signed: &plasma_core_crypto::multisig::SignN,
    e: &registry::Entry,
    prior: Option<&[u8]>,
    hash: [u8; 32],
) -> Result<Option<lsp::Body>, (&'static str, &'static str)> {
    match (&e.op, &e.body) {
        (RegOp::Space, registry::Body::Space(_)) if prior.is_none() => {
            let body = plasma_core_crypto::canonical::decode_strict(&signed.payload)
                .ok()
                .and_then(|v| match v {
                    Value::Map(m) => m.into_iter().find(|(k, _)| *k == int(4)).map(|(_, b)| b),
                    _ => None,
                })
                .ok_or(("bad_header", "space: the entry body"))?;
            let record = lsp::SpaceCreate::record_of(&body).map_err(|_| ("bad_record", "space: the record"))?;
            Ok(Some(lsp::Body::SpaceCreate(lsp::SpaceCreate {
                space: hash,
                record,
                entry: Some(hash),
            })))
        }
        (RegOp::Group, registry::Body::Group(new)) => {
            let old = match prior.map(registry::parse_entry) {
                None => None,
                Some(Ok((_, p))) => match p.body {
                    registry::Body::Group(g) => Some(g),
                    _ => return Err(("bad_header", "group: the subject's last entry is not a group record")),
                },
                Some(Err(_)) => return Err(("bad_header", "group: the subject's last entry")),
            };
            let was: std::collections::BTreeSet<&String> = old.iter().flat_map(|g| g.members.iter()).collect();
            let now: std::collections::BTreeSet<&String> = new.members.iter().collect();
            let added: Vec<String> = now.difference(&was).map(|s| (*s).clone()).collect();
            let removed: Vec<String> = was.difference(&now).map(|s| (*s).clone()).collect();
            if added.is_empty() && removed.is_empty() {
                return match old {
                    Some(o) if o.mode != new.mode => Ok(None),
                    _ => Err(("bad_header", "group: the record changes nothing (R2.2)")),
                };
            }
            let mut signers: Vec<[u8; 16]> = signed.sigs.iter().map(|s| s.kid).collect();
            signers.sort_unstable();
            Ok(Some(lsp::Body::RoleChange(lsp::RoleChange {
                role: e.subject.clone(),
                added,
                removed,
                signers,
                read_only: false,
                entry: hash,
            })))
        }
        _ => Ok(None),
    }
}

/// The ledger label a repaired write carries (F-215 ruling 1: contract text, one spec line, a
/// vector, and QA's verifier accepts it before S3 counts).
pub const RECOVERED_LABEL: &str = "recovered";

/// F-215: [`Bus::find_ref`]'s clock bound stops after this many older entries in a row.
pub const OLD_RUN: u64 = 64;

/// F-215 cond 6: the anchor's outcome and digest live with the ledger codec (§10.1), which
/// refuses an entry with outcome `bootstrap` in any other shape or place.
pub use ledger::{BOOTSTRAP as BOOTSTRAP_ANCHOR, bootstrap_digest};

/// A ledger entry with only its kind, actor and outcome set; `i`, `prev` are filled at append.
fn blank_entry(now: i64, ev: Ev, actor: &str, outcome: &str) -> Entry {
    Entry {
        i: 0,
        prev: [0; 32],
        ts: now,
        ev,
        actor: actor.into(),
        peer: None,
        txn: None,
        step: None,
        seq: None,
        msg: None,
        bh: None,
        blen: None,
        outcome: outcome.into(),
        labels: vec![],
        ref_: None,
        claimed: None,
        count: None,
    }
}

/// How long a flushed mark is kept past its minute (F-032).
const FLUSHED_MARK_TTL_S: i64 = 86_400;

/// Counters bumped for an authenticated sender, keyed by its bare name (contract v5.2: per
/// minute and per (code, snd)); `resign` counts a step sent again, `replayed` a latched replay
/// refusal in `admit` (F16, [`REPLAY_COUNTER`]). Nothing reads them yet: the
/// per-message record is the `send` entry's `flag-` labels and the `deny` entry.
const SENDER_COUNTERS: [&str; 6] = ["would_deny", "would_hold", "denied", "held", "resign", REPLAY_COUNTER];

/// The counter key of an authenticated sender: `id:<id>` (hook contract §4, name-clash
/// invariant). Every other counter key has its own prefix (`claimed:`, `transport:`,
/// `capped:`, `uncounted:`, optionally after `kid:`), and an id never holds a `:` (§1), so
/// no sender key can equal another source's key, whatever the names.
fn sender_key(id: &str) -> String {
    format!("id:{id}")
}

/// The counter that counts a sender's latched hook denies (contract §1.4): the repeats of a
/// (snd, channel, reason) after its hour's first `deny` entry, per minute.
const DENY_REPEAT: &str = "deny_repeat";

/// The key of a [`DENY_REPEAT`] count: `id:<snd>;<channel>;<reason>`. An id holds no `;` or
/// `:` (§1) and a channel is `inbox:<id>`, so the three parts split back unambiguously.
fn repeat_key(snd: &str, channel: &str, reason: &str) -> String {
    format!("{};{channel};{reason}", sender_key(snd))
}

/// [`repeat_key`] split back into (snd, channel, reason); `None` for any other key.
fn parse_repeat_key(key: &str) -> Option<(&str, &str, &str)> {
    let mut it = key.strip_prefix("id:")?.splitn(3, ';');
    Some((it.next()?, it.next()?, it.next()?))
}

/// The claim a refused request's first `deny` entry takes in its latch period (F16): the
/// request's own bytes, the caller and the code, so a changed byte is a new request with its
/// own entry, and the period, so a replay still running next period is ledgered again.
/// A registry that knows no key: what step 2 alone decides (F13).
struct NoKeys;

impl RegistryView for NoKeys {
    fn key(&self, _: &[u8; 16]) -> Option<validate::KeyInfo> {
        None
    }
    fn status(&self, _: &str) -> IdentityStatus {
        IdentityStatus::Unknown
    }
}

/// F13 (Q3-13): the step-2 refusal of `request`, if it has one that no registry state can
/// change. Against a registry with no keys, a request that passes step 2 stops at step 3
/// (`unknown_kid`), so any other refusal is step 2's own. The service switch is part of the
/// view, so the refusal must be the same with it on and off; else the full path decides.
/// The code, detail and claims are `admit`'s, byte for byte.
fn precheck(request: &[u8], bus_id: &str) -> Option<Reject> {
    let off = validate::authenticate_svc(request, &NoKeys, bus_id, false).err()?;
    if off.code == "unknown_kid" {
        return None;
    }
    let on = validate::authenticate_svc(request, &NoKeys, bus_id, true).err()?;
    (on == off).then_some(off)
}

fn replay_claim(period: i64, caller: &str, code: &str, request: &[u8]) -> [u8; 16] {
    let mut d = b"bus/replay-latch/".to_vec();
    for p in [caller.as_bytes(), code.as_bytes(), request] {
        d.extend_from_slice(&(p.len() as u32).to_be_bytes());
        d.extend_from_slice(p);
    }
    let mut claim = [0u8; 16];
    claim[..8].copy_from_slice(&plasma_core_crypto::sha256(&d)[..8]);
    claim[8..].copy_from_slice(&period.to_be_bytes());
    claim
}

/// The put-once latch of a (snd, channel, reason) for one hour (contract §1.4): present once
/// the hour's first hook `deny` entry for it is in.
fn deny_latch_key(hour: i64, snd: &str, channel: &str, reason: &str) -> [u8; 32] {
    let mut d = b"plasma-core/deny-latch/".to_vec();
    d.extend_from_slice(&hour.to_be_bytes());
    for p in [snd, channel, reason] {
        d.extend_from_slice(&(p.len() as u32).to_be_bytes());
        d.extend_from_slice(p.as_bytes());
    }
    plasma_core_crypto::sha256(&d)
}

/// The status word of a recipient F-254 refuses, for its `rcp-<status>` deny label.
fn status_word(s: IdentityStatus) -> &'static str {
    match s {
        IdentityStatus::Active => "active",
        IdentityStatus::Suspended => "suspended",
        IdentityStatus::Frozen => "frozen",
        IdentityStatus::Revoked => "revoked",
        IdentityStatus::Unknown => "unknown",
    }
}

/// The put-once mark of one entry a flush wrote (F-032): its minute, its kind and the fields
/// that tell it apart from the minute's other entries, each length-prefixed.
fn flushed_key(minute: i64, kind: &str, parts: &[&str]) -> [u8; 32] {
    let mut d = b"plasma-core/flushed/".to_vec();
    d.extend_from_slice(&minute.to_be_bytes());
    for p in std::iter::once(kind).chain(parts.iter().copied()) {
        d.extend_from_slice(&(p.len() as u32).to_be_bytes());
        d.extend_from_slice(p.as_bytes());
    }
    plasma_core_crypto::sha256(&d)
}

fn index_key(hash: &[u8; 32]) -> [u8; 32] {
    let mut d = b"plasma-core/ledger-index/".to_vec();
    d.extend_from_slice(hash);
    plasma_core_crypto::sha256(&d)
}

/// The `subject-` label a registry ledger entry carries (F-166). A subject of printable ASCII
/// is cut to fit; any other (a store key a tampered row can hold, so it never was validated)
/// is named by its hash after `~`, a byte no subject grammar allows. Either way the label is
/// within `MAX_LABEL` bytes, so the append cannot fail on it.
fn subject_label(subject: &str) -> String {
    const PREFIX: &str = "subject-";
    let room = ledger::MAX_LABEL - PREFIX.len();
    if !subject.is_empty() && subject.bytes().all(|b| b.is_ascii_graphic() && b != b'~') {
        format!("{PREFIX}{}", &subject[..subject.len().min(room)])
    } else {
        format!(
            "{PREFIX}~{}",
            &hex::encode(plasma_core_crypto::sha256(subject.as_bytes()))[..room - 1]
        )
    }
}

/// A §10.2 proof value: `{1: index, 2: size, 3: path, 4: leaf}` (the leaf is the signed ledger
/// entry, which carries no content), or null when the leaf is not covered.
fn proof_value(leaves: &[Vec<u8>], index: u64) -> Value {
    let refs: Vec<&[u8]> = leaves.iter().map(|b| b.as_slice()).collect();
    match plasma_core_crypto::merkle::inclusion_proof(&refs, index as usize) {
        Some(path) => Value::Map(vec![
            (int(1), int(index as i128)),
            (int(2), int(leaves.len() as i128)),
            (int(3), Value::Array(path.iter().map(|h| bytes(h)).collect())),
            (int(4), bytes(&leaves[index as usize])),
        ]),
        None => Value::Null,
    }
}

/// A nack's redelivery delay: 60 s doubling per delivery, capped at an hour. 60 << 6 is past the
/// cap already, so the shift stops at 6 and never overflows (Q3-28: a `clamp(1, 63)` shift went
/// to 0 or negative from delivery 58 on).
fn nack_backoff(delivery: u64) -> i64 {
    (60i64 << (delivery.clamp(1, 7) - 1)).min(3600)
}

/// Pickup's `more` (§7.1), from the channel's stats read after the claim. The claim has already
/// happened, so a stats error cannot fail the pickup; it answers `true`, because `false` tells
/// the agent its inbox is drained when the bus does not know that, and the agent then stops
/// asking (Q5 port). `true` costs at most one more pickup, which reads the stats again. The
/// error is logged on the bus side with its store detail, which is metadata, never content.
fn more_after_claim(stats: Result<ChannelStats, StoreError>) -> bool {
    match stats {
        Ok(s) => s.deliverable > 0,
        Err(e) => {
            eprintln!("pickup: stats after the claim failed, answering more = true: {e:?}");
            true
        }
    }
}

/// A-167: one decision over the stored bytes: what to write and what to answer. Bytes that
/// do not decode write nothing.
fn quiesce_step(
    row: Option<&[u8]>,
    journal: Option<&[u8]>,
    who: Who,
    until: Option<u64>,
    now: i64,
) -> (QuiesceWrite, Response) {
    let corrupt = || {
        let r = Response::error("store_unavailable", "quiesce: stored state does not decode", Some(1));
        (QuiesceWrite::default(), r)
    };
    let row = match row.map(Row::decode) {
        Some(None) => return corrupt(),
        r => r.flatten(),
    };
    let journal = match journal.map(Journal::decode) {
        Some(None) => return corrupt(),
        j => j.flatten().unwrap_or_default(),
    };
    let int = |i: i64| Value::Integer(i.into());
    let refused = |r: quiesce::Refused| {
        let (code, detail, retry) = r.why.code();
        let write = QuiesceWrite {
            row: RowWrite::Keep,
            journal: r.journal.map(|j| j.encode()),
        };
        (write, Response::error(code, detail, retry))
    };
    match until {
        Some(until) => {
            let until = i64::try_from(until).unwrap_or(i64::MAX);
            match quiesce::quiesce(row.as_ref(), &journal, who, until, now) {
                Ok(g) => {
                    let result = Value::Map(vec![
                        (int(1), int(g.row.until)),
                        (int(2), int(g.row.start)),
                        (int(3), Value::Bool(g.started)),
                        (int(4), Value::Integer(quiesce::DRAIN_MS.into())),
                    ]);
                    let write = QuiesceWrite {
                        row: RowWrite::Put(g.row.encode()),
                        journal: Some(g.journal.encode()),
                    };
                    (write, Response::result(result))
                }
                Err(r) => refused(r),
            }
        }
        None => match quiesce::unquiesce(row.as_ref(), &journal, who, now) {
            Ok(r) => {
                let write = QuiesceWrite {
                    row: if r.delete_row { RowWrite::Delete } else { RowWrite::Keep },
                    journal: Some(r.journal.encode()),
                };
                (
                    write,
                    Response::result(Value::Map(vec![(int(1), Value::Bool(r.delete_row))])),
                )
            }
            Err(r) => refused(r),
        },
    }
}

pub(crate) fn store_err(e: StoreError) -> Response {
    match e {
        StoreError::Unavailable(d) => Response::error("store_unavailable", &d, Some(1)),
        StoreError::NotHolder => Response::error("not_holder", "", None),
        StoreError::StaleDelivery => Response::error("stale_delivery", "", None),
        StoreError::UnknownMsg => Response::error("unknown_msg", "", None),
        StoreError::StepTaken => Response::error("step_taken", "race", None),
        StoreError::BadPrev => Response::error("bad_prev", "race", None),
        StoreError::BadStep => Response::error("bad_step", "race", None),
        StoreError::SeqGap => Response::error("seq_gap", "race", None),
        StoreError::CasConflict => Response::error("store_unavailable", "cas", Some(1)),
    }
}

/// Registry verification errors to §15 codes: `threshold` and `bad_pop` are security entries,
/// a bad signature is `bad_signature`, anything structural is `bad_header`. An embedded entry
/// that does not decode is structural too: `bad_cbor` is the §7.4 step-2 code for a request that
/// does not decode, answered 400, and this request decoded and authenticated (§13: 200).
fn map_registry_code(e: &plasma_core_proto::Error) -> &'static str {
    match e {
        plasma_core_proto::Error::BadSignature => "bad_signature",
        plasma_core_proto::Error::BadHeader(d) if d == "threshold" => "threshold",
        plasma_core_proto::Error::BadHeader(d) if d == "bad_pop" => "bad_pop",
        plasma_core_proto::Error::BadHeader(d) if d == "stale_ts" => "stale_ts",
        plasma_core_proto::Error::BadAlg => "bad_alg",
        _ => "bad_header",
    }
}

impl<Q: QueueStore, B: BlobStore, P: PayloadStore, L: LedgerStore, C: CounterStore, R: RegistryStore>
    Bus<Q, B, P, L, C, R>
{
    pub fn new(cfg: Config, ledger_key: SigningKey, stores: (Q, B, P, L, C, R)) -> Self {
        let pk = ledger_key.verifying_key().to_bytes();
        let cose = plasma_core_crypto::canonical::encode(&Value::Map(vec![
            (int(1), int(1)),
            (int(-1), int(6)),
            (int(-2), bytes(&pk)),
        ]))
        .expect("static");
        let ledger_kid = plasma_core_crypto::hash::kid(&cose);
        let salt_key = crate::space_call::SaltKey::derive(&ledger_key);
        Bus {
            cfg,
            view: None,
            queue: stores.0,
            blobs: stores.1,
            payloads: stores.2,
            ledger: stores.3,
            counters: stores.4,
            registry: stores.5,
            live: vec![],
            ledger_key,
            ledger_kid,
            salt_key,
            audit_akids: vec![],
            worklog_on: crate::topics::worklog_on(|k| std::env::var(k).ok()),
        }
    }

    /// Test seam (§6.4): set the accepted auditor key ids without an `audit_key` entry. Only in
    /// `test`/`testkit` builds; a later `refresh_view` that finds a verified entry replaces it.
    #[cfg(any(test, feature = "testkit"))]
    pub fn set_audit_akids_for_test(&mut self, akids: Vec<[u8; 16]>) {
        self.audit_akids = akids;
    }

    /// Rebuild the view from the log (§9.1). A chain that fails to verify, or a cached state that
    /// disagrees with the log, is `registry_tamper`: a security entry and a refusal to serve.
    pub(crate) async fn refresh_view(&mut self, now: i64) -> Result<(), Response> {
        match LogView::build(&mut self.registry, &self.cfg.bootstrap_pin, &self.cfg.bus_id).await {
            Ok(v) => match self.reconcile(now, &v).await {
                // a repair that lifted a freeze changed what the view read: read it again
                Ok(true) => Box::pin(self.refresh_view(now)).await,
                Ok(false) => {
                    // §6.4: the accepted auditor key ids come from the verified view, refreshed
                    // here so a rotation takes effect on the next request (merge: main's refresh
                    // kept inside integration's reconcile arm)
                    if let Some(a) = &v.audit {
                        self.audit_akids = a.at(now).map(|k| k.akid).collect();
                    }
                    self.view = Some(v);
                    Ok(())
                }
                // F-215 fail closed: the op is not served, the detail is the operator's only
                Err(detail) => {
                    self.view = None;
                    eprintln!("plasma-core: F-215 reconcile refused: {detail} now={now}");
                    Err(Response::error("store_unavailable", "registry reconcile", Some(1)))
                }
            },
            Err(ViewError::NoBootstrap) => Err(Response::error(
                "store_unavailable",
                "registry has no bootstrap entry",
                Some(1),
            )),
            Err(ViewError::Store(d)) => Err(Response::error("store_unavailable", &d, Some(1))),
            Err(e) => {
                let (subject, detail) = match e {
                    ViewError::Chain { subject, detail } => (subject, detail),
                    ViewError::Tamper { subject } => (subject, "cached state disagrees with the log".to_string()),
                    _ => unreachable!(),
                };
                self.view = None;
                let label = subject_label(&subject);
                let logged = label.clone();
                // one entry per subject per latch period (Q3-14); a claim the store cannot answer
                // writes the entry anyway: a missed latch costs an entry, a missed entry hides one
                let mut claim = [0u8; 16];
                claim[..8].copy_from_slice(&plasma_core_crypto::sha256(label.as_bytes())[..8]);
                claim[8..].copy_from_slice(&now.div_euclid(TAMPER_LATCH_S).to_be_bytes());
                let first = !matches!(
                    self.queue
                        .nonce_once(TAMPER_CALLER, &claim, now, 2 * TAMPER_LATCH_S)
                        .await,
                    Ok(false)
                );
                let written = if first {
                    self.append(now, Ev::Security, UNAUTHENTICATED, "registry_tamper", |e| {
                        e.labels = vec![label];
                    })
                    .await
                    .map(drop)
                } else {
                    Ok(())
                };
                // F-166: the refusal stands, and is byte for byte the same, whether or not the
                // ledger took the entry. Whoever can tamper with a store row may also be what
                // made the append fail, so the miss goes to the operator (stderr, which Spin
                // keeps in the pod log), never to the caller.
                if let Err(r) = written {
                    eprintln!(
                        "plasma-core: registry_tamper security entry NOT written: {logged} ledger={} now={now}",
                        r.code().as_deref().unwrap_or("error")
                    );
                }
                Err(Response::error("registry_tamper", &detail, None))
            }
        }
    }

    pub(crate) fn view(&self) -> &LogView {
        self.view.as_ref().expect("refresh_view ran")
    }

    /// `POST /v1/<op>` (§13): dispatch on the op in the path; the signed request names the op
    /// too and the two must agree.
    pub async fn handle(&mut self, op: &str, request: &[u8], now: i64, transport: &str) -> Response {
        self.handle_with(op, request, now, transport, &mut NoForward).await
    }

    /// As [`Bus::handle`], with the door a `call` is forwarded through.
    pub async fn handle_with(
        &mut self,
        op: &str,
        request: &[u8],
        now: i64,
        transport: &str,
        fwd: &mut impl Forward,
    ) -> Response {
        self.handle_spaces(op, request, now, transport, fwd, &mut NoSpaces)
            .await
    }

    /// As [`Bus::handle_with`], with the space store the built-in space handler uses
    /// (A-120). [`NoSpaces`] answers `store_unavailable` for every space call.
    pub async fn handle_spaces(
        &mut self,
        op: &str,
        request: &[u8],
        now: i64,
        transport: &str,
        fwd: &mut impl Forward,
        spaces: &mut impl SpaceStore,
    ) -> Response {
        // A-167: a quiesced slot answers nothing but info and the switch ops, before
        // authentication, so no nonce, counter or ledger entry is written
        let switch_op = matches!(op, "quiesce" | "unquiesce" | "advance");
        if !switch_op && op != "info" {
            match self.quiesced(now).await {
                Ok(false) => {}
                Ok(true) => return Response::error("store_unavailable", "quiesced", Some(1)),
                Err(r) => return r,
            }
        }
        // A-167 F1: a switch op on a held slot takes its own path, which writes nothing for
        // anything but a switcher's own fresh request for this op
        if switch_op {
            match self.quiesced(now).await {
                Ok(false) => {}
                Ok(true) => return self.held_switch(op, request, now).await,
                Err(r) => return r,
            }
        }
        // F13 (Q3-13): a request that step 2 refuses whatever the registry holds is refused and
        // counted before the flush, the registry rebuild and the timers, which it cannot reach
        if let Some(r) = precheck(request, &self.cfg.bus_id) {
            return match self.count_unauthenticated(&r, now, transport).await {
                Ok(()) => Response::error(r.code, &r.detail, None),
                Err(e) => e,
            };
        }
        // A-167: the switch ops run no housekeeping: it writes, and the slot may be held
        if !switch_op && let Err(r) = self.flush_summaries(now).await {
            return r;
        }
        if let Err(r) = self.refresh_view(now).await {
            return r;
        }
        if !switch_op {
            self.tick(now).await;
        }
        let auth = match self.admit(request, now, transport).await {
            Ok(a) => a,
            Err(r) => return r,
        };
        if auth.request.op().as_str() != op {
            return self
                .deny(&auth, "bad_header", "op in path differs from the signed op", now)
                .await;
        }
        // the audit reader's op set is the audit read path alone (erratum 1): every other op
        // is `acl_denied`, ledgered, and nothing else written. A call goes on to the path check.
        if auth.caller == crate::space_call::AUDIT_READER && !matches!(auth.request.args, Args::Call { .. }) {
            return self
                .deny(&auth, "acl_denied", "audit-reader: the audit read path only", now)
                .await;
        }
        match &auth.request.args {
            Args::Send { .. } => self.send(&auth, now).await,
            Args::Pickup { .. } => self.pickup(&auth, now).await,
            Args::Ack { .. } => self.ack(&auth, request, now).await,
            Args::Nack { .. } => self.nack(&auth, request, now).await,
            Args::Hold { .. } if self.cfg.hold_enabled => self.hold(&auth, request, now).await,
            Args::Hold { .. } => Response::error("not_implemented", "hold is not enabled on this bus", None),
            Args::TxnState { .. } => self.txn_state(&auth, now).await,
            Args::InboxSummary => self.inbox_summary(&auth, now, spaces).await,
            Args::SentStatus { peer } => self.sent_status(&auth, peer, now).await,
            Args::AuditKeyInfo => self.audit_key_info(now),
            Args::AuditKeyPut { .. } => self.audit_key_put(&auth, now).await,
            Args::AuditKeyGet { .. } => self.audit_key_get(&auth, now).await,
            Args::AuditKeyShred { .. } => self.audit_key_shred(&auth, request, now).await,
            Args::AuditGet { .. } => self.audit_get(&auth, request, now).await,
            Args::AuditWindow { .. } => self.audit_window(&auth, request, now).await,
            Args::AuditImportPut { .. } => self.audit_import_put(&auth, now).await,
            Args::AuditImportSeal { .. } => self.audit_import_seal(&auth, request, now).await,
            Args::Enrol { entry } => self.registry_write(&auth, request, entry.clone(), true, now).await,
            Args::Admin { entry } => self.registry_write(&auth, request, entry.clone(), false, now).await,
            Args::RegistryGet { subject } => {
                // F-009: a rule or a group says who may call what. The contract gives that to
                // an auditor only (`options {2: identity}`, §3), so the chains that spell it
                // out are an auditor's read too. A table and the switch stay open to every
                // enrolled identity: a relay must read them to check a call for itself.
                if rights_subject(subject) && !self.is_auditor(&auth.caller) {
                    return self
                        .deny(
                            &auth,
                            "acl_denied",
                            "registry_get: a rule or group record is an auditor's read",
                            now,
                        )
                        .await;
                }
                self.registry_get(subject).await
            }
            Args::LedgerGet { .. } => self.ledger_get(&auth, now).await,
            Args::CheckpointPut { .. } => self.checkpoint_put(&auth, request, now).await,
            Args::Verify { .. } => self.verify(&auth).await,
            Args::Call { .. } => self.call(&auth, request, now, fwd, spaces).await,
            Args::Options { .. } => self.options(&auth, request, now).await,
            Args::Quiesce { slot, session, until } => {
                self.quiesce(&auth, request, slot, *session, Some(*until), now).await
            }
            Args::Unquiesce { slot, session } => self.quiesce(&auth, request, slot, *session, None, now).await,
            Args::StatusSet { state, ref_id, seq } => self.status_set(&auth, *state, ref_id, *seq, now).await,
            Args::StatusSummary => self.status_summary(now).await,
            Args::Advance { slot, epoch } => self.advance(&auth, request, slot, *epoch, now).await,
            Args::Topic { action, params } => self.topic_op(&auth, action, params, now).await,
            _ => {
                self.deny(&auth, "not_implemented", "subscriptions and check-ins land in M5", now)
                    .await
            }
        }
    }

    // ---- proofs against the witnessed checkpoint (§10.2, D11, D13) ---------------------

    /// The stored checkpoint, only if it verifies with the pinned checkpoint key and at least
    /// one pinned witness key: `(body, note text, the leaves it covers)`.
    ///
    /// F15 (Q3-15): the leaves are an O(size) read. With `leaves` false (a reply with nothing to
    /// prove) they are not read and come back empty; the ledger's size is checked from its head
    /// instead, the same test as the leaf count, so the same note is answered or withheld.
    async fn witnessed_tree(&self, leaves: bool) -> Result<Option<(Checkpoint, String, Vec<Vec<u8>>)>, Response> {
        let Some(ck) = &self.cfg.checkpoint_key else {
            return Ok(None);
        };
        if self.cfg.witness_keys.is_empty() {
            return Ok(None);
        }
        let Some(stored) = self.ledger.checkpoint().await.map_err(store_err)? else {
            return Ok(None);
        };
        let note = String::from_utf8_lossy(&stored).into_owned();
        let known: Vec<Known> = std::iter::once(ck.clone())
            .chain(self.cfg.witness_keys.iter().cloned())
            .collect();
        let cp = match checkpoint::verify(&note, &known) {
            Ok((cp, v)) if v.signers.contains(&ck.name) && !v.witnesses.is_empty() => cp,
            _ => return Ok(None),
        };
        if !leaves {
            let held = self.ledger.head().await.map_err(store_err)?.map_or(0, |(i, _)| i + 1);
            return Ok((held >= cp.size).then_some((cp, note, Vec::new())));
        }
        let entries = self.ledger.range(0, cp.size).await.map_err(store_err)?;
        if entries.len() as u64 != cp.size {
            return Ok(None);
        }
        Ok(Some((cp, note, entries.into_iter().map(|(_, _, b)| b).collect())))
    }

    /// The ledger index recorded for a msg_id or a registry entry hash.
    pub(crate) async fn ledger_index(&self, hash: &[u8; 32]) -> Result<Option<u64>, Response> {
        Ok(self
            .blobs
            .get(&index_key(hash))
            .await
            .map_err(store_err)?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(u64::from_be_bytes))
    }

    /// Proof for the entry keyed by `hash` under the witnessed tree, or null.
    async fn proof_for(
        &self,
        hash: &[u8; 32],
        tree: Option<&(Checkpoint, String, Vec<Vec<u8>>)>,
    ) -> Result<Value, Response> {
        let Some((_, _, leaves)) = tree else {
            return Ok(Value::Null);
        };
        Ok(match self.ledger_index(hash).await? {
            Some(i) if i < leaves.len() as u64 => proof_value(leaves, i),
            _ => Value::Null,
        })
    }

    // ---- verify (§7.1) --------------------------------------------------------------------

    /// `verify`: the §5/§4 checks an envelope must pass against the registry view, each
    /// reported, then its place in the ledger under the witnessed checkpoint. Untrusted like
    /// every response (§7.5): signers check for themselves; this serves consoles and operators.
    async fn verify(&mut self, auth: &Authenticated<'_>) -> Response {
        let Args::Verify { envelope } = &auth.request.args else {
            unreachable!()
        };
        fn push(checks: &mut Vec<Value>, name: &str, r: Result<(), String>) -> bool {
            let ok = r.is_ok();
            checks.push(Value::Map(vec![
                (int(1), Value::Text(name.into())),
                (int(2), Value::Bool(ok)),
                (int(3), Value::Text(r.err().unwrap_or_default())),
            ]));
            ok
        }
        let mut checks: Vec<Value> = Vec::new();
        let id = plasma_core_proto::msg_id(envelope);
        let parsed = parse_envelope(envelope);
        if push(
            &mut checks,
            "envelope",
            parsed.as_ref().map(|_| ()).map_err(|e| e.to_string()),
        ) && let Ok(p) = &parsed
        {
            let key = self.view().key(&p.sign1.kid);
            if push(
                &mut checks,
                "kid",
                key.as_ref().map(|_| ()).ok_or_else(|| "unknown kid".to_string()),
            ) && let Some(key) = key
            {
                let alg_ok = key.kind == validate::KeyKind::Sig && key.alg == plasma_core_crypto::sign::ALG_EDDSA;
                let sender = if !alg_ok {
                    Err("kid is not an EdDSA signing key".to_string())
                } else if key.owner != p.header.snd {
                    Err("snd is not the kid's owner".to_string())
                } else {
                    Ok(())
                };
                push(&mut checks, "sender", sender);
                let st = self.view().status(&key.owner);
                push(
                    &mut checks,
                    "status",
                    if st == IdentityStatus::Active {
                        Ok(())
                    } else {
                        Err(format!("{st:?}").to_lowercase())
                    },
                );
                let ts = p.header.ts;
                let validity = if ts < key.valid_from {
                    Err("kid not yet valid at ts".to_string())
                } else if key.revoked_at.is_some() {
                    Err("kid revoked".to_string())
                } else if key.retired_at.is_some_and(|t| ts >= t) {
                    Err("kid retired at ts".to_string())
                } else {
                    Ok(())
                };
                push(&mut checks, "validity", validity);
                let sig = ed25519_dalek::VerifyingKey::from_bytes(&key.pk)
                    .map_err(|_| "registry key bytes".to_string())
                    .and_then(|vk| {
                        plasma_core_crypto::sign::verify(
                            &p.sign1,
                            &vk,
                            &plasma_core_crypto::domain(&self.cfg.bus_id, "msg"),
                        )
                        .map_err(|e| e.to_string())
                    });
                push(&mut checks, "signature", sig);
            }
        }
        let index = match self.ledger_index(&id).await {
            Ok(i) => i,
            Err(r) => return r,
        };
        let tree = match self.witnessed_tree(true).await {
            Ok(t) => t,
            Err(r) => return r,
        };
        let proof = match self.proof_for(&id, tree.as_ref()).await {
            Ok(p) => p,
            Err(r) => return r,
        };
        Response::result(Value::Map(vec![
            (int(1), Value::Array(checks)),
            (int(2), bytes(&id)),
            (int(3), index.map(|i| int(i as i128)).unwrap_or(Value::Null)),
            (int(4), proof),
            (
                int(5),
                tree.map(|(_, note, _)| Value::Text(note)).unwrap_or(Value::Null),
            ),
        ]))
    }

    // ---- inbox audit (§6.4) ----------------------------------------------------------------

    /// §6.4: `accept` and `required` do not start without a verified `audit_key` entry. A
    /// current key with no stored blob does not stop the bus, only sends sealed to it.
    pub async fn audit_start_check(&mut self, now: i64) -> Result<(), Response> {
        if self.cfg.audit_mode == AuditMode::Off {
            return Ok(());
        }
        self.refresh_view(now).await?;
        if self.view().audit.is_none() {
            return Err(Response::error(
                "config_invalid",
                "audit_mode: no verified audit_key entry",
                None,
            ));
        }
        Ok(())
    }

    pub(crate) fn is_audit_reader(&self, caller: &str) -> bool {
        self.is_auditor(caller) && self.cfg.audit_readers.iter().any(|a| a == caller)
    }

    /// `audit_key_put`: a current admin stores the wrapped seed, once, and only the bytes the
    /// `audit_key` entry names. Not ledgered.
    async fn audit_key_put(&mut self, auth: &Authenticated<'_>, now: i64) -> Response {
        let Args::AuditKeyPut { akid, wrapped } = &auth.request.args else {
            unreachable!()
        };
        if !self
            .view()
            .current_admins()
            .members
            .iter()
            .any(|(id, _, _)| *id == auth.caller)
        {
            return self
                .deny(auth, "acl_denied", "audit_key_put: not a current admin", now)
                .await;
        }
        let named = self
            .view()
            .audit
            .as_ref()
            .and_then(|a| a.at(now).find(|k| k.akid == *akid).map(|k| k.blob_hash));
        let Some(blob_hash) = named else {
            return Response::error("not_found", "audit_key_put: not a current auditor key", None);
        };
        if wrapped.is_empty() || plasma_core_crypto::sha256(wrapped) != blob_hash {
            return Response::error("bad_wrap", "audit_key_put: not the entry's blob_hash", None);
        }
        match self.registry.key_get(akid).await {
            Ok(None) => {}
            Ok(Some(StoredKey::Shredded)) => return Response::error("shredded", "audit_key_put", None),
            Ok(Some(StoredKey::Present(_))) => {
                return Response::error("conflict", "audit_key_put: already stored", None);
            }
            Err(e) => return store_err(e),
        }
        if let Err(e) = self.registry.key_put_once(akid, wrapped.clone()).await {
            return store_err(e);
        }
        Response::result(Value::Map(vec![]))
    }

    /// `audit_key_get`: `audit_readers` only. A read, so only a refusal is ledgered.
    async fn audit_key_get(&mut self, auth: &Authenticated<'_>, now: i64) -> Response {
        let Args::AuditKeyGet { akid } = &auth.request.args else {
            unreachable!()
        };
        if !self.is_audit_reader(&auth.caller) {
            return self
                .deny(auth, "acl_denied", "audit_key_get: not an audit reader", now)
                .await;
        }
        match self.registry.key_get(akid).await {
            Ok(Some(StoredKey::Present(blob))) => Response::result(Value::Map(vec![(int(1), Value::Bytes(blob))])),
            Ok(Some(StoredKey::Shredded)) => Response::error("shredded", "audit_key_get", None),
            Ok(None) => Response::error("not_found", "audit_key_get", None),
            Err(e) => store_err(e),
        }
    }

    /// `audit_key_shred`: `t` distinct current admins each sign
    /// `["audit_key_shred", bus_id, akid, reason]`. Ledgered before the blob is destroyed.
    async fn audit_key_shred(&mut self, auth: &Authenticated<'_>, request: &[u8], now: i64) -> Response {
        let Args::AuditKeyShred { akid, reason, sigs } = &auth.request.args else {
            unreachable!()
        };
        if reason.trim().is_empty() {
            return self
                .deny(auth, "bad_header", "audit_key_shred: empty reason", now)
                .await;
        }
        let signed = match plasma_core_crypto::canonical::encode(&Value::Array(vec![
            Value::Text("audit_key_shred".into()),
            Value::Text(self.cfg.bus_id.clone()),
            Value::Bytes(akid.to_vec()),
            Value::Text(reason.clone()),
        ])) {
            Ok(b) => b,
            Err(e) => return Response::error("bad_header", &e.to_string(), None),
        };
        let admins = self.view().current_admins();
        let approved = admins
            .members
            .iter()
            .filter(|(member, _, pk)| {
                // one verification per admin, however long the caller's list is
                sigs.iter().find(|(id, _)| id == member).is_some_and(|(_, sig)| {
                    <[u8; 64]>::try_from(sig.as_slice())
                        .is_ok_and(|sig| plasma_core_crypto::sign::verify_raw(pk, &signed, &sig).is_ok())
                })
            })
            .count() as u64;
        if approved < admins.t {
            return self
                .deny(auth, "threshold", "audit_key_shred: too few admin signatures", now)
                .await;
        }
        if self
            .view()
            .audit
            .as_ref()
            .is_some_and(|a| a.at(now).any(|k| k.akid == *akid))
        {
            return Response::error("conflict", "audit_key_shred: the key is still in use", None);
        }
        match self.registry.key_get(akid).await {
            Ok(Some(_)) => {}
            Ok(None) => return Response::error("not_found", "audit_key_shred", None),
            Err(e) => return store_err(e),
        }
        if let Err(e) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
            return store_err(e);
        }
        let request_hash = auth.request_hash;
        if let Err(r) = self
            .append(now, Ev::Registry, &auth.caller, "ok", |e| e.ref_ = Some(request_hash))
            .await
        {
            return r;
        }
        if let Err(e) = self.registry.key_shred(akid).await {
            return store_err(e);
        }
        Response::result(Value::Map(vec![]))
    }

    /// The envelope `msg_id` names, only if a verified `ok` `send` entry names it and the blob
    /// parses as that inbox envelope: other hash-keyed rows share the blob store.
    async fn audited_message(&mut self, msg_id: &[u8; 32]) -> Result<Option<(Vec<u8>, Header)>, Response> {
        let Some(index) = self.ledger_index(msg_id).await? else {
            return Ok(None);
        };
        let rows = self.ledger.range(index, index + 1).await.map_err(store_err)?;
        let pk = self.ledger_key.verifying_key();
        let sent = rows.iter().any(|(i, _, b)| {
            *i == index
                && matches!(
                    ledger::read(b, &pk, &self.cfg.bus_id),
                    Ok(ledger::Read::Known(e))
                        if e.ev == Ev::Send && e.outcome == "ok" && e.msg == Some(*msg_id)
                )
        });
        if !sent {
            return Ok(None);
        }
        let Some(envelope) = self.blobs.get(msg_id).await.map_err(store_err)? else {
            return Ok(None);
        };
        if plasma_core_proto::msg_id(&envelope) != *msg_id {
            return Ok(None);
        }
        let Ok(parsed) = parse_envelope(&envelope) else {
            return Ok(None);
        };
        let header = parsed.header;
        if !matches!(header.rcp, Rcp::Inbox(_)) {
            return Ok(None);
        }
        Ok(Some((envelope, header)))
    }

    /// `audit_get`: `audit_readers` only. The signed request (it carries the reason) is kept and
    /// the read is ledgered before any byte is returned. No queue state changes.
    async fn audit_get(&mut self, auth: &Authenticated<'_>, request: &[u8], now: i64) -> Response {
        let Args::AuditGet { msg_id, reason } = &auth.request.args else {
            unreachable!()
        };
        if !self.is_audit_reader(&auth.caller) {
            return self
                .deny(auth, "acl_denied", "audit_get: not an audit reader", now)
                .await;
        }
        if reason.trim().is_empty() {
            return self.deny(auth, "bad_header", "audit_get: empty reason", now).await;
        }
        let (envelope, header) = match self.audited_message(msg_id).await {
            Err(r) => return r,
            Ok(None) => {
                // not a live message: a row of the sealed historical import (A-283), if it is one
                return match self.import_row_for(msg_id).await {
                    Err(r) => r,
                    Ok(Some((row, sealed))) => self.import_read(auth, request, now, row, sealed).await,
                    Ok(None) => {
                        self.deny(auth, "not_found", "audit_get: no sent inbox message", now)
                            .await
                    }
                };
            }
            Ok(Some(m)) => m,
        };
        // a sealed body with no auditor wrap is the recipient's alone and is not returned
        let readable = !matches!(header.enc.as_ref().map(|e| &e.form), Some(EncForm::Direct { .. }));
        let body = if readable && header.blen > 0 {
            match self.payloads.get(&header.bh).await {
                Ok(b) => b,
                Err(e) => return store_err(e),
            }
        } else {
            None
        };
        if let Err(e) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
            return store_err(e);
        }
        let (msg_id, request_hash, peer) = (*msg_id, auth.request_hash, header.rcp.to_string());
        if let Err(r) = self
            .append(now, Ev::Registry, &auth.caller, "ok", |e| {
                e.ref_ = Some(request_hash);
                e.peer = Some(peer);
                e.msg = Some(msg_id);
                e.labels = vec!["audit-read".into()];
            })
            .await
        {
            return r;
        }
        Response::result(Value::Map(vec![
            (int(1), Value::Bytes(envelope)),
            (int(2), body.map(Value::Bytes).unwrap_or(Value::Null)),
        ]))
    }

    /// The `ts` of ledger entry `i`, or 0 if the row is not a readable entry of this bus.
    async fn entry_ts(&self, i: u64) -> Result<i64, Response> {
        let rows = self.ledger.range(i, i + 1).await.map_err(store_err)?;
        let pk = self.ledger_key.verifying_key();
        Ok(rows
            .iter()
            .find(|(n, _, _)| *n == i)
            .and_then(|(_, _, b)| match ledger::read(b, &pk, &self.cfg.bus_id) {
                Ok(ledger::Read::Known(e)) => Some(e.ts),
                _ => None,
            })
            .unwrap_or(0))
    }

    /// `audit_window`: `audit_readers` only. Metadata rows (id, from, to, kind, re, ts, size) of
    /// sent inbox messages whose `send` entry has `since <= ts <= until`, oldest first, never a
    /// body. The signed request is kept and the read is ledgered before any row is returned.
    async fn audit_window(&mut self, auth: &Authenticated<'_>, request: &[u8], now: i64) -> Response {
        let Args::AuditWindow {
            since,
            until,
            max,
            reason,
        } = &auth.request.args
        else {
            unreachable!()
        };
        if !self.is_audit_reader(&auth.caller) {
            return self
                .deny(auth, "acl_denied", "audit_window: not an audit reader", now)
                .await;
        }
        if reason.trim().is_empty() || *max == 0 || since > until {
            return self
                .deny(
                    auth,
                    "bad_header",
                    "audit_window: empty reason, max 0 or since after until",
                    now,
                )
                .await;
        }
        let max = (*max).min(AUDIT_WINDOW_MAX) as usize;
        let head = match self.ledger.head().await {
            Ok(h) => h.map_or(0, |(i, _)| i + 1),
            Err(e) => return store_err(e),
        };
        // the first entry with ts >= since: ledger time never goes backwards
        let (mut lo, mut hi) = (0u64, head);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.entry_ts(mid).await {
                Ok(ts) if (ts.max(0) as u64) < *since => lo = mid + 1,
                Ok(_) => hi = mid,
                Err(r) => return r,
            }
        }
        let pk = self.ledger_key.verifying_key();
        let stop = head.min(lo + AUDIT_WINDOW_SCAN);
        let mut rows: Vec<Value> = Vec::new();
        let (mut at, mut truncated, mut done) = (lo, false, false);
        while at < stop && !done {
            let to = (at + 256).min(stop);
            let page = match self.ledger.range(at, to).await {
                Ok(p) => p,
                Err(e) => return store_err(e),
            };
            if page.is_empty() {
                break;
            }
            for (_, _, b) in &page {
                let Ok(ledger::Read::Known(e)) = ledger::read(b, &pk, &self.cfg.bus_id) else {
                    continue;
                };
                if e.ts.max(0) as u64 > *until {
                    done = true;
                    break;
                }
                let (true, Some(msg_id)) = (e.ev == Ev::Send && e.outcome == "ok", e.msg) else {
                    continue;
                };
                let header = match self.audited_message(&msg_id).await {
                    Err(r) => return r,
                    Ok(None) => continue,
                    Ok(Some((_, h))) => h,
                };
                if rows.len() == max {
                    truncated = true;
                    done = true;
                    break;
                }
                rows.push(Value::Map(vec![
                    (int(1), Value::Bytes(msg_id.to_vec())),
                    (int(2), Value::Text(header.snd.clone())),
                    (int(3), Value::Text(header.rcp.to_string())),
                    (int(4), Value::Text(header.kind.as_str().to_string())),
                    (
                        int(5),
                        header.reply_to.map(|r| Value::Bytes(r.to_vec())).unwrap_or(Value::Null),
                    ),
                    (int(6), int(e.ts.max(0) as i128)),
                    (int(7), int(header.blen as i128)),
                ]));
            }
            at = to;
        }
        // the per-call scan limit ended the walk with the window not yet closed
        if !done && at < head {
            truncated = true;
        }
        let imported = match self.import_window(*since, *until, max).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        if let Err(e) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
            return store_err(e);
        }
        let request_hash = auth.request_hash;
        if let Err(r) = self
            .append(now, Ev::Registry, &auth.caller, "ok", |e| {
                e.ref_ = Some(request_hash);
                e.labels = vec!["audit-window".into()];
            })
            .await
        {
            return r;
        }
        let mut reply = vec![(int(1), Value::Array(rows)), (int(2), Value::Bool(truncated))];
        // a sealed historical batch is reported beside the live rows, never mixed into them
        if let Some(v) = imported {
            reply.push((int(3), v));
        }
        Response::result(Value::Map(reply))
    }

    // ---- ledger reads and checkpoints (§10.3) ---------------------------------------------

    pub(crate) fn is_auditor(&self, caller: &str) -> bool {
        // A reserved name is never an auditor, even if a config skipped the load check.
        !is_reserved_name(caller) && self.cfg.auditors.iter().any(|a| a == caller)
    }

    /// An identity that is never a space party, named or through a role or `*` (R6.1).
    pub(crate) fn is_audit_id(&self, id: &str) -> bool {
        id == crate::space_call::AUDIT_READER || self.is_auditor(id)
    }

    /// `ledger_get`: one page of signed entries, the head and the stored checkpoint note.
    /// Auditors only; a read, so not ledgered.
    async fn ledger_get(&mut self, auth: &Authenticated<'_>, now: i64) -> Response {
        let Args::LedgerGet { from, to } = &auth.request.args else {
            unreachable!()
        };
        if !self.is_auditor(&auth.caller) {
            return self.deny(auth, "acl_denied", "ledger_get: not an auditor", now).await;
        }
        let page = match self.ledger.range(*from, *to).await {
            Ok(p) => p,
            Err(e) => return store_err(e),
        };
        let head = match self.ledger.head().await {
            Ok(h) => h,
            Err(e) => return store_err(e),
        };
        let note = match self.ledger.checkpoint().await {
            Ok(n) => n,
            Err(e) => return store_err(e),
        };
        let (size, head_hash) = match head {
            Some((i, h)) => (i + 1, bytes(&h)),
            None => (0, Value::Null),
        };
        Response::result(Value::Map(vec![
            (int(1), Value::Array(page.iter().map(|(_, _, b)| bytes(b)).collect())),
            (int(2), int(size as i128)),
            (int(3), head_hash),
            (
                int(4),
                note.map(|n| Value::Text(String::from_utf8_lossy(&n).into_owned()))
                    .unwrap_or(Value::Null),
            ),
        ]))
    }

    /// `checkpoint_put` (§10.3): the note must verify with the pinned checkpoint key and name
    /// this bus; the bus recomputes the root over its own entries; the size never goes down and
    /// at an equal size only a note with at least as many verified signatures replaces the
    /// stored one. Then: store the note, keep the request as evidence, ledger `checkpoint`.
    /// A-167: this backend's slot is held at `now`. A row that cannot be read or decoded
    /// fails closed.
    async fn quiesced(&mut self, now: i64) -> Result<bool, Response> {
        let Some(slot) = self.cfg.slot else {
            return Ok(false);
        };
        let Some(bytes) = self.queue.quiesce_row(slot.as_str()).await.map_err(store_err)? else {
            return Ok(false);
        };
        match Row::decode(&bytes) {
            Some(row) => Ok(quiesce::gated(Some(&row), now)),
            None => Err(Response::error(
                "store_unavailable",
                "quiesce: row does not decode",
                Some(1),
            )),
        }
    }

    fn is_switch_identity(&self, caller: &str) -> bool {
        !is_reserved_name(caller) && self.cfg.switchers.iter().any(|s| s == caller)
    }

    /// A-167: `quiesce`/`unquiesce` on a held slot. No counter, repair, tamper entry or deny
    /// entry is written. The one write before the op itself is the nonce of a request that is
    /// signed by a switcher, names the op in the path, is inside the time window and is new.
    async fn held_switch(&mut self, op: &str, request: &[u8], now: i64) -> Response {
        // the view is read, not reconciled: a reconcile writes
        let view = match LogView::build(&mut self.registry, &self.cfg.bootstrap_pin, &self.cfg.bus_id).await {
            Ok(v) => v,
            Err(_) => return Response::error("store_unavailable", "quiesced: registry view", Some(1)),
        };
        let auth = match validate::authenticate_svc(request, &view, &self.cfg.bus_id, view.records.on) {
            Ok(a) => a,
            Err(r) => return Response::error(r.code, &r.detail, None),
        };
        if !self.is_switch_identity(&auth.caller) {
            return Response::error("acl_denied", "quiesce: not a switch identity", None);
        }
        if auth.request.op().as_str() != op {
            return Response::error("bad_header", "op in path differs from the signed op", None);
        }
        if auth.request.att.is_some() {
            return Response::error(
                "att_invalid",
                "per-request attestation is not verified by this bus",
                None,
            );
        }
        let epoch = match self.queue.nonce_epoch().await {
            Ok(e) => e,
            Err(e) => return store_err(e),
        };
        if let Err(r) = validate::time_window(&auth, now, epoch) {
            let retry = (r.code == "store_warming").then(|| validate::retry_after(now, epoch));
            return Response::error(r.code, &r.detail, retry);
        }
        let ttl = self.cfg.nonce_ttl_s.max(validate::NONCE_TTL_MIN_S);
        match self.queue.nonce_once(&auth.caller, &auth.request.nonce, now, ttl).await {
            Ok(true) => {}
            Ok(false) => return Response::error("nonce_reused", "nonce", None),
            Err(e) => return store_err(e),
        }
        self.view = Some(view);
        match &auth.request.args {
            Args::Quiesce { slot, session, until } => {
                self.quiesce(&auth, request, slot, *session, Some(*until), now).await
            }
            Args::Unquiesce { slot, session } => self.quiesce(&auth, request, slot, *session, None, now).await,
            Args::Advance { slot, epoch } => self.advance(&auth, request, slot, *epoch, now).await,
            _ => Response::error("bad_header", "op in path differs from the signed op", None),
        }
    }

    /// A-167 `quiesce` (`until` set) and `unquiesce` (`until` unset), docs/a167-quiesce-wire.md.
    async fn quiesce(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        slot: &str,
        session: [u8; 16],
        until: Option<u64>,
        now: i64,
    ) -> Response {
        // a held slot never gets here with another caller (held_switch)
        if !self.is_switch_identity(&auth.caller) {
            return self
                .deny(auth, "acl_denied", "quiesce: not a switch identity", now)
                .await;
        }
        // n1: a process that does not know its slot is never gated: refuse to say it is held
        if until.is_some() && self.cfg.slot.is_none() {
            return Response::error("store_unavailable", "quiesce: this process has no slot", None);
        }
        let (Some(slot), Some(key)) = (Slot::parse(slot), self.view().key(&auth.kid).map(|k| k.pk)) else {
            return Response::error("bad_header", "quiesce: slot or key", None);
        };
        let who = Who { key, slot, session };
        let mut answer = Response::error("internal", "", None);
        // the end of the window as granted (clamped); a release ends it now
        let mut ends = now;
        let done = self
            .queue
            .quiesce_apply(slot.as_str(), &hex::encode(key), &mut |row, journal| {
                let (write, response) = quiesce_step(row, journal, who, until, now);
                answer = response;
                if let RowWrite::Put(bytes) = &write.row
                    && let Some(row) = Row::decode(bytes)
                {
                    ends = row.until;
                }
                write
            })
            .await;
        if let Err(e) = done {
            return store_err(e);
        }
        if !answer.ok {
            return answer;
        }
        // every successful switch op is ledgered, with the signed request as its evidence
        if let Err(e) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
            return store_err(e);
        }
        let hash = auth.request_hash;
        let op = if until.is_some() { "quiesce" } else { "unquiesce" };
        let labels = vec![
            op.to_string(),
            format!("slot-{}", slot.as_str()),
            hex::encode(session),
            format!("until-{ends}"),
        ];
        match self
            .append(now, Ev::Failover, &auth.caller, "ok", |e| {
                e.ref_ = Some(hash);
                e.labels = labels;
            })
            .await
        {
            Ok(_) => answer,
            Err(r) => r,
        }
    }

    /// A-253 `status_set`: the caller replaces its OWN status row, if `seq` is strictly higher
    /// than the stored one. Not a message: no queue, no wake, no ledger entry. The row is
    /// `seq|ts|state|ref` (a ref never holds `|`).
    async fn status_set(
        &mut self,
        auth: &Authenticated<'_>,
        state: plasma_core_proto::request::Status,
        ref_id: &str,
        seq: u64,
        now: i64,
    ) -> Response {
        let row = format!("{seq}|{now}|{}|{ref_id}", state.as_str()).into_bytes();
        let mut stale = false;
        let done = self
            .queue
            .status_apply(&auth.caller, &mut |old| {
                if let Some(o) = old.and_then(StatusRow::decode)
                    && seq <= o.seq
                {
                    stale = true;
                    return None;
                }
                Some(row.clone())
            })
            .await;
        if let Err(e) = done {
            return store_err(e);
        }
        if stale {
            return self
                .deny(auth, "conflict", "status_set: seq is not above the stored row", now)
                .await;
        }
        Response::result(Value::Map(vec![(int(1), Value::Bool(true))]))
    }

    /// A-304/A-305 `topic_op`: one topic or cubby action over the topic rows of the store, so the
    /// next request, on another bus instance, sees it. A refusal is a `deny` entry with the rule's
    /// §15 code; an accepted action is one `registry` entry naming the action (and for a cubby the
    /// item's size) and no content. The entry is written before the rows change.
    async fn topic_op(&mut self, auth: &Authenticated<'_>, action: &str, params: &[u8], now: i64) -> Response {
        use crate::topics;
        // the switch comes before any read of a topic row: off, no topic or cubby state is touched
        if !self.cfg.topics_enabled {
            return self
                .deny(auth, "not_implemented", "topics are not enabled on this bus", now)
                .await;
        }
        let unreadable = |d: String| Response::error("store_unavailable", &d, Some(1));
        let env = topics::Env {
            worklog_on: self.worklog_on,
            auditor_ok: topics::auditor(action, params).is_none_or(|a| {
                let active = plasma_core_proto::validate::IdentityStatus::Active;
                self.view().subjects.iter().any(|s| s.id == a && s.status == active)
            }),
        };
        let slots = topics::slots(&auth.caller, action, params);
        let rows = match self.queue.topic_rows(&slots).await {
            Ok(r) => r,
            Err(e) => return store_err(e),
        };
        let first = match topics::step(env, &auth.caller, action, params, now, &rows) {
            Ok(s) => s,
            Err(d) => return unreadable(d),
        };
        let accepted = first.done.is_ok();
        let mut done = first.done;
        if let Ok(fields) = done {
            let fields = if action == "topic_read" {
                let page = match self.queue.topic_rows(&first.fetch).await {
                    Ok(r) => r,
                    Err(e) => return store_err(e),
                };
                match topics::with_messages(fields, &page) {
                    Ok(f) => f,
                    Err(d) => return unreadable(d),
                }
            } else {
                fields
            };
            let (label, size) = (action.to_string(), first.entry.map(|e| e.size));
            if let Err(r) = self
                .append(now, Ev::Registry, &auth.caller, "ok", |e| {
                    e.labels = vec![label];
                    e.blen = size;
                })
                .await
            {
                return r;
            }
            done = Ok(fields);
        }
        if !first.writes.is_empty() {
            // decided again over the rows as they are inside the write transaction: another
            // request may have changed them since the read above
            let mut again = None;
            let applied = self
                .queue
                .topic_apply(
                    &slots,
                    &mut |rows| match topics::step(env, &auth.caller, action, params, now, rows) {
                        Ok(s) => {
                            let writes = if s.done.is_ok() == accepted { s.writes } else { vec![] };
                            again = Some(Ok(s.done));
                            writes
                        }
                        Err(d) => {
                            again = Some(Err(d));
                            vec![]
                        }
                    },
                )
                .await;
            if let Err(e) = applied {
                return store_err(e);
            }
            match again {
                Some(Ok(d)) => done = d,
                Some(Err(d)) => return unreadable(d),
                None => return unreadable("the topic rows were not decided".to_string()),
            }
        }
        match done {
            Err((code, detail)) => self.deny(auth, code, &detail, now).await,
            Ok(fields) => Response::result(Value::Map(vec![(int(1), Value::Bool(true)), (int(2), fields)])),
        }
    }

    /// A-253 `status_summary`: counts and one row per agent. Any authenticated caller; no message
    /// content. A row older than `status_silent_s` counts as silent whatever it says.
    async fn status_summary(&mut self, now: i64) -> Response {
        let rows = match self.queue.status_rows().await {
            Ok(r) => r,
            Err(e) => return store_err(e),
        };
        let (mut active, mut idle, mut blocked, mut silent) = (0i128, 0i128, 0i128, 0i128);
        let mut list = Vec::new();
        for (name, bytes) in rows {
            let Some(r) = StatusRow::decode(&bytes) else { continue };
            let age = (now - r.ts).max(0);
            let state = if age > self.cfg.status_silent_s {
                silent += 1;
                "silent"
            } else {
                match r.state.as_str() {
                    "working" => active += 1,
                    "idle" => idle += 1,
                    _ => blocked += 1,
                }
                r.state.as_str()
            };
            list.push(Value::Map(vec![
                (int(1), Value::Text(name)),
                (int(2), Value::Text(state.into())),
                (int(3), Value::Text(r.ref_id)),
                (int(4), int(age as i128)),
            ]));
        }
        Response::result(Value::Map(vec![
            (
                int(1),
                Value::Map(vec![
                    (int(1), int(active)),
                    (int(2), int(idle)),
                    (int(3), int(blocked)),
                    (int(4), int(silent)),
                ]),
            ),
            (int(2), Value::Array(list)),
        ]))
    }

    /// A-167 `advance`: the active slot hands over to `to`. The ledger entry and the fence
    /// advance are one store transaction with the advance last, so nothing is written after
    /// it: this process may no longer write. `epoch` is the signed one, never read here.
    async fn advance(&mut self, auth: &Authenticated<'_>, request: &[u8], to: &str, epoch: u64, now: i64) -> Response {
        // a held slot never gets here with another caller (held_switch)
        if !self.is_switch_identity(&auth.caller) {
            return self
                .deny(auth, "acl_denied", "advance: not a switch identity", now)
                .await;
        }
        let Some(own) = self.cfg.slot else {
            return Response::error("store_unavailable", "advance: this process has no slot", None);
        };
        let Some(to) = Slot::parse(to) else {
            return Response::error("bad_header", "advance: slot", None);
        };
        if to.as_str() == own.as_str() {
            return Response::error("conflict", "advance: to this process's own slot", None);
        }
        if let Err(e) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
            return store_err(e);
        }
        let next = epoch.saturating_add(1);
        let mut e = blank_entry(now, Ev::Failover, &auth.caller, "ok");
        e.ref_ = Some(auth.request_hash);
        e.labels = vec![
            "advance".to_string(),
            format!("slot-{}", to.as_str()),
            format!("epoch-{next}"),
        ];
        for _ in 0..8 {
            let head = match self.ledger.head().await {
                Ok(h) => h,
                Err(x) => return store_err(x),
            };
            (e.i, e.prev) = match head {
                None => (0, [0u8; 32]),
                Some((i, h)) => (i + 1, h),
            };
            let signed = match e.sign(&self.ledger_key, &self.ledger_kid, &self.cfg.bus_id) {
                Ok(s) => s,
                Err(x) => return Response::error("internal", &x.to_string(), None),
            };
            let entry = (ledger::entry_hash(&signed), signed);
            match self
                .ledger
                .append_advancing(head.map(|(_, h)| h), entry, to.as_str(), epoch)
                .await
            {
                Ok(_) => {
                    return Response::result(Value::Map(vec![(
                        Value::Integer(1.into()),
                        Value::Integer(next.into()),
                    )]));
                }
                Err(StoreError::CasConflict) => {}
                Err(x) => return store_err(x),
            }
        }
        Response::error("store_unavailable", "ledger head contention", Some(1))
    }

    async fn checkpoint_put(&mut self, auth: &Authenticated<'_>, request: &[u8], now: i64) -> Response {
        let Args::CheckpointPut { note } = &auth.request.args else {
            unreachable!()
        };
        if !self.is_auditor(&auth.caller) {
            return self
                .deny(auth, "acl_denied", "checkpoint_put: not an auditor", now)
                .await;
        }
        let Some(ck) = self.cfg.checkpoint_key.clone() else {
            return self
                .deny(auth, "bad_checkpoint", "no checkpoint key is pinned", now)
                .await;
        };
        let known: Vec<Known> = std::iter::once(ck.clone())
            .chain(self.cfg.witness_keys.iter().cloned())
            .collect();
        let (cp, verified) = match checkpoint::verify(note, &known) {
            Ok(x) => x,
            Err(e) => return self.deny(auth, "bad_checkpoint", &e.to_string(), now).await,
        };
        if !verified.signers.contains(&ck.name) {
            return self
                .deny(auth, "bad_checkpoint", "not signed by the checkpoint key", now)
                .await;
        }
        if cp.origin != Checkpoint::origin_for(&self.cfg.bus_id) {
            return self.deny(auth, "bad_checkpoint", "origin", now).await;
        }
        let size = match self.ledger.head().await {
            Ok(Some((i, _))) => i + 1,
            Ok(None) => 0,
            Err(e) => return store_err(e),
        };
        if cp.size == 0 || cp.size > size {
            return self.deny(auth, "bad_checkpoint", "size beyond the ledger", now).await;
        }
        let stored = match self.ledger.checkpoint().await {
            Ok(n) => n,
            Err(e) => return store_err(e),
        };
        // Q3-26: true when the stored note covers at least as much as this one
        let is_stale = |stored: &Option<Vec<u8>>| -> bool {
            let Some(old) = stored else { return false };
            let Ok((ocp, ov)) = checkpoint::verify(&String::from_utf8_lossy(old), &known) else {
                return false;
            };
            let older = cp.size < ocp.size;
            // Q2-05: at an equal size the replacement must keep every key the stored note has
            // (by name). A count compare would let one witness be traded for another.
            let loses = cp.size == ocp.size
                && (ov.signers.iter().any(|n| !verified.signers.contains(n))
                    || ov
                        .witnesses
                        .iter()
                        .any(|(n, _)| !verified.witnesses.iter().any(|(m, _)| m == n)));
            older || loses
        };
        if is_stale(&stored) {
            return self
                .deny(
                    auth,
                    "checkpoint_stale",
                    "the stored checkpoint covers at least as much",
                    now,
                )
                .await;
        }
        // the bus's own tree over [0, size): the note's root must be ours
        let entries = match self.ledger.range(0, cp.size).await {
            Ok(v) => v,
            Err(e) => return store_err(e),
        };
        if entries.len() as u64 != cp.size {
            return store_err(StoreError::Unavailable("ledger range is short".into()));
        }
        let leaves: Vec<&[u8]> = entries.iter().map(|(_, _, b)| b.as_slice()).collect();
        let n = cp.size;
        if plasma_core_crypto::hash::merkle_root(&leaves) != cp.root {
            // Q3-07: a security entry caused by a request names it (§10.1 field 16), kept first
            if let Err(e) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
                return store_err(e);
            }
            let hash = auth.request_hash;
            if let Err(r) = self
                .append(now, Ev::Security, &auth.caller, "checkpoint_mismatch", |e| {
                    e.ref_ = Some(hash)
                })
                .await
            {
                return r;
            }
            return Response::error(
                "checkpoint_mismatch",
                "the note's root differs from the bus's own tree",
                None,
            );
        }
        let witnessed = !verified.witnesses.is_empty();
        // Q3-26: CAS on the note read above; on a conflict re-read and retry
        // once (re-checking staleness against the newer note), then surface it
        match self.ledger.set_checkpoint(stored, note.as_bytes().to_vec()).await {
            Ok(()) => {}
            Err(StoreError::CasConflict) => {
                let again = match self.ledger.checkpoint().await {
                    Ok(n) => n,
                    Err(e) => return store_err(e),
                };
                if is_stale(&again) {
                    return self
                        .deny(
                            auth,
                            "checkpoint_stale",
                            "the stored checkpoint covers at least as much",
                            now,
                        )
                        .await;
                }
                if let Err(e) = self.ledger.set_checkpoint(again, note.as_bytes().to_vec()).await {
                    return store_err(e);
                }
            }
            Err(e) => return store_err(e),
        }
        if let Err(e) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
            return store_err(e);
        }
        let hash = auth.request_hash;
        let index = match self
            .append(now, Ev::Checkpoint, &auth.caller, "ok", |e| {
                e.ref_ = Some(hash);
                e.count = Some(n);
                e.labels = vec![if witnessed { "witnessed" } else { "unwitnessed" }.into()];
            })
            .await
        {
            Ok(i) => i,
            Err(r) => return r,
        };
        Response::result(Value::Map(vec![
            (int(1), int(n as i128)),
            (int(2), Value::Bool(witnessed)),
            (int(3), int(index as i128)),
        ]))
    }

    // ---- registry (§9) --------------------------------------------------------------------

    /// `enrol` (first entry of a new identity) or `admin` (any later entry, or an `admins`
    /// entry). The entry's own signatures carry the authority; the caller only submits it.
    async fn registry_write(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        entry: Vec<u8>,
        is_enrol: bool,
        now: i64,
    ) -> Response {
        let (signed, e) = match registry::parse_entry(&entry) {
            Ok(x) => x,
            Err(err) => return self.deny(auth, map_registry_code(&err), &err.to_string(), now).await,
        };
        if is_enrol != (e.op == RegOp::Enrol) {
            return self
                .deny(
                    auth,
                    "bad_header",
                    "enrol carries an enrol entry; admin carries any other",
                    now,
                )
                .await;
        }
        // A-139 S8 (§9.2): a carry has no PoP and is valid for its move order, not the ±60 s
        // write window, so it enters only through the bootstrap file, never by request
        if e.op == RegOp::Carry {
            return self
                .deny(auth, "bad_header", "carry enters only through the bootstrap file", now)
                .await;
        }
        // F-005: the entry's ts picks the admin set that judges it, so it may not be ahead of
        // the bus clock, and its admin set must be the one in force now (a removed admin
        // cannot back-date a record)
        if let Err(err) = registry::entry_time(e.ts, now, &self.view().admins) {
            return self
                .deny(auth, map_registry_code(&err), "entry ts is not the bus's time", now)
                .await;
        }
        // F-005 C1: an admin change picks the set every later-dated entry is judged by, so a
        // back-dated one would re-judge entries already written (an honest staged removal
        // would turn them invalid). Strictly after: admins_at uses `since <= ts`, so an equal
        // ts would flip too. Admins entries carry no subject PoP, so nothing staged is lost.
        if e.subject == registry::SUBJECT_ADMINS && e.ts <= self.view().newest_ts {
            return self
                .deny(
                    auth,
                    "stale_ts",
                    "an admin change must be after the newest registry entry",
                    now,
                )
                .await;
        }
        let existing: Vec<Vec<u8>> = match self.registry.entries(&e.subject).await {
            Ok(v) => v.into_iter().map(|(_, b)| b).collect(),
            Err(x) => return store_err(x),
        };
        let prev_hash = existing.last().map(|b| registry::entry_hash(b));
        if e.prev != prev_hash {
            return self
                .deny(auth, "bad_header", "entry prev is not the subject's head", now)
                .await;
        }
        // §9.1 write rule (Q2-03): the entry's own ts picks the admin set that verifies it, so it
        // must be near the bus clock and not before the current set's `since`. Both subjects, the
        // `admins` chain included: a superseded quorum cannot date a rotation into its old era.
        if let Err(code) = registry::check_entry_write(&entry, &self.view().admins, now) {
            return self
                .deny(
                    auth,
                    code,
                    "entry ts is outside the window of the bus clock, or before the current admin set",
                    now,
                )
                .await;
        }
        let mut chain = existing;
        chain.push(entry.clone());
        let bus_id = self.cfg.bus_id.clone();
        // the (identity, kid) pairs the chain binds once this entry is on it
        let verdict = if e.subject == registry::SUBJECT_ADMINS {
            registry::verify_admins_chain(&chain, &self.cfg.bootstrap_pin, &bus_id).map(|sets| {
                sets.iter()
                    .flat_map(|s| s.members.iter().map(|(id, kid, _)| (id.clone(), *kid)))
                    .collect::<Vec<_>>()
            })
        } else if svc::Kind::of(&e.subject).is_some() {
            // a record is signed by admins and binds no key of its own
            svc::verify_record_chain(&e.subject, &chain, &self.view().admins, &bus_id).map(|_| Vec::new())
        } else {
            registry::verify_subject_chain(&e.subject, &chain, &self.view().admins, &bus_id)
                .map(|s| s.keys.iter().map(|k| (s.id.clone(), k.kid)).collect::<Vec<_>>())
        };
        let bound = match verdict {
            Ok(b) => b,
            Err(err) => {
                let code = map_registry_code(&err);
                return if code == "threshold" || code == "bad_pop" {
                    // §15: security entries; Q3-07: naming the request (§10.1 field 16), kept first
                    if let Err(x) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
                        return store_err(x);
                    }
                    let hash = auth.request_hash;
                    self.reject(
                        auth,
                        &Reject {
                            code,
                            detail: err.to_string(),
                            authenticated: true,
                            claimed: None,
                            claimed_kid: None,
                            security: true,
                        },
                        now,
                        |e| e.ref_ = Some(hash),
                    )
                    .await
                } else {
                    self.deny(auth, code, &err.to_string(), now).await
                };
            }
        };
        // §1: a kid names one identity. One key bound to two identities would make `snd`
        // attribution depend on lookup order, so the second binding is refused. Two keys under
        // one admins entry are refused by the entry's own validation. The check reads the view,
        // and `prev` serialises one subject's chain only, so two concurrent enrols of different
        // ids on one key can both pass; the view then holds the kid twice and `key()` resolves it
        // to no key, so both lose it and neither is misattributed (fail closed).
        if bound
            .iter()
            .any(|(owner, kid)| self.view().kid_holders(kid).iter().any(|h| h != owner))
        {
            return self
                .deny(
                    auth,
                    "bad_key",
                    "a key in this entry is already bound to another identity",
                    now,
                )
                .await;
        }
        // what one record may say depends on the others (A-119 contract §4, §6.1): refused at
        // write time, so a bad record never becomes a record
        if let Some(why) = self.record_conflict(&e) {
            return self.deny(auth, "bad_header", why, now).await;
        }
        let hash = registry::entry_hash(&entry);
        // erratum 9 (F-203): the space kind this write pairs with its `registry` entry, decided
        // before anything is written, so a record that changes nothing writes neither entry
        let prior = chain.len().checked_sub(2).map(|i| chain[i].as_slice());
        let paired = match paired_kind(&signed, &e, prior, hash) {
            Ok(p) => p,
            Err((code, why)) => return self.deny(auth, code, why, now).await,
        };
        // architect F-215 round 1: the ledger head before the registry takes the write. Any entry for
        // `hash` is after it, so the ledger append below scans only what was appended since
        // (another instance's repair may record this write first) and never appends blind
        let floor = match self.ledger.head().await {
            Ok(h) => h.map(|(i, _)| i),
            Err(x) => return store_err(x),
        };
        if let Err(x) = self
            .registry
            .append_entry(&e.subject, hash, entry.clone(), prev_hash)
            .await
        {
            return store_err(x);
        }
        if let Err(x) = self.blobs.put(auth.request_hash, Vec::new(), None).await {
            return store_err(x);
        }
        // a recover lifts a freeze and is a security event (§9.3)
        if e.op == RegOp::Recover
            && let Err(x) = self.registry.set_frozen(&e.subject, false).await
        {
            return store_err(x);
        }
        let ev = if e.op == RegOp::Recover {
            Ev::Security
        } else {
            Ev::Registry
        };
        let (subject, op) = (e.subject.clone(), e.op.as_str());
        let labels = vec![format!("op-{op}"), subject_label(&subject)];
        // the space kind at i + 1, in the same store transaction (erratum 9 items 3 and 7)
        let paired = paired.map(|body| lsp::SpaceEntry {
            i: 0,
            prev: [0; 32],
            ts: now,
            actor: auth.caller.clone(),
            outcome: "ok".into(),
            labels: labels.clone(),
            body,
        });
        // F-215 Q-A: the writer names the entry to map, for a `registry` entry and a recover's
        // `security` entry alike, so D13 covers every registry-log entry. If a repair recorded
        // this write first, its entry stands as the record and is mapped (record_ref)
        let mut x = blank_entry(now, ev, &auth.caller, "ok");
        x.ref_ = Some(hash);
        x.labels = labels;
        let index = match self.record_ref(&mut x, paired.as_ref(), hash, floor, None).await {
            Ok((i, _)) => i,
            // the F-166 MED: the caller learns only store_unavailable; the detail (a ledger
            // scan's "ledger entry i", told apart from a store outage) is the operator's
            Err(r) => {
                eprintln!(
                    "plasma-core: F-215 registry write unrecorded: {}: {}: {} now={now}",
                    hex::encode(hash),
                    r.code().unwrap_or_default(),
                    r.detail().unwrap_or_default()
                );
                if r.code().as_deref() == Some("store_unavailable") {
                    return Response::error("store_unavailable", "ledger", Some(1));
                }
                return r;
            }
        };
        // A-135 M5: the freeze record takes effect with its write. The record is in and
        // stands whatever happens here: if the switch cannot be moved now, the next tick
        // moves it (reconcile_freeze)
        if let (svc::FREEZE_SUBJECT, registry::Body::Switch { on }) = (subject.as_str(), &e.body)
            && let Err(r) = self.apply_freeze(*on, now).await
        {
            eprintln!(
                "plasma-core: freeze record written, switch not moved yet: {:?}",
                r.code()
            );
        }
        Response::result(Value::Map(vec![(int(1), bytes(&hash)), (int(2), int(index as i128))]))
    }

    /// The cross-record rules for a service record about to be written; `None` when it may be.
    fn record_conflict(&self, e: &registry::Entry) -> Option<&'static str> {
        let view = self.view();
        let rec = &view.records;
        match (svc::Kind::of(&e.subject)?, &e.body) {
            (_, registry::Body::Svc(t)) if !view.subjects.iter().any(|s| s.id == t.owner) => {
                Some("svc: the owner is not an enrolled identity")
            }
            (svc::Kind::Rule(id), registry::Body::Rule(rb)) if !rb.retired() => {
                if rb.groups().any(|g| rec.group(g).is_none()) {
                    Some("rule: names a group no live record defines")
                } else if rec.rules.len() >= svc::MAX_LIVE_RULES && !rec.rules.iter().any(|r| r.id == id) {
                    Some("rule: too many live rules")
                } else {
                    None
                }
            }
            // R6.1 (K2 C1, defence in depth): a role a live space names never takes an auditor
            (svc::Kind::Group(name), registry::Body::Group(gb))
                if gb.members.iter().any(|m| self.is_audit_id(m)) && !rec.spaces_naming(name).is_empty() =>
            {
                Some("group: a live space names it, and an auditor identity is never a party")
            }
            (svc::Kind::Group(name), registry::Body::Group(gb))
                if gb.retired() && !rec.rules_naming(name).is_empty() =>
            {
                Some("group: a live rule names it")
            }
            // R2.4: a role a space names stays defined while the space does
            (svc::Kind::Group(name), registry::Body::Group(gb))
                if gb.retired() && !rec.spaces_naming(name).is_empty() =>
            {
                Some("group: a live space names it")
            }
            // A-107 §10.2: a list is written for an inbox that exists, and a typo in a
            // group name must not narrow an inbox by accident
            (svc::Kind::Inbox(id), registry::Body::InboxAcl(a)) => {
                let enrolled = |i: &str| view.subjects.iter().any(|s| s.id == i);
                if !enrolled(id) {
                    Some("inbox_acl: the inbox is not an enrolled identity")
                } else if a.identities().any(|i| !enrolled(i)) {
                    // pair review SHOULD 2: a typo in a plain id narrows the inbox the same way
                    Some("inbox_acl: names a sender that is not an enrolled identity")
                } else if a.groups().any(|g| rec.group(g).is_none()) {
                    Some("inbox_acl: names a group no live record defines")
                } else {
                    None
                }
            }
            (svc::Kind::Space(name), registry::Body::Space(r)) => {
                use crate::space_call::{TOPIC, witness_of};
                if r.class != TOPIC {
                    // a queue parses (§2) but stage 1 serves the topic only
                    Some("space: class topic only")
                } else if rec.space_by_name(name).is_some_and(|old| old.record.class != r.class) {
                    Some("space: the class is fixed")
                } else if r.auditor_kid != hex::encode(self.ledger_kid)
                    || witness_of(&r.class) != Some(r.auditor_witness.as_str())
                {
                    Some("space: auditor is the pinned ledger kid and the class's witness setting")
                } else if r.indexer.is_some() {
                    Some("space: indexer not in stage 1")
                } else if r.roles().any(|g| rec.group(g).is_none()) {
                    Some("space: names a role no live record defines")
                } else if r.identities().any(|i| {
                    !view
                        .subjects
                        .iter()
                        .any(|s| s.id == i && s.status == IdentityStatus::Active)
                }) {
                    Some("space: names an identity that is not enrolled and active")
                } else if r.identities().any(|i| self.is_audit_id(i)) {
                    Some("space: an auditor identity is never a party")
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// `registry_get`: the subject's signed entries, oldest first, each with an inclusion proof
    /// of its `registry` ledger entry under the witnessed checkpoint (null when not covered,
    /// or when there is no witnessed checkpoint), and that checkpoint's note.
    async fn registry_get(&mut self, subject: &str) -> Response {
        let entries = match self.registry.entries(subject).await {
            Ok(v) => v,
            Err(x) => return store_err(x),
        };
        let tree = match self.witnessed_tree(true).await {
            Ok(t) => t,
            Err(r) => return r,
        };
        let mut proofs = Vec::with_capacity(entries.len());
        for (hash, _) in &entries {
            match self.proof_for(hash, tree.as_ref()).await {
                Ok(p) => proofs.push(p),
                Err(r) => return r,
            }
        }
        Response::result(Value::Map(vec![
            (int(1), Value::Array(entries.iter().map(|(_, b)| bytes(b)).collect())),
            (int(2), Value::Array(proofs)),
            (
                int(3),
                tree.map(|(_, note, _)| Value::Text(note)).unwrap_or(Value::Null),
            ),
        ]))
    }

    // ---- §7.4 steps 2–5 with their effects --------------------------------------------

    async fn admit<'a>(&mut self, request: &'a [u8], now: i64, transport: &str) -> Result<Authenticated<'a>, Response> {
        let svc_on = self.view().records.on;
        let auth = match validate::authenticate_svc(request, self.view(), &self.cfg.bus_id, svc_on) {
            Ok(a) => a,
            Err(r) => {
                debug_assert!(!r.authenticated);
                // the counter key says whether it holds a claimed sender or a transport address,
                // so a transport address never ends up in a `claimed` field. Whatever the host
                // passes as `transport` becomes a counter key, so it must be a fact the host can
                // trust and not a client-supplied header: the Spin front door passes one constant
                // (§10.1, D35). A minute that already holds its fill of counters keeps the count
                // and drops the claims, so invented key ids and names cannot grow the store.
                if r.security {
                    // forged_sender: the one unauthenticated failure that is a security entry,
                    // and the one where the key id is proven (its signature verified). Written
                    // before the counting, so trouble with a counter cannot lose it.
                    self.append(now, Ev::Security, UNAUTHENTICATED, r.code, |e| {
                        e.claimed = r.claimed.clone();
                        e.labels = r.claimed_kid.as_ref().map(ledger::kid_label).into_iter().collect();
                    })
                    .await?;
                }
                self.count_unauthenticated(&r, now, transport).await?;
                return Err(Response::error(r.code, &r.detail, None));
            }
        };
        let epoch = self.queue.nonce_epoch().await.map_err(store_err)?;
        if let Err(r) = validate::time_window(&auth, now, epoch) {
            let retry = (r.code == "store_warming").then(|| validate::retry_after(now, epoch));
            self.deny_replay_once(&auth.caller, r.code, request, now).await?;
            return Err(Response::error(r.code, &r.detail, retry));
        }
        let fresh = self
            .queue
            // a configured TTL can be longer, never shorter than the window needs (Q2-06)
            .nonce_once(
                &auth.caller,
                &auth.request.nonce,
                now,
                self.cfg.nonce_ttl_s.max(validate::NONCE_TTL_MIN_S),
            )
            .await
            .map_err(store_err)?;
        if !fresh {
            self.deny_replay_once(&auth.caller, "nonce_reused", request, now)
                .await?;
            return Err(Response::error("nonce_reused", "nonce", None));
        }
        // §7.3: no attestation plugin exists yet, so this bus verifies no token. A request that
        // carries one is refused rather than accepted as if it had been checked (Q2-07).
        if auth.request.att.is_some() {
            self.append(now, Ev::Deny, &auth.caller, "att_invalid", |_| {}).await?;
            return Err(Response::error(
                "att_invalid",
                "per-request attestation is not verified by this bus",
                None,
            ));
        }
        Ok(auth)
    }

    /// §7.4 steps 2–4: an unauthenticated failure is counted for the minute, never ledgered on
    /// its own (CONTRACT Promise 1); the flush turns closed minutes into `deny_summary`.
    async fn count_unauthenticated(&mut self, r: &Reject, now: i64, transport: &str) -> Result<(), Response> {
        let minute = now.div_euclid(60);
        // A store that cannot count the minute (one older than this bus, say) must not
        // turn every refusal into `store_unavailable`: the failure is counted with no
        // claim, as in a full minute but marked `uncounted`, and a store that is really
        // down fails the bump below.
        let rows = self.counters.rows(minute).await.ok();
        let source = Source::of(r, transport, rows);
        self.counters
            .bump(minute, r.code, &source.key())
            .await
            .map(|_| ())
            .map_err(store_err)
    }

    /// F16 (Q3-16): the `deny` entry of a refusal in `admit` that a byte-identical replay
    /// repeats. The first one per (caller, code, request) per [`REPLAY_LATCH_S`] is written;
    /// the repeats bump the caller's [`REPLAY_COUNTER`] for the minute. A latch the store
    /// cannot answer counts as first: a fault costs a second entry, never a lost one. The
    /// refusal itself is the caller's to return, the same either way.
    async fn deny_replay_once(
        &mut self,
        caller: &str,
        code: &'static str,
        request: &[u8],
        now: i64,
    ) -> Result<(), Response> {
        let claim = replay_claim(now.div_euclid(REPLAY_LATCH_S), caller, code, request);
        let first = !matches!(
            self.queue
                .nonce_once(REPLAY_CALLER, &claim, now, 2 * REPLAY_LATCH_S)
                .await,
            Ok(false)
        );
        if first {
            return self.append(now, Ev::Deny, caller, code, |_| {}).await.map(|_| ());
        }
        // best-effort like `denied`: a counter store error loses this count, never the refusal
        let _ = self
            .counters
            .bump(now.div_euclid(60), REPLAY_COUNTER, &sender_key(caller))
            .await;
        Ok(())
    }

    /// An authenticated rejection: a `deny` (or `security`) entry charged to the caller.
    pub(crate) async fn deny(
        &mut self,
        auth: &Authenticated<'_>,
        code: &'static str,
        detail: &str,
        now: i64,
    ) -> Response {
        let ev = if matches!(code, "fork" | "forged_sender") {
            Ev::Security
        } else {
            Ev::Deny
        };
        if let Err(r) = self.append(now, ev, &auth.caller, code, |_| {}).await {
            return r;
        }
        Response::error(code, detail, None)
    }

    async fn reject(
        &mut self,
        auth: &Authenticated<'_>,
        r: &Reject,
        now: i64,
        fill: impl FnOnce(&mut Entry),
    ) -> Response {
        let ev = if r.security { Ev::Security } else { Ev::Deny };
        if let Err(resp) = self.append(now, ev, &auth.caller, r.code, fill).await {
            return resp;
        }
        Response::error(r.code, &r.detail, None)
    }

    // ---- ledger -----------------------------------------------------------------------

    /// F-215 cond 6: the `bootstrap` anchor. The first ledger entry pins the exempt set: a
    /// start on an empty ledger writes it (a compare-and-set at the empty head, so two first
    /// starts write one), and every later start reads entry 0 and refuses, `store_unavailable`,
    /// when it is not an anchor or names another set. Editing `bootstrap_entries` after the
    /// first start would otherwise un-exempt the old entries silently (Rev 4 doc nit 2).
    pub async fn anchor_bootstrap(&mut self, now: i64) -> Result<(), Response> {
        let want = bootstrap_digest(&self.cfg.bootstrap_exempt);
        let refuse = |detail: String| {
            // the detail is the operator's only (stderr, the pod log), as for the reconcile
            eprintln!("plasma-core: F-215 bootstrap anchor refused: {detail} now={now}");
            Response::error("store_unavailable", "bootstrap anchor", Some(5))
        };
        let mut conflicted = false;
        for _ in 0..8 {
            let Some((_, bytes)) = self.ledger.get(0).await.map_err(store_err)? else {
                if conflicted {
                    // the empty-head CAS lost, yet entry 0 is still absent: the head is not
                    // empty but entry 0 is lost or pruned (architect NIT 1). Not contention.
                    return Err(refuse("ledger entry 0 missing, head not empty".into()));
                }
                let mut e = blank_entry(now, Ev::Security, UNAUTHENTICATED, BOOTSTRAP_ANCHOR);
                e.ref_ = Some(want);
                if self.append_at(None, &mut e, None, None).await?.is_some() {
                    return Ok(());
                }
                // another first start wrote entry 0: check that one
                conflicted = true;
                continue;
            };
            let pk = self.ledger_key.verifying_key();
            return match ledger::read(&bytes, &pk, &self.cfg.bus_id) {
                Ok(ledger::Read::Known(e)) if e.is_bootstrap_anchor() => {
                    if e.ref_ == Some(want) {
                        Ok(())
                    } else {
                        Err(refuse(format!(
                            "bootstrap_entries ({} entries) differ from the set pinned at entry 0",
                            self.cfg.bootstrap_exempt.len()
                        )))
                    }
                }
                Ok(_) => Err(refuse("ledger entry 0 is not a bootstrap anchor".into())),
                Err(x) => Err(refuse(format!("ledger entry 0: {x}"))),
            };
        }
        Err(Response::error("store_unavailable", "ledger head contention", Some(1)))
    }

    /// Append one entry: index and `prev` from the head, signed, CAS with retry (§10.1, D7).
    pub(crate) async fn append(
        &mut self,
        now: i64,
        ev: Ev,
        actor: &str,
        outcome: &str,
        fill: impl FnOnce(&mut Entry),
    ) -> Result<u64, Response> {
        self.append_paired(now, ev, actor, outcome, fill, None).await
    }

    /// [`Bus::append`], and with `paired` a space-kind entry at i + 1 linked to it, both in
    /// one store transaction ([`LedgerStore::append_pair`], erratum 9 item 7): both or neither.
    /// Returns i, the entry `fill` made.
    pub(crate) async fn append_paired(
        &mut self,
        now: i64,
        ev: Ev,
        actor: &str,
        outcome: &str,
        fill: impl FnOnce(&mut Entry),
        paired: Option<lsp::SpaceEntry>,
    ) -> Result<u64, Response> {
        let mut e = blank_entry(now, ev, actor, outcome);
        fill(&mut e);
        for _ in 0..8 {
            if let Some(i) = self.append_once(&mut e, paired.as_ref()).await? {
                return Ok(i);
            }
        }
        Err(Response::error("store_unavailable", "ledger head contention", Some(1)))
    }

    /// F-215: append `e` (and `paired`) as the ledger entry for registry-log entry `h`, unless
    /// an entry for `h` after index `after` is already in the ledger; then that entry is mapped
    /// and its index returned, `(i, false)`. `(i, true)` when this call appended. The head is
    /// read BEFORE the scan and the append is a compare-and-set at that head, so an entry
    /// another instance writes for `h` meanwhile (a repairer racing the writer, or another
    /// repairer: architect F-215 round 1) is either seen by the scan or makes the append conflict and
    /// the scan run again. Never a blind append; one entry for `h`, never two.
    async fn record_ref(
        &mut self,
        e: &mut Entry,
        paired: Option<&lsp::SpaceEntry>,
        h: [u8; 32],
        after: Option<u64>,
        not_before: Option<i64>,
    ) -> Result<(u64, bool), Response> {
        let unavailable =
            |what: &str, x: String| Response::error("store_unavailable", &format!("{what}: {x}"), Some(1));
        for _ in 0..8 {
            let head = self.ledger.head().await.map_err(store_err)?;
            if let Some(i) = self
                .find_ref(&h, after, not_before)
                .await
                .map_err(|x| unavailable("ledger scan", x))?
                .0
            {
                self.put_mapping(&h, i)
                    .await
                    .map_err(|x| unavailable("ledger index mapping", x))?;
                return Ok((i, false));
            }
            if let Some(i) = self.append_at(head, e, paired, Some(h)).await? {
                return Ok((i, true));
            }
        }
        Err(Response::error("store_unavailable", "ledger head contention", Some(1)))
    }

    /// One compare-and-set at the ledger head: `Ok(None)` when the head moved under it. It
    /// maps nothing: an entry for a registry-log entry goes through [`Bus::record_ref`], the
    /// only caller that passes a mapping, so no append maps an entry blind (security NIT).
    pub(crate) async fn append_once(
        &mut self,
        e: &mut Entry,
        paired: Option<&lsp::SpaceEntry>,
    ) -> Result<Option<u64>, Response> {
        let head = self.ledger.head().await.map_err(store_err)?;
        self.append_at(head, e, paired, None).await
    }

    /// [`Bus::append_once`] at a head the caller read: `Ok(None)`, and nothing written, when
    /// it is no longer the head.
    async fn append_at(
        &mut self,
        head: Option<(u64, [u8; 32])>,
        e: &mut Entry,
        paired: Option<&lsp::SpaceEntry>,
        map: Option<[u8; 32]>,
    ) -> Result<Option<u64>, Response> {
        let (i, prev) = match head {
            None => (0, [0u8; 32]),
            Some((i, h)) => (i + 1, h),
        };
        e.i = i;
        e.prev = prev;
        let signed = e
            .sign(&self.ledger_key, &self.ledger_kid, &self.cfg.bus_id)
            .map_err(|x| Response::error("internal", &x.to_string(), None))?;
        let hash = ledger::entry_hash(&signed);
        let written = match paired {
            None => self.ledger.append(head.map(|(_, h)| h), hash, signed).await,
            Some(k) => {
                let second = self.sign_space_on(Some((i, hash)), k.clone())?;
                self.ledger
                    .append_pair(head.map(|(_, h)| h), (hash, signed), (second.hash, second.bytes))
                    .await
            }
        };
        match written {
            Ok(idx) => {
                // D13: remember the leaf an envelope or a registry-log entry lives at; best
                // effort here, and a lost mapping of a registry-log head is put back by the
                // F-215 reconcile
                let key = match (e.ev, e.msg) {
                    (Ev::Send, Some(m)) => Some(m),
                    _ => map,
                };
                if let Some(k) = key {
                    let _ = self.blobs.put(index_key(&k), idx.to_be_bytes().to_vec(), None).await;
                }
                Ok(Some(idx))
            }
            Err(StoreError::CasConflict) => Ok(None),
            Err(x) => Err(store_err(x)),
        }
    }

    /// F-215 invariant R: every head of a chain that verified has a ledger entry. A head with
    /// no D13 mapping is repaired: the mapping is put back when the scan finds its entry, and
    /// a `recovered` pair is appended when it does not. `Ok(true)` when a repair lifted a
    /// freeze (the caller reads the view again). Any failure is `Err`: the caller fails closed.
    async fn reconcile(&mut self, now: i64, view: &LogView) -> Result<bool, String> {
        let mut unfroze = false;
        for head in &view.heads {
            // cond 7: an exempt head skips the mapping only; its chain verified above
            if self.cfg.bootstrap_exempt.contains(&head.hash) || self.mapped(&head.hash).await?.is_some() {
                continue;
            }
            unfroze |= self.repair(now, head).await?;
        }
        Ok(unfroze)
    }

    /// The D13 mapping of `h`, if any. A mapping that is not 8 bytes is an error.
    async fn mapped(&self, h: &[u8; 32]) -> Result<Option<u64>, String> {
        match self.blobs.get(&index_key(h)).await.map_err(|x| x.to_string())? {
            None => Ok(None),
            Some(b) => <[u8; 8]>::try_from(b.as_slice())
                .map(|a| Some(u64::from_be_bytes(a)))
                .map_err(|_| "ledger index mapping: not 8 bytes".to_string()),
        }
    }

    async fn put_mapping(&mut self, h: &[u8; 32], i: u64) -> Result<(), String> {
        self.blobs
            .put(index_key(h), i.to_be_bytes().to_vec(), None)
            .await
            .map_err(|x| x.to_string())
    }

    /// Repair one unmapped head (design (R), rulings 1-3, Q-B, Q-C, cond 8). Returns whether
    /// it lifted a freeze.
    async fn repair(&mut self, now: i64, head: &crate::view::Head) -> Result<bool, String> {
        let (signed, e) = registry::parse_entry(&head.entry).map_err(|x| format!("head entry: {x}"))?;
        let subject = subject_label(&head.subject);
        // the scan floor: after the index mapped for prev (cond 2); a bootstrap prev counts as
        // mapped with the floor at index 0 (D2 cond 3); the clock bound for a first entry only
        let (after, not_before) = match e.prev {
            None => (None, Some(e.ts.saturating_sub(validate::TS_WINDOW_S))),
            Some(p) if self.cfg.bootstrap_exempt.contains(&p) => (None, None),
            Some(p) => match self.mapped(&p).await? {
                Some(i) => (Some(i), None),
                // Q-B: a prev written before F-215 has no mapping; find it once and put it
                None => match self.find_ref(&p, None, None).await?.0 {
                    Some(i) => {
                        self.put_mapping(&p, i).await?;
                        (Some(i), None)
                    }
                    None => return Err(format!("{subject}: the head's prev is in no ledger entry")),
                },
            },
        };
        // Q-C / cond 8: the actor is by[0], a signer the chain verifier checked
        let actor =
            e.by.first()
                .cloned()
                .ok_or_else(|| format!("{subject}: the head has no by"))?;
        let ev = if e.op == RegOp::Recover {
            Ev::Security
        } else {
            Ev::Registry
        };
        let labels = vec![
            format!("op-{}", e.op.as_str()),
            subject.clone(),
            RECOVERED_LABEL.to_string(),
        ];
        let paired = paired_kind(&signed, &e, head.prior.as_deref(), head.hash)
            .map_err(|(code, why)| format!("{subject}: paired kind {code}: {why}"))?
            .map(|body| lsp::SpaceEntry {
                i: 0,
                prev: [0; 32],
                ts: now,
                actor: actor.clone(),
                outcome: "ok".into(),
                labels: labels.clone(),
                body,
            });
        // cond 3: a CAS conflict means another instance moved the head, maybe with this very
        // entry, so scan again; never append blind (record_ref)
        let mut x = blank_entry(now, ev, &actor, "ok");
        x.labels = labels;
        x.ref_ = Some(head.hash);
        match self
            .record_ref(&mut x, paired.as_ref(), head.hash, after, not_before)
            .await
        {
            // found: the write was ledgered and only its mapping was lost (a freeze set since
            // then is a later fork's, and stands)
            Ok((_, false)) => Ok(false),
            // appended: the write took effect unrecorded, so a recover may not have reached its
            // unfreeze either (registry_write orders it before the ledger)
            Ok((_, true)) if e.op == RegOp::Recover => {
                self.registry
                    .set_frozen(&head.subject, false)
                    .await
                    .map_err(|x| format!("{subject}: unfreeze: {x}"))?;
                Ok(true)
            }
            Ok((_, true)) => Ok(false),
            Err(r) => Err(format!(
                "{subject}: recovered append: {}: {}",
                r.code().as_deref().unwrap_or("error"),
                r.detail().as_deref().unwrap_or("")
            )),
        }
    }

    /// F-215: the ledger index of the `registry` or `security` entry whose `ref` is `h`,
    /// scanning back from the head. The scan stops after index `after` (an entry for `h` comes
    /// after the one for its prev: ruling cond 2), or after [`OLD_RUN`] entries in a row with
    /// `ts < not_before` (the clock bound, used only for a subject's first entry; a lagging
    /// instance that wrote more than that many entries after `h` makes it miss, which fails
    /// toward a second `recovered`, a residual security review accepted); with neither it reads the whole
    /// ledger (the Q-B backfill). Returns the index, if found, and how many entries it read.
    /// A short page or an entry that does not parse is an error: the caller fails closed.
    pub(crate) async fn find_ref(
        &self,
        h: &[u8; 32],
        after: Option<u64>,
        not_before: Option<i64>,
    ) -> Result<(Option<u64>, u64), String> {
        const PAGE: u64 = 64;
        let mut older = 0u64;
        let Some((head, _)) = self.ledger.head().await.map_err(|x| x.to_string())? else {
            return Ok((None, 0));
        };
        let floor = after.map_or(0, |a| a + 1);
        let pk = self.ledger_key.verifying_key();
        let (mut to, mut read) = (head + 1, 0u64);
        while to > floor {
            let from = to.saturating_sub(PAGE).max(floor);
            let page = self.ledger.range(from, to).await.map_err(|x| x.to_string())?;
            if page.len() as u64 != to - from {
                return Err(format!("ledger range {from}..{to} returned {} entries", page.len()));
            }
            for (i, _, bytes) in page.iter().rev() {
                read += 1;
                // the contract reader (8.4): a paired kind's space half (19 fields) and a later
                // build's kind are stepped over by their ts; a broken or unsigned entry refuses
                let ts =
                    match ledger::read(bytes, &pk, &self.cfg.bus_id).map_err(|x| format!("ledger entry {i}: {x}"))? {
                        ledger::Read::Known(e) => {
                            // a security entry counts only as a recover's (security NIT): a fork's
                            // security entry names a message, and is excluded by construction
                            let kind = e.ev == Ev::Registry
                                || (e.ev == Ev::Security && e.labels.iter().any(|l| l == "op-recover"));
                            if kind && e.ref_ == Some(*h) {
                                return Ok((Some(*i), read));
                            }
                            e.ts
                        }
                        ledger::Read::Space(e) => e.ts,
                        ledger::Read::Unknown(l) => l.ts,
                    };
                // the ledger's ts is each instance's clock and not ordered, so one older entry
                // proves nothing: stop after OLD_RUN in a row (security LOW, option a)
                match not_before {
                    Some(t) if ts < t => {
                        older += 1;
                        if older >= OLD_RUN {
                            return Ok((None, read));
                        }
                    }
                    _ => older = 0,
                }
            }
            to = from;
        }
        Ok((None, read))
    }

    /// `deny_summary` entries for every closed minute with unauthenticated failures (D6).
    /// The `call/` counters and [`SENDER_COUNTERS`] are not such failures and make none.
    ///
    /// Concurrency (Q3-27r): two flushes of the same closed minute are not single-flight. Each
    /// appends before its put-once mark ([`Self::mark_flushed`]) and the counters clear only
    /// after every append, and a closed minute never changes, so a race can append one entry
    /// twice but never lose one: the accepted F-032 residual. Single-flight needs a store
    /// put-if-absent claim (`BlobStore::put` returns no such result); that is a store row.
    pub(crate) async fn flush_summaries(&mut self, now: i64) -> Result<(), Response> {
        // one read: the closed minutes, and this minute's counters for the `call` limits
        let this_minute = now.div_euclid(60);
        let (closed, live): (Vec<ClosedCounter>, Vec<ClosedCounter>) = self
            .counters
            .closed((this_minute + 1) * 60)
            .await
            .map_err(store_err)?
            .into_iter()
            .partition(|c| c.0 < this_minute);
        self.live = live;
        self.carry_in_flight(&closed, now).await?;
        let mut minutes: Vec<i64> = vec![];
        for (minute, ..) in &closed {
            if !minutes.contains(minute) {
                minutes.push(*minute);
            }
        }
        // the `call/` counters: folds become `call` entries (contract §8.3), the rest of them
        // are limits and markers and are only cleared; none is an unauthenticated failure
        let (calls, closed): (Vec<ClosedCounter>, Vec<ClosedCounter>) =
            closed.into_iter().partition(|c| c.1.starts_with("call/"));
        // F-244 (F-A): the counters of an authenticated sender are keyed `id:<name>`, which
        // is not a failure source; summarised, each came out as a `deny_summary` with no sender
        // and no reason. They are only cleared with their minute.
        let closed: Vec<ClosedCounter> = closed
            .into_iter()
            .filter(|c| !SENDER_COUNTERS.contains(&c.1.as_str()))
            .collect();
        // contract §1.4: a closed minute's latched-deny repeats become one `deny` entry per
        // (snd, channel, reason), with the minute's count: at most 1 + 60 entries per key per
        // hour. Marked like every other flushed entry (F-032).
        let (repeats, closed): (Vec<ClosedCounter>, Vec<ClosedCounter>) =
            closed.into_iter().partition(|c| c.1 == DENY_REPEAT);
        for (minute, _, key, count) in repeats {
            let Some((snd, _channel, reason)) = parse_repeat_key(&key) else {
                continue;
            };
            let mark = flushed_key(minute, DENY_REPEAT, &[&key]);
            if self.flushed(&mark).await? {
                continue;
            }
            // a `deny` entry carries neither `peer` nor `count` (the ledger entry rules), so
            // the count rides as a label; the channel stays in the latch key only
            let labels = vec![
                crate::hooks::deny_label(reason),
                "latched".to_string(),
                format!("rep-{count}"),
            ];
            self.append(minute * 60 + 59, Ev::Deny, snd, crate::hooks::error_code(reason), |e| {
                e.labels = labels;
            })
            .await?;
            self.mark_flushed(mark, minute, now).await?;
        }
        // F-032: a minute's counters are cleared only after all of its entries are in, so a
        // flush that failed part way runs again from the start. Each entry leaves a put-once
        // mark after its append, and a rerun skips what is marked: a failed append wrote
        // nothing, so it is the only one written again. (A crash between an append and its
        // mark, or a mark put that fails after its append went in, still writes that one entry
        // twice; that is the residual.) The marks line up across reruns only because a closed
        // minute's counts never change between them: every bump (deny, fold key, slot take,
        // carry) is into the current minute, and which key ids get their own summary is ranked
        // by count. A bump into a closed minute would break that.
        for (minute, code, caller, count) in calls {
            if let Some(f) = crate::call::fold_of(&code, &caller, count) {
                let mark = flushed_key(minute, "call", &[&code, &caller]);
                if self.flushed(&mark).await? {
                    continue;
                }
                self.append(minute * 60 + 59, Ev::Call, &f.actor, &f.outcome, |e| {
                    e.peer = Some(f.peer);
                    e.count = Some(f.count);
                    e.labels = f.labels;
                })
                .await?;
                self.mark_flushed(mark, minute, now).await?;
            }
        }
        for s in refusals::summaries(closed) {
            let labels = s.labels();
            // "" for no claimed name is unambiguous only because valid_id refuses "": a
            // summary's claimed name is always a valid id
            let claimed = s.claimed.as_deref().unwrap_or("");
            let mut parts: Vec<&str> = vec![&s.code, claimed];
            parts.extend(labels.iter().map(String::as_str));
            let mark = flushed_key(s.minute, "deny_summary", &parts);
            if self.flushed(&mark).await? {
                continue;
            }
            self.append(s.minute * 60 + 59, Ev::DenySummary, UNAUTHENTICATED, &s.code, |e| {
                e.labels = labels;
                e.claimed = s.claimed;
                e.count = Some(s.count);
            })
            .await?;
            self.mark_flushed(mark, s.minute, now).await?;
        }
        for m in minutes {
            self.counters.clear(m).await.map_err(store_err)?;
        }
        Ok(())
    }

    /// Whether a flushed entry's mark is in (F-032).
    async fn flushed(&self, mark: &[u8; 32]) -> Result<bool, Response> {
        Ok(self.blobs.get(mark).await.map_err(store_err)?.is_some())
    }

    /// Put an entry's flushed mark (F-032).
    /// The mark lives a day from its first write, not from its minute (kw SHOULD), so a
    /// flush that fails for less than a day after an entry's mark is covered; the limit is
    /// below.
    /// Known limit (F-032 residual, LOW): the put is put-once and a rerun skips a marked
    /// entry without refreshing it, so a mark lasts a day from its FIRST write. A minute
    /// whose flush fails for over a day writes its already-marked entries again: a
    /// duplicate entry, never a lost one.
    async fn mark_flushed(&mut self, mark: [u8; 32], minute: i64, now: i64) -> Result<(), Response> {
        self.blobs
            .put(mark, vec![1], Some(now.max(minute * 60) + FLUSHED_MARK_TTL_S))
            .await
            .map_err(store_err)
    }

    // ---- send -------------------------------------------------------------------------

    async fn chain_state(&self, txn: &[u8; 16], step: u64, caller: &str) -> Result<ChainState, Response> {
        let head = self.queue.txn_head(txn).await.map_err(store_err)?;
        let existing =
            match self.queue.step_at(txn, step).await.map_err(store_err)? {
                None => None,
                Some((sender, msg_id)) => {
                    let envelope =
                        self.blobs.get(&msg_id).await.map_err(store_err)?.ok_or_else(|| {
                            Response::error("store_unavailable", "recorded envelope missing", Some(1))
                        })?;
                    Some(Existing {
                        sender,
                        msg_id,
                        envelope,
                    })
                }
            };
        Ok(ChainState {
            last_step: head.last_step,
            last_step_hash: head.last_step_hash,
            last_seq_of_sender: head
                .last_seq_by_sender
                .iter()
                .find(|(s, _)| s == caller)
                .map(|(_, n)| *n)
                .unwrap_or(0),
            parties: head.parties,
            existing,
        })
    }

    async fn send(&mut self, auth: &Authenticated<'_>, now: i64) -> Response {
        let Args::Send { message } = &auth.request.args else {
            unreachable!()
        };
        // the step is needed to look up the chain state; a header that does not parse is
        // rejected by plan() with the right code, so a failed peek just means "no state"
        let peek = parse_envelope(&message.envelope)
            .ok()
            .map(|p| (p.header.txn, p.header.step));
        let chain = match peek {
            Some((txn, step)) => match self.chain_state(&txn, step, &auth.caller).await {
                Ok(c) => c,
                Err(r) => return r,
            },
            None => ChainState::default(),
        };
        let plan = match sendp::plan(auth, self.view(), &self.cfg.bus_id, now, &chain) {
            Ok(p) => p,
            Err(r) => {
                let (txn, step) = peek.unzip();
                return self
                    .reject(auth, &r, now, |e| {
                        e.txn = txn;
                        e.step = step;
                    })
                    .await;
            }
        };
        let h = &plan.header;
        match plan.classification {
            Classification::ExactRetry => return self.exact_retry(&plan, now).await,
            Classification::StepTaken { resign } => {
                if resign {
                    let _ = self
                        .counters
                        .bump(now.div_euclid(60), "resign", &sender_key(&auth.caller))
                        .await;
                }
                let (txn, step) = (h.txn, h.step);
                return self
                    .reject(
                        auth,
                        &Reject {
                            code: "step_taken",
                            detail: if resign {
                                "re-signed identical content".into()
                            } else {
                                "another sender holds the step".into()
                            },
                            authenticated: true,
                            claimed: None,
                            claimed_kid: None,
                            security: false,
                        },
                        now,
                        |e| {
                            e.txn = Some(txn);
                            e.step = Some(step);
                        },
                    )
                    .await;
            }
            Classification::Fork { other } => {
                let (txn, step, id) = (h.txn, h.step, plan.msg_id);
                // Q3-04: the conflicting envelope is the evidence the entry's `msg` names (§10.1
                // field 16); it is stored before the freeze, so no freeze stands without it
                if let Err(x) = self.blobs.put(id, message.envelope.to_vec(), None).await {
                    return store_err(x);
                }
                if let Err(x) = self.registry.set_frozen(&auth.caller, true).await {
                    return store_err(x);
                }
                return self
                    .reject(
                        auth,
                        &Reject {
                            code: "fork",
                            detail: "two statements for one step".into(),
                            authenticated: true,
                            claimed: None,
                            claimed_kid: None,
                            security: true,
                        },
                        now,
                        |e| {
                            e.txn = Some(txn);
                            e.step = Some(step);
                            e.msg = Some(id);
                            e.ref_ = Some(other);
                        },
                    )
                    .await;
            }
            Classification::Fresh => {}
        }
        // routing (§12 is M5): a topic has no ACL entry yet, so publishing is denied by default
        let rcp = match &h.rcp {
            Rcp::Inbox(id) => id.clone(),
            Rcp::Topic(_) => {
                return self
                    .deny(auth, "acl_denied", "no ACL grants this topic (topics land in M5)", now)
                    .await;
            }
        };
        // A-135: the before-hook chain, after the frozen checks and before the acceptance point
        let (decision, labels) = match self.hook_decide(h, plan.msg_id, now).await {
            Ok(x) => x,
            Err(e) => return store_err(e),
        };
        let minute = now.div_euclid(60);
        match decision.outcome {
            crate::hooks::Outcome::Deliver => {}
            crate::hooks::Outcome::Deny(r) => {
                for (counter, _) in &decision.counters {
                    let _ = self.counters.bump(minute, counter, &sender_key(&auth.caller)).await;
                }
                let _ = self.counters.bump(minute, "denied", &sender_key(&auth.caller)).await;
                // contract §1.4: one `deny` entry per (snd, channel, reason) per hour; the
                // repeats that hour are counted per minute and the flush writes their counts
                let channel = format!("inbox:{rcp}");
                let latch = deny_latch_key(now.div_euclid(3600), &auth.caller, &channel, r);
                match self.blobs.get(&latch).await {
                    Err(e) => return store_err(e),
                    Ok(Some(_)) => {
                        let key = repeat_key(&auth.caller, &channel, r);
                        // best-effort like `denied`: a counter store error loses this count,
                        // never the refusal
                        let _ = self.counters.bump(minute, DENY_REPEAT, &key).await;
                    }
                    Ok(None) => {
                        // the reason rides on the entry as its `flag-` label
                        let label = crate::hooks::deny_label(r);
                        if let Err(resp) = self
                            .append(now, Ev::Deny, &auth.caller, crate::hooks::error_code(r), |e| {
                                e.labels = vec![label];
                            })
                            .await
                        {
                            return resp;
                        }
                        // a latch put that fails costs a second first entry, never a lost one;
                        // it lives to a minute past its hour, so it outlasts its hour's denies
                        let until = (now.div_euclid(3600) + 1) * 3600 + 60;
                        let _ = self.blobs.put(latch, vec![1], Some(until)).await;
                    }
                }
                return Response::error(crate::hooks::error_code(r), r, None);
            }
            crate::hooks::Outcome::Hold(_) => {}
        }
        if let Err((code, detail)) = self.audit_check(h, plan.body.as_deref()) {
            return self.deny(auth, code, detail, now).await;
        }
        // §6.4: never seal to a key that could be lost: its wrapped seed must be stored
        if let Some(EncForm::Framed { akid }) = h.enc.as_ref().map(|e| &e.form) {
            match self.registry.key_get(akid).await {
                Ok(Some(StoredKey::Present(_))) => {}
                Ok(_) => {
                    return self
                        .deny(auth, "auditor_missing", "no stored auditor key for enc.akid", now)
                        .await;
                }
                Err(e) => return store_err(e),
            }
        }
        // F-254 (§7.4 step 7): after ACL and the hook verdict, so it cannot probe a recipient
        // the sender may not reach, and before anything is stored or held. Not a hook verdict:
        // no mode turns it into a warning. The wire detail is empty; the status is only on the
        // sender's `deny` entry. Read from the view this request was validated against.
        let rcp_status = self.view().status(&rcp);
        if rcp_status != IdentityStatus::Active {
            let label = format!("rcp-{}", status_word(rcp_status));
            if let Err(resp) = self
                .append(now, Ev::Deny, &auth.caller, "recipient_inactive", |e| {
                    e.labels = vec![label];
                })
                .await
            {
                return resp;
            }
            return Response::error("recipient_inactive", "", None);
        }
        // the warn-mode counts go after the recipient check, as `held` does: a send refused
        // `recipient_inactive` has no send entry, so no `flag-` label to back a count (architect N1)
        for (counter, _) in &decision.counters {
            let _ = self.counters.bump(minute, counter, &sender_key(&auth.caller)).await;
        }
        // accepted and kept behind the freeze (contract section 3); thaw delivers it
        if matches!(decision.outcome, crate::hooks::Outcome::Hold(_)) {
            let _ = self.counters.bump(minute, "held", &sender_key(&auth.caller)).await;
        }
        let held = matches!(decision.outcome, crate::hooks::Outcome::Hold(_));
        // D2: content-addressed blobs first, then the atomic acceptance point
        if let Err(e) = self.blobs.put(plan.msg_id, plan.envelope.clone(), None).await {
            return store_err(e);
        }
        if let (Some(body), true) = (&plan.body, h.blen > 0)
            && let Err(e) = self
                .payloads
                .put(h.bh, body.clone(), h.class.as_deref().unwrap_or("standard"), None)
                .await
        {
            return store_err(e);
        }
        let rec = StepRecord {
            sender: h.snd.clone(),
            step: h.step,
            seq: h.seq,
            prev: h.psh,
            msg_id: plan.msg_id,
            rcp_party: sendp::rcp_party(h).map(String::from),
        };
        if let Err(e) = self.queue.record_step(&h.txn, &rec).await {
            let r = store_err(e);
            let code: &'static str = match r.code().as_deref() {
                Some("step_taken") => "step_taken",
                Some("bad_prev") => "bad_prev",
                Some("bad_step") => "bad_step",
                Some("seq_gap") => "seq_gap",
                _ => return r,
            };
            return self
                .deny(auth, code, "lost the race at the acceptance point", now)
                .await;
        }
        self.finish_send(&plan, labels, decision.role_writes, held, now).await
    }

    /// A-135: run the before-hook chain for a fresh inbox send. Returns the decision and the
    /// labels of the ledger `send` entry (facts, then one `flag-` per warn finding).
    async fn hook_decide(
        &self,
        h: &plasma_core_proto::header::Header,
        msg_id: [u8; 32],
        now: i64,
    ) -> Result<(crate::hooks::Decision, Vec<String>), plasma_core_store::StoreError> {
        use crate::hooks::{self, Mode};
        let modes = &self.cfg.hook_modes;
        // the freeze flag is the freeze check's input: unreadable fails closed in enforce
        let pinned = self.cfg.hook_pinned.contains(&h.snd)
            || self.view().current_admins().members.iter().any(|(n, _, _)| *n == h.snd);
        let enforce = modes.freeze == Mode::Enforce;
        let (frozen, unread) = freeze_read(self.registry.is_frozen(BUS_FREEZE).await, enforce, pinned)?;
        let Some(ctx) = hooks::BeforeCtx::from_header(&h.snd, h, msg_id, now, frozen, pinned) else {
            return Ok((hooks::Decision::deliver(), vec![]));
        };
        // cell 2's check: the ask's signed role record, default deny
        let roles = crate::ask_hook::AskRoles::new(ctx.ask, ctx.cell, &self.view().records);
        let wants = {
            use hooks::RoleCheck;
            let mut k = roles.wants(&ctx);
            k.truncate(hooks::MAX_ROLE_KEYS);
            k
        };
        // read ahead: the store is async and the chain is not. At most 8 small gets.
        let mut have = Ok(Vec::with_capacity(wants.len()));
        for k in wants {
            match self.blobs.get(&role_key(&k)).await {
                Ok(v) => {
                    if let Ok(h) = have.as_mut() {
                        h.push((k, v));
                    }
                }
                Err(_) => have = Err(hooks::Unavailable),
            }
        }
        let mut d = hooks::run_with(&ctx, modes, &RecordsAcl(&self.view().records), &roles, &mut |_| {
            std::mem::replace(&mut have, Ok(vec![]))
        });
        if unread {
            d.flags.push(hooks::reason::CHECK_UNAVAILABLE);
            d.counters.push(("would_hold", hooks::reason::CHECK_UNAVAILABLE));
        }
        let (facts, bad) = hooks::fact_labels(&ctx);
        if bad {
            d.flags.push(hooks::reason::BAD_REF);
        }
        // finish_send appends the audit label after these: leave it its slot, or an audited
        // send with a full set of flags would make a ledger entry over MAX_LABELS
        let audited = h.enc.as_ref().and_then(|e| e.akid()).is_some();
        let labels = hooks::with_flags(facts, &d.flags, ledger::MAX_LABELS - usize::from(audited));
        Ok((d, labels))
    }

    /// §6.4 on an inbox send, both directions (C1). The bus never opens a wrap: it checks the
    /// signed mark against `audit_mode`, the akid against the current set, and that the frame
    /// carries exactly the recipient's wrap and the auditor's. A plaintext send is not sealed,
    /// so it is not an audit downgrade and is left to the existing rules.
    fn audit_check(&self, h: &Header, body: Option<&[u8]>) -> Result<(), (&'static str, &'static str)> {
        let Some(enc) = &h.enc else {
            return Ok(());
        };
        let akid = match (&enc.form, self.cfg.audit_mode) {
            (EncForm::Direct { .. }, AuditMode::Required) => {
                return Err(("audit_required", "a sealed inbox send without its auditor wrap"));
            }
            (EncForm::Direct { .. }, _) => return Ok(()),
            (EncForm::Framed { .. }, AuditMode::Off) => {
                return Err(("bad_header", "enc: the audited form while audit_mode is off"));
            }
            (EncForm::Framed { akid }, mode) => {
                // `accept` is a canary: a recipient outside it would refuse the frame and the
                // message would dead-letter, so the bus refuses it at the door instead
                if mode == AuditMode::Accept {
                    let rcp = match &h.rcp {
                        Rcp::Inbox(r) => r.as_str(),
                        _ => "",
                    };
                    if !self.cfg.audit_canary.contains(h.snd.as_str()) || !self.cfg.audit_canary.contains(rcp) {
                        return Err(("bad_header", "enc: the audited form outside audit_canary"));
                    }
                }
                akid
            }
        };
        if !self.audit_akids.contains(akid) {
            return Err(("auditor_mismatch", "enc.akid is not a current auditor key"));
        }
        let frame = body
            .and_then(|b| Frame::decode(b).ok())
            .ok_or(("bad_tpc", "the body is not a well-formed frame"))?;
        if !frame.wraps_exactly(&enc.rkid, akid) {
            return Err(("bad_tpc", "the frame's wraps are not exactly {enc[3], enc[4]}"));
        }
        Ok(())
    }

    /// §7.4 step 7, F23: an exact retry of an accepted send. It answers the original response
    /// and never enqueues or ledgers the message a second time.
    /// - The stored response, if there is one, as is. A store fault is `store_unavailable`,
    ///   never read as "no response" (that would run the accept path again).
    /// - Else, if the `send` entry is in the ledger (its index record), the response is rebuilt
    ///   from that entry (its ts and index), stored, and answered: the write that did not finish
    ///   was only the response put.
    /// - Else the send stopped between the acceptance point and the ledger append (D2): finish
    ///   it. The enqueue is idempotent, and a delivered message is not re-enqueued (F23b).
    ///
    /// Residual: an append whose best-effort index put failed has no index record, so it is
    /// finished a second time. Reported to the core owner (D70).
    async fn exact_retry(&mut self, plan: &sendp::Plan, now: i64) -> Response {
        let key = response_key(&plan.msg_id);
        match self.blobs.get(&key).await {
            Err(e) => return store_err(e),
            Ok(Some(stored)) => {
                if let Ok(v) = plasma_core_crypto::canonical::decode_strict(&stored) {
                    return Response::result(v);
                }
            }
            Ok(None) => {}
        }
        let index = match self.ledger_index(&plan.msg_id).await {
            Err(r) => return r,
            Ok(None) => {
                // the repair runs the chain again for the labels and cell 2's records; it
                // was counted the first time, and it was accepted, so the outcome is not used.
                // No recipient check here (F-254): an ExactRetry passed the acceptance point,
                // which is after that check, while the recipient was active. Keep it so if
                // this path is reordered (KW N2).
                let (decision, labels) = match self.hook_decide(&plan.header, plan.msg_id, now).await {
                    Ok(x) => x,
                    Err(e) => return store_err(e),
                };
                let held = matches!(decision.outcome, crate::hooks::Outcome::Hold(_));
                return self.finish_send(plan, labels, decision.role_writes, held, now).await;
            }
            Ok(Some(i)) => i,
        };
        let entry = match self.ledger.range(index, index + 1).await {
            Err(e) => return store_err(e),
            Ok(rows) => rows.into_iter().find(|(i, _, _)| *i == index),
        };
        let ts = match entry.as_ref().map(|(_, _, b)| ledger::parse(b)) {
            Some(Ok((_, e))) if e.ev == Ev::Send && e.msg == Some(plan.msg_id) => e.ts,
            // an index record that does not point at this send's entry is a broken store
            _ => return Response::error("internal", "ledger index does not match the send entry", None),
        };
        let result = Value::Map(vec![
            (int(1), bytes(&plan.msg_id)),
            (int(2), int(ts as i128)),
            (int(3), int(index as i128)),
        ]);
        let encoded = plasma_core_crypto::canonical::encode(&result).expect("canonical");
        if let Err(e) = self.blobs.put(key, encoded, None).await {
            return store_err(e);
        }
        Response::result(result)
    }

    /// After the acceptance point: enqueue, ledger `send`, store the response (idempotent).
    async fn finish_send(
        &mut self,
        plan: &sendp::Plan,
        labels: Vec<String>,
        role_writes: Vec<(String, Vec<u8>)>,
        held: bool,
        now: i64,
    ) -> Response {
        let h = &plan.header;
        let Rcp::Inbox(rcp) = &h.rcp else {
            return Response::error("acl_denied", "topics land in M5", None);
        };
        // A-135: cell 2's records, put-once, before the message can be picked up. A store
        // error stops here; the sender's retry repairs it.
        for (k, v) in role_writes {
            if let Err(e) = self.blobs.put(role_key(&k), v, None).await {
                return store_err(e);
            }
        }
        // where the message goes is decided once: the first run writes it (put-once) and a
        // retry of a half-finished send reads it back, whatever the switch says by then
        let place = placed_key(&plan.msg_id);
        if let Err(e) = self.blobs.put(place, vec![held as u8], None).await {
            return store_err(e);
        }
        let held = match self.blobs.get(&place).await {
            Ok(Some(v)) => v == [1],
            Ok(None) => held,
            Err(e) => return store_err(e),
        };
        let mut released = false;
        if held {
            // once thaw released it, a retry must not hold it again
            released = match self.blobs.get(&released_key(&plan.msg_id)).await {
                Ok(m) => m.is_some(),
                Err(e) => return store_err(e),
            };
        }
        if held {
            // the recipient's hold queue, and the one bus-wide list thaw walks, both in
            // arrival order; both appends are idempotent, so a retry repairs a half write
            for ch in [format!("held:{rcp}"), HELD_ALL.to_string()] {
                if !released && let Err(e) = self.queue.enqueue(&ch, plan.msg_id, now).await {
                    return store_err(e);
                }
            }
        } else if let Err(e) = self
            .queue
            .enqueue_until(&format!("inbox:{rcp}"), plan.msg_id, now, self.dead_at(h, now))
            .await
        {
            return store_err(e);
        }
        let (msg_id, txn, step, seq, bh, blen, peer) =
            (plan.msg_id, h.txn, h.step, h.seq, h.bh, h.blen, h.rcp.to_string());
        let outcome = if held { "held" } else { "ok" };
        // the role check's labels (A-135), then the audit label: one list, never one
        // shadowing the other (a merge left the role labels unread, so six tests failed)
        let mut labels = labels;
        labels.extend(h.enc.as_ref().and_then(|e| e.akid()).map(ledger::aud_label));
        let index = match self
            .append(now, Ev::Send, &h.snd, outcome, |e| {
                e.peer = Some(peer);
                e.txn = Some(txn);
                e.step = Some(step);
                e.seq = Some(seq);
                e.msg = Some(msg_id);
                e.bh = Some(bh);
                e.blen = Some(blen);
                e.labels = labels;
            })
            .await
        {
            Ok(i) => i,
            Err(r) => return r,
        };
        // A-282: the pair's record, before a release below looks for it. Best effort: without
        // it the send still succeeds, with no counts in its result.
        let sent = pairs::Sent {
            from: &h.snd,
            to: rcp,
            id: plan.msg_id,
            dead_at: (!held).then(|| self.dead_at(h, now)),
            answers: h.reply_to.filter(|_| h.kind == plasma_core_proto::Kind::Reply),
        };
        // a §8.8 receipt is the client's own traffic, not a message the agent sent
        let counts = match h.kind {
            plasma_core_proto::Kind::Receipt => None,
            _ => pairs::on_send(&mut self.queue, sent, now, self.cfg.max_deliveries).await,
        };
        let mut result = vec![
            (int(1), bytes(&plan.msg_id)),
            (int(2), int(now as i128)),
            (int(3), int(index as i128)),
        ];
        if held {
            // a thaw may have cleared the switch between this send's check and its hold
            // append, after its last look at the list: then this send releases itself.
            // A set mark means a release began and may have stopped before the move (a
            // store error inside release_one): nobody else runs it again for this
            // message, so the retry finishes it here. It is a no-op once the move landed.
            let thawed = released
                || match self.registry.is_frozen(BUS_FREEZE).await {
                    Ok(frozen) => !frozen,
                    Err(e) => return store_err(e),
                };
            if thawed {
                if let Err(r) = self.release_one(h, plan.msg_id, now).await {
                    return r;
                }
                released = true;
            }
        }
        if held && !released {
            // `held: true`: accepted, not delivered until the bus thaws
            result.push((int(4), Value::Bool(true)));
            if let Err(r) = self.paused_notice(&h.snd, rcp, plan.msg_id, now).await {
                return r;
            }
        }
        if !held
            && is_work(h.kind)
            && let Err(e) = self.watch_start(WATCH_ACK, "acc", plan.msg_id, now).await
        {
            return store_err(e);
        }
        // after key 4: a retry reads the stored answer, whose keys are in canonical order
        if let Some(c) = counts {
            result.push((int(5), c.to_value()));
        }
        let result = Value::Map(result);
        let encoded = plasma_core_crypto::canonical::encode(&result).expect("canonical");
        if let Err(e) = self.blobs.put(response_key(&plan.msg_id), encoded, None).await {
            return store_err(e);
        }
        Response::result(result)
    }

    /// A-135 M4: start one timer of a work message, once. The queue entry goes first and
    /// the mark last; a start cut between the two is finished by the next sweep, which
    /// gives a bare entry its mark, and a timer that already ran is never started again.
    async fn watch_start(&mut self, channel: &str, tag: &str, id: [u8; 32], now: i64) -> Result<(), StoreError> {
        let key = watch_key(tag, &id);
        if self.blobs.get(&key).await?.is_some() {
            return Ok(());
        }
        self.queue.enqueue(channel, id, now).await?;
        self.blobs.put(key, now.to_be_bytes().to_vec(), None).await
    }

    /// A-135 M4: the recipient acked or deferred this message, or it went dead: no timer
    /// notice is owed for it any more. Only a watched (work) message gets the mark.
    async fn watch_done(&mut self, id: &[u8; 32]) -> Result<(), StoreError> {
        if self.blobs.get(&watch_key("acc", id)).await?.is_none() {
            return Ok(());
        }
        self.blobs.put(watch_key("done", id), vec![1], None).await
    }

    /// The sender named in a stored envelope, if it can still be read.
    async fn sender_of(&mut self, id: &[u8; 32]) -> Result<Option<String>, StoreError> {
        Ok(self
            .blobs
            .get(id)
            .await?
            .and_then(|env| parse_envelope(&env).ok().map(|p| p.header.snd)))
    }

    /// A-135 section 2: the bus's own notice to a sender about one of its messages. A
    /// ledger `send` entry by the bus with `ref` = that message and the label `about-<what>`.
    async fn notice(&mut self, snd: &str, about: &str, msg_id: [u8; 32], now: i64) -> Result<(), Response> {
        let (bus_id, peer) = (self.cfg.bus_id.clone(), format!("inbox:{snd}"));
        self.append(now, Ev::Send, &bus_id, "ok", |e| {
            e.peer = Some(peer);
            e.ref_ = Some(msg_id);
            e.labels = vec!["k-notice".into(), format!("about-{about}")];
        })
        .await
        .map(|_| ())
    }

    /// A-135 M4: the timer sweep. The host calls it on a clock (it is safe to call at any
    /// rate). A work message with no ack and no defer `ack_timer_s` after it was accepted
    /// is reported to its sender as `about-stuck`; one picked up and still unacked
    /// `read_timer_s` later as `about-read_unacked`. One notice each per message. The
    /// message itself stays where it is: the notice is the whole effect. Returns
    /// `(stuck, read_unacked)` notices written. Safe to run again after a failure: a crash
    /// can repeat a notice, never lose one.
    pub async fn sweep_timers(&mut self, now: i64) -> Result<(usize, usize), Response> {
        self.sweep_timers_within(now, usize::MAX).await
    }

    /// [`Bus::sweep_timers`], at most `batches` batches of 64 per list. What is left waits
    /// for the next call.
    async fn sweep_timers_within(&mut self, now: i64, batches: usize) -> Result<(usize, usize), Response> {
        let stuck = self
            .sweep_watch(WATCH_ACK, "acc", self.cfg.ack_timer_s, "stuck", now, batches)
            .await?;
        let unacked = self
            .sweep_watch(WATCH_READ, "read", self.cfg.read_timer_s, "read_unacked", now, batches)
            .await?;
        Ok((stuck, unacked))
    }

    async fn sweep_watch(
        &mut self,
        channel: &str,
        tag: &str,
        after: i64,
        about: &str,
        now: i64,
        batches: usize,
    ) -> Result<usize, Response> {
        let mut sent = 0usize;
        for _ in 0..batches {
            let ids = self.queue.peek(channel, 64, now).await.map_err(store_err)?;
            let mut removed = false;
            for id in ids {
                let key = watch_key(tag, &id);
                let mut mark = self.blobs.get(&key).await.map_err(store_err)?;
                if mark.is_none() {
                    // An entry with no mark: its start stopped between the two writes, or
                    // another instance is between them now. Nobody retries a pickup's or a
                    // release's start, so the sweep finishes it: the mark is put once
                    // (both instances then read the same value) and the timer runs from
                    // the value read back. The entry is never removed bare.
                    self.blobs
                        .put(key, now.to_be_bytes().to_vec(), None)
                        .await
                        .map_err(store_err)?;
                    mark = self.blobs.get(&key).await.map_err(store_err)?;
                }
                let started = mark
                    .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
                    .map(i64::from_be_bytes);
                // a mark that cannot be read is not a timer: the entry goes
                if let Some(t) = started {
                    if t.saturating_add(after) > now {
                        // Not due. The list is in start order except for an entry the
                        // sweep marked itself (its mark is later than its place), so one
                        // such entry must not hide a due one behind it: look past it,
                        // within this batch.
                        continue;
                    }
                    let done = self
                        .blobs
                        .get(&watch_key("done", &id))
                        .await
                        .map_err(store_err)?
                        .is_some();
                    if !done && let Some(snd) = self.sender_of(&id).await.map_err(store_err)? {
                        self.notice(&snd, about, id, now).await?;
                        sent += 1;
                    }
                }
                // one atomic removal, no lease: a crash before it repeats the notice at
                // the next sweep, never hides the entry
                self.queue
                    .transfer(&[channel], None, id, now)
                    .await
                    .map_err(store_err)?;
                removed = true;
            }
            if !removed {
                break;
            }
        }
        Ok(sent)
    }

    /// A-135 section 3: the paused notice, one per (sender, channel) per freeze. It is the
    /// bus's own ledger `send` entry with label `about-paused` and `ref` = the held message;
    /// the sender also has `held: true` in every held send's response. One freeze is named
    /// by the first message it holds, so a later freeze notifies again.
    async fn paused_notice(&mut self, snd: &str, rcp: &str, msg_id: [u8; 32], now: i64) -> Result<(), Response> {
        let first = self.queue.peek(HELD_ALL, 1, now).await.map_err(store_err)?;
        let mut d = b"plasma-core/a135/paused:".to_vec();
        d.extend_from_slice(first.first().unwrap_or(&msg_id));
        d.extend_from_slice(format!("{snd}>{rcp}").as_bytes());
        let mark = plasma_core_crypto::sha256(&d);
        if self.blobs.get(&mark).await.map_err(store_err)?.is_some() {
            return Ok(());
        }
        self.notice(snd, "paused", msg_id, now).await?;
        // the mark is written last: a crash before it repeats the notice, never loses it
        self.blobs.put(mark, vec![1], None).await.map_err(store_err)?;
        Ok(())
    }

    /// A-135 M5: the host's clock. The bus is built for one request and has no thread of
    /// its own, so every request offers a tick and at most one per `tick_period_s` takes
    /// it: one atomic claim per period decides, across instances too (the store's
    /// `nonce_once`, under a caller name no identity can have). The tick runs the timer
    /// sweep, at most `tick_batches` batches per list, and brings the freeze switch to what
    /// the admins' record says. Nothing here can fail the request it rides on: the timers
    /// are notices and the next period tries again. A bus that receives no request at all
    /// does not tick; any periodic caller (the checkpoint job, a mail waiter) is enough.
    ///
    /// Two limits. A thaw the tick has to run is not capped: the switch is cleared after
    /// the first pass, so a thaw cut short would leave held mail that nothing releases.
    /// And an instance that still holds the view from before a thaw record can set the
    /// switch again for one period; the next tick clears it.
    pub async fn tick(&mut self, now: i64) {
        let period = self.cfg.tick_period_s;
        if period <= 0 {
            return;
        }
        let slot = now.div_euclid(period);
        let mut claim = [0u8; 16];
        claim[8..].copy_from_slice(&slot.to_be_bytes());
        // the claim is taken before the work: one taker per period. A failed run is not
        // retried in its own period; the sweep and the reconcile are both safe to run late
        match self.queue.nonce_once(TICK_CALLER, &claim, now, 2 * period).await {
            Ok(true) => {}
            _ => return,
        }
        if let Err(r) = self.reconcile_freeze(now).await {
            eprintln!("plasma-core: tick: freeze record not applied: {:?}", r.code());
        }
        if let Err(r) = self.sweep_timers_within(now, self.cfg.tick_batches).await {
            eprintln!("plasma-core: tick: timer sweep failed: {:?}", r.code());
        }
    }

    /// A-135 M5: bring the freeze switch to what the admin-signed record says (subject
    /// [`svc::FREEZE_SUBJECT`]). No record, or a record set that failed verification, changes
    /// nothing. Returns the messages a thaw released. Idempotent: a switch that already
    /// agrees is left alone, so a thaw is not run twice for one record.
    pub async fn reconcile_freeze(&mut self, now: i64) -> Result<usize, Response> {
        let want = match (&self.view().records.err, self.view().records.freeze) {
            (None, Some(w)) => w,
            _ => return Ok(0),
        };
        self.apply_freeze(want, now).await
    }

    async fn apply_freeze(&mut self, want: bool, now: i64) -> Result<usize, Response> {
        let is = self.registry.is_frozen(BUS_FREEZE).await.map_err(store_err)?;
        match (want, is) {
            (true, false) => self.freeze_bus().await.map(|_| 0),
            (false, true) => self.thaw_bus(now).await,
            _ => Ok(0),
        }
    }

    /// A-135 section 3: set the freeze switch. From now a send that passes the checks is
    /// held (enforce) or flagged (warn). Idempotent.
    pub async fn freeze_bus(&mut self) -> Result<(), Response> {
        self.registry.set_frozen(BUS_FREEZE, true).await.map_err(store_err)
    }

    /// A-135 section 3: thaw. Held mail moves to its inbox in arrival order, each with a
    /// `send` entry of outcome `released`; only then is the switch cleared, so no send that
    /// arrives after the thaw is enqueued before the mail held until then. After the clear
    /// the list is walked again until a look taken after the clear finds it empty: a send
    /// that read the switch as set just before the clear is released here or releases
    /// itself (see `finish_send`), behind the earlier held mail and possibly behind a send
    /// accepted after the thaw. Safe to run again after a failure: each move is one atomic
    /// store operation that happens once. Returns the number of messages released.
    pub async fn thaw_bus(&mut self, now: i64) -> Result<usize, Response> {
        let mut released = 0usize;
        let mut cleared = false;
        loop {
            let (moved, seen) = self.drain_held(now).await?;
            released += moved;
            if cleared && seen == 0 {
                return Ok(released);
            }
            if !cleared {
                self.registry.set_frozen(BUS_FREEZE, false).await.map_err(store_err)?;
                cleared = true;
            }
        }
    }

    /// Walk the bus-wide hold list to its end. Returns (messages released, entries seen).
    async fn drain_held(&mut self, now: i64) -> Result<(usize, usize), Response> {
        let (mut moved, mut seen) = (0usize, 0usize);
        loop {
            let ids = self.queue.peek(HELD_ALL, 64, now).await.map_err(store_err)?;
            if ids.is_empty() {
                return Ok((moved, seen));
            }
            for id in ids {
                seen += 1;
                // the stored envelope names the recipient; one that cannot be read never
                // was deliverable (pickup would drop it too) and leaves the list
                let header = match self.blobs.get(&id).await.map_err(store_err)? {
                    Some(env) => parse_envelope(&env).ok().map(|p| p.header),
                    None => None,
                };
                match &header {
                    Some(h) if matches!(h.rcp, Rcp::Inbox(_)) => {
                        if self.release_one(h, id, now).await? {
                            moved += 1;
                        }
                    }
                    _ => {
                        // contract v5.2: the drop is on the record, as the bus's own
                        // `send` entry of outcome `dropped`. The entry goes first: a
                        // crash before the removal repeats it, never hides the drop.
                        let bus_id = self.cfg.bus_id.clone();
                        self.append(now, Ev::Send, &bus_id, "dropped", |e| e.msg = Some(id))
                            .await?;
                        self.queue
                            .transfer(&[HELD_ALL], None, id, now)
                            .await
                            .map_err(store_err)?;
                    }
                }
            }
        }
    }

    /// Release one held message. The mark goes first: from then on a retry of the send
    /// never puts the message back on hold. The move itself is one store operation (out of
    /// both hold queues, into the inbox), so a crash on either side of it cannot deliver
    /// twice or leave the message leased and unseen; the `released` entry follows the move,
    /// and a crash between the two loses that entry, never the mail. Returns whether this
    /// call moved it.
    async fn release_one(
        &mut self,
        h: &plasma_core_proto::header::Header,
        id: [u8; 32],
        now: i64,
    ) -> Result<bool, Response> {
        let Rcp::Inbox(rcp) = &h.rcp else {
            return Ok(false);
        };
        self.blobs
            .put(released_key(&id), vec![1], None)
            .await
            .map_err(store_err)?;
        if is_work(h.kind) {
            // the ack timer of held mail runs from its release
            self.watch_start(WATCH_ACK, "acc", id, now).await.map_err(store_err)?;
        }
        let held = format!("held:{rcp}");
        // §8.5 dead_after counts only time the bus was not frozen: held mail starts its count
        // at release
        let dead_at = self.dead_at(h, now);
        let moved = self
            .queue
            .transfer_until(&[HELD_ALL, &held], Some(&format!("inbox:{rcp}")), id, now, dead_at)
            .await
            .map_err(store_err)?;
        if moved {
            pairs::update(&mut self.queue, &h.snd, rcp, |p| p.released(&id, dead_at)).await;
            let (peer, txn, step, seq) = (h.rcp.to_string(), h.txn, h.step, h.seq);
            self.append(now, Ev::Send, &h.snd, "released", |e| {
                e.peer = Some(peer);
                e.txn = Some(txn);
                e.step = Some(step);
                e.seq = Some(seq);
                e.msg = Some(id);
            })
            .await?;
        }
        Ok(moved)
    }

    // ---- pickup / ack / nack ------------------------------------------------------------

    async fn own_channel(&mut self, auth: &Authenticated<'_>, channel: &Channel, now: i64) -> Result<String, Response> {
        match channel {
            Channel::Inbox => Ok(format!("inbox:{}", auth.caller)),
            Channel::Sub(_) => Err(self.deny(auth, "not_holder", "subscriptions land in M5", now).await),
            Channel::Queue(_) => Err(self
                .deny(auth, "not_holder", "shared queues are version 1.x", now)
                .await),
        }
    }

    async fn pickup(&mut self, auth: &Authenticated<'_>, now: i64) -> Response {
        let Args::Pickup { channel, max, .. } = &auth.request.args else {
            unreachable!()
        };
        let ch = match self.own_channel(auth, channel, now).await {
            Ok(c) => c,
            Err(r) => return r,
        };
        // §8.5: dead-letter first, then claim. A row whose holder still has a live lease is not
        // dead-lettered by count under them (F3); dead_at binds leased or not (F4).
        let dead = match self.queue.dead_letter(&ch, self.cfg.max_deliveries, now).await {
            Ok(d) => d,
            Err(e) => return store_err(e),
        };
        for id in dead {
            let peer = ch.clone();
            if let Err(r) = self
                .append(now, Ev::Dead, &auth.caller, "ok", |e| {
                    e.peer = Some(peer);
                    e.msg = Some(id);
                })
                .await
            {
                return r;
            }
            // A-135 M4: a dead letter alerts its sender (any kind), and ends its timers
            let snd = match self.sender_of(&id).await {
                Ok(s) => s,
                Err(e) => return store_err(e),
            };
            if let Some(snd) = snd {
                let max = self.cfg.max_deliveries;
                pairs::update(&mut self.queue, &snd, &auth.caller, |p| p.cleared(&id, now, max)).await;
                if let Err(r) = self.notice(&snd, "dead", id, now).await {
                    return r;
                }
            }
            if let Err(e) = self.watch_done(&id).await {
                return store_err(e);
            }
        }
        // §8.5 rule A2: build the whole reply first, then claim. Nothing below takes a lease or
        // counts a delivery until every item is built and the reply is known to fit, so a store
        // failure costs the recipient nothing and the next pickup sees the same entries.
        //
        // One entry that cannot be built (its envelope is gone or does not parse) is a different
        // case: the store answered, the entry is damaged. It is skipped, claimed with the rest so
        // the attempt is counted and leased, written to the ledger as `deliver` with outcome
        // `unbuildable`, and never put in the reply. After `max_deliveries` such attempts the
        // dead-letter step above moves it out, so it can not block the entries behind it.
        let peeked = match self.queue.peek(&ch, *max as usize, now).await {
            Ok(p) => p,
            Err(e) => return store_err(e),
        };
        // F15: an empty pickup proves nothing, so it reads the note and not the leaves
        let tree = match self.witnessed_tree(!peeked.is_empty()).await {
            Ok(t) => t,
            Err(r) => return r,
        };
        // (msg_id, message, index, proof), in claim order
        let mut built: Vec<([u8; 32], Value, Value, Value)> = Vec::new();
        let mut unbuildable: Vec<[u8; 32]> = Vec::new();
        // A-282: who sent each built item, for the pair's record
        let mut senders: Vec<([u8; 32], String)> = Vec::new();
        let (mut size, mut capped) = (0usize, false);
        for id in &peeked {
            let envelope = match self.blobs.get(id).await {
                Ok(Some(e)) => e,
                Ok(None) => {
                    unbuildable.push(*id);
                    continue;
                }
                Err(e) => return store_err(e),
            };
            let Ok(p) = parse_envelope(&envelope) else {
                unbuildable.push(*id);
                continue;
            };
            let body = if p.header.blen > 0 {
                // Q3-10: a body the header names but the store lacks fails closed as unbuildable
                match self.payloads.get(&p.header.bh).await {
                    Ok(Some(b)) => Some(b),
                    Ok(None) => {
                        unbuildable.push(*id);
                        continue;
                    }
                    Err(e) => return store_err(e),
                }
            } else {
                None
            };
            // A-282: taken now, `p` borrows the envelope that moves into the message
            let snd = p.header.snd.clone();
            let Ok(message) = (Message { envelope, body }).encode() else {
                unbuildable.push(*id);
                continue;
            };
            let Ok(message_v) = plasma_core_crypto::canonical::decode_strict(&message) else {
                unbuildable.push(*id);
                continue;
            };
            let index = match self.blobs.get(&response_key(id)).await {
                Ok(b) => b
                    .and_then(|b| plasma_core_crypto::canonical::decode_strict(&b).ok())
                    .and_then(|v| match v {
                        Value::Map(m) => m.into_iter().find(|(k, _)| *k == int(3)).map(|(_, v)| v),
                        _ => None,
                    })
                    .unwrap_or(Value::Null),
                Err(e) => return store_err(e),
            };
            let proof = match self.proof_for(id, tree.as_ref()).await {
                Ok(p) => p,
                Err(r) => return r,
            };
            let item_size = message.len()
                + plasma_core_crypto::canonical::encode(&proof)
                    .map(|b| b.len())
                    .unwrap_or(0)
                + PICKUP_ITEM_OVERHEAD;
            // the first item always goes, so one large message can never block the queue
            if !built.is_empty() && size + item_size > MAX_PICKUP_REPLY {
                capped = true;
                break;
            }
            size += item_size;
            senders.push((*id, snd));
            built.push((*id, message_v, index, proof));
        }
        // built and unbuildable together are exactly the entries looked at: a prefix of the
        // deliverable list, which is what `claim_ids` takes its ids from
        let ids: Vec<[u8; 32]> = built.iter().map(|b| b.0).chain(unbuildable.iter().copied()).collect();
        let claimed = match self
            .queue
            .claim_ids(&ch, &auth.caller, &ids, now, self.cfg.lease_s)
            .await
        {
            Ok(c) => c,
            Err(e) => return store_err(e),
        };
        // one row write per sender, however many of its messages this pickup took
        let mut by_sender: std::collections::BTreeMap<&str, Vec<([u8; 32], i64)>> = Default::default();
        for c in &claimed {
            if let Some((_, snd)) = senders.iter().find(|(id, _)| *id == c.msg_id) {
                by_sender.entry(snd).or_default().push((c.msg_id, c.lease_until));
            }
        }
        for (snd, got) in by_sender {
            pairs::update(&mut self.queue, snd, &auth.caller, |p| {
                for (id, lease_until) in &got {
                    p.picked(id, *lease_until, now);
                }
            })
            .await;
        }
        let mut items = Vec::new();
        for c in &claimed {
            // an id another pickup took between the peek and the claim is simply not in `claimed`
            let (peer, msg_id, delivery) = (ch.clone(), c.msg_id, c.delivery);
            if c.after_expiry
                && let Err(r) = self
                    .append(now, Ev::LeaseExpired, &auth.caller, "ok", |e| {
                        e.peer = Some(peer.clone());
                        e.msg = Some(msg_id);
                    })
                    .await
            {
                return r;
            }
            let Some(pos) = built.iter().position(|b| b.0 == c.msg_id) else {
                // counted and leased, never delivered
                if let Err(r) = self
                    .append(now, Ev::Deliver, &auth.caller, "unbuildable", |e| {
                        e.peer = Some(peer);
                        e.msg = Some(msg_id);
                        e.labels = vec![format!("delivery-{delivery}")];
                    })
                    .await
                {
                    return r;
                }
                continue;
            };
            let (_, message_v, index, proof) = built.swap_remove(pos);
            if let Err(r) = self
                .append(now, Ev::Deliver, &auth.caller, "ok", |e| {
                    e.peer = Some(peer);
                    e.msg = Some(msg_id);
                    e.labels = vec![format!("delivery-{delivery}")];
                })
                .await
            {
                return r;
            }
            // A-135 M4: a pickup of a work message starts its read timer, once (the mark
            // makes it once): not only the first delivery, whose start may have failed
            {
                match self.blobs.get(&watch_key("acc", &msg_id)).await {
                    Ok(None) => {}
                    Ok(Some(_)) => {
                        if let Err(e) = self.watch_start(WATCH_READ, "read", msg_id, now).await {
                            return store_err(e);
                        }
                    }
                    Err(e) => return store_err(e),
                }
            }
            let mut item = vec![
                (int(1), bytes(&c.msg_id)),
                (int(2), int(c.delivery as i128)),
                (int(3), int(c.lease_until as i128)),
                (int(4), message_v),
                (int(5), index),
            ];
            if proof != Value::Null {
                item.push((int(6), proof));
            }
            items.push(Value::Map(item));
        }
        let more = capped || more_after_claim(self.queue.stats(&ch, now).await);
        let mut result = vec![
            (int(1), Value::Array(items)),
            (int(2), Value::Bool(more)),
            (
                int(3),
                tree.map(|(_, note, _)| Value::Text(note)).unwrap_or(Value::Null),
            ),
        ];
        // A-282: the caller's pairs with something to report, for its summary
        let lines = pairs::lines(&self.queue, &auth.caller, now, self.cfg.max_deliveries).await;
        if !lines.is_empty() {
            let lines = lines
                .into_iter()
                .map(|(peer, c)| Value::Array(vec![Value::Text(peer), c.to_value()]))
                .collect();
            result.push((int(4), Value::Array(lines)));
        }
        Response::result(Value::Map(result))
    }

    async fn ack(&mut self, auth: &Authenticated<'_>, request: &[u8], now: i64) -> Response {
        let Args::Ack {
            channel,
            msg_id,
            delivery,
        } = &auth.request.args
        else {
            unreachable!()
        };
        let ch = match self.own_channel(auth, channel, now).await {
            Ok(c) => c,
            Err(r) => return r,
        };
        // no delivery number past u32 is ever handed out, so a wider one names none: refused
        // as stale, never truncated onto a live one (Q3-28)
        let acked = match u32::try_from(*delivery) {
            Ok(d) => self.queue.ack(&ch, &auth.caller, *msg_id, d).await,
            Err(_) => Err(StoreError::StaleDelivery),
        };
        if let Err(e) = acked {
            let r = store_err(e);
            return match r.code().as_deref() {
                Some("not_holder") => self.deny(auth, "not_holder", "", now).await,
                Some("stale_delivery") => self.deny(auth, "stale_delivery", "", now).await,
                Some("unknown_msg") => self.deny(auth, "unknown_msg", "", now).await,
                _ => r,
            };
        }
        // A-135 M4: the mark follows the ack that succeeded; a refused ack leaves the
        // timers running, and a crash between the two repeats a notice, never hides one
        if let Err(e) = self.watch_done(msg_id).await {
            return store_err(e);
        }
        self.pair_change(msg_id, &auth.caller, |p| p.done(msg_id, now)).await;
        self.ledgered_request(auth, request, now, Ev::Ack, &ch, Some(*msg_id))
            .await
    }

    async fn nack(&mut self, auth: &Authenticated<'_>, request: &[u8], now: i64) -> Response {
        let Args::Nack {
            channel,
            msg_id,
            delivery,
            ..
        } = &auth.request.args
        else {
            unreachable!()
        };
        let ch = match self.own_channel(auth, channel, now).await {
            Ok(c) => c,
            Err(r) => return r,
        };
        let backoff = nack_backoff(*delivery);
        let nacked = match u32::try_from(*delivery) {
            Ok(d) => self.queue.nack(&ch, &auth.caller, *msg_id, d, now + backoff).await,
            Err(_) => Err(StoreError::StaleDelivery),
        };
        if let Err(e) = nacked {
            let r = store_err(e);
            return match r.code().as_deref() {
                Some("not_holder") => self.deny(auth, "not_holder", "", now).await,
                Some("stale_delivery") => self.deny(auth, "stale_delivery", "", now).await,
                Some("unknown_msg") => self.deny(auth, "unknown_msg", "", now).await,
                _ => r,
            };
        }
        // A-135 M4: a nack is the recipient's defer: it answers the ack-or-defer timer.
        // The mark follows the nack that succeeded.
        if let Err(e) = self.watch_done(msg_id).await {
            return store_err(e);
        }
        self.pair_change(msg_id, &auth.caller, |p| p.put_off(msg_id, now)).await;
        self.ledgered_request(auth, request, now, Ev::Nack, &ch, Some(*msg_id))
            .await
    }

    /// §8.5 `hold`: ack's checks, then reset strikes and renew the lease. Only the first hold of an
    /// entry is ledgered (`hold`, with the request in `ref`); later holds write nothing.
    async fn hold(&mut self, auth: &Authenticated<'_>, request: &[u8], now: i64) -> Response {
        let Args::Hold {
            channel,
            msg_id,
            delivery,
        } = &auth.request.args
        else {
            unreachable!()
        };
        let ch = match self.own_channel(auth, channel, now).await {
            Ok(c) => c,
            Err(r) => return r,
        };
        // pair review ec6c9204 N1: a delivery past u32 is stale, never truncated onto a live one.
        let Ok(dv) = u32::try_from(*delivery) else {
            return self.deny(auth, "stale_delivery", "", now).await;
        };
        let held = match self
            .queue
            .hold(&ch, &auth.caller, *msg_id, dv, now, self.cfg.lease_s)
            .await
        {
            Ok(h) => h,
            Err(e) => {
                let r = store_err(e);
                return match r.code().as_deref() {
                    Some("not_holder") => self.deny(auth, "not_holder", "", now).await,
                    Some("stale_delivery") => self.deny(auth, "stale_delivery", "", now).await,
                    Some("unknown_msg") => self.deny(auth, "unknown_msg", "", now).await,
                    _ => r,
                };
            }
        };
        self.pair_change(msg_id, &auth.caller, |p| p.held(msg_id, held.lease_until))
            .await;
        // pair review 4fd6727f (a): ledger first, then mark. The flag is set only once `hold` is in
        // the ledger, so a failed append is retried as a first hold, and a failed mark answers
        // store_unavailable rather than ok (a retry ledgers again; a repeat is legal, §8.5).
        if held.first {
            let r = self
                .ledgered_request(auth, request, now, Ev::Hold, &ch, Some(*msg_id))
                .await;
            if !r.ok {
                return r;
            }
            if let Err(e) = self.queue.mark_held(&ch, *msg_id).await {
                return store_err(e);
            }
        }
        Response::result(Value::Map(vec![
            (int(1), Value::Bool(true)),
            (int(2), int(held.lease_until as i128)),
        ]))
    }

    /// A-282: change the record of the pair a message in `rcp`'s inbox belongs to. Best
    /// effort: a fault leaves the counts stale, never fails the call that made the change.
    async fn pair_change(&mut self, id: &[u8; 32], rcp: &str, change: impl Fn(&mut pairs::Pair)) {
        if let Ok(Some(snd)) = self.sender_of(id).await {
            pairs::update(&mut self.queue, &snd, rcp, change).await;
        }
    }

    /// §8.5 rule 2: an inbox entry is dead-lettered by age `dead_after` from `now` (its send, or
    /// its release from a freeze hold), or at the envelope's `deadline` when that is later.
    fn dead_at(&self, h: &plasma_core_proto::header::Header, now: i64) -> i64 {
        now.saturating_add(self.cfg.dead_after_s)
            .max(h.deadline.unwrap_or(i64::MIN))
    }

    /// §10.1 "requests are evidence": store the signed request, write the entry with `ref`.
    async fn ledgered_request(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        now: i64,
        ev: Ev,
        peer: &str,
        msg: Option<[u8; 32]>,
    ) -> Response {
        // A-135 M4: every nack is the recipient's defer (contract section 2, later states)
        let outcome = if ev == Ev::Nack { "deferred" } else { "ok" };
        if let Err(e) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
            return store_err(e);
        }
        let (peer, hash) = (peer.to_string(), auth.request_hash);
        if let Err(r) = self
            .append(now, ev, &auth.caller, outcome, |e| {
                e.peer = Some(peer);
                e.msg = msg;
                e.ref_ = Some(hash);
            })
            .await
        {
            return r;
        }
        Response::result(Value::Map(vec![(int(1), Value::Bool(true))]))
    }

    // ---- reads ------------------------------------------------------------------------

    async fn txn_state(&mut self, auth: &Authenticated<'_>, now: i64) -> Response {
        let Args::TxnState { txn } = &auth.request.args else {
            unreachable!()
        };
        let head = match self.queue.txn_head(txn).await {
            Ok(h) => h,
            Err(e) => return store_err(e),
        };
        if !head.parties.contains(&auth.caller) {
            return self.deny(auth, "not_party", "", now).await;
        }
        let my_seq = head
            .last_seq_by_sender
            .iter()
            .find(|(s, _)| *s == auth.caller)
            .map(|(_, n)| *n)
            .unwrap_or(0);
        let index = match head.last_step_hash {
            Some(h) => match self.blobs.get(&response_key(&h)).await {
                Ok(Some(b)) => plasma_core_crypto::canonical::decode_strict(&b)
                    .ok()
                    .and_then(|v| match v {
                        Value::Map(m) => m.into_iter().find(|(k, _)| *k == int(3)).map(|(_, v)| v),
                        _ => None,
                    })
                    .unwrap_or(Value::Null),
                _ => Value::Null,
            },
            None => Value::Null,
        };
        Response::result(Value::Map(vec![
            (int(1), int(head.last_step as i128)),
            (
                int(2),
                match head.last_step_hash {
                    Some(h) => bytes(&h),
                    None => Value::Null,
                },
            ),
            (int(3), int(my_seq as i128)),
            (
                int(4),
                Value::Array(head.parties.iter().map(|p| Value::Text(p.clone())).collect()),
            ),
            (int(5), index),
        ]))
    }

    /// §6.4 `audit_key_info`: `{1: [{1: akid, 2: pk_hash}]}`, current first. Any authenticated
    /// caller; not ledgered. A signer compares its own pin against it, never adopts it.
    fn audit_key_info(&self, now: i64) -> Response {
        let keys = match &self.view().audit {
            Some(a) => a
                .at(now)
                .map(|k| {
                    Value::Map(vec![
                        (int(1), Value::Bytes(k.akid.to_vec())),
                        (int(2), Value::Bytes(k.pk_hash.to_vec())),
                    ])
                })
                .collect(),
            None => vec![],
        };
        // key 2: the effective mode, so a deployment flipped to `off` is visible (§6.4)
        Response::result(Value::Map(vec![
            (int(1), Value::Array(keys)),
            (int(2), Value::Text(self.cfg.audit_mode.as_str().into())),
        ]))
    }

    /// Key 4: the store's count over its party rows (conversations), plus the registry-made
    /// topics whose parties name the caller with `read` now (R2.3: by id, role or `*`), whose
    /// notice is `parties`, and where someone else wrote past the caller's cursor. A topic not
    /// yet opened in the store has no log, so it counts 0.
    async fn spaces_changed(&self, caller: &str, spaces: &impl SpaceStore) -> Result<u64, StoreError> {
        use crate::space_call::{bit, notice_bits, record_parties, rights_of};
        let read = bit(plasma_core_proto::space_decision::Right::Read);
        let mut n = spaces.changed(caller, read).await?;
        let (roles, _, live) = self.world();
        for t in &self.view().records.spaces {
            if notice_bits(&t.record.notice) != plasma_core_store::space::NOTICE_PARTIES
                || rights_of(&record_parties(&t.record), caller, &roles, &live) & read == 0
            {
                continue;
            }
            if spaces.changed_in(&t.id, caller).await? {
                n += 1;
            }
        }
        Ok(n)
    }

    /// Keys 1-3 are the inbox; keys 4-6 are the space counts of draft 17 §5.8 and §12 item 1:
    /// 4 `spaces_changed` (spaces the caller may read, where its notice is due and someone else
    /// wrote past its cursor), 5 `asks_open` and 6 `asks_answered` (0 in S1: no ask lane yet).
    /// Keys 4-6 are absent when the bus has no space store (or it did not answer), so a bus
    /// without spaces answers exactly as before.
    async fn inbox_summary(&mut self, auth: &Authenticated<'_>, now: i64, spaces: &impl SpaceStore) -> Response {
        let st = match self.queue.stats(&format!("inbox:{}", auth.caller), now).await {
            Ok(s) => s,
            Err(e) => return store_err(e),
        };
        let mut m = vec![
            (int(1), int(st.deliverable as i128)),
            (int(2), int(st.in_flight as i128)),
            (int(3), int(st.dead as i128)),
        ];
        if let Ok(n) = self.spaces_changed(&auth.caller, spaces).await {
            m.push((int(4), int(n as i128)));
            m.push((int(5), int(0)));
            m.push((int(6), int(0)));
        }
        Response::result(Value::Map(m))
    }

    /// A-282 `sent_status` (§8.5): one row for each inbox message the caller sent to `peer`.
    /// Ids, states and times, never content. Read only, not ledgered.
    async fn sent_status(&mut self, auth: &Authenticated<'_>, peer: &str, now: i64) -> Response {
        let max = self.cfg.max_deliveries;
        let rows = match pairs::sent_rows(&self.queue, &auth.caller, peer, now, max).await {
            Ok(Some(rows)) => rows,
            Ok(None) => return Response::error("store_unavailable", "pair record unreadable", None),
            Err(e) => return store_err(e),
        };
        let rows = rows
            .into_iter()
            .map(|r| {
                Value::Array(vec![
                    Value::Bytes(r.id.to_vec()),
                    Value::Text(r.state.into()),
                    int(r.at as i128),
                ])
            })
            .collect();
        Response::result(Value::Map(vec![(int(1), Value::Array(rows))]))
    }
}

/// A-253: a stored status row, `seq|ts|state|ref`.
struct StatusRow {
    seq: u64,
    ts: i64,
    state: String,
    ref_id: String,
}

impl StatusRow {
    fn decode(b: &[u8]) -> Option<StatusRow> {
        let s = std::str::from_utf8(b).ok()?;
        let mut p = s.splitn(4, '|');
        Some(StatusRow {
            seq: p.next()?.parse().ok()?,
            ts: p.next()?.parse().ok()?,
            state: p.next()?.to_owned(),
            ref_id: p.next()?.to_owned(),
        })
    }
}

/// F-009: a `registry_get` subject whose chain says who may call what (a rule, a group or a
/// space). The gate is the prefix, not a parse of the name (security LOW1): a subject `Kind::of`
/// cannot read (`rule:BAD!`, a bare `group:`) is still a rights subject, and closed. Request
/// decoding refuses such a subject today (`registry_get.subject`); this does not lean on that.
fn rights_subject(subject: &str) -> bool {
    subject.starts_with(plasma_core_proto::svc::RULE_SUBJECT_PREFIX)
        || subject.starts_with(plasma_core_proto::svc::GROUP_SUBJECT_PREFIX)
        || subject.starts_with(plasma_core_proto::space_record::SPACE_SUBJECT_PREFIX)
}

#[cfg(test)]
mod tests {
    //! Bus-level behaviour on the in-memory stores (acceptance A2.3, A2.5, A2.6, A2.11–A2.15, the
    //! fork freeze of A2.2). Two enrolled identities, a static registry view, no network.
    use super::*;
    use ed25519_dalek::SigningKey;
    use plasma_core_proto::registry::{Body, Entry as RegEntry, kid_of, make_pop, sign_entry};
    use plasma_core_proto::request::{Args, Channel, Request};
    use plasma_core_store::mem::{MemCounter, MemLedger, MemPayload, MemQueue, MemRegistry};
    use plasma_core_store::{
        ClosedCounter, Digest, KeyStore, LedgerStore, RegistryStore, StoreError, StoredKey, block_on,
    };

    const BUS: &str = "testbus";
    const T0: i64 = 1_800_000_000;

    use crate::testkit::{self, Admins, Id, TestBus};

    /// Q5 port: a stats read that fails after the claim answers `more = true`, never `false`.
    #[test]
    fn a_stats_error_after_the_claim_answers_more_not_drained() {
        assert!(more_after_claim(Err(StoreError::Unavailable("stats".into()))));
        assert!(more_after_claim(Err(StoreError::UnknownMsg)));
        let counts = |deliverable| ChannelStats {
            deliverable,
            in_flight: 3,
            dead: 0,
        };
        assert!(more_after_claim(Ok(counts(1))));
        assert!(!more_after_claim(Ok(counts(0))), "a real zero still says drained");
    }

    fn ident(name: &'static str, seed: u8) -> Id {
        // the bus tests' KEM seed convention: the signing seed byte XOR 0x55 (kept for the vectors)
        testkit::ident_from(name, [seed; 32], [seed ^ 0x55; 32])
    }

    fn admins() -> Admins {
        testkit::admins(BUS, T0 - 86_400)
    }

    fn enrol_entry(adm: &Admins, id: &Id, ts: i64) -> Vec<u8> {
        testkit::enrol_entry(BUS, adm, id, ts)
    }

    /// A bus whose registry log holds the admins bootstrap and one enrol entry per identity.
    async fn bus_with(adm: &Admins, ids: &[&Id]) -> TestBus {
        testkit::bus_with(BUS, adm, ids, T0 - 3600, T0 - 3600).await
    }

    async fn bus(ids: &[&Id]) -> TestBus {
        bus_with(&admins(), ids).await
    }

    fn request(id: &Id, args: Args, nonce: u8, ts: i64) -> Vec<u8> {
        testkit::request(BUS, id, args, nonce, ts)
    }

    #[allow(clippy::too_many_arguments)]
    fn ctl(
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
        testkit::ctl(BUS, from, to, txn, step, seq, psh, body, nonce, ts)
    }

    const RKID: [u8; 16] = [0x11; 16];
    const AKID: [u8; 16] = [0xa1; 16];

    /// §6.2 old form: one seal to `RKID`.
    fn direct() -> (plasma_core_proto::header::Enc, Vec<u8>) {
        let enc = plasma_core_proto::header::Enc {
            suite: plasma_core_proto::header::SUITE,
            rkid: RKID,
            form: EncForm::Direct {
                enc: vec![7; plasma_core_proto::header::ENC_LEN],
            },
        };
        (enc, vec![9; 64])
    }

    /// §6.4 audited form naming `akid`, with a frame whose wraps are `rkids` (ascending).
    fn framed(akid: [u8; 16], rkids: &[[u8; 16]]) -> (plasma_core_proto::header::Enc, Vec<u8>) {
        let enc = plasma_core_proto::header::Enc {
            suite: plasma_core_proto::header::SUITE,
            rkid: RKID,
            form: EncForm::Framed { akid },
        };
        let frame = Frame {
            enc_c: vec![1; 8],
            ct_c: vec![2; 8],
            wraps: rkids
                .iter()
                .map(|r| plasma_core_crypto::framing::Wrap {
                    rkid: *r,
                    enc: vec![3; 8],
                    ct: vec![4; 8],
                })
                .collect(),
        };
        (enc, frame.encode().unwrap())
    }

    /// alice sends one `msg` to bob on a bus in `mode` with `akids` current; the response.
    fn audited_send(
        mode: AuditMode,
        akids: &[[u8; 16]],
        sealed: (plasma_core_proto::header::Enc, Vec<u8>),
    ) -> (Response, Vec<Entry>) {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.audit_mode = mode;
            bus.cfg.audit_canary = ["alice".to_string(), "bob".to_string()].into();
            bus.audit_akids = akids.to_vec();
            for akid in akids {
                bus.registry.key_put_once(akid, vec![1]).await.unwrap();
            }
            let m = testkit::msg(BUS, &a, "bob", [5; 16], sealed.0, &sealed.1, 1, T0);
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "192.0.2.1")
                .await;
            let e = entries(&bus).await;
            (r, e)
        })
    }

    fn refused_with(r: &Response, code: &str) {
        assert!(!r.ok, "{r:?}");
        assert_eq!(r.code().as_deref(), Some(code), "{r:?}");
    }

    fn status_args(state: plasma_core_proto::request::Status, r: &str, seq: u64) -> Args {
        Args::StatusSet {
            state,
            ref_id: r.into(),
            seq,
        }
    }

    fn summary_counts(r: &Response) -> Vec<i128> {
        assert!(r.ok, "{r:?}");
        let Value::Map(m) = &r.body else { panic!("{r:?}") };
        let Value::Map(c) = &m[0].1 else { panic!("{r:?}") };
        c.iter()
            .map(|(_, v)| match v {
                Value::Integer(i) => i128::from(*i),
                _ => panic!("{r:?}"),
            })
            .collect()
    }

    /// A-253: a set replaces the caller's own row only when `seq` is strictly higher; a replay and
    /// a lower seq are `conflict`. Also the restart case: a sender whose counter was lost starts
    /// again at a low seq and is refused until it passes the bus's floor.
    #[test]
    fn status_set_needs_a_higher_seq_and_a_lost_counter_is_refused() {
        use plasma_core_proto::request::Status::*;
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            let r = bus
                .handle(
                    "status_set",
                    &request(&a, status_args(Working, "A-253", 5), 1, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            for (n, seq) in [(2u8, 5u64), (3, 4), (4, 1)] {
                let r = bus
                    .handle("status_set", &request(&a, status_args(Idle, "", seq), n, T0), T0, "t")
                    .await;
                refused_with(&r, "conflict");
            }
            let r = bus
                .handle("status_summary", &request(&a, Args::StatusSummary, 5, T0), T0, "t")
                .await;
            assert_eq!(summary_counts(&r), vec![1, 0, 0, 0]);
            let r = bus
                .handle("status_set", &request(&a, status_args(Idle, "", 6), 6, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            let r = bus
                .handle("status_summary", &request(&a, Args::StatusSummary, 7, T0), T0, "t")
                .await;
            assert_eq!(summary_counts(&r), vec![0, 1, 0, 0]);
        })
    }

    /// A-253: a row older than the threshold is silent, whatever it said.
    #[test]
    fn a_stale_status_row_counts_as_silent() {
        use plasma_core_proto::request::Status::*;
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            let r = bus
                .handle("status_set", &request(&a, status_args(Blocked, "q", 1), 1, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            let late = T0 + bus.cfg.status_silent_s + 1;
            let r = bus
                .handle("status_summary", &request(&a, Args::StatusSummary, 2, late), late, "t")
                .await;
            assert_eq!(summary_counts(&r), vec![0, 0, 0, 1]);
        })
    }

    /// A-253: the domain label. A set signed as a plain `req` is refused (and counted), and so is
    /// any other op signed under the status label.
    #[test]
    fn the_status_domain_label_cannot_be_crossed() {
        use plasma_core_proto::request::Status::*;
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            let good = request(&a, status_args(Working, "x", 1), 1, T0);
            let r = bus.handle("status_set", &good, T0, "t").await;
            assert!(r.ok, "{r:?}");
            // flip one byte of the signature: the same request, bad signature
            let mut bad = request(&a, status_args(Working, "x", 2), 2, T0);
            let n = bad.len();
            bad[n - 1] ^= 1;
            let r = bus.handle("status_set", &bad, T0, "t").await;
            assert!(!r.ok, "{r:?}");
            // the label itself: a set signed as a plain `req`, and another op signed under the
            // status label, are each refused
            let as_req = testkit::request_under(BUS, &a, status_args(Working, "x", 5), 5, T0, None, Some("req"));
            let r = bus.handle("status_set", &as_req, T0, "t").await;
            assert!(!r.ok, "a set under `req` must be refused: {r:?}");
            let as_status = testkit::request_under(
                BUS,
                &a,
                Args::StatusSummary,
                6,
                T0,
                None,
                Some(plasma_core_proto::request::STATUS_SET_PURPOSE),
            );
            let r = bus.handle("status_summary", &as_status, T0, "t").await;
            assert!(!r.ok, "a summary under the status label must be refused: {r:?}");
            // a summary is not a set: the op in the path must match the signed op
            let r = bus
                .handle("status_set", &request(&a, Args::StatusSummary, 3, T0), T0, "t")
                .await;
            assert!(!r.ok, "{r:?}");
        })
    }

    /// A-253: an unenrolled sender is refused and leaves no row.
    #[test]
    fn an_unenrolled_sender_cannot_set_a_status() {
        use plasma_core_proto::request::Status::*;
        block_on(async {
            let a = ident("alice", 1);
            let eve = ident("eve", 9);
            let mut bus = bus(&[&a]).await;
            let r = bus
                .handle(
                    "status_set",
                    &request(&eve, status_args(Working, "x", 1), 1, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(!r.ok, "{r:?}");
            let r = bus
                .handle("status_summary", &request(&a, Args::StatusSummary, 2, T0), T0, "t")
                .await;
            assert_eq!(summary_counts(&r), vec![0, 0, 0, 0]);
        })
    }

    fn quiesce_args(slot: &str, session: u8, until: i64) -> Args {
        Args::Quiesce {
            slot: slot.into(),
            session: [session; 16],
            until: until as u64,
        }
    }

    /// A-167: the active slot, held, hands over once: entry and fence move together, and a
    /// stale epoch, the own slot or another caller leaves both as they were.
    #[test]
    fn an_advance_hands_over_with_its_ledger_entry_or_not_at_all() {
        block_on(async {
            let a = ident("alice", 1);
            let s = ident("switch", 3);
            let mut bus = bus(&[&a, &s]).await;
            bus.cfg.slot = Some(Slot::Blue);
            bus.cfg.switchers = vec!["switch".into()];
            bus.ledger.arm_fence("blue", 4);
            let q = quiesce_args("blue", 1, T0 + 20);
            let r = bus.handle("quiesce", &request(&s, q, 1, T0), T0, "t").await;
            assert!(r.ok, "{r:?}");
            let held = entries(&bus).await.len();
            let to = |slot: &str, epoch| Args::Advance {
                slot: slot.into(),
                epoch,
            };

            for (who, args, nonce, code) in [
                (&a, to("green", 4), 2, "acl_denied"),
                (&s, to("blue", 4), 3, "conflict"),
                (&s, to("green", 3), 4, "store_unavailable"),
            ] {
                let r = bus.handle("advance", &request(who, args, nonce, T0), T0, "t").await;
                refused_with(&r, code);
            }
            assert_eq!(entries(&bus).await.len(), held);
            assert_eq!(bus.ledger.fence(), Some(("blue".to_string(), 4)));

            let r = bus
                .handle("advance", &request(&s, to("green", 4), 5, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            assert_eq!(bus.ledger.fence(), Some(("green".to_string(), 5)));
            let e = entries(&bus).await.pop().unwrap();
            assert_eq!(e.labels, ["advance", "slot-green", "epoch-5"]);
            assert_eq!(entries(&bus).await.len(), held + 1);
        });
    }

    /// A-167: after a hand-over the old slot's process is gone, so the slot that is now
    /// active takes the unquiesce naming the held one, and the held slot opens.
    #[test]
    fn the_active_slot_releases_the_held_one() {
        block_on(async {
            let a = ident("alice", 1);
            let s = ident("switch", 3);
            let mut bus = bus(&[&a, &s]).await;
            bus.cfg.slot = Some(Slot::Blue);
            bus.cfg.switchers = vec!["switch".into()];
            bus.ledger.arm_fence("blue", 4);
            let q = quiesce_args("blue", 1, T0 + 20);
            let r = bus.handle("quiesce", &request(&s, q, 1, T0), T0, "t").await;
            assert!(r.ok, "{r:?}");
            let to = Args::Advance {
                slot: "green".into(),
                epoch: 4,
            };
            let r = bus.handle("advance", &request(&s, to, 2, T0), T0, "t").await;
            assert!(r.ok, "{r:?}");

            bus.cfg.slot = Some(Slot::Green);
            let release = Args::Unquiesce {
                slot: "blue".into(),
                session: [1; 16],
            };
            let r = bus
                .handle("unquiesce", &request(&s, release, 3, T0 + 1), T0 + 1, "t")
                .await;
            assert!(r.ok, "{r:?}");
            let e = entries(&bus).await.pop().unwrap();
            assert_eq!(e.labels[..2], ["unquiesce", "slot-blue"]);

            // well inside the 20 s window, so only the release can have opened it
            bus.cfg.slot = Some(Slot::Blue);
            let summary = request(&a, Args::InboxSummary, 4, T0 + 2);
            let r = bus.handle("inbox_summary", &summary, T0 + 2, "t").await;
            assert!(r.ok, "{r:?}");
        });
    }

    /// A-167: only a switcher may hold a slot; a held slot answers every other op
    /// `quiesced` without writing; unquiesce opens it again.
    #[test]
    fn a_quiesced_slot_refuses_writes_until_released() {
        block_on(async {
            let a = ident("alice", 1);
            let s = ident("switch", 3);
            let mut bus = bus(&[&a, &s]).await;
            bus.cfg.slot = Some(Slot::Blue);
            bus.cfg.switchers = vec!["switch".into()];
            let q = quiesce_args("blue", 1, T0 + 20);

            let r = bus.handle("quiesce", &request(&a, q.clone(), 1, T0), T0, "t").await;
            refused_with(&r, "acl_denied");

            let r = bus.handle("quiesce", &request(&s, q, 2, T0), T0, "t").await;
            assert!(r.ok, "{r:?}");
            let held = entries(&bus).await.len();
            let e = entries(&bus).await.pop().unwrap();
            assert_eq!((e.ev, e.actor.as_str()), (Ev::Failover, "switch"));
            let session = "01".repeat(16);
            let until = format!("until-{}", T0 + 20);
            assert_eq!(e.labels, ["quiesce", "slot-blue", session.as_str(), until.as_str()]);

            let summary = request(&a, Args::InboxSummary, 3, T0);
            let r = bus.handle("inbox_summary", &summary, T0, "t").await;
            refused_with(&r, "store_unavailable");
            let r = bus
                .handle(
                    "quiesce",
                    &request(&a, quiesce_args("blue", 2, T0 + 20), 4, T0),
                    T0,
                    "t",
                )
                .await;
            refused_with(&r, "acl_denied");
            assert_eq!(entries(&bus).await.len(), held, "nothing written while held");

            let release = Args::Unquiesce {
                slot: "blue".into(),
                session: [1; 16],
            };
            let r = bus
                .handle("unquiesce", &request(&s, release, 5, T0 + 1), T0 + 1, "t")
                .await;
            assert!(r.ok, "{r:?}");
            let e = entries(&bus).await.pop().unwrap();
            assert_eq!((e.ev, e.labels[0].as_str()), (Ev::Failover, "unquiesce"));
            // the refused request left no nonce behind, so the same bytes now run
            let r = bus.handle("inbox_summary", &summary, T0 + 1, "t").await;
            assert!(r.ok, "{r:?}");
        });
    }

    /// A-167 F1: on a held slot, a switch path given anything but a switcher's own request for
    /// that op writes nothing: no counter, no ledger entry, no nonce.
    #[test]
    fn a_held_slot_writes_nothing_for_a_bad_switch_request() {
        block_on(async {
            let a = ident("alice", 1);
            let s = ident("switch", 3);
            let mut bus = bus(&[&a, &s]).await;
            bus.cfg.slot = Some(Slot::Blue);
            bus.cfg.switchers = vec!["switch".into()];
            let q = quiesce_args("blue", 1, T0 + 20);
            let first = request(&s, q.clone(), 1, T0);
            let r = bus.handle("quiesce", &first, T0, "t").await;
            assert!(r.ok, "{r:?}");
            let held = entries(&bus).await.len();
            let rows = bus.counters.rows(T0.div_euclid(60)).await.unwrap();

            // signed by a key that is not the sender's
            let mut forger = ident("alice", 1);
            forger.name = "switch";
            let forged = request(&forger, q.clone(), 2, T0);
            let signed_send = request(&a, Args::InboxSummary, 3, T0);
            let stale = request(&s, q.clone(), 4, T0 - 3600);
            for op in ["quiesce", "unquiesce"] {
                for bytes in [&b"garbage"[..], &forged, &signed_send, &stale, &first] {
                    let r = bus.handle(op, bytes, T0, "t").await;
                    assert!(!r.ok, "{op}: {r:?}");
                }
            }
            assert_eq!(entries(&bus).await.len(), held);
            assert_eq!(bus.counters.rows(T0.div_euclid(60)).await.unwrap(), rows);
            // no nonce was kept: the signed send runs once the slot is released
            let release = Args::Unquiesce {
                slot: "blue".into(),
                session: [1; 16],
            };
            let r = bus.handle("unquiesce", &request(&s, release, 5, T0), T0, "t").await;
            assert!(r.ok, "{r:?}");
            let r = bus.handle("inbox_summary", &signed_send, T0, "t").await;
            assert!(r.ok, "{r:?}");
        });
    }

    /// A-167 F2: the signed request is the entry's evidence: if it cannot be stored, both
    /// switch ops answer the error.
    #[test]
    fn a_switch_op_whose_evidence_cannot_be_stored_fails() {
        block_on(async {
            let s = ident("switch", 3);
            let stores = (
                MemQueue::with_epoch(T0 - 3600),
                FaultyBlob::default(),
                MemLedger::default(),
                MemCounter::default(),
            );
            let mut bus = testkit::bus_stores(BUS, &admins(), &[&s], T0 - 3600, stores).await;
            bus.cfg.slot = Some(Slot::Blue);
            bus.cfg.switchers = vec!["switch".into()];
            let q = request(&s, quiesce_args("blue", 1, T0 + 20), 1, T0);
            let release = Args::Unquiesce {
                slot: "blue".into(),
                session: [1; 16],
            };
            let u = request(&s, release, 2, T0);
            bus.blobs.put_fails.push(plasma_core_crypto::sha256(&q));
            bus.blobs.put_fails.push(plasma_core_crypto::sha256(&u));
            let r = bus.handle("quiesce", &q, T0, "t").await;
            assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
            // the row changed all the same, so this one takes the held path
            let r = bus.handle("unquiesce", &u, T0, "t").await;
            assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
        });
    }

    /// A-167 n1: a process with no slot is never gated, so it refuses to quiesce.
    #[test]
    fn a_process_with_no_slot_refuses_quiesce() {
        block_on(async {
            let s = ident("switch", 3);
            let mut bus = bus(&[&s]).await;
            bus.cfg.switchers = vec!["switch".into()];
            let q = quiesce_args("blue", 1, T0 + 20);
            let r = bus.handle("quiesce", &request(&s, q, 1, T0), T0, "t").await;
            refused_with(&r, "store_unavailable");
        });
    }

    /// A-167: the other slot's quiesce does not gate this backend, and a lapsed one opens.
    #[test]
    fn the_gate_is_per_slot_and_expires() {
        block_on(async {
            let a = ident("alice", 1);
            let s = ident("switch", 3);
            let mut bus = bus(&[&a, &s]).await;
            bus.cfg.slot = Some(Slot::Blue);
            bus.cfg.switchers = vec!["switch".into()];
            let other = quiesce_args("green", 1, T0 + 20);
            let r = bus.handle("quiesce", &request(&s, other, 1, T0), T0, "t").await;
            assert!(r.ok, "{r:?}");
            let r = bus
                .handle("inbox_summary", &request(&a, Args::InboxSummary, 2, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");

            bus.cfg.slot = Some(Slot::Green);
            let r = bus
                .handle("inbox_summary", &request(&a, Args::InboxSummary, 3, T0), T0, "t")
                .await;
            refused_with(&r, "store_unavailable");
            let late = T0 + 21;
            let r = bus
                .handle("inbox_summary", &request(&a, Args::InboxSummary, 4, late), late, "t")
                .await;
            assert!(r.ok, "{r:?}");
        });
    }

    /// The three modes parse; anything else is refused.
    #[test]
    fn audit_mode_takes_off_accept_and_required_only() {
        assert_eq!(AuditMode::from_config(""), Ok(AuditMode::Off));
        assert_eq!(AuditMode::from_config(" off "), Ok(AuditMode::Off));
        assert_eq!(AuditMode::from_config("accept"), Ok(AuditMode::Accept));
        assert_eq!(AuditMode::from_config("required"), Ok(AuditMode::Required));
        for w in ["Required", "of"] {
            let r = AuditMode::from_config(w).expect_err(w);
            refused_with(&r, "config_invalid");
        }
    }

    /// The wrapped auditor seed as the bus sees it: opaque bytes the `audit_key` entry hashes.
    const WRAPPED: [u8; 100] = [9; 100];

    fn audit_pk(seed: u8) -> Vec<u8> {
        use plasma_core_crypto::kem::{Default as Kem, HybridKem};
        plasma_core_proto::registry::cose_key_xwing(&Kem::keygen_derand(&[seed; 32]).1)
    }

    /// An `audit_key` entry for `seed`'s public key, rotating from `retiring` until `T0 + 100`.
    fn audit_entry(adm: &Admins, seed: u8, retiring: Option<u8>, prev: [u8; 32], ts: i64) -> Vec<u8> {
        use plasma_core_proto::registry::{AuditKeyBody, Retiring, SUBJECT_ADMINS};
        let body = Body::AuditKey(AuditKeyBody {
            pk: audit_pk(seed),
            blob_hash: plasma_core_crypto::sha256(&WRAPPED),
            auditor_master: [0x77; 16],
            retiring: retiring.map(|old| Retiring {
                pk: audit_pk(old),
                until: T0 + 100,
            }),
        });
        testkit::admin_entry(BUS, adm, SUBJECT_ADMINS, body, prev, ts)
    }

    /// The bus, its admins and the identities of the audit-op tests. carol is an auditor and an
    /// audit reader, dave an auditor only, `root` is enrolled under a current admin id.
    struct AuditBus {
        bus: TestBus,
        adm: Admins,
        a: Id,
        b: Id,
        carol: Id,
        dave: Id,
        root: Id,
    }

    async fn audit_bus(mode: AuditMode) -> AuditBus {
        let adm = admins();
        let (a, b) = (ident("alice", 1), ident("bob", 2));
        let (carol, dave) = (ident("carol", 3), ident("dave", 4));
        let root = ident("admin0", 5);
        let mut bus = bus_with(&adm, &[&a, &b, &carol, &dave, &root]).await;
        bus.cfg.audit_mode = mode;
        bus.cfg.audit_canary = ["alice".to_string(), "bob".to_string()].into();
        bus.cfg.auditors = vec!["carol".into(), "dave".into()];
        bus.cfg.audit_readers = vec!["carol".into()];
        AuditBus {
            bus,
            adm,
            a,
            b,
            carol,
            dave,
            root,
        }
    }

    impl AuditBus {
        async fn op(&mut self, op: &str, req: Vec<u8>, now: i64) -> Response {
            self.bus.handle(op, &req, now, "t").await
        }

        /// Appends the first `audit_key` entry (seed 0x61) through the `admin` op.
        async fn install_key(&mut self) -> Vec<u8> {
            let prev = plasma_core_proto::registry::entry_hash(&self.adm.bootstrap);
            let k1 = audit_entry(&self.adm, 0x61, None, prev, T0);
            let req = request(&self.a, Args::Admin { entry: k1.clone() }, 100, T0);
            let r = self.op("admin", req, T0).await;
            assert!(r.ok, "{r:?}");
            k1
        }

        async fn put_key(&mut self, nonce: u8) -> Response {
            let akid = plasma_core_proto::registry::kid_of(&audit_pk(0x61));
            let args = Args::AuditKeyPut {
                akid,
                wrapped: WRAPPED.to_vec(),
            };
            let req = request(&self.root, args, nonce, T0);
            self.op("audit_key_put", req, T0).await
        }

        /// alice sends bob one message; returns the answer and the `msg_id`.
        async fn send(&mut self, sealed: (plasma_core_proto::header::Enc, Vec<u8>), nonce: u8) -> (Response, [u8; 32]) {
            let m = testkit::msg(BUS, &self.a, "bob", [nonce; 16], sealed.0, &sealed.1, nonce, T0);
            let id = plasma_core_proto::msg_id(&m.envelope);
            let req = request(&self.a, Args::Send { message: m }, nonce, T0);
            (self.op("send", req, T0).await, id)
        }
    }

    fn blob_of(b: &[u8]) -> Response {
        Response::result(Value::Map(vec![(int(1), Value::Bytes(b.to_vec()))]))
    }

    /// §6.4 Start: `off` needs nothing; the other modes need a verified `audit_key` entry.
    #[test]
    fn the_audit_start_check_needs_an_audit_key_entry() {
        block_on(async {
            let mut t = audit_bus(AuditMode::Off).await;
            assert!(t.bus.audit_start_check(T0).await.is_ok());
            for mode in [AuditMode::Accept, AuditMode::Required] {
                t.bus.cfg.audit_mode = mode;
                let r = t.bus.audit_start_check(T0).await.expect_err("no entry");
                refused_with(&r, "config_invalid");
            }
            t.install_key().await;
            assert!(t.bus.audit_start_check(T0).await.is_ok());
        });
    }

    /// `audit_key_put` and `audit_key_get`: who may, what is stored, and `auditor_missing`
    /// until it is.
    #[test]
    fn an_audit_key_is_stored_once_and_read_by_audit_readers_only() {
        block_on(async {
            let mut t = audit_bus(AuditMode::Required).await;
            let akid = plasma_core_proto::registry::kid_of(&audit_pk(0x61));
            refused_with(&t.put_key(1).await, "not_found");
            t.install_key().await;

            let (r, _) = t.send(framed(akid, &sorted(RKID, akid)), 2).await;
            refused_with(&r, "auditor_missing");
            assert!(
                entries(&t.bus).await.iter().all(|x| x.ev != Ev::Send),
                "nothing accepted"
            );

            let put = |wrapped: &[u8]| Args::AuditKeyPut {
                akid,
                wrapped: wrapped.to_vec(),
            };
            let req = request(&t.a, put(&WRAPPED), 3, T0);
            refused_with(&t.op("audit_key_put", req, T0).await, "acl_denied");
            let req = request(&t.root, put(b"other bytes"), 4, T0);
            refused_with(&t.op("audit_key_put", req, T0).await, "bad_wrap");
            assert!(t.put_key(5).await.ok);
            refused_with(&t.put_key(6).await, "conflict");

            let get = Args::AuditKeyGet { akid };
            let req = request(&t.carol, get.clone(), 7, T0);
            assert_eq!(t.op("audit_key_get", req, T0).await, blob_of(&WRAPPED));
            let req = request(&t.dave, get.clone(), 8, T0);
            refused_with(&t.op("audit_key_get", req, T0).await, "acl_denied");
            let req = request(&t.a, get, 9, T0);
            refused_with(&t.op("audit_key_get", req, T0).await, "acl_denied");
            let req = request(&t.carol, Args::AuditKeyGet { akid: [0xee; 16] }, 10, T0);
            refused_with(&t.op("audit_key_get", req, T0).await, "not_found");

            let (r, _) = t.send(framed(akid, &sorted(RKID, akid)), 11).await;
            assert!(r.ok, "{r:?}");
        });
    }

    /// `audit_key_shred`: `t` admin signatures, never a key in use, ledgered, and final.
    #[test]
    fn an_audit_key_is_shredded_only_by_the_admin_threshold_after_it_retired() {
        use ed25519_dalek::Signer;
        block_on(async {
            let mut t = audit_bus(AuditMode::Required).await;
            let akid = plasma_core_proto::registry::kid_of(&audit_pk(0x61));
            let k1 = t.install_key().await;
            assert!(t.put_key(1).await.ok);
            let signed = plasma_core_crypto::canonical::encode(&Value::Array(vec![
                Value::Text("audit_key_shred".into()),
                Value::Text(BUS.into()),
                Value::Bytes(akid.to_vec()),
                Value::Text("retired".into()),
            ]))
            .unwrap();
            let s0 = ("admin0".to_string(), t.adm.a0.sk.sign(&signed).to_bytes().to_vec());
            let s1 = ("admin1".to_string(), t.adm.a1.sk.sign(&signed).to_bytes().to_vec());
            let shred = |reason: &str, sigs: Vec<(String, Vec<u8>)>| Args::AuditKeyShred {
                akid,
                reason: reason.into(),
                sigs,
            };

            // one admin twice is one admin
            let req = request(&t.a, shred("retired", vec![s0.clone(), s0.clone()]), 2, T0);
            refused_with(&t.op("audit_key_shred", req, T0).await, "threshold");
            // the signatures cover the reason
            let req = request(&t.a, shred("other", vec![s0.clone(), s1.clone()]), 3, T0);
            refused_with(&t.op("audit_key_shred", req, T0).await, "threshold");
            let req = request(&t.a, shred(" ", vec![s0.clone(), s1.clone()]), 4, T0);
            refused_with(&t.op("audit_key_shred", req, T0).await, "bad_header");
            let both = shred("retired", vec![s0, s1]);
            let req = request(&t.a, both.clone(), 5, T0);
            refused_with(&t.op("audit_key_shred", req, T0).await, "conflict");

            let k2 = audit_entry(
                &t.adm,
                0x62,
                Some(0x61),
                plasma_core_proto::registry::entry_hash(&k1),
                T0 + 1,
            );
            let req = request(&t.a, Args::Admin { entry: k2 }, 6, T0 + 1);
            let r = t.op("admin", req, T0 + 1).await;
            assert!(r.ok, "{r:?}");
            // still in use while retiring
            let req = request(&t.a, both.clone(), 7, T0 + 99);
            refused_with(&t.op("audit_key_shred", req, T0 + 99).await, "conflict");

            let req = request(&t.a, both, 8, T0 + 100);
            let r = t.op("audit_key_shred", req.clone(), T0 + 100).await;
            assert!(r.ok, "{r:?}");
            let e = entries(&t.bus).await;
            let last = e.last().unwrap();
            assert_eq!((last.ev, last.outcome.as_str()), (Ev::Registry, "ok"));
            let kept = last.ref_.expect("the signed request is named");
            assert!(t.bus.blobs.get(&kept).await.unwrap().is_some(), "and kept");
            let req = request(&t.carol, Args::AuditKeyGet { akid }, 9, T0 + 100);
            refused_with(&t.op("audit_key_get", req, T0 + 100).await, "shredded");
        });
    }

    /// `audit_get`: audit readers only, a sent inbox message only, ledgered before it answers.
    #[test]
    fn audit_get_returns_a_sent_message_to_an_audit_reader_and_ledgers_the_read() {
        block_on(async {
            let mut t = audit_bus(AuditMode::Accept).await;
            let akid = plasma_core_proto::registry::kid_of(&audit_pk(0x61));
            t.install_key().await;
            assert!(t.put_key(1).await.ok);
            let (enc, frame) = framed(akid, &sorted(RKID, akid));
            let (r, id) = t.send((enc, frame.clone()), 2).await;
            assert!(r.ok, "{r:?}");
            let get = |msg_id: [u8; 32], reason: &str| Args::AuditGet {
                msg_id,
                reason: reason.into(),
            };

            let req = request(&t.dave, get(id, "incident 7"), 3, T0);
            refused_with(&t.op("audit_get", req, T0).await, "acl_denied");
            let req = request(&t.carol, get(id, " "), 4, T0);
            refused_with(&t.op("audit_get", req, T0).await, "bad_header");
            let req = request(&t.carol, get([0xee; 32], "incident 7"), 5, T0);
            refused_with(&t.op("audit_get", req, T0).await, "not_found");
            assert!(
                entries(&t.bus)
                    .await
                    .iter()
                    .all(|x| !x.labels.iter().any(|l| l == "audit-read")),
                "no read yet"
            );

            let req = request(&t.carol, get(id, "incident 7"), 6, T0);
            let r = t.op("audit_get", req, T0).await;
            assert!(r.ok, "{r:?}");
            let Value::Map(m) = &r.body else { panic!("{r:?}") };
            let Value::Bytes(envelope) = &m[0].1 else {
                panic!("{r:?}")
            };
            assert_eq!(plasma_core_proto::msg_id(envelope), id);
            assert_eq!(m[1].1, Value::Bytes(frame));
            let e = entries(&t.bus).await;
            let last = e.last().unwrap();
            assert_eq!(last.ev, Ev::Registry);
            assert_eq!(last.msg, Some(id));
            assert_eq!(last.peer.as_deref(), Some("inbox:bob"));
            assert_eq!(last.labels, ["audit-read"]);
            let kept = last.ref_.expect("the signed request is named");
            assert!(t.bus.blobs.get(&kept).await.unwrap().is_some(), "and kept");

            // a hash-keyed row that no send entry names is not a message
            let req = request(&t.carol, get(kept, "incident 7"), 7, T0);
            refused_with(&t.op("audit_get", req, T0).await, "not_found");

            // a body with no auditor wrap is the recipient's alone
            let (r, id) = t.send(direct(), 8).await;
            assert!(r.ok, "{r:?}");
            let req = request(&t.carol, get(id, "incident 7"), 9, T0);
            let r = t.op("audit_get", req, T0).await;
            assert!(r.ok, "{r:?}");
            let Value::Map(m) = &r.body else { panic!("{r:?}") };
            assert_eq!(m[1].1, Value::Null);
            // bob, the recipient, is no audit reader
            let req = request(&t.b, get(id, "mine"), 10, T0);
            refused_with(&t.op("audit_get", req, T0).await, "acl_denied");
        });
    }

    /// A-283: staged rows are unreadable until the admin threshold seals the chain; a sealed row
    /// is served by `audit_get` without an envelope and listed by `audit_window` beside, never
    /// among, the live rows. A late row, a stale key, a second batch and a short quorum are refused.
    #[test]
    fn a_historical_import_is_staged_sealed_and_read_through_audit_get_and_window() {
        use ed25519_dalek::Signer;
        use plasma_core_proto::import::{self, ImportRow, Manifest};
        block_on(async {
            let mut t = audit_bus(AuditMode::Accept).await;
            let akid = plasma_core_proto::registry::kid_of(&audit_pk(0x61));
            t.install_key().await;
            assert!(t.put_key(1).await.ok);
            let cutoff = T0 as u64;
            let row = |n: u8, ts: u64, key: [u8; 16]| ImportRow {
                import_id: import::import_id(&format!("old-{n}")),
                source_file: "a.jsonl".into(),
                source_line: n as u64,
                source_sha256: [n; 32],
                ts,
                from: "alice".into(),
                to: "bob".into(),
                kind: "note".into(),
                order: None,
                ask: None,
                source_msg_id: format!("old-{n}"),
                body_ct: vec![n; 40],
                akid: key,
                seq: (n - 1) as u64,
            };
            let rows: Vec<ImportRow> = (1u8..=3).map(|n| row(n, cutoff - 40 + n as u64, akid)).collect();
            let mut head = None;
            for r in &rows {
                head = Some(import::chain_next(head.as_ref(), &r.canonical().unwrap()));
            }
            let head = head.unwrap();
            let manifest = |count: u64, key: [u8; 16], cut: u64| Manifest {
                bus_id: BUS.into(),
                akid: key,
                cutoff: cut,
                count,
                head,
                files: vec![("a.jsonl".into(), [9; 32], count)],
                counts: [count, 0, 0, 0, 0, 0],
            };
            let m = manifest(3, akid, cutoff).canonical().unwrap();
            let mh = import::manifest_hash(&m);
            let raws: Vec<Vec<u8>> = rows.iter().map(|r| r.canonical().unwrap()).collect();
            let put = |m: &[u8], rows: Vec<Vec<u8>>| Args::AuditImportPut {
                manifest: m.to_vec(),
                rows,
            };

            // no audited send yet: there is no cutoff
            let req = request(&t.root, put(&m, raws.clone()), 2, T0);
            refused_with(&t.op("audit_import_put", req, T0).await, "import_no_cutoff");
            let (r, live) = t.send(framed(akid, &sorted(RKID, akid)), 3).await;
            assert!(r.ok, "{r:?}");

            let req = request(&t.a, put(&m, raws.clone()), 4, T0);
            refused_with(&t.op("audit_import_put", req, T0).await, "acl_denied");
            // a manifest that disagrees with the bus about the cutoff
            let bad = manifest(3, akid, cutoff + 5).canonical().unwrap();
            let req = request(&t.root, put(&bad, raws.clone()), 5, T0);
            refused_with(&t.op("audit_import_put", req, T0).await, "bad_header");
            // a manifest for a key that is not current
            let stale = manifest(3, [0x77; 16], cutoff).canonical().unwrap();
            let req = request(&t.root, put(&stale, raws.clone()), 6, T0);
            refused_with(&t.op("audit_import_put", req, T0).await, "import_akid_stale");
            // a row at the cutoff
            let late = row(3, cutoff, akid).canonical().unwrap();
            let req = request(&t.root, put(&m, vec![late]), 7, T0);
            refused_with(&t.op("audit_import_put", req, T0).await, "import_after_cutoff");

            let req = request(&t.root, put(&m, raws.clone()), 8, T0);
            let r = t.op("audit_import_put", req, T0).await;
            assert!(r.ok, "{r:?}");
            // staged is not readable
            let get = |id: [u8; 32]| Args::AuditGet {
                msg_id: id,
                reason: "incident 7".into(),
            };
            let req = request(&t.carol, get(rows[0].import_id), 9, T0);
            refused_with(&t.op("audit_get", req, T0).await, "not_found");

            // seal: head must match and t distinct admins must sign it
            let signed = import::seal_signed(BUS, &head, &mh).unwrap();
            let s0 = ("admin0".to_string(), t.adm.a0.sk.sign(&signed).to_bytes().to_vec());
            let s1 = ("admin1".to_string(), t.adm.a1.sk.sign(&signed).to_bytes().to_vec());
            let seal = |head: [u8; 32], sigs: Vec<(String, Vec<u8>)>| Args::AuditImportSeal {
                head,
                manifest_hash: mh,
                sigs,
            };
            let req = request(&t.a, seal(head, vec![s0.clone(), s0.clone()]), 10, T0);
            refused_with(&t.op("audit_import_seal", req, T0).await, "threshold");
            let req = request(&t.a, seal([1; 32], vec![s0.clone(), s1.clone()]), 11, T0);
            refused_with(&t.op("audit_import_seal", req, T0).await, "threshold");
            let req = request(&t.a, seal(head, vec![s0.clone(), s1.clone()]), 12, T0);
            let r = t.op("audit_import_seal", req, T0).await;
            assert!(r.ok, "{r:?}");
            let e = entries(&t.bus).await;
            let last = e.last().unwrap();
            assert_eq!(
                (last.ev, last.labels.as_slice()),
                (Ev::Registry, ["import-batch".to_string()].as_slice())
            );
            assert_eq!((last.ref_, last.count), (Some(mh), None));

            // sealed: the same seal again is a no-op, another batch is refused
            let req = request(&t.a, seal(head, vec![s0, s1]), 13, T0);
            assert!(t.op("audit_import_seal", req, T0).await.ok);
            assert_eq!(entries(&t.bus).await.len(), e.len(), "no second anchor");
            let other = manifest(2, akid, cutoff).canonical().unwrap();
            let req = request(&t.root, put(&other, vec![]), 14, T0);
            refused_with(&t.op("audit_import_put", req, T0).await, "import_sealed");

            // read: no envelope, ledgered, the id of the live message is still served as before
            let req = request(&t.dave, get(rows[1].import_id), 15, T0);
            refused_with(&t.op("audit_get", req, T0).await, "acl_denied");
            let req = request(&t.carol, get(rows[1].import_id), 16, T0);
            let r = t.op("audit_get", req, T0).await;
            assert!(r.ok, "{r:?}");
            let Value::Map(mm) = &r.body else { panic!("{r:?}") };
            assert!(mm.iter().all(|(k, _)| *k != int(1)), "no envelope");
            assert_eq!(mm[0], (int(2), Value::Bytes(rows[1].body_ct.clone())));
            assert_eq!(mm[1], (int(3), Value::Text("imported".into())));
            let e = entries(&t.bus).await;
            let last = e.last().unwrap();
            assert_eq!(
                (last.msg, last.labels.as_slice()),
                (Some(rows[1].import_id), ["audit-read".to_string()].as_slice())
            );
            let req = request(&t.carol, get(live), 17, T0);
            let r = t.op("audit_get", req, T0).await;
            assert!(r.ok, "{r:?}");

            // window: live rows in key 1, imported rows and coverage in key 3
            let w = Args::AuditWindow {
                since: 0,
                until: cutoff + 10,
                max: 10,
                reason: "incident 7".into(),
            };
            let req = request(&t.carol, w, 18, T0);
            let r = t.op("audit_window", req, T0).await;
            assert!(r.ok, "{r:?}");
            let Value::Map(mm) = &r.body else { panic!("{r:?}") };
            let Value::Array(live_rows) = &mm[0].1 else {
                panic!("{r:?}")
            };
            assert_eq!(live_rows.len(), 1);
            let Value::Map(imp) = &mm[2].1 else { panic!("{r:?}") };
            let Value::Array(imp_rows) = &imp[0].1 else {
                panic!("{r:?}")
            };
            assert_eq!(imp_rows.len(), 3);
            assert_eq!(imp[1].1, Value::Bool(false));
        });
    }

    /// A-283 fix 1: a batch is checked whole before any row is written; a re-stage with new bodies
    /// is a new manifest and never a `conflict` with the partial rows of the first; a seal needs its
    /// threshold even when the batch is already sealed.
    #[test]
    fn an_import_batch_is_checked_whole_and_a_restage_is_not_a_conflict() {
        use ed25519_dalek::Signer;
        use plasma_core_proto::import::{self, ImportRow, Manifest};
        block_on(async {
            let mut t = audit_bus(AuditMode::Accept).await;
            let akid = plasma_core_proto::registry::kid_of(&audit_pk(0x61));
            t.install_key().await;
            assert!(t.put_key(1).await.ok);
            let cutoff = T0 as u64;
            let row = |n: u8, ts: u64, fill: u8| ImportRow {
                import_id: import::import_id(&format!("old-{n}")),
                source_file: "a.jsonl".into(),
                source_line: n as u64,
                source_sha256: [n; 32],
                ts,
                from: "alice".into(),
                to: "bob".into(),
                kind: "note".into(),
                order: None,
                ask: None,
                source_msg_id: format!("old-{n}"),
                body_ct: vec![fill; 40],
                akid,
                seq: (n - 1) as u64,
            };
            // two rows sealed with body fill `fill`: (rows, raw rows, head, manifest, manifest hash)
            let batch = |fill: u8| {
                let rows: Vec<ImportRow> = (1u8..=2).map(|n| row(n, cutoff - 40 + n as u64, fill)).collect();
                let raws: Vec<Vec<u8>> = rows.iter().map(|r| r.canonical().unwrap()).collect();
                let mut head = None;
                for raw in &raws {
                    head = Some(import::chain_next(head.as_ref(), raw));
                }
                let head = head.unwrap();
                let m = Manifest {
                    bus_id: BUS.into(),
                    akid,
                    cutoff,
                    count: 2,
                    head,
                    files: vec![("a.jsonl".into(), [9; 32], 2)],
                    counts: [2, 0, 0, 0, 0, 0],
                }
                .canonical()
                .unwrap();
                let mh = import::manifest_hash(&m);
                (rows, raws, head, m, mh)
            };
            let put = |m: &[u8], rows: Vec<Vec<u8>>| Args::AuditImportPut {
                manifest: m.to_vec(),
                rows,
            };
            let (r, _live) = t.send(framed(akid, &sorted(RKID, akid)), 2).await;
            assert!(r.ok, "{r:?}");

            // F2: manifest A is put with only its first row (a stage that broke off) ...
            let (rows_a, raws_a, _head_a, m_a, mh_a) = batch(1);
            let req = request(&t.root, put(&m_a, vec![raws_a[0].clone()]), 3, T0);
            let r = t.op("audit_import_put", req, T0).await;
            assert!(r.ok, "{r:?}");
            // ... then the same rows with new bodies are manifest B: ok, not `conflict`
            let (_rows_b, raws_b, head_b, m_b, mh_b) = batch(2);
            assert_ne!(mh_a, mh_b);
            let req = request(&t.root, put(&m_b, raws_b.clone()), 4, T0);
            let r = t.op("audit_import_put", req, T0).await;
            assert!(r.ok, "{r:?}");
            // the same manifest A again changes nothing: its row is still the first bytes
            let req = request(&t.root, put(&m_a, vec![raws_a[0].clone()]), 5, T0);
            let r = t.op("audit_import_put", req, T0).await;
            assert!(r.ok, "{r:?}");
            let kept = t
                .bus
                .blobs
                .get(&import::row_key(&mh_a, &rows_a[0].import_id))
                .await
                .unwrap();
            assert_eq!(kept, Some(raws_a[0].clone()));

            // L2: a batch with a late row, a repeated position or a repeated id is refused whole
            let (rows_c, raws_c, _head_c, m_c, mh_c) = batch(3);
            let late = row(2, cutoff, 3).canonical().unwrap();
            let mut same_seq = row(2, cutoff - 30, 3);
            same_seq.seq = rows_c[0].seq;
            let mut same_id = row(2, cutoff - 30, 3);
            same_id.import_id = rows_c[0].import_id;
            let bad_batches = [
                (late, "import_after_cutoff"),
                (same_seq.canonical().unwrap(), "bad_header"),
                (same_id.canonical().unwrap(), "bad_header"),
            ];
            for (n, (second, code)) in bad_batches.into_iter().enumerate() {
                let req = request(&t.root, put(&m_c, vec![raws_c[0].clone(), second]), 6 + n as u8, T0);
                refused_with(&t.op("audit_import_put", req, T0).await, code);
                let found = t
                    .bus
                    .blobs
                    .get(&import::row_key(&mh_c, &rows_c[0].import_id))
                    .await
                    .unwrap();
                assert!(found.is_none(), "the good row of a refused batch was staged ({code})");
            }

            // L3: after the seal, a seal of the same manifest without its threshold is refused
            let signed = import::seal_signed(BUS, &head_b, &mh_b).unwrap();
            let s0 = ("admin0".to_string(), t.adm.a0.sk.sign(&signed).to_bytes().to_vec());
            let s1 = ("admin1".to_string(), t.adm.a1.sk.sign(&signed).to_bytes().to_vec());
            let seal = |sigs: Vec<(String, Vec<u8>)>| Args::AuditImportSeal {
                head: head_b,
                manifest_hash: mh_b,
                sigs,
            };
            let req = request(&t.a, seal(vec![s0.clone(), s1.clone()]), 10, T0);
            let r = t.op("audit_import_seal", req, T0).await;
            assert!(r.ok, "{r:?}");
            let anchors = |e: &[Entry]| {
                e.iter()
                    .filter(|x| x.labels.as_slice() == ["import-batch".to_string()])
                    .count()
            };
            let before = anchors(&entries(&t.bus).await);
            for (n, sigs) in [vec![], vec![s0.clone()]].into_iter().enumerate() {
                let req = request(&t.a, seal(sigs), 11 + n as u8, T0);
                refused_with(&t.op("audit_import_seal", req, T0).await, "threshold");
            }
            assert_eq!(anchors(&entries(&t.bus).await), before, "no second anchor");
            let req = request(&t.a, seal(vec![s0, s1]), 13, T0);
            assert!(
                t.op("audit_import_seal", req, T0).await.ok,
                "a full threshold still gets the anchor"
            );
        });
    }

    /// `audit_window`: audit readers only, metadata only, capped, ledgered before it answers.
    #[test]
    fn audit_window_lists_metadata_to_an_audit_reader_and_ledgers_the_read() {
        block_on(async {
            let mut t = audit_bus(AuditMode::Accept).await;
            let akid = plasma_core_proto::registry::kid_of(&audit_pk(0x61));
            t.install_key().await;
            assert!(t.put_key(1).await.ok);
            let (enc, frame) = framed(akid, &sorted(RKID, akid));
            let (r, id1) = t.send((enc, frame), 2).await;
            assert!(r.ok, "{r:?}");
            let (r, id2) = t.send(direct(), 3).await;
            assert!(r.ok, "{r:?}");
            const END: u64 = T0 as u64 + 10;
            let win = |since: u64, until: u64, max: u64, reason: &str| Args::AuditWindow {
                since,
                until,
                max,
                reason: reason.into(),
            };

            let req = request(&t.dave, win(0, END, 10, "incident 7"), 4, T0);
            refused_with(&t.op("audit_window", req, T0).await, "acl_denied");
            let req = request(&t.b, win(0, END, 10, "mine"), 5, T0);
            refused_with(&t.op("audit_window", req, T0).await, "acl_denied");
            let req = request(&t.carol, win(0, END, 10, " "), 6, T0);
            refused_with(&t.op("audit_window", req, T0).await, "bad_header");
            let req = request(&t.carol, win(0, END, 0, "x"), 7, T0);
            refused_with(&t.op("audit_window", req, T0).await, "bad_header");
            let req = request(&t.carol, win(9, 3, 10, "x"), 8, T0);
            refused_with(&t.op("audit_window", req, T0).await, "bad_header");
            assert!(
                entries(&t.bus)
                    .await
                    .iter()
                    .all(|x| !x.labels.iter().any(|l| l == "audit-window")),
                "no read yet"
            );

            let req = request(&t.carol, win(0, END, 10, "incident 7"), 9, T0);
            let r = t.op("audit_window", req, T0).await;
            assert!(r.ok, "{r:?}");
            let Value::Map(m) = &r.body else { panic!("{r:?}") };
            let Value::Array(rows) = &m[0].1 else { panic!("{r:?}") };
            assert_eq!(m[1].1, Value::Bool(false));
            let got: Vec<_> = rows
                .iter()
                .map(|row| {
                    let Value::Map(f) = row else { panic!("{row:?}") };
                    assert_eq!(f.len(), 7, "id, from, to, kind, re, ts, size and nothing else");
                    f[0].1.clone()
                })
                .collect();
            assert_eq!(got, [Value::Bytes(id1.to_vec()), Value::Bytes(id2.to_vec())]);
            let last = entries(&t.bus).await.pop().unwrap();
            assert_eq!(last.ev, Ev::Registry);
            assert_eq!(last.labels, ["audit-window"]);
            let kept = last.ref_.expect("the signed request is named");
            assert!(t.bus.blobs.get(&kept).await.unwrap().is_some(), "and kept");

            // a cap of one cuts the list and says so
            let req = request(&t.carol, win(0, END, 1, "incident 7"), 10, T0);
            let r = t.op("audit_window", req, T0).await;
            assert!(r.ok, "{r:?}");
            let Value::Map(m) = &r.body else { panic!("{r:?}") };
            let Value::Array(rows) = &m[0].1 else { panic!("{r:?}") };
            assert_eq!(rows.len(), 1);
            assert_eq!(m[1].1, Value::Bool(true));

            // a window before any send is empty
            let req = request(&t.carol, win(0, 0, 10, "incident 7"), 11, T0);
            let r = t.op("audit_window", req, T0).await;
            assert!(r.ok, "{r:?}");
            let Value::Map(m) = &r.body else { panic!("{r:?}") };
            assert_eq!(m[0].1, Value::Array(vec![]));
        });
    }

    async fn entries<B: BlobStore, C: CounterStore>(
        b: &Bus<MemQueue, B, MemPayload, MemLedger, C, MemRegistry>,
    ) -> Vec<Entry> {
        let n = b.ledger.head().await.unwrap().map(|(i, _)| i + 1).unwrap_or(0);
        b.ledger
            .range(0, n)
            .await
            .unwrap()
            .into_iter()
            // a paired write's space half has 19 fields (contract 8.4): stepped over, as the
            // bus's own reader does; anything unreadable still fails the test
            .filter_map(|(_, _, bytes)| {
                match ledger::read(&bytes, &b.ledger_key.verifying_key(), &b.cfg.bus_id).unwrap() {
                    ledger::Read::Known(e) => Some(*e),
                    ledger::Read::Space(_) => None,
                    ledger::Read::Unknown(l) => panic!("unknown ledger kind at {}", l.i),
                }
            })
            .collect()
    }

    async fn evs(b: &TestBus) -> Vec<String> {
        entries(b)
            .await
            .iter()
            .map(|e| format!("{}:{}", e.ev.as_str(), e.outcome))
            .collect()
    }

    fn msg_id_of(resp: &Response) -> [u8; 32] {
        match &resp.body {
            Value::Map(m) => m[0].1.as_bytes().unwrap().as_slice().try_into().unwrap(),
            _ => panic!("not a map"),
        }
    }

    fn pickup_items(resp: &Response) -> Vec<([u8; 32], u64, Vec<u8>)> {
        let Value::Map(m) = &resp.body else { panic!() };
        let Value::Array(items) = &m[0].1 else { panic!() };
        items
            .iter()
            .map(|it| {
                let Value::Map(f) = it else { panic!() };
                let id: [u8; 32] = f[0].1.as_bytes().unwrap().as_slice().try_into().unwrap();
                let delivery = u64::try_from(i128::from(f[1].1.as_integer().unwrap())).unwrap();
                let message = plasma_core_crypto::canonical::encode(&f[3].1).unwrap();
                (id, delivery, message)
            })
            .collect()
    }

    fn pickup_req(id: &Id, max: u64, nonce: u8, ts: i64) -> Vec<u8> {
        request(
            id,
            Args::Pickup {
                channel: Channel::Inbox,
                max: max as _,
                wait_ms: 0,
            },
            nonce,
            ts,
        )
    }

    /// A-107 A1.4 (rule A2): a pickup that cannot build its reply takes no lease and counts no
    /// delivery, so the next pickup delivers the same message as delivery 1.
    #[test]
    fn a_pickup_that_cannot_build_its_reply_takes_no_lease() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let m = ctl(&a, "bob", [7u8; 16], 1, 1, None, b"hello bob", 1, T0);
            let r = bus
                .handle(
                    "send",
                    &request(&a, Args::Send { message: m.clone() }, 10, T0),
                    T0,
                    "192.0.2.1",
                )
                .await;
            assert!(r.ok, "{r:?}");
            let id = msg_id_of(&r);
            let before = bus.queue.stats("inbox:bob", T0 + 1).await.unwrap();
            assert_eq!(before.deliverable, 1);
            // the envelope store is down: the reply cannot be built
            bus.blobs.down = true;
            let p = bus
                .handle("pickup", &pickup_req(&b, 4, 11, T0 + 1), T0 + 1, "192.0.2.2")
                .await;
            assert!(!p.ok, "{p:?}");
            bus.blobs.down = false;
            // nothing was claimed and nothing was recorded as delivered
            assert_eq!(bus.queue.stats("inbox:bob", T0 + 1).await.unwrap(), before);
            assert_eq!(evs(&bus).await, ["send:ok"]);
            // the store is back: the same message, first delivery
            let p = bus
                .handle("pickup", &pickup_req(&b, 4, 12, T0 + 2), T0 + 2, "192.0.2.2")
                .await;
            assert!(p.ok, "{p:?}");
            let items = pickup_items(&p);
            assert_eq!(items.len(), 1);
            assert_eq!((items[0].0, items[0].1), (id, 1));
            assert_eq!(evs(&bus).await, ["send:ok", "deliver:ok"]);
        });
    }

    /// A-119 C-D8: one entry whose envelope is gone does not block the inbox. It is skipped,
    /// each attempt is counted and written to the ledger, and after `max_deliveries` it is
    /// dead-lettered; the entry behind it is delivered on the first pickup.
    #[test]
    fn one_unbuildable_entry_does_not_block_the_inbox() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let mut ids = Vec::new();
            for (i, txn) in [[7u8; 16], [8u8; 16]].into_iter().enumerate() {
                let m = ctl(&a, "bob", txn, 1, 1, None, b"hello bob", 1 + i as u8, T0);
                let r = bus
                    .handle(
                        "send",
                        &request(&a, Args::Send { message: m }, 10 + i as u8, T0),
                        T0,
                        "192.0.2.1",
                    )
                    .await;
                assert!(r.ok, "{r:?}");
                ids.push(msg_id_of(&r));
            }
            // the first message's envelope is lost; the store itself answers
            assert!(bus.blobs.lose(&ids[0]));
            let p = bus
                .handle("pickup", &pickup_req(&b, 4, 20, T0 + 1), T0 + 1, "192.0.2.2")
                .await;
            assert!(p.ok, "{p:?}");
            let items = pickup_items(&p);
            assert_eq!(items.len(), 1, "the good entry behind the damaged one arrives");
            assert_eq!((items[0].0, items[0].1), (ids[1], 1));
            let e = entries(&bus).await;
            let bad: Vec<_> = e.iter().filter(|e| e.outcome == "unbuildable").collect();
            assert_eq!(bad.len(), 1);
            assert_eq!(bad[0].msg, Some(ids[0]));
            assert_eq!(bad[0].labels, ["delivery-1"]);
            // every later pickup after the lease ends counts one more attempt, then it is dead
            let lease = bus.cfg.lease_s;
            let max = bus.cfg.max_deliveries as i64;
            let mut t = T0 + 1;
            for n in 2..=max + 1 {
                t += lease + 1;
                let p = bus
                    .handle("pickup", &pickup_req(&b, 4, 20 + n as u8, t), t, "192.0.2.2")
                    .await;
                assert!(p.ok, "{p:?}");
                assert!(pickup_items(&p).iter().all(|i| i.0 != ids[0]));
            }
            let e = entries(&bus).await;
            assert_eq!(e.iter().filter(|e| e.outcome == "unbuildable").count() as i64, max);
            assert!(
                e.iter().any(|e| e.ev.as_str() == "dead" && e.msg == Some(ids[0])),
                "dead-lettered after max_deliveries"
            );
            // (the good message is never acked here, so it ends on the dead list too)
            assert!(bus.queue.stats("inbox:bob", t).await.unwrap().dead >= 1);
        });
    }

    /// Q3-10: a stored envelope whose header names a body (`blen > 0`) but whose payload is gone
    /// fails closed: the entry is `unbuildable`, never delivered with an empty body, and the
    /// entry behind it still arrives.
    #[test]
    fn a_missing_payload_is_unbuildable_not_an_empty_body() {
        use plasma_core_store::PayloadStore;
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let mut ids = Vec::new();
            for (i, txn) in [[7u8; 16], [8u8; 16]].into_iter().enumerate() {
                let body: &[u8] = if i == 0 { b"hello bob" } else { b"hi again" };
                let m = ctl(&a, "bob", txn, 1, 1, None, body, 1 + i as u8, T0);
                let r = bus
                    .handle(
                        "send",
                        &request(&a, Args::Send { message: m }, 10 + i as u8, T0),
                        T0,
                        "192.0.2.1",
                    )
                    .await;
                assert!(r.ok, "{r:?}");
                ids.push(msg_id_of(&r));
            }
            let env = bus.blobs.get(&ids[0]).await.unwrap().unwrap();
            let h = parse_envelope(&env).unwrap().header;
            assert!(h.blen > 0);
            // the first message's payload is lost; its envelope is intact
            assert!(bus.payloads.delete(&h.bh).await.unwrap());
            let p = bus
                .handle("pickup", &pickup_req(&b, 4, 20, T0 + 1), T0 + 1, "192.0.2.2")
                .await;
            assert!(p.ok, "{p:?}");
            let items = pickup_items(&p);
            assert_eq!(items.len(), 1, "only the whole message arrives");
            assert_eq!(items[0].0, ids[1]);
            let e = entries(&bus).await;
            let bad: Vec<_> = e.iter().filter(|e| e.outcome == "unbuildable").collect();
            assert_eq!(bad.len(), 1);
            assert_eq!(bad[0].msg, Some(ids[0]));
        });
    }

    /// F-004 (A-119 C-D8, mutation B7): an envelope the store returns but that does not parse is
    /// the same damaged-entry case as a missing one. It is never put in the reply, the attempt
    /// is counted and written as `deliver`/`unbuildable`, and the entry behind it still arrives.
    #[test]
    fn a_stored_envelope_that_does_not_parse_is_unbuildable_not_delivered() {
        use plasma_core_store::BlobStore;
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let mut ids = Vec::new();
            for (i, txn) in [[7u8; 16], [8u8; 16]].into_iter().enumerate() {
                let m = ctl(&a, "bob", txn, 1, 1, None, b"hello bob", 1 + i as u8, T0);
                let r = bus
                    .handle(
                        "send",
                        &request(&a, Args::Send { message: m }, 10 + i as u8, T0),
                        T0,
                        "192.0.2.1",
                    )
                    .await;
                assert!(r.ok, "{r:?}");
                ids.push(msg_id_of(&r));
            }
            // the first envelope comes back from the store truncated: present, but not an envelope
            let mut stored = bus.blobs.get(&ids[0]).await.unwrap().expect("stored");
            stored.truncate(stored.len() / 2);
            assert!(parse_envelope(&stored).is_err(), "the damage is a parse failure");
            assert!(bus.blobs.lose(&ids[0]));
            bus.blobs.put(ids[0], stored, None).await.unwrap();
            let p = bus
                .handle("pickup", &pickup_req(&b, 4, 20, T0 + 1), T0 + 1, "192.0.2.2")
                .await;
            assert!(p.ok, "{p:?}");
            let items = pickup_items(&p);
            assert_eq!(items.len(), 1, "the good entry behind the damaged one arrives");
            assert_eq!((items[0].0, items[0].1), (ids[1], 1));
            let e = entries(&bus).await;
            let bad: Vec<_> = e.iter().filter(|e| e.outcome == "unbuildable").collect();
            assert_eq!(bad.len(), 1);
            assert_eq!(bad[0].msg, Some(ids[0]));
            assert_eq!(bad[0].labels, ["delivery-1"]);
            assert!(
                !e.iter()
                    .any(|e| e.ev.as_str() == "deliver" && e.outcome == "ok" && e.msg == Some(ids[0])),
                "a damaged entry is never recorded as delivered"
            );
        });
    }

    /// A-107 section 4.1: the reply is capped at 1 MiB; what does not fit stays queued, unclaimed, and
    /// the reply says `more`.
    #[test]
    fn a_pickup_reply_is_capped_and_the_rest_stays_queued() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let body = vec![b'x'; 250_000];
            let mut ids = Vec::new();
            for n in 0..5u8 {
                let m = ctl(&a, "bob", [20 + n; 16], 1, 1, None, &body, 1 + n, T0);
                let r = bus
                    .handle(
                        "send",
                        &request(&a, Args::Send { message: m }, 30 + n, T0),
                        T0,
                        "192.0.2.1",
                    )
                    .await;
                assert!(r.ok, "{r:?}");
                ids.push(msg_id_of(&r));
            }
            let p = bus
                .handle("pickup", &pickup_req(&b, 8, 50, T0 + 1), T0 + 1, "192.0.2.2")
                .await;
            assert!(p.ok, "{p:?}");
            let items = pickup_items(&p);
            assert_eq!(items.iter().map(|i| i.0).collect::<Vec<_>>(), ids[..4]);
            assert!(items.iter().map(|i| i.2.len()).sum::<usize>() <= MAX_PICKUP_REPLY);
            let Value::Map(m) = &p.body else { panic!() };
            assert_eq!(m[1].1, Value::Bool(true), "more");
            // the fifth was never claimed: still deliverable, and it arrives as delivery 1
            assert_eq!(bus.queue.stats("inbox:bob", T0 + 1).await.unwrap().deliverable, 1);
            let p = bus
                .handle("pickup", &pickup_req(&b, 8, 51, T0 + 2), T0 + 2, "192.0.2.2")
                .await;
            let items = pickup_items(&p);
            assert_eq!(items.len(), 1);
            assert_eq!((items[0].0, items[0].1), (ids[4], 1));
        });
    }

    #[test]
    fn send_pickup_ack_with_the_ledger_trail() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let txn = [9u8; 16];
            let m = ctl(&a, "bob", txn, 1, 1, None, b"hello bob", 1, T0);
            let r = bus
                .handle(
                    "send",
                    &request(&a, Args::Send { message: m.clone() }, 10, T0),
                    T0,
                    "192.0.2.1",
                )
                .await;
            assert!(r.ok, "{r:?}");
            let id = msg_id_of(&r);
            assert_eq!(id, plasma_core_proto::msg_id(&m.envelope));
            // bob picks it up: the same Message bytes, delivery 1
            let p = bus
                .handle(
                    "pickup",
                    &request(
                        &b,
                        Args::Pickup {
                            channel: Channel::Inbox,
                            max: 4,
                            wait_ms: 0,
                        },
                        11,
                        T0 + 1,
                    ),
                    T0 + 1,
                    "192.0.2.2",
                )
                .await;
            assert!(p.ok, "{p:?}");
            let items = pickup_items(&p);
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].0, id);
            assert_eq!(items[0].1, 1);
            assert_eq!(items[0].2, m.encode().unwrap());
            // ack by bob with the channel and delivery
            let ack_req = request(
                &b,
                Args::Ack {
                    channel: Channel::Inbox,
                    msg_id: id,
                    delivery: 1,
                },
                12,
                T0 + 2,
            );
            let ak = bus.handle("ack", &ack_req, T0 + 2, "192.0.2.2").await;
            assert!(ak.ok, "{ak:?}");
            assert_eq!(evs(&bus).await, ["send:ok", "deliver:ok", "ack:ok"]);
            // A2.15: the ack entry's ref fetches the signed request, which verifies under bob's key
            let e = &entries(&bus).await[2];
            assert_eq!(e.actor, "bob");
            let stored = bus.blobs.get(&e.ref_.unwrap()).await.unwrap().unwrap();
            assert_eq!(stored, ack_req);
            let (s, _) = plasma_core_crypto::sign::parse(&stored).unwrap();
            plasma_core_crypto::sign::verify(&s, &b.sk.verifying_key(), &plasma_core_crypto::domain(BUS, "req"))
                .unwrap();
            // every entry verifies under the ledger key and chains by prev
            let ledger_pk = bus.ledger_key.verifying_key();
            let n = bus.ledger.head().await.unwrap().unwrap().0 + 1;
            let mut prev = [0u8; 32];
            for (i, _, bytes) in bus.ledger.range(0, n).await.unwrap() {
                let e = ledger::verify(&bytes, &ledger_pk, BUS).unwrap();
                assert_eq!(e.i, i);
                assert_eq!(e.prev, prev);
                prev = ledger::entry_hash(&bytes);
            }
            // the inbox is empty now
            let s = bus
                .handle(
                    "inbox_summary",
                    &request(&b, Args::InboxSummary, 13, T0 + 3),
                    T0 + 3,
                    "x",
                )
                .await;
            assert_eq!(
                s.body,
                Value::Map(vec![(int(1), int(0)), (int(2), int(0)), (int(3), int(0))])
            );
        });
    }

    fn m_again_late(req: &[u8]) -> Message {
        let Args::Send { message } = Request::decode(plasma_core_crypto::sign::parse(req).unwrap().0.payload)
            .unwrap()
            .args
        else {
            panic!()
        };
        message
    }

    #[test]
    fn exact_retry_returns_the_original_response_and_writes_nothing() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let m = ctl(&a, "bob", [1; 16], 1, 1, None, b"once", 1, T0);
            let req = request(&a, Args::Send { message: m }, 10, T0);
            let r1 = bus.handle("send", &req, T0, "t").await;
            assert!(r1.ok);
            let head = bus.queue.txn_head(&[1; 16]).await.unwrap();
            let stats = bus.queue.stats("inbox:bob", T0 + 5).await.unwrap();
            let blob_digest = bus.blobs.digest();
            // a retry must carry a fresh request nonce (the request is replay-protected), but the
            // same envelope bytes: the bus sees the same msg_id and answers the same result
            let m_again = {
                let Args::Send { message } = Request::decode(plasma_core_crypto::sign::parse(&req).unwrap().0.payload)
                    .unwrap()
                    .args
                else {
                    panic!()
                };
                message
            };
            let r2 = bus
                .handle(
                    "send",
                    &request(&a, Args::Send { message: m_again }, 11, T0 + 5),
                    T0 + 5,
                    "t",
                )
                .await;
            assert_eq!(r2, r1, "exact retry: original response");
            // two minutes later the envelope is outside its window, but it was accepted: the
            // retry is still answered (§7.4 step 7, §8.4), so a signer that lost the response
            // learns the outcome
            let late = 120;
            let r3 = bus
                .handle(
                    "send",
                    &request(
                        &a,
                        Args::Send {
                            message: m_again_late(&req),
                        },
                        12,
                        T0 + late,
                    ),
                    T0 + late,
                    "t",
                )
                .await;
            assert_eq!(r3, r1, "exact retry of a stale envelope: original response");
            // nothing but the request nonce is written: chain, queue entry, blobs and ledger are unchanged
            assert_eq!(bus.queue.txn_head(&[1; 16]).await.unwrap(), head);
            assert_eq!(bus.queue.stats("inbox:bob", T0 + 5).await.unwrap(), stats);
            assert_eq!(bus.blobs.digest(), blob_digest);
            assert_eq!(evs(&bus).await, ["send:ok"], "exact retry: one send entry");
        });
    }

    /// The msg_id an accepted send answered with (`{1: msg_id, ..}`).
    fn sent_id(r: &Response) -> [u8; 32] {
        let Value::Map(m) = &r.body else { panic!("{r:?}") };
        m.iter()
            .find_map(|(k, v)| match (k, v) {
                (Value::Integer(k), Value::Bytes(b)) if i128::from(*k) == 1 => b.as_slice().try_into().ok(),
                _ => None,
            })
            .expect("msg_id")
    }

    #[test]
    fn exact_retry_with_a_lost_response_rebuilds_it_from_the_ledger_and_writes_no_second_send() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let m = ctl(&a, "bob", [1; 16], 1, 1, None, b"once", 1, T0);
            let req = request(&a, Args::Send { message: m }, 10, T0);
            let r1 = bus.handle("send", &req, T0, "t").await;
            assert!(r1.ok, "{r1:?}");
            // the response put did not happen (F23): the send entry and its index record did
            bus.blobs.forget(&response_key(&sent_id(&r1)));
            let stats = bus.queue.stats("inbox:bob", T0 + 5).await.unwrap();
            let r2 = bus
                .handle(
                    "send",
                    &request(
                        &a,
                        Args::Send {
                            message: m_again_late(&req),
                        },
                        11,
                        T0 + 5,
                    ),
                    T0 + 5,
                    "t",
                )
                .await;
            // A-282: the counts are a reading of the moment, which the ledger does not hold,
            // so a rebuilt answer has none
            let Value::Map(mut original) = r1.body.clone() else {
                unreachable!()
            };
            original.retain(|(k, _)| *k != int(5));
            let original = Response::result(Value::Map(original));
            assert_eq!(r2, original, "the rebuilt response is the original: same ts and index");
            assert_eq!(evs(&bus).await, ["send:ok"], "no second send entry");
            assert_eq!(
                bus.queue.stats("inbox:bob", T0 + 5).await.unwrap(),
                stats,
                "not enqueued again"
            );
            // the rebuilt response is stored: a later retry is answered from it
            assert!(
                bus.blobs.get(&response_key(&sent_id(&r1))).await.unwrap().is_some(),
                "re-stored"
            );
            let digest = bus.blobs.digest();
            let r3 = bus
                .handle(
                    "send",
                    &request(
                        &a,
                        Args::Send {
                            message: m_again_late(&req),
                        },
                        12,
                        T0 + 6,
                    ),
                    T0 + 6,
                    "t",
                )
                .await;
            assert_eq!(r3, original);
            assert_eq!(bus.blobs.digest(), digest);
        });
    }

    #[test]
    fn exact_retry_whose_response_lookup_fails_is_store_unavailable_and_writes_nothing() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let m = ctl(&a, "bob", [1; 16], 1, 1, None, b"once", 1, T0);
            let req = request(&a, Args::Send { message: m }, 10, T0);
            let r1 = bus.handle("send", &req, T0, "t").await;
            assert!(r1.ok, "{r1:?}");
            bus.blobs.fail_get(Some(response_key(&sent_id(&r1))));
            let stats = bus.queue.stats("inbox:bob", T0 + 5).await.unwrap();
            let r2 = bus
                .handle(
                    "send",
                    &request(
                        &a,
                        Args::Send {
                            message: m_again_late(&req),
                        },
                        11,
                        T0 + 5,
                    ),
                    T0 + 5,
                    "t",
                )
                .await;
            refused_with(&r2, "store_unavailable");
            assert_eq!(evs(&bus).await, ["send:ok"], "a store fault is not 'no response'");
            assert_eq!(bus.queue.stats("inbox:bob", T0 + 5).await.unwrap(), stats);
        });
    }

    #[test]
    fn isolation_and_ack_rules() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let c = ident("carol", 3);
            let mut bus = bus(&[&a, &b, &c]).await;
            let m = ctl(&a, "bob", [2; 16], 1, 1, None, b"for bob only", 1, T0);
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "t")
                .await;
            let id = msg_id_of(&r);
            // carol's inbox is empty; carol cannot ack bob's message
            let p = bus
                .handle(
                    "pickup",
                    &request(
                        &c,
                        Args::Pickup {
                            channel: Channel::Inbox,
                            max: 4,
                            wait_ms: 0,
                        },
                        11,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert!(pickup_items(&p).is_empty());
            let x = bus
                .handle(
                    "ack",
                    &request(
                        &c,
                        Args::Ack {
                            channel: Channel::Inbox,
                            msg_id: id,
                            delivery: 1,
                        },
                        12,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(x.code().as_deref(), Some("unknown_msg"));
            // bob picks up; an ack with the wrong delivery is stale; the right one succeeds once
            let p = bus
                .handle(
                    "pickup",
                    &request(
                        &b,
                        Args::Pickup {
                            channel: Channel::Inbox,
                            max: 4,
                            wait_ms: 0,
                        },
                        13,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(pickup_items(&p).len(), 1);
            let x = bus
                .handle(
                    "ack",
                    &request(
                        &b,
                        Args::Ack {
                            channel: Channel::Inbox,
                            msg_id: id,
                            delivery: 2,
                        },
                        14,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(x.code().as_deref(), Some("stale_delivery"));
            // Q3-28: a delivery number past u32 is stale, not truncated onto delivery 1
            for (op, nonce) in [("ack", 140u8), ("nack", 141)] {
                let wide = (1u64 << 32) + 1;
                let args = if op == "ack" {
                    Args::Ack {
                        channel: Channel::Inbox,
                        msg_id: id,
                        delivery: wide,
                    }
                } else {
                    Args::Nack {
                        channel: Channel::Inbox,
                        msg_id: id,
                        delivery: wide,
                        reason: "q3-28".into(),
                    }
                };
                let x = bus.handle(op, &request(&b, args, nonce, T0), T0, "t").await;
                assert_eq!(x.code().as_deref(), Some("stale_delivery"), "{op}");
            }
            let ok = bus
                .handle(
                    "ack",
                    &request(
                        &b,
                        Args::Ack {
                            channel: Channel::Inbox,
                            msg_id: id,
                            delivery: 1,
                        },
                        15,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert!(ok.ok);
            let x = bus
                .handle(
                    "ack",
                    &request(
                        &b,
                        Args::Ack {
                            channel: Channel::Inbox,
                            msg_id: id,
                            delivery: 1,
                        },
                        16,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(x.code().as_deref(), Some("unknown_msg"));
            assert_eq!(
                evs(&bus).await,
                [
                    "send:ok",
                    "deny:unknown_msg",
                    "deliver:ok",
                    "deny:stale_delivery",
                    "deny:stale_delivery", // Q3-28: the wide ack
                    "deny:stale_delivery", // and the wide nack
                    "ack:ok",
                    "deny:unknown_msg"
                ]
            );
        });
    }

    fn pickup_at(b: &Id, nonce: u8, t: i64) -> Vec<u8> {
        request(
            b,
            Args::Pickup {
                channel: Channel::Inbox,
                max: 1,
                wait_ms: 0,
            },
            nonce,
            t,
        )
    }

    fn hold_at(b: &Id, id: [u8; 32], delivery: u64, nonce: u8, t: i64) -> Vec<u8> {
        request(
            b,
            Args::Hold {
                channel: Channel::Inbox,
                msg_id: id,
                delivery,
            },
            nonce,
            t,
        )
    }

    /// One sent and claimed entry for bob, hold enabled: (bus, bob, msg_id).
    async fn held_setup() -> (TestBus, Id, [u8; 32]) {
        let a = ident("alice", 1);
        let b = ident("bob", 2);
        let mut bus = bus(&[&a, &b]).await;
        bus.cfg.hold_enabled = true;
        let m = ctl(&a, "bob", [5; 16], 1, 1, None, b"job", 1, T0);
        bus.handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "t")
            .await;
        let items = pickup_items(&bus.handle("pickup", &pickup_at(&b, 20, T0), T0, "t").await);
        assert_eq!(items.len(), 1);
        let id = items[0].0;
        (bus, b, id)
    }

    fn holds(e: &[String]) -> usize {
        e.iter().filter(|x| *x == "hold:ok").count()
    }

    /// pair review ec6c9204 N1: a delivery of 2^32 + 1 would truncate to the live delivery 1. Each of
    /// ack, nack and hold must answer stale_delivery and leave the entry claimed.
    #[test]
    fn delivery_past_u32_is_stale_not_truncated() {
        block_on(async {
            let (mut bus, b, id) = held_setup().await;
            let big = (1u64 << 32) + 1;
            let ch = Channel::Inbox;
            let reqs = [
                (
                    "ack",
                    Args::Ack {
                        channel: ch.clone(),
                        msg_id: id,
                        delivery: big,
                    },
                ),
                (
                    "nack",
                    Args::Nack {
                        channel: ch.clone(),
                        msg_id: id,
                        delivery: big,
                        reason: "x".into(),
                    },
                ),
                (
                    "hold",
                    Args::Hold {
                        channel: ch.clone(),
                        msg_id: id,
                        delivery: big,
                    },
                ),
            ];
            for (n, (op, args)) in reqs.into_iter().enumerate() {
                let r = bus
                    .handle(op, &request(&b, args, 50 + n as u8, T0 + 1), T0 + 1, "t")
                    .await;
                assert_eq!(r.code().as_deref(), Some("stale_delivery"), "{op}: {r:?}");
            }
            let r = bus.handle("hold", &hold_at(&b, id, 1, 60, T0 + 2), T0 + 2, "t").await;
            assert!(r.ok, "the entry is still claimed at delivery 1: {r:?}");
        })
    }

    /// pair review 4fd6727f (a): a first hold whose ledger append fails is not marked, so the retry
    /// ledgers it. Exactly one `hold` entry, and later holds add none.
    #[test]
    fn hold_whose_ledger_append_fails_is_ledgered_on_retry() {
        block_on(async {
            let (mut bus, b, id) = held_setup().await;
            let before = holds(&evs(&bus).await);
            bus.ledger.fail_appends(1);
            let r = bus.handle("hold", &hold_at(&b, id, 1, 40, T0 + 1), T0 + 1, "t").await;
            assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
            assert_eq!(holds(&evs(&bus).await), before);
            let r = bus.handle("hold", &hold_at(&b, id, 1, 41, T0 + 2), T0 + 2, "t").await;
            assert!(r.ok, "{r:?}");
            assert_eq!(holds(&evs(&bus).await), before + 1, "the retry ledgers the first hold");
            let r = bus.handle("hold", &hold_at(&b, id, 1, 42, T0 + 3), T0 + 3, "t").await;
            assert!(r.ok, "{r:?}");
            assert_eq!(holds(&evs(&bus).await), before + 1, "a later hold writes nothing");
        })
    }

    /// pair review 4fd6727f (a2): a good append whose mark_held fails answers store_unavailable,
    /// not ok; the retry ledgers again (a legal repeat, §8.5) and marks, so ever_held ends set.
    #[test]
    fn hold_whose_mark_fails_answers_unavailable_then_marks_on_retry() {
        block_on(async {
            let (mut bus, b, id) = held_setup().await;
            let before = holds(&evs(&bus).await);
            bus.queue.fail_mark_held = 1;
            let r = bus.handle("hold", &hold_at(&b, id, 1, 40, T0 + 1), T0 + 1, "t").await;
            assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
            assert_eq!(holds(&evs(&bus).await), before + 1, "the append landed");
            let r = bus.handle("hold", &hold_at(&b, id, 1, 41, T0 + 2), T0 + 2, "t").await;
            assert!(r.ok, "{r:?}");
            assert_eq!(holds(&evs(&bus).await), before + 2, "the retry ledgers again");
            // ever_held is set now: a further hold reports not-first and writes nothing
            let r = bus.handle("hold", &hold_at(&b, id, 1, 42, T0 + 3), T0 + 3, "t").await;
            assert!(r.ok, "{r:?}");
            assert_eq!(holds(&evs(&bus).await), before + 2);
        })
    }

    /// F4 (§8.5): `hold` is gated off by default, resets strikes, renews the lease, is ledgered
    /// once, and cannot keep an entry past `dead_after`.
    #[test]
    fn hold_resets_strikes_ledgers_once_and_dead_after_still_bounds() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let m = ctl(&a, "bob", [4; 16], 1, 1, None, b"long job", 1, T0);
            bus.handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "t")
                .await;
            let lease = bus.cfg.lease_s;
            let mut t = T0;
            let mut id = [0; 32];
            for d in 1..=5u64 {
                let items = pickup_items(&bus.handle("pickup", &pickup_at(&b, 20 + d as u8, t), t, "t").await);
                assert_eq!(items.len(), 1, "delivery {d}");
                assert_eq!(items[0].1, d);
                id = items[0].0;
                if d == 1 {
                    let r = bus.handle("hold", &hold_at(&b, id, 1, 40, t), t, "t").await;
                    assert_eq!(r.code().as_deref(), Some("not_implemented"), "hold is off by default");
                    bus.cfg.hold_enabled = true;
                    let r = bus.handle("hold", &hold_at(&b, id, 2, 41, t), t, "t").await;
                    assert_eq!(r.code().as_deref(), Some("stale_delivery"));
                }
                if d < 5 {
                    t += lease + 1;
                }
            }
            // strikes 5 under a live lease: the hold lands, and the count is reset
            let r = bus.handle("hold", &hold_at(&b, id, 5, 42, t), t, "t").await;
            assert!(r.ok, "{r:?}");
            assert_eq!(
                r.body,
                Value::Map(vec![(int(1), Value::Bool(true)), (int(2), int((t + lease) as i128))])
            );
            t += lease + 1;
            let items = pickup_items(&bus.handle("pickup", &pickup_at(&b, 30, t), t, "t").await);
            assert_eq!(items.len(), 1, "a held entry is not dead-lettered by count");
            assert_eq!(items[0].1, 6);
            // a second hold renews but writes nothing
            let r = bus.handle("hold", &hold_at(&b, id, 6, 43, t), t, "t").await;
            assert!(r.ok, "{r:?}");
            let e = evs(&bus).await;
            assert_eq!(e.iter().filter(|x| *x == "hold:ok").count(), 1, "{e:?}");
            assert!(!e.contains(&"dead:ok".to_string()));
            // keep renewing until dead_after: then dead whatever the lease
            let mut n = 44u8;
            while t + lease < T0 + bus.cfg.dead_after_s {
                t += lease - 1;
                let r = bus.handle("hold", &hold_at(&b, id, 6, n, t), t, "t").await;
                assert!(r.ok, "renewal at {t}: {r:?}");
                n = n.wrapping_add(1);
            }
            let before = T0 + bus.cfg.dead_after_s - 1;
            assert!(t <= before);
            let p = bus.handle("pickup", &pickup_at(&b, n, before), before, "t").await;
            assert!(pickup_items(&p).is_empty());
            assert!(
                !evs(&bus).await.contains(&"dead:ok".to_string()),
                "not dead before dead_after"
            );
            let at = T0 + bus.cfg.dead_after_s;
            let p = bus.handle("pickup", &pickup_at(&b, n + 1, at), at, "t").await;
            assert!(pickup_items(&p).is_empty());
            // A-135 M4: the dead entry, then the bus's `about-dead` notice to the sender
            let e = evs(&bus).await;
            assert_eq!(
                e[e.len() - 2..],
                ["dead:ok", "send:ok"],
                "dead at dead_after under a live lease"
            );
            let r = bus.handle("hold", &hold_at(&b, id, 6, n + 2, at), at, "t").await;
            assert_eq!(r.code().as_deref(), Some("unknown_msg"));
            let e = evs(&bus).await;
            assert_eq!(e.iter().filter(|x| *x == "hold:ok").count(), 1, "{e:?}");
        });
    }

    /// §8.5: a request's `dead_after` is extended to its `deadline` when that is later.
    #[test]
    fn dead_after_extends_to_a_later_deadline() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.hold_enabled = true;
            let deadline = T0 + 3 * 86_400;
            let m = testkit::ctl_with(BUS, &a, "bob", [5; 16], 1, 1, None, b"slow ask", 1, T0, |h| {
                h.kind = plasma_core_proto::Kind::Request;
                h.deadline = Some(deadline);
            });
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            let mut t = T0;
            let items = pickup_items(&bus.handle("pickup", &pickup_at(&b, 20, t), t, "t").await);
            let id = items[0].0;
            let mut n = 30u8;
            let lease = bus.cfg.lease_s;
            let past_day = T0 + bus.cfg.dead_after_s + 60;
            while t + lease < past_day {
                t += lease - 1;
                assert!(bus.handle("hold", &hold_at(&b, id, 1, n, t), t, "t").await.ok);
                n = n.wrapping_add(1);
            }
            bus.handle("pickup", &pickup_at(&b, n, past_day), past_day, "t").await;
            assert!(
                !evs(&bus).await.contains(&"dead:ok".to_string()),
                "alive past 24 h: deadline is later"
            );
            let p = bus
                .handle("pickup", &pickup_at(&b, n.wrapping_add(1), deadline), deadline, "t")
                .await;
            assert!(pickup_items(&p).is_empty());
            let e = evs(&bus).await;
            assert_eq!(e[e.len() - 2..], ["dead:ok", "send:ok"], "dead at the deadline");
        });
    }

    /// §8.5 rule 2 with A-135 M5: `dead_after` counts only time the bus was not frozen. Mail held
    /// by a freeze is timed from its release, so a two-day freeze does not dead-letter it at
    /// release; it dies `dead_after` after the thaw.
    #[test]
    fn held_mail_counts_dead_after_from_its_release() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.hook_modes.freeze = crate::hooks::Mode::Enforce;
            bus.freeze_bus().await.unwrap();
            send_work(&mut bus, &a, 1, T0).await;
            let thaw = T0 + 2 * bus.cfg.dead_after_s;
            assert_eq!(bus.thaw_bus(thaw).await.unwrap(), 1);
            let items = pickup_items(&bus.handle("pickup", &pickup_at(&b, 20, thaw + 1), thaw + 1, "t").await);
            assert_eq!(items.len(), 1, "released mail is live, not dead by its send time");
            assert!(!evs(&bus).await.contains(&"dead:ok".to_string()));
            let before = thaw + bus.cfg.dead_after_s - 1;
            bus.handle("pickup", &pickup_at(&b, 21, before), before, "t").await;
            assert!(
                !evs(&bus).await.contains(&"dead:ok".to_string()),
                "not dead before dead_after from release"
            );
            let at = thaw + bus.cfg.dead_after_s;
            bus.handle("pickup", &pickup_at(&b, 22, at), at, "t").await;
            assert!(
                evs(&bus).await.contains(&"dead:ok".to_string()),
                "dead at dead_after from release"
            );
        })
    }

    /// F3: the last allowed delivery is not dead-lettered while its holder's lease is live. A
    /// pickup inside that lease (a second batch from the same agent) leaves it alone, and the
    /// holder's ack of delivery 5 still lands. Before F3 that pickup dead-lettered it under them.
    #[test]
    fn the_last_delivery_is_not_dead_lettered_under_a_live_lease() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let m = ctl(&a, "bob", [4; 16], 1, 1, None, b"slow", 1, T0);
            bus.handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "t")
                .await;
            let pick = |nonce: u8, t: i64| {
                request(
                    &b,
                    Args::Pickup {
                        channel: Channel::Inbox,
                        max: 1,
                        wait_ms: 0,
                    },
                    nonce,
                    t,
                )
            };
            let mut t = T0;
            let mut id = [0u8; 32];
            for d in 1..=5u64 {
                let p = bus.handle("pickup", &pick(20 + d as u8, t), t, "t").await;
                let items = pickup_items(&p);
                assert_eq!(items.len(), 1, "delivery {d}");
                assert_eq!(items[0].1, d);
                id = items[0].0;
                if d < 5 {
                    t += bus.cfg.lease_s + 1; // the lease lapses
                }
            }
            // still inside the fifth lease: a pickup must not dead-letter bob's held item
            t += 1;
            let p = bus.handle("pickup", &pick(30, t), t, "t").await;
            assert!(pickup_items(&p).is_empty(), "nothing else to deliver");
            assert!(
                !evs(&bus).await.contains(&"dead:ok".to_string()),
                "dead-lettered under a live lease"
            );
            let ack = request(
                &b,
                Args::Ack {
                    channel: Channel::Inbox,
                    msg_id: id,
                    delivery: 5,
                },
                31,
                t,
            );
            let ak = bus.handle("ack", &ack, t, "t").await;
            assert!(ak.ok, "the holder's ack of delivery 5 lands: {ak:?}");
        });
    }

    #[test]
    fn lease_expiry_redelivers_then_dead_letters() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let m = ctl(&a, "bob", [3; 16], 1, 1, None, b"sticky", 1, T0);
            bus.handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "t")
                .await;
            let mut t = T0;
            for d in 1..=5u64 {
                let p = bus
                    .handle(
                        "pickup",
                        &request(
                            &b,
                            Args::Pickup {
                                channel: Channel::Inbox,
                                max: 1,
                                wait_ms: 0,
                            },
                            20 + d as u8,
                            t,
                        ),
                        t,
                        "t",
                    )
                    .await;
                let items = pickup_items(&p);
                assert_eq!(items.len(), 1, "delivery {d}");
                assert_eq!(items[0].1, d);
                t += bus.cfg.lease_s + 1; // never acked: the lease lapses
            }
            let p = bus
                .handle(
                    "pickup",
                    &request(
                        &b,
                        Args::Pickup {
                            channel: Channel::Inbox,
                            max: 1,
                            wait_ms: 0,
                        },
                        30,
                        t,
                    ),
                    t,
                    "t",
                )
                .await;
            assert!(pickup_items(&p).is_empty(), "dead after 5 deliveries");
            let e = evs(&bus).await;
            assert_eq!(e.iter().filter(|x| *x == "lease_expired:ok").count(), 4);
            assert_eq!(e.iter().filter(|x| *x == "deliver:ok").count(), 5);
            // A-135 M4: the dead entry, then the bus's `about-dead` notice to the sender
            assert_eq!(e[e.len() - 2..], ["dead:ok", "send:ok"]);
            let s = bus
                .handle("inbox_summary", &request(&b, Args::InboxSummary, 31, t), t, "t")
                .await;
            assert_eq!(
                s.body,
                Value::Map(vec![(int(1), int(0)), (int(2), int(0)), (int(3), int(1))])
            );
        });
    }

    /// Pre-admit rows (A-148 Q3-13/15/16), red-keep's: tests that fail without each fix.
    mod preauth_tests {
        use super::*;

        fn denies(e: &[String]) -> Vec<&str> {
            e.iter()
                .map(String::as_str)
                .filter(|x| x.starts_with("deny:"))
                .collect()
        }

        async fn counted(b: &TestBus, code: &str, key: &str, now: i64) -> u64 {
            b.counters
                .closed(now)
                .await
                .unwrap()
                .into_iter()
                .filter(|(_, c, k, _)| c == code && k == key)
                .map(|(_, _, _, n)| n)
                .sum()
        }

        /// F13 (unauthenticated-work-before-admit): bytes that step 2 refuses are refused and
        /// counted without the registry rebuild. A registry with no bootstrap entry makes the
        /// rebuild fail, so the old order answered `store_unavailable` here.
        #[test]
        fn a_step_2_refusal_is_counted_without_reading_the_registry() {
            block_on(async {
                let a = ident("alice", 1);
                let mut bus = bus(&[&a]).await;
                bus.registry = plasma_core_store::mem::MemRegistry::default();
                let r = bus.handle("send", b"\x00\x01", T0, "192.0.2.9").await;
                assert_eq!(r.code().as_deref(), Some("bad_cbor"), "{r:?}");
                assert_eq!(counted(&bus, "bad_cbor", "transport:192.0.2.9", T0 + 120).await, 1);
                assert!(evs(&bus).await.is_empty(), "no entry for a step-2 refusal");
                // a request step 2 passes still needs the registry, and is refused for it
                let r = bus
                    .handle("inbox_summary", &request(&a, Args::InboxSummary, 1, T0), T0, "t")
                    .await;
                assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
            });
        }

        /// F16 (replay-amplified-deny-ledgering): a byte-identical replay of a refused request
        /// writes one `deny` entry per caller, code and latch period; the repeats are counted
        /// and refused the same way. A changed byte, or the next period, is ledgered again.
        #[test]
        fn a_replayed_refusal_is_ledgered_once_per_period_and_counted() {
            block_on(async {
                let a = ident("alice", 1);
                let mut bus = bus(&[&a]).await;
                let req = request(&a, Args::InboxSummary, 1, T0);
                assert!(bus.handle("inbox_summary", &req, T0, "t").await.ok);
                for k in 1..=5 {
                    let r = bus.handle("inbox_summary", &req, T0 + k, "t").await;
                    refused_with(&r, "nonce_reused");
                }
                assert_eq!(evs(&bus).await, ["deny:nonce_reused"], "five replays, one entry");
                assert_eq!(counted(&bus, REPLAY_COUNTER, "id:alice", T0 + 60).await, 4);
                // the same nonce on other bytes is another request: its own entry
                let other = request(&a, Args::InboxSummary, 1, T0 + 1);
                refused_with(&bus.handle("inbox_summary", &other, T0 + 6, "t").await, "nonce_reused");
                assert_eq!(evs(&bus).await, ["deny:nonce_reused", "deny:nonce_reused"]);
                // a stale capture replayed: one entry, the repeats refused alike
                let old = request(&a, Args::InboxSummary, 2, T0 - 61);
                for k in 0..3 {
                    refused_with(&bus.handle("inbox_summary", &old, T0 + 7 + k, "t").await, "stale_ts");
                }
                assert_eq!(
                    denies(&evs(&bus).await),
                    ["deny:nonce_reused", "deny:nonce_reused", "deny:stale_ts"]
                );
                assert_eq!(counted(&bus, REPLAY_COUNTER, "id:alice", T0 + 60).await, 6);
                // the next latch period writes it again, once
                let next = T0 + REPLAY_LATCH_S;
                for k in 0..2 {
                    refused_with(&bus.handle("inbox_summary", &old, next + k, "t").await, "stale_ts");
                }
                let e = evs(&bus).await;
                assert_eq!(
                    denies(&e),
                    [
                        "deny:nonce_reused",
                        "deny:nonce_reused",
                        "deny:stale_ts",
                        "deny:stale_ts"
                    ]
                );
                // the closed minutes' repeat counts were cleared by the flush, never summarised
                // as unauthenticated failures (F-244)
                assert!(!e.iter().any(|x| x.starts_with("deny_summary:")), "{e:?}");
                assert_eq!(
                    counted(&bus, REPLAY_COUNTER, "id:alice", next + 60).await,
                    1,
                    "this minute's repeat only"
                );
            });
        }

        /// F15 (per-request-full-ledger-scan): a pickup that claims nothing reads no leaves, and
        /// still answers the witnessed note; one that claims an item still carries its proof.
        #[test]
        fn an_empty_pickup_reads_no_leaves_and_still_answers_the_note() {
            block_on(async {
                let a = ident("alice", 1);
                let b = ident("bob", 2);
                let mut bus = bus(&[&a, &b]).await;
                let ck = SigningKey::from_bytes(&[0xc1; 32]);
                let wk = SigningKey::from_bytes(&[0xc2; 32]);
                bus.cfg.checkpoint_key = Some(Known {
                    name: "ck".into(),
                    pubkey: ck.verifying_key().to_bytes(),
                    sig_type: checkpoint::SIG_TYPE_ED25519,
                });
                bus.cfg.witness_keys = vec![Known {
                    name: "w1".into(),
                    pubkey: wk.verifying_key().to_bytes(),
                    sig_type: checkpoint::SIG_TYPE_COSIGNATURE_V1,
                }];
                let m = ctl(&a, "bob", [9u8; 16], 1, 1, None, b"hello bob", 2, T0);
                assert!(
                    bus.handle("send", &request(&a, Args::Send { message: m }, 3, T0), T0, "t")
                        .await
                        .ok
                );
                let leaves = entries_bytes(&bus).await;
                let refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
                let cp = Checkpoint {
                    origin: Checkpoint::origin_for(BUS),
                    size: leaves.len() as u64,
                    root: plasma_core_crypto::hash::merkle_root(&refs),
                    extensions: vec![],
                };
                let note = checkpoint::sign(&cp.text(), "ck", &ck).unwrap();
                let note = checkpoint::cosign(&note, "w1", &wk, T0 as u64).unwrap();
                bus.ledger
                    .set_checkpoint(None, note.clone().into_bytes())
                    .await
                    .unwrap();
                // alice's inbox is empty: nothing to prove, so no leaf may be read
                bus.ledger.fail_range(true);
                let r = bus.handle("pickup", &pickup_req(&a, 4, 4, T0), T0, "t").await;
                assert!(r.ok, "an empty pickup read the leaves: {r:?}");
                let Value::Map(f) = &r.body else { panic!("{r:?}") };
                assert_eq!(f[0].1, Value::Array(vec![]));
                assert_eq!(f[2].1, Value::Text(note.clone()), "the note is still answered");
                bus.ledger.fail_range(false);
                // bob's pickup claims the send: it reads the leaves and carries the proof
                let r = bus.handle("pickup", &pickup_req(&b, 4, 5, T0), T0, "t").await;
                assert!(r.ok, "{r:?}");
                let Value::Map(f) = &r.body else { panic!("{r:?}") };
                let Value::Array(items) = &f[0].1 else { panic!("{r:?}") };
                assert_eq!(items.len(), 1);
                let Value::Map(item) = &items[0] else { panic!() };
                assert!(item.iter().any(|(k, _)| *k == int(6)), "the proof is there: {item:?}");
                assert_eq!(f[2].1, Value::Text(note));
            });
        }
    }

    #[test]
    fn replay_window_and_store_warming() {
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            let req = request(&a, Args::InboxSummary, 1, T0);
            assert!(bus.handle("inbox_summary", &req, T0, "t").await.ok);
            let r = bus.handle("inbox_summary", &req, T0 + 1, "t").await;
            assert_eq!(r.code().as_deref(), Some("nonce_reused"));
            let r = bus
                .handle("inbox_summary", &request(&a, Args::InboxSummary, 2, T0 - 61), T0, "t")
                .await;
            assert_eq!(r.code().as_deref(), Some("stale_ts"));
            // the nonce set is lost: requests are refused until epoch + 60
            bus.queue.lose_nonces(T0 + 100);
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&a, Args::InboxSummary, 3, T0 + 110),
                    T0 + 110,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("store_warming"));
            let Value::Map(m) = &r.body else { panic!() };
            assert_eq!(m[2].1, int(50), "retry_after = epoch + 60 - now");
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&a, Args::InboxSummary, 4, T0 + 161),
                    T0 + 161,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            assert_eq!(
                evs(&bus).await,
                ["deny:nonce_reused", "deny:stale_ts", "deny:store_warming"]
            );
        });
    }

    #[test]
    fn unauthenticated_failures_are_counted_then_summarised() {
        block_on(async {
            let a = ident("alice", 1);
            let mallory = ident("mallory", 7); // not enrolled
            let mut bus = bus(&[&a]).await;
            // garbage, an unknown kid, and a forged sender: no individual entries
            assert_eq!(
                bus.handle("send", b"\x00\x01", T0, "192.0.2.9").await.code().as_deref(),
                Some("bad_cbor")
            );
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&mallory, Args::InboxSummary, 1, T0),
                    T0,
                    "192.0.2.9",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("unknown_kid"));
            let forged = {
                let r = Request {
                    snd: "alice".into(),
                    nonce: [5; 16],
                    ts: T0,
                    args: Args::InboxSummary,
                    att: None,
                };
                plasma_core_crypto::sign::sign1(
                    &mallory.sk,
                    &mallory.kid,
                    &plasma_core_crypto::sign::content_type("req"),
                    &plasma_core_crypto::domain(BUS, "req"),
                    &r.encode().unwrap(),
                )
                .unwrap()
            };
            // mallory's kid is unknown, so even a request claiming alice is unknown_kid (claimed alice);
            // an enrolled bob claiming alice is the forged_sender case
            let b = ident("bob", 2);
            let adm = admins();
            let e = enrol_entry(&adm, &b, T0 - 1800);
            // F-215 D2: written straight to the registry, as a bootstrap enrolment is
            bus.cfg.bootstrap_exempt.push(registry::entry_hash(&e));
            bus.registry
                .append_entry("bob", registry::entry_hash(&e), e, None)
                .await
                .unwrap();
            let forged_by_bob = {
                let r = Request {
                    snd: "alice".into(),
                    nonce: [6; 16],
                    ts: T0,
                    args: Args::InboxSummary,
                    att: None,
                };
                plasma_core_crypto::sign::sign1(
                    &b.sk,
                    &b.kid,
                    &plasma_core_crypto::sign::content_type("req"),
                    &plasma_core_crypto::domain(BUS, "req"),
                    &r.encode().unwrap(),
                )
                .unwrap()
            };
            assert_eq!(
                bus.handle("inbox_summary", &forged, T0, "192.0.2.9")
                    .await
                    .code()
                    .as_deref(),
                Some("unknown_kid")
            );
            assert_eq!(
                bus.handle("inbox_summary", &forged_by_bob, T0, "192.0.2.9")
                    .await
                    .code()
                    .as_deref(),
                Some("forged_sender")
            );
            // only the security entry exists so far, with actor unauthenticated and the claimed name
            let e = entries(&bus).await;
            assert_eq!(e.len(), 1);
            assert_eq!(e[0].ev, Ev::Security);
            assert_eq!(e[0].actor, UNAUTHENTICATED);
            assert_eq!(e[0].claimed.as_deref(), Some("alice"));
            // bob's signature verified, so here the key id is proven to be the forger's own
            let label = |kid: &[u8; 16]| ledger::kid_label(kid)[ledger::KID_LABEL_PREFIX.len()..].to_string();
            assert_eq!(e[0].claimed_kid().map(String::from), Some(label(&b.kid)));
            // a minute later, the first request flushes deny_summary entries for the closed minute
            let later = (T0.div_euclid(60) + 1) * 60 + 1;
            assert!(
                bus.handle("inbox_summary", &request(&a, Args::InboxSummary, 9, later), later, "t")
                    .await
                    .ok
            );
            let e = entries(&bus).await;
            let summaries: Vec<&Entry> = e.iter().filter(|x| x.ev == Ev::DenySummary).collect();
            assert_eq!(
                summaries.len(),
                4,
                "bad_cbor by transport; unknown_kid claimed mallory; unknown_kid claimed alice; forged_sender claimed alice"
            );
            assert!(
                summaries
                    .iter()
                    .all(|s| s.actor == UNAUTHENTICATED && s.count == Some(1))
            );
            assert!(summaries.iter().any(|s| s.outcome == "bad_cbor" && s.claimed.is_none()));
            assert!(
                summaries
                    .iter()
                    .any(|s| s.outcome == "unknown_kid" && s.claimed.as_deref() == Some("mallory"))
            );
            assert!(
                summaries
                    .iter()
                    .any(|s| s.outcome == "unknown_kid" && s.claimed.as_deref() == Some("alice"))
            );
            assert!(
                summaries
                    .iter()
                    .any(|s| s.outcome == "forged_sender" && s.claimed.as_deref() == Some("alice"))
            );
            // each summary names the key id its requests claimed; garbage that never parsed has none
            let kid_of = |code: &str, claimed: Option<&str>| {
                summaries
                    .iter()
                    .find(|s| s.outcome == code && s.claimed.as_deref() == claimed)
                    .and_then(|s| s.claimed_kid().map(String::from))
            };
            assert_eq!(kid_of("bad_cbor", None), None);
            assert_eq!(kid_of("unknown_kid", Some("mallory")), Some(label(&mallory.kid)));
            assert_eq!(kid_of("unknown_kid", Some("alice")), Some(label(&mallory.kid)));
            assert_eq!(kid_of("forged_sender", Some("alice")), Some(label(&b.kid)));
            // and the counters are cleared: a second flush adds nothing
            let n = e.len();
            assert!(
                bus.handle(
                    "inbox_summary",
                    &request(&a, Args::InboxSummary, 10, later + 1),
                    later + 1,
                    "t"
                )
                .await
                .ok
            );
            assert_eq!(entries(&bus).await.len(), n);
        });
    }

    #[test]
    fn invented_key_ids_fill_a_minute_and_the_rest_is_counted_on_one_row() {
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            // every request claims mallory under a key id nobody enrolled, a new one each time
            let past_the_cap = 5;
            let sent = refusals::MAX_OPEN_ROWS + past_the_cap;
            for n in 0..sent {
                let mut seed = [0x77; 32];
                seed[..8].copy_from_slice(&n.to_be_bytes());
                let stranger = testkit::ident_from("mallory", seed, [0x22; 32]);
                let r = bus
                    .handle(
                        "inbox_summary",
                        &request(&stranger, Args::InboxSummary, 1, T0),
                        T0,
                        "front-door",
                    )
                    .await;
                assert_eq!(r.code().as_deref(), Some("unknown_kid"));
            }
            // the minute stopped growing at the cap, plus the one row that takes the rest
            let rows = bus.counters.rows(T0.div_euclid(60)).await.unwrap();
            assert_eq!(rows, refusals::MAX_OPEN_ROWS + 1);
            // the flush loses no failure: those past the cap are counted with no name and no key id
            let later = (T0.div_euclid(60) + 1) * 60 + 1;
            assert!(
                bus.handle("inbox_summary", &request(&a, Args::InboxSummary, 9, later), later, "t")
                    .await
                    .ok
            );
            let e = entries(&bus).await;
            let summaries: Vec<&Entry> = e.iter().filter(|x| x.ev == Ev::DenySummary).collect();
            assert_eq!(summaries.iter().filter_map(|s| s.count).sum::<u64>(), sent);
            let unnamed: Vec<&&Entry> = summaries.iter().filter(|s| s.claimed.is_none()).collect();
            assert_eq!(unnamed.len(), 1);
            assert_eq!((unnamed[0].count, unnamed[0].claimed_kid()), (Some(past_the_cap), None));
            assert!(unnamed[0].capped(), "the overflow says its claims were dropped");
            assert_eq!(summaries.iter().filter(|s| s.capped()).count(), 1);
            assert_eq!(
                summaries.len(),
                refusals::MAX_KIDS + 2,
                "8 named, mallory's rest, the overflow"
            );
        });
    }

    #[test]
    fn fork_freezes_the_sender_and_nothing_else_does() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let txn = [4; 16];
            let m1 = ctl(&a, "bob", txn, 1, 1, None, b"one", 1, T0);
            assert!(
                bus.handle("send", &request(&a, Args::Send { message: m1 }, 10, T0), T0, "t")
                    .await
                    .ok
            );
            // a re-sign of the same content (new nonce/ts) is step_taken + resign, not a fork
            let same = ctl(&a, "bob", txn, 1, 1, None, b"one", 2, T0 + 1);
            let r = bus
                .handle(
                    "send",
                    &request(&a, Args::Send { message: same }, 11, T0 + 1),
                    T0 + 1,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("step_taken"));
            // a different statement for step 1 is a fork: security entry, frozen
            let other = ctl(&a, "bob", txn, 1, 1, None, b"ONE", 3, T0 + 2);
            let r = bus
                .handle(
                    "send",
                    &request(&a, Args::Send { message: other }, 12, T0 + 2),
                    T0 + 2,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("fork"));
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&a, Args::InboxSummary, 13, T0 + 3),
                    T0 + 3,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("identity_frozen"));
            assert_eq!(evs(&bus).await, ["send:ok", "deny:step_taken", "security:fork"]);
            let fork = &entries(&bus).await[2];
            assert_eq!(fork.actor, "alice");
            assert!(fork.ref_.is_some() && fork.msg.is_some());
            // Q3-04: the conflicting envelope the entry names is kept as evidence
            let id = fork.msg.unwrap();
            let kept = bus.blobs.get(&id).await.unwrap().expect("fork envelope kept");
            assert_eq!(plasma_core_proto::msg_id(&kept), id);
            // bob is unaffected
            assert!(
                bus.handle(
                    "inbox_summary",
                    &request(&b, Args::InboxSummary, 14, T0 + 3),
                    T0 + 3,
                    "t"
                )
                .await
                .ok
            );
        });
    }

    /// Q3-34 / RP9 (§7.4 step 6, §8.1): a later step from a sender who is not a party is
    /// `not_party`, even with a correct psh and seq, and writes nothing to the txn.
    #[test]
    fn a_later_step_from_a_non_party_is_not_party_and_writes_nothing() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let c = ident("carol", 3);
            let mut bus = bus(&[&a, &b, &c]).await;
            let txn = [6; 16];
            let m1 = ctl(&a, "bob", txn, 1, 1, None, b"one", 1, T0);
            let h1 = plasma_core_proto::msg_id(&m1.envelope);
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m1 }, 10, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            // carol chains a valid step 2 onto alice's step 1
            let m2 = ctl(&c, "bob", txn, 2, 1, Some(h1), b"two", 2, T0);
            let r = bus
                .handle("send", &request(&c, Args::Send { message: m2 }, 11, T0), T0, "t")
                .await;
            assert_eq!(r.code().as_deref(), Some("not_party"), "{r:?}");
            let head = bus.queue.txn_head(&txn).await.unwrap();
            assert_eq!(head.last_step, 1);
            assert_eq!(head.last_step_hash, Some(h1));
            assert!(!head.parties.iter().any(|p| p == "carol"), "{:?}", head.parties);
            // the refusal is a deny entry charged to carol
            let e = entries(&bus).await;
            let d = e.last().unwrap();
            assert_eq!(
                (d.ev, d.outcome.as_str(), d.actor.as_str()),
                (Ev::Deny, "not_party", "carol")
            );
        });
    }

    #[test]
    fn caller_mismatch_and_txn_state_membership() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let c = ident("carol", 3);
            let mut bus = bus(&[&a, &b, &c]).await;
            let txn = [5; 16];
            let m1 = ctl(&a, "bob", txn, 1, 1, None, b"one", 1, T0);
            // bob submits alice's envelope
            let r = bus
                .handle(
                    "send",
                    &request(&b, Args::Send { message: m1.clone() }, 10, T0),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("caller_mismatch"));
            assert!(
                bus.handle("send", &request(&a, Args::Send { message: m1 }, 11, T0), T0, "t")
                    .await
                    .ok
            );
            // carol is not a party; alice and bob are
            let r = bus
                .handle("txn_state", &request(&c, Args::TxnState { txn }, 12, T0), T0, "t")
                .await;
            assert_eq!(r.code().as_deref(), Some("not_party"));
            let r = bus
                .handle("txn_state", &request(&b, Args::TxnState { txn }, 13, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            let Value::Map(m) = &r.body else { panic!() };
            assert_eq!(m[0].1, int(1));
            assert_eq!(m[2].1, int(0), "bob's own last seq");
            assert_eq!(
                m[3].1,
                Value::Array(vec![Value::Text("alice".into()), Value::Text("bob".into())])
            );
            // the op in the path must match the signed op
            let r = bus
                .handle("ack", &request(&b, Args::TxnState { txn }, 14, T0), T0, "t")
                .await;
            assert_eq!(r.code().as_deref(), Some("bad_header"));
        });
    }

    /// Q2-03 at the call site: the admin set that verifies an entry is chosen by the entry's own
    /// `ts`, so `registry_write` must refuse a ts the bus clock does not back. After a rotation the
    /// superseded quorum's enrol, dated into its own era, is `stale_ts`; the current quorum's is
    /// accepted; and an `admins` rotation dated outside the window is `stale_ts` too.
    #[test]
    fn a_superseded_quorum_cannot_backdate_a_write_through_the_bus() {
        use plasma_core_proto::registry::Admin;
        fn signed(subject: &str, body: Body, prev: Option<[u8; 32]>, ts: i64, by: &[&Id]) -> Vec<u8> {
            let e = RegEntry {
                op: body.op(),
                subject: subject.into(),
                body,
                prev,
                ts,
                by: by.iter().map(|i| i.name.to_string()).collect(),
            };
            let keys: Vec<_> = by.iter().map(|i| (&i.sk, i.kid)).collect();
            sign_entry(&e, BUS, &keys).unwrap()
        }
        fn enrol_by(id: &Id, ts: i64, by: &[&Id]) -> Vec<u8> {
            let pop = make_pop(&id.sk, id.name, &id.kid, &kid_of(&id.kem_cose), ts, BUS).unwrap();
            let body = Body::Enrol {
                sig_key: id.sig_cose.clone(),
                kem_key: id.kem_cose.clone(),
                att: vec![0],
                pop,
            };
            signed(id.name, body, None, ts, by)
        }
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let mut bus = bus_with(&adm, &[&a]).await;
            // admin1's key is replaced: the new set is admin0 + admin1', t = 2
            let b1 = ident("admin1", 0xb2);
            let members = |k1: &Id| Body::Admins {
                roster: None,
                t: 2,
                members: vec![
                    Admin {
                        id: "admin0".into(),
                        sig_key: adm.a0.sig_cose.clone(),
                    },
                    Admin {
                        id: "admin1".into(),
                        sig_key: k1.sig_cose.clone(),
                    },
                ],
            };
            let boot = registry::entry_hash(&adm.bootstrap);
            // a rotation dated two minutes before the clock is outside the window
            let late = signed(
                registry::SUBJECT_ADMINS,
                members(&b1),
                Some(boot),
                T0 - 120,
                &[&adm.a0, &adm.a1],
            );
            let r = bus
                .handle("admin", &request(&a, Args::Admin { entry: late }, 1, T0), T0, "t")
                .await;
            assert_eq!(
                r.code().as_deref(),
                Some("stale_ts"),
                "admins chain, outside the window: {r:?}"
            );
            // and one dated 61 s ahead: a stolen quorum cannot date an entry into the future
            let ahead = signed(
                registry::SUBJECT_ADMINS,
                members(&b1),
                Some(boot),
                T0 + 61,
                &[&adm.a0, &adm.a1],
            );
            let r = bus
                .handle("admin", &request(&a, Args::Admin { entry: ahead }, 9, T0), T0, "t")
                .await;
            assert_eq!(
                r.code().as_deref(),
                Some("stale_ts"),
                "admins chain, ahead of the window: {r:?}"
            );
            let rot = signed(
                registry::SUBJECT_ADMINS,
                members(&b1),
                Some(boot),
                T0,
                &[&adm.a0, &adm.a1],
            );
            let r = bus
                .handle("admin", &request(&a, Args::Admin { entry: rot }, 2, T0), T0, "t")
                .await;
            assert!(r.ok, "the rotation at the bus clock: {r:?}");
            // the old quorum dates an enrol one second before the rotation: still inside the
            // window, and the bootstrap set would verify it
            let c = ident("carol", 3);
            let back = enrol_by(&c, T0 - 1, &[&adm.a0, &adm.a1]);
            let r = bus
                .handle(
                    "enrol",
                    &request(&a, Args::Enrol { entry: back }, 3, T0 + 5),
                    T0 + 5,
                    "t",
                )
                .await;
            assert_eq!(
                r.code().as_deref(),
                Some("stale_ts"),
                "the superseded quorum's enrol: {r:?}"
            );
            // the current quorum, at the bus clock
            let fresh = enrol_by(&c, T0 + 5, &[&adm.a0, &b1]);
            let r = bus
                .handle(
                    "enrol",
                    &request(&a, Args::Enrol { entry: fresh }, 4, T0 + 5),
                    T0 + 5,
                    "t",
                )
                .await;
            assert!(r.ok, "the current quorum's enrol: {r:?}");
        });
    }

    #[test]
    fn an_admins_rotation_cannot_pin_a_roster_at_write() {
        use plasma_core_proto::registry::Admin;
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let mut bus = bus_with(&adm, &[&a]).await;
            let boot = registry::entry_hash(&adm.bootstrap);
            let rot = |roster| {
                let body = Body::Admins {
                    roster,
                    t: 2,
                    members: vec![
                        Admin {
                            id: "admin0".into(),
                            sig_key: adm.a0.sig_cose.clone(),
                        },
                        Admin {
                            id: "admin1".into(),
                            sig_key: adm.a1.sig_cose.clone(),
                        },
                    ],
                };
                testkit::admin_entry(BUS, &adm, registry::SUBJECT_ADMINS, body, boot, T0)
            };
            // the bus verifies the admins chain with the candidate: a roster on n > 0 is refused
            let r = bus
                .handle(
                    "admin",
                    &request(
                        &a,
                        Args::Admin {
                            entry: rot(Some([7; 32])),
                        },
                        1,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("bad_header"), "{r:?}");
            // control: the same rotation without a roster is written
            let r = bus
                .handle("admin", &request(&a, Args::Admin { entry: rot(None) }, 2, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
        })
    }

    #[test]
    fn a_carry_is_refused_by_request_even_on_a_moved_bus() {
        block_on(async {
            let pin = [7; 32];
            let adm = testkit::admins_with_roster(BUS, T0 - 86_400, Some(pin));
            let a = ident("alice", 1);
            let c = ident("carol", 3);
            let mut bus = bus_with(&adm, &[&a]).await;
            let e = testkit::carry_entry(BUS, &adm, &c, pin, T0);
            // the entry itself is one the verifier would take: only the route refuses it
            let sets = registry::verify_admins_chain(
                std::slice::from_ref(&adm.bootstrap),
                &registry::entry_hash(&adm.bootstrap),
                BUS,
            )
            .unwrap();
            assert!(registry::verify_subject_chain("carol", std::slice::from_ref(&e), &sets, BUS).is_ok());
            for (n, op) in [(1, "admin"), (2, "enrol")] {
                let args = if op == "admin" {
                    Args::Admin { entry: e.clone() }
                } else {
                    Args::Enrol { entry: e.clone() }
                };
                let r = bus.handle(op, &request(&a, args, n, T0), T0, "t").await;
                assert_eq!(r.code().as_deref(), Some("bad_header"), "{op}: {r:?}");
                if op == "admin" {
                    // the direct route reaches the carry gate itself; the enrol route is
                    // refused earlier, by its own is_enrol check
                    let d = r.detail();
                    assert_eq!(
                        d.as_deref(),
                        Some("carry enters only through the bootstrap file"),
                        "{r:?}"
                    );
                }
            }
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&c, Args::InboxSummary, 3, T0 + 1),
                    T0 + 1,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("unknown_kid"), "carol was not carried in");
        })
    }

    #[test]
    fn enrol_and_admin_requests_change_the_registry() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let c = ident("carol", 3);
            let mut bus = bus_with(&adm, &[&a]).await;
            // carol cannot speak yet
            let r = bus
                .handle("inbox_summary", &request(&c, Args::InboxSummary, 1, T0), T0, "t")
                .await;
            assert_eq!(r.code().as_deref(), Some("unknown_kid"));
            // alice submits carol's enrol entry (two admin signatures, carol's pop)
            let e = enrol_entry(&adm, &c, T0);
            let r = bus
                .handle("enrol", &request(&a, Args::Enrol { entry: e.clone() }, 2, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&c, Args::InboxSummary, 3, T0 + 1),
                    T0 + 1,
                    "t",
                )
                .await;
            assert!(r.ok, "carol is active now: {r:?}");
            // a second enrol for carol is refused (enrol is only first)
            let r = bus
                .handle(
                    "enrol",
                    &request(&a, Args::Enrol { entry: e.clone() }, 4, T0 + 1),
                    T0 + 1,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("bad_header"), "{r:?}");
            // one admin signature: threshold, a security entry
            let d = ident("dave", 4);
            let one = {
                let pop = make_pop(&d.sk, "dave", &d.kid, &kid_of(&d.kem_cose), T0, BUS).unwrap();
                let e = RegEntry {
                    op: RegOp::Enrol,
                    subject: "dave".into(),
                    body: Body::Enrol {
                        sig_key: d.sig_cose.clone(),
                        kem_key: d.kem_cose.clone(),
                        att: vec![0],
                        pop,
                    },
                    prev: None,
                    ts: T0,
                    by: vec!["admin0".into()],
                };
                sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid)]).unwrap()
            };
            let req = request(&a, Args::Enrol { entry: one }, 5, T0 + 2);
            let r = bus.handle("enrol", &req, T0 + 2, "t").await;
            assert_eq!(r.code().as_deref(), Some("threshold"));
            // Q3-07: the security entry names the signed request, which is kept
            let sec = entries(&bus).await.last().cloned().unwrap();
            assert_eq!((sec.ev, sec.outcome.as_str()), (Ev::Security, "threshold"));
            let h = sec.ref_.expect("threshold names its request");
            assert_eq!(h, plasma_core_crypto::hash::sha256(&req));
            assert_eq!(bus.blobs.get(&h).await.unwrap().as_deref(), Some(req.as_slice()));
            // carol rotates her signing key (subject + two admins); the old kid is retired at ts
            let c2 = ident("carol", 33);
            let head = registry::entry_hash(&e);
            let pop = make_pop(&c2.sk, "carol", &c2.kid, &kid_of(&c.kem_cose), T0 + 10, BUS).unwrap();
            let rot = RegEntry {
                op: RegOp::RotateSig,
                subject: "carol".into(),
                body: Body::RotateSig {
                    new_key: c2.sig_cose.clone(),
                    pop,
                },
                prev: Some(head),
                ts: T0 + 10,
                by: vec!["carol".into(), "admin0".into(), "admin1".into()],
            };
            let rot_bytes = sign_entry(
                &rot,
                BUS,
                &[(&c.sk, c.kid), (&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)],
            )
            .unwrap();
            let r = bus
                .handle(
                    "admin",
                    &request(
                        &c,
                        Args::Admin {
                            entry: rot_bytes.clone(),
                        },
                        6,
                        T0 + 10,
                    ),
                    T0 + 10,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            // the old key: a request at ts after the rotation is key_retired; the new key works
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&c, Args::InboxSummary, 7, T0 + 11),
                    T0 + 11,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("key_retired"));
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&c2, Args::InboxSummary, 8, T0 + 11),
                    T0 + 11,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            // registry_get returns the two signed entries in order
            let r = bus
                .handle(
                    "registry_get",
                    &request(
                        &a,
                        Args::RegistryGet {
                            subject: "carol".into(),
                        },
                        9,
                        T0 + 12,
                    ),
                    T0 + 12,
                    "t",
                )
                .await;
            let Value::Map(m) = &r.body else { panic!() };
            let Value::Array(es) = &m[0].1 else { panic!() };
            assert_eq!(es.len(), 2);
            assert_eq!(es[0].as_bytes().unwrap(), &e);
            assert_eq!(es[1].as_bytes().unwrap(), &rot_bytes);
            let trail = evs(&bus).await;
            assert!(
                trail.contains(&"registry:ok".to_string()) && trail.contains(&"security:threshold".to_string()),
                "{trail:?}"
            );
        });
    }

    #[test]
    fn a_nack_backoff_doubles_to_an_hour_and_never_overflows() {
        // Q3-28
        assert_eq!(nack_backoff(0), 60);
        assert_eq!(nack_backoff(1), 60);
        assert_eq!(nack_backoff(2), 120);
        assert_eq!(nack_backoff(6), 1920);
        for d in [7, 57, 58, 63, 64, u64::MAX] {
            assert_eq!(nack_backoff(d), 3600, "delivery {d}");
        }
    }

    #[test]
    fn a_corrupted_registry_log_is_registry_tamper() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let mut bus = bus_with(&adm, &[&a]).await;
            assert!(
                bus.handle("inbox_summary", &request(&a, Args::InboxSummary, 1, T0), T0, "t")
                    .await
                    .ok
            );
            // flip a byte inside alice's enrol entry as stored
            let (h, mut stored) = bus.registry.entries("alice").await.unwrap().remove(0);
            let n = stored.len();
            stored[n - 1] ^= 1;
            bus.registry = {
                let mut reg = MemRegistry::default();
                reg.append_entry(
                    registry::SUBJECT_ADMINS,
                    registry::entry_hash(&adm.bootstrap),
                    adm.bootstrap.clone(),
                    None,
                )
                .await
                .unwrap();
                reg.append_entry("alice", h, stored, None).await.unwrap();
                reg
            };
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&a, Args::InboxSummary, 2, T0 + 1),
                    T0 + 1,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("registry_tamper"));
            let last = entries(&bus).await.pop().unwrap();
            assert_eq!(
                (last.ev, last.outcome.as_str(), last.actor.as_str()),
                (Ev::Security, "registry_tamper", UNAUTHENTICATED)
            );
            // Q3-14: every request is refused, but the ledger takes one entry per subject per
            // latch period, not one per request
            let tampers = |es: &[Entry]| es.iter().filter(|e| e.outcome == "registry_tamper").count();
            let before = tampers(&entries(&bus).await);
            for (i, t) in [(3u8, T0 + 2), (4, T0 + 3)] {
                let r = bus
                    .handle("inbox_summary", &request(&a, Args::InboxSummary, i, t), t, "t")
                    .await;
                assert_eq!(r.code().as_deref(), Some("registry_tamper"));
            }
            assert_eq!(tampers(&entries(&bus).await), before, "latched within the period");
            let later = T0 + TAMPER_LATCH_S + 1;
            let r = bus
                .handle("inbox_summary", &request(&a, Args::InboxSummary, 5, later), later, "t")
                .await;
            assert_eq!(r.code().as_deref(), Some("registry_tamper"));
            assert_eq!(
                tampers(&entries(&bus).await),
                before + 1,
                "the next period writes again"
            );
        });
    }

    /// Hook contract §4, name-clash invariant: a sender's counter key never equals the key of
    /// any other source, for any name, and an id that could spell another key's prefix is
    /// not an id (so the registry refuses it at enrolment).
    #[test]
    fn a_sender_key_never_equals_another_sources_key() {
        use crate::refusals::{Name, Source};
        for id in ["alice", "bob.2", "a-b_c", "0", "x".repeat(63).as_str()] {
            assert!(plasma_core_proto::id::valid_id(id));
            let mine = sender_key(id);
            assert_eq!(mine, format!("id:{id}"));
            assert!(Source::parse(&mine).is_none(), "{mine} reads as a failure source");
            for kid in [None, Some([0xab; 16])] {
                for name in [
                    Name::Claimed(id.into()),
                    Name::Transport(id.into()),
                    Name::Capped(id.into()),
                    Name::Uncounted(id.into()),
                ] {
                    assert_ne!(Source { name, kid }.key(), mine);
                }
            }
        }
        for spelled in ["id:alice", "claimed:alice", "transport:t", "kid:ab;x", "Alice", ""] {
            assert!(!plasma_core_proto::id::valid_id(spelled), "{spelled:?}");
        }
    }

    #[test]
    fn a_subject_label_always_fits_one_label() {
        let fits = |l: &str| l.len() <= ledger::MAX_LABEL && l.starts_with("subject-");
        assert_eq!(subject_label("alice"), "subject-alice");
        assert_eq!(subject_label("a.#"), "subject-a.#");
        let long = "x".repeat(40);
        assert_eq!(subject_label(&long), format!("subject-{}", &long[..24]));
        for odd in [
            "\u{e9}".repeat(24),
            "\u{1f600}".repeat(24),
            String::new(),
            "a b".into(),
            "a~b".into(),
        ] {
            let l = subject_label(&odd);
            assert!(fits(&l) && l.starts_with("subject-~") && l.is_ascii(), "{odd:?} -> {l}");
        }
        assert_ne!(subject_label("\u{e9}"), subject_label("\u{e8}"));
    }

    /// A ledger whose appends fail while `down`; everything else is the in-memory ledger.
    #[derive(Default)]
    struct DownLedger {
        inner: plasma_core_store::mem::MemLedger,
        down: bool,
        /// entry 0 reads as absent (a lost or pruned first entry)
        hide0: bool,
        /// Q3-26: each set_checkpoint first lets a racing writer store the next of these
        races: Vec<Vec<u8>>,
    }

    impl LedgerStore for DownLedger {
        async fn head(&self) -> Result<Option<(u64, plasma_core_store::Hash)>, StoreError> {
            self.inner.head().await
        }
        async fn append(
            &mut self,
            expected_head: Option<plasma_core_store::Hash>,
            entry_hash: plasma_core_store::Hash,
            entry_bytes: Vec<u8>,
        ) -> Result<u64, StoreError> {
            if self.down {
                return Err(StoreError::Unavailable("ledger down (test)".into()));
            }
            self.inner.append(expected_head, entry_hash, entry_bytes).await
        }
        async fn append_pair(
            &mut self,
            expected_head: Option<plasma_core_store::Hash>,
            first: (plasma_core_store::Hash, Vec<u8>),
            second: (plasma_core_store::Hash, Vec<u8>),
        ) -> Result<u64, StoreError> {
            if self.down {
                return Err(StoreError::Unavailable("ledger down (test)".into()));
            }
            self.inner.append_pair(expected_head, first, second).await
        }
        async fn append_advancing(
            &mut self,
            expected_head: Option<plasma_core_store::Hash>,
            entry: (plasma_core_store::Hash, Vec<u8>),
            slot: &str,
            epoch: u64,
        ) -> Result<u64, StoreError> {
            if self.down {
                return Err(StoreError::Unavailable("ledger down (test)".into()));
            }
            self.inner.append_advancing(expected_head, entry, slot, epoch).await
        }
        async fn get(&self, index: u64) -> Result<Option<(plasma_core_store::Hash, Vec<u8>)>, StoreError> {
            if self.hide0 && index == 0 {
                return Ok(None);
            }
            self.inner.get(index).await
        }
        async fn range_page(
            &self,
            from: u64,
            to: u64,
        ) -> Result<Vec<(u64, plasma_core_store::Hash, Vec<u8>)>, StoreError> {
            self.inner.range_page(from, to).await
        }
        async fn checkpoint(&self) -> Result<Option<Vec<u8>>, StoreError> {
            self.inner.checkpoint().await
        }
        async fn active_fence(&self) -> Result<Option<(String, u64)>, StoreError> {
            self.inner.active_fence().await
        }
        async fn fence_flipback_at(&self) -> Result<Option<i64>, StoreError> {
            self.inner.fence_flipback_at().await
        }
        async fn set_checkpoint(&mut self, expected_prev: Option<Vec<u8>>, note: Vec<u8>) -> Result<(), StoreError> {
            if !self.races.is_empty() {
                let racer = self.races.remove(0);
                let cur = self.inner.checkpoint().await?;
                self.inner.set_checkpoint(cur, racer).await?;
            }
            self.inner.set_checkpoint(expected_prev, note).await
        }
    }

    /// Q3-26 (A-148): checkpoint_put's CAS loses to a racing writer. The bus re-reads,
    /// re-checks staleness, retries once, and surfaces a second conflict.
    #[test]
    fn a_checkpoint_cas_conflict_is_retried_once_then_surfaced() {
        block_on(async {
            let adm = admins();
            let alice = ident("alice", 1);
            let auditor = ident("auditor", 7);
            let ck = SigningKey::from_bytes(&[0xc1; 32]);
            let ck_known = Known {
                name: "ck".into(),
                pubkey: ck.verifying_key().to_bytes(),
                sig_type: checkpoint::SIG_TYPE_ED25519,
            };
            let mut outcomes = vec![];
            for races in [1usize, 2] {
                let mut reg = MemRegistry::default();
                reg.append_entry(
                    registry::SUBJECT_ADMINS,
                    registry::entry_hash(&adm.bootstrap),
                    adm.bootstrap.clone(),
                    None,
                )
                .await
                .unwrap();
                for who in [&alice, &auditor] {
                    let e = testkit::enrol_entry(BUS, &adm, who, T0 - 3600);
                    reg.append_entry(who.name, registry::entry_hash(&e), e, None)
                        .await
                        .unwrap();
                }
                let mut bus = Bus::new(
                    Config::new(BUS, registry::entry_hash(&adm.bootstrap)),
                    SigningKey::from_bytes(&[0xee; 32]),
                    (
                        plasma_core_store::mem::MemQueue::with_epoch(T0 - 3600),
                        plasma_core_store::mem::MemBlob::default(),
                        plasma_core_store::mem::MemPayload::default(),
                        DownLedger::default(),
                        MemCounter::default(),
                        reg,
                    ),
                );
                bus.cfg.auditors = vec!["auditor".into()];
                bus.cfg.checkpoint_key = Some(ck_known.clone());
                // a denial gives the ledger its first entry
                let r = bus
                    .handle(
                        "ledger_get",
                        &request(&alice, Args::LedgerGet { from: 0, to: 10 }, 1, T0),
                        T0,
                        "t",
                    )
                    .await;
                assert_eq!(err_code(&r).as_deref(), Some("acl_denied"));
                let r = bus
                    .handle(
                        "ledger_get",
                        &request(&auditor, Args::LedgerGet { from: 0, to: 256 }, 2, T0),
                        T0,
                        "t",
                    )
                    .await;
                assert!(r.ok, "{r:?}");
                let Value::Map(m) = &r.body else { panic!() };
                let Value::Array(ents) = &m[0].1 else { panic!() };
                let leaves: Vec<&[u8]> = ents.iter().map(|v| v.as_bytes().unwrap().as_slice()).collect();
                let cp = Checkpoint {
                    origin: Checkpoint::origin_for(BUS),
                    size: ents.len() as u64,
                    root: plasma_core_crypto::hash::merkle_root(&leaves),
                    extensions: vec![format!("ts {T0}")],
                };
                let note = checkpoint::sign(&cp.text(), "ck", &ck).unwrap();
                bus.ledger.races = [b"racer-1".to_vec(), b"racer-2".to_vec()][..races].to_vec();
                let r = bus
                    .handle(
                        "checkpoint_put",
                        &request(&auditor, Args::CheckpointPut { note: note.clone() }, 3, T0),
                        T0,
                        "t",
                    )
                    .await;
                let stored = bus.ledger.inner.checkpoint().await.unwrap();
                outcomes.push((err_code(&r), stored == Some(note.as_bytes().to_vec())));
            }
            assert_eq!(outcomes[0], (None, true), "one conflict: re-read, retry, stored");
            assert_eq!(
                outcomes[1],
                (Some("store_unavailable".to_string()), false),
                "a second conflict is surfaced, not retried again"
            );
        });
    }

    /// A-167: a switch op whose ledger entry cannot be written fails the call.
    #[test]
    fn a_switch_op_that_cannot_be_ledgered_fails() {
        block_on(async {
            let adm = admins();
            let s = ident("switch", 3);
            let mut reg = MemRegistry::default();
            reg.append_entry(
                registry::SUBJECT_ADMINS,
                registry::entry_hash(&adm.bootstrap),
                adm.bootstrap.clone(),
                None,
            )
            .await
            .unwrap();
            let e = testkit::enrol_entry(BUS, &adm, &s, T0 - 3600);
            reg.append_entry(s.name, registry::entry_hash(&e), e, None)
                .await
                .unwrap();
            let mut bus = Bus::new(
                Config::new(BUS, registry::entry_hash(&adm.bootstrap)),
                SigningKey::from_bytes(&[0xee; 32]),
                (
                    plasma_core_store::mem::MemQueue::with_epoch(T0 - 3600),
                    plasma_core_store::mem::MemBlob::default(),
                    plasma_core_store::mem::MemPayload::default(),
                    DownLedger::default(),
                    MemCounter::default(),
                    reg,
                ),
            );
            bus.cfg.slot = Some(Slot::Blue);
            bus.cfg.switchers = vec!["switch".into()];
            bus.ledger.down = true;
            let q = quiesce_args("blue", 1, T0 + 20);
            let r = bus.handle("quiesce", &request(&s, q, 1, T0), T0, "t").await;
            assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
            let release = Args::Unquiesce {
                slot: "blue".into(),
                session: [1; 16],
            };
            let r = bus
                .handle("unquiesce", &request(&s, release, 2, T0 + 1), T0 + 1, "t")
                .await;
            assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
        });
    }

    /// F-166 (security MED): a tamper refusal is the same whether or not the ledger took its
    /// security entry, so a caller never learns that the tamper went unrecorded.
    #[test]
    fn a_tamper_refusal_is_the_same_whether_or_not_its_security_entry_was_written() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let mut refusals = vec![];
            for down in [false, true] {
                let mut reg = MemRegistry::default();
                reg.append_entry(
                    registry::SUBJECT_ADMINS,
                    registry::entry_hash(&adm.bootstrap),
                    adm.bootstrap.clone(),
                    None,
                )
                .await
                .unwrap();
                let e = testkit::enrol_entry(BUS, &adm, &a, T0 - 3600);
                reg.append_entry(a.name, registry::entry_hash(&e), e, None)
                    .await
                    .unwrap();
                let mut bus = Bus::new(
                    Config::new(BUS, registry::entry_hash(&adm.bootstrap)),
                    SigningKey::from_bytes(&[0xee; 32]),
                    (
                        plasma_core_store::mem::MemQueue::with_epoch(T0 - 3600),
                        plasma_core_store::mem::MemBlob::default(),
                        plasma_core_store::mem::MemPayload::default(),
                        DownLedger::default(),
                        MemCounter::default(),
                        reg,
                    ),
                );
                assert!(
                    bus.handle("inbox_summary", &request(&a, Args::InboxSummary, 1, T0), T0, "t")
                        .await
                        .ok
                );
                let (h, stored) = bus.registry.entries("alice").await.unwrap().remove(0);
                bus.registry
                    .append_entry(&"\u{e9}".repeat(24), h, stored, None)
                    .await
                    .unwrap();
                bus.ledger.down = down;
                let r = bus
                    .handle(
                        "inbox_summary",
                        &request(&a, Args::InboxSummary, 2, T0 + 1),
                        T0 + 1,
                        "t",
                    )
                    .await;
                assert_eq!(r.code().as_deref(), Some("registry_tamper"), "{r:?}");
                assert!(!format!("{r:?}").contains("security entry"), "{r:?}");
                refusals.push(r);
            }
            assert_eq!(refusals[0], refusals[1]);
        });
    }

    /// F-166: a store key no grammar allows (24 two-byte characters) still writes its one
    /// security entry; the old character cut made a 56-byte label the ledger refused, unheard.
    #[test]
    fn a_tampered_non_ascii_subject_writes_one_security_entry() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let mut bus = bus_with(&adm, &[&a]).await;
            assert!(
                bus.handle("inbox_summary", &request(&a, Args::InboxSummary, 1, T0), T0, "t")
                    .await
                    .ok
            );
            let before = entries(&bus).await.len();
            let (h, stored) = bus.registry.entries("alice").await.unwrap().remove(0);
            let odd = "\u{e9}".repeat(24);
            bus.registry.append_entry(&odd, h, stored, None).await.unwrap();
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&a, Args::InboxSummary, 2, T0 + 1),
                    T0 + 1,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("registry_tamper"));
            let after = entries(&bus).await;
            let security: Vec<_> = after[before..].iter().filter(|e| e.ev == Ev::Security).collect();
            assert_eq!(security.len(), 1, "{after:?}");
            assert_eq!(security[0].outcome, "registry_tamper");
            assert_eq!(security[0].labels, vec![subject_label(&odd)]);
        });
    }

    /// Q2-07: this bus has no attestation plugin, so a request carrying `att` is refused
    /// (`att_invalid`) and denied in the ledger, never accepted as if the token were checked.
    #[test]
    fn a_request_with_an_attestation_token_is_refused_while_none_is_verified() {
        block_on(async {
            let a = ident("alice", 1);
            let mut b = bus(&[&a]).await;
            let req = testkit::request_att(BUS, &a, Args::InboxSummary, 1, T0, Some(vec![1; 32]));
            let r = b.handle("inbox_summary", &req, T0, "t").await;
            assert_eq!(err_code(&r).as_deref(), Some("att_invalid"));
            let e = entries(&b).await;
            let last = e.last().expect("a ledger entry for the refusal");
            assert_eq!(
                (last.ev, last.actor.as_str(), last.outcome.as_str()),
                (Ev::Deny, "alice", "att_invalid")
            );
            let req = testkit::request_att(BUS, &a, Args::InboxSummary, 2, T0, None);
            let r = b.handle("inbox_summary", &req, T0, "t").await;
            assert!(r.ok, "control: no att: {r:?}");
        });
    }

    /// Q2-06: a request accepted at the early edge of the window (ts = now + 60) is still inside
    /// the window 120 s later (ts = now - 60, inclusive), so its nonce must still be held then.
    /// A configured TTL below the floor is raised to it.
    #[test]
    fn a_nonce_is_held_for_the_whole_inclusive_window() {
        block_on(async {
            let a = ident("alice", 1);
            for ttl in [validate::NONCE_TTL_MIN_S, 60] {
                let mut b = bus(&[&a]).await;
                b.cfg.nonce_ttl_s = ttl;
                let req = request(&a, Args::InboxSummary, 1, T0 + 60);
                let r = b.handle("inbox_summary", &req, T0, "t").await;
                assert!(r.ok, "ttl {ttl}: accepted at the early edge: {r:?}");
                let r = b.handle("inbox_summary", &req, T0 + 120, "t").await;
                assert_eq!(
                    err_code(&r).as_deref(),
                    Some("nonce_reused"),
                    "ttl {ttl}: replay at the late edge"
                );
                // one second later the window itself refuses it
                let r = b.handle("inbox_summary", &req, T0 + 121, "t").await;
                assert_eq!(err_code(&r).as_deref(), Some("stale_ts"), "ttl {ttl}");
            }
        });
    }

    /// Q2-05 core half: at an equal size a note that verifies as many keys as the stored one,
    /// but not the same ones, cannot replace it; a note that keeps them all and adds one can.
    #[test]
    fn an_equal_size_checkpoint_cannot_trade_one_witness_for_another() {
        block_on(async {
            let alice = ident("alice", 1);
            let auditor = ident("auditor", 7);
            let mut b = bus(&[&alice, &auditor]).await;
            let ck = SigningKey::from_bytes(&[0xc1; 32]);
            let (w1, w2) = (SigningKey::from_bytes(&[0xc2; 32]), SigningKey::from_bytes(&[0xc3; 32]));
            let known = |name: &str, k: &SigningKey, sig_type| Known {
                name: name.into(),
                pubkey: k.verifying_key().to_bytes(),
                sig_type,
            };
            b.cfg.auditors = vec!["auditor".into()];
            b.cfg.checkpoint_key = Some(known("ck", &ck, checkpoint::SIG_TYPE_ED25519));
            b.cfg.witness_keys = vec![
                known("w1", &w1, checkpoint::SIG_TYPE_COSIGNATURE_V1),
                known("w2", &w2, checkpoint::SIG_TYPE_COSIGNATURE_V1),
            ];
            // one ledger entry to cover: alice's denied ledger_get
            let r = b
                .handle(
                    "ledger_get",
                    &request(&alice, Args::LedgerGet { from: 0, to: 10 }, 1, T0),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(err_code(&r).as_deref(), Some("acl_denied"));
            let r = b
                .handle(
                    "ledger_get",
                    &request(&auditor, Args::LedgerGet { from: 0, to: 256 }, 1, T0),
                    T0,
                    "t",
                )
                .await;
            let Value::Map(m) = &r.body else { panic!("{r:?}") };
            let Value::Array(ents) = &m[0].1 else { panic!() };
            let leaves: Vec<&[u8]> = ents.iter().map(|v| v.as_bytes().unwrap().as_slice()).collect();
            let cp = Checkpoint {
                origin: Checkpoint::origin_for(BUS),
                size: ents.len() as u64,
                root: plasma_core_crypto::hash::merkle_root(&leaves),
                extensions: vec![format!("ts {T0}")],
            };
            let note = checkpoint::sign(&cp.text(), "ck", &ck).unwrap();
            let by_w1 = checkpoint::cosign(&note, "w1", &w1, T0 as u64).unwrap();
            let by_w2 = checkpoint::cosign(&note, "w2", &w2, T0 as u64).unwrap();
            let by_both = checkpoint::cosign(&by_w1, "w2", &w2, T0 as u64).unwrap();
            let mut put = async |note: &String, nonce: u8| {
                let r = b
                    .handle(
                        "checkpoint_put",
                        &request(&auditor, Args::CheckpointPut { note: note.clone() }, nonce, T0),
                        T0,
                        "t",
                    )
                    .await;
                err_code(&r).or(r.ok.then(|| "ok".to_string()))
            };
            assert_eq!(put(&by_w1, 2).await.as_deref(), Some("ok"));
            // ck + w2 has the same count as the stored ck + w1, but drops w1
            assert_eq!(put(&by_w2, 3).await.as_deref(), Some("checkpoint_stale"));
            // ck + w1 + w2 keeps w1 and adds w2
            assert_eq!(put(&by_both, 4).await.as_deref(), Some("ok"));
            // and now neither single-witness note can replace it
            assert_eq!(put(&by_w1, 5).await.as_deref(), Some("checkpoint_stale"));
            assert_eq!(put(&by_w2, 6).await.as_deref(), Some("checkpoint_stale"));
        });
    }

    /// A2.1 at the bus level: the same happy path on the SQLite backend (one database, BEGIN
    /// IMMEDIATE transactions), with the same ledger trail.
    fn err_code(r: &Response) -> Option<String> {
        if r.ok {
            return None;
        }
        let Value::Map(m) = &r.body else { return None };
        m[0].1.as_text().map(str::to_string)
    }

    /// A7/A8 (security, F-009 NIT): `audit-reader` and `shared` are never auditors. The load
    /// check names the first one, and `is_auditor` refuses them even past a skipped check.
    #[test]
    fn a_reserved_name_is_never_an_auditor() {
        block_on(async {
            let auditor = ident("auditor", 7);
            let mut b = bus(&[&auditor]).await;
            b.cfg.auditors = vec!["auditor".into()];
            assert_eq!(b.cfg.reserved_auditor(), None);
            assert!(b.is_auditor("auditor"));
            for name in [registry::AUDIT_READER, registry::RESERVED_SHARED] {
                b.cfg.auditors = vec!["auditor".into(), name.into()];
                assert_eq!(b.cfg.reserved_auditor(), Some(name));
                assert!(!b.is_auditor(name), "{name}");
                assert!(b.is_auditor("auditor"), "the others still are");
            }
            // only the exact name is reserved
            b.cfg.auditors = vec!["audit-reader-2".into(), "Shared".into()];
            assert_eq!(b.cfg.reserved_auditor(), None);
        });
    }

    /// F-009: a rule or group chain says who may call what, so it is an auditor's read; a table
    /// and the switch are every enrolled identity's.
    #[test]
    fn rule_and_group_records_are_read_by_an_auditor_only() {
        block_on(async {
            let alice = ident("alice", 1);
            let auditor = ident("auditor", 7);
            let mut b = bus(&[&alice, &auditor]).await;
            b.cfg.auditors = vec!["auditor".into()];
            let mut nonce = 0u8;
            let mut get = async |b: &mut TestBus, who: &Id, subject: &str| {
                nonce += 1;
                b.handle(
                    "registry_get",
                    &request(
                        who,
                        Args::RegistryGet {
                            subject: subject.into(),
                        },
                        nonce,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await
            };
            for subject in ["rule:agents-memory", "group:agents"] {
                let r = get(&mut b, &alice, subject).await;
                assert_eq!(err_code(&r).as_deref(), Some("acl_denied"), "{subject}");
                assert!(get(&mut b, &auditor, subject).await.ok, "{subject}");
            }
            // each refusal is ledgered as alice's deny
            for subject in ["rule:agents-memory", "group:agents"] {
                let r = get(&mut b, &alice, subject).await;
                assert_eq!(err_code(&r).as_deref(), Some("acl_denied"), "{subject}");
                let last = entries(&b).await.pop().unwrap();
                assert_eq!(
                    (last.ev, last.outcome.as_str(), last.actor.as_str()),
                    (Ev::Deny, "acl_denied", "alice"),
                    "{subject}"
                );
            }
            for subject in ["svc:memory", "svc-switch", "alice", "admins"] {
                assert!(get(&mut b, &alice, subject).await.ok, "{subject}");
            }
            // a space record names who holds what, so it is an auditor's read too
            let r = get(&mut b, &alice, "space:qa").await;
            assert_eq!(err_code(&r).as_deref(), Some("acl_denied"));
        })
    }

    /// security LOW1: the prefix decides, not whether the rest parses as a name. Such a subject
    /// never reaches the bus today (decoding refuses it), so the gate is pinned on its own.
    #[test]
    fn a_rights_subject_is_judged_by_its_prefix_alone() {
        let space = format!("{}x", plasma_core_proto::space_record::SPACE_SUBJECT_PREFIX);
        for s in [
            "rule:agents-memory",
            "group:agents",
            "rule:BAD!",
            "group:",
            "rule:",
            space.as_str(),
        ] {
            assert!(rights_subject(s), "{s}");
        }
        for s in [
            "svc:memory",
            "svc-switch",
            "alice",
            "admins",
            "rules",
            "groupies",
            "a.rule:x",
        ] {
            assert!(!rights_subject(s), "{s}");
        }
        for s in ["rule:BAD!", "group:"] {
            assert!(
                plasma_core_proto::svc::Kind::of(s).is_none(),
                "{s}: the case a parse gate would miss"
            );
        }
    }

    /// The store answers a request with a bounded number of rows, and the ledger only grows. A
    /// checkpoint over a ledger one entry past that bound is still recomputed and stored, and a
    /// proof is still answered from it: neither may ask the store for the whole ledger at once.
    #[test]
    fn a_ledger_longer_than_one_store_answer_still_takes_checkpoints_and_gives_proofs() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let auditor = ident("auditor", 7);
            let mut bus = bus(&[&a, &b, &auditor]).await;
            let ck = SigningKey::from_bytes(&[0xc1; 32]);
            let wk = SigningKey::from_bytes(&[0xc2; 32]);
            bus.cfg.auditors = vec!["auditor".into()];
            bus.cfg.checkpoint_key = Some(Known {
                name: "ck".into(),
                pubkey: ck.verifying_key().to_bytes(),
                sig_type: checkpoint::SIG_TYPE_ED25519,
            });
            bus.cfg.witness_keys = vec![Known {
                name: "w1".into(),
                pubkey: wk.verifying_key().to_bytes(),
                sig_type: checkpoint::SIG_TYPE_COSIGNATURE_V1,
            }];
            // filler up to the bound: the tree hashes an entry's bytes and does not read them
            let max = plasma_core_store::LEDGER_PAGE;
            let mut head = None;
            for i in 0..max {
                let mut h = [0x5a; 32];
                h[..8].copy_from_slice(&i.to_be_bytes());
                bus.ledger.append(head, h, i.to_be_bytes().to_vec()).await.unwrap();
                head = Some(h);
            }
            // the entry past the bound is a real one: alice's send to bob
            let m = ctl(&a, "bob", [9u8; 16], 1, 1, None, b"hello bob", 2, T0);
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m }, 3, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            let leaves = entries_bytes(&bus).await;
            assert_eq!(leaves.len() as u64, max + 1);
            bus.ledger.limit_rows(max);
            assert!(
                bus.ledger.range_page(0, max + 1).await.is_err(),
                "the limit is not in force, so this test shows nothing"
            );
            let refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
            let cp = Checkpoint {
                origin: Checkpoint::origin_for(BUS),
                size: max + 1,
                root: plasma_core_crypto::hash::merkle_root(&refs),
                extensions: vec![],
            };
            let note = checkpoint::sign(&cp.text(), "ck", &ck).unwrap();
            let note = checkpoint::cosign(&note, "w1", &wk, T0 as u64).unwrap();
            let r = bus
                .handle(
                    "checkpoint_put",
                    &request(&auditor, Args::CheckpointPut { note: note.clone() }, 4, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(r.ok, "the checkpoint was refused: {r:?}");
            assert_eq!(bus.ledger.checkpoint().await.unwrap(), Some(note.into_bytes()));
            // bob's pickup reads every leaf of the witnessed tree for the proof it carries
            let r = bus.handle("pickup", &pickup_req(&b, 4, 5, T0), T0, "t").await;
            assert!(r.ok, "{r:?}");
            let Value::Map(f) = &r.body else { panic!("{r:?}") };
            let Value::Array(items) = &f[0].1 else { panic!("{r:?}") };
            assert_eq!(items.len(), 1);
            let Value::Map(item) = &items[0] else { panic!() };
            let proof = item.iter().find(|(k, _)| *k == int(6)).map(|(_, v)| v);
            assert!(matches!(proof, Some(Value::Map(_))), "no proof: {item:?}");
        });
    }

    /// §10.3: auditors only; the note must be the pinned key's; the bus recomputes the root;
    /// sizes never go down; a witnessed copy replaces an unwitnessed one and not the reverse.
    #[test]
    fn checkpoints_are_verified_recomputed_and_monotonic() {
        block_on(async {
            let alice = ident("alice", 1);
            let auditor = ident("auditor", 7);
            let mut b = bus(&[&alice, &auditor]).await;
            let ck = SigningKey::from_bytes(&[0xc1; 32]);
            let wk = SigningKey::from_bytes(&[0xc2; 32]);
            let ck_known = Known {
                name: "ck".into(),
                pubkey: ck.verifying_key().to_bytes(),
                sig_type: checkpoint::SIG_TYPE_ED25519,
            };
            let w_known = Known {
                name: "w1".into(),
                pubkey: wk.verifying_key().to_bytes(),
                sig_type: checkpoint::SIG_TYPE_COSIGNATURE_V1,
            };
            // the deployment pins keys as verifier strings; both directions agree
            assert_eq!(
                checkpoint::parse_verifier_key(&checkpoint::verifier_key(&w_known)).unwrap(),
                w_known
            );
            assert_eq!(
                checkpoint::parse_verifier_key(&checkpoint::go_verifier_key("ck", &ck_known.pubkey)).unwrap(),
                ck_known
            );
            b.cfg.auditors = vec!["auditor".into()];
            b.cfg.checkpoint_key = Some(ck_known);
            b.cfg.witness_keys = vec![w_known];

            // not an auditor: denied, and the denial is the first ledger entry
            let r = b
                .handle(
                    "ledger_get",
                    &request(&alice, Args::LedgerGet { from: 0, to: 10 }, 1, T0),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(err_code(&r).as_deref(), Some("acl_denied"));
            let r = b
                .handle(
                    "ledger_get",
                    &request(&auditor, Args::LedgerGet { from: 0, to: 256 }, 2, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            let Value::Map(m) = &r.body else { panic!() };
            let Value::Array(ents) = &m[0].1 else { panic!() };
            let size = ents.len() as u64;
            assert_eq!(size, 1);
            assert_eq!(m[1].1, int(1));
            assert_eq!(m[3].1, Value::Null, "no checkpoint yet");
            // the signer's view of the tree
            let leaves: Vec<&[u8]> = ents.iter().map(|v| v.as_bytes().unwrap().as_slice()).collect();
            let cp = Checkpoint {
                origin: Checkpoint::origin_for(BUS),
                size,
                root: plasma_core_crypto::hash::merkle_root(&leaves),
                extensions: vec![format!("ts {T0}")],
            };
            let note = checkpoint::sign(&cp.text(), "ck", &ck).unwrap();
            // signed by another key under the checkpoint key's name: an unknown signer, so nothing verifies
            let r = b
                .handle(
                    "checkpoint_put",
                    &request(
                        &auditor,
                        Args::CheckpointPut {
                            note: checkpoint::sign(&cp.text(), "ck", &wk).unwrap(),
                        },
                        3,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(err_code(&r).as_deref(), Some("bad_checkpoint"));
            // another bus's ledger
            let mut other = cp.clone();
            other.origin = Checkpoint::origin_for("otherbus");
            let r = b
                .handle(
                    "checkpoint_put",
                    &request(
                        &auditor,
                        Args::CheckpointPut {
                            note: checkpoint::sign(&other.text(), "ck", &ck).unwrap(),
                        },
                        4,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(err_code(&r).as_deref(), Some("bad_checkpoint"));
            // a root the bus does not hold: a security event
            let mut wrong = cp.clone();
            wrong.root[0] ^= 1;
            let r = b
                .handle(
                    "checkpoint_put",
                    &request(
                        &auditor,
                        Args::CheckpointPut {
                            note: checkpoint::sign(&wrong.text(), "ck", &ck).unwrap(),
                        },
                        5,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(err_code(&r).as_deref(), Some("checkpoint_mismatch"));
            // the real note, unwitnessed
            let r = b
                .handle(
                    "checkpoint_put",
                    &request(&auditor, Args::CheckpointPut { note: note.clone() }, 6, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            let Value::Map(m) = &r.body else { panic!() };
            assert_eq!((&m[0].1, &m[1].1), (&int(1), &Value::Bool(false)));
            // the same checkpoint with a witness cosignature replaces it ...
            let cosigned = checkpoint::cosign(&note, "w1", &wk, T0 as u64).unwrap();
            let r = b
                .handle(
                    "checkpoint_put",
                    &request(&auditor, Args::CheckpointPut { note: cosigned.clone() }, 7, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            let Value::Map(m) = &r.body else { panic!() };
            assert_eq!(m[1].1, Value::Bool(true));
            // ... and the bare one is stale afterwards
            let r = b
                .handle(
                    "checkpoint_put",
                    &request(&auditor, Args::CheckpointPut { note: note.clone() }, 8, T0),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(err_code(&r).as_deref(), Some("checkpoint_stale"));
            // ledger_get serves the witnessed note; the trail has the security entry and two
            // checkpoint entries whose count is the covered size, recorded at indexes >= size
            let r = b
                .handle(
                    "ledger_get",
                    &request(&auditor, Args::LedgerGet { from: 0, to: 256 }, 9, T0),
                    T0,
                    "t",
                )
                .await;
            let Value::Map(m) = &r.body else { panic!() };
            assert_eq!(m[3].1, Value::Text(cosigned));
            let es = entries(&b).await;
            let sec: Vec<&Entry> = es
                .iter()
                .filter(|e| e.ev == Ev::Security && e.outcome == "checkpoint_mismatch")
                .collect();
            assert_eq!(sec.len(), 1);
            // Q3-07: the security entry names its signed request, and the request is kept
            let h = sec[0].ref_.expect("checkpoint_mismatch names its request");
            let kept = b.blobs.get(&h).await.unwrap().expect("request kept");
            assert_eq!(plasma_core_crypto::hash::sha256(&kept), h);
            let cps: Vec<&Entry> = es.iter().filter(|e| e.ev == Ev::Checkpoint).collect();
            assert_eq!(cps.len(), 2);
            assert!(cps.iter().all(|e| e.count == Some(1) && e.i >= 1 && e.ref_.is_some()));
            assert_eq!(cps[0].labels, vec!["unwitnessed".to_string()]);
            assert_eq!(cps[1].labels, vec!["witnessed".to_string()]);
            // the request behind a checkpoint entry is kept as evidence
            assert!(b.blobs.get(&cps[1].ref_.unwrap()).await.unwrap().is_some());
        });
    }

    /// §10.2 / D11 / D13: proofs appear only once a witnessed checkpoint covers the entry, for
    /// `pickup` (the send entry by msg_id) and `registry_get` (the registry entry by hash),
    /// and they verify against the note's root with the entry bytes as the leaf.
    #[test]
    fn proofs_come_only_from_a_witnessed_checkpoint() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let c = ident("carol", 3);
            let auditor = ident("auditor", 7);
            let mut bus = bus_with(&adm, &[&a, &b, &auditor]).await;
            let ck = SigningKey::from_bytes(&[0xc1; 32]);
            let wk = SigningKey::from_bytes(&[0xc2; 32]);
            bus.cfg.auditors = vec!["auditor".into()];
            bus.cfg.checkpoint_key = Some(Known {
                name: "ck".into(),
                pubkey: ck.verifying_key().to_bytes(),
                sig_type: checkpoint::SIG_TYPE_ED25519,
            });
            bus.cfg.witness_keys = vec![Known {
                name: "w1".into(),
                pubkey: wk.verifying_key().to_bytes(),
                sig_type: checkpoint::SIG_TYPE_COSIGNATURE_V1,
            }];
            // ledger 0: carol's enrolment (a registry entry); ledger 1: alice's send to bob
            let e = enrol_entry(&adm, &c, T0);
            let r = bus
                .handle("enrol", &request(&a, Args::Enrol { entry: e.clone() }, 1, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            let m = ctl(&a, "bob", [9u8; 16], 1, 1, None, b"hello bob", 2, T0);
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m.clone() }, 3, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            let id = msg_id_of(&r);
            let leaves: Vec<Vec<u8>> = entries_bytes(&bus).await;
            assert_eq!(leaves.len(), 2);
            let refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
            let cp = Checkpoint {
                origin: Checkpoint::origin_for(BUS),
                size: 2,
                root: plasma_core_crypto::hash::merkle_root(&refs),
                extensions: vec![],
            };
            let note = checkpoint::sign(&cp.text(), "ck", &ck).unwrap();
            // an unwitnessed checkpoint yields no proofs and no note
            let r = bus
                .handle(
                    "checkpoint_put",
                    &request(&auditor, Args::CheckpointPut { note: note.clone() }, 4, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            let r = bus
                .handle(
                    "registry_get",
                    &request(
                        &a,
                        Args::RegistryGet {
                            subject: "carol".into(),
                        },
                        5,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            let Value::Map(rm) = &r.body else { panic!() };
            assert_eq!(rm[1].1, Value::Array(vec![Value::Null]));
            assert_eq!(rm[2].1, Value::Null);
            // witnessed: carol's registry entry (leaf 0) and the send (leaf 1) get proofs
            let cosigned = checkpoint::cosign(&note, "w1", &wk, T0 as u64).unwrap();
            let r = bus
                .handle(
                    "checkpoint_put",
                    &request(&auditor, Args::CheckpointPut { note: cosigned.clone() }, 6, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            // a proof carries its leaf (the signed ledger entry) so a client can verify it
            // without ledger access; here the leaf must be the entry we read ourselves
            let proof = |v: &Value| -> (u64, u64, Vec<[u8; 32]>) {
                let Value::Map(p) = v else { panic!("{v:?}") };
                let u = |x: &Value| u64::try_from(i128::from(x.as_integer().unwrap())).unwrap();
                let Value::Array(path) = &p[2].1 else { panic!() };
                let (i, n) = (u(&p[0].1), u(&p[1].1));
                assert_eq!(
                    p[3].1.as_bytes().unwrap(),
                    &leaves[i as usize],
                    "the proof's leaf is the ledger entry"
                );
                (
                    i,
                    n,
                    path.iter()
                        .map(|h| h.as_bytes().unwrap().as_slice().try_into().unwrap())
                        .collect(),
                )
            };
            let r = bus
                .handle(
                    "registry_get",
                    &request(
                        &a,
                        Args::RegistryGet {
                            subject: "carol".into(),
                        },
                        7,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            let Value::Map(rm) = &r.body else { panic!() };
            let Value::Array(ps) = &rm[1].1 else { panic!() };
            let (i, n, path) = proof(&ps[0]);
            assert_eq!((i, n), (0, 2));
            assert!(plasma_core_crypto::merkle::verify_inclusion(
                &leaves[0], i, n, &path, &cp.root
            ));
            assert_eq!(rm[2].1, Value::Text(cosigned.clone()));
            // alice's own chain was written straight into the store: entries, but no proof
            let r = bus
                .handle(
                    "registry_get",
                    &request(
                        &a,
                        Args::RegistryGet {
                            subject: "alice".into(),
                        },
                        8,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            let Value::Map(rm) = &r.body else { panic!() };
            assert_eq!(rm[1].1, Value::Array(vec![Value::Null]));
            // bob's pickup carries the send entry's proof and the note
            let p = bus
                .handle(
                    "pickup",
                    &request(
                        &b,
                        Args::Pickup {
                            channel: Channel::Inbox,
                            max: 4,
                            wait_ms: 0,
                        },
                        9,
                        T0 + 1,
                    ),
                    T0 + 1,
                    "t",
                )
                .await;
            assert!(p.ok, "{p:?}");
            let Value::Map(pm) = &p.body else { panic!() };
            let Value::Array(items) = &pm[0].1 else { panic!() };
            let Value::Map(item) = &items[0] else { panic!() };
            assert_eq!(item[0].1, bytes(&id));
            assert_eq!(item.len(), 6, "proof is key 6");
            let (i, n, path) = proof(&item[5].1);
            assert_eq!((i, n), (1, 2));
            assert!(plasma_core_crypto::merkle::verify_inclusion(
                &leaves[1], i, n, &path, &cp.root
            ));
            assert!(!plasma_core_crypto::merkle::verify_inclusion(
                &leaves[0], i, n, &path, &cp.root
            ));
            assert_eq!(pm[2].1, Value::Text(cosigned.clone()));
            // verify: every check passes for the real envelope, with its ledger place and proof
            let v = bus
                .handle(
                    "verify",
                    &request(
                        &b,
                        Args::Verify {
                            envelope: m.envelope.clone(),
                        },
                        10,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert!(v.ok, "{v:?}");
            let Value::Map(vm) = &v.body else { panic!() };
            let Value::Array(cs) = &vm[0].1 else { panic!() };
            let names: Vec<(String, bool)> = cs
                .iter()
                .map(|c| {
                    let Value::Map(f) = c else { panic!() };
                    (f[0].1.as_text().unwrap().to_string(), f[1].1.as_bool().unwrap())
                })
                .collect();
            assert_eq!(
                names,
                ["envelope", "kid", "sender", "status", "validity", "signature"]
                    .iter()
                    .map(|n| (n.to_string(), true))
                    .collect::<Vec<_>>()
            );
            assert_eq!(vm[1].1, bytes(&id));
            assert_eq!(vm[2].1, int(1));
            assert_eq!(proof(&vm[3].1).0, 1);
            assert_eq!(vm[4].1, Value::Text(cosigned));
            // a flipped signature byte: structure fine, signature red, unknown to the ledger
            let mut bad = m.envelope.clone();
            let last = bad.len() - 1;
            bad[last] ^= 0x01;
            let v = bus
                .handle("verify", &request(&b, Args::Verify { envelope: bad }, 11, T0), T0, "t")
                .await;
            let Value::Map(vm) = &v.body else { panic!() };
            let Value::Array(cs) = &vm[0].1 else { panic!() };
            let Value::Map(last_check) = cs.last().unwrap() else {
                panic!()
            };
            assert_eq!(
                (last_check[0].1.as_text().unwrap(), last_check[1].1.as_bool().unwrap()),
                ("signature", false)
            );
            assert_eq!(vm[2].1, Value::Null);
            assert_eq!(vm[3].1, Value::Null);
            // A3.5 no content: the whole ledger holds no plaintext and no key material
            let dump: Vec<u8> = entries_bytes(&bus).await.concat();
            let contains = |needle: &[u8]| dump.windows(needle.len()).any(|w| w == needle);
            assert!(!contains(b"hello bob"));
            assert!(!contains(&a.sk.to_bytes()));
            assert!(
                !contains(&a.sk.verifying_key().to_bytes()),
                "even public keys stay out of the ledger"
            );
            assert!(!contains(&a.kem_cose[a.kem_cose.len() - 32..]));
        });
    }

    async fn entries_bytes(b: &TestBus) -> Vec<Vec<u8>> {
        let n = b.ledger.head().await.unwrap().map(|(i, _)| i + 1).unwrap_or(0);
        b.ledger
            .range(0, n)
            .await
            .unwrap()
            .into_iter()
            .map(|(_, _, x)| x)
            .collect()
    }

    // ---- counting a refusal on a store in trouble (§10.1) -----------------------------

    /// The in-memory counters with two switches, for a store that cannot count a minute and
    /// for one that cannot write a counter.
    #[derive(Default)]
    struct FaultyCounter {
        inner: MemCounter,
        rows_fail: bool,
        bump_fails: bool,
    }

    fn down() -> StoreError {
        StoreError::Unavailable("test: counter store".into())
    }

    impl CounterStore for FaultyCounter {
        async fn bump(&mut self, minute: i64, code: &str, caller: &str) -> Result<u64, StoreError> {
            if self.bump_fails {
                return Err(down());
            }
            self.inner.bump(minute, code, caller).await
        }
        async fn rows(&self, minute: i64) -> Result<u64, StoreError> {
            if self.rows_fail {
                return Err(down());
            }
            self.inner.rows(minute).await
        }
        async fn closed(&self, now: i64) -> Result<Vec<ClosedCounter>, StoreError> {
            self.inner.closed(now).await
        }
        async fn clear(&mut self, minute: i64) -> Result<(), StoreError> {
            self.inner.clear(minute).await
        }
    }

    /// A request that `signer` signs with its own enrolled key while naming `claimed` as the
    /// sender: the forged_sender case.
    fn forged_request(signer: &Id, claimed: &str) -> Vec<u8> {
        let r = Request {
            snd: claimed.into(),
            nonce: [6; 16],
            ts: T0,
            args: Args::InboxSummary,
            att: None,
        };
        plasma_core_crypto::sign::sign1(
            &signer.sk,
            &signer.kid,
            &plasma_core_crypto::sign::content_type("req"),
            &plasma_core_crypto::domain(BUS, "req"),
            &r.encode().unwrap(),
        )
        .unwrap()
    }

    async fn bus_counting_in(ids: &[&Id], counters: FaultyCounter) -> testkit::BusOver<FaultyCounter> {
        testkit::bus_over(BUS, &admins(), ids, T0 - 3600, T0 - 3600, counters).await
    }

    /// The security entries of the ledger as (outcome, claimed name, key id label).
    async fn security_entries(b: &testkit::BusOver<FaultyCounter>) -> Vec<(String, Option<String>, Vec<String>)> {
        entries(b)
            .await
            .into_iter()
            .filter(|e| e.ev == Ev::Security)
            .map(|e| (e.outcome, e.claimed, e.labels))
            .collect()
    }

    /// An authenticated enrol whose embedded entry does not decode is an authenticated refusal:
    /// one `deny` entry, answered as a well-formed request (200), never the step-2 `bad_cbor`.
    #[test]
    fn an_authenticated_enrol_with_an_undecodable_entry_denies_and_answers_200() {
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            let before = entries(&bus).await.len();
            let enrol = Args::Enrol {
                entry: b"\xff\xff".to_vec(),
            };
            let r = bus.handle("enrol", &request(&a, enrol, 42, T0), T0, "t").await;
            assert_eq!(r.code().as_deref(), Some("bad_header"), "{r:?}");
            // the 200 is lib.rs serve()'s default arm; its http_map test comes with Q3-29
            let new: Vec<(Ev, String)> = entries(&bus).await[before..]
                .iter()
                .map(|e| (e.ev, e.outcome.clone()))
                .collect();
            assert_eq!(new, vec![(Ev::Deny, "bad_header".to_string())]);
        });
    }

    /// F35: an authenticated request for an op that is not implemented yet is an authenticated
    /// refusal (§7.4), so it writes exactly one `deny` entry charged to the caller.
    #[test]
    fn an_authenticated_not_implemented_op_writes_one_deny_entry() {
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            let before = entries(&bus).await.len();
            let sub = Args::Subscribe {
                pattern: "alice".into(),
                mode: plasma_core_proto::request::SubMode::Fanout,
            };
            let r = bus.handle("subscribe", &request(&a, sub, 41, T0), T0, "t").await;
            assert_eq!(r.code().as_deref(), Some("not_implemented"), "{r:?}");
            let new: Vec<(Ev, String)> = entries(&bus).await[before..]
                .iter()
                .map(|e| (e.ev, e.outcome.clone()))
                .collect();
            assert_eq!(new, vec![(Ev::Deny, "not_implemented".to_string())]);
        });
    }

    #[test]
    fn a_store_that_cannot_count_the_minute_still_answers_the_refusal_and_counts_it() {
        block_on(async {
            let (a, b) = (ident("alice", 1), ident("bob", 2));
            let counters = FaultyCounter {
                rows_fail: true,
                ..FaultyCounter::default()
            };
            let mut bus = bus_counting_in(&[&a, &b], counters).await;

            let r = bus
                .handle("inbox_summary", &forged_request(&b, "alice"), T0, "front-door")
                .await;
            assert_eq!(
                r.code().as_deref(),
                Some("forged_sender"),
                "its own code, not the store's"
            );
            let r = bus.handle("inbox_summary", b"\xff\xff", T0, "front-door").await;
            assert_eq!(r.code().as_deref(), Some("bad_cbor"));

            // the security entry was written first and keeps the proven key id
            assert_eq!(
                security_entries(&bus).await,
                vec![(
                    "forged_sender".to_string(),
                    Some("alice".to_string()),
                    vec![ledger::kid_label(&b.kid)]
                )]
            );
            // each failure is counted once, with no claim, in the row that says why
            let minute = T0.div_euclid(60);
            let counted = bus.counters.inner.closed(T0 + 60).await.unwrap();
            assert_eq!(
                counted,
                vec![
                    (minute, "bad_cbor".to_string(), "uncounted:front-door".to_string(), 1),
                    (
                        minute,
                        "forged_sender".to_string(),
                        "uncounted:front-door".to_string(),
                        1
                    ),
                ]
            );
        });
    }

    #[test]
    fn a_store_that_cannot_write_a_counter_keeps_the_security_entry_and_says_so() {
        block_on(async {
            let (a, b) = (ident("alice", 1), ident("bob", 2));
            let counters = FaultyCounter {
                bump_fails: true,
                ..FaultyCounter::default()
            };
            let mut bus = bus_counting_in(&[&a, &b], counters).await;

            let r = bus
                .handle("inbox_summary", &forged_request(&b, "alice"), T0, "front-door")
                .await;
            // an uncounted refusal must not pass for a counted one
            assert_eq!(r.code().as_deref(), Some("store_unavailable"));
            assert_eq!(
                security_entries(&bus).await,
                vec![(
                    "forged_sender".to_string(),
                    Some("alice".to_string()),
                    vec![ledger::kid_label(&b.kid)]
                )]
            );
            assert_eq!(bus.counters.inner.closed(T0 + 60).await.unwrap(), vec![]);
        });
    }

    // ---- A-135: the before-hook chain on the send path (warn) ----

    async fn send_labels(bus: &TestBus) -> Vec<Vec<String>> {
        entries(bus)
            .await
            .into_iter()
            .filter(|e| e.ev == Ev::Send)
            .map(|e| e.labels)
            .collect()
    }

    /// QA L1: an unreadable freeze flag stops an unpinned sender in enforce and is
    /// flagged for it in warn; for a pinned sender nothing went unchecked in either mode.
    #[test]
    fn an_unreadable_freeze_flag_counts_only_for_a_sender_the_freeze_can_hold() {
        let unreadable = || Err::<bool, &str>("store");
        assert_eq!(freeze_read(Ok::<_, &str>(true), true, false), Ok((true, false)));
        assert_eq!(freeze_read(Ok::<_, &str>(true), false, true), Ok((true, false)));
        assert_eq!(freeze_read(unreadable(), true, false), Err("store"));
        assert_eq!(freeze_read(unreadable(), false, false), Ok((false, true)));
        assert_eq!(freeze_read(unreadable(), true, true), Ok((false, false)));
        assert_eq!(freeze_read(unreadable(), false, true), Ok((false, false)));
    }

    // ---- A-135: the inbox_acl record and the sender check that reads it ----

    /// Write one record through `admin`, signed by both admins; returns the entry hash.
    async fn put_record(
        bus: &mut TestBus,
        who: &Id,
        subject: &str,
        body: Body,
        prev: Option<[u8; 32]>,
        n: u8,
        ts: i64,
    ) -> (Response, [u8; 32]) {
        let adm = admins();
        let e = RegEntry {
            op: body.op(),
            subject: subject.into(),
            body,
            prev,
            ts,
            by: vec!["admin0".into(), "admin1".into()],
        };
        let entry = sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
        let hash = registry::entry_hash(&entry);
        let r = bus
            .handle("admin", &request(who, Args::Admin { entry }, n, ts), ts, "t")
            .await;
        (r, hash)
    }

    fn senders(names: &[&str]) -> Body {
        Body::InboxAcl(plasma_core_proto::svc::InboxAclBody {
            senders: names.iter().map(|s| s.to_string()).collect(),
        })
    }

    async fn fyi(bus: &mut TestBus, who: &Id, to: &str, n: u8) -> Response {
        let m = ctl(who, to, [n; 16], 1, 1, None, b"note", n, T0);
        bus.handle("send", &request(who, Args::Send { message: m }, n, T0), T0, "t")
            .await
    }

    /// A-107 A10.4 and A10.1: with a list on bob's inbox, warn delivers a stranger's mail
    /// and flags it; enforce refuses it with the reason. A listed sender, a member of a
    /// listed group and an inbox with no list are untouched.
    #[test]
    fn a_published_inbox_list_decides_who_is_a_valid_sender() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let c = ident("carol", 3);
            let d = ident("dave", 4);
            let mut bus = bus(&[&a, &b, &c, &d]).await;
            let group = Body::Group(plasma_core_proto::svc::GroupBody {
                members: vec!["carol".into()],
                mode: plasma_core_proto::svc::GroupMode::Broadcast,
            });
            let (r, _) = put_record(&mut bus, &a, "group:qa", group, None, 1, T0 - 200).await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
            let (r, first) = put_record(
                &mut bus,
                &a,
                "inbox:bob",
                senders(&["alice", "group:qa"]),
                None,
                2,
                T0 - 100,
            )
            .await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());

            // warn: all three are delivered, only the stranger is flagged and counted
            for (who, n) in [(&a, 10), (&c, 11), (&d, 12)] {
                let r = fyi(&mut bus, who, "bob", n).await;
                assert!(r.ok, "{n}: {:?}", r.code());
            }
            assert_eq!(
                send_labels(&bus).await,
                vec![
                    vec!["k-fyi".to_string()],
                    vec!["k-fyi".to_string()],
                    vec!["k-fyi".to_string(), "flag-not_a_valid_sender".to_string()],
                ]
            );
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0).await.unwrap().len(), 3);
            let closed = bus.counters.closed(T0 + 60).await.unwrap();
            let would: Vec<_> = closed.iter().filter(|c| c.1 == "would_deny").collect();
            assert_eq!(would.len(), 1, "{closed:?}");
            assert_eq!((would[0].2.as_str(), would[0].3), ("id:dave", 1));

            // enforce: the stranger is refused and nothing is stored
            bus.cfg.hook_modes.sender_valid = crate::hooks::Mode::Enforce;
            let r = fyi(&mut bus, &d, "bob", 20).await;
            assert_eq!(r.code().as_deref(), Some("acl_denied"));
            assert_eq!(r.detail().as_deref(), Some("not_a_valid_sender"));
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0).await.unwrap().len(), 3);
            assert!(fyi(&mut bus, &a, "bob", 21).await.ok);
            assert!(fyi(&mut bus, &c, "bob", 22).await.ok);
            // alice's inbox has no list: everyone may send
            assert!(fyi(&mut bus, &d, "alice", 23).await.ok);

            // A10.7: a pinned sender passes a list that leaves it out
            bus.cfg.hook_pinned = vec!["dave".into()];
            assert!(fyi(&mut bus, &d, "bob", 24).await.ok);
            bus.cfg.hook_pinned = vec![];

            // a later entry replaces the list. An empty list is still a list.
            let (r, _) = put_record(&mut bus, &a, "inbox:bob", senders(&[]), Some(first), 3, T0 - 50).await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
            let r = fyi(&mut bus, &a, "bob", 25).await;
            assert_eq!(r.detail().as_deref(), Some("not_a_valid_sender"));
            // read after a request: the view is refreshed at the start of each one
            assert_eq!(bus.view().records.inbox_senders("bob"), Some((2, vec![])));
        });
    }

    /// Contract §1.4: a looping sender's enforce denies are latched per (snd, channel, reason)
    /// per hour. The first writes the `deny` entry; the repeats are counted per minute and each
    /// closed minute's flush writes one `latched` entry with the count. A new hour starts over.
    #[test]
    fn a_looping_senders_denies_are_latched_to_one_entry_per_hour_plus_minute_counts() {
        block_on(async {
            async fn fyi_at(bus: &mut TestBus, who: &Id, to: &str, n: u8, ts: i64) -> Response {
                let m = ctl(who, to, [n; 16], 1, 1, None, b"note", n, ts);
                bus.handle("send", &request(who, Args::Send { message: m }, n, ts), ts, "t")
                    .await
            }
            async fn denies(bus: &TestBus) -> Vec<(i64, Vec<String>)> {
                entries(bus)
                    .await
                    .into_iter()
                    .filter(|e| e.ev == Ev::Deny && e.actor == "dave")
                    .map(|e| {
                        assert_eq!(e.outcome, "acl_denied");
                        assert_eq!((e.peer, e.count), (None, None));
                        (e.ts, e.labels)
                    })
                    .collect()
            }
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let d = ident("dave", 4);
            let mut bus = bus(&[&a, &b, &d]).await;
            let (r, _) = put_record(&mut bus, &a, "inbox:bob", senders(&["alice"]), None, 1, T0 - 100).await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
            bus.cfg.hook_modes.sender_valid = crate::hooks::Mode::Enforce;

            // three in the hour's first minute, two in the next: every one is refused
            for (n, ts) in [(10, T0), (11, T0 + 1), (12, T0 + 2), (13, T0 + 65), (14, T0 + 70)] {
                let r = fyi_at(&mut bus, &d, "bob", n, ts).await;
                assert_eq!(r.code().as_deref(), Some("acl_denied"), "{n}");
                assert_eq!(r.detail().as_deref(), Some("not_a_valid_sender"), "{n}");
            }
            assert!(bus.flush_summaries(T0 + 200).await.is_ok());
            let flag = "flag-not_a_valid_sender".to_string();
            let latched = vec![flag.clone(), "latched".to_string(), "rep-2".to_string()];
            let want = vec![
                (T0, vec![flag.clone()]),
                (T0 + 59, latched.clone()),
                (T0 + 119, latched.clone()),
            ];
            assert_eq!(denies(&bus).await, want);
            // a second flush writes nothing (F-032)
            assert!(bus.flush_summaries(T0 + 260).await.is_ok());
            assert_eq!(denies(&bus).await, want);

            // the next hour writes a new first entry
            let r = fyi_at(&mut bus, &d, "bob", 15, T0 + 3600).await;
            assert_eq!(r.code().as_deref(), Some("acl_denied"));
            assert!(bus.flush_summaries(T0 + 3800).await.is_ok());
            let mut want = want;
            want.push((T0 + 3600, vec![flag.clone()]));
            assert_eq!(denies(&bus).await, want);
            assert!(bus.queue.peek("inbox:bob", 9, T0 + 3800).await.unwrap().is_empty());
        });
    }

    /// A blob store that fails a `get` or a `put` on the chosen hashes only, so one key's
    /// failure leaves every other blob (bodies, flushed marks) working.
    #[derive(Default)]
    struct FaultyBlob {
        inner: plasma_core_store::mem::MemBlob,
        get_fails: Vec<[u8; 32]>,
        put_fails: Vec<[u8; 32]>,
    }

    impl BlobStore for FaultyBlob {
        async fn put(&mut self, hash: [u8; 32], bytes: Vec<u8>, expires: Option<i64>) -> Result<(), StoreError> {
            if self.put_fails.contains(&hash) {
                return Err(StoreError::Unavailable("test: blob put".into()));
            }
            self.inner.put(hash, bytes, expires).await
        }
        async fn get(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>, StoreError> {
            if self.get_fails.contains(hash) {
                return Err(StoreError::Unavailable("test: blob get".into()));
            }
            self.inner.get(hash).await
        }
        async fn expire(&mut self, now: i64) -> Result<usize, StoreError> {
            self.inner.expire(now).await
        }
    }

    type FaultBus = Bus<MemQueue, FaultyBlob, MemPayload, MemLedger, MemCounter, MemRegistry>;

    /// alice, bob and dave over a [`FaultyBlob`]; bob's inbox lists alice only and the
    /// sender check enforces, so every fyi dave sends bob is refused `not_a_valid_sender`.
    async fn latch_fixture() -> (FaultBus, Id) {
        let a = ident("alice", 1);
        let b = ident("bob", 2);
        let d = ident("dave", 4);
        let stores = (
            MemQueue::with_epoch(T0 - 3600),
            FaultyBlob::default(),
            MemLedger::default(),
            MemCounter::default(),
        );
        let mut bus = testkit::bus_stores(BUS, &admins(), &[&a, &b, &d], T0 - 3600, stores).await;
        let adm = admins();
        let e = RegEntry {
            op: RegOp::InboxAcl,
            subject: "inbox:bob".into(),
            body: senders(&["alice"]),
            prev: None,
            ts: T0 - 100,
            by: vec!["admin0".into(), "admin1".into()],
        };
        let entry = sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
        let r = bus
            .handle("admin", &request(&a, Args::Admin { entry }, 1, T0 - 100), T0 - 100, "t")
            .await;
        assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
        bus.cfg.hook_modes.sender_valid = crate::hooks::Mode::Enforce;
        (bus, d)
    }

    async fn fault_fyi(bus: &mut FaultBus, who: &Id, n: u8, ts: i64) -> Response {
        let m = ctl(who, "bob", [n; 16], 1, 1, None, b"note", n, ts);
        bus.handle("send", &request(who, Args::Send { message: m }, n, ts), ts, "t")
            .await
    }

    /// dave's deny entries as (ts, labels).
    async fn dave_denies(bus: &FaultBus) -> Vec<(i64, Vec<String>)> {
        entries(bus)
            .await
            .into_iter()
            .filter(|e| e.ev == Ev::Deny && e.actor == "dave")
            .map(|e| (e.ts, e.labels))
            .collect()
    }

    fn dave_latch() -> [u8; 32] {
        deny_latch_key(T0.div_euclid(3600), "dave", "inbox:bob", "not_a_valid_sender")
    }

    /// Contract §1.4, architect NIT 4: a latch that cannot be read fails closed. The send is still
    /// refused (store_unavailable, retryable), nothing is stored, and no entry or count is
    /// written for it; once the store answers, the hour's first deny is written as usual.
    #[test]
    fn a_deny_latch_that_cannot_be_read_still_refuses_and_writes_nothing() {
        block_on(async {
            let (mut bus, d) = latch_fixture().await;
            bus.blobs.get_fails = vec![dave_latch()];
            for (n, ts) in [(10, T0), (11, T0 + 1)] {
                let r = fault_fyi(&mut bus, &d, n, ts).await;
                assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{n}");
            }
            assert!(dave_denies(&bus).await.is_empty());
            assert!(bus.queue.peek("inbox:bob", 9, T0 + 1).await.unwrap().is_empty());
            let closed = bus.counters.closed(T0 + 60).await.unwrap();
            assert!(!closed.iter().any(|c| c.1 == DENY_REPEAT), "{closed:?}");

            bus.blobs.get_fails.clear();
            let r = fault_fyi(&mut bus, &d, 12, T0 + 2).await;
            assert_eq!(r.code().as_deref(), Some("acl_denied"));
            assert_eq!(
                dave_denies(&bus).await,
                vec![(T0 + 2, vec!["flag-not_a_valid_sender".to_string()])]
            );
        });
    }

    /// Contract §1.4, architect NIT 4: a latch that cannot be put costs a second first entry, never
    /// a lost one. Each deny while the put fails writes its own entry; once the put lands,
    /// the repeats are latched and the flush writes their count.
    #[test]
    fn a_deny_latch_that_cannot_be_put_duplicates_the_first_entry_and_loses_none() {
        block_on(async {
            let (mut bus, d) = latch_fixture().await;
            bus.blobs.put_fails = vec![dave_latch()];
            for (n, ts) in [(10, T0), (11, T0 + 1)] {
                let r = fault_fyi(&mut bus, &d, n, ts).await;
                assert_eq!(r.code().as_deref(), Some("acl_denied"), "{n}");
                assert_eq!(r.detail().as_deref(), Some("not_a_valid_sender"), "{n}");
            }
            bus.blobs.put_fails.clear();
            // this one is still a first entry (no latch yet) and puts the latch
            let r = fault_fyi(&mut bus, &d, 12, T0 + 2).await;
            assert_eq!(r.code().as_deref(), Some("acl_denied"));
            // and this one is latched
            let r = fault_fyi(&mut bus, &d, 13, T0 + 3).await;
            assert_eq!(r.code().as_deref(), Some("acl_denied"));
            assert!(bus.flush_summaries(T0 + 120).await.is_ok());
            let flag = "flag-not_a_valid_sender".to_string();
            assert_eq!(
                dave_denies(&bus).await,
                vec![
                    (T0, vec![flag.clone()]),
                    (T0 + 1, vec![flag.clone()]),
                    (T0 + 2, vec![flag.clone()]),
                    (T0 + 59, vec![flag, "latched".to_string(), "rep-1".to_string()]),
                ]
            );
            assert!(bus.queue.peek("inbox:bob", 9, T0 + 120).await.unwrap().is_empty());
        });
    }

    /// A list is written for an enrolled inbox, names only live groups, and takes the admin
    /// threshold like every record.
    #[test]
    fn an_inbox_list_for_no_inbox_or_an_unknown_group_is_refused() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let (r, _) = put_record(&mut bus, &a, "inbox:zed", senders(&["alice"]), None, 1, T0 - 100).await;
            assert!(!r.ok);
            assert!(
                r.detail().unwrap_or_default().contains("not an enrolled identity"),
                "{:?}",
                r.detail()
            );
            let (r, _) = put_record(&mut bus, &a, "inbox:bob", senders(&["group:nope"]), None, 2, T0 - 100).await;
            assert!(!r.ok);
            assert!(
                r.detail().unwrap_or_default().contains("no live record"),
                "{:?}",
                r.detail()
            );
            // one admin signature is below the threshold
            let adm = admins();
            let e = RegEntry {
                op: RegOp::InboxAcl,
                subject: "inbox:bob".into(),
                body: senders(&["alice"]),
                prev: None,
                ts: T0 - 100,
                by: vec!["admin0".into()],
            };
            let entry = sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid)]).unwrap();
            let r = bus
                .handle("admin", &request(&a, Args::Admin { entry }, 3, T0 - 100), T0 - 100, "t")
                .await;
            assert!(!r.ok, "{:?}", r.code());
            assert_eq!(bus.view().records.inbox_senders("bob"), None);
        });
    }

    /// Acceptance: in warn mode an untyped work message is delivered and flagged; a typed
    /// one is clean; a plain fyi is not work. The counter says what enforce would have done.
    #[test]
    fn warn_mode_flags_an_untyped_work_message_and_delivers_it() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let commit = "0123456789abcdef0123456789abcdef01234567";
            let untyped = testkit::ctl_with(BUS, &a, "bob", [1; 16], 1, 1, None, b"do it", 1, T0, |h| {
                h.kind = plasma_core_proto::Kind::Request;
            });
            let typed = testkit::ctl_with(BUS, &a, "bob", [2; 16], 1, 1, None, b"do it", 2, T0, |h| {
                h.kind = plasma_core_proto::Kind::Request;
                h.deadline = Some(T0 + 3600);
                h.refs = vec![
                    ("ask".into(), "A-135".into()),
                    ("commit".into(), commit.into()),
                    ("reply".into(), "inbox:alice".into()),
                    ("round".into(), "1".into()),
                    ("type".into(), "merge_request".into()),
                ];
            });
            let fyi = ctl(&a, "bob", [3; 16], 1, 1, None, b"note", 3, T0);
            for (n, m) in [untyped, typed, fyi].into_iter().enumerate() {
                let r = bus
                    .handle(
                        "send",
                        &request(&a, Args::Send { message: m }, 10 + n as u8, T0),
                        T0,
                        "t",
                    )
                    .await;
                assert!(r.ok, "{n}: {:?}", r.code());
            }
            assert_eq!(
                send_labels(&bus).await,
                vec![
                    // cell 2's check flags it too: work of no known type has no role to hold
                    vec![
                        "k-request".to_string(),
                        "flag-untyped_work_no_ask".to_string(),
                        "flag-unknown_work_type".to_string(),
                    ],
                    // well formed, but ask A-135 has no signed role record here: default deny
                    vec![
                        "k-request".to_string(),
                        "ask-a-135".to_string(),
                        "type-merge_request".to_string(),
                        "c-0123456789abcdef01234567".to_string(),
                        "round-1".to_string(),
                        "flag-no_role_record".to_string(),
                    ],
                    vec!["k-fyi".to_string()],
                ]
            );
            // all three were delivered: warn never stops mail
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0).await.unwrap().len(), 3);
            let closed = bus.counters.closed(T0 + 60).await.unwrap();
            // one count per flag a check raised: two on the untyped message, one on the typed
            let would: Vec<_> = closed.iter().filter(|c| c.1 == "would_deny").collect();
            assert!(would.iter().all(|c| c.2 == sender_key("alice")), "{closed:?}");
            assert_eq!(would.iter().map(|c| c.3).sum::<u64>(), 3, "{closed:?}");
        });
    }

    /// F-254 / FS12: a send to an inbox recipient that is suspended, revoked, frozen or
    /// unknown is refused `recipient_inactive` with an empty detail, in warn and in enforce,
    /// with one `deny` entry charged to the sender and labelled `rcp-<status>`; nothing is
    /// queued. The check runs after ACL: a sender bob's list refuses gets `acl_denied` in
    /// enforce. An exact retry of a send accepted while bob was active keeps its answer.
    #[test]
    fn a_send_to_an_inactive_recipient_is_refused_after_acl_with_an_empty_detail() {
        block_on(async {
            let adm = admins();
            let (a, b, c, d, e) = (
                ident("alice", 1),
                ident("bob", 2),
                ident("carol", 3),
                ident("dave", 4),
                ident("erin", 5),
            );
            let mut bus = bus_with(&adm, &[&a, &b, &c, &d, &e]).await;
            // only erin may send to bob
            let (r, _) = put_record(&mut bus, &a, "inbox:bob", senders(&["erin"]), None, 1, T0 - 100).await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
            // accepted while bob is active
            let m = ctl(&e, "bob", [40; 16], 1, 1, None, b"note", 40, T0 - 95);
            let r1 = bus
                .handle(
                    "send",
                    &request(&e, Args::Send { message: m.clone() }, 40, T0 - 95),
                    T0 - 95,
                    "t",
                )
                .await;
            assert!(r1.ok, "{r1:?}");
            let queued = bus.queue.peek("inbox:bob", 9, T0).await.unwrap().len();
            let bob = reg_head(&bus, "bob").await;
            admin_op(&mut bus, &adm, &a, "bob", suspend(), bob, 2, T0 - 90).await;
            let carol = reg_head(&bus, "carol").await;
            admin_op(
                &mut bus,
                &adm,
                &a,
                "carol",
                Body::Revoke { reason: "gone".into() },
                carol,
                3,
                T0 - 80,
            )
            .await;
            bus.registry.set_frozen("dave", true).await.unwrap();

            // the exact retry, after bob went inactive: its original answer, nothing new
            let r2 = bus
                .handle("send", &request(&e, Args::Send { message: m }, 41, T0), T0, "t")
                .await;
            assert_eq!(r2, r1, "exact retry: original response");

            let all = [
                ("bob", "suspended"),
                ("carol", "revoked"),
                ("dave", "frozen"),
                ("nobody", "unknown"),
            ];
            let mut n = 50;
            for mode in [crate::hooks::Mode::Warn, crate::hooks::Mode::Enforce] {
                bus.cfg.hook_modes = crate::hooks::Modes {
                    sender_valid: mode,
                    work_typed: mode,
                    role_allowed: mode,
                    freeze: mode,
                };
                let before = entries(&bus).await.len();
                for (rcp, _) in all {
                    n += 1;
                    let r = fyi(&mut bus, &e, rcp, n).await;
                    assert_eq!(r.code().as_deref(), Some("recipient_inactive"), "{mode:?} {rcp}: {r:?}");
                    assert_eq!(
                        r.detail().unwrap_or_default(),
                        "",
                        "{mode:?} {rcp}: the wire says nothing more"
                    );
                }
                let denies: Vec<(String, Vec<String>)> = entries(&bus).await[before..]
                    .iter()
                    .filter(|x| x.ev == Ev::Deny && x.outcome == "recipient_inactive")
                    .map(|x| (x.actor.clone(), x.labels.clone()))
                    .collect();
                let want: Vec<(String, Vec<String>)> = all
                    .iter()
                    .map(|(_, w)| ("erin".to_string(), vec![format!("rcp-{w}")]))
                    .collect();
                assert_eq!(denies, want, "{mode:?}");
                // alice is not on bob's list: warn lets her through to the recipient check,
                // enforce refuses her at ACL first, so she never learns bob's state
                n += 1;
                let r = fyi(&mut bus, &a, "bob", n).await;
                let want = if mode == crate::hooks::Mode::Enforce {
                    "acl_denied"
                } else {
                    "recipient_inactive"
                };
                assert_eq!(r.code().as_deref(), Some(want), "{mode:?}: {r:?}");
            }
            // architect N1: warn let alice's send through ACL with a would_deny flag, but it was
            // refused at the recipient, so it has no send entry and must leave no count
            let closed = bus.counters.closed(T0 + 120).await.unwrap();
            assert!(
                !closed
                    .iter()
                    .any(|c| c.2 == sender_key("alice") && (c.1 == "would_deny" || c.1 == "would_hold")),
                "{closed:?}"
            );
            assert_eq!(
                bus.queue.peek("inbox:bob", 9, T0).await.unwrap().len(),
                queued,
                "nothing queued for bob"
            );
            for rcp in ["carol", "dave", "nobody"] {
                assert!(
                    bus.queue.peek(&format!("inbox:{rcp}"), 9, T0).await.unwrap().is_empty(),
                    "{rcp}"
                );
            }
        });
    }

    /// A typed request from `who` to bob, sent at `ts`; returns its msg id.
    async fn send_work(bus: &mut testkit::TestBus, who: &Id, n: u8, ts: i64) -> [u8; 32] {
        let m = testkit::ctl_with(BUS, who, "bob", [n; 16], 1, 1, None, b"do it", n, ts, |h| {
            h.kind = plasma_core_proto::Kind::Request;
            h.deadline = Some(ts + 7200);
            h.refs = vec![("ask".into(), "A-135".into()), ("reply".into(), "inbox:alice".into())];
        });
        let r = bus
            .handle("send", &request(who, Args::Send { message: m }, n, ts), ts, "t")
            .await;
        assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
        let Value::Map(m) = &r.body else { unreachable!() };
        let Value::Bytes(id) = &m[0].1 else { unreachable!() };
        <[u8; 32]>::try_from(id.as_slice()).unwrap()
    }

    /// The bus's notices so far: (label, peer, ref).
    async fn notices(bus: &testkit::TestBus) -> Vec<(String, String, [u8; 32])> {
        entries(bus)
            .await
            .iter()
            .filter(|e| e.labels.first().is_some_and(|l| l == "k-notice"))
            .map(|e| (e.labels[1].clone(), e.peer.clone().unwrap(), e.ref_.unwrap()))
            .collect()
    }

    async fn frozen(bus: &testkit::TestBus) -> bool {
        bus.registry.is_frozen(BUS_FREEZE).await.unwrap()
    }

    /// M5: the host's clock is the request. One request per period takes the tick and the
    /// tick runs the timer sweep; a second offer in the same period does nothing.
    #[test]
    fn a_request_drives_the_timer_sweep_once_a_period() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.tick_period_s = 60;
            // t opens a period, at or after the first message's 30 minutes
            let t = (T0 + 1800).div_euclid(60) * 60 + 60;
            let first = send_work(&mut bus, &a, 1, T0).await;
            // due 30 seconds into the period that t opens
            let second = send_work(&mut bus, &a, 2, t - 1770).await;
            assert!(notices(&bus).await.is_empty());
            bus.tick(t).await;
            let stuck = |id| ("about-stuck".to_string(), "inbox:alice".to_string(), id);
            assert_eq!(notices(&bus).await, [stuck(first)]);
            // the second is due now, but this period's tick is taken
            bus.tick(t + 30).await;
            assert_eq!(notices(&bus).await.len(), 1);
            // the next period: any request carries the tick
            send_work(&mut bus, &a, 3, t + 60).await;
            assert_eq!(notices(&bus).await, [stuck(first), stuck(second)]);
            // a backlog is worked off a capped batch at a time, over the periods
            bus.cfg.tick_batches = 1;
            for n in 0..66u8 {
                send_work(&mut bus, &a, 100 + n, t + 61).await;
            }
            let due = t + 61 + 1800;
            let due = due.div_euclid(60) * 60 + 60;
            bus.tick(due).await;
            assert_eq!(notices(&bus).await.len(), 2 + 64);
            bus.tick(due + 60).await;
            // the 66 and the third message, sent at t + 60
            assert_eq!(notices(&bus).await.len(), 2 + 67);
            // period 0 turns the tick off
            bus.cfg.tick_period_s = 0;
            let third = send_work(&mut bus, &a, 4, due + 61).await;
            bus.tick(due + 61 + 1800).await;
            assert_eq!(notices(&bus).await.len(), 69);
            assert_eq!(bus.sweep_timers(due + 61 + 1800).await.unwrap(), (1, 0));
            assert!(notices(&bus).await.contains(&stuck(third)));
            // the host's variables have a floor
            assert!(timer_var("ack_timer_s", 59).is_err());
            assert_eq!(timer_var("read_timer_s", 60), Ok(60));
            assert_eq!(timer_var("tick_period_s", 0), Ok(0));
            assert!(timer_var("tick_period_s", -1).is_err());
        })
    }

    /// M5: the admins freeze and thaw the bus with a signed record. The write applies it;
    /// the tick brings a switch that disagrees back to the record; no record changes nothing.
    #[test]
    fn the_admins_freeze_record_sets_and_clears_the_switch() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.hook_modes.freeze = crate::hooks::Mode::Enforce;
            bus.cfg.tick_period_s = 60;
            let subject = plasma_core_proto::svc::FREEZE_SUBJECT;
            // no record: a switch set by hand stays, the tick has nothing to bring it to
            bus.freeze_bus().await.unwrap();
            send_work(&mut bus, &a, 1, T0).await;
            assert!(frozen(&bus).await);
            assert_eq!(bus.thaw_bus(T0 + 1).await.unwrap(), 1);

            let on = Body::Switch { on: true };
            let (r, first) = put_record(&mut bus, &a, subject, on, None, 2, T0 + 100).await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
            assert!(frozen(&bus).await);
            send_work(&mut bus, &a, 3, T0 + 101).await;
            // thaw: the held message is released and timed from the release
            let off = Body::Switch { on: false };
            let (r, _) = put_record(&mut bus, &a, subject, off, Some(first), 4, T0 + 200).await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
            assert!(!frozen(&bus).await);
            // (the first message, released at T0 + 1, is stuck before this one)
            assert_eq!(bus.sweep_timers(T0 + 200 + 1799).await.unwrap(), (1, 0));
            assert_eq!(bus.sweep_timers(T0 + 200 + 1800).await.unwrap(), (1, 0));

            // a switch that disagrees with the record (a missed apply) heals on the next tick
            bus.freeze_bus().await.unwrap();
            let t = T0 + 4000;
            send_work(&mut bus, &a, 5, t).await;
            assert!(!frozen(&bus).await);
            assert_eq!(bus.thaw_bus(t + 1).await.unwrap(), 0, "the send was not held");
        })
    }

    /// M5 (pair review SHOULD 2): a list that names a plain sender nobody enrolled is refused.
    #[test]
    fn an_inbox_list_naming_an_unenrolled_sender_is_refused() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let (r, _) = put_record(&mut bus, &a, "inbox:bob", senders(&["alice", "zed"]), None, 1, T0).await;
            assert!(!r.ok);
            assert!(
                r.detail().is_some_and(|d| d.contains("not an enrolled identity")),
                "{:?}",
                r.detail()
            );
            let (r, _) = put_record(&mut bus, &a, "inbox:bob", senders(&["alice"]), None, 2, T0).await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
        })
    }

    /// M4: work with no ack and no defer for 30 minutes is reported to its sender as stuck,
    /// once. Acked work, deferred work and an fyi are not.
    #[test]
    fn unacked_work_is_reported_stuck_after_thirty_minutes() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let quiet = send_work(&mut bus, &a, 1, T0).await;
            let acked = send_work(&mut bus, &a, 2, T0 + 1).await;
            let deferred = send_work(&mut bus, &a, 3, T0 + 2).await;
            let fyi = ctl(&a, "bob", [4; 16], 1, 1, None, b"note", 4, T0 + 3);
            let r = bus
                .handle(
                    "send",
                    &request(&a, Args::Send { message: fyi }, 4, T0 + 3),
                    T0 + 3,
                    "t",
                )
                .await;
            assert!(r.ok);
            // bob picks up everything but the first, acks one and defers one
            let p = bus
                .handle("pickup", &pickup_req(&b, 8, 10, T0 + 10), T0 + 10, "t")
                .await;
            assert_eq!(pickup_items(&p).len(), 4);
            let ak = Args::Ack {
                channel: Channel::Inbox,
                msg_id: acked,
                delivery: 1,
            };
            assert!(bus.handle("ack", &request(&b, ak, 11, T0 + 11), T0 + 11, "t").await.ok);
            let nk = Args::Nack {
                channel: Channel::Inbox,
                msg_id: deferred,
                delivery: 1,
                reason: "busy until the merge".into(),
            };
            assert!(bus.handle("nack", &request(&b, nk, 12, T0 + 12), T0 + 12, "t").await.ok);
            let es = entries(&bus).await;
            let nack = es.iter().find(|e| e.ev == Ev::Nack).unwrap();
            assert_eq!((nack.outcome.as_str(), nack.msg), ("deferred", Some(deferred)));

            // one second early: nothing
            assert_eq!(bus.sweep_timers(T0 + 1799).await.unwrap(), (0, 0));
            assert!(notices(&bus).await.is_empty());
            // due: the quiet one only
            assert_eq!(bus.sweep_timers(T0 + 1800).await.unwrap(), (1, 0));
            assert_eq!(
                notices(&bus).await,
                [("about-stuck".to_string(), "inbox:alice".to_string(), quiet)]
            );
            // the message is still bob's to pick up: the notice is the whole effect
            assert_eq!(bus.queue.stats("inbox:bob", T0 + 1800).await.unwrap().dead, 0);
            // a second sweep says nothing twice
            assert_eq!(bus.sweep_timers(T0 + 1900).await.unwrap(), (0, 0));
            // quiet was picked up at T0+10 and never acked: read-unacked after the hour
            assert_eq!(bus.sweep_timers(T0 + 10 + 3599).await.unwrap(), (0, 0));
            assert_eq!(bus.sweep_timers(T0 + 10 + 3600).await.unwrap(), (0, 1));
            assert_eq!(
                notices(&bus).await[1],
                ("about-read_unacked".to_string(), "inbox:alice".to_string(), quiet)
            );
            assert_eq!(bus.sweep_timers(T0 + 9000).await.unwrap(), (0, 0));
            assert_eq!(notices(&bus).await.len(), 2);
        });
    }

    /// M4: a dead letter alerts its sender, and held mail's ack timer runs from its release.
    #[test]
    fn a_dead_letter_alerts_its_sender_and_held_mail_is_timed_from_release() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let id = send_work(&mut bus, &a, 1, T0).await;
            let (lease, max) = (bus.cfg.lease_s, bus.cfg.max_deliveries as i64);
            let mut t = T0;
            for n in 0..=max {
                t += lease + 1;
                let p = bus.handle("pickup", &pickup_req(&b, 4, 20 + n as u8, t), t, "t").await;
                assert!(p.ok, "{p:?}");
            }
            let dead: Vec<_> = notices(&bus)
                .await
                .into_iter()
                .filter(|n| n.0 == "about-dead")
                .collect();
            assert_eq!(dead, [("about-dead".to_string(), "inbox:alice".to_string(), id)]);
            // dead ends its timers: the sweep adds no read-unacked notice after it
            let before = notices(&bus).await.len();
            bus.sweep_timers(t + 99_999).await.unwrap();
            assert_eq!(notices(&bus).await.len(), before);

            // held mail: no timer while frozen, 30 minutes from the thaw
            bus.cfg.hook_modes.freeze = crate::hooks::Mode::Enforce;
            bus.freeze_bus().await.unwrap();
            let t1 = t + 100_000;
            let held = send_work(&mut bus, &a, 2, t1).await;
            assert_eq!(bus.sweep_timers(t1 + 5000).await.unwrap(), (0, 0));
            assert_eq!(bus.thaw_bus(t1 + 5000).await.unwrap(), 1);
            assert_eq!(bus.sweep_timers(t1 + 5000 + 1799).await.unwrap(), (0, 0));
            assert_eq!(bus.sweep_timers(t1 + 5000 + 1800).await.unwrap(), (1, 0));
            assert_eq!(
                notices(&bus).await.last().unwrap(),
                &("about-stuck".to_string(), "inbox:alice".to_string(), held)
            );
        });
    }

    /// Acceptance: a frozen bus accepts and holds mail, tells each sender once, and on thaw
    /// delivers it in arrival order, ahead of anything sent after the thaw. A pinned sender
    /// is never held.
    #[test]
    fn a_frozen_bus_holds_mail_and_releases_it_in_order() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let c = ident("carol", 3);
            let d = ident("dave", 4);
            let mut bus = bus(&[&a, &b, &c, &d]).await;
            bus.cfg.hook_modes.freeze = crate::hooks::Mode::Enforce;
            bus.cfg.hook_pinned = vec!["dave".into()];
            bus.freeze_bus().await.unwrap();
            bus.freeze_bus().await.unwrap();
            let held = |r: &Response| matches!(&r.body, Value::Map(m) if m.contains(&(int(4), Value::Bool(true))));
            let mut ids = Vec::new();
            // arrival order: alice 1, carol 1, alice 2, alice 3 (all to bob), then pinned dave
            let plan: [(&Id, u8, u8); 5] = [(&a, 1, 1), (&c, 2, 1), (&a, 3, 2), (&a, 4, 3), (&d, 5, 1)];
            for (n, (who, txn, seq)) in plan.into_iter().enumerate() {
                let m = ctl(who, "bob", [txn; 16], 1, 1, None, b"note", seq, T0);
                let r = bus
                    .handle(
                        "send",
                        &request(who, Args::Send { message: m.clone() }, 10 + n as u8, T0),
                        T0,
                        "t",
                    )
                    .await;
                assert!(r.ok, "{n}: {:?}", r.code());
                assert_eq!(held(&r), n < 4, "{n}");
                if n == 3 {
                    // an exact retry of a held send is the same answer and holds nothing twice
                    let again = bus
                        .handle("send", &request(who, Args::Send { message: m }, 30, T0), T0, "t")
                        .await;
                    assert_eq!(again, r);
                }
                let Value::Map(m) = &r.body else { unreachable!() };
                let Value::Bytes(id) = &m[0].1 else { unreachable!() };
                ids.push(<[u8; 32]>::try_from(id.as_slice()).unwrap());
            }
            // held: only the pinned sender's message is in the inbox
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0).await.unwrap(), vec![ids[4]]);
            assert_eq!(bus.queue.peek("held:bob", 9, T0).await.unwrap(), ids[..4].to_vec());
            let es = entries(&bus).await;
            let outcomes: Vec<_> = es
                .iter()
                .filter(|e| e.ev == Ev::Send && e.msg.is_some())
                .map(|e| e.outcome.as_str())
                .collect();
            assert_eq!(outcomes, ["held", "held", "held", "held", "ok"]);
            // one paused notice per (sender, channel): alice once for three sends, carol once
            let notices: Vec<_> = es
                .iter()
                .filter(|e| e.labels.iter().any(|l| l == "about-paused"))
                .map(|e| (e.peer.clone().unwrap(), e.ref_.unwrap()))
                .collect();
            assert_eq!(
                notices,
                [("inbox:alice".to_string(), ids[0]), ("inbox:carol".to_string(), ids[1])]
            );
            let closed = bus.counters.closed(T0 + 60).await.unwrap();
            let n_held: u64 = closed.iter().filter(|c| c.1 == "held").map(|c| c.3).sum();
            assert_eq!(n_held, 4, "{closed:?}");

            // thaw: held mail first, in arrival order, each with a released entry
            assert_eq!(bus.thaw_bus(T0 + 5).await.unwrap(), 4);
            assert!(!bus.registry.is_frozen(BUS_FREEZE).await.unwrap());
            let late = ctl(&c, "bob", [6; 16], 1, 1, None, b"note", 2, T0 + 6);
            let r = bus
                .handle(
                    "send",
                    &request(&c, Args::Send { message: late }, 40, T0 + 6),
                    T0 + 6,
                    "t",
                )
                .await;
            assert!(r.ok && !held(&r), "{:?}", r.code());
            let inbox = bus.queue.peek("inbox:bob", 9, T0 + 6).await.unwrap();
            assert_eq!(inbox.len(), 6);
            assert_eq!(inbox[..5], [ids[4], ids[0], ids[1], ids[2], ids[3]]);
            assert!(bus.queue.peek("held:bob", 9, T0 + 6).await.unwrap().is_empty());
            assert!(bus.queue.peek(HELD_ALL, 9, T0 + 6).await.unwrap().is_empty());
            let released: Vec<_> = entries(&bus)
                .await
                .into_iter()
                .filter(|e| e.outcome == "released")
                .map(|e| e.msg.unwrap())
                .collect();
            assert_eq!(released, ids[..4].to_vec());
            // a second thaw is a no-op
            assert_eq!(bus.thaw_bus(T0 + 7).await.unwrap(), 0);
        });
    }

    /// Thaw moves each message with one store operation, so a thaw that fails part way and
    /// runs again delivers nothing twice, even when the recipient acked in between; and a
    /// message that reached the hold list after the switch cleared is still released.
    #[test]
    fn a_thaw_that_fails_part_way_delivers_once_and_strands_nothing() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.hook_modes.freeze = crate::hooks::Mode::Enforce;
            bus.freeze_bus().await.unwrap();
            let m1 = send_work(&mut bus, &a, 1, T0).await;
            let m2 = send_work(&mut bus, &a, 2, T0 + 1).await;
            // the first move lands, its `released` entry does not: the thaw stops there
            bus.ledger.fail_appends(1);
            assert!(bus.thaw_bus(T0 + 5).await.is_err());
            assert!(bus.registry.is_frozen(BUS_FREEZE).await.unwrap());
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0 + 5).await.unwrap(), vec![m1]);
            assert_eq!(bus.queue.peek(HELD_ALL, 9, T0 + 5).await.unwrap(), vec![m2]);
            assert_eq!(bus.queue.peek("held:bob", 9, T0 + 5).await.unwrap(), vec![m2]);
            // bob takes and acks it before the thaw runs again
            let got = bus.queue.claim("inbox:bob", "bob", 9, T0 + 6, 60).await.unwrap();
            assert_eq!(got.len(), 1);
            bus.queue.ack("inbox:bob", "bob", m1, 1).await.unwrap();
            assert_eq!(bus.thaw_bus(T0 + 7).await.unwrap(), 1);
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0 + 7).await.unwrap(), vec![m2]);
            assert!(!bus.registry.is_frozen(BUS_FREEZE).await.unwrap());

            // a send that read the switch as set, and whose hold append landed after the
            // thaw's last look and the clear: the state is a held entry on a thawed bus
            bus.freeze_bus().await.unwrap();
            let m3 = send_work(&mut bus, &a, 3, T0 + 8).await;
            bus.registry.set_frozen(BUS_FREEZE, false).await.unwrap();
            assert_eq!(bus.thaw_bus(T0 + 9).await.unwrap(), 1);
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0 + 9).await.unwrap(), vec![m2, m3]);
            for ch in [HELD_ALL, "held:bob"] {
                assert!(bus.queue.peek(ch, 9, T0 + 9).await.unwrap().is_empty(), "{ch}");
            }
        });
    }

    /// A held send whose own ledger entry failed is retried after the thaw released it and
    /// the recipient acked it: the retry finishes the send and does not hold or deliver it
    /// again, whatever the switch says at the retry.
    #[test]
    fn a_half_finished_held_send_retried_after_the_thaw_is_not_delivered_again() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.hook_modes.freeze = crate::hooks::Mode::Enforce;
            bus.freeze_bus().await.unwrap();
            let m = ctl(&a, "bob", [1; 16], 1, 1, None, b"note", 1, T0);
            bus.ledger.fail_appends(1);
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m.clone() }, 1, T0), T0, "t")
                .await;
            assert!(!r.ok);
            assert_eq!(bus.thaw_bus(T0 + 1).await.unwrap(), 1);
            let got = bus.queue.claim("inbox:bob", "bob", 9, T0 + 2, 60).await.unwrap();
            assert_eq!(got.len(), 1);
            bus.queue.ack("inbox:bob", "bob", got[0].msg_id, 1).await.unwrap();
            for frozen in [false, true] {
                if frozen {
                    bus.freeze_bus().await.unwrap();
                }
                let r = bus
                    .handle(
                        "send",
                        &request(&a, Args::Send { message: m.clone() }, 2 + frozen as u8, T0 + 3),
                        T0 + 3,
                        "t",
                    )
                    .await;
                assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
                assert!(!matches!(&r.body, Value::Map(m) if m.contains(&(int(4), Value::Bool(true)))));
                for ch in ["inbox:bob", "held:bob", HELD_ALL] {
                    assert!(bus.queue.peek(ch, 9, T0 + 3).await.unwrap().is_empty(), "{ch}");
                }
            }
        });
    }

    fn work_to_bob(who: &Id, n: u8, ts: i64) -> plasma_core_proto::Message {
        testkit::ctl_with(BUS, who, "bob", [n; 16], 1, 1, None, b"do it", n, ts, |h| {
            h.kind = plasma_core_proto::Kind::Request;
            h.deadline = Some(ts + 7200);
            h.refs = vec![("ask".into(), "A-135".into()), ("reply".into(), "inbox:alice".into())];
        })
    }

    /// Review M3 round 2, MUST A and SHOULD B. A held send finds the bus thawed after its
    /// hold append and releases itself; and a self-release that stopped after its mark and
    /// before the move is finished by the sender's retry, not left in the hold lists.
    #[test]
    fn a_held_send_on_a_thawed_bus_releases_itself_and_a_retry_finishes_a_cut_release() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.hook_modes.freeze = crate::hooks::Mode::Enforce;
            let held_flag = |r: &Response| matches!(&r.body, Value::Map(m) if m.contains(&(int(4), Value::Bool(true))));

            // 1. the hold appends land, the send's own entry does not; the switch clears
            //    with no thaw looking at the list again
            bus.freeze_bus().await.unwrap();
            let m1 = work_to_bob(&a, 1, T0);
            bus.ledger.fail_appends(1);
            let req = |n: u8, m: &plasma_core_proto::Message| request(&a, Args::Send { message: m.clone() }, n, T0);
            assert!(!bus.handle("send", &req(1, &m1), T0, "t").await.ok);
            let id1 = bus.queue.peek(HELD_ALL, 9, T0).await.unwrap()[0];
            bus.registry.set_frozen(BUS_FREEZE, false).await.unwrap();
            // the retry runs the self-release branch itself
            let r = bus.handle("send", &req(2, &m1), T0 + 1, "t").await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
            assert!(!held_flag(&r), "delivered, so not answered as held");
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0 + 1).await.unwrap(), vec![id1]);
            let es = entries(&bus).await;
            assert_eq!(
                es.iter()
                    .filter(|e| e.outcome == "released" && e.msg == Some(id1))
                    .count(),
                1
            );
            // held work is timed from its release
            assert!(bus.blobs.get(&watch_key("acc", &id1)).await.unwrap().is_some());

            // 2. the same, and the release stops after its mark and before the move (a
            //    store error inside release_one leaves exactly this)
            bus.freeze_bus().await.unwrap();
            let m2 = work_to_bob(&a, 2, T0 + 2);
            bus.ledger.fail_appends(1);
            assert!(!bus.handle("send", &req(3, &m2), T0 + 2, "t").await.ok);
            let id2 = bus.queue.peek(HELD_ALL, 9, T0 + 2).await.unwrap()[0];
            bus.registry.set_frozen(BUS_FREEZE, false).await.unwrap();
            bus.blobs.put(released_key(&id2), vec![1], None).await.unwrap();
            let r = bus.handle("send", &req(4, &m2), T0 + 3, "t").await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
            assert!(!held_flag(&r));
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0 + 3).await.unwrap(), vec![id1, id2]);
            for ch in [HELD_ALL, "held:bob"] {
                assert!(bus.queue.peek(ch, 9, T0 + 3).await.unwrap().is_empty(), "{ch}");
            }
            assert!(bus.blobs.get(&watch_key("acc", &id2)).await.unwrap().is_some());

            // 3. the move lands and its `released` entry does not: the retry answers ok
            //    and the message is in the inbox once
            bus.freeze_bus().await.unwrap();
            let m3 = work_to_bob(&a, 3, T0 + 4);
            bus.ledger.fail_appends(1);
            assert!(!bus.handle("send", &req(5, &m3), T0 + 4, "t").await.ok);
            let id3 = bus.queue.peek(HELD_ALL, 9, T0 + 4).await.unwrap()[0];
            bus.registry.set_frozen(BUS_FREEZE, false).await.unwrap();
            bus.ledger.fail_appends_after(1, 1);
            assert!(!bus.handle("send", &req(6, &m3), T0 + 5, "t").await.ok);
            let r = bus.handle("send", &req(7, &m3), T0 + 6, "t").await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
            assert!(!held_flag(&r));
            assert_eq!(
                bus.queue.peek("inbox:bob", 9, T0 + 6).await.unwrap(),
                vec![id1, id2, id3]
            );
            for ch in [HELD_ALL, "held:bob"] {
                assert!(bus.queue.peek(ch, 9, T0 + 6).await.unwrap().is_empty(), "{ch}");
            }
        });
    }

    /// Contract v5.2: a held entry whose envelope cannot be read is dropped at thaw, and the
    /// drop is a ledger entry, not a silent removal.
    #[test]
    fn an_unreadable_held_entry_is_dropped_on_the_record() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.hook_modes.freeze = crate::hooks::Mode::Enforce;
            bus.freeze_bus().await.unwrap();
            let ghost = [7u8; 32];
            bus.queue.enqueue(HELD_ALL, ghost, T0).await.unwrap();
            let m = send_work(&mut bus, &a, 1, T0 + 1).await;
            assert_eq!(bus.thaw_bus(T0 + 2).await.unwrap(), 1);
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0 + 2).await.unwrap(), vec![m]);
            assert!(bus.queue.peek(HELD_ALL, 9, T0 + 2).await.unwrap().is_empty());
            let es = entries(&bus).await;
            let dropped: Vec<_> = es.iter().filter(|e| e.outcome == "dropped").collect();
            assert_eq!(dropped.len(), 1);
            assert_eq!((dropped[0].ev, dropped[0].msg), (Ev::Send, Some(ghost)));
        });
    }

    /// Review M4 round 1, MUST 1. A timer entry with no mark (its start was cut between the
    /// two writes, or another instance is between them) is never removed bare: the sweep
    /// gives it the mark and the timer runs from there. It does not hold up a due entry
    /// behind it.
    #[test]
    fn the_sweep_finishes_a_timer_start_that_was_cut_and_never_drops_it() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            // a bare ack-timer entry ahead of everything, for a message nobody can read
            let ghost = [9u8; 32];
            bus.queue.enqueue(WATCH_ACK, ghost, T0).await.unwrap();
            let q = send_work(&mut bus, &a, 1, T0 + 2).await;
            // a pickup whose read-timer start stopped after the queue entry
            bus.queue.enqueue(WATCH_READ, q, T0 + 10).await.unwrap();

            assert_eq!(bus.sweep_timers(T0 + 20).await.unwrap(), (0, 0));
            assert_eq!(bus.queue.peek(WATCH_READ, 9, T0 + 20).await.unwrap(), vec![q]);
            assert_eq!(bus.queue.peek(WATCH_ACK, 9, T0 + 20).await.unwrap(), vec![ghost, q]);
            // the marks were written by the sweep, once: a later sweep does not move them
            assert_eq!(bus.sweep_timers(T0 + 30).await.unwrap(), (0, 0));
            let mark = bus.blobs.get(&watch_key("read", &q)).await.unwrap().unwrap();
            assert_eq!(mark, (T0 + 20).to_be_bytes().to_vec());

            // q's ack timer is due while the repaired ghost ahead of it is not
            assert_eq!(bus.sweep_timers(T0 + 2 + 1800).await.unwrap(), (1, 0));
            // the repaired read timer runs from the sweep that marked it
            assert_eq!(bus.sweep_timers(T0 + 20 + 3599).await.unwrap(), (0, 0));
            assert_eq!(bus.sweep_timers(T0 + 20 + 3600).await.unwrap(), (0, 1));
            assert_eq!(
                notices(&bus).await,
                [
                    ("about-stuck".to_string(), "inbox:alice".to_string(), q),
                    ("about-read_unacked".to_string(), "inbox:alice".to_string(), q),
                ]
            );
            // the ghost came due meanwhile and went without a notice: no envelope, no sender
            assert!(bus.queue.peek(WATCH_ACK, 9, T0 + 9000).await.unwrap().is_empty());
        });
    }

    /// Review M4 round 1, SHOULD 2. A refused ack does not answer the timers: the message
    /// is not acked, so its sender still hears that it is stuck.
    #[test]
    fn a_refused_ack_leaves_the_timers_running() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let q = send_work(&mut bus, &a, 1, T0).await;
            let p = bus
                .handle("pickup", &pickup_req(&b, 8, 10, T0 + 10), T0 + 10, "t")
                .await;
            assert_eq!(pickup_items(&p).len(), 1);
            let ak = Args::Ack {
                channel: Channel::Inbox,
                msg_id: q,
                delivery: 7,
            };
            assert!(!bus.handle("ack", &request(&b, ak, 11, T0 + 11), T0 + 11, "t").await.ok);
            assert_eq!(bus.sweep_timers(T0 + 1800).await.unwrap(), (1, 0));
        });
    }

    /// Warn mode: a frozen bus still delivers, and says what enforce would have held.
    #[test]
    fn warn_mode_freeze_delivers_and_flags() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.freeze_bus().await.unwrap();
            let m = ctl(&a, "bob", [1; 16], 1, 1, None, b"note", 1, T0);
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "t")
                .await;
            assert!(r.ok, "{:?}", r.code());
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0).await.unwrap().len(), 1);
            assert!(bus.queue.peek(HELD_ALL, 9, T0).await.unwrap().is_empty());
            assert_eq!(
                send_labels(&bus).await,
                vec![vec!["k-fyi".to_string(), "flag-bus_frozen".to_string()]]
            );
            let closed = bus.counters.closed(T0 + 60).await.unwrap();
            assert_eq!(closed.iter().filter(|c| c.1 == "would_hold").count(), 1, "{closed:?}");
        });
    }

    /// An exact retry answers from the stored response: no second entry, no second count.
    #[test]
    fn an_exact_retry_of_a_flagged_send_counts_once() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let m = testkit::ctl_with(BUS, &a, "bob", [1; 16], 1, 1, None, b"do it", 1, T0, |h| {
                h.kind = plasma_core_proto::Kind::Request;
            });
            for nonce in [10, 11] {
                let r = bus
                    .handle(
                        "send",
                        &request(&a, Args::Send { message: m.clone() }, nonce, T0),
                        T0,
                        "t",
                    )
                    .await;
                assert!(r.ok);
            }
            assert_eq!(send_labels(&bus).await.len(), 1);
            let closed = bus.counters.closed(T0 + 60).await.unwrap();
            // two checks flag the one send (no ask, no known type); the retry adds nothing
            assert_eq!(
                closed.iter().filter(|c| c.1 == "would_deny").map(|c| c.3).sum::<u64>(),
                2
            );
        });
    }

    /// A-135 cell 2 on the real send path. Ask A-135 gets its role record as signed groups;
    /// then an item goes from build to merge request. In warn everything is delivered and
    /// the label says what enforce would refuse; the records the check reads back are the
    /// ones it wrote through the blob store. In enforce the refusal carries the reason.
    #[test]
    fn the_role_check_reads_signed_groups_and_its_own_records() {
        block_on(async {
            let adm = admins();
            let (a, b, c) = (ident("alice", 1), ident("bob", 2), ident("carol", 3));
            let mut bus = bus_with(&adm, &[&a, &b, &c]).await;
            for (n, (role, who)) in [
                ("build", "alice"),
                ("mreq", "alice"),
                ("verdict", "bob"),
                ("qa", "carol"),
            ]
            .into_iter()
            .enumerate()
            {
                let e = RegEntry {
                    op: RegOp::Group,
                    subject: format!("group:a-135.{role}"),
                    body: Body::Group(plasma_core_proto::svc::GroupBody {
                        members: vec![who.into()],
                        mode: plasma_core_proto::svc::GroupMode::Broadcast,
                    }),
                    prev: None,
                    ts: T0 - 60,
                    by: vec!["admin0".into(), "admin1".into()],
                };
                let entry = sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
                let r = bus
                    .handle("admin", &request(&b, Args::Admin { entry }, 100 + n as u8, T0), T0, "t")
                    .await;
                assert!(r.ok, "{role}: {:?}", r.code());
            }
            let c1 = "1111111111111111111111111111111111111111";
            let c2 = "2222222222222222222222222222222222222222";
            let work = |from: &Id, n: u8, typ: &str, commit: &str| {
                let (typ, commit, reply) = (typ.to_string(), commit.to_string(), format!("inbox:{}", from.name));
                testkit::ctl_with(BUS, from, "bob", [n; 16], 1, 1, None, b"work", n, T0, |h| {
                    h.kind = plasma_core_proto::Kind::Request;
                    h.deadline = Some(T0 + 3600);
                    h.refs = vec![
                        ("ask".into(), "A-135".into()),
                        ("commit".into(), commit),
                        ("reply".into(), reply),
                        ("round".into(), "1".into()),
                        ("type".into(), typ),
                    ];
                })
            };
            // (sender, type, commit, the flag warn mode puts on it)
            let steps: [(&Id, &str, &str, Option<&str>); 7] = [
                (&a, "build", c1, None),
                (&a, "merge_request", c1, Some("flag-no_approve_for_commit")),
                (&a, "approve", c1, Some("flag-not_role_for_ask")),
                (&b, "approve", c1, None),
                (&a, "merge_request", c1, Some("flag-no_qa_pass_for_commit")),
                (&c, "qa_pass", c1, None),
                (&a, "merge_request", c1, None),
            ];
            for (n, (from, typ, commit, _)) in steps.iter().enumerate() {
                let n = n as u8 + 1;
                let m = work(from, n, typ, commit);
                let r = bus
                    .handle("send", &request(from, Args::Send { message: m }, n, T0), T0, "t")
                    .await;
                assert!(r.ok, "{typ}: {:?}", r.code());
            }
            // the group writes left registry records on the ledger, which are not plain entries
            let n = bus.ledger.head().await.unwrap().map_or(0, |(i, _)| i + 1);
            let flags: Vec<Option<String>> = bus
                .ledger
                .range(0, n)
                .await
                .unwrap()
                .into_iter()
                .filter_map(|(_, _, bytes)| ledger::parse(&bytes).ok().map(|p| p.1))
                .filter(|e| e.ev == Ev::Send)
                .map(|e| e.labels.into_iter().find(|x| x.starts_with("flag-")))
                .collect();
            let want: Vec<Option<String>> = steps.iter().map(|s| s.3.map(str::to_string)).collect();
            assert_eq!(flags, want);
            // warn never stops mail: all seven arrived
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0).await.unwrap().len(), 7);

            // enforce: a merge request for another commit is refused, with the reason
            bus.cfg.hook_modes.role_allowed = crate::hooks::Mode::Enforce;
            let m = work(&a, 8, "merge_request", c2);
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m }, 8, T0), T0, "t")
                .await;
            assert!(!r.ok);
            assert_eq!(r.detail().as_deref(), Some("no_approve_for_commit"));
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0).await.unwrap().len(), 7);
            // and the approved commit still goes through
            let m = work(&a, 9, "merge_request", c1);
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m }, 9, T0), T0, "t")
                .await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
        });
    }

    /// Two cells of one ask that review each other (the lead's ruling of 11-17): the role
    /// groups are read per cell, so alice builds cell 1 and gives the verdict on cell 2, bob
    /// the reverse, and neither may build on the other's cell.
    #[test]
    fn the_role_check_reads_role_groups_per_cell() {
        block_on(async {
            let adm = admins();
            let (a, b) = (ident("alice", 1), ident("bob", 2));
            let mut bus = bus_with(&adm, &[&a, &b]).await;
            let mut last: Option<(&str, [u8; 32])> = None;
            for (n, (group, who)) in [
                ("a-135.1.build", "alice"),
                ("a-135.1.verdict", "bob"),
                ("a-135.2.build", "bob"),
                ("a-135.2.verdict", "alice"),
                ("a-135.verdict", "carol"),
                // signed for dave, then signed again with no members: a retired group
                ("a-135.3.verdict", "dave"),
                ("a-135.3.verdict", ""),
            ]
            .into_iter()
            .enumerate()
            {
                let e = RegEntry {
                    op: RegOp::Group,
                    subject: format!("group:{group}"),
                    body: Body::Group(plasma_core_proto::svc::GroupBody {
                        members: who.split_whitespace().map(str::to_string).collect(),
                        mode: plasma_core_proto::svc::GroupMode::Broadcast,
                    }),
                    prev: last.filter(|l| l.0 == group).map(|l| l.1),
                    ts: T0 - 60 + n as i64,
                    by: vec!["admin0".into(), "admin1".into()],
                };
                let entry = sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
                last = Some((group, registry::entry_hash(&entry)));
                let r = bus
                    .handle("admin", &request(&b, Args::Admin { entry }, 100 + n as u8, T0), T0, "t")
                    .await;
                assert!(r.ok, "{group}: {:?}", r.code());
            }
            let c1 = "1111111111111111111111111111111111111111";
            let c2 = "2222222222222222222222222222222222222222";
            // (sender, cell, type, commit, the flag warn mode puts on it)
            let steps: [(&Id, &str, &str, &str, Option<&str>); 6] = [
                (&a, "1", "build", c1, None),
                (&b, "2", "build", c2, None),
                (&a, "2", "build", c1, Some("flag-not_role_for_ask")),
                (&b, "1", "approve", c1, None),
                (&a, "2", "approve", c2, None),
                (&a, "1", "approve", c1, Some("flag-not_role_for_ask")),
            ];
            for (n, (from, cell, typ, commit, _)) in steps.iter().enumerate() {
                let n = n as u8 + 1;
                let reply = format!("inbox:{}", from.name);
                let m = testkit::ctl_with(BUS, from, "bob", [n; 16], 1, 1, None, b"work", n, T0, |h| {
                    h.kind = plasma_core_proto::Kind::Request;
                    h.deadline = Some(T0 + 3600);
                    h.refs = vec![
                        ("ask".into(), "A-135".into()),
                        ("cell".into(), cell.to_string()),
                        ("commit".into(), commit.to_string()),
                        ("reply".into(), reply),
                        ("round".into(), "1".into()),
                        ("type".into(), typ.to_string()),
                    ];
                });
                let r = bus
                    .handle("send", &request(from, Args::Send { message: m }, n, T0), T0, "t")
                    .await;
                assert!(r.ok, "{typ}: {:?}", r.code());
            }
            // Through the real view (the bus reads it again at each request, so after the sends): an item group with no members does not take the role off
            // the cell; the ask-level holder stands. A cell's own group replaces the ask's.
            let at = |cell| crate::ask_hook::AskRoles::new(Some("A-135"), Some(cell), &bus.view().records);
            let holds = |cell, who| at(cell).holds(who, plasma_core_proto::ask_roles::Role::Verdict);
            assert!(holds("3", "carol") && !holds("3", "dave"));
            assert!(holds("1", "bob") && !holds("1", "carol"));
            let n = bus.ledger.head().await.unwrap().map_or(0, |(i, _)| i + 1);
            let flags: Vec<Option<String>> = bus
                .ledger
                .range(0, n)
                .await
                .unwrap()
                .into_iter()
                .filter_map(|(_, _, bytes)| ledger::parse(&bytes).ok().map(|p| p.1))
                .filter(|e| e.ev == Ev::Send)
                .map(|e| e.labels.into_iter().find(|x| x.starts_with("flag-")))
                .collect();
            let want: Vec<Option<String>> = steps.iter().map(|s| s.4.map(str::to_string)).collect();
            assert_eq!(flags, want);
        });
    }

    /// Enforce on the typed check: the untyped work message is refused with the frozen
    /// error code and the reason as detail, nothing is accepted, and the deny is on the ledger.
    #[test]
    fn enforce_refuses_an_untyped_work_message_with_the_reason() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.hook_modes.work_typed = crate::hooks::Mode::Enforce;
            let m = testkit::ctl_with(BUS, &a, "bob", [1; 16], 1, 1, None, b"do it", 1, T0, |h| {
                h.kind = plasma_core_proto::Kind::Request;
            });
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "t")
                .await;
            assert_eq!(r.code().as_deref(), Some("bad_header"));
            assert_eq!(r.detail().as_deref(), Some("untyped_work_no_ask"));
            assert_eq!(bus.queue.peek("inbox:bob", 9, T0).await.unwrap().len(), 0);
            assert!(send_labels(&bus).await.is_empty());
            // the step was not taken: the same step, typed, is accepted
            let ok = testkit::ctl_with(BUS, &a, "bob", [1; 16], 1, 1, None, b"do it", 2, T0, |h| {
                h.kind = plasma_core_proto::Kind::Request;
                h.deadline = Some(T0 + 3600);
                h.refs = vec![("ask".into(), "A-135".into()), ("reply".into(), "inbox:alice".into())];
            });
            assert!(
                bus.handle("send", &request(&a, Args::Send { message: ok }, 11, T0), T0, "t")
                    .await
                    .ok
            );
        });
    }

    /// F-244 (F-A): the counters of an authenticated sender (hook counters, `resign`) make no
    /// `deny_summary`; a real unauthenticated failure of the same minute still makes one, and
    /// the minute is cleared whole. What is on the ledger per message: in warn the `send`
    /// entry names the sender and carries the reason as a flag; in enforce the `deny` entry
    /// names the sender and the error code and carries the same `flag-` label (contract
    /// §1.4); the caller also gets the reason as the error detail.
    #[test]
    fn sender_counters_make_no_deny_summary_and_both_entries_carry_the_reason() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            let m = T0.div_euclid(60);
            let untyped = |salt: u8, n: u8| {
                testkit::ctl_with(BUS, &a, "bob", [salt; 16], 1, 1, None, b"do it", n, T0, |h| {
                    h.kind = plasma_core_proto::Kind::Request;
                })
            };
            // warn: delivered, flagged, counted would_deny under the sender's id: key
            let r = bus
                .handle(
                    "send",
                    &request(&a, Args::Send { message: untyped(1, 1) }, 10, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(r.ok, "{:?} {:?}", r.code(), r.detail());
            // enforce: refused, counted denied
            bus.cfg.hook_modes.work_typed = crate::hooks::Mode::Enforce;
            let r = bus
                .handle(
                    "send",
                    &request(&a, Args::Send { message: untyped(2, 2) }, 11, T0),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(r.detail().as_deref(), Some("untyped_work_no_ask"));
            // every sender counter, and one real unauthenticated failure, in the same minute
            for code in SENDER_COUNTERS {
                bus.counters.bump(m, code, &sender_key("alice")).await.unwrap();
            }
            bus.counters.bump(m, "bad_cbor", "x").await.unwrap();
            let closed = bus.counters.closed((m + 1) * 60).await.unwrap();
            // at least the one the bus counted and the one bumped here (another warn rule
            // may count the same message too)
            for code in ["would_deny", "denied"] {
                assert!(
                    closed.iter().any(|c| c.1 == code && c.2 == "id:alice" && c.3 >= 2),
                    "{code}: {closed:?}"
                );
            }

            let later = (m + 1) * 60 + 1;
            assert!(bus.flush_summaries(later).await.is_ok());
            let e = entries(&bus).await;
            let summaries: Vec<(&str, Option<u64>)> = e
                .iter()
                .filter(|x| x.ev == Ev::DenySummary)
                .map(|x| (x.outcome.as_str(), x.count))
                .collect();
            assert_eq!(summaries, [("bad_cbor", Some(1))], "only the real failure");
            assert!(
                bus.counters.closed((m + 2) * 60).await.unwrap().is_empty(),
                "minute cleared"
            );
            assert!(bus.flush_summaries(later + 1).await.is_ok());
            assert_eq!(entries(&bus).await.len(), e.len(), "a second flush adds nothing");

            // per message, warn: sender and reason are on the send entry
            let sends: Vec<&Entry> = e.iter().filter(|x| x.ev == Ev::Send).collect();
            assert_eq!(sends.len(), 1);
            assert_eq!(sends[0].actor, "alice");
            assert_eq!(sends[0].outcome, "ok");
            assert!(
                sends[0].labels.contains(&"flag-untyped_work_no_ask".to_string()),
                "{:?}",
                sends[0].labels
            );
            // per message, enforce: sender, error code, and the reason as the one flag label
            let denies: Vec<&Entry> = e.iter().filter(|x| x.ev == Ev::Deny).collect();
            assert_eq!(denies.len(), 1);
            assert_eq!(
                (denies[0].actor.as_str(), denies[0].outcome.as_str()),
                ("alice", "bad_header")
            );
            assert_eq!(denies[0].labels, ["flag-untyped_work_no_ask"], "{:?}", denies[0].labels);
        });
    }

    // ---- F-215: every registry-log entry is mapped; the scan finds it ----

    async fn mapped_at(bus: &TestBus, h: [u8; 32]) -> Option<u64> {
        bus.blobs
            .get(&index_key(&h))
            .await
            .unwrap()
            .map(|v| u64::from_be_bytes(v.try_into().unwrap()))
    }

    /// F-215 Q-A: a `registry` entry and a recover's `security` entry are both mapped to their
    /// ledger index; a fork's `security` entry, whose `ref` names a message, is not. The scan
    /// finds each by `ref`, honours its index bound, and reads the whole ledger for a miss.
    #[test]
    fn every_registry_log_entry_is_mapped_and_no_other_security_ref_is() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let c = ident("carol", 3);
            let a2 = ident("alice", 9);
            let mut bus = bus_with(&adm, &[&a, &b, &c]).await;
            // bob forks: a security entry with a ref, never mapped
            let txn = [4; 16];
            let m1 = ctl(&b, "alice", txn, 1, 1, None, b"one", 1, T0);
            assert!(
                bus.handle("send", &request(&b, Args::Send { message: m1 }, 10, T0), T0, "t")
                    .await
                    .ok
            );
            // the send's own mapping is lost (best effort), so nothing but the fork could map it
            let first = entries(&bus).await.into_iter().find(|e| e.ev == Ev::Send).unwrap();
            assert!(bus.blobs.lose(&index_key(&first.msg.unwrap())));
            let other = ctl(&b, "alice", txn, 1, 1, None, b"ONE", 2, T0 + 1);
            let r = bus
                .handle(
                    "send",
                    &request(&b, Args::Send { message: other }, 11, T0 + 1),
                    T0 + 1,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("fork"));
            // its ref names the earlier message; the fork entry must not map it to itself
            let all = entries(&bus).await;
            let i_fork = all.iter().position(|e| e.ev == Ev::Security).unwrap() as u64;
            let i_send = all.iter().position(|e| e.ev == Ev::Send).unwrap() as u64;
            let r = all[i_fork as usize].ref_.unwrap();
            assert_eq!(all[i_send as usize].msg, Some(r));
            assert_eq!(mapped_at(&bus, r).await, None, "a fork's ref is never mapped");
            // bob is frozen by his fork, so carol submits: alice is suspended (registry), then recovered under new keys (security)
            let enrol = registry::entry_hash(&bus.registry.entries("alice").await.unwrap().last().unwrap().1);
            let now = T0 + 10;
            let sus = Body::Suspend { reason: "lost".into() };
            let h_sus = admin_op(&mut bus, &adm, &c, "alice", sus, enrol, 12, now).await;
            let pop = make_pop(&a2.sk, "alice", &a2.kid, &kid_of(&a2.kem_cose), now + 1, BUS).unwrap();
            let rec = Body::Recover {
                sig_key: a2.sig_cose.clone(),
                kem_key: a2.kem_cose.clone(),
                pop,
                reason: "found".into(),
            };
            let h_rec = admin_op(&mut bus, &adm, &c, "alice", rec, h_sus, 13, now + 1).await;
            let all = entries(&bus).await;
            let at = |h: [u8; 32]| all.iter().position(|e| e.ref_ == Some(h)).map(|i| i as u64);
            let (i_sus, i_rec) = (at(h_sus).unwrap(), at(h_rec).unwrap());
            assert_eq!(all[i_sus as usize].ev, Ev::Registry);
            assert_eq!(all[i_rec as usize].ev, Ev::Security);
            assert_eq!(mapped_at(&bus, h_sus).await, Some(i_sus));
            assert_eq!(mapped_at(&bus, h_rec).await, Some(i_rec), "a recover is mapped (Q-A)");
            // the scan: found from the head, bounded by index, and a miss reads everything
            assert_eq!(bus.find_ref(&h_rec, Some(i_sus), None).await.unwrap().0, Some(i_rec));
            assert_eq!(
                bus.find_ref(&h_sus, Some(i_sus), None).await.unwrap(),
                (None, i_rec - i_sus)
            );
            assert_eq!(bus.find_ref(&h_sus, None, None).await.unwrap().0, Some(i_sus));
            let n = all.len() as u64;
            assert_eq!(bus.find_ref(&[0x5a; 32], None, None).await.unwrap(), (None, n));
            // the clock bound needs OLD_RUN older entries in a row, more than this ledger holds
            assert_eq!(
                bus.find_ref(&[0x5a; 32], None, Some(now + 1000)).await.unwrap(),
                (None, n)
            );
        });
    }

    /// F-215 cond 3: one attempt at a head that moved reports the move, writes nothing and
    /// maps nothing, so the repair can scan again instead of appending blind.
    #[test]
    fn a_single_append_at_a_moved_head_writes_nothing() {
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            bus.append(T0, Ev::Security, UNAUTHENTICATED, "registry_tamper", |_| {})
                .await
                .unwrap();
            let stale = bus.ledger.head().await.unwrap();
            let mut e = entries(&bus).await.remove(0);
            // another instance appends after this one read the head
            bus.append(T0, Ev::Security, UNAUTHENTICATED, "registry_tamper", |_| {})
                .await
                .unwrap();
            let n = entries(&bus).await.len();
            let key = [0x6b; 32];
            assert_eq!(bus.append_at(stale, &mut e, None, Some(key)).await.unwrap(), None);
            assert_eq!(entries(&bus).await.len(), n, "nothing written");
            assert_eq!(mapped_at(&bus, key).await, None, "nothing mapped");
            // at the real head the same entry goes in once, mapped
            let head = bus.ledger.head().await.unwrap();
            let i = bus.append_at(head, &mut e, None, Some(key)).await.unwrap().unwrap();
            assert_eq!((entries(&bus).await.len(), i), (n + 1, n as u64));
            assert_eq!(mapped_at(&bus, key).await, Some(i));
        });
    }

    // ---- A-119 identity: status and key changes bite on the very next request ----

    /// An admin-signed entry for `subject`, chained on `prev`, submitted by `via` at `now`.
    #[allow(clippy::too_many_arguments)]
    async fn admin_op(
        bus: &mut TestBus,
        adm: &Admins,
        via: &Id,
        subject: &str,
        body: Body,
        prev: [u8; 32],
        nonce: u8,
        now: i64,
    ) -> [u8; 32] {
        let e = testkit::admin_entry(BUS, adm, subject, body, prev, now);
        let r = bus
            .handle(
                "admin",
                &request(via, Args::Admin { entry: e.clone() }, nonce, now),
                now,
                "t",
            )
            .await;
        assert!(r.ok, "admin entry for {subject}: {r:?}");
        registry::entry_hash(&e)
    }

    async fn summary_code(bus: &mut TestBus, id: &Id, nonce: u8, ts: i64, now: i64) -> Option<String> {
        let r = bus
            .handle("inbox_summary", &request(id, Args::InboxSummary, nonce, ts), now, "t")
            .await;
        if r.ok { None } else { r.code() }
    }

    /// A-119 F1 (spec/protocol.md §7.4 key validity, §9.3): `authenticate` used to judge a
    /// revoked kid at the request `ts`, which the caller chooses, so a backdated request passed
    /// for up to 60 s.
    #[test]
    fn revoke_key_bites_on_the_next_request_even_when_ts_is_backdated() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus_with(&adm, &[&a, &b]).await;
            let head = registry::entry_hash(&bus.registry.entries("bob").await.unwrap().last().unwrap().1);
            let now = T0 + 10;
            let rk = Body::RevokeKey {
                kid: b.kid,
                reason: "stolen".into(),
            };
            admin_op(&mut bus, &adm, &a, "bob", rk, head, 1, now).await;
            assert_eq!(
                summary_code(&mut bus, &b, 2, now, now).await.as_deref(),
                Some("key_revoked")
            );
            // A thief holding the key picks the request ts. Any ts the freshness window still accepts
            // must be refused once the revocation is in the log, or revoke_key leaves a 60 s hole.
            assert_eq!(
                summary_code(&mut bus, &b, 3, now - 1, now).await.as_deref(),
                Some("key_revoked")
            );
            assert_eq!(
                summary_code(&mut bus, &b, 4, now - 59, now).await.as_deref(),
                Some("key_revoked")
            );
        });
    }

    /// A revoked key cannot send by any route (A-119 F1): bob rotates, the old key is then revoked.
    /// An envelope signed by the old key cannot ride a request signed by the new key (the two kids
    /// must match, `caller_mismatch`), and with the old key on both, backdated, it is `key_revoked`.
    /// So the envelope-kid check in `send.rs` is a second line; the request check is the one that bites.
    #[test]
    fn an_envelope_under_a_revoked_key_is_refused_whatever_its_ts() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let b2 = ident("bob", 22);
            let mut bus = bus_with(&adm, &[&a, &b]).await;
            let head = registry::entry_hash(&bus.registry.entries("bob").await.unwrap().last().unwrap().1);
            let now = T0 + 10;
            let pop = make_pop(&b2.sk, "bob", &b2.kid, &kid_of(&b.kem_cose), now, BUS).unwrap();
            let rot = RegEntry {
                op: RegOp::RotateSig,
                subject: "bob".into(),
                body: Body::RotateSig {
                    new_key: b2.sig_cose.clone(),
                    pop,
                },
                prev: Some(head),
                ts: now,
                by: vec!["bob".into(), "admin0".into(), "admin1".into()],
            };
            let rot = sign_entry(
                &rot,
                BUS,
                &[(&b.sk, b.kid), (&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)],
            )
            .unwrap();
            let r = bus
                .handle(
                    "admin",
                    &request(&b, Args::Admin { entry: rot.clone() }, 1, now),
                    now,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            let rk = Body::RevokeKey {
                kid: b.kid,
                reason: "stolen".into(),
            };
            admin_op(&mut bus, &adm, &a, "bob", rk, registry::entry_hash(&rot), 2, now).await;
            // the old key signed this envelope "five seconds before" the rotation
            let m = ctl(&b, "alice", [9; 16], 1, 1, None, b"hi", 3, now - 5);
            let r = bus
                .handle(
                    "send",
                    &request(&b2, Args::Send { message: m.clone() }, 4, now),
                    now,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("caller_mismatch"), "{r:?}");
            // the old key on the request too, request ts backdated to before the revocation
            let r = bus
                .handle("send", &request(&b, Args::Send { message: m }, 4, now - 5), now, "t")
                .await;
            assert_eq!(r.code().as_deref(), Some("key_revoked"), "{r:?}");
            // the new key sends normally
            let m = ctl(&b2, "alice", [9; 16], 1, 1, None, b"hi", 5, now);
            let r = bus
                .handle("send", &request(&b2, Args::Send { message: m }, 6, now), now, "t")
                .await;
            assert!(r.ok, "{r:?}");
        });
    }

    /// F-005: an entry's ts picks the admin set that judges it, so the bus refuses a ts ahead of
    /// its clock and one whose admin set is no longer in force. admin1 is removed (t = 1, admin0 alone); a record
    /// back-dated to before the removal and signed by both old admins is refused, though the
    /// old set would have passed it; the same record dated now under the new set is accepted.
    #[test]
    fn a_registry_entry_ts_is_held_to_the_bus_clock_and_the_current_admin_set() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let mut bus = bus_with(&adm, &[&a]).await;
            let enrol = |id: &Id, ts: i64| enrol_entry(&adm, id, ts);
            let d = ident("dave", 4);
            // more than the window ahead: stale_ts, nothing written
            let r = bus
                .handle(
                    "enrol",
                    &request(
                        &a,
                        Args::Enrol {
                            entry: enrol(&d, T0 + 61),
                        },
                        1,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("stale_ts"), "{r:?}");
            // §9.1 write rule (Q2-03): an hour old is outside the ±60 s window, even under the
            // same admin set, so staged signing has a minute, not an hour
            let erin = ident("erin", 5);
            let r = bus
                .handle(
                    "enrol",
                    &request(
                        &a,
                        Args::Enrol {
                            entry: enrol(&erin, T0 - 3600),
                        },
                        2,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("stale_ts"), "an hour-old entry: {r:?}");
            // 30 s old, inside the window, under the same admin set: accepted
            let r = bus
                .handle(
                    "enrol",
                    &request(
                        &a,
                        Args::Enrol {
                            entry: enrol(&erin, T0 - 30),
                        },
                        6,
                        T0,
                    ),
                    T0,
                    "t",
                )
                .await;
            assert!(
                r.ok,
                "an old ts inside the window under the same admin set is accepted: {r:?}"
            );
            // admin1 is removed at T0 (both old admins sign the change, t of the old set)
            let head = registry::entry_hash(&adm.bootstrap);
            let change = RegEntry {
                op: RegOp::Admins,
                subject: registry::SUBJECT_ADMINS.into(),
                body: Body::Admins {
                    roster: None,
                    t: 1,
                    members: vec![registry::Admin {
                        id: "admin0".into(),
                        sig_key: adm.a0.sig_cose.clone(),
                    }],
                },
                prev: Some(head),
                ts: T0,
                by: vec!["admin0".into(), "admin1".into()],
            };
            let change = sign_entry(&change, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
            let r = bus
                .handle("admin", &request(&a, Args::Admin { entry: change }, 3, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
            // back-dated 10 s, inside the window, signed by admin0 + the removed admin1
            let back = enrol(&d, T0 - 10);
            let r = bus
                .handle(
                    "enrol",
                    &request(&a, Args::Enrol { entry: back }, 4, T0 + 5),
                    T0 + 5,
                    "t",
                )
                .await;
            assert_eq!(
                r.code().as_deref(),
                Some("stale_ts"),
                "a removed admin back-dated a record: {r:?}"
            );
            assert!(
                bus.registry.entries("dave").await.unwrap().is_empty(),
                "a refused entry is never written"
            );
            // dated now, admin0 alone: the current set (t = 1) accepts it
            let pop = make_pop(&d.sk, "dave", &d.kid, &kid_of(&d.kem_cose), T0 + 5, BUS).unwrap();
            let now = RegEntry {
                op: RegOp::Enrol,
                subject: "dave".into(),
                body: Body::Enrol {
                    sig_key: d.sig_cose.clone(),
                    kem_key: d.kem_cose.clone(),
                    att: vec![0],
                    pop,
                },
                prev: None,
                ts: T0 + 5,
                by: vec!["admin0".into()],
            };
            let now = sign_entry(&now, BUS, &[(&adm.a0.sk, adm.a0.kid)]).unwrap();
            let r = bus
                .handle(
                    "enrol",
                    &request(&a, Args::Enrol { entry: now }, 5, T0 + 5),
                    T0 + 5,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
        });
    }

    /// Q3-01: an entry dated before the first admin set's `since` has no admin set to judge it.
    /// It is refused as stale_ts at the enrol call site and never written; it is not judged by
    /// the first set by default. One second later, at the bootstrap's own ts, it is accepted.
    /// Both run with the bus clock (and alice's enrolment) at the bootstrap, so the §9.1 ±60 s
    /// window is not what refuses the first one.
    #[test]
    fn an_entry_dated_before_the_bootstrap_has_no_admin_set() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let boot_ts = T0 - 86_400;
            let mut bus = testkit::bus_with(BUS, &adm, &[&a], boot_ts, boot_ts - 3600).await;
            let d = ident("dave", 4);
            let r = bus
                .handle(
                    "enrol",
                    &request(
                        &a,
                        Args::Enrol {
                            entry: enrol_entry(&adm, &d, boot_ts - 1),
                        },
                        1,
                        boot_ts,
                    ),
                    boot_ts,
                    "t",
                )
                .await;
            assert_eq!(r.code().as_deref(), Some("stale_ts"), "{r:?}");
            assert!(
                bus.registry.entries("dave").await.unwrap().is_empty(),
                "a refused entry is never written"
            );
            let r = bus
                .handle(
                    "enrol",
                    &request(
                        &a,
                        Args::Enrol {
                            entry: enrol_entry(&adm, &d, boot_ts),
                        },
                        2,
                        boot_ts,
                    ),
                    boot_ts,
                    "t",
                )
                .await;
            assert!(r.ok, "at the bootstrap's since the first set judges it: {r:?}");
        });
    }

    /// F-005 C1 (architect): a back-dated admin change would re-judge entries already
    /// written. xavier's enrol (ts T0 - 20, both old admins) is written at T0 - 15; a change
    /// removing admin1 dated T0 - 30, or dated exactly T0 - 20, is refused as stale_ts with
    /// nothing written, and the enrol still verifies. The same change dated after it is accepted.
    #[test]
    fn a_back_dated_admin_change_is_refused_and_written_entries_still_verify() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let mut bus = bus_with(&adm, &[&a]).await;
            let x = ident("xavier", 6);
            let r = bus
                .handle(
                    "enrol",
                    &request(
                        &a,
                        Args::Enrol {
                            entry: enrol_entry(&adm, &x, T0 - 20),
                        },
                        1,
                        T0 - 15,
                    ),
                    T0 - 15,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            let head = registry::entry_hash(&adm.bootstrap);
            let removal = |ts: i64| {
                let e = RegEntry {
                    op: RegOp::Admins,
                    subject: registry::SUBJECT_ADMINS.into(),
                    body: Body::Admins {
                        roster: None,
                        t: 1,
                        members: vec![registry::Admin {
                            id: "admin0".into(),
                            sig_key: adm.a0.sig_cose.clone(),
                        }],
                    },
                    prev: Some(head),
                    ts,
                    by: vec!["admin0".into(), "admin1".into()],
                };
                sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap()
            };
            for (n, ts) in [(2u8, T0 - 30), (3, T0 - 20)] {
                let r = bus
                    .handle(
                        "admin",
                        &request(&a, Args::Admin { entry: removal(ts) }, n, T0),
                        T0,
                        "t",
                    )
                    .await;
                assert_eq!(r.code().as_deref(), Some("stale_ts"), "admin change at {ts}: {r:?}");
                assert_eq!(
                    bus.registry.entries(registry::SUBJECT_ADMINS).await.unwrap().len(),
                    1,
                    "a refused admin change is never written"
                );
            }
            // xavier's enrol still verifies against the admin chain the bus holds
            let chain: Vec<Vec<u8>> = bus
                .registry
                .entries(registry::SUBJECT_ADMINS)
                .await
                .unwrap()
                .into_iter()
                .map(|(_, b)| b)
                .collect();
            let sets = registry::verify_admins_chain(&chain, &bus.cfg.bootstrap_pin, BUS).unwrap();
            let xs: Vec<Vec<u8>> = bus
                .registry
                .entries("xavier")
                .await
                .unwrap()
                .into_iter()
                .map(|(_, b)| b)
                .collect();
            assert!(registry::verify_subject_chain("xavier", &xs, &sets, BUS).is_ok());
            // dated after the newest entry, the same removal is accepted
            let r = bus
                .handle(
                    "admin",
                    &request(&a, Args::Admin { entry: removal(T0) }, 4, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&a, Args::InboxSummary, 5, T0 + 1),
                    T0 + 1,
                    "t",
                )
                .await;
            assert!(r.ok, "the registry still verifies after the change: {r:?}");
        });
    }

    // ---- F-215 (R): a registry-log write the ledger missed is repaired on the next view ----

    /// The ledger's `recovered` entries, with their indexes. Every caller also checks the
    /// writer-side rule of protocol §10.1: the label is the last one, appears once, and only on a
    /// `registry` or `security` entry with a non-null `ref` (architect on e76b616: readers stay lenient).
    async fn recovered(bus: &TestBus) -> Vec<(u64, Entry)> {
        let out: Vec<(u64, Entry)> = entries(bus)
            .await
            .into_iter()
            .enumerate()
            .filter(|(_, e)| e.labels.iter().any(|l| l == RECOVERED_LABEL))
            .map(|(i, e)| (i as u64, e))
            .collect();
        for (i, e) in &out {
            let n = e.labels.iter().filter(|l| *l == RECOVERED_LABEL).count();
            assert_eq!(n, 1, "entry {i}: {e:?}");
            assert_eq!(e.labels.last().map(String::as_str), Some(RECOVERED_LABEL), "entry {i}");
            assert!(matches!(e.ev, Ev::Registry | Ev::Security), "entry {i}: {e:?}");
            assert!(e.ref_.is_some() && e.claimed.is_none(), "entry {i}: {e:?}");
        }
        out
    }

    async fn reg_head(bus: &TestBus, subject: &str) -> [u8; 32] {
        registry::entry_hash(&bus.registry.entries(subject).await.unwrap().last().unwrap().1)
    }

    /// [`admin_op`] that may fail: the response and the entry's hash.
    #[allow(clippy::too_many_arguments)]
    async fn admin_try(
        bus: &mut TestBus,
        adm: &Admins,
        via: &Id,
        subject: &str,
        body: Body,
        prev: [u8; 32],
        nonce: u8,
        now: i64,
    ) -> (Response, [u8; 32]) {
        let e = testkit::admin_entry(BUS, adm, subject, body, prev, now);
        let r = bus
            .handle(
                "admin",
                &request(via, Args::Admin { entry: e.clone() }, nonce, now),
                now,
                "t",
            )
            .await;
        (r, registry::entry_hash(&e))
    }

    /// Any op: here, the request that makes the bus read its view.
    async fn served(bus: &mut TestBus, id: &Id, nonce: u8, now: i64) -> Response {
        bus.handle("inbox_summary", &request(id, Args::InboxSummary, nonce, now), now, "t")
            .await
    }

    /// An entry straight into the registry with no ledger entry: a write whose append was lost.
    async fn unledgered(bus: &mut TestBus, subject: &str, e: Vec<u8>, prev: Option<[u8; 32]>) -> [u8; 32] {
        let h = registry::entry_hash(&e);
        bus.registry.append_entry(subject, h, e, prev).await.unwrap();
        h
    }

    fn suspend() -> Body {
        Body::Suspend { reason: "lost".into() }
    }

    fn recover(a2: &Id, now: i64) -> Body {
        Body::Recover {
            sig_key: a2.sig_cose.clone(),
            kem_key: a2.kem_cose.clone(),
            pop: make_pop(&a2.sk, "alice", &a2.kid, &kid_of(&a2.kem_cose), now, BUS).unwrap(),
            reason: "found".into(),
        }
    }

    /// F-215 test 1: the ledger refuses the entry after the registry took the write. The caller
    /// is told `store_unavailable`; the next op appends exactly one `recovered` entry, mapped,
    /// by the entry's first signer, and is served. Later views add nothing (repair twice).
    #[test]
    fn a_registry_write_the_ledger_missed_is_recovered_once_on_the_next_op() {
        block_on(async {
            let adm = admins();
            let (a, b, c) = (ident("alice", 1), ident("bob", 2), ident("carol", 3));
            let mut bus = bus_with(&adm, &[&a, &b, &c]).await;
            let enrol = reg_head(&bus, "alice").await;
            let now = T0 + 10;
            bus.ledger.fail_appends(1);
            let (r, h) = admin_try(&mut bus, &adm, &c, "alice", suspend(), enrol, 1, now).await;
            assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
            assert_eq!(reg_head(&bus, "alice").await, h, "the registry took it");
            assert!(entries(&bus).await.is_empty(), "the ledger did not");
            assert_eq!(mapped_at(&bus, h).await, None);
            let r = served(&mut bus, &b, 2, now + 1).await;
            assert!(r.ok, "{r:?}");
            let all = entries(&bus).await;
            assert_eq!(all.len(), 1, "{all:?}");
            let e = &all[0];
            assert_eq!(
                (
                    e.ev,
                    e.actor.as_str(),
                    e.outcome.as_str(),
                    e.ref_,
                    e.ts,
                    e.claimed.as_deref()
                ),
                (Ev::Registry, "admin0", "ok", Some(h), now + 1, None)
            );
            assert_eq!(e.labels, ["op-suspend", "subject-alice", RECOVERED_LABEL]);
            assert_eq!(mapped_at(&bus, h).await, Some(0));
            for k in 0..3 {
                assert!(served(&mut bus, &b, 3 + k, now + 2 + i64::from(k)).await.ok);
            }
            assert_eq!(entries(&bus).await.len(), 1, "a repaired head is not repaired again");
            // the write itself stands: alice is suspended
            assert!(!served(&mut bus, &a, 9, now + 9).await.ok);
            assert_eq!(recovered(&bus).await.len(), 1);
        });
    }

    /// F-032: a flush that failed part way is run again from the start, and the entries it
    /// already wrote are not written twice. The minute's counters are cleared only once all
    /// of its entries are in.
    #[test]
    fn a_flush_that_failed_part_way_writes_each_summary_once() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let mut bus = bus_with(&adm, &[&a]).await;
            let m = T0.div_euclid(60);
            // two failures in minute m; a key this code cannot read still counts
            bus.counters.bump(m, "bad_cbor", "x").await.unwrap();
            bus.counters.bump(m, "bad_sig", "y").await.unwrap();
            let later = (m + 1) * 60 + 1;
            let summaries = |e: Vec<Entry>| -> Vec<String> {
                e.into_iter()
                    .filter(|x| x.ev == Ev::DenySummary)
                    .map(|x| x.outcome)
                    .collect()
            };
            bus.ledger.fail_appends_after(1, 1);
            assert!(bus.flush_summaries(later).await.is_err(), "the second append failed");
            assert_eq!(summaries(entries(&bus).await).len(), 1, "the first one is in");
            assert!(bus.flush_summaries(later).await.is_ok());
            let mut got = summaries(entries(&bus).await);
            got.sort();
            assert_eq!(got, ["bad_cbor", "bad_sig"], "each code once");
            assert!(bus.flush_summaries(later + 1).await.is_ok());
            assert_eq!(summaries(entries(&bus).await).len(), 2, "a cleared minute adds nothing");
        });
    }

    /// F-215 test 2: the entry is in the ledger and only its mapping was lost. The mapping is
    /// put back at the same index and nothing is appended.
    #[test]
    fn a_lost_mapping_is_put_back_with_no_new_entry() {
        block_on(async {
            let adm = admins();
            let (a, b, c) = (ident("alice", 1), ident("bob", 2), ident("carol", 3));
            let mut bus = bus_with(&adm, &[&a, &b, &c]).await;
            let enrol = reg_head(&bus, "alice").await;
            let h = admin_op(&mut bus, &adm, &c, "alice", suspend(), enrol, 1, T0 + 10).await;
            let i = mapped_at(&bus, h).await.unwrap();
            let n = entries(&bus).await.len();
            assert!(bus.blobs.lose(&index_key(&h)));
            assert!(served(&mut bus, &b, 2, T0 + 11).await.ok);
            assert_eq!(mapped_at(&bus, h).await, Some(i));
            assert_eq!(entries(&bus).await.len(), n);
            assert!(recovered(&bus).await.is_empty());
        });
    }

    /// F-215 test 3: while the ledger still refuses, every op is refused (fail closed) and no
    /// `recovered` entry is half made; once it takes appends, the next op repairs.
    #[test]
    fn a_ledger_that_still_fails_is_refused_every_time_then_repaired() {
        block_on(async {
            let adm = admins();
            let (a, b, c) = (ident("alice", 1), ident("bob", 2), ident("carol", 3));
            let mut bus = bus_with(&adm, &[&a, &b, &c]).await;
            let enrol = reg_head(&bus, "alice").await;
            let now = T0 + 10;
            bus.ledger.fail_appends(1000);
            let (r, h) = admin_try(&mut bus, &adm, &c, "alice", suspend(), enrol, 1, now).await;
            assert_eq!(r.code().as_deref(), Some("store_unavailable"));
            for k in 0..3u8 {
                let r = served(&mut bus, &b, 2 + k, now + 1 + i64::from(k)).await;
                assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
            }
            assert!(entries(&bus).await.is_empty());
            assert_eq!(mapped_at(&bus, h).await, None);
            bus.ledger.fail_appends(0);
            assert!(served(&mut bus, &b, 7, now + 7).await.ok);
            let rec = recovered(&bus).await;
            assert_eq!((rec.len(), rec[0].1.ref_), (1, Some(h)));
        });
    }

    /// F-215: a recover the ledger missed may also have missed its unfreeze (registry_write
    /// orders it before the ledger). Its repair is a `security` entry and lifts the freeze.
    #[test]
    fn a_recovered_recover_lifts_the_freeze() {
        block_on(async {
            let adm = admins();
            let (a, b, c, a2) = (ident("alice", 1), ident("bob", 2), ident("carol", 3), ident("alice", 9));
            let mut bus = bus_with(&adm, &[&a, &b, &c]).await;
            let enrol = reg_head(&bus, "alice").await;
            let now = T0 + 10;
            let h_sus = admin_op(&mut bus, &adm, &c, "alice", suspend(), enrol, 1, now).await;
            bus.registry.set_frozen("alice", true).await.unwrap();
            bus.ledger.fail_appends(1);
            let (r, h_rec) = admin_try(&mut bus, &adm, &c, "alice", recover(&a2, now + 1), h_sus, 2, now + 1).await;
            assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
            // as if the write's own unfreeze had failed too
            bus.registry.set_frozen("alice", true).await.unwrap();
            let r = served(&mut bus, &a2, 3, now + 2).await;
            assert!(r.ok, "{r:?}");
            assert!(!bus.registry.is_frozen("alice").await.unwrap());
            let rec = recovered(&bus).await;
            assert_eq!(rec.len(), 1);
            let e = &rec[0].1;
            assert_eq!((e.ev, e.ref_, e.actor.as_str()), (Ev::Security, Some(h_rec), "admin0"));
            assert_eq!(e.labels, ["op-recover", "subject-alice", RECOVERED_LABEL]);
            assert_eq!(mapped_at(&bus, h_rec).await, Some(rec[0].0));
        });
    }

    /// F-215: when the scan finds the recover's entry, only its mapping was lost and its unfreeze
    /// ran; a freeze set since is a later fork's and stands.
    #[test]
    fn a_found_recover_does_not_lift_a_later_freeze() {
        block_on(async {
            let adm = admins();
            let (a, b, c, a2) = (ident("alice", 1), ident("bob", 2), ident("carol", 3), ident("alice", 9));
            let mut bus = bus_with(&adm, &[&a, &b, &c]).await;
            let enrol = reg_head(&bus, "alice").await;
            let now = T0 + 10;
            let h_sus = admin_op(&mut bus, &adm, &c, "alice", suspend(), enrol, 1, now).await;
            let h_rec = admin_op(&mut bus, &adm, &c, "alice", recover(&a2, now + 1), h_sus, 2, now + 1).await;
            let i = mapped_at(&bus, h_rec).await.unwrap();
            assert!(bus.blobs.lose(&index_key(&h_rec)));
            bus.registry.set_frozen("alice", true).await.unwrap();
            let n = entries(&bus).await.len();
            assert!(served(&mut bus, &b, 3, now + 2).await.ok);
            assert_eq!((mapped_at(&bus, h_rec).await, entries(&bus).await.len()), (Some(i), n));
            assert!(bus.registry.is_frozen("alice").await.unwrap());
            assert_eq!(
                served(&mut bus, &a2, 4, now + 3).await.code().as_deref(),
                Some("identity_frozen")
            );
            assert!(recovered(&bus).await.is_empty());
        });
    }

    /// A ledger that, on its first append, first takes `inject` (another instance's entries, in
    /// order) and then reports the conflict they cause.
    #[derive(Default)]
    struct RaceLedger {
        inner: plasma_core_store::mem::MemLedger,
        inject: Option<Vec<(plasma_core_store::Hash, Vec<u8>)>>,
    }

    impl RaceLedger {
        async fn race(&mut self) -> Result<(), StoreError> {
            if let Some(v) = self.inject.take() {
                for (h, b) in v {
                    let head = self.inner.head().await?.map(|x| x.1);
                    self.inner.append(head, h, b).await?;
                }
                return Err(StoreError::CasConflict);
            }
            Ok(())
        }
    }

    impl LedgerStore for RaceLedger {
        async fn head(&self) -> Result<Option<(u64, plasma_core_store::Hash)>, StoreError> {
            self.inner.head().await
        }
        async fn append(
            &mut self,
            expected_head: Option<plasma_core_store::Hash>,
            entry_hash: plasma_core_store::Hash,
            entry_bytes: Vec<u8>,
        ) -> Result<u64, StoreError> {
            self.race().await?;
            self.inner.append(expected_head, entry_hash, entry_bytes).await
        }
        async fn append_pair(
            &mut self,
            expected_head: Option<plasma_core_store::Hash>,
            first: (plasma_core_store::Hash, Vec<u8>),
            second: (plasma_core_store::Hash, Vec<u8>),
        ) -> Result<u64, StoreError> {
            self.race().await?;
            self.inner.append_pair(expected_head, first, second).await
        }
        async fn append_advancing(
            &mut self,
            expected_head: Option<plasma_core_store::Hash>,
            entry: (plasma_core_store::Hash, Vec<u8>),
            slot: &str,
            epoch: u64,
        ) -> Result<u64, StoreError> {
            self.race().await?;
            self.inner.append_advancing(expected_head, entry, slot, epoch).await
        }
        async fn get(&self, index: u64) -> Result<Option<(plasma_core_store::Hash, Vec<u8>)>, StoreError> {
            self.inner.get(index).await
        }
        async fn range_page(
            &self,
            from: u64,
            to: u64,
        ) -> Result<Vec<(u64, plasma_core_store::Hash, Vec<u8>)>, StoreError> {
            self.inner.range_page(from, to).await
        }
        async fn checkpoint(&self) -> Result<Option<Vec<u8>>, StoreError> {
            self.inner.checkpoint().await
        }
        async fn active_fence(&self) -> Result<Option<(String, u64)>, StoreError> {
            self.inner.active_fence().await
        }
        async fn fence_flipback_at(&self) -> Result<Option<i64>, StoreError> {
            self.inner.fence_flipback_at().await
        }
        async fn set_checkpoint(&mut self, expected_prev: Option<Vec<u8>>, note: Vec<u8>) -> Result<(), StoreError> {
            self.inner.set_checkpoint(expected_prev, note).await
        }
    }

    /// The other instance's ledger entries, in order.
    type Theirs = Vec<(plasma_core_store::Hash, Vec<u8>)>;

    /// A registry that, right after its first entry append, lands `early` (another
    /// instance's entries) on the shared ledger: the other instance's repair then comes before
    /// this instance reads the ledger head at all, so this instance sees no conflict.
    #[derive(Default)]
    struct RaceRegistry {
        inner: MemRegistry,
        early: Option<(plasma_core_store::mem::MemLedger, Theirs)>,
    }

    impl KeyStore for RaceRegistry {
        async fn key_put_once(&mut self, akid: &[u8; 16], blob: Vec<u8>) -> Result<(), StoreError> {
            self.inner.key_put_once(akid, blob).await
        }
        async fn key_get(&self, akid: &[u8; 16]) -> Result<Option<StoredKey>, StoreError> {
            self.inner.key_get(akid).await
        }
        async fn key_shred(&mut self, akid: &[u8; 16]) -> Result<(), StoreError> {
            self.inner.key_shred(akid).await
        }
    }

    impl RegistryStore for RaceRegistry {
        async fn append_entry(
            &mut self,
            subject: &str,
            entry_hash: plasma_core_store::Hash,
            entry_bytes: Vec<u8>,
            prev: Option<plasma_core_store::Hash>,
        ) -> Result<(), StoreError> {
            self.inner.append_entry(subject, entry_hash, entry_bytes, prev).await?;
            if let Some((mut l, v)) = self.early.take() {
                for (h, b) in v {
                    let head = l.head().await?.map(|x| x.1);
                    l.append(head, h, b).await?;
                }
            }
            Ok(())
        }
        async fn entries(&self, subject: &str) -> Result<Vec<(plasma_core_store::Hash, Vec<u8>)>, StoreError> {
            self.inner.entries(subject).await
        }
        async fn put_state(
            &mut self,
            subject: &str,
            state_bytes: Vec<u8>,
            derived_from: plasma_core_store::Hash,
        ) -> Result<(), StoreError> {
            self.inner.put_state(subject, state_bytes, derived_from).await
        }
        async fn get_state(&self, subject: &str) -> Result<Option<(Vec<u8>, plasma_core_store::Hash)>, StoreError> {
            self.inner.get_state(subject).await
        }
        async fn subjects(&self) -> Result<Vec<String>, StoreError> {
            self.inner.subjects().await
        }
        async fn set_frozen(&mut self, identity: &str, frozen: bool) -> Result<(), StoreError> {
            self.inner.set_frozen(identity, frozen).await
        }
        async fn is_frozen(&self, identity: &str) -> Result<bool, StoreError> {
            self.inner.is_frozen(identity).await
        }
    }

    type RaceBus = Bus<
        plasma_core_store::mem::MemQueue,
        plasma_core_store::mem::MemBlob,
        plasma_core_store::mem::MemPayload,
        RaceLedger,
        MemCounter,
        RaceRegistry,
    >;

    /// When the other instance's entries land: at this instance's first ledger append (a CAS
    /// conflict), or before this instance reads the ledger head (no conflict; writer only).
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum When {
        AtAppend,
        BeforeHead,
    }

    /// The registry-log write the race is about: a suspend of alice, or a first `group:qa`
    /// record (a paired kind: a `registry` entry and its role_change).
    fn race_write(adm: &Admins, alice_enrol: [u8; 32], paired: bool) -> (&'static str, Vec<u8>, Option<[u8; 32]>) {
        if !paired {
            let e = testkit::admin_entry(BUS, adm, "alice", suspend(), alice_enrol, T0 + 10);
            return ("alice", e, Some(alice_enrol));
        }
        let e = RegEntry {
            op: RegOp::Group,
            subject: "group:qa".into(),
            body: Body::Group(plasma_core_proto::svc::GroupBody {
                members: vec!["alice".into(), "bob".into()],
                mode: plasma_core_proto::svc::GroupMode::Broadcast,
            }),
            prev: None,
            ts: T0 + 10,
            by: vec!["admin0".into(), "admin1".into()],
        };
        let bytes = sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
        ("group:qa", bytes, None)
    }

    /// How the write reaches the bus under test.
    #[derive(Clone, Copy, PartialEq)]
    enum Via {
        /// the registry took it and the ledger did not; a later op repairs it
        Repair,
        /// an `admin` request: this instance is the writer
        Write,
    }

    /// alice and bob from the bootstrap, then the write `via` the given path at T0 + 11, with
    /// `inject` (the other instance's entries) landing at this instance's first ledger append.
    /// Returns the bus, the write's hash, and the ledger's entries.
    async fn race_run(
        inject: Option<(Theirs, When)>,
        paired: bool,
        via: Via,
    ) -> (
        RaceBus,
        [u8; 32],
        Vec<(u64, plasma_core_store::Hash, Vec<u8>)>,
        Response,
    ) {
        let adm = admins();
        let (a, b) = (ident("alice", 1), ident("bob", 2));
        let mut reg = MemRegistry::default();
        let mut cfg = Config::new(BUS, registry::entry_hash(&adm.bootstrap));
        for (s, e) in [
            (registry::SUBJECT_ADMINS, adm.bootstrap.clone()),
            ("alice", enrol_entry(&adm, &a, T0 - 3600)),
            ("bob", enrol_entry(&adm, &b, T0 - 3600)),
        ] {
            cfg.bootstrap_exempt.push(registry::entry_hash(&e));
            reg.append_entry(s, registry::entry_hash(&e), e, None).await.unwrap();
        }
        let enrol = registry::entry_hash(&reg.entries("alice").await.unwrap()[0].1);
        let (subject, w, prev) = race_write(&adm, enrol, paired);
        let h = registry::entry_hash(&w);
        if via == Via::Repair {
            reg.append_entry(subject, h, w.clone(), prev).await.unwrap();
        }
        let ledger = RaceLedger::default();
        let (at_append, early) = match inject {
            Some((v, When::AtAppend)) => (Some(v), None),
            Some((v, When::BeforeHead)) => (None, Some((ledger.inner.share(), v))),
            None => (None, None),
        };
        let mut bus = Bus::new(
            cfg,
            SigningKey::from_bytes(&[0xee; 32]),
            (
                plasma_core_store::mem::MemQueue::with_epoch(T0 - 3600),
                plasma_core_store::mem::MemBlob::default(),
                plasma_core_store::mem::MemPayload::default(),
                RaceLedger {
                    inject: at_append,
                    ..ledger
                },
                MemCounter::default(),
                RaceRegistry { inner: reg, early },
            ),
        );
        let now = T0 + 11;
        let (op, args) = match via {
            Via::Repair => ("inbox_summary", Args::InboxSummary),
            Via::Write => ("admin", Args::Admin { entry: w }),
        };
        let r = bus.handle(op, &request(&b, args, 1, now), now, "t").await;
        let n = bus.ledger.inner.head().await.unwrap().map_or(0, |x| x.0 + 1);
        let all = bus.ledger.inner.range(0, n).await.unwrap();
        (bus, h, all, r)
    }

    /// F-215 cond 3 and review round 1, the races: another instance's repair records the write
    /// before this instance's ledger append. This instance is a second repairer, or the writer
    /// itself (its registry append done, its ledger append not yet), and the other instance's
    /// entries land at this instance's CAS (a conflict, so it scans again) or before this
    /// instance reads the ledger head at all (no conflict: the scan before the first attempt
    /// finds them). Each time one entry and one paired half carry ref h, the other instance's
    /// `recovered` ones, and h is mapped to it. The twin run makes the other instance's
    /// entries: the same keys, clock and stores sign the same bytes.
    #[test]
    fn a_write_raced_by_a_repair_is_recorded_once() {
        block_on(async {
            for paired in [false, true] {
                let (_, h, theirs, r) = race_run(None, paired, Via::Repair).await;
                assert!(r.ok, "{r:?}");
                assert_eq!(theirs.len(), if paired { 2 } else { 1 }, "paired {paired}");
                let first = ledger::parse(&theirs[0].2).unwrap().1;
                assert_eq!(first.ref_, Some(h));
                assert!(first.labels.iter().any(|l| l == "recovered"), "{:?}", first.labels);
                let inject: Vec<_> = theirs.iter().map(|(_, h, b)| (*h, b.clone())).collect();
                for (via, when) in [
                    (Via::Repair, When::AtAppend),
                    (Via::Write, When::AtAppend),
                    (Via::Write, When::BeforeHead),
                ] {
                    let (bus, h2, all, r) = race_run(Some((inject.clone(), when)), paired, via).await;
                    let case = format!("paired {paired}, writer {}, {when:?}", via == Via::Write);
                    assert!(r.ok, "{case}: {r:?}");
                    assert_eq!(h2, h, "{case}");
                    assert!(bus.ledger.inject.is_none(), "{case}: the race ran");
                    assert!(bus.registry.early.is_none(), "{case}: the race ran");
                    let hashes =
                        |v: &[(u64, plasma_core_store::Hash, Vec<u8>)]| v.iter().map(|x| x.1).collect::<Vec<_>>();
                    assert_eq!(
                        hashes(&all),
                        hashes(&theirs),
                        "{case}: only the other instance's entries"
                    );
                    let at = bus.blobs.get(&index_key(&h)).await.unwrap();
                    assert_eq!(at, Some(0u64.to_be_bytes().to_vec()), "{case}: and it is mapped");
                }
            }
        });
    }

    /// F-215, security note 2: a broken entry inside the writer's scan window (here: landed
    /// after its registry append) fails the write closed. The caller gets `store_unavailable`
    /// with no scan detail (the F-166 MED; the detail goes to stderr), nothing is appended and
    /// nothing is mapped. The next op's reconcile then refuses the same way until it is handled.
    #[test]
    fn a_broken_entry_in_the_writers_scan_window_fails_the_write_closed() {
        block_on(async {
            let junk = b"not a signed ledger entry".to_vec();
            let early = vec![(ledger::entry_hash(&junk), junk)];
            let (bus, h, all, r) = race_run(Some((early, When::BeforeHead)), false, Via::Write).await;
            assert!(!r.ok, "{r:?}");
            assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
            assert_eq!(r.detail().as_deref(), Some("ledger"), "no scan detail to the caller");
            assert_eq!(all.len(), 1, "only the junk entry: nothing appended");
            assert_eq!(bus.blobs.get(&index_key(&h)).await.unwrap(), None, "nothing mapped");
        });
    }

    /// F-215 D2 tests (a), (b): a fresh bus repairs nothing, and a later entry on a bootstrap
    /// subject (its prev exempt) is written and mapped the normal way.
    #[test]
    fn a_fresh_bus_and_a_bootstrap_subjects_later_entry_need_no_repair() {
        block_on(async {
            let adm = admins();
            let (a, b, c) = (ident("alice", 1), ident("bob", 2), ident("carol", 3));
            let mut bus = bus_with(&adm, &[&a, &b, &c]).await;
            assert!(served(&mut bus, &a, 1, T0).await.ok);
            assert!(entries(&bus).await.is_empty(), "(a) nothing written");
            let enrol = reg_head(&bus, "alice").await;
            let h = admin_op(&mut bus, &adm, &c, "alice", suspend(), enrol, 2, T0 + 10).await;
            assert!(served(&mut bus, &b, 3, T0 + 11).await.ok);
            let all = entries(&bus).await;
            assert_eq!(all.len(), 1);
            assert_eq!(mapped_at(&bus, h).await, Some(0), "(b) mapped by its write");
            assert!(recovered(&bus).await.is_empty());
        });
    }

    /// F-215 D2 tests (c), (d): an unmapped head outside the bootstrap is recovered: dave's
    /// enrol, a first entry (the clock-bound scan), and an entry on alice after her exempt
    /// bootstrap enrol (the whole-ledger scan).
    #[test]
    fn an_unmapped_head_outside_the_bootstrap_is_recovered_first_entry_or_not() {
        block_on(async {
            let adm = admins();
            let (a, b, d) = (ident("alice", 1), ident("bob", 2), ident("dave", 4));
            let mut bus = bus_with(&adm, &[&a, &b]).await;
            let now = T0 + 10;
            let e = enrol_entry(&adm, &d, now);
            let by0 = registry::parse_entry(&e).unwrap().1.by[0].clone();
            let h_d = unledgered(&mut bus, "dave", e, None).await;
            let enrol = reg_head(&bus, "alice").await;
            let sus = testkit::admin_entry(BUS, &adm, "alice", suspend(), enrol, now);
            let h_a = unledgered(&mut bus, "alice", sus, Some(enrol)).await;
            assert!(served(&mut bus, &b, 1, now + 1).await.ok);
            let rec = recovered(&bus).await;
            assert_eq!(rec.len(), 2, "{rec:?}");
            let of = |h: [u8; 32]| rec.iter().find(|(_, e)| e.ref_ == Some(h)).unwrap().clone();
            let (i_d, e_d) = of(h_d);
            assert_eq!((e_d.ev, e_d.actor.as_str()), (Ev::Registry, by0.as_str()));
            assert_eq!(e_d.labels, ["op-enrol", "subject-dave", RECOVERED_LABEL]);
            let (i_a, e_a) = of(h_a);
            assert_eq!(e_a.labels, ["op-suspend", "subject-alice", RECOVERED_LABEL]);
            assert_eq!(
                (mapped_at(&bus, h_d).await, mapped_at(&bus, h_a).await),
                (Some(i_d), Some(i_a))
            );
            // dave is enrolled; served again, nothing more
            assert!(served(&mut bus, &d, 2, now + 2).await.ok);
            assert_eq!(recovered(&bus).await.len(), 2);
        });
    }

    /// admins t = 1 of admin0, admin1: one good signature meets the threshold, so only the
    /// every-signer rule can refuse an entry whose other signature fails.
    fn admins_t1() -> Admins {
        let mut adm = admins();
        let e = RegEntry {
            op: RegOp::Admins,
            subject: registry::SUBJECT_ADMINS.into(),
            body: Body::Admins {
                roster: None,
                t: 1,
                members: [&adm.a0, &adm.a1]
                    .iter()
                    .map(|m| registry::Admin {
                        id: m.name.into(),
                        sig_key: m.sig_cose.clone(),
                    })
                    .collect(),
            },
            prev: None,
            ts: T0 - 86_400,
            by: vec!["admin0".into(), "admin1".into()],
        };
        adm.bootstrap = sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
        adm
    }

    /// F-215: a head that does not verify is never repaired: `registry_tamper`, no
    /// `recovered`. A tampered byte (forged); the first-listed signer's signature by the wrong key
    /// with the threshold still met (cond 8: the actor would be a signer nobody verified); and a
    /// bad signature on an entry whose hash is in the exempt set (cond 7: exempt skips the
    /// mapping, never the check).
    #[test]
    fn a_head_that_does_not_verify_is_refused_and_never_recovered() {
        block_on(async {
            for case in ["forged", "cond8", "cond7"] {
                let adm = admins_t1();
                let (a, b) = (ident("alice", 1), ident("bob", 2));
                let mut bus = bus_with(&adm, &[&a, &b]).await;
                let enrol = reg_head(&bus, "alice").await;
                let e = RegEntry {
                    op: RegOp::Suspend,
                    subject: "alice".into(),
                    body: suspend(),
                    prev: Some(enrol),
                    ts: T0 + 10,
                    by: vec!["admin0".into(), "admin1".into()],
                };
                let good = [(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)];
                let wrong = [(&adm.a1.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)];
                let mut bytes = sign_entry(&e, BUS, if case == "cond8" { &wrong } else { &good }).unwrap();
                if case != "cond8" {
                    let k = bytes.len() - 3;
                    bytes[k] ^= 1;
                }
                if case == "cond7" {
                    bus.cfg.bootstrap_exempt.push(registry::entry_hash(&bytes));
                }
                unledgered(&mut bus, "alice", bytes, Some(enrol)).await;
                let r = served(&mut bus, &b, 1, T0 + 11).await;
                assert_eq!(r.code().as_deref(), Some("registry_tamper"), "{case}: {r:?}");
                assert!(recovered(&bus).await.is_empty(), "{case}");
            }
        });
    }

    /// F-215 Q-B: a head whose prev was written before F-215 (in the ledger, never mapped) has
    /// its prev found once by a whole-ledger scan and mapped, then is repaired after it.
    #[test]
    fn an_unmapped_prev_in_the_ledger_is_backfilled_then_the_head_repaired() {
        block_on(async {
            let adm = admins();
            let (a, b, c, a2) = (ident("alice", 1), ident("bob", 2), ident("carol", 3), ident("alice", 9));
            let mut bus = bus_with(&adm, &[&a, &b, &c]).await;
            let enrol = reg_head(&bus, "alice").await;
            let now = T0 + 10;
            let h_sus = admin_op(&mut bus, &adm, &c, "alice", suspend(), enrol, 1, now).await;
            let i = mapped_at(&bus, h_sus).await.unwrap();
            assert!(bus.blobs.lose(&index_key(&h_sus)), "as written before F-215");
            let rec = testkit::admin_entry(BUS, &adm, "alice", recover(&a2, now + 1), h_sus, now + 1);
            let h_rec = unledgered(&mut bus, "alice", rec, Some(h_sus)).await;
            assert!(served(&mut bus, &b, 2, now + 2).await.ok);
            assert_eq!(mapped_at(&bus, h_sus).await, Some(i), "the prev is backfilled");
            let got = recovered(&bus).await;
            assert_eq!(got.len(), 1);
            assert!(got[0].0 > i && got[0].1.ref_ == Some(h_rec));
            assert_eq!(mapped_at(&bus, h_rec).await, Some(got[0].0));
        });
    }

    /// F-215 Q-B, fail closed: a head whose prev is in no ledger entry has no index to scan
    /// from, so every op is refused and nothing is written (the backfill tool's case).
    #[test]
    fn an_unmapped_prev_in_no_ledger_entry_fails_closed() {
        block_on(async {
            let adm = admins();
            let (a, b, a2) = (ident("alice", 1), ident("bob", 2), ident("alice", 9));
            let mut bus = bus_with(&adm, &[&a, &b]).await;
            let enrol = reg_head(&bus, "alice").await;
            let now = T0 + 10;
            let sus = testkit::admin_entry(BUS, &adm, "alice", suspend(), enrol, now);
            let h_sus = unledgered(&mut bus, "alice", sus, Some(enrol)).await;
            let rec = testkit::admin_entry(BUS, &adm, "alice", recover(&a2, now + 1), h_sus, now + 1);
            unledgered(&mut bus, "alice", rec, Some(h_sus)).await;
            for k in 0..2u8 {
                let r = served(&mut bus, &b, 1 + k, now + 2 + i64::from(k)).await;
                assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
            }
            assert!(entries(&bus).await.is_empty());
        });
    }

    /// F-215 find_ref: the clock bound needs [`OLD_RUN`] older entries in a row, so older entries
    /// interleaved with a newer one never stop it; a run of OLD_RUN does (the accepted
    /// residual). A `security` entry matches only with `op-recover`.
    #[test]
    fn find_ref_stops_only_after_old_run_older_entries_and_matches_security_only_as_recover() {
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            let (h, h2) = ([0x77; 32], [0x78; 32]);
            bus.append(T0, Ev::Registry, "admin0", "ok", |e| e.ref_ = Some(h))
                .await
                .unwrap();
            for ts in std::iter::repeat_n(T0 - 1000, (OLD_RUN - 1) as usize)
                .chain([T0 + 5])
                .chain(std::iter::repeat_n(T0 - 1000, (OLD_RUN - 1) as usize))
            {
                bus.append(ts, Ev::Security, UNAUTHENTICATED, "registry_tamper", |_| {})
                    .await
                    .unwrap();
            }
            assert_eq!(bus.find_ref(&h, None, Some(T0)).await.unwrap().0, Some(0));
            for _ in 0..OLD_RUN {
                bus.append(T0 - 1000, Ev::Security, UNAUTHENTICATED, "registry_tamper", |_| {})
                    .await
                    .unwrap();
            }
            assert_eq!(bus.find_ref(&h, None, Some(T0)).await.unwrap(), (None, OLD_RUN));
            // a security entry naming h2 without op-recover is not its entry; with it, it is
            bus.append(T0, Ev::Security, "admin0", "ok", |e| {
                e.ref_ = Some(h2);
                e.labels = vec!["op-suspend".into()];
            })
            .await
            .unwrap();
            assert_eq!(bus.find_ref(&h2, None, None).await.unwrap().0, None);
            let i = bus
                .append(T0, Ev::Security, "admin0", "ok", |e| {
                    e.ref_ = Some(h2);
                    e.labels = vec!["op-recover".into()];
                })
                .await
                .unwrap();
            assert_eq!(bus.find_ref(&h2, None, None).await.unwrap().0, Some(i));
        });
    }

    /// F-215 measurement (e): the whole-ledger scan (Q-B backfill, no floor and no clock bound)
    /// costs one signature check per entry. Not a gate: run with `--release -- --ignored
    /// --nocapture`; it prints the per-entry cost at S2 size and above, for the design doc.
    #[test]
    #[ignore = "measurement, not a gate"]
    fn measure_find_ref_whole_ledger_scan() {
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            let miss = [0x5a; 32];
            let mut n = 0u64;
            for target in [27u64, 1_000, 10_000, 50_000] {
                while n < target {
                    bus.append(T0, Ev::Security, UNAUTHENTICATED, "registry_tamper", |_| {})
                        .await
                        .unwrap();
                    n += 1;
                }
                let t = std::time::Instant::now();
                let (found, read) = bus.find_ref(&miss, None, None).await.unwrap();
                let el = t.elapsed();
                assert_eq!((found, read), (None, n));
                println!(
                    "F-215 (e): whole scan n={n} took {:.3} ms, {:.2} us/entry",
                    el.as_secs_f64() * 1e3,
                    el.as_secs_f64() * 1e6 / n as f64
                );
            }
        });
    }

    /// F-215, security: an admins bootstrap with t = 0 is refused even when its hash is the
    /// pinned, exempt bootstrap: exempt never skips the 1 <= t <= members check, so the bus
    /// serves nothing and recovers nothing.
    #[test]
    fn an_exempt_pinned_bootstrap_with_t_zero_is_refused() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            // the bootstrap is t = 2; set its "t" value byte to 0 (sign_entry would refuse it)
            let mut boot = adm.bootstrap.clone();
            let at: Vec<usize> = boot
                .windows(3)
                .enumerate()
                .filter(|(_, w)| *w == [0x61, 0x74, 0x02])
                .map(|(i, _)| i)
                .collect();
            assert_eq!(at.len(), 1, "one \"t\": 2 in the bootstrap");
            boot[at[0] + 2] = 0x00;
            assert!(registry::parse_entry(&boot).is_err(), "t = 0 does not parse");
            let h = registry::entry_hash(&boot);
            let mut reg = MemRegistry::default();
            reg.append_entry(registry::SUBJECT_ADMINS, h, boot, None).await.unwrap();
            let e = enrol_entry(&adm, &a, T0 - 3600);
            let mut cfg = Config::new(BUS, h);
            cfg.bootstrap_exempt = vec![h, registry::entry_hash(&e)];
            reg.append_entry("alice", registry::entry_hash(&e), e, None)
                .await
                .unwrap();
            let mut bus: TestBus = Bus::new(
                cfg,
                SigningKey::from_bytes(&[0xee; 32]),
                (
                    plasma_core_store::mem::MemQueue::with_epoch(T0 - 3600),
                    plasma_core_store::mem::MemBlob::default(),
                    plasma_core_store::mem::MemPayload::default(),
                    plasma_core_store::mem::MemLedger::default(),
                    MemCounter::default(),
                    reg,
                ),
            );
            let r = served(&mut bus, &a, 1, T0).await;
            assert!(!r.ok, "{r:?}");
            assert!(recovered(&bus).await.is_empty());
        });
    }

    // ---- F-215 cond 6: the bootstrap anchor ----------------------------------------------

    fn refused_unavailable(r: Result<(), Response>) {
        let e = r.expect_err("refused");
        assert_eq!(e.code().as_deref(), Some("store_unavailable"), "{e:?}");
    }

    #[test]
    fn cond6_first_start_writes_the_anchor() {
        block_on(async {
            let a = ident("alice", 1);
            let mut bus = bus(&[&a]).await;
            bus.anchor_bootstrap(T0).await.unwrap();
            let e = entries(&bus).await;
            assert_eq!(e.len(), 1);
            assert_eq!(
                (e[0].i, e[0].ev, e[0].actor.as_str(), e[0].outcome.as_str()),
                (0, Ev::Security, UNAUTHENTICATED, BOOTSTRAP_ANCHOR)
            );
            assert_eq!(e[0].ref_, Some(bootstrap_digest(&bus.cfg.bootstrap_exempt)));
            // a later start with the same set is a no-op, and the bus serves
            bus.anchor_bootstrap(T0 + 1).await.unwrap();
            assert_eq!(entries(&bus).await.len(), 1);
            let r = bus
                .handle(
                    "inbox_summary",
                    &request(&a, Args::InboxSummary, 1, T0 + 1),
                    T0 + 1,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            // the anchor is never a recover's entry, whatever its ref
            assert_eq!(bus.find_ref(&e[0].ref_.unwrap(), None, None).await.unwrap().0, None);
        });
    }

    #[test]
    fn cond6_a_later_start_with_another_set_is_refused() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a]).await;
            bus.anchor_bootstrap(T0).await.unwrap();
            let pinned = bus.cfg.bootstrap_exempt.clone();
            // one added entry
            bus.cfg
                .bootstrap_exempt
                .push(registry::entry_hash(&enrol_entry(&admins(), &b, T0 - 3600)));
            refused_unavailable(bus.anchor_bootstrap(T0 + 1).await);
            // one entry dropped, and the same set in another order
            bus.cfg.bootstrap_exempt = pinned[..1].to_vec();
            refused_unavailable(bus.anchor_bootstrap(T0 + 1).await);
            bus.cfg.bootstrap_exempt = pinned.iter().rev().copied().collect();
            refused_unavailable(bus.anchor_bootstrap(T0 + 1).await);
            // nothing written by a refusal; the pinned set still starts
            assert_eq!(entries(&bus).await.len(), 1);
            bus.cfg.bootstrap_exempt = pinned;
            bus.anchor_bootstrap(T0 + 2).await.unwrap();
        });
    }

    #[test]
    fn cond6_a_later_start_with_the_anchor_missing_is_refused() {
        block_on(async {
            let a = ident("alice", 1);
            let mut first = bus(&[&a]).await;
            // a ledger begun before cond 6: entry 0 is some other entry
            first
                .append(T0, Ev::Security, UNAUTHENTICATED, "registry_tamper", |_| {})
                .await
                .unwrap();
            refused_unavailable(first.anchor_bootstrap(T0 + 1).await);
            assert_eq!(entries(&first).await.len(), 1);
            // an entry with outcome `bootstrap` in any other shape cannot be written at all:
            // another kind, a claimed name (legal on this kind) or labels (architect NIT), or not at 0
            let right = bootstrap_digest(&first.cfg.bootstrap_exempt);
            type Bend = fn(&mut Entry);
            let shapes: [(Ev, Bend); 3] = [
                (Ev::Deny, |_| {}),
                (Ev::Security, |e| e.claimed = Some("alice".into())),
                (Ev::Security, |e| e.labels = vec!["x".into()]),
            ];
            for (ev, bend) in shapes {
                let mut b = bus(&[&a]).await;
                let r = b
                    .append(T0, ev, UNAUTHENTICATED, BOOTSTRAP_ANCHOR, |e| {
                        e.ref_ = Some(right);
                        bend(e)
                    })
                    .await;
                assert!(r.is_err(), "{ev:?}");
                assert!(entries(&b).await.is_empty());
            }
            let r = first
                .append(T0 + 1, Ev::Security, UNAUTHENTICATED, BOOTSTRAP_ANCHOR, |e| {
                    e.ref_ = Some(right)
                })
                .await;
            assert!(r.is_err(), "an anchor at i 1");
            assert_eq!(entries(&first).await.len(), 1);
        });
    }

    /// architect NIT 1: a head that is not empty with entry 0 unreadable is refused as a missing
    /// anchor (retry 5), never retried 8 times and mislabelled as head contention.
    #[test]
    fn cond6_entry_0_missing_with_a_head_is_refused_not_contention() {
        block_on(async {
            let adm = admins();
            let mut reg = MemRegistry::default();
            reg.append_entry(
                registry::SUBJECT_ADMINS,
                registry::entry_hash(&adm.bootstrap),
                adm.bootstrap.clone(),
                None,
            )
            .await
            .unwrap();
            let mut bus = Bus::new(
                Config::new(BUS, registry::entry_hash(&adm.bootstrap)),
                SigningKey::from_bytes(&[0xee; 32]),
                (
                    plasma_core_store::mem::MemQueue::with_epoch(T0 - 3600),
                    plasma_core_store::mem::MemBlob::default(),
                    plasma_core_store::mem::MemPayload::default(),
                    DownLedger::default(),
                    MemCounter::default(),
                    reg,
                ),
            );
            bus.anchor_bootstrap(T0).await.unwrap();
            bus.ledger.hide0 = true;
            let e = bus.anchor_bootstrap(T0 + 1).await.expect_err("refused");
            let dbg = format!("{e:?}");
            assert_eq!(e.code().as_deref(), Some("store_unavailable"), "{dbg}");
            assert!(dbg.contains("bootstrap anchor") && !dbg.contains("contention"), "{dbg}");
            // nothing written by the refusal
            assert_eq!(bus.ledger.inner.head().await.unwrap().map(|x| x.0), Some(0));
        });
    }

    /// §6.4 table, `off`: the old form is routed and the audited form is `bad_header` (C1 a).
    #[test]
    fn audit_off_routes_the_old_form_and_refuses_the_audited_one() {
        let (r, _) = audited_send(AuditMode::Off, &[AKID], direct());
        assert!(r.ok, "{r:?}");
        let (r, e) = audited_send(AuditMode::Off, &[AKID], framed(AKID, &sorted(RKID, AKID)));
        refused_with(&r, "bad_header");
        assert!(e.iter().all(|x| x.ev != Ev::Send), "nothing accepted");
    }

    /// C1 b, the downgrade: under `required` a sealed send without its auditor wrap is refused.
    #[test]
    fn audit_required_refuses_the_old_form() {
        let (r, e) = audited_send(AuditMode::Required, &[AKID], direct());
        refused_with(&r, "audit_required");
        assert!(e.iter().all(|x| x.ev != Ev::Send), "nothing accepted");
    }

    /// A `msg` with `enc` stripped is refused by header validation (`bad_header`), which runs
    /// before the audit check, so a sealed body cannot pass as plaintext to dodge `required`.
    #[test]
    fn a_msg_with_enc_stripped_is_bad_header_before_the_audit_check() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.audit_mode = AuditMode::Required;
            bus.audit_akids = vec![AKID];
            bus.registry.key_put_once(&AKID, vec![1]).await.unwrap();
            let (enc, body) = direct();
            let m = testkit::strip_enc(BUS, &a, testkit::msg(BUS, &a, "bob", [5; 16], enc, &body, 1, T0));
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "192.0.2.1")
                .await;
            refused_with(&r, "bad_header");
            assert!(entries(&bus).await.iter().all(|x| x.ev != Ev::Send), "nothing accepted");
        })
    }

    /// `accept` still routes the old form, so recipients on old signers keep working.
    #[test]
    fn audit_accept_routes_the_old_form() {
        let (r, e) = audited_send(AuditMode::Accept, &[AKID], direct());
        assert!(r.ok, "{r:?}");
        let send = e.iter().find(|x| x.ev == Ev::Send).unwrap();
        assert!(
            !send.labels.iter().any(|l| l.starts_with("aud-")),
            "no aud- label on an unaudited send: {:?}",
            send.labels
        );
    }

    /// `accept` is a canary: a framed send whose sender or recipient is outside `audit_canary` is
    /// refused at the door (a recipient on an old signer would dead-letter it); `required`
    /// ignores the set.
    #[test]
    fn audit_accept_refuses_a_frame_outside_the_canary() {
        for canary in [vec![], vec!["alice"], vec!["bob"]] {
            let r = block_on(async {
                let a = ident("alice", 1);
                let b = ident("bob", 2);
                let mut bus = bus(&[&a, &b]).await;
                bus.cfg.audit_mode = AuditMode::Accept;
                bus.cfg.audit_canary = canary.iter().map(|s| s.to_string()).collect();
                bus.audit_akids = vec![AKID];
                bus.registry.key_put_once(&AKID, vec![1]).await.unwrap();
                let (enc, body) = framed(AKID, &sorted(RKID, AKID));
                let m = testkit::msg(BUS, &a, "bob", [5; 16], enc, &body, 1, T0);
                bus.handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "192.0.2.1")
                    .await
            });
            refused_with(&r, "bad_header");
        }
        // the old form is still routed for anyone in `accept`, canary or not
        let (r, _) = audited_send(AuditMode::Accept, &[AKID], direct());
        assert!(r.ok, "{r:?}");
    }

    /// A usage report already fills all MAX_LABELS fact slots (k, ask, type and five totals).
    /// Sealed for an auditor, it must still make a ledger entry the encoder takes: the role
    /// check leaves the `aud-` label its slot, so the send is accepted with exactly MAX_LABELS.
    #[test]
    fn an_audited_usage_report_keeps_the_send_entry_within_max_labels() {
        block_on(async {
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus(&[&a, &b]).await;
            bus.cfg.audit_mode = AuditMode::Accept;
            bus.cfg.audit_canary = ["alice".to_string(), "bob".to_string()].into();
            bus.audit_akids = vec![AKID];
            bus.registry.key_put_once(&AKID, vec![1]).await.unwrap();
            let (enc, body) = framed(AKID, &sorted(RKID, AKID));
            let m = testkit::msg_with(BUS, &a, "bob", [5; 16], enc, &body, 1, T0, |h| {
                h.kind = plasma_core_proto::Kind::Fyi;
                h.refs = [
                    ("ask", "A-135"),
                    ("cr", "0"),
                    ("cw", "7"),
                    ("in", "1500"),
                    ("m", "fable-5.2"),
                    ("out", "20"),
                    ("type", "usage"),
                ]
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .to_vec();
            });
            let r = bus
                .handle("send", &request(&a, Args::Send { message: m }, 10, T0), T0, "t")
                .await;
            assert!(r.ok, "{:?}", r.code());
            let e = entries(&bus).await;
            let send = e.iter().find(|x| x.ev == Ev::Send).expect("a send entry");
            assert_eq!(send.labels.len(), ledger::MAX_LABELS, "{:?}", send.labels);
            assert_eq!(send.labels.last(), Some(&ledger::aud_label(&AKID)), "{:?}", send.labels);
            assert_eq!(&send.labels[..3], ["k-fyi", "ask-a-135", "type-usage"]);
        })
    }

    /// A well-formed audited send is accepted in both modes, with the `aud-` hint label.
    #[test]
    fn a_well_formed_audited_send_is_accepted_and_labelled() {
        for mode in [AuditMode::Accept, AuditMode::Required] {
            let (r, e) = audited_send(mode, &[AKID], framed(AKID, &sorted(RKID, AKID)));
            assert!(r.ok, "{mode:?}: {r:?}");
            let send = e.iter().find(|x| x.ev == Ev::Send).unwrap();
            // the role check's labels first, then the audit label last
            assert_eq!(send.labels.last(), Some(&ledger::aud_label(&AKID)), "{:?}", send.labels);
            assert_eq!(send.labels.iter().filter(|l| l.starts_with("aud-")).count(), 1);
            assert!(send.labels.iter().all(|l| l.len() <= ledger::MAX_LABEL));
        }
    }

    /// The akid must be in the current set; a retiring key still counts; none is fail-closed.
    #[test]
    fn an_audited_send_to_an_unknown_auditor_key_is_auditor_mismatch() {
        let other = [0xb2; 16];
        let (r, _) = audited_send(AuditMode::Required, &[other], framed(AKID, &sorted(RKID, AKID)));
        refused_with(&r, "auditor_mismatch");
        let (r, _) = audited_send(AuditMode::Required, &[], framed(AKID, &sorted(RKID, AKID)));
        refused_with(&r, "auditor_mismatch");
        let (r, _) = audited_send(AuditMode::Required, &[other, AKID], framed(AKID, &sorted(RKID, AKID)));
        assert!(r.ok, "{r:?}");
    }

    /// The frame must carry exactly the recipient's wrap and the auditor's (bad_tpc otherwise).
    #[test]
    fn a_frame_without_exactly_the_two_wraps_is_bad_tpc() {
        let extra = [0xcc; 16];
        let mut three = vec![RKID, AKID, extra];
        three.sort();
        for (what, wraps) in [
            ("only the recipient", vec![RKID]),
            ("only the auditor", vec![AKID]),
            ("an extra reader", three),
            ("a stranger for the recipient", sorted(extra, AKID).to_vec()),
        ] {
            let (r, _) = audited_send(AuditMode::Accept, &[AKID], framed(AKID, &wraps));
            assert_eq!(r.code().as_deref(), Some("bad_tpc"), "{what}: {r:?}");
        }
        // a body that is not a frame at all
        let (enc, _) = framed(AKID, &sorted(RKID, AKID));
        let (r, _) = audited_send(AuditMode::Accept, &[AKID], (enc, vec![0xff; 64]));
        refused_with(&r, "bad_tpc");
    }

    /// Slice 5: the bus's auditor set is the `admins` chain's, written through the real `admin`
    /// op; `audit_key_info` reports it; a rotation keeps the old key until `until`, then not.
    #[test]
    fn the_bus_takes_its_auditor_set_from_the_admins_chain() {
        use plasma_core_crypto::kem::{Default as Kem, HybridKem};
        use plasma_core_proto::registry::{AuditKeyBody, Retiring, SUBJECT_ADMINS, cose_key_xwing, entry_hash};
        block_on(async {
            let adm = admins();
            let (a, b) = (ident("alice", 1), ident("bob", 2));
            let mut bus = bus_with(&adm, &[&a, &b]).await;
            bus.cfg.audit_mode = AuditMode::Required;
            let pk = |s: u8| cose_key_xwing(&Kem::keygen_derand(&[s; 32]).1);
            let body = |s: u8, retiring: Option<Retiring>| {
                Body::AuditKey(AuditKeyBody {
                    pk: pk(s),
                    blob_hash: [s; 32],
                    auditor_master: [0x77; 16],
                    retiring,
                })
            };
            let (old, new) = (kid_of(&pk(0x61)), kid_of(&pk(0x62)));
            let send = |akid: [u8; 16], txn: u8, nonce: u8, ts: i64| {
                let (enc, frame) = framed(akid, &sorted(RKID, akid));
                let m = testkit::msg(BUS, &a, "bob", [txn; 16], enc, &frame, nonce, ts);
                request(&a, Args::Send { message: m }, nonce, ts)
            };

            for akid in [old, new] {
                bus.registry.key_put_once(&akid, vec![1]).await.unwrap();
            }

            // no audit_key entry yet: required mode refuses every frame
            refused_with(
                &bus.handle("send", &send(old, 1, 30, T0), T0, "t").await,
                "auditor_mismatch",
            );

            let k1 = testkit::admin_entry(
                BUS,
                &adm,
                SUBJECT_ADMINS,
                body(0x61, None),
                entry_hash(&adm.bootstrap),
                T0,
            );
            let r = bus
                .handle(
                    "admin",
                    &request(&a, Args::Admin { entry: k1.clone() }, 31, T0),
                    T0,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            let r = bus
                .handle("audit_key_info", &request(&b, Args::AuditKeyInfo, 32, T0), T0, "t")
                .await;
            let raw = Kem::keygen_derand(&[0x61; 32]).1;
            let want = Value::Map(vec![
                (
                    int(1),
                    Value::Array(vec![Value::Map(vec![
                        (int(1), Value::Bytes(old.to_vec())),
                        (int(2), Value::Bytes(plasma_core_crypto::hash::sha256(&raw).to_vec())),
                    ])]),
                ),
                (int(2), Value::Text("required".into())),
            ]);
            assert_eq!(r, Response::result(want));
            assert!(bus.handle("send", &send(old, 2, 33, T0), T0, "t").await.ok);

            let k2 = testkit::admin_entry(
                BUS,
                &adm,
                SUBJECT_ADMINS,
                body(
                    0x62,
                    Some(Retiring {
                        pk: pk(0x61),
                        until: T0 + 100,
                    }),
                ),
                entry_hash(&k1),
                T0 + 1,
            );
            let r = bus
                .handle(
                    "admin",
                    &request(&a, Args::Admin { entry: k2 }, 34, T0 + 1),
                    T0 + 1,
                    "t",
                )
                .await;
            assert!(r.ok, "{r:?}");
            assert!(bus.handle("send", &send(new, 3, 35, T0 + 2), T0 + 2, "t").await.ok);
            assert!(
                bus.handle("send", &send(old, 4, 36, T0 + 99), T0 + 99, "t").await.ok,
                "retiring until until"
            );
            let r = bus.handle("send", &send(old, 5, 37, T0 + 100), T0 + 100, "t").await;
            refused_with(&r, "auditor_mismatch");
        })
    }

    fn sorted(x: [u8; 16], y: [u8; 16]) -> [[u8; 16]; 2] {
        let mut v = [x, y];
        v.sort();
        v
    }

    /// B row (cross-subject kid): a kid names one identity (§1). The bus refuses an entry that
    /// binds a signing or KEM key another identity already holds, an admin's key included.
    #[test]
    fn a_key_already_bound_to_another_identity_cannot_be_enrolled_again() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let mut bus = bus_with(&adm, &[&a]).await;
            let same_sig = testkit::ident_from("mallory", [1; 32], [0x77; 32]);
            let same_kem = testkit::ident_from("mallory", [0x78; 32], [1 ^ 0x55; 32]);
            let admins_sig = testkit::ident_from("mallory", [0xa1; 32], [0x79; 32]);
            let cases = [
                (&same_sig, "alice's signing key"),
                (&same_kem, "alice's KEM key"),
                (&admins_sig, "admin0's key"),
            ];
            for (n, (m, what)) in cases.into_iter().enumerate() {
                let e = enrol_entry(&adm, m, T0);
                let r = bus
                    .handle(
                        "enrol",
                        &request(&a, Args::Enrol { entry: e }, 10 + n as u8, T0),
                        T0,
                        "t",
                    )
                    .await;
                assert_eq!(r.code().as_deref(), Some("bad_key"), "{what}: {r:?}");
            }
            // control: a fresh key pair enrols
            let fresh = ident("mallory", 9);
            let e = enrol_entry(&adm, &fresh, T0);
            let r = bus
                .handle("enrol", &request(&a, Args::Enrol { entry: e }, 20, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
        });
    }

    /// B row, admins: an `admins` entry may not put one key under two member names (refused
    /// by the entry's own validation, so parse, sign and verify all refuse it), nor give a
    /// member a key another identity already holds. A distinct new key is accepted.
    #[test]
    fn an_admins_entry_cannot_bind_one_key_twice_or_take_a_subjects_key() {
        use plasma_core_crypto::multisig;
        use plasma_core_proto::registry::Admin;
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let mut bus = bus_with(&adm, &[&a]).await;
            let boot = registry::entry_hash(&adm.bootstrap);
            let rot = |k0: &[u8], k1: &[u8]| {
                let body = Body::Admins {
                    roster: None,
                    t: 2,
                    members: vec![
                        Admin {
                            id: "admin0".into(),
                            sig_key: k0.to_vec(),
                        },
                        Admin {
                            id: "admin1".into(),
                            sig_key: k1.to_vec(),
                        },
                    ],
                };
                let e = RegEntry {
                    op: body.op(),
                    subject: registry::SUBJECT_ADMINS.into(),
                    body,
                    prev: Some(boot),
                    ts: T0,
                    by: vec!["admin0".into(), "admin1".into()],
                };
                // signed without the entry's own validation, as an old or hostile signer would
                let payload = plasma_core_crypto::canonical::encode(&e.to_value()).unwrap();
                let aad = plasma_core_crypto::domain(BUS, "reg");
                let mut b = multisig::unsigned(&plasma_core_crypto::sign::content_type("reg"), &payload).unwrap();
                for (sk, kid) in [(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)] {
                    b = multisig::add_signature(&b, sk, &kid, &aad).unwrap();
                }
                b
            };
            let k = ident("admin1", 0xc3);
            let cases = [
                (
                    rot(&k.sig_cose, &k.sig_cose),
                    "bad_header",
                    "one new key under two members",
                ),
                (
                    rot(&adm.a0.sig_cose, &a.sig_cose),
                    "bad_key",
                    "a member takes alice's key",
                ),
            ];
            for (n, (e, code, what)) in cases.into_iter().enumerate() {
                let r = bus
                    .handle(
                        "admin",
                        &request(&a, Args::Admin { entry: e }, 30 + n as u8, T0),
                        T0,
                        "t",
                    )
                    .await;
                assert_eq!(r.code().as_deref(), Some(code), "{what}: {r:?}");
            }
            // control: admin1 rotates to a distinct new key
            let e = rot(&adm.a0.sig_cose, &k.sig_cose);
            let r = bus
                .handle("admin", &request(&a, Args::Admin { entry: e }, 40, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
        });
    }

    /// B row, second line: a log that binds one signing key to two identities anyway (written
    /// around the bus) resolves that kid to no key, so neither identity can speak with it and a
    /// signature is never attributed by lookup order.
    #[test]
    fn a_kid_held_by_two_identities_resolves_to_no_key() {
        block_on(async {
            let a = ident("alice", 1);
            let m = testkit::ident_from("mallory", [1; 32], [0x77; 32]);
            let mut tb = bus(&[&a, &m]).await;
            for (n, id) in [&a, &m].into_iter().enumerate() {
                let r = tb
                    .handle(
                        "inbox_summary",
                        &request(id, Args::InboxSummary, 1 + n as u8, T0),
                        T0,
                        "t",
                    )
                    .await;
                assert_eq!(r.code().as_deref(), Some("unknown_kid"), "{}: {r:?}", id.name);
            }
            // control: a kid held by one identity still resolves
            let b = ident("bob", 2);
            let mut tb = bus(&[&a, &b]).await;
            let r = tb
                .handle("inbox_summary", &request(&a, Args::InboxSummary, 3, T0), T0, "t")
                .await;
            assert!(r.ok, "{r:?}");
        });
    }

    #[test]
    fn suspend_reactivate_and_revoke_bite_on_the_next_request() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus_with(&adm, &[&a, &b]).await;
            let head = registry::entry_hash(&bus.registry.entries("bob").await.unwrap().last().unwrap().1);
            assert_eq!(summary_code(&mut bus, &b, 1, T0, T0).await, None);
            // suspend, then bob's next request in the same second: no clock advance, no cache to wait out
            let sus = Body::Suspend { reason: "test".into() };
            let head = admin_op(&mut bus, &adm, &a, "bob", sus, head, 2, T0).await;
            assert_eq!(
                summary_code(&mut bus, &b, 3, T0, T0).await.as_deref(),
                Some("identity_suspended")
            );
            // a request bob signed before the suspension (ts in the past, inside the window) is refused too
            assert_eq!(
                summary_code(&mut bus, &b, 4, T0 - 30, T0).await.as_deref(),
                Some("identity_suspended")
            );
            // alice is not affected
            assert_eq!(summary_code(&mut bus, &a, 5, T0, T0).await, None);
            let re = Body::Reactivate {
                reason: "cleared".into(),
            };
            let head = admin_op(&mut bus, &adm, &a, "bob", re, head, 6, T0).await;
            assert_eq!(summary_code(&mut bus, &b, 7, T0, T0).await, None);
            let rv = Body::Revoke { reason: "gone".into() };
            admin_op(&mut bus, &adm, &a, "bob", rv, head, 8, T0).await;
            assert_eq!(
                summary_code(&mut bus, &b, 9, T0, T0).await.as_deref(),
                Some("identity_revoked")
            );
            assert_eq!(
                summary_code(&mut bus, &b, 10, T0 - 30, T0).await.as_deref(),
                Some("identity_revoked")
            );
        });
    }

    #[test]
    fn a_suspended_identity_cannot_send_and_is_refused_before_any_write() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus_with(&adm, &[&a, &b]).await;
            let head = registry::entry_hash(&bus.registry.entries("bob").await.unwrap().last().unwrap().1);
            let sus = Body::Suspend { reason: "test".into() };
            admin_op(&mut bus, &adm, &a, "bob", sus, head, 1, T0).await;
            let before = entries(&bus).await.len();
            let m = ctl(&b, "alice", [9; 16], 1, 1, None, b"hi", 2, T0);
            let r = bus
                .handle("send", &request(&b, Args::Send { message: m }, 3, T0), T0, "t")
                .await;
            assert_eq!(r.code().as_deref(), Some("identity_suspended"), "{r:?}");
            let after = entries(&bus).await;
            assert!(
                after[before..].iter().all(|e| e.outcome != "ok"),
                "nothing was accepted for a suspended identity"
            );
        });
    }

    #[test]
    fn revoke_key_bites_on_the_next_request() {
        block_on(async {
            let adm = admins();
            let a = ident("alice", 1);
            let b = ident("bob", 2);
            let mut bus = bus_with(&adm, &[&a, &b]).await;
            let head = registry::entry_hash(&bus.registry.entries("bob").await.unwrap().last().unwrap().1);
            let rk = Body::RevokeKey {
                kid: b.kid,
                reason: "stolen".into(),
            };
            admin_op(&mut bus, &adm, &a, "bob", rk, head, 1, T0).await;
            assert_eq!(
                summary_code(&mut bus, &b, 2, T0, T0).await.as_deref(),
                Some("key_revoked")
            );
            assert_eq!(summary_code(&mut bus, &a, 3, T0, T0).await, None);
        });
    }

    // ---- A-304 / A-305 topics on the bus (step 8) ----

    /// Every code of the topic and cubby rules that these bus-level tests drive to a refusal.
    const BUS_LEVEL_CODES: [&str; 21] = [
        "no_reservation",
        "reservation_expired",
        "reservation_limit",
        "not_accepted",
        "persistent_cap",
        "body_too_long",
        "topic_expired",
        "expiry_disputed",
        "membership_requires_approval",
        "stale_epoch",
        "epoch_conflict",
        "approval_invalid",
        "approval_incomplete",
        "audit_ack_missing",
        "not_electorate",
        "vote_record_missing",
        "fork_limit",
        "topic_closed",
        "cubby_full",
        "cubby_not_owner",
        "feeder_not_allowed",
    ];

    fn tx(s: &str) -> Value {
        Value::Text(s.to_string())
    }

    fn un(n: u64) -> Value {
        Value::Integer(n.into())
    }

    fn by(b: &[u8]) -> Value {
        Value::Bytes(b.to_vec())
    }

    fn names(v: &[&str]) -> Value {
        Value::Array(v.iter().map(|s| tx(s)).collect())
    }

    /// One result field of an accepted `topic_op` reply (key 2 of the body).
    fn field(r: &Response, name: &str) -> Value {
        assert!(r.ok, "{r:?}");
        let Value::Map(m) = &r.body else { panic!("{r:?}") };
        let Some((_, Value::Map(f))) = m
            .iter()
            .find(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == 2))
        else {
            panic!("{r:?}")
        };
        f.iter()
            .find(|(k, _)| matches!(k, Value::Text(s) if s == name))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("no field {name} in {r:?}"))
    }

    /// The commit `who` posts for `x` on proposal `id` of `key`, as a client computes it.
    fn commit(key: &str, id: u64, epoch: u64, after: &[&str], who: &Id, x: &[u8; 16]) -> [u8; 32] {
        use plasma_core_proto::topic_vote as tv;
        let after: Vec<String> = after.iter().map(|s| s.to_string()).collect();
        tv::veto_commit(
            key,
            &tv::proposal_hash(key, id, epoch, &after),
            &tv::member_id(who.name),
            x,
        )
    }

    /// The served bus is built anew for every request, over the stores (`serve` in lib.rs): so is
    /// this one. Nothing but the stores, the config and the flag is carried over.
    fn reopened(old: TestBus) -> TestBus {
        let on = old.worklog_on;
        let stores = (
            old.queue,
            old.blobs,
            old.payloads,
            old.ledger,
            old.counters,
            old.registry,
        );
        let mut new = Bus::new(old.cfg, old.ledger_key, stores);
        new.worklog_on = on;
        new
    }

    /// Drives `topic_op`, a new bus over the same stores and one fresh nonce per request, and
    /// records which of the `BUS_LEVEL_CODES` it has seen refused.
    struct Drv {
        bus: Option<TestBus>,
        n: u8,
        hit: std::collections::BTreeSet<String>,
    }

    impl Drv {
        /// Over `bus` with the topics switch on.
        fn new(mut bus: TestBus) -> Drv {
            bus.cfg.topics_enabled = true;
            Drv {
                bus: Some(bus),
                n: 0,
                hit: Default::default(),
            }
        }

        async fn go(&mut self, id: &Id, action: &str, params: Vec<(&str, Value)>, now: i64) -> Response {
            let map = Value::Map(params.into_iter().map(|(k, v)| (tx(k), v)).collect());
            let mut buf = Vec::new();
            ciborium::into_writer(&map, &mut buf).unwrap();
            self.n = self.n.checked_add(1).expect("nonce space of one scenario");
            let args = Args::Topic {
                action: action.to_string(),
                params: buf,
            };
            let req = request(id, args, self.n, now);
            let mut bus = reopened(self.bus.take().expect("a bus"));
            let r = bus.handle("topic_op", &req, now, "192.0.2.1").await;
            self.bus = Some(bus);
            r
        }

        async fn ok(&mut self, id: &Id, action: &str, params: Vec<(&str, Value)>, now: i64) -> Response {
            let r = self.go(id, action, params, now).await;
            assert!(r.ok, "{action}: {r:?}");
            r
        }

        async fn no(&mut self, code: &str, id: &Id, action: &str, params: Vec<(&str, Value)>, now: i64) {
            let r = self.go(id, action, params, now).await;
            refused_with(&r, code);
            if BUS_LEVEL_CODES.contains(&code) {
                self.hit.insert(code.to_string());
            }
        }

        /// `a` founds persistent topic `key` and `b` joins at epoch 2 (a veto round of one voter).
        async fn pair(&mut self, a: &Id, b: &Id, key: &str, now: i64) {
            let (an, bn) = (a.name, b.name);
            self.ok(
                a,
                "topic_create",
                vec![("key", tx(key)), ("class", tx("persistent"))],
                now,
            )
            .await;
            let r = self
                .ok(a, "topic_reserve", vec![("key", tx(key)), ("invitee", tx(bn))], now)
                .await;
            let rid = field(&r, "reservation_id");
            self.ok(b, "topic_accept", vec![("key", tx(key)), ("reservation_id", rid)], now)
                .await;
            self.ok(
                a,
                "topic_propose",
                vec![("key", tx(key)), ("after", names(&[an, bn]))],
                now,
            )
            .await;
            self.ok(a, "topic_vote_record", vec![("key", tx(key)), ("proposal", un(0))], now)
                .await;
            let x = [0u8; 16];
            let vote = vec![
                ("key", tx(key)),
                ("proposal", un(0)),
                ("commit", by(&commit(key, 0, 1, &[an, bn], a, &x))),
                ("reveal", by(&x)),
            ];
            self.ok(a, "topic_vote", vote, now).await;
            let ep = vec![
                ("key", tx(key)),
                ("n", un(2)),
                ("after", names(&[an, bn])),
                ("proposal", un(0)),
            ];
            self.ok(a, "topic_epoch", ep, now).await;
        }
    }

    /// Create, reserve, accept, post, epoch, vote, leave and close, with every refusal on the way.
    async fn sc_lifecycle() -> std::collections::BTreeSet<String> {
        let (a, b, c) = (ident("alice", 1), ident("bob", 2), ident("carol", 3));
        let mut d = Drv::new(bus(&[&a, &b, &c]).await);
        let now = T0;
        let x = [0u8; 16];
        let commit = commit("t.one", 0, 1, &["alice", "bob"], &a, &x);
        let persistent = || vec![("key", tx("t.one")), ("class", tx("persistent"))];
        d.no(
            "topic_reserved",
            &a,
            "topic_create",
            vec![("key", tx("fleet.worklog"))],
            now,
        )
        .await;
        d.ok(&a, "topic_create", persistent(), now).await;
        d.no("topic_taken", &a, "topic_create", persistent(), now).await;
        d.no("unknown_topic", &b, "topic_read", vec![("key", tx("no.such"))], now)
            .await;
        d.no("not_member", &b, "topic_read", vec![("key", tx("t.one"))], now)
            .await;
        let r = d
            .ok(
                &a,
                "topic_post",
                vec![("key", tx("t.one")), ("body", by(&[1; 10])), ("ts", un(now as u64))],
                now,
            )
            .await;
        assert_eq!(field(&r, "seq"), un(1));
        d.no(
            "stale_ts",
            &a,
            "topic_post",
            vec![
                ("key", tx("t.one")),
                ("body", by(&[1; 10])),
                ("ts", un(now as u64 + 1000)),
            ],
            now,
        )
        .await;
        let long = vec![0u8; plasma_core_proto::topic_rules::max_sealed_bytes(140) as usize + 1];
        d.no(
            "body_too_long",
            &a,
            "topic_post",
            vec![("key", tx("t.one")), ("body", by(&long)), ("ts", un(now as u64))],
            now,
        )
        .await;
        d.no(
            "no_reservation",
            &b,
            "topic_accept",
            vec![("key", tx("t.one")), ("reservation_id", by(&[9; 16]))],
            now,
        )
        .await;
        let r = d
            .ok(
                &a,
                "topic_reserve",
                vec![("key", tx("t.one")), ("invitee", tx("bob"))],
                now,
            )
            .await;
        let rid = field(&r, "reservation_id");
        d.ok(
            &b,
            "topic_accept",
            vec![("key", tx("t.one")), ("reservation_id", rid.clone())],
            now,
        )
        .await;
        // the reservation was consumed
        d.no(
            "no_reservation",
            &b,
            "topic_accept",
            vec![("key", tx("t.one")), ("reservation_id", rid)],
            now,
        )
        .await;
        let epoch = |n: u64, after: &[&str], proposal: Option<u64>| {
            let mut v = vec![("key", tx("t.one")), ("n", un(n)), ("after", names(after))];
            if let Some(p) = proposal {
                v.push(("proposal", un(p)));
            }
            v
        };
        d.no(
            "not_accepted",
            &a,
            "topic_epoch",
            epoch(2, &["alice", "carol"], None),
            now,
        )
        .await;
        d.no(
            "approval_invalid",
            &a,
            "topic_epoch",
            epoch(2, &["alice", "bob"], None),
            now,
        )
        .await;
        d.no(
            "epoch_conflict",
            &a,
            "topic_epoch",
            epoch(1, &["alice", "bob"], None),
            now,
        )
        .await;
        d.no("stale_epoch", &a, "topic_epoch", epoch(5, &["alice", "bob"], None), now)
            .await;
        let r = d
            .ok(
                &a,
                "topic_propose",
                vec![("key", tx("t.one")), ("after", names(&["alice", "bob"]))],
                now,
            )
            .await;
        assert_eq!(field(&r, "proposal"), un(0));
        let vote = |with_commit: bool, with_reveal: bool| {
            let mut v = vec![("key", tx("t.one")), ("proposal", un(0))];
            if with_commit {
                v.push(("commit", by(&commit)));
            }
            if with_reveal {
                v.push(("reveal", by(&x)));
            }
            v
        };
        d.no("vote_record_missing", &a, "topic_vote", vote(true, false), now)
            .await;
        d.no("not_electorate", &b, "topic_vote", vote(true, true), now).await;
        d.ok(
            &a,
            "topic_vote_record",
            vec![("key", tx("t.one")), ("proposal", un(0))],
            now,
        )
        .await;
        d.ok(&a, "topic_vote", vote(true, false), now).await;
        d.no(
            "approval_incomplete",
            &a,
            "topic_epoch",
            epoch(2, &["alice", "bob"], Some(0)),
            now,
        )
        .await;
        d.ok(&a, "topic_vote", vote(false, true), now).await;
        let r = d.ok(&a, "topic_epoch", epoch(2, &["alice", "bob"], Some(0)), now).await;
        assert_eq!(field(&r, "closed"), Value::Bool(false));
        // the proposal belonged to epoch 1
        d.no("stale_epoch", &a, "topic_vote", vote(true, true), now).await;
        // a member cannot be dropped by another member, only by their own leave
        d.no(
            "membership_requires_approval",
            &a,
            "topic_epoch",
            epoch(3, &["alice"], None),
            now,
        )
        .await;
        d.ok(&b, "topic_leave", vec![("key", tx("t.one"))], now).await;
        let r = d.ok(&a, "topic_epoch", epoch(3, &["alice"], None), now).await;
        assert_eq!(field(&r, "closed"), Value::Bool(true));
        d.no(
            "topic_closed",
            &a,
            "topic_post",
            vec![("key", tx("t.one")), ("body", by(&[1; 4])), ("ts", un(now as u64))],
            now,
        )
        .await;
        // reservations: ten founding seats, then the limit; and a stale one
        d.ok(
            &a,
            "topic_create",
            vec![("key", tx("t.two")), ("class", tx("expiring"))],
            now,
        )
        .await;
        let r = d
            .ok(
                &a,
                "topic_reserve",
                vec![("key", tx("t.two")), ("invitee", tx("carol"))],
                now,
            )
            .await;
        let late = field(&r, "reservation_id");
        for i in 0..9 {
            let who = format!("guest{i}");
            d.ok(
                &a,
                "topic_reserve",
                vec![("key", tx("t.two")), ("invitee", tx(&who))],
                now,
            )
            .await;
        }
        d.no(
            "reservation_limit",
            &a,
            "topic_reserve",
            vec![("key", tx("t.two")), ("invitee", tx("guest9"))],
            now,
        )
        .await;
        d.no(
            "reservation_expired",
            &c,
            "topic_accept",
            vec![("key", tx("t.two")), ("reservation_id", late)],
            now + 72 * 3600 + 1,
        )
        .await;
        d.hit
    }

    /// The persistent cap and a feeder-checked post.
    async fn sc_caps_and_feeds() -> std::collections::BTreeSet<String> {
        let (dv, er) = (ident("dave", 4), ident("erin", 5));
        let mut d = Drv::new(bus(&[&dv, &er]).await);
        let now = T0;
        for k in ["p.a", "p.b", "p.c", "p.d", "p.e"] {
            d.ok(
                &dv,
                "topic_create",
                vec![("key", tx(k)), ("class", tx("persistent"))],
                now,
            )
            .await;
        }
        d.no(
            "persistent_cap",
            &dv,
            "topic_create",
            vec![("key", tx("p.f")), ("class", tx("persistent"))],
            now,
        )
        .await;
        let feeders = Value::Array(vec![Value::Map(vec![
            (tx("feed_id"), tx("bot")),
            (tx("events"), names(&["done"])),
        ])]);
        d.ok(
            &er,
            "topic_create",
            vec![("key", tx("f.log")), ("class", tx("persistent")), ("feeders", feeders)],
            now,
        )
        .await;
        let feed = |id: &str, event: &str, line: &str| {
            Value::Map(vec![
                (tx("feed_id"), tx(id)),
                (tx("event"), tx(event)),
                (tx("line"), tx(line)),
            ])
        };
        let post = |f: Value| {
            vec![
                ("key", tx("f.log")),
                ("body", by(&[1; 4])),
                ("ts", un(now as u64)),
                ("feed", f),
            ]
        };
        let good =
            plasma_core_proto::feeder::build(plasma_core_proto::feeder::Event::Done, "A-304", "alice", "abcdef012345")
                .expect("a line that builds");
        d.ok(&er, "topic_post", post(feed("bot", "done", &good)), now).await;
        d.no(
            "feeder_not_allowed",
            &er,
            "topic_post",
            post(feed("bot", "merged", &good)),
            now,
        )
        .await;
        d.no(
            "feeder_not_allowed",
            &er,
            "topic_post",
            post(feed("other", "done", &good)),
            now,
        )
        .await;
        d.no(
            "feeder_not_allowed",
            &er,
            "topic_post",
            post(feed("bot", "done", "not a feed line")),
            now,
        )
        .await;
        d.hit
    }

    /// Forks, and the whole expiry path: due, grace, dispute, delete, tombstone.
    async fn sc_fork_and_expiry() -> std::collections::BTreeSet<String> {
        let a = ident("alice", 1);
        let mut d = Drv::new(bus(&[&a]).await);
        let now = T0;
        let key = |k: &str| vec![("key", tx(k))];
        d.ok(
            &a,
            "topic_create",
            vec![("key", tx("x.e")), ("class", tx("expiring"))],
            now,
        )
        .await;
        for i in 1..=5 {
            let nk = format!("x.f{i}");
            d.ok(&a, "topic_fork", vec![("key", tx("x.e")), ("new_key", tx(&nk))], now)
                .await;
        }
        d.no(
            "fork_limit",
            &a,
            "topic_fork",
            vec![("key", tx("x.e")), ("new_key", tx("x.f6"))],
            now,
        )
        .await;
        // not yet due
        d.no("conflict", &a, "topic_expire", key("x.e"), now + 1000).await;
        let due = now + 8 * 86_400;
        d.ok(&a, "topic_expire", key("x.e"), due).await;
        d.no("conflict", &a, "topic_expire_run", key("x.e"), due).await;
        d.ok(
            &a,
            "topic_dispute",
            vec![("key", tx("x.e")), ("newest_ts", un(now as u64 + 5))],
            due,
        )
        .await;
        d.no("expiry_disputed", &a, "topic_expire_run", key("x.e"), due + 3601)
            .await;
        // the dispute cleared the posted expiry: post it again and let it run
        let again = due + 3700;
        d.ok(&a, "topic_expire", key("x.e"), again).await;
        let gone = again + 3601;
        let r = d.ok(&a, "topic_expire_run", key("x.e"), gone).await;
        assert_eq!(field(&r, "deleted"), Value::Bool(true));
        d.no(
            "topic_expired",
            &a,
            "topic_post",
            vec![("key", tx("x.e")), ("body", by(&[1; 4])), ("ts", un(gone as u64))],
            gone,
        )
        .await;
        d.no("topic_expired", &a, "topic_read", key("x.e"), gone).await;
        d.no(
            "topic_taken",
            &a,
            "topic_create",
            vec![("key", tx("x.e")), ("class", tx("expiring"))],
            gone,
        )
        .await;
        d.hit
    }

    /// The cubby: owner only, 5 MiB cap.
    async fn sc_cubby() -> std::collections::BTreeSet<String> {
        let (a, b) = (ident("alice", 1), ident("bob", 2));
        let mut d = Drv::new(bus(&[&a, &b]).await);
        let now = T0;
        let item = |id: u8, body: &[u8]| vec![("id", by(&[id; 16])), ("body", by(body))];
        d.ok(&a, "cubby_put", item(1, b"sealed"), now).await;
        let r = d.ok(&a, "cubby_get", vec![("id", by(&[1; 16]))], now).await;
        assert_eq!(field(&r, "body"), by(b"sealed"));
        let r = d.ok(&a, "cubby_list", vec![], now).await;
        let Value::Array(items) = field(&r, "items") else {
            panic!("{r:?}")
        };
        assert_eq!(items.len(), 1);
        // nobody else reads or writes the cubby of another
        d.no(
            "cubby_not_owner",
            &b,
            "cubby_get",
            vec![("owner", tx("alice")), ("id", by(&[1; 16]))],
            now,
        )
        .await;
        d.no(
            "cubby_not_owner",
            &b,
            "cubby_put",
            vec![("owner", tx("alice")), ("id", by(&[2; 16])), ("body", by(b"x"))],
            now,
        )
        .await;
        d.no("unknown_topic", &b, "cubby_get", vec![("id", by(&[1; 16]))], now)
            .await;
        d.ok(&a, "cubby_delete", vec![("id", by(&[1; 16]))], now).await;
        d.no("unknown_topic", &a, "cubby_get", vec![("id", by(&[1; 16]))], now)
            .await;
        // 87 items of 60000 bytes fit under 5 MiB; the 88th does not
        let body = vec![7u8; 60_000];
        for i in 0..87u8 {
            d.ok(&a, "cubby_put", item(i + 2, &body), now).await;
        }
        d.no("cubby_full", &a, "cubby_put", item(200, &body), now).await;
        d.hit
    }

    /// An audited topic: an add is refused until the auditor acknowledges the proposal.
    async fn sc_audit() -> std::collections::BTreeSet<String> {
        let (a, b, c) = (ident("alice", 1), ident("bob", 2), ident("carol", 3));
        let mut d = Drv::new(bus(&[&a, &b, &c]).await);
        let now = T0;
        let key = "t.audit";
        d.ok(
            &a,
            "topic_create",
            vec![("key", tx(key)), ("class", tx("persistent")), ("auditor", tx("carol"))],
            now,
        )
        .await;
        let r = d
            .ok(&a, "topic_reserve", vec![("key", tx(key)), ("invitee", tx("bob"))], now)
            .await;
        let rid = field(&r, "reservation_id");
        d.ok(&b, "topic_accept", vec![("key", tx(key)), ("reservation_id", rid)], now)
            .await;
        d.ok(
            &a,
            "topic_propose",
            vec![("key", tx(key)), ("after", names(&["alice", "bob"]))],
            now,
        )
        .await;
        d.ok(
            &a,
            "topic_vote_record",
            vec![("key", tx(key)), ("proposal", un(0))],
            now,
        )
        .await;
        let x = [0u8; 16];
        let vote = vec![
            ("key", tx(key)),
            ("proposal", un(0)),
            ("commit", by(&commit(key, 0, 1, &["alice", "bob"], &a, &x))),
            ("reveal", by(&x)),
        ];
        d.ok(&a, "topic_vote", vote, now).await;
        let ep = || {
            vec![
                ("key", tx(key)),
                ("n", un(2)),
                ("after", names(&["alice", "bob"])),
                ("proposal", un(0)),
            ]
        };
        d.no("audit_ack_missing", &a, "topic_epoch", ep(), now).await;
        d.no(
            "acl_denied",
            &a,
            "topic_audit_ack",
            vec![("key", tx(key)), ("proposal", un(0))],
            now,
        )
        .await;
        d.ok(&c, "topic_audit_ack", vec![("key", tx(key)), ("proposal", un(0))], now)
            .await;
        d.ok(&a, "topic_epoch", ep(), now).await;
        d.hit
    }

    #[test]
    fn every_topic_and_cubby_code_is_refused_at_the_bus() {
        let mut seen = std::collections::BTreeSet::new();
        seen.extend(block_on(sc_lifecycle()));
        seen.extend(block_on(sc_caps_and_feeds()));
        seen.extend(block_on(sc_fork_and_expiry()));
        seen.extend(block_on(sc_cubby()));
        seen.extend(block_on(sc_audit()));
        let want: std::collections::BTreeSet<String> = BUS_LEVEL_CODES.iter().map(|s| s.to_string()).collect();
        assert_eq!(seen, want, "missing: {:?}", want.difference(&seen).collect::<Vec<_>>());
    }

    #[test]
    fn a_message_travels_a_topic_end_to_end() {
        block_on(async {
            let (a, b, c) = (ident("alice", 1), ident("bob", 2), ident("carol", 3));
            let mut d = Drv::new(bus(&[&a, &b, &c]).await);
            let now = T0;
            d.pair(&a, &b, "chat.one", now).await;
            let post = |body: &[u8]| vec![("key", tx("chat.one")), ("body", by(body)), ("ts", un(now as u64))];
            d.ok(&a, "topic_post", post(b"hello"), now).await;
            let r = d
                .ok(&b, "topic_read", vec![("key", tx("chat.one")), ("after", un(0))], now)
                .await;
            let Value::Array(msgs) = field(&r, "messages") else {
                panic!("{r:?}")
            };
            assert_eq!(msgs.len(), 1);
            let Value::Map(m) = &msgs[0] else { panic!("{msgs:?}") };
            let get = |k: &str| {
                m.iter()
                    .find(|(n, _)| matches!(n, Value::Text(s) if s == k))
                    .unwrap()
                    .1
                    .clone()
            };
            assert_eq!(get("from"), tx("alice"));
            assert_eq!(get("body"), by(b"hello"));
            d.ok(&b, "topic_post", post(b"hi back"), now).await;
            let r = d
                .ok(&a, "topic_read", vec![("key", tx("chat.one")), ("after", un(1))], now)
                .await;
            let Value::Array(msgs) = field(&r, "messages") else {
                panic!("{r:?}")
            };
            assert_eq!(msgs.len(), 1, "only the message after seq 1");
            d.no("not_member", &c, "topic_read", vec![("key", tx("chat.one"))], now)
                .await;
            // each accepted action left one registry entry naming the action and no content
            let log = entries(d.bus.as_ref().expect("a bus")).await;
            assert!(
                log.iter()
                    .any(|e| e.outcome == "ok" && e.labels.iter().any(|l| l == "topic_post"))
            );
        });
    }

    fn create(key: &str, class: &str) -> Vec<(&'static str, Value)> {
        vec![("key", tx(key)), ("class", tx(class))]
    }

    /// `who` holds a place in `key` that `by` reserved, not yet a member.
    async fn accepted(d: &mut Drv, by_: &Id, who: &Id, key: &str, now: i64) {
        let reserve = vec![("key", tx(key)), ("invitee", tx(who.name))];
        let r = d.ok(by_, "topic_reserve", reserve, now).await;
        let rid = field(&r, "reservation_id");
        d.ok(
            who,
            "topic_accept",
            vec![("key", tx(key)), ("reservation_id", rid)],
            now,
        )
        .await;
    }

    /// QA 1: topics and cubbies live in the stores, not in one bus instance.
    #[test]
    fn topics_and_cubbies_outlive_the_bus_instance() {
        block_on(async {
            let a = ident("alice", 1);
            let topic = |action: &str, p: Vec<(&str, Value)>| {
                let map = Value::Map(p.into_iter().map(|(k, v)| (tx(k), v)).collect());
                let mut params = Vec::new();
                ciborium::into_writer(&map, &mut params).unwrap();
                Args::Topic {
                    action: action.to_string(),
                    params,
                }
            };
            let mut one = bus(&[&a]).await;
            one.cfg.topics_enabled = true;
            for (n, args) in [
                topic("topic_create", create("t.kept", "persistent")),
                topic(
                    "topic_post",
                    vec![("key", tx("t.kept")), ("body", by(b"hi")), ("ts", un(T0 as u64))],
                ),
                topic("cubby_put", vec![("id", by(&[1; 16])), ("body", by(b"sealed"))]),
            ]
            .into_iter()
            .enumerate()
            {
                let r = one
                    .handle("topic_op", &request(&a, args, n as u8 + 1, T0), T0, "192.0.2.1")
                    .await;
                assert!(r.ok, "{r:?}");
            }
            let mut two = reopened(one);
            let read = request(&a, topic("topic_read", vec![("key", tx("t.kept"))]), 11, T0);
            let r = two.handle("topic_op", &read, T0, "192.0.2.1").await;
            let Value::Array(msgs) = field(&r, "messages") else {
                panic!("{r:?}")
            };
            assert_eq!(msgs.len(), 1);
            let get = request(&a, topic("cubby_get", vec![("id", by(&[1; 16]))]), 12, T0);
            let r = two.handle("topic_op", &get, T0, "192.0.2.1").await;
            assert_eq!(field(&r, "body"), by(b"sealed"));
        });
    }

    /// QA 2: the work-log key is never forked to, flag off or on; it is created with the
    /// flag on only.
    #[test]
    fn the_worklog_key_is_not_forked_to() {
        block_on(async {
            let a = ident("alice", 1);
            let mut d = Drv::new(bus(&[&a]).await);
            d.ok(&a, "topic_create", create("t.src", "persistent"), T0).await;
            let fork = || vec![("key", tx("t.src")), ("new_key", tx("fleet.worklog"))];
            for on in [false, true] {
                d.bus.as_mut().expect("a bus").worklog_on = on;
                d.no("topic_reserved", &a, "topic_fork", fork(), T0).await;
            }
            let r = d.ok(&a, "topic_create", vec![("key", tx("fleet.worklog"))], T0).await;
            assert_eq!(field(&r, "body_cap"), un(140));
        });
    }

    /// QA 3 and 4: `after` names each member once, and the veto takes one post per voter
    /// per phase, reveals only once every commit is in.
    #[test]
    fn the_vote_takes_one_post_per_voter_and_phase() {
        block_on(async {
            let (a, b, c) = (ident("alice", 1), ident("bob", 2), ident("carol", 3));
            let mut d = Drv::new(bus(&[&a, &b, &c]).await);
            let key = "t.vote";
            d.pair(&a, &b, key, T0).await;
            accepted(&mut d, &a, &c, key, T0).await;
            let twice = names(&["alice", "bob", "carol", "carol"]);
            let all = names(&["alice", "bob", "carol"]);
            let p = vec![("key", tx(key)), ("after", twice.clone())];
            d.no("bad_request", &a, "topic_propose", p, T0).await;
            let p = vec![("key", tx(key)), ("after", all.clone())];
            let r = d.ok(&a, "topic_propose", p, T0).await;
            let id = field(&r, "proposal");
            for who in [&a, &b] {
                let p = vec![("key", tx(key)), ("proposal", id.clone())];
                d.ok(who, "topic_vote_record", p, T0).await;
            }
            let x = [5u8; 16];
            let list = ["alice", "bob", "carol"];
            assert_eq!(id, un(1));
            let after: Vec<String> = list.iter().map(|s| s.to_string()).collect();
            let hash = plasma_core_proto::topic_vote::proposal_hash(key, 1, 2, &after);
            assert_eq!(field(&r, "proposal_hash"), by(&hash));
            let good = commit(key, 1, 2, &list, &a, &x);
            let other = commit(key, 1, 2, &list, &a, &[6; 16]);
            let bobs = commit(key, 1, 2, &list, &b, &x);
            let post = |phase: &'static str, v: &[u8]| vec![("key", tx(key)), ("proposal", id.clone()), (phase, by(v))];
            d.no("conflict", &b, "topic_vote", post("reveal", &x), T0).await;
            d.ok(&a, "topic_vote", post("commit", &good), T0).await;
            d.no("conflict", &a, "topic_vote", post("reveal", &x), T0).await;
            d.no("conflict", &a, "topic_vote", post("commit", &other), T0).await;
            // the same post again changes nothing
            d.ok(&a, "topic_vote", post("commit", &good), T0).await;
            d.ok(&b, "topic_vote", post("commit", &bobs), T0).await;
            d.no("bad_request", &a, "topic_vote", post("reveal", &[6; 16]), T0)
                .await;
            d.ok(&a, "topic_vote", post("reveal", &x), T0).await;
            d.no("conflict", &a, "topic_vote", post("commit", &other), T0).await;
            d.ok(&b, "topic_vote", post("reveal", &x), T0).await;
            let ep = |after: &Value| {
                vec![
                    ("key", tx(key)),
                    ("n", un(3)),
                    ("after", after.clone()),
                    ("proposal", id.clone()),
                ]
            };
            d.no("bad_request", &a, "topic_epoch", ep(&twice), T0).await;
            d.ok(&a, "topic_epoch", ep(&all), T0).await;
            // the proposal ended with its epoch
            d.no("stale_epoch", &a, "topic_vote", post("reveal", &x), T0).await;
        });
    }

    /// Security review note A: a voter cannot cancel a veto by copying the vetoer's commit and reveal.
    #[test]
    fn a_copied_commit_is_refused() {
        block_on(async {
            let (a, b, c) = (ident("alice", 1), ident("bob", 2), ident("carol", 3));
            let mut d = Drv::new(bus(&[&a, &b, &c]).await);
            let key = "t.copy";
            d.pair(&a, &b, key, T0).await;
            accepted(&mut d, &a, &c, key, T0).await;
            let list = ["alice", "bob", "carol"];
            let p = vec![("key", tx(key)), ("after", names(&list))];
            d.ok(&a, "topic_propose", p, T0).await;
            let named = || vec![("key", tx(key)), ("proposal", un(1))];
            for who in [&a, &b] {
                d.ok(who, "topic_vote_record", named(), T0).await;
            }
            let post = |phase: &'static str, v: &[u8]| {
                let mut p = named();
                p.push((phase, by(v)));
                p
            };
            // alice vetoes; with two voters, her value posted twice has an XOR of zero
            let x = [0xa5u8; 16];
            let hers = commit(key, 1, 2, &list, &a, &x);
            d.ok(&a, "topic_vote", post("commit", &hers), T0).await;
            let r = d.go(&b, "topic_vote", post("commit", &hers), T0).await;
            refused_with(&r, "conflict");
            // the refused copy took no place: bob's own commit does, and alice's value does not open it
            let y = [0x11u8; 16];
            d.ok(&b, "topic_vote", post("commit", &commit(key, 1, 2, &list, &b, &y)), T0)
                .await;
            d.ok(&a, "topic_vote", post("reveal", &x), T0).await;
            d.no("bad_request", &b, "topic_vote", post("reveal", &x), T0).await;
            d.ok(&b, "topic_vote", post("reveal", &y), T0).await;
            let mut ep = named();
            ep.push(("n", un(3)));
            ep.push(("after", names(&list)));
            d.no("approval_invalid", &a, "topic_epoch", ep, T0).await;
        });
    }

    /// A commit made for another proposal does not open here.
    #[test]
    fn a_commit_for_another_proposal_does_not_open() {
        block_on(async {
            let (a, b) = (ident("alice", 1), ident("bob", 2));
            let mut d = Drv::new(bus(&[&a, &b]).await);
            d.ok(&a, "topic_create", create("t.bind", "persistent"), T0).await;
            accepted(&mut d, &a, &b, "t.bind", T0).await;
            let list = ["alice", "bob"];
            for _ in 0..2 {
                let p = vec![("key", tx("t.bind")), ("after", names(&list))];
                d.ok(&a, "topic_propose", p, T0).await;
            }
            let named = || vec![("key", tx("t.bind")), ("proposal", un(1))];
            d.ok(&a, "topic_vote_record", named(), T0).await;
            let x = [0u8; 16];
            let mut vote = named();
            vote.push(("commit", by(&commit("t.bind", 0, 1, &list, &a, &x))));
            vote.push(("reveal", by(&x)));
            d.no("bad_request", &a, "topic_vote", vote, T0).await;
            let mut vote = named();
            vote.push(("commit", by(&commit("t.bind", 1, 1, &list, &a, &x))));
            vote.push(("reveal", by(&x)));
            d.ok(&a, "topic_vote", vote, T0).await;
        });
    }

    /// The bus over the same stores as `serve` (lib.rs) builds it for a request: the config is what
    /// `load_config` makes of the deployment's variables, with `topics_enabled` set to `switch` or
    /// left unset.
    async fn configured(old: TestBus, switch: Option<&str>) -> TestBus {
        use crate::http_map::{VarError, load_config};
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let pin = hex(&old.cfg.bootstrap_pin);
        let key = hex(&old.ledger_key.to_bytes());
        let d = load_config(|name| {
            let v = match name {
                "bus_id" => Some(BUS),
                "bootstrap_pin" => Some(pin.as_str()),
                "ledger_key" => Some(key.as_str()),
                "tick_period_s" => Some("0"),
                "topics_enabled" => switch,
                _ => None,
            };
            std::future::ready(v.map(str::to_string).ok_or(VarError::Undefined))
        })
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
        let mut cfg = d.cfg;
        cfg.bootstrap_exempt = old.cfg.bootstrap_exempt.clone();
        let mut new = reopened(old);
        new.cfg = cfg;
        new
    }

    /// Every action `topic_op` knows.
    const TOPIC_ACTIONS: [&str; 19] = [
        "topic_create",
        "topic_reserve",
        "topic_accept",
        "topic_post",
        "topic_read",
        "topic_leave",
        "topic_propose",
        "topic_vote_record",
        "topic_vote",
        "topic_audit_ack",
        "topic_epoch",
        "topic_fork",
        "topic_expire",
        "topic_dispute",
        "topic_expire_run",
        "cubby_put",
        "cubby_get",
        "cubby_list",
        "cubby_delete",
    ];

    fn topic_args(action: &str, p: Vec<(&str, Value)>) -> Args {
        let map = Value::Map(p.into_iter().map(|(k, v)| (tx(k), v)).collect());
        let mut params = Vec::new();
        ciborium::into_writer(&map, &mut params).unwrap();
        Args::Topic {
            action: action.to_string(),
            params,
        }
    }

    /// The switch, through the served path: unset or `false`, every topic and cubby action is
    /// refused, the work-log flag changes nothing, and what is stored stays as it was.
    #[test]
    fn topics_off_refuses_every_topic_and_cubby_action() {
        block_on(async {
            let a = ident("alice", 1);
            let mut b = configured(bus(&[&a]).await, Some("true")).await;
            let mut n = 0u8;
            let mut req = |args: Args| {
                n += 1;
                request(&a, args, n, T0)
            };
            // state from a time when the switch was on
            let r = req(topic_args("topic_create", create("t.kept", "persistent")));
            assert!(b.handle("topic_op", &r, T0, "192.0.2.1").await.ok);
            let put = |body: &[u8]| topic_args("cubby_put", vec![("id", by(&[1; 16])), ("body", by(body))]);
            let r = req(put(b"kept"));
            assert!(b.handle("topic_op", &r, T0, "192.0.2.1").await.ok);
            for switch in [None, Some(""), Some("false")] {
                for action in TOPIC_ACTIONS {
                    b = configured(b, switch).await;
                    b.worklog_on = true;
                    let args = match action {
                        "cubby_put" => put(b"changed"),
                        "cubby_get" | "cubby_delete" => topic_args(action, vec![("id", by(&[1; 16]))]),
                        "topic_create" => topic_args(action, create("fleet.worklog", "persistent")),
                        _ => topic_args(action, vec![("key", tx("t.kept"))]),
                    };
                    let r = b.handle("topic_op", &req(args), T0, "192.0.2.1").await;
                    refused_with(&r, "not_implemented");
                }
            }
            // each refusal is an authenticated deny in the ledger; none is an accepted action
            let log = entries(&b).await;
            let ok = log
                .iter()
                .filter(|e| e.outcome == "ok" && e.labels.iter().any(|l| TOPIC_ACTIONS.contains(&l.as_str())));
            assert_eq!(ok.count(), 2);
            // on again: the topic is there, empty, and the cubby item is unchanged
            b = configured(b, Some("true")).await;
            let r = b
                .handle(
                    "topic_op",
                    &req(topic_args("topic_read", vec![("key", tx("t.kept"))])),
                    T0,
                    "192.0.2.1",
                )
                .await;
            assert_eq!(field(&r, "messages"), Value::Array(vec![]));
            let r = b
                .handle(
                    "topic_op",
                    &req(topic_args("cubby_get", vec![("id", by(&[1; 16]))])),
                    T0,
                    "192.0.2.1",
                )
                .await;
            assert_eq!(field(&r, "body"), by(b"kept"));
            let r = b
                .handle(
                    "topic_op",
                    &req(topic_args("topic_read", vec![("key", tx("fleet.worklog"))])),
                    T0,
                    "192.0.2.1",
                )
                .await;
            refused_with(&r, "unknown_topic");
        });
    }

    /// `topics_enabled = true` in the deployment config: topics and cubbies work.
    #[test]
    fn topics_on_works() {
        block_on(async {
            let a = ident("alice", 1);
            let mut b = bus(&[&a]).await;
            for (n, args) in [
                topic_args("topic_create", create("t.on", "persistent")),
                topic_args(
                    "topic_post",
                    vec![("key", tx("t.on")), ("body", by(b"hi")), ("ts", un(T0 as u64))],
                ),
                topic_args("topic_read", vec![("key", tx("t.on"))]),
                topic_args("cubby_put", vec![("id", by(&[1; 16])), ("body", by(b"sealed"))]),
                topic_args("cubby_list", vec![]),
            ]
            .into_iter()
            .enumerate()
            {
                b = configured(b, Some("true")).await;
                let r = b
                    .handle("topic_op", &request(&a, args, n as u8 + 1, T0), T0, "192.0.2.1")
                    .await;
                assert!(r.ok, "{r:?}");
            }
        });
    }

    /// QA 5, and the dispute's clock skew.
    #[test]
    fn a_post_in_the_grace_voids_the_expiry() {
        block_on(async {
            let a = ident("alice", 1);
            let mut d = Drv::new(bus(&[&a]).await);
            let key = || vec![("key", tx("x.live"))];
            d.ok(&a, "topic_create", create("x.live", "expiring"), T0).await;
            let due = T0 + 8 * 86_400;
            d.ok(&a, "topic_expire", key(), due).await;
            let ahead = |s: i64| vec![("key", tx("x.live")), ("newest_ts", un((due + s) as u64))];
            d.no("stale_ts", &a, "topic_dispute", ahead(301), due).await;
            let post = vec![
                ("key", tx("x.live")),
                ("body", by(b"still here")),
                ("ts", un(due as u64 + 10)),
            ];
            d.ok(&a, "topic_post", post, due + 10).await;
            d.no("conflict", &a, "topic_dispute", ahead(0), due + 10).await;
            d.no("conflict", &a, "topic_expire_run", key(), due + 3700).await;
            d.no("conflict", &a, "topic_expire", key(), due + 3700).await;
            let r = d.ok(&a, "topic_read", key(), due + 3700).await;
            let Value::Array(msgs) = field(&r, "messages") else {
                panic!("{r:?}")
            };
            assert_eq!(msgs.len(), 1);
        });
    }

    /// QA 6: an identity that joined others since it accepted is over the cap at the epoch.
    #[test]
    fn the_persistent_cap_holds_at_the_epoch_change() {
        block_on(async {
            let (a, b) = (ident("alice", 1), ident("bob", 2));
            let mut d = Drv::new(bus(&[&a, &b]).await);
            d.ok(&a, "topic_create", create("t.cap", "persistent"), T0).await;
            accepted(&mut d, &a, &b, "t.cap", T0).await;
            for k in ["b.1", "b.2", "b.3", "b.4", "b.5"] {
                d.ok(&b, "topic_create", create(k, "persistent"), T0).await;
            }
            let after = || names(&["alice", "bob"]);
            d.ok(&a, "topic_propose", vec![("key", tx("t.cap")), ("after", after())], T0)
                .await;
            let named = || vec![("key", tx("t.cap")), ("proposal", un(0))];
            d.ok(&a, "topic_vote_record", named(), T0).await;
            let x = [0u8; 16];
            let mut vote = named();
            vote.push(("commit", by(&commit("t.cap", 0, 1, &["alice", "bob"], &a, &x))));
            vote.push(("reveal", by(&x)));
            d.ok(&a, "topic_vote", vote, T0).await;
            let mut ep = named();
            ep.push(("n", un(2)));
            ep.push(("after", after()));
            d.no("persistent_cap", &a, "topic_epoch", ep, T0).await;
        });
    }

    /// QA 7: topics per creator and proposals per member are bounded, and a read is a page.
    #[test]
    fn topics_proposals_and_reads_are_bounded() {
        block_on(async {
            let (a, b) = (ident("alice", 1), ident("bob", 2));
            let mut d = Drv::new(bus(&[&a, &b]).await);
            for i in 0..crate::topics::TOPICS_PER_CREATOR_MAX {
                d.ok(&a, "topic_create", create(&format!("x.n{i}"), "expiring"), T0)
                    .await;
            }
            d.no("conflict", &a, "topic_create", create("x.over", "expiring"), T0)
                .await;
            // the cap is the creator's own
            d.ok(&b, "topic_create", create("x.over", "expiring"), T0).await;
            let propose = || vec![("key", tx("x.n0")), ("after", names(&["alice"]))];
            for _ in 0..crate::topics::PROPOSALS_PER_MEMBER_MAX {
                d.ok(&a, "topic_propose", propose(), T0).await;
            }
            d.no("conflict", &a, "topic_propose", propose(), T0).await;
            let page = crate::topics::READ_MESSAGES_MAX as u64;
            for _ in 0..=page {
                let post = vec![("key", tx("x.n0")), ("body", by(b"m")), ("ts", un(T0 as u64))];
                d.ok(&a, "topic_post", post, T0).await;
            }
            for (after, n, more) in [(0, page, true), (page, 1, false)] {
                let r = d
                    .ok(&a, "topic_read", vec![("key", tx("x.n0")), ("after", un(after))], T0)
                    .await;
                let Value::Array(msgs) = field(&r, "messages") else {
                    panic!("{r:?}")
                };
                assert_eq!((msgs.len() as u64, field(&r, "more")), (n, Value::Bool(more)));
            }
        });
    }

    /// QA 8 and 10, and the clamp: a `feed` that is no map, an auditor who is not enrolled
    /// and a body cap out of bounds.
    #[test]
    fn a_malformed_feed_an_unknown_auditor_and_a_large_cap() {
        block_on(async {
            let a = ident("alice", 1);
            let mut d = Drv::new(bus(&[&a]).await);
            let with = |k: &str, name: &'static str, v: Value| {
                let mut p = create(k, "persistent");
                p.push((name, v));
                p
            };
            d.no(
                "bad_request",
                &a,
                "topic_create",
                with("t.a", "auditor", tx("nobody")),
                T0,
            )
            .await;
            for (k, asked, given) in [("t.big", 1_000_000, 2000), ("t.zero", 0, 1)] {
                let r = d.ok(&a, "topic_create", with(k, "body_cap", un(asked)), T0).await;
                assert_eq!(field(&r, "body_cap"), un(given));
            }
            let post = vec![
                ("key", tx("t.big")),
                ("body", by(b"m")),
                ("ts", un(T0 as u64)),
                ("feed", tx("bot")),
            ];
            d.no("bad_request", &a, "topic_post", post, T0).await;
        });
    }

    /// QA 9: a cubby entry carries the size, and a row that does not decode is no empty book.
    #[test]
    fn a_cubby_entry_has_its_size_and_a_broken_row_is_not_an_empty_one() {
        block_on(async {
            let a = ident("alice", 1);
            let mut d = Drv::new(bus(&[&a]).await);
            d.ok(&a, "cubby_put", vec![("id", by(&[1; 16])), ("body", by(b"four"))], T0)
                .await;
            let log = entries(d.bus.as_ref().expect("a bus")).await;
            let e = log
                .iter()
                .find(|e| e.labels.iter().any(|l| l == "cubby_put"))
                .expect("an entry");
            assert_eq!((e.actor.as_str(), e.ts, e.blen), ("alice", T0, Some(260)));
            d.ok(&a, "topic_create", create("t.x", "persistent"), T0).await;
            let q = &mut d.bus.as_mut().expect("a bus").queue;
            q.topic_apply(&[], &mut |_| vec![("book".to_string(), Some(vec![0xff]))])
                .await
                .unwrap();
            d.no("store_unavailable", &a, "topic_create", create("t.y", "persistent"), T0)
                .await;
        });
    }
}
