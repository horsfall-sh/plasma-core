// SPDX-License-Identifier: AGPL-3.0-only

//! The built-in space handler (A-120 S1; spaces spec §2, §3, §5.4, §6 R5).
//!
//! A call on `/s/svc/space/<scope>/<tool>` is not forwarded: the bus serves it from the space
//! store. It is served only while the registry holds a `space` tool table that is not off; that
//! table is the switch, and the tools are the compiled table [`TOOLS`] (S1: the table's own
//! list is not yet compared with it).
//!
//! The order of checks follows `call` (contract §6.3): the per-identity limit, the tool, the
//! scope rule, the decision (§6 R5: deny rules on the path first, then the record), the body.
//! A space that does not exist answers `acl_denied` with the same bytes as one the caller holds
//! nothing on.
//!
//! **A write** (`create`, `append`, `leave`) reads the ledger head FIRST, then rebuilds the
//! registry view and reads the space, decides again, builds the header and the ledger entry
//! signed on that head, and hands both to the store, which writes them in one transaction or
//! answers `Stale` when the head moved (§5.4, ruling of §12 item 16). After [`WRITE_TRIES`]
//! stale heads the caller gets `busy`: nothing written, safe to repeat.
//!
//! S1 scope, stated: conversations only (identity parties); the main lane only; no author
//! signature (`sig` null) and a bus-made salt; no byte limits, no creation limit; the ledger
//! entry is a `call` entry until step 4 gives the space kinds their own field.

use crate::bus::{Bus, Response, store_err};
use crate::call::{Seen, call_result, labels};
use plasma_core_proto::ledger::space as lsp;
use plasma_core_proto::ledger::{self, Ev};
use plasma_core_proto::path::{self, Class, Effect, Path};
use plasma_core_proto::request::{Args, MAX_CALL_BODY};
use plasma_core_proto::space::{self as sp, Header, Kind, Lane, SaltSource};
use plasma_core_proto::space_decision::{self as sd, Decision, Need, Right, Who};
use plasma_core_proto::space_record::SpaceRecord;
use plasma_core_proto::svc::NOSCOPE;
use plasma_core_proto::validate::{Authenticated, IdentityStatus};
use plasma_core_store::space::{
    Body, Entry as SpaceEntry, LedgerAppend, MemoryHead, Party, SpaceCreate, SpaceHead, SpaceOutcome, SpaceRow,
    SpaceWrite,
};
use plasma_core_store::{
    BlobStore, CounterStore, Hash, LedgerStore, PayloadStore, QueueStore, RegistryStore, SpaceStore, StoreError,
};
use serde_json::{Map, Value as J, json};
use std::collections::{BTreeMap, BTreeSet};

/// The bct of every answer the handler gives.
pub const ANSWER_BCT: &str = "application/json";
/// A body's bct when the caller names none.
pub const DEFAULT_BCT: &str = "text/plain";
/// How many times a write decides again on a moved ledger head before it answers `busy`.
pub const WRITE_TRIES: usize = 4;
pub use plasma_core_proto::space_record::{MAX_PARTIES, MAX_RETENTION_DAYS, valid_retention};
/// `read` and `list`: the default and the most entries in one answer.
pub const DEFAULT_MAX: u32 = 64;
pub const MAX_MAX: u32 = 256;
/// The one class S1 serves.
pub const CONVERSATION: &str = "conversation";
/// The witness setting of a conversation (§7.6): none.
pub const CONVERSATION_WITNESS: &str = "none";
/// The class the admin threshold makes in stage 1 of the spaces rollout.
pub const TOPIC: &str = "topic";
/// The witness setting of a topic (§7.6). v0 does not state it; `none`, as a conversation's,
/// until the architect rules (asked with K2).
pub const TOPIC_WITNESS: &str = "none";
/// The identity that reads sealed spaces through the audit path (§6 R6.1). Never a party.
pub const AUDIT_READER: &str = plasma_core_proto::registry::AUDIT_READER;

/// The witness setting a record of `class` must repeat (§2 field 5), if the bus makes it.
pub fn witness_of(class: &str) -> Option<&'static str> {
    match class {
        CONVERSATION => Some(CONVERSATION_WITNESS),
        TOPIC => Some(TOPIC_WITNESS),
        _ => None,
    }
}
/// Domain of the bus-made salt (§1, S1 only).
const SALT_DOMAIN: &[u8] = b"plasma-core/space-salt/v0";
/// The label the salt key is derived under from the ledger seed (F-177, security's ruling).
const SALT_KEY_LABEL: &[u8] = b"plasma-core/space-salt-key/v0";

/// k_salt = HMAC-SHA256(ledger seed, [`SALT_KEY_LABEL`]): a key of its own, so the signing seed
/// is never a MAC key (F-177). Derived once, when the bus loads its ledger key; zeroized on
/// drop; no `Debug`. Rotating the ledger key changes the salt of every NEW request; a request
/// that already landed is refused as `nonce_reused` before the handler, so a stored salt is
/// never recomputed.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub(crate) struct SaltKey([u8; 32]);

impl SaltKey {
    pub(crate) fn derive(ledger_key: &ed25519_dalek::SigningKey) -> SaltKey {
        let mut seed = zeroize::Zeroizing::new(ledger_key.to_bytes());
        let k = SaltKey(plasma_core_crypto::hash::hmac_sha256(seed.as_ref(), SALT_KEY_LABEL));
        zeroize::Zeroize::zeroize(&mut *seed);
        k
    }
}
/// The read counter, folded like v1's (`call.rs`): label `rule-space`.
const READ_COUNTER: &str = "call/read/space";

/// The compiled tool table: name, what it needs (`None`: any enrolled caller, `noscope`), class.
pub const TOOLS: &[(&str, Option<Need>, Class)] = &[
    ("create", None, Class::Write),
    ("mine", None, Class::Read),
    ("info", Some(Need::Any), Class::Read),
    ("append", Some(Need::Right(Right::Write)), Class::Write),
    ("read", Some(Need::Right(Right::Read)), Class::Read),
    ("get", Some(Need::Right(Right::Read)), Class::Read),
    ("list", Some(Need::Right(Right::Read)), Class::Read),
    ("mark", Some(Need::Right(Right::Read)), Class::Read),
    ("leave", Some(Need::Any), Class::Write),
];

/// The rights a `space_party` row keeps, as bits.
pub fn rights_bits(rights: &[Right]) -> u8 {
    rights.iter().fold(0, |b, r| b | bit(*r))
}

pub(crate) fn bit(r: Right) -> u8 {
    match r {
        Right::Read => 1,
        Right::Ask => 2,
        Right::Write => 4,
    }
}

/// The rights of a bit set, in the order read, ask, write.
pub fn bits_rights(bits: u8) -> Vec<Right> {
    [Right::Read, Right::Ask, Right::Write]
        .into_iter()
        .filter(|r| bits & bit(*r) != 0)
        .collect()
}

fn right_name(r: Right) -> &'static str {
    match r {
        Right::Read => "read",
        Right::Ask => "ask",
        Right::Write => "write",
    }
}

/// The derived name of a conversation (§2 field 3): `c-` and the first 30 characters of the
/// lower-case base32 of its id. 150 bits of the id; a path segment of 32.
pub fn conversation_name(id: &Hash) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::from("c-");
    let (mut acc, mut n) = (0u32, 0u32);
    for b in id {
        acc = (acc << 8) | u32::from(*b);
        n += 8;
        while n >= 5 && out.len() < 32 {
            n -= 5;
            out.push(A[((acc >> n) & 31) as usize] as char);
        }
        // full: stop before n grows past what a u32 can mask (K2 C2: a shift overflow in debug)
        if out.len() >= 32 {
            break;
        }
        acc &= (1 << n) - 1;
    }
    out
}

/// The space store of a bus that has none: every space call is `store_unavailable`.
pub struct NoSpaces;

fn none<T>() -> Result<T, StoreError> {
    Err(StoreError::Unavailable("no space store".into()))
}

impl SpaceStore for NoSpaces {
    async fn create(&mut self, _: SpaceCreate) -> Result<SpaceOutcome, StoreError> {
        none()
    }
    async fn write(&mut self, _: SpaceWrite) -> Result<SpaceOutcome, StoreError> {
        none()
    }
    async fn space(&self, _: &Hash) -> Result<Option<SpaceRow>, StoreError> {
        none()
    }
    async fn space_by_name(&self, _: &str) -> Result<Option<SpaceRow>, StoreError> {
        none()
    }
    async fn audit_seed(&self, _: &Hash) -> Result<Option<Vec<u8>>, StoreError> {
        none()
    }
    async fn parties(&self, _: &Hash) -> Result<Vec<Party>, StoreError> {
        none()
    }
    async fn mine(&self, _: &str) -> Result<Vec<(Hash, u8)>, StoreError> {
        none()
    }
    async fn head(&self, _: &Hash) -> Result<Option<SpaceHead>, StoreError> {
        none()
    }
    async fn memory(&self, _: &Hash, _: &str) -> Result<Option<MemoryHead>, StoreError> {
        none()
    }
    async fn log(&self, _: &Hash, _: u64, _: u32) -> Result<Vec<SpaceEntry>, StoreError> {
        none()
    }
    async fn version(&self, _: &Hash, _: &Hash) -> Result<Option<SpaceEntry>, StoreError> {
        none()
    }
    async fn list(&self, _: &Hash, _: Option<&str>, _: u32) -> Result<Vec<SpaceEntry>, StoreError> {
        none()
    }
    async fn cursor(&self, _: &Hash, _: &str) -> Result<u64, StoreError> {
        none()
    }
    async fn mark(&mut self, _: &Hash, _: &str, _: u64) -> Result<u64, StoreError> {
        none()
    }
    async fn changed(&self, _: &str, _: u8) -> Result<u64, StoreError> {
        none()
    }
    async fn open_topic(&mut self, _: SpaceRow, _: u8) -> Result<SpaceOutcome, StoreError> {
        none()
    }
    async fn changed_in(&self, _: &Hash, _: &str) -> Result<bool, StoreError> {
        none()
    }
}

/// What the handler reads of one space.
#[derive(Debug, Clone)]
struct State {
    row: SpaceRow,
    parties: Vec<Party>,
    head: SpaceHead,
}

/// Whether `who` is named by party entry `entry` (R2.3: a role resolved now, `*` every live id).
fn names(entry: &str, who: &str, roles: &BTreeMap<String, BTreeSet<String>>, live: &BTreeSet<String>) -> bool {
    match Who::parse(entry) {
        Some(Who::Id(id)) => id == who,
        Some(Who::Role(g)) => roles.get(&g).is_some_and(|m| m.contains(who)),
        Some(Who::Everyone) => live.contains(who),
        None => false,
    }
}

/// Whether party entry `entry` resolves to at least one live identity now.
fn resolves_live(entry: &str, roles: &BTreeMap<String, BTreeSet<String>>, live: &BTreeSet<String>) -> bool {
    match Who::parse(entry) {
        Some(Who::Id(id)) => live.contains(&id),
        Some(Who::Role(g)) => roles.get(&g).is_some_and(|m| m.iter().any(|w| live.contains(w))),
        Some(Who::Everyone) => !live.is_empty(),
        None => false,
    }
}

impl State {
    fn party(&self, who: &str) -> Option<&Party> {
        self.parties.iter().find(|p| p.who == who)
    }
    /// The caller's rights: every entry that names it now, none for an entry it has left.
    fn rights(&self, who: &str, roles: &BTreeMap<String, BTreeSet<String>>, live: &BTreeSet<String>) -> u8 {
        rights_of(&self.parties, who, roles, live)
    }
}

/// The rights `who` holds through `parties` now: every entry that names it, none for an entry it
/// has left.
pub(crate) fn rights_of(
    parties: &[Party],
    who: &str,
    roles: &BTreeMap<String, BTreeSet<String>>,
    live: &BTreeSet<String>,
) -> u8 {
    parties
        .iter()
        .filter(|p| !p.gone && names(&p.who, who, roles, live))
        .fold(0, |b, p| b | p.rights)
}

/// The JSON a store row keeps for a registry-made topic: the record's §2 fields in a `create`
/// body's shape, so [`retention_of`] and `info` read it as they read a conversation's.
fn record_json(r: &SpaceRecord) -> J {
    let mut m = Map::new();
    m.insert("v".into(), json!(0));
    m.insert("class".into(), json!(r.class));
    m.insert("name".into(), json!(r.name));
    m.insert("parties".into(), json!(r.parties));
    m.insert(
        "auditor".into(),
        json!({"kid": r.auditor_kid, "witness": r.auditor_witness}),
    );
    m.insert("sealed".into(), json!(r.sealed));
    m.insert("retention".into(), json!(r.retention));
    if let Some(i) = &r.indexer {
        m.insert("indexer".into(), json!(i));
    }
    m.insert("notice".into(), json!(r.notice));
    if let Some(n) = &r.nonce {
        m.insert("nonce".into(), json!(n));
    }
    if let Some(t) = r.time {
        m.insert("time".into(), json!(t));
    }
    J::Object(m)
}

pub(crate) fn notice_bits(n: &str) -> u8 {
    match n {
        "subscribers" => plasma_core_store::space::NOTICE_SUBSCRIBERS,
        "none" => plasma_core_store::space::NOTICE_NONE,
        _ => plasma_core_store::space::NOTICE_PARTIES,
    }
}

/// A record's parties as the handler holds them. A role or `*` stays as written and is
/// resolved at each call (R2.3); a topic has no leaves.
pub(crate) fn record_parties(r: &SpaceRecord) -> Vec<Party> {
    r.parties
        .iter()
        .map(|(w, rs)| Party {
            who: w.clone(),
            rights: rights_bits(&rs.iter().filter_map(|r| Right::parse(r)).collect::<Vec<_>>()),
            gone: false,
        })
        .collect()
}

/// A space the store made from a `create` (a conversation).
async fn stored_state(spaces: &impl SpaceStore, row: SpaceRow) -> Result<Option<State>, Response> {
    let parties = spaces.parties(&row.id).await.map_err(store_err)?;
    let Some(head) = spaces.head(&row.id).await.map_err(store_err)? else {
        return Ok(None);
    };
    Ok(Some(State { row, parties, head }))
}

/// The view's space of this name, if the registry made one. Cloned out so the store can be
/// written while it is held.
fn topic_of(view: &crate::view::LogView, name: &str) -> Option<crate::view::RecordSpace> {
    view.records.space_by_name(name).cloned()
}

/// A refusal of the handler's own, in v1's `svc_refused` form.
struct Refused {
    status: u16,
    code: &'static str,
    detail: String,
}

fn refused(status: u16, code: &'static str, detail: impl Into<String>) -> Refused {
    Refused {
        status,
        code,
        detail: detail.into(),
    }
}

fn bad_args(detail: impl Into<String>) -> Refused {
    refused(400, "bad_args", detail)
}

type Args_ = Map<String, J>;

fn args_of(body: &[u8]) -> Result<Args_, Refused> {
    if body.is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_slice(body) {
        Ok(J::Object(m)) => Ok(m),
        _ => Err(bad_args("the body is one JSON object")),
    }
}

fn only(a: &Args_, allowed: &[&str]) -> Result<(), Refused> {
    match a.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(bad_args(format!("unknown argument {k}"))),
        None => Ok(()),
    }
}

fn opt_str<'a>(a: &'a Args_, k: &str) -> Result<Option<&'a str>, Refused> {
    match a.get(k) {
        None | Some(J::Null) => Ok(None),
        Some(J::String(s)) => Ok(Some(s)),
        _ => Err(bad_args(format!("{k}: text"))),
    }
}

fn opt_u64(a: &Args_, k: &str) -> Result<Option<u64>, Refused> {
    match a.get(k) {
        None | Some(J::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| bad_args(format!("{k}: a count"))),
    }
}

fn opt_hash(a: &Args_, k: &str) -> Result<Option<Hash>, Refused> {
    match opt_str(a, k)? {
        None => Ok(None),
        Some(h) => plasma_core_proto::hex32(h)
            .filter(|_| h.len() == 64)
            .map(Some)
            .ok_or_else(|| bad_args(format!("{k}: 32 bytes hex"))),
    }
}

fn opt_max(a: &Args_) -> Result<u32, Refused> {
    Ok(opt_u64(a, "max")?.map_or(DEFAULT_MAX, |m| m.clamp(1, u64::from(MAX_MAX)) as u32))
}

/// §2: check a creation record, and answer its parties as rows. S1: a conversation only.
/// The record's `notice`, as the store keeps it; check_record has already held it to the three
/// words, and an absent one is `parties` (draft 17 §5.8).
fn notice_of(rec: &Args_) -> u8 {
    match rec.get("notice").and_then(J::as_str) {
        Some("subscribers") => plasma_core_store::space::NOTICE_SUBSCRIBERS,
        Some("none") => plasma_core_store::space::NOTICE_NONE,
        _ => plasma_core_store::space::NOTICE_PARTIES,
    }
}

/// The most bytes of a wrapped audit seed (`audit_seed`, D1 @5422, provisional).
pub const MAX_AUDIT_SEED: usize = 2048;

/// A sealed record's audit part (§6 R6.1, F-193 §5.7): the per-space audit key's kid, and the
/// wrapped seed with its hash (field 13), which the blob store keeps under that hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Seal {
    pub audit_kid: [u8; 16],
    pub seed: Vec<u8>,
    pub seed_hash: Hash,
}

/// What a checked creation record gives: the party rows, and the seal when it is sealed.
#[derive(Debug)]
pub(crate) struct Checked {
    pub parties: Vec<(String, u8)>,
    pub seal: Option<Seal>,
}

fn hex_field<const N: usize>(rec: &Args_, k: &str) -> Result<[u8; N], String> {
    rec.get(k)
        .and_then(J::as_str)
        .filter(|h| h.len() == 2 * N)
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{k}: {N} bytes hex"))
}

/// Fields 11-13 and the wrapped seed of a sealed record. `master` is the kid of the live
/// `audit-reader` master (erratum 1): absent, no sealed space can be made.
fn check_seal(rec: &Args_, master: Option<[u8; 16]>) -> Result<Seal, String> {
    let Some(master) = master else {
        return Err("sealed: no live audit master".into());
    };
    for k in ["audit_pk", "audit_master", "audit_seed_hash", "audit_seed"] {
        if !rec.contains_key(k) {
            return Err(format!("sealed: {k} missing"));
        }
    }
    if hex_field::<16>(rec, "audit_master")? != master {
        return Err("audit_master: the live audit master's kid".into());
    }
    let pk = rec
        .get("audit_pk")
        .and_then(J::as_str)
        .and_then(|h| hex::decode(h).ok())
        .filter(|b| plasma_core_proto::registry::parse_xwing(b).is_ok())
        .ok_or("audit_pk: an X-Wing COSE_Key, hex")?;
    let seed_hash = hex_field::<32>(rec, "audit_seed_hash")?;
    let seed = rec
        .get("audit_seed")
        .and_then(J::as_str)
        .and_then(|h| hex::decode(h).ok())
        .filter(|b| !b.is_empty() && b.len() <= MAX_AUDIT_SEED)
        .ok_or("audit_seed: 1 to 2048 bytes hex")?;
    if plasma_core_crypto::hash::sha256(&seed) != seed_hash {
        return Err("audit_seed_hash: the SHA-256 of audit_seed".into());
    }
    Ok(Seal {
        audit_kid: plasma_core_proto::registry::kid_of(&pk),
        seed,
        seed_hash,
    })
}

fn check_record(
    rec: &Args_,
    caller: &str,
    live: &BTreeSet<String>,
    kid: &str,
    master: Option<[u8; 16]>,
) -> Result<Checked, String> {
    const FIELDS: [&str; 15] = [
        "v",
        "class",
        "name",
        "parties",
        "auditor",
        "sealed",
        "retention",
        "indexer",
        "notice",
        "nonce",
        "time",
        "audit_pk",
        "audit_master",
        "audit_seed_hash",
        "audit_seed",
    ];
    if let Some(k) = rec.keys().find(|k| !FIELDS.contains(&k.as_str())) {
        return Err(format!("unknown field {k}"));
    }
    if rec.get("v") != Some(&json!(0)) {
        return Err("v: 0".into());
    }
    if rec.get("class").and_then(J::as_str) != Some(CONVERSATION) {
        return Err("class: conversation (S1)".into());
    }
    if rec.contains_key("name") {
        return Err("name: derived for a conversation".into());
    }
    if rec.contains_key("indexer") {
        return Err("indexer: not in S1".into());
    }
    // absent, a conversation is sealed (§2 field 6, the operator's default)
    let seal = match rec.get("sealed") {
        None | Some(J::Bool(true)) => Some(check_seal(rec, master)?),
        Some(J::Bool(false)) => {
            if let Some(k) = ["audit_pk", "audit_master", "audit_seed_hash", "audit_seed"]
                .into_iter()
                .find(|k| rec.contains_key(*k))
            {
                return Err(format!("{k}: on a sealed record only"));
            }
            None
        }
        _ => return Err("sealed: a bool".into()),
    };
    match rec.get("auditor").and_then(J::as_object) {
        Some(a)
            if a.len() == 2
                && a.get("kid").and_then(J::as_str) == Some(kid)
                && a.get("witness").and_then(J::as_str) == Some(CONVERSATION_WITNESS) => {}
        _ => return Err("auditor: the pinned ledger kid and the class's witness setting".into()),
    }
    if !rec.get("retention").and_then(J::as_str).is_some_and(valid_retention) {
        return Err("retention".into());
    }
    match rec.get("notice") {
        None => {}
        Some(J::String(n)) if matches!(n.as_str(), "parties" | "subscribers" | "none") => {}
        _ => return Err("notice".into()),
    }
    match rec.get("nonce") {
        None => {}
        Some(J::String(n)) if n.len() <= 64 && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') => {}
        _ => return Err("nonce".into()),
    }
    if rec.get("time").is_some_and(|t| t.as_i64().is_none()) {
        return Err("time".into());
    }
    let Some(list) = rec.get("parties").and_then(J::as_array) else {
        return Err("parties".into());
    };
    if list.is_empty() || list.len() > MAX_PARTIES {
        return Err("parties: 1 to 16".into());
    }
    let mut rows: Vec<(String, u8)> = vec![];
    for p in list {
        let Some([J::String(who), J::Array(rs)]) = p.as_array().map(Vec::as_slice) else {
            return Err("parties: [who, rights]".into());
        };
        // a conversation names identities only: no role, no `*`
        if !matches!(Who::parse(who), Some(Who::Id(_))) {
            return Err(format!("parties: {who} is not an identity"));
        }
        // the audit reader is never a party (§6 R6.1)
        if who == AUDIT_READER {
            return Err(format!("parties: {AUDIT_READER} is never a party"));
        }
        if !live.contains(who.as_str()) {
            return Err(format!("parties: {who} is no live identity"));
        }
        if rows.iter().any(|(w, _)| w == who) {
            return Err(format!("parties: {who} twice"));
        }
        let mut rights = vec![];
        for r in rs {
            match r.as_str().and_then(Right::parse) {
                Some(r) if !rights.contains(&r) => rights.push(r),
                _ => return Err("parties: an unknown or repeated right".into()),
            }
        }
        if rights.is_empty() {
            return Err("parties: no right".into());
        }
        if rights.contains(&Right::Write) && !rights.contains(&Right::Read) {
            return Err("parties: write without read".into());
        }
        rows.push((who.clone(), rights_bits(&rights)));
    }
    let write = bit(Right::Write);
    if !rows.iter().any(|(w, b)| w == caller && b & write != 0) {
        return Err("parties: the starter holds write".into());
    }
    Ok(Checked { parties: rows, seal })
}

fn hex_opt(h: &Option<Hash>) -> J {
    h.map_or(J::Null, |h| J::String(hex::encode(h)))
}

/// One log entry as an answer row. A header that does not decode is reported as `bad` (§5.4).
fn entry_json(e: &SpaceEntry, with_body: bool) -> J {
    let Ok(h) = Header::decode(&e.header) else {
        return json!({"seq": e.n, "bad": true});
    };
    let mut m = json!({
        "seq": e.n,
        "key": e.key,
        "version": hex::encode(e.version),
        "kind": e.kind,
        "author": e.author,
        "squire": h.squire,
        "time": h.time,
        "prev": hex_opt(&h.prev),
        "bct": h.bct,
        "len": e.len,
        "restores": hex_opt(&h.restores),
    });
    if with_body && let Some(b) = &e.body {
        m["salt"] = J::String(hex::encode(b.salt));
        match std::str::from_utf8(&b.bytes) {
            Ok(t) => m["body"] = J::String(t.into()),
            Err(_) => m["body_hex"] = J::String(hex::encode(&b.bytes)),
        }
    }
    m
}

fn json_bytes(v: &J) -> Vec<u8> {
    serde_json::to_vec(v).expect("a JSON value encodes")
}

/// What a write puts in the log, before the head is known.
#[derive(Clone)]
struct Plan {
    kind: Kind,
    key: Option<String>,
    prev: Option<Hash>,
    body: Option<Vec<u8>>,
    bct: Option<String>,
    /// On a `restore` only: the version of the same memory whose content it equals (§1).
    restores: Option<Hash>,
    /// The body came as `body_hex`: a sealed space's frame comes only so (D5 @5422).
    hex: bool,
}

impl<Q: QueueStore, B: BlobStore, P: PayloadStore, L: LedgerStore, C: CounterStore, R: RegistryStore>
    Bus<Q, B, P, L, C, R>
{
    /// The kid of the live audit master (erratum 1): the current KEM key of the Active
    /// `audit-reader` in this request's view.
    pub(crate) fn audit_master(&self) -> Option<[u8; 16]> {
        self.view()
            .subject(AUDIT_READER)
            .filter(|s| s.status == IdentityStatus::Active)
            .and_then(|s| s.current_kem())
            .map(|k| k.kid)
    }

    /// §6 R6.1 and protocol §12.3: a sealed space's body is a frame whose wrap kids are exactly
    /// the current KEM kids of the parties not gone and Active now, plus the space's audit kid.
    /// The bus reads the frame's shape only. Checked on the view the write decides on.
    fn check_frame(&self, st: &State, audit: [u8; 16], body: &[u8], hex: bool) -> Result<(), Refused> {
        if !hex {
            return Err(bad_args("a sealed space: the frame as body_hex"));
        }
        let got = sp::wrap_rkids(body).map_err(|e| bad_args(format!("body_hex: {e}")))?;
        let v = self.view();
        let mut want: BTreeSet<[u8; 16]> = st
            .parties
            .iter()
            .filter(|p| !p.gone)
            .filter_map(|p| v.subject(&p.who))
            .filter(|s| s.status == IdentityStatus::Active)
            .filter_map(|s| s.current_kem().map(|k| k.kid))
            .collect();
        want.insert(audit);
        // A wrap to one kid twice is refused at parse (rkids strictly ascending); the count
        // keeps the set compare from absorbing one if the parse ever loosens.
        if got.len() != want.len() || got.into_iter().collect::<BTreeSet<_>>() != want {
            return Err(refused(
                403,
                "membership_mismatch",
                "the wraps are not the parties' current keys and the audit key",
            ));
        }
        Ok(())
    }

    /// The live role records, the live rules and the live identities, from this request's view.
    ///
    /// An auditor identity (`audit-reader`, a ledger auditor) is in neither: it never holds a
    /// right through a role or `*` (R6.1, K2 C1). Its one path is the audit read.
    pub(crate) fn world(&self) -> (BTreeMap<String, BTreeSet<String>>, Vec<path::Rule>, BTreeSet<String>) {
        let v = self.view();
        let roles = v
            .records
            .groups
            .iter()
            .map(|(g, m)| (g.clone(), m.iter().filter(|w| !self.is_audit_id(w)).cloned().collect()))
            .collect();
        let live = v
            .subjects
            .iter()
            .filter(|s| s.status == IdentityStatus::Active && plasma_core_proto::id::valid_id(&s.id))
            .filter(|s| !self.is_audit_id(&s.id))
            .map(|s| s.id.clone())
            .collect();
        (roles, v.records.rules.clone(), live)
    }

    /// §6 R5 for a space tool. A space whose party list does not parse is a missing space.
    fn decide_space(
        &self,
        caller: &str,
        name: &str,
        tool: &str,
        need: Need,
        class: Class,
        st: Option<&State>,
    ) -> Decision {
        let space = st.and_then(|s| {
            let parties = s
                .parties
                .iter()
                .map(|p| Who::parse(&p.who).map(|w| (w, bits_rights(p.rights))))
                .collect::<Option<Vec<_>>>()?;
            Some(sd::Space {
                conversation: s.row.class == CONVERSATION,
                parties,
                indexer: None,
                leaves: s.parties.iter().filter(|p| p.gone).map(|p| p.who.clone()).collect(),
            })
        });
        let (roles, rules, live) = self.world();
        let world = sd::World {
            space: space.as_ref(),
            roles: &roles,
            rules: &rules,
            live: &live,
        };
        sd::decide(
            &world,
            caller,
            name,
            &sd::Tool {
                name: tool,
                need,
                class,
            },
        )
    }

    /// The space named `name`. A registry-made topic (§2 rule 8) takes its parties and record
    /// from this request's view and only its log from the store; its store row is opened on
    /// first use, idempotently, at the ledger index of its `space_create` (the registry entry's
    /// index + 1, erratum 9 item 8). A store row that is not
    /// the registry's (another id, or a topic the registry no longer has) is a missing space:
    /// fail closed.
    async fn space_state(&self, spaces: &mut impl SpaceStore, name: &str) -> Result<Option<State>, Response> {
        let topic = topic_of(self.view(), name);
        let row = spaces.space_by_name(name).await.map_err(store_err)?;
        let Some(t) = topic else {
            return match row {
                Some(r) if r.class != TOPIC => stored_state(spaces, r).await,
                _ => Ok(None),
            };
        };
        let record = json_bytes(&record_json(&t.record));
        let row = match row {
            Some(r) if r.id == t.id && r.class == t.record.class => r,
            Some(_) => return Ok(None),
            None => {
                let Some(ledger) = self.topic_create_index(&t.id).await? else {
                    return Err(Response::error(
                        "store_unavailable",
                        "space: the topic's space_create entry",
                        Some(1),
                    ));
                };
                let row = SpaceRow {
                    id: t.id,
                    name: t.record.name.clone(),
                    class: t.record.class.clone(),
                    record: record.clone(),
                    ledger,
                };
                match spaces
                    .open_topic(row.clone(), notice_bits(&t.record.notice))
                    .await
                    .map_err(store_err)?
                {
                    SpaceOutcome::Written { .. } => row,
                    _ => return Ok(None),
                }
            }
        };
        let Some(head) = spaces.head(&row.id).await.map_err(store_err)? else {
            return Ok(None);
        };
        Ok(Some(State {
            row: SpaceRow { record, ..row },
            parties: record_parties(&t.record),
            head,
        }))
    }

    /// A `noscope` tool: any enrolled caller, unless a deny rule applies to the path.
    fn deny_only(&self, caller: &str, path_s: &str, class: Class) -> Option<String> {
        let rec = &self.view().records;
        let denies: Vec<path::Rule> = rec.rules.iter().filter(|r| r.effect == Effect::Deny).cloned().collect();
        match path::decide(&denies, caller, &rec.groups_of(caller), path_s, class) {
            path::Decision::Denied { rule } => Some(rule),
            _ => None,
        }
    }

    /// The bus-made salt of S1 (§1): HMAC-SHA256(k_salt, domain || 0 || request hash)
    /// (F-177). Deterministic per request, so a retry makes the same one; unguessable without
    /// the salt key.
    pub(crate) fn bus_salt(&self, request_hash: &Hash) -> [u8; sp::SALT_LEN] {
        let mut m = SALT_DOMAIN.to_vec();
        m.push(0);
        m.extend_from_slice(request_hash);
        plasma_core_crypto::hash::hmac_sha256(&self.salt_key.0, &m)
    }

    /// A space-kind entry (§5.5), signed to follow `head`.
    /// The ledger index of the `space_create` a registry-made topic's first entry `id` paired
    /// with: i + 1, where `id` is at i (erratum 9 items 3 and 8). `None`, fail closed, unless
    /// that entry verifies under the ledger key and is the `space_create` for `id`.
    async fn topic_create_index(&self, id: &Hash) -> Result<Option<u64>, Response> {
        let Some(i) = self.ledger_index(id).await? else {
            return Ok(None);
        };
        let Some((_, bytes)) = self.ledger.get(i + 1).await.map_err(store_err)? else {
            return Ok(None);
        };
        let pk = self.ledger_key.verifying_key();
        Ok(match ledger::read(&bytes, &pk, &self.cfg.bus_id) {
            Ok(ledger::Read::Space(e))
                if e.i == i + 1
                    && matches!(&e.body, lsp::Body::SpaceCreate(c) if c.space == *id && c.entry == Some(*id)) =>
            {
                Some(i + 1)
            }
            _ => None,
        })
    }

    pub(crate) fn sign_space_on(
        &self,
        head: Option<(u64, Hash)>,
        mut e: lsp::SpaceEntry,
    ) -> Result<LedgerAppend, Response> {
        (e.i, e.prev) = head.map_or((0, [0; 32]), |(i, h)| (i + 1, h));
        let bytes = e
            .sign(&self.ledger_key, &self.ledger_kid, &self.cfg.bus_id)
            .map_err(|x| Response::error("internal", &x.to_string(), None))?;
        Ok(LedgerAppend {
            expected_head: head.map(|(_, h)| h),
            hash: ledger::entry_hash(&bytes),
            bytes,
        })
    }

    /// A refusal of the handler's own: `svc_refused` with `{"code","detail"}`, and an entry.
    async fn space_refuse(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        now: i64,
        seen: &Seen<'_>,
        r: Refused,
    ) -> Response {
        let body = json_bytes(&json!({"code": r.code, "detail": r.detail}));
        let mut l = labels(seen.class, Some(r.status), None, seen.squire);
        l.push(format!("sc-{}", r.code));
        // nothing of a space call's signed request is stored, refused or not (spaces-spec §5.3)
        let _ = request;
        let (peer, hash) = (seen.peer.to_string(), auth.request_hash);
        let index = self
            .append(now, Ev::Call, &auth.caller, "svc_refused", |e| {
                e.peer = Some(peer);
                e.ref_ = Some(hash);
                e.labels = l;
            })
            .await
            .ok();
        call_result(r.status, &body, ANSWER_BCT, index, None, "svc_refused")
    }

    /// A read that worked: counted, not written (as v1's reads, §8.3).
    async fn space_read_ok(&mut self, auth: &Authenticated<'_>, now: i64, seen: &Seen<'_>, answer: J) -> Response {
        let minute = now.div_euclid(60);
        let who = format!("{} {}", auth.caller, seen.peer);
        match self
            .fold_key(minute, &auth.caller, &format!("{who} {READ_COUNTER}"))
            .await
        {
            Ok(true) => {}
            Ok(false) => return self.over_keys(auth, now).await,
            Err(r) => return r,
        }
        if let Err(r) = self.bump(minute, READ_COUNTER, &who).await {
            return r;
        }
        call_result(200, &json_bytes(&answer), ANSWER_BCT, None, None, "ok")
    }

    /// `/s/svc/space/...` (spaces spec §3). Reached from `call` after the path, the retired-key
    /// check and the registry check.
    pub(crate) async fn space_call(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        now: i64,
        seen: &mut Seen<'_>,
        p: &Path<'_>,
        spaces: &mut impl SpaceStore,
    ) -> Response {
        let Args::Call { body, .. } = &auth.request.args else {
            unreachable!("dispatched on Args::Call")
        };
        let minute = now.div_euclid(60);
        let caller = auth.caller.clone();
        let tool = TOOLS.iter().find(|t| t.0 == p.tool).copied();
        // the per-identity limit, counted as the class asked, or as a read
        let write = tool.is_some_and(|t| t.2 != Class::Read);
        match self.rate(&caller, sd::SERVICE, write, minute).await {
            Ok(true) => {}
            Ok(false) => {
                return self
                    .call_refuse(auth, request, now, seen, "rate_limited", "calls per minute", None)
                    .await;
            }
            Err(r) => return r,
        }
        let Some((name, need, class)) = tool else {
            return self
                .call_refuse(auth, request, now, seen, "tool_not_listed", "tool", None)
                .await;
        };
        seen.class = Some(class);
        if need.is_none() != (p.scope == NOSCOPE) {
            return self
                .call_refuse(auth, request, now, seen, "scope_mismatch", "scope", None)
                .await;
        }
        // the audit reader has its own path, and nothing else (erratum 1)
        if caller == AUDIT_READER {
            return self.audit_call(auth, request, now, seen, p, spaces, name, body).await;
        }
        // the decision
        let st = match need {
            None => {
                if let Some(rule) = self.deny_only(&caller, seen.peer, class) {
                    return self
                        .call_refuse(auth, request, now, seen, "policy_denied", "permission", Some(&rule))
                        .await;
                }
                None
            }
            Some(need) => {
                let st = match self.space_state(spaces, p.scope).await {
                    Ok(s) => s,
                    Err(r) => return r,
                };
                // a second `leave` answers as the first did (§3), before R5, which would refuse it
                if name == "leave"
                    && seen.squire.is_none()
                    && st.as_ref().and_then(|s| s.party(&caller)).is_some_and(|p| p.gone)
                {
                    return call_result(200, b"{}", ANSWER_BCT, None, None, "ok");
                }
                let d = self.decide_space(&caller, p.scope, name, need, class, st.as_ref());
                if let Some(code) = d.code() {
                    return self
                        .call_refuse(auth, request, now, seen, code, "permission", d.rule())
                        .await;
                }
                st
            }
        };
        if body.len() > MAX_CALL_BODY {
            return self
                .call_refuse(auth, request, now, seen, "body_too_large", "body", None)
                .await;
        }
        let args = match args_of(body) {
            Ok(a) => a,
            Err(r) => return self.space_refuse(auth, request, now, seen, r).await,
        };
        if matches!(name, "mark" | "leave") && seen.squire.is_some() {
            let r = refused(403, "squire", "refused under a squire name");
            return self.space_refuse(auth, request, now, seen, r).await;
        }
        let answer = match (name, st) {
            ("create", _) => return self.sp_create(auth, request, now, seen, spaces, &args).await,
            ("mine", _) => self.sp_mine(&caller, spaces, &args).await,
            (_, None) => unreachable!("an allowed space tool has a space"),
            ("info", Some(s)) => self.sp_info(&caller, &s, &args),
            ("read", Some(s)) => sp_read(&caller, &s, spaces, &args).await,
            ("get", Some(s)) => sp_get(&s, spaces, &args).await,
            ("list", Some(s)) => sp_list(&s, spaces, &args).await,
            ("mark", Some(s)) => sp_mark(&caller, &s, spaces, &args).await,
            ("append", Some(_)) => match plan_append(&args) {
                Ok(plan) => return self.sp_write(auth, request, now, seen, spaces, p, plan).await,
                Err(r) => Err(Ok(r)),
            },
            ("leave", Some(_)) => match only(&args, &["prev"]).and_then(|()| opt_hash(&args, "prev")) {
                Ok(prev) => {
                    let plan = Plan {
                        kind: Kind::Leave,
                        key: None,
                        prev,
                        body: None,
                        bct: None,
                        restores: None,
                        hex: false,
                    };
                    return self.sp_write(auth, request, now, seen, spaces, p, plan).await;
                }
                Err(r) => Err(Ok(r)),
            },
            _ => unreachable!("every compiled tool is served"),
        };
        match answer {
            Ok(a) => self.space_read_ok(auth, now, seen, a).await,
            Err(Ok(r)) => self.space_refuse(auth, request, now, seen, r).await,
            Err(Err(r)) => r,
        }
    }

    async fn sp_mine(&self, caller: &str, spaces: &impl SpaceStore, a: &Args_) -> Answer {
        only(a, &["changed_only"]).map_err(Ok)?;
        let changed_only = match a.get("changed_only") {
            None | Some(J::Null) => false,
            Some(J::Bool(b)) => *b,
            _ => return Err(Ok(bad_args("changed_only: a bool"))),
        };
        let mut out = vec![];
        let mut held: Vec<(Hash, u8, String, String)> = vec![];
        for (id, bits) in spaces.mine(caller).await.map_err(|e| Err(store_err(e)))? {
            let Some(row) = spaces.space(&id).await.map_err(|e| Err(store_err(e)))? else {
                continue;
            };
            // a topic's rights come from the registry record below, never a stored party row
            if row.class != TOPIC {
                held.push((id, bits, row.name, row.class));
            }
        }
        // the registry-made topics that name the caller now, by id, role or `*` (R2.3)
        let (roles, _, live) = self.world();
        for t in &self.view().records.spaces {
            let bits = rights_of(&record_parties(&t.record), caller, &roles, &live);
            if bits != 0 {
                held.push((t.id, bits, t.record.name.clone(), t.record.class.clone()));
            }
        }
        for (id, bits, name, class) in held {
            let st = |e| Err(store_err(e));
            let mut m = json!({
                "name": name,
                "class": class,
                "rights": bits_rights(bits).into_iter().map(right_name).collect::<Vec<_>>(),
            });
            if bits & bit(Right::Read) != 0 {
                let seq = spaces.head(&id).await.map_err(st)?.map_or(0, |h| h.seq);
                let cursor = spaces.cursor(&id, caller).await.map_err(st)?;
                if changed_only && seq <= cursor {
                    continue;
                }
                m["seq"] = json!(seq);
                m["cursor"] = json!(cursor);
            } else if changed_only {
                continue;
            }
            out.push(m);
        }
        Ok(json!({ "spaces": out }))
    }

    fn sp_info(&self, caller: &str, s: &State, a: &Args_) -> Answer {
        only(a, &[]).map_err(Ok)?;
        let (roles, _, live) = self.world();
        let (owned, state) = self.info_state(s);
        if s.rights(caller, &roles, &live) & bit(Right::Read) == 0 {
            return Ok(json!({"exists": true, "class": s.row.class, "owner": owned}));
        }
        Ok(info_full(s, state))
    }

    /// The `info` a read holder gets, and the audit reader (D2 @5422).
    fn info_state(&self, s: &State) -> (bool, &'static str) {
        let (roles, _, live) = self.world();
        let owned = s
            .parties
            .iter()
            .any(|p| !p.gone && p.rights & bit(Right::Write) != 0 && resolves_live(&p.who, &roles, &live));
        let state = if s.head.closed {
            "closed"
        } else if owned {
            "open"
        } else {
            "ownerless"
        };
        (owned, state)
    }

    /// The audit read path (§6 R6.1, §7.3; erratum 1). `audit-reader` holds no right and is
    /// never a party; it may call `info`, `read`, `get` and `list` on any space, with a
    /// `reason`, and nothing else. Each call that serves bytes writes its own `audit_read`
    /// entry, never folded, and the bytes leave only once that entry is durable: no entry, no
    /// bytes. A space that does not exist answers `acl_denied`, as everywhere.
    #[allow(clippy::too_many_arguments)]
    async fn audit_call(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        now: i64,
        seen: &Seen<'_>,
        p: &Path<'_>,
        spaces: &mut impl SpaceStore,
        tool: &str,
        body: &[u8],
    ) -> Response {
        if !matches!(tool, "info" | "read" | "get" | "list") {
            return self
                .call_refuse(auth, request, now, seen, "acl_denied", "permission", None)
                .await;
        }
        if let Some(rule) = self.deny_only(&auth.caller, seen.peer, Class::Read) {
            return self
                .call_refuse(auth, request, now, seen, "policy_denied", "permission", Some(&rule))
                .await;
        }
        // the arguments first (ruling D4): a refusal on them never depends on whether the
        // space exists
        if body.len() > MAX_CALL_BODY {
            return self
                .call_refuse(auth, request, now, seen, "body_too_large", "body", None)
                .await;
        }
        let mut args = match args_of(body) {
            Ok(a) => a,
            Err(r) => return self.space_refuse(auth, request, now, seen, r).await,
        };
        let reason = match args.remove("reason") {
            Some(J::String(r)) if !r.is_empty() && r.len() <= lsp::MAX_REASON => r,
            _ => {
                let r = bad_args(format!(
                    "reason: 1 to {} bytes, required of {AUDIT_READER}",
                    lsp::MAX_REASON
                ));
                return self.space_refuse(auth, request, now, seen, r).await;
            }
        };
        if tool == "info"
            && let Err(r) = only(&args, &[])
        {
            return self.space_refuse(auth, request, now, seen, r).await;
        }
        let st = match self.space_state(spaces, p.scope).await {
            Ok(Some(s)) => s,
            Ok(None) => {
                return self
                    .call_refuse(auth, request, now, seen, "acl_denied", "permission", None)
                    .await;
            }
            Err(r) => return r,
        };
        let served = match tool {
            // the seed only on a sealed space, and then the act is `key` (ruling D2)
            "info" => match self.audit_info(&st, spaces).await {
                Ok((a, true)) => Ok((a, lsp::AuditAct::Key, None)),
                Ok((a, false)) => Ok((a, lsp::AuditAct::Read, None)),
                Err(e) => Err(e),
            },
            "read" => {
                // no cursor of its own: from the start unless it names `since`
                args.entry("since").or_insert(json!(0));
                sp_read(AUDIT_READER, &st, spaces, &args).await.map(|a| {
                    let ns = a["entries"]
                        .as_array()
                        .map_or(vec![], |e| e.iter().filter_map(|e| e["seq"].as_u64()).collect());
                    let range = ns.first().zip(ns.last()).map(|(a, b)| (*a, *b));
                    (a, lsp::AuditAct::Read, range)
                })
            }
            "get" => sp_get(&st, spaces, &args).await.map(|a| {
                let n = a["seq"].as_u64();
                (a, lsp::AuditAct::Read, n.map(|n| (n, n)))
            }),
            _ => sp_list(&st, spaces, &args)
                .await
                .map(|a| (a, lsp::AuditAct::Read, None)),
        };
        let (answer, act, range) = match served {
            Ok(x) => x,
            Err(Ok(r)) => return self.space_refuse(auth, request, now, seen, r).await,
            Err(Err(r)) => return r,
        };
        let bytes = json_bytes(&answer);
        let e = lsp::SpaceEntry {
            i: 0,
            prev: [0; 32],
            ts: now,
            actor: auth.caller.clone(),
            outcome: "ok".into(),
            labels: space_labels(seen.squire),
            body: lsp::Body::AuditRead(lsp::AuditRead {
                space: st.row.id,
                reader: auth.caller.clone(),
                act,
                range,
                served_hash: plasma_core_crypto::hash::sha256(&bytes),
                head: st.head.seq,
                reason,
                req_hash: auth.request_hash,
                time: now,
            }),
        };
        match self.append_space(e).await {
            Ok(index) => call_result(200, &bytes, ANSWER_BCT, Some(index), None, "ok"),
            // no entry, no bytes
            Err(_) => Response::error("store_unavailable", "audit_read: not written; nothing served", Some(1)),
        }
    }

    /// `info` for the audit reader: the read holder's answer, and on a sealed space the
    /// wrapped seed (`audit_seed`, hex) from the space store, where the create wrote it in the
    /// same write. The flag says whether a seed was served. A sealed space whose seed is gone
    /// answers without it (a shred); an unsealed space never has one (ruling D2).
    async fn audit_info(&self, s: &State, spaces: &impl SpaceStore) -> Result<(J, bool), Result<Refused, Response>> {
        let mut a = info_full(s, self.info_state(s).1);
        if sealed_audit_kid(&s.row).is_none() {
            return Ok((a, false));
        }
        match spaces.audit_seed(&s.row.id).await {
            Ok(Some(seed)) => {
                a["audit_seed"] = J::String(hex::encode(seed));
                Ok((a, true))
            }
            Ok(None) => Ok((a, false)),
            Err(e) => Err(Err(store_err(e))),
        }
    }

    /// A space-kind entry appended on whatever head the ledger has, as [`Bus::append`] does
    /// for a call entry: a moved head is tried again.
    pub(crate) async fn append_space(&mut self, e: lsp::SpaceEntry) -> Result<u64, Response> {
        for _ in 0..8 {
            let head = self.ledger.head().await.map_err(store_err)?;
            let l = self.sign_space_on(head, e.clone())?;
            match self.ledger.append(l.expected_head, l.hash, l.bytes).await {
                Ok(idx) => return Ok(idx),
                Err(StoreError::CasConflict) => continue,
                Err(x) => return Err(store_err(x)),
            }
        }
        Err(Response::error("store_unavailable", "ledger head contention", Some(1)))
    }
}

/// A create's JSON record as CBOR for `space_create` key 2 (erratum 9): the same §2 text
/// names, integers as integers, text as text. A float has no place in a record.
fn cbor_of_json(j: &J) -> Result<ciborium::Value, String> {
    use ciborium::Value as C;
    Ok(match j {
        J::Null => C::Null,
        J::Bool(b) => C::Bool(*b),
        J::Number(n) => match (n.as_u64(), n.as_i64()) {
            (Some(u), _) => C::Integer(u.into()),
            (None, Some(i)) => C::Integer(i.into()),
            _ => return Err("space_create record: a float".into()),
        },
        J::String(s) => C::Text(s.clone()),
        J::Array(a) => C::Array(a.iter().map(cbor_of_json).collect::<Result<_, _>>()?),
        J::Object(m) => C::Map(
            m.iter()
                .map(|(k, v)| Ok((C::Text(k.clone()), cbor_of_json(v)?)))
                .collect::<Result<_, String>>()?,
        ),
    })
}

/// The `info` a read holder gets.
fn info_full(s: &State, state: &str) -> J {
    let record: J = serde_json::from_slice(&s.row.record).unwrap_or(J::Null);
    json!({
        "name": s.row.name,
        "id": hex::encode(s.row.id),
        "class": s.row.class,
        "record": record,
        "state": state,
        "seq": s.head.seq,
    })
}

impl<Q: QueueStore, B: BlobStore, P: PayloadStore, L: LedgerStore, C: CounterStore, R: RegistryStore>
    Bus<Q, B, P, L, C, R>
{
    async fn sp_create(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        now: i64,
        seen: &Seen<'_>,
        spaces: &mut impl SpaceStore,
        rec: &Args_,
    ) -> Response {
        let Args::Call { body, .. } = &auth.request.args else {
            unreachable!("dispatched on Args::Call")
        };
        // the hash of the signed request is the space's id (§2). The request itself is never
        // kept (§5.3): a sealed record's body carries the wrapped seed, and a shred must leave
        // no copy of it; the bus keeps the record, which the space store holds without the seed
        let id = auth.request_hash;
        let name = conversation_name(&id);
        let kid = hex::encode(self.ledger_kid);
        for _ in 0..WRITE_TRIES {
            let head = match self.ledger.head().await {
                Ok(h) => h,
                Err(e) => return store_err(e),
            };
            if let Err(r) = self.refresh_view(now).await {
                return r;
            }
            if let Some(rule) = self.deny_only(&auth.caller, seen.peer, Class::Write) {
                return self
                    .call_refuse(auth, request, now, seen, "policy_denied", "permission", Some(&rule))
                    .await;
            }
            let (_, _, live) = self.world();
            let master = self.audit_master();
            let Checked { parties, seal } = match check_record(rec, &auth.caller, &live, &kid, master) {
                Ok(c) => c,
                Err(d) => {
                    return self
                        .space_refuse(auth, request, now, seen, refused(400, "bad_record", d))
                        .await;
                }
            };
            // erratum 9: the create's entry is `space_create`, in place of a `call` entry. The
            // caller is field 6 (not repeated), field 12 is null, key 3 is null for a create.
            // Key 2 is the decoded record, audit_seed stripped, never the signed bytes.
            let record = match cbor_of_json(&J::Object(rec.clone()))
                .and_then(|v| lsp::SpaceCreate::record_of(&v).map_err(|e| e.to_string()))
            {
                Ok(r) => r,
                // a record the store cannot hold (a float: deterministic CBOR forbids it) is
                // the caller's bad record, refused before anything is written
                Err(x) => {
                    return self
                        .space_refuse(auth, request, now, seen, refused(400, "bad_record", x))
                        .await;
                }
            };
            let e = lsp::SpaceEntry {
                i: 0,
                prev: [0; 32],
                ts: now,
                actor: auth.caller.clone(),
                outcome: "ok".into(),
                labels: space_labels(seen.squire),
                body: lsp::Body::SpaceCreate(lsp::SpaceCreate {
                    space: id,
                    record,
                    entry: None,
                }),
            };
            let ledger = match self.sign_space_on(head, e) {
                Ok(l) => l,
                Err(r) => return r,
            };
            let c = SpaceCreate {
                id,
                name: name.clone(),
                class: CONVERSATION.into(),
                // the signed bytes, unless sealed: then the record without its wrapped seed,
                // which `seed` holds apart (R6.1: wrapped audit keys apart from bodies)
                record: if seal.is_some() {
                    let mut r = rec.clone();
                    r.remove("audit_seed");
                    json_bytes(&J::Object(r))
                } else {
                    body.clone()
                },
                parties,
                ledger,
                notice: notice_of(rec),
                // the one copy a shred removes, in the same write as the space (ruling D1)
                seed: seal.as_ref().map(|s| s.seed.clone()),
            };
            match spaces.create(c).await {
                Ok(SpaceOutcome::Written { ledger }) => {
                    let a = json!({"space": name, "id": hex::encode(id), "ledger": ledger});
                    return call_result(200, &json_bytes(&a), ANSWER_BCT, Some(ledger), None, "ok");
                }
                Ok(SpaceOutcome::Stale) => continue,
                Ok(SpaceOutcome::Exists) => {
                    let r = refused(409, "conflict", "the space exists");
                    return self.space_refuse(auth, request, now, seen, r).await;
                }
                Ok(o) => return Response::error("internal", &format!("create: {o:?}"), None),
                Err(e) => return store_err(e),
            }
        }
        let r = refused(409, "busy", "the ledger head kept moving; nothing written");
        self.space_refuse(auth, request, now, seen, r).await
    }

    /// `append` and `leave`: head first, then every input, decide, build, sign, write (§5.4).
    #[allow(clippy::too_many_arguments)]
    async fn sp_write(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        now: i64,
        seen: &Seen<'_>,
        spaces: &mut impl SpaceStore,
        p: &Path<'_>,
        plan: Plan,
    ) -> Response {
        let (tool, need, class) = TOOLS.iter().find(|t| t.0 == p.tool).copied().expect("a compiled tool");
        let need = need.expect("a space tool");
        // the signed request is never kept: it carries the body a shred removes (§5.3)
        let salt = self.bus_salt(&auth.request_hash);
        for _ in 0..WRITE_TRIES {
            let head = match self.ledger.head().await {
                Ok(h) => h,
                Err(e) => return store_err(e),
            };
            if let Err(r) = self.refresh_view(now).await {
                return r;
            }
            let st = match self.space_state(spaces, p.scope).await {
                Ok(s) => s,
                Err(r) => return r,
            };
            let d = self.decide_space(&auth.caller, p.scope, tool, need, class, st.as_ref());
            if let Some(code) = d.code() {
                return self
                    .call_refuse(auth, request, now, seen, code, "permission", d.rule())
                    .await;
            }
            let st = st.expect("an allow has a space");
            if st.head.closed && plan.kind != Kind::Leave {
                return self
                    .space_refuse(auth, request, now, seen, refused(409, "closed", "closed"))
                    .await;
            }
            if plan.kind == Kind::Leave && st.row.class != CONVERSATION {
                let r = refused(400, "bad_args", "leave: a conversation only");
                return self.space_refuse(auth, request, now, seen, r).await;
            }
            // A restore's content must be the named version's (§1: "content equal to an older
            // version, which it names"): that version of this memory, with a body still held.
            let mut plan = plan.clone();
            if let Some(r) = plan.restores
                && let Err(refusal) = restore_check(spaces, &st, &mut plan, r).await
            {
                return match refusal {
                    Ok(r) => self.space_refuse(auth, request, now, seen, r).await,
                    Err(resp) => resp,
                };
            }
            if let Some(b) = &plan.body
                && let Some(audit) = sealed_audit_kid(&st.row)
                && let Err(r) = self.check_frame(&st, audit, b, plan.hex)
            {
                return self.space_refuse(auth, request, now, seen, r).await;
            }
            // body_hex carries a sealed frame and nothing else (ruling D5)
            if plan.hex && sealed_audit_kid(&st.row).is_none() {
                let r = bad_args("body_hex: only on a sealed space; send body");
                return self.space_refuse(auth, request, now, seen, r).await;
            }
            let n = st.head.seq + 1;
            // A leave and a close name the main log's head (draft 16, the lead's ruling); the
            // caller's prev, when it sends one, must be that head, else `conflict`.
            let prev = if plan.kind.has_key() {
                plan.prev
            } else {
                let at = match main_head(spaces, &st).await {
                    Ok(h) => h,
                    Err(r) => return r,
                };
                if plan.prev.is_some_and(|p| p != at) {
                    let r = refused(409, "conflict", format!("head {}", hex::encode(at)));
                    return self.space_refuse(auth, request, now, seen, r).await;
                }
                Some(at)
            };
            let key = plan
                .key
                .clone()
                .or_else(|| (plan.kind == Kind::Put).then(|| format!("m-{n}")));
            let body_hash = plan.body.as_ref().map(|b| sp::body_hash(&salt, b));
            let header = Header {
                space: st.row.id,
                lane: Lane::Main,
                n,
                key: key.clone(),
                kind: plan.kind,
                prev,
                author: auth.caller.clone(),
                squire: seen.squire.map(String::from),
                time: now,
                bct: plan.bct.clone(),
                blen: plan.body.as_ref().map_or(0, |b| b.len() as u64),
                body_hash,
                answer: None,
                answers: None,
                restores: plan.restores,
                sig: None,
                salt_source: plan.body.as_ref().map(|_| SaltSource::Bus),
            };
            let hb = match header.encode() {
                Ok(b) => b,
                Err(e) => {
                    return self
                        .space_refuse(auth, request, now, seen, bad_args(e.to_string()))
                        .await;
                }
            };
            let version = sp::version(&hb);
            let body = if plan.kind == Kind::Leave {
                let (roles, _, live) = self.world();
                let held = st.rights(&auth.caller, &roles, &live);
                let mut rights: Vec<String> = bits_rights(held)
                    .into_iter()
                    .map(|r| right_name(r).to_string())
                    .collect();
                rights.sort();
                let writer_left = st
                    .parties
                    .iter()
                    .any(|p| p.who != auth.caller && !p.gone && p.rights & bit(Right::Write) != 0);
                lsp::Body::Leave(lsp::Leave {
                    space: st.row.id,
                    seq: n,
                    version,
                    rights,
                    ownerless: held & bit(Right::Write) != 0 && !writer_left,
                    prev: prev.expect("a leave names the head"),
                })
            } else {
                let Some(class) = retention_of(&st.row.record) else {
                    return Response::error("internal", "space record: retention", None);
                };
                lsp::Body::Version(lsp::Version {
                    space: st.row.id,
                    mid: key.as_deref().map(|k| sp::mid(&st.row.id, k)),
                    seq: n,
                    version,
                    prev,
                    op: plan.kind,
                    blen: plan.body.as_ref().map(|b| b.len() as u64),
                    class,
                    salt: plan.body.as_ref().map(|_| SaltSource::Bus),
                    answers: None,
                    restores: plan.restores,
                })
            };
            let e = lsp::SpaceEntry {
                i: 0,
                prev: [0; 32],
                ts: now,
                actor: auth.caller.clone(),
                outcome: "ok".into(),
                labels: space_labels(seen.squire),
                body,
            };
            let ledger = match self.sign_space_on(head, e) {
                Ok(l) => l,
                Err(r) => return r,
            };
            let w = SpaceWrite {
                space: st.row.id,
                n,
                version,
                mid: key.as_deref().map(|k| sp::mid(&st.row.id, k)),
                key: key.clone(),
                kind: plan.kind.as_str().into(),
                author: auth.caller.clone(),
                header: hb,
                body: plan.body.clone().map(|bytes| Body { salt, bytes }),
                len: header.blen,
                // the store's prev is a memory's; a leave's or a close's is the space's head
                prev: if plan.kind.has_key() { plan.prev } else { None },
                closes: plan.kind == Kind::Close,
                leaves: plan.kind == Kind::Leave,
                ledger,
            };
            match spaces.write(w).await {
                Ok(SpaceOutcome::Written { ledger }) => {
                    let a = if plan.kind == Kind::Leave {
                        json!({})
                    } else {
                        json!({"seq": n, "key": key, "version": hex::encode(version), "ledger": ledger})
                    };
                    return call_result(200, &json_bytes(&a), ANSWER_BCT, Some(ledger), None, "ok");
                }
                Ok(SpaceOutcome::Stale) => continue,
                Ok(SpaceOutcome::Conflict { head }) => {
                    let d = format!("head {}", head.map_or("null".into(), hex::encode));
                    return self
                        .space_refuse(auth, request, now, seen, refused(409, "conflict", d))
                        .await;
                }
                Ok(SpaceOutcome::Closed) => {
                    return self
                        .space_refuse(auth, request, now, seen, refused(409, "closed", "closed"))
                        .await;
                }
                Ok(SpaceOutcome::NoSpace) => {
                    return self
                        .call_refuse(auth, request, now, seen, "acl_denied", "permission", None)
                        .await;
                }
                Ok(o) => return Response::error("internal", &format!("write: {o:?}"), None),
                Err(e) => return store_err(e),
            }
        }
        let r = refused(409, "busy", "the ledger head kept moving; nothing written");
        self.space_refuse(auth, request, now, seen, r).await
    }
}

/// A `restore` names a version of the same memory that still holds content: a `put` or a
/// `restore` whose body is not shredded. Its bytes must equal the request's body, and its `bct`
/// the request's when one is sent (absent, the named version's is taken). The answers: a
/// version that is not this memory's, in this space, is `not_found`, the same as a missing
/// one; one with no content is `bad_args`; other content is `bad_args`. Nothing is written.
async fn restore_check(
    spaces: &impl SpaceStore,
    st: &State,
    plan: &mut Plan,
    named: Hash,
) -> Result<(), Result<Refused, Response>> {
    let key = plan.key.as_deref().expect("a restore has a key");
    let found = spaces.version(&st.row.id, &named).await.map_err(st_err)?;
    let Some(e) = found.filter(|e| e.key.as_deref() == Some(key)) else {
        return Err(Ok(refused(404, "not_found", "restores: no such version of this key")));
    };
    let held = Kind::parse(&e.kind).is_some_and(|k| matches!(k, Kind::Put | Kind::Restore));
    let (Some(body), true) = (e.body.as_ref(), held) else {
        return Err(Ok(bad_args("restores: a version with content")));
    };
    let Ok(h) = Header::decode(&e.header) else {
        return Err(Err(Response::error("internal", "restores: a stored header", None)));
    };
    let bct = plan.bct.clone().or(h.bct.clone());
    if plan.body.as_deref() != Some(body.bytes.as_slice()) || bct != h.bct {
        return Err(Ok(bad_args(
            "restores: the body and bct must equal the restored version's",
        )));
    }
    plan.bct = bct;
    Ok(())
}

/// The main log's head `version`: its newest entry's, or the space id before any (a proposal,
/// asked of the architect: the spec says only "never null"). The store's `n == seq + 1`
/// check, inside the write's transaction, keeps it the head the entry is written on.
async fn main_head(spaces: &impl SpaceStore, st: &State) -> Result<Hash, Response> {
    if st.head.seq == 0 {
        return Ok(st.row.id);
    }
    let e = spaces.log(&st.row.id, st.head.seq - 1, 1).await.map_err(store_err)?;
    match e.first() {
        Some(e) if e.n == st.head.seq => Ok(e.version),
        _ => Err(Response::error("internal", "space log: the head entry", None)),
    }
}

/// The labels of a space-kind entry (§5.5): how the caller's key is held (contract 8.1, the
/// same [`crate::call::KEY_LABEL`] a call entry has), `sq-<name>`, and `attested`: in S1 the
/// bus writes every header, unsigned.
fn space_labels(squire: Option<&str>) -> Vec<String> {
    let mut l = vec![crate::call::KEY_LABEL.to_string()];
    if let Some(s) = squire {
        l.push(format!("sq-{s}"));
    }
    l.push("attested".into());
    l
}

/// The audit kid of a sealed space, from its stored record; `None` when it is not sealed. A
/// topic is never sealed (stage 1 §1). A conversation's record was checked at creation, so an
/// absent `sealed` is the default, true; a sealed record whose `audit_pk` does not read back is
/// taken as sealed to no one, and every frame is refused (fail closed).
fn sealed_audit_kid(row: &SpaceRow) -> Option<[u8; 16]> {
    if row.class == TOPIC {
        return None;
    }
    let r: J = serde_json::from_slice(&row.record).ok().unwrap_or(J::Null);
    if r.get("sealed") == Some(&J::Bool(false)) {
        return None;
    }
    let pk = r.get("audit_pk").and_then(J::as_str).and_then(|h| hex::decode(h).ok());
    Some(pk.map_or([0; 16], |pk| plasma_core_proto::registry::kid_of(&pk)))
}

/// The retention class of a stored creation record.
fn retention_of(record: &[u8]) -> Option<String> {
    let r: J = serde_json::from_slice(record).ok()?;
    r.get("retention")?
        .as_str()
        .filter(|s| valid_retention(s))
        .map(String::from)
}

/// A read tool's answer, a refusal of its own, or the bus's own answer (a store failure).
type Answer = Result<J, Result<Refused, Response>>;

fn st_err(e: StoreError) -> Result<Refused, Response> {
    Err(store_err(e))
}

/// `append` arguments (§3). S1: `put`, `tombstone`, `restore` and `close`; no `salt`, `sig` or
/// `answers` yet, and never an `ask-` key. A `restore` names its key, `prev` (the head, as any
/// write to an existing key), `restores` and the restored content as `body` (§3: the writer
/// sends what it signs from v0); the bus checks the content in `sp_write`.
fn plan_append(a: &Args_) -> Result<Plan, Refused> {
    only(a, &["key", "prev", "kind", "body", "body_hex", "bct", "restores"])?;
    let kind = match opt_str(a, "kind")? {
        None => Kind::Put,
        Some(k) => match Kind::parse(k) {
            Some(k @ (Kind::Put | Kind::Tombstone | Kind::Restore | Kind::Close)) => k,
            _ => return Err(bad_args("kind: put, tombstone, restore or close (S1)")),
        },
    };
    let restores = opt_hash(a, "restores")?;
    let key = opt_str(a, "key")?.map(String::from);
    if key
        .as_deref()
        .is_some_and(|k| !sp::valid_key(k) || k.starts_with("ask-"))
    {
        return Err(bad_args("key"));
    }
    let prev = opt_hash(a, "prev")?;
    let hex = a.get("body_hex").is_some_and(|b| !b.is_null());
    let body = match (opt_str(a, "body")?, opt_str(a, "body_hex")?) {
        (Some(_), Some(_)) => return Err(bad_args("body or body_hex, not both")),
        (Some(b), None) => Some(b.as_bytes().to_vec()),
        (None, Some(h)) => Some(hex::decode(h).map_err(|_| bad_args("body_hex: hex"))?),
        (None, None) => None,
    };
    let bct = opt_str(a, "bct")?.map(String::from);
    match kind {
        Kind::Put if body.is_none() => Err(bad_args("put: a body")),
        Kind::Tombstone if key.is_none() || body.is_some() || bct.is_some() => {
            Err(bad_args("tombstone: a key and no body"))
        }
        Kind::Close if key.is_some() || body.is_some() || bct.is_some() => Err(bad_args("close: no key or body")),
        Kind::Restore if key.is_none() || body.is_none() || restores.is_none() => {
            Err(bad_args("restore: a key, the body and restores"))
        }
        k if k != Kind::Restore && restores.is_some() => Err(bad_args("restores: on a restore only")),
        _ => Ok(Plan {
            kind,
            bct: match kind {
                Kind::Put => Some(bct.unwrap_or_else(|| DEFAULT_BCT.into())),
                // absent, the restored version's is taken (restore_check)
                Kind::Restore => bct,
                _ => None,
            },
            key,
            prev,
            body,
            restores,
            hex,
        }),
    }
}

async fn sp_read(caller: &str, s: &State, spaces: &impl SpaceStore, a: &Args_) -> Answer {
    only(a, &["since", "max"]).map_err(Ok)?;
    let since = match opt_u64(a, "since").map_err(Ok)? {
        Some(n) => n,
        None => spaces.cursor(&s.row.id, caller).await.map_err(st_err)?,
    };
    let max = opt_max(a).map_err(Ok)?;
    let entries = spaces.log(&s.row.id, since, max).await.map_err(st_err)?;
    let next = entries.last().map_or(since, |e| e.n);
    Ok(json!({
        "entries": entries.iter().map(|e| entry_json(e, true)).collect::<Vec<_>>(),
        "next": next,
        "seq": s.head.seq,
    }))
}

async fn sp_get(s: &State, spaces: &impl SpaceStore, a: &Args_) -> Answer {
    only(a, &["key", "version"]).map_err(Ok)?;
    let Some(key) = opt_str(a, "key").map_err(Ok)? else {
        return Err(Ok(bad_args("key")));
    };
    let version = match opt_hash(a, "version").map_err(Ok)? {
        Some(v) => Some(v),
        None => spaces.memory(&s.row.id, key).await.map_err(st_err)?.map(|m| m.version),
    };
    let found = match version {
        Some(v) => spaces.version(&s.row.id, &v).await.map_err(st_err)?,
        None => None,
    };
    match found {
        Some(e) if e.key.as_deref() == Some(key) => Ok(entry_json(&e, true)),
        _ => Err(Ok(refused(404, "not_found", "no such key or version"))),
    }
}

async fn sp_list(s: &State, spaces: &impl SpaceStore, a: &Args_) -> Answer {
    only(a, &["after", "max"]).map_err(Ok)?;
    let after = opt_str(a, "after").map_err(Ok)?;
    let max = opt_max(a).map_err(Ok)?;
    let rows = spaces.list(&s.row.id, after, max).await.map_err(st_err)?;
    let next = rows.last().and_then(|e| e.key.clone());
    Ok(json!({
        "memories": rows.iter().map(|e| entry_json(e, false)).collect::<Vec<_>>(),
        "next": next,
    }))
}

async fn sp_mark(caller: &str, s: &State, spaces: &mut impl SpaceStore, a: &Args_) -> Answer {
    only(a, &["upto", "lane"]).map_err(Ok)?;
    if a.get("lane")
        .is_some_and(|l| !l.is_null() && l.as_str() != Some("main"))
    {
        return Err(Ok(bad_args("lane: the main lane only (S1)")));
    }
    let Some(upto) = opt_u64(a, "upto").map_err(Ok)? else {
        return Err(Ok(bad_args("upto")));
    };
    let cursor = spaces.mark(&s.row.id, caller, upto).await.map_err(st_err)?;
    Ok(json!({ "cursor": cursor }))
}

#[cfg(test)]
mod tests;
