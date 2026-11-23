// SPDX-License-Identifier: AGPL-3.0-only

//! The space kinds of the ledger (spaces spec §5.5, §7.3). An existing kind has exactly 18
//! fields ([`super::Entry`]); a space kind has exactly 19. Fields 2 to 6, 14 and 15 mean what
//! they mean in every entry (index, ledger `prev`, time, kind, actor, outcome, labels); 7 to
//! 13 and 16 to 18 are null; field 19 is a closed map per kind with integer keys from 1, every
//! key present, an absent value null. Anything else is `bad` to every reader.
//!
//! S1 writes `version` and `leave`; K4 adds `audit_read` (§6 R6.1), and erratum 9 (F-203)
//! `space_create` and `role_change`. The other kinds of §7.3 are added with the parts that
//! write them; until then a reader sees them as unknown kinds (contract 8.4).

use super::{MAX_LABEL, MAX_LABELS};
use crate::space::{Kind, SaltSource};
use crate::{Error, id};
use ciborium::Value;
use ed25519_dalek::SigningKey;
use plasma_core_crypto::{canonical, sign};

/// Fields of the common part a space kind leaves null (§5.5).
pub const NULL_FIELDS: [i128; 10] = [7, 8, 9, 10, 11, 12, 13, 16, 17, 18];
/// The field that holds a space kind's own map.
pub const SPACE_FIELD: i128 = 19;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpKind {
    Version,
    Leave,
    AuditRead,
    SpaceCreate,
    RoleChange,
}

impl SpKind {
    pub const ALL: [SpKind; 5] = [
        SpKind::Version,
        SpKind::Leave,
        SpKind::AuditRead,
        SpKind::SpaceCreate,
        SpKind::RoleChange,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            SpKind::Version => "version",
            SpKind::Leave => "leave",
            SpKind::AuditRead => "audit_read",
            SpKind::SpaceCreate => "space_create",
            SpKind::RoleChange => "role_change",
        }
    }
    pub fn parse(s: &str) -> Option<SpKind> {
        SpKind::ALL.into_iter().find(|k| k.as_str() == s)
    }
    /// The number of keys of this kind's field 19.
    pub fn keys(self) -> usize {
        match self {
            SpKind::Version => 11,
            SpKind::Leave => 6,
            SpKind::AuditRead => 9,
            SpKind::SpaceCreate => 3,
            SpKind::RoleChange => 6,
        }
    }
}

/// Field 19 of a `version` entry, one per main-log entry (§7.3). The key label and `signed`
/// or `attested` are labels (field 15), not keys (§5.5). Never the key itself (C-N4), never a
/// body hash: `version` covers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// 1: the space id.
    pub space: [u8; 32],
    /// 2: `mid`; null for a `close`, which has no key.
    pub mid: Option<[u8; 32]>,
    /// 3: the entry's `seq` in the main log.
    pub seq: u64,
    /// 4: the entry's `version`.
    pub version: [u8; 32],
    /// 5: the header's `prev`: the memory's previous `version`, null on its first; for a
    /// `close`, the main log's head it was checked against (never null).
    pub prev: Option<[u8; 32]>,
    /// 6: `put`, `tombstone`, `restore` or `close`.
    pub op: Kind,
    /// 7: the body length; null exactly when the op has no body.
    pub blen: Option<u64>,
    /// 8: the space's retention class.
    pub class: String,
    /// 9: who made the salt; null exactly when the op has no body.
    pub salt: Option<SaltSource>,
    /// 10: the accepting ask's head `version`, only on a `put` that carries it.
    pub answers: Option<[u8; 32]>,
    /// 11: the version a `restore` restores; null on every other op, always present.
    pub restores: Option<[u8; 32]>,
}

/// Field 19 of a `leave` entry (§6 R4.2, §7.3). No `mid`, no body length; `prev` is the main
/// log's head, not a memory's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leave {
    /// 1: the space id.
    pub space: [u8; 32],
    /// 2: the `leave`'s `seq` in the main log.
    pub seq: u64,
    /// 3: its `version`.
    pub version: [u8; 32],
    /// 4: the rights the leaver held at this entry, in ascending order, no repeats.
    pub rights: Vec<String>,
    /// 5: true when the leaver was the last holder of `write`.
    pub ownerless: bool,
    /// 6: the main log's head the leave was checked against (never null).
    pub prev: [u8; 32],
}

/// What an `audit_read` served (§7.3): the space's wrapped audit key, or a read of its log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAct {
    Key,
    Read,
}

impl AuditAct {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditAct::Key => "key",
            AuditAct::Read => "read",
        }
    }
    pub fn parse(s: &str) -> Option<AuditAct> {
        [AuditAct::Key, AuditAct::Read].into_iter().find(|a| a.as_str() == s)
    }
}

/// The longest `reason` an `audit_read` carries, in bytes (§7.3).
pub const MAX_REASON: usize = 256;

/// Field 19 of an `audit_read` entry (§6 R6.1, §7.3): one per call by `audit-reader`, never
/// folded, durable before the bytes leave. The keys are §7.3's, numbered in its order
/// (RULED: the architect's D3, erratum 5); `spec/vectors/space/ledger.json` pins them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRead {
    /// 1: the space id.
    pub space: [u8; 32],
    /// 2: the reader, the verified caller.
    pub reader: String,
    /// 3: `key` (the wrapped audit key) or `read`.
    pub act: AuditAct,
    /// 4: the `seq` range served, both ends inclusive; null for a `key` and for a `list`.
    pub range: Option<(u64, u64)>,
    /// 5: SHA-256 of the answer bytes served.
    pub served_hash: [u8; 32],
    /// 6: the main log's head `seq` when served: recorded, never checked.
    pub head: u64,
    /// 7: why, in the reader's words: 1 to [`MAX_REASON`] bytes.
    pub reason: String,
    /// 8: the hash of the signed request.
    pub req_hash: [u8; 32],
    /// 9: the request's time.
    pub time: i64,
}

/// The names of the §2 record, the closed set key 2 of a `space_create` holds. Row 10 is two
/// names, `nonce` and `time`. `audit_seed` is not one: it is stripped before the record is
/// stored (erratum 4).
pub const RECORD_FIELDS: [&str; 14] = [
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
];
/// The one class an agent's `create` makes; every other class is made by registry op `space`.
pub const CREATE_CLASS: &str = "conversation";

/// Field 19 of a `space_create` entry (§2 rule 5, §5.5; erratum 9 item 1): one entry per
/// space made, by a `create` (it replaces the `call` entry) or by registry op `space` (the
/// `registry` entry at i, this at i + 1). The caller is field 6 and is not repeated.
#[derive(Debug, Clone, PartialEq)]
pub struct SpaceCreate {
    /// 1: the space id the `space` row holds; for a `create`, the request hash.
    pub space: [u8; 32],
    /// 2: the §2 record as stored: the decoded map, text names as keys (as the registry body
    /// writes it), in deterministic order, `audit_seed` stripped. Never the signed request
    /// bytes. Build it with [`SpaceCreate::record_of`].
    pub record: Value,
    /// 3: the `registry` entry's hash (its field 16) when op `space` made the space; null for
    /// a `create`.
    pub entry: Option<[u8; 32]>,
}

// `Value` is not `Eq` only for its floats, and a record holding one is refused: deterministic
// CBOR forbids them (protocol §2), so `validate` never passes one.
impl Eq for SpaceCreate {}

/// Field 19 of a `role_change` entry (§6 R2.2; erratum 9 item 4): one per registry op `group`
/// that changes a role, the `registry` entry at i and this at i + 1. The actor is field 6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleChange {
    /// 1: the role, `group:<name>`.
    pub role: String,
    /// 2: the identities added, strictly ascending, maybe none. A first record adds every
    /// member.
    pub added: Vec<String>,
    /// 3: the identities removed, the same. A retirement removes every former member.
    pub removed: Vec<String>,
    /// 4: the key ids whose signatures the registry entry carries, strictly ascending
    /// bytewise.
    pub signers: Vec<[u8; 16]>,
    /// 5: the record's `read_only` after the change.
    pub read_only: bool,
    /// 6: the `registry` entry's hash (its field 16).
    pub entry: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Version(Version),
    Leave(Leave),
    AuditRead(AuditRead),
    SpaceCreate(SpaceCreate),
    RoleChange(RoleChange),
}

impl Body {
    pub fn kind(&self) -> SpKind {
        match self {
            Body::Version(_) => SpKind::Version,
            Body::Leave(_) => SpKind::Leave,
            Body::AuditRead(_) => SpKind::AuditRead,
            Body::SpaceCreate(_) => SpKind::SpaceCreate,
            Body::RoleChange(_) => SpKind::RoleChange,
        }
    }
}

/// A ledger entry of a space kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceEntry {
    pub i: u64,
    pub prev: [u8; 32],
    pub ts: i64,
    pub actor: String,
    pub outcome: String,
    pub labels: Vec<String>,
    pub body: Body,
}

fn int(v: i128) -> Value {
    Value::Integer(v.try_into().expect("fits"))
}
fn b32(b: &[u8; 32]) -> Value {
    Value::Bytes(b.to_vec())
}
fn opt_b32(v: &Option<[u8; 32]>) -> Value {
    v.as_ref().map_or(Value::Null, b32)
}

fn bad(what: &str) -> Error {
    Error::header(&format!("ledger: space {what}"))
}
fn get_uint(v: &Value, n: &str) -> Result<u64, Error> {
    match v {
        Value::Integer(i) => u64::try_from(i128::from(*i)).map_err(|_| bad(n)),
        _ => Err(bad(n)),
    }
}
fn get_text(v: &Value, n: &str) -> Result<String, Error> {
    match v {
        Value::Text(t) => Ok(t.clone()),
        _ => Err(bad(n)),
    }
}
fn get_b32(v: &Value, n: &str) -> Result<[u8; 32], Error> {
    match v {
        Value::Bytes(b) => b.as_slice().try_into().map_err(|_| bad(n)),
        _ => Err(bad(n)),
    }
}
fn nullable<T>(v: &Value, f: impl FnOnce(&Value) -> Result<T, Error>) -> Result<Option<T>, Error> {
    if matches!(v, Value::Null) {
        Ok(None)
    } else {
        f(v).map(Some)
    }
}

/// The map of integer keys `1..=n`, each exactly once, as a slice indexed by key − 1.
fn closed_map(v: &Value, n: usize, what: &str) -> Result<Vec<Value>, Error> {
    let Value::Map(m) = v else {
        return Err(bad(&format!("{what}: not a map")));
    };
    if m.len() != n {
        return Err(bad(&format!("{what}: exactly {n} keys")));
    }
    let mut f: Vec<Option<Value>> = vec![None; n];
    for (k, val) in m {
        let Value::Integer(i) = k else {
            return Err(bad(&format!("{what}: key")));
        };
        let i: i128 = (*i).into();
        if !(1..=n as i128).contains(&i) || f[(i - 1) as usize].is_some() {
            return Err(bad(&format!("{what}: unknown key")));
        }
        f[(i - 1) as usize] = Some(val.clone());
    }
    Ok(f.into_iter().map(|v| v.expect("all present")).collect())
}

impl Version {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (int(1), b32(&self.space)),
            (int(2), opt_b32(&self.mid)),
            (int(3), int(self.seq as i128)),
            (int(4), b32(&self.version)),
            (int(5), opt_b32(&self.prev)),
            (int(6), Value::Text(self.op.as_str().into())),
            (int(7), self.blen.map_or(Value::Null, |n| int(n as i128))),
            (int(8), Value::Text(self.class.clone())),
            (
                int(9),
                self.salt.map_or(Value::Null, |s| Value::Text(s.as_str().into())),
            ),
            (int(10), opt_b32(&self.answers)),
            (int(11), opt_b32(&self.restores)),
        ])
    }
    fn from_value(v: &Value) -> Result<Version, Error> {
        let f = closed_map(v, SpKind::Version.keys(), "version")?;
        Ok(Version {
            space: get_b32(&f[0], "space")?,
            mid: nullable(&f[1], |v| get_b32(v, "mid"))?,
            seq: get_uint(&f[2], "seq")?,
            version: get_b32(&f[3], "version")?,
            prev: nullable(&f[4], |v| get_b32(v, "prev"))?,
            op: Kind::parse(&get_text(&f[5], "op")?).ok_or_else(|| bad("op"))?,
            blen: nullable(&f[6], |v| get_uint(v, "blen"))?,
            class: get_text(&f[7], "class")?,
            salt: nullable(&f[8], |v| {
                SaltSource::parse(&get_text(v, "salt")?).ok_or_else(|| bad("salt"))
            })?,
            answers: nullable(&f[9], |v| get_b32(v, "answers"))?,
            restores: nullable(&f[10], |v| get_b32(v, "restores"))?,
        })
    }
    /// §7.3: the op is one of the main log's four; a key exactly when the op has one; a body
    /// length and a salt source exactly when it has a body; `answers` only on a `put`.
    fn validate(&self) -> Result<(), Error> {
        if !matches!(self.op, Kind::Put | Kind::Tombstone | Kind::Restore | Kind::Close) {
            return Err(bad("version op"));
        }
        if self.mid.is_some() != self.op.has_key() {
            return Err(bad("mid exactly when the op has a key"));
        }
        if !self.op.has_key() && self.prev.is_none() {
            return Err(bad("a close names the main log's head"));
        }
        if self.blen.is_some() != self.op.has_body() || self.salt.is_some() != self.op.has_body() {
            return Err(bad("body length and salt source exactly when the op has a body"));
        }
        if self.answers.is_some() && self.op != Kind::Put {
            return Err(bad("answers only on a put"));
        }
        if self.restores.is_some() != (self.op == Kind::Restore) {
            return Err(bad("restores exactly on a restore"));
        }
        if !id::valid_token(&self.class) {
            return Err(bad("class"));
        }
        Ok(())
    }
}

impl Leave {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (int(1), b32(&self.space)),
            (int(2), int(self.seq as i128)),
            (int(3), b32(&self.version)),
            (
                int(4),
                Value::Array(self.rights.iter().map(|r| Value::Text(r.clone())).collect()),
            ),
            (int(5), Value::Bool(self.ownerless)),
            (int(6), b32(&self.prev)),
        ])
    }
    fn from_value(v: &Value) -> Result<Leave, Error> {
        let f = closed_map(v, SpKind::Leave.keys(), "leave")?;
        Ok(Leave {
            space: get_b32(&f[0], "space")?,
            seq: get_uint(&f[1], "seq")?,
            version: get_b32(&f[2], "version")?,
            rights: match &f[3] {
                Value::Array(a) => a.iter().map(|r| get_text(r, "rights")).collect::<Result<_, _>>()?,
                _ => return Err(bad("rights")),
            },
            ownerless: match &f[4] {
                Value::Bool(b) => *b,
                _ => return Err(bad("ownerless")),
            },
            prev: get_b32(&f[5], "prev")?,
        })
    }
    /// The rights are tokens in strictly ascending order, so one set has one encoding; an
    /// ownerless `leave` is by a holder of `write`.
    fn validate(&self) -> Result<(), Error> {
        if self.rights.iter().any(|r| !id::valid_token(r)) || self.rights.windows(2).any(|w| w[0] >= w[1]) {
            return Err(bad("rights"));
        }
        if self.ownerless && !self.rights.iter().any(|r| r == "write") {
            return Err(bad("ownerless without write"));
        }
        Ok(())
    }
}

impl AuditRead {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (int(1), b32(&self.space)),
            (int(2), Value::Text(self.reader.clone())),
            (int(3), Value::Text(self.act.as_str().into())),
            (
                int(4),
                self.range
                    .map_or(Value::Null, |(a, b)| Value::Array(vec![int(a as i128), int(b as i128)])),
            ),
            (int(5), b32(&self.served_hash)),
            (int(6), int(self.head as i128)),
            (int(7), Value::Text(self.reason.clone())),
            (int(8), b32(&self.req_hash)),
            (int(9), int(self.time as i128)),
        ])
    }
    fn from_value(v: &Value) -> Result<AuditRead, Error> {
        let f = closed_map(v, SpKind::AuditRead.keys(), "audit_read")?;
        Ok(AuditRead {
            space: get_b32(&f[0], "space")?,
            reader: get_text(&f[1], "reader")?,
            act: AuditAct::parse(&get_text(&f[2], "act")?).ok_or_else(|| bad("act"))?,
            range: nullable(&f[3], |v| match v {
                Value::Array(a) if a.len() == 2 => Ok((get_uint(&a[0], "range")?, get_uint(&a[1], "range")?)),
                _ => Err(bad("range")),
            })?,
            served_hash: get_b32(&f[4], "served_hash")?,
            head: get_uint(&f[5], "head")?,
            reason: get_text(&f[6], "reason")?,
            req_hash: get_b32(&f[7], "req_hash")?,
            time: match &f[8] {
                Value::Integer(i) => i64::try_from(i128::from(*i)).map_err(|_| bad("time"))?,
                _ => return Err(bad("time")),
            },
        })
    }
    /// A valid reader; a `key` serves no range; a range runs forward; a reason is 1 to 256
    /// bytes.
    fn validate(&self) -> Result<(), Error> {
        if !id::valid_id(&self.reader) {
            return Err(bad("reader"));
        }
        if self.act == AuditAct::Key && self.range.is_some() {
            return Err(bad("a key fetch serves no range"));
        }
        if self.range.is_some_and(|(a, b)| a > b) {
            return Err(bad("range"));
        }
        if self.reason.is_empty() || self.reason.len() > MAX_REASON {
            return Err(bad("reason"));
        }
        Ok(())
    }
}

fn texts(v: &Value, n: &str) -> Result<Vec<String>, Error> {
    match v {
        Value::Array(a) => a.iter().map(|t| get_text(t, n)).collect(),
        _ => Err(bad(n)),
    }
}
fn ascending<T: Ord>(v: &[T]) -> bool {
    v.windows(2).all(|w| w[0] < w[1])
}

impl SpaceCreate {
    /// The record as key 2 holds it: `audit_seed` stripped and the map put in deterministic
    /// order, so the entry and a reader's decode of it are the same value.
    pub fn record_of(record: &Value) -> Result<Value, Error> {
        let Value::Map(m) = record else {
            return Err(bad("space_create record: not a map"));
        };
        let kept = m
            .iter()
            .filter(|(k, _)| !matches!(k, Value::Text(t) if t == "audit_seed"))
            .cloned()
            .collect();
        Ok(canonical::decode_strict(&canonical::encode(&Value::Map(kept))?)?)
    }
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (int(1), b32(&self.space)),
            (int(2), self.record.clone()),
            (int(3), opt_b32(&self.entry)),
        ])
    }
    fn from_value(v: &Value) -> Result<SpaceCreate, Error> {
        let f = closed_map(v, SpKind::SpaceCreate.keys(), "space_create")?;
        Ok(SpaceCreate {
            space: get_b32(&f[0], "space")?,
            record: f[1].clone(),
            entry: nullable(&f[2], |v| get_b32(v, "entry"))?,
        })
    }
    /// Key 2 is a map of §2 names only, each once, in deterministic order, with `v` 0 and a
    /// class, parties and auditor; no `audit_seed`. Key 3 is set exactly when the class is
    /// not the one a `create` makes. The rest of §2 is the writer's check, made before the
    /// entry exists (§2 rule 3).
    fn validate(&self) -> Result<(), Error> {
        let Value::Map(m) = &self.record else {
            return Err(bad("space_create record: not a map"));
        };
        let mut names = Vec::with_capacity(m.len());
        for (k, _) in m {
            match k {
                Value::Text(t) if RECORD_FIELDS.contains(&t.as_str()) && !names.contains(&t.as_str()) => {
                    names.push(t.as_str())
                }
                _ => return Err(bad("space_create record: a name outside §2, or twice")),
            }
        }
        let get = |n: &str| {
            m.iter()
                .find(|(k, _)| matches!(k, Value::Text(t) if t == n))
                .map(|(_, v)| v)
        };
        if get("v") != Some(&int(0)) {
            return Err(bad("space_create record: v"));
        }
        let class = match get("class") {
            Some(Value::Text(c)) => c.as_str(),
            _ => return Err(bad("space_create record: class")),
        };
        if !matches!(get("parties"), Some(Value::Array(a)) if !a.is_empty())
            || !matches!(get("auditor"), Some(Value::Map(_)))
        {
            return Err(bad("space_create record: parties and auditor"));
        }
        if canonical::decode_strict(&canonical::encode(&self.record)?)? != self.record {
            return Err(bad("space_create record: not in deterministic order"));
        }
        if self.entry.is_some() == (class == CREATE_CLASS) {
            return Err(bad("space_create entry: set exactly when the registry made the space"));
        }
        Ok(())
    }
}

impl RoleChange {
    fn to_value(&self) -> Value {
        let names = |v: &[String]| Value::Array(v.iter().map(|n| Value::Text(n.clone())).collect());
        Value::Map(vec![
            (int(1), Value::Text(self.role.clone())),
            (int(2), names(&self.added)),
            (int(3), names(&self.removed)),
            (
                int(4),
                Value::Array(self.signers.iter().map(|k| Value::Bytes(k.to_vec())).collect()),
            ),
            (int(5), Value::Bool(self.read_only)),
            (int(6), b32(&self.entry)),
        ])
    }
    fn from_value(v: &Value) -> Result<RoleChange, Error> {
        let f = closed_map(v, SpKind::RoleChange.keys(), "role_change")?;
        Ok(RoleChange {
            role: get_text(&f[0], "role")?,
            added: texts(&f[1], "added")?,
            removed: texts(&f[2], "removed")?,
            signers: match &f[3] {
                Value::Array(a) => a
                    .iter()
                    .map(|k| match k {
                        Value::Bytes(b) => b.as_slice().try_into().map_err(|_| bad("signers")),
                        _ => Err(bad("signers")),
                    })
                    .collect::<Result<_, _>>()?,
                _ => return Err(bad("signers")),
            },
            read_only: match &f[4] {
                Value::Bool(b) => *b,
                _ => return Err(bad("read_only")),
            },
            entry: get_b32(&f[5], "entry")?,
        })
    }
    /// A `group:` role of the group grammar; the names valid ids, each list strictly
    /// ascending, none both added and removed; at least one signer, strictly ascending. Whether
    /// the record changed anything at all (R2.2) is the writer's check: a `read_only` flip with
    /// no member moved is a change this entry alone cannot see.
    fn validate(&self) -> Result<(), Error> {
        if !self
            .role
            .strip_prefix(crate::svc::GROUP_SUBJECT_PREFIX)
            .is_some_and(crate::svc::valid_group)
        {
            return Err(bad("role"));
        }
        for (list, n) in [(&self.added, "added"), (&self.removed, "removed")] {
            if list.iter().any(|m| !id::valid_id(m)) || !ascending(list) {
                return Err(bad(n));
            }
        }
        if self.added.iter().any(|m| self.removed.binary_search(m).is_ok()) {
            return Err(bad("a name both added and removed"));
        }
        if self.signers.is_empty() || !ascending(&self.signers) {
            return Err(bad("signers"));
        }
        Ok(())
    }
}

impl SpaceEntry {
    pub fn kind(&self) -> SpKind {
        self.body.kind()
    }

    pub fn to_value(&self) -> Value {
        let mut m = vec![
            (int(1), int(1)),
            (int(2), int(self.i as i128)),
            (int(3), Value::Bytes(self.prev.to_vec())),
            (int(4), int(self.ts as i128)),
            (int(5), Value::Text(self.kind().as_str().into())),
            (int(6), Value::Text(self.actor.clone())),
        ];
        m.extend((7..=13).map(|k| (int(k), Value::Null)));
        m.push((int(14), Value::Text(self.outcome.clone())));
        m.push((
            int(15),
            Value::Array(self.labels.iter().map(|l| Value::Text(l.clone())).collect()),
        ));
        m.extend((16..=18).map(|k| (int(k), Value::Null)));
        let body = match &self.body {
            Body::Version(v) => v.to_value(),
            Body::Leave(l) => l.to_value(),
            Body::AuditRead(a) => a.to_value(),
            Body::SpaceCreate(c) => c.to_value(),
            Body::RoleChange(r) => r.to_value(),
        };
        m.push((int(SPACE_FIELD), body));
        Value::Map(m)
    }

    /// Exactly 19 fields; the ten of [`NULL_FIELDS`] null; field 5 a space kind and field 19
    /// that kind's closed map.
    pub fn from_value(v: &Value) -> Result<SpaceEntry, Error> {
        let f = closed_map(v, 19, "entry")?;
        let g = |k: i128| &f[(k - 1) as usize];
        if NULL_FIELDS.iter().any(|k| !matches!(g(*k), Value::Null)) {
            return Err(bad("fields 7 to 13 and 16 to 18 are null"));
        }
        if get_uint(g(1), "v")? != 1 {
            return Err(bad("v"));
        }
        let kind = SpKind::parse(&get_text(g(5), "kind")?).ok_or_else(|| bad("kind"))?;
        let body = match kind {
            SpKind::Version => Body::Version(Version::from_value(g(SPACE_FIELD))?),
            SpKind::Leave => Body::Leave(Leave::from_value(g(SPACE_FIELD))?),
            SpKind::AuditRead => Body::AuditRead(AuditRead::from_value(g(SPACE_FIELD))?),
            SpKind::SpaceCreate => Body::SpaceCreate(SpaceCreate::from_value(g(SPACE_FIELD))?),
            SpKind::RoleChange => Body::RoleChange(RoleChange::from_value(g(SPACE_FIELD))?),
        };
        Ok(SpaceEntry {
            i: get_uint(g(2), "i")?,
            prev: get_b32(g(3), "prev")?,
            ts: match g(4) {
                Value::Integer(i) => i64::try_from(i128::from(*i)).map_err(|_| bad("ts"))?,
                _ => return Err(bad("ts")),
            },
            actor: get_text(g(6), "actor")?,
            outcome: get_text(g(14), "outcome")?,
            labels: match g(15) {
                Value::Array(a) => a.iter().map(|l| get_text(l, "labels")).collect::<Result<_, _>>()?,
                _ => return Err(bad("labels")),
            },
            body,
        })
    }

    /// The common rules of §10.1 as they apply to a space kind: `prev` all-zero exactly at
    /// i = 0; an authenticated actor; outcome `ok`, since a space entry records an accepted
    /// event and a refusal is a `call` entry (§7.3: no entry, no row); labels bounded.
    pub fn validate(&self) -> Result<(), Error> {
        if self.prev.iter().all(|b| *b == 0) != (self.i == 0) {
            return Err(bad("prev all-zero exactly at i = 0"));
        }
        if self.ts < 0 {
            return Err(bad("ts"));
        }
        if self.actor == super::UNAUTHENTICATED || !id::valid_id(&self.actor) {
            return Err(bad("actor"));
        }
        if self.outcome != "ok" {
            return Err(bad("outcome"));
        }
        if self.labels.len() > MAX_LABELS || self.labels.iter().any(|l| l.is_empty() || l.len() > MAX_LABEL) {
            return Err(bad("labels"));
        }
        match &self.body {
            Body::Version(v) => v.validate(),
            Body::Leave(l) => l.validate(),
            Body::AuditRead(a) => a.validate(),
            Body::SpaceCreate(c) => c.validate(),
            Body::RoleChange(r) => r.validate(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(canonical::encode(&self.to_value())?)
    }

    /// Signed exactly as every entry is: COSE_Sign1 by the ledger key, purpose `ledger`.
    pub fn sign(&self, ledger_key: &SigningKey, ledger_kid: &[u8; 16], bus_id: &str) -> Result<Vec<u8>, Error> {
        let payload = self.encode()?;
        Ok(sign::sign1(
            ledger_key,
            ledger_kid,
            &sign::content_type("ledger"),
            &plasma_core_crypto::domain(bus_id, "ledger"),
            &payload,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{self, Read};

    fn version() -> SpaceEntry {
        SpaceEntry {
            i: 7,
            prev: [3; 32],
            ts: 1_800_000_000,
            actor: "trent".into(),
            outcome: "ok".into(),
            labels: vec!["file".into(), "signed".into()],
            body: Body::Version(Version {
                space: [0x5a; 32],
                mid: Some([1; 32]),
                seq: 1,
                version: [2; 32],
                prev: None,
                op: Kind::Put,
                blen: Some(11),
                class: "short".into(),
                salt: Some(SaltSource::Bus),
                answers: None,
                restores: None,
            }),
        }
    }
    fn leave() -> SpaceEntry {
        SpaceEntry {
            body: Body::Leave(Leave {
                space: [0x5a; 32],
                seq: 4,
                version: [9; 32],
                rights: vec!["ask".into(), "read".into(), "write".into()],
                ownerless: true,
                prev: [8; 32],
            }),
            ..version()
        }
    }
    fn map(e: &SpaceEntry) -> Vec<(Value, Value)> {
        let Value::Map(m) = e.to_value() else { unreachable!() };
        m
    }
    fn set(m: &mut [(Value, Value)], k: i128, v: Value) {
        m.iter_mut().find(|(key, _)| *key == int(k)).unwrap().1 = v;
    }
    fn body_of(m: &mut [(Value, Value)]) -> &mut Vec<(Value, Value)> {
        let Some((_, Value::Map(b))) = m.iter_mut().find(|(k, _)| *k == int(19)) else {
            unreachable!()
        };
        b
    }

    #[test]
    fn round_trip_and_read_as_space() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        for e in [
            version(),
            leave(),
            audit_read(),
            space_create(),
            topic_create(),
            role_change(),
        ] {
            assert_eq!(SpaceEntry::from_value(&e.to_value()).unwrap(), e);
            let signed = e.sign(&sk, &[1; 16], "bus").unwrap();
            assert_eq!(
                ledger::read(&signed, &sk.verifying_key(), "bus").unwrap(),
                Read::Space(Box::new(e.clone()))
            );
            // a writer's strict parser of the 18-field kinds never takes a space entry
            assert!(ledger::parse(&signed).is_err());
        }
    }

    #[test]
    fn eighteen_and_nineteen_never_cross() {
        // a space kind with 18 fields
        let mut m = map(&version());
        m.retain(|(k, _)| *k != int(19));
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        // an old kind with 19 fields
        let mut m = ledger::tests::sample().to_value();
        let Value::Map(ref mut mm) = m else { unreachable!() };
        mm.push((int(19), Value::Map(vec![])));
        assert!(ledger::Entry::from_value(&m).is_err());
    }

    #[test]
    fn common_fields_seven_to_eighteen_stay_null() {
        for k in NULL_FIELDS {
            let mut m = map(&version());
            set(&mut m, k, Value::Bytes(vec![0; 32]));
            assert!(SpaceEntry::from_value(&Value::Map(m)).is_err(), "field {k}");
        }
    }

    #[test]
    fn field_19_is_closed() {
        // unknown key
        let mut m = map(&version());
        body_of(&mut m).push((int(12), Value::Null));
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        // missing key, even one whose value would be null
        let mut m = map(&version());
        body_of(&mut m).retain(|(k, _)| *k != int(10));
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        let mut m = map(&version());
        body_of(&mut m).retain(|(k, _)| *k != int(11));
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        let mut m = map(&leave());
        body_of(&mut m).retain(|(k, _)| *k != int(6));
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        // a leave's prev is never null
        let mut m = map(&leave());
        set(body_of(&mut m), 6, Value::Null);
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        // a value of another type
        let mut m = map(&version());
        set(body_of(&mut m), 3, Value::Text("1".into()));
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        let mut m = map(&leave());
        set(body_of(&mut m), 5, Value::Null);
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        // a leave's map under the version kind
        let mut m = map(&leave());
        set(&mut m, 5, Value::Text("version".into()));
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
    }

    #[test]
    fn version_rules() {
        let with = |f: fn(&mut Version)| {
            let mut e = version();
            let Body::Version(v) = &mut e.body else { unreachable!() };
            f(v);
            e.validate()
        };
        assert!(with(|_| {}).is_ok());
        assert!(with(|v| v.op = Kind::Ask).is_err());
        assert!(with(|v| v.op = Kind::Leave).is_err());
        assert!(with(|v| v.mid = None).is_err());
        assert!(with(|v| v.salt = None).is_err());
        assert!(with(|v| v.blen = None).is_err());
        assert!(with(|v| v.class = "Short".into()).is_err());
        assert!(with(|v| v.answers = Some([4; 32])).is_ok());
        assert!(
            with(|v| {
                v.op = Kind::Tombstone;
                v.answers = Some([4; 32]);
                (v.blen, v.salt) = (None, None);
            })
            .is_err()
        );
        assert!(
            with(|v| {
                v.op = Kind::Tombstone;
                (v.blen, v.salt) = (None, None);
            })
            .is_ok()
        );
        assert!(with(|v| v.op = Kind::Tombstone).is_err()); // a body length on a tombstone
        // a close names the main log's head (draft 16): prev never null
        assert!(
            with(|v| {
                v.op = Kind::Close;
                (v.mid, v.blen, v.salt) = (None, None, None);
                v.prev = Some([5; 32]);
            })
            .is_ok()
        );
        assert!(
            with(|v| {
                v.op = Kind::Close;
                (v.mid, v.blen, v.salt) = (None, None, None);
            })
            .is_err()
        );
        // restores exactly on a restore (draft 17, key 11)
        assert!(with(|v| v.restores = Some([6; 32])).is_err());
        assert!(
            with(|v| {
                v.op = Kind::Restore;
                v.restores = Some([6; 32]);
            })
            .is_ok()
        );
        assert!(with(|v| v.op = Kind::Restore).is_err());
    }

    fn audit_read() -> SpaceEntry {
        SpaceEntry {
            i: 9,
            prev: [4; 32],
            ts: 1_800_000_100,
            actor: "trent".into(),
            outcome: "ok".into(),
            labels: vec!["read".into()],
            body: Body::AuditRead(AuditRead {
                space: [0x5a; 32],
                reader: "audit-reader".into(),
                act: AuditAct::Read,
                range: Some((1, 3)),
                served_hash: [6; 32],
                head: 3,
                reason: "quarterly review".into(),
                req_hash: [8; 32],
                time: 1_800_000_099,
            }),
        }
    }

    #[test]
    fn audit_read_rules() {
        let with = |f: fn(&mut AuditRead)| {
            let mut e = audit_read();
            let Body::AuditRead(a) = &mut e.body else {
                unreachable!()
            };
            f(a);
            e.validate()
        };
        assert!(with(|_| {}).is_ok());
        assert!(with(|a| a.range = None).is_ok()); // a `list`
        assert!(
            with(|a| {
                a.act = AuditAct::Key;
                a.range = None;
            })
            .is_ok()
        );
        assert!(with(|a| a.act = AuditAct::Key).is_err()); // a key fetch serves no range
        assert!(with(|a| a.range = Some((4, 3))).is_err());
        assert!(with(|a| a.reason.clear()).is_err());
        assert!(with(|a| a.reason = "x".repeat(MAX_REASON)).is_ok());
        assert!(with(|a| a.reason = "x".repeat(MAX_REASON + 1)).is_err());
        assert!(with(|a| a.reader = "Not An Id".into()).is_err());
        // field 19 is closed: nine keys, a range of two
        let mut m = map(&audit_read());
        body_of(&mut m).pop();
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        let mut m = map(&audit_read());
        body_of(&mut m)[3].1 = Value::Array(vec![int(1)]);
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        let mut m = map(&audit_read());
        body_of(&mut m)[2].1 = Value::Text("write".into());
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
    }

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }
    fn record(class: &str, extra: Vec<(Value, Value)>) -> Value {
        let mut m = vec![
            (t("v"), int(0)),
            (t("class"), t(class)),
            (
                t("parties"),
                Value::Array(vec![Value::Array(vec![
                    t("trent"),
                    Value::Array(vec![t("read"), t("write")]),
                ])]),
            ),
            (
                t("auditor"),
                Value::Map(vec![(t("kid"), t(&"2d".repeat(16))), (t("witness"), t("none"))]),
            ),
            (t("sealed"), Value::Bool(false)),
            (t("retention"), t("keep")),
        ];
        m.extend(extra);
        SpaceCreate::record_of(&Value::Map(m)).unwrap()
    }
    fn space_create() -> SpaceEntry {
        SpaceEntry {
            labels: vec![],
            body: Body::SpaceCreate(SpaceCreate {
                space: [0x5a; 32],
                record: record(
                    CREATE_CLASS,
                    vec![(t("nonce"), t("n-1")), (t("time"), int(1_800_000_000))],
                ),
                entry: None,
            }),
            ..version()
        }
    }
    fn topic_create() -> SpaceEntry {
        SpaceEntry {
            body: Body::SpaceCreate(SpaceCreate {
                space: [0x5b; 32],
                record: record("topic", vec![(t("name"), t("qa")), (t("notice"), t("subscribers"))]),
                entry: Some([0x6e; 32]),
            }),
            ..space_create()
        }
    }
    fn role_change() -> SpaceEntry {
        SpaceEntry {
            labels: vec![],
            body: Body::RoleChange(RoleChange {
                role: "group:qa".into(),
                added: vec!["judy".into(), "trent".into()],
                removed: vec!["peggy".into()],
                signers: vec![[1; 16], [2; 16]],
                read_only: false,
                entry: [0x6e; 32],
            }),
            ..version()
        }
    }

    #[test]
    fn space_create_rules() {
        let with = |e: SpaceEntry, f: &dyn Fn(&mut SpaceCreate)| {
            let mut e = e;
            let Body::SpaceCreate(c) = &mut e.body else {
                unreachable!()
            };
            f(c);
            e.validate()
        };
        assert!(with(space_create(), &|_| {}).is_ok());
        assert!(with(topic_create(), &|_| {}).is_ok());
        // key 3 set exactly when the registry made the space
        assert!(with(space_create(), &|c| c.entry = Some([1; 32])).is_err());
        assert!(with(topic_create(), &|c| c.entry = None).is_err());
        // the record: §2 names only, never the seed, v 0, the required fields
        fn push(k: &'static str, v: Value) -> impl Fn(&mut SpaceCreate) {
            move |c: &mut SpaceCreate| {
                let Value::Map(m) = &mut c.record else { unreachable!() };
                m.push((t(k), v.clone()));
            }
        }
        assert!(with(space_create(), &push("audit_seed", t("00"))).is_err());
        assert!(with(space_create(), &push("title", t("x"))).is_err());
        assert!(with(space_create(), &push("v", int(0))).is_err()); // twice
        assert!(with(space_create(), &|c| c.record = record(CREATE_CLASS, vec![])).is_ok());
        fn drop(k: &'static str) -> impl Fn(&mut SpaceCreate) {
            move |c: &mut SpaceCreate| {
                let Value::Map(m) = &mut c.record else { unreachable!() };
                m.retain(|(n, _)| *n != t(k));
            }
        }
        for k in ["v", "class", "parties", "auditor"] {
            assert!(with(space_create(), &drop(k)).is_err(), "{k}");
        }
        assert!(with(space_create(), &drop("retention")).is_ok());
        assert!(
            with(space_create(), &|c| {
                let Value::Map(m) = &mut c.record else { unreachable!() };
                m.iter_mut().find(|(k, _)| *k == t("v")).unwrap().1 = int(1);
            })
            .is_err()
        );
        // an integer-keyed map, and a record out of deterministic order
        assert!(with(space_create(), &|c| c.record = Value::Map(vec![(int(1), int(0))])).is_err());
        assert!(
            with(space_create(), &|c| {
                let Value::Map(m) = &mut c.record else { unreachable!() };
                m.reverse();
            })
            .is_err()
        );
        assert!(with(space_create(), &|c| c.record = Value::Array(vec![])).is_err());
        // record_of strips the seed and orders the map
        let Value::Map(mut m) = record(CREATE_CLASS, vec![]) else {
            unreachable!()
        };
        m.reverse();
        m.push((t("audit_seed"), t("00")));
        assert_eq!(
            SpaceCreate::record_of(&Value::Map(m)).unwrap(),
            record(CREATE_CLASS, vec![])
        );
        // field 19 is closed: three keys, a 32-byte entry
        let mut m = map(&topic_create());
        body_of(&mut m).pop();
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        let mut m = map(&topic_create());
        body_of(&mut m)[2].1 = Value::Bytes(vec![0x6e; 31]);
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        let mut m = map(&space_create());
        body_of(&mut m).push((int(4), Value::Null));
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
    }

    #[test]
    fn role_change_rules() {
        let with = |f: fn(&mut RoleChange)| {
            let mut e = role_change();
            let Body::RoleChange(r) = &mut e.body else {
                unreachable!()
            };
            f(r);
            e.validate()
        };
        assert!(with(|_| {}).is_ok());
        // a first record adds every member; a retirement removes them; a read_only flip moves none
        assert!(with(|r| r.removed.clear()).is_ok());
        assert!(with(|r| r.added.clear()).is_ok());
        assert!(
            with(|r| {
                (r.added, r.removed, r.read_only) = (vec![], vec![], true);
            })
            .is_ok()
        );
        assert!(with(|r| r.role = "qa".into()).is_err());
        assert!(with(|r| r.role = "group:".into()).is_err());
        assert!(with(|r| r.role = "group:Not Ok".into()).is_err());
        assert!(with(|r| r.added.reverse()).is_err());
        assert!(with(|r| r.added.push("trent".into())).is_err());
        assert!(with(|r| r.removed.push("Not An Id".into())).is_err());
        assert!(with(|r| r.removed = vec!["trent".into()]).is_err()); // added and removed
        assert!(with(|r| r.signers.clear()).is_err());
        assert!(with(|r| r.signers.reverse()).is_err());
        assert!(with(|r| r.signers.push([2; 16])).is_err());
        // field 19 is closed: six keys, 16-byte kids, a bool
        let mut m = map(&role_change());
        body_of(&mut m).pop();
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        let mut m = map(&role_change());
        body_of(&mut m)[3].1 = Value::Array(vec![Value::Bytes(vec![1; 15])]);
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
        let mut m = map(&role_change());
        body_of(&mut m)[4].1 = Value::Null;
        assert!(SpaceEntry::from_value(&Value::Map(m)).is_err());
    }

    #[test]
    fn leave_rules() {
        let with = |f: fn(&mut Leave)| {
            let mut e = leave();
            let Body::Leave(l) = &mut e.body else { unreachable!() };
            f(l);
            e.validate()
        };
        assert!(with(|_| {}).is_ok());
        assert!(with(|l| l.rights.reverse()).is_err());
        assert!(with(|l| l.rights.push("write".into())).is_err());
        assert!(with(|l| l.rights.retain(|r| r != "write")).is_err()); // ownerless needs write
        assert!(
            with(|l| {
                l.rights.retain(|r| r != "write");
                l.ownerless = false;
            })
            .is_ok()
        );
    }

    #[test]
    fn common_rules() {
        let mut e = version();
        e.outcome = "acl_denied".into();
        assert!(e.validate().is_err());
        let mut e = version();
        e.actor = ledger::UNAUTHENTICATED.into();
        assert!(e.validate().is_err());
        let mut e = version();
        e.i = 0;
        assert!(e.validate().is_err());
    }
}
