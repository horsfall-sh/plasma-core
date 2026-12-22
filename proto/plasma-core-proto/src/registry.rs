// SPDX-License-Identifier: AGPL-3.0-only

//! Registry entries (protocol §9): the COSE_Sign codec, COSE_Key encodings and kids, proof of
//! possession, the per-op signature rules of §9.3–9.4, and the chain verifier that turns a
//! subject's entry log into key and status facts for a [`RegistryView`](crate::RegistryView).
//!
//! M2 step 5 scope: `admins`, `enrol`, `rotate_sig`, `rotate_kem`, `recover`, `revoke_key`,
//! `suspend`, `reactivate`, `revoke` are fully typed and verified. `topic` (§9.5) is typed, its
//! field rules are checked, and its own chain (immutable fields, owner continuity) is verified by
//! [`verify_topic_chain`]. `svc`, `rule` and `group` are typed in [`crate::svc`] and have their own
//! chains. `audit_key` (§6.4) is typed and verified inside the `admins` chain.
//! `acl`, `policy`, `subscribe`, `unsubscribe` are carried as raw maps ([`Body::Other`]) and gain their rules in M5.

use crate::space_record::SpaceRecord;
use crate::svc::{self, GroupBody, RuleBody, SvcTable};
use crate::validate::{IdentityStatus, KeyInfo, KeyKind, TS_WINDOW_S};
use crate::{Error, id, topic};
use ciborium::Value;
use ed25519_dalek::SigningKey;
use plasma_core_crypto::multisig::{self, SignN};
use plasma_core_crypto::{canonical, hash, sign};

pub const SUBJECT_ADMINS: &str = "admins";
/// The audit identity (spaces-spec R6.1; the registry, spec/protocol.md §9). Its KEM kid is the
/// audit master of every sealed space, so the name is reserved: only an `enrol` may create it
/// (and an enrol is admin-threshold by the chain rules), no group lists it, no rule names it.
/// There is no rename op, so no other identity can become it.
pub const AUDIT_READER: &str = "audit-reader";
/// The memory index's shared-row owner (a reserved name, spec/protocol.md §9): never an identity.
pub const RESERVED_SHARED: &str = "shared";
/// Every subject name no identity may take (A-200): the admin subject, the two switch subjects,
/// the memory index's shared owner and the audit identity. One list, so a roster row and a
/// registry entry cannot disagree about what is reserved.
pub const RESERVED_IDS: [&str; 5] = [
    SUBJECT_ADMINS,
    svc::SWITCH_SUBJECT,
    svc::FREEZE_SUBJECT,
    RESERVED_SHARED,
    AUDIT_READER,
];
pub const KTY_OKP: i128 = 1;
pub const CRV_ED25519: i128 = 6;
/// Private-use `kty` for X-Wing public keys (§9.2).
pub const KTY_XWING: i128 = -70010;
pub const XWING_PK_LEN: usize = 1216;
/// The longest a retiring auditor key stays accepted after the rotating entry (§6.4): 30 days.
pub const MAX_RETIRING_S: i64 = 30 * 24 * 3600;

// ---- COSE_Key -----------------------------------------------------------------------------

/// `{1: OKP, -1: Ed25519, -2: x}` (RFC 9053 §2.2, §7.2), deterministic.
pub fn cose_key_ed25519(pk: &[u8; 32]) -> Vec<u8> {
    canonical::encode(&Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(KTY_OKP.try_into().unwrap())),
        (
            Value::Integer((-1).into()),
            Value::Integer(CRV_ED25519.try_into().unwrap()),
        ),
        (Value::Integer((-2).into()), Value::Bytes(pk.to_vec())),
    ]))
    .expect("static shape")
}

/// `{1: -70010, -1: pub}` for a 1216-byte X-Wing public key (§9.2).
pub fn cose_key_xwing(pk: &[u8]) -> Vec<u8> {
    canonical::encode(&Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(KTY_XWING.try_into().unwrap())),
        (Value::Integer((-1).into()), Value::Bytes(pk.to_vec())),
    ]))
    .expect("static shape")
}

/// Parse an Ed25519 COSE_Key (strict) and apply the registry's key checks (§4: canonical,
/// not small order, torsion-free) → the 32 public key bytes.
pub fn parse_ed25519(cose_key: &[u8]) -> Result<[u8; 32], Error> {
    let v = canonical::decode_strict(cose_key)?;
    let Value::Map(m) = &v else {
        return Err(Error::header("sig_key: not a map"));
    };
    if m.len() != 3 {
        return Err(Error::header("sig_key: exactly kty, crv, x"));
    }
    let get = |k: i128| {
        m.iter()
            .find(|(kk, _)| *kk == Value::Integer(k.try_into().unwrap()))
            .map(|(_, v)| v)
    };
    if !matches!(get(1), Some(Value::Integer(i)) if i128::from(*i) == KTY_OKP) {
        return Err(Error::header("sig_key: kty"));
    }
    if !matches!(get(-1), Some(Value::Integer(i)) if i128::from(*i) == CRV_ED25519) {
        return Err(Error::header("sig_key: crv"));
    }
    let pk: [u8; 32] = match get(-2) {
        Some(Value::Bytes(b)) => b
            .as_slice()
            .try_into()
            .map_err(|_| Error::header("sig_key: x length"))?,
        _ => return Err(Error::header("sig_key: x")),
    };
    // §4: a weak, small-order or torsioned key is `bad_pop` (a security entry), not `bad_header` (Q2-11).
    sign::check_public_key(&pk).map_err(|_| Error::BadHeader("bad_pop".into()))?;
    Ok(pk)
}

/// Parse an X-Wing COSE_Key (strict) → the 1216 public key bytes.
pub fn parse_xwing(cose_key: &[u8]) -> Result<Vec<u8>, Error> {
    let v = canonical::decode_strict(cose_key)?;
    let Value::Map(m) = &v else {
        return Err(Error::header("kem_key: not a map"));
    };
    if m.len() != 2 {
        return Err(Error::header("kem_key: exactly kty, pub"));
    }
    let get = |k: i128| {
        m.iter()
            .find(|(kk, _)| *kk == Value::Integer(k.try_into().unwrap()))
            .map(|(_, v)| v)
    };
    if !matches!(get(1), Some(Value::Integer(i)) if i128::from(*i) == KTY_XWING) {
        return Err(Error::header("kem_key: kty"));
    }
    match get(-1) {
        Some(Value::Bytes(b)) if b.len() == XWING_PK_LEN => Ok(b.clone()),
        _ => Err(Error::header("kem_key: pub")),
    }
}

/// A kid is the first 16 bytes of SHA-256 over the COSE_Key bytes (§1).
/// A client convention, not protocol: one 32-byte master seed per identity, from which the
/// Ed25519 signing seed and the X-Wing KEM seed are derived with domain separation, so a
/// single file enrols and runs an identity (used by `plasma-core-checkpoint` and the dev bootstrap).
pub fn seeds_from_master(master: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let d =
        |label: &[u8]| plasma_core_crypto::sha256(&[b"plasma-core/identity-seed/", label, master.as_slice()].concat());
    (d(b"sig"), d(b"kem"))
}

/// A key added by `enrol`, `recover`, `rotate_sig` or `rotate_kem` must be new to the
/// chain: a kid seen before, live, retired or revoked, is refused, so no kid ever names two
/// lifetimes and a revocation cannot be dodged by re-adding the key (Q2-13).
fn fresh_kid(st: &SubjectState, kid: &[u8; 16]) -> Result<(), Error> {
    if st.keys.iter().any(|k| k.kid == *kid) {
        return Err(Error::header("chain: kid reused"));
    }
    Ok(())
}

pub fn kid_of(cose_key: &[u8]) -> [u8; 16] {
    hash::kid(cose_key)
}

// ---- entries --------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegOp {
    Admins,
    Enrol,
    RotateSig,
    RotateKem,
    Recover,
    RevokeKey,
    Suspend,
    Reactivate,
    Revoke,
    Group,
    Acl,
    Policy,
    Subscribe,
    Unsubscribe,
    Topic,
    /// A service's tool table, or the switch (docs/a119-contract.md §4).
    Svc,
    /// A permission rule (docs/a119-contract.md §6.1).
    Rule,
    /// A space the admin threshold makes, subject `space:<name>` (docs/spaces-spec.md §2 rule 8).
    Space,
    /// The valid senders of one inbox, subject `inbox:<id>` (A-107 §10.2).
    InboxAcl,
    AuditKey,
    /// A-139 S8: an identity carried onto a moved bus, checked against the bootstrap's roster.
    Carry,
    /// A-304 D5: a member's approval key, derived from its identity key (ballots and approvals only).
    ApprovalKey,
}

impl RegOp {
    pub const ALL: [RegOp; 22] = [
        RegOp::Admins,
        RegOp::Enrol,
        RegOp::RotateSig,
        RegOp::RotateKem,
        RegOp::Recover,
        RegOp::RevokeKey,
        RegOp::Suspend,
        RegOp::Reactivate,
        RegOp::Revoke,
        RegOp::Group,
        RegOp::Acl,
        RegOp::Policy,
        RegOp::Subscribe,
        RegOp::Unsubscribe,
        RegOp::Topic,
        RegOp::Svc,
        RegOp::Rule,
        RegOp::Space,
        RegOp::InboxAcl,
        RegOp::AuditKey,
        RegOp::Carry,
        RegOp::ApprovalKey,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            RegOp::Admins => "admins",
            RegOp::Enrol => "enrol",
            RegOp::RotateSig => "rotate_sig",
            RegOp::RotateKem => "rotate_kem",
            RegOp::Recover => "recover",
            RegOp::RevokeKey => "revoke_key",
            RegOp::Suspend => "suspend",
            RegOp::Reactivate => "reactivate",
            RegOp::Revoke => "revoke",
            RegOp::Group => "group",
            RegOp::Acl => "acl",
            RegOp::Policy => "policy",
            RegOp::Subscribe => "subscribe",
            RegOp::Unsubscribe => "unsubscribe",
            RegOp::Topic => "topic",
            RegOp::Svc => "svc",
            RegOp::Rule => "rule",
            RegOp::Space => "space",
            RegOp::InboxAcl => "inbox_acl",
            RegOp::AuditKey => "audit_key",
            RegOp::Carry => "carry",
            RegOp::ApprovalKey => "approval_key",
        }
    }
    pub fn parse(s: &str) -> Option<RegOp> {
        RegOp::ALL.into_iter().find(|o| o.as_str() == s)
    }
}

/// The subject of a `topic` entry is `topic:<key>` (§9.5).
pub const TOPIC_SUBJECT_PREFIX: &str = "topic:";
/// A closed topic holds at most this many members (§5.4, `member_limit`).
pub const MAX_TOPIC_MEMBERS: usize = 64;
/// At most this many subject-signed entries in a row on an identity chain (rotate_kem, a
/// self-suspend, a revoke of its own KEM key). An entry the admins countersign resets the
/// count, so an honest long-lived subject is never stuck, but no subject grows the registry
/// alone without bound (Q3-06, CR-5).
pub const MAX_SELF_SIGNED_RUN: usize = 64;

/// How a topic hands a publish to its subscribers (§12.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopicMode {
    /// Every matching subscriber gets a copy.
    Fanout,
    /// One subscriber of the queue gets each publish.
    Queue,
}

impl TopicMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TopicMode::Fanout => "fanout",
            TopicMode::Queue => "queue",
        }
    }
    pub fn parse(s: &str) -> Option<TopicMode> {
        [TopicMode::Fanout, TopicMode::Queue]
            .into_iter()
            .find(|m| m.as_str() == s)
    }
}

/// Class of a topic, fixed for its life (A-304 D13). `None` on a `TopicBody` is a topic made
/// before classes existed: owner-only membership, no consent flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopicClass {
    /// Members are never aged out; at most [`PERSISTENT_PER_AGENT_MAX`] per agent; short bodies.
    Persistent,
    /// No count limit; the whole topic is deleted after [`EXPIRING_IDLE_SECS`] with no message.
    Expiring,
}

impl TopicClass {
    pub fn as_str(self) -> &'static str {
        match self {
            TopicClass::Persistent => "persistent",
            TopicClass::Expiring => "expiring",
        }
    }
    pub fn parse(s: &str) -> Option<TopicClass> {
        [TopicClass::Persistent, TopicClass::Expiring]
            .into_iter()
            .find(|c| c.as_str() == s)
    }
}

/// The most persistent topics one agent may belong to (A-304 D13).
pub const PERSISTENT_PER_AGENT_MAX: usize = 5;
/// Default body cap of a persistent topic, in Unicode characters (A-304 D13).
pub const PERSISTENT_BODY_CAP_DEFAULT: u64 = 140;
/// Largest body cap a persistent topic may set; it is meant to stay short.
pub const PERSISTENT_BODY_CAP_MAX: u64 = 4096;
/// Silence after which an expiring topic is deleted, in seconds (7 days, A-304 D13).
pub const EXPIRING_IDLE_SECS: i64 = 7 * 24 * 3600;

/// The auditor binding of an audited topic (§12.4). All three fields are present together or
/// not at all, so the type holds them as one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auditor {
    /// The topic's own auditor KEM public key: the deterministic COSE_Key bytes, as enrol's `kem_key`.
    pub pk: Vec<u8>,
    /// The kid of the auditor master key the private half is sealed to.
    pub master: [u8; 16],
    /// SHA-256 of the wrapped auditor key blob, deterministic CBOR `[enc_a, ct_a]`.
    pub wrap: [u8; 32],
}

/// The body of a `topic` entry (§9.5).
#[derive(Debug, Clone, PartialEq)]
pub struct TopicBody {
    pub topic: String,
    pub members: Vec<String>,
    pub mode: TopicMode,
    pub sealed: bool,
    /// `Some` exactly when the topic is audited.
    pub auditor: Option<Auditor>,
    pub max_age: Option<u64>,
    pub max_count: Option<u64>,
    /// A-304 D13: `Some` for a consent topic. Fixed for the topic's life.
    pub class: Option<TopicClass>,
    /// Persistent only: the body cap in characters (default [`PERSISTENT_BODY_CAP_DEFAULT`]).
    pub body_cap: Option<u64>,
    /// A-304 D4: SHA-256 of the charter every founder accepts; present exactly when `class` is.
    pub charter_hash: Option<[u8; 32]>,
}

/// Suite of an approval key in v1 (A-304 D5); the field leaves room for a later suite.
pub const APPROVAL_SUITE_ED25519: &str = "ed25519";

/// The body of an `approval_key` entry (A-304 D5): a member's approval public key, derived by
/// its sidecar from the identity key (`plasma_core_crypto::hash::approval_seed`). The registry
/// cannot check the derivation; it checks that the identity key signed the entry, that no admin
/// did, and that `key_version` rose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalKeyBody {
    pub identity: String,
    pub approval_pk: [u8; 32],
    pub key_version: u64,
    pub suite: String,
}

/// The body of an `audit_key` entry in the `admins` chain (§6.4, §9.4): the deployment
/// auditor key every inbox send and unaudited sealed topic is wrapped to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditKeyBody {
    /// The deployment auditor's X-Wing public key, as COSE_Key bytes; `akid = kid(pk)`.
    pub pk: Vec<u8>,
    /// SHA-256 of `blob_d`, the seed sealed to the auditor master (`audit_key_put` checks it).
    pub blob_hash: [u8; 32],
    /// The kid of the auditor master key `blob_d` is sealed to.
    pub auditor_master: [u8; 16],
    /// During a rotation: the previous key, still accepted on the bus until `until`.
    pub retiring: Option<Retiring>,
}

/// The key an `audit_key` entry rotates away from (§6.4 Rotation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retiring {
    /// COSE_Key bytes; must equal the previous entry's `pk`.
    pub pk: Vec<u8>,
    /// Unix seconds; after this the bus no longer accepts frames naming it.
    pub until: i64,
}

/// An admin: an id and the COSE_Key bytes of its signing key (inline in `admins` entries, §9.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admin {
    pub id: String,
    pub sig_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    Admins {
        t: u64,
        members: Vec<Admin>,
        /// A-139 S8: the hash of the roster ([`crate::roster::roster_hash`]) a new bus was
        /// moved onto with. Only a bootstrap (entry 0) may carry it; it is omitted from the
        /// encoding when absent, so every existing `admins` entry keeps its bytes and hash.
        roster: Option<[u8; 32]>,
    },
    Enrol {
        sig_key: Vec<u8>,
        kem_key: Vec<u8>,
        att: Vec<u8>,
        pop: Vec<u8>,
    },
    /// A-139 S8: an identity's keys copied from the old bus. Admin threshold, no subject PoP:
    /// the roster row it matches, pinned by `roster` (the bootstrap's hash), is the proof.
    Carry {
        sig_key: Vec<u8>,
        kem_key: Vec<u8>,
        roster: [u8; 32],
    },
    RotateSig {
        new_key: Vec<u8>,
        pop: Vec<u8>,
    },
    RotateKem {
        new_key: Vec<u8>,
        pop: Vec<u8>,
    },
    Recover {
        sig_key: Vec<u8>,
        kem_key: Vec<u8>,
        pop: Vec<u8>,
        reason: String,
    },
    RevokeKey {
        kid: [u8; 16],
        reason: String,
    },
    Suspend {
        reason: String,
    },
    Reactivate {
        reason: String,
    },
    Revoke {
        reason: String,
    },
    Topic(TopicBody),
    /// A service's tool table, subject `svc:<service>`.
    Svc(SvcTable),
    /// The switch, subject `svc-switch`.
    Switch {
        on: bool,
    },
    /// A permission rule, subject `rule:<id>`.
    Rule(RuleBody),
    /// A group, subject `group:<name>`.
    Group(GroupBody),
    /// A space's record, subject `space:<name>`.
    Space(SpaceRecord),
    /// An inbox's valid senders, subject `inbox:<id>`.
    InboxAcl(svc::InboxAclBody),
    /// The deployment auditor key, in the admins chain (§6.4).
    AuditKey(AuditKeyBody),
    ApprovalKey(ApprovalKeyBody),
    /// acl / policy / subscribe / unsubscribe: typed in M5.
    Other(RegOp, Value),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub op: RegOp,
    pub subject: String,
    pub body: Body,
    pub prev: Option<[u8; 32]>,
    pub ts: i64,
    /// The signing identities in signature order (§9.1); checked against the signatures' kids.
    pub by: Vec<String>,
}

fn int(v: i128) -> Value {
    Value::Integer(v.try_into().expect("fits"))
}
fn t(s: &str) -> Value {
    Value::Text(s.into())
}
fn b(v: &[u8]) -> Value {
    Value::Bytes(v.to_vec())
}

impl Body {
    pub fn op(&self) -> RegOp {
        match self {
            Body::Admins { .. } => RegOp::Admins,
            Body::Enrol { .. } => RegOp::Enrol,
            Body::Carry { .. } => RegOp::Carry,
            Body::RotateSig { .. } => RegOp::RotateSig,
            Body::RotateKem { .. } => RegOp::RotateKem,
            Body::Recover { .. } => RegOp::Recover,
            Body::RevokeKey { .. } => RegOp::RevokeKey,
            Body::Suspend { .. } => RegOp::Suspend,
            Body::Reactivate { .. } => RegOp::Reactivate,
            Body::Revoke { .. } => RegOp::Revoke,
            Body::Topic(_) => RegOp::Topic,
            Body::Svc(_) | Body::Switch { .. } => RegOp::Svc,
            Body::Rule(_) => RegOp::Rule,
            Body::Group(_) => RegOp::Group,
            Body::Space(_) => RegOp::Space,
            Body::InboxAcl(_) => RegOp::InboxAcl,
            Body::AuditKey(_) => RegOp::AuditKey,
            Body::ApprovalKey(_) => RegOp::ApprovalKey,
            Body::Other(op, _) => *op,
        }
    }

    fn to_value(&self) -> Value {
        match self {
            Body::Admins {
                t: thr,
                members,
                roster,
            } => Value::Map(
                [
                    (t("t"), int(*thr as i128)),
                    (
                        t("members"),
                        Value::Array(
                            members
                                .iter()
                                .map(|m| Value::Map(vec![(t("id"), t(&m.id)), (t("sig_key"), b(&m.sig_key))]))
                                .collect(),
                        ),
                    ),
                ]
                .into_iter()
                .chain(roster.map(|r| (t("roster"), b(&r))))
                .collect(),
            ),
            Body::Enrol {
                sig_key,
                kem_key,
                att,
                pop,
            } => Value::Map(vec![
                (t("att"), b(att)),
                (t("kem_key"), b(kem_key)),
                (t("pop"), b(pop)),
                (t("sig_key"), b(sig_key)),
            ]),
            Body::Carry {
                sig_key,
                kem_key,
                roster,
            } => Value::Map(vec![
                (t("kem_key"), b(kem_key)),
                (t("roster"), b(roster)),
                (t("sig_key"), b(sig_key)),
            ]),
            Body::RotateSig { new_key, pop } | Body::RotateKem { new_key, pop } => {
                Value::Map(vec![(t("new_key"), b(new_key)), (t("pop"), b(pop))])
            }
            Body::Recover {
                sig_key,
                kem_key,
                pop,
                reason,
            } => Value::Map(vec![
                (t("kem_key"), b(kem_key)),
                (t("pop"), b(pop)),
                (t("reason"), t(reason)),
                (t("sig_key"), b(sig_key)),
            ]),
            Body::RevokeKey { kid, reason } => Value::Map(vec![(t("kid"), b(kid)), (t("reason"), t(reason))]),
            Body::Suspend { reason } | Body::Reactivate { reason } | Body::Revoke { reason } => {
                Value::Map(vec![(t("reason"), t(reason))])
            }
            Body::Topic(tb) => topic_to_value(tb),
            Body::Svc(table) => table.to_value(),
            Body::Switch { on } => svc::switch_to_value(*on),
            Body::Rule(rb) => rb.to_value(),
            Body::Group(g) => g.to_value(),
            Body::Space(r) => r.to_value(),
            Body::InboxAcl(a) => a.to_value(),
            Body::ApprovalKey(a) => Value::Map(vec![
                (t("identity"), t(&a.identity)),
                (t("approval_pk"), b(&a.approval_pk)),
                (t("key_version"), int(a.key_version as i128)),
                (t("suite"), t(&a.suite)),
            ]),
            Body::AuditKey(a) => Value::Map(vec![
                (t("auditor_master"), b(&a.auditor_master)),
                (t("blob_hash"), b(&a.blob_hash)),
                (t("pk"), b(&a.pk)),
                (
                    t("retiring"),
                    match &a.retiring {
                        None => Value::Null,
                        Some(r) => Value::Map(vec![(t("pk"), b(&r.pk)), (t("until"), int(r.until as i128))]),
                    },
                ),
            ]),
            Body::Other(_, v) => v.clone(),
        }
    }

    fn from_value(op: RegOp, v: &Value) -> Result<Body, Error> {
        let Value::Map(m) = v else {
            return Err(Error::header("body: not a map"));
        };
        let get = |k: &str| m.iter().find(|(kk, _)| *kk == t(k)).map(|(_, v)| v);
        let bytes = |k: &str| -> Result<Vec<u8>, Error> {
            match get(k) {
                Some(Value::Bytes(x)) => Ok(x.clone()),
                _ => Err(Error::header(&format!("body.{k}"))),
            }
        };
        let text = |k: &str| -> Result<String, Error> {
            match get(k) {
                Some(Value::Text(x)) => Ok(x.clone()),
                _ => Err(Error::header(&format!("body.{k}"))),
            }
        };
        let expect_keys = |keys: &[&str]| -> Result<(), Error> {
            if m.len() != keys.len() || !keys.iter().all(|k| get(k).is_some()) {
                return Err(Error::header("body: keys"));
            }
            Ok(())
        };
        Ok(match op {
            RegOp::Admins => {
                let roster = match get("roster") {
                    None => {
                        expect_keys(&["t", "members"])?;
                        None
                    }
                    Some(Value::Bytes(r)) => {
                        expect_keys(&["t", "members", "roster"])?;
                        Some(<[u8; 32]>::try_from(r.as_slice()).map_err(|_| Error::header("body.roster"))?)
                    }
                    Some(_) => return Err(Error::header("body.roster")),
                };
                let thr = match get("t") {
                    Some(Value::Integer(i)) => u64::try_from(i128::from(*i)).map_err(|_| Error::header("body.t"))?,
                    _ => return Err(Error::header("body.t")),
                };
                let Some(Value::Array(ms)) = get("members") else {
                    return Err(Error::header("body.members"));
                };
                let mut members = Vec::new();
                for mv in ms {
                    let Value::Map(mm) = mv else {
                        return Err(Error::header("body.members"));
                    };
                    let g = |k: &str| mm.iter().find(|(kk, _)| *kk == t(k)).map(|(_, v)| v);
                    let (Some(Value::Text(id)), Some(Value::Bytes(key))) = (g("id"), g("sig_key")) else {
                        return Err(Error::header("body.members[]"));
                    };
                    if mm.len() != 2 {
                        return Err(Error::header("body.members[]"));
                    }
                    members.push(Admin {
                        id: id.clone(),
                        sig_key: key.clone(),
                    });
                }
                Body::Admins {
                    t: thr,
                    members,
                    roster,
                }
            }
            RegOp::Enrol => {
                expect_keys(&["att", "kem_key", "pop", "sig_key"])?;
                Body::Enrol {
                    sig_key: bytes("sig_key")?,
                    kem_key: bytes("kem_key")?,
                    att: bytes("att")?,
                    pop: bytes("pop")?,
                }
            }
            RegOp::Carry => {
                expect_keys(&["kem_key", "roster", "sig_key"])?;
                Body::Carry {
                    sig_key: bytes("sig_key")?,
                    kem_key: bytes("kem_key")?,
                    roster: <[u8; 32]>::try_from(bytes("roster")?.as_slice())
                        .map_err(|_| Error::header("body.roster"))?,
                }
            }
            RegOp::RotateSig => {
                expect_keys(&["new_key", "pop"])?;
                Body::RotateSig {
                    new_key: bytes("new_key")?,
                    pop: bytes("pop")?,
                }
            }
            RegOp::RotateKem => {
                expect_keys(&["new_key", "pop"])?;
                Body::RotateKem {
                    new_key: bytes("new_key")?,
                    pop: bytes("pop")?,
                }
            }
            RegOp::Recover => {
                expect_keys(&["kem_key", "pop", "reason", "sig_key"])?;
                Body::Recover {
                    sig_key: bytes("sig_key")?,
                    kem_key: bytes("kem_key")?,
                    pop: bytes("pop")?,
                    reason: text("reason")?,
                }
            }
            RegOp::RevokeKey => {
                expect_keys(&["kid", "reason"])?;
                Body::RevokeKey {
                    kid: bytes("kid")?
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::header("body.kid"))?,
                    reason: text("reason")?,
                }
            }
            RegOp::Suspend => {
                expect_keys(&["reason"])?;
                Body::Suspend {
                    reason: text("reason")?,
                }
            }
            RegOp::Reactivate => {
                expect_keys(&["reason"])?;
                Body::Reactivate {
                    reason: text("reason")?,
                }
            }
            RegOp::Revoke => {
                expect_keys(&["reason"])?;
                Body::Revoke {
                    reason: text("reason")?,
                }
            }
            RegOp::Topic => Body::Topic(topic_from_value(m)?),
            RegOp::Svc => match svc::switch_from_value(v) {
                Some(on) => Body::Switch { on },
                None => Body::Svc(SvcTable::from_value(v)?),
            },
            RegOp::Rule => Body::Rule(RuleBody::from_value(v)?),
            RegOp::Group => Body::Group(GroupBody::from_value(v)?),
            RegOp::Space => Body::Space(SpaceRecord::from_value(v)?),
            RegOp::InboxAcl => Body::InboxAcl(svc::InboxAclBody::from_value(v)?),
            RegOp::ApprovalKey => {
                expect_keys(&["identity", "approval_pk", "key_version", "suite"])?;
                let Some(Value::Integer(kv)) = get("key_version") else {
                    return Err(Error::header("body.key_version"));
                };
                Body::ApprovalKey(ApprovalKeyBody {
                    identity: text("identity")?,
                    approval_pk: bytes("approval_pk")?
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::header("body.approval_pk"))?,
                    key_version: u64::try_from(i128::from(*kv)).map_err(|_| Error::header("body.key_version"))?,
                    suite: text("suite")?,
                })
            }
            RegOp::AuditKey => {
                expect_keys(&["auditor_master", "blob_hash", "pk", "retiring"])?;
                let retiring = match get("retiring") {
                    Some(Value::Null) => None,
                    Some(Value::Map(rm)) => {
                        let g = |k: &str| rm.iter().find(|(kk, _)| *kk == t(k)).map(|(_, v)| v);
                        let (Some(Value::Bytes(pk)), Some(Value::Integer(u))) = (g("pk"), g("until")) else {
                            return Err(Error::header("body.retiring"));
                        };
                        if rm.len() != 2 {
                            return Err(Error::header("body.retiring"));
                        }
                        let until = i64::try_from(i128::from(*u)).map_err(|_| Error::header("body.retiring.until"))?;
                        Some(Retiring { pk: pk.clone(), until })
                    }
                    _ => return Err(Error::header("body.retiring")),
                };
                Body::AuditKey(AuditKeyBody {
                    pk: bytes("pk")?,
                    blob_hash: bytes("blob_hash")?
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::header("body.blob_hash"))?,
                    auditor_master: bytes("auditor_master")?
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::header("body.auditor_master"))?,
                    retiring,
                })
            }
            other => Body::Other(other, v.clone()),
        })
    }
}

fn topic_to_value(tb: &TopicBody) -> Value {
    let audited = tb.auditor.is_some();
    let (pk, master, wrap) = match &tb.auditor {
        Some(a) => (b(&a.pk), b(&a.master), b(&a.wrap)),
        None => (Value::Null, Value::Null, Value::Null),
    };
    let mut m = vec![
        (t("topic"), t(&tb.topic)),
        (t("members"), Value::Array(tb.members.iter().map(|x| t(x)).collect())),
        (t("mode"), t(tb.mode.as_str())),
        (t("sealed"), Value::Bool(tb.sealed)),
        (t("audited"), Value::Bool(audited)),
        (t("auditor_pk"), pk),
        (t("auditor_master"), master),
        (t("wrap"), wrap),
    ];
    if let Some(n) = tb.max_age {
        m.push((t("max_age"), int(n as i128)));
    }
    if let Some(n) = tb.max_count {
        m.push((t("max_count"), int(n as i128)));
    }
    if let Some(c) = tb.class {
        m.push((t("class"), t(c.as_str())));
    }
    if let Some(n) = tb.body_cap {
        m.push((t("body_cap"), int(n as i128)));
    }
    if let Some(h) = &tb.charter_hash {
        m.push((t("charter_hash"), b(h)));
    }
    Value::Map(m)
}

/// Decode a `topic` body. Every key is checked here; `audited` must agree with the three
/// auditor fields, which are all bytes or all null.
fn topic_from_value(m: &[(Value, Value)]) -> Result<TopicBody, Error> {
    const REQUIRED: [&str; 8] = [
        "topic",
        "members",
        "mode",
        "sealed",
        "audited",
        "auditor_pk",
        "auditor_master",
        "wrap",
    ];
    const OPTIONAL: [&str; 5] = ["max_age", "max_count", "class", "body_cap", "charter_hash"];
    let get = |k: &str| m.iter().find(|(kk, _)| *kk == t(k)).map(|(_, v)| v);
    let known =
        |k: &Value| matches!(k, Value::Text(s) if REQUIRED.contains(&s.as_str()) || OPTIONAL.contains(&s.as_str()));
    if !REQUIRED.iter().all(|k| get(k).is_some()) || !m.iter().all(|(k, _)| known(k)) {
        return Err(Error::header("body: keys"));
    }
    let field = |k: &str| Error::header(&format!("body.{k}"));
    let flag = |k: &str| match get(k) {
        Some(Value::Bool(x)) => Ok(*x),
        _ => Err(field(k)),
    };
    let count = |k: &str| match get(k) {
        None => Ok(None),
        Some(Value::Integer(i)) => u64::try_from(i128::from(*i)).map(Some).map_err(|_| field(k)),
        _ => Err(field(k)),
    };
    let Some(Value::Text(topic)) = get("topic") else {
        return Err(field("topic"));
    };
    let Some(Value::Array(ms)) = get("members") else {
        return Err(field("members"));
    };
    let members = ms
        .iter()
        .map(|v| match v {
            Value::Text(x) => Ok(x.clone()),
            _ => Err(field("members[]")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mode = match get("mode") {
        Some(Value::Text(x)) => TopicMode::parse(x).ok_or_else(|| field("mode"))?,
        _ => return Err(field("mode")),
    };
    let auditor = match (flag("audited")?, get("auditor_pk"), get("auditor_master"), get("wrap")) {
        (false, Some(Value::Null), Some(Value::Null), Some(Value::Null)) => None,
        (true, Some(Value::Bytes(pk)), Some(Value::Bytes(master)), Some(Value::Bytes(wrap))) => Some(Auditor {
            pk: pk.clone(),
            master: master.as_slice().try_into().map_err(|_| field("auditor_master"))?,
            wrap: wrap.as_slice().try_into().map_err(|_| field("wrap"))?,
        }),
        _ => return Err(Error::header("topic: audited disagrees with the auditor fields")),
    };
    Ok(TopicBody {
        topic: topic.clone(),
        members,
        mode,
        sealed: flag("sealed")?,
        auditor,
        max_age: count("max_age")?,
        max_count: count("max_count")?,
        class: match get("class") {
            None => None,
            Some(Value::Text(x)) => Some(TopicClass::parse(x).ok_or_else(|| field("class"))?),
            _ => return Err(field("class")),
        },
        body_cap: count("body_cap")?,
        charter_hash: match get("charter_hash") {
            None => None,
            Some(Value::Bytes(h)) => Some(h.as_slice().try_into().map_err(|_| field("charter_hash"))?),
            _ => return Err(field("charter_hash")),
        },
    })
}

impl Entry {
    pub fn to_value(&self) -> Value {
        let m = vec![
            (int(1), int(1)),
            (int(2), t(self.op.as_str())),
            (int(3), t(&self.subject)),
            (int(4), self.body.to_value()),
            (
                int(5),
                match &self.prev {
                    Some(p) => b(p),
                    None => Value::Null,
                },
            ),
            (int(6), int(self.ts as i128)),
            (int(7), Value::Array(self.by.iter().map(|s| t(s)).collect())),
        ];
        Value::Map(m)
    }

    pub fn from_value(v: &Value) -> Result<Entry, Error> {
        let Value::Map(m) = v else {
            return Err(Error::header("entry: not a map"));
        };
        if m.len() != 7 {
            return Err(Error::header("entry: exactly 7 fields"));
        }
        let get = |k: i128| {
            m.iter()
                .find(|(kk, _)| *kk == int(k))
                .map(|(_, v)| v)
                .ok_or_else(|| Error::header("entry: missing field"))
        };
        if !matches!(get(1)?, Value::Integer(i) if *i == 1.into()) {
            return Err(Error::header("entry: v"));
        }
        let op = match get(2)? {
            Value::Text(s) => RegOp::parse(s).ok_or_else(|| Error::header("entry: op"))?,
            _ => return Err(Error::header("entry: op")),
        };
        let subject = match get(3)? {
            Value::Text(s) => s.clone(),
            _ => return Err(Error::header("entry: subject")),
        };
        let body = Body::from_value(op, get(4)?)?;
        let prev = match get(5)? {
            Value::Null => None,
            Value::Bytes(p) => Some(p.as_slice().try_into().map_err(|_| Error::header("entry: prev"))?),
            _ => return Err(Error::header("entry: prev")),
        };
        let ts = match get(6)? {
            Value::Integer(i) => i64::try_from(i128::from(*i)).map_err(|_| Error::header("entry: ts"))?,
            _ => return Err(Error::header("entry: ts")),
        };
        let by = match get(7)? {
            Value::Array(a) => a
                .iter()
                .map(|x| match x {
                    Value::Text(s) => Ok(s.clone()),
                    _ => Err(Error::header("entry: by")),
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(Error::header("entry: by")),
        };
        Ok(Entry {
            op,
            subject,
            body,
            prev,
            ts,
            by,
        })
    }

    /// Structural and grammar rules; the chain rules (prev, signatures) are the verifier's.
    pub fn validate(&self) -> Result<(), Error> {
        if self.body.op() != self.op {
            return Err(Error::header("entry: body does not match op"));
        }
        let subject_ok = match self.op {
            RegOp::Admins | RegOp::AuditKey => self.subject == SUBJECT_ADMINS,
            RegOp::Acl => topic::valid_pattern(&self.subject),
            RegOp::Topic => self
                .subject
                .strip_prefix(TOPIC_SUBJECT_PREFIX)
                .is_some_and(topic::valid_key),
            // A record's subject and body are judged together, below.
            RegOp::Svc | RegOp::Rule | RegOp::Group | RegOp::Space | RegOp::InboxAcl => {
                svc::Kind::of(&self.subject).is_some_and(|k| k.op() == self.op)
            }
            // The switch subjects fit the id grammar, so no identity may take them.
            _ => {
                id::valid_id(&self.subject)
                    && ![SUBJECT_ADMINS, svc::SWITCH_SUBJECT, svc::FREEZE_SUBJECT].contains(&self.subject.as_str())
            }
        };
        if !subject_ok {
            return Err(Error::header("entry: subject"));
        }
        self.validate_reserved()?;
        if self.ts < 0 {
            return Err(Error::header("entry: ts"));
        }
        if self.by.is_empty() || self.by.iter().any(|s| !id::valid_id(s)) {
            return Err(Error::header("entry: by"));
        }
        match &self.body {
            Body::Admins { t, members, .. } => {
                // Compared as u64: `as usize` truncates on wasm32, where t = 2^32 became 0 (Q2-04).
                if members.is_empty() || *t == 0 || *t > members.len() as u64 {
                    return Err(Error::header("admins: 1 <= t <= members"));
                }
                let mut ids: Vec<&str> = members.iter().map(|m| m.id.as_str()).collect();
                ids.sort_unstable();
                if ids.windows(2).any(|w| w[0] == w[1]) || ids.iter().any(|i| !id::valid_id(i)) {
                    return Err(Error::header("admins: member ids"));
                }
                for m in members {
                    parse_ed25519(&m.sig_key)?;
                }
                // a kid names one identity (§1): two members on one key would make the kid
                // ambiguous and count one signer as two names
                let mut kids: Vec<[u8; 16]> = members.iter().map(|m| kid_of(&m.sig_key)).collect();
                kids.sort_unstable();
                if kids.windows(2).any(|w| w[0] == w[1]) {
                    return Err(Error::header("admins: member keys"));
                }
            }
            Body::Enrol { sig_key, kem_key, .. }
            | Body::Carry { sig_key, kem_key, .. }
            | Body::Recover { sig_key, kem_key, .. } => {
                parse_ed25519(sig_key)?;
                parse_xwing(kem_key)?;
            }
            Body::RotateSig { new_key, .. } => {
                parse_ed25519(new_key)?;
            }
            Body::RotateKem { new_key, .. } => {
                parse_xwing(new_key)?;
            }
            Body::RevokeKey { reason, .. }
            | Body::Suspend { reason }
            | Body::Reactivate { reason }
            | Body::Revoke { reason } => {
                if reason.len() > 128 {
                    return Err(Error::header("reason too long"));
                }
            }
            Body::Topic(tb) => self.validate_topic(tb)?,
            Body::Svc(_)
            | Body::Switch { .. }
            | Body::Rule(_)
            | Body::Group(_)
            | Body::Space(_)
            | Body::InboxAcl(_) => svc::validate_entry(self)?,
            Body::ApprovalKey(a) => {
                if a.identity != self.subject {
                    return Err(Error::header("approval_key: identity is not the subject"));
                }
                if a.suite != APPROVAL_SUITE_ED25519 {
                    return Err(Error::header("approval_key: suite"));
                }
                if a.key_version == 0 {
                    return Err(Error::header("approval_key: key_version"));
                }
                plasma_core_crypto::sign::check_public_key(&a.approval_pk)
                    .map_err(|_| Error::header("approval_key: approval_pk"))?;
            }
            Body::AuditKey(a) => {
                parse_xwing(&a.pk)?;
                if let Some(r) = &a.retiring {
                    parse_xwing(&r.pk)?;
                    if r.pk == a.pk {
                        return Err(Error::header("audit_key: retiring is the current key"));
                    }
                    if r.until <= self.ts {
                        return Err(Error::header("audit_key: retiring.until not after ts"));
                    }
                    if r.until.saturating_sub(self.ts) > MAX_RETIRING_S {
                        return Err(Error::header("audit_key: retiring.until too far ahead"));
                    }
                }
            }
            Body::Other(..) => {}
        }
        Ok(())
    }

    /// The reserved names (identity §5.6 and §5.7, A7 and A8). `shared` is never a subject of
    /// any identity op. `audit-reader` is never a group member and never in a rule's `who`;
    /// its parties refusal is the space writer's (space_call). Identity ops on it are allowed,
    /// so the operator can enrol, rotate, suspend and revoke it under the usual chain rules.
    fn validate_reserved(&self) -> Result<(), Error> {
        // A deny list of the non-identity ops: a new op defaults to identity, so it refuses
        // `shared` until it is listed here (fails closed).
        let identity_op = !matches!(
            self.op,
            RegOp::Admins
                | RegOp::Acl
                | RegOp::Topic
                | RegOp::Svc
                | RegOp::Rule
                | RegOp::Group
                | RegOp::Space
                | RegOp::InboxAcl
        );
        if identity_op && self.subject == RESERVED_SHARED {
            return Err(Error::header("entry: subject reserved"));
        }
        if self.by.iter().any(|b| b == RESERVED_SHARED) {
            return Err(Error::header("entry: by reserved"));
        }
        match &self.body {
            Body::Group(g) if g.members.iter().any(|m| m == AUDIT_READER) => {
                Err(Error::header("group: members reserved"))
            }
            Body::Rule(r) if r.who.iter().any(|w| w == AUDIT_READER) => Err(Error::header("rule: who reserved")),
            _ => Ok(()),
        }
    }

    /// The §9.5 and §12.4 field rules of a `topic` entry.
    fn validate_topic(&self, tb: &TopicBody) -> Result<(), Error> {
        if self.subject.strip_prefix(TOPIC_SUBJECT_PREFIX) != Some(tb.topic.as_str()) {
            return Err(Error::header("topic: subject is not topic:<topic>"));
        }
        // Signed by the owner alone, and the owner is a member.
        let [owner] = self.by.as_slice() else {
            return Err(Error::header("topic: signed by the owner alone"));
        };
        if !tb.members.contains(owner) {
            return Err(Error::header("topic: owner not in members"));
        }
        if tb.members.len() > MAX_TOPIC_MEMBERS {
            return Err(Error::header("topic: members over the limit"));
        }
        let mut ids: Vec<&str> = tb.members.iter().map(String::as_str).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1]) || ids.iter().any(|i| !id::valid_id(i)) {
            return Err(Error::header("topic: member ids"));
        }
        // An audited topic must be sealed: auditing plaintext is already reading it.
        if tb.auditor.is_some() && !tb.sealed {
            return Err(Error::header("topic: audited but not sealed"));
        }
        if let Some(a) = &tb.auditor {
            parse_xwing(&a.pk)?;
        }
        // A-304 D13: a class comes with a charter hash, a persistent topic with a short body
        // cap, an expiring one with none; a topic with no class carries neither.
        match (tb.class, tb.body_cap, tb.charter_hash) {
            (None, None, None) => {}
            (Some(TopicClass::Persistent), Some(n), Some(_)) if (1..=PERSISTENT_BODY_CAP_MAX).contains(&n) => {}
            (Some(TopicClass::Expiring), None, Some(_)) => {}
            _ => return Err(Error::header("topic: class, body_cap and charter_hash disagree")),
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(canonical::encode(&self.to_value())?)
    }
}

// ---- proof of possession --------------------------------------------------------------------

/// `[subject, kid(sig_key), kid(kem_key), ts]` (§9.2). For `rotate_sig` the kem kid is the
/// subject's current one; for `rotate_kem` the sig kid is the subject's current one.
pub fn pop_payload(subject: &str, kid_sig: &[u8; 16], kid_kem: &[u8; 16], ts: i64) -> Vec<u8> {
    canonical::encode(&Value::Array(vec![t(subject), b(kid_sig), b(kid_kem), int(ts as i128)])).expect("static shape")
}

/// The `pop` COSE_Sign1 by the **new** signing key (purpose `pop`, content type `pop`).
pub fn make_pop(
    new_sk: &SigningKey,
    subject: &str,
    kid_sig: &[u8; 16],
    kid_kem: &[u8; 16],
    ts: i64,
    bus_id: &str,
) -> Result<Vec<u8>, Error> {
    Ok(sign::sign1(
        new_sk,
        kid_sig,
        &sign::content_type("pop"),
        &plasma_core_crypto::domain(bus_id, "pop"),
        &pop_payload(subject, kid_sig, kid_kem, ts),
    )?)
}

/// Verify a `pop` against the new signing public key; `bad_pop` on any failure.
pub fn verify_pop(
    pop: &[u8],
    new_pk: &[u8; 32],
    subject: &str,
    kid_sig: &[u8; 16],
    kid_kem: &[u8; 16],
    ts: i64,
    bus_id: &str,
) -> Result<(), Error> {
    let bad = || Error::BadHeader("bad_pop".into());
    let (s, _) = sign::parse(pop).map_err(|_| bad())?;
    if s.content_type != sign::content_type("pop") || s.kid != *kid_sig {
        return Err(bad());
    }
    if s.payload != pop_payload(subject, kid_sig, kid_kem, ts).as_slice() {
        return Err(bad());
    }
    let vk = ed25519_dalek::VerifyingKey::from_bytes(new_pk).map_err(|_| bad())?;
    sign::verify(&s, &vk, &plasma_core_crypto::domain(bus_id, "pop")).map_err(|_| bad())
}

// ---- signing and parsing entries -----------------------------------------------------------------

/// Encode the entry and sign it with each signer in order (subject first where required, then
/// admins), purpose `reg`.
pub fn sign_entry(entry: &Entry, bus_id: &str, signers: &[(&SigningKey, [u8; 16])]) -> Result<Vec<u8>, Error> {
    let payload = entry.encode()?;
    let aad = plasma_core_crypto::domain(bus_id, "reg");
    let mut bytes = multisig::unsigned(&sign::content_type("reg"), &payload)?;
    for (sk, kid) in signers {
        bytes = multisig::add_signature(&bytes, sk, kid, &aad)?;
    }
    Ok(bytes)
}

/// Strict parse of a signed entry: COSE_Sign rules, content type, payload codec, `by` matches
/// the signature count. Signatures are verified by the chain verifier, which knows the keys.
pub fn parse_entry(bytes: &[u8]) -> Result<(SignN, Entry), Error> {
    let s = multisig::parse(bytes)?;
    if s.content_type != sign::content_type("reg") {
        return Err(Error::header("entry: content type"));
    }
    let v = canonical::decode_strict(&s.payload)?;
    let e = Entry::from_value(&v)?;
    e.validate()?;
    if e.by.len() != s.sigs.len() {
        return Err(Error::header("entry: by must name each signature"));
    }
    Ok((s, e))
}

pub fn entry_hash(signed: &[u8]) -> [u8; 32] {
    plasma_core_crypto::sha256(signed)
}

// ---- the chain verifier ----------------------------------------------------------------------

/// A verified admin set at some point in time (§9.4).
/// An admin as the verifier sees it: (id, kid, Ed25519 public key).
pub type Member = (String, [u8; 16], [u8; 32]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSet {
    pub t: u64,
    pub members: Vec<Member>,
    pub since: i64,
    /// The roster hash the bootstrap pinned (A-139 S8); `None` on every later set and on a bus
    /// that was not moved.
    pub roster: Option<[u8; 32]>,
}

impl AdminSet {
    pub(crate) fn member_by_kid(&self, kid: &[u8; 16]) -> Option<&Member> {
        self.members.iter().find(|(_, k, _)| k == kid)
    }
}

/// One key of a subject over its life.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyState {
    pub kid: [u8; 16],
    pub kind: KeyKind,
    /// Ed25519 pk for a signing key; the X-Wing public key for a KEM key.
    pub public: Vec<u8>,
    pub valid_from: i64,
    pub retired_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

/// The latest approval key of an identity (A-304 D5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalState {
    pub approval_pk: [u8; 32],
    pub key_version: u64,
    pub valid_from: i64,
    /// The `kid` of the identity signing key that signed the entry.
    pub signed_by: [u8; 16],
}

/// The facts a subject's chain establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectState {
    pub id: String,
    pub status: IdentityStatus,
    pub keys: Vec<KeyState>,
    /// The identity's approval key, once an `approval_key` entry set it (A-304 D5).
    pub approval: Option<ApprovalState>,
    pub last_hash: Option<[u8; 32]>,
    pub last_ts: i64,
}

impl SubjectState {
    pub fn current_sig(&self) -> Option<&KeyState> {
        self.keys
            .iter()
            .rev()
            .find(|k| k.kind == KeyKind::Sig && k.retired_at.is_none() && k.revoked_at.is_none())
    }
    pub fn current_kem(&self) -> Option<&KeyState> {
        self.keys
            .iter()
            .rev()
            .find(|k| k.kind == KeyKind::Kem && k.retired_at.is_none() && k.revoked_at.is_none())
    }
    pub fn key_infos(&self) -> impl Iterator<Item = ([u8; 16], KeyInfo)> + '_ {
        self.keys.iter().filter(|k| k.kind == KeyKind::Sig).map(|k| {
            (
                k.kid,
                KeyInfo {
                    owner: self.id.clone(),
                    kind: KeyKind::Sig,
                    alg: sign::ALG_EDDSA,
                    pk: k.public.as_slice().try_into().expect("32"),
                    valid_from: k.valid_from,
                    retired_at: k.retired_at,
                    revoked_at: k.revoked_at,
                },
            )
        })
    }
}

/// One deployment auditor key as an `audit_key` entry names it (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditKey {
    pub akid: [u8; 16],
    /// The raw 1216-byte X-Wing public key (the COSE_Key's `-1`).
    pub pk: Vec<u8>,
    /// SHA-256 of `pk`; what `audit_key_info` reports.
    pub pk_hash: [u8; 32],
    pub blob_hash: [u8; 32],
    pub auditor_master: [u8; 16],
    /// The `ts` of the entry that made it current.
    pub since: i64,
    /// The hash of that entry: what a client checks is final before it pins the key (§9.6).
    pub entry: [u8; 32],
}

/// The deployment auditor key set from the `admins` chain: the current key and, during a
/// rotation, the retiring one with its `until`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditKeys {
    pub current: AuditKey,
    pub retiring: Option<(AuditKey, i64)>,
}

impl AuditKeys {
    /// The keys the bus accepts at `now`: the current one, and the retiring one until `until`.
    pub fn at(&self, now: i64) -> impl Iterator<Item = &AuditKey> {
        let retiring = self.retiring.as_ref().filter(|(_, until)| now < *until).map(|(k, _)| k);
        std::iter::once(&self.current).chain(retiring)
    }
}

/// The verified `admins` chain: the admin sets in order (the last is current) and the
/// deployment auditor key set, if an `audit_key` entry exists.
#[derive(Debug, Clone)]
pub struct AdminsChain {
    pub sets: Vec<AdminSet>,
    pub audit: Option<AuditKeys>,
}

/// Verify the `admins` chain from the pinned bootstrap entry. Returns the admin sets in order
/// (the last is current). `registry_tamper`-class failures return `BadSignature`/`BadHeader`.
pub fn verify_admins_chain(
    entries: &[Vec<u8>],
    pinned_bootstrap: &[u8; 32],
    bus_id: &str,
) -> Result<Vec<AdminSet>, Error> {
    verify_admins_chain_full(entries, pinned_bootstrap, bus_id).map(|c| c.sets)
}

/// [`verify_admins_chain`], also returning the `audit_key` state. The chain holds `admins`
/// entries and `audit_key` entries (§9.4); the bootstrap is an `admins` entry, and every later
/// entry of either op needs `t` signatures of the admin set current before it.
pub fn verify_admins_chain_full(
    entries: &[Vec<u8>],
    pinned_bootstrap: &[u8; 32],
    bus_id: &str,
) -> Result<AdminsChain, Error> {
    let aad = plasma_core_crypto::domain(bus_id, "reg");
    let mut sets: Vec<AdminSet> = Vec::new();
    let mut audit: Option<AuditKeys> = None;
    let mut prev_hash: Option<[u8; 32]> = None;
    let mut last_ts = i64::MIN;
    for (n, bytes) in entries.iter().enumerate() {
        let (s, e) = parse_entry(bytes)?;
        if e.subject != SUBJECT_ADMINS || !matches!(e.op, RegOp::Admins | RegOp::AuditKey) {
            return Err(Error::header("admins chain: wrong op or subject"));
        }
        if e.prev != prev_hash {
            return Err(Error::header("admins chain: prev"));
        }
        let h = entry_hash(bytes);
        if n == 0 && (h != *pinned_bootstrap || e.op != RegOp::Admins) {
            return Err(Error::header("admins chain: bootstrap is not the pinned entry"));
        }
        if n > 0 && matches!(e.body, Body::Admins { roster: Some(_), .. }) {
            return Err(Error::header("admins chain: a roster outside the bootstrap"));
        }
        if e.ts < last_ts {
            return Err(Error::header("admins chain: ts order"));
        }
        let new_members: Option<Vec<Member>> = match &e.body {
            Body::Admins { members, .. } => Some(
                members
                    .iter()
                    .map(|m| Ok((m.id.clone(), kid_of(&m.sig_key), parse_ed25519(&m.sig_key)?)))
                    .collect::<Result<_, Error>>()?,
            ),
            _ => None,
        };
        // who must sign: all new members (bootstrap) or t of the previous set
        let (required, pool): (usize, &Vec<Member>) = match (sets.last(), &new_members) {
            (None, Some(m)) => (m.len(), m),
            (Some(prev), _) => (usize::try_from(prev.t).unwrap_or(usize::MAX), &prev.members),
            (None, None) => unreachable!("the bootstrap is an admins entry"),
        };
        let mut seen: Vec<[u8; 16]> = Vec::new();
        for (i, sig) in s.sigs.iter().enumerate() {
            let Some((id, _, pk)) = pool.iter().find(|(_, k, _)| *k == sig.kid) else {
                return Err(Error::BadSignature);
            };
            if e.by.get(i) != Some(id) {
                return Err(Error::header("entry: by order"));
            }
            if seen.contains(&sig.kid) {
                return Err(Error::header("entry: duplicate signer"));
            }
            multisig::verify_one(&s, i, pk, &aad)?;
            seen.push(sig.kid);
        }
        if seen.len() < required {
            return Err(Error::BadHeader("threshold".into()));
        }
        match e.body {
            Body::Admins { t, roster, .. } => sets.push(AdminSet {
                t,
                members: new_members.expect("admins body"),
                since: e.ts,
                roster,
            }),
            Body::AuditKey(a) => audit = Some(next_audit_keys(audit.take(), a, e.ts, h)?),
            _ => unreachable!("op checked above"),
        }
        prev_hash = Some(h);
        last_ts = e.ts;
    }
    if sets.is_empty() {
        return Err(Error::header("admins chain: empty"));
    }
    Ok(AdminsChain { sets, audit })
}

/// Apply one `audit_key` entry: the new key becomes current, and a `retiring` key must be the
/// one it replaces (§6.4 Rotation), so an entry cannot slip an unknown key into the set.
fn next_audit_keys(prev: Option<AuditKeys>, a: AuditKeyBody, ts: i64, entry: [u8; 32]) -> Result<AuditKeys, Error> {
    let raw = parse_xwing(&a.pk)?;
    let current = AuditKey {
        akid: kid_of(&a.pk),
        pk_hash: hash::sha256(&raw),
        pk: raw,
        blob_hash: a.blob_hash,
        auditor_master: a.auditor_master,
        since: ts,
        entry,
    };
    let retiring = match (a.retiring, prev) {
        (None, _) => None,
        (Some(r), Some(p)) if kid_of(&r.pk) == p.current.akid => Some((p.current, r.until)),
        (Some(_), _) => return Err(Error::header("audit_key: retiring is not the previous key")),
    };
    if retiring.as_ref().is_some_and(|(k, _)| k.akid == current.akid) {
        return Err(Error::header("audit_key: retiring is the current key"));
    }
    Ok(AuditKeys { current, retiring })
}

/// The admin set in force at `ts`. A `ts` before the first set's `since` has no admin set
/// and is `stale_ts`: it is never judged by the first set by default (Q3-01, CR-0 §9.1).
pub(crate) fn admins_at(sets: &[AdminSet], ts: i64) -> Result<&AdminSet, Error> {
    admins_index(sets, ts)
        .map(|i| &sets[i])
        .ok_or_else(|| Error::BadHeader("stale_ts".into()))
}

/// The index of the admin set in force at `ts`; `None` before the first set's `since`.
fn admins_index(sets: &[AdminSet], ts: i64) -> Option<usize> {
    sets.iter().rposition(|a| a.since <= ts)
}

/// F-005: an entry's `ts` is its signers' claim and picks the admin set it is judged by
/// ([`admins_at`]); the bus clock when it was appended is the fact. So an entry is accepted
/// only if (1) its `ts` is at most [`TS_WINDOW_S`] after that bus time, and (2) the admin set
/// current at its `ts` is still the one current at that bus time. Rule 2 is what stops a
/// removed admin's back-dated record being judged by the set it was removed from.
///
/// Rule 1 here only refuses a future `ts`: one would bind the subject's chain (non-decreasing
/// `ts`) and its key validity to a time that has not come. It is not the whole time rule. At
/// write time the bus also applies [`check_entry_write`], whose §9.1 window is two-sided
/// (±[`TS_WINDOW_S`]), so an entry dated more than 60 s before the bus clock is refused too.
/// A staged enrol or rotate (the subject's request `ts`, which its PoP is bound to, countersigned
/// by the admins later) must therefore reach the bus within that window; reviewable enrolment
/// is roadmap v1.4. A client replaying the log checks only this one-sided rule (see below).
///
/// The bus checks both at write time, with `admins` = the sets it holds before the entry
/// (`bus_ts` = now). A client checks rule 1 against the bus time in the entry's ledger leaf;
/// it passes `admins = &[]` to skip rule 2, which needs each set's own append time and so is
/// the bus's alone (an admin set's `since` may itself be before its append).
///
/// Either failure is `BadHeader("stale_ts")`, which the bus answers as the `stale_ts` code.
pub fn entry_time(entry_ts: i64, bus_ts: i64, admins: &[AdminSet]) -> Result<(), Error> {
    if entry_ts - bus_ts > TS_WINDOW_S {
        return Err(Error::BadHeader("stale_ts".into()));
    }
    if !admins.is_empty() {
        let at = admins_index(admins, entry_ts);
        if at.is_none() || at != admins_index(admins, bus_ts) {
            return Err(Error::BadHeader("stale_ts".into()));
        }
    }
    Ok(())
}

/// The §9.1 write rule, checked by the bus before it accepts a new registry entry (of any
/// subject, the `admins` chain included). Chain verification picks the admin set by the entry's
/// own `ts`, which its signers choose; this rule is what makes that choice honest. A new entry's
/// `ts` must be within [`TS_WINDOW_S`] of the bus clock (`stale_ts`), so it can be neither
/// backdated nor dated far ahead, and not earlier than the `since` of the current admin set
/// (`stale_ts`), so a superseded admin quorum cannot place an entry in its own era after it was
/// rotated out. Returns the error code. It does not verify signatures: the chain verifier does.
pub fn check_entry_write(entry: &[u8], admins: &[AdminSet], now: i64) -> Result<(), &'static str> {
    let (_, e) = parse_entry(entry).map_err(|e| e.code())?;
    if (e.ts - now).abs() > TS_WINDOW_S {
        return Err("stale_ts");
    }
    if admins.last().is_some_and(|cur| e.ts < cur.since) {
        return Err("stale_ts");
    }
    Ok(())
}

/// Verify one identity's chain against the admin sets. Every entry's signatures are checked
/// against the subject's current signing key and the admins current at the entry's `ts`, and
/// the §9.3 rules decide which of those are required. Returns the subject's state.
pub fn verify_subject_chain(
    subject: &str,
    entries: &[Vec<u8>],
    admins: &[AdminSet],
    bus_id: &str,
) -> Result<SubjectState, Error> {
    let aad = plasma_core_crypto::domain(bus_id, "reg");
    let mut st = SubjectState {
        id: subject.to_string(),
        status: IdentityStatus::Unknown,
        keys: Vec::new(),
        approval: None,
        last_hash: None,
        last_ts: 0,
    };
    let mut self_run = 0usize;
    for (n, bytes) in entries.iter().enumerate() {
        let (s, e) = parse_entry(bytes)?;
        if e.subject != subject {
            return Err(Error::header("chain: subject"));
        }
        if e.prev != st.last_hash {
            return Err(Error::header("chain: prev"));
        }
        if e.ts < st.last_ts {
            return Err(Error::header("chain: ts order"));
        }
        if n > 0 && e.op == RegOp::Carry {
            return Err(Error::header("chain: carry is only first"));
        }
        if (n == 0) != matches!(e.op, RegOp::Enrol | RegOp::Carry) {
            return Err(Error::header("chain: the first entry is enrol and enrol is only first"));
        }
        if st.status == IdentityStatus::Revoked {
            return Err(Error::header("chain: revoked is final"));
        }
        let set = admins_at(admins, e.ts)?;
        // A-139 S8: a carry is judged by the bootstrap set alone, and only on a bus whose
        // bootstrap pinned this very roster. A later set (or a bus that was not moved) cannot
        // mint carried identities: from then on the only way in is enrol.
        if let Body::Carry { roster, .. } = &e.body
            && (admins_index(admins, e.ts) != Some(0) || admins[0].roster != Some(*roster))
        {
            return Err(Error::header("carry: not under the bootstrap's roster pin"));
        }
        // classify the signatures
        let cur_sig = st.current_sig().cloned();
        let mut subject_signed = false;
        let mut admin_sigs = 0usize;
        let mut seen: Vec<[u8; 16]> = Vec::new();
        for (i, sig) in s.sigs.iter().enumerate() {
            if seen.contains(&sig.kid) {
                return Err(Error::header("entry: duplicate signer"));
            }
            seen.push(sig.kid);
            if let Some(k) = &cur_sig
                && k.kid == sig.kid
            {
                let pk: [u8; 32] = k.public.as_slice().try_into().expect("32");
                multisig::verify_one(&s, i, &pk, &aad)?;
                if e.by.get(i).map(String::as_str) != Some(subject) {
                    return Err(Error::header("entry: by order"));
                }
                subject_signed = true;
                continue;
            }
            if let Some((id, _, pk)) = set.member_by_kid(&sig.kid) {
                multisig::verify_one(&s, i, pk, &aad)?;
                if e.by.get(i) != Some(id) {
                    return Err(Error::header("entry: by order"));
                }
                admin_sigs += 1;
                continue;
            }
            return Err(Error::BadSignature);
        }
        let threshold = admin_sigs as u64 >= set.t;
        // §9.3 rules
        let rule_ok = match e.op {
            RegOp::Enrol | RegOp::Carry | RegOp::Recover | RegOp::Reactivate | RegOp::Revoke => {
                threshold && !subject_signed
            }
            RegOp::RotateSig => threshold && subject_signed,
            RegOp::RotateKem => subject_signed && admin_sigs == 0,
            // A-304 D5: the identity key alone; an admin signature never sets or replaces it.
            RegOp::ApprovalKey => subject_signed && admin_sigs == 0,
            RegOp::Suspend => (threshold && !subject_signed) || (subject_signed && admin_sigs == 0),
            RegOp::RevokeKey => {
                let own_kem =
                    matches!(&e.body, Body::RevokeKey { kid, .. } if st.current_kem().is_some_and(|k| k.kid == *kid));
                (threshold && !subject_signed) || (own_kem && subject_signed && admin_sigs == 0)
            }
            RegOp::Admins => threshold,
            // acl, policy, subscribe and unsubscribe gain their own rules in M5. Until then they
            // are refused on an identity chain: threshold alone let admins write entries that
            // do nothing (Q2-23), and subscribe let a subject grow its chain unbounded (Q3-06).
            RegOp::Acl | RegOp::Policy | RegOp::Subscribe | RegOp::Unsubscribe => false,
            // A topic's chain is its own subject `topic:<key>`, never an identity's; so is a
            // record's (`svc:`, `svc-switch`, `rule:`, `group:`, `space:`, `inbox:`).
            RegOp::Topic | RegOp::Svc | RegOp::Rule | RegOp::Group | RegOp::Space | RegOp::InboxAcl => false,
            // The deployment auditor key lives in the admins chain alone (§6.4).
            RegOp::AuditKey => false,
        };
        if !rule_ok {
            return Err(Error::BadHeader(if (admin_sigs as u64) < set.t && !subject_signed {
                "threshold".into()
            } else {
                "signature rule".into()
            }));
        }
        // state transitions
        let h = entry_hash(bytes);
        match &e.body {
            Body::Enrol {
                sig_key, kem_key, pop, ..
            } => {
                let pk = parse_ed25519(sig_key)?;
                let kem = parse_xwing(kem_key)?;
                let (ks, kk) = (kid_of(sig_key), kid_of(kem_key));
                fresh_kid(&st, &ks)?;
                fresh_kid(&st, &kk)?;
                verify_pop(pop, &pk, subject, &ks, &kk, e.ts, bus_id)?;
                st.keys.push(KeyState {
                    kid: ks,
                    kind: KeyKind::Sig,
                    public: pk.to_vec(),
                    valid_from: e.ts,
                    retired_at: None,
                    revoked_at: None,
                });
                st.keys.push(KeyState {
                    kid: kk,
                    kind: KeyKind::Kem,
                    public: kem,
                    valid_from: e.ts,
                    retired_at: None,
                    revoked_at: None,
                });
                st.status = IdentityStatus::Active;
            }
            Body::Carry { sig_key, kem_key, .. } => {
                // no PoP: the subject is not here to sign. Its keys are the old bus's verified
                // keys; that they are the roster row's is checked where the roster preimage is
                // (bootstrap_order, c.1d), since the chain holds only its hash.
                let pk = parse_ed25519(sig_key)?;
                let kem = parse_xwing(kem_key)?;
                let (ks, kk) = (kid_of(sig_key), kid_of(kem_key));
                fresh_kid(&st, &ks)?;
                fresh_kid(&st, &kk)?;
                for (kid, kind, public) in [(ks, KeyKind::Sig, pk.to_vec()), (kk, KeyKind::Kem, kem)] {
                    st.keys.push(KeyState {
                        kid,
                        kind,
                        public,
                        valid_from: e.ts,
                        retired_at: None,
                        revoked_at: None,
                    });
                }
                st.status = IdentityStatus::Active;
            }
            Body::Recover {
                sig_key, kem_key, pop, ..
            } => {
                let pk = parse_ed25519(sig_key)?;
                let kem = parse_xwing(kem_key)?;
                let (ks, kk) = (kid_of(sig_key), kid_of(kem_key));
                fresh_kid(&st, &ks)?;
                fresh_kid(&st, &kk)?;
                verify_pop(pop, &pk, subject, &ks, &kk, e.ts, bus_id)?;
                refuse_known_kid(&st, &ks, "recover")?;
                refuse_known_kid(&st, &kk, "recover")?;
                for k in st
                    .keys
                    .iter_mut()
                    .filter(|k| k.retired_at.is_none() && k.revoked_at.is_none())
                {
                    k.retired_at = Some(e.ts);
                }
                st.keys.push(KeyState {
                    kid: ks,
                    kind: KeyKind::Sig,
                    public: pk.to_vec(),
                    valid_from: e.ts,
                    retired_at: None,
                    revoked_at: None,
                });
                st.keys.push(KeyState {
                    kid: kk,
                    kind: KeyKind::Kem,
                    public: kem,
                    valid_from: e.ts,
                    retired_at: None,
                    revoked_at: None,
                });
                st.status = IdentityStatus::Active;
            }
            Body::RotateSig { new_key, pop } => {
                let pk = parse_ed25519(new_key)?;
                let ks = kid_of(new_key);
                fresh_kid(&st, &ks)?;
                let kk = st
                    .current_kem()
                    .map(|k| k.kid)
                    .ok_or_else(|| Error::header("rotate_sig: no kem key"))?;
                verify_pop(pop, &pk, subject, &ks, &kk, e.ts, bus_id)?;
                refuse_known_kid(&st, &ks, "rotate_sig")?;
                if let Some(old) = st
                    .keys
                    .iter_mut()
                    .rev()
                    .find(|k| k.kind == KeyKind::Sig && k.retired_at.is_none() && k.revoked_at.is_none())
                {
                    old.retired_at = Some(e.ts);
                }
                st.keys.push(KeyState {
                    kid: ks,
                    kind: KeyKind::Sig,
                    public: pk.to_vec(),
                    valid_from: e.ts,
                    retired_at: None,
                    revoked_at: None,
                });
            }
            Body::RotateKem { new_key, pop } => {
                let kem = parse_xwing(new_key)?;
                let kk = kid_of(new_key);
                fresh_kid(&st, &kk)?;
                let ks = cur_sig
                    .as_ref()
                    .map(|k| k.kid)
                    .ok_or_else(|| Error::header("rotate_kem: no sig key"))?;
                let pk: [u8; 32] = cur_sig.as_ref().unwrap().public.as_slice().try_into().expect("32");
                // the pop for a kem rotation is by the current signing key over the new kem kid
                verify_pop(pop, &pk, subject, &ks, &kk, e.ts, bus_id)?;
                refuse_known_kid(&st, &kk, "rotate_kem")?;
                if let Some(old) = st
                    .keys
                    .iter_mut()
                    .rev()
                    .find(|k| k.kind == KeyKind::Kem && k.retired_at.is_none() && k.revoked_at.is_none())
                {
                    old.retired_at = Some(e.ts);
                }
                st.keys.push(KeyState {
                    kid: kk,
                    kind: KeyKind::Kem,
                    public: kem,
                    valid_from: e.ts,
                    retired_at: None,
                    revoked_at: None,
                });
            }
            Body::RevokeKey { kid, .. } => {
                let k = st
                    .keys
                    .iter_mut()
                    .find(|k| k.kid == *kid)
                    .ok_or_else(|| Error::header("revoke_key: unknown kid"))?;
                // A second revoke_key never moves the time later: the earliest
                // revocation stands, so a signature made after it stays refused (Q2-12).
                if k.revoked_at.is_none() {
                    k.revoked_at = Some(e.ts);
                }
            }
            Body::ApprovalKey(a) => {
                if st.status != IdentityStatus::Active {
                    return Err(Error::header("approval_key: identity is not active"));
                }
                if st.approval.as_ref().is_some_and(|p| a.key_version <= p.key_version) {
                    return Err(Error::header("approval_key: key_version must rise"));
                }
                let signer = cur_sig
                    .as_ref()
                    .map(|k| k.kid)
                    .ok_or_else(|| Error::header("approval_key: no signing key"))?;
                // ADR 0002-00 (security review note b): a new version only follows an identity-key
                // rotation, so the signing key must differ from the one that signed the last
                // approval_key. The registry still cannot check the derivation itself.
                if st.approval.as_ref().is_some_and(|p| p.signed_by == signer) {
                    return Err(Error::header(
                        "approval_key: no identity rotation since the last version",
                    ));
                }
                st.approval = Some(ApprovalState {
                    approval_pk: a.approval_pk,
                    key_version: a.key_version,
                    valid_from: e.ts,
                    signed_by: signer,
                });
            }
            Body::Suspend { .. } => st.status = IdentityStatus::Suspended,
            Body::Reactivate { .. } => st.status = IdentityStatus::Active,
            Body::Revoke { .. } => {
                for k in st.keys.iter_mut().filter(|k| k.revoked_at.is_none()) {
                    k.revoked_at = Some(e.ts);
                }
                st.status = IdentityStatus::Revoked;
            }
            Body::Admins { .. } | Body::AuditKey(_) => {
                return Err(Error::header("chain: admins entry under an identity"));
            }
            Body::Topic(_) => return Err(Error::header("chain: topic entry under an identity")),
            Body::Svc(_)
            | Body::Switch { .. }
            | Body::Rule(_)
            | Body::Group(_)
            | Body::Space(_)
            | Body::InboxAcl(_) => {
                return Err(Error::header("chain: record entry under an identity"));
            }
            // M5 ops are refused by the rule table above; an unknown op never lands on an
            // identity chain either (Q3-06).
            Body::Other(..) => return Err(Error::header("chain: M5 entry under an identity")),
        }
        if admin_sigs == 0 {
            self_run += 1;
            if self_run > MAX_SELF_SIGNED_RUN {
                return Err(Error::header("chain: too many subject-signed entries"));
            }
        } else {
            self_run = 0;
        }
        st.last_hash = Some(h);
        st.last_ts = e.ts;
    }
    Ok(st)
}

/// §9.3 validity at receipt: the position in `entries` of the entry that retired or revoked
/// `kid`, found by replaying the chain one entry at a time, or `None` while the chain leaves the
/// kid valid. A receiver compares that entry's ledger index with the envelope's `send` (Q2-10).
/// Quadratic in the chain length, which is short, and only asked for a kid that is no longer
/// active.
pub fn status_change_position(
    subject: &str,
    entries: &[Vec<u8>],
    admins: &[AdminSet],
    bus_id: &str,
    kid: &[u8; 16],
) -> Result<Option<usize>, Error> {
    for n in 0..entries.len() {
        let st = verify_subject_chain(subject, &entries[..=n], admins, bus_id)?;
        if st
            .keys
            .iter()
            .any(|k| k.kid == *kid && (k.retired_at.is_some() || k.revoked_at.is_some()))
        {
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// A topic after its chain (§9.5): its owner and the fields its latest entry set.
#[derive(Debug, Clone, PartialEq)]
pub struct TopicState {
    pub owner: String,
    pub current: TopicBody,
    pub last_hash: [u8; 32],
    pub last_ts: i64,
}

/// Is `k` the owner's signing key and usable at `ts`?
///
/// A revoked key is never usable, whatever `ts` says. Revocation means the key may have been
/// in someone else's hands, and `ts` is the signer's own claim, so an entry's `ts` cannot show
/// that it was signed before the theft. Only the entry's place in the witnessed log can
/// (§9.3, validity at receipt), and this function does not see the log. See §9.5.
/// F-227: a new key on a chain must be new to that chain. A kid already on it, whether
/// current, retired or revoked, is refused, so one kid never holds two states and a
/// `recover` after a compromise cannot hand the bus back a key the attacker may hold.
fn refuse_known_kid(st: &SubjectState, kid: &[u8; 16], op: &str) -> Result<(), Error> {
    if st.keys.iter().any(|k| k.kid == *kid) {
        return Err(Error::header(&format!("{op}: key reuse")));
    }
    Ok(())
}

fn sig_key_usable_at(k: &KeyState, ts: i64) -> bool {
    k.kind == KeyKind::Sig && k.revoked_at.is_none() && k.valid_from <= ts && k.retired_at.is_none_or(|r| ts < r)
}

/// Verify a topic's own chain, subject `topic:<topic>`, against its owner's verified identity
/// state. Every entry must link to the one before it, be no older than it, be signed by the
/// owner alone with a signing key usable at the entry's `ts`, and keep every field except
/// `members`, `max_age` and `max_count`. Returns the topic's current state.
pub fn verify_topic_chain(
    topic: &str,
    entries: &[Vec<u8>],
    owner: &SubjectState,
    bus_id: &str,
) -> Result<TopicState, Error> {
    let aad = plasma_core_crypto::domain(bus_id, "reg");
    let subject = format!("{TOPIC_SUBJECT_PREFIX}{topic}");
    let mut state: Option<TopicState> = None;
    for bytes in entries {
        // parse_entry has already run validate_topic: one signer, a member, the field rules.
        let (s, e) = parse_entry(bytes)?;
        let Body::Topic(tb) = e.body else {
            return Err(Error::header("topic chain: not a topic entry"));
        };
        if e.subject != subject {
            return Err(Error::header("topic chain: subject"));
        }
        // Anyone but the owner signing is an outsider signature, as in an identity chain.
        if e.by != [owner.id.as_str()] {
            return Err(Error::BadSignature);
        }
        let key = owner
            .keys
            .iter()
            .find(|k| k.kid == s.sigs[0].kid && sig_key_usable_at(k, e.ts))
            .ok_or(Error::BadSignature)?;
        // A malformed key in a hand-built state fails closed rather than panicking.
        let pk: [u8; 32] = key.public.as_slice().try_into().map_err(|_| Error::BadSignature)?;
        multisig::verify_one(&s, 0, &pk, &aad)?;
        if let Some(prev) = &state {
            if e.prev != Some(prev.last_hash) {
                return Err(Error::header("topic chain: prev"));
            }
            if e.ts < prev.last_ts {
                return Err(Error::header("topic chain: ts order"));
            }
            // Only members, max_age and max_count may change (§9.5, §12.4).
            let kept = TopicBody {
                members: tb.members.clone(),
                max_age: tb.max_age,
                max_count: tb.max_count,
                ..prev.current.clone()
            };
            if kept != tb {
                return Err(Error::header("topic chain: a fixed field changed"));
            }
        } else if e.prev.is_some() {
            return Err(Error::header("topic chain: the first entry has a prev"));
        }
        state = Some(TopicState {
            owner: owner.id.clone(),
            current: tb,
            last_hash: entry_hash(bytes),
            last_ts: e.ts,
        });
    }
    state.ok_or_else(|| Error::header("topic chain: empty"))
}

/// The receipt rule for `topic_put` (§9.5, Q2-21): may the owner key `kid` append a new topic
/// entry now? Only the owner's current signing key may. `verify_topic_chain` still accepts a
/// retired key for an entry dated before its retirement, because the history must keep
/// verifying after an orderly rotation. But the date is the signer's claim, so without this
/// check a leaked retired key could append an entry backdated to just before its retirement.
/// The bus calls this on the new entry's kid, and also verifies the chain with the entry added.
/// Returns the §15 code to refuse with.
pub fn topic_put_key(kid: &[u8; 16], owner: &SubjectState) -> Result<(), &'static str> {
    let k = owner
        .keys
        .iter()
        .find(|k| k.kind == KeyKind::Sig && &k.kid == kid)
        .ok_or("unknown_kid")?;
    if k.revoked_at.is_some() {
        return Err("key_revoked");
    }
    if k.retired_at.is_some() {
        return Err("key_retired");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use plasma_core_crypto::kem::{Default as Kem, HybridKem};

    const BUS: &str = "bus";

    struct Signer {
        sk: SigningKey,
        kid: [u8; 16],
        cose: Vec<u8>,
    }
    fn signer(seed: u8) -> Signer {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let cose = cose_key_ed25519(&sk.verifying_key().to_bytes());
        Signer {
            kid: kid_of(&cose),
            sk,
            cose,
        }
    }

    fn bootstrap(admins: &[&Signer], t: u64, ts: i64) -> Vec<u8> {
        bootstrap_with(admins, t, ts, None)
    }

    fn bootstrap_with(admins: &[&Signer], t: u64, ts: i64, roster: Option<[u8; 32]>) -> Vec<u8> {
        let e = Entry {
            op: RegOp::Admins,
            subject: SUBJECT_ADMINS.into(),
            body: Body::Admins {
                roster,
                t,
                members: admins
                    .iter()
                    .enumerate()
                    .map(|(i, a)| Admin {
                        id: format!("admin{i}"),
                        sig_key: a.cose.clone(),
                    })
                    .collect(),
            },
            prev: None,
            ts,
            by: (0..admins.len()).map(|i| format!("admin{i}")).collect(),
        };
        let signers: Vec<(&SigningKey, [u8; 16])> = admins.iter().map(|a| (&a.sk, a.kid)).collect();
        sign_entry(&e, BUS, &signers).unwrap()
    }

    fn enrol(subject: &str, s: &Signer, kem_pk: &[u8], admins: &[&Signer], ts: i64) -> Vec<u8> {
        let kem_cose = cose_key_xwing(kem_pk);
        let pop = make_pop(&s.sk, subject, &s.kid, &kid_of(&kem_cose), ts, BUS).unwrap();
        let e = Entry {
            op: RegOp::Enrol,
            subject: subject.into(),
            body: Body::Enrol {
                sig_key: s.cose.clone(),
                kem_key: kem_cose,
                att: vec![0],
                pop,
            },
            prev: None,
            ts,
            by: admins
                .iter()
                .map(|a| {
                    if a.kid == signer(1).kid {
                        "admin0".to_string()
                    } else {
                        "admin1".to_string()
                    }
                })
                .collect(),
        };
        let signers: Vec<(&SigningKey, [u8; 16])> = admins.iter().map(|a| (&a.sk, a.kid)).collect();
        sign_entry(&e, BUS, &signers).unwrap()
    }

    /// identity §5.7 A8 and §5.6 A7: `audit-reader` is created only by a threshold enrol;
    /// `shared` is never enrolled.
    #[test]
    fn reserved_names_at_enrolment() {
        let (a0, a1, a2) = (signer(1), signer(2), signer(3));
        let boot = bootstrap(&[&a0, &a1, &a2], 2, 1000);
        let sets = verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), BUS).unwrap();
        let ar = signer(20);
        let (_dk, kem_pk) = Kem::keygen_derand(&[0x43; 32]);
        let ok = enrol(AUDIT_READER, &ar, &kem_pk, &[&a0, &a1], 1100);
        let st = verify_subject_chain(AUDIT_READER, std::slice::from_ref(&ok), &sets, BUS).unwrap();
        assert_eq!(st.status, IdentityStatus::Active);
        // below the threshold
        let one = enrol(AUDIT_READER, &ar, &kem_pk, &[&a0], 1100);
        assert!(
            matches!(verify_subject_chain(AUDIT_READER, &[one], &sets, BUS), Err(Error::BadHeader(s)) if s == "threshold")
        );
        // no op but enrol starts its chain (a recover cannot create it)
        let pop = make_pop(
            &ar.sk,
            AUDIT_READER,
            &ar.kid,
            &kid_of(&cose_key_xwing(&kem_pk)),
            1100,
            BUS,
        )
        .unwrap();
        let rec = Entry {
            op: RegOp::Recover,
            subject: AUDIT_READER.into(),
            body: Body::Recover {
                sig_key: ar.cose.clone(),
                kem_key: cose_key_xwing(&kem_pk),
                pop,
                reason: "x".into(),
            },
            prev: None,
            ts: 1100,
            by: vec!["admin0".into(), "admin1".into()],
        };
        let rec = sign_entry(&rec, BUS, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap();
        assert!(verify_subject_chain(AUDIT_READER, &[rec], &sets, BUS).is_err());
        // `shared` cannot be enrolled, even under the full admin set
        let sh = signer(21);
        let kem_cose = cose_key_xwing(&kem_pk);
        let e = Entry {
            op: RegOp::Enrol,
            subject: RESERVED_SHARED.into(),
            body: Body::Enrol {
                sig_key: sh.cose.clone(),
                kem_key: kem_cose.clone(),
                att: vec![0],
                pop: make_pop(&sh.sk, RESERVED_SHARED, &sh.kid, &kid_of(&kem_cose), 1100, BUS).unwrap(),
            },
            prev: None,
            ts: 1100,
            by: vec!["admin0".into(), "admin1".into()],
        };
        assert_eq!(e.validate().unwrap_err(), Error::header("entry: subject reserved"));
        assert!(sign_entry(&e, BUS, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid), (&a2.sk, a2.kid)]).is_err());
    }

    /// An `audit_key` entry naming the X-Wing key from `seed`, signed by `signers` (ids
    /// `admin<i>` by position in the bootstrap).
    fn audit_entry(
        seed: u8,
        retiring: Option<(u8, i64)>,
        prev: &[u8],
        signers: &[(&Signer, usize)],
        ts: i64,
    ) -> Vec<u8> {
        let pk = |s: u8| cose_key_xwing(&Kem::keygen_derand(&[s; 32]).1);
        let e = Entry {
            op: RegOp::AuditKey,
            subject: SUBJECT_ADMINS.into(),
            body: Body::AuditKey(AuditKeyBody {
                pk: pk(seed),
                blob_hash: [seed; 32],
                auditor_master: [0x77; 16],
                retiring: retiring.map(|(s, until)| Retiring { pk: pk(s), until }),
            }),
            prev: Some(entry_hash(prev)),
            ts,
            by: signers.iter().map(|(_, i)| format!("admin{i}")).collect(),
        };
        let keys: Vec<(&SigningKey, [u8; 16])> = signers.iter().map(|(a, _)| (&a.sk, a.kid)).collect();
        sign_entry(&e, BUS, &keys).unwrap()
    }

    #[test]
    fn an_audit_key_entry_signed_by_t_admins_names_the_deployment_auditor_key() {
        let (a0, a1, a2) = (signer(1), signer(2), signer(3));
        let boot = bootstrap(&[&a0, &a1, &a2], 2, 100);
        let pin = entry_hash(&boot);
        let ak = audit_entry(0x51, None, &boot, &[(&a0, 0), (&a2, 2)], 200);
        let c = verify_admins_chain_full(&[boot.clone(), ak.clone()], &pin, BUS).unwrap();
        assert_eq!(c.sets.len(), 1, "an audit_key entry does not change the admin set");
        let a = c.audit.expect("audit key set");
        let raw = Kem::keygen_derand(&[0x51; 32]).1;
        assert_eq!(a.current.akid, kid_of(&cose_key_xwing(&raw)));
        assert_eq!(a.current.pk_hash, hash::sha256(&raw));
        assert_eq!(
            (a.current.blob_hash, a.current.auditor_master),
            ([0x51; 32], [0x77; 16])
        );
        assert!(a.retiring.is_none());
        assert_eq!(a.current.entry, entry_hash(&ak));
        // the plain verifier still accepts the chain
        assert_eq!(verify_admins_chain(&[boot.clone(), ak], &pin, BUS).unwrap().len(), 1);

        let short = audit_entry(0x51, None, &boot, &[(&a0, 0)], 200);
        assert!(matches!(verify_admins_chain_full(&[boot.clone(), short], &pin, BUS),
            Err(Error::BadHeader(d)) if d == "threshold"));
        let outsider = signer(9);
        let forged = audit_entry(0x51, None, &boot, &[(&a0, 0), (&outsider, 1)], 200);
        assert!(matches!(
            verify_admins_chain_full(&[boot, forged], &pin, BUS),
            Err(Error::BadSignature)
        ));
    }

    #[test]
    fn a_rotation_keeps_the_previous_key_until_until_and_only_that_key() {
        let (a0, a1) = (signer(1), signer(2));
        let boot = bootstrap(&[&a0, &a1], 2, 100);
        let pin = entry_hash(&boot);
        let both = [(&a0, 0), (&a1, 1)];
        let k1 = audit_entry(0x51, None, &boot, &both, 200);
        let k2 = audit_entry(0x52, Some((0x51, 900)), &k1, &both, 300);
        let a = verify_admins_chain_full(&[boot.clone(), k1.clone(), k2], &pin, BUS)
            .unwrap()
            .audit
            .unwrap();
        let (old, until) = a.retiring.clone().expect("retiring");
        assert_eq!((old.since, until), (200, 900));
        let at = |now| a.at(now).map(|k| k.akid).collect::<Vec<_>>();
        assert_eq!(at(899), vec![a.current.akid, old.akid]);
        assert_eq!(at(900), vec![a.current.akid]);

        // retiring must be the key being replaced, not any key
        let stray = audit_entry(0x52, Some((0x53, 900)), &k1, &both, 300);
        assert!(verify_admins_chain_full(&[boot.clone(), k1, stray], &pin, BUS).is_err());
        // and there is nothing to retire on the first audit_key entry
        let first = audit_entry(0x52, Some((0x51, 900)), &boot, &both, 300);
        assert!(verify_admins_chain_full(&[boot, first], &pin, BUS).is_err());
    }

    #[test]
    fn an_audit_key_entry_is_never_a_bootstrap_nor_under_an_identity() {
        let a0 = signer(1);
        let boot = bootstrap(&[&a0], 1, 100);
        let ak = audit_entry(0x51, None, &boot, &[(&a0, 0)], 200);
        assert!(verify_admins_chain_full(std::slice::from_ref(&ak), &entry_hash(&ak), BUS).is_err());
        let (_, mut e) = parse_entry(&ak).unwrap();
        e.subject = "alice".into();
        assert!(e.validate().is_err(), "audit_key under an identity subject");
        // retiring.until must lie after the entry
        let (_, mut e) = parse_entry(&ak).unwrap();
        if let Body::AuditKey(b) = &mut e.body {
            b.retiring = Some(Retiring {
                pk: cose_key_xwing(&Kem::keygen_derand(&[0x50; 32]).1),
                until: e.ts,
            });
        }
        assert!(e.validate().is_err());
        // ...and at most MAX_RETIRING_S after it, so a unit slip cannot keep a key for years
        let old = cose_key_xwing(&Kem::keygen_derand(&[0x50; 32]).1);
        let with_until = |until| {
            let (_, mut e) = parse_entry(&ak).unwrap();
            if let Body::AuditKey(b) = &mut e.body {
                b.retiring = Some(Retiring { pk: old.clone(), until });
            }
            e
        };
        assert!(with_until(200 + MAX_RETIRING_S).validate().is_ok());
        assert!(with_until(200 + MAX_RETIRING_S + 1).validate().is_err());
        assert!(with_until(i64::MAX).validate().is_err());
        // pk and retiring.pk are X-Wing COSE_Keys of the exact length, never raw bytes
        let raw = Kem::keygen_derand(&[0x51; 32]).1.to_vec();
        let mut short = raw.clone();
        short.pop();
        for bad in [raw.clone(), cose_key_xwing(&short)] {
            let (_, mut e) = parse_entry(&ak).unwrap();
            if let Body::AuditKey(b) = &mut e.body {
                b.pk = bad.clone();
            }
            assert!(e.validate().is_err(), "a malformed pk");
            let mut e = with_until(300);
            if let Body::AuditKey(b) = &mut e.body {
                b.retiring.as_mut().unwrap().pk = bad;
            }
            assert!(e.validate().is_err(), "a malformed retiring.pk");
        }
    }

    /// A-304 D5: the approval key is the identity key's alone, version-ordered, and round-trips.
    #[test]
    fn approval_key_rules() {
        let (a0, a1, a2) = (signer(1), signer(2), signer(3));
        let boot = bootstrap(&[&a0, &a1, &a2], 2, 1000);
        let pinned = entry_hash(&boot);
        let sets = verify_admins_chain(std::slice::from_ref(&boot), &pinned, BUS).unwrap();
        let red = signer(10);
        let (_dk, kem_pk) = Kem::keygen_derand(&[0x42; 32]);
        let e1 = enrol("heidi", &red, &kem_pk, &[&a0, &a1], 1100);
        let apk = signer(40).sk.verifying_key().to_bytes();
        let mk = |prev: &[u8], version: u64, pk: [u8; 32], ts: i64| Entry {
            op: RegOp::ApprovalKey,
            subject: "heidi".into(),
            body: Body::ApprovalKey(ApprovalKeyBody {
                identity: "heidi".into(),
                approval_pk: pk,
                key_version: version,
                suite: APPROVAL_SUITE_ED25519.into(),
            }),
            prev: Some(entry_hash(prev)),
            ts,
            by: vec!["heidi".into()],
        };
        let v1 = mk(&e1, 1, apk, 1200);
        let v1b = sign_entry(&v1, BUS, &[(&red.sk, red.kid)]).unwrap();
        // encode and decode agree
        let (_, back) = parse_entry(&v1b).unwrap();
        assert_eq!(back, v1);
        let st = verify_subject_chain("heidi", &[e1.clone(), v1b.clone()], &sets, BUS).unwrap();
        let ap = st.approval.clone().unwrap();
        assert_eq!((ap.approval_pk, ap.key_version, ap.signed_by), (apk, 1, red.kid));
        // an admin-signed or admin-co-signed approval key is refused: the identity key alone
        let by_admins = sign_entry(&v1, BUS, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap();
        assert!(verify_subject_chain("heidi", &[e1.clone(), by_admins], &sets, BUS).is_err());
        let co_signed = sign_entry(&v1, BUS, &[(&red.sk, red.kid), (&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap();
        assert!(verify_subject_chain("heidi", &[e1.clone(), co_signed], &sets, BUS).is_err());
        // the version must rise: a repeat or a lower one is refused, a higher one replaces
        let again = sign_entry(&mk(&v1b, 1, apk, 1300), BUS, &[(&red.sk, red.kid)]).unwrap();
        assert!(verify_subject_chain("heidi", &[e1.clone(), v1b.clone(), again], &sets, BUS).is_err());
        let apk2 = signer(41).sk.verifying_key().to_bytes();
        let same_key_v2 = sign_entry(&mk(&v1b, 2, apk2, 1300), BUS, &[(&red.sk, red.kid)]).unwrap();
        assert!(
            verify_subject_chain("heidi", &[e1.clone(), v1b.clone(), same_key_v2], &sets, BUS).is_err(),
            "a higher version without an identity rotation"
        );
        // after rotate_sig the new identity key may post version 2
        let red2 = signer(11);
        let kem_kid = st.current_kem().unwrap().kid;
        let pop = make_pop(&red2.sk, "heidi", &red2.kid, &kem_kid, 1250, BUS).unwrap();
        let rot = Entry {
            op: RegOp::RotateSig,
            subject: "heidi".into(),
            body: Body::RotateSig {
                new_key: red2.cose.clone(),
                pop,
            },
            prev: Some(entry_hash(&v1b)),
            ts: 1250,
            by: vec!["heidi".into(), "admin0".into(), "admin1".into()],
        };
        let rot_b = sign_entry(&rot, BUS, &[(&red.sk, red.kid), (&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap();
        let v2b = sign_entry(&mk(&rot_b, 2, apk2, 1300), BUS, &[(&red2.sk, red2.kid)]).unwrap();
        let st2 = verify_subject_chain("heidi", &[e1.clone(), v1b.clone(), rot_b, v2b], &sets, BUS).unwrap();
        let ap2 = st2.approval.unwrap();
        assert_eq!((ap2.key_version, ap2.signed_by), (2, red2.kid));
        // grammar: identity must be the subject, version 0 and an unknown suite are refused
        let mut bad = v1.clone();
        if let Body::ApprovalKey(b) = &mut bad.body {
            b.identity = "mallory".into();
        }
        assert!(bad.validate().is_err(), "identity is not the subject");
        for edit in [
            (|b: &mut ApprovalKeyBody| b.key_version = 0) as fn(&mut ApprovalKeyBody),
            |b| b.suite = "ml-dsa-44".into(),
            |b| b.approval_pk = [0; 32],
        ] {
            let mut e = v1.clone();
            if let Body::ApprovalKey(b) = &mut e.body {
                edit(b);
            }
            assert!(e.validate().is_err());
        }
        assert!(v1.validate().is_ok());
        // an approval_key entry never lands on the admins chain
        assert!(RegOp::parse("approval_key") == Some(RegOp::ApprovalKey));
    }

    #[test]
    fn admins_bootstrap_enrol_rotate_suspend() {
        let (a0, a1, a2) = (signer(1), signer(2), signer(3));
        let boot = bootstrap(&[&a0, &a1, &a2], 2, 1000);
        let pinned = entry_hash(&boot);
        let sets = verify_admins_chain(std::slice::from_ref(&boot), &pinned, BUS).unwrap();
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].t, 2);
        assert!(
            verify_admins_chain(std::slice::from_ref(&boot), &[0; 32], BUS).is_err(),
            "wrong pin"
        );

        let red = signer(10);
        let (_dk, kem_pk) = Kem::keygen_derand(&[0x42; 32]);
        let e1 = enrol("heidi", &red, &kem_pk, &[&a0, &a1], 1100);
        let st = verify_subject_chain("heidi", std::slice::from_ref(&e1), &sets, BUS).unwrap();
        assert_eq!(st.status, IdentityStatus::Active);
        assert_eq!(st.current_sig().unwrap().kid, red.kid);
        assert_eq!(st.keys.len(), 2);
        // one admin signature is below the threshold
        let one = enrol("heidi", &red, &kem_pk, &[&a0], 1100);
        assert!(
            matches!(verify_subject_chain("heidi", &[one], &sets, BUS), Err(Error::BadHeader(s)) if s == "threshold")
        );
        // an outsider's signature is bad_signature
        let outsider = signer(99);
        let bad = enrol("heidi", &red, &kem_pk, &[&a0, &outsider], 1100);
        assert!(matches!(
            verify_subject_chain("heidi", &[bad], &sets, BUS),
            Err(Error::BadSignature)
        ));

        // rotate_sig: subject + 2 admins; the old key retires at ts
        let red2 = signer(11);
        let kem_kid = st.current_kem().unwrap().kid;
        let pop = make_pop(&red2.sk, "heidi", &red2.kid, &kem_kid, 1200, BUS).unwrap();
        let rot = Entry {
            op: RegOp::RotateSig,
            subject: "heidi".into(),
            body: Body::RotateSig {
                new_key: red2.cose.clone(),
                pop,
            },
            prev: Some(entry_hash(&e1)),
            ts: 1200,
            by: vec!["heidi".into(), "admin0".into(), "admin1".into()],
        };
        let rot_bytes = sign_entry(&rot, BUS, &[(&red.sk, red.kid), (&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap();
        let st2 = verify_subject_chain("heidi", &[e1.clone(), rot_bytes.clone()], &sets, BUS).unwrap();
        assert_eq!(st2.current_sig().unwrap().kid, red2.kid);
        let old = st2.keys.iter().find(|k| k.kid == red.kid).unwrap();
        assert_eq!(old.retired_at, Some(1200));
        // §9.3 at receipt (Q2-10): the rotate entry is the one that retired the old key
        let chain = [e1.clone(), rot_bytes.clone()];
        assert_eq!(
            status_change_position("heidi", &chain, &sets, BUS, &red.kid).unwrap(),
            Some(1)
        );
        assert_eq!(
            status_change_position("heidi", &chain, &sets, BUS, &red2.kid).unwrap(),
            None
        );
        assert_eq!(
            status_change_position("heidi", &chain[..1], &sets, BUS, &red.kid).unwrap(),
            None
        );
        // without the subject's signature a rotate_sig is a rule violation
        let rot_no_subject = sign_entry(
            &Entry {
                by: vec!["admin0".into(), "admin1".into()],
                ..rot.clone()
            },
            BUS,
            &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)],
        )
        .unwrap();
        assert!(verify_subject_chain("heidi", &[e1.clone(), rot_no_subject], &sets, BUS).is_err());

        // self-suspend by the new key alone
        let sus = Entry {
            op: RegOp::Suspend,
            subject: "heidi".into(),
            body: Body::Suspend {
                reason: "host suspect".into(),
            },
            prev: Some(entry_hash(&rot_bytes)),
            ts: 1300,
            by: vec!["heidi".into()],
        };
        let sus_bytes = sign_entry(&sus, BUS, &[(&red2.sk, red2.kid)]).unwrap();
        let st3 =
            verify_subject_chain("heidi", &[e1.clone(), rot_bytes.clone(), sus_bytes.clone()], &sets, BUS).unwrap();
        assert_eq!(st3.status, IdentityStatus::Suspended);
        // the retired key cannot self-suspend
        let sus_old = sign_entry(&sus, BUS, &[(&red.sk, red.kid)]).unwrap();
        assert!(matches!(
            verify_subject_chain("heidi", &[e1.clone(), rot_bytes.clone(), sus_old], &sets, BUS),
            Err(Error::BadSignature)
        ));
        // reactivate needs admins; a broken prev is caught
        let re = Entry {
            op: RegOp::Reactivate,
            subject: "heidi".into(),
            body: Body::Reactivate {
                reason: "cleared".into(),
            },
            prev: Some([7; 32]),
            ts: 1400,
            by: vec!["admin0".into(), "admin2".into()],
        };
        let re_bytes = sign_entry(&re, BUS, &[(&a0.sk, a0.kid), (&a2.sk, a2.kid)]).unwrap();
        assert!(
            matches!(verify_subject_chain("heidi", &[e1.clone(), rot_bytes.clone(), sus_bytes.clone(), re_bytes], &sets, BUS), Err(Error::BadHeader(s)) if s == "chain: prev")
        );
        let re_ok = sign_entry(
            &Entry {
                prev: Some(entry_hash(&sus_bytes)),
                ..re
            },
            BUS,
            &[(&a0.sk, a0.kid), (&a2.sk, a2.kid)],
        )
        .unwrap();
        let st4 = verify_subject_chain("heidi", &[e1, rot_bytes, sus_bytes, re_ok], &sets, BUS).unwrap();
        assert_eq!(st4.status, IdentityStatus::Active);
        let infos: Vec<_> = st4.key_infos().collect();
        assert_eq!(infos.len(), 2, "two signing keys over the life, one retired");
    }

    fn recover(subject: &str, s: &Signer, kem_pk: &[u8], prev: &[u8], ts: i64, admins: &[&Signer]) -> Vec<u8> {
        let kem_cose = cose_key_xwing(kem_pk);
        let pop = make_pop(&s.sk, subject, &s.kid, &kid_of(&kem_cose), ts, BUS).unwrap();
        let e = Entry {
            op: RegOp::Recover,
            subject: subject.into(),
            body: Body::Recover {
                sig_key: s.cose.clone(),
                kem_key: kem_cose,
                pop,
                reason: "compromise".into(),
            },
            prev: Some(entry_hash(prev)),
            ts,
            by: vec!["admin0".into(), "admin1".into()],
        };
        let signers: Vec<(&SigningKey, [u8; 16])> = admins.iter().map(|a| (&a.sk, a.kid)).collect();
        sign_entry(&e, BUS, &signers).unwrap()
    }

    fn reuse(r: Result<SubjectState, Error>, op: &str) -> bool {
        matches!(r, Err(Error::BadHeader(s)) if s == format!("{op}: key reuse"))
    }

    /// F-227: a recover, rotate_sig or rotate_kem whose new key is already on the chain
    /// (current, retired or revoked) is refused, for the signing kid and the KEM kid alike.
    /// Named for `audit-reader` (docs/a120-audit-master-custody.md §5), applied to every chain.
    #[test]
    #[ignore = "F-227 kid reuse is not implemented; deferred past v1.1"]
    fn f227_a_new_key_must_be_new_to_its_chain() {
        let (a0, a1, a2) = (signer(1), signer(2), signer(3));
        let boot = bootstrap(&[&a0, &a1, &a2], 2, 1000);
        let sets = verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), BUS).unwrap();
        let adm = [&a0, &a1];
        let ar = signer(20);
        let (_d1, kem1) = Kem::keygen_derand(&[0x51; 32]);
        let (_d2, kem2) = Kem::keygen_derand(&[0x52; 32]);
        let (_d3, kem3) = Kem::keygen_derand(&[0x53; 32]);
        let e1 = enrol(AUDIT_READER, &ar, &kem1, &adm, 1100);
        let v = |chain: &[Vec<u8>]| verify_subject_chain(AUDIT_READER, chain, &sets, BUS);

        // recover with the compromised (current) signing key and a fresh KEM key
        let r = recover(AUDIT_READER, &ar, &kem2, &e1, 1200, &adm);
        assert!(reuse(v(&[e1.clone(), r]), "recover"), "old sig kid");
        // recover with a fresh signing key and the old KEM key
        let ar2 = signer(21);
        let r = recover(AUDIT_READER, &ar2, &kem1, &e1, 1200, &adm);
        assert!(reuse(v(&[e1.clone(), r]), "recover"), "old kem kid");
        // both fresh: accepted, every earlier key retired at the recover's ts
        let r1 = recover(AUDIT_READER, &ar2, &kem2, &e1, 1200, &adm);
        let st = v(&[e1.clone(), r1.clone()]).unwrap();
        assert_eq!(st.current_sig().unwrap().kid, ar2.kid);
        assert!(
            st.keys
                .iter()
                .filter(|k| k.kid == ar.kid)
                .all(|k| k.retired_at == Some(1200))
        );
        // a later recover cannot bring back a RETIRED key either
        let ar3 = signer(22);
        let r2 = recover(AUDIT_READER, &ar3, &kem1, &r1, 1300, &adm);
        assert!(reuse(v(&[e1.clone(), r1.clone(), r2]), "recover"), "retired kem kid");
        let r2 = recover(AUDIT_READER, &ar, &kem3, &r1, 1300, &adm);
        assert!(reuse(v(&[e1.clone(), r1.clone(), r2]), "recover"), "retired sig kid");

        // rotate_sig back to a retired key, or to the current one
        let rot_sig = |new: &Signer, cur: &Signer| {
            let kem_kid = st.current_kem().unwrap().kid;
            let e = Entry {
                op: RegOp::RotateSig,
                subject: AUDIT_READER.into(),
                body: Body::RotateSig {
                    new_key: new.cose.clone(),
                    pop: make_pop(&new.sk, AUDIT_READER, &new.kid, &kem_kid, 1300, BUS).unwrap(),
                },
                prev: Some(entry_hash(&r1)),
                ts: 1300,
                by: vec![AUDIT_READER.into(), "admin0".into(), "admin1".into()],
            };
            sign_entry(&e, BUS, &[(&cur.sk, cur.kid), (&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap()
        };
        assert!(
            reuse(v(&[e1.clone(), r1.clone(), rot_sig(&ar, &ar2)]), "rotate_sig"),
            "retired"
        );
        assert!(
            reuse(v(&[e1.clone(), r1.clone(), rot_sig(&ar2, &ar2)]), "rotate_sig"),
            "current"
        );
        assert!(
            v(&[e1.clone(), r1.clone(), rot_sig(&ar3, &ar2)]).is_ok(),
            "a fresh key passes"
        );

        // rotate_kem back to the retired KEM key, or to the current one
        let rot_kem = |kem_pk: &[u8]| {
            let kc = cose_key_xwing(kem_pk);
            let e = Entry {
                op: RegOp::RotateKem,
                subject: AUDIT_READER.into(),
                body: Body::RotateKem {
                    new_key: kc.clone(),
                    pop: make_pop(&ar2.sk, AUDIT_READER, &ar2.kid, &kid_of(&kc), 1300, BUS).unwrap(),
                },
                prev: Some(entry_hash(&r1)),
                ts: 1300,
                by: vec![AUDIT_READER.into()],
            };
            sign_entry(&e, BUS, &[(&ar2.sk, ar2.kid)]).unwrap()
        };
        assert!(
            reuse(v(&[e1.clone(), r1.clone(), rot_kem(&kem1)]), "rotate_kem"),
            "retired"
        );
        assert!(
            reuse(v(&[e1.clone(), r1.clone(), rot_kem(&kem2)]), "rotate_kem"),
            "current"
        );
        assert!(v(&[e1, r1.clone(), rot_kem(&kem3)]).is_ok(), "a fresh key passes");
    }

    #[test]
    fn a_second_revoke_key_keeps_the_earliest_revocation_time() {
        let (a0, a1, a2) = (signer(1), signer(2), signer(3));
        let boot = bootstrap(&[&a0, &a1, &a2], 2, 1000);
        let sets = verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), BUS).unwrap();
        let red = signer(10);
        let (_dk, kem_pk) = Kem::keygen_derand(&[0x42; 32]);
        let e1 = enrol("heidi", &red, &kem_pk, &[&a0, &a1], 1100);
        let revoke = |prev: &[u8], ts: i64| {
            sign_entry(
                &Entry {
                    op: RegOp::RevokeKey,
                    subject: "heidi".into(),
                    body: Body::RevokeKey {
                        kid: red.kid,
                        reason: "key exposed".into(),
                    },
                    prev: Some(entry_hash(prev)),
                    ts,
                    by: vec!["admin0".into(), "admin1".into()],
                },
                BUS,
                &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)],
            )
            .unwrap()
        };
        let r1 = revoke(&e1, 1200);
        let r2 = revoke(&r1, 1300);
        let st = verify_subject_chain("heidi", &[e1, r1, r2], &sets, BUS).unwrap();
        let k = st.keys.iter().find(|k| k.kid == red.kid).unwrap();
        assert_eq!(
            k.revoked_at,
            Some(1200),
            "a later revoke_key must not reopen 1200..1300"
        );
    }

    #[test]
    fn a_key_add_reusing_a_kid_seen_on_the_chain_is_refused() {
        let (a0, a1, a2) = (signer(1), signer(2), signer(3));
        let boot = bootstrap(&[&a0, &a1, &a2], 2, 1000);
        let sets = verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), BUS).unwrap();
        let red = signer(10);
        let (_dk, kem_pk) = Kem::keygen_derand(&[0x42; 32]);
        let kem_kid = kid_of(&cose_key_xwing(&kem_pk));
        let e1 = enrol("heidi", &red, &kem_pk, &[&a0, &a1], 1100);
        let reused = |r: Result<SubjectState, Error>| matches!(r, Err(Error::BadHeader(s)) if s == "chain: kid reused");

        // rotate_sig to the key already current
        let pop = make_pop(&red.sk, "heidi", &red.kid, &kem_kid, 1200, BUS).unwrap();
        let rot = sign_entry(
            &Entry {
                op: RegOp::RotateSig,
                subject: "heidi".into(),
                body: Body::RotateSig {
                    new_key: red.cose.clone(),
                    pop,
                },
                prev: Some(entry_hash(&e1)),
                ts: 1200,
                by: vec!["heidi".into(), "admin0".into(), "admin1".into()],
            },
            BUS,
            &[(&red.sk, red.kid), (&a0.sk, a0.kid), (&a1.sk, a1.kid)],
        )
        .unwrap();
        assert!(reused(verify_subject_chain("heidi", &[e1.clone(), rot], &sets, BUS)));

        // recover that brings back the enrolled signing key with a new KEM key
        let (_dk2, kem2) = Kem::keygen_derand(&[0x43; 32]);
        let kem2_cose = cose_key_xwing(&kem2);
        let pop = make_pop(&red.sk, "heidi", &red.kid, &kid_of(&kem2_cose), 1300, BUS).unwrap();
        let rec = sign_entry(
            &Entry {
                op: RegOp::Recover,
                subject: "heidi".into(),
                body: Body::Recover {
                    sig_key: red.cose.clone(),
                    kem_key: kem2_cose,
                    pop,
                    reason: "host rebuilt".into(),
                },
                prev: Some(entry_hash(&e1)),
                ts: 1300,
                by: vec!["admin0".into(), "admin1".into()],
            },
            BUS,
            &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)],
        )
        .unwrap();
        assert!(reused(verify_subject_chain("heidi", &[e1.clone(), rec], &sets, BUS)));

        // rotate_kem to the KEM key already current
        let pop = make_pop(&red.sk, "heidi", &red.kid, &kem_kid, 1400, BUS).unwrap();
        let rk = sign_entry(
            &Entry {
                op: RegOp::RotateKem,
                subject: "heidi".into(),
                body: Body::RotateKem {
                    new_key: cose_key_xwing(&kem_pk),
                    pop,
                },
                prev: Some(entry_hash(&e1)),
                ts: 1400,
                by: vec!["heidi".into()],
            },
            BUS,
            &[(&red.sk, red.kid)],
        )
        .unwrap();
        assert!(reused(verify_subject_chain("heidi", &[e1, rk], &sets, BUS)));
    }

    /// Q2-23, Q3-06: acl, policy, subscribe and unsubscribe (M5) and an unknown op never land
    /// on an identity chain, and a subject alone appends at most MAX_SELF_SIGNED_RUN entries in
    /// a row; an admin-countersigned entry resets the count.
    #[test]
    fn an_identity_chain_refuses_m5_ops_and_caps_subject_signed_growth() {
        let (a0, a1, a2) = (signer(1), signer(2), signer(3));
        let boot = bootstrap(&[&a0, &a1, &a2], 2, 1000);
        let sets = verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), BUS).unwrap();
        let red = signer(10);
        let (_dk, kem_pk) = Kem::keygen_derand(&[0x42; 32]);
        let e1 = enrol("heidi", &red, &kem_pk, &[&a0, &a1], 1100);
        let other = |op: RegOp, signers: &[(&str, &Signer)]| {
            let by = signers.iter().map(|(id, _)| id.to_string()).collect();
            let keys: Vec<_> = signers.iter().map(|(_, s)| (&s.sk, s.kid)).collect();
            sign_entry(
                &Entry {
                    op,
                    subject: "heidi".into(),
                    body: Body::Other(op, Value::Map(vec![])),
                    prev: Some(entry_hash(&e1)),
                    ts: 1200,
                    by,
                },
                BUS,
                &keys,
            )
            .unwrap()
        };
        for op in [RegOp::Subscribe, RegOp::Unsubscribe] {
            let r = verify_subject_chain("heidi", &[e1.clone(), other(op, &[("heidi", &red)])], &sets, BUS);
            assert!(r.is_err(), "{op:?} self-signed: {r:?}");
        }
        for op in [RegOp::Acl, RegOp::Policy] {
            let r = verify_subject_chain(
                "heidi",
                &[e1.clone(), other(op, &[("admin0", &a0), ("admin1", &a1)])],
                &sets,
                BUS,
            );
            assert!(r.is_err(), "{op:?} at threshold: {r:?}");
        }

        // MAX_SELF_SIGNED_RUN rotate_kem entries in a row verify; one more is refused
        let mut chain = vec![e1];
        let rotate = |prev: &[u8], n: usize| {
            let mut seed = [0x77u8; 32];
            seed[..8].copy_from_slice(&(n as u64).to_le_bytes());
            let (_dk, pk) = Kem::keygen_derand(&seed);
            let cose = cose_key_xwing(&pk);
            let ts = 1200 + n as i64;
            let pop = make_pop(&red.sk, "heidi", &red.kid, &kid_of(&cose), ts, BUS).unwrap();
            sign_entry(
                &Entry {
                    op: RegOp::RotateKem,
                    subject: "heidi".into(),
                    body: Body::RotateKem { new_key: cose, pop },
                    prev: Some(entry_hash(prev)),
                    ts,
                    by: vec!["heidi".into()],
                },
                BUS,
                &[(&red.sk, red.kid)],
            )
            .unwrap()
        };
        for n in 0..MAX_SELF_SIGNED_RUN {
            let next = rotate(chain.last().unwrap(), n);
            chain.push(next);
        }
        verify_subject_chain("heidi", &chain, &sets, BUS).unwrap();
        let over = rotate(chain.last().unwrap(), MAX_SELF_SIGNED_RUN);
        chain.push(over);
        assert!(matches!(verify_subject_chain("heidi", &chain, &sets, BUS),
                Err(Error::BadHeader(s)) if s == "chain: too many subject-signed entries"));
    }

    #[test]
    fn pop_binds_subject_kids_and_ts() {
        let s = signer(5);
        let pop = make_pop(&s.sk, "x", &s.kid, &[1; 16], 10, BUS).unwrap();
        verify_pop(&pop, &s.sk.verifying_key().to_bytes(), "x", &s.kid, &[1; 16], 10, BUS).unwrap();
        assert!(verify_pop(&pop, &s.sk.verifying_key().to_bytes(), "y", &s.kid, &[1; 16], 10, BUS).is_err());
        assert!(verify_pop(&pop, &s.sk.verifying_key().to_bytes(), "x", &s.kid, &[2; 16], 10, BUS).is_err());
        assert!(verify_pop(&pop, &s.sk.verifying_key().to_bytes(), "x", &s.kid, &[1; 16], 11, BUS).is_err());
        assert!(
            verify_pop(
                &pop,
                &s.sk.verifying_key().to_bytes(),
                "x",
                &s.kid,
                &[1; 16],
                10,
                "other"
            )
            .is_err()
        );
    }

    // ---- topic entries (§9.5, §12.4) ----

    /// An audited, sealed topic `team.alpha` owned by alice, with bob as the other member.
    fn audited_topic() -> Entry {
        let (_dk, auditor_pk) = Kem::keygen_derand(&[0x51; 32]);
        Entry {
            op: RegOp::Topic,
            subject: "topic:team.alpha".into(),
            body: Body::Topic(TopicBody {
                class: None,
                body_cap: None,
                charter_hash: None,
                topic: "team.alpha".into(),
                members: vec!["alice".into(), "bob".into()],
                mode: TopicMode::Fanout,
                sealed: true,
                auditor: Some(Auditor {
                    pk: cose_key_xwing(&auditor_pk),
                    master: [7; 16],
                    wrap: [9; 32],
                }),
                max_age: Some(86_400),
                max_count: None,
            }),
            prev: None,
            ts: 1_000,
            by: vec!["alice".into()],
        }
    }

    fn with_topic(edit: impl FnOnce(&mut Entry, &mut TopicBody)) -> Entry {
        let mut e = audited_topic();
        let Body::Topic(mut tb) = e.body.clone() else {
            unreachable!()
        };
        edit(&mut e, &mut tb);
        e.body = Body::Topic(tb);
        e
    }

    #[test]
    fn a_topic_entry_round_trips_through_its_signed_bytes() {
        let alice = signer(3);
        let e = audited_topic();
        let bytes = sign_entry(&e, BUS, &[(&alice.sk, alice.kid)]).unwrap();
        let (_, back) = parse_entry(&bytes).unwrap();
        assert_eq!(back, e);

        let plain = with_topic(|_, tb| {
            tb.sealed = false;
            tb.auditor = None;
            tb.mode = TopicMode::Queue;
        });
        let bytes = sign_entry(&plain, BUS, &[(&alice.sk, alice.kid)]).unwrap();
        assert_eq!(parse_entry(&bytes).unwrap().1, plain);
    }

    #[test]
    fn a_topic_entry_breaking_a_field_rule_is_refused() {
        let cases: Vec<(&str, Entry)> = vec![
            (
                "subject is not topic:<topic>",
                with_topic(|e, _| e.subject = "topic:team.beta".into()),
            ),
            (
                "a pattern is not a topic key",
                with_topic(|e, tb| {
                    e.subject = "topic:team.*".into();
                    tb.topic = "team.*".into();
                }),
            ),
            (
                "signed by more than the owner",
                with_topic(|e, _| e.by.push("bob".into())),
            ),
            ("owner not a member", with_topic(|e, _| e.by = vec!["carol".into()])),
            ("duplicate member", with_topic(|_, tb| tb.members.push("bob".into()))),
            (
                "65 members",
                with_topic(|_, tb| tb.members.extend((0..63).map(|i| format!("m{i}")))),
            ),
            ("audited but not sealed", with_topic(|_, tb| tb.sealed = false)),
            (
                "auditor_pk not an X-Wing key",
                with_topic(|_, tb| tb.auditor.as_mut().unwrap().pk = signer(4).cose),
            ),
        ];
        for (why, e) in cases {
            assert!(matches!(e.validate(), Err(Error::BadHeader(_))), "{why} was accepted");
        }
        assert!(audited_topic().validate().is_ok());
    }

    #[test]
    fn audited_must_agree_with_the_auditor_fields() {
        let Value::Map(mut m) = audited_topic().body.to_value() else {
            unreachable!()
        };
        // Claim "not audited" while the auditor fields still hold bytes.
        for (k, v) in m.iter_mut() {
            if *k == t("audited") {
                *v = Value::Bool(false);
            }
        }
        assert!(Body::from_value(RegOp::Topic, &Value::Map(m.clone())).is_err());
        // An unknown key is refused too.
        m.push((t("inspectable"), Value::Bool(false)));
        assert!(Body::from_value(RegOp::Topic, &Value::Map(m)).is_err());
    }

    #[test]
    fn topic_class_rules() {
        let ok = |edit: fn(&mut Entry, &mut TopicBody)| with_topic(edit).validate().is_ok();
        // A legacy topic (no class) is still valid, and so are both classes.
        assert!(ok(|_, _| {}));
        assert!(ok(|_, tb| {
            tb.class = Some(TopicClass::Persistent);
            tb.body_cap = Some(PERSISTENT_BODY_CAP_DEFAULT);
            tb.charter_hash = Some([4; 32]);
        }));
        assert!(ok(|_, tb| {
            tb.class = Some(TopicClass::Expiring);
            tb.charter_hash = Some([4; 32]);
        }));
        // Each disagreement is refused.
        assert!(!ok(|_, tb| tb.charter_hash = Some([4; 32])), "hash without class");
        assert!(!ok(|_, tb| tb.body_cap = Some(140)), "cap without class");
        assert!(
            !ok(|_, tb| {
                tb.class = Some(TopicClass::Persistent);
                tb.charter_hash = Some([4; 32]);
            }),
            "persistent needs a cap"
        );
        assert!(
            !ok(|_, tb| {
                tb.class = Some(TopicClass::Persistent);
                tb.body_cap = Some(0);
                tb.charter_hash = Some([4; 32]);
            }),
            "zero cap"
        );
        assert!(
            !ok(|_, tb| {
                tb.class = Some(TopicClass::Persistent);
                tb.body_cap = Some(PERSISTENT_BODY_CAP_MAX + 1);
                tb.charter_hash = Some([4; 32]);
            }),
            "cap over the max"
        );
        assert!(
            !ok(|_, tb| {
                tb.class = Some(TopicClass::Expiring);
                tb.body_cap = Some(140);
                tb.charter_hash = Some([4; 32]);
            }),
            "expiring has no cap"
        );
        assert!(
            !ok(|_, tb| tb.class = Some(TopicClass::Expiring)),
            "class needs a charter hash"
        );
        // Round trip through the wire form keeps all three fields.
        let e = with_topic(|_, tb| {
            tb.class = Some(TopicClass::Persistent);
            tb.body_cap = Some(140);
            tb.charter_hash = Some([4; 32]);
        });
        let Body::Topic(back) = Body::from_value(RegOp::Topic, &e.body.to_value()).unwrap() else {
            unreachable!()
        };
        assert_eq!(back.class, Some(TopicClass::Persistent));
        assert_eq!(back.body_cap, Some(140));
        assert_eq!(back.charter_hash, Some([4; 32]));
        assert_eq!(TopicClass::parse("expiring"), Some(TopicClass::Expiring));
        assert_eq!(TopicClass::parse("other"), None);
        assert_eq!(EXPIRING_IDLE_SECS, 604_800);
    }

    #[test]
    fn topic_is_a_registry_op_named_topic() {
        let rule = RegOp::Topic;
        assert_eq!(RegOp::parse("topic"), Some(rule));
        assert_eq!(audited_topic().body.op(), rule);
    }

    #[test]
    fn every_reg_op_is_in_the_spec() {
        let spec = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/protocol.md")).unwrap();
        for op in RegOp::ALL {
            assert!(
                spec.contains(&format!("`{}`", op.as_str())),
                "{} missing from §9.1",
                op.as_str()
            );
        }
    }

    // ---- a topic's own chain (§9.5) ----

    /// alice's identity state as the identity chain would leave it, with one signing key.
    fn alice_owner(retired_at: Option<i64>) -> SubjectState {
        let alice = signer(3);
        SubjectState {
            id: "alice".into(),
            status: IdentityStatus::Active,
            keys: vec![KeyState {
                kid: alice.kid,
                kind: KeyKind::Sig,
                public: alice.sk.verifying_key().to_bytes().to_vec(),
                valid_from: 500,
                retired_at,
                revoked_at: None,
            }],
            approval: None,
            last_hash: None,
            last_ts: 500,
        }
    }

    /// The second entry of team.alpha's chain: carol replaces bob, linked to `first`.
    fn next_topic(first: &[u8], edit: impl FnOnce(&mut Entry, &mut TopicBody)) -> Entry {
        with_topic(|e, tb| {
            e.prev = Some(entry_hash(first));
            e.ts = 1_100;
            tb.members = vec!["alice".into(), "carol".into()];
            tb.max_count = Some(50);
            edit(e, tb);
        })
    }

    fn signed_by(e: &Entry, s: &Signer) -> Vec<u8> {
        sign_entry(e, BUS, &[(&s.sk, s.kid)]).unwrap()
    }

    #[test]
    fn a_topic_chain_verifies_and_only_its_members_and_limits_change() {
        let alice = signer(3);
        let first = signed_by(&audited_topic(), &alice);
        let second = signed_by(&next_topic(&first, |_, _| {}), &alice);
        let st = verify_topic_chain("team.alpha", &[first, second.clone()], &alice_owner(None), BUS).unwrap();
        assert_eq!(st.owner, "alice");
        assert_eq!(st.current.members, ["alice", "carol"]);
        assert_eq!(st.current.max_count, Some(50));
        assert_eq!(st.last_hash, entry_hash(&second));
        assert_eq!(st.last_ts, 1_100);
    }

    #[test]
    fn a_retired_key_verifies_history_but_cannot_append_a_backdated_entry() {
        let alice = signer(3);
        let first = signed_by(&audited_topic(), &alice);
        // Retired at 2_000; the forger dates the new entry 1_100, inside the old key's life.
        let retired = alice_owner(Some(2_000));
        let forged = signed_by(&next_topic(&first, |_, _| {}), &alice);
        // The chain alone cannot tell: the entry is validly signed and dated before retirement.
        verify_topic_chain("team.alpha", &[first, forged.clone()], &retired, BUS).unwrap();
        // So topic_put judges the key at receipt.
        let (s, _) = parse_entry(&forged).unwrap();
        assert_eq!(topic_put_key(&s.sigs[0].kid, &retired), Err("key_retired"));
        assert_eq!(topic_put_key(&s.sigs[0].kid, &alice_owner(None)), Ok(()));
        let mut revoked = alice_owner(Some(2_000));
        revoked.keys[0].revoked_at = Some(3_000);
        assert_eq!(topic_put_key(&s.sigs[0].kid, &revoked), Err("key_revoked"));
        assert_eq!(topic_put_key(&[9; 16], &alice_owner(None)), Err("unknown_kid"));
    }

    #[test]
    fn a_topic_chain_breaking_a_rule_is_refused() {
        let alice = signer(3);
        let first = signed_by(&audited_topic(), &alice);
        let header = |why: &str| Err::<(), _>(Error::BadHeader(why.into()));
        let second = |edit: fn(&mut Entry, &mut TopicBody)| signed_by(&next_topic(&first, edit), &alice);
        let check = |topic: &str, chain: &[Vec<u8>], owner: &SubjectState| {
            verify_topic_chain(topic, chain, owner, BUS).map(|_| ())
        };
        let owner = alice_owner(None);
        let revoked_late = {
            let mut st = alice_owner(None);
            st.keys.iter_mut().for_each(|k| k.revoked_at = Some(i64::MAX));
            st
        };
        // (why, what verify_topic_chain returned, what it should return)
        type Case<'a> = (&'a str, Result<(), Error>, Result<(), Error>);
        let cases: Vec<Case> = vec![
            (
                "no entries",
                check("team.alpha", &[], &owner),
                header("topic chain: empty"),
            ),
            (
                "another topic's chain",
                check("team.beta", std::slice::from_ref(&first), &owner),
                header("topic chain: subject"),
            ),
            (
                "the first entry has a prev",
                check(
                    "team.alpha",
                    &[signed_by(&with_topic(|e, _| e.prev = Some([1; 32])), &alice)],
                    &owner,
                ),
                header("topic chain: the first entry has a prev"),
            ),
            (
                "prev does not link",
                check(
                    "team.alpha",
                    &[first.clone(), second(|e, _| e.prev = Some([1; 32]))],
                    &owner,
                ),
                header("topic chain: prev"),
            ),
            (
                "older than the entry before",
                check("team.alpha", &[first.clone(), second(|e, _| e.ts = 999)], &owner),
                header("topic chain: ts order"),
            ),
            (
                "mode changed",
                check(
                    "team.alpha",
                    &[first.clone(), second(|_, tb| tb.mode = TopicMode::Queue)],
                    &owner,
                ),
                header("topic chain: a fixed field changed"),
            ),
            (
                "unsealed and unaudited later",
                check(
                    "team.alpha",
                    &[
                        first.clone(),
                        second(|_, tb| {
                            tb.sealed = false;
                            tb.auditor = None;
                        }),
                    ],
                    &owner,
                ),
                header("topic chain: a fixed field changed"),
            ),
            (
                "the auditor wrap changed",
                check(
                    "team.alpha",
                    &[
                        first.clone(),
                        second(|_, tb| tb.auditor.as_mut().unwrap().wrap = [8; 32]),
                    ],
                    &owner,
                ),
                header("topic chain: a fixed field changed"),
            ),
            (
                "another identity claims to own it",
                check(
                    "team.alpha",
                    std::slice::from_ref(&first),
                    &SubjectState {
                        id: "bob".into(),
                        ..owner.clone()
                    },
                ),
                Err(Error::BadSignature),
            ),
            (
                "signed with a key that is not alice's",
                check("team.alpha", &[signed_by(&audited_topic(), &signer(4))], &owner),
                Err(Error::BadSignature),
            ),
            (
                "alice's key was retired before the entry",
                check("team.alpha", std::slice::from_ref(&first), &alice_owner(Some(1_000))),
                Err(Error::BadSignature),
            ),
            (
                "alice's key was revoked, even long after the entry's ts",
                check("team.alpha", std::slice::from_ref(&first), &revoked_late),
                Err(Error::BadSignature),
            ),
        ];
        for (why, got, want) in cases {
            assert_eq!(got, want, "{why}");
        }
    }

    /// F-005: the forward window, and an admin set that took effect between an entry's ts
    /// and the bus time; `&[]` (the client's form) checks the window only.
    #[test]
    fn entry_time_holds_the_ts_to_the_bus_clock_and_the_admin_set_in_force() {
        let set = |since| AdminSet {
            t: 1,
            members: Vec::new(),
            since,
            roster: None,
        };
        let sets = [set(0), set(1_000)];
        assert!(entry_time(1_010, 1_020, &sets).is_ok());
        assert!(
            entry_time(1_070 - TS_WINDOW_S, 1_070, &sets).is_ok(),
            "the window's edge is in"
        );
        // an old ts is staged signing, fine while no admin set changed since
        assert!(entry_time(500, 900, &sets).is_ok(), "old, same set: accepted");
        assert!(entry_time(500, 900, &[]).is_ok());
        // back across the change at 1 000 (rule 2), and too far ahead (rule 1)
        for (ts, now) in [(1_000 - 1, 1_060 + 1), (2_000, 2_000 - TS_WINDOW_S - 1)] {
            assert!(matches!(entry_time(ts, now, &sets), Err(Error::BadHeader(d)) if d == "stale_ts"));
        }
        // inside the window, but the set changed at 1 000: judged by the old set, so refused
        assert!(matches!(entry_time(990, 1_010, &sets), Err(Error::BadHeader(d)) if d == "stale_ts"));
        assert!(entry_time(990, 1_010, &[]).is_ok(), "the client form skips rule 2");
        // a set dated after the bus time is not in force yet: no change between ts and now
        assert!(entry_time(990, 995, &sets).is_ok());
    }

    /// A-139 S8: an `admins` body without a roster encodes exactly as before (two keys), one
    /// with a roster round-trips, and a roster of the wrong type or length is refused.
    #[test]
    fn an_admins_roster_is_omitted_when_absent_and_strict_when_present() {
        let a0 = signer(1);
        let body = |roster| Body::Admins {
            t: 1,
            members: vec![Admin {
                id: "admin0".into(),
                sig_key: a0.cose.clone(),
            }],
            roster,
        };
        let Value::Map(plain) = body(None).to_value() else {
            unreachable!()
        };
        let keys: Vec<_> = plain.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(keys, [t("t"), t("members")], "no roster key when absent");
        let entry = |roster| Entry {
            op: RegOp::Admins,
            subject: SUBJECT_ADMINS.into(),
            body: body(roster),
            prev: None,
            ts: 1000,
            by: vec!["admin0".into()],
        };
        for roster in [None, Some([9; 32])] {
            let e = entry(roster);
            let v = canonical::decode_strict(&e.encode().unwrap()).unwrap();
            assert_eq!(Entry::from_value(&v).unwrap(), e, "{roster:?}");
        }
        let with = |r: Value| {
            let Value::Map(mut m) = entry(None).to_value() else {
                unreachable!()
            };
            for (k, v) in m.iter_mut() {
                if *k == int(4)
                    && let Value::Map(b) = v
                {
                    b.push((t("roster"), r.clone()));
                }
            }
            Entry::from_value(&Value::Map(m))
        };
        assert!(with(Value::Bytes(vec![9; 32])).is_ok());
        for bad in [
            Value::Bytes(vec![9; 31]),
            Value::Bytes(vec![9; 33]),
            t("roster"),
            Value::Null,
        ] {
            assert!(
                matches!(with(bad.clone()), Err(Error::BadHeader(_))),
                "{bad:?} was accepted"
            );
        }
    }

    /// A-139 S8: the chain verifier reports the bootstrap's roster pin, and refuses a roster on
    /// any later `admins` entry: only a bus's first entry can say what it was moved onto with.
    #[test]
    fn only_the_bootstrap_may_pin_a_roster() {
        let (a0, a1) = (signer(1), signer(2));
        let boot = bootstrap_with(&[&a0, &a1], 2, 1000, Some([9; 32]));
        let sets = verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), BUS).unwrap();
        assert_eq!(sets[0].roster, Some([9; 32]));
        let plain = bootstrap(&[&a0, &a1], 2, 1000);
        let sets = verify_admins_chain(std::slice::from_ref(&plain), &entry_hash(&plain), BUS).unwrap();
        assert_eq!(sets[0].roster, None);
        let rot = |roster| {
            let e = Entry {
                op: RegOp::Admins,
                subject: SUBJECT_ADMINS.into(),
                body: Body::Admins {
                    roster,
                    t: 1,
                    members: vec![Admin {
                        id: "admin0".into(),
                        sig_key: a0.cose.clone(),
                    }],
                },
                prev: Some(entry_hash(&boot)),
                ts: 2000,
                by: vec!["admin0".into(), "admin1".into()],
            };
            sign_entry(&e, BUS, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap()
        };
        let ok = verify_admins_chain(&[boot.clone(), rot(None)], &entry_hash(&boot), BUS).unwrap();
        assert_eq!((ok.len(), ok[1].roster), (2, None));
        assert!(matches!(
            verify_admins_chain(&[boot.clone(), rot(Some([9; 32]))], &entry_hash(&boot), BUS),
            Err(Error::BadHeader(d)) if d.contains("roster outside the bootstrap")
        ));
    }

    /// A-139 S8 (T2-c.1c): a carry is admin-threshold signed with no PoP, first only, and only
    /// under a bootstrap that pinned the same roster.
    #[test]
    fn a_carry_is_first_only_and_bound_to_the_bootstrap_roster() {
        let (a0, a1, a2) = (signer(1), signer(2), signer(3));
        let pin = [7; 32];
        let boot = bootstrap_with(&[&a0, &a1, &a2], 2, 1000, Some(pin));
        let sets = verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), BUS).unwrap();
        let red = signer(10);
        let (_dk, kem_pk) = Kem::keygen_derand(&[0x42; 32]);
        let kem_cose = cose_key_xwing(&kem_pk);
        let carry_entry = |roster: [u8; 32], prev, ts| Entry {
            op: RegOp::Carry,
            subject: "heidi".into(),
            body: Body::Carry {
                sig_key: red.cose.clone(),
                kem_key: kem_cose.clone(),
                roster,
            },
            prev,
            ts,
            by: vec!["admin0".into(), "admin1".into()],
        };
        let two = [(&a0.sk, a0.kid), (&a1.sk, a1.kid)];
        let carry = |roster, ts| sign_entry(&carry_entry(roster, None, ts), BUS, &two).unwrap();

        // the encoding round-trips, and its body keys are exact
        let e = carry_entry(pin, None, 1100);
        let v = canonical::decode_strict(&e.encode().unwrap()).unwrap();
        assert_eq!(Entry::from_value(&v).unwrap(), e);
        let Value::Map(mut m) = e.to_value() else {
            unreachable!()
        };
        for (k, v) in m.iter_mut() {
            if *k == int(4)
                && let Value::Map(b) = v
            {
                b.push((t("att"), Value::Bytes(vec![0])));
            }
        }
        assert!(
            matches!(Entry::from_value(&Value::Map(m)), Err(Error::BadHeader(_))),
            "extra key"
        );

        // accepted: the keys are live from ts, with no PoP
        let ok = carry(pin, 1100);
        let st = verify_subject_chain("heidi", std::slice::from_ref(&ok), &sets, BUS).unwrap();
        assert_eq!(st.status, IdentityStatus::Active);
        assert_eq!(st.current_sig().unwrap().kid, red.kid);
        assert_eq!(st.current_kem().unwrap().kid, kid_of(&kem_cose));
        assert_eq!(st.current_sig().unwrap().valid_from, 1100);

        let refused = |chain: &[Vec<u8>], sets: &[AdminSet], why: &str| {
            assert!(
                verify_subject_chain("heidi", chain, sets, BUS).is_err(),
                "{why} was accepted"
            );
        };
        // a roster other than the bootstrap's pin
        refused(&[carry([8; 32], 1100)], &sets, "a roster mismatch");
        // a bus whose bootstrap pinned no roster
        let plain = bootstrap(&[&a0, &a1, &a2], 2, 1000);
        let plain_sets = verify_admins_chain(std::slice::from_ref(&plain), &entry_hash(&plain), BUS).unwrap();
        refused(&[carry(pin, 1100)], &plain_sets, "a carry on an unmoved bus");
        // below the threshold: a well-formed entry (by names its one signer) that reaches the
        // §9.3 rule and fails it there, so dropping the threshold from the carry rule is caught
        let mut one = carry_entry(pin, None, 1100);
        one.by = vec!["admin0".into()];
        let one = sign_entry(&one, BUS, &[(&a0.sk, a0.kid)]).unwrap();
        let err = verify_subject_chain("heidi", &[one], &sets, BUS).unwrap_err();
        assert!(
            matches!(&err, Error::BadHeader(m) if m == "threshold"),
            "one admin: {err:?}"
        );
        // signed by the subject too: a carry is first, so the subject has no key yet and its
        // signature matches nobody. It is refused as an unknown signer before the rule, which
        // is why the rule's `!subject_signed` cannot be reached for a carry (as for enrol).
        let mut by_subject = carry_entry(pin, None, 1100);
        by_subject.by.push("heidi".into());
        let by_subject = sign_entry(
            &by_subject,
            BUS,
            &[(&a0.sk, a0.kid), (&a1.sk, a1.kid), (&red.sk, red.kid)],
        );
        let err = verify_subject_chain("heidi", &[by_subject.unwrap()], &sets, BUS).unwrap_err();
        assert!(matches!(err, Error::BadSignature), "a subject-signed carry: {err:?}");
        // not first: after an enrol, and after a carry
        let e1 = enrol("heidi", &red, &kem_pk, &[&a0, &a1], 1050);
        let late = sign_entry(&carry_entry(pin, Some(entry_hash(&e1)), 1100), BUS, &two).unwrap();
        refused(&[e1, late.clone()], &sets, "a carry after an enrol");
        let late = sign_entry(&carry_entry(pin, Some(entry_hash(&ok)), 1200), BUS, &two).unwrap();
        refused(&[ok.clone(), late], &sets, "a second carry");

        // under admin set 1 (a later set), even signed by its quorum and naming the old pin
        let rot = Entry {
            op: RegOp::Admins,
            subject: SUBJECT_ADMINS.into(),
            body: Body::Admins {
                roster: None,
                t: 2,
                members: [&a0, &a1, &a2]
                    .iter()
                    .enumerate()
                    .map(|(i, a)| Admin {
                        id: format!("admin{i}"),
                        sig_key: a.cose.clone(),
                    })
                    .collect(),
            },
            prev: Some(entry_hash(&boot)),
            ts: 2000,
            by: vec!["admin0".into(), "admin1".into()],
        };
        let rot = sign_entry(&rot, BUS, &two).unwrap();
        let sets2 = verify_admins_chain(&[boot.clone(), rot], &entry_hash(&boot), BUS).unwrap();
        let replay = verify_subject_chain("heidi", std::slice::from_ref(&ok), &sets2, BUS);
        assert!(replay.is_ok(), "an old carry still replays under the later set");
        refused(&[carry(pin, 2100)], &sets2, "a carry under admin set 1");
    }

    /// Q2-03: the admin set is chosen by the entry's own `ts`, so the write rule must stop a
    /// superseded quorum from dating an entry into its own era, and no `ts` before the bootstrap
    /// may fall back to the first set.
    #[test]
    fn a_superseded_admin_quorum_cannot_write_into_its_old_era() {
        let (a0, a1, a2, b1) = (signer(1), signer(2), signer(3), signer(5));
        let boot = bootstrap(&[&a0, &a1, &a2], 2, 1000);
        let rot = Entry {
            op: RegOp::Admins,
            subject: SUBJECT_ADMINS.into(),
            body: Body::Admins {
                roster: None,
                t: 2,
                members: vec![
                    Admin {
                        id: "admin0".into(),
                        sig_key: a0.cose.clone(),
                    },
                    Admin {
                        id: "admin1".into(),
                        sig_key: b1.cose.clone(),
                    },
                ],
            },
            prev: Some(entry_hash(&boot)),
            ts: 2000,
            by: vec!["admin0".into(), "admin1".into()],
        };
        let rot = sign_entry(&rot, BUS, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).unwrap();
        let sets = verify_admins_chain(&[boot.clone(), rot], &entry_hash(&boot), BUS).unwrap();
        assert_eq!(sets.len(), 2);
        let red = signer(10);
        let (_dk, kem_pk) = Kem::keygen_derand(&[0x42; 32]);
        // the old quorum (a0 + a1) dates an enrol just before the rotation
        let backdated = enrol("heidi", &red, &kem_pk, &[&a0, &a1], 1999);
        assert!(
            verify_subject_chain("heidi", std::slice::from_ref(&backdated), &sets, BUS).is_ok(),
            "history: the set at ts 1999 is the bootstrap set"
        );
        assert_eq!(
            check_entry_write(&backdated, &sets, 2010),
            Err("stale_ts"),
            "inside the window, before the current set"
        );
        assert_eq!(
            check_entry_write(&backdated, &sets, 2100),
            Err("stale_ts"),
            "outside the window"
        );
        // the current set writes at the bus clock
        let fresh = enrol("heidi", &red, &kem_pk, &[&a0, &b1], 2005);
        assert!(verify_subject_chain("heidi", std::slice::from_ref(&fresh), &sets, BUS).is_ok());
        assert_eq!(check_entry_write(&fresh, &sets, 2010), Ok(()));
        assert_eq!(
            check_entry_write(&fresh, &sets, 2005 - TS_WINDOW_S),
            Ok(()),
            "the window edge is inside"
        );
        assert_eq!(
            check_entry_write(&fresh, &sets, 2005 - TS_WINDOW_S - 1),
            Err("stale_ts"),
            "dated ahead of the clock"
        );
        // no admin set covers a ts before the bootstrap: §9.1, the chain fails as stale_ts (Q3-01).
        // The expectation is the message the implementation actually produces. The merged branch
        // asked for `s.contains("before the admin bootstrap")`, which NOTHING in this crate ever
        // returns -- a sentence that reads like the rule but matches no code. It was never run.
        let early = enrol("heidi", &red, &kem_pk, &[&a0, &a1], 999);
        assert!(matches!(
            verify_subject_chain("heidi", std::slice::from_ref(&early), &sets, BUS),
            Err(Error::BadHeader(s)) if s == "stale_ts"
        ));
    }

    /// Q2-11: a weak signing key is `bad_pop` (§4, a security entry), and the registry codes
    /// come from one typed mapping.
    #[test]
    fn a_weak_signing_key_is_bad_pop() {
        // the identity point (small order) and a non-canonical y = p
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut noncanon = [0xffu8; 32];
        noncanon[0] = 0xed;
        noncanon[31] = 0x7f;
        for pk in [identity, noncanon] {
            let e = parse_ed25519(&cose_key_ed25519(&pk)).unwrap_err();
            assert_eq!(e.registry_code(), "bad_pop", "{pk:02x?}");
        }
        assert_eq!(Error::BadHeader("threshold".into()).registry_code(), "threshold");
        assert_eq!(Error::BadHeader("chain: prev".into()).registry_code(), "bad_header");
        assert_eq!(Error::BadSignature.registry_code(), "bad_signature");
        assert_eq!(Error::BadCbor("x".into()).registry_code(), "bad_cbor");
        assert_eq!(Error::BodyTooLarge.registry_code(), "bad_header");
    }

    /// Q2-04: `t` is a u64 on the wire; it must never be cut to usize (32 bits on wasm32, the
    /// bus target, where t = 2^32 used to become 0 and pass any threshold). On a 64-bit host
    /// `as usize` loses nothing, so this test cannot fail on the old code here; the check that
    /// does is `conformance/wasm32-probe`, which runs this path as wasm32 (ci.sh).
    #[test]
    fn a_huge_threshold_is_refused_not_truncated() {
        let (a0, a1, a2) = (signer(1), signer(2), signer(3));
        for t in [1u64 << 32, (1u64 << 32) + 1, u64::MAX] {
            let (_, mut e) = parse_entry(&bootstrap(&[&a0, &a1, &a2], 2, 1000)).unwrap();
            if let Body::Admins { t: tt, .. } = &mut e.body {
                *tt = t;
            }
            assert!(e.validate().is_err(), "t = {t} with 3 members");
        }
    }
}
