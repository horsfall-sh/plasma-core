// SPDX-License-Identifier: AGPL-3.0-only

//! Service records (docs/a119-contract.md §4, §6.1): the tool table of a service, the switch,
//! the permission rules and the groups they name. Each is a registry subject of its own with
//! its own chain, written by the admin threshold; the newest entry is the record.
//!
//! The field rules here are the ones one entry can be judged by alone. The rules that need the
//! rest of the registry (the owner is enrolled, a named group is live, the live rule count)
//! are checked by the bus when the entry is written.

use crate::path::{self, Class, Effect, Rule};
use crate::registry::{AdminSet, Body, Entry, RegOp, admins_at, entry_hash, parse_entry};
use crate::{Error, id};
use ciborium::Value;
use plasma_core_crypto::multisig;

pub const SVC_SUBJECT_PREFIX: &str = "svc:";
/// Not `svc:<service>`, so no service name can collide with it; and no identity may be named it.
pub const SWITCH_SUBJECT: &str = "svc-switch";
/// The bus freeze record (A-135 section 3): a switch body under the admin threshold. `on`
/// freezes the bus, `off` thaws it. No record means nobody has ever frozen it.
pub const FREEZE_SUBJECT: &str = "bus-freeze";
pub const RULE_SUBJECT_PREFIX: &str = "rule:";
pub const GROUP_SUBJECT_PREFIX: &str = "group:";
/// `svc:<service>` fits a ledger label whole.
pub const MAX_SERVICE: usize = 20;
pub const MAX_TOOLS: usize = 64;
pub const MAX_SCOPE_ARG: usize = 32;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 30_000;
pub const MAX_ANSWER: u64 = 262_144;
pub const MAX_LIVE_RULES: usize = 256;
/// `group:<name>` fits a ledger label whole.
pub const MAX_GROUP_NAME: usize = 18;
pub const MAX_GROUP_MEMBERS: usize = 64;
/// The scope segment of a tool that takes no scope (§2.4).
pub const NOSCOPE: &str = "noscope";

fn int(v: u64) -> Value {
    Value::Integer(v.into())
}
fn t(s: &str) -> Value {
    Value::Text(s.into())
}
fn opt_t(s: &Option<String>) -> Value {
    s.as_deref().map_or(Value::Null, t)
}

/// The members of a map with integer keys `1..=n`, each exactly once and nothing else.
fn int_map<'a>(v: &'a Value, n: u64, what: &'static str) -> Result<Vec<&'a Value>, Error> {
    let Value::Map(m) = v else {
        return Err(Error::header(what));
    };
    if m.len() as u64 != n {
        return Err(Error::header(what));
    }
    (1..=n)
        .map(|k| {
            m.iter()
                .find(|(kk, _)| *kk == int(k))
                .map(|(_, v)| v)
                .ok_or_else(|| Error::header(what))
        })
        .collect()
}
fn as_text(v: &Value, what: &'static str) -> Result<String, Error> {
    match v {
        Value::Text(s) => Ok(s.clone()),
        _ => Err(Error::header(what)),
    }
}
fn as_opt_text(v: &Value, what: &'static str) -> Result<Option<String>, Error> {
    match v {
        Value::Null => Ok(None),
        Value::Text(s) => Ok(Some(s.clone())),
        _ => Err(Error::header(what)),
    }
}
fn as_uint(v: &Value, what: &'static str) -> Result<u64, Error> {
    match v {
        Value::Integer(i) => u64::try_from(i128::from(*i)).map_err(|_| Error::header(what)),
        _ => Err(Error::header(what)),
    }
}
fn as_texts(v: &Value, what: &'static str) -> Result<Vec<String>, Error> {
    match v {
        Value::Array(a) => a.iter().map(|x| as_text(x, what)).collect(),
        _ => Err(Error::header(what)),
    }
}

/// `[a-z0-9_]{1,32}`: the body member that holds a tool's scope.
pub fn valid_scope_arg(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SCOPE_ARG
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// A service name as a record names it: a path segment of at most 20 bytes.
pub fn valid_service(s: &str) -> bool {
    s.len() <= MAX_SERVICE && path::valid_segment(s)
}

/// A group name as a record names it.
pub fn valid_group(s: &str) -> bool {
    s.len() <= MAX_GROUP_NAME && id::valid_id(s)
}

/// One tool of a table: its class, and the body member that must repeat the path's scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    pub class: Class,
    pub scope_arg: Option<String>,
}

/// The tool table of a service (§4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvcTable {
    pub owner: String,
    pub tools: Vec<(String, Tool)>,
    pub timeout_ms: u64,
    pub max_answer: u64,
    pub audit_tool: Option<String>,
}

impl SvcTable {
    pub fn tool(&self, name: &str) -> Option<&Tool> {
        self.tools.iter().find(|(n, _)| n == name).map(|(_, t)| t)
    }

    /// A table with no tools switches its service off.
    pub fn is_off(&self) -> bool {
        self.tools.is_empty()
    }

    /// The field that breaks the table, if any.
    pub fn invalid_field(&self) -> Option<&'static str> {
        if !id::valid_id(&self.owner) {
            return Some("owner");
        }
        if self.tools.len() > MAX_TOOLS {
            return Some("tools");
        }
        let mut names: Vec<&str> = self.tools.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) || names.iter().any(|n| !path::valid_segment(n)) {
            return Some("tools");
        }
        if self
            .tools
            .iter()
            .any(|(_, t)| t.scope_arg.as_deref().is_some_and(|a| !valid_scope_arg(a)))
        {
            return Some("tools");
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Some("timeout_ms");
        }
        if !(1..=MAX_ANSWER).contains(&self.max_answer) {
            return Some("max_answer");
        }
        match &self.audit_tool {
            Some(a) if self.tool(a).is_none_or(|t| t.class != Class::Read) => Some("audit_tool"),
            None if self.tools.iter().any(|(_, t)| t.class != Class::Read) => Some("audit_tool"),
            _ => None,
        }
    }

    pub(crate) fn to_value(&self) -> Value {
        let tools = self
            .tools
            .iter()
            .map(|(n, tool)| (t(n), Value::Array(vec![t(tool.class.as_str()), opt_t(&tool.scope_arg)])))
            .collect();
        Value::Map(vec![
            (int(1), t(&self.owner)),
            (int(2), Value::Map(tools)),
            (int(3), int(self.timeout_ms)),
            (int(4), int(self.max_answer)),
            (int(5), opt_t(&self.audit_tool)),
        ])
    }

    pub(crate) fn from_value(v: &Value) -> Result<SvcTable, Error> {
        let f = int_map(v, 5, "svc: keys")?;
        let Value::Map(tm) = f[1] else {
            return Err(Error::header("svc.tools"));
        };
        let mut tools = Vec::with_capacity(tm.len());
        for (k, v) in tm {
            let name = as_text(k, "svc.tools")?;
            let Value::Array(a) = v else {
                return Err(Error::header("svc.tools"));
            };
            let [class, scope_arg] = a.as_slice() else {
                return Err(Error::header("svc.tools"));
            };
            let class = Class::parse(&as_text(class, "svc.tools")?).ok_or_else(|| Error::header("svc.tools"))?;
            tools.push((
                name,
                Tool {
                    class,
                    scope_arg: as_opt_text(scope_arg, "svc.tools")?,
                },
            ));
        }
        Ok(SvcTable {
            owner: as_text(f[0], "svc.owner")?,
            tools,
            timeout_ms: as_uint(f[2], "svc.timeout_ms")?,
            max_answer: as_uint(f[3], "svc.max_answer")?,
            audit_tool: as_opt_text(f[4], "svc.audit_tool")?,
        })
    }
}

/// The body of a `rule` entry: a [`Rule`] without its id, which is the subject's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleBody {
    pub effect: Effect,
    pub who: Vec<String>,
    pub path: String,
    pub classes: Vec<Class>,
}

impl RuleBody {
    pub fn rule(&self, id: &str) -> Rule {
        Rule {
            id: id.into(),
            effect: self.effect,
            who: self.who.clone(),
            path: self.path.clone(),
            classes: self.classes.clone(),
        }
    }

    /// An entry with no classes retires the rule.
    pub fn retired(&self) -> bool {
        self.classes.is_empty()
    }

    /// The groups the rule names.
    pub fn groups(&self) -> impl Iterator<Item = &str> {
        self.who.iter().filter_map(|w| w.strip_prefix(GROUP_SUBJECT_PREFIX))
    }

    pub(crate) fn to_value(&self) -> Value {
        Value::Map(vec![
            (int(1), t(self.effect.as_str())),
            (int(2), Value::Array(self.who.iter().map(|w| t(w)).collect())),
            (int(3), t(&self.path)),
            (
                int(4),
                Value::Array(self.classes.iter().map(|c| t(c.as_str())).collect()),
            ),
        ])
    }

    pub(crate) fn from_value(v: &Value) -> Result<RuleBody, Error> {
        let f = int_map(v, 4, "rule: keys")?;
        Ok(RuleBody {
            effect: Effect::parse(&as_text(f[0], "rule.effect")?).ok_or_else(|| Error::header("rule.effect"))?,
            who: as_texts(f[1], "rule.who")?,
            path: as_text(f[2], "rule.path")?,
            classes: as_texts(f[3], "rule.classes")?
                .iter()
                .map(|c| Class::parse(c).ok_or_else(|| Error::header("rule.classes")))
                .collect::<Result<_, _>>()?,
        })
    }
}

/// How a group's topics hand out a publish (§9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupMode {
    Broadcast,
    Queue,
}

impl GroupMode {
    pub fn as_str(self) -> &'static str {
        match self {
            GroupMode::Broadcast => "broadcast",
            GroupMode::Queue => "queue",
        }
    }
    pub fn parse(s: &str) -> Option<GroupMode> {
        [GroupMode::Broadcast, GroupMode::Queue]
            .into_iter()
            .find(|m| m.as_str() == s)
    }
}

/// The body of a `group` entry (§9.5). No members retires the group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupBody {
    pub members: Vec<String>,
    pub mode: GroupMode,
}

impl GroupBody {
    pub fn retired(&self) -> bool {
        self.members.is_empty()
    }

    pub fn invalid_field(&self) -> Option<&'static str> {
        let mut m: Vec<&str> = self.members.iter().map(String::as_str).collect();
        m.sort_unstable();
        (m.len() > MAX_GROUP_MEMBERS || m.windows(2).any(|w| w[0] == w[1]) || m.iter().any(|i| !id::valid_id(i)))
            .then_some("members")
    }

    pub(crate) fn to_value(&self) -> Value {
        Value::Map(vec![
            (t("members"), Value::Array(self.members.iter().map(|m| t(m)).collect())),
            (t("mode"), t(self.mode.as_str())),
        ])
    }

    pub(crate) fn from_value(v: &Value) -> Result<GroupBody, Error> {
        let Value::Map(m) = v else {
            return Err(Error::header("group: keys"));
        };
        let get = |k: &str| m.iter().find(|(kk, _)| *kk == t(k)).map(|(_, v)| v);
        let (2, Some(members), Some(mode)) = (m.len(), get("members"), get("mode")) else {
            return Err(Error::header("group: keys"));
        };
        Ok(GroupBody {
            members: as_texts(members, "group.members")?,
            mode: GroupMode::parse(&as_text(mode, "group.mode")?).ok_or_else(|| Error::header("group.mode"))?,
        })
    }
}

/// The subject of an `inbox_acl` record is `inbox:<id>` (A-107 §10.2).
pub const INBOX_SUBJECT_PREFIX: &str = "inbox:";
/// An inbox list names at most this many senders.
pub const MAX_INBOX_SENDERS: usize = 64;

/// The body of an `inbox_acl` entry: who may send to the inbox. A sender is an identity id
/// or `group:<name>`. The admins and the orchestrator are valid whatever the list says, and
/// that is the bus's rule, not this record's. An empty list is a list: nobody else may send.
/// There is no way to retire a list; a later entry replaces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxAclBody {
    pub senders: Vec<String>,
}

impl InboxAclBody {
    pub fn invalid_field(&self) -> Option<&'static str> {
        let mut m: Vec<&str> = self.senders.iter().map(String::as_str).collect();
        m.sort_unstable();
        let name_ok = |s: &str| match s.strip_prefix(GROUP_SUBJECT_PREFIX) {
            Some(g) => valid_group(g),
            None => id::valid_id(s),
        };
        (m.len() > MAX_INBOX_SENDERS || m.windows(2).any(|w| w[0] == w[1]) || m.iter().any(|s| !name_ok(s)))
            .then_some("senders")
    }

    /// The identities the list names one by one.
    pub fn identities(&self) -> impl Iterator<Item = &str> {
        self.senders
            .iter()
            .map(String::as_str)
            .filter(|s| !s.starts_with(GROUP_SUBJECT_PREFIX))
    }

    /// The groups the list names.
    pub fn groups(&self) -> impl Iterator<Item = &str> {
        self.senders.iter().filter_map(|s| s.strip_prefix(GROUP_SUBJECT_PREFIX))
    }

    pub(crate) fn to_value(&self) -> Value {
        Value::Map(vec![(
            t("senders"),
            Value::Array(self.senders.iter().map(|m| t(m)).collect()),
        )])
    }

    pub(crate) fn from_value(v: &Value) -> Result<InboxAclBody, Error> {
        match v {
            Value::Map(m) => match m.as_slice() {
                [(k, senders)] if *k == t("senders") => Ok(InboxAclBody {
                    senders: as_texts(senders, "inbox_acl.senders")?,
                }),
                _ => Err(Error::header("inbox_acl: keys")),
            },
            _ => Err(Error::header("inbox_acl: keys")),
        }
    }
}

/// `{1: on}`: the body of the switch record.
pub(crate) fn switch_to_value(on: bool) -> Value {
    Value::Map(vec![(int(1), Value::Bool(on))])
}

/// A `svc` body is the switch when it is exactly `{1: bool}`, else a table.
pub(crate) fn switch_from_value(v: &Value) -> Option<bool> {
    match v {
        Value::Map(m) => match m.as_slice() {
            [(k, Value::Bool(on))] if *k == int(1) => Some(*on),
            _ => None,
        },
        _ => None,
    }
}

/// What kind of record a subject holds, if it is a record subject at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind<'a> {
    Table(&'a str),
    Switch,
    /// [`FREEZE_SUBJECT`]: the bus freeze, a switch body.
    Freeze,
    Rule(&'a str),
    Group(&'a str),
    /// `space:<name>` (docs/spaces-spec.md §2 rule 8).
    Space(&'a str),
    /// `inbox:<id>`: the inbox's valid senders (A-107 §10.2).
    Inbox(&'a str),
}

impl<'a> Kind<'a> {
    /// An identity id never holds `:`, so the prefixes cannot name an identity; the switch
    /// subject is reserved by [`Entry::validate`].
    pub fn of(subject: &'a str) -> Option<Kind<'a>> {
        if subject == SWITCH_SUBJECT {
            return Some(Kind::Switch);
        }
        if subject == FREEZE_SUBJECT {
            return Some(Kind::Freeze);
        }
        if let Some(s) = subject.strip_prefix(SVC_SUBJECT_PREFIX) {
            return valid_service(s).then_some(Kind::Table(s));
        }
        if let Some(r) = subject.strip_prefix(RULE_SUBJECT_PREFIX) {
            return path::valid_rule_id(r).then_some(Kind::Rule(r));
        }
        if let Some(g) = subject.strip_prefix(GROUP_SUBJECT_PREFIX) {
            return valid_group(g).then_some(Kind::Group(g));
        }
        if let Some(n) = subject.strip_prefix(crate::space_record::SPACE_SUBJECT_PREFIX) {
            return crate::space_record::valid_name(n).then_some(Kind::Space(n));
        }
        if let Some(i) = subject.strip_prefix(INBOX_SUBJECT_PREFIX) {
            return id::valid_id(i).then_some(Kind::Inbox(i));
        }
        None
    }

    pub fn op(self) -> RegOp {
        match self {
            Kind::Table(_) | Kind::Switch | Kind::Freeze => RegOp::Svc,
            Kind::Rule(_) => RegOp::Rule,
            Kind::Group(_) => RegOp::Group,
            Kind::Space(_) => RegOp::Space,
            Kind::Inbox(_) => RegOp::InboxAcl,
        }
    }
}

/// The record a chain ends in.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordState {
    pub subject: String,
    /// The newest entry: `Body::Svc`, `Body::Switch`, `Body::Rule` or `Body::Group`.
    pub current: Entry,
    pub last_hash: [u8; 32],
    /// The hash of the chain's first entry: a space's id (docs/spaces-spec.md §2 rule 8).
    pub first_hash: [u8; 32],
    pub last_ts: i64,
}

/// Verify a record's own chain against the admin sets. Every entry must be of the subject's
/// kind, link to the one before it, be no older than it, and carry signatures of admins only
/// (the set current at the entry's `ts`), at least the threshold of them, each once.
pub fn verify_record_chain(
    subject: &str,
    entries: &[Vec<u8>],
    admins: &[AdminSet],
    bus_id: &str,
) -> Result<RecordState, Error> {
    let kind = Kind::of(subject).ok_or_else(|| Error::header("record chain: subject"))?;
    let aad = plasma_core_crypto::domain(bus_id, "reg");
    let mut state: Option<RecordState> = None;
    for bytes in entries {
        // parse_entry has run Entry::validate: the body agrees with the subject and its rules.
        let (s, e) = parse_entry(bytes)?;
        if e.subject != subject || e.op != kind.op() {
            return Err(Error::header("record chain: subject"));
        }
        match &state {
            Some(prev) => {
                if e.prev != Some(prev.last_hash) {
                    return Err(Error::header("record chain: prev"));
                }
                if e.ts < prev.last_ts {
                    return Err(Error::header("record chain: ts order"));
                }
            }
            None if e.prev.is_some() => return Err(Error::header("record chain: the first entry has a prev")),
            None => {}
        }
        let set = admins_at(admins, e.ts)?;
        let mut seen: Vec<[u8; 16]> = Vec::new();
        for (i, sig) in s.sigs.iter().enumerate() {
            if seen.contains(&sig.kid) {
                return Err(Error::header("entry: duplicate signer"));
            }
            seen.push(sig.kid);
            // Anyone but an admin signing is an outsider signature.
            let (id, _, pk) = set.member_by_kid(&sig.kid).ok_or(Error::BadSignature)?;
            multisig::verify_one(&s, i, pk, &aad)?;
            if e.by.get(i) != Some(id) {
                return Err(Error::header("entry: by order"));
            }
        }
        if seen.len() < set.t as usize || e.by.len() != seen.len() {
            return Err(Error::header("threshold"));
        }
        let h = entry_hash(bytes);
        state = Some(RecordState {
            subject: subject.to_string(),
            first_hash: state.as_ref().map_or(h, |p| p.first_hash),
            last_hash: h,
            last_ts: e.ts,
            current: e,
        });
    }
    state.ok_or_else(|| Error::header("record chain: empty"))
}

/// The field rules of one record entry, called by [`Entry::validate`].
pub(crate) fn validate_entry(e: &Entry) -> Result<(), Error> {
    let kind = Kind::of(&e.subject).ok_or_else(|| Error::header("entry: subject"))?;
    let bad = |what: &str, f: &str| Err(Error::header(&format!("{what}.{f}")));
    match (kind, &e.body) {
        (Kind::Table(_), Body::Svc(table)) => table.invalid_field().map_or(Ok(()), |f| bad("svc", f)),
        (Kind::Switch | Kind::Freeze, Body::Switch { .. }) => Ok(()),
        (Kind::Rule(id), Body::Rule(rb)) => rb.rule(id).invalid_field().map_or(Ok(()), |f| bad("rule", f)),
        (Kind::Group(_), Body::Group(g)) => g.invalid_field().map_or(Ok(()), |f| bad("group", f)),
        (Kind::Space(n), Body::Space(r)) => r.invalid_field(n).map_or(Ok(()), |f| bad("space", f)),
        (Kind::Inbox(_), Body::InboxAcl(a)) => a.invalid_field().map_or(Ok(()), |f| bad("inbox_acl", f)),
        _ => Err(Error::header("entry: body does not match subject")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{Admin, SUBJECT_ADMINS, cose_key_ed25519, kid_of, sign_entry, verify_admins_chain};
    use ed25519_dalek::SigningKey;

    const BUS: &str = "bus";

    fn key(seed: u8) -> (SigningKey, [u8; 16], Vec<u8>) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let cose = cose_key_ed25519(&sk.verifying_key().to_bytes());
        (sk, kid_of(&cose), cose)
    }

    /// Three admins, threshold two: seeds 1, 2, 3 are `admin0`, `admin1`, `admin2`.
    fn admin_sets() -> Vec<AdminSet> {
        let e = Entry {
            op: RegOp::Admins,
            subject: SUBJECT_ADMINS.into(),
            body: Body::Admins {
                roster: None,
                t: 2,
                members: (0..3)
                    .map(|i| Admin {
                        id: format!("admin{i}"),
                        sig_key: key(i + 1).2,
                    })
                    .collect(),
            },
            prev: None,
            ts: 1000,
            by: (0..3).map(|i| format!("admin{i}")).collect(),
        };
        let keys: Vec<_> = (1..=3).map(key).collect();
        let signers: Vec<(&SigningKey, [u8; 16])> = keys.iter().map(|k| (&k.0, k.1)).collect();
        let boot = sign_entry(&e, BUS, &signers).unwrap();
        verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), BUS).unwrap()
    }

    /// An entry signed by the admins with these seeds.
    fn signed(subject: &str, body: Body, prev: Option<[u8; 32]>, ts: i64, seeds: &[u8]) -> Result<Vec<u8>, Error> {
        let e = Entry {
            op: body.op(),
            subject: subject.into(),
            body,
            prev,
            ts,
            by: seeds.iter().map(|s| format!("admin{}", s - 1)).collect(),
        };
        let keys: Vec<_> = seeds.iter().map(|s| key(*s)).collect();
        let signers: Vec<(&SigningKey, [u8; 16])> = keys.iter().map(|k| (&k.0, k.1)).collect();
        sign_entry(&e, BUS, &signers)
    }

    fn tool(class: Class, scope_arg: Option<&str>) -> Tool {
        Tool {
            class,
            scope_arg: scope_arg.map(str::to_string),
        }
    }

    fn table() -> SvcTable {
        SvcTable {
            owner: "memory-adaptor".into(),
            tools: vec![
                ("memory_recall".into(), tool(Class::Read, Some("scope"))),
                ("memory_remember".into(), tool(Class::Write, Some("scope"))),
                ("memory_by_ledger".into(), tool(Class::Read, Some("scope"))),
                ("mcp-tools".into(), tool(Class::Read, None)),
            ],
            timeout_ms: 30_000,
            max_answer: 262_144,
            audit_tool: Some("memory_by_ledger".into()),
        }
    }

    fn rule() -> RuleBody {
        RuleBody {
            effect: Effect::Allow,
            who: vec!["group:agents".into()],
            path: "/s/svc/memory/**".into(),
            classes: vec![Class::Read, Class::Write],
        }
    }

    #[test]
    fn every_record_body_round_trips() {
        let group = GroupBody {
            members: vec!["alice".into(), "bob".into()],
            mode: GroupMode::Broadcast,
        };
        for (subject, body) in [
            ("svc:memory", Body::Svc(table())),
            ("svc-switch", Body::Switch { on: true }),
            ("svc-switch", Body::Switch { on: false }),
            ("rule:agents-memory", Body::Rule(rule())),
            ("group:agents", Body::Group(group)),
            (
                "inbox:bob",
                Body::InboxAcl(InboxAclBody {
                    senders: vec!["alice".into(), "group:agents".into()],
                }),
            ),
            ("inbox:bob", Body::InboxAcl(InboxAclBody { senders: vec![] })),
        ] {
            let bytes = signed(subject, body.clone(), None, 2000, &[1, 2]).unwrap();
            let (_, e) = parse_entry(&bytes).unwrap();
            // The table's tools come back in canonical key order; compare as sets.
            match (&e.body, &body) {
                (Body::Svc(a), Body::Svc(b)) => {
                    let sort = |t: &SvcTable| {
                        let mut v = t.tools.clone();
                        v.sort_by(|x, y| x.0.cmp(&y.0));
                        v
                    };
                    assert_eq!(sort(a), sort(b));
                    assert_eq!(
                        (&a.owner, a.timeout_ms, a.max_answer),
                        (&b.owner, b.timeout_ms, b.max_answer)
                    );
                    assert_eq!(a.audit_tool, b.audit_tool);
                }
                (a, b) => assert_eq!(a, b, "{subject}"),
            }
            let st = verify_record_chain(subject, &[bytes], &admin_sets(), BUS).unwrap();
            assert_eq!(st.current.subject, subject);
        }
    }

    #[test]
    fn a_bad_table_never_becomes_the_table() {
        let bad = |f: &dyn Fn(&mut SvcTable), field: &str| {
            let mut t = table();
            f(&mut t);
            assert_eq!(t.invalid_field(), Some(field), "{field}");
            let err = signed("svc:memory", Body::Svc(t), None, 2000, &[1, 2]).unwrap_err();
            assert_eq!(err, Error::header(&format!("svc.{field}")));
        };
        bad(&|t| t.owner = "Not An Id".into(), "owner");
        bad(
            &|t| t.tools.push(("memory_recall".into(), tool(Class::Read, None))),
            "tools",
        );
        bad(&|t| t.tools.push(("*".into(), tool(Class::Read, None))), "tools");
        bad(
            &|t| t.tools.push(("x".into(), tool(Class::Read, Some("Scope")))),
            "tools",
        );
        bad(&|t| t.tools.push(("x".into(), tool(Class::Read, Some("")))), "tools");
        bad(
            &|t| t.tools = (0..65).map(|i| (format!("t{i}"), tool(Class::Read, None))).collect(),
            "tools",
        );
        bad(&|t| t.timeout_ms = 99, "timeout_ms");
        bad(&|t| t.timeout_ms = 30_001, "timeout_ms");
        bad(&|t| t.max_answer = 0, "max_answer");
        bad(&|t| t.max_answer = 262_145, "max_answer");
        // The audit tool is a read tool of this table, and is there whenever a tool is not read.
        bad(&|t| t.audit_tool = None, "audit_tool");
        bad(&|t| t.audit_tool = Some("memory_remember".into()), "audit_tool");
        bad(&|t| t.audit_tool = Some("absent".into()), "audit_tool");

        // An empty table is valid: it switches the service off.
        let off = SvcTable {
            tools: vec![],
            audit_tool: None,
            ..table()
        };
        assert!(off.is_off() && off.invalid_field().is_none());
        // A table of read tools needs no audit tool.
        let reads = SvcTable {
            tools: vec![("mcp-tools".into(), tool(Class::Read, None))],
            audit_tool: None,
            ..table()
        };
        assert_eq!(reads.invalid_field(), None);
    }

    #[test]
    fn a_record_subject_and_its_body_must_agree() {
        let sign = |subject: &str, body: Body| signed(subject, body, None, 2000, &[1, 2]);
        // A table under the switch subject, the switch under a service, and each under a rule.
        assert!(sign("svc-switch", Body::Svc(table())).is_err());
        assert!(sign("svc:memory", Body::Switch { on: true }).is_err());
        assert!(sign("rule:r1", Body::Svc(table())).is_err());
        assert!(sign("svc:memory", Body::Rule(rule())).is_err());
        assert!(sign("group:agents", Body::Rule(rule())).is_err());
        // Subject grammar: a service over 20 bytes, a wildcard service, a rule id over 19.
        assert!(sign(&format!("svc:{}", "a".repeat(21)), Body::Svc(table())).is_err());
        assert!(sign("svc:*", Body::Svc(table())).is_err());
        assert!(sign(&format!("rule:{}", "a".repeat(20)), Body::Rule(rule())).is_err());
        assert!(sign(&format!("rule:{}", "a".repeat(19)), Body::Rule(rule())).is_ok());
        assert!(sign("memory", Body::Svc(table())).is_err());
        // A rule the decision code would refuse is refused here, with its field.
        let wide = RuleBody {
            who: vec!["*".into()],
            ..rule()
        };
        assert_eq!(
            sign("rule:r1", Body::Rule(wide)).unwrap_err(),
            Error::header("rule.who")
        );
        let spans = RuleBody {
            path: "/s/**".into(),
            ..rule()
        };
        assert_eq!(
            sign("rule:r1", Body::Rule(spans.clone())).unwrap_err(),
            Error::header("rule.path")
        );
        // A deny may be that wide.
        let deny = RuleBody {
            effect: Effect::Deny,
            ..spans
        };
        assert!(sign("rule:r1", Body::Rule(deny)).is_ok());
        // Retiring: no classes.
        let retired = RuleBody {
            classes: vec![],
            ..rule()
        };
        assert!(retired.retired() && sign("rule:r1", Body::Rule(retired)).is_ok());
        // A group: member ids, no repeats.
        let group = |members: &[&str]| {
            Body::Group(GroupBody {
                members: members.iter().map(|m| m.to_string()).collect(),
                mode: GroupMode::Queue,
            })
        };
        assert!(sign("group:agents", group(&["alice", "alice"])).is_err());
        assert!(sign("group:agents", group(&["Alice"])).is_err());
        assert!(sign("group:agents", group(&[])).is_ok());
        assert!(sign(&format!("group:{}", "g".repeat(19)), group(&["alice"])).is_err());
    }

    #[test]
    fn no_identity_may_be_named_the_switch() {
        let e = Entry {
            op: RegOp::Suspend,
            subject: SWITCH_SUBJECT.into(),
            body: Body::Suspend { reason: "x".into() },
            prev: None,
            ts: 1,
            by: vec!["admin0".into()],
        };
        assert_eq!(e.validate().unwrap_err(), Error::header("entry: subject"));
    }

    /// A-135 M5: the freeze record is a switch under its own subject, and the subject can
    /// never be an identity.
    #[test]
    fn the_freeze_subject_holds_a_switch_and_no_identity() {
        assert_eq!(Kind::of(FREEZE_SUBJECT), Some(Kind::Freeze));
        let sign = |body: Body| signed(FREEZE_SUBJECT, body, None, 2000, &[1, 2]);
        assert!(sign(Body::Switch { on: true }).is_ok());
        assert!(sign(Body::Switch { on: false }).is_ok());
        assert!(sign(Body::InboxAcl(InboxAclBody { senders: vec![] })).is_err());
        let e = Entry {
            op: RegOp::Suspend,
            subject: FREEZE_SUBJECT.into(),
            body: Body::Suspend { reason: "x".into() },
            prev: None,
            ts: 1,
            by: vec!["admin0".into()],
        };
        assert_eq!(e.validate().unwrap_err(), Error::header("entry: subject"));
    }

    /// identity §5.6 A7 and §5.7 A8: the reserved names `shared` and `audit-reader`.
    #[test]
    fn reserved_names_are_refused_where_they_could_grant() {
        use crate::registry::{AUDIT_READER, RESERVED_SHARED};
        let sign = |subject: &str, body: Body| signed(subject, body, None, 2000, &[1, 2]);
        let entry = |op: RegOp, subject: &str, body: Body, by: &str| Entry {
            op,
            subject: subject.into(),
            body,
            prev: None,
            ts: 1,
            by: vec![by.into()],
        };
        let suspend = || Body::Suspend { reason: "x".into() };
        // `shared` is no identity: every identity op on it is refused, and it signs nothing.
        for op in [RegOp::Suspend, RegOp::Revoke, RegOp::Reactivate] {
            let body = match op {
                RegOp::Revoke => Body::Revoke { reason: "x".into() },
                RegOp::Reactivate => Body::Reactivate { reason: "x".into() },
                _ => suspend(),
            };
            let e = entry(op, RESERVED_SHARED, body, "admin0");
            assert_eq!(
                e.validate().unwrap_err(),
                Error::header("entry: subject reserved"),
                "{op:?}"
            );
        }
        let e = entry(RegOp::Suspend, "alice", suspend(), RESERVED_SHARED);
        assert_eq!(e.validate().unwrap_err(), Error::header("entry: by reserved"));
        // `audit-reader` keeps its identity ops (the operator suspends or revokes it) ...
        assert!(
            entry(RegOp::Suspend, AUDIT_READER, suspend(), "admin0")
                .validate()
                .is_ok()
        );
        // ... but no group lists it, in any position, in either mode ...
        for (members, mode) in [
            (vec![AUDIT_READER], GroupMode::Broadcast),
            (vec!["alice", AUDIT_READER], GroupMode::Queue),
        ] {
            let g = Body::Group(GroupBody {
                members: members.iter().map(|m| m.to_string()).collect(),
                mode,
            });
            assert_eq!(
                entry(RegOp::Group, "group:agents", g, "admin0").validate().unwrap_err(),
                Error::header("group: members reserved")
            );
            assert!(
                sign(
                    "group:agents",
                    Body::Group(GroupBody {
                        members: members.iter().map(|m| m.to_string()).collect(),
                        mode
                    })
                )
                .is_err()
            );
        }
        // ... and no rule names it into a grant or a deny.
        for effect in [Effect::Allow, Effect::Deny] {
            let r = RuleBody {
                effect,
                who: vec!["group:agents".into(), AUDIT_READER.into()],
                ..rule()
            };
            assert_eq!(
                entry(RegOp::Rule, "rule:r1", Body::Rule(r.clone()), "admin0")
                    .validate()
                    .unwrap_err(),
                Error::header("rule: who reserved")
            );
            assert!(sign("rule:r1", Body::Rule(r)).is_err());
        }
        // A near name is an ordinary id.
        let g = Body::Group(GroupBody {
            members: vec!["audit-readers".into()],
            mode: GroupMode::Queue,
        });
        assert!(entry(RegOp::Group, "group:agents", g, "admin0").validate().is_ok());
    }

    /// A-107 §10.2: an inbox list names identities and groups, each once, at most 64; its
    /// subject is `inbox:<id>` and nothing else carries it.
    #[test]
    fn an_inbox_list_is_held_to_its_field_rules() {
        let list = |names: Vec<String>| Body::InboxAcl(InboxAclBody { senders: names });
        let one = |n: &str| list(vec![n.to_string()]);
        assert_eq!(RegOp::parse("inbox_acl"), Some(RegOp::InboxAcl));
        assert_eq!(Kind::of("inbox:bob"), Some(Kind::Inbox("bob")));
        assert_eq!(Kind::of("inbox:Not An Id"), None);
        for (bad, why) in [
            (list(vec!["alice".into(), "alice".into()]), "twice"),
            (one("Not An Id"), "not an id"),
            (one("group:"), "empty group"),
            (one("*"), "no wildcard"),
            (one("topic:x"), "not a group prefix"),
            (list((0..65).map(|i| format!("a{i}")).collect()), "65 senders"),
        ] {
            assert_eq!(
                signed("inbox:bob", bad, None, 2000, &[1, 2]).unwrap_err(),
                Error::header("inbox_acl.senders"),
                "{why}"
            );
        }
        assert!(
            signed(
                "inbox:bob",
                list((0..64).map(|i| format!("a{i}")).collect()),
                None,
                2000,
                &[1, 2]
            )
            .is_ok()
        );
        // the body under another subject, and another body under this one
        assert!(signed("group:bob", one("alice"), None, 2000, &[1, 2]).is_err());
        assert!(signed("bob", one("alice"), None, 2000, &[1, 2]).is_err());
        assert!(signed("inbox:bob", Body::Switch { on: true }, None, 2000, &[1, 2]).is_err());
        // one signature is under the threshold, as for every record
        let under = signed("inbox:bob", one("alice"), None, 2000, &[3]).unwrap();
        assert_eq!(
            verify_record_chain("inbox:bob", &[under], &admin_sets(), BUS).unwrap_err(),
            Error::header("threshold")
        );
    }

    #[test]
    fn a_record_chain_takes_the_admin_threshold_and_nothing_else() {
        let sets = admin_sets();
        let first = signed("rule:r1", Body::Rule(rule()), None, 2000, &[1, 2]).unwrap();
        let h1 = entry_hash(&first);
        let st = verify_record_chain("rule:r1", std::slice::from_ref(&first), &sets, BUS).unwrap();
        assert_eq!((st.last_hash, st.last_ts), (h1, 2000));

        // Under the threshold.
        let one = signed("rule:r1", Body::Rule(rule()), None, 2000, &[3]).unwrap();
        assert_eq!(
            verify_record_chain("rule:r1", &[one], &sets, BUS).unwrap_err(),
            Error::header("threshold")
        );
        // A signer who is not an admin, even beside a full threshold.
        let outsider = {
            let e = Entry {
                op: RegOp::Rule,
                subject: "rule:r1".into(),
                body: Body::Rule(rule()),
                prev: None,
                ts: 2000,
                by: vec!["admin0".into(), "admin1".into(), "mallory".into()],
            };
            let keys = [key(1), key(2), key(9)];
            let signers: Vec<(&SigningKey, [u8; 16])> = keys.iter().map(|k| (&k.0, k.1)).collect();
            sign_entry(&e, BUS, &signers).unwrap()
        };
        assert_eq!(
            verify_record_chain("rule:r1", &[outsider], &sets, BUS).unwrap_err(),
            Error::BadSignature
        );
        // Signed for another bus.
        assert!(verify_record_chain("rule:r1", std::slice::from_ref(&first), &sets, "other-bus").is_err());
        // Under another subject.
        assert!(verify_record_chain("rule:r2", std::slice::from_ref(&first), &sets, BUS).is_err());

        // The second entry links to the first and is the record; a retired rule is still a chain.
        let retired = RuleBody {
            classes: vec![],
            ..rule()
        };
        let second = signed("rule:r1", Body::Rule(retired.clone()), Some(h1), 2001, &[2, 3]).unwrap();
        let st = verify_record_chain("rule:r1", &[first.clone(), second.clone()], &sets, BUS).unwrap();
        assert_eq!(st.current.body, Body::Rule(retired.clone()));
        // Wrong link, a link on the first entry, time going backwards, an empty chain.
        let unlinked = signed("rule:r1", Body::Rule(retired.clone()), None, 2001, &[1, 2]).unwrap();
        assert!(verify_record_chain("rule:r1", &[first.clone(), unlinked], &sets, BUS).is_err());
        assert!(verify_record_chain("rule:r1", std::slice::from_ref(&second), &sets, BUS).is_err());
        let early = signed("rule:r1", Body::Rule(retired), Some(h1), 1999, &[1, 2]).unwrap();
        assert!(verify_record_chain("rule:r1", &[first.clone(), early], &sets, BUS).is_err());
        assert!(verify_record_chain("rule:r1", &[], &sets, BUS).is_err());
        // One bit of the body changed after signing.
        let mut bent = first.clone();
        let at = bent.windows(6).position(|w| w == b"memory").unwrap();
        bent[at] ^= 1;
        assert!(verify_record_chain("rule:r1", &[bent], &sets, BUS).is_err());
    }
}
