// SPDX-License-Identifier: AGPL-3.0-only

//! The record of a space the admin threshold makes (A-120, `docs/spaces-spec.md` §2 rule 8,
//! §5.9, §6 R4.2): registry op `space`, subject `space:<name>`, body = the creation record.
//! The newest valid entry of the subject's chain is the record, and it is the one source of
//! the space's rights. The space's id is the hash of the FIRST entry of the chain, so a change
//! of rights (R4.3, a new entry) keeps the space and its log.
//!
//! The field rules here are the ones the record can be judged by alone (§2 rule 1, §6 R4.1).
//! The rules that need the rest of the registry (a named role is live, a named identity is
//! held, the auditor is this bus's pinned ledger kid, the auditor is no party) are checked by
//! the bus when the entry is written.
//!
//! Stage 1 scope, stated: the class `topic` and `queue` parse; the bus serves `topic` only.
//! A sealed record is refused here, because this record has no fields 11 to 13 and §2 rule 3
//! refuses a sealed record without them.

use crate::space_decision::{Right, Who};
use crate::{Error, id};
use ciborium::Value;

pub const SPACE_SUBJECT_PREFIX: &str = "space:";
/// §2 field 4.
pub const MAX_PARTIES: usize = 16;
/// Retention days are bounded so a class name stays a short token.
pub const MAX_RETENTION_DAYS: u64 = 3650;
/// The classes the admin threshold makes (§2 field 2, §6 R4.2).
pub const CLASSES: [&str; 2] = ["topic", "queue"];
/// §7.6.
pub const WITNESS: [&str; 2] = ["none", "required"];
/// §2 field 9.
pub const NOTICE: [&str; 3] = ["parties", "subscribers", "none"];
/// The name prefixes of the classes whose names the bus derives: `c-` a conversation, `i-` an
/// inbox (§1). A chosen name never takes one.
pub const DERIVED_PREFIXES: [&str; 2] = ["c-", "i-"];

/// A retention class name of §7.7.
pub fn valid_retention(s: &str) -> bool {
    let days = |d: &str| !d.starts_with('0') && d.parse::<u64>().is_ok_and(|n| (1..=MAX_RETENTION_DAYS).contains(&n));
    s == "keep" || s.strip_prefix("keep-head-").is_some_and(days) || s.strip_prefix("ttl-").is_some_and(days)
}

/// A chosen space name: the identity grammar, a path segment, never a derived class's prefix
/// and never the `noscope` segment.
pub fn valid_name(s: &str) -> bool {
    id::valid_id(s)
        && crate::path::valid_segment(s)
        && s != crate::svc::NOSCOPE
        && !DERIVED_PREFIXES.iter().any(|p| s.starts_with(p))
}

/// §2 field 10: the nonce's grammar, as for a conversation.
pub fn valid_nonce(n: &str) -> bool {
    n.len() <= 64 && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

/// The creation record of §2, for the classes the admin threshold makes. Field 1 (`v`) is 0
/// and is not kept as a field: anything else is refused at parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceRecord {
    pub class: String,
    pub name: String,
    /// `[who, rights]`, in the record's order. `who` and each right are kept as written.
    pub parties: Vec<(String, Vec<String>)>,
    pub auditor_kid: String,
    pub auditor_witness: String,
    pub sealed: bool,
    pub retention: String,
    pub indexer: Option<String>,
    pub notice: String,
    pub nonce: Option<String>,
    pub time: Option<i64>,
}

fn t(s: &str) -> Value {
    Value::Text(s.into())
}

impl SpaceRecord {
    /// The parties as the decision reads them. `None` when one does not parse, which
    /// [`SpaceRecord::invalid_field`] keeps from being written.
    pub fn grants(&self) -> Option<Vec<(Who, Vec<Right>)>> {
        self.parties
            .iter()
            .map(|(w, rs)| {
                Some((
                    Who::parse(w)?,
                    rs.iter().map(|r| Right::parse(r)).collect::<Option<Vec<_>>>()?,
                ))
            })
            .collect()
    }

    /// The roles the record names.
    pub fn roles(&self) -> impl Iterator<Item = &str> {
        self.parties
            .iter()
            .filter_map(|(w, _)| w.strip_prefix(crate::svc::GROUP_SUBJECT_PREFIX))
    }

    /// The identities the record names: the parties by id, and the indexer.
    pub fn identities(&self) -> impl Iterator<Item = &str> {
        self.parties
            .iter()
            .map(|(w, _)| w.as_str())
            .filter(|w| matches!(Who::parse(w), Some(Who::Id(_))))
            .chain(self.indexer.as_deref())
    }

    /// The first field that breaks a rule of §2 or §6 R4.1 judged on the record alone.
    pub fn invalid_field(&self, subject_name: &str) -> Option<&'static str> {
        if !CLASSES.contains(&self.class.as_str()) {
            return Some("class");
        }
        if self.name != subject_name || !valid_name(&self.name) {
            return Some("name");
        }
        if self.auditor_kid.len() != 32
            || !self
                .auditor_kid
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || !WITNESS.contains(&self.auditor_witness.as_str())
        {
            return Some("auditor");
        }
        // §2 rule 3: a sealed record without fields 11 to 13 is refused, and this record has
        // none of them.
        if self.sealed {
            return Some("sealed");
        }
        if !valid_retention(&self.retention) {
            return Some("retention");
        }
        if !NOTICE.contains(&self.notice.as_str()) {
            return Some("notice");
        }
        if self.nonce.as_deref().is_some_and(|n| !valid_nonce(n)) {
            return Some("nonce");
        }
        if self.indexer.as_deref().is_some_and(|i| !id::valid_id(i)) {
            return Some("indexer");
        }
        if self.parties.is_empty() || self.parties.len() > MAX_PARTIES {
            return Some("parties");
        }
        let mut seen: Vec<&str> = vec![];
        let mut owner = false;
        for (who, rights) in &self.parties {
            let Some(w) = Who::parse(who) else {
                return Some("parties");
            };
            if matches!(&w, Who::Role(g) if !crate::svc::valid_group(g)) {
                return Some("parties");
            }
            if seen.contains(&who.as_str()) || self.indexer.as_deref() == Some(who.as_str()) {
                return Some("parties");
            }
            seen.push(who);
            let mut rs: Vec<Right> = vec![];
            for r in rights {
                match Right::parse(r) {
                    Some(r) if !rs.contains(&r) => rs.push(r),
                    _ => return Some("parties"),
                }
            }
            let (read, write) = (rs.contains(&Right::Read), rs.contains(&Right::Write));
            if rs.is_empty() || (write && !read) {
                return Some("parties");
            }
            if w == Who::Everyone && (write || (read && self.notice == "parties")) {
                return Some("parties");
            }
            owner |= write;
        }
        // a space is born with an owner
        (!owner).then_some("parties")
    }

    pub(crate) fn to_value(&self) -> Value {
        let mut m = vec![
            (t("v"), Value::Integer(0.into())),
            (t("class"), t(&self.class)),
            (t("name"), t(&self.name)),
            (
                t("parties"),
                Value::Array(
                    self.parties
                        .iter()
                        .map(|(w, rs)| Value::Array(vec![t(w), Value::Array(rs.iter().map(|r| t(r)).collect())]))
                        .collect(),
                ),
            ),
            (
                t("auditor"),
                Value::Map(vec![
                    (t("kid"), t(&self.auditor_kid)),
                    (t("witness"), t(&self.auditor_witness)),
                ]),
            ),
            (t("sealed"), Value::Bool(self.sealed)),
            (t("retention"), t(&self.retention)),
            (t("notice"), t(&self.notice)),
        ];
        if let Some(i) = &self.indexer {
            m.push((t("indexer"), t(i)));
        }
        if let Some(n) = &self.nonce {
            m.push((t("nonce"), t(n)));
        }
        if let Some(time) = self.time {
            m.push((t("time"), Value::Integer(time.into())));
        }
        Value::Map(m)
    }

    pub(crate) fn from_value(v: &Value) -> Result<SpaceRecord, Error> {
        let bad = |f: &str| Error::header(&format!("space.{f}"));
        let Value::Map(m) = v else {
            return Err(bad("keys"));
        };
        // fields 11 to 13 are not keys of this record: a sealed record is refused (§2 rule 3)
        const KEYS: [&str; 11] = [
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
        ];
        let mut keys: Vec<&str> = vec![];
        for (k, _) in m {
            match k {
                Value::Text(k) if KEYS.contains(&k.as_str()) && !keys.contains(&k.as_str()) => keys.push(k),
                _ => return Err(bad("keys")),
            }
        }
        let get = |k: &str| m.iter().find(|(kk, _)| *kk == t(k)).map(|(_, v)| v);
        let text = |k: &'static str| match get(k) {
            Some(Value::Text(s)) => Ok(s.clone()),
            _ => Err(bad(k)),
        };
        let opt_text = |k: &'static str| match get(k) {
            None => Ok(None),
            Some(Value::Text(s)) => Ok(Some(s.clone())),
            _ => Err(bad(k)),
        };
        if get("v") != Some(&Value::Integer(0.into())) {
            return Err(bad("v"));
        }
        let parties = match get("parties") {
            Some(Value::Array(a)) => a
                .iter()
                .map(|p| match p {
                    Value::Array(pair) => match pair.as_slice() {
                        [Value::Text(w), Value::Array(rs)] => Ok((
                            w.clone(),
                            rs.iter()
                                .map(|r| match r {
                                    Value::Text(r) => Ok(r.clone()),
                                    _ => Err(bad("parties")),
                                })
                                .collect::<Result<Vec<_>, _>>()?,
                        )),
                        _ => Err(bad("parties")),
                    },
                    _ => Err(bad("parties")),
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(bad("parties")),
        };
        let (auditor_kid, auditor_witness) = match get("auditor") {
            Some(Value::Map(a)) if a.len() == 2 => {
                let f = |k: &str| match a.iter().find(|(kk, _)| *kk == t(k)) {
                    Some((_, Value::Text(s))) => Ok(s.clone()),
                    _ => Err(bad("auditor")),
                };
                (f("kid")?, f("witness")?)
            }
            _ => return Err(bad("auditor")),
        };
        let sealed = match get("sealed") {
            None => false,
            Some(Value::Bool(b)) => *b,
            _ => return Err(bad("sealed")),
        };
        let time = match get("time") {
            None => None,
            Some(Value::Integer(i)) => Some(i64::try_from(i128::from(*i)).map_err(|_| bad("time"))?),
            _ => return Err(bad("time")),
        };
        Ok(SpaceRecord {
            class: text("class")?,
            name: text("name")?,
            parties,
            auditor_kid,
            auditor_witness,
            sealed,
            retention: text("retention")?,
            indexer: opt_text("indexer")?,
            // stated, not defaulted: erratum 2 (a topic's default is in conflict until the fold)
            notice: text("notice")?,
            nonce: opt_text("nonce")?,
            time,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn qa() -> SpaceRecord {
        SpaceRecord {
            class: "topic".into(),
            name: "qa".into(),
            parties: vec![
                ("group:qa".into(), vec!["read".into(), "write".into()]),
                ("group:agents".into(), vec!["read".into(), "ask".into()]),
            ],
            auditor_kid: "00112233445566778899aabbccddeeff".into(),
            auditor_witness: "none".into(),
            sealed: false,
            retention: "keep".into(),
            indexer: None,
            notice: "parties".into(),
            nonce: Some("n1".into()),
            time: Some(1),
        }
    }

    #[test]
    fn the_stage_1_record_is_valid_and_round_trips() {
        let r = qa();
        assert_eq!(r.invalid_field("qa"), None);
        assert_eq!(SpaceRecord::from_value(&r.to_value()).unwrap(), r);
        assert_eq!(r.roles().collect::<Vec<_>>(), ["qa", "agents"]);
        assert_eq!(r.identities().count(), 0);
    }

    #[test]
    fn each_rule_of_r4_1_refuses() {
        let with = |f: &dyn Fn(&mut SpaceRecord)| {
            let mut r = qa();
            f(&mut r);
            r.invalid_field("qa")
        };
        let p = |w: &str, rs: &[&str]| (w.to_string(), rs.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(with(&|r| r.class = "conversation".into()), Some("class"));
        assert_eq!(with(&|r| r.name = "other".into()), Some("name"));
        assert_eq!(with(&|r| r.auditor_kid = "00".into()), Some("auditor"));
        assert_eq!(with(&|r| r.auditor_witness = "maybe".into()), Some("auditor"));
        assert_eq!(with(&|r| r.sealed = true), Some("sealed"));
        assert_eq!(with(&|r| r.retention = "ttl-0".into()), Some("retention"));
        assert_eq!(with(&|r| r.notice = "all".into()), Some("notice"));
        assert_eq!(with(&|r| r.parties.clear()), Some("parties"));
        assert_eq!(with(&|r| r.parties.push(p("group:qa", &["read"]))), Some("parties"));
        assert_eq!(with(&|r| r.parties.push(p("s1-x", &[]))), Some("parties"));
        assert_eq!(with(&|r| r.parties.push(p("s1-x", &["read", "read"]))), Some("parties"));
        assert_eq!(with(&|r| r.parties.push(p("s1-x", &["write"]))), Some("parties"));
        assert_eq!(with(&|r| r.parties.push(p("s1-x", &["admin"]))), Some("parties"));
        assert_eq!(with(&|r| r.parties.push(p("*", &["read", "write"]))), Some("parties"));
        // `*` with read while notice is `parties` (§2 rule 3); with `none` it may read
        assert_eq!(with(&|r| r.parties.push(p("*", &["read"]))), Some("parties"));
        assert_eq!(
            with(&|r| {
                r.notice = "none".into();
                r.parties.push(p("*", &["read"]))
            }),
            None
        );
        assert_eq!(with(&|r| r.parties.push(p("group:BAD", &["read"]))), Some("parties"));
        assert_eq!(with(&|r| r.parties.push(p("group:", &["read"]))), Some("parties"));
        assert_eq!(with(&|r| r.parties.retain(|(w, _)| w != "group:qa")), Some("parties"));
        assert_eq!(
            with(&|r| {
                r.indexer = Some("s1-idx".into());
                r.parties.push(p("s1-idx", &["read"]))
            }),
            Some("parties")
        );
    }

    #[test]
    fn a_chosen_name_never_takes_a_derived_prefix() {
        assert!(valid_name("qa"));
        assert!(!valid_name("c-abc"));
        assert!(!valid_name("i-trent"));
        assert!(!valid_name("noscope"));
        assert!(!valid_name("Qa"));
    }

    #[test]
    fn an_unknown_field_a_sealed_field_or_another_version_is_refused_at_parse() {
        let mut v = qa().to_value();
        if let Value::Map(m) = &mut v {
            m.push((t("title"), t("x")));
        }
        assert!(SpaceRecord::from_value(&v).is_err());
        // a sealed field (§2 rule 3), and the seed a sealed create carries, which no stored
        // record may hold (spaces-spec §5.3, erratum 4)
        for k in ["audit_pk", "audit_master", "audit_seed_hash", "audit_seed"] {
            let mut v = qa().to_value();
            if let Value::Map(m) = &mut v {
                m.push((t(k), t("00")));
            }
            // refused as a key no record has, not as a value of the wrong type
            assert_eq!(
                SpaceRecord::from_value(&v).unwrap_err(),
                Error::BadHeader("space.keys".into()),
                "{k}"
            );
        }
        let mut v = qa().to_value();
        if let Value::Map(m) = &mut v {
            m[0].1 = Value::Integer(1.into());
        }
        assert!(SpaceRecord::from_value(&v).is_err());
        // notice is stated (erratum 2)
        let mut v = qa().to_value();
        if let Value::Map(m) = &mut v {
            m.retain(|(k, _)| *k != t("notice"));
        }
        assert!(SpaceRecord::from_value(&v).is_err());
    }
}
