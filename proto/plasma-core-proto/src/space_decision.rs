// SPDX-License-Identifier: AGPL-3.0-only

//! The rights decision for a shared space (A-120, `docs/spaces-spec.md` section 6, R5).
//!
//! A pure function of the space record, its `leave` entries, the roles, the deny rules, the
//! caller and the tool. It is specified by `spec/vectors/space/decision.json` (gate R-G1) and
//! tested against that file and nothing else.
//!
//! One place a right can come from (the space record) and one place a deny can come from (the
//! rule table): an allow rule never grants a right on a space, so only deny rules are read.
//!
//! The caller is **live** when this runs. A caller that is not is refused at the bus's identity
//! step with the protocol's own codes and never reaches this function.

use std::collections::{BTreeMap, BTreeSet};

use crate::path::{self, Class, Effect, Rule};

/// The reserved service name: a space's path is `/s/svc/space/<space>/<tool>`.
pub const SERVICE: &str = "space";
/// The one tool that answers `no_owner`.
pub const ASK_TOOL: &str = "ask";

/// A right a party holds on a space (R1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Right {
    Read,
    Ask,
    Write,
}

impl Right {
    pub fn parse(s: &str) -> Option<Right> {
        match s {
            "read" => Some(Right::Read),
            "ask" => Some(Right::Ask),
            "write" => Some(Right::Write),
            _ => None,
        }
    }
}

/// What a tool needs of its caller (R3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// One entry that names the caller holds this right.
    Right(Right),
    /// One entry names the caller, whatever it holds.
    Any,
    /// The caller is the record's `indexer`. `parties` is not read.
    Indexer,
}

impl Need {
    pub fn parse(s: &str) -> Option<Need> {
        match s {
            "any" => Some(Need::Any),
            "indexer" => Some(Need::Indexer),
            r => Right::parse(r).map(Need::Right),
        }
    }
}

/// One row of the space tool table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tool<'a> {
    pub name: &'a str,
    pub need: Need,
    pub class: Class,
}

/// Who an entry of `parties` names. Parsed once: nothing later reads the string again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Who {
    /// `*`: every live identity.
    Everyone,
    /// `group:<name>`.
    Role(String),
    /// An identity id. Never compared with a role name.
    Id(String),
}

impl Who {
    /// `None` for anything that is not `*`, `group:<valid id>` or a valid id.
    pub fn parse(s: &str) -> Option<Who> {
        if s == "*" {
            return Some(Who::Everyone);
        }
        if let Some(role) = s.strip_prefix("group:") {
            return crate::id::valid_id(role).then(|| Who::Role(role.to_string()));
        }
        crate::id::valid_id(s).then(|| Who::Id(s.to_string()))
    }
}

/// The parts of a space's newest valid record, and of its log, that the decision reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Space {
    pub conversation: bool,
    pub parties: Vec<(Who, Vec<Right>)>,
    pub indexer: Option<String>,
    /// The identities with a `leave` entry in the log. Read for a conversation only.
    pub leaves: BTreeSet<String>,
}

/// Everything the decision depends on besides the caller and the tool.
#[derive(Debug, Clone, Copy)]
pub struct World<'a> {
    /// `None`: the space does not exist, or its record or an entry it depends on could not be
    /// read or verified. The two are one case on purpose (R5, fail closed without telling).
    pub space: Option<&'a Space>,
    /// The live role records: name to members.
    pub roles: &'a BTreeMap<String, BTreeSet<String>>,
    /// The live rules. Only denies are read.
    pub rules: &'a [Rule],
    /// The live identities. Read only to find whether the space has a live owner.
    pub live: &'a BTreeSet<String>,
}

/// The outcome of R5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// A deny rule applies: `policy_denied`, with the lowest applying rule id.
    PolicyDenied {
        rule: String,
    },
    /// No grant, no space, or a state that cannot be read whole: `acl_denied`.
    AclDenied,
    /// The caller may ask, and no live identity holds `write`: `no_owner`.
    NoOwner,
}

impl Decision {
    pub fn allowed(&self) -> bool {
        *self == Decision::Allow
    }

    /// `None` when allowed.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Decision::Allow => None,
            Decision::PolicyDenied { .. } => Some("policy_denied"),
            Decision::AclDenied => Some("acl_denied"),
            Decision::NoOwner => Some("no_owner"),
        }
    }

    pub fn rule(&self) -> Option<&str> {
        match self {
            Decision::PolicyDenied { rule } => Some(rule),
            _ => None,
        }
    }
}

/// R5 for a live `caller`, the space named `name` and one tool.
pub fn decide(world: &World<'_>, caller: &str, name: &str, tool: &Tool<'_>) -> Decision {
    let in_role = |role: &str| world.roles.get(role).is_some_and(|m| m.contains(caller));

    // Step 1: a deny rule, on the path alone, before the record is read. The answer is the
    // same for a space that does not exist.
    let denies: Vec<Rule> = world
        .rules
        .iter()
        .filter(|r| r.effect == Effect::Deny)
        .cloned()
        .collect();
    let mine: Vec<&str> = world
        .roles
        .iter()
        .filter(|(_, members)| members.contains(caller))
        .map(|(role, _)| role.as_str())
        .collect();
    let at = format!("/s/svc/{SERVICE}/{name}/{}", tool.name);
    if let path::Decision::Denied { rule } = path::decide(&denies, caller, &mine, &at, tool.class) {
        return Decision::PolicyDenied { rule };
    }

    let Some(space) = world.space else {
        return Decision::AclDenied;
    };
    if !readable(space, world.roles) {
        return Decision::AclDenied;
    }
    // Step 2: a party that left a conversation holds nothing in it.
    let left = |id: &str| space.conversation && space.leaves.contains(id);
    if left(caller) {
        return Decision::AclDenied;
    }
    // Steps 3 to 5.
    // `*` is every live identity now (R2.3); a caller outside `live` (an auditor) is not named.
    let names = |who: &Who| match who {
        Who::Everyone => world.live.contains(caller),
        Who::Role(role) => in_role(role),
        Who::Id(id) => id == caller,
    };
    let granted = match tool.need {
        Need::Indexer => space.indexer.as_deref() == Some(caller),
        Need::Any => space.parties.iter().any(|(who, _)| names(who)),
        Need::Right(r) => space
            .parties
            .iter()
            .any(|(who, rights)| rights.contains(&r) && names(who)),
    };
    if !granted {
        return Decision::AclDenied;
    }

    // Only a caller that may ask is told that nobody can answer.
    if tool.name == ASK_TOOL && !has_owner(space, world.roles, world.live) {
        return Decision::NoOwner;
    }
    Decision::Allow
}

/// Whether the grants of `space` can be read at all. When not, nobody is a party, one granted
/// by id included, and nobody is its owner.
pub fn readable(space: &Space, roles: &BTreeMap<String, BTreeSet<String>>) -> bool {
    // A role the record names and no role record defines: the grants cannot be trusted
    // piecemeal.
    let undefined = |who: &Who| matches!(who, Who::Role(role) if !roles.contains_key(role));
    // An entry whose `rights` list is empty or names a right twice is not valid (R4.1), and
    // R4.1 keeps it from being written. If it is found, the record is unreadable as a whole:
    // the owner and the `*` entry of the same record included.
    let malformed =
        |rights: &[Right]| rights.is_empty() || rights.iter().enumerate().any(|(i, r)| rights[..i].contains(r));
    !space
        .parties
        .iter()
        .any(|(who, rights)| undefined(who) || malformed(rights))
}

/// Whether a live identity that has not left holds `write` on `space` (R2.4). When not, the
/// space is ownerless and `ask` answers `no_owner`. The console shows the same rule. Call
/// [`readable`] first: on a space that is not readable, the answer means nothing.
pub fn has_owner(space: &Space, roles: &BTreeMap<String, BTreeSet<String>>, live: &BTreeSet<String>) -> bool {
    let left = |id: &str| space.conversation && space.leaves.contains(id);
    let owner = |id: &str| live.contains(id) && !left(id);
    space
        .parties
        .iter()
        .filter(|(_, rights)| rights.contains(&Right::Write))
        .any(|(who, _)| match who {
            // `*` names no one in particular: it is never the owner.
            Who::Everyone => false,
            Who::Role(role) => roles.get(role).is_some_and(|members| members.iter().any(|m| owner(m))),
            Who::Id(id) => owner(id),
        })
}
