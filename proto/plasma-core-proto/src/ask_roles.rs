// SPDX-License-Identifier: AGPL-3.0-only

//! The role check for work messages on an ask (A-135 cell 2).
//!
//! A pure function of the message's metadata and a read-only view of the signed records for its
//! ask. It never sees a message body. It is the `role_allowed` step of the before-hook: it runs
//! after `work_typed`, so a message that reaches it names its ask.
//!
//! **Default deny.** A work message is allowed only when a signed role record for its ask names
//! the sender for that kind of work. No record, no permission.
//!
//! Every record in the [`View`] has had its signature checked by the bus before it got there, and
//! its `by` is the verified signer. This module trusts the view and nothing else.
//!
//! The rules, in the order they are checked:
//!
//! The role record needs no new kind of registry entry. It is the set of ordinary signed group
//! entries named `<ask>.<role>` (see [`role_group`]): the admin threshold signs them, an entry
//! with no members retires one, and the registry's own chain rules cover them. An ask worked in
//! cells may name a role per cell, `<ask>.<cell>.<role>` (see [`item_role_record`]).
//!
//! 1. the ask has a role record, and it names the sender for this work type;
//! 2. a verdict carries a commit id, and that commit is the item's latest build;
//! 3. a third review round on an item needs a lead ruling;
//! 4. a merge request needs a signed APPROVE and a QA PASS for exactly its commit id.

use std::collections::{BTreeMap, BTreeSet};

/// Review rounds an item gets before a lead ruling is needed.
pub const FREE_ROUNDS: usize = 2;

/// The `type` values of the measurement events (hook contract 2.1). They are notes, not work,
/// and get no role check.
pub const MEASUREMENT_TYPES: [&str; 2] = ["break_glass", "bypass"];

/// What a work message is, from its `type` reference. A verdict's finding is its type, so the
/// bus can tell an approval from a request for changes without reading the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WorkType {
    Build,
    Review,
    Approve,
    Changes,
    QaPass,
    QaFail,
    MergeRequest,
    MergeResult,
    ApplyResult,
    Ruling,
}

impl WorkType {
    pub const ALL: [WorkType; 10] = [
        WorkType::Build,
        WorkType::Review,
        WorkType::Approve,
        WorkType::Changes,
        WorkType::QaPass,
        WorkType::QaFail,
        WorkType::MergeRequest,
        WorkType::MergeResult,
        WorkType::ApplyResult,
        WorkType::Ruling,
    ];

    pub fn parse(s: &str) -> Option<WorkType> {
        WorkType::ALL.into_iter().find(|w| w.as_str() == s)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            WorkType::Build => "build",
            WorkType::Review => "review",
            WorkType::Approve => "approve",
            WorkType::Changes => "changes",
            WorkType::QaPass => "qa_pass",
            WorkType::QaFail => "qa_fail",
            WorkType::MergeRequest => "merge_request",
            WorkType::MergeResult => "merge_result",
            WorkType::ApplyResult => "apply_result",
            WorkType::Ruling => "ruling",
        }
    }

    /// The role a sender must hold on the ask to send this type.
    pub fn role(self) -> Role {
        match self {
            WorkType::Build => Role::Build,
            WorkType::Review => Role::Review,
            WorkType::Approve | WorkType::Changes => Role::Verdict,
            WorkType::QaPass | WorkType::QaFail => Role::Qa,
            WorkType::MergeRequest => Role::MergeRequest,
            WorkType::MergeResult | WorkType::ApplyResult => Role::Merge,
            WorkType::Ruling => Role::Lead,
        }
    }
}

/// A role on an ask, as the signed role record names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Submits builds.
    Build,
    /// Sends review messages (questions, notes) that are not a verdict.
    Review,
    /// Gives the review verdict: approve or changes.
    Verdict,
    /// Gives the QA verdict: pass or fail.
    Qa,
    /// Asks for the merge.
    MergeRequest,
    /// Reports merge and apply results.
    Merge,
    /// Rules when the review rounds are used up.
    Lead,
}

impl Role {
    pub const ALL: [Role; 7] = [
        Role::Build,
        Role::Review,
        Role::Verdict,
        Role::Qa,
        Role::MergeRequest,
        Role::Merge,
        Role::Lead,
    ];

    pub fn parse(s: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|r| r.as_str() == s)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Build => "build",
            Role::Review => "review",
            Role::Verdict => "verdict",
            Role::Qa => "qa",
            Role::MergeRequest => "mreq",
            Role::Merge => "merge",
            Role::Lead => "lead",
        }
    }
}

/// Why a work message is refused. The text of each is a stable reason code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    UnknownWorkType,
    NoRoleRecord,
    NotRoleForAsk,
    NoCommitId,
    StaleCommitVerdict,
    ThirdRoundNoRuling,
    /// The round the message names is not the item's open round in the records, or the round
    /// already holds a different build or verdict.
    RoundMismatch,
    NoApproveForCommit,
    NoQaPassForCommit,
    CheckUnavailable,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::UnknownWorkType => "unknown_work_type",
            Reason::NoRoleRecord => "no_role_record",
            Reason::NotRoleForAsk => "not_role_for_ask",
            Reason::NoCommitId => "no_commit_id",
            Reason::StaleCommitVerdict => "stale_commit_verdict",
            Reason::ThirdRoundNoRuling => "third_round_no_ruling",
            Reason::RoundMismatch => "round_mismatch",
            Reason::NoApproveForCommit => "no_approve_for_commit",
            Reason::NoQaPassForCommit => "no_qa_pass_for_commit",
            Reason::CheckUnavailable => "check_unavailable",
        }
    }
}

/// The signed role record of one ask: who holds each role on it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleRecord {
    pub roles: BTreeMap<Role, BTreeSet<String>>,
}

impl RoleRecord {
    pub fn holds(&self, who: &str, role: Role) -> bool {
        self.roles.get(&role).is_some_and(|s| s.contains(who))
    }

    /// The separation of duties a record must keep to be accepted at all:
    ///
    /// - whoever builds does not give the review verdict or the QA verdict on the same ask;
    /// - whoever gives the review verdict does not give the QA verdict;
    /// - whoever rules as lead does not submit builds;
    /// - whoever reports merge and apply results does not submit builds.
    ///
    /// Returns the first rule broken, as text for the refusal.
    pub fn validate(&self) -> Result<(), &'static str> {
        for b in self.roles.get(&Role::Build).into_iter().flatten() {
            if self.holds(b, Role::Verdict) || self.holds(b, Role::Qa) {
                return Err("roles: a builder may not hold a verdict role");
            }
            if self.holds(b, Role::Lead) {
                return Err("roles: a lead may not hold the build role");
            }
            if self.holds(b, Role::Merge) {
                return Err("roles: a merger may not hold the build role");
            }
        }
        for v in self.roles.get(&Role::Verdict).into_iter().flatten() {
            if self.holds(v, Role::Qa) {
                return Err("roles: a reviewer may not hold the QA role");
            }
        }
        Ok(())
    }
}

/// The name of the signed group that holds `role` on `ask`: `<ask>.<role>`, with the ask in
/// lower case. Agents write an ask as `A-135`; group names are lower case, so the group is
/// `a-135.build` (the same folding the ledger label uses).
///
/// `None` when the name is not a valid group name, mostly an ask too long to fit. Such an ask
/// can have no role record, so every work message on it is refused.
///
/// Also `None` for an ask that ends in a dot and a number, as in `A-135.2`: its group
/// `a-135.2.build` would be the item group of cell 2 of `A-135` ([`item_role_group`]), so one
/// signed group would grant a role on two different things. A cell is named in the cell
/// field of a message, never inside the ask.
pub fn role_group(ask: &str, role: Role) -> Option<String> {
    if ends_in_cell(ask) {
        return None;
    }
    let name = format!("{}.{}", ask.to_ascii_lowercase(), role.as_str());
    crate::svc::valid_group(&name).then_some(name)
}

/// The name of the signed group that holds `role` on one cell of `ask`: `<ask>.<cell>.<role>`,
/// as in `a-135.2.verdict`. `None` when the name is not a valid group name; the ask-level
/// group then stands for that role.
pub fn item_role_group(ask: &str, cell: u32, role: Role) -> Option<String> {
    if ends_in_cell(ask) {
        return None;
    }
    let name = format!("{}.{}.{}", ask.to_ascii_lowercase(), cell, role.as_str());
    crate::svc::valid_group(&name).then_some(name)
}

/// True when `ask` ends in a dot and a number. Such an ask reads like an ask and a cell in
/// one, and its role groups would carry the names of another ask's item groups.
fn ends_in_cell(ask: &str) -> bool {
    ask.rsplit_once('.')
        .is_some_and(|(_, last)| !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
}

/// Read the role record of `ask` out of the live signed groups. `group` returns the members
/// of a live group by name. `None` when the ask has no role group with a member in it.
pub fn role_record<'a>(ask: &str, group: impl Fn(&str) -> Option<&'a [String]>) -> Option<RoleRecord> {
    item_role_record(ask, 0, group)
}

/// Read the role record of one item, cell `cell` of `ask` (0: the ask is not worked in cells).
///
/// Each role is looked up for the item first (`<ask>.<cell>.<role>`) and, when the item has no
/// live group for that role, for the whole ask (`<ask>.<role>`). So two cells of one ask can
/// review each other: the builder of cell 1 holds the verdict role on cell 2 only, and the
/// separation of duties ([`RoleRecord::validate`]) is judged on the record of one item.
/// Roles that are the same for every cell (QA, merge, lead) are signed once, for the ask.
///
/// An item group can narrow a role to other names; it cannot remove the role. A group signed
/// with no members is a retired group, the registry view does not list it, and the ask-level
/// group then stands for that role on the cell. To take a role away, retire the ask-level
/// group. A group with no members is read as absent here too, so this function and the view
/// cannot disagree. `None` when no role has a member: default deny.
pub fn item_role_record<'a>(ask: &str, cell: u32, group: impl Fn(&str) -> Option<&'a [String]>) -> Option<RoleRecord> {
    let mut roles = BTreeMap::new();
    for role in Role::ALL {
        let of_item = (cell > 0).then(|| item_role_group(ask, cell, role)).flatten();
        let live = |g: String| group(&g).filter(|m| !m.is_empty());
        let members = of_item.and_then(live).or_else(|| role_group(ask, role).and_then(live));
        if let Some(members) = members {
            roles.insert(role, members.iter().cloned().collect::<BTreeSet<_>>());
        }
    }
    (!roles.is_empty()).then_some(RoleRecord { roles })
}

/// What a recorded verdict says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    Approve,
    Changes,
    QaPass,
    QaFail,
}

/// One signed verdict on record for the item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictRecord {
    /// The verified signer.
    pub by: String,
    /// The full 40 hex commit id, from cell 2's own record (the ledger label is display only).
    pub commit: String,
    pub finding: Finding,
}

/// The read-only state the check needs for one message: the records of its ask and item.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct View {
    /// The ask's role record; `None` when no signed record exists.
    pub roles: Option<RoleRecord>,
    /// The full commit id of the item's latest build submission.
    pub head: Option<String>,
    /// The item's verdicts, oldest first.
    pub verdicts: Vec<VerdictRecord>,
    /// Lead rulings on record for the item; each one allows one more review round.
    pub rulings: usize,
    /// Review rounds finished on the item whose verdicts are not listed in `verdicts`.
    pub rounds_before: usize,
}

impl View {
    /// Review rounds finished on the item: one per review verdict.
    pub fn rounds(&self) -> usize {
        self.verdicts
            .iter()
            .filter(|v| matches!(v.finding, Finding::Approve | Finding::Changes))
            .count()
            + self.rounds_before
    }

    /// A verdict counts only while its signer still holds the role that gives it.
    fn has(&self, roles: &RoleRecord, commit: &str, finding: Finding, role: Role) -> bool {
        self.verdicts
            .iter()
            .any(|v| v.commit == commit && v.finding == finding && roles.holds(&v.by, role))
    }
}

/// The metadata of the message being sent. No body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ctx<'a> {
    pub sender: &'a str,
    /// The message is a request or a handoff: work that must say what it is.
    pub is_work: bool,
    /// The `type` reference, as sent, if any.
    pub work_type: Option<&'a str>,
    /// The `commit` reference, if any.
    pub commit: Option<&'a str>,
}

/// A commit id is the full 40 lowercase hex digits; a short id is not an exact commit.
pub fn valid_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Decide one work message. `Ok` is allow; `Err` carries the reason for the refusal.
///
/// `view` is `None` when the records could not be read: the check fails closed.
pub fn check(ctx: &Ctx<'_>, view: Option<&View>) -> Result<(), Reason> {
    let work = match ctx.work_type.map(|t| (t, WorkType::parse(t))) {
        Some((_, Some(work))) => work,
        // The measurement events are notes by contract and are never judged, whatever else
        // changes below.
        Some((t, None)) if !ctx.is_work && MEASUREMENT_TYPES.contains(&t) => return Ok(()),
        // Any other type this check does not know, on a message that is not work, is also let
        // through unjudged: it grants nothing, because only the types above are ever read back
        // as a build, a verdict or a ruling. On work it is refused.
        Some((_, None)) if !ctx.is_work => return Ok(()),
        Some((_, None)) => return Err(Reason::UnknownWorkType),
        // A request or a handoff that does not say what it is cannot be given a role.
        None if ctx.is_work => return Err(Reason::UnknownWorkType),
        // Anything else without a type (a plain reply, a note) is not this check's business.
        None => return Ok(()),
    };
    let view = view.ok_or(Reason::CheckUnavailable)?;
    let roles = view.roles.as_ref().ok_or(Reason::NoRoleRecord)?;
    if roles.validate().is_err() {
        return Err(Reason::NoRoleRecord);
    }
    if !roles.holds(ctx.sender, work.role()) {
        return Err(Reason::NotRoleForAsk);
    }
    let commit = || ctx.commit.filter(|c| valid_commit(c)).ok_or(Reason::NoCommitId);
    let round_open = || view.rounds() < FREE_ROUNDS + view.rulings;
    match work {
        WorkType::Build => {
            commit()?;
            if !round_open() {
                return Err(Reason::ThirdRoundNoRuling);
            }
        }
        WorkType::Approve | WorkType::Changes => {
            if view.head.as_deref() != Some(commit()?) {
                return Err(Reason::StaleCommitVerdict);
            }
            if !round_open() {
                return Err(Reason::ThirdRoundNoRuling);
            }
        }
        WorkType::QaPass | WorkType::QaFail => {
            if view.head.as_deref() != Some(commit()?) {
                return Err(Reason::StaleCommitVerdict);
            }
        }
        WorkType::MergeRequest => {
            let c = commit()?;
            if !view.has(roles, c, Finding::Approve, Role::Verdict) {
                return Err(Reason::NoApproveForCommit);
            }
            if !view.has(roles, c, Finding::QaPass, Role::Qa) {
                return Err(Reason::NoQaPassForCommit);
            }
        }
        WorkType::Review | WorkType::MergeResult | WorkType::ApplyResult | WorkType::Ruling => {}
    }
    Ok(())
}

/// Whether a refusal is only reported or is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Deliver the message and report what would have been refused.
    Warn,
    /// Refuse the message.
    Enforce,
}

/// What the hook does with the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Allow,
    /// Warn mode: delivered, flagged with the reason.
    WouldDeny(Reason),
    /// Enforce mode: refused with the reason.
    Deny(Reason),
}

impl Outcome {
    pub fn delivered(self) -> bool {
        !matches!(self, Outcome::Deny(_))
    }
}

/// [`check`], with the mode applied.
pub fn decide(mode: Mode, ctx: &Ctx<'_>, view: Option<&View>) -> Outcome {
    match (check(ctx, view), mode) {
        (Ok(()), _) => Outcome::Allow,
        (Err(r), Mode::Warn) => Outcome::WouldDeny(r),
        (Err(r), Mode::Enforce) => Outcome::Deny(r),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C1: &str = "1111111111111111111111111111111111111111";
    const C2: &str = "2222222222222222222222222222222222222222";

    fn roles() -> RoleRecord {
        let set = |who: &[&str]| who.iter().map(|w| w.to_string()).collect::<BTreeSet<_>>();
        RoleRecord {
            roles: BTreeMap::from([
                (Role::Build, set(&["builder"])),
                (Role::Review, set(&["reviewer"])),
                (Role::Verdict, set(&["reviewer"])),
                (Role::Qa, set(&["qa"])),
                (Role::MergeRequest, set(&["builder"])),
                (Role::Merge, set(&["merger"])),
                (Role::Lead, set(&["lead"])),
            ]),
        }
    }

    fn view(head: &str, verdicts: &[(&str, &str, Finding)]) -> View {
        View {
            roles: Some(roles()),
            head: Some(head.into()),
            verdicts: verdicts
                .iter()
                .map(|(by, commit, finding)| VerdictRecord {
                    by: by.to_string(),
                    commit: commit.to_string(),
                    finding: *finding,
                })
                .collect(),
            rulings: 0,
            rounds_before: 0,
        }
    }

    fn msg<'a>(sender: &'a str, work_type: &'a str, commit: Option<&'a str>) -> Ctx<'a> {
        Ctx {
            sender,
            is_work: false,
            work_type: Some(work_type),
            commit,
        }
    }

    #[test]
    fn allow_each_role_its_own_work() {
        let v = view(C1, &[]);
        assert_eq!(check(&msg("builder", "build", Some(C1)), Some(&v)), Ok(()));
        assert_eq!(check(&msg("reviewer", "review", None), Some(&v)), Ok(()));
        assert_eq!(check(&msg("reviewer", "changes", Some(C1)), Some(&v)), Ok(()));
        assert_eq!(check(&msg("qa", "qa_pass", Some(C1)), Some(&v)), Ok(()));
        assert_eq!(check(&msg("merger", "merge_result", None), Some(&v)), Ok(()));
        assert_eq!(check(&msg("merger", "apply_result", None), Some(&v)), Ok(()));
        assert_eq!(check(&msg("lead", "ruling", None), Some(&v)), Ok(()));
        // Every type and role has one name, and it reads back.
        assert!(WorkType::ALL.iter().all(|w| WorkType::parse(w.as_str()) == Some(*w)));
        assert!(Role::ALL.iter().all(|r| Role::parse(r.as_str()) == Some(*r)));
    }

    #[test]
    fn deny_with_reason() {
        let v = view(C1, &[]);
        // The merger reports results; it does not submit builds.
        assert_eq!(
            check(&msg("merger", "build", Some(C1)), Some(&v)),
            Err(Reason::NotRoleForAsk)
        );
        // The builder does not judge its own work.
        assert_eq!(
            check(&msg("builder", "approve", Some(C1)), Some(&v)),
            Err(Reason::NotRoleForAsk)
        );
        assert_eq!(
            check(&msg("stranger", "review", None), Some(&v)),
            Err(Reason::NotRoleForAsk)
        );
        // Default deny: no record for the ask, no permission.
        assert_eq!(
            check(&msg("builder", "build", Some(C1)), Some(&View::default())),
            Err(Reason::NoRoleRecord)
        );
        // A type this check does not know is refused on work and not judged on a note.
        let typed = |is_work, work_type| Ctx {
            sender: "stranger",
            is_work,
            work_type: Some(work_type),
            commit: None,
        };
        assert_eq!(check(&typed(true, "gossip"), Some(&v)), Err(Reason::UnknownWorkType));
        assert_eq!(check(&typed(false, "gossip"), None), Ok(()));
        // The measurement events pass unjudged, with or without readable records.
        for t in MEASUREMENT_TYPES {
            assert_eq!(check(&typed(false, t), None), Ok(()));
            assert_eq!(check(&typed(false, t), Some(&v)), Ok(()));
            assert_eq!(check(&typed(true, t), Some(&v)), Err(Reason::UnknownWorkType));
        }
        // A known type is judged even on a note: sending a build as an fyi dodges nothing.
        assert_eq!(check(&typed(false, "build"), Some(&v)), Err(Reason::NotRoleForAsk));
        // Work that does not say what it is is refused; a plain note is not judged at all.
        let untyped = |is_work| Ctx {
            sender: "stranger",
            is_work,
            work_type: None,
            commit: None,
        };
        assert_eq!(check(&untyped(true), Some(&v)), Err(Reason::UnknownWorkType));
        assert_eq!(check(&untyped(false), None), Ok(()));
        // The records could not be read: fail closed.
        assert_eq!(
            check(&msg("builder", "build", Some(C1)), None),
            Err(Reason::CheckUnavailable)
        );
        assert_eq!(Reason::NotRoleForAsk.code(), "not_role_for_ask");
    }

    #[test]
    fn the_role_record_is_read_from_signed_groups() {
        let groups: Vec<(String, Vec<String>)> = vec![
            ("a-135.build".into(), vec!["builder".into()]),
            ("a-135.verdict".into(), vec!["reviewer".into()]),
            ("other.build".into(), vec!["stranger".into()]),
        ];
        let group = |name: &str| groups.iter().find(|(g, _)| g == name).map(|(_, m)| m.as_slice());
        // The ask arrives as agents write it; the group name is its lower-case form.
        assert_eq!(role_group("A-135", Role::Build).as_deref(), Some("a-135.build"));
        assert_eq!(role_record("A-135", group), role_record("a-135", group));
        let r = role_record("A-135", group).expect("a record");
        assert!(r.holds("builder", Role::Build));
        assert!(r.holds("reviewer", Role::Verdict));
        assert!(!r.holds("stranger", Role::Build));
        assert!(!r.holds("builder", Role::Merge));
        // Default deny: an ask with no group has no record.
        assert_eq!(role_record("a999", group), None);
        // Every role's name fits beside a ten-character ask; a longer ask gets no record.
        assert!(Role::ALL.iter().all(|r| role_group("a135-cell2", *r).is_some()));
        assert_eq!(role_group("an-ask-id-that-is-too-long", Role::Qa), None);
        assert_eq!(role_group("Bad Ask", Role::Qa), None);
    }

    #[test]
    fn an_ask_that_ends_in_a_cell_number_has_no_role_group() {
        // Cell 2 of A-135 has its own builder, signed as the item group `a-135.2.build`.
        let groups: Vec<(String, Vec<String>)> = vec![
            ("a-135.build".into(), vec!["kay".into()]),
            ("a-135.2.build".into(), vec!["ren".into()]),
            ("a-135.2.verdict".into(), vec!["kay".into()]),
        ];
        let group = |name: &str| groups.iter().find(|(g, _)| g == name).map(|(_, m)| m.as_slice());
        // The item form reads it.
        assert_eq!(
            item_role_group("A-135", 2, Role::Build).as_deref(),
            Some("a-135.2.build")
        );
        assert!(
            item_role_record("A-135", 2, group)
                .expect("a record")
                .holds("ren", Role::Build)
        );
        // An ask written `A-135.2` with no cell would read the same groups as its own. It has
        // no role group, so no record: default deny, with or without a cell.
        assert_eq!(role_group("A-135.2", Role::Build), None);
        assert_eq!(item_role_group("A-135.2", 1, Role::Build), None);
        assert_eq!(role_record("A-135.2", group), None);
        assert_eq!(item_role_record("a-135.2", 1, group), None);
        assert_eq!(role_group("a.007", Role::Qa), None);
        // A dot elsewhere, or letters after the last dot, is an ordinary ask.
        assert_eq!(role_group("a.2b", Role::Qa).as_deref(), Some("a.2b.qa"));
        assert_eq!(role_group("v1.2-x", Role::Qa).as_deref(), Some("v1.2-x.qa"));
        assert_eq!(role_group("a135", Role::Qa).as_deref(), Some("a135.qa"));
    }

    #[test]
    fn two_cells_of_one_ask_review_each_other() {
        // A-135 itself: kay builds cell 1 and reviews cell 2, ren the reverse. QA, the merge
        // request holder, the merger and the lead are signed once for the ask.
        let g = |n: &str, m: &[&str]| (n.to_string(), m.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let mut groups = vec![
            g("a-135.1.build", &["kay"]),
            g("a-135.1.verdict", &["ren"]),
            g("a-135.2.build", &["ren"]),
            g("a-135.2.verdict", &["kay"]),
            g("a-135.qa", &["gold"]),
            g("a-135.merge", &["merger"]),
            g("a-135.lead", &["lead"]),
        ];
        let read = |groups: &[(String, Vec<String>)], cell: u32| {
            item_role_record("A-135", cell, |n| {
                groups.iter().find(|(g, _)| g == n).map(|(_, m)| m.as_slice())
            })
        };
        let (c1, c2) = (read(&groups, 1).unwrap(), read(&groups, 2).unwrap());
        assert_eq!((c1.validate(), c2.validate()), (Ok(()), Ok(())));
        assert!(c1.holds("kay", Role::Build) && c1.holds("ren", Role::Verdict));
        assert!(c2.holds("ren", Role::Build) && c2.holds("kay", Role::Verdict));
        assert!(!c1.holds("ren", Role::Build) && !c2.holds("ren", Role::Verdict));
        // The ask-level roles reach every cell.
        assert!(c1.holds("gold", Role::Qa) && c2.holds("merger", Role::Merge) && c2.holds("lead", Role::Lead));
        // The check itself, per item: each builds on their own cell only.
        let on = |r: &RoleRecord, who: &'static str, typ: &'static str| {
            let v = View {
                roles: Some(r.clone()),
                ..View::default()
            };
            check(&msg(who, typ, Some(C1)), Some(&v))
        };
        assert_eq!(on(&c1, "kay", "build"), Ok(()));
        assert_eq!(on(&c2, "kay", "build"), Err(Reason::NotRoleForAsk));
        assert_eq!(on(&c2, "ren", "build"), Ok(()));
        assert_eq!(on(&c1, "ren", "build"), Err(Reason::NotRoleForAsk));
        // A cell with no groups of its own, and an ask not worked in cells, read the ask level:
        // here that names no builder and no reviewer.
        let c3 = read(&groups, 3).unwrap();
        assert!(!c3.holds("kay", Role::Build) && c3.holds("gold", Role::Qa));
        assert_eq!(read(&groups, 0), Some(c3));
        // The same people signed at the ask level would break the separation and grant nothing.
        let flat = vec![g("a-135.build", &["kay", "ren"]), g("a-135.verdict", &["kay", "ren"])];
        assert!(read(&flat, 1).unwrap().validate().is_err());
        // The separation is judged per item: a builder of cell 1 who is also its reviewer is refused
        // on cell 1, and cell 2 is not harmed.
        groups.push(g("a-135.1.qa", &["kay"]));
        assert!(read(&groups, 1).unwrap().validate().is_err());
        assert_eq!(read(&groups, 2).unwrap().validate(), Ok(()));
        // It is judged on the record as resolved: the QA holder signed for the ask may not be
        // the builder signed for a cell.
        groups.pop();
        groups.push(g("a-135.3.build", &["gold"]));
        assert!(read(&groups, 3).unwrap().validate().is_err());
        assert_eq!(read(&groups, 2).unwrap().validate(), Ok(()));
        // An item group narrows a role to other names on its cell only.
        groups.pop();
        groups.push(g("a-135.2.qa", &["tin"]));
        let c2 = read(&groups, 2).unwrap();
        assert!(c2.holds("tin", Role::Qa) && !c2.holds("gold", Role::Qa));
        assert!(read(&groups, 1).unwrap().holds("gold", Role::Qa));
        // It cannot remove the role: a group with no members is a retired group, the same as
        // no group, and the ask-level holder stands.
        groups.pop();
        groups.push(g("a-135.2.qa", &[]));
        assert!(read(&groups, 2).unwrap().holds("gold", Role::Qa));
        // Groups that are all empty are no record at all.
        let empty = [g("a-9.build", &[]), g("a-9.1.verdict", &[])];
        let none = item_role_record("a-9", 1, |n| {
            empty.iter().find(|(g, _)| g == n).map(|(_, m)| m.as_slice())
        });
        assert_eq!(none, None);
        // The item form must fit a group name; when it does not, the ask level stands.
        assert_eq!(
            item_role_group("A-135", 2, Role::Verdict).as_deref(),
            Some("a-135.2.verdict")
        );
        assert_eq!(
            item_role_group("A-135", 999, Role::Verdict).as_deref(),
            Some("a-135.999.verdict")
        );
        assert!(Role::ALL.iter().all(|r| item_role_group("a-135", 999, *r).is_some()));
        assert_eq!(item_role_group("a135-cell2", 2, Role::Verdict), None);
    }

    #[test]
    fn a_record_that_mixes_duties_grants_nothing() {
        let mut r = roles();
        r.roles.get_mut(&Role::Build).unwrap().insert("merger".into());
        assert!(r.validate().is_err());
        let v = View {
            roles: Some(r),
            ..View::default()
        };
        assert_eq!(
            check(&msg("merger", "merge_result", None), Some(&v)),
            Err(Reason::NoRoleRecord)
        );
        let mut r = roles();
        r.roles.get_mut(&Role::Verdict).unwrap().insert("builder".into());
        assert!(r.validate().is_err());
        // The lead's ruling of 11-17: every pair below is refused, whichever way it is written.
        for (who, also) in [
            ("builder", Role::Qa),
            ("reviewer", Role::Qa),
            ("qa", Role::Verdict),
            ("lead", Role::Build),
            ("builder", Role::Lead),
        ] {
            let mut r = roles();
            r.roles.entry(also).or_default().insert(who.into());
            assert!(r.validate().is_err(), "{who} also {also:?}");
        }
        // Holding two roles that do not judge each other is fine.
        let mut r = roles();
        r.roles.entry(Role::MergeRequest).or_default().insert("builder".into());
        r.roles.entry(Role::Lead).or_default().insert("reviewer".into());
        assert_eq!(r.validate(), Ok(()));
    }

    #[test]
    fn stale_commit_verdict() {
        // The item moved on to C2; a verdict on C1 is stale.
        let v = view(C2, &[]);
        assert_eq!(
            check(&msg("reviewer", "changes", Some(C1)), Some(&v)),
            Err(Reason::StaleCommitVerdict)
        );
        assert_eq!(
            check(&msg("qa", "qa_pass", Some(C1)), Some(&v)),
            Err(Reason::StaleCommitVerdict)
        );
        assert_eq!(check(&msg("reviewer", "changes", Some(C2)), Some(&v)), Ok(()));
        // Only the lead rules.
        assert_eq!(
            check(&msg("reviewer", "ruling", None), Some(&v)),
            Err(Reason::NotRoleForAsk)
        );
        // A verdict names its commit in full.
        assert_eq!(
            check(&msg("reviewer", "approve", None), Some(&v)),
            Err(Reason::NoCommitId)
        );
        assert_eq!(
            check(&msg("reviewer", "changes", Some("2222222")), Some(&v)),
            Err(Reason::NoCommitId)
        );
    }

    #[test]
    fn merge_request_needs_approve_and_qa_pass_for_that_commit() {
        let m = msg("builder", "merge_request", Some(C2));
        assert_eq!(check(&m, Some(&view(C2, &[]))), Err(Reason::NoApproveForCommit));
        // Both verdicts exist, but for the older commit.
        let old = view(C2, &[("reviewer", C1, Finding::Approve), ("qa", C1, Finding::QaPass)]);
        assert_eq!(check(&m, Some(&old)), Err(Reason::NoApproveForCommit));
        // Same first 39 digits, different commit: exact means all 40.
        let near = format!("{}3", &C2[..39]);
        let close = view(
            C2,
            &[("reviewer", &near, Finding::Approve), ("qa", &near, Finding::QaPass)],
        );
        assert_eq!(check(&m, Some(&close)), Err(Reason::NoApproveForCommit));
        let half = view(C2, &[("reviewer", C2, Finding::Approve)]);
        assert_eq!(check(&m, Some(&half)), Err(Reason::NoQaPassForCommit));
        // An approval from someone who does not hold the verdict role does not count.
        let wrong = view(C2, &[("stranger", C2, Finding::Approve), ("qa", C2, Finding::QaPass)]);
        assert_eq!(check(&m, Some(&wrong)), Err(Reason::NoApproveForCommit));
        let both = view(C2, &[("reviewer", C2, Finding::Approve), ("qa", C2, Finding::QaPass)]);
        assert_eq!(check(&m, Some(&both)), Ok(()));
    }

    #[test]
    fn third_round_needs_a_lead_ruling() {
        let two = [("reviewer", C1, Finding::Changes), ("reviewer", C2, Finding::Changes)];
        let mut v = view(C2, &two);
        assert_eq!(v.rounds(), 2);
        assert_eq!(
            check(&msg("builder", "build", Some(C1)), Some(&v)),
            Err(Reason::ThirdRoundNoRuling)
        );
        assert_eq!(
            check(&msg("reviewer", "changes", Some(C2)), Some(&v)),
            Err(Reason::ThirdRoundNoRuling)
        );
        // QA verdicts are not review rounds.
        assert_eq!(check(&msg("qa", "qa_pass", Some(C2)), Some(&v)), Ok(()));
        v.rulings = 1;
        assert_eq!(check(&msg("builder", "build", Some(C1)), Some(&v)), Ok(()));
        assert_eq!(check(&msg("reviewer", "changes", Some(C2)), Some(&v)), Ok(()));
        // One round is fine without a ruling.
        let one = view(C2, &two[..1]);
        assert_eq!(check(&msg("reviewer", "changes", Some(C2)), Some(&one)), Ok(()));
    }

    #[test]
    fn warn_mode_delivers_and_reports() {
        let v = view(C1, &[]);
        let bad = msg("merger", "build", Some(C1));
        let warn = decide(Mode::Warn, &bad, Some(&v));
        assert_eq!(warn, Outcome::WouldDeny(Reason::NotRoleForAsk));
        assert!(warn.delivered());
        let enforce = decide(Mode::Enforce, &bad, Some(&v));
        assert_eq!(enforce, Outcome::Deny(Reason::NotRoleForAsk));
        assert!(!enforce.delivered());
        // Records unreadable: warn still delivers, enforce fails closed.
        assert!(decide(Mode::Warn, &bad, None).delivered());
        assert_eq!(
            decide(Mode::Enforce, &bad, None),
            Outcome::Deny(Reason::CheckUnavailable)
        );
        let good = msg("builder", "build", Some(C1));
        assert_eq!(decide(Mode::Enforce, &good, Some(&v)), Outcome::Allow);
    }
}
