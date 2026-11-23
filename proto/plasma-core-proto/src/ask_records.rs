// SPDX-License-Identifier: AGPL-3.0-only

//! The records behind the role check (A-135 cell 2): what the check reads and writes for one
//! message, as plain keys and bytes.
//!
//! The bus keeps the store. A record is put once: a key is written one time and never changes,
//! and the store cannot be listed. So every key is named from the message itself, and the check
//! reads at most [`MAX_KEYS`] of them.
//!
//! An item is one cell of an ask. Its keys, with `<item>` = `<ask in lower case>/<cell>`:
//!
//! | key | bytes | written when |
//! |---|---|---|
//! | `<item>/b/<round>` | the commit id | a build is accepted |
//! | `<item>/v/<round>` | `approve` or `changes`, the commit id, the sender | a review verdict is accepted |
//! | `<item>/a/<commit>` | the sender | an approval is accepted |
//! | `<item>/qp/<commit>` | the sender | a QA pass is accepted |
//! | `<item>/qf/<commit>` | the sender | a QA fail is accepted |
//! | `<item>/r/<round>` | the sender | a lead ruling that opens that round is accepted |
//!
//! A round holds one build and one review verdict. The `round` a message names is a claim: it
//! says where to look, and the records decide. Round `n` is the open round only when round
//! `n - 1` has its verdict and round `n` has none. A build is the latest when no later round has
//! one. Because a verdict is written only for the build of its round, and a build of round `n`
//! only after the verdict of round `n - 1`, one record of round `n - 1` proves every round
//! before it.
//!
//! Every verdict, for review or for QA, names the round its commit was built in, and is taken
//! only while no later round has a build. A merge request names that round too. It is allowed
//! when the commit is the round's build, no later round has a build, the round's written
//! verdict is an approve of the commit by a holder of the verdict role, a QA pass is recorded
//! for the commit and no QA fail is. So an approve that lost its round to a changes sent at
//! the same moment merges nothing, and a QA fail withdraws a QA pass whichever came first.
//!
//! Three things follow, and are meant:
//!
//! - A QA fail is final for its commit id. Records are kept by commit and cannot be deleted,
//!   so a fail sent in error is not taken back and a later round with the same commit stays
//!   refused. The cure is a new commit.
//! - The approver's role is read from the role record as it is now. An approver who has left
//!   the verdict group since approves nothing, although no record of the item changed.
//! - A commit whose approve and QA pass were recorded before its build was (records that
//!   begin mid-flight) has no build record: its merge request is refused until the build is
//!   sent again.
//!
//! Known limit: the check reads and then allows. A QA fail or a later build that lands
//! between a merge request's read and the merge itself is not seen, and a merge result reads
//! nothing.
//!
//! The sender in a record is the caller the bus authenticated, never a name from the message.

use crate::ask_roles::{
    Ctx, FREE_ROUNDS, Finding, Reason, Role, RoleRecord, VerdictRecord, View, WorkType, check, item_role_record,
    role_group, valid_commit,
};

/// The most keys one message reads or writes (the hook contract's limit).
pub const MAX_KEYS: usize = 8;
/// The highest round a message may name.
pub const MAX_ROUND: u32 = 99;
/// The highest cell number.
pub const MAX_CELL: u32 = 999;

/// One stored record as the bus read it: the key, and its bytes if it exists.
pub type Have = (String, Option<Vec<u8>>);

/// Where a message says it belongs. All three are as sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place<'a> {
    pub ask: Option<&'a str>,
    /// `None`: the ask is not worked in cells; the item is cell 0.
    pub cell: Option<&'a str>,
    /// `None` reads as round 1.
    pub round: Option<&'a str>,
}

/// A decimal number from 1 to `max`, written without a sign or a leading zero.
fn number(s: &str, max: u32) -> Option<u32> {
    if s.is_empty() || s.len() > 3 || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|n| *n <= max)
}

/// The signed role record for the item a message names: the cell's own role groups first, the
/// ask's for the rest (see [`item_role_record`]). A cell that is not a number in range names no
/// item; the ask-level record is read and [`judge`] then refuses the message for its place.
pub fn role_record_at<'a>(place: &Place<'_>, group: impl Fn(&str) -> Option<&'a [String]>) -> Option<RoleRecord> {
    let cell = place.cell.and_then(|c| number(c, MAX_CELL)).unwrap_or(0);
    item_role_record(place.ask?, cell, group)
}

/// The item and the round a message names. `None` when the ask can have no role record, or
/// the cell or the round is not a number in range.
fn item(place: &Place<'_>) -> Option<(String, u32)> {
    let ask = place.ask?;
    // The ask must fit a role group name, so it is short and holds no `/`.
    role_group(ask, Role::Verdict)?;
    let cell = match place.cell {
        None => 0,
        Some(c) => number(c, MAX_CELL)?,
    };
    let round = match place.round {
        None => 1,
        Some(r) => number(r, MAX_ROUND)?,
    };
    Some((format!("{}/{}", ask.to_ascii_lowercase(), cell), round))
}

fn key(item: &str, what: &str, id: impl std::fmt::Display) -> String {
    format!("{item}/{what}/{id}")
}

fn work(ctx: &Ctx<'_>) -> Option<WorkType> {
    ctx.work_type.and_then(WorkType::parse)
}

/// The record keys the check wants read for this message, at most [`MAX_KEYS`].
pub fn wants(ctx: &Ctx<'_>, place: &Place<'_>) -> Vec<String> {
    let (Some(work), Some((item, round))) = (work(ctx), item(place)) else {
        return vec![];
    };
    let commit = ctx.commit.filter(|c| valid_commit(c));
    let mut keys = vec![];
    match work {
        WorkType::Build => {
            keys.push(key(&item, "b", round));
            keys.push(key(&item, "v", round));
            if round > 1 {
                keys.push(key(&item, "v", round - 1));
            }
        }
        WorkType::Approve | WorkType::Changes => {
            keys.push(key(&item, "b", round));
            keys.push(key(&item, "b", round + 1));
            keys.push(key(&item, "v", round));
        }
        WorkType::QaPass | WorkType::QaFail => {
            keys.push(key(&item, "b", round));
            keys.push(key(&item, "b", round + 1));
        }
        WorkType::MergeRequest => {
            keys.push(key(&item, "b", round));
            keys.push(key(&item, "b", round + 1));
            keys.push(key(&item, "v", round));
            if let Some(c) = commit {
                keys.push(key(&item, "a", c));
                keys.push(key(&item, "qp", c));
                keys.push(key(&item, "qf", c));
            }
        }
        WorkType::Review | WorkType::MergeResult | WorkType::ApplyResult | WorkType::Ruling => {}
    }
    let judged = matches!(work, WorkType::Build | WorkType::Approve | WorkType::Changes);
    if judged && round as usize > FREE_ROUNDS {
        keys.push(key(&item, "r", round));
    }
    keys
}

/// The answers to [`wants`], looked up by key. `Err` when a wanted key has no answer at all:
/// the read was cut short, so the check cannot decide.
struct Answers<'a>(&'a [Have]);

impl Answers<'_> {
    fn get(&self, key: &str) -> Result<Option<&[u8]>, Reason> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_deref())
            .ok_or(Reason::CheckUnavailable)
    }

    fn text(&self, key: &str) -> Result<Option<String>, Reason> {
        Ok(self.get(key)?.map(|b| String::from_utf8_lossy(b).into_owned()))
    }
}

fn verdict_bytes(work: WorkType, commit: &str, sender: &str) -> Vec<u8> {
    format!("{} {commit} {sender}", work.as_str()).into_bytes()
}

/// Decide one message from the ask's role record and the stored records. `Ok` is allow.
///
/// `roles` is the ask's signed role record, `None` when there is none. `have` answers
/// [`wants`]; `None` when the records could not be read, and the check fails closed.
pub fn judge(
    ctx: &Ctx<'_>,
    place: &Place<'_>,
    roles: Option<&RoleRecord>,
    have: Option<&[Have]>,
) -> Result<(), Reason> {
    let Some(work) = work(ctx) else {
        // Not a type this check judges: the pure rule says what happens to it.
        return check(ctx, Some(&View::default()));
    };
    let have = Answers(have.ok_or(Reason::CheckUnavailable)?);
    let mut view = View {
        roles: roles.cloned(),
        ..View::default()
    };
    let Some((item, round)) = item(place) else {
        // No item to look under. With no role record that is the reason; with one, the cell
        // or the round is not a number.
        check(ctx, Some(&view))?;
        return Err(Reason::RoundMismatch);
    };
    let reads_build = matches!(
        work,
        WorkType::Build
            | WorkType::Approve
            | WorkType::Changes
            | WorkType::QaPass
            | WorkType::QaFail
            | WorkType::MergeRequest
    );
    let (mut build, mut next_build) = (None, None);
    if reads_build {
        build = have.text(&key(&item, "b", round))?;
        if work != WorkType::Build {
            next_build = have.text(&key(&item, "b", round + 1))?;
        }
    }
    let judged = matches!(work, WorkType::Build | WorkType::Approve | WorkType::Changes);
    let verdict = if judged || work == WorkType::MergeRequest {
        have.get(&key(&item, "v", round))?
    } else {
        None
    };
    if judged {
        view.rounds_before = round as usize - 1;
        if round as usize > FREE_ROUNDS && have.get(&key(&item, "r", round))?.is_some() {
            view.rulings = round as usize - FREE_ROUNDS;
        }
    }
    match work {
        WorkType::MergeRequest => {
            if let Some(c) = ctx.commit.filter(|c| valid_commit(c)) {
                for (what, finding) in [("a", Finding::Approve), ("qp", Finding::QaPass)] {
                    if let Some(by) = have.text(&key(&item, what, c))? {
                        view.verdicts.push(VerdictRecord {
                            by,
                            commit: c.to_string(),
                            finding,
                        });
                    }
                }
            }
        }
        // The latest build: a later round's if there is one, else this round's.
        _ => view.head = next_build.clone().or(build.clone()),
    }
    check(ctx, Some(&view))?;
    // The rules passed. Now the round the message names must be the open one.
    let commit = ctx.commit.unwrap_or_default();
    match work {
        WorkType::Build => {
            let earlier_done = round == 1 || have.get(&key(&item, "v", round - 1))?.is_some();
            let free = build.as_deref().is_none_or(|b| b == commit);
            if !earlier_done || verdict.is_some() || !free {
                return Err(Reason::RoundMismatch);
            }
        }
        // A second, different verdict in the same round would change a written record.
        WorkType::Approve | WorkType::Changes
            if verdict.is_some_and(|v| v != verdict_bytes(work, commit, ctx.sender)) =>
        {
            return Err(Reason::RoundMismatch);
        }
        // The commit is the build of a later round than the one named. A review verdict is
        // stopped above by the named round's written verdict; a QA verdict has no record of
        // its own per round, so without this a QA holder could name round 1 and pass the
        // round 2 build after round 3 had replaced it.
        WorkType::Approve | WorkType::Changes | WorkType::QaPass | WorkType::QaFail if next_build.is_some() => {
            return Err(Reason::RoundMismatch);
        }
        // An approve and a QA pass exist for the commit. The request must also name the round
        // the commit was built in, and that round must still stand as approved.
        WorkType::MergeRequest => {
            if build.as_deref() != Some(commit) {
                return Err(Reason::RoundMismatch);
            }
            // A later build replaced the commit: its verdicts are for a stale commit.
            if next_build.is_some() {
                return Err(Reason::StaleCommitVerdict);
            }
            // The round's one written verdict decides. An approve and a changes sent at the
            // same moment can both pass the check above; only the first is the round's
            // verdict, and a changes that won leaves the approve record without effect.
            let approve = format!("{} {commit} ", WorkType::Approve.as_str());
            let approved = verdict
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(|v| v.strip_prefix(&approve))
                .is_some_and(|by| roles.is_some_and(|r| r.holds(by, Role::Verdict)));
            if !approved {
                return Err(Reason::NoApproveForCommit);
            }
            // A QA fail for the commit withdraws its QA pass, whichever came first.
            if have.get(&key(&item, "qf", commit))?.is_some() {
                return Err(Reason::NoQaPassForCommit);
            }
        }
        _ => {}
    }
    Ok(())
}

/// The records to write once the message is accepted, at most [`MAX_KEYS`]. Call it only for
/// a message [`judge`] allowed. Writing a key that exists changes nothing.
pub fn writes(ctx: &Ctx<'_>, place: &Place<'_>) -> Vec<(String, Vec<u8>)> {
    let (Some(work), Some((item, round))) = (work(ctx), item(place)) else {
        return vec![];
    };
    let by = ctx.sender.as_bytes().to_vec();
    let commit = ctx.commit.filter(|c| valid_commit(c));
    match (work, commit) {
        (WorkType::Build, Some(c)) => vec![(key(&item, "b", round), c.as_bytes().to_vec())],
        (WorkType::Approve, Some(c)) => vec![
            (key(&item, "v", round), verdict_bytes(work, c, ctx.sender)),
            (key(&item, "a", c), by),
        ],
        (WorkType::Changes, Some(c)) => vec![(key(&item, "v", round), verdict_bytes(work, c, ctx.sender))],
        (WorkType::QaPass, Some(c)) => vec![(key(&item, "qp", c), by)],
        (WorkType::QaFail, Some(c)) => vec![(key(&item, "qf", c), by)],
        (WorkType::Ruling, _) => vec![(key(&item, "r", round), by)],
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    const C1: &str = "1111111111111111111111111111111111111111";
    const C2: &str = "2222222222222222222222222222222222222222";
    const C3: &str = "3333333333333333333333333333333333333333";

    fn roles() -> RoleRecord {
        let set = |who: &[&str]| who.iter().map(|w| w.to_string()).collect::<BTreeSet<_>>();
        RoleRecord {
            roles: BTreeMap::from([
                (Role::Build, set(&["builder"])),
                (Role::Review, set(&["builder"])),
                (Role::Verdict, set(&["reviewer"])),
                (Role::Qa, set(&["qa"])),
                (Role::MergeRequest, set(&["builder"])),
                (Role::Merge, set(&["merger"])),
                (Role::Lead, set(&["lead"])),
            ]),
        }
    }

    /// The bus side, in memory: read what the check wants, judge, write on allow. Put-once.
    #[derive(Default)]
    struct Bus {
        store: BTreeMap<String, Vec<u8>>,
        cell: Option<&'static str>,
    }

    impl Bus {
        fn send(&mut self, sender: &str, work: &str, commit: Option<&str>, round: Option<&str>) -> Result<(), Reason> {
            let ctx = Ctx {
                sender,
                is_work: true,
                work_type: Some(work),
                commit,
            };
            let place = Place {
                ask: Some("A-135"),
                cell: self.cell,
                round,
            };
            let keys = wants(&ctx, &place);
            assert!(keys.len() <= MAX_KEYS);
            assert!(keys.iter().all(|k| k.len() <= 128), "{keys:?}");
            let have: Vec<Have> = keys
                .into_iter()
                .map(|k| (k.clone(), self.store.get(&k).cloned()))
                .collect();
            judge(&ctx, &place, Some(&roles()), Some(&have))?;
            let out = writes(&ctx, &place);
            assert!(out.len() <= MAX_KEYS);
            for (k, v) in out {
                assert!(k.len() <= 128 && v.len() <= 1024);
                self.store.entry(k).or_insert(v);
            }
            Ok(())
        }
    }

    #[test]
    fn allow_an_item_from_build_to_merge_request() {
        let mut bus = Bus::default();
        assert_eq!(bus.send("builder", "build", Some(C1), Some("1")), Ok(()));
        assert_eq!(bus.send("builder", "review", Some(C1), Some("1")), Ok(()));
        assert_eq!(bus.send("reviewer", "changes", Some(C1), Some("1")), Ok(()));
        assert_eq!(bus.send("builder", "build", Some(C2), Some("2")), Ok(()));
        assert_eq!(bus.send("reviewer", "approve", Some(C2), Some("2")), Ok(()));
        assert_eq!(bus.send("qa", "qa_pass", Some(C2), Some("2")), Ok(()));
        assert_eq!(bus.send("builder", "merge_request", Some(C2), Some("2")), Ok(()));
        assert_eq!(bus.send("merger", "merge_result", Some(C2), None), Ok(()));
        // The records name the item, the full commit id and the authenticated sender.
        assert_eq!(bus.store["a-135/0/b/2"], C2.as_bytes());
        assert_eq!(bus.store[&format!("a-135/0/a/{C2}")], b"reviewer");
        assert_eq!(bus.store["a-135/0/v/1"], format!("changes {C1} reviewer").as_bytes());
    }

    #[test]
    fn deny_with_reason() {
        let mut bus = Bus::default();
        assert_eq!(bus.send("merger", "build", Some(C1), None), Err(Reason::NotRoleForAsk));
        assert_eq!(
            bus.send("builder", "build", Some("abc123"), None),
            Err(Reason::NoCommitId)
        );
        assert_eq!(bus.send("builder", "build", Some(C1), None), Ok(()));
        // A refused message writes nothing.
        assert_eq!(
            bus.send("builder", "approve", Some(C1), None),
            Err(Reason::NotRoleForAsk)
        );
        assert_eq!(bus.store.len(), 1);
        // A merge request needs both verdicts, for exactly its commit.
        assert_eq!(
            bus.send("builder", "merge_request", Some(C1), None),
            Err(Reason::NoApproveForCommit)
        );
        assert_eq!(bus.send("reviewer", "approve", Some(C1), None), Ok(()));
        assert_eq!(
            bus.send("builder", "merge_request", Some(C1), None),
            Err(Reason::NoQaPassForCommit)
        );
        assert_eq!(bus.send("qa", "qa_pass", Some(C1), None), Ok(()));
        assert_eq!(
            bus.send("builder", "merge_request", Some(C2), None),
            Err(Reason::NoApproveForCommit)
        );
        assert_eq!(bus.send("builder", "merge_request", Some(C1), None), Ok(()));
        // Default deny: no role record for the ask.
        let ctx = Ctx {
            sender: "builder",
            is_work: true,
            work_type: Some("build"),
            commit: Some(C1),
        };
        let place = Place {
            ask: Some("A-999"),
            cell: None,
            round: None,
        };
        let have: Vec<Have> = wants(&ctx, &place).into_iter().map(|k| (k, None)).collect();
        assert_eq!(judge(&ctx, &place, None, Some(&have)), Err(Reason::NoRoleRecord));
    }

    #[test]
    fn an_ask_that_ends_in_a_cell_number_is_denied_with_a_reason() {
        // The groups of cell 2 of A-135. A message that names the ask `A-135.2` and no cell
        // must not be judged by them.
        let groups: Vec<(String, Vec<String>)> = vec![
            ("a-135.2.build".into(), vec!["builder".into()]),
            ("a-135.2.verdict".into(), vec!["reviewer".into()]),
        ];
        let group = |name: &str| groups.iter().find(|(g, _)| g == name).map(|(_, m)| m.as_slice());
        let ctx = Ctx {
            sender: "builder",
            is_work: true,
            work_type: Some("build"),
            commit: Some(C1),
        };
        let item = Place {
            ask: Some("A-135"),
            cell: Some("2"),
            round: None,
        };
        let roles = role_record_at(&item, group);
        assert!(roles.is_some());
        let have: Vec<Have> = wants(&ctx, &item).into_iter().map(|k| (k, None)).collect();
        assert_eq!(judge(&ctx, &item, roles.as_ref(), Some(&have)), Ok(()));

        let dotted = Place {
            ask: Some("A-135.2"),
            cell: None,
            round: None,
        };
        let roles = role_record_at(&dotted, group);
        assert_eq!(roles, None);
        assert!(wants(&ctx, &dotted).is_empty());
        assert_eq!(
            judge(&ctx, &dotted, roles.as_ref(), Some(&[])),
            Err(Reason::NoRoleRecord)
        );
        assert!(writes(&ctx, &dotted).is_empty());
    }

    #[test]
    fn stale_commit_verdict() {
        let mut bus = Bus::default();
        bus.send("builder", "build", Some(C1), Some("1")).unwrap();
        // A verdict names the build of its round, by its full id.
        assert_eq!(
            bus.send("reviewer", "approve", Some(C2), Some("1")),
            Err(Reason::StaleCommitVerdict)
        );
        assert_eq!(
            bus.send("reviewer", "approve", None, Some("1")),
            Err(Reason::NoCommitId)
        );
        // No build in the round named: nothing to give a verdict on.
        assert_eq!(
            bus.send("reviewer", "approve", Some(C1), Some("2")),
            Err(Reason::StaleCommitVerdict)
        );
        bus.send("reviewer", "changes", Some(C1), Some("1")).unwrap();
        bus.send("builder", "build", Some(C2), Some("2")).unwrap();
        // A newer build exists: verdicts on the old one are stale, for review and for QA.
        assert_eq!(
            bus.send("qa", "qa_pass", Some(C1), Some("1")),
            Err(Reason::StaleCommitVerdict)
        );
        assert_eq!(
            bus.send("qa", "qa_fail", Some(C1), Some("2")),
            Err(Reason::StaleCommitVerdict)
        );
        assert_eq!(bus.send("qa", "qa_pass", Some(C2), Some("2")), Ok(()));
        // An approval of the old build does not carry to the new one.
        assert_eq!(
            bus.send("builder", "merge_request", Some(C2), None),
            Err(Reason::NoApproveForCommit)
        );
    }

    #[test]
    fn a_qa_verdict_cannot_reach_a_replaced_build_through_an_earlier_round() {
        let mut bus = Bus::default();
        bus.send("builder", "build", Some(C1), Some("1")).unwrap();
        bus.send("reviewer", "changes", Some(C1), Some("1")).unwrap();
        bus.send("builder", "build", Some(C2), Some("2")).unwrap();
        bus.send("reviewer", "changes", Some(C2), Some("2")).unwrap();
        bus.send("lead", "ruling", None, Some("3")).unwrap();
        bus.send("builder", "build", Some(C3), Some("3")).unwrap();
        let before = bus.store.len();
        // Round 3 replaced the round 2 build. Naming round 1 shows the check only rounds 1
        // and 2, where the round 2 build looks like the latest.
        for verdict in ["qa_pass", "qa_fail"] {
            assert_eq!(
                bus.send("qa", verdict, Some(C2), Some("1")),
                Err(Reason::RoundMismatch),
                "{verdict}"
            );
            assert_eq!(
                bus.send("qa", verdict, Some(C2), Some("2")),
                Err(Reason::StaleCommitVerdict),
                "{verdict}"
            );
            // The latest build under an earlier round's name is refused as well.
            assert_eq!(
                bus.send("qa", verdict, Some(C3), Some("2")),
                Err(Reason::RoundMismatch),
                "{verdict}"
            );
        }
        assert_eq!(bus.store.len(), before);
        assert_eq!(bus.send("qa", "qa_pass", Some(C3), Some("3")), Ok(()));
    }

    #[test]
    fn a_merge_request_names_the_round_of_its_build_and_a_replaced_build_is_stale() {
        let mut bus = Bus::default();
        bus.send("builder", "build", Some(C1), Some("1")).unwrap();
        bus.send("reviewer", "changes", Some(C1), Some("1")).unwrap();
        bus.send("builder", "build", Some(C2), Some("2")).unwrap();
        bus.send("reviewer", "approve", Some(C2), Some("2")).unwrap();
        bus.send("qa", "qa_pass", Some(C2), Some("2")).unwrap();
        // The commit was built in round 2; no round named reads as round 1.
        assert_eq!(
            bus.send("builder", "merge_request", Some(C2), None),
            Err(Reason::RoundMismatch)
        );
        assert_eq!(
            bus.send("builder", "merge_request", Some(C2), Some("3")),
            Err(Reason::RoundMismatch)
        );
        assert_eq!(bus.send("builder", "merge_request", Some(C2), Some("2")), Ok(()));
        // A build in round 3 replaces it: the approve and the QA pass are for a stale commit.
        bus.send("lead", "ruling", None, Some("3")).unwrap();
        bus.send("builder", "build", Some(C3), Some("3")).unwrap();
        assert_eq!(
            bus.send("builder", "merge_request", Some(C2), Some("2")),
            Err(Reason::StaleCommitVerdict)
        );
    }

    #[test]
    fn an_approve_that_lost_the_round_to_a_changes_merges_nothing() {
        // An approve and a changes sent at the same moment both read an empty round and both
        // pass. Each writes; the round's verdict is put once, so one of them wins it, and the
        // approve still leaves its record for the commit.
        let mut bus = Bus::default();
        bus.send("builder", "build", Some(C1), Some("1")).unwrap();
        bus.store
            .insert("a-135/0/v/1".into(), format!("changes {C1} reviewer").into_bytes());
        bus.store.insert(format!("a-135/0/a/{C1}"), b"reviewer".to_vec());
        bus.send("qa", "qa_pass", Some(C1), Some("1")).unwrap();
        assert_eq!(
            bus.send("builder", "merge_request", Some(C1), Some("1")),
            Err(Reason::NoApproveForCommit)
        );
        // The same records with the approve as the round's verdict do merge.
        bus.store
            .insert("a-135/0/v/1".into(), format!("approve {C1} reviewer").into_bytes());
        assert_eq!(bus.send("builder", "merge_request", Some(C1), Some("1")), Ok(()));
        // The verdict of someone who does not hold the verdict role approves nothing.
        bus.store
            .insert("a-135/0/v/1".into(), format!("approve {C1} builder").into_bytes());
        assert_eq!(
            bus.send("builder", "merge_request", Some(C1), Some("1")),
            Err(Reason::NoApproveForCommit)
        );
    }

    #[test]
    fn an_approver_who_left_the_verdict_group_approves_nothing() {
        let mut bus = Bus::default();
        bus.send("builder", "build", Some(C1), Some("1")).unwrap();
        bus.send("reviewer", "approve", Some(C1), Some("1")).unwrap();
        bus.send("qa", "qa_pass", Some(C1), Some("1")).unwrap();
        let ctx = Ctx {
            sender: "builder",
            is_work: true,
            work_type: Some("merge_request"),
            commit: Some(C1),
        };
        let place = Place {
            ask: Some("A-135"),
            cell: None,
            round: Some("1"),
        };
        let have: Vec<Have> = wants(&ctx, &place)
            .into_iter()
            .map(|k| (k.clone(), bus.store.get(&k).cloned()))
            .collect();
        assert_eq!(judge(&ctx, &place, Some(&roles()), Some(&have)), Ok(()));
        // The same records, read after someone else took the verdict role.
        let mut now = roles();
        now.roles.insert(Role::Verdict, ["other".to_string()].into());
        assert_eq!(
            judge(&ctx, &place, Some(&now), Some(&have)),
            Err(Reason::NoApproveForCommit)
        );
    }

    #[test]
    fn a_qa_fail_withdraws_the_qa_pass_of_its_commit() {
        for order in [["qa_pass", "qa_fail"], ["qa_fail", "qa_pass"]] {
            let mut bus = Bus::default();
            bus.send("builder", "build", Some(C1), Some("1")).unwrap();
            bus.send("reviewer", "approve", Some(C1), Some("1")).unwrap();
            assert_eq!(bus.send("qa", order[0], Some(C1), Some("1")), Ok(()));
            assert_eq!(bus.send("qa", order[1], Some(C1), Some("1")), Ok(()));
            assert_eq!(
                bus.send("builder", "merge_request", Some(C1), Some("1")),
                Err(Reason::NoQaPassForCommit),
                "{order:?}"
            );
        }
    }

    #[test]
    fn third_round_needs_a_ruling() {
        let mut bus = Bus::default();
        bus.send("builder", "build", Some(C1), Some("1")).unwrap();
        bus.send("reviewer", "changes", Some(C1), Some("1")).unwrap();
        bus.send("builder", "build", Some(C2), Some("2")).unwrap();
        bus.send("reviewer", "changes", Some(C2), Some("2")).unwrap();
        assert_eq!(
            bus.send("builder", "build", Some(C3), Some("3")),
            Err(Reason::ThirdRoundNoRuling)
        );
        // Only the lead rules, and a ruling opens the one round it names.
        assert_eq!(
            bus.send("builder", "ruling", None, Some("3")),
            Err(Reason::NotRoleForAsk)
        );
        assert_eq!(bus.send("lead", "ruling", None, Some("3")), Ok(()));
        assert_eq!(bus.send("builder", "build", Some(C3), Some("3")), Ok(()));
        assert_eq!(bus.send("reviewer", "changes", Some(C3), Some("3")), Ok(()));
        assert_eq!(
            bus.send("builder", "build", Some(C1), Some("4")),
            Err(Reason::ThirdRoundNoRuling)
        );
    }

    #[test]
    fn the_round_named_is_a_claim_the_records_decide() {
        let mut bus = Bus::default();
        // Round 2 cannot open before round 1 has its verdict.
        assert_eq!(
            bus.send("builder", "build", Some(C1), Some("2")),
            Err(Reason::RoundMismatch)
        );
        // No round named reads as round 1.
        assert_eq!(bus.send("builder", "build", Some(C1), None), Ok(()));
        // The same build again changes nothing (a retry); a different one in the round is refused.
        assert_eq!(bus.send("builder", "build", Some(C1), Some("1")), Ok(()));
        assert_eq!(
            bus.send("builder", "build", Some(C2), Some("1")),
            Err(Reason::RoundMismatch)
        );
        assert_eq!(bus.send("reviewer", "changes", Some(C1), Some("1")), Ok(()));
        // The same verdict again is a retry; the other finding would change a written record.
        assert_eq!(bus.send("reviewer", "changes", Some(C1), Some("1")), Ok(()));
        assert_eq!(
            bus.send("reviewer", "approve", Some(C1), Some("1")),
            Err(Reason::RoundMismatch)
        );
        // A closed round takes no new build, and naming a low round does not reset the count.
        assert_eq!(
            bus.send("builder", "build", Some(C2), Some("1")),
            Err(Reason::RoundMismatch)
        );
        // A round or a cell that is not a plain number names no item.
        for bad in ["0", "02", "-1", "1000", "two", ""] {
            assert_eq!(
                bus.send("builder", "build", Some(C2), Some(bad)),
                Err(Reason::RoundMismatch),
                "{bad}"
            );
        }
        bus.cell = Some("x");
        assert_eq!(
            bus.send("builder", "build", Some(C2), Some("2")),
            Err(Reason::RoundMismatch)
        );
        // Each cell is its own item, with its own rounds.
        bus.cell = Some("2");
        assert_eq!(bus.send("builder", "build", Some(C2), Some("1")), Ok(()));
        assert_eq!(bus.store["a-135/2/b/1"], C2.as_bytes());
        assert_eq!(bus.store["a-135/0/b/1"], C1.as_bytes());
    }

    #[test]
    fn fails_closed_when_the_records_cannot_be_read() {
        let ctx = Ctx {
            sender: "reviewer",
            is_work: true,
            work_type: Some("approve"),
            commit: Some(C1),
        };
        let place = Place {
            ask: Some("A-135"),
            cell: Some("1"),
            round: Some("3"),
        };
        assert_eq!(judge(&ctx, &place, Some(&roles()), None), Err(Reason::CheckUnavailable));
        // An answer cut short is no answer.
        let mut have: Vec<Have> = wants(&ctx, &place).into_iter().map(|k| (k, None)).collect();
        assert_eq!(have.len(), 4);
        have.pop();
        assert_eq!(
            judge(&ctx, &place, Some(&roles()), Some(&have)),
            Err(Reason::CheckUnavailable)
        );
        // A message that is not judged needs no records and writes none.
        let note = Ctx {
            sender: "anyone",
            is_work: false,
            work_type: Some("bypass"),
            commit: None,
        };
        assert!(wants(&note, &place).is_empty());
        assert_eq!(judge(&note, &place, None, None), Ok(()));
        assert!(writes(&note, &place).is_empty());
    }
}
