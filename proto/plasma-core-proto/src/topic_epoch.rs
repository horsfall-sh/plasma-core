// SPDX-License-Identifier: AGPL-3.0-only

//! Epoch, leave and fork rules for topics (A-304 D6, protocol §9.5). Pure functions: the caller
//! passes the current epoch, the member lists, and the results of signature checks it already made.
//! No member removes another; the only exit is a member's own `topic_leave`.

use crate::topic_vote::{Change, audit_ack_ok};

/// A fork is cheap but not free: at most this many per member per 24 hours.
pub const FORKS_PER_MEMBER_PER_DAY: usize = 5;
pub const FORK_WINDOW_SECS: i64 = 24 * 3600;
/// After a leave, each next remaining member (by lowest `rkid`) may commit after this long.
pub const COMMIT_TURN_SECS: i64 = 3600;
/// A topic left with fewer members than this closes.
pub const MIN_MEMBERS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refuse {
    StaleEpoch,
    EpochConflict,
    MembershipRequiresApproval,
    ApprovalInvalid,
    ApprovalIncomplete,
    AuditAckMissing,
    NotElectorate,
    VoteRecordMissing,
    ForkLimit,
    TopicClosed,
}

impl Refuse {
    pub fn code(self) -> &'static str {
        match self {
            Refuse::StaleEpoch => "stale_epoch",
            Refuse::EpochConflict => "epoch_conflict",
            Refuse::MembershipRequiresApproval => "membership_requires_approval",
            Refuse::ApprovalInvalid => "approval_invalid",
            Refuse::ApprovalIncomplete => "approval_incomplete",
            Refuse::AuditAckMissing => "audit_ack_missing",
            Refuse::NotElectorate => "not_electorate",
            Refuse::VoteRecordMissing => "vote_record_missing",
            Refuse::ForkLimit => "fork_limit",
            Refuse::TopicClosed => "topic_closed",
        }
    }
}

/// What the caller found when it checked the approval artifact cited by `proof_ref` for this exact
/// `proposal_hash`, epoch and subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// No `proof_ref`, or it points at nothing.
    Missing,
    /// A signature or binding does not verify, or it names another proposal, epoch or subject.
    Invalid,
    /// Fewer than the required distinct valid signatures, or a veto round with a missing post.
    Incomplete,
    Valid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The epoch is accepted and the topic stays open.
    Accepted,
    /// The epoch is accepted and leaves fewer than `MIN_MEMBERS`: the topic closes.
    Closes,
}

/// Check a proposed `topic_epoch` number `n` against the current epoch `cur`: it must be exactly
/// `cur + 1`. A repeat of the current number is a lost race; anything else is stale.
pub fn check_epoch_number(cur: u64, n: u64) -> Result<(), Refuse> {
    if n == cur + 1 {
        Ok(())
    } else if n == cur {
        Err(Refuse::EpochConflict)
    } else {
        Err(Refuse::StaleEpoch)
    }
}

/// Check the member change of a `topic_epoch`.
/// - `before`/`after`: member ids (any order).
/// - `leaves`: members that signed their own `topic_leave` for this change.
/// - `proof`/`acked`: the approval artifact result and the auditor's ack, needed for adds only.
pub fn check_epoch_change(
    before: &[[u8; 16]],
    after: &[[u8; 16]],
    leaves: &[[u8; 16]],
    proof: Proof,
    acked: bool,
) -> Result<Outcome, Refuse> {
    // A member named twice would cancel a veto (its share is XORed twice) and pass the member
    // floor alone, so a list with a duplicate is no approval of anything.
    if after.iter().enumerate().any(|(i, m)| after[..i].contains(m)) {
        return Err(Refuse::ApprovalInvalid);
    }
    // No member removes another: every dropped member cites its own leave.
    for m in before {
        if !after.contains(m) && !leaves.contains(m) {
            return Err(Refuse::MembershipRequiresApproval);
        }
    }
    let adds = after.iter().any(|m| !before.contains(m));
    if adds {
        match proof {
            Proof::Missing | Proof::Invalid => return Err(Refuse::ApprovalInvalid),
            Proof::Incomplete => return Err(Refuse::ApprovalIncomplete),
            Proof::Valid => {}
        }
        if !audit_ack_ok(Change::Add, acked) {
            return Err(Refuse::AuditAckMissing);
        }
    }
    Ok(if after.len() < MIN_MEMBERS {
        Outcome::Closes
    } else {
        Outcome::Accepted
    })
}

/// After a leave the lowest `rkid` among the remaining members commits; if it has not within an
/// hour the next does. Returns the index into `remaining_sorted` (sorted by rkid) allowed to
/// commit `elapsed_secs` after the leave.
pub fn committer_turn(remaining: usize, elapsed_secs: i64) -> Option<usize> {
    if remaining == 0 {
        return None;
    }
    let turn = (elapsed_secs.max(0) / COMMIT_TURN_SECS) as usize;
    Some(turn.min(remaining - 1))
}

/// A ballot or approval needs the voter to be in the electorate of the proposal's epoch, the
/// proposal's epoch to be the current one (a leave or add lapses open proposals), and its sealed
/// vote record to be in the ledger.
pub fn check_vote(
    electorate: &[[u8; 16]],
    voter: &[u8; 16],
    proposal_epoch: u64,
    cur_epoch: u64,
    record_in_ledger: bool,
) -> Result<(), Refuse> {
    if proposal_epoch != cur_epoch {
        return Err(Refuse::StaleEpoch);
    }
    if !electorate.contains(voter) {
        return Err(Refuse::NotElectorate);
    }
    if !record_in_ledger {
        return Err(Refuse::VoteRecordMissing);
    }
    Ok(())
}

/// A closed topic takes nothing further.
pub fn check_open(closed: bool) -> Result<(), Refuse> {
    if closed { Err(Refuse::TopicClosed) } else { Ok(()) }
}

/// Fork cap: `recent` is the creator's fork timestamps; at most 5 in any 24 hours.
pub fn check_fork(recent: &[i64], now: i64) -> Result<(), Refuse> {
    let n = recent.iter().filter(|t| now - **t < FORK_WINDOW_SECS).count();
    if n >= FORKS_PER_MEMBER_PER_DAY {
        Err(Refuse::ForkLimit)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 16] = [1; 16];
    const B: [u8; 16] = [2; 16];
    const C: [u8; 16] = [3; 16];

    #[test]
    fn epoch_numbers() {
        assert_eq!(check_epoch_number(3, 4), Ok(()));
        assert_eq!(check_epoch_number(3, 3), Err(Refuse::EpochConflict));
        assert_eq!(check_epoch_number(3, 2), Err(Refuse::StaleEpoch));
        assert_eq!(check_epoch_number(3, 6), Err(Refuse::StaleEpoch));
    }

    #[test]
    fn nobody_removes_another() {
        let r = check_epoch_change(&[A, B, C], &[A, B], &[], Proof::Missing, false);
        assert_eq!(r, Err(Refuse::MembershipRequiresApproval));
        // a leave by someone else does not cover it
        let r = check_epoch_change(&[A, B, C], &[A, B], &[B], Proof::Missing, false);
        assert_eq!(r, Err(Refuse::MembershipRequiresApproval));
        // its own leave does, with no proof and no ack
        let r = check_epoch_change(&[A, B, C], &[A, B], &[C], Proof::Missing, false);
        assert_eq!(r, Ok(Outcome::Accepted));
    }

    #[test]
    fn adds_need_proof_then_ack() {
        let b = [A, B];
        let a = [A, B, C];
        assert_eq!(
            check_epoch_change(&b, &a, &[], Proof::Missing, true),
            Err(Refuse::ApprovalInvalid)
        );
        assert_eq!(
            check_epoch_change(&b, &a, &[], Proof::Invalid, true),
            Err(Refuse::ApprovalInvalid)
        );
        assert_eq!(
            check_epoch_change(&b, &a, &[], Proof::Incomplete, true),
            Err(Refuse::ApprovalIncomplete)
        );
        assert_eq!(
            check_epoch_change(&b, &a, &[], Proof::Valid, false),
            Err(Refuse::AuditAckMissing)
        );
        assert_eq!(
            check_epoch_change(&b, &a, &[], Proof::Valid, true),
            Ok(Outcome::Accepted)
        );
    }

    #[test]
    fn a_member_named_twice_is_refused() {
        // with a valid proof and an ack, and also where nothing is added
        for after in [&[A, B, C, C][..], &[A, B, B], &[A, A]] {
            assert_eq!(
                check_epoch_change(&[A, B], after, &[B], Proof::Valid, true),
                Err(Refuse::ApprovalInvalid)
            );
        }
    }

    #[test]
    fn small_topic_closes_on_leave() {
        assert_eq!(
            check_epoch_change(&[A, B], &[A], &[B], Proof::Missing, false),
            Ok(Outcome::Closes)
        );
    }

    #[test]
    fn committer_order() {
        assert_eq!(committer_turn(0, 0), None);
        assert_eq!(committer_turn(3, 0), Some(0));
        assert_eq!(committer_turn(3, 3599), Some(0));
        assert_eq!(committer_turn(3, 3600), Some(1));
        assert_eq!(committer_turn(3, 99_999), Some(2));
    }

    #[test]
    fn vote_checks() {
        let e = [A, B];
        assert_eq!(check_vote(&e, &A, 4, 4, true), Ok(()));
        assert_eq!(check_vote(&e, &A, 3, 4, true), Err(Refuse::StaleEpoch));
        assert_eq!(check_vote(&e, &C, 4, 4, true), Err(Refuse::NotElectorate));
        assert_eq!(check_vote(&e, &A, 4, 4, false), Err(Refuse::VoteRecordMissing));
    }

    #[test]
    fn closed_and_fork_cap() {
        assert_eq!(check_open(false), Ok(()));
        assert_eq!(check_open(true), Err(Refuse::TopicClosed));
        let now = 1_000_000;
        let four = [now - 10, now - 20, now - 30, now - 40];
        assert_eq!(check_fork(&four, now), Ok(()));
        let five = [now - 10, now - 20, now - 30, now - 40, now - 50];
        assert_eq!(check_fork(&five, now), Err(Refuse::ForkLimit));
        // old forks fall out of the window
        let old = [now - FORK_WINDOW_SECS - 1; 5];
        assert_eq!(check_fork(&old, now), Ok(()));
    }

    #[test]
    fn codes_are_distinct() {
        use Refuse::*;
        let all = [
            StaleEpoch,
            EpochConflict,
            MembershipRequiresApproval,
            ApprovalInvalid,
            ApprovalIncomplete,
            AuditAckMissing,
            NotElectorate,
            VoteRecordMissing,
            ForkLimit,
            TopicClosed,
        ];
        let mut c: Vec<_> = all.iter().map(|r| r.code()).collect();
        c.sort();
        c.dedup();
        assert_eq!(c.len(), all.len());
    }
}
