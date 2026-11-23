// SPDX-License-Identifier: AGPL-3.0-only

//! Whether a space has an owner, entry by entry through the ledger (spaces spec §6 R2.4, §9.1).
//!
//! A space is **ownerless** when every `write` grant resolves to no live identity: reads go on,
//! and `ask` answers `no_owner`. The console works this out from the ledger alone, so the list
//! works when the space handler is down. The inputs, in ledger order: the space's record, the
//! group records its grants name, each identity's status, and, for a conversation, its `leave`
//! entries. Whether there is an owner at each point is the bus's own rule,
//! [`space_decision::has_owner`], not a second copy of it.
//!
//! The caller passes only entries whose chains it has verified. An entry it could not verify
//! is passed as [`Change::Unverified`]: from there on, ownership is not known, because a status
//! from an unverified chain neither sets nor clears the mark (the security reviewer's ruling, 11-15).
//!
//! A conversation is closed for good when every party that holds `write` has left it or has
//! been revoked: its parties are fixed (R2.4), and neither a `leave` nor a revoke is undone. A
//! conversation whose writers are only suspended is ownerless, as the bus answers it: a
//! reactivate repairs it. Any space is repaired by the first entry after which a `write` grant
//! resolves to a live identity again, which is the bus's live check (A-120 erratum 15): a new
//! space record version, a group record adding a live member, or a reactivate or recover.
//! This module reports the entry that did it, and the page shows that entry.
//!
//! Nothing here is shown yet. Section 9 wiring decides how the views use it.

use std::collections::{BTreeMap, BTreeSet};
use plasma_core_proto::space_decision::{self, Right, Space, Who};
use plasma_core_proto::space_record::SpaceRecord;
use plasma_core_proto::validate::IdentityStatus;

/// The class of a conversation, as the space record writes it (§2).
const CONVERSATION: &str = "conversation";

/// The ledger entry a change came from: what the page shows as "when and why".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct At {
    pub index: u64,
    /// The entry's hash, which the page shows beside its kind (A-120 erratum 15).
    pub hash: [u8; 32],
    pub ts: i64,
    pub op: String,
    pub subject: String,
    pub by: Vec<String>,
}

/// One verified entry that can change whether the space has an owner.
pub enum Change<'a> {
    /// A new version of the space's record.
    Record(&'a SpaceRecord),
    /// A group record: the role's whole member list from this entry on.
    Group { role: &'a str, members: &'a [String] },
    /// An identity's status after an entry on its subject chain (enrol, suspend, reactivate,
    /// revoke, and the rest), or after a ledger `security` entry that freezes it. Frozen is not
    /// live, and only a `recover` lifts it: the caller passes a reactivate of a frozen identity
    /// as `Frozen` still (A-120 erratum 15).
    Status { id: &'a str, status: IdentityStatus },
    /// A party left the conversation (a `leave` entry in the space's own log).
    Leave { id: &'a str },
    /// An entry on one of the inputs that the caller could not verify.
    Unverified,
}

/// Whether the space has an owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// A live identity that has not left holds `write`.
    Owned,
    /// No `write` grant resolves to a live identity: "ownerless, awaiting repair".
    Ownerless,
    /// A conversation every writer of which has left or been revoked: "closed for good".
    ClosedForGood,
    /// The record's grants cannot be read: a role it names has no group record, or an entry is
    /// malformed. The bus refuses every call then (R5), so it is not "ownerless" either.
    RecordUnreadable,
    /// An input chain could not be verified. Stays so: "ownership: not known from the ledger".
    NotKnown,
}

/// The space's ownership changed to `now` at entry `at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub at: At,
    pub now: Owner,
}

/// Every change of ownership, oldest first. Empty while the space has no record yet. The space's
/// ownership now is the last mark's.
pub fn marks<'a>(steps: impl IntoIterator<Item = (At, Change<'a>)>, auditors: &BTreeSet<String>) -> Vec<Mark> {
    let mut record: Option<&SpaceRecord> = None;
    let mut roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut live: BTreeSet<String> = BTreeSet::new();
    let mut leaves: BTreeSet<String> = BTreeSet::new();
    let mut revoked: BTreeSet<String> = BTreeSet::new();
    let mut marks: Vec<Mark> = Vec::new();

    for (at, change) in steps {
        let last = marks.last().map(|m| m.now);
        // Neither of these ever changes back.
        if matches!(last, Some(Owner::NotKnown | Owner::ClosedForGood)) {
            continue;
        }
        // As the bus counts them: an auditor identity is never live and never a role member.
        let counted = |id: &str| !auditors.contains(id);
        match change {
            Change::Record(r) => record = Some(r),
            Change::Group { role, members } => {
                let members = members.iter().filter(|m| counted(m)).cloned().collect();
                roles.insert(role.to_string(), members);
            }
            Change::Status { id, status } => {
                if status == IdentityStatus::Active && counted(id) {
                    live.insert(id.to_string());
                } else {
                    live.remove(id);
                }
                if status == IdentityStatus::Revoked {
                    revoked.insert(id.to_string());
                }
            }
            Change::Leave { id } => {
                leaves.insert(id.to_string());
            }
            Change::Unverified => {
                marks.push(Mark {
                    at,
                    now: Owner::NotKnown,
                });
                continue;
            }
        }
        let Some(record) = record else { continue };
        let now = owner(record, &roles, &live, &leaves, &revoked);
        if last != Some(now) {
            marks.push(Mark { at, now });
        }
    }
    marks
}

/// Whether the space with `record` has an owner, given the roles, the live identities, the
/// conversation's leaves and the revoked identities.
fn owner(
    record: &SpaceRecord,
    roles: &BTreeMap<String, BTreeSet<String>>,
    live: &BTreeSet<String>,
    leaves: &BTreeSet<String>,
    revoked: &BTreeSet<String>,
) -> Owner {
    let Some(parties) = record.grants() else {
        return Owner::RecordUnreadable;
    };
    let conversation = record.class == CONVERSATION;
    let space = Space {
        conversation,
        parties,
        indexer: record.indexer.clone(),
        leaves: leaves.clone(),
    };
    if !space_decision::readable(&space, roles) {
        Owner::RecordUnreadable
    } else if space_decision::has_owner(&space, roles, live) {
        Owner::Owned
    } else if conversation && no_writer_can_return(&space, revoked) {
        Owner::ClosedForGood
    } else {
        Owner::Ownerless
    }
}

/// Whether every party of a conversation that holds `write` has left or been revoked. A
/// conversation names identities only (§2). A role found there anyway counts as able to come
/// back, because a group record can add a live member to it.
fn no_writer_can_return(space: &Space, revoked: &BTreeSet<String>) -> bool {
    space
        .parties
        .iter()
        .filter(|(_, rights)| rights.contains(&Right::Write))
        .all(|(who, _)| matches!(who, Who::Id(id) if space.leaves.contains(id) || revoked.contains(id)))
}
