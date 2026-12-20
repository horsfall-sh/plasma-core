// SPDX-License-Identifier: AGPL-3.0-only

//! The console's ownership fold for a space (spaces spec §6 R2.4, §9.1): when a space becomes
//! ownerless, which entry repaired it, and the cases that are never repaired.

use plasma_core_console_verify::space_owner::{At, Change, Mark, Owner, marks};
use plasma_core_proto::path::Class;
use plasma_core_proto::space_decision::{self, Decision, Need, Right, Space, Tool, World};
use plasma_core_proto::space_record::SpaceRecord;
use plasma_core_proto::validate::IdentityStatus::{Active, Revoked, Suspended};
use std::collections::{BTreeMap, BTreeSet};

fn record(class: &str, parties: &[(&str, &[&str])]) -> SpaceRecord {
    SpaceRecord {
        class: class.into(),
        name: "qa".into(),
        parties: parties
            .iter()
            .map(|(who, rights)| (who.to_string(), rights.iter().map(|r| r.to_string()).collect()))
            .collect(),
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

fn at(index: u64, op: &str, subject: &str) -> At {
    At {
        index,
        hash: [index as u8; 32],
        ts: 1_800_000_000 + index as i64,
        op: op.into(),
        subject: subject.into(),
        by: vec!["admin-1".into(), "admin-2".into()],
    }
}

/// The marks as (index, op, ownership), which is what each test states.
fn seen(marks: &[Mark]) -> Vec<(u64, &str, Owner)> {
    marks.iter().map(|m| (m.at.index, m.at.op.as_str(), m.now)).collect()
}

fn no_auditors() -> BTreeSet<String> {
    BTreeSet::new()
}

#[test]
fn a_topic_whose_writers_are_all_removed_is_ownerless_until_a_live_member_is_added() {
    let topic = record("topic", &[("group:qa", &["read", "write"])]);
    let none: Vec<String> = vec![];
    let gina = vec!["gina".to_string()];
    let steps = vec![
        (
            at(1, "enrol", "gina"),
            Change::Status {
                id: "gina",
                status: Active,
            },
        ),
        (
            at(2, "group", "group:qa"),
            Change::Group {
                role: "qa",
                members: &gina,
            },
        ),
        (at(3, "space", "space:qa"), Change::Record(&topic)),
        (
            at(4, "group", "group:qa"),
            Change::Group {
                role: "qa",
                members: &none,
            },
        ),
        (
            at(5, "group", "group:qa"),
            Change::Group {
                role: "qa",
                members: &gina,
            },
        ),
    ];
    assert_eq!(
        seen(&marks(steps, &no_auditors())),
        [
            (3, "space", Owner::Owned),
            (4, "group", Owner::Ownerless),
            (5, "group", Owner::Owned)
        ]
    );
}

#[test]
fn every_writer_suspended_is_ownerless_and_a_reactivate_repairs_it() {
    let topic = record("topic", &[("group:qa", &["write"])]);
    let members = vec!["a".to_string(), "b".to_string()];
    let steps = vec![
        (
            at(1, "enrol", "a"),
            Change::Status {
                id: "a",
                status: Active,
            },
        ),
        (
            at(2, "enrol", "b"),
            Change::Status {
                id: "b",
                status: Active,
            },
        ),
        (
            at(3, "group", "group:qa"),
            Change::Group {
                role: "qa",
                members: &members,
            },
        ),
        (at(4, "space", "space:qa"), Change::Record(&topic)),
        (
            at(5, "suspend", "a"),
            Change::Status {
                id: "a",
                status: Suspended,
            },
        ),
        (
            at(6, "suspend", "b"),
            Change::Status {
                id: "b",
                status: Suspended,
            },
        ),
        (
            at(7, "reactivate", "b"),
            Change::Status {
                id: "b",
                status: Active,
            },
        ),
    ];
    // One writer suspended changes nothing: the mark is set at the last one, by that entry.
    assert_eq!(
        seen(&marks(steps, &no_auditors())),
        [
            (4, "space", Owner::Owned),
            (6, "suspend", Owner::Ownerless),
            (7, "reactivate", Owner::Owned)
        ]
    );
}

#[test]
fn a_revoked_owner_stays_gone_and_a_new_record_version_repairs_the_space() {
    let old = record("queue", &[("sara", &["read", "write"])]);
    let new = record("queue", &[("rachel", &["read", "write"])]);
    let steps = vec![
        (
            at(1, "enrol", "sara"),
            Change::Status {
                id: "sara",
                status: Active,
            },
        ),
        (
            at(2, "enrol", "rachel"),
            Change::Status {
                id: "rachel",
                status: Active,
            },
        ),
        (at(3, "space", "space:qa"), Change::Record(&old)),
        (
            at(4, "revoke", "sara"),
            Change::Status {
                id: "sara",
                status: Revoked,
            },
        ),
        (at(5, "space", "space:qa"), Change::Record(&new)),
    ];
    let got = marks(steps, &no_auditors());
    assert_eq!(
        seen(&got),
        [
            (3, "space", Owner::Owned),
            (4, "revoke", Owner::Ownerless),
            (5, "space", Owner::Owned)
        ]
    );
    // The page shows who signed the entry and when, for both the loss and the repair.
    assert_eq!(got[1].at, at(4, "revoke", "sara"));
    assert_eq!(got[2].at.by, ["admin-1", "admin-2"]);
}

#[test]
fn a_conversation_whose_last_writer_leaves_is_closed_for_good() {
    let talk = record("conversation", &[("a", &["read", "write"]), ("b", &["read", "write"])]);
    let steps = vec![
        (
            at(1, "enrol", "a"),
            Change::Status {
                id: "a",
                status: Active,
            },
        ),
        (
            at(2, "enrol", "b"),
            Change::Status {
                id: "b",
                status: Active,
            },
        ),
        (at(3, "space", "space:qa"), Change::Record(&talk)),
        (at(4, "leave", "a"), Change::Leave { id: "a" }),
        (at(5, "leave", "b"), Change::Leave { id: "b" }),
        // Nothing after that brings it back, not even a new record version.
        (at(6, "space", "space:qa"), Change::Record(&talk)),
    ];
    assert_eq!(
        seen(&marks(steps, &no_auditors())),
        [(3, "space", Owner::Owned), (5, "leave", Owner::ClosedForGood)]
    );
}

#[test]
fn a_conversation_whose_writers_are_only_suspended_is_ownerless_and_a_reactivate_repairs_it() {
    let talk = record("conversation", &[("a", &["read", "write"]), ("b", &["read", "write"])]);
    let steps = vec![
        (
            at(1, "enrol", "a"),
            Change::Status {
                id: "a",
                status: Active,
            },
        ),
        (
            at(2, "enrol", "b"),
            Change::Status {
                id: "b",
                status: Active,
            },
        ),
        (at(3, "space", "space:qa"), Change::Record(&talk)),
        (at(4, "leave", "a"), Change::Leave { id: "a" }),
        (
            at(5, "suspend", "b"),
            Change::Status {
                id: "b",
                status: Suspended,
            },
        ),
        (
            at(6, "reactivate", "b"),
            Change::Status {
                id: "b",
                status: Active,
            },
        ),
    ];
    // As the bus answers it: `info` reads the live state, so a reactivate opens it again.
    assert_eq!(
        seen(&marks(steps, &no_auditors())),
        [
            (3, "space", Owner::Owned),
            (5, "suspend", Owner::Ownerless),
            (6, "reactivate", Owner::Owned)
        ]
    );
}

#[test]
fn a_conversation_whose_writers_left_or_were_revoked_is_closed_for_good() {
    let talk = record("conversation", &[("a", &["read", "write"]), ("b", &["read", "write"])]);
    let steps = vec![
        (
            at(1, "enrol", "a"),
            Change::Status {
                id: "a",
                status: Active,
            },
        ),
        (
            at(2, "enrol", "b"),
            Change::Status {
                id: "b",
                status: Active,
            },
        ),
        (at(3, "space", "space:qa"), Change::Record(&talk)),
        (
            at(4, "suspend", "a"),
            Change::Status {
                id: "a",
                status: Suspended,
            },
        ),
        (
            at(5, "revoke", "a"),
            Change::Status {
                id: "a",
                status: Revoked,
            },
        ),
        (at(6, "leave", "b"), Change::Leave { id: "b" }),
    ];
    assert_eq!(
        seen(&marks(steps, &no_auditors())),
        [(3, "space", Owner::Owned), (6, "leave", Owner::ClosedForGood)]
    );
}

#[test]
fn an_unverified_entry_makes_ownership_not_known_from_there_on() {
    let topic = record("topic", &[("a", &["write"])]);
    let steps = vec![
        (
            at(1, "enrol", "a"),
            Change::Status {
                id: "a",
                status: Active,
            },
        ),
        (at(2, "space", "space:qa"), Change::Record(&topic)),
        (at(3, "suspend", "a"), Change::Unverified),
        // A verified entry after it neither sets nor clears anything.
        (
            at(4, "suspend", "a"),
            Change::Status {
                id: "a",
                status: Suspended,
            },
        ),
        (
            at(5, "reactivate", "a"),
            Change::Status {
                id: "a",
                status: Active,
            },
        ),
    ];
    assert_eq!(
        seen(&marks(steps, &no_auditors())),
        [(2, "space", Owner::Owned), (3, "suspend", Owner::NotKnown)]
    );
}

#[test]
fn a_role_with_no_group_record_makes_the_record_unreadable_not_ownerless() {
    let topic = record("topic", &[("group:qa", &["write"])]);
    let members = vec!["a".to_string()];
    let steps = vec![
        (
            at(1, "enrol", "a"),
            Change::Status {
                id: "a",
                status: Active,
            },
        ),
        (at(2, "space", "space:qa"), Change::Record(&topic)),
        (
            at(3, "group", "group:qa"),
            Change::Group {
                role: "qa",
                members: &members,
            },
        ),
    ];
    assert_eq!(
        seen(&marks(steps, &no_auditors())),
        [(2, "space", Owner::RecordUnreadable), (3, "group", Owner::Owned)]
    );
}

#[test]
fn an_auditor_identity_never_owns_a_space() {
    let topic = record("topic", &[("group:qa", &["write"])]);
    let members = vec!["auditor".to_string()];
    let auditors = BTreeSet::from(["auditor".to_string()]);
    let steps = vec![
        (
            at(1, "enrol", "auditor"),
            Change::Status {
                id: "auditor",
                status: Active,
            },
        ),
        (
            at(2, "group", "group:qa"),
            Change::Group {
                role: "qa",
                members: &members,
            },
        ),
        (at(3, "space", "space:qa"), Change::Record(&topic)),
    ];
    assert_eq!(seen(&marks(steps, &auditors)), [(3, "space", Owner::Ownerless)]);
}

#[test]
fn nothing_is_marked_before_the_space_has_a_record() {
    let steps = vec![(
        at(1, "enrol", "a"),
        Change::Status {
            id: "a",
            status: Active,
        },
    )];
    assert!(marks(steps, &no_auditors()).is_empty());
}

/// The console says ownerless exactly when the bus would answer `ask` with `no_owner`.
#[test]
fn ownerless_is_exactly_when_the_bus_answers_no_owner() {
    let ask = Tool {
        name: space_decision::ASK_TOOL,
        need: Need::Right(Right::Ask),
        class: Class::Read,
    };
    let inbox = record("inbox", &[("*", &["ask"]), ("owner", &["read", "write"])]);
    for owner_status in [Active, Suspended, Revoked] {
        let steps = vec![
            (
                at(1, "enrol", "asker"),
                Change::Status {
                    id: "asker",
                    status: Active,
                },
            ),
            (
                at(2, "enrol", "owner"),
                Change::Status {
                    id: "owner",
                    status: owner_status,
                },
            ),
            (at(3, "space", "space:qa"), Change::Record(&inbox)),
        ];
        let console = marks(steps, &no_auditors()).last().map(|m| m.now);

        let live = if owner_status == Active {
            BTreeSet::from(["asker".to_string(), "owner".to_string()])
        } else {
            BTreeSet::from(["asker".to_string()])
        };
        let space = Space {
            conversation: false,
            parties: inbox.grants().unwrap(),
            indexer: None,
            leaves: BTreeSet::new(),
        };
        let roles = BTreeMap::new();
        let world = World {
            space: Some(&space),
            roles: &roles,
            rules: &[],
            live: &live,
        };
        let bus = space_decision::decide(&world, "asker", "qa", &ask);
        assert_eq!(
            console == Some(Owner::Ownerless),
            bus == Decision::NoOwner,
            "{owner_status:?}"
        );
        assert_eq!(
            console == Some(Owner::Owned),
            bus == Decision::Allow,
            "{owner_status:?}"
        );
    }
}

/// R4.1 keeps `*` from holding `write`. If such a record is found anyway, `*` still owns
/// nothing: it names no one in particular.
#[test]
fn everyone_holding_write_is_never_the_owner() {
    let planted = record("topic", &[("*", &["read", "write"])]);
    let steps = vec![
        (
            at(1, "enrol", "a"),
            Change::Status {
                id: "a",
                status: Active,
            },
        ),
        (at(2, "space", "space:qa"), Change::Record(&planted)),
    ];
    assert_eq!(seen(&marks(steps, &no_auditors())), [(2, "space", Owner::Ownerless)]);
}
