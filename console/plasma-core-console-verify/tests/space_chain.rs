// SPDX-License-Identifier: AGPL-3.0-only

//! Spaces spec §9.2: each memory's chain is walked on `version` and `prev` alone, and a broken
//! or forked chain is reported with its rows, never resolved.

use plasma_core_console_verify::space_chain::{Fault, MemoryChain, walk};
use plasma_core_proto::ledger::space::Version;
use plasma_core_proto::space::Kind;

const SPACE: [u8; 32] = [1; 32];
const MEMORY: [u8; 32] = [2; 32];

fn v(n: u8) -> [u8; 32] {
    [n; 32]
}

fn version(space: [u8; 32], mid: Option<[u8; 32]>, version: u8, prev: Option<u8>) -> Version {
    Version {
        space,
        mid,
        seq: u64::from(version),
        version: v(version),
        prev: prev.map(v),
        op: if mid.is_some() { Kind::Put } else { Kind::Close },
        blen: None,
        class: "standard".into(),
        salt: None,
        answers: None,
        restores: None,
    }
}

fn put(n: u8, prev: Option<u8>) -> Version {
    version(SPACE, Some(MEMORY), n, prev)
}

fn chains(entries: &[(u64, Version)]) -> Vec<MemoryChain> {
    walk(entries.iter().map(|(i, e)| (*i, e)))
}

fn one(entries: &[(u64, Version)]) -> MemoryChain {
    let mut all = chains(entries);
    assert_eq!(all.len(), 1);
    all.remove(0)
}

#[test]
fn a_whole_chain_has_its_newest_version_as_head_in_any_order() {
    let c = one(&[(12, put(30, Some(20))), (10, put(10, None)), (11, put(20, Some(10)))]);
    assert_eq!(c.faults, []);
    assert_eq!(c.versions, 3);
    assert_eq!(c.head, Some(v(30)));
}

#[test]
fn a_prev_the_ledger_does_not_hold_is_broken() {
    let c = one(&[(10, put(10, None)), (11, put(30, Some(20)))]);
    assert_eq!(c.faults, [Fault::Broken { i: 11 }]);
    assert_eq!(c.head, None);
}

#[test]
fn two_versions_naming_the_same_prev_are_forked_and_no_side_is_picked() {
    let c = one(&[(10, put(10, None)), (11, put(20, Some(10))), (12, put(21, Some(10)))]);
    assert_eq!(c.faults, [Fault::Forked { first: 11, second: 12 }]);
    assert_eq!(c.head, None);
}

#[test]
fn two_first_versions_are_a_fork() {
    let c = one(&[(10, put(10, None)), (11, put(11, None))]);
    assert_eq!(c.faults, [Fault::Forked { first: 10, second: 11 }]);
}

#[test]
fn one_version_recorded_twice_is_repeated_not_counted_once() {
    let c = one(&[(10, put(10, None)), (11, put(10, None))]);
    assert!(c.faults.contains(&Fault::Repeated { first: 10, second: 11 }));
    assert_eq!(c.versions, 2);
    assert_eq!(c.head, None);
}

#[test]
fn a_loop_the_first_version_never_reaches_is_detached() {
    let c = one(&[(10, put(10, None)), (11, put(20, Some(30))), (12, put(30, Some(20)))]);
    assert_eq!(c.faults.len(), 2);
    assert!(c.faults.contains(&Fault::Detached { i: 11 }));
    assert!(c.faults.contains(&Fault::Detached { i: 12 }));
    assert_eq!(c.head, None);
}

#[test]
fn a_broken_link_does_not_hide_an_unrelated_loop() {
    let c = one(&[
        (10, put(10, None)),
        (11, put(20, Some(99))),
        (12, put(21, Some(20))),
        (13, put(30, Some(40))),
        (14, put(40, Some(30))),
    ]);
    assert_eq!(c.faults.len(), 3, "{:?}", c.faults);
    assert!(c.faults.contains(&Fault::Broken { i: 11 }));
    assert!(c.faults.contains(&Fault::Detached { i: 13 }));
    assert!(c.faults.contains(&Fault::Detached { i: 14 }));
}

#[test]
fn a_version_that_names_itself_is_detached() {
    let c = one(&[(10, put(10, None)), (11, put(20, Some(20)))]);
    assert_eq!(c.faults, [Fault::Detached { i: 11 }]);
}

#[test]
fn a_memory_with_no_first_version_is_detached() {
    let c = one(&[(11, put(20, Some(30))), (12, put(30, Some(20)))]);
    assert_eq!(c.faults.len(), 2);
    assert_eq!(c.head, None);
}

#[test]
fn memories_are_walked_apart_and_a_close_belongs_to_none() {
    let other = [3; 32];
    let all = chains(&[
        (10, put(10, None)),
        (11, version(SPACE, Some(other), 10, None)),
        (12, version(SPACE, None, 40, Some(10))),
        (13, put(20, Some(10))),
    ]);
    assert_eq!(all.len(), 2);
    assert_eq!((all[0].mid, all[0].head), (MEMORY, Some(v(20))));
    assert_eq!((all[1].mid, all[1].head), (other, Some(v(10))));
    assert!(all.iter().all(|c| c.faults.is_empty()));
}

#[test]
fn the_same_memory_id_in_two_spaces_is_two_memories() {
    let all = chains(&[(10, put(10, None)), (11, version([9; 32], Some(MEMORY), 11, None))]);
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|c| c.faults.is_empty()));
}
