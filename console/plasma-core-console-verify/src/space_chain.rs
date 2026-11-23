// SPDX-License-Identifier: AGPL-3.0-only

//! The chain of each memory in a space, walked from the ledger alone (spaces spec §9.2).
//!
//! The walk uses each version entry's `version` and `prev` and nothing else, so a chain still
//! verifies after retention has shredded its bodies. Two faults are shown, and the console
//! never picks a side:
//!
//! - **broken:** a version's `prev` names a version the ledger does not hold for that memory;
//! - **forked:** two versions name the same previous version. Two first versions (both with no
//!   `prev`) are a fork too: the memory has two starts.
//!
//! A version hash the ledger records twice for one memory is a third fault, **repeated**. The
//! spec does not name it, but counting it as one version would hide an entry.
//!
//! A version that walking forward from the first version never reaches is **detached** (a loop,
//! or no first version at all). Hashing makes that unlikely, but the console cannot recompute a
//! `version` from the ledger alone, so it checks rather than assumes.
//!
//! Every fault is reported, not only the first: a memory can be broken in one place and hold a
//! loop in another. Ledger order is not checked: a `prev` that appears later in the ledger than
//! its child is accepted, because §9.2 walks on `version` and `prev` alone.
//!
//! Nothing here is shown yet. Section 9 wiring decides how the views use it.

use std::collections::{BTreeMap, BTreeSet};
use plasma_core_proto::ledger::space::Version;

/// A version hash.
type Hash = [u8; 32];

/// One memory: a space id and the memory's `mid`.
pub type MemoryKey = ([u8; 32], [u8; 32]);

/// What the ledger says about one memory's chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryChain {
    pub space: [u8; 32],
    pub mid: [u8; 32],
    /// How many version entries the ledger holds for this memory.
    pub versions: usize,
    /// The newest version, known only when the chain has no fault.
    pub head: Option<[u8; 32]>,
    /// Every fault, by the ledger index of the entries involved.
    pub faults: Vec<Fault>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The entry at `i` names a previous version the ledger does not hold.
    Broken { i: u64 },
    /// The entries at `first` and `second` name the same previous version.
    Forked { first: u64, second: u64 },
    /// The entries at `first` and `second` record the same version hash.
    Repeated { first: u64, second: u64 },
    /// The entry at `i` is not reached by walking forward from the memory's first version (it is
    /// on a loop, or the memory has no first version).
    Detached { i: u64 },
}

/// Walk every memory chain in `entries`: the ledger index of each verified version entry, and
/// the entry. A `close` (no `mid`) belongs to no memory and is skipped. The result is ordered by
/// space, then memory.
pub fn walk<'a>(entries: impl IntoIterator<Item = (u64, &'a Version)>) -> Vec<MemoryChain> {
    let mut memories: BTreeMap<MemoryKey, Vec<(u64, &Version)>> = BTreeMap::new();
    for (i, entry) in entries {
        if let Some(mid) = entry.mid {
            memories.entry((entry.space, mid)).or_default().push((i, entry));
        }
    }
    memories
        .into_iter()
        .map(|((space, mid), links)| walk_one(space, mid, &links))
        .collect()
}

fn walk_one(space: [u8; 32], mid: [u8; 32], links: &[(u64, &Version)]) -> MemoryChain {
    let mut faults = Vec::new();

    let mut held: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for &(i, entry) in links {
        if let Some(&first) = held.get(&entry.version) {
            faults.push(Fault::Repeated { first, second: i });
        } else {
            held.insert(entry.version, i);
        }
    }

    // Every version, keyed by the previous version it names; `None` is a memory's first version.
    let mut next: BTreeMap<Option<Hash>, Vec<(u64, Hash)>> = BTreeMap::new();
    // Where a walk forward starts: each first version, and each version whose prev is not held.
    let mut starts = Vec::new();
    for &(i, entry) in links {
        let broken = entry.prev.is_some_and(|prev| !held.contains_key(&prev));
        if broken {
            faults.push(Fault::Broken { i });
        }
        let named = next.entry(entry.prev).or_default();
        if let Some(&(first, _)) = named.first() {
            faults.push(Fault::Forked { first, second: i });
        }
        named.push((i, entry.version));
        if broken || entry.prev.is_none() {
            starts.push(entry.version);
        }
    }

    // A broken link's own descendants are reached from it, so they are not flagged twice.
    let mut reached: BTreeSet<Hash> = BTreeSet::new();
    while let Some(version) = starts.pop() {
        if reached.insert(version) {
            let children = next.get(&Some(version)).into_iter().flatten();
            starts.extend(children.map(|&(_, child)| child));
        }
    }
    for (version, &i) in &held {
        if !reached.contains(version) {
            faults.push(Fault::Detached { i });
        }
    }

    // With no fault there is one first version and no fork, so exactly one version has no child.
    let head = if faults.is_empty() {
        let mut heads = held.keys().filter(|v| !next.contains_key(&Some(**v)));
        match (heads.next(), heads.next()) {
            (Some(head), None) => Some(*head),
            _ => None,
        }
    } else {
        None
    };

    MemoryChain {
        space,
        mid,
        versions: links.len(),
        head,
        faults,
    }
}
