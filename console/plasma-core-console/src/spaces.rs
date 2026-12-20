// SPDX-License-Identifier: AGPL-3.0-only

//! Spaces as the ledger records them: the first three routes of spaces spec §9.6.
//!
//! Every answer here is a fold over verified ledger entries, so it still answers when the bus's
//! space handler is down (C-G9). Nothing here calls a space and nothing here holds a body: the
//! fourth route, a version's body, is not wired yet.
//!
//! What a route shows of an entry is chosen here, field by field. The creation record's audit
//! key fields, its nonce, indexer and notice are never read. The fold lives in memory only: a
//! console record kept on the store's or the mirror's volume would roll back with them, so it is
//! never an index source (erratum 10 item 4, F-112).
//!
//! Not in this stage: whether a space is ownerless, whether the console may read it, and its
//! kept bytes. Each needs a source this fold does not have yet, so the answer leaves the field
//! out rather than send a guess.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use plasma_core_console_verify::EntryView;
use plasma_core_console_verify::space_chain::{self, Fault};
use plasma_core_proto::ledger::space::{Body, SpaceEntry, Version};
use plasma_core_proto::space::Kind;
use serde::Serialize;

use crate::api::ApiError;
use crate::index::IndexState;

/// Rows a route returns at most. The totals are always exact (§9.7).
pub const MAX_SPACES: usize = 200;
pub const MAX_MEMORIES: usize = 200;
pub const MAX_VERSIONS: usize = 500;
pub const MAX_LEAVES: usize = 200;

/// What the fold holds at most, so memory stays bounded: spaces, and version and leave entries
/// across the whole fold. Past either, entries are counted as not held and the answers say so;
/// nothing is dropped silently.
pub const HELD_SPACES: usize = 10_000;
pub const HELD_ENTRIES: usize = 100_000;

type Id = [u8; 32];

/// Who did something, and when, by the ledger entry that records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Stamp {
    pub i: u64,
    pub ts: i64,
    pub by: String,
}

/// One version entry, as §9.1 item 3 lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VersionRow {
    pub i: u64,
    pub ts: i64,
    pub by: String,
    pub op: &'static str,
    pub version: String,
    /// The previous version the entry names. Null means the entry says it is the memory's first
    /// version; whether that holds, and whether a named one exists, only the chain walk says.
    pub prev: Option<String>,
    pub blen: Option<u64>,
    pub answers: Option<String>,
    pub restores: Option<String>,
    pub labels: Vec<String>,
}

/// A fault in one memory's chain, with the ledger index of every entry involved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub fault: &'static str,
    pub entries: Vec<u64>,
}

/// One grant of the creation record. A role's members are those its `role_change` entries in
/// the folded range leave it with; `None` when the range holds none for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Party {
    pub who: String,
    pub rights: Vec<String>,
    pub members: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpaceRow {
    pub space: String,
    /// The creation entry, or `None` when it is before the folded range. Then the name, class
    /// and parties are not known here either.
    pub created: Option<Stamp>,
    pub name: Option<String>,
    pub class: Option<String>,
    pub sealed: Option<bool>,
    pub retention: Option<String>,
    pub parties: Vec<Party>,
    pub memories: u64,
    pub versions: u64,
    pub last_change: i64,
    /// The `close` entry, when the ledger holds one.
    pub closed: Option<Stamp>,
    /// Memories whose chain has a fault.
    pub faulty: u64,
    /// Version entries of this space not held, because the fold reached [`HELD_ENTRIES`]. While
    /// it is not 0, `memories` counts only the memories the fold holds.
    pub not_held: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryRow {
    pub memory: String,
    /// Version entries held, and those past [`HELD_ENTRIES`] that are only counted.
    pub versions: u64,
    pub not_held: u64,
    /// The newest version, only when the chain has no fault and every version is held: a
    /// broken or forked chain has no newest version the console may pick (§9.2).
    pub newest: Option<VersionRow>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeaveRow {
    pub left: Stamp,
    pub rights: Vec<String>,
    /// What the leave entry itself says: that this leave left the space with no owner. It is
    /// not whether the space is ownerless now, which stage 2 answers.
    pub ownerless: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Capped<T> {
    pub rows: Vec<T>,
    pub total: u64,
}

fn capped<T>(mut rows: Vec<T>, cap: usize) -> Capped<T> {
    let total = rows.len() as u64;
    rows.truncate(cap);
    Capped { rows, total }
}

#[derive(Serialize)]
pub struct SpacesAnswer {
    pub spaces: Capped<SpaceRow>,
    /// Space entries not held, because the fold reached [`HELD_SPACES`] spaces.
    pub not_held: u64,
    pub index: IndexState,
}

#[derive(Serialize)]
pub struct SpaceAnswer {
    pub space: SpaceRow,
    pub memories: Capped<MemoryRow>,
    /// The total counts leave entries the fold did not hold too.
    pub leaves: Capped<LeaveRow>,
    pub index: IndexState,
}

#[derive(Serialize)]
pub struct HistoryAnswer {
    pub space: String,
    pub memory: String,
    pub not_held: u64,
    /// `chain` when the versions are in chain order, first to newest. `ledger` when the chain
    /// has a fault and has no single order: the rows are then in ledger order, and the
    /// findings say why.
    pub order: &'static str,
    pub versions: Capped<VersionRow>,
    pub findings: Vec<Finding>,
    pub index: IndexState,
}

/// The fields of a creation record this console shows. Nothing else is read from it.
#[derive(Debug, Clone, Default)]
struct Record {
    name: Option<String>,
    class: Option<String>,
    sealed: Option<bool>,
    retention: Option<String>,
    parties: Vec<(String, Vec<String>)>,
}

fn text(v: &Value) -> Option<String> {
    v.as_text().map(str::to_string)
}

impl Record {
    /// Read the shown fields from the record map. A field of another shape is left unknown; the
    /// ledger reader has already refused a record that is not well formed.
    fn of(v: &Value) -> Record {
        let mut r = Record::default();
        for (k, v) in v.as_map().into_iter().flatten() {
            match k.as_text() {
                Some("name") => r.name = text(v),
                Some("class") => r.class = text(v),
                Some("sealed") => r.sealed = v.as_bool(),
                Some("retention") => r.retention = text(v),
                Some("parties") => r.parties = parties(v),
                _ => {}
            }
        }
        r
    }
}

fn parties(v: &Value) -> Vec<(String, Vec<String>)> {
    let grant = |g: &Value| {
        let pair = g.as_array()?;
        let who = text(pair.first()?)?;
        let rights = pair.get(1)?.as_array()?.iter().filter_map(text).collect();
        Some((who, rights))
    };
    v.as_array().into_iter().flatten().filter_map(grant).collect()
}

/// A version entry with the common fields the views need.
#[derive(Debug, Clone)]
struct Recorded {
    i: u64,
    ts: i64,
    actor: String,
    labels: Vec<String>,
    v: Version,
}

impl Recorded {
    fn row(&self) -> VersionRow {
        VersionRow {
            i: self.i,
            ts: self.ts,
            by: self.actor.clone(),
            op: self.v.op.as_str(),
            version: hex::encode(self.v.version),
            prev: self.v.prev.map(hex::encode),
            blen: self.v.blen,
            answers: self.v.answers.map(hex::encode),
            restores: self.v.restores.map(hex::encode),
            labels: self.labels.clone(),
        }
    }
}

#[derive(Debug, Default)]
struct Memory {
    held: Vec<Recorded>,
    not_held: u64,
}

#[derive(Debug, Default)]
struct Space {
    created: Option<(Stamp, Record)>,
    memories: BTreeMap<Id, Memory>,
    leaves: Vec<LeaveRow>,
    /// Version entries of memories the fold does not hold, past [`HELD_ENTRIES`].
    versions_not_held: u64,
    /// Leave entries past [`HELD_ENTRIES`].
    leaves_not_held: u64,
    closed: Option<Stamp>,
    last_change: i64,
}

/// The space fold. One per index.
#[derive(Debug)]
pub struct Spaces {
    spaces: BTreeMap<Id, Space>,
    /// Members of each role (`group:<name>`), as its `role_change` entries leave them. Not
    /// capped: roles are registry records an operator writes, a few dozen in practice.
    roles: BTreeMap<String, BTreeSet<String>>,
    held_spaces: usize,
    held_entries: usize,
    /// Version and leave entries held, across every space.
    held: usize,
    not_held: u64,
}

impl Default for Spaces {
    fn default() -> Spaces {
        Spaces::with_caps(HELD_SPACES, HELD_ENTRIES)
    }
}

fn findings(faults: &[Fault]) -> Vec<Finding> {
    faults
        .iter()
        .map(|f| match *f {
            Fault::Broken { i } => Finding {
                fault: "broken",
                entries: vec![i],
            },
            Fault::Forked { first, second } => Finding {
                fault: "forked",
                entries: vec![first, second],
            },
            Fault::Repeated { first, second } => Finding {
                fault: "repeated",
                entries: vec![first, second],
            },
            Fault::Detached { i } => Finding {
                fault: "detached",
                entries: vec![i],
            },
        })
        .collect()
}

/// An id from a query and the thing it names. An id is 64 lower-case hex characters and any
/// other form is malformed (erratum 19). A malformed id and an unknown one get the same answer,
/// so the answer says nothing about which ids exist that the list does not.
fn lookup<'a, T>(map: &'a BTreeMap<Id, T>, q: Option<&str>, what: &str) -> Result<(Id, &'a T), ApiError> {
    let id: Option<Id> = q
        .filter(|q| q.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .and_then(|q| hex::decode(q).ok())
        .and_then(|b| b.try_into().ok());
    id.and_then(|id| Some((id, map.get(&id)?)))
        .ok_or_else(|| ApiError::new("not_found", format!("no such {what} in the folded ledger")))
}

impl Spaces {
    pub fn with_caps(held_spaces: usize, held_entries: usize) -> Spaces {
        Spaces {
            spaces: BTreeMap::new(),
            roles: BTreeMap::new(),
            held_spaces,
            held_entries,
            held: 0,
            not_held: 0,
        }
    }

    /// Fold one verified entry. Entries that are not space entries are ignored.
    pub fn fold(&mut self, e: &EntryView) {
        let Some(s) = e.space.as_deref() else { return };
        let stamp = Stamp {
            i: e.index,
            ts: s.ts,
            by: s.actor.clone(),
        };
        match &s.body {
            Body::SpaceCreate(c) => {
                let Some(sp) = self.touch(c.space, s) else { return };
                // One creation per space (erratum 9 item 9); a second is not believed over the
                // first.
                if sp.created.is_none() {
                    sp.created = Some((stamp, Record::of(&c.record)));
                }
            }
            Body::Version(v) => {
                let room = self.held < self.held_entries;
                let Some(sp) = self.touch(v.space, s) else { return };
                let took = match v.mid {
                    Some(mid) if room => {
                        sp.memories.entry(mid).or_default().held.push(Recorded {
                            i: e.index,
                            ts: s.ts,
                            actor: s.actor.clone(),
                            labels: s.labels.clone(),
                            v: v.clone(),
                        });
                        true
                    }
                    Some(mid) => {
                        match sp.memories.get_mut(&mid) {
                            Some(m) => m.not_held += 1,
                            None => sp.versions_not_held += 1,
                        }
                        false
                    }
                    None if v.op == Kind::Close => {
                        sp.closed.get_or_insert(stamp);
                        false
                    }
                    None => false,
                };
                self.held += usize::from(took);
            }
            Body::Leave(l) => {
                let room = self.held < self.held_entries;
                let Some(sp) = self.touch(l.space, s) else { return };
                if room {
                    sp.leaves.push(LeaveRow {
                        left: stamp,
                        rights: l.rights.clone(),
                        ownerless: l.ownerless,
                    });
                } else {
                    sp.leaves_not_held += 1;
                }
                self.held += usize::from(room);
            }
            // `added` and `removed` are the change of one role record (§6 R2.2), so no name is
            // in both. If one were, the removal stands: fewer members shown, never more.
            Body::RoleChange(r) => {
                let members = self.roles.entry(r.role.clone()).or_default();
                members.extend(r.added.iter().cloned());
                for gone in &r.removed {
                    members.remove(gone);
                }
            }
            Body::AuditRead(_) => {}
        }
    }

    /// The space an entry belongs to, made on its first entry. `None`, and counted, when the
    /// fold already holds as many spaces as it may.
    fn touch(&mut self, id: Id, s: &SpaceEntry) -> Option<&mut Space> {
        if !self.spaces.contains_key(&id) && self.spaces.len() >= self.held_spaces {
            self.not_held += 1;
            return None;
        }
        let sp = self.spaces.entry(id).or_default();
        sp.last_change = sp.last_change.max(s.ts);
        Some(sp)
    }

    fn row(&self, id: &Id, sp: &Space) -> SpaceRow {
        let record = sp.created.as_ref().map(|(_, r)| r);
        let not_held = sp.memories.values().map(|m| m.not_held).sum::<u64>() + sp.versions_not_held;
        let versions = sp.memories.values().map(|m| m.held.len() as u64).sum::<u64>() + not_held;
        let faulty = sp
            .memories
            .values()
            .filter(|m| !walk(&m.held).faults.is_empty())
            .count() as u64;
        SpaceRow {
            space: hex::encode(id),
            created: sp.created.as_ref().map(|(s, _)| s.clone()),
            name: record.and_then(|r| r.name.clone()),
            class: record.and_then(|r| r.class.clone()),
            sealed: record.and_then(|r| r.sealed),
            retention: record.and_then(|r| r.retention.clone()),
            parties: record.map(|r| self.parties(r)).unwrap_or_default(),
            memories: sp.memories.len() as u64,
            versions,
            last_change: sp.last_change,
            closed: sp.closed.clone(),
            faulty,
            not_held,
        }
    }

    fn parties(&self, r: &Record) -> Vec<Party> {
        r.parties
            .iter()
            .map(|(who, rights)| Party {
                who: who.clone(),
                rights: rights.clone(),
                members: self.roles.get(who).map(|m| m.iter().cloned().collect()),
            })
            .collect()
    }

    /// `/api/spaces`: every space the folded range knows, the latest changed first.
    pub fn list(&self, index: IndexState) -> SpacesAnswer {
        let mut rows: Vec<SpaceRow> = self.spaces.iter().map(|(id, sp)| self.row(id, sp)).collect();
        rows.sort_by(|a, b| b.last_change.cmp(&a.last_change).then_with(|| a.space.cmp(&b.space)));
        SpacesAnswer {
            spaces: capped(rows, MAX_SPACES),
            not_held: self.not_held,
            index,
        }
    }

    /// `/api/space?space=`: the space, each memory at its newest version, and its leaves.
    pub fn page(&self, space: Option<&str>, index: IndexState) -> Result<SpaceAnswer, ApiError> {
        let (id, sp) = lookup(&self.spaces, space, "space")?;
        let memories = sp
            .memories
            .iter()
            .map(|(mid, m)| {
                let chain = walk(&m.held);
                let newest = chain
                    .head
                    .filter(|_| m.not_held == 0)
                    .and_then(|h| m.held.iter().find(|r| r.v.version == h))
                    .map(Recorded::row);
                MemoryRow {
                    memory: hex::encode(mid),
                    versions: m.held.len() as u64 + m.not_held,
                    not_held: m.not_held,
                    newest,
                    findings: findings(&chain.faults),
                }
            })
            .collect();
        Ok(SpaceAnswer {
            space: self.row(&id, sp),
            memories: capped(memories, MAX_MEMORIES),
            leaves: Capped {
                rows: sp.leaves.iter().take(MAX_LEAVES).cloned().collect(),
                total: sp.leaves.len() as u64 + sp.leaves_not_held,
            },
            index,
        })
    }

    /// `/api/space/history?space=&memory=`: every version of one memory.
    pub fn history(
        &self,
        space: Option<&str>,
        memory: Option<&str>,
        index: IndexState,
    ) -> Result<HistoryAnswer, ApiError> {
        let (id, sp) = lookup(&self.spaces, space, "space")?;
        let (mid, m) = lookup(&sp.memories, memory, "memory")?;
        let chain = walk(&m.held);
        let whole = chain.faults.is_empty() && m.not_held == 0;
        let (order, rows) = match whole.then(|| chain_order(&m.held)).flatten() {
            Some(rows) => ("chain", rows),
            None => ("ledger", m.held.iter().map(Recorded::row).collect()),
        };
        Ok(HistoryAnswer {
            space: hex::encode(id),
            memory: hex::encode(mid),
            not_held: m.not_held,
            order,
            versions: capped(rows, MAX_VERSIONS),
            findings: findings(&chain.faults),
            index,
        })
    }
}

/// The walk of one memory's chain.
fn walk(m: &[Recorded]) -> space_chain::MemoryChain {
    let mut chains = space_chain::walk(m.iter().map(|r| (r.i, &r.v)));
    debug_assert!(chains.len() <= 1, "one memory walks as one chain");
    chains.pop().expect("a memory is listed only once it holds a version")
}

/// The versions first to newest, following `prev`. Only called on a chain the walk found whole,
/// where each version has at most one successor; `None` if that does not hold after all.
fn chain_order(m: &[Recorded]) -> Option<Vec<VersionRow>> {
    let next: BTreeMap<Option<Id>, &Recorded> = m.iter().map(|r| (r.v.prev, r)).collect();
    let mut rows = Vec::with_capacity(m.len());
    let mut at = None;
    while let Some(r) = next.get(&at) {
        rows.push(r.row());
        at = Some(r.v.version);
    }
    (rows.len() == m.len()).then_some(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plasma_core_proto::ledger::space::{Leave, RoleChange, SpaceCreate};
    use serde_json::Value as Json;

    const S: Id = [1; 32];
    const M: Id = [2; 32];

    fn h(n: u8) -> Id {
        [n; 32]
    }

    fn entry(i: u64, ts: i64, actor: &str, body: Body) -> EntryView {
        EntryView {
            index: i,
            verified: true,
            space: Some(Box::new(SpaceEntry {
                i,
                prev: [0; 32],
                ts,
                actor: actor.into(),
                outcome: "ok".into(),
                labels: vec!["signed".into()],
                body,
            })),
            ..Default::default()
        }
    }

    fn version(space: Id, mid: Option<Id>, version: Id, prev: Option<Id>, op: Kind) -> Body {
        Body::Version(Version {
            space,
            mid,
            seq: 0,
            version,
            prev,
            op,
            blen: (op == Kind::Put).then_some(5),
            class: "team".into(),
            salt: None,
            answers: None,
            restores: None,
        })
    }

    fn put(i: u64, version: Id, prev: Option<Id>) -> EntryView {
        entry(
            i,
            100 + i as i64,
            "sara",
            self::version(S, Some(M), version, prev, Kind::Put),
        )
    }

    /// A creation record with every field, the audit ones holding a marker no answer may show.
    fn create(i: u64, space: Id) -> EntryView {
        let t = |s: &str| Value::Text(s.into());
        let grant = |who: &str, rights: &[&str]| {
            Value::Array(vec![t(who), Value::Array(rights.iter().map(|r| t(r)).collect())])
        };
        let record = Value::Map(vec![
            (t("v"), Value::Integer(0.into())),
            (t("class"), t("team")),
            (t("name"), t("console-test")),
            (
                t("parties"),
                Value::Array(vec![grant("sara", &["read", "write"]), grant("group:qa", &["read"])]),
            ),
            (t("auditor"), t("MARKER-auditor")),
            (t("sealed"), Value::Bool(false)),
            (t("retention"), t("standard")),
            (t("indexer"), t("MARKER-indexer")),
            (t("notice"), t("parties")),
            (t("nonce"), t("MARKER-nonce")),
            (t("audit_pk"), t("MARKER-audit-pk")),
            (t("audit_master"), t("MARKER-audit-master")),
            (t("audit_seed_hash"), t("MARKER-audit-seed")),
        ]);
        entry(
            i,
            10,
            "admin",
            Body::SpaceCreate(SpaceCreate {
                space,
                record,
                entry: None,
            }),
        )
    }

    fn folded(entries: &[EntryView]) -> Spaces {
        let mut s = Spaces::default();
        for e in entries {
            s.fold(e);
        }
        s
    }

    fn sq() -> Option<String> {
        Some(hex::encode(S))
    }

    fn mq() -> Option<String> {
        Some(hex::encode(M))
    }

    fn json<T: Serialize>(v: &T) -> Json {
        serde_json::to_value(v).unwrap()
    }

    fn keys(v: &Json) -> Vec<String> {
        v.as_object().expect("an object").keys().cloned().collect()
    }

    fn sorted(k: &[&str]) -> Vec<String> {
        let mut k: Vec<String> = k.iter().map(|s| s.to_string()).collect();
        k.sort();
        k
    }

    #[test]
    fn every_route_answers_with_exactly_the_allowed_keys() {
        let s = folded(&[
            create(0, S),
            put(1, h(10), None),
            entry(
                2,
                200,
                "sara",
                Body::Leave(Leave {
                    space: S,
                    seq: 1,
                    version: h(11),
                    rights: vec!["read".into()],
                    ownerless: false,
                    prev: h(10),
                }),
            ),
        ]);
        let stamp = sorted(&["i", "ts", "by"]);
        let space_row = sorted(&[
            "space",
            "created",
            "name",
            "class",
            "sealed",
            "retention",
            "parties",
            "memories",
            "versions",
            "last_change",
            "closed",
            "faulty",
            "not_held",
        ]);
        let version_row = sorted(&[
            "i", "ts", "by", "op", "version", "prev", "blen", "answers", "restores", "labels",
        ]);

        let list = json(&s.list(IndexState::default()));
        assert_eq!(keys(&list), sorted(&["spaces", "not_held", "index"]));
        let row = &list["spaces"]["rows"][0];
        assert_eq!(keys(row), space_row);
        assert_eq!(keys(&row["created"]), stamp);
        assert_eq!(keys(&row["parties"][0]), sorted(&["who", "rights", "members"]));

        let page = json(&s.page(sq().as_deref(), IndexState::default()).unwrap());
        assert_eq!(keys(&page), sorted(&["space", "memories", "leaves", "index"]));
        assert_eq!(keys(&page["space"]), space_row);
        let memory = &page["memories"]["rows"][0];
        assert_eq!(
            keys(memory),
            sorted(&["memory", "versions", "not_held", "newest", "findings"])
        );
        assert_eq!(keys(&memory["newest"]), version_row);
        assert_eq!(keys(&page["leaves"]), sorted(&["rows", "total"]));
        assert_eq!(
            keys(&page["leaves"]["rows"][0]),
            sorted(&["left", "rights", "ownerless"])
        );
        assert_eq!(keys(&page["leaves"]["rows"][0]["left"]), stamp);

        let history = json(
            &s.history(sq().as_deref(), mq().as_deref(), IndexState::default())
                .unwrap(),
        );
        assert_eq!(
            keys(&history),
            sorted(&["space", "memory", "not_held", "order", "versions", "findings", "index"])
        );
        assert_eq!(keys(&history["versions"]["rows"][0]), version_row);
    }

    #[test]
    fn no_answer_carries_a_record_field_it_does_not_show() {
        let s = folded(&[create(0, S), put(1, h(10), None)]);
        let all = [
            serde_json::to_string(&s.list(IndexState::default())).unwrap(),
            serde_json::to_string(&s.page(sq().as_deref(), IndexState::default()).unwrap()).unwrap(),
            serde_json::to_string(
                &s.history(sq().as_deref(), mq().as_deref(), IndexState::default())
                    .unwrap(),
            )
            .unwrap(),
        ];
        for text in all {
            assert!(!text.contains("MARKER"), "a record field leaked: {text}");
        }
    }

    #[test]
    fn a_space_is_listed_from_its_create_with_its_parties_and_role_members() {
        let s = folded(&[
            create(0, S),
            entry(
                1,
                20,
                "admin",
                Body::RoleChange(RoleChange {
                    role: "group:qa".into(),
                    added: vec!["gina".into(), "rachel".into()],
                    removed: vec![],
                    signers: vec![],
                    read_only: false,
                    entry: h(9),
                }),
            ),
            entry(
                2,
                30,
                "admin",
                Body::RoleChange(RoleChange {
                    role: "group:qa".into(),
                    added: vec![],
                    removed: vec!["rachel".into()],
                    signers: vec![],
                    read_only: false,
                    entry: h(8),
                }),
            ),
            put(3, h(10), None),
        ]);
        let list = s.list(IndexState::default());
        let row = &list.spaces.rows[0];
        assert_eq!(row.name.as_deref(), Some("console-test"));
        assert_eq!(row.class.as_deref(), Some("team"));
        assert_eq!(
            row.created,
            Some(Stamp {
                i: 0,
                ts: 10,
                by: "admin".into()
            })
        );
        assert_eq!(
            row.parties,
            vec![
                Party {
                    who: "sara".into(),
                    rights: vec!["read".into(), "write".into()],
                    members: None
                },
                Party {
                    who: "group:qa".into(),
                    rights: vec!["read".into()],
                    members: Some(vec!["gina".into()])
                },
            ]
        );
        assert_eq!((row.memories, row.versions, row.last_change), (1, 1, 103));
    }

    #[test]
    fn a_space_created_before_the_folded_range_is_listed_with_its_record_unknown() {
        let row = &folded(&[put(1, h(10), None)]).list(IndexState::default()).spaces.rows[0];
        assert_eq!(
            (row.created.as_ref(), row.name.as_ref(), row.parties.len()),
            (None, None, 0)
        );
        assert_eq!(row.versions, 1);
    }

    #[test]
    fn a_whole_chain_shows_its_newest_version_and_lists_in_chain_order() {
        // The second version is recorded before the first in the ledger: the walk follows prev.
        let s = folded(&[
            put(5, h(11), Some(h(10))),
            put(6, h(10), None),
            entry(
                7,
                300,
                "rachel",
                version(S, Some(M), h(12), Some(h(11)), Kind::Tombstone),
            ),
        ]);
        let page = s.page(sq().as_deref(), IndexState::default()).unwrap();
        let newest = page.memories.rows[0]
            .newest
            .as_ref()
            .expect("a whole chain has a newest");
        assert_eq!(
            (newest.i, newest.op, newest.by.as_str(), newest.ts),
            (7, "tombstone", "rachel", 300)
        );
        let history = s
            .history(sq().as_deref(), mq().as_deref(), IndexState::default())
            .unwrap();
        assert_eq!(history.order, "chain");
        let order: Vec<u64> = history.versions.rows.iter().map(|r| r.i).collect();
        assert_eq!(order, vec![6, 5, 7]);
    }

    #[test]
    fn a_forked_chain_has_no_newest_version_and_lists_in_ledger_order() {
        let s = folded(&[
            put(1, h(10), None),
            put(2, h(11), Some(h(10))),
            put(3, h(12), Some(h(10))),
        ]);
        let page = s.page(sq().as_deref(), IndexState::default()).unwrap();
        let memory = &page.memories.rows[0];
        assert_eq!(memory.newest, None);
        assert_eq!(
            memory.findings,
            vec![Finding {
                fault: "forked",
                entries: vec![2, 3]
            }]
        );
        assert_eq!(page.space.faulty, 1);
        let history = s
            .history(sq().as_deref(), mq().as_deref(), IndexState::default())
            .unwrap();
        assert_eq!(history.order, "ledger");
        assert_eq!(history.findings, memory.findings);
    }

    #[test]
    fn a_close_is_stamped_on_the_space() {
        let s = folded(&[
            put(1, h(10), None),
            entry(2, 400, "admin", version(S, None, h(11), Some(h(9)), Kind::Close)),
        ]);
        let row = &s.list(IndexState::default()).spaces.rows[0];
        assert_eq!(
            row.closed,
            Some(Stamp {
                i: 2,
                ts: 400,
                by: "admin".into()
            })
        );
        assert_eq!(row.versions, 1, "a close belongs to no memory");
    }

    #[test]
    fn the_last_change_is_the_latest_time_not_the_latest_entry() {
        // Clocks differ between writers, so a later entry may carry an earlier time.
        let s = folded(&[
            put(1, h(10), None),
            entry(2, 50, "a", version(S, Some(M), h(11), Some(h(10)), Kind::Put)),
        ]);
        assert_eq!(s.list(IndexState::default()).spaces.rows[0].last_change, 101);
    }

    #[test]
    fn the_first_create_and_the_first_close_are_believed() {
        let mut second = create(3, S);
        let Body::SpaceCreate(c) = &mut second.space.as_mut().unwrap().body else {
            unreachable!()
        };
        c.record = Value::Map(vec![(Value::Text("name".into()), Value::Text("an-impostor".into()))]);
        let s = folded(&[
            create(0, S),
            entry(1, 400, "admin", version(S, None, h(11), None, Kind::Close)),
            entry(2, 500, "rachel", version(S, None, h(12), None, Kind::Close)),
            second,
        ]);
        let row = &s.list(IndexState::default()).spaces.rows[0];
        assert_eq!(row.name.as_deref(), Some("console-test"));
        assert_eq!(row.created.as_ref().map(|c| c.i), Some(0));
        assert_eq!(row.closed.as_ref().map(|c| c.i), Some(1));
    }

    #[test]
    fn a_malformed_id_and_an_unknown_one_get_the_same_404() {
        // A space and a memory whose ids have letters, so that the upper-case form differs.
        let (space, mid) = (h(0xab), h(0xcd));
        let s = folded(&[entry(1, 1, "a", version(space, Some(mid), h(10), None, Kind::Put))]);
        let unknown = hex::encode(h(99));
        let err = |q: Option<&str>| {
            let e = s.page(q, IndexState::default()).err().expect("refused");
            (e.status(), e.code, e.detail)
        };
        let want = err(Some(&unknown));
        assert_eq!(want.0, 404);
        // Erratum 19: only 64 lower-case hex is an id, so a known space in any other form is
        // refused exactly as an unknown one is.
        let known = hex::encode(space);
        let upper = known.to_uppercase();
        let prefixed = format!("0x{}", &known[2..]);
        let padded = format!("{known} ");
        assert!(s.page(Some(&known), IndexState::default()).is_ok());
        for q in [
            None,
            Some(""),
            Some("zz"),
            Some(&unknown[..62]),
            Some(&upper),
            Some(&prefixed),
            Some(&padded),
        ] {
            assert_eq!(err(q), want, "{q:?}");
        }
        let memory = |q: Option<&str>| {
            let e = s
                .history(Some(&known), q, IndexState::default())
                .err()
                .expect("refused");
            (e.status(), e.detail)
        };
        assert_eq!(memory(Some("zz")), memory(Some(&unknown)));
        assert!(
            s.history(Some(&known), Some(&hex::encode(mid)), IndexState::default())
                .is_ok()
        );
        assert_eq!(memory(Some(&hex::encode(mid).to_uppercase())), memory(Some(&unknown)));
    }

    fn leave(i: u64, space: Id) -> EntryView {
        entry(
            i,
            200,
            "rachel",
            Body::Leave(Leave {
                space,
                seq: 1,
                version: h(11),
                rights: vec!["read".into()],
                ownerless: false,
                prev: h(10),
            }),
        )
    }

    #[test]
    fn the_fold_counts_what_it_does_not_hold_past_its_caps() {
        // At most 2 spaces and 3 version or leave entries, across the whole fold.
        let mut s = Spaces::with_caps(2, 3);
        for (i, sp) in [h(1), h(2), h(3)].into_iter().enumerate() {
            s.fold(&entry(
                i as u64,
                1,
                "a",
                version(sp, Some(M), h(50 + i as u8), None, Kind::Put),
            ));
        }
        let list = s.list(IndexState::default());
        assert_eq!(
            (list.spaces.total, list.not_held),
            (2, 1),
            "the third space is counted, not held"
        );

        // Two entries are held; the third fills the fold, in memory M of space 1.
        s.fold(&entry(
            10,
            2,
            "a",
            version(h(1), Some(M), h(60), Some(h(50)), Kind::Put),
        ));
        // Past the cap: one more version of M, a first version of another memory, and a leave.
        s.fold(&entry(
            11,
            2,
            "a",
            version(h(1), Some(M), h(61), Some(h(60)), Kind::Put),
        ));
        s.fold(&entry(12, 2, "a", version(h(1), Some(h(7)), h(62), None, Kind::Put)));
        s.fold(&leave(13, h(1)));

        let id = hex::encode(h(1));
        let page = s.page(Some(&id), IndexState::default()).unwrap();
        assert_eq!(page.memories.total, 1, "a memory first seen past the cap is not held");
        let m = &page.memories.rows[0];
        assert_eq!((m.versions, m.not_held, m.newest.as_ref()), (3, 1, None));
        assert_eq!((page.space.versions, page.space.not_held), (4, 2));
        assert_eq!((page.leaves.rows.len(), page.leaves.total), (0, 1));

        let history = s.history(Some(&id), mq().as_deref(), IndexState::default()).unwrap();
        assert_eq!(
            (history.order, history.versions.total, history.not_held),
            ("ledger", 2, 1)
        );
        assert!(
            s.history(Some(&id), Some(&hex::encode(h(7))), IndexState::default())
                .is_err()
        );
    }

    #[test]
    fn a_held_leave_counts_against_the_cap_like_a_version() {
        let mut s = Spaces::with_caps(10, 2);
        s.fold(&leave(0, S));
        s.fold(&put(1, h(10), None));
        s.fold(&put(2, h(11), Some(h(10))));
        let page = s.page(sq().as_deref(), IndexState::default()).unwrap();
        assert_eq!((page.leaves.total, page.space.versions, page.space.not_held), (1, 2, 1));
    }

    #[test]
    fn the_routes_cap_their_rows_and_keep_the_totals_exact() {
        let mut s = Spaces::default();
        for n in 0..=MAX_SPACES as u32 {
            let mut sp = [0; 32];
            sp[..4].copy_from_slice(&n.to_be_bytes());
            s.fold(&entry(n as u64, 1, "a", version(sp, Some(M), h(1), None, Kind::Put)));
        }
        let list = s.list(IndexState::default());
        assert_eq!(
            (list.spaces.rows.len(), list.spaces.total),
            (MAX_SPACES, MAX_SPACES as u64 + 1)
        );

        let mut s = Spaces::default();
        let mut prev = None;
        for n in 0..=MAX_VERSIONS as u32 {
            let mut v = [9; 32];
            v[..4].copy_from_slice(&n.to_be_bytes());
            s.fold(&entry(n as u64, 1, "a", version(S, Some(M), v, prev, Kind::Put)));
            prev = Some(v);
        }
        let history = s
            .history(sq().as_deref(), mq().as_deref(), IndexState::default())
            .unwrap();
        assert_eq!(
            (history.versions.rows.len(), history.versions.total),
            (MAX_VERSIONS, MAX_VERSIONS as u64 + 1)
        );
        assert_eq!(history.order, "chain");

        let mut s = Spaces::default();
        for n in 0..=MAX_MEMORIES as u32 {
            let mut mid = [0; 32];
            mid[..4].copy_from_slice(&n.to_be_bytes());
            s.fold(&entry(n as u64, 1, "a", version(S, Some(mid), h(1), None, Kind::Put)));
        }
        let page = s.page(sq().as_deref(), IndexState::default()).unwrap();
        assert_eq!(
            (page.memories.rows.len(), page.memories.total),
            (MAX_MEMORIES, MAX_MEMORIES as u64 + 1)
        );

        let mut s = Spaces::default();
        for n in 0..=MAX_LEAVES as u64 {
            s.fold(&leave(n, S));
        }
        let page = s.page(sq().as_deref(), IndexState::default()).unwrap();
        assert_eq!(
            (page.leaves.rows.len(), page.leaves.total),
            (MAX_LEAVES, MAX_LEAVES as u64 + 1)
        );
    }
}
