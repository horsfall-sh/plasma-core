// SPDX-License-Identifier: AGPL-3.0-only

//! The space store (spaces spec §5.2, §5.4): a space's log, bodies and derived rows, and the one
//! rule the six older stores do not have — **a write commits its ledger entry in the same
//! transaction as its rows**.
//!
//! The caller (the bus's space handler) works without a lock: it reads the ledger head, then the
//! space's state, decides rights and limits, builds the header and the signed ledger entry on
//! that head, and hands the finished write over. The store checks the expectations and writes
//! all of it or none of it. Every change of a space's state carries a ledger entry, so *the
//! ledger head not having moved* proves that nothing the caller read has changed; a moved head
//! answers [`SpaceOutcome::Stale`] and the caller reads again. The store still checks the space's
//! own head and the memory's head itself: it never trusts the caller's arithmetic.
//!
//! The store knows no encoding. A header is bytes; the columns beside it (`version`, `key`,
//! `mid`, `kind`, `author`, `len`) are given by the caller, who decoded them. The store checks
//! what it can without decoding: a `mid` exactly when there is a key, a `len` equal to the
//! body's length, and the shape of a `leave` and a `close` (F-123..F-125).
//!
//! S1 spike scope: the main lane only. The ask lane, shredding, the index tables and
//! subscriptions come after the spike's gates (§5.11).

use crate::{Hash, StoreError};

/// The ledger entry a write commits with: a compare-and-set on the ledger's head, as
/// [`LedgerStore::append`](crate::LedgerStore::append), but inside the write's transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerAppend {
    pub expected_head: Option<Hash>,
    pub hash: Hash,
    pub bytes: Vec<u8>,
}

/// Who a space's changes are noticed by (§4, the record's `notice` field), as the store keeps
/// it for [`SpaceStore::changed`]. Absent from a conversation's record means [`NOTICE_PARTIES`].
pub const NOTICE_PARTIES: u8 = 0;
/// Only the holders of `read` that called `subscribe` (none in S1: there is no `subscribe`).
pub const NOTICE_SUBSCRIBERS: u8 = 1;
/// Nobody.
pub const NOTICE_NONE: u8 = 2;

/// A party of a space, derived from its record. `rights` is the caller's bit set; the store
/// keeps it and never reads it. `gone` is set by a `leave` (§6 R4.2) and never cleared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Party {
    pub who: String,
    pub rights: u8,
    pub gone: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceCreate {
    /// The space id: the hash of the signed `create` request (§2).
    pub id: Hash,
    pub name: String,
    pub class: String,
    /// The creation record, as signed.
    pub record: Vec<u8>,
    /// `(who, rights)`, each `who` once.
    pub parties: Vec<(String, u8)>,
    /// The record's `notice` field: [`NOTICE_PARTIES`], [`NOTICE_SUBSCRIBERS`] or [`NOTICE_NONE`].
    pub notice: u8,
    pub ledger: LedgerAppend,
    /// A sealed space's wrapped audit seed (field 13 is its hash), written in the same
    /// transaction as the space: a sealed space never exists without it. Kept in a table of its
    /// own, never with the bodies, so a backup can keep it apart (R6.1) and a shred removes it
    /// alone.
    pub seed: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceRow {
    pub id: Hash,
    pub name: String,
    pub class: String,
    pub record: Vec<u8>,
    /// Index of the `space-create` ledger entry.
    pub ledger: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceHead {
    /// The newest `seq` of the main lane; 0 before the first write.
    pub seq: u64,
    pub closed: bool,
    /// Ledger index of the newest main-lane write, or of the creation before any (§5.2).
    pub ledger: u64,
}

/// The head of one memory (§5.2 `space_memory`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryHead {
    pub n: u64,
    pub version: Hash,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    pub salt: [u8; 32],
    pub bytes: Vec<u8>,
}

/// One main-lane version, finished by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceWrite {
    pub space: Hash,
    /// Must be the space's head `seq` + 1.
    pub n: u64,
    pub version: Hash,
    /// None for `leave` and `close`.
    pub key: Option<String>,
    /// `mid` of `key` (§1: SHA-256(space id, 0x00, key)), computed by the caller. Some exactly
    /// when `key` is.
    pub mid: Option<Hash>,
    pub kind: String,
    pub author: String,
    /// The header's bytes, kept as written (§5.3).
    pub header: Vec<u8>,
    pub body: Option<Body>,
    /// The body length (header key 12), the `space_log.len` column the lane limits sum (§5.5).
    /// Equal to the body's length when there is a body, 0 when there is none.
    pub len: u64,
    /// The memory's head the writer built on: None for a new key. Checked against the store's.
    /// Must be None when `key` is None.
    pub prev: Option<Hash>,
    /// A `close`: the space refuses every later write but a `leave`. Has no key; never also a
    /// `leave`.
    pub closes: bool,
    /// A `leave`: `author`'s party row, which must exist and not be gone, is marked gone. Has no
    /// key. Allowed on a closed space, which stays closed (F-123).
    pub leaves: bool,
    pub ledger: LedgerAppend,
}

/// What a `create` or a `write` did. Only `Written` changed anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpaceOutcome {
    /// Committed; the ledger index of its entry.
    Written {
        ledger: u64,
    },
    /// The ledger head is not the expected one: what the caller read may be old. Read again.
    Stale,
    /// The memory's head is not `prev`. Carries the head (None: no such memory).
    Conflict {
        head: Option<Hash>,
    },
    Closed,
    /// `create`: the id or the name is taken.
    Exists,
    /// `write`: no such space.
    NoSpace,
}

/// A stored version. `body` is None after a shred and for a kind that has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub n: u64,
    pub version: Hash,
    pub key: Option<String>,
    pub mid: Option<Hash>,
    pub kind: String,
    pub author: String,
    pub header: Vec<u8>,
    /// The body length as written, kept after a shred.
    pub len: u64,
    /// Index of the ledger entry that records this version.
    pub ledger: u64,
    pub body: Option<Body>,
}

impl SpaceWrite {
    /// The checks every store makes before it reads anything: a malformed write is the caller's
    /// bug, refused as an error and never written (F-123..F-125).
    pub fn check_shape(&self) -> Result<(), StoreError> {
        let bad = |m: &str| Err(StoreError::Unavailable(format!("space_write: {m}")));
        if self.leaves && self.closes {
            return bad("a leave and a close at once");
        }
        if (self.leaves || self.closes) && (self.key.is_some() || self.prev.is_some() || self.body.is_some()) {
            return bad("a leave or a close carries a key, a prev or a body");
        }
        if self.mid.is_some() != self.key.is_some() {
            return bad("a mid exactly when there is a key");
        }
        if self.key.is_none() && self.prev.is_some() {
            return Err(StoreError::BadPrev);
        }
        if self.len != self.body.as_ref().map_or(0, |b| b.bytes.len() as u64) {
            return bad("len is not the body's length");
        }
        Ok(())
    }
}

pub trait SpaceStore {
    /// One transaction: the ledger entry, the space, its parties and its head.
    async fn create(&mut self, c: SpaceCreate) -> Result<SpaceOutcome, StoreError>;
    /// One transaction (§5.4): the ledger entry, the log row, the body, the memory's head, the
    /// space's head and, for a `leave`, the party row. Errors, not outcomes, for a caller's
    /// mistake with the head in hand: `SeqGap` when `n` is not head + 1, `BadPrev` when a
    /// keyless write carries `prev`.
    async fn write(&mut self, w: SpaceWrite) -> Result<SpaceOutcome, StoreError>;

    async fn space(&self, id: &Hash) -> Result<Option<SpaceRow>, StoreError>;
    async fn space_by_name(&self, name: &str) -> Result<Option<SpaceRow>, StoreError>;
    /// A sealed space's wrapped audit seed, as [`SpaceCreate::seed`] wrote it.
    async fn audit_seed(&self, id: &Hash) -> Result<Option<Vec<u8>>, StoreError>;
    /// A space's parties, ordered by `who`.
    async fn parties(&self, id: &Hash) -> Result<Vec<Party>, StoreError>;
    /// The spaces that name `who` and that it has not left, with its rights; ordered by id.
    async fn mine(&self, who: &str) -> Result<Vec<(Hash, u8)>, StoreError>;
    async fn head(&self, id: &Hash) -> Result<Option<SpaceHead>, StoreError>;
    async fn memory(&self, id: &Hash, key: &str) -> Result<Option<MemoryHead>, StoreError>;
    /// Versions with `n` > `after`, in order, at most `max`, with their bodies.
    async fn log(&self, id: &Hash, after: u64, max: u32) -> Result<Vec<Entry>, StoreError>;
    /// One version by its hash, with its body.
    async fn version(&self, id: &Hash, version: &Hash) -> Result<Option<Entry>, StoreError>;
    /// The heads of the memories whose key sorts after `after` (byte order), at most `max`,
    /// ordered by key. No bodies.
    async fn list(&self, id: &Hash, after: Option<&str>, max: u32) -> Result<Vec<Entry>, StoreError>;
    /// A reader's cursor; 0 when it has none.
    async fn cursor(&self, id: &Hash, reader: &str) -> Result<u64, StoreError>;
    /// Move a reader's cursor to `upto`: never back, never past the head. Returns where it
    /// stands. No ledger entry: a cursor is not part of the record.
    async fn mark(&mut self, id: &Hash, reader: &str, upto: u64) -> Result<u64, StoreError>;
    /// §5.8 `spaces_changed` for `who`: the spaces where it is a party it has not left, its
    /// rights share a bit with `read_mask`, the space's notice is [`NOTICE_PARTIES`], its cursor
    /// is behind the head, and it is not the author of the head. Computed, never stored: index
    /// lookups from `who`'s party rows. The store does not interpret rights; the caller names
    /// the bit.
    async fn changed(&self, who: &str, read_mask: u8) -> Result<u64, StoreError>;
    /// A space the registry made (docs/spaces-spec.md §2 rule 8): its row and its empty head,
    /// with no party rows (its parties are the registry record's, read at call time) and no
    /// ledger entry (the registry entry is its creation). Idempotent: `Written` when it is made
    /// or is already there with this id and name; `Exists` when the id or the name is another
    /// space's. Nothing else is changed.
    async fn open_topic(&mut self, row: SpaceRow, notice: u8) -> Result<SpaceOutcome, StoreError>;
    /// One space's half of `spaces_changed`: `who`'s cursor is behind the head and `who` is not
    /// the head's author. False for no such space. The caller judges the rights, which for a
    /// registry-made space are the record's roles.
    async fn changed_in(&self, id: &Hash, who: &str) -> Result<bool, StoreError>;
}
