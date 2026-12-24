// SPDX-License-Identifier: AGPL-3.0-only

//! Store traits (protocol §8.5, §9, §10) and the conformance
//! harness every backend must pass. `mem` is the reference implementation, used by the
//! harness in CI and by single-process tests.
//!
//! The traits are deliberately small and synchronous-looking: Spin components call them
//! from an async handler, and each backend wraps its own I/O. Atomicity requirements are
//! stated on each method; the harness checks them.
#![deny(unsafe_code)]
// Store methods are `async fn` in public traits so the Spin component can await its host calls
// (knowledge/decision-store-traits-go-async-for-spin). No `Send` bound is wanted: the component is
// single-threaded and the native users run under `block_on`.
#![allow(async_fn_in_trait)]

pub mod conformance;
pub mod mem;
pub mod space;
pub mod sql;

pub use space::SpaceStore;

pub type MsgId = [u8; 32];
pub type Hash = [u8; 32];
/// A closed counter row: `(minute, code, caller, count)` (see [`CounterStore::closed`]).
pub type ClosedCounter = (i64, String, String, u64);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    #[error("store_unavailable: {0}")]
    Unavailable(String),
    #[error("not_holder")]
    NotHolder,
    #[error("stale_delivery")]
    StaleDelivery,
    #[error("unknown_msg")]
    UnknownMsg,
    #[error("step_taken")]
    StepTaken,
    #[error("bad_prev")]
    BadPrev,
    #[error("bad_step")]
    BadStep,
    #[error("seq_gap")]
    SeqGap,
    #[error("cas_conflict")]
    CasConflict,
}

/// A claimed queue entry (protocol §8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    pub msg_id: MsgId,
    pub delivery: u32,
    pub lease_until: i64,
    /// True when this delivery follows a lease that lapsed (ledger `lease_expired`, §8.5),
    /// false for a first delivery or one after a `nack`.
    pub after_expiry: bool,
}

/// An accepted `hold` (protocol §8.5, F4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub lease_until: i64,
    /// True while the entry's `ever_held` is unset: the bus writes ledger `hold`, then calls
    /// [`QueueStore::mark_held`]. `hold` itself never sets the flag, so a hold whose ledger
    /// write failed reports `first` again on retry (pair review 4fd6727f (a)).
    pub first: bool,
}

/// Counts for `inbox_summary` (§7.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChannelStats {
    pub deliverable: u64,
    pub in_flight: u64,
    pub dead: u64,
}

/// One accepted step as the store records it (protocol §8.2, §8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRecord {
    pub sender: String,
    pub step: u64,
    pub seq: u64,
    pub prev: Option<Hash>,
    pub msg_id: MsgId,
    /// The inbox recipient, added to the parties with the sender (§8.1).
    pub rcp_party: Option<String>,
}

/// What the chain check needs about a transaction (protocol §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TxnHead {
    pub last_step: u64,
    pub last_step_hash: Option<Hash>,
    pub last_seq_by_sender: Vec<(String, u64)>,
    /// §8.1: the opener, every sender, and every inbox recipient of an accepted step.
    pub parties: Vec<String>,
}

/// A-167: what one quiesce decision writes to the slot's row.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RowWrite {
    #[default]
    Keep,
    Put(Vec<u8>),
    Delete,
}

/// A-167: what one quiesce decision writes. The default writes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuiesceWrite {
    pub row: RowWrite,
    pub journal: Option<Vec<u8>>,
}

/// A-167: the decision, over (the slot's row, the caller key's journal).
pub type QuiesceDecide<'a> = dyn FnMut(Option<&[u8]>, Option<&[u8]>) -> QuiesceWrite + 'a;

/// A-253: the decision over a status row: the stored row in, the row to store out (`None` keeps it).
pub type StatusDecide<'a> = dyn FnMut(Option<&[u8]>) -> Option<Vec<u8>> + 'a;

/// A-304: the topic rows one decision writes, by slot. `None` deletes the row.
pub type TopicWrites = Vec<(String, Option<Vec<u8>>)>;

/// A-304: the decision over the topic rows asked for, in the order they were asked for.
pub type TopicDecide<'a> = dyn FnMut(&[Option<Vec<u8>>]) -> TopicWrites + 'a;

/// The queue: inboxes, subscriptions and shared queues, with leases.
///
/// Every method is atomic with respect to the others for the same channel.
pub trait QueueStore {
    /// A-253: read the status row of `agent`, ask `decide`, write what it returns, in one write
    /// transaction. A status row is not a message: it never enters a queue or the ledger.
    async fn status_apply(&mut self, agent: &str, decide: &mut StatusDecide<'_>) -> Result<(), StoreError>;
    /// A-253: every status row, as (agent, row), ordered by agent.
    async fn status_rows(&self) -> Result<Vec<(String, Vec<u8>)>, StoreError>;
    /// A-304: the topic rows of `slots`, in that order. Topic rows are not messages: they never
    /// enter a queue or the ledger.
    async fn topic_rows(&self, slots: &[String]) -> Result<Vec<Option<Vec<u8>>>, StoreError>;
    /// A-304: read the topic rows of `slots`, ask `decide`, write what it returns, all in one
    /// write transaction.
    async fn topic_apply(&mut self, slots: &[String], decide: &mut TopicDecide<'_>) -> Result<(), StoreError>;
    /// A-167: the quiesce row of `slot`, if any.
    async fn quiesce_row(&self, slot: &str) -> Result<Option<Vec<u8>>, StoreError>;
    /// A-167: read the row of `slot` and the journal of `key`, ask `decide`, write what it
    /// returns, all in one write transaction.
    async fn quiesce_apply(&mut self, slot: &str, key: &str, decide: &mut QuiesceDecide<'_>) -> Result<(), StoreError>;
    /// Append `msg_id` to `channel`. Idempotent: a second append of the same id is a no-op.
    /// The entry has no age bound (§8.5 rule 2): use [`Self::enqueue_until`] for a channel
    /// that is picked up.
    async fn enqueue(&mut self, channel: &str, msg_id: MsgId, now: i64) -> Result<(), StoreError>;
    /// F4: [`Self::enqueue`], to be dead-lettered by age at `dead_at` (§8.5 rule 2; the bus
    /// computes it). A second append of the same id is a no-op and keeps the first `dead_at`.
    /// The default ignores `dead_at`: a backend without F4 support (sqlite-native, redis)
    /// keeps the count-only rule.
    async fn enqueue_until(&mut self, channel: &str, msg_id: MsgId, now: i64, dead_at: i64) -> Result<(), StoreError> {
        let _ = dead_at;
        self.enqueue(channel, msg_id, now).await
    }
    /// Claim up to `max` deliverable entries for `claimant`: sets the claimant and lease,
    /// increments `delivery` and (F4) `strikes`. Entries whose lease has expired count as deliverable again
    /// only for the same channel (an inbox) — never for another identity.
    async fn claim(
        &mut self,
        channel: &str,
        claimant: &str,
        max: usize,
        now: i64,
        lease_s: i64,
    ) -> Result<Vec<Claimed>, StoreError>;
    /// The entries a [`Self::claim`] at `now` would take, in the same order, without taking
    /// them: no lease, no delivery counted. `pickup` builds its whole response from this list
    /// before it claims anything (A-107 §4.1 "build before claiming").
    async fn peek(&self, channel: &str, max: usize, now: i64) -> Result<Vec<MsgId>, StoreError>;
    /// [`Self::claim`], restricted to `ids`: of the first `ids.len()` deliverable entries, claim
    /// the ones named in `ids`, atomically, and return them in queue order. An id that is no
    /// longer deliverable (another pickup took it) is simply absent from the result.
    async fn claim_ids(
        &mut self,
        channel: &str,
        claimant: &str,
        ids: &[MsgId],
        now: i64,
        lease_s: i64,
    ) -> Result<Vec<Claimed>, StoreError>;
    /// Delete the entry if `claimant` holds it at exactly `delivery`.
    async fn ack(&mut self, channel: &str, claimant: &str, msg_id: MsgId, delivery: u32) -> Result<(), StoreError>;
    /// F4 (§8.5): the same checks as [`ack`](Self::ack); then `strikes = 0` and
    /// `lease_until = now + lease_s`. `delivery` and `ever_held` are unchanged. The default
    /// refuses with `Unavailable`, so a backend without F4 support fails closed.
    async fn hold(
        &mut self,
        channel: &str,
        claimant: &str,
        msg_id: MsgId,
        delivery: u32,
        now: i64,
        lease_s: i64,
    ) -> Result<Held, StoreError> {
        let _ = (channel, claimant, msg_id, delivery, now, lease_s);
        Err(StoreError::Unavailable("hold: this backend has no F4 support".into()))
    }
    /// F4: set the entry's `ever_held`, after the bus has ledgered its first `hold`. It changes
    /// nothing else. An entry that is gone (acked or dead-lettered since) is a no-op `Ok`: its
    /// hold is already in the ledger. The default refuses, as [`Self::hold`] does.
    async fn mark_held(&mut self, channel: &str, msg_id: MsgId) -> Result<(), StoreError> {
        let _ = (channel, msg_id);
        Err(StoreError::Unavailable(
            "mark_held: this backend has no F4 support".into(),
        ))
    }
    /// Release the claim; the entry becomes deliverable after `not_before`.
    async fn nack(
        &mut self,
        channel: &str,
        claimant: &str,
        msg_id: MsgId,
        delivery: u32,
        not_before: i64,
    ) -> Result<(), StoreError>;
    /// Atomically take `msg_id` out of every channel in `from`, whatever its claim or lease,
    /// and, if it was in `from[0]` and `to` is given, append it to `to` exactly as
    /// [`Self::enqueue`] would. Returns whether it was in `from[0]`. A second call finds
    /// nothing and returns `false`: a move happens once, however often it is retried.
    async fn transfer(&mut self, from: &[&str], to: Option<&str>, msg_id: MsgId, now: i64) -> Result<bool, StoreError>;
    /// F4: [`Self::transfer`], appending to `to` as [`Self::enqueue_until`] would, with
    /// `dead_at`. The default ignores `dead_at`, as `enqueue_until`'s does.
    async fn transfer_until(
        &mut self,
        from: &[&str],
        to: Option<&str>,
        msg_id: MsgId,
        now: i64,
        dead_at: i64,
    ) -> Result<bool, StoreError> {
        let _ = dead_at;
        self.transfer(from, to, msg_id, now).await
    }
    /// Move to the channel's dead list, and return, every entry that either (1) has no live lease
    /// at `now` (claimed and `lease_until > now`) and `strikes >= max_deliveries`, or (2) has a
    /// `dead_at <= now`, leased or not (F3, F4 §8.5). An entry under a live lease is never
    /// dead-lettered by count, since its holder may yet ack it, and an entry with no `dead_at` is
    /// never dead-lettered by age. A backend without F4 state reads `strikes` as `delivery`.
    async fn dead_letter(&mut self, channel: &str, max_deliveries: u32, now: i64) -> Result<Vec<MsgId>, StoreError>;
    /// Deliverable (free and past `not_before`), in-flight (leased) and dead counts at `now`.
    async fn stats(&self, channel: &str, now: i64) -> Result<ChannelStats, StoreError>;
    /// Atomically: check `(txn, step)` unused, `step == head.last_step+1`,
    /// `prev == head.last_step_hash`, `seq == last_seq[sender]+1`; then record the step and add
    /// `sender` and `rcp_party` (the inbox recipient, if any) to the parties (§8.1).
    async fn record_step(&mut self, txn: &[u8; 16], rec: &StepRecord) -> Result<(), StoreError>;
    async fn txn_head(&self, txn: &[u8; 16]) -> Result<TxnHead, StoreError>;
    /// The sender and `msg_id` recorded at `(txn, step)`, if any: the bus classifies an exact
    /// retry, a re-sign and a fork from it (§8.4, design D5).
    async fn step_at(&self, txn: &[u8; 16], step: u64) -> Result<Option<(String, MsgId)>, StoreError>;
    /// Single-use nonces with expiry. Returns false if already seen.
    async fn nonce_once(&mut self, sender: &str, nonce: &[u8; 16], now: i64, ttl_s: i64) -> Result<bool, StoreError>;
    /// When the nonce set was last (re)initialised (§7.2 `store_epoch`). A backend that lost
    /// the set (flush, cold start without persistence, failover) MUST return the time of the
    /// loss, never an earlier value; the bus refuses `ts < epoch + 60` with `store_warming`.
    async fn nonce_epoch(&self) -> Result<i64, StoreError>;
}

/// Content-addressed evidence: envelopes by `msg_id`, ledgered requests by their SHA-256
/// (§10.1 "Requests are evidence"; design D3). Retention follows the ledger's.
pub trait BlobStore {
    /// Idempotent: putting the same hash twice is a no-op (the bytes are the same by construction).
    async fn put(&mut self, hash: Hash, bytes: Vec<u8>, expires: Option<i64>) -> Result<(), StoreError>;
    async fn get(&self, hash: &Hash) -> Result<Option<Vec<u8>>, StoreError>;
    /// Delete expired blobs; return how many.
    async fn expire(&mut self, now: i64) -> Result<usize, StoreError>;
}

/// Counters for unauthenticated failures (§7.4 steps 1–4, §10.1 `deny_summary`; design D6).
/// `minute` is `ts / 60`. `caller` is the transport caller or the claimed sender, never trusted.
pub trait CounterStore {
    /// Increment and return the new count for `(minute, code, caller)`.
    async fn bump(&mut self, minute: i64, code: &str, caller: &str) -> Result<u64, StoreError>;
    /// How many counters `minute` holds. The bus reads it to cap the rows a minute can grow to.
    async fn rows(&self, minute: i64) -> Result<u64, StoreError>;
    /// Every `(minute, code, caller, count)` for minutes strictly before `now / 60`, oldest first.
    async fn closed(&self, now: i64) -> Result<Vec<ClosedCounter>, StoreError>;
    /// Remove every counter of `minute` (after its `deny_summary` entries are written).
    async fn clear(&mut self, minute: i64) -> Result<(), StoreError>;
}

/// A hash over a store's visible state, for the harness only: a rejected operation must leave
/// it unchanged (§8.2 "a failed check writes nothing"; acceptance A0.9).
pub trait Digest {
    fn digest(&self) -> Hash;
}

/// Run a future to completion on the current thread. The store traits are async so the Spin
/// component can await its host calls; native code (tests, the sidecar, the single-box bus)
/// has no I/O to wait for, so a no-op waker is enough. Not for use inside a Wasm component.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    use std::pin::pin;
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn noop_raw() -> RawWaker {
        fn clone(_: *const ()) -> RawWaker {
            noop_raw()
        }
        fn noop(_: *const ()) {}
        static VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        RawWaker::new(std::ptr::null(), &VT)
    }
    // SAFETY: the vtable functions do nothing and the data pointer is never dereferenced.
    #[allow(unsafe_code)]
    let waker = unsafe { Waker::from_raw(noop_raw()) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = pin!(fut);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
}

/// One `akid`'s row in the mutable key store (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredKey {
    Present(Vec<u8>),
    /// The blob was destroyed and only the tombstone is left; no later put brings it back.
    Shredded,
}

/// The mutable key store (§6.4): wrapped keys that can be destroyed, never in the ledger. It
/// lives in the backed-up store, so that the tombstone survives a restore.
pub trait KeyStore {
    /// Keep `blob` under `akid` when the row is empty. A row that already holds a blob or a
    /// tombstone is left as it is; the caller reads it back to learn which. An empty blob is
    /// the tombstone, so a caller must never put one.
    async fn key_put_once(&mut self, akid: &[u8; 16], blob: Vec<u8>) -> Result<(), StoreError>;
    /// `None`: nothing was ever put or shredded under `akid`.
    async fn key_get(&self, akid: &[u8; 16]) -> Result<Option<StoredKey>, StoreError>;
    /// Destroy the blob and leave the tombstone, whether or not a blob was there.
    async fn key_shred(&mut self, akid: &[u8; 16]) -> Result<(), StoreError>;
}

/// The registry: the entry log is authoritative (§9.1); materialised state is a cache.
pub trait RegistryStore: KeyStore {
    async fn append_entry(
        &mut self,
        subject: &str,
        entry_hash: Hash,
        entry_bytes: Vec<u8>,
        prev: Option<Hash>,
    ) -> Result<(), StoreError>;
    async fn entries(&self, subject: &str) -> Result<Vec<(Hash, Vec<u8>)>, StoreError>;
    async fn put_state(&mut self, subject: &str, state_bytes: Vec<u8>, derived_from: Hash) -> Result<(), StoreError>;
    async fn get_state(&self, subject: &str) -> Result<Option<(Vec<u8>, Hash)>, StoreError>;
    /// Every subject with at least one entry, sorted.
    async fn subjects(&self) -> Result<Vec<String>, StoreError>;
    /// The §8.6 freeze is a bus-held overlay on the signed log (no admin key signs it); it is
    /// lifted only by an admin `recover` entry, which the view applies.
    async fn set_frozen(&mut self, identity: &str, frozen: bool) -> Result<(), StoreError>;
    async fn is_frozen(&self, identity: &str) -> Result<bool, StoreError>;
}

/// The most ledger entries one [`LedgerStore::range_page`] may ask for. A store answers a request
/// with a bounded number of rows (the store server refuses past its `limits::MAX_ROWS`), and the
/// ledger only grows, so a reader of the whole ledger must not ask for it in one go. The store
/// server checks at compile time that this stays within its bound.
pub const LEDGER_PAGE: u64 = 4096;

/// The ledger: append-only, hash-linked (§10.1). `append` is a compare-and-set on the head.
pub trait LedgerStore {
    async fn head(&self) -> Result<Option<(u64, Hash)>, StoreError>;
    async fn append(
        &mut self,
        expected_head: Option<Hash>,
        entry_hash: Hash,
        entry_bytes: Vec<u8>,
    ) -> Result<u64, StoreError>;
    /// Two entries in ONE store transaction (erratum 9 items 3 and 7): `first` on
    /// `expected_head` at index i, `second` at i + 1. Both are written or neither is: a failure
    /// at either write leaves the ledger as it was. A required method with no default, so no
    /// backend can be non-atomic by accident; two single appends do not meet it. The store
    /// treats the bytes as opaque, as for [`LedgerStore::append`]: the caller links `second` to
    /// `first`. Returns i.
    async fn append_pair(
        &mut self,
        expected_head: Option<Hash>,
        first: (Hash, Vec<u8>),
        second: (Hash, Vec<u8>),
    ) -> Result<u64, StoreError>;
    /// A-167: one entry on `expected_head` AND the store fence advanced to `slot` from `epoch`,
    /// in ONE store transaction with the advance last. If either does not happen, neither does.
    /// A head that moved is `CasConflict`; an advance that moves nothing is `Unavailable`, so
    /// no caller retries it as a lost race. Required, as [`LedgerStore::append_pair`] is.
    /// Returns the entry's index.
    async fn append_advancing(
        &mut self,
        expected_head: Option<Hash>,
        entry: (Hash, Vec<u8>),
        slot: &str,
        epoch: u64,
    ) -> Result<u64, StoreError>;
    async fn get(&self, index: u64) -> Result<Option<(Hash, Vec<u8>)>, StoreError>;
    /// Entries `[from, to)` in one request to the store: at most [`LEDGER_PAGE`] of them. This is
    /// what a backend writes; a caller uses [`LedgerStore::range`], which has no such bound.
    async fn range_page(&self, from: u64, to: u64) -> Result<Vec<(u64, Hash, Vec<u8>)>, StoreError>;
    /// Entries `[from, to)` in index order, read a page at a time. Fewer come back only where the
    /// ledger ends; a page that fails fails the whole read. An entry never changes once written,
    /// so pages read one after another are the same entries one read would have given.
    async fn range(&self, from: u64, to: u64) -> Result<Vec<(u64, Hash, Vec<u8>)>, StoreError> {
        let mut out = Vec::new();
        let mut at = from;
        while at < to {
            let end = at.saturating_add(LEDGER_PAGE).min(to);
            let page = self.range_page(at, end).await?;
            let short = (page.len() as u64) < end - at;
            out.extend(page);
            if short {
                break;
            }
            at = end;
        }
        Ok(out)
    }
    /// A-167: the store fence as (active slot, epoch); `None` when it was never armed. A store
    /// that cannot be asked is an error, never `None`.
    async fn active_fence(&self) -> Result<Option<(String, u64)>, StoreError>;
    /// A-167: when the driver store token last moved the fence back; `None` if it did not since
    /// the last forward advance, or the fence was never armed.
    async fn fence_flipback_at(&self) -> Result<Option<i64>, StoreError>;
    /// The stored checkpoint note (§10.3), if any.
    async fn checkpoint(&self) -> Result<Option<Vec<u8>>, StoreError>;
    /// Replace the stored checkpoint note, compare-and-set (Q3-26): `expected_prev` is the note
    /// the caller read (`None`: no note stored yet). If the stored note is not exactly that,
    /// nothing is written and the result is `Err(StoreError::CasConflict)`; the caller re-reads.
    /// The acceptance rules are the bus's (§10.3); the store only keeps the latest accepted note.
    async fn set_checkpoint(&mut self, expected_prev: Option<Vec<u8>>, note: Vec<u8>) -> Result<(), StoreError>;
}

/// Ciphertext blobs with their own retention (§3).
pub trait PayloadStore {
    /// Store a blob. A second `put` of the same `bh` (Q3-10) keeps the first writer's `class`
    /// and the LATER of the two expiries, where `None` (never) beats any time: a re-put can
    /// lengthen a blob's life and never shortens it.
    async fn put(&mut self, bh: Hash, body: Vec<u8>, class: &str, expires: Option<i64>) -> Result<(), StoreError>;
    async fn get(&self, bh: &Hash) -> Result<Option<Vec<u8>>, StoreError>;
    async fn delete(&mut self, bh: &Hash) -> Result<bool, StoreError>;
    /// Delete expired blobs that are not on legal hold; return how many.
    async fn expire(&mut self, now: i64) -> Result<usize, StoreError>;
    async fn legal_hold(&mut self, bh: &Hash, on: bool) -> Result<(), StoreError>;
}
