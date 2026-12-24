// SPDX-License-Identifier: AGPL-3.0-only

//! TEST-ONLY fake (A-137): in-memory reference stores, the semantics the conformance harness
//! enforces in the plainest possible code. Turso is the one backend; this is never a production
//! store, and no shipped binary may open one (its callers are `#[cfg(test)]` or the `testkit`
//! feature).

use crate::space::{self, LedgerAppend, MemoryHead, Party, SpaceCreate, SpaceHead, SpaceOutcome, SpaceRow, SpaceWrite};
use crate::*;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Debug, Clone)]
struct Entry {
    msg_id: MsgId,
    delivery: u32,
    /// Claims since the last hold (§8.5, F4). An entry from plain `enqueue` is never held, so
    /// this equals `delivery`, as a missing side row reads in the SQL stores.
    strikes: u32,
    ever_held: bool,
    /// §8.5 rule 2; `None` for plain `enqueue`, which is never dead-lettered by age.
    dead_at: Option<i64>,
    claimant: Option<String>,
    lease_until: i64,
    not_before: i64,
    order: u64,
}

#[derive(Default)]
pub struct MemQueue {
    /// A-167: the `meta` rows of quiesce (`row_<slot>`, `journal_<key>`).
    quiesce: HashMap<String, Vec<u8>>,
    /// A-253: the status rows, by agent.
    status: BTreeMap<String, Vec<u8>>,
    /// A-304: the topic rows, by slot.
    topics: BTreeMap<String, Vec<u8>>,
    channels: HashMap<String, Vec<Entry>>,
    dead: HashMap<String, Vec<MsgId>>,
    /// Q3-23: the ids acked on each channel. With `dead` it is the channel's tombstone set: an
    /// id in either never queues on that channel again.
    acked: HashMap<String, HashSet<MsgId>>,
    steps: HashMap<([u8; 16], u64), (String, MsgId)>,
    heads: HashMap<[u8; 16], TxnHead>,
    nonces: HashMap<(String, [u8; 16]), i64>,
    /// §7.2 `store_epoch`: the harness has no clock, so the owner sets it (default 0).
    epoch: i64,
    tick: u64,
    /// Test fault injection: the next this-many `mark_held` calls answer `store_unavailable`
    /// and change nothing.
    pub fail_mark_held: u32,
}

impl MemQueue {
    /// A fresh queue whose nonce set was initialised at `epoch`.
    pub fn with_epoch(epoch: i64) -> Self {
        MemQueue {
            epoch,
            ..Default::default()
        }
    }
    /// Simulate losing the nonce set (a flush or a cold start) at `now`.
    pub fn lose_nonces(&mut self, now: i64) {
        self.nonces.clear();
        self.epoch = now;
    }
}

impl MemQueue {
    /// The first `max` deliverable entries of `channel`, claimed — all of them, or only the ones
    /// named in `only`.
    fn claim_where(
        &mut self,
        channel: &str,
        claimant: &str,
        max: usize,
        only: Option<&[MsgId]>,
        now: i64,
        lease_s: i64,
    ) -> Vec<Claimed> {
        let Some(ch) = self.channels.get_mut(channel) else {
            return vec![];
        };
        ch.sort_by_key(|e| e.order);
        let mut out = Vec::new();
        let mut seen = 0usize;
        for e in ch.iter_mut() {
            if seen >= max {
                break;
            }
            let expired = e.claimant.is_some() && e.lease_until <= now;
            let free = e.claimant.is_none() || expired;
            if free && e.not_before <= now {
                seen += 1;
                if only.is_some_and(|ids| !ids.contains(&e.msg_id)) {
                    continue;
                }
                e.claimant = Some(claimant.into());
                e.delivery += 1;
                e.strikes += 1;
                e.lease_until = now + lease_s;
                out.push(Claimed {
                    msg_id: e.msg_id,
                    delivery: e.delivery,
                    lease_until: e.lease_until,
                    after_expiry: expired,
                });
            }
        }
        out
    }
}

impl MemQueue {
    fn tombstoned(&self, channel: &str, msg_id: &MsgId) -> bool {
        self.acked.get(channel).is_some_and(|a| a.contains(msg_id))
            || self.dead.get(channel).is_some_and(|d| d.contains(msg_id))
    }

    fn push(&mut self, channel: &str, msg_id: MsgId, now: i64, dead_at: Option<i64>) {
        if self.tombstoned(channel, &msg_id) {
            return;
        }
        let ch = self.channels.entry(channel.into()).or_default();
        if ch.iter().any(|e| e.msg_id == msg_id) {
            return;
        }
        self.tick += 1;
        ch.push(Entry {
            msg_id,
            delivery: 0,
            strikes: 0,
            ever_held: false,
            dead_at,
            claimant: None,
            lease_until: 0,
            not_before: now,
            order: self.tick,
        });
    }

    fn move_entry(&mut self, from: &[&str], to: Option<&str>, msg_id: MsgId, now: i64, dead_at: Option<i64>) -> bool {
        let mut was = false;
        for (n, f) in from.iter().enumerate() {
            if let Some(ch) = self.channels.get_mut(*f) {
                let before = ch.len();
                ch.retain(|e| e.msg_id != msg_id);
                was |= n == 0 && ch.len() != before;
            }
        }
        if let (true, Some(to)) = (was, to) {
            self.push(to, msg_id, now, dead_at);
        }
        was
    }
}

impl QueueStore for MemQueue {
    async fn status_apply(&mut self, agent: &str, decide: &mut StatusDecide<'_>) -> Result<(), StoreError> {
        if let Some(b) = decide(self.status.get(agent).map(Vec::as_slice)) {
            self.status.insert(agent.to_owned(), b);
        }
        Ok(())
    }

    async fn status_rows(&self) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        Ok(self.status.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    async fn topic_rows(&self, slots: &[String]) -> Result<Vec<Option<Vec<u8>>>, StoreError> {
        Ok(slots.iter().map(|s| self.topics.get(s).cloned()).collect())
    }

    async fn topic_apply(&mut self, slots: &[String], decide: &mut TopicDecide<'_>) -> Result<(), StoreError> {
        let rows = self.topic_rows(slots).await?;
        for (slot, row) in decide(&rows) {
            match row {
                Some(b) => {
                    self.topics.insert(slot, b);
                }
                None => {
                    self.topics.remove(&slot);
                }
            }
        }
        Ok(())
    }

    async fn quiesce_row(&self, slot: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.quiesce.get(&format!("row_{slot}")).cloned())
    }

    async fn quiesce_apply(&mut self, slot: &str, key: &str, decide: &mut QuiesceDecide<'_>) -> Result<(), StoreError> {
        let (row, journal) = (format!("row_{slot}"), format!("journal_{key}"));
        let w = decide(
            self.quiesce.get(&row).map(Vec::as_slice),
            self.quiesce.get(&journal).map(Vec::as_slice),
        );
        match w.row {
            RowWrite::Keep => {}
            RowWrite::Put(b) => {
                self.quiesce.insert(row, b);
            }
            RowWrite::Delete => {
                self.quiesce.remove(&row);
            }
        }
        if let Some(b) = w.journal {
            self.quiesce.insert(journal, b);
        }
        Ok(())
    }

    async fn enqueue(&mut self, channel: &str, msg_id: MsgId, now: i64) -> Result<(), StoreError> {
        self.push(channel, msg_id, now, None);
        Ok(())
    }

    async fn enqueue_until(&mut self, channel: &str, msg_id: MsgId, now: i64, dead_at: i64) -> Result<(), StoreError> {
        self.push(channel, msg_id, now, Some(dead_at));
        Ok(())
    }

    async fn claim(
        &mut self,
        channel: &str,
        claimant: &str,
        max: usize,
        now: i64,
        lease_s: i64,
    ) -> Result<Vec<Claimed>, StoreError> {
        Ok(self.claim_where(channel, claimant, max, None, now, lease_s))
    }

    async fn peek(&self, channel: &str, max: usize, now: i64) -> Result<Vec<MsgId>, StoreError> {
        let Some(ch) = self.channels.get(channel) else {
            return Ok(vec![]);
        };
        let mut free: Vec<_> = ch
            .iter()
            .filter(|e| (e.claimant.is_none() || e.lease_until <= now) && e.not_before <= now)
            .collect();
        free.sort_by_key(|e| e.order);
        Ok(free.into_iter().take(max).map(|e| e.msg_id).collect())
    }

    async fn claim_ids(
        &mut self,
        channel: &str,
        claimant: &str,
        ids: &[MsgId],
        now: i64,
        lease_s: i64,
    ) -> Result<Vec<Claimed>, StoreError> {
        Ok(self.claim_where(channel, claimant, ids.len(), Some(ids), now, lease_s))
    }

    async fn ack(&mut self, channel: &str, claimant: &str, msg_id: MsgId, delivery: u32) -> Result<(), StoreError> {
        let ch = self.channels.get_mut(channel).ok_or(StoreError::UnknownMsg)?;
        let i = ch
            .iter()
            .position(|e| e.msg_id == msg_id)
            .ok_or(StoreError::UnknownMsg)?;
        let e = &ch[i];
        if e.claimant.as_deref() != Some(claimant) {
            return Err(StoreError::NotHolder);
        }
        if e.delivery != delivery {
            return Err(StoreError::StaleDelivery);
        }
        ch.remove(i);
        self.acked.entry(channel.into()).or_default().insert(msg_id);
        Ok(())
    }

    async fn hold(
        &mut self,
        channel: &str,
        claimant: &str,
        msg_id: MsgId,
        delivery: u32,
        now: i64,
        lease_s: i64,
    ) -> Result<Held, StoreError> {
        let ch = self.channels.get_mut(channel).ok_or(StoreError::UnknownMsg)?;
        let e = ch
            .iter_mut()
            .find(|e| e.msg_id == msg_id)
            .ok_or(StoreError::UnknownMsg)?;
        if e.claimant.as_deref() != Some(claimant) {
            return Err(StoreError::NotHolder);
        }
        if e.delivery != delivery {
            return Err(StoreError::StaleDelivery);
        }
        e.strikes = 0;
        e.lease_until = now + lease_s;
        Ok(Held {
            lease_until: e.lease_until,
            first: !e.ever_held,
        })
    }

    async fn mark_held(&mut self, channel: &str, msg_id: MsgId) -> Result<(), StoreError> {
        if self.fail_mark_held > 0 {
            self.fail_mark_held -= 1;
            return Err(StoreError::Unavailable("test: mark_held".into()));
        }
        if let Some(e) = self
            .channels
            .get_mut(channel)
            .and_then(|ch| ch.iter_mut().find(|e| e.msg_id == msg_id))
        {
            e.ever_held = true;
        }
        Ok(())
    }

    async fn nack(
        &mut self,
        channel: &str,
        claimant: &str,
        msg_id: MsgId,
        delivery: u32,
        not_before: i64,
    ) -> Result<(), StoreError> {
        let ch = self.channels.get_mut(channel).ok_or(StoreError::UnknownMsg)?;
        let e = ch
            .iter_mut()
            .find(|e| e.msg_id == msg_id)
            .ok_or(StoreError::UnknownMsg)?;
        if e.claimant.as_deref() != Some(claimant) {
            return Err(StoreError::NotHolder);
        }
        if e.delivery != delivery {
            return Err(StoreError::StaleDelivery);
        }
        e.claimant = None;
        e.lease_until = 0;
        e.not_before = not_before;
        Ok(())
    }

    async fn transfer(&mut self, from: &[&str], to: Option<&str>, msg_id: MsgId, now: i64) -> Result<bool, StoreError> {
        Ok(self.move_entry(from, to, msg_id, now, None))
    }

    async fn transfer_until(
        &mut self,
        from: &[&str],
        to: Option<&str>,
        msg_id: MsgId,
        now: i64,
        dead_at: i64,
    ) -> Result<bool, StoreError> {
        Ok(self.move_entry(from, to, msg_id, now, Some(dead_at)))
    }

    async fn dead_letter(&mut self, channel: &str, max_deliveries: u32, now: i64) -> Result<Vec<MsgId>, StoreError> {
        let Some(ch) = self.channels.get_mut(channel) else {
            return Ok(vec![]);
        };
        ch.sort_by_key(|e| e.order);
        let (dead, live): (Vec<Entry>, Vec<Entry>) = ch.drain(..).partition(|e| {
            let leased = e.claimant.is_some() && e.lease_until > now;
            (!leased && e.strikes >= max_deliveries) || e.dead_at.is_some_and(|d| d <= now)
        });
        *ch = live;
        let ids: Vec<MsgId> = dead.iter().map(|e| e.msg_id).collect();
        self.dead.entry(channel.into()).or_default().extend(ids.iter().copied());
        Ok(ids)
    }

    async fn stats(&self, channel: &str, now: i64) -> Result<ChannelStats, StoreError> {
        let mut st = ChannelStats {
            dead: self.dead.get(channel).map(|d| d.len() as u64).unwrap_or(0),
            ..Default::default()
        };
        for e in self.channels.get(channel).into_iter().flatten() {
            let leased = e.claimant.is_some() && e.lease_until > now;
            if leased {
                st.in_flight += 1;
            } else if e.not_before <= now {
                st.deliverable += 1;
            }
        }
        Ok(st)
    }

    async fn record_step(&mut self, txn: &[u8; 16], rec: &StepRecord) -> Result<(), StoreError> {
        let (sender, step, seq, prev, msg_id) = (rec.sender.as_str(), rec.step, rec.seq, rec.prev, rec.msg_id);
        let rcp_party = rec.rcp_party.as_deref();
        let head = self.heads.entry(*txn).or_default();
        if self.steps.contains_key(&(*txn, step)) {
            return Err(StoreError::StepTaken);
        }
        if step != head.last_step + 1 {
            return Err(StoreError::BadStep);
        }
        if prev != head.last_step_hash {
            return Err(StoreError::BadPrev);
        }
        let last_seq = head
            .last_seq_by_sender
            .iter()
            .find(|(s, _)| s == sender)
            .map(|(_, n)| *n)
            .unwrap_or(0);
        if seq != last_seq + 1 {
            return Err(StoreError::SeqGap);
        }
        self.steps.insert((*txn, step), (sender.into(), msg_id));
        head.last_step = step;
        head.last_step_hash = Some(msg_id);
        match head.last_seq_by_sender.iter_mut().find(|(s, _)| s == sender) {
            Some(e) => e.1 = seq,
            None => head.last_seq_by_sender.push((sender.into(), seq)),
        }
        for p in [Some(sender), rcp_party].into_iter().flatten() {
            if !head.parties.iter().any(|x| x == p) {
                head.parties.push(p.to_string());
            }
        }
        Ok(())
    }

    async fn txn_head(&self, txn: &[u8; 16]) -> Result<TxnHead, StoreError> {
        Ok(self.heads.get(txn).cloned().unwrap_or_default())
    }

    async fn step_at(&self, txn: &[u8; 16], step: u64) -> Result<Option<(String, MsgId)>, StoreError> {
        Ok(self.steps.get(&(*txn, step)).cloned())
    }

    async fn nonce_once(&mut self, sender: &str, nonce: &[u8; 16], now: i64, ttl_s: i64) -> Result<bool, StoreError> {
        self.nonces.retain(|_, exp| *exp > now);
        if self.nonces.contains_key(&(sender.into(), *nonce)) {
            return Ok(false);
        }
        self.nonces.insert((sender.into(), *nonce), now + ttl_s);
        Ok(true)
    }

    async fn nonce_epoch(&self) -> Result<i64, StoreError> {
        Ok(self.epoch)
    }
}

impl Digest for MemQueue {
    fn digest(&self) -> Hash {
        let mut h = Sha256::new();
        let mut chans: Vec<(&String, &Vec<Entry>)> = self.channels.iter().collect();
        chans.sort_by(|a, b| a.0.cmp(b.0));
        for (name, entries) in chans {
            h.update(name.as_bytes());
            let mut es: Vec<&Entry> = entries.iter().collect();
            es.sort_by_key(|e| e.order);
            for e in es {
                h.update(e.msg_id);
                h.update(e.delivery.to_be_bytes());
                h.update(e.strikes.to_be_bytes());
                h.update([e.ever_held as u8]);
                h.update(e.dead_at.map_or([0xff; 9], |d| {
                    let mut b = [0u8; 9];
                    b[1..].copy_from_slice(&d.to_be_bytes());
                    b
                }));
                h.update(e.claimant.as_deref().unwrap_or("").as_bytes());
                h.update(e.lease_until.to_be_bytes());
                h.update(e.not_before.to_be_bytes());
            }
        }
        let mut dead: Vec<(&String, &Vec<MsgId>)> = self.dead.iter().collect();
        dead.sort_by(|a, b| a.0.cmp(b.0));
        for (name, ids) in dead {
            h.update(name.as_bytes());
            for i in ids {
                h.update(i);
            }
        }
        let mut acked: Vec<(&String, Vec<&MsgId>)> = self.acked.iter().map(|(c, a)| (c, a.iter().collect())).collect();
        acked.sort_by(|a, b| a.0.cmp(b.0));
        for (name, mut ids) in acked {
            ids.sort();
            h.update(b"acked");
            h.update(name.as_bytes());
            for i in ids {
                h.update(i);
            }
        }
        let mut steps: Vec<_> = self.steps.iter().collect();
        steps.sort();
        for ((txn, step), (snd, id)) in steps {
            h.update(txn);
            h.update(step.to_be_bytes());
            h.update(snd.as_bytes());
            h.update(id);
        }
        let mut heads: Vec<(&[u8; 16], &TxnHead)> = self.heads.iter().collect();
        heads.sort_by(|a, b| a.0.cmp(b.0));
        for (txn, head) in heads {
            h.update(txn);
            h.update(head.last_step.to_be_bytes());
            h.update(head.last_step_hash.unwrap_or([0; 32]));
            let mut seqs = head.last_seq_by_sender.clone();
            seqs.sort();
            for (s, n) in seqs {
                h.update(s.as_bytes());
                h.update(n.to_be_bytes());
            }
            for p in &head.parties {
                h.update(p.as_bytes());
            }
        }
        let mut nonces: Vec<_> = self.nonces.iter().collect();
        nonces.sort();
        for ((s, n), exp) in nonces {
            h.update(s.as_bytes());
            h.update(n);
            h.update(exp.to_be_bytes());
        }
        h.update(self.epoch.to_be_bytes());
        h.finalize().into()
    }
}

#[derive(Default)]
pub struct MemBlob {
    blobs: BTreeMap<Hash, (Vec<u8>, Option<i64>)>,
    /// Test knob: while set, every read fails as an unreachable store would.
    pub down: bool,
    fail_get: Option<Hash>,
}

/// Test knobs, including fault injection for the paths that repair a write that did not finish.
impl MemBlob {
    /// Test knob: lose one blob, as a damaged store would.
    pub fn lose(&mut self, hash: &Hash) -> bool {
        self.blobs.remove(hash).is_some()
    }
    /// Test knob: whether any blob holds `needle` anywhere in its bytes.
    pub fn any_holds(&self, needle: &[u8]) -> bool {
        !needle.is_empty()
            && self
                .blobs
                .values()
                .any(|(b, _)| b.windows(needle.len()).any(|w| w == needle))
    }
    /// Drop one blob, as if its put never happened.
    pub fn forget(&mut self, hash: &Hash) {
        self.blobs.remove(hash);
    }
    /// Make every `get` of `hash` fail as `Unavailable` (`None` clears it).
    pub fn fail_get(&mut self, hash: Option<Hash>) {
        self.fail_get = hash;
    }
}

impl BlobStore for MemBlob {
    async fn put(&mut self, hash: Hash, bytes: Vec<u8>, expires: Option<i64>) -> Result<(), StoreError> {
        self.blobs.entry(hash).or_insert((bytes, expires));
        Ok(())
    }
    async fn get(&self, hash: &Hash) -> Result<Option<Vec<u8>>, StoreError> {
        if self.down {
            return Err(StoreError::Unavailable("blob store down".into()));
        }
        if self.fail_get.as_ref() == Some(hash) {
            return Err(StoreError::Unavailable("injected".into()));
        }
        Ok(self.blobs.get(hash).map(|(b, _)| b.clone()))
    }
    async fn expire(&mut self, now: i64) -> Result<usize, StoreError> {
        let before = self.blobs.len();
        self.blobs.retain(|_, (_, exp)| exp.is_none_or(|e| e > now));
        Ok(before - self.blobs.len())
    }
}

impl Digest for MemBlob {
    fn digest(&self) -> Hash {
        let mut h = Sha256::new();
        for (k, (b, exp)) in &self.blobs {
            h.update(k);
            h.update(b);
            h.update(exp.unwrap_or(i64::MIN).to_be_bytes());
        }
        h.finalize().into()
    }
}

#[derive(Default)]
pub struct MemCounter {
    counts: BTreeMap<(i64, String, String), u64>,
}

impl CounterStore for MemCounter {
    async fn bump(&mut self, minute: i64, code: &str, caller: &str) -> Result<u64, StoreError> {
        let c = self.counts.entry((minute, code.into(), caller.into())).or_insert(0);
        *c += 1;
        Ok(*c)
    }
    async fn rows(&self, minute: i64) -> Result<u64, StoreError> {
        Ok(self.counts.keys().filter(|(m, _, _)| *m == minute).count() as u64)
    }
    async fn closed(&self, now: i64) -> Result<Vec<ClosedCounter>, StoreError> {
        let current = now.div_euclid(60);
        Ok(self
            .counts
            .iter()
            .filter(|((m, _, _), _)| *m < current)
            .map(|((m, code, caller), n)| (*m, code.clone(), caller.clone(), *n))
            .collect())
    }
    async fn clear(&mut self, minute: i64) -> Result<(), StoreError> {
        self.counts.retain(|(m, _, _), _| *m != minute);
        Ok(())
    }
}

type LogEntry = (Hash, Vec<u8>, Option<Hash>);

#[derive(Default)]
pub struct MemRegistry {
    log: HashMap<String, Vec<LogEntry>>,
    state: HashMap<String, (Vec<u8>, Hash)>,
    frozen: HashSet<String>,
    /// §6.4 key store: an empty value is the tombstone.
    keys: HashMap<[u8; 16], Vec<u8>>,
}

impl KeyStore for MemRegistry {
    async fn key_put_once(&mut self, akid: &[u8; 16], blob: Vec<u8>) -> Result<(), StoreError> {
        self.keys.entry(*akid).or_insert(blob);
        Ok(())
    }
    async fn key_get(&self, akid: &[u8; 16]) -> Result<Option<StoredKey>, StoreError> {
        Ok(self.keys.get(akid).map(|b| match b.is_empty() {
            true => StoredKey::Shredded,
            false => StoredKey::Present(b.clone()),
        }))
    }
    async fn key_shred(&mut self, akid: &[u8; 16]) -> Result<(), StoreError> {
        self.keys.insert(*akid, Vec::new());
        Ok(())
    }
}

impl RegistryStore for MemRegistry {
    async fn append_entry(
        &mut self,
        subject: &str,
        entry_hash: Hash,
        entry_bytes: Vec<u8>,
        prev: Option<Hash>,
    ) -> Result<(), StoreError> {
        let log = self.log.entry(subject.into()).or_default();
        let expected = log.last().map(|(h, _, _)| *h);
        if prev != expected {
            return Err(StoreError::CasConflict);
        }
        log.push((entry_hash, entry_bytes, prev));
        Ok(())
    }
    async fn entries(&self, subject: &str) -> Result<Vec<(Hash, Vec<u8>)>, StoreError> {
        Ok(self
            .log
            .get(subject)
            .map(|l| l.iter().map(|(h, b, _)| (*h, b.clone())).collect())
            .unwrap_or_default())
    }
    async fn put_state(&mut self, subject: &str, state_bytes: Vec<u8>, derived_from: Hash) -> Result<(), StoreError> {
        self.state.insert(subject.into(), (state_bytes, derived_from));
        Ok(())
    }
    async fn get_state(&self, subject: &str) -> Result<Option<(Vec<u8>, Hash)>, StoreError> {
        Ok(self.state.get(subject).cloned())
    }
    async fn subjects(&self) -> Result<Vec<String>, StoreError> {
        let mut v: Vec<String> = self
            .log
            .iter()
            .filter(|(_, l)| !l.is_empty())
            .map(|(s, _)| s.clone())
            .collect();
        v.sort();
        Ok(v)
    }
    async fn set_frozen(&mut self, identity: &str, frozen: bool) -> Result<(), StoreError> {
        if frozen {
            self.frozen.insert(identity.into());
        } else {
            self.frozen.remove(identity);
        }
        Ok(())
    }
    async fn is_frozen(&self, identity: &str) -> Result<bool, StoreError> {
        Ok(self.frozen.contains(identity))
    }
}

#[derive(Default)]
struct LedgerInner {
    entries: Vec<(Hash, Vec<u8>)>,
    checkpoint: Option<Vec<u8>>,
    /// Appends still to refuse (see [`MemLedger::fail_appends`]).
    failing: u32,
    /// Appends to let through before `failing` starts (see [`MemLedger::fail_appends_after`]).
    passing: u32,
    /// Every `range` fails while set (see [`MemLedger::fail_range`]).
    fail_range: bool,
    /// The most rows one answer may hold (see [`MemLedger::limit_rows`]).
    max_rows: Option<u64>,
    /// The store fence as (active slot, epoch); `None` until armed.
    fence: Option<(String, u64)>,
    flipback_at: Option<i64>,
}

impl LedgerInner {
    /// The injected fault, spent one append at a time.
    fn fault(&mut self) -> Result<(), StoreError> {
        if self.failing == 0 {
            return Ok(());
        }
        if self.passing > 0 {
            self.passing -= 1;
            return Ok(());
        }
        self.failing -= 1;
        Err(StoreError::Unavailable("ledger: injected append failure".into()))
    }
}

/// The ledger. A handle: [`MemSpace::with_ledger`] shares it, because a space write appends its
/// ledger entry in the same step as its rows. `Arc<Mutex>`, not `Rc<RefCell>`: the store is
/// `Send`, as it was before it became shared, because test rigs serve a bus from threads.
#[derive(Default)]
pub struct MemLedger(Arc<Mutex<LedgerInner>>);

/// A poisoned lock means a test panicked holding it; refuse rather than read half a write.
fn lock(l: &Mutex<LedgerInner>) -> MutexGuard<'_, LedgerInner> {
    l.lock().expect("mem ledger lock poisoned")
}

impl MemLedger {
    /// Arm the store fence, as the operator path does on a store server.
    pub fn arm_fence(&self, slot: &str, epoch: u64) {
        lock(&self.0).fence = Some((slot.to_string(), epoch));
    }

    /// Mark the fence as moved back by the driver store token at `at`.
    pub fn mark_flipback(&self, at: i64) {
        lock(&self.0).flipback_at = Some(at);
    }

    /// The store fence as (active slot, epoch).
    pub fn fence(&self) -> Option<(String, u64)> {
        lock(&self.0).fence.clone()
    }

    /// A fault for tests: the next `n` appends fail as `Unavailable` and write nothing,
    /// on this handle and on every [`MemSpace`] that shares it (a space write's own entry).
    /// A compare-and-set conflict is checked first, as a real store would.
    pub fn fail_appends(&self, n: u32) {
        let mut l = lock(&self.0);
        l.failing = n;
        l.passing = 0;
    }
    /// As [`MemLedger::fail_appends`], after `ok` more appends go through: a failure part
    /// way through a run of appends.
    pub fn fail_appends_after(&self, ok: u32, n: u32) {
        let mut l = lock(&self.0);
        l.failing = n;
        l.passing = ok;
    }
    /// A fault for tests: while `on`, every `range` fails as `Unavailable`, so a test can show
    /// a path reads no range at all (A-148 F15).
    pub fn fail_range(&self, on: bool) {
        lock(&self.0).fail_range = on;
    }
    /// A fault for tests: an answer of more than `max` rows is refused as `Unavailable`, as the
    /// store server refuses one past its row limit.
    pub fn limit_rows(&self, max: u64) {
        lock(&self.0).max_rows = Some(max);
    }
    /// Another handle on the same ledger, for a test that plays a second instance writing to
    /// it from inside another store's call.
    pub fn share(&self) -> MemLedger {
        MemLedger(self.0.clone())
    }
}

impl LedgerStore for MemLedger {
    async fn head(&self) -> Result<Option<(u64, Hash)>, StoreError> {
        let l = lock(&self.0);
        Ok(l.entries.last().map(|(h, _)| ((l.entries.len() - 1) as u64, *h)))
    }
    async fn append(
        &mut self,
        expected_head: Option<Hash>,
        entry_hash: Hash,
        entry_bytes: Vec<u8>,
    ) -> Result<u64, StoreError> {
        let mut l = lock(&self.0);
        if l.entries.last().map(|(h, _)| *h) != expected_head {
            return Err(StoreError::CasConflict);
        }
        l.fault()?;
        l.entries.push((entry_hash, entry_bytes));
        Ok((l.entries.len() - 1) as u64)
    }
    /// One injected fault is spent at the SECOND write, after the first is in: the first is
    /// taken back, as a store transaction's rollback would.
    async fn append_pair(
        &mut self,
        expected_head: Option<Hash>,
        first: (Hash, Vec<u8>),
        second: (Hash, Vec<u8>),
    ) -> Result<u64, StoreError> {
        let mut l = lock(&self.0);
        if l.entries.last().map(|(h, _)| *h) != expected_head {
            return Err(StoreError::CasConflict);
        }
        l.entries.push(first);
        if let Err(e) = l.fault() {
            l.entries.pop();
            return Err(e);
        }
        l.entries.push(second);
        Ok((l.entries.len() - 2) as u64)
    }
    async fn append_advancing(
        &mut self,
        expected_head: Option<Hash>,
        entry: (Hash, Vec<u8>),
        slot: &str,
        epoch: u64,
    ) -> Result<u64, StoreError> {
        let mut l = lock(&self.0);
        if l.entries.last().map(|(h, _)| *h) != expected_head {
            return Err(StoreError::CasConflict);
        }
        l.fault()?;
        if !matches!(&l.fence, Some((active, at)) if active != slot && *at == epoch) {
            return Err(StoreError::Unavailable("fence: the advance moved nothing".into()));
        }
        l.fence = Some((slot.to_string(), epoch + 1));
        l.flipback_at = None;
        l.entries.push(entry);
        Ok((l.entries.len() - 1) as u64)
    }
    async fn get(&self, index: u64) -> Result<Option<(Hash, Vec<u8>)>, StoreError> {
        Ok(lock(&self.0).entries.get(index as usize).cloned())
    }
    async fn range_page(&self, from: u64, to: u64) -> Result<Vec<(u64, Hash, Vec<u8>)>, StoreError> {
        let l = lock(&self.0);
        if l.fail_range {
            return Err(StoreError::Unavailable("ledger: injected range failure".into()));
        }
        let rows: Vec<_> = l
            .entries
            .iter()
            .enumerate()
            .skip(from as usize)
            .take((to.saturating_sub(from)) as usize)
            .map(|(i, (h, b))| (i as u64, *h, b.clone()))
            .collect();
        if l.max_rows.is_some_and(|max| rows.len() as u64 > max) {
            return Err(StoreError::Unavailable(
                "ledger: more rows than one answer holds".into(),
            ));
        }
        Ok(rows)
    }
    async fn active_fence(&self) -> Result<Option<(String, u64)>, StoreError> {
        Ok(self.fence())
    }
    async fn fence_flipback_at(&self) -> Result<Option<i64>, StoreError> {
        Ok(lock(&self.0).flipback_at)
    }
    async fn checkpoint(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(lock(&self.0).checkpoint.clone())
    }
    async fn set_checkpoint(&mut self, expected_prev: Option<Vec<u8>>, note: Vec<u8>) -> Result<(), StoreError> {
        let mut g = lock(&self.0);
        if g.checkpoint != expected_prev {
            return Err(StoreError::CasConflict);
        }
        g.checkpoint = Some(note);
        Ok(())
    }
}

struct MemSpaceRow {
    row: SpaceRow,
    parties: BTreeMap<String, (u8, bool)>,
    head: SpaceHead,
    log: Vec<space::Entry>,
    memory: BTreeMap<String, MemoryHead>,
    cursors: HashMap<String, u64>,
    notice: u8,
    seed: Option<Vec<u8>>,
}

/// The reference space store. It appends to the ledger it was made with.
pub struct MemSpace {
    ledger: Arc<Mutex<LedgerInner>>,
    spaces: BTreeMap<Hash, MemSpaceRow>,
}

impl MemSpace {
    pub fn with_ledger(ledger: &MemLedger) -> MemSpace {
        MemSpace {
            ledger: ledger.0.clone(),
            spaces: BTreeMap::new(),
        }
    }
    fn ledger_head(&self) -> Option<Hash> {
        lock(&self.ledger).entries.last().map(|(h, _)| *h)
    }
    /// The space write's ledger entry. It runs before any row is touched, so a failed
    /// append leaves the space as it was (one transaction, as a SQL store would make it).
    ///
    /// `None` is a stale head. The caller's early [`Self::ledger_head`] check only orders the
    /// outcomes (`Stale` before `Exists` or `NoSpace`, as before); this check is the one that
    /// counts, because the ledger is shared and another handle may append between the two
    /// locks. The head is compared and the entry pushed under one guard, as a real store does
    /// in its transaction, and before the fault, as [`MemLedger`] checks its own appends.
    fn ledger_push(&self, a: LedgerAppend) -> Result<Option<u64>, StoreError> {
        let mut l = lock(&self.ledger);
        if l.entries.last().map(|(h, _)| *h) != a.expected_head {
            return Ok(None);
        }
        l.fault()?;
        l.entries.push((a.hash, a.bytes));
        Ok(Some((l.entries.len() - 1) as u64))
    }
}

impl SpaceStore for MemSpace {
    async fn create(&mut self, c: SpaceCreate) -> Result<SpaceOutcome, StoreError> {
        if self.ledger_head() != c.ledger.expected_head {
            return Ok(SpaceOutcome::Stale);
        }
        if self.spaces.contains_key(&c.id) || self.spaces.values().any(|s| s.row.name == c.name) {
            return Ok(SpaceOutcome::Exists);
        }
        let mut parties = BTreeMap::new();
        for (who, rights) in c.parties {
            if parties.insert(who, (rights, false)).is_some() {
                return Err(StoreError::Unavailable("space_party: a party twice".into()));
            }
        }
        let Some(ledger) = self.ledger_push(c.ledger)? else {
            return Ok(SpaceOutcome::Stale);
        };
        self.spaces.insert(
            c.id,
            MemSpaceRow {
                row: SpaceRow {
                    id: c.id,
                    name: c.name,
                    class: c.class,
                    record: c.record,
                    ledger,
                },
                parties,
                head: SpaceHead {
                    seq: 0,
                    closed: false,
                    ledger,
                },
                log: Vec::new(),
                memory: BTreeMap::new(),
                cursors: HashMap::new(),
                notice: c.notice,
                seed: c.seed,
            },
        );
        Ok(SpaceOutcome::Written { ledger })
    }

    async fn write(&mut self, w: SpaceWrite) -> Result<SpaceOutcome, StoreError> {
        w.check_shape()?;
        if self.ledger_head() != w.ledger.expected_head {
            return Ok(SpaceOutcome::Stale);
        }
        let Some(s) = self.spaces.get(&w.space) else {
            return Ok(SpaceOutcome::NoSpace);
        };
        if s.head.closed && !w.leaves {
            return Ok(SpaceOutcome::Closed);
        }
        if w.n != s.head.seq + 1 {
            return Err(StoreError::SeqGap);
        }
        if w.leaves && s.parties.get(&w.author).is_none_or(|p| p.1) {
            return Err(StoreError::Unavailable(
                "space_party: a leave by no party, or twice".into(),
            ));
        }
        match &w.key {
            None => {}
            Some(k) => {
                let head = s.memory.get(k).map(|m| m.version);
                if head != w.prev {
                    return Ok(SpaceOutcome::Conflict { head });
                }
            }
        }
        if s.log.iter().any(|e| e.version == w.version) {
            return Err(StoreError::Unavailable("space_log: a version twice".into()));
        }
        let Some(ledger) = self.ledger_push(w.ledger)? else {
            return Ok(SpaceOutcome::Stale);
        };
        let s = self.spaces.get_mut(&w.space).expect("checked above");
        if let Some(k) = &w.key {
            s.memory.insert(
                k.clone(),
                MemoryHead {
                    n: w.n,
                    version: w.version,
                    kind: w.kind.clone(),
                },
            );
        }
        if w.leaves
            && let Some(p) = s.parties.get_mut(&w.author)
        {
            p.1 = true;
        }
        s.head = SpaceHead {
            seq: w.n,
            closed: s.head.closed || w.closes,
            ledger,
        };
        s.log.push(space::Entry {
            n: w.n,
            version: w.version,
            key: w.key,
            mid: w.mid,
            kind: w.kind,
            author: w.author,
            header: w.header,
            len: w.len,
            ledger,
            body: w.body,
        });
        Ok(SpaceOutcome::Written { ledger })
    }

    async fn space(&self, id: &Hash) -> Result<Option<SpaceRow>, StoreError> {
        Ok(self.spaces.get(id).map(|s| s.row.clone()))
    }
    async fn audit_seed(&self, id: &Hash) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.spaces.get(id).and_then(|s| s.seed.clone()))
    }
    async fn space_by_name(&self, name: &str) -> Result<Option<SpaceRow>, StoreError> {
        Ok(self.spaces.values().find(|s| s.row.name == name).map(|s| s.row.clone()))
    }
    async fn parties(&self, id: &Hash) -> Result<Vec<Party>, StoreError> {
        Ok(self
            .spaces
            .get(id)
            .map(|s| {
                s.parties
                    .iter()
                    .map(|(who, (rights, gone))| Party {
                        who: who.clone(),
                        rights: *rights,
                        gone: *gone,
                    })
                    .collect()
            })
            .unwrap_or_default())
    }
    async fn mine(&self, who: &str) -> Result<Vec<(Hash, u8)>, StoreError> {
        Ok(self
            .spaces
            .iter()
            .filter_map(|(id, s)| match s.parties.get(who) {
                Some((rights, false)) => Some((*id, *rights)),
                _ => None,
            })
            .collect())
    }
    async fn head(&self, id: &Hash) -> Result<Option<SpaceHead>, StoreError> {
        Ok(self.spaces.get(id).map(|s| s.head.clone()))
    }
    async fn memory(&self, id: &Hash, key: &str) -> Result<Option<MemoryHead>, StoreError> {
        Ok(self.spaces.get(id).and_then(|s| s.memory.get(key).cloned()))
    }
    async fn log(&self, id: &Hash, after: u64, max: u32) -> Result<Vec<space::Entry>, StoreError> {
        Ok(self
            .spaces
            .get(id)
            .map(|s| {
                s.log
                    .iter()
                    .filter(|e| e.n > after)
                    .take(max as usize)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default())
    }
    async fn version(&self, id: &Hash, version: &Hash) -> Result<Option<space::Entry>, StoreError> {
        Ok(self
            .spaces
            .get(id)
            .and_then(|s| s.log.iter().find(|e| &e.version == version).cloned()))
    }
    async fn list(&self, id: &Hash, after: Option<&str>, max: u32) -> Result<Vec<space::Entry>, StoreError> {
        let Some(s) = self.spaces.get(id) else {
            return Ok(Vec::new());
        };
        Ok(s.memory
            .iter()
            .filter(|(k, _)| after.is_none_or(|a| k.as_str() > a))
            .take(max as usize)
            .map(|(_, m)| {
                let mut e = s.log[(m.n - 1) as usize].clone();
                e.body = None;
                e
            })
            .collect())
    }
    async fn cursor(&self, id: &Hash, reader: &str) -> Result<u64, StoreError> {
        Ok(self
            .spaces
            .get(id)
            .and_then(|s| s.cursors.get(reader).copied())
            .unwrap_or(0))
    }
    async fn mark(&mut self, id: &Hash, reader: &str, upto: u64) -> Result<u64, StoreError> {
        let Some(s) = self.spaces.get_mut(id) else {
            return Ok(0);
        };
        let at = s.cursors.entry(reader.to_string()).or_insert(0);
        *at = (*at).max(upto.min(s.head.seq));
        Ok(*at)
    }
    async fn changed(&self, who: &str, read_mask: u8) -> Result<u64, StoreError> {
        Ok(self
            .spaces
            .values()
            .filter(|s| s.notice == space::NOTICE_PARTIES)
            .filter(|s| matches!(s.parties.get(who), Some((r, false)) if r & read_mask != 0))
            .filter(|s| s.head.seq > s.cursors.get(who).copied().unwrap_or(0))
            .filter(|s| s.log.last().is_some_and(|e| e.author != who))
            .count() as u64)
    }
    async fn open_topic(&mut self, row: SpaceRow, notice: u8) -> Result<SpaceOutcome, StoreError> {
        match self.spaces.get(&row.id) {
            Some(s) if s.row.name == row.name => return Ok(SpaceOutcome::Written { ledger: s.row.ledger }),
            Some(_) => return Ok(SpaceOutcome::Exists),
            None if self.spaces.values().any(|s| s.row.name == row.name) => return Ok(SpaceOutcome::Exists),
            None => {}
        }
        let ledger = row.ledger;
        self.spaces.insert(
            row.id,
            MemSpaceRow {
                row,
                parties: BTreeMap::new(),
                head: SpaceHead {
                    seq: 0,
                    closed: false,
                    ledger,
                },
                log: Vec::new(),
                memory: BTreeMap::new(),
                cursors: HashMap::new(),
                notice,
                // a topic is never sealed (D7)
                seed: None,
            },
        );
        Ok(SpaceOutcome::Written { ledger })
    }
    async fn changed_in(&self, id: &Hash, who: &str) -> Result<bool, StoreError> {
        Ok(self.spaces.get(id).is_some_and(|s| {
            s.head.seq > s.cursors.get(who).copied().unwrap_or(0) && s.log.last().is_some_and(|e| e.author != who)
        }))
    }
}

#[derive(Default)]
pub struct MemPayload {
    blobs: BTreeMap<Hash, (Vec<u8>, String, Option<i64>)>,
    holds: HashSet<Hash>,
}

impl PayloadStore for MemPayload {
    async fn put(&mut self, bh: Hash, body: Vec<u8>, class: &str, expires: Option<i64>) -> Result<(), StoreError> {
        // Q3-10: the first writer's class; the later expiry, and `None` (never) beats any time.
        match self.blobs.get_mut(&bh) {
            Some((b, _, exp)) => {
                *b = body;
                *exp = match (*exp, expires) {
                    (Some(a), Some(n)) => Some(a.max(n)),
                    _ => None,
                };
            }
            None => {
                self.blobs.insert(bh, (body, class.into(), expires));
            }
        }
        Ok(())
    }
    async fn get(&self, bh: &Hash) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.blobs.get(bh).map(|(b, _, _)| b.clone()))
    }
    async fn delete(&mut self, bh: &Hash) -> Result<bool, StoreError> {
        if self.holds.contains(bh) {
            return Ok(false);
        }
        Ok(self.blobs.remove(bh).is_some())
    }
    async fn expire(&mut self, now: i64) -> Result<usize, StoreError> {
        let before = self.blobs.len();
        let holds = &self.holds;
        self.blobs
            .retain(|h, (_, _, exp)| holds.contains(h) || exp.is_none_or(|e| e > now));
        Ok(before - self.blobs.len())
    }
    async fn legal_hold(&mut self, bh: &Hash, on: bool) -> Result<(), StoreError> {
        if on {
            self.holds.insert(*bh);
        } else {
            self.holds.remove(bh);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{LedgerAppend, LedgerStore, MemLedger, MemSpace};
    use crate::{LEDGER_PAGE, block_on, conformance};

    /// `range` never asks for more than a page, whatever the ledger's length, and what it gives
    /// back is what one read would have given: every entry once, in order, across a page's edge.
    #[test]
    fn a_ledger_range_is_read_in_pages_and_loses_nothing_at_an_edge() {
        block_on(async {
            let mut l = MemLedger::default();
            let n = 2 * LEDGER_PAGE + 1;
            let mut head = None;
            for i in 0..n {
                let mut h = [0u8; 32];
                h[..8].copy_from_slice(&i.to_be_bytes());
                l.append(head, h, i.to_be_bytes().to_vec()).await.unwrap();
                head = Some(h);
            }
            l.limit_rows(LEDGER_PAGE);
            assert!(l.range_page(0, LEDGER_PAGE + 1).await.is_err(), "the limit is in force");
            // [from, to), and past the end, where what there is comes back
            for (from, to) in [
                (0, n),
                (0, LEDGER_PAGE),
                (0, 2 * LEDGER_PAGE),
                (LEDGER_PAGE - 1, LEDGER_PAGE + 1),
                (3, LEDGER_PAGE + 4),
                (n - 1, u64::MAX),
                (n, n + 5),
                (5, 5),
                (6, 5),
            ] {
                let got: Vec<u64> = l.range(from, to).await.unwrap().iter().map(|r| r.0).collect();
                let want: Vec<u64> = (from..to.min(n)).collect();
                assert_eq!(got, want, "[{from}, {to})");
            }
            // a page that fails fails the read: a short answer would pass for a short ledger
            l.fail_range(true);
            assert!(l.range(0, n).await.is_err());
        });
    }

    #[test]
    fn the_mem_ledger_passes_the_ledger_harness_and_the_pair_fault_test() {
        block_on(conformance::ledger(MemLedger::default())).unwrap();
        // one injected fault, spent at the pair's second write
        let l = MemLedger::default();
        l.fail_appends(1);
        block_on(conformance::ledger_pair_fault(l)).unwrap();
    }

    #[test]
    fn an_advancing_append_writes_both_or_neither() {
        let mut l = MemLedger::default();
        let unarmed = block_on(l.append_advancing(None, ([1; 32], b"a".to_vec()), "green", 1));
        assert!(unarmed.is_err());
        assert_eq!(block_on(l.active_fence()).unwrap(), None);
        l.arm_fence("blue", 1);
        assert_eq!(block_on(l.active_fence()).unwrap(), Some(("blue".to_string(), 1)));
        for (slot, epoch) in [("green", 0), ("blue", 1)] {
            let refused = block_on(l.append_advancing(None, ([1; 32], b"a".to_vec()), slot, epoch));
            assert!(refused.is_err(), "{slot} {epoch}");
        }
        assert_eq!(block_on(l.head()).unwrap(), None);
        assert_eq!(l.fence(), Some(("blue".to_string(), 1)));
        let at = block_on(l.append_advancing(None, ([1; 32], b"a".to_vec()), "green", 1)).unwrap();
        assert_eq!(at, 0);
        assert_eq!(l.fence(), Some(("green".to_string(), 2)));
    }

    #[test]
    fn mem_queue_passes_the_queue_harnesses_with_f4() {
        use super::MemQueue;
        block_on(conformance::queue(MemQueue::default())).unwrap();
        block_on(conformance::queue_f4(MemQueue::default())).unwrap();
        block_on(conformance::no_write_on_reject(MemQueue::default())).unwrap();
        block_on(conformance::no_write_on_reject_f4(MemQueue::default())).unwrap();
    }

    #[test]
    fn mem_space_passes_the_conformance_harness() {
        let l = MemLedger::default();
        let s = MemSpace::with_ledger(&l);
        block_on(conformance::space(s, l)).unwrap();
    }

    /// Another handle appends between the early head check and the push: the push sees the
    /// moved head under its own guard and writes nothing.
    #[test]
    fn a_space_push_on_a_head_that_moved_under_it_writes_nothing() {
        let mut l = MemLedger::default();
        let s = MemSpace::with_ledger(&l);
        let head = s.ledger_head();
        block_on(l.append(head, [1; 32], b"other".to_vec())).unwrap();
        let a = LedgerAppend {
            expected_head: head,
            hash: [2; 32],
            bytes: b"mine".to_vec(),
        };
        assert_eq!(s.ledger_push(a).unwrap(), None);
        assert_eq!(block_on(l.head()).unwrap(), Some((0, [1; 32])));
    }
}
