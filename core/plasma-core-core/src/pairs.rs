// SPDX-License-Identifier: AGPL-3.0-only

//! A-282: the pair counter. One small row per pair of agents holds, for each inbox message
//! between them, the few times and counts the queue does not keep, and each side's last send.
//! A send reads the row and answers what is waiting, in progress and expired.
//!
//! It is a reading aid, not a record: nothing here decides whether a message is delivered or
//! dead, and every store fault is swallowed, so it can never fail a send, a pickup or an ack.
//! The rows are meta rows written through [`QueueStore::topic_apply`], under slot names no
//! topic or cubby uses, so no store needs a new statement.

use ciborium::value::{Integer, Value};
use plasma_core_crypto::canonical;
use plasma_core_store::{QueueStore, StoreError};

/// How long a record is kept after its message left the queue (done, or past its limit).
pub(crate) const KEEP_S: i64 = 7 * 86_400;
/// Finished records kept per direction, newest first.
const KEEP_FINISHED: usize = 50;
/// The most records one row holds. Past it the oldest finished go first, so the counts of a
/// pair this busy are a floor.
const MAX_RECORDS: usize = 512;
/// The most peers one agent's list holds, and so the most lines a pickup answers.
const MAX_PEERS: usize = 64;
/// The most rows the status call answers for one peer.
const MAX_ROWS: usize = 50;

/// What a sender is told about one peer. Counts and an age, never content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub waiting: u64,
    pub in_progress: u64,
    pub expired: u64,
    pub oldest_s: Option<i64>,
}

impl Counts {
    pub fn is_empty(&self) -> bool {
        self.waiting == 0 && self.in_progress == 0 && self.expired == 0
    }

    /// `[waiting, in_progress, expired, oldest_waiting_s | null]`.
    pub fn to_value(self) -> Value {
        Value::Array(vec![
            num(self.waiting as i64),
            num(self.in_progress as i64),
            num(self.expired as i64),
            opt(self.oldest_s),
        ])
    }
}

/// What became of one message, and since when. No text, subject or class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Row {
    pub id: [u8; 32],
    /// `waiting`, `picked_up`, `answered`, `done` or `expired`.
    pub state: &'static str,
    pub at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rec {
    id: [u8; 32],
    /// 0: the pair's first id sent it; 1: its second.
    from: usize,
    sent: i64,
    /// `None` while the bus holds it back (a freeze): the age limit has not started.
    dead_at: Option<i64>,
    lease_until: i64,
    strikes: u32,
    picked: Option<i64>,
    answered: Option<i64>,
    done: Option<i64>,
    /// Written when the bus cleared it as dead.
    cleared: Option<i64>,
}

impl Rec {
    /// When this message passed one of the bus's limits, by the same test the queue's
    /// `dead_letter` applies, whether or not the bus has cleared it yet.
    fn passed(&self, now: i64, max_deliveries: u32) -> Option<i64> {
        if self.cleared.is_some() {
            return self.cleared;
        }
        let by_age = self.dead_at.filter(|t| *t <= now);
        let by_count = (self.strikes >= max_deliveries && self.lease_until <= now).then_some(self.lease_until);
        by_age.into_iter().chain(by_count).min()
    }

    /// When it left the queue: acked, or past a limit.
    fn left(&self, now: i64, max_deliveries: u32) -> Option<i64> {
        self.done.or_else(|| self.passed(now, max_deliveries))
    }

    fn kept(&self, now: i64, max_deliveries: u32) -> bool {
        self.left(now, max_deliveries)
            .is_none_or(|t| now.saturating_sub(t) <= KEEP_S)
    }

    /// `done` and `answered` come first, so an answered message never reads as expired.
    fn row(&self, now: i64, max_deliveries: u32) -> Row {
        let (state, at) = if let Some(t) = self.done {
            ("done", t)
        } else if let Some(t) = self.answered {
            ("answered", t)
        } else if let Some(t) = self.passed(now, max_deliveries) {
            ("expired", t)
        } else if let Some(t) = self.picked {
            ("picked_up", t)
        } else {
            ("waiting", self.sent)
        };
        Row { id: self.id, state, at }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Pair {
    last_send: [Option<i64>; 2],
    recs: Vec<Rec>,
}

impl Pair {
    /// What `me` is told. Both directions count; only `expired` depends on the side.
    pub(crate) fn counts(&self, me: usize, now: i64, max_deliveries: u32) -> Counts {
        let mut c = Counts::default();
        for r in &self.recs {
            if r.answered.is_some() || r.done.is_some() {
                continue;
            }
            match r.passed(now, max_deliveries) {
                Some(t) => {
                    if self.last_send[me].is_none_or(|last| t > last) {
                        c.expired += 1;
                    }
                }
                None if r.picked.is_some() => c.in_progress += 1,
                None => {
                    c.waiting += 1;
                    let age = now.saturating_sub(r.sent).max(0);
                    c.oldest_s = Some(c.oldest_s.map_or(age, |o| o.max(age)));
                }
            }
        }
        c
    }

    /// The messages side `me` sent, newest first.
    pub(crate) fn rows(&self, me: usize, now: i64, max_deliveries: u32) -> Vec<Row> {
        self.recs
            .iter()
            .rev()
            .filter(|r| r.from == me && r.kept(now, max_deliveries))
            .take(MAX_ROWS)
            .map(|r| r.row(now, max_deliveries))
            .collect()
    }

    /// Record a send by side `from` and return the counts as they stood before it. A second
    /// call for the same message (a send finished by its retry) adds nothing.
    pub(crate) fn send(
        &mut self,
        from: usize,
        id: [u8; 32],
        now: i64,
        dead_at: Option<i64>,
        max_deliveries: u32,
    ) -> Counts {
        let known = self.recs.iter().position(|r| r.id == id);
        if let Some(i) = known {
            let mut others = self.clone();
            others.recs.remove(i);
            return others.counts(from, now, max_deliveries);
        }
        let counts = self.counts(from, now, max_deliveries);
        self.last_send[from] = Some(now);
        self.recs.push(Rec {
            id,
            from,
            sent: now,
            dead_at,
            lease_until: 0,
            strikes: 0,
            picked: None,
            answered: None,
            done: None,
            cleared: None,
        });
        counts
    }

    fn rec(&mut self, id: &[u8; 32]) -> Option<&mut Rec> {
        self.recs.iter_mut().find(|r| r.id == *id)
    }

    /// Side `by` replied to `id`. Only the recipient's reply answers a message.
    pub(crate) fn answered(&mut self, id: &[u8; 32], by: usize, to_self: bool, now: i64) {
        if let Some(r) = self.rec(id)
            && (r.from != by || to_self)
        {
            r.answered.get_or_insert(now);
        }
    }

    /// Released from a freeze hold: the age limit starts.
    pub(crate) fn released(&mut self, id: &[u8; 32], dead_at: i64) {
        if let Some(r) = self.rec(id) {
            r.dead_at = Some(dead_at);
        }
    }

    pub(crate) fn picked(&mut self, id: &[u8; 32], lease_until: i64, now: i64) {
        if let Some(r) = self.rec(id) {
            r.picked.get_or_insert(now);
            r.lease_until = lease_until;
            r.strikes = r.strikes.saturating_add(1);
        }
    }

    /// The recipient renewed its lease: the tries start again.
    pub(crate) fn held(&mut self, id: &[u8; 32], lease_until: i64) {
        if let Some(r) = self.rec(id) {
            r.lease_until = lease_until;
            r.strikes = 0;
        }
    }

    /// Put off: the lease is released now.
    pub(crate) fn put_off(&mut self, id: &[u8; 32], now: i64) {
        if let Some(r) = self.rec(id) {
            r.lease_until = now;
        }
    }

    pub(crate) fn done(&mut self, id: &[u8; 32], now: i64) {
        if let Some(r) = self.rec(id) {
            r.done.get_or_insert(now);
        }
    }

    /// The bus cleared it as dead. The time kept is when it passed the limit.
    pub(crate) fn cleared(&mut self, id: &[u8; 32], now: i64, max_deliveries: u32) {
        if let Some(r) = self.rec(id) {
            r.cleared = Some(r.passed(now, max_deliveries).unwrap_or(now));
        }
    }

    /// Drop what is too old or too much to keep.
    pub(crate) fn prune(&mut self, now: i64, max_deliveries: u32) {
        self.recs.retain(|r| r.kept(now, max_deliveries));
        // records are in send order: walk back from the newest, counting the finished ones
        let mut finished = [0usize; 2];
        let mut keep: Vec<bool> = self
            .recs
            .iter()
            .rev()
            .map(|r| {
                if r.done.is_none() && r.answered.is_none() {
                    return true;
                }
                finished[r.from] += 1;
                finished[r.from] <= KEEP_FINISHED
            })
            .collect();
        keep.reverse();
        let mut keep = keep.into_iter();
        self.recs.retain(|_| keep.next().unwrap_or(true));
        while self.recs.len() > MAX_RECORDS {
            let i = self
                .recs
                .iter()
                .position(|r| r.done.is_some() || r.answered.is_some())
                .or_else(|| self.recs.iter().position(|r| r.passed(now, max_deliveries).is_some()))
                .unwrap_or(0);
            self.recs.remove(i);
        }
    }

    fn encode(&self) -> Option<Vec<u8>> {
        let recs = self
            .recs
            .iter()
            .map(|r| {
                Value::Array(vec![
                    Value::Bytes(r.id.to_vec()),
                    num(r.from as i64),
                    num(r.sent),
                    opt(r.dead_at),
                    num(r.lease_until),
                    num(i64::from(r.strikes)),
                    opt(r.picked),
                    opt(r.answered),
                    opt(r.done),
                    opt(r.cleared),
                ])
            })
            .collect();
        canonical::encode(&Value::Array(vec![
            num(1),
            opt(self.last_send[0]),
            opt(self.last_send[1]),
            Value::Array(recs),
        ]))
        .ok()
    }

    /// `None` for a row this version cannot read: it is left alone.
    fn decode(bytes: &[u8]) -> Option<Pair> {
        let Value::Array(top) = canonical::decode_strict(bytes).ok()? else {
            return None;
        };
        let [version, a, b, Value::Array(rows)] = top.as_slice() else {
            return None;
        };
        if int_of(version)? != 1 {
            return None;
        }
        let mut recs = Vec::with_capacity(rows.len());
        for row in rows {
            let Value::Array(f) = row else { return None };
            let [
                Value::Bytes(id),
                from,
                sent,
                dead_at,
                lease,
                strikes,
                picked,
                answered,
                done,
                cleared,
            ] = f.as_slice()
            else {
                return None;
            };
            recs.push(Rec {
                id: id.as_slice().try_into().ok()?,
                from: usize::try_from(int_of(from)?).ok().filter(|s| *s < 2)?,
                sent: int_of(sent)?,
                dead_at: opt_of(dead_at)?,
                lease_until: int_of(lease)?,
                strikes: u32::try_from(int_of(strikes)?).ok()?,
                picked: opt_of(picked)?,
                answered: opt_of(answered)?,
                done: opt_of(done)?,
                cleared: opt_of(cleared)?,
            });
        }
        Some(Pair {
            last_send: [opt_of(a)?, opt_of(b)?],
            recs,
        })
    }

    fn from_row(row: Option<&Vec<u8>>) -> Option<Pair> {
        match row {
            None => Some(Pair::default()),
            Some(b) => Pair::decode(b),
        }
    }
}

fn num(v: i64) -> Value {
    Value::Integer(Integer::from(v))
}

fn opt(v: Option<i64>) -> Value {
    v.map_or(Value::Null, num)
}

fn int_of(v: &Value) -> Option<i64> {
    v.as_integer().and_then(|i| i64::try_from(i128::from(i)).ok())
}

fn opt_of(v: &Value) -> Option<Option<i64>> {
    match v {
        Value::Null => Some(None),
        v => int_of(v).map(Some),
    }
}

fn pair_slot(a: &str, b: &str) -> String {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    format!("pair/{lo}/{hi}")
}

fn peers_slot(who: &str) -> String {
    format!("peers/{who}")
}

/// Which side of the pair `who` is.
fn side(who: &str, other: &str) -> usize {
    usize::from(who > other)
}

fn peers_of(row: Option<&Vec<u8>>) -> Option<Vec<String>> {
    let Some(bytes) = row else {
        return Some(Vec::new());
    };
    let Value::Array(a) = canonical::decode_strict(bytes).ok()? else {
        return None;
    };
    a.into_iter().map(|v| v.into_text().ok()).collect()
}

/// The new peer list, if `peer` is not on it yet.
fn with_peer(row: Option<&Vec<u8>>, peer: &str) -> Option<Vec<u8>> {
    let mut peers = peers_of(row)?;
    if peers.iter().any(|p| p == peer) || peers.len() >= MAX_PEERS {
        return None;
    }
    peers.push(peer.into());
    peers.sort();
    canonical::encode(&Value::Array(peers.into_iter().map(Value::Text).collect())).ok()
}

/// One accepted inbox send.
pub(crate) struct Sent<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub id: [u8; 32],
    /// `None` when the send is held back by a freeze.
    pub dead_at: Option<i64>,
    /// The message this one is a reply to.
    pub answers: Option<[u8; 32]>,
}

/// Record a send, mark what it answers, and return the sender's counts for that peer as they
/// stood before it. `None` if they cannot be worked out.
pub(crate) async fn on_send<Q: QueueStore>(q: &mut Q, m: Sent<'_>, now: i64, max: u32) -> Option<Counts> {
    let slots = [pair_slot(m.from, m.to), peers_slot(m.from), peers_slot(m.to)];
    let me = side(m.from, m.to);
    let mut counts = None;
    q.topic_apply(&slots, &mut |rows| {
        counts = None;
        let Some(mut pair) = Pair::from_row(rows.first().and_then(Option::as_ref)) else {
            return Vec::new();
        };
        if let Some(answered) = m.answers {
            pair.answered(&answered, me, m.from == m.to, now);
        }
        counts = Some(pair.send(me, m.id, now, m.dead_at, max));
        pair.prune(now, max);
        let mut writes = Vec::new();
        if let Some(row) = pair.encode() {
            writes.push((slots[0].clone(), Some(row)));
        }
        for (i, peer) in [(1, m.to), (2, m.from)] {
            if let Some(list) = with_peer(rows.get(i).and_then(Option::as_ref), peer) {
                writes.push((slots[i].clone(), Some(list)));
            }
        }
        // to oneself the two lists are one row
        writes.dedup_by(|a, b| a.0 == b.0);
        writes
    })
    .await
    .ok()?;
    counts
}

/// Change the row of the pair (`a`, `b`). Best effort: a fault leaves the row as it was.
pub(crate) async fn update<Q: QueueStore>(q: &mut Q, a: &str, b: &str, change: impl Fn(&mut Pair)) {
    let slot = [pair_slot(a, b)];
    let _ = q
        .topic_apply(&slot, &mut |rows| {
            let Some(row) = rows.first().and_then(Option::as_ref) else {
                return Vec::new();
            };
            let Some(mut pair) = Pair::decode(row) else {
                return Vec::new();
            };
            change(&mut pair);
            match pair.encode() {
                Some(new) if new != *row => vec![(slot[0].clone(), Some(new))],
                _ => Vec::new(),
            }
        })
        .await;
}

/// The rows of the messages `me` sent to `peer`. Read only. `Ok(None)`: a row this version
/// cannot read, which is not the same as no messages.
pub(crate) async fn sent_rows<Q: QueueStore>(
    q: &Q,
    me: &str,
    peer: &str,
    now: i64,
    max: u32,
) -> Result<Option<Vec<Row>>, StoreError> {
    let rows = q.topic_rows(&[pair_slot(me, peer)]).await?;
    let pair = Pair::from_row(rows.first().and_then(Option::as_ref));
    Ok(pair.map(|p| p.rows(side(me, peer), now, max)))
}

/// Every pair of `me` with something to report, by peer name. Read only.
pub(crate) async fn lines<Q: QueueStore>(q: &Q, me: &str, now: i64, max: u32) -> Vec<(String, Counts)> {
    let Ok(rows) = q.topic_rows(&[peers_slot(me)]).await else {
        return Vec::new();
    };
    let peers = peers_of(rows.first().and_then(Option::as_ref)).unwrap_or_default();
    if peers.is_empty() {
        return Vec::new();
    }
    let slots: Vec<String> = peers.iter().map(|p| pair_slot(me, p)).collect();
    let Ok(rows) = q.topic_rows(&slots).await else {
        return Vec::new();
    };
    peers
        .into_iter()
        .zip(rows)
        .filter_map(|(peer, row)| {
            let c = Pair::decode(row.as_ref()?)?.counts(side(me, &peer), now, max);
            (!c.is_empty()).then_some((peer, c))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: u32 = 5;
    const DAY: i64 = 86_400;

    fn id(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn send(p: &mut Pair, from: usize, n: u8, now: i64) -> Counts {
        p.send(from, id(n), now, Some(now + DAY), MAX)
    }

    #[test]
    fn both_sides_read_the_same_waiting_and_in_progress() {
        let mut p = Pair::default();
        assert!(
            send(&mut p, 0, 1, 100).is_empty(),
            "the message being sent is not counted"
        );
        send(&mut p, 1, 2, 200);
        p.picked(&id(2), 2_000, 250);
        let (a, b) = (p.counts(0, 400, MAX), p.counts(1, 400, MAX));
        assert_eq!(a, b);
        assert_eq!((a.waiting, a.in_progress, a.expired, a.oldest_s), (1, 1, 0, Some(300)));
    }

    #[test]
    fn an_expired_message_is_reported_once_and_before_the_bus_clears_it() {
        let mut p = Pair::default();
        send(&mut p, 0, 1, 100);
        let later = 100 + DAY;
        assert_eq!(send(&mut p, 0, 2, later).expired, 1);
        assert_eq!(send(&mut p, 0, 3, later + 1).expired, 0);
        // the other side has not sent: it is still news there
        assert_eq!(p.counts(1, later + 1, MAX).expired, 1);
    }

    #[test]
    fn a_first_send_reports_every_expired_message_still_recorded() {
        let mut p = Pair::default();
        send(&mut p, 0, 1, 100);
        send(&mut p, 0, 2, 101);
        assert_eq!(p.counts(1, 100 + 2 * DAY, MAX).expired, 2);
    }

    #[test]
    fn five_tries_expire_it_when_the_last_lease_ends_and_a_renewal_starts_again() {
        let mut p = Pair::default();
        send(&mut p, 0, 1, 100);
        for n in 0..5 {
            p.picked(&id(1), 2_000 + n, 200 + n);
        }
        assert_eq!(p.counts(0, 2_003, MAX).in_progress, 1, "the lease is live");
        assert_eq!(p.counts(0, 2_004, MAX).expired, 1);
        p.held(&id(1), 9_000);
        assert_eq!(p.counts(0, 2_004, MAX).in_progress, 1);
    }

    #[test]
    fn put_off_on_the_fifth_try_expires_it_at_once() {
        let mut p = Pair::default();
        send(&mut p, 0, 1, 100);
        for n in 0..5 {
            p.picked(&id(1), 2_000 + n, 200 + n);
        }
        p.put_off(&id(1), 300);
        assert_eq!(p.counts(1, 300, MAX).expired, 1);
    }

    #[test]
    fn an_answered_or_done_message_is_in_no_count() {
        let mut p = Pair::default();
        send(&mut p, 0, 1, 100);
        send(&mut p, 0, 2, 100);
        p.answered(&id(1), 0, false, 150);
        assert_eq!(
            p.counts(0, 150, MAX).waiting,
            2,
            "a sender cannot answer its own message"
        );
        p.answered(&id(1), 1, false, 150);
        p.done(&id(2), 160);
        assert!(p.counts(0, 100 + 3 * DAY, MAX).is_empty());
    }

    #[test]
    fn a_frozen_message_waits_until_its_age_limit_starts() {
        let mut p = Pair::default();
        p.send(0, id(1), 100, None, MAX);
        assert_eq!(p.counts(0, 100 + 9 * DAY, MAX).waiting, 1);
        p.released(&id(1), 100 + 10 * DAY);
        assert_eq!(p.counts(0, 100 + 10 * DAY, MAX).expired, 1);
    }

    #[test]
    fn a_retried_send_adds_nothing() {
        let mut p = Pair::default();
        send(&mut p, 0, 1, 100);
        send(&mut p, 0, 2, 200);
        let before = p.clone();
        assert_eq!(send(&mut p, 0, 2, 300).waiting, 1);
        assert_eq!(p, before);
    }

    #[test]
    fn records_leave_after_a_week_and_finished_ones_are_bounded() {
        let mut p = Pair::default();
        for n in 0..60 {
            send(&mut p, 0, n, 100);
            p.done(&id(n), 110);
        }
        send(&mut p, 0, 200, 120);
        p.prune(130, MAX);
        assert_eq!(p.recs.len(), KEEP_FINISHED + 1);
        p.prune(110 + KEEP_S + 1, MAX);
        assert_eq!(p.recs.len(), 1, "the unfinished one passed its limit later");
        p.prune(120 + DAY + KEEP_S + 1, MAX);
        assert!(p.recs.is_empty());
    }

    fn states(p: &Pair, me: usize, now: i64) -> Vec<(u8, &'static str, i64)> {
        p.rows(me, now, MAX)
            .into_iter()
            .map(|r| (r.id[0], r.state, r.at))
            .collect()
    }

    #[test]
    fn the_status_call_shows_each_of_the_five_states_newest_first() {
        let mut p = Pair::default();
        for n in 1..=5 {
            send(&mut p, 0, n, 100 + i64::from(n));
        }
        p.picked(&id(2), 9_000, 200);
        p.picked(&id(3), 9_000, 201);
        p.answered(&id(3), 1, false, 210);
        p.done(&id(4), 220);
        p.put_off(&id(5), 230);
        for n in 0..5 {
            p.picked(&id(5), 240 + n, 230 + n);
        }
        assert_eq!(
            states(&p, 0, 300),
            vec![
                (5, "expired", 244),
                (4, "done", 220),
                (3, "answered", 210),
                (2, "picked_up", 200),
                (1, "waiting", 101),
            ]
        );
    }

    #[test]
    fn the_status_call_answers_only_about_the_callers_own_messages() {
        let mut p = Pair::default();
        send(&mut p, 0, 1, 100);
        send(&mut p, 1, 2, 100);
        assert_eq!(states(&p, 0, 100), vec![(1, "waiting", 100)]);
        assert_eq!(states(&p, 1, 100), vec![(2, "waiting", 100)]);
    }

    #[test]
    fn an_answered_message_past_its_limit_never_reads_as_expired() {
        let mut p = Pair::default();
        send(&mut p, 0, 1, 100);
        p.answered(&id(1), 1, false, 150);
        assert_eq!(states(&p, 0, 100 + DAY), vec![(1, "answered", 150)]);
        p.cleared(&id(1), 100 + DAY, MAX);
        assert_eq!(states(&p, 0, 100 + 2 * DAY), vec![(1, "answered", 150)]);
    }

    #[test]
    fn the_status_call_drops_a_row_a_week_after_it_left_and_stops_at_fifty() {
        let mut p = Pair::default();
        send(&mut p, 0, 1, 100);
        p.done(&id(1), 110);
        assert_eq!(states(&p, 0, 110 + KEEP_S).len(), 1);
        assert!(states(&p, 0, 111 + KEEP_S).is_empty(), "without a prune in between");
        for n in 2..=70 {
            send(&mut p, 0, n, 200);
        }
        let rows = states(&p, 0, 200);
        assert_eq!((rows.len(), rows[0].0, rows[49].0), (MAX_ROWS, 70, 21));
    }

    #[test]
    fn a_row_reads_back_and_an_unknown_one_is_refused() {
        let mut p = Pair::default();
        send(&mut p, 1, 7, 100);
        p.picked(&id(7), 900, 150);
        let bytes = p.encode().unwrap();
        assert_eq!(Pair::decode(&bytes), Some(p));
        assert_eq!(Pair::decode(b"\x01"), None);
    }
}
