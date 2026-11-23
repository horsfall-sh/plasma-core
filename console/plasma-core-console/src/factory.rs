// SPDX-License-Identifier: AGPL-3.0-only

//! The Factory screen: how the crew's mail moves, measured the way QA's KPIs define it
//! (A-128 study, the KPI table). Three of those KPIs come from the bus ledger as it is today:
//!
//! - **K1 pickup**: the time from a message's `send` to its first `deliver`, per recipient. In
//!   the bus ledger `send` is the enqueue and `deliver` is the recipient collecting it. Beside it,
//!   the mail sent that day and never collected, because a recipient that collects nothing would
//!   otherwise look fast.
//! - **K4 load**: each agent's share of the sends that involve it, as sender or recipient, and
//!   each recipient's inbox depth sampled every five minutes. The builder's row is K4 proper; every
//!   agent the ledger names gets one.
//! - **K8 delivery faults**: lease expiries and dead letters, per agent and UTC day.
//!
//! Beside K1 it also measures **ack time**, from the first `deliver` to the `ack`. That is not
//! one of QA's KPIs, so it carries no K number.
//!
//! The rules every number here follows:
//!
//! - **Days.** K1 and ack time are filed under the UTC day of the message's `send`, so a message
//!   sent at 23:59 and collected at 00:02 is in exactly one day. Lease expiries and dead letters
//!   are filed under the day they happened. Eight days are kept: today, which is partial, and
//!   the seven full days before it, so a weekly report always has one whole week.
//! - **Sends.** A `send` entry names one recipient, so mail to several recipients is one send per
//!   recipient routed. An agent's share counts every send it is either end of, so the shares of
//!   all agents add up to more than 100 %.
//! - **Smoke.** Mail between two smoke-test identities is left out of everything and counted.
//!   Mail between a smoke identity and a real agent is real delivery work: it counts for K1, ack
//!   time, depth and K8, and is left out of the K4 share (both sides of it), and counted.
//! - **Gaps.** A time that cannot be measured is counted in [`Excluded`], never entered as 0.
//!   A depth slot after the last folded entry is NOT RUN: what happened after it is not known.
//!
//! Only names, counts and times are kept: never a body, a subject, a class or a message id. The
//! times themselves are kept exactly, one per message collected or acked in the eight days, so
//! memory grows with the mail in the window rather than with days times agents. At this bus's
//! volume that is small; a cap per agent-day is the change to make if it ever is not.
//!
//! This module is pure. [`Index`](crate::index::Index) feeds it what it learns, in ledger order.

use std::collections::{BTreeMap, VecDeque};

use serde::Serialize;

pub const DAY: i64 = 86_400;
/// UTC days kept and shown: today and the seven full days before it.
pub const DAYS_KEPT: i64 = 8;
/// Inbox depth is sampled at every multiple of this many seconds.
pub const SAMPLE_EVERY: i64 = 300;
/// Depth slots shown: the 24 hours ending at `now`.
pub const SLOTS: i64 = 288;

/// QA's thresholds. They are sent with every answer, so the page never states its own.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Thresholds {
    /// K1: pickup p50 at most this many seconds.
    pub pickup_p50_s: i64,
    /// K1: pickup p90 at most this many seconds.
    pub pickup_p90_s: i64,
    /// K4: an agent's share of the day's sends at most this many percent.
    pub share_percent: u64,
    /// K4: inbox depth p90 at most this many messages.
    pub depth_p90: u64,
    /// K4: the oldest message waiting in an inbox at most this many seconds old.
    pub oldest_s: i64,
    /// K8: lease expiries per agent-day at most this many.
    pub lease_expired: u64,
    /// K8: dead letters per agent-day at most this many.
    pub dead: u64,
}

pub const THRESHOLDS: Thresholds = Thresholds {
    pickup_p50_s: 60,
    pickup_p90_s: 300,
    share_percent: 25,
    depth_p90: 5,
    oldest_s: 1800,
    lease_expired: 10,
    dead: 1,
};

/// A threshold a row is above. Named after the number it belongs to.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Breach {
    PickupP50,
    PickupP90,
    Share,
    DepthP90,
    Oldest,
    LeaseExpired,
    Dead,
}

/// What could not be measured, and why. Each count is shown on the page: a time that is missing
/// is left out, and saying how many were left out is what keeps the statistics honest.
#[derive(Serialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct Excluded {
    /// Pickups of mail whose `send` is before the folded range, so its wait is not known.
    pub pickup_no_send: u64,
    /// Pickups, acks, faults and uncollected mail with a timestamp missing that they need.
    pub no_time: u64,
    /// Pickups and acks whose end is earlier than their start: clock skew between writers.
    pub negative: u64,
    /// Lease expiries and dead letters whose `send` is before the folded range, so their
    /// recipient is not known.
    pub fault_no_send: u64,
    /// Sends between two smoke-test identities. Left out of every number here.
    pub smoke: u64,
    /// Sends between a smoke identity and a real agent. Left out of the K4 share only.
    pub smoke_share: u64,
}

#[derive(Default)]
struct AgentDay {
    /// Sends this agent was either end of, that day, smoke left out.
    mail: u64,
    /// Seconds from send to first delivery, for mail to it sent that day.
    pickup: Vec<i64>,
    /// Seconds from first delivery to ack, for mail to it sent that day.
    ack: Vec<i64>,
    lease_expired: u64,
    dead: u64,
}

/// The inboxes at one moment: each recipient with mail never collected, as (how many, the
/// oldest one's send time). A recipient with nothing waiting is absent and counts as 0.
pub type Depths = BTreeMap<String, (u64, Option<i64>)>;

struct Sample {
    at: i64,
    depths: Depths,
}

#[derive(Default)]
pub struct Factory {
    /// Keyed by (UTC day number, agent).
    days: BTreeMap<(i64, String), AgentDay>,
    /// The sends counted for the K4 share, by UTC day number: its denominator.
    sends: BTreeMap<i64, u64>,
    newest_day: Option<i64>,
    /// The newest slot sampled; at first, the slot of the first dated entry, which is not.
    sampled_to: Option<i64>,
    /// The time of the newest dated entry folded. Depth after it is not known.
    folded_to: Option<i64>,
    samples: VecDeque<Sample>,
    excluded: Excluded,
}

/// Which delivery fault an entry records.
#[derive(Clone, Copy)]
pub enum Fault {
    LeaseExpired,
    Dead,
}

fn slot_of(ts: i64) -> i64 {
    ts.div_euclid(SAMPLE_EVERY) * SAMPLE_EVERY
}

impl Factory {
    /// The day `ts` falls in, if it is one of the days kept. A newer day than any seen moves
    /// the window and drops the days that fall out of it.
    fn day(&mut self, ts: i64) -> Option<i64> {
        let day = ts.div_euclid(DAY);
        if self.newest_day.is_none_or(|n| day > n) {
            self.newest_day = Some(day);
            let first = day - (DAYS_KEPT - 1);
            self.days.retain(|(d, _), _| *d >= first);
            self.sends.retain(|d, _| *d >= first);
        }
        let newest = self.newest_day.unwrap_or(day);
        (day > newest - DAYS_KEPT).then_some(day)
    }

    fn agent_day(&mut self, ts: i64, agent: &str) -> Option<&mut AgentDay> {
        let day = self.day(ts)?;
        Some(self.days.entry((day, agent.to_string())).or_default())
    }

    /// A send between two smoke identities: counted as left out, and nothing else.
    pub fn smoke_send(&mut self) {
        self.excluded.smoke += 1;
    }

    /// A send from `from` to `to`, which counts for the K4 share. Mail to oneself is one piece
    /// of that agent's mail.
    pub fn send(&mut self, ts: Option<i64>, from: &str, to: &str) {
        let Some(ts) = ts else { return };
        let Some(day) = self.day(ts) else { return };
        *self.sends.entry(day).or_default() += 1;
        for agent in if from == to { vec![from] } else { vec![from, to] } {
            self.days.entry((day, agent.to_string())).or_default().mail += 1;
        }
    }

    /// A send between a smoke identity and a real agent: left out of the K4 share.
    pub fn smoke_share_send(&mut self) {
        self.excluded.smoke_share += 1;
    }

    /// The first delivery to `to` of a message sent at `sent`, collected at `at`.
    pub fn pickup(&mut self, to: &str, sent: Option<i64>, at: Option<i64>) {
        if let Some((day, wait)) = self.measure(sent, sent, at)
            && let Some(d) = self.agent_day(day, to)
        {
            d.pickup.push(wait);
        }
    }

    /// A delivery of mail whose send is before the folded range.
    pub fn pickup_no_send(&mut self) {
        self.excluded.pickup_no_send += 1;
    }

    /// The ack by `to` of a message sent at `sent`, first collected at `delivered`.
    pub fn ack(&mut self, to: &str, sent: Option<i64>, delivered: Option<i64>, at: Option<i64>) {
        if let Some((day, wait)) = self.measure(sent, delivered, at)
            && let Some(d) = self.agent_day(day, to)
        {
            d.ack.push(wait);
        }
    }

    /// `end - start`, with the send time it is filed under, or why it cannot be measured.
    fn measure(&mut self, sent: Option<i64>, start: Option<i64>, end: Option<i64>) -> Option<(i64, i64)> {
        let (Some(sent), Some(start), Some(end)) = (sent, start, end) else {
            self.excluded.no_time += 1;
            return None;
        };
        if end < start {
            self.excluded.negative += 1;
            return None;
        }
        Some((sent, end - start))
    }

    /// A lease expiry or a dead letter of mail addressed to `to`, at `ts`.
    pub fn fault(&mut self, to: &str, fault: Fault, ts: Option<i64>) {
        let Some(ts) = ts else {
            self.excluded.no_time += 1;
            return;
        };
        let Some(d) = self.agent_day(ts, to) else { return };
        match fault {
            Fault::LeaseExpired => d.lease_expired += 1,
            Fault::Dead => d.dead += 1,
        }
    }

    /// A lease expiry or dead letter whose recipient is not known.
    pub fn fault_no_send(&mut self) {
        self.excluded.fault_no_send += 1;
    }

    /// The time of the newest dated entry folded.
    pub fn as_of(&self) -> Option<i64> {
        self.folded_to
    }

    /// Whether the entry at `ts`, by the entry's own time, starts a slot not yet sampled. If
    /// so, [`Factory::sample`] must be called with the inboxes as they were before that entry.
    pub fn sample_due(&mut self, ts: i64) -> bool {
        self.folded_to = Some(self.folded_to.map_or(ts, |f| f.max(ts)));
        match self.sampled_to {
            // The folded range starts here. What waited before it is not known, so the first
            // sample is the next slot, not this one.
            None => {
                self.sampled_to = Some(slot_of(ts));
                false
            }
            Some(done) => slot_of(ts) > done,
        }
    }

    /// Record `depths` at every slot up to `ts` not yet sampled. The ledger is complete, so a
    /// slot with no entry since the one before held exactly these: nothing happened in between.
    /// Only the last [`SLOTS`] are kept, so a long gap writes at most that many.
    pub fn sample(&mut self, ts: i64, depths: Depths) {
        let Some(done) = self.sampled_to else { return };
        let last = slot_of(ts);
        let first = (done + SAMPLE_EVERY).max(last - (SLOTS - 1) * SAMPLE_EVERY);
        for at in (first..=last).step_by(SAMPLE_EVERY as usize) {
            self.samples.push_back(Sample {
                at,
                depths: depths.clone(),
            });
        }
        while self.samples.len() > SLOTS as usize {
            self.samples.pop_front();
        }
        self.sampled_to = Some(last.max(done));
    }
}

/// A distribution of times, in seconds. All `None` when `n` is 0.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Latency {
    pub n: u64,
    pub p50: Option<i64>,
    pub p90: Option<i64>,
    pub max: Option<i64>,
}

/// The value at percentile `p` of sorted `v`, by nearest rank: the smallest value with at least
/// `p` percent of the values at or below it.
fn nearest_rank<T: Copy>(v: &[T], p: usize) -> Option<T> {
    if v.is_empty() {
        return None;
    }
    let rank = (p * v.len()).div_ceil(100).max(1);
    Some(v[rank - 1])
}

pub(crate) fn latency(v: &[i64]) -> Latency {
    let mut v = v.to_vec();
    v.sort_unstable();
    Latency {
        n: v.len() as u64,
        p50: nearest_rank(&v, 50),
        p90: nearest_rank(&v, 90),
        max: v.last().copied(),
    }
}

/// Mail sent to an agent on one day and never collected, as of the last folded entry.
#[derive(Serialize, Debug, Default, PartialEq, Eq)]
pub struct Uncollected {
    pub n: u64,
    /// The oldest one's age at the last folded entry, in seconds.
    pub oldest_age: Option<i64>,
}

/// One agent on one UTC day.
#[derive(Serialize, Debug)]
pub struct DayRow {
    /// The day's first second, UTC.
    pub day: i64,
    /// K4: sends this agent was either end of, smoke left out.
    pub mail: u64,
    /// K1, by the send's day.
    pub pickup: Latency,
    /// Beside K1: mail sent that day that the K1 times cannot include.
    pub uncollected: Uncollected,
    /// Not a KPI. By the send's day.
    pub ack: Latency,
    /// K8.
    pub lease_expired: u64,
    /// K8.
    pub dead: u64,
    pub breaches: Vec<Breach>,
}

/// One recipient's inbox depth over the slots in the 24 hours ending at `now` (K4).
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Depth {
    /// Slots sampled. Fewer than [`SLOTS`] when the folded range is younger than a day or ends
    /// before `now`.
    pub samples: u64,
    pub p90: Option<u64>,
    pub max: Option<u64>,
    /// The age, in seconds, of the oldest message any sample found waiting, measured at that
    /// sample's slot. `None` when no sample found one with a dated send.
    pub oldest: Option<i64>,
    pub breaches: Vec<Breach>,
}

#[derive(Serialize, Debug)]
pub struct AgentRow {
    pub name: String,
    /// Oldest day first, one per day in [`FactoryView::days`].
    pub days: Vec<DayRow>,
    pub depth: Depth,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct DayTotal {
    /// The day's first second, UTC.
    pub day: i64,
    /// The sends counted for the K4 share that day: its denominator.
    pub sends: u64,
    /// The day holding `now`, still going.
    pub partial: bool,
}

#[derive(Serialize, Debug)]
pub struct FactoryView {
    /// The days shown, oldest first, ending with the day holding `now`.
    pub days: Vec<DayTotal>,
    /// Busiest first by mail over the days shown, then by name.
    pub agents: Vec<AgentRow>,
    /// The time of the last folded entry: depth and uncollected mail are as of then.
    pub as_of: Option<i64>,
    /// Depth slots in the 24 hours after the last folded entry: not run, never a carried value.
    pub slots_not_run: u64,
    pub excluded: Excluded,
    pub thresholds: Thresholds,
    pub sample_every_s: i64,
    pub slots: i64,
}

impl Factory {
    /// The screen at `now`. `waiting` is every message never collected, as (recipient, send
    /// time), smoke-to-smoke left out: the inboxes as of the last folded entry.
    pub fn view(&self, now: i64, waiting: &[(&str, Option<i64>)]) -> FactoryView {
        let today = now.div_euclid(DAY);
        let days: Vec<DayTotal> = (today - (DAYS_KEPT - 1)..=today)
            .map(|d| DayTotal {
                day: d * DAY,
                sends: self.sends.get(&d).copied().unwrap_or(0),
                partial: d == today,
            })
            .collect();

        let mut excluded = self.excluded.clone();
        let mut uncollected: BTreeMap<(i64, &str), Uncollected> = BTreeMap::new();
        for &(to, sent) in waiting {
            let (Some(sent), Some(as_of)) = (sent, self.folded_to) else {
                excluded.no_time += 1;
                continue;
            };
            let u = uncollected.entry((sent.div_euclid(DAY), to)).or_default();
            u.n += 1;
            let age = as_of - sent;
            u.oldest_age = Some(u.oldest_age.map_or(age, |a| a.max(age)));
        }

        let (samples, slots_not_run) = self.samples_until(now);
        let mut names: Vec<&str> = self.days.keys().map(|(_, n)| n.as_str()).collect();
        names.extend(samples.iter().flat_map(|s| s.depths.keys().map(String::as_str)));
        names.extend(uncollected.keys().map(|(_, n)| *n));
        names.sort_unstable();
        names.dedup();

        let mut agents: Vec<(u64, AgentRow)> = names
            .into_iter()
            .map(|name| {
                let rows: Vec<DayRow> = days
                    .iter()
                    .map(|t| {
                        let u = uncollected.remove(&(t.day / DAY, name)).unwrap_or_default();
                        self.day_row(name, t, u)
                    })
                    .collect();
                let mail = rows.iter().map(|r| r.mail).sum();
                let row = AgentRow {
                    name: name.to_string(),
                    days: rows,
                    depth: depth(name, &samples),
                };
                (mail, row)
            })
            .collect();
        agents.sort_by(|(ma, a), (mb, b)| mb.cmp(ma).then_with(|| a.name.cmp(&b.name)));

        FactoryView {
            days,
            agents: agents.into_iter().map(|(_, r)| r).collect(),
            as_of: self.folded_to,
            slots_not_run,
            excluded,
            thresholds: THRESHOLDS,
            sample_every_s: SAMPLE_EVERY,
            slots: SLOTS,
        }
    }

    fn day_row(&self, name: &str, total: &DayTotal, uncollected: Uncollected) -> DayRow {
        let empty = AgentDay::default();
        let d = self.days.get(&(total.day / DAY, name.to_string())).unwrap_or(&empty);
        let pickup = latency(&d.pickup);
        let t = &THRESHOLDS;
        let mut breaches = Vec::new();
        if pickup.p50.is_some_and(|v| v > t.pickup_p50_s) {
            breaches.push(Breach::PickupP50);
        }
        if pickup.p90.is_some_and(|v| v > t.pickup_p90_s) {
            breaches.push(Breach::PickupP90);
        }
        if total.sends > 0 && d.mail * 100 > t.share_percent * total.sends {
            breaches.push(Breach::Share);
        }
        if d.lease_expired > t.lease_expired {
            breaches.push(Breach::LeaseExpired);
        }
        if d.dead > t.dead {
            breaches.push(Breach::Dead);
        }
        DayRow {
            day: total.day,
            mail: d.mail,
            pickup,
            uncollected,
            ack: latency(&d.ack),
            lease_expired: d.lease_expired,
            dead: d.dead,
            breaches,
        }
    }

    /// The samples in the 24 hours ending at `now`, and how many of its slots come after the
    /// last folded entry and so were not run.
    fn samples_until(&self, now: i64) -> (Vec<&Sample>, u64) {
        let last = slot_of(now);
        let from = last - (SLOTS - 1) * SAMPLE_EVERY;
        let taken: Vec<&Sample> = self.samples.iter().filter(|s| s.at >= from && s.at <= last).collect();
        let not_run = match self.folded_to {
            Some(f) => (last - slot_of(f).max(from - SAMPLE_EVERY)).max(0) / SAMPLE_EVERY,
            None => SLOTS,
        };
        (taken, not_run as u64)
    }
}

fn depth(name: &str, samples: &[&Sample]) -> Depth {
    let mut counts: Vec<u64> = samples
        .iter()
        .map(|s| s.depths.get(name).map_or(0, |(n, _)| *n))
        .collect();
    counts.sort_unstable();
    let oldest = samples
        .iter()
        .filter_map(|s| s.depths.get(name).and_then(|(_, o)| *o).map(|o| s.at - o))
        .max();
    let p90 = nearest_rank(&counts, 90);
    let t = &THRESHOLDS;
    let mut breaches = Vec::new();
    if p90.is_some_and(|v| v > t.depth_p90) {
        breaches.push(Breach::DepthP90);
    }
    if oldest.is_some_and(|v| v > t.oldest_s) {
        breaches.push(Breach::Oldest);
    }
    Depth {
        samples: counts.len() as u64,
        p90,
        max: counts.last().copied(),
        oldest,
        breaches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_takes_the_smallest_value_covering_the_percentile() {
        let ten: Vec<i64> = (1..=10).collect();
        assert_eq!(nearest_rank(&ten, 50), Some(5));
        assert_eq!(nearest_rank(&ten, 90), Some(9));
        // One value is every percentile; eleven values put p90 on the tenth.
        assert_eq!(nearest_rank(&[7], 90), Some(7));
        let eleven: Vec<i64> = (1..=11).collect();
        assert_eq!(nearest_rank(&eleven, 90), Some(10));
        assert_eq!(nearest_rank::<i64>(&[], 50), None);
    }

    #[test]
    fn an_empty_distribution_is_none_never_zero() {
        assert_eq!(
            latency(&[]),
            Latency {
                n: 0,
                p50: None,
                p90: None,
                max: None
            }
        );
    }

    #[test]
    fn with_nothing_folded_every_depth_slot_is_not_run() {
        let v = Factory::default().view(1_794_009_600, &[]);
        assert_eq!((v.slots_not_run, v.as_of), (SLOTS as u64, None));
        assert_eq!(v.days.len(), DAYS_KEPT as usize);
        assert!(v.agents.is_empty());
    }
}
