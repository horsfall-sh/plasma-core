// SPDX-License-Identifier: AGPL-3.0-only

//! The Factory screen's weekly report: K1 pickup and K1b ack time, measured exactly as
//! QA's A-128 definitions (draft 1) state them, so their report and this screen can be
//! checked against each other number by number.
//!
//! - **The week.** From Sunday 21:00:00Z, inclusive, to the next Sunday 21:00:00Z, exclusive,
//!   by the time of the `send`. The screen shows the week holding `now`, still going, and the
//!   whole week before it.
//! - **K1 pickup.** From a `send` to an inbox, outcome ok, to that message's first `deliver`
//!   with outcome ok. Only mail to an inbox counts: a topic `send` has no one recipient.
//! - **K1b ack time.** From that first `deliver` to the message's first `ack`. It supports K1
//!   and has no threshold of its own.
//! - **Open and pending.** A message's end may come late, so every week has a grace of 24 hours
//!   after it ends. A message whose end comes after the grace, or that has no end once the
//!   folded ledger reaches past the grace, is **open**. One with no end while the grace is still
//!   running is **pending**: shown, and counted neither as open nor as a value.
//! - **NOT RUN.** A row is NOT RUN when it has no values; when more than 2 % of its messages
//!   are open; or when one message id is carried by more than one of its sends. Both measures
//!   are NOT RUN on every row when the folded ledger holds no successful `deliver` at all. A NOT
//!   RUN row shows its counts but never a latency: it is never computed over the matched part
//!   alone, because the open messages are exactly the slow ones.
//! - **Provisional.** Until the folded ledger reaches the end of the grace, a week's numbers can
//!   still change, and each row says so.
//! - **Counted, never dropped.** A deliver or ack whose time is earlier than the step before it
//!   is clock skew between writers: it is counted, and kept in the sample as 0. A deliver whose
//!   send is not folded is counted apart: the panel folds
//!   in ledger index order, so this holds both the report's orphans (no send anywhere) and its
//!   reorders (a deliver indexed before its send), which the panel cannot tell apart.
//!
//! - **K4a builder share.** Of every successful `send` whose time falls in the week, topic and
//!   smoke sends included and each counted once, the share with the builder at either end: as
//!   the actor, or as the recipient `inbox:<builder>`. A topic send counts only when the builder
//!   sent it. The builder is [`BUILDER`] unless the deployment names another. It
//!   is shown to 2 decimal places, and over 25 % is a breach.
//! - **K4b builder inbox depth.** At every 5-minute mark from the week's start to the end of the
//!   week or of the folded ledger, whichever is first: the successful sends to `inbox:<builder>`
//!   with no `ack` and no `dead` at or before the mark. A `nack` does not end one, and a
//!   message is never taken as dead before its `dead` entry is written. It reports the 90th
//!   percentile depth and the oldest age, the longest any message had waited at a mark.
//! - **Covered.** Both K4 measures are NOT RUN for a week the folded ledger does not cover: the
//!   fold must start at the ledger's first entry, or at an entry dated no later than the week's
//!   start. K4a is also NOT RUN when the week has no sends, and K4b when the folded ledger holds
//!   no `ack` at all, or when a send to the builder in the week carries no message id.
//! - **An undated entry refuses everything.** The QA checker refuses an export holding an
//!   entry with no time at its step 1, and then runs no KPI. So the panel does the same: once an
//!   entry with no time is folded, every row of every week is NOT RUN with the checker's step 1
//!   reason, and the view names the failing key. The verifier dates every entry it passes, so
//!   this is a guard that should never fire, not a case the measures handle.
//!
//! - **Traffic per pair.** Row (a) of the A-128 panel, with no K number and no threshold: every
//!   successful `send` whose time falls in the week, counted once by its sender and its
//!   destination, an inbox by its agent's name and a topic as written. It counts what K4a
//!   counts, so a covered week's pairs add up to K4a's `n`. It is never NOT RUN, because it
//!   claims nothing beyond the counts. A week the fold does not cover from its start says so,
//!   because its counts then begin at the fold's start.
//!
//! Reason texts the checker also gives are copied from it byte for byte (QA, 11-15).
//!
//! This is the panel's view, not the A-128 report: that is computed from the signed export.
//!
//! Times are in seconds; the page shows them in minutes. Percentiles are by nearest rank, as on
//! the rest of the Factory screen. Only a recipient's name and the message's times are kept,
//! never a message id or anything from a body.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Serialize;

use crate::factory::{DAY, Fault, latency};
use crate::index::is_smoke_name;

pub const WEEK: i64 = 7 * DAY;
/// Where a week starts, after the Unix epoch: the epoch was a Thursday 00:00Z, and the first
/// Sunday 21:00Z after it is 3 days and 21 hours later.
pub const WEEK_START: i64 = 3 * DAY + 21 * 3600;
/// How long after its week ends a message may still end and be measured.
pub const GRACE: i64 = DAY;
/// A row with more than this share of its messages open is NOT RUN.
pub const OPEN_LIMIT_PERCENT: u64 = 2;
/// A week whose K4a share is over this percentage is a breach.
pub const SHARE_LIMIT_PERCENT: u64 = 25;
/// How often K4b samples the depth of the builder's inbox.
pub const MARK: i64 = 5 * 60;
/// K4b breaches when the p90 depth is over this many messages (A-128 d3.1 row K4)...
pub const DEPTH_P90_LIMIT: i64 = 5;
/// ...or when the oldest wait at a mark is over this many seconds.
pub const OLDEST_LIMIT_S: i64 = 30 * 60;
/// The identity K4 is about unless the deployment names another: `serve --builder`.
pub const BUILDER: &str = "builder";

/// The builder's name, defaulting to [`BUILDER`] so that `Week` keeps its derived `Default`.
struct Builder(String);

impl Default for Builder {
    fn default() -> Builder {
        Builder(BUILDER.to_string())
    }
}

// NOT RUN reasons, each as the QA checker words it.
/// Every KPI, once an entry with no time is folded (checker step 1).
pub const VERIFY_FAILED: &str = "verification failed at 1-sig";
/// The step 1 detail for that case: the bad key is the entry's time.
pub const UNDATED_DETAIL: &str = "bad_header ledger: ts";
/// K4a and K4b for a week the fold does not cover (checker section 3.2 step 5).
pub const NOT_COVERED: &str = "the checkpoint note does not cover the window end";
/// K1 and K1b for a week the fold does not cover through the end of its grace (string A2).
pub const NOT_COVERED_GRACE: &str = "the checkpoint note does not cover window end + 24 h";
/// The largest backward step in entry times that is still normal, in seconds: an entry's ts
/// is when its request started, so a later entry may carry an earlier time.
pub const SKEW: i64 = 120;
/// K1, K1b, K4a, K4b and K8 of every week once the export holds a backward step over
/// [`SKEW`] (checker step 5).
pub const SKEW_EXCEEDED: &str = "the export's backward ts step exceeds SKEW";
/// K4a with no sends in the week.
pub const NO_SENDS: &str = "n = 0";
/// K4b when the folded ledger holds no `ack` at all.
pub const NO_ACKS: &str = "no ack entries";
/// K4b when a send to the builder in the week carries no message id (key 11).
pub const NO_ID_TO_BUILDER: &str = "key 11 null on a send to the builder";
/// Mail kept, in days back from the newest entry folded: two whole weeks and a day, so the
/// week before the current one is complete even on a Monday.
pub const KEPT: i64 = 15 * DAY;
/// K8: lease expiries per agent-day at most this many in a week.
pub const LEASE_EXPIRED_PER_DAY_LIMIT: u64 = 10;
/// K8: dead letters per agent-day at most this many in a week.
pub const DEAD_PER_DAY_LIMIT: u64 = 1;
/// K8 for an agent with no agent-day in the week: its faults have nothing to be measured by.
pub const NO_AGENT_DAYS: &str = "no agent-days";

/// The start of the week holding `ts`.
pub fn week_of(ts: i64) -> i64 {
    (ts - WEEK_START).div_euclid(WEEK) * WEEK + WEEK_START
}

/// One message from its send on: whose it is, and when each step happened.
struct Mail {
    to: String,
    sent: i64,
    /// Its message id was already carried by an earlier send.
    again: bool,
    /// For the first send of a message id: whether it was sent again, at any time.
    sent_again: bool,
    /// For the first send of a message id: the time of every successful send of it to
    /// the builder's inbox, this one included. Two or more is K4b's several sends.
    to_builder: Vec<i64>,
    delivered: Option<i64>,
    acked: Option<i64>,
    /// When its first `ack` or `dead` ended it, for K4b.
    closed: Option<i64>,
}

/// Which message a later entry belongs to. The index keeps it beside the message id, so the
/// weekly report itself never holds one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle(u64);

/// What the weekly report could not take in, and why.
#[derive(Serialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct WeekExcluded {
    /// Sends to something other than an inbox.
    pub not_inbox: u64,
    /// Sends with no message id: no later entry can be matched to them.
    pub no_id: u64,
    /// Successful delivers whose send is outside the folded range.
    pub orphan_delivers: u64,
}

/// One agent's K8 in one week.
#[derive(Default)]
struct AgentWeek {
    /// The UTC days (by their first second) on which the agent is the actor of an entry.
    days: BTreeSet<i64>,
    lease_expired: u64,
    dead: u64,
}

/// K8 in one week: by agent, and the faults with neither a recipient nor an actor, which
/// count for the crew only.
#[derive(Default)]
struct WeekFaults {
    agents: BTreeMap<String, AgentWeek>,
    unattributed: AgentWeek,
}

#[derive(Default)]
pub struct Week {
    mail: VecDeque<Mail>,
    /// The handle of `mail[0]`.
    first: u64,
    /// Whether any successful `deliver` has been folded, matched to a send or not.
    any_deliver: bool,
    /// Whether any `ack` has been folded, matched to a send or not.
    any_ack: bool,
    /// K4a by week start: every successful send, and those with the builder at either end.
    shares: BTreeMap<i64, (u64, u64)>,
    /// Traffic per pair by week start: the same sends as `shares`, by sender and destination.
    pairs: BTreeMap<i64, BTreeMap<(String, String), u64>>,
    /// Successful sends to the builder's inbox with no message id, by week start: K4b's key 11.
    no_id_to_builder: BTreeMap<i64, u64>,
    /// An entry with no time was folded: every measure is NOT RUN from then on.
    undated: bool,
    /// The latest entry time folded so far, and by the UTC day of the later entry the largest
    /// backward step from it to that entry's time, kept as long as the mail is.
    latest_ts: Option<i64>,
    steps: BTreeMap<i64, i64>,
    /// K8 by week start, then by agent.
    faults: BTreeMap<i64, WeekFaults>,
    /// The ledger index of the first entry folded, and the time of the first dated one.
    first_index: Option<u64>,
    first_ts: Option<i64>,
    excluded: WeekExcluded,
    /// The identity K4a and K4b count.
    builder: Builder,
}

impl Week {
    /// Names the builder K4a and K4b count. Set it before the first send is folded.
    pub fn set_builder(&mut self, name: String) {
        self.builder = Builder(name);
    }

    /// The builder K4a and K4b count.
    pub fn builder(&self) -> &str {
        &self.builder.0
    }

    /// Drop the mail sent more than [`KEPT`] before `newest`, the newest entry folded.
    pub fn prune(&mut self, newest: i64) {
        while self.mail.front().is_some_and(|m| m.sent < newest - KEPT) {
            self.mail.pop_front();
            self.first += 1;
        }
        let oldest = week_of(newest - KEPT);
        self.shares.retain(|&start, _| start >= oldest);
        self.pairs.retain(|&start, _| start >= oldest);
        self.no_id_to_builder.retain(|&start, _| start >= oldest);
        self.steps.retain(|&day, _| day + DAY > newest - KEPT);
        self.faults.retain(|&start, _| start >= oldest);
    }

    /// Every entry folded, before anything else: where the fold starts, for coverage, and
    /// whether any entry came with no time.
    pub fn seen(&mut self, index: u64, ts: Option<i64>) {
        self.undated |= ts.is_none();
        self.first_index.get_or_insert(index);
        if self.first_ts.is_none() {
            self.first_ts = ts;
        }
        let Some(t) = ts else { return };
        if let Some(latest) = self.latest_ts.filter(|&l| l > t) {
            let step = self.steps.entry(t.div_euclid(DAY) * DAY).or_default();
            *step = (*step).max(latest - t);
        }
        self.latest_ts = self.latest_ts.max(Some(t));
    }

    /// An entry `actor` is the actor of, a fault included: its UTC day is an agent-day, for K8.
    pub fn acted(&mut self, ts: Option<i64>, actor: &str) {
        let Some(t) = ts else { return };
        let faults = self.faults.entry(week_of(t)).or_default();
        let a = faults.agents.entry(actor.to_string()).or_default();
        a.days.insert(t.div_euclid(DAY) * DAY);
    }

    /// A lease expiry or a dead letter, for K8, counted against `recipient`, or for the crew
    /// alone when it has none.
    pub fn faulted(&mut self, ts: Option<i64>, recipient: Option<&str>, fault: Fault) {
        let Some(t) = ts else { return };
        let faults = self.faults.entry(week_of(t)).or_default();
        let a = match recipient {
            Some(r) => faults.agents.entry(r.to_string()).or_default(),
            None => &mut faults.unattributed,
        };
        match fault {
            Fault::LeaseExpired => a.lease_expired += 1,
            Fault::Dead => a.dead += 1,
        }
    }

    /// The largest backward step in entry times in everything kept: the export the weeks are
    /// measured over. Over [`SKEW`] it refuses every week.
    fn max_step(&self) -> i64 {
        self.steps.values().copied().max().unwrap_or_default()
    }

    /// Whether the folded ledger holds everything from `start` on.
    fn covers(&self, start: i64) -> bool {
        self.first_index == Some(0) || self.first_ts.is_some_and(|t| t <= start)
    }

    /// Any successful send, for K4a: `builder` when the builder is at either end of it.
    /// A send with no time is in no week (and has already refused the report in `seen`).
    pub fn share_send(&mut self, ts: Option<i64>, builder: bool) {
        let Some(ts) = ts else { return };
        let (n, s) = self.shares.entry(week_of(ts)).or_default();
        *n += 1;
        *s += u64::from(builder);
    }

    /// The same successful send, for the traffic per pair: from `from` to `to`.
    pub fn pair_send(&mut self, ts: Option<i64>, from: &str, to: &str) {
        let Some(ts) = ts else { return };
        let week = self.pairs.entry(week_of(ts)).or_default();
        *week.entry((from.to_string(), to.to_string())).or_default() += 1;
    }

    /// Any `ack` at all: without one, K4b cannot tell an inbox nobody reads from an empty one.
    pub fn saw_ack(&mut self) {
        self.any_ack = true;
    }

    /// A successful send to `to`, which names an inbox when `inbox` is true.
    pub fn send(&mut self, ts: Option<i64>, to: &str, inbox: bool) -> Option<Handle> {
        self.push(ts, to, inbox, false)
    }

    /// A successful send carrying a message id an earlier send already carried. It is not
    /// measured, and its row is NOT RUN: no later entry can say which send it belongs to.
    ///
    /// `first` is the record of that message id's first send, from the return of `send` or of
    /// an earlier `send_again`; a send to the builder is added to it. When there is none (the first
    /// send was not a successful one to an inbox), this send becomes the record, and the handle
    /// to pass next time is returned.
    pub fn send_again(&mut self, ts: Option<i64>, to: &str, inbox: bool, first: Option<Handle>) -> Option<Handle> {
        let this = self.push(ts, to, inbox, true);
        let Some(first) = first.filter(|&h| self.get(h).is_some()) else {
            return this;
        };
        if let Some(h) = this {
            let times = self.get(h).map(|m| std::mem::take(&mut m.to_builder));
            if let (Some(times), Some(m)) = (times, self.get(first)) {
                m.sent_again = true;
                m.to_builder.extend(times);
            }
        }
        Some(first)
    }

    fn push(&mut self, ts: Option<i64>, to: &str, inbox: bool, again: bool) -> Option<Handle> {
        if !inbox {
            self.excluded.not_inbox += 1;
            return None;
        }
        let sent = ts?;
        let to_builder = to == self.builder.0;
        self.mail.push_back(Mail {
            to: to.to_string(),
            sent,
            again,
            sent_again: false,
            to_builder: if to_builder { vec![sent] } else { Vec::new() },
            delivered: None,
            acked: None,
            closed: None,
        });
        Some(Handle(self.first + self.mail.len() as u64 - 1))
    }

    /// A send that later entries cannot be matched to. One to the builder's inbox puts its week's
    /// K4b NOT RUN: that message's wait could never be ended.
    pub fn send_no_id(&mut self, ts: Option<i64>, to: &str, inbox: bool) {
        self.excluded.no_id += 1;
        if let Some(ts) = ts
            && inbox
            && to == self.builder.0
        {
            *self.no_id_to_builder.entry(week_of(ts)).or_default() += 1;
        }
    }

    fn get(&mut self, h: Handle) -> Option<&mut Mail> {
        let i = h.0.checked_sub(self.first)?;
        self.mail.get_mut(usize::try_from(i).ok()?)
    }

    /// A successful delivery whose send is outside the folded range.
    pub fn orphan_deliver(&mut self) {
        self.any_deliver = true;
        self.excluded.orphan_delivers += 1;
    }

    /// A successful delivery of a message sent in the folded range, measured when `h` is
    /// given. Only the first one counts.
    pub fn deliver(&mut self, h: Option<Handle>, at: Option<i64>) {
        self.any_deliver = true;
        let Some(m) = h.and_then(|h| self.get(h)) else { return };
        if m.delivered.is_none() {
            m.delivered = at;
        }
    }

    /// The first ack of the message behind `h`.
    pub fn ack(&mut self, h: Handle, at: Option<i64>) {
        let Some(m) = self.get(h) else { return };
        if m.acked.is_none() {
            m.acked = at;
        }
        Self::close(m, at);
    }

    /// A dead letter for the message behind `h`, at the time its `dead` entry says.
    pub fn dead(&mut self, h: Handle, at: Option<i64>) {
        if let Some(m) = self.get(h) {
            Self::close(m, at);
        }
    }

    fn close(m: &mut Mail, at: Option<i64>) {
        if m.closed.is_none() {
            m.closed = at;
        }
    }
}

/// One measure over one row: its values and everything that is not one.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Measure {
    /// `RUN`, or `NOT RUN` with a reason.
    pub status: &'static str,
    /// [`VERIFY_FAILED`], [`SKEW_EXCEEDED`], [`NOT_COVERED_GRACE`], `no_deliver_entries`,
    /// "<n> send(s) share a msg with another send", `no_values` or "<k> of <n> open (> 2 %)";
    /// absent when run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The folded ledger does not yet reach the end of the grace: the numbers can change.
    pub provisional: bool,
    /// Every message in the row: values, open, pending and several sends together.
    pub messages: u64,
    pub n: u64,
    /// Absent whenever the row is NOT RUN.
    pub p50_s: Option<i64>,
    pub p90_s: Option<i64>,
    pub max_s: Option<i64>,
    pub open: u64,
    pub pending: u64,
    /// Values that ended before they started, by the entries' times: clock skew between
    /// writers. Each is in the sample as 0.
    pub skew: u64,
    /// Sends in the row that share a message id with another successful send before the
    /// week ends, the first of them included.
    pub several_sends: u64,
}

/// Where one message stands for one measure.
enum Point {
    Value(i64),
    Open,
    Pending,
    /// A value that ended before it started, by the entries' own times: 0 in the sample.
    Skew,
    /// A send of a message id an earlier send already carried.
    Again,
}

/// A measure that runs from `start` to `end`, for a week whose grace ends at `grace_end`, with
/// the folded ledger reaching `as_of`.
fn point(start: i64, end: Option<i64>, grace_end: i64, as_of: Option<i64>) -> Point {
    match end {
        Some(t) if t > grace_end => Point::Open,
        Some(t) if t < start => Point::Skew,
        Some(t) => Point::Value(t - start),
        None if as_of.is_some_and(|a| a >= grace_end) => Point::Open,
        None => Point::Pending,
    }
}

/// One measure over `points`, each with whether its send shares a message id with another
/// send. `refused` is a reason that holds before any point is looked at.
fn measure(points: impl Iterator<Item = (Point, bool)>, refused: Option<&'static str>, provisional: bool) -> Measure {
    let mut values = Vec::new();
    let (mut open, mut pending, mut skew, mut again, mut several) = (0, 0, 0, 0, 0);
    for (p, shared) in points {
        several += u64::from(shared);
        match p {
            Point::Value(v) => values.push(v),
            Point::Open => open += 1,
            Point::Pending => pending += 1,
            Point::Skew => {
                skew += 1;
                values.push(0);
            }
            Point::Again => again += 1,
        }
    }
    let l = latency(&values);
    let messages = l.n + open + pending + again;
    let reason = if let Some(r) = refused {
        Some(r.to_string())
    } else if several > 0 {
        Some(format!("{several} send(s) share a msg with another send"))
    } else if l.n == 0 {
        Some("no_values".to_string())
    } else if open * 100 > OPEN_LIMIT_PERCENT * messages {
        Some(format!("{open} of {messages} open (> {OPEN_LIMIT_PERCENT} %)"))
    } else {
        None
    };
    let run = reason.is_none();
    Measure {
        status: if run { "RUN" } else { "NOT RUN" },
        reason,
        provisional,
        messages,
        n: l.n,
        p50_s: l.p50.filter(|_| run),
        p90_s: l.p90.filter(|_| run),
        max_s: l.max.filter(|_| run),
        open,
        pending,
        skew,
        several_sends: several,
    }
}

/// K4a over one week.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Share {
    pub status: &'static str,
    /// [`VERIFY_FAILED`], [`SKEW_EXCEEDED`], [`NOT_COVERED`] or [`NO_SENDS`]; absent when run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    pub provisional: bool,
    /// Successful sends in the week, and those with the builder at either end.
    pub n: u64,
    pub builder: u64,
    /// The share in percent to 2 places, as text so it is never re-rounded. Absent when NOT
    /// RUN.
    pub share_pct: Option<String>,
    /// Over [`SHARE_LIMIT_PERCENT`]. Absent when NOT RUN.
    pub breach: Option<bool>,
}

/// K4b over one week.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Depth {
    pub status: &'static str,
    /// [`VERIFY_FAILED`], [`SKEW_EXCEEDED`], [`NOT_COVERED`], [`NO_ACKS`], [`NO_ID_TO_BUILDER`]
    /// or `several_sends`; absent when run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    pub provisional: bool,
    /// The marks sampled.
    pub marks: u64,
    /// Absent whenever NOT RUN.
    pub p90_depth: Option<i64>,
    pub max_depth: Option<i64>,
    /// The longest any message had waited at a mark; 0 when the inbox was empty at every one.
    pub oldest_age_s: Option<i64>,
    /// Over [`DEPTH_P90_LIMIT`] or over [`OLDEST_LIMIT_S`]; max depth plays no part. Absent
    /// when NOT RUN.
    pub breach: Option<bool>,
    /// Message ids on more than one successful send to the builder before the week ends, the week
    /// before included: no later entry can say which send it ends, so the week is NOT RUN.
    /// Named as the checker names it.
    pub count: u64,
    /// Sends to the builder in the week with no message id.
    pub no_id: u64,
}

/// The traffic per pair over one week (A-128 row (a)): counts only, no K number and no
/// threshold.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Traffic {
    /// Whether the fold holds the week from its start. When false, the counts start where the
    /// fold does.
    pub covered: bool,
    pub provisional: bool,
    /// Most sends first, then by sender and destination.
    pub pairs: Vec<Pair>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Pair {
    pub from: String,
    /// An inbox by its agent's name, a topic as written.
    pub to: String,
    pub sends: u64,
    /// Both ends are smoke-test identities.
    pub smoke: bool,
}

/// One recipient's week, or the whole crew's when `name` is absent.
#[derive(Serialize, Debug)]
pub struct WeekRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub k1: Measure,
    pub k1b: Measure,
}

#[derive(Serialize, Debug)]
pub struct WeekView {
    /// The week's first second, UTC.
    pub start: i64,
    /// The week's end, exclusive.
    pub end: i64,
    /// When the grace for late ends runs out.
    pub grace_end: i64,
    /// The week holding `now`, still going.
    pub partial: bool,
    /// The largest backward step in entry times anywhere in the export kept (the last
    /// [`KEPT`]), in seconds, the same for every week; over [`SKEW`] it puts K1, K1b, K4a, K4b and K8 of every week NOT RUN.
    pub backward_step_s: i64,
    pub crew: WeekRow,
    /// One per recipient with mail sent in the week, by name.
    pub agents: Vec<WeekRow>,
    pub k4a: Share,
    pub k4b: Depth,
    pub k8: K8,
    pub traffic: Traffic,
}

/// K8 over one week.
#[derive(Serialize, Debug)]
pub struct K8 {
    pub crew: Faults,
    /// One per agent with an agent-day or a fault in the week, by name.
    pub agents: Vec<Faults>,
    /// The faults with neither a recipient nor an actor: in the crew's counts, in no row.
    pub unattributed_lease_expired: u64,
    pub unattributed_dead: u64,
}

/// K8 for the crew or one agent over one week: lease expiries and dead letters per agent-day,
/// a UTC day on which the agent is the actor of an entry, a fault included.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Faults {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub status: &'static str,
    /// [`VERIFY_FAILED`], [`SKEW_EXCEEDED`], [`NOT_COVERED`] or [`NO_AGENT_DAYS`]; absent when
    /// run. The counts are given either way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    pub provisional: bool,
    pub agent_days: u64,
    pub lease_expired: u64,
    pub dead: u64,
    /// Per agent-day to 2 places, as text. Absent when NOT RUN.
    pub lease_expired_per_day: Option<String>,
    pub dead_per_day: Option<String>,
    /// Over [`LEASE_EXPIRED_PER_DAY_LIMIT`] or [`DEAD_PER_DAY_LIMIT`]. Absent when NOT RUN.
    pub breach: Option<bool>,
}

#[derive(Serialize, Debug)]
pub struct WeeksView {
    /// The week before the current one first, then the current one.
    pub weeks: Vec<WeekView>,
    /// [`UNDATED_DETAIL`] once an entry with no time is folded, and every row is NOT RUN with
    /// [`VERIFY_FAILED`]; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step1_fail: Option<&'static str>,
    /// Always "panel view, not the A-128 report".
    pub label: &'static str,
    pub excluded: WeekExcluded,
    pub open_limit_percent: u64,
    pub grace_s: i64,
    pub share_limit_percent: u64,
    pub mark_s: i64,
    pub depth_p90_limit: i64,
    pub oldest_limit_s: i64,
    pub lease_expired_per_day_limit: u64,
    pub dead_per_day_limit: u64,
}

impl Week {
    /// The report at `now`, with the folded ledger reaching `as_of`.
    pub fn view(&self, now: i64, as_of: Option<i64>) -> WeeksView {
        let current = week_of(now);
        WeeksView {
            weeks: [current - WEEK, current].map(|s| self.week(s, now, as_of)).into(),
            step1_fail: self.undated.then_some(UNDATED_DETAIL),
            label: "panel view, not the A-128 report",
            excluded: self.excluded.clone(),
            open_limit_percent: OPEN_LIMIT_PERCENT,
            grace_s: GRACE,
            share_limit_percent: SHARE_LIMIT_PERCENT,
            mark_s: MARK,
            depth_p90_limit: DEPTH_P90_LIMIT,
            oldest_limit_s: OLDEST_LIMIT_S,
            lease_expired_per_day_limit: LEASE_EXPIRED_PER_DAY_LIMIT,
            dead_per_day_limit: DEAD_PER_DAY_LIMIT,
        }
    }

    fn week(&self, start: i64, now: i64, as_of: Option<i64>) -> WeekView {
        let end = start + WEEK;
        let grace_end = end + GRACE;
        let provisional = as_of.is_none_or(|a| a < grace_end);
        let refused = self.k1_refused(start, now, as_of);
        // A send sharing its message id with another anywhere in the export: every later one,
        // and the first once a later one has gone, even after the week has ended.
        let shared = |m: &Mail| m.again || m.sent_again;
        let mail: Vec<&Mail> = self.mail.iter().filter(|m| m.sent >= start && m.sent < end).collect();
        let row = |name: Option<&str>| {
            let mine = || mail.iter().filter(|m| name.is_none_or(|n| m.to == n));
            let k1 = mine().map(|m| {
                let p = if m.again {
                    Point::Again
                } else {
                    point(m.sent, m.delivered, grace_end, as_of)
                };
                (p, shared(m))
            });
            // K1b is measured over the messages K1 measured: delivered by the end of the grace.
            let k1b = mine().filter_map(|m| {
                if m.again {
                    return Some((Point::Again, true));
                }
                let d = m.delivered.filter(|d| *d <= grace_end)?;
                Some((point(d, m.acked, grace_end, as_of), shared(m)))
            });
            WeekRow {
                name: name.map(str::to_string),
                k1: measure(k1, refused, provisional),
                k1b: measure(k1b, refused, provisional),
            }
        };
        let names: BTreeMap<&str, ()> = mail.iter().map(|m| (m.to.as_str(), ())).collect();
        WeekView {
            start,
            end,
            grace_end,
            partial: start == week_of(now),
            backward_step_s: self.max_step(),
            crew: row(None),
            agents: names.keys().map(|n| row(Some(n))).collect(),
            k4a: self.share(start, as_of),
            k4b: self.depth(start, as_of),
            k8: self.k8(start, now, as_of),
            traffic: self.traffic(start, as_of),
        }
    }

    /// The traffic per pair for the week from `start`.
    fn traffic(&self, start: i64, as_of: Option<i64>) -> Traffic {
        let mut pairs: Vec<Pair> = self
            .pairs
            .get(&start)
            .into_iter()
            .flatten()
            .map(|((from, to), &sends)| Pair {
                from: from.clone(),
                to: to.clone(),
                sends,
                smoke: is_smoke_name(from) && is_smoke_name(to),
            })
            .collect();
        // The map is already by sender and destination, and the sort is stable.
        pairs.sort_by_key(|p| std::cmp::Reverse(p.sends));
        Traffic {
            covered: self.covers(start),
            provisional: as_of.is_none_or(|a| a < start + WEEK),
            pairs,
        }
    }

    /// Why K1 and K1b are NOT RUN on every row of the week from `start`, whatever the row
    /// holds. Before the grace ends the week is shown live as provisional; once it has ended,
    /// a fold that does not reach it is NOT RUN, never partial.
    fn k1_refused(&self, start: i64, now: i64, as_of: Option<i64>) -> Option<&'static str> {
        self.uncovered(start, start + WEEK + GRACE, NOT_COVERED_GRACE, now, as_of)
            .or_else(|| (!self.any_deliver).then_some("no_deliver_entries"))
    }

    /// Why a measure that needs the week from `start` held through `through` cannot be
    /// measured at all: an undated entry, a backward step over [`SKEW`], or a fold that does
    /// not hold the week that far (`not_covered`). Until `through` the week is shown live as
    /// provisional.
    fn uncovered(
        &self,
        start: i64,
        through: i64,
        not_covered: &'static str,
        now: i64,
        as_of: Option<i64>,
    ) -> Option<&'static str> {
        let reaches = now < through || as_of.is_some_and(|a| a >= through);
        if self.undated {
            Some(VERIFY_FAILED)
        } else if self.max_step() > SKEW {
            Some(SKEW_EXCEEDED)
        } else if !self.covers(start) || !reaches {
            Some(not_covered)
        } else {
            None
        }
    }

    /// K8 for the week from `start`: the crew, then one row per agent with an agent-day or a
    /// fault in it, by name. A fault on a day the agent did nothing else still counts, and the
    /// crew counts the unattributed faults too.
    fn k8(&self, start: i64, now: i64, as_of: Option<i64>) -> K8 {
        // K8 has no grace: it needs the week held through its end only.
        let refused = self.uncovered(start, start + WEEK, NOT_COVERED, now, as_of);
        let provisional = as_of.is_none_or(|a| a < start + WEEK);
        let none = WeekFaults::default();
        let week = self.faults.get(&start).unwrap_or(&none);
        let row = |name: Option<&str>, days: u64, lease_expired: u64, dead: u64| {
            let reason = refused.or((days == 0).then_some(NO_AGENT_DAYS));
            let run = reason.is_none();
            // Hundredths, rounded half up, as text so it is never re-rounded.
            let per_day = |n: u64| {
                run.then(|| {
                    let h = (n * 200 + days) / (2 * days);
                    format!("{}.{:02}", h / 100, h % 100)
                })
            };
            Faults {
                name: name.map(str::to_string),
                status: if run { "RUN" } else { "NOT RUN" },
                reason,
                provisional,
                agent_days: days,
                lease_expired,
                dead,
                lease_expired_per_day: per_day(lease_expired),
                dead_per_day: per_day(dead),
                // Compared on the counts, never on the rounded rates.
                breach: run
                    .then(|| lease_expired > LEASE_EXPIRED_PER_DAY_LIMIT * days || dead > DEAD_PER_DAY_LIMIT * days),
            }
        };
        let sum = |f: fn(&AgentWeek) -> u64| week.agents.values().map(f).sum::<u64>();
        let u = &week.unattributed;
        K8 {
            crew: row(
                None,
                sum(|a| a.days.len() as u64),
                sum(|a| a.lease_expired) + u.lease_expired,
                sum(|a| a.dead) + u.dead,
            ),
            agents: week
                .agents
                .iter()
                .map(|(n, a)| row(Some(n), a.days.len() as u64, a.lease_expired, a.dead))
                .collect(),
            unattributed_lease_expired: u.lease_expired,
            unattributed_dead: u.dead,
        }
    }

    /// K4a for the week from `start`, with the folded ledger reaching `as_of`.
    fn share(&self, start: i64, as_of: Option<i64>) -> Share {
        let (n, builder) = self.shares.get(&start).copied().unwrap_or_default();
        let reason = if self.undated {
            Some(VERIFY_FAILED)
        } else if self.max_step() > SKEW {
            Some(SKEW_EXCEEDED)
        } else if !self.covers(start) {
            Some(NOT_COVERED)
        } else if n == 0 {
            Some(NO_SENDS)
        } else {
            None
        };
        let run = reason.is_none();
        // Hundredths of a percent, rounded half up: builder / n * 10 000.
        let hundredths = run.then(|| (builder * 20_000 + n) / (2 * n));
        Share {
            status: if run { "RUN" } else { "NOT RUN" },
            reason,
            provisional: as_of.is_none_or(|a| a < start + WEEK),
            n,
            builder,
            share_pct: hundredths.map(|h| format!("{}.{:02}", h / 100, h % 100)),
            // Compared on the counts, never on the rounded share.
            breach: run.then(|| builder * 100 > SHARE_LIMIT_PERCENT * n),
        }
    }

    /// K4b for the week from `start`, with the folded ledger reaching `as_of`. Mail sent before
    /// the week and still waiting at its start counts, as far back as [`KEPT`] holds it.
    fn depth(&self, start: i64, as_of: Option<i64>) -> Depth {
        let end = start + WEEK;
        let mine: Vec<&Mail> = self
            .mail
            .iter()
            .filter(|m| m.to == self.builder.0 && m.sent < end)
            .collect();
        // Message ids sent to the builder more than once before the week ends, wherever the sends
        // fall (architect review, d3.2). One is left out when its first end came at or after its last
        // send and before the week started: no mark of the week can see it. Only the first end
        // counts (d3.2 as written), so an end before a later send keeps it in.
        let several = self
            .mail
            .iter()
            .filter(|m| {
                let sends: Vec<i64> = m.to_builder.iter().copied().filter(|&t| t < end).collect();
                let last = sends.iter().copied().max().unwrap_or(i64::MIN);
                let unseen = m.closed.is_some_and(|c| c >= last && c < start);
                sends.len() > 1 && !unseen
            })
            .count() as u64;
        let no_id = self.no_id_to_builder.get(&start).copied().unwrap_or_default();
        // What a mark can see: a duplicate send can never be ended, and mail ended by the
        // week's start waits at none of its marks.
        let timed: Vec<&Mail> = mine
            .into_iter()
            .filter(|m| !m.again && m.closed.is_none_or(|c| c > start))
            .collect();
        let last = as_of.map_or(start - 1, |a| a.min(end - 1));
        let (mut depths, mut oldest) = (Vec::new(), 0);
        for t in (start..=last).step_by(MARK as usize) {
            let waiting = timed.iter().filter(|m| m.sent <= t && m.closed.is_none_or(|c| c > t));
            let (depth, first) = waiting.fold((0, i64::MAX), |(d, f), m| (d + 1, f.min(m.sent)));
            depths.push(depth);
            if depth > 0 {
                oldest = oldest.max(t - first);
            }
        }
        // No mark at all means the fold does not reach the week: the checker always has its
        // marks for a covered week.
        let reason = if self.undated {
            Some(VERIFY_FAILED)
        } else if self.max_step() > SKEW {
            Some(SKEW_EXCEEDED)
        } else if !self.covers(start) || depths.is_empty() {
            Some(NOT_COVERED)
        } else if !self.any_ack {
            Some(NO_ACKS)
        } else if no_id > 0 {
            Some(NO_ID_TO_BUILDER)
        } else if several > 0 {
            Some("several_sends")
        } else {
            None
        };
        let run = reason.is_none();
        let l = latency(&depths);
        Depth {
            status: if run { "RUN" } else { "NOT RUN" },
            reason,
            provisional: as_of.is_none_or(|a| a < end),
            marks: l.n,
            p90_depth: l.p90.filter(|_| run),
            max_depth: l.max.filter(|_| run),
            oldest_age_s: run.then_some(oldest),
            breach: run.then(|| l.p90.is_some_and(|p| p > DEPTH_P90_LIMIT) || oldest > OLDEST_LIMIT_S),
            count: several,
            no_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sunday 2026-11-08 21:00:00Z, a week start.
    const W: i64 = 1_794_171_600;
    const MIN: i64 = 60;

    /// A week whose builder is named "sara", so the tests' lists keep their order.
    fn named() -> Week {
        let mut w = Week::default();
        w.set_builder("sara".into());
        w
    }

    #[test]
    fn the_default_builder_is_the_neutral_builder_and_k4a_and_k4b_count_sends_to_it() {
        assert_eq!(BUILDER, "builder");
        let mut w = Week::default();
        assert_eq!(w.builder(), BUILDER);
        w.seen(0, Some(W - DAY));
        w.saw_ack();
        w.share_send(Some(W), true);
        w.send_no_id(Some(W), BUILDER, true);
        w.send_no_id(Some(W), "sara", true); // a name that is not this deployment's builder
        let v = w.view(W + DAY, Some(W + DAY));
        assert_eq!((v.weeks[1].k4a.n, v.weeks[1].k4a.builder), (1, 1));
        assert_eq!(
            (v.weeks[1].k4b.reason, v.weeks[1].k4b.no_id),
            (Some(NO_ID_TO_BUILDER), 1)
        );
    }

    fn k1(v: &WeeksView, week: usize) -> &Measure {
        &v.weeks[week].crew.k1
    }

    #[test]
    fn a_week_runs_from_sunday_21_00_inclusive_to_the_next_exclusive() {
        assert_eq!(week_of(W), W);
        assert_eq!(week_of(W - 1), W - WEEK);
        assert_eq!(week_of(W + WEEK - 1), W);
        assert_eq!(week_of(W + WEEK), W + WEEK);
        // A send one second before the start is last week's mail, never this week's.
        let mut w = covered();
        let h = w.send(Some(W - 1), "sara", true);
        w.deliver(h, Some(W + MIN));
        let v = w.view(W + 3 * DAY, Some(W + 3 * DAY));
        assert_eq!((v.weeks[0].crew.k1.n, v.weeks[1].crew.k1.n), (1, 0));
        assert_eq!(v.weeks[0].crew.k1.p50_s, Some(MIN + 1));
        assert!(v.weeks[1].partial && !v.weeks[0].partial);
        // A send at the next start is that week's mail.
        let mut w = covered();
        let h = w.send(Some(W + WEEK), "sara", true);
        w.deliver(h, Some(W + WEEK + MIN));
        let v = w.view(W + WEEK + DAY, Some(W + WEEK + DAY));
        assert_eq!((v.weeks[0].crew.k1.messages, v.weeks[1].crew.k1.n), (0, 1));
    }

    #[test]
    fn a_deliver_before_its_send_is_skew_kept_as_zero_and_one_at_the_send_second_is_not() {
        let mut w = covered();
        let h = w.send(Some(W + MIN), "sara", true);
        w.deliver(h, Some(W + MIN));
        let h = w.send(Some(W + MIN), "sara", true);
        w.deliver(h, Some(W + MIN - 1));
        let v = w.view(W + DAY, Some(W + DAY));
        assert_eq!((k1(&v, 1).skew, k1(&v, 1).n, k1(&v, 1).max_s), (1, 2, Some(0)));
    }

    #[test]
    fn pickup_and_ack_are_measured_from_the_first_deliver() {
        let mut w = covered();
        let h = w.send(Some(W), "sara", true);
        w.deliver(h, Some(W + 2 * MIN));
        w.deliver(h, Some(W + 9 * MIN)); // a redelivery moves nothing
        w.ack(h.unwrap(), Some(W + 5 * MIN));
        w.ack(h.unwrap(), Some(W + 8 * MIN));
        let v = w.view(W + DAY, Some(W + DAY));
        let row = &v.weeks[1].agents[0];
        assert_eq!(row.name.as_deref(), Some("sara"));
        assert_eq!((row.k1.status, row.k1.p50_s), ("RUN", Some(2 * MIN)));
        assert_eq!((row.k1b.status, row.k1b.p50_s), ("RUN", Some(3 * MIN)));
    }

    #[test]
    fn no_deliver_at_all_is_not_run_crew_wide() {
        let mut w = covered();
        w.send(Some(W), "sara", true);
        let v = w.view(W + DAY, Some(W + DAY));
        assert_eq!(
            (k1(&v, 1).status, k1(&v, 1).reason.as_deref()),
            ("NOT RUN", Some("no_deliver_entries"))
        );
        // An unmatched deliver is still a deliver entry: the bus does write them.
        w.orphan_deliver();
        let v = w.view(W + DAY, Some(W + DAY));
        assert_eq!(k1(&v, 1).reason.as_deref(), Some("no_values"));
        assert_eq!(k1(&v, 1).pending, 1);
    }

    /// 49 messages picked up in a minute, and one never: open once the grace has run out.
    fn fifty(late: Option<i64>) -> Week {
        let mut w = covered();
        for i in 0..49 {
            let h = w.send(Some(W + i), "sara", true);
            w.deliver(h, Some(W + i + MIN));
        }
        let h = w.send(Some(W + 50), "sara", true);
        if late.is_some() {
            w.deliver(h, late);
        }
        w
    }

    #[test]
    fn one_open_in_fifty_is_two_percent_and_still_runs() {
        let end = W + WEEK + GRACE;
        let v = fifty(None).view(end, Some(end));
        assert_eq!((k1(&v, 0).open, k1(&v, 0).status), (1, "RUN"));
        assert_eq!((k1(&v, 0).n, k1(&v, 0).messages), (49, 50));
    }

    #[test]
    fn until_the_grace_runs_out_an_undelivered_message_is_pending() {
        let end = W + WEEK + GRACE;
        let v = fifty(None).view(end - 1, Some(end - 1));
        assert_eq!((k1(&v, 0).open, k1(&v, 0).pending), (0, 1));
        let v = fifty(None).view(end, Some(end));
        assert_eq!((k1(&v, 0).open, k1(&v, 0).pending), (1, 0));
    }

    #[test]
    fn a_deliver_after_the_grace_is_open_and_one_at_its_last_second_is_a_value() {
        let end = W + WEEK + GRACE;
        let v = fifty(Some(end + 1)).view(end + 2, Some(end + 2));
        assert_eq!((k1(&v, 0).open, k1(&v, 0).n), (1, 49));
        let v = fifty(Some(end)).view(end + 2, Some(end + 2));
        assert_eq!((k1(&v, 0).open, k1(&v, 0).n), (0, 50));
        assert_eq!(k1(&v, 0).max_s, Some(end - (W + 50)));
        // Delivered at the grace's last second, so K1b measures it too (open: never acked).
        assert_eq!((v.weeks[0].crew.k1b.messages, v.weeks[0].crew.k1b.open), (50, 50));
    }

    #[test]
    fn more_than_two_percent_open_is_not_run_with_its_numbers_shown() {
        let end = W + WEEK + GRACE;
        let mut w = fifty(None);
        w.send(Some(W + 60), "sara", true); // 2 open in 51
        let v = w.view(end, Some(end));
        let m = k1(&v, 0);
        assert_eq!(
            (m.status, m.reason.as_deref(), m.open, m.n),
            ("NOT RUN", Some("2 of 51 open (> 2 %)"), 2, 49)
        );
        // Never a latency over the matched part alone.
        assert_eq!((m.p50_s, m.p90_s, m.max_s), (None, None, None));
    }

    #[test]
    fn a_delivered_message_never_acked_is_open_for_k1b_after_the_grace() {
        let end = W + WEEK + GRACE;
        let mut w = covered();
        let h = w.send(Some(W), "sara", true);
        w.deliver(h, Some(W + MIN));
        let v = w.view(end, Some(end));
        let row = &v.weeks[0].crew;
        assert_eq!(
            (row.k1.status, row.k1b.open, row.k1b.reason.as_deref()),
            ("RUN", 1, Some("no_values"))
        );
    }

    #[test]
    fn what_cannot_be_measured_is_counted_never_a_zero() {
        let mut w = covered();
        assert_eq!(w.send(Some(W), "topic:x", false), None);
        w.send_no_id(Some(W), "quinn", true);
        let skew = w.send(Some(W + MIN), "sara", true);
        w.deliver(skew, Some(W)); // before its send, by the clocks
        w.ack(skew.unwrap(), Some(W + 4));
        let ok = w.send(Some(W), "sara", true);
        w.deliver(ok, Some(W + 7));
        w.orphan_deliver();
        let v = w.view(W + DAY, Some(W + DAY));
        let want = WeekExcluded {
            not_inbox: 1,
            no_id: 1,
            orphan_delivers: 1,
        };
        assert_eq!(v.excluded, want);
        let m = k1(&v, 1);
        // The skewed one is a value of 0.
        assert_eq!((m.skew, m.n, m.messages), (1, 2, 2));
        assert_eq!((m.p50_s, m.max_s), (Some(0), Some(7)));
        // The skewed message is in K1b from its deliver; the other is still pending.
        let b = &v.weeks[1].crew.k1b;
        assert_eq!((b.messages, b.n, b.pending, b.max_s), (2, 1, 1, Some(4)));
        // A no-id send to the builder is K4b's key 11; one to anyone else is not.
        assert_eq!((v.weeks[1].k4b.no_id, v.step1_fail), (0, None));
    }

    #[test]
    fn k1_is_not_run_for_a_week_the_fold_does_not_reach_through_its_grace() {
        let reason = |v: &WeeksView, i: usize| {
            let wk = &v.weeks[i].crew;
            (wk.k1.reason.clone(), wk.k1b.reason.clone())
        };
        let a2 = || (Some(NOT_COVERED_GRACE.to_string()), Some(NOT_COVERED_GRACE.to_string()));
        // A fold that starts after the week's start: NOT RUN, never a partial week.
        let mut w = named();
        w.seen(500, Some(W + 1));
        let h = w.send(Some(W + 2), "sara", true);
        w.deliver(h, Some(W + MIN));
        assert_eq!(reason(&w.view(W + DAY, Some(W + DAY)), 1), a2());
        // Started at the week's very start, it is covered, and shown live before the grace ends.
        let mut w = named();
        w.seen(500, Some(W));
        let h = w.send(Some(W + 2), "sara", true);
        w.deliver(h, Some(W + MIN));
        let v = w.view(W + DAY, Some(W + DAY));
        assert_eq!((k1(&v, 1).status, k1(&v, 1).provisional), ("RUN", true));
        // Once the grace has ended, a fold that stops short of it is NOT RUN...
        let end = W + WEEK + GRACE;
        assert_eq!(reason(&w.view(end, Some(end - 1)), 0), a2());
        assert_eq!(reason(&w.view(end, None), 0), a2());
        // ...and one that reaches it runs, no longer provisional.
        let v = w.view(end, Some(end));
        assert_eq!((k1(&v, 0).status, k1(&v, 0).provisional), ("RUN", false));
        // The second before the grace ends, it is still live.
        assert_eq!(k1(&w.view(end - 1, Some(W + DAY)), 0).status, "RUN");
    }

    #[test]
    fn a_backward_step_over_skew_anywhere_in_the_export_puts_the_coverage_kpis_of_every_week_not_run() {
        let skewed = |step: i64, at: i64| {
            let mut w = covered();
            let h = w.send(Some(W + 2), "sara", true);
            w.deliver(h, Some(W + MIN));
            w.share_send(Some(W + 2), true);
            w.seen(1, Some(at + step));
            w.seen(2, Some(at));
            w
        };
        type Reasons<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>, Option<&'a str>);
        fn refused(v: &WeeksView, i: usize) -> Reasons<'_> {
            let wk = &v.weeks[i];
            (
                wk.crew.k1.reason.as_deref(),
                wk.crew.k1b.reason.as_deref(),
                wk.k4a.reason,
                wk.k4b.reason,
            )
        }
        let all = (
            Some(SKEW_EXCEEDED),
            Some(SKEW_EXCEEDED),
            Some(SKEW_EXCEEDED),
            Some(SKEW_EXCEEDED),
        );
        // A step of exactly SKEW is normal: ts is the request start.
        let v = skewed(SKEW, W + DAY + 3600).view(W + DAY, Some(W + DAY));
        assert_eq!((v.weeks[1].backward_step_s, v.weeks[1].k4a.status), (SKEW, "RUN"));
        // No KPI is refused for it (K1b has no ack to measure).
        assert_eq!(refused(&v, 1), (None, Some("no_values"), None, None));
        assert_eq!(k1(&v, 1).status, "RUN");
        // One second more refuses K1, K1b, K4a and K4b, and shows the step.
        let v = skewed(SKEW + 1, W + DAY + 3600).view(W + DAY, Some(W + DAY));
        assert_eq!((refused(&v, 1), v.weeks[1].backward_step_s), (all, SKEW + 1));
        // The step is the export's, so the week before is refused too, wherever it falls.
        assert_eq!((refused(&v, 0), v.weeks[0].backward_step_s), (all, SKEW + 1));
        let v = skewed(SKEW + 1, W + WEEK + DAY).view(W + WEEK + DAY, Some(W + WEEK + DAY));
        assert_eq!((refused(&v, 0), v.weeks[0].backward_step_s), (all, SKEW + 1));
        // The step is pruned with the mail, once its UTC day has left what is kept.
        let at = W + DAY + 3600;
        let gone = at.div_euclid(DAY) * DAY + DAY + KEPT;
        for (now, step) in [(gone - 1, SKEW + 1), (gone, 0)] {
            let mut w = skewed(SKEW + 1, at);
            w.seen(3, Some(now));
            w.prune(now);
            assert_eq!(w.view(now, Some(now)).weeks[1].backward_step_s, step);
        }
        // Only a step backwards counts: one forward is how time goes.
        let mut w = covered();
        w.seen(1, Some(W));
        w.seen(2, Some(W + DAY));
        assert_eq!(w.view(W + DAY, Some(W + DAY)).weeks[1].backward_step_s, 0);
    }

    #[test]
    fn k1_counts_every_send_sharing_a_message_id_before_the_week_ends() {
        // The first send and the one after it share the id: two.
        let mut w = covered();
        let h = w.send(Some(W), "sara", true);
        w.deliver(h, Some(W + MIN));
        w.send_again(Some(W + DAY), "sara", true, h);
        let v = w.view(W + DAY, Some(W + DAY));
        let m = k1(&v, 1);
        assert_eq!(
            (m.reason.as_deref(), m.several_sends),
            (Some("2 send(s) share a msg with another send"), 2)
        );
        // Sent again only after the week has ended: the export holds both, so that week's
        // first send shares its message id too.
        let mut w = covered();
        let h = w.send(Some(W + WEEK - 1), "sara", true);
        w.deliver(h, Some(W + WEEK - 1 + MIN));
        w.send_again(Some(W + WEEK), "sara", true, h);
        let v = w.view(W + WEEK + DAY, Some(W + WEEK + DAY));
        assert_eq!((k1(&v, 0).status, k1(&v, 0).several_sends), ("NOT RUN", 1));
        assert_eq!(k1(&v, 1).several_sends, 1);
        // Sent again in the week and again after it: the first resend is what shares it.
        let mut w = covered();
        let h = w.send(Some(W), "sara", true);
        w.deliver(h, Some(W + MIN));
        let h = w.send_again(Some(W + 1), "sara", true, h);
        w.send_again(Some(W + WEEK), "sara", true, h);
        let v = w.view(W + WEEK + DAY, Some(W + WEEK + DAY));
        assert_eq!(k1(&v, 0).several_sends, 2);
        // A send again to something that is not an inbox is in no row, and shares nothing.
        let mut w = covered();
        let h = w.send(Some(W), "sara", true);
        w.deliver(h, Some(W + MIN));
        w.send_again(Some(W + 1), "topic", false, h);
        assert_eq!(k1(&w.view(W + DAY, Some(W + DAY)), 1).status, "RUN");
    }

    #[test]
    fn a_message_id_in_two_sends_puts_its_row_not_run_and_no_other() {
        let mut w = covered();
        let h = w.send(Some(W), "sara", true);
        w.send_again(Some(W + 1), "sara", true, h);
        w.deliver(h, Some(W + MIN));
        let r = w.send(Some(W), "quinn", true);
        w.deliver(r, Some(W + MIN));
        let v = w.view(W + DAY, Some(W + DAY));
        let [quinn, sara] = &v.weeks[1].agents[..] else {
            panic!("two rows")
        };
        assert_eq!(
            (sara.k1.reason.as_deref(), sara.k1.several_sends, sara.k1.p50_s),
            (Some("2 send(s) share a msg with another send"), 2, None)
        );
        assert_eq!(sara.k1.messages, 2);
        // K1b: the delivered first send and the again send.
        assert_eq!(
            sara.k1b.reason.as_deref(),
            Some("2 send(s) share a msg with another send")
        );
        assert_eq!((quinn.k1.status, quinn.k1.p50_s), ("RUN", Some(MIN)));
        assert_eq!(
            k1(&v, 1).reason.as_deref(),
            Some("2 send(s) share a msg with another send")
        );
    }

    #[test]
    fn a_week_is_provisional_until_the_ledger_reaches_the_end_of_its_grace() {
        let end = W + WEEK + GRACE;
        let w = fifty(Some(W + 100));
        assert!(w.view(end, Some(end - 1)).weeks[0].crew.k1.provisional);
        assert!(w.view(end, None).weeks[0].crew.k1.provisional);
        let v = w.view(end, Some(end));
        assert!(!v.weeks[0].crew.k1.provisional && !v.weeks[0].crew.k1b.provisional);
        assert_eq!(v.label, "panel view, not the A-128 report");
    }

    #[test]
    fn rows_are_per_recipient_and_the_crew_row_holds_them_all() {
        let mut w = covered();
        for (to, wait) in [("sara", 30), ("quinn", 90), ("sara", 10)] {
            let h = w.send(Some(W), to, true);
            w.deliver(h, Some(W + wait));
        }
        let v = w.view(W + DAY, Some(W + DAY));
        let names: Vec<_> = v.weeks[1].agents.iter().map(|r| r.name.as_deref().unwrap()).collect();
        assert_eq!(names, ["quinn", "sara"]);
        assert_eq!(v.weeks[1].agents[1].k1.n, 2);
        assert_eq!((k1(&v, 1).n, k1(&v, 1).max_s), (3, Some(90)));
    }

    #[test]
    fn pruned_mail_is_gone_and_later_handles_still_find_theirs() {
        let mut w = covered();
        let old = w.send(Some(W), "sara", true);
        let new = w.send(Some(W + KEPT), "sara", true);
        w.prune(W + KEPT); // exactly KEPT old: kept
        assert_eq!((w.mail.len(), w.first), (2, 0));
        w.prune(W + KEPT + 1);
        w.deliver(old, Some(W + KEPT + 2)); // gone: changes nothing
        w.deliver(new, Some(W + KEPT + 5));
        let v = w.view(W + KEPT + 10, Some(W + KEPT + 10));
        let all: u64 = v.weeks.iter().map(|wk| wk.crew.k1.messages).sum();
        assert_eq!(all, 1);
        assert_eq!(v.weeks.iter().find_map(|wk| wk.crew.k1.p50_s), Some(5));
    }

    /// A week folded from the ledger's first entry, with one ack somewhere so K4b can run.
    fn covered() -> Week {
        let mut w = named();
        w.seen(0, Some(W - DAY));
        w.saw_ack();
        w
    }

    fn faults(w: &mut Week, at: i64, agent: &str, expired: u64, dead: u64) {
        for _ in 0..expired {
            w.faulted(Some(at), Some(agent), Fault::LeaseExpired);
        }
        for _ in 0..dead {
            w.faulted(Some(at), Some(agent), Fault::Dead);
        }
    }

    fn k8_of<'a>(v: &'a WeeksView, name: &str) -> &'a Faults {
        let k8 = &v.weeks[1].k8;
        k8.agents
            .iter()
            .find(|f| f.name.as_deref() == Some(name))
            .expect("row present")
    }

    #[test]
    fn k8_breaches_over_ten_expiries_or_one_dead_letter_per_agent_day_on_the_counts() {
        let run = |expired, dead| {
            let mut w = covered();
            w.acted(Some(W + 1), "quinn");
            w.acted(Some(W + DAY + 1), "quinn");
            faults(&mut w, W + 2, "quinn", expired, dead);
            let f = &w.view(W + 2 * DAY, Some(W + 2 * DAY)).weeks[1].k8.crew;
            (
                f.status,
                f.agent_days,
                f.breach,
                f.lease_expired_per_day.clone(),
                f.dead_per_day.clone(),
            )
        };
        let s = |t: &str| Some(t.to_string());
        assert_eq!(run(20, 2), ("RUN", 2, Some(false), s("10.00"), s("1.00")));
        assert_eq!(run(21, 2), ("RUN", 2, Some(true), s("10.50"), s("1.00")));
        assert_eq!(run(20, 3), ("RUN", 2, Some(true), s("10.00"), s("1.50")));
        assert_eq!(run(1, 0).3, s("0.50"));
        // Rounded half up to 2 places: 2 over 3 agent-days.
        let mut w = covered();
        for d in 0..3 {
            w.acted(Some(W + d * DAY), "quinn");
        }
        faults(&mut w, W + 2, "quinn", 2, 0);
        let f = &w.view(W + 3 * DAY, Some(W + 3 * DAY)).weeks[1].k8.crew;
        assert_eq!(f.lease_expired_per_day.as_deref(), Some("0.67"));
    }

    #[test]
    fn k8_counts_an_agent_day_per_utc_day_acted_and_a_fault_alone_makes_none() {
        let mut w = covered();
        // Two entries in one UTC day are one agent-day; midnight is the next day. The week
        // starts at 21:00, so the first midnight in it is three hours in.
        let midnight = W + 3 * 3600;
        assert_eq!(midnight % DAY, 0);
        w.acted(Some(midnight - 2), "quinn");
        w.acted(Some(midnight - 1), "quinn");
        w.acted(Some(midnight), "quinn");
        // A day acted in the week before is not this week's.
        w.acted(Some(W - 1), "quinn");
        // An agent with only faults against it has no agent-day: NOT RUN with its counts, and
        // its faults still count for the crew.
        faults(&mut w, W + 5, "sara", 3, 1);
        let v = w.view(W + 2 * DAY, Some(W + 2 * DAY));
        assert_eq!(k8_of(&v, "quinn").agent_days, 2);
        let s = k8_of(&v, "sara");
        assert_eq!(
            (s.status, s.reason, s.lease_expired, s.dead, s.breach),
            ("NOT RUN", Some(NO_AGENT_DAYS), 3, 1, None)
        );
        let c = &v.weeks[1].k8.crew;
        assert_eq!((c.status, c.agent_days, c.lease_expired, c.dead), ("RUN", 2, 3, 1));
        assert_eq!(c.breach, Some(false));
        assert_eq!(v.weeks[1].k8.agents.len(), 2);
    }

    #[test]
    fn k8_counts_a_utc_day_in_each_week_it_was_acted_in() {
        // The week starts at 21:00, inside a UTC day: acting before and after that counts the
        // one UTC day as an agent-day in both weeks, as the checker counts a week's entries.
        let mut w = covered();
        w.acted(Some(W - 11 * 3600), "quinn");
        w.acted(Some(W + 3600), "quinn");
        let v = w.view(W + DAY, Some(W + DAY));
        assert_eq!(v.weeks[0].k8.crew.agent_days, 1);
        assert_eq!(v.weeks[1].k8.crew.agent_days, 1);
        assert_eq!((W - 11 * 3600).div_euclid(DAY), (W + 3600).div_euclid(DAY));
    }

    #[test]
    fn k8_puts_a_fault_with_no_recipient_in_the_crew_counts_only() {
        let mut w = covered();
        w.acted(Some(W + 1), "quinn");
        w.faulted(Some(W + 2), None, Fault::Dead);
        w.faulted(Some(W + 2), None, Fault::LeaseExpired);
        let k8 = &w.view(W + DAY, Some(W + DAY)).weeks[1].k8;
        assert_eq!(
            (k8.crew.lease_expired, k8.crew.dead, k8.crew.breach),
            (1, 1, Some(false))
        );
        assert_eq!((k8.unattributed_lease_expired, k8.unattributed_dead), (1, 1));
        assert_eq!(k8.agents.len(), 1);
    }

    #[test]
    fn k8_with_no_agent_day_at_all_is_not_run_with_its_counts() {
        let mut w = covered();
        faults(&mut w, W + 5, "sara", 2, 0);
        let c = &w.view(W + DAY, Some(W + DAY)).weeks[1].k8.crew;
        assert_eq!(
            (c.status, c.reason, c.lease_expired),
            ("NOT RUN", Some(NO_AGENT_DAYS), 2)
        );
        assert_eq!(
            (c.lease_expired_per_day.as_deref(), c.dead_per_day.as_deref()),
            (None, None)
        );
    }

    #[test]
    fn k8_is_not_run_when_the_fold_does_not_hold_the_week_or_steps_back_over_skew() {
        let reason = |w: &Week, now: i64, as_of: i64| w.view(now, Some(as_of)).weeks[1].k8.crew.reason;
        // A fold that starts mid-week, after the ledger's first entry.
        let mut w = named();
        w.seen(5, Some(W + 1));
        w.acted(Some(W + 1), "quinn");
        assert_eq!(reason(&w, W + DAY, W + DAY), Some(NOT_COVERED));
        // One from the ledger's first entry holds the week, shown live before the week ends.
        let mut w = named();
        w.seen(0, Some(W + 1));
        w.acted(Some(W + 1), "quinn");
        assert_eq!(reason(&w, W + DAY, W + DAY), None);
        assert!(w.view(W + DAY, Some(W + DAY)).weeks[1].k8.crew.provisional);
        // A step back over SKEW in the week.
        w.seen(2, Some(W + 1000));
        w.seen(3, Some(W + 1000 - SKEW - 1));
        assert_eq!(reason(&w, W + DAY, W + DAY), Some(SKEW_EXCEEDED));
        // An undated entry.
        let mut w = covered();
        w.acted(Some(W + 1), "quinn");
        w.seen(1, None);
        assert_eq!(reason(&w, W + DAY, W + DAY), Some(VERIFY_FAILED));
    }

    #[test]
    fn k8_of_a_past_week_runs_once_the_fold_reaches_its_end_with_no_grace() {
        let mut w = covered();
        w.acted(Some(W + 1), "quinn");
        let end = W + WEEK;
        let past = |now: i64, as_of: i64| {
            let f = &w.view(now, Some(as_of)).weeks[0].k8.crew;
            (f.status, f.reason, f.provisional)
        };
        assert_eq!(past(end, end - 1), ("NOT RUN", Some(NOT_COVERED), true));
        assert_eq!(past(end, end), ("RUN", None, false));
        // Live, before the week ends, it runs and is provisional.
        let f = &w.view(end - 1, Some(end - 1)).weeks[1].k8.crew;
        assert_eq!((f.status, f.provisional), ("RUN", true));
    }

    fn sends(w: &mut Week, n: u64, builder: u64) {
        for i in 0..n {
            w.share_send(Some(W + i as i64), i < builder);
        }
    }

    #[test]
    fn k4a_is_the_builder_share_to_two_places_and_a_breach_only_above_25_percent() {
        let mut w = covered();
        sends(&mut w, 4, 1);
        let s = w.view(W + DAY, Some(W + DAY)).weeks.remove(1).k4a;
        assert_eq!((s.status, s.n, s.builder), ("RUN", 4, 1));
        // Exactly 25 % is not over the limit.
        assert_eq!((s.share_pct.as_deref(), s.breach), (Some("25.00"), Some(false)));

        let mut w = covered();
        sends(&mut w, 3, 1);
        let s = w.view(W + DAY, Some(W + DAY)).weeks.remove(1).k4a;
        // 1/3 is 33.333...: rounded to 33.33, and a breach.
        assert_eq!((s.share_pct.as_deref(), s.breach), (Some("33.33"), Some(true)));

        let mut w = covered();
        sends(&mut w, 3, 2);
        let s = w.view(W + DAY, Some(W + DAY)).weeks.remove(1).k4a;
        // 2/3 is 66.666...: rounded half up to 66.67.
        assert_eq!(s.share_pct.as_deref(), Some("66.67"));

        let mut w = covered();
        sends(&mut w, 10_001, 2_501);
        let s = w.view(W + DAY, Some(W + DAY)).weeks.remove(1).k4a;
        // 25.0075 % shows as 25.01 and is a breach on the counts, not on the rounding.
        assert_eq!((s.share_pct.as_deref(), s.breach), (Some("25.01"), Some(true)));
        let mut w = covered();
        sends(&mut w, 40_001, 10_001);
        let s = w.view(W + DAY, Some(W + DAY)).weeks.remove(1).k4a;
        // 25.0019 % rounds to 25.00, yet it is over 25 %.
        assert_eq!((s.share_pct.as_deref(), s.breach), (Some("25.00"), Some(true)));
    }

    #[test]
    fn k4a_counts_sends_by_their_week() {
        let mut w = covered();
        w.share_send(Some(W - 1), true); // the week before
        w.share_send(Some(W), false);
        w.share_send(Some(W + WEEK - 1), true);
        let v = w.view(W + DAY, Some(W + DAY));
        assert_eq!((v.weeks[0].k4a.n, v.weeks[0].k4a.builder), (1, 1));
        assert_eq!((v.weeks[1].k4a.n, v.weeks[1].k4a.builder), (2, 1));
    }

    #[test]
    fn k4a_with_no_sends_is_not_run_and_shows_no_share() {
        let w = covered();
        let s = w.view(W + DAY, Some(W + DAY)).weeks.remove(1).k4a;
        assert_eq!((s.status, s.reason, s.n), ("NOT RUN", Some(NO_SENDS), 0));
        assert_eq!((s.share_pct, s.breach), (None, None));
    }

    #[test]
    fn both_k4_measures_are_not_run_for_a_week_the_fold_does_not_cover() {
        // The fold starts mid-ledger, inside the week: that week is not covered.
        let mut w = named();
        w.seen(500, Some(W + 1));
        w.saw_ack();
        sends(&mut w, 4, 1);
        let wk = &w.view(W + DAY, Some(W + DAY)).weeks[1];
        assert_eq!((wk.k4a.reason, wk.k4a.n), (Some(NOT_COVERED), 4));
        assert_eq!(wk.k4a.share_pct, None);
        assert_eq!(wk.k4b.reason, Some(NOT_COVERED));
        // Mid-ledger, but from an entry at the week's very start: covered.
        let mut w = named();
        w.seen(500, Some(W));
        w.saw_ack();
        sends(&mut w, 4, 1);
        let wk = &w.view(W + DAY, Some(W + DAY)).weeks[1];
        assert_eq!((wk.k4a.status, wk.k4b.status), ("RUN", "RUN"));
        // The first entry folded gives the index, and the first dated one the time; later
        // entries change neither.
        let mut w = named();
        w.seen(500, None);
        w.seen(501, Some(W - DAY));
        w.seen(0, Some(W - 2 * DAY));
        assert_eq!((w.first_index, w.first_ts), (Some(500), Some(W - DAY)));
        assert!(w.covers(W - DAY) && !w.covers(W - DAY - 1));
    }

    #[test]
    fn k4b_without_any_ack_is_not_run() {
        let mut w = named();
        w.seen(0, Some(W));
        w.send(Some(W), "sara", true);
        let d = &w.view(W + DAY, Some(W + DAY)).weeks[1].k4b;
        assert_eq!((d.status, d.reason, d.p90_depth), ("NOT RUN", Some(NO_ACKS), None));
    }

    #[test]
    fn k4b_samples_every_five_minutes_and_an_end_at_a_mark_is_gone_by_it() {
        let mut w = covered();
        let a = w.send(Some(W), "sara", true).unwrap();
        let b = w.send(Some(W + MARK - 1), "sara", true).unwrap();
        w.send(Some(W), "quinn", true); // not the builder's
        w.ack(a, Some(W + MARK)); // gone at the second mark
        w.dead(b, Some(W + 3 * MARK + 1)); // still there at the fourth
        let as_of = W + 4 * MARK;
        let d = &w.view(as_of, Some(as_of)).weeks[1].k4b;
        // Marks 0..=4: depths 1, 1, 1, 1, 0.
        assert_eq!((d.status, d.marks), ("RUN", 5));
        assert_eq!((d.p90_depth, d.max_depth), (Some(1), Some(1)));
        // b waited from MARK - 1 to the mark at 3 * MARK.
        assert_eq!(d.oldest_age_s, Some(2 * MARK + 1));
        assert!(d.provisional);
    }

    #[test]
    fn k4b_counts_what_was_still_waiting_from_the_week_before() {
        let mut w = covered();
        w.send(Some(W - DAY), "sara", true);
        let as_of = W + MARK;
        let d = &w.view(as_of, Some(as_of)).weeks[1].k4b;
        assert_eq!((d.marks, d.max_depth, d.oldest_age_s), (2, Some(1), Some(DAY + MARK)));
    }

    #[test]
    fn k4b_marks_stop_at_the_week_end_and_at_the_folded_ledger() {
        let w = covered();
        let v = w.view(W + WEEK + MARK, Some(W + WEEK + MARK));
        // The whole week before: 2016 marks, the last at its end less one mark.
        assert_eq!(v.weeks[0].k4b.marks, (WEEK / MARK) as u64);
        assert!(!v.weeks[0].k4b.provisional);
        assert_eq!(
            (v.weeks[0].k4b.max_depth, v.weeks[0].k4b.oldest_age_s),
            (Some(0), Some(0))
        );
        // The current week: its start and one mark after it.
        assert_eq!(v.weeks[1].k4b.marks, 2);
        // Nothing folded reaches into the week: no mark, so the fold does not cover it.
        let v = w.view(W + DAY, Some(W - 1));
        assert_eq!((v.weeks[1].k4b.marks, v.weeks[1].k4b.reason), (0, Some(NOT_COVERED)));
    }

    #[test]
    fn k4b_with_a_message_id_sent_twice_to_builder_is_not_run_counting_ids_not_sends() {
        let mut w = covered();
        let h = w.send(Some(W), "sara", true);
        let h = w.send_again(Some(W + 1), "sara", true, h);
        assert_eq!(w.send_again(Some(W + 2), "sara", true, h), h); // a third: still one id
        let r = w.send(Some(W), "quinn", true);
        w.send_again(Some(W + 2), "quinn", true, r); // not the builder's: no effect
        let d = &w.view(W + DAY, Some(W + DAY)).weeks[1].k4b;
        assert_eq!((d.reason, d.count, d.p90_depth), (Some("several_sends"), 1, None));
        // Only sends to the builder count: first to quinn, then once to the builder, is one send.
        let mut w = covered();
        let r = w.send(Some(W), "quinn", true);
        let r = w.send_again(Some(W + 1), "sara", true, r);
        let d = &w.view(W + DAY, Some(W + DAY)).weeks[1].k4b;
        assert_eq!((d.status, d.count), ("RUN", 0));
        // ...and a second to the builder makes two.
        w.send_again(Some(W + 2), "sara", true, r);
        assert_eq!(w.view(W + DAY, Some(W + DAY)).weeks[1].k4b.count, 1);
        // A first send that was no successful inbox send leaves no record: the next send is it.
        let mut w = covered();
        let first = w.send_again(Some(W), "sara", true, None);
        assert!(first.is_some());
        assert_eq!(w.view(W + DAY, Some(W + DAY)).weeks[1].k4b.count, 0);
        w.send_again(Some(W + 1), "sara", true, first);
        assert_eq!(w.view(W + DAY, Some(W + DAY)).weeks[1].k4b.count, 1);
        // A record pruned away is none: the next send becomes the record.
        let mut w = covered();
        let old = w.send(Some(W - KEPT - 1), "sara", true);
        w.prune(W);
        let h = w.send_again(Some(W), "sara", true, old);
        assert_ne!(h, old);
        w.send_again(Some(W + 1), "sara", true, h);
        assert_eq!(w.view(W + DAY, Some(W + DAY)).weeks[1].k4b.count, 1);
    }

    #[test]
    fn k4b_is_not_run_on_a_send_to_builder_with_no_message_id_in_the_week() {
        let mut w = covered();
        w.send_no_id(Some(W - 1), "sara", true); // the week before: that week's
        w.send_no_id(Some(W), "quinn", true); // not the builder's
        w.send_no_id(Some(W), "sara", false); // not an inbox
        let v = w.view(W + MARK, Some(W + MARK));
        assert_eq!((v.weeks[1].k4b.status, v.weeks[1].k4b.no_id), ("RUN", 0));
        assert_eq!(
            (v.weeks[0].k4b.reason, v.weeks[0].k4b.no_id),
            (Some(NO_ID_TO_BUILDER), 1)
        );
        assert_eq!(v.weeks[0].k4b.p90_depth, None);
        w.send_no_id(Some(W + WEEK - 1), "sara", true);
        let d = &w.view(W + MARK, Some(W + MARK)).weeks[1].k4b;
        assert_eq!((d.status, d.reason, d.no_id), ("NOT RUN", Some(NO_ID_TO_BUILDER), 1));
    }

    #[test]
    fn an_entry_with_no_time_puts_every_measure_of_every_week_not_run() {
        let mut w = covered();
        let h = w.send(Some(W - DAY), "sara", true);
        w.deliver(h, Some(W - DAY + MIN));
        w.ack(h.unwrap(), Some(W - DAY + 2 * MIN));
        w.share_send(Some(W - DAY), true);
        let h = w.send(Some(W), "quinn", true);
        w.deliver(h, Some(W + MIN));
        w.share_send(Some(W), false);
        let v = w.view(W + DAY, Some(W + DAY));
        assert_eq!((v.weeks[0].k4a.status, v.weeks[1].crew.k1.status), ("RUN", "RUN"));
        w.seen(9, None);
        let v = w.view(W + DAY, Some(W + DAY));
        assert_eq!(v.step1_fail, Some(UNDATED_DETAIL));
        for wk in &v.weeks {
            for m in [&wk.crew.k1, &wk.crew.k1b]
                .into_iter()
                .chain(wk.agents.iter().flat_map(|a| [&a.k1, &a.k1b]))
            {
                assert_eq!(
                    (m.status, m.reason.as_deref(), m.p50_s),
                    ("NOT RUN", Some(VERIFY_FAILED), None)
                );
            }
            assert_eq!((wk.k4a.reason, wk.k4a.breach), (Some(VERIFY_FAILED), None));
            assert_eq!((wk.k4b.reason, wk.k4b.breach), (Some(VERIFY_FAILED), None));
        }
        assert!(!v.weeks[1].agents.is_empty());
    }

    #[test]
    fn k4b_breaches_on_a_p90_depth_over_five_and_not_at_five() {
        for (waiting, breach) in [(5, false), (6, true)] {
            let mut w = covered();
            for _ in 0..waiting {
                w.send(Some(W), "sara", true);
            }
            let d = &w.view(W + MARK, Some(W + MARK)).weeks[1].k4b;
            assert_eq!((d.p90_depth, d.oldest_age_s), (Some(waiting), Some(MARK)));
            assert_eq!(d.breach, Some(breach), "{waiting} waiting");
        }
    }

    #[test]
    fn k4b_breaches_on_an_oldest_wait_over_thirty_minutes_and_not_at_thirty() {
        for (age, breach) in [(OLDEST_LIMIT_S, false), (OLDEST_LIMIT_S + 1, true)] {
            let mut w = covered();
            w.send(Some(W - age), "sara", true);
            let d = &w.view(W, Some(W)).weeks[1].k4b;
            assert_eq!((d.p90_depth, d.oldest_age_s), (Some(1), Some(age)));
            assert_eq!(d.breach, Some(breach), "oldest {age} s");
        }
        // NOT RUN carries no breach.
        let mut w = named();
        w.seen(0, Some(W));
        w.send(Some(W - DAY), "sara", true);
        assert_eq!(w.view(W, Some(W)).weeks[1].k4b.breach, None);
    }

    #[test]
    fn k4b_counts_a_backlog_from_before_the_window_until_it_ends() {
        // QA's fixture: sent at start - 2 h, ended at start + 1 h.
        const HOUR: i64 = 3600;
        let mut w = covered();
        let a = w.send(Some(W - 2 * HOUR), "sara", true).unwrap();
        w.ack(a, Some(W + HOUR));
        // Marks 0..=11 (start to start + 55 min) all hold it: depth 1 at every one, and the
        // oldest wait is 120 min at the first mark and 175 min at the twelfth.
        let d = &w.view(W, Some(W)).weeks[1].k4b;
        assert_eq!((d.marks, d.max_depth, d.oldest_age_s), (1, Some(1), Some(2 * HOUR)));
        let at12 = W + 11 * MARK;
        let d = &w.view(at12, Some(at12)).weeks[1].k4b;
        assert_eq!((d.marks, d.p90_depth), (12, Some(1)));
        assert_eq!(d.oldest_age_s, Some(2 * HOUR + 55 * MIN));
        // The thirteenth mark, at start + 1 h, is past its end: 12 of 13 marks hold it.
        let d = &w.view(W + HOUR, Some(W + HOUR)).weeks[1].k4b;
        assert_eq!((d.marks, d.p90_depth, d.max_depth), (13, Some(1), Some(1)));
        assert_eq!(d.oldest_age_s, Some(2 * HOUR + 55 * MIN));
    }

    #[test]
    fn k4b_several_sends_reach_across_weeks_unless_no_mark_can_see_the_message() {
        const HOUR: i64 = 3600;
        // QA's (a): first send in the week before, the second in the week.
        let mut w = covered();
        let h = w.send(Some(W - DAY), "sara", true);
        w.send_again(Some(W + HOUR), "sara", true, h);
        let d = &w.view(W + DAY, Some(W + DAY)).weeks[1].k4b;
        assert_eq!((d.status, d.reason, d.count), ("NOT RUN", Some("several_sends"), 1));
        // (b): both sends and the ack before the start: computed, and it waits at no mark.
        let mut w = covered();
        let h = w.send(Some(W - DAY), "sara", true);
        w.send_again(Some(W - DAY + 1), "sara", true, h);
        w.ack(h.unwrap(), Some(W - 1));
        let d = &w.view(W + MARK, Some(W + MARK)).weeks[1].k4b;
        assert_eq!((d.status, d.count, d.max_depth), ("RUN", 0, Some(0)));
        // (c): both sends before the start, the ack at start + 10 min.
        let mut w = covered();
        let h = w.send(Some(W - DAY), "sara", true);
        w.send_again(Some(W - DAY + 1), "sara", true, h);
        w.ack(h.unwrap(), Some(W + 10 * MIN));
        let d = &w.view(W + DAY, Some(W + DAY)).weeks[1].k4b;
        assert_eq!((d.reason, d.count), (Some("several_sends"), 1));
        // (d): send, ack, send, all before the start, no later end: the second send re-opened it.
        let mut w = covered();
        let h = w.send(Some(W - DAY), "sara", true);
        w.ack(h.unwrap(), Some(W - DAY + 1));
        w.send_again(Some(W - DAY + 2), "sara", true, h);
        assert_eq!(w.view(W + DAY, Some(W + DAY)).weeks[1].k4b.count, 1);
        // The same, with a second ack after the second send and before the start: the first
        // end was before the last send, so it stays in (d3.2, QA).
        w.ack(h.unwrap(), Some(W - DAY + 3));
        let d = &w.view(W + DAY, Some(W + DAY)).weeks[1].k4b;
        assert_eq!((d.status, d.reason, d.count), ("NOT RUN", Some("several_sends"), 1));
        // An end in the last send's own second is after it (ts is the request start).
        let mut w = covered();
        let h = w.send(Some(W - DAY), "sara", true);
        w.send_again(Some(W - DAY + 2), "sara", true, h);
        w.ack(h.unwrap(), Some(W - DAY + 2));
        assert_eq!(w.view(W + DAY, Some(W + DAY)).weeks[1].k4b.count, 0);
        // Never ended at all is seen by every mark.
        let mut w = covered();
        let h = w.send(Some(W - DAY), "sara", true);
        w.send_again(Some(W - DAY + 1), "sara", true, h);
        assert_eq!(w.view(W + DAY, Some(W + DAY)).weeks[1].k4b.count, 1);
        // An end at the start's very second is not before it.
        let mut w = covered();
        let h = w.send(Some(W - DAY), "sara", true);
        w.send_again(Some(W - DAY + 1), "sara", true, h);
        w.ack(h.unwrap(), Some(W));
        assert_eq!(w.view(W + DAY, Some(W + DAY)).weeks[1].k4b.count, 1);
        // A send at the start's very second is not before it, even with a skewed earlier end.
        let mut w = covered();
        let h = w.send(Some(W - DAY), "sara", true);
        w.send_again(Some(W), "sara", true, h);
        w.ack(h.unwrap(), Some(W - 1));
        assert_eq!(w.view(W + DAY, Some(W + DAY)).weeks[1].k4b.count, 1);
        // A second send after the week ends is not in this week's send set.
        let mut w = covered();
        let h = w.send(Some(W), "sara", true);
        w.send_again(Some(W + WEEK), "sara", true, h);
        let v = w.view(W + WEEK + DAY, Some(W + WEEK + DAY));
        assert_eq!((v.weeks[0].k4b.count, v.weeks[1].k4b.count), (0, 1));
    }

    #[test]
    fn k4b_counts_mail_ended_one_second_after_the_week_start_at_the_first_mark() {
        let mut w = covered();
        let a = w.send(Some(W - DAY), "sara", true).unwrap();
        w.ack(a, Some(W + 1));
        let d = &w.view(W + MARK, Some(W + MARK)).weeks[1].k4b;
        assert_eq!((d.marks, d.max_depth, d.oldest_age_s), (2, Some(1), Some(DAY)));
    }

    #[test]
    fn both_k4_measures_are_provisional_until_the_ledger_reaches_the_week_end() {
        let mut w = covered();
        w.share_send(Some(W), true);
        let end = W + WEEK;
        let wk = &w.view(W + DAY, Some(end - 1)).weeks[1];
        assert!(wk.k4a.provisional && wk.k4b.provisional);
        let wk = &w.view(W + DAY, Some(end)).weeks[1];
        assert!(!wk.k4a.provisional && !wk.k4b.provisional);
    }

    fn pairs(t: &Traffic) -> Vec<(&str, &str, u64, bool)> {
        t.pairs
            .iter()
            .map(|p| (p.from.as_str(), p.to.as_str(), p.sends, p.smoke))
            .collect()
    }

    #[test]
    fn traffic_counts_each_pair_in_the_week_of_its_send_most_sends_first() {
        let mut w = covered();
        w.pair_send(Some(W - 1), "quinn", "sara"); // the week before
        w.pair_send(Some(W), "quinn", "sara");
        w.pair_send(Some(W + 1), "sara", "quinn");
        w.pair_send(Some(W + 2), "sara", "quinn");
        w.pair_send(Some(W + 3), "rachel", "quinn");
        w.pair_send(Some(W + 4), "quinn", "rachel");
        w.pair_send(Some(W + 5), "smoke-a", "smoke-b");
        w.pair_send(Some(W + 6), "smoke-a", "quinn"); // one smoke end: not smoke
        w.pair_send(None, "quinn", "sara"); // undated: in no week
        let v = w.view(W + DAY, Some(W + DAY));
        assert_eq!(pairs(&v.weeks[0].traffic), [("quinn", "sara", 1, false)]);
        let t = &v.weeks[1].traffic;
        // Ties by sender, then destination.
        assert_eq!(
            pairs(t),
            [
                ("sara", "quinn", 2, false),
                ("quinn", "rachel", 1, false),
                ("quinn", "sara", 1, false),
                ("rachel", "quinn", 1, false),
                ("smoke-a", "quinn", 1, false),
                ("smoke-a", "smoke-b", 1, true),
            ]
        );
        assert!(t.covered && t.provisional);
        // Final once the fold reaches the week's end.
        let v = w.view(W + WEEK, Some(W + WEEK - 1));
        assert!(v.weeks[0].traffic.provisional);
        let v = w.view(W + WEEK, Some(W + WEEK));
        assert!(!v.weeks[0].traffic.provisional);
    }

    #[test]
    fn traffic_of_a_week_the_fold_starts_inside_says_it_is_not_covered() {
        let mut w = named();
        w.seen(7, Some(W + 1));
        w.pair_send(Some(W + 1), "quinn", "sara");
        let t = w.view(W + DAY, Some(W + DAY)).weeks.remove(1).traffic;
        // Still shown, because it claims only the counts it has.
        assert_eq!((t.covered, pairs(&t)), (false, vec![("quinn", "sara", 1, false)]));
        // Nothing folded yet: no week is final.
        let empty = named().view(W + WEEK, None);
        assert!(empty.weeks[0].traffic.provisional && !empty.weeks[0].traffic.covered);
    }

    #[test]
    fn traffic_is_kept_for_as_long_as_the_k4a_share_is() {
        let mut w = covered();
        w.pair_send(Some(W), "quinn", "sara");
        w.share_send(Some(W), false);
        // The week stays while the oldest week kept still starts at or before it.
        w.prune(W + WEEK - 1 + KEPT);
        assert_eq!(w.pairs.len(), 1);
        assert_eq!(w.shares.len(), 1);
        w.prune(W + WEEK + KEPT);
        assert!(w.pairs.is_empty() && w.shares.is_empty());
    }
}
