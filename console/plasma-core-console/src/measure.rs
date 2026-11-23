// SPDX-License-Identifier: AGPL-3.0-only

//! Measurement: what one ask cost and where it is waiting (A-135, cell 3).
//!
//! The input is the after-hook record of `docs/a135-hook-contract.md` §2 (v2): the ledger `send`
//! entry, with its labels, and the later entries of the same message. It is metadata only; nothing
//! here reads a body. [`measure`] is pure: it takes records, merge and apply events, and token
//! reports, and returns the numbers the One ask view draws. [`Fold`] builds the records and events
//! from verified ledger entries.
//!
//! Three rules, the same as the ask list's:
//!
//! 1. **Not measured is said as not measured**, never as 0. Every timing says how many messages it
//!    was measured on, out of how many. A sum that some messages lack is `None` plus a count.
//! 2. **No guess fills a gap.** A message with no cell is under "no cell"; it is not assigned one
//!    from who sent it.
//! 3. **Stuck is the bus's word first.** A message is listed as `dead`, `stuck` or `read_unacked`
//!    because the record says so. Only `ack_overdue` is worked out here, and it is named apart.

use std::collections::BTreeMap;

use serde::Serialize;
use plasma_core_console_verify::EntryView;

/// One appended state of a record: `released`, `dropped`, `acked`, `deferred`, `stuck`,
/// `read_unacked` or `dead`. `at` is absent when the record does not date the state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub what: String,
    pub at: Option<i64>,
}

/// The after-hook record of one message, as the view needs it. The fields past `ack_due` are in
/// the cell's scope and not in contract v1; each is `None` until a source exists.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Record {
    /// The message id, hex.
    pub msg: String,
    pub snd: String,
    /// The receiver: the channel without its `inbox:` prefix.
    pub rcp: String,
    pub kind: String,
    pub ask: Option<String>,
    pub cell: Option<String>,
    /// The send entry's outcome: `ok` (delivered) or `held`. A denied message has no record.
    pub outcome: String,
    /// The reason code a warn-only check would have acted on.
    pub flag: Option<String>,
    pub ts: i64,
    pub ack_due: Option<i64>,
    pub blen: Option<u64>,
    pub round: Option<u32>,
    pub commit: Option<String>,
    /// A merge or apply result this message reports: `merged` or `live`, and whether it is
    /// `res-ok`. `None` for any other message, and for a result with no `res-` label.
    pub result: Option<(&'static str, bool)>,
    /// A result that says ok or fail but was not sent by [`RESULT_SENDER`]: shown, not counted.
    pub claimed: bool,
    pub picked_up: Option<i64>,
    pub states: Vec<State>,
}

/// A merge or an apply that names the ask: `what` is `merged` or `live`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub ask: String,
    pub cell: Option<String>,
    pub what: String,
    pub at: i64,
}

/// One agent's running token total for an ask and a model. Reports are cumulative: the latest per
/// (agent, ask, model) is the total, and they are never added to each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenReport {
    pub agent: String,
    pub ask: String,
    pub model: String,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    /// When the report was sent: the numbers are as of then.
    pub last: i64,
}

/// A duration over a set of messages. `median` is the lower middle value, so it is always a
/// duration that was observed. Both are `None` when `measured` is 0.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct Timing {
    pub measured: u64,
    pub of: u64,
    pub median: Option<i64>,
    pub max: Option<i64>,
}

/// Merges or applies of one group. `after` is from the group's first send to the first event.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct Milestone {
    pub count: u64,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub after: Option<i64>,
}

/// The numbers of one cell, or of the whole ask.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct Row {
    /// `None` on the ask's total row, and on the row of messages that name no cell.
    pub cell: Option<String>,
    /// Delivered messages. Held ones are counted apart and are in no timing. A denied message
    /// has no record, so it is not here at all.
    pub messages: u64,
    pub held: u64,
    /// Messages a warn-only check flagged.
    pub flagged: u64,
    /// The body bytes of the messages that carry a size; `None` when none does.
    pub bytes: Option<u64>,
    pub bytes_measured: u64,
    pub first_sent: Option<i64>,
    pub last_sent: Option<i64>,
    pub to_pickup: Timing,
    pub to_ack: Timing,
    /// The highest review round a message names; `None` when none names one.
    pub rounds: Option<u32>,
    /// Distinct commit ids named, in first-seen order.
    pub commits: Vec<String>,
    pub merged: Milestone,
    pub live: Milestone,
}

/// The ask's tokens: the sum of the latest report of each (agent, ask, model).
#[derive(Serialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct Tokens {
    /// How many (agent, model) totals are in the sum.
    pub sources: u64,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    /// The newest `last` among them: the numbers are as of then.
    pub as_of: i64,
    /// The same sum by reporting agent, the largest first, so a wild total can be traced to the
    /// agent that reported it. At most [`TOKEN_AGENTS_MAX`] rows.
    pub by_agent: Vec<AgentTokens>,
    /// Agents past [`TOKEN_AGENTS_MAX`]: in the sum, not in the rows.
    pub agents_more: u64,
}

/// One agent's share of an ask's tokens: its own latest totals, over its models.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentTokens {
    pub agent: String,
    /// How many of its model totals are in the row.
    pub sources: u64,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub as_of: i64,
}

impl AgentTokens {
    fn all(&self) -> u64 {
        self.input
            .saturating_add(self.output)
            .saturating_add(self.cache_read)
            .saturating_add(self.cache_write)
    }
}

/// One message that is waiting on someone.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Stuck {
    pub msg: String,
    pub snd: String,
    pub rcp: String,
    pub kind: String,
    pub cell: Option<String>,
    /// `dead`, `stuck`, `read_unacked` and `held` are the record's own words. `ack_overdue` is
    /// worked out here: past `ack_due` with no ack, no defer and no `stuck` state yet.
    pub why: &'static str,
    pub since: Option<i64>,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Measure {
    pub ask: String,
    pub total: Row,
    /// One row per cell, in cell order, then the "no cell" row if any message names none.
    pub cells: Vec<Row>,
    /// `None` when no report names the ask: not measured, which is not zero tokens.
    pub tokens: Option<Tokens>,
    /// Oldest first; undated ones last.
    pub stuck: Vec<Stuck>,
    /// False while nothing says whether a merge or apply result succeeded: merged and live are
    /// then not measured, which is not "not merged".
    pub results_measured: bool,
    /// Merge or apply results of the ask that someone other than [`RESULT_SENDER`] sent: they
    /// are claims and date nothing.
    pub results_claimed: u64,
}

/// One cell's name, records and events.
type Group<'a> = (Option<String>, Vec<&'a Record>, Vec<&'a Event>);

/// Cells in number order when they are numbers, then by text; "no cell" last.
fn cell_key(cell: &Option<String>) -> (u8, u64, String) {
    match cell {
        Some(c) => match c.parse::<u64>() {
            Ok(n) => (0, n, String::new()),
            Err(_) => (1, 0, c.clone()),
        },
        None => (2, 0, String::new()),
    }
}

fn timing(mut spans: Vec<i64>, of: u64) -> Timing {
    spans.sort_unstable();
    Timing {
        measured: spans.len() as u64,
        of,
        median: spans.get(spans.len().saturating_sub(1) / 2).copied(),
        max: spans.last().copied(),
    }
}

/// The time of the first state named `what` that carries one.
fn state_at(r: &Record, what: &str) -> Option<i64> {
    r.states.iter().find(|s| s.what == what).and_then(|s| s.at)
}

fn has(r: &Record, what: &str) -> bool {
    r.states.iter().any(|s| s.what == what)
}

fn milestone(events: &[&Event], what: &str, first_sent: Option<i64>) -> Milestone {
    let mut at: Vec<i64> = events.iter().filter(|e| e.what == what).map(|e| e.at).collect();
    at.sort_unstable();
    let first = at.first().copied();
    Milestone {
        count: at.len() as u64,
        first,
        last: at.last().copied(),
        // An event dated before the first send is not a duration; it is left unmeasured.
        after: first.zip(first_sent).map(|(e, s)| e - s).filter(|d| *d >= 0),
    }
}

fn row(cell: Option<String>, records: &[&Record], events: &[&Event]) -> Row {
    let delivered: Vec<&&Record> = records.iter().filter(|r| r.outcome == "ok").collect();
    let of = delivered.len() as u64;
    // A span that would be negative (a state dated before the send) is not measured.
    let spans = |end: &dyn Fn(&Record) -> Option<i64>| -> Vec<i64> {
        delivered
            .iter()
            .filter_map(|r| end(r).and_then(|e| e.checked_sub(r.ts)))
            .filter(|d| *d >= 0)
            .collect()
    };
    let sizes: Vec<u64> = records.iter().filter_map(|r| r.blen).collect();
    let mut commits: Vec<String> = Vec::new();
    for c in records.iter().filter_map(|r| r.commit.as_ref()) {
        if !commits.contains(c) {
            commits.push(c.clone());
        }
    }
    let first_sent = records.iter().map(|r| r.ts).min();
    Row {
        cell,
        messages: of,
        held: records.iter().filter(|r| r.outcome == "held").count() as u64,
        flagged: records.iter().filter(|r| r.flag.is_some()).count() as u64,
        bytes: (!sizes.is_empty()).then(|| sizes.iter().sum()),
        bytes_measured: sizes.len() as u64,
        first_sent,
        last_sent: records.iter().map(|r| r.ts).max(),
        to_pickup: timing(spans(&|r| r.picked_up), of),
        to_ack: timing(spans(&|r| state_at(r, "acked")), of),
        rounds: records.iter().filter_map(|r| r.round).max(),
        commits,
        merged: milestone(events, "merged", first_sent),
        live: milestone(events, "live", first_sent),
    }
}

/// Why a message is waiting, if it is. An ack ends it whatever came before.
fn stuck_why(r: &Record, now: i64) -> Option<(&'static str, Option<i64>)> {
    if has(r, "acked") {
        return None;
    }
    for what in ["dead", "dropped", "stuck", "read_unacked"] {
        if has(r, what) {
            return Some((what, state_at(r, what)));
        }
    }
    if r.outcome == "held" && !has(r, "released") {
        return Some(("held", Some(r.ts)));
    }
    match r.ack_due {
        Some(due) if due < now && !has(r, "deferred") => Some(("ack_overdue", Some(due))),
        _ => None,
    }
}

/// The measure of one ask. Records, events and reports that name another ask, or none, are left
/// out: nothing is attributed to the ask by its sender or its time.
pub fn measure(ask: &str, records: &[Record], events: &[Event], reports: &[TokenReport], now: i64) -> Measure {
    let mine: Vec<&Record> = records.iter().filter(|r| r.ask.as_deref() == Some(ask)).collect();
    let evs: Vec<&Event> = events.iter().filter(|e| e.ask == ask).collect();

    let mut by_cell: BTreeMap<(u8, u64, String), Group<'_>> = BTreeMap::new();
    for r in &mine {
        by_cell
            .entry(cell_key(&r.cell))
            .or_insert_with(|| (r.cell.clone(), vec![], vec![]))
            .1
            .push(r);
    }
    for e in &evs {
        by_cell
            .entry(cell_key(&e.cell))
            .or_insert_with(|| (e.cell.clone(), vec![], vec![]))
            .2
            .push(e);
    }
    let cells = by_cell
        .into_values()
        .map(|(cell, rs, es)| row(cell, &rs, &es))
        .collect();

    let mut latest: BTreeMap<(&str, &str), &TokenReport> = BTreeMap::new();
    for t in reports.iter().filter(|t| t.ask == ask) {
        let slot = latest.entry((t.agent.as_str(), t.model.as_str())).or_insert(t);
        // The later report wins, and of two with one time the later given.
        if t.last >= slot.last {
            *slot = t;
        }
    }
    let tokens = (!latest.is_empty()).then(|| {
        let mut sum = Tokens {
            sources: latest.len() as u64,
            as_of: i64::MIN,
            ..Tokens::default()
        };
        let mut by_agent: BTreeMap<&str, AgentTokens> = BTreeMap::new();
        for t in latest.values() {
            sum.input = sum.input.saturating_add(t.input);
            sum.output = sum.output.saturating_add(t.output);
            sum.cache_read = sum.cache_read.saturating_add(t.cache_read);
            sum.cache_write = sum.cache_write.saturating_add(t.cache_write);
            sum.as_of = sum.as_of.max(t.last);
            let a = by_agent.entry(t.agent.as_str()).or_insert_with(|| AgentTokens {
                agent: t.agent.clone(),
                as_of: i64::MIN,
                ..AgentTokens::default()
            });
            a.sources += 1;
            a.input = a.input.saturating_add(t.input);
            a.output = a.output.saturating_add(t.output);
            a.cache_read = a.cache_read.saturating_add(t.cache_read);
            a.cache_write = a.cache_write.saturating_add(t.cache_write);
            a.as_of = a.as_of.max(t.last);
        }
        // The largest first: the row to look at when the total looks wrong. Then by name.
        let mut rows: Vec<AgentTokens> = by_agent.into_values().collect();
        rows.sort_by(|a, b| b.all().cmp(&a.all()).then_with(|| a.agent.cmp(&b.agent)));
        sum.agents_more = rows.len().saturating_sub(TOKEN_AGENTS_MAX) as u64;
        rows.truncate(TOKEN_AGENTS_MAX);
        sum.by_agent = rows;
        sum
    });

    let mut stuck: Vec<Stuck> = mine
        .iter()
        .filter_map(|r| {
            stuck_why(r, now).map(|(why, since)| Stuck {
                msg: r.msg.clone(),
                snd: r.snd.clone(),
                rcp: r.rcp.clone(),
                kind: r.kind.clone(),
                cell: r.cell.clone(),
                why,
                since,
            })
        })
        .collect();
    stuck.sort_by(|a, b| (a.since.is_none(), a.since, &a.msg).cmp(&(b.since.is_none(), b.since, &b.msg)));

    Measure {
        ask: ask.to_owned(),
        total: row(None, &mine, &evs),
        cells,
        tokens,
        stuck,
        results_measured: true,
        results_claimed: 0,
    }
}

/// The most records kept. Past it a send is counted in [`Fold::over`] and not measured.
pub const MAX_RECORDS: usize = 100_000;

/// Seconds a work message has to be acked or deferred (contract §2: `ack_due` is `ts + 1800`).
pub const ACK_WINDOW: i64 = 1800;

const DAY: i64 = 86_400;
/// The leakage figure keeps this many days; older ones are dropped and counted.
pub const MAX_LEAK_DAYS: usize = 400;
/// Past this many senders in one day the rest are counted under one name.
pub const MAX_LEAK_AGENTS: usize = 256;
const OTHER_AGENTS: &str = "(others)";

/// Leakage counts for one agent on one day, or a sum of them. Counts only: no id, no content.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LeakCount {
    /// Accepted sends (ok or held), the bus's own notices left out.
    pub sends: u64,
    /// Sends with no `k-` label: nothing can be said about them (every send before the hook).
    pub unjudged: u64,
    /// Work messages: kind request or handoff.
    pub work: u64,
    /// Work messages the bus flagged `untyped_work_*`, or that name no ask.
    pub untyped: u64,
    pub no_ask: u64,
    pub no_deadline: u64,
    pub no_reply_to: u64,
    pub bad_deadline: u64,
    /// Work messages whose flags did not all fit in the labels (`flag-more`): their reasons
    /// undercount.
    pub more: u64,
    /// Break-glass steering events aimed at this agent (the entry's receiver).
    pub break_glass: u64,
    /// Memory and council calls this agent's client reported as made off the bus.
    pub direct_memory: u64,
    pub direct_council: u64,
    /// Off-bus reports with no readable count or no known `how`.
    pub direct_unreadable: u64,
}

impl LeakCount {
    fn add(&mut self, o: &LeakCount) {
        self.sends += o.sends;
        self.unjudged += o.unjudged;
        self.work += o.work;
        self.untyped += o.untyped;
        self.no_ask += o.no_ask;
        self.no_deadline += o.no_deadline;
        self.no_reply_to += o.no_reply_to;
        self.bad_deadline += o.bad_deadline;
        self.more += o.more;
        self.break_glass += o.break_glass;
        self.direct_memory += o.direct_memory;
        self.direct_council += o.direct_council;
        self.direct_unreadable += o.direct_unreadable;
    }
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct LeakAgent {
    pub agent: String,
    #[serde(flatten)]
    pub count: LeakCount,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct LeakDay {
    /// The UTC midnight that starts the day, unix seconds.
    pub day: i64,
    #[serde(flatten)]
    pub count: LeakCount,
    pub agents: Vec<LeakAgent>,
}

/// How much work went round the typed path, per day and per agent (A-135 cell 3, the lead's
/// addition). `None` is "not measured", never zero.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Leakage {
    pub total: LeakCount,
    /// Newest day first; a day with no send is absent.
    pub days: Vec<LeakDay>,
    /// Untyped work in the 7 UTC days ending today, and in the 7 before: the trend.
    pub last7: u64,
    pub prior7: u64,
    /// Break-glass steering events posted to the bus. `None` until any send carries a kind label.
    pub break_glass: Option<u64>,
    /// Memory and council calls the agents' clients reported as made off the bus; same `None`.
    pub direct_calls: Option<u64>,
    pub days_dropped: u64,
    /// Every refusal in the ledger, by the reason the entry records. Under enforce an untyped
    /// message is refused and is never a send, so this is then the number to watch.
    pub refusals: Vec<Refusals>,
    pub refusals_total: u64,
    /// Refusals not counted by reason: past [`MAX_REFUSAL_KEYS`], or with no time.
    pub refusals_left_out: u64,
    /// What warn mode let through: the bus's `would_deny` and `would_hold` summaries, by the
    /// outcome they record. Those messages WERE delivered, so they are never refusals.
    pub would_refuse: Vec<Refusals>,
    pub would_refuse_total: u64,
    /// The same, not counted by outcome: past [`MAX_REFUSAL_KEYS`], or with no time.
    pub would_refuse_left_out: u64,
}

/// A ledger refusal entry that only says what enforce would have done: in warn mode the bus
/// writes `deny_summary` entries with outcome `would_deny` or `would_hold` for mail it delivered
/// (contract v5 §1.4). Every count of refusals or denials leaves these out and shows them apart.
/// Keyed on the entry kind too: a plain `deny` is always a refusal, whatever word it carries, so
/// a future writer putting a warn word on one fails closed (counted as refused), not open.
pub fn warn_only(e: &EntryView) -> bool {
    e.ev.as_deref() == Some("deny_summary") && matches!(e.outcome.as_deref(), Some("would_deny" | "would_hold"))
}

/// One refusal reason: all kept days, the 7 UTC days ending today, and the 7 before.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Refusals {
    pub reason: String,
    pub total: u64,
    pub last7: u64,
    pub prior7: u64,
}

/// At most this many (day, reason) pairs are kept.
pub const MAX_REFUSAL_KEYS: usize = 16_384;

/// (day, reason) to a count, bounded at [`MAX_REFUSAL_KEYS`] pairs.
#[derive(Default)]
struct ByReason {
    keys: BTreeMap<(i64, String), u64>,
    left_out: u64,
}

impl ByReason {
    /// A latched entry stands for `count` refusals; one with no count stands for the one it
    /// records.
    fn add(&mut self, e: &EntryView) {
        let n = e.count.unwrap_or(1);
        let Some(ts) = e.ts else {
            self.left_out += n;
            return;
        };
        let key = (ts.div_euclid(DAY) * DAY, e.outcome.clone().unwrap_or_default());
        if !self.keys.contains_key(&key) && self.keys.len() >= MAX_REFUSAL_KEYS {
            self.left_out += n;
            return;
        }
        *self.keys.entry(key).or_default() += n;
    }

    /// One row per reason: all kept days, the 7 UTC days ending `today`, and the 7 before.
    fn rows(&self, today: i64) -> Vec<Refusals> {
        let mut by_reason: BTreeMap<&str, Refusals> = BTreeMap::new();
        for ((day, reason), &n) in &self.keys {
            let r = by_reason.entry(reason).or_insert_with(|| Refusals {
                reason: if reason.is_empty() {
                    "(no reason recorded)".into()
                } else {
                    reason.clone()
                },
                total: 0,
                last7: 0,
                prior7: 0,
            });
            r.total += n;
            match days_ago(today, *day) {
                0..=6 => r.last7 += n,
                7..=13 => r.prior7 += n,
                _ => {}
            }
        }
        by_reason.into_values().collect()
    }
}

/// Whole days from `day` to `today`; the bus clock is trusted, the arithmetic is not.
fn days_ago(today: i64, day: i64) -> i64 {
    today.saturating_sub(day) / DAY
}

/// At the record cap, this many of the oldest records are looked at for one that has ended.
const EVICT_SCAN: usize = 1024;

/// The one identity whose merge and apply results date merged and live while the role check only
/// warns: the merge and apply role. Anyone else's result is a claim (lead ruling, A-135).
pub const RESULT_SENDER: &str = "sara";

/// The most one number of a token report may say. A larger one is unreadable, not counted: one
/// wild label must not swamp an ask's total.
pub const USAGE_FIELD_MAX: u64 = 1_000_000_000_000;

/// How many (ask, sender, model) token totals are kept. Past it a new one is counted, not kept.
pub const USAGE_MAX: usize = 4096;

/// How many of those one sender may hold. A sender is its own authenticated name, so one agent
/// making up asks or model names fills only its own share and leaves the others' totals room.
/// Past it the sender's oldest total is dropped for the new one.
pub const USAGE_PER_SENDER_MAX: usize = 64;

/// How many per-agent token rows one ask's answer carries.
pub const TOKEN_AGENTS_MAX: usize = 32;

/// The most off-bus calls one report can add. More than this between two reports is not
/// believed, and the report is counted as unreadable.
pub const DIRECT_N_MAX: u64 = 100_000;

fn has_label(e: &EntryView, name: &str) -> bool {
    e.labels.iter().any(|l| l == name)
}

fn label<'a>(e: &'a EntryView, prefix: &str) -> Option<&'a str> {
    e.labels.iter().find_map(|l| l.strip_prefix(prefix))
}

/// Builds records and events from verified ledger entries, in ledger order.
///
/// Only a send that carries an `ask-` label becomes a record: a message that names no ask is
/// never given one. The later entries of a message (`deliver`, `ack`, `nack` deferred, `dead`,
/// a released send, the bus's `about-` notices) are joined to its record by message id; one for
/// a message with no record is ignored. An entry that did not verify is never read.
///
/// Label names are those of the frozen hook contract (v5, §2 and §2.1): `k-`, `ask-`, `cell-`,
/// `type-`, `res-ok` / `res-fail`, `c-`, `round-`, `flag-`, `how-`, `n-`. A merge or apply result
/// dates merged or live only when it says `res-ok`; until one result of the ask says ok or fail
/// they show as not measured. A token report (v5.2, §2.1) is a `type-usage` send with `m-`, `in-`,
/// `out-`, `cr-` and `cw-`: a running total per (sender, ask, model), so the latest is kept and
/// two are never added. It is a measurement, not a message of the ask.
///
/// Until the role check is enforced, a result counts only from [`RESULT_SENDER`] (lead ruling).
#[derive(Default)]
pub struct Fold {
    records: BTreeMap<String, Record>,
    /// Asked sends left out: past [`MAX_RECORDS`], or with no time or no message id.
    pub over: u64,
    pub unreadable: u64,
    /// Ended records (acked or dead) dropped to make room at the cap: their asks undercount.
    pub evicted: u64,
    /// Message ids in the order they were taken, oldest first: the eviction order.
    order: std::collections::VecDeque<String>,
    /// Ask to the message ids of its records, so one ask is read without a pass over all.
    by_ask: BTreeMap<String, std::collections::BTreeSet<String>>,
    /// Day (UTC midnight) and sender to leakage counts, over every accepted send.
    leak: BTreeMap<i64, BTreeMap<String, LeakCount>>,
    leak_days_dropped: u64,
    /// Refusals, and apart from them what warn mode only would have refused.
    refusals: ByReason,
    would_refuse: ByReason,
    /// (ask, sender, model) to the sender's latest token report.
    usage: BTreeMap<(String, String, String), TokenReport>,
    /// Sender to how many totals it holds in `usage`, for [`USAGE_PER_SENDER_MAX`].
    usage_held: BTreeMap<String, usize>,
    /// Token reports left out: no ask, no model, a number missing or past the bound, or past
    /// [`USAGE_MAX`]; and totals dropped at the sender's own [`USAGE_PER_SENDER_MAX`].
    pub usage_left_out: u64,
}

impl Fold {
    /// One token report. The agent is the entry's actor, the sender the bus authenticated: an
    /// agent can report only its own total.
    fn usage(&mut self, e: &EntryView) {
        let num = |prefix: &str| {
            label(e, prefix)
                .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|n| n.parse::<u64>().ok())
                .filter(|n| *n <= USAGE_FIELD_MAX)
        };
        let ask = label(e, "ask-").map(|a| crate::asks::ask_id(a).unwrap_or_else(|| a.to_owned()));
        let model = label(e, "m-").filter(|m| !m.is_empty());
        let agent = e.actor.as_deref().filter(|a| !a.is_empty());
        let (Some(ask), Some(model), Some(agent), Some(last)) = (ask, model, agent, e.ts) else {
            self.usage_left_out += 1;
            return;
        };
        let (Some(input), Some(output), Some(cache_read), Some(cache_write)) =
            (num("in-"), num("out-"), num("cr-"), num("cw-"))
        else {
            self.usage_left_out += 1;
            return;
        };
        let key = (ask.clone(), agent.to_owned(), model.to_owned());
        if !self.usage.contains_key(&key) {
            let held = self.usage_held.get(agent).copied().unwrap_or(0);
            if held >= USAGE_PER_SENDER_MAX {
                // At its share the sender's own oldest total gives way, so an agent that has
                // worked on many asks is still measured on the new one. The bound holds, only
                // its own totals move, and the one dropped is counted as left out.
                let oldest = self
                    .usage
                    .iter()
                    .filter(|(k, _)| k.1 == agent)
                    .min_by_key(|(_, r)| r.last)
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    self.usage.remove(&oldest);
                }
                self.usage_left_out += 1;
            } else if self.usage.len() >= USAGE_MAX {
                self.usage_left_out += 1;
                return;
            } else {
                *self.usage_held.entry(agent.to_owned()).or_default() += 1;
            }
        }
        let report = TokenReport {
            agent: agent.to_owned(),
            ask,
            model: model.to_owned(),
            input,
            output,
            cache_read,
            cache_write,
            last,
        };
        // Entries come in ledger order, so the one read last is the latest: it replaces.
        self.usage.insert(key, report);
    }

    fn state(&mut self, msg: Option<&str>, what: &str, at: Option<i64>) {
        if let Some(r) = msg.and_then(|m| self.records.get_mut(m)) {
            // A repeated entry (a redelivery, a second notice) is one state, dated by the first.
            if !r.states.iter().any(|s| s.what == what) {
                r.states.push(State {
                    what: what.to_owned(),
                    at,
                });
            }
        }
    }

    pub fn entry(&mut self, e: &EntryView) {
        if !e.verified {
            return;
        }
        // The hidden owner channel (typed asks): a deliver, ack, nack or expiry with peer
        // `owner:<id>` is an item reaching its asker, not the recipient picking up or acking the
        // message. It dates nothing here.
        if e.ev.as_deref() != Some("send") && e.peer.as_deref().is_some_and(|p| p.starts_with("owner:")) {
            return;
        }
        let msg = e.msg.as_deref();
        match e.ev.as_deref() {
            Some("send") => self.send(e),
            Some("deliver") => {
                if let Some(r) = msg.and_then(|m| self.records.get_mut(m)) {
                    r.picked_up = r.picked_up.or(e.ts);
                }
            }
            Some("ack") => self.state(msg, "acked", e.ts),
            Some("dead") => self.state(msg, "dead", e.ts),
            Some("deny" | "deny_summary") => self.refusal(e),
            Some("nack") if e.outcome.as_deref() == Some("deferred") => self.state(msg, "deferred", e.ts),
            _ => {}
        }
    }

    fn send(&mut self, e: &EntryView) {
        // The bus's own notice about another message is a state of that message, not a message
        // of the ask and not a send of an agent's. It is known by its kind as well as its
        // `about-` label, so a label alone can neither forge a state nor hide a send.
        // The bus's notice has no message id of its own (contract §2), and an agent's send always
        // has one: that keeps an agent that sends kind `notice` from writing a state.
        if label(e, "k-") == Some("notice") && label(e, "about-").is_some() && e.msg.is_none() {
            for what in ["stuck", "read_unacked"] {
                if label(e, "about-") == Some(what) {
                    self.state(e.r#ref.as_deref(), what, e.ts);
                }
            }
            return;
        }
        let outcome = e.outcome.as_deref().unwrap_or("ok");
        if outcome == "released" {
            return self.state(e.msg.as_deref(), "released", e.ts);
        }
        // A held message the bus removed at thaw because it could not read it back: never
        // delivered (contract v5.2 §2). It is a state of the held message.
        if outcome == "dropped" {
            return self.state(e.msg.as_deref(), "dropped", e.ts);
        }
        // Only `ok` and `held` are accepted sends. Any other outcome word is not one the
        // contract gives a send, so nothing is read from it and it has no record.
        if outcome != "ok" && outcome != "held" {
            return;
        }
        self.leak(e);
        if label(e, "type-") == Some("usage") {
            return self.usage(e);
        }
        let Some(ask) = label(e, "ask-") else { return };
        // One spelling per ask: a label may only hold lower case, the ask list writes `A-135`.
        let ask = crate::asks::ask_id(ask).unwrap_or_else(|| ask.to_owned());
        let ask = ask.as_str();
        let (Some(msg), Some(ts)) = (e.msg.as_deref(), e.ts) else {
            self.unreadable += 1;
            return;
        };
        if self.records.contains_key(msg) {
            return; // a retry writes nothing (contract §2)
        }
        if self.records.len() >= MAX_RECORDS && !self.evict() {
            self.over += 1;
            return;
        }
        let kind = label(e, "k-").unwrap_or_default();
        let work = kind == "request" || kind == "handoff";
        // A cell is a small number. Anything else is not a cell, and the message has none.
        let cell = label(e, "cell-")
            .filter(|c| !c.is_empty() && c.len() <= 3 && c.bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_owned);
        // Only `res-ok` counts as merged or live (contract §2); a result with neither label,
        // or with both, says nothing.
        let what = match label(e, "type-") {
            Some("merge_result") => Some("merged"),
            Some("apply_result") => Some("live"),
            _ => None,
        };
        let ok = match (has_label(e, "res-ok"), has_label(e, "res-fail")) {
            (true, false) => Some(true),
            (false, true) => Some(false),
            _ => None,
        };
        // While the role check only warns, anyone can send a result. One the role check would
        // have refused dates nothing, and neither does one whose flags did not all fit: a role
        // flag may be among those left out.
        let unproven = e.labels.iter().any(|l| {
            matches!(
                l.as_str(),
                "flag-not_role_for_ask" | "flag-no_role_record" | "flag-more"
            )
        });
        let said = what.zip(ok).filter(|_| !unproven);
        // The entry's actor is the sender the bus authenticated, not a name the message claims.
        let by_role = e.actor.as_deref() == Some(RESULT_SENDER);
        let result = said.filter(|_| by_role);
        let claimed = said.is_some() && !by_role;
        let record = Record {
            msg: msg.to_owned(),
            snd: e.actor.clone().unwrap_or_default(),
            rcp: e
                .peer
                .as_deref()
                .map(|p| p.strip_prefix("inbox:").unwrap_or(p).to_owned())
                .unwrap_or_default(),
            kind: kind.to_owned(),
            ask: Some(ask.to_owned()),
            cell,
            outcome: outcome.to_owned(),
            flag: label(e, "flag-").map(str::to_owned),
            ts,
            ack_due: work.then_some(ts.saturating_add(ACK_WINDOW)),
            blen: e.blen,
            round: label(e, "round-").and_then(|n| n.parse().ok()),
            commit: label(e, "c-").map(str::to_owned),
            result,
            claimed,
            picked_up: None,
            states: Vec::new(),
        };
        self.order.push_back(msg.to_owned());
        self.by_ask.entry(ask.to_owned()).or_default().insert(msg.to_owned());
        self.records.insert(msg.to_owned(), record);
    }

    /// Counts one accepted send into the leakage figure. A retry writes no second entry
    /// (contract §2), so nothing is counted twice.
    fn leak(&mut self, e: &EntryView) {
        let (Some(ts), Some(actor)) = (e.ts, e.actor.as_deref()) else {
            return;
        };
        let day = ts.div_euclid(DAY) * DAY;
        if !self.leak.contains_key(&day) && self.leak.len() >= MAX_LEAK_DAYS {
            // Keep the newest days. A send older than every kept day is the one dropped.
            match self.leak.keys().next().copied() {
                Some(oldest) if oldest < day => {
                    self.leak.remove(&oldest);
                    self.leak_days_dropped += 1;
                }
                _ => return,
            }
        }
        let agents = self.leak.entry(day).or_default();
        let named = |agents: &BTreeMap<String, LeakCount>, who: &str| {
            if agents.contains_key(who) || agents.len() < MAX_LEAK_AGENTS {
                who.to_owned()
            } else {
                OTHER_AGENTS.to_owned()
            }
        };
        let kind_label = label(e, "k-");
        // The measurement events are fyi (contract §2.1): a work message cannot pass as one.
        let event = (kind_label == Some("fyi")).then(|| label(e, "type-")).flatten();
        // A break-glass event is counted on the agent it steered: the entry's receiver.
        if event == Some("break_glass")
            && let Some(who) = e.peer.as_deref().map(|p| p.strip_prefix("inbox:").unwrap_or(p))
        {
            let name = named(agents, who);
            agents.entry(name).or_default().break_glass += 1;
        }
        let name = named(agents, actor);
        let c = agents.entry(name).or_default();
        c.sends += 1;
        if event == Some("bypass") {
            // A count past the bound is not a count: one report must not fill the day.
            let n = label(e, "n-")
                .and_then(|n| n.parse::<u64>().ok())
                .filter(|n| *n <= DIRECT_N_MAX);
            match (label(e, "how-"), n) {
                (Some("memory"), Some(n)) => c.direct_memory = c.direct_memory.saturating_add(n),
                (Some("council"), Some(n)) => c.direct_council = c.direct_council.saturating_add(n),
                _ => c.direct_unreadable += 1,
            }
        }
        let Some(kind) = kind_label else {
            c.unjudged += 1;
            return;
        };
        if kind != "request" && kind != "handoff" {
            return;
        }
        c.work += 1;
        let flagged = |code: &str| e.labels.iter().any(|l| l.strip_prefix("flag-") == Some(code));
        let no_ask = flagged("untyped_work_no_ask") || label(e, "ask-").is_none();
        let reasons = [
            (no_ask, &mut c.no_ask),
            (flagged("untyped_work_no_deadline"), &mut c.no_deadline),
            (flagged("untyped_work_no_reply_to"), &mut c.no_reply_to),
            (flagged("untyped_work_bad_deadline"), &mut c.bad_deadline),
        ];
        let mut any = false;
        for (hit, n) in reasons {
            if hit {
                *n += 1;
                any = true;
            }
        }
        c.more += u64::from(has_label(e, "flag-more"));
        // A message with several reasons is one untyped message.
        c.untyped += u64::from(any);
    }

    /// Counts a refusal by its recorded reason, or a warn-only summary apart from them.
    fn refusal(&mut self, e: &EntryView) {
        if warn_only(e) {
            self.would_refuse.add(e);
        } else {
            self.refusals.add(e);
        }
    }

    /// The leakage figure as of `now`.
    pub fn leakage(&self, now: i64) -> Leakage {
        let today = now.div_euclid(DAY) * DAY;
        let (mut total, mut last7, mut prior7) = (LeakCount::default(), 0, 0);
        let mut days = Vec::with_capacity(self.leak.len());
        for (&day, agents) in self.leak.iter().rev() {
            let mut count = LeakCount::default();
            agents.values().for_each(|c| count.add(c));
            total.add(&count);
            match days_ago(today, day) {
                0..=6 => last7 += count.untyped,
                7..=13 => prior7 += count.untyped,
                _ => {}
            }
            days.push(LeakDay {
                day,
                count,
                agents: agents
                    .iter()
                    .map(|(agent, &count)| LeakAgent {
                        agent: agent.clone(),
                        count,
                    })
                    .collect(),
            });
        }
        let refusals = self.refusals.rows(today);
        let would_refuse = self.would_refuse.rows(today);
        let judged = total.sends > total.unjudged;
        Leakage {
            refusals_total: refusals.iter().map(|r| r.total).sum(),
            refusals,
            refusals_left_out: self.refusals.left_out,
            would_refuse_total: would_refuse.iter().map(|r| r.total).sum(),
            would_refuse,
            would_refuse_left_out: self.would_refuse.left_out,
            total,
            days,
            last7,
            prior7,
            // Zero is a count only once the hook labels sends: before that, no event could be
            // told from any other send.
            break_glass: judged.then_some(total.break_glass),
            direct_calls: judged.then_some(total.direct_memory.saturating_add(total.direct_council)),
            days_dropped: self.leak_days_dropped,
        }
    }

    /// Drops the oldest record that has ended (acked, dead or dropped), looking at the oldest
    /// [`EVICT_SCAN`] only. A record still in flight is never dropped: it may yet be stuck.
    fn evict(&mut self) -> bool {
        let ended = |r: &Record| has(r, "acked") || has(r, "dead") || has(r, "dropped");
        let Some(at) = self
            .order
            .iter()
            .take(EVICT_SCAN)
            .position(|m| self.records.get(m).is_some_and(ended))
        else {
            return false;
        };
        let Some(msg) = self.order.remove(at) else { return false };
        if let Some(r) = self.records.remove(&msg)
            && let Some(ask) = r.ask
            && let Some(ids) = self.by_ask.get_mut(&ask)
        {
            ids.remove(&msg);
            if ids.is_empty() {
                self.by_ask.remove(&ask);
            }
        }
        self.evicted += 1;
        true
    }

    /// The asks that have a record, with how many each has.
    pub fn asks(&self) -> BTreeMap<String, u64> {
        self.by_ask
            .iter()
            .map(|(ask, ids)| (ask.clone(), ids.len() as u64))
            .collect()
    }

    /// Whether any kept record names this ask.
    pub fn names(&self, ask: &str) -> bool {
        self.by_ask.contains_key(ask)
    }

    pub fn measure(&self, ask: &str, reports: &[TokenReport], now: i64) -> Measure {
        let records: Vec<Record> = self
            .by_ask
            .get(ask)
            .into_iter()
            .flatten()
            .filter_map(|m| self.records.get(m))
            .cloned()
            .collect();
        // A result dates a milestone only when it says ok. Until one result of the ask says ok
        // or fail, merged and live are not measured, which is not "not merged".
        let events: Vec<Event> = records
            .iter()
            .filter_map(|r| match r.result {
                Some((what, true)) => Some(Event {
                    ask: ask.to_owned(),
                    cell: r.cell.clone(),
                    what: what.to_owned(),
                    at: r.ts,
                }),
                _ => None,
            })
            .collect();
        let mut all: Vec<TokenReport> = self.usage.values().filter(|t| t.ask == ask).cloned().collect();
        all.extend_from_slice(reports);
        let reports = all.as_slice();
        Measure {
            results_measured: records.iter().any(|r| r.result.is_some()),
            results_claimed: records.iter().filter(|r| r.claimed).count() as u64,
            ..measure(ask, &records, &events, reports, now)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASK: &str = "A-135";

    fn rec(msg: &str, cell: Option<&str>, ts: i64) -> Record {
        Record {
            msg: msg.into(),
            snd: "quinn".into(),
            rcp: "kyra".into(),
            kind: "request".into(),
            ask: Some(ASK.into()),
            cell: cell.map(Into::into),
            outcome: "ok".into(),
            ts,
            ..Record::default()
        }
    }

    fn st(what: &str, at: i64) -> State {
        State {
            what: what.into(),
            at: Some(at),
        }
    }

    fn ev(cell: Option<&str>, what: &str, at: i64) -> Event {
        Event {
            ask: ASK.into(),
            cell: cell.map(Into::into),
            what: what.into(),
            at,
        }
    }

    fn tok(agent: &str, model: &str, input: u64, last: i64) -> TokenReport {
        TokenReport {
            agent: agent.into(),
            ask: ASK.into(),
            model: model.into(),
            input,
            output: 2,
            cache_read: 3,
            cache_write: 4,
            last,
        }
    }

    #[test]
    fn an_ask_nobody_wrote_to_is_not_measured_rather_than_zero() {
        let m = measure(ASK, &[], &[], &[], 1000);
        assert_eq!(m.total.messages, 0);
        assert_eq!(m.total.bytes, None);
        assert_eq!(m.total.rounds, None);
        assert_eq!(
            m.total.to_ack,
            Timing {
                measured: 0,
                of: 0,
                median: None,
                max: None
            }
        );
        assert_eq!(m.total.merged, Milestone::default());
        assert_eq!(m.tokens, None);
        assert!(m.cells.is_empty() && m.stuck.is_empty());
    }

    #[test]
    fn only_records_that_name_the_ask_are_counted() {
        let mut other = rec("b", None, 10);
        other.ask = Some("A-134".into());
        let mut none = rec("c", None, 10);
        none.ask = None;
        let m = measure(ASK, &[rec("a", None, 10), other, none], &[], &[], 20);
        assert_eq!(m.total.messages, 1);
    }

    #[test]
    fn timings_say_how_many_messages_they_were_measured_on() {
        let mut a = rec("a", Some("1"), 100);
        a.picked_up = Some(110);
        a.states = vec![st("acked", 160)];
        let mut b = rec("b", Some("1"), 200);
        b.picked_up = Some(230);
        let mut c = rec("c", Some("1"), 300);
        c.picked_up = Some(350);
        c.states = vec![st("acked", 320)];
        // An undated ack is an ack with no time: it ends the wait and measures nothing.
        let mut d = rec("d", Some("1"), 400);
        d.states = vec![State {
            what: "acked".into(),
            at: None,
        }];
        let m = measure(ASK, &[a, b, c, d], &[], &[], 10_000);
        assert_eq!(
            m.total.to_pickup,
            Timing {
                measured: 3,
                of: 4,
                median: Some(30),
                max: Some(50)
            }
        );
        assert_eq!(
            m.total.to_ack,
            Timing {
                measured: 2,
                of: 4,
                median: Some(20),
                max: Some(60)
            }
        );
        assert!(m.stuck.is_empty());
    }

    #[test]
    fn a_state_dated_before_the_send_is_not_a_duration() {
        let mut a = rec("a", None, 100);
        a.picked_up = Some(90);
        let m = measure(ASK, &[a], &[], &[], 100);
        assert_eq!(
            m.total.to_pickup,
            Timing {
                measured: 0,
                of: 1,
                median: None,
                max: None
            }
        );
    }

    #[test]
    fn cells_are_in_number_order_and_no_cell_is_its_own_last_row() {
        let records = [
            rec("a", Some("10"), 5),
            rec("b", Some("2"), 6),
            rec("c", None, 7),
            rec("d", Some("2"), 8),
        ];
        let m = measure(ASK, &records, &[], &[], 9);
        let cells: Vec<(Option<&str>, u64)> = m.cells.iter().map(|r| (r.cell.as_deref(), r.messages)).collect();
        assert_eq!(cells, vec![(Some("2"), 2), (Some("10"), 1), (None, 1)]);
        assert_eq!(m.total.messages, 4);
    }

    #[test]
    fn held_is_counted_apart_and_sizes_only_where_carried() {
        let mut a = rec("a", None, 10);
        a.blen = Some(700);
        let mut held = rec("b", None, 20);
        held.outcome = "held".into();
        held.blen = Some(50);
        let mut warned = rec("d", None, 30);
        warned.flag = Some("untyped_work_no_ask".into());
        let m = measure(ASK, &[a, held, warned], &[], &[], 40);
        let t = &m.total;
        assert_eq!((t.messages, t.held, t.flagged), (2, 1, 1));
        assert_eq!((t.bytes, t.bytes_measured), (Some(750), 2));
        assert_eq!(t.first_sent, Some(10));
        assert_eq!(
            m.stuck.iter().map(|s| (s.msg.as_str(), s.why)).collect::<Vec<_>>(),
            vec![("b", "held")]
        );
    }

    #[test]
    fn rounds_commits_and_milestones_per_cell() {
        let mut a = rec("a", Some("3"), 100);
        a.round = Some(1);
        a.commit = Some("aa11".into());
        let mut b = rec("b", Some("3"), 200);
        b.round = Some(2);
        b.commit = Some("bb22".into());
        let mut c = rec("c", Some("3"), 300);
        c.commit = Some("aa11".into());
        let events = [
            ev(Some("3"), "merged", 900),
            ev(Some("3"), "merged", 400),
            ev(Some("3"), "live", 1000),
            ev(Some("1"), "merged", 50),
        ];
        let m = measure(ASK, &[a, b, c], &events, &[], 2000);
        let three = m.cells.iter().find(|r| r.cell.as_deref() == Some("3")).unwrap();
        assert_eq!(three.rounds, Some(2));
        assert_eq!(three.commits, vec!["aa11", "bb22"]);
        assert_eq!(
            three.merged,
            Milestone {
                count: 2,
                first: Some(400),
                last: Some(900),
                after: Some(300)
            }
        );
        assert_eq!(
            three.live,
            Milestone {
                count: 1,
                first: Some(1000),
                last: Some(1000),
                after: Some(900)
            }
        );
        // A cell with a merge and no message still has a row; its duration has no start.
        let one = m.cells.iter().find(|r| r.cell.as_deref() == Some("1")).unwrap();
        assert_eq!((one.messages, one.merged.count, one.merged.after), (0, 1, None));
        // On the total, the merge at 50 is before the first send at 100: no duration.
        assert_eq!((m.total.merged.count, m.total.merged.after), (3, None));
    }

    #[test]
    fn tokens_take_the_latest_report_of_each_agent_and_model_and_never_add_two() {
        let mut other = tok("quinn", "m1", 999, 50);
        other.ask = "A-134".into();
        let reports = [
            tok("quinn", "m1", 100, 10),
            tok("quinn", "m1", 250, 20),
            tok("quinn", "m2", 7, 5),
            tok("kyra", "m1", 40, 30),
            other,
        ];
        let t = measure(ASK, &[], &[], &reports, 100).tokens.unwrap();
        assert_eq!((t.sources, t.input, t.output, t.as_of), (3, 297, 6, 30));
        // By agent, the largest first: quinn holds two model totals, kyra one.
        let rows: Vec<_> = t
            .by_agent
            .iter()
            .map(|a| (a.agent.as_str(), a.sources, a.input, a.as_of))
            .collect();
        assert_eq!(rows, [("quinn", 2, 257, 20), ("kyra", 1, 40, 30)]);
        assert_eq!(t.agents_more, 0);
        // The order the reports arrive in does not matter.
        let mut back = reports.to_vec();
        back.reverse();
        assert_eq!(measure(ASK, &[], &[], &back, 100).tokens.unwrap().input, 297);
    }

    #[test]
    fn the_stuck_list_uses_the_records_word_and_an_ack_ends_it() {
        let mut dead = rec("dead", Some("1"), 10);
        dead.states = vec![st("stuck", 40), st("dead", 90)];
        let mut stuck = rec("stuck", Some("1"), 10);
        stuck.states = vec![st("deferred", 20), st("stuck", 30)];
        let mut read = rec("read", Some("2"), 10);
        read.states = vec![st("read_unacked", 70)];
        let mut late_ack = rec("acked", Some("2"), 10);
        late_ack.states = vec![st("read_unacked", 70), st("acked", 80)];
        let mut overdue = rec("overdue", None, 10);
        overdue.ack_due = Some(50);
        let mut deferred = rec("deferred", None, 10);
        deferred.ack_due = Some(50);
        deferred.states = vec![st("deferred", 45)];
        let mut not_due = rec("notdue", None, 10);
        not_due.ack_due = Some(500);
        let mut released = rec("released", None, 10);
        released.outcome = "held".into();
        released.states = vec![st("released", 15)];
        let m = measure(
            ASK,
            &[dead, stuck, read, late_ack, overdue, deferred, not_due, released],
            &[],
            &[],
            100,
        );
        let got: Vec<(&str, &str, Option<i64>)> = m.stuck.iter().map(|s| (s.msg.as_str(), s.why, s.since)).collect();
        assert_eq!(
            got,
            vec![
                ("stuck", "stuck", Some(30)),
                ("overdue", "ack_overdue", Some(50)),
                ("read", "read_unacked", Some(70)),
                ("dead", "dead", Some(90))
            ]
        );
    }

    fn entry(index: u64, ev: &str, msg: &str, ts: i64, labels: &[&str]) -> EntryView {
        EntryView {
            index,
            verified: true,
            ev: Some(ev.into()),
            ts: Some(ts),
            actor: Some("quinn".into()),
            peer: Some("inbox:mallory".into()),
            msg: Some(msg.into()),
            labels: labels.iter().map(|l| l.to_string()).collect(),
            ..EntryView::default()
        }
    }

    /// The bus's own notice about `of`: no message id of its own (contract §2).
    fn bus_notice(index: u64, ts: i64, about: &str, of: &str) -> EntryView {
        let mut e = entry(index, "send", "", ts, &["k-notice", about]);
        e.actor = Some("bus".into());
        e.msg = None;
        e.r#ref = Some(of.into());
        e
    }

    /// The same entry, sent by the merge and apply role.
    fn by_role(mut e: EntryView) -> EntryView {
        e.actor = Some(RESULT_SENDER.into());
        e
    }

    fn folded(entries: &[EntryView]) -> Fold {
        let mut f = Fold::default();
        entries.iter().for_each(|e| f.entry(e));
        f
    }

    fn from(mut e: EntryView, actor: &str) -> EntryView {
        e.actor = Some(actor.into());
        e
    }

    #[test]
    fn leakage_counts_untyped_work_per_day_and_agent_and_one_message_once() {
        let d = DAY;
        let f = folded(&[
            // Day 0: no kind label, so nothing can be said.
            entry(0, "send", "m0", 10, &[]),
            // Day 1: typed work, a reply, work with no ask, work the bus flagged twice.
            entry(1, "send", "m1", d + 1, &["k-request", "ask-a-135"]),
            entry(2, "send", "m2", d + 2, &["k-reply"]),
            entry(3, "send", "m3", d + 3, &["k-handoff"]),
            from(
                entry(
                    4,
                    "send",
                    "m4",
                    d + 4,
                    &[
                        "k-request",
                        "ask-a-135",
                        "flag-untyped_work_no_deadline",
                        "flag-untyped_work_no_reply_to",
                    ],
                ),
                "sara",
            ),
            // Not sends of an agent's own: a notice, a release, a refusal, an unverified entry.
            bus_notice(5, d + 5, "about-stuck", "m1"),
            bus_notice(9, d + 5, "about-paused", "m1"),
            EntryView {
                outcome: Some("released".into()),
                ..entry(6, "send", "m4", d + 6, &["k-request"])
            },
            EntryView {
                outcome: Some("acl_denied".into()),
                ..entry(7, "send", "m7", d + 7, &["k-request"])
            },
            EntryView {
                verified: false,
                ..entry(8, "send", "m8", d + 8, &["k-request"])
            },
        ]);
        let l = f.leakage(8 * d + 5);
        assert_eq!(l.days.iter().map(|x| x.day).collect::<Vec<_>>(), [d, 0]);
        let day1 = &l.days[0];
        assert_eq!((day1.count.sends, day1.count.work, day1.count.untyped), (4, 3, 2));
        assert_eq!(
            day1.agents
                .iter()
                .map(|a| (a.agent.as_str(), a.count.untyped))
                .collect::<Vec<_>>(),
            [("quinn", 1), ("sara", 1)]
        );
        let c = l.total;
        assert_eq!((c.sends, c.unjudged, c.work, c.untyped), (5, 1, 3, 2));
        assert_eq!((c.no_ask, c.no_deadline, c.no_reply_to, c.bad_deadline), (1, 1, 1, 0));
        // Day 1 is 7 days before day 8: the week before this one.
        assert_eq!((l.last7, l.prior7), (0, 2));
        assert_eq!(f.leakage(7 * d + 5).last7, 2);
        assert_eq!(
            (l.break_glass, l.direct_calls),
            (Some(0), Some(0)),
            "labelled sends, no event"
        );
        assert_eq!(folded(&[entry(0, "send", "m", d, &[])]).leakage(d).break_glass, None);
    }

    #[test]
    fn leakage_keeps_the_newest_days_and_says_how_many_it_dropped() {
        let mut f = Fold::default();
        for i in 0..(MAX_LEAK_DAYS as i64 + 2) {
            f.entry(&entry(i as u64, "send", &format!("m{i}"), i * DAY, &["k-handoff"]));
        }
        // Older than every kept day: left out, and no kept day is lost for it.
        f.entry(&entry(999, "send", "old", 0, &["k-handoff"]));
        let l = f.leakage(0);
        assert_eq!((l.days.len(), l.days_dropped), (MAX_LEAK_DAYS, 2));
        assert_eq!(l.days.last().map(|x| x.day), Some(2 * DAY));
        assert_eq!(l.total.untyped, MAX_LEAK_DAYS as u64);
    }

    #[test]
    fn a_send_with_an_ask_label_becomes_a_record_with_what_its_labels_say() {
        let mut send = entry(
            0,
            "send",
            "m1",
            100,
            &[
                "k-request",
                "ask-A-135",
                "type-review",
                "round-2",
                "c-0123456789abcdef01234567",
                "flag-untyped_work_no_reply_to",
            ],
        );
        send.blen = Some(640);
        let f = folded(&[
            send,
            entry(1, "deliver", "m1", 130, &[]),
            entry(2, "deliver", "m1", 500, &[]),
            entry(3, "ack", "m1", 190, &[]),
        ]);
        let m = f.measure(ASK, &[], 10_000);
        let t = &m.total;
        assert_eq!((t.messages, t.flagged, t.bytes, t.rounds), (1, 1, Some(640), Some(2)));
        assert_eq!(t.commits, vec!["0123456789abcdef01234567"]);
        // The first deliver is the pickup; a redelivery does not move it.
        assert_eq!(
            t.to_pickup,
            Timing {
                measured: 1,
                of: 1,
                median: Some(30),
                max: Some(30)
            }
        );
        assert_eq!(t.to_ack.median, Some(90));
        assert!(m.stuck.is_empty() && m.cells.len() == 1 && m.cells[0].cell.is_none());
        assert_eq!(f.asks(), BTreeMap::from([(ASK.to_string(), 1)]));
    }

    #[test]
    fn an_entry_on_the_owner_channel_is_not_the_recipients_pickup_or_ack() {
        let on_owner = |index, ev, ts| {
            let mut e = entry(index, ev, "m1", ts, &[]);
            e.peer = Some("owner:lead".into());
            e
        };
        let f = folded(&[
            entry(0, "send", "m1", 100, &["k-request", "ask-a-135"]),
            on_owner(1, "deliver", 110),
            on_owner(2, "ack", 120),
            on_owner(3, "dead", 125),
            entry(4, "deliver", "m1", 130, &[]),
        ]);
        let t = f.measure(ASK, &[], 10_000).total;
        assert_eq!(
            t.to_pickup.median,
            Some(30),
            "the recipient's own deliver dates the pickup"
        );
        assert_eq!(
            t.to_ack.measured, 0,
            "an ack on the owner channel is not the recipient's"
        );
    }

    #[test]
    fn a_usage_report_that_lost_a_label_to_a_flag_is_left_out_not_read_short() {
        // A report fills all 8 label slots. A warn flag pushes the last fact out (contract: a flag
        // is never silent), so the report arrives one number short: left out, never a wrong sum.
        let whole = ["ask-a-135", "m-m1", "in-5", "out-6", "cr-7", "cw-8"];
        let short = [
            "ask-a-135",
            "m-m1",
            "in-50",
            "out-60",
            "cr-70",
            "flag-untyped_work_no_ask",
        ];
        let f = folded(&[usage(0, "quinn", 10, &whole), usage(1, "quinn", 20, &short)]);
        assert_eq!(f.usage_left_out, 1);
        let t = f.measure(ASK, &[], 100).tokens.expect("the whole report stands");
        assert_eq!(
            (t.input, t.output, t.cache_read, t.cache_write, t.as_of),
            (5, 6, 7, 8, 10)
        );
        // Only the kind, the ask and the type, as the bus writes today: no model, left out.
        let bare = folded(&[usage(0, "quinn", 10, &["ask-a-135"])]);
        assert_eq!((bare.usage_left_out, bare.measure(ASK, &[], 100).tokens), (1, None));
    }

    #[test]
    fn one_sender_cannot_fill_the_usage_map_for_the_others() {
        // A sender is its authenticated name: made-up asks and model names fill its own share only.
        let nums = ["in-1", "out-1", "cr-1", "cw-1"];
        let mut entries = Vec::new();
        for i in 0..(USAGE_PER_SENDER_MAX as u64 + 5) {
            let (ask, model) = (format!("ask-a-{}", 1000 + i), format!("m-x{i}"));
            let mut labels = vec![ask.as_str(), model.as_str()];
            labels.extend_from_slice(&nums);
            entries.push(usage(i, "noisy", 10 + i as i64, &labels));
        }
        let n = entries.len() as u64;
        // An update of a total it still holds is read; and another sender has room.
        let kept = format!("ask-a-{}", 1000 + USAGE_PER_SENDER_MAX);
        entries.push(usage(
            n,
            "noisy",
            200,
            &[kept.as_str(), "m-x64", "in-9", "out-1", "cr-1", "cw-1"],
        ));
        entries.push(usage(
            n + 1,
            "quinn",
            300,
            &["ask-a-135", "m-m1", "in-7", "out-1", "cr-1", "cw-1"],
        ));
        let f = folded(&entries);
        // Five new totals past the share each dropped the sender's oldest: the bound holds.
        assert_eq!(f.usage_left_out, 5);
        assert_eq!(f.usage_held.get("noisy"), Some(&USAGE_PER_SENDER_MAX));
        assert_eq!(f.usage.keys().filter(|k| k.1 == "noisy").count(), USAGE_PER_SENDER_MAX);
        let newest = format!("A-{}", 1000 + USAGE_PER_SENDER_MAX);
        assert_eq!(
            f.measure(&newest, &[], 400)
                .tokens
                .expect("the new ask is measured")
                .input,
            9
        );
        assert_eq!(f.measure(ASK, &[], 400).tokens.expect("the other sender's").input, 7);
        assert_eq!(f.measure("A-1000", &[], 400).tokens, None, "the oldest gave way");
        assert_eq!(f.measure("A-1004", &[], 400).tokens, None);
        assert!(f.measure("A-1005", &[], 400).tokens.is_some(), "the sixth oldest stays");
    }

    fn usage(index: u64, agent: &str, ts: i64, labels: &[&str]) -> EntryView {
        let mut all = vec!["k-fyi", "type-usage"];
        all.extend_from_slice(labels);
        let mut e = entry(index, "send", &format!("u{index}"), ts, &all);
        e.actor = Some(agent.into());
        e.peer = Some("inbox:orchestrator".into());
        e
    }

    #[test]
    fn a_token_report_is_a_running_total_per_sender_ask_and_model() {
        let full = ["ask-a-135", "m-fable", "in-100", "out-10", "cr-5", "cw-1"];
        let later = ["ask-a-135", "m-fable", "in-250", "out-20", "cr-6", "cw-2"];
        let f = folded(&[
            entry(0, "send", "m1", 50, &["k-request", "ask-a-135"]),
            usage(1, "quinn", 100, &full),
            usage(2, "quinn", 200, &later),
            usage(
                3,
                "quinn",
                150,
                &["ask-a-135", "m-opus", "in-7", "out-1", "cr-0", "cw-0"],
            ),
            usage(
                4,
                "mallory",
                300,
                &["ask-a-135", "m-fable", "in-40", "out-4", "cr-0", "cw-0"],
            ),
            usage(
                5,
                "quinn",
                400,
                &["ask-a-134", "m-fable", "in-999", "out-9", "cr-9", "cw-9"],
            ),
        ]);
        let m = f.measure(ASK, &[], 1000);
        let t = m.tokens.expect("tokens");
        // The latest of each of the three totals, never two of one added.
        assert_eq!(
            (t.sources, t.input, t.output, t.cache_read, t.cache_write, t.as_of),
            (3, 297, 25, 6, 2, 300)
        );
        assert_eq!(
            m.total.messages, 1,
            "a report is a measurement, not a message of the ask"
        );
        assert_eq!(f.usage_left_out, 0);
        assert_eq!(f.measure("A-134", &[], 1000).tokens.expect("the other ask").input, 999);
        assert_eq!(
            f.measure("A-1", &[], 1000).tokens,
            None,
            "no report: not measured, not zero"
        );
    }

    #[test]
    fn a_token_report_that_cannot_be_read_is_counted_not_guessed() {
        let big = format!("in-{}", USAGE_FIELD_MAX + 1);
        let at = format!("in-{USAGE_FIELD_MAX}");
        let bad: [&[&str]; 6] = [
            &["m-fable", "in-1", "out-1", "cr-1", "cw-1"],              // no ask
            &["ask-a-135", "in-1", "out-1", "cr-1", "cw-1"],            // no model
            &["ask-a-135", "m-fable", "in-1", "out-1", "cr-1"],         // a number missing
            &["ask-a-135", "m-fable", "in-x", "out-1", "cr-1", "cw-1"], // not a number
            &["ask-a-135", "m-fable", "in-+1", "out-1", "cr-1", "cw-1"],
            &["ask-a-135", "m-fable", &big, "out-1", "cr-1", "cw-1"], // past the bound
        ];
        let mut entries: Vec<EntryView> = bad
            .iter()
            .enumerate()
            .map(|(i, l)| usage(i as u64, "quinn", 100, l))
            .collect();
        let f = folded(&entries);
        assert_eq!(f.usage_left_out, 6);
        assert_eq!(f.measure(ASK, &[], 1000).tokens, None);
        // The bound itself is read. A refused send is not a report.
        entries.push(usage(
            9,
            "quinn",
            100,
            &["ask-a-135", "m-fable", &at, "out-1", "cr-1", "cw-1"],
        ));
        let mut refused = usage(
            10,
            "mallory",
            100,
            &["ask-a-135", "m-fable", "in-5", "out-1", "cr-1", "cw-1"],
        );
        refused.outcome = Some("acl_denied".into());
        entries.push(refused);
        let f = folded(&entries);
        let t = f.measure(ASK, &[], 1000).tokens.expect("tokens");
        assert_eq!((t.sources, t.input), (1, USAGE_FIELD_MAX));
    }

    #[test]
    fn a_held_message_dropped_at_thaw_is_shown_as_dropped_not_as_held() {
        let mut held = entry(0, "send", "h", 100, &["k-request", "ask-a-135"]);
        held.outcome = Some("held".into());
        let mut dropped = entry(1, "send", "h", 900, &[]);
        dropped.actor = Some("bus".into());
        dropped.outcome = Some("dropped".into());
        let f = folded(&[held, dropped]);
        let m = f.measure(ASK, &[], 1000);
        // A held send is counted as held, not as a delivered message; the drop adds neither.
        assert_eq!((m.total.messages, m.total.held), (0, 1));
        let got: Vec<(&str, &str, Option<i64>)> = m.stuck.iter().map(|s| (s.msg.as_str(), s.why, s.since)).collect();
        assert_eq!(got, vec![("h", "dropped", Some(900))]);
    }

    #[test]
    fn a_result_from_anyone_but_the_merge_role_is_a_claim_and_dates_nothing() {
        let labels = ["k-fyi", "ask-a-135", "cell-3", "type-merge_result", "res-ok"];
        let live = ["k-fyi", "ask-a-135", "cell-3", "type-apply_result", "res-ok"];
        // Sent by an agent that is not the merge and apply role.
        let f = folded(&[
            entry(0, "send", "m1", 100, &["k-request", "ask-a-135", "cell-3"]),
            entry(1, "send", "m2", 500, &labels),
            entry(2, "send", "m3", 600, &live),
        ]);
        let m = f.measure(ASK, &[], 1000);
        assert_eq!((m.total.merged.count, m.total.live.count), (0, 0));
        assert_eq!(m.results_claimed, 2);
        assert!(!m.results_measured, "a claim does not make the results measured");
        assert_eq!(m.total.messages, 3, "the claims are still messages of the ask");

        // The role's own result counts, and the claim beside it stays a claim.
        let f = folded(&[
            entry(1, "send", "m2", 500, &labels),
            by_role(entry(2, "send", "m3", 700, &labels)),
        ]);
        let m = f.measure(ASK, &[], 1000);
        assert_eq!((m.total.merged.count, m.results_claimed), (1, 1));
        assert!(m.results_measured);

        // A result with no ok or fail says nothing, so it is not a claim either.
        let f = folded(&[entry(
            1,
            "send",
            "m2",
            500,
            &["k-fyi", "ask-a-135", "type-merge_result"],
        )]);
        assert_eq!(f.measure(ASK, &[], 1000).results_claimed, 0);
    }

    #[test]
    fn a_result_the_role_check_would_refuse_dates_nothing() {
        let res = |i, msg: &str, extra: &[&str]| {
            let mut labels = vec!["k-fyi", "ask-a-135", "type-merge_result", "res-ok"];
            labels.extend_from_slice(extra);
            by_role(entry(i, "send", msg, 100 + i as i64, &labels))
        };
        for flag in ["flag-not_role_for_ask", "flag-no_role_record", "flag-more"] {
            // The role flag is not the first flag: every label is looked at.
            let f = folded(&[res(0, "m1", &["flag-untyped_work_no_ask", flag])]);
            let m = f.measure(ASK, &[], 10_000);
            assert_eq!(m.total.merged.count, 0, "{flag}");
            assert!(!m.results_measured, "{flag}");
        }
        let f = folded(&[res(0, "m1", &["flag-bad_ref"])]);
        assert_eq!(
            f.measure(ASK, &[], 10_000).total.merged.count,
            1,
            "another flag does not undo it"
        );
    }

    #[test]
    fn an_agents_send_of_kind_notice_writes_no_state() {
        let mut forged = entry(1, "send", "m2", 150, &["k-notice", "about-stuck"]);
        forged.r#ref = Some("m1".into());
        let f = folded(&[entry(0, "send", "m1", 100, &["k-request", "ask-a-135"]), forged]);
        assert!(
            f.measure(ASK, &[], 200).stuck.is_empty(),
            "it has a message id, so it is not the bus's"
        );
    }

    #[test]
    fn an_off_bus_count_past_the_bound_is_unreadable_not_added() {
        const D: i64 = 1_794_000_000;
        let n = format!("n-{}", DIRECT_N_MAX + 1);
        let at = format!("n-{DIRECT_N_MAX}");
        let f = folded(&[
            entry(0, "send", "a", D, &["k-fyi", "type-bypass", "how-memory", &n]),
            entry(1, "send", "b", D, &["k-fyi", "type-bypass", "how-memory", &at]),
        ]);
        let l = f.leakage(D);
        assert_eq!(l.direct_calls, Some(DIRECT_N_MAX));
        assert_eq!(l.total.direct_unreadable, 1);
    }

    #[test]
    fn a_send_that_names_no_ask_is_never_given_one() {
        let f = folded(&[
            entry(0, "send", "m1", 100, &["k-request"]),
            entry(1, "ack", "m1", 110, &[]),
        ]);
        assert!(f.asks().is_empty());
        assert_eq!(f.measure(ASK, &[], 200).total.messages, 0);
    }

    #[test]
    fn an_unverified_entry_is_never_read_and_a_refused_send_has_no_record() {
        let mut forged = entry(0, "send", "m1", 100, &["ask-A-135"]);
        forged.verified = false;
        let mut refused = entry(1, "send", "m2", 100, &["ask-A-135"]);
        refused.outcome = Some("acl_denied".into());
        let mut undated = entry(2, "send", "m3", 100, &["ask-A-135"]);
        undated.ts = None;
        let f = folded(&[forged, refused, undated]);
        assert!(f.asks().is_empty());
        assert_eq!(f.unreadable, 1);
    }

    #[test]
    fn an_ask_label_in_lower_case_is_the_same_ask() {
        let f = folded(&[
            entry(0, "send", "m1", 100, &["ask-a-135"]),
            entry(1, "send", "m2", 100, &["ask-A-135"]),
            entry(2, "send", "m3", 100, &["ask-cleanup"]),
        ]);
        assert_eq!(
            f.asks(),
            BTreeMap::from([(ASK.to_string(), 2), ("cleanup".to_string(), 1)])
        );
    }

    #[test]
    fn a_retry_of_the_same_message_is_one_record() {
        let f = folded(&[
            entry(0, "send", "m1", 100, &["ask-A-135"]),
            entry(1, "send", "m1", 105, &["ask-A-135"]),
        ]);
        let t = f.measure(ASK, &[], 200).total;
        assert_eq!((t.messages, t.first_sent), (1, Some(100)));
    }

    #[test]
    fn only_a_work_message_has_an_ack_window() {
        let f = folded(&[
            entry(0, "send", "work", 100, &["k-handoff", "ask-A-135"]),
            entry(1, "send", "note", 100, &["k-fyi", "ask-A-135"]),
        ]);
        assert!(
            f.measure(ASK, &[], 100 + ACK_WINDOW).stuck.is_empty(),
            "not overdue at the due second"
        );
        let late = f.measure(ASK, &[], 101 + ACK_WINDOW).stuck;
        assert_eq!(
            late.iter()
                .map(|s| (s.msg.as_str(), s.why, s.since))
                .collect::<Vec<_>>(),
            vec![("work", "ack_overdue", Some(100 + ACK_WINDOW))]
        );
    }

    #[test]
    fn the_later_entries_of_a_message_are_its_states() {
        let mut held = entry(0, "send", "h", 100, &["k-request", "ask-A-135"]);
        held.outcome = Some("held".into());
        let mut released = entry(1, "send", "h", 150, &[]);
        released.outcome = Some("released".into());
        let mut deferred = entry(3, "nack", "d", 220, &[]);
        deferred.outcome = Some("deferred".into());
        // A plain nack is not a defer.
        let plain_nack = entry(5, "nack", "s", 230, &[]);
        let notice = bus_notice(6, 2100, "about-stuck", "s");
        let read = bus_notice(8, 4000, "about-read_unacked", "r");
        let f = folded(&[
            held,
            released,
            entry(2, "send", "d", 200, &["k-request", "ask-A-135"]),
            deferred,
            entry(4, "send", "s", 200, &["k-request", "ask-A-135"]),
            plain_nack,
            notice,
            entry(7, "send", "r", 300, &["k-request", "ask-A-135"]),
            read,
            entry(9, "send", "x", 300, &["k-fyi", "ask-A-135"]),
            entry(10, "dead", "x", 5000, &[]),
        ]);
        let m = f.measure(ASK, &[], 100_000);
        // The notices are the bus's words about a message, not messages of the ask.
        assert_eq!((m.total.messages, m.total.held), (4, 1));
        let got: Vec<(&str, &str, Option<i64>)> = m.stuck.iter().map(|s| (s.msg.as_str(), s.why, s.since)).collect();
        assert_eq!(
            got,
            vec![
                ("h", "ack_overdue", Some(100 + ACK_WINDOW)),
                ("s", "stuck", Some(2100)),
                ("r", "read_unacked", Some(4000)),
                ("x", "dead", Some(5000))
            ]
        );
    }

    #[test]
    fn a_result_message_dates_nothing_until_ok_can_be_told_from_fail() {
        let f = folded(&[
            entry(0, "send", "m1", 100, &["k-request", "ask-A-135", "type-build"]),
            entry(1, "send", "m2", 700, &["k-fyi", "ask-A-135", "type-merge_result"]),
            entry(2, "send", "m3", 900, &["k-fyi", "ask-A-135", "type-apply_result"]),
        ]);
        let m = f.measure(ASK, &[], 1000);
        assert!(!m.results_measured);
        assert_eq!((m.total.merged.count, m.total.live.count), (0, 0));
        assert_eq!(m.total.messages, 3, "the result messages are messages of the ask too");
        assert!(
            measure(ASK, &[], &[], &[], 0).results_measured,
            "the pure model is told results"
        );
    }

    #[test]
    fn the_cell_label_puts_a_message_in_its_cell_and_a_bad_one_in_none() {
        let f = folded(&[
            entry(0, "send", "m1", 100, &["k-request", "ask-a-135", "cell-3"]),
            entry(1, "send", "m2", 110, &["k-request", "ask-a-135", "cell-1"]),
            entry(2, "send", "m3", 120, &["k-request", "ask-a-135", "cell-x"]),
            entry(3, "send", "m4", 130, &["k-request", "ask-a-135", "cell-1234"]),
            entry(4, "send", "m5", 140, &["k-request", "ask-a-135"]),
        ]);
        let m = f.measure(ASK, &[], 150);
        assert_eq!(
            m.cells
                .iter()
                .map(|c| (c.cell.as_deref(), c.messages))
                .collect::<Vec<_>>(),
            [(Some("1"), 1), (Some("3"), 1), (None, 3)]
        );
    }

    #[test]
    fn refusals_are_counted_by_reason_with_the_count_a_latched_entry_carries() {
        let deny = |i: u64, ev: &str, reason: &str, n: Option<u64>, ts: i64| EntryView {
            outcome: Some(reason.into()),
            count: n,
            ..entry(i, ev, "", ts, &[])
        };
        let f = folded(&[
            deny(0, "deny", "acl_denied", None, 8 * DAY),
            deny(1, "deny", "acl_denied", Some(4), 8 * DAY + 5),
            deny(2, "deny_summary", "bad_header", Some(10), DAY),
            EntryView {
                verified: false,
                ..deny(3, "deny", "acl_denied", None, 8 * DAY)
            },
        ]);
        let l = f.leakage(8 * DAY + 10);
        assert_eq!(
            l.refusals,
            [
                Refusals {
                    reason: "acl_denied".into(),
                    total: 5,
                    last7: 5,
                    prior7: 0
                },
                Refusals {
                    reason: "bad_header".into(),
                    total: 10,
                    last7: 0,
                    prior7: 10
                },
            ]
        );
        assert_eq!((l.refusals_total, l.refusals_left_out), (15, 0));
        assert_eq!(l.total.sends, 0, "a refusal is not a send");
    }

    #[test]
    fn a_warn_mode_summary_is_never_a_refusal_and_is_counted_on_its_own_line() {
        let summary = |i: u64, outcome: &str, n: Option<u64>, ts: Option<i64>| EntryView {
            outcome: Some(outcome.into()),
            count: n,
            actor: Some("unauthenticated".into()),
            ts,
            ..entry(i, "deny_summary", "", 0, &[])
        };
        let f = folded(&[
            summary(0, "would_deny", Some(4), Some(8 * DAY)),
            summary(1, "would_hold", Some(2), Some(8 * DAY + 60)),
            summary(2, "would_deny", Some(3), Some(DAY)),
            summary(3, "would_deny", Some(5), None),
            summary(4, "not_a_valid_sender", Some(1), Some(8 * DAY)),
            // A plain deny is a refusal whatever its outcome word: fail closed.
            EntryView {
                ev: Some("deny".into()),
                ..summary(5, "would_deny", None, Some(8 * DAY))
            },
        ]);
        let l = f.leakage(8 * DAY + 120);
        assert_eq!(
            (l.refusals_total, l.refusals.len(), l.refusals_left_out),
            (2, 2, 0),
            "the enforced summary and the plain deny are refusals"
        );
        assert_eq!(
            l.would_refuse,
            [
                Refusals {
                    reason: "would_deny".into(),
                    total: 7,
                    last7: 4,
                    prior7: 3
                },
                Refusals {
                    reason: "would_hold".into(),
                    total: 2,
                    last7: 2,
                    prior7: 0
                },
            ]
        );
        assert_eq!((l.would_refuse_total, l.would_refuse_left_out), (9, 5));
        assert_eq!(l.total.sends, 0, "a summary is not a send");
    }

    #[test]
    fn an_about_label_without_the_notice_kind_is_an_ordinary_send() {
        let f = folded(&[
            entry(0, "send", "m1", 100, &["k-request", "ask-a-135"]),
            EntryView {
                r#ref: Some("m1".into()),
                ..entry(1, "send", "m2", 110, &["k-request", "about-stuck"])
            },
        ]);
        assert!(f.measure(ASK, &[], 120).stuck.is_empty(), "no state was forged");
        let c = f.leakage(120).total;
        assert_eq!((c.sends, c.untyped), (2, 1), "and the send was not hidden");
    }

    #[test]
    fn at_the_cap_the_oldest_ended_record_makes_room_and_one_in_flight_never_does() {
        let mut f = Fold::default();
        f.entry(&entry(0, "send", "open", 1, &["k-request", "ask-a-134"]));
        f.entry(&entry(1, "send", "closed", 2, &["k-request", "ask-a-134"]));
        f.entry(&entry(2, "ack", "closed", 3, &[]));
        for i in 0..(MAX_RECORDS as u64 - 2) {
            f.entry(&entry(3 + i, "send", &format!("m{i}"), 10, &["k-request", "ask-a-135"]));
        }
        assert_eq!((f.evicted, f.over, f.asks()["A-134"]), (0, 0, 2));
        f.entry(&entry(900_000, "send", "new", 20, &["k-request", "ask-a-136"]));
        assert_eq!((f.evicted, f.over), (1, 0));
        assert_eq!(f.asks()["A-134"], 1, "the acked one went, the open one stayed");
        assert!(f.names("A-136"));
        // Nothing ended is left among the oldest: the next one is counted as left out.
        f.entry(&entry(900_001, "send", "newer", 21, &["k-request", "ask-a-1375"]));
        assert_eq!((f.evicted, f.over), (1, 1));
        assert!(!f.names("A-1375"));
        assert_eq!(f.measure("A-136", &[], 30).total.messages, 1);
    }

    #[test]
    fn only_an_ok_result_counts_as_merged_or_live() {
        let f = folded(&[
            entry(0, "send", "m1", 100, &["k-request", "ask-a-135", "cell-3"]),
            by_role(entry(
                1,
                "send",
                "m2",
                500,
                &["k-fyi", "ask-a-135", "cell-3", "type-merge_result", "res-fail"],
            )),
            by_role(entry(
                2,
                "send",
                "m3",
                700,
                &["k-fyi", "ask-a-135", "cell-3", "type-merge_result", "res-ok"],
            )),
            by_role(entry(
                3,
                "send",
                "m4",
                900,
                &["k-fyi", "ask-a-135", "cell-3", "type-apply_result", "res-fail"],
            )),
            // Both labels at once say nothing, and a res- label on another type dates nothing.
            by_role(entry(
                4,
                "send",
                "m5",
                950,
                &["k-fyi", "ask-a-135", "type-apply_result", "res-ok", "res-fail"],
            )),
            entry(5, "send", "m6", 960, &["k-fyi", "ask-a-135", "type-build", "res-ok"]),
        ]);
        let m = f.measure(ASK, &[], 1000);
        assert!(m.results_measured);
        assert_eq!((m.total.merged.count, m.total.merged.after), (1, Some(600)));
        assert_eq!(m.total.live.count, 0, "a failed apply is not live");
        assert_eq!(m.cells[0].merged.count, 1, "the result lands in its cell");
    }

    #[test]
    fn break_glass_and_off_bus_reports_are_counted_per_day_and_agent() {
        let d = 20 * DAY;
        let to = |who: &str, e: EntryView| EntryView {
            peer: Some(format!("inbox:{who}")),
            ..e
        };
        let f = folded(&[
            entry(0, "send", "w", d, &["k-request", "ask-a-135", "flag-more"]),
            to(
                "quinn",
                entry(1, "send", "b1", d + 1, &["k-fyi", "type-break_glass", "how-tmux"]),
            ),
            to(
                "quinn",
                entry(2, "send", "b2", d + 2, &["k-fyi", "type-break_glass", "how-other"]),
            ),
            entry(3, "send", "y1", d + 3, &["k-fyi", "type-bypass", "how-memory", "n-4"]),
            entry(4, "send", "y2", d + 4, &["k-fyi", "type-bypass", "how-council", "n-2"]),
            entry(5, "send", "y3", d + 5, &["k-fyi", "type-bypass", "how-memory", "n-x"]),
            // Not an fyi: a work message cannot pass itself off as a measurement event.
            to(
                "quinn",
                entry(6, "send", "f", d + 6, &["k-request", "type-break_glass"]),
            ),
        ]);
        let l = f.leakage(d + 10);
        assert_eq!((l.break_glass, l.direct_calls), (Some(2), Some(6)));
        let t = l.total;
        assert_eq!(
            (t.direct_memory, t.direct_council, t.direct_unreadable, t.more),
            (4, 2, 1, 1)
        );
        let quinn = l.days[0].agents.iter().find(|a| a.agent == "quinn").unwrap();
        assert_eq!(quinn.count.break_glass, 2, "counted on the steered agent");
    }
}
