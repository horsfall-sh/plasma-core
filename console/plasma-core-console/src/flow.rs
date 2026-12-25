// SPDX-License-Identifier: AGPL-3.0-only

//! Plasma Flow (A-243 P1): how work flows, sensed from TIMING alone.
//!
//! A pure fold over verified ledger entries, in ledger order, like `factory.rs`. It reads the
//! content-free fields only: `ev`, `ts`, `actor`, `peer`, `txn`, `msg`, `outcome` and `labels`.
//! It never sees a body (the entry has none), never writes, and keeps no names beyond the agent
//! identities the ledger already shows.
//!
//! One task is one conversation. A conversation is its `txn` when the entry has one; an entry with
//! no `txn` falls back to the sender and recipient pair (`pair:a>b`), and a lifecycle entry joins
//! the conversation of the message it names.
//!
//! The state of a task is DERIVED from timing unless a `state:<name>` label says otherwise:
//!
//! | event | derived state | meaning |
//! |---|---|---|
//! | `send`, `nack`, `lease_expired` | `waiting` | the work is with someone who has not claimed it |
//! | `deliver` | `picked` | collected, not yet claimed |
//! | `ack` | `working` | claimed: the first ack is the claim |
//! | `dead` | `stalled` | out of retries |
//!
//! `working` is the only time the work is being done. Every other open state counts as waiting. A
//! `state:done`, `failed` or `cancelled` label ends the task. Not measured is said as not
//! measured: a percentile with no sample is `null`, never 0.
//!
//! The ledger is the cursor. The console index refolds from entry 0 when it starts, so a restart
//! loses nothing and a page folded twice is refused by the index before it gets here.

use std::collections::{BTreeMap, HashMap};

use plasma_core_console_verify::EntryView;
use serde::Serialize;

/// Tasks kept. Past it a new conversation is counted in `Excluded::tasks_over` and not tracked.
const TASKS_MAX: usize = 50_000;
/// Open messages remembered, to join a lifecycle entry to its task.
const MSGS_MAX: usize = 200_000;
/// Samples kept per series. Past it the series stops growing and says so.
const SAMPLES_MAX: usize = 4096;
/// Working intervals kept per ask.
const INTERVALS_MAX: usize = 4096;
/// An agent with open work and no activity for this long is idle with work.
pub const IDLE_S: i64 = 900;
/// Rows served of the task table.
const TASK_ROWS: usize = 200;
/// Agents whose last event is remembered for presence. Past it a new agent is counted in
/// `Excluded::presence_over` and has no row.
const PRESENCE_MAX: usize = 4096;
/// Presence (A-243 P2a): an agent with an event less than this ago is LIVE.
pub const LIVE_S: i64 = 30 * 60;
/// Presence: an agent whose last event is at most this old (and not LIVE) is QUIET; older is SILENT.
pub const QUIET_S: i64 = 4 * 3600;

const WAITING: &str = "waiting";
const PICKED: &str = "picked";
const WORKING: &str = "working";
const STALLED: &str = "stalled";

/// What the fold left out, so a low number is never mistaken for a quiet bus.
#[derive(Serialize, Default, Clone)]
pub struct Excluded {
    /// Entries of smoke identities.
    pub smoke: u64,
    /// A lifecycle entry whose send was not folded (before the window, or not remembered).
    pub unattributed: u64,
    /// A new conversation past the task cap.
    pub tasks_over: u64,
    /// A send past the message cap, so its pickup cannot be joined.
    pub msgs_over: u64,
    /// A sample past a series cap.
    pub samples_over: u64,
    /// A new agent past the presence cap.
    pub presence_over: u64,
}

#[derive(Default)]
struct Task {
    key: String,
    ask: Option<String>,
    class: Option<String>,
    label: Option<String>,
    area: Option<String>,
    step: Option<String>,
    state: &'static str,
    /// An explicit `state:` label, kept as served.
    explicit: Option<String>,
    terminal: bool,
    since: i64,
    first_ts: i64,
    last_ts: i64,
    owner: Option<String>,
    sends: u64,
    /// Seconds spent in each state.
    dwell: BTreeMap<String, i64>,
    /// First ack per agent in this task: the claim.
    claims: BTreeMap<String, i64>,
    /// The last send not yet answered by its recipient: (from, to, ts).
    pending: Option<(String, String, i64)>,
    /// Counted in its ask's task total.
    counted: bool,
}

#[derive(Default)]
struct Series {
    samples: Vec<i64>,
    count: u64,
    max: i64,
}

impl Series {
    fn add(&mut self, v: i64, excluded: &mut Excluded) {
        self.count += 1;
        self.max = self.max.max(v);
        if self.samples.len() < SAMPLES_MAX {
            self.samples.push(v);
        } else {
            excluded.samples_over += 1;
        }
    }
}

/// Nearest-rank percentile of a sample, or `None` for an empty one.
fn pct(samples: &[i64], p: u64) -> Option<i64> {
    if samples.is_empty() {
        return None;
    }
    let mut v = samples.to_vec();
    v.sort_unstable();
    let rank = ((p as usize * v.len()).div_ceil(100)).clamp(1, v.len());
    Some(v[rank - 1])
}

struct OpenMsg {
    task: usize,
    to: String,
    /// When it was sent, for the ack lag of its recipient.
    sent: i64,
}

#[derive(Default)]
struct AgentFlow {
    /// Messages sent to it and not yet acked or dead.
    queue: u64,
    last_ts: Option<i64>,
    /// claim -> done, by label.
    claim_to_done: BTreeMap<String, Series>,
}

#[derive(Default)]
struct AskFlow {
    first_ts: i64,
    last_ts: i64,
    tasks: u64,
    done: bool,
    /// Closed working intervals of every task of the ask.
    working: Vec<(i64, i64)>,
    intervals_over: u64,
}

#[derive(Default)]
pub struct Flow {
    tasks: Vec<Task>,
    by_key: HashMap<String, usize>,
    msgs: HashMap<String, OpenMsg>,
    agents: BTreeMap<String, AgentFlow>,
    /// The newest ledger event of each agent, of ANY kind (P2a presence).
    seen: BTreeMap<String, i64>,
    handoffs: BTreeMap<(String, String), Series>,
    asks: BTreeMap<String, AskFlow>,
    excluded: Excluded,
    entries: u64,
    last_ts: Option<i64>,
    last_index: Option<u64>,
}

fn identity(channel: &str) -> &str {
    channel.strip_prefix("inbox:").unwrap_or(channel)
}

fn is_smoke(name: &str) -> bool {
    identity(name).starts_with("smoke-")
}

fn tag<'a>(labels: &'a [String], prefix: &str) -> Option<&'a str> {
    labels
        .iter()
        .find_map(|l| l.strip_prefix(prefix))
        .filter(|v| !v.is_empty())
}

/// `ask:A-100` or the plain label `ask-a-100`, as `A-100`.
fn ask_of(labels: &[String]) -> Option<String> {
    if let Some(a) = tag(labels, "ask:") {
        return Some(a.to_uppercase());
    }
    labels.iter().find_map(|l| {
        let n = l.strip_prefix("ask-a-")?;
        (!n.is_empty() && n.chars().all(|c| c.is_ascii_digit())).then(|| format!("A-{n}"))
    })
}

const TERMINAL: [&str; 3] = ["done", "failed", "cancelled"];

impl Flow {
    /// Fold one verified entry, in ledger order.
    pub fn entry(&mut self, e: &EntryView) {
        let ev = e.ev.as_deref().unwrap_or("");
        let Some(ts) = e.ts else { return };
        let actor = e.actor.as_deref().map(identity).unwrap_or("");
        if actor.is_empty() || actor == "unauthenticated" {
            return;
        }
        // Presence counts any event the agent made, whatever its kind.
        if !is_smoke(actor) {
            if let Some(t) = self.seen.get_mut(actor) {
                *t = (*t).max(ts);
            } else if self.seen.len() < PRESENCE_MAX {
                self.seen.insert(actor.to_string(), ts);
            } else {
                self.excluded.presence_over += 1;
            }
        }
        if !matches!(ev, "send" | "deliver" | "ack" | "nack" | "dead" | "lease_expired") {
            return;
        }
        let peer = e.peer.as_deref().map(identity).unwrap_or("");
        // An ask reaching its asker is not the recipient's work (the owner channel).
        if e.peer.as_deref().is_some_and(|p| p.starts_with("owner:")) {
            return;
        }
        if is_smoke(actor) || (ev == "send" && is_smoke(peer)) {
            self.excluded.smoke += 1;
            return;
        }
        self.entries += 1;
        self.last_ts = Some(self.last_ts.map_or(ts, |t| t.max(ts)));
        self.last_index = Some(e.index);
        self.agents.entry(actor.to_string()).or_default().last_ts = Some(ts);

        let Some(idx) = self.task_for(e, ev, actor, peer) else {
            return;
        };
        self.apply(idx, e, ev, actor, peer, ts);
    }

    /// The task an entry belongs to, creating it on a `send`.
    fn task_for(&mut self, e: &EntryView, ev: &str, actor: &str, peer: &str) -> Option<usize> {
        let txn = e.txn.as_deref().filter(|t| !t.is_empty());
        if ev != "send" {
            // A lifecycle entry joins the conversation of its message when it can.
            if let Some(i) = e.msg.as_deref().and_then(|m| self.msgs.get(m)).map(|m| m.task) {
                return Some(i);
            }
            if let Some(t) = txn
                && let Some(i) = self.by_key.get(t)
            {
                return Some(*i);
            }
            self.excluded.unattributed += 1;
            return None;
        }
        let key = match txn {
            Some(t) => t.to_string(),
            None => {
                let (a, b) = if actor <= peer { (actor, peer) } else { (peer, actor) };
                format!("pair:{a}<>{b}")
            }
        };
        if let Some(i) = self.by_key.get(&key) {
            return Some(*i);
        }
        if self.tasks.len() >= TASKS_MAX {
            self.excluded.tasks_over += 1;
            return None;
        }
        let ts = e.ts.unwrap_or(0);
        self.tasks.push(Task {
            key: key.clone(),
            state: WAITING,
            since: ts,
            first_ts: ts,
            last_ts: ts,
            ..Task::default()
        });
        let i = self.tasks.len() - 1;
        self.by_key.insert(key, i);
        Some(i)
    }

    fn apply(&mut self, idx: usize, e: &EntryView, ev: &str, actor: &str, peer: &str, ts: i64) {
        // Tags are read from every entry of the task: the first one that names a thing wins.
        {
            let t = &mut self.tasks[idx];
            if t.ask.is_none() {
                t.ask = ask_of(&e.labels);
            }
            if t.class.is_none() {
                t.class = tag(&e.labels, "class:").map(str::to_string);
            }
            if t.label.is_none() {
                t.label = tag(&e.labels, "label:").map(str::to_string);
            }
            if t.area.is_none() {
                t.area = tag(&e.labels, "area:").map(str::to_string);
            }
            if let Some(s) = tag(&e.labels, "step:") {
                t.step = Some(s.to_string());
            }
        }
        if let Some(a) = self.tasks[idx].ask.clone() {
            let f = self.asks.entry(a).or_default();
            if f.tasks == 0 || ts < f.first_ts {
                f.first_ts = ts;
            }
            f.last_ts = f.last_ts.max(ts);
            if !self.tasks[idx].counted {
                self.tasks[idx].counted = true;
                f.tasks += 1;
            }
        }

        // Handoff: the recipient's first action (an ack, or a send of its own) after a send to it.
        if matches!(ev, "ack" | "send")
            && let Some((from, to, sent)) = self.tasks[idx].pending.clone()
            && to == actor
            && !(ev == "send" && from == actor)
        {
            self.handoffs
                .entry((from, to))
                .or_default()
                .add((ts - sent).max(0), &mut self.excluded);
            self.tasks[idx].pending = None;
        }

        match ev {
            "send" => {
                let to = if peer.is_empty() { "(no destination)" } else { peer };
                self.tasks[idx].sends += 1;
                self.tasks[idx].owner = Some(to.to_string());
                self.tasks[idx].pending = Some((actor.to_string(), to.to_string(), ts));
                if let Some(m) = e.msg.as_deref() {
                    if self.msgs.len() < MSGS_MAX {
                        self.msgs.insert(
                            m.to_string(),
                            OpenMsg {
                                task: idx,
                                to: to.to_string(),
                                sent: ts,
                            },
                        );
                        self.agents.entry(to.to_string()).or_default().queue += 1;
                    } else {
                        self.excluded.msgs_over += 1;
                    }
                }
            }
            "ack" => {
                self.tasks[idx].claims.entry(actor.to_string()).or_insert(ts);
                self.tasks[idx].owner = Some(actor.to_string());
                self.close_msg(e.msg.as_deref());
            }
            "dead" => self.close_msg(e.msg.as_deref()),
            _ => {}
        }

        let derived = match ev {
            "send" | "nack" | "lease_expired" => WAITING,
            "deliver" => {
                if matches!(e.outcome.as_deref(), None | Some("ok")) {
                    PICKED
                } else {
                    WAITING
                }
            }
            "ack" => WORKING,
            _ => STALLED,
        };
        let explicit = tag(&e.labels, "state:").map(str::to_string);
        self.transition(idx, ts, derived, explicit);
    }

    fn close_msg(&mut self, msg: Option<&str>) {
        if let Some(m) = msg.and_then(|m| self.msgs.remove(m))
            && let Some(a) = self.agents.get_mut(&m.to)
        {
            a.queue = a.queue.saturating_sub(1);
        }
    }

    /// Move a task to its next state at `ts`, charging the time spent in the one it leaves.
    fn transition(&mut self, idx: usize, ts: i64, derived: &'static str, explicit: Option<String>) {
        let t = &mut self.tasks[idx];
        t.last_ts = t.last_ts.max(ts);
        if t.terminal {
            return;
        }
        let next: String = explicit.clone().unwrap_or_else(|| derived.to_string());
        let spent = (ts - t.since).max(0);
        let left = t.explicit.clone().unwrap_or_else(|| t.state.to_string());
        *t.dwell.entry(left.clone()).or_default() += spent;
        let was_working = left == WORKING || left == "claimed";
        if was_working && let Some(a) = t.ask.clone() {
            let f = self.asks.entry(a).or_default();
            if f.working.len() < INTERVALS_MAX {
                f.working.push((t.since, ts));
            } else {
                f.intervals_over += 1;
            }
        }
        t.since = ts;
        if explicit.is_some() {
            t.explicit = explicit;
        } else {
            t.explicit = None;
            t.state = derived;
        }
        if TERMINAL.contains(&next.as_str()) {
            t.terminal = true;
            if next == "done" {
                let label = t.label.clone().unwrap_or_else(|| "unlabelled".to_string());
                let claims: Vec<(String, i64)> = t.claims.iter().map(|(a, c)| (a.clone(), *c)).collect();
                for (agent, claimed) in claims {
                    self.agents
                        .entry(agent)
                        .or_default()
                        .claim_to_done
                        .entry(label.clone())
                        .or_default()
                        .add((ts - claimed).max(0), &mut self.excluded);
                }
            }
            if let Some(a) = self.tasks[idx].ask.clone() {
                self.asks.entry(a).or_default().done = next == "done";
            }
        }
    }

    /// The flow at `now`.
    pub fn view(&self, now: i64) -> FlowView {
        let mut open_by_agent: BTreeMap<&str, u64> = BTreeMap::new();
        let mut rows: Vec<TaskRow> = Vec::with_capacity(self.tasks.len().min(TASK_ROWS * 2));
        for t in &self.tasks {
            if !t.terminal
                && let Some(o) = t.owner.as_deref()
            {
                *open_by_agent.entry(o).or_default() += 1;
            }
            rows.push(self.row(t, now));
        }
        let tasks_total = rows.len() as u64;
        let tasks_open = self.tasks.iter().filter(|t| !t.terminal).count() as u64;
        // Open work first, then the most recent.
        rows.sort_by(|a, b| a.closed.cmp(&b.closed).then(b.last_ts.cmp(&a.last_ts)));
        rows.truncate(TASK_ROWS);

        let agents = self
            .agents
            .iter()
            .map(|(name, a)| {
                let open = open_by_agent.get(name.as_str()).copied().unwrap_or(0);
                let idle_s = a.last_ts.map(|t| (now - t).max(0));
                AgentRow {
                    agent: name.clone(),
                    open_txns: open,
                    queue_depth: a.queue,
                    last_activity: a.last_ts,
                    idle_s,
                    idle_with_work: (open > 0 || a.queue > 0) && idle_s.is_some_and(|s| s >= IDLE_S),
                    claim_to_done: a
                        .claim_to_done
                        .iter()
                        .map(|(label, s)| (label.clone(), series_view(s)))
                        .collect(),
                }
            })
            .collect();
        let presence = self.presence(now);
        let handoffs = self
            .handoffs
            .iter()
            .map(|((from, to), s)| HandoffRow {
                from: from.clone(),
                to: to.clone(),
                gap: series_view(s),
            })
            .collect();
        let asks = self.asks.iter().map(|(a, f)| ask_row(a, f, now)).collect();
        FlowView {
            as_of_ts: self.last_ts,
            as_of_index: self.last_index,
            entries: self.entries,
            tasks_total,
            tasks_open,
            tasks: rows,
            agents,
            presence,
            handoffs,
            asks,
            excluded: self.excluded.clone(),
        }
    }

    /// One presence row per agent seen, from the ledger alone.
    fn presence(&self, now: i64) -> Vec<PresenceRow> {
        // Oldest unacked message to each agent, and orders to it still without a reply.
        let mut oldest: BTreeMap<&str, i64> = BTreeMap::new();
        for m in self.msgs.values() {
            let o = oldest.entry(m.to.as_str()).or_insert(m.sent);
            *o = (*o).min(m.sent);
        }
        let mut orders: BTreeMap<&str, u64> = BTreeMap::new();
        for t in self.tasks.iter().filter(|t| !t.terminal) {
            if let Some((_, to, _)) = t.pending.as_ref() {
                *orders.entry(to.as_str()).or_default() += 1;
            }
        }
        let mut names: Vec<&str> = self.seen.keys().map(String::as_str).collect();
        names.extend(
            self.agents
                .keys()
                .map(String::as_str)
                .filter(|n| !self.seen.contains_key(*n)),
        );
        names.retain(|n| !n.starts_with('('));
        names
            .into_iter()
            .map(|name| {
                let age = self.seen.get(name).map(|t| (now - t).max(0));
                PresenceRow {
                    agent: name.to_string(),
                    state: presence_state(age),
                    last_event_age_s: age,
                    ack_lag_s: oldest.get(name).map(|t| (now - t).max(0)),
                    open_orders: orders.get(name).copied().unwrap_or(0),
                    pane: PANE_UNKNOWN,
                    source: "ledger",
                }
            })
            .collect()
    }

    fn row(&self, t: &Task, now: i64) -> TaskRow {
        let state = t.explicit.clone().unwrap_or_else(|| t.state.to_string());
        let mut dwell = t.dwell.clone();
        if !t.terminal {
            *dwell.entry(state.clone()).or_default() += (now - t.since).max(0);
        }
        TaskRow {
            txn: t.key.clone(),
            ask: t.ask.clone(),
            class: t.class.clone(),
            label: t.label.clone(),
            area: t.area.clone(),
            step: t.step.clone(),
            closed: t.terminal,
            state,
            owner: t.owner.clone(),
            first_ts: t.first_ts,
            last_ts: t.last_ts,
            sends: t.sends,
            dwell_s: dwell,
        }
    }
}

/// What the console cannot read: the agent-doctor's pane states (at-prompt, quota, logged-out).
/// No status of the agent-doctor is readable by the console, so they are said as UNKNOWN.
const PANE_UNKNOWN: &str = "UNKNOWN";

/// LIVE under 30 min since the last event; QUIET from 30 min to 4 h inclusive; SILENT over 4 h;
/// UNSEEN when the ledger shows no event by the agent (not measured, never LIVE).
pub fn presence_state(age_s: Option<i64>) -> &'static str {
    match age_s {
        None => "UNSEEN",
        Some(a) if a < LIVE_S => "LIVE",
        Some(a) if a <= QUIET_S => "QUIET",
        Some(_) => "SILENT",
    }
}

fn series_view(s: &Series) -> SeriesView {
    SeriesView {
        n: s.count,
        p50_s: pct(&s.samples, 50),
        p90_s: pct(&s.samples, 90),
        max_s: (s.count > 0).then_some(s.max),
    }
}

/// Union length of intervals clipped to `[from, to]`.
fn union_len(iv: &[(i64, i64)], from: i64, to: i64) -> i64 {
    let mut v: Vec<(i64, i64)> = iv
        .iter()
        .map(|&(a, b)| (a.max(from), b.min(to)))
        .filter(|&(a, b)| b > a)
        .collect();
    v.sort_unstable();
    let mut total = 0;
    let mut cur: Option<(i64, i64)> = None;
    for (a, b) in v {
        match cur {
            Some((ca, cb)) if a <= cb => cur = Some((ca, cb.max(b))),
            Some((ca, cb)) => {
                total += cb - ca;
                cur = Some((a, b));
            }
            None => cur = Some((a, b)),
        }
    }
    if let Some((ca, cb)) = cur {
        total += cb - ca;
    }
    total
}

fn ask_row(ask: &str, f: &AskFlow, now: i64) -> AskRow {
    let end = if f.done { f.last_ts } else { now.max(f.last_ts) };
    let span = (end - f.first_ts).max(0);
    let working = union_len(&f.working, f.first_ts, end);
    let waiting = span - working;
    AskRow {
        ask: ask.to_string(),
        tasks: f.tasks,
        done: f.done,
        first_ts: f.first_ts,
        last_ts: f.last_ts,
        span_s: span,
        working_s: working,
        waiting_s: waiting,
        waiting_share: (span > 0).then_some(waiting as f64 / span as f64),
        intervals_over: f.intervals_over,
    }
}

#[derive(Serialize)]
pub struct SeriesView {
    pub n: u64,
    pub p50_s: Option<i64>,
    pub p90_s: Option<i64>,
    pub max_s: Option<i64>,
}

#[derive(Serialize)]
pub struct TaskRow {
    pub txn: String,
    pub ask: Option<String>,
    pub class: Option<String>,
    pub label: Option<String>,
    pub area: Option<String>,
    pub step: Option<String>,
    pub closed: bool,
    pub state: String,
    pub owner: Option<String>,
    pub first_ts: i64,
    pub last_ts: i64,
    pub sends: u64,
    pub dwell_s: BTreeMap<String, i64>,
}

#[derive(Serialize)]
pub struct AgentRow {
    pub agent: String,
    pub open_txns: u64,
    pub queue_depth: u64,
    pub last_activity: Option<i64>,
    pub idle_s: Option<i64>,
    pub idle_with_work: bool,
    /// Seconds from the agent's first ack (the claim) to the task's `state:done`, by label.
    pub claim_to_done: BTreeMap<String, SeriesView>,
}

/// Presence of one agent, derived from the ledger alone (A-243 P2a).
#[derive(Serialize)]
pub struct PresenceRow {
    pub agent: String,
    /// LIVE, QUIET, SILENT or UNSEEN.
    pub state: &'static str,
    /// Seconds since the agent's newest ledger event of any kind; null when none was seen.
    pub last_event_age_s: Option<i64>,
    /// Seconds the oldest message to the agent has waited unacked; null when none is waiting.
    pub ack_lag_s: Option<i64>,
    /// Open tasks whose latest send to the agent has had no reply from it.
    pub open_orders: u64,
    /// at-prompt, quota or logged-out: not readable by the console, so always UNKNOWN.
    pub pane: &'static str,
    pub source: &'static str,
}

#[derive(Serialize)]
pub struct HandoffRow {
    pub from: String,
    pub to: String,
    /// From the sender's last message to the recipient's first action.
    pub gap: SeriesView,
}

#[derive(Serialize)]
pub struct AskRow {
    pub ask: String,
    pub tasks: u64,
    pub done: bool,
    pub first_ts: i64,
    pub last_ts: i64,
    pub span_s: i64,
    /// Time inside the span when at least one task of the ask was being worked.
    pub working_s: i64,
    pub waiting_s: i64,
    pub waiting_share: Option<f64>,
    pub intervals_over: u64,
}

#[derive(Serialize)]
pub struct FlowView {
    pub as_of_ts: Option<i64>,
    pub as_of_index: Option<u64>,
    pub entries: u64,
    pub tasks_total: u64,
    pub tasks_open: u64,
    pub tasks: Vec<TaskRow>,
    pub agents: Vec<AgentRow>,
    pub presence: Vec<PresenceRow>,
    pub handoffs: Vec<HandoffRow>,
    pub asks: Vec<AskRow>,
    pub excluded: Excluded,
}

fn hours(s: i64) -> String {
    format!("{:.1}h", s as f64 / 3600.0)
}

fn opt(v: Option<i64>) -> String {
    v.map_or("-".to_string(), hours)
}

impl FlowView {
    /// A short text view: the open tasks, the agents with work, the slowest hand-offs and the asks.
    pub fn text(&self) -> String {
        let mut o = String::new();
        o.push_str(&format!(
            "flow: {} entries, {} tasks ({} open); as of index {}\n",
            self.entries,
            self.tasks_total,
            self.tasks_open,
            self.as_of_index.map_or("-".to_string(), |i| i.to_string())
        ));
        o.push_str("\nAGENTS (open txns, queue, idle, claim->done p50/p90 by label)\n");
        for a in &self.agents {
            if a.open_txns == 0 && a.queue_depth == 0 {
                continue;
            }
            let cd: Vec<String> = a
                .claim_to_done
                .iter()
                .map(|(l, s)| format!("{l} {}/{}", opt(s.p50_s), opt(s.p90_s)))
                .collect();
            o.push_str(&format!(
                "  {:<14} open {:>3} queue {:>3} idle {:>7}{}  {}\n",
                a.agent,
                a.open_txns,
                a.queue_depth,
                opt(a.idle_s),
                if a.idle_with_work { " IDLE-WITH-WORK" } else { "" },
                cd.join(", ")
            ));
        }
        o.push_str("\nPRESENCE (state, last event age, ack lag, open orders; pane states UNKNOWN: no agent-doctor status is readable here)\n");
        for p in &self.presence {
            o.push_str(&format!(
                "  {:<14} {:<6} last {:>9} ack-lag {:>6} orders {:>3}\n",
                p.agent,
                p.state,
                p.last_event_age_s.map_or("-".to_string(), |s| format!("{}m", s / 60)),
                p.ack_lag_s.map_or("-".to_string(), |s| format!("{}m", s / 60)),
                p.open_orders
            ));
        }
        o.push_str("\nHAND-OFFS (sender -> recipient first action; p50/p90/max)\n");
        let mut h: Vec<&HandoffRow> = self.handoffs.iter().collect();
        h.sort_by_key(|r| std::cmp::Reverse(r.gap.p90_s));
        for r in h.iter().take(10) {
            o.push_str(&format!(
                "  {:<12} -> {:<12} n {:>4}  {} / {} / {}\n",
                r.from,
                r.to,
                r.gap.n,
                opt(r.gap.p50_s),
                opt(r.gap.p90_s),
                opt(r.gap.max_s)
            ));
        }
        o.push_str("\nASKS (span, working, waiting share)\n");
        for a in &self.asks {
            o.push_str(&format!(
                "  {:<8} {:>3} tasks  span {:>7}  working {:>7}  waiting {:>7} {}{}\n",
                a.ask,
                a.tasks,
                hours(a.span_s),
                hours(a.working_s),
                hours(a.waiting_s),
                a.waiting_share
                    .map_or("-".to_string(), |s| format!("{:.0}%", s * 100.0)),
                if a.done { "" } else { "  (open)" }
            ));
        }
        o.push_str("\nOPEN TASKS (newest first)\n");
        for t in self.tasks.iter().filter(|t| !t.closed).take(15) {
            o.push_str(&format!(
                "  {:<22} {:<8} owner {:<12} {} {}\n",
                t.txn,
                t.state,
                t.owner.as_deref().unwrap_or("-"),
                t.ask.as_deref().unwrap_or(""),
                t.class.as_deref().unwrap_or("")
            ));
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn ent(
        index: u64,
        ev: &str,
        ts: i64,
        actor: &str,
        peer: &str,
        txn: Option<&str>,
        msg: &str,
        labels: &[&str],
    ) -> EntryView {
        EntryView {
            index,
            verified: true,
            ev: Some(ev.into()),
            ts: Some(ts),
            actor: Some(actor.into()),
            peer: Some(peer.into()),
            txn: txn.map(str::to_string),
            msg: Some(msg.into()),
            outcome: Some("ok".into()),
            labels: labels.iter().map(|s| s.to_string()).collect(),
            ..EntryView::default()
        }
    }

    const H: i64 = 3600;

    /// a -> b at 0; b picks up at 1h and acks at 2h; b -> c at 5h; c acks at 9h; c finishes at 10h.
    fn chain() -> Flow {
        let mut f = Flow::default();
        let l = ["ask:A-100", "label:build"];
        f.entry(&ent(0, "send", 0, "a", "inbox:b", Some("t1"), "m1", &l));
        f.entry(&ent(1, "deliver", H, "b", "inbox:b", Some("t1"), "m1", &[]));
        f.entry(&ent(2, "ack", 2 * H, "b", "inbox:b", Some("t1"), "m1", &[]));
        f.entry(&ent(3, "send", 5 * H, "b", "inbox:c", Some("t1"), "m2", &[]));
        f.entry(&ent(4, "ack", 9 * H, "c", "inbox:c", Some("t1"), "m2", &[]));
        f.entry(&ent(
            5,
            "send",
            10 * H,
            "c",
            "inbox:a",
            Some("t1"),
            "m3",
            &["state:done"],
        ));
        f
    }

    #[test]
    fn dwell_and_ask_split_working_from_waiting() {
        let v = chain().view(11 * H);
        let t = &v.tasks[0];
        assert!(t.closed);
        assert_eq!(t.dwell_s.get("working"), Some(&(3 * H + H)));
        let a = &v.asks[0];
        assert_eq!(a.ask, "A-100");
        assert_eq!(a.span_s, 10 * H);
        assert_eq!(a.working_s, 3 * H + H);
        assert_eq!(a.waiting_s, 6 * H);
    }

    #[test]
    fn handoff_gap_is_last_send_to_first_action() {
        let v = chain().view(11 * H);
        let ab = v.handoffs.iter().find(|h| h.from == "a" && h.to == "b").expect("a->b");
        assert_eq!(ab.gap.p50_s, Some(2 * H));
        let bc = v.handoffs.iter().find(|h| h.from == "b" && h.to == "c").expect("b->c");
        assert_eq!(bc.gap.p50_s, Some(4 * H));
    }

    #[test]
    fn claim_to_done_is_by_label_and_not_measured_is_null() {
        let v = chain().view(11 * H);
        let c = v.agents.iter().find(|a| a.agent == "c").expect("c");
        assert_eq!(c.claim_to_done["build"].p50_s, Some(H));
        let a = v.agents.iter().find(|a| a.agent == "a").expect("a");
        assert!(a.claim_to_done.is_empty());
        assert_eq!(pct(&[], 50), None);
    }

    #[test]
    fn queue_depth_counts_unacked_and_idle_with_work_needs_silence() {
        let mut f = Flow::default();
        f.entry(&ent(0, "send", 0, "a", "inbox:b", Some("t"), "m1", &[]));
        let v = f.view(IDLE_S + 10);
        let b = v.agents.iter().find(|a| a.agent == "b").expect("b");
        assert_eq!(b.queue_depth, 1);
        assert_eq!(b.open_txns, 1);
        assert_eq!(b.last_activity, None);
        f.entry(&ent(1, "ack", 20, "b", "inbox:b", Some("t"), "m1", &[]));
        let v = f.view(20);
        let b = v.agents.iter().find(|a| a.agent == "b").expect("b");
        assert_eq!(b.queue_depth, 0);
        assert!(!b.idle_with_work);
    }

    #[test]
    fn no_txn_groups_by_pair_and_smoke_is_excluded() {
        let mut f = Flow::default();
        f.entry(&ent(0, "send", 0, "a", "inbox:b", None, "m1", &[]));
        f.entry(&ent(1, "send", 5, "b", "inbox:a", None, "m2", &[]));
        f.entry(&ent(2, "send", 6, "smoke-x", "inbox:a", None, "m3", &[]));
        let v = f.view(10);
        assert_eq!(v.tasks_total, 1, "one conversation for the pair");
        assert_eq!(v.excluded.smoke, 1);
    }

    #[test]
    fn a_lifecycle_entry_with_no_send_is_counted_not_guessed() {
        let mut f = Flow::default();
        f.entry(&ent(0, "ack", 0, "b", "inbox:b", None, "unknown", &[]));
        let v = f.view(1);
        assert_eq!(v.tasks_total, 0);
        assert_eq!(v.excluded.unattributed, 1);
    }

    fn presence_of<'a>(v: &'a FlowView, name: &str) -> &'a PresenceRow {
        v.presence.iter().find(|p| p.agent == name).expect("presence row")
    }

    #[test]
    fn presence_state_boundaries() {
        assert_eq!(presence_state(None), "UNSEEN");
        assert_eq!(presence_state(Some(0)), "LIVE");
        assert_eq!(presence_state(Some(LIVE_S - 1)), "LIVE");
        assert_eq!(presence_state(Some(LIVE_S)), "QUIET", "exactly 30 min is QUIET");
        assert_eq!(presence_state(Some(QUIET_S)), "QUIET", "exactly 4 h is QUIET");
        assert_eq!(presence_state(Some(QUIET_S + 1)), "SILENT");
    }

    #[test]
    fn presence_uses_any_event_and_the_view_clock() {
        let mut f = Flow::default();
        f.entry(&ent(0, "register", 100, "b", "", None, "", &[]));
        for (now, want) in [
            (100 + LIVE_S - 1, "LIVE"),
            (100 + LIVE_S, "QUIET"),
            (100 + QUIET_S, "QUIET"),
            (100 + QUIET_S + 1, "SILENT"),
        ] {
            let v = f.view(now);
            assert_eq!(presence_of(&v, "b").state, want, "now {now}");
            assert_eq!(presence_of(&v, "b").last_event_age_s, Some(now - 100));
        }
        let v = f.view(200);
        let p = presence_of(&v, "b");
        assert_eq!(
            (p.pane, p.source, p.open_orders, p.ack_lag_s),
            ("UNKNOWN", "ledger", 0, None)
        );
    }

    #[test]
    fn ack_lag_and_open_orders_count_until_the_recipient_acts() {
        let mut f = Flow::default();
        f.entry(&ent(0, "send", 0, "a", "inbox:b", Some("t1"), "m1", &[]));
        f.entry(&ent(1, "send", 60, "a", "inbox:b", Some("t2"), "m2", &[]));
        let v = f.view(600);
        let b = presence_of(&v, "b");
        assert_eq!(b.state, "UNSEEN", "b has done nothing");
        assert_eq!(b.last_event_age_s, None);
        assert_eq!(b.ack_lag_s, Some(600), "the oldest unacked message");
        assert_eq!(b.open_orders, 2);
        f.entry(&ent(2, "ack", 700, "b", "inbox:b", Some("t1"), "m1", &[]));
        let v = f.view(800);
        let b = presence_of(&v, "b");
        assert_eq!(b.ack_lag_s, Some(740), "m2 is now the oldest");
        assert_eq!(b.open_orders, 1);
        assert_eq!(b.state, "LIVE");
    }

    #[test]
    fn a_closed_task_is_no_open_order_and_smoke_has_no_row() {
        let mut f = chain();
        f.entry(&ent(9, "send", 11 * H, "smoke-x", "inbox:a", None, "m9", &[]));
        let v = f.view(12 * H);
        assert_eq!(presence_of(&v, "a").open_orders, 0);
        assert!(v.presence.iter().all(|p| !p.agent.starts_with("smoke-")));
        assert!(v.text().contains("PRESENCE"));
    }

    #[test]
    fn union_len_merges_overlap() {
        assert_eq!(union_len(&[(0, 10), (5, 15), (20, 25)], 0, 100), 20);
        assert_eq!(union_len(&[(0, 10)], 5, 8), 3);
    }

    #[test]
    fn the_view_never_carries_a_body_field() {
        let s = serde_json::to_string(&chain().view(11 * H)).expect("json");
        assert!(!s.contains("\"body\""));
    }
}
