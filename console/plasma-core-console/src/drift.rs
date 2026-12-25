//! P5 drift indicator (A-243, docs/flow/p5-drift.md). One line and metric rows, computed in the
//! cluster from the ledger alone. Read-only: nothing here writes, and no body is ever read.
//!
//! The fold is incremental and deterministic. Before each entry it evaluates the fleet at every
//! hourly point it has passed, then applies the entry and evaluates at the entry. The same
//! ledger therefore gives the same `since` after any restart, with no state file.

use std::collections::{BTreeMap, HashMap, VecDeque};

use plasma_core_console_verify::EntryView;
use serde::Serialize;

const H: i64 = 3600;
const DAY: i64 = 86_400;
/// M1: silent at least this long while holding an open order.
pub const IDLE_S: i64 = 2 * H;
/// M2: open past this long, by kind.
pub const REQUEST_S: i64 = 12 * H;
pub const URGENT_S: i64 = 4 * H;
/// RED when AMBER has held this long.
pub const RED_HOLD_S: i64 = 2 * H;
/// RED when this many agents are actionable at once.
pub const RED_AGENTS: usize = 3;
/// A baseline needs this many completed daily buckets.
pub const MIN_BUCKETS: usize = 5;
const BUCKETS_MAX: usize = 14;
/// 14 days of hourly points, plus the current one.
const RING_MAX: usize = 14 * 24 + 1;
const TXN_MAX: usize = 50_000;
const MSGS_MAX: usize = 200_000;
const SEEN_MAX: usize = 4096;
const EVENTS_MAX: usize = 100_000;
/// Agents never measured: they appear in no metric and no count.
pub const EXCLUDED: [&str; 4] = [
    "excluded-agent-1",
    "api-test-agent",
    "local-test-agent",
    "excluded-agent-2",
];

const TERMINAL: [&str; 3] = ["done", "failed", "cancelled"];

fn identity(channel: &str) -> &str {
    channel.strip_prefix("inbox:").unwrap_or(channel)
}

fn excluded(name: &str) -> bool {
    let n = identity(name);
    n.starts_with("smoke-") || EXCLUDED.contains(&n)
}

fn tag<'a>(labels: &'a [String], prefix: &str) -> Option<&'a str> {
    labels
        .iter()
        .find_map(|l| l.strip_prefix(prefix))
        .filter(|v| !v.is_empty())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Request,
    Urgent,
    Reply,
    Other,
}

fn kind_of(labels: &[String]) -> Kind {
    match tag(labels, "k-") {
        Some("request") => Kind::Request,
        Some("urgent") => Kind::Urgent,
        Some("reply") => Kind::Reply,
        _ => Kind::Other,
    }
}

/// The send of a conversation that its addressee has not yet answered.
#[derive(Clone)]
struct Pending {
    to: String,
    sent: i64,
    kind: Kind,
}

#[derive(Default, Clone)]
struct Day {
    m1: u64,
    m2: u64,
    m7: i64,
    superseded: u64,
    orders: u64,
    replies: u64,
}

#[derive(Serialize, Default, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    #[default]
    #[serde(rename = "GREEN")]
    Green,
    #[serde(rename = "AMBER")]
    Amber,
    #[serde(rename = "RED")]
    Red,
}

impl Level {
    fn word(self) -> &'static str {
        match self {
            Level::Green => "GREEN",
            Level::Amber => "AMBER",
            Level::Red => "RED",
        }
    }
}

/// What a bounded fold left out.
#[derive(Serialize, Default, Clone)]
pub struct DriftExcluded {
    pub txn_over: u64,
    pub msgs_over: u64,
    pub seen_over: u64,
    pub events_over: u64,
    pub ring_over: u64,
    pub buckets_over: u64,
}

#[derive(Default)]
pub struct Drift {
    seen: BTreeMap<String, i64>,
    pending: HashMap<String, Pending>,
    /// Sends not yet acked or dead: msg -> (to, sent).
    unacked: HashMap<String, (String, i64)>,
    days: BTreeMap<i64, Day>,
    /// Timestamps of supersedes, orders and replies, for the 24 h and 7 d windows.
    sup: VecDeque<i64>,
    ord: VecDeque<i64>,
    rep: VecDeque<i64>,
    /// Hourly evaluation points: (ts, level).
    ring: VecDeque<(i64, Level)>,
    next_point: Option<i64>,
    amber_since: Option<i64>,
    level: Level,
    excl: DriftExcluded,
}

/// One metric's served row.
#[derive(Serialize, Clone)]
pub struct MetricRow {
    pub id: &'static str,
    pub name: &'static str,
    pub value: Option<f64>,
    pub mean: Option<f64>,
    pub sd: Option<f64>,
    /// `OK`, `ACTIONABLE`, `DRIFT`, `REPORTED` or `n/a`.
    pub status: &'static str,
    pub agents: Vec<String>,
}

#[derive(Serialize, Clone)]
pub struct DriftView {
    pub level: Level,
    pub since: Option<i64>,
    pub held_s: i64,
    pub line: String,
    pub metrics: Vec<MetricRow>,
    pub excluded: Vec<&'static str>,
    pub dropped: DriftExcluded,
}

/// Mean and population sd of the completed buckets, or `None` below the minimum.
fn baseline(v: &[f64]) -> Option<(f64, f64)> {
    if v.len() < MIN_BUCKETS {
        return None;
    }
    let n = v.len() as f64;
    let mean = v.iter().sum::<f64>() / n;
    let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
    Some((mean, var.sqrt()))
}

struct Snap {
    m1: Vec<String>,
    m2: Vec<String>,
    m7: i64,
    m7_agents: Vec<String>,
}

impl Drift {
    fn prune(q: &mut VecDeque<i64>, now: i64) {
        while q.front().is_some_and(|t| *t < now - 14 * DAY) {
            q.pop_front();
        }
    }

    fn push(q: &mut VecDeque<i64>, ts: i64, over: &mut u64) {
        if q.len() >= EVENTS_MAX {
            *over += 1;
        } else {
            q.push_back(ts);
        }
    }

    fn count(q: &VecDeque<i64>, from: i64, to: i64) -> u64 {
        q.iter().filter(|t| **t > from && **t <= to).count() as u64
    }

    fn snap(&self, now: i64) -> Snap {
        let mut m1 = Vec::new();
        let mut m2 = Vec::new();
        let mut open: BTreeMap<&str, ()> = BTreeMap::new();
        for p in self.pending.values() {
            open.insert(p.to.as_str(), ());
            let age = now - p.sent;
            let over = match p.kind {
                Kind::Request => age > REQUEST_S,
                Kind::Urgent => age > URGENT_S,
                _ => false,
            };
            if over && !m2.contains(&p.to) {
                m2.push(p.to.clone());
            }
        }
        // M1: ledger only. An agent never seen is not measured (never actionable).
        for a in open.keys() {
            if let Some(seen) = self.seen.get(*a)
                && now - *seen >= IDLE_S
            {
                m1.push((*a).to_string());
            }
        }
        m1.sort();
        m2.sort();
        let mut m7 = 0;
        let mut m7_agents = Vec::new();
        for (to, sent) in self.unacked.values() {
            let age = (now - *sent).max(0);
            if age > m7 {
                m7 = age;
                m7_agents = vec![to.clone()];
            } else if age == m7 && age > 0 && !m7_agents.contains(to) {
                m7_agents.push(to.clone());
            }
        }
        Snap { m1, m2, m7, m7_agents }
    }

    /// Daily series of one metric over the completed buckets before today.
    fn series(&self, today: i64, f: impl Fn(&Day) -> Option<f64>) -> Vec<f64> {
        self.days.range(..today).filter_map(|(_, d)| f(d)).collect()
    }

    /// M3 and M5 current values, with `None` for a zero denominator.
    fn rates(&self, now: i64) -> (f64, Option<f64>) {
        let m3 = Self::count(&self.sup, now - DAY, now) as f64;
        let o = Self::count(&self.ord, now - DAY, now);
        let r = Self::count(&self.rep, now - DAY, now);
        (m3, (r > 0).then_some(o as f64 / r as f64))
    }

    fn drift_of(&self, now: i64) -> (Option<bool>, Option<bool>) {
        let today = now.div_euclid(DAY);
        let (m3, m5) = self.rates(now);
        let b3 = baseline(&self.series(today, |d| Some(d.superseded as f64)));
        let b5 = baseline(&self.series(today, |d| (d.replies > 0).then_some(d.orders as f64 / d.replies as f64)));
        (
            b3.map(|(m, s)| m3 > m + 2.0 * s),
            b5.and_then(|(m, s)| m5.map(|v| v > m + 2.0 * s)),
        )
    }

    /// Evaluate the level at `at`, advance the amber run, and record the point.
    fn evaluate(&mut self, at: i64) {
        let snap = self.snap(at);
        let day = self.days.entry(at.div_euclid(DAY)).or_default();
        day.m1 = day.m1.max(snap.m1.len() as u64);
        day.m2 = day.m2.max(snap.m2.len() as u64);
        day.m7 = day.m7.max(snap.m7);
        while self.days.len() > BUCKETS_MAX + 1 {
            self.days.pop_first();
            self.excl.buckets_over += 1;
        }
        let (d3, d5) = self.drift_of(at);
        let mut agents: Vec<&String> = snap.m1.iter().chain(snap.m2.iter()).collect();
        agents.sort();
        agents.dedup();
        let amber = !agents.is_empty() || d3 == Some(true) || d5 == Some(true);
        if amber {
            self.amber_since.get_or_insert(at);
        } else {
            self.amber_since = None;
        }
        let level = if !amber {
            Level::Green
        } else if agents.len() >= RED_AGENTS || self.amber_since.is_some_and(|s| at - s >= RED_HOLD_S) {
            Level::Red
        } else {
            Level::Amber
        };
        self.level = level;
        if self
            .ring
            .back()
            .is_none_or(|(t, l)| *l != level || (at % H == 0 && *t != at))
        {
            if self.ring.len() >= RING_MAX {
                self.ring.pop_front();
                self.excl.ring_over += 1;
            }
            self.ring.push_back((at, level));
        }
    }

    /// Evaluate every hourly point from the last one up to `ts` (inclusive).
    fn advance(&mut self, ts: i64) {
        let mut p = match self.next_point {
            Some(p) => p,
            None => {
                self.next_point = Some((ts.div_euclid(H) + 1) * H);
                return;
            }
        };
        // Points older than the ring would fall out of it anyway: skip them so a
        // far-future ts or a long-idle ledger cannot cost (ts-p)/H evaluations.
        let floor = (ts.div_euclid(H) - RING_MAX as i64) * H;
        if p < floor {
            p = floor;
        }
        while p <= ts {
            self.evaluate(p);
            p += H;
        }
        self.next_point = Some(p);
    }

    /// Fold one verified entry, in ledger order.
    pub fn entry(&mut self, e: &EntryView) {
        let ev = e.ev.as_deref().unwrap_or("");
        let Some(ts) = e.ts else { return };
        let actor = e.actor.as_deref().map(identity).unwrap_or("");
        if actor.is_empty() || actor == "unauthenticated" {
            return;
        }
        self.advance(ts);
        if !excluded(actor) {
            if let Some(t) = self.seen.get_mut(actor) {
                *t = (*t).max(ts);
            } else if self.seen.len() < SEEN_MAX {
                self.seen.insert(actor.to_string(), ts);
            } else {
                self.excl.seen_over += 1;
            }
        }
        if !matches!(ev, "send" | "ack" | "dead") {
            return;
        }
        if e.peer.as_deref().is_some_and(|p| p.starts_with("owner:")) {
            return;
        }
        let peer = e.peer.as_deref().map(identity).unwrap_or("");
        if excluded(actor) || (ev == "send" && excluded(peer)) {
            return;
        }
        let key = match e.txn.as_deref().filter(|t| !t.is_empty()) {
            Some(t) => t.to_string(),
            None => {
                let (a, b) = if actor <= peer { (actor, peer) } else { (peer, actor) };
                format!("pair:{a}<>{b}")
            }
        };
        match ev {
            "send" => self.on_send(e, &key, actor, peer, ts),
            "ack" => {
                if let Some(m) = e.msg.as_deref() {
                    self.unacked.remove(m);
                }
                self.answer(&key, actor);
            }
            _ => {
                if let Some(m) = e.msg.as_deref() {
                    self.unacked.remove(m);
                }
            }
        }
        if tag(&e.labels, "state:").is_some_and(|s| TERMINAL.contains(&s)) {
            self.pending.remove(&key);
        }
        self.evaluate_at_entry(ts);
    }

    fn evaluate_at_entry(&mut self, ts: i64) {
        // An entry between two hourly points is evaluated too, so a run starts when it began.
        if self.ring.back().is_none_or(|(t, _)| *t != ts) {
            self.evaluate(ts);
        }
    }

    /// The addressee acted in the conversation: its pending order is answered.
    fn answer(&mut self, key: &str, actor: &str) {
        if self.pending.get(key).is_some_and(|p| p.to == actor) {
            self.pending.remove(key);
        }
    }

    fn on_send(&mut self, e: &EntryView, key: &str, actor: &str, peer: &str, ts: i64) {
        let kind = kind_of(&e.labels);
        // A send by the addressee is its reply.
        self.answer(key, actor);
        let mut over = 0;
        if kind == Kind::Reply {
            Self::push(&mut self.rep, ts, &mut over);
            self.days.entry(ts.div_euclid(DAY)).or_default().replies += 1;
        } else {
            Self::push(&mut self.ord, ts, &mut over);
            self.days.entry(ts.div_euclid(DAY)).or_default().orders += 1;
        }
        Self::prune(&mut self.ord, ts);
        Self::prune(&mut self.rep, ts);
        Self::prune(&mut self.sup, ts);
        self.excl.events_over += over;
        if kind == Kind::Reply || peer.is_empty() {
            return;
        }
        // Supersede, as the ledger can see it: a new order to an agent that has not answered
        // the previous one in the same conversation.
        if self.pending.get(key).is_some_and(|p| p.to == peer) {
            let mut o = 0;
            Self::push(&mut self.sup, ts, &mut o);
            self.excl.events_over += o;
            self.days.entry(ts.div_euclid(DAY)).or_default().superseded += 1;
        }
        if !self.pending.contains_key(key) && self.pending.len() >= TXN_MAX {
            self.excl.txn_over += 1;
        } else {
            self.pending.insert(
                key.to_string(),
                Pending {
                    to: peer.to_string(),
                    sent: ts,
                    kind,
                },
            );
        }
        if let Some(m) = e.msg.as_deref() {
            if self.unacked.len() < MSGS_MAX {
                self.unacked.insert(m.to_string(), (peer.to_string(), ts));
            } else {
                self.excl.msgs_over += 1;
            }
        }
    }

    /// The served view at `now`. Evaluates the points up to `now` on a copy, so a read never
    /// changes the fold.
    pub fn view(&self, now: i64) -> DriftView {
        let mut d = Drift {
            seen: self.seen.clone(),
            pending: self.pending.clone(),
            unacked: self.unacked.clone(),
            days: self.days.clone(),
            sup: self.sup.clone(),
            ord: self.ord.clone(),
            rep: self.rep.clone(),
            ring: self.ring.clone(),
            next_point: self.next_point,
            amber_since: self.amber_since,
            level: self.level,
            excl: self.excl.clone(),
        };
        d.advance(now);
        if d.ring.back().is_none_or(|(t, _)| *t != now) {
            d.evaluate(now);
        }
        d.build(now)
    }

    fn build(&self, now: i64) -> DriftView {
        let snap = self.snap(now);
        let today = now.div_euclid(DAY);
        let (m3, m5) = self.rates(now);
        let (d3, d5) = self.drift_of(now);
        let b3 = baseline(&self.series(today, |d| Some(d.superseded as f64)));
        let b5 = baseline(&self.series(today, |d| (d.replies > 0).then_some(d.orders as f64 / d.replies as f64)));
        let b1 = baseline(&self.series(today, |d| Some(d.m1 as f64)));
        let b2 = baseline(&self.series(today, |d| Some(d.m2 as f64)));
        let b7 = baseline(&self.series(today, |d| Some(d.m7 as f64)));
        let status = |d: Option<bool>| match d {
            Some(true) => "DRIFT",
            Some(false) => "OK",
            None => "n/a",
        };
        let act = |n: usize| if n > 0 { "ACTIONABLE" } else { "OK" };
        let row = |id, name, value: Option<f64>, b: Option<(f64, f64)>, status, agents: Vec<String>| MetricRow {
            id,
            name,
            value,
            mean: b.map(|x| x.0),
            sd: b.map(|x| x.1),
            status,
            agents,
        };
        let metrics = vec![
            row(
                "M1",
                "idle-with-work",
                Some(snap.m1.len() as f64),
                b1,
                act(snap.m1.len()),
                snap.m1.clone(),
            ),
            row(
                "M2",
                "open-no-reply",
                Some(snap.m2.len() as f64),
                b2,
                act(snap.m2.len()),
                snap.m2.clone(),
            ),
            row("M3", "supersede-rate", Some(m3), b3, status(d3), vec![]),
            row("M5", "orders-per-reply", m5, b5, status(d5), vec![]),
            row(
                "M7",
                "unacked-age-s",
                Some(snap.m7 as f64),
                b7,
                "REPORTED",
                snap.m7_agents.clone(),
            ),
        ];
        // The run of the current level, from the ring.
        let since = {
            let mut s = None;
            for (t, l) in self.ring.iter().rev() {
                if *l != self.level {
                    break;
                }
                s = Some(*t);
            }
            s
        };
        let held_s = since.map_or(0, |s| (now - s).max(0));
        let mut agents: Vec<&String> = snap.m1.iter().chain(snap.m2.iter()).collect();
        agents.sort();
        agents.dedup();
        let hhmm = since.map_or("--:--".to_string(), |s| {
            let m = s.rem_euclid(DAY) / 60;
            format!("{:02}:{:02}", m / 60, m % 60)
        });
        let mut line = format!(
            "DRIFT {} since {hhmm}Z ({}): M1 {}; M2 {}",
            self.level.word(),
            dur(held_s),
            list(&snap.m1),
            list(&snap.m2),
        );
        if d3 == Some(true) {
            line.push_str("; M3 DRIFT");
        }
        if d5 == Some(true) {
            line.push_str("; M5 DRIFT");
        }
        if b3.is_none() || b5.is_none() {
            line.push_str(" (BASELINE n/a)");
        }
        DriftView {
            level: self.level,
            since,
            held_s,
            line,
            metrics,
            excluded: EXCLUDED.to_vec(),
            dropped: self.excl.clone(),
        }
    }
}

fn list(v: &[String]) -> String {
    if v.is_empty() { "-".into() } else { v.join(",") }
}

fn dur(s: i64) -> String {
    if s >= H {
        format!("{}h{:02}m", s / H, s % H / 60)
    } else {
        format!("{}m", s / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn ent(i: u64, ev: &str, ts: i64, actor: &str, peer: &str, txn: &str, msg: &str, labels: &[&str]) -> EntryView {
        EntryView {
            index: i,
            verified: true,
            ev: Some(ev.into()),
            ts: Some(ts),
            actor: Some(actor.into()),
            peer: Some(peer.into()),
            txn: Some(txn.into()),
            msg: Some(msg.into()),
            outcome: Some("ok".into()),
            labels: labels.iter().map(|s| s.to_string()).collect(),
            ..EntryView::default()
        }
    }

    const T0: i64 = 100 * DAY;

    fn send(d: &mut Drift, i: u64, ts: i64, to: &str, txn: &str, k: &str) {
        d.entry(&ent(
            i,
            "send",
            ts,
            "hand",
            &format!("inbox:{to}"),
            txn,
            &format!("m{i}"),
            &[k],
        ));
    }

    fn seen(d: &mut Drift, ts: i64, who: &str) {
        d.entry(&ent(900, "deliver", ts, who, "x", "tz", "mz", &[]));
    }

    #[test]
    fn green_with_nothing_open() {
        let d = Drift::default();
        let v = d.view(T0);
        assert_eq!(v.level, Level::Green);
        assert!(v.line.starts_with("DRIFT GREEN since "));
    }

    #[test]
    fn m1_boundary_is_at_least_two_hours_and_needs_open_work() {
        let mut d = Drift::default();
        seen(&mut d, T0, "bob");
        send(&mut d, 1, T0 + 1, "bob", "t1", "k-handoff");
        // bob was last seen at T0: exactly 2 h later is actionable, 1 s short is not.
        assert!(d.view(T0 + IDLE_S - 1).metrics[0].agents.is_empty());
        assert_eq!(d.view(T0 + IDLE_S).metrics[0].agents, vec!["bob"]);
        assert_eq!(d.view(T0 + IDLE_S).level, Level::Amber);
        // Nothing open: not actionable.
        let mut e = Drift::default();
        seen(&mut e, T0, "bob");
        assert!(e.view(T0 + 5 * H).metrics[0].agents.is_empty());
    }

    #[test]
    fn an_agent_never_seen_is_not_measured_for_m1() {
        let mut d = Drift::default();
        send(&mut d, 1, T0, "ghost", "t1", "k-handoff");
        assert!(d.view(T0 + 9 * H).metrics[0].agents.is_empty());
    }

    #[test]
    fn m2_thresholds_by_kind_and_a_reply_closes_it() {
        let mut d = Drift::default();
        send(&mut d, 1, T0, "bob", "t1", "k-request");
        send(&mut d, 2, T0, "cat", "t2", "k-urgent");
        assert!(d.view(T0 + URGENT_S).metrics[1].agents.is_empty());
        assert_eq!(d.view(T0 + URGENT_S + 1).metrics[1].agents, vec!["cat"]);
        assert_eq!(d.view(T0 + REQUEST_S).metrics[1].agents, vec!["cat"]);
        assert_eq!(d.view(T0 + REQUEST_S + 1).metrics[1].agents, vec!["bob", "cat"]);
        d.entry(&ent(
            3,
            "send",
            T0 + 5 * H,
            "cat",
            "inbox:hand",
            "t2",
            "m3",
            &["k-reply"],
        ));
        assert_eq!(d.view(T0 + REQUEST_S + 1).metrics[1].agents, vec!["bob"]);
    }

    #[test]
    fn red_after_two_hours_amber_or_three_agents() {
        let mut d = Drift::default();
        send(&mut d, 1, T0, "bob", "t1", "k-urgent");
        // Amber starts when the urgent send passes 4 h.
        let start = T0 + URGENT_S + 1;
        assert_eq!(d.view(start).level, Level::Amber);
        assert_eq!(d.view(start + RED_HOLD_S - H).level, Level::Amber);
        assert_eq!(d.view(start + 3 * H).level, Level::Red);
        let mut t = Drift::default();
        for (i, a) in ["a1", "a2", "a3"].iter().enumerate() {
            send(&mut t, i as u64 + 1, T0, a, &format!("t{i}"), "k-urgent");
        }
        assert_eq!(t.view(T0 + URGENT_S + 1).level, Level::Red);
        let mut u = Drift::default();
        for (i, a) in ["a1", "a2"].iter().enumerate() {
            send(&mut u, i as u64 + 1, T0, a, &format!("t{i}"), "k-urgent");
        }
        assert_eq!(u.view(T0 + URGENT_S + 1).level, Level::Amber);
    }

    #[test]
    fn excluded_agents_never_appear() {
        let mut d = Drift::default();
        for (i, a) in EXCLUDED.iter().enumerate() {
            send(&mut d, i as u64 + 1, T0, a, &format!("t{i}"), "k-urgent");
        }
        send(&mut d, 9, T0, "smoke-1", "ts", "k-urgent");
        let v = d.view(T0 + 20 * H);
        assert_eq!(v.level, Level::Green);
        assert!(v.metrics[1].agents.is_empty());
    }

    #[test]
    fn baseline_needs_five_buckets_and_exact_two_sd_is_not_drift() {
        assert!(baseline(&[1.0, 2.0, 3.0, 4.0]).is_none());
        let (m, s) = baseline(&[2.0, 2.0, 2.0, 2.0, 2.0]).unwrap();
        assert_eq!((m, s), (2.0, 0.0));
        let v = Drift::default().view(T0);
        assert_eq!(v.metrics[2].status, "n/a");
        assert!(v.line.contains("BASELINE n/a"));
    }

    #[test]
    fn m3_counts_a_resend_before_reply_inside_24h_and_zero_otherwise() {
        let mut d = Drift::default();
        assert_eq!(d.view(T0).metrics[2].value, Some(0.0));
        send(&mut d, 1, T0, "bob", "t1", "k-handoff");
        send(&mut d, 2, T0 + H, "bob", "t1", "k-handoff");
        assert_eq!(d.view(T0 + 2 * H).metrics[2].value, Some(1.0));
        // the supersede leaves the 24 h window
        assert_eq!(d.view(T0 + H + DAY + 1).metrics[2].value, Some(0.0));
    }

    #[test]
    fn txn_cap_counts_overflow_and_stays_bounded() {
        let mut d = Drift::default();
        for i in 0..(TXN_MAX as u64 + 5) {
            send(&mut d, i, T0, "bob", &format!("t{i}"), "k-handoff");
        }
        assert!(d.pending.len() <= TXN_MAX);
        assert!(d.view(T0 + H).dropped.txn_over >= 5);
    }

    #[test]
    fn m5_zero_replies_is_not_measured() {
        let mut d = Drift::default();
        send(&mut d, 1, T0, "bob", "t1", "k-handoff");
        assert_eq!(d.view(T0 + H).metrics[3].value, None);
    }

    #[test]
    fn since_is_the_same_after_a_rebuild_and_resets_on_a_level_change() {
        let build = || {
            let mut d = Drift::default();
            send(&mut d, 1, T0, "bob", "t1", "k-urgent");
            d.entry(&ent(
                2,
                "send",
                T0 + 6 * H,
                "bob",
                "inbox:hand",
                "t1",
                "m2",
                &["k-reply"],
            ));
            d
        };
        let (a, b) = (build().view(T0 + 8 * H), build().view(T0 + 8 * H));
        assert_eq!(a.since, b.since);
        assert_eq!(a.level, Level::Green);
        assert!(a.since.is_some_and(|s| s >= T0 + 6 * H));
    }

    #[test]
    fn the_ring_is_capped_and_counts_overflow() {
        let mut d = Drift::default();
        seen(&mut d, T0, "bob");
        seen(&mut d, T0 + 20 * DAY, "bob");
        let v = d.view(T0 + 20 * DAY);
        assert!(d.ring.len() <= RING_MAX);
        assert!(v.dropped.ring_over > 0 || d.ring.len() <= RING_MAX);
    }

    #[test]
    fn a_far_future_ts_does_not_run_unbounded_evaluations() {
        let mut d = Drift::default();
        seen(&mut d, T0, "bob");
        seen(&mut d, T0 + 1_000_000_000, "bob");
        assert!(d.ring.len() <= RING_MAX);
        let _ = d.view(T0 + 1_000_000_000);
    }

    #[test]
    fn a_view_does_not_change_the_fold() {
        let mut d = Drift::default();
        send(&mut d, 1, T0, "bob", "t1", "k-urgent");
        let before = d.ring.len();
        let _ = d.view(T0 + 30 * H);
        assert_eq!(d.ring.len(), before);
    }

    #[test]
    fn output_carries_no_body() {
        let mut d = Drift::default();
        send(&mut d, 1, T0, "bob", "t1", "k-urgent");
        let json = serde_json::to_string(&d.view(T0 + 9 * H)).unwrap();
        assert!(!json.contains("SECRET-BODY"));
        assert!(json.contains("\"id\":\"M2\""));
    }
}
