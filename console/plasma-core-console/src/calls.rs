// SPDX-License-Identifier: AGPL-3.0-only

//! The service-call views: who called which path, what the bus answered, which rule decided,
//! and which writes never finished. Folded from verified `call` entries and nothing else
//! (`docs/a119-contract.md` section 8).
//!
//! Three facts about a `call` entry shape everything here:
//!
//! 1. **One entry is not always one call.** A successful read writes no entry of its own; the
//!    bus writes one entry a minute per (caller, path, rule) with `count` and the label
//!    `fold-60`. Refusals past the tenth identical one in a minute fold the same way. So every
//!    number here adds `count` for a folded entry and 1 for any other.
//! 2. **A write is two entries**, joined by `ref`: the intent (`pending`, `ph-intent`) before
//!    the service is called and the done entry (`ph-done`) after. An intent with no done entry
//!    after [`STUCK_AFTER`] seconds is *stuck*: the service may or may not hold the record.
//! 3. **Only an authenticated caller can write one.** The `actor` is a proven identity, so a
//!    caller is counted without a cap. The *path* of a refused call is still the caller's
//!    choice, so the per-path detail is capped and the totals are not.
//!
//! This module is pure: it sees entry views and a clock, and holds no connection to anything.

use std::collections::BTreeMap;

use serde::Serialize;
use plasma_core_console_verify::EntryView;

use crate::index::{Ranked, ranked_top};

/// Seconds after which an intent with no done entry is stuck: the largest service timeout the
/// contract allows (30 s) plus a minute (contract 8.2).
pub const STUCK_AFTER: i64 = 90;
/// Distinct (caller, path, outcome, rule) groups kept in detail. Past this a call is counted
/// under its caller with the path [`MORE_PATHS`].
pub const MAX_GROUPS: usize = 4096;
/// Intents held while they wait for their done entry.
pub const MAX_OPEN: usize = 4096;
/// Rows a view carries; each list also says its real total.
pub const CALLS_TOP: usize = 100;
/// The path of the group that takes a caller's calls once the detail is full.
pub const MORE_PATHS: &str = "(more paths)";
/// How old, in seconds, an old-door count may be and still speak for the old door.
pub const OLD_DOOR_FRESH: i64 = 3600;
/// The run window when nobody states one: the longest any expected caller goes between two
/// runs. A week, because one known caller is a weekly job. A caller is judged on what it did
/// inside this window, and an old-door count that covers less says nothing about that job.
pub const RUN_WINDOW: i64 = 7 * 86_400;

/// What an outcome means to somebody reading the screen. Each group row carries it, so the page
/// words an outcome from this one list and never keeps a copy of [`REFUSED_BY_THE_BUS`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The service answered.
    Ok,
    /// The bus refused the call before the service saw it.
    Refused,
    /// The service was reached and refused, or the call failed: the service or the bus's
    /// store gave an error. Never counted as refused by the bus (contract 7.1, 7.2).
    Failed,
    /// No answer in time. For a write the effect is unknown (contract 8.2).
    TimedOut,
    /// An outcome this console does not know. Counted on its own, never as one of the above:
    /// a code added to the bus later must not be shown as "the service never saw these".
    NotUnderstood,
}

/// The codes the bus refuses a call with before the service sees it (contract 7.2, the 400,
/// 401, 403, 404, 413 and 429 rows that a `call` entry can carry).
///
/// Copied by hand from the bus at 3b3aadb: the `call_refuse` sites and `fold_of` in
/// `core/plasma-core-core/src/call.rs`, and `Decision::code` in `proto/plasma-core-proto/src/path.rs`
/// (policy_denied, acl_denied). Re-check those three when the bus changes. A code missed here
/// fails safe: it is shown as "outcome not understood", never as refused.
const REFUSED_BY_THE_BUS: &[&str] = &[
    "bad_cbor",
    "bad_header",
    "bad_path",
    "scope_mismatch",
    "key_retired",
    "acl_denied",
    "policy_denied",
    "tool_not_listed",
    "unknown_service",
    "body_too_large",
    "rate_limited",
];

fn verdict(outcome: &str) -> Verdict {
    match outcome {
        "ok" => Verdict::Ok,
        "svc_refused" | "svc_error" | "store_warming" | "store_unavailable" => Verdict::Failed,
        "svc_timeout" => Verdict::TimedOut,
        code if REFUSED_BY_THE_BUS.contains(&code) => Verdict::Refused,
        _ => Verdict::NotUnderstood,
    }
}

fn label<'a>(e: &'a EntryView, prefix: &str) -> Option<&'a str> {
    e.labels.iter().find_map(|l| l.strip_prefix(prefix))
}

fn has_label(e: &EntryView, name: &str) -> bool {
    e.labels.iter().any(|l| l == name)
}

/// The record key a write's done entry names (contract 8.1 `key-<record key>`, `key-bad`).
#[derive(Debug, PartialEq, Eq)]
enum RecordKey<'a> {
    Named(&'a str),
    /// The service's adaptor gave a key outside the bus's grammar. Until the bus reserves the
    /// key `bad` (F-225), a valid key spelled `bad` writes the same label, so `key-bad` is never
    /// read as a clean key: it is shown as not valid either way. Keep this reading for entries
    /// written before that fix.
    NotValid,
}

fn record_key(e: &EntryView) -> Option<RecordKey<'_>> {
    if has_label(e, "key-bad") {
        return Some(RecordKey::NotValid);
    }
    label(e, "key-").map(RecordKey::Named)
}

/// How many calls an entry stands for. A folded entry without its count is malformed; it still
/// records at least one call, so it counts as one rather than as none.
fn calls_in(e: &EntryView) -> u64 {
    if has_label(e, "fold-60") {
        e.count.unwrap_or(1)
    } else {
        1
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GroupKey {
    caller: String,
    path: String,
    outcome: String,
    rule: Option<String>,
    /// The squire the call named (`sq-<name>`): a call through a squire is not the caller's own.
    squire: Option<String>,
    /// A refused `options`, whose path may be a pattern (`op-options`).
    options: bool,
}

#[derive(Default)]
struct Group {
    class: Option<String>,
    /// The HTTP status of the newest entry that carried one (`st-<status>`), so the last
    /// status, never the whole group's; a pending intent has none.
    status: Option<String>,
    /// The record key of the newest write that named a valid one.
    record_key: Option<String>,
    /// Writes whose record key was not valid (`key-bad`).
    key_not_valid: u64,
    calls: u64,
    first: Option<i64>,
    last: Option<i64>,
    /// The newest single entry of the group, so the operator can open it and check.
    last_index: u64,
}

#[derive(Default)]
struct Caller {
    ok: u64,
    refused: u64,
    failed: u64,
    timed_out: u64,
    not_understood: u64,
    first_ok: Option<i64>,
    last_ok: Option<i64>,
    /// The newest call that was not ok: refused, failed or timed out.
    last_not_ok: Option<i64>,
    /// Writes that finished ok. A caller whose reads pass and whose writes were never tried
    /// has not shown that it can write through the new door.
    wrote_ok: u64,
    /// How the key that signed the newest call is held: `sig`, `sig-att` or `sig-static`.
    /// Read by the bus from its registry, never claimed by the caller (contract 8.1).
    held: Option<String>,
    /// `options` calls the bus refused as `bad_path`.
    options_bad_path: Tally,
    /// `options` calls the bus refused as `bad_header`.
    options_bad_header: Tally,
}

/// A count of calls and the ledger index of the newest one counted.
#[derive(Default)]
struct Tally {
    calls: u64,
    newest_index: Option<u64>,
}

impl Tally {
    fn add(&mut self, calls: u64, index: u64) {
        self.calls += calls;
        self.newest_index = Some(index);
    }

    /// None when nothing was counted.
    fn seen(&self) -> Option<OptionsRefused> {
        Some(OptionsRefused {
            calls: self.calls,
            newest_index: self.newest_index?,
        })
    }
}

struct Intent {
    index: u64,
    ts: i64,
    caller: String,
    path: String,
    class: Option<String>,
}

/// The running fold. Feed it every verified entry, in ledger order, once.
#[derive(Default)]
pub struct Calls {
    callers: BTreeMap<String, Caller>,
    groups: BTreeMap<GroupKey, Group>,
    /// Intents waiting for their done entry, by `ref`.
    open: BTreeMap<String, Intent>,
    /// Intents that could not be held because [`MAX_OPEN`] were already waiting.
    open_dropped: u64,
    /// Done entries whose intent was never seen. The contract writes the intent first, so
    /// this is 0 on a healthy bus unless `open_dropped` is not.
    done_without_intent: u64,
    /// Done entries that name another caller than the intent they close. The bus writes both,
    /// so this is 0 unless the bus is wrong.
    done_by_another: u64,
    /// `call` entries missing a field every `call` entry has.
    malformed: u64,
    /// Writes whose record key was outside the bus's grammar, or was spelled `bad`.
    key_not_valid: u64,
    groups_capped: bool,
}

impl Calls {
    /// The `options` calls of `own` that the bus refused as `bad_path`. The console sends
    /// `options` from one place only, `Console::permissions`, and only after `OptionsAsk::checked`
    /// passed the path with the protocol's own `valid_path` and `valid_pattern`, the functions the
    /// bus refuses with. So any here means either the console and the bus run different builds of
    /// the path grammar, or something other than this console signs as it and sends unchecked
    /// paths. Counted per caller, so neither the cap on groups nor the top of the callers list can
    /// hide them.
    pub fn options_bad_path(&self, own: &str) -> Option<OptionsRefused> {
        self.callers.get(own)?.options_bad_path.seen()
    }

    /// The `options` calls of `own` that the bus refused as `bad_header`. The console builds that
    /// header itself, and every `bad_header` the bus can give `options` is about its shape: the
    /// header or arguments are not well formed, the identity is outside its grammar, or the op in
    /// the path is not the op signed. (A body that does not decode at all is `bad_cbor`.) Clock
    /// and replay faults have codes of their own and are not counted here. So any here means the
    /// console and the bus run different builds of the protocol, the console has a bug, or
    /// something other than this console signs as it.
    /// Kept apart from [`Calls::options_bad_path`] because the fix is a different one.
    pub fn options_bad_header(&self, own: &str) -> Option<OptionsRefused> {
        self.callers.get(own)?.options_bad_header.seen()
    }

    pub fn fold(&mut self, e: &EntryView) {
        if e.ev.as_deref() != Some("call") {
            return;
        }
        let (Some(caller), Some(path), Some(outcome), Some(ts)) =
            (e.actor.as_deref(), e.peer.as_deref(), e.outcome.as_deref(), e.ts)
        else {
            self.malformed += 1;
            return;
        };
        if has_label(e, "ph-intent") {
            self.open_intent(e, caller, path, ts);
            return;
        }
        if has_label(e, "fold-60") && e.count.is_none() {
            self.malformed += 1;
        }
        let n = calls_in(e);
        if has_label(e, "ph-done") {
            self.close_intent(e, caller);
            if verdict(outcome) == Verdict::Ok {
                self.callers.entry(caller.to_string()).or_default().wrote_ok += n;
            }
        }
        self.count_caller(e, caller, outcome, ts, n);
        self.count_group(e, caller, path, outcome, ts, n);
    }

    fn open_intent(&mut self, e: &EntryView, caller: &str, path: &str, ts: i64) {
        let Some(request) = e.r#ref.clone() else {
            self.malformed += 1;
            return;
        };
        // The caller exists from its first announced write, so one that only ever hangs still
        // has a row, and that row is never clean.
        let known = self.callers.entry(caller.to_string()).or_default();
        if let Some(held) = label(e, "id-") {
            known.held = Some(held.to_string());
        }
        if self.open.len() >= MAX_OPEN {
            self.open_dropped += 1;
            return;
        }
        let intent = Intent {
            index: e.index,
            ts,
            caller: caller.to_string(),
            path: path.to_string(),
            class: label(e, "class-").map(str::to_string),
        };
        self.open.insert(request, intent);
    }

    fn close_intent(&mut self, e: &EntryView, caller: &str) {
        let closed = e.r#ref.as_ref().and_then(|request| self.open.remove(request));
        match closed {
            None => self.done_without_intent += 1,
            Some(intent) if intent.caller != caller => self.done_by_another += 1,
            Some(_) => {}
        }
    }

    fn count_caller(&mut self, e: &EntryView, caller: &str, outcome: &str, ts: i64, n: u64) {
        let c = self.callers.entry(caller.to_string()).or_default();
        match verdict(outcome) {
            Verdict::Ok => {
                c.ok += n;
                c.first_ok = Some(c.first_ok.map_or(ts, |f| f.min(ts)));
                c.last_ok = Some(c.last_ok.map_or(ts, |l| l.max(ts)));
            }
            Verdict::Refused => c.refused += n,
            Verdict::Failed => c.failed += n,
            Verdict::TimedOut => c.timed_out += n,
            Verdict::NotUnderstood => c.not_understood += n,
        }
        if verdict(outcome) != Verdict::Ok {
            c.last_not_ok = Some(c.last_not_ok.map_or(ts, |l| l.max(ts)));
        }
        if let Some(held) = label(e, "id-") {
            c.held = Some(held.to_string());
        }
        if has_label(e, "op-options") {
            match outcome {
                "bad_path" => c.options_bad_path.add(n, e.index),
                "bad_header" => c.options_bad_header.add(n, e.index),
                _ => {}
            }
        }
    }

    fn count_group(&mut self, e: &EntryView, caller: &str, path: &str, outcome: &str, ts: i64, n: u64) {
        let mut key = GroupKey {
            caller: caller.to_string(),
            path: path.to_string(),
            outcome: outcome.to_string(),
            rule: label(e, "rule-").map(str::to_string),
            squire: label(e, "sq-").map(str::to_string),
            options: has_label(e, "op-options"),
        };
        if !self.groups.contains_key(&key) && self.groups.len() >= MAX_GROUPS {
            self.groups_capped = true;
            key.path = MORE_PATHS.to_string();
            key.rule = None;
            key.squire = None;
            key.options = false;
        }
        let g = self.groups.entry(key).or_default();
        g.calls += n;
        g.first = Some(g.first.map_or(ts, |f| f.min(ts)));
        g.last = Some(g.last.map_or(ts, |l| l.max(ts)));
        g.last_index = g.last_index.max(e.index);
        if let Some(class) = label(e, "class-") {
            g.class = Some(class.to_string());
        }
        if let Some(status) = label(e, "st-") {
            g.status = Some(status.to_string());
        }
        match record_key(e) {
            Some(RecordKey::Named(k)) => g.record_key = Some(k.to_string()),
            Some(RecordKey::NotValid) => {
                g.key_not_valid += n;
                self.key_not_valid += n;
            }
            None => {}
        }
    }

    fn stuck_of(&self, caller: &str, now: i64) -> u64 {
        self.open
            .values()
            .filter(|i| i.caller == caller && is_stuck(i, now))
            .count() as u64
    }
}

fn is_stuck(i: &Intent, now: i64) -> bool {
    now - i.ts > STUCK_AFTER
}

// ---- the views --------------------------------------------------------------------------------

#[derive(Serialize, Debug, PartialEq, Default)]
pub struct CallTotals {
    pub ok: u64,
    /// Refused by the bus: the service never saw the call.
    pub refused: u64,
    /// The service refused or failed.
    pub failed: u64,
    /// No answer in time. For a write, nobody knows whether it happened.
    pub timed_out: u64,
    /// Calls whose outcome this console does not know: a newer bus, or a broken entry.
    pub not_understood: u64,
    /// Writes whose intent is younger than [`STUCK_AFTER`] and has no done entry yet.
    pub in_flight: u64,
    /// Writes whose intent is older than that and still has no done entry.
    pub stuck: u64,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct CallerRow {
    pub caller: String,
    pub ok: u64,
    pub refused: u64,
    pub failed: u64,
    pub timed_out: u64,
    pub not_understood: u64,
    pub stuck: u64,
    pub last_ok: Option<i64>,
    pub last_not_ok: Option<i64>,
    pub wrote_ok: u64,
    pub held: Option<String>,
}

/// Calls of one caller on one path with one outcome under one rule. A refusal's row names the
/// rule that refused it, when a rule did.
#[derive(Serialize, Debug, PartialEq)]
pub struct CallGroupRow {
    pub caller: String,
    pub path: String,
    pub class: Option<String>,
    pub outcome: String,
    pub verdict: Verdict,
    pub rule: Option<String>,
    pub squire: Option<String>,
    pub options: bool,
    pub status: Option<String>,
    pub record_key: Option<String>,
    pub key_not_valid: u64,
    pub calls: u64,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub last_index: u64,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct StuckRow {
    /// The intent's ledger index: what the service's audit tool is asked about.
    pub index: u64,
    pub caller: String,
    pub path: String,
    pub class: Option<String>,
    pub since: i64,
    pub age: i64,
}

/// See [`Calls::options_bad_path`] and [`Calls::options_bad_header`].
#[derive(Serialize, Debug, PartialEq)]
pub struct OptionsRefused {
    pub calls: u64,
    pub newest_index: u64,
}

#[derive(Serialize)]
pub struct CallsView {
    pub totals: CallTotals,
    pub callers: Ranked<CallerRow>,
    /// Calls that were answered `ok`, newest first.
    pub answered: Ranked<CallGroupRow>,
    /// Everything else, newest first: the bus's refusals, the service's, and timeouts.
    pub not_ok: Ranked<CallGroupRow>,
    pub stuck: Ranked<StuckRow>,
    pub stuck_after: i64,
    /// True when some calls are filed under [`MORE_PATHS`]. The totals are still exact.
    pub groups_capped: bool,
    /// Intents this view could not hold. While this is not 0, `stuck` may be short and
    /// `done_without_intent` may count writes that were in fact announced.
    pub open_dropped: u64,
    pub done_without_intent: u64,
    pub done_by_another: u64,
    pub malformed: u64,
    pub key_not_valid: u64,
}

impl Calls {
    pub fn view(&self, now: i64) -> CallsView {
        let mut totals = CallTotals::default();
        for c in self.callers.values() {
            totals.ok += c.ok;
            totals.refused += c.refused;
            totals.failed += c.failed;
            totals.timed_out += c.timed_out;
            totals.not_understood += c.not_understood;
        }
        totals.stuck = self.open.values().filter(|i| is_stuck(i, now)).count() as u64;
        totals.in_flight = self.open.len() as u64 - totals.stuck;

        let callers = self
            .callers
            .iter()
            .map(|(name, c)| self.caller_row(name, c, now))
            .collect();
        let (answered, not_ok): (Vec<_>, Vec<_>) = self
            .groups
            .iter()
            .map(group_row)
            .partition(|g| g.verdict == Verdict::Ok);
        let stuck = self
            .open
            .values()
            .filter(|i| is_stuck(i, now))
            .map(|i| stuck_row(i, now))
            .collect();

        let newest_first = |a: &CallGroupRow, b: &CallGroupRow| b.last.cmp(&a.last).then(a.path.cmp(&b.path));
        CallsView {
            totals,
            callers: ranked_top(callers, CALLS_TOP, |a: &CallerRow, b| a.caller.cmp(&b.caller)),
            answered: ranked_top(answered, CALLS_TOP, newest_first),
            not_ok: ranked_top(not_ok, CALLS_TOP, newest_first),
            stuck: ranked_top(stuck, CALLS_TOP, |a: &StuckRow, b| a.since.cmp(&b.since)),
            stuck_after: STUCK_AFTER,
            groups_capped: self.groups_capped,
            open_dropped: self.open_dropped,
            done_without_intent: self.done_without_intent,
            done_by_another: self.done_by_another,
            malformed: self.malformed,
            key_not_valid: self.key_not_valid,
        }
    }

    fn caller_row(&self, name: &str, c: &Caller, now: i64) -> CallerRow {
        CallerRow {
            caller: name.to_string(),
            ok: c.ok,
            refused: c.refused,
            failed: c.failed,
            timed_out: c.timed_out,
            not_understood: c.not_understood,
            stuck: self.stuck_of(name, now),
            last_ok: c.last_ok,
            last_not_ok: c.last_not_ok,
            wrote_ok: c.wrote_ok,
            held: c.held.clone(),
        }
    }
}

fn group_row((k, g): (&GroupKey, &Group)) -> CallGroupRow {
    CallGroupRow {
        caller: k.caller.clone(),
        path: k.path.clone(),
        class: g.class.clone(),
        outcome: k.outcome.clone(),
        verdict: verdict(&k.outcome),
        rule: k.rule.clone(),
        squire: k.squire.clone(),
        options: k.options,
        status: g.status.clone(),
        record_key: g.record_key.clone(),
        key_not_valid: g.key_not_valid,
        calls: g.calls,
        first: g.first,
        last: g.last,
        last_index: g.last_index,
    }
}

fn stuck_row(i: &Intent, now: i64) -> StuckRow {
    StuckRow {
        index: i.index,
        caller: i.caller.clone(),
        path: i.path.clone(),
        class: i.class.clone(),
        since: i.ts,
        age: now - i.ts,
    }
}

// ---- the parallel run -------------------------------------------------------------------------

/// What the old door saw of one caller. The console cannot read this from the ledger: the old
/// door is the service's own address, so the numbers come from whoever runs the service, as a
/// file (see `OldDoor`).
#[derive(serde::Deserialize, Serialize, Debug, PartialEq, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct OldDoorCaller {
    /// Whatever the old door can tell callers apart by. It is matched to a bus identity by
    /// exact name and shown as it is when it matches none.
    pub caller: String,
    /// The kind of client the counter saw (a command line, a script), in its author's words.
    /// One caller may have a line per kind; the page adds them up (`OldDoor::seen`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub calls: u64,
    pub last: Option<i64>,
}

impl OldDoorCaller {
    /// A line the page can show and the comparison can trust the shape of.
    fn check(&self, as_of: i64) -> Result<(), String> {
        if self.caller.trim().is_empty() {
            return Err("a caller line has no name".into());
        }
        let kind = self.unit.as_deref().unwrap_or_default();
        if self.caller.len() > NAME_BYTES_MAX || kind.len() > NAME_BYTES_MAX {
            return Err(format!("a caller's name or unit is longer than {NAME_BYTES_MAX} bytes"));
        }
        // `OldDoor::seen` lists one caller's units with commas between them, so a unit that is
        // empty or holds a comma would read as a different number of units than the file gave.
        // A unit with white space around it ("cli " beside "cli") would be listed as a second
        // unit. `trim` also takes tabs, line ends and no-break spaces, so the message says
        // white space, not a space.
        let odd = |unit: &str| unit.is_empty() || unit.contains(',') || unit.trim() != unit;
        if self.unit.as_deref().is_some_and(odd) {
            return Err(format!(
                "{} has a unit that is empty, holds a comma, or starts or ends with white space",
                self.caller
            ));
        }
        match self.last {
            Some(last) if last > as_of => Err(format!(
                "{} was last seen at {last}, after the count was taken at {as_of}: the count does not agree with itself",
                self.caller
            )),
            _ => Ok(()),
        }
    }
}

/// What the old door's numbers count. A count taken at the network sees connections, and one
/// connection may carry many calls or none, so the page must not call it a call count.
#[derive(serde::Deserialize, Serialize, Debug, PartialEq, Eq, Clone, Copy, Default)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    #[default]
    Calls,
    Connections,
}

/// The most entries `unseen_paths` or `limits` may hold, and the most bytes in one of them.
/// They go to the page whole, so one file must not be able to fill it.
pub const NOTES_MAX: usize = 16;
pub const NOTE_BYTES_MAX: usize = 256;
/// The most bytes in a caller's name or in its kind of client: the length of a bus identity.
pub const NAME_BYTES_MAX: usize = 64;

/// The old door's own count of who still uses it, for a stated window.
///
/// A name this struct does not know is an error, not something to skip: a misspelled
/// `unseen_paths` would otherwise read as "no way in goes unseen".
#[derive(serde::Deserialize, Serialize, Debug, PartialEq, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct OldDoor {
    /// When the counts were taken, unix seconds.
    pub as_of: i64,
    /// The seconds before `as_of` that the counts cover.
    pub window_s: i64,
    /// What `calls` counts in this file. Calls, unless the file says otherwise.
    #[serde(default)]
    pub unit: Unit,
    /// Lines of its source the counter could not read. Each may be a call, so the counts are
    /// a lower bound while this is not 0.
    #[serde(default)]
    pub lines_not_understood: u64,
    /// Ways to the old service that this count cannot see, in its author's words. While there
    /// is one, a count of nothing is not a quiet old door.
    #[serde(default)]
    pub unseen_paths: Vec<String>,
    /// What the count's author wants read beside it. Shown as given, judged by nobody.
    #[serde(default)]
    pub limits: Vec<String>,
    pub callers: Vec<OldDoorCaller>,
    /// The sum of every caller's `calls`. A file read by [`OldDoor::parse`] must state it,
    /// and it is checked against the lines, not trusted.
    #[serde(default)]
    pub calls_total: Option<u64>,
    /// What the counter also writes and this page does not judge: the window it was asked
    /// for, where it read, the answers by status class, and requests that were not calls.
    #[serde(default)]
    pub window_asked_s: Option<i64>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub status_classes: BTreeMap<String, u64>,
    #[serde(default)]
    pub not_a_call: Option<u64>,
}

impl OldDoor {
    /// Read the counts from JSON. Anything this cannot take as it stands is an error, and an
    /// error is **not** a quiet old door.
    pub fn parse(json: &str) -> Result<OldDoor, String> {
        let door: OldDoor = serde_json::from_str(json).map_err(|e| e.to_string())?;
        door.check()?;
        Ok(door)
    }

    fn check(&self) -> Result<(), String> {
        for (field, notes) in [("unseen_paths", &self.unseen_paths), ("limits", &self.limits)] {
            if notes.len() > NOTES_MAX {
                return Err(format!("{field} has {} entries, more than {NOTES_MAX}", notes.len()));
            }
            if notes.iter().any(|n| n.trim().is_empty()) {
                return Err(format!("{field} has an empty entry: it names nothing"));
            }
            if notes.iter().any(|n| n.len() > NOTE_BYTES_MAX) {
                return Err(format!("{field} has an entry longer than {NOTE_BYTES_MAX} bytes"));
            }
        }
        if self.source.as_ref().is_some_and(|s| s.len() > NOTE_BYTES_MAX) {
            return Err(format!("source is longer than {NOTE_BYTES_MAX} bytes"));
        }
        for line in &self.callers {
            line.check(self.as_of)?;
        }
        let sum = self
            .callers
            .iter()
            .try_fold(0u64, |n, c| n.checked_add(c.calls))
            .ok_or("the callers add up to more than a count can hold")?;
        match self.calls_total {
            None => Err("calls_total is missing: the count cannot be checked against itself".into()),
            Some(total) if total != sum => Err(format!(
                "calls_total is {total} but the callers add up to {sum}: the count does not agree with itself"
            )),
            Some(_) => Ok(()),
        }
    }

    /// Every line's `calls` added up. It stops at the largest number rather than wrap, so no
    /// set of lines can add up to a quiet old door.
    pub fn total(&self) -> u64 {
        self.callers.iter().fold(0, |n, c| n.saturating_add(c.calls))
    }

    /// What the old door saw of one name: its lines added up, the newest `last`, and the kinds
    /// of client in the order given. `None` when no line names it, which is not a count of 0.
    pub fn seen(&self, name: &str) -> Option<OldDoorCaller> {
        let mut lines = self.callers.iter().filter(|c| c.caller == name);
        let mut all = lines.next()?.clone();
        for c in lines {
            all.calls = all.calls.saturating_add(c.calls);
            all.last = all.last.max(c.last);
            all.unit = match (all.unit, &c.unit) {
                (Some(a), Some(b)) if a.split(", ").any(|kind| kind == b) => Some(a),
                (Some(a), Some(b)) => Some(format!("{a}, {b}")),
                (a, b) => a.or_else(|| b.clone()),
            };
        }
        Some(all)
    }
}

/// Where one caller stands in the move from the old door to the new one.
#[derive(Serialize, Debug, PartialEq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Moved {
    /// No call on the new door yet.
    NotSeen,
    /// Calls on the new door, and the newest trouble is newer than the newest success, or a
    /// write is stuck, or nothing has succeeded yet.
    Failing,
    /// A success on the new door once, but none inside the run window: it has not run lately,
    /// so nothing says it still works.
    Stale,
    /// A success on the new door inside the run window and no trouble since.
    Clean,
}

/// Everything the parallel run is judged on that the calls in the ledger do not say.
pub struct Run<'a> {
    pub now: i64,
    /// The longest any expected caller goes between two runs, in seconds.
    pub window_s: i64,
    /// Every caller that must move. `None` when no list was given.
    pub expected: Option<&'a [String]>,
    /// Lines of that list that could not be read as a name.
    pub unread_lines: u64,
    pub old: Option<&'a OldDoor>,
    /// The ledger could not be read to its end just now, so the newest trouble may be missing.
    pub ledger_behind: bool,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct ComparisonRow {
    pub caller: String,
    /// False for a caller the roster does not expect: it called, so it is shown.
    pub expected: bool,
    pub new_door: Option<CallerRow>,
    /// Null when there is no old-door count for this caller, which is **not** a count of 0.
    pub old_door: Option<OldDoorCaller>,
    pub moved: Moved,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Comparison {
    pub rows: Vec<ComparisonRow>,
    /// Null when no old-door file was given. Then this view cannot say the old door is quiet.
    pub old_door_as_of: Option<i64>,
    pub old_door_window_s: Option<i64>,
    pub old_door_unit: Option<Unit>,
    /// The count's own stated limits, as its author wrote them. Empty when none or no file.
    pub old_door_limits: Vec<String>,
    /// The run window every caller and the old-door count are judged against, in seconds.
    pub window_s: i64,
    /// Every expected caller is `clean`, and the old door reports no call from anyone over the
    /// whole run window. Only then may somebody propose closing the old door. False whenever a
    /// fact is missing, late or in doubt.
    pub ready_to_close: bool,
    /// Why `ready_to_close` is false, one line per reason. Empty when it is true.
    pub blockers: Vec<String>,
}

fn moved(row: Option<&CallerRow>, now: i64, window_s: i64) -> Moved {
    let Some(r) = row else {
        return Moved::NotSeen;
    };
    // A folded entry is stamped with the last second of the minute it covers (contract 8.3), so
    // within one minute the ledger does not say which came last. Trouble in the same minute as
    // the newest success therefore still counts: clean needs a success in a later minute.
    let trouble_since_success = match (r.last_ok, r.last_not_ok) {
        (None, _) => true,
        (Some(ok), Some(bad)) => bad.div_euclid(60) >= ok.div_euclid(60),
        (Some(_), None) => false,
    };
    if trouble_since_success || r.stuck > 0 {
        return Moved::Failing;
    }
    // A success dated after now proves nothing about now: the clock or the entry is wrong. A
    // folded entry may be stamped up to the end of the present minute, and no later.
    match r.last_ok {
        Some(ok) if ok.div_euclid(60) <= now.div_euclid(60) && now - ok <= window_s => Moved::Clean,
        _ => Moved::Stale,
    }
}

impl Calls {
    /// The parallel run, one row per caller that is expected, or called the new door, or is
    /// named by the old one. `expected` is every caller that must move before the old door
    /// closes: the agents and every scheduled job, hook and machine.
    pub fn comparison(&self, run: &Run) -> Comparison {
        let Run { now, expected, old, .. } = *run;
        let mut names: BTreeMap<&str, bool> = BTreeMap::new();
        for name in self.callers.keys() {
            names.insert(name, false);
        }
        for c in old.iter().flat_map(|o| &o.callers) {
            names.insert(&c.caller, false);
        }
        for name in expected.unwrap_or_default() {
            names.insert(name, true);
        }

        let rows: Vec<ComparisonRow> = names
            .into_iter()
            .map(|(name, expected)| {
                let new_door = self.callers.get(name).map(|c| self.caller_row(name, c, now));
                ComparisonRow {
                    caller: name.to_string(),
                    expected,
                    moved: moved(new_door.as_ref(), now, run.window_s),
                    new_door,
                    old_door: old.and_then(|o| o.seen(name)),
                }
            })
            .collect();

        let mut blockers = blockers(&rows, run);
        blockers.extend(self.doubts());
        Comparison {
            rows,
            old_door_as_of: old.map(|o| o.as_of),
            old_door_window_s: old.map(|o| o.window_s),
            old_door_unit: old.map(|o| o.unit),
            old_door_limits: old.map(|o| o.limits.clone()).unwrap_or_default(),
            window_s: run.window_s,
            ready_to_close: blockers.is_empty(),
            blockers,
        }
    }

    /// What this fold could not hold or read. Each one may hide trouble, so each one blocks.
    fn doubts(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.open_dropped > 0 {
            out.push(format!(
                "{} announced write(s) could not be tracked: a stuck write may be missing here",
                self.open_dropped
            ));
        }
        if self.malformed > 0 {
            out.push(format!(
                "{} call entry(ies) could not be read in full: a call may be missing here",
                self.malformed
            ));
        }
        // The bus writes both entries of a write, so neither of these can happen on a sound
        // ledger. When one does, a stuck write may be hidden: the announcement of one caller
        // was closed by another, or a write finished that this fold never saw begin.
        if self.done_by_another > 0 {
            out.push(format!(
                "{} write(s) were finished under another caller's name: a stuck write may be hidden",
                self.done_by_another
            ));
        }
        if self.done_without_intent > 0 && self.open_dropped == 0 {
            out.push(format!(
                "{} write(s) finished with no announcement: the ledger does not hold what it should",
                self.done_without_intent
            ));
        }
        out
    }
}

impl Comparison {
    /// Add reasons the fold of calls cannot know, such as what the ledger reader doubts.
    pub fn block_on(&mut self, reasons: Vec<String>) {
        self.blockers.extend(reasons);
        self.ready_to_close = self.blockers.is_empty();
    }
}

fn blockers(rows: &[ComparisonRow], run: &Run) -> Vec<String> {
    let mut out = Vec::new();
    if run.ledger_behind {
        out.push("the ledger could not be read to its end: the newest trouble may be missing here".to_string());
    }
    match run.expected {
        None => out.push("no list of expected callers: nobody can say every caller has moved".to_string()),
        Some([]) => out.push("the list of expected callers is empty: it names nobody who must move".to_string()),
        Some(_) => {}
    }
    if run.unread_lines > 0 {
        out.push(format!(
            "{} line(s) of the list of expected callers could not be read: a caller may be missing from it",
            run.unread_lines
        ));
    }
    // "Not on the list" is said only of a caller of the NEW door. A name that only the old
    // door knows is a token or an address, never a bus identity: its count decides, below.
    let unlisted = rows.iter().filter(|r| !r.expected && r.new_door.is_some()).count();
    if run.expected.is_some() && unlisted > 0 {
        out.push(format!(
            "{unlisted} caller(s) of the new door are not on the list: the list is incomplete"
        ));
    }
    let not_clean = rows.iter().filter(|r| r.expected && r.moved != Moved::Clean).count();
    if not_clean > 0 {
        out.push(format!("{not_clean} expected caller(s) are not clean on the new door"));
    }
    match run.old {
        None => out.push("no old-door count: nobody can say the old door is quiet".to_string()),
        Some(o) => out.extend(old_door_blockers(o, run)),
    }
    out
}

fn old_door_blockers(o: &OldDoor, run: &Run) -> Vec<String> {
    let mut out = Vec::new();
    let age = run.now - o.as_of;
    if age < 0 {
        out.push(format!(
            "the old-door count is dated {} s in the future: its clock or its file is wrong",
            -age
        ));
    }
    if age > OLD_DOOR_FRESH {
        out.push(format!(
            "the old-door count is {age} s old: it says nothing about the old door now"
        ));
    }
    if o.window_s < run.window_s {
        out.push(format!(
            "the old-door count covers {} s, less than the run window of {} s: a caller that runs less often would not show in it",
            o.window_s, run.window_s
        ));
    }
    if o.lines_not_understood > 0 {
        out.push(format!(
            "the old-door count could not read {} line(s) of its source: its numbers are a lower bound",
            o.lines_not_understood
        ));
    }
    for path in &o.unseen_paths {
        out.push(format!(
            "the old-door count cannot see this way in: {path}. Nothing counted there is not nobody calling"
        ));
    }
    let still = o.total();
    if still > 0 {
        let counted = match o.unit {
            Unit::Calls => "call(s)",
            Unit::Connections => "connection(s)",
        };
        out.push(format!(
            "the old door still took {still} {counted} in its last {} s",
            o.window_s
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_800_000_000;

    fn call(index: u64, caller: &str, path: &str, outcome: &str, labels: &[&str]) -> EntryView {
        EntryView {
            index,
            verified: true,
            ev: Some("call".into()),
            ts: Some(T0 + index as i64),
            actor: Some(caller.into()),
            peer: Some(path.into()),
            outcome: Some(outcome.into()),
            labels: labels.iter().map(|l| l.to_string()).collect(),
            ..EntryView::default()
        }
    }

    fn at(ts: i64, mut e: EntryView) -> EntryView {
        e.ts = Some(ts);
        e
    }

    fn folded(index: u64, caller: &str, path: &str, outcome: &str, count: u64, labels: &[&str]) -> EntryView {
        let mut e = call(index, caller, path, outcome, labels);
        e.labels.push("fold-60".into());
        e.count = Some(count);
        e
    }

    fn write(index: u64, caller: &str, request: &str, phase: &str, outcome: &str) -> EntryView {
        let mut e = call(
            index,
            caller,
            "memory/homelab/remember",
            outcome,
            &["class-write", phase],
        );
        e.r#ref = Some(request.into());
        e
    }

    fn calls(entries: &[EntryView]) -> Calls {
        let mut c = Calls::default();
        for e in entries {
            c.fold(e);
        }
        c
    }

    #[test]
    fn a_folded_entry_counts_its_count_and_a_plain_one_counts_one() {
        let c = calls(&[
            folded(
                0,
                "quinn",
                "memory/homelab/recall",
                "ok",
                41,
                &["class-read", "rule-r1"],
            ),
            call(1, "quinn", "memory/homelab/recall", "acl_denied", &["rule-r9"]),
        ]);
        let v = c.view(T0 + 10);
        assert_eq!((v.totals.ok, v.totals.refused), (41, 1));
        assert_eq!(v.answered.rows[0].calls, 41);
    }

    #[test]
    fn a_folded_entry_without_its_count_counts_one_and_is_reported() {
        let mut e = folded(0, "quinn", "memory/homelab/recall", "ok", 0, &[]);
        e.count = None;
        let v = calls(&[e]).view(T0);
        assert_eq!((v.totals.ok, v.malformed), (1, 1), "counted as one call, and reported");
    }

    #[test]
    fn only_call_entries_are_counted() {
        let mut send = call(0, "quinn", "sara", "ok", &[]);
        send.ev = Some("send".into());
        let v = calls(&[send]).view(T0);
        assert_eq!(v.totals, CallTotals::default());
        assert_eq!(v.callers.total, 0);
    }

    #[test]
    fn a_refusal_names_the_rule_that_refused_it() {
        let c = calls(&[call(
            0,
            "mallory",
            "memory/council/forget",
            "policy_denied",
            &["class-destroy", "rule-deny-council"],
        )]);
        let v = c.view(T0 + 1);
        let row = &v.not_ok.rows[0];
        assert_eq!(
            (
                row.caller.as_str(),
                row.outcome.as_str(),
                row.rule.as_deref(),
                row.class.as_deref()
            ),
            ("mallory", "policy_denied", Some("deny-council"), Some("destroy"))
        );
        assert_eq!(v.answered.total, 0);
    }

    #[test]
    fn outcomes_are_told_apart_by_who_said_no() {
        let c = calls(&[
            call(0, "a", "memory/x/recall", "rate_limited", &[]),
            call(1, "a", "memory/x/recall", "svc_refused", &[]),
            call(2, "a", "memory/x/recall", "svc_error", &[]),
            call(3, "a", "memory/x/recall", "svc_timeout", &[]),
            call(4, "a", "memory/x/recall", "store_warming", &[]),
            call(5, "a", "memory/x/recall", "store_unavailable", &[]),
            call(6, "a", "memory/x/recall", "scope_mismatch", &[]),
        ]);
        let t = c.view(T0 + 5).totals;
        assert_eq!(
            (t.refused, t.failed, t.timed_out, t.ok),
            (2, 4, 1, 0),
            "a 503 of the store failed; it was not refused by the bus"
        );
    }

    #[test]
    fn an_outcome_the_console_does_not_know_is_counted_on_its_own() {
        let c = calls(&[
            call(0, "a", "memory/x/recall", "acl_denied", &[]),
            call(1, "a", "memory/x/recall", "a_code_from_a_newer_bus", &[]),
        ]);
        let t = c.view(T0 + 5).totals;
        assert_eq!(
            (t.refused, t.not_understood, t.failed, t.timed_out, t.ok),
            (1, 1, 0, 0, 0),
            "an unknown code is not shown as refused by the bus"
        );
        assert_eq!(c.view(T0 + 5).callers.rows[0].not_understood, 1);
    }

    #[test]
    fn an_intent_is_not_a_call_until_its_done_entry_arrives() {
        let mut c = calls(&[write(0, "quinn", "aa", "ph-intent", "pending")]);
        let v = c.view(T0 + 30);
        assert_eq!((v.totals.in_flight, v.totals.stuck, v.totals.ok), (1, 0, 0));
        assert_eq!(
            v.totals.not_understood, 0,
            "the intent's outcome `pending` never reaches verdict()"
        );
        let row = &v.callers.rows[0];
        assert_eq!(
            (row.ok, row.refused, row.failed, row.timed_out, row.last_ok),
            (0, 0, 0, 0, None),
            "the caller has a row from its intent, and the intent counts as no call"
        );

        c.fold(&write(1, "quinn", "aa", "ph-done", "ok"));
        let v = c.view(T0 + 30);
        assert_eq!((v.totals.in_flight, v.totals.stuck, v.totals.ok), (0, 0, 1));
        assert_eq!(v.done_without_intent, 0);
    }

    #[test]
    fn an_intent_with_no_done_entry_is_stuck_after_ninety_seconds_and_not_before() {
        let c = calls(&[write(0, "quinn", "aa", "ph-intent", "pending")]);
        assert_eq!(c.view(T0 + STUCK_AFTER).totals.stuck, 0);
        let v = c.view(T0 + STUCK_AFTER + 1);
        assert_eq!((v.totals.stuck, v.totals.in_flight), (1, 0));
        assert_eq!((v.stuck.rows[0].index, v.stuck.rows[0].age), (0, STUCK_AFTER + 1));
    }

    #[test]
    fn a_done_entry_closes_only_its_own_intent() {
        let c = calls(&[
            write(0, "quinn", "aa", "ph-intent", "pending"),
            write(1, "quinn", "bb", "ph-intent", "pending"),
            write(2, "quinn", "bb", "ph-done", "ok"),
        ]);
        let v = c.view(T0 + 1000);
        assert_eq!(v.totals.stuck, 1);
        assert_eq!(v.stuck.rows[0].index, 0);
    }

    #[test]
    fn a_done_entry_with_no_intent_is_reported() {
        let v = calls(&[write(0, "quinn", "aa", "ph-done", "ok")]).view(T0);
        assert_eq!((v.done_without_intent, v.totals.ok), (1, 1));
    }

    #[test]
    fn a_call_entry_missing_a_field_is_counted_as_malformed_and_nothing_else() {
        let mut no_path = call(0, "quinn", "x", "ok", &[]);
        no_path.peer = None;
        let mut intent_without_ref = write(1, "quinn", "aa", "ph-intent", "pending");
        intent_without_ref.r#ref = None;
        let v = calls(&[no_path, intent_without_ref]).view(T0);
        assert_eq!(v.malformed, 2);
        assert_eq!((v.totals.ok, v.totals.in_flight), (0, 0));
    }

    #[test]
    fn only_the_consoles_own_options_refused_as_bad_path_are_counted() {
        let opt = &["op-options"];
        let c = calls(&[
            folded(1, "quinn", "/s/[", "bad_path", 3, opt),
            call(2, "quinn", "/s/**", "acl_denied", opt),
            call(3, "quinn", "memory/x/recall", "bad_path", &[]),
            call(4, "mallory", "/s/[", "bad_path", opt),
            call(5, "quinn", "/s/]", "bad_path", opt),
        ]);
        let ours = OptionsRefused {
            calls: 4,
            newest_index: 5,
        };
        assert_eq!(c.options_bad_path("quinn"), Some(ours), "a folded entry is its count");
        assert_eq!(c.options_bad_path("mallory").map(|b| b.calls), Some(1));
        let clean = calls(&[call(0, "quinn", "/s/**", "acl_denied", opt)]);
        assert_eq!(clean.options_bad_path("quinn"), None, "a caller with none is null");
        assert_eq!(clean.options_bad_path("nobody"), None);
    }

    #[test]
    fn the_consoles_own_options_refused_as_bad_header_are_counted_apart() {
        let opt = &["op-options"];
        let c = calls(&[
            call(1, "quinn", "/s/**", "bad_header", opt),
            call(2, "quinn", "/s/[", "bad_path", opt),
            call(3, "quinn", "/s/**", "stale_ts", opt),
            call(4, "quinn", "memory/x/recall", "bad_header", &[]),
            folded(5, "quinn", "/s/**", "bad_header", 2, opt),
        ]);
        let ours = OptionsRefused {
            calls: 3,
            newest_index: 5,
        };
        assert_eq!(
            c.options_bad_header("quinn"),
            Some(ours),
            "only options, only bad_header"
        );
        assert_eq!(
            c.options_bad_path("quinn").map(|b| b.calls),
            Some(1),
            "bad_path is its own"
        );
        let clean = calls(&[call(0, "quinn", "/s/[", "bad_path", opt)]);
        assert_eq!(clean.options_bad_header("quinn"), None);
    }

    #[test]
    fn the_consoles_bad_path_is_counted_when_the_groups_are_full() {
        let mut c = Calls::default();
        let n = MAX_GROUPS as u64;
        for i in 0..n {
            c.fold(&call(i, "mallory", &format!("memory/s{i}/recall"), "bad_path", &[]));
        }
        c.fold(&call(n, "quinn", "/s/[", "bad_path", &["op-options"]));
        assert!(c.view(T0).groups_capped);
        assert_eq!(c.options_bad_path("quinn").map(|b| b.calls), Some(1));
    }

    #[test]
    fn invented_paths_fill_the_detail_and_the_totals_stay_exact() {
        let mut c = Calls::default();
        let n = MAX_GROUPS as u64 + 7;
        for i in 0..n {
            c.fold(&call(i, "mallory", &format!("memory/s{i}/recall"), "bad_path", &[]));
        }
        c.fold(&call(n, "quinn", "memory/homelab/recall", "ok", &[]));
        let v = c.view(T0 + n as i64);
        assert!(v.groups_capped);
        assert_eq!(v.totals.refused, n);
        assert_eq!(
            v.not_ok.total,
            MAX_GROUPS as u64 + 1,
            "the detail, plus one row for the rest"
        );
        let rest = c
            .groups
            .iter()
            .find(|(k, _)| k.path == MORE_PATHS && k.caller == "mallory")
            .expect("overflow");
        assert_eq!(rest.1.calls, 7);
        let quinn = v
            .callers
            .rows
            .iter()
            .find(|r| r.caller == "quinn")
            .expect("an honest caller is still listed");
        assert_eq!(quinn.ok, 1);
    }

    #[test]
    fn intents_past_the_cap_are_dropped_and_said_so() {
        let mut c = Calls::default();
        for i in 0..MAX_OPEN as u64 + 3 {
            c.fold(&write(i, "quinn", &format!("{i:x}"), "ph-intent", "pending"));
        }
        let v = c.view(T0);
        assert_eq!(v.open_dropped, 3);
        assert_eq!(v.totals.in_flight + v.totals.stuck, MAX_OPEN as u64);
    }

    #[test]
    fn the_caller_row_says_how_its_key_is_held() {
        let v = calls(&[call(
            0,
            "nightly-job",
            "memory/homelab/recall",
            "ok",
            &["id-sig-static"],
        )])
        .view(T0);
        assert_eq!(v.callers.rows[0].held.as_deref(), Some("sig-static"));
    }

    // ---- the parallel run ----

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    fn old_door(callers: &[(&str, u64)]) -> OldDoor {
        OldDoor {
            as_of: T0 + 500,
            window_s: RUN_WINDOW,
            callers: callers
                .iter()
                .map(|(c, n)| OldDoorCaller {
                    caller: c.to_string(),
                    calls: *n,
                    ..OldDoorCaller::default()
                })
                .collect(),
            ..OldDoor::default()
        }
    }

    /// The shape the counter of the old door writes: one line per caller and kind of client.
    const COUNTED: &str = r#"{
        "as_of": 1794600000, "window_s": 21600, "window_asked_s": 21600,
        "source": "proxy access log", "unseen_paths": [], "limits": ["one token is shared"],
        "calls_total": 7, "status_classes": {"2xx": 7}, "not_a_call": 2,
        "lines_not_understood": 0,
        "callers": [
            {"caller": "sara", "unit": "script", "calls": 4, "last": 1794599000},
            {"caller": "quinn", "unit": "cli", "calls": 1, "last": 1794590000},
            {"caller": "sara", "unit": "cli", "calls": 2, "last": 1794599900}
        ]
    }"#;

    #[test]
    fn a_caller_counted_once_per_kind_of_client_is_added_up() {
        let door = OldDoor::parse(COUNTED).expect("the counter's own shape reads");
        let sara = door.seen("sara").expect("is counted");
        assert_eq!((sara.calls, sara.last), (6, Some(1794599900)));
        assert_eq!(sara.unit.as_deref(), Some("script, cli"));
        assert_eq!(door.seen("quinn").map(|c| c.calls), Some(1));
        assert_eq!(door.seen("mallory"), None, "no line is not a count of 0");

        let c = Calls::default();
        let cmp = c.comparison(&run(1794600100, Some(&names(&["sara"])), Some(&door)));
        let row = cmp.rows.iter().find(|r| r.caller == "sara").expect("has a row");
        assert_eq!(row.old_door.as_ref().map(|o| o.calls), Some(6));
    }

    #[test]
    fn a_misspelled_field_is_an_error_and_never_a_quiet_count() {
        let with = |extra: &str| format!(r#"{{"as_of": 1, "window_s": 60, "calls_total": 0, "callers": [], {extra}}}"#);
        for typo in [
            r#""unseen_path": ["direct to the server"]"#,
            r#""lines_not_understod": 7"#,
            r#""limit": ["one address is one pod"]"#,
        ] {
            assert!(OldDoor::parse(&with(typo)).is_err(), "{typo}");
        }
        let in_a_caller = r#"{"as_of": 1, "window_s": 60, "calls_total": 0, "callers": [{"caller": "a", "call": 2, "calls": 0, "last": null}]}"#;
        assert!(OldDoor::parse(in_a_caller).is_err());
        assert!(OldDoor::parse(&with(r#""unseen_paths": []"#)).is_ok());
    }

    #[test]
    fn a_note_that_names_nothing_or_fills_the_page_is_a_bad_file() {
        let with = |field: &str, notes: Vec<String>| {
            let notes = serde_json::to_string(&notes).unwrap();
            format!(r#"{{"as_of": 1, "window_s": 60, "calls_total": 0, "callers": [], "{field}": {notes}}}"#)
        };
        for field in ["unseen_paths", "limits"] {
            assert!(
                OldDoor::parse(&with(field, vec![" ".into()])).is_err(),
                "{field}: empty"
            );
            assert!(OldDoor::parse(&with(field, vec!["x".repeat(NOTE_BYTES_MAX + 1)])).is_err());
            assert!(OldDoor::parse(&with(field, vec!["x".repeat(NOTE_BYTES_MAX); NOTES_MAX])).is_ok());
            assert!(OldDoor::parse(&with(field, vec!["x".into(); NOTES_MAX + 1])).is_err());
        }
    }

    #[test]
    fn a_total_that_disagrees_with_its_callers_is_a_bad_file() {
        let wrong = COUNTED.replace(r#""calls_total": 7"#, r#""calls_total": 70"#);
        let err = OldDoor::parse(&wrong).expect_err("does not agree with itself");
        assert!(err.contains("70") && err.contains('7'), "{err}");
    }

    /// The counter's shape with other caller lines and, when given, another total.
    fn counted_with(lines: &str, total: Option<u64>) -> String {
        let start = COUNTED.find(r#""callers""#).expect("has callers");
        let file = format!("{}\"callers\": [{lines}]}}", &COUNTED[..start]);
        match total {
            Some(total) => file.replace(r#""calls_total": 7"#, &format!(r#""calls_total": {total}"#)),
            None => file.replace(r#""calls_total": 7, "#, ""),
        }
    }

    #[test]
    fn a_file_without_its_total_cannot_check_itself_and_is_a_bad_file() {
        let line = r#"{"caller": "sara", "calls": 7, "last": null}"#;
        assert!(OldDoor::parse(&counted_with(line, Some(7))).is_ok());
        let err = OldDoor::parse(&counted_with(line, None)).expect_err("no total");
        assert!(err.contains("calls_total"), "{err}");
    }

    /// Two lines that wrap to 0 when added must not read as nobody calling.
    #[test]
    fn lines_that_add_up_past_the_largest_count_never_read_as_a_quiet_door() {
        let lines = r#"{"caller": "a", "calls": 18446744073709551615, "last": null},
                       {"caller": "b", "calls": 1, "last": null}"#;
        for total in [Some(0), Some(u64::MAX), None] {
            assert!(OldDoor::parse(&counted_with(lines, total)).is_err(), "{total:?}");
        }
        // and a count that never went through `parse` still blocks
        let door = OldDoor {
            as_of: T0,
            window_s: RUN_WINDOW,
            callers: [u64::MAX, 1]
                .map(|calls| OldDoorCaller {
                    caller: "a".into(),
                    unit: None,
                    calls,
                    last: None,
                })
                .to_vec(),
            ..OldDoor::default()
        };
        assert_eq!(door.total(), u64::MAX);
        let cmp = Calls::default().comparison(&run(T0, Some(&names(&["a"])), Some(&door)));
        assert!(!cmp.ready_to_close);
        assert!(
            cmp.blockers.iter().any(|b| b.contains("the old door still took")),
            "{:?}",
            cmp.blockers
        );
    }

    #[test]
    fn the_status_and_the_squire_of_a_call_reach_its_row() {
        let labels = ["class-read", "st-502", "rule-r1", "id-sig", "sq-pages"];
        let v = calls(&[call(0, "quinn", "memory/homelab/recall", "svc_error", &labels)]).view(T0);
        let row = &v.not_ok.rows[0];
        assert_eq!(row.status.as_deref(), Some("502"));
        assert_eq!(row.squire.as_deref(), Some("pages"));
        assert!(!row.options);
    }

    #[test]
    fn a_call_through_a_squire_is_never_counted_with_the_callers_own() {
        let v = calls(&[
            call(0, "quinn", "memory/homelab/recall", "ok", &["class-read", "st-200"]),
            call(
                1,
                "quinn",
                "memory/homelab/recall",
                "ok",
                &["class-read", "st-200", "sq-pages"],
            ),
        ])
        .view(T0);
        let squires: Vec<_> = v.answered.rows.iter().map(|r| r.squire.as_deref()).collect();
        assert_eq!(squires.len(), 2, "two groups");
        assert!(squires.contains(&None) && squires.contains(&Some("pages")));
    }

    #[test]
    fn a_refused_options_is_its_own_row_and_says_so() {
        let v = calls(&[
            call(0, "quinn", "/s/**", "acl_denied", &["st-403", "id-sig", "op-options"]),
            call(1, "quinn", "/s/**", "acl_denied", &["st-403", "id-sig"]),
        ])
        .view(T0);
        let options: Vec<_> = v.not_ok.rows.iter().map(|r| r.options).collect();
        assert_eq!(options.len(), 2, "two groups");
        assert!(options.contains(&true) && options.contains(&false));
    }

    #[test]
    fn each_row_carries_the_verdict_the_page_words_it_by() {
        let v = calls(&[
            call(
                0,
                "quinn",
                "memory/homelab/recall",
                "store_warming",
                &["class-read", "st-503"],
            ),
            call(1, "quinn", "memory/homelab/recall", "acl_denied", &["st-403"]),
            call(2, "quinn", "memory/homelab/recall", "a_code_from_a_newer_bus", &[]),
            call(3, "quinn", "memory/homelab/recall", "ok", &["class-read", "st-200"]),
        ])
        .view(T0);
        let of = |outcome: &str| v.not_ok.rows.iter().find(|r| r.outcome == outcome).map(|r| r.verdict);
        assert_eq!(
            of("store_warming"),
            Some(Verdict::Failed),
            "a store failure is never a refusal"
        );
        assert_eq!(of("acl_denied"), Some(Verdict::Refused));
        assert_eq!(of("a_code_from_a_newer_bus"), Some(Verdict::NotUnderstood));
        assert_eq!(v.answered.rows[0].verdict, Verdict::Ok);
        let row = serde_json::to_value(&v.not_ok.rows[0]).expect("a row serializes");
        assert!(
            ["failed", "refused", "not_understood"].contains(&row["verdict"].as_str().unwrap_or("")),
            "the page reads the verdict as a snake_case word: {row}"
        );
    }

    #[test]
    fn key_bad_is_never_read_as_a_record_key() {
        // F-225: until the bus reserves the key `bad`, `key-bad` may also be a valid key of that
        // spelling. Either way it is counted as not valid and never shown as the record key.
        let done = |i: u64, key: &str| {
            let mut e = write(i, "quinn", &format!("r{i}"), "ph-done", "ok");
            e.labels.push(key.into());
            e
        };
        let c = calls(&[done(0, "key-mem:1"), done(1, "key-bad")]);
        let v = c.view(T0);
        let row = &v.answered.rows[0];
        assert_eq!(row.record_key.as_deref(), Some("mem:1"), "the newest valid key stays");
        assert_eq!(row.key_not_valid, 1);
        assert_eq!(v.key_not_valid, 1);

        let only_bad = calls(&[done(0, "key-bad")]).view(T0);
        assert_eq!(only_bad.answered.rows[0].record_key, None);
        assert_eq!(only_bad.key_not_valid, 1);
    }

    #[test]
    fn a_caller_line_the_page_cannot_trust_is_a_bad_file() {
        let long = "x".repeat(NAME_BYTES_MAX + 1);
        let fits = "x".repeat(NAME_BYTES_MAX);
        let line = |caller: &str, unit: &str, last: &str| {
            let file = format!(r#"{{"caller": "{caller}", "unit": "{unit}", "calls": 7, "last": {last}}}"#);
            OldDoor::parse(&counted_with(&file, Some(7)))
        };
        assert!(
            line(&fits, &fits, "1794600000").is_ok(),
            "as long as an identity, seen at as_of"
        );
        assert!(line("", "cli", "null").is_err(), "no name");
        assert!(line(&long, "cli", "null").is_err(), "name too long");
        assert!(line("sara", &long, "null").is_err(), "unit too long");
        assert!(line("sara", "", "null").is_err(), "a unit given, and empty");
        assert!(line("sara", "cli, script", "null").is_err(), "two units in one");
        assert!(line("sara", " ", "null").is_err(), "a unit of spaces");
        assert!(line("sara", "cli ", "null").is_err(), "a space after the unit");
        // The tab goes in as the JSON escape: the file stays valid and only the unit check refuses it.
        assert!(line("sara", "cli\\t", "null").is_err(), "a tab after the unit");
        assert!(
            line("sara", "\u{a0}cli", "null").is_err(),
            "a no-break space before the unit"
        );
        assert!(line("sara", " cli", "null").is_err(), "a space before the unit");
        assert!(
            line("sara", "cli", "1794600001").is_err(),
            "seen after the count was taken"
        );
    }

    #[test]
    fn a_kind_of_client_is_named_once_however_many_lines_carry_it() {
        let lines = r#"{"caller": "sara", "unit": "cli", "calls": 3, "last": null},
                       {"caller": "sara", "unit": "script", "calls": 2, "last": null},
                       {"caller": "sara", "unit": "cli", "calls": 2, "last": null}"#;
        let door = OldDoor::parse(&counted_with(lines, Some(7))).expect("reads");
        let sara = door.seen("sara").expect("is counted");
        assert_eq!((sara.calls, sara.unit.as_deref()), (7, Some("cli, script")));
    }

    /// A run with nothing in doubt but what the test passes in.
    fn run<'a>(now: i64, expected: Option<&'a [String]>, old: Option<&'a OldDoor>) -> Run<'a> {
        Run {
            now,
            window_s: RUN_WINDOW,
            expected,
            unread_lines: 0,
            old,
            ledger_behind: false,
        }
    }

    fn moved_of(c: &Comparison, caller: &str) -> Moved {
        c.rows.iter().find(|r| r.caller == caller).expect("a row").moved
    }

    #[test]
    fn a_caller_is_clean_only_after_a_success_with_no_trouble_since() {
        let c = calls(&[
            call(0, "never-ok", "memory/h/recall", "acl_denied", &[]),
            call(1, "fixed", "memory/h/recall", "acl_denied", &[]),
            at(T0 + 120, call(2, "fixed", "memory/h/recall", "ok", &[])),
            call(3, "broke", "memory/h/recall", "ok", &[]),
            at(T0 + 120, call(4, "broke", "memory/h/recall", "svc_error", &[])),
        ]);
        let cmp = c.comparison(&run(
            T0 + 130,
            Some(&names(&["never-ok", "fixed", "broke", "absent"])),
            None,
        ));
        assert_eq!(moved_of(&cmp, "never-ok"), Moved::Failing);
        assert_eq!(moved_of(&cmp, "fixed"), Moved::Clean);
        assert_eq!(moved_of(&cmp, "broke"), Moved::Failing);
        assert_eq!(moved_of(&cmp, "absent"), Moved::NotSeen);
    }

    /// A folded success is stamped with the end of its minute, so it sorts after a refusal that
    /// may in fact have come later. Inside one minute the caller is therefore not clean.
    #[test]
    fn trouble_in_the_same_minute_as_the_newest_success_is_not_clean() {
        let minute = T0 - T0.rem_euclid(60);
        let c = calls(&[
            at(minute + 30, call(0, "a", "memory/h/recall", "acl_denied", &[])),
            at(minute + 59, folded(1, "a", "memory/h/recall", "ok", 7, &[])),
        ]);
        let expected = names(&["a"]);
        assert_eq!(
            moved_of(&c.comparison(&run(minute + 70, Some(&expected), None)), "a"),
            Moved::Failing
        );

        let mut c = c;
        c.fold(&at(minute + 119, folded(2, "a", "memory/h/recall", "ok", 3, &[])));
        assert_eq!(
            moved_of(&c.comparison(&run(minute + 130, Some(&expected), None)), "a"),
            Moved::Clean
        );
    }

    #[test]
    fn a_stuck_write_keeps_a_caller_from_being_clean() {
        let c = calls(&[
            call(0, "quinn", "memory/h/recall", "ok", &[]),
            write(1, "quinn", "aa", "ph-intent", "pending"),
        ]);
        let expected = names(&["quinn"]);
        assert_eq!(
            moved_of(&c.comparison(&run(T0 + 10, Some(&expected), None)), "quinn"),
            Moved::Clean
        );
        assert_eq!(
            moved_of(&c.comparison(&run(T0 + 1000, Some(&expected), None)), "quinn"),
            Moved::Failing
        );
    }

    #[test]
    fn the_old_door_may_close_only_when_every_fact_is_in_and_agrees() {
        let c = calls(&[call(0, "quinn", "memory/h/recall", "ok", &[])]);
        let expected = names(&["quinn"]);
        let quiet = old_door(&[("quinn", 0)]);

        let ready = c.comparison(&run(T0 + 600, Some(&expected), Some(&quiet)));
        assert!(ready.ready_to_close, "{:?}", ready.blockers);

        let no_old_door = c.comparison(&run(T0 + 600, Some(&expected), None));
        assert!(
            !no_old_door.ready_to_close,
            "a missing old-door count is not a quiet old door"
        );

        let no_roster = c.comparison(&run(T0 + 600, None, Some(&quiet)));
        assert!(
            !no_roster.ready_to_close,
            "without a list nobody knows who has not moved"
        );

        let still_used = c.comparison(&run(T0 + 600, Some(&expected), Some(&old_door(&[("cron-backup", 3)]))));
        assert!(!still_used.ready_to_close);
        assert!(
            still_used.rows.iter().any(|r| r.caller == "cron-backup" && !r.expected),
            "an unlisted caller is shown"
        );

        let one_missing = c.comparison(&run(T0 + 600, Some(&names(&["quinn", "the-mac"])), Some(&quiet)));
        assert!(!one_missing.ready_to_close);

        let stale = c.comparison(&run(quiet.as_of + OLD_DOOR_FRESH + 1, Some(&expected), Some(&quiet)));
        assert!(
            !stale.ready_to_close,
            "an old count says nothing about the old door now"
        );
        let fresh = c.comparison(&run(quiet.as_of + OLD_DOOR_FRESH, Some(&expected), Some(&quiet)));
        assert!(fresh.ready_to_close, "{:?}", fresh.blockers);
    }

    fn ready() -> (Calls, Vec<String>, OldDoor) {
        let c = calls(&[call(0, "quinn", "memory/h/recall", "ok", &[])]);
        (c, names(&["quinn"]), old_door(&[("quinn", 0)]))
    }

    #[test]
    fn an_old_door_count_from_the_future_or_over_too_short_a_time_proves_nothing() {
        let (c, expected, quiet) = ready();
        let now = T0 + 600;
        assert!(c.comparison(&run(now, Some(&expected), Some(&quiet))).ready_to_close);

        let from_the_future = OldDoor {
            as_of: now + 1,
            ..quiet.clone()
        };
        let cmp = c.comparison(&run(now, Some(&expected), Some(&from_the_future)));
        assert!(!cmp.ready_to_close, "a count dated after now would stay fresh for ever");

        for window_s in [RUN_WINDOW - 1, 60, 0, -5] {
            let short = OldDoor {
                window_s,
                ..quiet.clone()
            };
            let cmp = c.comparison(&run(now, Some(&expected), Some(&short)));
            assert!(
                !cmp.ready_to_close,
                "{window_s} s of quiet says nothing about a weekly job"
            );
        }
    }

    /// A count that admits it missed something is not a count of nothing.
    #[test]
    fn an_old_door_count_with_unread_lines_or_a_way_it_cannot_see_proves_nothing() {
        let (c, expected, quiet) = ready();
        let now = T0 + 600;

        let unread = OldDoor {
            lines_not_understood: 1,
            ..quiet.clone()
        };
        let cmp = c.comparison(&run(now, Some(&expected), Some(&unread)));
        assert!(!cmp.ready_to_close, "an unread line may be a call");
        assert!(
            cmp.blockers.iter().any(|b| b.contains("lower bound")),
            "{:?}",
            cmp.blockers
        );

        let blind = OldDoor {
            unseen_paths: vec!["direct to the server".into()],
            limits: vec!["one address is one pod".into()],
            ..quiet.clone()
        };
        let cmp = c.comparison(&run(now, Some(&expected), Some(&blind)));
        assert!(!cmp.ready_to_close, "nothing seen on a way nobody watches is not quiet");
        assert!(
            cmp.blockers.iter().any(|b| b.contains("direct to the server")),
            "{:?}",
            cmp.blockers
        );
        assert_eq!(cmp.old_door_limits, vec!["one address is one pod".to_string()]);

        let only_limits = OldDoor {
            limits: vec!["one address is one pod".into()],
            ..quiet
        };
        assert!(
            c.comparison(&run(now, Some(&expected), Some(&only_limits)))
                .ready_to_close,
            "a stated limit is shown, it does not block by itself"
        );
    }

    #[test]
    fn a_success_older_than_the_run_window_is_stale_not_clean() {
        let (c, expected, _) = ready();
        let last_ok = T0;
        let inside = c.comparison(&run(last_ok + RUN_WINDOW, Some(&expected), None));
        assert_eq!(moved_of(&inside, "quinn"), Moved::Clean);
        let outside = c.comparison(&run(last_ok + RUN_WINDOW + 1, Some(&expected), None));
        assert_eq!(moved_of(&outside, "quinn"), Moved::Stale);

        let quiet = OldDoor {
            as_of: last_ok + RUN_WINDOW + 1,
            ..old_door(&[])
        };
        let cmp = c.comparison(&run(quiet.as_of, Some(&expected), Some(&quiet)));
        assert!(
            !cmp.ready_to_close,
            "a caller that has not run lately has not run clean"
        );
    }

    #[test]
    fn a_ledger_that_could_not_be_read_to_its_end_blocks_the_close() {
        let (c, expected, quiet) = ready();
        let behind = Run {
            ledger_behind: true,
            ..run(T0 + 600, Some(&expected), Some(&quiet))
        };
        assert!(!c.comparison(&behind).ready_to_close);
    }

    #[test]
    fn a_fold_that_dropped_or_could_not_read_an_entry_blocks_the_close() {
        let (_, expected, quiet) = ready();
        let ok = call(0, "quinn", "memory/h/recall", "ok", &[]);

        let mut no_path = call(1, "quinn", "x", "ok", &[]);
        no_path.peer = None;
        let unread = calls(&[ok.clone(), no_path]);
        assert!(
            !unread
                .comparison(&run(T0 + 600, Some(&expected), Some(&quiet)))
                .ready_to_close
        );

        let mut dropped = calls(&[ok]);
        dropped.open_dropped = 1;
        assert!(
            !dropped
                .comparison(&run(T0 + 600, Some(&expected), Some(&quiet)))
                .ready_to_close
        );
    }

    /// The old door knows a token or an address, never a bus identity, so its names match
    /// nobody on the list. Such a name blocks through its count, not for being unlisted.
    #[test]
    fn a_name_only_the_old_door_knows_blocks_by_its_count_and_never_for_being_unlisted() {
        let (c, expected, _) = ready();
        let now = T0 + 600;
        let quiet_address = old_door(&[("198.51.100.7", 0)]);
        let cmp = c.comparison(&run(now, Some(&expected), Some(&quiet_address)));
        assert!(cmp.ready_to_close, "{:?}", cmp.blockers);

        let busy_address = old_door(&[("198.51.100.7", 3)]);
        assert!(
            !c.comparison(&run(now, Some(&expected), Some(&busy_address)))
                .ready_to_close
        );

        // A caller of the NEW door that nobody listed is what "not on the list" means.
        let with_stranger = calls(&[
            call(0, "quinn", "memory/h/recall", "ok", &[]),
            call(1, "stranger", "memory/h/recall", "ok", &[]),
        ]);
        let cmp = with_stranger.comparison(&run(now, Some(&expected), Some(&quiet_address)));
        assert_eq!(cmp.blockers.len(), 1, "{:?}", cmp.blockers);
        assert!(cmp.blockers[0].contains("not on the list"));
    }

    #[test]
    fn a_success_dated_after_now_is_not_clean() {
        let expected = names(&["quinn"]);
        let c = calls(&[at(T0 + 3600, call(0, "quinn", "memory/h/recall", "ok", &[]))]);
        let cmp = c.comparison(&run(T0, Some(&expected), None));
        assert_eq!(moved_of(&cmp, "quinn"), Moved::Stale);
        // A folded entry is stamped with the end of its minute: the present minute is not "after".
        let minute_end = T0 - T0.rem_euclid(60) + 59;
        let c = calls(&[at(minute_end, call(0, "quinn", "memory/h/recall", "ok", &[]))]);
        assert_eq!(
            moved_of(&c.comparison(&run(T0, Some(&expected), None)), "quinn"),
            Moved::Clean
        );
    }

    /// The bus writes both entries of a write. A write finished by another name, or finished
    /// with no announcement, means the ledger is not what it should be, and a stuck write of
    /// the first caller may have vanished from the view.
    #[test]
    fn a_write_finished_by_another_or_never_announced_blocks_the_close() {
        let (_, expected, quiet) = ready();
        let ok = call(0, "quinn", "memory/h/recall", "ok", &[]);
        let now = T0 + 600;

        let by_another = calls(&[
            ok.clone(),
            write(1, "quinn", "aa", "ph-intent", "pending"),
            write(2, "sara", "aa", "ph-done", "ok"),
        ]);
        let cmp = by_another.comparison(&run(now, Some(&names(&["quinn", "sara"])), Some(&quiet)));
        assert!(
            cmp.blockers.iter().any(|b| b.contains("another caller's name")),
            "{:?}",
            cmp.blockers
        );

        let never_announced = calls(&[ok, write(1, "quinn", "aa", "ph-done", "ok")]);
        let cmp = never_announced.comparison(&run(now, Some(&expected), Some(&quiet)));
        assert!(
            cmp.blockers.iter().any(|b| b.contains("no announcement")),
            "{:?}",
            cmp.blockers
        );
    }

    #[test]
    fn an_empty_list_or_a_line_that_could_not_be_read_blocks_the_close() {
        let (c, expected, quiet) = ready();
        // Nobody called, nobody is listed, the old door is quiet: every row agrees, of none.
        let nobody = Calls::default();
        let empty = nobody.comparison(&run(T0 + 600, Some(&[]), Some(&quiet)));
        assert!(!empty.ready_to_close, "an empty list names nobody who must move");

        let typo = Run {
            unread_lines: 1,
            ..run(T0 + 600, Some(&expected), Some(&quiet))
        };
        assert!(!c.comparison(&typo).ready_to_close, "the unread line may be a caller");
    }

    #[test]
    fn the_old_door_blocker_names_what_was_counted() {
        let (c, expected, _) = ready();
        let by_connection = OldDoor {
            unit: Unit::Connections,
            ..old_door(&[("192.0.2.7", 4)])
        };
        let cmp = c.comparison(&run(T0 + 600, Some(&expected), Some(&by_connection)));
        assert!(
            cmp.blockers.iter().any(|b| b.contains("4 connection(s)")),
            "{:?}",
            cmp.blockers
        );
    }

    #[test]
    fn writes_that_finished_ok_are_counted_apart_from_reads() {
        let c = calls(&[
            call(0, "quinn", "memory/h/recall", "ok", &[]),
            write(1, "quinn", "aa", "ph-intent", "pending"),
            write(2, "quinn", "aa", "ph-done", "ok"),
            write(3, "quinn", "bb", "ph-intent", "pending"),
            write(4, "quinn", "bb", "ph-done", "upstream_error"),
        ]);
        let v = c.view(T0 + 10);
        assert_eq!((v.callers.rows[0].ok, v.callers.rows[0].wrote_ok), (2, 1));
    }

    #[test]
    fn a_done_entry_that_names_another_caller_than_its_intent_is_reported() {
        let v = calls(&[
            write(0, "quinn", "aa", "ph-intent", "pending"),
            write(1, "mallory", "aa", "ph-done", "ok"),
        ])
        .view(T0 + 10);
        assert_eq!((v.done_by_another, v.done_without_intent), (1, 0));
    }

    /// A caller on the new door that nobody listed proves the list is incomplete, and an
    /// incomplete list cannot say every caller has moved.
    #[test]
    fn an_unlisted_caller_on_the_new_door_blocks_the_close() {
        let c = calls(&[
            call(0, "quinn", "memory/h/recall", "ok", &[]),
            call(1, "a-forgotten-job", "memory/h/recall", "ok", &[]),
        ]);
        let cmp = c.comparison(&run(
            T0 + 10,
            Some(&names(&["quinn"])),
            Some(&old_door(&[("quinn", 0)])),
        ));
        assert!(!cmp.ready_to_close);
        assert!(
            cmp.blockers.iter().any(|b| b.contains("not on the list")),
            "{:?}",
            cmp.blockers
        );
    }

    #[test]
    fn a_caller_whose_only_call_is_a_write_that_hangs_has_a_row_and_is_failing() {
        let c = calls(&[write(0, "the-mac", "aa", "ph-intent", "pending")]);
        let cmp = c.comparison(&run(T0 + 1000, None, None));
        assert_eq!(moved_of(&cmp, "the-mac"), Moved::Failing);
        assert_eq!(c.view(T0 + 1000).callers.rows[0].stuck, 1);
    }

    #[test]
    fn a_caller_the_old_door_did_not_name_has_no_old_door_count_rather_than_zero() {
        let c = calls(&[call(0, "quinn", "memory/h/recall", "ok", &[])]);
        let cmp = c.comparison(&run(T0 + 10, Some(&names(&["quinn"])), Some(&old_door(&[]))));
        assert_eq!(cmp.rows[0].old_door, None);
    }
}
