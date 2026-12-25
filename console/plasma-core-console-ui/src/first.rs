// SPDX-License-Identifier: AGPL-3.0-only

//! The first screen (A-258 section 5), as plain values made by fixed rules: one sentence,
//! what needs the operator, one card an agent, the live feed in sentences, the refusals, and
//! the one fixed place that reads "live", "behind by n" or "disconnected".
//!
//! Nothing here reads the DOM or the network. The view (`first_view`) draws these values and
//! decides nothing, so every rule on the screen has a native test at the bottom of this file.
//!
//! Three things hold everywhere in this module.
//!
//! - **Nothing here is green.** Every number on this screen is the reader's answer, served
//!   to the page and not checked by it. A green mark means "this page checked it" (finding
//!   41), and this page's own check of the ledger is the verdict strip under the header.
//!   [`Look`] therefore has no green in it: the first screen cannot draw one.
//! - **A doubt comes before every other state** (finding 39). While the ledger is known to
//!   have changed behind the fold, every count and card is "from before the change".
//! - **Quiet and broken never look the same.** A panel whose answer could not be read says
//!   so in its own place ([`Panel::Failed`]), and the others go on (finding 40).
//!
//! What slice 0 cannot know is said on the screen, never left blank: what an agent is doing
//! in its own words and whom it waits for are reported by the session gates, which are not
//! built yet, and questions addressed to the operator arrive with the box.

use std::collections::{BTreeMap, BTreeSet};

use crate::live::{Follow, Link};
use crate::timeline::et_time;
use crate::types::{ApiError, Expected, IndexState, LiveEntry, Overview, Security, SecurityGroup, Stuck, Terminals};

/// An agent seen on the bus within this many seconds is "active".
pub const ACTIVE_WINDOW: i64 = 15 * 60;

/// A security event needs the operator for this long after it happened: one day.
pub const SECURITY_FRESH: i64 = 24 * 3600;

/// How many tasks the feed panel shows, newest first.
pub const FEED_TASKS: usize = 30;

/// The words on everything that was counted before the ledger changed.
pub const BEFORE_THE_CHANGE: &str = "from before the change";

/// The words in a panel's place when it cannot be drawn.
pub const NOT_DRAWN: &str = "this panel could not be drawn";

/// Sources of refusals that do not report to this page. Listed on the screen from the first
/// day, so that silence here is never read as "nothing was refused" there.
pub const NOT_REPORTING: [&str; 4] = [
    "cluster admission",
    "git hooks",
    "the build service",
    "the agents' own guard hooks",
];

/// What slice 0 says where an agent's own words would be.
pub const WORDS_NOT_REPORTED: &str = "what it is doing: not reported until the session gates are built";
/// What slice 0 says where the one an agent waits for would be.
pub const WAITS_NOT_REPORTED: &str = "who it waits for: not reported until the session gates are built";
/// What the needs-you panel says about the questions it cannot show yet.
pub const QUESTIONS_LATER: &str =
    "Questions that agents address to you are not shown here yet: they arrive with the box.";

/// How a value is drawn. There is no green here, on purpose: see the module's first lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Look {
    /// Trouble.
    Bad,
    /// Worth a look.
    Warn,
    /// Served by the reader and not checked by this page: plain text, no tick.
    Plain,
    /// Not current, or nothing to say.
    Grey,
}

impl Look {
    /// The style class. None of them is the page's green.
    pub fn class(self) -> &'static str {
        match self {
            Look::Bad => "st-bad",
            Look::Warn => "st-warn",
            Look::Plain => "st-plain",
            Look::Grey => "st-grey",
        }
    }
}

/// One panel's answer from the reader.
#[derive(Debug, Clone, Default)]
pub enum Panel<T> {
    /// Asked for, not answered yet.
    #[default]
    Waiting,
    Ready(T),
    /// The answer did not come or could not be read. `at` is when, as the device's clock
    /// had it: the reader cannot say when it failed to answer.
    Failed {
        why: String,
        at: String,
    },
}

impl<T> Panel<T> {
    pub fn ready(&self) -> Option<&T> {
        match self {
            Panel::Ready(v) => Some(v),
            _ => None,
        }
    }

    /// The line a failed panel shows in its own place.
    pub fn failure(&self) -> Option<String> {
        match self {
            Panel::Failed { why, at } => Some(format!("{NOT_DRAWN} ({at}): {why}")),
            _ => None,
        }
    }
}

/// Everything the first screen was served.
#[derive(Debug, Clone, Default)]
pub struct Views {
    pub overview: Panel<Overview>,
    pub security: Panel<Security>,
    pub expected: Panel<Expected>,
    pub terminals: Panel<Terminals>,
}

/// "1 minute", "40 minutes", "3 hours", "2 days": how long, in words, rounded down.
pub fn age(seconds: i64) -> String {
    let s = seconds.max(0);
    if s < 60 {
        "under a minute".to_string()
    } else if s < 2 * 3600 {
        count(s / 60, "minute")
    } else if s < 48 * 3600 {
        count(s / 3600, "hour")
    } else {
        count(s / 86_400, "day")
    }
}

/// "1 message", "3 messages".
fn count(n: impl Into<i128>, what: &str) -> String {
    let n = n.into();
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

/// How long ago `then` was, counted on the reader's clock.
fn since(now: i64, then: Option<i64>) -> Option<String> {
    then.map(|t| age(now - t))
}

/// The doubt, if the ledger is known to have changed behind the fold: from any view that
/// says so, or from the live feed, whichever knew first.
pub fn doubt(v: &Views, f: &Follow) -> Option<String> {
    let from_views = [
        v.overview.ready().map(|o| &o.index),
        v.security.ready().map(|s| &s.index),
    ]
    .into_iter()
    .flatten()
    .find_map(|ix| ix.ledger_changed);
    match (from_views, f.doubt()) {
        (Some(n), _) => Some(format!("the ledger changed behind entry {n}")),
        (None, Some(text)) => Some(text.to_string()),
        (None, None) => None,
    }
}

/// Whether nothing was read because there is nothing to read: the first start of a ledger.
fn no_entry_yet(ix: &IndexState, refresh_error: Option<&ApiError>) -> bool {
    refresh_error.is_none() && ix.next == 0 && ix.size == 0
}

/// Why this answer does not cover the whole ledger, or `None` when it does. The reader folds
/// a long ledger over several answers, so its first ones after a restart leave entries out.
/// While something is left out, what was found stands, and nothing may be said from what was
/// not found: "nothing needs you", "none stuck", "never seen".
fn not_whole(ix: &IndexState, refresh_error: Option<&ApiError>) -> Option<String> {
    if no_entry_yet(ix, refresh_error) {
        None
    } else if refresh_error.is_some() {
        Some("the reader cannot read the ledger".to_string())
    } else if ix.behind > 0 {
        let are = if ix.behind == 1 { "is" } else { "are" };
        Some(format!("{} {are} not read", ledger_entries(ix.behind)))
    } else if !ix.chain_ok {
        Some("the reader found a broken link in the ledger".to_string())
    } else if ix.refused > 0 {
        Some(format!("{} did not verify", ledger_entries(ix.refused)))
    } else if ix.unknown > 0 {
        let are = if ix.unknown == 1 { "is" } else { "are" };
        Some(format!(
            "{} {are} of a kind the reader does not know",
            ledger_entries(ix.unknown)
        ))
    } else {
        None
    }
}

/// [`not_whole`] for the overview, which the sentence, the pane and the cards are made from.
fn overview_not_whole(o: &Overview) -> Option<String> {
    not_whole(&o.index, o.refresh_error.as_ref())
}

/// The one fixed place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixed {
    pub text: String,
    pub look: Look,
}

impl Fixed {
    fn new(look: Look, text: impl Into<String>) -> Fixed {
        Fixed {
            text: text.into(),
            look,
        }
    }
}

/// What the fixed place reads. The order is the rule: the first line that applies wins.
pub fn fixed(v: &Views, f: &Follow) -> Fixed {
    if let Some(d) = doubt(v, f) {
        return Fixed::new(Look::Bad, d);
    }
    if f.link() == Link::Lost {
        return Fixed::new(Look::Warn, "disconnected");
    }
    let o = match &v.overview {
        Panel::Ready(o) => o,
        Panel::Failed { .. } => return Fixed::new(Look::Bad, "the reader's answer could not be read"),
        Panel::Waiting => return Fixed::new(Look::Grey, "connecting"),
    };
    let ix = &o.index;
    if no_entry_yet(ix, o.refresh_error.as_ref()) {
        return Fixed::new(Look::Grey, "the ledger has no entry yet");
    }
    if let Some(e) = &o.refresh_error {
        return Fixed::new(Look::Bad, format!("the reader cannot read the ledger: {}", e.code));
    }
    if !ix.chain_ok {
        return Fixed::new(Look::Bad, "the reader found a broken link in the ledger");
    }
    if ix.refused > 0 {
        return Fixed::new(Look::Bad, format!("{} did not verify", ledger_entries(ix.refused)));
    }
    if ix.behind > 0 {
        return Fixed::new(Look::Warn, format!("behind by {}", ix.behind));
    }
    // Open again is not yet live: until an event was read, the feed's fault still stands.
    if f.link() == Link::Connecting || f.troubled() {
        return Fixed::new(Look::Grey, "connecting");
    }
    Fixed::new(Look::Plain, "live")
}

/// Put after a statement that an unread entry could change.
const AS_FAR_AS_READ: &str = ", as far as the reader has read";

/// One thing that needs the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Need {
    pub text: String,
    pub look: Look,
    /// Counted from the fold, and so "from before the change" while a doubt stands.
    pub counted: bool,
}

fn need(look: Look, counted: bool, text: String) -> Need {
    Need { text, look, counted }
}

/// What the "Needs you" pane says when [`needs`] is empty. "Nothing needs you" is a statement
/// about the bus, so it is said only with an overview that was read and that covers the whole
/// ledger. Before the reader has answered, after an answer that did not come or could not be
/// read, and while the reader has not read every entry, the page does not know, and says that
/// in grey.
pub fn needs_empty(v: &Views) -> (Look, String) {
    let (look, said) = match &v.overview {
        Panel::Ready(o) => match overview_not_whole(o) {
            Some(why) => return (Look::Grey, format!("Not known yet: {why}")),
            None => (Look::Plain, "Nothing needs you"),
        },
        Panel::Waiting => (Look::Grey, "Not known yet: the reader has not answered"),
        Panel::Failed { .. } => (Look::Grey, "Not known: the reader's answer could not be read"),
    };
    (look, said.to_string())
}

/// The grey line under a list of [`needs`] that may not be all of it.
pub fn needs_more(v: &Views) -> Option<String> {
    let why = overview_not_whole(v.overview.ready()?)?;
    Some(format!("More may need you: {why}."))
}

/// What needs the operator, from the ledger alone. Empty reads what [`needs_empty`] says.
pub fn needs(v: &Views, f: &Follow) -> Vec<Need> {
    let mut out = Vec::new();
    if let Some(d) = doubt(v, f) {
        out.push(need(
            Look::Bad,
            false,
            format!(
                "{}. Nothing on this page is current until the reader has read the ledger again.",
                sentence_case(&d)
            ),
        ));
    }
    let Some(o) = v.overview.ready() else {
        return out;
    };
    if let Some(e) = &o.refresh_error {
        out.push(need(
            Look::Bad,
            false,
            format!("The reader cannot read the ledger: {} ({}).", e.detail, e.code),
        ));
    }
    if !o.index.chain_ok && !no_entry_yet(&o.index, o.refresh_error.as_ref()) {
        out.push(need(
            Look::Bad,
            true,
            "The reader found a broken link in the ledger.".to_string(),
        ));
    }
    if o.index.refused > 0 {
        out.push(need(
            Look::Bad,
            true,
            format!(
                "{} did not verify and are counted nowhere.",
                ledger_entries(o.index.refused)
            ),
        ));
    }
    for s in o.stuck.rows.iter().filter(|s| s.reason == "dead") {
        out.push(need(
            Look::Bad,
            true,
            format!(
                "{} to {} ended undelivered{}.",
                count(s.count, "message"),
                s.name,
                since(o.now, s.oldest)
                    .map(|a| format!(", the oldest {a} ago"))
                    .unwrap_or_default()
            ),
        ));
    }
    // The reader sends its top rows only. An agent whose mail ended undelivered may be
    // below them, so the reader counts those rows over its whole list.
    let named = o.stuck.rows.iter().filter(|s| s.reason == "dead").count() as u64;
    let more = o.stuck_dead.saturating_sub(named);
    if more > 0 {
        out.push(need(
            Look::Bad,
            true,
            format!(
                "Mail to {} ended undelivered and is not named here.",
                count(more, if named > 0 { "more agent" } else { "agent" })
            ),
        ));
    }
    // The enrolment may be in an entry that is not read.
    let so_far = overview_not_whole(o).map_or("", |_| AS_FAR_AS_READ);
    for name in &o.enrolment.missing.rows {
        out.push(need(
            Look::Warn,
            true,
            format!("{name} is expected and is not enrolled on the bus{so_far}."),
        ));
    }
    let more = o
        .enrolment
        .missing
        .total
        .saturating_sub(o.enrolment.missing.rows.len() as u64);
    if more > 0 {
        out.push(need(
            Look::Warn,
            true,
            format!("{more} more expected and not enrolled, not named here."),
        ));
    }
    for name in &o.enrolment.suspended {
        out.push(need(Look::Warn, true, format!("{name} is suspended on the bus.")));
    }
    if let Some(said) = security_needs(v, o) {
        out.push(need(
            Look::Bad,
            true,
            format!(
                "{} on record, {said}",
                count(o.denials.security_events, "security event")
            ),
        ));
    }
    out
}

/// Whether the security events on record need the operator now, and what is known of when
/// the latest was. They are counted apart from refusals, so "no action refused" says nothing
/// about them. One needs the operator while it is fresh ([`SECURITY_FRESH`]), and also when
/// this page cannot tell how old the latest is: the list was not read, the reader left
/// groups out of it, or a group in it has no time. The screen is said to name them only when
/// its list is whole and shows one.
fn security_needs(v: &Views, o: &Overview) -> Option<String> {
    if o.denials.security_events == 0 {
        return None;
    }
    let groups = v.security.ready().map(|s| &s.groups);
    let security = || {
        groups
            .into_iter()
            .flat_map(|g| g.rows.iter())
            .filter(|g| g.kind == "security")
    };
    let all_sent = groups.is_some_and(|g| g.total <= g.rows.len() as u64);
    // A group with no time may be the latest one: with one of those, the latest is not known.
    let latest = if security().all(|g| g.last.is_some()) {
        security().filter_map(|g| g.last).max()
    } else {
        None
    };
    let when = match latest {
        Some(t) if o.now - t <= SECURITY_FRESH => format!("the latest {} ago", age(o.now - t)),
        Some(_) if all_sent => return None,
        _ => "and when the latest was is not known here".to_string(),
    };
    let named = if !all_sent {
        "This screen may not name them: its list of refusals is not whole."
    } else if security().next().is_none() {
        "The refusals on this screen show none of them."
    } else {
        "The refusals on this screen name them."
    };
    Some(format!("{when}. {named}"))
}

fn ledger_entries(n: u64) -> String {
    if n == 1 {
        "1 ledger entry".to_string()
    } else {
        format!("{n} ledger entries")
    }
}

fn sentence_case(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// One agent's card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    pub name: String,
    /// The state light's word: `stuck`, `mail waiting`, `active`, `quiet`, `never seen`,
    /// `not sent`, `not known`.
    pub light: &'static str,
    pub look: Look,
    /// The state in a sentence.
    pub line: String,
    /// When it was last on the bus.
    pub seen: String,
    /// Seen on the bus within [`ACTIVE_WINDOW`] and not stuck.
    pub active: bool,
    /// How long its oldest stuck message has been stuck, in seconds.
    pub stuck_for: Option<i64>,
    /// Its present terminal, when the desk lists one. It opens outside the page.
    pub terminal: Option<String>,
}

fn stuck_line(now: i64, s: &Stuck) -> String {
    let oldest = since(now, s.oldest)
        .map(|a| format!(", the oldest for {a}"))
        .unwrap_or_default();
    match s.reason.as_str() {
        "not_collected" => format!("{} not collected{oldest}", count(s.count, "message")),
        "not_acked" => format!("{} collected and not finished{oldest}", count(s.count, "message")),
        "dead" => format!("{} ended undelivered", count(s.count, "message")),
        // A reason this page has no sentence for is shown as the reader names it.
        other => format!("{}: {}{oldest}", other, s.count),
    }
}

/// Whether a terminal's address may be drawn as a link: a path on this console, or another
/// site over TLS. Anything else, a script address above all, is not a link here.
pub fn opens(url: &str) -> bool {
    let no_control = !url.chars().any(|c| c.is_control() || c.is_whitespace());
    let on_this_console = url.starts_with('/') && !url.starts_with("//");
    no_control && (on_this_console || url.starts_with("https://"))
}

/// What every panel says while the page is cut off from the reader: its data has stopped.
pub fn stopped(f: &Follow) -> Option<&'static str> {
    (f.link() == Link::Lost).then_some("data stopped: the page is disconnected and is trying again")
}

/// One card an agent: everyone on the roster, and everyone the fold has seen. Trouble first.
pub fn cards(v: &Views) -> Vec<Card> {
    let Some(o) = v.overview.ready() else {
        return Vec::new();
    };
    let mut names: BTreeSet<&str> = BTreeSet::new();
    if let Some(e) = v.expected.ready().filter(|e| e.configured) {
        names.extend(e.expected.iter().map(|n| n.name.as_str()));
    }
    names.extend(o.last_activity.rows.iter().map(|s| s.name.as_str()));
    names.extend(o.waiting.rows.iter().map(|w| w.name.as_str()));
    names.extend(o.stuck.rows.iter().map(|s| s.name.as_str()));

    let seen: BTreeMap<&str, i64> = o.last_activity.rows.iter().map(|s| (s.name.as_str(), s.last)).collect();
    // The reader sends the last time of its most recent agents only, and the total beside
    // them. When the total is larger, a name with no time may be one of those left out.
    let sent = o.last_activity.rows.len() as u64;
    let cut = o.last_activity.total > sent;
    let unread = overview_not_whole(o);
    let so_far = unread.as_ref().map_or("", |_| AS_FAR_AS_READ);
    let terminals: BTreeMap<&str, &str> = v
        .terminals
        .ready()
        .map(|t| t.terminals.iter().map(|t| (t.name.as_str(), t.url.as_str())).collect())
        .unwrap_or_default();

    let mut out: Vec<Card> = names
        .into_iter()
        .map(|name| {
            let stuck: Vec<&Stuck> = o.stuck.rows.iter().filter(|s| s.name == name).collect();
            let waiting = o.waiting.rows.iter().find(|w| w.name == name);
            let last = seen.get(name).copied().or(waiting.and_then(|w| w.last));
            let recent = last.is_some_and(|l| o.now - l <= ACTIVE_WINDOW);
            // No time for this name, and the reader left agents out: the page was not told
            // when it was last on the bus. That is not "never".
            let not_sent = last.is_none() && cut;
            let seen = match last {
                Some(l) => format!("last on the bus {} ago, {}{so_far}", age(o.now - l), et_time(l)),
                None if not_sent => "last time on the bus not sent by the reader".to_string(),
                None if unread.is_some() => "not found on the bus, as far as the reader has read".to_string(),
                None => "never on the bus, as far as the reader has read".to_string(),
            };
            let (light, look, line) = if !stuck.is_empty() {
                let line = stuck
                    .iter()
                    .map(|s| stuck_line(o.now, s))
                    .collect::<Vec<_>>()
                    .join("; ");
                ("stuck", Look::Bad, line)
            } else if let Some(w) = waiting.filter(|w| w.waiting > 0) {
                let oldest = since(o.now, w.oldest_waiting)
                    .map(|a| format!(", the oldest for {a}"))
                    .unwrap_or_default();
                (
                    "mail waiting",
                    Look::Warn,
                    format!("{} waiting for it{oldest}", count(w.waiting, "message")),
                )
            } else if recent {
                ("active", Look::Plain, "on the bus in the last 15 minutes".to_string())
            } else if let Some(why) = &unread {
                // Its newest entry may be among those not read, so it is neither quiet nor
                // never seen.
                ("not known", Look::Grey, format!("not known yet: {why}"))
            } else if last.is_some() {
                (
                    "quiet",
                    Look::Grey,
                    "nothing from it on the bus in the last 15 minutes".to_string(),
                )
            } else if not_sent {
                (
                    "not sent",
                    Look::Grey,
                    format!(
                        "the reader sent the last time of {} only, and this one is not among them",
                        count(sent, "agent")
                    ),
                )
            } else {
                ("never seen", Look::Grey, "expected, and not seen".to_string())
            };
            Card {
                name: name.to_string(),
                light,
                look,
                line,
                seen,
                active: recent && stuck.is_empty(),
                stuck_for: stuck.iter().filter_map(|s| s.oldest).min().map(|t| o.now - t),
                terminal: terminals.get(name).filter(|u| opens(u)).map(|u| (*u).to_string()),
            }
        })
        .collect();
    out.sort_by(|a, b| (a.look, &a.name).cmp(&(b.look, &b.name)));
    out
}

/// What the cards leave out, said under them.
pub fn cards_note(v: &Views) -> Option<String> {
    let o = v.overview.ready()?;
    let more = [
        o.last_activity.total.saturating_sub(o.last_activity.rows.len() as u64),
        o.stuck.total.saturating_sub(o.stuck.rows.len() as u64),
        o.waiting.total.saturating_sub(o.waiting.rows.len() as u64),
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    (more > 0).then(|| format!("The reader sent its top rows only: up to {more} more are not on a card."))
}

/// The one sentence at the top.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sentence {
    pub text: String,
    /// Counted before the ledger changed: drawn grey, with [`BEFORE_THE_CHANGE`] beside it.
    pub stale: bool,
    /// Grey while the reader has not read the whole ledger.
    pub look: Look,
}

/// The sentence, by fixed rules and never by a model.
pub fn sentence(v: &Views, f: &Follow) -> Sentence {
    let stale = doubt(v, f).is_some();
    let o = match &v.overview {
        Panel::Ready(o) => o,
        Panel::Waiting => {
            return Sentence {
                text: "Reading the bus.".to_string(),
                stale,
                look: Look::Plain,
            };
        }
        Panel::Failed { .. } => {
            return Sentence {
                text: "The first screen could not be read.".to_string(),
                stale,
                look: Look::Plain,
            };
        }
    };
    if !stale && no_entry_yet(&o.index, o.refresh_error.as_ref()) {
        return Sentence {
            text: "The ledger has no entry yet.".to_string(),
            stale,
            look: Look::Plain,
        };
    }
    let n = needs(v, f).len();
    if let Some(why) = overview_not_whole(o) {
        return Sentence {
            text: sentence_so_far(n, o, &cards(v), &why),
            stale,
            look: Look::Grey,
        };
    }
    let needs = match n {
        0 => "Nothing needs you".to_string(),
        1 => "1 thing needs you".to_string(),
        n => format!("{n} things need you"),
    };
    let cards = cards(v);
    let active = cards.iter().filter(|c| c.active).count();
    let agents = match active {
        0 => "No agent active".to_string(),
        1 => "1 agent active".to_string(),
        n => format!("{n} agents active"),
    };
    let stuck: Vec<&Card> = cards.iter().filter(|c| c.light == "stuck").collect();
    let stuck = match (stuck.len(), stuck.iter().filter_map(|c| c.stuck_for).max()) {
        (0, _) => "none stuck".to_string(),
        (n, Some(longest)) => format!("{n} stuck for {}", age(longest)),
        (n, None) => format!("{n} stuck"),
    };
    let refused = match o.denials.last_day.count {
        0 => "No action refused in the last day".to_string(),
        1 => "1 action refused in the last day".to_string(),
        n => format!("{n} actions refused in the last day"),
    };
    // Security events are not refusals and are not in that count. With any on record the
    // sentence names them, so that "no action refused" is never the whole of it.
    let security = match o.denials.security_events {
        0 => String::new(),
        n => format!("; {} on record", count(n, "security event")),
    };
    Sentence {
        text: format!("{needs}. {agents}, {stuck}. {refused}{security}."),
        stale,
        look: Look::Plain,
    }
}

/// The sentence while the reader has not read the whole ledger, and `why`. It names what was
/// found and never a zero: a count of nothing is not known yet.
fn sentence_so_far(needs: usize, o: &Overview, cards: &[Card], why: &str) -> String {
    let needs = match needs {
        0 => format!("Not known yet whether anything needs you: {why}."),
        1 => format!("1 thing needs you, and more may: {why}."),
        n => format!("{n} things need you, and more may: {why}."),
    };
    let active = cards.iter().filter(|c| c.active).count() as u64;
    let stuck = cards.iter().filter(|c| c.light == "stuck").count() as u64;
    let found: Vec<String> = [
        (active, "agent", " active"),
        (stuck, "agent", " stuck"),
        (o.denials.last_day.count, "action", " refused in the last day"),
        (o.denials.security_events, "security event", " on record"),
    ]
    .into_iter()
    .filter(|(n, _, _)| *n > 0)
    .map(|(n, what, state)| format!("{}{state}", count(n, what)))
    .collect();
    if found.is_empty() {
        needs
    } else {
        format!("{needs} Found so far: {}.", found.join(", "))
    }
}

/// A refusal's reason in a sentence, for the codes this page knows. `None` for any other
/// code: the caller then shows the code itself, never nothing.
pub fn reason_sentence(code: &str) -> Option<&'static str> {
    match code {
        "acl_denied" => Some("it is not allowed to make that call"),
        "forged_sender" => Some("a message named a sender other than the identity that signed it"),
        _ => None,
    }
}

fn reason(code: &str) -> String {
    match reason_sentence(code) {
        Some(s) => s.to_string(),
        None if code.is_empty() => "no reason was recorded".to_string(),
        None => format!("code {code}"),
    }
}

/// Who a refusal was about. A name nobody proved is shown as that.
fn who(actor: &str, claimed: Option<&str>) -> String {
    match claimed {
        Some(c) => format!("a caller that did not prove who it is, claiming to be {c} (unverified)"),
        None if actor.is_empty() => "a caller with no name".to_string(),
        None => actor.to_string(),
    }
}

fn times(n: u64) -> String {
    match n {
        1 => "once".to_string(),
        n => format!("{n} times"),
    }
}

/// One line of the refusals lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub text: String,
    pub look: Look,
    /// Counted from the fold, and so "from before the change" while a doubt stands.
    pub counted: bool,
}

fn group_line(g: &SecurityGroup) -> String {
    let last = g.last.map(|t| format!("; last {}", et_time(t))).unwrap_or_default();
    let who = who(&g.actor, g.claimed.as_deref());
    if g.kind == "security" {
        format!(
            "Security event, {}: {} ({who}){last}",
            times(g.total),
            reason(&g.reason)
        )
    } else {
        format!("{who} was refused {}: {}{last}", times(g.total), reason(&g.reason))
    }
}

/// What the refusals lane says when [`refusals`] is empty: by the same rule as
/// [`needs_empty`], on the answer the lane is made from. `None` before that answer was read.
pub fn refusals_empty(v: &Views) -> Option<(Look, String)> {
    let s = v.security.ready()?;
    Some(match not_whole(&s.index, s.refresh_error.as_ref()) {
        Some(why) => (
            Look::Grey,
            format!("Not known yet whether anything was refused: {why}."),
        ),
        None => (
            Look::Plain,
            "Nothing refused on the bus, as far as the reader has read.".to_string(),
        ),
    })
}

/// The refusals lane: the doubt first when there is one, then one line a group, repeats
/// folded into a count.
pub fn refusals(v: &Views, f: &Follow) -> Vec<Refusal> {
    let mut out = Vec::new();
    if doubt(v, f).is_some() {
        out.push(Refusal {
            text: "Security event: the ledger got shorter or was replaced".to_string(),
            look: Look::Bad,
            counted: false,
        });
    }
    let Some(s) = v.security.ready() else {
        return out;
    };
    out.extend(s.groups.rows.iter().map(|g| Refusal {
        text: group_line(g),
        look: if g.kind == "security" { Look::Bad } else { Look::Warn },
        counted: true,
    }));
    let more = s.groups.total.saturating_sub(s.groups.rows.len() as u64);
    if more > 0 {
        out.push(Refusal {
            text: format!("{} of refusals not shown here", count(more, "more group")),
            look: Look::Plain,
            counted: true,
        });
    }
    out
}

/// One task's lines in the live feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    /// Who the task is between, by name. No id: one key shows `id`.
    pub title: String,
    /// The task's id on the bus, shown only on request.
    pub id: Option<String>,
    pub lines: Vec<Line>,
}

/// One entry of the live feed, in a sentence. Never a message's text: the feed has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub index: u64,
    pub text: String,
    pub look: Look,
}

fn label<'a>(e: &'a LiveEntry, prefix: &str) -> Option<&'a str> {
    e.labels.iter().find_map(|l| l.strip_prefix(prefix))
}

/// One entry in a sentence. `sent` is when the message it is about was sent, when the page
/// has drawn that send.
fn line(e: &LiveEntry, sent: Option<i64>) -> Line {
    let at = e.ts.map(et_time).unwrap_or_else(|| "no time recorded".to_string());
    let actor = e.actor.as_deref().unwrap_or("(nobody named)");
    let peer = e.peer.as_deref().unwrap_or("(nobody named)");
    let after = match (sent, e.ts) {
        (Some(s), Some(t)) if t >= s => Some(age_short(t - s)),
        _ => None,
    };
    if !e.verified {
        return Line {
            index: e.index,
            text: format!(
                "an entry did not verify and is counted nowhere{}",
                e.error.as_deref().map(|x| format!(" ({x})")).unwrap_or_default()
            ),
            look: Look::Bad,
        };
    }
    let outcome = e.outcome.as_deref().unwrap_or("");
    let (look, text) = match e.ev.as_deref().unwrap_or("") {
        "send" => (Look::Plain, format!("{actor} sent {peer} a message, {at}")),
        "deliver" => match after {
            Some(a) => (Look::Plain, format!("{actor} picked it up after {a}, {at}")),
            None => (Look::Plain, format!("{actor} picked up a message, {at}")),
        },
        "ack" => match after {
            Some(a) => (Look::Plain, format!("{actor} finished it {a} after it was sent, {at}")),
            None => (Look::Plain, format!("{actor} finished a message, {at}")),
        },
        "nack" => (Look::Warn, format!("{actor} gave a message back, {at}")),
        "lease_expired" => (
            Look::Warn,
            format!("{actor} did not finish a message in its time; it goes out again, {at}"),
        ),
        "dead" => (Look::Bad, format!("a message to {actor} ended undelivered, {at}")),
        "deny" => (
            Look::Warn,
            format!(
                "{} was refused: {}, {at}",
                who(e.actor.as_deref().unwrap_or(""), e.claimed.as_deref()),
                reason(outcome)
            ),
        ),
        "deny_summary" => (
            Look::Warn,
            format!(
                "{} was refused {}: {}, {at}",
                who(e.actor.as_deref().unwrap_or(""), e.claimed.as_deref()),
                times(e.count.unwrap_or(1)),
                reason(outcome)
            ),
        ),
        "security" => (
            Look::Bad,
            format!(
                "security event: {} ({}), {at}",
                reason(outcome),
                who(e.actor.as_deref().unwrap_or(""), e.claimed.as_deref())
            ),
        ),
        "registry" => (
            Look::Plain,
            format!(
                "the registry: {} of {} by {actor}, {at}",
                label(e, "op-").unwrap_or("a change"),
                label(e, "subject-").unwrap_or("an identity")
            ),
        ),
        // A kind this page has no sentence for is shown as the ledger names it.
        "" => (Look::Plain, format!("an entry of no stated kind by {actor}, {at}")),
        other => (Look::Plain, format!("{other} by {actor}, {at}")),
    };
    Line {
        index: e.index,
        text,
        look,
    }
}

/// "26 s", "14 min", "3 h": a short duration beside a clock time.
fn age_short(seconds: i64) -> String {
    let s = seconds.max(0);
    if s < 120 {
        format!("{s} s")
    } else if s < 2 * 3600 {
        format!("{} min", s / 60)
    } else {
        format!("{} h", s / 3600)
    }
}

/// The live feed, grouped by task, the task with the newest entry first.
pub fn feed(f: &Follow) -> Vec<Task> {
    let entries: Vec<&LiveEntry> = f.entries().collect();
    // When each message was sent, for "picked up after 26 s".
    let sent: BTreeMap<&str, i64> = entries
        .iter()
        .filter(|e| e.verified && e.ev.as_deref() == Some("send"))
        .filter_map(|e| Some((e.msg.as_deref()?, e.ts?)))
        .collect();
    // A message's task is the task of its send: a pickup carries the message, and may not
    // name the task again.
    let task_of_msg: BTreeMap<&str, &str> = entries
        .iter()
        .filter(|e| e.verified)
        .filter_map(|e| Some((e.msg.as_deref()?, e.txn.as_deref()?)))
        .collect();

    let mut tasks: Vec<(Option<&str>, Vec<&LiveEntry>)> = Vec::new();
    for e in entries.iter().copied() {
        let key = if e.verified {
            e.txn
                .as_deref()
                .or_else(|| e.msg.as_deref().and_then(|m| task_of_msg.get(m).copied()))
        } else {
            None
        };
        match tasks.iter_mut().find(|(k, _)| *k == key) {
            Some((_, list)) => list.push(e),
            None => tasks.push((key, vec![e])),
        }
    }
    tasks.sort_by_key(|(_, list)| std::cmp::Reverse(list.last().map(|e| e.index)));
    tasks
        .into_iter()
        .take(FEED_TASKS)
        .map(|(key, list)| {
            let mut names: Vec<&str> = Vec::new();
            for n in list
                .iter()
                .filter(|e| e.verified)
                .flat_map(|e| [e.actor.as_deref(), e.peer.as_deref()])
                .flatten()
            {
                if !names.contains(&n) {
                    names.push(n);
                }
            }
            let title = match (key, names.as_slice()) {
                (None, _) => "Outside any task".to_string(),
                (Some(_), []) => "A task".to_string(),
                (Some(_), [one]) => format!("A task of {one}"),
                (Some(_), many) => format!("A task between {}", many.join(", ")),
            };
            Task {
                title,
                id: key.map(str::to_string),
                lines: list
                    .iter()
                    .map(|e| line(e, e.msg.as_deref().and_then(|m| sent.get(m).copied())))
                    .collect(),
            }
        })
        .collect()
}

/// The age of the views: when the reader answered, on its own clock.
pub fn as_of(v: &Views) -> Option<String> {
    v.overview.ready().map(|o| format!("as of {}", et_time(o.now)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Denials, Enrolment, ExpectedName, Ranked, Seen, Terminal, Waiting, Window};

    const NOW: i64 = 1_800_000_000;

    fn ranked<T>(rows: Vec<T>) -> Ranked<T> {
        Ranked {
            total: rows.len() as u64,
            rows,
        }
    }

    fn index() -> IndexState {
        IndexState {
            folded: 500,
            next: 500,
            size: 500,
            chain_ok: true,
            ..Default::default()
        }
    }

    fn seen(name: &str, ago: i64) -> Seen {
        Seen {
            name: name.to_string(),
            last: NOW - ago,
        }
    }

    fn stuck(name: &str, reason: &str, count: u64, ago: i64) -> Stuck {
        Stuck {
            name: name.to_string(),
            reason: reason.to_string(),
            count,
            oldest: Some(NOW - ago),
        }
    }

    fn overview() -> Overview {
        Overview {
            now: NOW,
            last_activity: ranked(vec![
                seen("builder", 60),
                seen("reviewer", 5 * 60),
                seen("analyst", 3 * 3600),
            ]),
            index: index(),
            ..Default::default()
        }
    }

    fn views(o: Overview) -> Views {
        Views {
            overview: Panel::Ready(o),
            security: Panel::Ready(Security {
                now: NOW,
                index: index(),
                ..Default::default()
            }),
            expected: Panel::Ready(Expected::default()),
            terminals: Panel::Ready(Terminals::default()),
        }
    }

    fn open() -> Follow {
        let mut f = Follow::default();
        f.on_open();
        f
    }

    fn doubted() -> Follow {
        let mut f = open();
        f.on_doubt(r#"{"text":"the ledger got shorter or was replaced","ledger_changed":9}"#);
        f
    }

    #[test]
    fn ages_are_words_rounded_down() {
        assert_eq!(age(-5), "under a minute");
        assert_eq!(age(59), "under a minute");
        assert_eq!(age(60), "1 minute");
        assert_eq!(age(40 * 60 + 59), "40 minutes");
        assert_eq!(age(2 * 3600), "2 hours");
        assert_eq!(age(47 * 3600), "47 hours");
        assert_eq!(age(48 * 3600), "2 days");
    }

    #[test]
    fn the_sentence_is_made_by_fixed_rules() {
        let mut o = overview();
        o.stuck = ranked(vec![stuck("analyst", "not_collected", 2, 40 * 60)]);
        o.denials = Denials {
            total: 9,
            last_day: Window { count: 1 },
            ..Default::default()
        };
        o.enrolment.suspended = vec!["old-builder".to_string()];
        o.enrolment.missing = ranked(vec!["scribe".to_string()]);
        let s = sentence(&views(o), &open());
        assert_eq!(
            s.text,
            "2 things need you. 2 agents active, 1 stuck for 40 minutes. 1 action refused in the last day."
        );
        assert!(!s.stale);
    }

    #[test]
    fn a_quiet_bus_reads_nothing_needs_you() {
        let v = views(overview());
        assert_eq!(
            sentence(&v, &open()).text,
            "Nothing needs you. 2 agents active, none stuck. No action refused in the last day."
        );
        assert!(needs(&v, &open()).is_empty());
    }

    /// Review finding 1: an empty list is "Nothing needs you" only when the overview was
    /// read. While it is still being read, and after a read that failed, the list is empty
    /// because nothing is known.
    #[test]
    fn nothing_needs_you_is_said_only_with_an_overview_that_was_read() {
        let f = open();
        let waiting = Views::default();
        assert!(needs(&waiting, &f).is_empty());
        assert_eq!(
            needs_empty(&waiting),
            (Look::Grey, "Not known yet: the reader has not answered".to_string())
        );
        let failed = Views {
            overview: Panel::Failed {
                why: "HTTP 502".to_string(),
                at: "14:57:00 EST".to_string(),
            },
            ..Default::default()
        };
        assert!(needs(&failed, &f).is_empty());
        assert_eq!(
            needs_empty(&failed),
            (
                Look::Grey,
                "Not known: the reader's answer could not be read".to_string()
            )
        );
        assert_eq!(
            needs_empty(&views(overview())),
            (Look::Plain, "Nothing needs you".to_string())
        );
    }

    /// An entry of a kind the reader does not know is in no count, so what was not found
    /// may be in it.
    #[test]
    fn an_entry_of_an_unknown_kind_takes_the_calm_line_away() {
        let mut o = overview();
        o.index.unknown = 1;
        let v = views(o);
        let said = "1 ledger entry is of a kind the reader does not know";
        assert_eq!(needs_empty(&v), (Look::Grey, format!("Not known yet: {said}")));
        assert_eq!(needs_more(&v), Some(format!("More may need you: {said}.")));
    }

    /// The reader sends ten stuck rows. Undelivered mail below them still needs the
    /// operator.
    #[test]
    fn undelivered_mail_below_the_rows_sent_still_needs_you() {
        let mut o = overview();
        o.stuck = ranked(vec![stuck("analyst", "not_collected", 2, 40 * 60)]);
        o.stuck.total = 12;
        o.stuck_dead = 1;
        let got = needs(&views(o.clone()), &open());
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].text, "Mail to 1 agent ended undelivered and is not named here.");
        o.stuck.rows = vec![stuck("builder", "dead", 1, 60)];
        o.stuck_dead = 3;
        let got = needs(&views(o), &open());
        assert!(
            got.iter().any(|n| n.text.starts_with("Mail to 2 more agents ")),
            "{got:?}"
        );
    }

    /// The reader folds a long ledger over several answers. While entries are not read, the
    /// page makes no calm statement from what it did not find: not in the pane, not in the
    /// sentence, not on a card, not in the refusals lane.
    #[test]
    fn nothing_calm_is_said_while_the_reader_has_not_read_the_whole_ledger() {
        let f = open();
        let mut o = overview();
        o.index.behind = 12;
        let mut v = views(o);
        if let Panel::Ready(s) = &mut v.security {
            s.index.behind = 12;
        }
        v.expected = Panel::Ready(Expected {
            configured: true,
            expected: vec![ExpectedName {
                name: "scribe".to_string(),
            }],
        });
        assert!(needs(&v, &f).is_empty());
        assert_eq!(
            needs_empty(&v),
            (Look::Grey, "Not known yet: 12 ledger entries are not read".to_string())
        );
        let s = sentence(&v, &f);
        assert_eq!(
            s.text,
            "Not known yet whether anything needs you: 12 ledger entries are not read. \
             Found so far: 2 agents active."
        );
        assert_eq!(s.look, Look::Grey);
        assert!(!s.stale);
        assert_eq!(
            refusals_empty(&v),
            Some((
                Look::Grey,
                "Not known yet whether anything was refused: 12 ledger entries are not read.".to_string()
            ))
        );

        // The roster agent with no time, and the one whose newest known time is 3 hours old.
        let all = cards(&v);
        let card = |name: &str| all.iter().find(|c| c.name == name).unwrap();
        for name in ["scribe", "analyst"] {
            assert_eq!(card(name).light, "not known");
            assert_eq!(card(name).look, Look::Grey);
            assert_eq!(card(name).line, "not known yet: 12 ledger entries are not read");
        }
        assert_eq!(
            card("scribe").seen,
            "not found on the bus, as far as the reader has read"
        );
        assert!(card("analyst").seen.starts_with("last on the bus 3 hours ago, "));
        assert!(card("analyst").seen.ends_with(", as far as the reader has read"));
        assert_eq!(card("builder").light, "active");

        // The same words for the other three reasons an answer is not whole.
        let empty_pane = |change: &dyn Fn(&mut Overview)| {
            let mut o = overview();
            change(&mut o);
            let v = views(o);
            assert_eq!(sentence(&v, &f).look, Look::Grey);
            assert!(!sentence(&v, &f).text.contains("none stuck"));
            assert!(!sentence(&v, &f).text.contains("No action refused"));
            needs_empty(&v).1
        };
        assert_eq!(
            empty_pane(&|o| o.index.behind = 1),
            "Not known yet: 1 ledger entry is not read"
        );
        assert_eq!(
            empty_pane(&|o| o.index.refused = 2),
            "Not known yet: 2 ledger entries did not verify"
        );
        assert_eq!(
            empty_pane(&|o| o.index.chain_ok = false),
            "Not known yet: the reader found a broken link in the ledger"
        );
        assert_eq!(
            empty_pane(&|o| {
                o.refresh_error = Some(ApiError {
                    code: "bus_unreachable".to_string(),
                    detail: "connection refused".to_string(),
                    retryable: true,
                })
            }),
            "Not known yet: the reader cannot read the ledger"
        );

        // With every entry read, the lane says so, and in no colour.
        assert_eq!(
            refusals_empty(&views(overview())),
            Some((
                Look::Plain,
                "Nothing refused on the bus, as far as the reader has read.".to_string()
            ))
        );
        assert_eq!(refusals_empty(&Views::default()), None);
        assert_eq!(needs_more(&views(overview())), None);
    }

    /// Trouble that was found is found, whatever is not read yet: it stays in the pane in its
    /// own colour and in the sentence, and both say that there may be more.
    #[test]
    fn trouble_already_found_stays_shown_while_entries_are_not_read() {
        let f = open();
        let mut o = overview();
        o.index.behind = 12;
        o.stuck = ranked(vec![
            stuck("builder", "dead", 1, 3 * 3600),
            stuck("analyst", "not_collected", 2, 40 * 60),
        ]);
        o.denials.last_day.count = 1;
        o.enrolment.missing = ranked(vec!["scribe".to_string()]);
        let v = views(o);
        let got = needs(&v, &f);
        let texts: Vec<&str> = got.iter().map(|n| n.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "1 message to builder ended undelivered, the oldest 3 hours ago.",
                "scribe is expected and is not enrolled on the bus, as far as the reader has read.",
            ]
        );
        assert_eq!(got[0].look, Look::Bad);
        assert_eq!(
            needs_more(&v).as_deref(),
            Some("More may need you: 12 ledger entries are not read.")
        );
        assert_eq!(
            sentence(&v, &f).text,
            "2 things need you, and more may: 12 ledger entries are not read. \
             Found so far: 1 agent active, 2 agents stuck, 1 action refused in the last day."
        );
        let all = cards(&v);
        assert_eq!(
            all.iter().filter(|c| c.light == "stuck" && c.look == Look::Bad).count(),
            2
        );
    }

    fn security_group(ago: i64) -> SecurityGroup {
        SecurityGroup {
            kind: "security".to_string(),
            actor: "unauthenticated".to_string(),
            claimed: Some("builder".to_string()),
            reason: "forged_sender".to_string(),
            total: 2,
            last: Some(NOW - ago),
        }
    }

    /// Review finding 6: security events are counted apart from refusals. With one on record
    /// the sentence names it, and while it is fresh, or its age is not known here, it is
    /// under "Needs you". "No action refused" alone is said only with none on record.
    #[test]
    fn a_security_event_is_named_in_the_sentence_and_needs_you_while_fresh() {
        let f = open();
        let mut o = overview();
        o.denials.security_events = 2;
        let mut v = views(o);
        let groups = |rows: Vec<SecurityGroup>| Security {
            now: NOW,
            groups: ranked(rows),
            index: index(),
            ..Default::default()
        };

        // Fresh: it needs the operator, and the sentence counts it and names it.
        v.security = Panel::Ready(groups(vec![security_group(5 * 60)]));
        let texts: Vec<String> = needs(&v, &f).into_iter().map(|n| n.text).collect();
        assert_eq!(
            texts,
            ["2 security events on record, the latest 5 minutes ago. The refusals on this screen name them."]
        );
        assert_eq!(needs(&v, &f)[0].look, Look::Bad);
        assert_eq!(
            sentence(&v, &f).text,
            "1 thing needs you. 2 agents active, none stuck. No action refused in the last day; \
             2 security events on record."
        );

        // Older than a day, with every group sent: named in the sentence, not under "Needs you".
        v.security = Panel::Ready(groups(vec![security_group(3 * 24 * 3600)]));
        assert!(needs(&v, &f).is_empty());
        assert_eq!(
            sentence(&v, &f).text,
            "Nothing needs you. 2 agents active, none stuck. No action refused in the last day; \
             2 security events on record."
        );

        // The reader left groups out: a newer one may be among them, so it is not dropped.
        let mut cut = groups(vec![security_group(3 * 24 * 3600)]);
        cut.groups.total = 12;
        v.security = Panel::Ready(cut);
        let not_whole = "2 security events on record, and when the latest was is not known here. \
                         This screen may not name them: its list of refusals is not whole.";
        assert_eq!(needs(&v, &f)[0].text, not_whole);

        // The list was not read at all: the same, and the screen does not claim to name them.
        v.security = Panel::Waiting;
        assert_eq!(needs(&v, &f).len(), 1);
        assert_eq!(needs(&v, &f)[0].text, not_whole);

        // A group with no time may be the latest one. With every group sent and the other
        // one old, it is still under "Needs you".
        let mut no_time = security_group(0);
        no_time.last = None;
        v.security = Panel::Ready(groups(vec![security_group(3 * 24 * 3600), no_time]));
        assert_eq!(
            needs(&v, &f)[0].text,
            "2 security events on record, and when the latest was is not known here. \
             The refusals on this screen name them."
        );

        // A whole list with no security group in it names nothing.
        v.security = Panel::Ready(groups(Vec::new()));
        assert_eq!(
            needs(&v, &f)[0].text,
            "2 security events on record, and when the latest was is not known here. \
             The refusals on this screen show none of them."
        );

        // None on record: the sentence is as it was.
        assert_eq!(
            sentence(&views(overview()), &f).text,
            "Nothing needs you. 2 agents active, none stuck. No action refused in the last day."
        );
    }

    #[test]
    fn the_sentence_says_when_it_has_nothing_to_count() {
        let f = open();
        assert_eq!(sentence(&Views::default(), &f).text, "Reading the bus.");
        let failed = Views {
            overview: Panel::Failed {
                why: "HTTP 502".to_string(),
                at: "14:57:00 EST".to_string(),
            },
            ..Default::default()
        };
        assert_eq!(sentence(&failed, &f).text, "The first screen could not be read.");
        assert_eq!(
            failed.overview.failure().as_deref(),
            Some("this panel could not be drawn (14:57:00 EST): HTTP 502")
        );
        // The first start of a ledger: no count at all, and it is not a doubt.
        let mut o = overview();
        o.index = IndexState::default();
        let v = views(o);
        assert_eq!(sentence(&v, &f).text, "The ledger has no entry yet.");
        assert_eq!(fixed(&v, &f), Fixed::new(Look::Grey, "the ledger has no entry yet"));
        assert!(needs(&v, &f).is_empty(), "an unread chain is not a broken one");
    }

    #[test]
    fn needs_you_lists_what_the_ledger_alone_can_say() {
        let mut o = overview();
        o.index.refused = 2;
        o.index.chain_ok = false;
        o.refresh_error = Some(ApiError {
            code: "bus_unreachable".to_string(),
            detail: "connection refused".to_string(),
            retryable: true,
        });
        o.stuck = ranked(vec![
            stuck("builder", "dead", 1, 3 * 3600),
            stuck("reviewer", "not_collected", 4, 3600),
        ]);
        o.enrolment = Enrolment {
            suspended: vec!["old-builder".to_string()],
            missing: Ranked {
                rows: vec!["scribe".to_string()],
                total: 3,
            },
            ..Default::default()
        };
        let got: Vec<String> = needs(&views(o), &open()).into_iter().map(|n| n.text).collect();
        assert_eq!(
            got,
            [
                "The reader cannot read the ledger: connection refused (bus_unreachable).",
                "The reader found a broken link in the ledger.",
                "2 ledger entries did not verify and are counted nowhere.",
                "1 message to builder ended undelivered, the oldest 3 hours ago.",
                "scribe is expected and is not enrolled on the bus, as far as the reader has read.",
                "2 more expected and not enrolled, not named here.",
                "old-builder is suspended on the bus.",
            ]
        );
    }

    #[test]
    fn cards_put_trouble_first_and_say_what_is_not_reported() {
        let mut o = overview();
        o.stuck = ranked(vec![
            stuck("analyst", "not_collected", 2, 40 * 60),
            stuck("analyst", "not_acked", 1, 7 * 3600),
            stuck("analyst", "some_new_reason", 5, 60),
        ]);
        o.waiting = ranked(vec![Waiting {
            name: "reviewer".to_string(),
            waiting: 3,
            oldest_waiting: Some(NOW - 10 * 60),
            ..Default::default()
        }]);
        let mut v = views(o);
        v.expected = Panel::Ready(Expected {
            configured: true,
            expected: vec![ExpectedName {
                name: "scribe".to_string(),
            }],
        });
        v.terminals = Panel::Ready(Terminals {
            terminals: vec![Terminal {
                name: "builder".to_string(),
                url: "https://terminal.example/builder/".to_string(),
            }],
        });
        let cards = cards(&v);
        let lights: Vec<(&str, &str)> = cards.iter().map(|c| (c.name.as_str(), c.light)).collect();
        assert_eq!(
            lights,
            [
                ("analyst", "stuck"),
                ("reviewer", "mail waiting"),
                ("builder", "active"),
                ("scribe", "never seen"),
            ]
        );
        assert_eq!(
            cards[0].line,
            "2 messages not collected, the oldest for 40 minutes; 1 message collected and not finished, \
             the oldest for 7 hours; some_new_reason: 5, the oldest for 1 minute"
        );
        assert_eq!(cards[0].stuck_for, Some(7 * 3600));
        assert!(!cards[0].active, "a stuck agent is not counted as active");
        assert_eq!(cards[1].line, "3 messages waiting for it, the oldest for 10 minutes");
        assert!(cards[1].active);
        assert_eq!(cards[2].terminal.as_deref(), Some("https://terminal.example/builder/"));
        assert_eq!(cards[3].seen, "never on the bus, as far as the reader has read");
        assert!(cards[2].seen.starts_with("last on the bus 1 minute ago, "));
    }

    /// Review finding 3: the reader sends the last time of its most recent agents only. A
    /// roster agent outside them is not "never on the bus": the page was not told, and says
    /// that. With every agent's time sent, a name with no time is "never seen", as before.
    #[test]
    fn an_agent_outside_the_rows_the_reader_sent_is_not_called_never_seen() {
        let roster = Panel::Ready(Expected {
            configured: true,
            expected: vec![ExpectedName {
                name: "scribe".to_string(),
            }],
        });
        let mut o = overview();
        o.last_activity.total = 14;
        let mut v = views(o);
        v.expected = roster.clone();
        let all = cards(&v);
        let scribe = all.iter().find(|c| c.name == "scribe").unwrap();
        assert_eq!(scribe.light, "not sent");
        assert_eq!(scribe.look, Look::Grey);
        assert_eq!(
            scribe.line,
            "the reader sent the last time of 3 agents only, and this one is not among them"
        );
        assert_eq!(scribe.seen, "last time on the bus not sent by the reader");
        assert!(!scribe.active);

        let mut v = views(overview());
        v.expected = roster;
        let all = cards(&v);
        let scribe = all.iter().find(|c| c.name == "scribe").unwrap();
        assert_eq!(scribe.light, "never seen");
        assert_eq!(scribe.seen, "never on the bus, as far as the reader has read");
    }

    #[test]
    fn a_terminal_is_a_link_only_to_this_console_or_over_tls() {
        for good in ["/term/builder/", "https://terminal.example/builder/"] {
            assert!(opens(good), "{good}");
        }
        for bad in [
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,x",
            "http://terminal.example/",
            "//other.example/",
            " https://terminal.example/",
            "https://terminal.example/\n",
            "",
        ] {
            assert!(!opens(bad), "{bad:?}");
        }
        let mut v = views(overview());
        v.terminals = Panel::Ready(Terminals {
            terminals: vec![Terminal {
                name: "builder".to_string(),
                url: "javascript:alert(1)".to_string(),
            }],
        });
        assert!(cards(&v).iter().all(|c| c.terminal.is_none()));
    }

    #[test]
    fn a_cut_off_page_says_its_data_stopped() {
        let mut f = open();
        assert_eq!(stopped(&f), None);
        f.on_lost();
        assert_eq!(
            stopped(&f),
            Some("data stopped: the page is disconnected and is trying again")
        );
    }

    #[test]
    fn an_unconfigured_roster_adds_no_card_and_cut_lists_are_said() {
        let mut v = views(overview());
        v.expected = Panel::Ready(Expected {
            configured: false,
            expected: vec![ExpectedName {
                name: "ghost".to_string(),
            }],
        });
        assert!(cards(&v).iter().all(|c| c.name != "ghost"));
        assert_eq!(cards_note(&v), None);
        let mut o = overview();
        o.last_activity.total = 14;
        assert_eq!(
            cards_note(&views(o)).as_deref(),
            Some("The reader sent its top rows only: up to 11 more are not on a card.")
        );
    }

    /// T13 on the page: with a doubt, from the feed or from a view, the fixed place says
    /// so, every count is from before the change, and nothing reads "live".
    #[test]
    fn t13_a_doubt_comes_before_every_other_state() {
        let v = views(overview());
        let f = doubted();
        assert_eq!(
            fixed(&v, &f),
            Fixed::new(Look::Bad, "the ledger got shorter or was replaced")
        );
        assert!(sentence(&v, &f).stale);
        let n = needs(&v, &f);
        assert_eq!(n.len(), 1);
        assert_eq!(
            n[0].text,
            "The ledger got shorter or was replaced. Nothing on this page is current until the reader has read \
             the ledger again."
        );
        assert!(!n[0].counted);
        assert_eq!(
            refusals(&v, &f)[0].text,
            "Security event: the ledger got shorter or was replaced"
        );

        // The view knows the entry; the feed has not said anything (a page that just opened).
        let mut o = overview();
        o.index.ledger_changed = Some(9);
        // Even with everything else wrong at once, the doubt is what the fixed place reads.
        o.index.behind = 4;
        o.refresh_error = Some(ApiError {
            code: "x".to_string(),
            detail: "y".to_string(),
            retryable: false,
        });
        let v = views(o);
        let mut lost = open();
        lost.on_lost();
        for f in [open(), lost, Follow::default()] {
            assert_eq!(
                fixed(&v, &f),
                Fixed::new(Look::Bad, "the ledger changed behind entry 9")
            );
            assert!(sentence(&v, &f).stale);
        }
        // Only the security view says so: still a doubt.
        let mut v = views(overview());
        if let Panel::Ready(s) = &mut v.security {
            s.index.ledger_changed = Some(3);
        }
        assert_eq!(doubt(&v, &open()).as_deref(), Some("the ledger changed behind entry 3"));
    }

    #[test]
    fn the_fixed_place_reads_the_first_state_that_applies() {
        let f = open();
        assert_eq!(fixed(&views(overview()), &f), Fixed::new(Look::Plain, "live"));
        assert_eq!(fixed(&views(overview()), &Follow::default()).text, "connecting");
        assert_eq!(fixed(&Views::default(), &f).text, "connecting");

        let mut lost = open();
        lost.on_lost();
        assert_eq!(fixed(&views(overview()), &lost), Fixed::new(Look::Warn, "disconnected"));
        // Open again, and nothing was heard on it yet: not live until an event is read.
        lost.on_open();
        assert_eq!(fixed(&views(overview()), &lost), Fixed::new(Look::Grey, "connecting"));
        lost.on_quiet();
        assert_eq!(fixed(&views(overview()), &lost), Fixed::new(Look::Plain, "live"));

        let mut o = overview();
        o.index.behind = 12;
        assert_eq!(fixed(&views(o.clone()), &f), Fixed::new(Look::Warn, "behind by 12"));
        o.index.refused = 1;
        assert_eq!(fixed(&views(o.clone()), &f).text, "1 ledger entry did not verify");
        o.index.refused = 3;
        assert_eq!(fixed(&views(o.clone()), &f).text, "3 ledger entries did not verify");
        o.index.chain_ok = false;
        assert_eq!(
            fixed(&views(o.clone()), &f).text,
            "the reader found a broken link in the ledger"
        );
        o.refresh_error = Some(ApiError {
            code: "bus_unreachable".to_string(),
            detail: "connection refused".to_string(),
            retryable: true,
        });
        assert_eq!(
            fixed(&views(o), &f),
            Fixed::new(Look::Bad, "the reader cannot read the ledger: bus_unreachable")
        );
    }

    /// T15 for the first screen: it has no green mark at all, so its list of green marks is
    /// empty, and no state of the data can make one. Every look maps to a class that is not
    /// the page's green, and "live" is plain.
    #[test]
    fn t15_the_first_screen_has_no_green_mark() {
        for look in [Look::Bad, Look::Warn, Look::Plain, Look::Grey] {
            assert!(look.class().starts_with("st-"), "{look:?}");
            assert_ne!(look.class(), "ok");
        }
        let best = views(overview());
        assert_eq!(fixed(&best, &open()).look, Look::Plain);
        assert!(cards(&best).iter().all(|c| c.look != Look::Bad));
    }

    #[test]
    fn refusals_fold_repeats_and_show_a_code_they_have_no_sentence_for() {
        let mut v = views(overview());
        v.security = Panel::Ready(Security {
            now: NOW,
            index: index(),
            groups: Ranked {
                rows: vec![
                    SecurityGroup {
                        kind: "denial".to_string(),
                        actor: "builder".to_string(),
                        reason: "acl_denied".to_string(),
                        total: 14,
                        last: None,
                        ..Default::default()
                    },
                    SecurityGroup {
                        kind: "denial".to_string(),
                        actor: "unauthenticated".to_string(),
                        claimed: Some("lead".to_string()),
                        reason: "bad_sig".to_string(),
                        total: 1,
                        ..Default::default()
                    },
                    SecurityGroup {
                        kind: "security".to_string(),
                        actor: "builder".to_string(),
                        reason: "forged_sender".to_string(),
                        total: 2,
                        ..Default::default()
                    },
                    SecurityGroup {
                        kind: "denial".to_string(),
                        ..Default::default()
                    },
                ],
                total: 6,
            },
            ..Default::default()
        });
        let got: Vec<String> = refusals(&v, &open()).into_iter().map(|r| r.text).collect();
        assert_eq!(
            got,
            [
                "builder was refused 14 times: it is not allowed to make that call",
                "a caller that did not prove who it is, claiming to be lead (unverified) was refused once: code bad_sig",
                "Security event, 2 times: a message named a sender other than the identity that signed it (builder)",
                "a caller with no name was refused 0 times: no reason was recorded",
                "2 more groups of refusals not shown here",
            ]
        );
        assert_eq!(reason_sentence("bad_sig"), None);
    }

    fn entry(index: u64, ev: &str, actor: &str, peer: Option<&str>, txn: Option<&str>, msg: Option<&str>) -> String {
        let opt = |v: Option<&str>| v.map(|s| format!("\"{s}\"")).unwrap_or_else(|| "null".to_string());
        format!(
            r#"{{"index":{index},"verified":true,"ev":"{ev}","ts":{},"actor":"{actor}","peer":{},"txn":{},"msg":{},"labels":[]}}"#,
            1_794_322_800 + index as i64 * 13,
            opt(peer),
            opt(txn),
            opt(msg)
        )
    }

    #[test]
    fn the_feed_is_sentences_grouped_by_task_newest_first() {
        let mut f = open();
        let all = [
            entry(0, "send", "lead", Some("reviewer"), Some("t1"), Some("m1")),
            entry(1, "send", "builder", Some("lead"), Some("t2"), Some("m2")),
            entry(2, "deliver", "reviewer", None, None, Some("m1")),
            entry(3, "ack", "reviewer", None, Some("t1"), Some("m1")),
            entry(4, "checkpoint", "bus", None, None, None),
            entry(5, "deliver", "scribe", None, None, Some("m-before-the-page")),
        ];
        for (i, e) in all.iter().enumerate() {
            f.on_entry(&i.to_string(), e);
        }
        f.on_entry(
            "6",
            r#"{"index":6,"verified":false,"error":"bad signature","ev":"send","actor":"x","txn":"t1","labels":[]}"#,
        );
        let tasks = feed(&f);
        let titles: Vec<&str> = tasks.iter().map(|t| t.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                "Outside any task",
                "A task between lead, reviewer",
                "A task between builder, lead"
            ]
        );
        assert_eq!(tasks[1].id.as_deref(), Some("t1"));
        let lines: Vec<&str> = tasks[1].lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("lead sent reviewer a message, "), "{}", lines[0]);
        assert!(
            lines[1].starts_with("reviewer picked it up after 26 s, "),
            "{}",
            lines[1]
        );
        assert!(
            lines[2].starts_with("reviewer finished it 39 s after it was sent, "),
            "{}",
            lines[2]
        );
        // Outside any task: a kind with no sentence, a pickup whose send was never drawn,
        // and an entry that did not verify, which is trusted for nothing: not for its task
        // and not for its time.
        let loose: Vec<&str> = tasks[0].lines.iter().map(|l| l.text.as_str()).collect();
        assert!(loose[0].starts_with("checkpoint by bus, "), "{}", loose[0]);
        assert!(loose[1].starts_with("scribe picked up a message, "), "{}", loose[1]);
        assert!(
            loose[2] == "an entry did not verify and is counted nowhere (bad signature)",
            "{}",
            loose[2]
        );
        assert_eq!(tasks[0].lines[2].look, Look::Bad);
        // No line holds a message id: ids are shown on request, from `Task::id`.
        assert!(tasks.iter().flat_map(|t| &t.lines).all(|l| !l.text.contains("m1")));
    }
}
