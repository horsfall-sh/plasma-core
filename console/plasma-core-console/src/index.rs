// SPDX-License-Identifier: AGPL-3.0-only

//! The aggregate index: per-identity and per-pair counters folded once from verified ledger
//! entries, so that "who is talking" costs a lookup rather than a scan of the whole ledger.
//!
//! Why this exists at all, since the proxy deliberately decodes nothing elsewhere: the reader
//! counted the entire ledger in the browser, which is right for a hundred entries and wrong for
//! a roster the operator expects to reach hundreds of thousands of agents. Aggregating here
//! moves a trust boundary, so it is fenced by three rules, and `docs/design/console-audit-views.md`
//! is where they are argued:
//!
//! 1. Only a **verified** entry is ever folded in. Nothing here decides what verified means --
//!    that is `plasma-core-console-verify`, the same crate the browser runs as wasm.
//! 2. The raw entry endpoint stays exactly as it was, so client-side verification under pinned
//!    keys remains the integrity path and a row here is only ever a claim the operator can go
//!    and check.
//! 3. Every answer carries how it was built, including the count of entries that failed to
//!    verify. A caller that cannot see that number cannot trust the rest.
//!
//! The attribution rule is not a detail. **Only a `send` entry names both ends.** Deliver, ack,
//! nack, dead and lease_expired are each written with the *receiving* agent as the actor and that
//! agent's own inbox channel as the peer, so they name the recipient twice and the sender not at
//! all -- checked against the live bus, where all 46 lifecycle entries had `peer == "inbox:" +
//! actor`. Joining on the message id is therefore the only honest way to attribute a delivery to
//! a pair; there is no txn or seq on a deliver to join on instead. An event whose send has not
//! been folded is counted as unattributed and reported, never quietly dropped into a pair.

use std::collections::{BTreeMap, BTreeSet};

use crate::api::{ApiError, LedgerPage, MAX_PAGE, Pins};
use crate::calls::{Calls, CallsView, Comparison, OptionsRefused, Run};
use crate::drift::{Drift, DriftView};
use crate::factory::{Depths, Factory, FactoryView, Fault};
use crate::feed::Feed;
use crate::flow::{Flow, FlowView};
use crate::week::{Handle, Week, WeeksView};
use plasma_core_console_verify::{EntryView, UNKNOWN_KIND, VerifyRequest, VerifyResult};
use serde::Serialize;

use crate::spaces::Spaces;

/// An identity or transaction id, held once and referred to by number. Names repeat in every
/// entry they appear in; at the scale this index is built for, storing them once is the
/// difference between tens of megabytes and hundreds.
#[derive(Default)]
struct Interner {
    names: Vec<String>,
    ids: BTreeMap<String, u32>,
}

impl Interner {
    fn intern(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.ids.get(s) {
            return id;
        }
        let id = self.names.len() as u32;
        self.names.push(s.to_string());
        self.ids.insert(s.to_string(), id);
        id
    }

    fn name(&self, id: u32) -> &str {
        self.names.get(id as usize).map(String::as_str).unwrap_or("(unknown)")
    }
}

/// The channel an entry names, as the identity behind it. `inbox:quinn` is quinn.
fn identity_of(channel: &str) -> &str {
    channel.strip_prefix("inbox:").unwrap_or(channel)
}

/// The hidden owner channel of typed asks: a deliver, ack, nack or lease expiry with peer
/// `owner:<id>` is the ask reaching or leaving its asker. It carries the request's message id, so
/// joined to the send it would read as the recipient's pickup or ack. `owner:` names no identity.
pub(crate) fn on_owner_channel(e: &EntryView) -> bool {
    e.peer.as_deref().is_some_and(|p| p.starts_with("owner:"))
}

/// The smoke test's own traffic. Deliberately a property of a whole entry and never of a single
/// name: the smoke identity also enrolled every real agent on this bus, so "was smoke-* involved"
/// would hide the enrolment of every agent there is. See `Index::is_smoke_entry`.
pub(crate) fn is_smoke_name(name: &str) -> bool {
    identity_of(name).starts_with("smoke-")
}

/// Counts for one identity or one pair.
///
/// A message is counted per message id, never per event: the bus delivers a message again when
/// its lease expires, so counting `deliver` events would make a recipient with redeliveries look
/// as if it had collected messages it never got. Every message sent is in exactly one of
/// `waiting`, `unacked`, `dead`, or acked.
#[derive(Default, Clone)]
struct Counts {
    sent: u64,
    addressed: u64,
    /// Messages collected at least once (the first delivery only).
    delivered: u64,
    acked: u64,
    /// Messages that failed at least once: a nack, dead or lease_expired, or a delivery that
    /// failed (see [`life_event`]). Per message, like every other count here: a message whose
    /// lease expired four times and that then went dead is one failed message, not five. The
    /// browser's own fold (`trafficModel` in app.js) counts it the same way.
    failed: u64,
    /// Sent and never collected.
    waiting: u64,
    /// Collected, and neither acked nor dead.
    unacked: u64,
    /// Ended dead without an ack.
    dead: u64,
    /// The send time of the oldest dead message.
    oldest_dead: Option<i64>,
    /// When it last collected a message, a redelivery included. Only a recipient's row has one. A
    /// pickup of mail sent before the window counts: the delivery's actor is the recipient.
    last_pickup: Option<i64>,
    first: Option<i64>,
    last: Option<i64>,
}

/// What is kept of every message whose `send` was folded, for as long as the index lives.
struct Route {
    pair: (u32, u32),
    /// Whether the message has failed already, so that it is counted as failed once.
    failed: bool,
    /// The weekly report's record that every later send of this message id is added to, for
    /// K4b's several-sends rule.
    week: Option<Handle>,
}

/// The most sends kept for one transaction. A transaction is one conversation; one this long is
/// a loop or a stream, and its first sends are the ones that tell the story.
pub const TXN_LOG_CAP: usize = 512;
/// The most transactions whose sends are kept for the One ask view. Any sender can open a
/// transaction, so the number is capped; a transaction past the cap is counted, never kept.
pub const TXN_LOGS_MAX: usize = 200_000;
/// The most sends kept over all transactions for the One ask view. Past it a send is counted in
/// its transaction and not kept, so the bound on memory is this number and not the ledger's size.
pub const TXN_SENDS_MAX: usize = 2_000_000;

/// One send, as the ask view needs it.
struct Sent {
    index: u64,
    ts: Option<i64>,
    from: u32,
    to: u32,
    step: Option<u64>,
    msg: Option<String>,
    outcome: Option<String>,
}

#[derive(Default)]
struct TxnLog {
    sends: Vec<Sent>,
    /// Sends past [`TXN_LOG_CAP`], counted only.
    over: u64,
}

/// A message that has been sent and has not yet ended in an ack or a dead.
struct Open {
    pair: (u32, u32),
    sent: Option<i64>,
    collected: bool,
    /// When it was first collected, for the Factory screen's ack time.
    delivered: Option<i64>,
    /// Its place in the Factory screen's weekly report, when that measures it.
    week: Option<Handle>,
}

impl Counts {
    fn touch(&mut self, ts: Option<i64>) {
        if let Some(ts) = ts {
            if self.first.is_none_or(|f| ts < f) {
                self.first = Some(ts);
            }
            if self.last.is_none_or(|l| ts > l) {
                self.last = Some(ts);
            }
        }
    }

    /// It collected a message at `ts`, first delivery or not.
    fn picked_up(&mut self, ts: Option<i64>) {
        if let Some(ts) = ts {
            self.last_pickup = Some(self.last_pickup.map_or(ts, |l| l.max(ts)));
        }
    }

    /// One message moved from `waiting` to `unacked`: its first delivery.
    fn collected(&mut self) {
        self.delivered += 1;
        self.waiting -= 1;
        self.unacked += 1;
    }

    /// One message ended, acked or dead. It leaves whichever open state it was in.
    fn ended(&mut self, was_collected: bool) {
        if was_collected {
            self.unacked -= 1;
        } else {
            self.waiting -= 1;
        }
    }
}

/// One identity's row in the roster.
#[derive(Serialize)]
pub struct AgentRow {
    pub name: String,
    /// Messages this identity sent.
    pub sent: u64,
    /// Messages addressed to it, which is what a sender can tell you.
    pub addressed: u64,
    /// Of those, the ones it has actually collected.
    pub received: u64,
    pub acked: u64,
    pub failed: u64,
    /// Addressed to it and never collected.
    pub waiting: u64,
    /// Collected, and neither acked nor dead.
    pub unacked: u64,
    /// Addressed to it and ended dead.
    pub dead: u64,
    /// Distinct transactions it appears in.
    pub txns: u64,
    pub peers: u64,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub smoke: bool,
}

/// One ordered pair's row: what this sender sent to this recipient.
#[derive(Serialize)]
pub struct PairRow {
    pub from: String,
    pub to: String,
    pub sent: u64,
    pub delivered: u64,
    pub acked: u64,
    pub failed: u64,
    pub waiting: u64,
    pub unacked: u64,
    pub last: Option<i64>,
    pub smoke: bool,
}

/// How the answer was built. Served with every aggregate response, because a count that does not
/// say what it was derived from cannot be checked.
#[derive(Serialize, Clone, Default)]
pub struct IndexState {
    /// Entries folded in, all of which verified.
    pub folded: u64,
    /// The first ledger index not yet folded. Equal to `size` when the index has caught up.
    pub next: u64,
    /// The ledger's size at the last fold.
    pub size: u64,
    /// Entries that did NOT verify and were refused. Any non-zero value must be rendered: the
    /// counts are derived from the rest, and something is wrong with the ledger or the pins.
    pub refused: u64,
    /// Verified entries of a kind this build does not know. They hold their place in the chain
    /// and are counted here and nowhere else: no row is derived from fields nobody here can read.
    pub unknown: u64,
    /// Lifecycle events whose `send` has not been folded, so they belong to no known pair.
    pub unattributed: u64,
    /// Lifecycle events on a hidden owner channel (typed asks). They are the asker's own, so they
    /// move no message of a pair and are counted here only.
    pub owner_channel: u64,
    /// Whether every fold so far reported its chain links intact.
    pub chain_ok: bool,
    /// Entries behind the head. Non-zero means the view is honest but not current.
    pub behind: u64,
    /// Set when the ledger was found changed behind this fold (A-258, finding 39): it got
    /// shorter, or the entry this fold ended on is no longer the entry at its index. The number
    /// is the index of the last entry folded before the change. Every count here is then from
    /// before the change and says nothing about the ledger as it is now. See [`Live`].
    pub ledger_changed: Option<u64>,
}

impl IndexState {
    /// Why a verdict drawn from this fold cannot be trusted yet, one line per reason. Each of
    /// these means some entry was not read, and the trouble may be in that entry.
    pub fn doubts(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(n) = self.ledger_changed {
            out.push(format!(
                "the ledger changed behind entry {n}: every count here is from before the change"
            ));
        }
        if self.behind > 0 {
            out.push(format!(
                "{} ledger entry(ies) are not read yet: the newest trouble may be among them",
                self.behind
            ));
        }
        if !self.chain_ok {
            out.push("the ledger's chain did not verify: nothing folded from it is proven".to_string());
        }
        if self.refused > 0 {
            out.push(format!(
                "{} ledger entry(ies) did not verify and were left out: one may be the trouble",
                self.refused
            ));
        }
        if self.unknown > 0 {
            out.push(format!(
                "{} ledger entry(ies) are of a kind this console cannot read: one may be the trouble",
                self.unknown
            ));
        }
        out
    }
}

/// A page of rows, with the total before paging so a reader can say "12 of 40 000".
#[derive(Serialize)]
pub struct Page<T> {
    pub rows: Vec<T>,
    pub total: u64,
    pub offset: u64,
    pub index: IndexState,
}

pub struct Index {
    names: Interner,
    txn_ids: Interner,
    agents: BTreeMap<u32, Counts>,
    /// Distinct transactions per identity. Grows with traffic rather than with the roster, which
    /// is the concrete reason the seam to a persisted or bus-side aggregate exists.
    txns: BTreeMap<u32, BTreeSet<u32>>,
    peers: BTreeMap<u32, BTreeSet<u32>>,
    /// Every send, by transaction, for the One ask view (A-132). Metadata only: no body is ever
    /// held here. Capped per transaction; what the cap leaves out is counted, never dropped silently.
    /// Capped overall at [`TXN_LOGS_MAX`] transactions; `txn_logs_over` counts the sends left out.
    txn_log: BTreeMap<u32, TxnLog>,
    txn_logs_over: u64,
    /// Sends kept over all transactions, held to [`TXN_SENDS_MAX`].
    txn_sends_kept: usize,
    /// The after-hook records of every send that names an ask (A-135). Metadata only.
    measure: crate::measure::Fold,
    pairs: BTreeMap<(u32, u32), Counts>,
    /// Message id to the pair its `send` named. The only route from a delivery back to a sender.
    route: BTreeMap<String, Route>,
    /// Messages not yet acked or dead, by message id. Small: it holds the backlog, not history.
    open: BTreeMap<String, Open>,
    /// Overview's statistics: time buckets, the denial fold and the enrolment record.
    stats: Stats,
    /// Service calls through the bus (kind `call`): their own fold, in `calls.rs`.
    calls: Calls,
    /// Space entries (A-120): their own fold, in `spaces.rs`.
    spaces: Spaces,
    /// The Factory screen's KPIs (A-128): their own fold, in `factory.rs`.
    factory: Factory,
    /// Plasma Flow (A-243): how work flows, from timing alone. Its own fold, in `flow.rs`.
    flow: Flow,
    /// P5 drift indicator (A-243): its own fold, in `drift.rs`.
    drift: Drift,
    /// The Factory screen's weekly report (A-128 spec d3.1): its own fold, in `week.rs`.
    week: Week,
    /// The entry this fold ended on: its index and its hash, as the verifier gave it. The next
    /// page must start with this same entry, or the ledger is not the one that was folded.
    last: Option<(u64, Option<String>)>,
    state: IndexState,
}

impl Default for Index {
    fn default() -> Index {
        Index {
            names: Interner::default(),
            txn_ids: Interner::default(),
            agents: BTreeMap::new(),
            txns: BTreeMap::new(),
            peers: BTreeMap::new(),
            txn_log: BTreeMap::new(),
            txn_logs_over: 0,
            txn_sends_kept: 0,
            measure: crate::measure::Fold::default(),
            pairs: BTreeMap::new(),
            route: BTreeMap::new(),
            open: BTreeMap::new(),
            stats: Stats::default(),
            calls: Calls::default(),
            spaces: Spaces::default(),
            factory: Factory::default(),
            flow: Flow::default(),
            drift: Drift::default(),
            week: Week::default(),
            last: None,
            state: IndexState {
                chain_ok: true,
                ..IndexState::default()
            },
        }
    }
}

impl Index {
    /// Names the identity K4a and K4b count (the builder). Set it before the first fold: sends
    /// already folded keep the name they were counted under.
    pub fn set_builder(&mut self, name: String) {
        self.week.set_builder(name);
    }

    /// The next ledger index this wants, so the caller fetches only what is missing.
    pub fn next(&self) -> u64 {
        self.state.next
    }

    /// An empty fold with this one's settings, to fold the ledger again from its first entry.
    fn fresh(&self) -> Index {
        let mut ix = Index::default();
        ix.set_builder(self.week.builder().to_string());
        ix
    }

    /// Whether a page fetched from one entry before [`Index::next`] shows that the ledger is no
    /// longer the one this fold was made from. `size` is the size the server states and
    /// `entries` are the page's entries as verified.
    ///
    /// A fold that has taken no entry has nothing to compare, and for it an empty page means
    /// "no entry yet". For every other fold the page must start with the entry the fold ended
    /// on, with the same hash. So an empty page is a change whatever size the server states: an
    /// unchanged ledger always has that entry to give back. A stated size below what was folded
    /// is a change of its own.
    ///
    /// An entry the verifier could not hash has no hash to compare and is matched by its index
    /// alone. Such an entry did not verify, so the fold already counts it under `refused` and
    /// nothing drawn from it is green.
    fn changed_behind(&self, size: u64, entries: &[EntryView]) -> bool {
        let Some((index, hash)) = &self.last else {
            return false;
        };
        if size < self.state.next {
            return true;
        }
        match entries.first() {
            Some(first) => first.index != *index || first.entry_hash != *hash,
            None => true,
        }
    }

    pub fn state(&self) -> IndexState {
        self.state.clone()
    }

    /// The space fold, for the routes of spaces spec §9.6.
    pub fn spaces(&self) -> &Spaces {
        &self.spaces
    }

    /// Fold one page of already-verified entries, in ledger order.
    ///
    /// `chain_ok` is the verifier's verdict on the page, carried through rather than recomputed.
    /// An entry that did not verify is refused and counted; it is never folded, so no row here is
    /// ever derived from bytes that failed their signature.
    pub fn fold(&mut self, entries: &[EntryView], size: u64, chain_ok: bool) {
        if !chain_ok {
            self.state.chain_ok = false;
        }
        for e in entries {
            // Out of order or already seen: the index is a running fold, not a random-access
            // cache, and double-counting a page would be worse than refusing it.
            if e.index != self.state.next {
                continue;
            }
            self.state.next = e.index + 1;
            self.last = Some((e.index, e.entry_hash.clone()));
            if !e.verified {
                self.state.refused += 1;
                continue;
            }
            self.state.folded += 1;
            if e.ev.as_deref() == Some(UNKNOWN_KIND) {
                self.state.unknown += 1;
                continue;
            }
            self.fold_entry(e);
        }
        self.state.size = size.max(self.state.next);
        self.state.behind = self.state.size.saturating_sub(self.state.next);
    }

    fn fold_entry(&mut self, e: &EntryView) {
        let ev = e.ev.as_deref().unwrap_or("");
        // Depth is sampled by the entry's own time, from the inboxes as they stood before it.
        if let Some(ts) = e.ts
            && self.factory.sample_due(ts)
        {
            let depths = self.depths();
            self.factory.sample(ts, depths);
        }
        self.week.seen(e.index, e.ts);
        if let Some(ts) = e.ts {
            self.week.prune(ts);
        }
        // K8, as the checker counts it. Every entry makes its actor's UTC day an agent-day, a
        // fault included, smoke identities and all; only an entry with no authenticated actor
        // makes none. Every lease expiry and every dead entry counts as a fault, against the
        // recipient named by its peer's inbox, else its actor, else the crew alone.
        let actor = e.actor.as_deref().filter(|a| !a.is_empty() && *a != UNAUTHENTICATED);
        if let Some(a) = actor {
            self.week.acted(e.ts, a);
        }
        let fault = match ev {
            "lease_expired" => Some(Fault::LeaseExpired),
            "dead" => Some(Fault::Dead),
            _ => None,
        };
        if let Some(f) = fault {
            let inbox = e
                .peer
                .as_deref()
                .and_then(|p| p.strip_prefix("inbox:"))
                .filter(|r| !r.is_empty());
            self.week.faulted(e.ts, inbox.or(actor), f);
        }
        self.stats.fold(e);
        self.spaces.fold(e);
        self.measure.entry(e);
        self.flow.entry(e);
        self.drift.entry(e);
        // A service call is not a message: it has no recipient, and its `peer` is a path. It
        // belongs to the Calls screen and must not make a path look like an agent here.
        if ev == "call" {
            self.calls.fold(e);
            return;
        }
        // Denials and security events belong to the Security screen and nowhere else. They are
        // counted in `stats` above and deliberately do not make their actor look active: one
        // misconfigured sidecar failing auth every second would otherwise top "last activity"
        // and bury the agents that are actually talking -- the very screen the operator opened.
        if is_security_ev(ev) {
            return;
        }
        let actor = e.actor.as_deref().unwrap_or("");
        if actor.is_empty() {
            return;
        }
        let actor_id = self.names.intern(actor);

        if let Some(txn) = e.txn.as_deref() {
            let txn_id = self.txn_ids.intern(txn);
            self.txns.entry(actor_id).or_default().insert(txn_id);
        }

        match ev {
            // The one entry that names both ends, and so the only one that can teach a route.
            "send" => {
                let to = e.peer.as_deref().map(identity_of).unwrap_or("");
                let to = if to.is_empty() { "(no destination)" } else { to };
                let to_id = self.names.intern(to);
                let pair = (actor_id, to_id);
                let txn_id = e.txn.as_deref().map(|txn| self.txn_ids.intern(txn));
                if let Some(id) = txn_id
                    && !self.txn_log.contains_key(&id)
                    && self.txn_log.len() >= TXN_LOGS_MAX
                {
                    self.txn_logs_over += 1;
                } else if let Some(id) = txn_id {
                    let log = self.txn_log.entry(id).or_default();
                    if log.sends.len() < TXN_LOG_CAP && self.txn_sends_kept < TXN_SENDS_MAX {
                        self.txn_sends_kept += 1;
                        log.sends.push(Sent {
                            index: e.index,
                            ts: e.ts,
                            from: actor_id,
                            to: to_id,
                            step: e.step,
                            msg: e.msg.clone(),
                            outcome: e.outcome.clone(),
                        });
                    } else {
                        log.over += 1;
                    }
                }
                // A message id is learned once. A send with no id, or with an id already seen, is
                // counted as sent but never as waiting: nothing later could tell which one a
                // delivery belongs to.
                let mut opened = false;
                // The weekly report takes successful sends that are not smoke-to-smoke.
                let weekly =
                    matches!(e.outcome.as_deref(), None | Some("ok")) && !(is_smoke_name(actor) && is_smoke_name(to));
                let inbox = e.peer.as_deref().is_some_and(|p| p.starts_with("inbox:"));
                // K4a takes every successful send, topic and smoke included, once each.
                if matches!(e.outcome.as_deref(), None | Some("ok")) {
                    let b = self.week.builder();
                    let builder = actor == b || e.peer.as_deref().and_then(|p| p.strip_prefix("inbox:")) == Some(b);
                    self.week.share_send(e.ts, builder);
                    self.week.pair_send(e.ts, actor, to);
                }
                if let Some(msg) = e.msg.as_deref()
                    && !self.route.contains_key(msg)
                {
                    let week = weekly.then(|| self.week.send(e.ts, to, inbox)).flatten();
                    self.route.insert(
                        msg.to_string(),
                        Route {
                            pair,
                            failed: false,
                            week,
                        },
                    );
                    let open = Open {
                        pair,
                        sent: e.ts,
                        collected: false,
                        delivered: None,
                        week,
                    };
                    self.open.insert(msg.to_string(), open);
                    opened = true;
                } else if weekly && let Some(route) = e.msg.as_deref().and_then(|m| self.route.get_mut(m)) {
                    route.week = self.week.send_again(e.ts, to, inbox, route.week);
                } else if weekly {
                    self.week.send_no_id(e.ts, to, inbox);
                }
                self.peers.entry(actor_id).or_default().insert(to_id);
                self.peers.entry(to_id).or_default().insert(actor_id);
                match (is_smoke_name(actor), is_smoke_name(to)) {
                    (true, true) => self.factory.smoke_send(),
                    (false, false) => self.factory.send(e.ts, actor, to),
                    _ => self.factory.smoke_share_send(),
                }

                let p = self.pairs.entry(pair).or_default();
                p.sent += 1;
                p.touch(e.ts);

                let from = self.agents.entry(actor_id).or_default();
                from.sent += 1;
                from.touch(e.ts);
                let to_counts = self.agents.entry(to_id).or_default();
                to_counts.addressed += 1;
                to_counts.touch(e.ts);

                if opened {
                    self.pairs.entry(pair).or_default().waiting += 1;
                    self.agents.entry(to_id).or_default().waiting += 1;
                }
            }
            "deliver" | "ack" | "nack" | "dead" | "lease_expired" => {
                // An asker's owner item is not the message's life with its recipient: no pickup,
                // no ack and no failure for the pair. The asker was active, and it is counted.
                if on_owner_channel(e) {
                    self.state.owner_channel += 1;
                    self.agents.entry(actor_id).or_default().touch(e.ts);
                    return;
                }
                if ev == "ack" {
                    self.week.saw_ack();
                }
                let Some(pair) = e.msg.as_deref().and_then(|m| self.route.get(m)).map(|r| r.pair) else {
                    // Its send is not in the folded range, so there is no honest pair to put it
                    // in. Counted and reported: a low delivered count must never be mistaken for
                    // a stalled peer.
                    self.state.unattributed += 1;
                    // A delivery's actor is its recipient, so the pickup is still theirs. Mail
                    // sent before the window is exactly what a catching-up recipient collects.
                    if life_event(ev, e.outcome.as_deref()) == "deliver" {
                        self.agents.entry(actor_id).or_default().picked_up(e.ts);
                        self.factory.pickup_no_send();
                        self.week.orphan_deliver();
                    }
                    if matches!(ev, "lease_expired" | "dead") {
                        self.factory.fault_no_send();
                    }
                    return;
                };
                let msg = e.msg.as_deref().unwrap_or("");
                self.step(msg, pair, life_event(ev, e.outcome.as_deref()), e.ts);
            }
            // Everything else -- registry operations, checkpoints -- still counts as the identity
            // having been active. (Denials and security events never reach here; see above.)
            _ => {
                self.agents.entry(actor_id).or_default().touch(e.ts);
            }
        }
    }

    /// Move one message along its life (`ev` is already read by [`life_event`]): first delivery,
    /// then an ack or a dead. A redelivery, a second ack or an event after the end moves it no
    /// further. Two things are counted whenever they fall: a message's first failure counts once
    /// as failed, and every delivery, a redelivery included, is a pickup by its recipient.
    fn step(&mut self, msg: &str, pair: (u32, u32), ev: &str, ts: Option<i64>) {
        let p = self.pairs.entry(pair).or_default();
        let agent = self.agents.entry(pair.1).or_default();
        let to = self.names.name(pair.1);
        // Smoke-to-smoke mail is left out of the Factory screen entirely; see `factory.rs`.
        let factory = (!(is_smoke_name(self.names.name(pair.0)) && is_smoke_name(to))).then_some(&mut self.factory);
        match ev {
            "deliver" => {
                agent.picked_up(ts);
                if let Some(open) = self.open.get_mut(msg).filter(|o| !o.collected) {
                    open.collected = true;
                    open.delivered = ts;
                    p.collected();
                    agent.collected();
                    if let Some(f) = factory {
                        f.pickup(to, open.sent, ts);
                        self.week.deliver(open.week, ts);
                    }
                }
            }
            "ack" => {
                let mut ended = None;
                if let Some(open) = self.open.remove(msg) {
                    if let Some(f) = factory {
                        f.ack(to, open.sent, open.delivered, ts);
                    }
                    if let Some(h) = open.week {
                        self.week.ack(h, ts);
                    }
                    ended = open.week;
                    for c in [&mut *p, &mut *agent] {
                        c.acked += 1;
                        c.ended(open.collected);
                    }
                }
                // A message sent again has no open send left, but its end still reaches the
                // record of its sends, for K4b's several sends.
                if let Some(h) = self.route.get(msg).and_then(|r| r.week)
                    && Some(h) != ended
                {
                    self.week.ack(h, ts);
                }
            }
            // nack, dead, lease_expired, a delivery that failed
            _ => {
                let mut factory = factory;
                if ev == "lease_expired"
                    && let Some(f) = factory.as_deref_mut()
                {
                    f.fault(to, Fault::LeaseExpired, ts);
                }
                if let Some(route) = self.route.get_mut(msg)
                    && !route.failed
                {
                    route.failed = true;
                    p.failed += 1;
                    agent.failed += 1;
                }
                if ev == "dead"
                    && let Some(h) = self.route.get(msg).and_then(|r| r.week)
                    && self.open.get(msg).is_none_or(|o| o.week != Some(h))
                {
                    self.week.dead(h, ts);
                }
                if ev == "dead"
                    && let Some(open) = self.open.remove(msg)
                {
                    if let Some(h) = open.week {
                        self.week.dead(h, ts);
                    }
                    if let Some(f) = factory {
                        f.fault(to, Fault::Dead, ts);
                    }
                    for c in [&mut *p, &mut *agent] {
                        c.dead += 1;
                        c.ended(open.collected);
                        if let Some(sent) = open.sent {
                            c.oldest_dead = Some(c.oldest_dead.map_or(sent, |d| d.min(sent)));
                        }
                    }
                }
            }
        }
        p.touch(ts);
        agent.touch(ts);
    }

    /// The send time of the oldest message addressed to `to` that is still open, split into
    /// (never collected, collected but not acked).
    fn oldest_open(&self, to: u32) -> (Option<i64>, Option<i64>) {
        let (mut waiting, mut unacked) = (None, None);
        for o in self.open.values().filter(|o| o.pair.1 == to) {
            let Some(sent) = o.sent else { continue };
            let slot = if o.collected { &mut unacked } else { &mut waiting };
            *slot = Some(slot.map_or(sent, |t: i64| t.min(sent)));
        }
        (waiting, unacked)
    }

    fn agent_row(&self, id: u32, c: &Counts) -> AgentRow {
        let name = self.names.name(id);
        AgentRow {
            name: name.to_string(),
            sent: c.sent,
            addressed: c.addressed,
            received: c.delivered,
            acked: c.acked,
            failed: c.failed,
            waiting: c.waiting,
            unacked: c.unacked,
            dead: c.dead,
            txns: self.txns.get(&id).map_or(0, BTreeSet::len) as u64,
            peers: self.peers.get(&id).map_or(0, BTreeSet::len) as u64,
            first: c.first,
            last: c.last,
            smoke: is_smoke_name(name),
        }
    }

    /// The roster, busiest first. `q` is a case-insensitive substring of the name; an empty `q`
    /// matches everything. Paging and matching both happen here, so the browser never receives
    /// the whole set -- which is the entire point of this type.
    pub fn roster(&self, q: &str, offset: u64, limit: u64, include_smoke: bool) -> Page<AgentRow> {
        let needle = q.to_lowercase();
        let mut rows: Vec<AgentRow> = self
            .agents
            .iter()
            .map(|(&id, c)| self.agent_row(id, c))
            .filter(|r| include_smoke || !r.smoke)
            .filter(|r| needle.is_empty() || r.name.to_lowercase().contains(&needle))
            .collect();
        // Busiest first, where busy means the messages this identity is a party to -- sent plus
        // addressed to it, not the ones it has got round to collecting, so a backlogged agent
        // sorts up rather than disappearing. Then the ones still waiting, then by name: a total
        // order, so a row does not jump under the operator's cursor when the page refreshes.
        rows.sort_by(|a, b| {
            (b.sent + b.addressed)
                .cmp(&(a.sent + a.addressed))
                .then(b.waiting.cmp(&a.waiting))
                .then(a.name.cmp(&b.name))
        });
        let total = rows.len() as u64;
        let rows = rows.into_iter().skip(offset as usize).take(limit as usize).collect();
        Page {
            rows,
            total,
            offset,
            index: self.state(),
        }
    }

    /// One identity's flows: every peer it has exchanged a message with, in either direction.
    pub fn flows(&self, agent: &str, offset: u64, limit: u64, include_smoke: bool) -> Page<PairRow> {
        let Some(&id) = self.names.ids.get(agent) else {
            return Page {
                rows: Vec::new(),
                total: 0,
                offset,
                index: self.state(),
            };
        };
        let mut rows: Vec<PairRow> = self
            .pairs
            .iter()
            .filter(|((from, to), _)| *from == id || *to == id)
            .map(|(&(from, to), c)| {
                let (from, to) = (self.names.name(from), self.names.name(to));
                PairRow {
                    from: from.to_string(),
                    to: to.to_string(),
                    sent: c.sent,
                    delivered: c.delivered,
                    acked: c.acked,
                    failed: c.failed,
                    waiting: c.waiting,
                    unacked: c.unacked,
                    last: c.last,
                    smoke: is_smoke_name(from) && is_smoke_name(to),
                }
            })
            .filter(|r| include_smoke || !r.smoke)
            .collect();
        rows.sort_by(|a, b| {
            b.sent
                .cmp(&a.sent)
                .then(b.waiting.cmp(&a.waiting))
                // As a tuple, not a concatenation: ("ab", "c") and ("a", "bc") are different
                // pairs, and a concatenated key would make them tie.
                .then((&a.from, &a.to).cmp(&(&b.from, &b.to)))
        });
        let total = rows.len() as u64;
        let rows = rows.into_iter().skip(offset as usize).take(limit as usize).collect();
        Page {
            rows,
            total,
            offset,
            index: self.state(),
        }
    }
}

// ---- Overview -----------------------------------------------------------------------------------
//
// Statistics only: the screen the operator opens first. Every number below is computed here, from
// verified entries, so the browser never receives the set. The design note's four rules are each
// enforced in this section, and each one is a way of not lying:
//
// 1. Windows are anchored to the request's `now`, never to the newest entry, so a silent bus reads
//    zero. Silence is the finding.
// 2. Enrolled-versus-expected is reported in both directions.
// 3. Rankings are a total order (count, then waiting, then name), so a list does not shuffle.
// 4. The build receipt (`IndexState`) travels with the answer.

const MINUTE: i64 = 60;
const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;
/// Bucket counts kept per ring. Bounded by time, not by traffic: these never grow with volume.
/// Minutes cover a day plus an hour so the trailing day is exact to the minute even after `now`
/// has moved past the newest entry; hours and days are the chart's resolution.
const KEEP_MINUTES: i64 = 24 * 60 + 60;
const KEEP_HOURS: i64 = 48;
const KEEP_DAYS: i64 = 60;
/// How many rows a ranked Overview list carries. The total is always sent beside it.
pub const OVERVIEW_TOP: usize = 10;
/// Mail never collected this long after it was sent is stuck. An agent wakes within seconds of
/// new mail, and its longest turns still pick up inside this (measured 11-15).
pub const STUCK_NOT_COLLECTED: i64 = 30 * MINUTE;
/// Mail collected and still not acked this long after it was sent is stuck. Reviews are due in
/// 30 min and a long ask is held for 2 to 3 h; 6 h is a first guess, to be measured.
pub const STUCK_NOT_ACKED: i64 = 6 * HOUR;
/// Excluded from the EXPECTED roster by name: a workload, not an agent on this bus. Never excluded
/// from what the ledger says is enrolled -- if it ever enrols, it shows as unexpected.
pub const NOT_EXPECTED: [&str; 1] = ["worker-1"];
/// The default builder identity K4a and K4b count; a deployment names its own with
/// `serve --builder` ([`Index::set_builder`]).
pub use crate::week::BUILDER;

/// The entry kinds that belong to the Security screen and to no other.
fn is_security_ev(ev: &str) -> bool {
    matches!(ev, "deny" | "deny_summary" | "security")
}

/// Counts in fixed-width time buckets, keyed by the entry's recorded timestamp, keeping only the
/// last `keep` buckets behind the newest one seen.
struct Ring {
    width: i64,
    keep: i64,
    buckets: BTreeMap<i64, u64>,
}

impl Ring {
    fn new(width: i64, keep: i64) -> Ring {
        Ring {
            width,
            keep,
            buckets: BTreeMap::new(),
        }
    }

    fn bucket(&self, ts: i64) -> i64 {
        ts.div_euclid(self.width)
    }

    fn add(&mut self, ts: i64, n: u64) {
        let b = self.bucket(ts);
        *self.buckets.entry(b).or_default() += n;
        let newest = self.buckets.keys().next_back().copied().unwrap_or(b);
        // Drop what has fallen out of the ring. `split_off` keeps the young half, so this is one
        // operation however many buckets expire at once.
        self.buckets = self.buckets.split_off(&(newest - self.keep + 1));
    }

    /// Everything in the bucket holding `from` and after it. Entries stamped later than the
    /// request's `now` are included rather than dropped: they are on the ledger, and a count that
    /// silently lost them would be the worse error. `from` is reported back rounded down to its
    /// bucket, so the window on screen is the one actually summed.
    fn since(&self, from: i64) -> (i64, u64) {
        let b = self.bucket(from);
        (b * self.width, self.buckets.range(b..).map(|(_, n)| n).sum())
    }

    /// A dense series of `n` buckets ending with the one holding `now`, oldest first. Empty
    /// buckets are zeros, not gaps: a chart with a gap invites the eye to draw a line across it.
    fn series(&self, now: i64, n: i64) -> Vec<Bucket> {
        self.tallies(now, n)
            .into_iter()
            .map(|t| Bucket {
                start: t.start,
                sent: t.count,
            })
            .collect()
    }

    /// The same dense series, for anything that is not a send.
    fn tallies(&self, now: i64, n: i64) -> Vec<Tally> {
        let last = self.bucket(now);
        (last - n + 1..=last)
            .map(|b| Tally {
                start: b * self.width,
                count: self.buckets.get(&b).copied().unwrap_or(0),
            })
            .collect()
    }
}

/// A subject's membership as the ledger last recorded it.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Membership {
    Active,
    Suspended,
    Revoked,
}

/// Send counters over time. Kept twice -- once for every send, once leaving out the sends where
/// both ends are smoke -- so the volume follows the same smoke switch as the rankings. A switch
/// that hid the senders but not their count would show "2 sent" over an empty table.
struct Sends {
    total: u64,
    by_minute: Ring,
    by_hour: Ring,
    by_day: Ring,
    /// Sends with no recorded timestamp: in the total, in no window. Reported, not dropped.
    undated: u64,
}

impl Default for Sends {
    fn default() -> Sends {
        Sends {
            total: 0,
            by_minute: Ring::new(MINUTE, KEEP_MINUTES),
            by_hour: Ring::new(HOUR, KEEP_HOURS),
            by_day: Ring::new(DAY, KEEP_DAYS),
            undated: 0,
        }
    }
}

impl Sends {
    fn add(&mut self, ts: Option<i64>) {
        self.total += 1;
        match ts {
            Some(ts) => {
                self.by_minute.add(ts, 1);
                self.by_hour.add(ts, 1);
                self.by_day.add(ts, 1);
            }
            None => self.undated += 1,
        }
    }
}

struct Stats {
    all_sends: Sends,
    real_sends: Sends,
    /// Denials, as the bus counts them: one per `deny` entry plus each `deny_summary`'s `count`.
    /// Never the number of rows -- a summary stands for many refusals.
    denials: u64,
    denials_by_minute: Ring,
    /// Warn mode's `would_deny` and `would_hold` summaries: mail the bus DELIVERED and only
    /// flagged. Never in `denials`, its rings or `deny_groups` ([`crate::measure::warn_only`]).
    would_refuse: u64,
    would_refuse_by_minute: Ring,
    security: u64,
    newest: Option<i64>,
    /// Keyed by the subject the registry entry names. Only the membership operations move it;
    /// rotations, ACLs, groups and subscriptions leave an enrolled subject enrolled.
    ///
    /// The bus truncates the subject label to 24 characters, so a longer name can only ever be
    /// matched by its prefix. No name on this bus is that long today.
    members: BTreeMap<String, Membership>,
    /// The Security screen's groups. Bounded: past `MAX_DENY_GROUPS` groups an unauthenticated
    /// caller could invent, new ones land in one overflow group, so a caller inventing a fresh
    /// `claimed` name every time cannot grow it.
    deny_groups: BTreeMap<DenyKey, DenyGroup>,
    /// How many of `deny_groups` are invented ones: unauthenticated, or carrying a claim.
    invented_groups: usize,
    /// Every denial (summary counts plus plain denies), by hour, for the screen's trend.
    denials_by_hour: Ring,
}

/// At most this many distinct groups that an unauthenticated caller could invent are kept apart.
/// A group with an authenticated actor and no claim is never capped: the actor is one of the
/// enrolled identities and the reason is one of the bus's own outcome codes, so those groups are
/// bounded already. A flood of invented claims therefore cannot push a real actor's refusals into
/// the overflow group, which is the attribution an attacker would most want hidden.
pub const MAX_DENY_GROUPS: usize = 1_000;

/// The actor the bus records when a signature itself failed.
pub const UNAUTHENTICATED: &str = "unauthenticated";

/// The actor shown on the overflow group. Not a name the bus can enrol: it has spaces.
pub const OVERFLOW_ACTOR: &str = "(too many groups)";

/// How many groups the Security screen lists. `groups.total` says how many there are in all.
pub const SECURITY_TOP: usize = 100;

/// One Security group. `actor` is who the bus authenticated, or `unauthenticated`. `claimed` is
/// the text an unauthenticated caller gave about itself: it is kept as text and never looked up
/// in the identity table, so `claimed: sara` can never be counted against sara.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DenyKey {
    kind: &'static str,
    actor: String,
    claimed: Option<String>,
    /// The key id label the bus recorded, without its prefix. See [`recorded_kid`].
    kid: Option<String>,
    /// Why this group has no claimed name and no key id, when the bus dropped them.
    dropped: Option<Dropped>,
    reason: String,
}

/// Why the bus kept no claimed name and no key id for a group of refusals (protocol §10.1).
/// Without it such a group reads as "these callers named nobody", which is the opposite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Dropped {
    /// The minute already held its limit of counters: the label `capped`.
    Full,
    /// The store could not count the minute's counters: the label `uncounted`.
    Uncounted,
}

/// The two marks as the bus writes them (the protocol crate's `CAPPED_LABEL` and
/// `UNCOUNTED_LABEL`), spelled here like the key id prefix below.
const CAPPED_LABEL: &str = "capped";
const UNCOUNTED_LABEL: &str = "uncounted";

/// The mark on a refusal summary, read only where the bus writes it: on a `deny_summary`. The
/// bus never writes both marks on one entry. If an entry carried both it is read as
/// `uncounted`, the mark that claims less: it does not say the minute was full.
fn recorded_drop(e: &EntryView, ev: &str) -> Option<Dropped> {
    if ev != "deny_summary" {
        return None;
    }
    let has = |mark: &str| e.labels.iter().any(|l| l == mark);
    if has(UNCOUNTED_LABEL) {
        Some(Dropped::Uncounted)
    } else if has(CAPPED_LABEL) {
        Some(Dropped::Full)
    } else {
        None
    }
}

/// The label that names a key id on a refusal. The bus writes at most one, 14 bytes long.
const KID_LABEL_PREFIX: &str = "kid-";
const FORGED_SENDER: &str = "forged_sender";

/// The key id the bus recorded on a refusal, and only where the bus is the one that writes it:
/// on an unauthenticated failure, where it is what the caller claimed and proves nothing, and on
/// `forged_sender`, where the signature held under that key. Anywhere else a `kid-` label is not
/// the bus's to give, so it is not read.
fn recorded_kid(e: &EntryView, ev: &str) -> Option<String> {
    let unauthenticated = e.actor.as_deref() == Some(UNAUTHENTICATED);
    let forged = ev == "security" && e.outcome.as_deref() == Some(FORGED_SENDER);
    if !(unauthenticated || forged) {
        return None;
    }
    e.labels
        .iter()
        .find_map(|l| l.strip_prefix(KID_LABEL_PREFIX))
        .map(str::to_string)
}

impl DenyKey {
    /// The one group that takes everything past the cap. It keeps the kind, so the denial and
    /// security totals stay exact even when the groups no longer tell them apart.
    fn overflow(kind: &'static str) -> DenyKey {
        DenyKey {
            kind,
            actor: OVERFLOW_ACTOR.into(),
            claimed: None,
            kid: None,
            dropped: None,
            reason: format!("more than {MAX_DENY_GROUPS} distinct unauthenticated groups"),
        }
    }
}

struct DenyGroup {
    /// Refusals the bus coalesced: the sum of `deny_summary` counts.
    coalesced: u64,
    /// Entries that stand for one each: plain `deny` and `security`.
    single: u64,
    first: Option<i64>,
    last: Option<i64>,
    by_hour: Ring,
}

impl Default for DenyGroup {
    fn default() -> DenyGroup {
        DenyGroup {
            coalesced: 0,
            single: 0,
            first: None,
            last: None,
            by_hour: Ring::new(HOUR, KEEP_HOURS),
        }
    }
}

impl Stats {
    /// File one deny, deny_summary or security entry under its group.
    fn file_denial(&mut self, e: &EntryView, ev: &str) {
        let key = DenyKey {
            kind: if ev == "security" { "security" } else { "denial" },
            actor: e.actor.clone().unwrap_or_default(),
            claimed: e.claimed.clone(),
            kid: recorded_kid(e, ev),
            dropped: recorded_drop(e, ev),
            reason: e.outcome.clone().unwrap_or_default(),
        };
        let invented = key.actor == UNAUTHENTICATED || key.claimed.is_some();
        let key = if !invented || self.deny_groups.contains_key(&key) {
            key
        } else if self.invented_groups < MAX_DENY_GROUPS {
            self.invented_groups += 1;
            key
        } else {
            DenyKey::overflow(key.kind)
        };
        let g = self.deny_groups.entry(key).or_default();
        // A summary without its count is malformed; it still stands for at least the one refusal
        // it records, so it is counted as one rather than as none.
        let n = if ev == "deny_summary" {
            let n = e.count.unwrap_or(1);
            g.coalesced += n;
            n
        } else {
            g.single += 1;
            1
        };
        if let Some(ts) = e.ts {
            g.first = Some(g.first.map_or(ts, |f| f.min(ts)));
            g.last = Some(g.last.map_or(ts, |l| l.max(ts)));
            g.by_hour.add(ts, n);
            if ev != "security" {
                self.denials_by_hour.add(ts, n);
            }
        }
    }
}

impl Default for Stats {
    fn default() -> Stats {
        Stats {
            all_sends: Sends::default(),
            real_sends: Sends::default(),
            denials: 0,
            denials_by_minute: Ring::new(MINUTE, KEEP_MINUTES),
            would_refuse: 0,
            would_refuse_by_minute: Ring::new(MINUTE, KEEP_MINUTES),
            security: 0,
            newest: None,
            members: BTreeMap::new(),
            deny_groups: BTreeMap::new(),
            invented_groups: 0,
            denials_by_hour: Ring::new(HOUR, KEEP_HOURS),
        }
    }
}

fn label<'a>(e: &'a EntryView, prefix: &str) -> Option<&'a str> {
    e.labels.iter().find_map(|l| l.strip_prefix(prefix))
}

impl Stats {
    fn fold(&mut self, e: &EntryView) {
        if let Some(ts) = e.ts {
            self.newest = Some(self.newest.map_or(ts, |n| n.max(ts)));
        }
        match e.ev.as_deref().unwrap_or("") {
            "send" => {
                self.all_sends.add(e.ts);
                let end_is_smoke = |n: &Option<String>| n.as_deref().is_some_and(is_smoke_name);
                if !(end_is_smoke(&e.actor) && end_is_smoke(&e.peer)) {
                    self.real_sends.add(e.ts);
                }
            }
            ev @ ("deny" | "deny_summary") => {
                // A summary without its count is malformed; it still stands for at least the
                // one refusal it records, so it is counted as one rather than as none.
                let n = if ev == "deny" { 1 } else { e.count.unwrap_or(1) };
                if crate::measure::warn_only(e) {
                    self.would_refuse += n;
                    if let Some(ts) = e.ts {
                        self.would_refuse_by_minute.add(ts, n);
                    }
                    return;
                }
                self.denials += n;
                if let Some(ts) = e.ts {
                    self.denials_by_minute.add(ts, n);
                }
                self.file_denial(e, ev);
            }
            "security" => {
                self.security += 1;
                self.file_denial(e, "security");
            }
            "registry" => {
                let (Some(op), Some(subject)) = (label(e, "op-"), label(e, "subject-")) else {
                    return;
                };
                let m = match op {
                    "enrol" | "reactivate" => Membership::Active,
                    "suspend" => Membership::Suspended,
                    "revoke" => Membership::Revoked,
                    _ => return,
                };
                self.members.insert(subject.to_string(), m);
            }
            _ => {}
        }
    }
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Bucket {
    pub start: i64,
    pub sent: u64,
}

/// One bucket of a count over time that is not a send: denials, for the Security screen.
#[derive(Serialize, Debug, PartialEq)]
pub struct Tally {
    pub start: i64,
    pub count: u64,
}

/// A trailing window: `[from, to]`, where `from` is rounded down to its minute.
#[derive(Serialize, Debug)]
pub struct Window {
    pub from: i64,
    pub to: i64,
    pub count: u64,
}

#[derive(Serialize)]
pub struct Volume {
    pub last_hour: Window,
    pub last_day: Window,
    /// Every send folded, all time.
    pub total: u64,
    /// Sends with no timestamp: in `total`, in neither window.
    pub undated: u64,
    /// Smoke-to-smoke sends this answer left out (0 when it includes smoke). The bus's whole
    /// volume is always `total + smoke_left_out`: hiding the noise never hides that it exists.
    pub smoke_left_out: u64,
    /// The last 24 hours, one bucket per hour, oldest first, ending with the hour holding `now`.
    pub hourly: Vec<Bucket>,
}

/// A ranked list: the first rows, and how many there are in all.
#[derive(Serialize)]
pub struct Ranked<T> {
    pub rows: Vec<T>,
    pub total: u64,
}

fn ranked<T>(rows: Vec<T>, cmp: impl FnMut(&T, &T) -> std::cmp::Ordering) -> Ranked<T> {
    ranked_top(rows, OVERVIEW_TOP, cmp)
}

pub(crate) fn ranked_top<T>(mut rows: Vec<T>, top: usize, cmp: impl FnMut(&T, &T) -> std::cmp::Ordering) -> Ranked<T> {
    rows.sort_by(cmp);
    let total = rows.len() as u64;
    rows.truncate(top);
    Ranked { rows, total }
}

#[derive(Serialize)]
pub struct Enrolment {
    /// Subjects the registry entries leave enrolled: active or suspended.
    pub enrolled: u64,
    /// Of those, the suspended ones. Still enrolled, and named so it is not mistaken for active.
    pub suspended: Vec<String>,
    /// False when the deployment passed no roster. Then nothing is "missing" and the page says
    /// that, rather than reading an empty list as "nobody is expected".
    pub expected_configured: bool,
    pub expected: u64,
    /// Expected, never enrolled (or since revoked). The missing-agent case.
    pub missing: Ranked<String>,
    /// Enrolled, not expected. A finding, never filtered: the smoke filter does not apply here.
    pub unexpected: Ranked<String>,
    /// Names removed from the expected roster by rule, so the exclusion is visible.
    pub not_expected_by_rule: Vec<String>,
}

#[derive(Serialize)]
pub struct Talker {
    pub name: String,
    pub sent: u64,
    /// Of what it sent, not yet collected.
    pub waiting: u64,
}

#[derive(Serialize)]
pub struct PairTalker {
    pub from: String,
    pub to: String,
    pub sent: u64,
    pub waiting: u64,
}

/// One recipient's backlog. Each number counts messages, not events, and comes with the send time
/// of its oldest message, because "3 waiting" reads very differently at 3 minutes and at 3 days.
#[derive(Serialize)]
pub struct Waiting {
    pub name: String,
    /// Addressed to it and never collected.
    pub waiting: u64,
    pub oldest_waiting: Option<i64>,
    /// Collected, and neither acked nor dead.
    pub unacked: u64,
    pub oldest_unacked: Option<i64>,
    /// Ended dead without an ack.
    pub dead: u64,
    pub oldest_dead: Option<i64>,
    /// When it last did anything at all, so "waiting 5, last seen 3 days ago" reads as one fact.
    pub last: Option<i64>,
    /// When it last collected a message; null when it never did in the folded range. Apart from
    /// `last` because an agent that keeps sending while its own mail waits looks active by
    /// `last` alone.
    pub last_pickup: Option<i64>,
}

/// Why a recipient's mail is stuck: work that is not moving and will not move by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StuckReason {
    /// Mail is still not collected [`STUCK_NOT_COLLECTED`] after it was sent. A pickup since
    /// then that collected other mail does not clear it: pickup takes the oldest first, so the
    /// message was skipped. When no waiting message has a dated send, the age is not known, and
    /// it is stuck when the recipient has not collected anything for that long.
    NotCollected,
    /// Mail was collected and is still not acked [`STUCK_NOT_ACKED`] after it was sent.
    NotAcked,
    /// Mail ended dead. It never moves again unless someone resends it.
    Dead,
}

/// The thresholds, in seconds, sent with the list so the page never states its own.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct StuckAfter {
    pub not_collected: i64,
    pub not_acked: i64,
}

/// One recipient stuck for one reason. `count` and `oldest` are the matching numbers from its
/// [`Waiting`] row; `oldest` is the send time of the oldest such message.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Stuck {
    pub name: String,
    pub reason: StuckReason,
    pub count: u64,
    pub oldest: Option<i64>,
    pub last_pickup: Option<i64>,
}

/// The ways `w` is stuck at `now`, in [`StuckReason`] order.
fn stuck(w: &Waiting, now: i64) -> Vec<Stuck> {
    let older_than = |ts: Option<i64>, age: i64| ts.is_some_and(|t| t <= now - age);
    let not_collected = w.waiting > 0
        && match w.oldest_waiting {
            Some(_) => older_than(w.oldest_waiting, STUCK_NOT_COLLECTED),
            None => w.last_pickup.is_none_or(|p| p <= now - STUCK_NOT_COLLECTED),
        };
    let not_acked = w.unacked > 0 && older_than(w.oldest_unacked, STUCK_NOT_ACKED);
    [
        (not_collected, StuckReason::NotCollected, w.waiting, w.oldest_waiting),
        (not_acked, StuckReason::NotAcked, w.unacked, w.oldest_unacked),
        (w.dead > 0, StuckReason::Dead, w.dead, w.oldest_dead),
    ]
    .into_iter()
    .filter(|(is, ..)| *is)
    .map(|(_, reason, count, oldest)| Stuck {
        name: w.name.clone(),
        reason,
        count,
        oldest,
        last_pickup: w.last_pickup,
    })
    .collect()
}

#[derive(Serialize)]
pub struct Seen {
    pub name: String,
    pub last: i64,
}

/// Denials as ONE number, plus the day's share and the security events beside it. The list of
/// them is the Security screen's job.
#[derive(Serialize)]
pub struct Denials {
    pub total: u64,
    pub last_day: Window,
    pub security_events: u64,
    pub would_refuse: WouldRefuse,
}

/// What warn mode would have refused: the `would_deny` and `would_hold` summaries' counts. That
/// mail was delivered, so it is shown on its own line and never under denials.
#[derive(Serialize)]
pub struct WouldRefuse {
    pub total: u64,
    pub last_day: Window,
}

#[derive(Serialize)]
pub struct Overview {
    /// The request's clock, which every window is anchored to.
    pub now: i64,
    /// The newest entry's recorded timestamp, so "0 in the last hour, newest entry 3 days ago"
    /// reads as the single fact it is.
    pub newest: Option<i64>,
    pub volume: Volume,
    pub enrolment: Enrolment,
    pub top_senders: Ranked<Talker>,
    pub top_pairs: Ranked<PairTalker>,
    pub waiting: Ranked<Waiting>,
    /// Every recipient whose mail is stuck, longest stuck first. Worked out over every
    /// recipient, not only the ones `waiting` has room to list.
    pub stuck: Ranked<Stuck>,
    /// The rows of that whole list whose reason is `dead`: `stuck.rows` holds only the top
    /// ones, and a reader of it must not take "no dead row sent" for "none".
    pub stuck_dead: u64,
    pub stuck_after: StuckAfter,
    pub last_activity: Ranked<Seen>,
    pub denials: Denials,
    pub include_smoke: bool,
    pub index: IndexState,
}

impl Index {
    /// Overview, anchored to `now`. `expected` is the deployment's roster; `None` when none is in
    /// place, which is reported rather than treated as an empty roster.
    pub fn overview(&self, now: i64, expected: Option<&[String]>, include_smoke: bool) -> Overview {
        let s = &self.stats;
        let sends = if include_smoke { &s.all_sends } else { &s.real_sends };
        let window = |ring: &Ring, len: i64| {
            let (from, count) = ring.since(now - len);
            Window { from, to: now, count }
        };

        // Senders and pairs, from the pair table: a sender's `waiting` is the sum over its pairs,
        // because the per-identity `delivered` counts deliveries TO that identity.
        let mut senders: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        let mut pairs = Vec::new();
        for (&(from, to), c) in &self.pairs {
            let (fname, tname) = (self.names.name(from), self.names.name(to));
            if !include_smoke && is_smoke_name(fname) && is_smoke_name(tname) {
                continue;
            }
            let t = senders.entry(from).or_default();
            t.0 += c.sent;
            t.1 += c.waiting;
            pairs.push(PairTalker {
                from: fname.to_string(),
                to: tname.to_string(),
                sent: c.sent,
                waiting: c.waiting,
            });
        }
        let senders: Vec<Talker> = senders
            .into_iter()
            .map(|(id, (sent, waiting))| Talker {
                name: self.names.name(id).to_string(),
                sent,
                waiting,
            })
            .filter(|t| t.sent > 0)
            .collect();
        let top_senders = ranked(senders, |a, b| {
            b.sent
                .cmp(&a.sent)
                .then(b.waiting.cmp(&a.waiting))
                .then(a.name.cmp(&b.name))
        });
        let top_pairs = ranked(pairs, |a, b| {
            b.sent
                .cmp(&a.sent)
                .then(b.waiting.cmp(&a.waiting))
                .then((&a.from, &a.to).cmp(&(&b.from, &b.to)))
        });

        let rows: Vec<AgentRow> = self
            .agents
            .iter()
            .map(|(&id, c)| self.agent_row(id, c))
            .filter(|r| include_smoke || !r.smoke)
            .collect();
        let waiting: Vec<Waiting> = self
            .agents
            .iter()
            .filter(|(_, c)| c.waiting + c.unacked + c.dead > 0)
            .filter(|(id, _)| include_smoke || !is_smoke_name(self.names.name(**id)))
            .map(|(&id, c)| {
                let (oldest_waiting, oldest_unacked) = self.oldest_open(id);
                Waiting {
                    name: self.names.name(id).to_string(),
                    waiting: c.waiting,
                    oldest_waiting,
                    unacked: c.unacked,
                    oldest_unacked,
                    dead: c.dead,
                    oldest_dead: c.oldest_dead,
                    last: c.last,
                    last_pickup: c.last_pickup,
                }
            })
            .collect();
        // Longest stuck first; a row with no dated message goes last, as its age is not known.
        let all_stuck: Vec<Stuck> = waiting.iter().flat_map(|w| stuck(w, now)).collect();
        let stuck_dead = all_stuck.iter().filter(|s| s.reason == StuckReason::Dead).count() as u64;
        let stuck = ranked(all_stuck, |a, b| {
            (a.oldest.is_none(), a.oldest)
                .cmp(&(b.oldest.is_none(), b.oldest))
                .then(a.name.cmp(&b.name))
                .then(a.reason.cmp(&b.reason))
        });
        let waiting = ranked(waiting, |a, b| {
            b.waiting
                .cmp(&a.waiting)
                .then(b.unacked.cmp(&a.unacked))
                .then(b.dead.cmp(&a.dead))
                .then(a.name.cmp(&b.name))
        });
        let last_activity = ranked(
            rows.iter()
                .filter_map(|r| {
                    r.last.map(|last| Seen {
                        name: r.name.clone(),
                        last,
                    })
                })
                .collect(),
            |a, b| b.last.cmp(&a.last).then(a.name.cmp(&b.name)),
        );

        Overview {
            now,
            newest: s.newest,
            volume: Volume {
                last_hour: window(&sends.by_minute, HOUR),
                last_day: window(&sends.by_minute, DAY),
                total: sends.total,
                undated: sends.undated,
                smoke_left_out: s.all_sends.total - sends.total,
                hourly: sends.by_hour.series(now, 24),
            },
            enrolment: self.enrolment(expected),
            top_senders,
            top_pairs,
            waiting,
            stuck,
            stuck_dead,
            stuck_after: StuckAfter {
                not_collected: STUCK_NOT_COLLECTED,
                not_acked: STUCK_NOT_ACKED,
            },
            last_activity,
            denials: Denials {
                total: s.denials,
                last_day: window(&s.denials_by_minute, DAY),
                security_events: s.security,
                would_refuse: WouldRefuse {
                    total: s.would_refuse,
                    last_day: window(&s.would_refuse_by_minute, DAY),
                },
            },
            include_smoke,
            index: self.state(),
        }
    }

    fn enrolment(&self, expected: Option<&[String]>) -> Enrolment {
        let enrolled: BTreeSet<&str> = self
            .stats
            .members
            .iter()
            .filter(|(_, m)| **m != Membership::Revoked)
            .map(|(n, _)| n.as_str())
            .collect();
        let suspended = self
            .stats
            .members
            .iter()
            .filter(|(_, m)| **m == Membership::Suspended)
            .map(|(n, _)| n.clone())
            .collect();
        let configured = expected.is_some();
        let mut not_expected_by_rule = Vec::new();
        let expected: BTreeSet<&str> = expected
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .filter(|n| {
                let excluded = NOT_EXPECTED.contains(n);
                if excluded {
                    not_expected_by_rule.push(n.to_string());
                }
                !excluded
            })
            .collect();
        let by_name = |a: &String, b: &String| a.cmp(b);
        Enrolment {
            enrolled: enrolled.len() as u64,
            suspended,
            expected_configured: configured,
            expected: expected.len() as u64,
            missing: ranked(expected.difference(&enrolled).map(|n| n.to_string()).collect(), by_name),
            // With no roster, every enrolled name would be "unexpected", which says nothing.
            unexpected: if configured {
                ranked(enrolled.difference(&expected).map(|n| n.to_string()).collect(), by_name)
            } else {
                Ranked {
                    rows: Vec::new(),
                    total: 0,
                }
            },
            not_expected_by_rule,
        }
    }
}

/// One Security group: the same kind of refusal, by the same actor, for the same reason.
#[derive(Serialize)]
pub struct SecurityGroup {
    /// `denial` (deny and deny_summary) or `security`.
    pub kind: &'static str,
    /// Who the bus authenticated, or `unauthenticated` when the signature itself failed.
    pub actor: String,
    /// What an unauthenticated caller said it was. Unverified text, never looked up: show it as
    /// `claimed: x (unverified)`.
    pub claimed: Option<String>,
    /// The first 14 bytes of a key id in hex, as the bus recorded it. On `forged_sender` the
    /// signature verified under this key. On every other group it is what the caller sent, and
    /// anyone can send another agent's key id with a bad signature: show it as unverified. The
    /// bus records only the 8 most frequent a minute, so `None` does not mean "no key id".
    pub kid: Option<String>,
    /// Set when the bus dropped the claimed names and key ids of these refusals, with the
    /// reason. `claimed` and `kid` are then empty because they were not kept, not because
    /// nothing was sent: say so beside the group.
    pub dropped: Option<Dropped>,
    pub reason: String,
    /// Refusals the bus coalesced into `deny_summary` entries: the sum of their counts.
    pub coalesced: u64,
    /// Entries that stand for one refusal each.
    pub single: u64,
    /// `coalesced + single`: how many refusals this group is.
    pub total: u64,
    /// Refusals since the start of the hour 24 hours ago (the group's ring is hourly).
    pub last_day: u64,
    pub first: Option<i64>,
    pub last: Option<i64>,
}

/// Refusals summed by how the bus recorded them. `total` is always `coalesced + single`.
#[derive(Serialize)]
pub struct DenialTotals {
    pub total: u64,
    pub coalesced: u64,
    pub single: u64,
    pub last_day: Window,
    /// Not in `total`: delivered mail warn mode only flagged.
    pub would_refuse: WouldRefuse,
}

#[derive(Serialize)]
pub struct Security {
    pub now: i64,
    pub newest: Option<i64>,
    pub denials: DenialTotals,
    pub security_events: u64,
    /// Denials over the last 24 hours, one bucket per hour, oldest first.
    pub hourly: Vec<Tally>,
    /// Most refusals first. Past `max_groups` invented groups (unauthenticated, or carrying a
    /// claim), the rest are counted in one overflow group per kind, whose actor is
    /// `(too many groups)`. Authenticated groups are never capped.
    pub groups: Ranked<SecurityGroup>,
    pub max_groups: u64,
    /// The cap was reached. Said outright, because the overflow group can rank below the listed
    /// top and so be missing from `groups.rows`.
    pub groups_capped: bool,
    pub index: IndexState,
}

/// `/api/calls`: the service-call views and the receipt of the fold they came from.
#[derive(Serialize)]
pub struct CallsAnswer {
    pub now: i64,
    #[serde(flatten)]
    pub calls: CallsView,
    /// The console's own `options` calls refused as `bad_path`; null when there are none.
    pub own_options_bad_path: Option<OptionsRefused>,
    /// The console's own `options` calls refused as `bad_header`; null when there are none.
    pub own_options_bad_header: Option<OptionsRefused>,
    pub index: IndexState,
}

/// `/api/factory`: the crew's mail as the QA KPIs measure it.
#[derive(Serialize)]
pub struct FactoryAnswer {
    pub now: i64,
    #[serde(flatten)]
    pub factory: FactoryView,
    /// The weekly report, by the QA A-128 definitions (spec d3.1).
    pub week: WeeksView,
    /// Non-empty means every KPI is NOT RUN: the ledger it was folded from is in doubt.
    pub doubts: Vec<String>,
    pub index: IndexState,
}

/// `/api/parallel-run`: old door against new door, per caller.
#[derive(Serialize)]
pub struct ParallelRun {
    pub now: i64,
    #[serde(flatten)]
    pub comparison: Comparison,
    pub index: IndexState,
}

impl Index {
    /// One ask's measure, from the sends that name it in a label (A-135 cell 3).
    pub fn ask_measure(&self, ask: &str, now: i64) -> crate::measure::Measure {
        // Token reports come from the fold itself (contract v5.2); none are passed in here.
        self.measure.measure(ask, &[], now)
    }

    /// Work that went round the typed path, per day and per agent.
    pub fn leakage(&self, now: i64) -> crate::measure::Leakage {
        self.measure.leakage(now)
    }

    /// How many labelled sends the measure left out: past its cap, dropped at it once ended, or
    /// with no time or id.
    pub fn ask_measure_left_out(&self) -> u64 {
        self.measure.over + self.measure.unreadable + self.measure.evicted + self.measure.usage_left_out
    }

    /// The asks named in a label, each with how many records it has.
    pub fn labelled_asks(&self) -> std::collections::BTreeMap<String, u64> {
        self.measure.asks()
    }

    /// Whether any folded send names this ask in a label.
    pub fn ask_is_labelled(&self, ask: &str) -> bool {
        self.measure.names(ask)
    }

    /// One transaction's message count (the capped ones included) and the time of its last
    /// send, without copying the sends. `None` when no send of it has been folded.
    pub fn txn_count(&self, txn: &str) -> Option<(u64, Option<i64>)> {
        let log = self.txn_log.get(self.txn_ids.ids.get(txn)?)?;
        Some((
            log.sends.len() as u64 + log.over,
            log.sends.iter().filter_map(|s| s.ts).max(),
        ))
    }

    /// Sends not kept for the One ask view because their transaction came after
    /// [`TXN_LOGS_MAX`] others: asks mapped to those transactions undercount.
    pub fn txn_logs_left_out(&self) -> u64 {
        self.txn_logs_over
    }

    /// One transaction's sends in ledger order, for the One ask view (A-132), with how many the
    /// cap left out. `None` when no send of it has been folded. Each send says whether it is still
    /// waiting: never collected, or collected and not yet acked.
    pub fn txn_sends(&self, txn: &str) -> Option<(Vec<crate::asks::Sent>, u64)> {
        let id = *self.txn_ids.ids.get(txn)?;
        let log = self.txn_log.get(&id)?;
        let sends = log
            .sends
            .iter()
            .map(|s| crate::asks::Sent {
                index: s.index,
                at: s.ts,
                from: self.names.name(s.from).to_string(),
                to: self.names.name(s.to).to_string(),
                step: s.step,
                msg: s.msg.clone(),
                outcome: s.outcome.clone().unwrap_or_else(|| "ok".to_string()),
                // A refused send was never queued, so it waits on nobody.
                waiting: matches!(s.outcome.as_deref(), None | Some("ok"))
                    .then(|| s.msg.as_deref().and_then(|m| self.open.get(m)))
                    .flatten()
                    .map(|o| if o.collected { "unacked" } else { "undelivered" }),
            })
            .collect();
        Some((sends, log.over))
    }

    /// `own` is the name the console signs as.
    pub fn calls(&self, now: i64, own: &str) -> CallsAnswer {
        CallsAnswer {
            now,
            calls: self.calls.view(now),
            own_options_bad_path: self.calls.options_bad_path(own),
            own_options_bad_header: self.calls.options_bad_header(own),
            index: self.state(),
        }
    }

    /// The drift indicator at `now` (A-243 P5): one line and metric rows. Read-only.
    pub fn drift(&self, now: i64) -> DriftView {
        self.drift.view(now)
    }

    /// The flow of work at `now` (A-243): task, agent and hand-off tables. Timing only.
    pub fn flow(&self, now: i64) -> FlowView {
        self.flow.view(now)
    }

    /// The Factory screen at `now` (A-128). Whatever the reader doubts about the ledger is sent
    /// with it, and the page shows every KPI as NOT RUN while there is any.
    pub fn factory(&self, now: i64) -> FactoryAnswer {
        let index = self.state();
        FactoryAnswer {
            now,
            factory: self.factory.view(now, &self.waiting()),
            week: self.week.view(now, self.factory.as_of()),
            doubts: index.doubts(),
            index,
        }
    }

    /// Every message never collected, as (recipient, send time), smoke-to-smoke left out.
    fn waiting(&self) -> Vec<(&str, Option<i64>)> {
        self.open
            .values()
            .filter(|o| !o.collected)
            .filter(|o| !(is_smoke_name(self.names.name(o.pair.0)) && is_smoke_name(self.names.name(o.pair.1))))
            .map(|o| (self.names.name(o.pair.1), o.sent))
            .collect()
    }

    /// The inboxes now, for a Factory depth sample.
    fn depths(&self) -> Depths {
        let mut out = Depths::new();
        for (to, sent) in self.waiting() {
            let (n, oldest) = out.entry(to.to_string()).or_default();
            *n += 1;
            if let Some(sent) = sent {
                *oldest = Some(oldest.map_or(sent, |o: i64| o.min(sent)));
            }
        }
        out
    }

    /// The comparison is only as good as the ledger it was folded from, so whatever the
    /// reader doubts about the ledger blocks the close as well.
    pub fn parallel_run(&self, run: &Run) -> ParallelRun {
        let index = self.state();
        let mut comparison = self.calls.comparison(run);
        comparison.block_on(index.doubts());
        ParallelRun {
            now: run.now,
            comparison,
            index,
        }
    }
}

impl Index {
    /// Security, anchored to `now`. Nothing is filtered: smoke or not, a refusal is a finding.
    pub fn security(&self, now: i64) -> Security {
        let s = &self.stats;
        let groups: Vec<SecurityGroup> = s
            .deny_groups
            .iter()
            .map(|(k, g)| SecurityGroup {
                kind: k.kind,
                actor: k.actor.clone(),
                claimed: k.claimed.clone(),
                kid: k.kid.clone(),
                dropped: k.dropped,
                reason: k.reason.clone(),
                coalesced: g.coalesced,
                single: g.single,
                total: g.coalesced + g.single,
                last_day: g.by_hour.since(now - DAY).1,
                first: g.first,
                last: g.last,
            })
            .collect();
        let denial =
            |f: fn(&SecurityGroup) -> u64| -> u64 { groups.iter().filter(|g| g.kind == "denial").map(f).sum() };
        // The same minute ring Overview's day share uses, so both screens show one number.
        let (from, count) = s.denials_by_minute.since(now - DAY);
        let (w_from, w_count) = s.would_refuse_by_minute.since(now - DAY);
        Security {
            now,
            newest: s.newest,
            denials: DenialTotals {
                total: s.denials,
                coalesced: denial(|g| g.coalesced),
                single: denial(|g| g.single),
                last_day: Window { from, to: now, count },
                would_refuse: WouldRefuse {
                    total: s.would_refuse,
                    last_day: Window {
                        from: w_from,
                        to: now,
                        count: w_count,
                    },
                },
            },
            security_events: s.security,
            hourly: s.denials_by_hour.tallies(now, 24),
            groups: ranked_top(groups, SECURITY_TOP, |a, b| {
                b.total
                    .cmp(&a.total)
                    .then(b.last.cmp(&a.last))
                    .then(a.actor.cmp(&b.actor))
            }),
            max_groups: MAX_DENY_GROUPS as u64,
            groups_capped: s.deny_groups.keys().any(|k| k.actor == OVERFLOW_ACTOR),
            index: self.state(),
        }
    }
}

// ---- Keeping the index current --------------------------------------------------------------

/// The codes `api::ApiError` gives a failure that never reached the bus's decision: see `Live`.
const NOT_A_REFUSAL: [&str; 3] = ["transport", "bad_reply", "protocol"];

/// The index, and the one rule that makes it safe to keep current from inside a request handler.
///
/// **A refusal is asked once.** `ledger_get` is auditors-only, and the bus answers a non-auditor
/// with `acl_denied` *and appends a deny entry to the ledger*. A refresh on every Overview poll
/// would therefore write a deny trail of one entry per poll, forever, on behalf of a mis-enrolled
/// console. So the first refusal is latched and served back with every later answer, and the bus is
/// not asked again until the process restarts. Only the bus's own answer is a refusal. The
/// protocol's retryable codes, and the failures on this side of the wire -- `transport`,
/// `bad_reply`, `protocol` (`api::ApiError`'s mapping of `bus::Error`) -- append nothing, so those
/// are retried on the next request. Latching them would freeze the Overview on one garbled reply.
#[derive(Default)]
pub struct Live {
    pub index: Index,
    refused: Option<ApiError>,
    /// The ledger folded again from its first entry, while [`Live::index`] still holds the fold
    /// from before a change. It takes that fold's place when it has read the whole ledger.
    again: Option<Index>,
    /// How many times the ledger was found changed behind a fold since this console started.
    changes: u64,
    /// What the fold on show took, entry by entry, for the pages open on `/api/live`. It is
    /// told of a change at once and of the new fold when that has taken over.
    pub feed: Feed,
}

/// At most this many pages per request: a cold start against a long ledger answers with
/// `behind > 0` and catches up over the next few requests, instead of holding one request hostage.
pub const REFRESH_PAGES: u32 = 64;

impl Live {
    /// Pull what the index has not yet folded, verify it, fold it.
    ///
    /// Each page starts one entry BEFORE the next one wanted, so the verifier is handed the
    /// previous entry and can check the chain link across the page boundary; that overlapping entry
    /// is already folded and `Index::fold` skips it.
    ///
    /// **The overlapping entry is also the proof that the ledger is still the one that was
    /// folded** (A-258, finding 39). When it is not the entry the fold ended on, or the ledger is
    /// shorter than the fold, the ledger changed behind the fold. The fold is then marked
    /// ([`IndexState::ledger_changed`]) and nothing more is added to it: its counts stay as they
    /// were, as counts from before the change. From the next refresh on the ledger is folded
    /// again from its first entry, beside the old fold, and takes its place once it has read the
    /// whole ledger. Whether that new fold verified is then its own to say, in its own state.
    pub fn refresh<F, V>(&mut self, mut fetch: F, verify: V, max_pages: u32) -> Result<(), ApiError>
    where
        F: FnMut(u64, u64) -> Result<LedgerPage, ApiError>,
        V: Fn(&LedgerPage) -> VerifyResult,
    {
        if let Some(e) = &self.refused {
            return Err(e.clone());
        }
        for _ in 0..max_pages {
            let fed = self.again.as_ref().unwrap_or(&self.index);
            let next = fed.next();
            let from = next.saturating_sub(1);
            let page = match fetch(from, from + MAX_PAGE) {
                Ok(p) => p,
                Err(e) => {
                    if !e.retryable && !NOT_A_REFUSAL.contains(&e.code.as_str()) {
                        self.refused = Some(e.clone());
                    }
                    return Err(e);
                }
            };
            let v = verify(&page);
            if fed.changed_behind(page.size, &v.entries) {
                self.met_a_change();
                return Ok(());
            }
            // The verifier calls an empty page "not ok", which is right for a page someone asked
            // to see verified and wrong here: a ledger with no entry yet is no evidence either
            // way, and must not latch the receipt's chain_ok to false for good. Only a fold that
            // has taken no entry gets this far with an empty page.
            let chain_ok = v.chain_ok || v.entries.is_empty();
            let on_show = self.again.is_none();
            let fed = self.again.as_mut().unwrap_or(&mut self.index);
            fed.fold(&v.entries, page.size, chain_ok);
            let now = fed.next();
            if on_show {
                self.feed.add(&v.entries, next, now, page.size);
            }
            if now >= page.size {
                if let Some(again) = self.again.take() {
                    self.index = again;
                    self.feed.renewed(now);
                }
                break;
            }
            if now == next {
                break;
            }
        }
        Ok(())
    }

    /// The ledger is not the one that was folded. Mark the fold on show, once, with the entry it
    /// ended on, and start (or start over) the fold from the first entry.
    fn met_a_change(&mut self) {
        self.changes += 1;
        if self.index.state.ledger_changed.is_none() {
            self.index.state.ledger_changed = Some(self.index.state.next.saturating_sub(1));
        }
        self.again = Some(self.index.fresh());
        self.feed.doubt(self.index.state.next.saturating_sub(1));
    }

    /// The latched refusal, if there is one, for the answer to carry.
    pub fn refused(&self) -> Option<&ApiError> {
        self.refused.as_ref()
    }

    /// How many times the ledger was found changed behind a fold since this console started.
    /// It stays after the new fold has taken over: the change happened, whatever is shown now.
    pub fn ledger_changes(&self) -> u64 {
        self.changes
    }
}

/// Verify one page under the console's pins, natively, with the same crate the browser runs.
pub fn verify_page(pins: &Pins, page: &LedgerPage) -> VerifyResult {
    let keys = |ks: &[crate::api::KeyPin]| {
        ks.iter()
            .map(|k| plasma_core_console_verify::KeyPin {
                name: k.name.clone(),
                pubkey: k.pubkey.clone(),
                sig_type: k.sig_type,
            })
            .collect()
    };
    plasma_core_console_verify::verify(&VerifyRequest {
        bus_id: pins.bus_id.clone(),
        ledger_pk: pins.ledger_pk.clone(),
        entries: page.entries.clone(),
        first_index: page.from,
        size: page.size,
        head_hash: page.head_hash.clone(),
        note: page.note.clone(),
        checkpoint_keys: keys(&pins.checkpoint_keys),
        witness_keys: keys(&pins.witness_keys),
    })
}

/// The event a lifecycle entry stands for in a message's life. A `deliver` is a collection
/// only when its outcome is `ok`. Any other outcome -- `unbuildable` today: the entry was
/// damaged, counted and leased, never put in the reply -- is a failed delivery attempt and must
/// never read as collected.
///
/// Every ledger entry carries an outcome: it is a required field of the entry, and the bus wrote
/// `ok` on every `deliver` before `unbuildable` existed. A verified entry's view always has one,
/// so `None` reaches here only from a view built by hand. It reads as collected, as `ok` does.
fn life_event<'a>(ev: &'a str, outcome: Option<&str>) -> &'a str {
    let delivered_nothing = ev == "deliver" && !matches!(outcome, None | Some("ok"));
    if delivered_nothing { DELIVERY_FAILED } else { ev }
}

/// What [`life_event`] calls a `deliver` that delivered nothing.
const DELIVERY_FAILED: &str = "delivery_failed";

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape the bus actually writes. `send` is the only kind that names both ends; every
    /// lifecycle event names the receiver twice, which is why these helpers differ.
    fn send(index: u64, from: &str, to: &str, msg: &str, ts: i64) -> EntryView {
        EntryView {
            index,
            verified: true,
            ev: Some("send".into()),
            ts: Some(ts),
            actor: Some(from.into()),
            peer: Some(format!("inbox:{to}")),
            msg: Some(msg.into()),
            ..EntryView::default()
        }
    }

    fn lifecycle(index: u64, ev: &str, receiver: &str, msg: &str, ts: i64) -> EntryView {
        EntryView {
            index,
            verified: true,
            ev: Some(ev.into()),
            ts: Some(ts),
            actor: Some(receiver.into()),
            peer: Some(format!("inbox:{receiver}")),
            msg: Some(msg.into()),
            ..EntryView::default()
        }
    }

    #[test]
    fn a_transactions_sends_are_kept_in_order_with_who_each_waits_on() {
        const T: &str = "0123456789abcdef0123456789abcdef";
        let in_txn = |mut e: EntryView, step| {
            e.txn = Some(T.into());
            e.step = Some(step);
            e
        };
        let mut refused = in_txn(send(3, "quinn", "lead", "m3", 103), 3);
        refused.outcome = Some("acl_denied".into());
        let ix = folded(&[
            in_txn(send(0, "lead", "quinn", "m1", 100), 1),
            lifecycle(1, "deliver", "quinn", "m1", 101),
            in_txn(send(2, "quinn", "rachel", "m2", 102), 2),
            refused,
            lifecycle(4, "ack", "quinn", "m1", 104),
        ]);
        let (sends, over) = ix.txn_sends(T).expect("the txn was folded");
        assert_eq!(over, 0);
        let rows: Vec<(u64, &str, &str, Option<&str>)> = sends
            .iter()
            .map(|s| (s.index, s.from.as_str(), s.to.as_str(), s.waiting))
            .collect();
        assert_eq!(
            rows,
            [
                (0, "lead", "quinn", None),
                (2, "quinn", "rachel", Some("undelivered")),
                (3, "quinn", "lead", None),
            ],
            "acked waits on nobody, uncollected waits, a refused send waits on nobody"
        );
        assert_eq!(sends[2].outcome, "acl_denied");
        assert!(
            ix.txn_sends("ffffffffffffffffffffffffffffffff").is_none(),
            "an unseen txn is none, not empty"
        );
    }

    #[test]
    fn a_labelled_send_reaches_the_ask_measure_through_the_index() {
        let mut asked = send(0, "quinn", "mallory", "m1", 100);
        asked.labels = vec!["k-request".into(), "ask-a-135".into()];
        let ix = folded(&[
            asked,
            lifecycle(1, "deliver", "mallory", "m1", 140),
            send(2, "quinn", "mallory", "m2", 150),
        ]);
        assert!(ix.ask_is_labelled("A-135") && !ix.ask_is_labelled("A-134"));
        let m = ix.ask_measure("A-135", 200);
        assert_eq!((m.total.messages, m.total.to_pickup.median), (1, Some(40)));
        assert_eq!(m.tokens, None);
        assert_eq!(ix.ask_measure_left_out(), 0);
    }

    #[test]
    fn a_transactions_count_needs_no_copy_and_includes_what_the_cap_left_out() {
        const T: &str = "0123456789abcdef0123456789abcdef";
        let entries: Vec<EntryView> = (0..TXN_LOG_CAP as u64 + 3)
            .map(|i| {
                let mut e = send(i, "lead", "quinn", &format!("m{i}"), 100 + i as i64);
                e.txn = Some(T.into());
                e
            })
            .collect();
        let ix = folded(&entries);
        let (sends, over) = ix.txn_sends(T).unwrap();
        assert_eq!((sends.len(), over), (TXN_LOG_CAP, 3));
        assert_eq!(
            ix.txn_count(T),
            Some((TXN_LOG_CAP as u64 + 3, Some(100 + TXN_LOG_CAP as i64 - 1))),
            "every send is counted; the last time is of the kept ones"
        );
        assert_eq!(ix.txn_count("ffffffffffffffffffffffffffffffff"), None);
    }

    #[test]
    fn transactions_past_the_overall_cap_are_counted_not_kept() {
        let txn = |i: usize| format!("{i:032x}");
        let mut entries: Vec<EntryView> = (0..TXN_LOGS_MAX + 2)
            .map(|i| {
                let mut e = send(i as u64, "lead", "quinn", &format!("m{i}"), 100);
                e.txn = Some(txn(i));
                e
            })
            .collect();
        // A transaction already kept still takes its later sends at the cap.
        let mut late = send(entries.len() as u64, "lead", "quinn", "late", 200);
        late.txn = Some(txn(0));
        entries.push(late);
        let ix = folded(&entries);
        assert_eq!(ix.txn_logs_left_out(), 2);
        assert_eq!(ix.txn_count(&txn(TXN_LOGS_MAX - 1)), Some((1, Some(100))));
        assert_eq!(ix.txn_count(&txn(TXN_LOGS_MAX)), None, "past the cap: not kept");
        assert_eq!(ix.txn_count(&txn(0)), Some((2, Some(200))));
    }

    /// The entries folded by an index whose builder is named "sara", as a deployment names its
    /// own, so the tests' sorted lists keep their order.
    fn folded(entries: &[EntryView]) -> Index {
        let mut ix = Index::default();
        ix.set_builder("sara".into());
        ix.fold(entries, entries.len() as u64, true);
        ix
    }

    #[test]
    fn the_weekly_report_takes_ok_inbox_sends_and_counts_what_it_leaves_out() {
        // Sunday 2026-11-08 21:00:00Z, a week start.
        const W: i64 = 1_794_171_600;
        let mut failed = send(4, "quinn", "sara", "m3", W + 204);
        failed.outcome = Some("acl_denied".into());
        let mut topic = send(5, "quinn", "x", "m4", W + 205);
        topic.peer = Some("topic:x".into());
        let mut no_id = send(6, "quinn", "sara", "x", W + 206);
        no_id.msg = None;
        // The entries after the ack are at W + 203 and on, after its W + 180, so their times
        // never step back from it and SKEW stays out of this test.
        let ix = folded(&[
            send(0, "quinn", "sara", "m1", W),
            lifecycle(1, "deliver", "sara", "m1", W + 60),
            lifecycle(2, "ack", "sara", "m1", W + 180),
            send(3, "smoke-a", "smoke-b", "m2", W + 203),
            failed,
            topic,
            no_id,
            lifecycle(7, "deliver", "sara", "gone", W + 207),
        ]);
        let v = ix.factory(W + DAY).week;
        let wk = &v.weeks[1];
        assert_eq!(wk.start, W);
        // Only m1 is measured: smoke-to-smoke and the refused send are not in the report.
        assert_eq!(wk.crew.k1.messages, 1);
        assert_eq!((wk.crew.k1.p50_s, wk.crew.k1b.p50_s), (Some(60), Some(120)));
        let x = &v.excluded;
        assert_eq!((x.not_inbox, x.no_id, x.orphan_delivers), (1, 1, 1));
    }

    #[test]
    fn k4a_counts_the_default_builder_when_the_deployment_names_none() {
        const W: i64 = 1_794_171_600;
        let entries = [
            send(0, BUILDER, "quinn", "m1", W),
            send(1, "quinn", "sara", "m2", W + 1), // a name that is not this deployment's builder
        ];
        let mut ix = Index::default();
        ix.fold(&entries, entries.len() as u64, true);
        let s = &ix.factory(W + DAY).week.weeks[1].k4a;
        assert_eq!((s.n, s.builder), (2, 1));
    }

    #[test]
    fn k4a_takes_every_ok_send_once_and_counts_the_builder_at_either_end() {
        const W: i64 = 1_794_171_600;
        // A named builder, as a deployment sets it; it sorts where the pairs below expect it.
        const B: &str = "sara";
        let mut topic_from = send(4, B, "x", "m5", W + 4);
        topic_from.peer = Some("topic:x".into());
        let mut topic_other = send(5, "quinn", "x", "m6", W + 5);
        topic_other.peer = Some("topic:x".into());
        let mut refused = send(6, B, "quinn", "m7", W + 6);
        refused.outcome = Some("acl_denied".into());
        let mut ix = Index::default();
        ix.set_builder(B.to_string());
        let entries = [
            send(0, "quinn", B, "m1", W),               // to the builder
            send(1, B, "quinn", "m2", W + 1),           // from the builder
            send(2, B, B, "m3", W + 2),                 // both ends: once
            send(3, "smoke-a", "smoke-b", "m4", W + 3), // smoke: in n only
            topic_from,                                 // a topic the builder sent
            topic_other,                                // a topic someone else sent
            refused,                                    // not ok: in neither
        ];
        ix.fold(&entries, entries.len() as u64, true);
        let s = &ix.factory(W + DAY).week.weeks[1].k4a;
        assert_eq!((s.status, s.n, s.builder), ("RUN", 6, 4));
        assert_eq!(s.share_pct.as_deref(), Some("66.67"));
        // The traffic per pair counts the same sends, so it adds up to n.
        let t = &ix.factory(W + DAY).week.weeks[1].traffic;
        let got: Vec<_> = t
            .pairs
            .iter()
            .map(|p| (p.from.as_str(), p.to.as_str(), p.sends, p.smoke))
            .collect();
        assert_eq!(
            got,
            [
                ("quinn", B, 1, false),
                ("quinn", "topic:x", 1, false),
                (B, "quinn", 1, false),
                (B, B, 1, false),
                (B, "topic:x", 1, false),
                ("smoke-a", "smoke-b", 1, true),
            ]
        );
        assert_eq!(t.pairs.iter().map(|p| p.sends).sum::<u64>(), s.n);
    }

    #[test]
    fn k4b_is_ended_by_an_ack_or_a_dead_and_never_by_a_nack() {
        const W: i64 = 1_794_171_600;
        const M: i64 = 300;
        let ix = folded(&[
            send(0, "quinn", "sara", "m1", W),
            send(1, "quinn", "sara", "m2", W),
            send(2, "quinn", "sara", "m3", W),
            lifecycle(3, "nack", "sara", "m1", W + 10),
            lifecycle(4, "ack", "sara", "m2", W + M),
            lifecycle(5, "dead", "sara", "m3", W + 2 * M),
            send(6, "quinn", "x", "m4", W + 3 * M), // reaches the ledger to the fourth mark
        ]);
        let d = &ix.factory(W + DAY).week.weeks[1].k4b;
        // Marks at 0, M, 2M, 3M: 3, 2, 1, 1 still waiting; m1 is never ended.
        assert_eq!((d.status, d.marks, d.max_depth), ("RUN", 4, Some(3)));
        assert_eq!(d.oldest_age_s, Some(3 * M));
    }

    #[test]
    fn k4b_is_ended_by_a_dead_alone() {
        const W: i64 = 1_794_171_600;
        const M: i64 = 300;
        let ix = folded(&[
            send(0, "quinn", "sara", "m1", W),
            lifecycle(1, "dead", "sara", "m1", W + M),
            send(2, "quinn", "x", "m2", W + 3 * M),
            lifecycle(3, "ack", "x", "m2", W + 3 * M),
        ]);
        let d = &ix.factory(W + DAY).week.weeks[1].k4b;
        // Marks at 0, M, 2M, 3M: 1, 0, 0, 0. m1 waited only at the first.
        assert_eq!((d.status, d.marks, d.max_depth), ("RUN", 4, Some(1)));
        assert_eq!(d.oldest_age_s, Some(0));
    }

    #[test]
    fn an_ack_whose_send_is_not_folded_still_lets_k4b_run() {
        const W: i64 = 1_794_171_600;
        let ix = folded(&[
            send(0, "quinn", "sara", "m1", W),
            lifecycle(1, "ack", "quinn", "gone", W + 1),
        ]);
        let d = &ix.factory(W + DAY).week.weeks[1].k4b;
        assert_eq!((d.status, d.max_depth), ("RUN", Some(1)));
        let ix = folded(&[send(0, "quinn", "sara", "m1", W)]);
        assert_eq!(ix.factory(W + DAY).week.weeks[1].k4b.reason, Some(crate::week::NO_ACKS));
    }

    #[test]
    fn k4b_finds_a_message_id_sent_to_the_builder_again_after_its_ack_and_across_weeks() {
        const W: i64 = 1_794_171_600;
        let ix = folded(&[
            send(0, "quinn", "sara", "m1", W - DAY),
            lifecycle(1, "ack", "sara", "m1", W - DAY + 1),
            send(2, "quinn", "sara", "m1", W + 3600),
        ]);
        let d = &ix.factory(W + DAY).week.weeks[1].k4b;
        assert_eq!((d.reason, d.count), (Some("several_sends"), 1));
        // A failed first send leaves no record; the first successful one is it.
        let mut failed = send(0, "quinn", "sara", "m1", W);
        failed.outcome = Some("acl_denied".into());
        let once = [failed, send(1, "quinn", "sara", "m1", W + 1)];
        let ix = folded(&once);
        assert_eq!(ix.factory(W + DAY).week.weeks[1].k4b.count, 0);
        let ix = folded(&[once[0].clone(), once[1].clone(), send(2, "quinn", "sara", "m1", W + 2)]);
        assert_eq!(ix.factory(W + DAY).week.weeks[1].k4b.count, 1);
    }

    #[test]
    fn k4b_keeps_a_message_sent_twice_whose_first_end_came_before_its_last_send() {
        const W: i64 = 1_794_171_600;
        // Send, ack, send, all before the start: the second send re-opened it.
        let reopened = [
            send(0, "quinn", "sara", "m1", W - DAY),
            lifecycle(1, "ack", "sara", "m1", W - DAY + 1),
            send(2, "quinn", "sara", "m1", W - DAY + 2),
        ];
        assert_eq!(folded(&reopened).factory(W + DAY).week.weeks[1].k4b.count, 1);
        // A second end after the second send, before the start, does not leave it out: only
        // the first end counts (d3.2 as written). Ack or dead.
        for ev in ["ack", "dead"] {
            let mut entries = reopened.to_vec();
            entries.push(lifecycle(3, ev, "sara", "m1", W - DAY + 3));
            assert_eq!(folded(&entries).factory(W + DAY).week.weeks[1].k4b.count, 1, "{ev}");
        }
        // With no end between the sends, an end after the last one before the start does.
        let once = [
            send(0, "quinn", "sara", "m1", W - DAY),
            send(1, "quinn", "sara", "m1", W - DAY + 2),
            lifecycle(2, "dead", "sara", "m1", W - DAY + 3),
        ];
        assert_eq!(folded(&once).factory(W + DAY).week.weeks[1].k4b.count, 0);
    }

    #[test]
    fn a_send_to_the_builder_with_no_message_id_puts_k4b_not_run() {
        const W: i64 = 1_794_171_600;
        let no_id = |i, to| EntryView {
            msg: None,
            ..send(i, "quinn", to, "", W)
        };
        let base = [
            send(0, "quinn", "sara", "m1", W),
            lifecycle(1, "ack", "sara", "m1", W + 1),
        ];
        let ix = folded(&[base[0].clone(), base[1].clone(), no_id(2, "quinn")]);
        assert_eq!(ix.factory(W + DAY).week.weeks[1].k4b.status, "RUN");
        let ix = folded(&[base[0].clone(), base[1].clone(), no_id(2, "sara")]);
        let d = &ix.factory(W + DAY).week.weeks[1].k4b;
        assert_eq!((d.reason, d.no_id), (Some(crate::week::NO_ID_TO_BUILDER), 1));
    }

    #[test]
    fn a_fold_that_starts_past_the_ledger_start_covers_only_from_its_first_time() {
        const W: i64 = 1_794_171_600;
        let mut ix = Index::default();
        let late = [
            send(40, "quinn", "sara", "m1", W + 1),
            lifecycle(41, "ack", "sara", "m1", W + 2),
        ];
        ix.state.next = 40;
        ix.fold(&late, 42, true);
        let wk = &ix.factory(W + DAY).week.weeks[1];
        assert_eq!(
            (wk.k4a.reason, wk.k4b.reason),
            (Some(crate::week::NOT_COVERED), Some(crate::week::NOT_COVERED))
        );
    }

    #[test]
    fn k8_weekly_counts_every_fault_entry_against_its_recipient_and_every_entry_as_an_agent_day() {
        const W: i64 = 1_794_171_600;
        let call = EntryView {
            ev: Some("call".to_string()),
            msg: None,
            ..send(12, "mallory", "", "", W + 2 * DAY)
        };
        // A fault written by another actor than its recipient: the peer's inbox names it.
        let by_other = EntryView {
            actor: Some("sara".into()),
            ..lifecycle(8, "lease_expired", "quinn", "m1", W + 8)
        };
        // With no inbox peer the actor is the recipient; with neither, only the crew has it.
        let no_peer = EntryView {
            peer: None,
            ..lifecycle(9, "dead", "kyle", "m2", W + 9)
        };
        let nobody = EntryView {
            actor: None,
            peer: None,
            ..lifecycle(10, "dead", "x", "m3", W + 10)
        };
        let stranger = EntryView {
            actor: Some(UNAUTHENTICATED.into()),
            ..send(11, "", "nobody", "m4", W + 11)
        };
        let ix = folded(&[
            send(0, "sara", "quinn", "m1", W + 1),
            lifecycle(1, "lease_expired", "quinn", "m1", W + 2),
            lifecycle(2, "lease_expired", "quinn", "m1", W + 3),
            // Every dead entry counts, a message's second one too, folded send or not.
            lifecycle(3, "dead", "quinn", "m1", W + 4),
            lifecycle(4, "dead", "quinn", "m1", W + 5),
            lifecycle(5, "dead", "quinn", "gone", W + 6),
            lifecycle(6, "dead", "quinn", "gone", W + 7),
            send(7, "smoke-a", "smoke-b", "s1", W + 7),
            by_other,
            no_peer,
            nobody,
            stranger,
            call,
        ]);
        let k8 = &ix.factory(W + 3 * DAY).week.weeks[1].k8;
        let row = |n: &str| k8.agents.iter().find(|f| f.name.as_deref() == Some(n)).expect("row");
        let counts = |n: &str| {
            let r = row(n);
            (r.status, r.agent_days, r.lease_expired, r.dead)
        };
        // A fault entry makes its actor's day an agent-day.
        assert_eq!(counts("quinn"), ("RUN", 1, 3, 4));
        assert_eq!(counts("kyle"), ("RUN", 1, 0, 1));
        assert_eq!(counts("sara"), ("RUN", 1, 0, 0));
        assert_eq!(counts("mallory"), ("RUN", 1, 0, 0));
        // Smoke identities are in the answer like any other; no row for the unauthenticated.
        assert_eq!(counts("smoke-a"), ("RUN", 1, 0, 0));
        assert_eq!(k8.agents.len(), 5);
        assert_eq!((k8.unattributed_lease_expired, k8.unattributed_dead), (0, 1));
        assert_eq!((k8.crew.agent_days, k8.crew.lease_expired, k8.crew.dead), (5, 3, 6));
    }

    #[test]
    fn the_fold_measures_backward_steps_in_entry_times_for_skew() {
        const W: i64 = 1_794_171_600;
        let entries = |back: i64| {
            [
                send(0, "quinn", "sara", "m1", W + 3600),
                lifecycle(1, "deliver", "sara", "m1", W + 3700),
                send(2, "quinn", "sara", "m2", W + 3700 - back),
            ]
        };
        let wk = |back, i: usize| {
            let v = folded(&entries(back)).factory(W + 2 * DAY).week;
            let w = &v.weeks[i];
            (w.crew.k1.reason.clone(), w.k4a.reason, w.backward_step_s)
        };
        assert_eq!(wk(120, 1), (None, None, 120));
        let skew = Some(crate::week::SKEW_EXCEEDED);
        assert_eq!(wk(121, 1), (skew.map(str::to_string), skew, 121));
        // The step is the export's: the week before, with nothing in it, is refused too.
        assert_eq!(wk(121, 0), (skew.map(str::to_string), skew, 121));
    }

    #[test]
    fn a_message_id_sent_twice_puts_the_weekly_row_not_run() {
        const W: i64 = 1_794_171_600;
        let ix = folded(&[
            send(0, "quinn", "sara", "m1", W),
            send(1, "quinn", "sara", "m1", W + 1),
            lifecycle(2, "deliver", "sara", "m1", W + 60),
        ]);
        let k1 = &ix.factory(W + DAY).week.weeks[1].crew.k1;
        assert_eq!(
            (k1.reason.as_deref(), k1.several_sends, k1.messages),
            (Some("2 send(s) share a msg with another send"), 2, 2)
        );
    }

    fn row<'a>(p: &'a Page<AgentRow>, name: &str) -> &'a AgentRow {
        p.rows.iter().find(|r| r.name == name).expect("row present")
    }

    #[test]
    fn a_delivery_is_attributed_to_the_sender_through_the_message_id() {
        // The deliver entry names quinn twice and sara not at all. Without the join on the
        // message id, sara's send would look uncollected forever.
        let ix = folded(&[
            send(0, "sara", "quinn", "m1", 100),
            lifecycle(1, "deliver", "quinn", "m1", 101),
            lifecycle(2, "ack", "quinn", "m1", 102),
        ]);
        let flows = ix.flows("sara", 0, 50, true);
        assert_eq!(flows.total, 1);
        let f = &flows.rows[0];
        assert_eq!((f.from.as_str(), f.to.as_str()), ("sara", "quinn"));
        assert_eq!((f.sent, f.delivered, f.acked, f.waiting, f.unacked), (1, 1, 1, 0, 0));
        assert_eq!(f.last, Some(102), "the pair's last activity is the ack, not the send");

        let roster = ix.roster("", 0, 50, true);
        assert_eq!(roster.total, 2);
        assert_eq!((row(&roster, "sara").sent, row(&roster, "sara").received), (1, 0));
        assert_eq!(
            (row(&roster, "quinn").addressed, row(&roster, "quinn").received),
            (1, 1)
        );
        assert_eq!(ix.state().unattributed, 0);
    }

    #[test]
    fn an_entry_on_the_owner_channel_moves_no_message_of_a_pair() {
        // Typed asks: the request also sits on its asker's hidden owner channel, and the entries
        // written there carry the request's own message id. Joined to the send they would show
        // quinn collecting and acking a message quinn never asked the bus for.
        let on_owner = |index, ev, ts| {
            let mut e = lifecycle(index, ev, "sara", "m1", ts);
            e.peer = Some("owner:sara".into());
            e
        };
        let mut ix = Index::default();
        let entries = [
            send(0, "sara", "quinn", "m1", 100),
            on_owner(1, "deliver", 110),
            on_owner(2, "lease_expired", 120),
            on_owner(3, "nack", 125),
            on_owner(4, "ack", 130),
        ];
        ix.fold(&entries, 5, true);
        let flows = ix.flows("quinn", 0, 50, true);
        let f = &flows.rows[0];
        assert_eq!((f.from.as_str(), f.to.as_str()), ("sara", "quinn"));
        assert_eq!((f.sent, f.delivered, f.acked, f.waiting, f.failed), (1, 0, 0, 1, 0));
        assert_eq!((ix.state().owner_channel, ix.state().unattributed), (4, 0));
        let roster = ix.roster("", 0, 50, true);
        assert_eq!(roster.total, 2, "owner:sara is no identity of its own");
        assert_eq!(row(&roster, "quinn").received, 0);
        assert_eq!(row(&roster, "sara").received, 0, "nor is it mail to the asker");

        // The recipient's own events still move it.
        ix.fold(
            &[
                lifecycle(5, "deliver", "quinn", "m1", 140),
                lifecycle(6, "ack", "quinn", "m1", 150),
            ],
            7,
            true,
        );
        let f = &ix.flows("quinn", 0, 50, true).rows[0];
        assert_eq!((f.delivered, f.acked, f.waiting), (1, 1, 0));
    }

    #[test]
    fn a_delivery_whose_send_is_not_folded_is_reported_not_guessed() {
        // Folding from the middle of a ledger: the deliver's send is behind the window. Putting it
        // in some pair would invent a conversation; dropping it silently would make a backlog
        // vanish. It is counted where the operator can see it.
        let mut ix = Index::default();
        let orphan = lifecycle(0, "deliver", "quinn", "gone", 10);
        ix.fold(&[orphan], 1, true);
        assert_eq!(ix.state().unattributed, 1);
        assert_eq!(ix.state().folded, 1);
        assert_eq!(ix.flows("quinn", 0, 50, true).total, 0);
    }

    #[test]
    fn waiting_is_what_was_sent_and_not_yet_collected() {
        let ix = folded(&[
            send(0, "sara", "quinn", "m1", 100),
            send(1, "sara", "quinn", "m2", 101),
            send(2, "sara", "quinn", "m3", 102),
            lifecycle(3, "deliver", "quinn", "m1", 103),
            lifecycle(4, "nack", "quinn", "m2", 104),
        ]);
        let f = &ix.flows("quinn", 0, 50, true).rows[0];
        // nack is a failure, not a collection: three sent, one delivered, two still waiting.
        assert_eq!((f.sent, f.delivered, f.failed, f.waiting), (3, 1, 1, 2));
        assert_eq!(f.unacked, 1, "delivered but not yet acked");
        assert_eq!(row(&ix.roster("", 0, 50, true), "quinn").waiting, 2);
    }

    #[test]
    fn a_message_that_fails_again_and_again_is_one_failed_message() {
        // m1 is redelivered after two expired leases and then goes dead; m2 is nacked once and
        // later acked; m3 never fails. Counting events would say 5 failed.
        let ix = folded(&[
            send(0, "sara", "quinn", "m1", 100),
            send(1, "sara", "quinn", "m2", 101),
            send(2, "sara", "quinn", "m3", 102),
            lifecycle(3, "deliver", "quinn", "m1", 103),
            lifecycle(4, "lease_expired", "quinn", "m1", 104),
            lifecycle(5, "lease_expired", "quinn", "m1", 105),
            lifecycle(6, "dead", "quinn", "m1", 106),
            lifecycle(7, "nack", "quinn", "m2", 107),
            lifecycle(8, "deliver", "quinn", "m2", 108),
            lifecycle(9, "ack", "quinn", "m2", 109),
            lifecycle(10, "deliver", "quinn", "m3", 110),
        ]);
        let f = &ix.flows("quinn", 0, 50, true).rows[0];
        assert_eq!(
            (f.failed, f.acked, f.unacked),
            (2, 1, 1),
            "two messages failed, not five events"
        );
        assert_eq!(row(&ix.roster("", 0, 50, true), "quinn").dead, 1);
        assert_eq!(row(&ix.roster("", 0, 50, true), "quinn").failed, 2, "the roster agrees");
    }

    #[test]
    fn an_unbuildable_delivery_is_a_failure_never_a_collection() {
        // The bus writes `deliver` with outcome `unbuildable` for a damaged entry it counted and
        // leased but never put in the reply. Read as a collection, a message nobody received
        // would show as delivered and leave `waiting`.
        let mut unbuildable = lifecycle(1, "deliver", "quinn", "m1", 101);
        unbuildable.outcome = Some("unbuildable".into());
        let mut ok = lifecycle(3, "deliver", "quinn", "m2", 103);
        ok.outcome = Some("ok".into());
        let ix = folded(&[
            send(0, "sara", "quinn", "m1", 100),
            unbuildable,
            send(2, "sara", "quinn", "m2", 102),
            ok,
        ]);
        let f = &ix.flows("quinn", 0, 50, true).rows[0];
        assert_eq!((f.sent, f.delivered, f.failed, f.waiting), (2, 1, 1, 1));
        assert_eq!(life_event("deliver", Some("store_unavailable")), DELIVERY_FAILED);
        assert_eq!(life_event("deliver", None), "deliver");
        assert_eq!(life_event("nack", Some("whatever")), "nack");
    }

    #[test]
    fn a_redelivered_message_is_collected_once_and_never_hides_a_waiting_one() {
        // Five messages to quinn, and five `deliver` events. Counting events, the old way, read
        // that as "nothing waiting" -- yet m3 was never collected. Counting per message id, each
        // message is in exactly one state.
        let ix = folded(&[
            send(0, "sara", "quinn", "m1", 100),
            send(1, "sara", "quinn", "m2", 101),
            send(2, "sara", "quinn", "m3", 102),
            send(3, "sara", "quinn", "m4", 103),
            send(4, "sara", "quinn", "m5", 104),
            // m1: collected, its lease expired, delivered twice more, never acked.
            lifecycle(5, "deliver", "quinn", "m1", 110),
            lifecycle(6, "lease_expired", "quinn", "m1", 140),
            lifecycle(7, "deliver", "quinn", "m1", 141),
            lifecycle(8, "deliver", "quinn", "m1", 170),
            // m2: collected and acked. m3: nothing at all.
            lifecycle(9, "deliver", "quinn", "m2", 111),
            lifecycle(10, "ack", "quinn", "m2", 112),
            // m4 dies after being collected; m5 dies without ever being collected.
            lifecycle(11, "deliver", "quinn", "m4", 113),
            lifecycle(12, "dead", "quinn", "m4", 200),
            lifecycle(13, "dead", "quinn", "m5", 201),
        ]);

        let flows = ix.flows("quinn", 0, 50, true);
        let f = &flows.rows[0];
        assert_eq!(
            (f.sent, f.delivered, f.acked),
            (5, 3, 1),
            "m1's redeliveries count once"
        );
        assert_eq!((f.waiting, f.unacked), (1, 1), "m3 waits; m1 is collected, not acked");

        let roster = ix.roster("", 0, 50, true);
        let r = row(&roster, "quinn");
        assert_eq!((r.waiting, r.unacked, r.dead), (1, 1, 2));

        let o = ix.overview(300, None, true);
        assert_eq!(o.waiting.total, 1);
        let w = &o.waiting.rows[0];
        assert_eq!(w.name, "quinn");
        assert_eq!((w.waiting, w.unacked, w.dead), (1, 1, 2));
        assert_eq!(w.oldest_waiting, Some(102), "the send time of m3");
        assert_eq!(
            w.oldest_unacked,
            Some(100),
            "the send time of m1, not its last redelivery"
        );
        assert_eq!(w.oldest_dead, Some(103), "the send time of m4");
    }

    #[test]
    fn a_recipient_that_sends_but_never_collects_shows_no_pickup() {
        // quinn keeps sending, so its last activity is recent, but its own mail is never
        // collected. sara's last pickup is its redelivery of m1, not the first delivery.
        let ix = folded(&[
            send(0, "sara", "quinn", "m1", 100),
            send(1, "quinn", "sara", "m2", 101),
            lifecycle(2, "deliver", "sara", "m2", 102),
            lifecycle(3, "lease_expired", "sara", "m2", 103),
            lifecycle(4, "deliver", "sara", "m2", 104),
            send(5, "quinn", "sara", "m3", 150),
        ]);
        let o = ix.overview(300, None, true);
        let w = |name: &str| o.waiting.rows.iter().find(|w| w.name == name).unwrap();
        assert_eq!(
            (w("quinn").waiting, w("quinn").last, w("quinn").last_pickup),
            (1, Some(150), None)
        );
        assert_eq!(w("sara").last_pickup, Some(104), "a redelivery is a pickup");
    }

    #[test]
    fn a_pickup_of_mail_sent_before_the_window_still_counts() {
        // sara is catching up on m0, whose send is not in the folded range. It is unattributed
        // to any pair, yet sara did collect it, so its row must not say "never".
        let ix = folded(&[
            send(0, "quinn", "sara", "m1", 100),
            lifecycle(1, "deliver", "sara", "m0", 120),
        ]);
        assert_eq!(ix.state().unattributed, 1, "it is still counted as unattributed");
        let o = ix.overview(300, None, true);
        let sara = o.waiting.rows.iter().find(|w| w.name == "sara").unwrap();
        assert_eq!((sara.waiting, sara.last_pickup), (1, Some(120)));
    }

    fn stuck_of(o: &Overview) -> Vec<(String, StuckReason, u64, Option<i64>)> {
        o.stuck
            .rows
            .iter()
            .map(|s| (s.name.clone(), s.reason, s.count, s.oldest))
            .collect()
    }

    #[test]
    fn mail_is_stuck_once_it_is_not_collected_for_the_threshold() {
        let ix = folded(&[send(0, "sara", "quinn", "m1", 1_000)]);
        let at = |now: i64| stuck_of(&ix.overview(now, None, true));
        assert_eq!(
            at(1_000 + STUCK_NOT_COLLECTED - 1),
            vec![],
            "a minute short is not stuck"
        );
        assert_eq!(
            at(1_000 + STUCK_NOT_COLLECTED),
            vec![("quinn".to_string(), StuckReason::NotCollected, 1, Some(1_000))],
            "the threshold itself is stuck"
        );
    }

    #[test]
    fn a_pickup_that_skipped_the_mail_does_not_clear_it() {
        // quinn collected m2, sent after m1, so pickup skipped m1: m1 is stuck all the same.
        let ix = folded(&[
            send(0, "sara", "quinn", "m1", 1_000),
            send(1, "sara", "quinn", "m2", 1_001),
            lifecycle(2, "deliver", "quinn", "m2", 1_000 + STUCK_NOT_COLLECTED),
            lifecycle(3, "ack", "quinn", "m2", 1_001 + STUCK_NOT_COLLECTED),
        ]);
        assert_eq!(
            stuck_of(&ix.overview(1_000 + STUCK_NOT_COLLECTED, None, true)),
            vec![("quinn".to_string(), StuckReason::NotCollected, 1, Some(1_000))]
        );
    }

    #[test]
    fn undated_waiting_mail_is_stuck_by_the_last_pickup_with_no_age() {
        let mut m1 = send(0, "sara", "quinn", "m1", 0);
        m1.ts = None;
        let ix = folded(&[
            m1,
            send(1, "sara", "quinn", "m2", 1_000),
            lifecycle(2, "deliver", "quinn", "m2", 2_000),
            lifecycle(3, "ack", "quinn", "m2", 2_001),
        ]);
        let at = |now: i64| stuck_of(&ix.overview(now, None, true));
        assert_eq!(
            at(2_000 + STUCK_NOT_COLLECTED - 1),
            vec![],
            "it collected mail recently"
        );
        assert_eq!(
            at(2_000 + STUCK_NOT_COLLECTED),
            vec![("quinn".to_string(), StuckReason::NotCollected, 1, None)],
            "the age is not known, and is shown as not known"
        );
    }

    #[test]
    fn collected_and_not_acked_is_stuck_after_two_days_and_dead_at_once() {
        let ix = folded(&[
            send(0, "sara", "quinn", "m1", 1_000),
            lifecycle(1, "deliver", "quinn", "m1", 1_010),
            send(2, "sara", "quinn", "m2", 1_020),
            lifecycle(3, "deliver", "quinn", "m2", 1_030),
            lifecycle(4, "dead", "quinn", "m2", 1_040),
        ]);
        assert_eq!(
            stuck_of(&ix.overview(1_000 + STUCK_NOT_ACKED - 1, None, true)),
            vec![("quinn".to_string(), StuckReason::Dead, 1, Some(1_020))],
            "a dead letter is stuck from the start; unacked is not yet"
        );
        assert_eq!(
            stuck_of(&ix.overview(1_000 + STUCK_NOT_ACKED, None, true)),
            vec![
                ("quinn".to_string(), StuckReason::NotAcked, 1, Some(1_000)),
                ("quinn".to_string(), StuckReason::Dead, 1, Some(1_020)),
            ],
            "longest stuck first"
        );
    }

    /// Ten older recipients fill the rows sent; the dead letter below them is counted.
    #[test]
    fn a_dead_letter_below_the_rows_sent_is_still_counted() {
        let mut entries: Vec<EntryView> = (0..OVERVIEW_TOP)
            .map(|i| send(i as u64, "sara", &format!("agent-{i:02}"), &format!("m{i}"), 1_000))
            .collect();
        let n = OVERVIEW_TOP as u64;
        entries.push(send(n, "sara", "zed", "late", 5_000));
        entries.push(lifecycle(n + 1, "deliver", "zed", "late", 5_010));
        entries.push(lifecycle(n + 2, "dead", "zed", "late", 5_020));
        let o = folded(&entries).overview(1_000 + STUCK_NOT_COLLECTED * 4, None, true);
        assert!(o.stuck.rows.iter().all(|s| s.reason != StuckReason::Dead));
        assert_eq!(o.stuck_dead, 1);
    }

    #[test]
    fn stuck_covers_every_recipient_not_only_the_listed_ones() {
        let n = OVERVIEW_TOP + 2;
        let entries: Vec<EntryView> = (0..n)
            .map(|i| {
                send(
                    i as u64,
                    "sara",
                    &format!("agent-{i:02}"),
                    &format!("m{i}"),
                    1_000 + i as i64,
                )
            })
            .collect();
        let o = folded(&entries).overview(1_000 + DAY, None, true);
        assert_eq!(
            o.stuck_after,
            StuckAfter {
                not_collected: STUCK_NOT_COLLECTED,
                not_acked: STUCK_NOT_ACKED
            },
            "the page is sent the thresholds"
        );
        assert_eq!(o.waiting.rows.len(), OVERVIEW_TOP, "the waiting list is cut");
        assert_eq!(o.stuck.total, n as u64, "stuck counts all of them");
        assert_eq!(o.stuck.rows[0].name, "agent-00", "the longest stuck is listed first");
    }

    #[test]
    fn an_entry_that_did_not_verify_is_refused_and_counted() {
        // The whole reason this index is allowed to exist. A row must never be derived from bytes
        // whose signature failed, and the caller must be told it happened.
        let mut bad = send(1, "impostor", "quinn", "m2", 200);
        bad.verified = false;
        bad.error = Some("signature".into());
        let mut ix = Index::default();
        ix.fold(&[send(0, "sara", "quinn", "m1", 100), bad], 2, false);
        assert_eq!(ix.state().refused, 1);
        assert_eq!(ix.state().folded, 1, "only the verified entry was folded");
        assert!(!ix.state().chain_ok, "and the page's verdict is carried, not dropped");
        assert_eq!(ix.roster("impostor", 0, 50, true).total, 0);
    }

    #[test]
    fn folding_the_same_page_twice_does_not_double_count() {
        // The tail refetches on reconnect. An index that counted a replayed page would report
        // traffic that never happened.
        let page = [
            send(0, "sara", "quinn", "m1", 100),
            lifecycle(1, "deliver", "quinn", "m1", 101),
        ];
        let mut ix = folded(&page);
        ix.fold(&page, 2, true);
        assert_eq!(ix.state().folded, 2);
        assert_eq!(ix.state().next, 2);
        let f = &ix.flows("sara", 0, 50, true).rows[0];
        assert_eq!((f.sent, f.delivered), (1, 1));
    }

    #[test]
    fn an_entry_of_an_unknown_kind_is_counted_and_makes_no_row() {
        let unknown = EntryView {
            index: 1,
            verified: true,
            ev: Some(UNKNOWN_KIND.into()),
            ts: Some(200),
            ..EntryView::default()
        };
        let mut ix = Index::default();
        ix.fold(
            &[
                send(0, "sara", "quinn", "m1", 100),
                unknown,
                send(2, "quinn", "sara", "m2", 300),
            ],
            3,
            true,
        );
        let s = ix.state();
        assert_eq!((s.folded, s.unknown, s.refused, s.next), (3, 1, 0, 3));
        assert!(s.chain_ok, "an unknown kind does not break the chain");
        assert_eq!(ix.roster("", 0, 50, true).total, 2, "and it names no agent");
    }

    #[test]
    fn a_gap_in_the_ledger_is_refused_rather_than_folded_over() {
        // Entry 1 never arrived. Folding entry 2 anyway would leave `next` lying about what the
        // counts cover, and the missing send would silently become an unattributed delivery.
        let mut ix = Index::default();
        ix.fold(&[send(0, "sara", "quinn", "m1", 100)], 3, true);
        ix.fold(&[send(2, "sara", "sofia", "m3", 102)], 3, true);
        assert_eq!(ix.state().next, 1, "still waiting for entry 1");
        assert_eq!(ix.state().folded, 1);
        assert_eq!(ix.state().behind, 2);
        assert_eq!(ix.roster("sofia", 0, 50, true).total, 0);
    }

    #[test]
    fn an_entry_is_smoke_only_when_every_identity_it_names_is_smoke() {
        // smoke-sender enrolled every real agent on this bus. A per-identity filter would erase
        // eight real enrolments, so the pair is what carries the flag.
        let ix = folded(&[
            send(0, "smoke-sender", "smoke-receiver", "s1", 10),
            send(1, "smoke-sender", "quinn", "s2", 11),
        ]);
        let all = ix.flows("smoke-sender", 0, 50, true);
        assert_eq!(all.total, 2);
        let real = ix.flows("smoke-sender", 0, 50, false);
        assert_eq!(real.total, 1, "only the smoke-to-smoke pair is hidden");
        assert_eq!(real.rows[0].to, "quinn");
        assert!(ix.roster("", 0, 50, false).rows.iter().any(|r| r.name == "quinn"));
        assert!(
            !ix.roster("", 0, 50, false)
                .rows
                .iter()
                .any(|r| r.name.starts_with("smoke-"))
        );
    }

    #[test]
    fn the_roster_is_searchable_and_paged_with_the_total_before_paging() {
        // The point of aggregating here: the browser asks for twelve rows out of however many
        // there are, and still gets told how many there are.
        let mut entries = Vec::new();
        for i in 0..30u64 {
            entries.push(send(
                i,
                &format!("agent-{i:02}"),
                "hub",
                &format!("m{i}"),
                100 + i as i64,
            ));
        }
        let ix = folded(&entries);
        let page = ix.roster("", 0, 5, true);
        assert_eq!((page.total, page.rows.len(), page.offset), (31, 5, 0));
        let second = ix.roster("", 5, 5, true);
        assert_eq!(second.offset, 5);
        assert_ne!(second.rows[0].name, page.rows[0].name);

        let hit = ix.roster("AGENT-07", 0, 50, true);
        assert_eq!(hit.total, 1, "search is a case-insensitive substring of the name");
        assert_eq!(hit.rows[0].name, "agent-07");
        // The hub received all thirty, so it sorts ahead of every sender of one.
        assert_eq!(ix.roster("", 0, 1, true).rows[0].name, "hub");
    }

    #[test]
    fn a_row_counts_distinct_transactions_and_distinct_peers() {
        let mut e = vec![
            send(0, "sara", "quinn", "m1", 100),
            send(1, "sara", "quinn", "m2", 101),
            send(2, "sara", "sofia", "m3", 102),
        ];
        e[0].txn = Some("t1".into());
        e[1].txn = Some("t1".into()); // same transaction, two messages
        e[2].txn = Some("t2".into());
        let ix = folded(&e);
        let roster = ix.roster("", 0, 50, true);
        assert_eq!(row(&roster, "sara").txns, 2);
        assert_eq!(row(&roster, "sara").peers, 2);
        assert_eq!(row(&roster, "quinn").peers, 1);
        assert_eq!(
            row(&roster, "quinn").txns,
            0,
            "a recipient's txn is on the sender's entry"
        );
    }

    #[test]
    fn flows_shows_both_directions_and_an_unknown_agent_is_empty_not_absent() {
        let ix = folded(&[send(0, "sara", "quinn", "m1", 100), send(1, "quinn", "sara", "m2", 101)]);
        let f = ix.flows("quinn", 0, 50, true);
        assert_eq!(
            f.total, 2,
            "a conversation has two directions and they are separate rows"
        );
        assert!(f.rows.iter().any(|r| r.from == "sara" && r.to == "quinn"));
        assert!(f.rows.iter().any(|r| r.from == "quinn" && r.to == "sara"));

        let none = ix.flows("trent", 0, 50, true);
        assert_eq!((none.total, none.rows.len()), (0, 0));
        assert_eq!(none.index.folded, 2, "an empty answer still says how it was built");
    }

    #[test]
    fn a_registry_entry_marks_the_identity_active_without_inventing_traffic() {
        let ix = folded(&[EntryView {
            index: 0,
            verified: true,
            ev: Some("registry".into()),
            ts: Some(50),
            actor: Some("smoke-sender".into()),
            peer: Some("quinn".into()),
            ..EntryView::default()
        }]);
        let roster = ix.roster("", 0, 50, true);
        let r = row(&roster, "smoke-sender");
        assert_eq!((r.sent, r.addressed, r.received), (0, 0, 0));
        assert_eq!((r.first, r.last), (Some(50), Some(50)));
    }

    #[test]
    fn a_send_with_no_destination_is_named_rather_than_dropped() {
        let mut e = send(0, "sara", "quinn", "m1", 100);
        e.peer = None;
        let ix = folded(&[e]);
        let f = ix.flows("sara", 0, 50, true);
        assert_eq!(f.rows[0].to, "(no destination)");
    }

    #[test]
    fn the_state_block_says_when_the_view_is_behind_the_head() {
        let mut ix = Index::default();
        ix.fold(&[send(0, "sara", "quinn", "m1", 100)], 117, true);
        let s = ix.state();
        assert_eq!((s.next, s.size, s.behind), (1, 117, 116));
        assert!(s.chain_ok);
    }

    // ---- Overview ----

    fn registry(index: u64, admin: &str, op: &str, subject: &str, ts: i64) -> EntryView {
        EntryView {
            index,
            verified: true,
            ev: Some("registry".into()),
            ts: Some(ts),
            actor: Some(admin.into()),
            labels: vec![format!("op-{op}"), format!("subject-{subject}")],
            ..EntryView::default()
        }
    }

    fn denial(index: u64, ev: &str, actor: &str, count: Option<u64>, ts: i64) -> EntryView {
        EntryView {
            index,
            verified: true,
            ev: Some(ev.into()),
            ts: Some(ts),
            actor: Some(actor.into()),
            count,
            ..EntryView::default()
        }
    }

    fn names(r: &Ranked<String>) -> Vec<&str> {
        r.rows.iter().map(String::as_str).collect()
    }

    const T0: i64 = 1_794_000_000;

    #[test]
    fn a_silent_bus_reads_zero_because_the_window_is_anchored_to_now() {
        let ix = folded(&[send(0, "a", "b", "m1", T0), send(1, "a", "b", "m2", T0 + 30)]);
        let busy = ix.overview(T0 + 60, None, false);
        assert_eq!((busy.volume.last_hour.count, busy.volume.last_day.count), (2, 2));
        // Three days later nothing new has happened: the hour and the day are empty, the total
        // is not, and the newest entry's time is there to explain the zero.
        let later = ix.overview(T0 + 3 * DAY, None, false);
        assert_eq!((later.volume.last_hour.count, later.volume.last_day.count), (0, 0));
        assert_eq!(later.volume.total, 2);
        assert_eq!(later.newest, Some(T0 + 30));
        assert_eq!(later.volume.last_hour.to, T0 + 3 * DAY);
        assert!(later.volume.hourly.iter().all(|b| b.sent == 0));
    }

    #[test]
    fn the_windows_are_trailing_and_report_the_edge_they_actually_summed() {
        let now = T0 + 10 * HOUR;
        let ix = folded(&[
            send(0, "a", "b", "old", now - 2 * DAY),
            send(1, "a", "b", "day", now - 5 * HOUR),
            send(2, "a", "b", "hour", now - 10 * MINUTE),
        ]);
        let o = ix.overview(now, None, false);
        assert_eq!(o.volume.last_hour.count, 1);
        assert_eq!(o.volume.last_day.count, 2);
        assert_eq!(o.volume.total, 3);
        // The edge is rounded down to its minute, and says so.
        assert_eq!(o.volume.last_hour.from, (now - HOUR).div_euclid(MINUTE) * MINUTE);
        assert_eq!(o.volume.hourly.len(), 24);
        assert_eq!(o.volume.hourly.iter().map(|b| b.sent).sum::<u64>(), 2);
        assert_eq!(o.volume.hourly.last().unwrap().start, now.div_euclid(HOUR) * HOUR);
    }

    #[test]
    fn a_ring_is_bounded_by_time_not_by_traffic() {
        let mut r = Ring::new(MINUTE, 10);
        for m in 0..1_000 {
            r.add(T0 + m * MINUTE, 3);
        }
        assert_eq!(r.buckets.len(), 10);
        assert_eq!(r.since(T0).1, 30, "only the last ten minutes survive");
    }

    #[test]
    fn enrolment_is_reported_in_both_directions() {
        let ix = folded(&[
            registry(0, "smoke-sender", "enrol", "sara", T0),
            registry(1, "smoke-sender", "enrol", "intruder", T0),
            registry(2, "smoke-sender", "enrol", "sofia", T0),
            registry(3, "smoke-sender", "revoke", "sofia", T0 + 1),
            registry(4, "smoke-sender", "enrol", "sam", T0),
            registry(5, "smoke-sender", "suspend", "sam", T0 + 1),
            // Not a membership op: sara stays enrolled.
            registry(6, "smoke-sender", "rotate_sig", "sara", T0 + 2),
        ]);
        let expected: Vec<String> = ["sara", "sofia", "sam", "rick"].map(String::from).to_vec();
        let e = ix.overview(T0, Some(&expected), false).enrolment;
        assert_eq!(e.enrolled, 3, "sara, intruder, sam (suspended is still enrolled)");
        assert_eq!(e.suspended, vec!["sam".to_string()]);
        assert_eq!(e.expected, 4);
        assert_eq!(names(&e.missing), ["rick", "sofia"], "never enrolled, and revoked");
        assert_eq!(names(&e.unexpected), ["intruder"]);
    }

    #[test]
    fn the_workload_is_not_expected_but_is_never_hidden_if_it_enrols() {
        let ix = folded(&[registry(0, "admin", "enrol", "worker-1", T0)]);
        let expected: Vec<String> = ["sara", "worker-1"].map(String::from).to_vec();
        let e = ix.overview(T0, Some(&expected), false).enrolment;
        assert_eq!(e.expected, 1);
        assert_eq!(e.not_expected_by_rule, vec!["worker-1".to_string()]);
        assert_eq!(names(&e.missing), ["sara"]);
        assert_eq!(names(&e.unexpected), ["worker-1"], "the ledger wins over the rule");
    }

    #[test]
    fn with_no_roster_nothing_is_called_missing_or_unexpected() {
        let ix = folded(&[registry(0, "admin", "enrol", "sara", T0)]);
        let e = ix.overview(T0, None, false).enrolment;
        assert!(!e.expected_configured);
        assert_eq!((e.enrolled, e.missing.total, e.unexpected.total), (1, 0, 0));
    }

    #[test]
    fn denials_sum_the_summary_count_and_never_look_like_activity() {
        let ix = folded(&[
            send(0, "a", "b", "m1", T0),
            denial(1, "deny", "a", None, T0 + 1),
            denial(2, "deny_summary", "unauthenticated", Some(40), T0 + 59),
            denial(3, "security", "unauthenticated", None, T0 + 60),
        ]);
        let o = ix.overview(T0 + 120, None, false);
        assert_eq!(o.denials.total, 41, "1 deny + a summary standing for 40, not 2 rows");
        assert_eq!(o.denials.last_day.count, 41);
        assert_eq!(o.denials.security_events, 1);
        // The failing sidecar does not appear as the most recently active identity, and `a`'s
        // last activity is its send, not its later denial.
        let seen: Vec<(&str, i64)> = o.last_activity.rows.iter().map(|s| (s.name.as_str(), s.last)).collect();
        assert_eq!(seen, [("a", T0), ("b", T0)]);
    }

    #[test]
    fn a_warn_mode_summary_is_delivered_mail_and_never_a_denial_on_either_screen() {
        let warn = |i: u64, outcome: &str, n: u64, ts: i64| EntryView {
            outcome: Some(outcome.into()),
            ..denial(i, "deny_summary", "unauthenticated", Some(n), ts)
        };
        let ix = folded(&[
            send(0, "a", "b", "m1", T0),
            denial(1, "deny", "a", None, T0 + 1),
            warn(2, "would_deny", 4, T0 + 59),
            warn(3, "would_hold", 2, T0 + 119),
            // A plain deny with a warn word is still a denial: fail closed.
            EntryView {
                outcome: Some("would_deny".into()),
                ..denial(4, "deny", "a", None, T0 + 120)
            },
        ]);
        let o = ix.overview(T0 + 180, None, false);
        assert_eq!((o.denials.total, o.denials.last_day.count), (2, 2));
        assert_eq!(
            (o.denials.would_refuse.total, o.denials.would_refuse.last_day.count),
            (6, 6)
        );
        let s = ix.security(T0 + 180);
        assert_eq!((s.denials.total, s.denials.coalesced, s.denials.single), (2, 0, 2));
        assert_eq!(s.denials.last_day.count, 2);
        assert_eq!(
            (s.denials.would_refuse.total, s.denials.would_refuse.last_day.count),
            (6, 6)
        );
        assert_eq!(s.hourly.iter().map(|b| b.count).sum::<u64>(), 2, "not in the trend");
        assert!(
            s.groups
                .rows
                .iter()
                .all(|g| !g.reason.starts_with("would_") || g.single == 1 && g.coalesced == 0),
            "no refusal group for delivered mail; only the plain deny is grouped"
        );
    }

    fn claim(index: u64, claimed: &str, reason: &str, count: u64, ts: i64) -> EntryView {
        EntryView {
            claimed: Some(claimed.into()),
            outcome: Some(reason.into()),
            ..denial(index, "deny_summary", "unauthenticated", Some(count), ts)
        }
    }

    /// A summary the bus marked has no name because the bus dropped it. It must not fold into
    /// the group of callers who named nobody, and the two marks must stay apart.
    #[test]
    fn refusals_whose_names_the_bus_dropped_are_a_group_of_their_own() {
        let summary = |index, labels: &[&str], count| EntryView {
            outcome: Some("bad_signature".into()),
            labels: labels.iter().map(|l| l.to_string()).collect(),
            ..denial(index, "deny_summary", "unauthenticated", Some(count), T0 + index as i64)
        };
        let ix = folded(&[
            summary(0, &[], 3),
            summary(1, &["capped"], 40),
            summary(2, &["uncounted"], 6),
            summary(3, &["capped"], 2),
            summary(4, &["uncounted", "capped"], 1),
            // Not a summary: the mark is not the bus's word here, so it is not read.
            EntryView {
                outcome: Some("acl_denied".into()),
                labels: vec!["capped".into()],
                ..denial(5, "deny", "sara", None, T0 + 5)
            },
        ]);
        let s = ix.security(T0 + 60);
        let mut groups: Vec<_> = s
            .groups
            .rows
            .iter()
            .map(|g| (g.actor.as_str(), g.dropped, g.total))
            .collect();
        groups.sort();
        assert_eq!(
            groups,
            [
                ("sara", None, 1),
                ("unauthenticated", None, 3),
                ("unauthenticated", Some(Dropped::Full), 42),
                ("unauthenticated", Some(Dropped::Uncounted), 7),
            ]
        );
        assert_eq!(s.denials.total, 53);
        let json = serde_json::to_value(&s).unwrap();
        let marks: BTreeSet<String> = json["groups"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["dropped"].to_string())
            .collect();
        assert_eq!(
            marks,
            BTreeSet::from(["null".to_string(), "\"full\"".to_string(), "\"uncounted\"".to_string()])
        );
    }

    /// The key id label is the bus's own word in exactly two places. Anywhere else it is not read,
    /// so a label on some other entry can never dress a group up with a key.
    #[test]
    fn a_key_id_is_read_only_where_the_bus_records_one() {
        let labelled = |index, ev: &str, actor: &str, reason: &str| EntryView {
            outcome: Some(reason.into()),
            labels: vec!["kid-abab".into()],
            ..denial(index, ev, actor, Some(1), T0 + index as i64)
        };
        let ix = folded(&[
            labelled(0, "deny_summary", "unauthenticated", "bad_signature"),
            labelled(1, "security", "sara", "forged_sender"),
            labelled(2, "deny", "sara", "acl_denied"),
            labelled(3, "security", "sara", "replay"),
            EntryView {
                outcome: Some("bad_signature".into()),
                ..denial(4, "deny_summary", "unauthenticated", Some(5), T0 + 4)
            },
        ]);
        let s = ix.security(T0 + 60);
        let mut kids: Vec<_> = s
            .groups
            .rows
            .iter()
            .map(|g| (g.actor.as_str(), g.reason.as_str(), g.kid.as_deref(), g.total))
            .collect();
        kids.sort();
        assert_eq!(
            kids,
            [
                ("sara", "acl_denied", None, 1),
                ("sara", "forged_sender", Some("abab"), 1),
                ("sara", "replay", None, 1),
                // The same refusal with and without a recorded key id are two groups: the bus
                // records only the most frequent, so the unlabelled one is "the rest".
                ("unauthenticated", "bad_signature", None, 5),
                ("unauthenticated", "bad_signature", Some("abab"), 1),
            ]
        );
    }

    #[test]
    fn security_groups_sum_counts_and_keep_a_claim_apart_from_the_identity() {
        let ix = folded(&[
            send(0, "sara", "b", "m1", T0),
            claim(1, "sara", "bad_signature", 40, T0 + 1),
            claim(2, "sara", "bad_signature", 2, T0 + 2),
            EntryView {
                outcome: Some("acl_denied".into()),
                ..denial(3, "deny", "sara", None, T0 + 3)
            },
            EntryView {
                outcome: Some("replay".into()),
                ..denial(4, "security", "unauthenticated", None, T0 + 4)
            },
        ]);
        let s = ix.security(T0 + 60);
        assert_eq!((s.denials.total, s.denials.coalesced, s.denials.single), (43, 42, 1));
        assert_eq!(s.denials.last_day.count, 43);
        assert_eq!(s.security_events, 1);
        assert_eq!(
            s.hourly.iter().map(|t| t.count).sum::<u64>(),
            43,
            "security events are not denials"
        );

        let rows: Vec<_> = s
            .groups
            .rows
            .iter()
            .map(|g| {
                (
                    g.kind,
                    g.actor.as_str(),
                    g.claimed.as_deref(),
                    g.reason.as_str(),
                    g.total,
                )
            })
            .collect();
        // Two summaries claiming `sara` are ONE group of 42, and never sara's: sara's own
        // refusal is its own group, under its authenticated name.
        assert_eq!(
            rows,
            [
                ("denial", "unauthenticated", Some("sara"), "bad_signature", 42),
                // A tie on the total goes to the group seen most recently.
                ("security", "unauthenticated", None, "replay", 1),
                ("denial", "sara", None, "acl_denied", 1),
            ]
        );
        assert_eq!(
            (s.groups.rows[0].first, s.groups.rows[0].last),
            (Some(T0 + 1), Some(T0 + 2))
        );
    }

    #[test]
    fn invented_claims_cannot_grow_the_groups_past_the_cap() {
        let n = MAX_DENY_GROUPS as u64 + 50;
        let entries: Vec<EntryView> = (0..n)
            .map(|i| claim(i, &format!("fake-{i}"), "bad_signature", 2, T0))
            .collect();
        let s = folded(&entries).security(T0 + 60);
        assert_eq!(
            s.groups.total,
            MAX_DENY_GROUPS as u64 + 1,
            "the cap plus one overflow group"
        );
        assert_eq!(s.groups.rows.len(), SECURITY_TOP);
        assert!(s.groups_capped);
        // Nothing is lost: the overflow group holds the 50 that did not fit, and the totals hold all.
        assert_eq!(s.denials.total, 2 * n);
        assert_eq!(s.denials.coalesced, 2 * n);
        let overflow = s
            .groups
            .rows
            .iter()
            .find(|g| g.actor == OVERFLOW_ACTOR)
            .expect("the overflow group ranks first");
        assert_eq!((overflow.total, overflow.claimed.as_deref()), (100, None));
    }

    #[test]
    fn a_flood_of_claims_cannot_hide_an_authenticated_actor_in_the_overflow() {
        let mut entries: Vec<EntryView> = (0..MAX_DENY_GROUPS as u64 + 5)
            .map(|i| claim(i, &format!("fake-{i}"), "bad_signature", 1, T0))
            .collect();
        let after = entries.len() as u64;
        entries.push(EntryView {
            outcome: Some("acl".into()),
            ..denial(after, "deny", "sara", None, T0 + 1)
        });
        let s = folded(&entries).security(T0 + 60);
        assert_eq!(
            s.groups.total,
            MAX_DENY_GROUPS as u64 + 2,
            "the cap, sara, one overflow"
        );
        let sara = s
            .groups
            .rows
            .iter()
            .find(|g| g.actor == "sara")
            .expect("sara keeps its own group");
        assert_eq!((sara.total, sara.reason.as_str()), (1, "acl"));
        assert!(s.groups_capped);
    }

    #[test]
    fn top_talkers_are_a_total_order_with_their_counts() {
        let ix = folded(&[
            send(0, "b", "x", "m1", T0),
            send(1, "a", "x", "m2", T0),
            send(2, "c", "x", "m3", T0),
            lifecycle(3, "deliver", "x", "m3", T0 + 1),
            send(4, "d", "x", "m4", T0),
            send(5, "d", "y", "m5", T0),
        ]);
        let o = ix.overview(T0 + 10, None, false);
        let s: Vec<(&str, u64, u64)> = o
            .top_senders
            .rows
            .iter()
            .map(|t| (t.name.as_str(), t.sent, t.waiting))
            .collect();
        // d sent most; a, b and c tie on one each, and a and b (still waiting) sort above c
        // (collected), then by name.
        assert_eq!(s, [("d", 2, 2), ("a", 1, 1), ("b", 1, 1), ("c", 1, 0)]);
        assert_eq!(o.top_pairs.total, 5);
        assert_eq!(
            (o.top_pairs.rows[0].from.as_str(), o.top_pairs.rows[0].to.as_str()),
            ("a", "x")
        );
        let w: Vec<(&str, u64)> = o.waiting.rows.iter().map(|r| (r.name.as_str(), r.waiting)).collect();
        assert_eq!(w, [("x", 3), ("y", 1)]);
    }

    #[test]
    fn a_ranked_list_says_how_many_there_are_beyond_the_rows_it_carries() {
        let entries: Vec<EntryView> = (0..25)
            .map(|i| send(i, &format!("s{i:02}"), "x", &format!("m{i}"), T0))
            .collect();
        let o = folded(&entries).overview(T0, None, false);
        assert_eq!(o.top_senders.rows.len(), OVERVIEW_TOP);
        assert_eq!(o.top_senders.total, 25);
    }

    #[test]
    fn smoke_traffic_is_hidden_from_the_rankings_but_its_enrolments_are_not() {
        let ix = folded(&[
            send(0, "smoke-sender", "smoke-receiver", "m1", T0),
            registry(1, "smoke-sender", "enrol", "sara", T0),
        ]);
        let expected = vec!["sara".to_string()];
        let o = ix.overview(T0, Some(&expected), false);
        assert_eq!(o.top_senders.total, 0);
        assert_eq!(o.volume.total, 0, "the volume follows the same switch as the rankings");
        assert_eq!(o.volume.last_hour.count, 0);
        assert_eq!(o.volume.smoke_left_out, 1, "and says what it left out");
        assert_eq!(o.enrolment.enrolled, 1);
        assert_eq!(o.enrolment.missing.total, 0);
        let all = ix.overview(T0, Some(&expected), true);
        assert_eq!(all.top_senders.total, 1);
        assert_eq!((all.volume.total, all.volume.smoke_left_out), (1, 0));
    }

    // ---- Live ----

    /// A fake bus: a ledger of `entries`, served in protocol pages, counting every call.
    struct FakeBus {
        entries: Vec<EntryView>,
        calls: std::cell::Cell<u32>,
        asked: std::cell::RefCell<Vec<(u64, u64)>>,
        fail: Option<ApiError>,
    }

    impl FakeBus {
        fn new(entries: Vec<EntryView>) -> FakeBus {
            FakeBus {
                entries,
                calls: 0.into(),
                asked: Vec::new().into(),
                fail: None,
            }
        }

        fn fetch(&self, from: u64, to: u64) -> Result<LedgerPage, ApiError> {
            self.calls.set(self.calls.get() + 1);
            self.asked.borrow_mut().push((from, to));
            if let Some(e) = &self.fail {
                return Err(e.clone());
            }
            let size = self.entries.len() as u64;
            let to = to.min(size);
            Ok(LedgerPage {
                // The fake verifier below ignores the bytes; the index each one stands for is
                // what travels.
                entries: (from..to).map(|i| i.to_string()).collect(),
                size,
                head_hash: None,
                note: None,
                from,
                to,
            })
        }

        fn verify(&self, page: &LedgerPage) -> VerifyResult {
            let entries: Vec<EntryView> = page
                .entries
                .iter()
                .map(|i| self.entries[i.parse::<usize>().unwrap()].clone())
                .collect();
            VerifyResult {
                chain_ok: !entries.is_empty(),
                entries,
                ..VerifyResult::default()
            }
        }
    }

    fn refresh(live: &mut Live, bus: &FakeBus) -> Result<(), ApiError> {
        live.refresh(|f, t| bus.fetch(f, t), |p| bus.verify(p), REFRESH_PAGES)
    }

    #[test]
    fn a_refusal_is_asked_once_and_never_again() {
        // Every refused ledger_get appends a deny entry. A console polling Overview once a second
        // must therefore cost the ledger at most ONE such entry, not 86 400 a day.
        let mut bus = FakeBus::new(Vec::new());
        bus.fail = Some(ApiError::new("acl_denied", "not an auditor"));
        let mut live = Live::default();
        for _ in 0..100 {
            let e = refresh(&mut live, &bus).unwrap_err();
            assert_eq!(e.code, "acl_denied");
        }
        assert_eq!(bus.calls.get(), 1, "exactly one call reached the bus");
        assert_eq!(live.refused().map(|e| e.code.as_str()), Some("acl_denied"));
    }

    #[test]
    fn a_failure_on_our_side_or_a_retryable_code_is_retried() {
        let mut live = Live::default();
        let mut bus = FakeBus::new(Vec::new());
        for code in NOT_A_REFUSAL {
            bus.fail = Some(ApiError::new(code, "not the bus's decision"));
            refresh(&mut live, &bus).unwrap_err();
        }
        let mut warming = ApiError::new("store_warming", "fresh database");
        warming.retryable = true;
        bus.fail = Some(warming);
        refresh(&mut live, &bus).unwrap_err();
        bus.fail = None;
        refresh(&mut live, &bus).unwrap();
        assert_eq!(bus.calls.get(), 5);
        assert!(live.refused().is_none());
    }

    #[test]
    fn an_empty_ledger_does_not_read_as_a_broken_chain() {
        let bus = FakeBus::new(Vec::new());
        let mut live = Live::default();
        refresh(&mut live, &bus).unwrap();
        refresh(&mut live, &bus).unwrap();
        assert!(live.index.state().chain_ok);
    }

    #[test]
    fn a_cold_start_pages_through_and_each_page_overlaps_the_last_entry() {
        let n = 600u64;
        let entries: Vec<EntryView> = (0..n)
            .map(|i| send(i, "a", "b", &format!("m{i}"), T0 + i as i64))
            .collect();
        let bus = FakeBus::new(entries);
        let mut live = Live::default();
        refresh(&mut live, &bus).unwrap();
        let s = live.index.state();
        assert_eq!((s.folded, s.next, s.behind), (n, n, 0));
        assert!(s.chain_ok);
        let asked = bus.asked.borrow().clone();
        assert_eq!(asked[0], (0, MAX_PAGE));
        // Every later page starts at the last entry already folded, so the link is checked.
        for w in asked.windows(2) {
            assert_eq!(w[1].0, w[0].1.min(n) - 1);
        }
        // Caught up: one more call, nothing folded twice.
        refresh(&mut live, &bus).unwrap();
        assert_eq!(live.index.state().folded, n);
        assert_eq!(live.index.overview(T0 + n as i64, None, false).volume.total, n);
    }

    fn blockers_of(ix: &Index) -> Vec<String> {
        let run = Run {
            now: T0,
            window_s: crate::calls::RUN_WINDOW,
            expected: None,
            unread_lines: 0,
            old: None,
            ledger_behind: false,
        };
        let answer = ix.parallel_run(&run);
        assert!(!answer.comparison.ready_to_close);
        answer.comparison.blockers
    }

    /// The parallel run is judged from the fold, so each thing the reader doubts about the
    /// ledger must reach the verdict: one more line each, and the number in it.
    #[test]
    fn what_the_ledger_reader_doubts_blocks_the_parallel_run() {
        let first = send(0, "sara", "quinn", "m1", 100);
        let mut sound = Index::default();
        sound.fold(std::slice::from_ref(&first), 1, true);
        let base = blockers_of(&sound);

        let mut behind = Index::default();
        behind.fold(std::slice::from_ref(&first), 9, true);
        let mut broken_chain = Index::default();
        broken_chain.fold(std::slice::from_ref(&first), 1, false);
        let mut bad = send(1, "impostor", "quinn", "m2", 200);
        bad.verified = false;
        let mut refused = Index::default();
        refused.fold(&[first.clone(), bad], 2, true);
        let mut unknown = Index::default();
        let strange = EntryView {
            index: 1,
            verified: true,
            ev: Some(UNKNOWN_KIND.into()),
            ts: Some(200),
            ..EntryView::default()
        };
        unknown.fold(&[first, strange], 2, true);

        for (ix, says) in [
            (&behind, "8 ledger entry(ies) are not read yet"),
            (&broken_chain, "chain did not verify"),
            (&refused, "1 ledger entry(ies) did not verify"),
            (&unknown, "1 ledger entry(ies) are of a kind"),
        ] {
            let got = blockers_of(ix);
            assert_eq!(got.len(), base.len() + 1, "{says}: {got:?}");
            assert!(got.iter().any(|b| b.contains(says)), "{says}: {got:?}");
        }
    }

    /// A console restarted shortly before the gate reads a long ledger over several requests.
    /// Until it has caught up it has judged every caller on the old part only.
    #[test]
    fn a_console_still_catching_up_does_not_say_ready() {
        let n = 3 * MAX_PAGE;
        let entries: Vec<EntryView> = (0..n).map(|i| send(i, "a", "b", &format!("m{i}"), T0)).collect();
        let bus = FakeBus::new(entries);
        let mut live = Live::default();
        live.refresh(|f, t| bus.fetch(f, t), |p| bus.verify(p), 1).unwrap();
        assert!(blockers_of(&live.index).iter().any(|b| b.contains("are not read yet")));
        for _ in 0..3 {
            live.refresh(|f, t| bus.fetch(f, t), |p| bus.verify(p), 1).unwrap();
        }
        assert!(!blockers_of(&live.index).iter().any(|b| b.contains("are not read yet")));
    }

    #[test]
    fn a_long_ledger_is_caught_up_over_several_requests_and_says_it_is_behind() {
        let n = 10 * MAX_PAGE;
        let entries: Vec<EntryView> = (0..n).map(|i| send(i, "a", "b", &format!("m{i}"), T0)).collect();
        let bus = FakeBus::new(entries);
        let mut live = Live::default();
        live.refresh(|f, t| bus.fetch(f, t), |p| bus.verify(p), 2).unwrap();
        let s = live.index.state();
        assert!(s.behind > 0, "a partial catch-up must say it is behind: {}", s.behind);
        for _ in 0..10 {
            live.refresh(|f, t| bus.fetch(f, t), |p| bus.verify(p), 2).unwrap();
        }
        assert_eq!(live.index.state().behind, 0);
        assert_eq!(live.index.state().folded, n);
    }

    // ---- T13 (A-258, finding 39): "verified" is about the ledger as it is now. ----

    /// The senders the T13 ledgers use, one per ledger.
    const T13_SENDERS: [&str; 3] = ["ann", "bea", "cyd"];

    /// A ledger of `n` sends from one sender, each entry with a hash of its own. Two such ledgers
    /// from different senders have other content, and another hash, at every index.
    fn t13_ledger(from: &str, n: u64) -> Vec<EntryView> {
        (0..n)
            .map(|i| {
                let mut e = send(i, from, "zoe", &format!("{from}-m{i}"), T0 + i as i64);
                e.entry_hash = Some(format!("{from}-hash-{i}"));
                e
            })
            .collect()
    }

    /// What a fold shows: how many entries it folded, and what each T13 sender sent.
    fn t13_shown(ix: &Index) -> (u64, Vec<u64>) {
        let roster = ix.roster("", 0, 100, true);
        let sent = |who: &str| roster.rows.iter().find(|r| r.name == who).map_or(0, |r| r.sent);
        (ix.state().folded, T13_SENDERS.iter().map(|who| sent(who)).collect())
    }

    /// The same, for a fold of exactly the ledger the bus serves now.
    fn t13_served(bus: &FakeBus) -> (u64, Vec<u64>) {
        t13_shown(&folded(&bus.entries))
    }

    /// A reader that has folded the ten entries of the first ledger and is caught up, no doubt.
    fn t13_ten_folded() -> Live {
        let bus = FakeBus::new(t13_ledger("ann", 10));
        let mut live = Live::default();
        refresh(&mut live, &bus).unwrap();
        let s = live.index.state();
        assert_eq!((s.folded, s.next, s.behind), (10, 10, 0));
        assert!(
            s.chain_ok && s.doubts().is_empty(),
            "ten folded and caught up: no doubt yet"
        );
        live
    }

    /// What T13 asks when the ledger has changed behind the fold. The refresh that meets the
    /// change raises a doubt and adds nothing to what was folded before it. From then on a fold
    /// with no doubt is a fold of the ledger as it is now, and of nothing else.
    fn t13_meets_a_change(live: &mut Live, bus: &FakeBus) {
        let before = t13_shown(&live.index);
        let _ = refresh(live, bus);
        let doubts = live.index.state().doubts();
        assert!(
            !doubts.is_empty(),
            "the ledger changed behind the fold and no doubt is raised"
        );
        assert_eq!(
            t13_shown(&live.index),
            before,
            "nothing is added to the fold from before the change"
        );
        for round in 0..4 {
            let _ = refresh(live, bus);
            let doubt = !live.index.state().doubts().is_empty();
            assert!(
                doubt || t13_shown(&live.index) == t13_served(bus),
                "round {round}: no doubt, yet the counts are not those of the ledger as it is now: {:?}",
                t13_shown(&live.index)
            );
        }
    }

    #[test]
    fn t13_a_ledger_of_five_after_ten_folded_is_a_doubt() {
        // The store was restored from an older copy: the first five entries, unchanged.
        let mut live = t13_ten_folded();
        t13_meets_a_change(&mut live, &FakeBus::new(t13_ledger("ann", 5)));
    }

    #[test]
    fn t13_a_ledger_of_twelve_with_other_content_is_a_doubt() {
        let mut live = t13_ten_folded();
        t13_meets_a_change(&mut live, &FakeBus::new(t13_ledger("bea", 12)));
    }

    #[test]
    fn t13_a_ledger_of_exactly_ten_with_other_content_is_a_doubt() {
        let mut live = t13_ten_folded();
        t13_meets_a_change(&mut live, &FakeBus::new(t13_ledger("bea", 10)));
    }

    #[test]
    fn t13_an_empty_page_after_ten_folded_is_a_doubt_whatever_size_the_server_states() {
        // The page starts at the last folded entry, so an unchanged ledger always gives that
        // entry back. The size the server states is its own word, never the evidence.
        for stated in [0u64, 10, 12] {
            let mut live = t13_ten_folded();
            let before = t13_shown(&live.index);
            let verifier = FakeBus::new(Vec::new());
            let empty = |from: u64, _to: u64| {
                Ok::<LedgerPage, ApiError>(LedgerPage {
                    entries: Vec::new(),
                    size: stated,
                    head_hash: None,
                    note: None,
                    from,
                    to: from,
                })
            };
            let _ = live.refresh(empty, |p| verifier.verify(p), REFRESH_PAGES);
            let doubts = live.index.state().doubts();
            assert!(
                !doubts.is_empty(),
                "an empty page stating size {stated} raised no doubt"
            );
            assert_eq!(t13_shown(&live.index), before, "stated size {stated}: nothing is added");
        }
    }

    #[test]
    fn t13_the_four_changes_one_after_the_other_are_a_doubt_every_time() {
        let mut live = t13_ten_folded();
        t13_meets_a_change(&mut live, &FakeBus::new(t13_ledger("ann", 5)));
        t13_meets_a_change(&mut live, &FakeBus::new(t13_ledger("bea", 12)));
        t13_meets_a_change(&mut live, &FakeBus::new(t13_ledger("cyd", 10)));
        t13_meets_a_change(&mut live, &FakeBus::new(Vec::new()));
    }

    #[test]
    fn t13_a_reader_that_has_folded_nothing_takes_an_empty_page_as_no_entry_yet() {
        // The one case that is not a doubt: the first start of a new ledger.
        let bus = FakeBus::new(Vec::new());
        let mut live = Live::default();
        refresh(&mut live, &bus).unwrap();
        refresh(&mut live, &bus).unwrap();
        let s = live.index.state();
        assert!(s.doubts().is_empty(), "no entry yet is not a doubt: {:?}", s.doubts());
        assert_eq!((s.folded, s.next, s.size), (0, 0, 0), "and no count is shown");
    }

    // ---- The Factory screen (A-128): the KPIs as the index feeds them. ----

    use crate::factory::{Breach, DayRow, FactoryView};

    /// A UTC midnight, and a multiple of the depth slot.
    const D0: i64 = 1_794_009_600;
    const DAY: i64 = 86_400;

    fn factory_of(entries: &[EntryView], now: i64) -> FactoryView {
        folded(entries).factory(now).factory
    }

    fn day_of<'a>(v: &'a FactoryView, name: &str, day: i64) -> &'a DayRow {
        let agent = v.agents.iter().find(|a| a.name == name).expect("agent row");
        agent.days.iter().find(|d| d.day == day).expect("day row")
    }

    #[test]
    fn k1_is_send_to_first_delivery_filed_under_the_send_day() {
        // Sent at 23:59, collected at 00:02, collected again later, acked: one pickup of 180 s,
        // on the send's day and not the next; the redelivery is not a second pickup.
        let sent = D0 + DAY - 60;
        let v = factory_of(
            &[
                send(0, "sara", "quinn", "m1", sent),
                lifecycle(1, "deliver", "quinn", "m1", sent + 180),
                lifecycle(2, "deliver", "quinn", "m1", sent + 900),
                lifecycle(3, "ack", "quinn", "m1", sent + 1000),
            ],
            D0 + DAY + 3600,
        );
        let d = day_of(&v, "quinn", D0);
        assert_eq!((d.pickup.n, d.pickup.p50, d.pickup.max), (1, Some(180), Some(180)));
        // Ack time runs from the first delivery.
        assert_eq!(d.ack.p50, Some(820));
        assert_eq!(day_of(&v, "quinn", D0 + DAY).pickup.n, 0);
        assert!(d.breaches.contains(&Breach::PickupP50));
        assert!(!d.breaches.contains(&Breach::PickupP90));
    }

    #[test]
    fn what_cannot_be_measured_is_counted_never_entered_as_zero() {
        let v = factory_of(
            &[
                // Before the folded range: no send for either.
                lifecycle(0, "deliver", "quinn", "gone", D0 + 10),
                lifecycle(1, "lease_expired", "quinn", "gone2", D0 + 11),
                // Clock skew: collected before it was sent.
                send(2, "sara", "quinn", "m1", D0 + 100),
                lifecycle(3, "deliver", "quinn", "m1", D0 + 90),
            ],
            D0 + 3600,
        );
        let x = &v.excluded;
        assert_eq!((x.pickup_no_send, x.fault_no_send, x.negative), (1, 1, 1));
        assert_eq!(day_of(&v, "quinn", D0).pickup.n, 0);
    }

    #[test]
    fn k8_counts_each_lease_expiry_and_each_dead_message_for_the_recipient() {
        let v = factory_of(
            &[
                send(0, "sara", "quinn", "m1", D0 + 1),
                lifecycle(1, "deliver", "quinn", "m1", D0 + 2),
                lifecycle(2, "lease_expired", "quinn", "m1", D0 + 3),
                lifecycle(3, "lease_expired", "quinn", "m1", D0 + 4),
                lifecycle(4, "dead", "quinn", "m1", D0 + 5),
                // A second dead of the same message is not a second dead letter.
                lifecycle(5, "dead", "quinn", "m1", D0 + 6),
                send(6, "sara", "quinn", "m2", D0 + 7),
                lifecycle(7, "dead", "quinn", "m2", D0 + 8),
            ],
            D0 + 3600,
        );
        let d = day_of(&v, "quinn", D0);
        assert_eq!((d.lease_expired, d.dead), (2, 2));
        assert!(d.breaches.contains(&Breach::Dead));
        assert!(!d.breaches.contains(&Breach::LeaseExpired));
        assert_eq!(day_of(&v, "sara", D0).dead, 0);
    }

    #[test]
    fn the_k4_share_counts_both_ends_and_breaches_only_above_the_threshold() {
        // Eight sends; sara is an end of three (37.5 %), rachel of two (exactly 25 %).
        let mut e = vec![
            send(0, "sara", "quinn", "a", D0 + 1),
            send(1, "quinn", "sara", "b", D0 + 2),
            send(2, "sara", "gina", "c", D0 + 3),
            send(3, "rachel", "quinn", "d", D0 + 4),
            send(4, "quinn", "rachel", "e", D0 + 5),
        ];
        for i in 5..8 {
            e.push(send(i, "mallory", "kyle", &format!("x{i}"), D0 + 10 + i as i64));
        }
        let v = factory_of(&e, D0 + 3600);
        assert_eq!(v.days.last().map(|t| (t.sends, t.partial)), Some((8, true)));
        let sara = day_of(&v, "sara", D0);
        assert_eq!(sara.mail, 3);
        assert!(sara.breaches.contains(&Breach::Share));
        assert!(!day_of(&v, "rachel", D0).breaches.contains(&Breach::Share));
        // Busiest first.
        assert_eq!(v.agents[0].name, "quinn");
    }

    #[test]
    fn smoke_to_smoke_is_left_out_and_smoke_to_real_counts_for_delivery_but_not_share() {
        let v = factory_of(
            &[
                send(0, "smoke-a", "smoke-b", "s1", D0 + 1),
                lifecycle(1, "deliver", "smoke-b", "s1", D0 + 2),
                send(2, "smoke-a", "quinn", "s2", D0 + 3),
                lifecycle(3, "deliver", "quinn", "s2", D0 + 33),
                send(4, "smoke-a", "quinn", "s3", D0 + 4),
            ],
            D0 + 3600,
        );
        assert_eq!((v.excluded.smoke, v.excluded.smoke_share), (1, 2));
        assert!(v.agents.iter().all(|a| a.name != "smoke-b"));
        let d = day_of(&v, "quinn", D0);
        assert_eq!((d.mail, d.pickup.n, d.uncollected.n), (0, 1, 1));
        assert_eq!(v.days.last().map(|t| t.sends), Some(0));
    }

    #[test]
    fn mail_never_collected_is_shown_beside_k1_by_its_send_day() {
        let v = factory_of(
            &[
                send(0, "sara", "quinn", "m1", D0 + 100),
                send(1, "sara", "quinn", "m2", D0 + 200),
                lifecycle(2, "deliver", "quinn", "m2", D0 + 260),
                send(3, "sara", "gina", "m3", D0 + 1000),
            ],
            D0 + 7200,
        );
        assert_eq!(v.as_of, Some(D0 + 1000));
        let d = day_of(&v, "quinn", D0);
        assert_eq!((d.uncollected.n, d.uncollected.oldest_age), (1, Some(900)));
        assert_eq!(d.pickup.n, 1);
    }

    #[test]
    fn depth_is_carried_inside_the_folded_range_and_not_run_after_it() {
        // m1 waits from D0+10 until it is collected at D0+3000. Slots 300..=2700 see it waiting
        // (nine of them), the slot at 3000 sees the inbox before the delivery (ten), and the
        // last entry is at D0+3000, so from then until now nothing is known.
        let v = factory_of(
            &[
                send(0, "sara", "quinn", "m1", D0 + 10),
                lifecycle(1, "deliver", "quinn", "m1", D0 + 3000),
            ],
            D0 + 3000 + 6 * 300 + 7,
        );
        let quinn = v.agents.iter().find(|a| a.name == "quinn").expect("row");
        assert_eq!(quinn.depth.samples, 10);
        assert_eq!(quinn.depth.max, Some(1));
        // Its age is measured at each slot: 3000 - 10 at the last one.
        assert_eq!(quinn.depth.oldest, Some(2990));
        assert!(quinn.depth.breaches.contains(&Breach::Oldest));
        assert_eq!(v.slots_not_run, 6);
    }

    #[test]
    fn a_long_gap_writes_at_most_a_day_of_samples_and_old_days_are_dropped() {
        let v = factory_of(
            &[
                send(0, "sara", "quinn", "m1", D0 + 10),
                send(1, "sara", "gina", "m2", D0 + 9 * DAY),
            ],
            D0 + 9 * DAY + 60,
        );
        let quinn = v.agents.iter().find(|a| a.name == "quinn").expect("row");
        assert_eq!(quinn.depth.samples, 288);
        assert_eq!(v.days.len(), 8);
        assert_eq!(v.days[0].day, D0 + 2 * DAY);
        // The first day's mail fell out of the window; only the uncollected message is shown,
        // and its send day is not one of the days shown.
        assert!(quinn.days.iter().all(|d| d.mail == 0 && d.uncollected.n == 0));
    }

    #[test]
    fn the_factory_answer_carries_the_ledgers_doubts() {
        let mut ix = Index::default();
        ix.fold(&[send(0, "sara", "quinn", "m1", D0)], 1, false);
        assert!(!ix.factory(D0 + 60).doubts.is_empty());
        assert!(
            folded(&[send(0, "sara", "quinn", "m1", D0)])
                .factory(D0 + 60)
                .doubts
                .is_empty()
        );
    }

    // ---- /api/live (A-258 section 6): the fold tells the feed what it took --------------------

    /// The kind of each event in `frames`, and for an entry its id.
    fn live_events(frames: &str) -> Vec<(String, Option<u64>)> {
        frames
            .split("\n\n")
            .filter(|f| !f.is_empty())
            .map(|f| {
                let field = |name: &str| f.lines().find_map(|l| l.strip_prefix(name)).map(str::to_string);
                (
                    field("event: ").expect("every event names its kind"),
                    field("id: ").map(|id| id.parse().unwrap()),
                )
            })
            .collect()
    }

    fn live_entry(index: u64) -> (String, Option<u64>) {
        ("entry".to_string(), Some(index))
    }

    /// T10, at the fold. What a refresh folds is what an open page is sent, each entry once,
    /// under its ledger index; a refresh that folds nothing sends nothing.
    #[test]
    fn t10_what_a_refresh_folds_is_what_the_feed_sends_once() {
        let mut live = t13_ten_folded();
        let mut page = live.feed.open(Some(6));
        assert_eq!(
            live_events(&live.feed.frames(&mut page)),
            vec![live_entry(7), live_entry(8), live_entry(9)]
        );

        let bus = FakeBus::new(t13_ledger("ann", 13));
        refresh(&mut live, &bus).unwrap();
        assert_eq!(
            live_events(&live.feed.frames(&mut page)),
            vec![live_entry(10), live_entry(11), live_entry(12)]
        );
        refresh(&mut live, &bus).unwrap();
        assert_eq!(live.feed.frames(&mut page), "", "nothing new, nothing sent");
    }

    #[test]
    fn t10_a_cold_start_over_many_pages_feeds_every_entry_in_order() {
        let n = 3 * MAX_PAGE + 7;
        let bus = FakeBus::new(t13_ledger("ann", n));
        let mut live = Live::default();
        let mut page = live.feed.open(None);
        refresh(&mut live, &bus).unwrap();
        assert_eq!(live.index.state().behind, 0);
        // The page named no index and the ledger is not empty: it is told where the head is.
        assert_eq!(
            live_events(&live.feed.frames(&mut page)),
            vec![("reload".to_string(), Some(n - 1))]
        );
        let mut from_five = live.feed.open(Some(4));
        let mut got = Vec::new();
        loop {
            let frames = live.feed.frames(&mut from_five);
            if frames.is_empty() {
                break;
            }
            got.extend(live_events(&frames));
        }
        assert_eq!(got, (5..n).map(live_entry).collect::<Vec<_>>());
    }

    /// T13, at the fold. The refresh that meets the change sends the doubt, as an event of its
    /// own; no entry of the changed ledger is sent as if it followed the old one; and when the
    /// new fold has taken over the page is told to reload, and entries follow from there.
    #[test]
    fn t13_the_refresh_that_meets_a_change_sends_a_doubt_and_the_new_fold_a_reload() {
        let mut live = t13_ten_folded();
        let mut page = live.feed.open(Some(9));
        assert_eq!(live.feed.frames(&mut page), "");

        let bus = FakeBus::new(t13_ledger("bea", 12));
        let _ = refresh(&mut live, &bus);
        let frames = live.feed.frames(&mut page);
        assert_eq!(live_events(&frames), vec![("doubt".to_string(), None)], "{frames}");
        assert!(frames.contains(crate::feed::DOUBT), "{frames}");

        let mut after = Vec::new();
        for _ in 0..4 {
            let _ = refresh(&mut live, &bus);
            after.extend(live_events(&live.feed.frames(&mut page)));
        }
        assert_eq!(
            after,
            vec![("reload".to_string(), Some(11))],
            "one reload once the new fold has read the changed ledger, and no entry before it"
        );
        assert!(
            live.index.state().doubts().is_empty(),
            "the fold on show is the new one"
        );

        let bus = FakeBus::new(t13_ledger("bea", 14));
        refresh(&mut live, &bus).unwrap();
        assert_eq!(
            live_events(&live.feed.frames(&mut page)),
            vec![live_entry(12), live_entry(13)]
        );
    }

    #[test]
    fn t13_every_kind_of_change_reaches_an_open_page_as_a_doubt() {
        for changed in [t13_ledger("ann", 5), t13_ledger("bea", 12), t13_ledger("bea", 10)] {
            let mut live = t13_ten_folded();
            let mut page = live.feed.open(Some(9));
            let _ = refresh(&mut live, &FakeBus::new(changed));
            assert_eq!(
                live_events(&live.feed.frames(&mut page)),
                vec![("doubt".to_string(), None)]
            );
        }
    }
}
