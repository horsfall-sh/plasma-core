// SPDX-License-Identifier: AGPL-3.0-only

//! `summary` and `inbox` — what the agent is told without being told any content (D20, D21).
//!
//! Both read the **local journal only**: no bus call, so they work in the degraded case
//! (client-api §7, A4.7) and after a restart with nothing but the journal (A4.3). The split
//! between them is the whole point of D20/D21:
//!
//! - [`Signer::summary`] returns counts, deadlines and `msg_id`s. **Never a body.** It is what
//!   the doorbell (SessionStart, UserPromptSubmit) prints, and the operator's standing rule
//!   is that the doorbell never puts sender text in front of an agent.
//! - [`Signer::inbox`] returns [`Item`]s, whose bodies are [`Untrusted`] and must be unwrapped
//!   deliberately; the MCP wrapper renders them through [`crate::fence`] and nowhere else.
//!
//! The deadline is not a column: it lives in the envelope header, which is plaintext (protocol
//! §5.1), so these read it back out of the stored envelope. A header that will not decode is
//! not fatal here — the item is still listed, with no deadline — because `summary` failing
//! closed would hide the agent's whole queue over one bad row, and the row was already verified
//! on the way in by `pickup`.

use crate::bus::BusLink;
use crate::health::REGISTRY_MAX_AGE_S;
use crate::journal::InboxRow;
use crate::signer::{Error, Signer};
use crate::{Awaiting, Body, HeldNote, Item, ItemState, OnBus, Summary, SummaryItem, Timing, Untrusted};
use plasma_core_proto::message::parse_envelope;

/// How close a deadline has to be before `summary` calls an item `urgent`.
pub const URGENT_WINDOW_S: i64 = 15 * 60;

/// How many items a bare `inbox` returns. [`crate::FENCE_MAX_BODY`] caps one body; this caps
/// how many bodies one response can carry, which is the number that decides what reaches the
/// agent's context (D30, R4 finding 3). The same default `pickup` has.
pub const INBOX_DEFAULT_MAX: usize = 8;

/// The most any single `inbox` call returns, however large a `max` it asks for. Matches the
/// maximum the MCP tool schema advertises.
pub const INBOX_HARD_MAX: usize = 255;

/// A request this identity sent with no later step in its txn for this long is `awaiting`
/// (S0.1, A0.16).
pub const AWAITING_AFTER_S: i64 = 30 * 60;

/// How far back `awaiting` looks, and the most it lists.
pub const AWAITING_WINDOW_S: i64 = 7 * 86_400;
pub const AWAITING_MAX: usize = 3;

/// Which items `inbox` returns (client-api §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboxFilter {
    /// Only items in these states; empty means the open ones (new, read, in-flight, deferred).
    pub states: Option<&'static [ItemState]>,
    /// Cap on how many come back, oldest first. `None` is **unbounded** and only a deliberate
    /// caller ([`InboxFilter::unbounded`]) gets it; the default is [`INBOX_DEFAULT_MAX`].
    pub max: Option<usize>,
}

impl Default for InboxFilter {
    fn default() -> Self {
        Self {
            states: None,
            max: Some(INBOX_DEFAULT_MAX),
        }
    }
}

impl InboxFilter {
    /// Everything still open, oldest first, capped: the default a bare `inbox` call means.
    pub fn open() -> Self {
        Self::default()
    }

    /// Every matching row, with no cap. For a caller that is not an LLM's context — a
    /// rebuild, a test, an operator dump.
    pub fn unbounded() -> Self {
        Self {
            states: None,
            max: None,
        }
    }

    /// Ask for `n`, clamped to [`INBOX_HARD_MAX`].
    pub fn with_max(mut self, n: usize) -> Self {
        self.max = Some(n.min(INBOX_HARD_MAX));
        self
    }
}

fn state_of(s: &str) -> ItemState {
    ItemState::parse(s).unwrap_or(ItemState::Dead)
}

fn sql_state(s: ItemState) -> &'static str {
    s.as_str()
}

/// The deadline and body content type a row's envelope header carries, if it still decodes.
fn header_bits(row: &InboxRow) -> (Option<i64>, Option<String>) {
    match parse_envelope(&row.envelope) {
        Ok(p) => (p.header.deadline, p.header.bct.clone()),
        Err(_) => (None, None),
    }
}

/// Held-unacked count at which `summary` flags `stale_unacked` and a pickup or inbox says so.
pub const STALE_UNACKED_MIN: u32 = 30;

impl<L: BusLink> Signer<L> {
    /// Everything open, as metadata only (A4.3, D21).
    ///
    /// A4.3's five: three `new`, one `in_flight` and one owed reply all appear in `items` with
    /// their deadlines, and no body text appears anywhere in the result — the type makes that
    /// true by construction, since [`SummaryItem`] has no body field to put one in.
    pub fn summary(&self) -> Result<Summary, Error> {
        let now = self.now();
        let clock = self.clock_view();
        // Times the agent reads are bus-corrected when the offset is measured (S0.4); the
        // journal's own columns stay local, so comparisons against them use `now`.
        let bus_now = clock.now();
        let corr = |t: i64| t + (bus_now - now);
        // No limit on purpose: `summary` carries no bodies (D21), and a count that silently
        // stops counting is worse than a long list of ids (D30).
        let rows = self
            .journal
            .inbox_rows(&["new", "read", "in_flight", "deferred"], None)?;

        // The bus and registry facts come from the signer's health record and the journal, not
        // from a probe: `summary` makes no bus call (D20), and after step 6 it does not have to
        // guess either — every bus call this client makes writes that record (A4.7).
        let checked = self.journal.registry_last_checked()?;
        let pairs = self
            .journal
            .meta(crate::pairs::META_KEY)?
            .and_then(|b| ciborium::de::from_reader::<(i64, Vec<(String, String)>), _>(b.as_slice()).ok())
            .map(|(at, lines)| {
                let age_s = (now - at).max(0);
                lines
                    .into_iter()
                    .map(|(peer, line)| crate::pairs::PairLine { peer, line, age_s })
                    .collect()
            })
            .unwrap_or_default();
        let mut s = Summary {
            pairs,
            bus_reachable: self.health.reachable(),
            bus_unreachable_since: self.health.unreachable_since,
            registry_checked_at: checked,
            // Nothing fetched yet is not *stale*: there is no view to have gone off, and sealing
            // to a subject this client has never seen refuses for a plainer reason anyway.
            registry_stale: checked.is_some_and(|t| now - t >= REGISTRY_MAX_AGE_S),
            // A pin fact, not a probe: without both pins nothing a checkpoint says can be
            // checked, and the agent should hear that from `summary` rather than wonder why
            // every entry is provisional (client-api §4.3.1, D33).
            finality_unreachable: self.pins.checkpoint_key.is_none() || self.pins.witness_keys.is_empty(),
            last_checkin: self.journal.last_checkin()?.map(|(ts, status, _)| (ts, status)),
            halted: self.halted().map(|(c, d)| (c.to_string(), d.to_string())),
            paused: self.paused(),
            queued_out: self.journal.queued_out()?,
            held: self
                .journal
                .held_notes()?
                .into_iter()
                .map(|(to, at, dropped)| HeldNote {
                    to: crate::attr(&to),
                    since: corr(at),
                    dropped,
                })
                .collect(),
            now: bus_now,
            clock: clock.state,
            clock_offset_s: clock.offset_s,
            last_tool_call_at: self.health.last_tool_call.map(corr),
            // the time and the write's fixed name; the error stays in the signer (Q5-02c)
            journal_trouble: self
                .health
                .journal_trouble
                .as_ref()
                .map(|(at, kind, _)| (corr(*at), kind.to_string())),
            on_bus: self.health.on_bus.as_ref().map(|b| {
                let age_s = (now - b.at).max(0);
                OnBus {
                    deliverable: b.deliverable,
                    in_flight: b.in_flight,
                    dead: b.dead,
                    at: corr(b.at),
                    stale: age_s > crate::ON_BUS_STALE_S,
                    age_s,
                }
            }),
            ..Summary::default()
        };

        for row in &rows {
            // S0.1 client check: a row counts only when its sender is an active identity in
            // the verified view. Anything else is a number, never a listing, never a wake.
            if !self.sender_active(&row.sender) {
                s.rejected += 1;
                continue;
            }
            let (deadline, _) = header_bits(row);
            let state = state_of(&row.state);
            // `defer_until` is stored bus-corrected (the agent named it), so it is compared
            // with the corrected clock.
            let parked = state == ItemState::Deferred && row.defer_until.is_some_and(|u| u > bus_now);
            s.unacked += 1;
            match state {
                ItemState::New => s.new += 1,
                ItemState::Read => s.read += 1,
                ItemState::InFlight => s.in_flight += 1,
                ItemState::Deferred => s.deferred += 1,
                _ => {}
            }
            if parked {
                s.parked += 1;
            } else {
                s.owed += 1;
            }
            let due_in = deadline.map(|d| d - now);
            if due_in.is_some_and(|d| d <= URGENT_WINDOW_S) {
                s.urgent += 1;
            }
            // A request I hold and have not answered is a reply I owe (client-api §2 `summary`).
            // Once `reply` has gone out the item is `in_flight`, so the two categories A4.3
            // enumerates are disjoint: an answered request is work in progress, not work owed.
            if row.kind == "request"
                && !matches!(state, ItemState::Done | ItemState::InFlight)
                && let (Some(txn), Some(d)) = (row.txn, deadline)
            {
                s.replies_owed.push((hex::encode(txn), d));
            }
            // A hand-off I hold is a transaction where I am the next party to act.
            if row.kind == "handoff"
                && let Some(txn) = row.txn
            {
                let t = hex::encode(txn);
                if !s.handoffs_next.contains(&t) {
                    s.handoffs_next.push(t);
                }
            }
            s.items.push(SummaryItem {
                msg_id: row.msg_id.to_vec(),
                // Sanitised, not copied: a sender id and a kind are peer-chosen plaintext
                // (protocol §5.1) and they reach the model in metadata results too, where
                // there is no fence around them (R4 finding 9).
                from: crate::attr(&row.sender),
                kind: crate::attr(&row.kind),
                txn: row.txn.map(hex::encode),
                step: row.step,
                state,
                received_at: row.received,
                deadline,
                due_in,
                delivery: row.delivery,
                until: row.defer_until,
                parked,
                timing: None,
            });
        }

        // S0.1 `awaiting`: requests I sent that nothing has followed in their txn for 30 min.
        // Same-txn only: an answer sent in a fresh txn (the seq wedge) still shows here.
        for a in self
            .journal
            .unanswered_sends(now - AWAITING_WINDOW_S, now - AWAITING_AFTER_S, 50)?
        {
            if s.awaiting.len() >= AWAITING_MAX {
                break;
            }
            let Ok(p) = parse_envelope(&a.envelope) else { continue };
            if p.header.kind != plasma_core_proto::Kind::Request {
                continue;
            }
            let to = match &p.header.rcp {
                plasma_core_proto::Rcp::Inbox(name) => crate::attr(name),
                _ => continue,
            };
            s.awaiting.push(Awaiting {
                to,
                kind: "request".to_string(),
                id8: hex::encode(&a.msg_id[..4]),
                txn8: hex::encode(&a.txn[..4]),
                age_s: (now - a.created).max(0),
            });
        }

        // Sends that asked for a §8.8 receipt and never got one by the deadline (A4.1d).
        for out in self.journal.pending_outbox()? {
            if out.receipt.is_some() {
                continue;
            }
            if let Some(env) = &out.envelope
                && let Ok(p) = parse_envelope(env)
                && p.header.rcpt
                && p.header.deadline.is_some_and(|d| d < now)
            {
                s.undelivered.push(hex::encode(out.txn));
            }
        }

        // owed, not unacked: an item parked on purpose with bus_defer is not held-back work
        s.held_unacked = s.owed;
        s.stale_unacked = s.owed >= STALE_UNACKED_MIN;
        Ok(s)
    }

    /// Held items, bodies included but [`Untrusted`] (client-api §2 `inbox`).
    ///
    /// No bus call: this is the journal's answer, which is what makes it work while the bus is
    /// down (A4.7). Rows whose envelope no longer decodes are returned with an empty body and
    /// their recorded metadata rather than dropped — a body the sidecar cannot vouch for is not
    /// the same thing as an item that does not exist, and hiding it would lose the agent's work.
    ///
    /// Handing a body out is a state change: every `new` row returned becomes `read`. The
    /// [`Item`]s carry the state the row had **before** the call, so the first hand-out of an
    /// item still reads `new` — which is the fact the caller wants — while a later `summary`
    /// sees `read`. The mark comes after the rows are built, so a failure to record it cannot
    /// lose the agent its items.
    pub fn inbox(&mut self, filter: InboxFilter) -> Result<Vec<Item>, Error> {
        let owned: Vec<&'static str> = match filter.states {
            Some(sts) => sts.iter().copied().map(sql_state).collect(),
            None => vec!["new", "read", "in_flight", "deferred"],
        };
        // The cap goes into the query, not into a `take` after it: bodies are the expensive
        // part and the database should not build rows the caller will not see (D30).
        let n = filter.max.map(|n| n.min(INBOX_HARD_MAX));
        let rows = self.journal.inbox_rows(&owned, n)?;
        let mut items = rows
            .iter()
            // S0.1: a row from a sender that is not active is never listed.
            .filter(|row| self.sender_active(&row.sender))
            .map(|row| {
                let (deadline, bct) = header_bits(row);
                let accepted_at = parse_envelope(&row.envelope).ok().map(|p| p.header.ts);
                Item {
                    msg_id: row.msg_id.to_vec(),
                    from: row.sender.clone(),
                    kind: plasma_core_proto::Kind::parse(&row.kind).unwrap_or(plasma_core_proto::Kind::Fyi),
                    txn: row.txn.map(|t| t.to_vec()).unwrap_or_default(),
                    step: row.step.unwrap_or(0),
                    received_at: row.received,
                    state: state_of(&row.state),
                    body: Untrusted::new(Body {
                        content_type: bct.unwrap_or_else(|| "application/cbor".to_string()),
                        bytes: row.body_plain.clone().unwrap_or_default(),
                    }),
                    deadline,
                    delivery: row.delivery,
                    timing: Timing {
                        accepted_at,
                        first_collected_at: Some(row.received),
                        ..Timing::default()
                    },
                }
            })
            .collect::<Vec<Item>>();
        self.annotate(&mut items, true)?;
        for it in &items {
            if it.state == ItemState::New {
                let mut id = [0u8; 32];
                if it.msg_id.len() == id.len() {
                    id.copy_from_slice(&it.msg_id);
                    self.journal.mark_read(&id)?;
                }
            }
        }
        Ok(items)
    }
}
