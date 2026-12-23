// SPDX-License-Identifier: AGPL-3.0-only

//! What the signer knows about the bus, its own freshness and its presence (design D29).
//!
//! Every period in the client is a constant here rather than a field on something: D29's rule is
//! that **time is a job, not a second signer** — a ticker thread submits a tick to the one job
//! queue and `tick` decides what is *due*, so the periods live in one place and an idle tick
//! makes no bus call. The clock itself is injectable ([`crate::signer::Signer::now`]), which is
//! how tests move time instead of sleeping.
//!
//! [`Health`] is the record those decisions read. It is written in exactly one place —
//! [`Health::note`], from [`crate::signer::Signer::note_link`] after every bus call — which is
//! what makes `summary.bus_reachable` authoritative instead of optimistic (A4.7).

use plasma_core_proto::request::Status;

/// How often a running sidecar checks in (client-api §3, A4.6).
pub const CHECKIN_PERIOD_S: i64 = 60;
/// How often the registry view re-confirms this host's own chain (§9.6 self-watch).
pub const REFRESH_PERIOD_S: i64 = 10 * 60;
/// A-253 (Hand ruling on ravens 18211113): an idle row is re-sent this often. The bus reads a row
/// older than 1800 s as silent whatever it says, so an idle agent re-sends under that bound.
pub const IDLE_REFRESH_PERIOD_S: i64 = 15 * 60;

/// A-253: a task event this recent keeps the status refresh running (15 min).
pub const TASK_EVENT_WINDOW_S: i64 = 15 * 60;
/// How old a peer's verified chain may be and still be sealed to **without a bus call**
/// (client-api §7 "the two registry ages"). Past this the signer must *attempt* a refresh before
/// it seals; [`REGISTRY_MAX_AGE_S`] is what a refresh that fails on an unreachable bus buys, not
/// the happy path (D36). Equal to [`REFRESH_PERIOD_S`] by intent, not by coincidence: the
/// self-watch period and the peer-freshness window are the same ten minutes in the spec.
pub const REGISTRY_FRESH_S: i64 = 10 * 60;
/// How long a verified cached KEM key stands without a successful refresh before sealing
/// refuses with `registry_stale` (client-api §7). Fail closed: 24 h is the limit, not a hint.
pub const REGISTRY_MAX_AGE_S: i64 = 24 * 60 * 60;
/// How often the ticker thread wakes. It is deliberately much shorter than every period above:
/// the tick is cheap when nothing is due, and a coarse ticker would make the periods coarse.
pub const TICK_PERIOD_S: i64 = 5;

/// The least time between two tries of the tick to resend rows a reachable bus did not take. It
/// is well under the 60 s the bus accepts an envelope's `ts` for, so a short fault is over
/// before the bytes go stale and the message keeps its id.
pub const RESEND_PERIOD_S: i64 = 10;

/// How often the tick asks the bus for its own inbox counts (S0.3). Read-only: no lease.
pub const INBOX_POLL_PERIOD_S: i64 = 60;

/// A measured offset past this is "disagreeing with the config" (S0.4, QA F3).
pub const OFFSET_TRUST_S: i64 = 60;
/// That many disagreeing measurements in a row mark the clock unknown.
pub const OFFSET_STREAK_UNKNOWN: u32 = 3;

/// The last `inbox_summary` answer, on the local clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusCounts {
    pub deliverable: u64,
    pub in_flight: u64,
    pub dead: u64,
    /// Local time of the answer.
    pub at: i64,
}

/// How long the journal keeps check-in rows (client-api §6).
pub const CHECKIN_RETENTION_S: i64 = 24 * 60 * 60;

/// The task class reported when the agent has declared none.
pub const TASK_CLASS_NONE: &str = "none";

/// The signer's own health and presence record.
///
/// `last_ok`/`unreachable_since` are a pair on purpose: "reachable" is not a sample but an
/// edge. A bus that answers **anything**, an error included, is reachable; only a transport
/// failure is not (client-api §7). The transition from unreachable back to reachable owes a
/// flush at once, and [`Health::take_flush_owed`] hands it over exactly once. A row a reachable
/// bus did not take crosses no edge: the tick resends it, [`RESEND_PERIOD_S`] apart.
#[derive(Debug, Clone)]
pub struct Health {
    /// When the bus last answered.
    pub last_ok: Option<i64>,
    /// When the current outage began; `None` means the bus is reachable as far as we know.
    pub unreachable_since: Option<i64>,
    /// When this host last checked in (recorded locally whatever the bus answered).
    pub last_checkin: Option<i64>,
    /// When the self-watch refresh last ran to completion.
    pub last_refresh: Option<i64>,
    /// When a tool call last arrived from the agent. Set by the host; `status` is `working` if
    /// that was inside [`CHECKIN_PERIOD_S`] and `idle` otherwise (D29).
    pub last_activity: Option<i64>,
    /// A `blocked`/`paused` the agent declared. The timer **repeats** it and never overrules
    /// it: the agent knows it is blocked and the sidecar does not.
    pub declared: Option<Status>,
    /// The class of work being checked in, from the agent's declaration (config's `classes`).
    pub task_class: String,
    /// The last `inbox_summary` the tick got (S0.3). `summary` reads it; it never calls.
    pub on_bus: Option<BusCounts>,
    /// When the tick last *attempted* that poll, answered or not, so a dead bus is asked once
    /// a period, not once a tick.
    pub last_inbox_poll: Option<i64>,
    /// A-282: no lease renewal is tried before this (local time).
    pub renew_after: i64,
    /// The tick resends no pending row before this (local time).
    pub resend_after: i64,
    /// bus − local, from the last trusted pickup measurement (S0.4).
    pub clock_offset: Option<i64>,
    /// Measurements in a row whose offset was past [`OFFSET_TRUST_S`].
    pub off_streak: u32,
    /// Local time of the last MCP tool call served, the doorbell's own excepted (S0.1).
    pub last_tool_call: Option<i64>,
    /// The last journal write that failed after the bus had accepted a step: when (local), which
    /// write (a fixed name), and the error. The send still answers `queued` (the row is pending
    /// and the next flush resends it), so this is the only place a journal that stays broken
    /// shows: every flush would be `queued` for ever. `summary` reports the time and the name,
    /// never the error (Q5-02c); the next step the journal records as accepted clears it.
    pub journal_trouble: Option<(i64, &'static str, String)>,
    /// A-253: the ref (a txn id, hex) of the last work message a pickup returned, and when. The
    /// sidecar sets `working` on it and keeps refreshing only while it is under
    /// [`TASK_EVENT_WINDOW_S`] old.
    pub task_ref: Option<String>,
    pub last_task_event: Option<i64>,
    /// A-253 (excluded-agent-2 900f5b7a): an explicit `blocked` or `idle` the agent set through `set_status`.
    /// It holds until the next explicit set or task event, so the next check-in does not overwrite it.
    pub explicit: Option<(Status, String)>,
    /// A-253: the last status row the bus accepted or was sent: state, ref, local time. A row is
    /// sent when it differs from this, or when a non-idle one is older than [`REFRESH_PERIOD_S`].
    pub status_sent: Option<(Status, String, i64)>,
    /// A flush is owed because an outage has just ended. Not public: it is taken, not read.
    flush_owed: bool,
}

impl Default for Health {
    fn default() -> Self {
        Health {
            last_ok: None,
            unreachable_since: None,
            last_checkin: None,
            last_refresh: None,
            last_activity: None,
            declared: None,
            task_class: TASK_CLASS_NONE.to_string(),
            on_bus: None,
            last_inbox_poll: None,
            renew_after: 0,
            resend_after: 0,
            clock_offset: None,
            off_streak: 0,
            last_tool_call: None,
            journal_trouble: None,
            task_ref: None,
            last_task_event: None,
            explicit: None,
            status_sent: None,
            flush_owed: false,
        }
    }
}

impl Health {
    /// Record the transport outcome of a bus call.
    ///
    /// `None` is a link that does not track reachability: the last reading stands, because a
    /// link that cannot tell is not the same thing as a bus that is up (and not the same as one
    /// that is down either).
    pub fn note(&mut self, reachable: Option<bool>, now: i64) {
        match reachable {
            Some(true) => {
                self.last_ok = Some(now);
                if self.unreachable_since.take().is_some() {
                    // the unreachable -> reachable edge: one flush is owed, in journal order
                    self.flush_owed = true;
                }
            }
            // the first failure dates the outage; a later one does not re-date it
            Some(false) if self.unreachable_since.is_none() => self.unreachable_since = Some(now),
            // an outage already recorded, or a link that cannot tell: the record stands
            Some(false) | None => {}
        }
    }

    /// Whether the bus is reachable as far as this record knows.
    pub fn reachable(&self) -> bool {
        self.unreachable_since.is_none()
    }

    /// Take the flush owed by a recovered bus: true at most once per outage.
    pub fn take_flush_owed(&mut self) -> bool {
        std::mem::take(&mut self.flush_owed)
    }

    /// What this host reports as its status (client-api §3 `checkin`).
    ///
    /// A declaration wins: `blocked` and `paused` are things only the agent can know, so the
    /// timer repeats what it declared until the agent says otherwise.
    pub fn status(&self, now: i64) -> Status {
        if let Some(s) = self.declared {
            return s;
        }
        match self.last_activity {
            Some(t) if now - t <= CHECKIN_PERIOD_S => Status::Working,
            _ => Status::Idle,
        }
    }

    /// Take the agent's own declaration. `working`/`idle` clear it — the agent saying it is
    /// working again hands the derivation back to the activity clock rather than pinning it.
    pub fn declare(&mut self, status: Status, task_class: Option<&str>) {
        self.declared = match status {
            Status::Blocked | Status::Paused => Some(status),
            Status::Working | Status::Idle => None,
        };
        if let Some(c) = task_class {
            self.task_class = c.to_string();
        }
    }

    /// A-253: the agent set `state` on `ref_id` itself. Blocked and idle are held as they were set;
    /// working is a task event on that ref, so it ages out under [`TASK_EVENT_WINDOW_S`] as usual.
    pub fn note_explicit(&mut self, state: Status, ref_id: &str, now: i64) {
        match state {
            Status::Working => {
                self.explicit = None;
                self.task_ref = Some(ref_id.to_string());
                self.last_task_event = Some(now);
            }
            Status::Blocked | Status::Idle => self.explicit = Some((state, ref_id.to_string())),
            Status::Paused => {}
        }
    }

    /// A-253: a pickup returned a work message on `txn_hex`.
    pub fn saw_task(&mut self, txn_hex: &str, now: i64) {
        self.explicit = None;
        self.task_ref = Some(txn_hex.to_string());
        self.last_task_event = Some(now);
    }

    /// A-253: the status row the sidecar wants on the bus now. A declaration (blocked/paused)
    /// wins; else `working` on the last task while a task event is under [`TASK_EVENT_WINDOW_S`]
    /// old; else `idle`.
    pub fn wire_status(&self, now: i64, halted: bool) -> (Status, String) {
        if halted {
            return crate::signer::status_row_for(Status::Blocked, "blocked");
        }
        if let Some(e) = &self.explicit {
            return e.clone();
        }
        if let Some(s) = self.declared {
            return crate::signer::status_row_for(s, &self.task_class);
        }
        match (&self.task_ref, self.last_task_event) {
            (Some(r), Some(t)) if now - t <= TASK_EVENT_WINDOW_S => (Status::Working, r.clone()),
            _ => (Status::Idle, String::new()),
        }
    }

    /// A-253: is a status send due for `row`? True when it differs from what was last sent, or a
    /// row is older than its period: [`REFRESH_PERIOD_S`], or [`IDLE_REFRESH_PERIOD_S`] for idle.
    pub fn status_send_due(&self, row: &(Status, String), now: i64) -> bool {
        match &self.status_sent {
            None => true,
            Some((s, r, at)) => {
                let period = if row.0 == Status::Idle {
                    IDLE_REFRESH_PERIOD_S
                } else {
                    REFRESH_PERIOD_S
                };
                (*s, r) != (row.0, &row.1) || now - at >= period
            }
        }
    }

    /// A tool call just arrived: the agent is working (D29's status derivation).
    pub fn saw_activity(&mut self, now: i64) {
        self.last_activity = Some(now);
    }

    fn due(last: Option<i64>, period: i64, now: i64) -> bool {
        last.is_none_or(|t| now - t >= period)
    }

    pub fn checkin_due(&self, now: i64) -> bool {
        Self::due(self.last_checkin, CHECKIN_PERIOD_S, now)
    }

    pub fn refresh_due(&self, now: i64) -> bool {
        Self::due(self.last_refresh, REFRESH_PERIOD_S, now)
    }

    pub fn inbox_poll_due(&self, now: i64) -> bool {
        Self::due(self.last_inbox_poll, INBOX_POLL_PERIOD_S, now)
    }

    /// Take one clock-offset measurement. The latest one is what is used; three in a row past
    /// [`OFFSET_TRUST_S`] mark the clock unknown until a trusted one arrives.
    pub fn note_offset(&mut self, offset: i64) {
        self.clock_offset = Some(offset);
        if offset.abs() > OFFSET_TRUST_S {
            self.off_streak = self.off_streak.saturating_add(1);
        } else {
            self.off_streak = 0;
        }
    }

    /// What the fence and `summary` may say about the clock.
    pub fn clock_view(&self, local: i64) -> crate::ClockView {
        let state = if self.off_streak >= OFFSET_STREAK_UNKNOWN {
            crate::ClockState::Unknown
        } else if self.clock_offset.is_some() {
            crate::ClockState::Measured
        } else {
            crate::ClockState::Unmeasured
        };
        crate::ClockView {
            local,
            offset_s: self.clock_offset,
            state,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_of_any_kind_is_reachable_and_only_the_edge_owes_a_flush() {
        let mut h = Health::default();
        // nothing has failed yet: optimistic, and no flush owed
        assert!(h.reachable());
        assert!(!h.take_flush_owed());

        h.note(Some(false), 100);
        h.note(Some(false), 160); // still out: the outage keeps its original start
        assert!(!h.reachable());
        assert_eq!(h.unreachable_since, Some(100));
        assert!(!h.take_flush_owed());

        h.note(Some(true), 200);
        assert!(h.reachable());
        assert_eq!(h.last_ok, Some(200));
        assert!(h.take_flush_owed(), "the edge owes a flush");
        assert!(!h.take_flush_owed(), "and owes it exactly once");

        // a link that cannot tell leaves the last reading standing
        h.note(None, 300);
        assert!(h.reachable());
        assert_eq!(h.last_ok, Some(200));
    }

    #[test]
    fn status_follows_activity_until_the_agent_declares_otherwise() {
        let mut h = Health::default();
        assert_eq!(h.status(0), Status::Idle);
        h.saw_activity(1_000);
        assert_eq!(h.status(1_000 + CHECKIN_PERIOD_S), Status::Working);
        assert_eq!(h.status(1_000 + CHECKIN_PERIOD_S + 1), Status::Idle);

        h.declare(Status::Blocked, Some("ops"));
        h.saw_activity(2_000);
        assert_eq!(
            h.status(2_000),
            Status::Blocked,
            "a declaration is repeated, not overruled"
        );
        assert_eq!(h.task_class, "ops");

        h.declare(Status::Working, None);
        assert_eq!(
            h.status(2_000),
            Status::Working,
            "and clearing it hands derivation back"
        );
        assert_eq!(h.task_class, "ops", "the class stands until the agent changes it");
    }

    #[test]
    fn three_disagreeing_offsets_in_a_row_make_the_clock_unknown() {
        use crate::ClockState::*;
        let mut h = Health::default();
        assert_eq!(h.clock_view(0).state, Unmeasured);
        h.note_offset(30);
        assert_eq!(h.clock_view(0).state, Measured);
        assert_eq!(h.clock_view(100).now(), 130);
        h.note_offset(90);
        h.note_offset(-90);
        assert_eq!(h.clock_view(0).state, Measured, "two in a row is not three");
        h.note_offset(91);
        assert_eq!(h.clock_view(0).state, Unknown);
        assert_eq!(h.clock_view(100).now(), 100, "an unknown offset is not applied");
        h.note_offset(2);
        assert_eq!(h.clock_view(0).state, Measured, "a trusted measurement clears it");
    }

    #[test]
    fn the_inbox_poll_is_due_once_a_minute() {
        let mut h = Health::default();
        assert!(h.inbox_poll_due(0));
        h.last_inbox_poll = Some(1_000);
        assert!(!h.inbox_poll_due(1_000 + INBOX_POLL_PERIOD_S - 1));
        assert!(h.inbox_poll_due(1_000 + INBOX_POLL_PERIOD_S));
    }

    #[test]
    fn a_period_is_due_when_it_has_never_run_and_again_once_it_elapses() {
        let mut h = Health::default();
        assert!(h.checkin_due(0) && h.refresh_due(0));
        h.last_checkin = Some(1_000);
        h.last_refresh = Some(1_000);
        assert!(!h.checkin_due(1_000 + CHECKIN_PERIOD_S - 1));
        assert!(h.checkin_due(1_000 + CHECKIN_PERIOD_S));
        assert!(!h.refresh_due(1_000 + REFRESH_PERIOD_S - 1));
        assert!(h.refresh_due(1_000 + REFRESH_PERIOD_S));
    }
}
