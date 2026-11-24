// SPDX-License-Identifier: AGPL-3.0-only

//! A-139 S4 step 3: the bus-side quiesce, as policy. No store, no wire: the bus reads the
//! slot's row and the caller's journal, asks this module, and writes back what it returns. A
//! refusal returns nothing to write.
//!
//! A quiesce holds one slot's backend for a swap window: every op except `info`, `quiesce`
//! and `unquiesce` is answered `store_unavailable` "quiesced" (retry 1 s) until the window
//! ends. Only the switch role may ask, and the bounds below cap what a stolen switch key
//! can do: stall the bus at most 180 s in any rolling 10 minutes.
//!
//! A quiesce belongs to a **session**, named by the driver. The first quiesce of a session
//! starts it; later ones (the driver re-asserts every 10 s) extend it. The bounds, all on the
//! bus's own clock:
//!
//! | bound | rule | on breach |
//! |---|---|---|
//! | clamp | a grant ends at most [`CLAMP_S`] after now | clamped |
//! | session cap | a session ends at most [`SESSION_MAX_S`] after its first quiesce | clamped, then ended |
//! | ended | a session that lapsed, hit its cap or was unquiesced never reopens | refused |
//! | sessions | at most [`SESSIONS_PER_WINDOW`] sessions start per rolling [`WINDOW_S`] | refused |
//! | budget | at most [`BUDGET_S`] quiesced seconds per rolling [`WINDOW_S`] | clamped; refused at zero |
//! | one at a time | a slot quiesced by one session refuses another until it ends | refused |
//!
//! Re-asserts within a session never count as sessions. The journal lives in the store, so
//! the caps survive a restart. Expiry needs no sweeper: a row whose `until` is not after now
//! reads as open.

use ciborium::Value;

/// The longest one grant runs past now.
pub const CLAMP_S: i64 = 30;
/// The longest a session runs, from its first quiesce.
pub const SESSION_MAX_S: i64 = 120;
/// The rolling window the session count and the budget are measured over.
pub const WINDOW_S: i64 = 600;
/// Sessions that may start per window, per key.
pub const SESSIONS_PER_WINDOW: usize = 4;
/// Quiesced seconds per window, per key.
pub const BUDGET_S: i64 = 180;
/// How long the driver waits, from the answer, for in-flight requests to drain.
pub const DRAIN_MS: u64 = 2000;

/// A session id, chosen by the driver.
pub type SessionId = [u8; 16];

/// The slot's quiesce row: the session that holds it and when it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub session: SessionId,
    pub start: i64,
    pub until: i64,
}

impl Row {
    /// The row holds the slot quiesced at `now`.
    pub fn in_force(&self, now: i64) -> bool {
        self.until > now
    }
}

/// Whether the gate holds the slot at `now`. No row is open; so is an expired one.
pub fn gated(row: Option<&Row>, now: i64) -> bool {
    row.is_some_and(|r| r.in_force(now))
}

/// One session in a key's journal: when it started, when it ends (or ended), and whether it
/// is over for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session {
    pub id: SessionId,
    pub start: i64,
    pub end: i64,
    /// Unquiesced. A session also ends when `end` passes; the cap is reached that way too,
    /// since no grant runs past `start + SESSION_MAX_S`.
    pub closed: bool,
}

impl Session {
    fn over(&self, now: i64) -> bool {
        // `closed` also holds if the bus clock steps back past the unquiesce
        self.closed || self.end <= now
    }
}

/// A switch key's recent sessions, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Journal {
    pub sessions: Vec<Session>,
}

/// Why a quiesce or unquiesce is refused. Nothing is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `until` is not after now.
    BadUntil,
    /// The session lapsed, reached its cap or was unquiesced: it never reopens.
    SessionEnded,
    /// [`SESSIONS_PER_WINDOW`] sessions already started in the window.
    SessionCap,
    /// No quiesced seconds left in the window.
    Budget,
    /// Another session holds the slot until the given time.
    Busy(i64),
    /// Unquiesce of a session that does not hold the slot.
    NotHolder,
}

impl Refusal {
    /// The wire code and detail. `retry_after` is set only where waiting helps.
    pub fn code(&self) -> (&'static str, &'static str, Option<u64>) {
        match self {
            Refusal::BadUntil => ("bad_request", "quiesce: until is not after now", None),
            Refusal::SessionEnded => ("acl_denied", "quiesce: session ended", None),
            Refusal::SessionCap => ("rate_limited", "quiesce: session cap per 10 min", None),
            Refusal::Budget => ("rate_limited", "quiesce: quiesced-time budget per 10 min", None),
            Refusal::Busy(_) => ("conflict", "quiesce: another session holds the slot", None),
            Refusal::NotHolder => ("not_found", "unquiesce: session does not hold the slot", None),
        }
    }
}

/// What a granted quiesce writes back and answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub row: Row,
    pub journal: Journal,
    /// The first quiesce of its session.
    pub started: bool,
}

/// The quiesced seconds the journal spends inside the window ending at `now`, counting
/// granted time still to run.
fn spent(j: &Journal, now: i64) -> i64 {
    let from = now - WINDOW_S;
    j.sessions.iter().map(|s| (s.end - s.start.max(from)).max(0)).sum()
}

/// Sessions that started inside the window ending at `now`.
fn started_in_window(j: &Journal, now: i64) -> usize {
    j.sessions.iter().filter(|s| s.start > now - WINDOW_S).count()
}

/// The journal without sessions that left the window.
fn pruned(j: &Journal, now: i64) -> Journal {
    let from = now - WINDOW_S;
    Journal {
        sessions: j.sessions.iter().copied().filter(|s| s.end > from || s.start > from).collect(),
    }
}

/// Decide a quiesce of `session` asking to run to `until`, against the slot's row and the
/// caller's journal.
pub fn quiesce(row: Option<&Row>, journal: &Journal, session: SessionId, until: i64, now: i64) -> Result<Grant, Refusal> {
    if until <= now {
        return Err(Refusal::BadUntil);
    }
    let mut j = pruned(journal, now);
    if let Some(r) = row.filter(|r| r.in_force(now) && r.session != session) {
        return Err(Refusal::Busy(r.until));
    }
    let (start, prior_end, started) = match j.sessions.iter().find(|s| s.id == session) {
        Some(s) if s.over(now) => return Err(Refusal::SessionEnded),
        Some(s) => (s.start, s.end, false),
        None => {
            if started_in_window(&j, now) >= SESSIONS_PER_WINDOW {
                return Err(Refusal::SessionCap);
            }
            (now, now, true)
        }
    };
    let left = BUDGET_S - spent(&j, now);
    let end = until.min(now + CLAMP_S).min(start + SESSION_MAX_S).min(prior_end + left);
    if started && end <= now {
        return Err(Refusal::Budget);
    }
    // an extension never shortens what was granted; with no budget left it adds nothing
    let end = end.max(prior_end);
    match j.sessions.iter_mut().find(|s| s.id == session) {
        Some(s) => s.end = end,
        None => j.sessions.push(Session { id: session, start, end, closed: false }),
    }
    Ok(Grant { row: Row { session, start, until: end }, journal: j, started })
}

/// What a granted unquiesce writes back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub journal: Journal,
    /// The session holds the slot's row: delete it. Another session's row is never touched.
    pub delete_row: bool,
}

/// Decide an unquiesce of `session`: it ends the session for good and opens the slot if the
/// session holds it. Asked again, it answers the same (the session is already closed).
pub fn unquiesce(row: Option<&Row>, journal: &Journal, session: SessionId, now: i64) -> Result<Release, Refusal> {
    let mut j = pruned(journal, now);
    let delete_row = row.is_some_and(|r| r.session == session);
    match j.sessions.iter_mut().find(|s| s.id == session) {
        Some(s) if !s.closed => {
            s.closed = true;
            s.end = s.end.min(now);
        }
        Some(_) => {}
        None if delete_row => {}
        None => return Err(Refusal::NotHolder),
    }
    Ok(Release { journal: j, delete_row })
}

// ---- storage (canonical CBOR, int keys) ---------------------------------------------------

fn int(i: i64) -> Value {
    Value::Integer(i.into())
}

fn get_int(m: &[(Value, Value)], k: i64) -> Option<i64> {
    m.iter()
        .find(|(key, _)| *key == int(k))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| i64::try_from(i).ok())
}

fn get_id(m: &[(Value, Value)], k: i64) -> Option<SessionId> {
    m.iter()
        .find(|(key, _)| *key == int(k))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| SessionId::try_from(b.as_slice()).ok())
}

fn to_bytes(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).expect("in-memory CBOR write");
    out
}

impl Row {
    pub fn encode(&self) -> Vec<u8> {
        to_bytes(&Value::Map(vec![
            (int(1), Value::Bytes(self.session.to_vec())),
            (int(2), int(self.start)),
            (int(3), int(self.until)),
        ]))
    }

    /// `None` when the bytes are not a row: the caller fails closed.
    pub fn decode(b: &[u8]) -> Option<Row> {
        let Value::Map(m) = ciborium::from_reader::<Value, _>(b).ok()? else {
            return None;
        };
        (m.len() == 3).then_some(())?;
        Some(Row { session: get_id(&m, 1)?, start: get_int(&m, 2)?, until: get_int(&m, 3)? })
    }
}

impl Journal {
    pub fn encode(&self) -> Vec<u8> {
        to_bytes(&Value::Array(
            self.sessions
                .iter()
                .map(|s| {
                    Value::Map(vec![
                        (int(1), Value::Bytes(s.id.to_vec())),
                        (int(2), int(s.start)),
                        (int(3), int(s.end)),
                        (int(4), Value::Bool(s.closed)),
                    ])
                })
                .collect(),
        ))
    }

    /// `None` when the bytes are not a journal: the caller fails closed.
    pub fn decode(b: &[u8]) -> Option<Journal> {
        let Value::Array(a) = ciborium::from_reader::<Value, _>(b).ok()? else {
            return None;
        };
        let sessions = a
            .iter()
            .map(|v| {
                let Value::Map(m) = v else { return None };
                let closed = m.iter().find(|(k, _)| *k == int(4)).and_then(|(_, v)| v.as_bool())?;
                (m.len() == 4).then_some(())?;
                Some(Session { id: get_id(m, 1)?, start: get_int(m, 2)?, end: get_int(m, 3)?, closed })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Journal { sessions })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: SessionId = [1; 16];
    const B: SessionId = [2; 16];

    fn sid(n: u8) -> SessionId {
        [n; 16]
    }

    /// Run a driver session from `t0`: quiesce, re-assert every 10 s for `secs`, return the
    /// state after the last grant.
    fn hold(row: Option<Row>, j: Journal, s: SessionId, t0: i64, secs: i64) -> (Row, Journal) {
        let mut g = quiesce(row.as_ref(), &j, s, t0 + CLAMP_S, t0).unwrap();
        let mut t = t0 + 10;
        while t < t0 + secs {
            g = quiesce(Some(&g.row), &g.journal, s, t + CLAMP_S, t).unwrap();
            t += 10;
        }
        (g.row, g.journal)
    }

    /// clamp: a grant never runs more than 30 s past now, whatever is asked.
    #[test]
    fn a_grant_is_clamped_to_30_s() {
        let g = quiesce(None, &Journal::default(), A, 10_000, 100).unwrap();
        assert_eq!(g.row.until, 130);
        assert!(g.started);
        assert_eq!(quiesce(None, &Journal::default(), A, 110, 100).unwrap().row.until, 110);
    }

    /// An until that is not after now is refused, never read as zero-length.
    #[test]
    fn until_must_be_after_now() {
        assert_eq!(quiesce(None, &Journal::default(), A, 100, 100), Err(Refusal::BadUntil));
    }

    /// The gate holds while the row is in force and opens at `until`, with no sweeper.
    #[test]
    fn the_gate_opens_at_until() {
        let g = quiesce(None, &Journal::default(), A, 130, 100).unwrap();
        assert!(gated(Some(&g.row), 129));
        assert!(!gated(Some(&g.row), 130));
        assert!(!gated(None, 100));
    }

    /// Re-asserts in one session extend it and never count as sessions.
    #[test]
    fn re_asserts_extend_and_do_not_count() {
        let (row, j) = hold(None, Journal::default(), A, 100, 60);
        assert_eq!(j.sessions.len(), 1);
        assert_eq!(row.start, 100);
        assert_eq!(row.until, 150 + CLAMP_S);
    }

    /// session cap: a session ends 120 s after its first quiesce, clamped then refused.
    #[test]
    fn a_session_ends_120_s_after_its_first_quiesce() {
        let (row, j) = hold(None, Journal::default(), A, 100, 110);
        assert_eq!(row.until, 220, "the last grant is clamped to start+120");
        assert_eq!(quiesce(Some(&row), &j, A, 250, 220), Err(Refusal::SessionEnded));
        assert!(!gated(Some(&row), 220), "auto-unquiesce at the cap");
    }

    /// ended: a lapsed session (no re-assert before until) never reopens.
    #[test]
    fn a_lapsed_session_never_reopens() {
        let g = quiesce(None, &Journal::default(), A, 130, 100).unwrap();
        assert_eq!(quiesce(Some(&g.row), &g.journal, A, 160, 130), Err(Refusal::SessionEnded));
        assert_eq!(quiesce(Some(&g.row), &g.journal, A, 170, 140), Err(Refusal::SessionEnded));
    }

    /// ended: an unquiesced session never reopens, and the slot is open.
    #[test]
    fn an_unquiesced_session_never_reopens() {
        let g = quiesce(None, &Journal::default(), A, 130, 100).unwrap();
        let r = unquiesce(Some(&g.row), &g.journal, A, 105).unwrap();
        assert!(r.delete_row);
        let j = r.journal;
        assert_eq!(j.sessions[0].end, 105);
        assert_eq!(quiesce(None, &j, A, 130, 106), Err(Refusal::SessionEnded));
        let again = unquiesce(None, &j, A, 107).unwrap();
        assert_eq!((again.journal, again.delete_row), (j, false), "asked again: same answer");
    }

    /// A closed session stays closed even if the bus clock steps back before the unquiesce.
    #[test]
    fn a_closed_session_stays_closed_if_the_clock_steps_back() {
        let g = quiesce(None, &Journal::default(), A, 130, 100).unwrap();
        let j = unquiesce(Some(&g.row), &g.journal, A, 105).unwrap().journal;
        assert_eq!(quiesce(None, &j, A, 130, 104), Err(Refusal::SessionEnded));
    }

    /// Unquiesce of a session that never held the slot is refused.
    #[test]
    fn unquiesce_of_a_stranger_is_refused() {
        let g = quiesce(None, &Journal::default(), A, 130, 100).unwrap();
        assert_eq!(unquiesce(Some(&g.row), &g.journal, B, 101), Err(Refusal::NotHolder));
    }

    /// An old session's unquiesce closes it but never opens a slot another session holds.
    #[test]
    fn unquiesce_never_opens_another_sessions_row() {
        let g = quiesce(None, &Journal::default(), A, 105, 100).unwrap();
        let g = quiesce(Some(&g.row), &g.journal, B, 140, 110).unwrap();
        let r = unquiesce(Some(&g.row), &g.journal, A, 111).unwrap();
        assert!(!r.delete_row);
    }

    /// A re-assert asking for less than was granted keeps the grant; it never shortens it.
    #[test]
    fn an_extension_never_shortens_the_grant() {
        let g = quiesce(None, &Journal::default(), A, 130, 100).unwrap();
        let g = quiesce(Some(&g.row), &g.journal, A, 112, 110).unwrap();
        assert_eq!(g.row.until, 130);
    }

    /// one at a time: a slot held by one session refuses another until it ends.
    #[test]
    fn a_held_slot_refuses_another_session() {
        let g = quiesce(None, &Journal::default(), A, 130, 100).unwrap();
        assert_eq!(quiesce(Some(&g.row), &g.journal, B, 140, 110), Err(Refusal::Busy(130)));
        assert!(quiesce(Some(&g.row), &g.journal, B, 160, 130).is_ok(), "open once A expires");
    }

    /// sessions: four short sessions start in 10 min; the fifth is refused; the window rolls.
    #[test]
    fn the_fifth_session_in_10_min_is_refused_and_the_window_rolls() {
        let mut j = Journal::default();
        let mut row = None;
        for n in 0..4u8 {
            let t = 100 + i64::from(n) * 40;
            let g = quiesce(row.as_ref(), &j, sid(n + 1), t + 5, t).unwrap();
            row = Some(g.row);
            j = g.journal;
        }
        assert_eq!(quiesce(row.as_ref(), &j, sid(9), 300, 295), Err(Refusal::SessionCap));
        // the first started at 100: once it is outside the window a new one may start
        assert_eq!(quiesce(row.as_ref(), &j, sid(9), 705, 699), Err(Refusal::SessionCap));
        assert!(quiesce(row.as_ref(), &j, sid(9), 705, 700).is_ok());
    }

    /// budget: 180 quiesced seconds per 10 min. A full session (120) leaves 60: the next is
    /// clamped to what is left, and the one after that is refused.
    #[test]
    fn the_budget_is_180_s_per_10_min() {
        let (row, j) = hold(None, Journal::default(), A, 100, 110);
        assert_eq!(row.until, 220);
        let (row, j) = hold(Some(row), j, B, 230, 60);
        assert_eq!(row.until - row.start, 60, "clamped to the 60 s left");
        assert_eq!(quiesce(Some(&row), &j, sid(3), 340, 310), Err(Refusal::Budget));
        // at 740 the window starts at 140: A counts 80 s, B 60 s, so 40 s are left
        assert_eq!(quiesce(Some(&row), &j, sid(3), 760, 740).unwrap().row.until, 760);
    }

    /// An unquiesce gives back the unspent seconds of the grant.
    #[test]
    fn an_early_unquiesce_refunds_the_budget() {
        let g = quiesce(None, &Journal::default(), A, 130, 100).unwrap();
        let j = unquiesce(Some(&g.row), &g.journal, A, 102).unwrap().journal;
        assert_eq!(spent(&j, 102), 2);
    }

    /// The caps survive a restart: decisions from stored bytes are the decisions from memory.
    #[test]
    fn the_caps_survive_a_restart() {
        let mut j = Journal::default();
        let mut row = None;
        for n in 0..4u8 {
            let t = 100 + i64::from(n) * 40;
            let g = quiesce(row.as_ref(), &j, sid(n + 1), t + 5, t).unwrap();
            row = Some(Row::decode(&g.row.encode()).unwrap());
            j = Journal::decode(&g.journal.encode()).unwrap();
        }
        assert_eq!(j.sessions.len(), 4);
        assert_eq!(quiesce(row.as_ref(), &j, sid(9), 300, 295), Err(Refusal::SessionCap));
    }

    /// Bytes that are not a row or a journal decode to None, so the bus fails closed.
    #[test]
    fn garbage_does_not_decode() {
        assert_eq!(Row::decode(b"\x01"), None);
        assert_eq!(Journal::decode(b"\xa0"), None);
        let mut short = Row { session: A, start: 1, until: 2 }.encode();
        short.truncate(short.len() - 1);
        assert_eq!(Row::decode(&short), None);
        let extra = to_bytes(&Value::Map(vec![
            (int(1), Value::Bytes(A.to_vec())),
            (int(2), int(1)),
            (int(3), int(2)),
            (int(4), int(0)),
        ]));
        assert_eq!(Row::decode(&extra), None, "an unknown key is not a row");
    }

    /// Each refusal has a fixed wire code; only waiting-helps cases would carry a retry.
    #[test]
    fn refusal_codes_are_fixed() {
        assert_eq!(Refusal::SessionCap.code().0, "rate_limited");
        assert_eq!(Refusal::Budget.code().0, "rate_limited");
        assert_eq!(Refusal::SessionEnded.code().0, "acl_denied");
    }
}
