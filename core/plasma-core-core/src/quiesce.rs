// SPDX-License-Identifier: AGPL-3.0-only

//! A-139 S4 step 3: the bus-side quiesce, as policy. No store, no wire: the bus reads the
//! slot's row and the caller's journal, asks this module, and writes back what it returns.
//!
//! A quiesce holds one slot's backend for a swap window: every op except `info`, `quiesce`
//! and `unquiesce` is answered `store_unavailable` "quiesced" (retry 1 s) until the window
//! ends. Only the switch role may ask, and the bounds below cap what a stolen switch key
//! can do: stall the bus at most 180 s in any rolling 10 minutes.
//!
//! A quiesce belongs to a **session**, named by the driver and bound, at its first quiesce,
//! to one slot and to the caller's key. The first quiesce of a session starts it; later ones
//! (the driver re-asserts every 10 s) extend it. The bounds, all on the bus's own clock:
//!
//! | bound | rule | on breach |
//! |---|---|---|
//! | clamp | a grant ends at most [`CLAMP_S`] after now | clamped |
//! | session cap | a session ends at most [`SESSION_MAX_S`] after its first quiesce | clamped, then ended |
//! | ended | a session that lapsed, hit its cap or was unquiesced never reopens | refused |
//! | sessions | at most [`SESSIONS_PER_WINDOW`] sessions start per rolling [`WINDOW_S`] | refused |
//! | budget | at most [`BUDGET_S`] quiesced seconds per rolling [`WINDOW_S`] | clamped; refused at zero |
//! | one at a time | a slot quiesced by one session refuses another until it ends | refused |
//! | one slot | a session is bound to the slot it started on; naming it for the other is refused | refused |
//! | one per key | a key with a live session may not start another, on either slot | refused |
//!
//! Re-asserts within a session never count as sessions. The journal lives in the store, so
//! the caps survive a restart. Expiry needs no sweeper: a row whose `until` is not after now
//! reads as open.
//!
//! **The clock never runs back.** Every decision runs at `max(now, journal.high_water)`, and
//! every decision, a refusal included, hands back a journal whose `high_water` is that time
//! when it rose. So once the bus has seen a session lapse, a bus clock stepped back cannot
//! revive it. A refusal changes nothing else: no slot row, no session in the journal.
//!
//! **Session ids.** The driver draws a fresh random id per session. An id is remembered while
//! its session still counts in the window (it started in the window or still spends seconds
//! in it). Once it has left the window the id is forgotten, and an id reused after that is a
//! new session under every cap: nothing it could do then is more than a fresh id could.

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

/// The caller's key: the raw Ed25519 public key it signed with, as the bus resolved it at
/// admit. Never taken from the request body.
pub type KeyId = [u8; 32];

/// A backend slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Blue,
    Green,
}

impl Slot {
    pub fn as_str(&self) -> &'static str {
        match self {
            Slot::Blue => "blue",
            Slot::Green => "green",
        }
    }

    /// `None` for anything but the two names: the caller refuses.
    pub fn parse(s: &str) -> Option<Slot> {
        match s {
            "blue" => Some(Slot::Blue),
            "green" => Some(Slot::Green),
            _ => None,
        }
    }
}

/// Who asks: the caller's key (from admit), the slot named, and the session named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Who {
    pub key: KeyId,
    pub slot: Slot,
    pub session: SessionId,
}

/// The slot's quiesce row: the slot it is for, the session and key that hold it, and when it
/// ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub slot: Slot,
    pub session: SessionId,
    pub key: KeyId,
    pub start: i64,
    pub until: i64,
}

impl Row {
    /// The row holds the slot quiesced at `now`.
    pub fn in_force(&self, now: i64) -> bool {
        self.until > now
    }

    fn held_by(&self, who: &Who) -> bool {
        self.session == who.session && self.key == who.key
    }
}

/// Whether the gate holds the slot at `now`. No row is open; so is an expired one.
pub fn gated(row: Option<&Row>, now: i64) -> bool {
    row.is_some_and(|r| r.in_force(now))
}

/// One session in a key's journal: the slot it is bound to, when it started, when it ends
/// (or ended), and whether it is over for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session {
    pub id: SessionId,
    pub slot: Slot,
    pub start: i64,
    pub end: i64,
    /// Unquiesced. A session also ends when `end` passes; the cap is reached that way too,
    /// since no grant runs past `start + SESSION_MAX_S`.
    pub closed: bool,
}

impl Session {
    fn over(&self, now: i64) -> bool {
        self.closed || self.end <= now
    }
}

/// A switch key's recent sessions, oldest first, and the latest bus time a decision for this
/// key ran at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Journal {
    pub high_water: i64,
    pub sessions: Vec<Session>,
}

/// Why a quiesce or unquiesce is refused.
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
    /// Unquiesce of a session this key does not have.
    NotHolder,
    /// The session is bound to the other slot.
    SlotMismatch,
    /// This key already has a live session.
    KeyBusy,
    /// The stored row is for another slot than the one it was read for: fail closed.
    CorruptRow,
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
            Refusal::NotHolder => ("not_found", "unquiesce: no such session for this key", None),
            Refusal::SlotMismatch => ("acl_denied", "quiesce: session is bound to another slot", None),
            Refusal::KeyBusy => ("conflict", "quiesce: this key has a live session", None),
            Refusal::CorruptRow => ("store_unavailable", "quiesce: slot row does not match its slot", None),
        }
    }
}

/// A refusal, and the journal to write back when the decision raised the key's clock (and
/// nothing else in it changed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub why: Refusal,
    pub journal: Option<Journal>,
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

/// The journal without sessions that left the window, at clock `now`.
fn pruned(j: &Journal, now: i64) -> Journal {
    let from = now - WINDOW_S;
    Journal {
        high_water: now,
        sessions: j
            .sessions
            .iter()
            .copied()
            .filter(|s| s.end > from || s.start > from)
            .collect(),
    }
}

/// The decision time: the bus's clock, never behind what this key has already seen.
fn clock(j: &Journal, now: i64) -> i64 {
    now.max(j.high_water)
}

fn refuse<T>(j: &Journal, now: i64, why: Refusal) -> Result<T, Refused> {
    let journal = (now > j.high_water).then(|| Journal {
        high_water: now,
        ..j.clone()
    });
    Err(Refused { why, journal })
}

/// The row read for `slot`, or a refusal when it is for another slot.
fn row_for(row: Option<&Row>, slot: Slot) -> Result<Option<&Row>, Refusal> {
    match row {
        Some(r) if r.slot != slot => Err(Refusal::CorruptRow),
        r => Ok(r),
    }
}

/// Decide a quiesce by `who` asking to run to `until`, against the slot's row and the
/// caller's journal.
pub fn quiesce(row: Option<&Row>, journal: &Journal, who: Who, until: i64, now: i64) -> Result<Grant, Refused> {
    let now = clock(journal, now);
    match decide_quiesce(row, journal, who, until, now) {
        Ok(g) => Ok(g),
        Err(why) => refuse(journal, now, why),
    }
}

fn decide_quiesce(row: Option<&Row>, journal: &Journal, who: Who, until: i64, now: i64) -> Result<Grant, Refusal> {
    let row = row_for(row, who.slot)?;
    if until <= now {
        return Err(Refusal::BadUntil);
    }
    let mut j = pruned(journal, now);
    if let Some(r) = row.filter(|r| r.in_force(now) && !r.held_by(&who)) {
        return Err(Refusal::Busy(r.until));
    }
    let (start, prior_end, started) = match j.sessions.iter().find(|s| s.id == who.session) {
        Some(s) if s.slot != who.slot => return Err(Refusal::SlotMismatch),
        Some(s) if s.over(now) => return Err(Refusal::SessionEnded),
        Some(s) => (s.start, s.end, false),
        None => {
            if j.sessions.iter().any(|s| !s.over(now)) {
                return Err(Refusal::KeyBusy);
            }
            if started_in_window(&j, now) >= SESSIONS_PER_WINDOW {
                return Err(Refusal::SessionCap);
            }
            (now, now, true)
        }
    };
    let left = BUDGET_S - spent(&j, now);
    let end = until
        .min(now + CLAMP_S)
        .min(start + SESSION_MAX_S)
        .min(prior_end + left);
    if started && end <= now {
        return Err(Refusal::Budget);
    }
    // an extension never shortens what was granted; with no budget left it adds nothing
    let end = end.max(prior_end);
    match j.sessions.iter_mut().find(|s| s.id == who.session) {
        Some(s) => s.end = end,
        None => j.sessions.push(Session {
            id: who.session,
            slot: who.slot,
            start,
            end,
            closed: false,
        }),
    }
    let row = Row {
        slot: who.slot,
        session: who.session,
        key: who.key,
        start,
        until: end,
    };
    Ok(Grant {
        row,
        journal: j,
        started,
    })
}

/// What a granted unquiesce writes back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub journal: Journal,
    /// The caller's session holds the slot's row and it is in force: delete it. Another
    /// session's or key's row is never touched, and an expired row is left to read as open.
    pub delete_row: bool,
}

/// Decide an unquiesce by `who`: it ends the session for good and opens the slot if the
/// session holds it. Only a session in the caller's own journal, on the slot named, may be
/// unquiesced. Asked again, it answers the same (the session is already closed).
pub fn unquiesce(row: Option<&Row>, journal: &Journal, who: Who, now: i64) -> Result<Release, Refused> {
    let now = clock(journal, now);
    match decide_unquiesce(row, journal, who, now) {
        Ok(r) => Ok(r),
        Err(why) => refuse(journal, now, why),
    }
}

fn decide_unquiesce(row: Option<&Row>, journal: &Journal, who: Who, now: i64) -> Result<Release, Refusal> {
    let row = row_for(row, who.slot)?;
    let mut j = pruned(journal, now);
    let s = j
        .sessions
        .iter_mut()
        .find(|s| s.id == who.session)
        .ok_or(Refusal::NotHolder)?;
    if s.slot != who.slot {
        return Err(Refusal::SlotMismatch);
    }
    if !s.closed {
        s.closed = true;
        s.end = s.end.min(now);
    }
    let delete_row = row.is_some_and(|r| r.held_by(&who) && r.in_force(now));
    Ok(Release { journal: j, delete_row })
}

// ---- storage (canonical CBOR, int keys) ---------------------------------------------------

fn int(i: i64) -> Value {
    Value::Integer(i.into())
}

fn get<'a>(m: &'a [(Value, Value)], k: i64) -> Option<&'a Value> {
    m.iter().find(|(key, _)| *key == int(k)).map(|(_, v)| v)
}

fn get_int(m: &[(Value, Value)], k: i64) -> Option<i64> {
    get(m, k)
        .and_then(|v| v.as_integer())
        .and_then(|i| i64::try_from(i).ok())
}

fn get_arr<const N: usize>(m: &[(Value, Value)], k: i64) -> Option<[u8; N]> {
    get(m, k)
        .and_then(|v| v.as_bytes())
        .and_then(|b| <[u8; N]>::try_from(b.as_slice()).ok())
}

fn get_slot(m: &[(Value, Value)], k: i64) -> Option<Slot> {
    get(m, k).and_then(|v| v.as_text()).and_then(Slot::parse)
}

fn to_bytes(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).expect("in-memory CBOR write");
    out
}

/// One CBOR item that is all of `b`: trailing bytes are not a record.
fn from_bytes(b: &[u8]) -> Option<Value> {
    let mut r = b;
    let v = ciborium::from_reader::<Value, _>(&mut r).ok()?;
    r.is_empty().then_some(v)
}

fn map_of(v: &Value, len: usize) -> Option<&[(Value, Value)]> {
    let Value::Map(m) = v else { return None };
    (m.len() == len).then_some(m.as_slice())
}

impl Row {
    pub fn encode(&self) -> Vec<u8> {
        to_bytes(&Value::Map(vec![
            (int(1), Value::Bytes(self.session.to_vec())),
            (int(2), int(self.start)),
            (int(3), int(self.until)),
            (int(4), Value::Bytes(self.key.to_vec())),
            (int(5), Value::Text(self.slot.as_str().into())),
        ]))
    }

    /// `None` when the bytes are not a row: the caller fails closed.
    pub fn decode(b: &[u8]) -> Option<Row> {
        let v = from_bytes(b)?;
        let m = map_of(&v, 5)?;
        Some(Row {
            session: get_arr(m, 1)?,
            start: get_int(m, 2)?,
            until: get_int(m, 3)?,
            key: get_arr(m, 4)?,
            slot: get_slot(m, 5)?,
        })
    }
}

impl Journal {
    pub fn encode(&self) -> Vec<u8> {
        let sessions = self
            .sessions
            .iter()
            .map(|s| {
                Value::Map(vec![
                    (int(1), Value::Bytes(s.id.to_vec())),
                    (int(2), int(s.start)),
                    (int(3), int(s.end)),
                    (int(4), Value::Bool(s.closed)),
                    (int(5), Value::Text(s.slot.as_str().into())),
                ])
            })
            .collect();
        to_bytes(&Value::Map(vec![
            (int(1), int(self.high_water)),
            (int(2), Value::Array(sessions)),
        ]))
    }

    /// `None` when the bytes are not a journal: the caller fails closed.
    pub fn decode(b: &[u8]) -> Option<Journal> {
        let v = from_bytes(b)?;
        let m = map_of(&v, 2)?;
        let high_water = get_int(m, 1)?;
        let Value::Array(a) = get(m, 2)? else { return None };
        let sessions = a
            .iter()
            .map(|v| {
                let m = map_of(v, 5)?;
                Some(Session {
                    id: get_arr(m, 1)?,
                    start: get_int(m, 2)?,
                    end: get_int(m, 3)?,
                    closed: get(m, 4)?.as_bool()?,
                    slot: get_slot(m, 5)?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Journal { high_water, sessions })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: KeyId = [7; 32];
    const K2: KeyId = [8; 32];
    const A: SessionId = [1; 16];
    const B: SessionId = [2; 16];

    fn sid(n: u8) -> SessionId {
        [n; 16]
    }

    fn blue(session: SessionId) -> Who {
        Who {
            key: K,
            slot: Slot::Blue,
            session,
        }
    }

    fn green(session: SessionId) -> Who {
        Who {
            key: K,
            slot: Slot::Green,
            session,
        }
    }

    fn why<T: std::fmt::Debug>(r: Result<T, Refused>) -> Refusal {
        r.unwrap_err().why
    }

    fn j0() -> Journal {
        Journal::default()
    }

    /// Run a driver session from `t0`: quiesce, re-assert every 10 s for `secs`, return the
    /// state after the last grant.
    fn hold(row: Option<Row>, j: Journal, who: Who, t0: i64, secs: i64) -> (Row, Journal) {
        let mut g = quiesce(row.as_ref(), &j, who, t0 + CLAMP_S, t0).unwrap();
        let mut t = t0 + 10;
        while t < t0 + secs {
            g = quiesce(Some(&g.row), &g.journal, who, t + CLAMP_S, t).unwrap();
            t += 10;
        }
        (g.row, g.journal)
    }

    /// clamp: a grant never runs more than 30 s past now, whatever is asked.
    #[test]
    fn a_grant_is_clamped_to_30_s() {
        let g = quiesce(None, &j0(), blue(A), 10_000, 100).unwrap();
        assert_eq!(g.row.until, 130);
        assert!(g.started);
        assert_eq!(quiesce(None, &j0(), blue(A), 110, 100).unwrap().row.until, 110);
    }

    /// An until that is not after now is refused, never read as zero-length.
    #[test]
    fn until_must_be_after_now() {
        assert_eq!(why(quiesce(None, &j0(), blue(A), 100, 100)), Refusal::BadUntil);
    }

    /// The gate holds while the row is in force and opens at `until`, with no sweeper.
    #[test]
    fn the_gate_opens_at_until() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        assert!(gated(Some(&g.row), 129));
        assert!(!gated(Some(&g.row), 130));
        assert!(!gated(None, 100));
    }

    /// A grant's row names the slot, session and key it was granted to.
    #[test]
    fn a_grant_binds_slot_session_and_key() {
        let g = quiesce(None, &j0(), green(A), 130, 100).unwrap();
        assert_eq!(
            g.row,
            Row {
                slot: Slot::Green,
                session: A,
                key: K,
                start: 100,
                until: 130
            }
        );
        assert_eq!(g.journal.sessions[0].slot, Slot::Green);
        assert_eq!(g.journal.high_water, 100);
    }

    /// Re-asserts in one session extend it and never count as sessions.
    #[test]
    fn re_asserts_extend_and_do_not_count() {
        let (row, j) = hold(None, j0(), blue(A), 100, 60);
        assert_eq!(j.sessions.len(), 1);
        assert_eq!(row.start, 100);
        assert_eq!(row.until, 150 + CLAMP_S);
    }

    /// session cap: a session ends 120 s after its first quiesce, clamped then refused.
    #[test]
    fn a_session_ends_120_s_after_its_first_quiesce() {
        let (row, j) = hold(None, j0(), blue(A), 100, 110);
        assert_eq!(row.until, 220, "the last grant is clamped to start+120");
        assert_eq!(why(quiesce(Some(&row), &j, blue(A), 250, 220)), Refusal::SessionEnded);
        assert!(!gated(Some(&row), 220), "auto-unquiesce at the cap");
    }

    /// ended: a lapsed session (no re-assert before until) never reopens.
    #[test]
    fn a_lapsed_session_never_reopens() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        assert_eq!(
            why(quiesce(Some(&g.row), &g.journal, blue(A), 160, 130)),
            Refusal::SessionEnded
        );
        assert_eq!(
            why(quiesce(Some(&g.row), &g.journal, blue(A), 170, 140)),
            Refusal::SessionEnded
        );
    }

    /// ended: an unquiesced session never reopens, and the slot is open.
    #[test]
    fn an_unquiesced_session_never_reopens() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        let r = unquiesce(Some(&g.row), &g.journal, blue(A), 105).unwrap();
        assert!(r.delete_row);
        let j = r.journal;
        assert_eq!(j.sessions[0].end, 105);
        assert_eq!(why(quiesce(None, &j, blue(A), 130, 106)), Refusal::SessionEnded);
        let again = unquiesce(None, &j, blue(A), 107).unwrap();
        assert_eq!(again.delete_row, false, "asked again: nothing to open");
        assert_eq!(
            again.journal.sessions, j.sessions,
            "asked again: the session is unchanged"
        );
    }

    /// A closed session stays closed even if the bus clock steps back before the unquiesce.
    #[test]
    fn a_closed_session_stays_closed_if_the_clock_steps_back() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        let j = unquiesce(Some(&g.row), &g.journal, blue(A), 105).unwrap().journal;
        assert_eq!(why(quiesce(None, &j, blue(A), 130, 104)), Refusal::SessionEnded);
    }

    /// RED (review P2): A runs to 130 and is refused as ended at 131; the bus clock then steps
    /// back to 125. The refusal handed back the journal with the clock raised, so the session
    /// stays ended and no extension is granted.
    #[test]
    fn a_lapse_seen_by_a_refusal_survives_a_clock_step_back() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        let r = quiesce(Some(&g.row), &g.journal, blue(A), 161, 131).unwrap_err();
        assert_eq!(r.why, Refusal::SessionEnded);
        let j = r.journal.expect("the refusal raised the clock");
        assert_eq!(j.high_water, 131);
        assert_eq!(j.sessions, g.journal.sessions, "a refusal changes no session");
        let back = quiesce(Some(&g.row), &j, blue(A), 155, 125).unwrap_err();
        assert_eq!(back.why, Refusal::SessionEnded);
        assert_eq!(back.journal, None, "the clock did not rise: nothing to write");
    }

    /// A grant behind the key's clock runs at the clock: an until behind it is refused.
    #[test]
    fn decisions_run_at_the_high_water_clock() {
        let j = Journal {
            high_water: 500,
            sessions: vec![],
        };
        assert_eq!(
            why(quiesce(None, &j, blue(A), 450, 400)),
            Refusal::BadUntil,
            "450 is after 400 but not after 500"
        );
        let g = quiesce(None, &j, blue(A), 10_000, 400).unwrap();
        assert_eq!((g.row.start, g.row.until), (500, 530));
    }

    /// RED (review P1): one session cannot hold both slots. Naming a known session for the
    /// other slot is refused, on quiesce and on unquiesce, and the row is not written.
    #[test]
    fn a_session_is_bound_to_its_slot() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        assert_eq!(
            why(quiesce(None, &g.journal, green(A), 140, 110)),
            Refusal::SlotMismatch
        );
        assert_eq!(why(unquiesce(None, &g.journal, green(A), 110)), Refusal::SlotMismatch);
    }

    /// RED (review SHOULD-3): a key with a live session cannot start a second one, so one key
    /// never holds blue and green at once. Once the first is over, a new one may start.
    #[test]
    fn one_live_session_per_key() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        assert_eq!(why(quiesce(None, &g.journal, green(B), 140, 110)), Refusal::KeyBusy);
        assert_eq!(why(quiesce(None, &g.journal, blue(B), 140, 110)), Refusal::KeyBusy);
        let j = unquiesce(Some(&g.row), &g.journal, blue(A), 111).unwrap().journal;
        assert!(quiesce(None, &j, green(B), 140, 112).is_ok());
    }

    /// RED (review P3): unquiesce needs the session in the caller's own journal. With an
    /// empty journal it is refused, even naming the row's session, and the row stays.
    #[test]
    fn unquiesce_needs_the_session_in_the_callers_journal() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        assert_eq!(why(unquiesce(Some(&g.row), &j0(), blue(A), 101)), Refusal::NotHolder);
        let other = Who { key: K2, ..blue(A) };
        assert_eq!(why(unquiesce(Some(&g.row), &j0(), other, 101)), Refusal::NotHolder);
    }

    /// Another key naming the same session id is someone else: the slot is busy, and its
    /// unquiesce (with its own journal holding that id) never opens the row.
    #[test]
    fn the_same_id_under_another_key_is_another_session() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        let other = Who { key: K2, ..blue(A) };
        assert_eq!(why(quiesce(Some(&g.row), &j0(), other, 140, 110)), Refusal::Busy(130));
        let theirs = quiesce(None, &j0(), other, 105, 100).unwrap().journal;
        let r = unquiesce(Some(&g.row), &theirs, other, 101).unwrap();
        assert!(!r.delete_row);
    }

    /// Unquiesce of an expired row is granted with nothing to open.
    #[test]
    fn unquiesce_of_an_expired_row_opens_nothing() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        let r = unquiesce(Some(&g.row), &g.journal, blue(A), 140).unwrap();
        assert!(!r.delete_row);
        assert!(r.journal.sessions[0].closed);
        assert_eq!(r.journal.sessions[0].end, 130);
    }

    /// A row stored for the other slot is refused on both ops: the bus fails closed.
    #[test]
    fn a_row_for_the_other_slot_fails_closed() {
        let g = quiesce(None, &j0(), green(A), 130, 100).unwrap();
        assert_eq!(
            why(quiesce(Some(&g.row), &g.journal, blue(B), 140, 101)),
            Refusal::CorruptRow
        );
        assert_eq!(
            why(unquiesce(Some(&g.row), &g.journal, blue(A), 101)),
            Refusal::CorruptRow
        );
        assert_eq!(Refusal::CorruptRow.code().0, "store_unavailable");
    }

    /// Unquiesce of a session that never held the slot is refused.
    #[test]
    fn unquiesce_of_a_stranger_is_refused() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        assert_eq!(
            why(unquiesce(Some(&g.row), &g.journal, blue(B), 101)),
            Refusal::NotHolder
        );
    }

    /// An old session's unquiesce closes it but never opens a slot another session holds.
    #[test]
    fn unquiesce_never_opens_another_sessions_row() {
        let g = quiesce(None, &j0(), blue(A), 105, 100).unwrap();
        let g = quiesce(Some(&g.row), &g.journal, blue(B), 140, 110).unwrap();
        let r = unquiesce(Some(&g.row), &g.journal, blue(A), 111).unwrap();
        assert!(!r.delete_row);
    }

    /// A re-assert asking for less than was granted keeps the grant; it never shortens it.
    #[test]
    fn an_extension_never_shortens_the_grant() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        let g = quiesce(Some(&g.row), &g.journal, blue(A), 112, 110).unwrap();
        assert_eq!(g.row.until, 130);
    }

    /// one at a time: a slot held by one session refuses another until it ends.
    #[test]
    fn a_held_slot_refuses_another_session() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        let k2 = Who { key: K2, ..blue(B) };
        assert_eq!(why(quiesce(Some(&g.row), &j0(), k2, 140, 110)), Refusal::Busy(130));
        assert!(
            quiesce(Some(&g.row), &j0(), k2, 160, 130).is_ok(),
            "open once A expires"
        );
    }

    /// sessions: four short sessions start in 10 min; the fifth is refused; the window rolls.
    #[test]
    fn the_fifth_session_in_10_min_is_refused_and_the_window_rolls() {
        let mut j = j0();
        let mut row = None;
        for n in 0..4u8 {
            let t = 100 + i64::from(n) * 40;
            let g = quiesce(row.as_ref(), &j, blue(sid(n + 1)), t + 5, t).unwrap();
            row = Some(g.row);
            j = g.journal;
        }
        assert_eq!(
            why(quiesce(row.as_ref(), &j, blue(sid(9)), 300, 295)),
            Refusal::SessionCap
        );
        // the first started at 100: once it is outside the window a new one may start
        assert_eq!(
            why(quiesce(row.as_ref(), &j, blue(sid(9)), 705, 699)),
            Refusal::SessionCap
        );
        assert!(quiesce(row.as_ref(), &j, blue(sid(9)), 705, 700).is_ok());
    }

    /// budget: 180 quiesced seconds per 10 min. A full session (120) leaves 60: the next is
    /// clamped to what is left, and the one after that is refused.
    #[test]
    fn the_budget_is_180_s_per_10_min() {
        let (row, j) = hold(None, j0(), blue(A), 100, 110);
        assert_eq!(row.until, 220);
        let (row, j) = hold(Some(row), j, blue(B), 230, 60);
        assert_eq!(row.until - row.start, 60, "clamped to the 60 s left");
        assert_eq!(why(quiesce(Some(&row), &j, blue(sid(3)), 340, 310)), Refusal::Budget);
        // at 740 the window starts at 140: A counts 80 s, B 60 s, so 40 s are left
        assert_eq!(quiesce(Some(&row), &j, blue(sid(3)), 760, 740).unwrap().row.until, 760);
    }

    /// RED (review Q11): a session that started before the window but ended inside it still
    /// spends seconds and is still remembered, so its id cannot start afresh.
    #[test]
    fn a_session_straddling_the_window_edge_still_counts() {
        let (row, j) = hold(None, j0(), blue(A), 100, 110);
        assert_eq!(row.until, 220);
        assert_eq!(spent(&pruned(&j, 750), 750), 70, "window from 150: 220 - 150");
        assert_eq!(why(quiesce(Some(&row), &j, blue(A), 780, 750)), Refusal::SessionEnded);
    }

    /// Review P5, the documented rule: once a session has left the window its id is
    /// forgotten, and the id reused is a new session under every cap.
    #[test]
    fn an_id_reused_after_it_left_the_window_is_a_new_session() {
        let (row, j) = hold(None, j0(), blue(A), 100, 110);
        assert_eq!(why(quiesce(Some(&row), &j, blue(A), 840, 819)), Refusal::SessionEnded);
        let g = quiesce(Some(&row), &j, blue(A), 10_000, 820).unwrap();
        assert!(g.started);
        assert_eq!((g.row.start, g.row.until), (820, 850));
        assert_eq!(g.journal.sessions.len(), 1, "the old session is gone");
    }

    /// An unquiesce gives back the unspent seconds of the grant.
    #[test]
    fn an_early_unquiesce_refunds_the_budget() {
        let g = quiesce(None, &j0(), blue(A), 130, 100).unwrap();
        let j = unquiesce(Some(&g.row), &g.journal, blue(A), 102).unwrap().journal;
        assert_eq!(spent(&j, 102), 2);
    }

    /// The caps survive a restart: decisions from stored bytes are the decisions from memory.
    #[test]
    fn the_caps_survive_a_restart() {
        let mut j = j0();
        let mut row = None;
        for n in 0..4u8 {
            let t = 100 + i64::from(n) * 40;
            let g = quiesce(row.as_ref(), &j, green(sid(n + 1)), t + 5, t).unwrap();
            row = Some(Row::decode(&g.row.encode()).unwrap());
            assert_eq!(row, Some(g.row));
            j = Journal::decode(&g.journal.encode()).unwrap();
            assert_eq!(j, g.journal);
        }
        assert_eq!(j.sessions.len(), 4);
        assert_eq!(j.high_water, 220);
        assert_eq!(
            why(quiesce(row.as_ref(), &j, green(sid(9)), 300, 295)),
            Refusal::SessionCap
        );
    }

    /// Bytes that are not a row or a journal decode to None, so the bus fails closed.
    #[test]
    fn garbage_does_not_decode() {
        assert_eq!(Row::decode(b"\x01"), None);
        assert_eq!(Journal::decode(b"\xa0"), None);
        assert_eq!(Journal::decode(b"\x80"), None, "the r1 array shape is not a journal");
        let row = Row {
            slot: Slot::Blue,
            session: A,
            key: K,
            start: 1,
            until: 2,
        };
        let mut short = row.encode();
        short.truncate(short.len() - 1);
        assert_eq!(Row::decode(&short), None);
        let mut m = vec![
            (int(1), Value::Bytes(A.to_vec())),
            (int(2), int(1)),
            (int(3), int(2)),
            (int(4), Value::Bytes(K.to_vec())),
            (int(5), Value::Text("red".into())),
        ];
        assert_eq!(
            Row::decode(&to_bytes(&Value::Map(m.clone()))),
            None,
            "an unknown slot is not a row"
        );
        m[4].1 = Value::Text("blue".into());
        assert_eq!(Row::decode(&to_bytes(&Value::Map(m.clone()))), Some(row));
        m.push((int(6), int(0)));
        assert_eq!(
            Row::decode(&to_bytes(&Value::Map(m))),
            None,
            "an unknown key is not a row"
        );
    }

    /// RED (review P4): a record followed by any further byte is not a record.
    #[test]
    fn trailing_bytes_do_not_decode() {
        let row = Row {
            slot: Slot::Green,
            session: A,
            key: K,
            start: 1,
            until: 2,
        };
        let mut b = row.encode();
        assert_eq!(Row::decode(&b), Some(row));
        b.push(0x00);
        assert_eq!(Row::decode(&b), None);
        let j = quiesce(None, &j0(), blue(A), 130, 100).unwrap().journal;
        let mut b = j.encode();
        assert_eq!(Journal::decode(&b), Some(j));
        b.extend_from_slice(&[0xa0]);
        assert_eq!(Journal::decode(&b), None);
    }

    /// Each refusal has a fixed wire code; only waiting-helps cases would carry a retry.
    #[test]
    fn refusal_codes_are_fixed() {
        assert_eq!(Refusal::SessionCap.code().0, "rate_limited");
        assert_eq!(Refusal::Budget.code().0, "rate_limited");
        assert_eq!(Refusal::SessionEnded.code().0, "acl_denied");
        assert_eq!(Refusal::SlotMismatch.code().0, "acl_denied");
        assert_eq!(Refusal::KeyBusy.code().0, "conflict");
    }

    /// Slot names round-trip, and nothing else parses.
    #[test]
    fn slot_names() {
        for s in [Slot::Blue, Slot::Green] {
            assert_eq!(Slot::parse(s.as_str()), Some(s));
        }
        assert_eq!(Slot::parse("Blue"), None);
        assert_eq!(Slot::parse(""), None);
    }
}
