// SPDX-License-Identifier: AGPL-3.0-only

//! Reservation, persistent-cap, body-bound and expiry rules for topics (A-304, protocol §9.5).
//!
//! Pure functions over plain values: the bus and the sidecars call them, so both sides apply
//! the same numbers. No clock is read here; the caller passes `now` in seconds.

use crate::registry::{EXPIRING_IDLE_SECS, PERSISTENT_PER_AGENT_MAX};

/// A reservation lives at most 72 hours and is consumed by one accept.
pub const RESERVATION_TTL_SECS: u64 = 72 * 3600;
/// At most 3 open reservations per member.
pub const RESERVATIONS_PER_MEMBER_MAX: usize = 3;
/// At most 10 open founding reservations per creator (create_topic and topic_fork together).
pub const FOUNDING_OPEN_MAX: usize = 10;
/// The bus accepts a sender-signed `ts` within 5 minutes of its own time.
pub const CLOCK_SKEW_SECS: u64 = 300;
/// Grace after `topic_expire` is posted, during which a member may dispute it.
pub const EXPIRY_GRACE_SECS: u64 = 3600;
/// Envelope overhead allowed on top of 4 bytes per character of the cap.
pub const ENVELOPE_OVERHEAD_BYTES: u64 = 1024;

/// Refusal codes, as §15 spells them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refuse {
    NoReservation,
    ReservationExpired,
    ReservationLimit,
    PersistentCap,
    BodyTooLong,
    TopicExpired,
    ExpiryDisputed,
}

impl Refuse {
    pub fn code(self) -> &'static str {
        match self {
            Refuse::NoReservation => "no_reservation",
            Refuse::ReservationExpired => "reservation_expired",
            Refuse::ReservationLimit => "reservation_limit",
            Refuse::PersistentCap => "persistent_cap",
            Refuse::BodyTooLong => "body_too_long",
            Refuse::TopicExpired => "topic_expired",
            Refuse::ExpiryDisputed => "expiry_disputed",
        }
    }
}

/// One open reservation: `holder` expects `invitee`; it is consumed by one accept.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Reservation {
    pub id: [u8; 16],
    pub holder: String,
    pub invitee: String,
    pub created: u64,
    pub founding: bool,
}

impl Reservation {
    pub fn expires(&self) -> u64 {
        self.created + RESERVATION_TTL_SECS
    }
}

/// The open reservations of one topic.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct Reservations {
    open: Vec<Reservation>,
}

impl Reservations {
    /// Drop reservations past their life; expired ones are never counted.
    fn live(&self, now: u64) -> impl Iterator<Item = &Reservation> {
        self.open.iter().filter(move |r| now < r.expires())
    }

    /// Reserve a seat. `holder` may hold 3 open; a creator may hold 10 open founding seats.
    pub fn expect(&mut self, r: Reservation, now: u64) -> Result<(), Refuse> {
        self.open.retain(|x| now < x.expires());
        let held = self.live(now).filter(|x| x.holder == r.holder).count();
        if r.founding {
            let f = self.live(now).filter(|x| x.holder == r.holder && x.founding).count();
            if f >= FOUNDING_OPEN_MAX {
                return Err(Refuse::ReservationLimit);
            }
        } else if held >= RESERVATIONS_PER_MEMBER_MAX {
            return Err(Refuse::ReservationLimit);
        }
        self.open.push(r);
        Ok(())
    }

    /// An accept consumes the reservation that names `invitee`; none, or a stale one, refuses.
    pub fn accept(&mut self, id: &[u8; 16], invitee: &str, now: u64) -> Result<Reservation, Refuse> {
        let Some(i) = self.open.iter().position(|r| &r.id == id && r.invitee == invitee) else {
            return Err(Refuse::NoReservation);
        };
        if now >= self.open[i].expires() {
            self.open.remove(i);
            return Err(Refuse::ReservationExpired);
        }
        Ok(self.open.remove(i))
    }

    pub fn open_count(&self, now: u64) -> usize {
        self.live(now).count()
    }
}

/// The persistent-topic cap: an agent already in 5 may not take a 6th.
pub fn check_persistent_cap(current_persistent: usize) -> Result<(), Refuse> {
    if current_persistent >= PERSISTENT_PER_AGENT_MAX {
        Err(Refuse::PersistentCap)
    } else {
        Ok(())
    }
}

/// The most bytes a sealed body may be for a topic with this character cap.
pub fn max_sealed_bytes(body_cap: u64) -> u64 {
    body_cap.saturating_mul(4).saturating_add(ENVELOPE_OVERHEAD_BYTES)
}

/// The bus bounds bytes only; the sidecars count characters.
pub fn check_sealed_len(sealed_len: u64, body_cap: u64) -> Result<(), Refuse> {
    if sealed_len > max_sealed_bytes(body_cap) {
        Err(Refuse::BodyTooLong)
    } else {
        Ok(())
    }
}

/// Sender side: a body is within the cap when it has at most `body_cap` Unicode characters.
pub fn check_chars(body: &str, body_cap: u64) -> Result<(), Refuse> {
    if body.chars().count() as u64 > body_cap {
        Err(Refuse::BodyTooLong)
    } else {
        Ok(())
    }
}

/// A signed `ts` is usable when within 5 minutes of the bus clock.
pub fn ts_within_skew(ts: u64, bus_now: u64) -> bool {
    ts.abs_diff(bus_now) <= CLOCK_SKEW_SECS
}

/// An expiring topic is due when 7 days have passed since its last published message
/// (its signed `ts`, or its creation when none). Only a published message resets this.
pub fn expiry_due(last_published_ts: u64, now: u64) -> bool {
    now >= last_published_ts.saturating_add(EXPIRING_IDLE_SECS as u64)
}

/// Where an expiry stands after `topic_expire` was posted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryState {
    /// The 1 hour grace has not passed.
    Grace,
    /// A member holds a message newer than the one that set the clock: refused (`expiry_disputed`).
    Disputed,
    /// Delete the topic: crypto-shred the keys, drop bodies, wraps and reservations, one ledger record.
    Delete,
}

/// A dispute by a member with a later message wins at any time before the delete; otherwise the
/// delete runs once the grace has passed.
pub fn expiry_state(posted: u64, now: u64, clock_ts: u64, newest_member_ts: Option<u64>) -> ExpiryState {
    if newest_member_ts.is_some_and(|t| t > clock_ts) {
        ExpiryState::Disputed
    } else if now < posted.saturating_add(EXPIRY_GRACE_SECS) {
        ExpiryState::Grace
    } else {
        ExpiryState::Delete
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn res(n: u8, holder: &str, invitee: &str, created: u64, founding: bool) -> Reservation {
        Reservation {
            id: [n; 16],
            holder: holder.into(),
            invitee: invitee.into(),
            created,
            founding,
        }
    }

    #[test]
    fn member_holds_three_open_and_expiry_frees_a_seat() {
        let mut r = Reservations::default();
        for n in 0..3 {
            r.expect(res(n, "a", "x", 100, false), 100).unwrap();
        }
        assert_eq!(
            r.expect(res(9, "a", "y", 100, false), 100),
            Err(Refuse::ReservationLimit)
        );
        r.expect(res(9, "b", "y", 100, false), 100).unwrap();
        // 72 h later the old three are gone
        r.expect(
            res(10, "a", "y", 100 + RESERVATION_TTL_SECS, false),
            100 + RESERVATION_TTL_SECS,
        )
        .unwrap();
        assert_eq!(r.open_count(100 + RESERVATION_TTL_SECS), 1);
    }

    #[test]
    fn founding_allows_ten_per_creator() {
        let mut r = Reservations::default();
        for n in 0..10 {
            r.expect(res(n, "c", "x", 0, true), 0).unwrap();
        }
        assert_eq!(r.expect(res(11, "c", "x", 0, true), 0), Err(Refuse::ReservationLimit));
    }

    #[test]
    fn accept_consumes_once_and_checks_the_invitee() {
        let mut r = Reservations::default();
        r.expect(res(1, "a", "x", 0, false), 0).unwrap();
        assert_eq!(r.accept(&[1; 16], "z", 10), Err(Refuse::NoReservation));
        assert!(r.accept(&[1; 16], "x", 10).is_ok());
        assert_eq!(r.accept(&[1; 16], "x", 11), Err(Refuse::NoReservation));
        r.expect(res(2, "a", "x", 0, false), 0).unwrap();
        assert_eq!(
            r.accept(&[2; 16], "x", RESERVATION_TTL_SECS),
            Err(Refuse::ReservationExpired)
        );
        assert_eq!(
            r.accept(&[2; 16], "x", RESERVATION_TTL_SECS),
            Err(Refuse::NoReservation)
        );
    }

    #[test]
    fn persistent_cap_is_five() {
        assert!(check_persistent_cap(4).is_ok());
        assert_eq!(check_persistent_cap(5), Err(Refuse::PersistentCap));
    }

    #[test]
    fn body_bounds() {
        assert_eq!(max_sealed_bytes(140), 560 + 1024);
        assert!(check_sealed_len(1584, 140).is_ok());
        assert_eq!(check_sealed_len(1585, 140), Err(Refuse::BodyTooLong));
        assert!(check_chars(&"é".repeat(140), 140).is_ok());
        assert_eq!(check_chars(&"é".repeat(141), 140), Err(Refuse::BodyTooLong));
    }

    #[test]
    fn clock_and_expiry() {
        assert!(ts_within_skew(1000, 1300) && !ts_within_skew(1000, 1301));
        assert!(!expiry_due(0, EXPIRING_IDLE_SECS as u64 - 1));
        assert!(expiry_due(0, EXPIRING_IDLE_SECS as u64));
        assert_eq!(expiry_state(100, 100, 0, None), ExpiryState::Grace);
        assert_eq!(expiry_state(100, 100 + EXPIRY_GRACE_SECS, 0, None), ExpiryState::Delete);
        assert_eq!(
            expiry_state(100, 100 + EXPIRY_GRACE_SECS, 0, Some(5)),
            ExpiryState::Disputed
        );
        assert_eq!(
            expiry_state(100, 100 + EXPIRY_GRACE_SECS, 5, Some(5)),
            ExpiryState::Delete
        );
        for r in [Refuse::NoReservation, Refuse::PersistentCap, Refuse::BodyTooLong] {
            assert!(!r.code().is_empty());
        }
    }
}
