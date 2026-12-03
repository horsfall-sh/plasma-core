// SPDX-License-Identifier: AGPL-3.0-only

//! Streams and batons: one engine connection per baton, and a baton that cannot be borrowed.
//!
//! A baton *is* a stream, and on this path a stream can hold an open transaction — so a stolen
//! baton would be a stolen transaction. Three properties keep that from being cheap:
//!
//! * it is 32 random bytes from the OS, not a counter or a hash of anything;
//! * it is bound to the identity the JWT proved, and a baton presented by another identity is
//!   refused rather than resumed;
//! * it rotates on every response, so a baton seen once is already retired.
//!
//! A stream is *taken out* of the table while a request uses it, which is also the mutual
//! exclusion: a second request naming the same baton finds nothing, as it should — the client
//! drives one request at a time per connection.
//!
//! An idle stream is closed with a `ROLLBACK`, because the alternative is a held write lock and a
//! transaction nobody is going to finish.

use crate::auth::Identity;
use std::collections::HashMap;
use std::time::Instant;

/// One stream: an engine connection, who owns it, and when it was last used.
pub struct Stream {
    pub conn: turso::Connection,
    pub identity: Identity,
    /// The opener's `slot` claim: a baton is owned by (identity, slot).
    pub slot: Option<String>,
    /// Set by a fence refusal: nothing more runs on this stream.
    pub fenced: std::cell::Cell<bool>,
    /// The open transaction was begun by a slot that is not the active writer: it is deferred and
    /// nothing in it may take the write lock.
    pub read_only: std::cell::Cell<bool>,
    /// The open transaction moved the fence row: only `COMMIT` or `ROLLBACK` may follow.
    pub advanced: std::cell::Cell<bool>,
    pub last_used: Instant,
}

/// Why a baton was not honoured. The message is deliberately the same for every case: an attacker
/// probing batons learns nothing from it, and the server's log carries the detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatonError {
    /// No such stream: never issued, retired by rotation, expired, or another identity's.
    Unknown,
    /// This server is already holding as many streams as it will hold.
    TooMany,
}

impl BatonError {
    pub fn message(self) -> &'static str {
        match self {
            BatonError::Unknown => "unknown or expired stream",
            BatonError::TooMany => "too many open streams",
        }
    }
}

pub struct Streams {
    live: HashMap<String, Stream>,
    max: usize,
}

impl Streams {
    pub fn new(max: usize) -> Streams {
        Streams {
            live: HashMap::new(),
            max,
        }
    }

    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Whether another stream would exceed the table's bound. Checked *before* a statement runs,
    /// so a request that cannot be parked is refused rather than executed and then dropped.
    pub fn is_full(&self) -> bool {
        self.live.len() >= self.max
    }

    /// A fresh baton: 32 bytes from the OS, base64url, with no structure to guess.
    fn mint() -> String {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).expect("the OS must provide randomness");
        crate::b64url_encode(&raw)
    }

    /// Hold a stream and return the baton that names it. The caller keeps the baton secret.
    pub fn park(&mut self, stream: Stream) -> Result<String, BatonError> {
        if self.live.len() >= self.max {
            return Err(BatonError::TooMany);
        }
        let baton = Self::mint();
        self.live.insert(baton.clone(), stream);
        Ok(baton)
    }

    /// Take the stream a baton names, for exclusive use by this request.
    ///
    /// The identity must match the one the stream was opened for. The baton is removed either way:
    /// a presented baton is spent, so a replay of it finds nothing.
    pub fn take(&mut self, baton: &str, identity: &Identity, slot: Option<&str>) -> Result<Stream, BatonError> {
        let stream = self.live.remove(baton).ok_or(BatonError::Unknown)?;
        if &stream.identity != identity || stream.slot.as_deref() != slot {
            // Rolled back here and not put back, because a baton that has reached another
            // identity is not one to keep serving — and the holder must not be left with a write
            // lock held by a stream nobody can name any more. (S15: this is the rollback the
            // comment used to promise and the code used to leave to the connection's drop.)
            rollback_and_drop(stream);
            return Err(BatonError::Unknown);
        }
        Ok(stream)
    }

    /// Close every stream idle for longer than `idle`, rolling back whatever it was holding.
    ///
    /// Returns how many were closed, for the log.
    pub fn expire(&mut self, idle: std::time::Duration) -> usize {
        let now = Instant::now();
        let stale: Vec<String> = self
            .live
            .iter()
            .filter(|(_, s)| now.duration_since(s.last_used) > idle)
            .map(|(b, _)| b.clone())
            .collect();
        for baton in &stale {
            if let Some(stream) = self.live.remove(baton) {
                rollback_and_drop(stream);
            }
        }
        stale.len()
    }

    /// Close every stream, rolling each one back. Used when the server stops.
    pub fn close_all(&mut self) {
        for (_, stream) in self.live.drain() {
            rollback_and_drop(stream);
        }
    }
}

/// Roll a stream's transaction back before dropping its connection.
///
/// Dropping alone would also abandon the transaction — the engine ends it with the connection —
/// but an explicit `ROLLBACK` says so in one place, and the engine releases the write lock before
/// the connection's own teardown rather than after it.
pub fn rollback_and_drop(stream: Stream) {
    if !matches!(stream.conn.is_autocommit(), Ok(true)) {
        let _ = crate::drive(stream.conn.execute("ROLLBACK", ()));
    }
}
