// SPDX-License-Identifier: AGPL-3.0-only

//! The JSON the console proxy serves, as the UI reads it.
//!
//! These mirror the view structs in `plasma-core-console::api`. The duplication is deliberate: that
//! crate is a std-only server (it opens sockets) and cannot be compiled to wasm32. What is
//! duplicated here is the SHAPE of a reply, never a check — the verdicts all come from
//! `plasma-core-console-verify`.
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct KeyPinJson {
    pub name: String,
    pub pubkey: String,
    pub sig_type: u8,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Pins {
    pub bus_id: String,
    pub bus_url: String,
    pub console_name: String,
    pub ledger_pk: String,
    #[serde(default)]
    pub checkpoint_keys: Vec<KeyPinJson>,
    #[serde(default)]
    pub witness_keys: Vec<KeyPinJson>,
    pub max_page: u64,
    #[serde(default)]
    pub read_ops: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LedgerPage {
    pub entries: Vec<String>,
    pub size: u64,
    pub head_hash: Option<String>,
    pub note: Option<String>,
    pub from: u64,
    pub to: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Health {
    pub bus: String,
    pub bus_url: String,
    pub detail: Option<String>,
    pub ledger_size: Option<u64>,
}

/// The proxy's error envelope. `retryable` is the bus's own judgement and is shown as given —
/// in particular a denied `ledger_get` is NOT retryable, because a denial appends to the ledger.
#[derive(Debug, Clone, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub detail: String,
    #[serde(default)]
    pub retryable: bool,
}

// ---- The first screen (A-258, slice 0) ----------------------------------------------------------
//
// The shapes below are the reader's own aggregate answers and its live feed. Only the fields
// the first screen draws are named; serde skips the rest. A field the screen draws and the
// reader no longer sends is an unreadable reply, said as such, never a blank that looks fine.

/// How an aggregate answer was built: `plasma-core-console`'s `IndexState`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct IndexState {
    pub folded: u64,
    pub next: u64,
    pub size: u64,
    pub refused: u64,
    /// Entries of a kind the reader does not know: in the chain, and in no count.
    pub unknown: u64,
    pub chain_ok: bool,
    pub behind: u64,
    /// Set when the ledger got shorter or was replaced behind the fold.
    pub ledger_changed: Option<u64>,
}

/// The top rows of a list and how many rows the whole list has.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Ranked<T> {
    pub rows: Vec<T>,
    pub total: u64,
}

impl<T> Default for Ranked<T> {
    fn default() -> Self {
        Ranked {
            rows: Vec::new(),
            total: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Waiting {
    pub name: String,
    pub waiting: u64,
    pub oldest_waiting: Option<i64>,
    pub unacked: u64,
    pub last: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Stuck {
    pub name: String,
    /// `not_collected`, `not_acked` or `dead`.
    pub reason: String,
    pub count: u64,
    pub oldest: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Seen {
    pub name: String,
    pub last: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Window {
    pub count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Denials {
    pub total: u64,
    pub last_day: Window,
    /// Security events, which the reader counts apart from refusals: a caller that failed a
    /// check of who it is. Counted since the ledger began; there is no day's share of them.
    #[serde(default)]
    pub security_events: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Enrolment {
    pub enrolled: u64,
    pub suspended: Vec<String>,
    pub expected_configured: bool,
    pub missing: Ranked<String>,
}

/// `GET /api/overview`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Overview {
    /// The reader's clock when it answered. Every age on the first screen is counted from it,
    /// so the page never asks the device what time it is.
    pub now: i64,
    pub waiting: Ranked<Waiting>,
    pub stuck: Ranked<Stuck>,
    /// Stuck rows that ended undelivered, in the whole list and not only in `stuck.rows`.
    pub stuck_dead: u64,
    pub last_activity: Ranked<Seen>,
    pub denials: Denials,
    pub enrolment: Enrolment,
    pub index: IndexState,
    pub refresh_error: Option<ApiError>,
}

/// One group of refusals: the same kind, by the same actor, for the same reason.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct SecurityGroup {
    /// `denial` or `security`.
    pub kind: String,
    pub actor: String,
    /// What an unauthenticated caller said it was. Nobody proved it.
    pub claimed: Option<String>,
    pub reason: String,
    pub total: u64,
    pub last: Option<i64>,
}

/// `GET /api/security`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Security {
    pub now: i64,
    pub groups: Ranked<SecurityGroup>,
    pub index: IndexState,
    pub refresh_error: Option<ApiError>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ExpectedName {
    pub name: String,
}

/// `GET /api/expected`: the deployment's roster, when one is in place.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Expected {
    pub configured: bool,
    pub expected: Vec<ExpectedName>,
}

/// One agent's present web terminal, as the desk lists it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Terminal {
    pub name: String,
    pub url: String,
}

/// `GET /desk/terminals`. Only the desk answers it; the reader alone has no such list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Terminals {
    pub terminals: Vec<Terminal>,
}

/// One `entry` event of `GET /api/live`: the reader's body-free view of one ledger entry.
/// The verdict in it is the reader's. This page's own check of the same entries is the
/// verdict strip above the tabs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct LiveEntry {
    pub index: u64,
    pub verified: bool,
    pub error: Option<String>,
    pub ev: Option<String>,
    pub ts: Option<i64>,
    pub actor: Option<String>,
    pub peer: Option<String>,
    pub txn: Option<String>,
    /// The message this entry is about. An id, never text.
    pub msg: Option<String>,
    pub outcome: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    pub count: Option<u64>,
    /// What an unauthenticated caller said it was. Nobody proved it.
    pub claimed: Option<String>,
}

/// A `reload` event: the page's last index means nothing to the reader any more.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ReloadEvent {
    pub next: u64,
    pub why: String,
}

/// A `doubt` event: the ledger got shorter or was replaced.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DoubtEvent {
    pub text: String,
}
