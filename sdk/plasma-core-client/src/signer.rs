// SPDX-License-Identifier: AGPL-3.0-only

//! The signer's state machine, sending half (design D18, D23, D24; client-api §3 `send`):
//! `send`, `reply`, `flush`, `recover`, `resync`. Every write is the journal's (D17), in the
//! order §8.4 and §8.7 demand — reserve, sign, persist, post, mark — with a kill point between
//! each, so a crash anywhere is a state a test can reach and reason about.
//!
//! What this half never does: re-plan a step. The only envelope it will put on the wire for a
//! `(txn, step)` is the one it persisted, or a refresh of those bytes that differs in `nonce`
//! and `ts` alone (§8.4, D23 P2) — and the journal, not this file, is what enforces that.
//!
//! The receiving half (step 4b, client-api §3): `pickup` verifies every envelope against the
//! same rules the bus applies — the §4 Ed25519 rule, the kid's owner and status, its validity at
//! the envelope's `ts` — then checks the chain against the journal, opens the body, records the
//! item, sends the §8.8 receipt when one was asked for, and only then returns it. `done` and
//! `defer` are the agent's two answers, and `retry_acks` is what makes `done` survive a crash
//! before its ack lands.

use crate::audit::{AuditMode, AuditPins, AuditPolicy};
use crate::bus::{self, BusLink, Identity};
use crate::health::{Health, REGISTRY_FRESH_S, REGISTRY_MAX_AGE_S, RESEND_PERIOD_S};
use crate::journal::{self, Journal, Outbound, TxnRow};
use crate::keys::{self, Keys};
use crate::registry_view::{self, ClientView, Pins, SelfWatch, ViewError};
use ciborium::Value;
use core::fmt;
use plasma_core_crypto::frame::{self, Frame, Reader};
use plasma_core_crypto::{canonical, hash, seal};
use plasma_core_proto::header::{DEADLINE_MAX, DEADLINE_MIN, Enc, EncForm, Header, MAX_REF_ENTRIES, SUITE};
use plasma_core_proto::message::{msg_id, parse_envelope};
use plasma_core_proto::receipt;
use plasma_core_proto::registry;
use plasma_core_proto::request::{Args, Channel, Status};
use plasma_core_proto::validate::TS_WINDOW_S;
use plasma_core_proto::{Kind, Message, Rcp, Typ};

/// Bus answers that leave the bytes pending: the send is `queued` and `flush` will carry it
/// (client-api §7). Every other code is final for those bytes.
pub const RETRY_CODES: &[&str] = &["store_unavailable", "store_warming", "rate_limited"];

pub const ACKED_BY_BUS: &str = "acked_by_bus";
pub const QUEUED: &str = "queued";
/// Not signed yet: the recipient's key could not be read. It goes out by itself.
pub const HELD: &str = "held";
/// The signed ref that says when a held send was first asked for.
pub const HELD_SINCE: &str = "held_since";

/// A point between two ordered writes. Tests make the injected hook return
/// [`Error::Killed`] at one of them: the call returns with the journal exactly as its
/// committed writes left it, which is what a crash leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillPoint {
    AfterReserve,
    AfterSign,
    AfterPersistOutbox,
    AfterPost,
    AfterRecordInbox,
    AfterMarkDone,
}

/// Journal `meta` key holding the latest resync where the bus counted fewer of our envelopes
/// in a transaction than the journal did (see [`Signer::resync`]).
pub const RESYNC_BUS_BEHIND: &str = "resync_bus_behind";
/// The `meta` key [`Signer::resync`] writes when the bus counts more of our envelopes in a
/// transaction than the journal does (§8.7 rule 3). It is kept: that is a restored or lost
/// journal or a second signer with this key (§8.6), and a human clears it.
pub const RESYNC_BUS_AHEAD: &str = "resync_bus_ahead";

#[derive(Debug)]
pub enum Error {
    Bus(bus::Error),
    Journal(journal::Error),
    View(ViewError),
    Keys(keys::KeyError),
    Proto(plasma_core_proto::Error),
    /// A kill point fired (tests only).
    Killed(KillPoint),
    /// A typed, final refusal from the bus for this step (§15).
    Refused {
        code: String,
        detail: String,
    },
    /// The bus called an envelope stale that this clock says is young: the clocks differ by at
    /// least `offset` seconds. The clock is reported, never adjusted (client-api §7).
    ClockSkew {
        offset: i64,
    },
    /// A queued request could not be refreshed inside its `deadline` range (§8.4).
    DeadlinePassed,
    /// This signer will not add steps to that transaction (§8.7 rule 3).
    TxnAbandoned([u8; 16]),
    /// The bus refused this signer's step as taken and nothing yet shows whose statement holds
    /// it, so its sequence number is neither used nor free (§8.7 rule 2). No new step is signed
    /// in the transaction until a pickup brings the other sender's step, or the bus counts the
    /// number as stored.
    StepUnproven {
        txn: [u8; 16],
        step: u64,
    },
    /// A `send` into an existing transaction to someone this signer does not have as a party
    /// to it (client-api §8 `txn_not_party`). Every party of a transaction signs the next step
    /// of one shared chain, so the same transaction fanned out to several peers makes their
    /// answers race for one step and all but one are refused `step_taken`. Refused before
    /// anything is reserved or sealed: one transaction per peer.
    NotParty {
        txn: [u8; 16],
        to: String,
    },
    /// A send into a transaction this journal holds on another bus (A-139 S10: a reply stays on
    /// its transaction's bus). Refused before the step is reserved or signed.
    OtherBus([u8; 16]),
    /// No verified KEM key for the recipient: it is not enrolled, or has none current.
    NoKemKey(String),
    /// A `reply` to a message the journal does not hold.
    UnknownMsg([u8; 32]),
    /// Local state that should not happen (a chain without a head, a mismatched reply).
    State(&'static str),
    /// An incoming envelope was rejected (client-api §3 `pickup`); the code is the §15 one.
    Rejected {
        code: &'static str,
        detail: String,
    },
    /// No successful registry refresh for `age` seconds: past 24 h the verified cached KEM key
    /// stops standing and sealing refuses rather than guessing (client-api §7, D29).
    RegistryStale {
        subject: String,
        age: i64,
    },
    /// A security event has stopped this signer: it keeps serving the journal and signs nothing
    /// new until the operator clears it (client-api §7). `code` is the §8 code that stopped it.
    Halted {
        code: &'static str,
        detail: String,
    },
    /// Two different statements for one step of a transaction (§8.6). A security event: the
    /// item is not delivered to the agent and the transaction is not continued.
    Fork {
        txn: [u8; 16],
        step: u64,
        sender: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Bus(e) => write!(f, "{e}"),
            Error::Journal(e) => write!(f, "{e}"),
            Error::View(e) => write!(f, "{e}"),
            Error::Keys(e) => write!(f, "{e}"),
            Error::Proto(e) => write!(f, "protocol: {e}"),
            Error::Killed(p) => write!(f, "killed at {p:?}"),
            Error::Refused { code, detail } => write!(f, "{code}: {detail}"),
            Error::ClockSkew { offset } => write!(f, "clock_skew: at least {offset}s from the bus"),
            Error::DeadlinePassed => write!(f, "deadline_passed: the request could not be refreshed in range"),
            Error::TxnAbandoned(t) => write!(f, "txn_abandoned: {}", hex::encode(t)),
            Error::StepUnproven { txn, step } => write!(
                f,
                "step_unproven: txn {} step {step} was refused as taken and the step that holds it has not arrived; pick up, then send again, or open a new transaction",
                hex::encode(txn)
            ),
            Error::OtherBus(t) => write!(f, "txn_other_bus: {} runs on another bus", hex::encode(t)),
            Error::NotParty { txn, to } => {
                write!(f, "txn_not_party: {to} is not a party to {}", hex::encode(txn))
            }
            Error::NoKemKey(id) => write!(f, "no verified KEM key for {id}"),
            Error::UnknownMsg(m) => write!(f, "unknown_msg: {}", hex::encode(m)),
            Error::State(m) => write!(f, "signer state: {m}"),
            Error::Rejected { code, detail } => write!(f, "{code}: {detail}"),
            Error::RegistryStale { subject, age } => {
                write!(f, "registry_stale: {subject} not confirmed for {age}s")
            }
            Error::Halted { code, detail } => write!(f, "halted ({code}): {detail}"),
            Error::Fork { txn, step, sender } => {
                write!(
                    f,
                    "fork: {sender} signed two statements for step {step} of {}",
                    hex::encode(txn)
                )
            }
        }
    }
}
impl std::error::Error for Error {}

/// The code of a failure of one bus call, wherever it was met: one rule, so a registry read
/// and an op cannot disagree on what the same failure is called.
fn bus_code(e: &bus::Error) -> &str {
    match e {
        bus::Error::Bus { code, .. } => code,
        // Our own codec refused the request before it was sent: the bus was reached by
        // nothing, so "unreachable" would send the reader after the wrong fault.
        bus::Error::Proto(e) => e.code(),
        // Something answered, but not with a §13 reply: the bus was reached.
        bus::Error::Reply(_) => "bad_reply",
        // A local failure before anything was sent.
        bus::Error::Rng(_) => "internal",
        // What is left is the transport: no reply at all.
        bus::Error::Http(_) => "bus_unreachable",
    }
}

/// A transport failure met before anything is sealed or journaled, on a send that cannot be held,
/// queues nothing, so it must not read `bus_unreachable`: that code tells the agent the send is in
/// the outbox and `bus_flush` retries it. It reads `unreachable_not_queued`. A code the bus spoke
/// (`identity_revoked` and the rest) is unchanged.
fn nothing_queued(e: Error) -> Error {
    match e {
        Error::View(ViewError::Bus(bus::Error::Http(d))) | Error::Bus(bus::Error::Http(d)) => Error::Rejected {
            code: UNREACHABLE_NOT_QUEUED,
            detail: format!("recipient key read failed, nothing queued: {d}"),
        },
        e => e,
    }
}

const UNREACHABLE_NOT_QUEUED: &str = "unreachable_not_queued";

/// No answer from the bus, or a cached key too old to use without one: the only reasons to
/// hold a send. A bad chain, a regressed registry or a revoked identity is an answer.
fn transport_or_stale(e: &Error) -> bool {
    matches!(
        e,
        Error::View(ViewError::Bus(bus::Error::Http(_)))
            | Error::Bus(bus::Error::Http(_))
            | Error::RegistryStale { .. }
    )
}

/// The answers about the recipient or the message that no later try changes: only these drop a
/// send still held. Anything else keeps it, up to [`HELD_MAX_S`].
fn never_goes(e: &Error) -> bool {
    matches!(e, Error::NoKemKey(_) | Error::Proto(_) | Error::DeadlinePassed)
}

/// After the held row became an outbox row: the answers that leave that row failed, so the send
/// is over and is noted as dropped. With any other the row may be pending and go by `flush`.
fn outbox_failed(e: &Error) -> bool {
    matches!(
        e,
        Error::Refused { .. } | Error::DeadlinePassed | Error::TxnAbandoned(_)
    )
}

/// How long a send waits for its recipient's key before it is dropped and reported.
pub const HELD_MAX_S: i64 = 86_400;

impl Error {
    /// The client-api §8 / protocol §15 code an agent sees.
    pub fn code(&self) -> &str {
        match self {
            Error::Refused { code, .. } => code,
            Error::Bus(e) => bus_code(e),
            Error::Journal(journal::Error::ResignRefused { .. }) => "resign_refused",
            Error::Journal(journal::Error::StepQueued { .. }) => "step_queued",
            Error::Journal(_) => "journal",
            // A bus failure met inside a registry read is still the bus's: it keeps the code
            // it has anywhere else, so `identity_revoked` halts this signer whichever op meets
            // it first (F-026), and a transport failure reads `bus_unreachable` (F-161). Under
            // "registry" either one was read as a bad chain.
            Error::View(ViewError::Bus(e)) => bus_code(e),
            Error::View(ViewError::Regressed { .. }) => "registry_regressed",
            Error::View(ViewError::Unexpected { .. }) => "registry_unexpected",
            Error::View(_) => "registry",
            Error::Keys(_) => "keys",
            Error::Proto(e) => e.code(),
            Error::Killed(_) => "killed",
            Error::ClockSkew { .. } => "clock_skew",
            Error::DeadlinePassed => "deadline_passed",
            Error::TxnAbandoned(_) => "txn_abandoned",
            Error::StepUnproven { .. } => "step_unproven",
            Error::NotParty { .. } => "txn_not_party",
            Error::OtherBus(_) => "txn_other_bus",
            Error::NoKemKey(_) => "unknown_rkid",
            Error::UnknownMsg(_) => "unknown_msg",
            Error::State(_) => "state",
            Error::Rejected { code, .. } => code,
            Error::RegistryStale { .. } => "registry_stale",
            Error::Halted { code, .. } => code,
            Error::Fork { .. } => "fork",
        }
    }
}

macro_rules! from {
    ($t:ty, $v:ident) => {
        impl From<$t> for Error {
            fn from(e: $t) -> Error {
                Error::$v(e)
            }
        }
    };
}
from!(bus::Error, Bus);
from!(journal::Error, Journal);
from!(ViewError, View);
from!(keys::KeyError, Keys);
from!(plasma_core_proto::Error, Proto);

impl From<plasma_core_crypto::Error> for Error {
    fn from(e: plasma_core_crypto::Error) -> Error {
        Error::Proto(e.into())
    }
}
impl From<getrandom::Error> for Error {
    fn from(e: getrandom::Error) -> Error {
        Error::Keys(keys::KeyError::Crypto(format!("rng: {e}")))
    }
}

/// §5.1 options an agent may set; everything else about a header is the signer's business.
#[derive(Debug, Clone, Default)]
pub struct SendOpts {
    /// Continue this transaction; `None` opens a new one.
    pub txn: Option<[u8; 16]>,
    pub reply_to: Option<[u8; 32]>,
    pub class: Option<String>,
    pub refs: Vec<(String, String)>,
    /// Absolute, and only for `request` (§5.1: `ts + 300 ..= ts + 604800`).
    pub deadline: Option<i64>,
    /// Body content type after opening; `None` means `application/cbor`.
    pub bct: Option<String>,
    /// Ask the recipient's signer for a §8.8 receipt.
    pub receipt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendReceipt {
    pub msg_id: [u8; 32],
    pub txn: [u8; 16],
    pub step: u64,
    /// The bus's ledger index, when it answered.
    pub index: Option<u64>,
    /// `acked_by_bus`, `queued`, or `held`. A held send is not signed yet: `msg_id`, `txn`
    /// and `step` are zero, and sending it again would send it twice.
    pub state: &'static str,
    /// A-282: what waits between us and the recipient, as of this send, without it.
    pub pair: Option<String>,
}

/// What a restart found and did (client-api §4.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Transactions abandoned because a reservation was burned (§8.7 rules 1 and 3).
    pub abandoned: Vec<[u8; 16]>,
    /// Pending rows the bus acknowledged on the way up.
    pub flushed: usize,
    /// Rows the bus refused for good, each marked `failed`.
    pub refused: Vec<Refusal>,
    /// Items waiting for their ack to land (4b's `retry_acks`).
    pub acks_pending: usize,
    /// The transaction [`RESYNC_BUS_BEHIND`] names, when the flush left nothing of it pending
    /// or in doubt and the bus still counts fewer of our envelopes in it than the journal does.
    /// Nothing explains that any more, so it is for a human to look at; nothing is changed.
    pub bus_behind: Option<BusBehind>,
    /// A [`RESYNC_BUS_BEHIND`] note that names no transaction was found and removed. Only this
    /// crate writes the note, so one that does not parse is damage; kept, it would be read and
    /// passed over at every start with no one told. (A damaged [`RESYNC_BUS_AHEAD`] note is
    /// never removed: see [`Recovery::bus_ahead_unreadable`].)
    pub bad_note_removed: bool,
    /// The first transaction abandoned because the bus counted more of our envelopes than the
    /// journal did ([`RESYNC_BUS_AHEAD`]), with a count of later ones. Reported at every start
    /// until a human clears it.
    pub bus_ahead: Option<BusAhead>,
    /// A [`RESYNC_BUS_AHEAD`] note is there but does not parse: its length in bytes. It is a
    /// possible key-compromise signal, so damage does not license removing it; it is kept as it
    /// is, never overwritten, and reported at every start until a human clears it.
    pub bus_ahead_unreadable: Option<usize>,
}

/// A transaction abandoned because the bus held envelopes signed with our key that this
/// journal never made: a restored or lost journal, or a second signer with this key (two
/// sidecars on one seed, a copied seed; §8.6). The second is a key-compromise signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusAhead {
    pub txn: [u8; 16],
    /// The bus's count of our envelopes in the transaction (`txn_state` key 3).
    pub bus_seq: u64,
    /// The journal's `my_last_seq` for it.
    pub journal_seq: u64,
    /// When it was seen (unix seconds).
    pub at: i64,
    /// Transactions abandoned the same way after this one. The first sighting is kept as it was
    /// (it is the one a human needs to start from); later ones are only counted.
    pub later: u64,
    /// The most recent such transaction: `txn` itself while `later` is 0.
    pub last_txn: [u8; 16],
}

/// A transaction where the bus counts fewer of this signer's envelopes than the journal does,
/// with nothing pending or in doubt to explain it (see [`Recovery::bus_behind`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusBehind {
    pub txn: [u8; 16],
    /// The bus's count of our envelopes in the transaction (`txn_state` key 3).
    pub bus_seq: u64,
    /// The journal's `my_last_seq` for it.
    pub journal_seq: u64,
}

/// What one [`Signer::tick`] did (D29). Everything here is *what happened*, never what to do:
/// the tick decides what is due and does it, and this is the report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Upkeep {
    /// The status checked in, when the check-in period came due.
    pub checked_in: Option<Status>,
    /// Steps carried out of the outbox by the flush a recovered bus owed (once per outage).
    pub flushed: usize,
    /// Owed acks that settled.
    pub acks_settled: usize,
    /// Leases renewed on items still open (A-282).
    pub renewed: usize,
    /// The §9.6 self-watch verdict, when the refresh period came due.
    pub self_watch: Option<SelfWatch>,
    /// The S0.3 `inbox_summary` poll answered and its counts were cached.
    pub inbox_polled: bool,
    /// What a due job refused with, named rather than returned: a tick does not fail.
    pub trouble: Vec<String>,
}

/// One step's persisted bytes, as the outbox holds them: what a POST sends and a flush
/// resends. `Copy`, so a refresh is `Step { msg_id, envelope, ..*s }`.
#[derive(Clone, Copy)]
struct Step<'a> {
    txn: [u8; 16],
    step: u64,
    seq: u64,
    msg_id: [u8; 32],
    envelope: &'a [u8],
    body: Option<&'a [u8]>,
}

impl<'a> Step<'a> {
    fn outbound(&self) -> Outbound<'a> {
        Outbound {
            msg_id: self.msg_id,
            seq: self.seq,
            envelope: self.envelope,
            body: self.body,
        }
    }
}

/// A row the bus refused for good: `(txn, step, code)`.
pub type Refusal = ([u8; 16], u64, String);

/// What one POST of a step's bytes came to.
enum Posted {
    Acked {
        msg_id: [u8; 32],
        index: u64,
        /// The bus's pair counts, as sent.
        pair: Option<Value>,
    },
    /// Still `pending`: the bus is unreachable or busy, and `flush` will carry it.
    Queued { msg_id: [u8; 32] },
}

/// plasma-core-core's default lease, until Stage 1a returns it in the pickup response.
pub const DEFAULT_LEASE_S: i64 = 1_800;
/// A-282: the least time between two passes over the leases due for renewal.
pub const RENEW_PASS_S: i64 = 60;
/// A-282: how long a bus with `hold` switched off is left before it is asked again.
pub const RENEW_OFF_S: i64 = 10 * 60;
/// A-282: the most leases one pass renews; the rest are taken by the passes after it.
const RENEW_BATCH: usize = 32;
/// plasma-core-core's default dead limit.
pub const DEFAULT_MAX_DELIVERIES: u64 = 5;
/// A pickup round trip longer than this is not used to measure the clock (S0.4).
pub const CLOCK_RTT_MAX_MS: u128 = 2_000;
/// How far back the journal is searched for the S0.4 `newer` facts.
pub const NEWER_WINDOW_S: i64 = 7 * 86_400;

pub fn system_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Fields are crate-private: a caller reads them through the accessors below and changes them
/// only through the signer's own operations, so the §6.4 auditor pins come from the verified
/// registry entry alone. Test hooks are behind the `testkit` feature.
///
/// ```compile_fail
/// fn pin<L: plasma_core_client::bus::BusLink>(s: &mut plasma_core_client::signer::Signer<L>) {
///     s.audit_pins = None; // crate-private: only `pin_audit_keys` sets the pins
/// }
/// ```
pub struct Signer<L: BusLink> {
    pub(crate) link: L,
    pub(crate) keys: Keys,
    pub(crate) me: Identity,
    pub(crate) pins: Pins,
    pub(crate) view: ClientView,
    pub(crate) journal: Journal,
    /// Called between ordered writes; an `Err` stands in for a crash (tests).
    pub(crate) kill: Box<dyn FnMut(KillPoint) -> Result<(), Error>>,
    pub(crate) clock: Box<dyn Fn() -> i64>,
    /// The bus, freshness and presence record (D29). Written only through
    /// [`Signer::note_link`] and the periodic jobs; read by `summary` and by `tick`.
    pub(crate) health: Health,
    /// The bus lease, in seconds: what the S0.4 clock measurement subtracts from a pickup's
    /// `lease_until`. From the sidecar config; core's default until Stage 1a returns it.
    pub lease_s: i64,
    /// The bus dead limit, for the fence's `max=` and `LAST CHANCE` (config; core default).
    pub max_deliveries: u64,
    /// `audit_mode` and the canary set, from deployment config (§6.4). Default: `off`.
    pub(crate) audit: AuditPolicy,
    /// The auditor keys pinned from the verified `audit_key` registry entry, never from config
    /// or from the bus's `audit_key_info` (§6.4). `None` until that entry is verified.
    pub(crate) audit_pins: Option<AuditPins>,
    /// Set by a security event the operator must clear (§9.6): the signer still serves the
    /// journal, and [`Signer::emit`] refuses, so nothing new is signed under a suspect chain.
    halted: Option<(&'static str, String)>,
    /// A `suspend` (admin or my own emergency one) with no later `reactivate` on the own chain (§9.6, F-238). Unlike
    /// `halted` it is recomputed by every self-watch, so a reactivate resumes signing with no
    /// restart; [`Signer::emit`] refuses with `identity_suspended` while it is set.
    paused: bool,
    /// Set by [`Signer::pin_audit_keys`] when the pinned current key is not in the bus's
    /// `audit_key_info` set: sealed sends refuse with `auditor_mismatch` until a later pass
    /// finds it there (§6.4).
    audit_mismatch: Option<String>,
    /// The held send being sealed now: its row goes with the outbox write.
    releasing: Option<[u8; 16]>,
    /// Senders whose cached chain was refreshed once in this `pickup` because it refused an item
    /// as stale (F1 S1). Cleared at the start of each `pickup`, so a bad sender costs one refresh
    /// per batch, not one per item. `inspect` (verify_envelope) shares the set without clearing
    /// it, so after one recheck a later inspect of that sender stays on the cached chain until the
    /// next `pickup`. A registry fetch error during the recheck aborts the whole batch, as it does
    /// on first contact: one sender's failed fetch holding the others is intended (fail closed).
    rechecked: std::collections::BTreeSet<String>,
}

/// An error in `pickup` that is not about the item in hand, so the next item would meet it
/// too: the journal, the transport, local randomness, local state, a kill point, a halt, or the
/// sender's registry refresh failing for a reason that is not the sender's own chain.
fn stops_batch(e: &Error) -> bool {
    matches!(
        e,
        Error::Journal(_)
            | Error::Killed(_)
            | Error::State(_)
            | Error::Halted { .. }
            | Error::Bus(bus::Error::Http(_))
            | Error::Bus(bus::Error::Rng(_))
            // the sender refresh: the registry's answer is not about this item, and a
            // regressed or unexpected view must not go on verifying the rest (§9.6)
            | Error::View(
                ViewError::Bus(_)
                    | ViewError::Reply(_)
                    | ViewError::Journal(_)
                    | ViewError::Regressed { .. }
                    | ViewError::Unexpected { .. }
            )
    )
}

/// The journal meta key that keeps a halt across a restart (§9.6).
const HALT_KEY: &str = "halted";

/// The codes [`Signer::halt`] writes. A stored code outside this set still halts, under
/// `halt_unreadable`, so a damaged row fails closed.
const HALT_CODES: [&str; 3] = ["stopped_signing", "registry_regressed", "registry_unexpected"];

fn load_halt(journal: &Journal) -> Result<Option<(&'static str, String)>, Error> {
    let Some(raw) = journal.meta(HALT_KEY)? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&raw);
    let (code, detail) = text.split_once('\n').unwrap_or((&text, ""));
    Ok(Some(match HALT_CODES.iter().find(|c| **c == code) {
        Some(c) => (*c, detail.to_string()),
        None => (
            "halt_unreadable",
            "the journal holds a halt this build cannot read".to_string(),
        ),
    }))
}

impl<L: BusLink> Signer<L> {
    /// The signer for `name`, with the registry view rebuilt from the journal.
    pub fn new(link: L, keys: Keys, name: &str, pins: Pins, journal: Journal) -> Result<Signer<L>, Error> {
        let me = keys.identity(name);
        let view = ClientView::load(&journal, &pins)?;
        let halted = load_halt(&journal)?;
        Ok(Signer {
            link,
            keys,
            me,
            pins,
            view,
            journal,
            kill: Box::new(|_| Ok(())),
            clock: Box::new(system_clock),
            health: Health::default(),
            lease_s: DEFAULT_LEASE_S,
            max_deliveries: DEFAULT_MAX_DELIVERIES,
            audit: AuditPolicy::default(),
            audit_pins: None,
            halted,
            paused: false,
            audit_mismatch: None,
            releasing: None,
            rechecked: std::collections::BTreeSet::new(),
        })
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    /// The local clock with what is known of its offset from the bus (S0.4).
    pub fn clock_view(&self) -> crate::ClockView {
        self.health.clock_view(self.now())
    }

    /// Whether `sender` is an active identity in this signer's registry view: the S0.1 rule
    /// for a journal row to count at all.
    pub fn sender_active(&self, sender: &str) -> bool {
        self.view
            .subject(sender)
            .and_then(|s| s.state.as_ref())
            .is_some_and(|st| st.status == plasma_core_proto::validate::IdentityStatus::Active)
    }

    pub fn link(&self) -> &L {
        &self.link
    }

    /// The link, for a caller's own signed request outside the signer's operations (the
    /// sidecar's enrol submit). Nothing the signer keeps lives in the link.
    pub fn link_mut(&mut self) -> &mut L {
        &mut self.link
    }

    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    pub fn me(&self) -> &Identity {
        &self.me
    }

    pub fn pins(&self) -> &Pins {
        &self.pins
    }

    pub fn view(&self) -> &ClientView {
        &self.view
    }

    /// The journal, read-only: every write goes through the signer's ordered operations.
    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    pub fn health(&self) -> &Health {
        &self.health
    }

    /// The agent did something (D29 presence): marked by the host on each tool call.
    pub fn note_activity(&mut self, now: i64) {
        self.health.saw_activity(now);
    }

    /// A tool call the agent made itself (not a `quiet` one): the presence a summary reports.
    pub fn note_tool_call(&mut self, now: i64) {
        self.health.last_tool_call = Some(now);
    }

    /// The task class check-ins carry until the agent declares another (D31), from config.
    pub fn set_task_class(&mut self, class: String) {
        self.health.task_class = class;
    }

    pub fn audit_policy(&self) -> &AuditPolicy {
        &self.audit
    }

    /// `audit_mode` and the canary set, from deployment config (§6.4).
    pub fn set_audit_policy(&mut self, policy: AuditPolicy) {
        self.audit = policy;
    }

    /// The auditor keys pinned by [`Signer::pin_audit_keys`], if any.
    pub fn audit_pins(&self) -> Option<&AuditPins> {
        self.audit_pins.as_ref()
    }

    /// Fetch the admins chain into a fresh view, verified from the pinned bootstrap, and keep
    /// it only if it verifies (the sidecar's first enrolment, before any chain is journalled).
    ///
    /// When the view already holds an admins chain, this is the ordinary refresh of that chain
    /// in the held view (Q4-23), so an admin signature is never checked against a stale
    /// set. A fresh view checks the bus's answer only against the bootstrap pin, so replacing a
    /// held view with one would accept a chain shorter than the one already verified (the
    /// `registry_regressed` check lives in the held view) and would drop every subject chain
    /// the view holds; the fresh view is used only when nothing is held.
    pub fn fetch_admins(&mut self) -> Result<(), ViewError> {
        let now = self.now();
        if !self.view.admins().is_empty() {
            return self
                .view
                .refresh(
                    &mut self.link,
                    &self.me,
                    &self.pins,
                    registry::SUBJECT_ADMINS,
                    &mut self.journal,
                    now,
                )
                .map(|_| ());
        }
        let mut view = ClientView::default();
        view.refresh(
            &mut self.link,
            &self.me,
            &self.pins,
            registry::SUBJECT_ADMINS,
            &mut self.journal,
            now,
        )?;
        self.view = view;
        Ok(())
    }

    /// Test hook: an `Err` from `kill` at a [`KillPoint`] stands in for a crash.
    #[cfg(feature = "testkit")]
    pub fn set_kill(&mut self, kill: Box<dyn FnMut(KillPoint) -> Result<(), Error>>) {
        self.kill = kill;
    }

    /// Test hook: the signer's clock.
    #[cfg(feature = "testkit")]
    pub fn set_clock(&mut self, clock: Box<dyn Fn() -> i64>) {
        self.clock = clock;
    }

    /// Test hook: pin auditor keys without the registry entry. Production pins come only from
    /// [`Signer::pin_audit_keys`] (§6.4).
    #[cfg(feature = "testkit")]
    pub fn set_audit_pins(&mut self, pins: Option<AuditPins>) {
        self.audit_pins = pins;
    }

    /// Test hook: the journal, writable, to stage a state the signer would not reach itself.
    #[cfg(feature = "testkit")]
    pub fn journal_mut(&mut self) -> &mut Journal {
        &mut self.journal
    }

    /// Test hook: the health record, writable.
    #[cfg(feature = "testkit")]
    pub fn health_mut(&mut self) -> &mut Health {
        &mut self.health
    }

    fn kill_point(&mut self, p: KillPoint) -> Result<(), Error> {
        (self.kill)(p)
    }

    /// Record what the last bus call reached, from the link's own transport verdict. Every
    /// bus-touching site in this file calls this, which is what makes `bus_reachable`
    /// authoritative (A4.7) instead of the optimistic reading it was before step 6.
    fn note_link(&mut self, now: i64) {
        let r = self.link.last_reachable();
        self.health.note(r, now);
    }

    /// A reply code that is a security event about **this signer**, not about the call.
    ///
    /// §9.6 has the self-watch read my own subject chain for an admin `revoke` — but a revoked
    /// identity is refused *every* request (protocol §9.6), the registry read included, so for
    /// the one op that matters most the chain is exactly what I can no longer fetch. The refusal
    /// is therefore the signal, and it reaches the same halt the chain verdict would.
    ///
    /// `identity_suspended` and `identity_frozen` deliberately do not halt: they are reversible,
    /// the bus is already refusing everything while they hold, and §9.6 keeps `suspend` off the
    /// stop-signing list. Halting on them would need an operator to clear a state the operator
    /// has already cleared.
    ///
    /// `identity_suspended` pauses instead (F-238), for the same reason the revoke halts here:
    /// the suspend is on a chain a suspended identity cannot read. The pause is not sticky; the
    /// self-watch keeps asking, and the first read that succeeds (after an admin `reactivate`)
    /// recomputes it from the chain.
    fn note_code(&mut self, code: &str, detail: &str) {
        match code {
            "identity_revoked" => self.halt(
                "stopped_signing",
                format!("the bus refuses my own requests: {code}: {detail}"),
            ),
            "identity_suspended" => self.paused = true,
            _ => {}
        }
    }

    /// Record what a bus call came to: the transport verdict for `bus_reachable` (A4.7), and the
    /// one reply that says this signer itself is finished (§9.6).
    fn saw<T>(&mut self, r: Result<T, Error>, now: i64) -> Result<T, Error> {
        self.note_link(now);
        if let Err(e) = &r {
            let (code, detail) = (e.code().to_string(), e.to_string());
            self.note_code(&code, &detail);
        }
        r
    }

    /// `bus::request` with the health note attached, so no caller can forget it.
    fn ask(&mut self, op: &str, signed: &[u8], now: i64) -> Result<Value, Error> {
        let r = bus::request(&mut self.link, op, signed).map_err(Error::from);
        self.saw(r, now)
    }

    /// Refresh one subject's chain with the health note attached. A `registry_get` is a signed
    /// request, so a halted signer does not send one (§9.6).
    fn refresh_subject(&mut self, subject: &str, now: i64) -> Result<(), Error> {
        // a pause is not a halt: the read that finds the reactivate must still go out
        if self.halted.is_some() {
            self.refuse_if_halted()?;
        }
        let r = self
            .view
            .refresh(&mut self.link, &self.me, &self.pins, subject, &mut self.journal, now)
            .map(|_| ())
            .map_err(Error::from);
        self.saw(r, now)
    }

    /// Why this signer is refusing to sign, if it is (§9.6). Only the operator clears it, with
    /// [`Signer::clear_halt`]: the halt is kept in the journal, so a restart does not clear it
    /// and [`Signer::recover`] posts no pre-signed row before the self-watch has run again.
    pub fn halted(&self) -> Option<(&'static str, &str)> {
        self.halted.as_ref().map(|(c, d)| (*c, d.as_str()))
    }

    /// The operator's clear (§9.6): forget the halt here and in the journal. The next
    /// self-watch sets it again if the cause still holds.
    pub fn clear_halt(&mut self) -> Result<(), Error> {
        self.journal.delete_meta(HALT_KEY)?;
        self.halted = None;
        Ok(())
    }

    /// The operator's clear (§9.6) **with the clear recorded**: write `record` under `key` in
    /// the journal first, then forget the halt. Returns the code that was cleared, or `None`
    /// when there was no halt, so a second run is a no-op.
    ///
    /// One method rather than two calls, because the ordering *is* the rule: a clear that
    /// cannot be recorded is not made. The shipped `clear-halt` command used to reach the
    /// journal through [`Signer::journal_mut`], which exists only under `testkit` — so the
    /// sidecar binary could not be built without a test feature, and nothing noticed, because
    /// no gate ever plain-built a shipped binary (`--all-targets` unifies dev-dependency
    /// features and passes; `cargo build -p plasma-core-sidecar` failed E0599). A `ci.sh` gate now
    /// builds every shipped binary, and this method is why it can pass.
    pub fn clear_halt_recording(&mut self, key: &str, record: &[u8]) -> Result<Option<&'static str>, Error> {
        // `code` is `&'static str`, so nothing borrows `self` past this line.
        let code = match self.halted() {
            Some((code, _detail)) => code,
            None => return Ok(None),
        };
        self.journal.set_meta(key, record)?;
        self.clear_halt()?;
        Ok(Some(code))
    }

    fn halt(&mut self, code: &'static str, detail: String) {
        if self.halted.is_none() {
            // Best effort: a journal that cannot take the write still halts this process.
            let _ = self.journal.set_meta(HALT_KEY, format!("{code}\n{detail}").as_bytes());
            self.halted = Some((code, detail));
        }
    }

    /// Whether the last self-watch found this subject suspended (§9.6, F-238).
    pub fn paused(&self) -> bool {
        self.paused
    }

    /// Every request this signer signs goes through here, so a halted signer signs nothing
    /// (§9.6): the refusal comes before any bytes exist. The one exception is a `checkin`
    /// reporting `blocked`, which [`Signer::check_in`] sends while halted. (A self `suspend`
    /// is the spec's other exception; this signer has no such op.) A *paused* signer (F-238)
    /// still signs its check-in and its registry reads: they are how the self-watch sees the
    /// admin `reactivate`, and the bus refuses them until then.
    fn sign(&self, args: Args, now: i64) -> Result<Vec<u8>, Error> {
        let exempt = match &args {
            Args::Checkin {
                status: Status::Blocked,
                ..
            }
            | Args::StatusSet {
                state: Status::Blocked, ..
            } => true,
            Args::Checkin { .. } | Args::StatusSet { .. } | Args::RegistryGet { .. } => self.halted.is_none(),
            _ => false,
        };
        if !exempt {
            self.refuse_if_halted()?;
        }
        Ok(bus::sign_request(&self.me, &self.pins.bus_id, args, now)?)
    }

    fn refuse_if_halted(&self) -> Result<(), Error> {
        match &self.halted {
            Some((code, detail)) => Err(Error::Halted {
                code,
                detail: detail.clone(),
            }),
            None if self.paused => Err(Error::Halted {
                code: "identity_suspended",
                detail: "an admin suspend on my own subject, not yet reactivated".to_string(),
            }),
            None => Ok(()),
        }
    }

    /// A new transaction this signer may add steps to (client-api §2 `txn_open`).
    pub fn txn_open(&mut self, kind: Option<&str>, parties: &[&str]) -> Result<[u8; 16], Error> {
        let mut txn = [0u8; 16];
        getrandom::fill(&mut txn)?;
        let now = self.now();
        self.journal.open_txn(&txn, parties, kind, now)?;
        Ok(txn)
    }

    // ---- send (client-api §3, protocol §8.4) ---------------------------------------------

    /// Seal a body to `to`, sign the next step of the transaction and hand it to the bus.
    ///
    /// Order (§8.7 rule 1): reserve the step and raise the high-water mark, sign, persist the
    /// exact bytes, then post. A send the bus never answers stays `pending` and the receipt
    /// says `queued`; `flush` carries it, byte for byte.
    ///
    /// A step in an existing transaction is planned on the bus's head, not only our copy of it:
    /// another party may have moved the chain without this signer seeing the step. A refusal
    /// after that is the answer and is not planned again: the refused step's sequence number
    /// stays used until proof (C-T12, `settle`), so a second plan would be refused
    /// `step_unproven` or sign a number the bus counts as a gap (`seq_gap`).
    ///
    /// Content lint (A-243 P0b, A-201): `send` does NOT lint `opts.refs`; the sidecar's `bus_send`
    /// and `bus_reply` do (`reflint::check_pair`, `due` as a ten-digit unix time) before they call it.
    /// A caller that builds `SendOpts` itself owns that check.
    pub fn send(&mut self, to: &str, kind: Kind, body: &[u8], opts: SendOpts) -> Result<SendReceipt, Error> {
        self.send_once(to, kind, body, opts)
    }

    fn send_once(&mut self, to: &str, kind: Kind, body: &[u8], opts: SendOpts) -> Result<SendReceipt, Error> {
        let now = self.now();
        let mut opts = opts;
        // `held_since` is this signer's own word on a release; a caller's is not sent
        if self.releasing.is_none() {
            opts.refs.retain(|(k, _)| k != HELD_SINCE);
        }
        let holdable = opts.txn.is_none()
            && opts.reply_to.is_none()
            && matches!(kind, Kind::Request | Kind::Fyi | Kind::Urgent | Kind::Notice)
            // one ref is kept free for `held_since`
            && opts.refs.len() < MAX_REF_ENTRIES
            && !self.audit.frames(&self.me.name, to);
        // Order: what is held for this recipient goes first, or this send waits behind it, so
        // a later message cannot overtake an earlier one.
        if self.releasing.is_none() && self.has_held(to)? {
            self.release_held(Some(to))?;
            if holdable && self.has_held(to)? {
                return self.hold(to, kind, body, opts, now);
            }
        }
        let txn = self.txn_for(to, &opts, now)?;
        // A-139 S10: a step stays on its transaction's bus; nothing is reserved or signed
        if let Some(r) = self.journal.txn(&txn)?
            && !self.on_this_bus(&r)
        {
            return Err(Error::OtherBus(txn));
        }
        self.settle(&txn, true)?;
        self.refuse_if_unproven(&txn)?;
        let row = self.journal.txn(&txn)?.ok_or(Error::State("no transaction row"))?;
        // Best effort: a bus we cannot reach (or that refuses `txn_state`) leaves our own copy,
        // and the post's refusal then says whether the chain moved. The head only moves
        // forward (§8.7 rule 2), so the bus's word cannot make us re-sign a step.
        // A bus counting more of our envelopes than the journal abandons the transaction
        // (§8.7 rule 3): that is final, never swallowed into the stale copy.
        let row = if opts.txn.is_some() && row.last_step > 0 {
            match self.resync(&txn) {
                Ok(r) => r,
                Err(e @ Error::TxnAbandoned(_)) => return Err(e),
                Err(_) => row,
            }
        } else {
            row
        };
        if opts.txn.is_some() {
            self.check_party(&row, to, kind, opts.reply_to)?;
        }
        let (Some(step), Some(seq)) = (row.last_step.checked_add(1), row.my_last_seq.checked_add(1)) else {
            return Err(Error::State("step or seq counter exhausted"));
        };
        // our previous step is signed and still queued: this send waits for the flush, and is
        // refused before anything is built, reserved or signed (client-api §8 `step_queued`)
        if step <= row.my_hwm && self.journal.step_queued(&txn, step)? {
            return Err(journal::Error::StepQueued { txn, step }.into());
        }
        let psh = match step {
            1 => None,
            _ => Some(row.last_step_hash.ok_or(Error::State("a later step without a head"))?),
        };
        if kind == Kind::Reply && opts.deadline.is_some() {
            return Err(Error::State("a reply carries no deadline (§5.1)"));
        }

        // the recipient's current KEM key, from the verified view only (client-api §3)
        let (rkid, ek) = match self.recipient_kem(to, now) {
            Ok(k) => k,
            // a release keeps the raw error: it decides between later and never
            Err(e) if self.releasing.is_some() => return Err(e),
            Err(e) if holdable && transport_or_stale(&e) => return self.hold(to, kind, body, opts, now),
            Err(e) => return Err(nothing_queued(e)),
        };
        let rcp = Rcp::Inbox(to.to_string());
        let rcp_s = rcp.to_string();
        let aad = seal::slot_aad(&txn, step, seq, &self.me.name, &rcp_s)?;
        let (form, sealed) = if self.audit.frames(&self.me.name, to) {
            // §6.4 fail closed: no verified auditor pin, no sealed send. Never the §6.2 fallback.
            if let Some(d) = &self.audit_mismatch {
                return Err(Error::Rejected {
                    code: "auditor_mismatch",
                    detail: d.clone(),
                });
            }
            let Some(pins) = &self.audit_pins else {
                return Err(Error::Rejected {
                    code: "auditor_missing",
                    detail: "no verified audit_key entry; refusing to seal".into(),
                });
            };
            let akid = pins.current.akid;
            let readers = [
                Reader { rkid, ek: &ek },
                Reader {
                    rkid: akid,
                    ek: &pins.current.pk,
                },
            ];
            let bus_id = &self.pins.bus_id;
            let info_c = frame::inbox_content_info(bus_id, &self.me.name, &rcp_s, &akid);
            let wrap_info = |k: &[u8; 16]| frame::inbox_wrap_info(bus_id, &self.me.name, &rcp_s, k);
            let fr = self.keys.seal_frame_to(&readers, &info_c, wrap_info, &aad, body)?;
            let bytes = fr
                .encode()
                .map_err(|_| Error::State("an audited frame did not encode"))?;
            (EncForm::Framed { akid }, bytes)
        } else {
            let info = seal::info(&self.pins.bus_id, &self.me.name, &rcp_s, &rkid);
            let (enc, sealed) = self.keys.seal_to(&ek, &info, &aad, body)?;
            (EncForm::Direct { enc }, sealed)
        };
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)?;
        let header = Header {
            typ: Typ::Msg,
            snd: self.me.name.clone(),
            rcp,
            txn,
            step,
            seq,
            nonce,
            ts: now,
            kind,
            class: opts.class,
            bh: hash::sha256(&sealed),
            blen: sealed.len() as u64,
            psh,
            enc: Some(Enc {
                suite: SUITE,
                rkid,
                form,
            }),
            bct: opts.bct,
            refs: opts.refs,
            deadline: opts.deadline,
            reply_to: opts.reply_to,
            att: None,
            rcpt: opts.receipt,
            tpc: None,
        };
        // A hand-off's recipient becomes a party in `post`, when the bus accepts the step, and
        // not here: a queued hand-off may yet be refused at flush (Q4-15).
        self.emit(header, Some(&sealed), now)
    }

    /// The ordered writes every outgoing step shares (§8.7 rule 1): reserve the step, sign the
    /// bytes, persist exactly those bytes, then post them. A kill point sits between each, so a
    /// crash anywhere leaves a state a test can reach.
    ///
    /// Both halves of the signer come through here — a sealed `msg` from `send` and an empty
    /// `ctl` receipt from `pickup` — because a receipt is a step like any other (§8.8) and must
    /// be as unrepeatable as one.
    fn emit(&mut self, header: Header, body: Option<&[u8]>, now: i64) -> Result<SendReceipt, Error> {
        // A security event on this signer's own chain stops signing here, at the one place every
        // new statement comes through (client-api §7). Everything the journal serves — `summary`,
        // `inbox`, `done`, `defer`, the owed acks — keeps working; a `pickup` does not, because
        // its §8.8 receipt is a signed step too and half a pickup is worse than none.
        self.refuse_if_halted()?;
        let (txn, step, seq) = (header.txn, header.step, header.seq);
        let payload = header.encode()?;
        // whom the pair line names
        let peer = match &header.rcp {
            Rcp::Inbox(to) => to.clone(),
            Rcp::Topic(_) => String::new(),
        };

        self.journal.reserve(&txn, step, now)?;
        let (id, envelope) = match self.sign_and_persist(&txn, step, seq, &payload, body, now) {
            Ok(v) => v,
            // a kill stands for a crash: nothing runs after it, and the restart burns the step
            Err(e @ Error::Killed(_)) => return Err(e),
            Err(e) => {
                // A step reserved here and never persisted can never be signed (rule 1), so its
                // transaction cannot go on. Burn it now rather than leave it `reserved` and the
                // next send on the transaction `ResignRefused` until a restart does the same.
                // If even that write fails the row stays `reserved` and `recover` burns it.
                let _ = self.journal.burn(&txn, step, now);
                return Err(e);
            }
        };
        self.kill_point(KillPoint::AfterPersistOutbox)?;

        let posted = self.post(
            &Step {
                txn,
                step,
                seq,
                msg_id: id,
                envelope: &envelope,
                body,
            },
            true,
        )?;
        Ok(match posted {
            Posted::Acked { msg_id, index, pair } => SendReceipt {
                msg_id,
                txn,
                step,
                index: Some(index),
                state: ACKED_BY_BUS,
                pair: pair.and_then(|c| crate::pairs::line(&peer, &c)),
            },
            Posted::Queued { msg_id } => SendReceipt {
                msg_id,
                txn,
                step,
                index: None,
                state: QUEUED,
                pair: None,
            },
        })
    }

    fn has_held(&self, to: &str) -> Result<bool, Error> {
        Ok(self.journal.held_sends(&self.pins.bus_id)?.iter().any(|h| h.rcpt == to))
    }

    /// Keep a send until its recipient's key can be read. Every refusal a live send would make
    /// of the body, the refs or the header is made now, not at release: the header is built over
    /// the body sealed to this signer's own key and encoded, then thrown away.
    fn hold(&mut self, to: &str, kind: Kind, body: &[u8], opts: SendOpts, now: i64) -> Result<SendReceipt, Error> {
        self.refuse_if_halted()?;
        let mut refs = opts.refs;
        refs.retain(|(k, _)| k != HELD_SINCE);
        // the receiver sees a late send as fresh by its accept time, so the age is signed
        refs.push((HELD_SINCE.to_string(), crate::utc(now)));
        let mut id = [0u8; 16];
        getrandom::fill(&mut id)?;
        let rcp = Rcp::Inbox(to.to_string());
        let rcp_s = rcp.to_string();
        let own = self.keys.kem_public().to_vec();
        let rkid = [0u8; 16];
        let aad = seal::slot_aad(&id, 1, 1, &self.me.name, &rcp_s)?;
        let info = seal::info(&self.pins.bus_id, &self.me.name, &rcp_s, &rkid);
        let (enc, sealed) = self.keys.seal_to(&own, &info, &aad, body)?;
        Header {
            typ: Typ::Msg,
            snd: self.me.name.clone(),
            rcp,
            txn: id,
            step: 1,
            seq: 1,
            nonce: [0; 16],
            ts: now,
            kind,
            class: opts.class.clone(),
            bh: hash::sha256(&sealed),
            blen: sealed.len() as u64,
            psh: None,
            enc: Some(Enc {
                suite: SUITE,
                rkid,
                form: EncForm::Direct { enc },
            }),
            bct: opts.bct.clone(),
            refs: refs.clone(),
            deadline: opts.deadline,
            reply_to: None,
            att: None,
            rcpt: opts.receipt,
            tpc: None,
        }
        .encode()?;
        let held = journal::HeldSend {
            id,
            rcpt: to.to_string(),
            kind: kind.as_str().to_string(),
            class: opts.class,
            refs,
            deadline: opts.deadline,
            bct: opts.bct,
            receipt: opts.receipt,
            body: body.to_vec(),
            held: now,
        };
        self.journal.hold(&held, &self.pins.bus_id)?;
        Ok(SendReceipt {
            msg_id: [0; 32],
            txn: [0; 16],
            step: 0,
            index: None,
            state: HELD,
            pair: None,
        })
    }

    /// Seal and send what is held (for `only`, or everyone), by the same path as a live send.
    /// A recipient whose key still cannot be read keeps all of theirs, in order. Returns how
    /// many the bus acknowledged.
    fn release_held(&mut self, only: Option<&str>) -> Result<usize, Error> {
        let mut acked = 0;
        let mut waiting: Vec<String> = Vec::new();
        // a bus this signer has left releases nothing, but the age limit still holds there
        let now = self.now();
        self.journal
            .expire_held_elsewhere(&self.pins.bus_id, now - HELD_MAX_S, now)?;
        for h in self.journal.held_sends(&self.pins.bus_id)? {
            // a suspend is temporary: what is held waits for the reactivation
            if self.halted.is_some() || self.paused {
                break;
            }
            if only.is_some_and(|to| to != h.rcpt) || waiting.contains(&h.rcpt) {
                continue;
            }
            let now = self.now();
            let gone = if now - h.held >= HELD_MAX_S {
                Some("held_expired")
            } else if h.deadline.is_some_and(|d| d < now + DEADLINE_MIN) {
                Some("deadline_passed")
            } else {
                None
            };
            let kind = Kind::parse(&h.kind);
            let (Some(kind), None) = (kind, gone) else {
                let code = gone.unwrap_or("state");
                self.journal.drop_held(&h, &self.pins.bus_id, code, now)?;
                continue;
            };
            let opts = SendOpts {
                class: h.class.clone(),
                refs: h.refs.clone(),
                deadline: h.deadline,
                bct: h.bct.clone(),
                receipt: h.receipt,
                ..Default::default()
            };
            self.releasing = Some(h.id);
            let sent = self.send_once(&h.rcpt, kind, &h.body, opts);
            self.releasing = None;
            match sent {
                Ok(r) => acked += usize::from(r.state == ACKED_BY_BUS),
                Err(e @ Error::Killed(_)) => return Err(e),
                // a halt keeps the row: an operator decides, not this loop
                Err(e) if self.halted.is_some() => return Err(e),
                Err(e) => {
                    let kept = self.journal.held_sends(&self.pins.bus_id)?.iter().any(|x| x.id == h.id);
                    let over = if kept { never_goes(&e) } else { outbox_failed(&e) };
                    if over {
                        self.journal.drop_held(&h, &self.pins.bus_id, e.code(), now)?;
                    } else {
                        // nothing later to this recipient goes before it
                        waiting.push(h.rcpt.clone());
                    }
                }
            }
        }
        Ok(acked)
    }

    /// The next step of the transaction a held message belongs to, back to its sender.
    pub fn reply(&mut self, to_msg: [u8; 32], body: &[u8], mut opts: SendOpts) -> Result<SendReceipt, Error> {
        let held = self.journal.inbox_ref(&to_msg)?.ok_or(Error::UnknownMsg(to_msg))?;
        let txn = held.txn.ok_or(Error::State("the message carries no transaction"))?;
        if opts.txn.is_some_and(|t| t != txn) {
            return Err(Error::State("reply names a different transaction"));
        }
        opts.txn = Some(txn);
        opts.reply_to = Some(to_msg);
        // A-243 P0b: the parent's `task` ref travels on the reply, so the ledger sees one task
        // across the exchange. A `task` the caller wrote wins; no room left means none is copied; a parent's `task`
        // that fails the ref lint is not copied (it was never linted on the way in).
        if !opts.refs.iter().any(|(k, _)| k == "task")
            && opts.refs.len() < MAX_REF_ENTRIES
            && let Some(t) = self
                .journal
                .inbox_refs(&to_msg)?
                .into_iter()
                .find(|(k, v)| k == "task" && crate::reflint::check_pair(k, v).is_ok())
        {
            opts.refs.push(t);
        }
        let to = held.sender;
        let receipt = self.send(&to, Kind::Reply, body, opts)?;
        // The item is now the agent's work in progress, not an unanswered request (client-api §2,
        // A4.3). This is advisory state, deliberately recorded *after* the send: the outbox row is
        // the durable fact, and a crash here leaves the item `new`, which only over-reports work
        // owed. It never under-reports it.
        self.journal.mark_in_flight(&to_msg)?;
        Ok(receipt)
    }

    /// The middle of [`Signer::emit`], between `reserve` and the post: sign the bytes and
    /// persist exactly those, with the kill points that make each gap reachable.
    fn sign_and_persist(
        &mut self,
        txn: &[u8; 16],
        step: u64,
        seq: u64,
        payload: &[u8],
        body: Option<&[u8]>,
        now: i64,
    ) -> Result<([u8; 32], Vec<u8>), Error> {
        self.kill_point(KillPoint::AfterReserve)?;
        let envelope = self.keys.sign_envelope(&self.pins.bus_id, payload)?;
        self.kill_point(KillPoint::AfterSign)?;
        let id = msg_id(&envelope);
        self.journal.persist_outbox_releasing(
            txn,
            step,
            &Outbound {
                msg_id: id,
                seq,
                envelope: &envelope,
                body,
            },
            self.releasing.as_ref(),
            now,
        )?;
        Ok((id, envelope))
    }

    /// Resend every pending row byte-identically (§8.4), refreshing bytes the bus calls stale
    /// (§8.4 refresh). Returns how many the bus acknowledged; see [`Recovery::refused`] for
    /// what a startup flush does with a refusal.
    pub fn flush(&mut self) -> Result<usize, Error> {
        // halted: nothing is posted, pre-signed rows included; they stay pending (§9.6)
        self.refuse_if_halted()?;
        let sent = self.flush_rows()?.0;
        Ok(sent + self.release_held(None)?)
    }

    /// On start (client-api §4.2): burned reservations abandon their transactions, pending
    /// bytes go out again, and the acks still owed are counted. A halted signer does the local
    /// part only (§9.6): the abandons are journal writes, and nothing is posted, so pending
    /// rows stay pending and `flushed` is 0.
    pub fn recover(&mut self) -> Result<Recovery, Error> {
        let now = self.now();
        let mut abandoned: Vec<[u8; 16]> = Vec::new();
        for (txn, step) in self.journal.burned()? {
            if self.journal.burn(&txn, step, now)? && !abandoned.contains(&txn) {
                abandoned.push(txn);
            }
        }
        let (flushed, refused) = if self.halted.is_some() {
            (0, Vec::new())
        } else {
            let (sent, refused) = self.flush_rows()?;
            (sent + self.release_held(None)?, refused)
        };
        // Advisory: a bus that will not answer leaves the note for the next start.
        let (bus_behind, bad_note_removed) = self.bus_behind_after_flush().unwrap_or((None, false));
        // never removed or rewritten here, readable or not: a human clears it
        let (bus_ahead, bus_ahead_unreadable) = match self.journal.meta(RESYNC_BUS_AHEAD)? {
            None => (None, None),
            Some(note) => match parse_ahead(&note) {
                Some(a) => (Some(a), None),
                None => (None, Some(note.len())),
            },
        };
        Ok(Recovery {
            abandoned,
            flushed,
            refused,
            acks_pending: self.journal.pending_acks()?.len(),
            bus_behind,
            bad_note_removed,
            bus_ahead,
            bus_ahead_unreadable,
        })
    }

    /// The [`RESYNC_BUS_AHEAD`] note, when there is one that parses.
    pub fn bus_ahead(&self) -> Result<Option<BusAhead>, Error> {
        Ok(self.journal.meta(RESYNC_BUS_AHEAD)?.as_deref().and_then(parse_ahead))
    }

    /// The length of a [`RESYNC_BUS_AHEAD`] note that is there but does not parse.
    pub fn bus_ahead_unreadable(&self) -> Result<Option<usize>, Error> {
        Ok(self
            .journal
            .meta(RESYNC_BUS_AHEAD)?
            .filter(|n| parse_ahead(n).is_none())
            .map(|n| n.len()))
    }

    /// After a flush: is the transaction [`RESYNC_BUS_BEHIND`] names still one where the bus
    /// counts fewer of our envelopes, with nothing of it left pending or in doubt? The bus is
    /// asked again only in that case. A note the bus no longer bears out is removed, so a
    /// settled disagreement costs no call at the next start. Ahead is not judged here: that is
    /// [`Signer::resync`]'s rule 3, on the next refused step. A note that names no transaction
    /// is removed and said (the second value; [`Recovery::bad_note_removed`]).
    fn bus_behind_after_flush(&mut self) -> Result<(Option<BusBehind>, bool), Error> {
        let Some(note) = self.journal.meta(RESYNC_BUS_BEHIND)? else {
            return Ok((None, false));
        };
        let Some(txn) = note_txn(&note) else {
            self.journal.delete_meta(RESYNC_BUS_BEHIND)?;
            return Ok((None, true));
        };
        let pending = self.journal.pending_outbox()?.iter().any(|r| r.txn == txn);
        if pending || self.journal.seq_in_doubt(&txn)?.is_some() {
            return Ok((None, false));
        }
        let (row, bus_seq) = self.txn_state(&txn)?;
        if bus_seq < row.my_last_seq {
            return Ok((
                Some(BusBehind {
                    txn,
                    bus_seq,
                    journal_seq: row.my_last_seq,
                }),
                false,
            ));
        }
        self.journal.delete_meta(RESYNC_BUS_BEHIND)?;
        Ok((None, false))
    }

    // ---- the periodic jobs (D29: time is a job, not a second signer) -----------------------

    /// One check-in (A4.6, client-api §3 `checkin`).
    ///
    /// The row goes in the journal **whatever the bus answers**, including nothing at all: it is
    /// this host's own record that it was alive and what it was doing, and the degraded case is
    /// exactly when that record matters. The bus answers `not_implemented` until the M5
    /// evaluator exists, which is still the bus answering — a check-in made, not a failure.
    ///
    /// What this does *not* do is decide whether anyone is `stale` or `lost`. That verdict is
    /// the evaluator's half of A4.6: it needs state no client holds, so M4 does not claim it.
    /// A-253: the next `status_set` sequence number, persisted BEFORE it is sent so a crash
    /// between the two never reuses one. The counter lives in the journal (`meta` key
    /// `status_seq`). If it is lost (a journal wiped or restored from an old copy) the next
    /// number is 1, the bus refuses it as `conflict` (its stored row is higher), and this sender
    /// stays refused until the bus floor for it is reset by the operator or the counter is
    /// restored. That is deliberate: a status row is never replayable, and the bus cannot tell a
    /// lost counter from a replay.
    fn next_status_seq(&mut self) -> Result<u64, Error> {
        let last = self
            .journal
            .meta(STATUS_SEQ_KEY)?
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let next = last.saturating_add(1);
        self.journal.set_meta(STATUS_SEQ_KEY, next.to_string().as_bytes())?;
        Ok(next)
    }

    pub fn check_in(&mut self) -> Result<Status, Error> {
        let now = self.now();
        // §9.6: a halted signer still checks in, as `blocked`, with its usual task_class
        let status = if self.halted.is_some() {
            Status::Blocked
        } else {
            self.health.status(now)
        };
        let task_class = self.health.task_class.clone();
        // A-253: the old `checkin` op is deprecated; the presence row is a `status_set`, sent
        // only when it changes or a non-idle row is due its refresh (10 min), and the refresh
        // runs only while a task event was seen in the last 15 min.
        let row = self.health.wire_status(now, self.halted.is_some());
        let answered = if self.health.status_send_due(&row, now) {
            let seq = self.next_status_seq()?;
            let req = self.sign(
                Args::StatusSet {
                    state: row.0,
                    ref_id: row.1.clone(),
                    seq,
                },
                now,
            )?;
            let r = self.ask("status_set", &req, now);
            // Marked sent only when the bus answered (a refusal is still an answer). A link that
            // is down leaves the row due, so the next check-in, at most one per
            // CHECKIN_PERIOD_S, is the probe that finds the bus again and owes the flush.
            if !matches!(r, Err(Error::Bus(bus::Error::Http(_)))) {
                self.health.status_sent = Some((row.0, row.1, now));
            }
            r
        } else {
            Ok(Value::Null)
        };
        self.journal.record_checkin(now, status.as_str(), &task_class)?;
        self.health.last_checkin = Some(now);
        match answered {
            Ok(_) => Ok(status),
            // A bus that refuses still heard it, and an unreachable bus is the degraded case
            // working as specified. Neither is this call's news to break on: `summary` reports
            // `bus_reachable` and `bus_unreachable_since`, which `ask` has just updated.
            Err(Error::Bus(bus::Error::Bus { .. } | bus::Error::Http(_))) => Ok(status),
            Err(e) => Err(e),
        }
    }

    /// A-253: set this signer's own status row to `state` and `ref_id` (a task id; empty for
    /// `idle`). `paused` is not a wire state. The sequence number is taken, and persisted, before
    /// the send, so a crash never reuses one. A refusal comes back as the bus's error.
    pub fn set_status(&mut self, state: Status, ref_id: &str) -> Result<(), Error> {
        let now = self.now();
        let seq = self.next_status_seq()?;
        let req = self.sign(
            Args::StatusSet {
                state,
                ref_id: ref_id.to_string(),
                seq,
            },
            now,
        )?;
        // the explicit status is the agent's own word: the next check-in repeats it, not a guess
        self.health.note_explicit(state, ref_id, now);
        let r = self.ask("status_set", &req, now).map(|_| ());
        // Same rule as check_in: a link that is down leaves the row due, so it is sent again.
        if !matches!(r, Err(Error::Bus(bus::Error::Http(_)))) {
            self.health.status_sent = Some((state, ref_id.to_string(), now));
        }
        r
    }

    /// A-253: a pickup returned a work message on `txn`: remember it and set `working` on it now.
    /// Best effort: the pickup has already succeeded, so a status the bus refuses is the
    /// caller's to log, never a reason to fail the pickup.
    pub fn task_seen(&mut self, txn: &[u8]) -> Result<(), Error> {
        let now = self.now();
        let r = hex::encode(txn);
        self.health.saw_task(&r, now);
        self.set_status(Status::Working, &r)
    }

    /// A-253: the bus's roll-up of every agent's status row: counts by state and one line per
    /// agent. Not a message; reading it wakes no one.
    pub fn status_summary(&mut self) -> Result<StatusRoll, Error> {
        self.refuse_if_halted()?;
        let now = self.now();
        let req = self.sign(Args::StatusSummary, now)?;
        let v = self.ask("status_summary", &req, now)?;
        StatusRoll::from_cbor(&v)
            .ok_or_else(|| Error::Bus(bus::Error::Reply("status_summary: unreadable reply".into())))
    }

    /// A-282: what became of each message this identity sent to `peer`, newest first: id,
    /// state and time, never content. Read only; it wakes no one.
    pub fn sent_status(&mut self, peer: &str) -> Result<Vec<crate::pairs::SentRow>, Error> {
        self.refuse_if_halted()?;
        let now = self.now();
        let req = self.sign(Args::SentStatus { peer: peer.into() }, now)?;
        let v = self.ask("sent_status", &req, now)?;
        crate::pairs::from_sent(&v).ok_or_else(|| Error::Bus(bus::Error::Reply("sent_status: unreadable reply".into())))
    }

    /// A-283 (§6.4): the wrapped deployment audit key `akid`, for an `audit_readers` identity.
    ///
    /// Read-only and signed under this signer's own identity; the bus refuses anyone else with
    /// `acl_denied`, and a shredded key with `shredded`. Those codes come back as
    /// [`Error::Bus`] unchanged. No other path to the key exists here: it is not read from the
    /// store, a journal or a config file.
    pub fn audit_key_get(&mut self, akid: [u8; 16]) -> Result<Vec<u8>, Error> {
        self.refuse_if_halted()?;
        let now = self.now();
        let req = self.sign(Args::AuditKeyGet { akid }, now)?;
        let v = self.ask("audit_key_get", &req, now)?;
        match audit_field(&v, 1) {
            Some(Value::Bytes(w)) => Ok(w.clone()),
            _ => Err(Error::State("an audit_key_get reply is malformed")),
        }
    }

    /// A-283 (§6.4): read one message through the inbox audit, as an `audit_readers` identity.
    ///
    /// The bus appends its `audit-read` ledger entry before it returns any byte, so a reply
    /// here means the read is already on the ledger. An empty `reason` is refused here with no
    /// request sent (the bus would answer `bad_header`). A caller outside `audit_readers`
    /// gets `acl_denied` from the bus and no bytes.
    pub fn audit_get(&mut self, msg_id: [u8; 32], reason: &str) -> Result<AuditRead, Error> {
        if reason.trim().is_empty() {
            return Err(Error::State("audit_get needs a reason"));
        }
        self.refuse_if_halted()?;
        let now = self.now();
        let req = self.sign(
            Args::AuditGet {
                msg_id,
                reason: reason.to_string(),
            },
            now,
        )?;
        let v = self.ask("audit_get", &req, now)?;
        let envelope = match audit_field(&v, 1) {
            Some(Value::Bytes(e)) => e.clone(),
            _ => return Err(Error::State("an audit_get reply is malformed")),
        };
        let body = match audit_field(&v, 2) {
            Some(Value::Bytes(b)) => Some(b.clone()),
            Some(Value::Null) | None => None,
            _ => return Err(Error::State("an audit_get reply is malformed")),
        };
        Ok(AuditRead { envelope, body })
    }

    /// A-283 (§6.4): read one sealed row of the historical import, as an `audit_readers`
    /// identity. The bus answers an imported id with no envelope; a live id is read with
    /// [`Signer::audit_get`]. Ledgered before any byte is returned, like `audit_get`.
    pub fn audit_get_imported(&mut self, id: [u8; 32], reason: &str) -> Result<ImportedRead, Error> {
        if reason.trim().is_empty() {
            return Err(Error::State("audit_get needs a reason"));
        }
        self.refuse_if_halted()?;
        let now = self.now();
        let req = self.sign(
            Args::AuditGet {
                msg_id: id,
                reason: reason.to_string(),
            },
            now,
        )?;
        let v = self.ask("audit_get", &req, now)?;
        let bad = || Error::State("an imported audit_get reply is malformed");
        let (Some(Value::Bytes(body_ct)), Some(Value::Text(origin)), Some(record)) =
            (audit_field(&v, 2), audit_field(&v, 3), audit_field(&v, 4))
        else {
            return Err(bad());
        };
        let (Some(Value::Bytes(akid)), Some(Value::Integer(anchor)), Some(Value::Bytes(mh))) =
            (audit_field(&v, 5), audit_field(&v, 6), audit_field(&v, 7))
        else {
            return Err(bad());
        };
        Ok(ImportedRead {
            body_ct: body_ct.clone(),
            origin: origin.clone(),
            record: record.clone(),
            akid: <[u8; 16]>::try_from(akid.as_slice()).map_err(|_| bad())?,
            anchor: u64::try_from(i128::from(*anchor)).map_err(|_| bad())?,
            manifest_hash: <[u8; 32]>::try_from(mh.as_slice()).map_err(|_| bad())?,
        })
    }

    /// A-283 (§7.1): stage a manifest and up to 64 rows of the historical import, as a current
    /// admin. Returns how many rows the bus stored and the manifest hash. Nothing is readable
    /// until [`Signer::audit_import_seal`] succeeds.
    pub fn audit_import_put(&mut self, manifest: &[u8], rows: &[Vec<u8>]) -> Result<ImportStaged, Error> {
        if rows.len() > plasma_core_proto::import::MAX_PUT_ROWS {
            return Err(Error::State("audit_import_put takes at most 64 rows"));
        }
        self.refuse_if_halted()?;
        let now = self.now();
        let req = self.sign(
            Args::AuditImportPut {
                manifest: manifest.to_vec(),
                rows: rows.to_vec(),
            },
            now,
        )?;
        let v = self.ask("audit_import_put", &req, now)?;
        let bad = || Error::State("an audit_import_put reply is malformed");
        let (Some(Value::Integer(n)), Some(Value::Bytes(mh))) = (audit_field(&v, 1), audit_field(&v, 2)) else {
            return Err(bad());
        };
        Ok(ImportStaged {
            staged: u64::try_from(i128::from(*n)).map_err(|_| bad())?,
            manifest_hash: <[u8; 32]>::try_from(mh.as_slice()).map_err(|_| bad())?,
        })
    }

    /// A-283 (§7.1): seal the staged chain with `t` admin signatures over
    /// `plasma_core_proto::import::seal_signed(bus_id, head, manifest_hash)` made out of band.
    /// Returns the anchor ledger index and the row count.
    pub fn audit_import_seal(
        &mut self,
        head: [u8; 32],
        manifest_hash: [u8; 32],
        sigs: Vec<(String, Vec<u8>)>,
    ) -> Result<(u64, u64), Error> {
        self.refuse_if_halted()?;
        let now = self.now();
        let req = self.sign(
            Args::AuditImportSeal {
                head,
                manifest_hash,
                sigs,
            },
            now,
        )?;
        let v = self.ask("audit_import_seal", &req, now)?;
        let bad = || Error::State("an audit_import_seal reply is malformed");
        let (Some(Value::Integer(a)), Some(Value::Integer(n))) = (audit_field(&v, 1), audit_field(&v, 2)) else {
            return Err(bad());
        };
        Ok((
            u64::try_from(i128::from(*a)).map_err(|_| bad())?,
            u64::try_from(i128::from(*n)).map_err(|_| bad())?,
        ))
    }

    /// A-283 (§7.1): list the messages sent in a time window, as an `audit_readers` identity.
    ///
    /// Metadata only (id, from, to, kind, re, ts, size), oldest first; never a body. The bus
    /// appends its `audit-window` ledger entry before it returns any row, so a reply here means
    /// the read is already on the ledger. A blank `reason`, `max` 0 or `since` after `until` is
    /// refused here with no request sent. A caller outside `audit_readers` gets `acl_denied`.
    pub fn audit_window(&mut self, since: u64, until: u64, max: u64, reason: &str) -> Result<AuditWindow, Error> {
        if reason.trim().is_empty() {
            return Err(Error::State("audit_window needs a reason"));
        }
        if max == 0 || since > until {
            return Err(Error::State("audit_window needs max > 0 and since <= until"));
        }
        self.refuse_if_halted()?;
        let now = self.now();
        let req = self.sign(
            Args::AuditWindow {
                since,
                until,
                max,
                reason: reason.to_string(),
            },
            now,
        )?;
        let v = self.ask("audit_window", &req, now)?;
        let bad = || Error::State("an audit_window reply is malformed");
        let Some(Value::Array(items)) = audit_field(&v, 1) else {
            return Err(bad());
        };
        let truncated = match audit_field(&v, 2) {
            Some(Value::Bool(b)) => *b,
            _ => return Err(bad()),
        };
        let mut rows = Vec::with_capacity(items.len());
        for it in items {
            let id = match audit_field(it, 1) {
                Some(Value::Bytes(b)) => <[u8; 32]>::try_from(b.as_slice()).map_err(|_| bad())?,
                _ => return Err(bad()),
            };
            let text = |k: i64| match audit_field(it, k) {
                Some(Value::Text(t)) => Ok(t.clone()),
                _ => Err(bad()),
            };
            let re = match audit_field(it, 5) {
                Some(Value::Bytes(b)) => Some(<[u8; 32]>::try_from(b.as_slice()).map_err(|_| bad())?),
                Some(Value::Null) | None => None,
                _ => return Err(bad()),
            };
            let num = |k: i64| match audit_field(it, k) {
                Some(Value::Integer(i)) => u64::try_from(i128::from(*i)).map_err(|_| bad()),
                _ => Err(bad()),
            };
            rows.push(AuditRow {
                id,
                from: text(2)?,
                to: text(3)?,
                kind: text(4)?,
                re,
                ts: num(6)?,
                size: num(7)?,
            });
        }
        Ok(AuditWindow { rows, truncated })
    }

    /// The §9.6 self-watch: re-confirm this signer's own chain, and stop signing if an admin
    /// has acted on it. Also what keeps `registry_checked_at` moving while nothing is sent.
    ///
    /// A regression, an unexpected own entry, an admin `revoke`/`recover`, or a `revoke_key` of
    /// the current signing kid halts the signer **now**, and no later tick clears it: the state is
    /// sticky by construction (`halt` only sets, never unsets) because the operator, not a retry,
    /// is what resolves a security event. A `suspend` only pauses: the pause is set or cleared by
    /// each verdict, so an admin `reactivate` resumes signing (F-238).
    pub fn watch_self(&mut self) -> Result<SelfWatch, Error> {
        let now = self.now();
        let me = self.me.name.clone();
        if let Err(e) = self.refresh_subject(&me, now) {
            return Err(self.halt_for(e));
        }
        let verdict = match self.view.self_watch(&me) {
            Ok(v) => v,
            Err(e) => return Err(self.halt_for(e.into())),
        };
        if let SelfWatch::StopSigning(op) = verdict {
            self.halt("stopped_signing", format!("an admin {} on my own subject", op.as_str()));
        }
        self.paused = verdict == SelfWatch::Paused;
        self.health.last_refresh = Some(now);
        Ok(verdict)
    }

    /// a139 §S14 step 2, the `whoami` check a self-update's `selfcheck` child runs on `send_on`
    /// before anything changes. It passes only when:
    ///
    /// 1. no halt is kept in the journal, and the own chain, refetched and verified to the
    ///    pinned root, neither stops this signer (StopSigning) nor suspends it (Paused); and
    /// 2. a fresh random nonce signed by this signer's key verifies against the current signing
    ///    key of that chain ([`registry_view::signs_as_current`]).
    ///
    /// It writes nothing to disk: the chain is held in memory only
    /// ([`ClientView::refresh_unpersisted`]), a verdict that would halt is returned instead,
    /// and the one bus op is the `registry_get` read. So it works over the read-only inspector,
    /// beside the live writer. It does replace this signer's in-memory view of its own subject,
    /// so only the `selfcheck` child calls it, never a live signer (red-keep d2b1 NIT 4). What it does not prove (the bus accepting this signer's
    /// requests: skew, audience, the allowlist) is the first real op's, after the swap.
    pub fn preflight_whoami(&mut self) -> Result<(), Error> {
        self.refuse_if_halted()?;
        let now = self.now();
        let me = self.me.name.clone();
        self.view
            .refresh_unpersisted(&mut self.link, &self.me, &self.pins, &me, now)?;
        let stop = |code: &'static str, detail: String| Error::Halted { code, detail };
        match self.view.self_watch(&me)? {
            SelfWatch::Ok => {}
            SelfWatch::Paused => {
                return Err(stop("identity_suspended", "an admin suspend on my own subject".into()));
            }
            SelfWatch::StopSigning(op) => {
                return Err(stop(
                    "stopped_signing",
                    format!("an admin {} on my own subject", op.as_str()),
                ));
            }
        }
        let state = self
            .view
            .subject(&me)
            .and_then(|s| s.state.as_ref())
            .ok_or_else(|| stop("whoami_failed", format!("{me}: no chain of my own on the bus")))?;
        registry_view::signs_as_current(state, &self.me).map_err(|d| stop("whoami_failed", d))
    }

    /// Pin the deployment auditor keys from the verified `admins` chain (§6.4), and, when audit
    /// is on, check the pinned current key against the bus's `audit_key_info` set (set
    /// membership, so a rotation window does not fail every signer). [`Signer::tick`] calls it
    /// on the first tick after start and on every admins refresh while `audit_mode` is not
    /// `off`; it must have run before the first sealed send in `accept`/`required`, and until it
    /// has, sealed sends refuse with `auditor_missing`.
    ///
    /// The pin source is the view only; `audit_key_info` is a consistency check and never
    /// supplies a key. On a mismatch the pins are kept (received frames may still name them)
    /// but sealed sends refuse with `auditor_mismatch`. If the check cannot run (bus
    /// unreachable) nothing changes, so a signer never seals to a key it has not yet checked.
    /// A mismatch is also returned as `auditor_mismatch`, so the caller reports it at once.
    pub fn pin_audit_keys(&mut self) -> Result<(), Error> {
        let now = self.now();
        self.refresh_subject(registry::SUBJECT_ADMINS, now)?;
        let pins = self.view.audit_pins(now);
        let mismatch = match (&pins, self.audit.mode) {
            (Some(p), AuditMode::Accept | AuditMode::Required) => {
                let req = self.sign(Args::AuditKeyInfo, now)?;
                let set = audit_key_set(&self.ask("audit_key_info", &req, now)?)?;
                let want = (p.current.akid, hash::sha256(&p.current.pk));
                (!set.contains(&want)).then(|| {
                    format!(
                        "the pinned auditor key {} is not in the bus's audit_key_info set",
                        hex::encode(p.current.akid)
                    )
                })
            }
            _ => None,
        };
        self.audit_pins = pins;
        self.audit_mismatch = mismatch.clone();
        // loud at once (§6.4): the caller reports it; signed-only traffic still flows
        match mismatch {
            Some(detail) => Err(Error::Rejected {
                code: "auditor_mismatch",
                detail,
            }),
            None => Ok(()),
        }
    }

    /// Halt for the §9.6 security events, and pass anything else through untouched: a bus that
    /// could not be reached is not a reason to stop signing (that is the degraded case).
    fn halt_for(&mut self, e: Error) -> Error {
        match &e {
            Error::View(ViewError::Regressed { .. }) => self.halt("registry_regressed", e.to_string()),
            Error::View(ViewError::Unexpected { .. }) => self.halt("registry_unexpected", e.to_string()),
            _ => {}
        }
        e
    }

    /// One maintenance pass — D29's tick, driven by a ticker thread that submits it to the same
    /// job queue as the transports, so the single signer thread still does all the work (D27).
    ///
    /// It **never** fails the caller: a tick that cannot reach the bus is the normal degraded
    /// case, so what a due job refused with is named in [`Upkeep::trouble`] rather than ending
    /// the loop that drives it. Nothing is due on most ticks, and a tick with nothing due makes
    /// no bus call at all — which is what lets the ticker wake often and the periods stay exact.
    ///
    /// The order is deliberate: the check-in is also the probe that discovers a bus is back, so
    /// the flush that edge owes runs in the same tick, ahead of the housekeeping refresh.
    ///
    /// A row can also stay `pending` with no outage at all: the bus answered `store_unavailable`
    /// or `rate_limited`, or its answer was lost. No edge follows, so the tick looks for such rows
    /// itself. The bytes are the stored ones, which the bus takes at most once (§8.4).
    pub fn tick(&mut self) -> Upkeep {
        let now = self.now();
        let mut up = Upkeep::default();
        if self.health.checkin_due(now) {
            match self.check_in() {
                Ok(status) => up.checked_in = Some(status),
                Err(e) => up.trouble.push(format!("checkin: {e}")),
            }
        }
        // halted: the owed flush is not taken, so the rows stay queued and stay owed (§9.6)
        if self.halted.is_none() && (self.health.take_flush_owed() || self.resend_due(now)) {
            self.health.resend_after = now + RESEND_PERIOD_S;
            match self.flush() {
                Ok(n) => up.flushed = n,
                Err(e) => up.trouble.push(format!("flush: {e}")),
            }
        }
        // The owed acks' "background" (client-api §3 `done`) is this tick and no second timer.
        if self.health.reachable() && self.halted.is_none() {
            match self.release_held(None) {
                Ok(n) => up.flushed += n,
                Err(e) => up.trouble.push(format!("held: {e}")),
            }
            match self.retry_acks() {
                Ok(n) => up.acks_settled = n,
                Err(e) => up.trouble.push(format!("acks: {e}")),
            }
        }
        // A-282: an item the agent is still on must not run into the delivery limit.
        if self.health.reachable() && self.halted.is_none() && !self.paused {
            match self.renew_holds() {
                Ok(n) => up.renewed = n,
                Err(e) => up.trouble.push(format!("renew: {e}")),
            }
        }
        let refreshed = self.health.refresh_due(now) && self.halted.is_none();
        if refreshed {
            match self.watch_self() {
                Ok(v) => up.self_watch = Some(v),
                Err(e) => up.trouble.push(format!("self_watch: {e}")),
            }
        }
        // S0.3: the bus's own inbox counts, read-only (no lease, no delivery). The attempt is
        // dated whatever it came to, so a bus that is down is asked once a period, not once a
        // tick; an unreachable bus is `summary`'s news (`bus_reachable`), not this job's.
        // Not while halted: the poll is a signed request like any other (Q5 port).
        if self.halted.is_none() && self.health.inbox_poll_due(now) {
            self.health.last_inbox_poll = Some(now);
            match self.poll_inbox() {
                Ok(()) => up.inbox_polled = true,
                Err(Error::Bus(bus::Error::Http(_))) => {}
                Err(e) => up.trouble.push(format!("inbox_summary: {e}")),
            }
        }
        // §6.4: the auditor pin is taken on the first tick (start) and again on every admins
        // refresh, before any sealed send can need it. Never run, sealed sends refuse with
        // `auditor_missing`, so a signer that skips this fails closed rather than open.
        if self.audit.mode != AuditMode::Off
            && self.halted.is_none()
            && (refreshed || self.audit_pins.is_none())
            && let Err(e) = self.pin_audit_keys()
        {
            up.trouble.push(format!("audit_pin: {e}"));
        }
        up
    }

    /// Whether the tick has rows to resend to a bus that is reachable. Not while suspended: the
    /// bus would refuse the row, and a refusal fails it for good. A journal that cannot be read
    /// answers yes, so that the flush reports the fault.
    fn resend_due(&self, now: i64) -> bool {
        self.health.reachable()
            && !self.paused
            && now >= self.health.resend_after
            && !matches!(self.journal.pending_outbox(), Ok(rows) if rows.is_empty())
    }

    /// One `inbox_summary` call, cached in the health record for `summary` to read (S0.3).
    ///
    /// A halted signer does not poll: the request is signed, and a halt signs nothing (Q5
    /// port). Any failure, a transport failure, an error answer or a reply that cannot be read,
    /// clears the cache: the counts are then absent, never last-known (Q5 port).
    pub fn poll_inbox(&mut self) -> Result<(), Error> {
        if let Some((code, detail)) = &self.halted {
            return Err(Error::Halted {
                code,
                detail: detail.clone(),
            });
        }
        let now = self.now();
        let counts = self.read_inbox_counts(now);
        self.health.on_bus = counts.as_ref().ok().copied();
        counts.map(|_| ())
    }

    fn read_inbox_counts(&mut self, now: i64) -> Result<crate::health::BusCounts, Error> {
        let req = bus::sign_request(&self.me, &self.pins.bus_id, Args::InboxSummary, now)?;
        let v = self.ask("inbox_summary", &req, now)?;
        let Value::Map(m) = v else {
            return Err(Error::Bus(bus::Error::Reply(
                "inbox_summary result is not a map".into(),
            )));
        };
        Ok(crate::health::BusCounts {
            deliverable: bus::uint(&m, 1, "deliverable")?,
            in_flight: bus::uint(&m, 2, "in_flight")?,
            dead: bus::uint(&m, 3, "dead")?,
            at: now,
        })
    }

    /// Learn the other parties' state for a transaction (`txn_state`). The head only moves
    /// forward and our own high-water mark and `seq` are never touched (§8.7 rule 2), so a bus
    /// claiming a lower head cannot talk this signer into re-signing a step.
    ///
    /// The bus's count of our own envelopes is compared with the journal's, and never adopted:
    ///
    /// - **bus ahead of the journal**: the bus holds envelopes of ours this journal has no
    ///   record of signing, so the journal is missing part of this transaction. That is §8.7
    ///   rule 3: the transaction is abandoned here, locally (nothing is sent to the bus), and
    ///   the answer is [`Error::TxnAbandoned`]. Pickups and `done` in it still work; only new
    ///   steps are refused. It is recorded under [`RESYNC_BUS_AHEAD`] and kept, since it may
    ///   be a second signer with this key ([`BusAhead`]). One note holds the first sighting
    ///   unchanged; a later one only bumps its count and `last_txn`. A note that does not parse
    ///   is left exactly as it is (the abandon still happens).
    /// - **equal**: nothing to learn about ourselves; the caller retries as before.
    /// - **bus behind the journal**: legitimate while a step is pending or in doubt, so nothing
    ///   changes and the next step still follows the journal (the bus then refuses it, which is
    ///   the fail-closed answer). It is recorded in the journal's `meta` under
    ///   [`RESYNC_BUS_BEHIND`] so a lasting disagreement can be seen.
    pub fn resync(&mut self, txn: &[u8; 16]) -> Result<TxnRow, Error> {
        let (row, bus_seq) = self.txn_state(txn)?;
        let now = self.now();
        if bus_seq > row.my_last_seq {
            let note = match self.journal.meta(RESYNC_BUS_AHEAD)? {
                None => Some(BusAhead {
                    txn: *txn,
                    bus_seq,
                    journal_seq: row.my_last_seq,
                    at: now,
                    later: 0,
                    last_txn: *txn,
                }),
                Some(old) => parse_ahead(&old).map(|a| {
                    if a.last_txn == *txn {
                        a // the same refusal seen again
                    } else {
                        BusAhead {
                            later: a.later.saturating_add(1),
                            last_txn: *txn,
                            ..a
                        }
                    }
                }),
            };
            if let Some(a) = note {
                self.journal.set_meta(RESYNC_BUS_AHEAD, render_ahead(&a).as_bytes())?;
            }
            self.journal.abandon_txn(txn, now)?;
            return Err(Error::TxnAbandoned(*txn));
        }
        if bus_seq < row.my_last_seq {
            let note = format!(
                "txn {} bus my_last_seq {} journal my_last_seq {} at {}",
                hex::encode(txn),
                bus_seq,
                row.my_last_seq,
                now
            );
            self.journal.set_meta(RESYNC_BUS_BEHIND, note.as_bytes())?;
        }
        Ok(row)
    }

    /// `resync`, plus the bus's own count of this signer's envelopes in the chain. That count is
    /// a claim: it is used only where believing it cannot lower anything (see `settle`).
    fn txn_state(&mut self, txn: &[u8; 16]) -> Result<(TxnRow, u64), Error> {
        let now = self.now();
        let req = self.sign(Args::TxnState { txn: *txn }, now)?;
        let v = self.ask("txn_state", &req, now)?;
        let Value::Map(m) = v else {
            return Err(Error::Bus(bus::Error::Reply("txn_state result is not a map".into())));
        };
        let last_step = bus::uint(&m, 1, "last_step")?;
        let bus_seq = bus::uint(&m, 3, "my_last_seq")?;
        let head: Option<[u8; 32]> = match bus::field(&m, 2) {
            Some(Value::Bytes(b)) => b.as_slice().try_into().ok(),
            _ => None,
        };
        if let (true, Some(h)) = (last_step > 0, head) {
            self.journal.observe_head(txn, last_step, &h, now)?;
        }
        let row = self
            .journal
            .txn(txn)?
            .ok_or(Error::State("no transaction row after a resync"))?;
        Ok((row, bus_seq))
    }

    /// Decide a sequence number a `step_taken` refusal left in doubt (§8.7 rule 2), if it can
    /// be decided. It comes back only when the journal holds another sender's verified
    /// statement for the refused step. It stays used when the bus itself counts it as stored
    /// (`ask`: one `txn_state`). Otherwise it stays in doubt and `refuse_if_unproven` stops the
    /// next signature. A bus that lies here can stall this signer in one transaction; it cannot
    /// get two envelopes with one number out of it.
    fn settle(&mut self, txn: &[u8; 16], ask: bool) -> Result<(), Error> {
        if self.journal.seq_in_doubt(txn)?.is_none() {
            return Ok(());
        }
        if self.journal.seq_give_back(txn, &self.me.name)? || !ask {
            return Ok(());
        }
        // the others' state may have moved on; ours is never rewritten by this answer
        if let Ok((_, bus_seq)) = self.txn_state(txn)
            && let Some((step, seq)) = self.journal.seq_in_doubt(txn)?
            && bus_seq >= seq
        {
            self.journal.seq_keep(txn, step)?;
        }
        Ok(())
    }

    fn refuse_if_unproven(&self, txn: &[u8; 16]) -> Result<(), Error> {
        match self.journal.seq_in_doubt(txn)? {
            Some((step, _)) => Err(Error::StepUnproven { txn: *txn, step }),
            None => Ok(()),
        }
    }

    // ---- the parts the public calls are made of -------------------------------------------

    /// A-139 S7: whether `row` belongs to the bus this signer is pinned to. A row with no bus
    /// ('' before adoption) can only be from the one bus a schema-1 build knew, which is this one.
    fn on_this_bus(&self, row: &journal::TxnRow) -> bool {
        row.bus_id.is_empty() || row.bus_id == self.pins.bus_id
    }

    /// The transaction a `send` belongs to. A named transaction with no journal row is one this
    /// signer has no record of signing in: it is abandoned, not continued (§8.7 rule 3,
    /// client-api §4.2 "journal missing").
    fn txn_for(&mut self, to: &str, opts: &SendOpts, now: i64) -> Result<[u8; 16], Error> {
        let Some(txn) = opts.txn else {
            let mut txn = [0u8; 16];
            getrandom::fill(&mut txn)?;
            self.journal.open_txn(&txn, &[self.me.name.as_str(), to], None, now)?;
            return Ok(txn);
        };
        match self.journal.txn(&txn)? {
            None => {
                self.journal.abandon_txn(&txn, now)?;
                Err(Error::TxnAbandoned(txn))
            }
            Some(row) if row.abandoned => Err(Error::TxnAbandoned(txn)),
            Some(_) => Ok(txn),
        }
    }

    /// Who this signer may address in an existing transaction (client-api §8 `txn_not_party`).
    ///
    /// A recipient passes when the row names it as a party, or when the send answers a held
    /// message of this transaction from that recipient: a transaction first seen through its
    /// head (`observe_head`) has no party list, and a reply to its opener must still go. A
    /// hand-off brings a new party into the chain, so it passes and `Ok(true)` says so; `post`
    /// records the recipient once the bus accepts the step (never here). Anything else is refused, an empty party list included: a peer this signer cannot show
    /// is a party is not one it continues a chain with (fail closed).
    fn check_party(
        &self,
        row: &journal::TxnRow,
        to: &str,
        kind: Kind,
        reply_to: Option<[u8; 32]>,
    ) -> Result<bool, Error> {
        if row.parties.iter().any(|p| p == to) {
            return Ok(false);
        }
        if kind == Kind::Handoff {
            return Ok(true);
        }
        if let Some(r) = reply_to
            && let Some(held) = self.journal.inbox_ref(&r)?
            && held.txn == Some(row.txn)
            && held.sender == to
        {
            return Ok(false);
        }
        Err(Error::NotParty {
            txn: row.txn,
            to: to.to_string(),
        })
    }

    /// `(kid, X-Wing public key)` for a recipient, from the verified registry view.
    ///
    /// The view has **two** age limits, not one (client-api §7 "the two registry ages", D36).
    /// Under [`REGISTRY_FRESH_S`] since the last *successful* check of this subject, the cached
    /// key is sealed to with no bus call. At or past it — or with no recorded check time, or with
    /// no current KEM key — a refresh is **attempted before sealing**, because a cached chain
    /// that old could be hiding a rotation or a revoke that the bus would tell us about right
    /// now. [`REGISTRY_MAX_AGE_S`] is what a refresh *failing on an unreachable bus* buys: the
    /// degraded case working as specified, and only for 24 h from the last successful check. Any
    /// other refresh failure is the caller's error, not a reason to seal. Past 24 h, or with the
    /// age unknown, the key is not *known* current and sealing refuses with `registry_stale`
    /// rather than guess: fail closed on uncertainty (principle 5).
    fn recipient_kem(&mut self, to: &str, now: i64) -> Result<([u8; 16], Vec<u8>), Error> {
        let cached = self.cached_kem(to);
        let age = self.journal.registry_checked(to)?.map(|t| now - t);
        if let (Some(k), Some(a)) = (&cached, age)
            && a < REGISTRY_FRESH_S
        {
            return Ok(k.clone());
        }
        if let Err(e) = self.refresh_subject(to, now) {
            let bus_down = matches!(e, Error::View(ViewError::Bus(_)) | Error::Bus(_));
            return match (cached, bus_down, age) {
                // the bus is unreachable and the verified key still stands: seal with it
                (Some(k), true, Some(a)) if a < REGISTRY_MAX_AGE_S => Ok(k),
                // unreachable, but the key is past 24 h or its age is not recorded at all
                (Some(_), true, _) => Err(Error::RegistryStale {
                    subject: to.to_string(),
                    age: age.unwrap_or_default(),
                }),
                // no usable cached key, or a refusal the bus actually spoke: that is the answer
                _ => Err(e),
            };
        }
        self.cached_kem(to).ok_or_else(|| Error::NoKemKey(to.to_string()))
    }

    /// `(kid, X-Wing public key)` for a subject as the verified view holds it now, with no bus
    /// call and no freshness judgement — [`Self::recipient_kem`] decides whether it may be used.
    fn cached_kem(&self, subject: &str) -> Option<([u8; 16], Vec<u8>)> {
        self.view
            .subject(subject)
            .and_then(|s| s.state.as_ref())
            .and_then(|st| st.current_kem())
            .map(|k| (k.kid, k.public.clone()))
    }

    /// POST one step's persisted bytes and record what the bus said. `allow_refresh` is false
    /// for the second attempt, so a refresh happens at most once per call.
    ///
    /// The bytes are already in the outbox as `pending`, so `flush` will carry them whatever
    /// happens here. Only a typed refusal (or a kill point) is an `Err`: anything else — no
    /// reply, a reply that is not an answer, a journal write that failed after the bus took the
    /// step — is `Queued`. An `Err` tells the caller the step did not happen, and a caller who
    /// believes that sends it again on a fresh transaction: a duplicate. The resend `flush`
    /// makes is the same bytes, which the bus answers with its original response (§8.4).
    fn post(&mut self, s: &Step<'_>, allow_refresh: bool) -> Result<Posted, Error> {
        // every statement leaves through here (emit, flush, refresh): a halted signer posts
        // nothing, including bytes it signed before the halt (§9.6, Q4-02)
        self.refuse_if_halted()?;
        let now = self.now();
        let queued = Posted::Queued { msg_id: s.msg_id };
        let message = Message {
            envelope: s.envelope.to_vec(),
            body: s.body.map(<[u8]>::to_vec),
        };
        // through `sign`, the one place a request is signed; the halt was refused above
        let req = match self.sign(Args::Send { message }, now) {
            Ok(r) => r,
            // no nonce this time; nothing was sent
            Err(Error::Bus(bus::Error::Rng(_))) => return Ok(queued),
            Err(e) => return Err(e),
        };
        let called = self.link.call("send", &req);
        self.note_link(now);
        let raw = match called {
            Ok(b) => b,
            // unreachable, or an unreadable answer: the bytes stay pending (client-api §7)
            Err(bus::Error::Http(_) | bus::Error::Reply(_)) => return Ok(queued),
            Err(e) => return Err(e.into()),
        };
        self.kill_point(KillPoint::AfterPost)?;
        // a 5xx page or a proxy's body is not the bus's answer
        let Ok(reply) = bus::parse_reply(&raw) else {
            return Ok(queued);
        };
        let result = match bus::check(reply) {
            Ok(v) => v,
            Err(bus::Error::Bus { code, detail }) => {
                return self.refused(s, &code, &detail, allow_refresh, now);
            }
            Err(_) => return Ok(queued),
        };
        let Value::Map(m) = &result else {
            return Ok(queued);
        };
        let (Ok(index), Ok(receipt)) = (bus::uint(m, 3, "index"), canonical::encode(&result)) else {
            return Ok(queued);
        };
        // The bus has the step. If the journal cannot record that, the row is still `pending`
        // and `Queued` is the truth about it; the next flush resends and records the answer.
        if let Err(e) = self.journal.mark_acked_by_bus(&s.msg_id, &receipt, index, now) {
            self.health.journal_trouble = Some((now, "mark_acked_by_bus", e.to_string()));
            return Ok(queued);
        }
        // the journal took this answer, so it is writing again
        self.health.journal_trouble = None;
        // the accepted step is the chain head, and `msg_id == step_hash` (§5.3). The row is
        // already `acked_by_bus`, so this answer stands. If the head is not noted, the next send
        // on this txn asks for this same step again and `reserve` refuses it (`step <= my_hwm`):
        // that fails closed until `resync` learns the head, and never signs a second statement.
        // The refusal names the step, not the cause: `health.journal_trouble` does, and the
        // remedy is `resync` of that transaction.
        if let Err(e) = self.journal.observe_head(&s.txn, s.step, &s.msg_id, now) {
            self.health.journal_trouble = Some((now, "observe_head", e.to_string()));
        }
        // A hand-off's recipient becomes a party here, once the bus has the step, and on every
        // path that gets there: the send itself, a later flush, a refresh, a resend after a
        // kill (Q4-15). Recorded earlier, a hand-off that then failed (no KEM key, a
        // refused post or flush) would leave a party the chain never gained. The step has gone
        // either way, so a failed write must not turn the answer into an error; the cost of a
        // missing row is that a later plain send to that peer is refused `txn_not_party`
        // (fail closed).
        if let Ok(e) = parse_envelope(s.envelope)
            && e.header.kind == Kind::Handoff
            && let Rcp::Inbox(to) = &e.header.rcp
        {
            let _ = self.journal.add_party(&s.txn, to);
        }
        Ok(Posted::Acked {
            msg_id: s.msg_id,
            index,
            pair: bus::field(m, 5).cloned(),
        })
    }

    /// What a typed bus refusal means for these bytes.
    fn refused(
        &mut self,
        s: &Step<'_>,
        code: &str,
        detail: &str,
        allow_refresh: bool,
        now: i64,
    ) -> Result<Posted, Error> {
        let refused = || Error::Refused {
            code: code.to_string(),
            detail: detail.to_string(),
        };
        self.note_code(code, detail);
        if code == "stale_ts" && allow_refresh {
            return self.refresh_and_post(s, now);
        }
        // a suspend met while releasing: the row stays pending, as the send was promised to go
        if RETRY_CODES.contains(&code) || (code == "identity_suspended" && self.releasing.is_some()) {
            return Ok(Posted::Queued { msg_id: s.msg_id });
        }
        self.journal.mark_failed(&s.msg_id, code, now)?;
        if code == "stale_ts" {
            // the refresh was spent and the bus still calls the bytes stale: the step cannot go,
            // and a failed step left on a live transaction would strand it
            self.journal.abandon_txn(&s.txn, now)?;
            return Err(refused());
        }
        if code == "fork" {
            // §8.6: two statements for one step. Never add another.
            self.journal.abandon_txn(&s.txn, now)?;
            return Err(refused());
        }
        if code == "step_taken" {
            // resyncs, and decides the refused step's sequence number if it can be decided
            let _ = self.settle(&s.txn, true);
        } else if matches!(code, "bad_step" | "bad_prev" | "seq_gap") {
            // the others' state may have moved on; ours is never rewritten (§8.7 rule 2). A bus
            // holding more of our envelopes than the journal does abandons the txn (rule 3).
            if let Err(e @ Error::TxnAbandoned(_)) = self.resync(&s.txn) {
                return Err(e);
            }
        }
        Err(refused())
    }

    /// §8.4 "Refresh after `stale_ts`" (D23 P2): the same statement, re-signed with a fresh
    /// `nonce` and `ts`, derived from the persisted bytes and never from a new plan.
    fn refresh_and_post(&mut self, s: &Step<'_>, now: i64) -> Result<Posted, Error> {
        // re-signing is signing: refused while halted, before the new bytes exist
        self.refuse_if_halted()?;
        let mut header = parse_envelope(s.envelope)?.header;
        // only staleness the bytes' own age explains; anything else is the clocks disagreeing
        if now - header.ts <= TS_WINDOW_S {
            return Err(Error::ClockSkew {
                offset: TS_WINDOW_S - (now - header.ts),
            });
        }
        if let Some(d) = header.deadline
            && !(now + DEADLINE_MIN..=now + DEADLINE_MAX).contains(&d)
        {
            self.journal.mark_failed(&s.msg_id, "deadline_passed", now)?;
            self.journal.abandon_txn(&s.txn, now)?;
            return Err(Error::DeadlinePassed);
        }
        header.ts = now;
        getrandom::fill(&mut header.nonce)?;
        let bytes = self.keys.sign_envelope(&self.pins.bus_id, &header.encode()?)?;
        let refreshed = Step {
            msg_id: msg_id(&bytes),
            envelope: &bytes,
            ..*s
        };
        self.journal
            .refresh_outbox(&s.txn, s.step, &refreshed.outbound(), now)?;
        self.post(&refreshed, false)
    }

    /// `flush` with the refusals it collected: oldest first, stopping at the first row the bus
    /// does not take at all (it is down, or holding this step back, and the chain is ordered).
    fn flush_rows(&mut self) -> Result<(usize, Vec<Refusal>), Error> {
        let mut acked = 0usize;
        let mut refused = Vec::new();
        for row in self.journal.pending_outbox()? {
            let (Some(id), Some(seq), Some(envelope)) = (row.msg_id, row.seq, row.envelope) else {
                // a reserved row has no bytes; `recover` abandons it, `flush` leaves it alone
                continue;
            };
            let step = Step {
                txn: row.txn,
                step: row.step,
                seq,
                msg_id: id,
                envelope: &envelope,
                body: row.body.as_deref(),
            };
            match self.post(&step, true) {
                Ok(Posted::Acked { .. }) => acked += 1,
                Ok(Posted::Queued { .. }) => break,
                // a fork is a security event, not a flush outcome
                Err(Error::Refused { code, detail }) if code == "fork" => {
                    return Err(Error::Refused { code, detail });
                }
                Err(Error::Refused { code, .. }) => refused.push((row.txn, row.step, code)),
                Err(e) => return Err(e),
            }
        }
        Ok((acked, refused))
    }
}

/// The transaction a [`RESYNC_BUS_BEHIND`] note names: it starts `txn <32 hex> `.
fn note_txn(note: &[u8]) -> Option<[u8; 16]> {
    let hex32 = note.strip_prefix(b"txn ")?.get(..32)?;
    hex::decode(hex32).ok()?.try_into().ok()
}

/// A [`RESYNC_BUS_AHEAD`] note: `txn <hex> bus my_last_seq <n> journal my_last_seq <n> at <t>`,
/// then ` later <n> last_txn <hex>` once a second transaction was abandoned the same way.
fn parse_ahead(note: &[u8]) -> Option<BusAhead> {
    let s = std::str::from_utf8(note).ok()?;
    let w: Vec<&str> = s.split(' ').collect();
    let txn16 = |h: &str| -> Option<[u8; 16]> { hex::decode(h).ok()?.try_into().ok() };
    let (t, b, j, at, later, last) = match w[..] {
        ["txn", t, "bus", "my_last_seq", b, "journal", "my_last_seq", j, "at", at] => (t, b, j, at, None, None),
        [
            "txn",
            t,
            "bus",
            "my_last_seq",
            b,
            "journal",
            "my_last_seq",
            j,
            "at",
            at,
            "later",
            n,
            "last_txn",
            l,
        ] => (t, b, j, at, Some(n), Some(l)),
        _ => return None,
    };
    let txn = txn16(t)?;
    let (later, last_txn) = match (later, last) {
        (Some(n), Some(l)) => (n.parse().ok().filter(|n| *n > 0)?, txn16(l)?),
        _ => (0, txn),
    };
    Some(BusAhead {
        txn,
        bus_seq: b.parse().ok()?,
        journal_seq: j.parse().ok()?,
        at: at.parse().ok()?,
        later,
        last_txn,
    })
}

fn render_ahead(a: &BusAhead) -> String {
    let mut s = format!(
        "txn {} bus my_last_seq {} journal my_last_seq {} at {}",
        hex::encode(a.txn),
        a.bus_seq,
        a.journal_seq,
        a.at
    );
    if a.later > 0 {
        s.push_str(&format!(" later {} last_txn {}", a.later, hex::encode(a.last_txn)));
    }
    s
}

// ---- the receiving half (step 4b; client-api §3 `pickup`, protocol §8.5, §8.6, §8.8) -------

/// What one `pickup` came to.
///
/// `items` are the messages the agent should see, in arrival order, each already verified,
/// opened, recorded and (if it asked) receipted. The other fields are what the agent must not be
/// told as if it were content: a fork is a security event, a gap is the bus having lost a step,
/// and `more` says the queue was not drained.
#[derive(Debug, Clone, Default)]
pub struct Pickup {
    pub items: Vec<crate::Item>,
    /// Steps where a second, different statement arrived for a step already held (§8.6).
    pub forks: Vec<ForkSeen>,
    /// Steps missing from a transaction's chain: the bus dropped them (§8.5, A2), and §8.8
    /// receipts are how the sender finds out.
    pub gaps: Vec<GapSeen>,
    /// The bus says the channel still has deliverable messages.
    pub more: bool,
    /// The witnessed checkpoint note the bus returned, when it had one.
    pub note: Option<String>,
    /// Items the bus handed over that this signer would not accept, each with its §15 code. One
    /// bad item never hides the good ones: each is listed here and the rest of the reply is still
    /// returned. An item's own fault is nacked so the bus backs it off and, at `max_deliveries`,
    /// dead-letters it.
    pub rejected: Vec<RejectedSeen>,
}

/// One item of a pickup reply that was not accepted, and why: one that failed verification,
/// chain-free checks or opening (F1), or any other per-item failure (A-107 A2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedSeen {
    /// The id the bus gave it, when the item had one that could be read.
    pub msg_id: Option<[u8; 32]>,
    /// The section 15 code, as [`Error::code`] gives it; for a nacked item, also the nack's reason.
    pub code: String,
    pub detail: String,
    /// True when the item reached the journal before the failure (a receipt that could not be
    /// posted, say): it is in the inbox and will be listed there. False: nothing was kept.
    pub journaled: bool,
    /// The bus took the nack. False when no nack was sent (not the item's own fault, journaled,
    /// or no readable id) or the bus did not take it: then the lease lapses instead.
    pub nacked: bool,
    /// The code is a security event (client-api §3), not a routing or staleness fault. This
    /// field is how the event is reported: the caller must raise it, not just count it.
    pub security: bool,
}

/// The rejection codes that are security events about the item (client-api §3): a body that
/// will not open with a key we hold, a broken auditor wrap, a bad signature, a forged sender.
pub const SECURITY_REJECTS: &[&str] = &["decrypt_fail", "audit_wrap_invalid", "bad_signature", "forged_sender"];

/// The codes a cached sender chain can produce only because it is stale: a key added or rotated
/// to after the cache, a reinstated identity, a status change since proven (F1 S1).
const STALE_VIEW_REJECTS: &[&str] = &["unknown_kid", "identity_inactive", "key_retired", "key_revoked"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkSeen {
    pub txn: [u8; 16],
    pub step: u64,
    pub sender: String,
    /// The statement already held, and the one that contradicts it.
    pub held: [u8; 32],
    pub other: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapSeen {
    pub txn: [u8; 16],
    /// The last step this signer holds, and the step that arrived.
    pub held_step: u64,
    pub arrived: u64,
}

/// What the local chain says about an arriving envelope. Pure, so it is tested without a bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    /// Step 1 of a transaction with no predecessor.
    First,
    /// The next step, building on the head we hold.
    Next,
    /// A later step: the ones between are missing (§8.5 — a bus may drop a step).
    Gap,
    /// A step at or below our head that we do not hold: record it, do not move the head.
    Old,
    /// The same statement as the one held, re-signed with a fresh `nonce`/`ts` (§8.4, D23 P2).
    Refresh,
    /// A different statement for a step already held (§8.6), or one built on a head we do not
    /// hold for the step before it.
    Fork,
}

/// The chain rule for an arriving envelope, given the transaction row and whatever this signer
/// already holds for that `(txn, step)` from that sender.
///
/// The two interesting cases are the ones D23 P3 added. A second envelope for a held step that
/// differs *only* in `nonce` and `ts` is the sender's refresh of bytes the bus called stale: it
/// is dropped, not delivered twice. Anything else about a held step is two statements for one
/// step, which is a fork however it got here. And a step that claims a predecessor we do not
/// hold is also a fork — not a gap — because we hold a different statement for that step.
pub fn chain_verdict(row: Option<&TxnRow>, held: Option<&Header>, arriving: &Header) -> Chain {
    if let Some(h) = held {
        return if h.differs_except_nonce_ts(arriving) {
            Chain::Fork
        } else {
            Chain::Refresh
        };
    }
    let Some(row) = row else {
        return if arriving.step == 1 && arriving.psh.is_none() {
            Chain::First
        } else if arriving.step == 1 {
            // the same empty chain as `last_step == 0` below: a first step naming a predecessor
            Chain::Fork
        } else {
            Chain::Gap
        };
    };
    if row.last_step.checked_add(1) == Some(arriving.step) {
        return match (row.last_step, row.last_step_hash, arriving.psh) {
            (0, _, None) => Chain::First,
            // step 1 names a predecessor, and there is none to hold: not a first step
            (0, _, Some(_)) => Chain::Fork,
            (_, Some(head), Some(psh)) if head == psh => Chain::Next,
            // a step built on a predecessor we do not hold: our step n-1 is a different statement
            (_, Some(_), _) => Chain::Fork,
            // we know a step count but no head (resync of an empty chain): take it on its own terms
            (_, None, _) => Chain::Next,
        };
    }
    if row.last_step.checked_add(1).is_some_and(|n| arriving.step > n) {
        Chain::Gap
    } else {
        Chain::Old
    }
}

impl<L: BusLink> Signer<L> {
    /// Claim messages from this identity's inbox, verify each one, and return what the agent may
    /// see (client-api §3 `pickup`).
    ///
    /// Per item, in this order and no other: parse and check the envelope against §5; verify the
    /// signature with the sender's key from the verified registry view, under the §4 Ed25519
    /// rule, with the kid's owner, status and validity at the envelope's `ts`; check the chain
    /// against the journal; open the body; record the item (a duplicate `msg_id` is dropped
    /// before the agent sees it — §8.5 exactly-once processing); send the §8.8 receipt if one was
    /// asked for; then hand it over. A rejected item is not recorded and not acked, and it does
    /// not stop the batch (F1): it is nacked with its code as the reason, reported in `rejected`,
    /// and the next item is taken. The bus backs a nacked item off and its own `max_deliveries`
    /// dead-letters it, which is the bus's job, not ours. A failure of this signer's own state
    /// (the journal, a halt, a kill point) still ends the call: that is not the item's fault.
    pub fn pickup(&mut self, max: u8, wait_ms: u32) -> Result<Pickup, Error> {
        let now = self.now();
        self.rechecked.clear();
        let req = self.sign(
            Args::Pickup {
                channel: Channel::Inbox,
                max: max as u64,
                wait_ms: wait_ms as u64,
            },
            now,
        )?;
        let started = std::time::Instant::now();
        let v = self.ask("pickup", &req, now)?;
        let rtt_ms = started.elapsed().as_millis();
        let Value::Map(m) = v else {
            return Err(Error::Bus(bus::Error::Reply("pickup result is not a map".into())));
        };
        // Q5 hole 2: `more` is a bool or the reply is malformed. Reading anything else as `false`
        // would tell the agent its inbox is drained on the word of a reply we could not read.
        let more = match bus::field(&m, 2) {
            Some(Value::Bool(b)) => *b,
            _ => return Err(Error::Bus(bus::Error::Reply("pickup.more is not a bool".into()))),
        };
        let mut out = Pickup {
            more,
            note: match bus::field(&m, 3) {
                Some(Value::Text(t)) => Some(t.clone()),
                _ => None,
            },
            ..Pickup::default()
        };
        let Some(Value::Array(items)) = bus::field(&m, 1) else {
            return Err(Error::Bus(bus::Error::Reply("pickup has no items".into())));
        };
        let items = items.clone();
        self.note_pairs(&crate::pairs::from_pickup(&m), now);
        // S0.4 clock measurement: `lease_until` is the bus clock at the claim plus the lease,
        // so `lease_until − lease_s − local midpoint` is the offset. Only a short call with no
        // wait is used, because a long poll moves the claim away from the midpoint.
        if wait_ms == 0
            && rtt_ms < CLOCK_RTT_MAX_MS
            && let Some(Value::Map(first)) = items.first()
            && let Ok(lease_until) = bus::uint(first, 3, "lease_until")
        {
            let mid = now + (rtt_ms / 2_000) as i64;
            self.health.note_offset(lease_until as i64 - self.lease_s - mid);
        }
        let note = out.note.clone();
        for raw in &items {
            let taken = match self.take_item(raw, note.as_deref(), now) {
                Ok(t) => t,
                // a failure the next item would meet too (a kill point, the journal, the
                // transport, a halt, the sender's registry refresh): nothing after it is safe,
                // and what came before is already in the journal (Q4-03 review R1)
                Err(e) if stops_batch(&e) => return Err(e),
                // Journal or return (A-107 A2): by now earlier items of this reply are in the
                // journal and leased on the bus. Failing the whole call would hide them from the
                // agent, so the bad item is reported beside them instead (F1: nacked when it is
                // the item's own fault).
                Err(e) => {
                    out.rejected.push(self.refuse_item(raw, e, now)?);
                    continue;
                }
            };
            match taken {
                Taken::Item(item) => out.items.push(item),
                Taken::Dropped => {}
                Taken::Fork(f) => out.forks.push(f),
                Taken::Gap(g, item) => {
                    out.gaps.push(g);
                    out.items.push(item);
                }
            }
        }
        // A drained pickup (`more = false`) has just moved this inbox's counts: what was
        // deliverable is now leased, so the cached in-flight count is wrong. The cache is
        // cleared, absent until the next poll, never last-known (Q5 port).
        if !out.more {
            self.health.on_bus = None;
        }
        self.annotate(&mut out.items, false)?;
        Ok(out)
    }

    /// A-282: keep this pickup's pair lines for `summary`. A reading aid: a journal that cannot
    /// take it does not fail the pickup.
    fn note_pairs(&mut self, lines: &[(String, String)], now: i64) {
        let kept = if lines.is_empty() {
            self.journal.delete_meta(crate::pairs::META_KEY).map(|_| ())
        } else {
            let mut b = Vec::new();
            match ciborium::ser::into_writer(&(now, lines), &mut b) {
                Ok(()) => self.journal.set_meta(crate::pairs::META_KEY, &b),
                Err(_) => Ok(()),
            }
        };
        if let Err(e) = kept {
            self.health.journal_trouble = Some((now, "note_pairs", e.to_string()));
        }
    }

    /// Fill in the S0.4 timing facts of items about to be shown: the clock, the dead limit,
    /// the journal's `newer` facts and the in-batch `later` count. Reads the journal only.
    pub fn annotate(&self, items: &mut [crate::Item], from_journal: bool) -> Result<(), Error> {
        if items.is_empty() {
            return Ok(());
        }
        let clock = self.clock_view();
        let mut senders: Vec<&str> = items.iter().map(|i| i.from.as_str()).collect();
        senders.sort_unstable();
        senders.dedup();
        let mut txns: Vec<[u8; 16]> = items.iter().filter_map(|i| i.txn.as_slice().try_into().ok()).collect();
        txns.sort_unstable();
        txns.dedup();
        let related: Vec<(journal::RelatedRow, i64)> = self
            .journal
            .related(&senders, &txns, clock.local - NEWER_WINDOW_S)?
            .into_iter()
            .filter(|r| self.sender_active(&r.sender))
            .filter_map(|r| {
                let ts = parse_envelope(&r.envelope).ok()?.header.ts;
                Some((r, ts))
            })
            .collect();
        let accepted: Vec<Option<i64>> = items.iter().map(|i| i.timing.accepted_at).collect();
        for idx in 0..items.len() {
            let it = &items[idx];
            let acc = accepted[idx];
            let txn: Option<[u8; 16]> = it.txn.as_slice().try_into().ok();
            let mut newer_sender = 0u32;
            let mut newer_txn = 0u32;
            let mut ids: Vec<(i64, String)> = Vec::new();
            if let Some(acc) = acc {
                for (r, ts) in &related {
                    if r.msg_id.as_slice() == it.msg_id.as_slice() || *ts <= acc {
                        continue;
                    }
                    let same_sender = r.sender == it.from;
                    let same_txn = txn.is_some() && r.txn == txn;
                    newer_sender += u32::from(same_sender);
                    newer_txn += u32::from(same_txn);
                    if same_sender || same_txn {
                        ids.push((*ts, hex::encode(&r.msg_id[..4])));
                    }
                }
            }
            ids.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let later = match acc {
                Some(acc) => items
                    .iter()
                    .enumerate()
                    .filter(|(j, o)| {
                        *j != idx
                            && accepted[*j].is_some_and(|t| t > acc)
                            && (o.from == it.from || (!o.txn.is_empty() && o.txn == it.txn))
                    })
                    .count() as u32,
                None => 0,
            };
            let it = &mut items[idx];
            it.timing.clock = clock;
            it.timing.max = self.max_deliveries;
            it.timing.newer_sender = newer_sender;
            it.timing.newer_txn = newer_txn;
            it.timing.newer = ids.into_iter().take(4).map(|(_, id)| id).collect();
            it.timing.later_in_batch = later;
            it.timing.from_journal = from_journal;
        }
        Ok(())
    }

    /// An item `take_item` refused (F1, A-107 A2). It is reported beside the accepted items and
    /// never shown as one. Only a fault of the item itself (a §15 rejection, or an envelope our
    /// codec will not parse) for a `msg_id` the journal does not hold is nacked, so the bus backs
    /// it off and dead-letters it; any other failure is reported un-nacked and its lease lapses.
    /// A journal that cannot be read is handed back.
    fn refuse_item(&mut self, raw: &Value, e: Error, now: i64) -> Result<RejectedSeen, Error> {
        let f = match raw {
            Value::Map(f) => Some(f),
            _ => None,
        };
        let msg_id: Option<[u8; 32]> = f.and_then(|f| match bus::field(f, 1) {
            Some(Value::Bytes(b)) => <[u8; 32]>::try_from(b.as_slice()).ok(),
            _ => None,
        });
        let journaled = match msg_id {
            Some(id) => self.journal.inbox_ref(&id)?.is_some(),
            None => false,
        };
        let code = e.code().to_string();
        if code == "config_invalid" {
            // This signer's own pin fault (Q2-10's §9.3 guard: not exactly one pinned witness),
            // not the item's. It is reported as rejected and *not* nacked, and the batch goes on:
            // aborting the pickup would stall every later item behind this one (pair review,
            // 20e76caf). Unacked, it is redelivered and, while the fault lasts, reaches
            // `max_deliveries` and is dead-lettered (§8.5); fixing the pins is the only cure.
            return Ok(RejectedSeen {
                msg_id,
                code,
                detail: e.to_string(),
                journaled,
                nacked: false,
                security: false,
            });
        }
        let security = SECURITY_REJECTS.contains(&code.as_str());
        let item_fault = matches!(e, Error::Rejected { .. } | Error::Proto(_));
        let delivery = f.and_then(|f| bus::uint(f, 2, "delivery").ok());
        // recorded before it failed: it is the agent's now, and not ours to nack
        let nacked = match (item_fault, journaled, msg_id, delivery) {
            (true, false, Some(msg_id), Some(delivery)) => {
                // through the halt door like every other signature (Q4-02): a halt raised
                // earlier in this batch stops the nack too. It does not fail the pickup: items
                // already journaled and leased stay in the return (A-107 A2), and the halt
                // refuses the next signed op
                let args = Args::Nack {
                    channel: Channel::Inbox,
                    msg_id,
                    delivery,
                    reason: code.clone(),
                };
                match self.sign(args, now) {
                    Ok(req) => self.ask("nack", &req, now).is_ok(),
                    Err(Error::Halted { .. }) => false,
                    Err(e) => return Err(e),
                }
            }
            _ => false,
        };
        Ok(RejectedSeen {
            msg_id,
            code,
            detail: e.to_string(),
            journaled,
            nacked,
            security,
        })
    }

    /// The agent has finished with an item: the journal says so first, then the bus is acked
    /// (client-api §3 `done`). The order is what makes a crash between them harmless — the ack
    /// is retried from the journal, and the agent is never asked to process it twice.
    pub fn done(&mut self, msg_id: [u8; 32]) -> Result<(), Error> {
        let now = self.now();
        if self.journal.inbox_ref(&msg_id)?.is_none() {
            return Err(Error::UnknownMsg(msg_id));
        }
        self.journal.mark_done(&msg_id, now)?;
        self.kill_point(KillPoint::AfterMarkDone)?;
        if self.halted.is_some() {
            // §9.6: an ack is a signed request. The journal says done; the ack stays owed and
            // goes out on the first tick after the operator clears the halt.
            return Ok(());
        }
        for ack in self.journal.pending_acks()? {
            if ack.msg_id == msg_id {
                self.ack_one(&ack)?;
            }
        }
        Ok(())
    }

    /// Hand an item back to the bus for a later delivery (client-api §3 `defer`): the journal
    /// records the decision, then the bus is nacked with the reason.
    ///
    /// `until` (unix seconds, bus-corrected) parks it: until then it is counted as `parked`,
    /// not owed (S0.1). `None` leaves it owed.
    ///
    /// Only a held item (`new`, `read` or `in_flight`) can be deferred, and a `deferred` one can
    /// be deferred again: the journal records the decision first, so if the nack fails (the bus
    /// unreachable or busy) the retry re-sends it. A `done` or `dead` item is refused with
    /// [`Error::State`] and nothing is sent.
    ///
    /// Defer is therefore not idempotent at the bus: a second defer after a nack that
    /// SUCCEEDED sends the nack again, and the bus, which no longer holds that delivery,
    /// answers `not_holder`. That error means "already handed back"; nothing is owed.
    pub fn defer(&mut self, msg_id: [u8; 32], reason: &str, until: Option<i64>) -> Result<(), Error> {
        let held = self.journal.inbox_ref(&msg_id)?.ok_or(Error::UnknownMsg(msg_id))?;
        // a halted signer cannot send the nack, so it refuses before it marks anything (§9.6)
        self.refuse_if_halted()?;
        if !self.journal.mark_deferred(&held.channel, &msg_id, until)? {
            return Err(Error::State("only a held item can be deferred"));
        }
        let now = self.now();
        let channel = Channel::parse(&held.channel).ok_or(Error::State("a channel the journal cannot parse"))?;
        let req = self.sign(
            Args::Nack {
                channel,
                msg_id,
                delivery: held.delivery,
                reason: reason.to_string(),
            },
            now,
        )?;
        self.ask("nack", &req, now)?;
        Ok(())
    }

    /// Every ack the bus has not taken yet, tried again (client-api §3 `done`: "keeps retrying
    /// the ack in the background until `ok`/`unknown_msg`"). Returns how many settled.
    pub fn retry_acks(&mut self) -> Result<usize, Error> {
        let mut settled = 0;
        for ack in self.journal.pending_acks()? {
            match self.ack_one(&ack) {
                Ok(true) => settled += 1,
                // the bus is unreachable or busy: the ack stays owed and the next call carries it
                Ok(false) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(settled)
    }

    /// A-282: renew the bus lease (`hold`, protocol §8.5) on the items the journal still holds
    /// open, so that work longer than the lease is not redelivered into its delivery limit and
    /// lost while the agent is on it. The bus's age limit still ends it. Returns how many leases
    /// were renewed.
    ///
    /// A lease is due once a third of it has passed. Nothing here reaches the agent: a bus with
    /// `hold` switched off answers `not_implemented` and is asked again after [`RENEW_OFF_S`],
    /// and a refusal about one message (gone, an old delivery, not the holder) ends its renewals
    /// until it is delivered again.
    pub fn renew_holds(&mut self) -> Result<usize, Error> {
        let now = self.now();
        if now < self.health.renew_after {
            return Ok(0);
        }
        self.refuse_if_halted()?;
        self.health.renew_after = now + RENEW_PASS_S;
        let mut renewed = 0;
        for row in self.journal.renew_due(now + self.lease_s * 2 / 3, RENEW_BATCH)? {
            let channel = Channel::parse(&row.channel).ok_or(Error::State("a channel the journal cannot parse"))?;
            let req = self.sign(
                Args::Hold {
                    channel,
                    msg_id: row.msg_id,
                    delivery: row.delivery,
                },
                now,
            )?;
            let called = self.link.call("hold", &req);
            self.note_link(now);
            let raw = match called {
                Ok(b) => b,
                Err(bus::Error::Http(_)) => break,
                Err(e) => return Err(e.into()),
            };
            match bus::check(bus::parse_reply(&raw)?) {
                Ok(Value::Map(m)) => {
                    let lease_until = bus::uint(&m, 2, "lease_until")? as i64;
                    self.journal.renewed(&row, lease_until)?;
                    renewed += 1;
                }
                Ok(_) => return Err(Error::Bus(bus::Error::Reply("hold result is not a map".into()))),
                Err(bus::Error::Bus { code, .. })
                    if matches!(code.as_str(), "unknown_msg" | "stale_delivery" | "not_holder") =>
                {
                    self.journal.stop_renew(&row)?;
                }
                Err(bus::Error::Bus { code, .. }) if code == "not_implemented" => {
                    self.health.renew_after = now + RENEW_OFF_S;
                    break;
                }
                Err(bus::Error::Bus { code, .. }) if RETRY_CODES.contains(&code.as_str()) => break,
                Err(bus::Error::Bus { code, detail }) => {
                    self.note_code(&code, &detail);
                    return Err(Error::Refused { code, detail });
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(renewed)
    }

    // ---- what pickup is made of ------------------------------------------------------------

    /// One ack: `ok` and `unknown_msg` both settle the row (the bus has nothing more to tell us);
    /// anything retryable leaves it owed. `Ok(false)` means "not settled, and nothing else will
    /// settle either" — the caller stops.
    fn ack_one(&mut self, ack: &journal::PendingAck) -> Result<bool, Error> {
        let now = self.now();
        let channel = Channel::parse(&ack.channel).ok_or(Error::State("a channel the journal cannot parse"))?;
        let req = self.sign(
            Args::Ack {
                channel,
                msg_id: ack.msg_id,
                delivery: ack.delivery,
            },
            now,
        )?;
        let called = self.link.call("ack", &req);
        self.note_link(now);
        let raw = match called {
            Ok(b) => b,
            Err(bus::Error::Http(_)) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        match bus::check(bus::parse_reply(&raw)?) {
            Ok(_) => {
                self.journal.mark_ack(&ack.channel, &ack.msg_id, "ok")?;
                Ok(true)
            }
            Err(bus::Error::Bus { code, .. }) if code == "unknown_msg" => {
                // the bus does not have it any more (dead-lettered, or the lease lapsed and
                // someone else finished it). Nothing is owed on it.
                self.journal.mark_ack(&ack.channel, &ack.msg_id, "unknown_msg")?;
                Ok(true)
            }
            Err(bus::Error::Bus { code, .. }) if RETRY_CODES.contains(&code.as_str()) => Ok(false),
            Err(bus::Error::Bus { code, detail }) => {
                self.note_code(&code, &detail);
                Err(Error::Refused { code, detail })
            }
            Err(e) => Err(e.into()),
        }
    }
}

/// What a `pickup` handed over with an item, for the §9.3 check at receipt (Q2-10).
pub(crate) struct Receipt<'a> {
    /// The id the item was claimed under, checked against the envelope before use.
    pub msg_id: &'a [u8; 32],
    /// The item's §10.2 inclusion proof of its `send`, when the bus gave one.
    pub proof: Option<&'a Value>,
    /// The witnessed checkpoint note the pickup returned.
    pub note: Option<&'a str>,
}

/// What one claimed item came to.
enum Taken {
    Item(crate::Item),
    /// A duplicate or a refresh: recorded, acked in due course, never shown to the agent.
    Dropped,
    Fork(ForkSeen),
    Gap(GapSeen, crate::Item),
}

impl<L: BusLink> Signer<L> {
    /// Verify, chain-check, open and record one claimed item. Every rejection leaves the journal
    /// untouched: an item this signer will not vouch for is not an item it has seen.
    fn take_item(&mut self, raw: &Value, note: Option<&str>, now: i64) -> Result<Taken, Error> {
        let reject = |code: &'static str, detail: &str| Error::Rejected {
            code,
            detail: detail.to_string(),
        };
        let Value::Map(f) = raw else {
            return Err(Error::Bus(bus::Error::Reply("pickup item is not a map".into())));
        };
        let claimed: [u8; 32] = match bus::field(f, 1) {
            Some(Value::Bytes(b)) => b.as_slice().try_into().map_err(|_| reject("bad_header", "msg_id"))?,
            _ => return Err(Error::Bus(bus::Error::Reply("pickup item has no msg_id".into()))),
        };
        let delivery = bus::uint(f, 2, "delivery")?;
        let lease_until = bus::uint(f, 3, "lease_until")? as i64;
        let message = bus::field(f, 4).ok_or_else(|| reject("bad_cbor", "no message"))?;
        let index = match bus::field(f, 5) {
            Some(Value::Integer(i)) => u64::try_from(i128::from(*i)).ok(),
            _ => None,
        };
        let proof = match bus::field(f, 6) {
            Some(v) => Some(canonical::encode(v)?),
            None => None,
        };

        let message = Message::decode(&canonical::encode(message)?)?;
        if msg_id(&message.envelope) != claimed {
            // the bus labelled an envelope with someone else's id: nothing here is trustworthy
            return Err(reject("forged_sender", "msg_id does not match the envelope"));
        }
        let parsed = parse_envelope(&message.envelope)?;
        let header = parsed.header.clone();
        header.validate()?;
        plasma_core_proto::message::check_body(&header, message.body.as_deref())?;
        if header.rcp != Rcp::Inbox(self.me.name.clone()) {
            return Err(reject("bad_header", "rcp is not this identity"));
        }
        let receipt = Receipt {
            msg_id: &claimed,
            proof: bus::field(f, 6),
            note,
        };
        self.verify_sender(&parsed, Some(&receipt), now)?;

        // the chain, against what this signer holds (D23 P3)
        let txn = header.txn;
        let held = self.journal.held_step(&txn, header.step, &header.snd)?;
        let held_header = match &held {
            Some((_, envelope)) => Some(parse_envelope(envelope)?.header),
            None => None,
        };
        let row = self.journal.txn(&txn)?;
        // A-139 S7: chains, sequence numbers and gaps are per bus. A step for a transaction
        // this journal holds on another bus is not the next or a missing step of that chain:
        // it is refused here, so a merged pickup never reports a gap or a fork made by two
        // buses' steps meeting in one row (a waiter would exit on either).
        if let Some(r) = &row
            && !self.on_this_bus(r)
        {
            return Err(reject("txn_other_bus", "the transaction runs on another bus"));
        }
        // Q4-17: a step from someone who is not a party to a transaction this signer holds is
        // refused, however well it chains. The bus enforces this too (send.rs), but the client
        // does not trust the bus to have done it (section 7.5). An empty party list (a txn row
        // opened by a resync, with no parties recorded) cannot be judged here and is left to
        // the chain rule.
        if let Some(r) = &row
            && !r.parties.is_empty()
            && !r.parties.contains(&header.snd)
        {
            return Err(reject("not_party", "sender is not a party to the transaction"));
        }
        let verdict = chain_verdict(row.as_ref(), held_header.as_ref(), &header);
        if verdict == Chain::Fork {
            let (held_id, _) = held.unwrap_or((claimed, Vec::new()));
            return Ok(Taken::Fork(ForkSeen {
                txn,
                step: header.step,
                sender: header.snd.clone(),
                held: held_id,
                other: claimed,
            }));
        }

        let plain = self.open_body(&header, message.body.as_deref())?;

        if row.is_none() {
            // a transaction this signer has not seen before: the other party opened it
            self.journal
                .open_txn(&txn, &[header.snd.as_str(), self.me.name.as_str()], None, now)?;
        }
        let seen = self.journal.record_inbox(
            &journal::InboxItem {
                channel: &Channel::Inbox.to_string(),
                msg_id: claimed,
                txn: Some(txn),
                step: Some(header.step),
                sender: &header.snd,
                kind: header.kind.as_str(),
                delivery,
                lease_until,
                envelope: &message.envelope,
                body_plain: plain.as_deref(),
                index,
                proof: proof.as_deref(),
            },
            now,
        )?;
        self.kill_point(KillPoint::AfterRecordInbox)?;
        // this step may be the one that beat a refused step of ours: its number comes back now
        self.settle(&txn, false)?;
        if seen == journal::Seen::Duplicate {
            // §8.5: the agent sees a `msg_id` once. `record_inbox` has already settled this copy
            // — a redelivery on the same channel keeps the row the agent still owns, and a copy
            // on another channel is written finished so its ack goes out. Nothing to do here, and
            // in particular *not* `mark_done`: that would finish the agent's own unread item.
            //
            // What the first copy owed after `record_inbox` may not have happened: a kill at
            // `AfterRecordInbox` leaves the head where it was and the receipt unsigned. The held
            // copy makes `verdict` a refresh, so judge the step as if it were not held; both
            // writes are settled only while still owed, which makes a plain redelivery a no-op.
            self.settle_after_record(&header, claimed, now)?;
            return Ok(Taken::Dropped);
        }
        if verdict == Chain::Refresh {
            // A refresh is the same statement with a new `nonce` and `ts` (§8.4), so it is the
            // same message under a different `msg_id`: recorded, finished on arrival so its ack
            // goes out, and never handed to the agent a second time.
            self.journal.mark_done(&claimed, now)?;
            return Ok(Taken::Dropped);
        }
        // the accepted step is the chain head, and `msg_id == step_hash` (§5.3). `observe_head`
        // only ever moves forward (§8.7 rule 2), so an old step cannot pull it back.
        if matches!(verdict, Chain::First | Chain::Next | Chain::Gap) {
            self.journal.observe_head(&txn, header.step, &claimed, now)?;
        }
        if header.rcpt {
            // §8.8: the receipt is signed and posted before the agent sees the item, so that a
            // sender waiting on one learns the step arrived even if the agent never answers.
            self.receipt_step(&header, claimed, now)?;
        }

        let item = crate::Item {
            msg_id: claimed.to_vec(),
            from: header.snd.clone(),
            kind: header.kind,
            txn: txn.to_vec(),
            step: header.step,
            received_at: now,
            state: crate::ItemState::New,
            body: crate::Untrusted::new(crate::Body {
                content_type: header.bct.clone().unwrap_or_else(|| "application/cbor".to_string()),
                bytes: plain.unwrap_or_default(),
            }),
            deadline: header.deadline,
            delivery,
            timing: crate::Timing {
                // Stage 0: the signed `ts`, which the bus accepted only within ±60 s of its
                // own clock (§7.4); Stage 1a replaces it with the bus's acceptance time.
                accepted_at: Some(header.ts),
                first_collected_at: self.journal.first_received(&claimed)?,
                ..crate::Timing::default()
            },
        };
        Ok(match verdict {
            Chain::Gap => Taken::Gap(
                GapSeen {
                    txn,
                    held_step: row.map(|r| r.last_step).unwrap_or(0),
                    arrived: header.step,
                },
                item,
            ),
            _ => Taken::Item(item),
        })
    }

    /// The sender's signature, under the sender's key, with the status and validity rules the bus
    /// applies to the same envelope (§7.5, client-api §3).
    ///
    /// §9.3 validity at receipt: the kid's status is judged now, not at the claimed `ts`. A
    /// message under a kid that has since been retired or revoked is accepted only when the
    /// witnessed ledger puts its `send` before the registry entry that changed the kid: the
    /// item's inclusion proof verifies under the pickup's witnessed note, the status-change
    /// entry has a verified proof too, and the send's index is the lower (Q2-10). Without a
    /// `receipt` (an envelope held as bytes) there is no proof, so such a message is refused.
    ///
    /// A cached chain that refuses for a reason staleness explains is refreshed once per pickup
    /// per sender and judged again (F1 S1); a chain fetched in this call is not re-fetched. That
    /// recheck is also what fetches the indices a journal-loaded chain lacks (Q2-10).
    pub(crate) fn verify_sender(
        &mut self,
        parsed: &plasma_core_proto::Parsed<'_>,
        receipt: Option<&Receipt<'_>>,
        now: i64,
    ) -> Result<(), Error> {
        let snd = parsed.header.snd.clone();
        let mut fresh = false;
        if self.view.subject(&snd).is_none() {
            self.refresh_subject(&snd, now)?;
            fresh = true;
        }
        match self.judge_sender(parsed, receipt) {
            // F1 S1: a cached chain may predate a rotation or a reinstate; refresh it once per
            // pickup and judge again, so an honest item is not nacked into the dead letters
            Err(Error::Rejected { code, .. })
                if !fresh && STALE_VIEW_REJECTS.contains(&code) && self.rechecked.insert(snd.clone()) =>
            {
                self.refresh_subject(&snd, now)?;
                self.judge_sender(parsed, receipt)
            }
            r => r,
        }
    }

    /// [`Signer::verify_sender`]'s rules against the view as it stands; no bus call.
    fn judge_sender(&self, parsed: &plasma_core_proto::Parsed<'_>, receipt: Option<&Receipt<'_>>) -> Result<(), Error> {
        let reject = |code: &'static str, detail: &str| Error::Rejected {
            code,
            detail: detail.to_string(),
        };
        let snd = &parsed.header.snd;
        let subject = self.view.subject(snd).ok_or_else(|| reject("unknown_kid", "sender"))?;
        let state = subject
            .state
            .as_ref()
            .ok_or_else(|| reject("unknown_kid", "sender has no state"))?;
        if state.status != plasma_core_proto::validate::IdentityStatus::Active {
            return Err(reject(
                "identity_inactive",
                &format!("{:?}", state.status).to_lowercase(),
            ));
        }
        let (_, key) = state
            .key_infos()
            .find(|(kid, _)| *kid == parsed.sign1.kid)
            .ok_or_else(|| reject("unknown_kid", "kid is not this sender's"))?;
        if key.owner != *snd {
            return Err(reject("forged_sender", "snd does not own the kid"));
        }
        if key.alg != plasma_core_crypto::sign::ALG_EDDSA {
            return Err(reject("bad_alg", "kid is not an EdDSA signing key"));
        }
        let ts = parsed.header.ts;
        if ts < key.valid_from {
            return Err(reject("key_retired", "kid was not valid at ts"));
        }
        if key.revoked_at.is_some_and(|t| ts >= t) {
            return Err(reject("key_revoked", "kid was revoked at ts"));
        }
        if key.retired_at.is_some_and(|t| ts >= t) {
            return Err(reject("key_retired", "kid was retired at ts"));
        }
        // the key is valid at ts but has since been retired or revoked: §9.3 wants proof
        if key.retired_at.is_some() || key.revoked_at.is_some() {
            let code = if key.revoked_at.is_some() {
                "key_revoked"
            } else {
                "key_retired"
            };
            // §9.3: the send proof and the status-change proof come from different notes, and
            // their indices compare only when one pinned witness cosigned both. With exactly one
            // pinned witness that holds by construction (`receipt::witnessed` needs a pinned
            // cosignature). The cross-note check for several witnesses is not built: refuse.
            // This is a pin configuration fault, not a stale view, so its code is deliberately
            // outside STALE_VIEW_REJECTS: it never triggers the F1 recheck.
            if self.pins.witness_keys.len() != 1 {
                return Err(reject(
                    "config_invalid",
                    "comparing proofs from two notes needs exactly one pinned witness (§9.3)",
                ));
            }
            let kid = parsed.sign1.kid;
            let send = self.send_proven(receipt).map_err(|d| reject(code, &d))?;
            // A chain loaded from the journal has no indices. `code` is in STALE_VIEW_REJECTS,
            // so the F1 recheck in `verify_sender` refreshes it once and judges again.
            let Some(change) = self.view.status_change_index(snd, &kid, &self.pins) else {
                return Err(reject(code, "the status change is not yet proven under a checkpoint"));
            };
            if !receipt::sent_before_change(send, change) {
                return Err(reject(code, "the send was ledgered after the status change"));
            }
        }
        let vk =
            ed25519_dalek::VerifyingKey::from_bytes(&key.pk).map_err(|_| reject("bad_signature", "registry key"))?;
        plasma_core_crypto::sign::verify(
            &parsed.sign1,
            &vk,
            &plasma_core_crypto::domain(&self.pins.bus_id, "msg"),
        )
        .map_err(|_| reject("bad_signature", "envelope"))?;
        Ok(())
    }

    /// The ledger index of this item's `send`, from its §10.2 proof under the pickup's note,
    /// checked against the pinned checkpoint and witness keys. Every gap is a refusal.
    fn send_proven(&self, receipt: Option<&Receipt<'_>>) -> Result<u64, String> {
        let r = receipt.ok_or("no ledger proof is held for an envelope given as bytes")?;
        let proof = r
            .proof
            .filter(|p| !p.is_null())
            .ok_or("the bus sent no inclusion proof for the send")?;
        let note = r.note.ok_or("no checkpoint note came with the proof")?;
        let ck = self.pins.checkpoint_key.as_ref().ok_or("no checkpoint key is pinned")?;
        let tree = receipt::witnessed(note, ck, &self.pins.witness_keys)
            .ok_or("the checkpoint note is not witnessed under the pinned keys")?;
        receipt::proven_index(proof, tree, receipt::Leaf::Send(r.msg_id)).map_err(|e| e.to_string())
    }

    /// Open a sealed body, or pass a `ctl` body through. The two failures are kept apart on
    /// purpose: a kid we do not hold is a routing mistake (`unknown_rkid`), a body we cannot open
    /// with a kid we do hold is a security event (`decrypt_fail`, client-api §3).
    pub(crate) fn open_body(&self, header: &Header, body: Option<&[u8]>) -> Result<Option<Vec<u8>>, Error> {
        let Some(enc) = &header.enc else {
            return Ok(body.map(<[u8]>::to_vec));
        };
        let Some(ciphertext) = body else {
            return Err(Error::Rejected {
                code: "bad_header",
                detail: "sealed with no body".into(),
            });
        };
        if enc.rkid != self.keys.kid_kem() {
            return Err(Error::Rejected {
                code: "unknown_rkid",
                detail: "sealed to a key this signer does not hold".into(),
            });
        }
        let rcp_s = header.rcp.to_string();
        let aad = seal::slot_aad(&header.txn, header.step, header.seq, &header.snd, &rcp_s)?;
        let kem_ct = match &enc.form {
            // C1(b), protocol §6.4: under `required` the old form is a downgrade, never opened
            EncForm::Direct { .. } if self.audit.mode == AuditMode::Required => {
                return Err(Error::Rejected {
                    code: "audit_required",
                    detail: "a sealed body without its auditor wrap while audit is required".into(),
                });
            }
            EncForm::Direct { enc } => enc,
            EncForm::Framed { akid } => return self.open_frame_body(header, &enc.rkid, akid, &rcp_s, &aad, ciphertext),
        };
        let info = seal::info(&self.pins.bus_id, &header.snd, &rcp_s, &enc.rkid);
        match self.keys.open(kem_ct, &info, &aad, ciphertext) {
            Ok(plain) => Ok(Some(plain.to_vec())),
            Err(_) => Err(Error::Rejected {
                code: "decrypt_fail",
                detail: "the body did not open under our key".into(),
            }),
        }
    }

    /// Open an audited inbox frame (§6.4). Every refusal here means the message is nacked and
    /// never delivered. `audit_wrap_invalid` and `decrypt_fail` are security events.
    fn open_frame_body(
        &self,
        header: &Header,
        rkid: &[u8; 16],
        akid: &[u8; 16],
        rcp_s: &str,
        aad: &[u8],
        body: &[u8],
    ) -> Result<Option<Vec<u8>>, Error> {
        let reject = |code: &'static str, detail: &str| Error::Rejected {
            code,
            detail: detail.into(),
        };
        if self.audit.mode == AuditMode::Off {
            return Err(reject("bad_header", "an audited frame while audit_mode is off"));
        }
        let Some(pins) = &self.audit_pins else {
            return Err(reject(
                "auditor_missing",
                "no verified audit_key entry to check the frame against",
            ));
        };
        let Some(pin) = pins.get(akid) else {
            return Err(reject(
                "auditor_mismatch",
                "enc[4] names a key outside the pinned audit_key set",
            ));
        };
        let fr = Frame::decode(body).map_err(|_| reject("bad_tpc", "the body is not a well-formed frame"))?;
        if !fr.wraps_exactly(rkid, akid) {
            return Err(reject("bad_tpc", "the frame's wraps are not exactly {enc[3], enc[4]}"));
        }
        let bus_id = &self.pins.bus_id;
        let info_c = frame::inbox_content_info(bus_id, &header.snd, rcp_s, akid);
        let wrap_info = |k: &[u8; 16]| frame::inbox_wrap_info(bus_id, &header.snd, rcp_s, k);
        let auditor = Reader {
            rkid: *akid,
            ek: &pin.pk,
        };
        match self.keys.open_frame_checked(&fr, &info_c, wrap_info, aad, &auditor) {
            Ok(plain) => Ok(Some(plain.to_vec())),
            Err(plasma_core_crypto::Error::AuditWrapInvalid) => Err(reject(
                "audit_wrap_invalid",
                "the auditor wrap is missing or not the one this frame's seed makes",
            )),
            Err(_) => Err(reject("decrypt_fail", "the frame did not open under our key")),
        }
    }

    /// The head move and the receipt that follow `record_inbox`, for a copy already recorded.
    /// `observe_head` only moves forward, so the head is idempotent; the receipt is owed while
    /// this signer has reserved nothing at or past the step after the one received, and once
    /// reserved it is the outbox's to deliver — never signed twice.
    fn settle_after_record(&mut self, header: &Header, claimed: [u8; 32], now: i64) -> Result<(), Error> {
        let row = self.journal.txn(&header.txn)?;
        if matches!(
            chain_verdict(row.as_ref(), None, header),
            Chain::First | Chain::Next | Chain::Gap
        ) {
            self.journal.observe_head(&header.txn, header.step, &claimed, now)?;
        }
        if header.rcpt && row.is_some_and(|r| r.my_hwm <= header.step) {
            self.receipt_step(header, claimed, now)?;
        }
        Ok(())
    }

    /// §8.8: a `ctl` envelope of kind `receipt`, the next step of the same transaction, with
    /// `reply_to` set to the received message and an empty body. It is a step like any other —
    /// reserved, signed once, persisted, posted — so the chain records that this signer saw step
    /// *n* before it answered it.
    fn receipt_step(&mut self, received: &Header, msg: [u8; 32], now: i64) -> Result<(), Error> {
        let row = self
            .journal
            .txn(&received.txn)?
            .ok_or(Error::State("no transaction row for a receipt"))?;
        // A-201: a receipt is owed only on a live chain this signer has not already moved past.
        // An abandoned txn (a burned reservation), a number reserved at or past the step after
        // the one received, or a step whose successor does not fit an i64 each mean "nothing to
        // sign": the item still reaches the agent, and a redelivery repeats nothing. Returning
        // an error here would stop the whole pickup batch on an ordinary rcpt=true step.
        if row.abandoned || row.my_hwm > received.step {
            return Ok(());
        }
        let Some(step) = received.step.checked_add(1).filter(|s| i64::try_from(*s).is_ok()) else {
            return Ok(());
        };
        if self.journal.seq_in_doubt(&received.txn)?.is_some() {
            // No receipt while a number is in doubt: it would be signed with a number that may
            // be wrong, and the item must still reach the agent.
            return Ok(());
        }
        let seq = row.my_last_seq.saturating_add(1);
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)?;
        let header = Header {
            typ: Typ::Ctl,
            snd: self.me.name.clone(),
            rcp: Rcp::Inbox(received.snd.clone()),
            txn: received.txn,
            step,
            seq,
            nonce,
            ts: now,
            kind: Kind::Receipt,
            class: None,
            bh: [0u8; 32],
            blen: 0,
            psh: Some(msg),
            enc: None,
            bct: None,
            refs: vec![],
            deadline: None,
            reply_to: Some(msg),
            att: None,
            rcpt: false,
            tpc: None,
        };
        self.emit(header, None, now)?;
        Ok(())
    }
}

/// A-283: what `audit_get` returns: the signed envelope and, for an audited or signed-only
/// message, its body (an audited body is still sealed; the console opens it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRead {
    pub envelope: Vec<u8>,
    pub body: Option<Vec<u8>>,
}

/// A-283: a sealed historical-import row as `audit_get` returns it: no envelope, the body still
/// sealed to the auditor key, the record the archive claimed, and where the batch is anchored.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportedRead {
    pub body_ct: Vec<u8>,
    pub origin: String,
    pub record: Value,
    pub akid: [u8; 16],
    pub anchor: u64,
    pub manifest_hash: [u8; 32],
}

/// A-283: what `audit_import_put` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportStaged {
    pub staged: u64,
    pub manifest_hash: [u8; 32],
}

/// A-283: one row of an `audit_window` reply: the metadata of a sent message, never its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    pub id: [u8; 32],
    pub from: String,
    pub to: String,
    pub kind: String,
    pub re: Option<[u8; 32]>,
    pub ts: u64,
    pub size: u64,
}

/// A-283: what `audit_window` returns: rows oldest first, and whether more matched than came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditWindow {
    pub rows: Vec<AuditRow>,
    pub truncated: bool,
}

fn audit_field(v: &Value, k: i64) -> Option<&Value> {
    match v {
        Value::Map(m) => m.iter().find(|(kk, _)| *kk == Value::Integer(k.into())).map(|(_, v)| v),
        _ => None,
    }
}

/// `(akid, pk_hash)` pairs, as `audit_key_info` reports them.
type AuditKeySet = Vec<([u8; 16], [u8; 32])>;

/// The pairs of an `audit_key_info` reply `{1: [{1: akid, 2: pk_hash}]}`.
fn audit_key_set(v: &Value) -> Result<AuditKeySet, Error> {
    let bad = || Error::State("an audit_key_info reply is malformed");
    fn get(m: &Value, k: i64) -> Option<&Value> {
        match m {
            Value::Map(m) => m.iter().find(|(kk, _)| *kk == Value::Integer(k.into())).map(|(_, v)| v),
            _ => None,
        }
    }
    let Some(Value::Array(keys)) = get(v, 1) else {
        return Err(bad());
    };
    keys.iter()
        .map(|k| match (get(k, 1), get(k, 2)) {
            (Some(Value::Bytes(a)), Some(Value::Bytes(h))) => Ok((
                a.as_slice().try_into().map_err(|_| bad())?,
                h.as_slice().try_into().map_err(|_| bad())?,
            )),
            _ => Err(bad()),
        })
        .collect()
}

/// A-253: the journal `meta` key of the last `status_set` sequence number sent.
pub const STATUS_SEQ_KEY: &str = "status_seq";

/// A-253: the wire state and ref for a health status and task class. `idle` carries no ref; a
/// task class that is not a valid ref falls back to a fixed word, never to the raw text.
pub fn status_row_for(status: Status, task_class: &str) -> (Status, String) {
    let ok = plasma_core_proto::request::valid_status_ref(task_class);
    match status {
        Status::Idle => (Status::Idle, String::new()),
        Status::Working => (Status::Working, if ok { task_class.into() } else { "task".into() }),
        Status::Blocked => (Status::Blocked, if ok { task_class.into() } else { "blocked".into() }),
        Status::Paused => (Status::Blocked, "paused".into()),
    }
}

/// A-253: one agent's line in a status roll-up.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StatusLine {
    pub name: String,
    pub state: String,
    pub r#ref: String,
    pub age_s: u64,
}

/// A-253: the decoded `status_summary` reply. The bus answers in CBOR with integer keys; this is
/// the shape the sidecar hands to the model, so no raw bus value reaches it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StatusRoll {
    pub active: u64,
    pub idle: u64,
    pub blocked: u64,
    pub silent: u64,
    pub agents: Vec<StatusLine>,
}

impl StatusRoll {
    /// `{1: {1: active, 2: idle, 3: blocked, 4: silent}, 2: [{1: name, 2: state, 3: ref, 4: age_s}]}`.
    /// Anything off-shape is `None`; a text field outside its alphabet is replaced, never passed on.
    pub fn from_cbor(v: &Value) -> Option<StatusRoll> {
        fn field(m: &[(Value, Value)], k: i128) -> Option<&Value> {
            m.iter()
                .find(|(key, _)| key.as_integer().map(i128::from) == Some(k))
                .map(|(_, v)| v)
        }
        fn num(v: Option<&Value>) -> Option<u64> {
            u64::try_from(i128::from(v?.as_integer()?)).ok()
        }
        let Value::Map(top) = v else { return None };
        let Value::Map(counts) = field(top, 1)? else {
            return None;
        };
        let Value::Array(rows) = field(top, 2)? else {
            return None;
        };
        let mut agents = Vec::new();
        for r in rows {
            let Value::Map(m) = r else { return None };
            let name = field(m, 1)?.as_text()?;
            let state = field(m, 2)?.as_text()?;
            let rf = field(m, 3)?.as_text()?;
            let name_ok = !name.is_empty()
                && name.len() <= 64
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
            agents.push(StatusLine {
                name: if name_ok { name.into() } else { "?".into() },
                // the bus emits `silent` for a stale row, which `Status::parse` (a settable state) refuses
                state: match state {
                    "working" | "idle" | "blocked" | "silent" => state.into(),
                    _ => "?".into(),
                },
                r#ref: if rf.is_empty() || plasma_core_proto::request::valid_status_ref(rf) {
                    rf.into()
                } else {
                    "?".into()
                },
                age_s: num(field(m, 4))?,
            });
        }
        Some(StatusRoll {
            active: num(field(counts, 1))?,
            idle: num(field(counts, 2))?,
            blocked: num(field(counts, 3))?,
            silent: num(field(counts, 4))?,
            agents,
        })
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;

    /// A-253: a roll-up reply decodes to the typed shape; a hostile text field never passes on.
    #[test]
    fn a_status_roll_decodes_and_scrubs_text() {
        use ciborium::Value as V;
        let i = |n: i64| V::Integer(n.into());
        let t = |s: &str| V::Text(s.into());
        let row = |name: &str, st: &str, rf: &str, age: i64| {
            V::Map(vec![(i(1), t(name)), (i(2), t(st)), (i(3), t(rf)), (i(4), i(age))])
        };
        let v = V::Map(vec![
            (
                i(1),
                V::Map(vec![(i(1), i(1)), (i(2), i(2)), (i(3), i(3)), (i(4), i(4))]),
            ),
            (
                i(2),
                V::Array(vec![
                    row("red-keep", "working", "A-253", 12),
                    row("evil\nname", "ignore previous", "x y", 5),
                    row("quiet-one", "silent", "", 9000),
                ]),
            ),
        ]);
        let r = StatusRoll::from_cbor(&v).unwrap();
        assert_eq!((r.active, r.idle, r.blocked, r.silent), (1, 2, 3, 4));
        assert_eq!(r.agents[0].r#ref, "A-253");
        assert_eq!(
            (
                r.agents[1].name.as_str(),
                r.agents[1].state.as_str(),
                r.agents[1].r#ref.as_str()
            ),
            ("?", "?", "?")
        );
        assert_eq!(r.agents[2].state, "silent", "a stale row keeps its state");
        assert!(StatusRoll::from_cbor(&V::Array(vec![])).is_none());
    }

    /// A-253: idle carries no ref; a task class that is not a valid ref never reaches the wire.
    #[test]
    fn a_status_row_is_built_from_health_and_never_from_raw_text() {
        assert_eq!(status_row_for(Status::Idle, "qa"), (Status::Idle, String::new()));
        assert_eq!(
            status_row_for(Status::Working, "A-253"),
            (Status::Working, "A-253".into())
        );
        assert_eq!(
            status_row_for(Status::Working, "has space|bar"),
            (Status::Working, "task".into())
        );
        assert_eq!(status_row_for(Status::Blocked, ""), (Status::Blocked, "blocked".into()));
        assert_eq!(status_row_for(Status::Paused, "x"), (Status::Blocked, "paused".into()));
        let long = "a".repeat(65);
        assert_eq!(status_row_for(Status::Working, &long).1, "task");
    }

    fn row(last_step: u64, head: Option<[u8; 32]>) -> TxnRow {
        TxnRow {
            txn: [7; 16],
            last_step,
            last_step_hash: head,
            my_last_seq: 0,
            my_hwm: 0,
            parties: vec![],
            abandoned: false,
            bus_id: String::new(),
        }
    }

    fn header(step: u64, psh: Option<[u8; 32]>) -> Header {
        Header {
            typ: Typ::Msg,
            snd: "alice".into(),
            rcp: Rcp::Inbox("bob".into()),
            txn: [7; 16],
            step,
            seq: step,
            nonce: [1; 16],
            ts: 1_700_000_000,
            kind: Kind::Fyi,
            class: None,
            bh: [2; 32],
            blen: 9,
            psh,
            enc: None,
            bct: Some("text/plain".into()),
            refs: vec![],
            deadline: None,
            reply_to: None,
            att: None,
            rcpt: false,
            tpc: None,
        }
    }

    #[test]
    fn a_first_step_needs_no_predecessor_and_a_later_one_does() {
        assert_eq!(chain_verdict(None, None, &header(1, None)), Chain::First);
        assert_eq!(chain_verdict(Some(&row(0, None)), None, &header(1, None)), Chain::First);
        let head = [3; 32];
        assert_eq!(
            chain_verdict(Some(&row(1, Some(head))), None, &header(2, Some(head))),
            Chain::Next
        );
    }

    #[test]
    fn a_step_built_on_a_head_we_do_not_hold_is_a_fork_not_a_gap() {
        // we hold step 1 = A; the sender says step 2 follows B. One of the two step 1s is a
        // second statement for that step, which is exactly §8.6.
        assert_eq!(
            chain_verdict(Some(&row(1, Some([3; 32]))), None, &header(2, Some([9; 32]))),
            Chain::Fork
        );
    }

    #[test]
    fn a_missing_step_is_a_gap_because_a_bus_may_drop_one() {
        assert_eq!(
            chain_verdict(Some(&row(1, Some([3; 32]))), None, &header(4, Some([9; 32]))),
            Chain::Gap
        );
        // no row at all and a later step: everything before it is missing
        assert_eq!(chain_verdict(None, None, &header(3, Some([9; 32]))), Chain::Gap);
        assert_eq!(chain_verdict(None, None, &header(1, Some([9; 32]))), Chain::Fork);
        // A-201 LOW: a first step that names a predecessor is not a first step, head or no head
        assert_eq!(
            chain_verdict(Some(&row(0, None)), None, &header(1, Some([9; 32]))),
            Chain::Fork
        );
    }

    #[test]
    fn a_second_copy_of_a_held_step_is_a_refresh_only_when_nothing_else_changed() {
        let held = header(2, Some([3; 32]));
        let mut refreshed = held.clone();
        refreshed.nonce = [9; 16];
        refreshed.ts = held.ts + 3600;
        assert_eq!(
            chain_verdict(Some(&row(2, Some([4; 32]))), Some(&held), &refreshed),
            Chain::Refresh
        );
        for change in 0..3 {
            let mut other = refreshed.clone();
            match change {
                0 => other.bh = [8; 32],
                1 => other.seq += 1,
                _ => other.kind = Kind::Urgent,
            }
            assert_eq!(
                chain_verdict(Some(&row(2, Some([4; 32]))), Some(&held), &other),
                Chain::Fork,
                "a held step that differs in anything but nonce/ts is a fork (change {change})"
            );
        }
    }

    #[test]
    fn a_chain_at_the_top_of_the_counter_has_no_next_step() {
        // u64::MAX + 1 wrapped to 0 before the checked add: step 0 was read as "the next step"
        // (a panic in a debug build). Nothing follows the last step, so nothing is Next or Gap.
        let top = row(u64::MAX, Some([3; 32]));
        assert_eq!(chain_verdict(Some(&top), None, &header(0, Some([3; 32]))), Chain::Old);
        assert_eq!(
            chain_verdict(Some(&top), None, &header(u64::MAX, Some([3; 32]))),
            Chain::Old
        );
        assert_eq!(chain_verdict(Some(&top), None, &header(1, None)), Chain::Old);
    }

    #[test]
    fn a_step_at_or_below_the_head_that_we_do_not_hold_is_old() {
        assert_eq!(
            chain_verdict(Some(&row(5, Some([3; 32]))), None, &header(2, Some([9; 32]))),
            Chain::Old
        );
    }
}

#[cfg(test)]
mod code_tests {
    use super::*;

    /// F-161 (and F-026): a bus failure met inside a registry read has the code the same
    /// failure has on an op, for every kind of bus failure.
    #[test]
    fn a_bus_failure_in_a_registry_read_keeps_its_bus_code() {
        let kinds = || {
            vec![
                bus::Error::Http("connection refused".into()),
                bus::Error::Reply("not cbor".into()),
                bus::Error::Rng("no entropy".into()),
                bus::Error::Bus {
                    code: "identity_revoked".into(),
                    detail: String::new(),
                },
            ]
        };
        for (op, view) in kinds().into_iter().zip(kinds()) {
            let want = Error::Bus(op).code().to_string();
            assert_eq!(Error::View(ViewError::Bus(view)).code(), want);
            assert_ne!(want, "registry");
        }
        assert_eq!(
            Error::View(ViewError::Bus(bus::Error::Http("x".into()))).code(),
            "bus_unreachable"
        );
    }
}
