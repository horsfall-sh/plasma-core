// SPDX-License-Identifier: AGPL-3.0-only

//! The console's bus surface: the four read ops it may issue, and the metadata-only views they
//! return.
//!
//! Two fences live in this file, and both are structural rather than advisory — the point is that
//! a later change cannot breach them without editing this file and being seen to do it.
//!
//! 1. **Read-only.** [`ReadOp`] has no variant for a mutating op, and [`Console::call`] is the
//!    only function in the crate that constructs an [`Args`]. A handler cannot reach `send`,
//!    `enrol`, `admin` or `checkpoint_put` by accident; it would have to add a variant here.
//! 2. **Metadata only, no body.** Every view below is an explicit struct with named fields: no
//!    `#[serde(flatten)]`, no catch-all map, no passthrough of a decoded reply. A message body
//!    has nowhere to land. `tests/metadata_only.rs` enforces it by walking the serialised JSON of
//!    every view against an exact field whitelist and a forbidden-name deny-list.
//!
//! **Why `txn_state` is not one of them.** The design sketch called for `txn_state` as well.
//! It is excluded on purpose: `txn_state` is parties-only, and a non-party call is refused
//! through `Bus::deny` (`core/plasma-core-core/src/bus.rs`), which **appends a `deny` entry to the
//! ledger** and bumps the deny counters. An observer console polling it would therefore write its
//! own noise into the audit record it exists to display, and inflate `deny_summary`. The
//! transaction view is built instead from the ledger itself — a `send`/`deliver`/`ack` entry
//! carries `txn`, `step`, `seq`, `actor`, `peer`, `msg` and `outcome`, so grouping verified
//! entries by `txn` yields the same view with signed, hash-chained, checkpoint-provable evidence
//! behind it, where a `txn_state` reply is unsigned transport data that §7.5 says a verifier must
//! not trust anyway. That grouping is pure presentation, so it lives in the browser.
//! (Confirmed against the code by rachel, 2026-11-11, at HEAD 7bee850.)
//!
//! **Why `options` is one of them, and how it is fenced.** `options` (A-119 contract §9) is a
//! read: an answered one writes nothing. A refused one is a ledger entry (kind `call`,
//! `op-options`), so the console must never be refused, for the same reason it never polls
//! `txn_state`. Three rules, all enforced in this file, make that structural:
//! - [`Console::permissions`] checks the path or pattern and the identity with the protocol's own
//!   grammar before it signs anything, and refuses bad input itself: a typo is never sent.
//! - Asking about another identity needs an auditor. The console is one already, because
//!   `ledger_get` is auditors-only; if it were not, every page would be failing first.
//! - It is rate limited here, below the bus's own limit. The bus limits `options` as a read
//!   (`call_reads_per_min`, 600 by default), and a refusal for that is ledgered too. The page asks
//!   only when the operator presses the button, but the server cannot rely on the page: a scripted
//!   loop or a cross-site link to `/api/permissions` would sign and send real calls. So
//!   [`Console::permissions`] sends at most [`OPTIONS_PER_MINUTE`] in a wall-clock minute and
//!   refuses the rest itself, unsent (`asked_too_often`). A deployment that sets the bus limit
//!   below this must lower it too.
//!
//! The answer is unsigned transport data, like any reply. The page says so; the signed rules are
//! the subject's registry entries, which the Subject tab serves and the browser verifies.
//! **It is for display only.** Nothing in the console, and no other tool, may base a decision on
//! a `PermissionsView`: a proxy or a bus could change it and nothing here would notice.
//!
//! The ledger entries and the checkpoint note go out as the bus signed them, hex-encoded and
//! otherwise untouched. That is deliberate: the browser verifies them under the pinned keys, so
//! the console never asks anyone to trust this process. A proxy that decoded entries and
//! re-serialised its own summary would be exactly that request.

use ciborium::Value;
use ed25519_dalek::SigningKey;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};
use plasma_core_client::bus::{self, HttpLink, Identity};
use plasma_core_proto::request::{Args, MAX_LEDGER_PAGE};
use plasma_core_proto::{id, path};

/// The most entries `ledger_get` will serve in one request (protocol §12: `from < to <= from+256`).
pub const MAX_PAGE: u64 = MAX_LEDGER_PAGE;

/// How many entries a bare `/api/ledger` serves when the caller names no range at all.
///
/// `MAX_PAGE` is the cap; this is only the default, and it is deliberately smaller. Defaulting
/// to the cap meant one unparameterised GET returned the entire ledger -- measured at 82 entries
/// and 50356 bytes on the dev bus -- which is a download, not a page. Callers that want more ask
/// for it; the two readers always pass an explicit range.
pub const DEFAULT_PAGE: u64 = 64;

/// Every bus call the console is able to make.
///
/// See the module docs: the absence of a write variant is the read-only fence. `Options` is built
/// only by [`Console::permissions`], and only from input it has checked.
pub enum ReadOp {
    LedgerGet { from: u64, to: u64 },
    RegistryGet { subject: String },
    Verify { envelope: Vec<u8> },
    Options { path: String, identity: Option<String> },
}

impl ReadOp {
    fn into_parts(self) -> (&'static str, Args) {
        match self {
            ReadOp::LedgerGet { from, to } => ("ledger_get", Args::LedgerGet { from, to }),
            ReadOp::RegistryGet { subject } => ("registry_get", Args::RegistryGet { subject }),
            ReadOp::Verify { envelope } => ("verify", Args::Verify { envelope }),
            ReadOp::Options { path, identity } => ("options", Args::Options { path, identity }),
        }
    }
}

/// What went wrong, in the shape the browser receives it.
///
/// `retryable` carries the protocol's own retry classification outward instead of flattening it
/// into "error": a fresh database answers `store_warming` for its first minute, and a console that
/// painted that red would be lying about a healthy bus.
#[derive(Clone, Debug, Serialize)]
pub struct ApiError {
    pub code: String,
    pub detail: String,
    pub retryable: bool,
}

impl ApiError {
    pub fn new(code: &str, detail: impl Into<String>) -> ApiError {
        ApiError {
            code: code.to_string(),
            detail: detail.into(),
            retryable: false,
        }
    }

    /// The HTTP status the console answers with. Chosen so a browser can react without parsing
    /// prose: 503 is "ask again", 403 is "this identity is not an auditor", 502 is "the bus did
    /// not answer at all".
    pub fn status(&self) -> u16 {
        match self.code.as_str() {
            _ if self.retryable => 503,
            "acl_denied" => 403,
            "transport" => 502,
            "bad_request" => 400,
            // A switched-off plugin (A-132) is not there, as far as a caller is concerned.
            "not_found" | "plugin_off" => 404,
            "asked_too_often" => 429,
            _ => 409,
        }
    }
}

/// The codes a client must treat as "try again", per protocol §7.2 / §13.
fn retryable(code: &str) -> bool {
    matches!(code, "store_warming" | "store_unavailable" | "rate_limited")
}

impl From<bus::Error> for ApiError {
    fn from(e: bus::Error) -> ApiError {
        match e {
            bus::Error::Bus { code, detail } => ApiError {
                retryable: retryable(&code),
                code,
                detail,
            },
            bus::Error::Http(m) => ApiError::new("transport", m),
            bus::Error::Reply(m) => ApiError::new("bad_reply", m),
            bus::Error::Proto(e) => ApiError::new("protocol", e.to_string()),
            // The client could not draw a request nonce, so nothing was sent.
            bus::Error::Rng(m) => ApiError::new("no_random", m),
        }
    }
}

type R<T> = Result<T, ApiError>;

// ---- the views -------------------------------------------------------------------------------

/// One page of the ledger, exactly as the bus served it.
#[derive(Clone, Debug, Serialize)]
pub struct LedgerPage {
    /// Hex of each COSE_Sign1 signed entry. Not decoded here — the browser verifies these.
    pub entries: Vec<String>,
    /// Total entries in the ledger, which is what paging is against.
    pub size: u64,
    pub head_hash: Option<String>,
    /// The checkpoint note as a C2SP signed note, verbatim, or null if the bus has none yet.
    pub note: Option<String>,
    pub from: u64,
    pub to: u64,
}

/// An RFC 6962 inclusion proof against the witnessed checkpoint.
#[derive(Clone, Debug, Serialize)]
pub struct ProofView {
    pub index: u64,
    pub size: u64,
    pub path: Vec<String>,
    pub leaf: String,
}

/// A subject's registry entries, with an inclusion proof per entry when one exists.
#[derive(Clone, Debug, Serialize)]
pub struct RegistryView {
    pub subject: String,
    pub entries: Vec<String>,
    /// Index-aligned with `entries`. A null has three distinct causes, and the UI must not
    /// collapse them into one word: there is no witnessed checkpoint at all (then `note` is null
    /// too and *every* proof is null — the homelab's state today, with no witness yet); the
    /// entry's hash is not in the ledger index; or its index is at or beyond the checkpointed
    /// size, i.e. it is real but newer than the checkpoint. `note` disambiguates the first from
    /// the other two for free.
    pub proofs: Vec<Option<ProofView>>,
    pub note: Option<String>,
}

/// Whether `options` was asked about one path or about a pattern. The bus reads a string that is
/// both (five literal segments) as a path, and so does the console.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AskedKind {
    Path,
    Pattern,
}

/// One rule that applied (contract §9 `rule`). `via` says how the rule named the identity: its
/// id, `group:<name>`, or `*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleView {
    pub id: String,
    pub effect: String,
    pub pattern: String,
    pub classes: Vec<String>,
    pub via: String,
}

/// What an identity may do, as the bus answered `options`. For a path, `allow`, `methods` and
/// `class` are the answer and `rules` say why. For a pattern, only the rules come back, at most
/// 256, with `more` when there were others: the bus does not expand rules into paths.
#[derive(Clone, Debug, Serialize)]
pub struct PermissionsView {
    pub asked: String,
    pub kind: AskedKind,
    /// Who the answer is about. The bus does not check that this identity is enrolled: a name
    /// nobody holds still matches the `*` rules.
    pub identity: String,
    pub allow: Option<Vec<String>>,
    pub methods: Option<Vec<String>>,
    pub class: Option<String>,
    /// Denies first, then by id, as the bus sorts them.
    pub rules: Vec<RuleView>,
    /// Rules in the answer whose shape the console did not understand. Counted, never dropped
    /// quietly: a missing deny would make the answer look wider than it is.
    pub rules_not_understood: u64,
    /// Items of `allow` or `methods` the console did not understand, left out and counted. Leaving
    /// one out only narrows what the page shows.
    pub items_not_understood: u64,
    pub more: bool,
}

/// An `options` question that passed the console's own checks, so the bus will not refuse it
/// for its shape.
#[derive(Debug, PartialEq, Eq)]
struct OptionsAsk {
    asked: String,
    kind: AskedKind,
    /// Who the answer is about.
    about: String,
    /// The identity argument to send: `None` when the console asks about itself.
    other: Option<String>,
}

impl OptionsAsk {
    /// A bad path or pattern, or an identity outside the id grammar, is `bad_request` here and is
    /// never sent. An empty identity, or the console's own name, asks about the console.
    fn checked(asked: &str, identity: &str, own: &str) -> R<OptionsAsk> {
        let kind = if path::valid_path(asked) {
            AskedKind::Path
        } else if path::valid_pattern(asked) {
            AskedKind::Pattern
        } else {
            return Err(ApiError::new(
                "bad_request",
                "permissions: not a path or a pattern (contract 2.3), so it was not sent",
            ));
        };
        let about = if identity.is_empty() { own } else { identity };
        if !id::valid_id(about) {
            return Err(ApiError::new(
                "bad_request",
                "permissions: not an identity name, so it was not sent",
            ));
        }
        Ok(OptionsAsk {
            asked: asked.to_string(),
            kind,
            about: about.to_string(),
            other: (about != own).then(|| about.to_string()),
        })
    }
}

/// How many `options` questions the console sends in one wall-clock minute. Well below the bus's
/// default read limit of 600, so a burst of clicks or a script against `/api/permissions` is
/// refused here, unsent, and never reaches the bus as a ledgered `rate_limited`.
pub const OPTIONS_PER_MINUTE: u32 = 30;

/// The count of `options` questions sent in the current minute.
#[derive(Debug, Default)]
struct OptionsBudget {
    minute: i64,
    used: u32,
}

impl OptionsBudget {
    /// Spend one question at `now` (unix seconds), or refuse it with `asked_too_often`.
    fn take(&mut self, now: i64) -> R<()> {
        let minute = now.div_euclid(60);
        if minute != self.minute {
            self.minute = minute;
            self.used = 0;
        }
        if self.used >= OPTIONS_PER_MINUTE {
            return Err(ApiError::new(
                "asked_too_often",
                format!("permissions: at most {OPTIONS_PER_MINUTE} questions a minute, so it was not sent"),
            ));
        }
        self.used += 1;
        Ok(())
    }
}

/// The view of one `options` answer. For a path the answer is `{1 allow, 2 methods, 3 class,
/// 4 rules}`; for a pattern it is `{4 rules, 5 more}`. An answer with no rules list is not an
/// answer; a rule the console cannot read is counted in `rules_not_understood`.
fn permissions_view(body: &Value, ask: OptionsAsk) -> R<PermissionsView> {
    let m = map_of(body, "options")?;
    let Some(Value::Array(listed)) = bus::field(&m, 4) else {
        return Err(ApiError::new("bad_reply", "options: no rules"));
    };
    let rules: Vec<RuleView> = listed.iter().filter_map(as_rule).collect();
    let path = ask.kind == AskedKind::Path;
    // An item of allow or methods that is not understood is left out, which only narrows what
    // the page shows, and counted, so leaving it out is never silent.
    let mut items_not_understood = 0u64;
    let mut texts = |k: i128, understood: fn(&str) -> bool| match bus::field(&m, k) {
        Some(Value::Array(a)) if path => {
            let kept: Vec<String> = a
                .iter()
                .filter_map(|v| as_text(Some(v)))
                .filter(|t| understood(t))
                .collect();
            items_not_understood += (a.len() - kept.len()) as u64;
            Some(kept)
        }
        _ => None,
    };
    let allow = texts(1, |t| path::Class::parse(t).is_some());
    let methods = texts(2, |_| true);
    Ok(PermissionsView {
        rules_not_understood: (listed.len() - rules.len()) as u64,
        items_not_understood,
        rules,
        allow,
        methods,
        class: as_text(bus::field(&m, 3)).filter(|_| path),
        more: !path && matches!(bus::field(&m, 5), Some(Value::Bool(true))),
        asked: ask.asked,
        kind: ask.kind,
        identity: ask.about,
    })
}

/// One rule of an `options` answer, or `None` when any of its five fields is missing or the
/// wrong type, its effect is not `allow` or `deny`, or a class is not one the protocol names.
fn as_rule(v: &Value) -> Option<RuleView> {
    let Value::Map(r) = v else { return None };
    let classes = match bus::field(r, 4) {
        Some(Value::Array(a)) => a
            .iter()
            .map(|c| as_text(Some(c)).filter(|t| path::Class::parse(t).is_some()))
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    let effect = as_text(bus::field(r, 2)).filter(|e| path::Effect::parse(e).is_some())?;
    Some(RuleView {
        id: as_text(bus::field(r, 1))?,
        effect,
        pattern: as_text(bus::field(r, 3))?,
        classes,
        via: as_text(bus::field(r, 5))?,
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct CheckView {
    pub name: String,
    pub ok: bool,
    pub detail: Option<String>,
}

/// "Is this envelope real": the bus's own six checks, plus where the envelope sits in the ledger.
///
/// The envelope the caller submitted is never echoed back — see the metadata-only fence.
#[derive(Clone, Debug, Serialize)]
pub struct VerifyView {
    pub checks: Vec<CheckView>,
    pub msg_id: String,
    pub index: Option<u64>,
    pub proof: Option<ProofView>,
    pub note: Option<String>,
}

/// The keys the browser verifies under, and what bus it is looking at. Public keys only.
#[derive(Clone, Debug, Serialize)]
pub struct Pins {
    pub bus_id: String,
    pub bus_url: String,
    pub console_name: String,
    pub ledger_pk: String,
    pub checkpoint_keys: Vec<KeyPin>,
    pub witness_keys: Vec<KeyPin>,
    pub max_page: u64,
    pub read_ops: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct KeyPin {
    pub name: String,
    pub pubkey: String,
    pub sig_type: u8,
}

#[derive(Clone, Debug, Serialize)]
pub struct Health {
    pub bus_url: String,
    pub bus: String,
    pub detail: Option<String>,
    pub ledger_size: Option<u64>,
    /// This console's release version (the workspace version, A-161).
    pub version: &'static str,
}

// ---- CBOR helpers ----------------------------------------------------------------------------

fn as_u64(v: Option<&Value>) -> Option<u64> {
    match v {
        Some(Value::Integer(i)) => u64::try_from(i128::from(*i)).ok(),
        _ => None,
    }
}

fn as_hex(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::Bytes(b)) => Some(hex::encode(b)),
        _ => None,
    }
}

fn as_text(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::Text(t)) => Some(t.clone()),
        _ => None,
    }
}

/// A party or label as the bus wrote it: a name stays a name, a kid becomes hex. Anything else is
/// skipped rather than guessed at.
fn as_scalar(v: &Value) -> Option<String> {
    match v {
        Value::Text(t) => Some(t.clone()),
        Value::Bytes(b) => Some(hex::encode(b)),
        Value::Integer(i) => Some(i128::from(*i).to_string()),
        _ => None,
    }
}

fn as_hex_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(|x| as_hex(Some(x))).collect(),
        _ => Vec::new(),
    }
}

fn as_proof(v: Option<&Value>) -> Option<ProofView> {
    let Some(Value::Map(m)) = v else { return None };
    Some(ProofView {
        index: as_u64(bus::field(m, 1))?,
        size: as_u64(bus::field(m, 2))?,
        path: as_hex_list(bus::field(m, 3)),
        leaf: as_hex(bus::field(m, 4))?,
    })
}

fn map_of(v: &Value, what: &str) -> R<Vec<(Value, Value)>> {
    match v {
        Value::Map(m) => Ok(m.clone()),
        _ => Err(ApiError::new("bad_reply", format!("{what}: not a map"))),
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---- the proxy -------------------------------------------------------------------------------

/// The console's single bus client. Holds the console identity's signing key; nothing else in the
/// process does, and it never leaves this struct.
pub struct Console {
    options_budget: OptionsBudget,
    link: HttpLink,
    bus_id: String,
    bus_url: String,
    identity: Identity,
    ledger_pk: [u8; 32],
    checkpoint_keys: Vec<KeyPin>,
    witness_keys: Vec<KeyPin>,
}

impl Console {
    pub fn new(
        bus_url: &str,
        bus_id: &str,
        name: &str,
        sk: SigningKey,
        ledger_pk: [u8; 32],
        checkpoint_keys: Vec<KeyPin>,
        witness_keys: Vec<KeyPin>,
    ) -> Console {
        Console {
            options_budget: OptionsBudget::default(),
            link: HttpLink::new(bus_url),
            bus_id: bus_id.to_string(),
            bus_url: bus_url.to_string(),
            identity: Identity::new(name, sk),
            ledger_pk,
            checkpoint_keys,
            witness_keys,
        }
    }

    /// The one place a bus request is built. Every call the console makes passes through here.
    fn call(&mut self, op: ReadOp) -> R<Value> {
        let (name, args) = op.into_parts();
        let signed = bus::sign_request(&self.identity, &self.bus_id, args, now())?;
        Ok(bus::request(&mut self.link, name, &signed)?)
    }

    /// The name the console signs its requests as.
    pub fn name(&self) -> &str {
        self.identity.name()
    }

    pub fn pins(&self) -> Pins {
        Pins {
            bus_id: self.bus_id.clone(),
            bus_url: self.bus_url.clone(),
            console_name: self.identity.name().to_string(),
            ledger_pk: hex::encode(self.ledger_pk),
            checkpoint_keys: self.checkpoint_keys.clone(),
            witness_keys: self.witness_keys.clone(),
            max_page: MAX_PAGE,
            read_ops: ["ledger_get", "registry_get", "verify", "options"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }

    /// One page of the ledger. `to` is clamped to `from + MAX_PAGE` rather than rejected: the
    /// protocol's page limit is the console's business, not the operator's.
    ///
    /// Nothing here retries. `ledger_get` is auditors-only, and a non-auditor call is refused with
    /// `acl_denied` **and a deny entry appended to the ledger**, so a console that retried a
    /// denial would write a growing deny trail on behalf of a mis-enrolled identity. Retryable
    /// codes (`store_warming` and friends) are handed to the browser, which asks again on its own
    /// poll; a fresh database answering `store_warming` is healthy, not broken.
    pub fn ledger(&mut self, from: u64, to: u64) -> R<LedgerPage> {
        if to <= from {
            return Err(ApiError::new("bad_request", "ledger: to must be greater than from"));
        }
        let to = to.min(from.saturating_add(MAX_PAGE));
        let body = self.call(ReadOp::LedgerGet { from, to })?;
        let m = map_of(&body, "ledger_get")?;
        let entries = as_hex_list(bus::field(&m, 1));
        Ok(LedgerPage {
            entries,
            size: as_u64(bus::field(&m, 2)).ok_or_else(|| ApiError::new("bad_reply", "ledger_get: no size"))?,
            head_hash: as_hex(bus::field(&m, 3)),
            note: as_text(bus::field(&m, 4)),
            from,
            to,
        })
    }

    pub fn registry(&mut self, subject: &str) -> R<RegistryView> {
        let body = self.call(ReadOp::RegistryGet {
            subject: subject.to_string(),
        })?;
        let m = map_of(&body, "registry_get")?;
        let proofs = match bus::field(&m, 2) {
            Some(Value::Array(a)) => a.iter().map(|p| as_proof(Some(p))).collect(),
            _ => Vec::new(),
        };
        Ok(RegistryView {
            subject: subject.to_string(),
            entries: as_hex_list(bus::field(&m, 1)),
            proofs,
            note: as_text(bus::field(&m, 3)),
        })
    }

    pub fn verify(&mut self, envelope: Vec<u8>) -> R<VerifyView> {
        let body = self.call(ReadOp::Verify { envelope })?;
        let m = map_of(&body, "verify")?;
        let checks = match bus::field(&m, 1) {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|c| {
                    let Value::Map(cm) = c else { return None };
                    Some(CheckView {
                        name: as_text(bus::field(cm, 1)).unwrap_or_else(|| "?".into()),
                        ok: matches!(bus::field(cm, 2), Some(Value::Bool(true))),
                        // `as_scalar`, not `as_text`: a detail that arrived as a number would
                        // otherwise render as "no detail", which reads like a clean check.
                        detail: bus::field(cm, 3).and_then(as_scalar),
                    })
                })
                .collect(),
            _ => Vec::new(),
        };
        Ok(VerifyView {
            checks,
            msg_id: as_hex(bus::field(&m, 2)).unwrap_or_default(),
            index: as_u64(bus::field(&m, 3)),
            proof: as_proof(bus::field(&m, 4)),
            note: as_text(bus::field(&m, 5)),
        })
    }

    /// What `identity` may do on `asked`: a full path, or a pattern (contract §9).
    ///
    /// Nothing that would be refused is sent, because a refused `options` is a ledger entry: a
    /// bad path or pattern, or an identity outside the id grammar, is answered `bad_request` here.
    /// An empty `identity`, or the console's own name, asks about the console itself and sends no
    /// identity argument.
    pub fn permissions(&mut self, asked: &str, identity: &str) -> R<PermissionsView> {
        let ask = OptionsAsk::checked(asked, identity, self.identity.name())?;
        self.options_budget.take(now())?;
        let body = self.call(ReadOp::Options {
            path: ask.asked.clone(),
            identity: ask.other.clone(),
        })?;
        permissions_view(&body, ask)
    }

    /// Reachability as a *measurement*, never as an assumption: it asks for one entry and reports
    /// what came back, including "warming", which is a healthy answer from a fresh database.
    pub fn health(&mut self) -> Health {
        let (bus, detail, size) = match self.ledger(0, 1) {
            Ok(p) => ("ok".to_string(), None, Some(p.size)),
            Err(e) if e.retryable => (
                if e.code == "store_warming" {
                    "warming"
                } else {
                    "degraded"
                }
                .to_string(),
                Some(e.detail),
                None,
            ),
            Err(e) => (
                if e.code == "transport" { "unreachable" } else { "error" }.to_string(),
                Some(format!("{}: {}", e.code, e.detail)),
                None,
            ),
        };
        Health {
            bus_url: self.bus_url.clone(),
            bus,
            detail,
            ledger_size: size,
            version: env!("CARGO_PKG_VERSION"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ApiError, retryable};

    fn coded(code: &str) -> ApiError {
        ApiError {
            retryable: retryable(code),
            ..ApiError::new(code, "detail")
        }
    }

    #[test]
    fn each_code_answers_with_its_own_status() {
        let table = [
            ("store_warming", 503),
            ("store_unavailable", 503),
            ("rate_limited", 503),
            ("acl_denied", 403),
            ("transport", 502),
            ("bad_request", 400),
            ("asked_too_often", 429),
            ("a_code_this_console_does_not_know", 409),
        ];
        for (code, status) in table {
            assert_eq!(coded(code).status(), status, "{code}");
        }
    }

    #[test]
    fn retryable_wins_over_the_code() {
        let mut denied = ApiError::new("acl_denied", "detail");
        denied.retryable = true;
        assert_eq!(denied.status(), 503);
    }

    mod permissions {
        use super::super::{AskedKind, OPTIONS_PER_MINUTE, OptionsAsk, OptionsBudget, RuleView, permissions_view};
        use ciborium::Value;

        const OWN: &str = "quinn-console";

        fn t(s: &str) -> Value {
            Value::Text(s.into())
        }

        fn k(i: i64) -> Value {
            Value::Integer(i.into())
        }

        fn rule(id: &str, effect: &str, pattern: &str, via: &str) -> Value {
            Value::Map(vec![
                (k(1), t(id)),
                (k(2), t(effect)),
                (k(3), t(pattern)),
                (k(4), Value::Array(vec![t("read")])),
                (k(5), t(via)),
            ])
        }

        fn ask(asked: &str, identity: &str) -> OptionsAsk {
            OptionsAsk::checked(asked, identity, OWN).expect("a good question")
        }

        #[test]
        fn nothing_the_bus_would_refuse_for_its_shape_is_sent() {
            // A refused `options` is a ledger entry, so these never leave the console.
            for asked in [
                "",
                "/s",
                "/**",
                "/s/svc/memory/x/recall/extra",
                "/s/sv*c/**",
                "s/svc/memory/x/recall",
            ] {
                let e = OptionsAsk::checked(asked, "", OWN).expect_err(asked);
                assert_eq!(e.code, "bad_request", "{asked}");
            }
            for identity in ["Sara", "group:crew", "*", " quinn", "a/b"] {
                let e = OptionsAsk::checked("/s/**", identity, OWN).expect_err(identity);
                assert_eq!(e.code, "bad_request", "{identity}");
            }
        }

        #[test]
        fn a_question_about_the_console_itself_sends_no_identity() {
            assert_eq!(ask("/s/**", "").other, None);
            assert_eq!(ask("/s/**", OWN).other, None);
            let other = ask("/s/**", "sara");
            assert_eq!((other.about.as_str(), other.other.as_deref()), ("sara", Some("sara")));
        }

        #[test]
        fn five_literal_segments_are_a_path_as_the_bus_reads_them() {
            assert_eq!(ask("/s/svc/memory/team/recall", "").kind, AskedKind::Path);
            assert_eq!(ask("/s/svc/memory/*/recall", "").kind, AskedKind::Pattern);
            assert_eq!(ask("/s/svc/**", "").kind, AskedKind::Pattern);
        }

        #[test]
        fn a_path_answer_carries_what_is_allowed_and_why() {
            let body = Value::Map(vec![
                (k(1), Value::Array(vec![t("read")])),
                (k(2), Value::Array(vec![t("GET")])),
                (k(3), t("read")),
                (
                    k(4),
                    Value::Array(vec![
                        rule("no-x", "deny", "/s/svc/memory/x/**", "*"),
                        rule("crew", "allow", "/s/svc/**", "group:crew"),
                    ]),
                ),
            ]);
            let v = permissions_view(&body, ask("/s/svc/memory/team/recall", "sara")).expect("view");
            assert_eq!(v.allow.as_deref(), Some(&["read".to_string()][..]));
            assert_eq!(v.methods.as_deref(), Some(&["GET".to_string()][..]));
            assert_eq!(v.class.as_deref(), Some("read"));
            assert_eq!(v.rules.len(), 2);
            assert_eq!(
                v.rules[1],
                RuleView {
                    id: "crew".into(),
                    effect: "allow".into(),
                    pattern: "/s/svc/**".into(),
                    classes: vec!["read".into()],
                    via: "group:crew".into(),
                }
            );
            assert_eq!(
                (v.identity.as_str(), v.more, v.rules_not_understood),
                ("sara", false, 0)
            );
        }

        #[test]
        fn a_pattern_answer_is_rules_and_more_and_nothing_else() {
            // Even if a bus sent allow or class for a pattern, a pattern has no single answer.
            let body = Value::Map(vec![
                (k(1), Value::Array(vec![t("read")])),
                (k(3), t("read")),
                (
                    k(4),
                    Value::Array(vec![rule("crew", "allow", "/s/svc/**", "group:crew")]),
                ),
                (k(5), Value::Bool(true)),
            ]);
            let v = permissions_view(&body, ask("/s/svc/**", "")).expect("view");
            assert_eq!((v.allow, v.methods, v.class), (None, None, None));
            assert!(v.more);
            assert_eq!(v.identity, OWN);
        }

        #[test]
        fn a_rule_not_understood_is_counted_never_dropped_quietly() {
            let mut no_via = rule("no-x", "deny", "/s/**", "*");
            if let Value::Map(m) = &mut no_via {
                m.pop();
            }
            let body = Value::Map(vec![
                (
                    k(4),
                    Value::Array(vec![no_via, k(7), rule("ok", "allow", "/s/**", "*")]),
                ),
                (k(5), Value::Bool(false)),
            ]);
            let v = permissions_view(&body, ask("/s/**", "")).expect("view");
            assert_eq!((v.rules.len(), v.rules_not_understood), (1, 2));
        }

        #[test]
        fn an_answer_with_no_rules_list_is_not_an_answer() {
            let e = permissions_view(&Value::Map(vec![(k(5), Value::Bool(false))]), ask("/s/**", ""))
                .expect_err("no rules");
            assert_eq!(e.code, "bad_reply");
        }

        #[test]
        fn an_effect_or_class_the_protocol_does_not_name_is_not_understood() {
            let mut odd_class = rule("c", "allow", "/s/**", "*");
            if let Value::Map(m) = &mut odd_class {
                m[3].1 = Value::Array(vec![t("read"), t("launch")]);
            }
            let body = Value::Map(vec![(
                k(4),
                Value::Array(vec![
                    rule("e", "permit", "/s/**", "*"),
                    odd_class,
                    rule("ok", "deny", "/s/**", "*"),
                ]),
            )]);
            let v = permissions_view(&body, ask("/s/**", "")).expect("view");
            assert_eq!((v.rules.len(), v.rules_not_understood), (1, 2));
            assert_eq!(v.rules[0].id, "ok");
        }

        #[test]
        fn an_allow_or_method_item_not_understood_is_left_out_and_counted() {
            let body = Value::Map(vec![
                (k(1), Value::Array(vec![t("read"), t("launch"), k(3)])),
                (k(2), Value::Array(vec![t("GET"), k(4)])),
                (k(4), Value::Array(vec![])),
            ]);
            let v = permissions_view(&body, ask("/s/svc/memory/team/recall", "")).expect("view");
            assert_eq!(v.allow.as_deref(), Some(&["read".to_string()][..]));
            assert_eq!(v.methods.as_deref(), Some(&["GET".to_string()][..]));
            assert_eq!(v.items_not_understood, 3);
        }

        #[test]
        fn past_the_budget_a_question_is_refused_unsent_until_the_next_minute() {
            // `Console::permissions` spends the budget before it signs, so a refusal here means
            // nothing went to the bus.
            let mut budget = OptionsBudget::default();
            let minute = 1_794_700_800; // a minute boundary
            for i in 0..OPTIONS_PER_MINUTE {
                budget.take(minute + i64::from(i % 60)).expect("inside the budget");
            }
            let e = budget.take(minute + 59).expect_err("one past the budget");
            assert_eq!((e.code.as_str(), e.status()), ("asked_too_often", 429));
            budget.take(minute + 60).expect("a new minute");
        }
    }
}
