// SPDX-License-Identifier: AGPL-3.0-only

//! `call` and `options` (docs/a119-contract.md): a signed request to a service path, checked
//! against the signed tool table and the signed rules, forwarded to the service's adaptor with
//! the bus's own signature, and written to the ledger as kind `call`.
//!
//! The order of checks is contract §6.3 and is not to be rearranged: what a refused caller
//! learns depends on it. Everything the bus decides on comes from the registry view built for
//! this request (§6.1: no cache), and a record chain that failed verification stops the whole
//! path with `store_unavailable`.
//!
//! Counting uses the counter store only, under the `call/` prefix, so it survives a restart
//! and needs no new store primitive:
//!
//! | counter code | caller field | what |
//! |---|---|---|
//! | `call/n/<r or w>/<service>` | caller | the per-identity limit (§10) |
//! | `call/k` | fold key | a fold key was opened this minute |
//! | `call/keys` | caller | how many fold keys the caller opened (at most 64) |
//! | `call/t` | fold key | a key that was refused as the 65th |
//! | `call/over` | caller | calls refused for the 65th key; one folded entry |
//! | `call/read/<rule>` | `<caller> <path>` | successful reads; one folded entry |
//! | `call/d/<code>/<rule>/<class>/<c or o>` | `<caller> <path>` | refusals; the first 10 are entries, the rest fold |
//! | `call/in`, `call/out`, `call/outp`, `call/carry` + `/<service>` | `-` | calls in flight |

use crate::bus::{Bus, Response, bytes, int, store_err};
use ciborium::Value;
use ed25519_dalek::Signer;
use plasma_core_proto::ledger::{Entry, Ev};
use plasma_core_proto::path::{self, Class, Effect};
use plasma_core_proto::request::{Args, CALL_BCT, MAX_CALL_BODY};
use plasma_core_proto::space_decision;
use plasma_core_proto::svc::{self, GROUP_SUBJECT_PREFIX};
use plasma_core_proto::validate::{Authenticated, RegistryView};
use plasma_core_store::{
    BlobStore, ClosedCounter, CounterStore, LedgerStore, PayloadStore, QueueStore, RegistryStore, SpaceStore,
};

/// A caller may open this many fold keys a minute (§8.3, §10).
pub const MAX_FOLD_KEYS: u64 = 64;
/// Identical refusals written one by one before the rest of the minute folds (§8.3).
pub const REFUSALS_BEFORE_FOLD: u64 = 10;
/// The `peer` of a `call` entry whose path could not be recorded: a refused path that failed
/// the grammar, and the fold of calls refused for a 65th key. The bad bytes are never stored.
pub const NO_PATH: &str = "/s/**";
/// A signed request larger than this is not kept as evidence (it was refused for its size).
const MAX_KEPT_REQUEST: usize = MAX_CALL_BODY + 4096;
/// The record key grammar (§5.3).
const MAX_RECORD_KEY: usize = 28;

/// What the bus sends to an adaptor (§5.1). Built from nothing: no caller header is in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    pub timeout_ms: u64,
    /// The forwarder stops reading past this many bytes and answers [`Answer::Broken`].
    pub max_answer: u64,
}

/// What came back (§5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Got {
        status: u16,
        body: Vec<u8>,
        content_type: Option<String>,
        /// The adaptor's `X-Record-Key`, as sent.
        record_key: Option<String>,
    },
    /// No connection, a cut answer, an answer over `max_answer`.
    Broken(String),
    Timeout,
}

/// The outbound door. The host supplies it; the bus logic never opens a socket itself.
#[allow(async_fn_in_trait)]
pub trait Forward {
    async fn post(&mut self, out: &Outgoing) -> Answer;
    /// The host's clock after the answer, in unix seconds, when it has one. The bus is handed
    /// one `now` per request; a forward can outlast the minute it started in.
    fn clock(&self) -> Option<i64> {
        None
    }
}

/// The forwarder of a bus that forwards nothing: every forward is a broken answer.
pub struct NoForward;
impl Forward for NoForward {
    async fn post(&mut self, _: &Outgoing) -> Answer {
        Answer::Broken("this bus has no forwarder".into())
    }
}

/// The status of contract §7.2 for a bus code.
pub fn call_status(code: &str) -> u16 {
    match code {
        "ok" => 200,
        "bad_cbor" | "bad_header" | "bad_path" | "scope_mismatch" => 400,
        "acl_denied" | "policy_denied" | "tool_not_listed" => 403,
        "unknown_service" => 404,
        "body_too_large" => 413,
        "rate_limited" => 429,
        "svc_error" => 502,
        "store_unavailable" | "store_warming" => 503,
        "svc_timeout" => 504,
        _ => 401,
    }
}

/// The §13 error map with the three `call` keys (§7.1).
pub fn call_error(code: &str, detail: &str, retry: Option<u64>, index: Option<u64>, rule: Option<&str>) -> Response {
    let mut m = vec![(int(1), Value::Text(code.into())), (int(2), Value::Text(detail.into()))];
    if let Some(r) = retry {
        m.push((int(3), int(r as i128)));
    }
    m.push((int(4), int(call_status(code) as i128)));
    m.push((int(5), index.map(|i| int(i as i128)).unwrap_or(Value::Null)));
    m.push((int(6), rule.map(|r| Value::Text(r.into())).unwrap_or(Value::Null)));
    Response {
        ok: false,
        body: Value::Map(m),
    }
}

pub(crate) fn call_result(
    status: u16,
    body: &[u8],
    bct: &str,
    index: Option<u64>,
    rule: Option<&str>,
    code: &str,
) -> Response {
    Response::result(Value::Map(vec![
        (int(1), int(status as i128)),
        (int(2), bytes(body)),
        (int(3), Value::Text(bct.into())),
        (int(4), index.map(|i| int(i as i128)).unwrap_or(Value::Null)),
        (int(5), rule.map(|r| Value::Text(r.into())).unwrap_or(Value::Null)),
        (int(6), Value::Text(code.into())),
    ]))
}

/// F-225: `bad` is reserved. The label `key-bad` means "the adaptor's key was outside the
/// grammar", so a key that is literally `bad` must not be able to produce it as `key-<k>`.
fn valid_record_key(k: &str) -> bool {
    !k.is_empty()
        && k != "bad"
        && k.len() <= MAX_RECORD_KEY
        && k.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b':' | b'_' | b'-'))
}

/// The ledger label for an adaptor's record key: `key-<k>`, or `key-bad` outside the grammar.
fn record_key_label(k: &str) -> String {
    if valid_record_key(k) {
        format!("key-{k}")
    } else {
        "key-bad".into()
    }
}

fn b64url(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(T[(n >> shift & 63) as usize] as char);
            }
        }
    }
    out
}

/// The key id of a forward key: the first 16 hex digits of the SHA-256 of its public key (§5.2).
pub fn forward_key_id(pk: &[u8; 32]) -> String {
    hex::encode(&plasma_core_crypto::sha256(pk)[..8])
}

/// The text the bus signs for a forward (§5.2), exactly.
#[allow(clippy::too_many_arguments)]
pub fn forward_text(
    bus_id: &str,
    path: &str,
    body: &[u8],
    identity: &str,
    ledger_entry: &str,
    class: Class,
    squire: Option<&str>,
    time: i64,
) -> String {
    format!(
        "fwd-v1\n{bus_id}\n{path}\n{}\n{identity}\n{ledger_entry}\n{}\n{}\n{time}",
        hex::encode(plasma_core_crypto::sha256(body)),
        class.as_str(),
        squire.unwrap_or("-"),
    )
}

/// How a rule named the identity (§9 `via`): its id, `group:<name>`, or `*`.
fn via(who: &[String], id: &str, groups: &[&str]) -> Option<String> {
    if who.iter().any(|w| w == id) {
        return Some(id.into());
    }
    if let Some(g) = who.iter().find(|w| {
        w.strip_prefix(GROUP_SUBJECT_PREFIX)
            .is_some_and(|g| groups.contains(&g))
    }) {
        return Some(g.clone());
    }
    who.iter().any(|w| w == "*").then(|| "*".into())
}

/// The labels of a `call` entry, in the order of contract §8.1.
pub(crate) fn labels(
    class: Option<Class>,
    status: Option<u16>,
    rule: Option<&str>,
    squire: Option<&str>,
) -> Vec<String> {
    let mut l = vec![];
    if let Some(c) = class {
        l.push(format!("class-{}", c.as_str()));
    }
    if let Some(s) = status {
        l.push(format!("st-{s}"));
    }
    if let Some(r) = rule {
        l.push(format!("rule-{r}"));
    }
    l.push(KEY_LABEL.into());
    if let Some(s) = squire {
        l.push(format!("sq-{s}"));
    }
    l
}

/// How the caller's signing key is held (contract 8.1). The registry does not yet say
/// "attested" or "static" for a key, so every key reads as an agent key until the enrolment
/// record carries it. One constant for call entries and space entries, so the two never
/// disagree: a relay or a squire changes `sq-<name>`, not how the caller's key is held.
pub(crate) const KEY_LABEL: &str = "id-sig";

/// What a refusal entry needs to know about the request.
#[derive(Debug, Clone)]
pub(crate) struct Seen<'a> {
    /// The path, or the pattern of an `options`; [`NO_PATH`] when it failed the grammar.
    pub(crate) peer: &'a str,
    pub(crate) options: bool,
    pub(crate) class: Option<Class>,
    pub(crate) squire: Option<&'a str>,
}

/// One closed `call/` counter turned into a fold entry (§8.3), or nothing.
pub(crate) struct Fold {
    pub actor: String,
    pub outcome: String,
    pub count: u64,
    pub peer: String,
    pub labels: Vec<String>,
}

pub(crate) fn fold_of(code: &str, who: &str, count: u64) -> Option<Fold> {
    let rest = code.strip_prefix("call/")?;
    let (actor, peer) = who.split_once(' ').unwrap_or((who, NO_PATH));
    let none = |s: &str| (s != "-").then(|| s.to_string());
    if let Some(rule) = rest.strip_prefix("read/") {
        return Some(Fold {
            actor: actor.into(),
            outcome: "ok".into(),
            count,
            peer: peer.into(),
            labels: vec![
                "class-read".into(),
                "st-200".into(),
                format!("rule-{rule}"),
                "fold-60".into(),
            ],
        });
    }
    if rest == "over" {
        return Some(Fold {
            actor: actor.into(),
            outcome: "rate_limited".into(),
            count,
            peer: NO_PATH.into(),
            labels: vec!["st-429".into(), "fold-60".into()],
        });
    }
    let d: Vec<&str> = rest.strip_prefix("d/")?.split('/').collect();
    if d.len() != 4 || count <= REFUSALS_BEFORE_FOLD {
        return None;
    }
    let mut l = vec![];
    if let Some(c) = none(d[2]) {
        l.push(format!("class-{c}"));
    }
    l.push(format!("st-{}", call_status(d[0])));
    if let Some(r) = none(d[1]) {
        l.push(format!("rule-{r}"));
    }
    if d[3] == "o" {
        l.push("op-options".into());
    }
    l.push("fold-60".into());
    Some(Fold {
        actor: actor.into(),
        outcome: d[0].into(),
        count: count - REFUSALS_BEFORE_FOLD,
        peer: peer.into(),
        labels: l,
    })
}

impl<Q: QueueStore, B: BlobStore, P: PayloadStore, L: LedgerStore, C: CounterStore, R: RegistryStore>
    Bus<Q, B, P, L, C, R>
{
    fn live_count(&self, minute: i64, code: &str, who: &str) -> u64 {
        self.live
            .iter()
            .find(|(m, c, w, _)| *m == minute && c == code && w == who)
            .map(|r| r.3)
            .unwrap_or(0)
    }

    pub(crate) async fn bump(&mut self, minute: i64, code: &str, who: &str) -> Result<u64, Response> {
        self.counters.bump(minute, code, who).await.map_err(store_err)
    }

    /// Open (or reuse) a fold key for this minute. `false`: it would be the caller's 65th, or
    /// it was refused as one earlier this minute (§8.3).
    pub(crate) async fn fold_key(&mut self, minute: i64, caller: &str, key: &str) -> Result<bool, Response> {
        if self.bump(minute, "call/k", key).await? > 1 {
            return Ok(self.live_count(minute, "call/t", key) == 0);
        }
        if self.bump(minute, "call/keys", caller).await? <= MAX_FOLD_KEYS {
            return Ok(true);
        }
        self.bump(minute, "call/t", key).await?;
        Ok(false)
    }

    /// Carry the calls still in flight from the minute that just closed into this one, so the
    /// in-flight count does not forget them when the old minute's counters are cleared. A call
    /// lasts less than a minute, so nothing is carried twice: a slot lost to a crash heals.
    ///
    /// F-244: a flush that failed after (or part way through) its carry runs again with the old
    /// minute's counters still there. The carry is a target, not an increment: what this minute
    /// already holds (read in the same `closed` call) counts toward it, so a rerun in the same
    /// minute adds only what is missing and never over-carries. A rerun in a later minute
    /// carries from the minute before it only, and never bumps a closed minute (F-032's
    /// invariant): a minute whose carry never ran is under-counted for that minute alone, the
    /// bounded fail-open. Two instances flushing the same minute at once can still each bump;
    /// that over-carry fails closed and heals when the minute closes.
    pub(crate) async fn carry_in_flight(&mut self, closed: &[ClosedCounter], now: i64) -> Result<(), Response> {
        let minute = now.div_euclid(60);
        let mut open: Vec<(String, i64)> = vec![];
        for (m, code, _, count) in closed {
            if *m != minute - 1 {
                continue;
            }
            let (sign, service) = match (code.strip_prefix("call/in/"), code.strip_prefix("call/out/")) {
                (Some(s), _) => (1, s),
                (_, Some(s)) => (-1, s),
                _ => continue,
            };
            match open.iter_mut().find(|(s, _)| s == service) {
                Some(o) => o.1 += sign * *count as i64,
                None => open.push((service.to_string(), sign * *count as i64)),
            }
        }
        for (service, n) in open {
            let code = format!("call/carry/{service}");
            let want = n.clamp(0, self.cfg.call_in_flight as i64) as u64;
            let mut have = self.live_count(minute, &code, "-");
            while have < want {
                have = self.bump(minute, &code, "-").await?;
            }
            if have == 0 {
                continue;
            }
            match self
                .live
                .iter_mut()
                .find(|(m, c, w, _)| *m == minute && *c == code && w == "-")
            {
                Some(row) => row.3 = have,
                None => self.live.push((minute, code, "-".into(), have)),
            }
        }
        Ok(())
    }

    /// Take one of the service's in-flight slots (§10). The arrival is counted first, so two
    /// calls racing for the last slot can both be refused and never both admitted.
    async fn slot_take(&mut self, service: &str, minute: i64) -> Result<bool, Response> {
        let started = self.bump(minute, &format!("call/in/{service}"), "-").await?;
        let seen = |s: &Self, kind: &str| s.live_count(minute, &format!("call/{kind}/{service}"), "-");
        let gone = seen(self, "out") + seen(self, "outp");
        if (started + seen(self, "carry")).saturating_sub(gone) > self.cfg.call_in_flight {
            self.bump(minute, &format!("call/out/{service}"), "-").await?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Give the slot back. Best effort: a slot that is not returned heals within two minutes.
    async fn slot_release(&mut self, service: &str, started: i64, ended: i64) {
        let (minute, kind) = if ended.div_euclid(60) == started {
            (started, "out")
        } else {
            (ended.div_euclid(60), "outp")
        };
        let _ = self.counters.bump(minute, &format!("call/{kind}/{service}"), "-").await;
    }

    /// Keep the signed request as evidence for a call that has an entry of its own (§3).
    /// Never for a call that may carry a space's secrets (spaces-spec §5.3: nothing of the
    /// signed request outlives the call): the one rule for every site, refusals included, so
    /// none can forget it. See [`may_hold_space_secrets`].
    pub(crate) async fn keep_request(&mut self, auth: &Authenticated<'_>, request: &[u8]) -> Result<(), Response> {
        if request.len() > MAX_KEPT_REQUEST || may_hold_space_secrets(&auth.request.args) {
            return Ok(());
        }
        self.blobs
            .put(auth.request_hash, request.to_vec(), None)
            .await
            .map_err(store_err)
    }

    /// Refuse an authenticated call and record it (§8.3): one entry each for the first ten of a
    /// kind in a minute, a counter after that.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call_refuse(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        now: i64,
        seen: &Seen<'_>,
        code: &'static str,
        detail: &str,
        rule: Option<&str>,
    ) -> Response {
        let minute = now.div_euclid(60);
        let retry = (code == "rate_limited").then(|| (60 - now.rem_euclid(60)) as u64);
        let who = format!("{} {}", auth.caller, seen.peer);
        let counter = format!(
            "call/d/{code}/{}/{}/{}",
            rule.unwrap_or("-"),
            seen.class.map(Class::as_str).unwrap_or("-"),
            if seen.options { "o" } else { "c" }
        );
        match self.fold_key(minute, &auth.caller, &format!("{who} {counter}")).await {
            Ok(true) => {}
            Ok(false) => return self.over_keys(auth, now).await,
            Err(r) => return r,
        }
        let n = match self.bump(minute, &counter, &who).await {
            Ok(n) => n,
            Err(r) => return r,
        };
        if n > REFUSALS_BEFORE_FOLD {
            return call_error(code, detail, retry, None, rule);
        }
        if let Err(r) = self.keep_request(auth, request).await {
            return r;
        }
        let mut l = labels(seen.class, Some(call_status(code)), rule, seen.squire);
        if seen.options {
            l.push("op-options".into());
        }
        let (peer, hash) = (seen.peer.to_string(), auth.request_hash);
        match self
            .append(now, Ev::Call, &auth.caller, code, |e| {
                e.peer = Some(peer);
                e.ref_ = Some(hash);
                e.labels = l;
            })
            .await
        {
            Ok(i) => call_error(code, detail, retry, Some(i), rule),
            Err(r) => r,
        }
    }

    /// The caller is past its 64 fold keys: `rate_limited`, counted in one counter per caller.
    pub(crate) async fn over_keys(&mut self, auth: &Authenticated<'_>, now: i64) -> Response {
        if let Err(r) = self.bump(now.div_euclid(60), "call/over", &auth.caller).await {
            return r;
        }
        call_error(
            "rate_limited",
            "fold keys",
            Some((60 - now.rem_euclid(60)) as u64),
            None,
            None,
        )
    }

    /// The per-identity limit (§10): one count per call, refused or not, as the class asked.
    pub(crate) async fn rate(
        &mut self,
        caller: &str,
        service: &str,
        write: bool,
        minute: i64,
    ) -> Result<bool, Response> {
        let (kind, limit) = if write {
            ("w", self.cfg.call_writes_per_min)
        } else {
            ("r", self.cfg.call_reads_per_min)
        };
        Ok(self.bump(minute, &format!("call/n/{kind}/{service}"), caller).await? <= limit)
    }

    /// `call` (§3 to §8).
    pub(crate) async fn call(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        now: i64,
        fwd: &mut impl Forward,
        spaces: &mut impl SpaceStore,
    ) -> Response {
        let Args::Call {
            path: path_s,
            body,
            squire,
            ..
        } = &auth.request.args
        else {
            unreachable!("dispatched on Args::Call")
        };
        let minute = now.div_euclid(60);
        let caller = auth.caller.clone();
        let mut seen = Seen {
            peer: NO_PATH,
            options: false,
            class: None,
            squire: squire.as_deref(),
        };
        // 1. the path (the argument shape was checked when the request was decoded)
        let Some(p) = path::parse(path_s) else {
            return self
                .call_refuse(auth, request, now, &seen, "bad_path", "path", None)
                .await;
        };
        seen.peer = path_s;
        // §7.2: for a call, a retired key is judged against the bus's clock
        if self
            .view()
            .key(&auth.kid)
            .and_then(|k| k.retired_at)
            .is_some_and(|t| t <= now)
        {
            return self
                .call_refuse(auth, request, now, &seen, "key_retired", "kid", None)
                .await;
        }
        // §6.1: never decide on a partial set
        if let Some(e) = &self.view().records.err {
            return call_error("store_unavailable", e, Some(1), None, None);
        }
        // A-120: the built-in space handler, served only while a `space` table is on
        if p.service == space_decision::SERVICE && self.view().records.table(p.service).is_some_and(|t| !t.is_off()) {
            return self.space_call(auth, request, now, &mut seen, &p, spaces).await;
        }
        // the audit reader's op set is the audit read path alone (erratum 1)
        if auth.caller == crate::space_call::AUDIT_READER {
            return self
                .call_refuse(auth, request, now, &seen, "acl_denied", "permission", None)
                .await;
        }
        let table = self.view().records.table(p.service).filter(|t| !t.is_off()).cloned();
        let tool = table.as_ref().and_then(|t| t.tool(p.tool)).cloned();
        // 2. the per-identity limit; a refusal counts as the class asked, or as a read
        let write = tool.as_ref().is_some_and(|t| t.class != Class::Read);
        match self.rate(&caller, p.service, write, minute).await {
            Ok(true) => {}
            Ok(false) => {
                return self
                    .call_refuse(auth, request, now, &seen, "rate_limited", "calls per minute", None)
                    .await;
            }
            Err(r) => return r,
        }
        // 3. the service, 4. the tool and the `noscope` rule
        let Some(table) = table else {
            return self
                .call_refuse(auth, request, now, &seen, "unknown_service", "service", None)
                .await;
        };
        let Some(tool) = tool else {
            return self
                .call_refuse(auth, request, now, &seen, "tool_not_listed", "tool", None)
                .await;
        };
        let class = tool.class;
        seen.class = Some(class);
        if tool.scope_arg.is_none() != (p.scope == svc::NOSCOPE) {
            return self
                .call_refuse(auth, request, now, &seen, "scope_mismatch", "scope", None)
                .await;
        }
        // 5. the decision
        let decision = {
            let rec = &self.view().records;
            path::decide(&rec.rules, &caller, &rec.groups_of(&caller), path_s, class)
        };
        let rule = decision.rule().map(String::from);
        if let Some(code) = decision.code() {
            return self
                .call_refuse(auth, request, now, &seen, code, "permission", rule.as_deref())
                .await;
        }
        let rule = rule.expect("an allow names its rule");
        // 6. the body, then the in-flight limit
        if body.len() > MAX_CALL_BODY {
            return self
                .call_refuse(auth, request, now, &seen, "body_too_large", "body", Some(&rule))
                .await;
        }
        let address = self
            .cfg
            .services
            .iter()
            .find(|(s, _)| s == p.service)
            .map(|(_, a)| a.trim_end_matches('/').to_string());
        let ledger_pk = self.ledger_key.verifying_key().to_bytes();
        let key = self
            .cfg
            .forward_key
            .clone()
            .filter(|k| k.verifying_key().to_bytes() != ledger_pk);
        let (Some(address), Some(key)) = (address, key) else {
            // a table with nowhere to send, or no forward key of its own: a deployment fault
            return self
                .call_refuse(auth, request, now, &seen, "svc_error", "not deployed", Some(&rule))
                .await;
        };
        let read_counter = format!("call/read/{rule}");
        let who = format!("{caller} {path_s}");
        if class == Class::Read {
            match self.fold_key(minute, &caller, &format!("{who} {read_counter}")).await {
                Ok(true) => {}
                Ok(false) => return self.over_keys(auth, now).await,
                Err(r) => return r,
            }
        }
        match self.slot_take(p.service, minute).await {
            Ok(true) => {}
            Ok(false) => {
                return self
                    .call_refuse(
                        auth,
                        request,
                        now,
                        &seen,
                        "rate_limited",
                        "calls in flight",
                        Some(&rule),
                    )
                    .await;
            }
            Err(r) => return r,
        }
        // §8.2: a write is ledgered before the service hears of it
        let hash = auth.request_hash;
        let mut intent = None;
        if class != Class::Read {
            let mut l = labels(Some(class), None, Some(&rule), seen.squire);
            l.push("ph-intent".into());
            let peer = path_s.clone();
            let kept = self.keep_request(auth, request).await;
            let written = match kept {
                Ok(()) => {
                    self.append(now, Ev::Call, &caller, "pending", |e| {
                        e.peer = Some(peer);
                        e.ref_ = Some(hash);
                        e.labels = l;
                    })
                    .await
                }
                Err(r) => Err(r),
            };
            match written {
                Ok(i) => intent = Some(i),
                Err(_) => {
                    self.slot_release(p.service, minute, now).await;
                    return call_error("store_unavailable", "intent not written", Some(1), None, Some(&rule));
                }
            }
        }
        // the forward (§5.1, §5.2)
        let ledger_entry = format!(
            "{}/{}/{}",
            self.cfg.bus_id,
            intent.map(|i| i.to_string()).unwrap_or_else(|| "-".into()),
            hex::encode(hash)
        );
        let text = forward_text(
            &self.cfg.bus_id,
            path_s,
            body,
            &caller,
            &ledger_entry,
            class,
            seen.squire,
            now,
        );
        let signature = format!(
            "{}.{}",
            forward_key_id(&key.verifying_key().to_bytes()),
            b64url(&key.sign(text.as_bytes()).to_bytes())
        );
        let mut headers = vec![
            ("Content-Type", CALL_BCT.to_string()),
            ("X-Verified-Identity", caller.clone()),
            ("X-Ledger-Entry", ledger_entry),
            ("X-Call-Class", class.as_str().to_string()),
        ];
        if let Some(s) = seen.squire {
            headers.push(("X-Caller-Squire", s.to_string()));
        }
        headers.push(("X-Bus-Time", now.to_string()));
        headers.push(("X-Bus-Signature", signature));
        let answer = fwd
            .post(&Outgoing {
                url: format!("{address}{path_s}"),
                headers,
                body: body.clone(),
                timeout_ms: table.timeout_ms,
                max_answer: table.max_answer,
            })
            .await;
        let ended = fwd.clock().unwrap_or(now).max(now);
        self.slot_release(p.service, minute, ended).await;

        // §5.3: what the answer means
        let (code, status, got) = match answer {
            Answer::Got { body, .. } if body.len() as u64 > table.max_answer => {
                let _ = body;
                ("svc_error", 502, None)
            }
            Answer::Got {
                status: 200,
                body,
                content_type,
                record_key,
            } => ("ok", 200, Some((body, content_type, record_key))),
            Answer::Got {
                status: s @ 400..=499,
                body,
                content_type,
                record_key,
            } => ("svc_refused", s, Some((body, content_type, record_key))),
            Answer::Got { .. } | Answer::Broken(_) => ("svc_error", 502, None),
            Answer::Timeout => ("svc_timeout", 504, None),
        };
        // a read that worked is counted, not written (§8.3)
        if class == Class::Read && code == "ok" {
            if let Err(r) = self.bump(minute, &read_counter, &who).await {
                return r;
            }
            let (body, ct, _) = got.expect("ok has a body");
            return call_result(200, &body, ct.as_deref().unwrap_or(CALL_BCT), None, Some(&rule), "ok");
        }
        // everything else has an entry of its own: the done entry of a write, a failed read
        let mut l = labels(Some(class), Some(status), Some(&rule), seen.squire);
        if class != Class::Read {
            if let Some(k) = got.as_ref().and_then(|g| g.2.as_deref()) {
                l.push(record_key_label(k));
            }
            l.push("ph-done".into());
        }
        let digest = got
            .as_ref()
            .map(|g| (plasma_core_crypto::sha256(&g.0), g.0.len() as u64));
        let peer = path_s.clone();
        let kept = self.keep_request(auth, request).await;
        let index = match kept {
            Ok(()) => self
                .append(ended, Ev::Call, &caller, code, |e: &mut Entry| {
                    e.peer = Some(peer);
                    e.ref_ = Some(hash);
                    e.labels = l;
                    if let Some((h, n)) = digest {
                        e.bh = Some(h);
                        e.blen = Some(n);
                    }
                })
                .await
                .ok(),
            // M3: the caller still gets the service's real answer; the row stays Stuck
            Err(_) => None,
        };
        match got {
            Some((body, ct, _)) => call_result(
                status,
                &body,
                ct.as_deref().unwrap_or(CALL_BCT),
                index,
                Some(&rule),
                code,
            ),
            None => call_error(code, "service", None, index, Some(&rule)),
        }
    }

    /// `options` (§9): what an identity may do on a path, or the rules behind a pattern. It
    /// never calls the adaptor, and only the refusal of §8.3 is ledgered.
    pub(crate) async fn options(&mut self, auth: &Authenticated<'_>, request: &[u8], now: i64) -> Response {
        let Args::Options { path: asked, identity } = &auth.request.args else {
            unreachable!("dispatched on Args::Options")
        };
        let minute = now.div_euclid(60);
        let caller = auth.caller.clone();
        let full = path::parse(asked);
        let mut seen = Seen {
            peer: NO_PATH,
            options: true,
            class: None,
            squire: None,
        };
        if full.is_none() && !path::valid_pattern(asked) {
            return self
                .call_refuse(auth, request, now, &seen, "bad_path", "path", None)
                .await;
        }
        seen.peer = asked;
        if let Some(e) = &self.view().records.err {
            return call_error("store_unavailable", e, Some(1), None, None);
        }
        // limited as a read of the service named, when one is named
        let service = asked
            .split('/')
            .nth(3)
            .filter(|s| path::valid_segment(s))
            .unwrap_or("-");
        match self.rate(&caller, service, false, minute).await {
            Ok(true) => {}
            Ok(false) => {
                return self
                    .call_refuse(auth, request, now, &seen, "rate_limited", "calls per minute", None)
                    .await;
            }
            Err(r) => return r,
        }
        let target = identity.as_deref().unwrap_or(&caller).to_string();
        if target != caller && !self.is_auditor(&caller) {
            return self
                .call_refuse(auth, request, now, &seen, "acl_denied", "identity", None)
                .await;
        }
        let rec = &self.view().records;
        let groups = rec.groups_of(&target);
        let mut rules: Vec<(&path::Rule, String)> = rec
            .rules
            .iter()
            .filter(|r| match full {
                Some(_) => path::matches(&r.path, asked),
                None => path::overlaps(&r.path, asked),
            })
            .filter_map(|r| via(&r.who, &target, &groups).map(|v| (r, v)))
            .collect();
        rules.sort_by(|a, b| {
            (a.0.effect != Effect::Deny, a.0.id.as_str()).cmp(&(b.0.effect != Effect::Deny, b.0.id.as_str()))
        });
        let more = rules.len() > svc::MAX_LIVE_RULES;
        rules.truncate(svc::MAX_LIVE_RULES);
        let text = |s: &str| Value::Text(s.into());
        let listed = Value::Array(
            rules
                .iter()
                .map(|(r, v)| {
                    Value::Map(vec![
                        (int(1), text(&r.id)),
                        (int(2), text(r.effect.as_str())),
                        (int(3), text(&r.path)),
                        (
                            int(4),
                            Value::Array(r.classes.iter().map(|c| text(c.as_str())).collect()),
                        ),
                        (int(5), text(v)),
                    ])
                })
                .collect(),
        );
        let Some(p) = full else {
            return Response::result(Value::Map(vec![(int(4), listed), (int(5), Value::Bool(more))]));
        };
        let allow: Vec<Class> = Class::ALL
            .into_iter()
            .filter(|k| path::decide(&rec.rules, &target, &groups, asked, *k).allowed())
            .collect();
        let mut methods: Vec<&str> = vec![];
        for m in allow.iter().filter_map(|k| k.method()) {
            if !methods.contains(&m) {
                methods.push(m);
            }
        }
        let class = rec
            .table(p.service)
            .filter(|t| !t.is_off())
            .and_then(|t| t.tool(p.tool))
            .map(|t| text(t.class.as_str()))
            .unwrap_or(Value::Null);
        Response::result(Value::Map(vec![
            (int(1), Value::Array(allow.iter().map(|k| text(k.as_str())).collect())),
            (int(2), Value::Array(methods.into_iter().map(text).collect())),
            (int(3), class),
            (int(4), listed),
        ]))
    }
}

/// Whether a call's signed request may hold a space's secrets (a sealed create's `audit_seed`,
/// a write's body), and so must never be kept (spaces-spec §5.3). Decided from the raw path,
/// before it is parsed, so `bad_path` and `key_retired` are covered and so is a space call
/// that falls through to the generic path while the `space` table is off; and, fail closed,
/// from the body, so a sealed create sent to a wrong service is not kept either. Losing the
/// evidence of a garbled call that merely names `space` costs nothing a ledger entry lacks.
/// The path rule is the real gate (`path::parse` neither percent-decodes nor folds case, so
/// every call that reaches the space handler names `space`). The body check is best-effort: it
/// matches the raw bytes, so a misdirected create whose key is JSON-escaped is out of scope.
fn may_hold_space_secrets(args: &Args) -> bool {
    let Args::Call { path, body, .. } = args else {
        return false;
    };
    let lower = path.to_ascii_lowercase();
    lower.contains(space_decision::SERVICE) || body.windows(AUDIT_SEED.len()).any(|w| w == AUDIT_SEED)
}

/// The record key a sealed space's seed travels under (spaces-spec §2).
const AUDIT_SEED: &[u8] = b"audit_seed";

#[cfg(test)]
mod tests {
    //! `call` and `options` on the in-memory stores: the order of checks, what is ledgered and
    //! what folds, the forward and its signature, the limits, and the cross-record refusals.
    use super::*;
    use crate::testkit::{self, Admins, Id};
    use ed25519_dalek::{Signature, SigningKey, Verifier};
    use plasma_core_proto::ledger;
    use plasma_core_proto::registry::{self, Body, Entry as RegEntry, sign_entry};
    use plasma_core_proto::svc::{GroupBody, GroupMode, RuleBody, SvcTable, Tool};
    use plasma_core_store::mem::{MemBlob, MemCounter, MemLedger, MemPayload, MemQueue, MemRegistry};
    use plasma_core_store::{
        BlobStore, ChannelStats, Claimed, ClosedCounter, CounterStore, Hash, Held, MsgId, QueueStore, StepRecord,
        StoreError, TxnHead,
    };
    use plasma_core_store::{LedgerStore, block_on};
    use std::sync::{Arc, Mutex};

    /// F-225: an adaptor key `bad` gets the existing `key-bad` label (nothing new is refused or
    /// written); look-alikes are ordinary keys; a normal key is unchanged.
    #[test]
    fn the_record_key_bad_is_reserved() {
        assert_eq!(record_key_label("bad"), "key-bad");
        for k in ["bad-x", "xbad", "b"] {
            assert_eq!(record_key_label(k), format!("key-{k}"));
        }
        assert_eq!(record_key_label("mem:homelab:5d71"), "key-mem:homelab:5d71");
        assert_eq!(record_key_label("BAD"), "key-bad");
        assert_eq!(record_key_label(""), "key-bad");
    }

    const BUS: &str = "testbus";
    /// A minute boundary, so a test owns a whole minute.
    const T0: i64 = 1_800_000_000;
    const RECALL: &str = "/s/svc/memory/homelab/memory_recall";
    const REMEMBER: &str = "/s/svc/memory/homelab/memory_remember";

    struct Fx<Q = MemQueue, B = MemBlob, L = MemLedger, C = MemCounter> {
        bus: Bus<Q, B, MemPayload, L, C, MemRegistry>,
        adm: Admins,
        alice: Id,
        bob: Id,
        nonce: u8,
        /// The last entry hash of each record subject written through the bus.
        heads: Vec<(String, [u8; 32])>,
        bus_id: &'static str,
        /// Every record offered to the bus, with the answer: the registry vectors.
        offered: Vec<(String, Vec<u8>, Response)>,
    }

    #[derive(Default)]
    struct Door {
        sent: Vec<Outgoing>,
        answers: Vec<Answer>,
        clock: Option<i64>,
    }
    impl Forward for Door {
        async fn post(&mut self, out: &Outgoing) -> Answer {
            self.sent.push(out.clone());
            if self.answers.is_empty() {
                return got(200, b"{\"ok\":true}", None);
            }
            self.answers.remove(0)
        }
        fn clock(&self) -> Option<i64> {
            self.clock
        }
    }

    fn got(status: u16, body: &[u8], key: Option<&str>) -> Answer {
        Answer::Got {
            status,
            body: body.to_vec(),
            content_type: Some("application/json".into()),
            record_key: key.map(String::from),
        }
    }

    fn forward_key() -> SigningKey {
        SigningKey::from_bytes(&[0xf0; 32])
    }

    fn table() -> SvcTable {
        let tool = |class, scope: Option<&str>| Tool {
            class,
            scope_arg: scope.map(String::from),
        };
        SvcTable {
            owner: "adaptor".into(),
            tools: vec![
                ("memory_recall".into(), tool(Class::Read, Some("scope"))),
                ("memory_remember".into(), tool(Class::Write, Some("scope"))),
                ("memory_by_ledger".into(), tool(Class::Read, Some("scope"))),
                ("mcp-tools".into(), tool(Class::Read, None)),
            ],
            timeout_ms: 30_000,
            max_answer: 1024,
            audit_tool: Some("memory_by_ledger".into()),
        }
    }

    fn rule(effect: Effect, who: &[&str], path: &str, classes: &[Class]) -> Body {
        Body::Rule(RuleBody {
            effect,
            who: who.iter().map(|w| w.to_string()).collect(),
            path: path.into(),
            classes: classes.to_vec(),
        })
    }

    fn group(members: &[&str]) -> Body {
        Body::Group(GroupBody {
            members: members.iter().map(|m| m.to_string()).collect(),
            mode: GroupMode::Broadcast,
        })
    }

    impl Fx {
        /// alice is in group `agents`, which may read and write memory; bob is in nothing.
        async fn new() -> Fx {
            Fx::on(BUS).await
        }

        async fn on(bus_id: &'static str) -> Fx {
            let stores = (
                MemQueue::with_epoch(T0 - 3600),
                MemBlob::default(),
                MemLedger::default(),
                MemCounter::default(),
            );
            Self::over(bus_id, stores).await
        }
    }

    impl<Q: QueueStore, B: BlobStore, L: LedgerStore, C: CounterStore> Fx<Q, B, L, C> {
        /// [`Fx::on`] over the given stores (the queue's nonce epoch is the caller's).
        async fn over(bus_id: &'static str, stores: (Q, B, L, C)) -> Self {
            let adm = testkit::admins(bus_id, T0 - 86_400);
            let alice = testkit::ident("alice", 1);
            let bob = testkit::ident("bob", 2);
            let adaptor = testkit::ident("adaptor", 3);
            let mut bus = testkit::bus_stores(bus_id, &adm, &[&alice, &bob, &adaptor], T0 - 3600, stores).await;
            bus.cfg.forward_key = Some(forward_key());
            bus.cfg.services = vec![("memory".into(), "http://adaptor.test/".into())];
            let mut fx = Fx {
                bus,
                adm,
                alice,
                bob,
                nonce: 0,
                heads: vec![],
                bus_id,
                offered: vec![],
            };
            for (subject, body) in [
                ("group:agents", group(&["alice"])),
                ("svc:memory", Body::Svc(table())),
                (
                    "rule:agents-memory",
                    rule(
                        Effect::Allow,
                        &["group:agents"],
                        "/s/svc/memory/**",
                        &[Class::Read, Class::Write],
                    ),
                ),
                ("svc-switch", Body::Switch { on: true }),
            ] {
                let r = fx.record(subject, body, T0 - 600).await;
                assert!(r.ok, "{subject}: {r:?}");
            }
            fx
        }

        /// Write one admin-signed record through the `admin` op.
        async fn record(&mut self, subject: &str, body: Body, ts: i64) -> Response {
            let prev = self.heads.iter().find(|(s, _)| s == subject).map(|h| h.1);
            let e = RegEntry {
                op: body.op(),
                subject: subject.into(),
                body,
                prev,
                ts,
                by: vec!["admin0".into(), "admin1".into()],
            };
            let adm = &self.adm;
            let entry = sign_entry(&e, self.bus_id, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
            let hash = registry::entry_hash(&entry);
            self.nonce += 1;
            let args = Args::Admin { entry: entry.clone() };
            let req = testkit::request(self.bus_id, &self.alice, args, self.nonce, ts);
            let r = self.bus.handle("admin", &req, ts, "t").await;
            self.offered.push((subject.into(), entry, r.clone()));
            if r.ok {
                self.heads.retain(|(s, _)| s != subject);
                self.heads.push((subject.into(), hash));
            }
            r
        }

        fn call_req(&mut self, bob: bool, path: &str, body: &[u8], squire: Option<&str>, ts: i64) -> Vec<u8> {
            self.nonce += 1;
            let id = if bob { &self.bob } else { &self.alice };
            let args = Args::Call {
                path: path.into(),
                body: body.to_vec(),
                bct: CALL_BCT.into(),
                is_async: None,
                squire: squire.map(String::from),
            };
            testkit::request(self.bus_id, id, args, self.nonce, ts)
        }

        async fn call(&mut self, door: &mut Door, bob: bool, path: &str, ts: i64) -> Response {
            let req = self.call_req(bob, path, b"{}", None, ts);
            self.bus.handle_with("call", &req, ts, "t", door).await
        }

        fn options_req(&mut self, bob: bool, path: &str, identity: Option<&str>, ts: i64) -> Vec<u8> {
            self.nonce += 1;
            let id = if bob { &self.bob } else { &self.alice };
            let args = Args::Options {
                path: path.into(),
                identity: identity.map(String::from),
            };
            testkit::request(self.bus_id, id, args, self.nonce, ts)
        }

        async fn options(&mut self, bob: bool, path: &str, identity: Option<&str>, ts: i64) -> Response {
            let req = self.options_req(bob, path, identity, ts);
            self.bus.handle("options", &req, ts, "t").await
        }

        /// The index the next ledger entry will have.
        async fn next(&self) -> i128 {
            self.bus.ledger.head().await.unwrap().map(|(i, _)| i + 1).unwrap_or(0) as i128
        }

        /// The `call` entries, as `outcome peer labels count`.
        async fn calls(&self) -> Vec<String> {
            let n = self.bus.ledger.head().await.unwrap().map(|(i, _)| i + 1).unwrap_or(0);
            self.bus
                .ledger
                .range(0, n)
                .await
                .unwrap()
                .into_iter()
                // space kinds (a group record's role_change, erratum 9) are not `call` entries
                .filter_map(|(_, _, bytes)| ledger::parse(&bytes).ok().map(|(_, e)| e))
                .filter(|e| e.ev == Ev::Call)
                .map(|e| {
                    let count = e.count.map(|c| format!(" x{c}")).unwrap_or_default();
                    format!(
                        "{} {} {} {}{count}",
                        e.actor,
                        e.outcome,
                        e.peer.unwrap_or_default(),
                        e.labels.join(",")
                    )
                })
                .collect()
        }
    }

    fn field(r: &Response, key: i128) -> Value {
        let Value::Map(m) = &r.body else { panic!("{r:?}") };
        m.iter()
            .find(|(k, _)| *k == int(key))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("no key {key} in {r:?}"))
    }

    /// The op budget the faulty stores share (F-157). Unarmed it counts nothing; armed, it counts
    /// every op of every wrapped store and fails op `at`, or every op from `at` on when `all`.
    #[derive(Clone, Default)]
    struct Trip(Arc<Mutex<TripState>>);
    #[derive(Default)]
    struct TripState {
        armed: bool,
        seen: usize,
        at: usize,
        all: bool,
    }
    impl Trip {
        fn arm(&self, at: usize, all: bool) {
            *self.0.lock().unwrap() = TripState {
                armed: true,
                seen: 0,
                at,
                all,
            };
        }
        /// Ops counted since `arm`.
        fn seen(&self) -> usize {
            self.0.lock().unwrap().seen
        }
        fn check(&self) -> Result<(), StoreError> {
            let mut t = self.0.lock().unwrap();
            if !t.armed {
                return Ok(());
            }
            let i = t.seen;
            t.seen += 1;
            if i == t.at || (t.all && i > t.at) {
                return Err(StoreError::Unavailable(format!("test: tripped op {i}")));
            }
            Ok(())
        }
    }

    /// A store whose every op first asks the shared [`Trip`].
    struct Faulty<S> {
        inner: S,
        trip: Trip,
    }
    fn faulty<S>(inner: S, trip: &Trip) -> Faulty<S> {
        Faulty {
            inner,
            trip: trip.clone(),
        }
    }

    macro_rules! faulty_impl {
        ($tr:ident;
         mut: $(fn $n:ident($($a:ident: $t:ty),*) -> $r:ty;)*
         ref: $(fn $rn:ident($($ra:ident: $rt:ty),*) -> $rr:ty;)*) => {
            impl<S: $tr> $tr for Faulty<S> {
                $(async fn $n(&mut self, $($a: $t),*) -> Result<$r, StoreError> {
                    self.trip.check()?;
                    self.inner.$n($($a),*).await
                })*
                $(async fn $rn(&self, $($ra: $rt),*) -> Result<$rr, StoreError> {
                    self.trip.check()?;
                    self.inner.$rn($($ra),*).await
                })*
            }
        };
    }
    faulty_impl!(QueueStore;
        mut:
        fn enqueue(channel: &str, msg_id: MsgId, now: i64) -> ();
        fn claim(channel: &str, claimant: &str, max: usize, now: i64, lease_s: i64) -> Vec<Claimed>;
        fn claim_ids(channel: &str, claimant: &str, ids: &[MsgId], now: i64, lease_s: i64) -> Vec<Claimed>;
        fn ack(channel: &str, claimant: &str, msg_id: MsgId, delivery: u32) -> ();
        fn nack(channel: &str, claimant: &str, msg_id: MsgId, delivery: u32, not_before: i64) -> ();
        fn dead_letter(channel: &str, max_deliveries: u32, now: i64) -> Vec<MsgId>;
        fn enqueue_until(channel: &str, msg_id: MsgId, now: i64, dead_at: i64) -> ();
        fn transfer_until(from: &[&str], to: Option<&str>, msg_id: MsgId, now: i64, dead_at: i64) -> bool;
        fn hold(channel: &str, claimant: &str, msg_id: MsgId, delivery: u32, now: i64, lease_s: i64) -> Held;
        fn mark_held(channel: &str, msg_id: MsgId) -> ();
        fn transfer(from: &[&str], to: Option<&str>, msg_id: MsgId, now: i64) -> bool;
        fn record_step(txn: &[u8; 16], rec: &StepRecord) -> ();
        fn nonce_once(sender: &str, nonce: &[u8; 16], now: i64, ttl_s: i64) -> bool;
        fn status_apply(agent: &str, decide: &mut plasma_core_store::StatusDecide<'_>) -> ();
        fn topic_apply(slots: &[String], decide: &mut plasma_core_store::TopicDecide<'_>) -> ();
        fn quiesce_apply(slot: &str, key: &str, decide: &mut plasma_core_store::QuiesceDecide<'_>) -> ();
        ref:
        fn topic_rows(slots: &[String]) -> Vec<Option<Vec<u8>>>;
        fn quiesce_row(slot: &str) -> Option<Vec<u8>>;
        fn status_rows() -> Vec<(String, Vec<u8>)>;
        fn peek(channel: &str, max: usize, now: i64) -> Vec<MsgId>;
        fn stats(channel: &str, now: i64) -> ChannelStats;
        fn txn_head(txn: &[u8; 16]) -> TxnHead;
        fn step_at(txn: &[u8; 16], step: u64) -> Option<(String, MsgId)>;
        fn nonce_epoch() -> i64;
    );
    faulty_impl!(BlobStore;
        mut:
        fn put(hash: Hash, bytes: Vec<u8>, expires: Option<i64>) -> ();
        fn expire(now: i64) -> usize;
        ref:
        fn get(hash: &Hash) -> Option<Vec<u8>>;
    );
    faulty_impl!(LedgerStore;
        mut:
        fn append(expected_head: Option<Hash>, entry_hash: Hash, entry_bytes: Vec<u8>) -> u64;
        fn append_pair(expected_head: Option<Hash>, first: (Hash, Vec<u8>), second: (Hash, Vec<u8>)) -> u64;
        fn append_advancing(expected_head: Option<Hash>, entry: (Hash, Vec<u8>), slot: &str, epoch: u64) -> u64;
        fn set_checkpoint(expected_prev: Option<Vec<u8>>, note: Vec<u8>) -> ();
        ref:
        fn head() -> Option<(u64, Hash)>;
        fn get(index: u64) -> Option<(Hash, Vec<u8>)>;
        fn range_page(from: u64, to: u64) -> Vec<(u64, Hash, Vec<u8>)>;
        fn checkpoint() -> Option<Vec<u8>>;
        fn active_fence() -> Option<(String, u64)>;
        fn fence_flipback_at() -> Option<i64>;
    );
    faulty_impl!(CounterStore;
        mut:
        fn bump(minute: i64, code: &str, caller: &str) -> u64;
        fn clear(minute: i64) -> ();
        ref:
        fn rows(minute: i64) -> u64;
        fn closed(now: i64) -> Vec<ClosedCounter>;
    );

    type FaultyFx = Fx<Faulty<MemQueue>, Faulty<MemBlob>, Faulty<MemLedger>, Faulty<MemCounter>>;

    /// The standard fixture with every queue, blob, ledger and counter op behind `trip`.
    /// Payload and registry stores are outside the sweep: the call path never touches the
    /// payload store, and it reads the registry only before the forward, where a fault is a
    /// plain refusal with nothing yet sent.
    async fn faulty_fx(trip: &Trip) -> FaultyFx {
        let stores = (
            faulty(MemQueue::with_epoch(T0 - 3600), trip),
            faulty(MemBlob::default(), trip),
            faulty(MemLedger::default(), trip),
            faulty(MemCounter::default(), trip),
        );
        Fx::over(BUS, stores).await
    }

    /// The codes the smoke's call retries (plasma-core-smoke `ok_call`).
    const RETRIED: [&str; 2] = ["store_unavailable", "store_warming"];

    /// One call with the trip armed at `at`: (the code, whether the door was reached, the status).
    async fn tripped(path: &str, at: usize, all: bool) -> (Option<String>, bool, Value) {
        let trip = Trip::default();
        let mut fx = faulty_fx(&trip).await;
        let mut door = Door::default();
        trip.arm(at, all);
        let r = fx.call(&mut door, false, path, T0 + 1).await;
        (r.code(), !door.sent.is_empty(), field(&r, 1))
    }

    /// F-157: the smoke retries a call answered store_unavailable or store_warming, so that answer
    /// must mean the service was not reached for a write. Every queue, blob, ledger and counter op a
    /// clean call makes is failed in turn (that op alone, then that op and all after it): a retry
    /// code comes only from a write the door never saw, and a write the door saw answers with the
    /// service's own status even when a store fails after the forward (the M3 rule). A read may
    /// still answer store_unavailable after its forward (the folded read counter), and a retry of a
    /// read has no effect; that case is pinned here so a change to it is seen.
    #[test]
    fn a_retried_call_code_means_a_write_never_reached_the_service() {
        block_on(async {
            for (path, write) in [(REMEMBER, true), (RECALL, false)] {
                // how many store ops a clean call makes
                let trip = Trip::default();
                let mut fx = faulty_fx(&trip).await;
                let mut door = Door::default();
                trip.arm(usize::MAX, false);
                let r = fx.call(&mut door, false, path, T0 + 1).await;
                assert!(r.ok && door.sent.len() == 1, "{path}: {r:?}");
                let ops = trip.seen();
                assert!(ops > 3, "{path}: only {ops} store ops");
                let (mut before, mut after, mut read_retry_after) = (0, 0, 0);
                for at in 0..ops {
                    for all in [false, true] {
                        let (code, sent, status) = tripped(path, at, all).await;
                        let retried = code.as_deref().is_some_and(|c| RETRIED.contains(&c));
                        let at = format!("{path} op {at} all={all}: {code:?} sent={sent}");
                        if write {
                            assert!(!(retried && sent), "a retried write reached the service: {at}");
                            if sent {
                                assert_eq!(status, int(200), "{at}");
                            }
                        } else if retried && sent {
                            read_retry_after += 1;
                        }
                        before += usize::from(retried && !sent);
                        after += usize::from(sent && !retried);
                    }
                }
                // both sides of the forward were exercised
                assert!(before > 0 && after > 0, "{path}: before {before} after {after}");
                if !write {
                    assert!(
                        read_retry_after > 0,
                        "the read counter after the forward no longer fails"
                    );
                }
            }
        })
    }

    /// A-304: a `topic_create` answered with an error changed nothing, whichever store op failed:
    /// the same create then succeeds, which it would not if the key had been taken.
    #[test]
    fn a_topic_action_that_failed_in_a_store_changed_nothing() {
        block_on(async {
            let create = |fx: &mut FaultyFx| {
                let map = Value::Map(vec![
                    (Value::Text("key".into()), Value::Text("t.sweep".into())),
                    (Value::Text("class".into()), Value::Text("persistent".into())),
                ]);
                let mut params = Vec::new();
                ciborium::into_writer(&map, &mut params).unwrap();
                fx.nonce += 1;
                let args = Args::Topic {
                    action: "topic_create".into(),
                    params,
                };
                testkit::request(fx.bus_id, &fx.alice, args, fx.nonce, T0 + 1)
            };
            let (mut at, mut failed) = (0, 0);
            loop {
                let trip = Trip::default();
                let mut fx = faulty_fx(&trip).await;
                fx.bus.cfg.topics_enabled = true;
                let req = create(&mut fx);
                trip.arm(at, false);
                let r = fx.bus.handle("topic_op", &req, T0 + 1, "t").await;
                if trip.seen() <= at {
                    assert!(r.ok, "no op failed: {r:?}");
                    break;
                }
                if !r.ok {
                    failed += 1;
                    trip.arm(usize::MAX, false);
                    let req = create(&mut fx);
                    let r = fx.bus.handle("topic_op", &req, T0 + 1, "t").await;
                    assert!(r.ok, "op {at} failed and left something behind: {r:?}");
                }
                at += 1;
            }
            // at least the rows' read, the ledger append and the write
            assert!(failed >= 3, "{failed} of {at}");
        })
    }

    fn texts(v: &Value) -> Vec<String> {
        let Value::Array(a) = v else { panic!("{v:?}") };
        a.iter().map(|x| x.as_text().unwrap().to_string()).collect()
    }

    #[test]
    fn a_read_is_forwarded_signed_and_folded_into_one_entry() {
        block_on(async {
            let mut fx = Fx::new().await;
            let mut door = Door::default();
            for _ in 0..3 {
                let r = fx.call(&mut door, false, RECALL, T0 + 5).await;
                assert!(r.ok, "{r:?}");
                assert_eq!(field(&r, 1), int(200));
                assert_eq!(field(&r, 2), bytes(b"{\"ok\":true}"));
                assert_eq!(field(&r, 4), Value::Null);
                assert_eq!(field(&r, 5), Value::Text("agents-memory".into()));
                assert_eq!(field(&r, 6), Value::Text("ok".into()));
            }
            // the forward: built from nothing, signed by the forward key over the fixed text
            let out = &door.sent[0];
            assert_eq!(out.url, format!("http://adaptor.test{RECALL}"));
            assert_eq!((out.timeout_ms, out.max_answer), (30_000, 1024));
            let h = |name: &str| out.headers.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone());
            assert_eq!(h("X-Verified-Identity").as_deref(), Some("alice"));
            assert_eq!(h("X-Call-Class").as_deref(), Some("read"));
            assert_eq!(h("X-Caller-Squire"), None);
            let le = h("X-Ledger-Entry").unwrap();
            assert!(
                le.starts_with("testbus/-/") && le.len() == "testbus/-/".len() + 64,
                "{le}"
            );
            let sig = h("X-Bus-Signature").unwrap();
            let (kid, sig) = sig.split_once('.').unwrap();
            let pk = forward_key().verifying_key();
            assert_eq!(kid, forward_key_id(&pk.to_bytes()));
            let text = forward_text(BUS, RECALL, b"{}", "alice", &le, Class::Read, None, T0 + 5);
            let expect = b64url(&forward_key().sign(text.as_bytes()).to_bytes());
            assert_eq!(sig, expect);
            assert!(!sig.contains('=') && sig.len() == 86);
            pk.verify(
                text.as_bytes(),
                &Signature::from_bytes(&forward_key().sign(text.as_bytes()).to_bytes()),
            )
            .unwrap();
            // nothing is written while the minute is open; one entry when it has closed
            assert!(fx.calls().await.is_empty());
            let r = fx.options(false, RECALL, None, T0 + 61).await;
            assert!(r.ok, "{r:?}");
            assert_eq!(
                fx.calls().await,
                [format!(
                    "alice ok {RECALL} class-read,st-200,rule-agents-memory,fold-60 x3"
                )]
            );
        });
    }

    #[test]
    fn a_write_has_an_intent_entry_before_the_forward_and_a_done_entry_after() {
        block_on(async {
            let mut fx = Fx::new().await;
            let mut door = Door {
                answers: vec![
                    got(200, b"stored", Some("mem:homelab:5d71")),
                    got(409, b"conflict", Some("NOT A KEY")),
                    Answer::Timeout,
                    got(500, b"boom", None),
                    got(200, &[b'x'; 1025], None),
                ],
                ..Door::default()
            };
            let base = fx.next().await;
            let req = fx.call_req(false, REMEMBER, b"{\"a\":1}", Some("scribe"), T0 + 1);
            let r = fx.bus.handle_with("call", &req, T0 + 1, "t", &mut door).await;
            assert!(r.ok, "{r:?}");
            assert_eq!((field(&r, 1), field(&r, 4)), (int(200), int(base + 1)));
            let out = &door.sent[0];
            let h = |name: &str| out.headers.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone());
            // the forward names the intent entry, which is already in the ledger
            assert!(h("X-Ledger-Entry").unwrap().starts_with(&format!("testbus/{base}/")));
            assert_eq!(h("X-Caller-Squire").as_deref(), Some("scribe"));
            assert_eq!(h("X-Call-Class").as_deref(), Some("write"));
            // a refusal by the service is the caller's answer, with the service's status
            let r = fx.call(&mut door, false, REMEMBER, T0 + 2).await;
            assert!(r.ok, "{r:?}");
            assert_eq!(
                (field(&r, 1), field(&r, 6)),
                (int(409), Value::Text("svc_refused".into()))
            );
            let r = fx.call(&mut door, false, REMEMBER, T0 + 3).await;
            assert_eq!(r.code().as_deref(), Some("svc_timeout"));
            assert_eq!(field(&r, 4), int(504));
            let r = fx.call(&mut door, false, REMEMBER, T0 + 4).await;
            assert_eq!(r.code().as_deref(), Some("svc_error"));
            // an answer over the table's size is not passed on
            let r = fx.call(&mut door, false, REMEMBER, T0 + 5).await;
            assert_eq!(r.code().as_deref(), Some("svc_error"));
            let w = "class-write";
            let ru = "rule-agents-memory,id-sig";
            assert_eq!(
                fx.calls().await,
                [
                    format!("alice pending {REMEMBER} {w},{ru},sq-scribe,ph-intent"),
                    format!("alice ok {REMEMBER} {w},st-200,{ru},sq-scribe,key-mem:homelab:5d71,ph-done"),
                    format!("alice pending {REMEMBER} {w},{ru},ph-intent"),
                    format!("alice svc_refused {REMEMBER} {w},st-409,{ru},key-bad,ph-done"),
                    format!("alice pending {REMEMBER} {w},{ru},ph-intent"),
                    format!("alice svc_timeout {REMEMBER} {w},st-504,{ru},ph-done"),
                    format!("alice pending {REMEMBER} {w},{ru},ph-intent"),
                    format!("alice svc_error {REMEMBER} {w},st-502,{ru},ph-done"),
                    format!("alice pending {REMEMBER} {w},{ru},ph-intent"),
                    format!("alice svc_error {REMEMBER} {w},st-502,{ru},ph-done"),
                ]
            );
        });
    }

    /// F-007 (A-119 contract §6.1): a service record whose chain fails verification stops the
    /// call path with 503 `store_unavailable` (retry 1), after the path check and before any
    /// decision. Nothing is forwarded, the `options` door says the same, and mail is unaffected.
    #[test]
    fn a_record_that_fails_verification_refuses_every_call_and_never_decides_on_a_partial_set() {
        use plasma_core_store::RegistryStore;
        block_on(async {
            let mut fx = Fx::new().await;
            let mut door = Door::default();
            assert!(fx.call(&mut door, false, RECALL, T0 + 1).await.ok, "the fixture serves");
            let sent = door.sent.len();
            // a record chain broken in the store: its first entry again, after its head
            let (subject, head) = fx.heads[0].clone();
            let (h0, b0) = fx.bus.registry.entries(&subject).await.unwrap().remove(0);
            fx.bus
                .registry
                .append_entry(&subject, h0, b0, Some(head))
                .await
                .unwrap();
            // the path is checked first (contract order step 1)
            let r = fx.call(&mut door, false, "/s/svc/memory/Homelab/x", T0 + 2).await;
            assert_eq!(r.code().as_deref(), Some("bad_path"), "{r:?}");
            for (bob, path) in [(false, RECALL), (true, RECALL), (false, REMEMBER)] {
                let r = fx.call(&mut door, bob, path, T0 + 2).await;
                assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{path}: {r:?}");
                assert_eq!(field(&r, 3), int(1), "{path}: retry");
                assert_eq!(field(&r, 4), int(503), "{path}: status");
            }
            assert_eq!(door.sent.len(), sent, "nothing is forwarded on a partial set");
            let r = fx.options(false, RECALL, None, T0 + 2).await;
            assert_eq!(r.code().as_deref(), Some("store_unavailable"), "options: {r:?}");
            // mail does not depend on the service records
            fx.nonce += 1;
            let req = testkit::request(fx.bus_id, &fx.alice, Args::InboxSummary, fx.nonce, T0 + 2);
            assert!(fx.bus.handle("inbox_summary", &req, T0 + 2, "t").await.ok);
        });
    }

    #[test]
    fn the_checks_run_in_the_contract_order_and_each_refusal_is_an_entry() {
        block_on(async {
            let mut fx = Fx::new().await;
            let r = fx
                .record(
                    "rule:no-secrets",
                    rule(Effect::Deny, &["*"], "/s/svc/memory/secrets/*", &[Class::Read]),
                    T0 - 500,
                )
                .await;
            assert!(r.ok, "{r:?}");
            let mut door = Door::default();
            let cases = [
                (false, "/s/svc/memory/Homelab/x", "bad_path", 400),
                (false, "/s/svc/council/homelab/ask", "unknown_service", 404),
                (false, "/s/svc/memory/homelab/memory_forget", "tool_not_listed", 403),
                (false, "/s/svc/memory/noscope/memory_recall", "scope_mismatch", 400),
                (false, "/s/svc/memory/homelab/mcp-tools", "scope_mismatch", 400),
                (true, RECALL, "acl_denied", 403),
                (false, "/s/svc/memory/secrets/memory_recall", "policy_denied", 403),
                // an unknown service is told so before anyone's permission is looked at
                (true, "/s/svc/council/homelab/ask", "unknown_service", 404),
            ];
            let base = fx.next().await;
            for (i, (bob, path, code, status)) in cases.iter().enumerate() {
                let r = fx.call(&mut door, *bob, path, T0 + 1).await;
                assert_eq!(r.code().as_deref(), Some(*code), "{path}");
                assert_eq!(field(&r, 4), int(*status as i128), "{path}");
                assert_eq!(field(&r, 5), int(base + i as i128), "{path}: its own entry");
            }
            assert!(door.sent.is_empty(), "a refused call never reaches the service");
            let big = fx.call_req(false, REMEMBER, &vec![b'x'; MAX_CALL_BODY + 1], None, T0 + 2);
            let r = fx.bus.handle_with("call", &big, T0 + 2, "t", &mut door).await;
            assert_eq!(r.code().as_deref(), Some("body_too_large"));
            assert_eq!(field(&r, 6), Value::Text("agents-memory".into()));
            assert_eq!(
                fx.calls().await,
                [
                    "alice bad_path /s/** st-400,id-sig".to_string(),
                    "alice unknown_service /s/svc/council/homelab/ask st-404,id-sig".into(),
                    "alice tool_not_listed /s/svc/memory/homelab/memory_forget st-403,id-sig".into(),
                    "alice scope_mismatch /s/svc/memory/noscope/memory_recall class-read,st-400,id-sig".into(),
                    "alice scope_mismatch /s/svc/memory/homelab/mcp-tools class-read,st-400,id-sig".into(),
                    format!("bob acl_denied {RECALL} class-read,st-403,id-sig"),
                    "alice policy_denied /s/svc/memory/secrets/memory_recall class-read,st-403,rule-no-secrets,id-sig"
                        .into(),
                    "bob unknown_service /s/svc/council/homelab/ask st-404,id-sig".into(),
                    format!("alice body_too_large {REMEMBER} class-write,st-413,rule-agents-memory,id-sig"),
                ]
            );
        });
    }

    #[test]
    fn identical_refusals_fold_after_the_tenth() {
        block_on(async {
            let mut fx = Fx::new().await;
            let mut door = Door::default();
            let base = fx.next().await;
            for n in 0..13u64 {
                let r = fx.call(&mut door, true, RECALL, T0 + 1).await;
                assert_eq!(r.code().as_deref(), Some("acl_denied"));
                let index = if n < 10 { int(base + n as i128) } else { Value::Null };
                assert_eq!(field(&r, 5), index, "refusal {n}");
            }
            assert_eq!(fx.calls().await.len(), 10);
            let _ = fx.options(false, RECALL, None, T0 + 60).await;
            let calls = fx.calls().await;
            assert_eq!(calls.len(), 11);
            assert_eq!(
                calls[10],
                format!("bob acl_denied {RECALL} class-read,st-403,fold-60 x3")
            );
        });
    }

    #[test]
    fn the_limits_refuse_with_rate_limited() {
        block_on(async {
            let mut fx = Fx::new().await;
            fx.bus.cfg.call_reads_per_min = 2;
            fx.bus.cfg.call_writes_per_min = 1;
            let mut door = Door::default();
            assert!(fx.call(&mut door, false, RECALL, T0 + 10).await.ok);
            assert!(fx.call(&mut door, false, RECALL, T0 + 11).await.ok);
            let r = fx.call(&mut door, false, RECALL, T0 + 12).await;
            assert_eq!(r.code().as_deref(), Some("rate_limited"));
            assert_eq!((field(&r, 3), field(&r, 4)), (int(48), int(429)));
            // writes are counted apart from reads, and the next minute starts again
            assert!(fx.call(&mut door, false, REMEMBER, T0 + 13).await.ok);
            let r = fx.call(&mut door, false, REMEMBER, T0 + 14).await;
            assert_eq!(r.code().as_deref(), Some("rate_limited"));
            assert!(fx.call(&mut door, false, RECALL, T0 + 60).await.ok);
            assert_eq!(door.sent.len(), 4);
        });
    }

    #[test]
    fn a_caller_opens_at_most_sixty_four_fold_keys_a_minute() {
        block_on(async {
            let mut fx = Fx::new().await;
            let mut door = Door::default();
            for n in 0..MAX_FOLD_KEYS {
                let r = fx
                    .call(&mut door, false, &format!("/s/svc/memory/s{n}/memory_recall"), T0 + 1)
                    .await;
                assert!(r.ok, "{n}: {r:?}");
            }
            // a 65th path is refused, and stays refused for the minute; an open key still works
            for _ in 0..2 {
                let r = fx
                    .call(&mut door, false, "/s/svc/memory/extra/memory_recall", T0 + 2)
                    .await;
                assert_eq!(r.code().as_deref(), Some("rate_limited"), "{r:?}");
            }
            assert!(
                fx.call(&mut door, false, "/s/svc/memory/s3/memory_recall", T0 + 3)
                    .await
                    .ok
            );
            assert_eq!(door.sent.len() as u64, MAX_FOLD_KEYS + 1);
            let _ = fx.options(false, RECALL, None, T0 + 60).await;
            let calls = fx.calls().await;
            assert_eq!(calls.len() as u64, MAX_FOLD_KEYS + 1, "{calls:#?}");
            assert!(
                calls.contains(&"alice rate_limited /s/** st-429,fold-60 x2".to_string()),
                "{calls:#?}"
            );
            assert!(calls.contains(
                &"alice ok /s/svc/memory/s3/memory_recall class-read,st-200,rule-agents-memory,fold-60 x2".to_string()
            ));
        });
    }

    #[test]
    fn in_flight_slots_are_counted_released_and_carried_over_a_minute() {
        block_on(async {
            let mut fx = Fx::new().await;
            fx.bus.cfg.call_in_flight = 2;
            let m = T0 / 60;
            let b = &mut fx.bus;
            assert!(b.slot_take("memory", m).await.unwrap());
            assert!(b.slot_take("memory", m).await.unwrap());
            b.flush_summaries(T0 + 1).await.unwrap();
            assert!(!b.slot_take("memory", m).await.unwrap(), "the third is refused");
            b.slot_release("memory", m, T0 + 2).await;
            b.flush_summaries(T0 + 3).await.unwrap();
            assert!(b.slot_take("memory", m).await.unwrap(), "a returned slot is free");
            // two are still out when the minute closes: the next minute starts with two taken
            b.flush_summaries(T0 + 60).await.unwrap();
            assert!(!b.slot_take("memory", m + 1).await.unwrap());
            // one ends in the new minute
            b.slot_release("memory", m, T0 + 61).await;
            b.flush_summaries(T0 + 62).await.unwrap();
            assert!(b.slot_take("memory", m + 1).await.unwrap());
            // a slot that is never returned is forgotten two minutes on
            b.flush_summaries(T0 + 180).await.unwrap();
            assert!(b.slot_take("memory", m + 3).await.unwrap());
            assert!(b.slot_take("memory", m + 3).await.unwrap());
            // and a call that outlasts its minute gives the slot back in the minute it ends
            let mut door = Door {
                clock: Some(T0 + 425),
                ..Door::default()
            };
            fx.bus.cfg.call_in_flight = 1;
            assert!(fx.call(&mut door, false, RECALL, T0 + 419).await.ok);
            assert!(fx.call(&mut door, false, RECALL, T0 + 426).await.ok);
        });
    }

    /// The service's in-flight count in `minute`, read from the counter store itself (not from
    /// `live`, which a rerun could leave stale): arrivals plus the carry, less the returns.
    async fn in_flight(b: &Bus<MemQueue, MemBlob, MemPayload, MemLedger, MemCounter, MemRegistry>, minute: i64) -> i64 {
        let rows = b.counters.closed((minute + 1) * 60).await.unwrap();
        let n = |k: &str| -> i64 {
            rows.iter()
                .filter(|r| r.0 == minute && r.1 == format!("call/{k}/memory"))
                .map(|r| r.3 as i64)
                .sum()
        };
        n("in") + n("carry") - n("out") - n("outp")
    }

    /// F-244, same minute: a flush that fails after its carry, run again in the same minute,
    /// leaves the in-flight count where the first run put it (no self-refusal amplification).
    #[test]
    fn a_flush_rerun_in_the_same_minute_carries_once() {
        block_on(async {
            let mut fx = Fx::new().await;
            fx.bus.cfg.call_in_flight = 4;
            let m = T0 / 60;
            let b = &mut fx.bus;
            assert!(b.slot_take("memory", m).await.unwrap());
            assert!(b.slot_take("memory", m).await.unwrap());
            // a failure in minute m, so the flush has a summary to append and can fail on it
            b.counters.bump(m, "bad_cbor", "x").await.unwrap();
            b.ledger.fail_appends_after(0, 1);
            assert!(b.flush_summaries(T0 + 60).await.is_err(), "the summary append failed");
            let before = in_flight(b, m + 1).await;
            assert_eq!(before, 2, "the two open calls were carried");
            assert!(b.flush_summaries(T0 + 61).await.is_ok());
            assert_eq!(in_flight(b, m + 1).await, before, "the rerun carried nothing more");
            // and the slots agree: two free of four, not none
            assert!(b.slot_take("memory", m + 1).await.unwrap());
            assert!(b.slot_take("memory", m + 1).await.unwrap());
            assert!(!b.slot_take("memory", m + 1).await.unwrap());
        });
    }

    /// F-244, next minute: a flush that failed in m+1 and runs again in m+2 does not bump the
    /// closed minute m+1, and carries m+1's open call into m+2.
    #[test]
    fn a_flush_rerun_in_the_next_minute_leaves_the_closed_minute_alone() {
        block_on(async {
            let mut fx = Fx::new().await;
            fx.bus.cfg.call_in_flight = 4;
            let m = T0 / 60;
            let b = &mut fx.bus;
            assert!(b.slot_take("memory", m).await.unwrap());
            assert!(b.slot_take("memory", m).await.unwrap());
            b.counters.bump(m, "bad_cbor", "x").await.unwrap();
            b.ledger.fail_appends_after(0, 1);
            assert!(b.flush_summaries(T0 + 60).await.is_err());
            // one call starts in m+1 and is still open when it closes
            assert!(b.slot_take("memory", m + 1).await.unwrap());
            let before = in_flight(b, m + 1).await;
            assert_eq!(before, 3);
            // the rerun in m+2 fails again after its carry, so m+1 can still be read
            b.ledger.fail_appends_after(0, 1);
            assert!(b.flush_summaries(T0 + 120).await.is_err());
            assert_eq!(in_flight(b, m + 1).await, before, "the closed minute is unchanged");
            // m+1's carry (2 from m) is not carried again; only its own open call is
            assert_eq!(in_flight(b, m + 2).await, 1);
            assert!(b.flush_summaries(T0 + 121).await.is_ok());
            assert_eq!(in_flight(b, m + 2).await, 1, "and the last rerun adds nothing");
        });
    }

    #[test]
    fn a_bus_that_cannot_forward_says_so_and_never_signs_with_the_ledger_key() {
        block_on(async {
            let mut fx = Fx::new().await;
            let mut door = Door::default();
            fx.bus.cfg.forward_key = Some(SigningKey::from_bytes(&[0xee; 32]));
            let r = fx.call(&mut door, false, REMEMBER, T0 + 1).await;
            assert_eq!(r.code().as_deref(), Some("svc_error"));
            fx.bus.cfg.forward_key = None;
            let r = fx.call(&mut door, false, RECALL, T0 + 2).await;
            assert_eq!(r.code().as_deref(), Some("svc_error"));
            fx.bus.cfg.forward_key = Some(forward_key());
            fx.bus.cfg.services.clear();
            let r = fx.call(&mut door, false, RECALL, T0 + 3).await;
            assert_eq!(r.code().as_deref(), Some("svc_error"));
            assert!(door.sent.is_empty());
            // no intent was written for the write: nothing was going to be sent
            let calls = fx.calls().await;
            assert_eq!(calls.len(), 3);
            assert!(
                calls.iter().all(|c| c.contains(" svc_error ") && !c.contains("ph-")),
                "{calls:#?}"
            );
            // plain `handle` has no door at all
            fx.bus.cfg.services = vec![("memory".into(), "http://adaptor.test".into())];
            let req = fx.call_req(false, RECALL, b"{}", None, T0 + 4);
            let r = fx.bus.handle("call", &req, T0 + 4, "t").await;
            assert_eq!(r.code().as_deref(), Some("svc_error"));
        });
    }

    #[test]
    fn the_switch_off_means_the_ops_do_not_exist() {
        block_on(async {
            let mut fx = Fx::new().await;
            let r = fx.record("svc-switch", Body::Switch { on: false }, T0 - 400).await;
            assert!(r.ok, "{r:?}");
            let mut door = Door::default();
            let r = fx.call(&mut door, false, RECALL, T0 + 1).await;
            assert!(!r.ok && door.sent.is_empty(), "{r:?}");
            let r2 = fx.options(false, RECALL, None, T0 + 2).await;
            assert_eq!(r.code(), r2.code());
            // F-191: the bus switch (contract 3, M6) answers exactly as an unknown op does,
            // `bad_header: op`; `unknown_service` is step 3's, for a service whose table is off
            assert_eq!(r.code().as_deref(), Some("bad_header"), "{r:?}");
            assert_eq!(
                r.body,
                Response::error("bad_header", "bad_header: op", None).body,
                "{r:?}"
            );
            assert!(fx.calls().await.is_empty());
        });
    }

    /// F-191: with the bus switch on, a service whose table has no tools is switched off by its
    /// own record (section 4), and a call to it is step 3's `unknown_service` (404).
    #[test]
    fn a_service_whose_table_has_no_tools_is_unknown_service() {
        block_on(async {
            let mut fx = Fx::new().await;
            let mut off = table();
            off.tools.clear();
            off.audit_tool = None;
            let r = fx.record("svc:memory", Body::Svc(off), T0 - 400).await;
            assert!(r.ok, "{r:?}");
            let mut door = Door::default();
            let r = fx.call(&mut door, false, RECALL, T0 + 1).await;
            assert_eq!(r.code().as_deref(), Some("unknown_service"), "{r:?}");
            assert!(door.sent.is_empty());
        });
    }

    #[test]
    fn options_answers_for_a_path_and_for_a_pattern() {
        block_on(async {
            let mut fx = Fx::new().await;
            let r = fx
                .record(
                    "rule:no-secrets",
                    rule(Effect::Deny, &["*"], "/s/svc/memory/secrets/*", &[Class::Write]),
                    T0 - 500,
                )
                .await;
            assert!(r.ok, "{r:?}");
            let r = fx.options(false, RECALL, None, T0 + 1).await;
            assert!(r.ok, "{r:?}");
            assert_eq!(texts(&field(&r, 1)), ["read", "write"]);
            assert_eq!(texts(&field(&r, 2)), ["GET", "POST"]);
            assert_eq!(field(&r, 3), Value::Text("read".into()));
            let Value::Array(rules) = field(&r, 4) else { panic!() };
            assert_eq!(rules.len(), 1);
            assert_eq!(
                rules[0],
                Value::Map(vec![
                    (int(1), Value::Text("agents-memory".into())),
                    (int(2), Value::Text("allow".into())),
                    (int(3), Value::Text("/s/svc/memory/**".into())),
                    (
                        int(4),
                        Value::Array(vec![Value::Text("read".into()), Value::Text("write".into())])
                    ),
                    (int(5), Value::Text("group:agents".into())),
                ])
            );
            // a deny wins on the path it covers, and is listed first
            let r = fx
                .options(false, "/s/svc/memory/secrets/memory_remember", None, T0 + 2)
                .await;
            assert_eq!(texts(&field(&r, 1)), ["read"]);
            let Value::Array(rules) = field(&r, 4) else { panic!() };
            assert_eq!(rules.len(), 2);
            let Value::Map(first) = &rules[0] else { panic!() };
            assert_eq!(first[0].1, Value::Text("no-secrets".into()));
            assert_eq!(first[4].1, Value::Text("*".into()));
            // a pattern: the rules that could apply somewhere under it
            let r = fx.options(false, "/s/svc/memory/**", None, T0 + 3).await;
            let Value::Array(rules) = field(&r, 4) else { panic!() };
            assert_eq!((rules.len(), field(&r, 5)), (2, Value::Bool(false)));
            let r = fx.options(false, "/s/svc/council/**", None, T0 + 4).await;
            let Value::Array(rules) = field(&r, 4) else { panic!() };
            assert!(rules.is_empty());
            // bob has the deny-everyone rule and nothing else
            let r = fx.options(true, RECALL, None, T0 + 5).await;
            assert!(texts(&field(&r, 1)).is_empty() && texts(&field(&r, 2)).is_empty());
            // neither a path nor a pattern
            let r = fx.options(false, "/s/svc/Memory", None, T0 + 6).await;
            assert_eq!(r.code().as_deref(), Some("bad_path"));
            // someone else's rights are for an auditor to ask
            let r = fx.options(true, "/s/svc/memory/**", Some("alice"), T0 + 7).await;
            assert_eq!(r.code().as_deref(), Some("acl_denied"));
            fx.bus.cfg.auditors = vec!["bob".into()];
            let r = fx.options(true, RECALL, Some("alice"), T0 + 8).await;
            assert_eq!(texts(&field(&r, 1)), ["read", "write"]);
            assert_eq!(
                fx.calls().await,
                [
                    "alice bad_path /s/** st-400,id-sig,op-options".to_string(),
                    "bob acl_denied /s/svc/memory/** st-403,id-sig,op-options".into(),
                ]
            );
        });
    }

    #[test]
    fn a_record_that_contradicts_the_others_is_refused_at_write_time() {
        block_on(async {
            let mut fx = Fx::new().await;
            let allow = |who: &[&str]| rule(Effect::Allow, who, "/s/svc/memory/**", &[Class::Read]);
            // a rule may only name a group that exists
            let r = fx.record("rule:ghosts", allow(&["group:ghosts"]), T0 - 300).await;
            assert_eq!(r.code().as_deref(), Some("bad_header"), "{r:?}");
            // a group a live rule names cannot be retired
            let r = fx.record("group:agents", group(&[]), T0 - 299).await;
            assert_eq!(r.code().as_deref(), Some("bad_header"), "{r:?}");
            // a table's owner is an enrolled identity
            let mut t = table();
            t.owner = "nobody".into();
            let r = fx.record("svc:council", Body::Svc(t), T0 - 298).await;
            assert_eq!(r.code().as_deref(), Some("bad_header"), "{r:?}");
            // retire the rule, and the group may go; then the rule cannot come back
            let r = fx
                .record(
                    "rule:agents-memory",
                    rule(Effect::Allow, &["group:agents"], "/s/svc/memory/**", &[]),
                    T0 - 297,
                )
                .await;
            assert!(r.ok, "{r:?}");
            let r = fx.record("group:agents", group(&[]), T0 - 296).await;
            assert!(r.ok, "{r:?}");
            let r = fx
                .record("rule:agents-memory", allow(&["group:agents"]), T0 - 295)
                .await;
            assert_eq!(r.code().as_deref(), Some("bad_header"), "{r:?}");
            // with no rule left, alice is refused
            let mut door = Door::default();
            let r = fx.call(&mut door, false, RECALL, T0 + 1).await;
            assert_eq!(r.code().as_deref(), Some("acl_denied"));
        });
    }

    #[test]
    fn a_request_signed_for_one_bus_is_refused_by_another() {
        // The gate's cross-bus check: the shadow bus and the live bus enrol the same identities
        // with the same keys, so the bus id in the signature domain is the only thing that keeps
        // a request, or a record, made for one from being replayed at the other.
        block_on(async {
            let mut live = Fx::on("livebus").await;
            let mut shadow = Fx::on("shadowbus").await;
            let mut door = Door::default();
            let before = shadow.next().await;
            let call = live.call_req(false, REMEMBER, b"{}", None, T0 + 1);
            let r = shadow.bus.handle_with("call", &call, T0 + 1, "t", &mut door).await;
            assert_eq!(r.code().as_deref(), Some("bad_signature"), "{r:?}");
            let opts = live.options_req(false, RECALL, None, T0 + 2);
            let r = shadow.bus.handle("options", &opts, T0 + 2, "t").await;
            assert_eq!(r.code().as_deref(), Some("bad_signature"), "{r:?}");
            assert!(door.sent.is_empty(), "nothing was forwarded");
            assert!(shadow.calls().await.is_empty(), "and no call entry was written");
            assert_eq!(shadow.next().await, before, "nor any other entry");
            // a record the live admins signed is no record on the shadow, even inside a request
            // the shadow accepts
            let r = live
                .record(
                    "rule:wide",
                    rule(Effect::Deny, &["bob"], "/s/**", &[Class::Read]),
                    T0 + 3,
                )
                .await;
            assert!(r.ok, "{r:?}");
            let entry = live.offered.last().unwrap().1.clone();
            shadow.nonce += 1;
            let req = testkit::request("shadowbus", &shadow.alice, Args::Admin { entry }, shadow.nonce, T0 + 4);
            let r = shadow.bus.handle("admin", &req, T0 + 4, "t").await;
            assert!(!r.ok, "{r:?}");
            // and the same requests are good where they were made for
            let r = live.bus.handle_with("call", &call, T0 + 1, "t", &mut door).await;
            assert!(r.ok, "{r:?}");
            assert_eq!(door.sent.len(), 1);
        });
    }

    /// `spec/vectors/call/{request,registry,ledger,forward}.json` (contract §11): one scripted
    /// run on a real bus, written out. The files are compared on every test run; set
    /// `PLASMA_CORE_REGEN=1` to rewrite them after a deliberate change.
    #[test]
    fn the_call_vectors_are_what_this_bus_does() {
        use serde_json::{Value as J, json};
        fn outcome(r: &Response) -> J {
            let get = |k: i128| match &r.body {
                Value::Map(m) => m.iter().find(|(key, _)| *key == int(k)).map(|(_, v)| v.clone()),
                _ => None,
            };
            let j = |v: Option<Value>| match v {
                Some(Value::Text(t)) => json!(t),
                Some(Value::Integer(i)) => json!(i128::from(i) as i64),
                _ => J::Null,
            };
            let (code, status, index, rule) = if r.ok { (6, 1, 4, 5) } else { (1, 4, 5, 6) };
            json!({ "ok": r.ok, "code": j(get(code)), "status": j(get(status)), "index": j(get(index)), "rule": j(get(rule)) })
        }
        block_on(async {
            let mut fx = Fx::new().await;
            let mut requests: Vec<J> = vec![];
            let mut door = Door {
                answers: vec![
                    got(200, b"{\"hits\":[]}", None),
                    got(200, b"{\"hits\":[]}", None),
                    got(200, b"{\"hits\":[]}", None),
                    got(200, b"{\"stored\":true}", Some("mem:homelab:5d71")),
                    got(409, b"{\"error\":\"conflict\"}", None),
                    // F-237: the failure outcomes, which carry no bh/blen (§8.1)
                    got(500, b"boom", None),
                    Answer::Timeout,
                    got(500, b"boom", None),
                ],
                ..Door::default()
            };
            // (name, bob, path, body, squire, second)
            let recall = b"{\"scope\":\"homelab\",\"q\":\"x\"}".as_slice();
            type Case<'a> = (&'a str, bool, &'a str, &'a [u8], Option<&'a str>, i64);
            let mut calls: Vec<Case> = vec![
                ("read, allowed by a group rule", false, RECALL, recall, None, 1),
                ("read, with a squire", false, RECALL, recall, Some("scribe"), 2),
                ("read, third in the minute", false, RECALL, recall, None, 3),
                (
                    "write, the adaptor names the record",
                    false,
                    REMEMBER,
                    b"{\"scope\":\"homelab\"}",
                    Some("scribe"),
                    4,
                ),
                (
                    "write, the service refuses with 409",
                    false,
                    REMEMBER,
                    b"{\"scope\":\"homelab\"}",
                    None,
                    5,
                ),
                ("read, the service fails", false, RECALL, recall, None, 15),
                ("read, the service times out", false, RECALL, recall, None, 16),
                (
                    "write, the service fails",
                    false,
                    REMEMBER,
                    b"{\"scope\":\"homelab\"}",
                    None,
                    17,
                ),
                ("a caller no rule names", true, RECALL, b"{}", None, 6),
                (
                    "a path with a trailing slash",
                    false,
                    "/s/svc/memory/homelab/x/",
                    b"{}",
                    None,
                    7,
                ),
                (
                    "a service the bus does not know",
                    false,
                    "/s/svc/council/homelab/ask",
                    b"{}",
                    None,
                    8,
                ),
                (
                    "a tool the table does not list",
                    false,
                    "/s/svc/memory/homelab/memory_drop",
                    b"{}",
                    None,
                    9,
                ),
                (
                    "a scoped tool called without a scope",
                    false,
                    "/s/svc/memory/noscope/memory_recall",
                    b"{}",
                    None,
                    10,
                ),
            ];
            for n in 0..11 {
                calls.push(("the same refusal again", true, REMEMBER, b"{}", None, 20 + n));
            }
            for (name, bob, path, body, squire, sec) in calls {
                let req = fx.call_req(bob, path, body, squire, T0 + sec);
                let r = fx.bus.handle_with("call", &req, T0 + sec, "t", &mut door).await;
                requests.push(json!({
                    "name": name, "op": "call", "now": T0 + sec, "snd": if bob { "bob" } else { "alice" },
                    "request": hex::encode(&req), "request_hash": hex::encode(plasma_core_crypto::sha256(&req)),
                    "expected": outcome(&r),
                }));
            }
            for (name, bob, path, identity, sec) in [
                ("options on a full path", false, RECALL, None, 40),
                ("options on a pattern", false, "/s/svc/memory/**", None, 41),
                (
                    "options about another identity, by a non-auditor",
                    true,
                    RECALL,
                    Some("alice"),
                    42,
                ),
            ] {
                let req = fx.options_req(bob, path, identity, T0 + sec);
                let r = fx.bus.handle("options", &req, T0 + sec, "t").await;
                let mut exp = outcome(&r);
                if r.ok {
                    let mut answer = vec![];
                    ciborium::into_writer(&r.body, &mut answer).unwrap();
                    exp = json!({ "ok": true, "answer": hex::encode(answer) });
                }
                requests.push(json!({
                    "name": name, "op": "options", "now": T0 + sec, "snd": if bob { "bob" } else { "alice" },
                    "request": hex::encode(&req), "expected": exp,
                }));
            }
            // records the registry refuses, after the good ones Fx::new wrote
            let mut t = table();
            t.owner = "nobody".into();
            for (subject, body) in [
                (
                    "rule:ghosts",
                    rule(Effect::Allow, &["group:ghosts"], "/s/svc/memory/**", &[Class::Read]),
                ),
                ("group:agents", group(&[])),
                ("svc:council", Body::Svc(t)),
            ] {
                assert!(!fx.record(subject, body, T0 + 50).await.ok);
            }
            fx.bus.flush_summaries(T0 + 60).await.unwrap();
            fx.bus.flush_summaries(T0 + 180).await.unwrap();

            let pk = |id: &Id| hex::encode(id.sk.verifying_key().to_bytes());
            let keys = json!({
                "alice": { "kid": hex::encode(fx.alice.kid), "pk": pk(&fx.alice) },
                "bob": { "kid": hex::encode(fx.bob.kid), "pk": pk(&fx.bob) },
                "admin0": { "kid": hex::encode(fx.adm.a0.kid), "pk": pk(&fx.adm.a0) },
                "admin1": { "kid": hex::encode(fx.adm.a1.kid), "pk": pk(&fx.adm.a1) },
            });
            let registry: Vec<J> = fx
                .offered
                .iter()
                .map(|(subject, entry, r)| {
                    let mut exp = json!({ "ok": r.ok });
                    if !r.ok {
                        exp = json!({ "ok": false, "code": r.code() });
                    }
                    json!({ "subject": subject, "entry": hex::encode(entry),
                            "entry_hash": hex::encode(registry::entry_hash(entry)), "expected": exp })
                })
                .collect();
            let n = fx.next().await as u64;
            let mut ledger_v: Vec<J> = vec![];
            for (i, _, bytes) in fx.bus.ledger.range(0, n).await.unwrap() {
                let Ok((_, e)) = ledger::parse(&bytes) else {
                    continue; // a space kind (erratum 9): not a `call` entry
                };
                if e.ev != Ev::Call {
                    continue;
                }
                ledger_v.push(json!({
                    "index": i, "entry": hex::encode(&bytes), "actor": e.actor, "peer": e.peer,
                    "outcome": e.outcome, "labels": e.labels, "count": e.count, "ts": e.ts,
                    "ref": e.ref_.map(hex::encode), "bh": e.bh.map(hex::encode), "blen": e.blen,
                }));
            }
            // the forwards, each checked here the way an adaptor must check it
            let fpk = forward_key().verifying_key();
            let mut forward: Vec<J> = vec![];
            let mut texts = vec![];
            for out in &door.sent {
                let h = |name: &str| out.headers.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone());
                let path = out.url.strip_prefix("http://adaptor.test").unwrap();
                let time: i64 = h("X-Bus-Time").unwrap().parse().unwrap();
                let text = forward_text(
                    BUS,
                    path,
                    &out.body,
                    &h("X-Verified-Identity").unwrap(),
                    &h("X-Ledger-Entry").unwrap(),
                    Class::parse(&h("X-Call-Class").unwrap()).unwrap(),
                    h("X-Caller-Squire").as_deref(),
                    time,
                );
                let sig = h("X-Bus-Signature").unwrap();
                let (kid, sig) = sig.split_once('.').unwrap();
                assert_eq!(kid, forward_key_id(&fpk.to_bytes()));
                assert_eq!(sig, b64url(&forward_key().sign(text.as_bytes()).to_bytes()));
                let headers: serde_json::Map<String, J> =
                    out.headers.iter().map(|(n, v)| (n.to_string(), json!(v))).collect();
                forward.push(json!({
                    "name": format!("forward {}", forward.len()), "path": path, "headers": headers,
                    "body": hex::encode(&out.body), "signed_text": text, "verify_at": time + 120,
                    "expected": "ok",
                }));
                texts.push(text);
            }
            assert_eq!(forward.len(), 8, "five reads and three writes reached the adaptor");
            let good = forward[3].clone();
            let mut forged = |name: &str, f: &dyn Fn(&mut J)| {
                let mut v = good.clone();
                v["name"] = json!(name);
                v["expected"] = json!("bad_forward");
                v.as_object_mut().unwrap().remove("signed_text");
                f(&mut v);
                forward.push(v);
            };
            let other = SigningKey::from_bytes(&[0xf1; 32]);
            let by_other = b64url(&other.sign(texts[3].as_bytes()).to_bytes());
            let good_sig = good["headers"]["X-Bus-Signature"].as_str().unwrap().to_string();
            let (good_kid, good_b64) = good_sig.split_once('.').unwrap();
            forged("signed by a key that is not the bus's, under the bus's key id", &|v| {
                v["headers"]["X-Bus-Signature"] = json!(format!("{good_kid}.{by_other}"));
            });
            forged("signed by another key under its own key id", &|v| {
                let kid = forward_key_id(&other.verifying_key().to_bytes());
                v["headers"]["X-Bus-Signature"] = json!(format!("{kid}.{by_other}"));
            });
            forged("the body was changed", &|v| {
                v["body"] = json!(hex::encode(b"{\"scope\":\"council\"}"))
            });
            forged("the path was changed", &|v| v["path"] = json!(RECALL));
            forged("the identity was changed", &|v| {
                v["headers"]["X-Verified-Identity"] = json!("bob")
            });
            forged("the class was changed", &|v| {
                v["headers"]["X-Call-Class"] = json!("read")
            });
            forged("the squire was dropped", &|v| {
                v["headers"].as_object_mut().unwrap().remove("X-Caller-Squire");
            });
            forged("the ledger entry was changed", &|v| {
                let le = v["headers"]["X-Ledger-Entry"]
                    .as_str()
                    .unwrap()
                    .replace("testbus/", "otherbus/");
                v["headers"]["X-Ledger-Entry"] = json!(le);
            });
            forged("the time was moved", &|v| {
                let t: i64 = v["headers"]["X-Bus-Time"].as_str().unwrap().parse().unwrap();
                v["headers"]["X-Bus-Time"] = json!((t + 1).to_string());
            });
            forged("older than 120 seconds", &|v| {
                v["verify_at"] = json!(v["verify_at"].as_i64().unwrap() + 1)
            });
            forged("padded base64", &|v| {
                v["headers"]["X-Bus-Signature"] = json!(format!("{good_kid}.{good_b64}=="))
            });
            forged("no signature", &|v| {
                v["headers"].as_object_mut().unwrap().remove("X-Bus-Signature");
            });

            let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/call");
            let ledger_pk = hex::encode(fx.bus.ledger_key.verifying_key().to_bytes());
            for (file, extra, vectors) in [
                ("request.json", json!({ "keys": keys }), requests),
                ("registry.json", json!({ "keys": keys }), registry),
                ("ledger.json", json!({ "ledger_pk": ledger_pk }), ledger_v),
                (
                    "forward.json",
                    json!({ "forward_pk": hex::encode(fpk.to_bytes()), "forward_kid": forward_key_id(&fpk.to_bytes()),
                            "max_age_s": 120 }),
                    forward,
                ),
            ] {
                let doc = json!({
                    "file": format!("call/{file}"), "suite": "a119-contract v1",
                    "generator": "plasma-core-core call::tests::the_call_vectors_are_what_this_bus_does",
                    "bus_id": BUS, "inputs": extra, "vectors": vectors,
                });
                let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
                let p = dir.join(file);
                if std::env::var_os("PLASMA_CORE_REGEN").is_some() {
                    std::fs::write(&p, &text).unwrap();
                }
                let on_disk = std::fs::read_to_string(&p).unwrap_or_default();
                assert!(
                    on_disk == text,
                    "{file} is not what this bus does; PLASMA_CORE_REGEN=1 rewrites it"
                );
            }
        });
    }

    // --- A-119 identity: a caller that is suspended, revoked, or signing with a key that is
    // revoked or retired never reaches the service (contract 7.2, the 401 row). Written by the
    // identity part (security) against the bus part's `call`.

    /// The hash of the entry `bus_with` enrolled `id` with: the head its chain is extended from.
    fn enrol_head(fx: &Fx, id: &Id) -> [u8; 32] {
        registry::entry_hash(&testkit::enrol_entry(BUS, &fx.adm, id, T0 - 3600))
    }

    /// One admin-signed entry on an identity's chain, handed in by bob (alice may be the one
    /// it suspends). Returns the answer and the new head.
    async fn on_chain(fx: &mut Fx, subject: &str, body: Body, prev: [u8; 32], ts: i64) -> (Response, [u8; 32]) {
        let entry = testkit::admin_entry(BUS, &fx.adm, subject, body, prev, ts);
        let hash = registry::entry_hash(&entry);
        fx.nonce += 1;
        let req = testkit::request(BUS, &fx.bob, Args::Admin { entry }, fx.nonce, ts);
        (fx.bus.handle("admin", &req, ts, "t").await, hash)
    }

    #[test]
    fn a_suspended_caller_is_refused_before_any_right_and_is_back_when_reactivated() {
        block_on(async {
            let mut fx = Fx::new().await;
            let mut door = Door::default();
            assert!(fx.call(&mut door, false, RECALL, T0 + 1).await.ok);
            assert_eq!(door.sent.len(), 1);

            let head = enrol_head(&fx, &fx.alice);
            let (r, head) = on_chain(&mut fx, "alice", Body::Suspend { reason: "test".into() }, head, T0 + 2).await;
            assert!(r.ok, "{r:?}");
            // alice is still in `agents` and the rule still allows the group: the refusal is
            // about who she is, not about what she may do
            for path in [RECALL, REMEMBER, "/s/svc/council/homelab/ask"] {
                let r = fx.call(&mut door, false, path, T0 + 3).await;
                assert_eq!(r.code().as_deref(), Some("identity_suspended"), "{path}");
            }
            let r = fx.options(false, RECALL, None, T0 + 3).await;
            assert_eq!(r.code().as_deref(), Some("identity_suspended"), "options");
            assert_eq!(door.sent.len(), 1, "nothing was forwarded for a suspended caller");

            // reactivated: the same key, no new group record, and she is served again
            let (r, _) = on_chain(
                &mut fx,
                "alice",
                Body::Reactivate { reason: "test".into() },
                head,
                T0 + 4,
            )
            .await;
            assert!(r.ok, "{r:?}");
            let r = fx.call(&mut door, false, RECALL, T0 + 5).await;
            assert!(r.ok, "{r:?}");
            assert_eq!(door.sent.len(), 2);
        });
    }

    #[test]
    fn a_revoked_caller_is_never_forwarded() {
        block_on(async {
            let mut fx = Fx::new().await;
            let mut door = Door::default();
            let head = enrol_head(&fx, &fx.alice);
            let (r, _) = on_chain(&mut fx, "alice", Body::Revoke { reason: "test".into() }, head, T0 + 2).await;
            assert!(r.ok, "{r:?}");
            for path in [RECALL, REMEMBER] {
                let r = fx.call(&mut door, false, path, T0 + 3).await;
                assert_eq!(r.code().as_deref(), Some("identity_revoked"), "{path}");
            }
            let r = fx.options(false, RECALL, None, T0 + 3).await;
            assert_eq!(r.code().as_deref(), Some("identity_revoked"), "options");
            assert!(door.sent.is_empty(), "nothing was forwarded for a revoked caller");
        });
    }

    /// `spec/vectors/call/revoked.json` (finding F-001): a call dated BEFORE a revocation that
    /// arrives AFTER it is refused by the bus's clock, forwards nothing and appends nothing to the
    /// ledger: a 401 is not an authenticated caller (contract 7.2, 8). Two cases: the identity revoked (`identity_revoked`) and
    /// the signing key revoked (`key_revoked`). Same generator rule as the other call files.
    #[test]
    fn the_revoked_vectors_are_what_this_bus_does() {
        use serde_json::{Value as J, json};
        /// (name, the revocation the case appends, the code the call is refused with).
        type Case = (&'static str, fn(&Fx) -> Body, &'static str);
        block_on(async {
            let mut vectors: Vec<J> = vec![];
            let mut ledger_pk = String::new();
            let cases: [Case; 2] = [
                (
                    "identity revoked, call backdated",
                    |_| Body::Revoke { reason: "test".into() },
                    "identity_revoked",
                ),
                (
                    "signing key revoked, call backdated",
                    |fx| Body::RevokeKey {
                        kid: fx.alice.kid,
                        reason: "test".into(),
                    },
                    "key_revoked",
                ),
            ];
            for (name, revoke, code) in cases {
                let mut fx = Fx::new().await;
                ledger_pk = hex::encode(fx.bus.ledger_key.verifying_key().to_bytes());
                let mut door = Door::default();
                let head = enrol_head(&fx, &fx.alice);
                let revoked_at = T0 + 2;
                let entry = testkit::admin_entry(BUS, &fx.adm, "alice", revoke(&fx), head, revoked_at);
                let body = revoke(&fx);
                let (r, _) = on_chain(&mut fx, "alice", body, head, revoked_at).await;
                assert!(r.ok, "{name}: {r:?}");
                // signed at T0 + 1, before the revocation; handled at T0 + 3, after it
                let (signed_at, now) = (T0 + 1, T0 + 3);
                let before = fx.next().await as u64;
                let req = fx.call_req(false, RECALL, b"{}", None, signed_at);
                let r = fx.bus.handle_with("call", &req, now, "t", &mut door).await;
                assert!(!r.ok, "{name}: served");
                assert_eq!(r.code().as_deref(), Some(code), "{name}");
                assert!(door.sent.is_empty(), "{name}: forwarded");
                let after = fx.next().await as u64;
                let mut entries: Vec<J> = vec![];
                for (i, _, bytes) in fx.bus.ledger.range(before, after).await.unwrap() {
                    let Ok((_, e)) = ledger::parse(&bytes) else {
                        continue; // a space kind (erratum 9): not a `call` entry
                    };
                    if e.ev != Ev::Call {
                        continue;
                    }
                    entries.push(json!({
                        "index": i, "entry": hex::encode(&bytes), "actor": e.actor, "peer": e.peer,
                        "outcome": e.outcome, "labels": e.labels, "ts": e.ts,
                    }));
                }
                // 401 is "no proven identity" (contract 7.2): it writes no `call` entry, only the
                // counters and `deny_summary` (contract 8, the last point). Nothing at all is appended.
                assert_eq!(after, before, "{name}: the ledger grew");
                assert!(entries.is_empty(), "{name}: a call entry for a 401: {entries:?}");
                vectors.push(json!({
                    "name": name,
                    "revocation": { "subject": "alice", "entry": hex::encode(&entry),
                                    "entry_hash": hex::encode(registry::entry_hash(&entry)), "ts": revoked_at },
                    "request": hex::encode(&req), "request_ts": signed_at, "bus_time": now,
                    "expected": { "ok": false, "status": 401, "code": code, "forwarded": 0, "ledger_entries_appended": entries.len() },
                    "negative": true,
                }));
            }
            let doc = json!({
                "file": "call/revoked.json", "suite": "a119-contract v1",
                "generator": "plasma-core-core call::tests::the_revoked_vectors_are_what_this_bus_does",
                "bus_id": BUS,
                "inputs": { "ledger_pk": ledger_pk, "note": "the registry and keys of call/registry.json; the revocation entry is applied on top of them" },
                "vectors": vectors,
            });
            let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
            let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/call/revoked.json");
            if std::env::var_os("PLASMA_CORE_REGEN").is_some() {
                std::fs::write(&p, &text).unwrap();
            }
            let on_disk = std::fs::read_to_string(&p).unwrap_or_default();
            assert!(
                on_disk == text,
                "revoked.json is not what this bus does; PLASMA_CORE_REGEN=1 rewrites it"
            );
        });
    }

    #[test]
    fn a_call_signed_with_a_revoked_key_is_never_forwarded() {
        block_on(async {
            let mut fx = Fx::new().await;
            let mut door = Door::default();
            let head = enrol_head(&fx, &fx.alice);
            let body = Body::RevokeKey {
                kid: fx.alice.kid,
                reason: "test".into(),
            };
            let (r, _) = on_chain(&mut fx, "alice", body, head, T0 + 2).await;
            assert!(r.ok, "{r:?}");
            let r = fx.call(&mut door, false, RECALL, T0 + 3).await;
            assert_eq!(r.code().as_deref(), Some("key_revoked"));
            assert!(door.sent.is_empty());
            // dated before the revocation, arriving after it
            let late = fx.call_req(false, RECALL, b"{}", None, T0 + 1);
            let r = fx.bus.handle_with("call", &late, T0 + 3, "t", &mut door).await;
            assert_eq!(r.code().as_deref(), Some("key_revoked"), "dated before, arriving after");
            assert!(
                door.sent.is_empty(),
                "a revoked key forwarded nothing after the revocation"
            );
        });
    }

    /// Contract 7.2 and the comment in `call`: for a call, a retired key is judged against the
    /// bus's clock. A request dated before the rotation, arriving after it, must not get through
    /// on the old key.
    #[test]
    fn a_call_on_a_retired_key_is_refused_by_the_bus_clock_whatever_the_request_is_dated() {
        block_on(async {
            let mut fx = Fx::new().await;
            let mut door = Door::default();
            let old = testkit::ident("alice", 1);
            let new = testkit::ident("alice", 41);
            let head = enrol_head(&fx, &fx.alice);
            let rotated_at = T0 + 10;
            let pop = registry::make_pop(
                &new.sk,
                "alice",
                &new.kid,
                &registry::kid_of(&old.kem_cose),
                rotated_at,
                BUS,
            )
            .unwrap();
            let e = RegEntry {
                op: registry::RegOp::RotateSig,
                subject: "alice".into(),
                body: Body::RotateSig {
                    new_key: new.sig_cose.clone(),
                    pop,
                },
                prev: Some(head),
                ts: rotated_at,
                by: vec!["alice".into(), "admin0".into(), "admin1".into()],
            };
            let adm = &fx.adm;
            let entry = sign_entry(
                &e,
                BUS,
                &[(&old.sk, old.kid), (&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)],
            )
            .unwrap();
            fx.nonce += 1;
            let req = testkit::request(BUS, &fx.bob, Args::Admin { entry }, fx.nonce, rotated_at);
            let r = fx.bus.handle("admin", &req, rotated_at, "t").await;
            assert!(r.ok, "{r:?}");

            // dated after the rotation
            let r = fx.call(&mut door, false, RECALL, rotated_at + 1).await;
            assert_eq!(r.code().as_deref(), Some("key_retired"), "dated after");
            // dated before the rotation, arriving after it
            let late = fx.call_req(false, RECALL, b"{}", None, rotated_at - 1);
            let r = fx.bus.handle_with("call", &late, rotated_at + 1, "t", &mut door).await;
            assert_eq!(r.code().as_deref(), Some("key_retired"), "dated before, arriving after");
            // spaces-spec §5.3: a sealed create refused by the bus clock as key_retired is not kept
            let seed = b"5eed-key-retired-5eed";
            let body = [&b"{\"audit_seed\":\""[..], seed, b"\"}"].concat();
            let sealed = fx.call_req(false, "/s/svc/space/noscope/create", &body, None, rotated_at - 1);
            let r = fx
                .bus
                .handle_with("call", &sealed, rotated_at + 1, "t", &mut door)
                .await;
            assert_eq!(r.code().as_deref(), Some("key_retired"), "a sealed create");
            assert!(!fx.bus.blobs.any_holds(seed), "key_retired kept a sealed create");
            assert!(door.sent.is_empty(), "the old key forwarded nothing after the rotation");

            // the new key is served, with no new group or rule record
            fx.alice = new;
            let r = fx.call(&mut door, false, RECALL, rotated_at + 2).await;
            assert!(r.ok, "{r:?}");
            assert_eq!(door.sent.len(), 1);
        });
    }

    /// F-009 (security LOW2): being *in* a group is not a right to read it. alice is a member of
    /// `group:agents` and named by `rule:agents-memory`, and both reads are still refused her and
    /// ledgered; bob, named by neither but an auditor, reads both.
    #[test]
    fn a_group_member_who_is_not_an_auditor_cannot_read_her_group_or_its_rule() {
        block_on(async {
            let mut fx = Fx::new().await;
            fx.bus.cfg.auditors = vec!["bob".into()];
            // the A-120 audit identity is never a bus auditor (it reads sealed bodies, not rights)
            assert!(!fx.bus.cfg.auditors.iter().any(|a| a == "audit-reader"));
            for subject in ["group:agents", "rule:agents-memory"] {
                for bob in [false, true] {
                    fx.nonce += 1;
                    let who = if bob { &fx.bob } else { &fx.alice };
                    let args = Args::RegistryGet {
                        subject: subject.into(),
                    };
                    let req = testkit::request(fx.bus_id, who, args, fx.nonce, T0);
                    let before = fx.next().await;
                    let r = fx.bus.handle("registry_get", &req, T0, "t").await;
                    if bob {
                        assert!(r.ok, "{subject}: {r:?}");
                        assert_eq!(fx.next().await, before, "a read is not ledgered");
                        continue;
                    }
                    assert_eq!(r.code().as_deref(), Some("acl_denied"), "{subject}");
                    assert_eq!(fx.next().await, before + 1, "{subject}: the deny is ledgered");
                    let n = before as u64;
                    let (_, _, bytes) = fx.bus.ledger.range(n, n + 1).await.unwrap().pop().unwrap();
                    let e = ledger::parse(&bytes).unwrap().1;
                    assert_eq!(
                        (e.ev, e.outcome.as_str(), e.actor.as_str()),
                        (Ev::Deny, "acl_denied", "alice")
                    );
                }
            }
        });
    }
}
