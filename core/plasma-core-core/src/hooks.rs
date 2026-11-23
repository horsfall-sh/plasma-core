// SPDX-License-Identifier: AGPL-3.0-only

//! A-135 cell 1: the before-hook chain for `send` (contract: `docs/a135-hook-contract.md`).
//!
//! Pure decisions over message metadata. Nothing here reads a body, writes a store or
//! talks to the network: the bus builds a [`BeforeCtx`], calls [`run`], and acts on the
//! [`Decision`]. Every check ships in [`Mode::Warn`]: it flags, it never refuses.

use plasma_core_proto::Rcp;
use plasma_core_proto::header::{DEADLINE_MAX, DEADLINE_MIN, Header, Kind};
use plasma_core_proto::ledger::MAX_LABEL;

/// Reason codes (contract §4). Stable: add, never rename.
pub mod reason {
    pub const NOT_A_VALID_SENDER: &str = "not_a_valid_sender";
    pub const NO_ASK: &str = "untyped_work_no_ask";
    pub const NO_DEADLINE: &str = "untyped_work_no_deadline";
    pub const NO_REPLY_TO: &str = "untyped_work_no_reply_to";
    pub const BAD_DEADLINE: &str = "untyped_work_bad_deadline";
    pub const BUS_FROZEN: &str = "bus_frozen";
    pub const CHECK_UNAVAILABLE: &str = "check_unavailable";
    pub const BAD_REF: &str = "bad_ref";
}

/// Reserved `refs` keys (contract §1.1).
pub mod refs {
    pub const ASK: &str = "ask";
    pub const REPLY: &str = "reply";
    pub const DUE: &str = "due";
    pub const TYPE: &str = "type";
    pub const COMMIT: &str = "commit";
    /// Typed asks 3.3.5 §5: the commit a review request is about, and the one a verdict is on.
    pub const REVIEW: &str = "review";
    pub const SHA: &str = "sha";
    pub const ROUND: &str = "round";
    /// Measurement events (cell 3): how an off-bus step was taken, and a count.
    pub const HOW: &str = "how";
    pub const N: &str = "n";
    /// The cell (1..n) of an ask that is worked in cells.
    pub const CELL: &str = "cell";
    /// `ok` or `fail`, on a `merge_result` or `apply_result`.
    pub const RESULT: &str = "result";
    /// The token report (contract §2.1, v5.2), on a `type=usage` fyi only: the model name
    /// and four running totals (input, output, cache read, cache write) as decimal digits.
    /// Each is written as the label of the same prefix. Turns are not reported.
    pub const USAGE: [&str; 5] = ["m", "in", "out", "cr", "cw"];
}

/// `refs["type"]` of a token report.
pub const TYPE_USAGE: &str = "usage";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Warn,
    Enforce,
}

/// The mode of each check. The default is warn for all of them (contract §1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Modes {
    pub sender_valid: Mode,
    pub work_typed: Mode,
    pub role_allowed: Mode,
    pub freeze: Mode,
}

impl Default for Modes {
    fn default() -> Modes {
        Modes {
            sender_valid: Mode::Warn,
            work_typed: Mode::Warn,
            role_allowed: Mode::Warn,
            freeze: Mode::Warn,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Accepted and kept, not delivered (freeze only).
    Hold(&'static str),
    /// Refused, nothing stored.
    Deny(&'static str),
}

/// What a check may read about one `send`: metadata only, never the body (contract §1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeforeCtx<'a> {
    /// The authenticated caller, not the claimed name.
    pub snd: &'a str,
    /// `inbox:<rcp>`.
    pub channel: String,
    pub kind: Kind,
    pub ts: i64,
    pub ask: Option<&'a str>,
    pub deadline: Option<i64>,
    pub reply_to: Option<&'a str>,
    /// `refs["due"]` as written; parsed by `work_typed`.
    pub due: Option<&'a str>,
    pub work_type: Option<&'a str>,
    pub commit: Option<&'a str>,
    pub round: Option<&'a str>,
    pub how: Option<&'a str>,
    pub n: Option<&'a str>,
    pub cell: Option<&'a str>,
    pub result: Option<&'a str>,
    /// The values of [`refs::USAGE`], in that order.
    pub usage: [Option<&'a str>; 5],
    /// The envelope hash.
    pub msg_id: [u8; 32],
    pub now: i64,
    pub frozen: bool,
    /// Admins and the orchestrator: skip `sender_valid` and `freeze` only.
    pub pinned: bool,
}

impl<'a> BeforeCtx<'a> {
    /// Build the context from an authenticated header. `None` for a topic: v1 covers
    /// inbox sends only.
    pub fn from_header(
        snd: &'a str,
        h: &'a Header,
        msg_id: [u8; 32],
        now: i64,
        frozen: bool,
        pinned: bool,
    ) -> Option<BeforeCtx<'a>> {
        let Rcp::Inbox(rcp) = &h.rcp else { return None };
        let r = |k: &str| h.refs.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        Some(BeforeCtx {
            snd,
            channel: format!("inbox:{rcp}"),
            kind: h.kind,
            ts: h.ts,
            ask: r(refs::ASK),
            deadline: h.deadline,
            reply_to: r(refs::REPLY),
            due: r(refs::DUE),
            work_type: r(refs::TYPE),
            commit: r(refs::COMMIT).or(r(refs::REVIEW)).or(r(refs::SHA)),
            round: r(refs::ROUND),
            how: r(refs::HOW),
            n: r(refs::N),
            cell: r(refs::CELL),
            result: r(refs::RESULT),
            usage: refs::USAGE.map(r),
            msg_id,
            now,
            frozen,
            pinned,
        })
    }

    /// A work message is a request or a handoff (contract §1.3 check 2).
    pub fn is_work(&self) -> bool {
        matches!(self.kind, Kind::Request | Kind::Handoff)
    }
}

/// A check's input could not be read (a store error). Enforce fails closed on it; warn
/// flags [`reason::CHECK_UNAVAILABLE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

/// The valid-sender list of one channel, as the bus read it (A-107 §10.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxAcl {
    pub version: u64,
    pub senders: Vec<String>,
}

/// What `sender_valid` needs from the registry. `Err` is a store that could not answer.
pub trait AclView {
    /// `Ok(None)`: the channel has no list, so every sender is valid.
    fn inbox_acl(&self, channel: &str) -> Result<Option<InboxAcl>, Unavailable>;
}

/// Cell 2's check (`role_allowed`). Cell 1 owns this trait and the call site; cell 2 owns
/// the implementation and the read-only state behind it. `Err` is a store that could not
/// answer.
///
/// Cell 2 keeps its own records (who reviewed which commit, with which finding), because a
/// ledger label can be dropped and holds only part of a commit id. The records are
/// put-once: a key is written one time and never changes. The bus owns the store and the
/// `role:` prefix; cell 2 owns the keys under it and the bytes.
pub trait RoleCheck {
    /// The record keys this message's check wants read, at most [`MAX_ROLE_KEYS`]. Called
    /// only when the chain reaches check 3.
    fn wants(&self, _ctx: &BeforeCtx<'_>) -> Vec<String> {
        vec![]
    }
    /// `have` answers `wants` in order: the stored bytes, or `None` for no record.
    fn role_allowed(&self, ctx: &BeforeCtx<'_>, have: &[RoleRecord]) -> Result<Verdict, Unavailable>;
    /// The after step: records to write once the message is accepted, at most
    /// [`MAX_ROLE_KEYS`]. Called only when `role_allowed` itself returned `Allow`, so the
    /// records in warn are the ones enforce would have written.
    fn accepted(&self, _ctx: &BeforeCtx<'_>, _have: &[RoleRecord]) -> Vec<(String, Vec<u8>)> {
        vec![]
    }
}

/// One answer to [`RoleCheck::wants`]: the key and its stored bytes, if any.
pub type RoleRecord = (String, Option<Vec<u8>>);
pub const MAX_ROLE_KEYS: usize = 8;
pub const MAX_ROLE_KEY: usize = 128;
pub const MAX_ROLE_VALUE: usize = 1024;

/// No role check installed: everything passes. Used until cell 2 lands.
pub struct NoRoles;
impl RoleCheck for NoRoles {
    fn role_allowed(&self, _: &BeforeCtx<'_>, _: &[RoleRecord]) -> Result<Verdict, Unavailable> {
        Ok(Verdict::Allow)
    }
}

/// No inbox list is published yet: every sender is valid.
pub struct NoAcl;

impl AclView for NoAcl {
    fn inbox_acl(&self, _: &str) -> Result<Option<InboxAcl>, Unavailable> {
        Ok(None)
    }
}

/// The frozen error code an enforced reason is returned under (contract §1.4); the reason
/// itself is the detail.
pub fn error_code(reason: &str) -> &'static str {
    if reason.starts_with("untyped_work") {
        "bad_header"
    } else {
        "acl_denied"
    }
}

impl Decision {
    pub fn deliver() -> Decision {
        Decision {
            outcome: Outcome::Deliver,
            flags: vec![],
            counters: vec![],
            list_version: 0,
            role_ok: false,
            role_writes: vec![],
        }
    }
}

/// A-107 §10.1: may this sender write to this channel?
pub fn may_send(ctx: &BeforeCtx<'_>, acl: &dyn AclView) -> Result<(Verdict, u64), Unavailable> {
    if ctx.pinned {
        return Ok((Verdict::Allow, 0));
    }
    Ok(match acl.inbox_acl(&ctx.channel)? {
        None => (Verdict::Allow, 0),
        Some(l) if l.senders.iter().any(|s| s == ctx.snd) => (Verdict::Allow, l.version),
        Some(l) => (Verdict::Deny(reason::NOT_A_VALID_SENDER), l.version),
    })
}

/// A work message carries an ask id, a deadline and a reply-to (contract §1.3 check 2).
/// Applies to pinned senders too.
pub fn work_typed(ctx: &BeforeCtx<'_>) -> Verdict {
    if !ctx.is_work() {
        return Verdict::Allow;
    }
    if ctx.ask.is_none_or(str::is_empty) {
        return Verdict::Deny(reason::NO_ASK);
    }
    // a request's deadline is the header field, range-checked by the header parser; a
    // handoff may not carry that field, so its deadline is refs["due"], held to the same range
    match (ctx.kind, ctx.deadline, ctx.due) {
        (Kind::Request, Some(_), _) => {}
        (Kind::Handoff, _, Some(d)) => match d.parse::<i64>() {
            Ok(d) if d >= ctx.ts.saturating_add(DEADLINE_MIN) && d <= ctx.ts.saturating_add(DEADLINE_MAX) => {}
            _ => return Verdict::Deny(reason::BAD_DEADLINE),
        },
        _ => return Verdict::Deny(reason::NO_DEADLINE),
    }
    if ctx.reply_to.is_none_or(str::is_empty) {
        return Verdict::Deny(reason::NO_REPLY_TO);
    }
    Verdict::Allow
}

/// The freeze switch: hold everything except a pinned sender's mail (contract §3).
pub fn freeze(ctx: &BeforeCtx<'_>) -> Verdict {
    if ctx.frozen && !ctx.pinned {
        Verdict::Hold(reason::BUS_FROZEN)
    } else {
        Verdict::Allow
    }
}

/// What the bus does with one `send` after the chain ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Deliver,
    Hold(&'static str),
    Deny(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub outcome: Outcome,
    /// Reason codes of the warn checks that would have acted, in check order.
    pub flags: Vec<&'static str>,
    /// The `would_deny` / `would_hold` counters to bump: `(counter, reason code)`.
    pub counters: Vec<(&'static str, &'static str)>,
    /// Version of the valid-sender list `sender_valid` read (0 = none).
    pub list_version: u64,
    /// True only when `role_allowed` itself answered `Allow`.
    pub role_ok: bool,
    /// Cell 2's after-step records, to be written once the message is accepted. Empty
    /// unless `role_ok` and the outcome is `Deliver` or `Hold`.
    pub role_writes: Vec<(String, Vec<u8>)>,
}

/// Run the chain in its fixed order (contract §1.3). An enforce non-Allow ends the chain;
/// a warn non-Allow is flagged and the chain continues, so later checks still count.
pub fn run(ctx: &BeforeCtx<'_>, modes: &Modes, acl: &dyn AclView, roles: &dyn RoleCheck) -> Decision {
    run_with(ctx, modes, acl, roles, &mut |_| Ok(vec![]))
}

/// As [`run`], with the reader of cell 2's records. `read` is called at most once, with
/// the keys `roles.wants` named, and only when the chain reaches check 3.
pub fn run_with(
    ctx: &BeforeCtx<'_>,
    modes: &Modes,
    acl: &dyn AclView,
    roles: &dyn RoleCheck,
    read: &mut dyn FnMut(Vec<String>) -> Result<Vec<RoleRecord>, Unavailable>,
) -> Decision {
    let mut d = Decision::deliver();
    let mut have: Vec<RoleRecord> = vec![];
    for step in 0..4 {
        // each check runs only if the chain reaches it
        let (mode, verdict) = match step {
            0 => (
                modes.sender_valid,
                may_send(ctx, acl).map(|(v, lv)| {
                    d.list_version = lv;
                    v
                }),
            ),
            1 => (modes.work_typed, Ok(work_typed(ctx))),
            2 => {
                let mut keys = roles.wants(ctx);
                keys.truncate(MAX_ROLE_KEYS);
                let v = read(keys).and_then(|h| {
                    have = h;
                    roles.role_allowed(ctx, &have)
                });
                d.role_ok = v == Ok(Verdict::Allow);
                (modes.role_allowed, v)
            }
            _ => (modes.freeze, Ok(freeze(ctx))),
        };
        // a check that could not read its input fails closed in enforce, flags in warn
        let verdict = verdict.unwrap_or(Verdict::Deny(reason::CHECK_UNAVAILABLE));
        match (mode, verdict) {
            (_, Verdict::Allow) => {}
            (Mode::Enforce, Verdict::Deny(r)) => {
                d.outcome = Outcome::Deny(r);
                return d;
            }
            (Mode::Enforce, Verdict::Hold(r)) => {
                d.outcome = Outcome::Hold(r);
                break;
            }
            (Mode::Warn, Verdict::Deny(r)) => {
                d.flags.push(r);
                d.counters.push(("would_deny", r));
            }
            (Mode::Warn, Verdict::Hold(r)) => {
                d.flags.push(r);
                d.counters.push(("would_hold", r));
            }
        }
    }
    if d.role_ok {
        d.role_writes = roles.accepted(ctx, &have);
        d.role_writes.truncate(MAX_ROLE_KEYS);
        d.role_writes
            .retain(|(k, v)| !k.is_empty() && k.len() <= MAX_ROLE_KEY && v.len() <= MAX_ROLE_VALUE);
    }
    d
}

/// The one label a hook `deny` entry carries (contract §1.4): `flag-<reason code>`, the same
/// label warn writes on the `send` entry, so a reader finds the reason the same way in both
/// modes. A reason that is not label-safe or does not fit one ledger label is written
/// `flag-bad_ref` (contract §2); the caller still gets the full reason as the error detail.
pub fn deny_label(reason: &str) -> String {
    let l = format!("flag-{reason}");
    if label_safe(reason) && l.len() <= MAX_LABEL {
        l
    } else {
        format!("flag-{}", reason::BAD_REF)
    }
}

fn label_safe(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// The fact labels this cell writes on the ledger `send` entry (contract §2), in the fixed
/// priority order: `k-<kind>`, `ask-`, `cell-`, `type-`, the five token report labels
/// (`m-`, `in-`, `out-`, `cr-`, `cw-`, on `type=usage` only), `res-`, `how-`, `n-`, `c-`,
/// `round-`. Names follow typed asks 3.3.5 §5;
/// its other labels (`dl-`, `re-`, `own-`, `until-`, `late`, `rv-`, `vd-`) are written by
/// the typed-asks code and merged in by the caller in the order contract §2 gives. The
/// `bool` is true when a ref was left out because it does not fit a label or is not
/// `[a-z0-9._-]`: the caller adds [`reason::BAD_REF`] to the flags.
pub fn fact_labels(ctx: &BeforeCtx<'_>) -> (Vec<String>, bool) {
    let mut out = vec![format!("k-{}", ctx.kind.as_str())];
    let mut bad = false;
    let ask = ctx.ask.map(str::to_ascii_lowercase);
    // 24 hex (96 bits) of a well-formed commit id; anything else is a bad ref.
    let commit = ctx.commit.map(|c| {
        let hex = c.len() == 40 && c.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if hex { c[..24].to_string() } else { "!".to_string() }
    });
    // the token report's five labels come right after `type`, so that with `k`, `ask` and
    // `type` they are the whole entry; on any other type the keys are not this cell's and
    // nothing is written for them (the prefixes have no other use)
    let is_usage = ctx.work_type == Some(TYPE_USAGE);
    let digits = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
    let u = |i: usize| ctx.usage[i].filter(|_| is_usage);
    // a total is decimal digits: anything else is left out and flagged, like a bad commit id
    let num = |i: usize| u(i).map(|v| if digits(v) { v } else { "!" });
    // a report carries no other labelled ref (contract §2.1): one more fact would push
    // `cw-` off the end with nothing to say why (pair review SHOULD 1), so on a report the
    // others are not written and their presence is flagged
    fn keep(v: Option<&str>, keep: bool) -> Option<&str> {
        v.filter(|_| keep)
    }
    let o = |v| keep(v, !is_usage);
    let others = [ctx.cell, ctx.result, ctx.how, ctx.n, ctx.commit, ctx.round];
    bad |= is_usage && others.iter().any(Option::is_some);
    let commit = commit.filter(|_| !is_usage);
    for (prefix, v) in [
        ("ask-", ask.as_deref()),
        ("cell-", o(ctx.cell)),
        ("type-", ctx.work_type),
        ("m-", u(0)),
        ("in-", num(1)),
        ("out-", num(2)),
        ("cr-", num(3)),
        ("cw-", num(4)),
        ("res-", o(ctx.result)),
        ("how-", o(ctx.how)),
        ("n-", o(ctx.n)),
        ("c-", commit.as_deref()),
        ("round-", o(ctx.round)),
    ] {
        match v {
            Some(v) if label_safe(v) && prefix.len() + v.len() <= MAX_LABEL => out.push(format!("{prefix}{v}")),
            Some(_) => bad = true,
            None => {}
        }
    }
    (out, bad)
}

/// Facts before flags, at most `max` labels (contract §2). `facts` come in priority order
/// and lose from the end. A flag is never silent: the lowest fact gives way for it, and
/// when the flags still do not all fit the last label is `flag-more`.
pub fn with_flags(mut facts: Vec<String>, flags: &[&str], max: usize) -> Vec<String> {
    if max == 0 {
        return vec![];
    }
    facts.truncate(max);
    if flags.is_empty() {
        return facts;
    }
    if facts.len() + flags.len() <= max {
        facts.extend(flags.iter().map(|f| format!("flag-{f}")));
        return facts;
    }
    facts.truncate(max - 1);
    let room = max - facts.len();
    if flags.len() <= room {
        // one fact gave way and that was enough: the codes themselves, not `flag-more`
        facts.extend(flags.iter().map(|f| format!("flag-{f}")));
        return facts;
    }
    facts.extend(flags.iter().take(room - 1).map(|f| format!("flag-{f}")));
    facts.push("flag-more".into());
    facts
}

#[cfg(test)]
mod tests {
    use super::*;
    use plasma_core_proto::ledger::MAX_LABELS;

    struct Acl(Result<Option<InboxAcl>, Unavailable>);
    impl AclView for Acl {
        fn inbox_acl(&self, _: &str) -> Result<Option<InboxAcl>, Unavailable> {
            self.0.clone()
        }
    }
    fn open() -> Acl {
        Acl(Ok(None))
    }
    fn only(who: &[&str]) -> Acl {
        Acl(Ok(Some(InboxAcl {
            version: 7,
            senders: who.iter().map(|s| s.to_string()).collect(),
        })))
    }
    struct Roles(Result<Verdict, Unavailable>);
    impl RoleCheck for Roles {
        fn role_allowed(&self, _: &BeforeCtx<'_>, _: &[RoleRecord]) -> Result<Verdict, Unavailable> {
            self.0.clone()
        }
    }

    const TS: i64 = 1_800_000_000;

    /// A cell 2 stand-in: wants one record, allows when it is there, writes one on accept.
    struct Recs;
    impl RoleCheck for Recs {
        fn wants(&self, _: &BeforeCtx<'_>) -> Vec<String> {
            vec!["a-135/approve".into()]
        }
        fn role_allowed(&self, _: &BeforeCtx<'_>, have: &[RoleRecord]) -> Result<Verdict, Unavailable> {
            Ok(match have {
                [(_, Some(_))] => Verdict::Allow,
                _ => Verdict::Deny("no_approve_for_commit"),
            })
        }
        fn accepted(&self, c: &BeforeCtx<'_>, _: &[RoleRecord]) -> Vec<(String, Vec<u8>)> {
            vec![
                ("a-135/merge".into(), c.msg_id.to_vec()),
                ("x".repeat(MAX_ROLE_KEY + 1), vec![]),
            ]
        }
    }

    /// Cell 2's records: read only when the chain reaches check 3, written only when the
    /// role check itself allowed, in warn as in enforce.
    #[test]
    fn role_records_are_read_lazily_and_written_only_on_allow() {
        let there = |k: Vec<String>| Ok(k.into_iter().map(|k| (k, Some(vec![1]))).collect());
        let absent = |k: Vec<String>| Ok(k.into_iter().map(|k| (k, None)).collect());
        // allowed: role_ok, one record to write (the over-long key is dropped)
        let d = run_with(&typed(), &enforce(), &open(), &Recs, &mut { there });
        assert!(d.role_ok);
        assert_eq!(d.role_writes, vec![("a-135/merge".to_string(), vec![7; 32])]);
        // not allowed, warn: flagged, delivered, nothing written
        let d = run_with(&typed(), &Modes::default(), &open(), &Recs, &mut { absent });
        assert_eq!((d.outcome.clone(), d.role_ok), (Outcome::Deliver, false));
        assert_eq!(d.flags, ["no_approve_for_commit"]);
        assert!(d.role_writes.is_empty());
        // the store could not answer: fails closed in enforce, flags in warn
        let d = run_with(&typed(), &enforce(), &open(), &Recs, &mut |_| Err(Unavailable));
        assert_eq!(d.outcome, Outcome::Deny(reason::CHECK_UNAVAILABLE));
        let d = run_with(&typed(), &Modes::default(), &open(), &Recs, &mut |_| Err(Unavailable));
        assert_eq!(
            (d.flags.as_slice(), d.role_ok),
            ([reason::CHECK_UNAVAILABLE].as_slice(), false)
        );
        // an enforced sender denial ends the chain before any record is read
        let mut reads = 0;
        let d = run_with(&typed(), &enforce(), &only(&["carol"]), &Recs, &mut |_| {
            reads += 1;
            Ok(vec![])
        });
        assert_eq!((d.outcome, reads), (Outcome::Deny(reason::NOT_A_VALID_SENDER), 0));
    }

    /// A fully typed request from alice to bob.
    fn typed() -> BeforeCtx<'static> {
        BeforeCtx {
            snd: "alice",
            channel: "inbox:bob".into(),
            kind: Kind::Request,
            ts: TS,
            ask: Some("A-135"),
            deadline: Some(TS + 3600),
            reply_to: Some("alice"),
            due: None,
            work_type: None,
            commit: None,
            round: None,
            how: None,
            n: None,
            cell: None,
            result: None,
            usage: [None; 5],
            msg_id: [7; 32],
            now: TS,
            frozen: false,
            pinned: false,
        }
    }
    fn enforce() -> Modes {
        Modes {
            sender_valid: Mode::Enforce,
            work_typed: Mode::Enforce,
            role_allowed: Mode::Enforce,
            freeze: Mode::Enforce,
        }
    }

    #[test]
    fn a_typed_request_from_a_valid_sender_is_delivered_clean() {
        for modes in [Modes::default(), enforce()] {
            let d = run(&typed(), &modes, &only(&["alice"]), &NoRoles);
            assert_eq!(d.outcome, Outcome::Deliver);
            assert!(d.flags.is_empty() && d.counters.is_empty());
            assert_eq!(d.list_version, 7);
        }
    }

    #[test]
    fn sender_valid_denies_a_sender_not_on_the_list_and_passes_no_list_and_pinned() {
        let c = typed();
        assert_eq!(
            may_send(&c, &only(&["carol"])),
            Ok((Verdict::Deny(reason::NOT_A_VALID_SENDER), 7))
        );
        assert_eq!(may_send(&c, &open()), Ok((Verdict::Allow, 0)));
        let pinned = BeforeCtx {
            pinned: true,
            ..typed()
        };
        assert_eq!(may_send(&pinned, &only(&["carol"])), Ok((Verdict::Allow, 0)));
        // enforce refuses with the code; warn delivers, flags and counts
        let d = run(&c, &enforce(), &only(&["carol"]), &NoRoles);
        assert_eq!(d.outcome, Outcome::Deny(reason::NOT_A_VALID_SENDER));
        let d = run(&c, &Modes::default(), &only(&["carol"]), &NoRoles);
        assert_eq!(d.outcome, Outcome::Deliver);
        assert_eq!(d.flags, vec![reason::NOT_A_VALID_SENDER]);
        assert_eq!(d.counters, vec![("would_deny", reason::NOT_A_VALID_SENDER)]);
    }

    #[test]
    fn work_typed_names_the_first_missing_field() {
        assert_eq!(work_typed(&typed()), Verdict::Allow);
        for (c, want) in [
            (BeforeCtx { ask: None, ..typed() }, reason::NO_ASK),
            (
                BeforeCtx {
                    ask: Some(""),
                    ..typed()
                },
                reason::NO_ASK,
            ),
            (
                BeforeCtx {
                    deadline: None,
                    ..typed()
                },
                reason::NO_DEADLINE,
            ),
            (
                BeforeCtx {
                    reply_to: None,
                    ..typed()
                },
                reason::NO_REPLY_TO,
            ),
            (
                BeforeCtx {
                    reply_to: Some(""),
                    ..typed()
                },
                reason::NO_REPLY_TO,
            ),
        ] {
            assert_eq!(work_typed(&c), Verdict::Deny(want));
        }
    }

    #[test]
    fn work_typed_passes_other_kinds_and_holds_pinned_senders_to_the_rule() {
        for kind in [Kind::Reply, Kind::Fyi, Kind::Urgent, Kind::Notice, Kind::Receipt] {
            let c = BeforeCtx {
                kind,
                ask: None,
                deadline: None,
                reply_to: None,
                ..typed()
            };
            assert_eq!(work_typed(&c), Verdict::Allow, "{kind:?}");
        }
        let c = BeforeCtx {
            pinned: true,
            ask: None,
            ..typed()
        };
        assert_eq!(work_typed(&c), Verdict::Deny(reason::NO_ASK));
    }

    #[test]
    fn a_handoff_takes_its_deadline_from_due_in_the_header_range() {
        fn h(due: Option<&str>) -> BeforeCtx<'_> {
            BeforeCtx {
                kind: Kind::Handoff,
                deadline: None,
                due,
                ..typed()
            }
        }
        let s = |n: i64| n.to_string();
        let (lo, hi) = (s(TS + DEADLINE_MIN), s(TS + DEADLINE_MAX));
        assert_eq!(work_typed(&h(Some(&lo))), Verdict::Allow);
        assert_eq!(work_typed(&h(Some(&hi))), Verdict::Allow);
        assert_eq!(work_typed(&h(None)), Verdict::Deny(reason::NO_DEADLINE));
        for bad in [
            s(TS + DEADLINE_MIN - 1),
            s(TS + DEADLINE_MAX + 1),
            "soon".into(),
            "".into(),
            "-1".into(),
        ] {
            assert_eq!(work_typed(&h(Some(&bad))), Verdict::Deny(reason::BAD_DEADLINE), "{bad}");
        }
        // a request's due is not its deadline
        let r = BeforeCtx {
            deadline: None,
            due: Some(&lo),
            ..typed()
        };
        assert_eq!(work_typed(&r), Verdict::Deny(reason::NO_DEADLINE));
    }

    #[test]
    fn freeze_holds_everyone_but_a_pinned_sender() {
        let c = BeforeCtx {
            frozen: true,
            ..typed()
        };
        assert_eq!(freeze(&c), Verdict::Hold(reason::BUS_FROZEN));
        assert_eq!(
            freeze(&BeforeCtx {
                pinned: true,
                ..c.clone()
            }),
            Verdict::Allow
        );
        assert_eq!(freeze(&typed()), Verdict::Allow);
        let d = run(&c, &enforce(), &open(), &NoRoles);
        assert_eq!(d.outcome, Outcome::Hold(reason::BUS_FROZEN));
        // warn: delivered, flagged, counted as would_hold
        let d = run(&c, &Modes::default(), &open(), &NoRoles);
        assert_eq!(d.outcome, Outcome::Deliver);
        assert_eq!(d.counters, vec![("would_hold", reason::BUS_FROZEN)]);
    }

    #[test]
    fn a_warn_check_does_not_end_the_chain_and_an_enforce_check_does() {
        // everything wrong at once: not on the list, untyped, role denied, frozen
        let c = BeforeCtx {
            ask: None,
            frozen: true,
            ..typed()
        };
        let roles = Roles(Ok(Verdict::Deny("no_role_record")));
        let d = run(&c, &Modes::default(), &only(&["carol"]), &roles);
        assert_eq!(d.outcome, Outcome::Deliver);
        assert_eq!(
            d.flags,
            vec![
                reason::NOT_A_VALID_SENDER,
                reason::NO_ASK,
                "no_role_record",
                reason::BUS_FROZEN
            ]
        );
        assert_eq!(d.counters.len(), 4);
        // only work_typed enforced: the warn flag before it is kept, nothing after it runs
        let modes = Modes {
            work_typed: Mode::Enforce,
            ..Modes::default()
        };
        let d = run(&c, &modes, &only(&["carol"]), &roles);
        assert_eq!(d.outcome, Outcome::Deny(reason::NO_ASK));
        assert_eq!(d.flags, vec![reason::NOT_A_VALID_SENDER]);
    }

    #[test]
    fn a_message_denied_by_an_enforced_check_is_never_held() {
        let c = BeforeCtx {
            ask: None,
            frozen: true,
            ..typed()
        };
        let d = run(&c, &enforce(), &open(), &NoRoles);
        assert_eq!(d.outcome, Outcome::Deny(reason::NO_ASK));
    }

    #[test]
    fn a_check_that_cannot_read_fails_closed_in_enforce_and_flags_in_warn() {
        for (acl, roles) in [
            (Acl(Err(Unavailable)), Roles(Ok(Verdict::Allow))),
            (open(), Roles(Err(Unavailable))),
        ] {
            let d = run(&typed(), &enforce(), &acl, &roles);
            assert_eq!(d.outcome, Outcome::Deny(reason::CHECK_UNAVAILABLE));
            let d = run(&typed(), &Modes::default(), &acl, &roles);
            assert_eq!(d.outcome, Outcome::Deliver);
            assert_eq!(d.flags, vec![reason::CHECK_UNAVAILABLE]);
        }
    }

    /// Contract §2.1 (v5.2): a token report is exactly eight labels. The keys mean nothing
    /// on another type, and a total that is not digits is left out and flagged.
    #[test]
    fn a_token_report_writes_its_five_labels_and_only_on_type_usage() {
        let report = |t: &'static str, input: &'static str| BeforeCtx {
            kind: Kind::Fyi,
            work_type: Some(t),
            usage: [Some("fable-5.2"), Some(input), Some("20"), Some("0"), Some("7")],
            deadline: None,
            reply_to: None,
            ..typed()
        };
        let (l, bad) = fact_labels(&report(TYPE_USAGE, "1500"));
        assert_eq!(
            l,
            [
                "k-fyi",
                "ask-a-135",
                "type-usage",
                "m-fable-5.2",
                "in-1500",
                "out-20",
                "cr-0",
                "cw-7"
            ]
        );
        assert!(!bad);
        assert_eq!(l.len(), MAX_LABELS);
        // a flag is never silent: the last total gives way and the reader leaves the report out
        let f = with_flags(l, &[reason::NOT_A_VALID_SENDER], MAX_LABELS);
        assert_eq!(&f[6..], ["cr-0", "flag-not_a_valid_sender"]);
        // not a report: the five keys write nothing
        let (l, bad) = fact_labels(&report("review", "1500"));
        assert_eq!(l, ["k-fyi", "ask-a-135", "type-review"]);
        assert!(!bad);
        for wrong in ["", "1e3", "-1", "12 ", "1.5"] {
            let (l, bad) = fact_labels(&report(TYPE_USAGE, wrong));
            assert!(bad, "{wrong:?}");
            assert!(!l.iter().any(|x| x.starts_with("in-")), "{wrong:?}");
            assert!(l.contains(&"out-20".to_string()));
        }
        // a report with a `cell` ref: no ninth fact, `cw-` stays, and the report is flagged
        let c = BeforeCtx {
            cell: Some("1"),
            ..report(TYPE_USAGE, "1500")
        };
        let (l, bad) = fact_labels(&c);
        assert!(bad && l.len() == MAX_LABELS && l[7] == "cw-7");
        assert!(!l.iter().any(|x| x.starts_with("cell-")));
        // a model name that is not label-safe is left out the same way
        let c = BeforeCtx {
            usage: [Some("Fable 5"), Some("1"), Some("1"), Some("1"), Some("1")],
            ..report(TYPE_USAGE, "1")
        };
        let (l, bad) = fact_labels(&c);
        assert!(bad && !l.iter().any(|x| x.starts_with("m-")));
    }

    #[test]
    fn a_deny_label_is_the_flag_of_its_reason_and_always_fits_one_label() {
        for r in [
            reason::NOT_A_VALID_SENDER,
            reason::NO_ASK,
            reason::NO_DEADLINE,
            reason::NO_REPLY_TO,
            reason::BAD_DEADLINE,
            reason::BUS_FROZEN,
            reason::CHECK_UNAVAILABLE,
            reason::BAD_REF,
            "not_role_for_ask",
            "stale_commit_verdict",
            "no_role_record",
        ] {
            assert_eq!(deny_label(r), format!("flag-{r}"));
            assert!(deny_label(r).len() <= MAX_LABEL);
        }
        // too long for one label, or not label-safe: bad_ref, never a cut or odd label
        assert_eq!(deny_label(&"x".repeat(28)), "flag-bad_ref");
        assert_eq!(deny_label(&"x".repeat(27)), format!("flag-{}", "x".repeat(27)));
        for odd in ["", "Upper", "sp ace", "a/b", "é"] {
            assert_eq!(deny_label(odd), "flag-bad_ref", "{odd:?}");
        }
    }

    #[test]
    fn labels_carry_the_record_fields_and_always_fit_the_ledger() {
        let c = BeforeCtx {
            work_type: Some("review"),
            round: Some("2"),
            ..typed()
        };
        let (facts, bad) = fact_labels(&c);
        assert!(!bad);
        assert_eq!(facts, vec!["k-request", "ask-a-135", "type-review", "round-2"]);
        let l = with_flags(facts.clone(), &[reason::NO_REPLY_TO], MAX_LABELS);
        assert_eq!(&l[4..], ["flag-untyped_work_no_reply_to"]);
        // more flags than room: the last label says so, and facts come first
        let many = [
            reason::NOT_A_VALID_SENDER,
            reason::NO_ASK,
            "no_role_record",
            reason::BUS_FROZEN,
            reason::BAD_REF,
        ];
        let l = with_flags(facts.clone(), &many, MAX_LABELS);
        assert_eq!(l.len(), MAX_LABELS);
        assert_eq!(&l[..4], &facts[..]);
        assert_eq!(
            &l[4..],
            [
                "flag-not_a_valid_sender",
                "flag-untyped_work_no_ask",
                "flag-no_role_record",
                "flag-more"
            ]
        );
        // eight facts and one flag: the lowest fact gives way, the flag is not silent
        let eight: Vec<String> = (0..8).map(|i| format!("f{i}")).collect();
        let l = with_flags(eight.clone(), &[reason::NO_ASK], MAX_LABELS);
        assert_eq!(l.len(), MAX_LABELS);
        assert_eq!(l[6], "f6");
        assert_eq!(l[7], "flag-untyped_work_no_ask");
        assert_eq!(with_flags(eight.clone(), &[], MAX_LABELS), eight);
        // a ref that is not label-safe, or too long, is left out and reported
        let long = "x".repeat(200);
        for ask in ["Has Space", "semi;colon", long.as_str()] {
            let c = BeforeCtx {
                ask: Some(ask),
                ..typed()
            };
            assert_eq!(fact_labels(&c), (vec!["k-request".to_string()], true), "{ask}");
        }
        for code in [
            reason::NOT_A_VALID_SENDER,
            reason::NO_ASK,
            reason::NO_DEADLINE,
            reason::NO_REPLY_TO,
            reason::BAD_DEADLINE,
            reason::BUS_FROZEN,
            reason::CHECK_UNAVAILABLE,
            reason::BAD_REF,
            // reserved for cell 2
            "not_role_for_ask",
            "no_role_record",
            "stale_commit_verdict",
            "no_approve_for_commit",
            "no_qa_pass_for_commit",
            "third_round_no_ruling",
        ] {
            assert!("flag-".len() + code.len() <= MAX_LABEL, "{code}");
        }
    }
}
