// SPDX-License-Identifier: AGPL-3.0-only

//! The pure half of the HTTP surface (protocol §13, §15): reading deployment variables into the
//! bus config, and mapping a response code to its HTTP status. It lives outside the wasm-only
//! component so the rules are tested natively; the component calls these for both decisions.
//!
//! Q3-29 (F29): only an unset variable takes its default. Any other read error, or a malformed
//! value, is `config_invalid` (HTTP 500, no `retry_after`), never read as "unset" and never a
//! retryable `store_unavailable`.

use crate::bus::{AuditMode, Config, Response, timer_var};
use ed25519_dalek::SigningKey;
use std::future::Future;

/// A deployment-variable read, as the component sees it. `Undefined` is the one outcome that
/// means "unset"; anything else (an invalid name, a provider failure, other) is a fault.
#[derive(Debug)]
pub enum VarError {
    Undefined,
    Other(String),
}

/// Every variable [`load_config`] reads, in the order it reads them. A test holds the two equal,
/// so a knob added to one and not the other fails natively.
pub const VARS: &[&str] = &[
    "bus_id",
    "bootstrap_pin",
    "ledger_key",
    "bootstrap_entries",
    "auditors",
    "audit_readers",
    "switchers",
    "hook_pinned",
    "checkpoint_key",
    "witness_keys",
    "forward_key",
    "svc_addr_memory",
    "svc_addr_council",
    "call_reads_per_min",
    "call_writes_per_min",
    "call_in_flight",
    "tick_period_s",
    "ack_timer_s",
    "read_timer_s",
    "audit_mode",
    "hold_enabled",
    "topics_enabled",
    "audit_canary",
    "slot",
    "info_token",
];

/// §15 `config_invalid`: the deployment config is invalid or unreadable. Never retryable, so it
/// carries no `retry_after`, and [`status_for`] sends it as 500. The answer names the variable
/// only; the detail goes to the component log, escaped (Q3-12: the caller may be unauthenticated).
pub fn config_invalid(what: &str, detail: impl std::fmt::Display) -> Response {
    eprintln!("config_invalid: {what}: {}", detail.to_string().escape_debug());
    Response::error("config_invalid", what, None)
}

/// A variable the bus cannot run without: unset or unreadable are both `config_invalid`.
pub fn required(name: &str, r: Result<String, VarError>) -> Result<String, Response> {
    match r {
        Ok(v) => Ok(v),
        Err(VarError::Undefined) => Err(config_invalid(name, "not set")),
        Err(VarError::Other(e)) => Err(config_invalid(name, e)),
    }
}

/// An optional variable: only `Undefined` is unset (the empty string). A provider or other error
/// refuses, because reading it as unset would silently change behaviour (an unreadable
/// `audit_mode` must not become `off`, an unreadable `hook_pinned` must not pin nobody).
pub fn optional(name: &str, r: Result<String, VarError>) -> Result<String, Response> {
    match r {
        Ok(v) => Ok(v),
        Err(VarError::Undefined) => Ok(String::new()),
        Err(VarError::Other(e)) => Err(config_invalid(name, e)),
    }
}

/// 32 bytes hex, tolerating the surrounding whitespace a Secret arrives with and nothing else
/// (a key mounted from a file that ends in a newline is the same key; measured on the cluster, P1).
fn key32(name: &str, raw: &str) -> Result<[u8; 32], Response> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(raw.trim(), &mut out).map_err(|_| config_invalid(name, "not 32 bytes hex"))?;
    Ok(out)
}

fn list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

/// The deployment config, read once per request (§13).
pub struct Deployment {
    pub cfg: Config,
    /// The ledger key's seed.
    pub seed: [u8; 32],
    /// `bootstrap_entries`, hex-decoded, in config order. They are verified and ordered before
    /// any is written (Q3-08); their hashes are already `cfg.bootstrap_exempt`.
    pub bootstrap: Vec<Vec<u8>>,
    /// `checkpoint_key` and `witness_keys` as verifier-key strings. The component parses them
    /// (a malformed one is `config_invalid` there) and sets `cfg.checkpoint_key` / `witness_keys`.
    pub checkpoint_key: Vec<String>,
    pub witness_keys: Vec<String>,
    /// A-139 S1/S2: which backend this is, `blue` or `green`; `None` when unset. The swap
    /// driver refuses to swap a backend whose slot is unset.
    pub slot: Option<String>,
    /// Bearer token required on `/v1/info`. `None` when unset or empty, which fails closed.
    pub info_token: Option<zeroize::Zeroizing<String>>,
}

/// Read every variable in [`VARS`] through `read` and build the bus config. Unset optional
/// variables take their documented defaults; anything unreadable or malformed is `config_invalid`.
pub async fn load_config<F, Fut>(read: F) -> Result<Deployment, Response>
where
    F: Fn(&'static str) -> Fut,
    Fut: Future<Output = Result<String, VarError>>,
{
    let bus_id = required("bus_id", read("bus_id").await)?.trim().to_string();
    if bus_id.is_empty() {
        return Err(config_invalid("bus_id", "empty"));
    }
    let pin = key32(
        "bootstrap_pin",
        &required("bootstrap_pin", read("bootstrap_pin").await)?,
    )?;
    let seed = key32("ledger_key", &required("ledger_key", read("ledger_key").await)?)?;
    let mut cfg = Config::new(&bus_id, pin);
    // F-215 D2: the bootstrap entries, hashed as applied: the reconcile's exempt set
    let bootstrap = list(&optional("bootstrap_entries", read("bootstrap_entries").await)?)
        .iter()
        .map(|item| hex::decode(item).map_err(|_| config_invalid("bootstrap_entries", "not hex")))
        .collect::<Result<Vec<_>, _>>()?;
    cfg.bootstrap_exempt = crate::view::entry_hashes(&bootstrap);
    // §10.3: who may read the ledger and submit checkpoints
    cfg.auditors = list(&optional("auditors", read("auditors").await)?);
    // §6.4: who may read audited messages; unset admits nobody
    cfg.audit_readers = list(&optional("audit_readers", read("audit_readers").await)?);
    if let Some(name) = cfg.audit_readers.iter().find(|r| !cfg.auditors.contains(r)) {
        return Err(config_invalid("audit_readers", format!("`{name}` is not an auditor")));
    }
    // A-167: who may quiesce a slot; unset admits nobody
    cfg.switchers = list(&optional("switchers", read("switchers").await)?);
    // A-135 M5: senders the sender check and the freeze never stop, besides the admins
    cfg.hook_pinned = list(&optional("hook_pinned", read("hook_pinned").await)?);
    if let Some(name) = cfg.reserved_auditor() {
        return Err(config_invalid(
            "auditors",
            format!("`{name}` is a reserved name and is never an auditor"),
        ));
    }
    let checkpoint_key = list(&optional("checkpoint_key", read("checkpoint_key").await)?);
    let witness_keys = list(&optional("witness_keys", read("witness_keys").await)?);
    // A-119 contract §12: the forward key and the adaptor addresses are deployment config.
    // A bus without them still answers `call`, with `svc_error`, and forwards nothing.
    let forward = optional("forward_key", read("forward_key").await)?;
    if !forward.trim().is_empty() {
        cfg.forward_key = Some(SigningKey::from_bytes(&key32("forward_key", &forward)?));
    }
    for (service, name) in [("memory", "svc_addr_memory"), ("council", "svc_addr_council")] {
        let address = optional(name, read(name).await)?;
        if !address.trim().is_empty() {
            cfg.services.push((service.to_string(), address.trim().to_string()));
        }
    }
    for (name, limit) in [
        ("call_reads_per_min", &mut cfg.call_reads_per_min),
        ("call_writes_per_min", &mut cfg.call_writes_per_min),
        ("call_in_flight", &mut cfg.call_in_flight),
    ] {
        let v = optional(name, read(name).await)?;
        if !v.trim().is_empty() {
            *limit = v.trim().parse().map_err(|_| config_invalid(name, "not a number"))?;
        }
    }
    // A-135 M4/M5: the housekeeping period and the two timers, in seconds
    for (name, timer) in [
        ("tick_period_s", &mut cfg.tick_period_s),
        ("ack_timer_s", &mut cfg.ack_timer_s),
        ("read_timer_s", &mut cfg.read_timer_s),
    ] {
        let v = optional(name, read(name).await)?;
        if !v.trim().is_empty() {
            *timer = v
                .trim()
                .parse()
                .map_err(|_| format!("{name}: not a number"))
                .and_then(|n| timer_var(name, n))
                .map_err(|e| config_invalid(name, e))?;
        }
    }
    // §6.4: unset is `off`; anything unknown refuses rather than guess
    cfg.audit_mode = AuditMode::from_config(&optional("audit_mode", read("audit_mode").await)?)?;
    // §8.5 F4 cutover gate: `hold` answers `not_implemented` until this is `true`. It is flipped
    // in deployment config last, after every ledger verifier reads v5.3 (contract v5.3 note);
    // unset is `false`, anything else refuses to start rather than guess
    cfg.hold_enabled = match optional("hold_enabled", read("hold_enabled").await)?.trim() {
        "" | "false" => false,
        "true" => true,
        other => {
            return Err(config_invalid(
                "hold_enabled",
                format!("{other:?} is not true or false"),
            ));
        }
    };
    // A-304: `topic_op` answers `not_implemented` until this is `true`; read as `hold_enabled` is
    cfg.topics_enabled = match optional("topics_enabled", read("topics_enabled").await)?.trim() {
        "" | "false" => false,
        "true" => true,
        other => {
            return Err(config_invalid(
                "topics_enabled",
                format!("{other:?} is not true or false"),
            ));
        }
    };
    // §6.4: the agents whose signers frame while `audit_mode = accept`; comma-separated
    cfg.audit_canary = list(&optional("audit_canary", read("audit_canary").await)?)
        .into_iter()
        .collect();
    // A-139 S1: unset is `None`; anything but blue or green refuses rather than guess a slot
    let slot = match optional("slot", read("slot").await)?.trim() {
        "" => None,
        s @ ("blue" | "green") => Some(s.to_string()),
        other => return Err(config_invalid("slot", format!("{other:?} is not blue or green"))),
    };
    cfg.slot = slot.as_deref().and_then(crate::quiesce::Slot::parse);
    // C1: `/v1/info` bearer token; unset or empty fails closed (no unauthenticated caller passes)
    let raw_info_token = optional("info_token", read("info_token").await)?;
    let trimmed_info_token = raw_info_token.trim();
    let info_token = if trimmed_info_token.is_empty() {
        None
    } else {
        if trimmed_info_token.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(config_invalid("info_token", "contains whitespace"));
        }
        Some(zeroize::Zeroizing::new(trimmed_info_token.to_string()))
    };
    Ok(Deployment {
        cfg,
        seed,
        bootstrap,
        checkpoint_key,
        witness_keys,
        slot,
        info_token,
    })
}

/// Validate `Content-Length` before reading a request body: refuse duplicate headers (`400`) and
/// unreadable or over-ceiling lengths (`413`).
pub fn check_content_length(
    headers: &http::HeaderMap,
    ceiling: u64,
) -> Result<Option<u64>, (http::StatusCode, Response)> {
    let mut iter = headers.get_all(http::header::CONTENT_LENGTH).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err((
            http::StatusCode::BAD_REQUEST,
            Response::error("bad_header", "content-length", None),
        ));
    }
    let n = first.to_str().ok().and_then(|v| v.trim().parse::<u64>().ok());
    match n {
        Some(n) if n <= ceiling => Ok(Some(n)),
        _ => Err((
            http::StatusCode::PAYLOAD_TOO_LARGE,
            Response::error("body_too_large", "request", None),
        )),
    }
}

/// §13: the HTTP status for a response. Only 429 and 503 carry `retry_after`.
pub fn status_for(r: &Response) -> u16 {
    match r.code().as_deref() {
        Some("store_unavailable") | Some("store_warming") => 503,
        Some("rate_limited") => 429,
        Some("body_too_large") => 413,
        Some("config_invalid") => 500,
        _ => 200,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    fn block_on<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    const HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const FWD: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const BASE: &[(&str, &str)] = &[("bus_id", "b"), ("bootstrap_pin", HEX), ("ledger_key", HEX)];
    /// Every knob set to a value other than its default (a Secret's trailing newline included).
    const ALL: &[(&str, &str)] = &[
        ("bus_id", " b\n"),
        (
            "bootstrap_pin",
            "1111111111111111111111111111111111111111111111111111111111111111\n",
        ),
        ("ledger_key", HEX),
        ("bootstrap_entries", "a1b2, c3d4"),
        ("auditors", "carol, dave"),
        ("audit_readers", "carol"),
        ("switchers", "switch"),
        ("hook_pinned", "hook-owner"),
        ("checkpoint_key", "ck+0000+key"),
        ("witness_keys", "w1+0000+key, w2+0000+key"),
        ("forward_key", FWD),
        ("svc_addr_memory", " http://memory:80 "),
        ("svc_addr_council", "http://council:80"),
        ("call_reads_per_min", "7"),
        ("call_writes_per_min", "8"),
        ("call_in_flight", "9"),
        ("tick_period_s", "0"),
        ("ack_timer_s", "61"),
        ("read_timer_s", "62"),
        ("audit_mode", "off"),
        ("hold_enabled", "true"),
        ("topics_enabled", "true"),
        ("audit_canary", "erin, frank"),
        ("slot", "blue"),
        ("info_token", "info-secret-token\n"),
    ];

    /// A fake variable reader over `set`: `broken` names fail as a provider error, the rest are
    /// unset. Every name asked for is recorded in `seen`.
    fn reader<'a>(
        set: &'a [(&'static str, &'static str)],
        broken: &'a [&'static str],
        seen: &'a RefCell<Vec<&'static str>>,
    ) -> impl Fn(&'static str) -> std::future::Ready<Result<String, VarError>> + 'a {
        move |name| {
            seen.borrow_mut().push(name);
            std::future::ready(if broken.contains(&name) {
                Err(VarError::Other("provider: vault unreachable".into()))
            } else {
                set.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| Ok(v.to_string()))
                    .unwrap_or(Err(VarError::Undefined))
            })
        }
    }

    fn refused(r: Result<Deployment, Response>, why: &str) -> Response {
        let e = r.err().unwrap_or_else(|| panic!("{why}: must not load"));
        assert_eq!(e.code().as_deref(), Some("config_invalid"), "{why}");
        assert_eq!(status_for(&e), 500, "{why}");
        e
    }

    /// Q3-29: every knob B7 reads still loads through load_config, and load_config reads
    /// exactly [`VARS`], in order (a knob added to the component and not here fails).
    #[test]
    fn every_knob_loads_and_load_config_reads_exactly_vars() {
        let seen = RefCell::new(vec![]);
        let d = block_on(load_config(reader(ALL, &[], &seen))).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(*seen.borrow(), VARS, "load_config and VARS differ");
        assert_eq!(
            ALL.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            VARS,
            "the test sets every var"
        );
        let c = &d.cfg;
        assert_eq!(c.bus_id, "b");
        assert_eq!(c.bootstrap_pin, [0x11; 32]);
        assert_eq!(d.seed, [0x11; 32]);
        assert_eq!(d.bootstrap, vec![vec![0xa1, 0xb2], vec![0xc3, 0xd4]]);
        assert_eq!(c.bootstrap_exempt, crate::view::entry_hashes(&d.bootstrap));
        assert_eq!(c.bootstrap_exempt.len(), 2);
        assert_eq!(c.auditors, ["carol", "dave"]);
        assert_eq!(c.switchers, ["switch"]);
        assert_eq!(c.hook_pinned, ["hook-owner"]);
        assert_eq!(d.checkpoint_key, ["ck+0000+key"]);
        assert_eq!(d.witness_keys, ["w1+0000+key", "w2+0000+key"]);
        let fwd = c.forward_key.as_ref().expect("forward_key");
        assert_eq!(fwd.to_bytes(), [0x22; 32]);
        assert_eq!(
            c.services,
            [
                ("memory".to_string(), "http://memory:80".to_string()),
                ("council".to_string(), "http://council:80".to_string())
            ]
        );
        assert_eq!(
            (c.call_reads_per_min, c.call_writes_per_min, c.call_in_flight),
            (7, 8, 9)
        );
        assert_eq!((c.tick_period_s, c.ack_timer_s, c.read_timer_s), (0, 61, 62));
        assert!(matches!(c.audit_mode, AuditMode::Off));
        assert!(c.hold_enabled, "the F4 cutover gate loads");
        assert!(c.topics_enabled, "the topics switch loads");
        assert_eq!(
            c.audit_canary.iter().map(String::as_str).collect::<Vec<_>>(),
            ["erin", "frank"]
        );
        assert_eq!(d.info_token.as_deref().map(String::as_str), Some("info-secret-token"));
    }

    /// Unset optionals take the defaults of [`Config::new`].
    #[test]
    fn unset_optionals_take_the_defaults() {
        let seen = RefCell::new(vec![]);
        let d = block_on(load_config(reader(BASE, &[], &seen))).unwrap_or_else(|e| panic!("{e:?}"));
        let want = Config::new("b", [0x11; 32]);
        let c = &d.cfg;
        assert!(d.bootstrap.is_empty() && c.bootstrap_exempt.is_empty());
        assert!(c.auditors.is_empty() && c.hook_pinned.is_empty() && c.audit_canary.is_empty());
        assert!(d.checkpoint_key.is_empty() && d.witness_keys.is_empty());
        assert!(c.forward_key.is_none() && c.services.is_empty());
        assert_eq!(
            (c.call_reads_per_min, c.call_writes_per_min, c.call_in_flight),
            (want.call_reads_per_min, want.call_writes_per_min, want.call_in_flight)
        );
        assert_eq!(
            (c.tick_period_s, c.ack_timer_s, c.read_timer_s),
            (want.tick_period_s, want.ack_timer_s, want.read_timer_s)
        );
        assert!(matches!(c.audit_mode, AuditMode::Off));
        assert!(!c.topics_enabled, "unset topics_enabled is off");
        assert!(d.info_token.is_none(), "unset info_token fails closed");
    }

    /// A-139 S1: `slot` is blue, green or unset; anything else refuses (500) rather than guess.
    #[test]
    fn slot_is_blue_green_or_unset() {
        let seen = RefCell::new(vec![]);
        let d = block_on(load_config(reader(BASE, &[], &seen))).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(d.slot, None, "unset");
        for (v, want) in [("blue", "blue"), (" green\n", "green")] {
            let mut set = BASE.to_vec();
            set.push(("slot", v));
            let d = block_on(load_config(reader(&set, &[], &seen))).unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(d.slot.as_deref(), Some(want), "{v:?}");
        }
        for v in ["red", "Blue", "blue,green"] {
            let mut set = BASE.to_vec();
            set.push(("slot", v));
            refused(block_on(load_config(reader(&set, &[], &seen))), "slot");
        }
    }

    /// F29: an unreadable variable, required or optional, is `config_invalid` (500, no
    /// `retry_after`), never read as unset. The answer names the variable and carries no
    /// provider text (Q3-12).
    #[test]
    fn every_unreadable_variable_refuses_as_config_invalid() {
        for &name in VARS {
            let seen = RefCell::new(vec![]);
            let e = refused(block_on(load_config(reader(ALL, &[name], &seen))), name);
            let shown = format!("{e:?}");
            assert!(
                !shown.contains("vault"),
                "{name}: provider text reached the answer: {shown}"
            );
        }
        let seen = RefCell::new(vec![]);
        for name in ["bus_id", "bootstrap_pin", "ledger_key"] {
            let set: Vec<_> = BASE.iter().copied().filter(|(k, _)| *k != name).collect();
            refused(block_on(load_config(reader(&set, &[], &seen))), name);
        }
    }

    /// A malformed value refuses too.
    #[test]
    fn malformed_values_refuse() {
        for (name, bad) in [
            ("bus_id", "   \n"),
            ("bootstrap_pin", "11"),
            ("ledger_key", "zz"),
            ("bootstrap_entries", "a1, zz"),
            ("auditors", "audit-reader"),
            ("forward_key", "1234"),
            ("call_in_flight", "-1"),
            ("ack_timer_s", "59"),
            ("tick_period_s", "x"),
            ("audit_readers", "erin"),
            ("audit_mode", "of"),
            ("topics_enabled", "1"),
            ("info_token", "has space"),
        ] {
            let set: Vec<_> = ALL.iter().map(|&(k, v)| (k, if k == name { bad } else { v })).collect();
            let seen = RefCell::new(vec![]);
            refused(
                block_on(load_config(reader(&set, &[], &seen))),
                &format!("{name}={bad}"),
            );
        }
    }

    #[test]
    fn config_invalid_is_500_and_never_retryable() {
        let r = config_invalid("witness_keys", "bad key");
        assert_eq!(r.code().as_deref(), Some("config_invalid"));
        assert_eq!(status_for(&r), 500, "config_invalid is not a 503 / store fault");
        assert_eq!(status_for(&Response::error("store_unavailable", "x", Some(1))), 503);
        assert_eq!(status_for(&Response::error("rate_limited", "x", Some(1))), 429);
        assert_eq!(status_for(&Response::error("body_too_large", "x", None)), 413);
    }

    #[test]
    fn content_length_rejects_duplicates_unreadable_and_oversized() {
        let mut h = http::HeaderMap::new();
        assert_eq!(check_content_length(&h, 64).unwrap(), None);

        h.insert(http::header::CONTENT_LENGTH, "64".parse().unwrap());
        assert_eq!(check_content_length(&h, 64).unwrap(), Some(64));

        h.insert(http::header::CONTENT_LENGTH, "65".parse().unwrap());
        let (status, r) = check_content_length(&h, 64).unwrap_err();
        assert_eq!(status, http::StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(r.code().as_deref(), Some("body_too_large"));

        h.insert(http::header::CONTENT_LENGTH, "not-a-number".parse().unwrap());
        let (status, r) = check_content_length(&h, 64).unwrap_err();
        assert_eq!(status, http::StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(r.code().as_deref(), Some("body_too_large"));

        let mut dup = http::HeaderMap::new();
        dup.append(http::header::CONTENT_LENGTH, "10".parse().unwrap());
        dup.append(http::header::CONTENT_LENGTH, "10".parse().unwrap());
        let (status, r) = check_content_length(&dup, 64).unwrap_err();
        assert_eq!(status, http::StatusCode::BAD_REQUEST);
        assert_eq!(r.code().as_deref(), Some("bad_header"));
    }
}
