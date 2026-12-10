// SPDX-License-Identifier: AGPL-3.0-only

//! Request validation (protocol §7.4), the parts that are a pure function of the bytes, a
//! registry snapshot and the clock: steps 2–4 ([`authenticate`]) and the time part of step 5
//! ([`time_window`]). The bus calls them in that order, does the one nonce write in between
//! (`QueueStore::nonce_once`), then the op-specific checks (§7.4 steps 6–8). The signer can run
//! the same functions against its own registry view (§9.6) to predict the bus's verdict.
//!
//! Every rejection says whether the caller was authenticated at that point (§7.4: steps 1–4
//! are counters plus `deny_summary`, step 5 onwards are individual `deny` entries) and what
//! sender name the request *claimed* (recorded as `claimed`, never as `actor`).

use crate::request::Request;
use crate::{Error, id};
use plasma_core_crypto::sign;

/// ±60 s request window (§7.2) and the `store_warming` margin (§7.2).
pub const TS_WINDOW_S: i64 = 60;
pub const WARMING_MARGIN_S: i64 = 60;
/// How long the bus keeps an accepted `(snd, nonce)` (§7.2, Q2-06). The window is inclusive
/// on both sides, so a request accepted at `now = ts - 60` is still acceptable at `ts + 60`,
/// 120 s later; stores purge `expires <= now`, so the TTL must be one more than twice the window.
pub const NONCE_TTL_MIN_S: i64 = 2 * TS_WINDOW_S + 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Sig,
    Kem,
}

/// What the validator needs to know about a kid (from the verified registry chain, §9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub owner: String,
    pub kind: KeyKind,
    /// COSE alg bound to the kid in the registry (§4): −8 for Ed25519.
    pub alg: i64,
    /// Ed25519 public key bytes for a signing kid.
    pub pk: [u8; 32],
    pub valid_from: i64,
    pub retired_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityStatus {
    Active,
    Suspended,
    Frozen,
    Revoked,
    Unknown,
}

/// A snapshot of registry state (design D1). Built by the bus from the entry log, or by a
/// signer from its monotonic view (§9.6).
pub trait RegistryView {
    fn key(&self, kid: &[u8; 16]) -> Option<KeyInfo>;
    fn status(&self, identity: &str) -> IdentityStatus;
}

/// A rejection with the facts the ledger and counters need (§7.4, §10.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    /// A §15 code.
    pub code: &'static str,
    /// Names a field or a reason, never a value.
    pub detail: String,
    /// False for steps 1–4 (counted, `deny_summary`); true from step 5 (an individual entry).
    pub authenticated: bool,
    /// The `snd` the request claimed, when it could be read.
    pub claimed: Option<String>,
    /// The key id the request named, when it parsed far enough to have one. Like `claimed` it
    /// is the sender's word: it correlates refusals and never identifies anyone (§10.1).
    pub claimed_kid: Option<[u8; 16]>,
    /// `true` when the code is a `security` entry (§15): `forged_sender`.
    pub security: bool,
}

impl Reject {
    fn new(code: &'static str, detail: impl Into<String>, authenticated: bool, claimed: Option<String>) -> Reject {
        Reject {
            code,
            detail: detail.into(),
            authenticated,
            claimed,
            claimed_kid: None,
            security: code == "forged_sender",
        }
    }
}

/// Steps 2–4 passed: the request is well-formed and was signed by `kid`, which `caller` owns.
#[derive(Debug)]
pub struct Authenticated<'a> {
    pub request: Request,
    pub sign1: sign::Sign1<'a>,
    pub caller: String,
    pub kid: [u8; 16],
    /// SHA-256 of the signed request bytes (the ledger's `ref` for ledgered ops, §10.1).
    pub request_hash: [u8; 32],
}

fn proto_code(e: &Error) -> &'static str {
    e.code()
}

/// §7.4 steps 2–4 over the signed request bytes.
///
/// 2. strict CBOR and protected-header rules (`bad_cbor`, `bad_header`, `bad_alg`), the content
///    type, and the payload's structure (`Request::decode`);
/// 3. the kid is known and is a signing key valid at the request `ts`; the identity's status
///    allows requests (`unknown_kid`, `key_retired`, `key_revoked`, `identity_*`);
/// 4. the signature under the `req` domain string and the §4 Ed25519 rule (`bad_signature`);
///    `snd` owns the kid (`forged_sender`).
pub fn authenticate<'a>(bytes: &'a [u8], view: &dyn RegistryView, bus_id: &str) -> Result<Authenticated<'a>, Reject> {
    authenticate_svc(bytes, view, bus_id, false)
}

/// As [`authenticate`], with the service switch stated (A-119 contract §3): with `svc_on` false
/// the ops `call` and `options` are unknown ops, refused in step 2 like any other unknown name.
pub fn authenticate_svc<'a>(
    bytes: &'a [u8],
    view: &dyn RegistryView,
    bus_id: &str,
    svc_on: bool,
) -> Result<Authenticated<'a>, Reject> {
    if !id::valid_id(bus_id) {
        return Err(Reject::new("bad_header", "bus id", false, None));
    }
    // step 2
    let (sign1, _) = sign::parse(bytes).map_err(|e| {
        let e: Error = e.into();
        Reject::new(proto_code(&e), e.to_string(), false, None)
    })?;
    let kid = sign1.kid;
    authenticate_parsed(bytes, sign1, view, bus_id, svc_on).map_err(|r| Reject {
        claimed_kid: Some(kid),
        ..r
    })
}

/// Steps 2–4 once the COSE_Sign1 has parsed, so every rejection from here on can name the kid.
fn authenticate_parsed<'a>(
    bytes: &'a [u8],
    sign1: sign::Sign1<'a>,
    view: &dyn RegistryView,
    bus_id: &str,
    svc_on: bool,
) -> Result<Authenticated<'a>, Reject> {
    if sign1.content_type != sign::content_type("req") {
        return Err(Reject::new("bad_header", "content type", false, None));
    }
    let request = Request::decode_gated(sign1.payload, svc_on)
        .map_err(|e| Reject::new(proto_code(&e), e.to_string(), false, None))?;
    let claimed = Some(request.snd.clone());
    // step 3
    let key = view
        .key(&sign1.kid)
        .ok_or_else(|| Reject::new("unknown_kid", "kid", false, claimed.clone()))?;
    if key.kind != KeyKind::Sig || key.alg != sign::ALG_EDDSA {
        return Err(Reject::new(
            "bad_alg",
            "kid is not an EdDSA signing key",
            false,
            claimed,
        ));
    }
    match view.status(&key.owner) {
        IdentityStatus::Active => {}
        IdentityStatus::Suspended => return Err(Reject::new("identity_suspended", "status", false, claimed)),
        IdentityStatus::Frozen => return Err(Reject::new("identity_frozen", "status", false, claimed)),
        IdentityStatus::Revoked => return Err(Reject::new("identity_revoked", "status", false, claimed)),
        IdentityStatus::Unknown => return Err(Reject::new("unknown_kid", "owner unknown", false, claimed)),
    }
    let ts = request.ts;
    if ts < key.valid_from {
        return Err(Reject::new("unknown_kid", "kid not yet valid at ts", false, claimed));
    }
    // A revoked kid authenticates nothing, whatever `ts` says: the caller chooses `ts`, and a
    // thief would backdate it inside the freshness window (A-119 F1, §7.4 step 3).
    if key.revoked_at.is_some() {
        return Err(Reject::new("key_revoked", "kid revoked", false, claimed));
    }
    if key.retired_at.is_some_and(|t| ts >= t) {
        return Err(Reject::new("key_retired", "kid retired at ts", false, claimed));
    }
    // step 4
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&key.pk)
        .map_err(|_| Reject::new("bad_signature", "registry key bytes", false, claimed.clone()))?;
    let aad = plasma_core_crypto::domain(bus_id, crate::request::request_purpose(request.op()));
    sign::verify(&sign1, &vk, &aad).map_err(|_| Reject::new("bad_signature", "signature", false, claimed.clone()))?;
    if request.snd != key.owner {
        return Err(Reject::new(
            "forged_sender",
            "snd is not the kid's owner",
            false,
            claimed,
        ));
    }
    let request_hash = plasma_core_crypto::sha256(bytes);
    Ok(Authenticated {
        caller: key.owner.clone(),
        kid: sign1.kid,
        request,
        sign1,
        request_hash,
    })
}

/// §7.4 step 5, the time part: `ts` within ±60 s of the bus clock (`stale_ts`), and the nonce
/// store warm (`store_warming`, with `retry_after`). The caller then does `nonce_once`
/// (`nonce_reused`) and the attestation check (`att_*`).
pub fn time_window(auth: &Authenticated<'_>, now: i64, store_epoch: i64) -> Result<(), Reject> {
    let ts = auth.request.ts;
    let claimed = Some(auth.caller.clone());
    if (ts - now).abs() > TS_WINDOW_S {
        return Err(Reject::new("stale_ts", "ts outside the window", true, claimed));
    }
    if ts < store_epoch + WARMING_MARGIN_S {
        let mut r = Reject::new("store_warming", "nonce store warming", true, claimed);
        r.detail = format!("retry_after={}", (store_epoch + WARMING_MARGIN_S - ts).max(1));
        return Err(r);
    }
    Ok(())
}

/// `retry_after` seconds for a `store_warming` rejection (§13 `error.retry_after`).
pub fn retry_after(now: i64, store_epoch: i64) -> u64 {
    (store_epoch + WARMING_MARGIN_S - now).max(1) as u64
}

/// A simple in-memory view for tests, vectors and the single-box example.
#[derive(Debug, Default, Clone)]
pub struct StaticView {
    pub keys: Vec<([u8; 16], KeyInfo)>,
    pub identities: Vec<(String, IdentityStatus)>,
}

impl StaticView {
    /// Change an identity's status (the bus freezes on a fork, §8.6). The log-backed view of
    /// M2 step 5 does this through a registry entry; the static view does it in place.
    pub fn set_status(&mut self, identity: &str, status: IdentityStatus) {
        match self.identities.iter_mut().find(|(i, _)| i == identity) {
            Some(e) => e.1 = status,
            None => self.identities.push((identity.to_string(), status)),
        }
    }
}

impl RegistryView for StaticView {
    fn key(&self, kid: &[u8; 16]) -> Option<KeyInfo> {
        self.keys.iter().find(|(k, _)| k == kid).map(|(_, i)| i.clone())
    }
    fn status(&self, identity: &str) -> IdentityStatus {
        self.identities
            .iter()
            .find(|(i, _)| i == identity)
            .map(|(_, s)| *s)
            .unwrap_or(IdentityStatus::Unknown)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_code_used_here_is_in_the_spec() {
        let spec = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/protocol.md")).unwrap();
        for c in [
            "bad_cbor",
            "bad_header",
            "bad_alg",
            "unknown_kid",
            "key_retired",
            "key_revoked",
            "identity_suspended",
            "identity_frozen",
            "identity_revoked",
            "bad_signature",
            "forged_sender",
            "stale_ts",
            "store_warming",
        ] {
            assert!(spec.contains(&format!("`{c}`")), "{c} missing from §15");
        }
    }
}
