// SPDX-License-Identifier: AGPL-3.0-only

//! One JWT per bus identity, verified on every request before the body is parsed.
//!
//! There is no anonymous path and no flag that turns this off: this socket is the only guard on a
//! bus's whole store, and a shared token would make the server's audit line worthless (A-092). The
//! signature is Ed25519 — the primitive the protocol already uses — and the verifier is
//! `ed25519-dalek`, as everywhere else in plasma-core.
//!
//! The token is a compact JWS: `base64url(header).base64url(claims).base64url(signature)`, with
//! `alg` exactly `EdDSA`. `sub` names the bus identity, and the public key for that identity comes
//! from the server's key file — so an identity we were not told about cannot authenticate even
//! with a well-formed token. `aud` must name this database's instance (below), which stops a
//! token minted for one bus — or for an earlier lineage of this one — from opening it.
//!
//! Unknown *claims* are allowed (an issuer may add its own), unknown *header* fields are not: a
//! header field we ignore could be one that changes what the signature covers.
//!
//! `aud` names this database's *instance* — `<database>@<instance>/<epoch>` — and not merely its
//! name, so a token minted against a file that has since been replaced by a restored snapshot (a
//! different lineage wearing the same name) is refused rather than honoured (B6). The audience is
//! therefore not known until the database is open, which is why it is a parameter of `verify` and
//! not a field of `Keys`: the key file is read *after* the database and is re-read on `SIGHUP`,
//! while the audience is fixed for the life of the process.
//!
//! `cap` carries the token's grants explicitly (D48): there is no wildcard, no default and no
//! role the server could later widen behind an already-issued token. An absent, empty or
//! unintelligible `cap` refuses the token, because a token whose power cannot be bounded is the
//! master key this claim exists to retire. `exp` is bounded too — a token good for longer than
//! ninety days is a key with an expiry field.

use crate::sql::Grant;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// Tolerance for a skewed clock on the issuer's side, applied to `nbf` and `iat`.
const SKEW_SECS: i64 = 30;

/// The longest `exp` this server will honour, measured from now. Revocation is a line removed from
/// the identities file and a `SIGHUP` until `kid` and a key set land (D37), so a token's own
/// expiry is the only bound that does not need an operator to notice it. Public because
/// `mint-token` refuses to mint past it: a tool that can produce a token the door will not open is
/// a tool that teaches the operator to distrust the door.
pub const MAX_LIFETIME_SECS: i64 = 90 * 24 * 60 * 60;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("no bearer token")]
    Missing,
    #[error("malformed token")]
    Malformed,
    #[error("unsupported algorithm")]
    Algorithm,
    #[error("unknown identity")]
    UnknownIdentity,
    #[error("bad signature")]
    Signature,
    #[error("token is for another database")]
    Audience,
    #[error("token has expired")]
    Expired,
    #[error("token is not valid yet")]
    TooEarly,
    #[error("token lifetime is over the maximum")]
    Lifetime,
    #[error("token carries no usable capabilities")]
    NoCapabilities,
    #[error("key file: {0}")]
    Keys(String),
}

/// What the request proved: which bus identity sent it.
///
/// Identity alone owns a baton — a stream is resumed only by the identity that opened it — so this
/// stays a bare name and compares as one. What that identity may *do* travels beside it in
/// [`Authenticated`], because two tokens for the same identity can carry different grants and the
/// stream table has no business noticing the difference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity(pub String);

/// A verified token: who sent the request, and what this token permits.
#[derive(Debug, Clone)]
pub struct Authenticated {
    pub identity: Identity,
    /// The `cap` claim, parsed. Never empty — an empty `cap` refuses the token.
    pub grants: Vec<Grant>,
    /// The `slot` claim: `blue` or `green`. A-167 store fence (docs/design/a167-store-fence.md).
    pub slot: Option<String>,
}

impl Authenticated {
    /// The first grant in `needed` that this token does not hold, or `None` when it holds them
    /// all. The first and not the set: the refusal names one grant, so gathering the rest would be
    /// work whose only product is a longer error message.
    pub fn missing<'g>(&self, needed: &'g [Grant]) -> Option<&'g Grant> {
        needed.iter().find(|g| !self.grants.contains(g))
    }
}

/// The public key of every identity allowed to use this store, one key each.
pub struct Keys {
    keys: BTreeMap<String, VerifyingKey>,
}

impl Keys {
    /// Load `identity <64 hex characters of Ed25519 public key>` lines; `#` starts a comment.
    ///
    /// A duplicate identity is an error rather than a last-one-wins: two keys for one identity is
    /// either a mistake or an attempt to add one, and neither should start the server.
    pub fn load(path: &Path) -> Result<Keys, AuthError> {
        let text = std::fs::read_to_string(path).map_err(|e| AuthError::Keys(format!("{}: {e}", path.display())))?;
        let mut keys = BTreeMap::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (Some(id), Some(hexkey), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(AuthError::Keys(format!(
                    "{}:{}: expected `identity <64 hex>`",
                    path.display(),
                    n + 1
                )));
            };
            let raw: [u8; 32] = hex::decode(hexkey)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| {
                    AuthError::Keys(format!("{}:{}: the key must be 32 bytes as hex", path.display(), n + 1))
                })?;
            let key = VerifyingKey::from_bytes(&raw)
                .map_err(|_| AuthError::Keys(format!("{}:{}: not an Ed25519 public key", path.display(), n + 1)))?;
            if keys.insert(id.to_string(), key).is_some() {
                return Err(AuthError::Keys(format!(
                    "{}:{}: a second key for identity {id}",
                    path.display(),
                    n + 1
                )));
            }
        }
        if keys.is_empty() {
            return Err(AuthError::Keys(format!("{}: no identities", path.display())));
        }
        Ok(Keys { keys })
    }

    /// For tests and for a server built in process.
    pub fn from_pairs(pairs: &[(&str, VerifyingKey)]) -> Keys {
        Keys {
            keys: pairs.iter().map(|(id, k)| ((*id).to_string(), *k)).collect(),
        }
    }

    pub fn identities(&self) -> usize {
        self.keys.len()
    }

    /// Verify an `Authorization` header value and return the identity it proves.
    pub fn verify_header(&self, header: Option<&str>, now: i64, audience: &str) -> Result<Authenticated, AuthError> {
        let value = header.ok_or(AuthError::Missing)?;
        let token = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
            .ok_or(AuthError::Missing)?
            .trim();
        if token.is_empty() {
            return Err(AuthError::Missing);
        }
        self.verify(token, now, audience)
    }

    pub fn verify(&self, token: &str, now: i64, audience: &str) -> Result<Authenticated, AuthError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Header {
            alg: String,
            #[serde(default)]
            #[allow(dead_code)]
            typ: Option<String>,
            #[serde(default)]
            #[allow(dead_code)]
            kid: Option<String>,
        }
        #[derive(Deserialize)]
        struct Claims {
            sub: String,
            aud: String,
            exp: i64,
            #[serde(default)]
            cap: Option<Vec<String>>,
            #[serde(default)]
            nbf: Option<i64>,
            #[serde(default)]
            iat: Option<i64>,
            #[serde(default)]
            slot: Option<String>,
        }

        let mut parts = token.split('.');
        let (Some(h64), Some(c64), Some(s64), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(AuthError::Malformed);
        };
        let header: Header = serde_json::from_slice(&crate::b64url_decode(h64)?).map_err(|_| AuthError::Malformed)?;
        if header.alg != "EdDSA" {
            return Err(AuthError::Algorithm);
        }
        let claims: Claims = serde_json::from_slice(&crate::b64url_decode(c64)?).map_err(|_| AuthError::Malformed)?;
        let sig_bytes: [u8; 64] = crate::b64url_decode(s64)?
            .try_into()
            .map_err(|_| AuthError::Malformed)?;

        // The key is chosen by the *claimed* identity, so a signature failure is the only thing
        // that separates a real token from a forged one. Everything else is checked after it.
        let key = self.keys.get(&claims.sub).ok_or(AuthError::UnknownIdentity)?;
        let signed = format!("{h64}.{c64}");
        key.verify_strict(signed.as_bytes(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| AuthError::Signature)?;

        if claims.aud != audience {
            return Err(AuthError::Audience);
        }
        if claims.exp <= now {
            return Err(AuthError::Expired);
        }
        if claims.exp > now + MAX_LIFETIME_SECS {
            return Err(AuthError::Lifetime);
        }
        if let Some(nbf) = claims.nbf
            && nbf > now + SKEW_SECS
        {
            return Err(AuthError::TooEarly);
        }
        if let Some(iat) = claims.iat
            && iat > now + SKEW_SECS
        {
            return Err(AuthError::TooEarly);
        }

        // The grammar is checked last, after the signature and the times: a forged or stale token
        // never reaches it. The order of these checks is the order of their cost to an attacker,
        // not the order the claims happen to be written in.
        let listed = claims.cap.unwrap_or_default();
        if listed.is_empty() {
            return Err(AuthError::NoCapabilities);
        }
        let mut grants = Vec::with_capacity(listed.len());
        for entry in &listed {
            // One entry we cannot read refuses the whole token rather than being dropped from the
            // set. A token that keeps working with a typo in its grants is a token whose actual
            // power nobody can read off its claims — and the typo is as likely to be `payload:*`
            // as a slip of the keyboard.
            grants.push(Grant::parse(entry).ok_or(AuthError::NoCapabilities)?);
        }
        // a slot we cannot read refuses the token, as a grant we cannot read does
        if claims.slot.as_deref().is_some_and(|s| s != "blue" && s != "green") {
            return Err(AuthError::Malformed);
        }
        Ok(Authenticated {
            identity: Identity(claims.sub),
            grants,
            slot: claims.slot,
        })
    }
}
