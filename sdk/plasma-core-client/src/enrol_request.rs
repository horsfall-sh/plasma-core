// SPDX-License-Identifier: AGPL-3.0-only

//! The enrol-request file: the subject's half of an enrol entry, on disk (client-api §4.3;
//! the entry itself is protocol §9.2).
//!
//! `plasma-core-sidecar enrol request` writes it; the admin-side tool that signs the entry reads it.
//! Both sides live in one place because two hand-written CBOR maps in two crates are two
//! chances for a field name to drift, and the file is the whole hand-off: everything in it is
//! public, and the seeds that back it never leave the subject's host.
//!
//! It is **not** protocol. The bus never sees this file — it sees the signed §9.2 entry built
//! from it — so the shape lives here rather than in `plasma-core-proto`, and [`EnrolRequest::check`]
//! is what stands between a file somebody handed you and a signature over it.

use ciborium::Value;
use plasma_core_crypto::canonical;
use plasma_core_proto::registry::{self, SUBJECT_ADMINS, kid_of};

/// The only version this crate writes or reads.
pub const VERSION: u64 = 1;

/// How far ahead of the admin's clock a request's `ts` may be and still be signed. A subject's
/// clock is its own; a request from the future is a clock to fix, not an entry to date.
pub const FUTURE_SLACK: i64 = 300;

/// Why a request file cannot be used. Every message names the field, and where two values
/// disagree it names both: the caller is about to sign, and "invalid" is not enough to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    /// Not the deterministic CBOR encoding of a map of the expected shape.
    Codec(String),
    /// A field is missing, the wrong type, or disagrees with another field or with the caller.
    Field(String),
}

impl core::fmt::Display for RequestError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RequestError::Codec(m) => write!(f, "enrol request: {m}"),
            RequestError::Field(m) => write!(f, "enrol request: {m}"),
        }
    }
}

impl std::error::Error for RequestError {}

fn field<T>(m: impl Into<String>) -> Result<T, RequestError> {
    Err(RequestError::Field(m.into()))
}

/// The subject's half of an enrol entry: public keys, their kids, the attestation blob and a
/// PoP over `(subject, kid_sig, kid_kem, ts)` under the new signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolRequest {
    pub bus_id: String,
    pub subject: String,
    pub sig_key: Vec<u8>,
    pub kem_key: Vec<u8>,
    pub kid_sig: [u8; 16],
    pub kid_kem: [u8; 16],
    pub att: Vec<u8>,
    pub ts: i64,
    pub pop: Vec<u8>,
}

impl EnrolRequest {
    /// The file's bytes. Canonical, so the same pairs always give the same file.
    pub fn encode(&self) -> Result<Vec<u8>, RequestError> {
        let text = |s: &str| Value::Text(s.to_string());
        let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
        canonical::encode(&Value::Map(vec![
            (text("v"), Value::Integer(VERSION.into())),
            (text("bus_id"), text(&self.bus_id)),
            (text("subject"), text(&self.subject)),
            (text("sig_key"), bytes(&self.sig_key)),
            (text("kem_key"), bytes(&self.kem_key)),
            (text("kid_sig"), bytes(&self.kid_sig)),
            (text("kid_kem"), bytes(&self.kid_kem)),
            (text("att"), bytes(&self.att)),
            (text("ts"), Value::Integer(self.ts.into())),
            (text("pop"), bytes(&self.pop)),
        ]))
        .map_err(|e| RequestError::Codec(e.to_string()))
    }

    /// Parse the file: deterministic encoding, the expected version, and every field present
    /// with the right type. Nothing here is verified against a key or a clock — that is
    /// [`EnrolRequest::check`], which the signer calls and which can refuse for reasons a
    /// parser cannot see.
    pub fn parse(bytes: &[u8]) -> Result<EnrolRequest, RequestError> {
        // Strict: a file that decodes to this map but is not its canonical encoding has been
        // re-encoded by something, and a hand-off file with a tool in the middle is a file to
        // look at rather than to sign.
        let v = canonical::decode_strict(bytes).map_err(|e| RequestError::Codec(e.to_string()))?;
        let Value::Map(m) = v else {
            return field("not a map");
        };
        let get = |name: &str| {
            m.iter()
                .find(|(k, _)| matches!(k, Value::Text(t) if t == name))
                .map(|(_, v)| v)
        };
        let want = |name: &'static str| get(name).ok_or_else(|| RequestError::Field(format!("no {name}")));
        let text = |name: &'static str| match want(name)? {
            Value::Text(s) => Ok(s.clone()),
            _ => field(format!("{name} must be text")),
        };
        let blob = |name: &'static str| match want(name)? {
            Value::Bytes(b) => Ok(b.clone()),
            _ => field(format!("{name} must be bytes")),
        };
        let int = |name: &'static str| match want(name)? {
            Value::Integer(i) => {
                i64::try_from(i128::from(*i)).map_err(|_| RequestError::Field(format!("{name} does not fit in an i64")))
            }
            _ => field(format!("{name} must be an integer")),
        };
        let kid = |name: &'static str| -> Result<[u8; 16], RequestError> {
            blob(name)?
                .try_into()
                .map_err(|_| RequestError::Field(format!("{name} must be 16 bytes")))
        };

        let version = int("v")?;
        if version != VERSION as i64 {
            return field(format!("v is {version}, this build writes and reads {VERSION}"));
        }
        Ok(EnrolRequest {
            bus_id: text("bus_id")?,
            subject: text("subject")?,
            sig_key: blob("sig_key")?,
            kem_key: blob("kem_key")?,
            kid_sig: kid("kid_sig")?,
            kid_kem: kid("kid_kem")?,
            att: blob("att")?,
            ts: int("ts")?,
            pop: blob("pop")?,
        })
    }

    /// Everything that can be refused before a signature exists, in an order
    /// that never reports a late failure for an early cause.
    ///
    /// `now` is the signer's clock and `max_age` how stale a file may be, in seconds. A
    /// `max_age` of `0` turns the age limit off (`--max-age 0`); a negative one is refused,
    /// so a typo cannot turn it off silently. The PoP binds `ts`, so a stale request cannot be
    /// re-dated: it is re-made with `enrol request`.
    pub fn check(&self, bus_id: &str, now: i64, max_age: i64) -> Result<(), RequestError> {
        if max_age < 0 {
            return field(format!("max_age {max_age} is negative; 0 turns the age limit off"));
        }
        if self.bus_id != bus_id {
            return field(format!("names bus {:?}, but this is bus {:?}", self.bus_id, bus_id));
        }
        if !plasma_core_proto::id::valid_id(&self.subject) || self.subject == SUBJECT_ADMINS {
            return field(format!("subject {:?} is not a usable identity", self.subject));
        }
        let sig_pk = registry::parse_ed25519(&self.sig_key)
            .map_err(|e| RequestError::Field(format!("sig_key is not an Ed25519 COSE key: {e}")))?;
        registry::parse_xwing(&self.kem_key)
            .map_err(|e| RequestError::Field(format!("kem_key is not an X-Wing COSE key: {e}")))?;
        // A kid that is not the hash of the key beside it would put one key in the entry and
        // another in the PoP's payload; both are in this file, so both are checked here.
        let (ks, kk) = (kid_of(&self.sig_key), kid_of(&self.kem_key));
        if ks != self.kid_sig {
            return field(format!(
                "kid_sig is {}, but sig_key hashes to {}",
                hex::encode(self.kid_sig),
                hex::encode(ks)
            ));
        }
        if kk != self.kid_kem {
            return field(format!(
                "kid_kem is {}, but kem_key hashes to {}",
                hex::encode(self.kid_kem),
                hex::encode(kk)
            ));
        }
        if self.ts > now + FUTURE_SLACK {
            return field(format!(
                "ts {} is {}s ahead of this clock ({now}); fix the subject's clock, do not re-date the request",
                self.ts,
                self.ts - now
            ));
        }
        if max_age > 0 && self.ts < now - max_age {
            return field(format!(
                "ts {} is {}s old (limit {max_age}s); re-run `plasma-core-sidecar enrol request`",
                self.ts,
                now - self.ts
            ));
        }
        // Last, because it is the expensive one and because it proves the subject holds the
        // signing key the entry will name — the only claim in this file nobody else could make.
        registry::verify_pop(
            &self.pop,
            &sig_pk,
            &self.subject,
            &self.kid_sig,
            &self.kid_kem,
            self.ts,
            bus_id,
        )
        .map_err(|e| RequestError::Field(format!("pop does not verify under sig_key: {e}")))
    }
}
