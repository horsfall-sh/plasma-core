// SPDX-License-Identifier: AGPL-3.0-only

//! plasma-core protocol objects (spec/protocol.md §1, §5, §12): the envelope header and the
//! `Message` wrapper with every field rule, identity ids, routing keys. One implementation,
//! used by the bus (Wasm), the signer and the SDK, so a rule is enforced the same way at every
//! end. Every rejection maps to a protocol error code (§15) through [`Error::code`].
#![forbid(unsafe_code)]

pub mod ask_records;
pub mod ask_roles;
pub mod checkpoint;
pub mod cubby;
pub mod feeder;
pub mod header;
pub mod id;
pub mod import;
pub mod ledger;
pub mod message;
pub mod path;
pub mod receipt;
pub mod registry;
pub mod request;
pub mod roster;
pub mod send;
pub mod space;
pub mod space_decision;
pub mod space_record;
pub mod svc;
pub mod topic;
pub mod topic_epoch;
pub mod topic_rules;
pub mod topic_vote;
pub mod validate;
pub mod worklog;

pub use header::{Enc, EncForm, Header, Kind, Typ};
pub use id::Rcp;
pub use message::{Message, Parsed, msg_id};
pub use request::{Args, Channel, Op, Request};
pub use send::{ChainState, Classification, Existing, Plan};
pub use validate::{Authenticated, IdentityStatus, KeyInfo, KeyKind, RegistryView, Reject};

/// 32 bytes from a hex string that may have been typed, pasted, or read from a file.
///
/// Surrounding whitespace is ignored, because the ways this value reaches a process all add some:
/// `kubectl create secret --from-file` keeps whatever the file ends with, `echo` adds a newline,
/// and a copy-paste brings a space. Nothing else is tolerated — exactly 64 hex characters, or the
/// caller refuses to start. A bus that accepted a half-read key would be worse than one that
/// stops.
///
/// Measured on the cluster (2026-11-10, P1): the bus took `ledger_key` straight from a Secret
/// whose file ended in a newline and refused every request with `store_unavailable`, until the
/// newline was stripped by hand. The fix is here rather than in each caller.
pub fn hex32(raw: &str) -> Option<[u8; 32]> {
    let s = raw.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod hex32_tests {
    use super::hex32;

    #[test]
    fn the_forms_a_key_arrives_in_are_all_accepted() {
        let hex = "ab".repeat(32);
        let expect = [0xabu8; 32];
        assert_eq!(hex32(&hex), Some(expect));
        assert_eq!(
            hex32(&format!("{hex}\n")),
            Some(expect),
            "a file that ends with a newline"
        );
        assert_eq!(
            hex32(&format!("{hex}\r\n")),
            Some(expect),
            "a file written on another system"
        );
        assert_eq!(hex32(&format!("  {hex}  ")), Some(expect), "a paste");
        assert_eq!(hex32(&format!("\n{hex}\n\n")), Some(expect));
    }

    #[test]
    fn anything_that_is_not_thirty_two_bytes_of_hex_is_refused() {
        let hex = "ab".repeat(32);
        assert_eq!(hex32(""), None);
        assert_eq!(hex32("   "), None);
        assert_eq!(hex32(&hex[..63]), None, "63 characters");
        assert_eq!(hex32(&format!("{hex}a")), None, "65 characters");
        assert_eq!(hex32(&"z".repeat(64)), None, "not hex");
        assert_eq!(
            hex32(&format!("{} {}", &hex[..32], &hex[32..])),
            None,
            "whitespace inside"
        );
        assert_eq!(hex32(&hex.to_uppercase()), Some([0xabu8; 32]), "upper case hex is hex");
    }
}

/// A protocol rejection. `code()` is the §15 error code; the payload names the field or reason
/// (never a value: error details must not leak content, threat-model I5).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("bad_cbor: {0}")]
    BadCbor(String),
    #[error("bad_header: {0}")]
    BadHeader(String),
    #[error("bad_alg")]
    BadAlg,
    #[error("bad_enc")]
    BadEnc,
    #[error("bad_signature")]
    BadSignature,
    #[error("body_mismatch")]
    BodyMismatch,
    #[error("body_too_large")]
    BodyTooLarge,
    #[error("internal: {0}")]
    Internal(String),
}

impl Error {
    /// The §15 code of a registry verification error (§9): `threshold` and `bad_pop` are their
    /// own codes (security entries); the rest are [`Error::code`]. The registry verifier is the
    /// one place those two are produced, so the mapping lives here, next to it, and not as
    /// string matching in each caller (Q2-11).
    pub fn registry_code(&self) -> &'static str {
        match self {
            Error::BadHeader(d) if d == "threshold" => "threshold",
            Error::BadHeader(d) if d == "bad_pop" => "bad_pop",
            Error::BadCbor(_) | Error::BadAlg | Error::BadSignature => self.code(),
            _ => "bad_header",
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Error::BadCbor(_) => "bad_cbor",
            Error::BadHeader(_) => "bad_header",
            Error::BadAlg => "bad_alg",
            Error::BadEnc => "bad_enc",
            Error::BadSignature => "bad_signature",
            Error::BodyMismatch => "body_mismatch",
            Error::BodyTooLarge => "body_too_large",
            Error::Internal(_) => "internal",
        }
    }
    pub(crate) fn header(field: &str) -> Error {
        Error::BadHeader(field.to_string())
    }
}

impl From<plasma_core_crypto::Error> for Error {
    fn from(e: plasma_core_crypto::Error) -> Self {
        use plasma_core_crypto::Error as C;
        match e {
            C::BadCbor(s) => Error::BadCbor(s),
            C::BadHeader(s) => Error::BadHeader(s),
            C::BadAlg => Error::BadAlg,
            C::BadSignature => Error::BadSignature,
            C::BadEnc => Error::BadEnc,
            C::BadKey => Error::BadSignature,
            other => Error::Internal(other.to_string()),
        }
    }
}
