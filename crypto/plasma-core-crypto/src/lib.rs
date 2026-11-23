// SPDX-License-Identifier: AGPL-3.0-only

//! plasma-core cryptography (spec/protocol.md §2, §4, §6; ADR 0001, ADR 0002).
//!
//! Rules: RustCrypto, dalek and libcrux crates only; no custom primitives. Every public
//! function here is either a direct call into one of those crates or an encoding step
//! the protocol defines byte for byte and covers with a test vector.
#![forbid(unsafe_code)]

pub mod canonical;
#[cfg(feature = "seal")]
pub mod frame;
pub mod framing;
pub mod hash;
pub mod kem;
pub mod merkle;
pub mod multisig;
#[cfg(feature = "seal")]
pub mod seal;
pub mod sign;

pub use hash::sha256;

/// Protocol version carried in every signed object's protected header (`wver`, label -70001).
pub const PROTOCOL_VERSION: u64 = 1;

/// `"<bus>mq/1/"`, the prefix every domain and `info` string starts with.
pub fn domain_prefix() -> Vec<u8> {
    let d = domain("", "");
    d[..d.len() - 1].to_vec()
}

/// Domain string for a signing purpose (protocol §4).
pub fn domain(bus_id: &str, purpose: &str) -> Vec<u8> {
    format!("plasma-core/{PROTOCOL_VERSION}/{bus_id}/{purpose}").into_bytes()
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("bad_cbor: {0}")]
    BadCbor(String),
    #[error("bad_header: {0}")]
    BadHeader(String),
    #[error("bad_alg")]
    BadAlg,
    #[error("bad_signature")]
    BadSignature,
    #[error("bad_enc")]
    BadEnc,
    #[error("bad_key")]
    BadKey,
    /// A sealed body failed to open (the caller maps it to `decrypt_fail` or `unknown_rkid`).
    #[error("open")]
    Open,
    /// The HPKE layer asked for more randomness than the one encapsulation seed it was given.
    #[error("rng")]
    Rng,
    /// `HPKE.Seal` failed for a reason other than the recipient key or the seed (an AEAD or KDF
    /// limit). Not reachable with suite 1's single-shot seal; kept distinct so it is not
    /// reported as `BadKey`.
    #[error("seal")]
    Seal,
    /// A sealed frame (protocol §6.4, §12.3) is malformed, misordered, or lacks the caller's wrap.
    #[error("bad_frame: {0}")]
    BadFrame(&'static str),
    /// A re-created wrap or content seal differs from the frame's bytes (protocol §6.4).
    #[error("audit_wrap_invalid")]
    AuditWrapInvalid,
}
