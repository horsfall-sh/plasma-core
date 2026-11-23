// SPDX-License-Identifier: AGPL-3.0-only

//! plasma-core-checkpoint: the native checkpoint signer (protocol §10.3; design D14 in
//! `docs/design/m3-ledger-checkpoints.md`).
//!
//! It holds the checkpoint key the bus never sees, reads the ledger through the front door as
//! an enrolled auditor identity (`ledger_get`), verifies every entry against the pinned ledger
//! key and the hash chain, keeps its own append-only mirror, computes the RFC 6962 root
//! itself, signs a C2SP checkpoint note over it, hands the note to a witness, and submits it
//! with `checkpoint_put`. Nothing the bus says is trusted: a bad entry, a broken chain or a
//! shrunken ledger means no signature.
#![forbid(unsafe_code)]

pub mod mirror;
pub mod signer;

pub use plasma_core_client::bus as link;

use core::fmt;

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    /// Transport failure (no reply, or an unreadable one).
    Http(String),
    /// A reply that does not have the §13 shape.
    Reply(String),
    /// The bus answered with an error code.
    Bus {
        code: String,
        detail: String,
    },
    /// An entry failed verification: signature, index, chain, or the ledger shrank.
    Ledger(String),
    /// The signer's own state is damaged.
    Mirror(String),
    /// The witness misbehaved.
    Witness(String),
    Proto(plasma_core_proto::Error),
}

impl From<plasma_core_client::bus::Error> for Error {
    fn from(e: plasma_core_client::bus::Error) -> Self {
        use plasma_core_client::bus::Error as B;
        match e {
            B::Http(m) => Error::Http(m),
            B::Reply(m) => Error::Reply(m),
            // getrandom is an OS call; its failure is this host's, like any other I/O error.
            B::Rng(m) => Error::Io(std::io::Error::other(format!("rng: {m}"))),
            B::Bus { code, detail } => Error::Bus { code, detail },
            B::Proto(p) => Error::Proto(p),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::Http(m) => write!(f, "http: {m}"),
            Error::Reply(m) => write!(f, "reply: {m}"),
            Error::Bus { code, detail } => write!(f, "bus: {code}: {detail}"),
            Error::Ledger(m) => write!(f, "ledger: {m}"),
            Error::Mirror(m) => write!(f, "mirror: {m}"),
            Error::Witness(m) => write!(f, "witness: {m}"),
            Error::Proto(e) => write!(f, "protocol: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<plasma_core_proto::Error> for Error {
    fn from(e: plasma_core_proto::Error) -> Self {
        Error::Proto(e)
    }
}
impl From<plasma_core_crypto::Error> for Error {
    fn from(e: plasma_core_crypto::Error) -> Self {
        Error::Proto(e.into())
    }
}
