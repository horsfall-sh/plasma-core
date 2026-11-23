// SPDX-License-Identifier: AGPL-3.0-only

//! Looking at one envelope after the fact (client-api §2 `verify_envelope`, §4.3 `decode` and
//! `verify`), without touching the journal.
//!
//! The split is deliberate and is the whole security content of this module:
//!
//! - [`parse_message`] needs no key and renders no body. A header is plaintext by protocol
//!   §5.1, so anyone holding the bytes can read it; saying so in a type keeps `decode`'s
//!   no-key path honest.
//! - [`Signer::verify_envelope`] gives a **verdict and metadata** — never a body. A failed
//!   verification is a [`Verification`] with its code, not an `Err`: the caller wants to print
//!   the verdict, and only a byte string that is not a message at all is an error here.
//! - [`Signer::open_envelope`] is the one that needs the KEM seed, and it **verifies first**.
//!   It returns an [`Item`], which cannot be serialised (D27) and so can only reach a human
//!   through [`crate::fence`]. Opening an envelope whose signature does not check out is not
//!   offered at any price: that is the plaintext of an unauthenticated sender.
//!
//! Nothing here records anything. `verify`/`decode` are forensic tools run by an operator on a
//! file, often on a host that is not the recipient; a tool that mutated the journal as a side
//! effect of being *looked* at would corrupt the state machine's own evidence.

use crate::bus::BusLink;
use crate::signer::{Error, Signer};
use crate::{Body, Item, ItemState, Untrusted};
use plasma_core_crypto::hash;
use plasma_core_proto::header::Header;
use plasma_core_proto::message::{Message, msg_id, parse_envelope};

/// What an envelope says about itself before any key is involved.
#[derive(Debug, Clone)]
pub struct Plain {
    pub msg_id: [u8; 32],
    pub header: Header,
    /// Whether the body is sealed to a KEM key (`header.enc` is present).
    pub sealed: bool,
    /// Length of the body as transmitted (ciphertext for a sealed body).
    pub body_len: usize,
    /// `header.bh`/`blen` against the body actually present (§5.2).
    pub body_hash_ok: bool,
}

/// How well proven the sender's registry chain is (§9.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainState {
    /// Every entry is under a witnessed checkpoint.
    Final,
    /// The chain verifies but its tail is not yet proven.
    Provisional,
    /// This client has no verified chain for the sender at all.
    Absent,
}

impl ChainState {
    pub fn as_str(self) -> &'static str {
        match self {
            ChainState::Final => "final",
            ChainState::Provisional => "provisional",
            ChainState::Absent => "absent",
        }
    }
}

/// The verdict on one envelope: metadata only, by construction.
#[derive(Debug, Clone)]
pub struct Verification {
    pub plain: Plain,
    /// True only when the signature, the sender's registry state and the body hash all check.
    pub ok: bool,
    /// The refusal code (protocol §7.6 vocabulary) when `ok` is false.
    pub code: Option<&'static str>,
    pub detail: String,
    pub chain: ChainState,
    /// Whether the body is sealed to **this** host's KEM key.
    pub for_my_kem: bool,
}

/// What the envelope bytes and the body present say, with no key involved (§5.1, §5.2).
fn plain_of(envelope: &[u8], header: &Header, body: Option<&[u8]>) -> Plain {
    Plain {
        msg_id: msg_id(envelope),
        header: header.clone(),
        sealed: header.enc.is_some(),
        body_len: body.map(<[u8]>::len).unwrap_or(0),
        body_hash_ok: match body {
            Some(b) => header.blen == b.len() as u64 && header.bh == hash::sha256(b),
            None => header.blen == 0,
        },
    }
}

/// Parse a `Message` and its envelope: no key, no verdict, no body (protocol §5.1, §5.2).
pub fn parse_message(bytes: &[u8]) -> Result<Plain, Error> {
    let message = Message::decode(bytes)?;
    let parsed = parse_envelope(&message.envelope)?;
    Ok(plain_of(&message.envelope, &parsed.header, message.body.as_deref()))
}

impl<L: BusLink> Signer<L> {
    /// The verdict on an envelope held as bytes (client-api §2 `verify_envelope`).
    ///
    /// The registry view may be refreshed to learn an unknown sender, which is a bus call; with
    /// the bus down an unknown sender is `unknown_kid` rather than a guess (principle 5).
    pub fn verify_envelope(&mut self, bytes: &[u8]) -> Result<Verification, Error> {
        let message = Message::decode(bytes)?;
        let parsed = parse_envelope(&message.envelope)?;
        let plain = plain_of(&message.envelope, &parsed.header, message.body.as_deref());
        let now = self.now();
        let mut v = Verification {
            for_my_kem: plain.header.enc.as_ref().is_some_and(|e| e.rkid == self.keys.kid_kem()),
            plain,
            ok: false,
            code: None,
            detail: String::new(),
            chain: ChainState::Absent,
        };
        match self.verify_sender(&parsed, None, now) {
            Ok(()) => {}
            Err(Error::Rejected { code, detail }) => {
                v.code = Some(code);
                v.detail = detail;
            }
            Err(e) => {
                v.code = Some("unverified");
                v.detail = e.to_string();
            }
        }
        v.chain = match self.view.subject(&parsed.header.snd) {
            None => ChainState::Absent,
            Some(s) if s.provisional.is_empty() => ChainState::Final,
            Some(_) => ChainState::Provisional,
        };
        if v.code.is_none() && !v.plain.body_hash_ok {
            v.code = Some("bad_body");
            v.detail = "the body does not match bh/blen".into();
        }
        v.ok = v.code.is_none();
        Ok(v)
    }

    /// Verify, then open the sealed body with this host's KEM seed (client-api §4.3 `decode
    /// --body`). The body comes back inside an [`Item`], so the only way out of the process is
    /// [`crate::fence`].
    ///
    /// An envelope that does not verify is never opened: the refusal carries its code.
    pub fn open_envelope(&mut self, bytes: &[u8]) -> Result<Item, Error> {
        let v = self.verify_envelope(bytes)?;
        if !v.ok {
            return Err(Error::Rejected {
                code: v.code.unwrap_or("unverified"),
                detail: v.detail,
            });
        }
        let message = Message::decode(bytes)?;
        let header = v.plain.header.clone();
        let plain = self.open_body(&header, message.body.as_deref())?;
        Ok(Item {
            msg_id: v.plain.msg_id.to_vec(),
            from: header.snd.clone(),
            kind: header.kind,
            txn: header.txn.to_vec(),
            step: header.step,
            received_at: header.ts,
            // Nothing is being processed: this is a file on disk, not an item in the journal.
            state: ItemState::Read,
            body: Untrusted::new(Body {
                content_type: header.bct.clone().unwrap_or_else(|| "application/cbor".to_string()),
                bytes: plain.unwrap_or_default(),
            }),
            deadline: header.deadline,
            delivery: 0,
            timing: crate::Timing {
                accepted_at: Some(header.ts),
                ..crate::Timing::default()
            },
        })
    }
}
