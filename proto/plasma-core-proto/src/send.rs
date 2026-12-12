// SPDX-License-Identifier: AGPL-3.0-only

//! `send` (protocol §7.4 step 7 and §8.4), the pure part. Given an authenticated request whose
//! args are a `Message`, a registry view, the clock and the transaction's recorded state, decide
//! the verdict and the plan of writes. The bus then runs `QueueStore::record_step` (the atomic
//! acceptance point, design D2), routes, and writes the ledger entry. Nothing here touches a store.

use crate::header::Header;
use crate::message::{check_body, msg_id, parse_envelope};
use crate::request::Args;
use crate::validate::{Authenticated, IdentityStatus, KeyKind, RegistryView, Reject, TS_WINDOW_S};
use crate::{Error, Rcp};
use plasma_core_crypto::sign;

/// The recorded step at `(txn, step)`, if any (from `QueueStore::step_at` + the envelope blob).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Existing {
    pub sender: String,
    pub msg_id: [u8; 32],
    /// The recorded envelope bytes; its header is compared field by field (§8.4).
    pub envelope: Vec<u8>,
}

/// The chain as the bus knows it before this send (§8.2, §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChainState {
    pub last_step: u64,
    pub last_step_hash: Option<[u8; 32]>,
    /// This sender's last `seq` in the transaction (0 if none).
    pub last_seq_of_sender: u64,
    /// §8.1 parties; empty for a transaction nobody has opened.
    pub parties: Vec<String>,
    pub existing: Option<Existing>,
}

/// §8.4 verdict for a `(txn, step)` that may already be taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classification {
    /// Not taken: record it (the store re-checks atomically).
    Fresh,
    /// Same `msg_id` as the recorded step: return the original response, write nothing.
    ExactRetry,
    /// Another sender holds the step, or the same sender re-signed identical content
    /// (`resign` is then true and the counter bumps). Code `step_taken`.
    StepTaken { resign: bool },
    /// Same sender, a different statement: code `fork`, freeze (§8.6). `other` is the recorded id.
    Fork { other: [u8; 32] },
}

/// What `commit` needs (design D2): the envelope and body to store, the ids, the recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub msg_id: [u8; 32],
    pub header: Header,
    pub envelope: Vec<u8>,
    pub body: Option<Vec<u8>>,
    pub classification: Classification,
    /// SHA-256 of the signed request. A `send` ledger entry names the envelope, not the request
    /// (§10.1), so this is for counters and diagnostics only.
    pub request_hash: [u8; 32],
}

fn rej(code: &'static str, detail: impl Into<String>, caller: &str) -> Reject {
    Reject {
        code,
        detail: detail.into(),
        authenticated: true,
        claimed: Some(caller.to_string()),
        claimed_kid: None,
        security: matches!(code, "forged_sender" | "fork"),
    }
}

fn from_proto(e: Error, caller: &str) -> Reject {
    // the detail of a proto error names a field, never a value
    let code: &'static str = e.code();
    rej(code, e.to_string(), caller)
}

/// §7.4 step 7 and the §8.4 classification, for an authenticated `send`.
pub fn plan(
    auth: &Authenticated<'_>,
    view: &dyn RegistryView,
    bus_id: &str,
    now: i64,
    chain: &ChainState,
) -> Result<Plan, Reject> {
    let caller = auth.caller.as_str();
    let Args::Send { message } = &auth.request.args else {
        return Err(rej("bad_header", "op is not send", caller));
    };
    // 7a. strict decoding of Message and Envelope, header rules, limits (bad_cbor, bad_header,
    //     bad_enc, body_too_large via blen)
    let parsed = parse_envelope(&message.envelope).map_err(|e| from_proto(e, caller))?;
    let header = parsed.header;
    // 7b. the submitter is the sender: same identity and same signing kid (§7.1)
    if header.snd != caller || parsed.sign1.kid != auth.kid {
        return Err(rej(
            "caller_mismatch",
            "request snd/kid differ from the envelope's",
            caller,
        ));
    }
    // 6. transaction membership (§8.1), before anything below can reveal a fact about the
    //    transaction's steps (Q2-08: a non-party used to learn `step_taken`). Step 1 of a
    //    transaction nobody has opened is the only step a non-party may send.
    if (header.step > 1 || !chain.parties.is_empty()) && !chain.parties.iter().any(|p| p == caller) {
        return Err(rej("not_party", "sender is not a party to the transaction", caller));
    }
    if parsed.sign1.content_type != sign::content_type("msg") {
        return Err(rej("bad_header", "envelope content type", caller));
    }
    // 7c. the envelope's kid: a signing key owned by snd, valid at the envelope ts, and the
    //     signature under the msg domain (the request already proved this kid is the caller's,
    //     so unknown_kid here would be a view inconsistency, still reported as such)
    let key = view
        .key(&parsed.sign1.kid)
        .ok_or_else(|| rej("unknown_kid", "envelope kid", caller))?;
    if key.kind != KeyKind::Sig || key.alg != sign::ALG_EDDSA {
        return Err(rej("bad_alg", "envelope kid is not an EdDSA signing key", caller));
    }
    if key.owner != header.snd {
        return Err(rej("forged_sender", "envelope snd is not the kid's owner", caller));
    }
    // §15: each status has its own code, as in validate::authenticate (Q2-24).
    match view.status(&key.owner) {
        IdentityStatus::Active => {}
        IdentityStatus::Suspended => return Err(rej("identity_suspended", "sender status", caller)),
        IdentityStatus::Frozen => return Err(rej("identity_frozen", "sender status", caller)),
        IdentityStatus::Revoked => return Err(rej("identity_revoked", "sender status", caller)),
        IdentityStatus::Unknown => return Err(rej("unknown_kid", "sender owner unknown", caller)),
    }
    if header.ts < key.valid_from {
        return Err(rej("unknown_kid", "envelope kid not yet valid at ts", caller));
    }
    // as for requests: the sender chooses the envelope `ts`, so it cannot excuse a revoked kid
    if key.revoked_at.is_some() {
        return Err(rej("key_revoked", "envelope kid revoked", caller));
    }
    if key.retired_at.is_some_and(|t| header.ts >= t) {
        return Err(rej("key_retired", "envelope kid retired at ts", caller));
    }
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&key.pk)
        .map_err(|_| rej("bad_signature", "registry key bytes", caller))?;
    sign::verify(&parsed.sign1, &vk, &plasma_core_crypto::domain(bus_id, "msg"))
        .map_err(|_| rej("bad_signature", "envelope signature", caller))?;
    // 7e. bh and blen before anything else touches the body
    check_body(&header, message.body.as_deref()).map_err(|e| from_proto(e, caller))?;
    // (7f. ACL and hooks: the bus layer, after this function)
    // 8. the step chain, pre-checked here and re-checked atomically by the store
    let id = msg_id(&message.envelope);
    let classification = classify(&header, &id, chain, caller)?;
    // 7d. the envelope was signed within a minute of now (§7.4 step 7, H3). The window judges
    //     acceptance: an exact retry of accepted bytes is answered whatever its age (§8.4), so
    //     a signer whose response was lost learns the outcome, and `stale_ts` to a resend
    //     proves the bytes were never accepted (the signer may then refresh them, §8.4).
    if classification != Classification::ExactRetry && (header.ts - now).abs() > TS_WINDOW_S {
        return Err(rej("stale_ts", "envelope ts outside the window", caller));
    }
    if classification == Classification::Fresh {
        check_fresh_chain(&header, chain, caller)?;
    }
    Ok(Plan {
        msg_id: id,
        header,
        envelope: message.envelope.clone(),
        body: message.body.clone(),
        classification,
        request_hash: auth.request_hash,
    })
}

/// §8.1/§8.2 for a step nobody holds: `step` is `last + 1`, `psh` the last hash, `seq` the sender's
/// `last + 1`. The `+ 1` is checked: a counter at `u64::MAX` has no successor and refuses (it must
/// not wrap to 0 and accept step 0).
pub(crate) fn check_fresh_chain(header: &Header, chain: &ChainState, caller: &str) -> Result<(), Reject> {
    if chain.last_step.checked_add(1) != Some(header.step) {
        return Err(rej("bad_step", "step is not last + 1", caller));
    }
    if header.psh != chain.last_step_hash {
        return Err(rej("bad_prev", "psh is not the last step hash", caller));
    }
    if chain.last_seq_of_sender.checked_add(1) != Some(header.seq) {
        return Err(rej("seq_gap", "seq is not the sender's last + 1", caller));
    }
    Ok(())
}

/// §8.4: what an already-recorded `(txn, step)` means for this envelope.
pub fn classify(header: &Header, id: &[u8; 32], chain: &ChainState, caller: &str) -> Result<Classification, Reject> {
    let Some(ex) = &chain.existing else {
        return Ok(Classification::Fresh);
    };
    if &ex.msg_id == id {
        return Ok(Classification::ExactRetry);
    }
    if ex.sender != header.snd {
        return Ok(Classification::StepTaken { resign: false });
    }
    // same sender, different bytes: compare the recorded header field by field
    let recorded =
        parse_envelope(&ex.envelope).map_err(|_| rej("bad_header", "recorded envelope unreadable", caller))?;
    if recorded.header.differs_except_nonce_ts(header) {
        Ok(Classification::Fork { other: ex.msg_id })
    } else {
        Ok(Classification::StepTaken { resign: true })
    }
}

/// The inbox recipient to add to the parties on acceptance (§8.1), if the envelope has one.
pub fn rcp_party(header: &Header) -> Option<&str> {
    match &header.rcp {
        Rcp::Inbox(id) => Some(id.as_str()),
        Rcp::Topic(_) => None,
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;
    use crate::header::{Kind, Typ};

    fn header(step: u64, seq: u64, psh: Option<[u8; 32]>) -> Header {
        Header {
            typ: Typ::Msg,
            snd: "alice".into(),
            rcp: Rcp::Inbox("bob".into()),
            txn: [7; 16],
            step,
            seq,
            nonce: [1; 16],
            ts: 1_700_000_000,
            kind: Kind::Fyi,
            class: None,
            bh: [2; 32],
            blen: 9,
            psh,
            enc: None,
            bct: None,
            refs: vec![],
            deadline: None,
            reply_to: None,
            att: None,
            rcpt: false,
            tpc: None,
        }
    }

    fn chain(last_step: u64, seq: u64, head: Option<[u8; 32]>) -> ChainState {
        ChainState {
            last_step,
            last_step_hash: head,
            last_seq_of_sender: seq,
            ..ChainState::default()
        }
    }

    #[test]
    fn the_next_step_and_seq_pass() {
        let h = [3; 32];
        assert!(check_fresh_chain(&header(2, 5, Some(h)), &chain(1, 4, Some(h)), "c").is_ok());
    }

    #[test]
    fn a_counter_at_u64_max_has_no_successor() {
        // Before the checked add, MAX + 1 wrapped to 0 and step 0 / seq 0 were accepted.
        let h = [3; 32];
        let e = check_fresh_chain(&header(0, 1, Some(h)), &chain(u64::MAX, 0, Some(h)), "c").unwrap_err();
        assert_eq!(e.code, "bad_step");
        let e = check_fresh_chain(&header(1, 0, Some(h)), &chain(0, u64::MAX, Some(h)), "c").unwrap_err();
        assert_eq!(e.code, "seq_gap");
    }
}
