// SPDX-License-Identifier: AGPL-3.0-only

//! The console's verifier, as the browser runs it.
//!
//! This crate exists so that the console's reader and the bus agree on what "verified" means by
//! construction: it is a thin shell over [`plasma_core_proto::ledger`] and [`plasma_core_proto::checkpoint`]
//! compiled to `wasm32-unknown-unknown`. There is no JavaScript reimplementation of the signature
//! checks, the hash chain or the Merkle root, because a second implementation is a second set of
//! bugs and the spec's canary vectors would then only be testing one of them.
//!
//! What it is handed: the raw signed entries and the checkpoint note exactly as the bus served
//! them, plus the keys the operator pinned. What it answers: per-entry verification, the hash
//! chain, the Merkle root against the checkpoint, and whether that checkpoint is merely signed or
//! actually witnessed. Nothing in here trusts the proxy that carried the bytes.
//!
//! ## ABI
//!
//! Three exports, byte buffers in and out, no `wasm-bindgen`:
//!
//! - `wc_alloc(len) -> ptr` — allocate `len` bytes for the caller to write a request into.
//! - `wc_verify(ptr, len) -> out_ptr` — read a JSON request, return `[u32 little-endian length ‖
//!   JSON]`. The caller owns `out_ptr` and frees `4 + length` bytes.
//! - `wc_free(ptr, len)` — give a buffer back.

pub mod space_chain;
pub mod space_content;
pub mod space_owner;

use plasma_core_crypto::hash::merkle_root;
use plasma_core_crypto::merkle::verify_inclusion;
use plasma_core_proto::checkpoint::{self, Known};
use plasma_core_proto::ledger;
use serde::{Deserialize, Serialize};
use std::alloc::{Layout, alloc, dealloc};

// ---- the request and the answer ---------------------------------------------------------------

#[derive(Deserialize, Clone)]
pub struct KeyPin {
    pub name: String,
    pub pubkey: String,
    pub sig_type: u8,
}

#[derive(Deserialize, Clone)]
pub struct VerifyRequest {
    pub bus_id: String,
    pub ledger_pk: String,
    /// Hex of each signed entry, in ledger order, starting at `first_index`.
    pub entries: Vec<String>,
    pub first_index: u64,
    /// Total ledger size the bus reported, so we can tell a complete page from a partial one.
    pub size: u64,
    pub head_hash: Option<String>,
    pub note: Option<String>,
    #[serde(default)]
    pub checkpoint_keys: Vec<KeyPin>,
    #[serde(default)]
    pub witness_keys: Vec<KeyPin>,
}

/// What `ev` says for a verified entry of a kind this build does not know.
pub const UNKNOWN_KIND: &str = "unknown";

#[derive(Serialize, Default, Clone)]
pub struct EntryView {
    pub index: u64,
    /// The signature over this entry verified under the pinned ledger key.
    pub verified: bool,
    /// Why it did not verify, or why it could not even be parsed.
    pub error: Option<String>,
    pub entry_hash: Option<String>,
    pub prev: Option<String>,
    /// Whether `prev` matches the previous entry's hash. Null at the start of a partial page,
    /// where this verifier has not been given the preceding entry and must not guess.
    pub prev_ok: Option<bool>,
    /// The kind, or [`UNKNOWN_KIND`] for a signed entry of a kind this build does not know. Such
    /// an entry is verified and chained like any other, and carries only `prev` and `ts`: its
    /// other fields are not read, because their meaning is not known here (A-119 contract 8.4).
    pub ev: Option<String>,
    pub ts: Option<i64>,
    pub actor: Option<String>,
    pub peer: Option<String>,
    pub txn: Option<String>,
    pub step: Option<u64>,
    pub seq: Option<u64>,
    pub msg: Option<String>,
    /// The hash of the signed request this entry answers. On a `call` entry it joins a write's
    /// intent to its done entry.
    pub r#ref: Option<String>,
    pub blen: Option<u64>,
    pub outcome: Option<String>,
    pub labels: Vec<String>,
    pub count: Option<u64>,
    /// The name an unauthenticated caller *said* it was, on a `deny_summary` or `security`
    /// entry whose `actor` is `unauthenticated`. Nobody proved it: the signature that would
    /// have was what failed. Show it as a claim, never as an identity.
    pub claimed: Option<String>,
    /// A space entry as decoded, for the console's own fold (spaces spec §9.6). It is never
    /// serialized: what a route shows of a space is chosen field by field where the route is
    /// built, so a field added to the protocol is not shown until someone decides it may be.
    #[serde(skip)]
    pub space: Option<Box<ledger::space::SpaceEntry>>,
}

#[derive(Serialize, Default, Clone)]
pub struct CheckpointView {
    pub present: bool,
    /// At least one pinned checkpoint key signed it.
    pub signed: bool,
    /// Signed *and* cosigned by at least one pinned witness. Only this is "verified".
    pub witnessed: bool,
    pub signers: Vec<String>,
    pub witnesses: Vec<WitnessView>,
    pub origin: Option<String>,
    pub size: Option<u64>,
    pub root: Option<String>,
    /// The root recomputed from the entries, when the page covers the checkpointed prefix.
    pub computed_root: Option<String>,
    /// Whether the recomputed root matches. Null when the page does not cover the prefix, which
    /// is not the same as a mismatch and must never be rendered as agreement.
    pub root_matches: Option<bool>,
    pub error: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct WitnessView {
    pub name: String,
    pub ts: u64,
}

#[derive(Serialize, Default, Clone)]
pub struct VerifyResult {
    pub entries: Vec<EntryView>,
    pub checkpoint: CheckpointView,
    /// Every entry in the page verified and the chain links held.
    pub chain_ok: bool,
    pub verified_count: u64,
    /// How many of the verified entries are of a kind this build does not know.
    pub unknown_count: u64,
    pub failed_count: u64,
    /// Whether the bus's `head_hash` matches the last entry we were given. Null when the page does
    /// not reach the head.
    pub head_hash_matches: Option<bool>,
    pub error: Option<String>,
}

// ---- verification -----------------------------------------------------------------------------

/// Copy the fields of an entry of a known kind into its view.
fn show(view: &mut EntryView, e: ledger::Entry) {
    view.ev = Some(e.ev.as_str().to_string());
    view.ts = Some(e.ts);
    view.actor = Some(e.actor);
    view.peer = e.peer;
    view.txn = e.txn.map(hex::encode);
    view.step = e.step;
    view.seq = e.seq;
    view.msg = e.msg.map(hex::encode);
    view.r#ref = e.ref_.map(hex::encode);
    view.blen = e.blen;
    view.outcome = Some(e.outcome);
    view.labels = e.labels;
    view.count = e.count;
    view.claimed = e.claimed;
}

/// A space entry (A-120 spaces spec §5.5) is shown by its kind, time, actor, outcome and labels.
/// Its body (space id, versions, rights, the creation record) is kept for the fold, unserialized;
/// the routes of §9.6 choose what of it to show.
fn show_space(view: &mut EntryView, e: ledger::space::SpaceEntry) {
    view.ev = Some(e.kind().as_str().to_string());
    view.ts = Some(e.ts);
    view.actor = Some(e.actor.clone());
    view.outcome = Some(e.outcome.clone());
    view.labels = e.labels.clone();
    view.space = Some(Box::new(e));
}

fn known(pins: &[KeyPin]) -> Vec<Known> {
    pins.iter()
        .filter_map(|p| {
            let b = hex::decode(&p.pubkey).ok()?;
            Some(Known {
                name: p.name.clone(),
                pubkey: b.try_into().ok()?,
                sig_type: p.sig_type,
            })
        })
        .collect()
}

/// Verify a page of ledger entries, and the checkpoint if one was served.
pub fn verify(req: &VerifyRequest) -> VerifyResult {
    let mut out = VerifyResult::default();

    let pk_bytes: [u8; 32] = match hex::decode(&req.ledger_pk).ok().and_then(|b| b.try_into().ok()) {
        Some(b) => b,
        None => {
            out.error = Some("the pinned ledger key is not 32 bytes of hex".into());
            return out;
        }
    };
    let pk = match ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes) {
        Ok(k) => k,
        Err(_) => {
            out.error = Some("the pinned ledger key is not an Ed25519 key".into());
            return out;
        }
    };

    let mut raw: Vec<Vec<u8>> = Vec::with_capacity(req.entries.len());
    let mut chain_ok = true;
    let mut prev_hash: Option<[u8; 32]> = if req.first_index == 0 { Some([0u8; 32]) } else { None };

    for (n, hexed) in req.entries.iter().enumerate() {
        let index = req.first_index + n as u64;
        let mut view = EntryView {
            index,
            ..Default::default()
        };
        let bytes = match hex::decode(hexed) {
            Ok(b) => b,
            Err(_) => {
                view.error = Some("not hex".into());
                chain_ok = false;
                out.failed_count += 1;
                out.entries.push(view);
                raw.push(Vec::new());
                prev_hash = None;
                continue;
            }
        };
        let hash = ledger::entry_hash(&bytes);
        view.entry_hash = Some(hex::encode(hash));

        match ledger::read(&bytes, &pk, &req.bus_id) {
            Ok(read) => {
                let (i, prev) = read.link();
                view.verified = true;
                view.prev = Some(hex::encode(prev));
                view.prev_ok = prev_hash.map(|p| p == prev);
                if view.prev_ok == Some(false) {
                    chain_ok = false;
                }
                // The entry states its own index; a page that disagrees with it is not a page of
                // this ledger, however well each entry is signed.
                if i != index {
                    chain_ok = false;
                    view.error = Some(format!("entry says index {i} but the page puts it at {index}"));
                }
                match read {
                    ledger::Read::Known(e) => show(&mut view, *e),
                    ledger::Read::Unknown(link) => {
                        view.ev = Some(UNKNOWN_KIND.to_string());
                        view.ts = Some(link.ts);
                        out.unknown_count += 1;
                    }
                    ledger::Read::Space(e) => show_space(&mut view, *e),
                }
                out.verified_count += 1;
                prev_hash = Some(hash);
            }
            Err(e) => {
                view.error = Some(e.to_string());
                chain_ok = false;
                out.failed_count += 1;
                // An entry we cannot verify breaks the chain for everything after it: we do not
                // know its real hash, so we refuse to judge the next link rather than guess.
                prev_hash = None;
            }
        }
        raw.push(bytes);
        out.entries.push(view);
    }

    out.chain_ok = chain_ok && out.failed_count == 0 && !out.entries.is_empty();

    // Does the page reach the bus's declared head?
    let reaches_head = req.first_index + req.entries.len() as u64 == req.size && req.size > 0;
    out.head_hash_matches = match (reaches_head, &req.head_hash, raw.last()) {
        (true, Some(h), Some(last)) if !last.is_empty() => Some(hex::encode(ledger::entry_hash(last)) == *h),
        _ => None,
    };

    out.checkpoint = check_checkpoint(req, &raw);
    out
}

fn check_checkpoint(req: &VerifyRequest, raw: &[Vec<u8>]) -> CheckpointView {
    let mut cv = CheckpointView::default();
    let Some(note) = req.note.as_deref() else {
        return cv;
    };
    cv.present = true;

    let mut pins = known(&req.checkpoint_keys);
    pins.extend(known(&req.witness_keys));
    if pins.is_empty() {
        cv.error = Some("no checkpoint or witness key is pinned, so nothing about this note can be checked".into());
        return cv;
    }

    match checkpoint::verify(note, &pins) {
        Ok((cp, verified)) => {
            cv.signed = !verified.signers.is_empty();
            cv.witnessed = cv.signed && !verified.witnesses.is_empty();
            cv.signers = verified.signers.clone();
            cv.witnesses = verified
                .witnesses
                .iter()
                .map(|(name, ts)| WitnessView {
                    name: name.clone(),
                    ts: *ts,
                })
                .collect();
            cv.origin = Some(cp.origin.clone());
            cv.size = Some(cp.size);
            cv.root = Some(hex::encode(cp.root));

            // Recompute the root, but only from a page that actually covers the checkpointed
            // prefix and whose every entry verified. Anything less is reported as "not checked".
            let covers = req.first_index == 0 && raw.len() as u64 >= cp.size && cp.size > 0;
            let all_present = raw.iter().take(cp.size as usize).all(|b| !b.is_empty());
            if covers && all_present {
                let leaves: Vec<&[u8]> = raw[..cp.size as usize].iter().map(|b| b.as_slice()).collect();
                let computed = merkle_root(&leaves);
                cv.computed_root = Some(hex::encode(computed));
                cv.root_matches = Some(computed == cp.root);
            }
        }
        Err(e) => cv.error = Some(e.to_string()),
    }
    cv
}

/// Check one RFC 6962 inclusion proof against a root. Exposed for the subject view, where the bus
/// serves a proof per registry entry and the browser must check it rather than display it.
pub fn inclusion(leaf: &[u8], index: u64, size: u64, path: &[[u8; 32]], root: &[u8; 32]) -> bool {
    verify_inclusion(leaf, index, size, path, root)
}

// ---- the raw ABI ------------------------------------------------------------------------------

/// Allocate `len` bytes for the caller to fill.
///
/// # Safety
/// The caller must return the pointer to [`wc_free`] with the same `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    match Layout::from_size_align(len, 1) {
        Ok(l) => unsafe { alloc(l) },
        Err(_) => std::ptr::null_mut(),
    }
}

/// Release a buffer obtained from [`wc_alloc`] or returned by [`wc_verify`].
///
/// # Safety
/// `ptr` must come from this module and `len` must be the length it was allocated with.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(l) = Layout::from_size_align(len, 1) {
        unsafe { dealloc(ptr, l) }
    }
}

/// Verify a JSON request and return `[u32 little-endian length ‖ JSON]`.
///
/// # Safety
/// `ptr`/`len` must describe a readable buffer of UTF-8 JSON. The returned pointer is owned by the
/// caller, who must free `4 + length` bytes with [`wc_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_verify(ptr: *const u8, len: usize) -> *mut u8 {
    let input = if ptr.is_null() || len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len) }
    };
    let result = match serde_json::from_slice::<VerifyRequest>(input) {
        Ok(req) => verify(&req),
        Err(e) => VerifyResult {
            error: Some(format!("the verifier could not read its request: {e}")),
            ..Default::default()
        },
    };
    let json = serde_json::to_vec(&result).unwrap_or_else(|_| b"{\"error\":\"serialise\"}".to_vec());
    let total = 4 + json.len();
    let Ok(layout) = Layout::from_size_align(total, 1) else {
        return std::ptr::null_mut();
    };
    let out = unsafe { alloc(layout) };
    if out.is_null() {
        return out;
    }
    unsafe {
        std::ptr::copy_nonoverlapping((json.len() as u32).to_le_bytes().as_ptr(), out, 4);
        std::ptr::copy_nonoverlapping(json.as_ptr(), out.add(4), json.len());
    }
    out
}
