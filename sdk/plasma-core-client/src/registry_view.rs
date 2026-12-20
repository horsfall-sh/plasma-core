// SPDX-License-Identifier: AGPL-3.0-only

//! The client's registry view (client-api §3 "registry view", protocol §9.6; design D19).
//!
//! `registry_get` answers are untrusted (§7.5, A2). The view verifies every entry's signatures
//! and `prev` links from the pinned bootstrap entry (`verify_admins_chain`, then
//! `verify_subject_chain`), refuses a chain that does not extend what it already holds
//! (`registry_regressed`), verifies each entry's inclusion proof against the checkpoint note the
//! bus returned, which must itself verify with the pinned checkpoint key and a pinned witness
//! key, and marks entries without a verified proof `provisional`. Everything it accepts is
//! persisted in the journal, so a restart starts from the same monotonic prefix.

use crate::audit::{AuditPin, AuditPins};
use crate::bus::{self, BusLink, Identity};
use crate::journal::{self, Journal};
use ciborium::Value;
use core::fmt;
use plasma_core_proto::checkpoint::Known;
use plasma_core_proto::ledger;
use plasma_core_proto::receipt;
use plasma_core_proto::registry::{self, AdminSet, Body, RegOp, SubjectState};
use plasma_core_proto::request::Args;
use std::collections::HashMap;

/// What a client pins out of band (client-api §4: `config.toml`, never from a response).
#[derive(Debug, Clone)]
pub struct Pins {
    pub bus_id: String,
    /// `entry_hash` of the `admins` bootstrap entry (§9.4).
    pub bootstrap: [u8; 32],
    pub checkpoint_key: Option<Known>,
    pub witness_keys: Vec<Known>,
}

#[derive(Debug)]
pub enum ViewError {
    Bus(bus::Error),
    Reply(String),
    /// An entry fails verification: the chain the bus returned is not valid from the bootstrap.
    Chain {
        subject: String,
        detail: String,
    },
    /// The bus answered with a chain that is not an extension of the one already held (§9.6).
    Regressed {
        subject: String,
    },
    /// §9.6: a provisional entry vanished at the next look, or the own chain holds an entry this
    /// signer did not sign and no admin is entitled to (a security event, alert).
    Unexpected {
        subject: String,
        detail: String,
    },
    /// A proof the bus offered does not prove this entry under the witnessed note.
    BadProof {
        subject: String,
        detail: String,
    },
    Journal(journal::Error),
}

impl fmt::Display for ViewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ViewError::Bus(e) => write!(f, "{e}"),
            ViewError::Reply(m) => write!(f, "registry_get reply: {m}"),
            ViewError::Chain { subject, detail } => write!(f, "registry chain {subject}: {detail}"),
            ViewError::Regressed { subject } => write!(f, "registry_regressed: {subject}"),
            ViewError::Unexpected { subject, detail } => write!(f, "registry_unexpected: {subject}: {detail}"),
            ViewError::BadProof { subject, detail } => write!(f, "bad proof for {subject}: {detail}"),
            ViewError::Journal(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for ViewError {}
impl From<bus::Error> for ViewError {
    fn from(e: bus::Error) -> Self {
        ViewError::Bus(e)
    }
}
impl From<journal::Error> for ViewError {
    fn from(e: journal::Error) -> Self {
        ViewError::Journal(e)
    }
}

/// One subject's verified chain.
#[derive(Debug, Clone)]
pub struct Subject {
    /// `None` for the `admins` subject (its state is the admin sets).
    pub state: Option<SubjectState>,
    pub entries: Vec<Vec<u8>>,
    pub hashes: Vec<[u8; 32]>,
    /// Entries (by hash) not yet covered by a verified proof under a witnessed checkpoint.
    pub provisional: Vec<[u8; 32]>,
    /// The ledger index of each entry's `registry` record, beside `hashes`, where a verified
    /// proof gave one in this process. `None` for a provisional entry and for a chain rebuilt
    /// from the journal (the index is not stored; the next refresh fills it).
    pub ledger_index: Vec<Option<u64>>,
}

impl Subject {
    pub fn is_final(&self, entry_hash: &[u8; 32]) -> bool {
        self.hashes.contains(entry_hash) && !self.provisional.contains(entry_hash)
    }
}

#[derive(Default)]
pub struct ClientView {
    admins: Vec<AdminSet>,
    /// The deployment auditor keys from the verified `admins` chain (§6.4), if it has any.
    audit: Option<registry::AuditKeys>,
    subjects: HashMap<String, Subject>,
}

fn chain_blob(entries: &[Vec<u8>], provisional: &[[u8; 32]]) -> Vec<u8> {
    let v = Value::Map(vec![
        (
            Value::Integer(1.into()),
            Value::Array(entries.iter().map(|e| Value::Bytes(e.clone())).collect()),
        ),
        (
            Value::Integer(2.into()),
            Value::Array(provisional.iter().map(|h| Value::Bytes(h.to_vec())).collect()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&v, &mut out).expect("in-memory");
    out
}

/// `(entries, provisional hashes)` as the view stores a chain.
type Chain = (Vec<Vec<u8>>, Vec<[u8; 32]>);

fn parse_chain_blob(b: &[u8]) -> Option<Chain> {
    let v: Value = ciborium::de::from_reader(b).ok()?;
    let Value::Map(m) = v else { return None };
    let arr = |k: i128| -> Option<Vec<Vec<u8>>> {
        match bus::field(&m, k)? {
            Value::Array(a) => a.iter().map(|x| x.as_bytes().cloned()).collect(),
            _ => None,
        }
    };
    let entries = arr(1)?;
    let prov = arr(2)?
        .into_iter()
        .map(|h| h.try_into().ok())
        .collect::<Option<Vec<[u8; 32]>>>()?;
    Some((entries, prov))
}

/// The self-watch verdict (§9.6, F-238): the latest state of the own chain, read in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfWatch {
    /// Sign as normal. This includes a revoke_key of a KEM kid or of a signing kid that was
    /// already retired at that point: the ledger records it, and my signing key is untouched.
    Ok,
    /// A `suspend` with no later `reactivate`: sign nothing until a reactivate is on my verified
    /// chain, then resume with no restart. The bus refuses a suspended subject anyway.
    Paused,
    /// An admin `recover` or `revoke`, or a `revoke_key` of the signing kid current at that
    /// entry: stop signing until the operator acts. Nothing later on the chain clears it.
    StopSigning(RegOp),
}

/// §9.6 self-watch over a subject's own chain: the first entry is the enrolment; every later
/// entry is one the subject signed (alone, or cosigned with the admins: a `rotate_sig` on any
/// subject, a `rotate_kem` on `audit-reader`), or is an admin `suspend`, `reactivate`, `revoke`,
/// `revoke_key` or `recover`. Anything else is `registry_unexpected`.
///
/// The verdict is the latest state over the whole chain, read in order (F-238): `recover`,
/// `revoke`, or a `revoke_key` of the signing kid current at that entry, stops the signer for
/// good; `suspend` pauses it until a later `reactivate`; a `revoke_key` of a KEM or retired kid
/// changes nothing. The current signing kid follows the enrolment, each `rotate_sig` and each
/// `recover`. These ops are read whoever `by` names (F-236).
///
/// # Caller contract
/// `entries` MUST be a chain that `verify_subject_chain` accepted from the pinned bootstrap
/// (`ClientView::self_watch` holds only such chains). This function does not verify signatures:
/// it trusts `by`, so raw bytes from the wire would let anyone write my name into `by`. It stays
/// `pub` only for the integration tests of the rule; never feed it unverified entries.
pub fn self_watch_entries(me: &str, entries: &[Vec<u8>]) -> Result<SelfWatch, ViewError> {
    let mut stop: Option<RegOp> = None;
    let mut paused = false;
    // the signing kid current at this point of the chain (F-238: kg f83c0103 point 3)
    let mut cur_sig: Option<[u8; 16]> = None;
    for (i, bytes) in entries.iter().enumerate() {
        let (_, e) = registry::parse_entry(bytes).map_err(|e| ViewError::Chain {
            subject: me.to_string(),
            detail: e.to_string(),
        })?;
        let unexpected = |what: &str| ViewError::Unexpected {
            subject: me.to_string(),
            detail: format!("entry {i} ({}): {what}", e.op.as_str()),
        };
        if e.subject != me {
            return Err(unexpected("another subject"));
        }
        if i == 0 {
            let Body::Enrol { sig_key, .. } = &e.body else {
                return Err(unexpected("the first entry is not the enrolment"));
            };
            cur_sig = Some(registry::kid_of(sig_key));
            continue;
        }
        // The state-changing ops first, whoever `by` names (F-236: a stop is never skipped).
        // §9.3 decides who may sign each one; the chain was verified before this runs.
        match &e.body {
            Body::Recover { sig_key, .. } => {
                stop.get_or_insert(RegOp::Recover);
                cur_sig = Some(registry::kid_of(sig_key));
                continue;
            }
            Body::Revoke { .. } => {
                stop.get_or_insert(RegOp::Revoke);
                continue;
            }
            Body::RevokeKey { kid, .. } => {
                // my signing key is dead and suspect; a KEM or an already-retired kid is not
                if cur_sig == Some(*kid) {
                    stop.get_or_insert(RegOp::RevokeKey);
                }
                continue;
            }
            Body::Suspend { .. } => {
                paused = true;
                continue;
            }
            // admin-only (§9.3); it ends a pause and never clears a stop
            Body::Reactivate { .. } => {
                paused = false;
                continue;
            }
            _ => {}
        }
        // my key signed it: a self entry, or a cosigned rotation (§9.6 "it did not itself sign")
        if e.by.iter().any(|b| b == me) {
            if let Body::RotateSig { new_key, .. } = &e.body {
                cur_sig = Some(registry::kid_of(new_key));
            }
            continue;
        }
        return Err(unexpected(
            "not signed by me and not an admin suspend/reactivate/revoke/revoke_key/recover",
        ));
    }
    Ok(match (stop, paused) {
        (Some(op), _) => SelfWatch::StopSigning(op),
        (None, true) => SelfWatch::Paused,
        (None, false) => SelfWatch::Ok,
    })
}

/// a139 §S14 step 2, the second half of the `whoami` check: a fresh random nonce signed by
/// `me`'s signing key verifies against the current signing key of `state`, a chain verified
/// to the pinned root. A key rotated after `me` was provisioned fails closed.
///
/// Comparing `me`'s public key with the chain's current one would decide the same case; the
/// signature is kept on purpose, as proof that `me` holds the private half, not only a
/// matching public key (red-keep d2b1 NIT 3). The nonce is never sent: this proves `me` holds
/// the key the chain names now, not that the bus accepts a request (skew, audience and the allowlist are left to the first real op).
pub fn signs_as_current(state: &SubjectState, me: &Identity) -> Result<(), String> {
    use ed25519_dalek::{Signer as _, VerifyingKey};
    const DOMAIN: &[u8] = b"plasma-core a139 selfcheck whoami v1\0";
    let cur = state
        .current_sig()
        .ok_or_else(|| format!("{}: no current signing key on the chain", state.id))?;
    let pk: [u8; 32] = cur
        .public
        .as_slice()
        .try_into()
        .map_err(|_| format!("{}: the current signing key is not an Ed25519 key", state.id))?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|e| format!("{}: current signing key: {e}", state.id))?;
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| format!("rng: {e}"))?;
    let msg = [DOMAIN, &nonce[..]].concat();
    let sig = me.sk.sign(&msg);
    vk.verify_strict(&msg, &sig).map_err(|_| {
        format!(
            "{}: my signing key {} is not the chain's current one {} (rotated after I was provisioned?)",
            state.id,
            hex::encode(me.kid),
            hex::encode(cur.kid)
        )
    })
}

impl ClientView {
    /// §9.6 self-watch over the held chain of `me` (refresh it first). Only chains that passed
    /// `verify_subject_chain` are held, which is what lets `self_watch_entries` trust `by`.
    pub fn self_watch(&self, me: &str) -> Result<SelfWatch, ViewError> {
        match self.subjects.get(me) {
            Some(s) => self_watch_entries(me, &s.entries),
            None => Ok(SelfWatch::Ok),
        }
    }

    /// Rebuild from the journal, re-verifying every stored chain from the pinned bootstrap.
    pub fn load(journal: &Journal, pins: &Pins) -> Result<ClientView, ViewError> {
        let mut view = ClientView::default();
        let mut stored: Vec<(String, Chain)> = Vec::new();
        for subject in journal.registry_subjects()? {
            if let Some((blob, _, _)) = journal.registry(&subject)? {
                let (entries, prov) = parse_chain_blob(&blob)
                    .ok_or_else(|| ViewError::Reply(format!("{subject}: stored chain unreadable")))?;
                stored.push((subject, (entries, prov)));
            }
        }
        // admins first: every other chain is verified against them
        stored.sort_by_key(|(s, _)| if s == registry::SUBJECT_ADMINS { 0 } else { 1 });
        for (subject, (entries, prov)) in stored {
            let unknown = vec![None; entries.len()];
            view.accept(&subject, entries, prov, unknown, pins)?;
        }
        Ok(view)
    }

    pub fn admins(&self) -> &[AdminSet] {
        &self.admins
    }

    pub fn subject(&self, id: &str) -> Option<&Subject> {
        self.subjects.get(id)
    }

    /// §9.3 at receipt (Q2-10): the ledger index of the registry record of the entry that
    /// retired or revoked `kid`, when a proof verified in this process gave one. `None` when the
    /// kid is still valid, when that entry is provisional, or when the index is not known yet.
    pub fn status_change_index(&self, subject: &str, kid: &[u8; 16], pins: &Pins) -> Option<u64> {
        let s = self.subjects.get(subject)?;
        let n = registry::status_change_position(subject, &s.entries, &self.admins, &pins.bus_id, kid).ok()??;
        s.ledger_index.get(n).copied().flatten()
    }

    /// The auditor keys to pin at `now` (§6.4): the current key and, until its `until`, the
    /// retiring one. `None` while there is no `audit_key` entry or the latest one is still
    /// provisional: a key is pinned only from an entry final under a witnessed checkpoint
    /// (§9.6), never from config and never from the bus's `audit_key_info`.
    pub fn audit_pins(&self, now: i64) -> Option<AuditPins> {
        let a = self.audit.as_ref()?;
        if !self.subjects.get(registry::SUBJECT_ADMINS)?.is_final(&a.current.entry) {
            return None;
        }
        let pin = |k: &registry::AuditKey| AuditPin {
            akid: k.akid,
            pk: k.pk.clone(),
        };
        Some(AuditPins {
            current: pin(&a.current),
            retiring: a
                .retiring
                .as_ref()
                .filter(|(_, until)| now < *until)
                .map(|(k, _)| pin(k)),
        })
    }

    /// Verify and store a chain in memory (no network, no journal).
    fn accept(
        &mut self,
        subject: &str,
        entries: Vec<Vec<u8>>,
        provisional: Vec<[u8; 32]>,
        ledger_index: Vec<Option<u64>>,
        pins: &Pins,
    ) -> Result<(), ViewError> {
        let chain_err = |e: plasma_core_proto::Error| ViewError::Chain {
            subject: subject.to_string(),
            detail: e.to_string(),
        };
        let hashes: Vec<[u8; 32]> = entries.iter().map(|e| registry::entry_hash(e)).collect();
        let state = if subject == registry::SUBJECT_ADMINS {
            let chain =
                registry::verify_admins_chain_full(&entries, &pins.bootstrap, &pins.bus_id).map_err(chain_err)?;
            self.admins = chain.sets;
            self.audit = chain.audit;
            None
        } else {
            if self.admins.is_empty() {
                return Err(ViewError::Chain {
                    subject: subject.to_string(),
                    detail: "no verified admins chain yet".into(),
                });
            }
            Some(registry::verify_subject_chain(subject, &entries, &self.admins, &pins.bus_id).map_err(chain_err)?)
        };
        self.subjects.insert(
            subject.to_string(),
            Subject {
                state,
                entries,
                hashes,
                provisional,
                ledger_index,
            },
        );
        Ok(())
    }

    /// The witnessed `(size, root)` of `note` under the pins, through the one §10.4 check
    /// `plasma_core_proto::receipt::witnessed` (pin roles enforced, no self-witness).
    fn witnessed(note: &str, pins: &Pins) -> Option<(u64, [u8; 32])> {
        receipt::witnessed(note, pins.checkpoint_key.as_ref()?, &pins.witness_keys)
    }

    /// `registry_get` for `subject`, verified end to end, persisted. Refreshes the `admins`
    /// chain first when none is held yet.
    pub fn refresh<L: BusLink>(
        &mut self,
        link: &mut L,
        me: &Identity,
        pins: &Pins,
        subject: &str,
        journal: &mut Journal,
        now: i64,
    ) -> Result<&Subject, ViewError> {
        self.refresh_into(link, me, pins, subject, Some(journal), now)
    }

    /// [`ClientView::refresh`] with the same checks, held in this view only: nothing is written
    /// to the journal. For a reader beside the live writer, whose journal is the read-only
    /// inspector (a139 §S14 step 2, the `whoami` check).
    pub fn refresh_unpersisted<L: BusLink>(
        &mut self,
        link: &mut L,
        me: &Identity,
        pins: &Pins,
        subject: &str,
        now: i64,
    ) -> Result<&Subject, ViewError> {
        self.refresh_into(link, me, pins, subject, None, now)
    }

    fn refresh_into<L: BusLink>(
        &mut self,
        link: &mut L,
        me: &Identity,
        pins: &Pins,
        subject: &str,
        mut journal: Option<&mut Journal>,
        now: i64,
    ) -> Result<&Subject, ViewError> {
        if subject != registry::SUBJECT_ADMINS && self.admins.is_empty() {
            self.refresh_into(link, me, pins, registry::SUBJECT_ADMINS, journal.as_deref_mut(), now)?;
        }
        let req = bus::sign_request(
            me,
            &pins.bus_id,
            Args::RegistryGet {
                subject: subject.to_string(),
            },
            now,
        )?;
        let body = bus::request(link, "registry_get", &req)?;
        let Value::Map(m) = &body else {
            return Err(ViewError::Reply("not a map".into()));
        };
        let entries: Vec<Vec<u8>> = match bus::field(m, 1) {
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| {
                    v.as_bytes()
                        .cloned()
                        .ok_or_else(|| ViewError::Reply("entry is not bytes".into()))
                })
                .collect::<Result<_, _>>()?,
            _ => return Err(ViewError::Reply("entries".into())),
        };
        // §6: `proofs` is `[proof / null]`, one per entry, never omitted. Anything else is a
        // malformed answer; a short array would also leave the trailing entries neither proven
        // nor provisional, so an unproven chain would read as final.
        let proofs: Vec<Value> = match bus::field(m, 2) {
            Some(Value::Array(a)) => a.clone(),
            _ => return Err(ViewError::Reply("proofs".into())),
        };
        // one proof slot per entry, `proof / null` (protocol §6, `registry_get`). Any other
        // length is a malformed answer and is refused: an entry with no slot is never read as
        // proven (Q4-01).
        if proofs.len() != entries.len() {
            return Err(ViewError::BadProof {
                subject: subject.to_string(),
                detail: format!("{} proofs for {} entries", proofs.len(), entries.len()),
            });
        }
        let note = bus::field(m, 3).and_then(|v| v.as_text()).map(str::to_string);
        let hashes: Vec<[u8; 32]> = entries.iter().map(|e| registry::entry_hash(e)).collect();
        // monotonic: the held chain must be a prefix of the answer (§9.6). A divergence inside
        // the proven prefix is a regression; one inside the provisional suffix means an entry
        // the bus showed us has vanished before a checkpoint covered it: `registry_unexpected`.
        if let Some(held) = self.subjects.get(subject) {
            let common = held
                .hashes
                .iter()
                .zip(hashes.iter())
                .take_while(|(a, b)| a == b)
                .count();
            if common < held.hashes.len() {
                let vanished = &held.hashes[common];
                return Err(if held.provisional.contains(vanished) {
                    ViewError::Unexpected {
                        subject: subject.to_string(),
                        detail: format!("provisional entry {} vanished", hex::encode(&vanished[..8])),
                    }
                } else {
                    ViewError::Regressed {
                        subject: subject.to_string(),
                    }
                });
            }
        }
        // proofs under the witnessed note; anything else stays provisional
        let tree = note.as_deref().and_then(|n| Self::witnessed(n, pins));
        let mut provisional = Vec::new();
        let mut ledger_index = Vec::new();
        for ((h, p), raw) in hashes.iter().zip(proofs.iter()).zip(entries.iter()) {
            let bad = |d: &str| ViewError::BadProof {
                subject: subject.to_string(),
                detail: d.to_string(),
            };
            match (tree, p) {
                (Some(t), Value::Map(pm)) => {
                    // one check for every proof (§10.2): size is the note's, the leaf is an `ok`
                    // registry record of this entry whose own `i` is the proof's index, and
                    // the path walks to the root
                    let index =
                        receipt::proven_index(p, t, receipt::Leaf::Registry(h)).map_err(|e| bad(&e.to_string()))?;
                    // F-005 rule 1: the entry's ts (which picks the admin set that judges it)
                    // is not ahead of the bus time its ledger record carries; rule 2
                    // is the bus's at write time (registry::entry_time). The leaf is the one
                    // proven_index just checked.
                    let leaf = bus::field(pm, 4)
                        .and_then(|v| v.as_bytes())
                        .ok_or_else(|| bad("leaf"))?;
                    let (_, e) = ledger::parse(leaf).map_err(|e| bad(&format!("leaf: {e}")))?;
                    let (_, re) = registry::parse_entry(raw).map_err(|e| bad(&format!("entry: {e}")))?;
                    if registry::entry_time(re.ts, e.ts, &[]).is_err() {
                        return Err(bad("entry ts is ahead of its ledger record's bus time"));
                    }
                    ledger_index.push(Some(index));
                }
                _ => {
                    provisional.push(*h);
                    ledger_index.push(None);
                }
            }
        }
        self.accept(subject, entries.clone(), provisional.clone(), ledger_index, pins)?;
        if let Some(journal) = journal {
            let last = hashes.last().copied().unwrap_or([0; 32]);
            journal.put_registry(
                subject,
                &chain_blob(&entries, &provisional),
                &last,
                now,
                if provisional.is_empty() { None } else { Some(now) },
            )?;
        }
        Ok(self.subjects.get(subject).expect("just inserted"))
    }
}
