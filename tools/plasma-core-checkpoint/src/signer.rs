// SPDX-License-Identifier: AGPL-3.0-only

//! One signer round: the §10.3 procedure.

use crate::Error;
use crate::mirror::Mirror;
use ciborium::Value;
use ed25519_dalek::{SigningKey, VerifyingKey};
use plasma_core_client::bus::{self as link, BusLink, Identity};
use plasma_core_proto::checkpoint::{self, Checkpoint, Known, SIG_TYPE_ED25519, WitnessRequest};
use plasma_core_proto::ledger;
use plasma_core_proto::request::{Args, MAX_LEDGER_PAGE};

/// Everything the signer pins.
pub struct Pins {
    pub bus_id: String,
    pub identity: Identity,
    /// The checkpoint key and its note name. It signs notes and nothing else.
    pub checkpoint_name: String,
    pub checkpoint_key: SigningKey,
    /// The ledger key's public half: every entry must carry its signature.
    pub ledger_pk: VerifyingKey,
}

impl Pins {
    pub fn known(&self) -> Known {
        Known {
            name: self.checkpoint_name.clone(),
            pubkey: self.checkpoint_key.verifying_key().to_bytes(),
            sig_type: SIG_TYPE_ED25519,
        }
    }
}

/// What a witness answered (§10.4): the cosigned note, or the size it last cosigned when our
/// `old` was wrong (the signer then resends with the right consistency proof).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessReply {
    Cosigned(String),
    Conflict(u64),
}

/// A witness: takes the encoded [`WitnessRequest`] text, returns its reply.
pub type Witness<'a> = &'a mut dyn FnMut(&str) -> Result<WitnessReply, Error>;

/// The §10.4 message: `old`, the consistency proof from `old` to `size` over the mirror, the note.
fn witness_request(mirror: &Mirror, old: u64, size: u64, note: &str) -> Result<String, Error> {
    let proof = if old == 0 {
        vec![]
    } else {
        let refs: Vec<&[u8]> = mirror.entries()[..size as usize].iter().map(|e| e.as_slice()).collect();
        plasma_core_crypto::merkle::consistency_proof(&refs, old as usize)
            .ok_or_else(|| Error::Mirror(format!("no consistency proof from {old} to {size}")))?
    };
    Ok(WitnessRequest {
        old,
        proof,
        note: note.to_string(),
    }
    .encode())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing new since the last signed checkpoint (or an empty ledger).
    Unchanged { size: u64 },
    Signed {
        size: u64,
        root: [u8; 32],
        witnessed: bool,
        /// The index of the `checkpoint` ledger entry the bus wrote.
        index: u64,
    },
}

/// A signed §7 request from the signer's identity (shared code, design D16).
pub fn signed_request(pins: &Pins, args: Args, now: i64) -> Result<Vec<u8>, Error> {
    Ok(link::sign_request(&pins.identity, &pins.bus_id, args, now)?)
}

/// `ledger_get`: one page and the ledger size as the bus reports it (unverified).
fn ledger_get<L: BusLink>(
    link: &mut L,
    pins: &Pins,
    from: u64,
    to: u64,
    now: i64,
) -> Result<(Vec<Vec<u8>>, u64), Error> {
    let req = signed_request(pins, Args::LedgerGet { from, to }, now)?;
    let body = link::request(link, "ledger_get", &req)?;
    let Value::Map(m) = &body else {
        return Err(Error::Reply("ledger_get: not a map".into()));
    };
    let entries = match link::field(m, 1) {
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_bytes()
                    .cloned()
                    .ok_or_else(|| Error::Reply("ledger_get: entry is not bytes".into()))
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(Error::Reply("ledger_get: entries".into())),
    };
    let size = link::uint(m, 2, "ledger_get.size")?;
    Ok((entries, size))
}

/// One round of the §10.3 signer procedure.
///
/// 1. Read the head (and the first page past the mirror). A ledger shorter than the mirror
///    means history was cut: refuse. If nothing but `checkpoint` records was added since the
///    last signed size, there is nothing to sign.
/// 2. Verify every new entry (ledger-key signature, next index, `prev` links to the mirror's
///    last entry) and append it to the mirror. Any failure: refuse, mirror unchanged past it.
///    An entry of a kind this build does not know is verified the same way and covered too
///    (A-119 contract 8.4 rule 2): a checkpoint may cover entries its signer could not read.
/// 3. Compute the root over the mirror; check it still reproduces the last signed root.
/// 4. Sign the note, have it witnessed, submit it, record what was signed.
pub fn round<L: BusLink>(
    link: &mut L,
    pins: &Pins,
    mirror: &mut Mirror,
    witness: Option<Witness<'_>>,
    now: i64,
) -> Result<Outcome, Error> {
    let from = mirror.len();
    let (mut page, size) = ledger_get(link, pins, from, from + MAX_LEDGER_PAGE, now)?;
    if size < from {
        return Err(Error::Ledger(format!(
            "the bus reports {size} entries but the mirror holds {from}: history was cut"
        )));
    }
    let mut next = from;
    loop {
        for bytes in page.drain(..) {
            if next >= size {
                break; // never run past the head we read: one consistent view per round
            }
            // a kind this build does not know is still signed, indexed and linked (contract §8.4)
            let link = ledger::read(&bytes, &pins.ledger_pk, &pins.bus_id)
                .map_err(|e| Error::Ledger(format!("entry {next}: {e}")))?
                .link();
            if link.0 != next {
                return Err(Error::Ledger(format!("entry {next} carries index {}", link.0)));
            }
            let want_prev = match mirror.last() {
                Some(prev) => plasma_core_crypto::sha256(prev),
                None => [0; 32],
            };
            if link.1 != want_prev {
                return Err(Error::Ledger(format!(
                    "entry {next}: prev does not link to the mirror's last entry"
                )));
            }
            mirror.append(&bytes)?;
            next += 1;
        }
        if next >= size {
            break;
        }
        let (p, _) = ledger_get(link, pins, next, (next + MAX_LEDGER_PAGE).min(size), now)?;
        if p.is_empty() {
            return Err(Error::Ledger(format!("the bus returned no entries from {next}")));
        }
        page = p;
    }
    if size == 0 {
        return Ok(Outcome::Unchanged { size });
    }
    if let Some((last_size, last_root)) = mirror.signed() {
        // our own `checkpoint` records grow the ledger too; a tree whose only growth is those
        // records carries nothing new, and signing it would checkpoint checkpoints forever
        let only_records = mirror.entries()[last_size as usize..size as usize]
            .iter()
            .all(|b| matches!(ledger::parse(b), Ok((_, e)) if e.ev == ledger::Ev::Checkpoint));
        if last_size == size || only_records {
            return Ok(Outcome::Unchanged { size });
        }
        if mirror.root(last_size) != last_root {
            return Err(Error::Mirror(
                "the mirror no longer reproduces the last signed root".into(),
            ));
        }
    }
    let root = mirror.root(size);
    let head = ledger::entry_hash(mirror.last().expect("size > 0"));
    let cp = Checkpoint {
        origin: Checkpoint::origin_for(&pins.bus_id),
        size,
        root,
        extensions: vec![format!("ts {now}"), format!("head {}", checkpoint::base64(&head))],
    };
    let text = cp.text();
    let mut note = checkpoint::sign(&text, &pins.checkpoint_name, &pins.checkpoint_key)?;
    if let Some(w) = witness {
        // what we last signed is what the witness last saw, unless it missed a round: then it
        // tells us its size and we prove consistency from there instead
        let old = mirror.signed().map(|(s, _)| s).unwrap_or(0);
        let mut reply = w(&witness_request(mirror, old, size, &note)?)?;
        if let WitnessReply::Conflict(theirs) = reply {
            if theirs > size {
                return Err(Error::Witness(format!("the witness is ahead of us at size {theirs}")));
            }
            reply = w(&witness_request(mirror, theirs, size, &note)?)?;
        }
        let cosigned = match reply {
            WitnessReply::Cosigned(n) => n,
            WitnessReply::Conflict(n) => return Err(Error::Witness(format!("conflict persists at size {n}"))),
        };
        let (text2, _) = checkpoint::split(&cosigned)?;
        if text2 != text {
            return Err(Error::Witness("the witness returned a different checkpoint".into()));
        }
        checkpoint::verify(&cosigned, &[pins.known()]).map_err(|e| Error::Witness(format!("cosigned note: {e}")))?;
        note = cosigned;
    }
    let req = signed_request(pins, Args::CheckpointPut { note: note.clone() }, now)?;
    let body = link::request(link, "checkpoint_put", &req)?;
    let Value::Map(m) = &body else {
        return Err(Error::Reply("checkpoint_put: not a map".into()));
    };
    let witnessed = matches!(link::field(m, 2), Some(Value::Bool(true)));
    let index = link::uint(m, 3, "checkpoint_put.index")?;
    mirror.record_signed(size, root, &note)?;
    Ok(Outcome::Signed {
        size,
        root,
        witnessed,
        index,
    })
}
