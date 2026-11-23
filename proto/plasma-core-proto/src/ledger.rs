// SPDX-License-Identifier: AGPL-3.0-only

//! Ledger entries (protocol §10.1): content-free, hash-linked records signed by the bus's ledger
//! key (purpose `ledger`). This module is the codec and the field rules; the Merkle tree and
//! checkpoints are §10.2–10.4 (M3).

pub mod space;

use crate::{Error, id};
use ciborium::Value;
use ed25519_dalek::{SigningKey, VerifyingKey};
use plasma_core_crypto::{canonical, sign};

pub const MAX_LABELS: usize = 8;
pub const MAX_LABEL: usize = 32;
/// `actor` of an entry for a failure before the signature verified (§7.4 steps 1–4).
pub const UNAUTHENTICATED: &str = "unauthenticated";
/// The label a `deny_summary` carries for the key id its refused requests claimed (§10.1).
pub const KID_LABEL_PREFIX: &str = "kid-";
/// The label of a `deny_summary` for failures counted after their minute was full, when the
/// claimed name and key id were no longer kept (§10.1). It says the attribution was dropped,
/// not that there was none.
pub const CAPPED_LABEL: &str = "capped";
/// The label of a `deny_summary` for failures of a minute whose counters the store could not
/// count, so the bus could not tell whether the minute was full and kept no claim (§10.1).
/// Apart from `capped` so that a reader can tell a full minute from a blind store.
pub const UNCOUNTED_LABEL: &str = "uncounted";
/// Hex digits of the kid kept in the label: 14 of its 16 bytes, so the label is 32 bytes.
pub const KID_LABEL_HEX: usize = MAX_LABEL - KID_LABEL_PREFIX.len();

/// F-215 cond 6: the outcome of the `security` entry at index 0 that pins a bus's bootstrap
/// registry entries (§10.1 "The `bootstrap` entry"). An outcome, not a §15 code.
pub const BOOTSTRAP: &str = "bootstrap";

/// The `ref` a bootstrap anchor carries: SHA-256 over a domain tag, the count, and the applied
/// bootstrap entries' hashes in the order they were applied. Order counts: the entries chain.
pub fn bootstrap_digest(applied: &[[u8; 32]]) -> [u8; 32] {
    let mut m = b"plasma-core f215 bootstrap anchor v1".to_vec();
    m.extend_from_slice(&(applied.len() as u64).to_be_bytes());
    for h in applied {
        m.extend_from_slice(h);
    }
    plasma_core_crypto::sha256(&m)
}

/// The label the bus writes on an audited `send` entry, beside nothing else (protocol §6.4). A
/// search hint, never evidence: whether a message was audited is decided from the signed header.
pub const AUD_LABEL_PREFIX: &str = "aud-";

/// The `aud-…` label for an auditor key id, truncated like [`kid_label`] to fit [`MAX_LABEL`].
pub fn aud_label(akid: &[u8; 16]) -> String {
    format!(
        "{AUD_LABEL_PREFIX}{}",
        &hex::encode(akid)[..MAX_LABEL - AUD_LABEL_PREFIX.len()]
    )
}

/// The `kid-…` label for a claimed key id.
pub fn kid_label(kid: &[u8; 16]) -> String {
    format!("{KID_LABEL_PREFIX}{}", &hex::encode(kid)[..KID_LABEL_HEX])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ev {
    Send,
    Deliver,
    Ack,
    Nack,
    LeaseExpired,
    Dead,
    /// F4 (§8.5): the first `hold` of a queue entry (contract v5.3).
    Hold,
    Failover,
    Deny,
    DenySummary,
    Security,
    Registry,
    Checkin,
    Checkpoint,
    /// A-119: one call, or one minute of folded calls, to a service behind the bus
    /// (contract §8).
    Call,
}

impl Ev {
    pub const ALL: [Ev; 15] = [
        Ev::Send,
        Ev::Deliver,
        Ev::Ack,
        Ev::Nack,
        Ev::LeaseExpired,
        Ev::Dead,
        Ev::Hold,
        Ev::Failover,
        Ev::Deny,
        Ev::DenySummary,
        Ev::Security,
        Ev::Registry,
        Ev::Checkin,
        Ev::Checkpoint,
        Ev::Call,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Ev::Send => "send",
            Ev::Deliver => "deliver",
            Ev::Ack => "ack",
            Ev::Nack => "nack",
            Ev::LeaseExpired => "lease_expired",
            Ev::Dead => "dead",
            Ev::Hold => "hold",
            Ev::Failover => "failover",
            Ev::Deny => "deny",
            Ev::DenySummary => "deny_summary",
            Ev::Security => "security",
            Ev::Registry => "registry",
            Ev::Checkin => "checkin",
            Ev::Checkpoint => "checkpoint",
            Ev::Call => "call",
        }
    }
    pub fn parse(s: &str) -> Option<Ev> {
        Ev::ALL.into_iter().find(|e| e.as_str() == s)
    }
}

/// A ledger entry's payload (§10.1). `v` is implicit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub i: u64,
    /// SHA-256 of entry i−1's bytes; all-zero for i = 0.
    pub prev: [u8; 32],
    pub ts: i64,
    pub ev: Ev,
    /// The authenticated caller, or [`UNAUTHENTICATED`].
    pub actor: String,
    pub peer: Option<String>,
    pub txn: Option<[u8; 16]>,
    pub step: Option<u64>,
    pub seq: Option<u64>,
    pub msg: Option<[u8; 32]>,
    pub bh: Option<[u8; 32]>,
    pub blen: Option<u64>,
    /// `ok` or a §15 code.
    pub outcome: String,
    pub labels: Vec<String>,
    pub ref_: Option<[u8; 32]>,
    pub claimed: Option<String>,
    pub count: Option<u64>,
}

fn int(v: i128) -> Value {
    Value::Integer(v.try_into().expect("fits"))
}
fn opt_bytes<const N: usize>(v: &Option<[u8; N]>) -> Value {
    match v {
        Some(b) => Value::Bytes(b.to_vec()),
        None => Value::Null,
    }
}
fn opt_uint(v: &Option<u64>) -> Value {
    match v {
        Some(n) => int(*n as i128),
        None => Value::Null,
    }
}
fn opt_text(v: &Option<String>) -> Value {
    match v {
        Some(t) => Value::Text(t.clone()),
        None => Value::Null,
    }
}

impl Entry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (int(1), int(1)),
            (int(2), int(self.i as i128)),
            (int(3), Value::Bytes(self.prev.to_vec())),
            (int(4), int(self.ts as i128)),
            (int(5), Value::Text(self.ev.as_str().into())),
            (int(6), Value::Text(self.actor.clone())),
            (int(7), opt_text(&self.peer)),
            (int(8), opt_bytes(&self.txn)),
            (int(9), opt_uint(&self.step)),
            (int(10), opt_uint(&self.seq)),
            (int(11), opt_bytes(&self.msg)),
            (int(12), opt_bytes(&self.bh)),
            (int(13), opt_uint(&self.blen)),
            (int(14), Value::Text(self.outcome.clone())),
            (
                int(15),
                Value::Array(self.labels.iter().map(|l| Value::Text(l.clone())).collect()),
            ),
            (int(16), opt_bytes(&self.ref_)),
            (int(17), opt_text(&self.claimed)),
            (int(18), opt_uint(&self.count)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Entry, Error> {
        let Value::Map(m) = v else {
            return Err(Error::header("ledger: not a map"));
        };
        if m.len() != 18 {
            return Err(Error::header("ledger: exactly 18 fields"));
        }
        let mut f: [Option<&Value>; 19] = [None; 19];
        for (k, val) in m {
            let Value::Integer(i) = k else {
                return Err(Error::header("ledger: key"));
            };
            let i: i128 = (*i).into();
            if !(1..=18).contains(&i) {
                return Err(Error::header("ledger: unknown key"));
            }
            f[i as usize] = Some(val);
        }
        let g = |k: usize| f[k].expect("all 18 present");
        let uint = |v: &Value, n: &str| -> Result<u64, Error> {
            match v {
                Value::Integer(i) => u64::try_from(i128::from(*i)).map_err(|_| Error::header(n)),
                _ => Err(Error::header(n)),
            }
        };
        let text = |v: &Value, n: &str| -> Result<String, Error> {
            match v {
                Value::Text(t) => Ok(t.clone()),
                _ => Err(Error::header(n)),
            }
        };
        fn bytes<const N: usize>(v: &Value, n: &str) -> Result<[u8; N], Error> {
            match v {
                Value::Bytes(b) => b.as_slice().try_into().map_err(|_| Error::header(n)),
                _ => Err(Error::header(n)),
            }
        }
        let opt = |v: &Value| !matches!(v, Value::Null);
        if uint(g(1), "v")? != 1 {
            return Err(Error::header("ledger: v"));
        }
        Ok(Entry {
            i: uint(g(2), "i")?,
            prev: bytes::<32>(g(3), "prev")?,
            ts: match g(4) {
                Value::Integer(i) => i64::try_from(i128::from(*i)).map_err(|_| Error::header("ts"))?,
                _ => return Err(Error::header("ts")),
            },
            ev: Ev::parse(&text(g(5), "ev")?).ok_or_else(|| Error::header("ev"))?,
            actor: text(g(6), "actor")?,
            peer: if opt(g(7)) { Some(text(g(7), "peer")?) } else { None },
            txn: if opt(g(8)) {
                Some(bytes::<16>(g(8), "txn")?)
            } else {
                None
            },
            step: if opt(g(9)) { Some(uint(g(9), "step")?) } else { None },
            seq: if opt(g(10)) { Some(uint(g(10), "seq")?) } else { None },
            msg: if opt(g(11)) {
                Some(bytes::<32>(g(11), "msg")?)
            } else {
                None
            },
            bh: if opt(g(12)) {
                Some(bytes::<32>(g(12), "bh")?)
            } else {
                None
            },
            blen: if opt(g(13)) { Some(uint(g(13), "blen")?) } else { None },
            outcome: text(g(14), "outcome")?,
            labels: match g(15) {
                Value::Array(a) => a.iter().map(|l| text(l, "labels")).collect::<Result<_, _>>()?,
                _ => return Err(Error::header("labels")),
            },
            ref_: if opt(g(16)) {
                Some(bytes::<32>(g(16), "ref")?)
            } else {
                None
            },
            claimed: if opt(g(17)) {
                Some(text(g(17), "claimed")?)
            } else {
                None
            },
            count: if opt(g(18)) { Some(uint(g(18), "count")?) } else { None },
        })
    }

    /// The hex prefix of the key id the refused requests named, when this entry has one: a
    /// `deny_summary`, or a `security` entry for a failure before authentication.
    ///
    /// On `forged_sender` the signature verified, so the key id is the forger's own. On every
    /// other code it is sender-chosen: it correlates refusals and never identifies anyone.
    pub fn claimed_kid(&self) -> Option<&str> {
        let unauthenticated_security = self.ev == Ev::Security && self.actor == UNAUTHENTICATED;
        if self.ev != Ev::DenySummary && !unauthenticated_security {
            return None;
        }
        self.labels.iter().find_map(|l| l.strip_prefix(KID_LABEL_PREFIX))
    }

    /// True on a `deny_summary` for failures whose claims were dropped because their minute
    /// was full. Its `claimed` and key id are absent by rule, not because none was sent.
    pub fn capped(&self) -> bool {
        self.ev == Ev::DenySummary && self.labels.iter().any(|l| l == CAPPED_LABEL)
    }

    /// True on a `deny_summary` for failures whose claims were dropped because the store could
    /// not count their minute. Like [`Entry::capped`], it names no one by rule.
    pub fn uncounted(&self) -> bool {
        self.ev == Ev::DenySummary && self.labels.iter().any(|l| l == UNCOUNTED_LABEL)
    }

    /// Where a `kid-` label is read as a claimed key id, it must be one: at most one such
    /// label, [`KID_LABEL_HEX`] lowercase hex digits. Otherwise a tag that merely starts with
    /// the prefix would be shown as a key id. A capped summary names no one at all. The labels
    /// of a `deny_summary` are a closed list: the key id label and the two marks, nothing else,
    /// so a reader never has to guess what an unknown word on a refusal means.
    fn validate_refusal_labels(&self) -> Result<(), Error> {
        let unauthenticated_security = self.ev == Ev::Security && self.actor == UNAUTHENTICATED;
        if self.ev != Ev::DenySummary && !unauthenticated_security {
            return Ok(());
        }
        let mut kids = self.labels.iter().filter_map(|l| l.strip_prefix(KID_LABEL_PREFIX));
        let lower_hex = |k: &str| k.len() == KID_LABEL_HEX && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if kids.next().is_some_and(|k| !lower_hex(k)) || kids.next().is_some() {
            return Err(Error::header("ledger: one well-formed kid- label at most"));
        }
        let known = |l: &String| l.starts_with(KID_LABEL_PREFIX) || l == CAPPED_LABEL || l == UNCOUNTED_LABEL;
        if self.ev == Ev::DenySummary && !self.labels.iter().all(known) {
            return Err(Error::header(
                "ledger: a deny_summary carries a kid- label, capped or uncounted, and no other label",
            ));
        }
        let claims_dropped = self.capped() || self.uncounted();
        if claims_dropped && (self.claimed.is_some() || self.claimed_kid().is_some()) {
            return Err(Error::header(
                "ledger: a capped or uncounted summary names no sender and no key id",
            ));
        }
        if self.capped() && self.uncounted() {
            return Err(Error::header("ledger: a summary is capped or uncounted, not both"));
        }
        Ok(())
    }

    /// The bootstrap anchor's exact shape (§10.1): index 0, a `security` entry by
    /// `unauthenticated` with outcome `bootstrap`, a `ref`, no labels, and every other optional
    /// field null. `claimed` is otherwise legal on such an entry, so a forged anchor could carry
    /// a name without the null rule (QA reader (a)).
    pub fn is_bootstrap_anchor(&self) -> bool {
        self.i == 0
            && self.ev == Ev::Security
            && self.actor == UNAUTHENTICATED
            && self.outcome == BOOTSTRAP
            && self.ref_.is_some()
            && self.labels.is_empty()
            && self.peer.is_none()
            && self.txn.is_none()
            && self.step.is_none()
            && self.seq.is_none()
            && self.msg.is_none()
            && self.bh.is_none()
            && self.blen.is_none()
            && self.claimed.is_none()
            && self.count.is_none()
    }

    /// §10.1 rules: `prev` all-zero exactly for i = 0; `actor` an id or `unauthenticated`;
    /// `peer` a channel name; `outcome` `ok` or a code token; labels bounded; `claimed` only on
    /// `deny_summary`/`security` with an unauthenticated actor; `count` only on `deny_summary`.
    pub fn validate(&self) -> Result<(), Error> {
        if self.outcome == BOOTSTRAP && !self.is_bootstrap_anchor() {
            return Err(Error::header("ledger: bootstrap only as the anchor at i = 0"));
        }
        let zero = self.prev.iter().all(|b| *b == 0);
        if zero != (self.i == 0) {
            return Err(Error::header("ledger: prev all-zero exactly at i = 0"));
        }
        if self.ts < 0 {
            return Err(Error::header("ledger: ts"));
        }
        if self.actor != UNAUTHENTICATED && !id::valid_id(&self.actor) {
            return Err(Error::header("ledger: actor"));
        }
        if let Some(p) = &self.peer {
            // kind `call` names a service path (a pattern on a refused `options`); every other
            // kind names a channel, and a path there is refused (contract §8.1)
            let ok = if self.ev == Ev::Call {
                crate::path::valid_path(p) || crate::path::valid_pattern(p)
            } else {
                crate::Rcp::parse(p).is_some()
            };
            if !ok {
                return Err(Error::header("ledger: peer"));
            }
        }
        if self.ev == Ev::Call {
            if self.actor == UNAUTHENTICATED {
                return Err(Error::header("ledger: call needs an authenticated actor"));
            }
            if self.peer.is_none() {
                return Err(Error::header("ledger: call needs a path"));
            }
            if self.txn.is_some() || self.step.is_some() || self.seq.is_some() || self.msg.is_some() {
                return Err(Error::header("ledger: call carries no message fields"));
            }
            if self.count == Some(0) {
                return Err(Error::header("ledger: call count"));
            }
        }
        if self.outcome != "ok" && !id::valid_token(&self.outcome) {
            return Err(Error::header("ledger: outcome"));
        }
        if self.labels.len() > MAX_LABELS || self.labels.iter().any(|l| l.is_empty() || l.len() > MAX_LABEL) {
            return Err(Error::header("ledger: labels"));
        }
        if self.claimed.is_some()
            && !(matches!(self.ev, Ev::DenySummary | Ev::Security) && self.actor == UNAUTHENTICATED)
        {
            return Err(Error::header("ledger: claimed only with an unauthenticated actor"));
        }
        if let Some(c) = &self.claimed
            && !id::valid_id(c)
        {
            return Err(Error::header("ledger: claimed"));
        }
        if self.ev != Ev::Call && self.count.is_some() != matches!(self.ev, Ev::DenySummary | Ev::Checkpoint) {
            return Err(Error::header("ledger: count exactly on deny_summary and checkpoint"));
        }
        self.validate_refusal_labels()
    }

    /// Deterministic payload bytes (what `entry_hash` is over is the whole signed entry; this is
    /// the COSE payload).
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(canonical::encode(&self.to_value())?)
    }

    /// The signed entry: COSE_Sign1 by the ledger key with purpose `ledger` (§4, §10.1).
    pub fn sign(&self, ledger_key: &SigningKey, ledger_kid: &[u8; 16], bus_id: &str) -> Result<Vec<u8>, Error> {
        let payload = self.encode()?;
        Ok(sign::sign1(
            ledger_key,
            ledger_kid,
            &sign::content_type("ledger"),
            &plasma_core_crypto::domain(bus_id, "ledger"),
            &payload,
        )?)
    }
}

/// `entry_hash = SHA-256(bytes)` of the signed entry (§10.1).
pub fn entry_hash(signed: &[u8]) -> [u8; 32] {
    plasma_core_crypto::sha256(signed)
}

/// Parse a signed entry (strict) and validate its fields; the signature is checked by
/// [`verify`], which needs the pinned ledger key.
pub fn parse(signed: &[u8]) -> Result<(sign::Sign1<'_>, Entry), Error> {
    let (s, _) = sign::parse(signed)?;
    if s.content_type != sign::content_type("ledger") {
        return Err(Error::header("ledger: content type"));
    }
    let v = canonical::decode_strict(s.payload)?;
    let e = Entry::from_value(&v)?;
    e.validate()?;
    Ok((s, e))
}

pub fn verify(signed: &[u8], ledger_pk: &VerifyingKey, bus_id: &str) -> Result<Entry, Error> {
    let (s, e) = parse(signed)?;
    sign::verify(&s, ledger_pk, &plasma_core_crypto::domain(bus_id, "ledger"))?;
    Ok(e)
}

/// What a reader makes of one signed entry (A-119 contract 8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// A kind this build knows, with every field rule checked.
    Known(Box<Entry>),
    /// Signed by the ledger key, but of a kind this build does not know. A reader checks its
    /// place in the chain, counts it, shows it as `unknown` and goes on.
    Unknown(Link),
    /// A space kind this build knows (spaces spec §5.5): 19 fields, every rule checked.
    Space(Box<space::SpaceEntry>),
}

impl Read {
    /// The entry's place in the chain, whatever its kind.
    pub fn link(&self) -> (u64, [u8; 32]) {
        match self {
            Read::Known(e) => (e.i, e.prev),
            Read::Unknown(l) => (l.i, l.prev),
            Read::Space(e) => (e.i, e.prev),
        }
    }
}

/// The part of an entry that every reader needs whatever its kind: its place in the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub i: u64,
    pub prev: [u8; 32],
    pub ts: i64,
}

impl Link {
    /// Reads fields 1 to 4 and ignores the rest: a kind this build does not know may carry
    /// fields it does not know either.
    fn from_value(v: &Value) -> Result<Link, Error> {
        let uint = |key: i128, name: &str| match field(v, key) {
            Some(Value::Integer(n)) => u64::try_from(i128::from(*n)).map_err(|_| Error::header(name)),
            _ => Err(Error::header(name)),
        };
        if uint(1, "ledger: v")? != 1 {
            return Err(Error::header("ledger: v"));
        }
        let i = uint(2, "ledger: i")?;
        let ts = i64::try_from(uint(4, "ledger: ts")?).map_err(|_| Error::header("ledger: ts"))?;
        let prev: [u8; 32] = match field(v, 3) {
            Some(Value::Bytes(b)) => b.as_slice().try_into().map_err(|_| Error::header("ledger: prev"))?,
            _ => return Err(Error::header("ledger: prev")),
        };
        if prev.iter().all(|b| *b == 0) != (i == 0) {
            return Err(Error::header("ledger: prev all-zero exactly at i = 0"));
        }
        Ok(Link { i, prev, ts })
    }
}

fn field(v: &Value, key: i128) -> Option<&Value> {
    let Value::Map(m) = v else { return None };
    m.iter()
        .find(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == key))
        .map(|(_, val)| val)
}

/// Verify a signed entry the way a reader must (A-119 contract 8.4): the signature is checked
/// first and always. An entry of a known kind then meets every rule [`verify`] applies, so a
/// broken entry of a known kind is still an error and never passes as `unknown`. An entry of a
/// kind this build does not know yields only its [`Link`].
///
/// Writers and anything that acts on an entry's fields keep using [`verify`].
pub fn read(signed: &[u8], ledger_pk: &VerifyingKey, bus_id: &str) -> Result<Read, Error> {
    let (s, _) = sign::parse(signed)?;
    if s.content_type != sign::content_type("ledger") {
        return Err(Error::header("ledger: content type"));
    }
    sign::verify(&s, ledger_pk, &plasma_core_crypto::domain(bus_id, "ledger"))?;
    let v = canonical::decode_strict(s.payload)?;
    let Some(Value::Text(kind)) = field(&v, 5) else {
        return Err(Error::header("ledger: ev"));
    };
    if space::SpKind::parse(kind).is_some() {
        // A space kind has 19 fields and an old kind 18 (§5.5): each parser refuses the other
        // count, so neither shape passes as the other.
        let e = space::SpaceEntry::from_value(&v)?;
        e.validate()?;
        return Ok(Read::Space(Box::new(e)));
    }
    if Ev::parse(kind).is_none() {
        // Not every text is a kind from a later build: only a name of the shape every kind
        // has. Anything else in field 5 is a broken entry, and is refused like one.
        if !kind_name(kind) {
            return Err(Error::header("ledger: ev"));
        }
        return Ok(Read::Unknown(Link::from_value(&v)?));
    }
    let e = Entry::from_value(&v)?;
    e.validate()?;
    Ok(Read::Known(Box::new(e)))
}

/// The shape of an event name, known or not: `[a-z][a-z0-9_]{0,23}`.
fn kind_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=24).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> Entry {
        Entry {
            i: 0,
            prev: [0; 32],
            ts: 1_800_000_000,
            ev: Ev::Send,
            actor: "heidi".into(),
            peer: Some("inbox:ivan".into()),
            txn: Some([1; 16]),
            step: Some(1),
            seq: Some(1),
            msg: Some([2; 32]),
            bh: Some([3; 32]),
            blen: Some(29),
            outcome: "ok".into(),
            labels: vec![],
            ref_: None,
            claimed: None,
            count: None,
        }
    }

    #[test]
    fn sign_parse_verify_roundtrip() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let e = sample();
        let signed = e.sign(&sk, &[9; 16], "bus").unwrap();
        let back = verify(&signed, &sk.verifying_key(), "bus").unwrap();
        assert_eq!(back, e);
        assert!(verify(&signed, &sk.verifying_key(), "other").is_err());
        assert_eq!(entry_hash(&signed), plasma_core_crypto::sha256(&signed));
    }

    #[test]
    fn rules() {
        let mut e = sample();
        e.i = 1;
        assert!(e.encode().is_err(), "prev zero at i = 1");
        let mut e = sample();
        e.claimed = Some("x".into());
        assert!(e.encode().is_err(), "claimed on a send");
        let mut e = sample();
        e.ev = Ev::DenySummary;
        e.actor = UNAUTHENTICATED.into();
        e.claimed = Some("ivan".into());
        assert!(e.encode().is_err(), "deny_summary needs count");
        e.count = Some(3);
        e.encode().unwrap();
        let mut e = sample();
        e.labels = vec!["x".repeat(33)];
        assert!(e.encode().is_err(), "label too long");
        let mut e = sample();
        e.peer = Some("ivan".into());
        assert!(e.encode().is_err(), "peer must be a channel");
    }

    /// `e` signed as the ledger would sign it, after `change` has edited the payload map. This is
    /// how a test writes what `Entry` refuses to: a kind or a field this build does not know.
    fn signed_with(e: &Entry, sk: &SigningKey, change: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
        let Value::Map(mut m) = e.to_value() else {
            unreachable!("an entry is a map")
        };
        change(&mut m);
        let payload = canonical::encode(&Value::Map(m)).unwrap();
        let aad = plasma_core_crypto::domain("bus", "ledger");
        sign::sign1(sk, &[9; 16], &sign::content_type("ledger"), &aad, &payload).unwrap()
    }

    fn set(m: &mut [(Value, Value)], key: i128, to: Value) {
        let slot = m.iter_mut().find(|(k, _)| *k == int(key)).expect("the field is there");
        slot.1 = to;
    }

    #[test]
    fn a_known_kind_reads_as_itself() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let signed = sample().sign(&sk, &[9; 16], "bus").unwrap();
        assert_eq!(
            read(&signed, &sk.verifying_key(), "bus").unwrap(),
            Read::Known(Box::new(sample()))
        );
    }

    #[test]
    fn an_unknown_kind_reads_as_its_place_in_the_chain() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let mut e = sample();
        e.i = 4;
        e.prev = [5; 32];
        let signed = signed_with(&e, &sk, |m| {
            set(m, 5, Value::Text("a_kind_from_the_future".into()));
            // A new kind may bring a new field, and may use an old one in a new way.
            set(m, 7, Value::Text("not/a/channel".into()));
            m.push((int(19), Value::Text("new".into())));
        });
        let link = Link {
            i: 4,
            prev: [5; 32],
            ts: e.ts,
        };
        assert_eq!(read(&signed, &sk.verifying_key(), "bus").unwrap(), Read::Unknown(link));
        assert!(
            verify(&signed, &sk.verifying_key(), "bus").is_err(),
            "the strict reader still refuses it"
        );
    }

    #[test]
    fn an_unknown_kind_is_still_refused_without_a_good_signature_or_a_place_in_the_chain() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let other = SigningKey::from_bytes(&[8; 32]);
        let future = |m: &mut Vec<(Value, Value)>| set(m, 5, Value::Text("future".into()));

        let signed = signed_with(&sample(), &sk, future);
        assert!(read(&signed, &other.verifying_key(), "bus").is_err(), "another key");
        assert!(read(&signed, &sk.verifying_key(), "other").is_err(), "another bus");

        let no_prev = signed_with(&sample(), &sk, |m| {
            future(m);
            set(m, 3, Value::Null);
        });
        assert!(read(&no_prev, &sk.verifying_key(), "bus").is_err(), "no prev");

        let zero_prev_late = signed_with(&sample(), &sk, |m| {
            future(m);
            set(m, 2, int(3));
        });
        assert!(
            read(&zero_prev_late, &sk.verifying_key(), "bus").is_err(),
            "prev all-zero at i = 3"
        );

        let no_kind = signed_with(&sample(), &sk, |m| set(m, 5, Value::Null));
        assert!(read(&no_kind, &sk.verifying_key(), "bus").is_err(), "no kind at all");
    }

    #[test]
    fn an_unknown_kind_must_still_have_the_shape_of_a_kind() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        for name in Ev::ALL.map(|e| e.as_str()) {
            assert!(kind_name(name), "{name}: every kind this build knows has the shape");
        }
        let longest = "a".repeat(24);
        for (name, ok) in [
            ("later", true),
            ("x", true),
            ("v2_kind_9", true),
            (longest.as_str(), true),
            ("", false),
            ("Later", false),
            ("9lives", false),
            ("_x", false),
            ("a-b", false),
            ("a b", false),
            ("a.b", false),
            ("caf\u{e9}", false),
            (&"a".repeat(25), false),
        ] {
            let signed = signed_with(&sample(), &sk, |m| set(m, 5, Value::Text(name.into())));
            assert_eq!(read(&signed, &sk.verifying_key(), "bus").is_ok(), ok, "{name:?}");
        }
    }

    #[test]
    fn a_broken_entry_of_a_known_kind_never_passes_as_unknown() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        // A `send` that carries a count breaks a field rule.
        let signed = signed_with(&sample(), &sk, |m| set(m, 18, int(2)));
        assert!(read(&signed, &sk.verifying_key(), "bus").is_err());
    }

    #[test]
    fn a_deny_summary_takes_no_label_outside_the_closed_list() {
        let mut e = sample();
        e.ev = Ev::DenySummary;
        e.actor = UNAUTHENTICATED.into();
        e.count = Some(3);
        for allowed in [
            vec![],
            vec![kid_label(&[0xab; 16])],
            vec![CAPPED_LABEL.into()],
            vec![UNCOUNTED_LABEL.into()],
        ] {
            e.labels = allowed;
            e.encode().unwrap();
        }
        // Any other word is refused, alone or beside a label the list knows.
        for unknown in [
            vec!["foo".to_string()],
            vec![kid_label(&[0xab; 16]), "foo".into()],
            vec![CAPPED_LABEL.into(), "subject-alice".into()],
            vec!["Capped".into()],
        ] {
            e.labels = unknown;
            assert!(e.encode().is_err(), "{:?}", e.labels);
        }
        // The list is the summary's only: an unauthenticated security entry keeps its own
        // labels (registry_tamper names the subject), and any other entry takes a hook's tags.
        let mut tamper = e.clone();
        tamper.ev = Ev::Security;
        tamper.count = None;
        tamper.labels = vec!["subject-alice".into()];
        tamper.encode().unwrap();
        let mut tagged = sample();
        tagged.labels = vec!["foo".into()];
        tagged.encode().unwrap();
    }

    #[test]
    fn every_ev_is_in_the_spec() {
        let spec = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/protocol.md")).unwrap();
        for ev in Ev::ALL {
            assert!(
                spec.contains(&format!("`{}`", ev.as_str())),
                "{} missing from §10.1",
                ev.as_str()
            );
        }
    }

    fn call() -> Entry {
        Entry {
            ev: Ev::Call,
            peer: Some("/s/svc/memory/homelab/memory_recall".into()),
            txn: None,
            step: None,
            seq: None,
            msg: None,
            bh: None,
            blen: None,
            labels: vec!["class-read".into(), "st-200".into(), "rule-r1".into()],
            ..sample()
        }
    }

    #[test]
    fn a_call_entry_names_a_path_and_nothing_else_may() {
        call().encode().unwrap();
        let mut e = call();
        e.count = Some(41);
        e.labels.push("fold-60".into());
        e.encode().unwrap();
        let mut e = call();
        e.peer = Some("/s/svc/memory/**".into());
        e.encode().unwrap();
        for bad in [
            "inbox:ivan",
            "s/svc/memory/a/x",
            "/s/svc/Memory/a/x",
            "/s/svc/memory//x",
            "/s/svc/memory/../x",
            "/memory/a/x",
        ] {
            let mut e = call();
            e.peer = Some(bad.into());
            assert!(e.encode().is_err(), "{bad}");
        }
        let mut e = call();
        e.peer = None;
        assert!(e.encode().is_err(), "no path");
        let mut e = call();
        e.count = Some(0);
        assert!(e.encode().is_err(), "count 0");
        let mut e = call();
        e.seq = Some(1);
        assert!(e.encode().is_err(), "seq on a call");
        let mut e = call();
        e.actor = UNAUTHENTICATED.into();
        assert!(e.encode().is_err(), "an unproven caller writes no call entry");
        // a path in any other kind is refused
        for ev in Ev::ALL {
            if ev == Ev::Call {
                continue;
            }
            let mut e = sample();
            e.ev = ev;
            e.peer = Some("/s/svc/memory/homelab/memory_recall".into());
            assert!(e.validate().is_err(), "{}", ev.as_str());
        }
    }

    #[test]
    fn a_claimed_kid_label_fills_one_label_and_reads_back_only_on_an_unauthenticated_failure() {
        let kid = [0xab; 16];
        let label = kid_label(&kid);
        assert_eq!(label.len(), MAX_LABEL);
        let mut e = sample();
        e.ev = Ev::DenySummary;
        e.actor = UNAUTHENTICATED.into();
        e.count = Some(3);
        assert_eq!(e.claimed_kid(), None);
        e.labels = vec![label];
        e.encode().unwrap();
        assert_eq!(e.claimed_kid(), Some(&hex::encode(kid)[..KID_LABEL_HEX]));
        // a security entry for a failure before authentication names the key id too
        e.ev = Ev::Security;
        e.count = None;
        e.encode().unwrap();
        assert!(e.claimed_kid().is_some());
        // where it is read as a key id it must be one, and the only one
        for bad in [
            vec!["kid-not-a-key-id".to_string()],
            vec![format!("kid-{}", "AB".repeat(14))],
            vec![e.labels[0].clone(), kid_label(&[0xcd; 16])],
        ] {
            let mut tagged = e.clone();
            tagged.labels = bad;
            assert!(tagged.encode().is_err(), "{:?}", tagged.labels);
        }
        // a capped summary says the claims were dropped, so it carries none
        let mut capped = e.clone();
        capped.ev = Ev::DenySummary;
        capped.count = Some(3);
        capped.labels = vec![CAPPED_LABEL.into()];
        capped.encode().unwrap();
        assert!(capped.capped());
        capped.labels.push(e.labels[0].clone());
        assert!(capped.encode().is_err(), "capped with a key id");
        capped.labels.pop();
        capped.claimed = Some("alice".into());
        assert!(capped.encode().is_err(), "capped with a claimed name");
        // the same holds for a minute the store could not count, and the two marks exclude
        // each other: one says the minute was full, the other that nobody could tell
        let mut uncounted = e.clone();
        uncounted.ev = Ev::DenySummary;
        uncounted.count = Some(3);
        uncounted.labels = vec![UNCOUNTED_LABEL.into()];
        uncounted.encode().unwrap();
        assert!(uncounted.uncounted() && !uncounted.capped());
        uncounted.labels.push(CAPPED_LABEL.into());
        assert!(uncounted.encode().is_err(), "capped and uncounted");
        uncounted.labels = vec![UNCOUNTED_LABEL.into(), e.labels[0].clone()];
        assert!(uncounted.encode().is_err(), "uncounted with a key id");
        uncounted.labels.pop();
        uncounted.claimed = Some("alice".into());
        assert!(uncounted.encode().is_err(), "uncounted with a claimed name");
        assert!(!e.capped());
        // the same label on any other entry is a hook's tag, never a claimed key id
        let mut send = sample();
        send.labels = e.labels.clone();
        assert_eq!(send.claimed_kid(), None);
        let mut by_a_known_actor = send.clone();
        by_a_known_actor.ev = Ev::Security;
        assert_eq!(by_a_known_actor.claimed_kid(), None);
    }

    /// F-215 cond 6 (§10.1): outcome `bootstrap` is valid only as the exact anchor at i = 0.
    #[test]
    fn bootstrap_is_the_anchor_at_0_or_refused() {
        let anchor = Entry {
            i: 0,
            prev: [0; 32],
            ts: 1,
            ev: Ev::Security,
            actor: UNAUTHENTICATED.into(),
            peer: None,
            txn: None,
            step: None,
            seq: None,
            msg: None,
            bh: None,
            blen: None,
            outcome: BOOTSTRAP.into(),
            labels: vec![],
            ref_: Some(bootstrap_digest(&[[1; 32], [2; 32]])),
            claimed: None,
            count: None,
        };
        assert!(anchor.is_bootstrap_anchor());
        anchor.validate().unwrap();
        let bent: [fn(&mut Entry); 7] = [
            |e| {
                e.i = 1;
                e.prev = [9; 32]
            },
            |e| e.ev = Ev::Deny,
            |e| e.ref_ = None,
            |e| e.labels = vec!["x".into()],
            |e| e.claimed = Some("alice".into()),
            |e| e.count = Some(1),
            |e| e.peer = Some("alice".into()),
        ];
        for b in bent {
            let mut e = anchor.clone();
            b(&mut e);
            assert!(!e.is_bootstrap_anchor());
            assert!(e.validate().is_err(), "{e:?}");
        }
        // order and count are bound
        assert_ne!(
            bootstrap_digest(&[[1; 32], [2; 32]]),
            bootstrap_digest(&[[2; 32], [1; 32]])
        );
        assert_ne!(bootstrap_digest(&[]), bootstrap_digest(&[[0; 32]]));
    }
}
