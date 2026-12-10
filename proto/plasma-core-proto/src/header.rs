// SPDX-License-Identifier: AGPL-3.0-only

//! The envelope header (protocol §5.1): the COSE_Sign1 payload of an envelope, a CBOR map with
//! integer keys 1..22. `decode` enforces every rule in the §5.1 table and the limits of §5.4;
//! `encode` refuses to produce a header that would not decode. The rules live in [`Header::validate`]
//! so the bus, the signer and the checker reject the same things for the same reasons.

use crate::{Error, Rcp, id, topic};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use plasma_core_crypto::canonical;

/// Envelope (header + signature) size cap, §5.4.
pub const MAX_ENVELOPE: usize = 4096;
/// Bytes a `msg` COSE_Sign1 adds around a header of 256..=65535 bytes: the tag, the protected
/// header (alg, kid, content type), the empty unprotected map, the payload's 3-byte bstr head
/// and the 64-byte signature with its head. Fixed, because every field is fixed-size; pinned
/// by a test against `sign1`.
pub const ENVELOPE_OVERHEAD: usize = 133;
/// The largest encoded header whose envelope fits [`MAX_ENVELOPE`].
pub const MAX_HEADER: usize = MAX_ENVELOPE - ENVELOPE_OVERHEAD;
/// Body size cap in version 1, §5.4.
pub const MAX_BODY: u64 = 256 * 1024;
pub const MAX_REF_ENTRIES: usize = 8;
pub const MAX_REF_KEY: usize = 32;
pub const MAX_REF_VALUE: usize = 128;
pub const MAX_BCT: usize = 64;
pub const MAX_ATT: usize = 2048;
pub const DEADLINE_MIN: i64 = 300;
pub const DEADLINE_MAX: i64 = 604_800;
/// X-Wing ciphertext length (§6.1).
pub const ENC_LEN: usize = 1120;
/// The one sealing suite of version 1 (§6.1).
pub const SUITE: u64 = 1;
/// A sealed body is at least the AEAD tag.
pub const MIN_SEALED_BODY: u64 = 16;

const K_V: i128 = 1;
const K_TYP: i128 = 2;
const K_SND: i128 = 3;
const K_RCP: i128 = 4;
const K_TXN: i128 = 5;
const K_STEP: i128 = 6;
const K_SEQ: i128 = 7;
const K_NONCE: i128 = 8;
const K_TS: i128 = 9;
const K_KIND: i128 = 10;
const K_CLASS: i128 = 11;
const K_BH: i128 = 12;
const K_BLEN: i128 = 13;
const K_PSH: i128 = 14;
const K_ENC: i128 = 15;
const K_BCT: i128 = 16;
const K_REF: i128 = 17;
const K_DEADLINE: i128 = 18;
const K_REPLY_TO: i128 = 19;
const K_ATT: i128 = 20;
const K_RCPT: i128 = 21;
const K_TPC: i128 = 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Typ {
    /// Point-to-point, sealed body, `rcp = inbox:<id>`.
    Msg,
    /// Topic publish, signed-only body, `rcp = topic:<key>`.
    Pub,
    /// Control: hand-off stage, registry notice, receipt; signed-only.
    Ctl,
}

impl Typ {
    pub fn as_str(self) -> &'static str {
        match self {
            Typ::Msg => "msg",
            Typ::Pub => "pub",
            Typ::Ctl => "ctl",
        }
    }
    pub fn parse(s: &str) -> Option<Typ> {
        Some(match s {
            "msg" => Typ::Msg,
            "pub" => Typ::Pub,
            "ctl" => Typ::Ctl,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Request,
    Reply,
    Fyi,
    Urgent,
    Handoff,
    Notice,
    /// A recipient signer's signed statement that a step reached it (§8.8).
    Receipt,
}

// F-219 guard: this match has no wildcard, so a new variant fails to compile here, next to
// `Kind::ALL` below. Add it to ALL, `as_str` and `parse` at the same time.
const _: fn(Kind) = |k| match k {
    Kind::Request | Kind::Reply | Kind::Fyi | Kind::Urgent | Kind::Handoff | Kind::Notice | Kind::Receipt => (),
};

impl Kind {
    /// Every kind, in declaration order: the one list a schema advertises (F-219). A new
    /// variant goes here as well as in `as_str` and `parse`; the test below checks they agree.
    pub const ALL: [Kind; 7] = [
        Kind::Request,
        Kind::Reply,
        Kind::Fyi,
        Kind::Urgent,
        Kind::Handoff,
        Kind::Notice,
        Kind::Receipt,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Request => "request",
            Kind::Reply => "reply",
            Kind::Fyi => "fyi",
            Kind::Urgent => "urgent",
            Kind::Handoff => "handoff",
            Kind::Notice => "notice",
            Kind::Receipt => "receipt",
        }
    }
    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "request" => Kind::Request,
            "reply" => Kind::Reply,
            "fyi" => Kind::Fyi,
            "urgent" => Kind::Urgent,
            "handoff" => Kind::Handoff,
            "notice" => Kind::Notice,
            "receipt" => Kind::Receipt,
            _ => return None,
        })
    }
}

/// Sealing parameters, in exactly one of two shapes: `{1: suite, 2: enc, 3: rkid}` (§6.2, a
/// single seal) or `{1: suite, 3: rkid, 4: akid}` (§6.4, an audited frame).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enc {
    pub suite: u64,
    /// The recipient's KEM key id. In the audited shape it is the frame's non-auditor wrap
    /// (checked against the frame where the frame is opened, `bad_tpc`).
    pub rkid: [u8; 16],
    pub form: EncForm,
}

/// Which of the two `enc` shapes a header carries. Keys 2 and 4 never appear together, so the
/// two cases are kept apart by type rather than by two optional fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncForm {
    /// §6.2: the body is one seal to `rkid`; `enc` is its KEM ciphertext (`ENC_LEN` bytes).
    Direct { enc: Vec<u8> },
    /// §6.4: the body is a frame with one wrap for `rkid` and one for the auditor key `akid`.
    /// This is the audit mark. It is signed only because `enc` sits inside the signed header:
    /// moving `enc` out of the signed bytes would let anyone strip or add the mark in transit.
    Framed { akid: [u8; 16] },
}

impl Enc {
    /// The audit mark: the auditor key id when this body is an audited frame.
    pub fn akid(&self) -> Option<&[u8; 16]> {
        match &self.form {
            EncForm::Framed { akid } => Some(akid),
            EncForm::Direct { .. } => None,
        }
    }
}

/// Sealed-topic parameters (§5.1, §12.3): `{1: suite, 2: tent, 3: nw, 4: aud}`. This crate
/// checks their shape. Whether they agree with the topic entry and the body frame is
/// `bad_tpc`, which needs the entry and the frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpc {
    pub suite: u64,
    /// The first 16 bytes of the entry hash of the topic entry this publish sealed to.
    pub tent: [u8; 16],
    /// How many wraps the body frame carries.
    pub nw: u64,
    /// The auditor wrap's rkid on an audited topic, `None` on any other.
    pub aud: Option<[u8; 16]>,
}

/// An envelope header. `v` is implicit (always 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub typ: Typ,
    pub snd: String,
    pub rcp: Rcp,
    pub txn: [u8; 16],
    pub step: u64,
    pub seq: u64,
    pub nonce: [u8; 16],
    pub ts: i64,
    pub kind: Kind,
    /// Retention/policy class token; absent means `standard`.
    pub class: Option<String>,
    pub bh: [u8; 32],
    pub blen: u64,
    /// Previous step hash; `None` exactly when `step == 1`.
    pub psh: Option<[u8; 32]>,
    /// Present exactly when `typ == Msg`.
    pub enc: Option<Enc>,
    /// Body content type after opening; absent means `application/cbor`.
    pub bct: Option<String>,
    /// Application references, ≤ 8 entries, keys unique. Kept in encoded (sorted) order.
    pub refs: Vec<(String, String)>,
    /// Only for `kind == Request`: in `[ts + 300, ts + 604800]`.
    pub deadline: Option<i64>,
    /// Required for `kind ∈ {Reply, Receipt}`, forbidden otherwise.
    pub reply_to: Option<[u8; 32]>,
    pub att: Option<Vec<u8>>,
    /// Receipt requested (§8.8). Encoded only when true.
    pub rcpt: bool,
    /// Present exactly on a sealed `pub`; never with `enc`.
    pub tpc: Option<Tpc>,
}

fn int(v: i128) -> Value {
    Value::Integer(v.try_into().expect("fits"))
}

impl Header {
    /// Deterministic CBOR of a header that passes [`Header::validate`].
    ///
    /// A header whose envelope would pass 4 KiB is refused here, before any signer reserves a
    /// step for it: the cap was checked only at parse, so a signer could sign an envelope no
    /// bus accepts and strand the step (Q2-19).
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let bytes = canonical::encode(&self.to_value())?;
        if bytes.len() > MAX_HEADER {
            return Err(Error::header("envelope: over 4 KiB"));
        }
        Ok(bytes)
    }

    /// Strictly decode and validate.
    pub fn decode(bytes: &[u8]) -> Result<Header, Error> {
        let v = canonical::decode_strict(bytes)?;
        let h = Header::from_value(&v)?;
        h.validate()?;
        Ok(h)
    }

    /// The CBOR value, without validation. Exposed so tests and the vector generator can
    /// build headers that `decode` must reject.
    pub fn to_value(&self) -> Value {
        let mut m: Vec<(Value, Value)> = vec![
            (int(K_V), int(1)),
            (int(K_TYP), Value::Text(self.typ.as_str().into())),
            (int(K_SND), Value::Text(self.snd.clone())),
            (int(K_RCP), Value::Text(self.rcp.to_string())),
            (int(K_TXN), Value::Bytes(self.txn.to_vec())),
            (int(K_STEP), int(self.step as i128)),
            (int(K_SEQ), int(self.seq as i128)),
            (int(K_NONCE), Value::Bytes(self.nonce.to_vec())),
            (int(K_TS), int(self.ts as i128)),
            (int(K_KIND), Value::Text(self.kind.as_str().into())),
            (int(K_BH), Value::Bytes(self.bh.to_vec())),
            (int(K_BLEN), int(self.blen as i128)),
            (
                int(K_PSH),
                match &self.psh {
                    Some(p) => Value::Bytes(p.to_vec()),
                    None => Value::Null,
                },
            ),
            (
                int(K_ENC),
                match &self.enc {
                    Some(e) => Value::Map(match &e.form {
                        EncForm::Direct { enc } => vec![
                            (int(1), int(e.suite as i128)),
                            (int(2), Value::Bytes(enc.clone())),
                            (int(3), Value::Bytes(e.rkid.to_vec())),
                        ],
                        EncForm::Framed { akid } => vec![
                            (int(1), int(e.suite as i128)),
                            (int(3), Value::Bytes(e.rkid.to_vec())),
                            (int(4), Value::Bytes(akid.to_vec())),
                        ],
                    }),
                    None => Value::Null,
                },
            ),
        ];
        if let Some(c) = &self.class {
            m.push((int(K_CLASS), Value::Text(c.clone())));
        }
        if let Some(b) = &self.bct {
            m.push((int(K_BCT), Value::Text(b.clone())));
        }
        if !self.refs.is_empty() {
            m.push((
                int(K_REF),
                Value::Map(
                    self.refs
                        .iter()
                        .map(|(k, v)| (Value::Text(k.clone()), Value::Text(v.clone())))
                        .collect(),
                ),
            ));
        }
        if let Some(d) = self.deadline {
            m.push((int(K_DEADLINE), int(d as i128)));
        }
        if let Some(r) = &self.reply_to {
            m.push((int(K_REPLY_TO), Value::Bytes(r.to_vec())));
        }
        if let Some(a) = &self.att {
            m.push((int(K_ATT), Value::Bytes(a.clone())));
        }
        if self.rcpt {
            m.push((int(K_RCPT), Value::Bool(true)));
        }
        if let Some(t) = &self.tpc {
            m.push((
                int(K_TPC),
                Value::Map(vec![
                    (int(1), int(t.suite as i128)),
                    (int(2), Value::Bytes(t.tent.to_vec())),
                    (int(3), int(t.nw as i128)),
                    (
                        int(4),
                        match &t.aud {
                            Some(a) => Value::Bytes(a.to_vec()),
                            None => Value::Null,
                        },
                    ),
                ]),
            ));
        }
        Value::Map(m)
    }

    /// Structural decoding: keys known, types right, required fields present. Range and
    /// cross-field rules are [`Header::validate`].
    pub fn from_value(v: &Value) -> Result<Header, Error> {
        let Value::Map(m) = v else {
            return Err(Error::header("not a map"));
        };
        let mut f: [Option<&Value>; 23] = [None; 23];
        for (k, val) in m {
            let Value::Integer(i) = k else {
                return Err(Error::header("non-integer key"));
            };
            let i: i128 = (*i).into();
            if !(1..=22).contains(&i) {
                return Err(Error::header("unknown key"));
            }
            f[i as usize] = Some(val);
        }
        let req = |k: i128, name: &str| f[k as usize].ok_or_else(|| Error::header(name));
        let text = |v: &Value, name: &str| -> Result<String, Error> {
            match v {
                Value::Text(t) => Ok(t.clone()),
                _ => Err(Error::header(name)),
            }
        };
        let uint = |v: &Value, name: &str| -> Result<u64, Error> {
            match v {
                Value::Integer(i) => u64::try_from(i128::from(*i)).map_err(|_| Error::header(name)),
                _ => Err(Error::header(name)),
            }
        };
        let sint = |v: &Value, name: &str| -> Result<i64, Error> {
            match v {
                Value::Integer(i) => i64::try_from(i128::from(*i)).map_err(|_| Error::header(name)),
                _ => Err(Error::header(name)),
            }
        };
        fn bytes<const N: usize>(v: &Value, name: &str) -> Result<[u8; N], Error> {
            match v {
                Value::Bytes(b) => b.as_slice().try_into().map_err(|_| Error::header(name)),
                _ => Err(Error::header(name)),
            }
        }
        if uint(req(K_V, "v")?, "v")? != 1 {
            return Err(Error::header("v"));
        }
        let typ = Typ::parse(&text(req(K_TYP, "typ")?, "typ")?).ok_or_else(|| Error::header("typ"))?;
        let snd = text(req(K_SND, "snd")?, "snd")?;
        let rcp = Rcp::parse(&text(req(K_RCP, "rcp")?, "rcp")?).ok_or_else(|| Error::header("rcp"))?;
        let txn = bytes::<16>(req(K_TXN, "txn")?, "txn")?;
        let step = uint(req(K_STEP, "step")?, "step")?;
        let seq = uint(req(K_SEQ, "seq")?, "seq")?;
        let nonce = bytes::<16>(req(K_NONCE, "nonce")?, "nonce")?;
        let ts = sint(req(K_TS, "ts")?, "ts")?;
        let kind = Kind::parse(&text(req(K_KIND, "kind")?, "kind")?).ok_or_else(|| Error::header("kind"))?;
        let class = f[K_CLASS as usize].map(|v| text(v, "class")).transpose()?;
        let bh = bytes::<32>(req(K_BH, "bh")?, "bh")?;
        let blen = uint(req(K_BLEN, "blen")?, "blen")?;
        let psh = match req(K_PSH, "psh")? {
            Value::Null => None,
            v => Some(bytes::<32>(v, "psh")?),
        };
        let enc = match req(K_ENC, "enc")? {
            Value::Null => None,
            Value::Map(em) => {
                let get = |k: i128| em.iter().find(|(kk, _)| *kk == int(k)).map(|(_, v)| v);
                // Exactly {1, 2, 3} or {1, 3, 4}: 2 and 4 together, or 4 without 3, is refused.
                let form = match (get(2), get(4)) {
                    (Some(_), Some(_)) => return Err(Error::header("enc: keys 2 and 4 together")),
                    (Some(Value::Bytes(b)), None) => EncForm::Direct { enc: b.clone() },
                    (Some(_), None) => return Err(Error::header("enc.enc")),
                    (None, Some(a)) => EncForm::Framed {
                        akid: bytes::<16>(a, "enc.akid")?,
                    },
                    (None, None) => return Err(Error::header("enc: neither enc nor akid")),
                };
                let suite = uint(get(1).ok_or_else(|| Error::header("enc.suite"))?, "enc.suite")?;
                let rkid = bytes::<16>(get(3).ok_or_else(|| Error::header("enc.rkid"))?, "enc.rkid")?;
                if em.len() != 3 {
                    return Err(Error::header("enc"));
                }
                Some(Enc { suite, rkid, form })
            }
            _ => return Err(Error::header("enc")),
        };
        let bct = f[K_BCT as usize].map(|v| text(v, "bct")).transpose()?;
        let refs = match f[K_REF as usize] {
            None => Vec::new(),
            Some(Value::Map(rm)) => rm
                .iter()
                .map(|(k, v)| Ok((text(k, "ref.key")?, text(v, "ref.value")?)))
                .collect::<Result<Vec<_>, Error>>()?,
            Some(_) => return Err(Error::header("ref")),
        };
        let deadline = f[K_DEADLINE as usize].map(|v| sint(v, "deadline")).transpose()?;
        let reply_to = f[K_REPLY_TO as usize].map(|v| bytes::<32>(v, "reply_to")).transpose()?;
        let att = match f[K_ATT as usize] {
            None => None,
            Some(Value::Bytes(b)) => Some(b.clone()),
            Some(_) => return Err(Error::header("att")),
        };
        let rcpt = match f[K_RCPT as usize] {
            None => false,
            Some(Value::Bool(true)) => true,
            // `false` has one encoding: absence (§5.1).
            Some(_) => return Err(Error::header("rcpt")),
        };
        let tpc = match f[K_TPC as usize] {
            None => None,
            Some(Value::Map(tm)) => {
                if tm.len() != 4 {
                    return Err(Error::header("tpc"));
                }
                let get = |k: i128| tm.iter().find(|(kk, _)| *kk == int(k)).map(|(_, v)| v);
                let suite = uint(get(1).ok_or_else(|| Error::header("tpc.suite"))?, "tpc.suite")?;
                let tent = bytes::<16>(get(2).ok_or_else(|| Error::header("tpc.tent"))?, "tpc.tent")?;
                let nw = uint(get(3).ok_or_else(|| Error::header("tpc.nw"))?, "tpc.nw")?;
                let aud = match get(4).ok_or_else(|| Error::header("tpc.aud"))? {
                    Value::Null => None,
                    v => Some(bytes::<16>(v, "tpc.aud")?),
                };
                Some(Tpc { suite, tent, nw, aud })
            }
            Some(_) => return Err(Error::header("tpc")),
        };
        Ok(Header {
            typ,
            snd,
            rcp,
            txn,
            step,
            seq,
            nonce,
            ts,
            kind,
            class,
            bh,
            blen,
            psh,
            enc,
            bct,
            refs,
            deadline,
            reply_to,
            att,
            rcpt,
            tpc,
        })
    }

    /// §8.4: two headers for the same `(snd, txn, step)` are two *statements* when any field but
    /// `nonce` and `ts` differs; equal here means the sender merely re-signed the same content.
    pub fn differs_except_nonce_ts(&self, other: &Header) -> bool {
        let mut a = self.clone();
        let mut b = other.clone();
        a.nonce = [0; 16];
        b.nonce = [0; 16];
        a.ts = 0;
        b.ts = 0;
        a != b
    }

    /// Every range and cross-field rule of §5.1, §5.2 and §5.4. The error names the field.
    pub fn validate(&self) -> Result<(), Error> {
        if !id::valid_id(&self.snd) {
            return Err(Error::header("snd"));
        }
        match (&self.typ, &self.rcp) {
            (Typ::Msg, Rcp::Topic(_)) => return Err(Error::header("rcp: msg goes to an inbox")),
            (Typ::Pub, Rcp::Inbox(_)) => return Err(Error::header("rcp: pub goes to a topic")),
            (_, Rcp::Inbox(i)) if !id::valid_id(i) => return Err(Error::header("rcp")),
            (_, Rcp::Topic(k)) if !topic::valid_key(k) => return Err(Error::header("rcp")),
            _ => {}
        }
        // A-201: a step is stored as an i64 and the next one is step + 1, so a step above i64::MAX
        // is not a step.
        if self.step == 0 || self.step > i64::MAX as u64 {
            return Err(Error::header("step"));
        }
        if self.seq == 0 || self.seq > self.step {
            return Err(Error::header("seq"));
        }
        if self.ts < 0 {
            return Err(Error::header("ts"));
        }
        if let Some(c) = &self.class
            && !id::valid_token(c)
        {
            return Err(Error::header("class"));
        }
        if self.blen > MAX_BODY {
            return Err(Error::BodyTooLarge);
        }
        let bh_zero = self.bh.iter().all(|b| *b == 0);
        if (self.blen == 0) != bh_zero {
            return Err(Error::header("bh: all-zero exactly when blen is 0"));
        }
        if (self.step == 1) != self.psh.is_none() {
            return Err(Error::header("psh: null exactly when step is 1"));
        }
        match (&self.typ, &self.enc) {
            (Typ::Msg, None) => return Err(Error::header("enc: required for msg")),
            (Typ::Msg, Some(e)) => {
                if e.suite != SUITE {
                    return Err(Error::header("enc.suite"));
                }
                // The audited shape's akid is 16 bytes by type; whether it is a pinned key, and
                // whether `audit_mode` allows the shape at all, needs deployment state (§6.4).
                if let EncForm::Direct { enc } = &e.form
                    && enc.len() != ENC_LEN
                {
                    return Err(Error::BadEnc);
                }
                if self.blen < MIN_SEALED_BODY {
                    return Err(Error::header("blen: a sealed body carries at least the tag"));
                }
            }
            (_, Some(_)) => return Err(Error::header("enc: only for msg")),
            (_, None) => {}
        }
        // `tpc` belongs to `pub` alone, and so never meets `enc`. Whether this topic is sealed,
        // so whether `tpc` must be present, is known only from the topic entry (`bad_tpc`).
        if let Some(t) = &self.tpc {
            if self.typ != Typ::Pub {
                return Err(Error::header("tpc: only for pub"));
            }
            if t.suite != SUITE {
                return Err(Error::header("tpc.suite"));
            }
        }
        if let Some(b) = &self.bct
            && (b.is_empty() || b.len() > MAX_BCT)
        {
            return Err(Error::header("bct"));
        }
        if self.refs.len() > MAX_REF_ENTRIES {
            return Err(Error::header("ref: too many entries"));
        }
        for (k, v) in &self.refs {
            if k.is_empty() || k.len() > MAX_REF_KEY || v.len() > MAX_REF_VALUE {
                return Err(Error::header("ref: entry size"));
            }
        }
        {
            let mut keys: Vec<&str> = self.refs.iter().map(|(k, _)| k.as_str()).collect();
            keys.sort_unstable();
            if keys.windows(2).any(|w| w[0] == w[1]) {
                return Err(Error::header("ref: duplicate key"));
            }
        }
        match (self.kind, self.deadline) {
            (Kind::Request, Some(d)) => {
                if d < self.ts.saturating_add(DEADLINE_MIN) || d > self.ts.saturating_add(DEADLINE_MAX) {
                    return Err(Error::header("deadline: out of range"));
                }
            }
            (Kind::Request, None) => {}
            (_, Some(_)) => return Err(Error::header("deadline: only for request")),
            (_, None) => {}
        }
        match (self.kind, &self.reply_to) {
            (Kind::Reply | Kind::Receipt, None) => return Err(Error::header("reply_to: required")),
            (Kind::Reply | Kind::Receipt, Some(_)) => {}
            (_, Some(_)) => return Err(Error::header("reply_to: only for reply and receipt")),
            (_, None) => {}
        }
        if self.kind == Kind::Receipt && (self.typ != Typ::Ctl || self.blen != 0) {
            return Err(Error::header("receipt: ctl with an empty body"));
        }
        if let Some(a) = &self.att
            && (a.is_empty() || a.len() > MAX_ATT)
        {
            return Err(Error::header("att"));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// F-219: `Kind::ALL`, `as_str`, `parse` and serde spell every kind alike, once each.
    #[test]
    fn every_kind_is_listed_once_and_spelled_alike() {
        let mut seen = std::collections::BTreeSet::new();
        for k in Kind::ALL {
            assert!(seen.insert(k.as_str()), "{k:?} listed twice");
            assert_eq!(Kind::parse(k.as_str()), Some(k));
            assert_eq!(serde_json::to_value(k).unwrap(), serde_json::json!(k.as_str()));
        }
        // a variant missing from ALL still has a spelling `parse` takes; none may be left out
        for s in ["request", "reply", "fyi", "urgent", "handoff", "notice", "receipt"] {
            assert!(seen.contains(s), "Kind::ALL leaves out {s}");
        }
        assert_eq!(Kind::parse("ack"), None);
    }

    /// A-201: a step above i64::MAX is not a step (the next one would not fit).
    #[test]
    fn a_huge_step_is_refused() {
        let mut h = Header::sample();
        h.step = i64::MAX as u64 + 1;
        h.seq = 1;
        assert!(h.validate().is_err(), "step above i64::MAX is refused");
        h.step = i64::MAX as u64;
        assert!(h.validate().is_ok(), "the largest storable step is still valid");
    }

    pub(crate) fn sample() -> Header {
        Header {
            typ: Typ::Msg,
            snd: "heidi".into(),
            rcp: Rcp::Inbox("ivan".into()),
            txn: [0x11; 16],
            step: 2,
            seq: 1,
            nonce: [0x22; 16],
            ts: 1_800_000_000,
            kind: Kind::Request,
            class: None,
            bh: [0xab; 32],
            blen: 29,
            psh: Some([0x33; 32]),
            enc: Some(Enc {
                suite: 1,
                rkid: [0x55; 16],
                form: EncForm::Direct {
                    enc: vec![0x44; ENC_LEN],
                },
            }),
            bct: None,
            refs: vec![("ask".into(), "A-087".into())],
            deadline: Some(1_800_000_000 + 3600),
            reply_to: None,
            att: None,
            rcpt: true,
            tpc: None,
        }
    }

    #[test]
    fn a_header_whose_envelope_would_pass_4_kib_is_refused_at_encode() {
        use ed25519_dalek::SigningKey;
        use plasma_core_crypto::sign;
        let sk = SigningKey::from_bytes(&[7; 32]);
        let seal = |payload: &[u8]| sign::sign1(&sk, &[0x99; 16], &sign::content_type("msg"), b"aad", payload).unwrap();
        for n in [256, 1000, MAX_HEADER, 65535] {
            assert_eq!(seal(&vec![0; n]).len(), n + ENVELOPE_OVERHEAD, "overhead at {n}");
        }
        let mut h = sample();
        h.refs = (0..MAX_REF_ENTRIES)
            .map(|i| (format!("k{i}"), "v".repeat(MAX_REF_VALUE)))
            .collect();
        let raw = |h: &Header| canonical::encode(&h.to_value()).unwrap();
        let mut n = 0;
        let fits = loop {
            h.att = Some(vec![0x01; n]);
            if raw(&h).len() > MAX_HEADER {
                break n - 1;
            }
            n += 1;
            assert!(n <= MAX_ATT, "the sample never crosses the cap");
        };
        // the first header over the cap: refused by encode, and its envelope by parse
        assert_eq!(h.encode().unwrap_err(), Error::header("envelope: over 4 KiB"));
        assert!(crate::message::parse_envelope(&seal(&raw(&h))).is_err());
        // one byte of att less: encodes, and its envelope is accepted
        h.att = Some(vec![0x01; fits]);
        let env = seal(&h.encode().unwrap());
        assert!(env.len() <= MAX_ENVELOPE);
        assert!(crate::message::parse_envelope(&env).is_ok());
    }

    #[test]
    fn roundtrip_is_byte_stable_and_sorted() {
        let h = sample();
        let b = h.encode().unwrap();
        let h2 = Header::decode(&b).unwrap();
        assert_eq!(h, h2);
        assert_eq!(h2.encode().unwrap(), b);
        // integer keys ascending, so key 1 is first and key 21 last
        assert_eq!(b[1], 0x01);
        assert!(b.ends_with(&[0x15, 0xf5]), "…21: true");
    }

    #[test]
    fn every_rule_names_its_field() {
        fn err(f: impl FnOnce(&mut Header)) -> Error {
            let mut h = sample();
            f(&mut h);
            h.encode().unwrap_err()
        }
        fn is_header(e: &Error, prefix: &str) -> bool {
            matches!(e, Error::BadHeader(s) if s.starts_with(prefix))
        }
        assert!(is_header(&err(|h| h.snd = "Red".into()), "snd"));
        assert!(is_header(&err(|h| h.rcp = Rcp::Topic("a.b".into())), "rcp"));
        assert!(is_header(
            &err(|h| {
                h.typ = Typ::Pub;
                h.enc = None;
            }),
            "rcp"
        ));
        assert!(is_header(&err(|h| h.step = 0), "step"));
        assert!(is_header(&err(|h| h.seq = 0), "seq"));
        assert!(is_header(&err(|h| h.seq = 3), "seq"));
        assert!(is_header(&err(|h| h.ts = -1), "ts"));
        assert!(is_header(&err(|h| h.class = Some("Std".into())), "class"));
        assert_eq!(err(|h| h.blen = MAX_BODY + 1), Error::BodyTooLarge);
        assert!(is_header(&err(|h| h.bh = [0; 32]), "bh"));
        assert!(is_header(&err(|h| h.psh = None), "psh"));
        assert!(is_header(
            &err(|h| {
                h.step = 1;
                h.seq = 1;
            }),
            "psh"
        ));
        assert!(is_header(&err(|h| h.enc = None), "enc"));
        assert!(is_header(&err(|h| h.enc.as_mut().unwrap().suite = 2), "enc.suite"));
        assert_eq!(
            err(|h| match &mut h.enc.as_mut().unwrap().form {
                EncForm::Direct { enc } => {
                    enc.pop();
                }
                EncForm::Framed { .. } => unreachable!(),
            }),
            Error::BadEnc
        );
        assert!(is_header(
            &err(|h| {
                h.blen = 8;
                h.bh = [1; 32];
            }),
            "blen"
        ));
        assert!(is_header(&err(|h| h.bct = Some(String::new())), "bct"));
        assert!(is_header(
            &err(|h| h.refs = (0..9).map(|i| (i.to_string(), String::new())).collect()),
            "ref"
        ));
        assert!(is_header(&err(|h| h.refs = vec![("k".into(), "v".repeat(129))]), "ref"));
        assert!(is_header(
            &err(|h| h.refs = vec![("k".into(), "a".into()), ("k".into(), "b".into())]),
            "ref: dup"
        ));
        assert!(is_header(&err(|h| h.deadline = Some(h.ts + 299)), "deadline"));
        assert!(is_header(
            &err(|h| h.deadline = Some(h.ts + DEADLINE_MAX + 1)),
            "deadline"
        ));
        assert!(is_header(&err(|h| h.kind = Kind::Fyi), "deadline: only"));
        assert!(is_header(
            &err(|h| {
                h.kind = Kind::Reply;
                h.deadline = None;
            }),
            "reply_to: required"
        ));
        assert!(is_header(
            &err(|h| {
                h.reply_to = Some([9; 32]);
            }),
            "reply_to: only"
        ));
        assert!(is_header(&err(|h| h.att = Some(vec![0; MAX_ATT + 1])), "att"));
        assert!(is_header(
            &err(|h| {
                h.kind = Kind::Receipt;
                h.deadline = None;
                h.reply_to = Some([9; 32]);
            }),
            "receipt"
        ));
    }

    /// A topic publish: plaintext body, no `enc`, step 1 so no `psh`.
    fn sample_pub() -> Header {
        Header {
            typ: Typ::Pub,
            rcp: Rcp::Topic("release.display.applied".into()),
            step: 1,
            kind: Kind::Fyi,
            psh: None,
            enc: None,
            deadline: None,
            refs: vec![],
            rcpt: false,
            ..sample()
        }
    }

    fn sample_tpc(aud: Option<[u8; 16]>) -> Tpc {
        Tpc {
            suite: SUITE,
            tent: [0x88; 16],
            nw: 3,
            aud,
        }
    }

    #[test]
    fn a_pub_with_tpc_round_trips_and_tpc_is_only_for_pub() {
        for aud in [Some([0x99; 16]), None] {
            let h = Header {
                tpc: Some(sample_tpc(aud)),
                ..sample_pub()
            };
            let b = h.encode().unwrap();
            let h2 = Header::decode(&b).unwrap();
            assert_eq!(h2, h);
            assert_eq!(h2.encode().unwrap(), b);
        }
        let on_msg = Header {
            tpc: Some(sample_tpc(None)),
            ..sample()
        };
        assert!(matches!(on_msg.encode(), Err(Error::BadHeader(s)) if s.starts_with("tpc: only for pub")));
        let wrong_suite = Header {
            tpc: Some(Tpc {
                suite: 2,
                ..sample_tpc(None)
            }),
            ..sample_pub()
        };
        assert!(matches!(wrong_suite.encode(), Err(Error::BadHeader(s)) if s == "tpc.suite"));
    }

    #[test]
    fn a_malformed_tpc_is_refused_on_decode() {
        let tpc = |entries: Vec<(Value, Value)>| {
            let mut v = sample_pub().to_value();
            let Value::Map(m) = &mut v else { unreachable!() };
            m.push((int(K_TPC), Value::Map(entries)));
            Header::decode(&canonical::encode(&v).unwrap())
        };
        let ok = || {
            vec![
                (int(1), int(1)),
                (int(2), Value::Bytes(vec![0x88; 16])),
                (int(3), int(3)),
                (int(4), Value::Null),
            ]
        };
        assert!(tpc(ok()).is_ok());
        let cases: Vec<(Vec<(Value, Value)>, &str)> = vec![
            (
                {
                    let mut e = ok();
                    e[1].1 = Value::Bytes(vec![0x88; 15]);
                    e
                },
                "tpc.tent",
            ),
            (
                {
                    let mut e = ok();
                    e[3].1 = Value::Bytes(vec![0x99; 15]);
                    e
                },
                "tpc.aud",
            ),
            (
                {
                    let mut e = ok();
                    e[2].1 = Value::Text("3".into());
                    e
                },
                "tpc.nw",
            ),
            (
                {
                    let mut e = ok();
                    e.pop();
                    e
                },
                "tpc",
            ),
            (
                {
                    let mut e = ok();
                    e.push((int(5), int(0)));
                    e
                },
                "tpc",
            ),
        ];
        for (entries, field) in cases {
            assert!(
                matches!(tpc(entries), Err(Error::BadHeader(s)) if s == field),
                "{field}"
            );
        }
    }

    #[test]
    fn structural_rules_on_decode() {
        let h = sample();
        let mut v = h.to_value();
        let Value::Map(m) = &mut v else { unreachable!() };
        m.push((int(23), int(1)));
        let b = canonical::encode(&v).unwrap();
        assert!(matches!(Header::decode(&b), Err(Error::BadHeader(s)) if s == "unknown key"));

        let mut v = h.to_value();
        let Value::Map(m) = &mut v else { unreachable!() };
        m.retain(|(k, _)| *k != int(K_STEP));
        m.push((int(K_STEP), Value::Text("2".into())));
        let b = canonical::encode(&v).unwrap();
        assert!(matches!(Header::decode(&b), Err(Error::BadHeader(s)) if s == "step"));

        let mut v = h.to_value();
        let Value::Map(m) = &mut v else { unreachable!() };
        m.retain(|(k, _)| *k != int(K_RCPT));
        m.push((int(K_RCPT), Value::Bool(false)));
        let b = canonical::encode(&v).unwrap();
        assert!(matches!(Header::decode(&b), Err(Error::BadHeader(s)) if s == "rcpt"));

        let mut v = h.to_value();
        let Value::Map(m) = &mut v else { unreachable!() };
        m.retain(|(k, _)| *k != int(K_NONCE));
        let b = canonical::encode(&v).unwrap();
        assert!(matches!(Header::decode(&b), Err(Error::BadHeader(s)) if s == "nonce"));
    }

    fn sample_framed() -> Header {
        Header {
            enc: Some(Enc {
                suite: 1,
                rkid: [0x55; 16],
                form: EncForm::Framed { akid: [0x66; 16] },
            }),
            ..sample()
        }
    }

    #[test]
    fn the_audited_shape_roundtrips_and_carries_its_mark() {
        let h = sample_framed();
        let b = h.encode().unwrap();
        let h2 = Header::decode(&b).unwrap();
        assert_eq!(h, h2);
        assert_eq!(h2.encode().unwrap(), b);
        assert_eq!(h2.enc.as_ref().unwrap().akid(), Some(&[0x66; 16]));
        assert_eq!(sample().enc.as_ref().unwrap().akid(), None);
    }

    #[test]
    fn a_malformed_enc_is_refused_on_decode() {
        let enc = |entries: Vec<(Value, Value)>| {
            let mut v = sample().to_value();
            let Value::Map(m) = &mut v else { unreachable!() };
            m.retain(|(k, _)| *k != int(K_ENC));
            m.push((int(K_ENC), Value::Map(entries)));
            Header::decode(&canonical::encode(&v).unwrap())
        };
        let suite = || (int(1), int(1));
        let kem_ct = || (int(2), Value::Bytes(vec![0x44; ENC_LEN]));
        let rkid = || (int(3), Value::Bytes(vec![0x55; 16]));
        let akid = || (int(4), Value::Bytes(vec![0x66; 16]));
        assert!(enc(vec![suite(), kem_ct(), rkid()]).is_ok());
        assert!(enc(vec![suite(), rkid(), akid()]).is_ok());
        let cases: Vec<(Vec<(Value, Value)>, &str)> = vec![
            (vec![suite(), kem_ct(), rkid(), akid()], "enc: keys 2 and 4 together"),
            (vec![suite(), kem_ct(), akid()], "enc: keys 2 and 4 together"),
            (vec![suite(), akid()], "enc.rkid"),
            (vec![suite(), rkid()], "enc: neither enc nor akid"),
            (
                vec![suite(), rkid(), (int(4), Value::Bytes(vec![0x66; 15]))],
                "enc.akid",
            ),
            (vec![suite(), rkid(), (int(4), Value::Null)], "enc.akid"),
            (vec![suite(), rkid(), akid(), (int(5), int(0))], "enc"),
            (vec![rkid(), akid()], "enc.suite"),
        ];
        for (entries, field) in cases {
            assert!(
                matches!(enc(entries), Err(Error::BadHeader(ref s)) if s == field),
                "{field}"
            );
        }
        // The audited shape is a msg-only field like the single seal.
        let on_pub = Header {
            typ: Typ::Pub,
            ..sample_framed()
        };
        assert!(on_pub.encode().is_err());
    }
}
