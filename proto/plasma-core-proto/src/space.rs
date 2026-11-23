// SPDX-License-Identifier: AGPL-3.0-only

//! A space's log entry (spaces spec §1, §5.3): the header of exactly 18 keys, the two hashes
//! and the small map an author signs. Pure functions: no store, no clock, no random source.
//!
//! - `version` = SHA-256(`"space-version-v0"` ‖ 0x00 ‖ the header's bytes). It covers the 18
//!   keys and nothing else, so a chain verifies before and after a body is shredded.
//! - `body_hash` = SHA-256(salt ‖ body), the salt exactly 32 bytes. Never a bare hash of the
//!   body: the header outlives the body.
//! - A reader hashes the header's bytes **as stored**; it never re-encodes. [`Header::decode`]
//!   therefore refuses bytes that are not the one deterministic encoding of what they hold.

use crate::{Error, id};
use ciborium::Value;
use plasma_core_crypto::{canonical, sha256};

/// The fixed label under which a header is hashed into its `version`.
pub const VERSION_LABEL: &[u8] = b"space-version-v0";
/// The signing purpose of the author's signature over [`signed_map`].
pub const SIGN_PURPOSE: &str = "space-version";
pub const SALT_LEN: usize = 32;
pub const MAX_KEY: usize = 64;
/// A content type is a short token, not a place to put content.
pub const MAX_BCT: usize = 64;
pub const SIG_LEN: usize = 64;
pub const KID_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Main,
    Ask,
}

impl Lane {
    pub fn as_u64(self) -> u64 {
        match self {
            Lane::Main => 0,
            Lane::Ask => 1,
        }
    }
    pub fn parse(n: u64) -> Option<Lane> {
        match n {
            0 => Some(Lane::Main),
            1 => Some(Lane::Ask),
            _ => None,
        }
    }
}

/// What a version is. A row of kind `lost` (§7.8) is not a version anyone wrote and has no
/// header, so it is not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Put,
    Tombstone,
    Restore,
    Leave,
    Close,
    Ask,
}

impl Kind {
    pub const ALL: [Kind; 6] = [
        Kind::Put,
        Kind::Tombstone,
        Kind::Restore,
        Kind::Leave,
        Kind::Close,
        Kind::Ask,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Put => "put",
            Kind::Tombstone => "tombstone",
            Kind::Restore => "restore",
            Kind::Leave => "leave",
            Kind::Close => "close",
            Kind::Ask => "ask",
        }
    }
    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s)
    }
    /// A tombstone, a `leave` and a `close` have no body, no salt and a null `body_hash`.
    pub fn has_body(self) -> bool {
        matches!(self, Kind::Put | Kind::Restore | Kind::Ask)
    }
    /// A `leave` and a `close` belong to the space, not to a memory: no key; their `prev` is
    /// the main log's head (draft 16, the lead's ruling), never null.
    pub fn has_key(self) -> bool {
        !matches!(self, Kind::Leave | Kind::Close)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Accepted,
    Declined,
}

impl Answer {
    pub fn as_str(self) -> &'static str {
        match self {
            Answer::Accepted => "accepted",
            Answer::Declined => "declined",
        }
    }
    pub fn parse(s: &str) -> Option<Answer> {
        match s {
            "accepted" => Some(Answer::Accepted),
            "declined" => Some(Answer::Declined),
            _ => None,
        }
    }
}

/// Who made the salt of a version that has a body (§1, the salt, rule 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaltSource {
    Writer,
    Bus,
}

impl SaltSource {
    pub fn as_str(self) -> &'static str {
        match self {
            SaltSource::Writer => "writer",
            SaltSource::Bus => "bus",
        }
    }
    pub fn parse(s: &str) -> Option<SaltSource> {
        match s {
            "writer" => Some(SaltSource::Writer),
            "bus" => Some(SaltSource::Bus),
            _ => None,
        }
    }
}

/// A memory's key: `[a-z0-9][a-z0-9_.-]{0,63}` (§1).
pub fn valid_key(k: &str) -> bool {
    let b = k.as_bytes();
    (1..=MAX_KEY).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-'))
}

/// `mid` = SHA-256(space id ‖ 0x00 ‖ key): what the ledger and the signed map carry of a key.
pub fn mid(space: &[u8; 32], key: &str) -> [u8; 32] {
    let mut m = Vec::with_capacity(33 + key.len());
    m.extend_from_slice(space);
    m.push(0);
    m.extend_from_slice(key.as_bytes());
    sha256(&m)
}

/// `body_hash` = SHA-256(salt ‖ body).
pub fn body_hash(salt: &[u8; SALT_LEN], body: &[u8]) -> [u8; 32] {
    let mut m = Vec::with_capacity(SALT_LEN + body.len());
    m.extend_from_slice(salt);
    m.extend_from_slice(body);
    sha256(&m)
}

/// `version` of a header, from its bytes exactly as stored.
pub fn version(header_bytes: &[u8]) -> [u8; 32] {
    let mut m = Vec::with_capacity(VERSION_LABEL.len() + 1 + header_bytes.len());
    m.extend_from_slice(VERSION_LABEL);
    m.push(0);
    m.extend_from_slice(header_bytes);
    sha256(&m)
}

/// The author's signature as the header keeps it: the key id and the signature bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sig {
    pub kid: [u8; KID_LEN],
    pub sig: [u8; SIG_LEN],
}

/// The header of one log entry: the 18 keys of §5.3, every one present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub space: [u8; 32],
    pub lane: Lane,
    /// `seq` on the main log, `aseq` on the ask lane. From 1.
    pub n: u64,
    pub key: Option<String>,
    pub kind: Kind,
    pub prev: Option<[u8; 32]>,
    pub author: String,
    pub squire: Option<String>,
    /// The bus's clock. Not used for order; `n` is the order.
    pub time: i64,
    pub bct: Option<String>,
    pub blen: u64,
    pub body_hash: Option<[u8; 32]>,
    pub answer: Option<Answer>,
    pub answers: Option<[u8; 32]>,
    pub restores: Option<[u8; 32]>,
    pub sig: Option<Sig>,
    pub salt_source: Option<SaltSource>,
}

fn int(n: i128) -> Value {
    Value::Integer(i64::try_from(n).expect("fits").into())
}
fn uint(n: u64) -> Value {
    Value::Integer(n.into())
}
fn opt_text(v: &Option<String>) -> Value {
    v.as_ref().map_or(Value::Null, |t| Value::Text(t.clone()))
}
fn opt_hash(v: &Option<[u8; 32]>) -> Value {
    v.as_ref().map_or(Value::Null, |b| Value::Bytes(b.to_vec()))
}

fn get_uint(v: &Value, n: &str) -> Result<u64, Error> {
    match v {
        Value::Integer(i) => u64::try_from(i128::from(*i)).map_err(|_| Error::header(n)),
        _ => Err(Error::header(n)),
    }
}
fn get_text(v: &Value, n: &str) -> Result<String, Error> {
    match v {
        Value::Text(t) => Ok(t.clone()),
        _ => Err(Error::header(n)),
    }
}
fn get_bytes<const N: usize>(v: &Value, n: &str) -> Result<[u8; N], Error> {
    match v {
        Value::Bytes(b) => b.as_slice().try_into().map_err(|_| Error::header(n)),
        _ => Err(Error::header(n)),
    }
}
fn get_opt<T>(v: &Value, f: impl FnOnce(&Value) -> Result<T, Error>) -> Result<Option<T>, Error> {
    match v {
        Value::Null => Ok(None),
        other => f(other).map(Some),
    }
}

impl Header {
    /// The rules that hold between the 18 keys (§1, §5.3). Whether `prev` is the head, whether
    /// the author may write and whether `sig` verifies are the handler's to decide; this is
    /// only what can be judged from the header alone.
    pub fn validate(&self) -> Result<(), Error> {
        let e = |what: &str| Err(Error::header(&format!("space: {what}")));
        if self.n == 0 {
            return e("n from 1");
        }
        match (self.lane, self.kind) {
            (Lane::Main, Kind::Ask) => return e("ask only on the ask lane"),
            (Lane::Ask, Kind::Restore | Kind::Leave | Kind::Close) => return e("kind not of the ask lane"),
            _ => {}
        }
        match &self.key {
            Some(k) if self.kind.has_key() && valid_key(k) => {}
            None if !self.kind.has_key() => {}
            _ => return e("key"),
        }
        if !self.kind.has_key() && (self.prev.is_none() || self.lane != Lane::Main) {
            return e("a leave or a close names the main log's head as prev");
        }
        if !id::valid_id(&self.author) {
            return e("author");
        }
        if let Some(s) = &self.squire
            && !id::valid_token(s)
        {
            return e("squire");
        }
        if let Some(b) = &self.bct
            && (b.is_empty() || b.len() > MAX_BCT || !b.bytes().all(|c| c.is_ascii_graphic()))
        {
            return e("bct");
        }
        if self.kind.has_body() {
            if self.body_hash.is_none() || self.salt_source.is_none() {
                return e("a body needs body_hash and a salt source");
            }
        } else if self.body_hash.is_some() || self.salt_source.is_some() || self.blen != 0 || self.bct.is_some() {
            return e("no body, so no body_hash, salt source, length or bct");
        }
        if self.answer.is_some() != (self.lane == Lane::Ask && self.kind == Kind::Put) {
            return e("answer exactly on the answering put of the ask lane");
        }
        if self.answers.is_some() && !(self.lane == Lane::Main && self.kind == Kind::Put) {
            return e("answers only on a main-log put");
        }
        if self.restores.is_some() != (self.kind == Kind::Restore) {
            return e("restores exactly on a restore");
        }
        // The signature covers body_hash, so the signer made the salt (§1, the salt, rule 1).
        if self.sig.is_some() && self.salt_source == Some(SaltSource::Bus) {
            return e("a signed version with a bus-made salt");
        }
        Ok(())
    }

    fn to_value(&self) -> Value {
        Value::Map(vec![
            (int(1), int(0)),
            (int(2), Value::Bytes(self.space.to_vec())),
            (int(3), uint(self.lane.as_u64())),
            (int(4), uint(self.n)),
            (int(5), opt_text(&self.key)),
            (int(6), Value::Text(self.kind.as_str().into())),
            (int(7), opt_hash(&self.prev)),
            (int(8), Value::Text(self.author.clone())),
            (int(9), opt_text(&self.squire)),
            (int(10), int(self.time as i128)),
            (int(11), opt_text(&self.bct)),
            (int(12), uint(self.blen)),
            (int(13), opt_hash(&self.body_hash)),
            (
                int(14),
                self.answer.map_or(Value::Null, |a| Value::Text(a.as_str().into())),
            ),
            (int(15), opt_hash(&self.answers)),
            (int(16), opt_hash(&self.restores)),
            (
                int(17),
                self.sig.as_ref().map_or(Value::Null, |s| {
                    Value::Array(vec![Value::Bytes(s.kid.to_vec()), Value::Bytes(s.sig.to_vec())])
                }),
            ),
            (
                int(18),
                self.salt_source.map_or(Value::Null, |s| Value::Text(s.as_str().into())),
            ),
        ])
    }

    /// The header's bytes: what the row keeps and what `version` is over.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(canonical::encode(&self.to_value())?)
    }

    /// Read stored bytes. Refused unless they are the deterministic encoding of exactly the 18
    /// keys and the header's own rules hold, so `version(bytes)` is the version of what this
    /// returns and of nothing else.
    pub fn decode(bytes: &[u8]) -> Result<Header, Error> {
        let Value::Map(m) = canonical::decode_strict(bytes)? else {
            return Err(Error::header("space: not a map"));
        };
        if m.len() != 18 {
            return Err(Error::header("space: exactly 18 keys"));
        }
        let mut f: [Option<&Value>; 19] = [None; 19];
        for (k, val) in &m {
            let Value::Integer(i) = k else {
                return Err(Error::header("space: key"));
            };
            let i: i128 = (*i).into();
            if !(1..=18).contains(&i) {
                return Err(Error::header("space: unknown key"));
            }
            f[i as usize] = Some(val);
        }
        // 18 entries, each key in 1..=18, and the strict decode refused a duplicate.
        let g = |k: usize| f[k].expect("all 18 present");
        if get_uint(g(1), "space: v")? != 0 {
            return Err(Error::header("space: v"));
        }
        let h = Header {
            space: get_bytes::<32>(g(2), "space: space id")?,
            lane: Lane::parse(get_uint(g(3), "space: lane")?).ok_or_else(|| Error::header("space: lane"))?,
            n: get_uint(g(4), "space: n")?,
            key: get_opt(g(5), |v| get_text(v, "space: key"))?,
            kind: Kind::parse(&get_text(g(6), "space: kind")?).ok_or_else(|| Error::header("space: kind"))?,
            prev: get_opt(g(7), |v| get_bytes::<32>(v, "space: prev"))?,
            author: get_text(g(8), "space: author")?,
            squire: get_opt(g(9), |v| get_text(v, "space: squire"))?,
            time: match g(10) {
                Value::Integer(i) => i64::try_from(i128::from(*i)).map_err(|_| Error::header("space: time"))?,
                _ => return Err(Error::header("space: time")),
            },
            bct: get_opt(g(11), |v| get_text(v, "space: bct"))?,
            blen: get_uint(g(12), "space: body length")?,
            body_hash: get_opt(g(13), |v| get_bytes::<32>(v, "space: body_hash"))?,
            answer: get_opt(g(14), |v| {
                Answer::parse(&get_text(v, "space: answer")?).ok_or_else(|| Error::header("space: answer"))
            })?,
            answers: get_opt(g(15), |v| get_bytes::<32>(v, "space: answers"))?,
            restores: get_opt(g(16), |v| get_bytes::<32>(v, "space: restores"))?,
            sig: get_opt(g(17), |v| match v {
                Value::Array(a) if a.len() == 2 => Ok(Sig {
                    kid: get_bytes::<KID_LEN>(&a[0], "space: sig key id")?,
                    sig: get_bytes::<SIG_LEN>(&a[1], "space: sig")?,
                }),
                _ => Err(Error::header("space: sig")),
            })?,
            salt_source: get_opt(g(18), |v| {
                SaltSource::parse(&get_text(v, "space: salt source")?)
                    .ok_or_else(|| Error::header("space: salt source"))
            })?,
        };
        h.validate()?;
        Ok(h)
    }

    /// The bytes an author signs for this entry: [`signed_map`] of its fields.
    pub fn signed_map(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(canonical::encode(&Value::Map(vec![
            (int(1), Value::Bytes(self.space.to_vec())),
            (int(2), uint(self.lane.as_u64())),
            (
                int(3),
                self.key
                    .as_ref()
                    .map_or(Value::Null, |k| Value::Bytes(mid(&self.space, k).to_vec())),
            ),
            (int(4), Value::Text(self.kind.as_str().into())),
            (int(5), opt_hash(&self.prev)),
            (int(6), opt_text(&self.bct)),
            (int(7), uint(self.blen)),
            (int(8), opt_hash(&self.body_hash)),
            (
                int(9),
                self.answer.map_or(Value::Null, |a| Value::Text(a.as_str().into())),
            ),
            (int(10), opt_hash(&self.answers)),
            (int(11), opt_hash(&self.restores)),
        ]))?)
    }
}

/// The recipient kids of a sealed body's frame (protocol §12.3), in order: the frame is
/// `[bstr, bstr, [[bstr 16, bstr, bstr], ...]]` in deterministic CBOR, with at least one wrap
/// and the wraps strictly ascending by kid. The bus reads the shape only; it never opens a wrap.
pub fn wrap_rkids(frame: &[u8]) -> Result<Vec<[u8; KID_LEN]>, Error> {
    let bad = || Error::header("sealed frame");
    let Value::Array(top) = canonical::decode_strict(frame)? else {
        return Err(bad());
    };
    let [Value::Bytes(_), Value::Bytes(_), Value::Array(wraps)] = top.as_slice() else {
        return Err(bad());
    };
    let mut out: Vec<[u8; KID_LEN]> = Vec::with_capacity(wraps.len());
    for w in wraps {
        let Value::Array(w) = w else { return Err(bad()) };
        let [Value::Bytes(k), Value::Bytes(_), Value::Bytes(_)] = w.as_slice() else {
            return Err(bad());
        };
        let k: [u8; KID_LEN] = k.as_slice().try_into().map_err(|_| bad())?;
        if out.last().is_some_and(|p| *p >= k) {
            return Err(Error::header("sealed frame: wraps strictly ascending by rkid"));
        }
        out.push(k);
    }
    if out.is_empty() {
        return Err(bad());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kids: &[[u8; KID_LEN]]) -> Vec<u8> {
        let w = kids
            .iter()
            .map(|k| {
                Value::Array(vec![
                    Value::Bytes(k.to_vec()),
                    Value::Bytes(vec![1]),
                    Value::Bytes(vec![2]),
                ])
            })
            .collect();
        canonical::encode(&Value::Array(vec![
            Value::Bytes(vec![3]),
            Value::Bytes(vec![4]),
            Value::Array(w),
        ]))
        .unwrap()
    }

    #[test]
    fn wrap_rkids_shape() {
        let (a, b) = ([1u8; 16], [2u8; 16]);
        assert_eq!(wrap_rkids(&frame(&[a, b])).unwrap(), vec![a, b]);
        assert!(wrap_rkids(&frame(&[b, a])).is_err(), "descending");
        assert!(wrap_rkids(&frame(&[a, a])).is_err(), "repeated");
        assert!(wrap_rkids(&frame(&[])).is_err(), "no wrap");
        assert!(wrap_rkids(b"not cbor").is_err());
        let short = canonical::encode(&Value::Array(vec![
            Value::Bytes(vec![3]),
            Value::Bytes(vec![4]),
            Value::Array(vec![Value::Array(vec![
                Value::Bytes(vec![1; 15]),
                Value::Bytes(vec![1]),
                Value::Bytes(vec![2]),
            ])]),
        ]))
        .unwrap();
        assert!(wrap_rkids(&short).is_err(), "a 15-byte kid");
        assert!(wrap_rkids(&canonical::encode(&Value::Array(vec![])).unwrap()).is_err());
    }

    fn put() -> Header {
        Header {
            space: [0x11; 32],
            lane: Lane::Main,
            n: 1,
            key: Some("m-1".into()),
            kind: Kind::Put,
            prev: None,
            author: "trent".into(),
            squire: None,
            time: 1_800_000_000,
            bct: Some("text/plain".into()),
            blen: 5,
            body_hash: Some(body_hash(&[0x22; 32], b"hello")),
            answer: None,
            answers: None,
            restores: None,
            sig: None,
            salt_source: Some(SaltSource::Bus),
        }
    }

    #[test]
    fn a_header_round_trips_and_its_version_is_over_the_stored_bytes() {
        let h = put();
        let bytes = h.encode().unwrap();
        assert_eq!(Header::decode(&bytes).unwrap(), h);
        let mut labelled = b"space-version-v0\0".to_vec();
        labelled.extend_from_slice(&bytes);
        assert_eq!(version(&bytes), sha256(&labelled));
        // Every field moves the version: the chain is over all 18 keys.
        let mut other = h.clone();
        other.time += 1;
        assert_ne!(version(&other.encode().unwrap()), version(&bytes));
    }

    #[test]
    fn the_body_hash_is_salted_and_the_split_is_fixed() {
        assert_ne!(body_hash(&[0; 32], b"x"), body_hash(&[1; 32], b"x"));
        assert_ne!(body_hash(&[0; 32], b"x"), sha256(b"x"));
        let mut cat = vec![7u8; 32];
        cat.extend_from_slice(b"body");
        assert_eq!(body_hash(&[7; 32], b"body"), sha256(&cat));
    }

    #[test]
    fn mid_separates_the_space_from_the_key() {
        assert_ne!(mid(&[1; 32], "a"), mid(&[2; 32], "a"));
        assert_ne!(mid(&[1; 32], "a"), mid(&[1; 32], "b"));
    }

    #[test]
    fn key_grammar() {
        for k in ["a", "m-1", "0", "a.b_c-d", &"a".repeat(64)] {
            assert!(valid_key(k), "{k}");
        }
        for k in ["", "-a", ".a", "_a", "A", "a b", "a/b", "é", &"a".repeat(65)] {
            assert!(!valid_key(k), "{k}");
        }
    }

    #[test]
    fn rules_between_the_keys() {
        let bad = |f: &dyn Fn(&mut Header)| {
            let mut h = put();
            f(&mut h);
            assert!(h.encode().is_err(), "{h:?}");
        };
        bad(&|h| h.n = 0);
        bad(&|h| h.kind = Kind::Ask);
        bad(&|h| h.key = None);
        bad(&|h| h.key = Some("Bad".into()));
        bad(&|h| h.author = String::new());
        bad(&|h| h.body_hash = None);
        bad(&|h| h.salt_source = None);
        bad(&|h| h.answer = Some(Answer::Accepted));
        bad(&|h| h.restores = Some([1; 32]));
        bad(&|h| h.kind = Kind::Restore);
        bad(&|h| h.bct = Some("text plain".into()));
        bad(&|h| {
            h.sig = Some(Sig {
                kid: [0; 16],
                sig: [0; 64],
            })
        });
        bad(&|h| {
            h.lane = Lane::Ask;
            h.answers = Some([1; 32]);
            h.answer = Some(Answer::Accepted);
        });
        // A tombstone, a leave and a close carry nothing of a body.
        for kind in [Kind::Tombstone, Kind::Leave, Kind::Close] {
            let mut h = put();
            h.kind = kind;
            assert!(h.encode().is_err(), "{kind:?} with a body");
            h.blen = 0;
            h.bct = None;
            h.body_hash = None;
            h.salt_source = None;
            if !kind.has_key() {
                // the main log's head (draft 16): a leave and a close name it, never null
                h.key = None;
                h.prev = Some([3; 32]);
            }
            h.encode().unwrap();
            if !kind.has_key() {
                h.prev = None;
                assert!(h.encode().is_err(), "{kind:?} with no prev");
                h.prev = Some([3; 32]);
                h.lane = Lane::Ask;
                assert!(h.encode().is_err(), "{kind:?} on the ask lane");
            }
        }
        // The ask lane: an ask, its withdrawal, the owners' answer.
        let mut a = put();
        a.lane = Lane::Ask;
        a.kind = Kind::Ask;
        a.encode().unwrap();
        a.kind = Kind::Put;
        assert!(a.encode().is_err(), "an answering put names its answer");
        a.answer = Some(Answer::Declined);
        a.encode().unwrap();
        a.kind = Kind::Close;
        assert!(a.encode().is_err());
    }

    #[test]
    fn decode_refuses_what_is_not_exactly_the_header() {
        let h = put();
        let Value::Map(m) = h.to_value() else { unreachable!() };
        let enc = |m: Vec<(Value, Value)>| canonical::encode(&Value::Map(m)).unwrap();
        // 17 keys, 19 keys, a key out of range, a wrong `v`, a wrong type.
        assert!(Header::decode(&enc(m[..17].to_vec())).is_err());
        let mut more = m.clone();
        more.push((int(19), Value::Null));
        assert!(Header::decode(&enc(more)).is_err());
        let mut swapped = m.clone();
        swapped[17].0 = int(19);
        assert!(Header::decode(&enc(swapped)).is_err());
        let mut v1 = m.clone();
        v1[0].1 = int(1);
        assert!(Header::decode(&enc(v1)).is_err());
        let mut typ = m.clone();
        typ[3].1 = Value::Text("1".into());
        assert!(Header::decode(&enc(typ)).is_err());
        let mut short = m.clone();
        short[1].1 = Value::Bytes(vec![0x11; 31]);
        assert!(Header::decode(&enc(short)).is_err());
        // The same map, keys in another order: not the deterministic bytes, so refused. A
        // reader that accepted it would compute a version no writer made.
        let mut rev = m.clone();
        rev.reverse();
        let mut raw = Vec::new();
        ciborium::ser::into_writer(&Value::Map(rev), &mut raw).unwrap();
        assert!(Header::decode(&raw).is_err());
        // Trailing bytes.
        let mut tail = h.encode().unwrap();
        tail.push(0);
        assert!(Header::decode(&tail).is_err());
    }

    #[test]
    fn the_signed_map_leaves_out_what_the_bus_assigns() {
        let h = put();
        let signed = h.signed_map().unwrap();
        let mut later = h.clone();
        later.n = 9;
        later.time += 60;
        later.author = "judy".into();
        later.squire = Some("sq".into());
        assert_eq!(
            later.signed_map().unwrap(),
            signed,
            "n, time, author and squire are not signed"
        );
        let mut other = h.clone();
        other.key = Some("m-2".into());
        assert_ne!(other.signed_map().unwrap(), signed, "the key is signed, through mid");
        let mut body = h.clone();
        body.body_hash = Some([9; 32]);
        assert_ne!(body.signed_map().unwrap(), signed);
        // The clear key is not in the signed bytes.
        assert!(!signed.windows(3).any(|w| w == b"m-1"));
    }
}
