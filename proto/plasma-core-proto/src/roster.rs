// SPDX-License-Identifier: AGPL-3.0-only

//! The bus-move roster (A-139 S8): who is carried from an old bus onto a new one.
//!
//! A roster names the identities a new bus starts with, copied from the old bus's verified
//! registry at a named checkpoint: for each, its id and the kids of its current signing and
//! KEM keys. It holds no keys and no permissions. The keys travel in admin-signed `carry`
//! entries checked against it, and permissions travel as the old bus's own admin records,
//! re-signed for the new bus.
//!
//! Encoding: a deterministic CBOR map (§2) with exactly these keys:
//! `{ bus: tstr, src: tstr, at_size: uint, at_root: bstr 32, rows: [[id, sig_kid, kem_kid]] }`.
//! `bus` is the new bus and `src` the old one; `at_size` and `at_root` name the old bus's
//! checkpoint. Rows are sorted by id, strictly. [`roster_hash`] is SHA-256 over a domain tag and
//! that encoding, so the hash commits to both bus ids and the checkpoint, a roster made for one
//! bus can never match another's pin, and no other structure's hash can be passed off as one.

use crate::registry::RESERVED_IDS;
use crate::{Error, id};
use ciborium::Value;
use plasma_core_crypto::canonical;

/// The most rows a roster may hold. A bound keeps a hostile roster from costing a verifier
/// unbounded work; a deployment needing more is a design change, not a config value.
pub const MAX_ROWS: usize = 4096;

/// The most bytes a roster encoding may hold (A-200): a row is at most 100 bytes (a 63-byte id and
/// two 16-byte kids), so 128 per row plus 1 KiB for the five fixed fields is generous. Checked
/// before any parse, so a hostile blob costs a length compare, not a parse, sort and re-encode.
pub const MAX_BYTES: usize = MAX_ROWS * 128 + 1024;

/// One carried identity: its id and the kids of its current signing and KEM keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterRow {
    pub id: String,
    pub sig_kid: [u8; 16],
    pub kem_kid: [u8; 16],
}

/// A roster (module docs). Build one with [`Roster::new`], which sorts the rows and checks them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roster {
    /// The new bus: the one whose bootstrap pins this roster.
    pub bus: String,
    /// The old bus the rows were read from.
    pub src: String,
    /// The old bus's checkpoint the rows were read at: tree size and root.
    pub at_size: u64,
    pub at_root: [u8; 32],
    pub rows: Vec<RosterRow>,
}

impl Roster {
    /// Sort `rows` by id and check the whole roster ([`Roster::validate`]).
    pub fn new(bus: &str, src: &str, at_size: u64, at_root: [u8; 32], mut rows: Vec<RosterRow>) -> Result<Self, Error> {
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        let r = Roster {
            bus: bus.to_string(),
            src: src.to_string(),
            at_size,
            at_root,
            rows,
        };
        r.validate()?;
        Ok(r)
    }

    /// The rules a roster must meet, on encode and on decode:
    /// - `bus` and `src` are valid bus ids, and differ (a move goes somewhere else);
    /// - `at_size` is at least 1 (a checkpoint of an empty log names no registry);
    /// - 1 to [`MAX_ROWS`] rows, sorted by id with no repeats;
    /// - each id is a valid identity id and not a reserved name (`admins`, `shared`, the audit
    ///   identity, which only an `enrol` may create);
    /// - no kid appears twice anywhere in the roster, signing or KEM: one key, one identity.
    pub fn validate(&self) -> Result<(), Error> {
        if !id::valid_id(&self.bus) || !id::valid_id(&self.src) {
            return Err(Error::header("roster: bus id"));
        }
        if self.bus == self.src {
            return Err(Error::header("roster: bus and src are the same bus"));
        }
        if self.at_size == 0 {
            return Err(Error::header("roster: at_size"));
        }
        if self.rows.is_empty() || self.rows.len() > MAX_ROWS {
            return Err(Error::header("roster: rows"));
        }
        let mut kids = std::collections::HashSet::with_capacity(self.rows.len() * 2);
        for (i, r) in self.rows.iter().enumerate() {
            if !id::valid_id(&r.id) || RESERVED_IDS.contains(&r.id.as_str()) {
                return Err(Error::header("roster: row id"));
            }
            if i > 0 && self.rows[i - 1].id >= r.id {
                return Err(Error::header("roster: rows not sorted by id, or an id repeats"));
            }
            if !kids.insert(r.sig_kid) || !kids.insert(r.kem_kid) {
                return Err(Error::header("roster: a kid repeats"));
            }
        }
        Ok(())
    }

    fn to_value(&self) -> Value {
        let row = |r: &RosterRow| {
            Value::Array(vec![
                Value::Text(r.id.clone()),
                Value::Bytes(r.sig_kid.to_vec()),
                Value::Bytes(r.kem_kid.to_vec()),
            ])
        };
        Value::Map(vec![
            (Value::Text("at_root".into()), Value::Bytes(self.at_root.to_vec())),
            (Value::Text("at_size".into()), Value::Integer(self.at_size.into())),
            (Value::Text("bus".into()), Value::Text(self.bus.clone())),
            (
                Value::Text("rows".into()),
                Value::Array(self.rows.iter().map(row).collect()),
            ),
            (Value::Text("src".into()), Value::Text(self.src.clone())),
        ])
    }

    /// The deterministic encoding (§2). Validates first, so an encoded roster is a valid one.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(canonical::encode(&self.to_value())?)
    }

    /// Decode a roster: deterministic CBOR only, exactly the five keys, every row exactly three
    /// fields of the right types, then [`Roster::validate`]. Anything else is `bad_header`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::header("roster: too large"));
        }
        let v = canonical::decode_strict(bytes)?;
        let Value::Map(m) = &v else {
            return Err(Error::header("roster: not a map"));
        };
        const KEYS: [&str; 5] = ["at_root", "at_size", "bus", "rows", "src"];
        let get = |k: &str| m.iter().find(|(kk, _)| *kk == Value::Text(k.into())).map(|(_, v)| v);
        if m.len() != KEYS.len() || !KEYS.iter().all(|k| get(k).is_some()) {
            return Err(Error::header("roster: keys"));
        }
        let text = |k: &str| match get(k) {
            Some(Value::Text(s)) => Ok(s.clone()),
            _ => Err(Error::header(&format!("roster: {k}"))),
        };
        let at_size = match get("at_size") {
            Some(Value::Integer(i)) => u64::try_from(i128::from(*i)).map_err(|_| Error::header("roster: at_size"))?,
            _ => return Err(Error::header("roster: at_size")),
        };
        let at_root = match get("at_root") {
            Some(Value::Bytes(b)) => {
                <[u8; 32]>::try_from(b.as_slice()).map_err(|_| Error::header("roster: at_root"))?
            }
            _ => return Err(Error::header("roster: at_root")),
        };
        let Some(Value::Array(raw)) = get("rows") else {
            return Err(Error::header("roster: rows"));
        };
        if raw.len() > MAX_ROWS {
            return Err(Error::header("roster: rows"));
        }
        let kid = |v: &Value| match v {
            Value::Bytes(b) => <[u8; 16]>::try_from(b.as_slice()).map_err(|_| Error::header("roster: row kid")),
            _ => Err(Error::header("roster: row kid")),
        };
        let mut rows = Vec::with_capacity(raw.len());
        for r in raw {
            let Value::Array(f) = r else {
                return Err(Error::header("roster: row"));
            };
            let [Value::Text(rid), s, k] = f.as_slice() else {
                return Err(Error::header("roster: row"));
            };
            rows.push(RosterRow {
                id: rid.clone(),
                sig_kid: kid(s)?,
                kem_kid: kid(k)?,
            });
        }
        // No re-sort on decode: an unsorted roster is refused, never silently repaired, so the
        // bytes that were signed are the bytes that are checked.
        let r = Roster {
            bus: text("bus")?,
            src: text("src")?,
            at_size,
            at_root,
            rows,
        };
        r.validate()?;
        Ok(r)
    }
}

/// The domain tag [`roster_hash`] puts before the encoding.
pub const ROSTER_HASH_TAG: &[u8] = b"plasma-core a139 roster v1";

/// The roster's hash: SHA-256 over [`ROSTER_HASH_TAG`] and its deterministic encoding. This is
/// what a new bus's first `admins` entry pins.
pub fn roster_hash(r: &Roster) -> Result<[u8; 32], Error> {
    let mut m = ROSTER_HASH_TAG.to_vec();
    m.extend_from_slice(&r.encode()?);
    Ok(plasma_core_crypto::sha256(&m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{AUDIT_READER, RESERVED_SHARED, SUBJECT_ADMINS};

    fn row(id: &str, n: u8) -> RosterRow {
        RosterRow {
            id: id.into(),
            sig_kid: [n; 16],
            kem_kid: [n | 0x80; 16],
        }
    }

    fn two() -> Roster {
        Roster::new("bus-b", "bus-a", 42, [7; 32], vec![row("bob", 2), row("alice", 1)]).unwrap()
    }

    #[test]
    fn rows_are_sorted_and_the_roster_round_trips() {
        let r = two();
        assert_eq!(
            r.rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["alice", "bob"]
        );
        let bytes = r.encode().unwrap();
        assert_eq!(Roster::decode(&bytes).unwrap(), r);
        let tagged = [ROSTER_HASH_TAG, bytes.as_slice()].concat();
        assert_eq!(roster_hash(&r).unwrap(), plasma_core_crypto::sha256(&tagged));
        assert_ne!(
            roster_hash(&r).unwrap(),
            plasma_core_crypto::sha256(&bytes),
            "the tag is in"
        );
    }

    #[test]
    fn the_hash_commits_to_both_buses_and_the_checkpoint() {
        let base = roster_hash(&two()).unwrap();
        let rows = || vec![row("alice", 1), row("bob", 2)];
        for other in [
            Roster::new("bus-c", "bus-a", 42, [7; 32], rows()).unwrap(),
            Roster::new("bus-b", "bus-z", 42, [7; 32], rows()).unwrap(),
            Roster::new("bus-b", "bus-a", 43, [7; 32], rows()).unwrap(),
            Roster::new("bus-b", "bus-a", 42, [8; 32], rows()).unwrap(),
            Roster::new("bus-b", "bus-a", 42, [7; 32], vec![row("alice", 1)]).unwrap(),
        ] {
            assert_ne!(roster_hash(&other).unwrap(), base, "{other:?}");
        }
    }

    #[test]
    fn bad_rosters_are_refused() {
        let ok = || vec![row("alice", 1)];
        let bad = [
            Roster::new("bus-a", "bus-a", 1, [0; 32], ok()),
            Roster::new("Bus-B", "bus-a", 1, [0; 32], ok()),
            Roster::new("bus-b", "bus-a", 0, [0; 32], ok()),
            Roster::new("bus-b", "bus-a", 1, [0; 32], vec![]),
            Roster::new("bus-b", "bus-a", 1, [0; 32], vec![row("alice", 1), row("alice", 2)]),
            Roster::new("bus-b", "bus-a", 1, [0; 32], vec![row("alice", 1), row("bob", 1)]),
            Roster::new("bus-b", "bus-a", 1, [0; 32], vec![row("Alice", 1)]),
            Roster::new("bus-b", "bus-a", 1, [0; 32], vec![row(SUBJECT_ADMINS, 1)]),
            Roster::new("bus-b", "bus-a", 1, [0; 32], vec![row(RESERVED_SHARED, 1)]),
            Roster::new("bus-b", "bus-a", 1, [0; 32], vec![row(AUDIT_READER, 1)]),
        ];
        for (i, r) in bad.into_iter().enumerate() {
            assert!(matches!(r, Err(Error::BadHeader(_))), "case {i} was accepted");
        }
        // a sig kid reused as another row's KEM kid is one key for two identities
        let mut cross = row("bob", 2);
        cross.kem_kid = [1; 16];
        assert!(Roster::new("bus-b", "bus-a", 1, [0; 32], vec![row("alice", 1), cross]).is_err());
        let kid = |fill: u8, i: usize| {
            let mut k = [fill; 16];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            k
        };
        let too_many = (0..=MAX_ROWS)
            .map(|i| RosterRow {
                id: format!("a{i:05}"),
                sig_kid: kid(0x00, i),
                kem_kid: kid(0xff, i),
            })
            .collect();
        assert!(Roster::new("bus-b", "bus-a", 1, [0; 32], too_many).is_err());
    }

    fn reencode(mut edit: impl FnMut(&mut Vec<(Value, Value)>)) -> Vec<u8> {
        let Value::Map(mut m) = two().to_value() else {
            unreachable!()
        };
        edit(&mut m);
        canonical::encode(&Value::Map(m)).unwrap()
    }

    #[test]
    fn decode_refuses_anything_but_the_exact_shape() {
        let extra = reencode(|m| m.push((Value::Text("classes".into()), Value::Array(vec![]))));
        let missing = reencode(|m| m.retain(|(k, _)| *k != Value::Text("src".into())));
        let unsorted = reencode(|m| {
            for (k, v) in m.iter_mut() {
                if *k == Value::Text("rows".into())
                    && let Value::Array(a) = v
                {
                    a.reverse();
                }
            }
        });
        let four_fields = reencode(|m| {
            for (k, v) in m.iter_mut() {
                if *k == Value::Text("rows".into())
                    && let Value::Array(a) = v
                    && let Value::Array(f) = &mut a[0]
                {
                    f.push(Value::Text("admin".into()));
                }
            }
        });
        let short_kid = reencode(|m| {
            for (k, v) in m.iter_mut() {
                if *k == Value::Text("rows".into())
                    && let Value::Array(a) = v
                    && let Value::Array(f) = &mut a[0]
                {
                    f[1] = Value::Bytes(vec![1; 15]);
                }
            }
        });
        // over the bound: the encoding is otherwise valid (sorted ids, unique kids)
        let too_many = reencode(|m| {
            for (k, v) in m.iter_mut() {
                if *k == Value::Text("rows".into()) {
                    *v = Value::Array(
                        (0..=MAX_ROWS as u64)
                            .map(|i| {
                                let kid = |fill: u8| {
                                    let mut k = vec![fill; 16];
                                    k[..8].copy_from_slice(&i.to_be_bytes());
                                    Value::Bytes(k)
                                };
                                Value::Array(vec![Value::Text(format!("a{i:05}")), kid(0x00), kid(0xff)])
                            })
                            .collect(),
                    );
                }
            }
        });
        for (name, b) in [
            ("MAX_ROWS + 1 rows", too_many),
            ("extra key", extra),
            ("missing key", missing),
            ("unsorted rows", unsorted),
            ("a fourth row field", four_fields),
            ("a short kid", short_kid),
        ] {
            assert!(
                matches!(Roster::decode(&b), Err(Error::BadHeader(_))),
                "{name} was accepted"
            );
        }
        // not the deterministic encoding: a valid roster with its map keys out of order
        let mut loose = Vec::new();
        let Value::Map(mut m) = two().to_value() else {
            unreachable!()
        };
        m.reverse();
        ciborium::ser::into_writer(&Value::Map(m), &mut loose).unwrap();
        assert!(matches!(Roster::decode(&loose), Err(Error::BadCbor(_))));
    }

    #[test]
    fn a200_every_reserved_subject_is_refused_as_a_row_id() {
        for name in RESERVED_IDS {
            let r = Roster::new("bus-b", "bus-a", 1, [0; 32], vec![row(name, 1)]);
            assert!(matches!(r, Err(Error::BadHeader(_))), "{name} was accepted");
        }
        for name in ["svc-switch", "bus-freeze"] {
            assert!(RESERVED_IDS.contains(&name), "{name} is not on the shared list");
        }
    }

    #[test]
    fn a200_decode_refuses_an_oversize_blob_before_parsing() {
        // not CBOR at all: a parse would say BadCbor, the byte bound says BadHeader
        let blob = vec![0xffu8; MAX_BYTES + 1];
        assert!(matches!(Roster::decode(&blob), Err(Error::BadHeader(_))));
        // a full roster at MAX_ROWS still fits the bound
        let kid = |fill: u8, i: usize| {
            let mut k = [fill; 16];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            k
        };
        let rows = (0..MAX_ROWS)
            .map(|i| RosterRow {
                id: format!("a{i:05}"),
                sig_kid: kid(0x00, i),
                kem_kid: kid(0xff, i),
            })
            .collect();
        let full = Roster::new("bus-b", "bus-a", 1, [0; 32], rows)
            .unwrap()
            .encode()
            .unwrap();
        assert!(full.len() <= MAX_BYTES);
        assert!(Roster::decode(&full).is_ok());
    }
}
