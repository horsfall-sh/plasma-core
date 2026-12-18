// SPDX-License-Identifier: AGPL-3.0-only

//! A-283 historical import (docs/design/a283-historical-import.md): the row and manifest
//! codecs, the import id, the hash chain and the store keys. Pure functions, shared by the bus
//! (which checks a staged batch) and the importer tool (which builds it), so both sides compute
//! one chain. No key, no clock, no I/O.

use crate::Error;
use ciborium::Value;
use std::collections::BTreeMap;
use plasma_core_crypto::{canonical, sha256};

/// The body cap a row may carry before sealing (the live cap).
pub const MAX_IMPORT_BODY: usize = 256 * 1024;
/// A sealed body adds a KEM encapsulation and a tag to the plaintext; this is the room allowed.
pub const MAX_IMPORT_CT: usize = MAX_IMPORT_BODY + 4096;
/// Rows one `audit_import_put` may carry; the request cap bounds the bytes as well.
pub const MAX_PUT_ROWS: usize = 64;
/// The most rows one batch may hold (a sanity bound on the manifest's `count`).
pub const MAX_IMPORT_ROWS: u64 = 10_000_000;

/// The constant every imported record carries.
pub const ORIGIN: &str = "imported";

/// A label field of a row (`from`, `to`, `kind`): printable ASCII, 1 to 128 bytes. The importer
/// and the bus apply the same rule, so the importer refuses a line the bus would refuse.
pub fn label_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

fn bad(what: &str) -> Error {
    Error::BadHeader(format!("import: {what}"))
}

fn k(n: u64) -> Value {
    Value::Integer(n.into())
}

/// `SHA-256("plasma-core/1/import-id" ‖ source_msg_id)`.
pub fn import_id(source_msg_id: &str) -> [u8; 32] {
    let mut d = b"plasma-core/1/import-id".to_vec();
    d.extend_from_slice(source_msg_id.as_bytes());
    sha256(&d)
}

/// The HPKE `info` of an imported body: `"plasma-core/1/" ‖ bus_id ‖ "/import-body/" ‖ hex(akid)`.
pub fn body_info(bus_id: &str, akid: &[u8; 16]) -> Vec<u8> {
    format!("plasma-core/1/{bus_id}/import-body/{}", hex::encode(akid)).into_bytes()
}

/// The HPKE `aad` of an imported body: deterministic CBOR of `["import", import_id, source_sha256]`.
pub fn body_aad(import_id: &[u8; 32], source_sha256: &[u8; 32]) -> Result<Vec<u8>, Error> {
    canonical::encode(&Value::Array(vec![
        Value::Text("import".into()),
        Value::Bytes(import_id.to_vec()),
        Value::Bytes(source_sha256.to_vec()),
    ]))
    .map_err(Error::from)
}

/// One staged or sealed row. `ts` is the archive's claim, never a witnessed time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRow {
    pub import_id: [u8; 32],
    pub source_file: String,
    pub source_line: u64,
    pub source_sha256: [u8; 32],
    pub ts: u64,
    pub from: String,
    pub to: String,
    pub kind: String,
    pub order: Option<String>,
    pub ask: Option<String>,
    pub source_msg_id: String,
    pub body_ct: Vec<u8>,
    pub akid: [u8; 16],
    /// Position in the chain, 0-based.
    pub seq: u64,
}

fn opt_text(v: &Option<String>) -> Value {
    v.as_ref().map_or(Value::Null, |t| Value::Text(t.clone()))
}

impl ImportRow {
    /// The row as a map: `{1 import_id, 2 origin, 3 file, 4 line, 5 sha, 6 ts, 7 from, 8 to,
    /// 9 kind, 10 order, 11 ask, 12 source_msg_id, 13 body_ct, 14 akid, 15 seq}`.
    /// `state` and `row_hash` are not in it: the bus keeps them apart.
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (k(1), Value::Bytes(self.import_id.to_vec())),
            (k(2), Value::Text(ORIGIN.into())),
            (k(3), Value::Text(self.source_file.clone())),
            (k(4), k(self.source_line)),
            (k(5), Value::Bytes(self.source_sha256.to_vec())),
            (k(6), k(self.ts)),
            (k(7), Value::Text(self.from.clone())),
            (k(8), Value::Text(self.to.clone())),
            (k(9), Value::Text(self.kind.clone())),
            (k(10), opt_text(&self.order)),
            (k(11), opt_text(&self.ask)),
            (k(12), Value::Text(self.source_msg_id.clone())),
            (k(13), Value::Bytes(self.body_ct.clone())),
            (k(14), Value::Bytes(self.akid.to_vec())),
            (k(15), k(self.seq)),
        ])
    }

    /// The deterministic encoding: what the chain hashes and what the bus stores.
    pub fn canonical(&self) -> Result<Vec<u8>, Error> {
        canonical::encode(&self.to_value()).map_err(Error::from)
    }

    /// Parse a stored or uploaded row, strictly: deterministic CBOR, exactly the fifteen keys,
    /// the constant origin, and an id that is the hash of `source_msg_id`.
    pub fn parse(bytes: &[u8]) -> Result<ImportRow, Error> {
        let Value::Map(entries) = canonical::decode_strict(bytes)? else {
            return Err(bad("row is not a map"));
        };
        let m = int_map(&entries)?;
        if m.len() != 15 {
            return Err(bad("row keys"));
        }
        let get = |n: u64| m.get(&n).copied().ok_or_else(|| bad("row key missing"));
        let row = ImportRow {
            import_id: fixed(get(1)?)?,
            source_file: text(get(3)?)?,
            source_line: uint(get(4)?)?,
            source_sha256: fixed(get(5)?)?,
            ts: uint(get(6)?)?,
            from: text(get(7)?)?,
            to: text(get(8)?)?,
            kind: text(get(9)?)?,
            order: opt(get(10)?)?,
            ask: opt(get(11)?)?,
            source_msg_id: text(get(12)?)?,
            body_ct: match get(13)? {
                Value::Bytes(b) => b.clone(),
                _ => return Err(bad("body_ct")),
            },
            akid: fixed(get(14)?)?,
            seq: uint(get(15)?)?,
        };
        if text(get(2)?)? != ORIGIN {
            return Err(bad("origin"));
        }
        if row.import_id != import_id(&row.source_msg_id) {
            return Err(bad("import_id is not the hash of source_msg_id"));
        }
        if row.source_file.is_empty() || row.source_line == 0 || row.source_msg_id.is_empty() {
            return Err(bad("empty source field"));
        }
        if row.body_ct.is_empty() || row.body_ct.len() > MAX_IMPORT_CT {
            return Err(bad("body_ct size"));
        }
        Ok(row)
    }

    /// The record fields an `audit_get` reply shows: `{1 ts, 2 from, 3 to, 4 kind, 5 order,
    /// 6 ask, 7 source_file, 8 source_line, 9 source_sha256, 10 source_msg_id}`.
    pub fn record_value(&self) -> Value {
        Value::Map(vec![
            (k(1), k(self.ts)),
            (k(2), Value::Text(self.from.clone())),
            (k(3), Value::Text(self.to.clone())),
            (k(4), Value::Text(self.kind.clone())),
            (k(5), opt_text(&self.order)),
            (k(6), opt_text(&self.ask)),
            (k(7), Value::Text(self.source_file.clone())),
            (k(8), k(self.source_line)),
            (k(9), Value::Bytes(self.source_sha256.to_vec())),
            (k(10), Value::Text(self.source_msg_id.clone())),
        ])
    }
}

fn int_map(entries: &[(Value, Value)]) -> Result<BTreeMap<u64, &Value>, Error> {
    let mut m = BTreeMap::new();
    for (key, v) in entries {
        let Value::Integer(i) = key else {
            return Err(bad("map key"));
        };
        let n = u64::try_from(*i).map_err(|_| bad("map key"))?;
        if m.insert(n, v).is_some() {
            return Err(bad("duplicate key"));
        }
    }
    Ok(m)
}

fn fixed<const N: usize>(v: &Value) -> Result<[u8; N], Error> {
    match v {
        Value::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| bad("byte length")),
        _ => Err(bad("expected bytes")),
    }
}

fn text(v: &Value) -> Result<String, Error> {
    match v {
        Value::Text(t) => Ok(t.clone()),
        _ => Err(bad("expected text")),
    }
}

fn opt(v: &Value) -> Result<Option<String>, Error> {
    match v {
        Value::Null => Ok(None),
        Value::Text(t) => Ok(Some(t.clone())),
        _ => Err(bad("expected text or null")),
    }
}

fn uint(v: &Value) -> Result<u64, Error> {
    match v {
        Value::Integer(i) => u64::try_from(*i).map_err(|_| bad("expected uint")),
        _ => Err(bad("expected uint")),
    }
}

/// `row_hash[0] = SHA-256("plasma-core/1/import-chain" ‖ canonical(row 0))`, then
/// `row_hash[i] = SHA-256(row_hash[i-1] ‖ canonical(row i))`. `prev` is `None` for the first row.
pub fn chain_next(prev: Option<&[u8; 32]>, canonical_row: &[u8]) -> [u8; 32] {
    let mut d = match prev {
        None => b"plasma-core/1/import-chain".to_vec(),
        Some(p) => p.to_vec(),
    };
    d.extend_from_slice(canonical_row);
    sha256(&d)
}

/// The six counts of the batch report, in the order the manifest carries them.
pub const COUNT_NAMES: [&str; 6] = [
    "stored",
    "duplicate",
    "conflict",
    "refused_late",
    "refused_bad",
    "oversize",
];

/// What a staged file declares about itself (design, "The anchor").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub bus_id: String,
    pub akid: [u8; 16],
    /// The cutoff `C` the importer read from the bus; the bus recomputes it and must agree.
    pub cutoff: u64,
    /// Rows in the chain; sequence numbers run `0..count`.
    pub count: u64,
    pub head: [u8; 32],
    /// `(file name, SHA-256 of the file, rows taken from it)`, in file-name order.
    pub files: Vec<(String, [u8; 32], u64)>,
    /// Stored, duplicate, conflict, refused-late, refused-bad, oversize.
    pub counts: [u64; 6],
}

impl Manifest {
    /// `{1 bus_id, 2 akid, 3 cutoff, 4 count, 5 head, 6 files [[name, sha, rows]], 7 counts [6 uint]}`.
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (k(1), Value::Text(self.bus_id.clone())),
            (k(2), Value::Bytes(self.akid.to_vec())),
            (k(3), k(self.cutoff)),
            (k(4), k(self.count)),
            (k(5), Value::Bytes(self.head.to_vec())),
            (
                k(6),
                Value::Array(
                    self.files
                        .iter()
                        .map(|(n, h, r)| Value::Array(vec![Value::Text(n.clone()), Value::Bytes(h.to_vec()), k(*r)]))
                        .collect(),
                ),
            ),
            (k(7), Value::Array(self.counts.iter().map(|c| k(*c)).collect())),
        ])
    }

    pub fn canonical(&self) -> Result<Vec<u8>, Error> {
        canonical::encode(&self.to_value()).map_err(Error::from)
    }

    pub fn parse(bytes: &[u8]) -> Result<Manifest, Error> {
        let Value::Map(entries) = canonical::decode_strict(bytes)? else {
            return Err(bad("manifest is not a map"));
        };
        let m = int_map(&entries)?;
        if m.len() != 7 {
            return Err(bad("manifest keys"));
        }
        let get = |n: u64| m.get(&n).copied().ok_or_else(|| bad("manifest key missing"));
        let Value::Array(files) = get(6)? else {
            return Err(bad("manifest files"));
        };
        let files = files
            .iter()
            .map(|f| match f {
                Value::Array(p) => match p.as_slice() {
                    [n, h, r] => Ok((text(n)?, fixed(h)?, uint(r)?)),
                    _ => Err(bad("manifest file row")),
                },
                _ => Err(bad("manifest file row")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let Value::Array(counts) = get(7)? else {
            return Err(bad("manifest counts"));
        };
        let counts: Vec<u64> = counts.iter().map(uint).collect::<Result<_, _>>()?;
        let counts: [u64; 6] = counts.try_into().map_err(|_| bad("manifest counts"))?;
        let out = Manifest {
            bus_id: text(get(1)?)?,
            akid: fixed(get(2)?)?,
            cutoff: uint(get(3)?)?,
            count: uint(get(4)?)?,
            head: fixed(get(5)?)?,
            files,
            counts,
        };
        if out.count == 0 || out.count > MAX_IMPORT_ROWS {
            return Err(bad("manifest count"));
        }
        Ok(out)
    }
}

/// `SHA-256("plasma-core/1/import-manifest" ‖ manifest bytes)`.
pub fn manifest_hash(manifest: &[u8]) -> [u8; 32] {
    let mut d = b"plasma-core/1/import-manifest".to_vec();
    d.extend_from_slice(manifest);
    sha256(&d)
}

/// The bytes every `audit_import_seal` signer signs: deterministic CBOR of
/// `["audit_import_seal", bus_id, head, manifest_hash]`.
pub fn seal_signed(bus_id: &str, head: &[u8; 32], manifest_hash: &[u8; 32]) -> Result<Vec<u8>, Error> {
    canonical::encode(&Value::Array(vec![
        Value::Text("audit_import_seal".into()),
        Value::Text(bus_id.into()),
        Value::Bytes(head.to_vec()),
        Value::Bytes(manifest_hash.to_vec()),
    ]))
    .map_err(Error::from)
}

// ---- blob-store keys: each is a hash under its own domain, so none can meet a message id ----

fn keyed(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut d = domain.as_bytes().to_vec();
    for p in parts {
        d.extend_from_slice(p);
    }
    sha256(&d)
}

/// Where a row is kept: under its manifest hash and its import id. A blob put is write-once, and
/// a re-stage seals every body afresh (new ephemeral seeds), so it makes a new manifest hash and
/// new keys: an upload that broke off leaves rows nothing reaches, and the re-stage never meets
/// them as a `conflict`. The same manifest sent again carries the same rows and stores nothing new.
/// The key id is in the manifest, so a re-seal after a rotation is a new manifest as well.
pub fn row_key(manifest_hash: &[u8; 32], import_id: &[u8; 32]) -> [u8; 32] {
    keyed("plasma-core/1/import-row/", &[manifest_hash, import_id])
}

/// Where a manifest is kept.
pub fn manifest_key(manifest_hash: &[u8; 32]) -> [u8; 32] {
    keyed("plasma-core/1/import-manifest-blob/", &[manifest_hash])
}

/// Where the import id at chain position `seq` of a manifest is kept.
pub fn position_key(manifest_hash: &[u8; 32], seq: u64) -> [u8; 32] {
    keyed("plasma-core/1/import-position/", &[manifest_hash, &seq.to_be_bytes()])
}

/// The one record that says a batch is sealed: `manifest_hash ‖ anchor index (8 bytes, BE)`.
pub fn sealed_key() -> [u8; 32] {
    keyed("plasma-core/1/import-sealed", &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(seq: u64, id: &str) -> ImportRow {
        ImportRow {
            import_id: import_id(id),
            source_file: "a.jsonl".into(),
            source_line: seq + 1,
            source_sha256: [3; 32],
            ts: 100 + seq,
            from: "ada".into(),
            to: "bob".into(),
            kind: "note".into(),
            order: None,
            ask: Some("q".into()),
            source_msg_id: id.into(),
            body_ct: vec![9; 40],
            akid: [4; 16],
            seq,
        }
    }

    #[test]
    fn a_row_round_trips_and_the_id_is_checked() {
        let r = row(0, "old-1");
        let b = r.canonical().unwrap();
        assert_eq!(ImportRow::parse(&b).unwrap(), r);
        let mut wrong = r.clone();
        wrong.import_id = [0; 32];
        assert!(ImportRow::parse(&wrong.canonical().unwrap()).is_err());
        let mut empty = r;
        empty.body_ct.clear();
        assert!(ImportRow::parse(&empty.canonical().unwrap()).is_err());
    }

    #[test]
    fn a_manifest_round_trips_and_a_stray_key_is_refused() {
        let m = Manifest {
            bus_id: "bus".into(),
            akid: [4; 16],
            cutoff: 500,
            count: 2,
            head: [8; 32],
            files: vec![("a.jsonl".into(), [1; 32], 2)],
            counts: [2, 1, 0, 0, 0, 0],
        };
        let b = m.canonical().unwrap();
        assert_eq!(Manifest::parse(&b).unwrap(), m);
        assert_ne!(manifest_hash(&b), sha256(&b));
        let Value::Map(mut e) = m.to_value() else {
            unreachable!()
        };
        e.push((k(8), k(1)));
        assert!(Manifest::parse(&canonical::encode(&Value::Map(e)).unwrap()).is_err());
    }

    #[test]
    fn the_chain_depends_on_order_and_every_row() {
        let (a, b) = (row(0, "x").canonical().unwrap(), row(1, "y").canonical().unwrap());
        let h0 = chain_next(None, &a);
        let ab = chain_next(Some(&h0), &b);
        let h0b = chain_next(None, &b);
        let ba = chain_next(Some(&h0b), &a);
        assert_ne!(ab, ba);
        assert_ne!(h0, ab);
    }

    #[test]
    fn the_keys_are_distinct() {
        let (id, mh) = ([1u8; 32], [1u8; 32]);
        let keys = [
            row_key(&mh, &id),
            row_key(&[3; 32], &id),
            manifest_key(&mh),
            position_key(&mh, 0),
            position_key(&mh, 1),
            sealed_key(),
        ];
        for (i, a) in keys.iter().enumerate() {
            for b in &keys[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
