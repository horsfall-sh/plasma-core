// SPDX-License-Identifier: AGPL-3.0-only

//! The frame's wire format (protocol §6.4, §12.3): `[enc_c, ct_c, [[rkid, enc, ct], ...]]`,
//! wraps strictly ascending by `rkid`. No keys and no HPKE live here, so the bus, which never
//! seals or opens, can check a frame's shape and wrap set. Sealing and opening are in `frame`.

use crate::{Error, canonical};
use ciborium::Value;

/// A decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub enc_c: Vec<u8>,
    pub ct_c: Vec<u8>,
    pub wraps: Vec<Wrap>,
}

/// One `[rkid, enc, ct]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrap {
    pub rkid: [u8; 16],
    pub enc: Vec<u8>,
    pub ct: Vec<u8>,
}

impl Frame {
    /// Deterministic CBOR of the frame.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let wraps = self
            .wraps
            .iter()
            .map(|w| {
                Value::Array(vec![
                    Value::Bytes(w.rkid.to_vec()),
                    Value::Bytes(w.enc.clone()),
                    Value::Bytes(w.ct.clone()),
                ])
            })
            .collect();
        canonical::encode(&Value::Array(vec![
            Value::Bytes(self.enc_c.clone()),
            Value::Bytes(self.ct_c.clone()),
            Value::Array(wraps),
        ]))
    }

    /// Strict decode: exactly `[bstr, bstr, [[bstr 16, bstr, bstr], ...]]`, at least one wrap,
    /// wraps strictly ascending by `rkid` (which also refuses a duplicate).
    pub fn decode(bytes: &[u8]) -> Result<Frame, Error> {
        let v = canonical::decode_strict(bytes)?;
        let Value::Array(top) = v else {
            return Err(Error::BadFrame("not an array"));
        };
        let [Value::Bytes(enc_c), Value::Bytes(ct_c), Value::Array(ws)] =
            <[Value; 3]>::try_from(top).map_err(|_| Error::BadFrame("not three items"))?
        else {
            return Err(Error::BadFrame("item types"));
        };
        if ws.is_empty() {
            return Err(Error::BadFrame("no wraps"));
        }
        let mut wraps: Vec<Wrap> = Vec::with_capacity(ws.len());
        for w in ws {
            let Value::Array(w) = w else {
                return Err(Error::BadFrame("wrap not an array"));
            };
            let [Value::Bytes(rkid), Value::Bytes(enc), Value::Bytes(ct)] =
                <[Value; 3]>::try_from(w).map_err(|_| Error::BadFrame("wrap not three items"))?
            else {
                return Err(Error::BadFrame("wrap item types"));
            };
            let rkid: [u8; 16] = rkid.try_into().map_err(|_| Error::BadFrame("rkid not 16 bytes"))?;
            if wraps.last().is_some_and(|p| p.rkid >= rkid) {
                return Err(Error::BadFrame("wraps not strictly ascending"));
            }
            wraps.push(Wrap { rkid, enc, ct });
        }
        Ok(Frame { enc_c, ct_c, wraps })
    }

    /// §6.4 inbox: exactly two wraps, the recipient's `rkid` (`enc[3]`) and the auditor's
    /// `akid` (`enc[4]`), and they differ. The bus and the signer both refuse anything else as
    /// `bad_tpc`, from this one predicate.
    pub fn wraps_exactly(&self, rkid: &[u8; 16], akid: &[u8; 16]) -> bool {
        let mut want = [*rkid, *akid];
        want.sort();
        rkid != akid && self.wraps.iter().map(|w| w.rkid).eq(want)
    }

    /// The wrap for `rkid`, if any.
    pub fn wrap(&self, rkid: &[u8; 16]) -> Option<&Wrap> {
        self.wraps.iter().find(|w| &w.rkid == rkid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(rkids: &[[u8; 16]]) -> Frame {
        Frame {
            enc_c: vec![1],
            ct_c: vec![2],
            wraps: rkids
                .iter()
                .map(|r| Wrap {
                    rkid: *r,
                    enc: vec![3],
                    ct: vec![4],
                })
                .collect(),
        }
    }

    /// The N2 table: the one predicate behind every `bad_tpc` wrap-set refusal.
    #[test]
    fn wraps_exactly_accepts_only_the_recipient_and_the_auditor() {
        let (r, a, x) = ([0x11; 16], [0xa1; 16], [0xcc; 16]);
        assert!(with(&[r, a]).wraps_exactly(&r, &a));
        assert!(!with(&[r]).wraps_exactly(&r, &a), "the auditor's wrap is missing");
        assert!(!with(&[a]).wraps_exactly(&r, &a), "the recipient's wrap is missing");
        assert!(!with(&[r, a, x]).wraps_exactly(&r, &a), "a third wrap");
        assert!(
            !with(&[a, x]).wraps_exactly(&r, &a),
            "a stranger in the recipient's place"
        );
        assert!(!with(&[a]).wraps_exactly(&a, &a), "rkid == akid");
        assert!(!with(&[]).wraps_exactly(&r, &a), "no wraps");
    }
}
