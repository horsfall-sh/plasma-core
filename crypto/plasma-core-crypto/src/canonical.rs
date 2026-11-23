// SPDX-License-Identifier: AGPL-3.0-only

//! CBOR Core Deterministic Encoding (RFC 8949 §4.2.1), protocol §2.
//!
//! `ciborium` already emits shortest-form integers and definite lengths. What it does not
//! do is order map keys, so [`encode`] sorts every map (recursively) by the bytewise
//! lexicographic order of the keys' own deterministic encodings, and rejects floats and
//! duplicate keys, which the protocol forbids.

use crate::Error;
use ciborium::Value;

/// Deterministically encode a value. Floats and duplicate map keys are errors.
pub fn encode(v: &Value) -> Result<Vec<u8>, Error> {
    let sorted = sort(v)?;
    let mut out = Vec::new();
    ciborium::ser::into_writer(&sorted, &mut out).map_err(|e| Error::BadCbor(e.to_string()))?;
    Ok(out)
}

/// Decode bytes and check they are the deterministic encoding of what they decode to.
pub fn decode_strict(bytes: &[u8]) -> Result<Value, Error> {
    let v: Value = ciborium::de::from_reader(bytes).map_err(|e| Error::BadCbor(e.to_string()))?;
    if encode(&v)? != bytes {
        return Err(Error::BadCbor("not deterministic encoding".into()));
    }
    Ok(v)
}

fn sort(v: &Value) -> Result<Value, Error> {
    Ok(match v {
        Value::Float(_) => return Err(Error::BadCbor("floats are forbidden".into())),
        Value::Array(a) => Value::Array(a.iter().map(sort).collect::<Result<_, _>>()?),
        Value::Tag(t, inner) => Value::Tag(*t, Box::new(sort(inner)?)),
        Value::Map(m) => {
            let mut entries: Vec<(Vec<u8>, Value, Value)> = Vec::with_capacity(m.len());
            for (k, val) in m {
                let k2 = sort(k)?;
                let mut kb = Vec::new();
                ciborium::ser::into_writer(&k2, &mut kb).map_err(|e| Error::BadCbor(e.to_string()))?;
                entries.push((kb, k2, sort(val)?));
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            if entries.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err(Error::BadCbor("duplicate map key".into()));
            }
            Value::Map(entries.into_iter().map(|(_, k, v)| (k, v)).collect())
        }
        other => other.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_keys_by_encoded_bytes_recursively() {
        // {"b":1,"a":{"d":2,"c":[1,2]}} -> a2 61 61 a2 61 63 82 01 02 61 64 02 61 62 01
        let v = Value::Map(vec![
            (Value::Text("b".into()), Value::Integer(1.into())),
            (
                Value::Text("a".into()),
                Value::Map(vec![
                    (Value::Text("d".into()), Value::Integer(2.into())),
                    (
                        Value::Text("c".into()),
                        Value::Array(vec![Value::Integer(1.into()), Value::Integer(2.into())]),
                    ),
                ]),
            ),
        ]);
        assert_eq!(
            hex::encode(encode(&v).unwrap()),
            "a26161a2616382010261640261 6201".replace(' ', "")
        );
    }

    #[test]
    fn integer_keys_sort_numerically_then_text_after() {
        // RFC 8949 §4.2.1: by encoded bytes: 1 (01) < 10 (0a) < 100 (18 64) < -1 (20) < "a" (61 61)
        let v = Value::Map(vec![
            (Value::Text("a".into()), Value::Null),
            (Value::Integer((-1).into()), Value::Null),
            (Value::Integer(100.into()), Value::Null),
            (Value::Integer(10.into()), Value::Null),
            (Value::Integer(1.into()), Value::Null),
        ]);
        assert_eq!(hex::encode(encode(&v).unwrap()), "a501f60af61864f620f66161f6");
    }

    #[test]
    fn rejects_floats_and_duplicates_and_non_canonical_input() {
        assert_eq!(
            encode(&Value::Float(1.0)),
            Err(Error::BadCbor("floats are forbidden".into()))
        );
        let dup = Value::Map(vec![
            (Value::Integer(1.into()), Value::Null),
            (Value::Integer(1.into()), Value::Null),
        ]);
        assert!(encode(&dup).is_err());
        // a2 with keys out of order is valid CBOR but not deterministic
        assert!(decode_strict(&hex::decode("a26162016161f6").unwrap()).is_err());
        assert!(decode_strict(&hex::decode("a26161f6616201").unwrap()).is_ok());
    }
}
