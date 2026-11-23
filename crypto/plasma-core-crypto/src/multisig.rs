// SPDX-License-Identifier: AGPL-3.0-only

//! COSE_Sign (RFC 9052 §4.1, tag 98): one payload, several signatures. Used for registry entries
//! (protocol §9.1, §9.4 threshold). Header rule (§4): the body protected header is exactly
//! `{3: content type, -70001: 1}`, each signature's protected header exactly `{1: -8, 4: kid}`,
//! every unprotected header an empty map. `Sig_structure = ["Signature", body_protected,
//! sig_protected, external_aad, payload]` (RFC 9052 §4.4).

use crate::sign::{ALG_EDDSA, LABEL_ALG, LABEL_CONTENT_TYPE, LABEL_KID, LABEL_WVER, verify_raw};
use crate::{Error, PROTOCOL_VERSION, canonical};
use ciborium::Value;
use ed25519_dalek::{Signer, SigningKey};

pub const TAG_COSE_SIGN: u64 = 98;

/// The body protected header `{3: content type, -70001: 1}`.
pub fn body_protected(content_type: &str) -> Result<Vec<u8>, Error> {
    canonical::encode(&Value::Map(vec![
        (
            Value::Integer(LABEL_CONTENT_TYPE.into()),
            Value::Text(content_type.into()),
        ),
        (
            Value::Integer(LABEL_WVER.into()),
            Value::Integer(PROTOCOL_VERSION.into()),
        ),
    ]))
}

/// A signature's protected header `{1: -8, 4: kid}`.
pub fn sig_protected(kid: &[u8; 16]) -> Result<Vec<u8>, Error> {
    canonical::encode(&Value::Map(vec![
        (Value::Integer(LABEL_ALG.into()), Value::Integer(ALG_EDDSA.into())),
        (Value::Integer(LABEL_KID.into()), Value::Bytes(kid.to_vec())),
    ]))
}

/// `Sig_structure` for one signature of a COSE_Sign.
pub fn sig_structure(
    body_protected: &[u8],
    sig_protected: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    canonical::encode(&Value::Array(vec![
        Value::Text("Signature".into()),
        Value::Bytes(body_protected.to_vec()),
        Value::Bytes(sig_protected.to_vec()),
        Value::Bytes(external_aad.to_vec()),
        Value::Bytes(payload.to_vec()),
    ]))
}

/// One signature of a parsed COSE_Sign: the kid it names and the raw signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sig {
    pub kid: [u8; 16],
    pub protected: Vec<u8>,
    pub signature: [u8; 64],
}

/// A parsed, not yet verified, COSE_Sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignN {
    pub body_protected: Vec<u8>,
    pub content_type: String,
    pub payload: Vec<u8>,
    pub sigs: Vec<Sig>,
}

fn encode(body_protected: &[u8], payload: &[u8], sigs: &[Sig]) -> Result<Vec<u8>, Error> {
    canonical::encode(&Value::Tag(
        TAG_COSE_SIGN,
        Box::new(Value::Array(vec![
            Value::Bytes(body_protected.to_vec()),
            Value::Map(vec![]),
            Value::Bytes(payload.to_vec()),
            Value::Array(
                sigs.iter()
                    .map(|s| {
                        Value::Array(vec![
                            Value::Bytes(s.protected.clone()),
                            Value::Map(vec![]),
                            Value::Bytes(s.signature.to_vec()),
                        ])
                    })
                    .collect(),
            ),
        ])),
    ))
}

/// A COSE_Sign over `payload` with no signatures yet (signers are added with [`add_signature`]).
pub fn unsigned(content_type: &str, payload: &[u8]) -> Result<Vec<u8>, Error> {
    encode(&body_protected(content_type)?, payload, &[])
}

/// Append one signature. Signers add theirs in turn; the bytes are deterministic at every stage.
pub fn add_signature(cose_sign: &[u8], sk: &SigningKey, kid: &[u8; 16], external_aad: &[u8]) -> Result<Vec<u8>, Error> {
    let s = parse_inner(cose_sign, true)?;
    let protected = sig_protected(kid)?;
    let tbs = sig_structure(&s.body_protected, &protected, external_aad, &s.payload)?;
    let signature = sk.sign(&tbs).to_bytes();
    let mut sigs = s.sigs;
    sigs.push(Sig {
        kid: *kid,
        protected,
        signature,
    });
    encode(&s.body_protected, &s.payload, &sigs)
}

/// Strict parse with the §4 header rules. At least one signature is required.
pub fn parse(bytes: &[u8]) -> Result<SignN, Error> {
    parse_inner(bytes, false)
}

fn parse_inner(bytes: &[u8], allow_unsigned: bool) -> Result<SignN, Error> {
    let v = canonical::decode_strict(bytes)?;
    let arr = match &v {
        Value::Tag(TAG_COSE_SIGN, inner) => match inner.as_ref() {
            Value::Array(a) if a.len() == 4 => a,
            _ => return Err(Error::BadCbor("COSE_Sign shape".into())),
        },
        _ => return Err(Error::BadCbor("expected tag 98".into())),
    };
    let (Value::Bytes(bp), Value::Map(un), Value::Bytes(payload), Value::Array(sa)) =
        (&arr[0], &arr[1], &arr[2], &arr[3])
    else {
        return Err(Error::BadCbor("COSE_Sign fields".into()));
    };
    if !un.is_empty() {
        return Err(Error::BadHeader("unprotected header must be empty".into()));
    }
    let hdr = canonical::decode_strict(bp)?;
    let Value::Map(h) = &hdr else {
        return Err(Error::BadHeader("body protected header not a map".into()));
    };
    if h.len() != 2 {
        return Err(Error::BadHeader(
            "body protected header must have exactly content type and wver".into(),
        ));
    }
    let get = |m: &Vec<(Value, Value)>, label: i64| {
        m.iter()
            .find(|(k, _)| *k == Value::Integer(label.into()))
            .map(|(_, v)| v.clone())
    };
    let content_type = match get(h, LABEL_CONTENT_TYPE) {
        Some(Value::Text(t)) => t,
        _ => return Err(Error::BadHeader("content type".into())),
    };
    match get(h, LABEL_WVER) {
        Some(Value::Integer(w)) if w == PROTOCOL_VERSION.into() => {}
        _ => return Err(Error::BadHeader("wver".into())),
    }
    if sa.is_empty() && !allow_unsigned {
        return Err(Error::BadSignature);
    }
    let mut sigs = Vec::with_capacity(sa.len());
    for s in sa {
        let Value::Array(parts) = s else {
            return Err(Error::BadCbor("signature shape".into()));
        };
        let (Some(Value::Bytes(sp)), Some(Value::Map(sun)), Some(Value::Bytes(sig))) =
            (parts.first(), parts.get(1), parts.get(2))
        else {
            return Err(Error::BadCbor("signature fields".into()));
        };
        if parts.len() != 3 || !sun.is_empty() {
            return Err(Error::BadHeader("signature unprotected header must be empty".into()));
        }
        let sh = canonical::decode_strict(sp)?;
        let Value::Map(sm) = &sh else {
            return Err(Error::BadHeader("signature protected header not a map".into()));
        };
        if sm.len() != 2 {
            return Err(Error::BadHeader(
                "signature protected header must have exactly alg and kid".into(),
            ));
        }
        match get(sm, LABEL_ALG) {
            Some(Value::Integer(a)) if a == ALG_EDDSA.into() => {}
            _ => return Err(Error::BadAlg),
        }
        let kid: [u8; 16] = match get(sm, LABEL_KID) {
            Some(Value::Bytes(k)) => k
                .as_slice()
                .try_into()
                .map_err(|_| Error::BadHeader("kid length".into()))?,
            _ => return Err(Error::BadHeader("kid".into())),
        };
        let signature: [u8; 64] = sig.as_slice().try_into().map_err(|_| Error::BadSignature)?;
        sigs.push(Sig {
            kid,
            protected: sp.clone(),
            signature,
        });
    }
    Ok(SignN {
        body_protected: bp.clone(),
        content_type,
        payload: payload.clone(),
        sigs,
    })
}

/// Verify signature `index` against a public key under the §4 Ed25519 rule.
pub fn verify_one(s: &SignN, index: usize, pk: &[u8; 32], external_aad: &[u8]) -> Result<(), Error> {
    let sig = s.sigs.get(index).ok_or(Error::BadSignature)?;
    let tbs = sig_structure(&s.body_protected, &sig.protected, external_aad, &s.payload)?;
    verify_raw(pk, &tbs, &sig.signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_signers_each_verify_and_order_is_kept() {
        let a = SigningKey::from_bytes(&[1; 32]);
        let b = SigningKey::from_bytes(&[2; 32]);
        let aad = crate::domain("bus", "reg");
        let u = unsigned("application/plasma-core-reg+cbor", b"entry").unwrap();
        assert!(parse(&u).is_err(), "no signatures yet");
        let one = add_signature(&u, &a, &[0xa; 16], &aad).unwrap();
        let two = add_signature(&one, &b, &[0xb; 16], &aad).unwrap();
        let s = parse(&two).unwrap();
        assert_eq!(s.sigs.len(), 2);
        assert_eq!(s.sigs[0].kid, [0xa; 16]);
        assert_eq!(s.sigs[1].kid, [0xb; 16]);
        verify_one(&s, 0, &a.verifying_key().to_bytes(), &aad).unwrap();
        verify_one(&s, 1, &b.verifying_key().to_bytes(), &aad).unwrap();
        assert!(verify_one(&s, 0, &b.verifying_key().to_bytes(), &aad).is_err());
        assert!(verify_one(&s, 1, &b.verifying_key().to_bytes(), &crate::domain("bus", "msg")).is_err());
        // deterministic: re-adding in the same order reproduces the bytes
        let again = add_signature(&add_signature(&u, &a, &[0xa; 16], &aad).unwrap(), &b, &[0xb; 16], &aad).unwrap();
        assert_eq!(again, two);
    }

    #[test]
    fn header_rules() {
        // a body protected header with an alg label is rejected
        let bp = canonical::encode(&Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer((-8).into())),
            (Value::Integer(3.into()), Value::Text("t".into())),
            (Value::Integer(LABEL_WVER.into()), Value::Integer(1.into())),
        ]))
        .unwrap();
        let bytes = encode(
            &bp,
            b"p",
            &[Sig {
                kid: [1; 16],
                protected: sig_protected(&[1; 16]).unwrap(),
                signature: [0; 64],
            }],
        )
        .unwrap();
        assert!(matches!(parse(&bytes), Err(Error::BadHeader(_))));
    }
}
