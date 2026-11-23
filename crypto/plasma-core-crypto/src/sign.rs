// SPDX-License-Identifier: AGPL-3.0-only

//! COSE_Sign1 with EdDSA (Ed25519), protocol §4 and ADR 0001.
//!
//! Only the shape the protocol allows: protected header = {1: -8, 3: content type,
//! 4: kid, -70001: 1}, unprotected = {}, external_aad = the domain string. The signature
//! is over the deterministic encoding of
//! `Sig_structure = ["Signature1", protected, external_aad, payload]` (RFC 9052 §4.4).
//!
//! Ed25519 verification follows the protocol's fixed rule (§4): cofactorless RFC 8032 §5.1.7,
//! and reject `S ≥ L`, a non-canonical `R` or `A`, or a small-order `R` or `A`. The checks run
//! on the raw bytes ([`check_point`], [`check_scalar`]) before the library call, so the verdict
//! never depends on a library default; `spec/vectors/primitives/ed25519-edge.json` pins it.

use crate::{Error, PROTOCOL_VERSION, canonical};
use ciborium::Value;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

pub const ALG_EDDSA: i64 = -8;
pub const LABEL_ALG: i64 = 1;
pub const LABEL_CONTENT_TYPE: i64 = 3;
pub const LABEL_KID: i64 = 4;
pub const LABEL_WVER: i64 = -70001;
pub const TAG_COSE_SIGN1: u64 = 18;

/// The COSE content type (label 3) for a purpose: `application/plasma-core-<purpose>+cbor` (§4).
pub fn content_type(purpose: &str) -> String {
    format!("application/plasma-core-{purpose}+cbor")
}

/// The Ed25519 group order `L = 2^252 + 27742317777372353535851937790883648493`, little-endian.
const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];
/// The field prime `p = 2^255 − 19`, little-endian.
const P: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// Little-endian `a < b` for 32-byte integers (not constant time: both are public values).
fn lt_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// §4 rule, scalar part: the signature's `S` must be canonical, `S < L`.
pub fn check_scalar(s: &[u8; 32]) -> Result<(), Error> {
    if lt_le(s, &L) { Ok(()) } else { Err(Error::BadSignature) }
}

/// §4 rule, point part, for `R` and for a public key `A`: the encoding must be canonical
/// (`y < p`, and the sign bit clear when `x = 0`, checked by decompress-then-recompress), and the
/// point must not be of small order (order 1, 2, 4 or 8). Returns the point for further use.
pub fn check_point(bytes: &[u8; 32]) -> Result<EdwardsPoint, Error> {
    let mut y = *bytes;
    y[31] &= 0x7f;
    if !lt_le(&y, &P) {
        return Err(Error::BadKey); // non-canonical y
    }
    let point = CompressedEdwardsY(*bytes).decompress().ok_or(Error::BadKey)?;
    if point.compress().as_bytes() != bytes {
        return Err(Error::BadKey); // the x = 0 sign-bit case
    }
    if point.is_small_order() {
        return Err(Error::BadKey);
    }
    Ok(point)
}

/// What the registry demands of a signing public key at enrolment or rotation (§4, `bad_pop`):
/// the §4 point rule plus torsion-free (full order `L`), so no identity key has a torsion
/// component. Cheap once per key; not required per signature.
pub fn check_public_key(pk: &[u8; 32]) -> Result<VerifyingKey, Error> {
    let p = check_point(pk)?;
    if !p.is_torsion_free() {
        return Err(Error::BadKey);
    }
    VerifyingKey::from_bytes(pk).map_err(|_| Error::BadKey)
}

/// Verify an Ed25519 signature over `msg` under the §4 rule.
pub fn verify_raw(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), Error> {
    let r: [u8; 32] = sig[..32].try_into().expect("32");
    let s: [u8; 32] = sig[32..].try_into().expect("32");
    check_scalar(&s)?;
    check_point(&r).map_err(|_| Error::BadSignature)?;
    check_point(pk).map_err(|_| Error::BadSignature)?;
    let vk = VerifyingKey::from_bytes(pk).map_err(|_| Error::BadSignature)?;
    // ed25519-dalek's verify_strict is cofactorless and rejects small-order A and R and a
    // non-canonical S; the explicit checks above are what the protocol pins, whatever the crate does.
    vk.verify_strict(msg, &Signature::from_bytes(sig))
        .map_err(|_| Error::BadSignature)
}

/// The protected header bytes for a plasma-core signed object.
pub fn protected_header(kid: &[u8; 16], content_type: &str) -> Result<Vec<u8>, Error> {
    let m = Value::Map(vec![
        (Value::Integer(LABEL_ALG.into()), Value::Integer(ALG_EDDSA.into())),
        (
            Value::Integer(LABEL_CONTENT_TYPE.into()),
            Value::Text(content_type.into()),
        ),
        (Value::Integer(LABEL_KID.into()), Value::Bytes(kid.to_vec())),
        (
            Value::Integer(LABEL_WVER.into()),
            Value::Integer(PROTOCOL_VERSION.into()),
        ),
    ]);
    canonical::encode(&m)
}

/// `Sig_structure` bytes (what is actually signed).
pub fn sig_structure(protected: &[u8], external_aad: &[u8], payload: &[u8]) -> Result<Vec<u8>, Error> {
    canonical::encode(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(external_aad.to_vec()),
        Value::Bytes(payload.to_vec()),
    ]))
}

/// Produce the tagged COSE_Sign1 bytes for `payload`.
pub fn sign1(
    sk: &SigningKey,
    kid: &[u8; 16],
    content_type: &str,
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let protected = protected_header(kid, content_type)?;
    sign1_raw(sk, &protected, external_aad, payload)
}

/// Sign with caller-supplied protected header bytes. The protocol's signer only ever uses
/// [`protected_header`]; this exists so tests and the vector generator can produce envelopes
/// whose header breaks a §4 rule and show that every verifier rejects them. Built only with the
/// `test-support` feature, so no production caller can sign a header `protected_header` would
/// not write.
#[cfg(feature = "test-support")]
pub fn sign1_with_protected(
    sk: &SigningKey,
    protected: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    sign1_raw(sk, protected, external_aad, payload)
}

fn sign1_raw(sk: &SigningKey, protected: &[u8], external_aad: &[u8], payload: &[u8]) -> Result<Vec<u8>, Error> {
    let tbs = sig_structure(protected, external_aad, payload)?;
    let sig = sk.sign(&tbs);
    canonical::encode(&Value::Tag(
        TAG_COSE_SIGN1,
        Box::new(Value::Array(vec![
            Value::Bytes(protected.to_vec()),
            Value::Map(vec![]),
            Value::Bytes(payload.to_vec()),
            Value::Bytes(sig.to_bytes().to_vec()),
        ])),
    ))
}

/// A parsed, not yet verified, COSE_Sign1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sign1<'a> {
    pub protected: &'a [u8],
    pub payload: &'a [u8],
    pub signature: &'a [u8],
    pub kid: [u8; 16],
    pub content_type: String,
}

/// Parse the tagged COSE_Sign1 bytes and enforce the protocol's header rules (§4).
/// The parse is strict: the bytes must be the deterministic encoding.
pub fn parse(bytes: &[u8]) -> Result<(Sign1<'_>, Value), Error> {
    let v = canonical::decode_strict(bytes)?;
    let arr = match &v {
        Value::Tag(TAG_COSE_SIGN1, inner) => match inner.as_ref() {
            Value::Array(a) if a.len() == 4 => a.clone(),
            _ => return Err(Error::BadCbor("COSE_Sign1 shape".into())),
        },
        _ => return Err(Error::BadCbor("expected tag 18".into())),
    };
    let (protected, unprotected, payload, signature) = (&arr[0], &arr[1], &arr[2], &arr[3]);
    if !matches!(unprotected, Value::Map(m) if m.is_empty()) {
        return Err(Error::BadHeader("unprotected header must be empty".into()));
    }
    let (Value::Bytes(pb), Value::Bytes(pl), Value::Bytes(sg)) = (protected, payload, signature) else {
        return Err(Error::BadCbor("COSE_Sign1 fields".into()));
    };
    if sg.len() != 64 {
        return Err(Error::BadSignature);
    }
    let hdr = canonical::decode_strict(pb)?;
    let Value::Map(h) = &hdr else {
        return Err(Error::BadHeader("protected header not a map".into()));
    };
    if h.len() != 4 {
        return Err(Error::BadHeader(
            "protected header must have exactly alg, content type, kid, wver".into(),
        ));
    }
    let get = |label: i64| {
        h.iter()
            .find(|(k, _)| *k == Value::Integer(label.into()))
            .map(|(_, v)| v)
    };
    match get(LABEL_ALG) {
        Some(Value::Integer(a)) if *a == ALG_EDDSA.into() => {}
        _ => return Err(Error::BadAlg),
    }
    match get(LABEL_WVER) {
        Some(Value::Integer(w)) if *w == PROTOCOL_VERSION.into() => {}
        _ => return Err(Error::BadHeader("wver".into())),
    }
    let kid: [u8; 16] = match get(LABEL_KID) {
        Some(Value::Bytes(k)) => k
            .as_slice()
            .try_into()
            .map_err(|_| Error::BadHeader("kid length".into()))?,
        _ => return Err(Error::BadHeader("kid".into())),
    };
    let content_type = match get(LABEL_CONTENT_TYPE) {
        Some(Value::Text(t)) => t.clone(),
        _ => return Err(Error::BadHeader("content type".into())),
    };
    // Re-slice into the original buffer: the protected bytes and payload are verified as
    // received. The encoding is deterministic (checked above), so every offset is fixed by the
    // lengths: tag (1) ‖ array(4) header (1) ‖ bstr(protected) ‖ map(0) (1) ‖ bstr(payload) ‖ bstr(sig).
    let protected_off = 2 + bstr_header_len(pb.len());
    let payload_off = protected_off + pb.len() + 1 + bstr_header_len(pl.len());
    let sig_off = payload_off + pl.len() + bstr_header_len(sg.len());
    let protected = &bytes[protected_off..protected_off + pb.len()];
    let payload = &bytes[payload_off..payload_off + pl.len()];
    let signature = &bytes[sig_off..sig_off + sg.len()];
    debug_assert!(protected == pb.as_slice() && payload == pl.as_slice() && signature == sg.as_slice());
    if protected != pb.as_slice() || payload != pl.as_slice() || signature != sg.as_slice() {
        return Err(Error::BadCbor("offsets".into()));
    }
    Ok((
        Sign1 {
            protected,
            payload,
            signature,
            kid,
            content_type,
        },
        v,
    ))
}

/// Length of the CBOR head of a definite byte string of `n` bytes (shortest form).
fn bstr_header_len(n: usize) -> usize {
    match n as u64 {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Verify a parsed COSE_Sign1 against a public key and the expected domain string, under
/// the §4 Ed25519 rule ([`verify_raw`]).
///
/// It does not bind `s.content_type` to the purpose: the caller MUST check it equals
/// [`content_type`]`(purpose)` (CONTRACT promise 6, Q1-08).
pub fn verify(s: &Sign1<'_>, vk: &VerifyingKey, external_aad: &[u8]) -> Result<(), Error> {
    let tbs = sig_structure(s.protected, external_aad, s.payload)?;
    let sig: &[u8; 64] = s.signature.try_into().map_err(|_| Error::BadSignature)?;
    verify_raw(vk.as_bytes(), &tbs, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bstr_header_len_is_the_shortest_cbor_head() {
        // RFC 8949 §3.1: 1, 2, 3, 5 or 9 bytes by argument size (Q1-09)
        for (n, want) in [(0, 1), (23, 1), (24, 2), (255, 2), (256, 3), (65535, 3), (65536, 5)] {
            assert_eq!(bstr_header_len(n), want, "n = {n}");
        }
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(bstr_header_len(0xffff_ffff), 5);
            assert_eq!(bstr_header_len(0x1_0000_0000), 9);
        }
    }

    fn rfc8032_key() -> SigningKey {
        SigningKey::from_bytes(
            &hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }

    #[test]
    fn sign_parse_verify_roundtrip_and_domain_separation() {
        let sk = rfc8032_key();
        let kid = [7u8; 16];
        let dom = crate::domain("test-bus", "msg");
        let bytes = sign1(&sk, &kid, "application/plasma-core-header+cbor", &dom, b"payload").unwrap();
        let (s, _) = parse(&bytes).unwrap();
        assert_eq!(s.kid, kid);
        assert_eq!(s.payload, b"payload");
        verify(&s, &sk.verifying_key(), &dom).unwrap();
        // the same bytes do not verify under another purpose or another bus
        assert_eq!(
            verify(&s, &sk.verifying_key(), &crate::domain("test-bus", "req")),
            Err(Error::BadSignature)
        );
        assert_eq!(
            verify(&s, &sk.verifying_key(), &crate::domain("other-bus", "msg")),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn tampered_payload_or_header_fails() {
        let sk = rfc8032_key();
        let dom = crate::domain("b", "msg");
        let mut bytes = sign1(&sk, &[1u8; 16], "t", &dom, b"hello").unwrap();
        let i = bytes.windows(5).position(|w| w == b"hello").unwrap();
        bytes[i] = b'j';
        let (s, _) = parse(&bytes).unwrap();
        assert_eq!(verify(&s, &sk.verifying_key(), &dom), Err(Error::BadSignature));
    }

    #[test]
    fn header_rules_are_enforced() {
        // a COSE_Sign1 with alg = -7 (ES256) must be rejected before any crypto
        let protected = canonical::encode(&Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer((-7).into())),
            (Value::Integer(3.into()), Value::Text("t".into())),
            (Value::Integer(4.into()), Value::Bytes(vec![0; 16])),
            (Value::Integer(LABEL_WVER.into()), Value::Integer(1.into())),
        ]))
        .unwrap();
        let obj = canonical::encode(&Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(protected),
                Value::Map(vec![]),
                Value::Bytes(vec![]),
                Value::Bytes(vec![0; 64]),
            ])),
        ))
        .unwrap();
        assert_eq!(parse(&obj).err(), Some(Error::BadAlg));
    }
}
