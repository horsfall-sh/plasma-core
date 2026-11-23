// SPDX-License-Identifier: AGPL-3.0-only

//! `Message = {1: Envelope, 2: body?}` (protocol §5), `msg_id` (§5.3), the body checks of
//! §5.2 and the envelope size cap of §5.4.

use crate::Error;
use crate::header::{Header, MAX_BODY, MAX_ENVELOPE};
use ciborium::Value;
use plasma_core_crypto::{canonical, hash, sign};

/// A message on the wire: the tagged COSE_Sign1 bytes and, when `blen > 0`, the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub envelope: Vec<u8>,
    pub body: Option<Vec<u8>>,
}

impl Message {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut m = vec![(Value::Integer(1.into()), Value::Bytes(self.envelope.clone()))];
        if let Some(b) = &self.body {
            m.push((Value::Integer(2.into()), Value::Bytes(b.clone())));
        }
        Ok(canonical::encode(&Value::Map(m))?)
    }

    /// Strict decode: exactly key 1 (bstr) and optionally key 2 (bstr), nothing else.
    pub fn decode(bytes: &[u8]) -> Result<Message, Error> {
        let v = canonical::decode_strict(bytes)?;
        let Value::Map(m) = v else {
            return Err(Error::BadCbor("Message: not a map".into()));
        };
        let mut envelope = None;
        let mut body = None;
        for (k, val) in m {
            match (k, val) {
                (Value::Integer(i), Value::Bytes(b)) if i == 1.into() => envelope = Some(b),
                (Value::Integer(i), Value::Bytes(b)) if i == 2.into() => body = Some(b),
                _ => return Err(Error::BadCbor("Message: unknown key or type".into())),
            }
        }
        Ok(Message {
            envelope: envelope.ok_or_else(|| Error::BadCbor("Message: no envelope".into()))?,
            body,
        })
    }
}

/// `msg_id = step_hash = SHA-256(Envelope bytes)` (§5.3). Only call it on bytes that
/// [`parse_envelope`] accepted: a rejected encoding has no id.
pub fn msg_id(envelope: &[u8]) -> [u8; 32] {
    hash::sha256(envelope)
}

/// A parsed, header-validated, not yet signature-verified envelope.
pub struct Parsed<'a> {
    pub sign1: sign::Sign1<'a>,
    pub header: Header,
}

/// §7.4 step 7, the pre-signature part: size cap, strict COSE parse and header rules (§4),
/// content type, then every §5.1 rule. Signature verification is the caller's next step
/// (it needs the registry for the kid).
pub fn parse_envelope(envelope: &[u8]) -> Result<Parsed<'_>, Error> {
    if envelope.len() > MAX_ENVELOPE {
        return Err(Error::header("envelope: over 4 KiB"));
    }
    let (sign1, _) = sign::parse(envelope)?;
    if sign1.content_type != sign::content_type("msg") {
        return Err(Error::header("content_type"));
    }
    let header = Header::decode(sign1.payload)?;
    Ok(Parsed { sign1, header })
}

/// §5.2: `bh = SHA-256(body)` and `blen = len(body)` before anything else touches the body;
/// §5.4 size cap. A body is present exactly when `blen > 0`.
pub fn check_body(h: &Header, body: Option<&[u8]>) -> Result<(), Error> {
    match (h.blen, body) {
        (0, None) => Ok(()),
        (0, Some(_)) | (_, None) => Err(Error::BodyMismatch),
        (n, Some(b)) => {
            if b.len() as u64 > MAX_BODY {
                return Err(Error::BodyTooLarge);
            }
            if b.len() as u64 != n || hash::sha256(b) != h.bh {
                return Err(Error::BodyMismatch);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_codec_is_strict() {
        let m = Message {
            envelope: vec![1, 2, 3],
            body: Some(vec![4]),
        };
        let b = m.encode().unwrap();
        assert_eq!(Message::decode(&b).unwrap(), m);
        // a third key
        let v = Value::Map(vec![
            (Value::Integer(1.into()), Value::Bytes(vec![1])),
            (Value::Integer(3.into()), Value::Bytes(vec![1])),
        ]);
        assert!(matches!(
            Message::decode(&canonical::encode(&v).unwrap()),
            Err(Error::BadCbor(_))
        ));
        // body as text
        let v = Value::Map(vec![
            (Value::Integer(1.into()), Value::Bytes(vec![1])),
            (Value::Integer(2.into()), Value::Text("x".into())),
        ]);
        assert!(matches!(
            Message::decode(&canonical::encode(&v).unwrap()),
            Err(Error::BadCbor(_))
        ));
        // non-deterministic wrapper
        let mut nd = b.clone();
        nd[0] = 0xb8;
        nd.insert(1, 0x02);
        assert!(matches!(Message::decode(&nd), Err(Error::BadCbor(_))));
    }

    #[test]
    fn body_checks() {
        let mut h = crate::header::tests::sample();
        let body = b"twenty-nine bytes of body!!!!";
        assert_eq!(body.len(), 29);
        h.bh = hash::sha256(body);
        check_body(&h, Some(body)).unwrap();
        assert_eq!(check_body(&h, None), Err(Error::BodyMismatch));
        assert_eq!(check_body(&h, Some(b"other")), Err(Error::BodyMismatch));
        let mut t = body.to_vec();
        t[0] ^= 1;
        assert_eq!(check_body(&h, Some(&t)), Err(Error::BodyMismatch));
        h.blen = 0;
        h.bh = [0; 32];
        assert_eq!(check_body(&h, Some(body)), Err(Error::BodyMismatch));
        check_body(&h, None).unwrap();
        h.blen = 29;
        h.bh = hash::sha256(body);
        assert_eq!(
            check_body(&h, Some(&vec![0u8; MAX_BODY as usize + 1])),
            Err(Error::BodyTooLarge)
        );
    }
}
