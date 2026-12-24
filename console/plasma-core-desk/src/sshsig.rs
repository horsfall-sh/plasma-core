// SPDX-License-Identifier: AGPL-3.0-only

//! The signature on the device list: the SSH signature format (`ssh-keygen -Y sign`), checked
//! against the one signing key this desk was installed with.
//!
//! Accepted keys: Ed25519, and ECDSA on P-256. The digest of the list and the signature check
//! are the provider's (`plasma-core-ossl-fips`); this module only takes the format apart.
//! The format is OpenSSH's `PROTOCOL.sshsig`:
//!
//! ```text
//! the file:    "SSHSIG", version 1, public key, namespace, reserved, hash name, signature
//! what is signed: "SSHSIG", namespace, reserved, hash name, hash of the message
//! ```
//!
//! The key inside the file is not trusted: it must be, byte for byte, the installed one.

use plasma_core_ossl_fips as ossl;

use crate::b64;

/// What the Mac signs under. A signature the same key made for anything else has another
/// namespace and is refused.
pub const NAMESPACE: &str = "plasma-core-device-list";

const MAGIC: &[u8] = b"SSHSIG";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
const ED25519: &str = "ssh-ed25519";
const P256: &str = "ecdsa-sha2-nistp256";
/// A signature file is a few hundred bytes. Anything far longer is not one.
const MAX_SIG_TEXT: usize = 4096;

/// Fields of the SSH wire form: a length of four bytes, then that many bytes.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.take(4)?;
        let n = u32::from_be_bytes([n[0], n[1], n[2], n[3]]);
        self.take(usize::try_from(n).ok()?)
    }

    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

fn put(out: &mut Vec<u8>, field: &[u8]) {
    // Every field written here is a short constant or a digest.
    let n = u32::try_from(field.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(field);
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    Ed25519([u8; ossl::ED25519_PK_LEN]),
    P256(Vec<u8>),
}

/// The operator's public signing key, as given to this desk at install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    /// The key as SSH writes it on the wire: what a signature file must carry.
    blob: Vec<u8>,
    /// The same in base64, as the public key file holds it.
    text: String,
    kind: Kind,
}

impl Signer {
    /// Read one line of an SSH public key file: the type, the key in base64, and an optional
    /// comment that is not looked at.
    pub fn parse(line: &str) -> Result<Signer, &'static str> {
        let mut words = line.split_ascii_whitespace();
        let (Some(name), Some(text)) = (words.next(), words.next()) else {
            return Err("the signing key is not a line of an SSH public key file");
        };
        let blob = b64::std_decode(text).ok_or("the signing key is not base64")?;
        let mut w = Wire(&blob);
        if w.string() != Some(name.as_bytes()) {
            return Err("the signing key's type does not match its bytes");
        }
        let kind = match name {
            ED25519 => {
                let pk = w
                    .string()
                    .and_then(|pk| <[u8; ossl::ED25519_PK_LEN]>::try_from(pk).ok());
                Kind::Ed25519(pk.ok_or("the Ed25519 signing key is not 32 bytes")?)
            }
            P256 => {
                if w.string() != Some(b"nistp256".as_slice()) {
                    return Err("the ECDSA signing key is not on P-256");
                }
                let point = w.string().ok_or("the ECDSA signing key has no point")?;
                if point.len() != ossl::P256_POINT_LEN {
                    return Err("the ECDSA signing key is not an uncompressed P-256 point");
                }
                Kind::P256(point.to_vec())
            }
            _ => return Err("the signing key is neither Ed25519 nor ECDSA on P-256"),
        };
        if !w.done() {
            return Err("the signing key has bytes after its end");
        }
        Ok(Signer {
            blob,
            text: text.to_string(),
            kind,
        })
    }

    /// The key in base64: the second word of its line.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// `ed25519` or `p256`, for the log line at start.
    pub fn kind(&self) -> &'static str {
        match self.kind {
            Kind::Ed25519(_) => "ed25519",
            Kind::P256(_) => "p256",
        }
    }
}

/// The bytes between the two marker lines.
fn armour(text: &str) -> Option<Vec<u8>> {
    if text.len() > MAX_SIG_TEXT {
        return None;
    }
    let mut lines = text.lines().map(str::trim_end);
    if lines.next()? != BEGIN {
        return None;
    }
    let mut body = String::new();
    let mut ended = false;
    for line in lines {
        if ended {
            // Nothing but empty lines after the end marker.
            if !line.is_empty() {
                return None;
            }
        } else if line == END {
            ended = true;
        } else {
            body.push_str(line);
        }
    }
    if !ended {
        return None;
    }
    b64::std_decode(&body)
}

/// A positive SSH integer as its bytes without leading zeros. `None` for zero, for a negative
/// number and for one longer than 32 bytes.
fn positive(mpint: &[u8]) -> Option<&[u8]> {
    let first = *mpint.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let start = mpint.iter().position(|&b| b != 0)?;
    let digits = &mpint[start..];
    (digits.len() <= 32).then_some(digits)
}

fn der_integer(out: &mut Vec<u8>, digits: &[u8]) {
    let pad = usize::from(digits[0] & 0x80 != 0);
    out.push(0x02);
    // At most 33: see `positive`.
    out.push(u8::try_from(digits.len() + pad).unwrap_or(0));
    if pad == 1 {
        out.push(0);
    }
    out.extend_from_slice(digits);
}

/// The two integers of an ECDSA signature as the DER sequence the provider reads.
fn der_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(72);
    der_integer(&mut body, r);
    der_integer(&mut body, s);
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(0x30);
    // At most 70, so the length is one byte.
    out.push(u8::try_from(body.len()).unwrap_or(0));
    out.extend_from_slice(&body);
    out
}

/// Check that `sig_text`, the content of a signature file, is `signer`'s signature over
/// `message` under [`NAMESPACE`].
pub fn verify(signer: &Signer, sig_text: &str, message: &[u8]) -> Result<(), &'static str> {
    const FORM: &str = "the list's signature file is not an SSH signature";
    let blob = armour(sig_text).ok_or(FORM)?;
    let mut w = Wire(&blob);
    if w.take(MAGIC.len()) != Some(MAGIC) || w.take(4) != Some([0u8, 0, 0, 1].as_slice()) {
        return Err(FORM);
    }
    let key = w.string().ok_or(FORM)?;
    let namespace = w.string().ok_or(FORM)?;
    let reserved = w.string().ok_or(FORM)?;
    let hash = w.string().ok_or(FORM)?;
    let signature = w.string().ok_or(FORM)?;
    if !w.done() {
        return Err(FORM);
    }
    if key != signer.blob.as_slice() {
        return Err("the list is not signed with the key this desk was installed with");
    }
    if namespace != NAMESPACE.as_bytes() {
        return Err("the signature was made for something else than a device list");
    }
    if !reserved.is_empty() {
        return Err(FORM);
    }
    const PROVIDER: &str = "the provider refused to check the list's signature";
    let digest: Vec<u8> = match hash {
        b"sha256" => ossl::sha256(message).map_err(|_| PROVIDER)?.to_vec(),
        b"sha512" => ossl::sha512(message).map_err(|_| PROVIDER)?.to_vec(),
        _ => return Err("the signature names a hash that is neither sha256 nor sha512"),
    };
    let mut signed = Vec::with_capacity(128);
    signed.extend_from_slice(MAGIC);
    put(&mut signed, namespace);
    put(&mut signed, reserved);
    put(&mut signed, hash);
    put(&mut signed, &digest);

    const WRONG: &str = "the list's signature does not verify";
    let mut s = Wire(signature);
    match &signer.kind {
        Kind::Ed25519(pk) => {
            if s.string() != Some(ED25519.as_bytes()) {
                return Err(FORM);
            }
            let raw = s.string().ok_or(FORM)?;
            if !s.done() || raw.len() != ossl::ED25519_SIG_LEN {
                return Err(FORM);
            }
            let key = ossl::ed25519_public(pk).map_err(|_| PROVIDER)?;
            key.verify(&signed, raw).map_err(|_| WRONG)
        }
        Kind::P256(point) => {
            if s.string() != Some(P256.as_bytes()) {
                return Err(FORM);
            }
            let pair = s.string().ok_or(FORM)?;
            if !s.done() {
                return Err(FORM);
            }
            let mut p = Wire(pair);
            let r = p.string().and_then(positive).ok_or(FORM)?;
            let s = p.string().and_then(positive).ok_or(FORM)?;
            if !p.done() {
                return Err(FORM);
            }
            let key = ossl::ec_p256_public(point).map_err(|_| PROVIDER)?;
            key.verify_ecdsa_sha256(&signed, &der_signature(r, s))
                .map_err(|_| WRONG)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures as fx;

    #[test]
    fn a_list_signed_with_the_installed_key_verifies() {
        let ed = Signer::parse(fx::SIGNER_ED).unwrap();
        assert_eq!(ed.kind(), "ed25519");
        assert_eq!(verify(&ed, fx::LIST_7_SIG, fx::LIST_7.as_bytes()), Ok(()));
        let ec = Signer::parse(fx::SIGNER_EC).unwrap();
        assert_eq!(ec.kind(), "p256");
        assert_eq!(verify(&ec, fx::LIST_7_SIG_EC, fx::LIST_7.as_bytes()), Ok(()));
    }

    #[test]
    fn another_text_another_key_another_purpose_are_refused() {
        let ed = Signer::parse(fx::SIGNER_ED).unwrap();
        let ec = Signer::parse(fx::SIGNER_EC).unwrap();
        // one byte of the list changed
        let other = fx::LIST_7.replace("number 7", "number 9");
        assert_eq!(
            verify(&ed, fx::LIST_7_SIG, other.as_bytes()),
            Err("the list's signature does not verify")
        );
        assert_eq!(
            verify(&ec, fx::LIST_7_SIG_EC, other.as_bytes()),
            Err("the list's signature does not verify")
        );
        // a good signature by a key that is not the installed one
        assert_eq!(
            verify(&ed, fx::LIST_7_SIG_EC, fx::LIST_7.as_bytes()),
            Err("the list is not signed with the key this desk was installed with")
        );
        assert_eq!(
            verify(&ed, fx::LIST_7_SIG_STRANGER, fx::LIST_7.as_bytes()),
            Err("the list is not signed with the key this desk was installed with")
        );
        // the installed key's signature over the same bytes, made for another purpose
        assert_eq!(
            verify(&ed, fx::LIST_7_SIG_OTHER_NAMESPACE, fx::LIST_7.as_bytes()),
            Err("the signature was made for something else than a device list")
        );
    }

    #[test]
    fn what_is_not_a_signature_file_is_refused_without_a_fault() {
        let ed = Signer::parse(fx::SIGNER_ED).unwrap();
        let form = Err("the list's signature file is not an SSH signature");
        let whole = fx::LIST_7_SIG;
        for cut in [0, 1, 29, 30, 60, 120, whole.len() - 30, whole.len() - 2] {
            assert_eq!(verify(&ed, &whole[..cut], fx::LIST_7.as_bytes()), form, "cut at {cut}");
        }
        assert_eq!(verify(&ed, "", b""), form);
        assert_eq!(verify(&ed, &"A".repeat(MAX_SIG_TEXT + 1), b""), form);
        let twice = format!("{whole}{whole}");
        assert_eq!(verify(&ed, &twice, fx::LIST_7.as_bytes()), form);
        // The wire form with every length cut short.
        let blob = armour(whole).unwrap();
        for cut in 0..blob.len() {
            let mut w = Wire(&blob[..cut]);
            let _ = (w.take(10), w.string(), w.string(), w.string(), w.string(), w.string());
        }
    }

    #[test]
    fn only_the_two_kinds_of_key() {
        assert!(Signer::parse("").is_err());
        assert!(Signer::parse("ssh-ed25519").is_err());
        assert!(Signer::parse("ssh-ed25519 not-base64").is_err());
        // an Ed25519 key's bytes under the other name
        let text = fx::SIGNER_ED.split_ascii_whitespace().nth(1).unwrap();
        assert_eq!(
            Signer::parse(&format!("ecdsa-sha2-nistp256 {text}")),
            Err("the signing key's type does not match its bytes")
        );
        assert_eq!(
            Signer::parse(fx::SIGNER_RSA),
            Err("the signing key is neither Ed25519 nor ECDSA on P-256")
        );
    }

    #[test]
    fn an_ecdsa_pair_becomes_the_der_form() {
        assert_eq!(positive(&[0, 0x80, 1]), Some([0x80u8, 1].as_slice()));
        assert_eq!(positive(&[0x7f]), Some([0x7fu8].as_slice()));
        assert_eq!(positive(&[0x80, 1]), None);
        assert_eq!(positive(&[0, 0]), None);
        assert_eq!(positive(&[]), None);
        assert_eq!(positive(&[1; 33]), None);
        assert_eq!(
            der_signature(&[0x80, 1], &[0x7f]),
            vec![0x30, 0x08, 0x02, 0x03, 0x00, 0x80, 0x01, 0x02, 0x01, 0x7f]
        );
    }
}
