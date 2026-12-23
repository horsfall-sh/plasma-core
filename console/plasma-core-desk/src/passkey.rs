// SPDX-License-Identifier: AGPL-3.0-only

//! Reading a passkey answer (WebAuthn, ES256 only), field by field, with no passkey library:
//! the digest and the signature check are the provider's.
//!
//! A sign-in is the browser's answer to `navigator.credentials.get()`: the authenticator data,
//! the client data and a signature. The desk checks, in this order:
//!
//! 1. the client data is a sign-in answer (`webauthn.get`), made on this desk's origin, not
//!    from inside another site's frame, and names a challenge;
//! 2. that challenge is one this desk gave out in the last five minutes and has not seen come
//!    back ([`Challenges`]): it is used up whatever the rest says;
//! 3. the authenticator data is for this desk's name, and says the user was present and was
//!    verified (a touch with a face, a finger or a PIN);
//! 4. the signature over the authenticator data and the digest of the client data verifies
//!    under the key that the device list holds for that credential id.
//!
//! The signature counter is not read: a synced passkey always says 0.
//!
//! Enrolment asks for no attestation and reads none. A new device sends its public key, as the
//! browser gives it, and proves that it holds the private half by answering a challenge the
//! same way a sign-in does. What puts the key on the list is the operator's signature, after
//! the code on the device and the code on the Mac were seen to be the same.

use plasma_core_ossl_fips as ossl;
use serde::Deserialize;

use crate::b64;

pub const CHALLENGE_LEN: usize = 32;
/// A challenge is good for five minutes.
pub const CHALLENGE_LIFE: i64 = 300;
/// Challenges held at once. One more drops the oldest.
const MAX_CHALLENGES: usize = 256;

const FLAG_PRESENT: u8 = 0x01;
const FLAG_VERIFIED: u8 = 0x04;
const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
/// The digest of the name, the flags, the counter.
const AUTH_MIN: usize = 37;
const AUTH_MAX: usize = 2048;
const CLIENT_MAX: usize = 4096;
/// A P-256 signature in DER is at most 72 bytes.
const SIG_MAX: usize = 72;

/// The head of a P-256 public key as a browser's `getPublicKey()` gives it (DER): what comes
/// before the 65 bytes of the point.
const SPKI_P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// ES256 in the COSE registry.
pub const ALG_ES256: i64 = -7;

/// Who the desk is to a browser: its origin, and the name passkeys are made for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rp {
    pub origin: String,
    pub id: String,
}

impl Rp {
    /// `origin` is `https://<host>` (a port may follow), or `http://localhost` for a trial on
    /// one machine. `id` is that host or a parent of it.
    pub fn new(origin: &str, id: &str) -> Result<Rp, &'static str> {
        let authority = match (origin.strip_prefix("https://"), origin.strip_prefix("http://")) {
            (Some(rest), _) => rest,
            (None, Some(rest)) if rest == "localhost" || rest.starts_with("localhost:") => rest,
            _ => return Err("the origin is not https://<host>"),
        };
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        let label = |l: &str| {
            !l.is_empty()
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        };
        if !host.split('.').all(label) {
            return Err("the origin's host is not a plain lower-case name");
        }
        if let Some(port) = port
            && (port.is_empty() || port.len() > 5 || !port.bytes().all(|c| c.is_ascii_digit()))
        {
            return Err("the origin's port is not a number");
        }
        let parent = host.strip_suffix(id).is_some_and(|front| front.ends_with('.'));
        if id.is_empty() || !(host == id || parent) {
            return Err("the passkey name is neither the origin's host nor a parent of it");
        }
        Ok(Rp {
            origin: origin.to_string(),
            id: id.to_string(),
        })
    }
}

/// The challenges given out and not yet come back.
#[derive(Default)]
pub struct Challenges {
    /// Each with the time it stops being good.
    live: Vec<([u8; CHALLENGE_LEN], i64)>,
}

impl Challenges {
    pub fn new() -> Challenges {
        Challenges::default()
    }

    /// A new challenge: 32 bytes from the provider's generator.
    pub fn issue(&mut self, now: i64) -> ossl::Result<[u8; CHALLENGE_LEN]> {
        let mut challenge = [0u8; CHALLENGE_LEN];
        ossl::drbg_secret(&mut challenge)?;
        self.hold(challenge, now);
        Ok(challenge)
    }

    fn hold(&mut self, challenge: [u8; CHALLENGE_LEN], now: i64) {
        self.live.retain(|(_, until)| *until > now);
        if self.live.len() >= MAX_CHALLENGES {
            self.live.remove(0);
        }
        self.live.push((challenge, now + CHALLENGE_LIFE));
    }

    /// Whether `challenge` is one of ours and still good. It is used up by the asking.
    pub fn take(&mut self, challenge: &[u8], now: i64) -> bool {
        self.live.retain(|(_, until)| *until > now);
        match self.live.iter().position(|(c, _)| c.as_slice() == challenge) {
            Some(at) => {
                self.live.remove(at);
                true
            }
            None => false,
        }
    }

    /// Hold a challenge a test names, as if it had been given out at `now`.
    #[cfg(test)]
    pub(crate) fn plant(&mut self, hex_text: &str, now: i64) {
        let bytes = hex::decode(hex_text).expect("a test's challenge is hex");
        self.hold(bytes.try_into().expect("a test's challenge is 32 bytes"), now);
    }
}

/// A passkey answer as the sign-in page posts it: each field in URL base64.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerText {
    /// The credential id.
    pub id: String,
    #[serde(rename = "authenticatorData")]
    pub auth: String,
    #[serde(rename = "clientDataJSON")]
    pub client: String,
    pub signature: String,
}

/// What a device posts to be enrolled.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolText {
    /// The name the device asks to stand on the list with.
    pub name: String,
    /// The public key as the browser's `getPublicKey()` gives it, in URL base64.
    #[serde(rename = "publicKey")]
    pub public_key: String,
    /// The algorithm as the browser's `getPublicKeyAlgorithm()` gives it.
    pub alg: i64,
    /// A sign-in answer made with the new key.
    pub proof: AnswerText,
}

/// A passkey answer's three parts, decoded.
#[derive(Clone, Debug)]
pub struct Answer {
    pub auth: Vec<u8>,
    pub client: Vec<u8>,
    pub sig: Vec<u8>,
}

impl AnswerText {
    pub fn decode(&self) -> Result<Answer, &'static str> {
        const FORM: &str = "the passkey answer is not in the form the sign-in page sends";
        let auth = b64::url_decode(&self.auth).ok_or(FORM)?;
        let client = b64::url_decode(&self.client).ok_or(FORM)?;
        let sig = b64::url_decode(&self.signature).ok_or(FORM)?;
        if !(AUTH_MIN..=AUTH_MAX).contains(&auth.len()) || client.len() > CLIENT_MAX || sig.len() > SIG_MAX {
            return Err(FORM);
        }
        Ok(Answer { auth, client, sig })
    }
}

/// The client data: what the browser itself says about the answer. Fields this desk does not
/// know are not looked at.
#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

/// Step 1: the challenge an answer names, when its client data is a sign-in answer made on
/// this desk's origin. The caller asks [`Challenges::take`] about it before anything else.
pub fn challenge_of(rp: &Rp, answer: &Answer) -> Result<Vec<u8>, &'static str> {
    let data: ClientData =
        serde_json::from_slice(&answer.client).map_err(|_| "the passkey answer's client data is not readable")?;
    if data.kind != "webauthn.get" {
        return Err("the passkey answer is not a sign-in answer");
    }
    if data.origin != rp.origin {
        return Err("the passkey answer was made on another origin");
    }
    if data.cross_origin {
        return Err("the passkey answer was made inside another site's frame");
    }
    let challenge = b64::url_decode(&data.challenge).ok_or("the passkey answer names no challenge")?;
    if challenge.len() != CHALLENGE_LEN {
        return Err("the passkey answer names no challenge");
    }
    Ok(challenge)
}

/// Steps 3 and 4: the answer is for this desk's name, says the user was present and verified,
/// and is signed by the key whose point is `point`. `Ok(true)` when the passkey says it may be
/// synced to other devices.
pub fn verify(rp: &Rp, point: &[u8], answer: &Answer) -> Result<bool, &'static str> {
    const PROVIDER: &str = "the provider refused to check the passkey answer";
    if answer.auth.len() < AUTH_MIN {
        return Err("the passkey answer is too short");
    }
    let name = ossl::sha256(rp.id.as_bytes()).map_err(|_| PROVIDER)?;
    if answer.auth[..32] != name {
        return Err("the passkey answer is for another site");
    }
    let flags = answer.auth[32];
    if flags & FLAG_PRESENT == 0 {
        return Err("the passkey answer does not say that the user was present");
    }
    if flags & FLAG_VERIFIED == 0 {
        return Err("the passkey answer does not say that the user was verified");
    }
    let mut signed = answer.auth.clone();
    signed.extend_from_slice(&ossl::sha256(&answer.client).map_err(|_| PROVIDER)?);
    let key = ossl::ec_p256_public(point).map_err(|e| match e {
        ossl::Error::Key => "the key is not a point on P-256",
        _ => PROVIDER,
    })?;
    key.verify_ecdsa_sha256(&signed, &answer.sig)
        .map_err(|_| "the passkey's signature does not verify")?;
    Ok(flags & FLAG_BACKUP_ELIGIBLE != 0)
}

/// The point of a P-256 public key as a browser gives it. Any other key, and any other way to
/// write this one, is refused.
pub fn point_of_spki(spki: &[u8]) -> Result<&[u8], &'static str> {
    match spki.strip_prefix(SPKI_P256.as_slice()) {
        Some(point) if point.len() == ossl::P256_POINT_LEN && point[0] == 0x04 => Ok(point),
        _ => Err("the public key is not a P-256 key as a browser gives it"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures as fx;

    const NOW: i64 = 1_798_052_400;

    fn rp() -> Rp {
        Rp::new(fx::ORIGIN, fx::RP_ID).unwrap()
    }

    fn answer(a: fx::Answer) -> Answer {
        AnswerText {
            id: a.id.to_string(),
            auth: a.auth.to_string(),
            client: a.client.to_string(),
            signature: a.sig.to_string(),
        }
        .decode()
        .unwrap()
    }

    fn point(key: &str) -> Vec<u8> {
        b64::url_decode(key).unwrap()
    }

    #[test]
    fn a_good_answer_verifies_under_the_listed_key() {
        let (rp, mac, phone) = (rp(), point(fx::MAC_KEY), point(fx::PHONE_KEY));
        for (i, a) in [fx::MAC_OK_0, fx::MAC_OK_1, fx::MAC_OK_2].into_iter().enumerate() {
            let a = answer(a);
            assert_eq!(hex::encode(challenge_of(&rp, &a).unwrap()), fx::CHALLENGES[i]);
            assert_eq!(verify(&rp, &mac, &a), Ok(false));
            assert_eq!(verify(&rp, &phone, &a), Err("the passkey's signature does not verify"));
        }
        for (i, a) in [fx::PHONE_OK_1, fx::PHONE_OK_2].into_iter().enumerate() {
            let a = answer(a);
            assert_eq!(hex::encode(challenge_of(&rp, &a).unwrap()), fx::CHALLENGES[i + 1]);
            assert_eq!(verify(&rp, &phone, &a), Ok(false));
        }
        let synced = answer(fx::TABLET_SYNCED_3);
        assert_eq!(hex::encode(challenge_of(&rp, &synced).unwrap()), fx::CHALLENGES[3]);
        assert_eq!(verify(&rp, &point(fx::TABLET_KEY), &synced), Ok(true));
        assert_eq!(verify(&rp, &point(fx::TABLET_KEY), &answer(fx::TABLET_OK_0)), Ok(false));
    }

    #[test]
    fn a_well_signed_answer_that_is_wrong_in_one_thing_is_refused() {
        let (rp, mac) = (rp(), point(fx::MAC_KEY));
        let client = |a: fx::Answer| challenge_of(&rp, &answer(a)).map(|_| ());
        let whole = |a: fx::Answer| challenge_of(&rp, &answer(a)).and_then(|_| verify(&rp, &mac, &answer(a)));
        assert_eq!(
            client(fx::MAC_OTHER_ORIGIN),
            Err("the passkey answer was made on another origin")
        );
        assert_eq!(
            client(fx::MAC_CREATE_TYPE),
            Err("the passkey answer is not a sign-in answer")
        );
        assert_eq!(
            client(fx::MAC_CROSS_ORIGIN),
            Err("the passkey answer was made inside another site's frame")
        );
        assert_eq!(
            whole(fx::MAC_NO_UV),
            Err("the passkey answer does not say that the user was verified")
        );
        assert_eq!(
            whole(fx::MAC_NO_UP),
            Err("the passkey answer does not say that the user was present")
        );
        assert_eq!(whole(fx::MAC_OTHER_RP), Err("the passkey answer is for another site"));
        assert_eq!(
            whole(fx::MAC_BY_PHONE_KEY),
            Err("the passkey's signature does not verify")
        );
        assert_eq!(
            verify(&rp, &point(fx::PHONE_KEY), &answer(fx::MAC_BY_PHONE_KEY)),
            Ok(false)
        );
        // The same answers under a desk of another name or origin.
        let other = Rp::new("https://other.test", "other.test").unwrap();
        assert_eq!(
            challenge_of(&other, &answer(fx::MAC_OK_0)),
            Err("the passkey answer was made on another origin")
        );
        assert_eq!(
            verify(&other, &mac, &answer(fx::MAC_OK_0)),
            Err("the passkey answer is for another site")
        );
    }

    #[test]
    fn a_changed_answer_does_not_verify() {
        let (rp, mac) = (rp(), point(fx::MAC_KEY));
        let good = answer(fx::MAC_OK_0);
        assert_eq!(verify(&rp, &mac, &good), Ok(false));
        const WRONG: Result<bool, &str> = Err("the passkey's signature does not verify");

        let mut counter = good.clone();
        counter.auth[36] ^= 1;
        assert_eq!(verify(&rp, &mac, &counter), WRONG);

        // The backup flag set after the signing: the flags are signed too.
        let mut flags = good.clone();
        flags.auth[32] |= FLAG_BACKUP_ELIGIBLE;
        assert_eq!(verify(&rp, &mac, &flags), WRONG);

        let mut client = good.clone();
        client.client.push(b' ');
        assert_eq!(verify(&rp, &mac, &client), WRONG);

        let mut sig = good.clone();
        let last = sig.sig.len() - 1;
        sig.sig[last] ^= 1;
        assert_eq!(verify(&rp, &mac, &sig), WRONG);
        sig.sig.clear();
        assert_eq!(verify(&rp, &mac, &sig), WRONG);

        let mut short = good.clone();
        short.auth.truncate(AUTH_MIN - 1);
        assert_eq!(verify(&rp, &mac, &short), Err("the passkey answer is too short"));

        // A key that is not on the curve is no key.
        let mut off = mac.clone();
        off[64] ^= 1;
        assert_eq!(verify(&rp, &off, &good), Err("the key is not a point on P-256"));
    }

    #[test]
    fn an_answer_in_another_form_is_refused_before_anything_is_checked() {
        let text = |auth: &str, client: &str, signature: &str| AnswerText {
            id: fx::MAC_ID.to_string(),
            auth: auth.to_string(),
            client: client.to_string(),
            signature: signature.to_string(),
        };
        let a = fx::MAC_OK_0;
        assert!(text(a.auth, a.client, a.sig).decode().is_ok());
        assert!(text("not base64!", a.client, a.sig).decode().is_err());
        assert!(text(a.auth, "a+b/", a.sig).decode().is_err());
        assert!(
            text(&a.auth[..40], a.client, a.sig).decode().is_err(),
            "authenticator data cut short"
        );
        assert!(
            text(a.auth, a.client, &"A".repeat(100)).decode().is_err(),
            "a signature too long"
        );
        assert!(
            text(a.auth, &"A".repeat(6000), a.sig).decode().is_err(),
            "client data too long"
        );

        let rp = rp();
        let with_client = |client: &str| Answer {
            auth: vec![0; AUTH_MIN],
            client: client.as_bytes().to_vec(),
            sig: Vec::new(),
        };
        for bad in [
            "",
            "{}",
            "[]",
            r#"{"type":"webauthn.get","origin":"https://console.test"}"#,
            r#"{"type":"webauthn.get","challenge":"AAAA","origin":"https://console.test"}"#,
            r#"{"type":"webauthn.get","challenge":7,"origin":"https://console.test"}"#,
        ] {
            assert!(challenge_of(&rp, &with_client(bad)).is_err(), "{bad}");
        }
        // A field this desk does not know is not an error.
        let known = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://console.test","topOrigin":"x","other":{{"a":1}}}}"#,
            b64::url_encode(&[7u8; 32])
        );
        assert_eq!(challenge_of(&rp, &with_client(&known)), Ok(vec![7u8; 32]));
    }

    #[test]
    fn a_challenge_is_good_once_and_for_five_minutes() {
        let mut c = Challenges::new();
        let one = c.issue(NOW).unwrap();
        let two = c.issue(NOW).unwrap();
        assert_ne!(one, two);
        assert!(c.take(&one, NOW + 1));
        assert!(!c.take(&one, NOW + 1), "used up");
        assert!(!c.take(&two, NOW + CHALLENGE_LIFE), "too old");
        assert!(!c.take(&[0u8; 32], NOW));
        assert!(!c.take(&[], NOW));

        c.plant(fx::CHALLENGES[4], NOW);
        assert!(c.take(&hex::decode(fx::CHALLENGES[4]).unwrap(), NOW + CHALLENGE_LIFE - 1));
    }

    #[test]
    fn one_challenge_more_than_the_most_drops_the_oldest() {
        let mut c = Challenges::new();
        let first = c.issue(NOW).unwrap();
        let second = c.issue(NOW).unwrap();
        for _ in 2..MAX_CHALLENGES {
            c.issue(NOW).unwrap();
        }
        let last = c.issue(NOW).unwrap();
        assert_eq!(c.live.len(), MAX_CHALLENGES);
        assert!(!c.take(&first, NOW));
        assert!(c.take(&second, NOW));
        assert!(c.take(&last, NOW));
    }

    #[test]
    fn the_origin_and_the_passkey_name_must_fit() {
        assert!(Rp::new("https://console.test", "console.test").is_ok());
        assert!(Rp::new("https://console.home.test", "home.test").is_ok());
        assert!(Rp::new("https://console.test:8443", "console.test").is_ok());
        assert!(Rp::new("http://localhost:8080", "localhost").is_ok());
        assert!(Rp::new("http://localhost", "localhost").is_ok());
        for (origin, id) in [
            ("http://console.test", "console.test"),
            ("https://console.test/", "console.test"),
            ("https://console.test/ui", "console.test"),
            ("https://Console.test", "console.test"),
            ("https://console.test", "other.test"),
            ("https://console.test", "sole.test"),
            ("https://console.test", ""),
            ("https://console.test", "test."),
            ("https://console.test:", "console.test"),
            ("https://console.test:port", "console.test"),
            ("https://", ""),
            ("https://console..test", "console..test"),
            ("http://localhost.evil.test", "localhost.evil.test"),
            ("console.test", "console.test"),
        ] {
            assert!(Rp::new(origin, id).is_err(), "{origin} {id}");
        }
    }

    #[test]
    fn the_public_key_is_read_as_a_browser_gives_it() {
        let spki = b64::url_decode(fx::TABLET_SPKI).unwrap();
        assert_eq!(point_of_spki(&spki), Ok(point(fx::TABLET_KEY).as_slice()));
        assert!(point_of_spki(&spki[..90]).is_err());
        assert!(point_of_spki(&spki[1..]).is_err());
        let mut longer = spki.clone();
        longer.push(0);
        assert!(point_of_spki(&longer).is_err());
        // A compressed point, and a key on another curve, have another head.
        let mut other = spki.clone();
        other[22] = 0x22;
        assert!(point_of_spki(&other).is_err());
        let mut compressed = spki;
        compressed[26] = 0x02;
        assert!(point_of_spki(&compressed).is_err());
        assert!(point_of_spki(&[]).is_err());
    }
}
