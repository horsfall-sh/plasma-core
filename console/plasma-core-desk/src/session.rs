// SPDX-License-Identifier: AGPL-3.0-only

//! The sign-in cookie (A-258 section 7).
//!
//! A cookie says: this credential id signed in at this time, under this serial. It carries an
//! HMAC with SHA-256 under a key that is made when the desk starts and lives in memory only, so
//! a restart of the desk ends every sign-in. The cookie is `Secure`, `HttpOnly` and
//! `SameSite=Strict`, under the `__Host-` prefix: a script cannot read it, another site's
//! request does not carry it, and no other host name can set it.
//!
//! A cookie is good for 12 hours and no longer. Whether its device is still on the list is not
//! decided here: the desk asks that on every call, against the list then in force.

use plasma_core_ossl_fips as ossl;
use zeroize::Zeroizing;

use crate::b64;

pub const COOKIE: &str = "__Host-desk";
/// A sign-in is good for 12 hours.
pub const LIFE: i64 = 12 * 3600;
/// How many signed-out serials are remembered. They are forgotten when their 12 hours are
/// over; if more than this many are live at once, the key is made anew, which ends every
/// sign-in: nobody stays in because the desk forgot that they left.
const MAX_OUT: usize = 1024;
/// A clock may step back a little between two calls.
const SKEW: i64 = 60;

/// What a good cookie says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// The credential id that signed in, as the text on the list.
    pub id: String,
    pub issued: i64,
    serial: String,
}

pub struct Sessions {
    key: Zeroizing<[u8; 32]>,
    /// Serials signed out before their time, each with the time its cookie was issued.
    out: Vec<(String, i64)>,
}

fn new_key() -> ossl::Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    ossl::drbg_secret(key.as_mut_slice())?;
    Ok(key)
}

/// Whether two byte strings are equal, in a time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Sessions {
    pub fn new() -> ossl::Result<Sessions> {
        Ok(Sessions {
            key: new_key()?,
            out: Vec::new(),
        })
    }

    /// A cookie value for a credential id that has just signed in.
    pub fn mint(&self, id: &str, now: i64) -> ossl::Result<String> {
        let mut serial = [0u8; 16];
        ossl::drbg_secret(&mut serial)?;
        let payload = format!("1 {id} {now} {}", hex::encode(serial));
        let mac = ossl::hmac_sha256(self.key.as_slice(), payload.as_bytes())?;
        Ok(format!(
            "{}.{}",
            b64::url_encode(payload.as_bytes()),
            b64::url_encode(&mac)
        ))
    }

    /// What a cookie value says, when it is one of this desk's, not signed out, and not older
    /// than 12 hours. A provider that refuses is a cookie that is not good.
    pub fn check(&self, value: &str, now: i64) -> Option<Session> {
        let (payload, mac) = value.split_once('.')?;
        let payload = b64::url_decode(payload)?;
        let mac = b64::url_decode(mac)?;
        let want = ossl::hmac_sha256(self.key.as_slice(), &payload).ok()?;
        if !same(&want, &mac) {
            return None;
        }
        let text = String::from_utf8(payload).ok()?;
        let mut fields = text.split(' ');
        let (version, id, issued, serial) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?);
        if version != "1" || fields.next().is_some() {
            return None;
        }
        let issued: i64 = issued.parse().ok()?;
        if now - issued >= LIFE || issued - now > SKEW {
            return None;
        }
        if self.out.iter().any(|(s, _)| s == serial) {
            return None;
        }
        Some(Session {
            id: id.to_string(),
            issued,
            serial: serial.to_string(),
        })
    }

    /// End one sign-in before its time. An error means the key could not be made anew when it
    /// had to be: the caller answers with a fault.
    pub fn sign_out(&mut self, session: &Session, now: i64) -> ossl::Result<()> {
        self.out.retain(|(_, issued)| now - issued < LIFE);
        if self.out.len() >= MAX_OUT {
            self.key = new_key()?;
            self.out.clear();
            return Ok(());
        }
        self.out.push((session.serial.clone(), session.issued));
        Ok(())
    }
}

/// The `Set-Cookie` value that hands a browser its sign-in.
pub fn set_cookie(value: &str) -> String {
    format!("{COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={LIFE}")
}

/// The `Set-Cookie` value that takes it away again.
pub fn clear_cookie() -> String {
    format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_052_400;

    #[test]
    fn a_cookie_says_who_signed_in_and_when() {
        let s = Sessions::new().unwrap();
        let value = s.mint("AbC-_9", NOW).unwrap();
        assert!(
            value.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
            "{value}"
        );
        let got = s.check(&value, NOW + 5).unwrap();
        assert_eq!((got.id.as_str(), got.issued), ("AbC-_9", NOW));
        // Two sign-ins of one device are two cookies.
        assert_ne!(value, s.mint("AbC-_9", NOW).unwrap());
    }

    #[test]
    fn twelve_hours_and_no_longer() {
        let s = Sessions::new().unwrap();
        let value = s.mint("id", NOW).unwrap();
        assert!(s.check(&value, NOW + LIFE - 1).is_some());
        assert!(s.check(&value, NOW + LIFE).is_none());
        assert!(s.check(&value, NOW - SKEW).is_some());
        assert!(
            s.check(&value, NOW - SKEW - 1).is_none(),
            "a cookie from the future is not good"
        );
    }

    #[test]
    fn a_changed_cookie_or_another_desks_cookie_is_not_good() {
        let s = Sessions::new().unwrap();
        let value = s.mint("id", NOW).unwrap();
        let (payload, mac) = value.split_once('.').unwrap();
        // The same MAC over a payload that names another id.
        let text = String::from_utf8(b64::url_decode(payload).unwrap()).unwrap();
        let other = b64::url_encode(text.replace(" id ", " it ").as_bytes());
        assert!(s.check(&format!("{other}.{mac}"), NOW).is_none());
        // The payload with a MAC cut short, with none, and with a byte changed.
        assert!(s.check(&format!("{payload}.{}", &mac[..mac.len() - 4]), NOW).is_none());
        assert!(s.check(payload, NOW).is_none());
        assert!(s.check(&format!("{payload}."), NOW).is_none());
        let flipped = if mac.starts_with('A') { "B" } else { "A" };
        assert!(s.check(&format!("{payload}.{flipped}{}", &mac[1..]), NOW).is_none());
        for junk in ["", ".", "a.b.c", "\u{e9}.\u{e9}", "AAAA.AAAA"] {
            assert!(s.check(junk, NOW).is_none(), "{junk:?}");
        }
        // A desk that started again has another key.
        assert!(Sessions::new().unwrap().check(&value, NOW).is_none());
    }

    #[test]
    fn signing_out_ends_that_sign_in_only() {
        let mut s = Sessions::new().unwrap();
        let (a, b) = (s.mint("id", NOW).unwrap(), s.mint("id", NOW).unwrap());
        let session = s.check(&a, NOW).unwrap();
        s.sign_out(&session, NOW + 1).unwrap();
        assert!(s.check(&a, NOW + 2).is_none());
        assert!(s.check(&b, NOW + 2).is_some());
        // The serial is forgotten once its cookie would be too old anyway.
        let second = s.check(&b, NOW + 2).unwrap();
        s.sign_out(&second, NOW + LIFE + 1).unwrap();
        assert_eq!(s.out.len(), 1);
    }

    #[test]
    fn more_sign_outs_than_are_remembered_end_every_sign_in() {
        let mut s = Sessions::new().unwrap();
        let stays = s.mint("id", NOW).unwrap();
        for i in 0..MAX_OUT {
            s.out.push((format!("serial-{i}"), NOW));
        }
        let leaves = s.mint("id", NOW).unwrap();
        let session = s.check(&leaves, NOW).unwrap();
        s.sign_out(&session, NOW + 1).unwrap();
        assert!(s.check(&leaves, NOW + 2).is_none());
        assert!(
            s.check(&stays, NOW + 2).is_none(),
            "nobody stays in because the desk forgot"
        );
        assert!(s.out.is_empty());
    }

    #[test]
    fn the_cookie_is_same_site_and_not_for_scripts() {
        let line = set_cookie("abc.def");
        assert_eq!(
            line,
            "__Host-desk=abc.def; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=43200"
        );
        assert!(clear_cookie().ends_with("Max-Age=0"));
        assert!(same(b"abc", b"abc") && !same(b"abc", b"abd") && !same(b"abc", b"ab"));
    }
}
