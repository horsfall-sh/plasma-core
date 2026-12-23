// SPDX-License-Identifier: AGPL-3.0-only

//! Base64, read strictly: one text for one value.
//!
//! The device list names a key by its text, and the enrolment code is a digest of that text, so
//! two texts for the same bytes would be two codes for one key. A text with bits left over is
//! therefore refused, and the URL form carries no padding.

const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn value(alphabet: &[u8; 64], c: u8) -> Option<u32> {
    alphabet
        .iter()
        .position(|&a| a == c)
        .and_then(|p| u32::try_from(p).ok())
}

fn decode(alphabet: &[u8; 64], text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &c in text {
        acc = (acc << 6) | value(alphabet, c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(acc >> bits).ok()?);
            acc &= (1 << bits) - 1;
        }
    }
    // What is left of the last character must be zero bits.
    if acc != 0 {
        return None;
    }
    Some(out)
}

/// The URL form without padding, as a browser writes a passkey's fields.
pub fn url_decode(text: &str) -> Option<Vec<u8>> {
    decode(URL, text.as_bytes())
}

pub fn url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        // Two characters for one byte, three for two, four for three.
        for i in 0..=chunk.len() {
            let six = (n >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(URL[six as usize]));
        }
    }
    out
}

/// The standard form with its padding, as an SSH key and an SSH signature are written.
pub fn std_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let body = text.trim_end_matches('=');
    if text.len() - body.len() > 2 {
        return None;
    }
    decode(STD, body.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_url_form_goes_there_and_back() {
        for len in 0..40usize {
            let bytes: Vec<u8> = (0..len).map(|i| u8::try_from(i * 37 % 251).unwrap()).collect();
            let text = url_encode(&bytes);
            assert!(!text.contains('='), "{text}");
            assert_eq!(url_decode(&text), Some(bytes), "{text}");
        }
        assert_eq!(url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(url_decode("-_8"), Some(vec![0xfb, 0xff]));
    }

    #[test]
    fn one_text_for_one_value() {
        // "-_8" and "-_9" would both give fb ff if the bits left over were dropped.
        assert_eq!(url_decode("-_9"), None);
        assert_eq!(url_decode("A"), None);
        assert_eq!(url_decode("AA=="), None);
        assert_eq!(url_decode("A+"), None);
        assert_eq!(url_decode("AÄ"), None);
    }

    #[test]
    fn the_standard_form_wants_its_padding() {
        assert_eq!(std_decode("aGVsbG8="), Some(b"hello".to_vec()));
        assert_eq!(std_decode("aGVsbG8"), None);
        assert_eq!(std_decode("aGVsbA=="), Some(b"hell".to_vec()));
        assert_eq!(std_decode("aGVs"), Some(b"hel".to_vec()));
        assert_eq!(std_decode("aG=="), None);
        assert_eq!(std_decode("a==="), None);
        assert_eq!(std_decode("aGV_"), None);
        assert_eq!(std_decode(""), Some(Vec::new()));
    }
}
