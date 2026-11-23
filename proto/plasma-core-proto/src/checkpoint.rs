// SPDX-License-Identifier: AGPL-3.0-only

//! Checkpoints (protocol §10.3–10.4): C2SP signed notes (c2sp.org/signed-note) in the
//! tlog-checkpoint format, signed by the checkpoint key (Ed25519, signature type 0x01) and
//! cosigned by witnesses (cosignature/v1, type 0x04, c2sp.org/tlog-cosignature).
//!
//! Note format: `text` (lines ending in U+000A), a blank line, then signature lines
//! `— <name> <base64(key_id ‖ payload)>`. `key_id = SHA-256(name ‖ 0x0A ‖ type ‖ pubkey)[..4]`.
//! A checkpoint signature is Ed25519 over the note text. A cosignature/v1 payload is
//! `timestamp (8 bytes big-endian) ‖ Ed25519 signature` over
//! `"cosignature/v1\ntime <ts>\n" ‖ text`. The Ed25519 path is cross-checked against Go's
//! `golang.org/x/mod/sumdb/note` (`conformance/note-go`); cosignature/v1 is self-verified until
//! an independent verifier is wired in.

use crate::Error;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use plasma_core_crypto::sign::verify_raw;

pub const SIG_TYPE_ED25519: u8 = 0x01;
pub const SIG_TYPE_COSIGNATURE_V1: u8 = 0x04;
/// Verifiers accept at most this many signature lines (the spec requires at least 16).
pub const MAX_SIGNATURES: usize = 64;

/// The checkpoint body (c2sp.org/tlog-checkpoint): origin, size, root, extension lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: [u8; 32],
    pub extensions: Vec<String>,
}

fn b64(b: &[u8]) -> String {
    // standard alphabet with padding (RFC 4648 §4)
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let n = chunk.len();
        let v =
            (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(T[(v >> 18) as usize & 63] as char);
        out.push(T[(v >> 12) as usize & 63] as char);
        out.push(if n > 1 { T[(v >> 6) as usize & 63] as char } else { '=' });
        out.push(if n > 2 { T[v as usize & 63] as char } else { '=' });
    }
    out
}

/// Standard base64 with padding, as the note format uses it (for extension lines such as `head`).
pub fn base64(b: &[u8]) -> String {
    b64(b)
}

/// Canonical base64 decode: rejects non-canonical input (the spec requires it).
fn b64dec(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && chunk != &bytes[bytes.len() - 4..]) {
            return None;
        }
        let mut v = 0u32;
        for &c in &chunk[..4 - pad] {
            v = v << 6 | val(c)?;
        }
        v <<= 6 * pad;
        let full = [(v >> 16) as u8, (v >> 8) as u8, v as u8];
        out.extend_from_slice(&full[..3 - pad]);
    }
    // canonical: re-encoding must give the same text
    if b64(&out) != s {
        return None;
    }
    Some(out)
}

impl Checkpoint {
    pub fn origin_for(bus_id: &str) -> String {
        format!("plasma-core/{bus_id}/ledger")
    }

    /// The note text: origin, size, base64 root, extension lines; every line newline-terminated.
    pub fn text(&self) -> String {
        let mut s = format!("{}\n{}\n{}\n", self.origin, self.size, b64(&self.root));
        for e in &self.extensions {
            s.push_str(e);
            s.push('\n');
        }
        s
    }

    /// Parse a checkpoint body (the note text). Extension lines are kept verbatim.
    pub fn parse(text: &str) -> Result<Checkpoint, Error> {
        let bad = |m: &str| Error::BadHeader(format!("checkpoint: {m}"));
        if !text.ends_with('\n') {
            return Err(bad("text must end with a newline"));
        }
        let mut lines = text[..text.len() - 1].split('\n');
        let origin = lines.next().ok_or_else(|| bad("origin"))?.to_string();
        if origin.is_empty() || origin.chars().any(|c| c.is_control()) {
            return Err(bad("origin"));
        }
        let size_s = lines.next().ok_or_else(|| bad("size"))?;
        if size_s.is_empty()
            || (size_s.len() > 1 && size_s.starts_with('0'))
            || !size_s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(bad("size: canonical decimal"));
        }
        let size: u64 = size_s.parse().map_err(|_| bad("size"))?;
        let root_s = lines.next().ok_or_else(|| bad("root"))?;
        let root: [u8; 32] = b64dec(root_s)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| bad("root: 32 bytes canonical base64"))?;
        let extensions: Vec<String> = lines.map(String::from).collect();
        if extensions
            .iter()
            .any(|e| e.is_empty() || e.chars().any(|c| c.is_control()))
        {
            return Err(bad("extension line"));
        }
        Ok(Checkpoint {
            origin,
            size,
            root,
            extensions,
        })
    }
}

/// A key name: non-empty, no Unicode whitespace, no `+`.
pub fn valid_key_name(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(|c| c.is_whitespace() || c == '+') && !name.chars().any(|c| c.is_control())
}

/// `SHA-256(name ‖ 0x0A ‖ type ‖ pubkey)[..4]`.
pub fn key_id(name: &str, sig_type: u8, pubkey: &[u8; 32]) -> [u8; 4] {
    let mut d = Vec::with_capacity(name.len() + 34);
    d.extend_from_slice(name.as_bytes());
    d.push(0x0A);
    d.push(sig_type);
    d.extend_from_slice(pubkey);
    let h = plasma_core_crypto::sha256(&d);
    [h[0], h[1], h[2], h[3]]
}

/// The verifier key string Go's `sumdb/note` uses: `name+<keyid hex>+<base64(type ‖ pubkey)>`.
pub fn go_verifier_key(name: &str, pubkey: &[u8; 32]) -> String {
    let id = key_id(name, SIG_TYPE_ED25519, pubkey);
    let mut k = vec![SIG_TYPE_ED25519];
    k.extend_from_slice(pubkey);
    format!("{name}+{}+{}", hex::encode(id), b64(&k))
}

/// The same verifier-key form for any known key (type 0x01 checkpoint keys, 0x04 witnesses);
/// this is how deployment configuration pins keys (§10.3).
pub fn verifier_key(k: &Known) -> String {
    let id = key_id(&k.name, k.sig_type, &k.pubkey);
    let mut b = vec![k.sig_type];
    b.extend_from_slice(&k.pubkey);
    format!("{}+{}+{}", k.name, hex::encode(id), b64(&b))
}

/// Parse a verifier key string into a [`Known`]; the embedded key id must match the recomputed
/// one, so a typo in the name or the key is caught at configuration time.
pub fn parse_verifier_key(s: &str) -> Result<Known, Error> {
    let bad = |m: &str| Error::BadHeader(format!("verifier key: {m}"));
    let mut it = s.trim().splitn(3, '+');
    let name = it.next().ok_or_else(|| bad("name"))?;
    let id = it.next().ok_or_else(|| bad("id"))?;
    let key = it.next().ok_or_else(|| bad("key"))?;
    if !valid_key_name(name) {
        return Err(bad("name"));
    }
    let id = hex::decode(id).map_err(|_| bad("id hex"))?;
    let k = b64dec(key).ok_or_else(|| bad("key base64"))?;
    if k.len() != 33 {
        return Err(bad("key length"));
    }
    let sig_type = k[0];
    if sig_type != SIG_TYPE_ED25519 && sig_type != SIG_TYPE_COSIGNATURE_V1 {
        return Err(bad("key type"));
    }
    let pubkey: [u8; 32] = k[1..].try_into().expect("32");
    if id.as_slice() != key_id(name, sig_type, &pubkey) {
        return Err(bad("id mismatch"));
    }
    Ok(Known {
        name: name.to_string(),
        pubkey,
        sig_type,
    })
}

fn sig_line(name: &str, payload: &[u8]) -> String {
    format!("\u{2014} {name} {}\n", b64(payload))
}

/// Sign the checkpoint text with the checkpoint key and return the complete note
/// (text, blank line, one signature line). More signatures are appended with [`cosign`] or
/// [`add_signature`].
pub fn sign(text: &str, name: &str, sk: &SigningKey) -> Result<String, Error> {
    if !valid_key_name(name) {
        return Err(Error::BadHeader("note: key name".into()));
    }
    if !text.ends_with('\n') || text.chars().any(|c| c.is_control() && c != '\n') {
        return Err(Error::BadHeader("note: text".into()));
    }
    let mut payload = key_id(name, SIG_TYPE_ED25519, &sk.verifying_key().to_bytes()).to_vec();
    payload.extend_from_slice(&sk.sign(text.as_bytes()).to_bytes());
    Ok(format!("{text}\n{}", sig_line(name, &payload)))
}

/// Append an Ed25519 checkpoint signature to an existing note.
pub fn add_signature(note: &str, name: &str, sk: &SigningKey) -> Result<String, Error> {
    let (text, _) = split(note)?;
    let mut payload = key_id(name, SIG_TYPE_ED25519, &sk.verifying_key().to_bytes()).to_vec();
    payload.extend_from_slice(&sk.sign(text.as_bytes()).to_bytes());
    Ok(format!("{note}{}", sig_line(name, &payload)))
}

/// The witness message for cosignature/v1.
fn cosig_message(text: &str, ts: u64) -> Vec<u8> {
    let mut m = format!("cosignature/v1\ntime {ts}\n").into_bytes();
    m.extend_from_slice(text.as_bytes());
    m
}

/// Append a witness cosignature/v1 (c2sp.org/tlog-cosignature) to a note.
pub fn cosign(note: &str, witness: &str, sk: &SigningKey, ts: u64) -> Result<String, Error> {
    if !valid_key_name(witness) {
        return Err(Error::BadHeader("note: witness name".into()));
    }
    let (text, _) = split(note)?;
    let mut payload = key_id(witness, SIG_TYPE_COSIGNATURE_V1, &sk.verifying_key().to_bytes()).to_vec();
    payload.extend_from_slice(&ts.to_be_bytes());
    payload.extend_from_slice(&sk.sign(&cosig_message(text, ts)).to_bytes());
    Ok(format!("{note}{}", sig_line(witness, &payload)))
}

/// One parsed signature line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigLine {
    pub name: String,
    pub key_id: [u8; 4],
    pub payload: Vec<u8>,
}

/// Split a note into its text (with the final newline) and its signature lines.
pub fn split(note: &str) -> Result<(&str, Vec<SigLine>), Error> {
    let bad = |m: &str| Error::BadHeader(format!("note: {m}"));
    if note.chars().any(|c| c.is_control() && c != '\n') {
        return Err(bad("control characters"));
    }
    // the separator is the LAST empty line
    let sep = note.rfind("\n\n").ok_or_else(|| bad("no separator"))?;
    let text = &note[..sep + 1];
    let rest = &note[sep + 2..];
    if !rest.ends_with('\n') || rest.is_empty() {
        return Err(bad("signature lines must end with a newline"));
    }
    let mut sigs = Vec::new();
    for line in rest[..rest.len() - 1].split('\n') {
        let body = line
            .strip_prefix("\u{2014} ")
            .ok_or_else(|| bad("signature line prefix"))?;
        let (name, b) = body.split_once(' ').ok_or_else(|| bad("signature line shape"))?;
        if !valid_key_name(name) {
            return Err(bad("signature line name"));
        }
        let bytes = b64dec(b).ok_or_else(|| bad("signature base64"))?;
        if bytes.len() < 5 {
            return Err(bad("signature too short"));
        }
        sigs.push(SigLine {
            name: name.to_string(),
            key_id: [bytes[0], bytes[1], bytes[2], bytes[3]],
            payload: bytes[4..].to_vec(),
        });
        if sigs.len() > MAX_SIGNATURES {
            return Err(bad("too many signatures"));
        }
    }
    Ok((text, sigs))
}

/// A known checkpoint signer or witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub name: String,
    pub pubkey: [u8; 32],
    pub sig_type: u8,
}

/// What a note proved.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verified {
    /// Names of known checkpoint keys whose Ed25519 signature verified.
    pub signers: Vec<String>,
    /// (witness name, timestamp) for each known witness whose cosignature/v1 verified.
    pub witnesses: Vec<(String, u64)>,
}

/// Verify a note against known keys (spec rules: unknown signers are ignored; a known name+id
/// whose signature fails rejects the note; at least one known signature must verify).
pub fn verify(note: &str, known: &[Known]) -> Result<(Checkpoint, Verified), Error> {
    let (text, sigs) = split(note)?;
    let cp = Checkpoint::parse(text)?;
    let mut out = Verified::default();
    let mut seen: Vec<(&str, [u8; 4])> = Vec::new();
    for s in &sigs {
        let Some(k) = known
            .iter()
            .find(|k| k.name == s.name && key_id(&k.name, k.sig_type, &k.pubkey) == s.key_id)
        else {
            continue; // unknown key: ignored by rule
        };
        // A known key counts once (Q2-05). A repeated line is verified like any other (a bad
        // one still rejects the note) and then dropped, as the Go reference does
        // (golang.org/x/mod sumdb/note: "Drop repeated signatures by a single verifier"), so a
        // note padded with copies of one deterministic signature never outcounts a witnessed one.
        let repeat = seen.contains(&(s.name.as_str(), s.key_id));
        seen.push((s.name.as_str(), s.key_id));
        match k.sig_type {
            SIG_TYPE_ED25519 => {
                let sig: [u8; 64] = s.payload.as_slice().try_into().map_err(|_| Error::BadSignature)?;
                verify_raw(&k.pubkey, text.as_bytes(), &sig).map_err(|_| Error::BadSignature)?;
                if !repeat {
                    out.signers.push(k.name.clone());
                }
            }
            SIG_TYPE_COSIGNATURE_V1 => {
                if s.payload.len() != 72 {
                    return Err(Error::BadSignature);
                }
                let ts = u64::from_be_bytes(s.payload[..8].try_into().expect("8"));
                let sig: [u8; 64] = s.payload[8..].try_into().expect("64");
                verify_raw(&k.pubkey, &cosig_message(text, ts), &sig).map_err(|_| Error::BadSignature)?;
                if !repeat {
                    out.witnesses.push((k.name.clone(), ts));
                }
            }
            _ => {
                return Err(Error::BadHeader(
                    "note: unsupported signature type for a known key".into(),
                ));
            }
        }
    }
    if out.signers.is_empty() && out.witnesses.is_empty() {
        return Err(Error::BadSignature);
    }
    Ok((cp, out))
}

/// Convenience: the Ed25519 `VerifyingKey` of a known key.
pub fn verifying_key(k: &Known) -> Result<VerifyingKey, Error> {
    VerifyingKey::from_bytes(&k.pubkey).map_err(|_| Error::BadSignature)
}

#[allow(dead_code)]
fn _signature_type_check(_: Signature) {}

/// The signer → witness message (§10.4): `old <size>`, consistency-proof hashes one per line
/// (none when `old = 0`), a blank line, then the signed note verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessRequest {
    pub old: u64,
    pub proof: Vec<[u8; 32]>,
    pub note: String,
}

impl WitnessRequest {
    pub fn encode(&self) -> String {
        let mut s = format!("old {}\n", self.old);
        for h in &self.proof {
            s.push_str(&b64(h));
            s.push('\n');
        }
        s.push('\n');
        s.push_str(&self.note);
        s
    }

    pub fn parse(text: &str) -> Result<WitnessRequest, Error> {
        let bad = |m: &str| Error::BadHeader(format!("witness request: {m}"));
        // the first blank line is ours: the head has none, the note's own comes later
        let (head, note) = text.split_once("\n\n").ok_or_else(|| bad("no blank line"))?;
        let mut lines = head.lines();
        let old_s = lines
            .next()
            .and_then(|l| l.strip_prefix("old "))
            .ok_or_else(|| bad("old line"))?;
        let old: u64 = old_s.parse().map_err(|_| bad("old size"))?;
        if old.to_string() != old_s {
            return Err(bad("old size not canonical"));
        }
        let mut proof = Vec::new();
        for l in lines {
            let h = b64dec(l).ok_or_else(|| bad("proof hash base64"))?;
            proof.push(h.try_into().map_err(|_| bad("proof hash length"))?);
        }
        if note.is_empty() {
            return Err(bad("empty note"));
        }
        Ok(WitnessRequest {
            old,
            proof,
            note: note.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cp() -> Checkpoint {
        Checkpoint {
            origin: Checkpoint::origin_for("testbus"),
            size: 42,
            root: [0xab; 32],
            extensions: vec!["ts 1800000000".into()],
        }
    }

    #[test]
    fn text_and_parse_round_trip() {
        let c = cp();
        let t = c.text();
        assert_eq!(
            t,
            "plasma-core/testbus/ledger\n42\nq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=\nts 1800000000\n"
        );
        assert_eq!(Checkpoint::parse(&t).unwrap(), c);
        assert!(
            Checkpoint::parse("plasma-core/x/ledger\n042\nq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=\n").is_err(),
            "leading zero"
        );
        assert!(
            Checkpoint::parse("plasma-core/x/ledger\n4\nq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s\n").is_err(),
            "non-canonical base64"
        );
    }

    #[test]
    fn sign_verify_and_cosign() {
        let ck = SigningKey::from_bytes(&[1; 32]);
        let w = SigningKey::from_bytes(&[2; 32]);
        let note = sign(&cp().text(), "plasma-core-checkpoint", &ck).unwrap();
        assert!(note.ends_with('\n'));
        let note = cosign(&note, "witness.example", &w, 1_800_000_100).unwrap();
        let known = vec![
            Known {
                name: "plasma-core-checkpoint".into(),
                pubkey: ck.verifying_key().to_bytes(),
                sig_type: SIG_TYPE_ED25519,
            },
            Known {
                name: "witness.example".into(),
                pubkey: w.verifying_key().to_bytes(),
                sig_type: SIG_TYPE_COSIGNATURE_V1,
            },
        ];
        let (c, v) = verify(&note, &known).unwrap();
        assert_eq!(c, cp());
        assert_eq!(v.signers, vec!["plasma-core-checkpoint".to_string()]);
        assert_eq!(v.witnesses, vec![("witness.example".to_string(), 1_800_000_100)]);
        // unknown signers are ignored, but a known one failing rejects the note
        let only_w = &known[1..];
        let (_, v2) = verify(&note, only_w).unwrap();
        assert!(v2.signers.is_empty() && v2.witnesses.len() == 1);
        let wrong = Known {
            pubkey: [9; 32],
            ..known[0].clone()
        };
        assert!(
            verify(&note, std::slice::from_ref(&wrong)).is_err()
                || verify(&note, &[wrong])
                    .map(|(_, v)| v.signers.is_empty())
                    .unwrap_or(true)
        );
        // tampered text
        let tampered = note.replacen("42", "43", 1);
        assert_eq!(verify(&tampered, &known).unwrap_err(), Error::BadSignature);
        // nobody known: rejected
        assert_eq!(verify(&note, &[]).unwrap_err(), Error::BadSignature);
    }

    #[test]
    fn a_known_key_signing_twice_is_counted_once() {
        let ck = SigningKey::from_bytes(&[1; 32]);
        let w = SigningKey::from_bytes(&[2; 32]);
        let known = vec![
            Known {
                name: "plasma-core-checkpoint".into(),
                pubkey: ck.verifying_key().to_bytes(),
                sig_type: SIG_TYPE_ED25519,
            },
            Known {
                name: "witness.example".into(),
                pubkey: w.verifying_key().to_bytes(),
                sig_type: SIG_TYPE_COSIGNATURE_V1,
            },
        ];
        let once = sign(&cp().text(), "plasma-core-checkpoint", &ck).unwrap();
        let line = &once[once.rfind("\n\n").unwrap() + 2..];
        // the checkpoint key's line repeated: verified, then dropped, so it counts once
        let padded = format!("{once}{line}");
        let (_, v) = verify(&padded, &known).unwrap();
        assert_eq!((v.signers.len(), v.witnesses.len()), (1, 0));
        // a witness cosignature repeated: counted once too
        let wit = cosign(&once, "witness.example", &w, 1_800_000_100).unwrap();
        let wline = &wit[once.len()..];
        let (_, v) = verify(&format!("{wit}{wline}"), &known).unwrap();
        assert_eq!((v.signers.len(), v.witnesses.len()), (1, 1));
        // a repeated line is still verified: a corrupt repeat rejects the note
        let mut bad = line.to_string();
        let i = bad.rfind(' ').unwrap() + 20; // past the key id, inside the signature
        bad.replace_range(i..i + 1, if &bad[i..i + 1] == "A" { "B" } else { "A" });
        assert_eq!(
            verify(&format!("{once}{bad}"), &known).unwrap_err(),
            Error::BadSignature
        );
        // the honest note still verifies; with the checkpoint key unknown its lines are ignored,
        // repeated or not, so nothing known is left
        assert!(verify(&wit, &known).is_ok());
        assert_eq!(verify(&padded, &known[1..]).unwrap_err(), Error::BadSignature);
    }

    #[test]
    fn key_id_and_go_key_string_shape() {
        let ck = SigningKey::from_bytes(&[1; 32]);
        let id = key_id("n", SIG_TYPE_ED25519, &ck.verifying_key().to_bytes());
        let gk = go_verifier_key("n", &ck.verifying_key().to_bytes());
        assert!(gk.starts_with(&format!("n+{}+", hex::encode(id))));
        assert!(!valid_key_name("a b") && !valid_key_name("a+b") && valid_key_name("log.example/ledger"));
    }

    #[test]
    fn base64_is_canonical() {
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg==");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(b64(b"foo"), "Zm9v");
        assert_eq!(b64dec("Zm9v").unwrap(), b"foo");
        assert!(b64dec("Zm9").is_none());
        assert!(b64dec("Zh==").is_none(), "non-zero padding bits");
    }
}
