// SPDX-License-Identifier: AGPL-3.0-only

//! Sealed frames (protocol §6.4 and §12.3): the content is sealed once to a per-message
//! X-Wing key pair, and that key pair's 32-byte seed `ms` is wrapped to every reader.
//!
//! Every encapsulation is derived from `ms` (§6.4, `eseed`), so a reader that has opened its
//! own wrap can re-create every other wrap byte for byte. That is how a recipient checks
//! the auditor's wrap ([`check_wrap`]) without the auditor's private key. The frame is
//! `[enc_c, ct_c, [[rkid, enc, ct], ...]]`, wraps strictly ascending by `rkid`.
//!
//! This module builds no `info` strings of its own beyond the §6.4 inbox helpers; the caller
//! passes them, so the same code serves inbox and topic frames.

pub use crate::framing::{Frame, Wrap};
use crate::kem::{DK_SEED_LEN, ESEED_LEN, HybridKem};
use crate::{Error, PROTOCOL_VERSION, seal};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Length of the per-message seed `ms`.
pub const MS_LEN: usize = DK_SEED_LEN;

/// `eseed(lbl) = HKDF-SHA256(ikm = ms, salt = "", info = "<bus>mq/1/eseed/" ‖ lbl, L = 64)`.
pub fn eseed(ms: &[u8; MS_LEN], label: &str) -> Zeroizing<[u8; ESEED_LEN]> {
    let info = [crate::domain_prefix().as_slice(), b"eseed/", label.as_bytes()].concat();
    let mut out = Zeroizing::new([0u8; ESEED_LEN]);
    Hkdf::<Sha256>::new(Some(&[]), ms)
        .expand(&info, out.as_mut())
        .expect("64 bytes is within HKDF-SHA256's limit");
    out
}

/// The `eseed` label of a wrap: `"wrap/" ‖ hex(rkid)`.
pub fn wrap_label(rkid: &[u8; 16]) -> String {
    format!("wrap/{}", hex::encode(rkid))
}

/// §6.4 `info_c` for an inbox frame.
pub fn inbox_content_info(bus_id: &str, snd: &str, rcp: &str, akid: &[u8; 16]) -> Vec<u8> {
    format!(
        "{}{bus_id}/seal-content/{snd}/{rcp}/{}",
        prefix_str(),
        hex::encode(akid)
    )
    .into_bytes()
}

/// §6.4 `info_w` for an inbox frame's wrap to `rkid`.
pub fn inbox_wrap_info(bus_id: &str, snd: &str, rcp: &str, rkid: &[u8; 16]) -> Vec<u8> {
    format!("{}{bus_id}/seal-wrap/{snd}/{rcp}/{}", prefix_str(), hex::encode(rkid)).into_bytes()
}

fn prefix_str() -> String {
    String::from_utf8(crate::domain_prefix()).expect("ascii")
}

/// One reader of a frame: its KEM kid and encapsulation key.
pub struct Reader<'a> {
    pub rkid: [u8; 16],
    pub ek: &'a [u8],
}

/// Seal `pt` into a frame for `readers` (§6.4, §12.3). `content_label` is `"content"` for an
/// inbox frame and `"topic-content"` for a topic frame; `wrap_info(rkid)` builds each `info_w`.
pub fn seal_frame<K: HybridKem>(
    ms: &[u8; MS_LEN],
    readers: &[Reader<'_>],
    info_c: &[u8],
    content_label: &str,
    wrap_info: impl Fn(&[u8; 16]) -> Vec<u8>,
    aad: &[u8],
    pt: &[u8],
) -> Result<Frame, Error> {
    if readers.is_empty() {
        return Err(Error::BadFrame("no readers"));
    }
    let (_dk, pk_m) = K::keygen_derand(ms);
    let (enc_c, ct_c) = seal::seal::<K>(&pk_m, info_c, aad, pt, &eseed(ms, content_label))?;
    let mut wraps = Vec::with_capacity(readers.len());
    for r in readers {
        let (enc, ct) = seal::seal::<K>(r.ek, &wrap_info(&r.rkid), aad, ms, &eseed(ms, &wrap_label(&r.rkid)))?;
        wraps.push(Wrap { rkid: r.rkid, enc, ct });
    }
    wraps.sort_by_key(|w| w.rkid);
    if wraps.windows(2).any(|p| p[0].rkid == p[1].rkid) {
        return Err(Error::BadFrame("duplicate reader"));
    }
    Ok(Frame { enc_c, ct_c, wraps })
}

/// What `open_frame_unchecked` returns: `(ms, pt)`, both zeroed on drop.
pub type Opened = (Zeroizing<[u8; MS_LEN]>, Zeroizing<Vec<u8>>);

/// Open a frame as a recipient and check its auditor wrap (§6.4): the only open a recipient
/// should call. It opens with `open_frame_unchecked`, then re-creates the wrap to `auditor` with
/// `check_wrap`; a missing or forged auditor wrap is `AuditWrapInvalid` and no plaintext is
/// returned. `wrap_info(rkid)` builds each `info_w`, as in `seal_frame`.
///
/// It does not check which wraps the frame carries. The caller MUST first check
/// [`Frame::wraps_exactly`]`(my_rkid, auditor.rkid)`, so that a frame also wrapped to a third
/// reader is refused (CONTRACT promise 11).
#[allow(clippy::too_many_arguments)]
pub fn open_frame_checked<K: HybridKem>(
    dk_seed: &[u8; DK_SEED_LEN],
    my_rkid: &[u8; 16],
    frame: &Frame,
    info_c: &[u8],
    content_label: &str,
    wrap_info: impl Fn(&[u8; 16]) -> Vec<u8>,
    aad: &[u8],
    auditor: &Reader<'_>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (ms, pt) = open_frame_unchecked::<K>(dk_seed, my_rkid, frame, info_c, content_label, &wrap_info(my_rkid), aad)?;
    check_wrap::<K>(&ms, frame, auditor, &wrap_info(&auditor.rkid), aad)?;
    Ok(pt)
}

/// Open a frame as the reader holding `dk_seed` under `my_rkid`, WITHOUT checking any other
/// reader's wrap. Returns `(ms, pt)`. A recipient calls `open_frame_checked` instead; this is
/// for a caller that runs `check_wrap` itself (the auditor, tests).
/// After opening it re-creates the content seal and checks it byte for byte, so `pk_m` is
/// the key pair `ms` names (§6.4). A missing wrap is `BadFrame`; a wrap or content that does
/// not open is `Open`; a content seal that opens but differs is `AuditWrapInvalid`.
pub fn open_frame_unchecked<K: HybridKem>(
    dk_seed: &[u8; DK_SEED_LEN],
    my_rkid: &[u8; 16],
    frame: &Frame,
    info_c: &[u8],
    content_label: &str,
    info_w: &[u8],
    aad: &[u8],
) -> Result<Opened, Error> {
    let mine = frame.wrap(my_rkid).ok_or(Error::BadFrame("no wrap for this reader"))?;
    let raw = Zeroizing::new(seal::open::<K>(dk_seed, &mine.enc, info_w, aad, &mine.ct)?);
    let ms: Zeroizing<[u8; MS_LEN]> = Zeroizing::new(raw.as_slice().try_into().map_err(|_| Error::Open)?);
    let pt = Zeroizing::new(seal::open::<K>(&ms, &frame.enc_c, info_c, aad, &frame.ct_c)?);
    let (_dk, pk_m) = K::keygen_derand(&ms);
    let (enc_c, ct_c) = seal::seal::<K>(&pk_m, info_c, aad, &pt, &eseed(&ms, content_label))?;
    if !(bool::from(enc_c.ct_eq(&frame.enc_c)) && bool::from(ct_c.ct_eq(&frame.ct_c))) {
        return Err(Error::AuditWrapInvalid);
    }
    Ok((ms, pt))
}

/// Re-create the wrap to `reader` from `ms` and compare it byte for byte with the frame's
/// (§6.4). Absent or different is `AuditWrapInvalid`: the frame claims a reader it does not
/// actually serve.
pub fn check_wrap<K: HybridKem>(
    ms: &[u8; MS_LEN],
    frame: &Frame,
    reader: &Reader<'_>,
    info_w: &[u8],
    aad: &[u8],
) -> Result<(), Error> {
    let w = frame.wrap(&reader.rkid).ok_or(Error::AuditWrapInvalid)?;
    let (enc, ct) = seal::seal::<K>(reader.ek, info_w, aad, ms, &eseed(ms, &wrap_label(&reader.rkid)))?;
    if bool::from(enc.ct_eq(&w.enc)) && bool::from(ct.ct_eq(&w.ct)) {
        Ok(())
    } else {
        Err(Error::AuditWrapInvalid)
    }
}

const _: () = assert!(PROTOCOL_VERSION == 1);
