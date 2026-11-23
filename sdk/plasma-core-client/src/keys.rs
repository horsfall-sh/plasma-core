// SPDX-License-Identifier: AGPL-3.0-only

//! The identity's keys (client-api §4 `keys/`, design D22): read once, by this type only, into
//! zeroizing memory. Nothing here returns seed bytes; the type offers signing, sealing and
//! opening, and prints only kids. The KEK option (encrypted seeds) is M7.

use crate::bus::Identity;
use core::fmt;
use ed25519_dalek::SigningKey;
use std::path::Path;
use plasma_core_crypto::frame::{self, Frame, MS_LEN, Reader};
use plasma_core_crypto::kem::{Default as Kem, ESEED_LEN, HybridKem};
use plasma_core_crypto::{seal, sign};
use plasma_core_proto::registry::{cose_key_ed25519, cose_key_xwing, kid_of, seeds_from_master};
use zeroize::Zeroizing;

pub const SIG_FILE: &str = "sig.key";
pub const KEM_FILE: &str = "kem.key";

#[derive(Debug)]
pub enum KeyError {
    Io(String),
    /// A key file is readable by group or others.
    Permissions(String),
    /// Not 32 bytes of hex.
    Format(String),
    /// Refusing to overwrite an existing key.
    Exists(String),
    Crypto(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::Io(m) => write!(f, "keys: {m}"),
            KeyError::Permissions(p) => write!(
                f,
                "keys: {p} is accessible by group or others (want 0600 files, 0700 dir)"
            ),
            KeyError::Format(p) => write!(f, "keys: {p}: expected 32 bytes of hex"),
            KeyError::Exists(p) => write!(f, "keys: {p} exists, refusing to overwrite a key"),
            KeyError::Crypto(m) => write!(f, "keys: {m}"),
        }
    }
}
impl std::error::Error for KeyError {}

pub struct Keys {
    sig: SigningKey,
    kem_seed: Zeroizing<[u8; 32]>,
    kem_pk: Vec<u8>,
    kid_sig: [u8; 16],
    kid_kem: [u8; 16],
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Keys {{ kid_sig: {}, kid_kem: {} }}",
            hex::encode(self.kid_sig),
            hex::encode(self.kid_kem)
        )
    }
}

fn read_seed(path: &Path) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let p = path.display().to_string();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| KeyError::Io(format!("{p}: {e}")))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(KeyError::Permissions(p));
        }
    }
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| KeyError::Io(format!("{p}: {e}")))?);
    let bytes = Zeroizing::new(hex::decode(text.trim()).map_err(|_| KeyError::Format(p.clone()))?);
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| KeyError::Format(p))?;
    Ok(Zeroizing::new(arr))
}

fn write_seed(path: &Path, seed: &[u8; 32]) -> Result<(), KeyError> {
    let p = path.display().to_string();
    if path.exists() {
        return Err(KeyError::Exists(p));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    let mut f = opts.open(path).map_err(|e| KeyError::Io(format!("{p}: {e}")))?;
    let line = Zeroizing::new(format!("{}\n", hex::encode(seed)));
    f.write_all(line.as_bytes())
        .map_err(|e| KeyError::Io(format!("{p}: {e}")))?;
    f.sync_all().map_err(|e| KeyError::Io(format!("{p}: {e}")))?;
    Ok(())
}

impl Keys {
    fn from_seeds(sig_seed: &[u8; 32], kem_seed: Zeroizing<[u8; 32]>) -> Keys {
        let sig = SigningKey::from_bytes(sig_seed);
        let (_dk, kem_pk) = Kem::keygen_derand(&kem_seed);
        let kid_sig = kid_of(&cose_key_ed25519(&sig.verifying_key().to_bytes()));
        let kid_kem = kid_of(&cose_key_xwing(&kem_pk));
        Keys {
            sig,
            kem_seed,
            kem_pk,
            kid_sig,
            kid_kem,
        }
    }

    /// Read `sig.key` and `kem.key` from `dir` (each 32 bytes of hex, mode 0600).
    pub fn load(dir: &Path) -> Result<Keys, KeyError> {
        let sig_seed = read_seed(&dir.join(SIG_FILE))?;
        let kem_seed = read_seed(&dir.join(KEM_FILE))?;
        Ok(Keys::from_seeds(&sig_seed, kem_seed))
    }

    /// Fresh random seeds written to `dir` (0600, never overwriting), then loaded. A missing
    /// `dir` is created 0700; an existing one that group or others can access is refused
    /// rather than silently tightened (client-api §2).
    pub fn generate(dir: &Path) -> Result<Keys, KeyError> {
        let p = dir.display().to_string();
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            builder.mode(0o700);
            builder.create(dir).map_err(|e| KeyError::Io(format!("{p}: {e}")))?;
            let mode = std::fs::metadata(dir)
                .map_err(|e| KeyError::Io(format!("{p}: {e}")))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(KeyError::Permissions(p));
            }
        }
        #[cfg(not(unix))]
        builder.create(dir).map_err(|e| KeyError::Io(format!("{p}: {e}")))?;
        let mut sig = Zeroizing::new([0u8; 32]);
        let mut kem = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *sig).map_err(|e| KeyError::Crypto(format!("rng: {e}")))?;
        getrandom::fill(&mut *kem).map_err(|e| KeyError::Crypto(format!("rng: {e}")))?;
        write_seed(&dir.join(SIG_FILE), &sig)?;
        write_seed(&dir.join(KEM_FILE), &kem)?;
        Keys::load(dir)
    }

    /// Both keys from one master seed (the dev convention of `registry::seeds_from_master`).
    pub fn from_master(master: &[u8; 32]) -> Keys {
        let (sig_seed, kem_seed) = seeds_from_master(master);
        Keys::from_seeds(&Zeroizing::new(sig_seed), Zeroizing::new(kem_seed))
    }

    pub fn kid_sig(&self) -> [u8; 16] {
        self.kid_sig
    }
    pub fn kid_kem(&self) -> [u8; 16] {
        self.kid_kem
    }
    pub fn sig_public(&self) -> [u8; 32] {
        self.sig.verifying_key().to_bytes()
    }
    pub fn sig_cose(&self) -> Vec<u8> {
        cose_key_ed25519(&self.sig_public())
    }
    pub fn kem_public(&self) -> &[u8] {
        &self.kem_pk
    }
    pub fn kem_cose(&self) -> Vec<u8> {
        cose_key_xwing(&self.kem_pk)
    }

    /// The request-signing identity (a copy of the signing key inside this process, for
    /// `bus::sign_request`).
    pub fn identity(&self, name: &str) -> Identity {
        Identity::new(name, self.sig.clone())
    }

    /// A signed envelope (COSE_Sign1, purpose `msg`) over encoded header bytes (§5).
    pub fn sign_envelope(&self, bus_id: &str, header: &[u8]) -> Result<Vec<u8>, KeyError> {
        sign::sign1(
            &self.sig,
            &self.kid_sig,
            &sign::content_type("msg"),
            &plasma_core_crypto::domain(bus_id, "msg"),
            header,
        )
        .map_err(|e| KeyError::Crypto(e.to_string()))
    }

    /// A proof of possession for enrolment or rotation (§9.2).
    pub fn pop(&self, subject: &str, ts: i64, bus_id: &str) -> Result<Vec<u8>, KeyError> {
        plasma_core_proto::registry::make_pop(&self.sig, subject, &self.kid_sig, &self.kid_kem, ts, bus_id)
            .map_err(|e| KeyError::Crypto(e.to_string()))
    }

    /// Seal a body to a recipient's X-Wing key (§6.2) with a fresh encapsulation seed:
    /// `(enc, ciphertext)`.
    pub fn seal_to(
        &self,
        recipient_ek: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), KeyError> {
        let mut eseed = Zeroizing::new([0u8; ESEED_LEN]);
        getrandom::fill(&mut *eseed).map_err(|e| KeyError::Crypto(format!("rng: {e}")))?;
        seal::seal::<Kem>(recipient_ek, info, aad, plaintext, &eseed).map_err(|e| KeyError::Crypto(e.to_string()))
    }

    /// Seal `plaintext` as an audited frame (§6.4) to `readers`, the recipient and the pinned
    /// auditor. The frame seed `ms` is drawn fresh from the OS for this one message, held only
    /// in a `Zeroizing` buffer that is wiped when this returns, and never persisted or logged.
    pub fn seal_frame_to(
        &self,
        readers: &[Reader<'_>],
        info_c: &[u8],
        wrap_info: impl Fn(&[u8; 16]) -> Vec<u8>,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Frame, KeyError> {
        let mut ms = Zeroizing::new([0u8; MS_LEN]);
        getrandom::fill(&mut *ms).map_err(|e| KeyError::Crypto(format!("rng: {e}")))?;
        frame::seal_frame::<Kem>(&ms, readers, info_c, "content", wrap_info, aad, plaintext)
            .map_err(|e| KeyError::Crypto(e.to_string()))
    }

    /// Open an audited inbox frame with our current KEM key and check its wrap to `auditor`
    /// (§6.4). The crypto error is returned as is, so the caller can tell `AuditWrapInvalid`
    /// (a forged or missing auditor wrap) from a body that does not open.
    pub fn open_frame_checked(
        &self,
        frame: &Frame,
        info_c: &[u8],
        wrap_info: impl Fn(&[u8; 16]) -> Vec<u8>,
        aad: &[u8],
        auditor: &Reader<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, plasma_core_crypto::Error> {
        frame::open_frame_checked::<Kem>(
            &self.kem_seed,
            &self.kid_kem,
            frame,
            info_c,
            "content",
            wrap_info,
            aad,
            auditor,
        )
    }

    /// Open a body sealed to our current KEM key.
    pub fn open(&self, enc: &[u8], info: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        seal::open::<Kem>(&self.kem_seed, enc, info, aad, ciphertext)
            .map(Zeroizing::new)
            .map_err(|e| KeyError::Crypto(e.to_string()))
    }
}
