// SPDX-License-Identifier: AGPL-3.0-only

//! The hybrid KEM: X-Wing (X25519 + ML-KEM-768), protocol §6.1, ADR 0002.
//!
//! Two backends behind one trait, selected by Cargo feature. Both must pass
//! `spec/vectors/kem/xwing.json`, and with both features on, a ciphertext from either must
//! decapsulate in the other (`tests/vectors.rs`). The sizes are fixed by the draft.

pub const EK_LEN: usize = 1216;
pub const DK_SEED_LEN: usize = 32;
pub const CT_LEN: usize = 1120;
pub const SS_LEN: usize = 32;
pub const ESEED_LEN: usize = 64;

/// HPKE KEM id for X-Wing (draft-ietf-hpke-pq).
pub const HPKE_KEM_ID: u16 = 0x647a;

use zeroize::{Zeroize, Zeroizing};

/// The secret halves (the decapsulation seed, the shared secret) come back `Zeroizing`, and
/// each backend wipes the intermediate copies it makes, so a caller that drops one (`_dk`)
/// leaves no copy behind. What a backend keeps inside its own key and secret types is that
/// crate's business: see `CONTRACT.md` promise 9 for the limit.
pub trait HybridKem {
    /// Deterministic key generation from a 32-byte seed: (decapsulation seed, encapsulation key).
    fn keygen_derand(seed: &[u8; DK_SEED_LEN]) -> (Zeroizing<[u8; DK_SEED_LEN]>, Vec<u8>);
    /// Deterministic encapsulation with the 64-byte `eseed`: (ciphertext, shared secret).
    fn encaps_derand(ek: &[u8], eseed: &[u8; ESEED_LEN]) -> Result<(Vec<u8>, Zeroizing<[u8; SS_LEN]>), crate::Error>;
    fn decaps(dk_seed: &[u8; DK_SEED_LEN], ct: &[u8]) -> Result<Zeroizing<[u8; SS_LEN]>, crate::Error>;
}

/// Copy a backend's encoded secret into a wiping array, and wipe the encoding.
fn take<const N: usize>(mut encoded: impl AsMut<[u8]>) -> Zeroizing<[u8; N]> {
    let bytes = encoded.as_mut();
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(bytes);
    bytes.zeroize();
    out
}

#[cfg(feature = "kem-libcrux")]
pub mod libcrux {
    use super::*;
    use libcrux_kem::{Algorithm, Ct, PrivateKey, PublicKey, key_gen_derand};
    pub struct XWing;
    impl HybridKem for XWing {
        fn keygen_derand(seed: &[u8; DK_SEED_LEN]) -> (Zeroizing<[u8; DK_SEED_LEN]>, Vec<u8>) {
            // Infallible for a 32-byte seed, so the signature stays infallible (Q1-06). In
            // libcrux-kem 0.0.10 the X-Wing arm's errors are `seed.try_into::<[u8; 32]>()` (the type
            // fixes the length), `expanded[..64].try_into::<[u8; 64]>()` on a 96-byte SHAKE output,
            // and `x25519_secret_to_public`, which is `Ok` for every scalar (libcrux-ecdh 0.0.9
            // x25519.rs:121-125). A version bump that adds a real failure must change the trait.
            let (sk, pk) = key_gen_derand(Algorithm::XWingKemDraft06, seed)
                .expect("libcrux X-Wing keygen cannot fail on a 32-byte seed");
            (take(sk.encode()), pk.encode())
        }
        fn encaps_derand(
            ek: &[u8],
            eseed: &[u8; ESEED_LEN],
        ) -> Result<(Vec<u8>, Zeroizing<[u8; SS_LEN]>), crate::Error> {
            let pk = PublicKey::decode(Algorithm::XWingKemDraft06, ek).map_err(|_| crate::Error::BadKey)?;
            let (ss, ct) = pk.encapsulate_derand(eseed).map_err(|_| crate::Error::BadKey)?;
            Ok((ct.encode(), take(ss.encode())))
        }
        fn decaps(dk_seed: &[u8; DK_SEED_LEN], ct: &[u8]) -> Result<Zeroizing<[u8; SS_LEN]>, crate::Error> {
            let sk = PrivateKey::decode(Algorithm::XWingKemDraft06, dk_seed).map_err(|_| crate::Error::BadKey)?;
            let c = Ct::decode(Algorithm::XWingKemDraft06, ct).map_err(|_| crate::Error::BadEnc)?;
            let ss = c.decapsulate(&sk).map_err(|_| crate::Error::BadEnc)?;
            Ok(take(ss.encode()))
        }
    }
}

#[cfg(feature = "kem-rustcrypto")]
pub mod rustcrypto {
    use super::*;
    use x_wing::{
        Decapsulate, DecapsulationKey, Decapsulator, EncapsulationKey, KeyExport, KeyInit, TryKeyInit, kem::Key,
    };
    pub struct XWing;
    /// The seed as the crate's key type, wiped once the key is built from it.
    fn dk_of(seed: &[u8; DK_SEED_LEN]) -> DecapsulationKey {
        let mut k = Key::<DecapsulationKey>::from(*seed);
        let dk = DecapsulationKey::new(&k);
        k.as_mut_slice().zeroize();
        dk
    }
    impl HybridKem for XWing {
        fn keygen_derand(seed: &[u8; DK_SEED_LEN]) -> (Zeroizing<[u8; DK_SEED_LEN]>, Vec<u8>) {
            let dk = dk_of(seed);
            let ek = dk.encapsulation_key().to_bytes().to_vec();
            (take(dk.to_bytes()), ek)
        }
        fn encaps_derand(
            ek: &[u8],
            eseed: &[u8; ESEED_LEN],
        ) -> Result<(Vec<u8>, Zeroizing<[u8; SS_LEN]>), crate::Error> {
            let key = Key::<EncapsulationKey>::try_from(ek).map_err(|_| crate::Error::BadKey)?;
            let ek = EncapsulationKey::new(&key).map_err(|_| crate::Error::BadKey)?;
            let mut es = eseed[..].try_into().map_err(|_| crate::Error::BadKey)?;
            let (ct, ss) = ek.encapsulate_deterministic(&es);
            es.as_mut_slice().zeroize();
            Ok((ct.to_vec(), take(ss)))
        }
        fn decaps(dk_seed: &[u8; DK_SEED_LEN], ct: &[u8]) -> Result<Zeroizing<[u8; SS_LEN]>, crate::Error> {
            let dk = dk_of(dk_seed);
            let c = x_wing::Ciphertext::try_from(ct).map_err(|_| crate::Error::BadEnc)?;
            Ok(take(dk.decapsulate(&c)))
        }
    }
}

/// The default backend (ADR 0002: libcrux when enabled).
#[cfg(feature = "kem-libcrux")]
pub type Default = libcrux::XWing;
#[cfg(all(not(feature = "kem-libcrux"), feature = "kem-rustcrypto"))]
pub type Default = rustcrypto::XWing;
