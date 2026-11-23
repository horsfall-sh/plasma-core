// SPDX-License-Identifier: AGPL-3.0-only

//! Sealing (protocol §6): HPKE base mode, suite 1 = X-Wing (0x647a) + HKDF-SHA256 (0x0001) +
//! ChaCha20-Poly1305 (0x0003), single shot.
//!
//! The HPKE key schedule and AEAD come from the `hpke` crate (RFC 9180 + draft-ietf-hpke-pq);
//! the KEM is one of our two X-Wing backends ([`crate::kem`]) plugged into the crate's `Kem`
//! trait, so the formally verified libcrux ML-KEM runs under HPKE by default and RustCrypto is
//! the cross-check. Nothing here invents a construction: `DeriveKeyPair` is the draft's
//! `SHAKE256.LabeledDerive`, and the whole suite is checked against the draft's Appendix A.5
//! vector in `tests/vectors.rs` (`spec/vectors/hpke/suite-1.json`).
//!
//! Randomness is the caller's: `seal` takes the 64-byte X-Wing encapsulation seed, so this
//! crate needs no RNG and vectors are reproducible. The signer draws the seed from the OS.

use crate::Error;
use crate::kem::{CT_LEN, DK_SEED_LEN, EK_LEN, ESEED_LEN, HPKE_KEM_ID, HybridKem, SS_LEN};
use core::convert::Infallible;
use core::marker::PhantomData;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::SharedSecret;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, HpkeError, OpModeR, OpModeS, Serializable};
use hybrid_array::Array;
use hybrid_array::sizes::{U32, U1120, U1216};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// `suite_id` for the KEM: `"KEM" ‖ I2OSP(kem_id, 2)` (RFC 9180 §4.1).
pub const KEM_SUITE_ID: [u8; 5] = [b'K', b'E', b'M', (HPKE_KEM_ID >> 8) as u8, HPKE_KEM_ID as u8];

/// The sealing ciphersuite identifier carried in `enc.suite` (protocol §6.1).
pub const SUITE: u64 = 1;

/// Our X-Wing backend `K` as an `hpke::Kem`.
pub struct Kem<K: HybridKem>(PhantomData<K>);

/// The 32-byte X-Wing decapsulation seed (protocol §6.1: signers store seeds).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrivateKey(pub [u8; DK_SEED_LEN]);

/// A 1216-byte X-Wing public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(pub Vec<u8>);

/// A 1120-byte X-Wing ciphertext: the `enc` field of protocol §6.2.
#[derive(Clone)]
pub struct EncappedKey(pub Vec<u8>);

impl Serializable for PrivateKey {
    type OutputSize = U32;
    fn write_exact(&self, buf: &mut [u8]) {
        buf.copy_from_slice(&self.0);
    }
}
impl Deserializable for PrivateKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        let arr: [u8; DK_SEED_LEN] = encoded.try_into().map_err(|_| HpkeError::ValidationError)?;
        Ok(PrivateKey(arr))
    }
}
impl ConstantTimeEq for PrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl Serializable for PublicKey {
    type OutputSize = U1216;
    fn write_exact(&self, buf: &mut [u8]) {
        buf.copy_from_slice(&self.0);
    }
}
impl Deserializable for PublicKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        if encoded.len() != EK_LEN {
            return Err(HpkeError::ValidationError);
        }
        Ok(PublicKey(encoded.to_vec()))
    }
}

impl Serializable for EncappedKey {
    type OutputSize = U1120;
    fn write_exact(&self, buf: &mut [u8]) {
        buf.copy_from_slice(&self.0);
    }
}
impl Deserializable for EncappedKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        if encoded.len() != CT_LEN {
            return Err(HpkeError::ValidationError);
        }
        Ok(EncappedKey(encoded.to_vec()))
    }
}

/// `SHAKE256.LabeledDerive(ikm, label, context, L)` of draft-ietf-hpke-pq §5 / draft-ietf-hpke-hpke:
/// `Derive(ikm ‖ "HPKE-v1" ‖ suite_id ‖ I2OSP(len(label), 2) ‖ label ‖ I2OSP(L, 2) ‖ context, L)`.
/// Used only for the draft's `DeriveKeyPair`; the protocol itself stores X-Wing seeds.
pub fn labeled_derive(ikm: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut h = Shake256::default();
    h.update(ikm);
    h.update(b"HPKE-v1");
    h.update(&KEM_SUITE_ID);
    h.update(&(label.len() as u16).to_be_bytes());
    h.update(label);
    h.update(&(out.len() as u16).to_be_bytes());
    h.update(context);
    h.finalize_xof().read(out);
}

impl<K: HybridKem> hpke::Kem for Kem<K> {
    type PublicKey = PublicKey;
    type PrivateKey = PrivateKey;
    type EncappedKey = EncappedKey;
    type NSecret = U32;
    const KEM_ID: u16 = HPKE_KEM_ID;

    fn sk_to_pk(sk: &PrivateKey) -> PublicKey {
        PublicKey(K::keygen_derand(&sk.0).1)
    }

    /// draft-ietf-hpke-pq §4: `seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)`,
    /// then the KEM's own derandomised key generation from that seed.
    fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
        let mut seed = [0u8; DK_SEED_LEN];
        labeled_derive(ikm, b"DeriveKeyPair", b"", &mut seed);
        let (dk, ek) = K::keygen_derand(&seed);
        seed.zeroize();
        (PrivateKey(*dk), PublicKey(ek))
    }

    fn decap(
        sk_recip: &PrivateKey,
        pk_sender_id: Option<&PublicKey>,
        encapped_key: &EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        if pk_sender_id.is_some() {
            return Err(HpkeError::DecapError); // X-Wing has no authenticated mode (draft §7.2)
        }
        let ss = K::decaps(&sk_recip.0, &encapped_key.0).map_err(|_| HpkeError::DecapError)?;
        // the Zeroizing copy is wiped when `ss` drops; hpke's SharedSecret wipes itself on drop
        Ok(SharedSecret(Array::from(*ss)))
    }

    fn encap_with_rng(
        pk_recip: &PublicKey,
        sender_id_keypair: Option<(&PrivateKey, &PublicKey)>,
        csprng: &mut impl hpke::rand_core::CryptoRng,
    ) -> Result<(SharedSecret<Self>, EncappedKey), HpkeError> {
        if sender_id_keypair.is_some() {
            return Err(HpkeError::EncapError);
        }
        let mut eseed = [0u8; ESEED_LEN];
        csprng.fill_bytes(&mut eseed);
        let r = K::encaps_derand(&pk_recip.0, &eseed).map_err(|_| HpkeError::EncapError);
        eseed.zeroize();
        let (ct, ss) = r?;
        Ok((SharedSecret(Array::from(*ss)), EncappedKey(ct)))
    }
}

/// An RNG that hands out exactly one 64-byte encapsulation seed. The caller owns randomness
/// (protocol: the signer draws it from the OS; vectors fix it). A second draw is an internal
/// error, reported by [`seal`] as [`Error::Rng`], never silently zero.
pub struct SeedRng {
    seed: [u8; ESEED_LEN],
    used: usize,
    overrun: bool,
}

impl SeedRng {
    pub fn new(eseed: &[u8; ESEED_LEN]) -> Self {
        SeedRng {
            seed: *eseed,
            used: 0,
            overrun: false,
        }
    }
}

impl SeedRng {
    /// The seed bytes, for the zeroization test only (`test-support` feature).
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn seed_for_test(&self) -> &[u8; ESEED_LEN] {
        &self.seed
    }
}

impl Drop for SeedRng {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl TryRng for SeedRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        let v = u32::from_le_bytes(b);
        b.zeroize();
        Ok(v)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        let v = u64::from_le_bytes(b);
        b.zeroize();
        Ok(v)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let avail = ESEED_LEN - self.used;
        if dst.len() > avail {
            self.overrun = true;
            dst.fill(0);
            return Ok(());
        }
        dst.copy_from_slice(&self.seed[self.used..self.used + dst.len()]);
        self.used += dst.len();
        Ok(())
    }
}
impl TryCryptoRng for SeedRng {}

/// `info` for sealing (protocol §6.2): `"plasma-core/1/" ‖ bus_id ‖ "/seal/" ‖ snd ‖ "/" ‖ rcp ‖ "/" ‖ hex(rkid)`.
pub fn info(bus_id: &str, snd: &str, rcp: &str, rkid: &[u8; 16]) -> Vec<u8> {
    format!(
        "plasma-core/{}/{bus_id}/seal/{snd}/{rcp}/{}",
        crate::PROTOCOL_VERSION,
        hex::encode(rkid)
    )
    .into_bytes()
}

/// The slot `aad` (protocol §6.2): deterministic CBOR of `[txn, step, seq, snd, rcp]`.
pub fn slot_aad(txn: &[u8; 16], step: u64, seq: u64, snd: &str, rcp: &str) -> Result<Vec<u8>, Error> {
    use ciborium::Value;
    crate::canonical::encode(&Value::Array(vec![
        Value::Bytes(txn.to_vec()),
        Value::Integer(step.into()),
        Value::Integer(seq.into()),
        Value::Text(snd.to_string()),
        Value::Text(rcp.to_string()),
    ]))
}

/// `HPKE.Seal` single shot, suite 1 (protocol §6.2). Returns `(enc, ct)`; `enc` is the
/// 1120-byte X-Wing ciphertext for the header's `enc` map, `ct` is the body.
pub fn seal<K: HybridKem>(
    ek: &[u8],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    eseed: &[u8; ESEED_LEN],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let pk = PublicKey::from_bytes(ek).map_err(|_| Error::BadKey)?;
    let mut rng = SeedRng::new(eseed);
    let (enc, ct) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem<K>>(
        &OpModeS::Base,
        &pk,
        info,
        pt,
        aad,
        &mut rng,
    )
    .map_err(|e| match e {
        // an over-draw makes every later failure a symptom; name the cause
        _ if rng.overrun => Error::Rng,
        // our `encap_with_rng` maps an encapsulation key the backend refuses to this
        HpkeError::EncapError => Error::BadKey,
        _ => Error::Seal,
    })?;
    if rng.overrun {
        return Err(Error::Rng);
    }
    Ok((enc.0, ct))
}

/// `HPKE.Open` single shot, suite 1. A failure is `Error::Open`; the caller decides whether
/// that is `decrypt_fail` (known key, protocol §6.2) or a wrong-key condition.
pub fn open<K: HybridKem>(
    dk_seed: &[u8; DK_SEED_LEN],
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, Error> {
    let encapped = EncappedKey::from_bytes(enc).map_err(|_| Error::BadEnc)?;
    let sk = PrivateKey(*dk_seed);
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem<K>>(&OpModeR::Base, &sk, &encapped, info, ct, aad)
        .map_err(|_| Error::Open)
}

const _: () = assert!(SS_LEN == 32);
