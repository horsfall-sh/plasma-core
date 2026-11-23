// SPDX-License-Identifier: AGPL-3.0-only

//! A1.6: secret-holding types zero their memory on drop. The crate forbids `unsafe`; this
//! integration test is a separate crate and uses `ptr::drop_in_place` + `mem::forget` to look at
//! a value's bytes after its destructor ran but before its stack slot is reused.
#![cfg(feature = "seal")]

use plasma_core_crypto::kem::{Default as K, HybridKem};
#[cfg(feature = "test-support")]
use plasma_core_crypto::seal::SeedRng;
use plasma_core_crypto::seal::{self, PrivateKey};

fn bytes_after_drop<T, const N: usize>(mut value: T, view: impl Fn(&T) -> &[u8; N]) -> [u8; N] {
    // SAFETY: `value` is dropped exactly once (drop_in_place here, then forget), and the
    // storage stays valid for the read: we read the field through the same reference type
    // the drop ran on. The bytes are a plain array, so reading them after the destructor
    // has no validity requirement beyond the memory being initialised, which it is.
    let out: [u8; N];
    unsafe {
        core::ptr::drop_in_place(&mut value);
        out = *view(&value);
    }
    core::mem::forget(value);
    out
}

#[test]
fn private_key_seed_is_zero_after_drop() {
    let k = PrivateKey([0xA5; 32]);
    let after = bytes_after_drop(k, |k| &k.0);
    assert_eq!(after, [0u8; 32], "X-Wing seed survived drop");
}

#[cfg(feature = "test-support")]
#[test]
fn seed_rng_zeroizes_its_seed_after_drop() {
    let rng = SeedRng::new(&[0x5A; 64]);
    let after = bytes_after_drop(rng, SeedRng::seed_for_test);
    assert_eq!(after, [0u8; 64], "encapsulation seed survived drop");
}

#[test]
fn ed25519_signing_key_zeroizes() {
    // ed25519-dalek with the `zeroize` feature: the seed is wiped on drop.
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x3C; 32]);
    let after = bytes_after_drop(sk, |k| k.as_bytes());
    assert_eq!(after, [0u8; 32], "Ed25519 seed survived drop");
}

/// The KEM trait hands out the decapsulation seed and the shared secret as `Zeroizing`
/// arrays, so a caller that drops one (`let (_dk, pk) = ...`) leaves no copy of it behind.
#[test]
fn kem_secrets_come_back_zeroizing() {
    let (dk, ek) = K::keygen_derand(&[0x6B; 32]);
    assert_ne!(*dk, [0u8; 32]);
    let (ct, ss) = K::encaps_derand(&ek, &[0x7C; 64]).unwrap();
    assert_ne!(*ss, [0u8; 32]);
    let ss2 = K::decaps(&dk, &ct).unwrap();
    assert_eq!(ss, ss2);
    assert_eq!(
        bytes_after_drop(dk, |d| d),
        [0u8; 32],
        "X-Wing decapsulation seed survived drop"
    );
    assert_eq!(
        bytes_after_drop(ss, |s| s),
        [0u8; 32],
        "encaps shared secret survived drop"
    );
    assert_eq!(
        bytes_after_drop(ss2, |s| s),
        [0u8; 32],
        "decaps shared secret survived drop"
    );
}

/// The HPKE adapter's derived key pair keeps its seed in the wiping `PrivateKey`.
#[test]
fn hpke_derived_private_key_zeroizes() {
    use hpke::Kem as _;
    let (sk, _pk) = seal::Kem::<K>::derive_keypair(&[0x2D; 32]);
    assert_eq!(
        bytes_after_drop(sk, |k| &k.0),
        [0u8; 32],
        "derived X-Wing seed survived drop"
    );
}
