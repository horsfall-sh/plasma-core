// SPDX-License-Identifier: AGPL-3.0-only

//! Keys (design D22, acceptance A4.4 in-tree part): generated 0600 and never overwritten, loaded
//! back to the same kids, refused when readable by others, seal/open round trip between two
//! identities, and nothing printable carries key bytes.

use plasma_core_client::keys::{KEM_FILE, KeyError, Keys, SIG_FILE};
use plasma_core_crypto::seal;
use std::path::PathBuf;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("plasma-core-keys-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn generate_load_and_refuse() {
    let d = dir("gen");
    let k = Keys::generate(&d).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in [SIG_FILE, KEM_FILE] {
            let mode = std::fs::metadata(d.join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{f}");
        }
    }
    let again = Keys::load(&d).unwrap();
    assert_eq!((k.kid_sig(), k.kid_kem()), (again.kid_sig(), again.kid_kem()));
    assert_eq!(k.sig_public(), again.sig_public());
    assert!(matches!(Keys::generate(&d), Err(KeyError::Exists(_))));
    // nothing printable carries key bytes: the Debug form names kids only
    let dbg = format!("{k:?}");
    assert!(dbg.contains(&hex::encode(k.kid_sig())));
    assert!(!dbg.contains(&hex::encode(k.sig_public())));
    let sig_hex = std::fs::read_to_string(d.join(SIG_FILE)).unwrap();
    assert!(!dbg.contains(sig_hex.trim()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d.join(KEM_FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(Keys::load(&d), Err(KeyError::Permissions(_))));
    }
}

#[test]
fn seal_open_round_trip_and_identity() {
    let alice = Keys::from_master(&[0x11; 32]);
    let bob = Keys::from_master(&[0x22; 32]);
    let info = seal::info("testbus", "alice", "inbox:bob", &bob.kid_kem());
    let aad = seal::slot_aad(&[9; 16], 1, 1, "alice", "inbox:bob").unwrap();
    let (enc, ct) = alice.seal_to(bob.kem_public(), &info, &aad, b"hello bob").unwrap();
    assert_eq!(bob.open(&enc, &info, &aad, &ct).unwrap().as_slice(), b"hello bob");
    // the wrong recipient, or a changed slot, does not open
    assert!(alice.open(&enc, &info, &aad, &ct).is_err());
    let other_aad = seal::slot_aad(&[9; 16], 2, 1, "alice", "inbox:bob").unwrap();
    assert!(bob.open(&enc, &info, &other_aad, &ct).is_err());
    // the request-signing identity carries the same kid as the enrolment material
    let id = alice.identity("alice");
    assert_eq!(id.kid(), alice.kid_sig());
    assert_eq!(id.name(), "alice");
    // an envelope signed here verifies with the public key and the msg domain
    let env = alice
        .sign_envelope("testbus", b"not a real header, structure is the codec's job")
        .unwrap();
    let (s, _) = plasma_core_crypto::sign::parse(&env).unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&alice.sig_public()).unwrap();
    plasma_core_crypto::sign::verify(&s, &vk, &plasma_core_crypto::domain("testbus", "msg")).unwrap();
    // a pop binds subject, kids and ts
    let pop = alice.pop("alice", 1_800_000_000, "testbus").unwrap();
    plasma_core_proto::registry::verify_pop(
        &pop,
        &alice.sig_public(),
        "alice",
        &alice.kid_sig(),
        &alice.kid_kem(),
        1_800_000_000,
        "testbus",
    )
    .unwrap();
}

#[cfg(unix)]
#[test]
fn generate_creates_the_directory_0700_and_refuses_a_loose_one() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("mode").join("nested");
    Keys::generate(&d).unwrap();
    assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
    // an existing directory others can enter is refused, and no key is written into it
    let loose = dir("loose");
    std::fs::create_dir_all(&loose).unwrap();
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(Keys::generate(&loose), Err(KeyError::Permissions(_))));
    assert!(!loose.join(SIG_FILE).exists() && !loose.join(KEM_FILE).exists());
}
