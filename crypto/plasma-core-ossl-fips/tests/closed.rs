// SPDX-License-Identifier: AGPL-3.0-only

//! With no FIPS provider active, nothing works. The check runs in a child process because the
//! library reads its configuration once.

use plasma_core_ossl_fips as ossl;

const CHILD: &str = "PLASMA_CORE_OSSL_CLOSED_CHILD";

#[test]
fn refuses_without_the_provider() {
    if std::env::var_os(CHILD).is_some() {
        let no = Err(ossl::Error::Unavailable);
        assert_eq!(ossl::require_fips(), no);
        assert_eq!(ossl::gcm_seal(&[0; 32], b"", b"text").map(|_| ()), no);
        assert_eq!(ossl::gcm_open(&[0; 32], b"", &[0; 28]).map(|_| ()), no);
        assert_eq!(ossl::hkdf_extract(b"salt", &[0; 48]).map(|_| ()), no);
        let mut key = [0xaa; 32];
        assert_eq!(ossl::drbg_secret(&mut key), no);
        assert_eq!(key, [0; 32]);
        assert_eq!(ossl::ec_p384_generate().map(|_| ()), no);
        assert_eq!(ossl::mlkem_generate().map(|_| ()), no);
        assert_eq!(ossl::mldsa_from_seed(&[0; 32]).map(|_| ()), no);
        assert_eq!(ossl::ed25519_from_seed(&[0; 32]).map(|_| ()), no);
        assert_eq!(ossl::ed25519_public(&[0; 32]).map(|_| ()), no);
        assert_eq!(ossl::ec_p256_public(&[4; 65]).map(|_| ()), no);
        assert_eq!(ossl::sha256(b"text").map(|_| ()), no);
        assert_eq!(ossl::sha512(b"text").map(|_| ()), no);
        assert_eq!(ossl::hmac_sha256(&[7; 32], b"text").map(|_| ()), no);
        return;
    }
    // an empty configuration loads the default provider only
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "refuses_without_the_provider"])
        .env(CHILD, "1")
        .env("OPENSSL_CONF", "/dev/null")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("1 passed"), "the child did not run the test: {stdout}");
}
