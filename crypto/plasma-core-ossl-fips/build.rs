// SPDX-License-Identifier: AGPL-3.0-only

//! Link against the libcrypto in `OPENSSL_LIB_DIR` when it is set, else the system one.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=OPENSSL_LIB_DIR");
    if let Ok(dir) = std::env::var("OPENSSL_LIB_DIR") {
        println!("cargo:rustc-link-search=native={dir}");
    }
}
