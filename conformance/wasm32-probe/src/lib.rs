// SPDX-License-Identifier: AGPL-3.0-only

//! plasma-core-proto on the bus target. The bus runs as wasm32 (Spin, wasm32-wasip2), where `usize`
//! is 32 bits, so a host `cargo test` cannot see a u64 cut to usize. This crate exports the real
//! code paths as plain functions; `run.mjs` loads the core module in node, with every WASI import
//! stubbed to throw (none is reached), and checks the answers. `ci.sh` builds and runs it.
//!
//! Q2-04: `Entry::validate` on an `admins` entry whose u64 threshold `t` exceeds 32 bits. It used
//! to compare `t as usize`, so t = 2^32 became 0 and passed `t <= members`.
use ed25519_dalek::SigningKey;
use plasma_core_proto::registry::{Admin, Body, Entry, RegOp, SUBJECT_ADMINS, cose_key_ed25519};

/// 1 if an `admins` entry of three members with threshold `t_hi << 32 | t_lo` is refused.
#[unsafe(no_mangle)]
pub extern "C" fn refused(t_hi: u32, t_lo: u32) -> i32 {
    let t = (u64::from(t_hi) << 32) | u64::from(t_lo);
    let members = (1u8..=3)
        .map(|i| Admin {
            id: format!("admin{i}"),
            sig_key: cose_key_ed25519(&SigningKey::from_bytes(&[i; 32]).verifying_key().to_bytes()),
        })
        .collect();
    let e = Entry {
        op: RegOp::Admins,
        subject: SUBJECT_ADMINS.into(),
        body: Body::Admins {
            t,
            members,
            roster: None,
        },
        prev: None,
        ts: 1000,
        by: vec!["admin1".into(), "admin2".into()],
    };
    i32::from(e.validate().is_err())
}

/// `usize::BITS` as compiled, so the runner can refuse to pass on a 64-bit build.
#[unsafe(no_mangle)]
pub extern "C" fn usize_bits() -> u32 {
    usize::BITS
}
