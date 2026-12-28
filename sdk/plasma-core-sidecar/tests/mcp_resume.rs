// SPDX-License-Identifier: AGPL-3.0-only

//! a139 T3-b.4c: step 7's MCP check on [`ENV_MCP_RESUME`] and the stdin carry's seal check.

use plasma_core_sidecar::mcp::PROTOCOL_VERSION;
use plasma_core_sidecar::selfupdate::{CARRY_MAX, McpResume, NO_SESSION, read_carry};
use std::ffi::OsStr;
use std::io::Write as _;

fn refused(value: &str) -> String {
    McpResume::check(OsStr::new(value), PROTOCOL_VERSION)
        .expect_err(value)
        .to_string()
}

#[test]
fn encode_then_check_round_trips() {
    let r = McpResume {
        protocol_version: PROTOCOL_VERSION.into(),
        capabilities: serde_json::json!({"roots": {"listChanged": true}}),
    };
    assert_eq!(
        McpResume::check(OsStr::new(&r.encode()), PROTOCOL_VERSION).unwrap(),
        Some(r.clone())
    );
    assert_eq!(McpResume::encode_opt(Some(&r)), r.encode());
}

/// red-keep SHOULD-1: with no session there is no revision to compare, so any binary passes.
#[test]
fn no_session_passes_whatever_the_revision() {
    assert_eq!(McpResume::encode_opt(None), NO_SESSION);
    for serves in [PROTOCOL_VERSION, "2099-12-31"] {
        assert_eq!(McpResume::check(OsStr::new(NO_SESSION), serves).unwrap(), None);
        assert_eq!(
            McpResume::check(OsStr::new(r#"{ "session" : null }"#), serves).unwrap(),
            None
        );
    }
}

#[test]
fn a_session_key_is_only_ever_null_alone() {
    for v in [
        r#"{"session":{}}"#,
        r#"{"session":false}"#,
        r#"{"session":null,"protocolVersion":"2025-06-18","capabilities":{}}"#,
    ] {
        assert!(refused(v).contains(r#"only ever {"session": null}"#), "{v}");
    }
}

#[test]
fn absent_capabilities_are_refused() {
    // Step 6 always writes both fields ([`McpResume::encode`]); a value without one was not
    // written by it, so it fails closed.
    let v = format!(r#"{{"protocolVersion":"{PROTOCOL_VERSION}"}}"#);
    assert!(refused(&v).contains("capabilities is not an object"));
}

#[test]
fn every_bad_value_is_refused() {
    assert!(refused(r#"{"protocolVersion":"1999-01-01","capabilities":{}}"#).contains("this binary serves"));
    assert!(refused("2025-06-18").contains("not JSON"));
    assert!(refused(r#"{"capabilities":{}}"#).contains("no protocolVersion string"));
    assert!(refused(r#"{"protocolVersion":7}"#).contains("no protocolVersion string"));
    assert!(refused(r#"{"protocolVersion":"2025-06-18","capabilities":[]}"#).contains("not an object"));
    use std::os::unix::ffi::OsStrExt as _;
    let e = McpResume::check(OsStr::from_bytes(b"\xff"), PROTOCOL_VERSION)
        .unwrap_err()
        .to_string();
    assert!(e.contains("not UTF-8"), "{e}");
}

fn memfd(bytes: &[u8], seals: rustix::fs::SealFlags) -> std::fs::File {
    let fd = rustix::fs::memfd_create(
        "carry",
        rustix::fs::MemfdFlags::ALLOW_SEALING | rustix::fs::MemfdFlags::CLOEXEC,
    )
    .unwrap();
    let mut f = std::fs::File::from(fd);
    f.write_all(bytes).unwrap();
    if !seals.is_empty() {
        rustix::fs::fcntl_add_seals(&f, seals).unwrap();
    }
    f
}

#[test]
#[cfg_attr(miri, ignore = "Miri has no memfd_create")]
fn a_sealed_carry_reads_from_its_start() {
    use rustix::fs::SealFlags as S;
    let f = memfd(b"abc\ndef", S::WRITE | S::GROW | S::SHRINK);
    assert_eq!(read_carry(f).unwrap(), b"abc\ndef");
}

#[test]
#[cfg_attr(miri, ignore = "Miri has no memfd_create")]
fn a_carry_missing_any_seal_is_refused() {
    use rustix::fs::SealFlags as S;
    for seals in [
        S::empty(),
        S::WRITE | S::GROW,
        S::WRITE | S::SHRINK,
        S::GROW | S::SHRINK,
    ] {
        let e = read_carry(memfd(b"x", seals)).unwrap_err().to_string();
        assert!(e.contains("not sealed"), "{seals:?}: {e}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri has no memfd_create")]
fn an_oversized_carry_is_refused() {
    use rustix::fs::SealFlags as S;
    let f = memfd(&vec![b'x'; CARRY_MAX + 1], S::WRITE | S::GROW | S::SHRINK);
    let e = read_carry(f).unwrap_err().to_string();
    assert!(e.contains("over"), "{e}");
}
