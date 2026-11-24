// SPDX-License-Identifier: AGPL-3.0-only

//! a139 T3-d1: the PLASMA_CORE_T3_FAULT grammar and the marker line the acceptance harness reads.

use plasma_core_sidecar::fault::{Fault, HOOKS, marker, parse};

#[test]
fn every_hook_parses() {
    for (name, timed) in HOOKS {
        let v = if *timed {
            format!("{name}:250")
        } else {
            name.to_string()
        };
        let ms = timed.then_some(250);
        assert_eq!(
            parse(&v).unwrap(),
            vec![Fault {
                name: name.to_string(),
                ms
            }],
            "{v}"
        );
    }
    assert_eq!(parse("").unwrap(), vec![]);
    assert_eq!(parse("fail-step7, drain-hold:2000").unwrap().len(), 2);
}

#[test]
fn a_bad_spec_is_refused() {
    for (v, want) in [
        ("fail-step8", "no such fault hook"),
        ("fail-step7:10", "takes no :<ms>"),
        ("drain-hold", "needs :<ms>"),
        ("drain-hold:soon", "invalid digit"),
        ("drain-hold:-1", "invalid digit"),
    ] {
        let e = parse(v).unwrap_err();
        assert!(e.contains(want), "{v}: {e}");
    }
}

#[test]
fn the_marker_is_what_goldcloaks_reads() {
    assert_eq!(
        marker("drain-hold", "start", 1795492784123),
        "t3-fault drain-hold start 1795492784123"
    );
}

/// `t3-faults` builds only: a bad spec stops the binary with exit 2 before anything runs, so a
/// fault run cannot pass for the wrong reason (red-keep d1 SHOULD-1). No socket is bound.
#[cfg(feature = "t3-faults")]
#[test]
fn a_bad_spec_in_the_environment_exits_2_before_anything_runs() {
    use plasma_core_sidecar::fault::ENV_T3_FAULT;
    let dir = std::env::temp_dir().join(format!("t3d1-badspec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("s.sock");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_plasma-core-sidecar"))
        .args(["run", "--home"])
        .arg(dir.join("home"))
        .arg("--socket")
        .arg(&sock)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env(ENV_T3_FAULT, "garbage")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(
        err.contains(&format!("plasma-core-sidecar: {ENV_T3_FAULT}: ")) && err.contains("no such fault hook"),
        "{err}"
    );
    assert!(!sock.exists(), "a socket was bound: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}
