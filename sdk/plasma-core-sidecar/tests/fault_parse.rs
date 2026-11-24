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
