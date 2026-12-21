// SPDX-License-Identifier: AGPL-3.0-only

//! Protocol §14: every §15 error code is exercised by at least one vector (Q2-20).
//!
//! A code counts as exercised when some vector under `spec/vectors/` names it as an `error`,
//! `code` or `outcome` value. A `detail` string does not count: a detail under `bad_header`
//! names the proto-level error, not the code on the wire.
//!
//! The codes no vector exercises yet are listed in `NOT_YET_EXERCISED`. The list is exact in
//! both directions: a new §15 code must get a vector or join the list, and a listed code that
//! gains a vector must leave it. So the gap can only shrink, and it is always visible here.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const NOT_YET_EXERCISED: &[&str] = &[
    // A-304 topic rules (protocol §9.5): each is refused by the bus-level test in core bus.rs
    // (every_topic_and_cubby_code_is_refused_at_the_bus); no cross-implementation vector yet
    "no_reservation",
    "reservation_expired",
    "reservation_limit",
    "not_accepted",
    "persistent_cap",
    "body_too_long",
    "topic_expired",
    "expiry_disputed",
    "membership_requires_approval",
    "stale_epoch",
    "epoch_conflict",
    "approval_invalid",
    "approval_incomplete",
    "audit_ack_missing",
    "not_electorate",
    "vote_record_missing",
    "fork_limit",
    "topic_closed",
    "cubby_full",
    "cubby_not_owner",
    "feeder_not_allowed",
    // audit (§6.4); audit/inbox.json is still to do
    "audit_required",
    "audit_wrap_invalid",
    "auditor_mismatch",
    "auditor_missing",
    "audit_verify_fail",
    "audit_unverified",
    "audit_mode_downgrade",
    // topics (§9.5)
    "topic_reserved",
    "topic_taken",
    "member_limit",
    "not_member",
    // delivery and inbox (§8.5)
    "inbox_disabled",
    "not_holder",
    "stale_delivery",
    "unknown_msg",
    // request replay and attestation (§7.3, §7.4)
    "nonce_reused",
    "att_missing",
    "att_invalid",
    "att_unbound",
    // checkpoints (§10.3)
    "bad_checkpoint",
    "checkpoint_stale",
    "checkpoint_mismatch",
    // registry operations (§9)
    "bad_key",
    "registry_tamper",
    "stale_key",
    // operations
    "store_unavailable",
    "rate_limited",
    "sender_quarantined",
    "config_invalid",
    // no vector yet, found when the list was trimmed for the RC (A-135)
    "bad_wrap",
    "internal",
    "not_implemented",
    "recipient_inactive",
    "shredded",
    "unbuildable",
    "unknown_topic",
    // quiesce (A-167): no cross-implementation vectors for the switch ops yet
    "bad_request",
    // historical import (A-283): the bus e2e test exercises them; no cross-implementation vector yet
    "import_after_cutoff",
    "import_akid_stale",
    "import_no_cutoff",
    "import_sealed",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The codes in the first column of the §15 table.
fn spec_codes() -> BTreeSet<String> {
    let spec = std::fs::read_to_string(root().join("spec/protocol.md")).unwrap();
    let start = spec.find("\n## 15. Error codes").expect("§15 heading");
    let rest = &spec[start + 1..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
    let mut codes = BTreeSet::new();
    for line in rest[..end].lines().filter(|l| l.starts_with("| `")) {
        let first = line.split('|').nth(1).unwrap();
        for part in first.split('`').skip(1).step_by(2) {
            assert!(
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "odd §15 code {part:?}"
            );
            codes.insert(part.to_string());
        }
    }
    assert!(codes.len() > 40, "§15 parse found only {} codes", codes.len());
    codes
}

fn walk(v: &serde_json::Value, out: &mut BTreeSet<String>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                if let (true, Some(s)) = (matches!(k.as_str(), "error" | "code" | "outcome"), x.as_str()) {
                    out.insert(s.to_string());
                }
                walk(x, out);
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
        _ => {}
    }
}

fn exercised(dir: &Path, out: &mut BTreeSet<String>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            exercised(&p, out);
        } else if p.extension().is_some_and(|x| x == "json") {
            let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            walk(&v, out);
        }
    }
}

#[test]
fn every_section_15_code_is_exercised_or_listed_as_not_yet() {
    let codes = spec_codes();
    let mut seen = BTreeSet::new();
    exercised(&root().join("spec/vectors"), &mut seen);
    let listed: BTreeSet<String> = NOT_YET_EXERCISED.iter().map(|s| s.to_string()).collect();
    assert_eq!(listed.len(), NOT_YET_EXERCISED.len(), "a code is listed twice");

    let stray: Vec<_> = listed.difference(&codes).collect();
    assert!(stray.is_empty(), "listed but not in §15: {stray:?}");
    let now_covered: Vec<_> = listed.intersection(&seen).collect();
    assert!(
        now_covered.is_empty(),
        "these have vectors now; remove them from the list: {now_covered:?}"
    );
    let missing: Vec<_> = codes
        .iter()
        .filter(|c| !seen.contains(*c) && !listed.contains(*c))
        .collect();
    assert!(
        missing.is_empty(),
        "§15 codes with no vector and not listed: {missing:?}"
    );
}
