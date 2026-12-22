// SPDX-License-Identifier: AGPL-3.0-only

//! Operation names and error codes, exactly as `spec/protocol.md` §7.1 and §15 list them
//! (§7.1 also lists ops this release does not dispatch; the tests name them).
//! The tests here fail if the spec and the code drift apart, in either direction (F31).

/// The ops the bus parses: exactly `plasma_core_proto::request::Op::ALL`. A parsed op the bus does
/// not serve yet answers `not_implemented` (CONTRACT.md, Errors).
pub const OPS: &[&str] = &[
    "send",
    "pickup",
    "ack",
    "nack",
    "hold",
    "txn_state",
    "subscribe",
    "unsubscribe",
    "checkin",
    "inbox_summary",
    "registry_get",
    "verify",
    "enrol",
    "admin",
    "ledger_get",
    "checkpoint_put",
    "call",
    "options",
    "audit_key_info",
    "audit_key_put",
    "audit_key_get",
    "audit_key_shred",
    "audit_get",
    "audit_window",
    "audit_import_put",
    "audit_import_seal",
    "quiesce",
    "unquiesce",
    "status_set",
    "status_summary",
    "advance",
    "topic_op",
    "sent_status",
];

/// Ops §7.1 specifies that the request codec does not parse yet (§12 topics). Listed so the spec table and the code can be compared both ways; an op moves to
/// [`OPS`] when plasma-core-proto learns it.
pub const SPEC_ONLY_OPS: &[&str] = &["topic_put", "topic_key_put", "topic_key_get", "topic_key_shred"];

/// Every bus error code is also a counter name (§15): the §15 table minus its signer-local
/// (`local`) rows, exactly. Reserved codes are listed too, so the name cannot be reused.
pub const ERROR_CODES: &[&str] = &[
    "bad_cbor",
    "bad_header",
    "bad_alg",
    "bad_enc",
    "audit_required",
    "audit_wrap_invalid",
    "auditor_mismatch",
    "auditor_missing",
    "import_after_cutoff",
    "import_no_cutoff",
    "import_akid_stale",
    "import_sealed",
    "bad_tpc",
    "membership_mismatch",
    "stale_membership",
    "topic_reserved",
    "topic_taken",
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
    "member_limit",
    "inbox_disabled",
    "unknown_kid",
    "key_retired",
    "key_revoked",
    "bad_signature",
    "forged_sender",
    "caller_mismatch",
    "stale_ts",
    "nonce_reused",
    "att_missing",
    "att_invalid",
    "att_unbound",
    "identity_suspended",
    "identity_frozen",
    "identity_revoked",
    "not_party",
    "bad_step",
    "bad_prev",
    "seq_gap",
    "step_taken",
    "fork",
    "body_mismatch",
    "body_too_large",
    "acl_denied",
    "policy_denied",
    "recipient_inactive",
    "bad_checkpoint",
    "checkpoint_stale",
    "checkpoint_mismatch",
    "not_holder",
    "stale_delivery",
    "unknown_msg",
    "bad_pattern",
    "bad_key",
    "not_member",
    "bad_wrap",
    "shredded",
    "unknown_topic",
    "threshold",
    "registry_tamper",
    "bad_pop",
    "store_unavailable",
    "store_warming",
    "rate_limited",
    "bad_path",
    "unknown_service",
    "tool_not_listed",
    "scope_mismatch",
    "svc_refused",
    "svc_error",
    "svc_timeout",
    "not_implemented",
    "audit_verify_fail",
    "audit_unverified",
    "sender_quarantined",
    "stale_key",
    "config_invalid",
    "internal",
    "bad_request",
    "conflict",
    "not_found",
];

/// Codes whose §15 ledger column is `security`, exactly; every other code writes `deny` or
/// nothing. (`deny()` in bus.rs does not read this list yet: Q3 F31 code part, a later change.)
pub const SECURITY_CODES: &[&str] = &[
    "audit_wrap_invalid",
    "forged_sender",
    "fork",
    "checkpoint_mismatch",
    "threshold",
    "registry_tamper",
    "bad_pop",
    "audit_verify_fail",
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn spec() -> String {
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/protocol.md")).unwrap()
    }

    /// The text from the heading line that starts with `from` up to the next heading that
    /// starts with `to`.
    fn section<'a>(s: &'a str, from: &str, to: &str) -> &'a str {
        let a = s
            .find(&format!("\n{from}"))
            .unwrap_or_else(|| panic!("no heading {from}"));
        let rest = &s[a + 1..];
        let b = rest[from.len()..]
            .find(&format!("\n{to}"))
            .map_or(rest.len(), |i| i + from.len());
        &rest[..b]
    }

    /// The backticked names in the first cell of each table row of `sec`, each with the row's
    /// last cell (the §15 ledger column, or the §7.1 response).
    fn first_column(sec: &str) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for line in sec.lines().filter(|l| l.starts_with("| `")) {
            let cells: Vec<&str> = line.trim().trim_matches('|').split('|').map(str::trim).collect();
            let last = cells.last().copied().unwrap_or_default().to_string();
            for name in cells[0].split('`').skip(1).step_by(2) {
                out.insert(name.to_string(), last.clone());
            }
        }
        out
    }

    fn set(xs: &[&str]) -> BTreeSet<String> {
        let s: BTreeSet<String> = xs.iter().map(|x| x.to_string()).collect();
        assert_eq!(s.len(), xs.len(), "a duplicate in {xs:?}");
        s
    }

    #[test]
    fn every_error_code_is_in_the_spec_table() {
        let table = first_column(section(&spec(), "## 15.", "## "));
        let bus: BTreeSet<String> = table
            .iter()
            // `local` rows are signer-side; the `deliver` row (`unbuildable`) is a ledger
            // outcome, never a response code (§8.5)
            .filter(|(_, l)| *l != "local" && *l != "deliver")
            .map(|(c, _)| c.clone())
            .collect();
        let code = set(ERROR_CODES);
        assert_eq!(
            code.difference(&bus).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "in ERROR_CODES but not a bus row of protocol.md §15"
        );
        assert_eq!(
            bus.difference(&code).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "a bus row of protocol.md §15 missing from ERROR_CODES"
        );
        let security: BTreeSet<String> = table
            .iter()
            .filter(|(_, l)| *l == "security")
            .map(|(c, _)| c.clone())
            .collect();
        assert_eq!(
            set(SECURITY_CODES),
            security,
            "SECURITY_CODES vs the §15 `security` rows"
        );
    }

    #[test]
    fn every_op_is_in_the_spec_table() {
        let table: BTreeSet<String> = first_column(section(&spec(), "### 7.1", "#")).into_keys().collect();
        let (ops, spec_only) = (set(OPS), set(SPEC_ONLY_OPS));
        assert!(ops.is_disjoint(&spec_only), "an op is both parsed and spec-only");
        let code: BTreeSet<String> = ops.union(&spec_only).cloned().collect();
        assert_eq!(code, table, "OPS + SPEC_ONLY_OPS vs the protocol.md §7.1 op column");
        let parsed: BTreeSet<String> = plasma_core_proto::request::Op::ALL
            .iter()
            .map(|o| o.as_str().to_string())
            .collect();
        assert_eq!(ops, parsed, "OPS vs plasma_core_proto Op::ALL");
    }
}
