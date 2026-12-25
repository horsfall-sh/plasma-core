// SPDX-License-Identifier: AGPL-3.0-only

//! The console must never be able to show a message body.
//!
//! Section 7.5 lets a reader see *that* a message moved, not *what* it said: the ledger carries
//! `msg` (a 32-byte id), `bh` (a body hash) and `blen` (a length), never plaintext. That property
//! is cheap to keep today and easy to break later, when someone adds a convenience field to a view
//! so the UI "just shows the payload". This test is the tripwire.
//!
//! It works two ways round, because either alone is weak:
//!
//! 1. **A whitelist per view.** Every view's serialised key set must equal the list written here.
//!    A new field fails the test until someone adds it deliberately, which is the moment to think
//!    about whether it belongs on a read-only surface.
//! 2. **A recursive deny-list.** Walking the whole serialised tree, no key may be one of the
//!    body-ish or secret-ish names — so a field nested inside a type this file does not name
//!    directly is still caught.

use std::collections::BTreeSet;

use plasma_core_console::api::{
    ApiError, AskedKind, CheckView, Health, KeyPin, LedgerPage, PermissionsView, Pins, ProofView, RegistryView,
    RuleView, VerifyView,
};

/// Keys that must never appear anywhere in anything the console serialises.
///
/// `pubkey`, `ledger_pk`, `checkpoint_keys` and `witness_keys` are deliberately absent: a public
/// key is meant to be shown, and pinning it in the UI is how a reader knows what it verified
/// against. The names banned here are bodies, plaintext and private material.
const FORBIDDEN: &[&str] = &[
    "body",
    "payload",
    "plaintext",
    "content",
    "data",
    "text",
    "message",
    "msg_body",
    "bytes",
    "blob",
    "envelope",
    "secret",
    "sk",
    "private",
    "privkey",
    "seed",
    "master",
    "token",
    "password",
    "passwd",
    "cred",
    "credential",
    "auth",
    "cookie",
    "session",
    "pin",
    "bootstrap_pin",
    "kem",
    "nonce",
    "cipher",
    "ciphertext",
    "decrypted",
];

fn keys(v: &serde_json::Value) -> BTreeSet<String> {
    match v {
        serde_json::Value::Object(m) => m.keys().cloned().collect(),
        other => panic!("expected a JSON object, got {other}"),
    }
}

fn expect(v: &serde_json::Value, want: &[&str]) {
    let got = keys(v);
    let want: BTreeSet<String> = want.iter().map(|s| (*s).to_string()).collect();
    let added: Vec<_> = got.difference(&want).collect();
    let removed: Vec<_> = want.difference(&got).collect();
    assert!(
        added.is_empty() && removed.is_empty(),
        "view's field set changed. unexpected: {added:?}, missing: {removed:?}. \
         If a field was added on purpose, check it carries no message body and list it here."
    );
}

/// Walk every key in the tree, including inside arrays and nested objects.
fn walk(v: &serde_json::Value, path: &str) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, child) in m {
                let lower = k.to_ascii_lowercase();
                assert!(
                    !FORBIDDEN.contains(&lower.as_str()),
                    "forbidden key `{k}` at {path}: the console is a metadata reader and must not \
                     carry message bodies or secrets"
                );
                walk(child, &format!("{path}.{k}"));
            }
        }
        serde_json::Value::Array(a) => {
            for (i, child) in a.iter().enumerate() {
                walk(child, &format!("{path}[{i}]"));
            }
        }
        _ => {}
    }
}

fn json<T: serde::Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).expect("a view must serialise")
}

#[test]
fn every_view_has_exactly_the_fields_it_is_allowed() {
    let proof = ProofView {
        index: 3,
        size: 10,
        path: vec!["aa".into()],
        leaf: "bb".into(),
    };
    let check = CheckView {
        name: "signature".into(),
        ok: true,
        detail: None,
    };
    let keypin = KeyPin {
        name: "single-box-ck".into(),
        pubkey: "00".repeat(32),
        sig_type: 1,
    };

    expect(
        &json(&LedgerPage {
            entries: vec!["ab".into()],
            size: 10,
            head_hash: Some("cd".into()),
            note: None,
            from: 0,
            to: 10,
        }),
        &["entries", "size", "head_hash", "note", "from", "to"],
    );
    expect(&json(&proof), &["index", "size", "path", "leaf"]);
    expect(
        &json(&RegistryView {
            subject: "smoke-sender".into(),
            entries: vec!["ef".into()],
            proofs: vec![Some(proof.clone())],
            note: None,
        }),
        &["subject", "entries", "proofs", "note"],
    );
    expect(&json(&check), &["name", "ok", "detail"]);
    expect(
        &json(&VerifyView {
            checks: vec![check.clone()],
            msg_id: "11".repeat(32),
            index: Some(4),
            proof: Some(proof.clone()),
            note: None,
        }),
        &["checks", "msg_id", "index", "proof", "note"],
    );
    expect(
        &json(&Pins {
            bus_id: "single-box".into(),
            bus_url: "http://127.0.0.1:3000".into(),
            console_name: "smoke-auditor".into(),
            ledger_pk: "22".repeat(32),
            checkpoint_keys: vec![keypin.clone()],
            witness_keys: vec![],
            max_page: 256,
            read_ops: vec!["ledger_get".into()],
        }),
        &[
            "bus_id",
            "bus_url",
            "console_name",
            "ledger_pk",
            "checkpoint_keys",
            "witness_keys",
            "max_page",
            "read_ops",
        ],
    );
    expect(&json(&keypin), &["name", "pubkey", "sig_type"]);
    let rule = RuleView {
        id: "r-deny-ops".into(),
        effect: "deny".into(),
        pattern: "ops/**".into(),
        classes: vec!["admin".into()],
        via: "*".into(),
    };
    expect(&json(&rule), &["id", "effect", "pattern", "classes", "via"]);
    expect(
        &json(&PermissionsView {
            asked: "ops/a/b".into(),
            kind: AskedKind::Path,
            identity: "smoke-sender".into(),
            allow: Some(vec!["call".into()]),
            methods: Some(vec!["get".into()]),
            class: Some("admin".into()),
            rules: vec![rule.clone()],
            rules_not_understood: 0,
            items_not_understood: 0,
            more: false,
        }),
        &[
            "asked",
            "kind",
            "identity",
            "allow",
            "methods",
            "class",
            "rules",
            "rules_not_understood",
            "items_not_understood",
            "more",
        ],
    );
    expect(
        &json(&Health {
            bus_url: "http://127.0.0.1:3000".into(),
            bus: "ok".into(),
            detail: None,
            ledger_size: Some(10),
            version: "1.0.0",
        }),
        &["bus_url", "bus", "detail", "ledger_size", "version"],
    );
    expect(
        &json(&ApiError::new("store_warming", "the store is warming")),
        &["code", "detail", "retryable"],
    );
}

#[test]
fn nothing_the_console_serialises_carries_a_body_or_a_secret() {
    let proof = ProofView {
        index: 0,
        size: 1,
        path: vec![],
        leaf: "aa".into(),
    };
    walk(
        &json(&LedgerPage {
            entries: vec!["ab".into()],
            size: 1,
            head_hash: None,
            note: Some("single-box\n1\n".into()),
            from: 0,
            to: 1,
        }),
        "ledger",
    );
    walk(
        &json(&RegistryView {
            subject: "s".into(),
            entries: vec!["ab".into()],
            proofs: vec![Some(proof.clone()), None],
            note: None,
        }),
        "registry",
    );
    walk(
        &json(&VerifyView {
            checks: vec![CheckView {
                name: "envelope".into(),
                ok: false,
                detail: Some("not parseable".into()),
            }],
            msg_id: "00".repeat(32),
            index: None,
            proof: Some(proof),
            note: None,
        }),
        "verify",
    );
    walk(
        &json(&Pins {
            bus_id: "single-box".into(),
            bus_url: "u".into(),
            console_name: "c".into(),
            ledger_pk: "33".repeat(32),
            checkpoint_keys: vec![KeyPin {
                name: "k".into(),
                pubkey: "44".repeat(32),
                sig_type: 1,
            }],
            witness_keys: vec![],
            max_page: 256,
            read_ops: vec![],
        }),
        "pins",
    );
    walk(
        &json(&Health {
            bus_url: "u".into(),
            bus: "warming".into(),
            detail: Some("the store is warming".into()),
            ledger_size: None,
            version: "1.0.0",
        }),
        "health",
    );
    walk(
        &json(&PermissionsView {
            asked: "ops/**".into(),
            kind: AskedKind::Pattern,
            identity: "smoke-sender".into(),
            allow: None,
            methods: None,
            class: None,
            rules: vec![RuleView {
                id: "r1".into(),
                effect: "allow".into(),
                pattern: "ops/**".into(),
                classes: vec![],
                via: "group:crew".into(),
            }],
            rules_not_understood: 1,
            items_not_understood: 0,
            more: true,
        }),
        "permissions",
    );
}

/// The verifier the browser runs serialises its own answer, so hold it to the same rule.
#[test]
fn the_browser_verifier_reports_only_metadata() {
    let req = plasma_core_console_verify::VerifyRequest {
        bus_id: "single-box".into(),
        ledger_pk: "55".repeat(32),
        entries: vec!["notvalidhex!".into()],
        first_index: 0,
        size: 1,
        head_hash: None,
        note: None,
        checkpoint_keys: vec![],
        witness_keys: vec![],
    };
    let result = plasma_core_console_verify::verify(&req);
    let v = json(&result);
    walk(&v, "verifier");
    expect(
        &v,
        &[
            "entries",
            "checkpoint",
            "chain_ok",
            "verified_count",
            "unknown_count",
            "failed_count",
            "head_hash_matches",
            "error",
        ],
    );
    expect(
        &v["entries"][0],
        &[
            "index",
            "verified",
            "error",
            "entry_hash",
            "prev",
            "prev_ok",
            "ev",
            "ts",
            "actor",
            "peer",
            "txn",
            "step",
            "seq",
            "msg",
            "ref",
            "blen",
            "outcome",
            "labels",
            "count",
            "claimed",
        ],
    );
    expect(
        &v["checkpoint"],
        &[
            "present",
            "signed",
            "witnessed",
            "signers",
            "witnesses",
            "origin",
            "size",
            "root",
            "computed_root",
            "root_matches",
            "error",
        ],
    );
}

/// Overview and Security are built from the ledger, so their fixture is a folded index: one send,
/// one enrolment and one coalesced refusal with a claimed name reach every nested view.
#[test]
fn the_index_views_have_exactly_the_fields_they_are_allowed() {
    use plasma_core_console::index::Index;
    use plasma_core_console_verify::EntryView;

    const T: i64 = 1_794_000_000;
    let entry = |index, ev: &str, actor: &str| EntryView {
        index,
        verified: true,
        ev: Some(ev.into()),
        ts: Some(T),
        actor: Some(actor.into()),
        ..EntryView::default()
    };
    let mut ix = Index::default();
    ix.fold(
        &[
            EntryView {
                labels: vec!["op-enrol".into(), "subject-a".into()],
                ..entry(0, "registry", "admin")
            },
            EntryView {
                peer: Some("inbox:b".into()),
                msg: Some("11".repeat(32)),
                ..entry(1, "send", "a")
            },
            EntryView {
                claimed: Some("a".into()),
                outcome: Some("bad_signature".into()),
                count: Some(3),
                ..entry(2, "deny_summary", "unauthenticated")
            },
        ],
        3,
        true,
    );

    let index_state = [
        "folded",
        "next",
        "size",
        "refused",
        "unknown",
        "unattributed",
        "owner_channel",
        "chain_ok",
        "behind",
        "ledger_changed",
    ];
    let window = ["from", "to", "count"];
    let ranked = ["rows", "total"];

    let roster = vec!["a".to_string(), "c".to_string()];
    let o = json(&ix.overview(T + 60, Some(&roster), false));
    walk(&o, "overview");
    expect(
        &o,
        &[
            "now",
            "newest",
            "volume",
            "enrolment",
            "top_senders",
            "top_pairs",
            "waiting",
            "stuck",
            "stuck_dead",
            "stuck_after",
            "last_activity",
            "denials",
            "include_smoke",
            "index",
        ],
    );
    expect(
        &o["volume"],
        &["last_hour", "last_day", "total", "undated", "smoke_left_out", "hourly"],
    );
    expect(&o["volume"]["last_hour"], &window);
    expect(&o["volume"]["hourly"][0], &["start", "sent"]);
    expect(
        &o["enrolment"],
        &[
            "enrolled",
            "suspended",
            "expected_configured",
            "expected",
            "missing",
            "unexpected",
            "not_expected_by_rule",
        ],
    );
    expect(&o["enrolment"]["missing"], &ranked);
    expect(&o["top_senders"], &ranked);
    expect(&o["top_senders"]["rows"][0], &["name", "sent", "waiting"]);
    expect(&o["top_pairs"]["rows"][0], &["from", "to", "sent", "waiting"]);
    expect(
        &o["waiting"]["rows"][0],
        &[
            "name",
            "waiting",
            "oldest_waiting",
            "unacked",
            "oldest_unacked",
            "dead",
            "oldest_dead",
            "last",
            "last_pickup",
        ],
    );
    expect(&o["stuck"], &ranked);
    expect(&o["stuck_after"], &["not_collected", "not_acked"]);
    expect(&o["last_activity"]["rows"][0], &["name", "last"]);
    // Three days on, the fixture's waiting mail is stuck, so a stuck row exists to check.
    let later = json(&ix.overview(T + 3 * 86_400, Some(&roster), false));
    walk(&later, "overview later");
    expect(
        &later["stuck"]["rows"][0],
        &["name", "reason", "count", "oldest", "last_pickup"],
    );
    expect(&o["denials"], &["total", "last_day", "security_events", "would_refuse"]);
    expect(&o["denials"]["would_refuse"], &["total", "last_day"]);
    expect(&o["denials"]["would_refuse"]["last_day"], &window);
    expect(&o["index"], &index_state);

    let s = json(&ix.security(T + 60));
    walk(&s, "security");
    expect(
        &s,
        &[
            "now",
            "newest",
            "denials",
            "security_events",
            "hourly",
            "groups",
            "max_groups",
            "groups_capped",
            "index",
        ],
    );
    expect(
        &s["denials"],
        &["total", "coalesced", "single", "last_day", "would_refuse"],
    );
    expect(&s["denials"]["last_day"], &window);
    expect(&s["denials"]["would_refuse"], &["total", "last_day"]);
    expect(&s["denials"]["would_refuse"]["last_day"], &window);
    expect(&s["hourly"][0], &["start", "count"]);
    expect(&s["groups"], &ranked);
    expect(
        &s["groups"]["rows"][0],
        &[
            "kind",
            "actor",
            "claimed",
            "kid",
            "dropped",
            "reason",
            "coalesced",
            "single",
            "total",
            "last_day",
            "first",
            "last",
        ],
    );
    expect(&s["index"], &index_state);
}

/// Calls and Parallel run are built from `call` entries: one answered read, one refusal with its
/// rule, and one write announced and never closed reach every nested view.
#[test]
fn the_call_views_have_exactly_the_fields_they_are_allowed() {
    use plasma_core_console::calls::{OldDoor, OldDoorCaller, RUN_WINDOW, Run, Unit};
    use plasma_core_console::index::Index;
    use plasma_core_console_verify::EntryView;

    const T: i64 = 1_794_000_000;
    let call = |index, outcome: &str, labels: &[&str]| EntryView {
        index,
        verified: true,
        ev: Some("call".into()),
        ts: Some(T),
        actor: Some("a".into()),
        peer: Some("memory/recall".into()),
        outcome: Some(outcome.into()),
        labels: labels.iter().map(|l| (*l).to_string()).collect(),
        ..EntryView::default()
    };
    let mut ix = Index::default();
    ix.fold(
        &[
            call(0, "ok", &["class-read", "id-sig", "rule-r1"]),
            call(1, "policy_denied", &["class-write", "id-sig", "rule-r2"]),
            EntryView {
                r#ref: Some("22".repeat(32)),
                ..call(2, "pending", &["class-write", "id-sig", "ph-intent"])
            },
        ],
        3,
        true,
    );

    let index_state = [
        "folded",
        "next",
        "size",
        "refused",
        "unknown",
        "unattributed",
        "owner_channel",
        "chain_ok",
        "behind",
        "ledger_changed",
    ];
    let ranked = ["rows", "total"];
    let caller_row = [
        "caller",
        "ok",
        "refused",
        "failed",
        "timed_out",
        "not_understood",
        "stuck",
        "last_ok",
        "last_not_ok",
        "wrote_ok",
        "held",
    ];
    let group_row = [
        "caller",
        "path",
        "class",
        "outcome",
        "verdict",
        "rule",
        "squire",
        "options",
        "status",
        "record_key",
        "key_not_valid",
        "calls",
        "first",
        "last",
        "last_index",
    ];

    let c = json(&ix.calls(T + 600, "quinn"));
    walk(&c, "calls");
    expect(
        &c,
        &[
            "now",
            "totals",
            "callers",
            "answered",
            "not_ok",
            "stuck",
            "stuck_after",
            "groups_capped",
            "open_dropped",
            "done_without_intent",
            "done_by_another",
            "malformed",
            "key_not_valid",
            "own_options_bad_path",
            "own_options_bad_header",
            "index",
        ],
    );
    expect(
        &c["totals"],
        &[
            "ok",
            "refused",
            "failed",
            "timed_out",
            "not_understood",
            "in_flight",
            "stuck",
        ],
    );
    for list in ["callers", "answered", "not_ok", "stuck"] {
        expect(&c[list], &ranked);
    }
    expect(&c["callers"]["rows"][0], &caller_row);
    expect(&c["answered"]["rows"][0], &group_row);
    expect(&c["not_ok"]["rows"][0], &group_row);
    expect(
        &c["stuck"]["rows"][0],
        &["index", "caller", "path", "class", "since", "age"],
    );
    expect(&c["index"], &index_state);

    let old = OldDoor {
        as_of: T,
        window_s: RUN_WINDOW,
        unit: Unit::Connections,
        callers: vec![OldDoorCaller {
            caller: "a".into(),
            unit: Some("cli".into()),
            calls: 2,
            last: Some(T),
        }],
        limits: vec!["one address is one pod".into()],
        ..OldDoor::default()
    };
    let expected = vec!["a".to_string()];
    let run = Run {
        now: T + 600,
        window_s: RUN_WINDOW,
        expected: Some(&expected),
        unread_lines: 0,
        old: Some(&old),
        ledger_behind: false,
    };
    let p = json(&ix.parallel_run(&run));
    walk(&p, "parallel-run");
    expect(
        &p,
        &[
            "now",
            "rows",
            "old_door_as_of",
            "old_door_window_s",
            "old_door_unit",
            "old_door_limits",
            "window_s",
            "ready_to_close",
            "blockers",
            "index",
        ],
    );
    expect(&p["rows"][0], &["caller", "expected", "new_door", "old_door", "moved"]);
    expect(&p["rows"][0]["new_door"], &caller_row);
    expect(&p["rows"][0]["old_door"], &["caller", "unit", "calls", "last"]);
    expect(&p["index"], &index_state);
}

/// The Factory screen is built from sends and their lifecycle. Every field an entry carries that
/// is not a name or a time is planted with a marker, and none of them may reach the answer.
#[test]
fn the_factory_view_has_exactly_the_fields_it_is_allowed_and_no_content() {
    use plasma_core_console::index::Index;
    use plasma_core_console_verify::EntryView;

    const T: i64 = 1_794_009_600;
    let entry = |index, ev: &str, actor: &str, ts| EntryView {
        index,
        verified: true,
        ev: Some(ev.into()),
        ts: Some(ts),
        actor: Some(actor.into()),
        txn: Some("txn-marker".into()),
        msg: Some("ab".repeat(32)),
        entry_hash: Some("cd".repeat(32)),
        r#ref: Some("ref-marker".into()),
        labels: vec!["class-marker".into(), "subject-marker".into()],
        ..EntryView::default()
    };
    let mut ix = Index::default();
    ix.fold(
        &[
            EntryView {
                peer: Some("inbox:b".into()),
                ..entry(0, "send", "a", T + 10)
            },
            EntryView {
                peer: Some("inbox:b".into()),
                ..entry(1, "deliver", "b", T + 400)
            },
            EntryView {
                peer: Some("inbox:b".into()),
                ..entry(2, "ack", "b", T + 500)
            },
        ],
        3,
        true,
    );
    let f = json(&ix.factory(T + 900));
    walk(&f, "factory");
    let text = f.to_string();
    for marker in [
        "txn-marker",
        "ref-marker",
        "class-marker",
        "subject-marker",
        "abab",
        "cdcd",
    ] {
        assert!(!text.contains(marker), "the factory answer carries `{marker}`");
    }
    expect(
        &f,
        &[
            "now",
            "days",
            "agents",
            "as_of",
            "slots_not_run",
            "excluded",
            "thresholds",
            "sample_every_s",
            "slots",
            "week",
            "doubts",
            "index",
        ],
    );
    expect(&f["days"][0], &["day", "sends", "partial"]);
    expect(&f["agents"][0], &["name", "days", "depth"]);
    expect(
        &f["agents"][0]["days"][0],
        &[
            "day",
            "mail",
            "pickup",
            "uncollected",
            "ack",
            "lease_expired",
            "dead",
            "breaches",
        ],
    );
    expect(&f["agents"][0]["days"][0]["pickup"], &["n", "p50", "p90", "max"]);
    expect(&f["agents"][0]["days"][0]["uncollected"], &["n", "oldest_age"]);
    expect(
        &f["agents"][0]["depth"],
        &["samples", "p90", "max", "oldest", "breaches"],
    );
    expect(
        &f["excluded"],
        &[
            "pickup_no_send",
            "no_time",
            "negative",
            "fault_no_send",
            "smoke",
            "smoke_share",
        ],
    );
    expect(
        &f["thresholds"],
        &[
            "pickup_p50_s",
            "pickup_p90_s",
            "share_percent",
            "depth_p90",
            "oldest_s",
            "lease_expired",
            "dead",
        ],
    );
    let w = &f["week"];
    expect(
        w,
        &[
            "weeks",
            "label",
            "excluded",
            "open_limit_percent",
            "grace_s",
            "share_limit_percent",
            "mark_s",
            "depth_p90_limit",
            "oldest_limit_s",
            "lease_expired_per_day_limit",
            "dead_per_day_limit",
        ],
    );
    expect(&w["excluded"], &["not_inbox", "no_id", "orphan_delivers"]);
    let week = &w["weeks"][1];
    expect(
        week,
        &[
            "start",
            "end",
            "grace_end",
            "partial",
            "backward_step_s",
            "crew",
            "agents",
            "k4a",
            "k4b",
            "k8",
            "traffic",
        ],
    );
    // The crew row has no name; a recipient's row has exactly one more field.
    expect(&week["crew"], &["k1", "k1b"]);
    expect(&week["agents"][0], &["name", "k1", "k1b"]);
    let measure = [
        "status",
        "provisional",
        "messages",
        "n",
        "p50_s",
        "p90_s",
        "max_s",
        "open",
        "pending",
        "skew",
        "several_sends",
    ];
    // A measure that runs has no reason; one NOT RUN has exactly that one more.
    expect(&week["agents"][0]["k1"], &measure);
    let not_run: Vec<&str> = measure.iter().copied().chain(["reason"]).collect();
    expect(&w["weeks"][0]["crew"]["k1"], &not_run);
    // K4: counts and times only. A NOT RUN one has a reason besides.
    let share = ["status", "provisional", "n", "builder", "share_pct", "breach"];
    expect(&week["k4a"], &share);
    let share_not_run: Vec<&str> = share.iter().copied().chain(["reason"]).collect();
    expect(&w["weeks"][0]["k4a"], &share_not_run);
    let depth = [
        "status",
        "provisional",
        "marks",
        "p90_depth",
        "max_depth",
        "oldest_age_s",
        "breach",
        "count",
        "no_id",
    ];
    expect(&week["k4b"], &depth);
    // K8: names and counts. The crew row has no name; a NOT RUN row has a reason besides.
    expect(
        &week["k8"],
        &["crew", "agents", "unattributed_lease_expired", "unattributed_dead"],
    );
    let faults = [
        "status",
        "provisional",
        "agent_days",
        "lease_expired",
        "dead",
        "lease_expired_per_day",
        "dead_per_day",
        "breach",
    ];
    expect(&week["k8"]["crew"], &faults);
    let named: Vec<&str> = faults.iter().copied().chain(["name"]).collect();
    expect(&week["k8"]["agents"][0], &named);
    let faults_not_run: Vec<&str> = faults.iter().copied().chain(["reason"]).collect();
    expect(&w["weeks"][0]["k8"]["crew"], &faults_not_run);
    // Traffic per pair: names and a count, no K number and no threshold.
    expect(&week["traffic"], &["covered", "provisional", "pairs"]);
    expect(&week["traffic"]["pairs"][0], &["from", "to", "sends", "smoke"]);
}
