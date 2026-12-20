// SPDX-License-Identifier: AGPL-3.0-only

//! The guard that keeps `templates::WIRE` honest.
//!
//! The store server's allowlist is a positive list of our own statements, so it is only as good as
//! its agreement with the backends. This test re-derives that set from the two backends' sources
//! and fails if a statement is missing from the table, if the table has an entry no backend issues
//! any more, or if a statement the Spin store sends is filed as local-only. A store change that
//! adds SQL therefore fails CI until the table is updated — which is the point: the server must
//! never be the reason a new statement silently works, nor the reason one silently stops.

use plasma_core_store::sql::templates;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// `store/plasma-core-store` → the repository root.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

const SPIN_STORE: &str = "core/plasma-core-core/src/spin_store.rs";
const BACKENDS: [&str; 4] = [
    SPIN_STORE,
    "store/plasma-core-store-turso/src/stores.rs",
    "store/plasma-core-store-turso/src/lib.rs",
    "store/plasma-core-store-turso/src/migrate_v53.rs",
];

const VERBS: [&str; 15] = [
    "SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "PRAGMA", "BEGIN", "COMMIT", "ROLLBACK", "WITH",
    "DROP", "ALTER", "ATTACH", "VACUUM",
];

/// Collapse runs of whitespace, the one normalisation the table and the sources share.
fn squeeze(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn looks_like_sql(s: &str) -> bool {
    let head = s.trim_start();
    VERBS.iter().any(|v| {
        // `get` and not `head[..v.len()]`: a literal may begin with a multi-byte character (an em
        // dash in one of the store's message strings), and byte-slicing across it panicked here
        // instead of answering "no". `get` yields `None` off a char boundary, so such a literal is
        // simply not SQL — and the later `head[v.len()..]` is in bounds because `get` succeeded.
        head.get(..v.len()).is_some_and(|h| h.eq_ignore_ascii_case(v)) && {
            let tail = head[v.len()..].trim_end();
            // `COMMIT` and `ROLLBACK` stand alone, so the end of the string counts as a boundary.
            tail.is_empty() || tail.starts_with(|c: char| c.is_whitespace() || c == ';' || c == '(')
        }
    })
}

/// Every ordinary (non-raw) Rust string literal in `src`, unescaped enough for our purposes.
///
/// The backends hold their SQL in plain `"…"` literals with no escapes and no raw strings, so a
/// small scanner is honest here where a regex would be guesswork. (Since store review S22 the
/// schema is a `&[&str]` of ordinary literals in `plasma-core-store/src/sql/mod.rs`, which is not a
/// scanned backend — the server's allowlist chains it in directly.) A literal containing an escape
/// is still returned, with the escape left as written: no SQL we send contains one, and if one
/// ever does, this test fails rather than quietly accepting it.
fn string_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            // a line comment: skip it, so commented-out SQL is not mistaken for live SQL
            '/' if i + 1 < b.len() && b[i + 1] == '/' => {
                while i < b.len() && b[i] != '\n' {
                    i += 1;
                }
            }
            // a raw string: skipped wholesale (see the doc comment)
            'r' if i + 1 < b.len() && (b[i + 1] == '"' || b[i + 1] == '#') => {
                let mut hashes = 0;
                let mut j = i + 1;
                while j < b.len() && b[j] == '#' {
                    hashes += 1;
                    j += 1;
                }
                if j < b.len() && b[j] == '"' {
                    let close: String = std::iter::once('"').chain(std::iter::repeat_n('#', hashes)).collect();
                    let rest: String = b[j + 1..].iter().collect();
                    match rest.find(&close) {
                        Some(k) => i = j + 1 + rest[..k].chars().count() + close.chars().count(),
                        None => i = b.len(),
                    }
                } else {
                    i += 1;
                }
            }
            '"' => {
                let mut lit = String::new();
                i += 1;
                while i < b.len() && b[i] != '"' {
                    if b[i] == '\\' && i + 1 < b.len() {
                        lit.push(b[i]);
                        i += 1;
                    }
                    lit.push(b[i]);
                    i += 1;
                }
                i += 1;
                out.push(lit);
            }
            _ => i += 1,
        }
    }
    out
}

fn sql_in(path: &Path) -> BTreeSet<String> {
    let src = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    string_literals(&src)
        .into_iter()
        .map(|s| squeeze(&s))
        .filter(|s| looks_like_sql(s))
        .collect()
}

#[test]
fn every_statement_a_backend_issues_is_in_the_table() {
    let root = repo_root();
    let table: BTreeSet<String> = templates::WIRE
        .iter()
        .chain(templates::LOCAL)
        .map(|s| squeeze(s))
        .collect();

    let mut missing = Vec::new();
    for backend in BACKENDS {
        for sql in sql_in(&root.join(backend)) {
            if !table.contains(&sql) {
                missing.push(format!("{backend}: {sql}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "these statements are not in plasma_core_store::sql::templates — add them to WIRE if a bus \
         sends them to a store, to LOCAL if only an in-process backend issues them, and remember \
         that WIRE widens what the store server accepts:\n  {}",
        missing.join("\n  ")
    );
}

#[test]
fn the_table_has_no_entry_without_a_caller() {
    let root = repo_root();
    let mut live = BTreeSet::new();
    for backend in BACKENDS {
        live.extend(sql_in(&root.join(backend)));
    }
    let stale: Vec<&&str> = templates::WIRE
        .iter()
        .chain(templates::LOCAL)
        .filter(|s| !live.contains(&squeeze(s)))
        .collect();
    assert!(
        stale.is_empty(),
        "no backend issues these any more; remove them so the server stops accepting them: {stale:?}"
    );
}

#[test]
fn wire_is_exactly_what_the_spin_store_sends() {
    let root = repo_root();
    let spin = sql_in(&root.join(SPIN_STORE));
    let wire: BTreeSet<String> = templates::WIRE.iter().map(|s| squeeze(s)).collect();
    assert_eq!(
        wire, spin,
        "WIRE must be exactly the Spin store's statements: anything else widens the store \
         server's allowlist for no caller"
    );
}

#[test]
fn the_table_contains_nothing_the_server_must_never_accept() {
    for sql in templates::WIRE {
        let head = sql.trim_start().to_ascii_uppercase();
        for forbidden in ["PRAGMA", "ATTACH", "DETACH", "VACUUM", "ALTER", "DROP", "REINDEX"] {
            assert!(
                !head.starts_with(forbidden),
                "{forbidden} must never be on the wire allowlist: {sql}"
            );
        }
        assert!(
            !sql.to_ascii_lowercase().contains("load_extension"),
            "load_extension must never be on the wire allowlist: {sql}"
        );
        assert!(
            !sql.contains(';'),
            "a template must be one statement with no separator, so the server can refuse \
             multi-statement strings outright: {sql}"
        );
    }
}

/// The other way a backend can drift from the table: by asking the host a question the host
/// cannot answer on every path.
///
/// Spin's hosted SQLite exposes `changes()`, and on the `libsql` path it is always 0 — the client
/// updates that counter only for pipeline requests, and every guest statement travels as a cursor
/// batch. A backend that counted rows would be right under `spin up` and silently wrong against a
/// store server; `nonce_once` was, and every request came back `nonce_reused`. The fix was to make
/// the count unavailable rather than merely unused, and this test is what keeps it unavailable.
#[test]
fn the_spin_backend_never_asks_the_host_for_an_affected_row_count() {
    let path = repo_root().join(SPIN_STORE);
    let src = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let code: String = src
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code.contains("changes("),
        "{}: the Spin backend must not read an affected-row count; read the rows back instead \
         (docs/design/store-server-l1.md §3)",
        SPIN_STORE
    );
}
