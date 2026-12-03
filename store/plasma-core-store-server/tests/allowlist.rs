// SPDX-License-Identifier: AGPL-3.0-only

//! The allowlist on its own, without a socket or a database.
//!
//! These are the cases that decide whether the positive list can be trusted: that every statement
//! the bus sends is accepted in the form the client reprints it, and that the forms an attacker
//! would try are not — including the ones that differ from a template only in a literal.

use plasma_core_store_server::sql::Allowlist;

fn allowlist() -> Allowlist {
    Allowlist::new().expect("the templates and the schema must parse")
}

/// The same rule the server uses: the highest `?n` is the argument count.
fn params(sql: &str) -> usize {
    let mut max = 0;
    let b = sql.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'?' {
            let mut j = i + 1;
            let mut n = 0usize;
            while j < b.len() && b[j].is_ascii_digit() {
                n = n * 10 + (b[j] - b'0') as usize;
                j += 1;
            }
            max = max.max(n);
            i = j;
        } else {
            i += 1;
        }
    }
    max
}

#[test]
fn the_table_and_the_schema_together_are_the_allowlist() {
    let allow = allowlist();
    let schema_statements = plasma_core_store::sql::SCHEMA.len() + 1;
    assert_eq!(
        allow.len(),
        plasma_core_store::sql::templates::WIRE.len() + schema_statements,
        "the allowlist is the wire table plus the schema, and nothing else"
    );
    assert!(!allow.is_empty());
}

#[test]
fn every_statement_the_bus_sends_is_accepted() {
    let allow = allowlist();
    for sql in plasma_core_store::sql::templates::WIRE {
        allow
            .check(sql, params(sql))
            .unwrap_or_else(|e| panic!("the bus's own statement was refused: {sql:?}: {e}"));
    }
    for stmt in plasma_core_store::sql::SCHEMA {
        allow
            .check(stmt, 0)
            .unwrap_or_else(|e| panic!("the schema was refused: {stmt:?}: {e}"));
    }
}

#[test]
fn the_forms_the_client_reprints_are_accepted() {
    let allow = allowlist();
    // Left: what the bus wrote. Right: what the pinned client puts on the wire (measured — a
    // capture of its traffic, taken with a pre-release probe that is not shipped).
    let pairs: [(&str, usize); 6] = [
        ("SELECT COUNT (*) FROM dead WHERE channel = ?1;", 1),
        ("SELECT COUNT(*) FROM dead WHERE channel = ?1", 1),
        ("BEGIN IMMEDIATE;", 0),
        ("COMMIT;", 0),
        ("SELECT  idx,  hash\n  FROM ledger  ORDER BY idx DESC  LIMIT 1 ;", 0),
        (
            "INSERT OR IGNORE INTO queue(channel, msg_id, not_before)\n VALUES (?1, ?2, ?3);",
            3,
        ),
    ];
    for (sql, args) in pairs {
        allow
            .check(sql, args)
            .unwrap_or_else(|e| panic!("{sql:?} should be accepted: {e}"));
    }
}

#[test]
fn a_statement_that_differs_only_in_a_literal_is_refused() {
    let allow = allowlist();
    // `SELECT value FROM meta WHERE key = 'checkpoint'` is a template; this is not. A filter on
    // statement *kinds* would accept it, which is exactly why the list is of statements.
    assert!(
        allow
            .check("SELECT value FROM meta WHERE key = 'nonce_epoch'", 0)
            .is_ok()
    );
    assert!(
        allow
            .check("SELECT value FROM meta WHERE key = 'anything-else'", 0)
            .is_err()
    );
    assert!(allow.check("SELECT value FROM meta WHERE key = ?1", 1).is_err());
}

#[test]
fn the_shapes_we_never_serve_are_refused() {
    let allow = allowlist();
    let cases: [&str; 18] = [
        "PRAGMA journal_mode=WAL",
        "PRAGMA key='x'",
        "ATTACH DATABASE 'x' AS y",
        "DETACH y",
        "VACUUM",
        "VACUUM INTO 'x'",
        "ALTER TABLE queue RENAME TO q2",
        "DROP TABLE frozen",
        "REINDEX",
        "ANALYZE",
        "SAVEPOINT a",
        "RELEASE a",
        "ROLLBACK TO a",
        "CREATE TABLE other (x)",
        "EXPLAIN SELECT value FROM meta WHERE key = 'checkpoint'",
        "SELECT load_extension('x')",
        "SELECT attach('x','y')",
        "SELECT value FROM meta WHERE key = 'checkpoint'; SELECT value FROM meta WHERE key = 'checkpoint'",
    ];
    for sql in cases {
        assert!(allow.check(sql, 0).is_err(), "{sql:?} must be refused");
    }
}

#[test]
fn a_statement_longer_than_the_limit_is_refused_before_it_is_parsed() {
    let allow = allowlist();
    let long = format!(
        "SELECT value FROM meta WHERE key = '{}'",
        "x".repeat(plasma_core_store_server::limits::MAX_SQL_BYTES)
    );
    assert!(allow.check(&long, 0).is_err());
}

#[test]
fn the_argument_count_must_match_the_statement() {
    let allow = allowlist();
    let sql = "INSERT INTO steps(txn, step, sender, msg_id) VALUES (?1, ?2, ?3, ?4)";
    assert!(allow.check(sql, 4).is_ok());
    for wrong in [0, 1, 3, 5] {
        assert!(allow.check(sql, wrong).is_err(), "{wrong} arguments should be refused");
    }
}
