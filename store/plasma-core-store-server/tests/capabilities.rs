// SPDX-License-Identifier: AGPL-3.0-only

//! Capability tokens: the audience, the `cap` claim, the 403 gate and the derived grant table.
//!
//! These are criteria 6, 7, 8, 9 and the in-process half of 12 in
//! `docs/design/store-instance-identity.md` §11. Criteria 1–5 belong to the turso crate (the file
//! is what they are about), 10 is the recorded conformance run against the real Spin client, and
//! 11 and the pid half of 12 are about a process receiving a signal, so they are run against the
//! binary rather than from a test that would have to send itself a `SIGTERM`.
mod rig;

use plasma_core_store_server::auth::Keys;
use plasma_core_store_server::sql::{Allowlist, Grant};
use rig::Arg;

/// Criterion 6. The audience is `<database>@<instance>/<epoch>`, so a token minted for the
/// database by name — which is every token that exists today — does not open a restored copy.
#[test]
fn a_token_for_the_database_by_name_or_for_another_lineage_is_a_401() {
    let w = rig::world("cap-audience");
    let body = rig::cursor_body(None, "COMMIT", &[]);
    let real = w.audience();
    let (instance, epoch) = real
        .split_once('@')
        .map(|(_, rest)| rest.split_once('/').expect("an epoch"))
        .expect("an instance");

    for (name, audience) in [
        (
            "the database by name, with no instance at all",
            rig::DATABASE.to_string(),
        ),
        (
            "the right database on another instance",
            format!("{}@{}/1", rig::DATABASE, "0".repeat(instance.len())),
        ),
        (
            "the right instance at the next epoch",
            format!(
                "{}@{instance}/{}",
                rig::DATABASE,
                epoch.parse::<u64>().expect("a number") + 1
            ),
        ),
    ] {
        let token = w.jwt(&w.signer, rig::IDENTITY, &audience, rig::now() + 3600, None);
        assert_eq!(w.post("/v3/cursor", Some(&token), &body).0, 401, "{name}");
    }

    // And the audience the server itself prints is accepted, so the three refusals above are about
    // the audience and not about some other thing wrong with every token this test mints.
    let token = w.jwt(&w.signer, rig::IDENTITY, &real, rig::now() + 3600, None);
    assert_eq!(w.post("/v3/cursor", Some(&token), &body).0, 200, "the real audience");
}

/// Criterion 7. A token with no usable capabilities is refused at verification, before any SQL is
/// looked at: there is no request such a token could make, so 401 is the honest answer and a 403
/// per statement would be a slower way of saying it.
///
/// `*` and `payload:*` are in here because they are what someone reaches for when a grant list
/// feels tedious, and a wildcard the server quietly ignored would read as a grant that works.
#[test]
fn a_token_with_no_usable_capabilities_is_a_401() {
    let w = rig::world("cap-empty");
    let body = rig::cursor_body(None, "COMMIT", &[]);
    let exp = rig::now() + 3600;
    let aud = w.audience();

    let no_cap_at_all = w.raw_jwt(
        &w.signer,
        r#"{"alg":"EdDSA","typ":"JWT"}"#,
        &format!(r#"{{"sub":"{}","aud":"{aud}","exp":{exp}}}"#, rig::IDENTITY),
    );
    assert_eq!(w.post("/v3/cursor", Some(&no_cap_at_all), &body).0, 401, "no cap claim");

    for (name, caps) in [
        ("an empty list", r#"[]"#),
        ("a wildcard", r#"["*"]"#),
        ("a wildcard over one table", r#"["payload:*"]"#),
        ("a grant nobody defines", r#"["nonsense"]"#),
        // One good grant beside one bad one is still refused: a token whose list was understood in
        // part is a token whose author and whose reader disagree about what it says.
        ("one real grant and one unparseable", r#"["ledger:read","payload:*"]"#),
    ] {
        let token = w.raw_jwt(
            &w.signer,
            r#"{"alg":"EdDSA","typ":"JWT"}"#,
            &format!(
                r#"{{"sub":"{}","aud":"{aud}","exp":{exp},"cap":{caps}}}"#,
                rig::IDENTITY
            ),
        );
        assert_eq!(w.post("/v3/cursor", Some(&token), &body).0, 401, "{name}");
    }
}

/// Criterion 8. A token holding two read grants runs the statement they cover and is refused on
/// everything else — a read of another table, a write of its own, and a transaction.
#[test]
fn a_narrow_token_runs_what_it_names_and_nothing_else() {
    let w = rig::world("cap-narrow");
    w.apply_schema();
    let narrow = w.token_with(&["ledger:read", "meta:read"]);

    let allowed = rig::cursor_body(None, "SELECT hash, bytes FROM ledger WHERE idx = ?1", &[Arg::Int(1)]);
    let (status, text) = w.post("/v3/cursor", Some(&narrow), &allowed);
    assert_eq!(status, 200, "a statement the token's own grants cover: {text}");

    for (sql, args, grant) in [
        (
            "SELECT body FROM payload WHERE bh = ?1",
            vec![Arg::Blob(vec![1u8; 32])],
            "payload:read",
        ),
        (
            "INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)",
            vec![Arg::Int(1), Arg::Blob(vec![2u8; 32]), Arg::Blob(b"x".to_vec())],
            "ledger:write",
        ),
        ("BEGIN IMMEDIATE", vec![], "tx"),
    ] {
        let body = rig::cursor_body(None, sql, &args);
        let (status, text) = w.post("/v3/cursor", Some(&narrow), &body);
        assert_eq!(status, 403, "{sql}");
        // The grant and nothing else: not the statement, not the table list, not the token.
        assert_eq!(text, format!("not permitted: {grant}"), "{sql}");
    }

    // The gate is whole-request: a batch whose second step is unpermitted does not run the first
    // step either, and the refusal is a status rather than a per-step error — so a pipeline is
    // never half-applied because of a permission.
    let two = r#"[{"type":"batch","batch":{"steps":[
         {"condition":null,"stmt":{"sql":"SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1","args":[],"want_rows":true}},
         {"condition":null,"stmt":{"sql":"SELECT body FROM payload WHERE bh = ?1","args":[{"type":"blob","base64":"AQ"}],"want_rows":true}}
       ],"replication_index":null}}]"#;
    let (status, text) = w.post(
        "/v3/pipeline",
        Some(&narrow),
        &format!(r#"{{"baton":null,"requests":{two}}}"#),
    );
    assert_eq!(status, 403, "a batch with one unpermitted step: {text}");
    assert_eq!(text, "not permitted: payload:read");
}

/// Criterion 9. Every statement the server will serve, with the grants it needs, written out.
///
/// The table is the point: a derivation nobody has read is a derivation nobody can trust, and a
/// future template that acquires `meta:write` because of a clause someone added to it has to
/// change this table to land. Both directions are checked — a statement missing from the table and
/// a table row naming a statement the server does not serve are both failures — and so is a
/// template that derives no grants at all, which would be a statement the gate cannot reason about.
#[test]
fn every_statement_the_server_serves_has_the_grants_this_table_names() {
    #[rustfmt::skip]
    const TABLE: &[(&str, &[&str])] = &[
        ("BEGIN IMMEDIATE", &["tx"]),
        ("COMMIT", &["tx"]),
        ("DELETE FROM blobs WHERE expires IS NOT NULL AND expires <= ?1", &["blobs:write"]),
        ("DELETE FROM counters WHERE minute = ?1", &["counters:write"]),
        ("DELETE FROM frozen WHERE id = ?1", &["frozen:write"]),
        ("DELETE FROM nonces WHERE expires <= ?1", &["nonces:write"]),
        ("DELETE FROM payload WHERE bh = ?1 AND hold = 0", &["payload:write"]),
        ("DELETE FROM payload WHERE hold = 0 AND expires IS NOT NULL AND expires <= ?1", &["payload:write"]),
        ("DELETE FROM queue WHERE channel = ?1 AND msg_id = ?2", &["queue:write"]),
        ("INSERT INTO counters(minute, code, caller, count) VALUES (?1, ?2, ?3, 1) ON CONFLICT(minute, code, caller) DO UPDATE SET count = count + 1 RETURNING count", &["counters:write"]),
        ("INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)", &["ledger:write"]),
        ("INSERT INTO meta(key, value) VALUES ('checkpoint', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value", &["meta:write"]),
        ("INSERT INTO payload(bh, body, class, expires) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(bh) DO UPDATE SET body = excluded.body, expires = CASE WHEN payload.expires IS NULL OR excluded.expires IS NULL THEN NULL WHEN excluded.expires > payload.expires THEN excluded.expires ELSE payload.expires END", &["payload:write"]),
        ("INSERT INTO registry_log(subject, idx, hash, bytes, prev) VALUES (?1, ?2, ?3, ?4, ?5)", &["registry_log:write"]),
        ("INSERT INTO steps(txn, step, sender, msg_id) VALUES (?1, ?2, ?3, ?4)", &["steps:write"]),
        ("INSERT OR IGNORE INTO blobs(hash, bytes, expires) VALUES (?1, ?2, ?3)", &["blobs:write"]),
        ("INSERT OR IGNORE INTO dead(channel, msg_id) VALUES (?1, ?2)", &["dead:write"]),
        ("INSERT OR IGNORE INTO frozen(id) VALUES (?1)", &["frozen:write"]),
        ("INSERT OR IGNORE INTO meta(key, value) VALUES ('nonce_epoch', ?1)", &["meta:write"]),
        ("INSERT OR IGNORE INTO nonces(sender, nonce, expires) VALUES (?1, ?2, ?3)", &["nonces:write"]),
        ("INSERT OR IGNORE INTO parties(txn, party, ord) VALUES (?1, ?2, ?3)", &["parties:write"]),
        ("INSERT OR IGNORE INTO queue(channel, msg_id, not_before) VALUES (?1, ?2, ?3)", &["queue:write"]),
        ("INSERT OR REPLACE INTO heads(txn, last_step, last_hash) VALUES (?1, ?2, ?3)", &["heads:write"]),
        ("INSERT OR REPLACE INTO registry_state(subject, bytes, derived) VALUES (?1, ?2, ?3)", &["registry_state:write"]),
        ("INSERT OR REPLACE INTO seqs(txn, sender, seq) VALUES (?1, ?2, ?3)", &["seqs:write"]),
        ("ROLLBACK", &["tx"]),
        ("SELECT 1 FROM frozen WHERE id = ?1", &["frozen:read"]),
        ("SELECT 1 FROM nonces WHERE sender = ?1 AND nonce = ?2", &["nonces:read"]),
        ("SELECT 1 FROM payload WHERE bh = ?1 AND hold = 0", &["payload:read"]),
        ("SELECT 1 FROM steps WHERE txn = ?1 AND step = ?2", &["steps:read"]),
        ("SELECT COALESCE(MAX(ord), -1) + 1 FROM parties WHERE txn = ?1", &["parties:read"]),
        ("SELECT COALESCE(SUM(CASE WHEN (claimant IS NULL OR lease_until <= ?2) AND not_before <= ?2 THEN 1 ELSE 0 END), 0), COALESCE(SUM(CASE WHEN claimant IS NOT NULL AND lease_until > ?2 THEN 1 ELSE 0 END), 0) FROM queue WHERE channel = ?1", &["queue:read"]),
        ("SELECT COUNT(*) FROM counters WHERE minute = ?1", &["counters:read"]),
        ("SELECT COUNT(*) FROM dead WHERE channel = ?1", &["dead:read"]),
        ("SELECT DISTINCT subject FROM registry_log ORDER BY subject", &["registry_log:read"]),
        ("SELECT bh FROM payload WHERE hold = 0 AND expires IS NOT NULL AND expires <= ?1", &["payload:read"]),
        ("SELECT body FROM payload WHERE bh = ?1", &["payload:read"]),
        ("SELECT bytes FROM blobs WHERE hash = ?1", &["blobs:read"]),
        ("SELECT bytes, derived FROM registry_state WHERE subject = ?1", &["registry_state:read"]),
        ("SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2", &["queue:read"]),
        ("SELECT hash FROM blobs WHERE expires IS NOT NULL AND expires <= ?1", &["blobs:read"]),
        ("SELECT hash, bytes FROM ledger WHERE idx = ?1", &["ledger:read"]),
        ("SELECT hash, bytes FROM registry_log WHERE subject = ?1 ORDER BY idx", &["registry_log:read"]),
        ("SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1", &["ledger:read"]),
        ("SELECT slot, epoch FROM fence WHERE id = 1", &["fence:read"]),
        ("SELECT flipback_used_at FROM fence WHERE id = 1 AND flipback_used_at IS NOT NULL", &["fence:read"]),
        ("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'fence'", &["sqlite_schema:read"]),
        ("SELECT idx, hash FROM registry_log WHERE subject = ?1 ORDER BY idx DESC LIMIT 1", &["registry_log:read"]),
        ("SELECT idx, hash, bytes FROM ledger WHERE idx >= ?1 AND idx < ?2 ORDER BY idx", &["ledger:read"]),
        ("SELECT last_step, last_hash FROM heads WHERE txn = ?1", &["heads:read"]),
        ("SELECT minute, code, caller, count FROM counters WHERE minute < ?1 ORDER BY minute, code, caller", &["counters:read"]),
        ("SELECT ord, msg_id, delivery, claimant IS NOT NULL FROM queue WHERE channel = ?1 AND (claimant IS NULL OR lease_until <= ?2) AND not_before <= ?2 ORDER BY ord LIMIT ?3", &["queue:read"]),
        ("SELECT party FROM parties WHERE txn = ?1 ORDER BY ord", &["parties:read"]),
        ("SELECT sender, msg_id FROM steps WHERE txn = ?1 AND step = ?2", &["steps:read"]),
        ("SELECT sender, seq FROM seqs WHERE txn = ?1 ORDER BY sender", &["seqs:read"]),
        ("SELECT seq FROM seqs WHERE txn = ?1 AND sender = ?2", &["seqs:read"]),
        ("SELECT value FROM meta WHERE key = 'checkpoint'", &["meta:read"]),
        ("SELECT value FROM meta WHERE key = 'nonce_epoch'", &["meta:read"]),
        ("UPDATE payload SET hold = ?2 WHERE bh = ?1", &["payload:write"]),
        ("UPDATE queue SET claimant = ?1, delivery = ?2, lease_until = ?3 WHERE ord = ?4", &["queue:write"]),
        ("UPDATE queue SET claimant = NULL, lease_until = 0, not_before = ?3 WHERE channel = ?1 AND msg_id = ?2", &["queue:write"]),
        ("CREATE TABLE IF NOT EXISTS queue ( ord INTEGER PRIMARY KEY AUTOINCREMENT, channel TEXT NOT NULL, msg_id BLOB NOT NULL, delivery INTEGER NOT NULL DEFAULT 0, claimant TEXT, lease_until INTEGER NOT NULL DEFAULT 0, not_before INTEGER NOT NULL, UNIQUE(channel, msg_id))", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS dead (channel TEXT NOT NULL, msg_id BLOB NOT NULL, PRIMARY KEY(channel, msg_id))", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS steps (txn BLOB NOT NULL, step INTEGER NOT NULL, sender TEXT NOT NULL, msg_id BLOB NOT NULL, PRIMARY KEY(txn, step))", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS heads (txn BLOB PRIMARY KEY, last_step INTEGER NOT NULL, last_hash BLOB)", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS seqs (txn BLOB NOT NULL, sender TEXT NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY(txn, sender))", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS parties (txn BLOB NOT NULL, party TEXT NOT NULL, ord INTEGER NOT NULL, PRIMARY KEY(txn, party))", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS nonces (sender TEXT NOT NULL, nonce BLOB NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(sender, nonce))", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value NOT NULL)", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS registry_log (subject TEXT NOT NULL, idx INTEGER NOT NULL, hash BLOB NOT NULL, bytes BLOB NOT NULL, prev BLOB, PRIMARY KEY(subject, idx))", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS registry_state (subject TEXT PRIMARY KEY, bytes BLOB NOT NULL, derived BLOB NOT NULL)", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS frozen (id TEXT PRIMARY KEY)", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS ledger (idx INTEGER PRIMARY KEY, hash BLOB NOT NULL, bytes BLOB NOT NULL)", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS payload (bh BLOB PRIMARY KEY, body BLOB NOT NULL, class TEXT NOT NULL, expires INTEGER, hold INTEGER NOT NULL DEFAULT 0)", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS blobs (hash BLOB PRIMARY KEY, bytes BLOB NOT NULL, expires INTEGER)", &["schema"]),
        ("CREATE TABLE IF NOT EXISTS counters (minute INTEGER NOT NULL, code TEXT NOT NULL, caller TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(minute, code, caller))", &["schema"]),
        // F4 schema B (§8.5): the side table, the v53 stamp, hold and the F4 dead-letter rule.
        ("CREATE TABLE IF NOT EXISTS queue_f4 (channel TEXT NOT NULL, msg_id BLOB NOT NULL, strikes INTEGER NOT NULL, ever_held INTEGER NOT NULL, dead_at INTEGER NOT NULL, PRIMARY KEY(channel, msg_id))", &["schema"]),
        ("DELETE FROM queue_f4 WHERE channel = ?1 AND msg_id = ?2", &["queue_f4:write"]),
        ("INSERT INTO queue_f4(channel, msg_id, strikes, ever_held, dead_at) VALUES (?1, ?2, 0, 0, ?3) ON CONFLICT(channel, msg_id) DO UPDATE SET strikes = 0 RETURNING ever_held", &["queue_f4:write"]),
        ("INSERT OR IGNORE INTO queue_f4(channel, msg_id, strikes, ever_held, dead_at) VALUES (?1, ?2, 0, 0, ?3)", &["queue_f4:write"]),
        ("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_v', 53)", &["meta:write"]),
        ("SELECT COUNT(*) FROM queue", &["queue:read"]),
        ("SELECT q.msg_id FROM queue q LEFT JOIN queue_f4 f ON f.channel = q.channel AND f.msg_id = q.msg_id WHERE q.channel = ?1 AND ((NOT (q.claimant IS NOT NULL AND q.lease_until > ?3) AND COALESCE(f.strikes, q.delivery) >= ?2) OR f.dead_at <= ?3) ORDER BY q.ord", &["queue:read", "queue_f4:read"]),
        ("SELECT value FROM meta WHERE key = 'schema_v'", &["meta:read"]),
        ("UPDATE queue SET lease_until = ?3 WHERE channel = ?1 AND msg_id = ?2", &["queue:write"]),
        ("UPDATE queue_f4 SET ever_held = 1 WHERE channel = ?1 AND msg_id = ?2", &["queue_f4:write"]),
        ("UPDATE queue_f4 SET strikes = strikes + 1 WHERE channel = ?1 AND msg_id = ?2", &["queue_f4:write"]),
        // Q3-23 tombstones (kingsguard's F23b): ack writes `acked`; every way into a queue reads
        // `acked` and `dead`.
        ("CREATE TABLE IF NOT EXISTS acked (channel TEXT NOT NULL, msg_id BLOB NOT NULL, PRIMARY KEY(channel, msg_id))", &["schema"]),
        ("CREATE INDEX IF NOT EXISTS queue_channel_ord ON queue(channel, ord)", &["schema"]),
        ("CREATE INDEX IF NOT EXISTS nonces_expires ON nonces(expires)", &["schema"]),
        ("INSERT OR IGNORE INTO acked(channel, msg_id) VALUES (?1, ?2)", &["acked:write"]),
        ("SELECT 1 FROM acked WHERE channel = ?1 AND msg_id = ?2", &["acked:read"]),
        ("SELECT 1 FROM dead WHERE channel = ?1 AND msg_id = ?2", &["dead:read"]),
        // A-167 quiesce: the slot row and the nonce journal live in `meta`.
        ("SELECT value FROM meta WHERE key = 'quiesce_row_' || ?1", &["meta:read"]),
        ("SELECT value FROM meta WHERE key = 'quiesce_journal_' || ?1", &["meta:read"]),
        ("INSERT INTO meta(key, value) VALUES ('quiesce_row_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", &["meta:write"]),
        ("INSERT INTO meta(key, value) VALUES ('quiesce_journal_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", &["meta:write"]),
        ("DELETE FROM meta WHERE key = 'quiesce_row_' || ?1", &["meta:write"]),
        // A-253 status rows
        ("SELECT value FROM meta WHERE key = 'status_row_' || ?1", &["meta:read"]),
        ("INSERT INTO meta(key, value) VALUES ('status_row_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", &["meta:write"]),
        ("SELECT key, value FROM meta WHERE key LIKE 'status_row_%' ORDER BY key", &["meta:read"]),
        // A-304 topic and cubby rows
        ("SELECT key, value FROM meta WHERE key IN ('topic_' || ?1, 'topic_' || ?2, 'topic_' || ?3, 'topic_' || ?4, 'topic_' || ?5, 'topic_' || ?6, 'topic_' || ?7, 'topic_' || ?8, 'topic_' || ?9, 'topic_' || ?10, 'topic_' || ?11, 'topic_' || ?12, 'topic_' || ?13, 'topic_' || ?14, 'topic_' || ?15, 'topic_' || ?16)", &["meta:read"]),
        ("INSERT INTO meta(key, value) VALUES ('topic_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", &["meta:write"]),
        ("DELETE FROM meta WHERE key IN ('topic_' || ?1, 'topic_' || ?2, 'topic_' || ?3, 'topic_' || ?4, 'topic_' || ?5, 'topic_' || ?6, 'topic_' || ?7, 'topic_' || ?8, 'topic_' || ?9, 'topic_' || ?10, 'topic_' || ?11, 'topic_' || ?12, 'topic_' || ?13, 'topic_' || ?14, 'topic_' || ?15, 'topic_' || ?16)", &["meta:write"]),
        ("SELECT value FROM meta WHERE key = 'audit_key_row_' || ?1", &["meta:read"]),
        ("INSERT OR IGNORE INTO meta(key, value) VALUES ('audit_key_row_' || ?1, ?2)", &["meta:write"]),
        ("INSERT INTO meta(key, value) VALUES ('audit_key_row_' || ?1, x'') ON CONFLICT(key) DO UPDATE SET value = excluded.value", &["meta:write"]),
        ("UPDATE fence SET prev = slot, slot = ?1, epoch = epoch + 1 WHERE id = 1 AND epoch = ?2 AND slot <> ?1", &["fence:write"]),
    ];

    let allowlist = Allowlist::new().expect("the allowlist builds");
    let derived = allowlist.derived();

    assert_eq!(
        derived.len(),
        plasma_core_store::sql::templates::WIRE.len() + plasma_core_store::sql::SCHEMA.len() + 1,
        "the allowlist serves the wire templates, the schema and the fence advance, and nothing else"
    );
    assert_eq!(
        derived.len(),
        TABLE.len(),
        "a statement was added or removed without this table"
    );

    for (sql, grants) in &derived {
        let expected = TABLE
            .iter()
            .find(|(s, _)| s == sql)
            .unwrap_or_else(|| panic!("no row in this table for {sql:?}"))
            .1;
        let actual: Vec<String> = grants.iter().map(|g| g.to_string()).collect();
        assert_eq!(actual, expected, "{sql:?}");
        assert!(!grants.is_empty(), "{sql:?} derives no grants");
    }
    for (sql, _) in TABLE {
        assert!(
            derived.iter().any(|(s, _)| s == sql),
            "this table names {sql:?}, which the server does not serve"
        );
    }

    // And the role `mint-token --caps bus` expands: every table read and written, plus the two
    // grants that are not about a table. It is broad because the bus is the whole protocol — which
    // is the measurement §6 of the design records, not a licence to widen it later.
    let tables = plasma_core_store::sql::SCHEMA
        .iter()
        .filter(|s| s.starts_with("CREATE TABLE"))
        .count();
    let role: Vec<String> = allowlist.bus_role().iter().map(|g| g.to_string()).collect();
    assert_eq!(
        role.len(),
        2 * tables + 5,
        "a read and a write per table (the indexes are not tables), tx, schema, fence:read, fence:write, \
         sqlite_schema:read"
    );
    assert!(role.contains(&"tx".to_string()) && role.contains(&"schema".to_string()));
    assert_eq!(
        role.iter().filter(|g| g.ends_with(":read")).count(),
        tables + 2,
        "the bus reads every table it has, plus fence and sqlite_schema (not in SCHEMA)"
    );
}

/// Criterion 12, the half a test can do without sending itself a signal: the reload itself.
///
/// What is left for the binary is that `SIGHUP` calls this and the pid does not change.
#[test]
fn a_reloaded_identities_file_closes_the_door_on_a_removed_identity() {
    let w = rig::world_on_disk("cap-reload");
    let path = w.identities_path.clone().expect("a file-backed world");
    let body = rig::cursor_body(None, "COMMIT", &[]);
    let (mine, theirs) = (w.token(), w.other_token());
    assert_eq!(w.post("/v3/cursor", Some(&mine), &body).0, 200, "before");
    assert_eq!(w.post("/v3/cursor", Some(&theirs), &body).0, 200, "before");

    // Revocation, as the runbook has it: remove the line, then reload.
    std::fs::write(&path, rig::identities_file(&[(rig::IDENTITY, &w.signer)])).expect("rewrite");
    assert_eq!(w.server.reload_identities().expect("the file parses"), 1);
    assert_eq!(
        w.post("/v3/cursor", Some(&mine), &body).0,
        200,
        "the identity that stayed"
    );
    assert_eq!(
        w.post("/v3/cursor", Some(&theirs), &body).0,
        401,
        "the identity that was removed"
    );
}

/// The other half of criterion 12: a file that does not parse leaves the old set standing, because
/// a typo in a config file must not be a way to take the door off its hinges.
#[test]
fn an_identities_file_that_does_not_parse_leaves_the_old_set_standing() {
    let w = rig::world_on_disk("cap-reload-broken");
    let path = w.identities_path.clone().expect("a file-backed world");
    let body = rig::cursor_body(None, "COMMIT", &[]);

    std::fs::write(&path, "bus-a not-hex-at-all\n").expect("rewrite");
    assert!(
        w.server.reload_identities().is_err(),
        "a key that is not a key is an error"
    );
    assert_eq!(w.server.identities(), 2, "both identities are still loaded");
    assert_eq!(w.post("/v3/cursor", Some(&w.token()), &body).0, 200);
    assert_eq!(w.post("/v3/cursor", Some(&w.other_token()), &body).0, 200);

    // An empty file is the same answer: `Keys::load` refuses a set with nobody in it, so the only
    // way to revoke the last identity is to stop the server.
    std::fs::write(&path, "# everyone is gone\n").expect("rewrite");
    assert!(w.server.reload_identities().is_err(), "no identities is an error");
    assert_eq!(w.server.identities(), 2);
}

/// Criterion 13, re-asserted for the paths this pass added: the 403 answer and the reload error.
///
/// `Keys` is checked here rather than through a log line because the server's log writer is
/// `log_request`, which never sees a token — the assertion that matters is that neither the body
/// the client gets nor the error a bad file produces carries one.
#[test]
fn no_refusal_carries_a_token_or_a_key() {
    let w = rig::world_on_disk("cap-no-secrets");
    w.apply_schema();
    let narrow = w.token_with(&["ledger:read"]);
    let body = rig::cursor_body(
        None,
        "SELECT body FROM payload WHERE bh = ?1",
        &[Arg::Blob(vec![3u8; 32])],
    );
    let (status, text) = w.post("/v3/cursor", Some(&narrow), &body);
    assert_eq!(status, 403);
    assert!(
        !text.contains(&narrow) && !text.contains("eyJ"),
        "the 403 body: {text:?}"
    );
    assert!(
        !text.contains("payload WHERE"),
        "the 403 body names a grant, not a statement: {text:?}"
    );

    let path = w.identities_path.clone().expect("a file-backed world");
    let key = hex::encode(w.signer.verifying_key().to_bytes());
    std::fs::write(&path, format!("bus-a {key}\nbus-a {key}\n")).expect("rewrite");
    let error = w
        .server
        .reload_identities()
        .expect_err("a duplicate identity is an error")
        .to_string();
    assert!(error.contains("a second key for identity bus-a"), "{error}");
    assert!(!error.contains(&key), "the error names the line, not the key: {error}");

    // And a `Keys` error on a file that was never loadable says the same.
    let missing = w.dir.join("not-here");
    // `Keys` deliberately has no `Debug`, so `expect_err` is not available here.
    let error = match Keys::load(&missing) {
        Ok(_) => panic!("there is no file at {}", missing.display()),
        Err(e) => e.to_string(),
    };
    assert!(error.contains("not-here"), "{error}");
}

/// A grant list is parsed the same way whether it comes from a token or from `--caps`, so the one
/// parser's refusals are worth naming once.
#[test]
fn a_grant_is_a_table_and_a_verb_or_one_of_two_words() {
    assert_eq!(Grant::parse("tx"), Some(Grant::Tx));
    assert_eq!(Grant::parse("schema"), Some(Grant::Schema));
    assert_eq!(Grant::parse("ledger:read"), Some(Grant::Read("ledger".into())));
    assert_eq!(Grant::parse("ledger:write"), Some(Grant::Write("ledger".into())));
    #[rustfmt::skip]
    let bad = ["", "*", "ledger:*", "ledger:", ":read", "LEDGER:read", "ledger:READ",
               "ledger:read:extra", "ledger read", "ledger;drop:read", "nonsense", "tx "];
    for bad in bad {
        assert_eq!(Grant::parse(bad), None, "{bad:?}");
    }
    // A grant naming a table the schema does not have parses, and grants nothing, because
    // verification is shape-only by decision: the alternative couples the token parser to the
    // schema, and a grant for a table that is added next week would then have to be re-minted.
    // `tx:read` is in here too — it is a read grant on a table called `tx`, not a malformed `tx`.
    assert_eq!(
        Grant::parse("not_a_table:read"),
        Some(Grant::Read("not_a_table".into()))
    );
    assert_eq!(Grant::parse("tx:read"), Some(Grant::Read("tx".into())));
}
