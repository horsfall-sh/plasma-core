// SPDX-License-Identifier: AGPL-3.0-only

//! The SQL a bus sends to a store, as a table — the allowlist the store server enforces.
//!
//! The server (`plasma-core-store-server`) accepts a statement only if its parsed form equals the
//! parsed form of one of these templates, or of one statement of [`SCHEMA`](super::SCHEMA). That is
//! a *positive* list of our own statements rather than a list of statement kinds, so anything new
//! — a new query, a new verb, a clause we have never sent — is refused until it is added here
//! (project decision, 2026-11-10). It fails closed on exactly the case a kind-based filter
//! would wave through.
//!
//! Comparison is on the parsed statement, never on the text, because the client between us and the
//! server reprints the SQL it is given: `COUNT(*)` arrives as `COUNT (*)`, `x'00ff'` as `X'00ff'`,
//! and every statement gains a trailing `;` (measured: `docs/design/store-server-l1.md` §3).
//!
//! `tests/sql_templates.rs` keeps this table honest: it re-scans the two backends for SQL string
//! literals and fails if one is missing here, or if an entry here has no caller left. A store
//! change that adds SQL therefore fails CI until this table is updated.

/// Statements a bus component issues **over the wire**, from `core/plasma-core-core/src/spin_store.rs`.
///
/// The schema's `CREATE TABLE IF NOT EXISTS …` statements are not listed: the Spin store applies
/// [`SCHEMA`](super::SCHEMA) statement by statement at open, and the server derives those from the
/// same constant.
pub const WIRE: &[&str] = &[
    "SELECT value FROM meta WHERE key = 'quiesce_row_' || ?1",
    "SELECT value FROM meta WHERE key = 'quiesce_journal_' || ?1",
    "INSERT INTO meta(key, value) VALUES ('quiesce_row_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    "INSERT INTO meta(key, value) VALUES ('quiesce_journal_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    "DELETE FROM meta WHERE key = 'quiesce_row_' || ?1",
    // A-253 status rows
    "SELECT value FROM meta WHERE key = 'status_row_' || ?1",
    "INSERT INTO meta(key, value) VALUES ('status_row_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    "SELECT key, value FROM meta WHERE key LIKE 'status_row_%' ORDER BY key",
    // A-304 topic and cubby rows; the list is one fixed width
    "SELECT key, value FROM meta WHERE key IN ('topic_' || ?1, 'topic_' || ?2, 'topic_' || ?3, 'topic_' || ?4, 'topic_' || ?5, 'topic_' || ?6, 'topic_' || ?7, 'topic_' || ?8, 'topic_' || ?9, 'topic_' || ?10, 'topic_' || ?11, 'topic_' || ?12, 'topic_' || ?13, 'topic_' || ?14, 'topic_' || ?15, 'topic_' || ?16)",
    "INSERT INTO meta(key, value) VALUES ('topic_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    "DELETE FROM meta WHERE key IN ('topic_' || ?1, 'topic_' || ?2, 'topic_' || ?3, 'topic_' || ?4, 'topic_' || ?5, 'topic_' || ?6, 'topic_' || ?7, 'topic_' || ?8, 'topic_' || ?9, 'topic_' || ?10, 'topic_' || ?11, 'topic_' || ?12, 'topic_' || ?13, 'topic_' || ?14, 'topic_' || ?15, 'topic_' || ?16)",
    // §6.4 key store (A-283); an empty value is the shred tombstone
    "SELECT value FROM meta WHERE key = 'audit_key_row_' || ?1",
    "INSERT OR IGNORE INTO meta(key, value) VALUES ('audit_key_row_' || ?1, ?2)",
    "INSERT INTO meta(key, value) VALUES ('audit_key_row_' || ?1, x'') ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    "BEGIN IMMEDIATE",
    "COMMIT",
    "DELETE FROM blobs WHERE expires IS NOT NULL AND expires <= ?1",
    "DELETE FROM counters WHERE minute = ?1",
    "DELETE FROM frozen WHERE id = ?1",
    "DELETE FROM nonces WHERE expires <= ?1",
    "DELETE FROM payload WHERE bh = ?1 AND hold = 0",
    "DELETE FROM payload WHERE hold = 0 AND expires IS NOT NULL AND expires <= ?1",
    "DELETE FROM queue WHERE channel = ?1 AND msg_id = ?2",
    "INSERT INTO counters(minute, code, caller, count) VALUES (?1, ?2, ?3, 1) ON CONFLICT(minute, code, caller) DO UPDATE SET count = count + 1 RETURNING count",
    "INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)",
    "INSERT INTO meta(key, value) VALUES ('checkpoint', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    "INSERT INTO payload(bh, body, class, expires) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(bh) DO UPDATE SET body = excluded.body, expires = CASE WHEN payload.expires IS NULL OR excluded.expires IS NULL THEN NULL WHEN excluded.expires > payload.expires THEN excluded.expires ELSE payload.expires END",
    "INSERT INTO registry_log(subject, idx, hash, bytes, prev) VALUES (?1, ?2, ?3, ?4, ?5)",
    "INSERT INTO steps(txn, step, sender, msg_id) VALUES (?1, ?2, ?3, ?4)",
    "INSERT OR IGNORE INTO acked(channel, msg_id) VALUES (?1, ?2)",
    "INSERT OR IGNORE INTO blobs(hash, bytes, expires) VALUES (?1, ?2, ?3)",
    "INSERT OR IGNORE INTO dead(channel, msg_id) VALUES (?1, ?2)",
    "INSERT OR IGNORE INTO frozen(id) VALUES (?1)",
    "INSERT OR IGNORE INTO meta(key, value) VALUES ('nonce_epoch', ?1)",
    "INSERT OR IGNORE INTO nonces(sender, nonce, expires) VALUES (?1, ?2, ?3)",
    "INSERT OR IGNORE INTO parties(txn, party, ord) VALUES (?1, ?2, ?3)",
    "INSERT OR IGNORE INTO queue(channel, msg_id, not_before) VALUES (?1, ?2, ?3)",
    "INSERT OR REPLACE INTO heads(txn, last_step, last_hash) VALUES (?1, ?2, ?3)",
    "INSERT OR REPLACE INTO registry_state(subject, bytes, derived) VALUES (?1, ?2, ?3)",
    "INSERT OR REPLACE INTO seqs(txn, sender, seq) VALUES (?1, ?2, ?3)",
    "ROLLBACK",
    "SELECT 1 FROM acked WHERE channel = ?1 AND msg_id = ?2",
    "SELECT 1 FROM dead WHERE channel = ?1 AND msg_id = ?2",
    "SELECT 1 FROM frozen WHERE id = ?1",
    "SELECT 1 FROM nonces WHERE sender = ?1 AND nonce = ?2",
    "SELECT 1 FROM payload WHERE bh = ?1 AND hold = 0",
    "SELECT 1 FROM steps WHERE txn = ?1 AND step = ?2",
    "SELECT COALESCE(MAX(ord), -1) + 1 FROM parties WHERE txn = ?1",
    "SELECT COALESCE(SUM(CASE WHEN (claimant IS NULL OR lease_until <= ?2) AND not_before <= ?2 THEN 1 ELSE 0 END), 0), COALESCE(SUM(CASE WHEN claimant IS NOT NULL AND lease_until > ?2 THEN 1 ELSE 0 END), 0) FROM queue WHERE channel = ?1",
    "SELECT COUNT(*) FROM counters WHERE minute = ?1",
    "SELECT COUNT(*) FROM dead WHERE channel = ?1",
    "SELECT DISTINCT subject FROM registry_log ORDER BY subject",
    "SELECT bh FROM payload WHERE hold = 0 AND expires IS NOT NULL AND expires <= ?1",
    "SELECT body FROM payload WHERE bh = ?1",
    "SELECT bytes FROM blobs WHERE hash = ?1",
    "SELECT bytes, derived FROM registry_state WHERE subject = ?1",
    "SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
    "SELECT hash FROM blobs WHERE expires IS NOT NULL AND expires <= ?1",
    "SELECT hash, bytes FROM ledger WHERE idx = ?1",
    "SELECT hash, bytes FROM registry_log WHERE subject = ?1 ORDER BY idx",
    "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1",
    "SELECT idx, hash FROM registry_log WHERE subject = ?1 ORDER BY idx DESC LIMIT 1",
    "SELECT idx, hash, bytes FROM ledger WHERE idx >= ?1 AND idx < ?2 ORDER BY idx",
    "SELECT last_step, last_hash FROM heads WHERE txn = ?1",
    "SELECT minute, code, caller, count FROM counters WHERE minute < ?1 ORDER BY minute, code, caller",
    "SELECT ord, msg_id, delivery, claimant IS NOT NULL FROM queue WHERE channel = ?1 AND (claimant IS NULL OR lease_until <= ?2) AND not_before <= ?2 ORDER BY ord LIMIT ?3",
    "SELECT party FROM parties WHERE txn = ?1 ORDER BY ord",
    "SELECT sender, msg_id FROM steps WHERE txn = ?1 AND step = ?2",
    "SELECT sender, seq FROM seqs WHERE txn = ?1 ORDER BY sender",
    "SELECT seq FROM seqs WHERE txn = ?1 AND sender = ?2",
    "SELECT value FROM meta WHERE key = 'checkpoint'",
    "SELECT value FROM meta WHERE key = 'nonce_epoch'",
    "UPDATE payload SET hold = ?2 WHERE bh = ?1",
    "UPDATE queue SET claimant = ?1, delivery = ?2, lease_until = ?3 WHERE ord = ?4",
    "UPDATE queue SET claimant = NULL, lease_until = 0, not_before = ?3 WHERE channel = ?1 AND msg_id = ?2",
    // F4 schema B (protocol §8.5): the side table and the v53 stamp
    "DELETE FROM queue_f4 WHERE channel = ?1 AND msg_id = ?2",
    "INSERT INTO queue_f4(channel, msg_id, strikes, ever_held, dead_at) VALUES (?1, ?2, 0, 0, ?3) ON CONFLICT(channel, msg_id) DO UPDATE SET strikes = 0 RETURNING ever_held",
    "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_v', 53)",
    "INSERT OR IGNORE INTO queue_f4(channel, msg_id, strikes, ever_held, dead_at) VALUES (?1, ?2, 0, 0, ?3)",
    "SELECT COUNT(*) FROM queue",
    "SELECT q.msg_id FROM queue q LEFT JOIN queue_f4 f ON f.channel = q.channel AND f.msg_id = q.msg_id WHERE q.channel = ?1 AND ((NOT (q.claimant IS NOT NULL AND q.lease_until > ?3) AND COALESCE(f.strikes, q.delivery) >= ?2) OR f.dead_at <= ?3) ORDER BY q.ord",
    "SELECT value FROM meta WHERE key = 'schema_v'",
    "UPDATE queue SET lease_until = ?3 WHERE channel = ?1 AND msg_id = ?2",
    "UPDATE queue_f4 SET ever_held = 1 WHERE channel = ?1 AND msg_id = ?2",
    "UPDATE queue_f4 SET strikes = strikes + 1 WHERE channel = ?1 AND msg_id = ?2",
    "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'fence'",
    "SELECT slot, epoch FROM fence WHERE id = 1",
    "SELECT flipback_used_at FROM fence WHERE id = 1 AND flipback_used_at IS NOT NULL",
];

/// Statements only an in-process backend issues: the pragmas a connection sets for itself, the
/// test-only wipes, the `Digest` queries the Turso backend uses for test vectors, and
/// the identity statements `open_database` runs at open (store review S7). The server allows none
/// of them.
///
/// The identity statements are `LOCAL` and not `WIRE` deliberately. `SELECT value FROM meta WHERE
/// key = ?1` and `INSERT OR IGNORE INTO meta(key, value) VALUES (?1, ?2)` take the row's key as a
/// *parameter*, so putting them on the wire would let any client read or write any `meta` row —
/// `instance` and `key_fp` among them. That is also why `WIRE` spells the two meta keys a bus may
/// read as literals (`'checkpoint'`, `'nonce_epoch'`) rather than parameterising them.
pub const LOCAL: &[&str] = &[
    // migrate-queue-v53 (F4 schema B), operator tool only
    "DELETE FROM meta WHERE key = 'schema_v'",
    "DROP TABLE IF EXISTS acked",
    "DROP TABLE IF EXISTS queue_f4",
    "INSERT OR IGNORE INTO queue_f4(channel, msg_id, strikes, ever_held, dead_at) VALUES (?1, ?2, ?3, 0, ?4)",
    "SELECT COUNT(*) FROM queue WHERE channel LIKE 'inbox:%'",
    "SELECT COUNT(*) FROM acked",
    "SELECT COUNT(*) FROM queue_f4",
    "SELECT COUNT(*) FROM queue_f4 WHERE ever_held = 1",
    "SELECT q.channel, q.msg_id, q.delivery, b.bytes FROM queue q LEFT JOIN queue_f4 f ON f.channel = q.channel AND f.msg_id = q.msg_id LEFT JOIN blobs b ON b.hash = q.msg_id WHERE q.channel LIKE 'inbox:%' AND f.msg_id IS NULL ORDER BY q.ord",
    "DELETE FROM nonces",
    "INSERT OR IGNORE INTO meta(key, value) VALUES (?1, ?2)",
    "INSERT OR REPLACE INTO meta(key, value) VALUES ('nonce_epoch', ?1)",
    "PRAGMA journal_mode=WAL",
    "PRAGMA synchronous=FULL",
    "PRAGMA temp_store=MEMORY",
    "SELECT channel, msg_id FROM dead ORDER BY channel, msg_id",
    "SELECT channel, msg_id, strikes, ever_held, dead_at FROM queue_f4 ORDER BY channel, msg_id",
    "SELECT channel, msg_id, delivery, claimant, lease_until, not_before FROM queue ORDER BY ord",
    "SELECT hash, bytes, expires FROM blobs ORDER BY hash",
    "SELECT key, value FROM meta ORDER BY key",
    "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' LIMIT 1",
    "SELECT sender, nonce, expires FROM nonces ORDER BY sender, nonce",
    "SELECT txn, last_step, last_hash FROM heads ORDER BY txn",
    "SELECT txn, party, ord FROM parties ORDER BY txn, ord",
    "SELECT txn, sender, seq FROM seqs ORDER BY txn, sender",
    "SELECT txn, step, sender, msg_id FROM steps ORDER BY txn, step",
    "SELECT value FROM meta WHERE key = ?1",
];
