// SPDX-License-Identifier: AGPL-3.0-only

//! The SQL every SQL-speaking store is built from: the schema, the space schema and the
//! statement templates. One copy, so the Turso backend, the Spin-hosted store in the bus core
//! and the store server's allowlist cannot drift apart. Moved here unchanged from the former
//! SQLite backend crate (A-137).

/// The schema, idempotent (`CREATE TABLE IF NOT EXISTS`), one statement per element.
///
/// A slice and not one semicolon-separated string on purpose (store review S22): every consumer
/// — the Spin-hosted backend, the Turso backend and the store server's
/// allowlist — iterates these statements, so none of them has to split SQL on `;`. A splitter is
/// wrong the moment a statement contains a semicolon of its own (a trigger body, a string
/// literal), and it would fail as a startup crash in three places at once.
pub const SCHEMA: &[&str] = &[
    concat!(
        "CREATE TABLE IF NOT EXISTS queue ( ",
        "ord INTEGER PRIMARY KEY AUTOINCREMENT, ",
        "channel TEXT NOT NULL, msg_id BLOB NOT NULL, ",
        "delivery INTEGER NOT NULL DEFAULT 0, claimant TEXT, ",
        "lease_until INTEGER NOT NULL DEFAULT 0, not_before INTEGER NOT NULL, ",
        "UNIQUE(channel, msg_id))",
    ),
    "CREATE TABLE IF NOT EXISTS dead (channel TEXT NOT NULL, msg_id BLOB NOT NULL, PRIMARY KEY(channel, msg_id))",
    "CREATE TABLE IF NOT EXISTS steps (txn BLOB NOT NULL, step INTEGER NOT NULL, sender TEXT NOT NULL, msg_id BLOB NOT NULL, PRIMARY KEY(txn, step))",
    "CREATE TABLE IF NOT EXISTS heads (txn BLOB PRIMARY KEY, last_step INTEGER NOT NULL, last_hash BLOB)",
    "CREATE TABLE IF NOT EXISTS seqs (txn BLOB NOT NULL, sender TEXT NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY(txn, sender))",
    "CREATE TABLE IF NOT EXISTS parties (txn BLOB NOT NULL, party TEXT NOT NULL, ord INTEGER NOT NULL, PRIMARY KEY(txn, party))",
    "CREATE TABLE IF NOT EXISTS nonces (sender TEXT NOT NULL, nonce BLOB NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(sender, nonce))",
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value NOT NULL)",
    "CREATE TABLE IF NOT EXISTS registry_log (subject TEXT NOT NULL, idx INTEGER NOT NULL, hash BLOB NOT NULL, bytes BLOB NOT NULL, prev BLOB, PRIMARY KEY(subject, idx))",
    "CREATE TABLE IF NOT EXISTS registry_state (subject TEXT PRIMARY KEY, bytes BLOB NOT NULL, derived BLOB NOT NULL)",
    "CREATE TABLE IF NOT EXISTS frozen (id TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS ledger (idx INTEGER PRIMARY KEY, hash BLOB NOT NULL, bytes BLOB NOT NULL)",
    "CREATE TABLE IF NOT EXISTS payload (bh BLOB PRIMARY KEY, body BLOB NOT NULL, class TEXT NOT NULL, expires INTEGER, hold INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS blobs (hash BLOB PRIMARY KEY, bytes BLOB NOT NULL, expires INTEGER)",
    "CREATE TABLE IF NOT EXISTS counters (minute INTEGER NOT NULL, code TEXT NOT NULL, caller TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(minute, code, caller))",
    // F4 (protocol §8.5), schema B: one side row per queue entry the bus put in an inbox with
    // `enqueue_until` or `transfer_until`. `strikes` counts claims since the last `hold`,
    // `ever_held` gates the first `hold`'s ledger write, `dead_at` is the dead-after bound.
    // A queue row with no side row reads as `strikes = delivery` and no age bound.
    "CREATE TABLE IF NOT EXISTS queue_f4 (channel TEXT NOT NULL, msg_id BLOB NOT NULL, strikes INTEGER NOT NULL, ever_held INTEGER NOT NULL, dead_at INTEGER NOT NULL, PRIMARY KEY(channel, msg_id))",
    // F23b (architect): a per-channel tombstone for an acked entry, so a re-enqueue of the same
    // `(channel, msg_id)` is a no-op (`dead` is the dead-letter's own tombstone). `ack` writes it;
    // `enqueue`, `enqueue_until` and a transfer's target check it and `dead` (Q3-23). No retention
    // rule yet, so it grows without bound (docs/decisions.md O24).
    "CREATE TABLE IF NOT EXISTS acked (channel TEXT NOT NULL, msg_id BLOB NOT NULL, PRIMARY KEY(channel, msg_id))",
    // Q3-21: the claim and stats reads walk one channel in `ord` order, and every nonce check
    // sweeps `expires <= now` first. Without these both are a scan plus a sort. Created on every
    // open, so an existing file gets them with no migration; a v52 rollback leaves them, harmlessly.
    "CREATE INDEX IF NOT EXISTS queue_channel_ord ON queue(channel, ord)",
    "CREATE INDEX IF NOT EXISTS nonces_expires ON nonces(expires)",
];

/// `meta.schema_v` of a store with the F4 side table (schema B). The Turso open path stamps it
/// on a fresh file and refuses an existing file without it; `migrate_queue_v53` (Turso) moves a
/// v52 file across. A file with no `schema_v` row is v52.
pub const SCHEMA_V: i64 = 53;

/// The `dead_at` a side row gets when it has no age bound: a `hold` of an entry that had no side
/// row (it was queued before v53, or by a path with no bound).
pub const NO_DEAD_AT: i64 = i64::MAX;

/// The space tables (spaces spec §5.2) and their insert-only triggers (§5.5), idempotent, one
/// statement per element. Apart from [`SCHEMA`] on purpose: the store server's allowlist chains
/// `SCHEMA` and must not accept these until the wire form of the space store lands. Applied after
/// `SCHEMA` (the triggers on `ledger` need the table).
///
/// The record tables — `space`, `space_log` and the `ledger` — are insert-only by trigger: an
/// `UPDATE` or a `DELETE` aborts with `insert_only`. `INSERT OR REPLACE` deletes the row it
/// collides with *without* firing a delete trigger (unless `recursive_triggers` is on, which is
/// per connection and so nothing the schema can rely on), so each of the three also has a
/// `BEFORE INSERT` trigger that refuses an insert colliding with a stored row: it runs before
/// conflict resolution and closes that way round. The derived tables (`space_memory`,
/// `space_head`, `space_party`, `space_cursor`) are rewritten by design; a shred deletes from
/// `space_body`, never from `space_log`.
pub const SPACE_SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS space (id BLOB PRIMARY KEY, name TEXT NOT NULL UNIQUE, class TEXT NOT NULL, record BLOB NOT NULL, ledger INTEGER NOT NULL, notice INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS space_party (space BLOB NOT NULL, who TEXT NOT NULL, rights INTEGER NOT NULL, gone INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(space, who))",
    "CREATE INDEX IF NOT EXISTS space_party_who ON space_party(who, space)",
    "CREATE TABLE IF NOT EXISTS space_log (space BLOB NOT NULL, lane INTEGER NOT NULL, n INTEGER NOT NULL, version BLOB NOT NULL, key TEXT, kind TEXT NOT NULL, author TEXT NOT NULL, header BLOB NOT NULL, ledger INTEGER NOT NULL, mid BLOB, len INTEGER NOT NULL, PRIMARY KEY(space, lane, n))",
    "CREATE UNIQUE INDEX IF NOT EXISTS space_log_version ON space_log(space, version)",
    "CREATE INDEX IF NOT EXISTS space_log_key ON space_log(space, key, n)",
    "CREATE TABLE IF NOT EXISTS space_body (space BLOB NOT NULL, lane INTEGER NOT NULL, n INTEGER NOT NULL, salt BLOB NOT NULL, body BLOB NOT NULL, PRIMARY KEY(space, lane, n))",
    "CREATE TABLE IF NOT EXISTS space_memory (space BLOB NOT NULL, key TEXT NOT NULL, n INTEGER NOT NULL, version BLOB NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(space, key))",
    "CREATE UNIQUE INDEX IF NOT EXISTS space_memory_n ON space_memory(space, n)",
    "CREATE TABLE IF NOT EXISTS space_head (space BLOB PRIMARY KEY, seq INTEGER NOT NULL, aseq INTEGER NOT NULL, closed INTEGER NOT NULL, ledger INTEGER NOT NULL)",
    // a sealed space's wrapped audit seed, apart from the bodies (R6.1); a shred deletes it
    "CREATE TABLE IF NOT EXISTS space_seed (space BLOB PRIMARY KEY, seed BLOB NOT NULL)",
    "CREATE TABLE IF NOT EXISTS space_cursor (space BLOB NOT NULL, reader TEXT NOT NULL, upto INTEGER NOT NULL, PRIMARY KEY(space, reader))",
    "CREATE TRIGGER IF NOT EXISTS space_log_no_update BEFORE UPDATE ON space_log BEGIN SELECT RAISE(ABORT, 'insert_only'); END",
    "CREATE TRIGGER IF NOT EXISTS space_log_no_delete BEFORE DELETE ON space_log BEGIN SELECT RAISE(ABORT, 'insert_only'); END",
    "CREATE TRIGGER IF NOT EXISTS space_log_no_replace BEFORE INSERT ON space_log WHEN EXISTS (SELECT 1 FROM space_log WHERE space = NEW.space AND ((lane = NEW.lane AND n = NEW.n) OR version = NEW.version)) BEGIN SELECT RAISE(ABORT, 'insert_only'); END",
    "CREATE TRIGGER IF NOT EXISTS space_no_update BEFORE UPDATE ON space BEGIN SELECT RAISE(ABORT, 'insert_only'); END",
    "CREATE TRIGGER IF NOT EXISTS space_no_delete BEFORE DELETE ON space BEGIN SELECT RAISE(ABORT, 'insert_only'); END",
    "CREATE TRIGGER IF NOT EXISTS space_no_replace BEFORE INSERT ON space WHEN EXISTS (SELECT 1 FROM space WHERE id = NEW.id OR name = NEW.name) BEGIN SELECT RAISE(ABORT, 'insert_only'); END",
    "CREATE TRIGGER IF NOT EXISTS ledger_no_update BEFORE UPDATE ON ledger BEGIN SELECT RAISE(ABORT, 'insert_only'); END",
    "CREATE TRIGGER IF NOT EXISTS ledger_no_delete BEFORE DELETE ON ledger BEGIN SELECT RAISE(ABORT, 'insert_only'); END",
    "CREATE TRIGGER IF NOT EXISTS ledger_no_replace BEFORE INSERT ON ledger WHEN EXISTS (SELECT 1 FROM ledger WHERE idx = NEW.idx) BEGIN SELECT RAISE(ABORT, 'insert_only'); END",
];

pub mod templates;

/// A-167 store fence: the one statement that moves the active writer slot, a compare-and-set on
/// the expected epoch. `?1` the new slot, `?2` the epoch expected. `fence` is the server's own
/// table, so it is not in `SCHEMA`.
pub const FENCE_ADVANCE: &str =
    "UPDATE fence SET prev = slot, slot = ?1, epoch = epoch + 1 WHERE id = 1 AND epoch = ?2 AND slot <> ?1";
