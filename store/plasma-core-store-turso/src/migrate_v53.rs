// SPDX-License-Identifier: AGPL-3.0-only

//! `migrate-queue-v53`: bring a v52 file to F4 schema B (protocol §8.5), or take it back.
//!
//! A v52 file has no `queue_f4` and no `meta.schema_v`, and [`crate::open_database`] refuses it.
//! This gives every inbox entry its side row, with `strikes = delivery` (the v52 count, so no
//! entry gains or loses a strike in the move), `ever_held = 0` and
//! `dead_at = max(now + dead_after, the envelope's deadline)`: the age bound starts at the
//! migration, so no mail that was alive under v52 is dead-lettered for its age the moment v53
//! serves it. Entries in other channels (held, watch) get no side row, as under `enqueue`.
//!
//! Run by an operator with the server stopped. Every mode works in **one** transaction:
//!
//! - [`V53Mode::Plan`] does the whole apply and rolls it back, so the counts are what an apply
//!   would write and nothing is written.
//! - [`V53Mode::Apply`] commits it and stamps `schema_v`. On a v53 file it finds nothing to write
//!   and changes nothing, which is what running it twice means.
//! - [`V53Mode::Rollback`] drops the side table and the stamp. It refuses while any entry has
//!   been held, because v52 counts strikes by `delivery` and a held entry would come back with
//!   the strikes its holds reset, unless `force_lose_holds` says the operator accepts that.
//!
//! The report is counts only: no channel names and no message ids leave the file.

use crate::{ANY_TABLE, Cipher, DbKey, StoreError, Tx, exec, int, one, open_engine, rows};
use std::path::Path;
use turso::Value;
use plasma_core_store::sql::{SCHEMA, SCHEMA_V};

/// Reads the §6 header deadline out of an envelope's bytes, `Ok(None)` for an envelope with none.
pub type DeadlineFn = dyn Fn(&[u8]) -> Result<Option<i64>, String>;

/// What the tool is asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V53Mode {
    Plan,
    Apply,
    Rollback { force_lose_holds: bool },
}

/// What a run found and did. Counts only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V53Report {
    /// `meta.schema_v` before the run; `None` is v52.
    pub from_v: Option<i64>,
    /// Inbox entries in the queue.
    pub inbox_entries: u64,
    /// Side rows written (plan: that an apply would write; rollback: dropped).
    pub side_rows: u64,
    /// Of those, the entries whose envelope was not in `blobs`, so `dead_at` is `now + dead_after`.
    pub no_envelope: u64,
    /// Side rows with `ever_held = 1` (rollback: holds lost when forced).
    pub held: u64,
    /// Inbox entries left without a side row after the run. Anything but 0 after an apply is a
    /// bug in this tool, and the apply is rolled back rather than committed.
    pub anomalies: u64,
    /// `true` when this run committed a change.
    pub changed: bool,
}

const META_V: &str = "SELECT value FROM meta WHERE key = ?1";
const MISSING: &str = "SELECT q.channel, q.msg_id, q.delivery, b.bytes FROM queue q LEFT JOIN queue_f4 f ON f.channel = q.channel AND f.msg_id = q.msg_id LEFT JOIN blobs b ON b.hash = q.msg_id WHERE q.channel LIKE 'inbox:%' AND f.msg_id IS NULL ORDER BY q.ord";

/// Migrate the file at `path`. `deadline_of` reads the §6 header deadline out of an envelope's
/// bytes (`Ok(None)` for an envelope with none); an envelope it cannot read fails the run, since
/// guessing its deadline could dead-letter mail its sender meant to live.
pub async fn migrate_queue_v53(
    path: &str,
    cipher: Cipher,
    key: &DbKey,
    now: i64,
    dead_after_s: i64,
    deadline_of: &DeadlineFn,
    mode: V53Mode,
) -> Result<V53Report, StoreError> {
    if !Path::new(path).exists() {
        return Err(StoreError::Unavailable(format!("{path}: no such file; check the path")));
    }
    let key_fp = key.fingerprint();
    let (_db, conn) = open_engine(path, cipher, key, &key_fp).await?;
    if rows(&conn, ANY_TABLE, vec![]).await?.is_empty() {
        return Err(StoreError::Unavailable(format!(
            "{path}: this database is empty; a server creates a v{SCHEMA_V} file by itself"
        )));
    }
    let found = crate::meta_text(&conn, "key_fp").await?;
    if found.as_deref() != Some(key_fp.as_str()) {
        return Err(StoreError::Unavailable(format!(
            "{path}: meta.key_fp is {found:?}, not this key's {key_fp}; run adopt-instance first"
        )));
    }

    let tx = Tx::begin(&conn).await?;
    let out = match mode {
        V53Mode::Rollback { force_lose_holds } => down(&conn, force_lose_holds).await,
        _ => up(&conn, now, dead_after_s, deadline_of).await,
    };
    match out {
        Ok(mut r) if mode != V53Mode::Plan && (r.changed || r.from_v.is_none()) => {
            tx.commit().await?;
            r.changed = true;
            Ok(r)
        }
        Ok(mut r) => {
            tx.rollback().await?;
            r.changed = false;
            Ok(r)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

async fn schema_v(conn: &turso::Connection) -> Result<Option<i64>, StoreError> {
    match one(conn, META_V, vec![Value::Text("schema_v".into())]).await? {
        Some(r) => Ok(Some(int(&r, 0)?)),
        None => Ok(None),
    }
}

async fn count(conn: &turso::Connection, sql: &str) -> Result<u64, StoreError> {
    let r = one(conn, sql, vec![])
        .await?
        .ok_or_else(|| StoreError::Unavailable("count".into()))?;
    Ok(int(&r, 0)? as u64)
}

async fn up(
    conn: &turso::Connection,
    now: i64,
    dead_after_s: i64,
    deadline_of: &DeadlineFn,
) -> Result<V53Report, StoreError> {
    let from_v = schema_v(conn).await?;
    if let Some(v) = from_v
        && v != SCHEMA_V
    {
        return Err(StoreError::Unavailable(format!(
            "schema_v {v}: this tool migrates v52 to v{SCHEMA_V} only"
        )));
    }
    for stmt in SCHEMA {
        exec(conn, stmt, vec![]).await?;
    }
    let mut r = V53Report {
        from_v,
        inbox_entries: count(conn, "SELECT COUNT(*) FROM queue WHERE channel LIKE 'inbox:%'").await?,
        ..Default::default()
    };
    let floor = now.saturating_add(dead_after_s);
    for row in rows(conn, MISSING, vec![]).await? {
        let delivery = int(&row, 2)?;
        let dead_at = match row.get(3) {
            Some(Value::Blob(b)) => {
                let d = deadline_of(b).map_err(|e| {
                    StoreError::Unavailable(format!("an inbox envelope does not parse ({e}); nothing written"))
                })?;
                floor.max(d.unwrap_or(i64::MIN))
            }
            _ => {
                r.no_envelope += 1;
                floor
            }
        };
        exec(
            conn,
            "INSERT OR IGNORE INTO queue_f4(channel, msg_id, strikes, ever_held, dead_at) VALUES (?1, ?2, ?3, 0, ?4)",
            vec![
                row[0].clone(),
                row[1].clone(),
                Value::Integer(delivery),
                Value::Integer(dead_at),
            ],
        )
        .await?;
        r.side_rows += 1;
    }
    exec(
        conn,
        "INSERT OR IGNORE INTO meta(key, value) VALUES (?1, ?2)",
        vec![Value::Text("schema_v".into()), Value::Integer(SCHEMA_V)],
    )
    .await?;
    r.held = count(conn, "SELECT COUNT(*) FROM queue_f4 WHERE ever_held = 1").await?;
    r.anomalies = rows(conn, MISSING, vec![]).await?.len() as u64;
    if r.anomalies != 0 {
        return Err(StoreError::Unavailable(format!(
            "{} inbox entries still have no side row after the fill; nothing written",
            r.anomalies
        )));
    }
    r.changed = r.side_rows > 0;
    Ok(r)
}

async fn down(conn: &turso::Connection, force_lose_holds: bool) -> Result<V53Report, StoreError> {
    let from_v = schema_v(conn).await?;
    if from_v != Some(SCHEMA_V) {
        return Err(StoreError::Unavailable(format!(
            "schema_v {from_v:?}: rollback takes a v{SCHEMA_V} file back to v52 and nothing else"
        )));
    }
    let held = count(conn, "SELECT COUNT(*) FROM queue_f4 WHERE ever_held = 1").await?;
    if held > 0 && !force_lose_holds {
        return Err(StoreError::Unavailable(format!(
            "{held} entries have been held; v52 would count their reset strikes again. \
             Pass --force-lose-holds to accept that"
        )));
    }
    // F23b tombstones: dropping a written one would let an acked id be enqueued again, and no
    // flag accepts that loss, so a rollback refuses while any exist (none do before F23b lands).
    let tombstones = count(conn, "SELECT COUNT(*) FROM acked").await?;
    if tombstones > 0 {
        return Err(StoreError::Unavailable(format!(
            "{tombstones} acked tombstones; v52 has no table for them and dropping them would \
             let acked mail be enqueued again"
        )));
    }
    let side_rows = count(conn, "SELECT COUNT(*) FROM queue_f4").await?;
    exec(conn, "DROP TABLE IF EXISTS acked", vec![]).await?;
    exec(conn, "DROP TABLE IF EXISTS queue_f4", vec![]).await?;
    exec(conn, "DELETE FROM meta WHERE key = 'schema_v'", vec![]).await?;
    Ok(V53Report {
        from_v,
        side_rows,
        held,
        changed: true,
        ..Default::default()
    })
}
