// SPDX-License-Identifier: AGPL-3.0-only

//! The six store traits over one encrypted Turso connection. The statements are the ones the
//! Spin-hosted backend issues; only the execution differs.

use crate::{Tx, bail, blob, digest_of, exec, h32, int, one, opt_blob, opt_text, rows, text};
use plasma_core_store::*;
use std::rc::Rc;
use turso::{Connection, Value};

pub struct TursoQueue(pub(crate) Rc<Connection>);
pub struct TursoBlob(pub(crate) Rc<Connection>);
pub struct TursoPayload(pub(crate) Rc<Connection>);
pub struct TursoLedger(pub(crate) Rc<Connection>);
pub struct TursoCounter(pub(crate) Rc<Connection>);
pub struct TursoRegistry(pub(crate) Rc<Connection>);

impl TursoQueue {
    /// Simulate losing the nonce set at `now` (a flush or a cold start without persistence):
    /// the epoch moves to `now`, so every nonce minted before it is refused (§7.2).
    pub async fn lose_nonces(&self, now: i64) -> Result<(), StoreError> {
        exec(&self.0, "DELETE FROM nonces", vec![]).await?;
        exec(
            &self.0,
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('nonce_epoch', ?1)",
            vec![Value::Integer(now)],
        )
        .await?;
        Ok(())
    }
}

/// Q3-23 (kingsguard's F23b): whether `msg_id` was acked or dead-lettered on `channel`, so it
/// must never queue there again.
async fn tombstoned(c: &Connection, channel: &str, msg_id: &MsgId) -> Result<bool, StoreError> {
    for sql in [
        "SELECT 1 FROM acked WHERE channel = ?1 AND msg_id = ?2",
        "SELECT 1 FROM dead WHERE channel = ?1 AND msg_id = ?2",
    ] {
        if one(c, sql, vec![Value::Text(channel.into()), Value::Blob(msg_id.to_vec())])
            .await?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

impl TursoQueue {
    /// The first `max` deliverable entries, claimed in one transaction: all of them, or only
    /// the ones named in `only`. The statements are the ones `claim` always issued.
    async fn claim_where(
        &mut self,
        channel: &str,
        claimant: &str,
        max: usize,
        only: Option<&[MsgId]>,
        now: i64,
        lease_s: i64,
    ) -> Result<Vec<Claimed>, StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let rs = match rows(
            &self.0,
            "SELECT ord, msg_id, delivery, claimant IS NOT NULL FROM queue
             WHERE channel = ?1 AND (claimant IS NULL OR lease_until <= ?2) AND not_before <= ?2
             ORDER BY ord LIMIT ?3",
            vec![
                Value::Text(channel.into()),
                Value::Integer(now),
                Value::Integer(max as i64),
            ],
        )
        .await
        {
            Ok(r) => r,
            Err(e) => bail!(tx, e),
        };
        let mut out = Vec::with_capacity(rs.len());
        for r in rs {
            let (ord, msg_id, delivery, was_claimed) = match (int(&r, 0), blob(&r, 1), int(&r, 2), int(&r, 3)) {
                (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d != 0),
                _ => bail!(tx, StoreError::Unavailable("claim row".into())),
            };
            let msg_id = match h32(msg_id) {
                Ok(m) => m,
                Err(e) => bail!(tx, e),
            };
            if only.is_some_and(|ids| !ids.contains(&msg_id)) {
                continue;
            }
            let delivery = (delivery + 1) as u32;
            if let Err(e) = exec(
                &self.0,
                "UPDATE queue SET claimant = ?1, delivery = ?2, lease_until = ?3 WHERE ord = ?4",
                vec![
                    Value::Text(claimant.into()),
                    Value::Integer(delivery as i64),
                    Value::Integer(now + lease_s),
                    Value::Integer(ord),
                ],
            )
            .await
            {
                bail!(tx, e);
            }
            // F4: a claim is a strike. No side row (queued before v53): nothing to bump, and the
            // entry reads as `strikes = delivery`, which this claim has just bumped.
            if let Err(e) = exec(
                &self.0,
                "UPDATE queue_f4 SET strikes = strikes + 1 WHERE channel = ?1 AND msg_id = ?2",
                vec![Value::Text(channel.into()), Value::Blob(msg_id.to_vec())],
            )
            .await
            {
                bail!(tx, e);
            }
            out.push(Claimed {
                msg_id,
                delivery,
                lease_until: now + lease_s,
                after_expiry: was_claimed,
            });
        }
        tx.commit().await?;
        Ok(out)
    }

    /// `transfer` and `transfer_until` in one transaction: the entry leaves every channel in
    /// `from` with its F4 side row, and when it was in `from[0]` it lands in `to` — with a fresh
    /// side row bounded by `dead_at` when there is one, as a plain queue row when there is not.
    /// An entry already in `to` is left as it is, side row and all.
    async fn move_entry(
        &mut self,
        from: &[&str],
        to: Option<&str>,
        msg_id: MsgId,
        now: i64,
        dead_at: Option<i64>,
    ) -> Result<bool, StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let mut was = false;
        for (n, f) in from.iter().enumerate() {
            if n == 0 {
                was = match one(
                    &self.0,
                    "SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
                    vec![Value::Text((*f).into()), Value::Blob(msg_id.to_vec())],
                )
                .await
                {
                    Ok(r) => r.is_some(),
                    Err(e) => bail!(tx, e),
                };
            }
            for sql in [
                "DELETE FROM queue WHERE channel = ?1 AND msg_id = ?2",
                "DELETE FROM queue_f4 WHERE channel = ?1 AND msg_id = ?2",
            ] {
                if let Err(e) = exec(
                    &self.0,
                    sql,
                    vec![Value::Text((*f).into()), Value::Blob(msg_id.to_vec())],
                )
                .await
                {
                    bail!(tx, e);
                }
            }
        }
        if let (true, Some(to)) = (was, to) {
            let there = match one(
                &self.0,
                "SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
                vec![Value::Text(to.into()), Value::Blob(msg_id.to_vec())],
            )
            .await
            {
                Ok(r) => r.is_some(),
                Err(e) => bail!(tx, e),
            };
            let dead = match tombstoned(&self.0, to, &msg_id).await {
                Ok(t) => t,
                Err(e) => bail!(tx, e),
            };
            if !there && !dead {
                if let Err(e) = exec(
                    &self.0,
                    "INSERT OR IGNORE INTO queue(channel, msg_id, not_before) VALUES (?1, ?2, ?3)",
                    vec![
                        Value::Text(to.into()),
                        Value::Blob(msg_id.to_vec()),
                        Value::Integer(now),
                    ],
                )
                .await
                {
                    bail!(tx, e);
                }
                if let Some(d) = dead_at
                    && let Err(e) = exec(
                        &self.0,
                        "INSERT OR IGNORE INTO queue_f4(channel, msg_id, strikes, ever_held, dead_at) VALUES (?1, ?2, 0, 0, ?3)",
                        vec![Value::Text(to.into()), Value::Blob(msg_id.to_vec()), Value::Integer(d)],
                    )
                    .await
                {
                    bail!(tx, e);
                }
            }
        }
        tx.commit().await?;
        Ok(was)
    }

    /// The entries `dead_letter` chose, moved to `dead` with their side rows.
    async fn bury(&mut self, channel: &str, sql: &str, params: Vec<Value>) -> Result<Vec<MsgId>, StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let rs = match rows(&self.0, sql, params).await {
            Ok(r) => r,
            Err(e) => bail!(tx, e),
        };
        let mut ids = Vec::new();
        for r in rs {
            let id = match blob(&r, 0) {
                Ok(b) => b,
                Err(e) => bail!(tx, e),
            };
            for sql in [
                "INSERT OR IGNORE INTO dead(channel, msg_id) VALUES (?1, ?2)",
                "DELETE FROM queue WHERE channel = ?1 AND msg_id = ?2",
                "DELETE FROM queue_f4 WHERE channel = ?1 AND msg_id = ?2",
            ] {
                if let Err(e) = exec(&self.0, sql, vec![Value::Text(channel.into()), Value::Blob(id.clone())]).await {
                    bail!(tx, e);
                }
            }
            ids.push(match h32(id) {
                Ok(m) => m,
                Err(e) => bail!(tx, e),
            });
        }
        tx.commit().await?;
        Ok(ids)
    }
}

/// A-304: the topic slots one statement names. The store server matches a statement whole, so the
/// list has one width and a shorter one repeats its last slot ([`topic_names`]).
const TOPIC_SLOTS: usize = 16;
const TOPIC_READ: &str = "SELECT key, value FROM meta WHERE key IN ('topic_' || ?1, 'topic_' || ?2, 'topic_' || ?3, 'topic_' || ?4, 'topic_' || ?5, 'topic_' || ?6, 'topic_' || ?7, 'topic_' || ?8, 'topic_' || ?9, 'topic_' || ?10, 'topic_' || ?11, 'topic_' || ?12, 'topic_' || ?13, 'topic_' || ?14, 'topic_' || ?15, 'topic_' || ?16)";
const TOPIC_DELETE: &str = "DELETE FROM meta WHERE key IN ('topic_' || ?1, 'topic_' || ?2, 'topic_' || ?3, 'topic_' || ?4, 'topic_' || ?5, 'topic_' || ?6, 'topic_' || ?7, 'topic_' || ?8, 'topic_' || ?9, 'topic_' || ?10, 'topic_' || ?11, 'topic_' || ?12, 'topic_' || ?13, 'topic_' || ?14, 'topic_' || ?15, 'topic_' || ?16)";

/// A-304: the [`TOPIC_SLOTS`] parameters of a chunk of at most that many slots.
fn topic_names(part: &[String]) -> Vec<Value> {
    let last = part.last().into_iter().cycle();
    part.iter()
        .chain(last)
        .take(TOPIC_SLOTS)
        .map(|s| Value::Text(s.clone()))
        .collect()
}

/// A-304: the topic rows of `slots`, in that order.
async fn topic_read(c: &Connection, slots: &[String]) -> Result<Vec<Option<Vec<u8>>>, StoreError> {
    let mut found = std::collections::BTreeMap::new();
    for part in slots.chunks(TOPIC_SLOTS) {
        for r in rows(c, TOPIC_READ, topic_names(part)).await? {
            found.insert(text(&r, 0)?, blob(&r, 1)?);
        }
    }
    Ok(slots
        .iter()
        .map(|s| found.get(&format!("topic_{s}")).cloned())
        .collect())
}

impl QueueStore for TursoQueue {
    async fn topic_rows(&self, slots: &[String]) -> Result<Vec<Option<Vec<u8>>>, StoreError> {
        topic_read(&self.0, slots).await
    }

    async fn topic_apply(&mut self, slots: &[String], decide: &mut TopicDecide<'_>) -> Result<(), StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let done = async {
            let read = topic_read(&self.0, slots).await?;
            let mut gone = Vec::new();
            for (slot, row) in decide(&read) {
                let Some(b) = row else {
                    gone.push(slot);
                    continue;
                };
                exec(
                    &self.0,
                    "INSERT INTO meta(key, value) VALUES ('topic_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    vec![Value::Text(slot), Value::Blob(b)],
                )
                .await?;
            }
            for part in gone.chunks(TOPIC_SLOTS) {
                exec(&self.0, TOPIC_DELETE, topic_names(part)).await?;
            }
            Ok::<(), StoreError>(())
        }
        .await;
        match done {
            Ok(()) => tx.commit().await,
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    async fn status_apply(&mut self, agent: &str, decide: &mut StatusDecide<'_>) -> Result<(), StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let done = async {
            let row = one(
                &self.0,
                "SELECT value FROM meta WHERE key = 'status_row_' || ?1",
                vec![Value::Text(agent.into())],
            )
            .await?
            .map(|r| blob(&r, 0))
            .transpose()?;
            if let Some(b) = decide(row.as_deref()) {
                exec(
                    &self.0,
                    "INSERT INTO meta(key, value) VALUES ('status_row_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    vec![Value::Text(agent.into()), Value::Blob(b)],
                )
                .await?;
            }
            Ok::<(), StoreError>(())
        }
        .await;
        match done {
            Ok(()) => tx.commit().await,
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    async fn status_rows(&self) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let rs = rows(
            &self.0,
            "SELECT key, value FROM meta WHERE key LIKE 'status_row_%' ORDER BY key",
            vec![],
        )
        .await?;
        let mut out = Vec::new();
        for r in rs {
            let k = text(&r, 0)?;
            if let Some(a) = k.strip_prefix("status_row_") {
                out.push((a.to_owned(), blob(&r, 1)?));
            }
        }
        Ok(out)
    }

    async fn quiesce_row(&self, slot: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let r = one(
            &self.0,
            "SELECT value FROM meta WHERE key = 'quiesce_row_' || ?1",
            vec![Value::Text(slot.into())],
        )
        .await?;
        r.map(|r| blob(&r, 0)).transpose()
    }

    async fn quiesce_apply(&mut self, slot: &str, key: &str, decide: &mut QuiesceDecide<'_>) -> Result<(), StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let done = async {
            let row = self.quiesce_row(slot).await?;
            let journal = one(
                &self.0,
                "SELECT value FROM meta WHERE key = 'quiesce_journal_' || ?1",
                vec![Value::Text(key.into())],
            )
            .await?
            .map(|r| blob(&r, 0))
            .transpose()?;
            let w = decide(row.as_deref(), journal.as_deref());
            match w.row {
                RowWrite::Keep => {}
                RowWrite::Put(b) => {
                    exec(
                        &self.0,
                        "INSERT INTO meta(key, value) VALUES ('quiesce_row_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        vec![Value::Text(slot.into()), Value::Blob(b)],
                    )
                    .await?;
                }
                RowWrite::Delete => {
                    exec(
                        &self.0,
                        "DELETE FROM meta WHERE key = 'quiesce_row_' || ?1",
                        vec![Value::Text(slot.into())],
                    )
                    .await?;
                }
            }
            if let Some(b) = w.journal {
                exec(
                    &self.0,
                    "INSERT INTO meta(key, value) VALUES ('quiesce_journal_' || ?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    vec![Value::Text(key.into()), Value::Blob(b)],
                )
                .await?;
            }
            Ok::<(), StoreError>(())
        }
        .await;
        match done {
            Ok(()) => tx.commit().await,
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    async fn enqueue(&mut self, channel: &str, msg_id: MsgId, now: i64) -> Result<(), StoreError> {
        let tx = Tx::begin(&self.0).await?;
        match tombstoned(&self.0, channel, &msg_id).await {
            Ok(true) => {}
            Ok(false) => {
                if let Err(e) = exec(
                    &self.0,
                    "INSERT OR IGNORE INTO queue(channel, msg_id, not_before) VALUES (?1, ?2, ?3)",
                    vec![
                        Value::Text(channel.into()),
                        Value::Blob(msg_id.to_vec()),
                        Value::Integer(now),
                    ],
                )
                .await
                {
                    bail!(tx, e);
                }
            }
            Err(e) => bail!(tx, e),
        }
        tx.commit().await
    }

    async fn enqueue_until(&mut self, channel: &str, msg_id: MsgId, now: i64, dead_at: i64) -> Result<(), StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let there = match one(
            &self.0,
            "SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
            vec![Value::Text(channel.into()), Value::Blob(msg_id.to_vec())],
        )
        .await
        {
            Ok(r) => r.is_some(),
            Err(e) => bail!(tx, e),
        };
        let dead = match tombstoned(&self.0, channel, &msg_id).await {
            Ok(t) => t,
            Err(e) => bail!(tx, e),
        };
        // Queued already, or tombstoned: changes nothing, side row included, as `enqueue`.
        if !there && !dead {
            if let Err(e) = exec(
                &self.0,
                "INSERT OR IGNORE INTO queue(channel, msg_id, not_before) VALUES (?1, ?2, ?3)",
                vec![
                    Value::Text(channel.into()),
                    Value::Blob(msg_id.to_vec()),
                    Value::Integer(now),
                ],
            )
            .await
            {
                bail!(tx, e);
            }
            if let Err(e) = exec(
                &self.0,
                "INSERT OR IGNORE INTO queue_f4(channel, msg_id, strikes, ever_held, dead_at) VALUES (?1, ?2, 0, 0, ?3)",
                vec![
                    Value::Text(channel.into()),
                    Value::Blob(msg_id.to_vec()),
                    Value::Integer(dead_at),
                ],
            )
            .await
            {
                bail!(tx, e);
            }
        }
        tx.commit().await
    }

    async fn claim(
        &mut self,
        channel: &str,
        claimant: &str,
        max: usize,
        now: i64,
        lease_s: i64,
    ) -> Result<Vec<Claimed>, StoreError> {
        self.claim_where(channel, claimant, max, None, now, lease_s).await
    }

    async fn peek(&self, channel: &str, max: usize, now: i64) -> Result<Vec<MsgId>, StoreError> {
        let rs = rows(
            &self.0,
            "SELECT ord, msg_id, delivery, claimant IS NOT NULL FROM queue
             WHERE channel = ?1 AND (claimant IS NULL OR lease_until <= ?2) AND not_before <= ?2
             ORDER BY ord LIMIT ?3",
            vec![
                Value::Text(channel.into()),
                Value::Integer(now),
                Value::Integer(max as i64),
            ],
        )
        .await?;
        rs.iter().map(|r| blob(r, 1).and_then(h32)).collect()
    }

    async fn claim_ids(
        &mut self,
        channel: &str,
        claimant: &str,
        ids: &[MsgId],
        now: i64,
        lease_s: i64,
    ) -> Result<Vec<Claimed>, StoreError> {
        self.claim_where(channel, claimant, ids.len(), Some(ids), now, lease_s)
            .await
    }

    async fn ack(&mut self, channel: &str, claimant: &str, msg_id: MsgId, delivery: u32) -> Result<(), StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let row = match one(
            &self.0,
            "SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
            vec![Value::Text(channel.into()), Value::Blob(msg_id.to_vec())],
        )
        .await
        {
            Ok(r) => r,
            Err(e) => bail!(tx, e),
        };
        let Some(r) = row else {
            bail!(tx, StoreError::UnknownMsg)
        };
        if opt_text(&r, 0).as_deref() != Some(claimant) {
            bail!(tx, StoreError::NotHolder);
        }
        if int(&r, 1).unwrap_or(-1) != delivery as i64 {
            bail!(tx, StoreError::StaleDelivery);
        }
        for sql in [
            "DELETE FROM queue WHERE channel = ?1 AND msg_id = ?2",
            "DELETE FROM queue_f4 WHERE channel = ?1 AND msg_id = ?2",
            "INSERT OR IGNORE INTO acked(channel, msg_id) VALUES (?1, ?2)",
        ] {
            if let Err(e) = exec(
                &self.0,
                sql,
                vec![Value::Text(channel.into()), Value::Blob(msg_id.to_vec())],
            )
            .await
            {
                bail!(tx, e);
            }
        }
        tx.commit().await
    }

    async fn hold(
        &mut self,
        channel: &str,
        claimant: &str,
        msg_id: MsgId,
        delivery: u32,
        now: i64,
        lease_s: i64,
    ) -> Result<Held, StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let row = match one(
            &self.0,
            "SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
            vec![Value::Text(channel.into()), Value::Blob(msg_id.to_vec())],
        )
        .await
        {
            Ok(r) => r,
            Err(e) => bail!(tx, e),
        };
        let Some(r) = row else {
            bail!(tx, StoreError::UnknownMsg)
        };
        if opt_text(&r, 0).as_deref() != Some(claimant) {
            bail!(tx, StoreError::NotHolder);
        }
        if int(&r, 1).unwrap_or(-1) != delivery as i64 {
            bail!(tx, StoreError::StaleDelivery);
        }
        let lease_until = now + lease_s;
        if let Err(e) = exec(
            &self.0,
            "UPDATE queue SET lease_until = ?3 WHERE channel = ?1 AND msg_id = ?2",
            vec![
                Value::Text(channel.into()),
                Value::Blob(msg_id.to_vec()),
                Value::Integer(lease_until),
            ],
        )
        .await
        {
            bail!(tx, e);
        }
        // An entry with no side row (queued before v53) gets one here, with no age bound.
        let ever_held = match one(
            &self.0,
            "INSERT INTO queue_f4(channel, msg_id, strikes, ever_held, dead_at) VALUES (?1, ?2, 0, 0, ?3) ON CONFLICT(channel, msg_id) DO UPDATE SET strikes = 0 RETURNING ever_held",
            vec![
                Value::Text(channel.into()),
                Value::Blob(msg_id.to_vec()),
                Value::Integer(plasma_core_store::sql::NO_DEAD_AT),
            ],
        )
        .await
        {
            Ok(Some(r)) => match int(&r, 0) {
                Ok(v) => v,
                Err(e) => bail!(tx, e),
            },
            Ok(None) => bail!(tx, StoreError::Unavailable("hold: no side row returned".into())),
            Err(e) => bail!(tx, e),
        };
        tx.commit().await?;
        Ok(Held {
            lease_until,
            first: ever_held == 0,
        })
    }

    async fn mark_held(&mut self, channel: &str, msg_id: MsgId) -> Result<(), StoreError> {
        // An entry that is gone has no side row, so this is the no-op `Ok` the trait asks for.
        exec(
            &self.0,
            "UPDATE queue_f4 SET ever_held = 1 WHERE channel = ?1 AND msg_id = ?2",
            vec![Value::Text(channel.into()), Value::Blob(msg_id.to_vec())],
        )
        .await
        .map(|_| ())
    }

    async fn nack(
        &mut self,
        channel: &str,
        claimant: &str,
        msg_id: MsgId,
        delivery: u32,
        not_before: i64,
    ) -> Result<(), StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let row = match one(
            &self.0,
            "SELECT claimant, delivery FROM queue WHERE channel = ?1 AND msg_id = ?2",
            vec![Value::Text(channel.into()), Value::Blob(msg_id.to_vec())],
        )
        .await
        {
            Ok(r) => r,
            Err(e) => bail!(tx, e),
        };
        let Some(r) = row else {
            bail!(tx, StoreError::UnknownMsg)
        };
        if opt_text(&r, 0).as_deref() != Some(claimant) {
            bail!(tx, StoreError::NotHolder);
        }
        if int(&r, 1).unwrap_or(-1) != delivery as i64 {
            bail!(tx, StoreError::StaleDelivery);
        }
        if let Err(e) = exec(
            &self.0,
            "UPDATE queue SET claimant = NULL, lease_until = 0, not_before = ?3 WHERE channel = ?1 AND msg_id = ?2",
            vec![
                Value::Text(channel.into()),
                Value::Blob(msg_id.to_vec()),
                Value::Integer(not_before),
            ],
        )
        .await
        {
            bail!(tx, e);
        }
        tx.commit().await
    }

    async fn transfer(&mut self, from: &[&str], to: Option<&str>, msg_id: MsgId, now: i64) -> Result<bool, StoreError> {
        self.move_entry(from, to, msg_id, now, None).await
    }

    async fn transfer_until(
        &mut self,
        from: &[&str],
        to: Option<&str>,
        msg_id: MsgId,
        now: i64,
        dead_at: i64,
    ) -> Result<bool, StoreError> {
        self.move_entry(from, to, msg_id, now, Some(dead_at)).await
    }

    async fn dead_letter(&mut self, channel: &str, max_deliveries: u32, now: i64) -> Result<Vec<MsgId>, StoreError> {
        // F4: an entry not under a live lease with `strikes >= max`, or one past its `dead_at`.
        // No side row reads as `strikes = delivery` and no age bound (`f.dead_at` is NULL).
        self.bury(
            channel,
            "SELECT q.msg_id FROM queue q LEFT JOIN queue_f4 f ON f.channel = q.channel AND f.msg_id = q.msg_id
             WHERE q.channel = ?1 AND ((NOT (q.claimant IS NOT NULL AND q.lease_until > ?3)
             AND COALESCE(f.strikes, q.delivery) >= ?2) OR f.dead_at <= ?3) ORDER BY q.ord",
            vec![
                Value::Text(channel.into()),
                Value::Integer(max_deliveries as i64),
                Value::Integer(now),
            ],
        )
        .await
    }

    async fn stats(&self, channel: &str, now: i64) -> Result<ChannelStats, StoreError> {
        let r = one(
            &self.0,
            "SELECT
               COALESCE(SUM(CASE WHEN (claimant IS NULL OR lease_until <= ?2) AND not_before <= ?2 THEN 1 ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN claimant IS NOT NULL AND lease_until > ?2 THEN 1 ELSE 0 END), 0)
             FROM queue WHERE channel = ?1",
            vec![Value::Text(channel.into()), Value::Integer(now)],
        )
        .await?
        .ok_or_else(|| StoreError::Unavailable("stats".into()))?;
        let d = one(
            &self.0,
            "SELECT COUNT(*) FROM dead WHERE channel = ?1",
            vec![Value::Text(channel.into())],
        )
        .await?
        .ok_or_else(|| StoreError::Unavailable("stats".into()))?;
        Ok(ChannelStats {
            deliverable: int(&r, 0)? as u64,
            in_flight: int(&r, 1)? as u64,
            dead: int(&d, 0)? as u64,
        })
    }

    async fn record_step(&mut self, txn: &[u8; 16], rec: &StepRecord) -> Result<(), StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let t = Value::Blob(txn.to_vec());
        match one(
            &self.0,
            "SELECT 1 FROM steps WHERE txn = ?1 AND step = ?2",
            vec![t.clone(), Value::Integer(rec.step as i64)],
        )
        .await
        {
            Ok(Some(_)) => bail!(tx, StoreError::StepTaken),
            Ok(None) => {}
            Err(e) => bail!(tx, e),
        }
        let head = match one(
            &self.0,
            "SELECT last_step, last_hash FROM heads WHERE txn = ?1",
            vec![t.clone()],
        )
        .await
        {
            Ok(h) => h,
            Err(e) => bail!(tx, e),
        };
        let (last_step, last_hash) = match &head {
            Some(r) => (int(r, 0).unwrap_or(0), opt_blob(r, 1)),
            None => (0, None),
        };
        if rec.step as i64 != last_step + 1 {
            bail!(tx, StoreError::BadStep);
        }
        if rec.prev.map(|p| p.to_vec()) != last_hash {
            bail!(tx, StoreError::BadPrev);
        }
        let last_seq = match one(
            &self.0,
            "SELECT seq FROM seqs WHERE txn = ?1 AND sender = ?2",
            vec![t.clone(), Value::Text(rec.sender.clone())],
        )
        .await
        {
            Ok(Some(r)) => int(&r, 0).unwrap_or(0),
            Ok(None) => 0,
            Err(e) => bail!(tx, e),
        };
        if rec.seq as i64 != last_seq + 1 {
            bail!(tx, StoreError::SeqGap);
        }
        let writes: Vec<(&str, Vec<Value>)> = vec![
            (
                "INSERT INTO steps(txn, step, sender, msg_id) VALUES (?1, ?2, ?3, ?4)",
                vec![
                    t.clone(),
                    Value::Integer(rec.step as i64),
                    Value::Text(rec.sender.clone()),
                    Value::Blob(rec.msg_id.to_vec()),
                ],
            ),
            (
                "INSERT OR REPLACE INTO heads(txn, last_step, last_hash) VALUES (?1, ?2, ?3)",
                vec![
                    t.clone(),
                    Value::Integer(rec.step as i64),
                    Value::Blob(rec.msg_id.to_vec()),
                ],
            ),
            (
                "INSERT OR REPLACE INTO seqs(txn, sender, seq) VALUES (?1, ?2, ?3)",
                vec![
                    t.clone(),
                    Value::Text(rec.sender.clone()),
                    Value::Integer(rec.seq as i64),
                ],
            ),
        ];
        for (sql, p) in writes {
            if let Err(e) = exec(&self.0, sql, p).await {
                bail!(tx, e);
            }
        }
        let mut next_ord = match one(
            &self.0,
            "SELECT COALESCE(MAX(ord), -1) + 1 FROM parties WHERE txn = ?1",
            vec![t.clone()],
        )
        .await
        {
            Ok(Some(r)) => int(&r, 0).unwrap_or(0),
            Ok(None) => 0,
            Err(e) => bail!(tx, e),
        };
        for p in [Some(rec.sender.as_str()), rec.rcp_party.as_deref()]
            .into_iter()
            .flatten()
        {
            match exec(
                &self.0,
                "INSERT OR IGNORE INTO parties(txn, party, ord) VALUES (?1, ?2, ?3)",
                vec![t.clone(), Value::Text(p.into()), Value::Integer(next_ord)],
            )
            .await
            {
                Ok(1) => next_ord += 1,
                Ok(_) => {}
                Err(e) => bail!(tx, e),
            }
        }
        tx.commit().await
    }

    async fn txn_head(&self, txn: &[u8; 16]) -> Result<TxnHead, StoreError> {
        let t = Value::Blob(txn.to_vec());
        let Some(h) = one(
            &self.0,
            "SELECT last_step, last_hash FROM heads WHERE txn = ?1",
            vec![t.clone()],
        )
        .await?
        else {
            return Ok(TxnHead::default());
        };
        let seqs = rows(
            &self.0,
            "SELECT sender, seq FROM seqs WHERE txn = ?1 ORDER BY sender",
            vec![t.clone()],
        )
        .await?
        .iter()
        .map(|r| Ok((text(r, 0)?, int(r, 1)? as u64)))
        .collect::<Result<Vec<_>, StoreError>>()?;
        let parties = rows(
            &self.0,
            "SELECT party FROM parties WHERE txn = ?1 ORDER BY ord",
            vec![t],
        )
        .await?
        .iter()
        .map(|r| text(r, 0))
        .collect::<Result<Vec<_>, StoreError>>()?;
        Ok(TxnHead {
            last_step: int(&h, 0)? as u64,
            last_step_hash: opt_blob(&h, 1).map(h32).transpose()?,
            last_seq_by_sender: seqs,
            parties,
        })
    }

    async fn step_at(&self, txn: &[u8; 16], step: u64) -> Result<Option<(String, MsgId)>, StoreError> {
        match one(
            &self.0,
            "SELECT sender, msg_id FROM steps WHERE txn = ?1 AND step = ?2",
            vec![Value::Blob(txn.to_vec()), Value::Integer(step as i64)],
        )
        .await?
        {
            Some(r) => Ok(Some((text(&r, 0)?, h32(blob(&r, 1)?)?))),
            None => Ok(None),
        }
    }

    async fn nonce_once(&mut self, sender: &str, nonce: &[u8; 16], now: i64, ttl_s: i64) -> Result<bool, StoreError> {
        let tx = Tx::begin(&self.0).await?;
        if let Err(e) = exec(
            &self.0,
            "DELETE FROM nonces WHERE expires <= ?1",
            vec![Value::Integer(now)],
        )
        .await
        {
            bail!(tx, e);
        }
        let n = match exec(
            &self.0,
            "INSERT OR IGNORE INTO nonces(sender, nonce, expires) VALUES (?1, ?2, ?3)",
            vec![
                Value::Text(sender.into()),
                Value::Blob(nonce.to_vec()),
                Value::Integer(now + ttl_s),
            ],
        )
        .await
        {
            Ok(n) => n,
            Err(e) => bail!(tx, e),
        };
        tx.commit().await?;
        Ok(n == 1)
    }

    async fn nonce_epoch(&self) -> Result<i64, StoreError> {
        let r = one(&self.0, "SELECT value FROM meta WHERE key = 'nonce_epoch'", vec![])
            .await?
            .ok_or_else(|| StoreError::Unavailable("nonce_epoch missing".into()))?;
        int(&r, 0)
    }
}

/// The tables `digest` covers: everything `QueueStore` can write.
const QUEUE_DIGEST: &[&str] = &[
    "SELECT channel, msg_id, delivery, claimant, lease_until, not_before FROM queue ORDER BY ord",
    "SELECT channel, msg_id, strikes, ever_held, dead_at FROM queue_f4 ORDER BY channel, msg_id",
    "SELECT channel, msg_id FROM dead ORDER BY channel, msg_id",
    "SELECT txn, step, sender, msg_id FROM steps ORDER BY txn, step",
    "SELECT txn, last_step, last_hash FROM heads ORDER BY txn",
    "SELECT txn, sender, seq FROM seqs ORDER BY txn, sender",
    "SELECT txn, party, ord FROM parties ORDER BY txn, ord",
    "SELECT sender, nonce, expires FROM nonces ORDER BY sender, nonce",
    "SELECT key, value FROM meta ORDER BY key",
];

impl Digest for TursoQueue {
    fn digest(&self) -> Hash {
        block_on(digest_of(&self.0, QUEUE_DIGEST)).expect("digest")
    }
}

impl BlobStore for TursoBlob {
    async fn put(&mut self, hash: Hash, bytes: Vec<u8>, expires: Option<i64>) -> Result<(), StoreError> {
        exec(
            &self.0,
            "INSERT OR IGNORE INTO blobs(hash, bytes, expires) VALUES (?1, ?2, ?3)",
            vec![
                Value::Blob(hash.to_vec()),
                Value::Blob(bytes),
                expires.map(Value::Integer).unwrap_or(Value::Null),
            ],
        )
        .await
        .map(|_| ())
    }
    async fn get(&self, hash: &Hash) -> Result<Option<Vec<u8>>, StoreError> {
        match one(
            &self.0,
            "SELECT bytes FROM blobs WHERE hash = ?1",
            vec![Value::Blob(hash.to_vec())],
        )
        .await?
        {
            Some(r) => Ok(Some(blob(&r, 0)?)),
            None => Ok(None),
        }
    }
    async fn expire(&mut self, now: i64) -> Result<usize, StoreError> {
        exec(
            &self.0,
            "DELETE FROM blobs WHERE expires IS NOT NULL AND expires <= ?1",
            vec![Value::Integer(now)],
        )
        .await
        .map(|n| n as usize)
    }
}

impl Digest for TursoBlob {
    fn digest(&self) -> Hash {
        block_on(digest_of(
            &self.0,
            &["SELECT hash, bytes, expires FROM blobs ORDER BY hash"],
        ))
        .expect("digest")
    }
}

impl PayloadStore for TursoPayload {
    async fn put(&mut self, bh: Hash, body: Vec<u8>, class: &str, expires: Option<i64>) -> Result<(), StoreError> {
        exec(
            &self.0,
            "INSERT INTO payload(bh, body, class, expires) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(bh) DO UPDATE SET body = excluded.body,
             expires = CASE WHEN payload.expires IS NULL OR excluded.expires IS NULL THEN NULL
             WHEN excluded.expires > payload.expires THEN excluded.expires ELSE payload.expires END",
            vec![
                Value::Blob(bh.to_vec()),
                Value::Blob(body),
                Value::Text(class.into()),
                expires.map(Value::Integer).unwrap_or(Value::Null),
            ],
        )
        .await
        .map(|_| ())
    }
    async fn get(&self, bh: &Hash) -> Result<Option<Vec<u8>>, StoreError> {
        match one(
            &self.0,
            "SELECT body FROM payload WHERE bh = ?1",
            vec![Value::Blob(bh.to_vec())],
        )
        .await?
        {
            Some(r) => Ok(Some(blob(&r, 0)?)),
            None => Ok(None),
        }
    }
    async fn delete(&mut self, bh: &Hash) -> Result<bool, StoreError> {
        exec(
            &self.0,
            "DELETE FROM payload WHERE bh = ?1 AND hold = 0",
            vec![Value::Blob(bh.to_vec())],
        )
        .await
        .map(|n| n == 1)
    }
    async fn expire(&mut self, now: i64) -> Result<usize, StoreError> {
        exec(
            &self.0,
            "DELETE FROM payload WHERE hold = 0 AND expires IS NOT NULL AND expires <= ?1",
            vec![Value::Integer(now)],
        )
        .await
        .map(|n| n as usize)
    }
    async fn legal_hold(&mut self, bh: &Hash, on: bool) -> Result<(), StoreError> {
        exec(
            &self.0,
            "UPDATE payload SET hold = ?2 WHERE bh = ?1",
            vec![Value::Blob(bh.to_vec()), Value::Integer(on as i64)],
        )
        .await
        .map(|_| ())
    }
}

impl LedgerStore for TursoLedger {
    async fn head(&self) -> Result<Option<(u64, Hash)>, StoreError> {
        match one(
            &self.0,
            "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1",
            vec![],
        )
        .await?
        {
            Some(r) => Ok(Some((int(&r, 0)? as u64, h32(blob(&r, 1)?)?))),
            None => Ok(None),
        }
    }
    async fn append(
        &mut self,
        expected_head: Option<Hash>,
        entry_hash: Hash,
        entry_bytes: Vec<u8>,
    ) -> Result<u64, StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let head = match one(
            &self.0,
            "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1",
            vec![],
        )
        .await
        {
            Ok(h) => h,
            Err(e) => bail!(tx, e),
        };
        let (idx, cur) = match &head {
            Some(r) => (int(r, 0).unwrap_or(0) + 1, opt_blob(r, 1)),
            None => (0, None),
        };
        if cur != expected_head.map(|h| h.to_vec()) {
            bail!(tx, StoreError::CasConflict);
        }
        if let Err(e) = exec(
            &self.0,
            "INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)",
            vec![
                Value::Integer(idx),
                Value::Blob(entry_hash.to_vec()),
                Value::Blob(entry_bytes),
            ],
        )
        .await
        {
            bail!(tx, e);
        }
        tx.commit().await?;
        Ok(idx as u64)
    }
    async fn append_advancing(
        &mut self,
        expected_head: Option<Hash>,
        entry: (Hash, Vec<u8>),
        slot: &str,
        epoch: u64,
    ) -> Result<u64, StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let head = match one(
            &self.0,
            "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1",
            vec![],
        )
        .await
        {
            Ok(h) => h,
            Err(e) => bail!(tx, e),
        };
        let (idx, cur) = match &head {
            Some(r) => (int(r, 0).unwrap_or(0) + 1, opt_blob(r, 1)),
            None => (0, None),
        };
        if cur != expected_head.map(|h| h.to_vec()) {
            bail!(tx, StoreError::CasConflict);
        }
        let (hash, bytes) = entry;
        if let Err(e) = exec(
            &self.0,
            "INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)",
            vec![Value::Integer(idx), Value::Blob(hash.to_vec()), Value::Blob(bytes)],
        )
        .await
        {
            bail!(tx, e);
        }
        let args = vec![Value::Text(slot.to_string()), Value::Integer(epoch as i64)];
        match exec(&self.0, plasma_core_store::sql::FENCE_ADVANCE, args).await {
            Ok(1) => {}
            Ok(_) => bail!(tx, StoreError::Unavailable("fence: the advance moved nothing".into())),
            Err(e) => bail!(tx, e),
        }
        tx.commit().await?;
        Ok(idx as u64)
    }
    /// Both inserts between one `BEGIN IMMEDIATE` and its `COMMIT`; any failure rolls back.
    async fn append_pair(
        &mut self,
        expected_head: Option<Hash>,
        first: (Hash, Vec<u8>),
        second: (Hash, Vec<u8>),
    ) -> Result<u64, StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let head = match one(
            &self.0,
            "SELECT idx, hash FROM ledger ORDER BY idx DESC LIMIT 1",
            vec![],
        )
        .await
        {
            Ok(h) => h,
            Err(e) => bail!(tx, e),
        };
        let (idx, cur) = match &head {
            Some(r) => (int(r, 0).unwrap_or(0) + 1, opt_blob(r, 1)),
            None => (0, None),
        };
        if cur != expected_head.map(|h| h.to_vec()) {
            bail!(tx, StoreError::CasConflict);
        }
        for (i, (hash, bytes)) in [(idx, first), (idx + 1, second)] {
            if let Err(e) = exec(
                &self.0,
                "INSERT INTO ledger(idx, hash, bytes) VALUES (?1, ?2, ?3)",
                vec![Value::Integer(i), Value::Blob(hash.to_vec()), Value::Blob(bytes)],
            )
            .await
            {
                bail!(tx, e);
            }
        }
        tx.commit().await?;
        Ok(idx as u64)
    }
    async fn get(&self, index: u64) -> Result<Option<(Hash, Vec<u8>)>, StoreError> {
        match one(
            &self.0,
            "SELECT hash, bytes FROM ledger WHERE idx = ?1",
            vec![Value::Integer(index as i64)],
        )
        .await?
        {
            Some(r) => Ok(Some((h32(blob(&r, 0)?)?, blob(&r, 1)?))),
            None => Ok(None),
        }
    }
    async fn range_page(&self, from: u64, to: u64) -> Result<Vec<(u64, Hash, Vec<u8>)>, StoreError> {
        rows(
            &self.0,
            "SELECT idx, hash, bytes FROM ledger WHERE idx >= ?1 AND idx < ?2 ORDER BY idx",
            vec![Value::Integer(from as i64), Value::Integer(to as i64)],
        )
        .await?
        .iter()
        .map(|r| Ok((int(r, 0)? as u64, h32(blob(r, 1)?)?, blob(r, 2)?)))
        .collect()
    }
    async fn active_fence(&self) -> Result<Option<(String, u64)>, StoreError> {
        // only arming creates the table, so ask the schema first
        let table = "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'fence'";
        if one(&self.0, table, vec![]).await?.is_none() {
            return Ok(None);
        }
        match one(&self.0, "SELECT slot, epoch FROM fence WHERE id = 1", vec![]).await? {
            Some(r) => Ok(Some((text(&r, 0)?, int(&r, 1)? as u64))),
            None => Ok(None),
        }
    }
    async fn fence_flipback_at(&self) -> Result<Option<i64>, StoreError> {
        if self.active_fence().await?.is_none() {
            return Ok(None);
        }
        let sql = "SELECT flipback_used_at FROM fence WHERE id = 1 AND flipback_used_at IS NOT NULL";
        match one(&self.0, sql, vec![]).await? {
            Some(r) => Ok(Some(int(&r, 0)?)),
            None => Ok(None),
        }
    }
    async fn checkpoint(&self) -> Result<Option<Vec<u8>>, StoreError> {
        match one(&self.0, "SELECT value FROM meta WHERE key = 'checkpoint'", vec![]).await? {
            Some(r) => Ok(Some(blob(&r, 0)?)),
            None => Ok(None),
        }
    }
    /// Q3-26: read, compare and write between one `BEGIN IMMEDIATE` and its `COMMIT`, so two
    /// writers cannot both replace the note they read.
    async fn set_checkpoint(&mut self, expected_prev: Option<Vec<u8>>, note: Vec<u8>) -> Result<(), StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let cur = match one(&self.0, "SELECT value FROM meta WHERE key = 'checkpoint'", vec![]).await {
            Ok(Some(r)) => Some(match blob(&r, 0) {
                Ok(v) => v,
                Err(e) => bail!(tx, e),
            }),
            Ok(None) => None,
            Err(e) => bail!(tx, e),
        };
        if cur != expected_prev {
            bail!(tx, StoreError::CasConflict);
        }
        if let Err(e) = exec(
            &self.0,
            "INSERT INTO meta(key, value) VALUES ('checkpoint', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            vec![Value::Blob(note)],
        )
        .await
        {
            bail!(tx, e);
        }
        tx.commit().await?;
        Ok(())
    }
}

impl CounterStore for TursoCounter {
    async fn bump(&mut self, minute: i64, code: &str, caller: &str) -> Result<u64, StoreError> {
        let r = one(
            &self.0,
            "INSERT INTO counters(minute, code, caller, count) VALUES (?1, ?2, ?3, 1)
             ON CONFLICT(minute, code, caller) DO UPDATE SET count = count + 1
             RETURNING count",
            vec![
                Value::Integer(minute),
                Value::Text(code.into()),
                Value::Text(caller.into()),
            ],
        )
        .await?
        .ok_or_else(|| StoreError::Unavailable("bump".into()))?;
        Ok(int(&r, 0)? as u64)
    }
    async fn rows(&self, minute: i64) -> Result<u64, StoreError> {
        let r = one(
            &self.0,
            "SELECT COUNT(*) FROM counters WHERE minute = ?1",
            vec![Value::Integer(minute)],
        )
        .await?
        .ok_or_else(|| StoreError::Unavailable("rows".into()))?;
        Ok(int(&r, 0)? as u64)
    }
    async fn closed(&self, now: i64) -> Result<Vec<ClosedCounter>, StoreError> {
        rows(
            &self.0,
            "SELECT minute, code, caller, count FROM counters WHERE minute < ?1 ORDER BY minute, code, caller",
            vec![Value::Integer(now.div_euclid(60))],
        )
        .await?
        .iter()
        .map(|r| Ok((int(r, 0)?, text(r, 1)?, text(r, 2)?, int(r, 3)? as u64)))
        .collect()
    }
    async fn clear(&mut self, minute: i64) -> Result<(), StoreError> {
        exec(
            &self.0,
            "DELETE FROM counters WHERE minute = ?1",
            vec![Value::Integer(minute)],
        )
        .await
        .map(|_| ())
    }
}

impl KeyStore for TursoRegistry {
    async fn key_put_once(&mut self, akid: &[u8; 16], blob: Vec<u8>) -> Result<(), StoreError> {
        exec(
            &self.0,
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('audit_key_row_' || ?1, ?2)",
            vec![Value::Text(hex16(akid)), Value::Blob(blob)],
        )
        .await
        .map(|_| ())
    }
    async fn key_get(&self, akid: &[u8; 16]) -> Result<Option<StoredKey>, StoreError> {
        let row = one(
            &self.0,
            "SELECT value FROM meta WHERE key = 'audit_key_row_' || ?1",
            vec![Value::Text(hex16(akid))],
        )
        .await?;
        // an empty value is the tombstone, however the driver hands a zero-length blob back
        Ok(row.map(|r| match opt_blob(&r, 0).filter(|b| !b.is_empty()) {
            Some(b) => StoredKey::Present(b),
            None => StoredKey::Shredded,
        }))
    }
    async fn key_shred(&mut self, akid: &[u8; 16]) -> Result<(), StoreError> {
        exec(
            &self.0,
            "INSERT INTO meta(key, value) VALUES ('audit_key_row_' || ?1, x'') ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            vec![Value::Text(hex16(akid))],
        )
        .await
        .map(|_| ())
    }
}

fn hex16(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl RegistryStore for TursoRegistry {
    async fn append_entry(
        &mut self,
        subject: &str,
        entry_hash: Hash,
        entry_bytes: Vec<u8>,
        prev: Option<Hash>,
    ) -> Result<(), StoreError> {
        let tx = Tx::begin(&self.0).await?;
        let last = match one(
            &self.0,
            "SELECT idx, hash FROM registry_log WHERE subject = ?1 ORDER BY idx DESC LIMIT 1",
            vec![Value::Text(subject.into())],
        )
        .await
        {
            Ok(l) => l,
            Err(e) => bail!(tx, e),
        };
        let (idx, cur) = match &last {
            Some(r) => (int(r, 0).unwrap_or(0) + 1, opt_blob(r, 1)),
            None => (0, None),
        };
        if cur != prev.map(|p| p.to_vec()) {
            bail!(tx, StoreError::CasConflict);
        }
        if let Err(e) = exec(
            &self.0,
            "INSERT INTO registry_log(subject, idx, hash, bytes, prev) VALUES (?1, ?2, ?3, ?4, ?5)",
            vec![
                Value::Text(subject.into()),
                Value::Integer(idx),
                Value::Blob(entry_hash.to_vec()),
                Value::Blob(entry_bytes),
                prev.map(|p| Value::Blob(p.to_vec())).unwrap_or(Value::Null),
            ],
        )
        .await
        {
            bail!(tx, e);
        }
        tx.commit().await
    }
    async fn entries(&self, subject: &str) -> Result<Vec<(Hash, Vec<u8>)>, StoreError> {
        rows(
            &self.0,
            "SELECT hash, bytes FROM registry_log WHERE subject = ?1 ORDER BY idx",
            vec![Value::Text(subject.into())],
        )
        .await?
        .iter()
        .map(|r| Ok((h32(blob(r, 0)?)?, blob(r, 1)?)))
        .collect()
    }
    async fn put_state(&mut self, subject: &str, state_bytes: Vec<u8>, derived_from: Hash) -> Result<(), StoreError> {
        exec(
            &self.0,
            "INSERT OR REPLACE INTO registry_state(subject, bytes, derived) VALUES (?1, ?2, ?3)",
            vec![
                Value::Text(subject.into()),
                Value::Blob(state_bytes),
                Value::Blob(derived_from.to_vec()),
            ],
        )
        .await
        .map(|_| ())
    }
    async fn get_state(&self, subject: &str) -> Result<Option<(Vec<u8>, Hash)>, StoreError> {
        match one(
            &self.0,
            "SELECT bytes, derived FROM registry_state WHERE subject = ?1",
            vec![Value::Text(subject.into())],
        )
        .await?
        {
            Some(r) => Ok(Some((blob(&r, 0)?, h32(blob(&r, 1)?)?))),
            None => Ok(None),
        }
    }
    async fn subjects(&self) -> Result<Vec<String>, StoreError> {
        rows(
            &self.0,
            "SELECT DISTINCT subject FROM registry_log ORDER BY subject",
            vec![],
        )
        .await?
        .iter()
        .map(|r| text(r, 0))
        .collect()
    }
    async fn set_frozen(&mut self, identity: &str, frozen: bool) -> Result<(), StoreError> {
        let sql = if frozen {
            "INSERT OR IGNORE INTO frozen(id) VALUES (?1)"
        } else {
            "DELETE FROM frozen WHERE id = ?1"
        };
        exec(&self.0, sql, vec![Value::Text(identity.into())]).await.map(|_| ())
    }
    async fn is_frozen(&self, identity: &str) -> Result<bool, StoreError> {
        Ok(one(
            &self.0,
            "SELECT 1 FROM frozen WHERE id = ?1",
            vec![Value::Text(identity.into())],
        )
        .await?
        .is_some())
    }
}
