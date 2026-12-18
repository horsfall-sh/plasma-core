// SPDX-License-Identifier: AGPL-3.0-only

//! A-283 historical import (docs/design/a283-historical-import.md): `audit_import_put`,
//! `audit_import_seal`, and the read side `audit_get` and `audit_window` use for sealed rows.
//!
//! Rows are kept in the blob store under domain-separated keys (`plasma_core_proto::import`), never
//! under a message id, and `audited_message` serves only an id a verified `send` entry names, so
//! an imported row cannot be served as an envelope. A row is readable only through the sealed
//! batch: the batch record names a manifest, the manifest names the key id and the count, and the
//! position keys of that manifest name each row. The bus stores ciphertext only and holds no
//! seed. The signed ledger takes one `registry` entry labelled `import-batch` at the seal.

use crate::bus::{Bus, Response, int, store_err};
use ciborium::Value;
use plasma_core_proto::header::Header;
use plasma_core_proto::import::{self, ImportRow, Manifest, label_ok};
use plasma_core_proto::ledger::{self, Ev};
use plasma_core_proto::message::parse_envelope;
use plasma_core_proto::request::Args;
use plasma_core_proto::validate::Authenticated;
use plasma_core_store::{BlobStore, CounterStore, LedgerStore, PayloadStore, QueueStore, RegistryStore};

/// A sealed batch's rows `audit_window` looks at in one call.
const IMPORT_WINDOW_SCAN: u64 = 20_000;
/// The most imported rows one `audit_window` returns.
const IMPORT_WINDOW_MAX: usize = 500;

/// A sealed batch, as `audit_get` and `audit_window` read it.
pub(crate) struct Sealed {
    pub manifest_hash: [u8; 32],
    pub anchor: u64,
    pub manifest: Manifest,
}

impl<Q: QueueStore, B: BlobStore, P: PayloadStore, L: LedgerStore, C: CounterStore, R: RegistryStore>
    Bus<Q, B, P, L, C, R>
{
    /// The cutoff `C`: the `ts` of the first live audited `send` entry in the signed ledger, an
    /// `ok` send whose envelope carries the auditor mark. Read here, never supplied by a caller.
    /// `None` until one exists. A full walk from entry 0; the op is one-time.
    pub(crate) async fn import_cutoff(&self) -> Result<Option<u64>, Response> {
        let head = match self.ledger.head().await {
            Ok(h) => h.map_or(0, |(i, _)| i + 1),
            Err(e) => return Err(store_err(e)),
        };
        let pk = self.ledger_key.verifying_key();
        let mut at = 0u64;
        while at < head {
            let to = (at + 256).min(head);
            let page = self.ledger.range(at, to).await.map_err(store_err)?;
            if page.is_empty() {
                break;
            }
            for (_, _, b) in &page {
                let Ok(ledger::Read::Known(e)) = ledger::read(b, &pk, &self.cfg.bus_id) else {
                    continue;
                };
                let (true, Some(id)) = (e.ev == Ev::Send && e.outcome == "ok", e.msg) else {
                    continue;
                };
                let Some(envelope) = self.blobs.get(&id).await.map_err(store_err)? else {
                    continue;
                };
                if plasma_core_proto::msg_id(&envelope) != id {
                    continue;
                }
                let Ok(parsed) = parse_envelope(&envelope) else {
                    continue;
                };
                let header: Header = parsed.header;
                if header.enc.as_ref().and_then(|x| x.akid()).is_some() {
                    return Ok(Some(e.ts.max(0) as u64));
                }
            }
            at = to;
        }
        Ok(None)
    }

    /// The batch record, if a batch is sealed: `manifest_hash ‖ anchor index (8 bytes, BE)`.
    async fn import_sealed(&self) -> Result<Option<Sealed>, Response> {
        let Some(rec) = self.blobs.get(&import::sealed_key()).await.map_err(store_err)? else {
            return Ok(None);
        };
        let (Some(mh), Some(idx)) = (rec.get(..32), rec.get(32..40)) else {
            return Err(Response::error(
                "store_unavailable",
                "import: the sealed record is damaged",
                None,
            ));
        };
        let manifest_hash: [u8; 32] = mh.try_into().expect("32");
        let anchor = u64::from_be_bytes(idx.try_into().expect("8"));
        let Some(bytes) = self
            .blobs
            .get(&import::manifest_key(&manifest_hash))
            .await
            .map_err(store_err)?
        else {
            return Err(Response::error(
                "store_unavailable",
                "import: the sealed manifest is gone",
                None,
            ));
        };
        let manifest = Manifest::parse(&bytes)
            .map_err(|_| Response::error("store_unavailable", "import: the sealed manifest is damaged", None))?;
        Ok(Some(Sealed {
            manifest_hash,
            anchor,
            manifest,
        }))
    }

    fn import_current_akid(&self) -> Option<[u8; 16]> {
        self.view().audit.as_ref().map(|a| a.current.akid)
    }

    fn import_is_admin(&self, caller: &str) -> bool {
        self.view()
            .current_admins()
            .members
            .iter()
            .any(|(id, _, _)| *id == caller)
    }

    /// The row at chain position `seq` of `manifest_hash`, or a damaged-store refusal.
    async fn import_row_at(&self, manifest_hash: &[u8; 32], seq: u64) -> Result<ImportRow, Response> {
        let damaged = || Response::error("not_found", "import: a staged row is missing", None);
        let Some(id) = self
            .blobs
            .get(&import::position_key(manifest_hash, seq))
            .await
            .map_err(store_err)?
        else {
            return Err(damaged());
        };
        let id: [u8; 32] = id.as_slice().try_into().map_err(|_| damaged())?;
        let Some(bytes) = self
            .blobs
            .get(&import::row_key(manifest_hash, &id))
            .await
            .map_err(store_err)?
        else {
            return Err(damaged());
        };
        ImportRow::parse(&bytes).map_err(|_| damaged())
    }

    /// `audit_import_put`: a current admin uploads a manifest and a batch of staged rows. The
    /// bus recomputes the cutoff, checks the key id is the current one, and keeps ciphertext.
    /// Staged rows are not readable. Not ledgered (the seal is).
    pub(crate) async fn audit_import_put(&mut self, auth: &Authenticated<'_>, now: i64) -> Response {
        let Args::AuditImportPut { manifest, rows } = &auth.request.args else {
            unreachable!()
        };
        if !self.import_is_admin(&auth.caller) {
            return self
                .deny(auth, "acl_denied", "audit_import_put: not a current admin", now)
                .await;
        }
        let mh = import::manifest_hash(manifest);
        match self.import_sealed().await {
            Err(r) => return r,
            Ok(Some(s)) if s.manifest_hash == mh => {
                return Response::result(Value::Map(vec![
                    (int(1), int(0)),
                    (int(2), Value::Bytes(mh.to_vec())),
                    (int(3), int(s.anchor as i128)),
                ]));
            }
            Ok(Some(_)) => {
                return self
                    .deny(
                        auth,
                        "import_sealed",
                        "audit_import_put: a batch is already sealed",
                        now,
                    )
                    .await;
            }
            Ok(None) => {}
        }
        let cutoff = match self.import_cutoff().await {
            Err(r) => return r,
            Ok(None) => {
                return self
                    .deny(auth, "import_no_cutoff", "audit_import_put: no audited send yet", now)
                    .await;
            }
            Ok(Some(c)) => c,
        };
        let Ok(m) = Manifest::parse(manifest) else {
            return self
                .deny(auth, "bad_header", "audit_import_put: the manifest does not parse", now)
                .await;
        };
        if m.bus_id != self.cfg.bus_id || m.cutoff != cutoff || rows.len() > import::MAX_PUT_ROWS {
            return self
                .deny(
                    auth,
                    "bad_header",
                    "audit_import_put: wrong bus, cutoff differs from the bus's, or too many rows",
                    now,
                )
                .await;
        }
        if self.import_current_akid() != Some(m.akid) {
            return self
                .deny(
                    auth,
                    "import_akid_stale",
                    "audit_import_put: not the current auditor key",
                    now,
                )
                .await;
        }
        // validate the whole batch before one byte is written: a refusal leaves nothing behind
        let mut parsed: Vec<ImportRow> = Vec::with_capacity(rows.len());
        for raw in rows {
            let Ok(row) = ImportRow::parse(raw) else {
                return self
                    .deny(auth, "bad_header", "audit_import_put: a row does not parse", now)
                    .await;
            };
            if row.akid != m.akid {
                return self
                    .deny(
                        auth,
                        "import_akid_stale",
                        "audit_import_put: a row is sealed to another key",
                        now,
                    )
                    .await;
            }
            if row.ts >= cutoff {
                return self
                    .deny(
                        auth,
                        "import_after_cutoff",
                        "audit_import_put: a row is at or after the cutoff",
                        now,
                    )
                    .await;
            }
            if row.seq >= m.count || !label_ok(&row.from) || !label_ok(&row.to) || !label_ok(&row.kind) {
                return self
                    .deny(auth, "bad_header", "audit_import_put: a row field is out of range", now)
                    .await;
            }
            if parsed.iter().any(|p| p.seq == row.seq || p.import_id == row.import_id) {
                return self
                    .deny(
                        auth,
                        "bad_header",
                        "audit_import_put: a position or an import id repeats in the batch",
                        now,
                    )
                    .await;
            }
            match self.blobs.get(&import::row_key(&mh, &row.import_id)).await {
                Err(e) => return store_err(e),
                Ok(Some(old)) if old != *raw => {
                    return Response::error("conflict", "audit_import_put: a different row is staged", None);
                }
                Ok(_) => {}
            }
            parsed.push(row);
        }
        let mut stored = 0u64;
        for (row, raw) in parsed.iter().zip(rows) {
            if let Err(e) = self
                .blobs
                .put(import::row_key(&mh, &row.import_id), raw.clone(), None)
                .await
            {
                return store_err(e);
            }
            if let Err(e) = self
                .blobs
                .put(import::position_key(&mh, row.seq), row.import_id.to_vec(), None)
                .await
            {
                return store_err(e);
            }
            stored += 1;
        }
        if let Err(e) = self.blobs.put(import::manifest_key(&mh), manifest.clone(), None).await {
            return store_err(e);
        }
        Response::result(Value::Map(vec![
            (int(1), int(stored as i128)),
            (int(2), Value::Bytes(mh.to_vec())),
            (int(3), Value::Null),
        ]))
    }

    /// `audit_import_seal`: `t` distinct current admins sign
    /// `["audit_import_seal", bus_id, head, manifest_hash]`. The bus walks the staged rows in
    /// position order, recomputes the chain, and checks it against the signed head. It then
    /// appends one `registry` entry labelled `import-batch` and records the batch as sealed.
    pub(crate) async fn audit_import_seal(&mut self, auth: &Authenticated<'_>, request: &[u8], now: i64) -> Response {
        let Args::AuditImportSeal {
            head,
            manifest_hash,
            sigs,
        } = &auth.request.args
        else {
            unreachable!()
        };
        let signed = match import::seal_signed(&self.cfg.bus_id, head, manifest_hash) {
            Ok(b) => b,
            Err(e) => return Response::error("bad_header", &e.to_string(), None),
        };
        let admins = self.view().current_admins();
        let approved = admins
            .members
            .iter()
            .filter(|(member, _, pk)| {
                sigs.iter().find(|(id, _)| id == member).is_some_and(|(_, sig)| {
                    <[u8; 64]>::try_from(sig.as_slice())
                        .is_ok_and(|sig| plasma_core_crypto::sign::verify_raw(pk, &signed, &sig).is_ok())
                })
            })
            .count() as u64;
        if approved < admins.t {
            return self
                .deny(auth, "threshold", "audit_import_seal: too few admin signatures", now)
                .await;
        }
        match self.import_sealed().await {
            Err(r) => return r,
            Ok(Some(s)) if s.manifest_hash == *manifest_hash => {
                return Response::result(Value::Map(vec![
                    (int(1), int(s.anchor as i128)),
                    (int(2), int(s.manifest.count as i128)),
                ]));
            }
            Ok(Some(_)) => {
                return self
                    .deny(
                        auth,
                        "import_sealed",
                        "audit_import_seal: a batch is already sealed",
                        now,
                    )
                    .await;
            }
            Ok(None) => {}
        }
        let cutoff = match self.import_cutoff().await {
            Err(r) => return r,
            Ok(None) => {
                return self
                    .deny(auth, "import_no_cutoff", "audit_import_seal: no audited send yet", now)
                    .await;
            }
            Ok(Some(c)) => c,
        };
        let manifest = match self.blobs.get(&import::manifest_key(manifest_hash)).await {
            Err(e) => return store_err(e),
            Ok(None) => return Response::error("not_found", "audit_import_seal: no such staged manifest", None),
            Ok(Some(b)) => b,
        };
        let Ok(m) = Manifest::parse(&manifest) else {
            return self
                .deny(
                    auth,
                    "bad_header",
                    "audit_import_seal: the manifest does not parse",
                    now,
                )
                .await;
        };
        if m.bus_id != self.cfg.bus_id || m.cutoff != cutoff || m.head != *head {
            return self
                .deny(
                    auth,
                    "bad_header",
                    "audit_import_seal: wrong bus, cutoff differs from the bus's, or head differs from the manifest's",
                    now,
                )
                .await;
        }
        if self.import_current_akid() != Some(m.akid) {
            return self
                .deny(
                    auth,
                    "import_akid_stale",
                    "audit_import_seal: not the current auditor key",
                    now,
                )
                .await;
        }
        let mut chain: Option<[u8; 32]> = None;
        let mut last_ts = 0u64;
        for seq in 0..m.count {
            let row = match self.import_row_at(manifest_hash, seq).await {
                Ok(r) => r,
                Err(r) => return r,
            };
            let canonical = row.canonical();
            let ordered = row.ts >= last_ts && row.ts < cutoff && row.seq == seq;
            let (Ok(canonical), true) = (canonical, ordered) else {
                return self
                    .deny(
                        auth,
                        "bad_header",
                        "audit_import_seal: a staged row is out of order",
                        now,
                    )
                    .await;
            };
            last_ts = row.ts;
            chain = Some(import::chain_next(chain.as_ref(), &canonical));
        }
        if chain != Some(*head) {
            return self
                .deny(
                    auth,
                    "bad_header",
                    "audit_import_seal: the chain does not reach the head",
                    now,
                )
                .await;
        }
        if let Err(e) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
            return store_err(e);
        }
        let (count, mh) = (m.count, *manifest_hash);
        let anchor = match self
            .append(now, Ev::Registry, &auth.caller, "ok", |e| {
                e.ref_ = Some(mh);
                e.labels = vec!["import-batch".into()];
            })
            .await
        {
            Ok(i) => i,
            Err(r) => return r,
        };
        let mut rec = mh.to_vec();
        rec.extend_from_slice(&anchor.to_be_bytes());
        if let Err(e) = self.blobs.put(import::sealed_key(), rec, None).await {
            return store_err(e);
        }
        Response::result(Value::Map(vec![
            (int(1), int(anchor as i128)),
            (int(2), int(count as i128)),
        ]))
    }

    /// A sealed row by import id, with the batch it belongs to. A staged row, a row of another
    /// manifest, or an id the sealed batch does not name at the row's own position is `None`.
    pub(crate) async fn import_row_for(&self, id: &[u8; 32]) -> Result<Option<(ImportRow, Sealed)>, Response> {
        let Some(sealed) = self.import_sealed().await? else {
            return Ok(None);
        };
        let Some(bytes) = self
            .blobs
            .get(&import::row_key(&sealed.manifest_hash, id))
            .await
            .map_err(store_err)?
        else {
            return Ok(None);
        };
        let Ok(row) = ImportRow::parse(&bytes) else {
            return Ok(None);
        };
        if row.seq >= sealed.manifest.count {
            return Ok(None);
        }
        let at = self
            .blobs
            .get(&import::position_key(&sealed.manifest_hash, row.seq))
            .await
            .map_err(store_err)?;
        if at.as_deref() != Some(id.as_slice()) {
            return Ok(None);
        }
        Ok(Some((row, sealed)))
    }

    /// The `audit_get` answer for a sealed imported row: no envelope, `origin` says what it is.
    /// The signed request is kept and the read ledgered before any byte is returned.
    pub(crate) async fn import_read(
        &mut self,
        auth: &Authenticated<'_>,
        request: &[u8],
        now: i64,
        row: ImportRow,
        sealed: Sealed,
    ) -> Response {
        if let Err(e) = self.blobs.put(auth.request_hash, request.to_vec(), None).await {
            return store_err(e);
        }
        // an archive `to` is a label, not always a channel: the ledger keeps `peer` only when it parses as one
        let (id, request_hash, peer) = (
            row.import_id,
            auth.request_hash,
            plasma_core_proto::id::Rcp::parse(&row.to).map(|_| row.to.clone()),
        );
        if let Err(r) = self
            .append(now, Ev::Registry, &auth.caller, "ok", |e| {
                e.ref_ = Some(request_hash);
                e.peer = peer;
                e.msg = Some(id);
                e.labels = vec!["audit-read".into()];
            })
            .await
        {
            return r;
        }
        Response::result(Value::Map(vec![
            (int(2), Value::Bytes(row.body_ct.clone())),
            (int(3), Value::Text(import::ORIGIN.into())),
            (int(4), row.record_value()),
            (int(5), Value::Bytes(row.akid.to_vec())),
            (int(6), int(sealed.anchor as i128)),
            (int(7), Value::Bytes(sealed.manifest_hash.to_vec())),
        ]))
    }

    /// The imported part of an `audit_window` reply, or `None` when no batch is sealed:
    /// `{1: rows [{1: import_id, 2: record}], 2: truncated, 3: coverage}`. The rows are never
    /// mixed into the live array. Coverage is from stored facts: `{1: count, 2: anchor,
    /// 3: manifest_hash, 4: cutoff, 5: earliest ts, 6: latest ts, 7: counts, 8: files}`.
    pub(crate) async fn import_window(&self, since: u64, until: u64, max: usize) -> Result<Option<Value>, Response> {
        let Some(s) = self.import_sealed().await? else {
            return Ok(None);
        };
        let (mh, count) = (s.manifest_hash, s.manifest.count);
        // rows are in ts order: the first position with ts >= since
        let (mut lo, mut hi) = (0u64, count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.import_row_at(&mh, mid).await?.ts < since {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let max = max.min(IMPORT_WINDOW_MAX);
        let stop = count.min(lo + IMPORT_WINDOW_SCAN);
        let (mut rows, mut truncated, mut at) = (Vec::new(), false, lo);
        while at < stop {
            let row = self.import_row_at(&mh, at).await?;
            if row.ts > until {
                break;
            }
            if rows.len() == max {
                truncated = true;
                break;
            }
            rows.push(Value::Map(vec![
                (int(1), Value::Bytes(row.import_id.to_vec())),
                (int(2), row.record_value()),
            ]));
            at += 1;
        }
        if at == stop && stop < count && rows.len() < max {
            truncated = true;
        }
        let earliest = self.import_row_at(&mh, 0).await?.ts;
        let latest = self.import_row_at(&mh, count - 1).await?.ts;
        let coverage = Value::Map(vec![
            (int(1), int(count as i128)),
            (int(2), int(s.anchor as i128)),
            (int(3), Value::Bytes(mh.to_vec())),
            (int(4), int(s.manifest.cutoff as i128)),
            (int(5), int(earliest as i128)),
            (int(6), int(latest as i128)),
            (
                int(7),
                Value::Array(s.manifest.counts.iter().map(|c| int(*c as i128)).collect()),
            ),
            (int(8), int(s.manifest.files.len() as i128)),
        ]);
        Ok(Some(Value::Map(vec![
            (int(1), Value::Array(rows)),
            (int(2), Value::Bool(truncated)),
            (int(3), coverage),
        ])))
    }
}
