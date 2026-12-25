// SPDX-License-Identifier: AGPL-3.0-only

//! Redis (RediSearch) store. One index, `scope` as a TAG partition for
//! hard multi-tenant isolation. Vector field is HNSW/COSINE over the
//! 768-d EmbeddingGemma output.
//!
//! Raw `FT.*` go through `execute`. KNN query/stored vectors are
//! **little-endian f32 byte blobs** (`f32::to_le_bytes`) — a wrong layout
//! returns silent garbage neighbors, so `vec_to_blob` is unit-tested.

use anyhow::{Result, anyhow};
use spin_sdk::redis::{Connection, RedisParameter, RedisResult};
use unicode_normalization::UnicodeNormalization;

const INDEX: &str = "mem_idx";
const PREFIX: &str = "mem:";

fn p(s: &str) -> RedisParameter {
    RedisParameter::Binary(s.as_bytes().to_vec())
}
fn pb(b: Vec<u8>) -> RedisParameter {
    RedisParameter::Binary(b)
}

// --- CU2: canonical (scope, subject, relation) ledger key (ADR 0017) ---

/// **Conservative** canonical form for a `subject`/`relation` (PM-decided, ADR
/// 0017 §Normalization; the aggressive intra-segment strip was rejected at PM
/// review in favour of a controlled vocabulary). Pure, no I/O, no Ollama:
///
/// 1. Unicode **NFC**, then **lowercase**, then **trim** outer whitespace.
/// 2. **Collapse** internal whitespace runs to a single ASCII space.
///
/// It folds only *cosmetic* case/whitespace variants — it does **NOT** strip
/// hyphens/underscores/dots, so `node-1` and `node1` do **not** fold (the
/// controlled vocab is the real guard; a fuzzy fold would false-merge distinct
/// subjects). Structural delimiters (`:` namespaces, `-`) are preserved verbatim.
pub fn normalize(s: &str) -> String {
    let nfc: String = s.nfc().collect();
    // `split_whitespace` drops leading/trailing runs (trim) and internal runs
    // (collapse) in one pass; join with a single space.
    nfc.to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The ledger key string used for grouping/election:
/// `"<scope>|<normalize(subject)>|<normalize(relation)>"`. Returns `None` for an
/// **un-keyed** record — one whose subject or relation is absent or normalizes to
/// empty (the bulk of the corpus): such records never join the ledger.
pub fn ledger_key(scope: &str, subject: &str, relation: &str) -> Option<String> {
    let s = normalize(subject);
    let r = normalize(relation);
    if s.is_empty() || r.is_empty() {
        return None;
    }
    Some(format!("{scope}|{s}|{r}"))
}

/// Escape a value for use inside a RediSearch TAG query `@field:{<value>}`.
/// Backslash-escapes every non-alphanumeric char (the robust superset of
/// RediSearch's TAG metacharacters incl. `:`, `|`, `-`, space) so a normalized
/// subject like `project:site` or `mini pc1` matches its stored TAG exactly.
fn escape_tag(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        if !c.is_alphanumeric() {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Encode an embedding as a little-endian f32 blob (RediSearch wire format).
pub fn vec_to_blob(v: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 4);
    for f in v {
        out.extend_from_slice(&f.to_le_bytes());
    }
    out
}

// --- Stable content-address hash (hygiene item 10) ---------------------------
//
// Record keys were derived with `std::collections::hash_map::DefaultHasher`,
// whose algorithm std explicitly does NOT guarantee across Rust releases. A
// toolchain bump that changed it would silently re-key every new write: the same
// fact would stop being idempotent and land as a duplicate next to its old key.
//
// `stable_hash` pins the algorithm DefaultHasher uses today — SipHash-1-3 with
// zero keys over the byte stream `str::hash` feeds it (each part's UTF-8 bytes
// followed by a 0xFF terminator) — so every EXISTING key is reproduced exactly
// (no data migration) and future toolchains can no longer move it. Two tests pin
// it: equality with DefaultHasher on the current toolchain, and fixed golden
// vectors that keep holding even if std's hasher changes.

/// SipHash-1-3, k0 = k1 = 0, over `bytes`. Pure; no std hasher involved.
fn siphash13_zero_key(bytes: &[u8]) -> u64 {
    let (mut v0, mut v1, mut v2, mut v3): (u64, u64, u64, u64) = (
        0x736f6d6570736575,
        0x646f72616e646f6d,
        0x6c7967656e657261,
        0x7465646279746573,
    );
    #[inline(always)]
    fn round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1); *v1 = v1.rotate_left(13); *v1 ^= *v0; *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3); *v3 = v3.rotate_left(16); *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3); *v3 = v3.rotate_left(21); *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1); *v1 = v1.rotate_left(17); *v1 ^= *v2; *v2 = v2.rotate_left(32);
    }
    let len = bytes.len();
    let mut chunks = bytes.chunks_exact(8);
    for c in &mut chunks {
        let m = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        v3 ^= m;
        round(&mut v0, &mut v1, &mut v2, &mut v3); // c = 1
        v0 ^= m;
    }
    let mut last = [0u8; 8];
    let rem = chunks.remainder();
    last[..rem.len()].copy_from_slice(rem);
    let b = u64::from_le_bytes(last) | ((len as u64 & 0xff) << 56);
    v3 ^= b;
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;
    v2 ^= 0xff;
    for _ in 0..3 {
        round(&mut v0, &mut v1, &mut v2, &mut v3); // d = 3
    }
    v0 ^ v1 ^ v2 ^ v3
}

/// Hash an ordered tuple of strings exactly as `(a, b, c).hash(&mut DefaultHasher)`
/// does today — each part's bytes followed by 0xFF — but with a pinned algorithm.
pub fn stable_hash(parts: &[&str]) -> u64 {
    let mut buf = Vec::with_capacity(parts.iter().map(|s| s.len() + 1).sum());
    for s in parts {
        buf.extend_from_slice(s.as_bytes());
        buf.push(0xff);
    }
    siphash13_zero_key(&buf)
}

pub fn key_for(scope: &str, entity_type: &str, text: &str) -> String {
    format!("{PREFIX}{scope}:{:016x}", stable_hash(&[scope, entity_type, text]))
}

/// Episode key — same stable hash over (scope, session_id, text).
pub fn episode_key_for(scope: &str, session_id: &str, text: &str) -> String {
    format!("{PREFIX}{scope}:ep:{:016x}", stable_hash(&[scope, session_id, text]))
}

/// Redis key recording which index-schema revision `ensure_index` last applied.
/// Deliberately NOT under the `mem:` prefix, so it is never indexed as a record.
pub const SCHEMA_VERSION_KEY: &str = "mem_idx:schema_version";

/// Bump whenever the FT.CREATE / FT.ALTER field list below changes. A running
/// replica that sees an older (or missing) stored version re-applies the whole
/// idempotent migration once and records the new version; every later call is a
/// single `GET`. To force a re-run (e.g. after dropping the index by hand):
/// `DEL mem_idx:schema_version`.
pub const SCHEMA_VERSION: &str = "autolearn-1";

/// Should the index migration run, given the stored version marker? Pure.
pub fn schema_needs_migration(stored: Option<&str>) -> bool {
    stored != Some(SCHEMA_VERSION)
}

/// Version-gated index ensure (hygiene item 5). Spin builds a fresh instance per
/// request, so "once per process" is "once per request" — instead the applied
/// schema revision is recorded in Redis and the ~22-command migration runs only
/// when it is missing or stale. Fail-open: if the marker read errors we migrate
/// (the migration itself is idempotent, ADR 0015).
pub async fn ensure_index(conn: &Connection, dim: usize) {
    let stored = match conn.execute("GET", vec![p(SCHEMA_VERSION_KEY)]).await {
        Ok(r) => match r.first() {
            Some(RedisResult::Binary(b)) => Some(String::from_utf8_lossy(b).to_string()),
            Some(RedisResult::Status(s)) => Some(s.clone()),
            _ => None,
        },
        Err(_) => None,
    };
    if !schema_needs_migration(stored.as_deref()) {
        return;
    }
    migrate_index(conn, dim).await;
    let _ = conn
        .execute("SET", vec![p(SCHEMA_VERSION_KEY), p(SCHEMA_VERSION)])
        .await;
}

/// Idempotent: create the index if absent (ignore "already exists"), and
/// best-effort add every later field to a pre-existing index (ADR 0015).
async fn migrate_index(conn: &Connection, dim: usize) {
    let _ = conn
        .execute(
            "FT.CREATE",
            vec![
                p(INDEX), p("ON"), p("HASH"), p("PREFIX"), p("1"), p(PREFIX), p("SCHEMA"),
                p("scope"), p("TAG"),
                p("entity_type"), p("TAG"),
                p("kind"), p("TAG"),
                p("session_id"), p("TAG"),
                p("decay_exempt"), p("TAG"),
                p("created_at"), p("NUMERIC"), p("SORTABLE"),
                p("text"), p("TEXT"),
                p("vector"), p("VECTOR"), p("HNSW"), p("6"),
                p("TYPE"), p("FLOAT32"), p("DIM"), p(&dim.to_string()),
                p("DISTANCE_METRIC"), p("COSINE"),
            ],
        )
        .await;
    // For an index created before the episode lane existed: add the fields.
    let _ = conn
        .execute("FT.ALTER", vec![p(INDEX), p("SCHEMA"), p("ADD"), p("kind"), p("TAG")])
        .await;
    let _ = conn
        .execute("FT.ALTER", vec![p(INDEX), p("SCHEMA"), p("ADD"), p("session_id"), p("TAG")])
        .await;

    // QW2 additive schema migration (ADR 0015): provenance / bi-temporal /
    // keying / entity fields. `FT.ALTER SCHEMA ADD` ONLY — never drop/recreate.
    // Best-effort: a "Duplicate field" error on an already-migrated index is
    // ignored (`let _ =`), so this self-heals on the next write and re-running
    // is a no-op — the exact pattern proven safe by the v0.4 kind/session_id
    // add above. `created_at` is NOT re-added (already NUMERIC SORTABLE).
    for field in [
        vec![p("source"), p("TAG")],
        vec![p("source_ref"), p("TAG")],
        vec![p("commit_sha"), p("TAG")],
        vec![p("repo"), p("TAG")],
        vec![p("paths"), p("TAG"), p("SEPARATOR"), p("|")],
        vec![p("confidence"), p("NUMERIC"), p("SORTABLE")],
        vec![p("transformation"), p("TAG")],
        vec![p("updated_at"), p("NUMERIC"), p("SORTABLE")],
        vec![p("supersedes"), p("TAG")],
        vec![p("superseded"), p("TAG")],
        vec![p("valid_from"), p("NUMERIC")],
        vec![p("valid_to"), p("NUMERIC")],
        vec![p("active"), p("TAG")],
        vec![p("subject"), p("TAG")],
        vec![p("relation"), p("TAG")],
        vec![p("entities"), p("TAG"), p("SEPARATOR"), p("|")],
        // CU2 (ADR 0017): the ONLY new field — the key of the record that
        // replaced this one. Same self-healing pattern: a "Duplicate field"
        // error on an already-migrated index is ignored (`let _ =`).
        vec![p("superseded_by"), p("TAG")],
        // BB1 (ADR 0018): the two additive fields. `derived_from` is the
        // multi-value episode/session lineage (`|`-joined like `paths`); `route`
        // is the Mem0 classification a candidate carries for execute-at-gate.
        // Same best-effort self-healing add (duplicate-field ignored, ADR 0015).
        vec![p("derived_from"), p("TAG"), p("SEPARATOR"), p("|")],
        vec![p("route"), p("TAG")],
        // AUTOLEARN (ADR 0020): candidate resolution + promotion/rollback audit
        // tags. Additive, same self-healing pattern (SCHEMA_VERSION autolearn-1).
        vec![p("resolution"), p("TAG")],
        vec![p("promotion_run"), p("TAG")],
        vec![p("superseded_by_run"), p("TAG")],
    ] {
        let mut args = vec![p(INDEX), p("SCHEMA"), p("ADD")];
        args.extend(field);
        let _ = conn.execute("FT.ALTER", args).await;
    }
}

/// Optional provenance / keying fields a `memory_remember` caller may supply
/// (QW2). Absent fields are left unset — backfill / CU2 / harvesters populate
/// them later. `paths`/`entities` arrive pre-joined with `|`. `confidence` and
/// `transformation` carry resolved defaults (1.0 / "verbatim").
#[derive(Default)]
pub struct WriteMeta {
    pub source_ref: Option<String>,
    pub commit_sha: Option<String>,
    pub repo: Option<String>,
    pub paths: Option<String>,
    pub confidence: f32,
    pub transformation: String,
    pub supersedes: Option<String>,
    pub subject: Option<String>,
    pub relation: Option<String>,
    pub entities: Option<String>,
    // BB1 (ADR 0018): lineage + route, pre-joined (`derived_from` with `|`).
    pub derived_from: Option<String>,
    pub route: Option<String>,
    // Required by write discipline for decisions/gotchas but, before
    // 2026-11-01, validated and then DISCARDED. Stored (not indexed) now.
    pub rationale: Option<String>,
    pub root_cause: Option<String>,
    /// Who made this write, when the server runs behind a relay that verifies
    /// its callers (`caller_headers = "required"`). `None` when it does not,
    /// and then no provenance field is written and `source` stays the caller's
    /// own claim, exactly as before.
    pub caller: Option<Provenance>,
    /// Set for a legacy-door write over a record a verified caller wrote: the
    /// stored `source` is that caller's verified identity and is left as it
    /// is, since the legacy door's own `source` is only a claim.
    pub keep_source: bool,
    /// Set for every legacy-door write: the fields [`legacy_write`] decided on.
    /// The write then happens only if they are unchanged ([`write_hashes`]).
    pub legacy_seen: Option<LegacySeen>,
}

/// The verified origin of one write. The relay supplies every value: the
/// tool's arguments never do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Provenance {
    /// The identity that first wrote this record (this exact text).
    pub written_by: String,
    /// The identity that wrote the first version of this fact. It differs from
    /// `written_by` once a keyed update has replaced an earlier version.
    pub first_written_by: String,
    /// The identity making this write.
    pub updated_by: String,
    /// The relay's log entry that recorded this request.
    pub ledger_id: String,
    /// Hash of the signed request the relay verified.
    pub request_hash: String,
    /// The squire the caller ran this write through, or `""`. A note only.
    pub squire: String,
}

/// `written_by` for a record that predates provenance.
pub const UNATTRIBUTED: &str = "unattributed";

/// `updated_by` for a write that came through the legacy door, where nobody
/// verified the caller. A record such a write created reads as written by
/// this name too.
pub const UNVERIFIED: &str = "unverified";

/// The two author fields of a stored record, as stored: `""` where the record
/// predates the field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Authors {
    pub written_by: String,
    pub first_written_by: String,
}

/// The author fields for a write by `caller`.
///
/// - `own` is the record already stored under the new record's key (the same
///   text written again). Its author stays; one that predates provenance is
///   [`UNATTRIBUTED`], never the caller.
/// - `prior` is the version a keyed update replaces. The new record is the
///   caller's, and the fact's first author carries over from that version.
/// - With neither, the caller is both.
pub fn authors(own: Option<&Authors>, prior: Option<&Authors>, caller: &str) -> Authors {
    let known = |v: &str| if v.is_empty() { UNATTRIBUTED.to_string() } else { v.to_string() };
    // The first author of a stored version: its own record of it, else its writer.
    let first_of = |a: &Authors| known(if a.first_written_by.is_empty() { &a.written_by } else { &a.first_written_by });
    match (own, prior) {
        (Some(own), _) => Authors { written_by: known(&own.written_by), first_written_by: first_of(own) },
        (None, Some(prior)) => Authors { written_by: caller.to_string(), first_written_by: first_of(prior) },
        (None, None) => Authors { written_by: caller.to_string(), first_written_by: caller.to_string() },
    }
}

/// Whether a stored `deleted_at` value marks a tombstone.
pub fn is_deleted(deleted_at: &str) -> bool {
    !matches!(deleted_at, "" | "0")
}

/// Build the `HSET` argument vector for one record (base + QW2 lifecycle /
/// bi-temporal defaults + optional provenance/keying). `kind` selects the lane
/// (`"curated"` for a normal write, `"candidate"` for the CU2 Invariant
/// carve-out quarantine). A directly-authored record is active, not superseded,
/// valid from `created_at` with an open validity, `updated == created`. Shared
/// by `remember` and `remember_candidate` so the field set never diverges.
#[allow(clippy::too_many_arguments)]
fn build_record_args(
    kind: &str,
    key: &str,
    scope: &str,
    entity_type: &str,
    decay_exempt: bool,
    created_at: i64,
    text: &str,
    source: &str,
    meta: &WriteMeta,
    vec: &[f32],
) -> Vec<RedisParameter> {
    let created = created_at.to_string();
    let mut args = vec![
        p(key),
        p("scope"), p(scope),
        p("entity_type"), p(entity_type),
        p("kind"), p(kind),
        p("decay_exempt"), p(if decay_exempt { "1" } else { "0" }),
        p("created_at"), p(&created),
        p("updated_at"), p(&created),
        p("valid_from"), p(&created),
        p("valid_to"), p("0"),
        p("active"), p("1"),
        p("superseded"), p("false"),
        p("confidence"), p(&meta.confidence.to_string()),
        p("transformation"), p(&meta.transformation),
        p("text"), p(text),
    ];
    match &meta.caller {
        // Unverified caller over a verified record: the write is marked as
        // nobody's, and the verified `source` stays.
        None if meta.keep_source => args.extend([p("updated_by"), p(UNVERIFIED)]),
        // Unverified caller: `source` is whatever the caller said (unchanged),
        // and the write is marked as nobody's.
        None => args.extend([p("source"), p(source), p("updated_by"), p(UNVERIFIED)]),
        // Verified caller: `source` is the verified identity, and what the
        // caller said is kept beside it as a claim. The four `deleted_*` fields
        // are reset so that writing a deleted fact again brings it back clean.
        Some(who) => args.extend([
            p("source"), p(&who.updated_by),
            p("claimed_source"), p(source),
            p("written_by"), p(&who.written_by),
            p("first_written_by"), p(&who.first_written_by),
            p("updated_by"), p(&who.updated_by),
            p("ledger_id"), p(&who.ledger_id),
            p("request_hash"), p(&who.request_hash),
            p("squire"), p(&who.squire),
            p("deleted_by"), p(""),
            p("deleted_at"), p("0"),
            p("deleted_ledger_id"), p(""),
            p("deleted_request_hash"), p(""),
        ]),
    }
    // Optional provenance / keying fields — written only when provided. CU2
    // stores the **normalized** subject/relation here (lib.rs normalizes before
    // the call), so the field and the ledger key can never disagree.
    for (name, val) in [
        ("source_ref", &meta.source_ref),
        ("commit_sha", &meta.commit_sha),
        ("repo", &meta.repo),
        ("paths", &meta.paths),
        ("supersedes", &meta.supersedes),
        ("subject", &meta.subject),
        ("relation", &meta.relation),
        ("entities", &meta.entities),
        ("derived_from", &meta.derived_from),
        ("route", &meta.route),
        ("rationale", &meta.rationale),
        ("root_cause", &meta.root_cause),
    ] {
        if let Some(v) = val {
            args.push(p(name));
            args.push(p(v));
        }
    }
    args.push(p("vector"));
    args.push(pb(vec_to_blob(vec)));
    args
}

/// Upsert a memory record. Content-addressed key → re-remembering is idempotent.
#[allow(clippy::too_many_arguments)]
pub async fn remember(
    conn: &Connection,
    scope: &str,
    entity_type: &str,
    decay_exempt: bool,
    created_at: i64,
    text: &str,
    source: &str,
    meta: &WriteMeta,
    vec: &[f32],
) -> Result<String> {
    let key = key_for(scope, entity_type, text);
    let args = build_record_args("curated", &key, scope, entity_type, decay_exempt, created_at, text, source, meta, vec);
    write_hashes(conn, meta.legacy_seen.as_ref(), vec![args]).await?;
    Ok(key)
}

/// CU2 Invariant carve-out (ADR 0017 §Scope & safety, mechanism (a)): a keyed
/// write that would supersede a `decay_exempt` Invariant is **refused** — the
/// proposed fact is stored in the `kind=candidate` quarantine lane (invisible to
/// default recall) for `/pm-sync` review, and **no** Invariant is ever mutated.
#[allow(clippy::too_many_arguments)]
pub async fn remember_candidate(
    conn: &Connection,
    scope: &str,
    entity_type: &str,
    decay_exempt: bool,
    created_at: i64,
    text: &str,
    source: &str,
    meta: &WriteMeta,
    vec: &[f32],
) -> Result<String> {
    let key = key_for(scope, entity_type, text);
    // Candidate and curated records share the content-addressed key, so an
    // identical-text candidate would overwrite (and so DEMOTE) a curated record.
    // Refuse instead: the fact is already known.
    let existing = conn
        .execute("HMGET", vec![p(&key), p("kind")])
        .await
        .map_err(|e| anyhow!("HMGET(candidate guard): {e:?}"))?;
    if field_str(&existing, 0) == "curated" {
        return Err(anyhow!("duplicate: identical curated record already exists key={key}"));
    }
    let args = build_record_args("candidate", &key, scope, entity_type, decay_exempt, created_at, text, source, meta, vec);
    write_hashes(conn, meta.legacy_seen.as_ref(), vec![args]).await?;
    Ok(key)
}

/// The CU2 prior-live lookup query. Curated lane only: candidates and episodes
/// are also written `active=1`, and before 2026-11-01 a keyed write could
/// "supersede" a pending candidate (or be quarantined by an invariant
/// *candidate*). Pure, so the lane exclusion is unit-tested.
pub fn live_keyed_query(scope: &str, norm_subject: &str, norm_relation: &str) -> String {
    let scope = escape_tag(scope);
    format!(
        "(@scope:{{{scope}}}) (@subject:{{{s}}}) (@relation:{{{r}}}) (@active:{{1}}) -@kind:{{episodic|candidate}}",
        s = escape_tag(norm_subject),
        r = escape_tag(norm_relation),
    )
}

/// CU2 keyed-write step 2: the prior **live** record key(s) for a canonical key,
/// via one read-only `@active:{1}` search. Caller passes the **normalized**
/// subject/relation (matching the stored TAGs). Normally 0 or 1 key; more than
/// one ⇒ a prior anomaly the fuse-stage election also backstops.
pub async fn find_live_keyed(
    conn: &Connection,
    scope: &str,
    norm_subject: &str,
    norm_relation: &str,
) -> Result<Vec<String>> {
    let q = live_keyed_query(scope, norm_subject, norm_relation);
    let res = conn
        .execute(
            "FT.SEARCH",
            vec![p(INDEX), p(&q), p("NOCONTENT"), p("DIALECT"), p("2"), p("LIMIT"), p("0"), p("16")],
        )
        .await
        .map_err(|e| anyhow!("FT.SEARCH(find_live_keyed): {e:?}"))?;
    Ok(keys_from_search(&res))
}

/// W-10 M5: WATCH the keys a check was made on, so a concurrent change aborts the EXEC.
async fn watch(conn: &Connection, keys: &[&str]) -> Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    conn.execute("WATCH", keys.iter().map(|k| p(k)).collect::<Vec<RedisParameter>>())
        .await
        .map_err(|e| anyhow!("WATCH: {e:?}"))?;
    Ok(())
}

/// W-10 M5: leave no half-queued MULTI behind on error (best effort).
async fn discard(conn: &Connection) {
    let _ = conn.execute("DISCARD", vec![]).await;
}

/// W-14 LOW-1: drop every WATCH this connection holds (best effort), so a key a
/// skipped or refused call watched cannot abort a later call's EXEC on the same connection.
async fn unwatch(conn: &Connection) {
    let _ = conn.execute("UNWATCH", vec![]).await;
}

/// W-14 MED-1: a tombstone keeps `kind=candidate`, so a lifecycle write must refuse it by
/// `deleted_at`, or it brings a deleted record back to life.
fn refuse_tombstone(deleted_at: &str, key: &str) -> Result<()> {
    if is_deleted(deleted_at) {
        return Err(anyhow!("candidate deleted (tombstone) key={key}"));
    }
    Ok(())
}

/// W-10 M5: an EXEC aborted by WATCH answers nil (no replies). An empty or Nil
/// reply means NOTHING was written, so it is an error, never success.
const EXEC_ABORTED: &str = "EXEC aborted (WATCHed key changed); nothing written";

/// W-10 items 97+98: true when `e` is the WATCH-abort from `exec_ok`.
fn is_exec_aborted(e: &anyhow::Error) -> bool {
    e.to_string() == EXEC_ABORTED
}

fn exec_ok(res: &[RedisResult]) -> Result<()> {
    match res.first() {
        None | Some(RedisResult::Nil) => Err(anyhow!(EXEC_ABORTED)),
        Some(_) => Ok(()),
    }
}

/// CU2 keyed-write step 4: **atomically** stamp each prior live record
/// (`active=0, valid_to=now, superseded_by=<newkey>, superseded=true`) and write
/// the new live doc, in one `MULTI`/`EXEC` (Redis is single-threaded, so the
/// queued commands run with no interleave — ADR 0017). `priors` are the keys
/// from `find_live_keyed`; the new doc's own key is skipped (an identical-text
/// re-write must not spuriously supersede itself — principle 3). When `priors`
/// is empty the transaction is a plain create. Returns the new key.
#[allow(clippy::too_many_arguments)]
pub async fn stamp_and_write(
    conn: &Connection,
    scope: &str,
    entity_type: &str,
    decay_exempt: bool,
    created_at: i64,
    text: &str,
    source: &str,
    meta: &WriteMeta,
    vec: &[f32],
    priors: &[String],
) -> Result<String> {
    let newkey = key_for(scope, entity_type, text);
    let now = created_at.to_string();
    let new_args = build_record_args("curated", &newkey, scope, entity_type, decay_exempt, created_at, text, source, meta, vec);

    if let Some(seen) = &meta.legacy_seen {
        // A legacy-door write: the stamps and the new record go in one script,
        // which first checks that the record is as the door saw it (F-148). The
        // new record goes first: it is the one the script checks.
        let mut writes = vec![new_args];
        writes.extend(priors.iter().filter(|k| *k != &newkey).map(|k| stamp_args(k, &newkey, &now)));
        write_hashes(conn, Some(seen), writes).await?;
        return Ok(newkey);
    }
    // W-10 M5: WATCH the priors and the new key, so a concurrent change aborts the EXEC.
    let mut wk: Vec<&str> = priors.iter().map(|s| s.as_str()).collect();
    wk.push(&newkey);
    watch(conn, &wk).await?;
    conn.execute("MULTI", vec![])
        .await
        .map_err(|e| anyhow!("MULTI: {e:?}"))?;
    let txn: Result<()> = async {
        for pkey in priors {
            if pkey == &newkey {
                continue; // never supersede self (idempotent re-write)
            }
            conn.execute("HSET", stamp_args(pkey, &newkey, &now))
                .await
                .map_err(|e| anyhow!("HSET(stamp) queue: {e:?}"))?;
        }
        conn.execute("HSET", new_args)
            .await
            .map_err(|e| anyhow!("HSET(new) queue: {e:?}"))?;
        let res = conn
            .execute("EXEC", vec![])
            .await
            .map_err(|e| anyhow!("EXEC: {e:?}"))?;
        exec_ok(&res)
    }
    .await;
    if let Err(e) = txn {
        discard(conn).await;
        return Err(e);
    }
    Ok(newkey)
}

/// The `HSET` arguments that mark `pkey` as superseded by `newkey` at `now`.
fn stamp_args(pkey: &str, newkey: &str, now: &str) -> Vec<RedisParameter> {
    vec![
        p(pkey),
        p("active"), p("0"),
        p("valid_to"), p(now),
        p("superseded_by"), p(newkey),
        p("updated_at"), p(now),
        p("superseded"), p("true"),
    ]
}

/// Who writes an episode: a verified caller, or the legacy door with the fields
/// it saw on the episode's key ([`legacy_write`]).
pub enum EpisodeWriter<'a> {
    Verified(&'a Provenance),
    Legacy(&'a LegacySeen),
}

/// Episodic ingest (session history). `kind=episodic` keeps it out of the
/// default curated recall. Content-addressed by (scope, session, text) → idempotent.
/// A verified `writer` is recorded on the episode, and an episode that was
/// deleted is brought back clean. A legacy one writes only if the episode is
/// as the door saw it (F-148).
pub async fn ingest_episode(
    conn: &Connection,
    scope: &str,
    session_id: &str,
    created_at: i64,
    text: &str,
    vec: &[f32],
    writer: EpisodeWriter<'_>,
) -> Result<String> {
    let (who, seen) = match writer {
        EpisodeWriter::Verified(who) => (Some(who), None),
        EpisodeWriter::Legacy(seen) => (None, Some(seen)),
    };
    let key = episode_key_for(scope, session_id, text);
    write_hashes(conn, seen, vec![episode_args(&key, scope, session_id, created_at, text, vec, who)]).await?;
    if who.is_some() {
        // An episode has no `active` field. Drop the one a tombstone left.
        conn.execute("HDEL", vec![p(&key), p("active")])
            .await
            .map_err(|e| anyhow!("HDEL(episode): {e:?}"))?;
    }
    Ok(key)
}

/// The `HSET` arguments for one episode. Pure, so the shape is unit-tested.
fn episode_args(
    key: &str,
    scope: &str,
    session_id: &str,
    created_at: i64,
    text: &str,
    vec: &[f32],
    who: Option<&Provenance>,
) -> Vec<RedisParameter> {
    let mut args = vec![
        p(key),
        p("scope"), p(scope),
        p("entity_type"), p("episode"),
        p("kind"), p("episodic"),
        p("session_id"), p(session_id),
        p("decay_exempt"), p("0"),
        p("created_at"), p(&created_at.to_string()),
        p("text"), p(text),
    ];
    if let Some(who) = who {
        args.extend([
            p("written_by"), p(&who.written_by),
            p("first_written_by"), p(&who.first_written_by),
            p("updated_by"), p(&who.updated_by),
            p("ledger_id"), p(&who.ledger_id),
            p("request_hash"), p(&who.request_hash),
            p("squire"), p(&who.squire),
            p("deleted_by"), p(""),
            p("deleted_at"), p("0"),
            p("deleted_ledger_id"), p(""),
            p("deleted_request_hash"), p(""),
        ]);
    } else {
        args.extend([p("updated_by"), p(UNVERIFIED)]);
    }
    args.extend([p("vector"), pb(vec_to_blob(vec))]);
    args
}

#[derive(Debug, Clone, Default)]
pub struct Record {
    pub key: String,
    pub text: String,
    pub entity_type: String,
    pub created_at: i64,
    pub decay_exempt: bool,
    // --- CU2 additive reads (ADR 0017). Missing ⇒ empty / active=true /
    // valid_to=0 — an un-keyed / un-migrated record reads as a live, un-keyed
    // pass-through, so nothing regresses. ---
    pub subject: String,
    pub relation: String,
    /// Read for audit/forward-compat (CU2 spec requires the additive read).
    /// Query-time liveness is enforced by the `@active:{1}` filter and the
    /// created_at/valid_to election, so this field is not itself branched on.
    #[allow(dead_code)]
    pub active: bool,
    pub valid_to: i64,
    pub superseded_by: String,
    /// QW2 confidence (missing ⇒ 1.0). Used by ranking when confidence_weight > 0.
    pub confidence: f32,
    /// A tombstone (`deleted_at` set). Its text is served by no read, in any
    /// mode: `include_history`, `as_of` and `include_episodes` drop the
    /// `active` filter, so those reads test this field.
    pub deleted: bool,
}

/// Vector-KNN lane: scope-scoped ANN, NOCONTENT → keys ranked by similarity.
/// `filter` is an extra RediSearch clause (e.g. `-@kind:{episodic}`).
pub async fn knn_keys(conn: &Connection, scope: &str, filter: &str, query_vec: &[f32], k: usize) -> Result<Vec<String>> {
    let scope = escape_tag(scope);
    let q = format!("(@scope:{{{scope}}} {filter})=>[KNN {k} @vector $BLOB AS vscore]");
    let res = conn
        .execute(
            "FT.SEARCH",
            vec![
                p(INDEX), p(&q),
                p("PARAMS"), p("2"), p("BLOB"), pb(vec_to_blob(query_vec)),
                p("SORTBY"), p("vscore"), p("NOCONTENT"), p("DIALECT"), p("2"),
                p("LIMIT"), p("0"), p(&k.to_string()),
            ],
        )
        .await
        .map_err(|e| anyhow!("FT.SEARCH(knn): {e:?}"))?;
    Ok(keys_from_search(&res))
}

/// Full-text (BM25) lane: scope-scoped match on the `text` field.
pub async fn text_keys(conn: &Connection, scope: &str, filter: &str, terms: &str, k: usize) -> Result<Vec<String>> {
    let scope = escape_tag(scope);
    let q = format!("(@scope:{{{scope}}}) {filter} (@text:({terms}))");
    let res = conn
        .execute(
            "FT.SEARCH",
            vec![p(INDEX), p(&q), p("NOCONTENT"), p("DIALECT"), p("2"), p("LIMIT"), p("0"), p(&k.to_string())],
        )
        .await
        .map_err(|e| anyhow!("FT.SEARCH(text): {e:?}"))?;
    Ok(keys_from_search(&res))
}

/// SessionStart brief lane (QW1 / ADR 0016): a **pure TAG/NUMERIC** partition
/// query — `@scope` + `@entity_type`, `-@kind:{episodic}`, `SORTBY created_at
/// DESC`. There is **NO** `KNN`, **NO** `$BLOB`, **NO** `@vector` clause and no
/// query embedding: this path must never touch the Ollama/embedder path. Uses
/// NOCONTENT (flat reply — the only shape spin-sdk's RedisResult can represent;
/// see note below) so keys come back already ordered `created_at DESC`.
/// The pure TAG/NUMERIC brief partition query (no embed — ADR 0016 holds on the
/// resume hot path). ADR 0019 (decision 5): every partition query now appends
/// `@active:{1}` so the brief surfaces only the LIVE version of a keyed record
/// (correctly hides a superseded `current_state` or a superseded checkpoint). A
/// no-op for un-keyed Invariants/Decisions (QW2 backfilled them `active=1`).
///
/// The `candidate` lane is excluded too: distiller candidates and CU2
/// Invariant-carve-out quarantines are written `active=1` (they share
/// `build_record_args`), so filtering on `@active` alone let UNREVIEWED
/// candidates render in the brief as if they were curated facts.
pub fn brief_query(scope: &str, entity_type: &str) -> String {
    let scope = escape_tag(scope);
    format!("(@scope:{{{scope}}}) (@entity_type:{{{entity_type}}}) -@kind:{{episodic|candidate}} (@active:{{1}})")
}

pub async fn brief_keys(conn: &Connection, scope: &str, entity_type: &str, cap: usize) -> Result<Vec<String>> {
    let q = brief_query(scope, entity_type);
    let res = conn
        .execute(
            "FT.SEARCH",
            vec![
                p(INDEX), p(&q),
                p("SORTBY"), p("created_at"), p("DESC"),
                p("NOCONTENT"), p("DIALECT"), p("2"),
                p("LIMIT"), p("0"), p(&cap.to_string()),
            ],
        )
        .await
        .map_err(|e| anyhow!("FT.SEARCH(brief): {e:?}"))?;
    Ok(keys_from_search(&res))
}

/// The fields `fetch_record` reads, in HMGET order. `record_from_fields` indexes this reply
/// by position, so the two stay in step through this one list (W-10 H1).
const RECORD_FIELDS: [&str; 11] = [
    "text", "entity_type", "created_at", "decay_exempt",
    // CU2 additive reads.
    "subject", "relation", "active", "valid_to", "superseded_by", "confidence",
    "deleted_at",
];

/// A record from an HMGET reply laid out as `RECORD_FIELDS`.
fn record_from_fields(key: &str, f: &[RedisResult]) -> Record {
    let at = |name: &str| {
        let i = RECORD_FIELDS.iter().position(|n| *n == name).expect("field is listed");
        field_str(f, i)
    };
    // `active` missing => live (a pre-QW2 record has no `active` field but must
    // not vanish from history/as_of reads); only an explicit "0" is inactive.
    Record {
        key: key.to_string(),
        text: at("text"),
        entity_type: at("entity_type"),
        created_at: at("created_at").parse().unwrap_or(0),
        decay_exempt: at("decay_exempt") == "1",
        subject: at("subject"),
        relation: at("relation"),
        active: at("active") != "0",
        valid_to: at("valid_to").parse().unwrap_or(0),
        superseded_by: at("superseded_by"),
        confidence: at("confidence").parse().unwrap_or(1.0),
        deleted: is_deleted(&at("deleted_at")),
    }
}

pub async fn fetch_record(conn: &Connection, key: &str) -> Result<Record> {
    let mut args = vec![p(key)];
    args.extend(RECORD_FIELDS.iter().map(|n| p(n)));
    let f = conn
        .execute("HMGET", args)
        .await
        .map_err(|e| anyhow!("HMGET: {e:?}"))?;
    Ok(record_from_fields(key, &f))
}

// FT.SEARCH NOCONTENT reply is flat: [count, key, key, ...].
fn keys_from_search(res: &[RedisResult]) -> Vec<String> {
    res.iter()
        .skip(1)
        .filter_map(|r| match r {
            RedisResult::Binary(b) => Some(String::from_utf8_lossy(b).to_string()),
            RedisResult::Status(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

fn field_str(res: &[RedisResult], i: usize) -> String {
    match res.get(i) {
        Some(RedisResult::Binary(b)) => String::from_utf8_lossy(b).to_string(),
        Some(RedisResult::Status(s)) => s.clone(),
        _ => String::new(),
    }
}

/// FT.SEARCH replies lead with the total match count (element 0) — an Int64, or
/// occasionally a Status/Binary string. Parse it robustly (0 when absent).
fn count_from_search(res: &[RedisResult]) -> i64 {
    match res.first() {
        Some(RedisResult::Int64(n)) => *n,
        Some(RedisResult::Status(s)) => s.parse().unwrap_or(0),
        Some(RedisResult::Binary(b)) => String::from_utf8_lossy(b).parse().unwrap_or(0),
        _ => 0,
    }
}

// --- BB1 (ADR 0018): deterministic enumerate/count (no-embed) + raw-distance NN ---

/// Decode a little-endian f32 blob back to a vector (inverse of `vec_to_blob`).
/// Trailing bytes that don't complete a 4-byte f32 are ignored (defensive).
pub fn blob_to_vec(b: &[u8]) -> Vec<f32> {
    b.chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// **Raw cosine distance** `1 - cos(a,b)` — the exact quantity RediSearch's
/// `DISTANCE_METRIC COSINE` computes as `vscore`, recomputed deterministically
/// from the stored vectors (spin-sdk's flat `RedisResult` cannot carry the
/// nested `RETURN vscore` reply, so we read the neighbour's own vector and
/// compute the distance here — same number, no reply-shape dependency).
/// A zero-norm vector yields the max distance `1.0` (fail-open to "far").
pub fn cosine_distance(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for i in 0..n {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    if na == 0.0 || nb == 0.0 {
        return 1.0;
    }
    1.0 - dot / (na.sqrt() * nb.sqrt())
}

/// The **no-embed** `memory_episodes_since` query (finding d). Pure so the project-b
/// source-exclusion is unit-provable: it ALWAYS appends `-@scope:{project-b}` and
/// carries **no** `$BLOB`/`@vector`/KNN clause. `created_at ≥ since` (inclusive).
pub fn episodes_since_query(scope: &str, since: i64) -> String {
    let scope = escape_tag(scope);
    format!("(@kind:{{episodic}}) (@scope:{{{scope}}}) -@scope:{{project\\-b}} (@created_at:[{since} +inf])")
}

/// The **no-embed** per-lane stats query (a scope+kind TAG partition). Pure.
pub fn lane_query(scope: &str, kind: &str) -> String {
    let scope = escape_tag(scope);
    format!("(@scope:{{{scope}}}) (@kind:{{{kind}}})")
}

/// One enumerated episode reference (finding d) — enough for the distiller to
/// group by `session_id` and reconstruct the raw-transcript segment.
#[derive(Debug, Clone)]
pub struct EpisodeRef {
    pub key: String,
    pub session_id: String,
    pub created_at: i64,
}

/// Enumerate episodes for a scope with `created_at ≥ since`, **time-sorted**
/// ASC, deterministically (no-embed). The query hard-excludes project-b at the
/// source (`-@scope:{project-b}`). Two calls over an unchanged corpus return an
/// identical ordered list (Acceptance #8). Caller MUST reject `scope=project-b`.
/// A deleted episode (a tombstone) is left out after the search, so a page can
/// hold fewer than `limit` episodes.
pub async fn episodes_since(
    conn: &Connection,
    scope: &str,
    since: i64,
    limit: usize,
) -> Result<Vec<EpisodeRef>> {
    let q = episodes_since_query(scope, since);
    let res = conn
        .execute(
            "FT.SEARCH",
            vec![
                p(INDEX), p(&q),
                p("SORTBY"), p("created_at"), p("ASC"),
                p("NOCONTENT"), p("DIALECT"), p("2"),
                p("LIMIT"), p("0"), p(&limit.to_string()),
            ],
        )
        .await
        .map_err(|e| anyhow!("FT.SEARCH(episodes_since): {e:?}"))?;
    let keys = keys_from_search(&res);
    let mut out = Vec::with_capacity(keys.len());
    for key in keys {
        let f = conn
            .execute("HMGET", vec![p(&key), p("session_id"), p("created_at"), p("deleted_at")])
            .await
            .map_err(|e| anyhow!("HMGET(episode meta): {e:?}"))?;
        if is_deleted(&field_str(&f, 2)) {
            continue;
        }
        out.push(EpisodeRef {
            key,
            session_id: field_str(&f, 0),
            created_at: field_str(&f, 1).parse().unwrap_or(0),
        });
    }
    Ok(out)
}

/// Per-lane counts + created_at extremes for a scope (no-embed). One count
/// search + (when non-empty) an oldest/newest key lookup that reads created_at.
#[derive(Debug, Clone, Default)]
pub struct LaneStats {
    pub count: i64,
    pub oldest: Option<i64>,
    pub newest: Option<i64>,
}

/// Fetch just `created_at` for a key (used by lane_stats extremes).
async fn fetch_created_at(conn: &Connection, key: &str) -> i64 {
    match conn.execute("HMGET", vec![p(key), p("created_at")]).await {
        Ok(f) => field_str(&f, 0).parse().unwrap_or(0),
        Err(_) => 0,
    }
}

/// Per-lane stats for one `kind` (`episodic`/`curated`/`candidate`) in a scope.
/// Pure TAG/NUMERIC — **no embed** (ADR 0016). Count comes from the ASC search's
/// leading count element; oldest = ASC first key, newest = DESC first key.
pub async fn lane_stats(conn: &Connection, scope: &str, kind: &str) -> Result<LaneStats> {
    let q = lane_query(scope, kind);
    // ASC: count + oldest key in one round trip.
    let asc = conn
        .execute(
            "FT.SEARCH",
            vec![
                p(INDEX), p(&q),
                p("SORTBY"), p("created_at"), p("ASC"),
                p("NOCONTENT"), p("DIALECT"), p("2"),
                p("LIMIT"), p("0"), p("1"),
            ],
        )
        .await
        .map_err(|e| anyhow!("FT.SEARCH(lane_stats asc): {e:?}"))?;
    let count = count_from_search(&asc);
    if count == 0 {
        return Ok(LaneStats::default());
    }
    let oldest_key = keys_from_search(&asc).into_iter().next();
    let desc = conn
        .execute(
            "FT.SEARCH",
            vec![
                p(INDEX), p(&q),
                p("SORTBY"), p("created_at"), p("DESC"),
                p("NOCONTENT"), p("DIALECT"), p("2"),
                p("LIMIT"), p("0"), p("1"),
            ],
        )
        .await
        .map_err(|e| anyhow!("FT.SEARCH(lane_stats desc): {e:?}"))?;
    let newest_key = keys_from_search(&desc).into_iter().next();
    let oldest = match oldest_key {
        Some(k) => Some(fetch_created_at(conn, &k).await),
        None => None,
    };
    let newest = match newest_key {
        Some(k) => Some(fetch_created_at(conn, &k).await),
        None => None,
    };
    Ok(LaneStats { count, oldest, newest })
}

/// One curated neighbour with the **raw** cosine distance (the dedup signal).
#[derive(Debug, Clone)]
pub struct Neighbor {
    pub key: String,
    pub cosine_distance: f32,
    pub entity_type: String,
    pub text: String,
}

/// Raw-distance KNN over the curated lane (finding b): ANN-select the top-k
/// candidate keys (RediSearch HNSW), then read each neighbour's stored vector and
/// compute the **raw cosine distance** vs. `query_vec` — the absolute similarity
/// the fused recall `score` cannot express. Sorted nearest-first. `filter`
/// restricts the lane (the caller passes the curated-only prefilter). A deleted
/// record (a tombstone) is never a neighbour, whatever the lane.
pub async fn knn_scored(
    conn: &Connection,
    scope: &str,
    filter: &str,
    query_vec: &[f32],
    k: usize,
) -> Result<Vec<Neighbor>> {
    let keys = knn_keys(conn, scope, filter, query_vec, k).await?;
    let mut out = Vec::with_capacity(keys.len());
    for key in keys {
        let f = conn
            .execute("HMGET", vec![p(&key), p("vector"), p("entity_type"), p("text"), p("deleted_at")])
            .await
            .map_err(|e| anyhow!("HMGET(neighbor): {e:?}"))?;
        if is_deleted(&field_str(&f, 3)) {
            continue;
        }
        let vblob = match f.first() {
            Some(RedisResult::Binary(b)) => b.clone(),
            _ => Vec::new(),
        };
        let nvec = blob_to_vec(&vblob);
        let dist = if nvec.is_empty() { 1.0 } else { cosine_distance(query_vec, &nvec) };
        out.push(Neighbor {
            key,
            cosine_distance: dist,
            entity_type: field_str(&f, 1),
            text: field_str(&f, 2),
        });
    }
    out.sort_by(|a, b| a.cosine_distance.partial_cmp(&b.cosine_distance).unwrap_or(std::cmp::Ordering::Equal));
    Ok(out)
}

// --- AUTOLEARN (ADR 0020): candidate lane listing, promotion, rollback, audit ---

/// Audit stream for a scope. Outside the `mem:` prefix: never indexed.
pub fn audit_stream(scope: &str) -> String {
    format!("memaudit:{scope}")
}

/// `fields` plus `by`, the verified caller, when there is one. Without one the
/// entry is exactly what it was before callers were verified.
fn with_by<'a>(fields: &[(&'a str, &'a str)], who: Option<&'a Provenance>) -> Vec<(&'a str, &'a str)> {
    let mut out = fields.to_vec();
    if let Some(who) = who {
        out.push(("by", &who.updated_by));
    }
    out
}

/// Append one audit event (best-effort: an audit write failure is reported to
/// the caller but never undoes the state change it describes).
pub async fn audit(conn: &Connection, scope: &str, fields: &[(&str, &str)]) -> Result<()> {
    let mut args = vec![p(&audit_stream(scope)), p("MAXLEN"), p("~"), p("20000"), p("*")];
    for (k, v) in fields {
        args.push(p(k));
        args.push(p(v));
    }
    conn.execute("XADD", args).await.map_err(|e| anyhow!("XADD(audit): {e:?}"))?;
    Ok(())
}

pub async fn audit_len(conn: &Connection, scope: &str) -> i64 {
    match conn.execute("XLEN", vec![p(&audit_stream(scope))]).await {
        Ok(r) => match r.first() {
            Some(RedisResult::Int64(n)) => *n,
            _ => 0,
        },
        Err(_) => 0,
    }
}

/// Candidate-lane query for a resolution filter. Pure. `open` = a candidate
/// with no terminal resolution; `promoted` records are curated now (same key).
/// KNN prefilter for the OPEN candidate lane (memory_nn lane=candidate).
pub fn open_candidate_filter() -> &'static str {
    "@kind:{candidate} -@resolution:{promoted|rejected|duplicate|rolled_back}"
}

pub fn candidates_query(scope: &str, resolution: &str) -> String {
    let scope = escape_tag(scope);
    let terminal = "promoted|rejected|duplicate|rolled_back";
    match resolution {
        "open" => format!("(@scope:{{{scope}}}) (@kind:{{candidate}}) -@resolution:{{{terminal}}}"),
        "all" => format!("(@scope:{{{scope}}}) ((@kind:{{candidate}}) | (@resolution:{{promoted}}))"),
        "promoted" => format!("(@scope:{{{scope}}}) (@resolution:{{promoted}})"),
        r => format!("(@scope:{{{scope}}}) (@kind:{{candidate}}) (@resolution:{{{}}})", escape_tag(r)),
    }
}

pub async fn count_query(conn: &Connection, q: &str) -> Result<i64> {
    let res = conn
        .execute("FT.SEARCH", vec![p(INDEX), p(q), p("NOCONTENT"), p("DIALECT"), p("2"), p("LIMIT"), p("0"), p("0")])
        .await
        .map_err(|e| anyhow!("FT.SEARCH(count): {e:?}"))?;
    Ok(count_from_search(&res))
}

pub const CANDIDATE_FIELDS: &[&str] = &[
    "text", "entity_type", "created_at", "confidence", "derived_from", "route",
    "source_ref", "subject", "relation", "resolution", "kind", "supersedes",
    "rationale", "root_cause", "promotion_run", "gate",
];

/// List candidate-lane records as (key, field map), created_at ASC. No-embed.
/// A deleted candidate (a tombstone) is left out after the search.
pub async fn list_candidates(
    conn: &Connection,
    scope: &str,
    resolution: &str,
    limit: usize,
) -> Result<Vec<(String, Vec<(String, String)>)>> {
    let q = candidates_query(scope, resolution);
    let res = conn
        .execute(
            "FT.SEARCH",
            vec![
                p(INDEX), p(&q), p("SORTBY"), p("created_at"), p("ASC"),
                p("NOCONTENT"), p("DIALECT"), p("2"), p("LIMIT"), p("0"), p(&limit.to_string()),
            ],
        )
        .await
        .map_err(|e| anyhow!("FT.SEARCH(candidates): {e:?}"))?;
    let mut out = Vec::new();
    for key in keys_from_search(&res) {
        let mut args = vec![p(&key)];
        args.extend(CANDIDATE_FIELDS.iter().map(|f| p(f)));
        args.push(p("deleted_at"));
        let f = conn.execute("HMGET", args).await.map_err(|e| anyhow!("HMGET(candidate): {e:?}"))?;
        if is_deleted(&field_str(&f, CANDIDATE_FIELDS.len())) {
            continue;
        }
        let fields = CANDIDATE_FIELDS
            .iter()
            .enumerate()
            .map(|(i, name)| (name.to_string(), field_str(&f, i)))
            .filter(|(_, v)| !v.is_empty())
            .collect();
        out.push((key, fields));
    }
    Ok(out)
}

/// Types the promoter may never write (server-side backstop of gate G1).
pub fn human_only_type(entity_type: &str) -> bool {
    matches!(entity_type, "invariant" | "project_state")
}

/// Union two `|`-joined lineage lists, preserving first-seen order. Pure.
pub fn merge_lineage(a: &str, extra: &[String]) -> String {
    let mut seen: Vec<String> = Vec::new();
    for x in a.split('|').map(str::to_string).chain(extra.iter().cloned()) {
        if !x.is_empty() && !seen.contains(&x) {
            seen.push(x);
        }
    }
    seen.join("|")
}

#[derive(Debug, Default)]
pub struct PromoteOutcome {
    pub superseded: Vec<String>,
}

/// Promote a candidate in place (same content-addressed key) to curated, in one
/// MULTI/EXEC with the CU2 stamping of any live keyed prior. Refuses: a record
/// that is not an open candidate; a human-only type; a keyed prior that is an
/// invariant (the CU2 carve-out). `created_at` becomes the promotion time (so
/// the CU2 election and decay see it as new knowledge); the distillation time is
/// kept in `distilled_at`. `who` is the verified caller, when there is one: the
/// record then says who promoted it and under which ledger entry.
#[allow(clippy::too_many_arguments)]
pub async fn promote(
    conn: &Connection,
    scope: &str,
    key: &str,
    run_id: &str,
    gate: &str,
    merge_df: &[String],
    now: i64,
    who: Option<&Provenance>,
) -> Result<PromoteOutcome> {
    let out = promote_watched(conn, scope, key, run_id, gate, merge_df, now, who).await;
    if out.is_err() {
        // W-14 LOW-1: an early refusal leaves its WATCH on the connection.
        unwatch(conn).await;
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn promote_watched(
    conn: &Connection,
    scope: &str,
    key: &str,
    run_id: &str,
    gate: &str,
    merge_df: &[String],
    now: i64,
    who: Option<&Provenance>,
) -> Result<PromoteOutcome> {
    watch(conn, &[key]).await?;
    let f = conn
        .execute(
            "HMGET",
            vec![p(key), p("kind"), p("resolution"), p("entity_type"), p("subject"), p("relation"), p("derived_from"), p("created_at"), p("deleted_at")],
        )
        .await
        .map_err(|e| anyhow!("HMGET(promote): {e:?}"))?;
    let (kind, resolution, etype) = (field_str(&f, 0), field_str(&f, 1), field_str(&f, 2));
    let (subject, relation, df, created) = (field_str(&f, 3), field_str(&f, 4), field_str(&f, 5), field_str(&f, 6));
    if kind != "candidate" {
        return Err(anyhow!("not a candidate (kind='{kind}') key={key}"));
    }
    refuse_tombstone(&field_str(&f, 7), key)?;
    if crate::ontology::TERMINAL_RESOLUTIONS.contains(&resolution.as_str()) {
        return Err(anyhow!("candidate already resolved ({resolution}) key={key}"));
    }
    if human_only_type(&etype) {
        return Err(anyhow!("held: entity_type '{etype}' is human-only (ADR 0020) key={key}"));
    }
    let mut priors: Vec<String> = Vec::new();
    if etype == "current_state" && !subject.is_empty() && !relation.is_empty() {
        priors = find_live_keyed(conn, scope, &subject, &relation).await?;
        priors.retain(|k| k != key);
        // W-10 M5: watch the priors BEFORE they are read, so a change after the check aborts.
        let wk: Vec<&str> = priors.iter().map(|s| s.as_str()).collect();
        watch(conn, &wk).await?;
        for pk in &priors {
            let r = fetch_record(conn, pk).await?;
            if r.entity_type == "invariant" {
                return Err(anyhow!("held: keyed prior {pk} is an Invariant (CU2 carve-out) key={key}"));
            }
        }
    }
    let now_s = now.to_string();
    let lineage = merge_lineage(&df, merge_df);
    conn.execute("MULTI", vec![]).await.map_err(|e| anyhow!("MULTI: {e:?}"))?;
    let txn: Result<()> = async {
        for pk in &priors {
            conn.execute(
                "HSET",
                vec![
                    p(pk), p("active"), p("0"), p("valid_to"), p(&now_s), p("superseded_by"), p(key),
                    p("superseded_by_run"), p(run_id), p("updated_at"), p(&now_s), p("superseded"), p("true"),
                ],
            )
            .await
            .map_err(|e| anyhow!("HSET(stamp) queue: {e:?}"))?;
        }
        let mut promoted = vec![
            p(key), p("kind"), p("curated"), p("resolution"), p("promoted"), p("promotion_run"), p(run_id),
            p("gate"), p(gate), p("distilled_at"), p(&created), p("created_at"), p(&now_s),
            p("updated_at"), p(&now_s), p("valid_from"), p(&now_s), p("valid_to"), p("0"),
            p("active"), p("1"), p("superseded"), p("false"), p("derived_from"), p(&lineage),
        ];
        promoted.extend(promotion_stamp(who));
        conn.execute("HSET", promoted).await.map_err(|e| anyhow!("HSET(promote) queue: {e:?}"))?;
        let res = conn.execute("EXEC", vec![]).await.map_err(|e| anyhow!("EXEC: {e:?}"))?;
        exec_ok(&res)
    }
    .await;
    if let Err(e) = txn {
        discard(conn).await;
        return Err(e);
    }
    let sup = priors.join("|");
    let _ = audit(conn, scope, &with_by(&[("run", run_id), ("action", "promote"), ("key", key), ("gate", gate), ("superseded", &sup), ("ts", &now_s)], who)).await;
    Ok(PromoteOutcome { superseded: priors })
}

/// Who a promote, a resolve or a rollback says changed the record: the name
/// goes in `by_field` and in `updated_by`.
///
/// Through the legacy door nobody verified the caller, so both say
/// [`UNVERIFIED`]. Without that, a record a verified caller last touched would
/// go on naming them after somebody unknown changed it (F-023).
fn lifecycle_stamp(who: Option<&Provenance>, by_field: &str) -> Vec<RedisParameter> {
    let by = who.map_or(UNVERIFIED, |w| w.updated_by.as_str());
    vec![p(by_field), p(by), p("updated_by"), p(by)]
}

/// [`lifecycle_stamp`] for a promotion, plus the ledger entry it ran under.
/// A legacy promotion has no entry, so it empties the two fields: an earlier
/// verified promotion of the same record (rolled back since) must not lend
/// its entry to this one.
fn promotion_stamp(who: Option<&Provenance>) -> Vec<RedisParameter> {
    let (ledger_id, request_hash) = who.map_or(("", ""), |w| (w.ledger_id.as_str(), w.request_hash.as_str()));
    let mut stamp = lifecycle_stamp(who, "promoted_by");
    stamp.extend([p("promoted_ledger_id"), p(ledger_id), p("promoted_request_hash"), p(request_hash)]);
    stamp
}

/// Terminal non-promotion outcome for an open candidate (kept for audit).
#[allow(clippy::too_many_arguments)]
pub async fn resolve_candidate(
    conn: &Connection,
    scope: &str,
    key: &str,
    run_id: &str,
    resolution: &str,
    reason: &str,
    duplicate_of: Option<&str>,
    now: i64,
    who: Option<&Provenance>,
) -> Result<()> {
    // W-14 LOW-2: WATCH before the read, refuse a tombstone, write in MULTI/EXEC.
    watch(conn, &[key]).await?;
    let out = resolve_watched(conn, scope, key, run_id, resolution, reason, duplicate_of, now, who).await;
    if out.is_err() {
        unwatch(conn).await;
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn resolve_watched(
    conn: &Connection,
    scope: &str,
    key: &str,
    run_id: &str,
    resolution: &str,
    reason: &str,
    duplicate_of: Option<&str>,
    now: i64,
    who: Option<&Provenance>,
) -> Result<()> {
    let f = conn
        .execute("HMGET", vec![p(key), p("kind"), p("resolution"), p("deleted_at")])
        .await
        .map_err(|e| anyhow!("HMGET(resolve): {e:?}"))?;
    if field_str(&f, 0) != "candidate" {
        return Err(anyhow!("not a candidate key={key}"));
    }
    refuse_tombstone(&field_str(&f, 2), key)?;
    let cur = field_str(&f, 1);
    if crate::ontology::TERMINAL_RESOLUTIONS.contains(&cur.as_str()) {
        return Err(anyhow!("candidate already resolved ({cur}) key={key}"));
    }
    let now_s = now.to_string();
    let mut args = vec![
        p(key), p("resolution"), p(resolution), p("resolution_reason"), p(reason),
        p("resolution_run"), p(run_id), p("resolved_at"), p(&now_s),
    ];
    if let Some(d) = duplicate_of {
        args.push(p("duplicate_of"));
        args.push(p(d));
    }
    args.extend(lifecycle_stamp(who, "resolved_by"));
    conn.execute("MULTI", vec![]).await.map_err(|e| anyhow!("MULTI: {e:?}"))?;
    let txn: Result<()> = async {
        conn.execute("HSET", args).await.map_err(|e| anyhow!("HSET(resolve) queue: {e:?}"))?;
        let res = conn.execute("EXEC", vec![]).await.map_err(|e| anyhow!("EXEC: {e:?}"))?;
        exec_ok(&res)
    }
    .await;
    if let Err(e) = txn {
        discard(conn).await;
        return Err(e);
    }
    let _ = audit(conn, scope, &with_by(&[("run", run_id), ("action", resolution), ("key", key), ("reason", reason), ("target", duplicate_of.unwrap_or("")), ("ts", &now_s)], who)).await;
    Ok(())
}

#[derive(Debug, Default)]
pub struct RollbackReport {
    pub rolled_back: Vec<String>,
    pub restored: Vec<String>,
    pub skipped: Vec<(String, String)>,
}

/// Search keys for a pure query (NOCONTENT, up to `limit`).
async fn search_keys(conn: &Connection, q: &str, limit: usize) -> Result<Vec<String>> {
    let res = conn
        .execute("FT.SEARCH", vec![p(INDEX), p(q), p("NOCONTENT"), p("DIALECT"), p("2"), p("LIMIT"), p("0"), p(&limit.to_string())])
        .await
        .map_err(|e| anyhow!("FT.SEARCH: {e:?}"))?;
    Ok(keys_from_search(&res))
}

pub fn promoted_by_run_query(scope: &str, run_id: &str) -> String {
    let scope = escape_tag(scope);
    format!("(@scope:{{{scope}}}) (@promotion_run:{{{}}}) (@resolution:{{promoted}})", escape_tag(run_id))
}

pub fn stamped_by_query(scope: &str, promoted_key: &str, run_id: &str) -> String {
    let scope = escape_tag(scope);
    format!(
        "(@scope:{{{scope}}}) (@superseded_by:{{{}}}) (@superseded_by_run:{{{}}})",
        escape_tag(promoted_key),
        escape_tag(run_id)
    )
}

/// Undo promotions (by key, or every promotion of a run): the promoted record
/// returns to the candidate lane (`resolution=rolled_back`) and every record it
/// superseded in that run is made live again. Never deletes. A promoted record
/// that has itself been superseded since is skipped (restoring its prior would
/// leave two live versions of one key).
///
/// A deleted record stays deleted. A promoted record that is now a tombstone
/// is skipped, and a superseded record that is now a tombstone is not restored.
/// Both are named in `skipped`: only writing the fact again undoes a delete.
/// `who` is the verified caller, when there is one.
pub async fn rollback(
    conn: &Connection,
    scope: &str,
    key: Option<&str>,
    run_id: Option<&str>,
    reason: &str,
    now: i64,
    who: Option<&Provenance>,
) -> Result<RollbackReport> {
    let targets = match (key, run_id) {
        (Some(k), _) => vec![k.to_string()],
        (None, Some(r)) => search_keys(conn, &promoted_by_run_query(scope, r), 1000).await?,
        _ => return Err(anyhow!("key or run_id required")),
    };
    let now_s = now.to_string();
    let mut rep = RollbackReport::default();
    for pk in targets {
        watch(conn, &[pk.as_str()]).await?;
        let f = conn
            .execute("HMGET", vec![p(&pk), p("resolution"), p("active"), p("promotion_run"), p("deleted_at")])
            .await
            .map_err(|e| anyhow!("HMGET(rollback): {e:?}"))?;
        let (res, active, prun) = (field_str(&f, 0), field_str(&f, 1), field_str(&f, 2));
        if res != "promoted" {
            rep.skipped.push((pk, format!("not promoted (resolution='{res}')")));
            unwatch(conn).await;
            continue;
        }
        if is_deleted(&field_str(&f, 3)) {
            rep.skipped.push((pk, "deleted since promotion; it stays a tombstone and nothing is restored".into()));
            unwatch(conn).await;
            continue;
        }
        if active == "0" {
            rep.skipped.push((pk, "superseded since promotion; roll back the later change first".into()));
            unwatch(conn).await;
            continue;
        }
        let mut priors = Vec::new();
        // W-14 MED-2: watch every candidate prior BEFORE its deleted_at is read, so a delete
        // between the check and EXEC aborts the EXEC instead of being overwritten.
        let found = search_keys(conn, &stamped_by_query(scope, &pk, &prun), 64).await?;
        let fk: Vec<&str> = found.iter().map(|s| s.as_str()).collect();
        watch(conn, &fk).await?;
        for prior in found {
            let d = conn
                .execute("HMGET", vec![p(&prior), p("deleted_at")])
                .await
                .map_err(|e| anyhow!("HMGET(rollback prior): {e:?}"))?;
            if is_deleted(&field_str(&d, 0)) {
                rep.skipped.push((prior, format!("deleted since {pk} superseded it; it stays a tombstone")));
            } else {
                priors.push(prior);
            }
        }
        let mut demoted = vec![
            p(&pk), p("kind"), p("candidate"), p("resolution"), p("rolled_back"),
            p("rolled_back_at"), p(&now_s), p("rollback_reason"), p(reason), p("updated_at"), p(&now_s),
        ];
        demoted.extend(lifecycle_stamp(who, "rolled_back_by"));
        // W-10 M5 / W-14 MED-2: the record and every prior are already watched above.
        conn.execute("MULTI", vec![]).await.map_err(|e| anyhow!("MULTI: {e:?}"))?;
        let txn: Result<()> = async {
            conn.execute("HSET", demoted).await.map_err(|e| anyhow!("HSET(rollback) queue: {e:?}"))?;
            for prior in &priors {
                conn.execute(
                    "HSET",
                    vec![p(prior), p("active"), p("1"), p("valid_to"), p("0"), p("superseded"), p("false"), p("updated_at"), p(&now_s)],
                )
                .await
                .map_err(|e| anyhow!("HSET(restore) queue: {e:?}"))?;
                conn.execute("HDEL", vec![p(prior), p("superseded_by"), p("superseded_by_run")])
                    .await
                    .map_err(|e| anyhow!("HDEL(restore) queue: {e:?}"))?;
            }
            let res = conn.execute("EXEC", vec![]).await.map_err(|e| anyhow!("EXEC: {e:?}"))?;
            exec_ok(&res)
        }
        .await;
        if let Err(e) = txn {
            discard(conn).await;
            // A target whose WATCHed key changed under us wrote nothing: record it
            // and carry on with the rest. Any other failure still stops the run.
            if is_exec_aborted(&e) {
                rep.skipped.push((pk, "EXEC aborted (a watched key changed during rollback); nothing written for this target".into()));
                continue;
            }
            return Err(e);
        }
        let restored = priors.join("|");
        let _ = audit(conn, scope, &with_by(&[("run", &prun), ("action", "rollback"), ("key", &pk), ("restored", &restored), ("reason", reason), ("ts", &now_s)], who)).await;
        rep.restored.extend(priors);
        rep.rolled_back.push(pk);
    }
    Ok(rep)
}

/// Episodes with text, for the central distiller (no-embed).
pub async fn episode_texts(conn: &Connection, refs: &[EpisodeRef]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(refs.len());
    for r in refs {
        let f = conn
            .execute("HMGET", vec![p(&r.key), p("text")])
            .await
            .map_err(|e| anyhow!("HMGET(episode text): {e:?}"))?;
        out.push(field_str(&f, 0));
    }
    Ok(out)
}

/// Whether a verified caller's ledger entry is on a record with these two fields: it was
/// last written under one, or deleted under one. Pure.
pub fn has_verified_mark(ledger_id: &str, deleted_ledger_id: &str) -> bool {
    !ledger_id.is_empty() || !deleted_ledger_id.is_empty()
}

/// [`has_verified_mark`] for the record stored at `key`. `false` when there is no such
/// record. The legacy door may not erase a record for which this is `true`.
pub async fn has_ledger_entry(conn: &Connection, key: &str) -> Result<bool> {
    let f = conn
        .execute("HMGET", vec![p(key), p("ledger_id"), p("deleted_ledger_id")])
        .await
        .map_err(|e| anyhow!("HMGET(has_ledger_entry): {e:?}"))?;
    Ok(has_verified_mark(&field_str(&f, 0), &field_str(&f, 1)))
}

/// What the legacy door may do with a write that lands on an existing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyWrite {
    /// No verified caller wrote the record or deleted it, or there is none: the write is
    /// as before.
    Plain,
    /// A verified caller wrote it: the write is served and the stored `source` stays.
    KeepSource,
    /// It is deleted, and a verified caller wrote it or deleted it: the write is refused.
    /// The legacy door cannot bring back what was deleted; only a verified caller can.
    Refused,
}

/// [`LegacyWrite`] from three fields of the stored record. Pure.
pub fn legacy_write_over(ledger_id: &str, deleted_ledger_id: &str, deleted_at: &str) -> LegacyWrite {
    if is_deleted(deleted_at) {
        return if has_verified_mark(ledger_id, deleted_ledger_id) { LegacyWrite::Refused } else { LegacyWrite::Plain };
    }
    if ledger_id.is_empty() { LegacyWrite::Plain } else { LegacyWrite::KeepSource }
}

/// The three fields of a stored record that [`legacy_write`] decides on, as it
/// read them. An absent field reads as empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacySeen {
    pub ledger_id: String,
    pub deleted_ledger_id: String,
    pub deleted_at: String,
}

/// [`legacy_write_over`] for the record stored at `key`, in one read, and the
/// fields it was decided on. The write that follows is a second command, so it
/// carries those fields and happens only if they are unchanged ([`write_hashes`]):
/// a verified write or delete that lands between the two is never written over (F-148).
pub async fn legacy_write(conn: &Connection, key: &str) -> Result<(LegacyWrite, LegacySeen)> {
    let f = conn
        .execute("HMGET", vec![p(key), p("ledger_id"), p("deleted_ledger_id"), p("deleted_at")])
        .await
        .map_err(|e| anyhow!("HMGET(legacy_write): {e:?}"))?;
    let seen = LegacySeen { ledger_id: field_str(&f, 0), deleted_ledger_id: field_str(&f, 1), deleted_at: field_str(&f, 2) };
    Ok((legacy_write_over(&seen.ledger_id, &seen.deleted_ledger_id, &seen.deleted_at), seen))
}

/// Why a legacy-door write was not made: the record changed after the door
/// looked at it. Nothing was written, and the same write may be sent again.
pub const LEGACY_RECORD_CHANGED: &str =
    "this record changed while it was being written: nothing was written; send the write again";

/// Writes one or more hashes, `HSET` each. `writes` holds the `HSET` arguments
/// of each, key first; the first one is the record the legacy door looked at.
///
/// With no `seen`, each is a plain `HSET`, as before. With `seen` (a legacy-door
/// write), all of them are one script ([`GUARDED_HSET_SCRIPT`]) that first reads
/// the three fields of the first record again and writes nothing if any of them
/// is not what `seen` holds. Then the answer is [`LEGACY_RECORD_CHANGED`].
///
/// What the guard does not cover:
/// - Two legacy writes racing on one key both pass: neither sets `ledger_id`,
///   so neither changes what the other saw. That is as before and as meant; the
///   guard is against a verified write or delete landing in between.
/// - Redis does not roll a script back when a command in it fails. If a later
///   `HSET` fails (say, a key of the wrong type), the earlier ones stay written:
///   a keyed write's new record can stand without its prior's stamp. No key of
///   ours has another type, so this is noted, not handled.
async fn write_hashes(conn: &Connection, seen: Option<&LegacySeen>, writes: Vec<Vec<RedisParameter>>) -> Result<()> {
    let Some(seen) = seen else {
        for args in writes {
            conn.execute("HSET", args).await.map_err(|e| anyhow!("HSET: {e:?}"))?;
        }
        return Ok(());
    };
    let done = conn
        .execute("EVAL", guarded_hset_args(seen, writes))
        .await
        .map_err(|e| anyhow!("EVAL(guarded write): {e:?}"))?;
    if matches!(done.first(), Some(RedisResult::Int64(1))) {
        Ok(())
    } else {
        Err(anyhow!(LEGACY_RECORD_CHANGED))
    }
}

/// The check and the writes of [`write_hashes`], as one script, so no other
/// command runs between them. `KEYS` are the hashes, the checked one first.
/// `ARGV` is the three seen values, then, for each key in turn, how many
/// field/value arguments follow and those arguments ([`guarded_hset_args`]).
/// An absent field is `false` in Lua, so `or ''` reads it as empty, as Rust does.
const GUARDED_HSET_SCRIPT: &str = "\
local f = redis.call('HMGET', KEYS[1], 'ledger_id', 'deleted_ledger_id', 'deleted_at')
for i = 1, 3 do if (f[i] or '') ~= ARGV[i] then return 0 end end
local a = 4
for k = 1, #KEYS do
  local n = tonumber(ARGV[a])
  redis.call('HSET', KEYS[k], unpack(ARGV, a + 1, a + n))
  a = a + n + 1
end
return 1";

/// The arguments of `EVAL` for [`GUARDED_HSET_SCRIPT`]: each `HSET` argument
/// list is split into its key (into `KEYS`) and its fields and values (into
/// `ARGV`, after their count). Pure, so the layout is unit-tested.
fn guarded_hset_args(seen: &LegacySeen, writes: Vec<Vec<RedisParameter>>) -> Vec<RedisParameter> {
    let mut keys = Vec::new();
    let mut argv = vec![p(&seen.ledger_id), p(&seen.deleted_ledger_id), p(&seen.deleted_at)];
    for mut args in writes {
        let rest = args.split_off(1);
        // An HSET with no fields is an error; no writer makes one.
        debug_assert!(!rest.is_empty() && rest.len() % 2 == 0, "an HSET needs field/value pairs");
        keys.extend(args);
        argv.push(p(&rest.len().to_string()));
        argv.extend(rest);
    }
    let mut out = vec![p(GUARDED_HSET_SCRIPT), p(&keys.len().to_string())];
    out.extend(keys);
    out.extend(argv);
    out
}

/// The hash that counts requests by the door they came through. Outside the
/// `mem:` prefix: never indexed, never served by recall.
const DOOR_CALLS: &str = "memdoor:calls";

/// The field beside a class's count that holds when that count began, in unix
/// seconds (F-066): `<class>_since`.
pub fn door_since_field(class: &str) -> String {
    format!("{class}_since")
}

/// Add one to the count of requests of `class`. The request that makes a
/// count 1 also writes when it began, once (HSETNX): that is one more command
/// for the first request of each class, and none after. A count that began
/// before this field existed has no start time and never gets one, since its
/// first request is gone; it reads as "not recorded". So does a count whose
/// HSETNX failed after its HINCRBY made it 1: the count stands, and it never
/// gets a start time, which is honest. A store that is wiped starts its counts
/// again with new start times, so a wipe shows and is not a silent reset.
pub async fn count_door_call(conn: &Connection, class: &str, now: i64) -> Result<()> {
    let n = conn.execute("HINCRBY", vec![p(DOOR_CALLS), p(class), p("1")]).await.map_err(|e| anyhow!("HINCRBY(door calls): {e:?}"))?;
    if matches!(n.first(), Some(RedisResult::Int64(1))) {
        conn.execute("HSETNX", vec![p(DOOR_CALLS), p(&door_since_field(class)), p(&now.to_string())])
            .await
            .map_err(|e| anyhow!("HSETNX(door calls since): {e:?}"))?;
    }
    Ok(())
}

/// The count of requests of each of `classes`, in that order, and when each
/// count began (unix seconds, `None` when not recorded). A class never counted
/// reads as 0, not recorded.
pub async fn door_calls(conn: &Connection, classes: &[&str]) -> Result<Vec<(i64, Option<i64>)>> {
    let mut args = vec![p(DOOR_CALLS)];
    for c in classes {
        args.push(p(c));
        args.push(p(&door_since_field(c)));
    }
    let f = conn.execute("HMGET", args).await.map_err(|e| anyhow!("HMGET(door calls): {e:?}"))?;
    Ok((0..classes.len()).map(|i| (field_str(&f, 2 * i).parse().unwrap_or(0), field_str(&f, 2 * i + 1).parse().ok())).collect())
}

/// The author fields of the record stored at `key`, or `None` when there is
/// no such record.
pub async fn stored_authors(conn: &Connection, key: &str) -> Result<Option<Authors>> {
    let f = conn
        .execute("HMGET", vec![p(key), p("created_at"), p("written_by"), p("first_written_by"), p("updated_by")])
        .await
        .map_err(|e| anyhow!("HMGET(stored_authors): {e:?}"))?;
    Ok((!field_str(&f, 0).is_empty()).then(|| authors_as_stored(&field_str(&f, 1), &field_str(&f, 2), &field_str(&f, 3))))
}

/// The authors of a record from its three stored fields. A record with no
/// author that an unverified write last touched was written through the
/// legacy door, so its author is [`UNVERIFIED`], not unknown.
pub fn authors_as_stored(written_by: &str, first_written_by: &str, updated_by: &str) -> Authors {
    let written_by = if written_by.is_empty() && updated_by == UNVERIFIED { UNVERIFIED } else { written_by };
    Authors { written_by: written_by.to_string(), first_written_by: first_written_by.to_string() }
}

// --- one ledger entry, one write ---

/// The row that records a relay ledger entry's one use. Outside the `mem:`
/// prefix: never indexed, never served by recall. It is never trimmed, unlike
/// the audit stream, so it is the durable record of who used which entry.
///
/// A record itself holds only its last verified write: a write through the
/// relay's door sets `ledger_id`, `request_hash` and `updated_by` together,
/// also when the same text is written again. A change through the legacy door
/// (a write over a verified record, a promote, a resolve, a rollback) sets
/// `updated_by` to `unverified` and leaves the other two as they were (F-023).
///
/// The reading rule (F-062): with `updated_by` a verified id, `ledger_id` and
/// `request_hash` name the call that made the record as it is. With
/// `updated_by` = `unverified` and a `ledger_id`, they name only the last
/// verified write; somebody unknown has changed the record since, and its text
/// or state may not be what that entry wrote. With `updated_by` = `unverified`
/// and no `ledger_id`, no verified caller ever wrote it. Earlier verified writes
/// are in their own ledger rows.
pub fn ledger_row(ledger_id: &str) -> String {
    format!("memledger:{ledger_id}")
}

/// What a ledger row says about the call that used its entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LedgerEntry {
    /// `intent` (the call started and its end was not recorded, so whether it
    /// was applied is unknown), `done`, or `error` (the tool reported an error).
    pub state: String,
    pub tool: String,
    pub by: String,
    pub request_hash: String,
    /// The call's scope, or `""` when it named none that exists.
    pub scope: String,
    /// The record the call acted on, once it is `done`.
    pub key: String,
    /// The squire the call named, or `""`.
    pub squire: String,
    /// When the entry was claimed, in epoch seconds as stored.
    pub claimed_at: String,
}

/// The index of the ledger entries used in `scope`, by the time each was
/// claimed. Outside the `mem:` prefix, like the rows it points at. The score
/// is in milliseconds, so that entries claimed in one second keep their order.
///
/// Limits of this version. The index is never trimmed, like the rows. A call
/// that names no scope the server knows is claimed but not indexed, so it is
/// found by its ledger id and by no window.
///
/// How fast the two grow (F-024). These sizes are worked out, not measured;
/// shadow measures them with `MEMORY USAGE`.
/// - Rows per day = writes through the relay's door per day. Only a write
///   claims a ledger entry (a read carries none), and the legacy door claims
///   none. The bus lets each caller make at most 60 writes a minute to a
///   service, so one caller can add at most 86,400 rows a day.
/// - Bytes per row, in Redis's memory: about 340 for a closed row (nine fields
///   in one small hash: about 240 bytes of fields, the 64-digit request hash
///   the largest, plus about 100 for the key and Redis's own bookkeeping);
///   about 110 more for its entry in the scope's index (a sorted set of more
///   than 128 members). About 450 bytes a write in all, so 1,000 writes a day
///   is about 0.45 MB a day, or 165 MB a year, and one caller at the bus's
///   limit is about 39 MB a day.
/// - These keys sit in the same Redis as the memory records. Under an
///   eviction policy that can evict any key, their growth could push out
///   records; under `noeviction` it ends in refused writes. Sauron confirms
///   which one the live Redis runs before live.
pub fn ledger_index(scope: &str) -> String {
    format!("memledger-idx:{scope}")
}

/// The index score of an entry claimed now: epoch milliseconds.
fn claim_score() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The index scores that cover the seconds `since` to `until`, both inclusive.
fn score_window(since: i64, until: i64) -> (i64, i64) {
    (since.saturating_mul(1000), until.saturating_mul(1000).saturating_add(999))
}

/// The claim, as one script, so that it happens whole or not at all.
/// `KEYS[1]` is the entry's row and `KEYS[2]` its scope's index. `ARGV` is, in
/// order: the claim time in seconds, tool, caller, request hash, scope, squire,
/// the claim time in milliseconds, the ledger id ([`claim_args`]).
///
/// `HSETNX` decides, so of two calls racing on one entry exactly one wins and
/// the other gets 0. A call that named no real scope is found by nobody, so it
/// is not indexed.
const CLAIM_SCRIPT: &str = "\
if redis.call('HSETNX', KEYS[1], 'claimed_at', ARGV[1]) == 0 then return 0 end
redis.call('HSET', KEYS[1], 'state', 'intent', 'tool', ARGV[2], 'by', ARGV[3], 'request_hash', ARGV[4], 'scope', ARGV[5], 'squire', ARGV[6])
if ARGV[5] ~= '' then redis.call('ZADD', KEYS[2], ARGV[7], ARGV[8]) end
return 1";

/// The arguments of `EVAL` for a claim made at `now_ms`: the script, the two
/// keys and the eight values, in the order [`CLAIM_SCRIPT`] reads them. The
/// row's time (seconds) and the index score (milliseconds) are one clock reading.
fn claim_args(ledger_id: &str, call: &LedgerEntry, now_ms: i64) -> Vec<String> {
    vec![
        CLAIM_SCRIPT.to_string(),
        "2".to_string(),
        ledger_row(ledger_id),
        ledger_index(&call.scope),
        (now_ms / 1000).to_string(),
        call.tool.clone(),
        call.by.clone(),
        call.request_hash.clone(),
        call.scope.clone(),
        call.squire.clone(),
        now_ms.to_string(),
        ledger_id.to_string(),
    ]
}

/// Claim `ledger_id` for one call, before the call runs. `false` means the
/// entry was claimed before, and the call must be refused. The row and its
/// index entry are written by one script ([`CLAIM_SCRIPT`]): a claim is never
/// left half written.
pub async fn claim_ledger_entry(conn: &Connection, ledger_id: &str, call: &LedgerEntry) -> Result<bool> {
    let args: Vec<RedisParameter> = claim_args(ledger_id, call, claim_score()).iter().map(|a| p(a)).collect();
    let claimed = conn.execute("EVAL", args).await.map_err(|e| anyhow!("EVAL(ledger claim): {e:?}"))?;
    Ok(matches!(claimed.first(), Some(RedisResult::Int64(1))))
}

/// The ids of the ledger entries claimed in `scope` from `since` to `until`
/// (epoch seconds, both inclusive), oldest first, at most `limit`.
pub async fn ledger_ids_between(conn: &Connection, scope: &str, since: i64, until: i64, limit: usize) -> Result<Vec<String>> {
    let (from, to) = score_window(since, until);
    let found = conn
        .execute(
            "ZRANGEBYSCORE",
            vec![p(&ledger_index(scope)), p(&from.to_string()), p(&to.to_string()), p("LIMIT"), p("0"), p(&limit.to_string())],
        )
        .await
        .map_err(|e| anyhow!("ZRANGEBYSCORE(ledger index): {e:?}"))?;
    Ok((0..found.len()).map(|i| field_str(&found, i)).filter(|id| !id.is_empty()).collect())
}

/// Record how the call that claimed `ledger_id` ended: `done` with the record
/// it acted on, or `error`.
pub async fn close_ledger_entry(conn: &Connection, ledger_id: &str, state: &str, key: &str, now: i64) -> Result<()> {
    conn.execute(
        "HSET",
        vec![p(&ledger_row(ledger_id)), p("state"), p(state), p("key"), p(key), p("closed_at"), p(&now.to_string())],
    )
    .await
    .map_err(|e| anyhow!("HSET(ledger close): {e:?}"))?;
    Ok(())
}

/// The row for `ledger_id`, or `None` when the entry was never used.
pub async fn ledger_entry(conn: &Connection, ledger_id: &str) -> Result<Option<LedgerEntry>> {
    let f = conn
        .execute(
            "HMGET",
            vec![
                p(&ledger_row(ledger_id)),
                p("claimed_at"), p("state"), p("tool"), p("by"), p("request_hash"), p("scope"), p("key"), p("squire"),
            ],
        )
        .await
        .map_err(|e| anyhow!("HMGET(ledger): {e:?}"))?;
    Ok((!field_str(&f, 0).is_empty()).then(|| LedgerEntry {
        state: field_str(&f, 1),
        tool: field_str(&f, 2),
        by: field_str(&f, 3),
        request_hash: field_str(&f, 4),
        scope: field_str(&f, 5),
        key: field_str(&f, 6),
        squire: field_str(&f, 7),
        claimed_at: field_str(&f, 0),
    }))
}

/// What a stored record is now, from four of its fields: `absent`, `deleted`
/// (a tombstone), `candidate`, `superseded` or `live`. Pure.
pub fn status_of(created_at: &str, deleted_at: &str, kind: &str, active: &str) -> &'static str {
    match () {
        _ if created_at.is_empty() => "absent",
        _ if is_deleted(deleted_at) => "deleted",
        _ if kind == "candidate" => "candidate",
        _ if active == "0" => "superseded",
        _ => "live",
    }
}

/// [`status_of`] for the record stored at `key`.
pub async fn record_status(conn: &Connection, key: &str) -> Result<&'static str> {
    let f = conn
        .execute("HMGET", vec![p(key), p("created_at"), p("deleted_at"), p("kind"), p("active")])
        .await
        .map_err(|e| anyhow!("HMGET(record_status): {e:?}"))?;
    Ok(status_of(&field_str(&f, 0), &field_str(&f, 1), &field_str(&f, 2), &field_str(&f, 3)))
}

/// The fields that turn a record into a tombstone. Pure, so the shape is
/// unit-tested. The text, vector and every provenance field stay as they were.
fn tombstone_args(key: &str, who: &Provenance, now: i64) -> Vec<RedisParameter> {
    let now = now.to_string();
    vec![
        p(key),
        p("active"), p("0"),
        p("valid_to"), p(&now),
        p("updated_at"), p(&now),
        p("deleted_at"), p(&now),
        p("deleted_by"), p(&who.updated_by),
        p("deleted_ledger_id"), p(&who.ledger_id),
        p("deleted_request_hash"), p(&who.request_hash),
    ]
}

/// Whether a record with these two fields is a tombstone that hides it: deleted,
/// and not active. A record marked deleted that is still active is served by the
/// lanes that look at `active` alone, so it is not one, and a delete must act on it.
pub fn is_hidden_tombstone(deleted_at: &str, active: &str) -> bool {
    is_deleted(deleted_at) && active != "1"
}

/// Delete by tombstone: the record stops being live (`active=0`, so recall and
/// the brief no longer serve it) and records who deleted it and when. Nothing
/// is removed. Returns `false`, and writes nothing, when it is already a
/// tombstone that hides the record ([`is_hidden_tombstone`]). The caller MUST
/// verify the key's scope first, as for [`delete`].
///
/// Limit of this version: the check and the write are two commands. Two
/// deletes of one record at the same moment can both return `true`, and the
/// record then names the later one. Nothing is lost: each has its ledger row.
pub async fn tombstone(conn: &Connection, key: &str, who: &Provenance, now: i64) -> Result<bool> {
    let f = conn
        .execute("HMGET", vec![p(key), p("deleted_at"), p("active")])
        .await
        .map_err(|e| anyhow!("HMGET(tombstone): {e:?}"))?;
    if is_hidden_tombstone(&field_str(&f, 0), &field_str(&f, 1)) {
        return Ok(false);
    }
    conn.execute("HSET", tombstone_args(key, who, now))
        .await
        .map_err(|e| anyhow!("HSET(tombstone): {e:?}"))?;
    Ok(true)
}

/// Delete a memory (curated or episodic) by its exact key. RediSearch evicts
/// it from `mem_idx` automatically when the underlying hash is removed. The
/// caller MUST verify the key belongs to the scope first (isolation guard).
pub async fn delete(conn: &Connection, key: &str) -> Result<()> {
    conn.execute("DEL", vec![p(key)])
        .await
        .map_err(|e| anyhow!("DEL: {e:?}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_ok_refuses_aborted_exec() {
        assert!(exec_ok(&[]).is_err());
        assert!(exec_ok(&[RedisResult::Nil]).is_err());
        assert!(exec_ok(&[RedisResult::Int64(1), RedisResult::Int64(1)]).is_ok());
        assert!(exec_ok(&[RedisResult::Status("OK".into())]).is_ok());
    }

    /// W-14 MED-1/LOW-2: a tombstone keeps kind=candidate; only deleted_at tells it apart.
    #[test]
    fn tombstoned_candidate_is_refused() {
        assert!(refuse_tombstone("1700000000", "k").is_err());
        assert!(refuse_tombstone("0", "k").is_ok());
        assert!(refuse_tombstone("", "k").is_ok());
        let e = refuse_tombstone("5", "mem:k").unwrap_err().to_string();
        assert!(e.contains("tombstone") && e.contains("mem:k"));
    }

    #[test]
    fn rollback_skips_only_the_exec_abort() {
        // The rollback loop skips an aborted EXEC and continues; any other error stops it.
        assert!(is_exec_aborted(&exec_ok(&[]).unwrap_err()));
        assert!(is_exec_aborted(&exec_ok(&[RedisResult::Nil]).unwrap_err()));
        assert!(!is_exec_aborted(&anyhow!("EXEC: connection reset")));
    }

    /// W-10 H1: the HMGET reply is read by position. `active` is the 7th field (index 6),
    /// not the 8th; before the fix every CU2 field was read one slot late.
    #[test]
    fn h1_record_fields_are_read_from_their_own_slots() {
        let b = |s: &str| RedisResult::Binary(s.as_bytes().to_vec());
        let reply = vec![
            b("body"), b("host"), b("123"), b("1"), b("subj"), b("rel"),
            b("0"), b("77"), b("key:next"), b("0.5"), b("0"),
        ];
        let r = record_from_fields("k", &reply);
        assert_eq!(
            (r.text.as_str(), r.entity_type.as_str(), r.created_at, r.decay_exempt),
            ("body", "host", 123, true)
        );
        assert_eq!((r.subject.as_str(), r.relation.as_str()), ("subj", "rel"));
        assert!(!r.active, "active=0 must read as superseded");
        assert_eq!(r.valid_to, 77);
        assert_eq!(r.superseded_by, "key:next");
        assert!((r.confidence - 0.5).abs() < 1e-9);
        assert!(!r.deleted, "deleted_at=0 is not a tombstone");
        assert_eq!(RECORD_FIELDS[6], "active");
        assert_eq!(RECORD_FIELDS.len(), reply.len());
    }

    /// W-10 H2 as ruled: the W-1 write path stores an episode with NO `active` field;
    /// the recall filter (lib.rs) finds it by lane instead.
    #[test]
    fn a188_episode_is_written_without_active() {
        for who in [None, Some(&who())] {
            let f = flat(&episode_args("k", "site", "s", 1, "t", &[0.0], who));
            assert_eq!(field(&f, "kind").as_deref(), Some("episodic"));
            assert_eq!(field(&f, "active"), None, "an episode carries no `active` field");
        }
    }
    #[test]
    fn little_endian_f32_blob() {
        // 1.0f32 LE = 00 00 80 3F ; -2.0f32 LE = 00 00 00 C0
        let blob = vec_to_blob(&[1.0, -2.0]);
        assert_eq!(blob, vec![0x00, 0x00, 0x80, 0x3F, 0x00, 0x00, 0x00, 0xC0]);
        assert_eq!(blob.len(), 8);
    }

    // --- CU2 normalize(): conservative (case/whitespace only, PM decision) ---

    #[test]
    fn normalize_folds_case_and_whitespace() {
        assert_eq!(normalize("  Host:node-1  "), "host:node-1");
        assert_eq!(normalize("host:Mini PC1"), "host:mini pc1"); // internal space kept (single)
        assert_eq!(normalize("host:mini   pc1"), "host:mini pc1"); // runs collapsed
        assert_eq!(normalize("INGRESS"), "ingress");
        assert_eq!(normalize("\tCheckpoint\n"), "checkpoint");
    }

    #[test]
    fn normalize_does_not_fold_hyphen_variants() {
        // PM decision: conservative — `node-1` and `node1` are DISTINCT
        // (controlled vocab is the guard; no fuzzy separator strip that would
        // false-merge distinct subjects like `read-only` vs `readonly`).
        assert_ne!(normalize("node-1"), normalize("node1"));
        assert_ne!(normalize("read-only"), normalize("readonly"));
        assert_eq!(normalize("node-1"), "node-1");
    }

    #[test]
    fn normalize_idempotent() {
        let once = normalize("Host: Mini  PC1");
        assert_eq!(normalize(&once), once);
    }

    // --- CU2 ledger_key(): derivation + forward-compat + un-keyed ---

    #[test]
    fn ledger_key_basic_and_normalized() {
        assert_eq!(
            ledger_key("site", "svc:Ingress", "Controller"),
            Some("site|svc:ingress|controller".to_string())
        );
        // Cosmetic subject variants land on the SAME key (one timeline).
        assert_eq!(
            ledger_key("site", "  SVC:ingress ", "controller"),
            ledger_key("site", "svc:ingress", "controller"),
        );
    }

    #[test]
    fn ledger_key_project_checkpoint_forward_compat() {
        // PROJECT-PARK-RESUME capstone key must round-trip (CU2 spec Acceptance #9).
        assert_eq!(
            ledger_key("site", "project:site", "checkpoint"),
            Some("site|project:site|checkpoint".to_string())
        );
    }

    #[test]
    fn ledger_key_none_when_unkeyed() {
        // Absent / empty subject or relation ⇒ un-keyed (never joins the ledger).
        assert_eq!(ledger_key("site", "", "controller"), None);
        assert_eq!(ledger_key("site", "svc:ingress", "   "), None);
        assert_eq!(ledger_key("site", "", ""), None);
    }

    #[test]
    fn escape_tag_escapes_metacharacters() {
        assert_eq!(escape_tag("project:site"), "project\\:site");
        assert_eq!(escape_tag("mini pc1"), "mini\\ pc1");
        assert_eq!(escape_tag("node1"), "node1"); // alnum untouched
        assert_eq!(escape_tag("node-1"), "node\\-1"); // hyphen is a TAG metacharacter
    }

    #[test]
    fn brief_query_is_live_only_and_no_embed() {
        // ADR 0019 decision 5: every brief partition query appends @active:{1}.
        let q = brief_query("site", "project_state");
        assert!(q.contains("(@active:{1})"), "brief query must filter to live: {q}");
        assert!(q.contains("(@scope:{site})"));
        assert!(q.contains("(@entity_type:{project_state})"));
        assert!(q.contains("-@kind:{episodic|candidate}"));
        // Pure TAG — no vector/KNN/embed token leaks onto the brief path (ADR 0016).
        assert!(!q.contains("KNN") && !q.contains("$BLOB") && !q.contains("vector"));
        // Holds for the other partitions too (uniform).
        assert!(brief_query("site", "invariant").contains("(@active:{1})"));
    }

    // --- BB1 (ADR 0018) ---

    #[test]
    fn blob_roundtrips_to_vec() {
        let v = vec![1.0f32, -2.0, 0.5, 0.0];
        let back = blob_to_vec(&vec_to_blob(&v));
        assert_eq!(back, v);
        // A truncated trailing byte run is ignored (defensive).
        let mut b = vec_to_blob(&v);
        b.push(0x00);
        assert_eq!(blob_to_vec(&b), v);
    }

    #[test]
    fn cosine_distance_raw_signal() {
        // Identical direction → distance 0.
        assert!(cosine_distance(&[1.0, 0.0], &[2.0, 0.0]).abs() < 1e-6);
        // Orthogonal → distance 1.
        assert!((cosine_distance(&[1.0, 0.0], &[0.0, 1.0]) - 1.0).abs() < 1e-6);
        // Opposite → distance 2.
        assert!((cosine_distance(&[1.0, 0.0], &[-1.0, 0.0]) - 2.0).abs() < 1e-6);
        // Zero-norm neighbour → max distance (fail to "far").
        assert_eq!(cosine_distance(&[0.0, 0.0], &[1.0, 1.0]), 1.0);
        // The raw distance is an ABSOLUTE similarity, independent of any recall
        // score fusion: a near-duplicate is strictly nearer than an unrelated vec.
        let q = [0.9f32, 0.1, 0.0];
        let near = cosine_distance(&q, &[0.88, 0.12, 0.0]);
        let far = cosine_distance(&q, &[0.0, 0.1, 0.99]);
        assert!(near < far, "near={near} far={far}");
    }

    #[test]
    fn episodes_since_query_always_excludes_isolated_and_is_no_embed() {
        for scope in ["site", "project-a", "team", "project-c", "project-d"] {
            let q = episodes_since_query(scope, 1_700_000_000);
            // project-b is filtered at the SOURCE in every scope's query.
            assert!(q.contains("-@scope:{project\\-b}"), "missing project-b exclusion: {q}");
            assert!(q.contains("@kind:{episodic}"), "must target the episodic lane: {q}");
            assert!(q.contains("@created_at:[1700000000 +inf]"), "created_at range: {q}");
            // NO-EMBED: no vector/KNN clause may ever appear.
            assert!(!q.contains("$BLOB") && !q.contains("@vector") && !q.contains("KNN"),
                "episodes_since must be no-embed: {q}");
        }
    }

    #[test]
    fn lane_query_is_no_embed() {
        for kind in ["episodic", "curated", "candidate"] {
            let q = lane_query("site", kind);
            assert!(q.contains("@scope:{site}") && q.contains(&format!("@kind:{{{kind}}}")));
            assert!(!q.contains("$BLOB") && !q.contains("@vector") && !q.contains("KNN"),
                "memory_stats must be no-embed: {q}");
        }
    }

    #[test]
    fn brief_query_excludes_candidate_lane() {
        // Regression (2026-11-01): candidates are written active=1, so the brief
        // must exclude the candidate lane explicitly, in every partition.
        for et in ["project_state", "invariant", "current_state", "decision"] {
            let q = brief_query("site", et);
            assert!(q.contains("-@kind:{episodic|candidate}"), "candidate lane leaks into brief: {q}");
        }
        // And the candidate record shape really is active=1 + kind=candidate, i.e.
        // the @active filter alone would NOT have hidden it.
        let meta = WriteMeta { confidence: 0.5, transformation: "distilled".into(), ..Default::default() };
        let args = build_record_args("candidate", "mem:site:x", "site", "invariant", true, 1, "t", "distiller", &meta, &[0.0]);
        let flat: Vec<String> = args.iter().map(|a| match a {
            RedisParameter::Binary(b) => String::from_utf8_lossy(b).to_string(),
            #[allow(unreachable_patterns)]
            _ => String::new(),
        }).collect();
        let field = |name: &str| flat.iter().position(|x| x == name).map(|i| flat[i + 1].clone());
        assert_eq!(field("kind").as_deref(), Some("candidate"));
        assert_eq!(field("active").as_deref(), Some("1"));
    }

    fn flat(args: &[RedisParameter]) -> Vec<String> {
        args.iter()
            .map(|a| match a {
                RedisParameter::Binary(b) => String::from_utf8_lossy(b).to_string(),
                #[allow(unreachable_patterns)]
                _ => String::new(),
            })
            .collect()
    }

    fn field(flat: &[String], name: &str) -> Option<String> {
        // Field names sit at the odd positions, after the key.
        flat.iter().skip(1).step_by(2).position(|x| x == name).map(|i| flat[2 * i + 2].clone())
    }

    fn who() -> Provenance {
        Provenance {
            written_by: "alice".into(),
            first_written_by: "carol".into(),
            updated_by: "bob".into(),
            ledger_id: "led-7".into(),
            request_hash: "ab".repeat(32),
            squire: "scribe".into(),
        }
    }

    /// F-023: a promote, a resolve or a rollback names who did it, and the
    /// legacy door's name for that is `unverified`, never the last verified one.
    #[test]
    fn a_lifecycle_change_names_the_caller_or_says_unverified() {
        let stamp = |who, by_field| {
            let mut args = vec![p("mem:site:x")];
            args.extend(lifecycle_stamp(who, by_field));
            flat(&args)
        };
        let bob = who();
        for by_field in ["resolved_by", "rolled_back_by"] {
            let verified = stamp(Some(&bob), by_field);
            assert_eq!(field(&verified, by_field).as_deref(), Some("bob"));
            assert_eq!(field(&verified, "updated_by").as_deref(), Some("bob"));
            let legacy = stamp(None, by_field);
            assert_eq!(field(&legacy, by_field).as_deref(), Some(UNVERIFIED));
            assert_eq!(field(&legacy, "updated_by").as_deref(), Some(UNVERIFIED));
            // F-062: the stamp does not set these two, so the HSET leaves the
            // last verified write's entry in place.
            assert_eq!(field(&legacy, "ledger_id"), None);
            assert_eq!(field(&legacy, "request_hash"), None);
        }
    }

    #[test]
    fn a_legacy_promotion_carries_no_ledger_entry() {
        let stamp = |who| {
            let mut args = vec![p("mem:site:x")];
            args.extend(promotion_stamp(who));
            flat(&args)
        };
        let bob = who();
        let verified = stamp(Some(&bob));
        assert_eq!(field(&verified, "promoted_by").as_deref(), Some("bob"));
        assert_eq!(field(&verified, "updated_by").as_deref(), Some("bob"));
        assert_eq!(field(&verified, "promoted_ledger_id").as_deref(), Some("led-7"));
        assert_eq!(field(&verified, "promoted_request_hash"), Some(bob.request_hash.clone()));
        let legacy = stamp(None);
        assert_eq!(field(&legacy, "promoted_by").as_deref(), Some(UNVERIFIED));
        assert_eq!(field(&legacy, "updated_by").as_deref(), Some(UNVERIFIED));
        assert_eq!(field(&legacy, "promoted_ledger_id").as_deref(), Some(""));
        assert_eq!(field(&legacy, "promoted_request_hash").as_deref(), Some(""));
    }

    #[test]
    fn an_unverified_write_is_marked_and_has_no_other_provenance_field() {
        let meta = WriteMeta::default();
        let f = flat(&build_record_args("curated", "mem:site:x", "site", "gotcha", false, 1, "t", "claimed", &meta, &[0.0]));
        assert_eq!(field(&f, "source").as_deref(), Some("claimed"));
        assert_eq!(field(&f, "updated_by").as_deref(), Some(UNVERIFIED));
        for name in ["claimed_source", "written_by", "first_written_by", "ledger_id", "request_hash", "squire", "deleted_by", "deleted_at"] {
            assert_eq!(field(&f, name), None, "{name} must not be written without a verified caller");
        }
    }

    #[test]
    fn a_legacy_write_over_a_verified_record_leaves_its_source() {
        let meta = WriteMeta { keep_source: true, ..Default::default() };
        let f = flat(&build_record_args("curated", "mem:site:x", "site", "gotcha", false, 1, "t", "claimed", &meta, &[0.0]));
        assert_eq!(field(&f, "source"), None, "the verified source must not be overwritten by a claim");
        assert_eq!(field(&f, "updated_by").as_deref(), Some(UNVERIFIED));
        for name in ["claimed_source", "written_by", "first_written_by", "ledger_id", "request_hash"] {
            assert_eq!(field(&f, name), None, "{name}");
        }
    }

    #[test]
    fn a_record_the_legacy_door_created_reads_as_unverified() {
        let rec = |w: &str, f: &str| Authors { written_by: w.into(), first_written_by: f.into() };
        // Created through the legacy door: no author stored, marked unverified.
        assert_eq!(authors_as_stored("", "", UNVERIFIED), rec(UNVERIFIED, ""));
        // A verified record the legacy door wrote again keeps its author.
        assert_eq!(authors_as_stored("alice", "alice", UNVERIFIED), rec("alice", "alice"));
        // A record from before provenance has no mark and no author.
        assert_eq!(authors_as_stored("", "", ""), rec("", ""));
        // So a verified update of a legacy record names the legacy door as the first author.
        assert_eq!(authors(None, Some(&authors_as_stored("", "", UNVERIFIED)), "bob"), rec("bob", UNVERIFIED));
        assert_eq!(authors(Some(&authors_as_stored("", "", UNVERIFIED)), None, "bob"), rec(UNVERIFIED, UNVERIFIED));
    }

    #[test]
    fn a_verified_write_records_who_and_keeps_the_claim_apart() {
        let meta = WriteMeta { caller: Some(who()), ..Default::default() };
        let f = flat(&build_record_args("curated", "mem:site:x", "site", "gotcha", false, 1, "t", "claimed", &meta, &[0.0]));
        assert_eq!(field(&f, "source").as_deref(), Some("bob"), "source is the verified identity");
        assert_eq!(field(&f, "claimed_source").as_deref(), Some("claimed"));
        assert_eq!(field(&f, "written_by").as_deref(), Some("alice"));
        assert_eq!(field(&f, "first_written_by").as_deref(), Some("carol"));
        assert_eq!(field(&f, "updated_by").as_deref(), Some("bob"));
        assert_eq!(field(&f, "ledger_id").as_deref(), Some("led-7"));
        assert_eq!(field(&f, "request_hash"), Some("ab".repeat(32)));
        // Writing a deleted fact again clears its tombstone.
        assert_eq!(field(&f, "deleted_by").as_deref(), Some(""));
        assert_eq!(field(&f, "deleted_at").as_deref(), Some("0"));
        assert_eq!(field(&f, "deleted_ledger_id").as_deref(), Some(""));
        assert_eq!(field(&f, "deleted_request_hash").as_deref(), Some(""));
        assert_eq!(field(&f, "active").as_deref(), Some("1"));
    }

    #[test]
    fn every_field_a_tombstone_sets_is_reset_by_a_new_write() {
        let meta = WriteMeta { caller: Some(who()), ..Default::default() };
        let write = flat(&build_record_args("curated", "k", "site", "gotcha", false, 1, "t", "", &meta, &[0.0]));
        let episode = flat(&episode_args("k", "site", "s", 1, "t", &[0.0], Some(&who())));
        let stone = flat(&tombstone_args("k", &who(), 500));
        for name in stone.iter().skip(1).step_by(2).filter(|n| n.starts_with("deleted_")) {
            assert!(matches!(field(&write, name).as_deref(), Some("" | "0")), "a write must reset {name}");
            assert!(matches!(field(&episode, name).as_deref(), Some("" | "0")), "an episode must reset {name}");
        }
    }

    #[test]
    fn an_episode_records_its_verified_caller_or_the_unverified_mark() {
        let plain = flat(&episode_args("k", "site", "s", 1, "t", &[0.0], None));
        assert_eq!(field(&plain, "updated_by").as_deref(), Some(UNVERIFIED));
        for name in ["written_by", "ledger_id", "request_hash", "squire", "deleted_at"] {
            assert_eq!(field(&plain, name), None, "{name} must not be written without a verified caller");
        }
        let f = flat(&episode_args("k", "site", "s", 1, "t", &[0.0], Some(&who())));
        assert_eq!(field(&f, "written_by").as_deref(), Some("alice"));
        assert_eq!(field(&f, "updated_by").as_deref(), Some("bob"));
        assert_eq!(field(&f, "ledger_id").as_deref(), Some("led-7"));
        assert_eq!(field(&f, "squire").as_deref(), Some("scribe"));
        assert_eq!(field(&f, "kind").as_deref(), Some("episodic"));
    }

    #[test]
    fn the_audit_entry_names_the_caller_only_when_there_is_one() {
        let base = [("action", "promote")];
        assert_eq!(with_by(&base, None), base.to_vec(), "unchanged without a verified caller");
        assert_eq!(with_by(&base, Some(&who())), vec![("action", "promote"), ("by", "bob")]);
    }

    #[test]
    fn a_record_status_is_one_of_five() {
        assert_eq!(status_of("", "", "", ""), "absent");
        assert_eq!(status_of("5", "9", "curated", "0"), "deleted");
        assert_eq!(status_of("5", "0", "candidate", "1"), "candidate");
        assert_eq!(status_of("5", "", "curated", "0"), "superseded");
        assert_eq!(status_of("5", "0", "curated", "1"), "live");
        assert_eq!(status_of("5", "", "episodic", ""), "live", "an episode has no `active` field");
        assert!(is_deleted("500") && !is_deleted("0") && !is_deleted(""));
    }

    #[test]
    fn a_ledger_row_is_never_a_memory_key() {
        assert_eq!(ledger_row("bus-1/42"), "memledger:bus-1/42");
        assert!(!ledger_row("mem:x/1").starts_with(PREFIX));
    }

    #[test]
    fn authors_of_a_write() {
        let rec = |w: &str, f: &str| Authors { written_by: w.into(), first_written_by: f.into() };
        // A new fact belongs to its writer.
        assert_eq!(authors(None, None, "bob"), rec("bob", "bob"));
        // The same text written again keeps its author.
        assert_eq!(authors(Some(&rec("alice", "alice")), None, "bob"), rec("alice", "alice"));
        assert_eq!(authors(Some(&rec("alice", "carol")), Some(&rec("dave", "dave")), "bob"), rec("alice", "carol"));
        // A record from before provenance has an unknown author, never the caller.
        assert_eq!(authors(Some(&rec("", "")), None, "bob"), rec(UNATTRIBUTED, UNATTRIBUTED));
        // A keyed update: the new version is the caller's, the fact's first author carries over.
        assert_eq!(authors(None, Some(&rec("alice", "alice")), "bob"), rec("bob", "alice"));
        assert_eq!(authors(None, Some(&rec("alice", "carol")), "bob"), rec("bob", "carol"));
        assert_eq!(authors(None, Some(&rec("alice", "")), "bob"), rec("bob", "alice"));
        assert_eq!(authors(None, Some(&rec("", "")), "bob"), rec("bob", UNATTRIBUTED));
    }

    #[test]
    fn the_legacy_door_cannot_write_over_a_verified_tombstone() {
        // Nobody verified wrote it or deleted it: as before, deleted or not.
        assert_eq!(legacy_write_over("", "", ""), LegacyWrite::Plain);
        assert_eq!(legacy_write_over("", "", "0"), LegacyWrite::Plain);
        assert_eq!(legacy_write_over("", "", "500"), LegacyWrite::Plain);
        // A verified record that is live: served, source kept.
        assert_eq!(legacy_write_over("bus-1/42", "", ""), LegacyWrite::KeepSource);
        assert_eq!(legacy_write_over("bus-1/42", "", "0"), LegacyWrite::KeepSource);
        // A verified record that is deleted, by either door: refused.
        assert_eq!(legacy_write_over("bus-1/42", "", "500"), LegacyWrite::Refused);
        assert_eq!(legacy_write_over("bus-1/42", "bus-1/43", "500"), LegacyWrite::Refused);
        // F-147: a record the legacy door wrote and a verified caller deleted: refused.
        assert_eq!(legacy_write_over("", "bus-1/43", "500"), LegacyWrite::Refused);
    }

    #[test]
    fn a_legacy_write_checks_what_the_door_saw_and_writes_in_one_script() {
        // F-148: the check and the write are one EVAL, so nothing lands between them.
        let seen = LegacySeen { ledger_id: "bus-1/42".into(), deleted_ledger_id: String::new(), deleted_at: "0".into() };
        let stamp = stamp_args("mem:site:old", "mem:site:new", "500");
        let record = vec![p("mem:site:new"), p("text"), p("hello"), p("active"), p("1")];
        let got = flat(&guarded_hset_args(&seen, vec![record, stamp]));
        let want = [
            GUARDED_HSET_SCRIPT, "2", "mem:site:new", "mem:site:old",
            // The three fields as the door saw them; an absent one is empty.
            "bus-1/42", "", "0",
            "4", "text", "hello", "active", "1",
            "10", "active", "0", "valid_to", "500", "superseded_by", "mem:site:new",
            "updated_at", "500", "superseded", "true",
        ];
        assert_eq!(got, want);
        // The script reads the same three fields, in the same order, as `legacy_write`.
        assert!(GUARDED_HSET_SCRIPT.contains("'ledger_id', 'deleted_ledger_id', 'deleted_at'"));
    }

    #[test]
    fn a_verified_mark_is_a_ledger_entry_on_the_write_or_on_the_delete() {
        assert!(!has_verified_mark("", ""));
        assert!(has_verified_mark("bus-1/42", ""));
        // F-147: the legacy door may not erase a tombstone a verified caller made.
        assert!(has_verified_mark("", "bus-1/43"));
    }

    #[test]
    fn a_deleted_record_that_is_still_active_can_be_deleted_again() {
        assert!(is_hidden_tombstone("500", "0"));
        // An episode's tombstone, and a record with no `active` field.
        assert!(is_hidden_tombstone("500", ""));
        // The state a legacy write could leave before this rule: served, so not hidden.
        assert!(!is_hidden_tombstone("500", "1"));
        assert!(!is_hidden_tombstone("0", "1"));
        assert!(!is_hidden_tombstone("", "0"));
    }

    #[test]
    fn a_tombstone_hides_the_record_and_removes_nothing() {
        let f = flat(&tombstone_args("mem:site:x", &who(), 500));
        assert_eq!(f[0], "mem:site:x");
        assert_eq!(field(&f, "active").as_deref(), Some("0"));
        assert_eq!(field(&f, "valid_to").as_deref(), Some("500"));
        assert_eq!(field(&f, "deleted_at").as_deref(), Some("500"));
        assert_eq!(field(&f, "deleted_by").as_deref(), Some("bob"));
        assert_eq!(field(&f, "deleted_ledger_id").as_deref(), Some("led-7"));
        for kept in ["text", "vector", "written_by", "source", "claimed_source"] {
            assert_eq!(field(&f, kept), None, "a tombstone must not touch {kept}");
        }
    }

    /// F-150: the two checks a legacy delete makes, on the fields a verified
    /// delete leaves behind. Together they mean it writes nothing.
    #[test]
    fn a_legacy_delete_leaves_a_verified_tombstones_delete_mark_alone() {
        let stone = flat(&tombstone_args("mem:site:x", &who(), 500));
        let left = |name: &str| field(&stone, name).unwrap_or_default();
        // The record is not erased: its delete has a ledger entry, also when its
        // write had none (a record the legacy door wrote).
        assert!(has_verified_mark("", &left("deleted_ledger_id")));
        // And `tombstone` returns before its write, so `deleted_by` and
        // `deleted_ledger_id` stay the verified caller's.
        assert!(is_hidden_tombstone(&left("deleted_at"), &left("active")));
    }

    #[test]
    fn stable_hash_matches_default_hasher_today() {
        // Equality with the hasher every existing key was minted with ⇒ the
        // switch needs NO data migration. If a future toolchain changes
        // DefaultHasher this test fails — delete it then; the golden test below
        // is the durable contract.
        use std::hash::{Hash, Hasher};
        let cases: &[(&str, &str, &str)] = &[
            ("site", "invariant", "k3s cluster node-to-node traffic uses the wired 192.0.2.0/24 network"),
            ("site", "current_state", ""),
            ("", "", ""),
            ("team", "decision", "ünïcødé — and a long text that spans several 8-byte SipHash blocks …"),
            ("project-a", "gotcha", "1234567"),
            ("project-a", "gotcha", "12345678"),
        ];
        for (a, b, c) in cases {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            a.hash(&mut h);
            b.hash(&mut h);
            c.hash(&mut h);
            assert_eq!(stable_hash(&[a, b, c]), h.finish(), "diverged for {a:?}/{b:?}/{c:?}");
        }
    }

    const GOLDEN_KEY_X: &str = "mem:homelab:d9c410e5201e4862";
    const GOLDEN_EP_X: &str = "mem:homelab:ep:12dae5c086935f74";

    #[test]
    fn stable_hash_golden_vectors() {
        // Pinned outputs — the durable key-stability contract. Never change these.
        assert_eq!(key_for("homelab", "invariant", "x"), GOLDEN_KEY_X);
        assert_eq!(episode_key_for("homelab", "s1", "x"), GOLDEN_EP_X);
        // Same-shape record text under the pinned algorithm (independently computed).
        assert_eq!(
            key_for("homelab", "invariant", "cluster node-to-node traffic uses the wired 192.0.2.0/24 network"),
            "mem:homelab:29f7a3a47009d144"
        );
    }

    #[test]
    fn schema_version_gate() {
        assert!(schema_needs_migration(None), "missing marker ⇒ migrate");
        assert!(schema_needs_migration(Some("qw2")), "stale marker ⇒ migrate");
        assert!(!schema_needs_migration(Some(SCHEMA_VERSION)), "current marker ⇒ skip");
        // The marker key must never be indexed as a memory record.
        assert!(!SCHEMA_VERSION_KEY.starts_with(PREFIX));
    }

    #[test]
    fn live_keyed_query_is_curated_only() {
        let q = live_keyed_query("site", "memory-autolearn", "status");
        assert!(q.contains("-@kind:{episodic|candidate}"), "{q}");
        assert!(q.contains("(@active:{1})") && q.contains("(@subject:{memory\\-autolearn})"), "{q}");
    }

    #[test]
    fn candidates_query_shapes() {
        let open = candidates_query("site", "open");
        assert!(open.contains("(@kind:{candidate})") && open.contains("-@resolution:{promoted|rejected|duplicate|rolled_back}"));
        assert_eq!(candidates_query("site", "promoted"), "(@scope:{site}) (@resolution:{promoted})");
        assert!(candidates_query("site", "rolled_back").contains("(@resolution:{rolled\\_back})"));
        for r in ["open", "all", "promoted", "rejected"] {
            let q = candidates_query("site", r);
            assert!(!q.contains("KNN") && !q.contains("$BLOB"), "no-embed: {q}");
        }
    }

    #[test]
    fn rollback_queries_escape_and_scope() {
        let q = promoted_by_run_query("site", "2026-11-01T03:30");
        assert_eq!(q, "(@scope:{site}) (@promotion_run:{2026\\-11\\-01T03\\:30}) (@resolution:{promoted})");
        let q = stamped_by_query("site", "mem:site:ab", "r1");
        assert!(q.contains("(@superseded_by:{mem\\:site\\:ab})") && q.contains("(@superseded_by_run:{r1})"));
    }

    #[test]
    fn human_only_types_and_lineage_merge() {
        assert!(human_only_type("invariant") && human_only_type("project_state"));
        assert!(!human_only_type("gotcha") && !human_only_type("current_state"));
        assert_eq!(merge_lineage("session:a|mem:h:ep:1", &["session:b".into(), "session:a".into()]), "session:a|mem:h:ep:1|session:b");
        assert_eq!(merge_lineage("", &[]), "");
    }

    #[test]
    fn audit_stream_is_never_indexed() {
        assert!(!audit_stream("site").starts_with(PREFIX));
    }

    #[test]
    fn count_from_search_parses_leading_count() {
        assert_eq!(count_from_search(&[RedisResult::Int64(7)]), 7);
        assert_eq!(count_from_search(&[RedisResult::Status("3".into())]), 3);
        assert_eq!(count_from_search(&[]), 0);
    }

    #[test]
    fn a_claim_is_one_script_with_one_clock_reading() {
        let call = LedgerEntry {
            tool: "memory_remember".into(),
            by: "alice".into(),
            request_hash: "ab".repeat(32),
            scope: "site".into(),
            squire: "scribe".into(),
            ..Default::default()
        };
        let a = claim_args("bus-1/42", &call, 1_700_000_123_456);
        assert_eq!(a[0], CLAIM_SCRIPT);
        // Two keys, then the eight values in the order the script reads them.
        assert_eq!(a[1..4], ["2", "memledger:bus-1/42", "memledger-idx:site"]);
        assert_eq!(a[4..], ["1700000123", "memory_remember", "alice", &"ab".repeat(32), "site", "scribe", "1700000123456", "bus-1/42"]);
        // The script reads no argument past the eighth and indexes only a real scope.
        assert!(!CLAIM_SCRIPT.contains("ARGV[9]"));
        assert!(CLAIM_SCRIPT.contains("if ARGV[5] ~= '' then redis.call('ZADD', KEYS[2], ARGV[7], ARGV[8]) end"));
        // No scope: the fifth value is empty, so the script skips the index.
        assert_eq!(claim_args("bus-1/43", &LedgerEntry::default(), 1000)[8], "");
    }

    #[test]
    fn a_window_in_seconds_covers_its_last_second() {
        assert_eq!(score_window(10, 20), (10_000, 20_999));
        assert_eq!(score_window(0, i64::MAX), (0, i64::MAX));
    }
}
