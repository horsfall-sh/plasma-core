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
/// hyphens/underscores/dots, so `node-1` and `node-1` do **not** fold (the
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
pub const SCHEMA_VERSION: &str = "bb1-1";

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
}

/// Build the `HSET` argument vector for one record (base + QW2 lifecycle /
/// bi-temporal defaults + optional provenance/keying). `kind` selects the lane
/// (`"curated"` for a normal write, `"candidate"` for the CU2 Invariant
/// carve-out quarantine). A directly-authored record is active, not superseded,
/// valid from `created_at` with an open validity, `updated == created`. Shared
/// by `remember` and `remember_candidate` so the field set never diverges.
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
        p("source"), p(source),
    ];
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
    conn.execute("HSET", args)
        .await
        .map_err(|e| anyhow!("HSET: {e:?}"))?;
    Ok(key)
}

/// CU2 Invariant carve-out (ADR 0017 §Scope & safety, mechanism (a)): a keyed
/// write that would supersede a `decay_exempt` Invariant is **refused** — the
/// proposed fact is stored in the `kind=candidate` quarantine lane (invisible to
/// default recall) for `/pm-sync` review, and **no** Invariant is ever mutated.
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
    let args = build_record_args("candidate", &key, scope, entity_type, decay_exempt, created_at, text, source, meta, vec);
    conn.execute("HSET", args)
        .await
        .map_err(|e| anyhow!("HSET(candidate): {e:?}"))?;
    Ok(key)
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
    let q = format!(
        "(@scope:{{{scope}}}) (@subject:{{{s}}}) (@relation:{{{r}}}) (@active:{{1}})",
        s = escape_tag(norm_subject),
        r = escape_tag(norm_relation),
    );
    let res = conn
        .execute(
            "FT.SEARCH",
            vec![p(INDEX), p(&q), p("NOCONTENT"), p("DIALECT"), p("2"), p("LIMIT"), p("0"), p("16")],
        )
        .await
        .map_err(|e| anyhow!("FT.SEARCH(find_live_keyed): {e:?}"))?;
    Ok(keys_from_search(&res))
}

/// CU2 keyed-write step 4: **atomically** stamp each prior live record
/// (`active=0, valid_to=now, superseded_by=<newkey>, superseded=true`) and write
/// the new live doc, in one `MULTI`/`EXEC` (Redis is single-threaded, so the
/// queued commands run with no interleave — ADR 0017). `priors` are the keys
/// from `find_live_keyed`; the new doc's own key is skipped (an identical-text
/// re-write must not spuriously supersede itself — principle 3). When `priors`
/// is empty the transaction is a plain create. Returns the new key.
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

    conn.execute("MULTI", vec![])
        .await
        .map_err(|e| anyhow!("MULTI: {e:?}"))?;
    for pkey in priors {
        if pkey == &newkey {
            continue; // never supersede self (idempotent re-write)
        }
        conn.execute(
            "HSET",
            vec![
                p(pkey),
                p("active"), p("0"),
                p("valid_to"), p(&now),
                p("superseded_by"), p(&newkey),
                p("updated_at"), p(&now),
                p("superseded"), p("true"),
            ],
        )
        .await
        .map_err(|e| anyhow!("HSET(stamp) queue: {e:?}"))?;
    }
    conn.execute("HSET", new_args)
        .await
        .map_err(|e| anyhow!("HSET(new) queue: {e:?}"))?;
    conn.execute("EXEC", vec![])
        .await
        .map_err(|e| anyhow!("EXEC: {e:?}"))?;
    Ok(newkey)
}

/// Episodic ingest (session history). `kind=episodic` keeps it out of the
/// default curated recall. Content-addressed by (scope, session, text) → idempotent.
pub async fn ingest_episode(
    conn: &Connection,
    scope: &str,
    session_id: &str,
    created_at: i64,
    text: &str,
    vec: &[f32],
) -> Result<String> {
    let key = episode_key_for(scope, session_id, text);
    conn.execute(
        "HSET",
        vec![
            p(&key),
            p("scope"), p(scope),
            p("entity_type"), p("episode"),
            p("kind"), p("episodic"),
            p("session_id"), p(session_id),
            p("decay_exempt"), p("0"),
            p("created_at"), p(&created_at.to_string()),
            p("text"), p(text),
            p("vector"), pb(vec_to_blob(vec)),
        ],
    )
    .await
    .map_err(|e| anyhow!("HSET(episode): {e:?}"))?;
    Ok(key)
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
}

/// Vector-KNN lane: scope-scoped ANN, NOCONTENT → keys ranked by similarity.
/// `filter` is an extra RediSearch clause (e.g. `-@kind:{episodic}`).
pub async fn knn_keys(conn: &Connection, scope: &str, filter: &str, query_vec: &[f32], k: usize) -> Result<Vec<String>> {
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

pub async fn fetch_record(conn: &Connection, key: &str) -> Result<Record> {
    let f = conn
        .execute(
            "HMGET",
            vec![
                p(key),
                p("text"), p("entity_type"), p("created_at"), p("decay_exempt"),
                // CU2 additive reads.
                p("subject"), p("relation"), p("active"), p("valid_to"), p("superseded_by"),
            ],
        )
        .await
        .map_err(|e| anyhow!("HMGET: {e:?}"))?;
    // `active` missing ⇒ live (a pre-QW2 record has no `active` field but must
    // not vanish from history/as_of reads); only an explicit "0" is inactive.
    let active_raw = field_str(&f, 7);
    Ok(Record {
        key: key.to_string(),
        text: field_str(&f, 0),
        entity_type: field_str(&f, 1),
        created_at: field_str(&f, 2).parse().unwrap_or(0),
        decay_exempt: field_str(&f, 3) == "1",
        subject: field_str(&f, 4),
        relation: field_str(&f, 5),
        active: active_raw != "0",
        valid_to: field_str(&f, 8).parse().unwrap_or(0),
        superseded_by: field_str(&f, 9),
    })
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
    format!("(@kind:{{episodic}}) (@scope:{{{scope}}}) -@scope:{{project-b}} (@created_at:[{since} +inf])")
}

/// The **no-embed** per-lane stats query (a scope+kind TAG partition). Pure.
pub fn lane_query(scope: &str, kind: &str) -> String {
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
            .execute("HMGET", vec![p(&key), p("session_id"), p("created_at")])
            .await
            .map_err(|e| anyhow!("HMGET(episode meta): {e:?}"))?;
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
/// restricts the lane (the caller passes the curated-only prefilter).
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
            .execute("HMGET", vec![p(&key), p("vector"), p("entity_type"), p("text")])
            .await
            .map_err(|e| anyhow!("HMGET(neighbor): {e:?}"))?;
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

#[cfg(test)]
mod tests {
    use super::*;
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
        // PM decision: conservative — `node-1` and `node-1` are DISTINCT
        // (controlled vocab is the guard; no fuzzy separator strip that would
        // false-merge distinct subjects like `read-only` vs `readonly`).
        assert_ne!(normalize("node-1"), normalize("node-1"));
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
        assert_eq!(escape_tag("node-1"), "node-1"); // alnum untouched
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
    fn episodes_since_query_always_excludes_project-b_and_is_no_embed() {
        for scope in ["site", "project-a", "team", "project-c", "project-d"] {
            let q = episodes_since_query(scope, 1_700_000_000);
            // project-b is filtered at the SOURCE in every scope's query.
            assert!(q.contains("-@scope:{project-b}"), "missing project-b exclusion: {q}");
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

    const GOLDEN_KEY_X: &str = "mem:site:d9c410e5201e4862";
    const GOLDEN_EP_X: &str = "mem:site:ep:12dae5c086935f74";

    #[test]
    fn stable_hash_golden_vectors() {
        // Pinned outputs — the durable key-stability contract. Never change these.
        assert_eq!(key_for("site", "invariant", "x"), GOLDEN_KEY_X);
        assert_eq!(episode_key_for("site", "s1", "x"), GOLDEN_EP_X);
        // A REAL live record (site brief, 2026-11-01): the pinned hash
        // reproduces the key it was stored under, so no re-keying is needed.
        assert_eq!(
            key_for("site", "invariant", "cluster node-to-node traffic uses the wired 192.0.2.0/24 network"),
            "mem:site:65d6b7c2a600f50f"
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
    fn count_from_search_parses_leading_count() {
        assert_eq!(count_from_search(&[RedisResult::Int64(7)]), 7);
        assert_eq!(count_from_search(&[RedisResult::Status("3".into())]), 3);
        assert_eq!(count_from_search(&[]), 0);
    }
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
