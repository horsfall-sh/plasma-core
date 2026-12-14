// SPDX-License-Identifier: AGPL-3.0-only

//! Typed ontology — the policy gateway's schema check IS the type system.
//! Malformed memories are rejected at deserialization; write-discipline
//! is enforced by `validate()`.

use serde::{Deserialize, Serialize};

/// Memory scopes. `project-b` is hard-isolated from all others (Phase 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    ProjectA,
    ProjectB,
    ProjectC,
    ProjectD,
    Site,
    Team,
}

impl Scope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Scope::ProjectA => "project-a",
            Scope::ProjectB => "project-b",
            Scope::ProjectC => "project-c",
            Scope::ProjectD => "project-d",
            Scope::Site => "site",
            Scope::Team => "team",
        }
    }
    /// `project-b` stays disabled until air-gap is proven (FINDINGS decision 6).
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Scope::ProjectB)
    }
}

/// The entity types.
//
// QW2 seam (ADR-0015, PROJECT-PARK-RESUME): a `ProjectState`/`Checkpoint`
// entity_type is purely *additive* here — a new snake_case TAG value plus one
// more enum variant. It needs NO schema/index change: `entity_type` is already an
// indexed TAG, so a new value participates in the existing brief/recall filters.
// `ProjectState` (ADR 0019) is now wired: the zero-loss park/resume checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityType {
    Invariant,
    Decision,
    Gotcha,
    CurrentState,
    Component,
    /// Zero-loss project handoff checkpoint (ADR 0019). Decay-exempt, one live
    /// per scope (elected via the CU2 `(scope, project:<scope>, checkpoint)` key),
    /// leads the SessionStart brief, excluded from default recall.
    ProjectState,
}

impl EntityType {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntityType::Invariant => "invariant",
            EntityType::Decision => "decision",
            EntityType::Gotcha => "gotcha",
            EntityType::CurrentState => "current_state",
            EntityType::Component => "component",
            EntityType::ProjectState => "project_state",
        }
    }
    /// Invariants never decay (Phase 5 carve-out). A `ProjectState` checkpoint is
    /// likewise decay-exempt (ADR 0019) — it must never decay out of the ranking
    /// or the brief.
    pub fn decay_exempt(&self) -> bool {
        matches!(self, EntityType::Invariant | EntityType::ProjectState)
    }
}

/// Arguments for the `memory_remember` tool. Typed deserialization rejects
/// unknown/missing fields; `validate()` enforces write-discipline.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RememberArgs {
    pub scope: Scope,
    pub entity_type: EntityType,
    pub text: String,
    /// Required for Decision (decisions-with-rationale).
    #[serde(default)]
    pub rationale: Option<String>,
    /// Required for Gotcha (root-caused only).
    #[serde(default)]
    pub root_cause: Option<String>,
    #[serde(default)]
    pub source: Option<String>,

    // --- QW2 provenance / keying (all optional; ADR 0015). `active`,
    // `superseded`, `valid_from`/`valid_to`, `updated_at`, `created_at` are set
    // by the write path / CU2, NOT by the caller. Adding these fields is what
    // makes them *accepted* under `deny_unknown_fields`; omitting them keeps old
    // payloads deserializing unchanged. ---
    #[serde(default)]
    pub source_ref: Option<String>,
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    /// Changed/authoritative file paths (joined with `|` at store time).
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    /// Author/distiller confidence in `[0.0, 1.0]` (validated at the door).
    #[serde(default)]
    pub confidence: Option<f32>,
    /// How the record was derived — `verbatim|distilled|summarized|inferred`.
    #[serde(default)]
    pub transformation: Option<String>,
    /// Key of the record this one supersedes (QW6/CU2).
    #[serde(default)]
    pub supersedes: Option<String>,
    /// Canonical subject of the `(scope, subject, relation)` key (CU2/BB3).
    //
    // QW2 seam (ADR-0015, PROJECT-PARK-RESUME): a project checkpoint's
    // supersession key — `subject = "project:<scope>"`, `relation = "checkpoint"`
    // — is already expressible with these existing fields; the single-live-per-key
    // supersede path applies unchanged, so NO schema change is needed to park/
    // resume a project. (Seam only — not wired up here.)
    #[serde(default)]
    pub subject: Option<String>,
    /// Relation half of the canonical key.
    #[serde(default)]
    pub relation: Option<String>,
    /// Controlled-vocab entity list (joined with `|`) for graph-lite (BB4).
    #[serde(default)]
    pub entities: Option<Vec<String>>,

    // --- BB1 lineage/routing (additive; ADR 0018, ADR 0015). Both optional +
    // `#[serde(default)]` so old payloads deserialize unchanged. `derived_from`
    // is the episode/session-hash lineage (joined with `|` at store time, like
    // `paths`/`entities`); `route` is the Mem0 ADD/UPDATE/DELETE classification
    // (door-validated ∈ {add,update,delete}). ---
    /// Episode/session content hashes a distilled record was derived from.
    #[serde(default)]
    pub derived_from: Option<Vec<String>>,
    /// Mem0 route classification: `add|update|delete` (validated at the door).
    #[serde(default)]
    pub route: Option<String>,
}

/// Allowed `transformation` values (BB1 lineage/audit vocabulary).
pub const TRANSFORMATIONS: [&str; 4] = ["verbatim", "distilled", "summarized", "inferred"];

/// Allowed `route` values (BB1 Mem0 classification; `noop` is never stored — a
/// noop candidate is dropped, so it is not a persisted route). ADR 0018.
pub const ROUTES: [&str; 3] = ["add", "update", "delete"];

/// Door-validate a Mem0 route value.
pub fn route_valid(route: &str) -> bool {
    ROUTES.contains(&route)
}

impl RememberArgs {
    /// Write-discipline gate: persist only well-formed, durable memories.
    pub fn validate(&self) -> Result<(), String> {
        if self.text.trim().is_empty() {
            return Err("text must not be empty".into());
        }
        if !self.scope.is_enabled() {
            return Err(format!(
                "scope '{}' is disabled until air-gap is proven",
                self.scope.as_str()
            ));
        }
        // QW2 optional-field gates (validated at the door, same as rationale/
        // root_cause). Absent fields pass; malformed present fields are rejected.
        if self.confidence.is_some_and(|c| !(0.0..=1.0).contains(&c)) {
            return Err("confidence must be in [0.0, 1.0]".into());
        }
        if let Some(t) = &self.transformation
            && !TRANSFORMATIONS.contains(&t.as_str())
        {
            return Err(
                "transformation must be one of verbatim|distilled|summarized|inferred".into(),
            );
        }
        if let Some(ps) = &self.paths
            && ps.iter().any(|s| s.trim().is_empty())
        {
            return Err("paths entries must be non-empty".into());
        }
        if let Some(es) = &self.entities
            && es.iter().any(|s| s.trim().is_empty())
        {
            return Err("entities entries must be non-empty".into());
        }
        // BB1: door-validate lineage/route the same way (absent passes).
        if let Some(df) = &self.derived_from
            && df.iter().any(|s| s.trim().is_empty())
        {
            return Err("derived_from entries must be non-empty".into());
        }
        if let Some(r) = &self.route
            && !route_valid(r)
        {
            return Err("route must be one of add|update|delete".into());
        }
        match self.entity_type {
            EntityType::Decision if self.rationale.as_deref().unwrap_or("").trim().is_empty() => {
                Err("a Decision must carry a rationale".into())
            }
            EntityType::Gotcha if self.root_cause.as_deref().unwrap_or("").trim().is_empty() => {
                Err("a Gotcha must be root-caused (root_cause required)".into())
            }
            _ => Ok(()),
        }
    }
}

/// Arguments for `memory_session_brief` (QW1). Mirrors `RecallArgs` shape:
/// `deny_unknown_fields`, reuses the `Scope` enum + `is_enabled()`. No query —
/// the brief is served by a pure TAG/NUMERIC path (ADR 0016), never an embed.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionBriefArgs {
    pub scope: Scope,
    /// Approx token budget; default 700, clamped to `[300, 1500]` server-side
    /// so a caller cannot request an unbounded brief.
    #[serde(default = "default_budget")]
    pub token_budget: usize,
}

fn default_true() -> bool {
    true
}

fn default_budget() -> usize {
    700
}

/// Arguments for `memory_recall`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecallArgs {
    pub scope: Scope,
    pub query: String,
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Include episodic session-history records (default: curated only).
    #[serde(default)]
    pub include_episodes: bool,
    /// W-13: append the `[key=...]` token to each line. Default TRUE so agents
    /// see the key they need to supersede or delete a stale item; pass false to
    /// turn it off.
    #[serde(default = "default_true")]
    pub include_keys: bool,
    // --- CU2 bi-temporal audit / time-travel (additive; default-off so a caller
    // passing neither gets today's behavior plus the `@active:{1}` freshness
    // filter). Both drop `@active:{1}` and hand the fuse-stage election the whole
    // history for a key; see ADR 0017 / CU2 spec. ---
    /// Drop the live-only filter and return **all** versions (live + superseded),
    /// the superseded ones annotated in the `[key=]` channel. "How did this evolve?"
    #[serde(default)]
    pub include_history: bool,
    /// Time-travel: return, per key, the version **live at this instant** —
    /// `valid_to` is exclusive (live at `t` iff `created_at ≤ t` and
    /// (`valid_to == 0` or `valid_to > t`)). Epoch seconds.
    #[serde(default)]
    pub as_of: Option<i64>,
    /// Ranking overrides (eval/tuning only — the CU1 harness sweeps these; normal
    /// callers omit it and get the measured production defaults).
    #[serde(default)]
    pub ranking: Option<RankingOverride>,
}

/// Optional per-call ranking overrides. Every field absent ⇒ production default.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RankingOverride {
    pub text_weight: Option<f64>,
    pub knn_weight: Option<f64>,
    pub rrf_k: Option<f64>,
    pub half_life_days: Option<f64>,
    pub decay_floor: Option<f64>,
    pub confidence_weight: Option<f64>,
    pub stopwords: Option<bool>,
}

fn default_limit() -> usize {
    4
}

/// Arguments for `memory_ingest_episode` — automated session-history capture.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpisodeArgs {
    pub scope: Scope,
    pub session_id: String,
    pub created_at: i64,
    pub text: String,
}

/// The longest session id an episode may name, in bytes.
pub const MAX_SESSION_ID: usize = 200;

impl EpisodeArgs {
    /// A session id is one word: at most [`MAX_SESSION_ID`] bytes of visible
    /// ASCII (`!` to `~`), without `=`, `,` or `|`. The reply repeats it in a
    /// line of `name=value` words and the store keeps it in a tag field, so an
    /// id that could hold a word, a separator or a look-alike letter of its
    /// own would let the caller write one.
    pub fn validate(&self) -> Result<(), String> {
        let id = &self.session_id;
        let plain = |b: u8| (0x21..=0x7e).contains(&b) && !matches!(b, b'=' | b',' | b'|');
        if id.len() > MAX_SESSION_ID || !id.bytes().all(plain) {
            return Err(format!("session_id must be at most {MAX_SESSION_ID} bytes of visible ASCII without '=', ',' or '|'"));
        }
        Ok(())
    }
}

/// Arguments for `memory_delete` — remove one memory by key (curation).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteArgs {
    pub scope: Scope,
    pub key: String,
}

// --- BB1 distiller tools (ADR 0018) — deterministic enumerate/count (no-embed),
// raw-distance dedup, and the candidate write door. ---

/// Arguments for `memory_stats` — per-lane counts + created_at extremes for a
/// scope (no-embed TAG/NUMERIC path). Lets the distiller reconcile the batch.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatsArgs {
    pub scope: Scope,
}

impl StatsArgs {
    pub fn validate(&self) -> Result<(), String> {
        reject_disabled_scope(self.scope)
    }
}

/// Arguments for `memory_by_ledger`: what became of the write call that used
/// one relay ledger entry. Read-only and no-embed. The shape of `ledger_id` is
/// checked by the handler, which owns that grammar.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByLedgerArgs {
    pub scope: Scope,
    /// One entry: `<relay id>/<index>`. Give this or `since`, never both.
    #[serde(default)]
    pub ledger_id: Option<String>,
    /// A time window: every entry claimed from `since` (epoch seconds, inclusive)…
    #[serde(default)]
    pub since: Option<i64>,
    /// …to `until` (inclusive). Omitted: up to now.
    #[serde(default)]
    pub until: Option<i64>,
}

/// What a `memory_by_ledger` call asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerQuery {
    Entry(String),
    /// `since` and `until`, with `None` for "up to now".
    Window(i64, Option<i64>),
}

impl ByLedgerArgs {
    pub fn validate(&self) -> Result<(), String> {
        reject_disabled_scope(self.scope)
    }

    /// Exactly one of the two forms, or a refusal that says which are allowed.
    pub fn query(&self) -> Result<LedgerQuery, String> {
        match (&self.ledger_id, self.since, self.until) {
            (Some(id), None, None) => Ok(LedgerQuery::Entry(id.clone())),
            (None, Some(since), until) if since >= 0 && until.is_none_or(|u| u >= since) => Ok(LedgerQuery::Window(since, until)),
            (None, Some(_), _) => Err("since must be 0 or more, and until must not be before since".into()),
            _ => Err("give either ledger_id, or since (with an optional until)".into()),
        }
    }
}

/// Arguments for `memory_episodes_since` — the deterministic, time-sorted
/// "episodes since the watermark" read (finding d). **No-embed.** `scope=project-b`
/// is rejected outright and the query itself appends `-@scope:{project-b}` (ADR 0018
/// source exclusion — a project-b segment can never be enumerated into a batch).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpisodesSinceArgs {
    pub scope: Scope,
    /// Lower bound (inclusive) on `created_at`, epoch seconds — the watermark.
    pub since: i64,
    #[serde(default = "default_since_limit")]
    pub limit: usize,
    /// AUTOLEARN §2.2: also return each episode's text (JSON lines), so the
    /// central distiller can rebuild segments from the store. No-embed.
    #[serde(default)]
    pub include_text: bool,
}

fn default_since_limit() -> usize {
    40
}

impl EpisodesSinceArgs {
    pub fn validate(&self) -> Result<(), String> {
        // project-b is EXCLUDED from distillation at the source: reject it outright,
        // BEFORE any query runs (belt to the query's `-@scope:{project-b}` braces).
        if matches!(self.scope, Scope::ProjectB) {
            return Err(
                "scope 'project-b' is excluded from distillation (fail-closed source exclusion)".into(),
            );
        }
        reject_disabled_scope(self.scope)
    }
}

/// Arguments for `memory_nn` — raw-distance nearest-neighbour over the curated
/// lane (the dedup signal, finding b). Embeds `text` once (off-peak batch only).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NnArgs {
    pub scope: Scope,
    pub text: String,
    #[serde(default = "default_nn_k")]
    pub k: usize,
    /// `curated` (default: the dedup baseline) or `candidate` (open candidates
    /// only — the AUTOLEARN corroboration signal, gate G6a).
    #[serde(default = "default_nn_lane")]
    pub lane: String,
}

fn default_nn_lane() -> String {
    "curated".into()
}

fn default_nn_k() -> usize {
    5
}

impl NnArgs {
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.lane.as_str(), "curated" | "candidate") {
            return Err("lane must be curated|candidate".into());
        }
        if self.text.trim().is_empty() {
            return Err("text must not be empty".into());
        }
        reject_disabled_scope(self.scope)
    }
}

/// Arguments for `memory_distill_candidate` — the distiller's write door into the
/// `kind=candidate` quarantine lane (invisible to default recall). Carries the
/// typed entity + `derived_from` lineage + `confidence` + `route` + a verbatim
/// evidence span (evidence-or-drop is enforced BEFORE this call; the door also
/// refuses an empty span). `source` is forced to `distiller` server-side.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistillCandidateArgs {
    pub scope: Scope,
    pub entity_type: EntityType,
    pub text: String,
    /// Distiller self-rating in `[0.0, 1.0]` (drives the promotion gate).
    pub confidence: f32,
    /// Lineage: the episode/session hashes this candidate was distilled from
    /// (non-empty — the memory-rot traceability/deletability fence).
    pub derived_from: Vec<String>,
    /// Mem0 route classification ∈ {add,update,delete} (executed only at the gate).
    pub route: String,
    /// The verbatim evidence span backing the claim (stored for human review).
    pub evidence: String,
    #[serde(default)]
    pub rationale: Option<String>,
    #[serde(default)]
    pub root_cause: Option<String>,
    /// For `update`/`delete`: the target curated key being superseded/removed.
    #[serde(default)]
    pub supersedes: Option<String>,
    /// For a keyed `update`: the CU2 canonical `(subject, relation)` key halves.
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub relation: Option<String>,
    /// `distilled` (default) or `inferred` for a synthesised CurrentState.
    #[serde(default)]
    pub transformation: Option<String>,
    #[serde(default)]
    pub entities: Option<Vec<String>>,
}

impl DistillCandidateArgs {
    pub fn validate(&self) -> Result<(), String> {
        if self.text.trim().is_empty() {
            return Err("text must not be empty".into());
        }
        // A distilled candidate can NEVER originate from project-b (fail-closed).
        if matches!(self.scope, Scope::ProjectB) {
            return Err(
                "scope 'project-b' is excluded from distillation (no candidate may originate from project-b)"
                    .into(),
            );
        }
        reject_disabled_scope(self.scope)?;
        if !(0.0..=1.0).contains(&self.confidence) {
            return Err("confidence must be in [0.0, 1.0]".into());
        }
        if !route_valid(&self.route) {
            return Err("route must be one of add|update|delete".into());
        }
        // Lineage is mandatory (the deletability fence): non-empty, no empty entries.
        if self.derived_from.is_empty() {
            return Err("derived_from must carry at least one episode/session hash".into());
        }
        if self.derived_from.iter().any(|s| s.trim().is_empty()) {
            return Err("derived_from entries must be non-empty".into());
        }
        // Evidence-or-drop: a candidate with no verbatim span is refused at the door.
        if self.evidence.trim().is_empty() {
            return Err("evidence span must not be empty (evidence-or-drop)".into());
        }
        if let Some(t) = &self.transformation
            && !TRANSFORMATIONS.contains(&t.as_str())
        {
            return Err(
                "transformation must be one of verbatim|distilled|summarized|inferred".into(),
            );
        }
        if let Some(es) = &self.entities
            && es.iter().any(|s| s.trim().is_empty())
        {
            return Err("entities entries must be non-empty".into());
        }
        // An update/delete candidate must name its curated target key.
        if matches!(self.route.as_str(), "update" | "delete")
            && self.supersedes.as_deref().unwrap_or("").trim().is_empty()
        {
            return Err("an update/delete candidate must set supersedes=<target curated key>".into());
        }
        // Evidence gate mirrors memory_remember: a Decision needs a rationale, a
        // Gotcha a root_cause (the evidence-backed required field).
        match self.entity_type {
            EntityType::Decision if self.rationale.as_deref().unwrap_or("").trim().is_empty() => {
                Err("a distilled Decision must carry a rationale".into())
            }
            EntityType::Gotcha if self.root_cause.as_deref().unwrap_or("").trim().is_empty() => {
                Err("a distilled Gotcha must be root-caused (root_cause required)".into())
            }
            _ => Ok(()),
        }
    }
}

// --- AUTOLEARN (ADR 0020): candidate listing / promotion / resolution / rollback ---

/// Terminal candidate resolutions. A candidate with none of these is `open`
/// (a "hold" is not terminal: it is only audited and re-evaluated next run).
pub const TERMINAL_RESOLUTIONS: &[&str] = &["promoted", "rejected", "duplicate", "rolled_back"];

/// `run_id` / short-token shape: `[A-Za-z0-9._:-]{1,64}` (it is stored as a TAG
/// and echoed into queries, so keep it boring).
pub fn valid_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c))
}

fn key_in_scope(scope: Scope, key: &str) -> Result<(), String> {
    let prefix = format!("mem:{}:", scope.as_str());
    if !key.starts_with(&prefix) || key[prefix.len()..].starts_with("ep:") {
        return Err(format!("key '{key}' is not a {} memory record", scope.as_str()));
    }
    if !key[prefix.len()..].chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("key '{key}' is malformed"));
    }
    Ok(())
}

fn reject_project-b_and_disabled(scope: Scope) -> Result<(), String> {
    if matches!(scope, Scope::ProjectB) {
        return Err("scope 'project-b' is excluded from autolearn (fail-closed)".into());
    }
    reject_disabled_scope(scope)
}

/// `memory_candidates` — list the candidate lane. No-embed.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidatesArgs {
    pub scope: Scope,
    /// `open` (default), one of TERMINAL_RESOLUTIONS, or `all`.
    #[serde(default = "default_resolution_filter")]
    pub resolution: String,
    #[serde(default = "default_candidates_limit")]
    pub limit: usize,
}
fn default_resolution_filter() -> String {
    "open".into()
}
fn default_candidates_limit() -> usize {
    100
}
impl CandidatesArgs {
    pub fn validate(&self) -> Result<(), String> {
        reject_project-b_and_disabled(self.scope)?;
        let r = self.resolution.as_str();
        if r != "open" && r != "all" && !TERMINAL_RESOLUTIONS.contains(&r) {
            return Err(format!("resolution '{r}' must be open|all|{}", TERMINAL_RESOLUTIONS.join("|")));
        }
        Ok(())
    }
}

/// `memory_promote` — candidate → curated (ADR 0020). `gate` is the compact
/// gate-result string recorded for audit.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromoteArgs {
    pub scope: Scope,
    pub key: String,
    pub run_id: String,
    pub gate: String,
    /// Extra session lineage merged in from a corroboration cluster.
    #[serde(default)]
    pub merge_derived_from: Option<Vec<String>>,
}
impl PromoteArgs {
    pub fn validate(&self) -> Result<(), String> {
        reject_project-b_and_disabled(self.scope)?;
        key_in_scope(self.scope, &self.key)?;
        if !valid_token(&self.run_id) {
            return Err("run_id must match [A-Za-z0-9._:-]{1,64}".into());
        }
        if self.gate.trim().is_empty() || self.gate.len() > 512 {
            return Err("gate must be a non-empty audit string (≤512 chars)".into());
        }
        Ok(())
    }
}

/// `memory_resolve_candidate` — terminal non-promotion outcome (kept, never deleted).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveArgs {
    pub scope: Scope,
    pub key: String,
    pub run_id: String,
    /// `rejected` | `duplicate`.
    pub resolution: String,
    pub reason: String,
    #[serde(default)]
    pub duplicate_of: Option<String>,
}
impl ResolveArgs {
    pub fn validate(&self) -> Result<(), String> {
        reject_project-b_and_disabled(self.scope)?;
        key_in_scope(self.scope, &self.key)?;
        if !valid_token(&self.run_id) {
            return Err("run_id must match [A-Za-z0-9._:-]{1,64}".into());
        }
        if !matches!(self.resolution.as_str(), "rejected" | "duplicate") {
            return Err("resolution must be rejected|duplicate (promotion uses memory_promote)".into());
        }
        if self.reason.trim().is_empty() {
            return Err("reason required".into());
        }
        if let Some(d) = &self.duplicate_of {
            key_in_scope(self.scope, d)?;
        }
        Ok(())
    }
}

/// `memory_rollback_promotion` — by exactly one of `key` / `run_id`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackArgs {
    pub scope: Scope,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    /// Audit label for this rollback (e.g. `eval-regression`, `operator`).
    pub reason: String,
}
impl RollbackArgs {
    pub fn validate(&self) -> Result<(), String> {
        reject_project-b_and_disabled(self.scope)?;
        match (&self.key, &self.run_id) {
            (Some(k), None) => key_in_scope(self.scope, k)?,
            (None, Some(r)) if valid_token(r) => {}
            (None, Some(_)) => return Err("run_id must match [A-Za-z0-9._:-]{1,64}".into()),
            _ => return Err("exactly one of key / run_id is required".into()),
        }
        if self.reason.trim().is_empty() {
            return Err("reason required".into());
        }
        Ok(())
    }
}

/// Shared disabled-scope gate (project-b stays `is_enabled()==false`).
fn reject_disabled_scope(scope: Scope) -> Result<(), String> {
    if !scope.is_enabled() {
        return Err(format!("scope '{}' is disabled", scope.as_str()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- AUTOLEARN arg gates ---
    #[test]
    fn autolearn_args_gate_scope_key_and_run() {
        let ok: PromoteArgs = serde_json::from_value(serde_json::json!({
            "scope":"site","key":"mem:site:0123456789abcdef","run_id":"2026-11-01T03:30","gate":"G3:0.9"})).unwrap();
        assert!(ok.validate().is_ok());
        let cross: PromoteArgs = serde_json::from_value(serde_json::json!({
            "scope":"site","key":"mem:project-a:0123456789abcdef","run_id":"r1","gate":"g"})).unwrap();
        assert!(cross.validate().is_err(), "cross-scope key must be refused");
        let ep: PromoteArgs = serde_json::from_value(serde_json::json!({
            "scope":"site","key":"mem:site:ep:0123456789abcdef","run_id":"r1","gate":"g"})).unwrap();
        assert!(ep.validate().is_err(), "episodes are never promotable");
        let inj: PromoteArgs = serde_json::from_value(serde_json::json!({
            "scope":"site","key":"mem:site:0123}|*","run_id":"r1","gate":"g"})).unwrap();
        assert!(inj.validate().is_err(), "malformed key refused");
        let badrun: PromoteArgs = serde_json::from_value(serde_json::json!({
            "scope":"site","key":"mem:site:0123456789abcdef","run_id":"r 1}","gate":"g"})).unwrap();
        assert!(badrun.validate().is_err(), "run_id is a TAG value: no spaces/braces");
        let t: CandidatesArgs = serde_json::from_value(serde_json::json!({"scope":"project-b"})).unwrap();
        assert!(t.validate().is_err(), "project-b never enters autolearn");
        let both: RollbackArgs = serde_json::from_value(serde_json::json!({
            "scope":"site","key":"mem:site:0123456789abcdef","run_id":"r1","reason":"x"})).unwrap();
        assert!(both.validate().is_err(), "exactly one of key/run_id");
        let res: ResolveArgs = serde_json::from_value(serde_json::json!({
            "scope":"site","key":"mem:site:0123456789abcdef","run_id":"r1","resolution":"promoted","reason":"x"})).unwrap();
        assert!(res.validate().is_err(), "promotion only via memory_promote");
    }

    // --- QW2: serde round-trips OLD payloads (no new fields) unchanged. ---
    #[test]
    fn old_payload_still_deserializes_and_validates() {
        let j = serde_json::json!({
            "scope": "site",
            "entity_type": "invariant",
            "text": "k3s node traffic uses wired 192.0.2.0/24"
        });
        let a: RememberArgs = serde_json::from_value(j).expect("old payload deserializes");
        assert!(a.confidence.is_none() && a.transformation.is_none() && a.paths.is_none());
        a.validate().expect("old payload validates");
    }

    // --- QW2: serde accepts + validates a NEW payload carrying every field. ---
    #[test]
    fn new_payload_deserializes_and_validates() {
        let j = serde_json::json!({
            "scope": "site",
            "entity_type": "decision",
            "text": "adopt Longhorn-on-XFS replica-3",
            "rationale": "ZFS/FIEMAP incompat (ADR 0008)",
            "source": "manual",
            "source_ref": "docs/adr/0008.md",
            "commit_sha": "c8eb506",
            "repo": "ops-repo",
            "paths": ["docs/adr/0008.md", "docs/pm/STATE.md"],
            "confidence": 0.9,
            "transformation": "distilled",
            "supersedes": "mem:site:deadbeef",
            "subject": "storage",
            "relation": "chosen",
            "entities": ["adr:0008", "svc:longhorn"]
        });
        let a: RememberArgs = serde_json::from_value(j).expect("new payload deserializes");
        assert_eq!(a.confidence, Some(0.9));
        assert_eq!(a.paths.as_ref().unwrap().len(), 2);
        a.validate().expect("new payload validates");
    }

    #[test]
    fn confidence_out_of_range_rejected() {
        let mk = |c: f32| RememberArgs {
            scope: Scope::Site,
            entity_type: EntityType::Invariant,
            text: "x".into(),
            rationale: None,
            root_cause: None,
            source: None,
            source_ref: None,
            commit_sha: None,
            repo: None,
            paths: None,
            confidence: Some(c),
            transformation: None,
            supersedes: None,
            subject: None,
            relation: None,
            entities: None,
            derived_from: None,
            route: None,
        };
        assert!(mk(1.5).validate().is_err());
        assert!(mk(-0.1).validate().is_err());
        assert!(mk(0.0).validate().is_ok());
        assert!(mk(1.0).validate().is_ok());
    }

    #[test]
    fn bad_transformation_rejected() {
        let j = serde_json::json!({
            "scope":"site","entity_type":"invariant","text":"x","transformation":"bogus"
        });
        let a: RememberArgs = serde_json::from_value(j).unwrap();
        assert!(a.validate().is_err());
    }

    #[test]
    fn empty_path_entry_rejected() {
        let j = serde_json::json!({
            "scope":"site","entity_type":"invariant","text":"x","paths":["ok",""]
        });
        let a: RememberArgs = serde_json::from_value(j).unwrap();
        assert!(a.validate().is_err());
    }

    #[test]
    fn unknown_field_still_rejected() {
        // deny_unknown_fields must still bite for fields absent from the struct.
        let j = serde_json::json!({
            "scope":"site","entity_type":"invariant","text":"x","bogus_field":1
        });
        assert!(serde_json::from_value::<RememberArgs>(j).is_err());
    }

    #[test]
    fn session_brief_defaults_budget() {
        let j = serde_json::json!({ "scope": "site" });
        let a: SessionBriefArgs = serde_json::from_value(j).unwrap();
        assert_eq!(a.token_budget, 700);
    }

    // --- BB1 (ADR 0018): route validation + derived_from round-trip ---

    #[test]
    fn route_validation() {
        assert!(route_valid("add") && route_valid("update") && route_valid("delete"));
        // `noop` is never stored (a noop candidate is dropped), and gibberish fails.
        assert!(!route_valid("noop") && !route_valid("promote") && !route_valid(""));
    }

    #[test]
    fn remember_accepts_derived_from_and_route() {
        let j = serde_json::json!({
            "scope":"site","entity_type":"decision","text":"adopt X",
            "rationale":"because Y","route":"add",
            "derived_from":["mem:site:ep:aaaa","mem:site:ep:bbbb"]
        });
        let a: RememberArgs = serde_json::from_value(j).expect("deserializes");
        a.validate().expect("validates");
        // The |-join lineage round-trips (mirrors paths/entities).
        let joined = a.derived_from.as_ref().unwrap().join("|");
        assert_eq!(joined, "mem:site:ep:aaaa|mem:site:ep:bbbb");
        assert_eq!(joined.split('|').collect::<Vec<_>>(), a.derived_from.unwrap());
    }

    #[test]
    fn remember_bad_route_rejected() {
        let j = serde_json::json!({
            "scope":"site","entity_type":"invariant","text":"x","route":"bogus"
        });
        let a: RememberArgs = serde_json::from_value(j).unwrap();
        assert!(a.validate().is_err());
    }

    // --- BB1: memory_episodes_since rejects project-b outright (source exclusion) ---

    #[test]
    fn episodes_since_rejects_project-b() {
        let a = EpisodesSinceArgs { scope: Scope::ProjectB, since: 0, limit: 200, include_text: false };
        let e = a.validate().expect_err("project-b must be rejected before any query runs");
        assert!(e.contains("project-b") && e.contains("excluded"));
        // A non-project-b enabled scope validates.
        EpisodesSinceArgs { scope: Scope::Site, since: 0, limit: 200, include_text: false }
            .validate()
            .expect("site enumerates");
    }

    #[test]
    fn episodes_since_defaults_limit() {
        let j = serde_json::json!({ "scope":"site", "since": 1000 });
        let a: EpisodesSinceArgs = serde_json::from_value(j).unwrap();
        assert_eq!(a.limit, 40);
    }

    // --- BB1: memory_distill_candidate door — evidence-or-drop, lineage, project-b ---

    fn base_candidate() -> serde_json::Value {
        serde_json::json!({
            "scope":"site","entity_type":"decision","text":"adopt Longhorn-on-XFS",
            "confidence":0.8,"route":"add","evidence":"we dropped ZFS per ADR 0008",
            "rationale":"ZFS/FIEMAP incompat","derived_from":["mem:site:ep:aaaa"]
        })
    }

    #[test]
    fn distill_candidate_valid_roundtrips() {
        let a: DistillCandidateArgs = serde_json::from_value(base_candidate()).unwrap();
        a.validate().expect("valid candidate");
        assert_eq!(a.derived_from.join("|"), "mem:site:ep:aaaa");
    }

    #[test]
    fn distill_candidate_project-b_rejected() {
        let mut j = base_candidate();
        j["scope"] = serde_json::json!("project-b");
        let a: DistillCandidateArgs = serde_json::from_value(j).unwrap();
        let e = a.validate().expect_err("no candidate may originate from project-b");
        assert!(e.contains("project-b"));
    }

    #[test]
    fn distill_candidate_evidence_or_drop() {
        let mut j = base_candidate();
        j["evidence"] = serde_json::json!("   ");
        let a: DistillCandidateArgs = serde_json::from_value(j).unwrap();
        assert!(a.validate().is_err(), "empty evidence span must be refused");
    }

    #[test]
    fn distill_candidate_requires_lineage() {
        let mut j = base_candidate();
        j["derived_from"] = serde_json::json!([]);
        let a: DistillCandidateArgs = serde_json::from_value(j).unwrap();
        assert!(a.validate().is_err(), "empty derived_from must be refused");
    }

    #[test]
    fn distill_candidate_decision_needs_rationale() {
        let mut j = base_candidate();
        j.as_object_mut().unwrap().remove("rationale");
        let a: DistillCandidateArgs = serde_json::from_value(j).unwrap();
        assert!(a.validate().is_err(), "a distilled Decision must carry a rationale");
    }

    #[test]
    fn distill_candidate_update_needs_target() {
        let mut j = base_candidate();
        j["route"] = serde_json::json!("update");
        // no supersedes → must be refused
        let a: DistillCandidateArgs = serde_json::from_value(j.clone()).unwrap();
        assert!(a.validate().is_err(), "update needs a target key");
        j["supersedes"] = serde_json::json!("mem:site:deadbeef");
        let a: DistillCandidateArgs = serde_json::from_value(j).unwrap();
        a.validate().expect("update with target validates");
    }

    #[test]
    fn distill_candidate_bad_route_rejected() {
        let mut j = base_candidate();
        j["route"] = serde_json::json!("noop");
        let a: DistillCandidateArgs = serde_json::from_value(j).unwrap();
        assert!(a.validate().is_err(), "noop is never a stored route");
    }

    // --- ADR 0019 ProjectState: additive TAG value + decay-exempt ---

    #[test]
    fn project_state_tag_value_and_decay_exempt() {
        // snake_case TAG value (matches serde rename_all + as_str convention).
        assert_eq!(EntityType::ProjectState.as_str(), "project_state");
        // Decay-exempt like Invariant — a checkpoint never decays out of ranking/brief.
        assert!(EntityType::ProjectState.decay_exempt());
        assert!(EntityType::Invariant.decay_exempt());
        // The non-exempt types are unchanged.
        assert!(!EntityType::Decision.decay_exempt());
        assert!(!EntityType::Gotcha.decay_exempt());
        assert!(!EntityType::CurrentState.decay_exempt());
        assert!(!EntityType::Component.decay_exempt());
    }

    #[test]
    fn project_state_remember_payload_roundtrips() {
        // A park is a keyed memory_remember (no new tool): project_state + subject
        // + relation + provenance/lineage all deserialize and validate.
        let j = serde_json::json!({
            "scope": "site",
            "entity_type": "project_state",
            "text": "# Project site — checkpoint\n## Goal\nship park/resume",
            "subject": "project:site",
            "relation": "checkpoint",
            "source": "park-project",
            "transformation": "summarized",
            "confidence": 0.9,
            "derived_from": ["mem:site:aaaa"],
            "paths": ["docs/pm/STATE.md"],
            "commit_sha": "deadbeef"
        });
        let a: RememberArgs = serde_json::from_value(j).expect("project_state payload deserializes");
        a.validate().expect("project_state payload validates");
        assert_eq!(a.entity_type.as_str(), "project_state");
        assert!(a.entity_type.decay_exempt());
    }
}
