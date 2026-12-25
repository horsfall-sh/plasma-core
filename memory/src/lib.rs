// SPDX-License-Identifier: AGPL-3.0-only

#![recursion_limit = "256"] // W-1: the tools/list json! literal outgrew the default 128
//! claude-memory — pure-Wasm agent-memory MCP service on Spin.
//! Phase 1: MCP surface + typed ontology + policy gateway + embedder.
//! Persistence (Redis) is Phase 2 — the store calls are stubbed here.

mod embedder;
mod knowledge;
mod ontology;
mod store;

use embedder::{Embedder, OllamaEmbedder};
use http_body_util::BodyExt;
use ontology::{
    ByLedgerArgs, CandidatesArgs, DeleteArgs, DistillCandidateArgs, EpisodeArgs, EpisodesSinceArgs, NnArgs,
    PromoteArgs, RecallArgs, RememberArgs, ResolveArgs, RollbackArgs, SessionBriefArgs, StatsArgs,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spin_sdk::http::{HeaderMap, HeaderName, HeaderValue, IntoResponse, Method, Request, StatusCode};
use spin_sdk::http_service;

const PROTOCOL_VERSION: &str = "2024-11-05";

/// W-10 M4: largest JSON-RPC body accepted.
const MAX_BODY_BYTES: usize = 1 << 20;
/// W-10 M4: ceiling for every caller-supplied count (same as memory_candidates).
const MAX_LIMIT: usize = 500;
/// W-10 phase 2: hard max for `memory_recall` results, and a cap on the whole body.
const RECALL_MAX: usize = 50;
const RECALL_BODY_CHARS: usize = 6000;

/// W-10 M4: clamp a caller-supplied count to 1..=MAX_LIMIT. Pure.
fn clamp_limit(n: usize) -> usize {
    n.clamp(1, MAX_LIMIT)
}

/// W-10 M4: a delete key must be this scope's record key (hex) or episode key
/// (`ep:` + hex). Exact, not just a prefix. Pure.
fn delete_key_ok(scope: &str, key: &str) -> bool {
    let Some(rest) = key.strip_prefix(&format!("mem:{scope}:")) else { return false };
    let id = rest.strip_prefix("ep:").unwrap_or(rest);
    !id.is_empty() && id.chars().all(|c| c.is_ascii_hexdigit())
}

/// W-10 H3: first Invariant among the priors; a fetch error is an error, never
/// "not an Invariant". Pure.
fn first_invariant(priors: &[String], recs: Vec<Result<String, String>>) -> Result<Option<String>, String> {
    for (k, r) in priors.iter().zip(recs) {
        let etype = r.map_err(|e| format!("invariant check failed for {k}: {e}"))?;
        if is_carveout_invariant(&etype) {
            return Ok(Some(k.clone()));
        }
    }
    Ok(None)
}

#[http_service]
async fn handle(req: Request) -> impl IntoResponse {
    // Capture metadata before consuming the streaming body.
    let path = req.uri().path().to_string();
    let is_post = *req.method() == Method::POST;
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_default();
    // Every value of a header, `None` for one that is not text: a repeated or
    // unreadable relay header is refused below, never picked from.
    let header = |name: &str| -> Vec<Option<String>> {
        req.headers().get_all(name).iter().map(|h| h.to_str().ok().map(str::to_string)).collect()
    };
    let (h_id, h_entry, h_squire) = (header(H_IDENTITY), header(H_LEDGER_ENTRY), header(H_SQUIRE));

    // Route: MCP lives at /mcp (the trigger is a catch-all).
    if !path.ends_with("/mcp") {
        return resp(StatusCode::NOT_FOUND, "text/plain", "not found".into());
    }
    if !is_post {
        return resp(StatusCode::METHOD_NOT_ALLOWED, "text/plain", "method not allowed".into());
    }

    // --- policy gateway, step 1: which credential the request carries ---
    let doors = match door_settings().await {
        Ok(s) => s,
        Err(e) => return settings_error(&e),
    };
    let door = match door(auth.strip_prefix("Bearer ").unwrap_or(""), &doors.relay_token, &doors.legacy) {
        Ok(Some(d)) => d,
        Ok(None) => {
            count_call(CALLS_REFUSED).await;
            return resp(StatusCode::UNAUTHORIZED, "text/plain", "unauthorized".into());
        }
        Err(e) => return settings_error(&e),
    };

    // --- policy gateway, step 2: the verified caller (the relay's door only) ---
    let caller = match caller_from(door, doors.legacy_open, &h_id, &h_entry, &h_squire) {
        Ok(c) => c,
        Err(refusal) => {
            count_call(CALLS_REFUSED).await;
            let body = json!({ "error": { "code": refusal.code, "message": refusal.message } });
            return resp(StatusCode::FORBIDDEN, "application/json", body.to_string());
        }
    };
    count_call(match door {
        Door::Relay => CALLS_RELAY,
        Door::Legacy => CALLS_LEGACY,
    })
    .await;

    // --- read + parse JSON-RPC (streaming body must be collected) ---
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return resp(StatusCode::BAD_REQUEST, "text/plain", "body read error".into()),
    };
    // W-10 M4: bound the request body (read happens after auth).
    if body.len() > MAX_BODY_BYTES {
        return resp(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", "body too large".into());
    }
    let rpc: Value = match serde_json::from_slice(body.as_ref()) {
        Ok(v) => v,
        Err(_) => return json_resp(rpc_error(Value::Null, -32700, "parse error")),
    };
    let id = rpc.get("id").cloned().unwrap_or(Value::Null);
    let method = rpc.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = rpc.get("params").cloned().unwrap_or(json!({}));

    // notifications carry no id and expect no result body
    if method.starts_with("notifications/") {
        return resp(StatusCode::ACCEPTED, "application/json", "{}".into());
    }

    let result: Result<Value, Refusal> = match method {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "claude-memory", "version": "1.5.0" }
        })),
        "tools/list" => Ok(tools_list()),
        "tools/call" => tools_call(params, caller.as_ref(), door).await,
        _ => Err(format!("method not found: {method}").into()),
    };

    match result {
        Ok(r) => json_resp(json!({"jsonrpc":"2.0","id":id,"result":r})),
        Err(e) => {
            let mut answer = rpc_error(id, -32603, &e.message);
            if let Some(code) = e.code {
                answer["error"]["data"] = json!({ "code": code });
            }
            json_resp(answer)
        }
    }
}

fn tools_list() -> Value {
    json!({ "tools": [
        {
            "name": "memory_remember",
            "description": "Persist a durable memory (Invariant/Decision/Gotcha/CurrentState/Component). Decisions need a rationale; Gotchas need a root_cause.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "entity_type", "text"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-b","project-c","project-d","site","team"]},
                    "entity_type": {"type":"string","enum":["invariant","decision","gotcha","current_state","component","project_state"],"description":"project_state = a park/resume checkpoint (ADR 0019); key it with subject=project:<scope>, relation=checkpoint"},
                    "text": {"type":"string"},
                    "rationale": {"type":"string"},
                    "root_cause": {"type":"string"},
                    "source": {"type":"string"},
                    "source_ref": {"type":"string"},
                    "commit_sha": {"type":"string"},
                    "repo": {"type":"string"},
                    "paths": {"type":"array","items":{"type":"string"}},
                    "confidence": {"type":"number","description":"0.0–1.0"},
                    "transformation": {"type":"string","enum":["verbatim","distilled","summarized","inferred"]},
                    "supersedes": {"type":"string"},
                    "subject": {"type":"string"},
                    "relation": {"type":"string"},
                    "entities": {"type":"array","items":{"type":"string"}},
                    "derived_from": {"type":"array","items":{"type":"string"},"description":"BB1 lineage: episode/session hashes this was derived from"},
                    "route": {"type":"string","enum":["add","update","delete"],"description":"BB1 Mem0 route classification"}
                }
            }
        },
        {
            "name": "memory_session_brief",
            "description": "Assemble a deterministic, token-budgeted SessionStart brief for a scope (Invariants → Current State → recent Decisions) via pure TAG/NUMERIC filters — NO embedding, NO KNN, never touches Ollama. For proactive session-start injection; each line is prefixed with its [key] for supersede/delete.",
            "inputSchema": {
                "type": "object",
                "required": ["scope"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-b","project-c","project-d","site","team"]},
                    "token_budget": {"type":"integer","description":"approx token budget; default 700, clamped to [300,1500]"}
                }
            }
        },
        {
            "name": "memory_recall",
            "description": "Retrieve relevant memories for a scope by semantic + full-text search.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "query"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-b","project-c","project-d","site","team"]},
                    "query": {"type":"string"},
                    "limit": {"type":"integer","description":"default 4, max 50"},
                    "include_episodes": {"type":"boolean","description":"also search session-history episodes (default false)"},
                    "include_keys": {"type":"boolean","description":"append [key=...] to each line, needed to delete or supersede (default true; pass false to omit)"},
                    "include_history": {"type":"boolean","description":"CU2: return superseded versions too, annotated (superseded_by …) (default false)"},
                    "as_of": {"type":"integer","description":"CU2 time-travel: epoch seconds; return the version of each keyed fact that was live at that instant"},
                    "ranking": {"type":"object","description":"eval/tuning only: override ranking params (text_weight, knn_weight, rrf_k, half_life_days, decay_floor, confidence_weight, stopwords). Omit for production defaults.",
                        "properties": {"text_weight":{"type":"number"},"knn_weight":{"type":"number"},"rrf_k":{"type":"number"},"half_life_days":{"type":"number"},"decay_floor":{"type":"number"},"confidence_weight":{"type":"number"},"stopwords":{"type":"boolean"}}}
                }
            }
        },
        {
            "name": "memory_ingest_episode",
            "description": "Automated session-history capture (used by the memory-harvester). Stores a per-turn episode in the episodic lane, kept out of default curated recall.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "session_id", "created_at", "text"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-b","project-c","project-d","site","team"]},
                    "session_id": {"type":"string"},
                    "created_at": {"type":"integer"},
                    "text": {"type":"string"}
                }
            }
        },
        {
            "name": "memory_delete",
            "description": "Delete one memory by its key (shown in memory_recall / memory_remember output) — for curation. Scope-guarded: the key must belong to the given scope. Combine with memory_remember to supersede a stale entry (add the new one, delete the old).",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "key"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-b","project-c","project-d","site","team"]},
                    "key": {"type":"string","description":"exact record key, e.g. mem:project-a:0123abcd4567ef89"}
                }
            }
        },
        {
            "name": "memory_stats",
            "description": "BB1 distiller reconcile: per-lane counts (episodic/curated/candidate) + oldest/newest created_at for a scope. Pure TAG/NUMERIC — no embedding, never touches Ollama. project-b is rejected (excluded from distillation).",
            "inputSchema": {
                "type": "object",
                "required": ["scope"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]}
                }
            }
        },
        {
            "name": "memory_episodes_since",
            "description": "BB1 distiller enumerate: episodes with created_at >= since, time-sorted ASC (deterministic), for reconstructing session segments. No-embed. project-b is filtered at the source (-@scope:{project-b}) and scope=project-b is rejected outright — a project-b segment can never be enumerated into a distill batch.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "since"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]},
                    "since": {"type":"integer","description":"lower bound (inclusive) on created_at, epoch seconds (the watermark)"},
                    "limit": {"type":"integer","description":"max episodes to return (default 40, hard max 500)"},
                    "include_text": {"type":"boolean","description":"AUTOLEARN: return JSON lines with each episode's text (default false)"}
                }
            }
        },
        {
            "name": "memory_nn",
            "description": "BB1 distiller dedup: raw nearest-neighbour over the CURATED lane — returns top-k neighbours with the RAW cosine_distance (absolute similarity), the dedup signal the fused recall score cannot express. Embeds text once (off-peak batch only).",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "text"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]},
                    "text": {"type":"string"},
                    "k": {"type":"integer","description":"neighbours to return (default 5)"},
                    "lane": {"type":"string","enum":["curated","candidate"],"description":"curated (default) or open candidates (AUTOLEARN corroboration)"}
                }
            }
        },
        {
            "name": "memory_distill_candidate",
            "description": "BB1 distiller write: queue a typed candidate into the kind=candidate QUARANTINE lane (invisible to default recall; human promotion only — never auto-promoted to curated). Carries derived_from lineage, confidence, route (add|update|delete, executed only at the gate), and a verbatim evidence span (evidence-or-drop). source is forced to 'distiller'. project-b is rejected.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "entity_type", "text", "confidence", "derived_from", "route", "evidence"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]},
                    "entity_type": {"type":"string","enum":["invariant","decision","gotcha","current_state","component"]},
                    "text": {"type":"string"},
                    "confidence": {"type":"number","description":"0.0–1.0 distiller self-rating"},
                    "derived_from": {"type":"array","items":{"type":"string"},"description":"episode/session content hashes this was distilled from (lineage)"},
                    "route": {"type":"string","enum":["add","update","delete"]},
                    "evidence": {"type":"string","description":"verbatim span from the segment backing the claim"},
                    "rationale": {"type":"string"},
                    "root_cause": {"type":"string"},
                    "supersedes": {"type":"string","description":"target curated key for update/delete"},
                    "subject": {"type":"string"},
                    "relation": {"type":"string"},
                    "transformation": {"type":"string","enum":["verbatim","distilled","summarized","inferred"]},
                    "entities": {"type":"array","items":{"type":"string"}}
                }
            }
        },
        {
            "name": "memory_candidates",
            "description": "AUTOLEARN (ADR 0020): list the candidate lane as JSON lines (confidence, derived_from, route, evidence, subject/relation, resolution). resolution=open (default: no terminal outcome yet) | promoted | rejected | duplicate | rolled_back | all. No-embed. project-b rejected.",
            "inputSchema": {
                "type": "object",
                "required": ["scope"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]},
                    "resolution": {"type":"string","enum":["open","promoted","rejected","duplicate","rolled_back","all"]},
                    "limit": {"type":"integer","description":"default 100, max 500"}
                }
            }
        },
        {
            "name": "memory_promote",
            "description": "AUTOLEARN (ADR 0020): promote one OPEN candidate to curated in place (atomic; keyed current_state goes through CU2 supersession). Refuses invariant/project_state candidates and any keyed prior that is an Invariant. Stamps promotion_run + gate, appends to the memaudit stream. Reversible with memory_rollback_promotion. Called by the autolearn promoter after its gates pass.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "key", "run_id", "gate"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]},
                    "key": {"type":"string"},
                    "run_id": {"type":"string","description":"[A-Za-z0-9._:-]{1,64}"},
                    "gate": {"type":"string","description":"compact gate-result audit string"},
                    "merge_derived_from": {"type":"array","items":{"type":"string"},"description":"lineage of corroborating candidates merged into this one"}
                }
            }
        },
        {
            "name": "memory_resolve_candidate",
            "description": "AUTOLEARN (ADR 0020): close an open candidate without promoting it — rejected or duplicate (of a curated key). Kept for audit, never deleted.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "key", "run_id", "resolution", "reason"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]},
                    "key": {"type":"string"},
                    "run_id": {"type":"string"},
                    "resolution": {"type":"string","enum":["rejected","duplicate"]},
                    "reason": {"type":"string"},
                    "duplicate_of": {"type":"string"}
                }
            }
        },
        {
            "name": "memory_rollback_promotion",
            "description": "AUTOLEARN (ADR 0020): undo a promotion (by key) or every promotion of a run (by run_id): the record returns to the candidate lane (resolution=rolled_back) and anything it superseded is made live again. Never deletes; audited.",
            "inputSchema": {
                "type": "object",
                "required": ["scope", "reason"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]},
                    "key": {"type":"string"},
                    "run_id": {"type":"string"},
                    "reason": {"type":"string"}
                }
            }
        },
        {
            "name": "memory_by_ledger",
            "description": "What became of the write calls that used relay ledger entries: for each, its state (intent = started, end not recorded; done; error), tool, caller, squire, request hash, when it was claimed, the record it acted on and that record's status now (live/candidate/superseded/deleted/absent). Ask for one entry by ledger_id, or for every entry claimed in a time window (oldest first, at most 200; 'more' says the window holds more). Read-only, no embedding. Only for a server that verifies its callers.",
            "inputSchema": {
                "type": "object",
                "required": ["scope"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-b","project-c","project-d","site","team"]},
                    "ledger_id": {"type":"string","description":"<relay id>/<index>. Give this or since, not both."},
                    "since": {"type":"integer","description":"epoch seconds, inclusive: the start of a time window"},
                    "until": {"type":"integer","description":"epoch seconds, inclusive; omitted = now"}
                }
            }
        },
        {
            "name": "artifact_index_put",
            "description": "W-1: index ONE agent note (title, path, tags, hash, summary of 300 chars or fewer). NEVER the body: the file in git is the truth, and the index says where it is. Upsert by (scope, agent, path); an unchanged hash/status/text is a no-op. Paths under .claude/memory/agents/<agent>/ must be the caller's own.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "title", "hash", "summary"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]},
                    "agent": {"type":"string","description":"optional: defaults to the owner in the path (.claude/memory/agents/<name>/...), else shared"},
                    "path": {"type":"string","description":"repo-relative, [A-Za-z0-9._/-], ≤200"},
                    "title": {"type":"string","maxLength":120},
                    "kind": {"type":"string","enum":["note","gotcha","runbook","decision","journal","ledger","spec","adr","finding","skill-signal"]},
                    "tags": {"type":"array","items":{"type":"string"},"maxItems":8},
                    "status": {"type":"string","enum":["current","superseded"]},
                    "supersedes": {"type":"string","description":"path of the note this one replaces"},
                    "hash": {"type":"string","description":"content hash (git blob sha or sha256), 7-64 hex"},
                    "commit": {"type":"string","description":"7-40 hex"},
                    "verified": {"type":"string","description":"YYYY-MM-DD or YYYY-MM-DD@<sha>"},
                    "summary": {"type":"string","maxLength":300}
                }
            }
        },
        {
            "name": "artifact_search",
            "description": "W-1: search the index of every agent's notes (title and summary full-text, filters by agent/tags/kind). Returns path · title · kind · status · tags · verified · summary. Read the path for detail: file + git win.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"],"description":"default site"},
                    "query": {"type":"string"},
                    "agent": {"type":"string"},
                    "exclude_agent": {"type":"string"},
                    "tags": {"type":"array","items":{"type":"string"}},
                    "kind": {"type":"string"},
                    "include_superseded": {"type":"boolean","description":"default false"},
                    "limit": {"type":"integer","description":"1..=50, default 10"}
                }
            }
        },
        {
            "name": "knowledge_route",
            "description": "W-1 ROUTER: where to look for an answer. Rules first (current task -> LEDGER; live state -> live reads, never stored claims; decisions/gotchas -> memory then artifact_search; others' notes -> artifact_search then git; specs -> docs/pm/specs; who is doing what -> bus; outside facts -> web), then the precedence fallback. Returns ordered sources with ready calls. Each use is counted for the compliance report.",
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]},
                    "query": {"type":"string","maxLength":500},
                    "agent": {"type":"string"}
                }
            }
        },
        {
            "name": "context_pack",
            "description": "W-1: the CROSS-AGENT part of a SessionStart brief (default 1000 tokens, 300-2000): memory recall for the task, other agents' index hits, and open bus items for the agent. Other agents' text and bus items are fenced as DATA. Degrades without the bus or the embedder; never fails for either.",
            "inputSchema": {
                "type": "object",
                "required": ["agent", "task"],
                "properties": {
                    "scope": {"type":"string","enum":["project-a","project-c","project-d","site","team"]},
                    "agent": {"type":"string"},
                    "task": {"type":"string","maxLength":500},
                    "budget": {"type":"integer","description":"tokens, clamped 300..=2000, default 1000"}
                }
            }
        }
    ]})
}

// --- verified callers. See `door` and `caller_from`. ---

/// Headers set by the relay that sits in front of this server once it has
/// verified who is calling.
const H_IDENTITY: &str = "x-verified-identity";
/// `<relay id>/<index>/<request hash>`: the relay's ledger entry for this call.
/// The index is `-` on a read, which has no entry of its own.
const H_LEDGER_ENTRY: &str = "x-ledger-entry";
/// The index of a call that has no ledger entry.
const NO_ENTRY: &str = "-";
/// Optional: the helper the verified identity ran this call through. It is
/// kept as a note beside the author and never decides anything.
const H_SQUIRE: &str = "x-caller-squire";

/// Which credential a request presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Door {
    /// `relay_token`: the relay's own credential. Its headers are believed.
    Relay,
    /// `bearer_token`: the credential every direct client shares. Its headers
    /// are ignored, and what it writes is marked [`store::UNVERIFIED`].
    Legacy,
}

/// What opens the legacy door.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LegacyKey {
    /// Nothing does: neither setting is given, and the legacy door is shut.
    None,
    /// The shared token itself (`bearer_token`).
    Plain(String),
    /// The SHA-256 of the shared token (`bearer_token_sha256`). The server
    /// then holds no value that opens its own legacy door.
    Sha256([u8; 32]),
}

impl LegacyKey {
    /// Read the two settings. At most one may be given, and the hash must be
    /// 64 lower-case hex digits: anything else is a settings error.
    fn from_settings(token: &str, token_sha256: &str) -> Result<LegacyKey, String> {
        match (token.is_empty(), token_sha256.is_empty()) {
            (true, true) => Ok(LegacyKey::None),
            (false, true) => Ok(LegacyKey::Plain(token.to_string())),
            (true, false) => hex32(token_sha256)
                .map(LegacyKey::Sha256)
                .ok_or_else(|| "bearer_token_sha256 must be 64 lower-case hex digits".to_string()),
            (false, false) => Err("set bearer_token or bearer_token_sha256, not both".into()),
        }
    }

    /// Whether `presented` opens the legacy door. An empty value opens nothing.
    fn opened_by(&self, presented: &str) -> bool {
        match self {
            LegacyKey::None => false,
            LegacyKey::Plain(token) => !presented.is_empty() && ct_eq(presented.as_bytes(), token.as_bytes()),
            LegacyKey::Sha256(hash) => !presented.is_empty() && ct_eq(&Sha256::digest(presented.as_bytes()), hash),
        }
    }
}

/// 64 lower-case hex digits as 32 bytes, else `None`.
fn hex32(v: &str) -> Option<[u8; 32]> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let v = v.as_bytes();
    if v.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in v.chunks_exact(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// The door `presented` opens, or `None` when it opens neither. An empty token
/// setting opens nothing: with `relay_token` empty no relay is accepted. The
/// relay's token must not also open the legacy door, or a direct client could
/// pass as the relay; that configuration is an error and refuses every request.
fn door(presented: &str, relay_token: &str, legacy: &LegacyKey) -> Result<Option<Door>, String> {
    if legacy.opened_by(relay_token) {
        return Err("relay_token must differ from the legacy token".into());
    }
    Ok(if !relay_token.is_empty() && ct_eq(presented.as_bytes(), relay_token.as_bytes()) {
        Some(Door::Relay)
    } else if legacy.opened_by(presented) {
        Some(Door::Legacy)
    } else {
        None
    })
}

/// The settings that decide which door a request comes through.
struct DoorSettings {
    relay_token: String,
    legacy: LegacyKey,
    /// From `caller_headers` ([`legacy_door_open`]).
    legacy_open: bool,
}

/// Read the door settings. Any of them unreadable, or the two legacy settings
/// at odds, is an error: the request is then refused, never served on a guess.
async fn door_settings() -> Result<DoorSettings, String> {
    let read = |name: &'static str| async move { optional_setting(name, spin_sdk::variables::get(name).await) };
    Ok(DoorSettings {
        relay_token: read("relay_token").await?,
        legacy: LegacyKey::from_settings(&read("bearer_token").await?, &read("bearer_token_sha256").await?)?,
        legacy_open: legacy_door_open(&read("caller_headers").await?)?,
    })
}

/// Whether the `caller_headers` setting leaves the legacy door open: `""` or
/// `"off"` does, `"required"` (the shipped default in spin.toml) shuts it. Any other value is a
/// settings error (F-068): the request is answered 500 like every other one,
/// not counted as a refusal, and the value is not repeated to the caller. A
/// typo must not silently open the legacy door.
fn legacy_door_open(setting: &str) -> Result<bool, String> {
    match setting {
        "" | "off" => Ok(true),
        "required" => Ok(false),
        _ => Err("caller_headers must be 'off' or 'required'".into()),
    }
}

/// The answer to a request the server's own settings stop it from serving.
/// The client is told only that; the detail goes to the server's log, since it
/// can name a setting and so is not for whoever happens to be asking.
fn settings_error(detail: &str) -> (StatusCode, HeaderMap, String) {
    eprintln!("memory settings error: {detail}");
    resp(StatusCode::INTERNAL_SERVER_ERROR, "text/plain", "server settings error".into())
}

/// The three classes a request to `/mcp` is counted under ([`count_call`]).
const CALLS_LEGACY: &str = "legacy";
const CALLS_RELAY: &str = "relay";
const CALLS_REFUSED: &str = "refused";

/// Count one request under its class: served through the legacy door, served
/// through the relay's door, or refused at the door (401 or 403). Counts only,
/// never who or what. The counters are evidence for an operator, not a gate: a
/// count that cannot be written is dropped and the request goes on.
///
/// The cost (F-021), accepted for now and to be measured in shadow: every
/// request, a refused one too, opens one Redis connection and waits for one
/// HINCRBY before it is answered. The count cannot be written after the
/// answer, because Spin ends the instance when the response is sent. The wait
/// has no timeout of its own, the same as every Redis call a served request
/// makes, so a stalled Redis stalls a refusal no worse than it stalls a served
/// call. Only callers the network policy lets in can reach this door at all.
///
/// A served request's count that is not written is logged, one line, with this
/// exact text (the stage pages quote it): `memory door counter (<class>) not
/// written: <why>`. While such a line exists in a window, that class's count for
/// the window is a lower bound, and it is the only way to tell a quiet door
/// from a door whose count was lost. A refused request's lost count is NOT
/// logged: a burst of refusals while Redis is down would fill the log, and the
/// refused count is read only as "is it rising".
async fn count_call(class: &str) {
    let counted = match redis_conn().await {
        Ok(conn) => store::count_door_call(&conn, class, now_secs()).await.map_err(|e| e.to_string()),
        Err(e) => Err(e),
    };
    if let (Err(e), false) = (counted, class == CALLS_REFUSED) {
        eprintln!("memory door counter ({class}) not written: {e}");
    }
}

/// When each door count began (F-066), in the order legacy, relay, refused, as
/// unix seconds. A count with no start time began before the field existed,
/// or has not begun.
fn calls_since_line(since: &[Option<i64>]) -> String {
    let at = |s: &Option<i64>| s.map_or("not recorded".to_string(), |t| t.to_string());
    format!("  calls counted since (unix seconds): legacy={} relay={} refused={}", at(&since[0]), at(&since[1]), at(&since[2]))
}

/// Why a request was refused at the door with 403. `code` is stable and is
/// what a client or a test compares; `message` is for a person.
#[derive(Debug, PartialEq, Eq)]
struct DoorRefusal {
    code: &'static str,
    message: String,
}

/// A header the relay's door needs is absent.
const DOOR_HEADER_MISSING: &str = "header_missing";
/// A header is not text, or not in its grammar.
const DOOR_HEADER_MALFORMED: &str = "header_malformed";
/// A header was sent more than once.
const DOOR_HEADER_REPEATED: &str = "header_repeated";
/// The identity header names one of the two names kept for unverified records.
const DOOR_IDENTITY_RESERVED: &str = "identity_reserved";
/// The legacy token on a server that serves the relay only.
const DOOR_LEGACY_SHUT: &str = "legacy_door_shut";

fn door_refusal(code: &'static str, message: impl Into<String>) -> DoorRefusal {
    DoorRefusal { code, message: message.into() }
}

/// Why a call was refused. `code` is set on the refusals a relay acts on; it
/// travels as `error.data.code` in the JSON-RPC answer.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    message: String,
    code: Option<&'static str>,
}

impl From<String> for Refusal {
    fn from(message: String) -> Self {
        Refusal { message, code: None }
    }
}

/// A write call that came without a ledger entry.
const CODE_CLASS_MISMATCH: &str = "class_mismatch";
/// A write call whose ledger entry an earlier call used.
const CODE_LEDGER_REUSED: &str = "ledger_reused";
/// The write WAS applied, and then its ledger row or its audit entry could not
/// be written. It is not a refusal: the caller must not send the write again,
/// and `memory_by_ledger` shows the row still at `intent`.
const CODE_EFFECT_APPLIED: &str = "effect_applied";

/// The tools that change stored state. Each gets one audit entry per call.
/// `knowledge_route` and `context_pack` are here because each call adds to the
/// use counter of the agent (`kr:counts`, `kr:log`); the relay's signed tool
/// table classes them as writes for that reason (F-165).
const WRITE_TOOLS: &[&str] = &[
    "knowledge_route",
    "context_pack",
    "memory_remember",
    "memory_ingest_episode",
    "memory_delete",
    "memory_distill_candidate",
    "memory_promote",
    "memory_resolve_candidate",
    "memory_rollback_promotion",
    "artifact_index_put",
];

/// Who is calling, as the relay verified it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Caller {
    id: String,
    ledger_id: String,
    request_hash: String,
    /// The squire the call named, or `""`.
    squire: String,
}

impl Caller {
    /// Whether the relay wrote a ledger entry for this call. A write must have one.
    fn has_ledger_entry(&self) -> bool {
        !self.ledger_id.ends_with(&format!("/{NO_ENTRY}"))
    }

    /// The stamp for an action that writes no new text (delete, promote,
    /// resolve, rollback): the caller did it, under this ledger entry.
    fn stamp(&self) -> store::Provenance {
        store::Provenance {
            written_by: self.id.clone(),
            first_written_by: self.id.clone(),
            updated_by: self.id.clone(),
            ledger_id: self.ledger_id.clone(),
            request_hash: self.request_hash.clone(),
            squire: self.squire.clone(),
        }
    }
}

/// An optional setting as the server read it. A manifest from before the
/// setting existed does not define it, and that reads as empty. Any other
/// failure to read it is an error: an unreadable setting must stop the request,
/// never turn a check off.
fn optional_setting(name: &str, read: Result<String, spin_sdk::variables::Error>) -> Result<String, String> {
    match read {
        Ok(v) => Ok(v),
        Err(spin_sdk::variables::Error::Undefined(_)) => Ok(String::new()),
        Err(_) => Err(format!("the {name} setting could not be read")),
    }
}

/// Decide who the caller is from the door the request came through, whether
/// the legacy door is open ([`legacy_door_open`]) and the relay headers. Each header is given as
/// every value the request carried, `None` for a value that is not text.
///
/// - Through the relay's door every request must carry the identity and the
///   ledger entry exactly once and well formed, or it is refused. The squire
///   is optional.
/// - Through the legacy door the headers are ignored: any holder of the shared
///   token could set them. With the door open the request is served with no
///   verified caller; shut, it is refused.
fn caller_from(
    door: Door,
    legacy_open: bool,
    identity: &[Option<String>],
    ledger_entry: &[Option<String>],
    squire: &[Option<String>],
) -> Result<Option<Caller>, DoorRefusal> {
    match door {
        Door::Relay => {}
        Door::Legacy if legacy_open => return Ok(None),
        Door::Legacy => return Err(door_refusal(DOOR_LEGACY_SHUT, "this server takes calls from the relay only")),
    }
    let id = only_value(H_IDENTITY, identity)?;
    let entry = only_value(H_LEDGER_ENTRY, ledger_entry)?;
    if !is_id(id) {
        return Err(door_refusal(DOOR_HEADER_MALFORMED, format!("malformed header {H_IDENTITY}")));
    }
    // The names stored for records with no verified author are nobody's identity,
    // and neither is the shared index owner: a caller named "shared" would own the
    // shared rows without being listed in index_shared_by (F-069).
    if id == store::UNATTRIBUTED || id == store::UNVERIFIED || id == knowledge::SHARED {
        return Err(door_refusal(DOOR_IDENTITY_RESERVED, format!("header {H_IDENTITY} names a reserved identity")));
    }
    let (ledger_id, request_hash) = split_ledger_entry(entry)
        .ok_or_else(|| door_refusal(DOOR_HEADER_MALFORMED, format!("malformed header {H_LEDGER_ENTRY}")))?;
    // A call that named no squire carries no such header; an empty one is malformed.
    let squire = match squire {
        [] => "",
        values => only_value(H_SQUIRE, values).ok().filter(|v| is_squire(v)).ok_or_else(|| squire_refusal(values))?,
    };
    Ok(Some(Caller { id: id.to_string(), ledger_id, request_hash, squire: squire.to_string() }))
}

/// The one value of header `name`. A header sent twice is refused: which of two
/// values a proxy or this server would pick is not something to depend on.
fn only_value<'a>(name: &str, values: &'a [Option<String>]) -> Result<&'a str, DoorRefusal> {
    match values {
        [] => Err(door_refusal(DOOR_HEADER_MISSING, format!("missing header {name}"))),
        [Some(v)] => Ok(v),
        [None] => Err(door_refusal(DOOR_HEADER_MALFORMED, format!("malformed header {name}"))),
        _ => Err(door_refusal(DOOR_HEADER_REPEATED, format!("repeated header {name}"))),
    }
}

/// An identity or relay id: `[a-z0-9][a-z0-9._-]{0,62}`. No `:` and no `/`:
/// both separate the parts of a key or a ledger id that an id is written into.
fn is_id(v: &str) -> bool {
    v.len() <= 63
        && v.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
}

/// Why a squire header was refused: sent more than once, or not a squire name.
fn squire_refusal(values: &[Option<String>]) -> DoorRefusal {
    if values.len() > 1 {
        door_refusal(DOOR_HEADER_REPEATED, format!("repeated header {H_SQUIRE}"))
    } else {
        door_refusal(DOOR_HEADER_MALFORMED, format!("malformed header {H_SQUIRE}"))
    }
}

/// A squire name: 1-24 bytes of `[a-z0-9-]`, not starting with `-`.
fn is_squire(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 24
        && !v.starts_with('-')
        && v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A ledger index: a decimal number of at most 20 digits with no leading zero.
fn is_index(v: &str) -> bool {
    v == "0" || (!v.is_empty() && v.len() <= 20 && !v.starts_with('0') && v.bytes().all(|b| b.is_ascii_digit()))
}

/// Split `<relay id>/<index>/<request hash>` into the ledger id
/// (`<relay id>/<index>`) and the hash. The index is a number ([`is_index`]) or
/// `-`. The hash is 64 lower-case hex digits. Anything else is `None`: a value
/// is refused, never repaired.
fn split_ledger_entry(v: &str) -> Option<(String, String)> {
    let mut parts = v.split('/');
    let (relay, index, hash) = (parts.next()?, parts.next()?, parts.next()?);
    let index_ok = index == NO_ENTRY || is_index(index);
    let hash_ok = hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (parts.next().is_none() && is_id(relay) && index_ok && hash_ok).then(|| (format!("{relay}/{index}"), hash.to_string()))
}

/// Whether `v` is the id of a ledger entry a write can have: `<relay id>/<index>`.
fn is_ledger_id(v: &str) -> bool {
    v.split_once('/').is_some_and(|(relay, index)| is_id(relay) && is_index(index))
}

/// Why the legacy door refuses a write over a deleted record that a verified caller
/// wrote or deleted. Without this the write would make the record active again
/// with its delete marks still on it: served, and no longer deletable.
const LEGACY_OVER_TOMBSTONE: &str =
    "this text is deleted, and a verified caller wrote it or deleted it: only a verified caller can store it again";

/// Record on `meta` where a write of new text comes from: the verified
/// caller's stamp ([`provenance`]), or, through the legacy door, whether the
/// record it lands on carries a verified `source` that must be kept. A legacy
/// write that lands on a verified tombstone is refused, and nothing is written.
async fn set_origin(
    meta: &mut store::WriteMeta,
    conn: &spin_sdk::redis::Connection,
    caller: Option<&Caller>,
    own_key: &str,
    priors: &[String],
) -> Result<(), String> {
    meta.caller = provenance(conn, caller, own_key, priors).await?;
    if caller.is_none() {
        let (keep, seen) = legacy_write_check(conn, own_key).await?;
        meta.keep_source = keep;
        meta.legacy_seen = Some(seen);
    }
    Ok(())
}

/// The rule for a legacy-door write that lands on `own_key`, a record or an
/// episode. An error when the write is refused ([`LEGACY_OVER_TOMBSTONE`]).
/// Otherwise: whether the stored `source` must be kept (a record's question; an
/// episode has no `source` to keep), and the fields this was decided on, which
/// the write carries so that it is made only if they are unchanged (F-148).
async fn legacy_write_check(
    conn: &spin_sdk::redis::Connection,
    own_key: &str,
) -> Result<(bool, store::LegacySeen), String> {
    let (rule, seen) = store::legacy_write(conn, own_key).await.map_err(|e| e.to_string())?;
    match rule {
        store::LegacyWrite::Plain => Ok((false, seen)),
        store::LegacyWrite::KeepSource => Ok((true, seen)),
        store::LegacyWrite::Refused => Err(LEGACY_OVER_TOMBSTONE.to_string()),
    }
}

/// The provenance of a write of new text. `own_key` is the key the new record
/// will have; `priors` are the live versions a keyed update replaces. `None`
/// without a verified caller: the store then marks the write unverified.
///
/// The authors are read here and written later by the caller of this function,
/// with no lock between. Two first writes of one text racing each other can
/// both read "no record", and the later write then names itself as the author.
/// Both are verified callers and both calls are in the ledger, so the stamp is
/// never a forged one; it can only name the second of two honest writers.
async fn provenance(
    conn: &spin_sdk::redis::Connection,
    caller: Option<&Caller>,
    own_key: &str,
    priors: &[String],
) -> Result<Option<store::Provenance>, String> {
    let Some(c) = caller else { return Ok(None) };
    let own = store::stored_authors(conn, own_key).await.map_err(|e| e.to_string())?;
    let mut prior = None;
    for key in priors.iter().filter(|k| k.as_str() != own_key) {
        prior = store::stored_authors(conn, key).await.map_err(|e| e.to_string())?;
        if prior.is_some() {
            break;
        }
    }
    let authors = store::authors(own.as_ref(), prior.as_ref(), &c.id);
    Ok(Some(store::Provenance {
        written_by: authors.written_by,
        first_written_by: authors.first_written_by,
        ..c.stamp()
    }))
}

/// The record a write tool changed: the key its reply carries as a value
/// ([`tool_record`]). Empty when the call changed no record (a delete of
/// nothing, a second delete, a rollback that rolled nothing back).
///
/// Neither the reply's text nor the call's arguments are read for this: both
/// hold words the caller chose, so a `key=` or a `run_id` there proves nothing.
fn audit_key(reply: &Value) -> String {
    record_key(reply).unwrap_or_default().to_string()
}

/// The key a tool reply carries as a value, if it changed a record.
fn record_key(reply: &Value) -> Option<&str> {
    reply.pointer("/structuredContent/key").and_then(Value::as_str)
}

/// The scope a write call's ledger row is kept under: its `scope` argument
/// when that is a real scope, the default one for the tool that has a default,
/// else `""`. `memory_by_ledger` answers by scope, so a call with `""` is
/// found by nobody.
fn call_scope(name: &str, args: &Value) -> &'static str {
    match args.get("scope") {
        Some(s) => serde_json::from_value::<ontology::Scope>(s.clone()).map(|s| s.as_str()).unwrap_or(""),
        None if DEFAULT_SCOPE_TOOLS.contains(&name) => knowledge::default_scope().as_str(),
        None => "",
    }
}

/// The tools whose arguments fall back to `knowledge::default_scope` when no
/// scope is given, so the audit entry names the scope the tool actually used.
const DEFAULT_SCOPE_TOOLS: &[&str] = &["artifact_index_put", "knowledge_route", "context_pack"];

/// The agent a use of `knowledge_route` or `context_pack` is counted under: a
/// verified caller is counted as itself, whatever agent the arguments name
/// (F-165), so the count cannot be moved onto another agent. Without a verified
/// caller (the legacy door) the claimed name stands, as it always did.
fn counted_as(claimed: &str, caller: Option<&Caller>) -> String {
    caller.map_or_else(|| claimed.to_string(), |c| c.id.clone())
}

/// Run one tool. A write by a verified caller is bracketed by its ledger row:
/// the entry is claimed before the tool runs (so one entry allows one call,
/// and a replayed call is refused before it changes anything), and the row is
/// closed with the outcome after. The audit entry follows a successful write.
async fn tools_call(params: Value, caller: Option<&Caller>, door: Door) -> Result<Value, Refusal> {
    let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or(json!({}));
    // The relay's door always has a caller (`caller_from`); a request that
    // somehow has none must not run as an unverified one.
    if door == Door::Relay && caller.is_none() {
        return Err("a relay request has no verified caller".to_string().into());
    }
    let Some(c) = caller.filter(|_| WRITE_TOOLS.contains(&name)) else {
        return Ok(run_tool(name, args, caller).await?);
    };
    if !c.has_ledger_entry() {
        return Err(Refusal {
            message: format!("{name} changes stored state, so the call needs a ledger entry"),
            code: Some(CODE_CLASS_MISMATCH),
        });
    }
    let scope = call_scope(name, &args);
    let conn = redis_conn().await?;
    let call = store::LedgerEntry {
        tool: name.to_string(),
        by: c.id.clone(),
        request_hash: c.request_hash.clone(),
        scope: scope.to_string(),
        squire: c.squire.clone(),
        ..Default::default()
    };
    if !store::claim_ledger_entry(&conn, &c.ledger_id, &call).await.map_err(|e| e.to_string())? {
        return Err(Refusal {
            message: format!("ledger entry {} was already used; a ledger entry allows one call", c.ledger_id),
            code: Some(CODE_LEDGER_REUSED),
        });
    }
    let reply = match run_tool(name, args.clone(), caller).await {
        Ok(reply) => reply,
        Err(e) => {
            return Err(match store::close_ledger_entry(&conn, &c.ledger_id, "error", "", now_secs()).await {
                Ok(()) => e,
                Err(close) => format!("{e} (and its ledger entry could not be closed: {close})"),
            }
            .into());
        }
    };
    let (key, ts) = (audit_key(&reply), now_secs().to_string());
    store::close_ledger_entry(&conn, &c.ledger_id, "done", &key, now_secs())
        .await
        .map_err(|e| applied_unrecorded(format!("the write was applied, but its ledger entry could not be closed: {e}")))?;
    store::audit(
        &conn,
        scope,
        &[("action", name), ("by", &c.id), ("ledger_id", &c.ledger_id), ("request_hash", &c.request_hash), ("key", &key), ("ts", &ts)],
    )
    .await
    .map_err(|e| applied_unrecorded(format!("the write was applied, but its audit entry failed: {e}")))?;
    Ok(reply)
}

fn applied_unrecorded(message: String) -> Refusal {
    Refusal { message, code: Some(CODE_EFFECT_APPLIED) }
}

async fn run_tool(name: &str, args: Value, caller: Option<&Caller>) -> Result<Value, String> {
    match name {
        "memory_remember" => {
            // serde IS the schema gate: malformed payloads rejected here.
            let a: RememberArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?; // write-discipline gate
            let vec = embedder_from_vars().await?.embed(&doc_text(&a.text).await).await.map_err(|e| e.to_string())?;
            let conn = redis_conn().await?;
            store::ensure_index(&conn, vec.len()).await;
            // CU2 (ADR 0017): normalize subject/relation ONCE and store the
            // canonical form, so the stored TAG and the ledger key can never
            // disagree. `None` ⇒ absent or normalizes to empty ⇒ un-keyed.
            let norm_subject = a.subject.as_deref().map(store::normalize).filter(|s| !s.is_empty());
            let norm_relation = a.relation.as_deref().map(store::normalize).filter(|s| !s.is_empty());
            // Resolve QW2 write-path defaults + optional provenance/keying fields.
            let mut meta = store::WriteMeta {
                source_ref: a.source_ref.clone(),
                commit_sha: a.commit_sha.clone(),
                repo: a.repo.clone(),
                paths: a.paths.as_ref().map(|v| v.join("|")),
                confidence: a.confidence.unwrap_or(1.0),
                transformation: a.transformation.clone().unwrap_or_else(|| "verbatim".into()),
                supersedes: a.supersedes.clone(),
                subject: norm_subject.clone(),
                relation: norm_relation.clone(),
                entities: a.entities.as_ref().map(|v| v.join("|")),
                derived_from: a.derived_from.as_ref().map(|v| v.join("|")),
                route: a.route.clone(),
                rationale: a.rationale.clone().filter(|s| !s.trim().is_empty()),
                root_cause: a.root_cause.clone().filter(|s| !s.trim().is_empty()),
                caller: None, // set below (set_origin), once the records this write replaces are known
                keep_source: false,
                legacy_seen: None, // set below (set_origin), for a legacy-door write
            };
            let scope = a.scope.as_str();
            let etype = a.entity_type.as_str();
            let exempt = a.entity_type.decay_exempt();
            let now = now_secs();
            let src = a.source.as_deref().unwrap_or("");

            // CU2 keyed write: a `current_state` (or, per ADR 0019, a
            // `project_state`) write carrying BOTH subject and relation is a
            // "supersede-by-key" intent (implicit trigger, PM decision).
            // Auto-supersession is confined to those two types (§Scope & safety);
            // every other case is a plain create. A park lands on the reserved key
            // `(project:<scope>, checkpoint)`, so the prior checkpoint is superseded.
            let keyed = matches!(
                a.entity_type,
                ontology::EntityType::CurrentState | ontology::EntityType::ProjectState
            ) && norm_subject.is_some()
                && norm_relation.is_some();

            if keyed {
                let ns = norm_subject.as_deref().unwrap();
                let nr = norm_relation.as_deref().unwrap();
                // Step 2: prior live record(s) for the key.
                let priors = store::find_live_keyed(&conn, scope, ns, nr)
                    .await
                    .map_err(|e| e.to_string())?;
                set_origin(&mut meta, &conn, caller, &store::key_for(scope, etype, &a.text), &priors).await?;
                // Step 3: Invariant carve-out — fail closed BEFORE any mutation.
                // If any prior live record for the key is an **Invariant**, REFUSE
                // the auto-stamp and quarantine the proposed fact instead.
                //
                // ADR 0019: the predicate keys on `entity_type == "invariant"`, NOT
                // `decay_exempt`. `ProjectState` is ALSO decay-exempt, so the old
                // `decay_exempt` form would wrongly quarantine every park after the
                // first. The carve-out's intent is "never auto-supersede a
                // load-bearing Invariant"; the type predicate preserves that exactly
                // (today Invariants are the only decay-exempt keyed prior, so this is
                // behavior-identical for CU2) while letting a prior ProjectState be
                // superseded normally. Invariant protection is NOT weakened.
                // W-10 H3: fail closed. A fetch error must not read as "not an
                // Invariant" (that let the supersession through); propagate it.
                let mut recs = Vec::new();
                for pkey in &priors {
                    recs.push(store::fetch_record(&conn, pkey).await.map(|r| r.entity_type).map_err(|e| e.to_string()));
                }
                let invariant_prior = first_invariant(&priors, recs)?;
                if let Some(inv_key) = invariant_prior {
                    let cand = store::remember_candidate(&conn, scope, etype, exempt, now, &a.text, src, &meta, &vec)
                        .await
                        .map_err(|e| e.to_string())?;
                    return Ok(tool_record(
                        format!(
                            "review required — supersession of Invariant {inv_key} needs human review; \
                             new record stored as a candidate (kind=candidate, hidden from default recall) \
                             and the prior Invariant left live. scope={scope} key={cand}"
                        ),
                        &cand,
                    ));
                }
                // Step 4: atomic stamp(priors) + write(new).
                let key = store::stamp_and_write(&conn, scope, etype, exempt, now, &a.text, src, &meta, &vec, &priors)
                    .await
                    .map_err(|e| e.to_string())?;
                let stamped = priors.iter().filter(|k| *k != &key).count();
                return Ok(tool_record(
                    format!(
                        "stored — scope={scope} type={etype} key={key} decay_exempt={exempt} \
                         keyed=({ns}|{nr}) superseded={stamped}"
                    ),
                    &key,
                ));
            }

            set_origin(&mut meta, &conn, caller, &store::key_for(scope, etype, &a.text), &[]).await?;
            let key = store::remember(&conn, scope, etype, exempt, now, &a.text, src, &meta, &vec)
                .await
                .map_err(|e| e.to_string())?;
            Ok(tool_record(format!("stored — scope={scope} type={etype} key={key} decay_exempt={exempt}"), &key))
        }
        "memory_recall" => {
            let a: RecallArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            if !a.scope.is_enabled() {
                return Err(format!("scope '{}' is disabled", a.scope.as_str()));
            }
            // Query-side task prompt (EmbeddingGemma's own retrieval prompt):
            // applied to RECALL queries only — stored vectors are untouched (no
            // re-embed) and memory_nn (doc↔doc dedup) stays symmetric.
            // Measured 2026-11-01: KNN MRR 0.802 → 0.855 (EMBEDDING-EVAL.md).
            let qtext = format!("{}{}", query_prefix().await, a.query);
            let qvec = embedder_from_vars().await?.embed(&qtext).await.map_err(|e| e.to_string())?;
            let conn = redis_conn().await?;
            store::ensure_index(&conn, qvec.len()).await;
            let pool = clamp_limit(a.limit).min(RECALL_MAX) * 4; // candidate pool per lane
            // CU2 election mode: as_of (time-travel) > include_history > default (live).
            let mode = if let Some(t) = a.as_of {
                Election::AsOf(t)
            } else if a.include_history {
                Election::History
            } else {
                Election::Live
            };
            // Curated recall excludes the episodic + candidate lanes unless asked,
            // and (default only) filters to the live version via `@active:{1}`
            // (CU2). History / as_of drop the live filter to see the whole timeline.
            let filter = recall_filter(a.include_episodes, mode);
            let knn = store::knn_keys(&conn, a.scope.as_str(), &filter, &qvec, pool)
                .await
                .map_err(|e| e.to_string())?;
            let rp = RankingParams::from_override(a.ranking.as_ref());
            let terms = if rp.stopwords { sanitize_terms_nostop(&a.query) } else { sanitize_terms(&a.query) };
            let txt = if terms.is_empty() {
                Vec::new()
            } else {
                // Fail closed: a store error on the text lane aborts the recall
                // rather than returning a knn-only answer as if it were whole.
                fail_closed(store::text_keys(&conn, a.scope.as_str(), &filter, &terms, pool).await, "recall text lane")?
            };
            // Fuse (RRF), fetch, THEN elect the live version per ledger key (CU2
            // fuse-stage election — deterministic, before the decay-weight sort),
            // THEN decay-weight (Invariants exempt).
            let fused = rrf_weighted(&[(knn, rp.knn_weight), (txt, rp.text_weight)], rp.rrf_k);
            let mut items: Vec<(f64, store::Record)> = Vec::new();
            for (key, base) in fused.into_iter().take(pool) {
                // Fail closed: a store error on a fused hit aborts the recall
                // rather than silently dropping the record (W-10 K10-3 sibling).
                let rec = store::fetch_record(&conn, &key)
                    .await
                    .map_err(|e| format!("recall fetch failed for {key}: {e}"))?;
                items.push((base, rec));
            }
            let elected = elect(a.scope.as_str(), items, mode);
            let now = now_secs();
            let mut scored: Vec<(f64, store::Record, Option<String>)> = Vec::new();
            for (base, rec, note) in elected {
                let w = rp.decay(rec.created_at, now, rec.decay_exempt);
                let cw = rp.confidence_factor(rec.confidence);
                scored.push((base * w * cw, rec, note));
            }
            scored.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap_or(std::cmp::Ordering::Equal));
            scored.truncate(clamp_limit(a.limit).min(RECALL_MAX));
            if scored.is_empty() {
                return Ok(tool_text(format!("no memories found in scope={}", a.scope.as_str())));
            }
            let body = scored
                .iter()
                .map(|(s, r, note)| {
                    let line = render_recall_line(r, *s, a.include_keys);
                    match note {
                        // Annotate a superseded member (never silently drop it) in
                        // the `[key=]` channel — the `(superseded_by …)` suffix sits
                        // OUTSIDE the brackets so the CU1 parser's [key=…] token is
                        // unaffected. Only appears under include_history / as_of.
                        Some(sk) => format!("{line} (superseded_by {sk})"),
                        None => line,
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            let body = if body.chars().count() > RECALL_BODY_CHARS {
                let cut: String = body.chars().take(RECALL_BODY_CHARS).collect();
                format!("{cut}…(truncated at {RECALL_BODY_CHARS} chars; lower limit or narrow the query)")
            } else {
                body
            };
            Ok(tool_text(format!("{} memor(ies) in scope={}:\n{}", scored.len(), a.scope.as_str(), body)))
        }
        "memory_ingest_episode" => {
            let a: EpisodeArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            if !a.scope.is_enabled() {
                return Err(format!("scope '{}' is disabled", a.scope.as_str()));
            }
            a.validate()?;
            if a.text.trim().is_empty() {
                return Err("episode text empty".into());
            }
            let vec = embedder_from_vars().await?.embed(&doc_text(&a.text).await).await.map_err(|e| e.to_string())?;
            let conn = redis_conn().await?;
            store::ensure_index(&conn, vec.len()).await;
            let own_key = store::episode_key_for(a.scope.as_str(), &a.session_id, &a.text);
            let who = provenance(&conn, caller, &own_key, &[]).await?;
            // The same rule as for a record: no legacy write over a verified tombstone,
            // and the write is made only if the episode is as the door saw it.
            // (`who` is empty exactly when there is no verified caller.)
            let seen;
            let writer = match &who {
                Some(w) => store::EpisodeWriter::Verified(w),
                None => {
                    seen = legacy_write_check(&conn, &own_key).await?.1;
                    store::EpisodeWriter::Legacy(&seen)
                }
            };
            let key = store::ingest_episode(&conn, a.scope.as_str(), &a.session_id, a.created_at, &a.text, &vec, writer)
                .await
                .map_err(|e| e.to_string())?;
            Ok(tool_record(format!("episode stored — scope={} session={} key={}", a.scope.as_str(), a.session_id, key), &key))
        }
        "memory_delete" => {
            let a: DeleteArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            if !a.scope.is_enabled() {
                return Err(format!("scope '{}' is disabled", a.scope.as_str()));
            }
            // Scope-isolation guard: the key MUST carry this scope's prefix, so a
            // caller can never delete across scopes (esp. hard-isolated project-b).
            if !delete_key_ok(a.scope.as_str(), &a.key) {
                return Err(format!("key '{}' is not a '{}' record or episode key", a.key, a.scope.as_str()));
            }
            let conn = redis_conn().await?;
            let rec = store::fetch_record(&conn, &a.key).await.map_err(|e| e.to_string())?;
            if rec.text.is_empty() && rec.created_at == 0 {
                return Ok(tool_text(format!(
                    "no memory found for key={} in scope={}",
                    a.key, a.scope.as_str()
                )));
            }
            let snippet: String = rec.text.chars().take(80).collect();
            // A verified caller's delete is a tombstone: nothing is removed.
            if let Some(who) = caller.map(Caller::stamp) {
                let done = store::tombstone(&conn, &a.key, &who, now_secs()).await.map_err(|e| e.to_string())?;
                let text = tombstone_reply(done, a.scope.as_str(), &a.key, &format!("by={} ", who.updated_by), "kept as a tombstone", &snippet);
                // A second delete changed nothing, so its reply names no changed record.
                return Ok(if done { tool_record(text, &a.key) } else { tool_text(text) });
            }
            // The legacy door may not erase what a verified caller wrote or deleted:
            // such a record becomes a tombstone too, deleted by nobody verified, and a
            // tombstone stays one.
            if store::has_ledger_entry(&conn, &a.key).await.map_err(|e| e.to_string())? {
                let nobody = store::Provenance { updated_by: store::UNVERIFIED.to_string(), ..Default::default() };
                let done = store::tombstone(&conn, &a.key, &nobody, now_secs()).await.map_err(|e| e.to_string())?;
                let text = tombstone_reply(done, a.scope.as_str(), &a.key, "", "kept as a tombstone: a verified caller wrote or deleted it", &snippet);
                return Ok(if done { tool_record(text, &a.key) } else { tool_text(text) });
            }
            store::delete(&conn, &a.key).await.map_err(|e| e.to_string())?;
            Ok(tool_record(
                format!("deleted — scope={} type={} key={} text=\"{}\"", a.scope.as_str(), rec.entity_type, a.key, snippet),
                &a.key,
            ))
        }
        "memory_session_brief" => {
            let a: SessionBriefArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            if !a.scope.is_enabled() {
                return Err(format!("scope '{}' is disabled", a.scope.as_str()));
            }
            let budget = clamp_budget(a.token_budget);
            // ADR 0016 (TAG-only, no-embed): this handler constructs NO Embedder
            // and issues NO KNN/embed call. It touches only Redis via one pure
            // TAG/NUMERIC FT.SEARCH partition query per BRIEF_PARTITIONS entry.
            let conn = redis_conn().await?;
            // Fetch each partition in BRIEF_PARTITIONS order (the ORDERING SEAM);
            // the brief's section order is exactly this list's order.
            let mut sections: Vec<(&str, &str, Vec<store::Record>)> =
                Vec::with_capacity(BRIEF_PARTITIONS.len());
            for &(heading, entity_type, cap) in BRIEF_PARTITIONS {
                let recs = brief_fetch(&conn, a.scope.as_str(), entity_type, cap).await?;
                sections.push((heading, entity_type, recs));
            }
            Ok(tool_text(assemble_brief(a.scope.as_str(), &sections, budget)))
        }
        "memory_stats" => {
            let a: StatsArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?;
            // ADR 0016 no-embed: constructs NO Embedder; pure TAG/NUMERIC counts.
            let conn = redis_conn().await?;
            let scope = a.scope.as_str();
            let mut lines = vec![format!("stats scope={scope}:")];
            for kind in ["episodic", "curated", "candidate"] {
                let s = store::lane_stats(&conn, scope, kind).await.map_err(|e| e.to_string())?;
                let ext = match (s.oldest, s.newest) {
                    (Some(o), Some(n)) => format!(" oldest={o} newest={n}"),
                    _ => String::new(),
                };
                lines.push(format!("  {kind}: count={}{ext}", s.count));
            }
            // AUTOLEARN observability: candidate resolutions + audit stream length.
            let mut res = Vec::new();
            for r in ["open", "promoted", "rejected", "duplicate", "rolled_back"] {
                let n = store::count_query(&conn, &store::candidates_query(scope, r)).await.unwrap_or(-1);
                res.push(format!("{r}={n}"));
            }
            lines.push(format!("  candidates: {}", res.join(" ")));
            lines.push(format!("  audit_events: {}", store::audit_len(&conn, scope).await));
            // Requests by the door they came through, for every scope together
            // (`count_call`). The same three numbers travel as values.
            let counted = store::door_calls(&conn, &[CALLS_LEGACY, CALLS_RELAY, CALLS_REFUSED]).await.map_err(|e| e.to_string())?;
            let (calls, since): (Vec<i64>, Vec<Option<i64>>) = counted.into_iter().unzip();
            lines.push(format!("  calls (all scopes): legacy={} relay={} refused={}", calls[0], calls[1], calls[2]));
            lines.push(calls_since_line(&since));
            // F-021: what the refused number does not show.
            lines.push("  (refused counts requests turned away at the door; it shows no sender and no reason, and a count missed while Redis was down is not in it)".into());
            let mut reply = tool_text(lines.join("\n"));
            reply["structuredContent"] = json!({
                "calls": { "legacy": calls[0], "relay": calls[1], "refused": calls[2] },
                "calls_since": { "legacy": since[0], "relay": since[1], "refused": since[2] },
            });
            Ok(reply)
        }
        "memory_episodes_since" => {
            let a: EpisodesSinceArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            // Rejects scope=project-b BEFORE any query runs (source exclusion).
            a.validate()?;
            // ADR 0016 no-embed: deterministic time-sorted enumeration.
            let conn = redis_conn().await?;
            let eps = store::episodes_since(&conn, a.scope.as_str(), a.since, clamp_limit(a.limit))
                .await
                .map_err(|e| e.to_string())?;
            if eps.is_empty() {
                return Ok(tool_text(format!(
                    "no episodes in scope={} since {}",
                    a.scope.as_str(), a.since
                )));
            }
            if a.include_text {
                // JSON lines (text may contain newlines/tabs): one object per episode.
                let texts = store::episode_texts(&conn, &eps).await.map_err(|e| e.to_string())?;
                let body = eps
                    .iter()
                    .zip(texts.iter())
                    .map(|(e, t)| json!({"created_at": e.created_at, "session_id": e.session_id, "key": e.key, "text": t}).to_string())
                    .collect::<Vec<_>>()
                    .join("\n");
                return Ok(tool_text(format!(
                    "{} episode(s) in scope={} since {} (JSON lines, ASC):\n{}",
                    eps.len(), a.scope.as_str(), a.since, body
                )));
            }
            let body = eps
                .iter()
                .map(|e| format!("{}\t{}\t[key={}]", e.created_at, e.session_id, e.key))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(tool_text(format!(
                "{} episode(s) in scope={} since {} (created_at\tsession_id\t[key], ASC):\n{}",
                eps.len(), a.scope.as_str(), a.since, body
            )))
        }
        "memory_nn" => {
            let a: NnArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?;
            let qvec = embedder_from_vars().await?.embed(&doc_text(&a.text).await).await.map_err(|e| e.to_string())?;
            let conn = redis_conn().await?;
            store::ensure_index(&conn, qvec.len()).await;
            // Curated lane only (exclude episodic+candidate, live versions) — the
            // dedup baseline is what recall would actually serve.
            let filter = if a.lane == "candidate" {
                store::open_candidate_filter().to_string()
            } else {
                recall_filter(false, Election::Live)
            };
            let neighbors = store::knn_scored(&conn, a.scope.as_str(), &filter, &qvec, clamp_limit(a.k))
                .await
                .map_err(|e| e.to_string())?;
            if neighbors.is_empty() {
                return Ok(tool_text(format!(
                    "no curated neighbours in scope={}",
                    a.scope.as_str()
                )));
            }
            let body = neighbors
                .iter()
                .map(|n| format!(
                    "cosine_distance={:.6} [{}] {} [key={}]",
                    n.cosine_distance, n.entity_type, n.text, n.key
                ))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(tool_text(format!(
                "{} {} neighbour(s) in scope={} (raw cosine_distance, nearest first):\n{}",
                neighbors.len(), a.lane, a.scope.as_str(), body
            )))
        }
        "memory_distill_candidate" => {
            let a: DistillCandidateArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?; // evidence-or-drop, lineage, project-b, route all gated here
            let vec = embedder_from_vars().await?.embed(&doc_text(&a.text).await).await.map_err(|e| e.to_string())?;
            let conn = redis_conn().await?;
            store::ensure_index(&conn, vec.len()).await;
            // Normalize the CU2 key halves (only meaningful for a keyed update),
            // exactly as memory_remember does — the stored TAG and the ledger key
            // can never disagree.
            let norm_subject = a.subject.as_deref().map(store::normalize).filter(|s| !s.is_empty());
            let norm_relation = a.relation.as_deref().map(store::normalize).filter(|s| !s.is_empty());
            let mut meta = store::WriteMeta {
                // The verbatim evidence span rides in source_ref for human review.
                source_ref: Some(format!("evidence: {}", a.evidence)),
                confidence: a.confidence,
                transformation: a.transformation.clone().unwrap_or_else(|| "distilled".into()),
                supersedes: a.supersedes.clone(),
                subject: norm_subject,
                relation: norm_relation,
                entities: a.entities.as_ref().map(|v| v.join("|")),
                derived_from: Some(a.derived_from.join("|")),
                route: Some(a.route.clone()),
                rationale: a.rationale.clone().filter(|s| !s.trim().is_empty()),
                root_cause: a.root_cause.clone().filter(|s| !s.trim().is_empty()),
                ..Default::default()
            };
            let scope = a.scope.as_str();
            let etype = a.entity_type.as_str();
            let exempt = a.entity_type.decay_exempt();
            let now = now_secs();
            set_origin(&mut meta, &conn, caller, &store::key_for(scope, etype, &a.text), &[]).await?;
            // ALWAYS the candidate lane (kind=candidate). Promotion is a separate,
            // gated, audited call (memory_promote, ADR 0020) — never implicit here.
            let key = store::remember_candidate(&conn, scope, etype, exempt, now, &a.text, "distiller", &meta, &vec)
                .await
                .map_err(|e| e.to_string())?;
            Ok(tool_record(
                format!(
                    "candidate queued — scope={scope} type={etype} route={} key={key} \
                     derived_from={} (kind=candidate; hidden from default recall and the brief; promotion only via the gated memory_promote, ADR 0020)",
                    a.route, a.derived_from.join("|")
                ),
                &key,
            ))
        }
        "memory_candidates" => {
            let a: CandidatesArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?;
            let conn = redis_conn().await?; // no-embed
            let rows = store::list_candidates(&conn, a.scope.as_str(), &a.resolution, a.limit.clamp(1, 500))
                .await
                .map_err(|e| e.to_string())?;
            let body = rows
                .iter()
                .map(|(k, fields)| {
                    let mut m = serde_json::Map::new();
                    m.insert("key".into(), json!(k));
                    for (f, v) in fields {
                        m.insert(f.clone(), json!(v));
                    }
                    Value::Object(m).to_string()
                })
                .collect::<Vec<_>>()
                .join("\n");
            Ok(tool_text(format!(
                "{} candidate(s) in scope={} resolution={} (JSON lines, created_at ASC):\n{}",
                rows.len(), a.scope.as_str(), a.resolution, body
            )))
        }
        "memory_promote" => {
            let a: PromoteArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?;
            let conn = redis_conn().await?; // no-embed: the candidate's vector is reused
            store::ensure_index(&conn, index_dim().await).await;
            let merge = a.merge_derived_from.clone().unwrap_or_default();
            let who = caller.map(Caller::stamp);
            let out = store::promote(&conn, a.scope.as_str(), &a.key, &a.run_id, &a.gate, &merge, now_secs(), who.as_ref())
                .await
                .map_err(|e| e.to_string())?;
            Ok(tool_record(
                format!("promoted — scope={} key={} run={} superseded={}", a.scope.as_str(), a.key, a.run_id, out.superseded.join("|")),
                &a.key,
            ))
        }
        "memory_resolve_candidate" => {
            let a: ResolveArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?;
            let conn = redis_conn().await?;
            store::ensure_index(&conn, index_dim().await).await;
            let who = caller.map(Caller::stamp);
            store::resolve_candidate(&conn, a.scope.as_str(), &a.key, &a.run_id, &a.resolution, &a.reason, a.duplicate_of.as_deref(), now_secs(), who.as_ref())
                .await
                .map_err(|e| e.to_string())?;
            Ok(tool_record(format!("resolved — scope={} key={} resolution={}", a.scope.as_str(), a.key, a.resolution), &a.key))
        }
        "memory_rollback_promotion" => {
            let a: RollbackArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?;
            let conn = redis_conn().await?;
            store::ensure_index(&conn, index_dim().await).await;
            let who = caller.map(Caller::stamp);
            let rep = store::rollback(&conn, a.scope.as_str(), a.key.as_deref(), a.run_id.as_deref(), &a.reason, now_secs(), who.as_ref())
                .await
                .map_err(|e| e.to_string())?;
            let skipped = rep.skipped.iter().map(|(k, w)| format!("{k} ({w})")).collect::<Vec<_>>().join("; ");
            let text = format!(
                "rolled back {} promotion(s) in scope={}: {} | restored {} superseded record(s): {} | skipped: {}",
                rep.rolled_back.len(), a.scope.as_str(), rep.rolled_back.join("|"),
                rep.restored.len(), rep.restored.join("|"), if skipped.is_empty() { "none".into() } else { skipped }
            );
            // What changed: the one record, when it was rolled back; or the
            // run, as `run:<run_id>`, when at least one of its records was. A
            // rollback that changed nothing names nothing.
            Ok(match (a.key.as_deref(), a.run_id.as_deref()) {
                (Some(key), _) if rep.rolled_back.iter().any(|r| r == key) => tool_record(text, key),
                (None, Some(run)) if !rep.rolled_back.is_empty() => tool_record(text, &format!("run:{run}")),
                _ => tool_text(text),
            })
        }
        "memory_by_ledger" => {
            let a: ByLedgerArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?;
            let scope = a.scope.as_str();
            match a.query()? {
                ontology::LedgerQuery::Entry(ledger_id) => {
                    if !is_ledger_id(&ledger_id) {
                        return Err("ledger_id must be '<relay id>/<index>'".into());
                    }
                    let conn = redis_conn().await?; // no-embed
                    match ledger_report(&conn, scope, &ledger_id).await? {
                        Some(report) => Ok(tool_text(report.to_string())),
                        None => Ok(tool_text(format!("no call in scope={scope} used ledger entry {ledger_id}"))),
                    }
                }
                ontology::LedgerQuery::Window(since, until) => {
                    let until = until.unwrap_or_else(now_secs);
                    let conn = redis_conn().await?; // no-embed
                    // One id past the limit shows whether the window holds more.
                    let mut ids = store::ledger_ids_between(&conn, scope, since, until, LEDGER_WINDOW_LIMIT + 1)
                        .await
                        .map_err(|e| e.to_string())?;
                    let more = ids.len() > LEDGER_WINDOW_LIMIT;
                    ids.truncate(LEDGER_WINDOW_LIMIT);
                    let mut entries = Vec::new();
                    for id in &ids {
                        entries.extend(ledger_report(&conn, scope, id).await?);
                    }
                    Ok(tool_text(json!({"scope": scope, "since": since, "until": until, "more": more, "entries": entries}).to_string()))
                }
            }
        }
        "artifact_index_put" => {
            let mut a: knowledge::ArtifactPutArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            // The list is read only for the one case it decides (F-069).
            let shared_by = if caller.is_some() && a.agent == knowledge::SHARED { index_shared_by().await? } else { Vec::new() };
            a.agent = put_agent(&a.agent, caller, &shared_by)?;
            a.normalize();
            a.validate()?;
            let conn = redis_conn().await?;
            knowledge::ensure_art_index(&conn).await;
            let who = caller.map(Caller::stamp);
            let r = knowledge::put(&conn, &a, who.as_ref(), now_secs()).await?;
            knowledge::log_use(&conn, &a.agent, "index_put", r, now_secs()).await;
            let (key, text) = (a.key(), format!("artifact {r} key={} path={}", a.key(), a.path));
            Ok(if r == "unchanged" { tool_text(text) } else { tool_record(text, &key) })
        }
        "artifact_search" => {
            let a: knowledge::ArtifactSearchArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?;
            let conn = redis_conn().await?;
            knowledge::ensure_art_index(&conn).await;
            let terms = sanitize_terms(&a.query);
            let q = knowledge::art_query(a.scope.as_str(), a.agent.as_deref(), a.exclude_agent.as_deref(), &a.tags, a.kind.as_deref(), a.include_superseded, &terms);
            let hits = knowledge::search(&conn, &q, terms.is_empty(), a.limit).await?;
            if hits.is_empty() {
                return Ok(tool_text(format!("no artifacts found in scope={}", a.scope.as_str())));
            }
            let body = hits.iter().map(knowledge::render_artifact).collect::<Vec<_>>().join("\n");
            Ok(tool_text(format!("{} artifact(s) in scope={} (index only: Read the path for detail):\n{body}", hits.len(), a.scope.as_str())))
        }
        "knowledge_route" => {
            let a: knowledge::RouteArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?;
            let agent = counted_as(a.agent.as_deref().unwrap_or("unknown"), caller);
            let terms = sanitize_terms(&a.query);
            let (rules, txt) = knowledge::render_route(a.scope.as_str(), a.agent.as_deref().unwrap_or("<you>"), &a.query, &terms);
            // Logging never blocks routing: with Redis down the route still returns.
            // That holds at the legacy door only. At the relay's door this call is a
            // write (F-165), so its ledger entry is claimed in Redis before this arm
            // runs, and with Redis down a verified route call fails there: an outage,
            // not a new fault.
            if let Ok(conn) = redis_conn().await {
                knowledge::log_use(&conn, &agent, "route", &rules.join(","), now_secs()).await;
            }
            Ok(tool_text(txt))
        }
        "context_pack" => {
            let a: knowledge::PackArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?;
            let scope = a.scope.as_str();
            let conn = redis_conn().await?;
            let (mem, note) = pack_recall(&conn, scope, &a.task, 6).await?;
            knowledge::ensure_art_index(&conn).await;
            let terms = sanitize_terms(&a.task);
            let q = knowledge::art_query(scope, None, Some(&a.agent), &[], None, false, &terms);
            let arts = fail_closed(knowledge::search(&conn, &q, terms.is_empty(), 6).await, "context_pack artifact lane")?;
            let art_lines: Vec<String> = arts.iter().map(knowledge::render_artifact).collect();
            let bus = if serves_bus_lane(caller, &a.agent) {
                match bus_pack(&a.agent).await {
                    Ok(lines) => knowledge::BusLane::Lines(lines),
                    Err(why) => knowledge::BusLane::Down(why),
                }
            } else {
                knowledge::BusLane::Withheld
            };
            let what = match &bus {
                knowledge::BusLane::Lines(_) => "pack",
                knowledge::BusLane::Down(_) => "pack_bus_down",
                knowledge::BusLane::Withheld => "pack_bus_withheld",
            };
            knowledge::log_use(&conn, &counted_as(&a.agent, caller), what, "", now_secs()).await;
            Ok(tool_text(knowledge::assemble_pack(&a.agent, &a.task, a.budget(), &mem, &note, &art_lines, bus)))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

/// The answer to a `memory_delete` that made, or found, a tombstone. `who` is
/// `"by=<id> "` or empty. F-065: only the delete that made the tombstone shows
/// the start of the text it hid; a later one says "already deleted" and shows
/// none, so a tombstone's text is never served again.
fn tombstone_reply(done: bool, scope: &str, key: &str, who: &str, how: &str, snippet: &str) -> String {
    if done {
        format!("deleted — scope={scope} key={key} {who}({how}; was: {snippet})")
    } else {
        format!("already deleted — scope={scope} key={key} {who}({how})")
    }
}

/// The agent an `artifact_index_put` writes its row under. A verified caller
/// indexes under its own name and no other: an empty `claimed` becomes the
/// caller, any other name is refused. The row's key holds this name, so the
/// ledger row of the call names a key the relay vouches for.
///
/// One exception (F-069): a verified caller named in the `index_shared_by`
/// setting (`shared_by`) may also put `shared`, and must say so: an empty
/// claim is still its own name. It may put no other agent's name. The list
/// is empty by default, so then no verified caller writes a shared row.
///
/// Without a verified caller (the legacy door) the claim stands as it always
/// did, and the row is marked [`store::UNVERIFIED`].
///
/// F-063: an index agent name is narrower than an identity
/// ([`knowledge::valid_agent`] against [`is_id`]): it is a TAG value and a path
/// segment, so it has no `.` or `_`, starts with a letter and is at most 32
/// long. A verified id outside that cannot index, and is told so here instead
/// of by the agent check's general message.
fn put_agent(claimed: &str, caller: Option<&Caller>, shared_by: &[String]) -> Result<String, String> {
    match caller {
        Some(c) if claimed == knowledge::SHARED && shared_by.contains(&c.id) => Ok(claimed.to_string()),
        Some(c) if !knowledge::valid_agent(&c.id) => Err(format!(
            "the verified caller {} cannot index: an index agent name must match [a-z][a-z0-9-]{{0,31}}, which is narrower than an identity",
            c.id
        )),
        Some(c) if claimed.is_empty() || claimed == c.id => Ok(c.id.clone()),
        Some(c) => Err(format!("agent must be the verified caller ({}): a caller indexes only under its own name", c.id)),
        None => Ok(claimed.to_string()),
    }
}

/// The verified ids that may index a row for `shared` ([`put_agent`]), from
/// the `index_shared_by` setting: ids separated by commas, spaces allowed
/// around them, a repeated id counting once. Each must be an index agent name
/// ([`knowledge::valid_agent`]), the same rule as for any caller that indexes
/// (F-063). Unset or empty is no one. A value that is not such a list is a
/// settings error, so a typo names no one by accident and is not repeated to
/// the caller.
async fn index_shared_by() -> Result<Vec<String>, String> {
    let read = optional_setting("index_shared_by", spin_sdk::variables::get("index_shared_by").await);
    read.and_then(|v| shared_writers(&v)).map_err(|detail| {
        eprintln!("memory settings error: {detail}");
        "server settings error".to_string()
    })
}

fn shared_writers(setting: &str) -> Result<Vec<String>, String> {
    if setting.trim().is_empty() {
        return Ok(Vec::new());
    }
    setting
        .split(',')
        .map(str::trim)
        .map(|id| if knowledge::valid_agent(id) { Ok(id.to_string()) } else { Err("index_shared_by must be index agent names separated by commas".to_string()) })
        .collect()
}

/// Whether `context_pack` may show `agent`'s open bus items: only to a caller
/// the relay verified as that agent. The legacy door verifies nobody, so it
/// never shows them.
fn serves_bus_lane(caller: Option<&Caller>, agent: &str) -> bool {
    caller.is_some_and(|c| c.id == agent)
}

/// The most ledger entries one `memory_by_ledger` window returns.
///
/// Limit of this version: a window has no cursor. When a reply says `more`,
/// the next window starts at the last entry's `claimed_at`, which is in whole
/// seconds, so it repeats that second's entries; more than this many entries
/// claimed in one second cannot all be read through a window (each is still
/// found by its ledger id).
const LEDGER_WINDOW_LIMIT: usize = 200;

/// What `memory_by_ledger` says about one ledger entry, or `None` when no call
/// in `scope` used it. An entry used in another scope is reported exactly as
/// an unused one, so the tool tells a caller nothing about other scopes.
async fn ledger_report(conn: &spin_sdk::redis::Connection, scope: &str, ledger_id: &str) -> Result<Option<Value>, String> {
    let entry = store::ledger_entry(conn, ledger_id).await.map_err(|e| e.to_string())?;
    let Some(e) = entry.filter(|e| e.scope == scope) else { return Ok(None) };
    // The status of the record the call acted on, when it names one of this
    // scope (a rollback of a whole run names the run instead).
    let record = if e.key.starts_with(&format!("mem:{scope}:")) {
        store::record_status(conn, &e.key).await.map_err(|e| e.to_string())?
    } else {
        ""
    };
    Ok(Some(json!({
        "ledger_id": ledger_id, "scope": scope, "state": e.state, "tool": e.tool, "by": e.by, "squire": e.squire,
        "request_hash": e.request_hash, "claimed_at": e.claimed_at.parse::<i64>().unwrap_or(0), "key": e.key, "record": record
    })))
}

/// context_pack's memory lane: the same hybrid recall as memory_recall (KNN +
/// BM25, RRF, live election, decay), but it DEGRADES: with the embedder down it
/// runs the text lane alone and says so. It degrades ONLY for the embedder: an
/// unconfigured one, or an `embed()` error (both give "text lane only"). A store
/// error on any lane or fetch fails closed instead of returning a
/// partial pack as if it were whole.
async fn pack_recall(conn: &spin_sdk::redis::Connection, scope: &str, task: &str, limit: usize) -> Result<(Vec<String>, String), String> {
    let pool = limit * 4;
    let mode = Election::Live;
    let filter = recall_filter(false, mode);
    let rp = RankingParams::default();
    let mut note = String::new();
    let knn = match embedder_from_vars().await {
        Ok(e) => match e.embed(&format!("{}{}", query_prefix().await, task)).await {
            Ok(v) => {
                store::ensure_index(conn, v.len()).await;
                fail_closed(store::knn_keys(conn, scope, &filter, &v, pool).await, "pack knn lane")?
            }
            Err(_) => {
                note = "text lane only: embedder unavailable".into();
                Vec::new()
            }
        },
        Err(_) => {
            note = "text lane only: embedder unconfigured".into();
            Vec::new()
        }
    };
    let terms = sanitize_terms(task);
    let txt = if terms.is_empty() { Vec::new() } else { fail_closed(store::text_keys(conn, scope, &filter, &terms, pool).await, "pack text lane")? };
    let fused = rrf_weighted(&[(knn, rp.knn_weight), (txt, rp.text_weight)], rp.rrf_k);
    let mut items = Vec::new();
    for (key, base) in fused.into_iter().take(pool) {
        let rec = fail_closed(store::fetch_record(conn, &key).await, &format!("pack fetch {key}"))?;
        items.push((base, rec));
    }
    let now = now_secs();
    let mut scored: Vec<(f64, store::Record)> = elect(scope, items, mode)
        .into_iter()
        .map(|(b, r, _)| (b * rp.decay(r.created_at, now, r.decay_exempt) * rp.confidence_factor(r.confidence), r))
        .collect();
    scored.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap_or(std::cmp::Ordering::Equal));
    scored.truncate(limit);
    Ok((scored.iter().map(|(_, r)| format!("- {}", brief_line(r))).collect(), note))
}

/// A store error aborts the call with a named lane; it is never swallowed into
/// an empty or partial result.
fn fail_closed<T, E: std::fmt::Display>(r: Result<T, E>, what: &str) -> Result<T, String> {
    r.map_err(|e| format!("{what} failed: {e}"))
}

/// The default of the `bus_url` setting: no bridge. It is a URL, not "", because
/// the manifest also lists the setting as an allowed outbound host, and one empty
/// entry there makes the runtime refuse every outbound call. `.invalid` never
/// resolves, so allowing it allows nothing.
const BUS_NOT_CONFIGURED: &str = "http://not-configured.invalid";

/// Whether `bus_url` names a bridge. An empty value counts as none too: a runtime
/// that tolerates the empty host entry must not send the pack request to "".
fn bus_is_configured(bus_url: &str) -> bool {
    let url = bus_url.trim().trim_end_matches('/');
    !url.is_empty() && url != BUS_NOT_CONFIGURED
}

/// context_pack's bus lane: GET {bus_url}/v1/pack?agent=… with the memory
/// server's bus token. The default bus_url ([`BUS_NOT_CONFIGURED`]) = "not
/// configured". Any failure is a reason string, never an error (the pack degrades).
async fn bus_pack(agent: &str) -> Result<Vec<String>, String> {
    let url = spin_sdk::variables::get("bus_url").await.unwrap_or_default();
    if !bus_is_configured(&url) {
        return Err("not configured".into());
    }
    let token = spin_sdk::variables::get("bus_token").await.unwrap_or_default();
    let req = http::Request::builder()
        .method("GET")
        .uri(format!("{}/v1/pack?agent={agent}", url.trim_end_matches('/')))
        .header("authorization", format!("Bearer {token}"))
        .body(spin_sdk::http::FullBody::new(bytes::Bytes::new()))
        .map_err(|e| format!("request: {e}"))?;
    let resp = spin_sdk::http::send(req).await.map_err(|e| format!("connect: {e}"))?;
    if resp.status() != http::StatusCode::OK {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let body = resp.into_body().collect().await.map_err(|e| format!("read: {e:?}"))?.to_bytes();
    let v: Value = serde_json::from_slice(body.as_ref()).map_err(|_| "not JSON".to_string())?;
    Ok(knowledge::bus_lines(&v))
}

async fn redis_conn() -> Result<spin_sdk::redis::Connection, String> {
    let addr = spin_sdk::variables::get("redis_address").await.map_err(|e| e.to_string())?;
    spin_sdk::redis::Connection::open(&addr).await.map_err(|e| format!("redis open: {e:?}"))
}

/// Constant-time byte comparison for the bearer check (hygiene item 10): the
/// running time depends only on the lengths, never on where the first
/// mismatching byte is, so the token cannot be recovered byte-by-byte by timing.
/// A length mismatch returns early — it leaks only the token length, which is
/// fixed and not secret.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// --- Phase 3 retrieval scoring (pure, deterministic, hot-swappable) ---

/// Query → RediSearch full-text terms (OR-joined alnum words).
fn sanitize_terms(q: &str) -> String {
    q.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 2)
        .map(|w| w.to_lowercase())
        .collect::<Vec<_>>()
        .join("|")
}

// --- Ranking parameters (item 9, measured 2026-11-01 against the CU1 gold sets) ---
//
// Production defaults come from a read-only offline replica of this function
// swept over 44 gold queries (site 26, project-a 12, team 6). Before:
// 30-day half-life decay on every non-invariant + equal-weight BM25 over an
// OR of every query word. That buried 4-month-old-but-true answers (decay
// weight ~0.05-0.07 vs 1.0 for anything written today) and let long recent
// records win on stopwords. With the recall query prompt and text weight 0.05:
// aggregate MRR 0.342 → 0.844, recall@5 0.299 → 0.798, nDCG@10 0.323 → 0.815. Staleness is handled by CU2 supersession and
// the autolearn drift/dedupe passes, not by age. See EMBEDDING-EVAL.md §Ranking.

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RankingParams {
    pub knn_weight: f64,
    pub text_weight: f64,
    pub rrf_k: f64,
    /// 0 or non-finite ⇒ no time decay.
    pub half_life_days: f64,
    /// Weight never falls below this (1.0 ⇒ decay disabled).
    pub decay_floor: f64,
    /// 0 ⇒ confidence ignored; c ⇒ factor = 1 - c·(1 - confidence).
    pub confidence_weight: f64,
    pub stopwords: bool,
}

impl Default for RankingParams {
    fn default() -> Self {
        RankingParams {
            knn_weight: 1.0,
            text_weight: 0.05,
            rrf_k: 60.0,
            half_life_days: 0.0,
            decay_floor: 1.0,
            confidence_weight: 0.0,
            stopwords: true,
        }
    }
}

impl RankingParams {
    fn from_override(o: Option<&ontology::RankingOverride>) -> Self {
        let mut p = RankingParams::default();
        if let Some(o) = o {
            let clamp01 = |x: f64| x.clamp(0.0, 1.0);
            if let Some(v) = o.knn_weight { p.knn_weight = v.clamp(0.0, 10.0); }
            if let Some(v) = o.text_weight { p.text_weight = v.clamp(0.0, 10.0); }
            if let Some(v) = o.rrf_k { p.rrf_k = v.clamp(1.0, 1000.0); }
            if let Some(v) = o.half_life_days { p.half_life_days = v.max(0.0); }
            if let Some(v) = o.decay_floor { p.decay_floor = clamp01(v); }
            if let Some(v) = o.confidence_weight { p.confidence_weight = clamp01(v); }
            if let Some(v) = o.stopwords { p.stopwords = v; }
        }
        p
    }

    fn decay(&self, created_at: i64, now: i64, exempt: bool) -> f64 {
        if exempt || self.decay_floor >= 1.0 || self.half_life_days.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater) || !self.half_life_days.is_finite() {
            return 1.0;
        }
        let age_days = (now - created_at).max(0) as f64 / 86_400.0;
        self.decay_floor + (1.0 - self.decay_floor) * 0.5f64.powf(age_days / self.half_life_days)
    }

    fn confidence_factor(&self, confidence: f32) -> f64 {
        1.0 - self.confidence_weight * (1.0 - (confidence as f64).clamp(0.0, 1.0))
    }
}

const STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for", "from", "has",
    "have", "how", "i", "in", "is", "it", "its", "of", "on", "or", "our", "the", "this", "to",
    "was", "we", "what", "when", "where", "which", "who", "why", "will", "with", "did", "should",
    "would", "could", "there", "their", "they", "them", "then", "than", "that", "these", "those",
    "into", "out", "about", "over", "under", "use", "used", "using", "get", "got", "any", "all",
    "not", "no", "yes", "vs", "via", "per",
];

/// `sanitize_terms` minus stopwords (the BM25 lane matched long records on
/// "how"/"is"/"the"). Falls back to the plain terms if only stopwords remain.
fn sanitize_terms_nostop(q: &str) -> String {
    let kept: Vec<String> = q
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 2)
        .map(|w| w.to_lowercase())
        .filter(|w| !STOPWORDS.contains(&w.as_str()))
        .collect();
    if kept.is_empty() { sanitize_terms(q) } else { kept.join("|") }
}

/// Weighted Reciprocal Rank Fusion: lane weight × 1/(k + rank).
fn rrf_weighted(lanes: &[(Vec<String>, f64)], k: f64) -> Vec<(String, f64)> {
    use std::collections::HashMap;
    let mut scores: HashMap<String, f64> = HashMap::new();
    let mut first_seen: HashMap<String, usize> = HashMap::new();
    let mut order = 0usize;
    for (lane, w) in lanes {
        for (rank, key) in lane.iter().enumerate() {
            *scores.entry(key.clone()).or_insert(0.0) += w / (k + rank as f64 + 1.0);
            first_seen.entry(key.clone()).or_insert_with(|| { order += 1; order });
        }
    }
    let mut v: Vec<(String, f64)> = scores.into_iter().filter(|(_, s)| *s > 0.0).collect();
    // Deterministic: score desc, then first appearance (KNN lane first).
    v.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(first_seen[&a.0].cmp(&first_seen[&b.0]))
    });
    v
}


// --- CU2 deterministic live-version election (ADR 0017) ---

/// How the fuse-stage election resolves each ledger-key group.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Election {
    /// Default recall: keep only the elected live version per key.
    Live,
    /// `include_history`: keep all versions, annotate the non-elected as superseded.
    History,
    /// `as_of t`: keep only the version live at instant `t` per key (`valid_to`
    /// exclusive: live at `t` iff `created_at ≤ t` and (`valid_to==0` or `valid_to>t`)).
    AsOf(i64),
}

/// Assemble the RediSearch prefilter for a recall (applied to both lanes).
/// Default recall excludes the episodic + candidate lanes and filters to the
/// live version (`@active:{1}`); `include_history` / `as_of` (any non-`Live`
/// mode) drop `@active:{1}` so the whole timeline reaches the election. Pure.
fn recall_filter(include_episodes: bool, mode: Election) -> String {
    // W-10 H2: candidates are quarantined in EVERY mode; include_episodes only lifts
    // the episodic exclusion.
    let base = if include_episodes { "-@kind:{candidate} " } else { "-@kind:{episodic|candidate} " };
    // W-10 H2 as ruled: an episode is written with NO `active` field,
    // so once episodes are asked for, the live clause must admit them by lane.
    let live = if include_episodes { "(@active:{1}|@kind:{episodic})" } else { "@active:{1}" };
    if matches!(mode, Election::Live) {
        // ADR 0019 (decision 6): exclude `project_state` checkpoints from DEFAULT
        // recall — a checkpoint blob is a brief/resume artifact, not an atomic fact
        // that should compete in KNN/BM25, so it can never displace a gold answer
        // (this is what keeps CU1 green). `memory_nn` (dedup) reuses this filter, so
        // a checkpoint is never a dedup neighbour either. `include_history`/`as_of`
        // (non-Live) DROP the exclusion so the checkpoint timeline is auditable.
        format!("{base}-@entity_type:{{project_state}} {live} ")
    } else {
        base.to_string()
    }
}

/// Within one ledger-key group, elect the live member: **arg-max(created_at)**,
/// tie-broken by **lexicographic-max record key** (a total order → determinism,
/// CU2 Acceptance #8). For `as_of`, only versions live at `t` are candidates
/// (may be `None` if the key had no version yet at `t`). Pure.
fn elect_index(items: &[(f64, store::Record)], idxs: &[usize], mode: Election) -> Option<usize> {
    let live_at = |i: usize| -> bool {
        match mode {
            Election::AsOf(t) => {
                let r = &items[i].1;
                r.created_at <= t && (r.valid_to == 0 || r.valid_to > t)
            }
            _ => true,
        }
    };
    let mut best: Option<usize> = None;
    for &i in idxs {
        if !live_at(i) {
            continue;
        }
        best = Some(match best {
            None => i,
            Some(b) => {
                let ri = &items[i].1;
                let rb = &items[b].1;
                if ri.created_at > rb.created_at
                    || (ri.created_at == rb.created_at && ri.key > rb.key)
                {
                    i
                } else {
                    b
                }
            }
        });
    }
    best
}

/// Group fused hits by canonical ledger key and elect the live version per group
/// (`elect_index`). Un-keyed hits (no subject/relation) pass through untouched.
/// Returns `(base_score, record, superseded_note)` preserving first-appearance
/// order; `note` is `Some(<superseder key>)` only for a non-elected member
/// surfaced under `History`. A tombstone is dropped first, in every mode: the
/// `History` and `AsOf` searches and `include_episodes` do not filter on
/// `active`. Pure — no I/O, no embedding (CU2 §Purity).
fn elect(
    scope: &str,
    mut items: Vec<(f64, store::Record)>,
    mode: Election,
) -> Vec<(f64, store::Record, Option<String>)> {
    use std::collections::HashMap;
    items.retain(|(_, rec)| !rec.deleted);
    // Group keyed items; remember each item's group (None ⇒ un-keyed pass-through).
    let mut group_of: Vec<Option<String>> = Vec::with_capacity(items.len());
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, (_, rec)) in items.iter().enumerate() {
        let lk = store::ledger_key(scope, &rec.subject, &rec.relation);
        if let Some(ref k) = lk {
            groups.entry(k.clone()).or_default().push(i);
        }
        group_of.push(lk);
    }
    // Elect once per group: (elected index, elected record key).
    let mut elected: HashMap<String, (Option<usize>, Option<String>)> = HashMap::new();
    for (k, idxs) in &groups {
        let pick = elect_index(&items, idxs, mode);
        let pkey = pick.map(|i| items[i].1.key.clone());
        elected.insert(k.clone(), (pick, pkey));
    }
    // Emit in order.
    let mut out = Vec::with_capacity(items.len());
    for (i, (base, rec)) in items.into_iter().enumerate() {
        match &group_of[i] {
            None => out.push((base, rec, None)), // un-keyed pass-through
            Some(k) => {
                let (pick, pkey) = elected.get(k).cloned().unwrap_or((None, None));
                if Some(i) == pick {
                    out.push((base, rec, None));
                } else {
                    match mode {
                        // Live / as_of: the non-elected members are dropped (a
                        // stale `active=1` slipping the filter is caught here).
                        Election::Live | Election::AsOf(_) => {}
                        // History: keep + annotate the superseder.
                        Election::History => {
                            let note = if !rec.superseded_by.is_empty() {
                                Some(rec.superseded_by.clone())
                            } else {
                                pkey.clone()
                            };
                            out.push((base, rec, note));
                        }
                    }
                }
            }
        }
    }
    out
}

/// The CU2 keyed-write **Invariant carve-out** predicate (ADR 0019). A keyed
/// write REFUSES to auto-supersede a prior live record whose type is `invariant`
/// (it is quarantined as a candidate for human review, prior left live); any
/// other prior — including a decay-exempt `project_state` checkpoint — is
/// superseded normally. Keyed on the **type**, NOT on `decay_exempt`: this is why
/// adding `ProjectState` to the decay-exempt set does not weaken Invariant
/// protection (spec §2.2; Acceptance #2). Pure — no I/O.
fn is_carveout_invariant(entity_type: &str) -> bool {
    entity_type == "invariant"
}


// --- QW1 SessionStart brief (ADR 0016: TAG-only, no-embed) ---

/// Per-partition candidate caps (bound the assembly set — a pathological corpus
/// can't blow up the brief).
const PROJ_CAP: usize = 1; // exactly one live checkpoint per scope (ADR 0019)
const INV_CAP: usize = 12;
const CUR_CAP: usize = 8;
const DEC_CAP: usize = 10;

// The ProjectState checkpoint's reserved brief sub-budget (ADR 0019 §3): the
// checkpoint's contribution is capped at `min(budget/2, 700)` tokens so a large
// checkpoint can NEVER starve the load-bearing Invariants that follow it. The
// compact head (goal → status → next-actions → open-questions) leads; the full
// mental-model is deferred to an explicit fetch.
const PROJ_STATE_BRIEF_CAP: usize = 700;

// ORDERING SEAM (docs/pm/specs/claude-memory/PROJECT-PARK-RESUME.md): the brief's
// section order IS this list's order — the ProjectState partition is PREPENDED
// here (ADR 0019) so the brief LEADS with the live checkpoint (zero-loss resume).
// Nothing else may assume Invariants-first; the "never fully starve the first
// Invariant" rule is re-keyed to whichever entry has entity_type == "invariant",
// so it holds regardless of list order (prepending ProjectState must NOT make it
// the un-starvable one). Heading strings are emitted verbatim (`## …`).
const BRIEF_PARTITIONS: &[(&str /*heading*/, &str /*entity_type*/, usize /*cap*/)] = &[
    ("## Project State", "project_state", PROJ_CAP),
    ("## Invariants", "invariant", INV_CAP),
    ("## Current State", "current_state", CUR_CAP),
    ("## Recent Decisions", "decision", DEC_CAP),
];

/// Clamp the requested budget to `[300, 1500]` (default 1200 comes from serde).
fn clamp_budget(n: usize) -> usize {
    n.clamp(300, 1500)
}

/// Fetch one partition for the brief: TAG-only key query (NO embed) then HMGET
/// each record. Keys arrive `created_at DESC`; order is preserved.
async fn brief_fetch(
    conn: &spin_sdk::redis::Connection,
    scope: &str,
    entity_type: &str,
    cap: usize,
) -> Result<Vec<store::Record>, String> {
    let keys = store::brief_keys(conn, scope, entity_type, cap)
        .await
        .map_err(|e| e.to_string())?;
    let mut recs = Vec::with_capacity(keys.len());
    for k in keys {
        recs.push(fail_closed(store::fetch_record(conn, &k).await, &format!("brief fetch {k}"))?);
    }
    recs.retain(|r| !r.deleted);
    Ok(recs)
}

/// `ceil(chars / 4)` token estimate — a pure integer function, no tokenizer,
/// no Ollama (ADR 0016). Deliberately conservative when summed per-line (sum of
/// per-line ceils ≥ ceil of the total), so the rendered brief's own
/// `ceil(chars/4)` never exceeds the budget we walked against.
fn est_tokens(chars: usize) -> usize {
    chars.div_ceil(4)
}

/// The short id of a record key: `mem:<scope>:<id>` -> `<id>`. The section header
/// already names the type and the label gives the key form, so neither is repeated.
/// Briefs hold curated records only; an episode key `mem:<s>:ep:<hex>` would yield just
/// `<hex>`, so do not feed episodes through here.
fn short_key(key: &str) -> &str {
    key.rsplit(':').next().unwrap_or(key)
}

fn brief_line(r: &store::Record) -> String {
    format!("[{}] {}", short_key(&r.key), r.text)
}

/// Text-truncate a single record's line to fit `avail_tokens` (with an `…`
/// marker) — used only to guarantee the first Invariant is never fully starved.
fn truncate_line(r: &store::Record, avail_tokens: usize) -> String {
    let prefix = format!("[{}] ", short_key(&r.key));
    let max_chars = avail_tokens.saturating_mul(4).saturating_sub(1); // -1 for the newline
    let prefix_chars = prefix.chars().count();
    // If even the prefix + ellipsis won't fit, still emit prefix + ellipsis so a
    // load-bearing invariant is never entirely dropped (never fully starve).
    if max_chars <= prefix_chars + 1 {
        return format!("{prefix}…");
    }
    let text_budget = max_chars - prefix_chars - 1;
    let truncated: String = r.text.chars().take(text_budget).collect();
    format!("{prefix}{truncated}…")
}

/// Assemble the brief in `sections` order — the ORDERING SEAM. Each section is
/// `(heading, entity_type, records)`, records already `created_at DESC`; sections
/// render in the given list order (today: Invariants → Current State → recent
/// Decisions). Walk the concatenated list and stop at the first item that would
/// push the running estimate over `budget` (prefix truncation — never
/// skip-and-continue), so earlier sections always win the budget. The first
/// Invariant (the section whose entity_type is `invariant`, wherever it sits in
/// the list) is always included (text-truncated if it alone exceeds budget).
/// Empty partitions omit their header. Pure Redis→string.
fn assemble_brief(
    scope: &str,
    sections: &[(&str, &str, Vec<store::Record>)],
    budget: usize,
) -> String {
    let label = format!(
        "claude-memory brief (scope={scope}) — may already answer this; supersede/delete stale items by key mem:{scope}:<id>."
    );
    let mut out = label.clone();
    let mut running = est_tokens(label.chars().count());
    // Re-key the "never starve" rule to the invariant partition's position in the
    // list, so it holds regardless of ordering (seam: a prepended ProjectState
    // partition must not become the un-starvable one).
    let inv_idx = sections.iter().position(|(_, et, _)| *et == "invariant");
    // ADR 0019: the ProjectState checkpoint gets a RESERVED sub-budget so it can
    // never starve the Invariants that follow it. Everything after ProjectState is
    // then guaranteed at least `budget - min(budget/2, 700)` ≥ budget/2 tokens.
    let proj_subcap = (budget / 2).min(PROJ_STATE_BRIEF_CAP);
    let mut any_item = false;
    for (si, (header, et, recs)) in sections.iter().enumerate() {
        // ProjectState runs against a tighter per-section ceiling (its reserved
        // sub-budget); all other sections run against the full budget.
        let sec_ceiling = if *et == "project_state" {
            (running + proj_subcap).min(budget)
        } else {
            budget
        };
        let mut header_written = false;
        for r in recs.iter() {
            let line = brief_line(r);
            // +1 char per piece accounts for the joining newline (keeps the
            // running estimate an upper bound on the final string's tokens).
            let header_cost = if header_written {
                0
            } else {
                est_tokens(header.chars().count() + 1)
            };
            let line_cost = est_tokens(line.chars().count() + 1);
            let fits = running + header_cost + line_cost <= sec_ceiling;
            if !fits {
                if *et == "project_state" {
                    // The checkpoint overflows its reserved sub-budget: truncate it
                    // to fit and CONTINUE (never `return`) so the Invariants that
                    // follow keep their floor (ADR 0019 §3). PROJ_CAP == 1, so after
                    // the single (truncated) checkpoint line we move to the next
                    // section. The compact head leads; the full mental-model is
                    // recovered via the explicit resume fetch.
                    let avail = sec_ceiling.saturating_sub(running + header_cost);
                    let tline = truncate_line(r, avail);
                    out.push('\n');
                    out.push_str(header);
                    out.push('\n');
                    out.push_str(&tline);
                    running += header_cost + est_tokens(tline.chars().count() + 1);
                    any_item = true;
                    break; // one live checkpoint per scope — done with this section
                }
                if Some(si) == inv_idx && !header_written {
                    // Never fully starve Invariants: force the FIRST invariant in,
                    // text-truncated to fit, then stop. Keyed on the invariant
                    // partition + "no invariant emitted yet" (not `!any_item`) so
                    // the floor holds even when a ProjectState led the brief.
                    let avail = budget.saturating_sub(running + header_cost);
                    let tline = truncate_line(r, avail);
                    out.push('\n');
                    out.push_str(header);
                    out.push('\n');
                    out.push_str(&tline);
                    return out;
                }
                if !any_item {
                    // No invariants (yet) and the first item of this partition
                    // already overflows → emit that partition's header only.
                    out.push('\n');
                    out.push_str(header);
                    return out;
                }
                // Prefix truncation: stop the whole walk at the first overflow.
                return out;
            }
            if !header_written {
                out.push('\n');
                out.push_str(header);
                running += header_cost;
                header_written = true;
            }
            out.push('\n');
            out.push_str(&line);
            running += line_cost;
            any_item = true;
        }
    }
    out
}

/// Render one `memory_recall` result line.
///
/// LOAD-BEARING CONTRACT: the CU1 eval harness (`cmd/memory-eval` in
/// ops-repo, see docs/pm/specs/claude-memory/CU1-eval-harness.md) parses
/// the trailing `[key=mem:<scope>:<hex>]` token from each line, in appearance
/// order, to recover the ranked retrieved-key list. Do NOT drop or reshape the
/// `[key=...]` suffix without updating that parser — `recall_line_emits_key_suffix`
/// guards it so a refactor can't silently break the harness.
fn render_recall_line(rec: &store::Record, _score: f64, include_keys: bool) -> String {
    if include_keys {
        format!("[{}] {} [key={}]", rec.entity_type, rec.text, rec.key)
    } else {
        format!("[{}] {}", rec.entity_type, rec.text)
    }
}

/// Document-side embedding prefix (Spin variable `doc_prefix`; default "" = off).
/// EmbeddingGemma's retrieval prompt for documents is "title: none | text: ".
/// Applied to every DOCUMENT embed — memory_remember, memory_distill_candidate,
/// memory_ingest_episode — and to memory_nn's input (doc↔doc dedup stays
/// symmetric). Turning it on changes the vector space, so it is only ever
/// flipped together with a full re-embed (EMBEDDING-EVAL.md §3).
async fn doc_text(text: &str) -> String {
    let prefix = spin_sdk::variables::get("doc_prefix").await.unwrap_or_default();
    with_prefix(&prefix, text)
}

fn with_prefix(prefix: &str, text: &str) -> String {
    format!("{prefix}{text}")
}

/// Recall query prefix (Spin variable `query_prefix`; empty string disables).
async fn query_prefix() -> String {
    spin_sdk::variables::get("query_prefix").await.unwrap_or_default()
}

/// Index vector dimension for paths that do not embed (the configured embed_dim).
async fn index_dim() -> usize {
    spin_sdk::variables::get("embed_dim").await.ok().and_then(|s| s.parse().ok()).unwrap_or(768)
}

async fn embedder_from_vars() -> Result<OllamaEmbedder, String> {
    let base_url = spin_sdk::variables::get("ollama_url").await.map_err(|e| e.to_string())?;
    let model = spin_sdk::variables::get("embed_model").await.map_err(|e| e.to_string())?;
    let expected_dim = spin_sdk::variables::get("embed_dim")
        .await
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(768usize);
    Ok(OllamaEmbedder { base_url, model, expected_dim })
}

// --- response helpers (one concrete type for all paths) ---
fn resp(status: StatusCode, ctype: &str, body: String) -> (StatusCode, HeaderMap, String) {
    let mut h = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(ctype) {
        h.insert(HeaderName::from_static("content-type"), v);
    }
    (status, h, body)
}
fn json_resp(v: Value) -> (StatusCode, HeaderMap, String) {
    resp(StatusCode::OK, "application/json", serde_json::to_string(&v).unwrap_or_default())
}
fn tool_text(s: String) -> Value {
    json!({ "content": [{ "type": "text", "text": s }], "isError": false })
}
/// The reply of a call that changed the record `key`. The key travels as a
/// value beside the text (`structuredContent.key`); the ledger row, the audit
/// entry and the relay read it there and nowhere else.
fn tool_record(s: String, key: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": s }], "isError": false, "structuredContent": { "key": key } })
}
fn rpc_error(id: Value, code: i32, msg: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The production source, without this tests module, so a test's own copies of an
    /// anchor string can never be matched by mistake.
    fn prod_src() -> &'static str {
        include_str!("lib.rs").split("#[cfg(test)]\nmod tests").next().expect("production source")
    }

    /// The text of the fetch loop that starts at the `nth` (0-based) `for (key, base) in
    /// fused...` in production source and ends at `end`, with all whitespace removed so a
    /// reformat does not break the match.
    fn fetch_loop(nth: usize, end: &str) -> String {
        let src = prod_src();
        let head = "for (key, base) in fused.into_iter().take(pool) {";
        let start = src.match_indices(head).nth(nth).unwrap_or_else(|| panic!("fetch loop #{nth}")).0;
        let body = &src[start..];
        let stop = body.find(end).unwrap_or_else(|| panic!("loop #{nth} ends at {end:?}"));
        body[..stop].chars().filter(|c| !c.is_whitespace()).collect()
    }

    fn assert_no_swallow(body: &str, which: &str) {
        for swallow in ["ifletOk", ".ok()", "unwrap_or", "Err(_)=>", "continue;", "Err(_)"] {
            assert!(!body.contains(swallow), "the {which} fetch loop must not swallow an error: found {swallow:?}");
        }
    }

    /// W-10 sibling guard (64609abae714, ccb699c7da4c). The fetch loops take a live Spin
    /// Redis connection, so a unit test cannot force `fetch_record` to fail there. This pins
    /// the source of the recall loop: the whole fetch statement is one expression that maps
    /// the error to a String naming the key and returns it with `?`, and nothing in the loop
    /// swallows an error. It fails if the loop goes back to dropping a record silently. The
    /// live path is covered by the e2e rig, not here.
    #[test]
    fn recall_returns_a_fetch_record_error_and_never_drops_the_hit() {
        let body = fetch_loop(0, "let elected = elect(");
        let stmt = r#"letrec=store::fetch_record(&conn,&key).await.map_err(|e|format!("recallfetchfailedfor{key}:{e}"))?;"#;
        assert!(body.contains(stmt), "the recall fetch is one statement that returns the error: {body}");
        assert_no_swallow(&body, "recall");
        // The message shape a caller sees, built the same way the loop builds it.
        let e: Result<(), String> = Err::<(), &str>("HMGET: down").map_err(|e| format!("recall fetch failed for {}: {e}", "k1"));
        let m = e.unwrap_err();
        assert!(m.contains("recall fetch failed for k1") && m.contains("down"), "{m}");
    }

    /// The same guard for the context_pack loop (the second fetch loop in production
    /// source): the error goes through `fail_closed` with a lane that names the key, and
    /// is returned with `?`.
    #[test]
    fn pack_returns_a_fetch_record_error_and_never_drops_the_hit() {
        let body = fetch_loop(1, "let now = now_secs();");
        let stmt = r#"letrec=fail_closed(store::fetch_record(conn,&key).await,&format!("packfetch{key}"))?;"#;
        assert!(body.contains(stmt), "the pack fetch is one statement that returns the error: {body}");
        assert_no_swallow(&body, "pack");
        // fail_closed names the lane and the cause for a fetch error.
        let m = fail_closed(Err::<(), &str>("HMGET: down"), "pack fetch k1").unwrap_err();
        assert!(m.contains("pack fetch k1 failed") && m.contains("down"), "{m}");
    }

    #[test]
    fn a_store_error_fails_closed_naming_the_lane_and_a_hit_passes_through() {
        let bad: Result<Vec<String>, String> = Err("FT.SEARCH(text): down".into());
        let e = fail_closed(bad, "recall text lane").unwrap_err();
        assert!(e.contains("recall text lane failed") && e.contains("down"), "{e}");
        // An error is never turned into an empty list.
        assert!(fail_closed(Err::<Vec<String>, _>("x"), "l").is_err());
        let ok: Result<Vec<String>, String> = Ok(vec!["k".into()]);
        assert_eq!(fail_closed(ok, "l").unwrap(), vec!["k".to_string()]);
        let empty: Result<Vec<String>, String> = Ok(Vec::new());
        assert!(fail_closed(empty, "l").unwrap().is_empty(), "a real empty result stays empty");
    }

    #[test]
    fn the_default_bus_url_and_an_empty_one_name_no_bridge() {
        assert!(!bus_is_configured(BUS_NOT_CONFIGURED));
        assert!(!bus_is_configured("http://not-configured.invalid/"));
        assert!(!bus_is_configured(""));
        assert!(!bus_is_configured("  "));
        assert!(bus_is_configured("http://bridge.example.svc:8080"));
    }

    /// Every entry of `allowed_outbound_hosts` in one manifest, as the runtime sees it
    /// with no setting given: `(the entry as written, its value)`. A `{{ name }}` entry
    /// takes the default of `name`; any other entry is its own value.
    ///
    /// This is not a TOML reader (there is none among this crate's dependencies). It
    /// reads the one shape our manifests use, and fails the test on any other: exactly
    /// one list per manifest, one double-quoted entry per item, `#` starts a comment
    /// (the list is read after comments are cut, so a `]` in a comment does not end it),
    /// and a setting's default is written `name = { default = "..." ...`. A `#` or `,`
    /// inside a quoted entry is not supported, and no manifest has one (F-014 b). An
    /// entry is a whole template or plain text: one that mixes them, such as
    /// `redis://{{ x }}`, fails the test, since its default would go unchecked.
    fn outbound_entries(manifest: &str) -> Vec<(String, String)> {
        const LIST: &str = "allowed_outbound_hosts = [";
        assert_eq!(manifest.matches(LIST).count(), 1, "one outbound list per manifest");
        let (_, rest) = manifest.split_once(LIST).unwrap();
        let rest: String = rest.lines().map(|line| line.split('#').next().unwrap_or("")).collect::<Vec<_>>().join("\n");
        let (list, _) = rest.split_once(']').expect("the outbound list is closed");
        let entries: Vec<String> = list
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| {
                item.strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or_else(|| panic!("not one double-quoted entry: {item:?}"))
                    .to_string()
            })
            .collect();
        assert!(entries.len() >= 3, "embedder, Redis and the bridge: {entries:?}");
        entries
            .into_iter()
            .map(|entry| {
                let value = match entry.strip_prefix("{{").and_then(|s| s.strip_suffix("}}")) {
                    None if entry.contains("{{") => panic!("an entry mixes text and a template: {entry:?}"),
                    None => entry.clone(),
                    Some(name) => {
                        let name = name.trim();
                        manifest
                            .lines()
                            .find_map(|line| line.strip_prefix(&format!("{name} = {{ default = \"")))
                            .and_then(|rest| rest.split_once('"'))
                            .map(|(value, _)| value.to_string())
                            .unwrap_or_else(|| panic!("{name} has no default"))
                    }
                };
                (entry, value)
            })
            .collect()
    }

    /// The reader above, on the shapes it must not get wrong.
    #[test]
    fn the_outbound_list_reader_takes_every_entry_and_skips_comments() {
        let manifest = "a = { default = \"http://a\" }\n\
                        allowed_outbound_hosts = [\n  \"{{ a }}\",\n  # a ] in a comment\n  \"\",\n  \"redis://r\",\n]\n";
        let got = outbound_entries(manifest);
        let want = [("{{ a }}", "http://a"), ("", ""), ("redis://r", "redis://r")];
        assert_eq!(got, want.map(|(e, v)| (e.to_string(), v.to_string())));
        // An entry that mixes text and a template is refused, not taken as plain text.
        let mixed = "a = { default = \"r\" }\nallowed_outbound_hosts = [\"redis://{{ a }}\", \"http://b\", \"http://c\"]\n";
        assert!(std::panic::catch_unwind(|| outbound_entries(mixed)).is_err());
    }

    /// One empty entry makes the runtime refuse the whole list, and then the server reaches
    /// nothing. So with every setting unset, each entry must be a URL.
    #[test]
    fn every_outbound_host_is_a_url_when_no_setting_is_given() {
        for manifest in [include_str!("../spin.toml"), include_str!("../e2e/spin.e2e.toml")] {
            for (entry, value) in outbound_entries(manifest) {
                assert!(value.contains("://"), "{entry} is {value:?} with no setting given");
                if entry == "{{ bus_url }}" {
                    assert_eq!(value, BUS_NOT_CONFIGURED);
                }
            }
        }
    }

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn one(v: Option<&str>) -> Vec<Option<String>> {
        v.map(|v| Some(v.to_string())).into_iter().collect()
    }

    /// `caller_from` at the relay's door, for a request that carries each
    /// header at most once and no squire. The setting does not matter there.
    fn caller(setting: &str, id: Option<&str>, entry: Option<&str>) -> Result<Option<Caller>, DoorRefusal> {
        caller_from(Door::Relay, open(setting), &one(id), &one(entry), &[])
    }

    /// `legacy_door_open` for a setting the test knows is valid.
    fn open(setting: &str) -> bool {
        legacy_door_open(setting).unwrap()
    }

    /// The legacy key for a token given as itself, and as its SHA-256 only.
    fn legacy_keys(token: &str) -> [LegacyKey; 2] {
        let hex: String = Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        [LegacyKey::from_settings(token, "").unwrap(), LegacyKey::from_settings("", &hex).unwrap()]
    }

    #[test]
    fn a_token_opens_one_door_or_none() {
        // The legacy token behaves the same given as itself or as its hash.
        for legacy in legacy_keys("legacy-t") {
            assert_eq!(door("relay-t", "relay-t", &legacy), Ok(Some(Door::Relay)));
            assert_eq!(door("legacy-t", "relay-t", &legacy), Ok(Some(Door::Legacy)));
            for presented in ["", "nope", "relay-t ", "legacy-"] {
                assert_eq!(door(presented, "relay-t", &legacy), Ok(None), "{presented:?}");
            }
            // An empty setting opens nothing, least of all for an empty token.
            assert_eq!(door("", "", &legacy), Ok(None));
            assert_eq!(door("legacy-t", "", &legacy), Ok(Some(Door::Legacy)));
        }
        assert_eq!(door("", "relay-t", &LegacyKey::None), Ok(None));
        assert_eq!(door("", "", &LegacyKey::None), Ok(None));
        assert_eq!(door("legacy-t", "", &LegacyKey::None), Ok(None));
        assert_eq!(door("relay-t", "relay-t", &LegacyKey::None), Ok(Some(Door::Relay)));
        // One token for both doors would let a direct client pass as the relay.
        for legacy in legacy_keys("same") {
            assert!(door("same", "same", &legacy).is_err());
            assert!(door("nope", "same", &legacy).is_err());
        }
    }

    /// F-067 (mutation M9): a hash setting that is the SHA-256 of the empty
    /// string must not be opened by an empty token, nor make an empty relay
    /// setting look like the legacy token.
    #[test]
    fn the_hash_of_the_empty_string_is_not_opened_by_an_empty_token() {
        let [plain, hashed] = legacy_keys("");
        assert_eq!(plain, LegacyKey::None, "an empty plain token is no key at all");
        assert!(matches!(hashed, LegacyKey::Sha256(_)));
        assert!(!hashed.opened_by(""));
        assert_eq!(door("", "relay-t", &hashed), Ok(None));
        assert_eq!(door("", "", &hashed), Ok(None));
        assert_eq!(door("relay-t", "relay-t", &hashed), Ok(Some(Door::Relay)));
    }

    #[test]
    fn the_legacy_key_is_the_token_or_its_hash_never_both() {
        let hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"; // SHA-256 of "test"
        assert_eq!(LegacyKey::from_settings("", ""), Ok(LegacyKey::None));
        assert_eq!(LegacyKey::from_settings("t", ""), Ok(LegacyKey::Plain("t".into())));
        let hashed = LegacyKey::from_settings("", hash).unwrap();
        assert!(hashed.opened_by("test"));
        // The hash itself is not a token: holding the setting opens nothing.
        assert!(!hashed.opened_by(hash));
        assert!(!hashed.opened_by(""));
        assert!(LegacyKey::from_settings("test", hash).is_err());
        let (upper, short, long) = (hash.to_uppercase(), &hash[..63], format!("{hash}0"));
        for bad in [upper.as_str(), short, long.as_str(), "sha256:9f86", " "] {
            assert!(LegacyKey::from_settings("", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_id_starts_with_a_letter_or_digit_and_has_no_separator() {
        let longest = "a".repeat(63);
        for v in ["a", "red-keep", "bus-1", "0a", "a.b_c-d", longest.as_str()] {
            assert!(is_id(v), "{v}");
        }
        let too_long = "a".repeat(64);
        for v in ["", "-a", ".a", "_a", "a:b", "a/b", "A", "a b", "a\u{e9}", too_long.as_str()] {
            assert!(!is_id(v), "{v:?}");
        }
    }

    #[test]
    fn the_calls_line_says_when_each_count_began() {
        assert_eq!(
            calls_since_line(&[Some(1794610000), None, Some(1794610500)]),
            "  calls counted since (unix seconds): legacy=1794610000 relay=not recorded refused=1794610500"
        );
        assert_eq!(store::door_since_field("refused"), "refused_since");
    }

    #[test]
    fn a_second_delete_shows_none_of_the_text() {
        let first = tombstone_reply(true, "site", "mem:site:x", "by=alice ", "kept as a tombstone", "secret start");
        assert_eq!(first, "deleted — scope=site key=mem:site:x by=alice (kept as a tombstone; was: secret start)");
        let again = tombstone_reply(false, "site", "mem:site:x", "", "kept as a tombstone", "secret start");
        assert_eq!(again, "already deleted — scope=site key=mem:site:x (kept as a tombstone)");
    }

    #[test]
    fn a_caller_indexes_only_under_its_own_name() {
        let alice = caller("off", Some("alice"), Some(&format!("bus-1/42/{HASH}"))).unwrap().unwrap();
        assert_eq!(put_agent("alice", Some(&alice), &[]), Ok("alice".to_string()));
        // No name given: the verified one.
        assert_eq!(put_agent("", Some(&alice), &[]), Ok("alice".to_string()));
        for other in ["bob", "shared", "Alice", "alice "] {
            assert!(put_agent(other, Some(&alice), &[]).unwrap_err().contains("alice"), "{other:?}");
        }
        // F-063: a verified id the index grammar does not take is told why.
        let too_long = "a".repeat(33);
        for id in ["0a", "a.b", "a_b", too_long.as_str()] {
            let c = caller("off", Some(id), Some(&format!("bus-1/42/{HASH}"))).unwrap().unwrap();
            let why = put_agent("", Some(&c), &[]).unwrap_err();
            assert!(why.contains("cannot index") && why.contains(id), "{id:?}: {why}");
        }
        let longest = "a".repeat(32);
        let c = caller("off", Some(&longest), Some(&format!("bus-1/42/{HASH}"))).unwrap().unwrap();
        assert_eq!(put_agent("", Some(&c), &[]), Ok(longest.clone()));
        // The legacy door verifies nobody, so the claim stands as before.
        assert_eq!(put_agent("bob", None, &[]), Ok("bob".to_string()));
        assert_eq!(put_agent("", None, &[]), Ok(String::new()));
    }

    #[test]
    fn only_a_listed_caller_indexes_a_shared_row() {
        // F-069.
        let indexer = caller("off", Some("indexer-spaces"), Some(&format!("bus-1/42/{HASH}"))).unwrap().unwrap();
        let alice = caller("off", Some("alice"), Some(&format!("bus-1/43/{HASH}"))).unwrap().unwrap();
        let listed = vec!["indexer-spaces".to_string()];
        assert_eq!(put_agent("shared", Some(&indexer), &listed), Ok("shared".to_string()));
        // It must ask for shared: an empty claim is still its own name.
        assert_eq!(put_agent("", Some(&indexer), &listed), Ok("indexer-spaces".to_string()));
        // A listed caller writes no other agent's row.
        assert!(put_agent("bob", Some(&indexer), &listed).is_err());
        // Unlisted, or with no list at all: refused.
        assert!(put_agent("shared", Some(&alice), &listed).unwrap_err().contains("alice"));
        assert!(put_agent("shared", Some(&indexer), &[]).is_err());
    }

    #[test]
    fn the_shared_writers_setting_is_a_list_of_ids_or_an_error() {
        assert_eq!(shared_writers(""), Ok(vec![]));
        assert_eq!(shared_writers("  "), Ok(vec![]));
        assert_eq!(shared_writers("indexer-spaces"), Ok(vec!["indexer-spaces".to_string()]));
        assert_eq!(shared_writers("a, b-c"), Ok(vec!["a".to_string(), "b-c".to_string()]));
        // An id the index grammar refuses cannot be listed either (F-063).
        for bad in ["a,", ",a", "a,,b", "Alice", "a b", "*", "b.c", "a_b", "0a"] {
            assert!(shared_writers(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn open_bus_items_go_only_to_the_verified_agent() {
        let alice = caller("off", Some("alice"), Some(&format!("bus-1/-/{HASH}"))).unwrap().unwrap();
        assert!(serves_bus_lane(Some(&alice), "alice"));
        assert!(!serves_bus_lane(Some(&alice), "bob"));
        assert!(!serves_bus_lane(Some(&alice), ""));
        assert!(!serves_bus_lane(None, "alice"));
    }

    #[test]
    fn the_legacy_door_never_gives_a_verified_caller() {
        let entry = format!("bus-1/42/{HASH}");
        let legacy = |setting, id, entry: Option<&str>| caller_from(Door::Legacy, open(setting), &one(id), &one(entry), &one(Some("scribe")));
        // Off (and unset): forged headers change nothing.
        for setting in ["", "off"] {
            assert_eq!(legacy(setting, Some("mallory"), Some(&entry)), Ok(None));
            assert_eq!(legacy(setting, None, None), Ok(None));
        }
        // Required: the legacy door is shut, with or without headers.
        assert_eq!(legacy("required", Some("mallory"), Some(&entry)).unwrap_err().code, DOOR_LEGACY_SHUT);
        assert_eq!(legacy("required", None, None).unwrap_err().code, DOOR_LEGACY_SHUT);
        // F-068: a typo is a settings error (500), never an open door, and
        // the error does not repeat the value.
        for bad in ["on-SECRET", "OFF", "required ", "on"] {
            let why = legacy_door_open(bad).unwrap_err();
            assert!(!why.contains("SECRET"), "{why}");
        }
    }

    #[test]
    fn the_relay_door_needs_its_headers_whatever_the_setting() {
        let entry = format!("bus-1/42/{HASH}");
        for setting in ["", "off", "required"] {
            assert_eq!(caller(setting, Some("alice"), Some(&entry)).unwrap().unwrap().id, "alice");
            assert_eq!(caller(setting, None, Some(&entry)).unwrap_err().code, DOOR_HEADER_MISSING);
            assert_eq!(caller(setting, Some("alice"), None).unwrap_err().code, DOOR_HEADER_MISSING);
        }
    }

    #[test]
    fn a_squire_is_an_optional_note() {
        let entry = one(Some(&format!("bus-1/42/{HASH}")));
        let with = |squire: &[Option<String>]| caller_from(Door::Relay, true, &one(Some("alice")), &entry, squire);
        assert_eq!(with(&[]).unwrap().unwrap().squire, "");
        assert_eq!(with(&one(Some("scribe-2"))).unwrap().unwrap().squire, "scribe-2");
        assert_eq!(with(&one(Some("scribe-2"))).unwrap().unwrap().stamp().squire, "scribe-2");
        let long = "a".repeat(25);
        for bad in ["", "-a", "Scribe", "a b", "a_b", long.as_str()] {
            assert_eq!(with(&one(Some(bad))).unwrap_err(), door_refusal(DOOR_HEADER_MALFORMED, format!("malformed header {H_SQUIRE}")), "{bad:?}");
        }
        assert_eq!(with(&[Some("a".into()), Some("b".into())]).unwrap_err().code, DOOR_HEADER_REPEATED);
        assert_eq!(with(&[None]).unwrap_err().code, DOOR_HEADER_MALFORMED);
    }

    #[test]
    fn only_an_undefined_setting_reads_as_empty() {
        use spin_sdk::variables::Error;
        assert_eq!(optional_setting("caller_headers", Ok("required".into())), Ok("required".into()));
        // A manifest from before the setting existed.
        assert_eq!(optional_setting("relay_token", Err(Error::Undefined("relay_token".into()))), Ok(String::new()));
        // A setting that could not be read never turns a check off.
        for e in [Error::Provider("down".into()), Error::InvalidName("x".into()), Error::Other("x".into())] {
            assert!(optional_setting("caller_headers", Err(e)).is_err());
        }
    }

    #[test]
    fn a_write_call_is_kept_under_its_scope() {
        assert_eq!(call_scope("memory_remember", &json!({"scope": "team"})), "team");
        assert_eq!(call_scope("memory_remember", &json!({"scope": "nowhere"})), "");
        assert_eq!(call_scope("memory_remember", &json!({})), "");
        // The one write tool whose scope has a default.
        assert_eq!(call_scope("artifact_index_put", &json!({})), "site");
        assert_eq!(call_scope("artifact_index_put", &json!({"scope": "team"})), "team");
        // F-165: the two knowledge tools are writes now, and default like the index.
        assert_eq!(call_scope("knowledge_route", &json!({"query": "q"})), "site");
        assert_eq!(call_scope("context_pack", &json!({"agent": "a", "task": "t", "scope": "team"})), "team");
    }

    #[test]
    fn by_ledger_takes_one_entry_or_one_window() {
        use ontology::LedgerQuery;
        let q = |v: Value| serde_json::from_value::<ontology::ByLedgerArgs>(v).unwrap().query();
        assert_eq!(q(json!({"scope": "site", "ledger_id": "bus-1/4"})), Ok(LedgerQuery::Entry("bus-1/4".into())));
        assert_eq!(q(json!({"scope": "site", "since": 10})), Ok(LedgerQuery::Window(10, None)));
        assert_eq!(q(json!({"scope": "site", "since": 10, "until": 10})), Ok(LedgerQuery::Window(10, Some(10))));
        for bad in [
            json!({"scope": "site"}),
            json!({"scope": "site", "until": 10}),
            json!({"scope": "site", "ledger_id": "bus-1/4", "since": 1}),
            json!({"scope": "site", "ledger_id": "bus-1/4", "until": 1}),
            json!({"scope": "site", "since": -1}),
            json!({"scope": "site", "since": 10, "until": 9}),
        ] {
            assert!(q(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_required_caller_needs_both_headers_well_formed() {
        let entry = format!("bus-1/42/{HASH}");
        let ok = caller("required", Some("red-keep"), Some(&entry)).unwrap().unwrap();
        assert_eq!((ok.id.as_str(), ok.ledger_id.as_str(), ok.request_hash.as_str()), ("red-keep", "bus-1/42", HASH));
        assert!(ok.has_ledger_entry());
        let bad = |id, entry| caller("required", id, entry).unwrap_err();
        assert_eq!(bad(None, Some(entry.as_str())), door_refusal(DOOR_HEADER_MISSING, format!("missing header {H_IDENTITY}")));
        assert_eq!(bad(Some("a"), None), door_refusal(DOOR_HEADER_MISSING, format!("missing header {H_LEDGER_ENTRY}")));
        let long_id = "a".repeat(64);
        for id in ["", "Red Keep", "a\nb", "a/b", "a:b", "-a", long_id.as_str()] {
            assert_eq!(bad(Some(id), Some(entry.as_str())), door_refusal(DOOR_HEADER_MALFORMED, format!("malformed header {H_IDENTITY}")), "{id:?}");
        }
        for entry in ["bus-1/42", "bus-1/42/short", "bus:1/42/x", ""] {
            assert_eq!(bad(Some("a"), Some(entry)).code, DOOR_HEADER_MALFORMED, "{entry:?}");
        }
        // The names kept for records with no verified author are nobody's identity.
        assert_eq!(bad(Some(store::UNATTRIBUTED), Some(entry.as_str())).code, DOOR_IDENTITY_RESERVED);
        assert_eq!(bad(Some(store::UNVERIFIED), Some(entry.as_str())).code, DOOR_IDENTITY_RESERVED);
        assert_eq!(bad(Some(knowledge::SHARED), Some(entry.as_str())).code, DOOR_IDENTITY_RESERVED);
    }

    #[test]
    fn a_repeated_or_unreadable_header_is_refused() {
        let text = |v: &str| Some(v.to_string());
        let entry = [text(&format!("bus-1/42/{HASH}"))];
        let refused = |ids: &[Option<String>]| caller_from(Door::Relay, false, ids, &entry, &[]).unwrap_err();
        let repeated = door_refusal(DOOR_HEADER_REPEATED, format!("repeated header {H_IDENTITY}"));
        assert_eq!(refused(&[text("alice"), text("mallory")]), repeated);
        assert_eq!(refused(&[text("alice"), text("alice")]), repeated);
        assert_eq!(refused(&[None]), door_refusal(DOOR_HEADER_MALFORMED, format!("malformed header {H_IDENTITY}")));
        assert_eq!(refused(&[text("alice"), None]), repeated);
        let twice = [entry[0].clone(), entry[0].clone()];
        assert_eq!(
            caller_from(Door::Relay, false, &[text("alice")], &twice, &[]).unwrap_err(),
            door_refusal(DOOR_HEADER_REPEATED, format!("repeated header {H_LEDGER_ENTRY}"))
        );
        // The legacy door: still ignored, however many there are.
        assert_eq!(caller_from(Door::Legacy, true, &[text("alice"), None], &twice, &[]), Ok(None));
    }

    #[test]
    fn a_ledger_id_is_a_relay_id_and_an_index() {
        for v in ["bus-1/0", "bus-1/42", "a/18446744073709551615"] {
            assert!(is_ledger_id(v), "{v}");
        }
        for v in ["", "bus-1", "bus-1/-", "bus-1/042", "bus-1/4/2", "Bus/4", "/4", "bus-1/", "bus-1/4 "] {
            assert!(!is_ledger_id(v), "{v:?}");
        }
    }

    #[test]
    fn a_stamp_names_the_caller_and_the_ledger_entry() {
        let c = caller("required", Some("alice"), Some(&format!("bus-1/42/{HASH}"))).unwrap().unwrap();
        let s = c.stamp();
        assert_eq!((s.written_by.as_str(), s.first_written_by.as_str(), s.updated_by.as_str()), ("alice", "alice", "alice"));
        assert_eq!((s.ledger_id.as_str(), s.request_hash.as_str()), ("bus-1/42", HASH));
    }

    #[test]
    fn a_ledger_entry_is_split_or_refused() {
        let split = |v: String| split_ledger_entry(&v);
        assert_eq!(split(format!("bus-1/0/{HASH}")), Some(("bus-1/0".into(), HASH.into())));
        assert_eq!(split(format!("bus-1/18446744073709551615/{HASH}")).map(|p| p.0), Some("bus-1/18446744073709551615".into()));
        // A read has no entry of its own.
        let read = caller("required", Some("a"), Some(&format!("bus-1/-/{HASH}"))).unwrap().unwrap();
        assert_eq!(read.ledger_id, "bus-1/-");
        assert!(!read.has_ledger_entry());
        let upper = HASH.to_uppercase();
        let short = &HASH[1..];
        for v in [
            String::new(),
            HASH.to_string(),
            format!("bus-1/{HASH}"),
            format!("/42/{HASH}"),
            format!("Bus/42/{HASH}"),
            format!("bus-1//{HASH}"),
            format!("bus-1/042/{HASH}"),
            format!("bus-1/+1/{HASH}"),
            format!("bus-1/--/{HASH}"),
            format!("bus-1/123456789012345678901/{HASH}"),
            format!("bus-1/42/{upper}"),
            format!("bus-1/42/{short}"),
            format!("bus-1/42/{HASH}/"),
            format!("bus-1/42/{HASH}/x"),
            format!(" bus-1/42/{HASH}"),
        ] {
            assert_eq!(split(v.clone()), None, "{v:?}");
        }
    }

    #[test]
    fn every_write_tool_is_a_served_tool() {
        let listed = tools_list().to_string();
        for t in WRITE_TOOLS {
            assert!(listed.contains(&format!("\"name\":\"{t}\"")), "{t} is not in tools/list");
        }
        // The lookup is a read: it needs no ledger entry and uses none.
        assert!(listed.contains("\"name\":\"memory_by_ledger\""));
        assert!(!WRITE_TOOLS.contains(&"memory_by_ledger"));
    }

    #[test]
    fn audit_key_reads_the_reply_value_and_nothing_else() {
        let reply = tool_record("stored — scope=site type=gotcha key=mem:site:ab12 decay_exempt=false".into(), "mem:site:ab12");
        assert_eq!(audit_key(&reply), "mem:site:ab12");
        // goldcloaks R1: an episode whose session id carries a `key=` word. The
        // text names the forged key first; the row gets the real one.
        let forged = tool_record(
            "episode stored — scope=site session=s key=mem:site:forged key=mem:site:ep:00aa".into(),
            "mem:site:ep:00aa",
        );
        assert_eq!(audit_key(&forged), "mem:site:ep:00aa");
        // A reply with no value names no record, whatever its text says.
        assert_eq!(audit_key(&tool_text("no memory found for key=mem:site:ff in scope=site".into())), "");
        // A rollback of a run that rolled nothing back names nothing; one that
        // did names the run, as a value the tool set.
        assert_eq!(audit_key(&tool_text("rolled back 0 promotion(s) in scope=site: ".into())), "");
        assert_eq!(audit_key(&tool_record("rolled back 2 promotion(s)".into(), "run:r7")), "run:r7");
    }

    #[test]
    fn a_session_id_is_one_word() {
        let episode = |id: &str| -> Result<(), String> {
            let a: ontology::EpisodeArgs =
                serde_json::from_value(json!({"scope": "site", "session_id": id, "created_at": 1, "text": "t"})).unwrap();
            a.validate()
        };
        for good in ["", "s1", "3f2c9e1a-7b6d-4c0e-9a51-0d2e8b7c6f10", "session:red-keep/2026-11-13", &"a".repeat(200)] {
            assert!(episode(good).is_ok(), "{good:?}");
        }
        for bad in ["s key=mem:site:forged", "a=b", "a b", "a\tb", "a\nb", "a\u{0}b", "a\u{a0}b", "a,b", "a|b", "caf\u{e9}", "\u{430}dmin", &"a".repeat(201)] {
            assert!(episode(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_applied_write_that_was_not_recorded_is_not_a_refusal() {
        let r = applied_unrecorded("the write was applied, but its audit entry failed: x".into());
        assert_eq!(r.code, Some("effect_applied"));
        assert_ne!(r.code, Some(CODE_CLASS_MISMATCH));
        assert_ne!(r.code, Some(CODE_LEDGER_REUSED));
    }

    /// The relay's tool table must class exactly these as changing state.
    #[test]
    fn the_write_tools_are_the_listed_tools_that_change_state() {
        let listed: Vec<String> =
            tools_list()["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
        for w in WRITE_TOOLS {
            assert!(listed.iter().any(|l| l == w), "{w} is not listed");
        }
        let mut reads: Vec<&str> = listed.iter().map(String::as_str).filter(|l| !WRITE_TOOLS.contains(l)).collect();
        reads.sort_unstable();
        assert_eq!(
            reads,
            [
                "artifact_search", "memory_by_ledger", "memory_candidates", "memory_episodes_since", "memory_nn",
                "memory_recall", "memory_session_brief", "memory_stats",
            ]
        );
        // F-165, the other direction: the tools the relay's signed table
        // classes above `read` (write, destroy or admin), copied from that
        // table. A tool added to either side without the other fails here.
        let mut writes: Vec<&str> = WRITE_TOOLS.to_vec();
        writes.sort_unstable();
        assert_eq!(
            writes,
            [
                "artifact_index_put", "context_pack", "knowledge_route", "memory_delete", "memory_distill_candidate",
                "memory_ingest_episode", "memory_promote", "memory_remember", "memory_resolve_candidate",
                "memory_rollback_promotion",
            ]
        );
    }

    /// F-165: a verified caller's use is counted under its own name, never the
    /// agent its arguments claim; the legacy door keeps the claim.
    #[test]
    fn a_use_is_counted_under_the_verified_caller() {
        let c = Caller {
            id: "red-keep".into(),
            ledger_id: "l1".into(),
            request_hash: "h".into(),
            squire: String::new(),
        };
        assert_eq!(counted_as("ravens", Some(&c)), "red-keep");
        assert_eq!(counted_as("", Some(&c)), "red-keep");
        assert_eq!(counted_as("ravens", None), "ravens");
    }

    #[test]
    fn ranking_defaults_are_the_measured_ones() {
        let p = RankingParams::default();
        // Production: no time decay (it buried old-but-true answers), BM25 lane
        // at 0.15 with stopwords dropped, confidence measured-neutral (0).
        assert_eq!(p.decay(0, 400 * 86_400, false), 1.0, "no age penalty by default");
        assert_eq!(p.text_weight, 0.05);
        assert!(p.stopwords);
        assert_eq!(p.confidence_factor(0.5), 1.0);
    }

    #[test]
    fn ranking_override_decay_floor_and_carveout() {
        let o = ontology::RankingOverride { half_life_days: Some(30.0), decay_floor: Some(0.5), confidence_weight: Some(0.5), ..Default::default() };
        let p = RankingParams::from_override(Some(&o));
        let now = 100 * 86_400;
        assert_eq!(p.decay(0, now, true), 1.0, "invariants never decay");
        let w = p.decay(0, now, false);
        assert!(w > 0.5 && w < 0.6, "floor holds: {w}");
        assert!(p.decay(now, now, false) > 0.99);
        assert!((p.confidence_factor(0.6) - 0.8).abs() < 1e-6);
        // Out-of-range overrides are clamped, never panic.
        let wild = ontology::RankingOverride { text_weight: Some(-3.0), rrf_k: Some(0.0), decay_floor: Some(7.0), ..Default::default() };
        let p = RankingParams::from_override(Some(&wild));
        assert_eq!((p.text_weight, p.rrf_k, p.decay_floor), (0.0, 1.0, 1.0));
    }

    #[test]
    fn stopword_terms() {
        assert_eq!(sanitize_terms_nostop("how is ingress done on the cluster"), "ingress|done|cluster");
        // Only stopwords ⇒ fall back so the lane is never silently empty.
        assert_eq!(sanitize_terms_nostop("what is it"), sanitize_terms("what is it"));
    }

    #[test]
    fn weighted_rrf_zero_weight_drops_lane_and_is_deterministic() {
        let knn = vec!["a".to_string(), "b".to_string()];
        let txt = vec!["c".to_string(), "a".to_string()];
        let f = rrf_weighted(&[(knn.clone(), 1.0), (txt.clone(), 0.0)], 60.0);
        assert_eq!(f.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), vec!["a", "b"]);
        let f = rrf_weighted(&[(knn.clone(), 1.0), (txt.clone(), 0.15)], 60.0);
        assert_eq!(f[0].0, "a", "in both lanes ⇒ first");
        assert_eq!(f, rrf_weighted(&[(knn, 1.0), (txt, 0.15)], 60.0));
    }
    // --- CU1 recall-output contract (guardrail b) ---
    // The eval harness depends on each recall line ending with a
    // `[key=mem:<scope>:<hex>]` token. This test pins that suffix so a recall
    // refactor cannot silently drop the channel the harness parses.
    #[test]
    fn recall_line_emits_key_suffix() {
        let r = rec("mem:site:ce9ca68815a9655c", "gotcha", "cilium mtu 1450 fix");
        let line = render_recall_line(&r, 0.027, true);
        assert_eq!(render_recall_line(&r, 0.027, false), "[gotcha] cilium mtu 1450 fix");
        assert!(
            line.ends_with("[key=mem:site:ce9ca68815a9655c]"),
            "recall line must end with the [key=...] token (CU1 parse contract): {line}"
        );
        // Full shape (include_keys): [entity_type] text [key=...]
        assert_eq!(
            line,
            "[gotcha] cilium mtu 1450 fix [key=mem:site:ce9ca68815a9655c]"
        );
    }

    // W-13: agents must SEE keys by default; the flag still turns them off.
    #[test]
    fn recall_include_keys_defaults_true_and_can_be_turned_off() {
        let a: RecallArgs =
            serde_json::from_value(json!({"scope": "site", "query": "q"})).unwrap();
        assert!(a.include_keys, "include_keys must default to true");
        let b: RecallArgs = serde_json::from_value(
            json!({"scope": "site", "query": "q", "include_keys": false}),
        )
        .unwrap();
        assert!(!b.include_keys, "include_keys=false must still omit the key");
        let desc = tool_schema("memory_recall")["properties"]["include_keys"]["description"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(desc.contains("default true"), "schema text must say default true: {desc}");
    }

    #[test]
    fn doc_prefix_is_plain_concatenation_and_off_by_default() {
        assert_eq!(with_prefix("", "x"), "x", "empty prefix (the default) leaves text untouched");
        assert_eq!(with_prefix("title: none | text: ", "redis on node-1"), "title: none | text: redis on node-1");
    }

    #[test]
    fn bearer_compare_is_exact() {
        assert!(ct_eq(b"secret-token", b"secret-token"));
        assert!(!ct_eq(b"secret-token", b"secret-tokeN"));
        assert!(!ct_eq(b"secret-token", b"secret-toke"));
        assert!(!ct_eq(b"", b"x"));
        assert!(ct_eq(b"", b""));
    }

    // --- published tool schemas must match what the handlers accept ---

    fn tool_schema(name: &str) -> Value {
        tools_list()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("tool {name} not published"))
            ["inputSchema"]
            .clone()
    }

    #[test]
    fn remember_schema_entity_enum_matches_ontology() {
        let s = tool_schema("memory_remember");
        let published: Vec<String> = s["properties"]["entity_type"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        // Every published value is accepted by the ontology…
        for v in &published {
            let et: ontology::EntityType = serde_json::from_value(json!(v))
                .unwrap_or_else(|e| panic!("schema advertises {v} but serde rejects it: {e}"));
            assert_eq!(et.as_str(), v);
        }
        // …and every ontology type a caller may write is published (project_state
        // was accepted but hidden, so park/resume callers had to guess).
        for v in ["invariant", "decision", "gotcha", "current_state", "component", "project_state"] {
            assert!(published.iter().any(|p| p == v), "{v} missing from memory_remember schema");
        }
    }

    #[test]
    fn recall_schema_publishes_every_accepted_field() {
        let s = tool_schema("memory_recall");
        let props = s["properties"].as_object().unwrap();
        for f in ["scope", "query", "limit", "include_episodes", "include_history", "as_of", "ranking"] {
            assert!(props.contains_key(f), "memory_recall schema hides accepted field {f}");
        }
        // And each published field really is accepted (RecallArgs denies unknown fields).
        let a: Result<RecallArgs, _> = serde_json::from_value(json!({
            "scope": "site", "query": "q", "limit": 3, "include_episodes": false,
            "include_history": true, "as_of": 1700000000
        }));
        assert!(a.is_ok(), "{:?}", a.err());
    }

    #[test]
    fn rrf_fuses_ranks() {
        let a = vec!["x".to_string(), "y".to_string()];
        let b = vec!["y".to_string(), "z".to_string()];
        let fused = rrf_weighted(&[(a, 1.0), (b, 1.0)], 60.0);
        // y appears in both lanes → ranked first.
        assert_eq!(fused[0].0, "y");
    }

    // --- QW1 brief assembly / budget (pure, no I/O) ---

    fn rec(key: &str, etype: &str, text: &str) -> store::Record {
        store::Record {
            key: key.to_string(),
            text: text.to_string(),
            entity_type: etype.to_string(),
            decay_exempt: etype == "invariant",
            active: true,
            ..Default::default()
        }
    }

    // --- CU2 fuse-stage election helpers/tests (pure, no I/O) ---

    /// A keyed CurrentState record for election tests.
    fn krec(key: &str, created_at: i64, subject: &str, relation: &str, active: bool, valid_to: i64, superseded_by: &str) -> store::Record {
        store::Record {
            key: key.to_string(),
            text: format!("text of {key}"),
            entity_type: "current_state".to_string(),
            created_at,
            decay_exempt: false,
            subject: subject.to_string(),
            relation: relation.to_string(),
            active,
            valid_to,
            superseded_by: superseded_by.to_string(),
            confidence: 1.0,
            deleted: false,
        }
    }

    /// The searches of `include_history`, `as_of` and `include_episodes` still
    /// return a deleted record's key; its text must not leave with it.
    #[test]
    fn a_tombstone_is_served_in_no_mode() {
        let old = krec("old", 100, "s", "r", false, 200, "gone");
        let mut gone = krec("gone", 200, "s", "r", false, 300, "");
        gone.deleted = true;
        let mut episode = rec("ep", "episode", "a deleted episode");
        episode.deleted = true;
        let items = || vec![(3.0, gone.clone()), (2.0, old.clone()), (1.0, episode.clone())];
        for mode in [Election::Live, Election::History, Election::AsOf(150), Election::AsOf(250)] {
            let keys: Vec<String> = elect("site", items(), mode).into_iter().map(|(_, r, _)| r.key).collect();
            assert!(!keys.iter().any(|k| k == "gone" || k == "ep"), "{mode:?} served {keys:?}");
        }
        // The older version was not deleted: history still shows it.
        assert_eq!(elect("site", items(), Election::History).len(), 1);
    }

    #[test]
    fn a188_h3_fetch_error_fails_closed() {
        let priors = vec!["a".to_string(), "b".to_string()];
        assert!(first_invariant(&priors, vec![Ok("fact".into()), Err("boom".into())]).is_err());
        assert_eq!(first_invariant(&priors, vec![Ok("fact".into()), Ok("fact".into())]), Ok(None));
        assert_eq!(
            first_invariant(&priors, vec![Ok("fact".into()), Ok("invariant".into())]),
            Ok(Some("b".to_string()))
        );
    }

    #[test]
    fn a188_m4_limits_body_and_delete_key() {
        assert_eq!((clamp_limit(0), clamp_limit(7), clamp_limit(usize::MAX)), (1, 7, 500));
        assert!(delete_key_ok("site", "mem:site:00ab"));
        assert!(delete_key_ok("site", "mem:site:ep:00ab"));
        assert!(!delete_key_ok("site", "mem:site:"));
        assert!(!delete_key_ok("site", "mem:site:zz"));
        assert!(!delete_key_ok("site", "mem:project-b:00ab"));
        assert!(!delete_key_ok("site", "mem:site:00ab*"));
        assert_eq!(MAX_BODY_BYTES, 1 << 20);
    }

    #[test]
    fn recall_filter_assembly() {
        // Default (Live): exclude episodic+candidate, exclude project_state
        // checkpoints (ADR 0019), and filter to live.
        assert_eq!(
            recall_filter(false, Election::Live),
            "-@kind:{episodic|candidate} -@entity_type:{project_state} @active:{1} "
        );
        // The project_state exclusion IS present on the default-recall path (keeps
        // CU1 green — a checkpoint never enters the candidate pool).
        assert!(recall_filter(false, Election::Live).contains("-@entity_type:{project_state}"));
        // include_history / as_of drop @active:{1} AND the project_state exclusion,
        // so the checkpoint timeline stays auditable via include_history.
        assert_eq!(recall_filter(false, Election::History), "-@kind:{episodic|candidate} ");
        assert_eq!(recall_filter(false, Election::AsOf(100)), "-@kind:{episodic|candidate} ");
        assert!(!recall_filter(false, Election::History).contains("project_state"));
        // include_episodes drops the lane exclusions (but Live still excludes
        // project_state + filters to live).
        assert_eq!(
            recall_filter(true, Election::Live),
            "-@kind:{candidate} -@entity_type:{project_state} (@active:{1}|@kind:{episodic}) "
        );
        // W-10 recall test: a new episode has kind=episodic and no `active` field, so it
        // matches include_episodes recall only through the episodic alternative; and the
        // default (curated) recall still never reaches it.
        assert!(recall_filter(true, Election::Live).contains("|@kind:{episodic}"));
        assert!(recall_filter(false, Election::Live).contains("-@kind:{episodic|candidate}"));
        assert!(!recall_filter(false, Election::Live).contains("|@kind:{episodic})"));
        assert_eq!(recall_filter(true, Election::History), "-@kind:{candidate} ");
    }

    #[test]
    fn election_argmax_created_at_default() {
        // Two versions of the same key; the newer (created_at) is the live one.
        let old = krec("mem:site:aaaa", 100, "svc:ingress", "controller", false, 200, "mem:site:bbbb");
        let new = krec("mem:site:bbbb", 200, "svc:ingress", "controller", true, 0, "");
        // Order: old first, new second — election must still pick `new`.
        let items = vec![(0.9, old), (0.8, new)];
        let out = elect("site", items, Election::Live);
        assert_eq!(out.len(), 1, "only the elected live member survives under default recall");
        assert_eq!(out[0].1.key, "mem:site:bbbb");
        assert!(out[0].2.is_none());
    }

    #[test]
    fn election_tiebreak_lexicographic_max_key() {
        // Same created_at → lexicographic-MAX key wins (total order → determinism).
        let a = krec("mem:site:aaaa", 100, "s", "r", true, 0, "");
        let b = krec("mem:site:cccc", 100, "s", "r", true, 0, "");
        let items = vec![(0.5, a), (0.5, b)];
        let out = elect("site", items, Election::Live);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1.key, "mem:site:cccc");
    }

    #[test]
    fn election_unkeyed_passthrough() {
        // Records without subject/relation are never grouped/elected.
        let items = vec![
            (0.9, rec("mem:site:u1", "gotcha", "g1")),
            (0.8, rec("mem:site:u2", "decision", "d1")),
        ];
        let out = elect("site", items, Election::Live);
        assert_eq!(out.len(), 2, "un-keyed hits pass through untouched");
        assert_eq!(out[0].1.key, "mem:site:u1");
        assert_eq!(out[1].1.key, "mem:site:u2");
    }

    #[test]
    fn election_distinct_subjects_not_merged() {
        // Two DIFFERENT subjects must remain two independent timelines.
        let a = krec("mem:site:aaaa", 100, "svc:ingress", "controller", true, 0, "");
        let b = krec("mem:site:bbbb", 100, "svc:storage", "chosen", true, 0, "");
        let out = elect("site", vec![(0.5, a), (0.5, b)], Election::Live);
        assert_eq!(out.len(), 2, "distinct subjects are distinct keys, both live");
    }

    #[test]
    fn election_history_keeps_and_annotates() {
        let old = krec("mem:site:aaaa", 100, "svc:ingress", "controller", false, 200, "mem:site:bbbb");
        let new = krec("mem:site:bbbb", 200, "svc:ingress", "controller", true, 0, "");
        let out = elect("site", vec![(0.9, old), (0.8, new)], Election::History);
        assert_eq!(out.len(), 2, "include_history returns all versions");
        // The old one is annotated with its superseder; the new one is clean.
        let annotated: Vec<_> = out.iter().filter(|(_, _, n)| n.is_some()).collect();
        assert_eq!(annotated.len(), 1);
        assert_eq!(annotated[0].1.key, "mem:site:aaaa");
        assert_eq!(annotated[0].2.as_deref(), Some("mem:site:bbbb"));
    }

    #[test]
    fn election_as_of_boundary_valid_to_exclusive() {
        // old: created 100, valid_to 200 (superseded at 200). new: created 200.
        let old = krec("mem:site:aaaa", 100, "svc:ingress", "controller", false, 200, "mem:site:bbbb");
        let new = krec("mem:site:bbbb", 200, "svc:ingress", "controller", true, 0, "");
        let mk = || vec![(0.9, old.clone()), (0.8, new.clone())];
        // as_of=150 (before supersession): the OLD version is live.
        let out = elect("site", mk(), Election::AsOf(150));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1.key, "mem:site:aaaa");
        // as_of=200 == valid_to: valid_to is EXCLUSIVE, so old is NOT live; new
        // (created_at==200 ≤ 200) IS live → new elected.
        let out = elect("site", mk(), Election::AsOf(200));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1.key, "mem:site:bbbb");
        // as_of=199 (< valid_to): old still live.
        let out = elect("site", mk(), Election::AsOf(199));
        assert_eq!(out[0].1.key, "mem:site:aaaa");
        // as_of=50 (before either existed): neither live → group empty.
        let out = elect("site", mk(), Election::AsOf(50));
        assert_eq!(out.len(), 0);
    }

    #[test]
    fn election_deterministic_two_runs_identical() {
        let mk = || vec![
            (0.9, krec("mem:site:aaaa", 100, "svc:ingress", "controller", false, 200, "mem:site:bbbb")),
            (0.8, krec("mem:site:bbbb", 200, "svc:ingress", "controller", true, 0, "")),
            (0.7, rec("mem:site:u1", "gotcha", "g1")),
        ];
        let a = elect("site", mk(), Election::Live);
        let b = elect("site", mk(), Election::Live);
        let keys = |v: &Vec<(f64, store::Record, Option<String>)>| v.iter().map(|(_, r, _)| r.key.clone()).collect::<Vec<_>>();
        assert_eq!(keys(&a), keys(&b));
    }

    /// Build the current 3-partition list in canonical BRIEF_PARTITIONS order
    /// (Invariants → Current State → recent Decisions) — the input to the
    /// list-driven `assemble_brief`.
    fn secs3(
        inv: &[store::Record],
        cur: &[store::Record],
        dec: &[store::Record],
    ) -> Vec<(&'static str, &'static str, Vec<store::Record>)> {
        vec![
            ("## Invariants", "invariant", inv.to_vec()),
            ("## Current State", "current_state", cur.to_vec()),
            ("## Recent Decisions", "decision", dec.to_vec()),
        ]
    }

    #[test]
    fn brief_clamp_budget() {
        assert_eq!(clamp_budget(50), 300);
        assert_eq!(clamp_budget(1200), 1200);
        assert_eq!(clamp_budget(99999), 1500);
    }

    #[test]
    fn brief_partition_order_and_key_prefix() {
        let inv = vec![rec("mem:h:i1", "invariant", "wired net only")];
        let cur = vec![rec("mem:h:c1", "current_state", "5 nodes live")];
        let dec = vec![rec("mem:h:d1", "decision", "drop ZFS")];
        let b = assemble_brief("site", &secs3(&inv, &cur, &dec), 1500);
        // Every line carries its [key].
        assert!(b.contains("[i1] wired net only"));
        assert!(b.contains("[c1] 5 nodes live"));
        assert!(b.contains("[d1] drop ZFS"));
        // Headers present; Invariants precede Current State precede Decisions.
        let pi = b.find("## Invariants").unwrap();
        let pc = b.find("## Current State").unwrap();
        let pd = b.find("## Recent Decisions").unwrap();
        assert!(pi < pc && pc < pd);
        assert!(b.find("[i1]").unwrap() < b.find("[c1]").unwrap());
        assert!(b.find("[c1]").unwrap() < b.find("[d1]").unwrap());
        // Whole rendered brief respects the budget estimate.
        assert!(est_tokens(b.chars().count()) <= 1500);
    }

    #[test]
    fn brief_empty_partitions_omit_headers() {
        let inv = vec![rec("mem:h:i1", "invariant", "x")];
        let b = assemble_brief("site", &secs3(&inv, &[], &[]), 1500);
        assert!(b.contains("## Invariants"));
        assert!(!b.contains("## Current State"));
        assert!(!b.contains("## Recent Decisions"));
    }

    #[test]
    fn brief_prefix_truncation_invariants_win() {
        // Many items but a small budget: only the earliest (Invariants) fit,
        // and Decisions must be dropped entirely (prefix truncation).
        let long = "z".repeat(200);
        let inv: Vec<_> = (0..5).map(|i| rec(&format!("mem:h:i{i}"), "invariant", &long)).collect();
        let dec = vec![rec("mem:h:d1", "decision", "should never appear")];
        let b = assemble_brief("site", &secs3(&inv, &[], &dec), 300);
        assert!(b.contains("## Invariants"));
        assert!(!b.contains("should never appear"));
        assert!(!b.contains("## Recent Decisions"));
        // Budget respected.
        assert!(est_tokens(b.chars().count()) <= 300, "brief overran budget");
        // A larger budget yields a strictly longer brief (criterion 2).
        let big = assemble_brief("site", &secs3(&inv, &[], &dec), 1500);
        assert!(big.chars().count() > b.chars().count());
    }

    #[test]
    fn brief_first_invariant_never_starved() {
        // A single oversized invariant with a tiny budget → still included,
        // text-truncated with an ellipsis, and the brief stays near budget.
        let huge = "w".repeat(4000);
        let inv = vec![rec("mem:h:i1", "invariant", &huge)];
        let b = assemble_brief("site", &secs3(&inv, &[], &[]), 300);
        assert!(b.contains("[i1]"));
        assert!(b.contains('…'), "expected ellipsis truncation marker");
        // Truncated to roughly the budget, not the full 4000 chars.
        assert!(est_tokens(b.chars().count()) <= 300 + 2, "should fit ~budget");
        assert!(b.chars().count() < 4000);
    }

    #[test]
    fn brief_no_invariants_header_only_when_first_overflows() {
        // No invariants; first current_state item alone exceeds budget → emit
        // the Current State header only (never an item that busts the budget).
        let huge = "q".repeat(4000);
        let cur = vec![rec("mem:h:c1", "current_state", &huge)];
        let b = assemble_brief("site", &secs3(&[], &cur, &[]), 300);
        assert!(b.contains("## Current State"));
        assert!(!b.contains("[mem:h:c1]"));
    }

    #[test]
    fn brief_sections_render_in_list_order() {
        // Proves the ORDERING SEAM: feed a REORDERED partition list (Decisions,
        // then Invariants, then Current State) and the rendered sections follow
        // the list order — nothing hardcodes Invariants-first.
        let sections = vec![
            ("## Recent Decisions", "decision", vec![rec("mem:h:d1", "decision", "drop ZFS")]),
            ("## Invariants", "invariant", vec![rec("mem:h:i1", "invariant", "wired net only")]),
            ("## Current State", "current_state", vec![rec("mem:h:c1", "current_state", "5 nodes live")]),
        ];
        let b = assemble_brief("site", &sections, 1500);
        let pd = b.find("## Recent Decisions").unwrap();
        let pi = b.find("## Invariants").unwrap();
        let pc = b.find("## Current State").unwrap();
        // Rendered order == list order, not the canonical Invariants-first order.
        assert!(pd < pi && pi < pc, "sections must render in the given list order");
        // The invariant "never starve" rule follows the invariant partition
        // wherever it sits: all three items still present under a roomy budget.
        assert!(b.contains("[d1] drop ZFS"));
        assert!(b.contains("[i1] wired net only"));
        assert!(b.contains("[c1] 5 nodes live"));
    }

    #[test]
    fn carveout_invariant_predicate_keys_on_type_not_decay_exempt() {
        // ADR 0019 §2.2 / Acceptance #2: the keyed-write carve-out refuses to
        // supersede a prior INVARIANT (→ quarantine as candidate), but supersedes
        // a prior project_state / current_state normally. The predicate keys on the
        // TYPE — a decay-exempt project_state is NOT carved out, so a 2nd park
        // supersedes the 1st (not wrongly quarantined). Invariant protection is
        // preserved (the narrowing must NOT weaken it).
        assert!(is_carveout_invariant("invariant"), "an Invariant prior is still refused");
        assert!(!is_carveout_invariant("project_state"), "a prior checkpoint is superseded normally");
        assert!(!is_carveout_invariant("current_state"));
        assert!(!is_carveout_invariant("decision"));
    }

    // --- ADR 0019: ProjectState leads the brief; sub-budget preserves the floor ---

    /// The production 4-partition list (ProjectState → Invariants → Current State
    /// → Recent Decisions) — mirrors BRIEF_PARTITIONS order.
    fn secs4(
        proj: &[store::Record],
        inv: &[store::Record],
        cur: &[store::Record],
        dec: &[store::Record],
    ) -> Vec<(&'static str, &'static str, Vec<store::Record>)> {
        vec![
            ("## Project State", "project_state", proj.to_vec()),
            ("## Invariants", "invariant", inv.to_vec()),
            ("## Current State", "current_state", cur.to_vec()),
            ("## Recent Decisions", "decision", dec.to_vec()),
        ]
    }

    #[test]
    fn brief_partitions_lead_with_project_state() {
        // The const's first partition IS the ProjectState checkpoint (prepended).
        assert_eq!(BRIEF_PARTITIONS[0].0, "## Project State");
        assert_eq!(BRIEF_PARTITIONS[0].1, "project_state");
        assert_eq!(BRIEF_PARTITIONS[0].2, PROJ_CAP);
        assert_eq!(PROJ_CAP, 1); // exactly one live checkpoint per scope
        // Invariants are still present, right after ProjectState.
        assert_eq!(BRIEF_PARTITIONS[1].1, "invariant");
        // Every entity_type in the list is a real distinct partition.
        let ets: Vec<&str> = BRIEF_PARTITIONS.iter().map(|p| p.1).collect();
        assert_eq!(ets, vec!["project_state", "invariant", "current_state", "decision"]);
    }

    #[test]
    fn brief_leads_with_project_state_then_invariants() {
        let proj = vec![rec("mem:h:p1", "project_state", "# Project site — checkpoint\n## Goal\nship it")];
        let inv = vec![rec("mem:h:i1", "invariant", "wired net only")];
        let cur = vec![rec("mem:h:c1", "current_state", "5 nodes live")];
        let b = assemble_brief("site", &secs4(&proj, &inv, &cur, &[]), 1500);
        let pp = b.find("## Project State").unwrap();
        let pi = b.find("## Invariants").unwrap();
        let pc = b.find("## Current State").unwrap();
        // The brief LEADS with the checkpoint, before Invariants/CurrentState.
        assert!(pp < pi && pi < pc, "brief must lead with ## Project State");
        assert!(b.contains("[p1]"));
        assert!(b.contains("[i1] wired net only"));
    }

    #[test]
    fn brief_project_state_subbudget_never_starves_invariants() {
        // A checkpoint whose text ALONE exceeds budget/2 (Acceptance #9): the
        // ProjectState is truncated to its reserved sub-budget, and the first
        // Invariant is STILL included (the floor is preserved).
        let huge = "z".repeat(4000);
        let proj = vec![rec("mem:h:p1", "project_state", &huge)];
        let inv = vec![rec("mem:h:i1", "invariant", "wired net only — load bearing")];
        let budget = 1200;
        let b = assemble_brief("site", &secs4(&proj, &inv, &[], &[]), budget);
        // Checkpoint present but truncated with an ellipsis (sub-budget cap).
        assert!(b.contains("[p1]"));
        assert!(b.contains('…'), "checkpoint should be text-truncated to its sub-budget");
        // The Invariant is NOT starved — it still appears after the checkpoint.
        assert!(
            b.contains("[i1] wired net only — load bearing"),
            "the Invariant floor must survive a large checkpoint: {b}"
        );
        let pp = b.find("## Project State").unwrap();
        let pi = b.find("## Invariants").unwrap();
        assert!(pp < pi);
        // Whole brief still respects the budget estimate.
        assert!(est_tokens(b.chars().count()) <= budget + 2);
    }

    #[test]
    fn brief_project_state_subbudget_floor_is_min_half_700() {
        // The reserved sub-budget is min(budget/2, 700): with a large budget the
        // 700 cap binds; with a small budget the budget/2 cap binds. Either way an
        // oversized invariant that follows a giant checkpoint is still forced in.
        let giant = "q".repeat(20_000);
        let big_inv = "w".repeat(20_000);
        let proj = vec![rec("mem:h:p1", "project_state", &giant)];
        let inv = vec![rec("mem:h:i1", "invariant", &big_inv)];
        // budget 300 → sub-budget = min(150,700) = 150; ≥150 left for the invariant.
        let b = assemble_brief("site", &secs4(&proj, &inv, &[], &[]), 300);
        assert!(b.contains("[p1]"));
        assert!(b.contains("[i1]"), "invariant floor holds at small budget: {b}");
        assert!(est_tokens(b.chars().count()) <= 300 + 2);
    }

    #[test]
    fn brief_empty_project_state_omits_header() {
        // No live checkpoint → the ProjectState header is omitted; the brief still
        // leads with Invariants (graceful — a scope that was never parked).
        let inv = vec![rec("mem:h:i1", "invariant", "wired net only")];
        let b = assemble_brief("site", &secs4(&[], &inv, &[], &[]), 1500);
        assert!(!b.contains("## Project State"));
        assert!(b.contains("## Invariants"));
    }
}
