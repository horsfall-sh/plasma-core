// SPDX-License-Identifier: AGPL-3.0-only

//! claude-memory — pure-Wasm agent-memory MCP service on Spin.
//! Phase 1: MCP surface + typed ontology + policy gateway + embedder.
//! Persistence (Redis) is Phase 2 — the store calls are stubbed here.

mod embedder;
mod ontology;

use embedder::{Embedder, OllamaEmbedder};
use ontology::{RecallArgs, RememberArgs};
use serde_json::{Value, json};
use spin_sdk::http::{HeaderMap, HeaderName, HeaderValue, IntoResponse, Method, Request, StatusCode};
use spin_sdk::http_service;

const PROTOCOL_VERSION: &str = "2024-11-05";

#[http_service]
async fn handle(req: Request) -> impl IntoResponse {
    // Route: MCP lives at /mcp (the trigger is a catch-all).
    if !req.uri().path().ends_with("/mcp") {
        return resp(StatusCode::NOT_FOUND, "text/plain", "not found".into());
    }
    if *req.method() != Method::POST {
        return resp(StatusCode::METHOD_NOT_ALLOWED, "text/plain", "method not allowed".into());
    }

    // --- policy gateway, step 1: bearer auth ---
    let expected = spin_sdk::variables::get("bearer_token").await.unwrap_or_default();
    let presented = req
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    if expected.is_empty() || presented != expected {
        return resp(StatusCode::UNAUTHORIZED, "text/plain", "unauthorized".into());
    }

    // --- parse JSON-RPC ---
    let rpc: Value = match serde_json::from_slice(req.body()) {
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

    let result: Result<Value, String> = match method {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "claude-memory", "version": "0.1.0" }
        })),
        "tools/list" => Ok(tools_list()),
        "tools/call" => tools_call(params).await,
        _ => Err(format!("method not found: {method}")),
    };

    match result {
        Ok(r) => json_resp(json!({"jsonrpc":"2.0","id":id,"result":r})),
        Err(e) => json_resp(rpc_error(id, -32603, &e)),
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
                    "scope": {"type":"string","enum":["project-a","project-b","project-c","project-d","site"]},
                    "entity_type": {"type":"string","enum":["invariant","decision","gotcha","current_state","component"]},
                    "text": {"type":"string"},
                    "rationale": {"type":"string"},
                    "root_cause": {"type":"string"},
                    "source": {"type":"string"}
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
                    "scope": {"type":"string","enum":["project-a","project-b","project-c","project-d","site"]},
                    "query": {"type":"string"},
                    "limit": {"type":"integer"}
                }
            }
        }
    ]})
}

async fn tools_call(params: Value) -> Result<Value, String> {
    let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or(json!({}));
    match name {
        "memory_remember" => {
            // serde IS the schema gate: malformed payloads rejected here.
            let a: RememberArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            a.validate()?; // write-discipline gate
            let vec = embedder_from_vars().await?.embed(&a.text).await.map_err(|e| e.to_string())?;
            // TODO(Phase 2): persist {vec, text, scope, entity_type, created_at,
            // decay_exempt} to Redis with FT vector index.
            Ok(tool_text(format!(
                "accepted (Phase1: not yet persisted) — scope={} type={} dim={} decay_exempt={}",
                a.scope.as_str(),
                a.entity_type.as_str(),
                vec.len(),
                a.entity_type.decay_exempt()
            )))
        }
        "memory_recall" => {
            let a: RecallArgs =
                serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))?;
            if !a.scope.is_enabled() {
                return Err(format!("scope '{}' is disabled", a.scope.as_str()));
            }
            let vec = embedder_from_vars().await?.embed(&a.query).await.map_err(|e| e.to_string())?;
            // TODO(Phase 2/3): KNN + full-text against scope, fuse, decay-weight.
            Ok(tool_text(format!(
                "query embedded (Phase1: retrieval not wired) — scope={} dim={} limit={}",
                a.scope.as_str(),
                vec.len(),
                a.limit
            )))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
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
fn rpc_error(id: Value, code: i32, msg: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } })
}
