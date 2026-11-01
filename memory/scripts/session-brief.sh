#!/usr/bin/env bash
# session-brief — SessionStart hook (QW1 / ADR 0016). Proactively inject a
# small, deterministic, token-budgeted brief of the active scope's load-bearing
# knowledge (Invariants → Current State → recent Decisions) at session start.
#
# Portable: bash + jq + curl (the only runtime common to the agent pod [node]
# and host [python] sessions). Reads the SessionStart hook JSON on stdin
# ({cwd, session_id}), maps cwd→scope with the SAME keyword map as the harvester,
# calls memory_session_brief, and emits:
#   {"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"<brief>"}}
#
# FAIL-CLOSED: any failure (timeout, non-200, empty result, missing token) →
# empty additionalContext. A brief being unavailable must NEVER block or delay
# session start (principle 5). The brief path is no-embed, so it returns even
# with Ollama down.
#
# Env: MEMORY_URL (default: in-cluster svc), MEMORY_TOKEN, MEMORY_SCOPE (override),
#      MEMORY_BUDGET (default 1200).
set -uo pipefail

MEMORY_URL="${MEMORY_URL:-http://claude-memory.claude-memory.svc.cluster.local/mcp}"
TOKEN="${MEMORY_TOKEN:-}"
BUDGET="${MEMORY_BUDGET:-1200}"

emit_empty() {
  jq -nc '{hookSpecificOutput:{hookEventName:"SessionStart",additionalContext:""}}'
  exit 0
}

# scope_for comes from the ONE shared map (scope-map.sh, installed next to this
# script; SCOPE_MAP overrides the location). Missing map → empty brief: never
# guess a scope, never block session start.
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCOPE_MAP="${SCOPE_MAP:-$SELF_DIR/scope-map.sh}"
# shellcheck source=scope-map.sh
[[ -f "$SCOPE_MAP" ]] && . "$SCOPE_MAP"
declare -F scope_for >/dev/null || emit_empty

command -v jq >/dev/null 2>&1 || exit 0   # no jq → emit nothing, don't block
[[ -z "$TOKEN" ]] && emit_empty

hook=$(cat)
cwd=$(jq -r '.cwd // empty' <<<"$hook" 2>/dev/null || true)
scope=$(scope_for "${cwd:-site}")
[[ "$scope" == "project-b" ]] && emit_empty   # hard-isolated, disabled scope

payload=$(jq -nc --arg s "$scope" --argjson b "$BUDGET" \
  '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"memory_session_brief",arguments:{scope:$s,token_budget:$b}}}')

resp=$(curl -s -m10 -X POST "$MEMORY_URL" \
  -H "authorization: Bearer $TOKEN" -H "content-type: application/json" \
  -d "$payload" 2>/dev/null) || emit_empty

# Extract the tool text; anything unexpected → empty (fail-closed).
brief=$(jq -r '.result.content[0].text // empty' <<<"$resp" 2>/dev/null || true)
[[ -z "$brief" ]] && emit_empty

# jq --arg passes the (arbitrary) brief text safely — no interpolation, so it
# cannot break the JSON or inject control chars.
jq -nc --arg ctx "$brief" \
  '{hookSpecificOutput:{hookEventName:"SessionStart",additionalContext:$ctx}}'
exit 0
