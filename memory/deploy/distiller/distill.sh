#!/usr/bin/env bash
# BB1 distiller — the harvester's write-back loop (spec: BB1-distillation.md, ADR 0018).
#
# Reads NEW session history since a per-transcript watermark, reconstructs the
# FULL multi-turn session segment from the raw transcript JSONL (finding a — the
# lossy per-turn episode is NOT the input), asks a scheduled `claude -p` headless
# session to distil it into TYPED candidates (each with a VERBATIM evidence span
# or DROPPED — finding c), dedups each against curated neighbours on the RAW
# cosine distance (finding b), classifies a Mem0 route, and QUEUES survivors into
# the kind=candidate quarantine lane via memory_distill_candidate. Nothing is
# promoted to curated — promotion is HUMAN-ONLY via /pm-sync (ADR 0018 gate).
#
# Engine  : `claude -p` (NOT a cluster SLM — ADR 0018). Off the CPU path, on the
#           agent's existing Claude-API egress. No new egress hole.
# Schedule: nightly off-peak (03:00 local) — see install-distiller-cron.sh.
# Safety  : project-b is EXCLUDED AT THE SOURCE (fail-closed) — a project-b / indeterminate
#           scope transcript is NEVER read into a claude -p batch. memory_episodes_
#           since also rejects scope=project-b and appends -@scope:{project-b} server-side.
# Idempotent: the per-transcript .offset advances only on processed turns; a
#           re-run with no new activity does no work and writes no candidate.
#
# Env: MEMORY_URL, MEMORY_TOKEN (required), MEMORY_SCOPE (optional override),
#      NEAR_DUP_COSINE (default 0.10 — PM-set, conservative; a candidate whose
#      nearest curated neighbour is within this raw cosine distance is a NOOP/drop),
#      DISTILL_LIMIT (max transcripts/run), DISTILL_DEBUG.
#
# Deps: bash, jq, curl, claude (headless). Mirrors harvester/harvest.sh patterns.
set -uo pipefail

MEMORY_URL="${MEMORY_URL:-http://claude-memory.claude-memory.svc.cluster.local/mcp}"
TOKEN="${MEMORY_TOKEN:-}"
STATE_DIR="${HOME}/.claude/distiller-state"
NEAR_DUP_COSINE="${NEAR_DUP_COSINE:-0.10}"
PROJECTS="${CLAUDE_PROJECTS:-$HOME/.claude/projects}"
mkdir -p "$STATE_DIR"

log() { [[ -n "${DISTILL_DEBUG:-}" ]] && echo "[distill] $*" >&2 || true; }
die() { echo "[distill] FATAL: $*" >&2; exit 1; }
[[ -n "$TOKEN" ]] || die "MEMORY_TOKEN is required"
# Engine (AUTOLEARN §2.2): CLAUDE_ENGINE=local (claude -p here, with this pod's
# own credential) or exec:<deployment> (claude -p inside that agent pod via
# kubectl exec, using ITS credential — no shared OAuth token). The engine runs
# in /tmp/autolearn-engine so the harvester never re-ingests its sessions.
CLAUDE_ENGINE="${CLAUDE_ENGINE:-local}"
engine() {
  case "$CLAUDE_ENGINE" in
    local) (mkdir -p /tmp/autolearn-engine && cd /tmp/autolearn-engine && claude -p) ;;
    exec:*) kubectl exec -i -n example-agent "deploy/${CLAUDE_ENGINE#exec:}" -c "${CLAUDE_ENGINE#exec:}" -- \
              bash -lc 'mkdir -p /tmp/autolearn-engine && cd /tmp/autolearn-engine && claude -p' ;;
    *) echo "unknown CLAUDE_ENGINE=$CLAUDE_ENGINE" >&2; return 1 ;;
  esac
}
if [[ "$CLAUDE_ENGINE" == local ]]; then command -v claude >/dev/null || die "claude CLI (the distiller engine) not found"; fi
command -v jq >/dev/null || die "jq not found"

# --- scope assignment: the ONE shared map, services/claude-memory/scripts/
# scope-map.sh. project-b is matched first there; the project-b guard below refuses it. ---
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for _m in "${SCOPE_MAP:-}" "$SELF_DIR/scope-map.sh" "$SELF_DIR/../../../services/claude-memory/scripts/scope-map.sh"; do
  [[ -n "$_m" && -f "$_m" ]] && { . "$_m"; break; }
done
declare -F scope_for >/dev/null || die "scope-map.sh not found (set SCOPE_MAP) — refusing to guess scopes"

mcp() { # mcp <json-payload> -> raw response body
  curl -s -m 60 -X POST "$MEMORY_URL" \
    -H "authorization: Bearer $TOKEN" -H "content-type: application/json" -d "$1"
}
# Pull the MCP tool text out of a JSON-RPC result (or "" on error).
mcp_text() { jq -r 'try (.result.content[0].text) // ""' 2>/dev/null; }

# --- FULL multi-turn segment reconstruction (finding a) ---------------------
# For each user PROMPT turn, capture the prompt AND the concatenation of the
# LATER assistant text turns (the conclusion + the *why* the per-turn episode
# truncates away). Tool calls are summarised inline. Output: one JSON object per
# segment: {ts, prompt, assistant}.
read -r -d '' SEG_JQ <<'JQ' || true
def txt($c): $c | if type=="string" then . else ([.[]?|select(.type=="text")|.text]|join("\n")) end;
def is_prompt: .type=="user" and (.message.content
  | if type=="string" then (length>0)
    elif type=="array" then ((any(.[];.type=="text")) and (all(.[];.type!="tool_result")))
    else false end);
[ reduce .[] as $e ([];
    if ($e|is_prompt) then . + [{ts:($e.timestamp//""), prompt: (txt($e.message.content)), assistant: ""}]
    elif (length>0 and $e.type=="assistant") then
      (.[-1].assistant += ((txt($e.message.content)) + "\n"
        + ([ $e.message.content[]? | select(.type=="tool_use")
             | ("[tool:" + .name + "]") ] | join(" ")) + "\n"))
    else . end)
  | .[] ]
JQ

# --- the distillation prompt fed to `claude -p` -----------------------------
# STRICT JSON out. Evidence-or-drop is instructed here AND re-checked in bash.
build_prompt() {
  local scope="$1" segment="$2"
  cat <<EOF
You are the claude-memory distiller. Extract at most 3 DURABLE, curation-worthy
memories from the session segment below (scope: ${scope}). Types: invariant,
decision, gotcha, current_state, component. Each "text" must be SELF-CONTAINED:
name the system/host/file it is about and include the why, so it is useful to a
future reader who never saw this session.

HARD RULES (violating any means DROP the item, never fabricate):
- Every item MUST include "evidence": a VERBATIM substring copied from the
  segment that backs the claim. If no verbatim span supports it, DROP the item.
- A "decision" MUST include "rationale" (the why), backed by the evidence span.
- A "gotcha" MUST include "root_cause", backed by the evidence span.
- Prefer DROPPING over guessing. An empty list is a correct, expected answer.
- "confidence" in [0,1]. "route" is "add" (new fact) — you may NOT emit update/
  delete; those are human-gated.

Output ONLY this JSON (no prose, no markdown fences):
{"candidates":[{"entity_type":"...","text":"...","confidence":0.0,"evidence":"...","route":"add","rationale":"...","root_cause":"..."}]}

SESSION SEGMENT:
${segment}
EOF
}

# Extract a JSON object from claude's stdout (strip fences / leading prose).
extract_json() {
  sed -e 's/^```json//' -e 's/^```//' | tr -d '\r' \
    | awk 'BEGIN{d=0;s=0} { for(i=1;i<=length($0);i++){c=substr($0,i,1); if(c=="{"){d++;s=1} if(s)printf "%s",c; if(c=="}"){d--; if(d==0&&s){print "";exit}}} if(s)print ""}'
}

# Dedup one candidate on RAW cosine distance (finding b). Echoes "drop" if the
# nearest curated neighbour is within NEAR_DUP_COSINE, else "keep".
dedup_decision() {
  local scope="$1" text="$2" payload resp nearest
  payload=$(jq -nc --arg s "$scope" --arg t "$text" \
    '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"memory_nn",arguments:{scope:$s,text:$t,k:3}}}')
  resp=$(mcp "$payload" | mcp_text)
  nearest=$(grep -oE 'cosine_distance=[0-9.]+' <<<"$resp" | head -1 | cut -d= -f2)
  [[ -z "$nearest" ]] && { echo keep; return; }   # no curated neighbour → novel → keep
  awk -v n="$nearest" -v thr="$NEAR_DUP_COSINE" 'BEGIN{ if(n<thr) print "drop"; else print "keep" }'
}

# Evidence-or-drop + raw-cosine dedup + queue, for one model reply. Echoes the
# number queued. Shared by the transcript and the --from-store modes.
queue_candidates() {
  local scope="$1" segment="$2" candidates="$3" derived_json="$4" n=0 cnt
  cnt=$(jq 'length' <<<"$candidates" 2>/dev/null || echo 0)
  local i
  for ((i=0; i<cnt; i++)); do
    local c etype text conf evidence route rationale rootcause
    c=$(jq -c ".[$i]" <<<"$candidates")
    etype=$(jq -r '.entity_type // ""' <<<"$c")
    text=$(jq -r '.text // ""' <<<"$c")
    conf=$(jq -r '.confidence // 0.5' <<<"$c")
    evidence=$(jq -r '.evidence // ""' <<<"$c")
    route=$(jq -r 'if (.route=="update" or .route=="delete") then "add" else (.route // "add") end' <<<"$c")
    rationale=$(jq -r '.rationale // ""' <<<"$c")
    rootcause=$(jq -r '.root_cause // ""' <<<"$c")

    # Evidence-or-drop (finding c) — the segment must contain the verbatim span.
    if [[ -z "${evidence// }" ]]; then log "  DROP (no evidence): $text"; continue; fi
    if ! grep -qF "$evidence" <<<"$segment"; then log "  DROP (evidence not verbatim): $text"; continue; fi
    [[ -z "${text// }" ]] && continue

    # Dedup on raw cosine distance (finding b).
    if [[ "$(dedup_decision "$scope" "$text")" == "drop" ]]; then
      log "  NOOP (near-duplicate of curated): $text"; continue
    fi

    # Queue the candidate (kind=candidate; human promotion only).
    local wp resp
    wp=$(jq -nc --arg s "$scope" --arg et "$etype" --arg t "$text" --argjson cf "$conf" \
        --argjson df "$derived_json" --arg rt "$route" --arg ev "$evidence" \
        --arg ra "$rationale" --arg rc "$rootcause" '
      {jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"memory_distill_candidate",
        arguments:( {scope:$s,entity_type:$et,text:$t,confidence:$cf,derived_from:$df,route:$rt,evidence:$ev}
          + (if $ra!="" then {rationale:$ra} else {} end)
          + (if $rc!="" then {root_cause:$rc} else {} end) )}}')
    resp=$(mcp "$wp" | mcp_text)
    if grep -q "candidate queued" <<<"$resp"; then n=$((n+1)); log "  QUEUED: $text"; else log "  WRITE FAILED: $resp"; fi
  done

  echo "$n"
}

# --- process one transcript file --------------------------------------------
distill_file() {
  local file="$1" hint="$2" sess="$3"
  [[ -f "$file" ]] || return 0

  local scope; scope=$(scope_for "$hint")
  # FAIL-CLOSED project-b / indeterminate guard: never read a project-b or project-b-tagged
  # transcript into a claude -p batch (ADR 0018 source exclusion).
  if [[ "$scope" == "project-b" || "${hint,,}" == *project-b* || "${file,,}" == *project-b* ]]; then
    log "SKIP (project-b / indeterminate scope, fail-closed): $file"
    return 0
  fi

  local key statef last segs total
  key=$(basename "$file" | tr -c 'a-zA-Z0-9._-' '_')
  statef="$STATE_DIR/$key.offset"
  last=$(cat "$statef" 2>/dev/null || echo 0)
  segs=$(jq -s "$SEG_JQ" "$file" 2>/dev/null) || return 0
  total=$(jq 'length' <<<"$segs" 2>/dev/null || echo 0)
  [[ "$total" -le "$last" ]] && { log "no new turns: $file ($total<=$last)"; return 0; }

  # Reconstruct the NEW multi-turn segment (turns [last,total)).
  local segment
  segment=$(jq -r ".[${last}:${total}] | map(\"PROMPT: \" + .prompt + \"\nOUTCOME: \" + .assistant) | join(\"\n---\n\")" <<<"$segs")
  [[ -z "${segment// }" ]] && { echo "$total" > "$statef"; return 0; }

  # derived_from lineage: the session + the source episode keys for this session.
  local ep_payload ep_keys derived_json
  # Enumerate from this segment's first turn (minus 1h clock slack), not epoch 0 —
  # with since=0 the 500-row page holds only the scope's oldest history.
  local seg_ts seg_since
  seg_ts=$(jq -r ".[${last}].ts // \"\"" <<<"$segs")
  seg_since=$(( $(date -d "$seg_ts" +%s 2>/dev/null || echo 3600) - 3600 ))
  (( seg_since < 0 )) && seg_since=0
  ep_payload=$(jq -nc --arg s "$scope" --argjson since "$seg_since" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"memory_episodes_since",arguments:{scope:$s,since:$since,limit:500}}}')
  # Lines are "created_at<TAB>session_id<TAB>[key=…]": keep ONLY this session's
  # episodes. (Previously it took the scope's 20 OLDEST episodes regardless of
  # session, so every candidate's lineage pointed at unrelated sessions.)
  ep_keys=$(mcp "$ep_payload" | mcp_text | awk -F'\t' -v s="$sess" '$2==s' \
    | grep -oE 'key=mem:[a-z]+:ep:[0-9a-f]+' | sed 's/key=//' | head -20)
  derived_json=$(jq -nc --arg sid "$sess" --arg eps "$ep_keys" \
    '[ "session:" + $sid ] + ( $eps | split("\n") | map(select(length>0)) )')

  log "distilling $file scope=$scope turns[$last:$total]"
  local raw candidates n=0
  raw=$(build_prompt "$scope" "$segment" | engine 2>/dev/null | extract_json)
  candidates=$(jq -c '.candidates // []' <<<"$raw" 2>/dev/null) || candidates="[]"
  local cnt; cnt=$(jq 'length' <<<"$candidates" 2>/dev/null || echo 0)
  log "  model returned $cnt candidate(s)"

  n=$(queue_candidates "$scope" "$segment" "$candidates" "$derived_json")

  # Advance the watermark idempotently (only after processing).
  echo "$total" > "$statef"
  echo "$n"
}

# --- sweep (mirrors harvester --all) ----------------------------------------
main() {
  local base="$PROJECTS" total=0 files=0
  for dir in "$base"/*/; do
    [[ -d "$dir" ]] || continue
    for f in "$dir"*.jsonl; do
      [[ -f "$f" ]] || continue
      [[ -n "${DISTILL_LIMIT:-}" && "$files" -ge "$DISTILL_LIMIT" ]] && break 2
      n=$(distill_file "$f" "$(basename "$dir")" "$(basename "$f" .jsonl)")
      total=$((total + ${n:-0})); files=$((files+1))
    done
  done
  echo "distilled $total candidate(s) from $files transcript(s) — all QUEUED (kind=candidate), none promoted"
}

# --- central mode (AUTOLEARN §2.2): distill from the STORE, not local JSONL ---
# For each scope: episodes since the per-scope watermark (with text), grouped by
# session, one engine call per session segment (cap DISTILL_MAX_SESSIONS). The
# watermark advances to the first episode of the first UNprocessed session, so
# nothing is skipped when the cap is hit. State: $AUTOLEARN_STATE/distill-<scope>.since
from_store() {
  local state="${AUTOLEARN_STATE:-$HOME/.claude/distiller-state}" scopes="${AUTOLEARN_SCOPES:-site team project-a project-c project-d}"
  local max="${DISTILL_MAX_SESSIONS:-25}" backfill="${DISTILL_BACKFILL_DAYS:-7}" grand=0 sessions_done=0
  mkdir -p "$state"
  local scope
  for scope in $scopes; do
    [[ "$scope" == project-b ]] && continue
    local wf="$state/distill-$scope.since" since
    since=$(cat "$wf" 2>/dev/null || echo $(( $(date +%s) - backfill*86400 )))
    local body
    body=$(mcp "$(jq -nc --arg s "$scope" --argjson t "$since" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"memory_episodes_since",arguments:{scope:$s,since:$t,limit:500,include_text:true}}}')" | mcp_text)
    [[ -z "$body" ]] && { log "$scope: store unreachable — watermark kept"; continue; }
    # Skip the pipeline's own report episodes (session autolearn-*).
    local eps; eps=$(tail -n +2 <<<"$body" | jq -sc '[.[] | select(type=="object") | select(.session_id|startswith("autolearn-")|not)]' 2>/dev/null || echo '[]')
    local neps; neps=$(jq 'length' <<<"$eps")
    [[ "$neps" -eq 0 ]] && { log "$scope: no new episodes since $since"; continue; }
    # sessions in order of first appearance
    local sids; sids=$(jq -r '[.[].session_id] | reduce .[] as $x ([]; if index($x) then . else . + [$x] end) | .[]' <<<"$eps")
    local next_since="" sid scope_n=0
    while IFS= read -r sid; do
      [[ -z "$sid" ]] && continue
      if (( sessions_done >= max )); then
        next_since=$(jq -r --arg s "$sid" '[.[] | select(.session_id==$s)][0].created_at' <<<"$eps"); break
      fi
      local segment derived_json raw candidates n
      segment=$(jq -r --arg s "$sid" '[.[] | select(.session_id==$s) | .text] | join("\n---\n")' <<<"$eps" | tail -c 12000)
      derived_json=$(jq -c --arg s "$sid" '["session:" + $s] + ([.[] | select(.session_id==$s) | .key][0:20])' <<<"$eps")
      raw=$(build_prompt "$scope" "$segment" | engine 2>/dev/null | extract_json)
      if [[ -z "$raw" ]]; then
        log "$scope/$sid: engine unavailable — stopping, watermark held here"
        next_since=$(jq -r --arg s "$sid" '[.[] | select(.session_id==$s)][0].created_at' <<<"$eps"); ENGINE_FAILED=1; break
      fi
      candidates=$(jq -c '.candidates // []' <<<"$raw" 2>/dev/null) || candidates="[]"
      n=$(queue_candidates "$scope" "$segment" "$candidates" "$derived_json")
      scope_n=$((scope_n + ${n:-0})); sessions_done=$((sessions_done+1))
    done <<<"$sids"
    [[ -z "$next_since" ]] && next_since=$(( $(jq '[.[].created_at] | max' <<<"$eps") + 1 ))
    echo "$next_since" > "$wf"
    grand=$((grand + scope_n))
    echo "distill scope=$scope episodes=$neps queued=$scope_n watermark=$next_since"
  done
  echo "distilled $grand candidate(s) from $sessions_done session(s) — all QUEUED (kind=candidate)"
  [[ -n "${ENGINE_FAILED:-}" ]] && return 3
  return 0
}

if [[ "${1:-}" == "--from-store" ]]; then from_store; exit $?; fi
main "$@"
