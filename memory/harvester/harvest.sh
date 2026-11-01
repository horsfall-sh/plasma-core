#!/usr/bin/env bash
# memory-harvester — push Claude session history to claude-memory as per-turn
# EPISODES (episodic lane). Portable: bash + jq + curl (present in both the
# in-cluster agent pod and host sessions). Idempotent (content-addressed keys)
# + incremental (per-transcript segment count).
#
#   Stop-hook mode: hook JSON on stdin ({transcript_path, session_id, cwd})
#   Backstop mode:  harvest.sh --all   (sweeps ~/.claude/projects/*/*.jsonl)
#
# Env: MEMORY_URL, MEMORY_TOKEN, MEMORY_SCOPE (optional override).
set -uo pipefail
MEMORY_URL="${MEMORY_URL:-http://claude-memory.claude-memory.svc.cluster.local/mcp}"
TOKEN="${MEMORY_TOKEN:-}"
STATE_DIR="${HOME}/.claude/harvester-state"
mkdir -p "$STATE_DIR"

# The ONE shared scope map (fixes the drift where team → site and
# project-b → site). Look next to this script, then in the repo layout; SCOPE_MAP
# overrides. FAIL CLOSED if it is missing: misfiling a session into the wrong
# scope is worse than not harvesting it.
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for _m in "${SCOPE_MAP:-}" "$SELF_DIR/scope-map.sh" "$SELF_DIR/../scripts/scope-map.sh"; do
  [[ -n "$_m" && -f "$_m" ]] && { . "$_m"; break; }
done
declare -F scope_for >/dev/null || { echo "harvest: scope-map.sh not found — refusing to guess scopes" >&2; exit 0; }

read -r -d '' JQ_PROG <<'JQ' || true
def prompt_text: .message.content | if type=="string" then . else ([.[]?|select(.type=="text")|.text]|join("\n")) end;
def is_prompt: .type=="user" and (.message.content | if type=="string" then (length>0) elif type=="array" then ((any(.[];.type=="text")) and (all(.[];.type!="tool_result"))) else false end);
[ reduce .[] as $e ([];
   if ($e|is_prompt) then . + [{ts:($e.timestamp//""), prompt:(($e|prompt_text)[0:600]), cmds:[]}]
   elif (length>0 and ($e.type=="assistant")) then
     (.[-1].cmds += [ $e.message.content[]? | select(.type=="tool_use")
        | (if .name=="Bash" then ((.input.command//"")|split("\n")[0][0:100])
           elif (.name=="Edit" or .name=="Write") then (.name+" "+(.input.file_path//""))
           else .name end) ])
   else . end)
| .[] | {ts, prompt, cmds:(.cmds[0:8])} ]
JQ

harvest_file() {
  local file="$1" hint="$2" sess="$3"
  [[ -f "$file" ]] || return 0
  local key statef last scope eps total
  key=$(basename "$file" | tr -c 'a-zA-Z0-9._-' '_')
  statef="$STATE_DIR/$key.count"
  last=$(cat "$statef" 2>/dev/null || echo 0)
  scope=$(scope_for "$hint")
  # project-b is hard-isolated (disabled server-side): never send its transcripts.
  if [[ "$scope" == "project-b" || "${file,,}" == *project-b* ]]; then echo 0; return 0; fi
  eps=$(jq -s "$JQ_PROG" "$file" 2>/dev/null) || return 0
  total=$(jq 'length' <<<"$eps" 2>/dev/null || echo 0)
  [[ "$total" -le "$last" ]] && { echo 0; return 0; }
  local i n=0
  for ((i=last; i<total; i++)); do
    local seg ts epoch text payload
    seg=$(jq -c ".[$i]" <<<"$eps")
    ts=$(jq -r '.ts' <<<"$seg")
    epoch=$(date -d "$ts" +%s 2>/dev/null || date +%s)
    text=$(jq -r '"PROMPT: " + .prompt + "\nACTIONS: " + (.cmds|length|tostring) + " tool call(s)" + (if (.cmds|length)>0 then " — " + (.cmds|join(" ; ")) else "" end)' <<<"$seg")
    payload=$(jq -nc --arg s "$scope" --arg sid "$sess" --argjson ca "$epoch" --arg t "$text" \
      '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"memory_ingest_episode",arguments:{scope:$s,session_id:$sid,created_at:$ca,text:$t}}}')
    curl -s -m20 -X POST "$MEMORY_URL" -H "authorization: Bearer $TOKEN" -H "content-type: application/json" -d "$payload" | grep -q "episode stored" && n=$((n+1))
  done
  echo "$total" > "$statef"
  echo "$n"
}

if [[ "${1:-}" == "--all" ]]; then
  base="$HOME/.claude/projects"; total=0
  for dir in "$base"/*/; do
    [[ -d "$dir" ]] || continue
    for f in "$dir"*.jsonl; do
      [[ -f "$f" ]] || continue
      n=$(harvest_file "$f" "$(basename "$dir")" "$(basename "$f" .jsonl)")
      total=$((total + ${n:-0}))
    done
  done
  echo "harvested $total new episode(s)"
else
  hook=$(cat)
  file=$(jq -r '.transcript_path // empty' <<<"$hook" 2>/dev/null)
  sess=$(jq -r '.session_id // empty' <<<"$hook" 2>/dev/null)
  cwd=$(jq -r '.cwd // empty' <<<"$hook" 2>/dev/null)
  [[ -z "$file" ]] && exit 0
  n=$(harvest_file "$file" "${cwd:-$file}" "${sess:-$(basename "$file" .jsonl)}")
  [[ -n "${HARVEST_DEBUG:-}" ]] && echo "harvested ${n:-0} episode(s)" >&2
  exit 0
fi
