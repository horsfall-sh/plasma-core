#!/usr/bin/env bash
# memory-harvester v2 — push Claude session history to claude-memory as per-turn
# EPISODES (episodic lane). Portable: bash ≥3.2 (macOS /bin/bash) + jq + curl.
# Idempotent (content-addressed keys) + incremental (per-transcript turn count).
#
#   Stop/SessionEnd hook: hook JSON on stdin ({transcript_path, session_id, cwd})
#   Backstop sweep:       harvest.sh --all              (~/.claude/projects/*/*.jsonl)
#   Detached backstop:    harvest.sh --all --background (returns immediately; for
#                         SessionStart, so sessions killed mid-flight — e.g. a pod
#                         evicted by DiskPressure — are picked up next start)
#
# v2 (AUTOLEARN §2.1): each episode carries PROMPT + OUTCOME (the turn's final
# assistant text) + ACTIONS, so the central distiller can work from the store;
# secrets are redacted BEFORE anything leaves the machine; the pipeline's own
# `claude -p` sessions (project dir *autolearn-engine*) are never harvested;
# project-b is never sent.
#
# Env: MEMORY_URL, MEMORY_TOKEN, MEMORY_SCOPE (override), SCOPE_MAP (map path),
#      HARVEST_MAX_BYTES (per-run read cap, default 16 MiB),
#      HARVEST_DEBUG=1 (stderr counts), HARVEST_PROJECTS (default ~/.claude/projects).
set -uo pipefail
MEMORY_URL="${MEMORY_URL:-http://claude-memory.claude-memory.svc.cluster.local/mcp}"
TOKEN="${MEMORY_TOKEN:-}"
STATE_DIR="${HOME}/.claude/harvester-state"
PROJECTS="${HARVEST_PROJECTS:-$HOME/.claude/projects}"
mkdir -p "$STATE_DIR"
# Input cap per run (bytes of whole lines read from the saved offset).
MAX_BYTES="${HARVEST_MAX_BYTES:-16777216}"

# The ONE shared scope map. FAIL CLOSED if missing: misfiling a session into
# the wrong scope is worse than not harvesting it.
SELF="${BASH_SOURCE[0]}"
SELF_DIR="$(cd "$(dirname "$SELF")" && pwd)"
for _m in "${SCOPE_MAP:-}" "$SELF_DIR/scope-map.sh" "$SELF_DIR/../scripts/scope-map.sh"; do
  if [ -n "$_m" ] && [ -f "$_m" ]; then . "$_m"; break; fi
done
declare -F scope_for >/dev/null || { echo "harvest: scope-map.sh not found — refusing to guess scopes" >&2; exit 0; }
command -v jq >/dev/null 2>&1 || exit 0
[ -n "$TOKEN" ] || exit 0

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# Turn segmentation + OUTCOME + redaction, all in one jq pass. Redaction runs
# on every field that is sent. Patterns: bearer/basic auth headers, common
# provider token shapes, AWS key ids, PEM blocks, and key=value secrets.
read -r -d '' JQ_PROG <<'JQ' || true
def redact:
  gsub("(?i)(?<h>authorization:\\s*)(bearer|basic)\\s+[A-Za-z0-9._~+/=-]+"; "\(.h)[REDACTED]")
  | gsub("(?i)\\bbearer\\s+[A-Za-z0-9._~+/=-]{16,}"; "Bearer [REDACTED]")
  | gsub("\\b(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{16,})"; "[REDACTED]")
  | gsub("\\bAKIA[0-9A-Z]{16}\\b"; "[REDACTED]")
  | gsub("-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----"; "[REDACTED PRIVATE KEY]")
  | gsub("(?i)\\b(?<k>password|passwd|secret|token|api[_-]?key)(?<sep>\\s*[=:]\\s*)[^\\s\"',;]+"; "\(.k)\(.sep)[REDACTED]");
def txt($c): $c | if type=="string" then . else ([.[]?|select(.type=="text")|.text]|join("\n")) end;
def is_prompt: .type=="user" and (.message.content | if type=="string" then (length>0) elif type=="array" then ((any(.[];.type=="text")) and (all(.[];.type!="tool_result"))) else false end);
[ reduce .[] as $e ([];
   if ($e|is_prompt) then . + [{ts:($e.timestamp//""), prompt:((txt($e.message.content))[0:600]), cmds:[], out:""}]
   elif (length>0 and ($e.type=="assistant")) then
     (.[-1].cmds += [ $e.message.content[]? | select(.type=="tool_use")
        | (if .name=="Bash" then ((.input.command//"")|split("\n")[0][0:100])
           elif (.name=="Edit" or .name=="Write") then (.name+" "+(.input.file_path//""))
           else .name end) ])
     | (txt($e.message.content)) as $t
     | (if ($t|length) > 0 then .[-1].out = $t else . end)
   else . end)
| .[] | {ts, prompt:(.prompt|redact), out:((.out[0:1200])|redact), cmds:((.cmds[0:8])|map(redact))} ]
JQ

# ISO-8601 → epoch in jq (portable: no GNU `date -d`, which macOS lacks).
epoch_of() { jq -rn --arg t "$1" '$t | sub("\\.[0-9]+";"") | sub("Z$";"Z") | (try fromdateiso8601 catch (now|floor))'; }

harvest_file() {
  local file="$1" hint="$2" sess="$3"
  [ -f "$file" ] || { echo 0; return 0; }
  local lhint lfile; lhint=$(lower "$hint"); lfile=$(lower "$file")
  # Never harvest the pipeline's own engine sessions (feedback loop).
  case "$lhint$lfile" in *autolearn-engine*) echo 0; return 0;; esac
  local scope; scope=$(scope_for "$hint")
  # project-b is hard-isolated (disabled server-side): never send its transcripts.
  if [ "$scope" = "project-b" ]; then echo 0; return 0; fi
  case "$lfile" in *project-b*) echo 0; return 0;; esac

  local key statef lockd last eps total
  key=$(basename "$file" | tr -c 'a-zA-Z0-9._-' '_')
  statef="$STATE_DIR/$key.count"
  lockd="$STATE_DIR/$key.lock"
  # Portable lock (mkdir is atomic; no flock on macOS). A Stop hook and the
  # backstop sweep must not double-send the same turns.
  if ! mkdir "$lockd" 2>/dev/null; then
    # Stale lock (>10 min) from a killed run: break it.
    if [ -n "$(find "$lockd" -maxdepth 0 -mmin +10 2>/dev/null)" ]; then rmdir "$lockd" 2>/dev/null; mkdir "$lockd" 2>/dev/null || { echo 0; return 0; }
    else echo 0; return 0; fi
  fi
  # W-8 OOM fix: never slurp the whole transcript. State is a BYTE OFFSET
  # (statef.off) to the first unread line, plus how many episodes of the chunk
  # at that offset were already stored (.skip). Each run reads at most
  # HARVEST_MAX_BYTES of whole lines from the offset, so memory is bounded by
  # the cap, not by the transcript size.
  local offf="$STATE_DIR/$key.off" skipf="$STATE_DIR/$key.skip" off size chunk used skip
  size=$(wc -c < "$file" 2>/dev/null | tr -d ' '); size=${size:-0}
  if [ -f "$offf" ]; then off=$(cat "$offf" 2>/dev/null); else
    # Migration: a transcript already harvested under the old turn-count state
    # resumes at its current end; a never-seen transcript starts at 0.
    if [ -f "$statef" ]; then off=$size; else off=0; fi
  fi
  case "$off" in ''|*[!0-9]*) off=0;; esac
  [ "$off" -gt "$size" ] && off=0   # transcript replaced/truncated
  skip=$(cat "$skipf" 2>/dev/null || echo 0); case "$skip" in ''|*[!0-9]*) skip=0;; esac
  chunk=$(mktemp "$STATE_DIR/chunk.XXXXXX") || { rmdir "$lockd"; echo 0; return 0; }
  # W-10 LOW: release the lock if the shell is signalled mid-run.
  trap 'rm -f "$chunk" "$chunk.t"; rmdir "$lockd" 2>/dev/null; exit 130' INT TERM
  tail -c +$((off+1)) "$file" 2>/dev/null | head -c "$MAX_BYTES" > "$chunk"
  used=$(wc -c < "$chunk" | tr -d ' ')
  if [ "$used" -gt 0 ] && [ "$(tail -c1 "$chunk" | od -An -tx1 | tr -d ' ')" != "0a" ]; then
    # Drop a trailing partial line (still being written, or cut by the cap).
    local part; part=$(tail -n1 "$chunk" | wc -c | tr -d ' ')
    if [ "$part" -ge "$used" ] && [ "$used" -ge "$MAX_BYTES" ]; then
      # One line longer than the cap: skip it whole, never load it.
      local ll; ll=$(tail -c +$((off+1)) "$file" | head -n1 | wc -c | tr -d ' ')
      echo $((off+ll)) > "$offf"; echo 0 > "$skipf"
      rm -f "$chunk"; rmdir "$lockd"; trap - INT TERM; echo 0; return 0
    fi
    head -c $((used-part)) "$chunk" > "$chunk.t" && mv "$chunk.t" "$chunk"
    used=$((used-part))
  fi
  if [ "$used" -le 0 ]; then rm -f "$chunk"; rmdir "$lockd"; trap - INT TERM; echo 0; return 0; fi
  eps=$(jq -s "$JQ_PROG" "$chunk" 2>/dev/null) || { rm -f "$chunk"; rmdir "$lockd"; trap - INT TERM; echo 0; return 0; }
  rm -f "$chunk"
  total=$(jq 'length' <<<"$eps" 2>/dev/null || echo 0)
  last=$skip
  if [ "$total" -le "$last" ]; then echo $((off+used)) > "$offf"; echo 0 > "$skipf"; rmdir "$lockd"; trap - INT TERM; echo 0; return 0; fi
  local i n=0 sent_through=$last
  for ((i=last; i<total; i++)); do
    local seg ts epoch text payload
    seg=$(jq -c ".[$i]" <<<"$eps")
    ts=$(jq -r '.ts' <<<"$seg")
    epoch=$(epoch_of "$ts")
    text=$(jq -r '"PROMPT: " + .prompt
      + (if (.out|length)>0 then "\nOUTCOME: " + .out else "" end)
      + "\nACTIONS: " + (.cmds|length|tostring) + " tool call(s)" + (if (.cmds|length)>0 then " — " + (.cmds|join(" ; ")) else "" end)' <<<"$seg")
    payload=$(jq -nc --arg s "$scope" --arg sid "$sess" --argjson ca "$epoch" --arg t "$text" \
      '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"memory_ingest_episode",arguments:{scope:$s,session_id:$sid,created_at:$ca,text:$t}}}')
    if curl -s -m20 -X POST "$MEMORY_URL" -H "authorization: Bearer $TOKEN" -H "content-type: application/json" -d "$payload" | grep -Fq "episode stored — scope="; then
      n=$((n+1)); sent_through=$((i+1))
    else
      break   # store unreachable: stop here so the next run resumes from this turn
    fi
  done
  # Advance ONLY past turns that were actually stored. All stored: move the
  # offset past the chunk. Store unreachable mid-chunk: keep the offset and
  # remember how many episodes of it are done (keys are content-addressed, so a
  # re-send is harmless anyway).
  if [ "$sent_through" -ge "$total" ]; then echo $((off+used)) > "$offf"; echo 0 > "$skipf"
  else echo "$sent_through" > "$skipf"; fi
  rmdir "$lockd"
  trap - INT TERM
  echo "$n"
}

if [ "${1:-}" = "--all" ]; then
  if [ "${2:-}" = "--background" ]; then
    nohup bash "$SELF" --all >/dev/null 2>&1 &
    exit 0
  fi
  total=0
  for dir in "$PROJECTS"/*/; do
    [ -d "$dir" ] || continue
    for f in "$dir"*.jsonl; do
      [ -f "$f" ] || continue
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
  [ -z "$file" ] && exit 0
  n=$(harvest_file "$file" "${cwd:-$file}" "${sess:-$(basename "$file" .jsonl)}")
  [ -n "${HARVEST_DEBUG:-}" ] && echo "harvested ${n:-0} episode(s)" >&2
  exit 0
fi
