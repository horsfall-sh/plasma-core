#!/usr/bin/env bash
# trust-guard.sh — Claude Code hook enforcing data-trust tiers on the Mac
# (ADR 0021, docs/pm/specs/data-trust-tiers.md §4).
#
#   trust-guard.sh session-start   SessionStart hook (stdin: hook JSON)
#   trust-guard.sh pre-tool-use    PreToolUse hook   (stdin: hook JSON)
#   trust-guard.sh harvest [args]  Stop/SessionEnd/sweep: the ONLY way harvest
#                                  runs (harvest.sh applies tier + session taint)
#   trust-guard.sh tier <path>     debug: print the resolved tier
#
# Tier of a session = max(tier of cwd, every higher-tier file it touched) —
# the TAINT, kept in $TRUST_STATE_DIR/<session_id> and never lowered.
# Provider rule (the tier follows the MODEL PROVIDER):
#   T0  any provider
#   T1  first-party Anthropic only (personal subscription): no Bedrock/Vertex,
#       no ANTHROPIC_BASE_URL pointing at anything but api.anthropic.com
#   T2  CLAUDE_CODE_USE_BEDROCK=1 or CLAUDE_CODE_USE_VERTEX=1 only
# A tool call that would put the session over what its provider may see is
# DENIED before it runs (so the data never reaches the model), and the taint is
# not recorded. Local MCP (memory, council) is allowed at every tier, but a
# memory call naming a scope above the provider's tier is denied the same way.
# UNLABELED folders are not locked down: the guard asks ONCE to label them and
# harvest/brief stay off (scope-map fails closed) until they are.
#
# bash 3.2 + jq. Any internal error -> allow (never wedge the operator's
# session); harvest/brief still fail closed on their own.
set -uo pipefail
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scope-map.sh
for _m in "${SCOPE_MAP:-}" "$SELF_DIR/scope-map.sh"; do
  if [ -n "$_m" ] && [ -f "$_m" ]; then . "$_m"; break; fi
done
declare -F tier_for >/dev/null || exit 0
command -v jq >/dev/null 2>&1 || exit 0

GUARD_DIR="${TRUST_GUARD_DIR:-$HOME/.claude/trust-guard}"
TRUST_STATE_DIR="${TRUST_STATE_DIR:-$GUARD_DIR/sessions}"
ASKED_DIR="$GUARD_DIR/asked"
LOG="$GUARD_DIR/guard.log"
mkdir -p "$TRUST_STATE_DIR" "$ASKED_DIR" 2>/dev/null

rank() { case "$1" in T0) echo 0;; T1) echo 1;; T2) echo 2;; *) echo -1;; esac; }

# provider_class -> work-cloud | anthropic | third-party
provider_class() {
  if [ "${CLAUDE_CODE_USE_BEDROCK:-}" = 1 ] || [ "${CLAUDE_CODE_USE_VERTEX:-}" = 1 ]; then
    echo work-cloud; return; fi
  case "${ANTHROPIC_BASE_URL:-}" in
    ""|https://api.anthropic.com|https://api.anthropic.com/*) echo anthropic ;;
    *) echo third-party ;;
  esac
}
allowed() { # allowed <tier> <provider-class>
  case "$1" in
    T0|U|"") return 0 ;;
    T1) [ "$2" = anthropic ] ;;
    T2) [ "$2" = work-cloud ] ;;
    *) return 1 ;;
  esac
}
need_msg() {
  case "$1" in
    T1) echo "T1 (work research / compiled work code) requires the PERSONAL Claude subscription: unset CLAUDE_CODE_USE_BEDROCK / CLAUDE_CODE_USE_VERTEX and any third-party ANTHROPIC_BASE_URL." ;;
    T2) echo "T2 (work source) requires work Claude via AWS Bedrock or Vertex: start Claude Code with CLAUDE_CODE_USE_BEDROCK=1 (or CLAUDE_CODE_USE_VERTEX=1)." ;;
  esac
}
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >> "$LOG" 2>/dev/null; }

session_tier() { # cwd tier raised by recorded taint; U when unlabeled + untainted
  local sid="$1" cwd="$2" t s
  t=$(tier_for "$cwd")
  s=$(session_floor "$sid")
  if [ -n "$s" ] && [ "$(rank "$s")" -gt "$(rank "$t")" ]; then t=$s; fi
  echo "$t"
}
record() { # record <sid> <tier> — taint only ever rises
  local cur; cur=$(session_floor "$1")
  if [ -z "$cur" ] || [ "$(rank "$2")" -gt "$(rank "$cur")" ]; then
    printf '%s\n' "$2" > "$TRUST_STATE_DIR/$1"
  fi
}

ctx() { jq -nc --arg c "$1" '{hookSpecificOutput:{hookEventName:"SessionStart",additionalContext:$c}}'; }
deny() {
  log "DENY sid=$SID $*"
  jq -nc --arg r "TRUST-GUARD: $*" \
    '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:$r}}'
  exit 0
}

# Paths a tool call will read or write. Bash: absolute or ~ paths in the command.
target_paths() {
  jq -r '
    .tool_input as $i |
    [ $i.file_path?, $i.path?, $i.notebook_path? ] + (
      if (.tool_name == "Bash") then
        [ ($i.command // "") | scan("(?:^|[\\s\"'"'"'=])((?:~|/)[^\\s\"'"'"';|&<>()]+)") | .[0] ]
      else [] end)
    | map(select(. != null and . != "")) | unique | .[:25] | .[]' <<<"$HOOK" 2>/dev/null \
  | sed "s#^~#$HOME#"
}

HOOK=$(cat 2>/dev/null || true)
SID=$(jq -r '.session_id // "unknown"' <<<"$HOOK" 2>/dev/null | head -1)
SID=$(printf '%s' "${SID:-unknown}" | tr -c 'a-zA-Z0-9._-' '_')
CWD=$(jq -r '.cwd // empty' <<<"$HOOK" 2>/dev/null)
[ -n "$CWD" ] || CWD=$PWD
PROV=$(provider_class)

case "${1:-}" in
  session-start)
    t=$(session_tier "$SID" "$CWD")
    case "$t" in
      U)
        key=$(_tm_norm "$CWD")
        if [ ! -e "$ASKED_DIR/$key" ]; then
          : > "$ASKED_DIR/$key"
          ctx "TRUST-GUARD: this folder ($CWD) has NO data-trust label. Ask the operator ONCE, before other work, which tier applies — T0 open (site/personal; any model), T1 personal-Claude (work research / compiled work code), or T2 work source (Bedrock/Vertex only) — preferring the LOWEST tier that is true. Then write \`tier: Tn\` to a .trust file at the repo root (or add the path to ops-repo docs/policy/trust-registry.yaml). Until it is labeled, memory harvest and the brief stay OFF for this folder."
        else
          ctx ""
        fi ;;
      *)
        record "$SID" "$t"
        if allowed "$t" "$PROV"; then ctx ""
        else ctx "TRUST-GUARD: this folder is tier $t but the model provider is '$PROV'. $(need_msg "$t") Every tool call in this session will be DENIED until Claude Code is restarted with the right provider."
        fi ;;
    esac
    exit 0 ;;

  pre-tool-use)
    tool=$(jq -r '.tool_name // ""' <<<"$HOOK")
    cur=$(session_tier "$SID" "$CWD")
    eff=$cur; [ "$eff" = U ] && eff=T0
    allowed "$eff" "$PROV" || deny "session is tier $eff; provider '$PROV' may not see it. $(need_msg "$eff")"
    # Local memory MCP: the scope argument must be visible to this provider.
    case "$tool" in
      mcp__memory__*|mcp__*memory*__memory_*)
        sc=$(jq -r '.tool_input.scope // empty' <<<"$HOOK")
        if [ -n "$sc" ]; then
          st=$(scope_tier "$sc"); [ -n "$st" ] || st=T2
          allowed "$st" "$PROV" || deny "memory scope '$sc' is tier $st; provider '$PROV' may not read or write it. $(need_msg "$st")"
          [ "$(rank "$st")" -gt "$(rank "$eff")" ] && { record "$SID" "$st"; log "TAINT sid=$SID -> $st via memory scope $sc"; }
        fi
        exit 0 ;;
    esac
    hi=-1; hip=""
    while IFS= read -r p; do
      [ -n "$p" ] || continue
      pt=$(tier_for "$p")
      [ "$pt" = U ] && continue          # unlabeled files never raise (labels are narrow)
      if [ "$(rank "$pt")" -gt "$hi" ]; then hi=$(rank "$pt"); hip=$p; fi
    done < <(target_paths)
    if [ "$hi" -gt "$(rank "$eff")" ]; then
      case "$hi" in 1) nt=T1;; 2) nt=T2;; esac
      allowed "$nt" "$PROV" || deny "$tool would touch $hip (tier $nt) from a tier-$eff session on provider '$PROV'. $(need_msg "$nt") Blocked BEFORE reading, so nothing reached the model."
      record "$SID" "$nt"; log "TAINT sid=$SID $eff -> $nt via $tool $hip"
    fi
    exit 0 ;;

  harvest)
    shift
    H=""
    for c in "$SELF_DIR/harvest.sh" "$SELF_DIR/../harvester/harvest.sh"; do [ -f "$c" ] && { H=$c; break; }; done
    [ -n "$H" ] || exit 0
    # harvest.sh re-resolves every transcript through scope-map.sh with the
    # session's taint as the floor; unlabeled / not-live / down-moves are skipped.
    printf '%s' "$HOOK" | TRUST_STATE_DIR="$TRUST_STATE_DIR" bash "$H" "$@"
    exit $? ;;

  tier) tier_for "${2:-$PWD}"; [ -n "${_TM_SCOPE:-}" ] && echo "scope: $(scope_for "${2:-$PWD}")"; exit 0 ;;
  *) echo "usage: trust-guard.sh session-start|pre-tool-use|harvest|tier <path>" >&2; exit 64 ;;
esac
