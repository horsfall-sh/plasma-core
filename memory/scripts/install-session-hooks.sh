#!/usr/bin/env bash
# install-session-hooks — idempotently install the claude-memory session hooks
# (AUTOLEARN §2.1) on ANY machine that runs Claude Code: an in-cluster agent pod,
# the node-1 host, or the operator's Mac. Portable: bash ≥3.2 + jq.
#
# Installs, into ~/.claude/memory-hooks/ (copied, so the hooks do not depend on
# a checkout staying on a particular branch):
#   session-brief.sh  scope-map.sh  harvest.sh
# and converges ~/.claude/settings.json to exactly these hook entries:
#   SessionStart (startup|resume): brief  +  detached backstop sweep (harvest --all --background)
#   Stop:                          harvest this session (incremental, a few embeds)
#   SessionEnd:                    harvest this session (final turn)
# Any earlier claude-memory hook entry (old ~/.claude/scripts/session-brief.sh,
# old harvester paths) is REPLACED, never duplicated. Non-memory hooks are kept.
# A timestamped backup of settings.json is written first. Re-running is a no-op.
#
# Usage:
#   MEMORY_URL=https://memory.example.com/mcp bash install-session-hooks.sh   # Mac
#   MEMORY_URL=http://192.0.2.202/mcp bash install-session-hooks.sh             # node-1 host
#   bash install-session-hooks.sh                                                 # agent pod (in-cluster svc)
#   ... --dry-run   prints the settings.json it WOULD write, changes nothing.
# Token: ~/.claude/memory-token (mode 0600, or a symlink to the mounted secret).
set -euo pipefail
DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1
command -v jq >/dev/null 2>&1 || { echo "jq required" >&2; exit 1; }
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MEMORY_URL="${MEMORY_URL:-http://claude-memory.claude-memory.svc.cluster.local/mcp}"
DEST="${HOOK_DEST:-$HOME/.claude/memory-hooks}"
SETTINGS="${SETTINGS:-$HOME/.claude/settings.json}"
TOKEN_FILE="$HOME/.claude/memory-token"

for f in "$SRC/session-brief.sh" "$SRC/scope-map.sh" "$SRC/../harvester/harvest.sh"; do
  [ -f "$f" ] || { echo "missing source: $f" >&2; exit 1; }
done
[ -e "$TOKEN_FILE" ] || echo "WARNING: $TOKEN_FILE missing — hooks will no-op until it exists" >&2

ENV="MEMORY_URL=$MEMORY_URL MEMORY_TOKEN=\$(cat \$HOME/.claude/memory-token 2>/dev/null)"
BRIEF="$ENV bash \$HOME/.claude/memory-hooks/session-brief.sh"
SWEEP="$ENV bash \$HOME/.claude/memory-hooks/harvest.sh --all --background"
HARV="$ENV bash \$HOME/.claude/memory-hooks/harvest.sh"

mkdir -p "$(dirname "$SETTINGS")"
[ -f "$SETTINGS" ] || echo '{}' > "$SETTINGS"

# Drop every hook command that is one of ours (old or new paths), drop matcher
# groups left empty, then add the canonical set.
new=$(jq --arg brief "$BRIEF" --arg sweep "$SWEEP" --arg harv "$HARV" '
  def ours: (.command // "") | test("memory-hooks/|session-brief\\.sh|harvester/harvest\\.sh|/harvest\\.sh");
  def strip(ev): if .hooks[ev] then .hooks[ev] |= (map(.hooks |= map(select(ours | not))) | map(select((.hooks|length) > 0))) else . end;
  .hooks = (.hooks // {})
  | strip("SessionStart") | strip("Stop") | strip("SessionEnd")
  | .hooks.SessionStart = ((.hooks.SessionStart // []) + [
      {matcher:"startup", hooks:[{type:"command", timeout:15, command:$brief},{type:"command", timeout:10, command:$sweep}]},
      {matcher:"resume",  hooks:[{type:"command", timeout:15, command:$brief},{type:"command", timeout:10, command:$sweep}]}
    ])
  | .hooks.Stop       = ((.hooks.Stop // [])       + [{hooks:[{type:"command", timeout:60, command:$harv}]}])
  | .hooks.SessionEnd = ((.hooks.SessionEnd // []) + [{hooks:[{type:"command", timeout:60, command:$harv}]}])
' "$SETTINGS")

if [ "$DRY" = 1 ]; then echo "$new"; exit 0; fi

mkdir -p "$DEST"
cp "$SRC/session-brief.sh" "$SRC/scope-map.sh" "$DEST/"
cp "$SRC/../harvester/harvest.sh" "$DEST/harvest.sh"
chmod 0755 "$DEST"/*.sh

if [ "$new" = "$(jq . "$SETTINGS")" ]; then
  echo "session hooks already current in $SETTINGS (scripts refreshed in $DEST)"
  exit 0
fi
cp "$SETTINGS" "$SETTINGS.bak-memory-hooks-$(date +%Y%m%d%H%M%S)"
tmp="$SETTINGS.tmp.$$"; printf '%s\n' "$new" > "$tmp" && mv "$tmp" "$SETTINGS"
echo "installed claude-memory session hooks -> $SETTINGS (MEMORY_URL=$MEMORY_URL; scripts in $DEST)"
