#!/usr/bin/env bash
# install-brief-hook — wire the QW1 SessionStart brief hook into
# ~/.claude/settings.json (node-1 + every agent pod). Idempotent, marker-
# guarded, non-clobbering: it APPENDS our SessionStart group (startup + resume)
# and never touches a foreign hook. Backs up settings.json before editing.
# Mirrors scripts/dev/install-hooks.sh in ops-repo + the harvester Stop
# hook already present in settings.json.
#
#   Host (node-1):  ./scripts/install-brief-hook.sh
#   Agent pod:       MEMORY_URL=http://claude-memory.claude-memory.svc.cluster.local/mcp \
#                    REPO_DIR=$HOME/git/claude-memory ./scripts/install-brief-hook.sh
#
# Env: MEMORY_URL (default: host Cilium LB 192.0.2.202, same as the harvester),
#      REPO_DIR (default $HOME/git/claude-memory), SETTINGS (default
#      $HOME/.claude/settings.json).
set -euo pipefail

command -v jq >/dev/null 2>&1 || { echo "jq required" >&2; exit 1; }

MEMORY_URL="${MEMORY_URL:-http://192.0.2.202/mcp}"
REPO_DIR="${REPO_DIR:-$HOME/git/claude-memory}"
SETTINGS="${SETTINGS:-$HOME/.claude/settings.json}"
HOOK="$REPO_DIR/scripts/session-brief.sh"
MARKER="scripts/session-brief.sh"   # idempotency marker (substring of our cmd)

[[ -f "$HOOK" ]] || { echo "hook script not found: $HOOK" >&2; exit 1; }

mkdir -p "$(dirname "$SETTINGS")"
[[ -f "$SETTINGS" ]] || echo '{}' > "$SETTINGS"

# Already installed? (any SessionStart command carrying our marker) → no-op.
if jq -e --arg m "$MARKER" \
     '(.hooks.SessionStart // []) | any(.[].hooks[]?; (.command // "") | contains($m))' \
     "$SETTINGS" >/dev/null 2>&1; then
  echo "SessionStart brief hook already installed in $SETTINGS — no change."
  exit 0
fi

CMD="MEMORY_URL=$MEMORY_URL MEMORY_TOKEN=\$(cat \$HOME/.claude/memory-token) bash $HOOK"

cp "$SETTINGS" "$SETTINGS.bak-brief"

tmp=$(mktemp)
jq --arg cmd "$CMD" '
  .hooks.SessionStart = ((.hooks.SessionStart // []) + [
    {matcher:"startup", hooks:[{type:"command", command:$cmd}]},
    {matcher:"resume",  hooks:[{type:"command", command:$cmd}]}
  ])
' "$SETTINGS" > "$tmp" && mv "$tmp" "$SETTINGS"

echo "installed SessionStart brief hook -> $HOOK"
echo "  MEMORY_URL=$MEMORY_URL   (backup: $SETTINGS.bak-brief)"
