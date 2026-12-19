#!/usr/bin/env bash
# Install the BB1 distiller as a nightly 03:00 off-peak cron (ADR 0018 schedule).
# Mirrors the memory-harvester cron install pattern. Idempotent: re-running
# replaces the distiller crontab line, leaving every other entry untouched.
#
# Run on the host that holds the transcripts + the claude CLI + Claude-API egress
# (today: node-1, alongside the */30 harvester cron).
set -euo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DISTILL="${DISTILL_PATH:-$SELF_DIR/distill.sh}"
[[ -f "$DISTILL" ]] || { echo "distill.sh not found at $DISTILL" >&2; exit 1; }
chmod +x "$DISTILL"

# 03:00 local, off-peak, once nightly (NOT the harvest hot path — finding c).
LINE="0 3 * * * MEMORY_URL=http://192.0.2.202/mcp MEMORY_TOKEN=\$(cat \$HOME/.claude/memory-token) bash $DISTILL >/dev/null 2>&1 # bb1-distiller"

current="$(crontab -l 2>/dev/null || true)"
filtered="$(grep -v '# bb1-distiller' <<<"$current" || true)"
printf '%s\n%s\n' "$filtered" "$LINE" | grep -v '^$' | crontab -

echo "installed BB1 distiller cron (03:00 nightly):"
crontab -l | grep 'bb1-distiller'
