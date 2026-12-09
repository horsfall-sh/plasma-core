#!/usr/bin/env bash
# SessionStart (b): warn when the ledger's last_updated is more than 24 h old (FLEET rule 8).
set -u
a="${LEDGER_AGENT:-$(hostname | awk -F- '{n=NF-2; s=$1; for(i=2;i<=n;i++) s=s "-" $i; print s}')}"
l="${LEDGER_FILE:-$HOME/git/ops-repo/.claude/memory/agents/$a/LEDGER.md}"
[ -f "$l" ] || exit 0
ts="$(sed -n 's/^last_updated: *\([0-9T:-]*Z\?\).*/\1/p' "$l" | head -1)"
[ -n "$ts" ] || { echo "LEDGER STALE: no last_updated stamp in $l; read FLEET.md and newest the lead mail first"; exit 0; }
t="$(date -u -d "${ts%Z}Z" +%s 2>/dev/null)" || exit 0
age=$(( $(date -u +%s) - t ))
if [ "$age" -gt 86400 ]; then
  echo "LEDGER STALE: last_updated $ts is $((age/3600)) h old. Read FLEET.md and your newest the lead mail BEFORE acting on the old CURRENT line."
fi
exit 0
