#!/usr/bin/env bash
# W-17: SessionStart/PreCompact/UserPromptSubmit. Print a short directive, never a file body.
# usage: ledger-directive.sh FILE...   (default: the agent's LEDGER, ROUTER and context pack if they exist)
# Output is capped at 1500 bytes. Missing files are named, not skipped silently.
set -u
files=("$@")
if [ ${#files[@]} -eq 0 ]; then
  proj="${CLAUDE_PROJECT_DIR:-$PWD}"
  ag="${LEDGER_AGENT:-$(hostname | awk -F- 'NF>2{OFS="-";NF-=2}1')}"
  files=("$proj/.claude/memory/agents/$ag/LEDGER.md" "$proj/.claude/memory/ROUTER.md")
fi
out=""
for f in "${files[@]}"; do
  if [ -f "$f" ]; then
    out+="READ IN FULL NOW, before any reply or task tool: $f ($(wc -l <"$f" | tr -d ' ') lines, $(wc -c <"$f" | tr -d ' ') bytes). Use the Read tool on each whole file."$'\n'
  else
    out+="MISSING: $f does not exist; say so to the lead in one line."$'\n'
  fi
done
printf '%s' "$out" | head -c 1500
exit 0
