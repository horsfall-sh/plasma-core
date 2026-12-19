#!/usr/bin/env bash
# W-17: SessionStart (all sources, wired once in settings/base.json). Print a short directive, never a file body.
# usage: ledger-directive.sh FILE...   (default: the agent's LEDGER, plus ROUTER.md if present; a caller that has a context pack passes it)
# Output is capped at 1500 bytes. Missing files are named. If the cap would drop files, the last line says how many.
set -u
files=("$@")
if [ ${#files[@]} -eq 0 ]; then
  proj="${CLAUDE_PROJECT_DIR:-$PWD}"
  ag="${LEDGER_AGENT:-$(hostname | awk -F- 'NF>2{OFS="-";NF-=2}1')}"
  files=("$proj/.claude/memory/agents/$ag/LEDGER.md")
  # ROUTER.md is optional: this toolkit does not ship one. List it only if you keep one.
  [ -f "$proj/.claude/memory/ROUTER.md" ] && files+=("$proj/.claude/memory/ROUTER.md")
fi
out=""; shown=0; total=${#files[@]}
for f in "${files[@]}"; do
  if [ -f "$f" ]; then
    l="READ IN FULL NOW, before any reply or task tool: $f ($(wc -l <"$f" | tr -d ' ') lines, $(wc -c <"$f" | tr -d ' ') bytes). Use the Read tool on each whole file."
  else
    l="MISSING: $f does not exist; say so to the lead in one line."
  fi
  # keep 200 bytes for the truncation line; never cut a line in half
  [ $(( ${#out} + ${#l} + 1 )) -le 1300 ] || break
  out+="$l"$'\n'; shown=$((shown+1))
done
if [ "$shown" -lt "$total" ]; then
  out+="TRUNCATED: $((total-shown)) of $total files not listed (1500-byte cap); read every file named in your ledger."$'\n'
fi
printf '%s' "$out" | head -c 1500
exit 0
