#!/usr/bin/env bash
# W-17: count <persisted-output> in THIS agent's own transcripts. Read-only.
# Output, one line: agent=<name> files=<n with a hit> of=<total files> hits=<lines with a hit> sessionstart=<hits on SessionStart lines>
# usage: count-persisted.sh [transcript-dir]   (default: ~/.claude/projects/*/)
set -u
agent="${LEDGER_AGENT:-$(hostname | awk -F- 'NF>2{OFS="-";NF-=2}1')}"
files=0; withhit=0; hits=0; ss=0
if [ $# -gt 0 ]; then dirs=("$@"); else dirs=("$HOME"/.claude/projects/*/); fi
for d in "${dirs[@]}"; do
  for f in "$d"*.jsonl; do
    [ -f "$f" ] || continue
    files=$((files+1))
    h=$(grep -c 'persisted-output' "$f" 2>/dev/null); h=${h:-0}
    s=$(grep 'persisted-output' "$f" 2>/dev/null | grep -c 'SessionStart'); s=${s:-0}
    [ "$h" -gt 0 ] && withhit=$((withhit+1))
    hits=$((hits+h)); ss=$((ss+s))
  done
done
echo "agent=$agent files=$withhit of=$files hits=$hits sessionstart=$ss"
