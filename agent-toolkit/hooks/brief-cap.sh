#!/usr/bin/env bash
# W-17: run a SessionStart brief hook (stdin = hook JSON) and cap its additionalContext at 1500 bytes.
# usage: brief-cap.sh CMD [ARGS...]. Any failure -> empty additionalContext (fail closed, never blocks).
set -u
cap=1500
in=$(cat)
raw=$(printf '%s' "$in" | "$@" 2>/dev/null) || raw=""
txt=$(printf '%s' "$raw" | jq -r '.hookSpecificOutput.additionalContext // empty' 2>/dev/null) || txt=""
txt=$(printf '%s' "$txt" | head -c "$cap" | iconv -c -f UTF-8 -t UTF-8 2>/dev/null)
jq -nc --arg c "$txt" '{hookSpecificOutput:{hookEventName:"SessionStart",additionalContext:$c}}'
