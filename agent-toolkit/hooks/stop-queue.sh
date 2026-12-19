#!/usr/bin/env bash
# Stop (c): if the agent stops idle with open items in its queue, block ONCE with "take <item>" (FLEET S5).
# Queue source: file $QUEUE_FILE (default ~/.claude/queue/<agent>.txt, one open item per line).
# TODO: the spec names memory key queue/<agent>; the memory MCP read call is not verified
# from a shell hook, so the file mirror is used until the key read is confirmed. Fails open on any error.
set -u
a="${LEDGER_AGENT:-$(hostname | awk -F- '{n=NF-2; s=$1; for(i=2;i<=n;i++) s=s "-" $i; print s}')}"
q="${QUEUE_FILE:-$HOME/.claude/queue/$a.txt}"
[ -s "$q" ] || exit 0
mark="${TMPDIR:-/tmp}/fleet-stop-queue.$a.$(date -u +%Y%m%d%H)"
[ -e "$mark" ] && exit 0
: >"$mark" 2>/dev/null || exit 0
item="$(head -1 "$q")"
printf '{"decision":"block","reason":"FLEET S5: queue not empty. take %s"}\n' "$(printf '%s' "$item" | sed 's/["\\]/ /g')"
exit 0
