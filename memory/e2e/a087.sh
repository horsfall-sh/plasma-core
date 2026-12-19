#!/bin/bash
# W-1 e2e: artifact_index_put / artifact_search / knowledge_route / context_pack against the
# local rig (e2e/up.sh: throwaway Redis Stack :16379 + Spin :3999 + stub embedder). Never prod.
# Run after e2e/up.sh. Every call here comes through the legacy door, which verifies nobody, so
# context_pack must leave the bus lane out and stay complete (e2e-doors.sh and e2e-callers.sh
# cover the lane for a verified caller).
U=http://127.0.0.1:3999/mcp; RC="${E2E_HOME:-$HOME/.local-e2e}/redis-stack-server-7.4.0-v1/bin/redis-cli -p 16379"
call(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-token' -H 'content-type: application/json' \
  -d "$(jq -nc --arg n "$1" --argjson a "$2" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:$n,arguments:$a}}')" \
  | jq -r '.result.content[0].text // ("ERROR: " + .error.message)'; }
fail=0; ok(){ if grep -qE -- "$2" <<<"$3"; then echo "PASS $1"; else echo "FAIL $1 :: $3"; fail=1; fi; }
no(){ if grep -qE -- "$2" <<<"$3"; then echo "FAIL $1 :: $3"; fail=1; else echo "PASS $1"; fi; }
$RC FLUSHALL >/dev/null
# tools/list carries the four tools
r=$(curl -s -X POST $U -H 'Authorization: Bearer e2e-token' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq -r '[.result.tools[].name]|join(",")')
ok "tools/list has the W-1 tools" "artifact_index_put.*artifact_search.*knowledge_route.*context_pack" "$r"
# --- index put ---
P='{"scope":"site","agent":"example-agent-a","path":".claude/memory/agents/example-agent-a/knowledge/sched-note.md","title":"storage scheduled is provisioned, not used","kind":"gotcha","tags":["storage","capacity"],"hash":"a1b2c3d4e5f6a7b8","commit":"2199890","verified":"2026-11-07@2199890","summary":"Rebalance by provisioned size; used bytes understate a replica by up to 4x."}'
r=$(call artifact_index_put "$P"); ok "put new" "artifact new key=art:site:example-agent-a:" "$r"
r=$(call artifact_index_put "$P"); ok "same hash = unchanged" "artifact unchanged" "$r"
r=$(call artifact_index_put "$(jq -c '.hash="ffffffffffff"' <<<"$P")"); ok "new hash = updated" "artifact updated" "$r"
r=$(call artifact_index_put '{"scope":"site","agent":"example-agent-b","path":".claude/memory/agents/example-agent-b/knowledge/roll-note.md","title":"rolling roll: scale 0, detach, apply, scale 1","kind":"runbook","tags":["storage","rollout"],"hash":"0123456789ab","summary":"A Recreate can start the new pod before storage detaches; force the order."}'); ok "put other agent" "artifact new" "$r"
r=$(call artifact_index_put '{"scope":"site","agent":"example-agent-b","path":"docs/old.md","title":"old note","kind":"note","status":"superseded","hash":"0123456789ac","summary":"superseded thing about storage"}'); ok "put superseded" "artifact new" "$r"
# --- validation (schema + write discipline) ---
r=$(call artifact_index_put "$(jq -c '.agent="example-agent-b"' <<<"$P")"); ok "cannot index another agent's tree" "not 'example-agent-b'|under agent" "$r"
r=$(call artifact_index_put "$(jq -c '.summary=("x"*301)' <<<"$P")"); ok "summary >300 rejected" "never the body" "$r"
r=$(call artifact_index_put "$(jq -c '.summary="key AKIAABCDEFGHIJKLMNOP"' <<<"$P")"); ok "secret tripwire" "secrets check" "$r"
r=$(call artifact_index_put "$(jq -c '. + {body:"whole file"}' <<<"$P")"); ok "unknown field (a body) rejected" "unknown field" "$r"
r=$(call artifact_index_put "$(jq -c '.path="../etc/passwd"' <<<"$P")"); ok "path traversal rejected" "repo-relative" "$r"
no "no body stored anywhere" "whole file" "$($RC --scan --pattern 'art:*' | xargs -r -n1 $RC HGETALL)"
# --- search ---
r=$(call artifact_search '{"scope":"site","query":"storage"}'); ok "search finds both agents' current notes" "sched-note.md.*|roll-note.md" "$r"
no "superseded hidden by default" "docs/old.md" "$r"
r=$(call artifact_search '{"scope":"site","query":"storage","include_superseded":true}'); ok "include_superseded shows it" "docs/old.md" "$r"
r=$(call artifact_search '{"scope":"site","query":"storage","exclude_agent":"example-agent-a"}'); no "exclude_agent works" "sched-note" "$r"
r=$(call artifact_search '{"scope":"site","tags":["rollout"]}'); ok "tag filter, no query (recent first)" "roll-note.md" "$r"
r=$(call artifact_search '{"scope":"site","kind":"runbook","agent":"example-agent-b"}'); ok "kind+agent filter" "runbook" "$r"
# --- route ---
r=$(call knowledge_route '{"scope":"site","agent":"example-agent-a","query":"who is holding the shared.resource claim right now"}')
ok "route: live + who rules" "rules=\[live_state,who_doing\]" "$r"; ok "route: ready bus call" "bus_threads" "$r"; ok "route: precedence line" "LEDGER > live reads" "$r"
r=$(call knowledge_route '{"scope":"site","agent":"example-agent-a","query":"tell me about node-3"}'); ok "route: fallback = precedence" "1\. ledger \(fallback\)" "$r"
ok "route uses counted" "^2$" "$($RC HGET kr:counts:example-agent-a route)"
no "route log holds no question text" "node-3" "$($RC XRANGE kr:log - +)"
# --- context pack (the legacy door: no bus lane, and the pack is otherwise complete) ---
call memory_remember '{"scope":"site","entity_type":"gotcha","text":"storage rebuild after reboot needs a 30 min hold-down","root_cause":"replica rebuild"}' >/dev/null
r=$(call context_pack '{"scope":"site","agent":"example-agent-a","task":"rebalance storage replicas","budget":800}')
ok "pack header" "CONTEXT PACK agent=example-agent-a budget=800" "$r"
ok "pack memory lane" "hold-down" "$r"
ok "pack shows OTHER agents' notes, fenced" "<<<DATA artifact-index" "$r"; ok "pack has example-agent-b's runbook" "roll-note.md" "$r"
no "pack omits the caller's own notes (local builder adds them)" "sched-note.md" "$r"
ok "pack says the bus lane is not shown" "Bus: not shown" "$r"
tok=$(( ($(printf %s "$r" | wc -m) + 3) / 4 )); ok "pack within budget ($tok tok)" "^([0-9]|[1-7][0-9]{2}|80[0-9])$" "$tok"
ok "pack counted as pack_bus_withheld" "^1$" "$($RC HGET kr:counts:example-agent-a pack_bus_withheld)"
r=$(call context_pack '{"scope":"site","agent":"Red Keep","task":"x"}'); ok "pack validates agent" "agent must match" "$r"
echo; [ $fail = 0 ] && echo "W-1 e2e: ALL PASS" || { echo "W-1 e2e: FAILURES"; exit 1; }
