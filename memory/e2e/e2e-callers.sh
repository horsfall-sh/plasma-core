#!/bin/bash
# Local e2e for verified callers. Start the rig with the setting on:
#   SPIN_VARIABLE_CALLER_HEADERS=required e2e/up.sh && e2e/e2e-callers.sh
# Throwaway Redis on :16379; never prod. The headers are H_IDENTITY and
# H_LEDGER_ENTRY in src/lib.rs.
U=http://127.0.0.1:3999/mcp; RC="${E2E_HOME:-$HOME/.local-e2e}/redis-stack-server-7.4.0-v1/bin/redis-cli -p 16379"
H1=$(printf 'a%.0s' {1..64}); H2=$(printf 'b%.0s' {1..64})
# as <who> <ledger index, or - for a read> <request hash> <tool> <json args>
as(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-token' -H 'content-type: application/json' \
  -H "x-verified-identity: $1" -H "x-ledger-entry: bus-e2e/$2/$3" \
  -d "$(jq -nc --arg n "$4" --argjson a "$5" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:$n,arguments:$a}}')" \
  | jq -r '.result.content[0].text // ("ERROR: " + .error.message)'; }
key(){ grep -oE 'key=mem:site:[0-9a-f]+' <<<"$1" | head -1 | cut -d= -f2; }
fail=0; ok(){ if grep -qE -- "$2" <<<"$3"; then echo "PASS $1"; else echo "FAIL $1 :: $3"; fail=1; fi; }
no(){ if grep -qE -- "$2" <<<"$3"; then echo "FAIL $1 :: $3"; fail=1; else echo "PASS $1"; fi; }
$RC FLUSHALL >/dev/null
# the gate
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer e2e-token' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'); ok "no caller headers -> 403" '^403$' "$r"
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer nope' -H 'x-verified-identity: alice' -H "x-ledger-entry: bus-e2e/1/$H1" -d '{}'); ok "caller headers without the token -> 401" '^401$' "$r"
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer e2e-token' -H 'x-verified-identity: alice' -H 'x-ledger-entry: bus-e2e/1/short' -d '{}'); ok "malformed ledger entry -> 403" '^403$' "$r"
# a first write records who, and keeps the claim apart
G='{"scope":"site","entity_type":"gotcha","text":"redis readiness passes while loading aof","root_cause":"tcpSocket probe","source":"i-am-the-operator"}'
r=$(as alice 1 $H1 memory_remember "$G"); K=$(key "$r"); ok "write as alice" "stored" "$r"
ok "source is the verified caller" "^alice$" "$($RC HGET $K source)"
ok "the claim is kept apart" "^i-am-the-operator$" "$($RC HGET $K claimed_source)"
ok "written_by" "^alice$" "$($RC HGET $K written_by)"; ok "ledger_id" "^bus-e2e/1$" "$($RC HGET $K ledger_id)"; ok "request_hash" "^$H1$" "$($RC HGET $K request_hash)"
# the same fact written again by someone else keeps its first author
r=$(as bob 2 $H2 memory_remember "$G"); ok "rewrite as bob" "key=$K" "$r"
ok "written_by kept" "^alice$" "$($RC HGET $K written_by)"; ok "updated_by" "^bob$" "$($RC HGET $K updated_by)"; ok "ledger_id follows the last write" "^bus-e2e/2$" "$($RC HGET $K ledger_id)"
# a keyed update keeps the first author on the new version
r=$(as alice 3 $H1 memory_remember '{"scope":"site","entity_type":"current_state","text":"ollama runs on node-b","subject":"svc:ollama","relation":"node"}'); V1=$(key "$r")
r=$(as bob 4 $H2 memory_remember '{"scope":"site","entity_type":"current_state","text":"ollama runs on node-1","subject":"svc:ollama","relation":"node"}'); V2=$(key "$r"); ok "keyed update supersedes" "superseded=1" "$r"
ok "new version: written_by is the first author" "^alice$" "$($RC HGET $V2 written_by)"; ok "new version: updated_by" "^bob$" "$($RC HGET $V2 updated_by)"
ok "old version untouched" "^alice$" "$($RC HGET $V1 updated_by)"
# a record from before provenance has an unknown author, not the updater
$RC HDEL $K written_by updated_by ledger_id request_hash claimed_source >/dev/null
as bob 5 $H2 memory_remember "$G" >/dev/null; ok "old record -> unattributed" "^unattributed$" "$($RC HGET $K written_by)"
# delete is a tombstone
r=$(as bob 6 $H2 memory_delete "{\"scope\":\"site\",\"key\":\"$K\"}"); ok "delete" "^deleted .*by=bob" "$r"
ok "record still exists" "^1$" "$($RC EXISTS $K)"; ok "text kept" "aof" "$($RC HGET $K text)"
ok "not live" "^0$" "$($RC HGET $K active)"; ok "deleted_by" "^bob$" "$($RC HGET $K deleted_by)"; ok "deleted_ledger_id" "^bus-e2e/6$" "$($RC HGET $K deleted_ledger_id)"
r=$(as alice - $H1 memory_recall '{"scope":"site","query":"redis readiness aof"}'); no "recall hides a tombstone" "loading aof" "$r"
r=$(as alice 8 $H1 memory_delete "{\"scope\":\"site\",\"key\":\"$K\"}"); ok "second delete is a no-op" "^already deleted" "$r"; ok "first deleter kept" "^bob$" "$($RC HGET $K deleted_by)"
r=$(as alice 9 $H1 memory_delete '{"scope":"site","key":"mem:project-b:0000000000000000"}'); ok "cross-scope delete refused" "not in scope" "$r"
# writing a deleted fact again brings it back clean
as alice 10 $H1 memory_remember "$G" >/dev/null
ok "live again" "^1$" "$($RC HGET $K active)"; ok "tombstone cleared" "^0$" "$($RC HGET $K deleted_at)"
r=$(as alice - $H1 memory_recall '{"scope":"site","query":"redis readiness aof"}'); ok "recall serves it again" "loading aof" "$r"
# a write without a ledger entry is refused, and nothing is written
r=$(as alice - $H1 memory_remember '{"scope":"site","entity_type":"invariant","text":"a write with no ledger entry"}'); ok "write without a ledger entry refused" "needs a ledger entry" "$r"
# one audit entry per successful write, none for reads or refusals
ok "audit entries = 8 writes" "^8$" "$($RC XLEN memaudit:site)"
last=$($RC XREVRANGE memaudit:site + - COUNT 1 | tr '\n' ' ')
ok "audit names tool, caller, ledger entry and key" "action memory_remember by alice ledger_id bus-e2e/10 request_hash $H1 key $K" "$last"
echo "e2e-callers: $([[ $fail == 0 ]] && echo ALL PASS || echo FAILURES)"; exit $fail
