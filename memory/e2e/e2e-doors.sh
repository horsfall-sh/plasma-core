#!/bin/bash
# Local e2e for the two doors side by side: the legacy token and the
# relay's token on one server, as in a parallel run. Start the rig with the
# default setting (caller_headers off):
#   e2e/up.sh && e2e/e2e-doors.sh
# Throwaway Redis on :16379; never prod.
U=http://127.0.0.1:3999/mcp; RC="${E2E_HOME:-$HOME/.local-e2e}/redis-stack-server-7.4.0-v1/bin/redis-cli -p 16379"
H1=$(printf 'a%.0s' {1..64})
call(){ jq -nc --arg n "$1" --argjson a "$2" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:$n,arguments:$a}}'; }
text(){ jq -r '.result.content[0].text // ("ERROR: " + .error.message)'; }
# legacy <tool> <json args>: the shared token, with headers a direct client forged
legacy(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-token' -H 'content-type: application/json' \
  -H 'x-verified-identity: mallory' -H "x-ledger-entry: bus-e2e/900/$H1" -H 'x-caller-squire: forged' -d "$(call "$1" "$2")" | text; }
# relay <who> <ledger index, or -> <tool> <json args>
relay(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'content-type: application/json' \
  -H "x-verified-identity: $1" -H "x-ledger-entry: bus-e2e/$2/$H1" -d "$(call "$3" "$4")" | text; }
key(){ grep -oE 'key=mem:site:[0-9a-f:ep]+' <<<"$1" | head -1 | cut -d= -f2; }
fail=0; ok(){ if grep -qE -- "$2" <<<"$3"; then echo "PASS $1"; else echo "FAIL $1 :: $3"; fail=1; fi; }
$RC FLUSHALL >/dev/null
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer nope' -d '{}'); ok "neither token -> 401" '^401$' "$r"
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer ' -d '{}'); ok "an empty token -> 401" '^401$' "$r"
# --- the legacy door: served as before, forged headers ignored, write marked ---
G='{"scope":"site","entity_type":"gotcha","text":"the old door wrote this","root_cause":"x","source":"a-direct-client"}'
r=$(legacy memory_remember "$G"); K=$(key "$r"); ok "legacy write is served" "stored" "$r"
ok "source is what the client said" "^a-direct-client$" "$($RC HGET $K source)"
ok "marked unverified" "^unverified$" "$($RC HGET $K updated_by)"
ok "the forged identity is nowhere" "^0$" "$($RC HGETALL $K | grep -c -e mallory -e forged)"
ok "no author, no ledger entry" "^00$" "$($RC HEXISTS $K written_by)$($RC HEXISTS $K ledger_id)"
ok "the forged ledger entry was not used" "^0$" "$($RC EXISTS memledger:bus-e2e/900)"
ok "legacy writes make no audit entry" "^0$" "$($RC XLEN memaudit:site)"
ok "legacy recall is served" "old door wrote this" "$(legacy memory_recall '{"scope":"site","query":"old door wrote"}')"
r=$(legacy memory_ingest_episode '{"scope":"site","session_id":"s1","created_at":1700000000,"text":"PROMPT: x\nOUTCOME: y"}'); EK=$(key "$r")
ok "a legacy episode is marked unverified" "^unverified$" "$($RC HGET $EK updated_by)"
# --- the relay's door on the same server: verified ---
r=$(relay alice 1 memory_remember '{"scope":"site","entity_type":"gotcha","text":"the relay wrote this","root_cause":"x"}'); V=$(key "$r"); ok "relay write" "stored" "$r"
ok "relay write: written_by" "^alice$" "$($RC HGET $V written_by)"; ok "relay write: ledger_id" "^bus-e2e/1$" "$($RC HGET $V ledger_id)"
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer e2e-relay-token' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'); ok "the relay's token without headers -> 403, even with the setting off" '^403$' "$r"
# --- the two doors on one record ---
r=$(relay bob 2 memory_remember "$G"); ok "relay rewrite of a legacy record" "key=$K" "$r"
ok "its author stays the legacy door" "^unverified$" "$($RC HGET $K written_by)"; ok "updated_by is the verified caller" "^bob$" "$($RC HGET $K updated_by)"
legacy memory_remember '{"scope":"site","entity_type":"gotcha","text":"the relay wrote this","root_cause":"x","source":"a-direct-client"}' >/dev/null
ok "legacy rewrite of a verified record: author kept" "^alice$" "$($RC HGET $V written_by)"; ok "and marked unverified" "^unverified$" "$($RC HGET $V updated_by)"
# --- a legacy delete removes, a relay delete keeps a tombstone (unchanged) ---
r=$(legacy memory_delete "{\"scope\":\"site\",\"key\":\"$K\"}"); ok "legacy delete removes the record" "^0$" "$($RC EXISTS $K)"
r=$(relay bob 3 memory_delete "{\"scope\":\"site\",\"key\":\"$V\"}"); ok "relay delete keeps a tombstone" "^1$" "$($RC EXISTS $V)"
echo "e2e-doors: $([[ $fail == 0 ]] && echo ALL PASS || echo FAILURES)"; exit $fail
