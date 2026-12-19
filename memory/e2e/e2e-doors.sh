#!/bin/bash
# Local e2e for the two doors side by side: the legacy token and the
# relay's token on one server, as in a parallel run. Start the rig with the
# setting caller_headers off (e2e/spin.e2e.toml):
#   e2e/up.sh && e2e/e2e-doors.sh
# Throwaway Redis on :16379; never prod.
U=http://127.0.0.1:3999/mcp; RC="${E2E_HOME:-$HOME/.local-e2e}/redis-stack-server-7.4.0-v1/bin/redis-cli -p 16379"
H1=$(printf 'a%.0s' {1..64})
call(){ jq -nc --arg n "$1" --argjson a "$2" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:$n,arguments:$a}}'; }
text(){ tee "$LAST" | jq -r '.result.content[0].text // ("ERROR: " + .error.message)'; }
# legacy <tool> <json args>: the shared token, with headers a direct client forged
legacy(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-token' -H 'content-type: application/json' \
  -H 'x-verified-identity: mallory' -H "x-ledger-entry: bus-e2e/900/$H1" -H 'x-caller-squire: forged' -d "$(call "$1" "$2")" | text; }
# relay <who> <ledger index, or -> <tool> <json args>
relay(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'content-type: application/json' \
  -H "x-verified-identity: $1" -H "x-ledger-entry: bus-e2e/$2/$H1" -d "$(call "$3" "$4")" | text; }
# key: the changed record's key from the last reply, read as a value (never out of the text)
LAST=$(mktemp); trap 'rm -f "$LAST"' EXIT
key(){ jq -r '.result.structuredContent.key // empty' "$LAST"; }
fail=0; ok(){ if grep -qE -- "$2" <<<"$3"; then echo "PASS $1"; else echo "FAIL $1 :: $3"; fail=1; fi; }
$RC FLUSHALL >/dev/null
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer nope' -d '{}'); ok "neither token -> 401" '^401$' "$r"
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer ' -d '{}'); ok "an empty token -> 401" '^401$' "$r"
# --- the legacy door: served as before, forged headers ignored, write marked ---
G='{"scope":"site","entity_type":"gotcha","text":"the old door wrote this","root_cause":"x","source":"a-direct-client"}'
r=$(legacy memory_remember "$G"); K=$(key); ok "legacy write is served" "stored" "$r"
ok "source is what the client said" "^a-direct-client$" "$($RC HGET $K source)"
ok "marked unverified" "^unverified$" "$($RC HGET $K updated_by)"
ok "the forged identity is nowhere" "^0$" "$($RC HGETALL $K | grep -c -e mallory -e forged)"
ok "no author, no ledger entry" "^00$" "$($RC HEXISTS $K written_by)$($RC HEXISTS $K ledger_id)"
ok "the forged ledger entry was not used" "^0$" "$($RC EXISTS memledger:bus-e2e/900)"
ok "legacy writes make no audit entry" "^0$" "$($RC XLEN memaudit:site)"
ok "legacy recall is served" "old door wrote this" "$(legacy memory_recall '{"scope":"site","query":"old door wrote"}')"
r=$(legacy memory_ingest_episode '{"scope":"site","session_id":"s1","created_at":1700000000,"text":"PROMPT: x\nOUTCOME: y"}'); EK=$(key)
ok "a legacy episode is marked unverified" "^unverified$" "$($RC HGET $EK updated_by)"
# --- the relay's door on the same server: verified ---
r=$(relay alice 1 memory_remember '{"scope":"site","entity_type":"gotcha","text":"the relay wrote this","root_cause":"x"}'); V=$(key); ok "relay write" "stored" "$r"
ok "relay write: written_by" "^alice$" "$($RC HGET $V written_by)"; ok "relay write: ledger_id" "^bus-e2e/1$" "$($RC HGET $V ledger_id)"
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer e2e-relay-token' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'); ok "the relay's token without headers -> 403, even with the setting off" '^403$' "$r"
# --- the two doors on one record ---
r=$(relay bob 2 memory_remember "$G"); ok "relay rewrite of a legacy record" "key=$K" "$r"
ok "its author stays the legacy door" "^unverified$" "$($RC HGET $K written_by)"; ok "updated_by is the verified caller" "^bob$" "$($RC HGET $K updated_by)"
legacy memory_remember '{"scope":"site","entity_type":"gotcha","text":"the relay wrote this","root_cause":"x","source":"a-direct-client"}' >/dev/null
ok "legacy rewrite of a verified record: author kept" "^alice$" "$($RC HGET $V written_by)"; ok "and marked unverified" "^unverified$" "$($RC HGET $V updated_by)"
ok "its source stays the verified caller, not the client's word" "^alice$" "$($RC HGET $V source)"; ok "its ledger entry stays" "^bus-e2e/1$" "$($RC HGET $V ledger_id)"
# --- deletes: the legacy door removes only what no verified caller wrote ---
legacy memory_remember '{"scope":"site","entity_type":"gotcha","text":"only the old door ever wrote this","root_cause":"x"}' >/dev/null; L=$(key)
legacy memory_delete "{\"scope\":\"site\",\"key\":\"$L\"}" >/dev/null; ok "legacy delete removes a legacy-only record" "^0$" "$($RC EXISTS $L)"
r=$(legacy memory_delete "{\"scope\":\"site\",\"key\":\"$K\"}"); ok "legacy delete of a record a verified caller wrote: a tombstone" "^deleted .*kept as a tombstone: a verified caller wrote or deleted it" "$r"
ok "the record is kept" "old door wrote this" "$($RC HGET $K text)"; ok "not live" "^0$" "$($RC HGET $K active)"; ok "deleted by nobody verified" "^unverified$" "$($RC HGET $K deleted_by)"
ok "legacy recall hides it" "^0$" "$(legacy memory_recall '{"scope":"site","query":"old door wrote"}' | grep -c 'the old door wrote this')"
r=$(relay bob 3 memory_delete "{\"scope\":\"site\",\"key\":\"$V\"}"); ok "relay delete keeps a tombstone" "^1$" "$($RC EXISTS $V)"
# --- a verified delete stays deleted: the legacy door cannot bring the record back ---
W='{"scope":"site","entity_type":"gotcha","text":"the relay wrote this","root_cause":"x"}'
r=$(legacy memory_remember "$W"); ok "legacy write of a text a verified caller deleted: refused" "^ERROR: .*only a verified caller can store it again" "$r"
ok "the tombstone is as it was" "^0 bob$" "$($RC HGET $V active) $($RC HGET $V deleted_by)"
ok "legacy recall still hides it" "^0$" "$(legacy memory_recall '{"scope":"site","query":"relay wrote this"}' | grep -c 'the relay wrote this')"
r=$(relay bob 11 memory_delete "{\"scope\":\"site\",\"key\":\"$V\"}"); ok "a second delete of a hidden tombstone changes nothing" "^already deleted" "$r"
# The state a legacy write could leave before this rule (active again, delete marks still on): a delete acts on it.
$RC HSET $V active 1 >/dev/null
r=$(relay bob 12 memory_delete "{\"scope\":\"site\",\"key\":\"$V\"}"); ok "a deleted record that is active again can be deleted" "^deleted " "$r"; ok "and is hidden again" "^0$" "$($RC HGET $V active)"
r=$(relay alice 13 memory_remember "$W"); ok "a verified caller can store it again" "^stored .*key=$V" "$r"; ok "clean: active, no delete mark" "^1 0$" "$($RC HGET $V active) $($RC HGET $V deleted_at)"
# --- F-147: the same for a record the legacy door wrote and a verified caller deleted ---
X='{"scope":"site","entity_type":"gotcha","text":"the old door wrote this and the relay deleted it","root_cause":"x"}'
legacy memory_remember "$X" >/dev/null; D=$(key)
r=$(relay bob 14 memory_delete "{\"scope\":\"site\",\"key\":\"$D\"}"); ok "relay delete of a legacy record keeps a tombstone" "^deleted .*kept as a tombstone" "$r"
r=$(legacy memory_remember "$X"); ok "legacy write over it: refused" "^ERROR: .*only a verified caller can store it again" "$r"
r=$(legacy memory_delete "{\"scope\":\"site\",\"key\":\"$D\"}"); ok "legacy delete of it erases nothing" "^already deleted .*kept as a tombstone" "$r"
ok "the tombstone is as the relay left it" "^1 0 bob bus-e2e/14$" "$($RC EXISTS $D) $($RC HGET $D active) $($RC HGET $D deleted_by) $($RC HGET $D deleted_ledger_id)"
# --- F-023: a legacy rollback of a verified promotion says so on the record ---
r=$(relay alice 15 memory_distill_candidate '{"scope":"site","entity_type":"gotcha","text":"the relay promoted this and the old door rolled it back","confidence":0.9,"derived_from":["session:d1"],"route":"add","evidence":"e2e","root_cause":"x"}'); C=$(key)
r=$(relay bob 16 memory_promote "{\"scope\":\"site\",\"key\":\"$C\",\"run_id\":\"d1\",\"gate\":\"G3:0.9\"}"); ok "relay promote" "^promoted" "$r"
r=$(legacy memory_rollback_promotion "{\"scope\":\"site\",\"key\":\"$C\",\"reason\":\"e2e\"}"); ok "legacy rollback of it" "^rolled back 1 " "$r"
ok "the record says nobody verified the rollback; its author stays" "^unverified unverified alice bob$" "$($RC HGET $C rolled_back_by) $($RC HGET $C updated_by) $($RC HGET $C written_by) $($RC HGET $C promoted_by)"
# --- the index: the legacy door's claim stands, a verified caller writes only its own rows ---
A='{"scope":"site","agent":"shared","path":"docs/notes/doors.md","title":"doors note","hash":"abcdef1","summary":"an indexed note"}'
r=$(legacy artifact_index_put "$A"); ok "legacy index put under any name" "^artifact new key=art:site:shared:" "$r"; ok "its row is marked unverified" "^unverified$" "$($RC HGET "$(key)" updated_by)"
ok "the relay refuses a row under another name" "agent must be the verified caller \(alice\)" "$(relay alice 4 artifact_index_put "$A")"
# --- a pack's bus lane is for a verified agent only ---
ok "the legacy door gets no bus lane" "Bus: not shown" "$(legacy context_pack '{"scope":"site","agent":"alice","task":"x"}')"
# context_pack is a write (F-165), so through the relay it carries a ledger entry.
ok "the relay's door gets it for the caller itself (no bus in the rig)" "Bus: unavailable \(not configured\)" "$(relay alice 81 context_pack '{"scope":"site","agent":"alice","task":"x"}')"
# --- three counters, one per class of request: counts only ---
n(){ $RC HGET memdoor:calls "$1"; }
l0=$(n legacy); y0=$(n relay); x0=$(n refused)
legacy memory_stats '{"scope":"site"}' >/dev/null; relay alice - memory_stats '{"scope":"site"}' >/dev/null
curl -s -o /dev/null -X POST $U -H 'Authorization: Bearer nope' -d '{}'; curl -s -o /dev/null -X POST $U -H 'Authorization: Bearer e2e-relay-token' -d '{}'
ok "one legacy call counts once" "^$((l0+1))$" "$(n legacy)"; ok "one relay call counts once" "^$((y0+1))$" "$(n relay)"; ok "a 401 and a 403 count as refused" "^$((x0+2))$" "$(n refused)"
r=$(relay alice - memory_stats '{"scope":"site"}'); ok "memory_stats shows the three counts" "calls \(all scopes\): legacy=$((l0+1)) relay=$((y0+2)) refused=$((x0+2))" "$r"
ok "and gives them as values" "^$((l0+1)) $((y0+2)) $((x0+2))$" "$(jq -r '.result.structuredContent.calls | "\(.legacy) \(.relay) \(.refused)"' "$LAST")"
ok "the counters hold three numbers and their three start times, nothing else (F-066)" "^legacy legacy_since refused refused_since relay relay_since$" "$($RC HKEYS memdoor:calls | sort | tr '\n' ' ' | sed 's/ $//')"
ok "each start time is unix seconds" "^[0-9]+ [0-9]+ [0-9]+$" "$($RC HMGET memdoor:calls legacy_since relay_since refused_since | tr '\n' ' ' | sed 's/ $//')"
ok "memory_stats shows when each count began" "calls counted since \(unix seconds\): legacy=[0-9]+ relay=[0-9]+ refused=[0-9]+" "$r"
echo "e2e-doors: $([[ $fail == 0 ]] && echo ALL PASS || echo FAILURES)"; exit $fail
