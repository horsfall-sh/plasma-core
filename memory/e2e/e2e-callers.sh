#!/bin/bash
# Local e2e for verified callers. Start the rig with the setting on:
#   SPIN_VARIABLE_CALLER_HEADERS=required e2e/up.sh && e2e/e2e-callers.sh
# Throwaway Redis on :16379; never prod. The headers are H_IDENTITY,
# H_LEDGER_ENTRY and H_SQUIRE in src/lib.rs. Every call here comes through the
# relay's door (e2e-relay-token); e2e-doors.sh covers the two doors side by side.
U=http://127.0.0.1:3999/mcp; RC="${E2E_HOME:-$HOME/.local-e2e}/redis-stack-server-7.4.0-v1/bin/redis-cli -p 16379"
H1=$(printf 'a%.0s' {1..64}); H2=$(printf 'b%.0s' {1..64})
# as <who> <ledger index, or - for a read> <request hash> <tool> <json args>
as(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'content-type: application/json' \
  -H "x-verified-identity: $1" -H "x-ledger-entry: bus-e2e/$2/$3" \
  -d "$(jq -nc --arg n "$4" --argjson a "$5" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:$n,arguments:$a}}')" \
  | tee "$LAST" | jq -r '.result.content[0].text // ("ERROR: " + .error.message)'; }
# key: the changed record's key from the last reply, read as a value (never out of the text)
LAST=$(mktemp); trap 'rm -f "$LAST"' EXIT
key(){ jq -r '.result.structuredContent.key // empty' "$LAST"; }
fail=0; ok(){ if grep -qE -- "$2" <<<"$3"; then echo "PASS $1"; else echo "FAIL $1 :: $3"; fail=1; fi; }
no(){ if grep -qE -- "$2" <<<"$3"; then echo "FAIL $1 :: $3"; fail=1; else echo "PASS $1"; fi; }
$RC FLUSHALL >/dev/null
# the gate
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer e2e-relay-token' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'); ok "no caller headers -> 403" '^403$' "$r"
r=$(curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -d '{}'); ok "a door refusal is JSON with a code" '^header_missing$' "$(jq -r .error.code <<<"$r")"; ok "and a message for a person" '^missing header x-verified-identity' "$(jq -r .error.message <<<"$r")"
r=$(curl -s -w ' %{http_code}' -X POST $U -H 'Authorization: Bearer e2e-token' -H 'x-verified-identity: alice' -H "x-ledger-entry: bus-e2e/1/$H1" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'); ok "required: the legacy token is refused, headers or not" '"code":"legacy_door_shut".* 403$' "$r"
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer nope' -H 'x-verified-identity: alice' -H "x-ledger-entry: bus-e2e/1/$H1" -d '{}'); ok "caller headers without the token -> 401" '^401$' "$r"
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'x-verified-identity: alice' -H 'x-ledger-entry: bus-e2e/1/short' -d '{}'); ok "malformed ledger entry -> 403" '^403$' "$r"
r=$(curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'x-verified-identity: a:b' -H "x-ledger-entry: bus-e2e/-/$H1" -d '{}'); ok "an identity with a colon is malformed" '"code":"header_malformed"' "$r"
# a first write records who, and keeps the claim apart
G='{"scope":"site","entity_type":"gotcha","text":"redis readiness passes while loading aof","root_cause":"tcpSocket probe","source":"i-am-the-operator"}'
r=$(as alice 1 $H1 memory_remember "$G"); K=$(key); ok "write as alice" "stored" "$r"
ok "source is the verified caller" "^alice$" "$($RC HGET $K source)"
ok "the claim is kept apart" "^i-am-the-operator$" "$($RC HGET $K claimed_source)"
ok "written_by" "^alice$" "$($RC HGET $K written_by)"; ok "ledger_id" "^bus-e2e/1$" "$($RC HGET $K ledger_id)"; ok "request_hash" "^$H1$" "$($RC HGET $K request_hash)"
# the same fact written again by someone else keeps its first author
r=$(as bob 2 $H2 memory_remember "$G"); ok "rewrite as bob" "key=$K" "$r"
ok "written_by kept" "^alice$" "$($RC HGET $K written_by)"; ok "updated_by" "^bob$" "$($RC HGET $K updated_by)"; ok "ledger_id follows the last write" "^bus-e2e/2$" "$($RC HGET $K ledger_id)"
# a keyed update: the new version is its writer's, the fact's first author carries over
r=$(as alice 3 $H1 memory_remember '{"scope":"site","entity_type":"current_state","text":"ollama runs on node-b","subject":"svc:ollama","relation":"node"}'); V1=$(key)
r=$(as bob 4 $H2 memory_remember '{"scope":"site","entity_type":"current_state","text":"ollama runs on node-1","subject":"svc:ollama","relation":"node"}'); V2=$(key); ok "keyed update supersedes" "superseded=1" "$r"
ok "new version: written_by is its writer" "^bob$" "$($RC HGET $V2 written_by)"; ok "new version: first_written_by is the first author" "^alice$" "$($RC HGET $V2 first_written_by)"
ok "first version: first_written_by" "^alice$" "$($RC HGET $V1 first_written_by)"
ok "old version untouched" "^alice$" "$($RC HGET $V1 updated_by)"
# a record from before provenance has an unknown author, not the updater
$RC HDEL $K written_by updated_by ledger_id request_hash claimed_source >/dev/null
$RC HDEL $K first_written_by >/dev/null
as bob 5 $H2 memory_remember "$G" >/dev/null; ok "old record -> unattributed" "^unattributed$" "$($RC HGET $K written_by)"; ok "old record: first author unattributed" "^unattributed$" "$($RC HGET $K first_written_by)"
# delete is a tombstone
r=$(as bob 6 $H2 memory_delete "{\"scope\":\"site\",\"key\":\"$K\"}"); ok "delete" "^deleted .*by=bob" "$r"
ok "record still exists" "^1$" "$($RC EXISTS $K)"; ok "text kept" "aof" "$($RC HGET $K text)"
ok "not live" "^0$" "$($RC HGET $K active)"; ok "deleted_by" "^bob$" "$($RC HGET $K deleted_by)"; ok "deleted_ledger_id" "^bus-e2e/6$" "$($RC HGET $K deleted_ledger_id)"
r=$(as alice - $H1 memory_recall '{"scope":"site","query":"redis readiness aof"}'); no "recall hides a tombstone" "loading aof" "$r"
r=$(as alice 8 $H1 memory_delete "{\"scope\":\"site\",\"key\":\"$K\"}"); ok "second delete is a no-op" "^already deleted" "$r"; no "second delete shows none of the text (F-065)" "was:" "$r"; ok "first deleter kept" "^bob$" "$($RC HGET $K deleted_by)"
r=$(as alice 9 $H1 memory_delete '{"scope":"site","key":"mem:project-b:0000000000000000"}'); ok "cross-scope delete refused" "record or episode key" "$r"
# writing a deleted fact again brings it back clean
as alice 10 $H1 memory_remember "$G" >/dev/null
ok "live again" "^1$" "$($RC HGET $K active)"; ok "tombstone cleared" "^0$" "$($RC HGET $K deleted_at)"; ok "deleted_ledger_id cleared" "^$" "$($RC HGET $K deleted_ledger_id)"
r=$(as alice - $H1 memory_recall '{"scope":"site","query":"redis readiness aof"}'); ok "recall serves it again" "loading aof" "$r"
# a write without a ledger entry is refused, and nothing is written
r=$(as alice - $H1 memory_remember '{"scope":"site","entity_type":"invariant","text":"a write with no ledger entry"}'); ok "write without a ledger entry refused" "needs a ledger entry" "$r"
# one audit entry per successful write, none for reads or refusals
ok "audit entries = 8 writes" "^8$" "$($RC XLEN memaudit:site)"
last=$($RC XREVRANGE memaudit:site + - COUNT 1 | tr '\n' ' ')
ok "audit names tool, caller, ledger entry and key" "action memory_remember by alice ledger_id bus-e2e/10 request_hash $H1 key $K" "$last"
# --- one ledger entry allows one call ---
r=$(as mallory 1 $H2 memory_remember '{"scope":"site","entity_type":"gotcha","text":"a replayed ledger entry writes this","root_cause":"x"}'); ok "a used ledger entry is refused" "already used" "$r"
ok "the refused call wrote no audit entry" "^8$" "$($RC XLEN memaudit:site)"
r=$(as alice - $H1 memory_recall '{"scope":"site","query":"replayed ledger entry"}'); no "the refused call wrote no record" "replayed ledger entry writes" "$r"
by(){ as alice - $H1 memory_by_ledger "{\"scope\":\"$1\",\"ledger_id\":\"$2\"}"; }
r=$(by site bus-e2e/1); ok "by-ledger: state" '"state":"done"' "$r"; ok "by-ledger: tool" '"tool":"memory_remember"' "$r"; ok "by-ledger: caller" '"by":"alice"' "$r"
ok "by-ledger: key" "\"key\":\"$K\"" "$r"; ok "by-ledger: record status" '"record":"live"' "$r"; ok "by-ledger: request hash" "\"request_hash\":\"$H1\"" "$r"
r=$(by site bus-e2e/9); ok "by-ledger: a refused tool call is state=error" '"state":"error"' "$r"
r=$(by team bus-e2e/1); ok "by-ledger: another scope sees no entry" "^no call" "$r"
r=$(by site bus-e2e/999); ok "by-ledger: an unused entry" "^no call" "$r"
r=$(by site bus-e2e/-); ok "by-ledger: a read has no entry" "ledger_id must be" "$r"
# --- the refusals a relay acts on carry a code ---
raw(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'x-verified-identity: mallory' -H "x-ledger-entry: bus-e2e/$1/$H2" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_remember","arguments":{"scope":"site","entity_type":"gotcha","text":"never stored","root_cause":"x"}}}' | jq -c .error.data; }
ok "a used ledger entry: data.code" '^\{"code":"ledger_reused"\}$' "$(raw 1)"
ok "a write without a ledger entry: data.code" '^\{"code":"class_mismatch"\}$' "$(raw -)"
ok "another refusal carries no code" '^null$' "$(curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'x-verified-identity: alice' -H "x-ledger-entry: bus-e2e/-/$H1" -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}' | jq -c .error.data)"
# --- by-ledger for a time window ---
win(){ as alice - $H1 memory_by_ledger "$1"; }
r=$(win '{"scope":"site","since":0}'); ok "window: every claimed entry of the scope, oldest first" '^9 bus-e2e/1 bus-e2e/10$' "$(jq -r '[(.entries|length), .entries[0].ledger_id, .entries[-1].ledger_id] | join(" ")' <<<"$r")"
ok "window: not truncated" '"more":false' "$r"; ok "window: an entry has its claim time" '^true$' "$(jq '.entries[0].claimed_at > 1700000000' <<<"$r")"
ok "window: a refused tool call is listed as an error" '^error$' "$(jq -r '.entries[] | select(.ledger_id=="bus-e2e/9") | .state' <<<"$r")"
ok "window: another scope sees nothing" '"entries":\[\]' "$(win '{"scope":"team","since":0}')"
ok "window: a past window is empty" '"entries":\[\]' "$(win '{"scope":"site","since":0,"until":1700000000}')"
ok "window: an entry and a window together are refused" "give either" "$(win '{"scope":"site","ledger_id":"bus-e2e/1","since":0}')"
ok "window: neither is refused" "give either" "$(win '{"scope":"site"}')"
# --- the squire is a note: on the record and on the ledger row ---
sq(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'content-type: application/json' -H 'x-verified-identity: alice' -H "x-ledger-entry: bus-e2e/$1/$H1" -H "x-caller-squire: $2" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_remember","arguments":{"scope":"site","entity_type":"gotcha","text":"a squire wrote this for alice","root_cause":"x"}}}'; }
r=$(sq 40 scribe-2 | tee "$LAST" | jq -r '.result.content[0].text'); SK=$(key); ok "write through a squire" "stored" "$r"
ok "squire on the record" "^scribe-2$" "$($RC HGET $SK squire)"; ok "the author is the identity, not the squire" "^alice$" "$($RC HGET $SK written_by)"
ok "squire on the ledger row" '"squire":"scribe-2"' "$(by site bus-e2e/40)"
ok "a malformed squire is refused" '"code":"header_malformed"' "$(sq 41 'Not A Squire')"
ok "and its ledger entry stays unused" "^no call" "$(by site bus-e2e/41)"
as alice 42 $H1 memory_remember '{"scope":"site","entity_type":"gotcha","text":"a squire wrote this for alice","root_cause":"x"}' >/dev/null; ok "a later write without a squire clears the note" "^$" "$($RC HGET $SK squire)"
as alice 43 $H1 memory_delete "{\"scope\":\"site\",\"key\":\"$SK\"}" >/dev/null
# --- indexing a note is a write: one ledger entry, one call ---
A='{"path":"docs/notes/e2e.md","title":"e2e note","hash":"abcdef1","summary":"an indexed note"}'
r=$(as alice 44 $H1 artifact_index_put "$A"); ok "index a note with no agent: it goes under the caller" "^artifact new key=art:site:alice:" "$r"
AK=$(key); ok "the row names who changed it" "^alice$" "$($RC HGET "$AK" updated_by)"; ok "and the ledger entry" "^bus-e2e/44$" "$($RC HGET "$AK" ledger_id)"
r=$(as alice 45 $H1 artifact_index_put "$(jq -c '.agent="bob"' <<<"$A")"); ok "indexing under another agent's name is refused" "agent must be the verified caller \(alice\)" "$r"
ok "and wrote no row for that agent" "^0$" "$($RC --scan --pattern 'art:site:bob:*' | wc -l)"
r=$(as alice 46 $H1 artifact_index_put "$(jq -c '.agent="shared"' <<<"$A")"); ok "a shared row from a caller index_shared_by does not list is refused (F-069)" "agent must be the verified caller \(alice\)" "$r"
ok "and wrote no shared row" "^0$" "$($RC --scan --pattern 'art:site:shared:*' | wc -l)"
r=$(by site bus-e2e/44); ok "its ledger row is under the default scope" '"tool":"artifact_index_put"' "$r"; ok "and is done" '"state":"done"' "$r"
ok "indexing again on the same entry is refused" "already used" "$(as alice 44 $H1 artifact_index_put "$A")"
ok "indexing without a ledger entry is refused" "needs a ledger entry" "$(as alice - $H1 artifact_index_put "$A")"
# --- header hygiene ---
r=$(curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'x-verified-identity: alice' -H 'x-verified-identity: mallory' -H "x-ledger-entry: bus-e2e/-/$H1" -d '{}'); ok "a repeated identity header is refused" '"code":"header_repeated"' "$r"
r=$(curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'x-verified-identity: unattributed' -H "x-ledger-entry: bus-e2e/-/$H1" -d '{}'); ok "the reserved identity is refused" '"code":"identity_reserved"' "$r"
r=$(curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'x-verified-identity: unverified' -H "x-ledger-entry: bus-e2e/-/$H1" -d '{}'); ok "the legacy door's name is refused as an identity" '"code":"identity_reserved"' "$r"
r=$(curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'x-verified-identity: shared' -H "x-ledger-entry: bus-e2e/-/$H1" -d '{}'); ok "the shared index owner is refused as an identity (F-069)" '"code":"identity_reserved"' "$r"
# --- episodes carry the caller; lists hide tombstones ---
E='{"scope":"site","session_id":"s1","created_at":1700000000,"text":"PROMPT: x\nOUTCOME: y"}'
since(){ as alice - $H1 memory_episodes_since '{"scope":"site","since":0,"include_text":true}'; }
r=$(as alice 20 $H1 memory_ingest_episode "$E"); EK=$(key); ok "episode stored" "episode stored" "$r"
ok "episode: written_by" "^alice$" "$($RC HGET $EK written_by)"; ok "episode: ledger_id" "^bus-e2e/20$" "$($RC HGET $EK ledger_id)"
ok "episodes_since lists it" '"session_id":"s1"' "$(since)"
r=$(as bob 21 $H2 memory_delete "{\"scope\":\"site\",\"key\":\"$EK\"}"); ok "episode deleted" "^deleted " "$r"
no "episodes_since hides a tombstone" '"session_id":"s1"' "$(since)"
as bob 22 $H2 memory_ingest_episode "$E" >/dev/null; ok "a re-ingested episode is listed again" '"session_id":"s1"' "$(since)"
ok "episode: author kept" "^alice$" "$($RC HGET $EK written_by)"; ok "episode: updated_by" "^bob$" "$($RC HGET $EK updated_by)"
ok "episode: tombstone cleared" "^0$" "$($RC HGET $EK deleted_at)"; ok "episode: no active field left" "^0$" "$($RC HEXISTS $EK active)"
cand(){ as "$1" "$2" $H1 memory_distill_candidate "$3"; }
r=$(cand alice 23 '{"scope":"site","entity_type":"gotcha","text":"never stage bench files on the kubelet nodefs","confidence":0.9,"derived_from":["session:s2"],"route":"add","evidence":"evicted","root_cause":"nodefs below threshold"}'); CG=$(key); ok "candidate queued" "candidate queued" "$r"
ok "candidates lists it" "bench files" "$(as alice - $H1 memory_candidates '{"scope":"site"}')"
ok "nn finds it" "$CG" "$(as alice - $H1 memory_nn '{"scope":"site","text":"never stage bench files on the kubelet nodefs","lane":"candidate"}')"
as alice 24 $H1 memory_delete "{\"scope\":\"site\",\"key\":\"$CG\"}" >/dev/null
no "candidates hides a tombstone" "bench files" "$(as alice - $H1 memory_candidates '{"scope":"site"}')"
no "nn hides a tombstone" "$CG" "$(as alice - $H1 memory_nn '{"scope":"site","text":"never stage bench files on the kubelet nodefs","lane":"candidate"}')"
# --- promote records who; a rollback never revives a tombstone ---
r=$(cand alice 25 '{"scope":"site","entity_type":"gotcha","text":"a drained node keeps its local-path volumes","confidence":0.9,"derived_from":["session:s5"],"route":"add","evidence":"pvc pending","root_cause":"node affinity"}'); CP=$(key)
r=$(as bob 26 $H2 memory_promote "{\"scope\":\"site\",\"key\":\"$CP\",\"run_id\":\"r1\",\"gate\":\"G3:0.9\"}"); ok "promote" "^promoted" "$r"
ok "promoted_by" "^bob$" "$($RC HGET $CP promoted_by)"; ok "promoted_ledger_id" "^bus-e2e/26$" "$($RC HGET $CP promoted_ledger_id)"; ok "promote keeps the author" "^alice$" "$($RC HGET $CP written_by)"
as alice 27 $H1 memory_delete "{\"scope\":\"site\",\"key\":\"$CP\"}" >/dev/null
r=$(as bob 28 $H2 memory_rollback_promotion "{\"scope\":\"site\",\"key\":\"$CP\",\"reason\":\"e2e\"}"); ok "rollback skips a deleted promotion" "rolled back 0 .*deleted since promotion" "$r"
ok "it is still a tombstone" "^alice$" "$($RC HGET $CP deleted_by)"; ok "and was not demoted" "^curated$" "$($RC HGET $CP kind)"
r=$(cand alice 29 '{"scope":"site","entity_type":"current_state","text":"ollama runs on node-3 since the move","confidence":0.9,"derived_from":["session:s6"],"route":"add","evidence":"ollama-x on node-3","subject":"svc:ollama","relation":"node"}'); CS=$(key)
r=$(as bob 30 $H2 memory_promote "{\"scope\":\"site\",\"key\":\"$CS\",\"run_id\":\"r2\",\"gate\":\"G6a\"}"); ok "keyed promote supersedes the live version" "superseded=$V2" "$r"
as alice 31 $H1 memory_delete "{\"scope\":\"site\",\"key\":\"$V2\"}" >/dev/null
r=$(as bob 32 $H2 memory_rollback_promotion '{"scope":"site","run_id":"r2","reason":"e2e"}'); ok "rollback by run" "rolled back 1 .*restored 0 .*stays a tombstone" "$r"
ok "the deleted prior is not live again" "^0$" "$($RC HGET $V2 active)"; ok "rolled_back_by" "^bob$" "$($RC HGET $CS rolled_back_by)"
ok "by-ledger: a rollback of a run names the run" '"key":"run:r2"' "$(by site bus-e2e/32)"
r=$(by site bus-e2e/27); ok "by-ledger: the record is now deleted" '"record":"deleted"' "$r"
ok "audit entries = 25 writes + 3 of the store's own (2 promotes, 1 rollback)" "^28$" "$($RC XLEN memaudit:site)"
ok "the internal promote entry names the caller" "action promote .* by bob" "$($RC XRANGE memaudit:site - + | tr '\n' ' ')"
# rev 4: the changed record's key is a value beside the text, and the ledger reads only that
raw(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-relay-token' -H 'content-type: application/json' \
  -H "x-verified-identity: $1" -H "x-ledger-entry: bus-e2e/$2/$3" \
  -d "$(jq -nc --arg n "$4" --argjson a "$5" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:$n,arguments:$a}}')"; }
r=$(raw alice 60 $H1 memory_remember '{"scope":"site","entity_type":"gotcha","text":"a key travels as a value","root_cause":"x"}')
K4=$(jq -r '.result.structuredContent.key' <<<"$r"); ok "a write gives its key as a value" '^mem:site:[0-9a-f]{16}$' "$K4"
ok "the value is the key in the text" "key=$K4 " "$(jq -r '.result.content[0].text' <<<"$r")"
ok "by-ledger names that key" "\"key\":\"$K4\"" "$(by site bus-e2e/60)"
r=$(raw alice 61 $H1 memory_delete '{"scope":"site","key":"mem:site:00000000000000ff"}')
ok "a delete that changed nothing carries no key value" '^null$' "$(jq -c '.result.structuredContent' <<<"$r")"
no "and its ledger row names no record" 'mem:site:00000000000000ff' "$(by site bus-e2e/61)"
r=$(raw alice 62 $H1 memory_ingest_episode '{"scope":"site","session_id":"s key=mem:site:forged","text":"x","created_at":1794000000}')
ok "a session_id that is not one word is refused" 'session_id' "$(jq -r '.error.message // .result.content[0].text' <<<"$r")"
r=$(raw alice 63 $H1 memory_ingest_episode '{"scope":"site","session_id":"s1,s2","text":"x","created_at":1794000000}')
ok "a session_id with a comma is refused" 'session_id' "$(jq -r '.error.message // .result.content[0].text' <<<"$r")"
# rev 5: a rollback of a run names the run as a value, and only when it rolled something back
r=$(cand alice 64 '{"scope":"site","entity_type":"gotcha","text":"a run rollback names its run","confidence":0.9,"derived_from":["session:s7"],"route":"add","evidence":"e","root_cause":"x"}'); CR=$(key)
as bob 65 $H2 memory_promote "{\"scope\":\"site\",\"key\":\"$CR\",\"run_id\":\"r5\",\"gate\":\"G3:0.9\"}" >/dev/null
r=$(raw bob 66 $H2 memory_rollback_promotion '{"scope":"site","run_id":"r5","reason":"e2e"}'); ok "a run rollback gives run:<id> as its key value" '^run:r5$' "$(jq -r '.result.structuredContent.key' <<<"$r")"
r=$(raw bob 67 $H2 memory_rollback_promotion '{"scope":"site","run_id":"r5","reason":"e2e"}'); ok "a rollback that changed nothing carries no key value" '^null$' "$(jq -c '.result.structuredContent' <<<"$r")"
# rev 5: the bus lane of a pack goes only to the agent the relay verified
# context_pack is a write (F-165: it adds to the caller's use counter), so it carries a ledger entry.
ok "a pack for the caller itself has the bus lane (no bus in the rig)" "Bus: unavailable \(not configured\)" "$(as alice 170 $H1 context_pack '{"scope":"site","agent":"alice","task":"x"}')"
ok "a pack asked for another agent has none" "Bus: not shown" "$(as alice 171 $H1 context_pack '{"scope":"site","agent":"bob","task":"x"}')"
ok "a pack with no ledger entry is refused as a write (F-165)" "context_pack changes stored state, so the call needs a ledger entry" "$(as alice - $H1 context_pack '{"scope":"site","agent":"alice","task":"x"}')"
echo "e2e-callers: $([[ $fail == 0 ]] && echo ALL PASS || echo FAILURES)"; exit $fail
