#!/bin/bash
# Local e2e for the autolearn server surface (throwaway Redis on :16379; never prod).
U=http://127.0.0.1:3999/mcp; RC="${E2E_HOME:-$HOME/.local-e2e}/redis-stack-server-7.4.0-v1/bin/redis-cli -p 16379"
call(){ curl -s -X POST $U -H 'Authorization: Bearer e2e-token' -H 'content-type: application/json' \
  -d "$(jq -nc --arg n "$1" --argjson a "$2" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:$n,arguments:$a}}')" \
  | jq -r '.result.content[0].text // ("ERROR: " + .error.message)'; }
fail=0; ok(){ if grep -qE -- "$2" <<<"$3"; then echo "PASS $1"; else echo "FAIL $1 :: $3"; fail=1; fi; }
no(){ if grep -qE -- "$2" <<<"$3"; then echo "FAIL $1 :: $3"; fail=1; else echo "PASS $1"; fi; }
$RC FLUSHALL >/dev/null; $RC CONFIG RESETSTAT >/dev/null
# auth
r=$(curl -s -o /dev/null -w '%{http_code}' -X POST $U -H 'Authorization: Bearer e2e-tokeX' -d '{}'); ok "bad bearer -> 401" '^401$' "$r"
# curated baseline
r=$(call memory_remember '{"scope":"site","entity_type":"current_state","text":"ollama runs on node-b","subject":"svc:ollama","relation":"node"}'); ok "keyed current_state" "keyed=" "$r"
PRIOR=$(grep -oE 'key=mem:site:[0-9a-f]+' <<<"$r" | cut -d= -f2)
r=$(call memory_remember '{"scope":"site","entity_type":"invariant","text":"node traffic uses the wired network","subject":"net:fabric","relation":"policy"}'); ok "invariant" "stored" "$r"
r=$(call memory_remember '{"scope":"site","entity_type":"gotcha","text":"redis readiness passes while loading aof","root_cause":"tcpSocket probe"}'); GOT=$(grep -oE 'key=mem:site:[0-9a-f]+' <<<"$r" | cut -d= -f2)
ok "rationale/root_cause persisted" "tcpSocket probe" "$($RC HGET $GOT root_cause)"
# ensure_index is version-gated
alters=$($RC INFO commandstats | grep -oE 'cmdstat_FT.ALTER:calls=[0-9]+' | cut -d= -f2)
ok "schema marker set" "autolearn-1" "$($RC GET mem_idx:schema_version)"
call memory_recall '{"scope":"site","query":"ollama"}' >/dev/null
alters2=$($RC INFO commandstats | grep -oE 'cmdstat_FT.ALTER:calls=[0-9]+' | cut -d= -f2)
ok "no FT.ALTER after first migration ($alters -> $alters2)" "^$alters$" "$alters2"
# candidates
cand(){ call memory_distill_candidate "$1"; }
r=$(cand '{"scope":"site","entity_type":"current_state","text":"ollama runs on node-1 since the eviction","confidence":0.9,"derived_from":["session:s1"],"route":"add","evidence":"ollama-x on node-1","subject":"svc:ollama","relation":"node"}'); C_STATE=$(grep -oE 'key=mem:site:[0-9a-f]+' <<<"$r" | cut -d= -f2); ok "candidate queued" "candidate queued" "$r"
r=$(cand '{"scope":"site","entity_type":"gotcha","text":"never stage bench files on the kubelet nodefs","confidence":0.9,"derived_from":["session:s2"],"route":"add","evidence":"evicted","root_cause":"nodefs below threshold"}'); C_GOT=$(grep -oE 'key=mem:site:[0-9a-f]+' <<<"$r" | cut -d= -f2)
r=$(cand '{"scope":"site","entity_type":"invariant","text":"all nodes must run the same kernel","confidence":0.95,"derived_from":["session:s3"],"route":"add","evidence":"same kernel"}'); C_INV=$(grep -oE 'key=mem:site:[0-9a-f]+' <<<"$r" | cut -d= -f2)
r=$(cand '{"scope":"site","entity_type":"gotcha","text":"redis readiness passes while loading aof","confidence":0.9,"derived_from":["session:s4"],"route":"add","evidence":"x","root_cause":"y"}'); ok "identical-text candidate cannot demote curated" "duplicate" "$r"
ok "curated record still curated" "^curated$" "$($RC HGET $GOT kind)"
# brief + recall exclude candidates (bug 1)
b=$(call memory_session_brief '{"scope":"site"}'); no "brief hides candidates" "all nodes must run the same kernel|node-1 since" "$b"; ok "brief shows curated" "ollama runs on node-b" "$b"
r=$(call memory_recall '{"scope":"site","query":"ollama node"}'); no "recall hides candidates" "node-1 since" "$r"
r=$(call memory_candidates '{"scope":"site"}'); ok "candidates lists 3 open" "^3 candidate" "$r"
# promote
r=$(call memory_promote "{\"scope\":\"site\",\"key\":\"$C_INV\",\"run_id\":\"r1\",\"gate\":\"t\"}"); ok "invariant promotion refused" "human-only" "$r"
r=$(call memory_promote "{\"scope\":\"site\",\"key\":\"$C_GOT\",\"run_id\":\"r1\",\"gate\":\"G3:0.9\",\"merge_derived_from\":[\"session:s9\"]}"); ok "promote gotcha" "promoted" "$r"
ok "lineage merged" "session:s2\|session:s9" "$($RC HGET $C_GOT derived_from)"
r=$(call memory_promote "{\"scope\":\"site\",\"key\":\"$C_STATE\",\"run_id\":\"r1\",\"gate\":\"G6a\"}"); ok "promote keyed supersedes prior" "superseded=$PRIOR" "$r"
ok "prior stamped" "^0$" "$($RC HGET $PRIOR active)"
r=$(call memory_promote "{\"scope\":\"site\",\"key\":\"$C_GOT\",\"run_id\":\"r1\",\"gate\":\"x\"}"); ok "double promote refused" "not a candidate|already" "$r"
r=$(call memory_recall '{"scope":"site","query":"ollama node"}'); ok "recall serves promoted" "node-1 since" "$r"; no "recall hides superseded" "runs on node-b" "$r"
b=$(call memory_session_brief '{"scope":"site"}'); ok "brief shows promoted state" "node-1 since" "$b"
# resolve
r=$(call memory_resolve_candidate "{\"scope\":\"site\",\"key\":\"$C_INV\",\"run_id\":\"r1\",\"resolution\":\"rejected\",\"reason\":\"test\"}"); ok "resolve rejected" "resolved" "$r"
r=$(call memory_stats '{"scope":"site"}'); ok "stats resolutions" "open=0 promoted=2 rejected=1" "$r"
# rollback by run restores prior exactly
r=$(call memory_rollback_promotion '{"scope":"site","run_id":"r1","reason":"e2e"}'); ok "rollback run" "rolled back 2 promotion" "$r"
ok "prior live again" "^1$" "$($RC HGET $PRIOR active)"; ok "prior valid_to reset" "^0$" "$($RC HGET $PRIOR valid_to)"
ok "prior superseded_by removed" "^0$" "$($RC HEXISTS $PRIOR superseded_by)"
r=$(call memory_recall '{"scope":"site","query":"ollama node"}'); ok "recall back to prior" "runs on node-b" "$r"; no "rolled-back hidden" "node-1 since" "$r"
r=$(call memory_rollback_promotion '{"scope":"site","run_id":"r1","reason":"again"}'); ok "rollback idempotent" "rolled back 0" "$r"
ok "audit stream" "^[5-9]$" "$($RC XLEN memaudit:site)"
r=$(call memory_episodes_since '{"scope":"site","since":0,"include_text":true}'); ok "episodes_since include_text (empty ok)" "no episodes|JSON lines" "$r"
call memory_ingest_episode '{"scope":"site","session_id":"s1","created_at":1700000000,"text":"PROMPT: x\nOUTCOME: y"}' >/dev/null
r=$(call memory_episodes_since '{"scope":"site","since":0,"include_text":true}'); ok "episode text JSON line" '"session_id":"s1".*OUTCOME' "$r"
r=$(call memory_recall '{"scope":"site","query":"ollama","ranking":{"text_weight":0,"half_life_days":30,"decay_floor":0.5}}'); ok "ranking override accepted" "memor" "$r"
r=$(call memory_candidates '{"scope":"project-b"}'); ok "project-b rejected" "ERROR|disabled|excluded" "$r"
echo "e2e: $([[ $fail == 0 ]] && echo ALL PASS || echo FAILURES)"; exit $fail
