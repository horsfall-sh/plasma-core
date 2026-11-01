#!/usr/bin/env bash
# run-autolearn — the nightly AUTOLEARN pipeline (spec AUTOLEARN.md §2, ADR 0020).
# Stages run in order; each is idempotent; a failed stage never blocks the
# deterministic ones after it, and every stage reports ok|skipped:<why>|failed:<why>.
#
#   1 distill  : distill.sh --from-store           (needs the claude engine)
#   2 promote  : per scope: eval(pre) → memory-autolearn promote → eval(post);
#                regression > EVAL_TOLERANCE ⇒ memory-autolearn rollback --run (circuit breaker)
#   3 drift    : drift-facts.sh snapshot → claude engine → edits on autolearn/drift-<date>
#   4 report   : run JSON on the state PVC + memory (episodic history + 1 keyed line)
#
# Env: MEMORY_URL, MEMORY_TOKEN, AUTOLEARN_MODE=shadow|apply (default shadow),
#      AUTOLEARN_STATE (PVC mount), AUTOLEARN_SCOPES, CLAUDE_ENGINE (exec:knights-watch),
#      REPO (ops-repo checkout), EVAL_TOLERANCE (0.02), DRIFT_PUSH=1 to push the branch.
set -uo pipefail
MODE="${AUTOLEARN_MODE:-shadow}"
STATE="${AUTOLEARN_STATE:-/state}"; export AUTOLEARN_STATE="$STATE"
SCOPES="${AUTOLEARN_SCOPES:-site team project-a}"
REPO="${REPO:-/work/ops-repo}"
TOL="${EVAL_TOLERANCE:-0.02}"
export CLAUDE_ENGINE="${CLAUDE_ENGINE:-exec:knights-watch}"
RUN="${RUN_ID:-$(date -u +%Y%m%dT%H%MZ)}"
RUNDIR="$STATE/runs/$RUN"; mkdir -p "$RUNDIR" "$STATE/bin"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
declare -A ST                                   # stage → status (in-cluster bash 5)
log() { echo "[autolearn $RUN] $*"; }
[[ -n "${MEMORY_TOKEN:-}" ]] || { log "FATAL: MEMORY_TOKEN missing"; exit 1; }
case "$MODE" in shadow|apply) ;; *) log "FATAL: AUTOLEARN_MODE must be shadow|apply"; exit 1;; esac
APPLY=""; [[ "$MODE" == apply ]] && APPLY="--apply"

engine_ok() {
  case "$CLAUDE_ENGINE" in
    local) command -v claude >/dev/null ;;
    exec:*) timeout 20 kubectl exec -n example-agent "deploy/${CLAUDE_ENGINE#exec:}" -c "${CLAUDE_ENGINE#exec:}" -- true >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}
# The judge for memory-autolearn: same engine, prompt on stdin.
case "$CLAUDE_ENGINE" in
  local) export AUTOLEARN_JUDGE_CMD="mkdir -p /tmp/autolearn-engine && cd /tmp/autolearn-engine && claude -p" ;;
  exec:*) d="${CLAUDE_ENGINE#exec:}"; export AUTOLEARN_JUDGE_CMD="kubectl exec -i -n example-agent deploy/$d -c $d -- bash -lc 'mkdir -p /tmp/autolearn-engine && cd /tmp/autolearn-engine && claude -p'" ;;
esac

# --- tools (built from the checkout; module cache on the PVC) ---
export GOTOOLCHAIN=auto GOMODCACHE="$STATE/gomod" GOCACHE="$STATE/gocache"
( cd "$REPO" && go build -o "$STATE/bin/memory-autolearn" ./cmd/memory-autolearn && go build -o "$STATE/bin/memory-eval" ./cmd/memory-eval ) \
  || { log "FATAL: tool build failed"; exit 1; }
AL="$STATE/bin/memory-autolearn"; EV="$STATE/bin/memory-eval"
GOLD="$REPO/docs/pm/specs/claude-memory/gold-set"

# --- 1 distill ---
if engine_ok; then
  if bash "$REPO/deploy/claude-memory/distiller/distill.sh" --from-store > "$RUNDIR/distill.log" 2>&1; then ST[distill]=ok
  else ST[distill]="failed:rc=$?"; fi
else ST[distill]="skipped:engine-unavailable($CLAUDE_ENGINE)"; AUTOLEARN_JUDGE_CMD=""; fi
log "distill: ${ST[distill]}"

# --- 2 promote, guarded by eval ---
eval_scope() { # scope out.json → 0 ok / 1 no gold / 2 failed
  [[ -f "$GOLD/$1.yaml" ]] || return 1
  "$EV" --gold "$GOLD/$1.yaml" --url "$MEMORY_URL" --json "$2" >/dev/null 2>&1 || return 2
}
for scope in $SCOPES; do
  pre="$RUNDIR/eval-$scope-pre.json"; post="$RUNDIR/eval-$scope-post.json"
  eval_scope "$scope" "$pre"; pre_rc=$?
  if ! "$AL" promote --scope "$scope" --run "$RUN" $APPLY --json "$RUNDIR/promote-$scope.json" --state-dir "$STATE" > "$RUNDIR/promote-$scope.log" 2>&1; then
    ST[promote:$scope]="failed:$(tail -1 "$RUNDIR/promote-$scope.log" | cut -c1-120)"; continue
  fi
  ST[promote:$scope]="ok:$(head -1 "$RUNDIR/promote-$scope.log" | sed 's/^scope=[a-z]* run=[^ ]* //')"
  promoted=$(jq '[.decisions[]|select(.action=="promote")]|length' "$RUNDIR/promote-$scope.json" 2>/dev/null || echo 0)
  if [[ "$MODE" == apply && "$promoted" -gt 0 ]]; then
    if [[ $pre_rc -ne 0 ]]; then
      ST[eval:$scope]="skipped:no-baseline(rc=$pre_rc)"
    else
      "$EV" --gold "$GOLD/$scope.yaml" --url "$MEMORY_URL" --json "$post" --gate --baseline "$pre" --tolerance "$TOL" \
        > "$RUNDIR/eval-$scope-post.log" 2>&1; erc=$?
      if [[ $erc -eq 0 ]]; then ST[eval:$scope]="ok"
      else
        # Regression OR an eval we could not run: either way the promotions are
        # unverified, so fail closed and roll this run back for the scope.
        why=$(grep -q "GATE FAILED" "$RUNDIR/eval-$scope-post.log" && echo eval-regression || echo eval-unavailable)
        "$AL" rollback --scope "$scope" --run "$RUN" --reason "$why" --apply >> "$RUNDIR/promote-$scope.log" 2>&1
        ST[eval:$scope]="failed:$why → rolled back run $RUN"
      fi
    fi
  else
    [[ $pre_rc -eq 0 ]] && ST[eval:$scope]="ok(pre-only)" || ST[eval:$scope]="skipped:rc=$pre_rc"
  fi
  log "promote:$scope ${ST[promote:$scope]} | eval ${ST[eval:$scope]}"
done

# --- 3 drift ---
bash "$HERE/drift-facts.sh" > "$RUNDIR/facts.json" 2>/dev/null
if [[ -n "${AUTOLEARN_JUDGE_CMD:-}" ]]; then
  if bash "$HERE/drift-fix.sh" "$RUNDIR/facts.json" "$REPO" "$RUN" > "$RUNDIR/drift.log" 2>&1; then ST[drift]="ok:$(tail -1 "$RUNDIR/drift.log")"
  else ST[drift]="failed:$(tail -1 "$RUNDIR/drift.log" | cut -c1-120)"; fi
else ST[drift]="skipped:engine-unavailable (facts snapshot saved)"; fi
log "drift: ${ST[drift]}"

# --- 4 report ---
summary=$(for k in "${!ST[@]}"; do echo "$k=${ST[$k]}"; done | sort | paste -sd';' -)
jq -n --arg run "$RUN" --arg mode "$MODE" --arg s "$summary" '{run:$run, mode:$mode, stages:($s|split(";"))}' > "$RUNDIR/report.json"
evals=$(for scope in $SCOPES; do f="$RUNDIR/eval-$scope-post.json"; [[ -f "$f" ]] || f="$RUNDIR/eval-$scope-pre.json"; [[ -f "$f" ]] && jq -r --arg s "$scope" 'def r: .*1000|round/1000; "\($s): mrr=\(.aggregates.mrr|r) r@5=\(.aggregates.recall_at_k["5"]|r) ndcg@10=\(.aggregates.ndcg_at_k["10"]|r)"' "$f" 2>/dev/null; done | paste -sd'; ' -)
mcp() { curl -s -m30 -X POST "$MEMORY_URL" -H "authorization: Bearer $MEMORY_TOKEN" -H 'content-type: application/json' -d "$1" >/dev/null; }
text="memory-autolearn run $RUN mode=$MODE — $summary — eval: ${evals:-n/a}"
# history (episodic; the distiller skips autolearn-* sessions) …
mcp "$(jq -nc --arg t "$text" --arg sid "autolearn-$RUN" --argjson ca "$(date +%s)" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"memory_ingest_episode",arguments:{scope:"site",session_id:$sid,created_at:$ca,text:$t}}}')"
# … and ONE live line for the brief (keyed ⇒ superseded nightly).
mcp "$(jq -nc --arg t "$text" '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"memory_remember",arguments:{scope:"site",entity_type:"current_state",subject:"memory-autolearn",relation:"last-run",text:$t,source:"memory-autolearn"}}}')"
log "report: $RUNDIR/report.json"
# Non-zero exit only for failures (skips are expected while the engine is absent).
grep -q '=failed' <<<"$summary" && exit 1 || exit 0
