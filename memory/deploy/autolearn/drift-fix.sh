#!/usr/bin/env bash
# drift-fix — AUTOLEARN §8: compare RECORD docs to the live facts snapshot and fix
# them on a branch; report SPEC≠live mismatches as cluster drift (a finding),
# never editing a spec (principle 1: specs are desired state).
#   drift-fix.sh <facts.json> <repo> <run-id>
# Engine: $AUTOLEARN_JUDGE_CMD (prompt on stdin, JSON on stdout). Push only when
# DRIFT_PUSH=1 (deploy key). The branch is never merged automatically.
set -uo pipefail
FACTS="$1"; REPO="$2"; RUN="$3"
[[ -s "$FACTS" ]] || { echo "no facts snapshot"; exit 1; }
[[ -n "${AUTOLEARN_JUDGE_CMD:-}" ]] || { echo "no engine"; exit 1; }
DATE=$(date -u +%Y%m%d); BR="autolearn/drift-$DATE"
WT=$(mktemp -d); trap 'git -C "$REPO" worktree remove --force "$WT" >/dev/null 2>&1; rm -rf "$WT"' EXIT
git -C "$REPO" fetch -q origin main 2>/dev/null
git -C "$REPO" worktree add -q -B "$BR" "$WT" origin/main || { echo "worktree failed"; exit 1; }
cd "$WT"
# Bounded record-doc set: docs that assert placement/hosts. Specs are listed
# separately, read-only, for cluster-drift detection.
mapfile -t RECORD < <(git ls-files 'README.md' 'deploy/**/*.md' 'docs/runbooks/*.md' 'docs/pm/STATE.md' | xargs grep -l -E 'node-[0-9]' 2>/dev/null | sed -n 1,25p)
mapfile -t SPECS < <(git ls-files 'docs/pm/specs/**/*.md' | xargs grep -l -E 'node-[0-9]' 2>/dev/null | sed -n 1,25p)
{
  cat <<'P'
You maintain the ops-repo docs. Below is a LIVE, read-only snapshot of the
cluster (facts.json) and excerpts of docs that mention hosts. Find statements that
the snapshot PROVES wrong (placement "X runs on node-N", replica counts, kernel or
k3s versions, node counts). Ignore anything the snapshot cannot decide, historical
statements ("on 2026-07-13 X was…"), and intentions.

RECORD docs (describe what IS): propose minimal edits. "old" must be copied
VERBATIM from the excerpt and be unique in its file; "new" is the corrected text.
SPEC docs (desired state, under docs/pm/specs/): NEVER edit; if live differs from
what a spec REQUIRES, report it under cluster_drift.

Output ONLY JSON: {"edits":[{"file":"","old":"","new":"","fact":""}],"cluster_drift":[{"file":"","claim":"","fact":""}]}
An empty result is correct when nothing is proven wrong.

facts.json:
P
  jq -c . "$FACTS"
  for f in "${RECORD[@]}"; do echo; echo "=== RECORD $f"; grep -n -E -B1 -A1 'node-[0-9]|replica|kernel|k3s v' "$f" | sed -n 1,60p; done
  for f in "${SPECS[@]}"; do echo; echo "=== SPEC $f"; grep -n -E -B1 -A1 'node-[0-9]' "$f" | sed -n 1,30p; done
} > "$WT/.drift-prompt"
out=$(bash -c "$AUTOLEARN_JUDGE_CMD" < "$WT/.drift-prompt" 2>/dev/null)
rm -f "$WT/.drift-prompt"
json=$(python3 -I -c 'import sys,json,re
s=sys.stdin.read(); i=s.find("{")
d=json.JSONDecoder()
try: o,_=d.raw_decode(s[i:]); print(json.dumps(o))
except Exception: print("{}")' <<<"$out")
applied=0; refused=0
while IFS= read -r e; do
  [[ -z "$e" ]] && continue
  f=$(jq -r .file <<<"$e"); old=$(jq -r .old <<<"$e"); new=$(jq -r .new <<<"$e")
  case "$f" in docs/pm/specs/*|*..*|/*|"") refused=$((refused+1)); continue;; esac
  in_record=0; for __r in "${RECORD[@]}"; do [ "$__r" = "$f" ] && { in_record=1; break; }; done
  [ "$in_record" = 1 ] || { refused=$((refused+1)); continue; }
  [[ -n "$old" && "$old" != "$new" ]] || { refused=$((refused+1)); continue; }
  if python3 -I - "$f" "$old" "$new" <<'PY'
import sys
p,old,new=sys.argv[1:4]; s=open(p).read()
if s.count(old)!=1: sys.exit(1)
open(p,"w").write(s.replace(old,new,1))
PY
  then applied=$((applied+1)); else refused=$((refused+1)); fi
done < <(jq -c '.edits[]?' <<<"$json")
ndrift=$(jq '.cluster_drift|length' <<<"$json" 2>/dev/null || echo 0)
if [[ "$ndrift" -gt 0 ]]; then
  mkdir -p docs/findings
  { echo "# Cluster drift detected by memory-autolearn ($DATE, run $RUN)"; echo
    echo "Specs are desired state; these are places the LIVE cluster differs from a spec."
    echo "Fix the cluster (or amend the spec deliberately, with an ADR if a principle moves)."; echo
    jq -r '.cluster_drift[] | "- **\(.file)**: spec says “\(.claim)”; live: \(.fact)"' <<<"$json"; } > "docs/findings/$DATE-autolearn-cluster-drift.md"
fi
# red-keep N-2 on 1a9e5a61, the rc-141 class one level down: this was
# `[ -n "$(git status --porcelain)" ]`. There is no `set -e` here, so if git
# status ITSELF errored -- a corrupt index, a lock, a broken repo -- the
# substitution came back EMPTY, the test read "nothing to commit", and the run
# announced pushed=no-changes. A failure that reports success is worse than a
# crash: the CronJob goes green having committed nothing.
st="$(git status --porcelain)" || { echo "drift-fix: git status failed (rc $?); refusing to report no-changes" >&2; exit 1; }
if [ -n "$st" ]; then
  git add -A && git -c user.name=memory-autolearn -c user.email="${GIT_IDENTITY_EMAIL:?git-identity ConfigMap not wired}" commit -q -m "docs(drift): autolearn drift fixes $DATE (run $RUN)

$applied record-doc edit(s) proven by the live facts snapshot; $ndrift spec≠live
mismatch(es) reported as a finding (specs are never edited automatically).
Review and merge by hand (AUTOLEARN §8)."
  if [[ "${DRIFT_PUSH:-0}" == 1 ]]; then git push -q -f origin "$BR" && pushed=pushed || pushed=push-failed; else pushed=local-only; fi
else pushed=no-changes; fi
echo "drift edits=$applied refused=$refused cluster_drift=$ndrift branch=$BR ($pushed)"
