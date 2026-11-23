#!/usr/bin/env bash
# drift-fix-test — the harness red-keep pinned as the gate on applying 1a9e5a61.
#
# Two lessons from today are built in, because both cost me a false green:
#  - SELF is ABSOLUTE. The suite cd's, so a relative "$0" makes a mutant child
#    die rc=127 and "any non-zero" counts as red. A mutant must give rc EXACTLY 1.
#  - every assertion is above the verdict line. Six tests once sat below it and
#    the suite happily reported 52/0 with them contributing nothing.
set -uo pipefail
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
SUT_DEFAULT="$(cd "$(dirname "$0")" && pwd)/drift-fix.sh"
SUT="${1:-$SUT_DEFAULT}"
_run_tmp="$(mktemp -d)"; export TMPDIR="$_run_tmp"
trap 'rm -rf -- "$_run_tmp"' EXIT
pass=0; fail=0
ok()   { pass=$((pass+1)); echo "  ok   $1"; }
bad()  { fail=$((fail+1)); echo "  FAIL $1"; }

# A fixture: a bare origin plus a clone, with RECORD docs that mention a host and
# one spec. The judge is a stub so the test is about drift-fix, not about a model.
mkfix() {
  local d; d="$(mktemp -d)"
  git init -q --bare "$d/origin.git"
  git clone -q "$d/origin.git" "$d/repo" 2>/dev/null
  cd "$d/repo"
  mkdir -p docs/pm/specs docs/runbooks deploy/x
  printf '# README\n\nThe store runs on node-3 today.\n' > README.md
  printf '# spec\n\nThe store runs on node-9.\n' > docs/pm/specs/store.md
  printf '# runbook\n\nnode-1 holds the lease.\n' > docs/runbooks/r.md
  printf '# deploy doc\n\nnode-b is the agent.\n' > deploy/x/d.md
  git add -A
  git -c user.name=t -c user.email=t@t.invalid commit -qm base
  git push -q origin HEAD:main 2>/dev/null
  git fetch -q origin 2>/dev/null
  cd - >/dev/null
  echo "$d"
}
judge() {  # $1 = dir, $2 = the JSON the stub engine prints
  printf '#!/bin/sh\ncat > /dev/null\ncat <<'"'"'J'"'"'\n%s\nJ\n' "$2" > "$1/judge.sh"
  chmod +x "$1/judge.sh"
}
run() {  # name, want_rc, want_substring, dir, [sut]
  local name="$1" wrc="$2" want="$3" d="$4" sut="${5:-$SUT}" rc=0 out
  out="$(cd "$d" && AUTOLEARN_JUDGE_CMD="$d/judge.sh" GIT_IDENTITY_EMAIL=bot@test.invalid \
        bash "$sut" "$d/facts.json" "$d/repo" testrun 2>&1)" || rc=$?
  if [ "$rc" != "$wrc" ]; then bad "$name: rc $rc, want $wrc"; return; fi
  case "$out" in *"$want"*) ok "$name" ;; *) bad "$name: output has no '$want'"; echo "$out" | sed -n 1,3p | sed 's/^/       /' ;; esac
}

echo "drift-fix tests"
# 1. a RECORD edit the snapshot proves: applied, committed, NOT no-changes.
d=$(mkfix); echo '{"nodes":5}' > "$d/facts.json"
judge "$d" '{"edits":[{"file":"README.md","old":"The store runs on node-3 today.","new":"The store runs on node-5 today."}],"cluster_drift":[]}'
run "a RECORD edit applies and is committed" 0 "edits=1 refused=0 cluster_drift=0" "$d"

# 2. nothing to do: no-changes is the CORRECT answer here, and that is the control
#    that stops the status gate from being satisfied by always refusing.
d=$(mkfix); echo '{"nodes":5}' > "$d/facts.json"
judge "$d" '{"edits":[],"cluster_drift":[]}'
run "an empty verdict reports no-changes" 0 "(no-changes)" "$d"

# 3. a spec edit is refused outright (principle 1) and nothing is committed.
d=$(mkfix); echo '{"nodes":5}' > "$d/facts.json"
judge "$d" '{"edits":[{"file":"docs/pm/specs/store.md","old":"node-9","new":"node-5"}],"cluster_drift":[]}'
run "a spec edit is refused, not applied" 0 "edits=0 refused=1" "$d"

# 4. a file OUTSIDE the RECORD set is refused: this is the membership test.
d=$(mkfix); echo '{"nodes":5}' > "$d/facts.json"
judge "$d" '{"edits":[{"file":"docs/pm/STATE.md","old":"a","new":"b"}],"cluster_drift":[]}'
run "a non-RECORD file is refused" 0 "edits=0 refused=1" "$d"

# 5. ZERO edits but drift found: the finding file is UNTRACKED, so the changed-tree
#    branch must still be taken. This is red-keep's "must not say no-changes" case,
#    reached through the script's own path rather than by planting files.
d=$(mkfix); echo '{"nodes":5}' > "$d/facts.json"
judge "$d" '{"edits":[],"cluster_drift":[{"file":"docs/pm/specs/store.md","claim":"node-9","fact":"node-5"}]}'
run "0 edits + 1 drift still commits (the finding is untracked)" 0 "edits=0 refused=0 cluster_drift=1 branch=autolearn/drift-" "$d"

# 6. SCALE: 4000 drift rows, so the status output is far past any buffer anyone
#    might be tempted to read with head. Still must commit, still not no-changes.
d=$(mkfix); echo '{"nodes":5}' > "$d/facts.json"
rows=$(python3 -I -c 'import json;print(json.dumps([{"file":"docs/pm/specs/s%d.md"%i,"claim":"c%d"%i,"fact":"f%d"%i} for i in range(4000)]))')
judge "$d" "{\"edits\":[],\"cluster_drift\":$rows}"
run "4000 drift rows commit and do not report no-changes" 0 "cluster_drift=4000" "$d"

# 7. red-keep's N-2: git status ITSELF failing must refuse, never report
#    no-changes. The index is corrupted in the SOURCE repo so the worktree the
#    script makes inherits a broken object store.
d=$(mkfix); echo '{"nodes":5}' > "$d/facts.json"
judge "$d" '{"edits":[],"cluster_drift":[]}'
printf 'GARBAGE' > "$d/repo/.git/objects/info/alternates" 2>/dev/null || true
chmod 000 "$d/repo/.git/objects" 2>/dev/null
rc=0; out="$(cd "$d" && AUTOLEARN_JUDGE_CMD="$d/judge.sh" GIT_IDENTITY_EMAIL=bot@test.invalid \
      bash "$SUT" "$d/facts.json" "$d/repo" testrun 2>&1)" || rc=$?
chmod 755 "$d/repo/.git/objects" 2>/dev/null
case "$out" in
  *"(no-changes)"*) bad "a broken repo must not report no-changes (it did, rc $rc)" ;;
  *) ok "a broken repo does not report no-changes (rc $rc)" ;;
esac

# ---- MUTANTS. Above the verdict, deliberately. red-keep pinned four; I MEASURED
# which can actually go red, because an unreachable mutant reported as passing is
# the same false green as a test below the verdict line. Result:
#
#  TWO go red, and they are the two REAL fixes:
#    - dropping the `st=...|| exit 1` guard: a broken repo then reports no-changes.
#    - dropping the in_record loop: `${RECORD[@]}` membership stops being checked.
#
#  TWO CANNOT go red, which CONFIRMS red-keep's N-1 against my own commit message:
#    - `sed -n 1,25p` -> `head -25` stays green. mapfile reads from a process
#      substitution and bash DISCARDS its exit status, so the SIGPIPE never
#      reaches anything that tests it.
#    - `printf | grep -qxF` -> stays green. 25 short lines fit the pipe buffer, so
#      printf never blocks and never takes SIGPIPE. (Removed from the list: a
#      mutant that cannot fail is not evidence, and keeping it would have read as
#      a fifth passing check.)
#  So the commit message must say "2 traps + 4 hygiene", exactly as he asked, and
#  my original "four rc-141 traps" was two claims too many.
#
#  AND ONE MUTANT OF MINE WAS MIS-SPECIFIED: reverting only `if [ -n "$st" ]` to
#  `if git status --porcelain | grep -q .` stays GREEN, because the `st=` guard
#  above it still catches the broken repo first. The old SHAPE is both lines, so
#  the first mutant removes the guard rather than half of it. A mutant that tests
#  the wrong half reports a gap that is not there.
if [ "${DRIFT_FIX_TEST_MUTANTS:-1}" = 1 ]; then
  echo "mutants (rc must be EXACTLY 1; an equivalent one must stay GREEN)"
  for spec in \
    'st="$(git status --porcelain)" || { echo "drift-fix: git status failed (rc $?); refusing to report no-changes" >&2; exit 1; }@@' \
    'in_record=0; for __r in "${RECORD[@]}"; do [ "$__r" = "$f" ] \&\& { in_record=1; break; }; done@' \
    'sed -n 1,25p@head -25|hygiene' \
    'set -uo pipefail@set -uo  pipefail|hygiene'
  do
    want_green=0; case "$spec" in *'|hygiene') want_green=1; spec="${spec%|hygiene}";; esac
    from="${spec%%@*}"; to="${spec#*@}"
    M="$(mktemp)"; cp "$SUT" "$M"
    python3 -I - "$M" "$from" "$to" <<'PP'
import sys
p, a, b = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(p, encoding="utf-8").read()
if a not in s:
    sys.exit(7)
open(p, "w", encoding="utf-8").write(s.replace(a, b, 1))
PP
    case $? in
      7) bad "mutant '${from:0:40}' did not match the script -- the MUTANT is stale, not the code"; rm -f "$M"; continue ;;
    esac
    crc=0
    DRIFT_FIX_TEST_MUTANTS=0 bash "$SELF" "$M" >/dev/null 2>&1 || crc=$?
    rm -f "$M"
    if [ "$want_green" = 1 ]; then
      [ "$crc" = 0 ] && ok "HYGIENE (behaviour-preserving here): '${from:0:34}' stays GREEN" \
                     || bad "'${from:0:34}' went RED (rc $crc) -- it is no longer hygiene: something made it load-bearing, re-read red-keep's N-1 before trusting this suite"
    elif [ "$crc" = 0 ]; then
      bad "UNREACHED: the suite PASSED with '${from:0:46}' reverted -- nothing here tests it"
    elif [ "$crc" != 1 ]; then
      bad "mutant '${from:0:40}' gave rc $crc, not the suite's own 1 -- BROKEN HARNESS, not a red test"
    else
      ok "reverting '${from:0:46}' turns the suite red (rc 1)"
    fi
  done
fi

echo "drift-fix tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
