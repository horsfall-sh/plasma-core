#!/usr/bin/env bash
# drift-fix-test — the harness red-keep pinned as the gate on applying 1a9e5a61.
#
# SECOND VERSION. The first reported 11 passed / 0 failed and EVERY RED IN IT WAS
# FALSE. red-keep proved all three, and each is a different way for a green suite
# to mean nothing:
#   M-1  the guard's own test died at `worktree add`, never reaching git status,
#        so it passed on any shape of the guard.
#   M-2  a mutant was a SYNTAX ERROR, not a revert: the spec was split on the
#        first '@', which sits inside "${RECORD[@]}". Every case then gave rc 2.
#   M-3  the other mutant went red through `set -u` ($st unbound), not through
#        behaviour -- and the guard's own test PASSED under it. "rc exactly 1"
#        was satisfied by accident.
# So the fixes here are: TAB-separated specs (a tab cannot occur in these
# strings), a PATH shim that breaks git status AFTER the worktree exists, and
# every mutant declaring WHICH case must go red -- a child rc is not evidence
# that the right thing failed.
set -uo pipefail
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
SUT_DEFAULT="$(cd "$(dirname "$0")" && pwd)/drift-fix.sh"
SUT="${1:-$SUT_DEFAULT}"
REAL_GIT="$(command -v git)"
_run_tmp="$(mktemp -d)"; export TMPDIR="$_run_tmp"
trap 'rm -rf -- "$_run_tmp"' EXIT
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  ok   $1"; }
bad() { fail=$((fail+1)); echo "  FAIL $1"; }

mkfix() {
  local d; d="$(mktemp -d)"
  "$REAL_GIT" init -q --bare "$d/origin.git"
  "$REAL_GIT" clone -q "$d/origin.git" "$d/repo" 2>/dev/null
  ( cd "$d/repo"
    mkdir -p docs/pm/specs docs/runbooks deploy/x
    printf '# README\n\nThe store runs on node-3 today.\n' > README.md
    printf '# spec\n\nThe store runs on node-9.\n' > docs/pm/specs/store.md
    printf '# runbook\n\nnode-1 holds the lease.\n' > docs/runbooks/r.md
    printf '# deploy doc\n\nnode-b is the agent.\n' > deploy/x/d.md
    "$REAL_GIT" add -A
    "$REAL_GIT" -c user.name=t -c user.email=t@t.invalid commit -qm base
    "$REAL_GIT" push -q origin HEAD:main 2>/dev/null
    "$REAL_GIT" fetch -q origin 2>/dev/null )
  echo '{"nodes":5}' > "$d/facts.json"
  echo "$d"
}
judge() { printf '#!/bin/sh\ncat > /dev/null\ncat <<'"'"'J'"'"'\n%s\nJ\n' "$2" > "$1/judge.sh"; chmod +x "$1/judge.sh"; }
drive() {  # dir -> runs the SUT, prints its output, returns its rc
  ( cd "$1" && AUTOLEARN_JUDGE_CMD="$1/judge.sh" GIT_IDENTITY_EMAIL=bot@test.invalid \
      bash "$SUT" "$1/facts.json" "$1/repo" testrun 2>&1 )
}
run() {  # name, want_rc, want_substring, dir
  local name="$1" wrc="$2" want="$3" d="$4" rc=0 out
  out="$(drive "$d")" || rc=$?
  if [ "$rc" != "$wrc" ]; then bad "$name: rc $rc, want $wrc"; echo "$out" | sed -n 1,2p | sed 's/^/       /'; return; fi
  case "$out" in *"$want"*) ok "$name" ;; *) bad "$name: output has no '$want'"; echo "$out" | sed -n 1,2p | sed 's/^/       /' ;; esac
}

echo "drift-fix tests"
d=$(mkfix); judge "$d" '{"edits":[{"file":"README.md","old":"The store runs on node-3 today.","new":"The store runs on node-5 today."}],"cluster_drift":[]}'
run "C1 a RECORD edit applies and is committed" 0 "edits=1 refused=0 cluster_drift=0" "$d"
d=$(mkfix); judge "$d" '{"edits":[],"cluster_drift":[]}'
run "C2 an empty verdict reports no-changes" 0 "(no-changes)" "$d"
d=$(mkfix); judge "$d" '{"edits":[{"file":"docs/pm/specs/store.md","old":"node-9","new":"node-5"}],"cluster_drift":[]}'
run "C3 a spec edit is refused, not applied" 0 "edits=0 refused=1" "$d"
d=$(mkfix); judge "$d" '{"edits":[{"file":"docs/pm/STATE.md","old":"a","new":"b"}],"cluster_drift":[]}'
run "C4 a non-RECORD file is refused" 0 "edits=0 refused=1" "$d"
d=$(mkfix); judge "$d" '{"edits":[],"cluster_drift":[{"file":"docs/pm/specs/store.md","claim":"node-9","fact":"node-5"}]}'
run "C5 0 edits + 1 drift still commits (untracked finding)" 0 "edits=0 refused=0 cluster_drift=1 branch=autolearn/drift-" "$d"
d=$(mkfix); rows=$(python3 -I -c 'import json;print(json.dumps([{"file":"docs/pm/specs/s%d.md"%i,"claim":"c%d"%i,"fact":"f%d"%i} for i in range(4000)]))')
judge "$d" "{\"edits\":[],\"cluster_drift\":$rows}"
run "C6 4000 drift rows commit, not no-changes" 0 "cluster_drift=4000" "$d"

# C7 is red-keep's M-1. The FIRST version chmod'ed .git/objects and planted a
# garbage alternates file, which broke `git worktree add` on line 15 -- the script
# died with "worktree failed" long before git status, so the case passed on ANY
# shape of the guard. He proved it by restoring the true old shape: still green.
# The repo must therefore be HEALTHY and only `git status --porcelain` must fail,
# which a PATH shim does, AFTER the worktree exists. And the assertion is now
# rc == 1 AND the guard's own words on stderr -- the old test accepted anything
# that merely lacked "(no-changes)", rc 0 included.
d=$(mkfix); judge "$d" '{"edits":[],"cluster_drift":[]}'
mkdir -p "$d/bin"
{ echo '#!/bin/sh'
  echo 'for a in "$@"; do [ "$a" = "--porcelain" ] || continue'
  echo '  case " $* " in *" status "*) echo "simulated git status failure" >&2; exit 128 ;; esac'
  echo 'done'
  echo "exec $REAL_GIT \"\$@\"" ; } > "$d/bin/git"
chmod +x "$d/bin/git"
c7rc=0
c7out="$( cd "$d" && PATH="$d/bin:$PATH" AUTOLEARN_JUDGE_CMD="$d/judge.sh" GIT_IDENTITY_EMAIL=bot@test.invalid \
          bash "$SUT" "$d/facts.json" "$d/repo" testrun 2>&1 )" || c7rc=$?
if [ "$c7rc" != 1 ]; then bad "C7 a failing git status must give rc 1, got $c7rc"; echo "$c7out" | sed -n 1,3p | sed 's/^/       /'
elif case "$c7out" in *"git status failed"*) false;; *) true;; esac; then
  bad "C7 rc 1 but the guard's own message is absent -- it died somewhere else"; echo "$c7out" | sed -n 1,3p | sed 's/^/       /'
elif case "$c7out" in *"(no-changes)"*) true;; *) false;; esac; then
  bad "C7 reported no-changes despite a failing git status"
else ok "C7 a failing git status refuses, by name, with rc 1"; fi
# and the control that stops C7 passing because the shim broke everything:
c7c=0; c7cout="$( cd "$d" && PATH="$d/bin:$PATH" "$d/bin/git" -C "$d/repo" rev-parse --verify HEAD )" || c7c=$?
[ "$c7c" = 0 ] && ok "C7-control the shim leaves every other git command working" \
               || bad "C7-control the shim broke git itself (rc $c7c) -- C7 proves nothing"

# ---- MUTANTS. TAB-separated (red-keep M-2: '@' occurs inside "${RECORD[@]}").
# Each declares WHICH case must go red, because a child rc is not evidence that
# the right thing failed (M-3: a mutant went red on C1-C6 through `set -u` while
# the guard's own case PASSED under it).
if [ "${DRIFT_FIX_TEST_MUTANTS:-1}" = 1 ]; then
  echo "mutants (the named case must go red; hygiene must stay fully GREEN)"
  # red-keep N-1 on 2075715c: the results went `printf | while ... > mut.txt`
  # and the tally counted '^  ok'/'^  FAIL' in that file. IF THE LOOP EXITED
  # EARLY, mut.txt was SHORT, fail stayed 0 and the suite went GREEN OVER
  # FEWER MUTANTS -- the same fault as the six tests I once appended BELOW
  # the verdict line. The spec list now goes to a file, the loop reads THAT
  # file, and one verdict per spec is asserted.
  printf '%s\n' \
    'st="$(git status --porcelain)" || { echo "drift-fix: git status failed (rc $?); refusing to report no-changes" >&2; exit 1; }%%NL%%if [ -n "$st" ]; then	if git status --porcelain | grep -q .; then	C7' \
    'in_record=0; for __r in "${RECORD[@]}"; do [ "$__r" = "$f" ] && { in_record=1; break; }; done	printf "%s\\n" "${RECORD[@]}" | grep -qxF -- "$f" && in_record=1 || in_record=0	hygiene' \
    'sed -n 1,25p	head -25	hygiene' \
    'set -uo pipefail	set -uo  pipefail	hygiene' \
  > "$_run_tmp/specs.txt"
  nspecs=$(grep -c . "$_run_tmp/specs.txt")
  while IFS=$'\t' read -r from to want; do
      M="$(mktemp)"; cp "$SUT" "$M"
      if ! python3 -I -c '
import sys
p, a, b = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(p, encoding="utf-8").read()
a = a.replace("%%NL%%", "\n"); b = b.replace("%%NL%%", "\n")
if a not in s: sys.exit(7)
open(p, "w", encoding="utf-8").write(s.replace(a, b, 1))' "$M" "$from" "$to"; then
        echo "  FAIL mutant '${from:0:34}' did not match -- the MUTANT is stale, not the code"; rm -f "$M"; continue
      fi
      if ! bash -n "$M" 2>/dev/null; then
        echo "  FAIL mutant '${from:0:34}' does not even parse -- it is a typo, not a revert"; rm -f "$M"; continue
      fi
      crc=0; cout="$(DRIFT_FIX_TEST_MUTANTS=0 bash "$SELF" "$M" 2>&1)" || crc=$?
      rm -f "$M"
      reds="$(printf '%s\n' "$cout" | grep -c '^  FAIL')"
      if [ "$want" = hygiene ]; then
        [ "$crc" = 0 ] && echo "  ok   HYGIENE: '${from:0:30}' changes nothing (suite stays GREEN)" \
                       || echo "  FAIL '${from:0:30}' went RED (rc $crc, $reds case(s)) -- it is no longer hygiene; something made it load-bearing"
      elif [ "$crc" != 1 ]; then
        echo "  FAIL mutant '${from:0:30}' gave rc $crc, not 1 -- broken harness, not a red test"
      # red-keep N-2: "^  FAIL C7" ALSO MATCHES "  FAIL C7-control", so a mutant
      # that broke only the CONTROL would have been credited as "turns C7 red".
      # Anchor on the end of the label: cases emit "FAIL C7 <text>" or "FAIL <n>: <text>".
      elif printf '%s\n' "$cout" | grep -qE "^  FAIL $want[ :]"; then
        if [ "$reds" = 1 ]; then echo "  ok   reverting '${from:0:30}' turns $want red, and ONLY $want"
        else echo "  ok   reverting '${from:0:30}' turns $want red (plus $((reds-1)) other case(s))"; fi
      else
        echo "  FAIL mutant '${from:0:30}' went red ($reds case(s)) but NOT on $want -- it fails for the wrong reason"
        printf '%s\n' "$cout" | grep '^  FAIL' | sed -n 1,2p | sed 's/^/       /'
      fi
    done < "$_run_tmp/specs.txt" > "$_run_tmp/mut.txt"
  cat "$_run_tmp/mut.txt"
  # One verdict per spec, or the tally is counting a truncated file.
  # `grep -c` PRINTS 0 AND EXITS 1, so every count here is `|| true`-guarded.
  verdicts=$(grep -cE '^  (ok|FAIL)' "$_run_tmp/mut.txt" || true)
  if [ "$verdicts" = "${nspecs}" ]; then
    ok "mutant tally: $verdicts verdict(s) for $nspecs spec(s)"
  else
    bad "mutant tally: $verdicts verdict(s) for $nspecs spec(s) -- the loop stopped early, so the green was over fewer mutants"
  fi
  pass=$((pass + $(grep -c '^  ok' "$_run_tmp/mut.txt" || true)))
  fail=$((fail + $(grep -c '^  FAIL' "$_run_tmp/mut.txt" || true)))
fi

echo "drift-fix tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
