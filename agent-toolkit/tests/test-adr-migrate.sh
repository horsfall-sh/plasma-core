#!/usr/bin/env bash
# Tests for tools/adr-migrate.py: first-layout ADRs to the sub-ADR layout. Runs on the build service only, never in a pod.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
M="$HERE/../tools/adr-migrate.py"; V="$HERE/../tools/adr-validate.py"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0; npass=0; nfail=0
ok()  { if [ "$1" -eq 0 ]; then echo "PASS: $2"; npass=$((npass+1)); else echo "FAIL: $2"; fail=1; nfail=$((nfail+1)); fi; }
bad() { if [ "$1" -ne 0 ]; then echo "PASS: refused: $2"; npass=$((npass+1)); else echo "FAIL (accepted bad input): $2"; fail=1; nfail=$((nfail+1)); fi; }
S="$T/src"; mkdir -p "$S"
cat > "$S/0001-00-parent.yaml" <<'EOT'
id: ADR-p-0001
title: A parent decision
status: accepted
superseded_by: null
supersedes: []
implementation:
  status: partial
  evidence:
    - "repo@abcdef1 a.rs:1 [main]"
date: 2026-12-07
context:
  scope:
    system: Sys
    component: Comp
    in_scope: [a]
    out_of_scope: [b]
    interfaces: ["x -> y: z"]
  purpose: |
    Why it exists.
  backstory: |
    How it came to be.
deciders: [operator, the lead]
sources: [W-19]
decision: |
  Do the thing; see ADR-p-0001-01 and ADR-p-0002.
spec:
  - "The thing MUST work. Related: ADR-p-0002."
consequences:
  - A consequence.
alternatives:
  - option: Other way
    why: Not chosen
EOT
cat > "$S/0001-01-sub.yaml" <<'EOT'
id: ADR-p-0001-01
title: A change to the thing
status: accepted
superseded_by: null
supersedes: []
implementation:
  status: not-implemented
  evidence: []
date: 2026-12-09
context:
  scope:
    system: Sys
    component: Comp
    in_scope: [a]
    out_of_scope: [b]
    interfaces: ["x -> y: z"]
  purpose: |
    Why the change.
  backstory: |
    A ruling on 12-09 changed it.
    Second line.
deciders: [operator, the lead]
sources: [W-19]
decision: |
  Submit it the new way.
spec:
  - "The thing MUST also do the extra work."
consequences:
  - Builders update.
alternatives:
  - option: Other way
    why: Not chosen
EOT
sed 's/0001/0002/g; s/A parent decision/A second parent/' "$S/0001-00-parent.yaml" | sed 's/see ADR-p-0002-01 and ADR-p-0002/see ADR-p-0001/' > "$S/0002-00-second.yaml"
sed -i 's/Related: ADR-p-0002\./Related: ADR-p-0001./' "$S/0002-00-second.yaml"
printf 'adrs: []\n' > "$S/INDEX.yaml"
D="$T/out"
python3 "$M" "$S" "$D" --kind 0001-01=extension >/dev/null; ok $? "migrates a clean set"
[ -f "$D/0001-01-sub.yaml" ] && [ -f "$D/0002-00-second.yaml" ]; ok $? "files keep their names"
[ ! -f "$D/INDEX.yaml" ]; ok $? "the old INDEX.yaml is not copied"
grep -q '^id: ADR-p-0001-00$' "$D/0001-00-parent.yaml"; ok $? "parent id gets -00"
grep -q 'ADR-p-0002-00\.' "$D/0001-00-parent.yaml"; ok $? "a cited id in a spec line gets -00"
grep -q 'ADR-p-0001-01' "$D/0001-00-parent.yaml"; ok $? "a sub id in prose is left alone"
! grep -q 'ADR-p-0002[^-]' "$D/0001-00-parent.yaml"; ok $? "no old-form id is left"
grep -q '^parent: ADR-p-0001-00$' "$D/0001-01-sub.yaml" && grep -q '^sub: "01"$' "$D/0001-01-sub.yaml" && grep -q '^change_kind: extension$' "$D/0001-01-sub.yaml"; ok $? "sub gains parent, sub, change_kind from --kind"
grep -q '^what_changes: |$' "$D/0001-01-sub.yaml" && grep -q '^  Submit it the new way\.$' "$D/0001-01-sub.yaml"; ok $? "what_changes is the old decision text"
grep -q '^  A ruling on 12-09 changed it\.$' "$D/0001-01-sub.yaml" && grep -q '^  Second line\.$' "$D/0001-01-sub.yaml"; ok $? "why is the old backstory text, every line"
! grep -q '^context:\|^decision:\|^alternatives:\|^superseded_by:\|^supersedes:' "$D/0001-01-sub.yaml"; ok $? "sub loses the parent-only keys"
grep -q 'The thing MUST also do the extra work' "$D/0001-01-sub.yaml" && grep -q '^date: 2026-12-09$' "$D/0001-01-sub.yaml"; ok $? "spec and date carried untouched"
python3 "$V" --index "$D" > "$D/INDEX.yaml"; ok $? "index generates for the output"
python3 "$V" "$D" >/dev/null; ok $? "the output validates"
# the default change_kind, and a second run is a no-op
python3 "$M" "$S" "$T/out2" >/dev/null; ok $? "default kind works"
grep -q '^change_kind: adjustment$' "$T/out2/0001-01-sub.yaml"; ok $? "default kind is adjustment"
python3 "$M" "$D" "$T/out3" >/dev/null; ok $? "a second run on migrated files works"
diff -r -x INDEX.yaml "$D" "$T/out3" >/dev/null; ok $? "a second run changes nothing"
# refusals
python3 "$M" "$S" "$S" >/dev/null; bad $? "same dir for source and destination"
python3 "$M" "$S" "$D" >/dev/null; bad $? "non-empty destination"
python3 "$M" "$S" "$T/o4" --kind 0001-01=bogus >/dev/null; bad $? "unknown kind"
python3 "$M" "$S" "$T/o5" --kind 0009-01=extension >/dev/null; bad $? "--kind naming no file"
python3 "$M" "$T/nonexistent" "$T/o6" >/dev/null; bad $? "unreadable source"
mkdir "$T/nb"; grep -v '^  backstory:\|^    A ruling\|^    Second' "$S/0001-01-sub.yaml" > "$T/nb/0001-01-sub.yaml"
python3 "$M" "$T/nb" "$T/o7" >/dev/null; bad $? "sub with no backstory refuses, nothing guessed"
[ ! -d "$T/o7" ]; ok $? "a refusal writes nothing"
for st in '>' '>-' '|+'; do
  n="$T/bs$RANDOM"; mkdir "$n"; sed "s/^decision: |\$/decision: $st/" "$S/0001-01-sub.yaml" > "$n/0001-01-sub.yaml"
  grep -q "^decision: $st\$" "$n/0001-01-sub.yaml"; ok $? "fixture has decision: $st"
  python3 "$M" "$n" "$n.out" >/dev/null 2>&1; bad $? "decision: $st refuses"
  [ ! -d "$n.out" ]; ok $? "decision: $st writes nothing"
done
mkdir "$T/tb"; printf 'id: ADR-p-0003\n\ttitle: x\n' > "$T/tb/0003-00-tab.yaml"
python3 "$M" "$T/tb" "$T/o8" >/dev/null; bad $? "tab refuses"
echo "test result: $npass passed; $nfail failed"
[ "$fail" -eq 0 ] && echo "test-adr-migrate: PASS"
exit "$fail"
