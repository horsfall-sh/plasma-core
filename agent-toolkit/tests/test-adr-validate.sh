#!/usr/bin/env bash
# Tests for tools/adr-validate.py. Runs on the build service only, never in a pod.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
V="$HERE/../tools/adr-validate.py"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
ok()  { [ "$1" -eq 0 ] || { echo "FAIL: $2"; fail=1; }; }
bad() { [ "$1" -ne 0 ] || { echo "FAIL (accepted bad input): $2"; fail=1; }; }
good_adr() { # id title status superseded_by supersedes implstatus evidence
  cat <<EOT
id: $1
title: $2
status: $3
superseded_by: $4
supersedes: $5
implementation:
  status: $6
  evidence: $7
date: 2026-12-09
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
  What.
spec:
  - The thing MUST work.
consequences:
  - A consequence.
alternatives:
  - option: Other way
    why: Not chosen
EOT
}
IDX() { python3 "$V" --index "$1" > "$1/INDEX.yaml"; }
# the shipped template and index are clean
python3 "$V" --file "$HERE/../docs/adr/0000-template.yaml" >/dev/null; ok $? "template validates"
python3 "$V" "$HERE/../docs/adr" >/dev/null; ok $? "shipped docs/adr validates"
# a clean set, including a supersede pair
D="$T/ok"; mkdir -p "$D"
good_adr ADR-p-0001 "First" superseded ADR-p-0002 "[]" implemented "[repo@abcdef1 a.rs]" > "$D/0001-first.yaml"
good_adr ADR-p-0002 "Second" implemented null "[ADR-p-0001]" implemented "[job=b-std-1 rc=0, PASS abcd1234]" > "$D/0002-second.yaml"
IDX "$D"; python3 "$V" "$D" >/dev/null; ok $? "clean set with supersede pair"
# each bad case must fail
case_bad() { # name, file-body-producing command, filename
  local d="$T/$1"; mkdir -p "$d"; cp "$D"/*.yaml "$d/"; eval "$2"; IDX "$d" 2>/dev/null; python3 "$V" "$d" >/dev/null 2>&1; bad $? "$1"
}
case_bad status-not-enum "sed -i 's/^status: implemented/status: done/' \$d/0002-second.yaml"
case_bad superseded-no-target "sed -i 's/^superseded_by: ADR-p-0002/superseded_by: null/' \$d/0001-first.yaml"
case_bad superseded-target-missing "sed -i 's/^superseded_by: ADR-p-0002/superseded_by: ADR-p-0009/' \$d/0001-first.yaml"
case_bad no-reciprocal "sed -i 's/^supersedes: \[ADR-p-0001\]/supersedes: []/' \$d/0002-second.yaml"
case_bad implemented-no-evidence "sed -i 's/^  evidence: .*/  evidence: []/' \$d/0002-second.yaml"
case_bad evidence-no-ref "sed -i 's/^  evidence: .*/  evidence: [it works fine]/' \$d/0002-second.yaml"
case_bad spec-no-must "sed -i 's/MUST work/works/' \$d/0002-second.yaml"
case_bad status-block-not-first "python3 - \$d/0002-second.yaml <<'PY'
import sys
p=sys.argv[1]; L=open(p).read().split('\n'); L[0],L[1]=L[1],L[0]; open(p,'w').write('\n'.join(L))
PY"
case_bad context-plain-text "python3 - \$d/0002-second.yaml <<'PY'
import sys,re
p=sys.argv[1]; t=open(p).read(); t=re.sub(r'context:\n(  .*\n)+','context: |\n  Why.\n',t); open(p,'w').write(t)
PY"
case_bad context-no-system "sed -i '/^    system: /d' \$d/0002-second.yaml"
case_bad context-empty-purpose "sed -i 's/^    Why it exists\./    /' \$d/0002-second.yaml"
case_bad context-no-backstory "sed -i '/^  backstory: /,+1d' \$d/0002-second.yaml"
case_bad unknown-key "echo 'extra: 1' >> \$d/0002-second.yaml"
case_bad bad-date "sed -i 's/^date: .*/date: 9 Dec 2026/' \$d/0002-second.yaml"
case_bad id-vs-filename "sed -i 's/ADR-p-0002/ADR-p-0003/g' \$d/0002-second.yaml"
case_bad tab-indent "sed -i 's/^  evidence:/\tevidence:/' \$d/0002-second.yaml"
case_bad unquoted-colon "sed -i 's/^title: .*/title: A: b/' \$d/0002-second.yaml"
# index out of sync (valid ADRs, stale index)
d="$T/stale"; mkdir -p "$d"; cp "$D"/*.yaml "$d/"; IDX "$d"; echo "  - id: ADR-p-0099" >> "$d/INDEX.yaml"
python3 "$V" "$d" >/dev/null 2>&1; bad $? "stale index"
d="$T/noindex"; mkdir -p "$d"; cp "$D"/*.yaml "$d/"
python3 "$V" "$d" >/dev/null 2>&1; bad $? "missing index"
[ $fail -eq 0 ] && echo "adr-validate: all checks passed"
exit $fail
