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
good_sub() { # id parent NN kind status
  cat <<EOT
id: $1
title: A sub change
status: $5
parent: $2
sub: "$3"
change_kind: $4
what_changes: |
  Adds a MUST line to the parent.
why: |
  Drift found in a review.
implementation:
  status: not-implemented
  evidence: []
date: 2026-12-09
deciders: [operator, the lead]
sources: [W-19]
spec:
  - The thing MUST also do the extra work.
EOT
}
IDX() { python3 "$V" --index "$1" > "$1/INDEX.yaml"; }
# the shipped template and index are clean
python3 "$V" --file "$HERE/../docs/adr/0000-00-template.yaml" >/dev/null; ok $? "template validates"
python3 "$V" --file "$HERE/../docs/adr/0000-01-sub-template.yaml" >/dev/null; ok $? "sub template validates"
python3 "$V" "$HERE/../docs/adr" >/dev/null; ok $? "shipped docs/adr validates"
for s in schema schema-sub; do python3 -c "import json,sys;json.load(open(sys.argv[1]))" "$HERE/../docs/adr/$s.json"; ok $? "$s.json is JSON"; done
# a clean set, including a supersede pair
D="$T/ok"; mkdir -p "$D"
good_adr ADR-p-0001-00 "First" superseded ADR-p-0002-00 "[]" implemented "[repo@abcdef1 a.rs]" > "$D/0001-00-first.yaml"
good_adr ADR-p-0002-00 "Second" implemented null "[ADR-p-0001-00]" implemented "[job=b-std-1 rc=0, PASS abcd1234]" > "$D/0002-00-second.yaml"
good_sub ADR-p-0002-01 ADR-p-0002-00 01 adjustment proposed > "$D/0002-01-tweak.yaml"
good_sub ADR-p-0002-02 ADR-p-0002-00 02 drift-correction accepted > "$D/0002-02-drift.yaml"
IDX "$D"; python3 "$V" "$D" >/dev/null; ok $? "clean set with supersede pair and two subs"
python3 "$V" --index "$D" | diff -q - "$D/INDEX.yaml" >/dev/null; ok $? "index is stable"
grep -q 'ADR-p-0002-02' "$D/INDEX.yaml"; ok $? "index lists the subs"
SH="$(python3 "$V" --show 0002 "$D")"; ok $? "adr show runs"
printf '%s' "$SH" | grep -q 'The thing MUST work' && printf '%s' "$SH" | grep -q 'MUST also do the extra work'; ok $? "show merges parent and subs"
python3 "$V" --show 0009 "$D" >/dev/null 2>&1; bad $? "show of a missing parent"
printf 'nothing here\n' > "$T/o1.txt"; printf 'Builds against ADR-p-0002-01.\n' > "$T/o2.txt"
python3 "$V" --cites "$T/o1.txt" "$T/o2.txt" > "$T/cites.out"; ok $? "cites is warn-only"
grep -q 'o1.txt' "$T/cites.out" && ! grep -q 'o2.txt' "$T/cites.out"; ok $? "cites warns only on the file without an id"
# each bad case must fail
case_bad() { # name, file-body-producing command, filename
  local d="$T/$1"; mkdir -p "$d"; cp "$D"/*.yaml "$d/"; eval "$2"; IDX "$d" 2>/dev/null; python3 "$V" "$d" >/dev/null 2>&1; bad $? "$1"
}
case_bad status-not-enum "sed -i 's/^status: implemented/status: done/' \$d/0002-00-second.yaml"
case_bad superseded-no-target "sed -i 's/^superseded_by: ADR-p-0002-00/superseded_by: null/' \$d/0001-00-first.yaml"
case_bad superseded-target-missing "sed -i 's/^superseded_by: ADR-p-0002-00/superseded_by: ADR-p-0009-00/' \$d/0001-00-first.yaml"
case_bad no-reciprocal "sed -i 's/^supersedes: \[ADR-p-0001-00\]/supersedes: []/' \$d/0002-00-second.yaml"
case_bad implemented-no-evidence "sed -i 's/^  evidence: .*/  evidence: []/' \$d/0002-00-second.yaml"
case_bad evidence-no-ref "sed -i 's/^  evidence: .*/  evidence: [it works fine]/' \$d/0002-00-second.yaml"
case_bad spec-no-must "sed -i 's/MUST work/works/' \$d/0002-00-second.yaml"
case_bad status-block-not-first "python3 - \$d/0002-00-second.yaml <<'PY'
import sys
p=sys.argv[1]; L=open(p).read().split('\n'); L[0],L[1]=L[1],L[0]; open(p,'w').write('\n'.join(L))
PY"
case_bad context-plain-text "python3 - \$d/0002-00-second.yaml <<'PY'
import sys,re
p=sys.argv[1]; t=open(p).read(); t=re.sub(r'context:\n(  .*\n)+','context: |\n  Why.\n',t); open(p,'w').write(t)
PY"
case_bad context-no-system "sed -i '/^    system: /d' \$d/0002-00-second.yaml"
case_bad context-empty-purpose "sed -i 's/^    Why it exists\./    /' \$d/0002-00-second.yaml"
case_bad context-no-backstory "sed -i '/^  backstory: /,+1d' \$d/0002-00-second.yaml"
case_bad unknown-key "echo 'extra: 1' >> \$d/0002-00-second.yaml"
case_bad bad-date "sed -i 's/^date: .*/date: 9 Dec 2026/' \$d/0002-00-second.yaml"
case_bad id-vs-filename "sed -i 's/ADR-p-0002-00/ADR-p-0003-00/g' \$d/0002-00-second.yaml"
case_bad tab-indent "sed -i 's/^  evidence:/\tevidence:/' \$d/0002-00-second.yaml"
case_bad unquoted-colon "sed -i 's/^title: .*/title: A: b/' \$d/0002-00-second.yaml"
case_bad sub-parent-missing "sed -i 's/^parent: .*/parent: ADR-p-0009-00/' \$d/0002-01-tweak.yaml"
case_bad sub-number-gap "mv \$d/0002-02-drift.yaml \$d/0002-03-drift.yaml; sed -i 's/ADR-p-0002-02/ADR-p-0002-03/; s/^sub: .*/sub: \"03\"/' \$d/0002-03-drift.yaml"
case_bad sub-bad-kind "sed -i 's/^change_kind: .*/change_kind: tweak/' \$d/0002-01-tweak.yaml"
case_bad sub-no-must "sed -i 's/MUST also do/also does/' \$d/0002-01-tweak.yaml"
case_bad sub-number-mismatch "sed -i 's/^sub: .*/sub: \"02\"/' \$d/0002-01-tweak.yaml"
case_bad sub-superseded "sed -i 's/^status: .*/status: superseded/' \$d/0002-01-tweak.yaml"
case_bad sub-empty-what "sed -i '/^what_changes: /,+1c what_changes: |\n  ' \$d/0002-01-tweak.yaml"
case_bad sub-id-is-parent "sed -i 's/ADR-p-0002-01/ADR-p-0002-00/' \$d/0002-01-tweak.yaml"
case_bad parent-id-ends-01 "sed -i 's/ADR-p-0002-00/ADR-p-0002-01/' \$d/0002-00-second.yaml"
case_bad old-file-name "mv \$d/0002-00-second.yaml \$d/0002-second.yaml"
# index out of sync (valid ADRs, stale index)
d="$T/stale"; mkdir -p "$d"; cp "$D"/*.yaml "$d/"; IDX "$d"; echo "  - id: ADR-p-0099-00" >> "$d/INDEX.yaml"
python3 "$V" "$d" >/dev/null 2>&1; bad $? "stale index"
d="$T/noindex"; mkdir -p "$d"; cp "$D"/*.yaml "$d/"; rm -f "$d/INDEX.yaml"
python3 "$V" "$d" >/dev/null 2>&1; bad $? "missing index"
# a malformed ADR with an INDEX.yaml present: the real finding is printed, never a traceback (ravens #1)
for k in "superseded_by" "title"; do
  d="$T/miss-$k"; mkdir -p "$d"; cp "$D"/*.yaml "$d/"; IDX "$d"; sed -i "/^$k: /d" "$d/0001-00-first.yaml"
  out="$(python3 "$V" "$d" 2>&1)"; rc=$?
  bad $rc "missing $k with index present"
  printf '%s' "$out" | grep -q 'missing key' && ! printf '%s' "$out" | grep -q Traceback; ok $? "missing $k: finding printed, no traceback"
done
d="$T/miss-ck"; mkdir -p "$d"; cp "$D"/*.yaml "$d/"; IDX "$d"; sed -i '/^change_kind: /d' "$d/0002-01-tweak.yaml"
out="$(python3 "$V" "$d" 2>&1)"; rc=$?; bad $rc "missing change_kind with index present"
printf '%s' "$out" | grep -q 'missing key' && ! printf '%s' "$out" | grep -q Traceback; ok $? "missing change_kind: finding printed, no traceback"
# a proposed sub is labelled in show (ravens #2)
printf '%s' "$SH" | grep -q 'proposed: not yet in force'; ok $? "show labels a proposed sub"
# evidence needs a PASS id, not the bare word (ravens #3)
case_bad pass-word-only "sed -i 's/^  evidence: .*/  evidence: [no PASS here]/' \$d/0002-00-second.yaml"
case_bad pass-word-passed "sed -i 's/^  evidence: .*/  evidence: [PASS without issues]/' \$d/0002-00-second.yaml"
for ev in "PASS a167-p0b-8a3a42c0" "PASS fd61dc60" "rk PASS 86b6879c"; do
  d="$T/ev-ok"; rm -rf "$d"; mkdir -p "$d"; cp "$D"/*.yaml "$d/"; sed -i "s/^  evidence: .*/  evidence: [$ev]/" "$d/0002-00-second.yaml"; IDX "$d"
  python3 "$V" "$d" >/dev/null 2>&1; ok $? "evidence accepted: $ev"
done
# the shipped JSON-Schemas carry the validator's evidence pattern (ravens #4)
python3 -I - "$HERE/../tools" "$HERE/../docs/adr" <<'PY'; ok $? "schema evidence pattern matches the validator"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("v", sys.argv[1] + "/adr-validate.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
a = json.load(open(sys.argv[2] + "/schema.json"))["properties"]["implementation"]["properties"]["evidence"]["items"]["pattern"]
assert a == m.EVID_RE.pattern, (a, m.EVID_RE.pattern)
PY
[ $fail -eq 0 ] && echo "adr-validate: all checks passed"
exit $fail
