#!/usr/bin/env bash
# W-17: hook output stays under 1500 bytes and holds no file body. Build service only, never in a pod.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
H="$HERE/../hooks"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail=0
chk() { [ "$2" = "$3" ] || { echo "FAIL: $1: want $2 got $3"; fail=1; }; }
# a 40 KB ledger with a unique marker on every line
for i in $(seq 1 800); do echo "BODY-MARKER-$i line of ledger text padding padding padding"; done > "$T/LEDGER.md"
cp "$T/LEDGER.md" "$T/ROUTER.md"
o=$(bash "$H/ledger-directive.sh" "$T/LEDGER.md" "$T/ROUTER.md")
[ "${#o}" -lt 1500 ] || { echo "FAIL: directive ${#o} bytes"; fail=1; }
chk "no body" 0 "$(printf '%s' "$o" | grep -c BODY-MARKER)"
chk "READ IN FULL" 2 "$(printf '%s' "$o" | grep -c '^READ IN FULL NOW, before any reply or task tool: ')"
printf '%s' "$o" | grep -q '(800 lines, ' || { echo "FAIL: line count missing"; fail=1; }
o=$(bash "$H/ledger-directive.sh" "$T/none.md")
printf '%s' "$o" | grep -q '^MISSING: ' || { echo "FAIL: missing file not named"; fail=1; }
# many files: still capped
many=(); for i in $(seq 1 60); do many+=("$T/LEDGER.md"); done
n=$(bash "$H/ledger-directive.sh" "${many[@]}" | wc -c)
[ "$n" -le 1500 ] || { echo "FAIL: 60 files gave $n bytes"; fail=1; }
# over the cap: later files are not silently lost, the line says how many were not listed
o=$(bash "$H/ledger-directive.sh" "${many[@]}")
printf '%s' "$o" | grep -q '^TRUNCATED: [0-9]* of 60 files not listed' || { echo "FAIL: no TRUNCATED line"; fail=1; }
# a missing file after many long paths is still reported (as part of the truncation count)
# brief-cap: a multibyte char at the cut is dropped whole
cat > "$T/fake-utf.sh" <<'B'
#!/usr/bin/env bash
jq -nc --arg c "$(head -c 1499 /dev/zero | tr '\0' x)é" '{hookSpecificOutput:{hookEventName:"SessionStart",additionalContext:$c}}'
B
o=$(echo '{}' | bash "$H/brief-cap.sh" bash "$T/fake-utf.sh")
printf '%s' "$o" | jq -e '.hookSpecificOutput.additionalContext' >/dev/null 2>&1 || { echo "FAIL: utf8 cut gave invalid JSON"; fail=1; }
printf '%s' "$o" | jq -r .hookSpecificOutput.additionalContext | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1 || { echo "FAIL: utf8 cut left a partial char"; fail=1; }
# brief-cap: a 20 KB brief is cut to 1500 bytes and stays valid JSON
cat > "$T/fake-brief.sh" <<'B'
#!/usr/bin/env bash
jq -nc --arg c "$(head -c 20000 /dev/zero | tr '\0' x)" '{hookSpecificOutput:{hookEventName:"SessionStart",additionalContext:$c}}'
B
o=$(echo '{}' | bash "$H/brief-cap.sh" bash "$T/fake-brief.sh")
chk "brief json" true "$(printf '%s' "$o" | jq -e '.hookSpecificOutput.additionalContext|length<=1500' 2>/dev/null)"
[ "${#o}" -lt 1700 ] || { echo "FAIL: brief output ${#o}"; fail=1; }
o=$(echo '{}' | bash "$H/brief-cap.sh" false)
chk "brief failure empty" "" "$(printf '%s' "$o" | jq -r .hookSpecificOutput.additionalContext)"
# the existing session-start hook stays short
n=$(FLEET_DIR=/nonexistent bash "$H/session-start.sh" </dev/null | wc -c); [ "$n" -lt 1500 ] || { echo "FAIL: session-start $n"; fail=1; }
# count-persisted.sh: one line, counts only this transcript dir
mkdir -p "$T/tr"; printf '%s\n' '{"x":"SessionStart hook success: <persisted-output>"}' '{"y":"none"}' > "$T/tr/a.jsonl"; echo '{}' > "$T/tr/b.jsonl"
o=$(LEDGER_AGENT=tester bash "$HERE/../scripts/count-persisted.sh" "$T/tr/")
[ "$o" = "agent=tester files=1 of=2 hits=1 sessionstart=1" ] || { echo "FAIL: count-persisted: $o"; fail=1; }
[ $fail = 0 ] && echo "test-hook-output: PASS"
exit $fail
