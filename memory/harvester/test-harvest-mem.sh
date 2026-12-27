#!/usr/bin/env bash
# W-8: harvest.sh memory must stay flat as the transcript grows.
# Builds a synthetic 256 MiB transcript (1000x the 256 KiB cap used for the big runs), runs the real harvest.sh against it with
# a stub curl, and fails if the peak RSS of any descendant (jq) exceeds a bound.
# Also checks chunked, resumable, exactly-once delivery on a small transcript.
# Needs bash, jq, awk, python3. Writes only under a mktemp dir. Meant for the
# build service, not an agent pod.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
MB="${HARVEST_TEST_MB:-256}"; LIMIT_MB="${HARVEST_TEST_LIMIT_MB:-200}"
mkdir -p "$T/bin" "$T/home/.claude/projects/p"
cat > "$T/bin/curl" <<'C'
#!/bin/sh
printf '%s\n' "$*" >> "$HARVEST_TEST_CALLS"
echo "episode stored — scope=test"
C
chmod +x "$T/bin/curl"
export HOME="$T/home" PATH="$T/bin:$PATH" MEMORY_TOKEN=t HARVEST_TEST_CALLS="$T/calls"
: > "$T/calls"; fail=0
turn() { # n  -> one prompt line + one assistant line (~1 KB)
  awk -v n="$1" -v pad="$(head -c 700 /dev/zero | tr '\0' 'a')" 'BEGIN{
   printf "{\"type\":\"user\",\"timestamp\":\"2026-12-14T00:00:00Z\",\"message\":{\"content\":\"prompt %d\"}}\n", n;
   printf "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"answer %d %s\"}]}}\n", n, pad}'
}
run() { # file cap
  printf '{"transcript_path":"%s","session_id":"s","cwd":"/x"}' "$1" | HARVEST_MAX_BYTES="$2" bash "$HERE/harvest.sh"
}
# 1. small transcript, tiny cap: every prompt delivered exactly once over several runs
F="$T/home/.claude/projects/p/small.jsonl"; for i in $(seq 1 40); do turn "$i"; done > "$F"
for _ in $(seq 1 60); do run "$F" 4096; done
n=$(wc -l < "$T/calls")
if [ "$n" -eq 40 ]; then echo "PASS chunked delivery: 40 episodes, once each"; else echo "FAIL chunked delivery: $n calls, want 40"; fail=1; fi
# no turn is split by the cap: every episode carries its OUTCOME
o=$(grep -c 'OUTCOME: answer' "$T/calls")
[ "$o" -eq 40 ] && echo "PASS no turn split by the cap (40 outcomes)" || { echo "FAIL split turns: $o outcomes, want 40"; fail=1; }
for _ in 1 2 3; do run "$F" 4096; done
[ "$(wc -l < "$T/calls")" -eq 40 ] && echo "PASS re-run is a no-op" || { echo "FAIL re-run sent more"; fail=1; }
# 2. appended turns are picked up from the saved offset
for i in 41 42; do turn "$i"; done >> "$F"; run "$F" 4096
[ "$(wc -l < "$T/calls")" -eq 42 ] && echo "PASS appended turns picked up" || { echo "FAIL append: $(wc -l < "$T/calls")"; fail=1; }
# 2b. migration from the old turn-count state: 5 turns, 3 already stored
ST="$T/home/.claude/harvester-state"; M="$T/home/.claude/projects/p/mig.jsonl"
for i in 1 2 3 4 5; do turn "$i"; done > "$M"; echo 3 > "$ST/mig.jsonl_.count"
c0=$(wc -l < "$T/calls"); run "$M" 4096; run "$M" 4096; c1=$(wc -l < "$T/calls")
[ $((c1-c0)) -eq 2 ] && echo "PASS migration sends only the 2 unsent turns" || { echo "FAIL migration sent $((c1-c0)), want 2"; fail=1; }
turn 6 >> "$M"; run "$M" 4096; c2=$(wc -l < "$T/calls")
[ $((c2-c1)) -eq 1 ] && echo "PASS migrated file picks up a new turn" || { echo "FAIL migrated append sent $((c2-c1)), want 1"; fail=1; }
turn 7 >> "$M"; run "$M" 4096; c3=$(wc -l < "$T/calls")
[ $((c3-c2)) -eq 1 ] && echo "PASS migrated file picks up a second turn" || { echo "FAIL second append sent $((c3-c2)), want 1"; fail=1; }
[ -s "$ST/mig.jsonl_.off" ] && echo "PASS migration persisted the offset" || { echo "FAIL no offset after migration"; fail=1; }
# 2c. the secrets filter. The made-up values all start with "zq": none may leave.
# Prefixes are split so that no scanner reads this file as holding a key.
R="$T/home/.claude/projects/p/redact.jsonl"
python3 -I - "$R" <<'PY'
import json, sys
tok = "gh" + "p_" + "zqcut" + "x" * 36
pem = "-----BEGIN " + "PRIVATE KEY-----\nzqpemzqpem\n"
pgp = "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\nzqpgp\n-----END PGP " + "PRIVATE KEY BLOCK-----\nkept-after-block"
def user(t): return {"type": "user", "timestamp": "2026-12-14T00:00:00Z", "message": {"content": t}}
def asst(t, cmd): return {"type": "assistant", "message": {"content": [
    {"type": "text", "text": t}, {"type": "tool_use", "name": "Bash", "input": {"command": cmd}}]}}
turns = [
    ('DB_PASSWORD=zqprefixed and password="zq quoted words" keep max_tokens=4096',
     'conf {"client_secret": "zqjson"} and SECRET_KEY: zqsuffixed', "export API_KEY='zqsingle'"),
    ("cut", "a" * 1185 + " " + tok, "x" * 85 + " " + tok),
    ("open block", pem, 'curl -d "{\\"token\\": \\"zqescaped\\"}"'),
    ("empty command", "done", ""),
    ('DB_PASSWORD_PROD=zqmore AWS_SECRET_ACCESS_KEY=zqlonger dbPasswordProd=zqcamel TOKEN__PROD=zqdouble',
     'password="zqopen never closed', 'TOKEN_FILE=/run/made-up/kept-place tokens_used=4242 secretName: kept-name'),
    ("key block", pgp, 'SECRET_EU_WEST: zqregion password2=zqnumber token=" zqspaced"'),
]
with open(sys.argv[1], "w") as f:
    for p, a, c in turns:
        f.write(json.dumps(user(p)) + "\n" + json.dumps(asst(a, c)) + "\n")
PY
r0=$(wc -l < "$T/calls"); run "$R" 1048576; r1=$(wc -l < "$T/calls")
[ $((r1-r0)) -eq 6 ] && echo "PASS filter case sent its 6 turns" || { echo "FAIL filter case sent $((r1-r0)), want 6"; fail=1; }
tail -n $((r1-r0)) "$T/calls" > "$T/sent"
if grep -q 'zq' "$T/sent"; then echo "FAIL secrets sent: $(grep -o 'zq[a-z]*' "$T/sent" | sort -u | tr '\n' ' ')"; fail=1; else echo "PASS no secret value sent"; fi
grep -q 'max_tokens=4096' "$T/sent" && echo "PASS a plain setting is kept" || { echo "FAIL max_tokens=4096 was filtered"; fail=1; }
for k in kept-place tokens_used=4242 kept-name kept-after-block; do
  grep -q "$k" "$T/sent" && echo "PASS kept: $k" || { echo "FAIL filtered: $k"; fail=1; }
done
# 3. big transcript: peak memory flat
B="$T/home/.claude/projects/p/big.jsonl"
turn 1 > "$T/unit"; per=$(wc -c < "$T/unit")
reps=$(( MB * 1024 * 1024 / per ))
awk -v r="$reps" 'BEGIN{while((getline l < ARGV[1])>0) u=u l "\n"; for(i=0;i<r;i++) printf "%s", u}' "$T/unit" > "$B"
echo "synthetic transcript: $(( $(wc -c < "$B") / 1048576 )) MiB"
peak=$(python3 -I - "$HERE/harvest.sh" "$B" <<'PY'
import subprocess, resource, sys, json, os
sh, f = sys.argv[1], sys.argv[2]
env = dict(os.environ)
env["HARVEST_MAX_BYTES"] = "262144"   # 1000x smaller than the file: chunking, not file size, bounds memory; keeps the per-chunk send loop short
import time
for _ in range(3):   # three consecutive hook runs, each capped
    r = subprocess.run(["bash", sh], input=json.dumps({"transcript_path": f, "session_id": "b", "cwd": "/x"}).encode(),
                   env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("run done t=%.0fs" % time.monotonic(), file=sys.stderr)
    if r.returncode != 0:
        print("harvest.sh rc=%d" % r.returncode, file=sys.stderr); sys.exit(3)
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024)
PY
)
# The runs must have done work: stub calls rose and the offset advanced.
before=$r1; after=$(wc -l < "$T/calls"); off=$(cat "$T"/home/.claude/harvester-state/big.jsonl*.off 2>/dev/null | head -n1); off=${off:-0}
if [ "$after" -gt "$before" ] && [ "${off:-0}" -gt 0 ]; then echo "PASS big file processed: calls=$after offset=$off"; else echo "FAIL big file not processed: calls=$after offset=$off"; fail=1; fi
echo "peak_rss_mb=$peak limit_mb=$LIMIT_MB transcript_mb=$MB"
if [ "${peak:-99999}" -le "$LIMIT_MB" ]; then echo "PASS memory flat on ${MB} MiB transcript"; else echo "FAIL peak ${peak} MB over ${LIMIT_MB}"; fail=1; fi
exit $fail
