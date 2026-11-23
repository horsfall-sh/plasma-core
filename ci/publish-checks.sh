#!/usr/bin/env bash
# Publish checks that need nothing but this tree. ci.sh runs them; so can an adopter who has
# only this repository. Run from anywhere: they judge the work tree that contains this script.
# Each check prints one line; the run ends in a count, so a check that was skipped shows up as
# a short count instead of as silence. Exit 1 on any failure, after running every check.
set -uo pipefail
cd "$(dirname "$0")/.." && cd "$(git rev-parse --show-toplevel)" || exit 1
ran=0; failed=0
ok()   { ran=$((ran + 1)); echo "publish-checks: ok   $1"; }
bad()  { ran=$((ran + 1)); failed=$((failed + 1)); echo "publish-checks: FAIL $1" >&2; }
noncomment() { grep -vE '^[[:space:]]*#' "$1" 2>/dev/null; }

# 1. LICENSE is the canonical AGPL-3.0-only text, by digest: an edited licence is not AGPL-3.0-only
#    any more, however much it looks like it. Both files are tracked and non-empty.
agpl_3_0_sha256=0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0
m=""
for f in LICENSE NOTICE; do
  [ -s "$f" ] || m+=" $f missing or empty;"
  git ls-files --error-unmatch "$f" >/dev/null 2>&1 || m+=" $f not tracked;"
done
if [ -s LICENSE ]; then
  sha="$(python3 -I -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' LICENSE)" \
    || m+=" could not hash LICENSE;"
  [ "${sha:-}" = "$agpl_3_0_sha256" ] || m+=" LICENSE is not the canonical AGPL-3.0-only text (sha256 ${sha:-none});"
fi
if [ -z "$m" ]; then ok "licence: LICENSE is AGPL-3.0-only, NOTICE present"; else bad "licence:$m"; fi

# 2. NOTICE carries a well-formed copyright line (a name; the holder is the operator's call).
if grep -qE '^Copyright [0-9]{4}(-[0-9]{4})? [^[:space:]]*[[:alpha:]]' NOTICE 2>/dev/null; then
  ok "notice: copyright line"; else bad "notice: NOTICE has no well-formed copyright line"; fi

# 3. No team-only tree is tracked here. These live in the team repository and are of unknown
#    licence (tools/muthur-kit) or in-house by design (release/: the export lists; scripts/: the
#    agent installer). Tracked here, they would be published.
team_only='^(release/|tools/muthur-kit/|scripts/)'
hits="$(git ls-files | grep -E "$team_only" || true)"
if [ -z "$hits" ]; then ok "team-only: no release/, tools/muthur-kit/ or scripts/ tracked"
else bad "team-only: tracked here and would be published: $(printf '%s' "$hits" | head -3 | tr '\n' ' ')"; fi

# 4. ci.sh executes nothing from those trees. It used to call release/check-export-test.sh and
#    scripts/install-agent-test.sh, which this tree does not have, so standalone ci died at the
#    first one with exit 127. Comments may name them; commands may not.
#    This is a TRIPWIRE on path tokens, not a proof: `cd release && ./x` or `"$R"/x` would pass
#    it. The real guarantee is check 3, which keeps those trees out of this repository.
calls="$(noncomment ci.sh | grep -nE '(^|[[:space:]"'"'"'(=])(release/|tools/muthur-kit|scripts/)' || true)"
if [ -z "$calls" ]; then ok "ci.sh: calls nothing team-only"
else bad "ci.sh calls a team-only path: $(printf '%s' "$calls" | head -2 | tr '\n' ' ')"; fi

# 5. ci.sh really runs these checks and their test. Deleting the call would otherwise skip all
#    of the above in silence and ci would still say ok.
if noncomment ci.sh | grep -qE '^[[:space:]]*ci/publish-checks-test\.sh([[:space:]]|$)' \
   && noncomment ci.sh | grep -qE '^[[:space:]]*ci/publish-checks\.sh([[:space:]]|$)'; then
  ok "ci.sh: runs ci/publish-checks.sh and ci/publish-checks-test.sh"
else bad "ci.sh: does not run ci/publish-checks.sh and ci/publish-checks-test.sh as commands"; fi

want=5
echo "publish-checks: $ran of $want checks run, $failed failed"
[ "$ran" -eq "$want" ] || { echo "publish-checks: a check did not run" >&2; exit 1; }
[ "$failed" -eq 0 ]
