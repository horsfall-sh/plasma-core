#!/usr/bin/env bash
# Tests for ci/publish-checks.sh in throwaway repos, then the same suite against mutated copies
# of the script, each of which must turn it red: a check that cannot fail cannot pass here.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd -P)"
root="$(cd "$here/.." && pwd -P)"
pass=0; fail=0

mk() {  # mk <script under test>: a clean public-shaped repo; prints its path
  local d; d="$(mktemp -d)"; mkdir -p "$d/ci"
  cp "$root/LICENSE" "$d/LICENSE"
  printf 'example\nCopyright 2026 A Person\n' > "$d/NOTICE"
  cp "$1" "$d/ci/publish-checks.sh"; printf '#!/bin/sh\n' > "$d/ci/publish-checks-test.sh"
  printf '#!/usr/bin/env bash\n# release/check-export.sh used to be called here\nci/publish-checks-test.sh\nci/publish-checks.sh\n' > "$d/ci.sh"
  echo "$d"
}
judge() {  # judge <dir>: init, add, run; prints rc
  local rc=0
  (cd "$1" && git init -q . && git add -A && bash ci/publish-checks.sh) >"$1.out" 2>&1 || rc=$?
  echo "$rc"
}
# cases <script>: every case below; prints "<failures> <first failing case>"
cases() {
  local s="$1" n=0 first="" d rc
  t() {  # t name want_rc dir
    rc="$(judge "$3")"
    if [ "$rc" != "$2" ]; then n=$((n + 1)); [ -n "$first" ] || first="$1 (rc $rc, want $2)"; fi
    rm -rf "$3" "$3.out"
  }
  d=$(mk "$s"); rc="$(judge "$d")"
  if [ "$rc" != 0 ] || ! grep -q '5 of 5 checks run, 0 failed' "$d.out"; then
    n=$((n + 1)); first="control: clean tree passes with all 5 checks run (rc $rc)"; fi
  rm -rf "$d" "$d.out"
  d=$(mk "$s"); echo " " >> "$d/LICENSE";                         t "LICENSE one byte longer fails" 1 "$d"
  d=$(mk "$s"); rm "$d/LICENSE";                                  t "LICENSE missing fails" 1 "$d"
  d=$(mk "$s"); : > "$d/NOTICE";                                  t "NOTICE empty fails" 1 "$d"
  d=$(mk "$s"); echo "no copyright here" > "$d/NOTICE";           t "NOTICE without a copyright line fails" 1 "$d"
  d=$(mk "$s"); echo LICENSE > "$d/.gitignore"; cp "$d/LICENSE" "$d/L"; t "LICENSE untracked fails" 1 "$d"
  d=$(mk "$s"); mkdir -p "$d/tools/internal-kit"; echo x > "$d/tools/internal-kit/a.py"; t "tracked tools/internal-kit fails" 1 "$d"
  d=$(mk "$s"); mkdir -p "$d/release"; echo "+ x" > "$d/release/export.manifest";    t "tracked release/ fails" 1 "$d"
  d=$(mk "$s"); mkdir -p "$d/scripts"; echo x > "$d/scripts/install-agent.sh";       t "tracked scripts/ fails" 1 "$d"
  d=$(mk "$s"); echo 'release/check-export-test.sh' >> "$d/ci.sh";                  t "ci.sh calling release/ fails" 1 "$d"
  d=$(mk "$s"); echo '  mk=$(bash release/check-export.sh --classify)' >> "$d/ci.sh"; t "ci.sh calling release/ inside \$( ) fails" 1 "$d"
  d=$(mk "$s"); echo 'scripts/install-agent-test.sh' >> "$d/ci.sh";                 t "ci.sh calling scripts/ fails" 1 "$d"
  d=$(mk "$s"); echo 'node x/wasm32-wasip2/release/probe.wasm' >> "$d/ci.sh";       t "control: a build path containing /release/ passes" 0 "$d"
  d=$(mk "$s"); sed -i '/^ci\/publish-checks.sh$/d' "$d/ci.sh";                     t "ci.sh not running publish-checks fails" 1 "$d"
  d=$(mk "$s"); sed -i 's/^ci\/publish-checks-test.sh$/# ci\/publish-checks-test.sh/' "$d/ci.sh"; t "ci.sh with the test only in a comment fails" 1 "$d"
  echo "$n ${first:-none}"
}

read -r n first <<< "$(cases "$here/publish-checks.sh")"
if [ "$n" = 0 ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL suite on the real script: $n case(s), first: $first"; fi

# Mutants: each disables one check. The suite must catch every one.
mutant() {  # mutant name sed-expression
  local m; m="$(mktemp)"; sed -e "$2" "$here/publish-checks.sh" > "$m"
  if ! bash -n "$m" 2>/dev/null; then fail=$((fail + 1)); echo "FAIL mutant '$1' is not valid bash"; rm -f "$m"; return; fi
  if cmp -s "$m" "$here/publish-checks.sh"; then fail=$((fail + 1)); echo "FAIL mutant '$1' did not apply"; rm -f "$m"; return; fi
  read -r n first <<< "$(cases "$m")"; rm -f "$m"
  if [ "$n" -gt 0 ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL mutant '$1' survived: the suite stayed green"; fi
}
mutant "licence digest ignored"      's/\[ "\${sha:-}" = "\$agpl_3_0_sha256" \]/true/'
mutant "copyright line not checked"  's/^if grep -qE .\^Copyright.*NOTICE 2>\/dev\/null; then/if true; then/'
mutant "team-only list matches none" 's#^team_only=.*#team_only="^NEVER-MATCHES/"#'
mutant "ci.sh calls not inspected"   's#^calls="\$(noncomment ci.sh.*#calls=""#'
mutant "ci.sh run check always ok"   's#^else bad "ci.sh: does not run#else ok "ci.sh: does not run#'
mutant "a check removed, count kept" '/^# 2\. NOTICE/,/^  ok "notice/d'

echo "publish-checks tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
