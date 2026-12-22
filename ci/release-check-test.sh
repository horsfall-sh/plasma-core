#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Tests for ci/release-check.sh in throwaway repos, then the same suite against mutated copies
# of the script, each of which must turn it red.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd -P)"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
pass=0; fail=0

# mk <script under test>: a releasable repo at version 1.2.0-rc.1 with an empty remote beside
# it; prints the directory holding both
mk() {
  local d; d="$(mktemp -d)"; mkdir -p "$d/repo/ci"
  cp "$1" "$d/repo/ci/release-check.sh"
  printf '[workspace.package]\nversion = "1.2.0-rc.1"\n' > "$d/repo/Cargo.toml"
  printf '# Changelog\n\n## [Unreleased]\n\n## [1.2.0-rc.1] - 2026-01-02\n\n- a change\n\n## [1.1.0] - 2026-01-01\n\n- older\n' \
    > "$d/repo/CHANGELOG.md"
  git init -q --bare "$d/remote.git"
  (cd "$d/repo" && git init -q . && git add -A && git commit -qm base && git remote add pub "$d/remote.git")
  echo "$d"
}
commit() { (cd "$1/repo" && git add -A && git commit -qm change); }
judge() {  # judge <dir> [args]: prints rc
  local d="$1" rc=0; shift
  (cd "$d/repo" && bash ci/release-check.sh "$@") >"$d/out" 2>&1 || rc=$?
  echo "$rc"
}
# cases <script>: every case below; prints "<failures> <first failing case>"
cases() {
  local s="$1" n=0 first="" d
  t() {  # t name want_rc dir [args]; args default to the remote "pub"
    local name="$1" want="$2" dir="$3" rc; shift 3
    [ "$#" -gt 0 ] || set -- pub
    rc="$(judge "$dir" "$@")"
    if [ "$rc" != "$want" ]; then n=$((n + 1)); [ -n "$first" ] || first="$name (rc $rc, want $want)"; fi
    rm -rf "$dir"
  }
  d=$(mk "$s"); t "control: a releasable version passes" 0 "$d"
  d=$(mk "$s"); git -C "$d/repo" tag v1.2.0-rc.1;          t "a version tagged here is refused" 1 "$d"
  d=$(mk "$s"); git -C "$d/repo" push -q pub HEAD:refs/tags/v1.2.0-rc.1
                                                           t "a version tagged on the remote is refused" 1 "$d"
  d=$(mk "$s"); git -C "$d/repo" tag -a -m x v1.2.0-rc.1; git -C "$d/repo" push -q pub v1.2.0-rc.1
  git -C "$d/repo" tag -d v1.2.0-rc.1 >/dev/null;          t "an annotated tag on the remote is refused" 1 "$d"
  d=$(mk "$s"); git -C "$d/repo" tag v1.2.0-rc.10; git -C "$d/repo" push -q pub v1.2.0-rc.10
                                                           t "control: another version's tag passes" 0 "$d"
  d=$(mk "$s"); sed -i 's/1\.2\.0-rc\.1/1.3.0/' "$d/repo/Cargo.toml"; commit "$d"
                                                           t "a version with no changelog entry is refused" 1 "$d"
  d=$(mk "$s"); sed -i 's/ - 2026-01-02//' "$d/repo/CHANGELOG.md"; commit "$d"
                                                           t "an entry without a date is refused" 1 "$d"
  d=$(mk "$s"); sed -i 's/ - 2026-01-02/ - TBD/' "$d/repo/CHANGELOG.md"; commit "$d"
                                                           t "an entry with a placeholder for its date is refused" 1 "$d"
  d=$(mk "$s"); sed -i '/^- a change$/d' "$d/repo/CHANGELOG.md"; commit "$d"
                                                           t "an entry without items is refused" 1 "$d"
  d=$(mk "$s"); sed -i 's/ - 2026-01-02//' "$d/repo/CHANGELOG.md"; commit "$d"
  sed -i 's/^## \[1\.2\.0-rc\.1\]$/& - 2026-01-02/' "$d/repo/CHANGELOG.md"
                                                           t "an uncommitted entry does not count" 1 "$d"
  d=$(mk "$s"); sed -i 's/1\.2\.0-rc\.1/1.2/' "$d/repo/Cargo.toml" "$d/repo/CHANGELOG.md"; commit "$d"
                                                           t "a version that is not X.Y.Z is refused" 1 "$d"
  d=$(mk "$s");                                            t "an unreachable remote is refused" 1 "$d" "$d/absent.git"
  d=$(mk "$s");                                            t "no remote argument is a usage error" 2 "$d" a b
  echo "$n ${first:-none}"
}

read -r n first <<< "$(cases "$here/release-check.sh")"
if [ "$n" = 0 ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL suite on the real script: $n case(s), first: $first"; fi

# Mutants: each disables one refusal. The suite must catch every one.
mutant() {  # mutant name sed-expression
  local m; m="$(mktemp)"; sed -e "$2" "$here/release-check.sh" > "$m"
  if ! bash -n "$m" 2>/dev/null; then fail=$((fail + 1)); echo "FAIL mutant '$1' is not valid bash"; rm -f "$m"; return; fi
  if cmp -s "$m" "$here/release-check.sh"; then fail=$((fail + 1)); echo "FAIL mutant '$1' did not apply"; rm -f "$m"; return; fi
  read -r n first <<< "$(cases "$m")"; rm -f "$m"
  if [ "$n" -gt 0 ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL mutant '$1' survived: the suite stayed green"; fi
}
mutant "local tag ignored"         's/then bad "v\$version is already tagged here"; fi/then :; fi/'
mutant "remote tag ignored"        's/bad "v\$version is already tagged on \$remote"/:/'
mutant "remote failure ignored"    's/bad "cannot list the tags of.*/:/'
mutant "changelog not required"    's/bad "CHANGELOG.md has no dated entry.*/:/'
mutant "date not required"         's/inside = (date ~ .*); next$/inside = 1; next/'

echo "release-check tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
