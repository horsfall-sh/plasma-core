#!/usr/bin/env bash
# Unit test for scope-map.sh + a guard that no client re-grows a private copy.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"   # ops-repo repo root
# shellcheck source=scope-map.sh
. "$HERE/scope-map.sh"
fail=0
check() { local got; got=$(MEMORY_SCOPE="${3:-}" scope_for "$1"); [[ "$got" == "$2" ]] || { echo "FAIL: scope_for '$1' -> '$got' (want '$2')"; fail=1; }; }
check $HOME/project site
check -home-user-git-ops-repo site
check /home/user/git/team team
check -Users-someone-git-Team team
check /home/user/git/project-a project-a
check /x/project-c project-c
check /x/PROJECT_D-app project-d
check /x/project-b-team project-b          # isolation beats every other keyword
check /x/project-a/project-b project-b
check /anything site
check /x/team project-a project-a  # explicit override wins
for f in "$HERE/session-brief.sh" "$ROOT/services/claude-memory/harvester/harvest.sh" \
         "$ROOT/deploy/claude-memory/distiller/distill.sh"; do
  if grep -qE '^[[:space:]]*scope_for\(\)' "$f"; then echo "FAIL: $f defines its own scope_for (must source scope-map.sh)"; fail=1; fi
  grep -q 'scope-map.sh' "$f" || { echo "FAIL: $f does not source scope-map.sh"; fail=1; }
done
[[ $fail -eq 0 ]] && echo "scope-map: all checks passed"
exit $fail
