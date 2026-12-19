# scope-map.sh: THE single cwd/path -> claude-memory scope map.
#
# Sourced (never executed) by every client that has to pick a scope from a
# working directory or transcript path:
#   scripts/session-brief.sh            (SessionStart brief)
#   harvester/harvest.sh                (Stop-hook / sweep episode harvester)
#   deploy/distiller/distill.sh         (the distiller)
#
# !! EDIT THE KEYWORDS BELOW FOR YOUR OWN DIRECTORY NAMES. !!
# The keywords shipped here (project-a .. project-d, team) are PLACEHOLDERS.
# If none of them occurs in your paths, every path falls through to `site`,
# and the isolated scope (project-b) FAILS OPEN: its transcripts are filed as
# site memories instead of being refused. Set the keywords (or the env vars
# SCOPE_KW_ISOLATED, SCOPE_KW_A, SCOPE_KW_C, SCOPE_KW_D, SCOPE_KW_TEAM) to
# substrings of your real project directory names, then run
# scripts/test-scope-map.sh. See README "Scopes".
#
# Rules:
#   * MEMORY_SCOPE, when set, wins (explicit operator override).
#   * The isolated scope (project-b) is matched FIRST so hard isolation beats
#     any other keyword in the same path. Callers MUST treat `project-b` as
#     "do not send" (it is a disabled scope server-side, and the distiller
#     refuses it at the source).
#   * Everything unmatched is site.
# Changing this map changes where memories land: update
# scripts/test-scope-map.sh in the same commit.
SCOPE_KW_ISOLATED="${SCOPE_KW_ISOLATED:-project-b}"
SCOPE_KW_A="${SCOPE_KW_A:-project-a}"
SCOPE_KW_C="${SCOPE_KW_C:-project-c}"
SCOPE_KW_D="${SCOPE_KW_D:-project-d}"
SCOPE_KW_TEAM="${SCOPE_KW_TEAM:-team}"
scope_for() {
  [[ -n "${MEMORY_SCOPE:-}" ]] && { echo "$MEMORY_SCOPE"; return; }
  # tr, not ${1,,}: this must run on macOS /bin/bash 3.2 (the Mac hooks).
  local p
  p="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$p" in
    *"$SCOPE_KW_ISOLATED"*) echo project-b;;
    *"$SCOPE_KW_A"*)        echo project-a;;
    *"$SCOPE_KW_C"*)        echo project-c;;
    *"$SCOPE_KW_D"*)        echo project-d;;
    *"$SCOPE_KW_TEAM"*)     echo team;;
    *)                      echo site;;
  esac
}
