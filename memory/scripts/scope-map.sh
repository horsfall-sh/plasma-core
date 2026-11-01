# scope-map.sh — THE single cwd/path → claude-memory scope map.
#
# Sourced (never executed) by every client that has to pick a scope from a
# working directory or transcript path:
#   scripts/session-brief.sh            (SessionStart brief)
#   harvester/harvest.sh                (Stop-hook / sweep episode harvester)
#   deploy/claude-memory/distiller/distill.sh   (BB1 distiller)
# Before 2026-11-01 each carried its own copy and they had drifted: the
# harvester lacked `team` (team sessions were filed as site) and
# `project-b` (project-b transcripts were filed as site — an isolation leak).
#
# Rules:
#   * MEMORY_SCOPE, when set, wins (explicit operator override).
#   * project-b is matched FIRST so hard isolation beats any other keyword in the
#     same path. Callers MUST treat `project-b` as "do not send" (it is a disabled
#     scope server-side, and the distiller refuses it at the source).
#   * Everything unmatched is site.
# Changing this map changes where memories land: update
# scripts/test-scope-map.sh in the same commit.
scope_for() {
  [[ -n "${MEMORY_SCOPE:-}" ]] && { echo "$MEMORY_SCOPE"; return; }
  # tr, not ${1,,}: this must run on macOS /bin/bash 3.2 (the Mac hooks).
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    *project-b*)     echo project-b;;
    *project-a*) echo project-a;;
    *project-c*)   echo project-c;;
    *project-d*)      echo project-d;;
    *team*)   echo team;;
    *)           echo site;;
  esac
}
