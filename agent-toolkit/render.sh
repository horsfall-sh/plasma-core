#!/usr/bin/env bash
# render.sh: render the fleet repo into one agent's user-scope files. Idempotent.
#   CLAUDE.md = header (fleet sha) + FLEET.md + agents/<me>/IDENTITY.md   (syrio: AGENTS.md)
#   settings.json = settings/base.json deep-merged with agents/<me>/settings.json
# Usage: render.sh [--shadow] [--agent NAME] [--fleet DIR] [--dest DIR]
#   --shadow  write to ~/.claude/fleet-rendered/ and print a diff against the live files; live files untouched.
# On any error the old files stay in place and one line "FLEET-RENDER-ERROR ..." is printed
# (the SessionStart hook turns it into the one bus line to the lead).
set -euo pipefail

fleet="${FLEET_DIR:-$HOME/fleet}"
agent="${LEDGER_AGENT:-}"
shadow=0
dest=""
while [ $# -gt 0 ]; do
  case "$1" in
    --shadow) shadow=1 ;;
    --agent) agent="$2"; shift ;;
    --fleet) fleet="$2"; shift ;;
    --dest) dest="$2"; shift ;;
    *) echo "FLEET-RENDER-ERROR unknown arg $1"; exit 2 ;;
  esac
  shift
done
if [ -z "$agent" ]; then
  h="$(hostname)"
  agent="$(printf '%s' "$h" | awk -F- '{ n=NF-2; s=$1; for (i=2;i<=n;i++) s=s "-" $i; print s }')"
  [ "$agent" = "example-agent" ] && agent="sauron"   # as ledger-lib.sh: the example-agent pod is sauron
fi
live="$HOME/.claude"
if [ "$shadow" = 1 ]; then out="${dest:-$live/fleet-rendered}"; else out="${dest:-$live}"; fi

fail() { echo "FLEET-RENDER-ERROR agent=$agent: $*"; exit 1; }
[ -f "$fleet/FLEET.md" ] || fail "no FLEET.md in $fleet"
[ -f "$fleet/settings/base.json" ] || fail "no settings/base.json"
idf="$fleet/agents/$agent/IDENTITY.md"
[ -f "$idf" ] || fail "no agents/$agent/IDENTITY.md"
command -v jq >/dev/null || fail "jq missing"

sha="$(git -C "$fleet" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
docname=CLAUDE.md
[ "$agent" = syrio ] && docname=AGENTS.md

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

{
  printf '<!-- rendered by fleet render.sh; fleet sha %s; agent %s; do not edit, edit the fleet repo -->\n\n' "$sha" "$agent"
  cat "$fleet/FLEET.md"
  printf '\n'
  cat "$idf"
} >"$tmp/$docname"

overlay="$fleet/agents/$agent/settings.json"
[ -f "$overlay" ] || overlay=/dev/null
if [ "$overlay" = /dev/null ]; then
  jq . "$fleet/settings/base.json" >"$tmp/settings.json" || fail "base.json invalid"
else
  # objects merge recursively; arrays concatenate without duplicates; overlay scalars win
  jq -s '
    def m(a; b):
      a as $a | b as $b |
      if ($a|type)=="object" and ($b|type)=="object" then
        reduce ($b|keys_unsorted[]) as $k ($a; .[$k] = (if has($k) then m(.[$k]; $b[$k]) else $b[$k] end))
      elif ($a|type)=="array" and ($b|type)=="array" then (reduce $b[] as $x ($a; if index([$x]) != null then . else . + [$x] end))
      else $b end;
    m(.[0]; .[1])' "$fleet/settings/base.json" "$overlay" >"$tmp/settings.json" || fail "settings merge failed"
fi
jq -e . "$tmp/settings.json" >/dev/null || fail "rendered settings.json invalid"

# Lock-out guard: a hook whose script is missing exits 127 on every tool call. Refuse to write settings then;
# the old files stay in place. Fleet hooks must exist and be executable; other script paths must exist unless
# the command guards itself ([ -f ... ] or || true).
bad=""
for tool in bash jq; do command -v "$tool" >/dev/null 2>&1 || bad="$bad $tool(not on PATH)"; done
while IFS= read -r cmd; do
  for h in $(printf '%s' "$cmd" | grep -oE 'fleet/hooks/[A-Za-z0-9_.-]+' | sort -u); do
    [ -x "$fleet/hooks/${h#fleet/hooks/}" ] || bad="$bad $h"
  done
  case "$cmd" in *"[ -f"*|*"|| true"*) continue ;; esac
  # shellcheck disable=SC2016
  for p in $(printf '%s' "$cmd" | tr -d '"' | grep -oE '(\$HOME|/home/user)/[A-Za-z0-9_./-]+\.sh' | grep -v '/fleet/hooks/' | sort -u); do
    [ -e "${p/\$HOME/$HOME}" ] || bad="$bad $p"
  done
done < <(jq -r '.. | objects | select(.type=="command") | .command' "$tmp/settings.json")
if [ -n "$bad" ]; then
  echo "FLEET-LINE-TO-LEAD: render refused for $agent, hook path missing or not executable:$bad (settings left unchanged)"
  fail "hook path missing or not executable:$bad"
fi

mkdir -p "$out" || fail "cannot create $out"
for f in "$docname" settings.json; do
  if [ -f "$out/$f" ] && cmp -s "$tmp/$f" "$out/$f"; then
    echo "unchanged $out/$f"
  else
    if cp "$tmp/$f" "$out/$f.new" && mv "$out/$f.new" "$out/$f"; then :; else fail "write $out/$f"; fi
    echo "wrote $out/$f"
  fi
done

if [ "$shadow" = 1 ]; then
  for f in "$docname" settings.json; do
    echo "--- diff live $live/$f vs shadow $out/$f"
    diff -u "$live/$f" "$out/$f" 2>&1 | head -80 || true
  done
fi
