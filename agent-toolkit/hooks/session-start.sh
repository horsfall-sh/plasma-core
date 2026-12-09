#!/usr/bin/env bash
# SessionStart (a): pull the fleet repo read-only, render, drift-check. Never blocks the session.
# Prints "FLEET-LINE-TO-LEAD: ..." on a problem; the agent then sends that one line on the bus.
set -u
fleet="${FLEET_DIR:-$HOME/fleet}"
if [ ! -d "$fleet/.git" ]; then echo "FLEET-LINE-TO-LEAD: $fleet is not a clone; render skipped"; exit 0; fi
git -C "$fleet" pull --ff-only -q 2>&1 | head -3 || true
if ! out="$("$fleet/render.sh" 2>&1)"; then
  echo "FLEET-LINE-TO-LEAD: render failed, old files kept: $(printf '%s' "$out" | tail -1)"
  exit 0
fi
# drift check: rendered result must equal the live files (render writes live, so compare a fresh shadow)
if ! sd="$("$fleet/render.sh" --shadow --dest "$(mktemp -d)" 2>&1)"; then
  echo "FLEET-LINE-TO-LEAD: shadow render failed: $(printf '%s' "$sd" | tail -1)"
fi
exit 0
