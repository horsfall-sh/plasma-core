#!/usr/bin/env bash
# shots.sh -- the first screen of the /ui/ page as two pictures: phone (390x844) and desk
# (1440x900).
#
# Usage: ./console/shots.sh [out-folder]        (default: $SHOTS_OUT, else /work/out)
#
#   SHOTS_UI        the page build to draw (default console/web-ui, which build-ui.sh writes).
#                   This script never builds: with no build there it stops with exit 2.
#   SHOTS_CHROMIUM  the browser binary, when it is not where playwright-core looks.
#   NODE_PATH       where playwright-core is installed.
#
# It needs node, playwright-core and a headless Chromium with at least one font. It opens no
# connection beyond 127.0.0.1: the page is served by shots/stand-in.mjs from recorded answers,
# with no bus and no reader running. Read the head of that file before trusting a picture for
# more than it shows: the layout and the words of the first screen, not a live system.
#
# Exit: 0 both pictures written and the page passed; 1 the page was blank or showed an error
# (the pictures are still written, but the build service publishes them from a green row only:
# on a red row read the log lines instead); 2 the run could not start.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:-${SHOTS_OUT:-/work/out}}"
ui="${SHOTS_UI:-$here/web-ui}"

command -v node >/dev/null || { echo "shots: node is not on PATH" >&2; exit 2; }
[ -f "$ui/index.html" ] || { echo "shots: no page build at $ui (console/build-ui.sh writes it)" >&2; exit 2; }

exec node "$here/shots/shots.mjs" --ui "$ui" --out "$out"
