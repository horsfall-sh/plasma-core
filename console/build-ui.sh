#!/usr/bin/env bash
# Build the Leptos CSR reader into console/web-ui, served by the console at /ui/.
#
# This is NOT console/build.sh. The two produce different things on purpose:
#
#   build.sh    -> console/web/verify.wasm, the raw-C-ABI verifier, and ASSERTS IT HAS ZERO
#                  IMPORTS. A module with no imports cannot phone home, cannot read the clock and
#                  cannot be handed a verdict by the page. That is what the static export ships.
#   build-ui.sh -> console/web-ui/*, the Leptos app. Its wasm necessarily DOES import JS glue —
#                  it has to fetch from the proxy and draw on a canvas. The zero-import property
#                  does not hold here and this script does not pretend it does. What carries over
#                  is that the checks are the SAME code: plasma-core-console-verify, called as a Rust
#                  dependency instead of across a C ABI.
#
# The UI is its own cargo workspace (see its Cargo.toml), so the root `cargo test` does not reach
# it; the layout tests are run here, natively, with no browser.
#
# Usage: ./console/build-ui.sh [--build-only]
#
#   --build-only   only the trunk build and the boot.js step: no crate tests, no fmt, no clippy.
#                  For a caller that has run those three already (the build service has a row
#                  of its own for them) and for the image recipe. Without the switch nothing is
#                  skipped. Any other argument stops the script, so that a misspelt switch
#                  cannot quietly run the long form or the short one.
set -euo pipefail
cd "$(dirname "$0")/.."

build_only=0
for arg in "$@"; do
  case "$arg" in
    --build-only) build_only=1 ;;
    *)
      echo "build-ui: unknown argument: $arg (usage: build-ui.sh [--build-only])" >&2
      exit 2
      ;;
  esac
done
UI=console/plasma-core-console-ui
DIST=console/web-ui

command -v trunk >/dev/null || {
  echo "trunk is not installed. cargo install trunk --locked --version '^0.21'" >&2
  echo "(0.22 needs rustc 1.96.1; this repo's toolchain is older — pin ^0.21.)" >&2
  exit 1
}

# Which timezones chrono-tz compiles in. It is also set in $UI/.cargo/config.toml, for anyone
# working inside the crate directory, but it has to be exported here too: cargo discovers
# .cargo/config.toml from the CURRENT DIRECTORY, and this script drives cargo from the repo root
# (--manifest-path, below) and trunk from the crate directory. Only the crate-directory half
# would see that file. Dropping the filter costs ~900 KB of unused zone data in the wasm; it
# never makes a displayed time wrong.
export CHRONO_TZ_TIMEZONE_FILTER='^America/New_York$'

if [ "$build_only" -eq 1 ]; then
  echo "== --build-only: layout tests, fmt and clippy are NOT run here =="
else
  echo "== layout tests (native, no browser) =="
  cargo test --manifest-path "$UI/Cargo.toml"

  echo "== fmt + clippy =="
  cargo fmt --manifest-path "$UI/Cargo.toml" --all -- --check
  cargo clippy --manifest-path "$UI/Cargo.toml" --all-targets -- -D warnings
fi

echo "== trunk build (release) =="
# Printed so a build log says what produced the wasm. Trunk fetches the wasm-bindgen CLI that
# matches the wasm-bindgen in Cargo.lock, so the lockfile pins that one.
echo "  $(rustc --version)"
echo "  $(trunk --version)"
rm -rf "$DIST"
# Run trunk from the crate directory: it resolves every path in Trunk.toml relative to that file,
# so driving it from the repo root with --dist would put the build somewhere else.
( cd "$UI" && trunk build --release )

# The console sends a Content-Security-Policy with no inline-script allowance (http.rs UI_CSP).
# trunk writes its wasm bootstrap as an inline <script type="module">, which that policy blocks,
# so move it into boot.js and point the page at it. Exactly one inline script is expected; any
# other count fails the build rather than shipping a page the policy would leave blank.
python3 -I - "$DIST/index.html" <<'PY'
import re, sys, pathlib
page = pathlib.Path(sys.argv[1])
html = page.read_text()
inline = re.compile(r'<script(?![^>]*\bsrc=)([^>]*)>(.*?)</script>', re.S)
found = inline.findall(html)
if len(found) != 1:
    sys.exit(f"build-ui: expected 1 inline <script> in {page}, found {len(found)}")
attrs, body = found[0]
if 'type="module"' not in attrs:
    sys.exit("build-ui: the inline bootstrap is not type=module; check the trunk version")
(page.parent / "boot.js").write_text(body.strip() + "\n")
page.write_text(inline.sub('<script type="module" src="/ui/boot.js"></script>', html, count=1))
PY

wasm=$(ls "$DIST"/*.wasm)
raw=$(stat -c%s "$wasm")
gz=$(gzip -9 -c "$wasm" | wc -c)
# awk, not bc: bc is not installed in the agent image and its absence printed "0.0 KB"
# in an otherwise green build — a silently wrong measurement is worse than no measurement.
printf '\n%s\n  raw      %s bytes\n  gzipped  %s bytes (%s KB)\n' \
  "$(basename "$wasm")" "$raw" "$gz" "$(awk -v g="$gz" 'BEGIN{printf "%.1f", g/1024}')"

# The number a reader actually waits for is the gzipped one: the console serves over HTTP and
# every browser accepts gzip. Recording it here means a regression is visible in the build log.
echo
echo "serve it: ./console/run-local.sh   then open http://127.0.0.1:8099/ui/"
echo "the hand-written v0 reader stays at /, for comparison."
