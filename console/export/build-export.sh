#!/usr/bin/env bash
# build-export.sh -- snapshot a running console into ONE self-contained HTML file.
#
# The point of the export is not convenience. It is that the verification you can see in the live
# console does not depend on the console: the exported file carries the signed bytes and the
# verifier, and re-checks every signature, every chain link and the checkpoint root in the reader's
# own browser with no bus, no proxy and no network. If the export says an entry verified, that is a
# claim the reader can refute with nothing but the file.
#
# It is a SNAPSHOT: the ops are answered from canned replies, so the paging buttons and the live
# follow are inert. The page says so.
#
# Usage: ./build-export.sh [console-url] [out.html]
#   SUBJECT    a subject to snapshot on the Subject tab (default smoke-sender)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
web="$(cd "$here/../web" && pwd)"
url="${1:-http://127.0.0.1:8099}"
out="${2:-$here/plasma-core-console-export.html}"
subject="${SUBJECT:-smoke-sender}"

need() { command -v "$1" >/dev/null || { echo "need $1" >&2; exit 1; }; }
need curl; need python3
[ -f "$web/verify.wasm" ] || { echo "run ../build.sh first" >&2; exit 1; }

get() { curl -fsS --max-time 20 "$url$1"; }

echo "snapshotting $url"
pins="$(get /api/pins)"
health="$(get /api/health)"
size="$(printf '%s' "$health" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ledger_size") or 0)')"
maxp="$(printf '%s' "$pins" | python3 -c 'import json,sys; print(json.load(sys.stdin)["max_page"])')"
to="$size"
from=0
if [ "$size" -gt "$maxp" ]; then from=$((size - maxp)); fi
echo "  ledger ${from}..${to} of $size"
ledger="$(get "/api/ledger?from=$from&to=$to")"
# A subject the snapshot cannot fetch is not fatal: the tab then says so, which is still true.
registry="$(get "/api/registry?subject=$subject" || echo 'null')"
# Likewise the expected roster: a console too old to serve it, or one with no roster configured,
# gives a snapshot whose Roster tab says exactly that instead of an empty list.
expected="$(get /api/expected || echo 'null')"

python3 - "$web" "$out" "$pins" "$health" "$ledger" "$registry" "$expected" <<'PY'
import base64, gzip, json, sys, pathlib

web, out, pins, health, ledger, registry, expected = sys.argv[1:8]
web = pathlib.Path(web)

css = (web / 'style.css').read_text()
js = (web / 'app.js').read_text()
html = (web / 'index.html').read_text()
wasm = (web / 'verify.wasm').read_bytes()

# gzip + base64, decompressed in the page with DecompressionStream: the raw module is 268 KB and
# base64 would make it 357 KB of source in a file meant to be kept and passed around. Compressed
# it is about 105 KB. The page refuses to pretend it verified anything if the browser cannot
# decompress it.
packed = base64.b64encode(gzip.compress(wasm, 9)).decode()

api = {
    '/api/pins': json.loads(pins),
    '/api/health': json.loads(health),
    '/api/ledger': json.loads(ledger),
    '/api/expected': json.loads(expected),
}
reg = json.loads(registry)
if reg is not None:
    api['/api/registry'] = reg

def script_json(v):
    """JSON for inside a <script> element. json.dumps leaves '<', '>' and '&' as they are, so a
    ledger or registry string holding `</script><script>...` would end this element and run as
    the page (stored XSS in a file meant to be passed around). As \\u escapes they are the same
    string to JSON.parse and to a JS literal, and never markup. ensure_ascii (the default) already
    escapes U+2028 and U+2029."""
    return (json.dumps(v).replace('<', '\\u003c').replace('>', '\\u003e')
            .replace('&', '\\u0026'))

# The live page fetches verify.wasm and reads it as raw bytes; the export hands it the same bytes
# from this blob instead. One loader, two sources -- app.js is not forked.
boot = """
<script>
window.PLASMA_CORE_EXPORT = {
  api: %s,
  snapshot: %s,
  wasmGz: "%s",
};
window.PLASMA_CORE_EXPORT_UNPACK = async function () {
  const raw = atob(window.PLASMA_CORE_EXPORT.wasmGz);
  const buf = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) buf[i] = raw.charCodeAt(i);
  if (typeof DecompressionStream !== "function") {
    throw new Error(
      "this browser has no DecompressionStream, so the embedded verifier cannot be unpacked; " +
      "nothing on this page has been verified"
    );
  }
  const stream = new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
};
</script>
""" % (script_json(api), script_json({'ledger_window': [api['/api/ledger']['from'], api['/api/ledger']['to']],
                                    'ledger_size': api['/api/ledger']['size']}), packed)

banner = """
<div class="banner info" style="margin:16px 16px 0">
  <div class="hd">This is a static export, and it verifies itself.</div>
  <div>There is no bus and no proxy behind this file. The signed ledger entries and the bus's own
  verifier are embedded in it, and every verdict below was computed in your browser when you opened
  it &mdash; so you can disbelieve whoever sent you this file and check it anyway.</div>
  <div>The paging buttons, the subject lookup and the envelope check are inert: a snapshot answers
  only the questions it was taken with.</div>
</div>
"""

doc = html.replace(
    '<link rel="stylesheet" href="style.css">',
    '<style>\n%s\n</style>' % css,
).replace(
    '<script src="app.js"></script>',
    '%s\n<script>\n%s\n</script>' % (boot, js),
).replace('<body>', '<body>' + banner).replace(
    '<title>plasma-core console</title>',
    '<title>plasma-core console &mdash; static export</title>',
)
pathlib.Path(out).write_text(doc)
print('wrote %s (%d bytes)' % (out, len(doc.encode())))
PY
