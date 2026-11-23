#!/usr/bin/env bash
# run-local.sh -- serve the console against a local single-box bus.
#
# It reads the pins out of a smoke bootstrap's key directory and hands them to `plasma-core-console
# serve`. Two rules it keeps, which is the only reason it exists rather than a line in the README:
#
#   * The auditor identity is passed as a FILE PATH, never as a hex value, because argv is visible
#     in `ps` to anything else on the box.
#   * It prints the public pins and nothing else. `smoke-identities.json` holds MASTER SEEDS for
#     every smoke identity plus the bootstrap pin -- it is private key material, and `cat`-ing it
#     to a terminal or a log is how those keys leak. Only `ledger_pub`, `bus_id`, `canary` and
#     `checkpoint_name` in that file are public.
#
# Usage: ./run-local.sh [listen-addr]
#   PLASMA_CORE_DEV   key directory from the smoke bootstrap (default ~/plasma-core-local/dev)
#   PLASMA_CORE_BUS   the bus's base URL (default http://127.0.0.1:3000)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
dev="${PLASMA_CORE_DEV:-$HOME/plasma-core-local/dev}"
bus="${PLASMA_CORE_BUS:-http://127.0.0.1:3000}"
listen="${1:-127.0.0.1:8099}"

ids="$dev/smoke-identities.json"
vars="$dev/bus-vars.env"
master="$dev/auditor-master.hex"
for f in "$ids" "$vars" "$master"; do
  [ -r "$f" ] || { echo "missing $f -- run the smoke bootstrap first" >&2; exit 1; }
done

# Only the public fields come out of the json, and only onto stdout of this subshell.
read -r bus_id ledger_pk < <(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
print(d["bus_id"], d["ledger_pub"])
' "$ids")

# The checkpoint verifier key is public by construction: name+idhex+base64(pubkey).
ck="$(sed -n 's/.*checkpoint_key=\([^[:space:]"]*\).*/\1/p' "$vars" | head -1)"
[ -n "$ck" ] || { echo "no checkpoint_key in $vars" >&2; exit 1; }

[ -f "$here/web/verify.wasm" ] || { echo "run ./build.sh first -- the browser verifier is missing" >&2; exit 1; }

echo "bus        $bus ($bus_id)"
echo "reading as smoke-auditor, identity from $master (not shown)"
echo "ledger key $ledger_pk"
echo "listening  http://$listen"
echo "readers    /    hand-written v0"
echo "           /ui/ Leptos CSR (built? $( [ -d "$here/web-ui" ] && echo yes || echo "no - run ./build-ui.sh" ))"
echo
echo "No witness key is pinned on a smoke bus, so every checkpoint will read UNWITNESSED."

exec cargo run --manifest-path "$root/Cargo.toml" -p plasma-core-console --release -- serve \
  --bus "$bus" \
  --bus-id "$bus_id" \
  --name smoke-auditor \
  --identity "$master" \
  --ledger-pk "$ledger_pk" \
  --checkpoint-key "$ck" \
  --listen "$listen" \
  --web "$here/web" \
  --web-ui "$here/web-ui"
