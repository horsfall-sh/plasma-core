#!/usr/bin/env bash
# One command from a clean clone to two agents exchanging a message on a local bus.
#
#   deploy/single-box/quickstart.sh          # build, start the bus, alice sends, bob receives, stop
#   deploy/single-box/quickstart.sh --keep   # the same, but leave the bus running afterwards
#
# Everything runs on 127.0.0.1 with fixed development keys. Do not use them for anything real.
# Set PORT to use a port other than 3000. The last line is "OK: ..." on success; any failure
# stops the script with a line saying what to fix. docs/quickstart.md explains each step.
set -euo pipefail

cd "$(dirname "$0")/../.."
PORT="${PORT:-3000}"
case "$PORT" in ''|*[!0-9]*) echo "PORT must be a number from 1 to 65535" >&2; exit 2 ;; esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || { echo "PORT must be a number from 1 to 65535" >&2; exit 2; }
KEEP=0
for a in "$@"; do
  case "$a" in
    --keep) KEEP=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown argument: $a (try --help)" >&2; exit 2 ;;
  esac
done

DEV=deploy/single-box/dev
step() { printf '\n== %s\n' "$*"; }
fail() { echo "quickstart: $*" >&2; exit 1; }

step "1/6 checking prerequisites"
for t in cargo rustup spin python3 cc; do
  command -v "$t" >/dev/null || fail "$t is not installed; see the Prerequisites in docs/quickstart.md"
done
rustup target list --installed | grep -qx wasm32-wasip2 \
  || fail "the wasm32-wasip2 target is missing; run: rustup target add wasm32-wasip2"
if python3 -I -c "import socket,sys; s=socket.socket(); sys.exit(s.connect_ex(('127.0.0.1', $PORT)) != 0)"; then
  fail "something already listens on 127.0.0.1:$PORT; stop it, or run with PORT=<another port>"
fi

step "2/6 building the bus, the sidecar and the dev bootstrap (the first build downloads crates and takes a while)"
cargo build -q -p plasma-core-core --target wasm32-wasip2 --release
cargo build -q -p plasma-core-sidecar
cargo build -q -p plasma-core-proto --example gen-bootstrap
SIDECAR="$PWD/target/debug/plasma-core-sidecar"

step "3/6 writing the dev bootstrap to $DEV (fixed seeds: the same keys every run)"
cargo run -q -p plasma-core-proto --example gen-bootstrap -- "$DEV" single-box
set -a; . "$DEV/bootstrap.env"; set +a

step "4/6 starting the bus on 127.0.0.1:$PORT (log: $DEV/spin.log)"
spin up -f deploy/single-box/spin.toml --listen "127.0.0.1:$PORT" > "$DEV/spin.log" 2>&1 &
SPIN=$!
stop_bus() { kill "$SPIN" 2>/dev/null || true; wait "$SPIN" 2>/dev/null || true; }
trap stop_bus EXIT   # any failure from here on stops the bus; --keep lifts this only on success
listening() { python3 -I -c "import socket,sys; s=socket.socket(); sys.exit(s.connect_ex(('127.0.0.1', $PORT)))"; }
for _ in $(seq 60); do
  listening && break
  kill -0 "$SPIN" 2>/dev/null || { tail -20 "$DEV/spin.log" >&2; fail "spin exited; its log is above"; }
  sleep 1
done
listening || { tail -20 "$DEV/spin.log" >&2; fail "the bus did not open 127.0.0.1:$PORT within 60 s; its log is above"; }

step "5/6 giving alice and bob each a sidecar home under $DEV/agents"
# A real agent makes its own keys with `init` and is enrolled by the bus admins. Here each
# reuses the dev keys gen-bootstrap already enrolled: alice 0x11/0x44, bob 0x22/0x77.
umask 077
for who in alice:11:44 bob:22:77; do
  IFS=: read -r id sig kem <<< "$who"
  home="$PWD/$DEV/agents/$id"
  rm -rf "$home"; mkdir -p "$home/keys"
  printf "${sig}%.0s" $(seq 32) > "$home/keys/sig.key"
  printf "${kem}%.0s" $(seq 32) > "$home/keys/kem.key"
  chmod 600 "$home/keys/"*.key
  "$SIDECAR" init --home "$home" --id "$id" --bus "http://127.0.0.1:$PORT" --bus-id single-box \
    --bootstrap "$SPIN_VARIABLE_BOOTSTRAP_PIN" --checkpoint-key "$SPIN_VARIABLE_CHECKPOINT_KEY" \
    --witness-keys "$SPIN_VARIABLE_WITNESS_KEYS" > "$home/init.log"
  echo "$id: home $home"
done

step "6/6 alice sends bob a message; bob picks it up"
python3 -I deploy/single-box/two-agents.py "$SIDECAR" "$PWD/$DEV/agents/alice" "$PWD/$DEV/agents/bob"

if [ "$KEEP" = 1 ]; then
  trap - EXIT
  echo
  echo "The bus is still running on 127.0.0.1:$PORT (pid $SPIN). Stop it with: kill $SPIN"
  echo "Point an MCP client at a sidecar as in docs/quickstart.md, with --home $PWD/$DEV/agents/alice"
fi
