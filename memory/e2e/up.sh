#!/usr/bin/env bash
# Local end-to-end rig for claude-memory: throwaway Redis Stack (:16379) + Spin
# (:3999) + a deterministic stub embedder (:11434). NEVER touches the cluster.
# Binaries are fetched once into $E2E_HOME (default ~/.local-e2e — put it on a
# PVC/home disk, NOT a k3s node's root fs: that is the kubelet nodefs).
#   build:  cargo build --target wasm32-wasip2 --release   (CARGO_TARGET_DIR honoured)
#   run:    e2e/up.sh && e2e/e2e.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E="${E2E_HOME:-$HOME/.local-e2e}"; mkdir -p "$E/app"
SPIN_V=v4.2.6; RS_V=7.4.0-v1
[[ -x "$E/spin" ]] || { curl -sL "https://github.com/spinframework/spin/releases/download/$SPIN_V/spin-$SPIN_V-static-linux-amd64.tar.gz" | tar xz -C "$E" spin; }
RS="$E/redis-stack-server-$RS_V"
[[ -d "$RS" ]] || { curl -sL "https://packages.redis.io/redis-stack/redis-stack-server-$RS_V.jammy.x86_64.tar.gz" | tar xz -C "$E"; }
WASM="${CARGO_TARGET_DIR:-$HERE/../target}/wasm32-wasip2/release/claude_memory.wasm"
[[ -f "$WASM" ]] || { echo "build first: $WASM missing" >&2; exit 1; }
sed "s#@WASM@#$WASM#" "$HERE/spin.e2e.toml" > "$E/app/spin.toml"
for p in $(pgrep -x redis-server) $(pgrep -f "^python3 -I .*stub_embed") $(pgrep -x spin); do kill "$p" 2>/dev/null || true; done; sleep 1
"$RS/bin/redis-server" --port 16379 --bind 127.0.0.1 --save "" --appendonly no --daemonize yes \
  --loadmodule "$RS/lib/redisearch.so" --logfile "$E/redis.log"
nohup python3 -I "$HERE/stub_embed.py" >/dev/null 2>&1 &
(cd "$E/app" && nohup "$E/spin" up --listen 127.0.0.1:3999 > "$E/spin.log" 2>&1 &)
sleep 4
curl -s -o /dev/null -w 'spin: %{http_code}\n' -X POST http://127.0.0.1:3999/mcp -H 'Authorization: Bearer e2e-token' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
