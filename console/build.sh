#!/usr/bin/env bash
# build.sh -- build the browser verifier and put it where the console serves it from.
#
# `verify.wasm` is a build artifact and is not committed: it is this repository's own
# plasma-core-proto, and a checked-in binary copy of code that lives beside it would be a second
# source of truth that nothing recompiles. Run this before `plasma-core-console serve`.
#
# -C strip=symbols cuts 358 KB to 268 KB and changes nothing a verifier does. -C lto=fat and
# -C codegen-units=1 were tried and REJECTED: they fail to compile the libcrux/zeroize/subtle
# dependency chain for wasm32, as does -C panic=abort against a prebuilt unwinding std.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
target="${CARGO_TARGET_DIR:-$root/target}"
out="$here/web/verify.wasm"

echo "building the browser verifier for wasm32-unknown-unknown"
# CARGO_LOCKED=1 adds --locked, which is what an image build wants: the flags above are the
# single source of truth for how this wasm is produced, so the container build calls this script
# rather than restating them, and the lockfile check belongs to the caller.
RUSTFLAGS="${RUSTFLAGS:-} -C opt-level=z -C strip=symbols" \
  cargo build --manifest-path "$root/Cargo.toml" \
    ${CARGO_LOCKED:+--locked} \
    -p plasma-core-console-verify --target wasm32-unknown-unknown --release

src="$target/wasm32-unknown-unknown/release/plasma_core_console_verify.wasm"
[ -f "$src" ] || { echo "no wasm at $src" >&2; exit 1; }
install -m 0644 "$src" "$out"
echo "wrote $out ($(wc -c < "$out") bytes)"
# What made these bytes, so that two builds can be compared from their logs. Two builds in the same
# image from the same lockfile must give the same sha256, and a different hash there is a reason
# to look. A build elsewhere, an agent's pod say, can differ by source paths alone: panic messages
# carry them. The image pins its Rust version for this reason (console/deploy/Dockerfile).
echo "  toolchain $(rustc --version)"
echo "  sha256    $(sha256sum "$out" | cut -d' ' -f1)"

# A wasm with an import section would need a host to supply those imports; this one must not have
# one, because the whole point is that the page can run it with no environment at all. Check it
# rather than assume it: the check is three lines and the failure mode is a blank console.
python3 - "$out" <<'PY'
import sys
d = open(sys.argv[1], 'rb').read()
assert d[:4] == b'\x00asm', 'not a wasm module'
i, found = 8, []
def leb(i):
    r = s = 0
    while True:
        b = d[i]; i += 1; r |= (b & 0x7f) << s; s += 7
        if not b & 0x80: return r, i
while i < len(d):
    sid = d[i]; i += 1
    size, i = leb(i)
    if sid == 2:
        raise SystemExit('the verifier gained an import section; the browser cannot satisfy it')
    if sid == 7:
        n, j = leb(i)
        for _ in range(n):
            l, j = leb(j); nm = d[j:j+l].decode(); j += l
            j += 1
            _k, j = leb(j)
            found.append(nm)
    i += size
need = {'memory', 'wc_alloc', 'wc_free', 'wc_verify'}
missing = need - set(found)
if missing:
    raise SystemExit(f'the verifier is missing exports the page calls: {sorted(missing)}')
print('exports ok:', ' '.join(sorted(set(found) & need)))
PY
