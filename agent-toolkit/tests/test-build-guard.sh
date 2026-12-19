#!/usr/bin/env bash
# Tests for hooks/build-guard.sh (FLEET rule 2). Runs on the build service only, never in a pod.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
G="$HERE/../hooks/build-guard.sh"
fail=0
run() { jq -nc --arg c "$1" '{tool_name:"Bash",tool_input:{command:$c}}' | bash "$G"; }
denied() { local o; o=$(run "$1"); [ -n "$o" ] && printf "%s" "$o" | jq -e '.hookSpecificOutput.permissionDecision=="deny"' >/dev/null 2>&1; }
while IFS= read -r c; do
  denied "$c" || { echo "FAIL: not denied: $c"; fail=1; }
done <<'CASES'
cargo build
cd x && cargo test --release
  sudo cargo clippy
bash -c "cargo build"
sh -c 'cargo check'
time cargo build
env RUSTFLAGS=-Dwarnings cargo build
nice -n 10 cargo build
cargo +nightly build
(cargo build)
ls | xargs cargo check
/usr/local/bin/cargo build
$HOME/.cargo/bin/cargo test
echo $(cargo build)
go test ./...
rustc main.rs
make
gcc -o a a.c
if true; then cargo build; fi
for x in a; do cargo build; done
if cargo build; then echo ok; fi
while true; do cargo test; done
sudo -u bob cargo build
env -u FOO cargo build
timeout -s KILL 10 cargo build
CASES
while IFS= read -r c; do
  denied "$c" && { echo "FAIL: wrongly denied: $c :: $(run "$c" | head -c 200)"; fail=1; }
done <<'CASES'
grep cargo build notes.md
echo "cargo build is banned"
cargo fmt --check
rustfmt --check a.rs
shellcheck x.sh
git commit -m "cargo build fix"
ls /usr/bin
cargo-fmt --check
ls cc
echo then cargo build
sudo -u bob ls
CASES
[ $fail -eq 0 ] && echo "build-guard: all checks passed"
exit $fail
