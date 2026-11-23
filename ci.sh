#!/usr/bin/env bash
# The checks a release must pass. CI (when a remote exists) runs exactly this.
set -Eeuo pipefail
cd "$(dirname "$0")"

# Every path out of this script ends in a verdict line. It used to end in one
# only on success (`ci: ok`), so a run that died in the middle left its absence
# as the sole signal -- and on 2026-11-11 two agents' wrapper scripts both read
# the surviving exit code as a pass (one reported 0 over a failed gate 1;
# the other's waiter printed "exited with code 0" over an abort at `cargo deny`).
# A missing line is a bad signal; a printed one cannot be missed.
_gate="startup"
gate() { _gate="$*"; }
trap 'rc=$?; echo "ci: FAILED during ${_gate} (exit ${rc})" >&2; exit "${rc}"' ERR

# Preflight: AN INCOMPLETE ENVIRONMENT IS NOT A FAILED GATE, and it exits 70 to
# say so -- a caller that cannot tell "this pod lacks the tool" from "the code
# regressed" will eventually believe the wrong one. It also reports every
# missing tool at once, instead of one abort per run at whichever gate is first.
# Why this is needed at all: the agent image installs rustup with
# `--profile minimal` and ships neither rustfmt nor clippy, and has never
# carried cargo-deny, cargo-audit or the MSRV toolchain. Measured in three pods
# on 2026-11-11 -- and the four rustup SHIMS in /usr/local/cargo/bin exist in
# every pod whether the component behind them does or not, so only `--version`
# answers the question.
msrv="$(sed -n 's/^rust-version = "\([0-9.]*\)".*/\1/p' Cargo.toml)"
ui=console/plasma-core-console-ui/Cargo.toml   # the console UI is its own workspace (D55)
ui_msrv="$(sed -n 's/^rust-version = "\([0-9.]*\)".*/\1/p' "${ui}")"
missing=()
for probe in "cargo fmt --version" "cargo clippy --version" \
             "cargo deny --version" "cargo audit --version"; do
  ${probe} >/dev/null 2>&1 || missing+=("${probe%% --version} (${probe})")
done
rustup run "${msrv}" rustc --version >/dev/null 2>&1 \
  || missing+=("the ${msrv} MSRV toolchain (rustup toolchain install ${msrv})")
rustup target list --installed 2>/dev/null | grep -qx wasm32-wasip2 \
  || missing+=("the wasm32-wasip2 std (rustup target add wasm32-wasip2)")
# The console's web tests run on node. A missing or old node is a missing tool,
# not a skipped gate: skipping would read as a pass. The CI image ships node 22
# (builder, 2026-11-15), and builder's ruling sets the floor at 18, so an image change
# that drops it fails loudly here. Parsed by hand because `set -o pipefail` turns a
# missing node into an ERR abort here instead of a line in the missing list.
node_v="$(node --version 2>/dev/null || true)"   # e.g. v22.23.4
node_major="${node_v#v}"; node_major="${node_major%%.*}"
case "${node_major}" in ''|*[!0-9]*) node_major=0 ;; esac
[ "${node_major}" -ge 18 ] \
  || missing+=("node >= 18 for the console web tests (found: ${node_v:-none})")
# node runs the wasm32 probe, the only check that can see a 32-bit narrowing (Q2-04); Go runs
# the sumdb/note cross-check (A3.2). A missing one is an incomplete environment, not a pass.
# Skipping either takes an explicit opt-out, and the run then says SKIPPED at that gate.
if [ "${SKIP_WASM32_PROBE:-0}" != 1 ]; then
  node --version >/dev/null 2>&1 \
    || missing+=("node, for the wasm32 probe run (or set SKIP_WASM32_PROBE=1 to skip it, loudly)")
fi
if [ "${SKIP_NOTE_GO:-0}" != 1 ]; then
  go version >/dev/null 2>&1 \
    || missing+=("go, for the sumdb/note cross-check (or set SKIP_NOTE_GO=1 to skip it, loudly)")
fi
if [ "${#missing[@]}" -gt 0 ]; then
  echo "ci: ENVIRONMENT INCOMPLETE -- no gate was run, nothing was judged." >&2
  printf '  missing: %s\n' "${missing[@]}" >&2
  echo "ci: NOT RUN (exit 70)" >&2
  exit 70
fi

gate "licence (A-164)"
# The operator's order: this is published under AGPL-3.0-only. README.md has claimed that since
# 1.1 and release/export.manifest has exported `LICENSE` and `NOTICE` since Q8-03 -- but a
# manifest rule is not a file, and nothing checked that either file existed. Both are tracked
# and non-empty here, and LICENSE is the canonical text by digest: an edited licence is not
# AGPL-3.0-only any more, however much it looks like it. NOTICE carries the copyright line, which
# is the one place the author's name belongs.
agpl_3_0_sha256=0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0
for f in LICENSE NOTICE; do
  [ -s "${f}" ] || { echo "ci: ${f} is missing or empty, and the export publishes it" >&2; false; }
  git ls-files --error-unmatch "${f}" >/dev/null 2>&1 \
    || { echo "ci: ${f} is not tracked, so the export would not carry it" >&2; false; }
done
licence_sha="$(python3 -I -c 'import hashlib;print(hashlib.sha256(open("LICENSE","rb").read()).hexdigest())')"
[ "${licence_sha}" = "${agpl_3_0_sha256}" ] \
  || { echo "ci: LICENSE is not the canonical AGPL-3.0-only text (sha256 ${licence_sha})" >&2; false; }
# knights-watch SHOULD-2: this line used to grep for the author's NAME, unanchored, which made
# ci.sh a SECOND COPY of the one thing that is supposed to live only in NOTICE -- and an
# unanchored grep would also accept it as a substring of any longer line. He suggested pinning a
# NOTICE digest the way LICENSE is pinned. I did not, and the reason is red-keep's N-2 from the
# other direction: NOTICE legitimately GROWS when a dependency needs attribution, so a digest
# would fire on correct work, and a gate that fails on correct work teaches people to edit the
# gate. So: assert the SHAPE of a copyright line, anchored, and let NOTICE own the name. This
# still fails if the line is lost, emptied or malformed, and it no longer fails on a year range
# (N-2's "2026-2027"), which is a change nobody should have to touch ci.sh for.
# red-keep N-1 on dcc868b6: [^[:space:]] accepted a holder made only of
# punctuation, so "Copyright 2026 -" read as well-formed. A holder must contain
# a letter. Closed at no cost.
grep -qE '^Copyright [0-9]{4}(-[0-9]{4})? [^[:space:]]*[[:alpha:]]' NOTICE \
  || { echo "ci: NOTICE has no well-formed copyright line" >&2; false; }

# knights-watch, muthur-kit (a) and (b): that tree is third-party code of unknown
# licence. red-keep ruled it stays UNSTAMPED, because our SPDX header on it would
# be a false licence claim. Two mechanical guards so a future bulk stamp cannot
# walk into it silently, and so it cannot be added to the export by accident.
# (b) is his framing and it is better than mine: the licence audit is owed on
# REDISTRIBUTION, so if an image built from this repo ships this tree, Q8-02
# blocks THAT IMAGE -- not this export.
if [ -d tools/muthur-kit ]; then
  if grep -rl 'SPDX-License-Identifier' tools/muthur-kit 2>/dev/null | grep -q .; then
    echo "ci: a file under tools/muthur-kit carries an SPDX header -- that tree is of unknown licence and must stay unstamped" >&2
    grep -rl 'SPDX-License-Identifier' tools/muthur-kit 2>/dev/null | sed 's/^/  /' >&2
    false
  fi
  # knights-watch's SHOULD, and it is kingsguard's C1 one level down AGAIN: the
  # check below reads the FIRST rule naming the tree. Matching is
  # longest-rule-wins, so a later, more specific `+ tools/muthur-kit/<file>`
  # re-includes that file while the '-' rule above it still reads '-' and the
  # guard still passes. MEASURED on the real tree: with one such rule added the
  # classifier's included list goes 399 -> 400 and carries
  # tools/muthur-kit/tools/mconfig.py, while the rule check stays green.
  # So ask the INCLUDED LIST, not the manifest text.
  # NOT `--list`: it prints nothing while any content gate fails, and 19 files
  # are over the names allowance today, so `--list | grep` would measure an
  # EMPTY SET and pass over nothing. (My first control did exactly that and
  # reported 0 muthur-kit files in an export that contained one.)
  # TWO WAYS I GOT THIS WRONG IN THE FIRST DRAFT, both measured:
  # (1) `mk_inc=$(... | grep -c ...)` -- GREP -c PRINTS 0 AND EXITS 1, so on a
  #     CLEAN tree the assignment failed and `set -e` killed ci SILENTLY, with no
  #     output at all. That is the same trap I wrote down hours earlier on the
  #     address sweep and then walked into again.
  # (2) if --classify itself failed, its output was empty, the count was 0 and the
  #     gate PASSED over nothing. Fail closed: take the list first, check ITS rc,
  #     and only then count.
  mk_list=$(bash release/check-export.sh --classify 2>/dev/null) \
    || { echo "ci: check-export --classify failed; refusing to judge muthur-kit on an empty list" >&2; false; }
  mk_inc=$(printf '%s\n' "$mk_list" | grep -c '^tools/muthur-kit/' || true)
  if [ "$mk_inc" != 0 ]; then
    echo "ci: $mk_inc file(s) under tools/muthur-kit are IN THE EXPORT; that tree is of unknown licence (Q8-02)" >&2
    printf '%s\n' "$mk_list" | grep '^tools/muthur-kit/' | sed 's/^/  /' >&2
    false
  fi
  # --classify skips the content gates by design, so it must never reach the
  # build path. This guard protects the inspection mode from becoming a bypass.
  if grep -q -- '--classify' release/build-export.sh; then
    echo "ci: build-export.sh uses --classify, which SKIPS the names and patterns gates" >&2
    false
  fi
  # the rule check stays: it gives the better message when the rule itself is
  # wrong rather than merely out-ranked.
  mk_rule=$(grep -nE '^[+-] tools/muthur-kit' release/export.manifest | head -1)
  case "$mk_rule" in
    *:-\ tools/muthur-kit*) : ;;
    '') echo "ci: release/export.manifest has no rule for tools/muthur-kit; it must be explicitly excluded" >&2; false ;;
    *)  echo "ci: tools/muthur-kit must be EXCLUDED from the export, but its rule is: $mk_rule" >&2; false ;;
  esac
fi

# Every crate's manifest must declare the licence IN THE PLACE CARGO READS, and this is a
# PARSE, not a grep. knights-watch found the reason at review: my own 94de918f put
# `license = "AGPL-3.0-only"` in research/storage-libsql's `[[bin]]` table for
# spin-client-conformance, where cargo ignores it as an unused manifest key -- so the package
# had NO licence while the file contained the exact line a grep looks for. "22 of 22 carry the
# key" was true and meaningless; the truth was 21 of 22. A key in the wrong table is the
# manifest version of the fail-open this gate exists to close, so the last clause below
# refuses a `license` key anywhere except [package] and [workspace.package].
git ls-files '*Cargo.toml' | python3 -I -c '
import sys, tomllib, pathlib
paths = [l.strip() for l in sys.stdin if l.strip()]
if not paths:
    print("ci: no Cargo.toml is tracked, so this gate just checked nothing", file=sys.stderr)
    raise SystemExit(1)
root = tomllib.loads(pathlib.Path("Cargo.toml").read_text())
ws_lic = (root.get("workspace") or {}).get("package", {}).get("license")
bad = []
for p in paths:
    d = tomllib.loads(pathlib.Path(p).read_text())
    pkg = d.get("package") or {}
    lic = pkg.get("license")
    if isinstance(lic, dict):
        lic = ws_lic if lic.get("workspace") is True else None
        if lic is None:
            bad.append(f"{p}: license.workspace = true but the root declares no [workspace.package] license")
            continue
    if lic is None and not pkg:
        lic = (d.get("workspace") or {}).get("package", {}).get("license")
    if lic != "AGPL-3.0-only":
        bad.append(f"{p}: [package] license is {lic!r}, want \x27AGPL-3.0-only\x27")
    for k, v in d.items():
        if k in ("package", "workspace"):
            continue
        items = v if isinstance(v, list) else [v]
        for i, e in enumerate(items):
            if isinstance(e, dict) and "license" in e:
                bad.append(f"{p}: a license key in [{k}] (index {i}) -- cargo IGNORES it there")
for b in bad:
    print("ci: " + b, file=sys.stderr)
print(f"licence: {len(paths)} manifest(s) parsed, {len(bad)} wrong")
raise SystemExit(1 if bad else 0)
' || { echo "ci: a crate manifest does not declare AGPL-3.0-only where cargo reads it" >&2; false; }

gate "version tag"
# A tagged build must carry the version its tag names (A-161): a v* tag on HEAD equals
# "v" + the workspace version in Cargo.toml. An untagged build is not checked.
ws_version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\([^"]*\)".*/\1/p' Cargo.toml)"
[ -n "${ws_version}" ] || { echo "ci: no workspace version in Cargo.toml" >&2; false; }
for t in $(git tag --points-at HEAD 'v*' 2>/dev/null); do
  [ "${t}" = "v${ws_version}" ] || { echo "ci: tag ${t} does not match Cargo.toml version ${ws_version}" >&2; false; }
done
gate "fmt"
cargo fmt --all -- --check
gate "fmt: console UI"
cargo fmt --manifest-path "${ui}" --all -- --check
gate "shell syntax"
# Every tracked shell script, one per call: `bash -n a b` checks only `a` and passes `b` as an
# argument. Listing tracked files keeps the gate right in any git checkout (the export ships as one); with no .git it fails closed.
git ls-files -z '*.sh' | xargs -0 -n1 bash -n
# The console's browser code (console/web) has no Rust in it, so no gate above
# reaches it. app.js must parse, and every test file beside it must pass. Each
# test prints "<name>: ok" and throws on a failure, so node exits non-zero and
# the ERR trap names this gate. An empty test directory is a failure, not a
# pass: a glob that matches nothing must not turn the gate silently green.
gate "console web: syntax"
node --check console/web/app.js
gate "console web: tests"
web_tests=(console/web/test/*.mjs)
[ -e "${web_tests[0]}" ] || { echo "ci: no tests in console/web/test" >&2; false; }
for t in "${web_tests[@]}"; do node "${t}"; done
gate "clippy"
cargo clippy --workspace --all-targets -- -D warnings       # no link step: Spin cdylibs are fine here
cargo clippy -p plasma-core-crypto --all-targets --features test-support -- -D warnings   # the gated test helpers and gen-vectors
gate "testkit: off in the shipped graphs"
# The client's testkit feature turns on set_audit_pins, set_clock and journal_mut. It must only
# ever reach a dev-dependency build: if a normal or build edge enables it for a binary we ship,
# the auditor-pin hook is live in production. Fail closed on the graph, not on convention.
# The list is derived from the graph, not written out: every workspace crate with a normal or
# build edge to the client (pair review N1: the smoke tool was missing from a written list). An
# empty list means the query broke, and fails closed. Depth 1 sees only direct dependents: a
# crate that reaches the client through another workspace crate and turns testkit on by
# forwarding a feature (foo = ["<that crate>/client-testkit"]) is missed. None exists; if one
# is ever added, drop --depth 1 here.
deps=$(cargo tree -i plasma-core-client -e normal,build --workspace --depth 1 --prefix none -f '{p}' \
  | awk 'NR > 1 {print $1}' | sort -u)
[ -n "$deps" ] || { echo "no crate depends on plasma-core-client: the graph query is broken"; exit 1; }
for p in $deps; do
  tree=$(cargo tree -e normal,build -p "$p" -f '{p} {f}')
  if grep -qw testkit <<<"$tree"; then
    echo "testkit is enabled in the normal graph of $p:"; grep -w testkit <<<"$tree"; exit 1
  fi
done
# The companion to the gate above, and the one that was missing. That one proves `testkit` is
# not ENABLED for anything we ship; this one proves what we ship does not NEED it. Nothing in
# this file plain-built a shipped binary before 2026-11-23, and the hole was not theoretical:
# `clear_halt_on` in the sidecar called `Signer::journal_mut`, a `#[cfg(feature = "testkit")]`
# test hook, so `cargo build -p plasma-core-sidecar` failed E0599 while every one of the 26 gates
# passed -- because `--all-targets` pulls in dev-dependencies, dev-dependency features unify
# with the normal graph, and the feature the product must not need was switched on by the act
# of testing it. The release that found this could not reinstall its own sidecar.
#
# `--bins` and nothing else: no `--all-targets`, no `--features`, no dev-dependency edge. The
# set is the workspace's own bin targets, so it needs no list to keep in step -- research/ and
# the console UI are `exclude`d from the workspace (D55) and are not shipped.
#
# Debug, because what this gate judges is the feature and cfg graph of a plain build, which the
# profile does not change. The one exception is release-only cfg (`debug_assertions`), so the
# binary whose reinstall this unblocks is also built the way it actually ships.
gate "release build: every shipped binary, no dev-dependency feature unification"
cargo build --workspace --bins
gate "release build: the sidecar, optimised as it ships"
cargo build -p plasma-core-sidecar --bins --release
gate "tests: workspace"
cargo test --workspace --features plasma-core-crypto/test-support   # unit + vector tests; default features: libcrux KEM, plus the crypto test helpers
gate "tests: crypto kem-rustcrypto"
cargo test -p plasma-core-crypto --features kem-rustcrypto,test-support   # both backends + cross-decapsulation
gate "tests: store turso"
cargo test -p plasma-core-store-turso                            # the encrypted backend (Turso engine, AES-256-GCM): conformance + at-rest checks
gate "tests: store server"
cargo test -p plasma-core-store-server                           # the store server: the hrana subset, the allowlist, the negatives, the fuzzer
# The console UI is a SEPARATE workspace (D55): its leptos/wasm-bindgen tree is
# deliberately outside the root lockfile, so --workspace above does not reach it.
# Its timeline layout is pure Rust and its tests are native -- no browser, no wasm
# target, no trunk needed here. The trunk build itself is NOT in CI: it downloads
# wasm-bindgen-cli and binaryen, which a sealed CI cannot do. Use console/build-ui.sh.
gate "clippy: console UI"
cargo clippy --manifest-path "${ui}" --all-targets -- -D warnings
gate "tests: console UI"
cargo test --manifest-path "${ui}"
gate "wasm build: cores"
cargo build -p plasma-core-core --target wasm32-wasip2 --release
# Supply chain (A0.8): licences, sources, bans and advisories per deny.toml; known vulnerabilities.
gate "supply chain: deny"
cargo deny check
# GAP, deliberately not closed here: both tools above read the ROOT manifest
# only, so the console UI workspace and its separate lockfile are vetted by
# nothing. Pointing the root policy at that tree FAILS (exit 5: advisories and
# licenses) on three UI-only findings -- `paste` RUSTSEC-2024-0436, base16
# CC0-1.0, xxhash-rust BSL-1.0. Adding the invocation would red the build;
# writing exceptions for it is a policy decision, and an ADVISORIES exception is
# outside what the UI-deny.toml ruling permits. The measured table is kept with the
# maintainers' notes, not in this repository.
gate "supply chain: audit"
# RUSTSEC-2026-0173: proc-macro-error2 (unmaintained) is in Cargo.lock only under libcrux-intrinsics'
# cfg(hax) dependencies, which no build of ours compiles; cargo-deny (real targets) does not see it,
# cargo-audit (lockfile only) does. Review by 2027-02-22 or when libcrux-intrinsics moves. See deny.toml.
# RUSTSEC-2026-0543: chrono (unmaintained, no fixed version) via spin-sdk and turso only; recorded
#   exception in deny.toml, review date 2026-12-17 (A-135 lead ruling 2026-11-17)
cargo audit --deny warnings --ignore RUSTSEC-2026-0173 --ignore RUSTSEC-2026-0543
# MSRV (workspace rust-version, read in the preflight above): the whole
# workspace must build and its tests compile on it.
# DO NOT add fmt or clippy at this toolchain. `/usr/local/rustup/settings.toml`
# carries `profile = "minimal"`, so every toolchain installed from this image --
# including this one -- arrives WITHOUT those components, even in a pod whose
# default toolchain has them. `check` needs cargo and rustc only, which is why
# it is the only thing run here. (2026-11-11: a 1.94 installed that day
# held cargo/rustc/rustdoc/rust-gdb/rust-lldb and neither component.)
gate "MSRV check"
cargo "+${msrv}" check --workspace --all-targets
# The UI workspace has its own rust-version. Asserting the two are EQUAL rather
# than checking each against its own floor is deliberate: the drift is the thing
# worth being told about, and one toolchain in the preflight can only honour one.
gate "MSRV: console UI matches root"
if [ "${ui_msrv}" != "${msrv}" ]; then
  echo "ci: the console UI declares rust-version ${ui_msrv}, the root declares ${msrv}." >&2
  echo "ci:   make them equal, or split the preflight to install both toolchains." >&2
  false
fi
gate "MSRV check: console UI"
cargo "+${msrv}" check --manifest-path "${ui}" --all-targets
# Generated vectors are reproducible: regenerate into a scratch dir and diff against the committed files.
gen="$(mktemp -d)"; trap 'rm -rf "$gen"' EXIT
gate "vectors: crypto"
cargo run -q -p plasma-core-crypto --features test-support --example gen-vectors -- "$gen"
gate "vectors: proto"
cargo run -q -p plasma-core-proto --example gen-proto-vectors -- "$gen"
cargo run -q -p plasma-core-proto --example gen-space-vectors -- "$gen"
for f in $(cd "$gen" && find . -type f); do diff -u "spec/vectors/$f" "$gen/$f"; done
# The reverse (Q2-24 N1): a committed file must be regenerated above or be listed here as
# imported, with its source in the file's `generator` field. Otherwise a file that no
# generator writes any more would stay in the tree unchecked. topics/sealed.json and
# kid/basic.json are owned by gen-topics, which checks both below. The call/ and space/ files
# here are written by the python generators beside them or by plasma-core-core tests; each names
# its source in `generator`.
imported=" README.md call/forward.json call/gen_path.py call/ledger.json call/path.json call/registry.json call/request.json call/revoked.json hpke/suite-1.json kem/ml-kem-768.json kem/xwing.json kid/basic.json primitives/ed25519-edge.json primitives/rfc.json space/cases.json space/decision.json space/gen_cases.py space/gen_decision.py space/gen_matrix.py space/matrix.json space/versions.json topics/sealed.json "
for f in $(cd spec/vectors && find . -type f | sed 's|^\./||'); do
  [ -e "$gen/$f" ] && continue
  case "$imported" in *" $f "*) continue ;; esac
  echo "ci: spec/vectors/$f is committed, but no generator writes it and it is not listed as imported" >&2
  false
done
gate "vectors: topics (conformance/gen-topics, independent of plasma-core-proto)"
cargo run -q -p gen-topics -- --check .
# The bus is wasm32 (usize = 32 bits): integer paths a host test cannot see run there (Q2-04).
gate "wasm32 probe (conformance/wasm32-probe, under node)"
cargo rustc -q -p wasm32-probe --target wasm32-wasip2 --release -- -C link-arg=--skip-wit-component
if [ "${SKIP_WASM32_PROBE:-0}" = 1 ]; then
  echo "ci: SKIPPED the wasm32 probe run (SKIP_WASM32_PROBE=1): the Q2-04 check was NOT judged" >&2
else
  node conformance/wasm32-probe/run.mjs "${CARGO_TARGET_DIR:-target}"/wasm32-wasip2/release/wasm32_probe.wasm
fi
# Q8-24/Q2-14 (spec §14): every vector file is reproduced by an independent Go checker that
# shares no code with the Rust crates. Go is required: a missing Go FAILS this gate, it is
# not an incomplete environment, because without it the release blocker is not closed.
# Offline only: stdlib + golang.org/x/crypto from the local module cache.
gate "vectors: independent Go checker (conformance/goverify)"
command -v go >/dev/null 2>&1 || { echo "ci: go not found; the goverify gate cannot pass without it" >&2; false; }
(cd conformance/goverify && GOPROXY=off GOFLAGS=-mod=readonly go run -tags purego . ../../spec/vectors)
# A3.2: the checkpoint note must be accepted by Go's reference signed-note verifier.
# It needs golang.org/x/mod, which is fetched, never vendored. When the module cache does not
# hold it, the step is SKIPPED, and a skipped gate is not a pass (exit 78 below), as with
# SKIP_NOTE_GO=1. The goverify gate above checks the note itself either way.
gate "checkpoint note (conformance/note-go, under go)"
note_go_skip="${SKIP_NOTE_GO:-0}"
if [ "${note_go_skip}" = 1 ]; then
  echo "ci: SKIPPED the sumdb/note cross-check (SKIP_NOTE_GO=1): A3.2 was NOT judged" >&2
elif ! (cd conformance/note-go && GOPROXY=off GOFLAGS=-mod=readonly go list -m all >/dev/null 2>&1); then
  note_go_skip=1
  echo "ci: SKIPPED the sumdb/note cross-check (golang.org/x/mod not in the module cache): A3.2 was NOT judged" >&2
else
  (cd conformance/note-go && GOPROXY=off GOFLAGS=-mod=readonly go run . ../../spec/vectors/ledger/checkpoint.note "$(cat ../../spec/vectors/ledger/checkpoint.gokey)")
fi
# A-164 S0: the export gates are TEAM-ONLY since the 1.2 split (plasma-core-team/release/), and
# this tree is what they judge. This line used to call release/check-export-test.sh, which the
# public tree does not have, so ci died here with exit 127. EXPORT_GATES=<plasma-core-team>/release
# runs the gates' own tests and then the gates over THIS checkout; without it they are SKIPPED,
# and a skip is exit 78, never a release pass.
gate "export: content gates (EXPORT_GATES/check-export.sh --tree .)"
export_skip=0
if [ -n "${EXPORT_GATES:-}" ]; then
  [ -x "${EXPORT_GATES}/check-export.sh" ] && [ -x "${EXPORT_GATES}/check-export-test.sh" ] \
    || { echo "ci: EXPORT_GATES='${EXPORT_GATES}' has no executable check-export.sh and check-export-test.sh" >&2; false; }
  "${EXPORT_GATES}/check-export-test.sh" </dev/null
  EXPORT_PATTERNS=enforce "${EXPORT_GATES}/check-export.sh" --tree . </dev/null
else
  export_skip=1
  echo "ci: SKIPPED the export gates (EXPORT_GATES unset; they live in plasma-core-team/release): A-164 was NOT judged" >&2
fi

# The installer every agent runs on its own pod. These are guards with exit
# codes, not behaviour a type checker can reach, and until this gate existed the
# only evidence they worked was a transcript: red-keep mutated `rc=78` to `rc=0`
# and nothing committed noticed. The suite ends by mutating a COPY of the
# installer three ways and requiring itself to go red, so a gate that cannot
# fail cannot pass here either.
gate "install-agent guards + mutants (scripts/install-agent-test.sh)"
scripts/install-agent-test.sh

# The knowledge store (docs/design/knowledge-store.md §11 items 3 and 12): its tests, then
# the audit on the tracked store. Stdlib Python only, so no install step can skip it.
gate "knowledge store: kb tests + kb audit (tools/kb)"
python3 -I -m unittest discover -s tools/kb/tests -t tools/kb
python3 -I tools/kb/kb.py audit

skipped=""
[ "${SKIP_WASM32_PROBE:-0}" = 1 ] && skipped+=" wasm32-probe"
[ "${note_go_skip}" = 1 ] && skipped+=" note-go"
[ "${export_skip}" = 1 ] && skipped+=" export-gates"
if [ -n "${skipped}" ]; then
  echo "ci: ok, with gates SKIPPED:${skipped} -- not a release pass" >&2
  echo "ci: ok (SKIPPED:${skipped})"
  # A skipped gate is not a pass: exit 78 (EX_CONFIG), so a caller that reads only the exit
  # code cannot take this run for a release pass (pair review S1; the 2026-11-11 failure class).
  exit 78
else
  echo "ci: ok"
fi
