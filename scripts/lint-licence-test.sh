#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Shows scripts/lint-licence.sh goes red. A copy of the tracked tree must pass; then, one fault at
# a time, it must fail for: a second licence in a README, one in a Cargo.toml licence field, a
# licence field that is not AGPL, one in an SPDX header, and one in a deny.toml outside its allow
# list. The deny.toml allow list itself names dependency licences and must still pass.
set -euo pipefail
cd "$(dirname "$0")/.."
here=$(pwd)
# Built in pieces so that this file does not contain the word.
word="Apa""che-2.0"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/lint-licence.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

mkdir "$tmp/src"
git ls-files -z | tar --null -T - -cf - | tar -xf - -C "$tmp/src"
w="$tmp/w"
fresh() {
	rm -rf "$w"
	mkdir "$w"
	tar -cf - -C "$tmp/src" . | tar -xf - -C "$w"
}

n=0
# expect <name> <0 = must pass | 1 = must fail>
expect() {
	local got=0
	"$here/scripts/lint-licence.sh" "$w" >/dev/null 2>&1 || got=1
	n=$((n + 1))
	if [ "$got" -ne "$2" ]; then
		echo "lint-licence-test: $1: expected rc=$2, got rc=$got" >&2
		exit 1
	fi
	echo "lint-licence-test: ok: $1"
}

fresh
grep -q "$word" "$w/deny.toml" # the allow list does name it, so the pass below means something
expect "the tree, with the deny.toml allow lists, passes" 0

fresh
printf '\nLicensed under %s.\n' "$word" >>"$w/README.md"
expect "a second licence in a README fails" 1

fresh
mkdir -p "$w/planted"
printf '[package]\nname = "planted"\nlicense = "%s"\n' "$word" >"$w/planted/Cargo.toml"
expect "a second licence in a Cargo.toml licence field fails" 1

fresh
mkdir -p "$w/planted"
printf '[package]\nname = "planted"\nlicense = "MIT"\n' >"$w/planted/Cargo.toml"
expect "a licence field that is not AGPL fails" 1

fresh
printf '# SPDX-License-%s: %s\n' Identifier "$word" >"$w/planted.py"
expect "a second licence in an SPDX header fails" 1

fresh
printf '\n# %s\n' "$word" >>"$w/deny.toml"
expect "a second licence in a deny.toml outside its allow list fails" 1

echo "lint-licence-test: $n checks"
