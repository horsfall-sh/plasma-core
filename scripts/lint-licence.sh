#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Plasma Core is AGPL-3.0-only (see LICENSE). This keeps the tree saying so:
#
#   1. No other licence is named in any tracked text file, except the dependency-licence allow
#      list of a deny.toml (the lines between `allow = [` and `]`) and Cargo.lock. Those name
#      the licences we accept FROM DEPENDENCIES, which cargo-deny checks.
#   2. Every licence field of a first-party Cargo.toml or package.json is AGPL-3.0-only or
#      AGPL-3.0-or-later (or `license.workspace = true`, which resolves to the workspace field).
#   3. Every SPDX header is AGPL-3.0-only or AGPL-3.0-or-later, except in a directory of third-party code
#      that NOTICE names (THIRD_PARTY below).
#
#   scripts/lint-licence.sh [root]     root defaults to the repository; exit 1 on any finding.
#
# Limits: it reads tracked files only (or, outside a git checkout, every file but .git and
# target). It does not read binary files, and it does not judge a licence the file does not name.
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$root"

# Third-party code that keeps its own licence, named in NOTICE.
THIRD_PARTY=(conformance/goverify/internal/mlkem/)

# The word is built in two pieces so that this file does not contain it.
word="apa""che"
spdx="SPDX-License-""Identifier:"
bad=0
fail() { printf 'lint-licence: %s\n' "$*" >&2; bad=1; }

files() {
	if git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1 && [ "$(git -C "$root" rev-parse --show-toplevel)" = "$root" ]; then
		git ls-files -z
	else
		find . \( -name .git -o -name target \) -prune -o -type f -print0 | sed -z 's|^\./||'
	fi
}

third_party() {
	local p
	for p in "${THIRD_PARTY[@]}"; do
		case "$1" in "$p"*) return 0 ;; esac
	done
	return 1
}

# 1. The word. A deny.toml loses its allow array first.
while IFS= read -r -d '' f; do
	case "$f" in Cargo.lock | */Cargo.lock) continue ;; esac
	[ -f "$f" ] || continue
	if [ "${f##*/}" = deny.toml ]; then
		hits=$(awk '/^[[:space:]]*allow[[:space:]]*=[[:space:]]*\[/ { skip = 1 }
			!skip { print FILENAME ":" FNR ": " $0 }
			skip && /\]/ { skip = 0 }' "$f" | grep -i -- "$word" || true)
	else
		hits=$(grep -n -i -I -- "$word" "$f" | sed "s|^|$f:|" || true)
	fi
	[ -z "$hits" ] || { fail "a second licence is named (outside a dependency allow list):"; printf '%s\n' "$hits" >&2; }
done < <(files)

# 2. Licence fields.
ok_value='"AGPL-3.0-only"|"AGPL-3.0-or-later"'
while IFS= read -r -d '' f; do
	case "${f##*/}" in
	Cargo.toml)
		while IFS= read -r line; do
			v=${line#*:}
			v=$(printf '%s' "$v" | sed -E 's/^[[:space:]]*license[[:space:]]*=[[:space:]]*//; s/[[:space:]]*(#.*)?$//')
			printf '%s' "$v" | grep -E -q "^($ok_value)$" || fail "$f: licence field is not AGPL: ${line#*:}"
		done < <(grep -n -E '^[[:space:]]*license[[:space:]]*=' "$f" | grep -v -E 'license\.workspace|license[[:space:]]*\.workspace' | grep -v -E '^[0-9]+:[[:space:]]*license\.workspace' || true)
		;;
	package.json)
		while IFS= read -r line; do
			printf '%s' "$line" | grep -E -q "\"license\"[[:space:]]*:[[:space:]]*($ok_value)" || fail "$f: licence field is not AGPL: $line"
		done < <(grep -E '"license"[[:space:]]*:' "$f" || true)
		;;
	esac
done < <(files)

# 3. SPDX headers.
while IFS= read -r -d '' f; do
	[ -f "$f" ] || continue
	third_party "$f" && continue
	while IFS= read -r line; do
		id=$(printf '%s' "$line" | sed -E "s/.*$spdx[[:space:]]*//; s/[[:space:]*/>\"-]*\$//")
		case "$id" in
		AGPL-3.0-only | AGPL-3.0-or-later) ;;
		*) fail "$f: SPDX header is not AGPL: $line" ;;
		esac
	done < <(grep -h -I -F -- "$spdx" "$f" | grep -E -- "$spdx[[:space:]]*[A-Za-z0-9]" || true)
done < <(files)

if [ "$bad" -ne 0 ]; then
	echo "lint-licence: FAILED" >&2
	exit 1
fi
echo "lint-licence: ok"
