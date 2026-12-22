#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Run before a publication (RELEASING.md). It refuses when the version of the commit at HEAD
# already has a tag, here or on the remote published to, or has no dated changelog entry.
# It reads HEAD, not the work tree: the commit is what gets tagged.
#
# Usage: ci/release-check.sh <remote published to>
set -uo pipefail
cd "$(dirname "$0")/.." && cd "$(git rev-parse --show-toplevel)" || exit 1
[ "$#" -eq 1 ] || { echo "usage: ci/release-check.sh <remote published to>" >&2; exit 2; }
remote="$1"
failed=0
bad() { failed=1; echo "release-check: FAIL $1" >&2; }

version="$(git show HEAD:Cargo.toml \
  | sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\([^"]*\)".*/\1/p')"
semver='^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$'
if ! [[ "$version" =~ $semver ]]; then
  bad "no X.Y.Z or X.Y.Z-rc.N workspace version in Cargo.toml (read '$version')"; exit 1
fi

# 1. The version has no tag yet. A published tag never moves, so a used version is spent.
if git show-ref --verify --quiet "refs/tags/v$version"; then bad "v$version is already tagged here"; fi
if tags="$(git ls-remote --tags "$remote")"; then
  # A here-string, not a pipe: under pipefail an early exit of grep -q could read as "no tag".
  if grep -qE "[[:space:]]refs/tags/v${version//./\\.}(\^\{\})?\$" <<<"$tags"; then
    bad "v$version is already tagged on $remote"
  fi
else
  bad "cannot list the tags of $remote, so whether v$version is published is unknown"
fi

# 2. The changelog has a dated entry for the version, with at least one item in it.
if ! git show HEAD:CHANGELOG.md | awk -v head="## [$version] - " '
  index($0, head) == 1 {
    date = substr($0, length(head) + 1)
    inside = (date ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/); next
  }
  /^## / { inside = 0 }
  inside && /^- / { found = 1 }
  END { exit !found }'; then
  bad "CHANGELOG.md has no dated entry with items for $version"
fi

[ "$failed" -eq 0 ] || exit 1
echo "release-check: ok v$version has a changelog entry and no tag here or on $remote"
