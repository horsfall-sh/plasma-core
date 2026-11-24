#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# D87: every `unsafe` in the project is listed in ci/unsafe-sites.txt as "<path> <count>". This
# fails when a tracked .rs file has a count the list does not say, or a listed file no longer has
# it: a new unsafe site is a decision (a D row and a lead ack), never a drive-by.
#
# Counted: the keyword `unsafe` in code. Not counted: comments, string and char literals (CSP's
# 'unsafe-inline'), and the lint name `unsafe_code` (the word boundary excludes it).
#
# Scope and limits (red-keep T3-b.0 N2): only files `git ls-files '*.rs'` names are counted, so an
# untracked or generated .rs file is not. Block comments are matched non-greedily, so a nested
# /* /* */ */ leaves its tail in the text and may over-count an unsafe in it: that fails closed
# (a spurious difference to explain), never open.
#
#   ci/unsafe-sites.sh          check (exit 1 on any difference, printing it)
#   ci/unsafe-sites.sh --print  print the current counts in list format
set -euo pipefail
cd "$(dirname "$0")/.."
list=ci/unsafe-sites.txt

count() {
	git ls-files -z '*.rs' | xargs -0 perl -0777 -ne '
		s{ //[^\n]* | /\*.*?\*/ | r(\#*)".*?"\1 | b?"(?:[^"\\]|\\.)*" | b?'"'"'(?:[^'"'"'\\]|\\.[^'"'"']*)'"'"' }{ }gsx;
		my $c = () = /\bunsafe\b/g;
		print "$ARGV $c\n" if $c;
	' | LC_ALL=C sort
}

if [ "${1-}" = --print ]; then
	count
	exit 0
fi

want=$(grep -v -e '^#' -e '^$' "$list" | LC_ALL=C sort)
got=$(count)
if [ "$want" != "$got" ]; then
	echo "unsafe sites differ from $list (D87): < listed, > found"
	diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") || true
	exit 1
fi
echo "unsafe sites: $(printf '%s\n' "$got" | wc -l) files match $list"
