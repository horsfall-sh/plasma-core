#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# leak-lint, its pre-commit hook and its pre-receive gate. Every "secret" and "term" here is invented and
# assembled at run time, so this file itself stays clean.
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
lint="$here/leak-lint"
ks="$here/../kickstart/git"
t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export LEAK_LINT_PRIVATE="$t/none"

n=0; bad=0
ok() { n=$((n + 1)); echo "ok   $1"; }
no() { n=$((n + 1)); bad=$((bad + 1)); echo "FAIL $1"; sed 's/^/     /' "$t/out"; }
# want RC NAME cmd...
want() {
  local rc="$1" name="$2"; shift 2
  "$@" >"$t/out" 2>&1 </dev/null
  local got=$?
  if [ "$got" = "$rc" ]; then ok "$name"; else no "$name (rc $got, want $rc)"; fi
}
has()    { if grep -qF -- "$2" "$t/out"; then ok "$1"; else no "$1"; fi; }
hasnot() { if grep -qF -- "$2" "$t/out"; then no "$1"; else ok "$1"; fi; }
repo() { git init -q --initial-branch=main "$1" && cd "$1" || exit 1; }
commit() { git add -A && git commit -qm "$1" --no-verify; }

q16=QQQQQQQQQQQQQQQQ
declare -A plant
plant[KEY-API]="id AKI""A$q16"
plant[KEY-PRIVATE]="-----BEGIN ""RSA PRIVATE KEY-----"
plant[TOKEN-BEARER]="Authorization: Bear""er abc123def456ghi789jkl012"
plant[SECRET-ASSIGN]="pass""word = \"x9Tq2LmZ8vRb4Kp\""
half_a=q7RkT2mXv9LpZ4aB; half_b=c8YdW3nHs6JfG1eU
plant[ENTROPY]="blob $half_a$half_b"
plant[NET-PRIVATE-IP]="server 10.""1.2.3."
plant[NET-INTERNAL-HOST]="ssh printer"".lan now"
plant[EMAIL]="mail someone""@corp-mail.io"
plant[PATH-HOME]="cd /ho""me/alice/src"

repo "$t/r"
printf '%s\n' 'nothing here' 'net 10.0.0.0/8 and me@example.com and /home/user/x' 'see settings.local.json' >clean.txt
commit clean
want 0 "clean tree passes" python3 -I "$lint" --tree HEAD
want 0 "clean history passes" python3 -I "$lint" --history

for rule in "${!plant[@]}"; do
  printf 'first line\n%s\n' "${plant[$rule]}" >planted.txt
  git add planted.txt
  want 1 "$rule: staged file fails" python3 -I "$lint"
  has "$rule: location and rule id" "planted.txt:2 $rule"
  hasnot "$rule: matched text not printed" "${plant[$rule]}"
  git rm -qf planted.txt
done

printf 'kind: Sec''ret\nmetadata: {name: x}\ndata:\n  k: aW52ZW50ZWQ=\n' >s.yaml
git add s.yaml
want 1 "Secret manifest with values fails" python3 -I "$lint"
has "Secret manifest rule id" "KUBE-SECRET"
printf 'kind: Sec''ret\nmetadata: {name: x}\nstringData:\n  k: ""\n  j: <fill>\n' >s.yaml
git add s.yaml
want 0 "Secret template with placeholders passes" python3 -I "$lint"
git rm -qf s.yaml

# private terms
term="Zorb""latt"
printf '# invented\n%s\n' "$term" >"$t/private.txt"
printf 'hello %s\n' "${term,,}" >p.txt
git add p.txt
want 0 "without the list the term is not known" python3 -I "$lint"
has "and says so" "NOT LOADED"
want 1 "private term fails" env LEAK_LINT_PRIVATE="$t/private.txt" python3 -I "$lint"
has "private rule id" "p.txt:1 PRIVATE"
hasnot "private term never printed" "${term,,}"
git mv p.txt "$term.txt"
want 1 "private term in a file name fails" env LEAK_LINT_PRIVATE="$t/private.txt" python3 -I "$lint"
hasnot "such a path is redacted" "$term"
git rm -qf "$term.txt"
want 2 "required list missing: cannot check" python3 -I "$lint" --require-private
: >"$t/empty"
want 2 "required list empty: cannot check" env LEAK_LINT_PRIVATE="$t/empty" python3 -I "$lint" --require-private

# allowlist
printf '%s\n' "${plant[NET-PRIVATE-IP]}" >a.txt
echo 'NET-PRIVATE-IP a.txt # invented documentation address' >.leak-lint-allow
git add -A
want 0 "allowlisted hit is waived" python3 -I "$lint"
echo 'NET-PRIVATE-IP a.txt' >.leak-lint-allow; git add -A
want 2 "entry without a reason is refused" python3 -I "$lint"
echo 'PRIVATE a.txt # no' >.leak-lint-allow; git add -A
want 2 "the repository cannot waive PRIVATE" python3 -I "$lint"
git rm -qf a.txt .leak-lint-allow

# history
printf '%s\n' "${plant[KEY-API]}" >gone.txt; commit add
git rm -q gone.txt; commit remove
want 0 "deleted secret is not in the tree" python3 -I "$lint" --tree HEAD
want 1 "but it is in history" python3 -I "$lint" --history
has "history names path and blob" "gone.txt@"
git commit -q --allow-empty --no-verify -m "see ${plant[NET-PRIVATE-IP]}"
want 1 "a commit message is scanned" python3 -I "$lint" --history
has "message location" "message:1 NET-PRIVATE-IP"
git clone -q --depth=1 "file://$t/r" "$t/shallow"
cd "$t/shallow" || exit 1
want 2 "a shallow clone cannot pass --history" python3 -I "$lint" --history

# pre-commit hook
mkdir "$t/hooks" "$t/bin"
cp "$ks/hook" "$t/hooks/pre-commit"
cp "$lint" "$t/bin/leak-lint"
chmod +x "$t/hooks/pre-commit" "$t/bin/leak-lint"
export PATH="$t/bin:$PATH"
repo "$t/c"
git config core.hooksPath "$t/hooks"
printf '#!/bin/sh\ntouch "%s/own-ran"\n' "$t" >.git/hooks/pre-commit; chmod +x .git/hooks/pre-commit
echo fine >f; git add f
want 0 "pre-commit lets a clean commit through" git commit -qm one
if [ -e "$t/own-ran" ]; then ok "the repository's own hook still runs"; else no "the repository's own hook still runs"; fi
printf '%s\n' "${plant[KEY-API]}" >f; git add f
want 1 "pre-commit refuses a secret" git commit -qm two

# pre-receive gate
git init -q --bare --initial-branch=main "$t/g.git"
cp "$ks/leak-gate" "$t/g.git/hooks/pre-receive"
cp "$lint" "$t/g.git/hooks/leak-lint"
printf '#!/bin/sh\ncat >>"%s/inner-input"\n' "$t" >"$t/g.git/hooks/pre-receive.inner"
chmod +x "$t/g.git/hooks/pre-receive" "$t/g.git/hooks/pre-receive.inner"
repo "$t/w"
git remote add o "$t/g.git"
echo fine >f; commit one
export LEAK_LINT_PRIVATE="$t/absent"
want 1 "gate fails closed without the private list" git push -q o main
export LEAK_LINT_PRIVATE="$t/private.txt"
want 0 "gate accepts a clean push" git push -q o main
if grep -q refs/heads/main "$t/inner-input"; then ok "inner hook got the input"; else no "inner hook got the input"; fi
base="$(git rev-parse HEAD)"
printf '%s\n' "${plant[KEY-API]}" >k; commit two
git rm -q k; commit three
want 1 "gate refuses a secret added and removed within one push" git push -q o main
has "gate says where" "k@"
if [ "$(git -C "$t/g.git" rev-parse main)" = "$base" ]; then ok "ref not moved"; else no "ref not moved"; fi
git reset -q --hard "$base"
printf '%s\n' "$term" >m; commit four
want 1 "gate refuses a private term" git push -q o main
hasnot "gate never prints the term" "$term"
git reset -q --hard "$base"
printf '%s\n' "${plant[KEY-API]}" >k
echo 'KEY-API k # self-waiver' >.leak-lint-allow; commit five
want 1 "a push cannot waive itself" git push -q o main
git reset -q --hard "$base"
want 1 "a private term in a ref name is refused" git push -q o "main:refs/heads/$term"

# a rewritten ref is judged on every commit no OTHER ref holds, its own old ones included
git reset -q --hard "$base"
mv "$t/g.git/hooks/pre-receive" "$t/gate.off"   # history accepted before the gate existed
printf '%s\n' "${plant[KEY-API]}" >k; commit old-dirty
git rm -q k; commit old-clean
git push -q o main:refs/heads/r
echo one >r1; commit on-top
git push -q o main:refs/heads/r
mv "$t/gate.off" "$t/g.git/hooks/pre-receive"
git reset -q --hard HEAD~1; echo two >r2; commit instead
want 1 "a rewritten ref is scanned beyond the pushed delta" git push -q -f o main:refs/heads/r
has "rewrite: the old commit is named" "k@"
git push -q "$t/g.git" --delete r >/dev/null 2>&1
git reset -q --hard "$base"; echo three >r3; commit fresh
want 0 "a new branch of clean commits is accepted" git push -q o main:refs/heads/fresh

# the lint's own files carry no hit
repo "$t/self"
cp "$lint" "$here/tests/test-leak-lint.sh" "$ks/hook" "$ks/leak-gate" .
git add -A
want 0 "leak-lint passes itself" python3 -I "$lint"

echo "test-leak-lint: $((n - bad)) of $n passed"
[ "$bad" -eq 0 ] && [ "$n" -gt 0 ]
