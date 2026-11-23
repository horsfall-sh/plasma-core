#!/usr/bin/env bash
# Pin the console Deployment to the digest the build actually pushed, and refuse to emit anything
# that is still a placeholder.
#
#   console/deploy/pin.sh digests.env out/
#
# `digests.env` holds the one line the build produced:
#
#   CONSOLE_DIGEST=sha256:…    # `docker push` prints it
#   OPERATOR_CIDR=a.b.c.d/nn   # the source the operator reaches the gateway from (45-*.yaml)
#
# Same shape and the same reason as deploy/cluster-poc/pin.sh: a substitution that fails loudly
# beats a transformer that half-applies, and a tag would make the running console unidentifiable.
set -euo pipefail
# Resolve both arguments BEFORE the cd below: a relative path the caller gave is relative to the
# caller's directory, and resolving it after the cd would read and write next to this script.
digests="${1:?usage: pin.sh digests.env out/}"
out="${2:?usage: pin.sh digests.env out/}"
[ -f "$digests" ] || { echo "no digests file: $digests" >&2; exit 1; }
digests="$(cd "$(dirname "$digests")" && pwd)/$(basename "$digests")"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$(dirname "$0")"

# The digests file is DATA, never sourced: parse KEY=VALUE lines and keep only the keys this
# script needs. A blank line or a # comment is skipped; any other line is refused.
CONSOLE_DIGEST=
OPERATOR_CIDR=
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%%#*}"
  line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
  [ -n "$line" ] || continue
  case "$line" in
    CONSOLE_DIGEST=*) CONSOLE_DIGEST="${line#CONSOLE_DIGEST=}" ;;
    OPERATOR_CIDR=*) OPERATOR_CIDR="${line#OPERATOR_CIDR=}" ;;
    *) echo "unexpected line in $digests: $line" >&2; exit 1 ;;
  esac
done < "$digests"
[ -n "$CONSOLE_DIGEST" ] || { echo "CONSOLE_DIGEST must be set in $digests" >&2; exit 1; }
[[ "$CONSOLE_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "not a sha256 digest: $CONSOLE_DIGEST" >&2; exit 1; }
# One IPv4 block, /8 to /32. A wider block (/0 above all) would turn the operator-only policy
# into a no-op that still reads as a control, so it is refused rather than accepted.
[ -n "$OPERATOR_CIDR" ] || { echo "OPERATOR_CIDR must be set in $digests" >&2; exit 1; }
[[ "$OPERATOR_CIDR" =~ ^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}/([89]|[12][0-9]|3[0-2])$ ]] \
  || { echo "not an IPv4 block from /8 to /32: $OPERATOR_CIDR" >&2; exit 1; }

for f in manifests/*.yaml; do
  sed -e "s|__CONSOLE_DIGEST__|${CONSOLE_DIGEST}|g" -e "s|__OPERATOR_CIDR__|${OPERATOR_CIDR}|g" \
    "$f" > "$out/$(basename "$f")"
done
if grep -rlE '__[A-Z_]+__' "$out" >/dev/null 2>&1; then
  echo "a placeholder survived into $out -- refusing" >&2
  grep -rnE '__[A-Z_]+__' "$out" >&2
  exit 1
fi
echo "pinned into $out/ at $CONSOLE_DIGEST"
echo "apply order: 10-networkpolicy, 20-expected-roster, 30-console, 40-virtualservice,"
echo "45-authorizationpolicy; 35-gateway only once the cert Secret console-example-tls exists"
echo "in istio-system."
