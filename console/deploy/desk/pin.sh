#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Fill the desk's manifests with this cluster's values, and refuse to emit anything that is
# still a placeholder or that widens the route.
#
#   console/deploy/desk/pin.sh values.env out/
#
# `values.env` holds one KEY=VALUE per line (it is data, never sourced):
#
#   CONSOLE_DIGEST=sha256:…           the image the build pushed (it holds the desk too)
#   DESK_HOST=console.example.com     the one name the page is opened under (T1)
#   DESK_GATEWAY=console-example      the Istio Gateway that serves that name with its certificate
#   HOME_CIDR=a.b.c.d/nn              the home network, as the gateway sees its peers
#   TAILNET_CIDR=a.b.c.d/nn           the tailnet, as the gateway sees its peers
#   LIST_SIGNER=ssh-ed25519 AAAA…     the public half of the list signing key, without comment
#   LIST_FLOOR=n                      the number of the first signed list
set -euo pipefail
values="${1:?usage: pin.sh values.env out/}"
out="${2:?usage: pin.sh values.env out/}"
[ -f "$values" ] || { echo "no values file: $values" >&2; exit 1; }
values="$(cd "$(dirname "$values")" && pwd)/$(basename "$values")"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$(dirname "$0")"

CONSOLE_DIGEST=
DESK_HOST=
DESK_GATEWAY=
HOME_CIDR=
TAILNET_CIDR=
LIST_SIGNER=
LIST_FLOOR=
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    '' | '#'*) continue ;;
    CONSOLE_DIGEST=*) CONSOLE_DIGEST="${line#CONSOLE_DIGEST=}" ;;
    DESK_HOST=*) DESK_HOST="${line#DESK_HOST=}" ;;
    DESK_GATEWAY=*) DESK_GATEWAY="${line#DESK_GATEWAY=}" ;;
    HOME_CIDR=*) HOME_CIDR="${line#HOME_CIDR=}" ;;
    TAILNET_CIDR=*) TAILNET_CIDR="${line#TAILNET_CIDR=}" ;;
    LIST_SIGNER=*) LIST_SIGNER="${line#LIST_SIGNER=}" ;;
    LIST_FLOOR=*) LIST_FLOOR="${line#LIST_FLOOR=}" ;;
    *)
      echo "unexpected line in $values: $line" >&2
      exit 1
      ;;
  esac
done <"$values"

bad() {
  echo "$1" >&2
  exit 1
}
# One IPv4 block, /8 to /32. A wider block would turn the DENY into a rule that reads as a
# control and admits everyone.
block='^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}/([89]|[12][0-9]|3[0-2])$'
[[ "$CONSOLE_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || bad "CONSOLE_DIGEST is not a sha256 digest: $CONSOLE_DIGEST"
[[ "$DESK_HOST" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || bad "DESK_HOST is not a host name: $DESK_HOST"
[[ "$DESK_GATEWAY" =~ ^[a-z0-9]([a-z0-9/-]*[a-z0-9])?$ ]] || bad "DESK_GATEWAY is not a gateway name: $DESK_GATEWAY"
[[ "$HOME_CIDR" =~ $block ]] || bad "HOME_CIDR is not an IPv4 block from /8 to /32: $HOME_CIDR"
[[ "$TAILNET_CIDR" =~ $block ]] || bad "TAILNET_CIDR is not an IPv4 block from /8 to /32: $TAILNET_CIDR"
[[ "$LIST_SIGNER" =~ ^(ssh-ed25519|ecdsa-sha2-nistp256)\ [A-Za-z0-9+/=]+$ ]] ||
  bad "LIST_SIGNER is not one Ed25519 or P-256 SSH public key without a comment"
[[ "$LIST_FLOOR" =~ ^[1-9][0-9]*$ ]] || bad "LIST_FLOOR is not a number from 1: $LIST_FLOOR"

for f in [0-9]*.yaml; do
  sed -e "s|__CONSOLE_DIGEST__|${CONSOLE_DIGEST}|g" \
    -e "s|__DESK_HOST__|${DESK_HOST}|g" \
    -e "s|__DESK_GATEWAY__|${DESK_GATEWAY}|g" \
    -e "s|__HOME_CIDR__|${HOME_CIDR}|g" \
    -e "s|__TAILNET_CIDR__|${TAILNET_CIDR}|g" \
    -e "s|__LIST_SIGNER__|${LIST_SIGNER}|g" \
    -e "s|__LIST_FLOOR__|${LIST_FLOOR}|g" \
    "$f" >"$out/$f"
done
if grep -rlE '__[A-Z_]+__' "$out" >/dev/null 2>&1; then
  echo "a placeholder is left in $out:" >&2
  grep -rnE '__[A-Z_]+__' "$out" >&2
  exit 1
fi
echo "pinned: $(printf '%s ' "$out"/[0-9]*.yaml)"
