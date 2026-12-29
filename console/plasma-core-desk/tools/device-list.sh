#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# device-list.sh: make and sign the console's device list, on the operator's Mac.
#
# The desk lets a passkey sign in only when a list signed with the operator's SSH key names
# it. This script is the only writer of that list. Every change is a new list: the number goes
# up by one, the list is signed now and ends 30 days from now, and the desk refuses any list
# with a lower number than one it has taken. So a removed device stays removed, and a list
# that nobody renews stops opening anything new by itself.
#
#   device-list.sh show   <folder> [--key <key>]
#   device-list.sh add    <folder> --key <key> --desk <https://name> --code <code> [--devices <n>]
#   device-list.sh add    <folder> --key <key> --line '<device line>' [--devices <n>]
#   device-list.sh remove <folder> --key <key> --name <name>
#   device-list.sh renew  <folder> --key <key>
#
#   <folder>   holds device-list and device-list.sig; older lists are kept under history/
#   --key      the SSH key the list is signed with (ssh-keygen -Y sign -f): the private key
#              file, or the public key file when an agent or a hardware key holds the private
#              half. The public key must lie beside it as <key>.pub.
#   --desk     with --code: fetch the waiting key's line from the desk by the code the new
#              device shows. The code is computed again here from the key that came back; the
#              two must be the same, or nothing is signed.
#   --line     the device's line as the device shows it, when the desk cannot be asked. The
#              code is computed from it and shown; compare it with the device's by eye.
#   --devices  on how many devices this one key lives (a synced passkey). Default: 1.
#   --first    with add: the number of the first list, for a folder that holds none yet. A
#              folder that holds one goes on from it, with a number that is not under this one.
#   --yes      do not ask before signing (for tests).
#
# Before it signs, the script asks yes or no on the terminal, also when its own input is a
# pipe. With no terminal to ask on it signs nothing.
#
# Works with the bash 3.2 and the tools a Mac has: ssh-keygen, shasum, curl, sed, date.

set -euo pipefail

NAMESPACE="plasma-core-device-list"
HEAD_LINE="plasma-core device list 1"
LIST="device-list"
SIG="device-list.sig"
LIFE_DAYS=30
MAX_BYTES=65536
MAX_DEVICES=64

die() {
  printf 'device-list: %s\n' "$*" >&2
  exit 1
}

usage() {
  sed -n '3,31p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

sha256_hex() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | cut -c1-64
  else
    sha256sum | cut -c1-64
  fi
}

# A time as the list writes it, from seconds since 1970. GNU date and the Mac's differ.
stamp() {
  if date -u -d "@0" +%s >/dev/null 2>&1; then
    date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ
  else
    date -u -r "$1" +%Y-%m-%dT%H:%M:%SZ
  fi
}

# The code of a key: the first 96 bits of sha256 over "es256 <id> <key>", in groups of four.
# The desk computes the same and the new device shows it.
code_of() {
  printf '%s' "es256 $1 $2" | sha256_hex | cut -c1-24 | sed 's/..../&-/g; s/-$//'
}

# Split a device line into NAME, ID, KEY, OPENS, COUNT, or stop. The desk checks every byte
# again; this is the form only.
split_line() {
  local re='^device ([a-z0-9][a-z0-9-]*) es256 ([A-Za-z0-9_-]+) ([A-Za-z0-9_-]+) ([a-z,]+) ([1-9][0-9]?)$'
  [[ "$1" =~ $re ]] || die "not a device line: $1"
  NAME="${BASH_REMATCH[1]}"
  ID="${BASH_REMATCH[2]}"
  KEY="${BASH_REMATCH[3]}"
  OPENS="${BASH_REMATCH[4]}"
  COUNT="${BASH_REMATCH[5]}"
  [ "${#NAME}" -le 32 ] || die "a device's name has 32 characters at most: $NAME"
  [ "${#ID}" -le 1364 ] || die "the credential id is too long"
  [ "${#KEY}" -eq 87 ] || die "the key is not a P-256 point (87 characters of URL base64)"
  case "$KEY" in
    B*) ;;
    *) die "the key is not an uncompressed P-256 point" ;;
  esac
}

# The public half of the signing key, as a file.
public_key_of() {
  case "$1" in
    *.pub) printf '%s' "$1" ;;
    *) printf '%s' "$1.pub" ;;
  esac
}

# Check a list's signature against the signing key. $1 list, $2 signature, $3 public key file.
verify() {
  local allowed="$TMP/allowed"
  printf 'operator namespaces="%s" %s\n' "$NAMESPACE" "$(cut -d' ' -f1,2 "$3")" >"$allowed"
  ssh-keygen -Y verify -f "$allowed" -I operator -n "$NAMESPACE" -s "$2" <"$1" >/dev/null 2>&1
}

# Read the folder's list into NUMBER, SIGNED, ENDS and DEVICES (its device lines). With no
# list there: NUMBER is empty.
read_list() {
  local file="$1/$LIST" line
  NUMBER=""
  SIGNED=""
  ENDS=""
  DEVICES=""
  [ -e "$file" ] || return 0
  [ "$(sed -n 1p "$file")" = "$HEAD_LINE" ] || die "$file is not a device list"
  line="$(sed -n 2p "$file")"
  NUMBER="${line#number }"
  [[ "$line" == "number "* && "$NUMBER" =~ ^[1-9][0-9]*$ ]] || die "$file: line 2 is not the list's number"
  line="$(sed -n 3p "$file")"
  SIGNED="${line#signed }"
  [[ "$line" == "signed "* ]] || die "$file: line 3 is not the signing time"
  line="$(sed -n 4p "$file")"
  ENDS="${line#ends }"
  [[ "$line" == "ends "* ]] || die "$file: line 4 is not the end time"
  DEVICES="$(sed -n '5,$p' "$file")"
}

# Print the devices of DEVICES, each with its code.
print_devices() {
  local line
  [ -n "$DEVICES" ] || {
    printf '  (no device)\n'
    return 0
  }
  while IFS= read -r line; do
    split_line "$line"
    printf '  %-16s %s   opens %s   one key on %s device(s)\n' "$NAME" "$(code_of "$ID" "$KEY")" "$OPENS" "$COUNT"
  done <<EOF
$DEVICES
EOF
}

confirm() {
  local answer
  [ "$YES" = 1 ] && return 0
  (: </dev/tty >/dev/tty) 2>/dev/null || die "there is no terminal to ask on: nothing was signed"
  printf '%s [yes/no] ' "$1" >/dev/tty
  read -r answer </dev/tty
  [ "$answer" = "yes" ] || die "nothing was signed"
}

# Write, sign and check the list with number $2 and the device lines $3, then put it into
# folder $1. The list before it goes to history/.
sign_list() {
  local dir="$1" number="$2" devices="$3" now signed ends new pub count
  pub="$(public_key_of "$KEY_FILE")"
  now="$(date -u +%s)"
  signed="$(stamp "$now")"
  ends="$(stamp $((now + LIFE_DAYS * 86400)))"
  new="$TMP/$LIST"
  {
    printf '%s\nnumber %s\nsigned %s\nends %s\n' "$HEAD_LINE" "$number" "$signed" "$ends"
    [ -z "$devices" ] || printf '%s\n' "$devices"
  } >"$new"
  count="$(sed -n '5,$p' "$new" | grep -c . || true)"
  [ "$count" -le "$MAX_DEVICES" ] || die "a list names $MAX_DEVICES devices at most"
  [ "$(wc -c <"$new")" -le "$MAX_BYTES" ] || die "the list is too long"
  ssh-keygen -Y sign -f "$KEY_FILE" -n "$NAMESPACE" "$new" >/dev/null || die "ssh-keygen did not sign the list"
  verify "$new" "$new.sig" "$pub" || die "the new list's signature does not verify with $pub"

  if [ -e "$dir/$LIST" ]; then
    mkdir -p "$dir/history"
    cp "$dir/$LIST" "$dir/history/$LIST.$NUMBER"
    [ ! -e "$dir/$SIG" ] || cp "$dir/$SIG" "$dir/history/$SIG.$NUMBER"
  fi
  cp "$new.sig" "$dir/$SIG"
  cp "$new" "$dir/$LIST"

  printf 'device list number %s, signed %s, ends %s\n' "$number" "$signed" "$ends"
  DEVICES="$devices"
  print_devices
  printf 'sha256 %s  %s\n' "$(sha256_hex <"$dir/$LIST")" "$dir/$LIST"
  printf 'sha256 %s  %s\n' "$(sha256_hex <"$dir/$SIG")" "$dir/$SIG"
  printf 'Give both files to the cluster admin. The desk logs "in force number=%s" when it has taken them.\n' "$number"
}

# The list in the folder must be one this key signed before anything is built on it.
require_signed() {
  local dir="$1" pub
  pub="$(public_key_of "$KEY_FILE")"
  [ -e "$dir/$SIG" ] || die "$dir/$LIST has no signature beside it"
  verify "$dir/$LIST" "$dir/$SIG" "$pub" || die "$dir/$LIST is not signed with $pub: it is not built on"
}

[ $# -ge 2 ] || usage
COMMAND="$1"
DIR="$2"
shift 2

KEY_FILE=""
DESK=""
CODE=""
LINE=""
DEVICE_COUNT=""
FIRST=""
REMOVE=""
YES=0
while [ $# -gt 0 ]; do
  case "$1" in
    --yes)
      YES=1
      shift
      continue
      ;;
    --key | --desk | --code | --line | --devices | --first | --name)
      [ $# -ge 2 ] || die "$1 needs a value"
      ;;
    *) die "$1: not a flag of this command" ;;
  esac
  case "$1" in
    --key)
      [ -n "$2" ] || die "--key is empty: no .pub file with the desk's key was found; write its path after --key"
      KEY_FILE="$2"
      ;;
    --desk) DESK="$2" ;;
    --code) CODE="$2" ;;
    --line) LINE="$2" ;;
    --devices) DEVICE_COUNT="$2" ;;
    --first) FIRST="$2" ;;
    --name) REMOVE="$2" ;;
  esac
  shift 2
done

[ -d "$DIR" ] || die "$DIR is not a folder"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [ -n "$KEY_FILE" ]; then
  [ -e "$KEY_FILE" ] || die "--key $KEY_FILE: no such file"
  [ -e "$(public_key_of "$KEY_FILE")" ] || die "the public key must lie beside the key as $(public_key_of "$KEY_FILE")"
elif [ "$COMMAND" != "show" ]; then
  die "--key is needed to sign"
fi

read_list "$DIR"

case "$COMMAND" in
  show)
    [ -n "$NUMBER" ] || die "$DIR holds no device list"
    printf 'device list number %s, signed %s, ends %s\n' "$NUMBER" "$SIGNED" "$ENDS"
    print_devices
    if [ -n "$KEY_FILE" ]; then
      require_signed "$DIR"
      printf 'signed with %s\n' "$(public_key_of "$KEY_FILE")"
    fi
    ;;

  add)
    if [ -n "$CODE" ]; then
      [ -z "$LINE" ] || die "give --code with --desk, or --line, not both"
      [[ "$DESK" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || die "--desk must be https://<name>"
      [[ "$CODE" =~ ^[0-9a-f]{4}(-[0-9a-f]{4}){5}$ ]] || die "--code is six groups of four, as the device shows it"
      answer="$(curl -fsS --max-time 20 --get --data-urlencode "code=$CODE" "$DESK/desk/pending")" ||
        die "the desk holds no waiting key under that code (it waits half an hour)"
      LINE="$(printf '%s' "$answer" | sed -n 's/.*"line":"\(device [a-z0-9-]* es256 [A-Za-z0-9_-]* [A-Za-z0-9_-]* read [0-9]*\)".*/\1/p')"
      [ -n "$LINE" ] || die "the desk's answer holds no device line"
    fi
    [ -n "$LINE" ] || die "add needs --desk with --code, or --line"
    split_line "$LINE"
    if [ -n "$DEVICE_COUNT" ]; then
      [[ "$DEVICE_COUNT" =~ ^[1-9][0-9]?$ ]] || die "--devices is 1 to 99"
      COUNT="$DEVICE_COUNT"
    fi
    [ "$OPENS" = "read" ] || die "a new device opens the console to read and nothing else"
    NEW_NAME="$NAME"
    NEW_ID="$ID"
    NEW_KEY="$KEY"
    NEW_COUNT="$COUNT"
    NEW_LINE="device $NAME es256 $ID $KEY read $NEW_COUNT"
    NEW_CODE="$(code_of "$ID" "$KEY")"
    [[ "$FIRST" =~ ^([1-9][0-9]{0,17})?$ ]] || die "--first is a number, 1 or more"

    if [ -n "$NUMBER" ]; then
      require_signed "$DIR"
      NEXT=$((NUMBER + 1))
      if [ -n "$FIRST" ]; then
        [ "$NEXT" -ge "$FIRST" ] ||
          die "this folder's next list is number $NEXT, and the desk takes none under number $FIRST"
        printf 'the folder goes on from list number %s\n' "$NUMBER"
      fi
      if [ -n "$DEVICES" ]; then
        while IFS= read -r line; do
          split_line "$line"
          [ "$NAME" != "$NEW_NAME" ] || die "the list already names a device $NEW_NAME"
          [ "$ID" != "$NEW_ID" ] || die "the list already holds this credential id (device $NAME)"
          [ "$KEY" != "$NEW_KEY" ] || die "the list already holds this key (device $NAME)"
        done <<EOF
$DEVICES
EOF
        ALL="$DEVICES"$'\n'"$NEW_LINE"
      else
        ALL="$NEW_LINE"
      fi
    else
      [ -n "$FIRST" ] || die "$DIR holds no list: give the first list's number with --first"
      NEXT="$FIRST"
      ALL="$NEW_LINE"
    fi

    printf 'new device: %s, one key on %s device(s)\n' "$NEW_NAME" "$NEW_COUNT"
    printf 'code of its key, computed here: %s\n' "$NEW_CODE"
    if [ -n "$CODE" ]; then
      [ "$CODE" = "$NEW_CODE" ] || die "the desk sent another key than the one the device shows ($CODE): nothing was signed"
      printf 'the same as the code given with --code\n'
      confirm "Sign list number $NEXT with this device on it?"
    else
      confirm "Does the device show exactly this code? Sign list number $NEXT with it?"
    fi
    sign_list "$DIR" "$NEXT" "$ALL"
    ;;

  remove)
    [ -n "$NUMBER" ] || die "$DIR holds no device list"
    [ -n "$REMOVE" ] || die "remove needs --name"
    require_signed "$DIR"
    KEPT=""
    FOUND=0
    if [ -n "$DEVICES" ]; then
      while IFS= read -r line; do
        split_line "$line"
        if [ "$NAME" = "$REMOVE" ]; then
          FOUND=1
          GONE_COUNT="$COUNT"
        elif [ -z "$KEPT" ]; then
          KEPT="$line"
        else
          KEPT="$KEPT"$'\n'"$line"
        fi
      done <<EOF
$DEVICES
EOF
    fi
    [ "$FOUND" = 1 ] || die "the list names no device $REMOVE"
    printf 'removing %s: its key lives on %s device(s), and all of them are out\n' "$REMOVE" "$GONE_COUNT"
    confirm "Sign list number $((NUMBER + 1)) without it?"
    sign_list "$DIR" "$((NUMBER + 1))" "$KEPT"
    ;;

  renew)
    [ -n "$NUMBER" ] || die "$DIR holds no device list"
    require_signed "$DIR"
    confirm "Sign list number $((NUMBER + 1)) with the same devices, for $LIFE_DAYS more days?"
    sign_list "$DIR" "$((NUMBER + 1))" "$DEVICES"
    ;;

  *) usage ;;
esac
