#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# The desk's entry point in the console image. It installs the OpenSSL FIPS module on this
# machine, writes the OpenSSL configuration that makes it the only source of algorithms, and
# then becomes the desk, with the arguments it was given.
#
# The install runs here, at every start, on the machine that uses the module. Its result is
# never part of the image and is never carried from one machine to another (the module's
# security policy, 11.1). The directory it writes to must be writable; the image's own file
# system need not be (10-desk.yaml mounts a small memory volume there).
#
# This script decides nothing about the provider. The desk's start check does
# (`require_fips`, called in the desk's `serve` before it listens): if what is prepared here
# is not in force, the desk refuses to start.
#
# Refusals, each one line on stderr with exit 2, before the desk is started:
#   provider_dir      DESK_FIPS_DIR is not a plain absolute path to a directory that can be written
#   provider_install  the install failed: the module is missing, was changed, or failed its self-test
#
# The three paths are fixed: nothing in the environment moves them.
set -eu

OPENSSL=/usr/local/bin/openssl
MODULE=/usr/local/lib64/ossl-modules/fips.so
DESK=/usr/local/bin/plasma-core-desk

refuse() {
  echo "plasma-core-desk: $1" >&2
  exit 2
}

d=${DESK_FIPS_DIR:-/run/plasma-core-desk}
case $d in /*) ;; *) refuse provider_dir ;; esac
# The path goes into the configuration as it is, so it holds nothing that could add to it.
case $d in *[!A-Za-z0-9/._-]*) refuse provider_dir ;; esac
if ! { [ -d "$d" ] && [ -w "$d" ]; }; then refuse provider_dir; fi
# Nothing of an earlier start is used, whatever happens below.
rm -f "$d/fipsmodule.cnf" "$d/openssl.cnf" || refuse provider_dir
umask 077

# OPENSSL_CONF=/dev/null: the install itself reads no configuration.
out=$(OPENSSL_CONF=/dev/null OPENSSL_MODULES=${MODULE%/*} \
  "$OPENSSL" fipsinstall -pedantic -module "$MODULE" -out "$d/fipsmodule.cnf" 2>&1) || {
  rm -f "$d/fipsmodule.cnf"
  # What openssl said, for the log: its last lines only.
  printf '%s\n' "$out" | tail -n 5 >&2
  refuse provider_install
}

cat > "$d/openssl.cnf" <<EOF || refuse provider_dir
config_diagnostics = 1
openssl_conf = openssl_init
.include $d/fipsmodule.cnf
[openssl_init]
providers = provider_sect
alg_section = algorithm_sect
[provider_sect]
fips = fips_sect
base = base_sect
[base_sect]
activate = 1
[algorithm_sect]
default_properties = fips=yes
EOF

export OPENSSL_CONF="$d/openssl.cnf" OPENSSL_MODULES="${MODULE%/*}"
exec "$DESK" "$@"
