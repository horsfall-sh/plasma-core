#!/bin/bash
# Local e2e for the door settings: what each combination of the three
# token settings opens. This script starts the rig itself, once per case:
#   e2e/e2e-settings.sh
# Throwaway Redis on :16379; never prod. It leaves the rig running with the
# default settings.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
U=http://127.0.0.1:3999/mcp; RC="${E2E_HOME:-$HOME/.local-e2e}/redis-stack-server-7.4.0-v1/bin/redis-cli -p 16379"
H1=$(printf 'a%.0s' {1..64}); LIST='{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
fail=0; ok(){ if grep -qE -- "$2" <<<"$3"; then echo "PASS $1"; else echo "FAIL $1 :: $3"; fail=1; fi; }
# up <NAME=value>...: restart the rig with these settings over the defaults
up(){ env "$@" "$HERE/up.sh" >/dev/null 2>&1 </dev/null; }
# legacy <token> / relay <token>: the status and body of a tools/list through that door
legacy(){ curl -s -w ' %{http_code}' -o /dev/null -X POST $U -H "Authorization: Bearer $1" -d "$LIST"; }
relay(){ curl -s -w ' %{http_code}' -o /dev/null -X POST $U -H "Authorization: Bearer $1" -H 'x-verified-identity: alice' -H "x-ledger-entry: bus-e2e/-/$H1" -d "$LIST"; }
body(){ curl -s -w ' %{http_code}' -X POST $U -H "Authorization: Bearer $1" -d "$LIST"; }
SHA=$(printf %s e2e-token | sha256sum | cut -d' ' -f1)

# --- the legacy token held only as its SHA-256 ---
up SPIN_VARIABLE_BEARER_TOKEN= SPIN_VARIABLE_BEARER_TOKEN_SHA256=$SHA
ok "hashed: the token opens the legacy door" ' 200$' "$(legacy e2e-token)"
ok "hashed: another token does not" ' 401$' "$(legacy e2e-tokeX)"
ok "hashed: the hash itself is not a token" ' 401$' "$(legacy $SHA)"
ok "hashed: the relay's door is as before" ' 200$' "$(relay e2e-relay-token)"

# --- settings the server refuses to guess about: 500, and no detail to the client ---
up SPIN_VARIABLE_BEARER_TOKEN_SHA256=$SHA
ok "both legacy settings: 500, no detail" '^server settings error 500$' "$(body e2e-token)"
ok "both legacy settings: the relay's door is not served either" ' 500$' "$(relay e2e-relay-token)"
ok "a settings error is not counted as a refusal" '^$' "$($RC HGET memdoor:calls refused)"
up SPIN_VARIABLE_BEARER_TOKEN= SPIN_VARIABLE_BEARER_TOKEN_SHA256=${SHA^^}
ok "a hash that is not lower-case hex: 500" '^server settings error 500$' "$(body e2e-token)"
up SPIN_VARIABLE_RELAY_TOKEN=e2e-token
ok "the two doors with one token: 500" '^server settings error 500$' "$(body e2e-token)"
up SPIN_VARIABLE_CALLER_HEADERS=on-SECRET
ok "a caller_headers typo: 500 at the legacy door, no detail (F-068)" '^server settings error 500$' "$(body e2e-token)"
ok "a caller_headers typo: 500 at the relay's door too" ' 500$' "$(relay e2e-relay-token)"

# --- an empty setting shuts its door and no other ---
up SPIN_VARIABLE_RELAY_TOKEN=
ok "no relay token: the legacy door is served" ' 200$' "$(legacy e2e-token)"
ok "no relay token: the old relay token opens nothing" ' 401$' "$(relay e2e-relay-token)"
ok "no relay token: an empty bearer opens nothing" ' 401$' "$(relay '')"
up SPIN_VARIABLE_BEARER_TOKEN=
ok "no legacy setting: the old shared token opens nothing" ' 401$' "$(legacy e2e-token)"
ok "no legacy setting: an empty bearer opens nothing" ' 401$' "$(legacy '')"
ok "no legacy setting: the relay's door is served" ' 200$' "$(relay e2e-relay-token)"

up
ok "the rig is back on its defaults" ' 200$' "$(legacy e2e-token)"
echo "e2e-settings: $([[ $fail == 0 ]] && echo ALL PASS || echo FAILURES)"; exit $fail
