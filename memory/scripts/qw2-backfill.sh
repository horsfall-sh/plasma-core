#!/usr/bin/env bash
# QW2 one-time idempotent backfill (ADR 0015) — set bi-temporal / lifecycle
# defaults on the EXISTING claude-memory records so the QW2 filters
# (@active:{1}, -@superseded:{true}, valid_* windows) see them.
#
# Mechanism: HSETNX per field — writes a field ONLY if it is absent, so
# re-running is inherently a no-op (no marker flag, never clobbers a value CU2/
# QW6 later set). Fields are independent, so a failure on one leaves the record
# consistent. Redis-only; no egress; no schema change (the schema self-heals via
# ensure_index on the next memory_remember — run this AFTER the new image is
# live, or the new-field HSETNX values simply sit until the index gains them).
#
# Run on node-1:  ./scripts/qw2-backfill.sh
# Env: NS (default claude-memory), REDIS_POD (default: first pod labelled app=redis)
set -euo pipefail

NS="${NS:-claude-memory}"
POD="${REDIS_POD:-}"
if [[ -z "$POD" ]]; then
  POD=$(kubectl -n "$NS" get pod -l app=redis -o jsonpath='{.items[0].metadata.name}')
fi
[[ -z "$POD" ]] && { echo "no redis pod found in ns $NS" >&2; exit 1; }

rcli() { kubectl -n "$NS" exec -i "$POD" -- redis-cli "$@"; }

echo "QW2 backfill — ns=$NS pod=$POD"
mapfile -t KEYS < <(rcli --scan --pattern 'mem:*')
echo "found ${#KEYS[@]} record(s)"

n=0
for key in "${KEYS[@]}"; do
  [[ -z "$key" ]] && continue
  created=$(rcli HGET "$key" created_at)
  [[ -z "$created" || "$created" == "(nil)" ]] && created=$(date +%s)
  kind=$(rcli HGET "$key" kind)

  # Lifecycle + bi-temporal defaults — ALL records (curated + episodic).
  rcli HSETNX "$key" active 1               >/dev/null
  rcli HSETNX "$key" superseded false       >/dev/null
  rcli HSETNX "$key" updated_at "$created"  >/dev/null
  rcli HSETNX "$key" valid_from "$created"  >/dev/null
  rcli HSETNX "$key" valid_to 0             >/dev/null

  # Curated-only provenance defaults (episodes are raw, not curated — leave
  # confidence/transformation/source unset for them; QW2 spec §backfill).
  if [[ "$kind" != "episodic" ]]; then
    rcli HSETNX "$key" confidence 1.0       >/dev/null
    rcli HSETNX "$key" transformation verbatim >/dev/null
    rcli HSETNX "$key" source seed          >/dev/null
  fi
  n=$((n + 1))
done

echo "backfill complete — processed $n record(s) (HSETNX = re-run is a no-op)"
