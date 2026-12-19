# claude-memory deploy package: <version>-<sha8>   (TEMPLATE)

Status: DRAFT | READY FOR red-keep DIRECT PASS
Order: <id> (the lead). Tier 2: a reviewer reads it, the infra agent applies. Author does not apply.

## What changes
One field: `spec.image` of SpinApp `claude-memory` (ns `claude-memory`),
`memory/deploy/base/20-spinapp-claude-memory.yaml`. Nothing else.
- From: `<live image ref@digest>`
- To:   `<new image ref@digest>`
Source: branch + full sha, cargo-test job line, review PASSes.

## Preconditions (apply is refused until all are true)
1. Digest filled from the spin-build-push job (rc=0) and confirmed by red-keep.
2. red-keep DIRECT PASS on this package.
3. **PARITY check passed (below).**
4. The lead order naming the infra agent.

## PARITY check (runs BEFORE the apply; read-only)
Why: a source-only PASS compared against main once shipped an image that dropped
live tools. Compare what is LIVE with what the candidate offers.

1. LIVE list: `tools/list` from the running service -> names, sorted, one per line (`live.txt`).
2. CANDIDATE list: names registered by the candidate source at the package sha
   (the `tools/list` handler, or the same call against a scratch instance of the
   candidate image; never against live) -> `cand.txt`.
3. `diff live.txt cand.txt` must be EMPTY, or every line of it must appear in this
   package's `Intended tool diff:` list below, with the reason.
4. Assert both files are non-empty (empty-output sha e3b0c442 means the query failed, not "no tools").
5. Paste counts and the diff (names only) into the package.

Intended tool diff: `none` | `+name (why)` | `-name (why)`

Done-when (PARITY): live count = <n>, candidate count = <m>, diff = <empty | listed above>,
both lists non-empty; red-keep has read the diff. A name present live and missing
from the candidate and not listed above FAILS the package; do not apply.

## Apply (infra agent, one step)
    kubectl -n claude-memory patch spinapp claude-memory --type merge \
      -p '{"spec":{"image":"<new ref@digest>"}}'
then `scripts/pm/assert-spinapp-antiaffinity.sh`. Assert kubectl output is non-empty.

## Verify
- ONE verify cmd: pods `-l core.spinkube.dev/app-name=claude-memory` show 3x ready, imageID = new digest.
- POST-apply parity: `tools/list` on live now equals `cand.txt`.
- `memory_stats` answers; `memory_recall` works; item-specific checks.

## Rollback
Patch `spec.image` back to the From ref (kept in the registry). State whether data repair is needed.

## Not in this package
Backfills, migrations, anything else.
