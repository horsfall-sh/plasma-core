# A-167 store fence: one active writer slot (design note, rev 2, design PASS with conditions)

Ruling 5a05c2e69433. Needed before the first production switch. Nothing here is built or run;
statements about code are from reading it.

## Goal and limit
The store server refuses writes from any slot other than the active one, whether or not quiesce
has lapsed. It stops stale or surviving processes, not a compromised bus (which holds a valid
token). It covers this database only. The one outbound effect found in `plasma-core-core` is the
`call` door (`spin_sdk::http::send`), which the fence does not undo.

## What the guest can send, and so what the design uses
Spin's sqlite host carries SQL and parameters; the token is static in runtime-config. There is
no per-request channel, so rev 2 asks for none: **the server decides from the token's slot and
the row, per statement, under its write lock.**

**Known and accepted (ruling 14810721469d):** there is no writer epoch. A request that began
before blue→green→blue may still write afterwards. Blue is then the only writer, so there are
never two; it is a late write, not a second writer. The invariant is one writer at a time. Epoch
is used for the hand-over compare-and-set only.

## State
- `fence(id = 1, slot, epoch)` plus a marker `meta.fence_armed`. Marker or server flag
  `--require-fence` present with no readable row: every write refused. Neither: unarmed, as today.
- Arm and disarm are operator tool actions, not in the bus allowlist. A re-arm takes an epoch
  higher than any used before; it never restarts at 1.
- Token claim `slot`, one token and Secret per slot, even if both slots share `sub`. Streams
  (batons) are owned by (identity, slot).

## Server rule
A **write** is any allowlisted template that needs a `<table>:write` grant. At each write
statement the server reads the row (the statement holds the write lock) and refuses with
`fenced` unless token slot = row slot. An open write transaction holds that lock, so the row
cannot change under it.

Allowed for a non-active slot, so it can open and be probed: reads, BEGIN/COMMIT/ROLLBACK, the
`SCHEMA` statements (all `IF NOT EXISTS`), and the two `INSERT OR IGNORE` meta stamps
(`nonce_epoch`, `schema_v`) that `SpinStores::open` can send. A newer slot may therefore add
tables before it is active; changes to existing data are refused.

## Hand-over
**Only the active slot hands over.** The switch op, served by the active slot, appends its
ledger entry and then, as the **last write of the same transaction**, advances the row: set
slot to the other one, epoch + 1, where epoch = the value in the signed op arguments (never read
fresh by the bus). A failed ledger write rolls both back. No exception to the server rule is
needed. The op is permitted under quiesce. The server cannot check the admin signature.

Forward: quiesce old → start new (probe with `info` only: authenticated ops write a nonce and are
refused) → ask **old** to advance → flip route → stop old → unquiesce.
Flip-back: ask **new** (active) to advance to old → route old → stop new → unquiesce.
Quiesce renewals stop after the advance. Unquiesce goes to the active slot, naming the held slot;
the build must prove that path. An unreleased row expires at `until`.

## Recovery
- `info` also reports the fence slot and epoch. **The route follows the row.**
- Advance answer lost: read the row. Never assume; a resend with the old epoch changes nothing.
- Driver dies after the advance, before the flip: no writer is served until a rerun or the
  operator reads the row and flips the route (or hands back). Outage, not two writers.
- **New slot dead after the advance:** it cannot hand back. e42da80b requires the driver to start
  a flip-back within 90 s, so it needs its own path. Proposed: a driver store token with no slot
  and one grant, for the advance statement only (compare-and-set on epoch). It is a T2 identity
  item: if red-keep passes it, kingsguard builds it, red-keep reviews and sauron applies, before
  the first production switch; if not, this case is a pre-rendered break-glass step run by the
  T2 applier. Not needed for the rc. Until one of the two exists, production switching stays
  blocked.

## Costs accepted
A fenced slot cannot record nonces, counters, refusals or tamper entries. Its requests fail at
the nonce write (fail closed, so no replay is admitted), but those latches and records are lost;
only the log remains. `fenced` reaches the bus as an error string and maps to `store_unavailable`,
retry_after 1, like any store error; matching the string affects logging only.

## Build conditions (red-keep 788bd302)
- End to end: a non-active slot answers `info` with no refused statement on that path.
- No allowlisted template can write or delete `meta.fence_armed` or `fence` except the one
  compare-and-set advance; a test walks every template.
- `SCHEMA` statements allowed to a non-active slot are `CREATE TABLE IF NOT EXISTS` only, nothing
  that constrains existing tables (an index would); otherwise say so and test it.
- A refused write inside a batch or stream leaves nothing committed.
- The unquiesce-via-active path is proven.

## Slice 1 as built (store server)

- The flag is `PLASMA_CORE_STORE_REQUIRE_FENCE=1` (the server is configured by environment only).
- Condition (c): `CREATE INDEX IF NOT EXISTS` runs for a non-active slot only when that index
  already exists, so it is a no-op there; otherwise it is refused `fenced`.
- A refusal rolls the stream's transaction back and nothing but ROLLBACK runs on it afterwards.
- `Server::fence_arm` / `fence_disarm` are the operator path; the tool that calls them is slice 2,
  as are the advance statement and the `info` fields.

## Evidence required
Server tests: non-active slot, no `slot` claim, slot in body ignored, each allowed open statement,
batch and stream with a refused write, baton resumed by the other slot, stale-epoch advance,
armed with row missing, re-arm epoch, unarmed unchanged. End to end through Spin, in the build
service: new slot starts and answers `info` before the advance; its write is refused; forward;
flip-back with the old slot fenced; lost advance answer; failed ledger write; `fenced` as the
guest sees it. goldcloaks rehearses "driver dies after the flip" in bus-shadow.

This note does not unblock production switching.
