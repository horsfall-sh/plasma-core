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

**Known and accepted, residual FENCE-R1 (rulings 14810721469d, 06452747a2fe):** there is no
writer epoch. A request that began before blue→green→blue may still write afterwards. Blue is then
the only writer, so there are never two; it is a late write, not a second writer. The invariant is
one writer at a time. Epoch is used for the hand-over compare-and-set only. goldcloaks rehearses a
fast flip-back under load in bus-shadow.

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
  a flip-back within 90 s, so it has its own path: the driver store token below.

## Driver store token (T2, approved 06452747a2fe; red-keep conditions 2bc1b419)
Required before the FIRST production switch; **not needed for the rc, nor to meet the 90 s
requirement there**.
1. Exactly one statement: the compare-and-set advance on the expected epoch.
2. Back to the previous slot only, within 15 minutes of the last advance (server clock).
3. Its own identity and Secret, readable by the switch Job only, with SAR rows.
4. Every use and refusal logged; a switch record entry, plus a ledger entry by the restored slot.
5. Refusal tests.

Server acceptance and tests: knights-watch, in the same build as the fence. Secret, Job-only read
and SAR rows: kingsguard. red-keep reviews the build; sauron applies.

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
  as are the `info` fields.

## Arm tool (slice 2)

`plasma-core-store-server fence arm <blue|green> <epoch>` and `fence disarm`, with the server's own
environment, then exit. Run them with the store server **stopped** (one process owns the database),
so arming is a short store outage and belongs inside the switch window. A missing database is
refused. `arm` is not repeatable: a used epoch is refused.

## Driver as built (slice 2, tools/bus-upgrade)

- The driver refuses to swap unless the live slot's `info` shows the row naming it.
- After every advance it reads the row; the answer alone decides nothing.
- Flip-back after the advance starts the old slot (fenced) **before** asking the new one to advance
  back. If the hand-back fails, nothing is deleted, the route stays with the row and a person is rung.
- An unconfirmed unquiesce after a forward hand-over is reported, not flipped back.
- New slot dead: if the row still names it after an advance request, the driver sends the one
  statement itself with the driver store token (`--store-url`, `--flipback-token-file`). Without
  those flags a person is rung. The switch Job needs network reach to the store (kingsguard).

## Advance and driver token as built (store server)

- The advance is `plasma_core_store::sql::FENCE_ADVANCE`; the server serves it, the bus does not issue it
  yet. The server stamps `advanced_at` from its own clock in the same transaction.
- **For slice 2:** a stale epoch changes no row and is not an error. The switch op must require one
  affected row, or it commits its ledger entry without a hand-over.
- The driver token's `cap` is exactly `["flipback"]`, with no `slot`. It runs the advance alone, in
  the server's own transaction, to `prev` only, within 900 s. Success clears `prev`: one use per advance.
- Uses and refusals go to the server log. A token that fails verification is not a flipback refusal.
- The server marks a used driver token (`flipback_used_at`, cleared by a forward advance) and `info`
  shows it as `fence_flipback_at`. Not built yet: the switch record entry and the restored slot's ledger
  entry (slice 2).
- The 900 s boundary is tested on the rule function, not by moving the server's clock.

## Fence table from an earlier slice, and what is not checked

- **A fence table made by an earlier slice has no `flipback_used_at` column.** `fence arm` now adds
  it when a probe read of the column fails (`ALTER TABLE ... ADD COLUMN`, safe to run again).
  The server now makes the same repair when it opens, if a fence table is there (none is created),
  so a restart is enough and no re-arm is needed for the column. A repair that fails stops the
  server from starting, by design: on a read-only or restored database the open cannot write the
  column, so the store refuses to start rather than run with a fence it cannot update. Restore onto
  a writable file, or arm and repair on a writable copy first. The column probe cannot tell a
  missing column from a read that failed for another reason, so a failed repair is probed once
  more: a column that reads then is fine and the store starts; one that still does not read stops
  the start. Either way a restart is safe. To arm an old-shape database, use
  `fence arm <live slot> <epoch higher than the current one>` with the server stopped. Read the
  current epoch from the `info` answer (`fence_epoch`, only when the store is armed; a first arm has
  none to read) or from the `epoch` column of the `fence` row (`id = 1`) in the stopped database, or
  from the `meta` key `fence_epoch` when the row is gone (a disarm removes the row, the used epoch
  stays in `meta`; the next arm must beat the larger of the two): an epoch
  not above any used is refused (the column is still repaired first). Tokens carry a slot, not the
  fence epoch, so a higher epoch does not invalidate tokens already minted.
- `fence arm` and `fence disarm` assume the server is stopped. Nothing in the command checks it,
  and the database layer takes no lock the command could test. The runbook stop step is the guard.
- `fence arm` and `fence disarm` checkpoint the database before they exit. `fence disarm` on a
  database that was never armed only clears the marker.
- A flipback token carries no slot and no other grant; `mint_token` refuses a mixed one.
- The driver reads a store flipback answer as refused when any result is of type `error` or any
  `step_errors` entry is not null, and as failed when it names no batch at all.
- **Late advance, known gap.** If the advance request times out locally but commits on the old slot
  while the pre-advance flip back runs, the new slot is already stopped and the row names it. The
  driver ends in the manual-step path and does not send the store flipback; the message says to
  start the new slot again or run the flipback within 900 s of the advance.
- A handover is confirmed by the version `bus_whoami` reports, so an update that names the
  running version is refused (rollback included). A same-version swap would be indistinguishable
  from no swap. Runbook: a rebuild that keeps the same version number must be given a version
  bump before it can go through the update path.
- The accept retry after `EMFILE` sleeps 50 ms and has no bound; a descriptor leak shows as a
  busy loop in the server log, not as a stop.

## Before the first production switch (red-keep PASS of 0a810540, conditions C1 and C5)
- **C1, identity.** The server bounds the token, not the identity: whoever holds a registered
  private key can mint any `cap` for it. So the driver has its own `sub`; its private key is never
  in the cluster or readable by agents; the switch Job's Secret holds only the minted token.
  kingsguard builds this, red-keep checks it.
- **C5, rollout runbook.** The bus role now includes `fence:write` and a write needs a `slot`
  claim. Re-mint the bus tokens, one per slot, **before** arming.

### C5 runbook (before arming)
1. Mint two bus tokens with the same identity and key: `mint-token ... --caps bus --slot blue`
   and `--slot green`. Each slot's Secret gets its own; the idle slot's too.
2. Roll both slots onto the new tokens (still unarmed, so nothing changes in behaviour). Confirm
   the live slot's `info` answers and a send succeeds.
3. In the switch window, with no write in flight (a transaction begun unarmed must finish first):
   read the current epoch (the `info` answer if armed, else the fence row or the `meta` value;
   a first arm has none), stop the store server,
   `plasma-core-store-server fence arm <live slot> <epoch higher than the current one>`, start it with
   `PLASMA_CORE_STORE_REQUIRE_FENCE=1`. This is a short store outage.
4. Confirm `info` reports `fence_slot` = the live slot. The driver refuses to swap otherwise.
Back out: stop the server, `fence disarm`, start without the flag.

## Evidence required
Server tests: non-active slot, no `slot` claim, slot in body ignored, each allowed open statement,
batch and stream with a refused write, baton resumed by the other slot, stale-epoch advance,
armed with row missing, re-arm epoch, unarmed unchanged. End to end through Spin, in the build
service: new slot starts and answers `info` before the advance; its write is refused; forward;
flip-back with the old slot fenced; lost advance answer; failed ledger write; `fenced` as the
guest sees it. goldcloaks rehearses "driver dies after the flip" in bus-shadow.

This note does not unblock production switching.
