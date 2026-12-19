# P5: drift indicator served from the console Flow module (A-243, order 5e598c613912)

Status: DESIGN (docs only). Nothing here is built, pushed or applied before 20:31Z.
Base: P2a branch v1.2/a243-p2a-presence-ravens (needs `seen`, `OpenMsg.sent`, `pending`).

## Goal
`GET /api/flow/drift` returns ONE text line and the metric rows as JSON, computed in the
cluster from the ledger fold, with no dependence on Hand's Mac session.

    DRIFT GREEN|AMBER|RED since HH:MMZ (dur): M1 agent; M2 agent

Ports Hand's Mac tool. Content-free only (names, counts, ages, never a body). Read-only over
the ledger: no new access, no wire change.

## Excluded agents
excluded-agent-1, api-test-agent, local-test-agent, excluded-agent-2, and `smoke-*` (already excluded).
One const list; excluded agents appear in no metric and no count.

## Metrics
- **M1 idle-with-work.** Ledger only (Hand ruling c35027a039b9): an agent silent >= 2 h (P2a
  `seen`, any event) while holding an open order or task, meaning a non-terminal task whose
  pending send is addressed to it with no reply or DONE in the txn (P2a `open_orders` > 0).
  Queue depth stays on Hand's side. No queue snapshot is read or accepted.
- **M2 open-no-reply.** From txn in the ledger: a `request` or `urgent` send with no reply from
  the addressee. Actionable when open > 12 h (request) or > 4 h (urgent). Kind comes from the
  send entry's labels if folded today; otherwise the fold must start carrying `kind` (one small
  field, content-free). Listed by agent (addressee).
- **M3 supersede rate.** Superseded orders, last 24 h vs the 14-day daily baseline. The ledger has no supersede label, so a supersede is a new order to an agent that has not answered the previous one in the same conversation; a re-send after a bus retry also counts.
- **M5 orders per reply.** Orders sent to an agent / replies from it, last 24 h vs the 14-day daily baseline.
- **M7 unacked age.** Age of the oldest unacked message, fleet-wide and per agent (P2a ack lag).
- **Baseline.** 14-day mean and sd per metric from a daily bucket series (cap 14 buckets +
  today). A metric is `DRIFT` when its current value is > mean + 2 sd. Fewer than 5 buckets:
  `BASELINE n/a`: the metric is not judged and cannot raise the level; the line carries the suffix so n/a is never read as measured-healthy.
- M3 and M5 normal = not DRIFT. M1, M2 are the actionable ones. M7 is reported, not a level input.

## Level
- GREEN: no actionable M1/M2 and M3/M5 normal.
- AMBER: any actionable M1 or M2, or M3 or M5 DRIFT.
- RED: AMBER held continuously >= 2 h, or 3+ agents in M1/M2 at once.
- `since`: the time the CURRENT level began. Persists across restarts (see below).

## `since` without a state file
No state file and no writable volume (ruling). `since` is DERIVED by replaying the fold over the
window: the level is evaluated at hourly points (and at each event) back to the oldest of 14 d;
`since` is the start of the current unbroken run of the same level. Deterministic, so the
same ledger gives the same line after any restart. Replay cost is bounded: 14 d x 24 points, each
a pure function over the already-folded task and presence tables, kept as a bounded ring
of per-point snapshots (cap 14 x 24 + 1 points, overflow counter).

## Queue source (kept as a seam)
A `QueueSource` trait (`fn open(&self, agent) -> Option<u64>`) is kept so a READ-ONLY source
(a fleet.git queues file) can plug in later without changing the reader. Today there is NO
implementation: no POST route (a new write surface, ruled out), no snapshot. Queue-depth M1 is
not served by the cluster.

## Output
Text: the one line. JSON: `{ level, since, held_s, line, metrics: [ {id, name, value, mean,
sd, status, agents: [...] } ], excluded: [...] }`.
Route is a CORE route next to /api/flow; `?format=text` returns the line only.

## Tests list
1. Level GREEN with nothing open; AMBER on one M1; AMBER on one M2.
2. M1 boundary: silent exactly 2 h = actionable (>=), 2 h - 1 s = not; open 0 = not.
3. An agent with no event ever seen (UNSEEN) is not measured for M1 (never green by default, never actionable).
4. M2: request 12 h exactly / +1 s; urgent 4 h exactly / +1 s; a reply closes it.
5. RED: AMBER held exactly 2 h; 1 s short stays AMBER. RED on 3 agents at once, not on 2.
6. Excluded agents never appear, even with open work.
7. Baseline: 14-day mean and sd; value at exactly mean + 2 sd is not DRIFT, above is; fewer than 5 buckets = baseline n/a: that metric is not judged DRIFT, the level is not raised by it, and the line says `(BASELINE n/a)` (the level stays GREEN when nothing else is wrong; n/a is never read as healthy-by-measurement).
8. M3 and M5 24 h vs the 14-day daily baseline, with zero denominators (not measured, never divide by zero).
9. M1 uses ledger only: silent 2 h + open order = actionable; silent 2 h and nothing open = not; open order and active in the last 2 h = not.
10. `since` replay: same level run gives the same `since` after rebuilding the fold from scratch; a level change resets it; the ring cap counts overflow.
11. Caps: bucket series and agent count bounded with overflow counters (as in P2a notes).
12. Content-free: serialised output contains no body text from any fixture.

## Build and review
After 20:31Z only: push branch, three jobs (v12 fmt-check, std cargo-test, std cargo-clippy) on
the full sha, then knights-watch REVIEW. Done-when: sha, three rc=0 lines, REVIEW id.
