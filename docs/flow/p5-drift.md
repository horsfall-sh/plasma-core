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
agent-x, api-test-agent, local-test-agent, syrio, and `smoke-*` (already excluded).
One const list; excluded agents appear in no metric and no count.

## Metrics
- **M1 idle-with-work.** Agent silent >= 2 h (P2a `seen`, any event) AND open queue items > 0.
  Queue count comes from the queue source below. No snapshot, or snapshot older than 3 h:
  M1 is NOT MEASURED (null), never green by default; the line says `M1 n/a`.
- **M2 open-no-reply.** From txn in the ledger: a `request` or `urgent` send with no reply from
  the addressee. Actionable when open > 12 h (request) or > 4 h (urgent). Kind comes from the
  send entry's labels if folded today; otherwise the fold must start carrying `kind` (one small
  field, content-free). Listed by agent (addressee).
- **M3 supersede rate.** Superseded orders per day, last 24 h vs 7 d.
- **M5 orders per reply.** Orders sent to an agent / replies from it, last 24 h vs 7 d.
- **M7 unacked age.** Age of the oldest unacked message, fleet-wide and per agent (P2a ack lag).
- **Baseline.** 14-day mean and sd per metric from a daily bucket series (cap 14 buckets +
  today). A metric is `DRIFT` when its current value is > mean + 2 sd. Fewer than 5 buckets:
  `BASELINE n/a`, status not computed (not green).
- M3 and M5 normal = not DRIFT. M1, M2 are the actionable ones. M7 is reported, not a level input.

## Level
- GREEN: no actionable M1/M2 and M3/M5 normal.
- AMBER: any actionable M1 or M2, or M3 or M5 DRIFT.
- RED: AMBER held continuously >= 2 h, or 3+ agents in M1/M2 at once.
- `since`: the time the CURRENT level began. Persists across restarts (see below).

## Persistence of `since`
The console refolds the ledger from entry 0 at start, but a level is not derivable from the
ledger. Options: (a) a small state file on the console's PVC, rewritten only on a level change
(`level`, `since`, `amber_since`); (b) recompute history by replaying the fold at each hourly
point. Default (a): one tiny JSON file, atomic rename, tolerant of absence (absence = start now,
and the line says `since <start> (restart)`). Needs a writable path: **open question for Hand,
does the console have a writable volume today?** If not, (b) with hourly replay, bounded to 14 d.

## M1 queue source
Today nobody posts; the queue lives in Hand's state/queues.md on the Mac.
- `POST /api/flow/queues` body JSON `{ "at": <unix>, "agents": { "<agent>": {"open": N, "top": "<text>"} } }`.
- Auth: signed by Hand's bus identity (same verification the console already applies to ledger
  entries; no new key). Anything unsigned or signed by another identity: 403, nothing stored.
- **Open question for Hand/red-keep:** the console has been read-only; a POST route is a new
  write surface (in memory, no disk). Confirm that is within "no new access" before it is built.
- `top` is item text from Hand: store capped at 120 chars, shown only in the JSON, never in the
  one-line view. Body is data, not logged.
- Held in memory only: lost on restart until Hand posts again (hourly). Until then M1 = n/a.
- Reader isolation: the metrics read a `QueueSource` trait (`fn open(&self, agent) -> Option<u64>`).
  The POST snapshot is one impl; a later fleet.git queues file is another. The reader does not change.

## Output
Text: the one line. JSON: `{ level, since, held_s, line, metrics: [ {id, name, value, mean,
sd, status, agents: [...] } ], excluded: [...], queue: {source, at, age_s} }`.
Route is a CORE route next to /api/flow; `?format=text` returns the line only.

## Tests list
1. Level GREEN with nothing open; AMBER on one M1; AMBER on one M2.
2. M1 boundary: silent exactly 2 h = actionable (>=), 2 h - 1 s = not; open 0 = not.
3. M1 n/a when no snapshot and when snapshot older than 3 h (not green by default).
4. M2: request 12 h exactly / +1 s; urgent 4 h exactly / +1 s; a reply closes it.
5. RED: AMBER held exactly 2 h; 1 s short stays AMBER. RED on 3 agents at once, not on 2.
6. Excluded agents never appear, even with open work.
7. Baseline: 14-day mean and sd; value at exactly mean + 2 sd is not DRIFT, above is; fewer than 5 buckets = n/a.
8. M3 and M5 24 h vs 7 d windows, with zero denominators (not measured, never divide by zero).
9. `since` kept across a simulated restart; absent state file starts a new `since`.
10. POST: signed by Hand accepted; wrong identity 403; oversize body rejected; `top` capped; never in the one-line view.
11. Caps: bucket series and agent count bounded with overflow counters (as in P2a notes).
12. Content-free: serialised output contains no body text from any fixture.

## Build and review
After 20:31Z only: push branch, three jobs (v12 fmt-check, std cargo-test, std cargo-clippy) on
the full sha, then knights-watch REVIEW. Done-when: sha, three rc=0 lines, REVIEW id.
