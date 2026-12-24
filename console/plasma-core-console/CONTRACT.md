# CONTRACT: console proxy (`plasma-core-console`)

A read-only HTTP server that pages one bus's ledger with one auditor identity,
verifies every entry, and answers the console UI with counts and views of it.
Why each rule exists: `docs/design/console-audit-views.md`.

## Promises
1. It never writes to the bus. Its only bus calls are `ledger_get`, `registry_get` and
   `verify`, and `api::ReadOp` has no other variant. Proof: `src/api.rs:53` (the type).
   Any method but GET or POST gets 405: `src/main.rs:497` (untested).
2. Nothing is counted unless it verified against the pins. A failed or out-of-order entry is
   refused and counted as refused, never dropped. Proof:
   `an_entry_that_did_not_verify_is_refused_and_counted`, `a_gap_in_the_ledger_is_refused_rather_than_folded_over`.
3. Every `/api/overview`, `/api/security`, `/api/calls`, `/api/parallel-run` and `/api/factory` answer carries its receipt (`index`: folded, next, size, refused,
   unattributed, chain_ok, behind) and `refresh_error`. Proof:
   `the_state_block_says_when_the_view_is_behind_the_head`, `a_long_ledger_is_caught_up_over_several_requests_and_says_it_is_behind`.
4. Folding is idempotent: re-reading a page adds nothing. Proof: `folding_the_same_page_twice_does_not_double_count`.
5. A refusal by the bus (e.g. `acl_denied`, which appends a deny entry) is asked once, then not
   again until restart. `transport`, `bad_reply`, `protocol` and retryable codes are retried.
   Proof: `a_refusal_is_asked_once_and_never_again`, `a_failure_on_our_side_or_a_retryable_code_is_retried`.
6. "Last hour" and "last 24 hours" run back from the request time, so a silent bus reads 0.
   Proof: `a_silent_bus_reads_zero_because_the_window_is_anchored_to_now`, `the_windows_are_trailing_and_report_the_edge_they_actually_summed`.
7. Nothing is hidden without saying so: enrolment is reported both ways; `worker-1` is
   left out of *expected* only; smoke is hidden only when every identity named is smoke, and
   `smoke_left_out` says how many sends; each top-N list carries its real `total`. Proof:
   `enrolment_is_reported_in_both_directions`, `the_workload_is_not_expected_but_is_never_hidden_if_it_enrols`,
   `an_entry_is_smoke_only_when_every_identity_it_names_is_smoke`, `a_ranked_list_says_how_many_there_are_beyond_the_rows_it_carries`.
8. Denials are one per `deny` entry plus each `deny_summary`'s `count`, and never count as
   traffic or activity. Proof: `denials_sum_the_summary_count_and_never_look_like_activity`.
9. No answer carries a message body or a secret. Proof:
   `nothing_the_console_serialises_carries_a_body_or_a_secret`, `every_view_has_exactly_the_fields_it_is_allowed`,
   `the_index_views_have_exactly_the_fields_they_are_allowed`.
10. `/api/security` groups every deny, deny_summary and security entry by kind, actor, claimed
    name and reason. A claimed name stays text and is never joined to an identity. `coalesced`
    (summary counts) and `single` (one entry each) add up to `total`. Past 1000 groups that an
    unauthenticated caller could invent (unauthenticated, or carrying a claim), the rest land in
    one `(too many groups)` group per kind and `capped` is true, so the totals stay exact. A group
    with an authenticated actor is never capped, so a flood of claims cannot hide a real actor's
    refusals. Proof: `security_groups_sum_counts_and_keep_a_claim_apart_from_the_identity`,
    `invented_claims_cannot_grow_the_groups_past_the_cap`,
    `a_flood_of_claims_cannot_hide_an_authenticated_actor_in_the_overflow`.
    A group's `kid` is the key id label the bus recorded, read only on an unauthenticated
    failure (a claim, unverified) and on `forged_sender` (the key that signed).
    Proof: `a_key_id_is_read_only_where_the_bus_records_one`.
11. `/api/calls` counts `call` entries by what the bus proved: the caller is `actor`. A folded
    entry counts as its `count`. A write's intent and done are joined by `ref`; an intent with no
    done after 90 s (`STUCK_AFTER`) is stuck. Past 4096 groups the rest are counted per caller
    under `(more paths)` and `groups_capped` is true; totals stay exact. Proof: the tests in
    `src/calls.rs`, e.g. `a_folded_entry_counts_its_count_and_a_plain_one_counts_one`,
    `an_intent_with_no_done_entry_is_stuck_after_ninety_seconds_and_not_before`.
12. `/api/parallel-run` never reports the old door as quiet without a count of it, and
    `ready_to_close` is false unless there is a caller list, an old-door count, every expected
    caller clean, nobody active on the old door, nobody unlisted, and a count no older than one
    hour (`OLD_DOOR_FRESH`). Clean needs a success in a
    later minute than the caller's last trouble. The proxy closes nothing. Proof:
    `the_old_door_may_close_only_when_every_fact_is_in_and_agrees`,
    `a_caller_the_old_door_did_not_name_has_no_old_door_count_rather_than_zero`,
    `an_unlisted_caller_on_the_new_door_blocks_the_close`,
    `trouble_in_the_same_minute_as_the_newest_success_is_not_clean`.
13. `/api/factory` measures QA's K1 (send to first delivery), K4 (share of sends and
    inbox depth every 300 s) and K8 (lease expiries and dead letters per agent-day) over eight
    UTC days, with ack time beside K1 and the thresholds in the answer. K1 and ack time are
    filed under the send's day; mail never collected is counted beside K1. A time that cannot
    be measured is counted in `excluded`, never entered as 0; a depth slot after the last folded
    entry is not run (`slots_not_run`), never carried; any of the index's doubts is sent in
    `doubts`. Its `week` holds the A-128 weekly report for the current and the previous week
    (`src/week.rs`, labelled "panel view, not the A-128 report"): K1 pickup and K1b ack time per
    recipient; K4a, the share of every ok send with `sara` at either end, NOT RUN on no sends
    and a breach over 25 % on the counts; and K4b, the depth of `inbox:sara` at every 5-minute
    mark, ended only by an ack or a dead, with a breach over a p90 depth of 5 or an oldest wait
    of 30 min. Both K4 measures are NOT RUN for a week the fold does not cover, and K4b with no
    ack folded or a send to `inbox:sara` with no message id in the week. K4b is also NOT RUN
    (`several_sends`, with `count` message ids) when a message id has more than one ok send to
    `inbox:sara` before the week ends, in any week, unless its first ack or dead came at or
    after its last such send and before the week started. K1 and K1b are NOT RUN on every row ("the
    checkpoint note does not cover window end + 24 h") for a week the fold does not cover, or,
    once its grace has ended, does not reach through it; before then the week is shown live
    as provisional. K4b with no mark in a covered week is NOT RUN as not covered. A K1 or K1b
    row with more than 2 % of its messages open is NOT RUN ("<k> of <n> open (> 2 %)"), and one
    with no value to measure is NOT RUN (`no_values`); with no `deliver` folded at all both
    are NOT RUN (`no_deliver_entries`). A K1 row whose sends share a message id
    with another send anywhere in the export, even one after the week ends, is NOT RUN ("<n>
    send(s) share a msg with another send"), n counting every such send, the first one
    included. K1b counts the same way over the sends it measures: it leaves out a first send
    not delivered by the end of the grace but keeps every later send, so its n can differ from
    K1's. `backward_step_s` is the largest backward step in entry times anywhere in the
    export kept (the last 15 days, pruned with the mail), the same in every week; over 120 s (`SKEW`) K1, K1b, K4a, K4b and K8 of every week
    are NOT RUN ("the export's backward ts step exceeds SKEW"). Its `k8` holds K8
    for the crew and per agent, smoke identities included: every `lease_expired` and every
    `dead` entry, counted against the recipient its peer's inbox names, else its actor, else
    the crew alone (`unattributed_lease_expired`, `unattributed_dead`), over agent-days. An
    agent-day is a UTC day on which the agent is the authenticated actor of any entry, a fault
    included; a UTC day the week start falls inside counts in both weeks. A breach is over 10
    expiries or 1 dead letter per agent-day, on the counts. A fault outside an agent-day still
    counts; with no agent-day it is NOT RUN ("no agent-days") with its counts. K8 needs the
    week held through its end, not its grace: otherwise NOT RUN ("the checkpoint note does not
    cover the window end"), and provisional until then. Its `traffic` is the A-128 panel's row
    (a), with no K number and no threshold: the sends K4a counts, by sender and destination (an
    inbox by its agent, a topic as written), most first, so a covered week's pairs add up to
    K4a's `n`. It is never NOT RUN; `covered` is false when the fold starts inside the week, and
    it is provisional until the fold reaches the week's end. Once an entry with no
    time is folded, every measure of both weeks is NOT RUN with the checker's step 1 reason and
    `step1_fail` names the key. The reason texts the checker shares are copied from QA's
    A-128 checker definitions (rev d3.2, sent on the bus; not held in this repo) and are the
    `pub const` reasons at the top of `src/week.rs` with the two formats in its `measure`.
    Names, counts and times only. Proof: the `k1_`,
    `k8_`, `k4a_`, `k4b_`, `traffic_`, `depth_`, `smoke_` and `what_cannot_be_measured_` tests in
    `src/index.rs` and `src/week.rs`, the tests in `src/factory.rs`, and
    `the_factory_view_has_exactly_the_fields_it_is_allowed_and_no_content`
    (`tests/metadata_only.rs`).

## Inputs
- Flags: `--bus` (URL), `--bus-id`, `--name`, `--identity` (a **file path**, never hex in
  argv), `--ledger-pk`, `--checkpoint-key`/`--witness-key` (repeatable, public pins),
  `--listen` (default `127.0.0.1:8088`), `--web`, `--web-ui`, `--expected` (default
  `/etc/plasma-core-console/expected-roster`), `--callers` (default
  `/etc/plasma-core-console/expected-callers`, same format as the roster), `--old-door` (default
  `/etc/plasma-core-console/old-door.json`). An unknown flag is refused (`an_unknown_flag_is_refused`).
- Expected roster: one name per line, `#` comments, re-read on every request. A missing file
  means "no roster" (`a_missing_file_is_unconfigured_not_empty`).
- `GET /api/ledger?from=&to=|limit=`: `to` is exclusive; at most 256 entries
  (`MAX_PAGE`), 64 when unbounded; `to` and `limit` together are refused.
- Old-door count: JSON `{as_of, window_s, callers: [{caller, calls, last}]}`, written by whoever
  runs the service, re-read on every request. Missing means "no count"; unreadable is reported
  in `old_door_error`. Neither is ever read as "quiet".
- `GET /api/overview[?smoke=1]`, `GET /api/security`, `GET /api/calls`, `GET /api/parallel-run`, `GET /api/factory`. `POST /api/verify`: a hex envelope in the body.
- `GET /api/live[?after=<ledger index>]`: the page names the last index it drew. `after` that
  is not a whole number is refused (400). One-way: nothing the page sends after its request
  is read as anything.

## Outputs
- JSON on `/api/pins`, `/api/health`, `/api/expected`, `/api/overview`, `/api/security`, `/api/calls`, `/api/parallel-run`, `/api/factory`, `/api/ledger`,
  `/api/registry?subject=`, `/api/verify`; the UI's files on `/` and `/ui/`. Field names are
  part of this contract: renaming one breaks the UI.
- Server-sent events on `/api/live` (`src/feed.rs`), three kinds, and a fourth from `src/http.rs`
  on a stream with nothing to say. `entry`: one ledger entry as the body-free view `/api/ledger`
  serves, **its event id the entry's ledger index**; a page that connects again with `after=` is
  sent every entry after that index, in order, each once. `reload` (`{next, why}`): the page's
  index is of no use (further behind than is kept, ahead of the ledger, no index named, or the
  ledger was read again), so the page fetches the views whole. `doubt` (`{text, ledger_changed}`):
  the ledger got shorter or was replaced; it has no id, goes to every open page at once, and a
  `reload` follows when a fold of the ledger as it is now has taken over. While the fold is
  behind, the only events sent are the doubt and `quiet`. `quiet` (`{}`): sent every 15 seconds to
  a stream that was sent nothing else; it has no id and moves no page's place. It keeps a quiet
  stream open and is the page's sign that the feed is alive: the page takes a feed that says
  nothing for 30 seconds as lost. Proof: the tests in `src/feed.rs`, the `t10_` and `t13_` feed
  tests in `src/index.rs`, and the stream tests in `src/http.rs`.
- At most 16 event streams at once (`MAX_STREAMS`); one more closes the oldest. A page that
  takes no bytes for 30 seconds while it is owed some is closed.
- Kept in memory only: the last 16384 entry views for the live feed (`KEPT_MAX`);
  volume rings of 1500 minutes, 48 hours and 60 days; top-N of 10;
  at most 1000 invented Security groups plus one overflow per kind, and one group per enrolled
  actor and outcome code, each with a 48-hour ring; 100 listed; at most 4096 call groups
  and 4096 open write intents.
- Side effects: bus reads, and on the bus's side a deny entry if a read is refused (promise 5).

## Errors
| error | cause | the caller should |
|---|---|---|
| 503 + `retryable: true` | bus warming, store unavailable, rate limited | ask again later |
| 403 `acl_denied` | this identity is not an auditor | report to the proxy owner; asking again will not help |
| 502 `transport` | the bus did not answer | check the bus; retried by the proxy itself |
| 400 `bad_request` | a malformed query (e.g. `limit=abc`, `to` with `limit`) | fix the query |
| 409 `bad_reply` / `protocol` | the bus's answer did not decode or verify: a failure on our side | retried by the proxy; report to the proxy owner (the bus owner if it persists) |
| 409 (any other code) | a refusal by the bus | read `detail`; report to the bus owner |
| 405 / 404 | wrong method / no such route or file | fix the request |
| 200 + `refresh_error` | the index could not be refreshed | the numbers are true of what was folded; show the error |

Status mapping: `src/api.rs:93` (untested as a table).

## Owner
quinn owns this module; gina is the backup (orchestrator module table, 11-12).
Anyone may propose a change over the bus; quinn merges. A change to `## Promises` needs a
reviewer other than the author (D70). Rolling it onto the cluster (`console/deploy/`) is an
R1 apply through the cluster approver pool, never by quinn alone.

## Not promised
- Any history older than the rings above; a restart refolds from entry 0.
- A live feed: the UI polls. Message bodies: the Reels body view waits on audited topics.
- That `/ui/` is built: without the Leptos build it answers 404 "no console/web-ui build here" (`src/main.rs:503`).
- Ordering of rows that tie in a top-N beyond what `top_talkers_are_a_total_order_with_their_counts` checks.

## How to test
`cargo test -p plasma-core-console`. Passing looks like `test result: ok` with 0 failed. The full
gate is `./ci.sh`, green only when it prints `ci: ok` exactly once.
