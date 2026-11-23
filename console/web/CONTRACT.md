# CONTRACT: console UI (`console/web`)

The page people read at `/`. It is plain JavaScript (`app.js`), served by the console proxy,
with a browser build of the bus's own verifier (`verify.wasm`, from `../plasma-core-console-verify`).
It shows what the proxy counted, and it checks signatures itself rather than trusting the proxy.
Why each rule exists: `docs/design/console-audit-views.md`.

## Promises
1. It only reads. It calls the proxy's GET routes and `POST /api/verify`, and no others.
   Proof: `app.js` `api()` callers (untested).
2. "Verified" on screen means `verify.wasm` checked it in this browser against the pins.
   The verifier reports metadata only, never a body. Proof:
   `the_browser_verifier_reports_only_metadata` (proxy tests, `tests/metadata_only.rs:268`);
   red canaries: `canary_entry_broken_prev_reads_red`,
   `a_flipped_byte_fails_the_signature_and_does_not_guess_the_link`
   (`../plasma-core-console-verify/tests/canary.rs`).
3. Overview is the default tab and shows the receipt (folded, size, chain, behind, refused)
   before any number, and shows `refresh_error` when there is one. Proof: `app.js:945`
   `overviewReceipt`, `app.js:1044` `renderOverview` (untested).
4. The smoke test's traffic is hidden by default; the "include the smoke test's traffic" box
   asks the proxy for `?smoke=1`. Proof: `app.js:937`, `app.js:1322` (untested).
5. Times are shown in US Eastern, with EST or EDT printed, from the browser's time-zone data.
   Proof: `app.js:62-88` (untested).
6. `worker-1` is left out of the *expected* roster only, never out of what is enrolled.
   Proof: `OFF_ROSTER`, `app.js:31` (untested); the proxy's
   `the_workload_is_not_expected_but_is_never_hidden_if_it_enrols`.
7. Denials appear only under Denials, never as traffic. Proof: the proxy's
   `denials_sum_the_summary_count_and_never_look_like_activity`; the page draws its numbers (untested).
8. The Security tab prints a claimed name only as `claimed: x (unverified)`, as text beside the
   authenticated actor, and never looks it up in the roster or the registry. It shows the folded
   and one-each counts beside the total, and says so when the groups hit their cap (the proxy's `groups_capped`, never the listed rows; not the bus's mark `capped`, which is the next sentence). A group whose claimed names and key ids the bus dropped (`dropped`: the minute was full, or the store could not count it) says so beside the actor, so it never reads as callers who named nobody. Proof:
   `droppedText`, tested in `test/calls.mjs`; the proxy's
   `refusals_whose_names_the_bus_dropped_are_a_group_of_their_own`;
   `actorCell` and `renderSecurity`, `app.js:1178` and `app.js:1187` (untested); the proxy's
   `security_groups_sum_counts_and_keep_a_claim_apart_from_the_identity`.
9. In the Ledger tab each verified send row shows its message's ticks (acked, dead,
   collected, or not collected in this window). A lifecycle entry folds into that row only if
   it verified, its chain link did not fail, and its send is a row in the same window. The
   number folded is printed under the table, and unchecking "fold acks into their send" shows
   every row again. A red entry never folds. Proof: `lifecycles` and `renderLedger`
   (`console/web/test/lifecycles.mjs`, run with `node`; not yet in `ci.sh`).
10. A signed entry of a kind this build does not know is not an error. Its signature and its
   chain link are checked like any other, it shows in the Ledger tab as `unknown` with only its
   time, and the receipt counts it (`unknown`). No count on any screen is derived from it. A
   broken entry of a kind this build does know is still red. Proof:
   `an_unknown_kind_reads_as_its_place_in_the_chain`,
   `a_broken_entry_of_a_known_kind_never_passes_as_unknown` (protocol crate, `ledger.rs`),
   `an_unknown_kind_verifies_and_keeps_the_chain` (`../plasma-core-console-verify/tests/unknown_kind.rs`),
   `an_entry_of_an_unknown_kind_is_counted_and_makes_no_row` (proxy, `index.rs`).
11. The Spaces tab shows only what the ledger's space entries say: who made each version and
   when, never what a space holds. A memory shows a newest version only when its chain is whole
   and every version is held; a fault is named with its entries, and entries past the console's
   cap are said, never dropped silently. A memory's history is in chain order only when the
   chain is whole, else in ledger order, and says which. A space made before the folded range
   reads "unknown", and a group whose members were not folded says so. An answer that comes
   back after the pick changed is dropped. Whether a space has an owner now, whether the console
   may read it and its bytes read "not checked yet". Proof: `test/spaces.mjs` (run with `node`;
   not yet in `ci.sh`) and the proxy's `spaces.rs` tests.
12. The Factory tab shows QA's K1, K4 and K8 with the thresholds the proxy sends, never
   its own. A number above one is red; a quiet day says "no mail". Mail never collected is said
   beside K1, every count in `excluded` is said, and depth slots after the last ledger entry
   are said as NOT RUN. While the proxy sends any doubt about the ledger, the whole tab is
   NOT RUN and draws no number. Below the days, the weekly report (A-128 d3.1) for the week
   before and the current one, each named by its start and exclusive end (Sunday 21:00 UTC),
   under the label the proxy sends ("panel view, not the A-128 report") and step 1 FAIL when
   sent. Per recipient and for the crew: K1 and K1b; then K4a, K4b, K8 per agent and the
   traffic per pair. A NOT RUN shows the proxy's reason verbatim, a provisional measure says
   so, and traffic says when the fold starts inside its week. Minutes are seconds / 60 to
   2 places, half up, in integers, for display only; red is only the proxy's `breach`, and
   shares and per-agent-day rates are printed as the proxy wrote them. Proof: the same
   `test/factory.mjs` and the proxy's `week.rs` tests.

## Inputs
- The proxy's JSON (field names in `../plasma-core-console/CONTRACT.md`). A field rename there
  breaks this page.
- `verify.wasm`, fetched at `app.js:131`.
- Or, for a static export, `window.PLASMA_CORE_EXPORT` in place of the network; same code path.
- A refresh every 5 seconds while the tab is open (`app.js:1276`).

## Outputs
- Thirteen rendered tabs (`index.html:17-29`): Overview (the default), Security, Calls, Parallel
  run, Spaces, Factory, Who is talking, Ledger, Transactions, Roster, Subject, Is this real?, What this
  shows.
- No writes, no cookies, no stored state beyond the open page.

## Errors
| what the page shows | cause | the reader should |
|---|---|---|
| the receipt says `behind` > 0 | the proxy is still catching up | wait; the number grows |
| `refresh_error` text | the proxy could not refresh | trust only what was folded; tell quinn |
| a red verify result | an entry or note failed in the browser | report it: it is a finding |
| the proxy's error code and detail | a route failed (see the proxy contract) | act on the code |

## Owner
quinn owns this module; mallory is the backup (orchestrator module table, 11-12).
Anyone may propose a change over the bus; quinn merges. A change to `## Promises` needs a
reviewer other than the author (D70). The served copy changes only with a new console image,
rolled through the cluster approver pool. The Leptos UI's supply-chain policy is rachel's.

## Not promised
- The Leptos reader (`../plasma-core-console-ui`, served at `/ui/`): not built or served today.
- Flows and a roster that scales: queued, not built.
- Message bodies: not built; waits on rachel's audited topics. Inbox stays
  "private (inbox): not auditable" by design.
- A JavaScript test run in `ci.sh`: none yet. Promises 1 and 3-8 are checked by eye on the
  live page; promise 9's join has `test/lifecycles.mjs`, promise 11's wording `test/spaces.mjs`.

## How to test
On an agent pod, first set `TMPDIR` and `CARGO_TARGET_DIR` under `$HOME` (never `/scratch`).
Then `cargo test -p plasma-core-console -p plasma-core-console-verify` (`test result: ok`, 0 failed). Then
`console/run-local.sh` and open `http://127.0.0.1:8099/`: Overview is first, the receipt reads
`chain_ok`, times end in EST or EDT. The full gate is `./ci.sh`: `ci: ok` exactly once.
