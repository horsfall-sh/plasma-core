# Console audit views

How the console answers "are the agents actually talking, and what did they
say". Written before the implementation, because the shape of it changed three
times while it was designed, and a reader should inherit the conclusion
rather than the sequence.

Status: the first two panels are built (see "Who is talking" below). Layout,
server-side aggregation and the body view are specified here and not yet
implemented. The body view additionally waits on the escrow and
audited-topics work; its spec governs, not this document.

Two new screens come ahead of everything else, after a burst of
authentication failures filled a view meant for traffic: failures belong on a
screen of their own, and the default wants statistics (top talkers and the
like). That is two requests, and they are specified below as two screens: **Overview** (the new
default, statistics only) and **Security** (where every denial goes). They
come before Flows and the detailed roster.

## What the operator is trying to do

Not admire a dashboard. The need is evidentiary: what the console shows must
prove that the agents are talking.
Everything here serves proof — that traffic happened, between whom, and
eventually what it said. A view that looks informative while hiding or
inventing traffic is worse than no view, so each panel below states what it
is allowed to infer.

## Overview (specified; the new default)

Statistics only. No entry rows, no table of messages — if a number here wants
explaining, it links to the screen that explains it. Everything is computed by
the server-side index, so the browser never receives the set.

What it shows:

- **Volume**: messages in the last hour and the last day.
- **Enrolment**: agents enrolled against agents expected.
- **Top talkers**, two lists: by sender, and by pair.
- **Waiting by recipient**: who has messages addressed to them and not yet
  collected. This is the panel that answers "is something stuck".
- **Last activity per agent**, newest first.
- **Denials**: one number, linking to Security. Not a list.

Four rules it must obey, each of which is a way of not lying:

**The window is anchored to now, not to the newest entry.** "Last hour" means
the trailing sixty minutes from the time of the request. Anchoring to the
newest entry instead would make a dead bus show a healthy hour forever, which
is exactly backwards: a silent bus must read zero, because silence is the
finding. The response carries the window's start and end and the newest
entry's timestamp, so "0 in the last hour, newest entry 3 days ago" is legible
as the single fact it is.

**Enrolled versus expected is reported in both directions.** Enrolled is
derived from the registry entries' enrolment labels; expected comes from the
roster file the deployment passes in. *Expected but never enrolled* is the
missing-agent case. *Enrolled but not expected* is a finding and must be shown
— an identity on the bus that nobody expected is the single most interesting
row the console can draw, and it is precisely the row a tidy filter would
eat. A workload that is not an agent on the bus may be excluded from the
expected roster by name; it is never excluded from what the ledger says is
enrolled.

**Top talkers are ranked under a total order**: count descending, then waiting
descending, then name. Without the final tiebreak two equal rows swap places
between requests and the operator watches a list shuffle itself. Each row
shows its count; a bare rank with no number is not evidence of anything.

**Every number states how it was built.** The same build receipt as every
other aggregate: entries folded, ledger size, chain-links held, entries
refused as unverified, entries the join could not attribute. A statistics
screen is the easiest place in the product to launder a bad count into a
confident headline, so this screen in particular carries its receipt.

Charts are welcome and are decoration. Small canvas-drawn volume and
top-talker charts are fine, but they render from the same JSON the panel
already shows as text, and the text is the source of truth. A chart that
fails to draw must never be the reason a number is missing. (Practical note:
no wasm toolchain is installed on the agent PVC today, so anything
Rust-on-canvas is testable only as native Rust until that is fixed; the
arithmetic therefore lives in the index, where it is unit-tested, and the
drawing layer stays thin enough to be obviously correct.)

## Security (specified)

Every `deny`, `deny_summary` and `security` entry belongs here, and every
other screen excludes them by default and says that it does. The burst that
prompted it came from one un-enrolled sidecar, since stopped, but the screen
is not for that one incident. It is for the next one.

Rows are grouped by **claimed subject** and **reason**, with a trend over the
same hourly buckets Overview uses.

**Sum `count` where there is one; never just count rows.** The protocol puts
`count` on exactly `deny_summary` and `checkpoint` entries, so the two denial
kinds differ and the arithmetic has to respect it: a `deny_summary` represents
its `count` refusals — one entry can stand for thirteen — while a plain `deny`
carries no count and is worth one. Counting rows alone would under-report by
whatever the bus happened to coalesce, and the error would grow precisely when
there is most to report. Counting `count` alone would skip every plain deny.
The total is the sum of the summaries' counts plus one per uncoalesced entry,
and the screen shows the two contributions separately rather than only their
sum, because "one noisy component" and "many one-off refusals" are different
findings that share a total.

**The claimed subject is text, and is labelled unverified.** The ledger does
record who a failed authentication claimed to be — `claimed`, key 17, which
the protocol permits only on `DenySummary` and `Security` entries whose actor
is unauthenticated, and bounds to the id charset. It is nonetheless a string
chosen by whoever failed to authenticate. So it renders as `claimed: x
(unverified)`, never as an identity, never linked to an agent's roster row,
and never summed into that agent's counters. An attacker who writes
`claimed: alice` must not be able to make the console accuse alice.

Two implementation consequences, both owed before this screen can be built:

- The verifier's entry view **drops `claimed` today**, which is the whole
  reason an earlier session reported the field as unrecorded. The view has to
  be widened to carry it.
- That view has **no serialized-key whitelist test**, unlike the proxy's own
  views in `tests/metadata_only.rs`. Widening a read-only surface that nothing
  guards is how a field leaks out next time, so the whitelist goes in with the
  same commit that adds the field — not after it.

**A denial is proof the gate ran.** The screen's framing matters: a non-zero
denial count is not by itself evidence of an attack, and most of this bus's
denials to date have been one of our own misconfigured components. Showing
them prominently is right; styling them as an alarm is not. Trend plus
grouping lets the operator tell a steady trickle of one component's
misconfiguration from something new, which is the actual question.

**A key id on a refusal is a claim too, except on `forged_sender`.** The bus
records, in one label, the first 14 bytes of the key id a refused request
named. On an unauthenticated failure the caller chose that value, and anyone
can send another agent's real key id under a bad signature, so it renders as
`key id claimed: x (unverified)` and is never joined to an identity. On a
`forged_sender` security entry the signature held under that key and only the
name was false, so there it renders as `signed by key x`. The proxy reads the
label in those two places only; a `kid-` label on any other entry is not the
bus's to give and is ignored. The bus records only the 8 most frequent key
ids a minute, so a group with no key id proves nothing, and the same refusal
with and without one are two groups: "this key" and "the rest".

The bus also marks a summary whose claimed names and key ids it did not keep:
`capped` when the minute already held its limit of counters, `uncounted` when
the store could not count the minute (protocol section 10.1). Such an entry
has no name because the name was dropped, not because none was sent, so the
proxy keeps it in a group of its own (`dropped`: `full` or `uncounted`) and
the page says "names not kept" with the reason beside the actor. The two
reasons stay apart because they send the reader to different places: a full
minute to whoever is flooding, an uncounted one to the store. The mark is
read on a `deny_summary` only. This is not the proxy's own `capped`, which
says the Security screen ran out of groups.

## Calls (specified; A-119)

A `call` entry records one call to a service through the bus (the A-119
contract, section 8). The operator's questions are: who calls what, what was
refused and by which rule, and is any write hanging.

- **The caller is `actor`**: who the bus authenticated. Nothing on this
  screen comes from what a caller said about itself.
- **Counts add `count`, never rows.** The bus writes one entry a minute for
  repeated successful reads and for identical refusals past the tenth
  (`fold-60`), so one row can stand for hundreds of calls.
- **Four outcomes, kept apart**: answered; refused by the bus (the service
  never saw it); refused by the service, or failed (the service or the bus's
  store gave an error: `svc_refused`, `svc_error`, `store_warming`,
  `store_unavailable`); no answer in time. A timeout on a write, destroy or
  admin call reads "nobody knows whether it happened", because nobody does.
  The total is read from the outcome, never from the status, because `st-400`
  can be the bus's refusal or the service's (architect, contract 7.1 and 7.2).
  "Refused by the bus" is a closed list of the bus's own codes (`bad_cbor`,
  `bad_header`, `bad_path`, `scope_mismatch`, `key_retired`, `acl_denied`,
  `policy_denied`, `tool_not_listed`, `unknown_service`, `body_too_large`,
  `rate_limited`). Any other code is counted on a fifth line, **outcome not
  understood**, and never under the four: a code a newer bus adds must not
  read as "the service never saw these".
- **A write is two entries joined by `ref`**: an intent before the service is
  called, a done after. An intent with no done after 90 seconds is **stuck**.
  The screen cannot say whether the service holds the record; only the
  service's audit can. A done with no intent should never happen and is
  counted where the operator can see it.
- **No body, no argument.** The path, the class, the rule and the outcome are
  the whole of it. The record key label is not shown in the groups.

Bounds: 4096 groups of (caller, path, outcome, rule). Past that, further
paths are counted per caller under `(more paths)` and the screen says so; the
totals stay exact. 4096 open intents; past that, `open_dropped` is shown and
"stuck" may be short. Known weakness: the group cap is shared, so one enrolled
caller that walks many distinct paths can push later callers' paths into
`(more paths)`. Their totals and their per-caller row are unaffected.

## Parallel run (specified; A-119)

While a service is reachable both at its own address (the old door) and
through the bus (the new door), callers are moved one at a time. The operator
needs to know, per caller, whether it is clean on the new door and silent on
the old, before the old door is closed.

- **The run window** (`--run-window-s`, a week unless stated) is the longest
  any expected caller goes between two runs. One known caller is a weekly job.
  Callers and the old-door count are both judged against it.
- **New door: from the ledger.** A caller is `clean` when it has succeeded
  inside the run window and nothing has gone wrong for it in that minute or
  since, and it has no stuck write. A success older than the window is
  `stale`: the caller has not run lately, so nothing says it still works. A
  folded entry is stamped with the end of its minute, so inside one minute the
  ledger does not say which came last; the view takes the cautious reading.
  `not_seen` is absence, neither failing nor clean. The row also counts the
  writes that finished ok. That number is shown and does not block: a caller
  whose reads pass and whose writes were never tried has not shown it can
  write.
- **Old door: not from the ledger.** The bus cannot see the old door. The
  count is a file supplied by whoever runs the service (`--old-door`): when it
  was taken (`as_of`), the seconds it covers (`window_s`), what it counts
  (`unit`: `calls`, or `connections` when it is taken at the network) and a
  number per caller. Three optional fields let the count say what it missed:
  `lines_not_understood` (lines of its source it could not read: the numbers
  are then a lower bound, and that blocks), `unseen_paths` (ways to the old
  service the count cannot see: each one blocks, because nothing counted on a
  way nobody watches is not nobody calling) and `limits` (its author's own
  caveats, shown as written, judged by nobody). A caller may have one line
  per kind of client (a per-line `unit` in the counter's words, such as `cli`
  or `script`): the page adds a caller's lines up and shows the kinds beside
  the sum. No file is "no count", never "quiet". A file that cannot be read
  is an error on screen, and so is a file with a field this build does not
  know: a misspelled `unseen_paths` must not read as "no way in goes unseen".
  The same holds for an empty entry in `unseen_paths` or `limits`, for more
  than 16 entries or an entry over 256 bytes (they go to the page whole), and
  for a `calls_total` that is missing or is not the sum of its callers (the
  sum is the one number the close depends on, so the file must be able to
  check itself, and lines that add up past the largest count are refused
  rather than wrapped). A caller line with no name, with a name or `unit`
  over 64 bytes, with a `unit` that is empty, holds a comma or starts or ends
  with a space (the page lists one caller's units with commas, and "cli "
  beside "cli" would be listed as two), or with a `last` after `as_of` is a
  bad file too. The reason for a bad file is shown on the page as plain text.
  `window_asked_s`,
  `source`, `status_classes` and `not_a_call` are accepted and not judged. The old door knows a token or an address,
  not a bus identity, so a name in the file that matches no caller is expected
  and is shown as it is. Quiet is judged on the sum, which needs no match.
- **Expected callers: a list** (`--callers`), agents and everything else that
  calls: scheduled jobs, session hooks, the operator's own machine. A name is
  a bus identity by the protocol's rule (lower case, digits, `.`, `_`, `-`);
  any other line is counted as unread and blocks. A caller of the NEW door
  that is not on the list is flagged and blocks. A name only the old door
  knows is never "not on the list": it is shown as "old door only" and only
  its count is judged.
- **`ready_to_close` fails closed.** It is true only when all of these hold;
  each one that does not is listed as a reason.
  - There is a list, it names somebody, and every line of it could be read.
  - Every expected caller is clean (a success inside the run window and not
    dated after now, no trouble since), and nobody unlisted called the new door.
  - There is an old-door count. It is not dated in the future, is no older
    than one hour, covers at least the run window, and counts nothing.
  - The ledger was read to its end just now: the refresh did not fail and
    no entry is still unread (a console restarted against a long ledger
    catches up over several requests, and says not ready until it has).
  - The reader doubts nothing in the ledger: the chain verified, no entry
    failed to verify, and no entry is of a kind this build cannot read.
  - The view dropped no announced write, met no call entry it could not
    read in full, and saw no write finished under another caller's name or
    finished with no announcement.
- **The screen closes nothing.** It lists facts. Closing the old door is the
  operator's decision.

## Who is talking (built)

One row per pair of identities: sent, collected, acked, still waiting, last
activity.

The load-bearing constraint: **only a send event names both ends.** Deliver,
ack, nack, dead and lease-expired each write the receiving agent as both
`actor` and `peer`, where `peer` is that agent's own inbox channel; the
sender appears nowhere. Measured across 46 of 46 live lifecycle entries. So
later events are joined back to their send by message id, and that is the only
honest attribution available — there is no txn or seq on a delivery. Anything
the join cannot attribute is counted and shown as unattributed, never dropped.

Noise filtering is defined over the whole entry, never over a name. The smoke
identity had performed every real agent's enrolment, so a per-identity filter
would have erased eight real enrolments — the very evidence being asked for.
An entry is hidden only when every identity it names is smoke, and a
checkpoint is never hidden, because those anchor the chain.

A filter must never hide something the bus really has. A workload that is
not an agent on the bus may be excluded from the *expected* roster by name; it
is **not** excluded from the roster derived from the
ledger. A console that hid a genuinely enrolled identity would be lying about
the bus. If it appears there, that is a finding, not a display bug.

## Ack ticks on the send row (specified)

In the Ledger tab a message's life is five or more rows: the send, then a
deliver for every lease, then an ack, a nack, a lease expiry or a dead. The
reader wants one answer per message: did it get there? So each verified
`send` row shows ticks for its own message, and the rows that the ticks
summarise fold away beneath it.

The ticks, read from the entries in the window and joined by message id
(the same join as Who is talking, for the same reason):

- `✓✓ acked`: a verified `ack` for the message.
- `✗ dead`: a verified `dead`. If a message has both an ack and a dead, both
  ticks are shown, because that is a finding and not something to resolve here.
- `✓ collected`: delivered, but neither acked nor dead.
- `not collected in this window`: no delivery in the window. This is not the
  same as never delivered. The window may end before the delivery.
- Beside the tick: `redelivered ×N`, where N counts the deliveries after the
  first, and `nack ×N` or `lease expired ×N` when those happened. The tooltip
  lists every folded entry by index, event and local time.

A lifecycle entry (deliver, ack, nack, lease_expired, dead) folds into its
send row only when all three hold:

1. it verified in this browser, and its chain link did not fail;
2. its send is a row in this window, so the ticks have something to sit on;
3. the "fold acks into their send" box is checked. It is on by default.

Anything else keeps its own row. A red entry never folds, because folding
would hide a failure. A lifecycle entry whose send is outside the window
keeps its row, because otherwise it would vanish. The number of folded
entries is printed under the table, the same way as the smoke test's hidden
traffic, so a fold can always be undone and is never silent.

## Layout (specified)

In this order:

1. **Overview** — the new default tab. Statistics only, no entry rows.
2. **Security** — every denial, grouped. Nothing else shows denials by default.
3. **Flows** — pick an agent, see each peer with counts, last activity and
   waiting. Individual messages are a drill-down, not the default view.
4. **Detailed roster** — one row per agent with sent, received, waiting, last
   seen (local time, with the recorded UTC in the tooltip) and transaction count.
   Paginated and searchable.
5. Transactions paginate. Subjects is unchanged for now.

The reordering is not cosmetic. A reader who opens the console to see whether
agents are talking must not get a wall of authentication failures from one
misconfigured sidecar. The ordering above means the first thing on screen is
the summary, and failures live on a screen whose whole subject is failures.

## Scale (specified)

The design target is hundreds of thousands of agents. Today the page fetches the ledger and aggregates in JavaScript,
which is correct for a hundred entries and wrong at any real size.

Rule: **aggregate server-side; the browser never receives the set.** The
proxy serves already-aggregated, paginated, searchable, sorted rows from an
index it maintains as it tails the ledger — per-agent counters for sent,
received, waiting, transaction count and last seen. A full scan is then paid
once per process rather than once per request, and per-agent counters for
even hundreds of thousands of agents are tens of megabytes.

The index keys on **message id**, not on the peer field, for the reason given
above: received and waiting can only be derived by joining deliveries back to
their sends.

Known limit, deliberately not solved here: on restart the index is rebuilt,
and at that scale the rebuild is the cost rather than the serving. The fix is
a persisted index or an aggregate read op on the bus, which is bus-core work
and not something the console should invent. The in-process index goes behind
a seam so it can be swapped for either without touching the views.

## Aggregation moves the trust boundary, and must not weaken it

Worth stating plainly, because it crosses this crate's stated purpose. The
proxy's own description reads: it "serves the browser raw signed ledger
entries and the checkpoint note so that verification happens client-side
under pinned keys". Today it means that literally — `/api/ledger` hands over
hex COSE_Sign1 entries and the proxy decodes nothing at all. An aggregated
row cannot be verified that way: a count is not a signed entry.

So aggregation is allowed only on these terms:

- **The proxy verifies what it counts.** It folds an entry into the index
  only after that entry verifies, using `plasma-core-console-verify` natively —
  the same crate the browser runs as wasm, which is already built as an rlib
  as well as a cdylib for exactly this kind of reuse. One verifier, not a
  second implementation that could drift from it.
- **The raw endpoint stays exactly as it is.** Client-side verification under
  pinned keys remains available for any entry or range, and the drill-down
  from an aggregate row lands on real entries. The aggregate is the scale
  path; the raw entries remain the integrity path.
- **Every aggregate response says how it was built**: how many entries are
  indexed, the ledger size at that moment, whether the chain links held, and
  the count of entries that failed verification. That count is rendered, not
  swallowed — if it is ever non-zero the view must say so rather than quietly
  serve counts derived from entries that did not verify. A row is a claim by
  the proxy, and the response carries what is needed to go check it.

**A kind this build does not know is counted, not guessed at** (A-119 contract
8.4). The protocol will gain entry kinds, and a console built before one of
them must keep working: one refused entry would break the chain verdict for
everything after it, on a ledger that is in fact sound. So the verifier checks
such an entry's signature and its place in the chain, shows it as `unknown`
with its time, and reads none of its other fields, because their meaning is
not known here. The index counts it in the receipt (`unknown`) and derives no
row from it. Two limits are kept: the signature is checked before anything
else, and an entry of a kind this build does know that breaks a field rule is
still an error, never an `unknown`. This answers open question O20 for
readers; writers stay strict.

## What the index holds

Folded in ledger order, from entry zero, incrementally: each aggregate
request first pulls only the entries after the last one indexed, in pages of
the protocol's own page limit, so a restart re-reads the ledger once rather
than once per request.

- **Per identity**: sent, addressed, delivered, acked, waiting, transaction
  count, first and last activity. Bounded by the number of identities.
- **Per pair**: the same counters, which is what Flows renders.
- **Per message id**: its pair, when it was sent, and its state. This is what
  makes delivered and waiting derivable at all, since a delivery names only
  the receiver — and it is also the drill-down's rows.
- **Per hour and per day bucket**: message counts, keyed by the entry's
  recorded timestamp, kept as a bounded ring — the last 48 hourly buckets and
  the last 60 daily ones, which is all Overview's windows can ask for. Bounded
  by time, not by traffic, so this part does not grow at all.
  *As built:* a third ring of per-minute buckets (the last 1500 minutes).
  Hourly buckets cannot answer "the trailing sixty minutes from now". They
  would make "last hour" jump at each hour boundary, so the trailing windows
  are summed from minutes and are exact to the minute. A window's `to` is the
  request time and its `from` is the start of the minute it reaches back into,
  so it covers up to 59 seconds more than its name says, never less. The volume and the rankings leave the smoke
  test's traffic out by default (`?smoke=1` includes it), and the volume says
  how many sends it left out (`smoke_left_out`). A denial updates the denial counters, never volume, rankings or an identity's last activity. It does move the
  newest-entry timestamp, which is about the ledger, not about any agent.
- **Per denial group**: `(claimed, reason)` to a count and a last-seen, with
  the claimed subject interned like any other string but never joined to the
  identity table. Keeping it out of that table is what stops an attacker's
  chosen string from ever being resolved into one of our agents.

The per-message map is the part that grows with traffic rather than with the
roster, at roughly tens of bytes per message. That is the same order as the
counters and acceptable for now, and it is the concrete reason the seam
exists: a persisted index or a bus-side aggregate replaces it. What the index
must never do is drop a message record silently and then keep serving a
`waiting` count derived from the ones it still has — if records are ever
windowed, the window has to appear in the response.

## Reels (specified)

The operator needs to **see the agent conversations** in order to analyse
them and improve how the agents work. This supersedes two points of the body view below:

- A separate spec defines **auditor sealing of every message**, inbox mail
  included, with the auditor private key held only in the console proxy's
  Secret (minted by the cluster administrator). "Inbox messages are never decryptable" no longer
  holds for mail sealed under that spec.
- Mail sent **before** that spec has no auditor wrap and never will. It is
  shown as **sealed: sent before auditing**, metadata only. The page says it
  will not open, because "sealed before audit" alone would suggest it might.

That spec still governs the wire format and the decrypt path, and this
document still does not guess at either. Reels is therefore built in two
steps:

1. **Fixtures first.** The proxy reads a JSON file of message records named by
   `--reels-fixture`. A record is the shape the decrypt path will produce,
   not a wire format: `msg_id`, `txn`, `step`, `from`, `to`, `kind`, `at`
   (unix seconds) and `body`, which is a string when the message opened and
   absent when it is sealed. No key is involved.
2. **Decrypt path**, once that spec is frozen: the same records, built
   by the proxy from the bus with the auditor key. The page does not change.

What the screen shows, and what it may infer:

- **Conversations are transactions.** Each one lists its messages in time
  order (then step), sender to recipient, with times in the operator's
  configured time zone. A transaction is placed by its first message.
- **Filters choose conversations, and the window trims them.** Agent (as
  sender or recipient) and ask id select whole transactions, because the point
  is the conversation, not a matching line. The time window keeps only
  messages inside it, and drops a transaction left empty.
- **The ask filter reads opened bodies only.** `A-501` matches as a whole id,
  never inside `A-5012`. A `-` counts as part of a word, so `A-501-fix` does
  not match `A-501` either: a suffixed id is taken to be a different id. A sealed message cannot match, and the page says how
  many sealed messages the filter could not read, so "no match" is never
  claimed over mail the console cannot see.
- **Bodies are untrusted text** (see "A body is untrusted input" below):
  rendered with `textContent` in a fenced block, never as HTML or markdown,
  never logged by the proxy.
- **Export** is of what is on screen: JSON, or CSV with every cell that a
  spreadsheet would read as a formula (`=`, `+`, `-`, `@`, tab, carriage
  return) prefixed with `'`. It is built in the browser from the answer; there
  is no second route that returns bodies.
- **Scale.** At most 200 transactions per answer, newest first, and the
  answer says when more matched.
- **Fail closed.** A fixture that does not parse, or repeats a `msg_id`, is an
  error on the page, never a partial reel.

## Body view (specified; partly superseded by Reels above)

The operator wants to read message bodies as the auditor. Auditing is reached
**through topics**, and point-to-point inbox messages stay secret:

- **Inbox messages are never decryptable by the console.** They render as
  "private (inbox): not auditable" — a property of the design, not a failure,
  and explicitly not phrased as "sealed before escrow", which would suggest
  that a later escrow will open them. It will not.
- **Audited topics** are created by an owner identity and bound to an auditor
  key; every message on such a topic is also sealed to that key and marked
  audited. The bus side builds this; its spec governs the wire format and the
  decrypt path, and this document must not guess at it.
- The body view reads **audited-topic messages only**, with the auditor
  private key held server-side in the proxy's Secret. The browser never holds
  a key, and no key material is ever logged or rendered.
- The route is **GET-only and its own route**, so a gate can be added later
  without a redesign.
- A body renders as **text, never HTML**.
- Message ids travel in the path, never in a query string, because GET URLs
  reach access logs and history. A decrypted body is never logged.

### Gating is a deployment decision

Whether the body view sits behind a sign-in is decided by whoever deploys the
console, and recorded there as an accepted risk if it does not. The design
keeps the choice open: the route is GET-only and its own route, the body view
reads audited topics only, and a gate can be put in front of it without a
redesign.

### A body is untrusted input

A message body is content an agent wrote. It can carry instructions aimed at
whoever — or whatever — reads it. It is rendered fenced as untrusted text, it
is never executed, and it is never treated as an instruction by an agent
summarising it. This is a property of the feature, not a reason to avoid it.

## Topics in Flows (specified; one measurement owed first)

When topics land, Flows gains an agent's publishes and subscriptions per
topic, with an audited badge.

**Unmeasured, and load-bearing:** whether a topic publish records the topic
anywhere in the ledger entry, or only in `peer`. The current `own_channel`
denies `Sub` ("subscriptions land in M5") and `Queue`, so the shape of a
topic entry is not yet established. Measure it before designing the view; do
not infer it from the inbox case.
