# A-135 hook chain: interface CONTRACT (cell 1)

Status: v5.2, FROZEN. v5.2 = v5.1 + the outcome word `dropped` (section 2) and the reserved `usage` report (section 2.1). v5.1 = v5 + reason code `round_mismatch` (cell 2) and the wording of `n` in section 2.1. v4 + cell 2 records on the role trait, `cell` and `result` refs, and measurement events, published for cells 2 and 3 to build against.
This is an interface contract, not a spec. The rules come from the frozen specs
(`docs/a119-contract.md`, `docs/policy-and-hooks.md`) and the A-107 amendments (§3.1, §5.4, §10).
Where this file and those disagree, they win and this file is wrong.

Scope: `send` to an inbox. Checks are built into the bus (A-107 §10.3); no Wasm hook is
loaded (`core/wit/hook.wit` stays a draft). Types live in `plasma-core-core::hooks`.

## 1. Before-hook

Runs after the envelope is authenticated and classified `Fresh`, and before the acceptance
point (`record_step`). An exact retry never re-runs it: the stored response is returned.

### 1.1 Input (`BeforeCtx`): metadata only, never the body

| Field | Type | Source |
|---|---|---|
| `op` | text | always `send` in v1 |
| `snd` | text | authenticated caller (not the claimed name) |
| `channel` | text | `inbox:<rcp>` |
| `kind` | Kind | header `kind` |
| `class` | text? | header `class` |
| `txn`, `step`, `seq` | 16 bytes, u64, u64 | header |
| `msg_id` | 32 bytes | envelope hash |
| `ask` | text? | header `refs["ask"]` |
| `deadline` | i64? | header `deadline` |
| `reply_to` | text? | header `refs["reply"]` (see O1) |
| `due` | i64? | header `refs["due"]`, unix seconds (see O2) |
| `work_type` | text? | header `refs["type"]`; values owned by cell 2: `build` \| `review` \| `approve` \| `changes` \| `qa_pass` \| `qa_fail` \| `merge_request` \| `merge_result` \| `apply_result` \| `ruling`; measurement: `break_glass`, `bypass` (no role check) |
| `commit` | text? | header `refs["commit"]`, else `refs["review"]`, else `refs["sha"]` (typed asks 3.3.5), 40 hex |
| `round` | u64? | header `refs["round"]` |
| `blen` | u64 | header |
| `now` | i64 | bus clock |
| `list_version` | u64 | version of the `inbox_acl` entry read (0 = none) |
| `frozen` | bool | bus freeze switch (§3) |

A check may also read state through `RoleView`, a read-only view the bus hands it: signed
role records for an ask, verdicts by (ask, commit), round count per item. A check never
writes. Cell 2 owns the `RoleView` contents; cell 1 owns the trait and the call site.

Cell 2 does not read verdicts back from ledger labels (a label can be dropped and holds
only part of a commit id). It keeps its own records, and the trait has three calls:

```
wants(ctx) -> keys                     // which records to read, at most 8
role_allowed(ctx, have) -> Verdict     // have = the stored bytes per key, or none
accepted(ctx, have) -> [(key, bytes)]  // the after step: records to write, at most 8
```

Records are put-once: a key is written one time and never changes. Key at most 128 bytes,
value at most 1024. The bus owns the store and the prefix; cell 2 owns the keys and bytes.
`wants` and the read happen only when the chain reaches check 3. `accepted` is called only
when `role_allowed` itself returned `Allow` (`Decision.role_ok`), so warn writes what
enforce would. The records are written after the acceptance point and before the message
can be picked up; a store error there fails the send, and the sender's retry of the same
message repairs it. `ask` is passed as sent; only the label is lower-cased.

Reserved `refs` keys (header limits: 8 entries, 128-byte values): `ask`, `reply`, `due`,
`type`, `commit`, `round`, `cell`, `result`, `how`, `n`, and from typed asks 3.3.5 `review`, `sha`. All optional on the wire; §1.3 says which a work message needs.

### 1.2 Output (`Verdict`)

```
Allow
Hold(reason)          // accepted and kept, not delivered (freeze only)
Deny(reason)          // refused, nothing stored
```

`reason` is one stable code from §4. It never carries sender text or content.

### 1.3 Checks, in this fixed order

1. `sender_valid`: `may_send(snd, channel, registry_view)`. Admins and the orchestrator are
   pinned and always pass. No `inbox_acl` entry for the channel = pass.
2. `work_typed`: a work message (`kind` = `request` or `handoff`) must carry `ask`,
   a deadline and `reply_to`. The deadline is header `deadline` on a request and `due` on
   a handoff; `due` is held to the header's range, `[ts + 300, ts + 604800]`. Other kinds pass.
3. `role_allowed` (cell 2): permissions for the ask, default deny, decided from `ask`,
   `work_type`, `commit`, `round` and `RoleView`.
4. `freeze`: when `frozen`, every send that passed 1 to 3 gets `Hold(bus_frozen)`.

Chain rule: a non-Allow from a check in `enforce` ends the chain. A non-Allow from a check
in `warn` is recorded as a flag and the chain CONTINUES, so every later check still runs
and counts in shadow.

Pinned senders (admins, orchestrator) skip `sender_valid` and `freeze` only. `work_typed`
and `role_allowed` apply to them too: a lead ruling is a signed record the check reads,
not a bypass.

### 1.4 Mode per check: `warn` (default) or `enforce`

Every check ships `warn`. `enforce` is set per check by a policy entry, on the lead's word.

| | warn | enforce |
|---|---|---|
| Deny | message is delivered; `would_deny` counter +1; after-record carries a flag | refused: error `acl_denied` (checks 1 and 3) or `bad_header` (check 2); the reason code is ALWAYS returned to the sender as the error detail; ledger `deny` entry, latched per (snd, channel, reason) per hour: the hour's first deny writes the entry, which carries the reason as its one label `flag-<reason code>` (as on a warn `send` entry; a reason that is not label-safe or does not fit is `flag-bad_ref`); later ones that hour are counted per minute, and each closed minute's flush writes one `deny` entry per key with repeats, labelled `flag-<reason code>`, `latched` and `rep-<that minute's count>` (a `deny` entry has no `count` or `peer` field under the ledger entry rules; the channel is in the latch key only). At most 1 + 60 entries per key per hour. The refusal is certain; the counts are best-effort (a counter store error loses the repeat's count, as with `denied`) |
| Hold | message is delivered; `would_hold` counter +1; a flag | message is stored and queued behind the freeze; sender gets the paused notice (§3) |

A check that cannot read its input (store error) fails closed in `enforce` and passes with
`flag = check_unavailable` in `warn`.

## 2. After-hook: the record written per message

The record is the ledger `send` entry the bus already writes, in the same store
transaction as the send itself (ledger entry, queue row, generation bump). No new entry
type and no new field: the additions ride in `outcome` and `labels`, so the console folds
it like any other ledger entry and needs no new read route. Idempotent: a retry of the same
`msg_id` writes nothing. No body, no sender text.

| Record field | Ledger `send` entry |
|---|---|
| message, sender, receiver | `msg`, `actor`, `peer` |
| chain position | `txn`, `step`, `seq` |
| size | `blen` |
| sent time | `ts` |
| outcome | `outcome`: `ok` (delivered) \| `held` |
| kind | label `k-<kind>` |
| ask id | label `ask-<refs.ask lower-cased>` (`A-135` is written `ask-a-135`), when present |
| work type, round | labels `type-<refs.type>`, `round-<n>`, when present |
| cell | label `cell-<refs.cell>` (1..n), when present; copied like the ask id |
| result | label `res-ok` or `res-fail` from `refs["result"]` on a `merge_result` or `apply_result`. Only `res-ok` counts as merged or live |
| commit id | label `c-<first 24 hex>` when the message names a commit (40 lower-case hex, else `flag-bad_ref`); cell 2 matches verdicts on it. Also labels `rv-<12 hex>` (review request) and `vd-<12 hex>` (verdict), as typed asks 3.3.5 writes them; no `commit-` label |
| deadline, reply, ownership | labels `dl-`, `re-`, `own-`, `until-`, `late`, as typed asks 3.3.5 writes them |
| flags | one label `flag-<reason code>` per warn check that would have acted, in check order |

Label names are those of typed asks 3.3.5 §5 (frozen); this contract adds only `ask-`,
`cell-`, `type-`, `res-`, `how-`, `n-`, `c-`, `round-` and `flag-`. Labels are at most 8 of at most 32 bytes (ledger limit).
A value that does not fit or is not `[a-z0-9._-]` is left out and `flag-bad_ref` is set.
Over 8, facts come before flags, in this fixed priority: `k`, `ask`, `dl`|`re`, `own`,
`until`|`late`, `cell`, `type`, `res`, `how`, `n`, `c`, `round`, `rv`|`vd`, then flags in check order. A flag
is never silent: the lowest fact gives way for it, and when the flags still do not all fit
the last label is `flag-more`; the counters carry the full count. A record with a `flag-` label and
outcome `ok` was let through in `warn`. `ack_due` is not stored: it is `ts + 1800` for a
work message.

A denied message has no record and no queue row: it lives only in the latched ledger
`deny` entry (§1.4) and in the error the sender got. The wake ring (A-107 §5.4) fires only
after the transaction commits and only for outcome `ok`.

Later states are their own ledger entries, each with its own `ts`, joined by `msg`:

| State | Entry |
|---|---|
| picked up | `deliver` (exists) |
| acked | `ack` (exists) |
| dead | `dead` (exists); the sender is alerted |
| released (thaw) | `send`, outcome `released`, same `msg` (see O3) |
| released (thaw) by the send itself | the same `released` entry. A held send that finds the bus thawed after its hold append releases itself; it may land behind a send accepted after the thaw (the one exception to the order rule of section 3) |
| dropped (thaw) | `send` by the bus, outcome `dropped`, `msg` = the held id: a hold-list entry whose stored envelope cannot be read is removed at thaw, never delivered (v5.2) |
| deferred | `nack`, outcome `deferred` (M4 fixes the detail; no new op) |
| stuck, read_unacked | the bus's own `notice` to the sender: a `send` entry with `ref` = the original `msg` and label `about-stuck` or `about-read_unacked` |

### 2.1 Measurement events (cell 3)

Content-free `fyi` messages; the console reads the labels only. Not work messages.

| Event | Sent by, to | refs | Labels |
|---|---|---|---|
| break-glass (a tmux nudge or other off-bus steering) | the orchestrator, to the steered agent's inbox, one per nudge | `type=break_glass`, `how=tmux`\|`other` | `type-break_glass`, `how-<how>`; the steered agent is the entry's `peer` |
| off-bus calls (memory or council calls that bypass the bus) | the agent's client, to its own inbox | `type=bypass`, `how=memory`\|`council`, `n=<count>` | `type-bypass`, `how-<how>`, `n-<count>`; `n` is the count since that client's last report, and the reader adds the reports up |
| token report (RESERVED, v5.2; cell 3 defines the sender and the values) | an agent's client, content-free | `type=usage` | `type-usage` and the label prefixes `m-`, `in-`, `out-`, `cr-`, `cw-`. Turns are left out so the entry fits 8 labels. `usage` is not a cell 2 work type and no other use of these prefixes is allowed |

## 3. Freeze and thaw

- Switch: one bus-held flag in the registry store (the §8.6 overlay style), set and cleared
  by an admin op. Not a signed registry entry.
- While frozen (`enforce`): a send is accepted, gets its normal `msg_id` response with
  `held: true`, and is queued in arrival order in `held:<rcp>`. The sender gets one
  `notice` per (snd, channel) per freeze with reason `bus_paused`. Pickup returns nothing new.
- Thaw: held mail moves to `inbox:<rcp>` in arrival order, each with a `released` record,
  before any send that arrives after the thaw is enqueued. Then one ring per recipient.
- Pinned senders (admins, orchestrator) are never held.
- The paused notice is the bus's own `notice` with label `about-paused` and `ref` = the held `msg`.

## 4. Reason codes (stable; add, never rename)

`not_a_valid_sender`, `untyped_work_no_ask`, `untyped_work_no_deadline`,
`untyped_work_no_reply_to`, `untyped_work_bad_deadline`, `bus_frozen`, `check_unavailable`,
`bad_ref`.

Reserved for cell 2 (`role_allowed`): `not_role_for_ask`, `no_role_record`,
`stale_commit_verdict`, `no_approve_for_commit`, `no_qa_pass_for_commit`,
`third_round_no_ruling`, `unknown_work_type`, `no_commit_id`, `round_mismatch`. Cell 2 counts rounds from the
records; `refs["round"]` is a claim, shown but never trusted.

Counters, per minute and per (code, snd): `would_deny`, `would_hold`, `denied`, `held`
(and the bus's `resign`). The snd key is written `id:<snd>`.

Name-clash invariant (replaces any refusal rule for name clashes). No
state keyed by a sender name can collide with another identity's or with an
unauthenticated source's, for three reasons that already hold: (1) ids are
`[a-z0-9][a-z0-9._-]{0,62}`, unique per bus and never reused after revocation (protocol
§1), so an id is the full identity; (2) a send whose `snd` does not own the signing kid is
refused before any counter is touched (`forged_sender`, protocol §7.4 step 4); (3) every
key under the hook and refusal counter codes has a prefix (`id:` here; `claimed:`,
`transport:`, `capped:`, `uncounted:`, optionally after `kid:`, for unauthenticated
failures), and an id never holds a `:`. The `call/*` codes are their own namespace: their
keys are bare, but no `call/` code is shared with a sender or source key, and the
closed-minute sweep partitions them off. No
request can reach a name-clash refusal, so none is specified. A change that breaks one of
the three reasons must restate this invariant; the test
`a_sender_key_never_equals_another_sources_key` fails if (3) breaks.

## 5. Decided points and one open one

- O1. Header `reply_to` is a message id and is forbidden on a request (Contract v1,
  frozen). "Reply-to" on a work message is therefore read from `refs["reply"]` (the
  identity or channel that takes the answer). No wire change. AGREED.
- O2. Header `deadline` is allowed only on `kind = request`. For `handoff` the deadline is
  read from `refs["due"]` (unix seconds), range-checked like the header field. AGREED.
- O3 (ruled: yes). `released` reuses the `send` entry type with a new outcome word, because adding
  an entry type would touch frozen Contract v1 vectors. If a new type is preferred later, only
  that row of §2 changes.
- Which ask is active in a turn is not a bus-hook matter: the bus sees one message at a
  time. It is read on the client side from the sidecar journal (`ask` of the in-flight
  items). Cell 3 owns that read.
