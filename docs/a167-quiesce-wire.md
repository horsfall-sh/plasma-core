# Quiesce server op: wire format v1 (A-167, order 09a98cb96a55)

Status: PROPOSED. Policy: `core/plasma-core-core/src/quiesce.rs`.

Ops `quiesce` and `unquiesce`: ordinary signed requests (`POST /v1/<op>`), int-keyed CBOR maps;
`args` hold exactly the listed keys.

| op | args | ok answer |
|---|---|---|
| `quiesce` | `{1: slot tstr "blue"/"green", 2: session bstr 16, 3: until uint}` | `{1: until int (granted, clamped), 2: start int, 3: started bool, 4: drain_ms uint}` |
| `unquiesce` | `{1: slot tstr, 2: session bstr 16}` | `{1: released bool}` (idempotent) |

Either backend may serve the call (shared store); `slot` names the slot to hold.

**Who:** deployment config `switchers` (comma list of ids, like `auditors`). Empty admits nobody.
The session is bound to the caller's signing key and to one slot.

**Driver:** random session id per swap; `until` = now+30; wait `drain_ms` after the first ok;
re-assert the same session every 10 s; unquiesce when done; use the returned `until`.

**Gate:** while a slot has a row in force, that slot's backend answers every op except `info`,
`quiesce`, `unquiesce` with `store_unavailable` "quiesced", retry_after 1, HTTP 503. The refusal
comes before authentication: nothing is written. `/v1/info` shows `quiesced`, `quiesce_until`.
A slotted backend on an armed store also shows `fence_slot`, `fence_epoch` (the active slot and
epoch). Both are absent when unarmed, or when the store refuses the read (a token without
`fence:read` and `sqlite_schema:read`).

| code | detail | HTTP |
|---|---|---|
| `bad_request` | quiesce: until is not after now | 200 |
| `acl_denied` | quiesce: not a switch identity | 200 |
| `acl_denied` | quiesce: session ended | 200 |
| `acl_denied` | quiesce: session is bound to another slot | 200 |
| `rate_limited` | quiesce: session cap per 10 min | 429 |
| `rate_limited` | quiesce: quiesced-time budget per 10 min | 429 |
| `conflict` | quiesce: another session holds the slot | 200 |
| `conflict` | quiesce: this key has a live session | 200 |
| `not_found` | unquiesce: no such session for this key | 200 |
| `store_unavailable` | quiesce: slot row does not match its slot | 503 |
| `bad_header` | (argument name) | 200 |

**Switch ops on a held slot.** No counter, nonce, repair or ledger write happens unless the
request is signed by a configured switcher, its signed op matches the path, it is inside the time
window and its nonce is new. The registry view is read and not reconciled. Anything else is
answered and forgotten (replays included). A switcher's accepted request then writes its nonce,
the slot row and journal, and on success the request and one ledger entry.

**Limits.** A process whose slot is not configured refuses `quiesce` (`store_unavailable`
"quiesce: this process has no slot"); `unquiesce` still runs. A session lasts at most 120 s,
quiesced time is capped at 180 s and sessions at 4 per 10 min per key: past these the grant lapses
even while the driver is still flipping back, and rehearsals count against the same caps. The gate
is read when a request starts: a request already past it, such as a `call` forward (up to 30 s),
can still write after `drain_ms`. The gate compares against the process clock, not the journal's
`high_water`.

The quiesce refusals carry no `retry_after`. A client treats any non-ok `quiesce` as "not quiesced"
and does not proceed.

**Records** (server-side canonical CBOR; row and journal written atomically):
slot row, one per slot: `{1: session bstr16, 2: start, 3: until, 4: key bstr32, 5: slot tstr}`;
journal, one per caller key: `{1: high_water, 2: [ {1: session bstr16, 2: start, 3: end,
4: closed bool, 5: slot tstr} ]}`.

**Ledger.** Every successful `quiesce` (each renewal included) and `unquiesce` is one entry:
`ev` `failover`, `actor` the caller, `outcome` `ok`, `ref` the SHA-256 of the signed request
(kept in the request store), `labels` in this order: `quiesce` or `unquiesce`, `slot-<slot>`,
the session id (32 hex), `until-<unix s>` (the granted end; for `unquiesce`, the time of the
release). If the entry cannot be written the op answers the store error although the slot row
changed: the driver treats that as a failure and flips back; the grant lapses within 30 s.

## Advance (store fence hand-over)

Op `advance`, args `{1: slot tstr (takes over), 2: epoch uint (fence epoch the signer read)}`,
switchers only, answered on a held slot. The serving process appends one ledger entry (`ev`
`failover`, labels `advance`, `slot-<to>`, `epoch-<epoch+1>`) and advances the fence in the same
transaction, advance last. Result `{1: epoch+1}`. A stale epoch or an already active target is
`store_unavailable` with nothing appended; its own slot is `conflict`. No session is required,
because a flip back is asked of the new slot, which is not quiesced.

## Info read: public trust values (ee293b40a74b)

`/v1/info` (GET JSON, POST CBOR) adds, each OMITTED when unknown: `ledger_key_fp`,
`checkpoint_key_fp`, `witness_key_fps` (sorted list), `admin_fps` (sorted list),
`admin_threshold` (uint), `admins_seq` (uint, entries in the `admins` chain), `admins_head`
(hex). Fingerprint = lowercase hex SHA-256 of the raw 32-byte Ed25519 public key. Checkpoint and
witness values are the public keys this process loaded from its config.

The driver is a one-shot Job; it renews the 30 s grant while it runs. On any failure after
`quiesce` it flips back: route to the old slot, stop the new one, and **only once the new slot is
confirmed stopped** `unquiesce` the old one. If the new slot cannot be stopped, the old slot stays
quiesced only while the grant can still be renewed, and the driver prints the manual steps. The driver aims to finish the switch, or start the flip back, within 90 s of the first quiesce;
a probe takes up to 10 s, so a flip back can start at about 100 s.
A grant cannot be held for ever: the server caps a
session at 120 s (budget 180 s, 4 sessions per 10 min per key). If the grant ends while the new slot
still has pods, the driver prints the manual steps, saying the old slot can write, and exits non-zero. The driver does not alert: it exits non-zero,
and whoever applied the Job watches it and rings urgent.

**Rollback needs the trust fields.** `rollback` refuses a target that lacks any trust value, has an
admin threshold under 2, or differs from the live backend. A backend built without those fields
cannot be rolled back to with this tool.

## OPEN risk: two writable slots (blocks production switching)

"Never two writable" is a requirement for any switch on the production bus. This change does not
meet it and has not verified it. The risks below are **open, not accepted** (ruling 5a05c2e69433).

1. **Two-writer window.** If the driver dies with the new slot routed and not yet stopped (or,
   flipping back, with the new slot not stopped), both old and new can write once the 30 s grant
   lapses. Separately, a request already past the gate, such as a `call` forward (up to 30 s), can
   still write after `drain_ms`.
2. **A live driver loses the grant while new pods are up** (QUIESCE LOST). The old slot cannot be
   held past the 120 s session or the 180 s budget, and nothing else holds it. The only path is
   the manual steps the driver prints.

Before the first production switch a store-side fence is required: the store records the active
slot and epoch, the switch op advances it with the route flip, and the store refuses writes from
any other slot or epoch whether or not quiesce has lapsed. Shadow rehearsals may run before it.
The store server must ship with the bus.
