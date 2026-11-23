# CONTRACT: plasma-core-core (bus core)

The bus: a Spin (Wasm) HTTP component serving `POST /v1/<op>` (spec/protocol.md §13). It
validates every signed request, stores and routes sealed messages it cannot read, and keeps
the registry log and the witnessed ledger.

## Promises
1. Every request is checked against §7.4 in order (decode, authenticate, replay and time
   window, then the op's checks) using `plasma_core_proto::validate`. A failure before
   authentication is counted and summarised. A failure after it is an individual `deny`
   ledger entry, and that includes `not_implemented` for an authenticated `subscribe`,
   `unsubscribe` or `checkin`. Two cases are outside this promise, and they are stated rather than implied:
   - Front-door refusals that return before `Bus::handle`: 413, and a wrong path or method.
     These are counted at the HTTP layer only. Undecodable CBOR is not one of them. It is §7.4
     step 2, counted and summarised like any other unauthenticated failure, and only its
     HTTP status is 400.
   - `internal`: the detail is logged server-side, and the ledger write may itself be what failed.
   Proof: `unauthenticated_failures_are_counted_then_summarised`,
   `replay_window_and_store_warming`, `an_authenticated_not_implemented_op_writes_one_deny_entry`.
2. A send is accepted atomically, and an exact retry returns the original response and
   writes nothing. Proof: `exact_retry_returns_the_original_response_and_writes_nothing`,
   `send_pickup_ack_with_the_ledger_trail`.
3. A message reaches only its recipient's inbox, and only a lease holder may ack or nack it.
   Proof: `isolation_and_ack_rules`, `caller_mismatch_and_txn_state_membership`.
4. Leases last 1 800 s. An expired lease redelivers, and after 5 deliveries the message is
   dead-lettered (§8.5). Proof: `lease_expiry_redelivers_then_dead_letters`.
5. The bus never seals or opens a body: it is built without plasma-core-crypto's `seal` feature.
   Proof: `Cargo.toml` (untested beyond the build).
6. Registry writes (`enrol`, `admin`) are verified against the chain from the pinned
   `admins` bootstrap entry. A log that fails to re-verify is `registry_tamper`. Proof:
   `enrol_and_admin_requests_change_the_registry`, `a_corrupted_registry_log_is_registry_tamper`.
7. A detected fork freezes the forking sender and nothing else. Proof:
   `fork_freezes_the_sender_and_nothing_else_does`.
8. Checkpoints are verified, recomputed and monotonic. Inclusion and consistency proofs are
   served only from a witnessed checkpoint. Proof:
   `checkpoints_are_verified_recomputed_and_monotonic`, `proofs_come_only_from_a_witnessed_checkpoint`.
9. Op names and error codes match the spec tables exactly. Proof:
   `every_op_is_in_the_spec_table`, `every_error_code_is_in_the_spec_table`.
10. The bus logic is tested on the in-memory stores; the store conformance harness is what
    holds the Turso store to the same trait behaviour. Proof:
    `an_encrypted_database_passes_the_conformance_harness` and
    `an_aegis_256_database_passes_the_conformance_harness` in the Turso store's
    `tests/conformance.rs` (ci gate `tests: store turso`). The Spin store (`spin_store.rs`,
    Wasm only) is held to less: it compiles for `wasm32-wasip2`, and every statement it sends
    is in `templates::WIRE`, the table the store server allows
    (`wire_is_exactly_what_the_spin_store_sends`). Its own behaviour is not tested; see Not
    promised.

## Inputs
- HTTP: `POST /v1/<op>`, body = one signed request ≤ `MAX_REQUEST` (≈ 263 KiB), and the op in
  the path must equal the signed op.
- Ops served: `send`, `pickup`, `ack`, `nack`, `txn_state`, `inbox_summary`,
  `audit_key_info`, `enrol`, `admin`, `registry_get`, `ledger_get`, `checkpoint_put`, `verify`,
  `call`, `options`.
- Spin variables: `bus_id`, `bootstrap_pin` (hex SHA-256 of the admins bootstrap entry),
  `ledger_key` (hex Ed25519 seed, a secret), and optionally `bootstrap_entries` (hex,
  comma-separated, applied once to an empty log). The optional variables (auditors, hooks,
  forwarding, timers) are read in `lib.rs`.
- Limits are plasma-core-proto's (see its CONTRACT.md). Nonce TTL is 120 s.

## Outputs
- A CBOR response `{1: ok, 2: result | error}`. HTTP 503 for `store_unavailable` and
  `store_warming`, 429 for `rate_limited`, 413 for `body_too_large`, and 200 for everything
  else, including refusals.
- Side effects: queue, registry, ledger and checkpoint rows in the store Spin's `sqlite`
  interface reaches (with `type = "libsql"`, `plasma-core-store-server` over the encrypted Turso
  database), through the plasma-core-store traits (the store module). Every accepted or denied op writes the
  ledger entry §7.4 names.

## Errors
| error | cause | the caller should |
|---|---|---|
| any §15 code from plasma-core-proto | the request broke a protocol rule | fix the request; never resend unchanged |
| `store_unavailable` / `store_warming` | the store is down or within the warming margin | retry after `retry_after` seconds |
| `registry_tamper` | the stored registry log fails to re-verify | stop and report it as a security event (see [SECURITY.md](../../SECURITY.md)) |
| `not_holder` | ack/nack without the lease, or a subscription channel | pick up again; subscriptions are not built |
| `not_implemented` | `subscribe`, `unsubscribe`, `checkin` | do not use these yet (M5) |

## Owner
The maintainers own this module, and anyone may propose a change in a pull request. A change to
`## Promises`, an op, an error code or a ledger effect needs a reviewer other than the author (see [CONTRIBUTING.md](../../CONTRIBUTING.md)).

## Not promised
- That the Spin store behaves as the Turso store does. No behavioural harness runs it yet
  (Q3-32), so its Rust around the shared statements (transactions, column reads, rollbacks) is
  reviewed, not tested.
- Topics, subscriptions, fanout, shared queues and check-ins: §12 is specified, not built.
  `subscribe`, `unsubscribe` and `checkin` answer `not_implemented`; a send to a topic is
  `acl_denied` (no ACL grants one).
- Wasm policy hooks (`wit/hook.wit`): an interface draft, not loaded by the bus. The built-in
  before-hooks of A-135 are native (`plasma-core-core::hooks`), not Wasm components.
- That the HTTP status says whether a request succeeded. Read `ok` and the error code.
- Delivery order across transactions, and any wall-clock timing beyond the lease and nonce
  numbers above.
