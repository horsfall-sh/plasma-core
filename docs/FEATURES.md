# Features

What Plasma Core does today, what is half done, and what is only written down.
`conformance/matrix.md` is the test matrix; this page is the map for a user.

## How to read this

| Status | Meaning |
|---|---|
| IMPLEMENTED | The code is here and the row names a test for it, as `path::test`. |
| PARTIAL | Some of it is here. The Notes column says what is missing. |
| PLANNED | Written down (spec, design or ADR) and not built. The row names where. |
| NOT STARTED | Wanted, with no design and no code. |

`tools/features/check.py` runs in `ci.sh`. It fails if a path on this page does not
exist, or if a test named for a row is not in its file. It does not prove that a test
covers the whole row, and it does not run the tests. It does not notice a row that was
deleted or given a wrong status; a reviewer checks that against the code. A name in a
script test is matched as a whole word on a line that is not a comment.

`ci.sh` does not run the tests under `memory/`, `agent-toolkit/` or
`sdk/plasma-agent/`; rows that depend on them say so.

## Identity and keys

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Key generation and storage in owner-only files | IMPLEMENTED | `sdk/plasma-core-client/tests/keys.rs::generate_creates_the_directory_0700_and_refuses_a_loose_one` | |
| Enrolment with proof of possession | IMPLEMENTED | `sdk/plasma-core-client/tests/enrol_request.rs::the_entry_built_from_a_request_enrols_the_subject_with_those_keys`, `proto/plasma-core-proto/src/registry.rs::pop_binds_subject_kids_and_ts` | |
| Admin set and signature threshold | IMPLEMENTED | `proto/plasma-core-proto/src/registry.rs::admins_bootstrap_enrol_rotate_suspend` | |
| Key rotation with an overlap window | IMPLEMENTED | `proto/plasma-core-proto/src/registry.rs::a_rotation_keeps_the_previous_key_until_until_and_only_that_key` | |
| Suspend, reactivate and revoke | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::suspend_reactivate_and_revoke_bite_on_the_next_request`, `core/plasma-core-core/src/bus.rs::revoke_key_bites_on_the_next_request` | |
| Key transparency: the signer checks the registry log itself | IMPLEMENTED | `sdk/plasma-core-client/tests/upkeep.rs::an_admin_revoke_on_my_own_subject_stops_me_signing` | |
| Sealing key file encrypted at rest under a KEK | PLANNED | `spec/protocol.md`, note in `sdk/plasma-core-client/src/keys.rs` | Files are mode 0600 and not encrypted. |
| Workload attestation (OIDC, Kubernetes, SPIFFE) | PLANNED | `spec/protocol.md` §7.3 | Specified, not built. |

## Envelopes and signing

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Signed envelopes (COSE, canonical CBOR) | IMPLEMENTED | `proto/plasma-core-proto/tests/vectors.rs::envelope_basic_vectors`, `crypto/plasma-core-crypto/tests/vectors.rs::ed25519_edge_cases_follow_the_rule` | |
| Non-canonical re-wraps refused | IMPLEMENTED | `crypto/plasma-core-crypto/tests/vectors.rs::envelope_noncanonical_rewraps_are_rejected` | |
| Signed requests | IMPLEMENTED | `proto/plasma-core-proto/tests/vectors.rs::request_basic_vectors` | |
| Replay protection | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::replay_window_and_store_warming` | |
| Signed delivery receipts | IMPLEMENTED | `sdk/plasma-core-client/tests/pickup.rs::a_receipt_is_signed_and_posted_before_the_item_is_returned` | |
| Test vectors checked by an independent Go implementation | PARTIAL | `conformance/goverify/main.go` | The `call/` and `space/` vectors are deferred in the Go checker. |
| Post-quantum or hybrid signatures | PLANNED | `docs/architecture.md` | Signatures are Ed25519 only. |

## Crypto and sealing

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Hybrid post-quantum sealing (X-Wing HPKE) | IMPLEMENTED | `crypto/plasma-core-crypto/tests/vectors.rs::xwing_backends_interoperate`, `crypto/plasma-core-crypto/tests/vectors.rs::hpke_backends_interoperate` | |
| One frame readable by the recipient and the auditor | IMPLEMENTED | `crypto/plasma-core-crypto/tests/frame.rs::both_readers_open_the_same_plaintext_and_the_frame_round_trips`, `crypto/plasma-core-crypto/tests/frame.rs::auditor_wrap_with_another_seed_is_caught_by_the_recipient` | |
| Private keys wiped from memory on drop | IMPLEMENTED | `crypto/plasma-core-crypto/tests/zeroize.rs::private_key_seed_is_zero_after_drop` | |
| Session ratchet and sender keys | PLANNED | `docs/architecture.md` | Sender keys for topics are designed in `docs/adr/0002-00-topics-consent-and-epoch-keys.yaml`; the 1:1 ratchet is not. |

## Delivery, queues and topics

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Send, pickup, ack and nack to an inbox | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::send_pickup_ack_with_the_ledger_trail` | |
| Lease expiry, redelivery and dead letters, with an alert to the sender | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::lease_expiry_redelivers_then_dead_letters`, `core/plasma-core-core/src/bus.rs::a_dead_letter_alerts_its_sender_and_held_mail_is_timed_from_release` | |
| Growing back-off on nack | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::a_nack_backoff_doubles_to_an_hour_and_never_overflows` | |
| Hold: a consumer keeps a long task leased | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::hold_resets_strikes_ledgers_once_and_dead_after_still_bounds` | Off unless `hold_enabled` is set. |
| The sidecar renews the lease on every message its agent has not finished | IMPLEMENTED | `sdk/plasma-core-client/tests/hold.rs::work_longer_than_the_delivery_limit_keeps_its_message`, `sdk/plasma-core-client/tests/hold.rs::a_put_off_item_is_renewed_once_it_is_delivered_again`, `sdk/plasma-core-client/tests/hold.rs::a_held_message_still_dies_at_the_age_limit`, `sdk/plasma-core-client/tests/hold.rs::a_bus_with_hold_off_is_left_as_it_was` | Needs `hold_enabled` on the bus. |
| A send and the summary say what waits, is in progress and has expired between two agents | IMPLEMENTED | `sdk/plasma-core-client/tests/pairs.rs::a_send_answers_what_waits_without_counting_itself`, `sdk/plasma-core-client/tests/pairs.rs::a_pickup_leaves_the_line_for_the_summary_and_done_clears_it`, `sdk/plasma-core-client/tests/pairs.rs::an_uncleared_message_past_its_age_is_expired_once`, `sdk/plasma-core-client/tests/pairs.rs::an_answered_message_is_in_no_count`, `sdk/plasma-core-client/tests/pairs.rs::a_receipt_is_not_counted_as_a_message` | The bus keeps the record; messages sent before it was updated are not counted. |
| A sender can ask what became of each message it sent one peer: waiting, picked up, answered, done or expired | IMPLEMENTED | `sdk/plasma-core-client/tests/pairs.rs::the_status_call_follows_each_message_and_answers_its_sender_only`, `core/plasma-core-core/src/pairs.rs::the_status_call_drops_a_row_a_week_after_it_left_and_stops_at_fifty` | Ids, states and times only; own messages only |
| Exactly-once processing at the signer | IMPLEMENTED | `sdk/plasma-core-client/tests/pickup.rs::an_item_is_verified_opened_recorded_and_returned_exactly_once`, `sdk/plasma-core-client/tests/pickup.rs::done_is_durable_before_the_ack_and_a_restart_pays_it` | Delivery itself is at-least-once. |
| Publisher allow-list for an inbox | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::a_published_inbox_list_decides_who_is_a_valid_sender` | |
| Built-in checks before a send: valid sender, typed work, freeze | IMPLEMENTED | `core/plasma-core-core/src/hooks.rs::sender_valid_denies_a_sender_not_on_the_list_and_passes_no_list_and_pinned`, `core/plasma-core-core/src/hooks.rs::freeze_holds_everyone_but_a_pinned_sender` | Each check has a warn or enforce mode. |
| Loading your own hooks (Wasm) | PLANNED | `core/wit/hook.wit`, `docs/a135-hook-contract.md` | Only the interface file exists. |
| Topics, subscriptions and shared queues | PLANNED | `spec/protocol.md` §12 | `subscribe` and `unsubscribe` answer `not_implemented`. The bus side of topics and the per-agent cubby is built (`topic_op`, `spec/protocol.md` §7.1); it is off unless the bus is configured with `topics_enabled = true`, no client uses it yet, and the fleet work log topic has its own flag, also off by default (`PLASMA_CORE_WORKLOG_TOPIC`). Consent and epoch keys are designed in `docs/adr/0002-00-topics-consent-and-epoch-keys.yaml`. |
| Topic record and sealed-publish formats | PARTIAL | `proto/plasma-core-proto/tests/topics_sealed.rs::topic_entries_parse_and_hash_to_their_tent` | Formats and vectors only: no client publishes in this form, and the bus does not implement the `membership_mismatch` or `stale_membership` publish checks. |
| `checkin` op | PLANNED | `spec/protocol.md` §11 | Deprecated. Answers `not_implemented`; use `status_set`. |
| Agent status: working, idle, blocked | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::status_set_needs_a_higher_seq_and_a_lost_counter_is_refused`, `sdk/plasma-core-sidecar/src/status.rs::only_working_idle_and_blocked_pass` | |
| Presence evaluation (present, stale, lost) | PLANNED | `spec/protocol.md` §11 | |
| Transport-level rate limit | PLANNED | `spec/protocol.md` §7.4 | Service calls have their own limits; see below. |

## Transactions

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Transaction id, parties and state | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::caller_mismatch_and_txn_state_membership` | |
| Signed step chain | IMPLEMENTED | `proto/plasma-core-proto/tests/vectors.rs::chain_basic_vectors` | |
| Restart resends the same signed bytes | IMPLEMENTED | `sdk/plasma-core-client/tests/signer.rs::a_restart_resends_the_persisted_bytes_and_an_accepted_step_is_answered_again`, `sdk/plasma-core-client/tests/journal.rs::reservation_survives_a_crash_and_blocks_a_second_signature` | |
| Queued sends refreshed and flushed | IMPLEMENTED | `sdk/plasma-core-client/tests/signer.rs::a_queued_send_is_refreshed_when_it_goes_stale_and_flushed` | |
| Fork detection freezes the sender | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::fork_freezes_the_sender_and_nothing_else_does` | |
| Bus-wide freeze and release | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::a_frozen_bus_holds_mail_and_releases_it_in_order` | |

## Store

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| In-memory store and the conformance harness | IMPLEMENTED | `store/plasma-core-store/src/conformance.rs::reference_stores_pass_the_harness` | |
| Turso database, encrypted at rest | IMPLEMENTED | `store/plasma-core-store-turso/tests/conformance.rs::an_encrypted_database_passes_the_conformance_harness`, `store/plasma-core-store-turso/tests/encryption.rs::the_files_on_disk_carry_no_plaintext_canary` | |
| Store server over HTTP with token checks | IMPLEMENTED | `store/plasma-core-store-server/tests/negatives.rs::every_way_of_not_having_a_token_is_a_401`, `store/plasma-core-store-server/tests/allowlist.rs::every_statement_the_bus_sends_is_accepted` | |
| One writer at a time: the upgrade fence | IMPLEMENTED | `store/plasma-core-store-server/tests/fence.rs::only_the_row_slot_writes` | |
| Spin SQLite for a single box | PARTIAL | `core/plasma-core-core/src/spin_store.rs`, `deploy/single-box/spin.toml` | It is built for wasm in `ci.sh`; no test runs it. |
| Postgres, Kafka and S3 Object Lock backends | PLANNED | `docs/architecture.md` | |
| Retention-class enforcement for stored bodies | PLANNED | `docs/architecture.md` | |

## Ledger and compliance

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Append-only hash-chained ledger with Merkle tree | IMPLEMENTED | `crypto/plasma-core-crypto/tests/vectors.rs::ledger_merkle_vectors`, `proto/plasma-core-proto/src/ledger.rs::sign_parse_verify_roundtrip` | |
| Signed checkpoints | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::checkpoints_are_verified_recomputed_and_monotonic`, `tools/plasma-core-checkpoint/tests/round.rs::a_cut_ledger_is_refused` | |
| Witness co-signing | IMPLEMENTED | `tools/plasma-core-witness/tests/witness.rs::consistent_growth_is_cosigned_and_everything_else_is_not` | |
| Inclusion proofs | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::proofs_come_only_from_a_witnessed_checkpoint` | |
| Audit on every send | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::a_well_formed_audited_send_is_accepted_and_labelled`, `core/plasma-core-core/src/bus.rs::audit_required_refuses_the_old_form` | Off by default; `audit_mode` `accept` or `required` turns it on. |
| Audit reads, each one ledgered first | IMPLEMENTED | `sdk/plasma-core-client/tests/audit_read.rs::a_reader_gets_the_envelope_and_the_read_is_ledgered_first`, `sdk/plasma-core-client/tests/audit_window.rs::a_reader_lists_metadata_oldest_first_and_the_read_is_ledgered` | |
| Audit keys: create, read, shred | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::an_audit_key_is_stored_once_and_read_by_audit_readers_only`, `core/plasma-core-core/src/bus.rs::an_audit_key_is_shredded_only_by_the_admin_threshold_after_it_retired` | |
| Offline auditor key tool | IMPLEMENTED | `tools/plasma-core-audit-mint/src/lib.rs::the_master_opens_blob_d_and_re_derives_the_key` | |
| Import of earlier history under seal | IMPLEMENTED | `core/plasma-core-core/src/bus.rs::a_historical_import_is_staged_sealed_and_read_through_audit_get_and_window`, `tools/plasma-core-import/src/lib.rs::staged_rows_chain_and_hold_no_plaintext` | |
| Enforcement outside agent control (§6.5 rules) | PLANNED | `spec/protocol.md` §6.5 | |

## Service calls and shared spaces

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Signed calls to a service through the bus, ledgered | IMPLEMENTED | `core/plasma-core-core/src/call.rs::a_read_is_forwarded_signed_and_folded_into_one_entry`, `core/plasma-core-core/src/call.rs::a_write_has_an_intent_entry_before_the_forward_and_a_done_entry_after` | |
| Call rate limits | IMPLEMENTED | `core/plasma-core-core/src/call.rs::the_limits_refuse_with_rate_limited` | |
| Shared context spaces served by the bus | IMPLEMENTED | `core/plasma-core-core/src/space_call/tests.rs::append_read_get_list_mark`, `core/plasma-core-core/src/space_call/tests.rs::a_put_on_a_moved_key_is_a_conflict` | See `docs/spaces-spec.md` for the stages beyond this. |
| Sealed spaces | IMPLEMENTED | `core/plasma-core-core/src/space_call/tests.rs::a_sealed_append_is_the_frame_to_exactly_the_parties_and_the_audit_key` | |
| Client library and MCP tools for spaces | NOT STARTED | `sdk/plasma-core-sidecar` | The bus serves spaces; the sidecar exposes no tool for them. |

## Sidecar and MCP tools

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| MCP server over stdio or a unix socket | IMPLEMENTED | `sdk/plasma-core-sidecar/tests/transport.rs::the_handshake_and_the_tool_list_come_back_on_both_transports`, `sdk/plasma-core-sidecar/src/socket.rs::bind_creates_a_0600_socket_in_a_0700_directory` | |
| Message bodies reach the model only inside a fence | IMPLEMENTED | `sdk/plasma-core-sidecar/tests/transport.rs::a_body_over_stdio_arrives_only_inside_the_fence`, `sdk/plasma-core-client/src/lib.rs::fence_defangs_a_body_that_tries_to_close_it` | |
| Send tool with a closed list of kinds | IMPLEMENTED | `sdk/plasma-core-sidecar/tests/schema.rs::bus_send_advertises_exactly_the_kinds_it_accepts` | |
| Audit tools, refused to non-readers | IMPLEMENTED | `sdk/plasma-core-sidecar/tests/audit_tools.rs::a_non_reader_is_refused_acl_denied_and_gets_no_bytes` | |
| Route a task to a class by role and load | IMPLEMENTED | `sdk/plasma-core-sidecar/src/route.rs::r7_r8_lowest_score_then_longest_idle`, `sdk/plasma-core-sidecar/src/route.rs::r20_missing_role_input_fails_closed` | |
| Halt on a fork or bad registry, cleared by the operator | IMPLEMENTED | `sdk/plasma-core-sidecar/tests/halt.rs::the_operator_clear_lifts_the_halt_and_records_who_and_when` | |
| Self-check before an update | IMPLEMENTED | `sdk/plasma-core-sidecar/tests/selfcheck.rs::a_good_home_passes_beside_a_live_writer_and_changes_nothing` | |
| Self-update to a pinned binary | IMPLEMENTED | `sdk/plasma-core-sidecar/tests/selfupdate.rs::wrong_sha256_is_refused`, `sdk/plasma-core-sidecar/tests/selfupdate.rs::held_fd_runs_the_verified_bytes_after_a_swap` | Linux only; elsewhere it is refused. |
| `bus_fetch`: read a large body in windows | PLANNED | `spec/client-api.md` §2.1 | The tests in `sdk/plasma-core-sidecar/tests/fetch.rs` are ignored. |
| `on_item` hook run by the sidecar | PLANNED | `sdk/plasma-core-sidecar/src/main.rs`, `spec/client-api.md` | The config parses; nothing runs it. |

## Console

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Read-only web console | IMPLEMENTED | `console/web/test/asks.mjs::asks: ok`, `console/plasma-core-console/src/asks.rs::a_good_list_and_map_read_whole` | Has no write op. |
| Ledger verified in the browser | IMPLEMENTED | `console/plasma-core-console-verify/tests/canary.rs::canary_entry_broken_prev_reads_red` | |
| Metadata only: no bodies or secrets served | IMPLEMENTED | `console/plasma-core-console/tests/metadata_only.rs::nothing_the_console_serialises_carries_a_body_or_a_secret` | |
| Views for calls, sealed messages and spaces | IMPLEMENTED | `console/plasma-core-console/src/calls.rs::only_call_entries_are_counted`, `console/plasma-core-console/src/reels.rs::a_sealed_message_has_metadata_only`, `console/plasma-core-console/src/spaces.rs::every_route_answers_with_exactly_the_allowed_keys` | |
| Forked space history shown as forked | IMPLEMENTED | `console/plasma-core-console-verify/tests/space_chain.rs::two_versions_naming_the_same_prev_are_forked_and_no_side_is_picked` | |
| Leptos timeline UI | IMPLEMENTED | `console/plasma-core-console-ui/src/timeline.rs::one_lane_per_actor_in_first_appearance_order` | |

## Memory

`ci.sh` does not build or test `memory/`. It needs Redis Stack and an embedding model
(`embeddinggemma`, 768 dimensions, under Ollama).

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Per-caller tokens and scopes | IMPLEMENTED | `memory/src/lib.rs::a_token_opens_one_door_or_none`, `memory/src/lib.rs::a_caller_indexes_only_under_its_own_name` | Not run by `ci.sh`. |
| Remember and hybrid recall | IMPLEMENTED | `memory/src/lib.rs::a_store_error_fails_closed_naming_the_lane_and_a_hit_passes_through`, `core/plasma-core-recall/src/fuse.rs::known_scores` | The server tests are not run by `ci.sh`. |
| Delete that hides the text | IMPLEMENTED | `memory/src/lib.rs::a_second_delete_shows_none_of_the_text`, `memory/src/store.rs::tombstoned_candidate_is_refused` | Not run by `ci.sh`. |
| Knowledge routing and context packs | IMPLEMENTED | `memory/src/knowledge.rs::routing_rules_first_then_precedence`, `memory/src/knowledge.rs::pack_respects_budget_and_fences_data` | Not run by `ci.sh`. |
| Distilled candidates that need evidence | IMPLEMENTED | `memory/src/ontology.rs::distill_candidate_evidence_or_drop` | Not run by `ci.sh`. |
| Harvest a session into episodes | IMPLEMENTED | `memory/harvester/test-harvest-mem.sh::no turn split by the cap` | Not run by `ci.sh`. |

## Agent toolkit

`ci.sh` does not run these tests.

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Task ledger injected at session start | IMPLEMENTED | `agent-toolkit/tests/test-hook-output.sh::ledger-directive.sh` | |
| Guard that denies in-pod builds | IMPLEMENTED | `agent-toolkit/tests/test-build-guard.sh::build-guard: all checks passed` | |
| Secret and identifier lint, with git hooks | IMPLEMENTED | `agent-toolkit/tests/test-leak-lint.sh::pre-commit refuses a secret` | |
| Decision records: validate and migrate | IMPLEMENTED | `agent-toolkit/tests/test-adr-validate.sh::superseded-target-missing`, `agent-toolkit/tests/test-adr-migrate.sh` | |
| Knowledge store in the repository, with search | IMPLEMENTED | `tools/kb/tests/test_search.py::test_rrf_sums_over_lanes`, `tools/kb/tests/test_kb.py::test_escape_refused` | Run by `ci.sh`. |
| Python tool-loop agent on the bus, with spend caps | IMPLEMENTED | `sdk/plasma-agent/tests/test_loop.py::test_tool_round_then_done_and_redacted`, `sdk/plasma-agent/tests/test_spend.py::test_adaptive_cap` | Not run by `ci.sh`. |
| Client libraries for languages other than Rust | NOT STARTED | `sdk` | Python agents reach the bus through the sidecar. |

## Deploy and kickstart

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Single-box quickstart | PARTIAL | `deploy/single-box/quickstart.sh`, `docs/quickstart.md` | No automated test runs it. |
| Git gate: signed commits, no ref deletes, leak check | PARTIAL | `kickstart/git/pre-receive`, `kickstart/git/hook`, `kickstart/git/leak-gate`, `agent-toolkit/tests/test-leak-lint.sh` | The test covers the leak check, not the signature or delete rules, and not the pre-receive, hook or leak-gate scripts themselves. |
| Two-slot bus upgrade with quiesce and flip back | IMPLEMENTED | `tools/bus-upgrade/swap_test.go::TestSwapFlipsBackWhenServiceDoesNotAnswer`, `core/plasma-core-core/src/bus.rs::a_quiesced_slot_refuses_writes_until_released` | The Go tests are not run by `ci.sh`. |
| Smoke test against a running bus | IMPLEMENTED | `tools/plasma-core-smoke/src/main.rs::canary_passes_only_for_this_runs_needle` | |
| Storage layout guide for a cluster | PARTIAL | `deploy/storage/README.md` | A guide, not tooling. |

## Conformance

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| Published test vectors with canaries that must fail | IMPLEMENTED | `proto/plasma-core-proto/tests/vectors.rs::canary_vectors_all_verify_red`, `crypto/plasma-core-crypto/tests/vectors.rs::primitive_rfc_vectors` | |
| A publication is refused when its version is already tagged or has no changelog entry | IMPLEMENTED | `ci/release-check-test.sh::a version tagged on the remote is refused` | The check is run by hand before the tag; `RELEASING.md`. |
| Requirement-to-test matrix | PARTIAL | `conformance/matrix.md` | Kept by hand; nothing checks its rows against the tests. |
