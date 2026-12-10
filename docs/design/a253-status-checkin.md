
## Ruling (b), 2026-12-10

Two new ops, `status_set` and `status_summary`, signed under the domain purpose `status-set-v1` (`status_summary` stays under `req`). The sidecar's periodic check-in now sends `status_set`; the old `checkin` op is DEPRECATED (the bus still answers `not_implemented`; removal planned for v1.5) and its vectors are unchanged. The sender's sequence counter lives in the journal (`meta.status_seq`); if it is lost, the sender restarts at 1 and the bus refuses it as `conflict` until the operator resets the bus floor for that agent. This is tested (`status_set_needs_a_higher_seq_and_a_lost_counter_is_refused`).
