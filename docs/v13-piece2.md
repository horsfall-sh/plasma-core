# v1.3 piece 2: hardening items

Status: plan. Source: the v1.3 LOW/MED hardening batch (excluded-agent-2 and red-keep
findings relayed by Hand orders for A-200; Governing ADR 0023). Every item is
cut from the `integration/v1.3` tip at merge time and carries its own
test. Paths are under `sdk/plasma-core-sidecar/src/`.

Order of work: 2a (quiesce UTF-8, already built as 2a-r2) first, then the rows
below top to bottom. Each item is one commit; items that touch one file share
a branch. Each branch needs cargo-test and cargo-clippy rows and a red-keep
PASS before merge.

| Id | Sev | File and lines | Change | Test that pins it |
|----|-----|----------------|--------|-------------------|
| R2 | LOW | rpc.rs:59, 119-124 | An `id: null` request is answered, not dropped as a notification. A request whose fields have the wrong types returns -32600 (invalid request), not -32700. | A null-id request gets a reply with a null id. A wrong-typed `method` or `id` returns -32600; malformed JSON still returns -32700. |
| D1 | LOW | render.rs:42 | Replace the unchecked deadline subtraction with `saturating_sub`. red-keep reviews this line (its area). | A deadline earlier than the base yields zero, with no panic or wrap. |
| D2 | LOW | render.rs:334, 341 | The leak assertion cannot fail as written. Use a distinct sentinel string so leakage is caught. | The test fails if the sentinel appears in the output (checked by a negative control). |
| K1 | MED | socket.rs:86-115 | Close the stale-socket reclaim race. Take an flock in the 0700 parent directory around the check, unlink and bind, so two concurrent starts cannot unlink a live socket. | Two concurrent starts: one binds, the other refuses; the live socket is never unlinked. |
| K2 | LOW | socket.rs:60-64 | `prepare_dir` reads the mode back after create and refuses if it is not 0700. | A directory that ends up with a wider mode is refused. |
| K3 | LOW | socket.rs:115-117 | Unlink the socket when `set_permissions` fails after bind. | A forced permission failure leaves no socket file. |
| K4 | LOW | socket.rs:131-135 | `ident()` uses `symlink_metadata`, not `metadata`, so a symlink is not followed. | A symlink at the socket path is not identified as the socket. |
| T1 | MED | settings.rs:232-251 | One pin-resolution path. The fallback branch and schema 2 no longer drop `PLASMA_CORE_CHECKPOINT_KEY` and `PLASMA_CORE_WITNESS_KEYS` from the environment. | One test per source: env, file, config, and the fallback. |
| T2 | LOW | settings.rs:57, 141-143 | `split()` stops taking the next token as a value when it is a flag; add `--` handling; an empty `--home` is filtered. | A flag after a value flag is not consumed; `--` ends flags; an empty home is ignored. |
| S1 | MED | selfupdate.rs:1258-1273 | `rollback_inner` runs `check_argv0` even when `plan.argv` is empty, and refuses before the exe is renamed. | An empty-argv plan is refused and the exe name is unchanged. |
| S2 | LOW | selfupdate.rs:281-286 | `HeldBinary::open` uses `O_NOFOLLOW`. | A symlinked `.new` is refused at open. |
| S3 | LOW | selfupdate.rs:547 | Use rustix `OFlags::CLOEXEC.bits()` in place of the hardcoded `O_CLOEXEC`. | The existing close-on-exec test still passes; it asserts the flag is set. |
| S4 | LOW | selfupdate.rs:728, 1224 | A failed rename removes the temporary hard link. | A forced rename failure leaves no tmp link. |
| M1 | MED | main.rs:595-645 | In socket-only mode a failed `accept_gated` sends `Job::Stop` and the process exits non-zero, so it never lingers without a socket. | A failed accept ends the run loop with a non-zero code. |
| M2 | LOW | main.rs:263-265, 366-369 | `successor()` and `step8()` strip the kernel's ` (deleted)` suffix from the exe path. | A path ending in ` (deleted)` resolves to the clean path. |

Open points: the exact test names and line numbers are fixed when each item
is cut from the tip; if a finding no longer applies at the tip (for example,
because piece 1 or 2a already covered it), the row is marked
"already fixed at <sha>" with no code change. The config.rs C1-C4 and
readonly/readback O1-O2 findings are not part of piece 2.
