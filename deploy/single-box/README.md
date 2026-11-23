# Single-box example (acceptance A2.10)

One Spin component, Spin's hosted SQLite, development keys from fixed seeds. For looking at the
bus on one machine; not a deployment (see `spec/threat-model.md` §5 for what a real deployment
must provide).

```sh
# 1. build the component
cargo build -p plasma-core-core --target wasm32-wasip2 --release

# 2. development bootstrap: two admin keys (t = 2), identities alice and bob, signed requests
cargo run -p plasma-core-proto --example gen-bootstrap -- deploy/single-box/dev single-box
#    writes dev/bootstrap.env (Spin variables), dev/*.req (request bodies), dev/keys.txt

# 3. run
set -a; . deploy/single-box/dev/bootstrap.env; set +a
spin up -f deploy/single-box/spin.toml --listen 127.0.0.1:3000 &

# 4. talk to it (requests are valid for ±60 s from generation and exactly once)
curl -s --data-binary @deploy/single-box/dev/alice-inbox_summary.req http://127.0.0.1:3000/v1/inbox_summary | xxd | head
#    a2 01 f5 ...  = {1: true, 2: {...}}
curl -s --data-binary @deploy/single-box/dev/alice-send.req  http://127.0.0.1:3000/v1/send | xxd | head
curl -s --data-binary @deploy/single-box/dev/bob-pickup.req  http://127.0.0.1:3000/v1/pickup | xxd | head

# 5. checkpoints (protocol §10.3): the dev bootstrap enrols `checkpointer` as an auditor and
#    pins a dev checkpoint key; the signer runs outside the bus, verifies the ledger itself,
#    keeps a mirror, and submits C2SP notes (`run` repeats every 5 minutes; `once` for cron)
cargo run -q -p plasma-core-checkpoint -- once --bus http://127.0.0.1:3000 --bus-id single-box \
  --name checkpointer --identity deploy/single-box/dev/checkpointer.seed \
  --checkpoint-key deploy/single-box/dev/checkpoint.seed --checkpoint-name single-box-ck \
  --ledger-pk "$(cat deploy/single-box/dev/ledger.pub)" --state deploy/single-box/dev/ckstate
#    -> `signed: size N root ... unwitnessed (ledger entry N)`; a second run says `unchanged`
#    verify the note it wrote with Go's reference signed-note verifier:
(cd conformance/note-go && go run . ../../deploy/single-box/dev/ckstate/checkpoint.note "$SPIN_VARIABLE_CHECKPOINT_KEY")

# 6. a witness (protocol §10.4): the dev bootstrap pins a dev witness key in the bus; the
#    witness cosigns only histories consistent with the last one it saw, keeps its own record
#    (and commits it to git with --git); the signer hands every note through it, and the bus
#    then reports `witnessed`, which is what turns proofs on in pickup/registry_get/verify
cargo build -q -p plasma-core-witness
cargo run -q -p plasma-core-checkpoint -- once --bus http://127.0.0.1:3000 --bus-id single-box \
  --name checkpointer --identity deploy/single-box/dev/checkpointer.seed \
  --checkpoint-key deploy/single-box/dev/checkpoint.seed --checkpoint-name single-box-ck \
  --ledger-pk "$(cat deploy/single-box/dev/ledger.pub)" --state deploy/single-box/dev/ckstate \
  --witness-cmd "target/debug/plasma-core-witness serve --key deploy/single-box/dev/witness.seed --name single-box-witness --state deploy/single-box/dev/witness --git --origin plasma-core/single-box/ledger=$SPIN_VARIABLE_CHECKPOINT_KEY"
#    -> `signed: size N root ... witnessed (ledger entry N)`; `git -C deploy/single-box/dev/witness log` shows one commit per cosignature
```

Checkpoints (§10.3) need three more variables, all empty by default, which means nobody may
read the ledger and no checkpoint is ever accepted or witnessed: `auditors` (comma-separated
identity ids allowed `ledger_get`/`checkpoint_put`), `checkpoint_key` and `witness_keys`
(verifier-key strings `name+<keyid hex>+<base64(type ‖ key)>`, as `plasma-core-checkpoint show`
prints them). The first request applies `bootstrap_entries` (admins bootstrap, then enrolments) when the
registry log is empty; after that the log is authoritative and the variable is ignored.
`dev/` and `.spin/` are git-ignored: regenerate them, never commit them.

A **fresh database answers `store_warming` for its first 60 s**, counted from the first request,
which is what creates it (protocol §7.2: a nonce set that did not exist a moment ago is treated
like a lost one). Wait a minute, regenerate the
requests (their `ts` must be within ±60 s) and try again. A replayed request file answers
`nonce_reused`. The first `spin up` may log a missing `.spin/logs` file on the very first
request; that is Spin creating its log directory, not the bus.
