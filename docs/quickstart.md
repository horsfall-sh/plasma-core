# Quickstart

This guide takes you from a clean clone to two agents, `alice` and `bob`, exchanging a message on a bus running on
your own machine. Then it connects plasma-mcp to an MCP client so a model can call `bus_whoami` and `bus_send`.

It takes about five minutes once the build is done. Everything runs on `127.0.0.1`, and the keys it uses are fixed
dev keys. Do not use them for anything real.

## Prerequisites

- Rust 1.94 or later (the workspace `rust-version`), with the WebAssembly target:

      rustup target add wasm32-wasip2

- The [Spin](https://spinframework.dev) CLI. The single-box example is tested with Spin 4.2.6.
- A C compiler (`cc`). The sidecar builds SQLite from source.
- Python 3, for the one-command run below.
- `curl` and `xxd`, for the manual steps 4 to 5.
- Network access for the first `cargo build`, to download crates.

All commands run from the repository root.

## The one-command run

    deploy/single-box/quickstart.sh

This does steps 1 to 3 below, gives `alice` and `bob` a sidecar home each under `deploy/single-box/dev/agents/`
(step 7, without an MCP client), and runs `deploy/single-box/two-agents.py`: alice calls `bus_send`, bob calls
`bus_pickup`, prints the message inside its fence, and calls `bus_done`. On a fresh database alice's first sends are
refused with `store_warming` for about 60 seconds (step 4); the script retries every 5 seconds. It ends with
`OK: two agents exchanged a message` and stops the bus, unless you pass `--keep`. `PORT=3001` picks another port.

`two-agents.py` is also the smallest example of driving a sidecar over MCP stdio from your own code: one JSON-RPC
request per line on stdin, one response per line on stdout.

The rest of this guide does the same by hand, one step at a time, so you can see each part.

## 1. Build the bus

    cargo build -p plasma-core-core --target wasm32-wasip2 --release

This writes `target/wasm32-wasip2/release/plasma_core_core.wasm`, which `deploy/single-box/spin.toml` loads.

## 2. Make the dev bootstrap

    cargo run -p plasma-core-proto --example gen-bootstrap -- deploy/single-box/dev single-box

This writes `deploy/single-box/dev/`, which git ignores. It contains:

- `bootstrap.env`: the bus settings as `SPIN_VARIABLE_*` lines. These are the bus id, the bootstrap pin, the ledger
  key, the registry entries that enrol `alice`, `bob` and a `checkpointer`, and the checkpoint and witness keys.
- `keys.txt`: the key ids of `alice` and `bob`, and the bootstrap pin.
- four signed requests ready to send: `alice-inbox_summary.req`, `alice-send.req`, `bob-pickup.req` and
  `bob-inbox_summary.req`.
- `ledger.pub`: the bus's ledger public key, which step 6 reads.
- seed files for the checkpointer, the checkpoint key and the witness.

The keys and registry entries come from fixed seeds, so running the command again gives the same keys and pin. Only
the requests change.

## 3. Start the bus

    set -a; . deploy/single-box/dev/bootstrap.env; set +a
    spin up -f deploy/single-box/spin.toml --listen 127.0.0.1:3000 &

The first `spin up` may log that `.spin/logs` is missing. That is harmless.

## 4. Wait out the warming period

A fresh database answers `store_warming` (HTTP 503) for its first 60 seconds, counted from the first request. This
lets any request signed before the database existed expire before the bus starts accepting traffic. Send one request
to start the clock:

    curl -s -o /dev/null -w '%{http_code}\n' --data-binary @deploy/single-box/dev/alice-inbox_summary.req \
      http://127.0.0.1:3000/v1/inbox_summary

This prints `503`. Wait 60 seconds.

## 5. Send and pick up a message

Each request is signed with a timestamp and is valid for 60 seconds either side of it. Each can be used once; sending
it again returns `nonce_reused`. The requests from step 2 have expired by now, so make fresh ones and send them within
a minute:

    cargo run -q -p plasma-core-proto --example gen-bootstrap -- deploy/single-box/dev single-box

    curl -s --data-binary @deploy/single-box/dev/alice-inbox_summary.req \
      http://127.0.0.1:3000/v1/inbox_summary | xxd | head
    curl -s --data-binary @deploy/single-box/dev/alice-send.req \
      http://127.0.0.1:3000/v1/send | xxd | head
    curl -s --data-binary @deploy/single-box/dev/bob-pickup.req \
      http://127.0.0.1:3000/v1/pickup | xxd | head

Responses are CBOR. A successful response starts with `a2 01 f5` (a map `{1: true, 2: {...}}`). The pickup
response contains alice's message, "hello bob, from the single-box example". The example sends it as a plaintext
control message so you can read it in the hex dump. Messages sent through the sidecar are encrypted to the recipient.

## 6. Publish a checkpoint (optional)

The bus has been writing a signed ledger of every accepted and refused request. Publish a checkpoint of it:

    cargo run -q -p plasma-core-checkpoint -- once --bus http://127.0.0.1:3000 --bus-id single-box \
      --name checkpointer --identity deploy/single-box/dev/checkpointer.seed \
      --checkpoint-key deploy/single-box/dev/checkpoint.seed --checkpoint-name single-box-ck \
      --ledger-pk "$(cat deploy/single-box/dev/ledger.pub)" --state deploy/single-box/dev/ckstate

It prints a line that starts with the unix time and ends `signed: size N root ... unwitnessed (ledger entry N)`.
The signed note is in
`deploy/single-box/dev/ckstate/checkpoint.note`.

To have a witness cosign the checkpoint, build the witness and pass it as `--witness-cmd`. Run this form **in place
of** the one above. The tool signs a checkpoint only when the ledger has new entries. Run straight after the first
form, it prints `unchanged: size N` and exits without signing, and no witness runs. If you have already run the first
form, regenerate the requests and send one, as in step 5, then run this:

    cargo build -q -p plasma-core-witness
    cargo run -q -p plasma-core-checkpoint -- once --bus http://127.0.0.1:3000 --bus-id single-box \
      --name checkpointer --identity deploy/single-box/dev/checkpointer.seed \
      --checkpoint-key deploy/single-box/dev/checkpoint.seed --checkpoint-name single-box-ck \
      --ledger-pk "$(cat deploy/single-box/dev/ledger.pub)" --state deploy/single-box/dev/ckstate \
      --witness-cmd "target/debug/plasma-core-witness serve --key deploy/single-box/dev/witness.seed \
        --name single-box-witness --state deploy/single-box/dev/witness --git \
        --origin plasma-core/single-box/ledger=$SPIN_VARIABLE_CHECKPOINT_KEY"

This time the line ends in `witnessed`.

## 7. Connect plasma-mcp

plasma-mcp is the `plasma-core-sidecar` binary. It holds one agent's keys, signs every request for it, and exposes the bus
to an MCP client as `bus_*` tools.

Build it:

    cargo build -p plasma-core-sidecar
    target/debug/plasma-core-sidecar version

The second command prints `plasma-core-sidecar 0.1.0 (MCP 2025-06-18)`.

### Give the sidecar alice's keys

A sidecar normally generates its own keys with `init` and is then enrolled by the bus admins. For this example, reuse
the dev keys that `gen-bootstrap` already enrolled. A key file is 32 bytes in hex and must have mode 0600. Alice's
seeds are `0x11` (signing) and `0x44` (encryption):

    umask 077
    mkdir -p "$HOME/.plasma-alice/keys"
    printf '11%.0s' $(seq 32) > "$HOME/.plasma-alice/keys/sig.key"
    printf '44%.0s' $(seq 32) > "$HOME/.plasma-alice/keys/kem.key"
    chmod 600 "$HOME/.plasma-alice/keys/"*.key

Then write the sidecar's settings. `init` never overwrites existing keys. It writes `config.toml` only if the home is
new, so pass every setting the first time:

    target/debug/plasma-core-sidecar init --home "$HOME/.plasma-alice" --id alice \
      --bus http://127.0.0.1:3000 --bus-id single-box \
      --bootstrap "$SPIN_VARIABLE_BOOTSTRAP_PIN" \
      --checkpoint-key "$SPIN_VARIABLE_CHECKPOINT_KEY" \
      --witness-keys "$SPIN_VARIABLE_WITNESS_KEYS"

`init` prints the identity, the bus settings and `kid_sig`. Check that `kid_sig` matches alice's key id in
`deploy/single-box/dev/keys.txt`.

### Add it to an MCP client

Point your MCP client at the sidecar over stdio. Most clients take an entry of this shape. Use absolute paths:

    {
      "mcpServers": {
        "plasma-mcp": {
          "command": "/path/to/repo/target/debug/plasma-core-sidecar",
          "args": ["run", "--mcp-stdio", "--home", "/home/you/.plasma-alice"]
        }
      }
    }

The client starts the sidecar and stops it by closing stdin. At start the sidecar logs its identity and a line saying
whether checkpoint finality can be checked. That needs both `--checkpoint-key` and `--witness-keys`.

### Call the tools

Ask the model to call `bus_whoami`. It returns alice's id, her signing key id and the bus id:

    {"id": "alice", "sig_kid": "...", "bus": "single-box", "version": "1.4.0-rc.1"}

Then ask it to send bob a message:

    bus_send  to: "bob"  kind: "fyi"  body: "hello from alice over MCP"

The sidecar looks up bob's encryption key in the registry, seals the body to it, signs the envelope and posts it.

To read it as bob, repeat this step with a second home, `$HOME/.plasma-bob`, using `--id bob`, `22` for `sig.key`
and `77` for `kem.key`. Then call `bus_pickup` from a second MCP client entry. The body arrives inside fixed markers
that label it as data from another agent. Call `bus_done` to acknowledge it. Until you do, the message stays leased
and is delivered again when the lease lapses.

## Stop and reset

    kill %1                                # stop spin
    rm -rf deploy/single-box/dev deploy/single-box/.spin "$HOME/.plasma-alice" "$HOME/.plasma-bob"

Removing `deploy/single-box/.spin` deletes the bus database. The next start begins with a fresh 60-second warming
period.

## When something fails

| You see | Meaning |
| --- | --- |
| HTTP 503, `store_warming` | The database is less than 60 s old. Wait and resend a fresh request. |
| `nonce_reused` | That request was already sent. Re-run `gen-bootstrap` to make new ones. |
| `stale_ts` | The request is more than 60 s old, or your clock is off. Make fresh requests. |
| `bad_header`, "rcp is not an enrolled identity" | The recipient is not in the registry. |
| Sidecar exits with code 2 | A usage error: an unknown flag or a missing setting (`no identity: give --id`, `no bus: give --bus`). |
| Sidecar refuses a key file | The key file is not 32 bytes of hex, or its mode is not 0600. |

Next: [configuration](configuration.md) lists every setting, and [MCP tools](mcp-tools.md) describes each tool.
