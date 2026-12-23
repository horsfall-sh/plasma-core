# Configuration

This page lists every setting in plasma-core, one table per component. Source paths are relative to the repository
root.

- [Bus (Spin variables)](#bus-spin-variables)
- [Store backend](#store-backend)
- [plasma-mcp sidecar](#plasma-mcp-sidecar)
- [plasma-core-checkpoint](#plasma-core-checkpoint)
- [plasma-core-witness](#plasma-core-witness)
- [plasma-core-store-server](#plasma-core-store-server)

## Bus (Spin variables)

The bus component, `plasma-core-core`, reads its settings as Spin variables. They are declared in the `[variables]` table
of `deploy/single-box/spin.toml`. You can set them in that file, or as `SPIN_VARIABLE_<NAME>` environment variables
when you run `spin up`. `gen-bootstrap` writes a `bootstrap.env` with all of them for the single-box example.

Source: `core/plasma-core-core/src/lib.rs`.

| Name | Default | Meaning |
| --- | --- | --- |
| `bus_id` | `single-box` | The bus's name. It is signed into every request and checkpoint, so a request for one bus is refused by another. |
| `bootstrap_pin` | required | 32 bytes, hex. The hash that pins the registry's first entry, the admins entry. Clients check the registry against it. |
| `ledger_key` | required, secret | The bus's ledger signing key. |
| `bootstrap_entries` | empty | Signed registry entries, encoded. The bus applies them only when the registry has no admins entry yet, which is on first start. |
| `auditors` | empty | Identities allowed to read the ledger (`ledger_get`) and post checkpoints (`checkpoint_put`). |
| `checkpoint_key` | empty | The checkpoint verifier key in signed-note form. Only the first key is used. |
| `witness_keys` | empty | Witness verifier keys. The bus serves them to clients so they can check cosigned checkpoints. |
| `audit_mode` | `off` | `off`, `accept` or `required` ([protocol §6.4](../spec/protocol.md#64-audit-on-every-send)). `accept` takes the audited form from the `audit_canary` identities; `required` refuses a sealed direct send without it. Any other value stops the bus (`config_invalid`). |
| `audit_canary` | empty | Comma-separated identities for an `accept` trial: an audited send is taken only when both sender and recipient are listed. |
| `audit_readers` | empty | Identities allowed to read audited messages and audit keys. Each must also be in `auditors`. |
| `hold_enabled` | `false` | `true` turns on `hold`, with which a sidecar renews the lease on a message its agent has not finished, so that long work does not run into the delivery limit ([protocol §8.5](../spec/protocol.md)). The age limit still ends the message. Turn it on only after every reader of the ledger knows the `hold` entry: an older verifier rejects the ledger at the first one. While it is `false` or unset the bus answers `not_implemented` and the sidecar carries on without it. Any other value stops the bus (`config_invalid`). |
| `topics_enabled` | `false` | `true` turns on topics and the per-agent cubby (`topic_op`). While it is `false` or unset, the bus refuses every topic and cubby action (`not_implemented`) and leaves stored topics as they are. Any other value stops the bus (`config_invalid`). |

These are fixed in code and are not variables. They are listed so you know what to expect.

| Setting | Value | Source |
| --- | --- | --- |
| Request timestamp window | ±60 s | `proto/plasma-core-proto/src/validate.rs` (`TS_WINDOW_S`) |
| Warming period of a fresh database | 60 s from the first request | `proto/plasma-core-proto/src/validate.rs` (`WARMING_MARGIN_S`) |
| Delivery lease | 1800 s | `core/plasma-core-core/src/bus.rs` (`Config::new`) |
| Deliveries before dead-letter | 5 | `core/plasma-core-core/src/bus.rs` (`Config::new`) |

The component has no outbound network access (`allowed_outbound_hosts = []`) and serves `POST /v1/<op>` only. Other
paths return 404 and other methods return 405.

## Store backend

The bus component stores everything through Spin's SQLite interface (`sqlite_databases = ["default"]` in
`spin.toml`). You choose where that database lives with Spin's runtime configuration, not with a bus setting.

| Backend | How to select it | Notes | Source |
| --- | --- | --- | --- |
| Spin local SQLite | The default. No runtime config needed. | One file on the host running Spin. Used by the single-box example. | `core/plasma-core-core/src/spin_store.rs` |
| `plasma-core-store-server` | Spin runtime config with `type = "libsql"`, `url = "http://<host>:8080"` and a `token` minted for the bus identity. | A separate server holding one encrypted database (libSQL/Turso). See [plasma-core-store-server](#plasma-core-store-server). | `store/plasma-core-store-server/` |

To mint a token for the store server, an example shows the shape. It is not an issuer:

    cargo run -p plasma-core-store-server --example mint-token -- --key-file <key> --identity bus \
      --audience <aud> --caps bus

The audience is printed by the store server when it first starts.

## plasma-mcp sidecar

The sidecar binary is `plasma-core-sidecar`. Each setting can come from a command-line flag, from `config.toml` in the
sidecar home, or from an environment variable. **A flag wins over `config.toml`, and `config.toml` wins over the
environment.** An empty environment variable or an empty value in `config.toml` counts as not set. An unknown flag is
a usage error (exit code 2).

Source: `sdk/plasma-core-sidecar/src/settings.rs` and `sdk/plasma-core-sidecar/src/config.rs`.

| Setting | Flag | `config.toml` key | Environment | Default | Meaning |
| --- | --- | --- | --- | --- | --- |
| Home directory | `--home DIR` | n/a | `PLASMA_CORE_HOME` | `$HOME/.plasma-core` | Holds `config.toml`, `keys/` and `journal.sqlite`. |
| Identity | `--id NAME` | `id` | `PLASMA_CORE_ID` | required | This agent's name in the registry. |
| Bus URL | `--bus URL` | `bus` | `PLASMA_CORE_BUS_URL` | required | Base URL of the bus. Requests go to `<URL>/v1/<op>`. |
| Bus id | `--bus-id ID` | `bus_id` | `PLASMA_CORE_BUS_ID` | required | Must match the bus's `bus_id`. |
| Bootstrap pin | `--bootstrap HEX` | `bootstrap` | `PLASMA_CORE_BOOTSTRAP` | required | 32 bytes, hex. Must match the bus's `bootstrap_pin`. |
| Checkpoint key | `--checkpoint-key K` | `checkpoint_key` | `PLASMA_CORE_CHECKPOINT_KEY` | not set | Checkpoint verifier key. |
| Witness keys | `--witness-keys K[,K...]` | `witness_keys` (list) | `PLASMA_CORE_WITNESS_KEYS` (comma-separated) | not set | Witness verifier keys. With both checkpoint and witness keys set, the sidecar can check checkpoint finality. Without them it logs that finality cannot be checked. |
| Task classes | n/a | `classes` (list) | n/a | `none` | The first entry is used. It must match `[a-z0-9_-]{1,32}`; an invalid value falls back to `none`. |
| Audit mode | n/a | `audit_mode` | `PLASMA_CORE_AUDIT_MODE` | `off` | `off`, `accept` or `required`; any other value stops plasma-mcp. Set it to match the bus. For this setting `config.toml` is read first, then the environment. |
| Audit canaries | n/a | `audit_canary` (list) | `PLASMA_CORE_AUDIT_CANARY` (comma-separated) | not set | As on the bus. Used only in `accept`. |

`config.toml` is a strict subset of TOML: plain `key = value` lines, strings and lists of strings. Unknown keys,
unknown tables, dotted keys and inline tables are refused with the line number. The tables `[keys]` (`kek`),
`[attestation]` (`plugin`) and `[hooks]` (`on_item`) are accepted by the parser but do nothing yet.

### Commands

| Command | What it does |
| --- | --- |
| `init [settings flags]` | Creates the home and `keys/` (mode 0700), generates `keys/sig.key` and `keys/kem.key` if they are missing (it never overwrites them), writes `config.toml` (mode 0600) if the home is new, and opens `journal.sqlite`. Prints the identity, settings and key ids. It refuses a flag that conflicts with an existing `config.toml`. |
| `enrol request [--att FILE] [--out FILE] [--ts UNIX]` | Writes an enrolment request for this identity. Default output is `<home>/enrol-request.cbor`. |
| `enrol submit <entry.cbor>` | Checks an admin-signed registry entry against this identity's keys and posts it to the bus. |
| `run [settings flags] [--mcp-stdio] [--socket PATH]` | Runs the sidecar. Give `--mcp-stdio`, `--socket` or both. |
| `decode <message.cbor> [--body]` | Prints a message's header. With `--body` it also opens the body with this identity's key and prints it fenced. |
| `verify <message.cbor>` | Checks a message envelope and prints a verdict and the sender's chain state. It never prints the body. |
| `version`, `help` | Print the version or usage. |

### `run` options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--mcp-stdio` | off | Serve MCP (protocol 2025-06-18) on stdin and stdout. The process stops when stdin closes. |
| `--socket PATH` | off | Also serve the same JSON-RPC on a Unix socket with mode 0600. At most 16 connections at once. |

While running, the sidecar checks in with the bus about every 60 s and refreshes its registry view about every 10
minutes.

### Files in the home directory

| Path | Meaning |
| --- | --- |
| `config.toml` | Settings, mode 0600. |
| `keys/sig.key` | Ed25519 signing seed, 32 bytes hex, mode 0600. |
| `keys/kem.key` | X-Wing encryption seed, 32 bytes hex, mode 0600. |
| `journal.sqlite` | The sidecar's local journal. It recovers its state from it on restart. |

The sidecar refuses a key file whose mode lets the group or others read it.

Exit codes: 0 done, 1 refused, 2 usage error.

## plasma-core-checkpoint

Reads the bus ledger, signs a checkpoint of it as a C2SP signed note, optionally gets it cosigned by a witness, and
posts it to the bus. The identity it uses must be listed in the bus's `auditors`.

Source: `tools/plasma-core-checkpoint/src/main.rs`.

| Command | What it does |
| --- | --- |
| `keygen <dir>` | Writes a new `identity.seed` and `checkpoint.seed` in `<dir>`. It refuses to overwrite them. |
| `show --identity F --checkpoint-key F --name N --checkpoint-name CN --bus-id B` | Prints the enrolment material (keys and proof of possession) and the `checkpoint_key` string for the bus. |
| `once [flags]` | Publishes one checkpoint and exits. |
| `run [flags]` | Publishes a checkpoint every `--interval` seconds. |

| Flag (`once`, `run`) | Default | Meaning |
| --- | --- | --- |
| `--bus URL` | required | Bus base URL. |
| `--bus-id B` | required | The bus's `bus_id`. |
| `--name N` | required | The auditor identity's name in the registry. |
| `--identity F` | required | Seed file for that identity. |
| `--checkpoint-key F` | required | Seed file for the checkpoint signing key. |
| `--checkpoint-name CN` | required | The key name used in the signed note. |
| `--ledger-pk HEX` | required | The bus's ledger public key. Entries not signed by it are refused. |
| `--state DIR` | required | Where the last checkpoint and `checkpoint.note` are kept. |
| `--witness-cmd CMD` | not set | A command run with `sh -c`. It reads the note on stdin and writes the cosigned note on stdout. |
| `--interval SECS` | `300` | Time between checkpoints in `run` mode. |

The note's origin is `plasma-core/<bus_id>/ledger`. Exit codes: 0 done, 1 refused (in `once` mode), 2 usage error.

## plasma-core-witness

Cosigns checkpoints. It keeps the last checkpoint it signed for each origin and refuses one that does not extend it.

Source: `tools/plasma-core-witness/src/main.rs`.

| Command | What it does |
| --- | --- |
| `keygen <dir>` | Writes a new `witness.seed` in `<dir>`. It refuses to overwrite it. |
| `show --key F --name N` | Prints the `witness_keys` string for the bus. |
| `serve [flags]` | Reads one checkpoint note on stdin, checks it, and writes the cosigned note on stdout. This is what `--witness-cmd` runs. |

| Flag (`serve`) | Default | Meaning |
| --- | --- | --- |
| `--key F` | required | Witness seed file. |
| `--name N` | required | Witness key name. |
| `--state DIR` | required | Where the witness records the latest checkpoint per origin. |
| `--origin O=K` | required, repeatable | An origin it will cosign for, with that origin's checkpoint verifier key, e.g. `plasma-core/single-box/ledger=<key>`. |
| `--git` | off | Commit every cosigned note to git in the state directory. |

Exit codes: 0 cosigned, 1 refused, 3 conflict, 4 fork detected.

## plasma-core-store-server

Serves one encrypted database to one bus over the libSQL HTTP protocol. Configuration is by environment only. Settings
that protect the data have no default.

Source: `store/plasma-core-store-server/src/main.rs`.

| Environment | Default | Meaning |
| --- | --- | --- |
| `PLASMA_CORE_STORE_DB` | required | Path of the database file. |
| `PLASMA_CORE_STORE_KEY_FILE` | required | Database encryption key: 64 hex characters, not readable by group or others. |
| `PLASMA_CORE_STORE_IDENTITIES` | required | File with one `identity <64 hex>` line per bus identity allowed to connect. Public keys only. |
| `PLASMA_CORE_STORE_DATABASE` | required | This database's name. Tokens must name it in their audience, so a token for another database is refused. |
| `PLASMA_CORE_STORE_LISTEN` | `127.0.0.1:8080` | Listen address. |
| `PLASMA_CORE_STORE_CIPHER` | `aes256gcm` | `aes256gcm` or `aegis256`. |
| `PLASMA_CORE_STORE_MAX_STREAMS` | `64` | Maximum concurrent streams. |

`GET /health` returns `200 ok`. It needs no token and does not touch the database.
