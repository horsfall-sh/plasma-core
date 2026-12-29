# memory: the agent memory server

> **This is the older memory server.** It is kept through 1.4 for those who run it. New users should take
> [Plasma Memory](https://github.com/horsfall-sh/plasma-memory).

> **Where this runs.** The memory server is meant for a distributed deployment (Kubernetes or a set of hosts), as one shared service every agent can reach. See
> [Where it is meant to run](../README.md#where-it-is-meant-to-run) in the root README for what runs where and the
> minimum layout.

A small [Spin](https://developer.fermyon.com/spin) component (Rust, `wasm32-wasip2`)
that gives a fleet of agents one shared, searchable memory over MCP. Agents
write short notes ("memories"), recall them by meaning, and read a compact
context pack at the start of a session.

- **Server:** `claude-memory` v1.5.0, a Spin HTTP component speaking MCP.
- **Store:** Redis Stack (RediSearch with HNSW vector index).
- **Embeddings:** Ollama with the `embeddinggemma` model (768 dimensions).
- **Licence:** AGPL-3.0-only, like the rest of plasma-core.

## Embedding model (read this first)

We run **EmbeddingGemma**: Ollama tag `embeddinggemma`, about 620 MB, **768
dimensions**.

- Query prefix: the default `"task: search result | query: "`. Document prefix:
  **off** (empty).
- Pull it with `ollama pull embeddinggemma`.
- The model is not shipped here. It comes under Google's Gemma terms, which you
  accept when you pull it.
- Changing the model or the dimension needs a **full re-embed** of the store
  (the same goes for `doc_prefix`).
- `spin.toml` comments cite an `EMBEDDING-EVAL.md`; it is not shipped. EmbeddingGemma
  was chosen as a small model that runs on CPU and gives good recall at 768 dimensions.

## What you need

| Piece | Purpose | Notes |
|---|---|---|
| Spin 4.x | runs the wasm component | the e2e rig downloads v4.2.6 |
| Redis Stack | storage and vector search | 7.4.x; plain Redis lacks RediSearch and will not work |
| Ollama | embeddings | `ollama pull embeddinggemma` (see "Embedding model" above) |
| Rust + `wasm32-wasip2` target | build | `rustup target add wasm32-wasip2` |
| bash, curl, jq, python3 | e2e scripts | only for tests |

## Build

    cd memory
    cargo build --target wasm32-wasip2 --release
    # output: target/wasm32-wasip2/release/claude_memory.wasm

## Configure

Settings are Spin variables in `spin.toml`. Secrets come from your Spin
variable provider (environment, Kubernetes secret, vault); never commit them.

| Variable | Secret | Default | Meaning |
|---|---|---|---|
| `bearer_token` | yes | none | legacy shared token (see Auth) |
| `bearer_token_sha256` | yes | none | alternative: SHA-256 of the token, 64 lower-case hex digits. Set only one of the two |
| `relay_token` | yes | none | token for the relay door; must differ from the legacy token |
| `ollama_url` | no | `http://ollama.claude-memory.svc.cluster.local:11434` | embedder endpoint |
| `redis_address` | no | `redis://redis.claude-memory.svc.cluster.local:6379` | store endpoint |
| `embed_model` | no | `embeddinggemma` | embedding model |
| `embed_dim` | no | `768` | vector size; must match the model |
| `query_prefix` | no | `task: search result \| query: ` | prepended to queries before embedding |
| `doc_prefix` | no | empty | prepended to stored text; changing it needs a full re-embed |
| `caller_headers` | no | `required` | `required` or `off` (see Auth) |
| `bus_url` | no | `http://not-configured.invalid` | optional message-bus endpoint; never set it to an empty string |
| `bus_token` | yes | none | token for the bus, if used |
| `index_shared_by` | no | none | label recorded on shared index entries |

`spin.toml` restricts outbound traffic to `ollama_url`, `redis_address` and
`bus_url`; if you change those hosts, `allowed_outbound_hosts` follows them.

## Auth: two doors

1. **Legacy door.** One shared bearer token (`bearer_token`, or its hash in
   `bearer_token_sha256`). Caller identity headers are ignored here, and writes
   made through it are marked *unverified*.
2. **Relay door.** A separate `relay_token`, meant for a trusted relay in front
   of the server. Through it the headers `x-verified-identity`,
   `x-ledger-entry` and `x-caller-squire` are believed and stored with writes.

`caller_headers` defaults to `"required"`, which shuts the legacy door: only the
relay's token is served, so set `relay_token`. For a trial with no relay, set
`caller_headers = "off"` explicitly to open the legacy door. (An empty value
also opens it; set `required` or `off` rather than leaving it empty.) The hash form is plain unsalted SHA-256, so use
it only with a random token of 32 bytes or more.

## Run it

Kubernetes manifests are in `deploy/` (`base/` has the SpinApp, services,
Redis, Ollama, volume claims, network policy and disruption budgets;
`autolearn/`, `distiller/` and `metrics/` are optional add-ons). They are
written with placeholders (see the list below) but are copied from a working
deployment, so read every value before applying. Placeholders: image `registry.example.com/claude-memory/claude-memory:1.5.0`,
documentation-range addresses (`192.0.2.x`) and a `token` key read from a
Kubernetes secret. Replace the registry, the load-balancer address and the
storage class with your own, and create the secret yourself:

    kubectl create namespace claude-memory
    kubectl -n claude-memory create secret generic claude-memory-auth \
      --from-literal=token="$(openssl rand -hex 32)"

(The SpinApp manifest reads key `token` from the secret `claude-memory-auth`.) For a
non-Kubernetes run, start Redis Stack and Ollama, then `spin up` with the
variables above set as `SPIN_VARIABLE_*` environment variables.

## Connect one agent

The server speaks MCP over HTTP. Point your MCP client at the service URL with
the bearer token as an `Authorization: Bearer ...` header. Tools exposed:

`memory_remember`, `memory_recall`, `memory_nn`, `memory_delete`,
`memory_stats`, `memory_by_ledger`, `memory_episodes_since`,
`memory_ingest_episode`, `memory_session_brief`, `context_pack`,
`knowledge_route`, `artifact_index_put`, `artifact_search`,
`memory_candidates`, `memory_distill_candidate`, `memory_resolve_candidate`,
`memory_promote`, `memory_rollback_promotion`.

Memories live in a scope: `project-a`, `project-b`, `project-c`, `project-d`,
`site` or `team`. These are neutral placeholders; rename them in
`src/ontology.rs` for your own projects. `project-b` ships disabled
(`is_enabled`) as an example of a scope held back until you decide otherwise.
`seed/corpus.jsonl` holds a few neutral example entries for the first load.

## Run the tests

Unit tests (no services needed):

    cd memory && cargo test

End-to-end (needs network access to fetch Spin and Redis Stack, and a prior
wasm build):

    cd memory
    e2e/up.sh        # throwaway Redis Stack on :16379, Spin on :3999, stub embedder on :11434
    e2e/e2e.sh
    e2e/e2e-callers.sh
    e2e/e2e-doors.sh
    e2e/e2e-settings.sh

`E2E_HOME` (default `~/.local-e2e`) is where the rig keeps its downloads. The
rig uses fixed throwaway tokens and a stub embedder, so it checks behaviour,
not embedding quality.

## Scopes

Memories are filed under a scope: `site` (the default), `team`, and the project scopes
`project-a`, `project-c` and `project-d`. `project-b` is the **isolated** scope: it is disabled
on the server, and the distiller and harvester refuse to send it.

Clients pick a scope from the working directory or transcript path with ONE map,
`scripts/scope-map.sh`, which matches substrings of the path. **The keywords it ships with
(`project-a`, `project-b`, `project-c`, `project-d`, `team`) are placeholders.** If none of them
occurs in your directory names, every path is filed as `site`, and the isolated scope fails
OPEN: its transcripts are sent as ordinary site memories. Before you run the harvester,
the distiller or the autolearn job:

1. Set the keywords to substrings of your own directory names, either by editing the top of
   `scripts/scope-map.sh` or with the environment variables `SCOPE_KW_ISOLATED`, `SCOPE_KW_A`,
   `SCOPE_KW_C`, `SCOPE_KW_D` and `SCOPE_KW_TEAM`.
2. Set `AUTOLEARN_SCOPES` (cronjob env, distiller default) to the scopes you actually use.
3. Run `scripts/test-scope-map.sh` and add a case for each of your real paths.

The isolated keyword is matched first, so isolation beats any other keyword in the same path.
`MEMORY_SCOPE`, when set, overrides the map.

## Known limits

Read these before relying on it.

- **Recall can return stale entries.** An entry is only superseded when it
  carries a subject and relation that match a newer one. Entries without them
  are never superseded, and nothing expires: there is no TTL. Superseded
  entries are hidden by default and shown only with `include_history`.
- **The legacy door is a shared secret.** One token for every caller, writes
  through it are unverified, and the optional hash is unsalted SHA-256. Use
  the default `caller_headers = "required"` with a relay for anything beyond a
  trusted network; `off` is for trials.
- **Manifests are a starting point, not a hardened deployment.** Redis and Ollama
  images are digest-pinned in `base/` (only `deploy/ollama-deployment.json`
  uses `:latest`). Redis has no password: `base/61-netpol-redis-ingress.yaml`
  is the only rule on who may call it, and it needs a network plugin that
  enforces NetworkPolicy. Redis has resource limits and a real readiness probe;
  pod disruption budgets exist (`base/70-pdbs.yaml`), but replicas are single
  and volumes depend on node placement.
- **Some docs under `deploy/` link to design documents that are not shipped
  here.** Treat those links as dead.
- **The e2e rig downloads binaries** (Spin, Redis Stack) from the internet, so
  it will not run in a sealed CI.
- **Scope names were generalized.** A store written with other scope names
  needs migration before this build can read it.
- **Changing `embed_model`, `embed_dim` or `doc_prefix` needs a full re-embed**
  of the store.
- **This tree has been rewritten and anonymized for publication.** The result
  was checked by scan and review; confirm a build and the tests on your side
  before trusting it.
