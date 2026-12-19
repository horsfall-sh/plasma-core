# claude-memory — Ollama deployment

`ollama-deployment.json` is the (previously imperative — `kubectl apply`'d
with no committed source) Ollama deployment in the `claude-memory`
namespace, captured to version control on 2026-07-09. Runs on the 64 GB
node (node-b) — but see the warning below: **nothing enforces that.**
Serves both the `claude-memory` MCP (embeddings,
`embeddinggemma`) and the **`local-ai-team`** knowledge router (its
expert models: `llama3.2:3b`, `llama3.1:8b`, `qwen2.5-coder:7b`).

## WARNING — "runs on node-b" is accidental, not declared

Measured 2026-11-01: this Deployment has **no `nodeSelector` and no node
affinity**, and `resources: {}` — no request, no limit. It is on node-b
today by scheduler luck, and the statement above is true only until the
next reschedule.

That matters because `OLLAMA_KEEP_ALIVE=-1` + `OLLAMA_MAX_LOADED_MODELS=6`
means loaded models are **never released**: measured 5 740 MiB resident
with 2 of 7 models loaded, and a worst case near **34 GB**. node-b has
62 GiB; **every other node has 19 GiB**. If this pod reschedules off
node-b it OOMs that node and takes its neighbours with it.

Pinning it (and giving it a memory limit) is Stage B1 of
[`docs/pm/specs/memory-team-hardening.md`](../../docs/pm/specs/memory-team-hardening.md)
— it needs a pod restart, so it is operator-gated.

## The warm-fix env vars (load-bearing — don't drop them)

```
OLLAMA_MAX_LOADED_MODELS = 4      # keep all expert models resident at once
OLLAMA_KEEP_ALIVE        = -1     # never unload
```

**Why:** CPU-only Ollama defaults to evicting all but one model, so the
router's expert-switches (categorize→summarize→code…) each forced a
5–8 B model reload — requests timed out under back-to-back load
(observed 2026-07-08). The four models total ~13 GB, trivially warm in
64 GB. These two vars keep them all loaded (`ollama ps` → `UNTIL:
Forever`), so switching experts is instant.

Considered but **not** chosen: a distributed one-model-per-node Ollama
fleet (would add CPU parallelism but isn't warranted given the 64 GB
headroom on one node). See `local-ai-team` STATE §3 if revisited.

## Apply

```sh
kubectl apply -f ollama-deployment.json
```

Image is `ollama/ollama:latest` (as captured; pin a digest if
reproducibility matters).
