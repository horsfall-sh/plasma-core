# claude-memory — Ollama deployment

`ollama-deployment.json` is an example Ollama deployment in the `claude-memory`
namespace. It serves the `claude-memory` MCP (embeddings, `embeddinggemma`). It
also lists a few extra models only as examples; the memory server needs just
`embeddinggemma`. Prefer `base/40-ollama.yaml`, which pins the image by digest;
this JSON uses `:latest`.

## WARNING: this Deployment has no node pin

It has no `nodeSelector`, no node affinity and `resources: {}`. With
`OLLAMA_KEEP_ALIVE=-1` and `OLLAMA_MAX_LOADED_MODELS=6`, loaded models are never
released and can reach tens of GB. Pin it to a node with enough memory and give
it a memory limit before use (`base/40-ollama.yaml` does both).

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

## Autolearn secrets and settings (names only)

The optional `autolearn/` CronJob reads two Kubernetes Secrets that you create
yourself: `git-deploy-key` (key `id_ed25519`, a read-only deploy key for your
repository) and `claude-memory-token` (key `token`, the memory server token). It
also reads the ConfigMap `git-identity` (key `user.email`). Set `REPO_URL` to
the repository it should read. No values are shipped.
