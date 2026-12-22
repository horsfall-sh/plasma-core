# plasma-agent

A small, provider-neutral tool-loop agent that takes tasks from bus mail and
answers in the same thread. Python 3.12. The library is stdlib-only; the
Anthropic provider needs the `anthropic` SDK (pinned with hashes in
`requirements.txt`).

| Module | What it does |
|---|---|
| `providers` | `AnthropicProvider` (official SDK: adaptive thinking, effort, strict tools, automatic prompt caching) `OpenAIChatProvider` (any OpenAI-compatible `/chat/completions` with tool calls: vLLM, LM Studio) and `OllamaChatProvider` (Ollama's native `/api/chat`: think off, keep_alive, num_ctx, backoff on a busy or loading server). |
| `loop` | `Agent.run_task`: the tool loop. It checks the caps before every call and settles every call in the spend ledger. It stops at a turn boundary on interrupt, cancel or timeout. |
| `spend` | `SpendLedger`: an append-only JSONL record of USD spend. Each call is reserved at its worst case before it runs and settled after. It enforces a total hard stop and an adaptive daily cap, and it writes the burn line. |
| `pricing` | Per-model prices. An unknown model is refused (fail closed). |
| `tools` | `Workspace`: file tools confined to one clone, with `.git` read-only. `run` takes an argv list with no shell, a scrubbed env and a command allowlist. `git push` is only allowed to a branch with the required suffix. |
| `runner` | Runs the tools in a separate process or container behind a unix socket. |
| `service` | The mail side: async receipts, progress, cancel, measured timeouts, results by reference, the daily report. |
| `pace` | The measured speed for each agent: ETA and timeout. |
| `bus` | A minimal client for the local bus helper's MCP socket. |

## Quick start (local trial)

```sh
pip install --require-hashes -r requirements.txt
python3 examples/api-agent/agent.py \
    --provider anthropic --model claude-sonnet-5-5 --key-file /run/secrets/key \
    --workspace /tmp/trial-clone --unsafe-in-process --ledger /tmp/agent/spend.jsonl \
    --total-stop 20 --target-date 2026-12-31 --push-suffix=-agent \
    --allow-from lead --sock "$PLASMA_BUS_SOCK"
```

Local model (no cost; tokens and latency are still recorded):

```sh
python3 examples/api-agent/agent.py --provider ollama \
    --base-url http://ollama:11434 --model <model> \
    --tools-sock /run/tools/sock --ledger /data/spend.jsonl --total-stop 0 \
    --target-date 2026-12-31 --push-suffix=-agent --allow-from lead
```

`--workspace` runs the tools **in the agent's own process**, so code the model
runs **can read the API key**. It therefore needs `--unsafe-in-process`. Use it
for local trials only, with a throwaway key, on a clone with nothing you need to
protect. In a pod, use `--tools-sock` and a runner container (next section).

The total stop, the target date and the push suffix have no defaults: each
deployment states its own. `--report-to` is off unless given.

`OpenAIChatProvider` warns at start if it would send a key over plain `http` to
a host that is not loopback.

Use `--provider ollama` for Ollama rather than its `/v1` endpoint: `/v1` ignores
`think` and `num_ctx`, so a thinking model spends its output budget thinking. The
native provider sends `think: false` (`--think` turns it on), `keep_alive` (default
`2m`) and `num_ctx` (default 8192; the server may cap it lower). On a busy or
loading server (HTTP 429/500/502/503, a refused connection or a timeout) it waits
10, 30, 90 and then 180 s, retrying after each wait, and then fails the turn at $0. Each try waits at most
300 s, so one model call takes at most 5 × 300 + 310 s, about 30 minutes. Count that
against the bus lease (see the Lease row below).
A short `keep_alive` means an idle agent gives the model slot back
instead of holding it, which matters on a server that loads one model at a time.
Every call logs `ollama_call` with `load_s`: the time Ollama spent loading the
model, which measures the cost of a model switch.

## Deployment shape and residual risk

The model's `run` tool executes code. Anything that code can read, the model
can read. So the pod splits into:

- **The loop container.** It holds the API key (a mounted Secret *file*, read
  once, whitespace stripped, never logged) and the bus socket. It runs no tool
  code.
- **The runner container** (`python3 -I -m plasma_agent.runner --sock ...
  --workspace ...`). It holds the work clone and the git push credential. It
  has **no** API key and **no** bus socket. Its socket is mode 0660 on a shared
  emptyDir.

The residual risks are:

- Code run by the model can use the runner's git credential within that
  credential's own scope. The push-suffix rule is enforced in the tool layer,
  not by the git server, so scope the credential to the agent's branches
  server-side.
- Tool output goes back to the provider. Anything the clone contains is sent to
  the model API.
- Secrets the loop knows are redacted from tool output and results. A secret
  the loop does not know (for example one inside the clone) is not.
- Network policy is per pod, so the runner shares the pod's egress. Whatever
  hosts the pod may reach, code run by the model may reach too. Keep the pod's
  egress to what the loop needs.
- `git fetch` and `git push` may name only the one configured remote
  (`--remote`, default `origin`), with no options; a push must be exactly
  `<remote> HEAD:<branch><suffix>`.

## Spend controls

Every model call goes through `SpendLedger.reserve(worst_case)`. The call is
refused if the total stop (`--total-stop`) or today's cap would be crossed.

- **Daily cap.** The cap is `max(day_floor, pace_factor × remaining / UTC days
  left to the target date)`. It is fixed at the first touch of each UTC day and
  logged as a `day_cap` record. `--pace-factor` defaults to `1.0`, which spreads
  the credit to `--target-date`; a factor above 1.0 front-loads and exhausts the
  budget before that date. An underspent day raises the later caps automatically.
  Because the cap is fixed at the day's first touch, **lowering `--pace-factor`
  takes effect at the next UTC day, not on restart** — a worker that has already
  logged today's `day_cap` keeps it.
- **One worker per ledger.** The cap is enforced per ledger file, and
  `SpendLedger` assumes one process writes it. There is no cross-process or
  fleet-wide counter, so N workers each get a full cap and the effective spend is
  N × the cap. Only one API worker is expected to run; **starting a second one
  reopens the budget review** and needs a shared counter first.
- **Task caps.** `--task-usd-cap` and `--task-token-cap` limit a single task.
  The token cap counts input, output and cache-write tokens, not cache reads: a
  cache read re-reads a prefix already counted when it was written, and its cost is
  already in the USD cap.
- **Output limit.** A reply cut off by the output limit is answered with "continue"
  up to 3 times per task, and the pieces are joined into one report. A cut-off tool
  call cannot be continued and ends the task with status `max_tokens`.
- **Settling.** After the call the reservation is settled to the measured cost
  from the response's `usage`. The cost includes cache reads and writes, and
  1-hour cache writes are priced separately.
- **Billing errors.** An API error status is settled at $0. Any other error
  might still have been billed, so it is settled at the worst case.
- **Crashes.** After a crash, an unsettled reservation keeps counting at its
  worst case. A torn last line (a crash mid-write) is cut off at the next start,
  before anything is appended.
- **Over-reserve.** A settled cost above its reservation is logged
  (`settle_over_reserve`).

Every result ends with a spend line. A daily fyi carries yesterday's spend and
a burn line: spent, remaining, days left, and whether spend is on pace.

### Patch-out mode (no git network)

Run the runner with `--no-remote` and the loop with `--patch-out`. Then the
runner holds no git credential and needs no git egress at all:

- `git fetch` and `git push` are refused in the tool layer, and the system
  prompt tells the model to commit on a suffix branch and not to push.
- At task start the loop asks the runner for HEAD (the `mark` op) and keeps
  that sha itself. At the end, whatever the status, it hands the sha back and
  asks for `git format-patch --stdout --binary` of base..HEAD (the `patch` op),
  so the runner holds no state between the two. Ops go over the same socket but
  are not model tools: the model cannot call them.
- The runner runs code the model wrote, so the loop treats its answer as
  untrusted: base must be the sha it marked, head a 40-hex sha, the commit
  count an int that agrees with the patch being empty or not, and the dirty
  flag a bool. Any mismatch drops the patch with a "patch not returned"
  warning. The size and sha256 in the summary are computed by the loop.
- A range holding a merge commit is refused (a patch cannot carry it). A HEAD
  that does not descend from the base gives a warning.
- The patch rides in the task reply after the line
  `----- patch (git format-patch mbox) -----`. A summary line right after the
  status gives the commit count, base..head, the size and a sha256. A result
  above `--inline-max` is kept by reference like any other: the head is the
  report, and the patch is in the parts that `FETCH` returns.
- A patch over 2 MB is refused, not cut. Uncommitted changes are not in the
  patch, and the result warns about them. If a secret the loop knows is
  redacted from the patch, the sha256 is of the redacted text and the result
  warns that it may not apply.
- If the mark fails, the task is not started (`runner_error`, no model call).
- The socket line cap (4 MB) is on the JSON-encoded answer, so a patch heavy in
  escaped bytes can hit it before the 2 MB patch cap. It is refused the same way.

The patch is the model's output: whoever applies it (`git am` onto a suffix
branch in a scratch clone) reviews it like any other untrusted change.

The clone itself must reach the runner without git network, for example from a
`git bundle` placed on a volume by the operator before start.

## Async task semantics

These are for slow agents, such as a local model taking minutes per task.

| Piece | Behaviour | Needs the bus core? |
|---|---|---|
| Accepted receipt | An fyi to the sender: ETA, timeout, heartbeat interval, how to cancel. | No: sent as its own message. A step in the task's thread needs core. |
| Progress | An fyi every `--heartbeat-s`: elapsed time, model calls, ETA, spend. | Same as the receipt. |
| Cancel | `CANCEL <task id, 6+ hex>` stops the running task at its next turn boundary, or drops it from the queue. | No |
| Status | `STATUS` gives the state, task progress, queue, spend and burn line, without a model call. | No |
| Deadline | Mail the bus marks as past its deadline is refused. The `TIMEOUT <s>` and `DEADLINE <ISO-8601 Z>` directives shorten the timeout. | Reading the item's own deadline needs the core item fields. |
| Timeout | Measured for each agent: 4 × p90 of past successful tasks, clamped to [`--min-timeout`, `--max-timeout`]. The ETA is the median of the last 20. | No |
| Result by reference | A result above `--inline-max` bytes (default 12000) is stored on the data volume and the reply gives the head, size, sha256 and part count. `FETCH <id> <n>` returns part n (12000 bytes). Every reply fits the bus client's 16 KiB render limit; a larger body would reach the reader only as a placeholder. | No |
| Redelivery | Durable: started and answered task ids are kept on the data volume (`tasks/`, mode 0600). A redelivered answered task gets its stored reply again; one that started before a restart and never finished is refused, never re-run. While running, a redelivery is ignored. | No |
| Lease extension | The sidecar renews the lease on a task that is not yet done, on a bus with `hold_enabled`. The bus's age limit (24 hours or the message's later deadline) still ends it. On a bus without it, keep `--max-timeout` below the bus lease × its max deliveries, or a long task can be dead-lettered while it runs. | No |

A one-line body that starts with `STATUS`, `CANCEL` or `FETCH` is always
handled as control mail and never becomes a model task. A malformed one is
refused.

## Tests

```sh
python3 -m unittest discover -s tests -t .
```
