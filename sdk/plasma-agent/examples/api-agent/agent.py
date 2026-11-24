#!/usr/bin/env python3
"""A plain tool-loop agent that takes its tasks from bus mail and answers in the same thread.

  python3 agent.py --provider anthropic --model claude-sonnet-5-5 --key-file /run/secrets/key \
      --tools-sock /run/tools/sock --ledger /data/spend.jsonl --total-stop 50 \
      --target-date 2026-12-31 --push-suffix=-agent --allow-from lead

Only `request` or `handoff` mail from an --allow-from sender becomes a task; anything
else is refused with a short reply. STATUS, CANCEL <id> and FETCH <id> <n> are
answered by the loop itself (no model call), also while a task runs. Each task gets
an accepted receipt with an ETA, progress every --heartbeat-s, a measured timeout,
and a result in its thread with a spend line (by reference above --inline-max).
A daily report with a burn line goes to --report-to after --report-at (UTC).
See plasma_agent/service.py for the async semantics.
"""
import argparse
import datetime as dt
import os
import signal
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))

from plasma_agent.bus import Bus  # noqa: E402
from plasma_agent.loop import Agent, log  # noqa: E402
from plasma_agent.pace import Pace  # noqa: E402
from plasma_agent.providers import AnthropicProvider, OllamaChatProvider, OpenAIChatProvider  # noqa: E402
from plasma_agent.spend import SpendLedger  # noqa: E402
from plasma_agent.runner import RemoteWorkspace  # noqa: E402
from plasma_agent.service import INLINE_MAX, Results, Service  # noqa: E402
from plasma_agent.tools import Workspace  # noqa: E402


def read_key(path):
    with open(path) as f:
        key = f.read().strip()
    if not key:
        raise SystemExit(f"key file {path} is empty")
    return key


def build_parser():
    """The CLI parser, extracted from main() so its DEFAULTS are testable.

    red-keep A-170 NIT-1: the 1.0 operational pace_factor lived only in this parser's
    default, with no test reading it, so mutating it back to 1.5 left the suite green. The
    parser is now reachable and test_agent_defaults asserts the default it actually produces.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", choices=["anthropic", "openai", "ollama"], default="anthropic")
    ap.add_argument("--model", default="claude-sonnet-5-5")
    ap.add_argument("--base-url", help="openai: e.g. http://ollama:11434/v1; ollama: http://ollama:11434")
    ap.add_argument("--keep-alive", default="2m", help="ollama: how long the model stays loaded after a call")
    ap.add_argument("--num-ctx", type=int, default=8192, help="ollama: context length (the server may cap it)")
    ap.add_argument("--think", action="store_true", help="ollama: let a thinking model think (off by default)")
    ap.add_argument("--key-file", help="file holding the API key (anthropic: required)")
    ap.add_argument("--effort", default="medium", choices=["low", "medium", "high"])
    ap.add_argument("--workspace", help="run the tools in-process on this clone (local trials only; "
                    "needs --unsafe-in-process: the tools can then read the API key)")
    ap.add_argument("--unsafe-in-process", action="store_true",
                    help="allow --workspace: tool commands run in this process, where the key is")
    ap.add_argument("--tools-sock", help="run the tools in a separate runner (plasma_agent.runner); required in a pod")
    ap.add_argument("--ledger", required=True)
    ap.add_argument("--total-stop", type=float, required=True, help="USD: no new spend once reached")
    ap.add_argument("--target-date", required=True, help="YYYY-MM-DD: the daily cap spreads the rest to here")
    ap.add_argument("--day-floor", type=float, default=20.0)
    # Daily cap = max(day_floor, pace_factor * remaining / days_left), fixed once per UTC day.
    # 1.0 spreads the credit to --target-date; a higher factor front-loads it and exhausts the
    # budget well before that date. 1.0 self-corrects: an underspent day raises the later caps
    # automatically. SpendLedger has NO default for this (NIT-2) - the value below is the only
    # operational source, which is why test_agent_defaults asserts it.
    ap.add_argument("--pace-factor", type=float, default=1.0,
                    help="daily-cap pace multiplier (1.0 lasts to --target-date; higher front-loads)")
    ap.add_argument("--task-usd-cap", type=float, default=3.0)
    ap.add_argument("--task-token-cap", type=int, default=1_000_000)
    ap.add_argument("--max-tokens", type=int, default=8000)
    ap.add_argument("--max-predict", type=int, default=1024,
                    help="ollama only: cap on num_predict per call (a CPU model is ~15 tokens/s)")
    ap.add_argument("--max-turns", type=int, default=40)
    ap.add_argument("--push-suffix", required=True, help="pushes go only to branches ending in this")
    ap.add_argument("--allow-from", action="append", default=[])
    ap.add_argument("--report-to", help="who gets the daily spend report (none if unset)")
    ap.add_argument("--remote", default="origin", help="the one git remote fetch/push may use")
    ap.add_argument("--patch-out", action="store_true",
                    help="no git network: the task's commits return as a patch in the reply "
                         "(run the runner with --no-remote)")
    ap.add_argument("--report-at", default="00:05")
    ap.add_argument("--sock", help="bus helper socket (default: $PLASMA_BUS_SOCK)")
    ap.add_argument("--heartbeat-s", type=int, default=120, help="progress fyi interval while a task runs")
    ap.add_argument("--inline-max", type=int, default=INLINE_MAX,
                    help="results longer than this many bytes are kept by reference")
    ap.add_argument("--default-eta", type=int, default=120, help="ETA before any task has been measured")
    ap.add_argument("--min-timeout", type=int, default=600)
    ap.add_argument("--max-timeout", type=int, default=3 * 3600)
    return ap


def main(argv=None):
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.max_predict <= 0:
        ap.error("--max-predict must be at least 1")
    if not a.allow_from:
        ap.error("--allow-from is required (who may send tasks)")

    secrets = []
    if a.provider == "anthropic":
        import anthropic
        if not a.key_file:
            ap.error("--key-file is required for the anthropic provider")
        key = read_key(a.key_file)
        secrets.append(key)
        provider = AnthropicProvider(anthropic.Anthropic(api_key=key, max_retries=2), a.model, a.effort)
    elif a.provider == "ollama":
        if not a.base_url:
            ap.error("--base-url is required for the ollama provider")
        provider = OllamaChatProvider(a.base_url, a.model, think=a.think, keep_alive=a.keep_alive,
                                      num_ctx=a.num_ctx, max_predict=a.max_predict, logger=log)
    else:
        if not a.base_url:
            ap.error("--base-url is required for the openai provider")
        key = read_key(a.key_file) if a.key_file else None
        secrets += [key] if key else []
        provider = OpenAIChatProvider(a.base_url, a.model, api_key=key)

    ledger = SpendLedger(a.ledger, total_stop=a.total_stop, target_date=dt.date.fromisoformat(a.target_date),
                         day_floor=a.day_floor, pace_factor=a.pace_factor)
    if bool(a.workspace) == bool(a.tools_sock):
        ap.error("give exactly one of --workspace or --tools-sock")
    if a.workspace and not a.unsafe_in_process:
        ap.error("--workspace runs tools beside the key; add --unsafe-in-process to accept that")
    ws = (RemoteWorkspace(a.tools_sock, a.push_suffix) if a.tools_sock
          else Workspace(a.workspace, a.push_suffix, remote=None if a.patch_out else a.remote))
    agent = Agent(provider, ledger, ws, max_tokens=a.max_tokens, task_usd_cap=a.task_usd_cap,
                  task_token_cap=a.task_token_cap, max_turns=a.max_turns, secrets=secrets,
                  patch_out=a.patch_out)
    bus = Bus(a.sock, client_name="plasma-agent")
    data = os.path.dirname(os.path.abspath(a.ledger))
    pace = Pace(a.ledger + ".pace.json", a.default_eta, a.min_timeout, a.max_timeout)
    hh, mm = (int(x) for x in a.report_at.split(":"))
    svc = Service(bus, agent, ledger, pace, Results(os.path.join(data, "results")), a.allow_from,
                  model=a.model, provider=a.provider, heartbeat_s=a.heartbeat_s, inline_max=a.inline_max,
                  report_to=a.report_to, report_at=(hh, mm), report_file=a.ledger + ".last-report",
                  finished_dir=os.path.join(data, "tasks"))

    def on_term(*_):
        svc.stopping = True
        agent.interrupt = True
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    log("start", provider=a.provider, model=a.model, cap_today=ledger.day_cap(), total=ledger.spent_total(),
        eta=pace.eta(), timeout=pace.timeout())
    svc.run()

if __name__ == "__main__":
    main()
