#!/usr/bin/env python3
"""A plain tool-loop agent that takes its tasks from bus mail and answers in the same thread.

  python3 agent.py --provider anthropic --model claude-sonnet-5-5 --key-file /run/secrets/key \
      --workspace /work/repo --ledger /data/spend.jsonl --allow-from orchestrator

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
from plasma_agent.providers import AnthropicProvider, OpenAIChatProvider  # noqa: E402
from plasma_agent.spend import SpendLedger  # noqa: E402
from plasma_agent.runner import RemoteWorkspace  # noqa: E402
from plasma_agent.service import Results, Service  # noqa: E402
from plasma_agent.tools import Workspace  # noqa: E402


def read_key(path):
    with open(path) as f:
        key = f.read().strip()
    if not key:
        raise SystemExit(f"key file {path} is empty")
    return key


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", choices=["anthropic", "openai"], default="anthropic")
    ap.add_argument("--model", default="claude-sonnet-5-5")
    ap.add_argument("--base-url", help="openai provider: e.g. http://ollama:11434/v1")
    ap.add_argument("--key-file", help="file holding the API key (anthropic: required)")
    ap.add_argument("--effort", default="medium", choices=["low", "medium", "high"])
    ap.add_argument("--workspace", help="run the tools in-process on this clone (local trials only)")
    ap.add_argument("--tools-sock", help="run the tools in a separate runner (plasma_agent.runner); required in a pod")
    ap.add_argument("--ledger", required=True)
    ap.add_argument("--total-stop", type=float, default=190.0)
    ap.add_argument("--target-date", default="2026-12-03")
    ap.add_argument("--day-floor", type=float, default=20.0)
    ap.add_argument("--task-usd-cap", type=float, default=3.0)
    ap.add_argument("--task-token-cap", type=int, default=1_000_000)
    ap.add_argument("--max-tokens", type=int, default=8000)
    ap.add_argument("--max-turns", type=int, default=40)
    ap.add_argument("--push-suffix", default="-api-test-agent")
    ap.add_argument("--allow-from", action="append", default=[])
    ap.add_argument("--report-to", default="orchestrator")
    ap.add_argument("--report-at", default="00:05")
    ap.add_argument("--sock", help="bus helper socket (default: $PLASMA_BUS_SOCK)")
    ap.add_argument("--heartbeat-s", type=int, default=120, help="progress fyi interval while a task runs")
    ap.add_argument("--inline-max", type=int, default=20000, help="longer results are kept by reference")
    ap.add_argument("--default-eta", type=int, default=120, help="ETA before any task has been measured")
    ap.add_argument("--min-timeout", type=int, default=600)
    ap.add_argument("--max-timeout", type=int, default=3 * 3600)
    a = ap.parse_args(argv)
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
    else:
        if not a.base_url:
            ap.error("--base-url is required for the openai provider")
        key = read_key(a.key_file) if a.key_file else None
        secrets += [key] if key else []
        provider = OpenAIChatProvider(a.base_url, a.model, api_key=key)

    ledger = SpendLedger(a.ledger, total_stop=a.total_stop, target_date=dt.date.fromisoformat(a.target_date),
                         day_floor=a.day_floor)
    if bool(a.workspace) == bool(a.tools_sock):
        ap.error("give exactly one of --workspace or --tools-sock")
    ws = (RemoteWorkspace(a.tools_sock, a.push_suffix) if a.tools_sock
          else Workspace(a.workspace, push_suffix=a.push_suffix))
    agent = Agent(provider, ledger, ws, max_tokens=a.max_tokens, task_usd_cap=a.task_usd_cap,
                  task_token_cap=a.task_token_cap, max_turns=a.max_turns, secrets=secrets)
    bus = Bus(a.sock, client_name="plasma-agent")
    data = os.path.dirname(os.path.abspath(a.ledger))
    pace = Pace(a.ledger + ".pace.json", a.default_eta, a.min_timeout, a.max_timeout)
    hh, mm = (int(x) for x in a.report_at.split(":"))
    svc = Service(bus, agent, ledger, pace, Results(os.path.join(data, "results")), a.allow_from,
                  model=a.model, provider=a.provider, heartbeat_s=a.heartbeat_s, inline_max=a.inline_max,
                  report_to=a.report_to, report_at=(hh, mm), report_file=a.ledger + ".last-report")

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
