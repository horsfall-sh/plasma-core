import datetime as dt
import os
import shutil
import tempfile
import unittest

from plasma_agent.loop import Agent
from plasma_agent.providers import APIStatusFailure, Provider, ToolCall, Turn
from plasma_agent.spend import SpendLedger
from plasma_agent.tools import Workspace

U = {"input": 100, "output": 10, "cache_read": 0, "cache_write": 0}


class FakeProvider(Provider):
    model = "claude-sonnet-5-5"

    def __init__(self, script, worst=0.01):
        self.script, self.worst, self.seen = list(script), worst, []

    def new_conversation(self, system, tools):
        return {"system": system, "msgs": []}

    def add_user(self, conv, text):
        conv["msgs"].append(("user", text))

    def add_tool_results(self, conv, results):
        conv["msgs"].append(("tools", results))
        self.seen.append(results)

    def worst_case_usd(self, conv, max_tokens):
        return self.worst

    def call(self, conv, max_tokens):
        x = self.script.pop(0)
        if isinstance(x, Exception):
            raise x
        return x


def turn(stop="end", text="ok", calls=(), cost=0.001):
    return Turn(text, list(calls), stop, dict(U), cost, 0.5, {})


class LoopTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.ws_root = os.path.join(self.d, "ws")
        os.makedirs(self.ws_root)
        with open(os.path.join(self.ws_root, "a.txt"), "w") as f:
            f.write("SECRETKEY in a file\n")
        clock = lambda: dt.datetime(2026, 11, 24, 1, 0, tzinfo=dt.timezone.utc)  # noqa: E731
        self.ledger = SpendLedger(os.path.join(self.d, "l.jsonl"), total_stop=190.0,
                                  target_date=dt.date(2026, 12, 3), clock=clock)
        self.ws = Workspace(self.ws_root, "-agent")

    def agent(self, script, **kw):
        return Agent(FakeProvider(script, kw.pop("worst", 0.01)), self.ledger, self.ws,
                     secrets=["SECRETKEY"], logger=lambda *a, **k: None, **kw)

    def test_tool_round_then_done_and_redacted(self):
        a = self.agent([turn("tool", calls=[ToolCall("t1", "read_file", {"path": "a.txt", "offset": 0})]),
                        turn("end", "read it: SECRETKEY")])
        r = a.run_task("do it", "t")
        self.assertEqual(r.status, "done")
        self.assertEqual(r.turns, 2)
        self.assertNotIn("SECRETKEY", r.text)
        self.assertNotIn("SECRETKEY", a.p.seen[0][0][1])
        self.assertAlmostEqual(self.ledger.spent_total(), 0.002)

    def test_cancel_and_interrupt_and_timeout_at_boundary(self):
        a = self.agent([turn("end")])
        a.interrupt = True
        self.assertEqual(a.run_task("x", "t").status, "interrupted")
        a.interrupt = False
        r = a.run_task("x", "t", timeout_s=1e-9)
        self.assertEqual(r.status, "timeout")
        # cancel set while the first call is in flight stops before the second
        a = self.agent([])
        calls = [ToolCall("t1", "list_dir", {"path": "."})]

        def call(conv, mt):
            a.cancel = "CANCEL abc"
            return turn("tool", calls=calls)
        a.p.call = call
        r = a.run_task("x", "t")
        self.assertEqual((r.status, r.turns), ("cancelled", 1))
        self.assertEqual(a.progress, {})

    def test_task_cap_and_ledger_stop(self):
        r = self.agent([turn()], worst=5.0, task_usd_cap=3.0).run_task("x", "t")
        self.assertEqual(r.status, "budget_exhausted")
        r = self.agent([turn()], worst=100.0, task_usd_cap=1000).run_task("x", "t")
        self.assertEqual(r.status, "stopped_day")
        self.assertEqual(self.ledger.spent_total(), 0)

    def test_api_errors_settle_zero_or_worst(self):
        r = self.agent([APIStatusFailure("400 bad")]).run_task("x", "t")
        self.assertEqual(r.status, "api_error")
        self.assertEqual(self.ledger.spent_total(), 0)
        r = self.agent([TimeoutError()], worst=0.5).run_task("x", "t")
        self.assertIn("worst case", r.text)
        self.assertAlmostEqual(self.ledger.spent_total(), 0.5)

    def test_max_turns_and_pause(self):
        r = self.agent([turn("pause"), turn("pause"), turn("end")], max_turns=2).run_task("x", "t")
        self.assertEqual((r.status, r.turns), ("max_turns", 2))


if __name__ == "__main__":
    unittest.main()
