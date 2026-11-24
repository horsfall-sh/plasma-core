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


class FakeOpsWorkspace:
    push_suffix = "-agent"

    def __init__(self, mark=("b" * 40, False), patch=None):
        self.answers = {"mark": mark, "patch": patch}
        self.ops = []

    def op(self, name):
        self.ops.append(name)
        return self.answers[name]

    def call(self, name, args):
        return "ok", False


def patch_json(text="From x\nSECRETKEY\n", commits=1, dirty=False):
    import hashlib
    import json
    return json.dumps({"base": "b" * 40, "head": "c" * 40, "commits": commits, "dirty": dirty,
                       "size": len(text.encode()), "sha256": hashlib.sha256(text.encode()).hexdigest(),
                       "patch": text}), False


class PatchOutLoopTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        clock = lambda: dt.datetime(2026, 11, 24, 1, 0, tzinfo=dt.timezone.utc)  # noqa: E731
        self.ledger = SpendLedger(os.path.join(self.d, "l.jsonl"), total_stop=190.0,
                                  target_date=dt.date(2026, 12, 3), clock=clock)

    def agent(self, ws, script, **kw):
        return Agent(FakeProvider(script), self.ledger, ws, secrets=["SECRETKEY"],
                     logger=lambda *a, **k: None, **kw)

    def test_prompt_follows_the_mode(self):
        for po, want, not_want in ((True, "no git network", "git push"), (False, "git push", "no git network")):
            a = self.agent(FakeOpsWorkspace(patch=patch_json()), [turn("end")], patch_out=po)
            self.assertIn(want, a.system)
            self.assertNotIn(not_want, a.system)
            self.assertNotIn("{git_rule}", a.system)

    def test_mark_then_patch_redacted_with_new_sha(self):
        import hashlib
        ws = FakeOpsWorkspace(patch=patch_json(dirty=True))
        r = self.agent(ws, [turn("end", "did it")], patch_out=True).run_task("x", "t")
        self.assertEqual(ws.ops, ["mark", "patch"])
        self.assertEqual(r.status, "done")
        self.assertNotIn("SECRETKEY", r.patch["patch"])
        self.assertEqual(r.patch["sha256"], hashlib.sha256(r.patch["patch"].encode()).hexdigest())
        self.assertTrue(any("redacted from the patch" in w for w in r.warnings))
        self.assertTrue(any("uncommitted" in w for w in r.warnings))

    def test_patch_collected_after_a_stop_too(self):
        ws = FakeOpsWorkspace(patch=patch_json("From x\n"))
        a = self.agent(ws, [], patch_out=True)
        a.interrupt = True
        r = a.run_task("x", "t")
        self.assertEqual((r.status, ws.ops, r.patch["commits"]), ("interrupted", ["mark", "patch"], 1))

    def test_no_mark_means_no_run(self):
        ws = FakeOpsWorkspace(mark=("git rev-parse failed", True))
        a = self.agent(ws, [turn("end")], patch_out=True)
        r = a.run_task("x", "t")
        self.assertEqual((r.status, r.turns, ws.ops), ("runner_error", 0, ["mark"]))
        self.assertEqual(len(a.p.script), 1)           # no model call was made

    def test_patch_failure_is_a_warning(self):
        for ans in (("patch is 9 bytes, over the cap", True), ("not json", False), ('["x"]', False)):
            r = self.agent(FakeOpsWorkspace(patch=ans), [turn("end")], patch_out=True).run_task("x", "t")
            self.assertEqual((r.status, r.patch), ("done", None), ans)
            self.assertTrue(any(w.startswith("patch not returned") for w in r.warnings), ans)

    def test_push_mode_makes_no_ops(self):
        ws = FakeOpsWorkspace()
        r = self.agent(ws, [turn("end")]).run_task("x", "t")
        self.assertEqual((r.status, ws.ops, r.patch), ("done", [], None))
