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
        self.seen_conv = conv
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
                                  target_date=dt.date(2026, 12, 3), clock=clock, pace_factor=1.5)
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

    def test_provider_sees_deadline_and_a_failure_at_it_is_a_timeout(self):
        a = self.agent([APIStatusFailure("ollama timeout after 0s")])
        seen, call = [], a.p.call
        a.p.call = lambda conv, mt: (seen.append(a.p.deadline), call(conv, mt))[1]
        r = a.run_task("x", "t", timeout_s=0.5)
        self.assertIsNotNone(seen[0])                                   # set while the task runs
        self.assertIsNone(a.p.deadline)                                 # and reset when it ends
        self.assertEqual(r.status, "timeout")
        a = self.agent([APIStatusFailure("ollama status 400")])
        self.assertEqual(a.run_task("x", "t", timeout_s=3600).status, "api_error")
        self.assertEqual(self.ledger.spent_total(), 0.0)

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


    def test_token_cap_does_not_count_cache_reads(self):
        heavy = Turn("t", [ToolCall("t1", "list_dir", {"path": "."})], "tool",
                     {"input": 10, "output": 10, "cache_read": 900_000, "cache_write": 50}, 0.001, 0.1, {})
        r = self.agent([heavy, turn("end", "fin")], task_token_cap=1000).run_task("x", "t")
        self.assertEqual((r.status, r.turns), ("done", 2))      # 70 counted tokens, not 900070
        self.assertEqual(r.tokens["cache_read"], 900_000)        # still reported
        big = Turn("t", [ToolCall("t1", "list_dir", {"path": "."})], "tool",
                   {"input": 600, "output": 300, "cache_read": 0, "cache_write": 100}, 0.001, 0.1, {})
        r = self.agent([big, turn("end")], task_token_cap=1000).run_task("x", "t")
        self.assertEqual((r.status, r.turns), ("budget_exhausted", 1))   # 1000 counted: the cap holds
        self.assertIn("cache reads not counted", r.text)

    def test_output_limit_is_continued_and_joined(self):
        a = self.agent([turn("max_tokens", "part one, "), turn("max_tokens", "part two, "), turn("end", "end.")])
        r = a.run_task("x", "t")
        self.assertEqual((r.status, r.turns, r.text), ("done", 3, "part one, part two, end."))
        conts = [m for m in a.p.seen_conv["msgs"] if m[0] == "user"][1:]
        self.assertEqual(len(conts), 2)
        self.assertIn("cut off by the output limit", conts[0][1])
        self.assertEqual(len([w for w in r.warnings if "output limit" in w]), 2)

    def test_output_limit_continues_are_bounded(self):
        r = self.agent([turn("max_tokens", "a")] * 3, max_continues=2).run_task("x", "t")
        self.assertEqual((r.status, r.turns), ("max_tokens", 3))
        self.assertIn("still hit after 2 continues", r.text)
        self.assertTrue(r.text.endswith("aaa"))

    def test_cut_off_tool_call_is_not_continued(self):
        cut = turn("max_tokens", "", calls=[ToolCall("t1", "list_dir", {"path": "."})])
        r = self.agent([cut, turn("end")]).run_task("x", "t")
        self.assertEqual((r.status, r.turns), ("max_tokens", 1))
        self.assertIn("tool call was cut off", r.text)


if __name__ == "__main__":
    unittest.main()


class FakeOpsWorkspace:
    push_suffix = "-agent"

    def __init__(self, mark=("b" * 40, False), patch=None):
        self.answers = {"mark": mark, "patch": patch}
        self.ops, self.bases = [], []

    def op(self, name, base=None):
        self.ops.append(name)
        self.bases.append(base)
        return self.answers[name]

    def call(self, name, args):
        return "ok", False


def patch_dict(text="From x\nSECRETKEY\n", commits=1, dirty=False, **over):
    d = {"base": "b" * 40, "head": "c" * 40, "commits": commits, "dirty": dirty, "warnings": [],
         "patch": text}
    d.update(over)
    return d


def patch_json(*a, **kw):
    import json
    return json.dumps(patch_dict(*a, **kw)), False


class PatchOutLoopTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        clock = lambda: dt.datetime(2026, 11, 24, 1, 0, tzinfo=dt.timezone.utc)  # noqa: E731
        self.ledger = SpendLedger(os.path.join(self.d, "l.jsonl"), total_stop=190.0,
                                  target_date=dt.date(2026, 12, 3), clock=clock, pace_factor=1.5)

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
        self.assertEqual((ws.ops, ws.bases), (["mark", "patch"], [None, "b" * 40]))
        self.assertEqual(r.status, "done")
        self.assertEqual(r.patch["size"], len(r.patch["patch"].encode()))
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
        for mark in (("git rev-parse failed", True), ("HEAD", False), ("B" * 40, False), (None, False)):
            ws = FakeOpsWorkspace(mark=mark)
            a = self.agent(ws, [turn("end")], patch_out=True)
            r = a.run_task("x", "t")
            self.assertEqual((r.status, r.turns, ws.ops), ("runner_error", 0, ["mark"]), mark)
            self.assertEqual(len(a.p.script), 1, mark)     # no model call was made

    def test_forged_or_malformed_patch_is_not_returned(self):
        """The runner runs model-written code: its answer is untrusted."""
        import json
        bad = [
            patch_dict(base="d" * 40),                    # not the base the loop marked
            patch_dict(base=7),
            patch_dict(head="HEAD"), patch_dict(head=None), patch_dict(head="c" * 40 + "\n"),
            patch_dict(commits=-1), patch_dict(commits="1"), patch_dict(commits=True), patch_dict(commits=1.0),
            patch_dict(dirty="no"), patch_dict(dirty=0),
            patch_dict(warnings="x"), patch_dict(warnings=[3]),
            patch_dict(commits=0),                        # a patch claiming no commits
            patch_dict(text="", commits=2),               # commits claiming no patch
            patch_dict(patch=None),
        ]
        for d in bad:
            r = self.agent(FakeOpsWorkspace(patch=(json.dumps(d), False)), [turn("end")],
                           patch_out=True).run_task("x", "t")
            self.assertEqual((r.status, r.patch), ("done", None), d)
            self.assertTrue(any(w.startswith("patch not returned") for w in r.warnings), d)

    def test_runner_size_and_sha_are_ignored(self):
        import hashlib
        import json
        d = patch_dict(text="From y\n", size=1, sha256="0" * 64, extra="x")
        r = self.agent(FakeOpsWorkspace(patch=(json.dumps(d), False)), [turn("end")],
                       patch_out=True).run_task("x", "t")
        self.assertEqual(r.patch["size"], 7)
        self.assertEqual(r.patch["sha256"], hashlib.sha256(b"From y\n").hexdigest())
        self.assertNotIn("extra", r.patch)
        self.assertFalse(r.warnings)

    def test_runner_warnings_are_passed_on_redacted(self):
        r = self.agent(FakeOpsWorkspace(patch=patch_json("From y\n", warnings=["odd SECRETKEY"])),
                       [turn("end")], patch_out=True).run_task("x", "t")
        self.assertIsNotNone(r.patch)
        self.assertTrue(any("odd" in w and "SECRETKEY" not in w for w in r.warnings), r.warnings)

    def test_patch_failure_is_a_warning(self):
        for ans in (("patch is 9 bytes, over the cap", True), ("not json", False), ('["x"]', False)):
            r = self.agent(FakeOpsWorkspace(patch=ans), [turn("end")], patch_out=True).run_task("x", "t")
            self.assertEqual((r.status, r.patch), ("done", None), ans)
            self.assertTrue(any(w.startswith("patch not returned") for w in r.warnings), ans)

    def test_push_mode_makes_no_ops(self):
        ws = FakeOpsWorkspace()
        r = self.agent(ws, [turn("end")]).run_task("x", "t")
        self.assertEqual((r.status, ws.ops, r.patch), ("done", [], None))
