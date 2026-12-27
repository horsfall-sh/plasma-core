import datetime as dt
import hashlib
import os
import shutil
import contextlib
import io
import json
import tempfile
import threading
import unittest

from plasma_agent.loop import TaskResult
from plasma_agent.pace import Pace
from plasma_agent.service import (INLINE_MAX, PART_BYTES, RENDER_MAX, Results, Service, directives, fit,
                                   inner_body)
from plasma_agent.spend import SpendLedger

NOW = dt.datetime(2026, 11, 24, 1, 0, tzinfo=dt.timezone.utc)


def item(mid, body, sender="orchestrator", kind="request", passed=None):
    return {"msg_id": mid, "from": sender, "kind": kind, "deadline_passed_s": passed, "delivery": 1,
            "fenced": f"<<<HEADER\n[plasma-mcp] NEWER: none seen\n{body}\n>>>END"}


class FakeBus:
    def __init__(self):
        self.inbox, self.replies, self.sent, self.dones = [], [], [], []

    def pickup(self, max_items, wait_ms):
        out, self.inbox = self.inbox[:max_items], self.inbox[max_items:]
        return out

    def reply(self, mid, body):
        self.replies.append((mid, body))

    def send(self, to, kind, body, **kw):
        self.sent.append((to, kind, body))

    def done(self, mid):
        self.dones.append(mid)


class FakeAgent:
    def __init__(self, text="answer"):
        self.state, self.progress, self.cancel, self.interrupt = "idle", {}, None, False
        self.gate, self.text, self.calls, self.patch = threading.Event(), text, [], None

    def run_task(self, text, task_id=None, timeout_s=None):
        self.calls.append((text, task_id, timeout_s))
        self.state, self.progress = "working", {"turns": 1}
        self.gate.wait(5)
        self.state, self.progress = "idle", {}
        st = "cancelled" if self.cancel else "done"
        r = TaskResult(st, self.text, turns=1)
        r.patch = self.patch
        return r


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


class ServiceTest(unittest.TestCase):
    def _tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.bus, self.agent, self.clock = FakeBus(), FakeAgent(), Clock()
        self.d = d
        led = SpendLedger(os.path.join(d, "l.jsonl"), total_stop=190.0, target_date=dt.date(2026, 12, 3),
                          clock=lambda: NOW, pace_factor=1.5)
        self.pace = Pace(os.path.join(d, "pace.json"), default_eta=60, min_timeout=600)
        self.svc = Service(self.bus, self.agent, led, self.pace, Results(os.path.join(d, "res"), part=10),
                           ["orchestrator"], heartbeat_s=60, inline_max=50, clock=self.clock,
                           utcnow=lambda: NOW, report_file=os.path.join(d, "last"), report_to="orchestrator",
                           finished_dir=os.path.join(d, "tasks"))

    def fresh(self):
        """A new Service on the same data dir: what a pod restart looks like."""
        s = self.svc
        return Service(self.bus, self.agent, s.ledger, s.pace, s.results, ["orchestrator"], heartbeat_s=60,
                       inline_max=50, clock=self.clock, utcnow=lambda: NOW,
                       finished_dir=os.path.join(self.d, "tasks"))

    def run_until_idle(self):
        self.agent.gate.set()
        for _ in range(50):
            self.svc.step(wait_ms=0)
            if not self.svc.running and not self.svc.queue:
                return
            if self.svc.running:
                self.svc.running["thread"].join(2)

    def test_inner_body_and_directives(self):
        self.assertEqual(inner_body(item("a", "hi")["fenced"]), "hi")
        kept = "  [ci] failed\n[x] done\n"
        self.assertEqual(inner_body(item("a", kept)["fenced"]), kept)
        self.assertEqual(directives("TIMEOUT 90\nDEADLINE 2026-11-24T01:01:00Z\ndo x", NOW), (60.0, None))
        self.assertEqual(directives("do x\nTIMEOUT 5", NOW), (None, None))
        self.assertIn("passed", directives("DEADLINE 2026-11-24T00:00:00Z", NOW)[1])
        self.assertIn("UTC offset", directives("DEADLINE 2026-11-24T05:00:00", NOW)[1])

    def test_receipt_heartbeat_result_and_pace(self):
        self.bus.inbox = [item("ab" * 32, "TIMEOUT 30\nfix the typo")]
        self.svc.step(wait_ms=0)
        self.assertTrue(self.svc.running)
        self.assertEqual(self.agent.calls[0][2], 30)
        self.assertTrue(self.bus.sent[-1][2].startswith("accepted task abababababab"))
        self.assertIn("eta 60s", self.bus.sent[-1][2])
        self.clock.t += 61
        self.svc.step(wait_ms=0)
        self.assertTrue(self.bus.sent[-1][2].startswith("progress task abababababab"))
        self.clock.t += 5
        self.run_until_idle()
        mid, body = self.bus.replies[-1]
        self.assertEqual(mid, "ab" * 32)
        self.assertTrue(body.startswith("result: done\n\nanswer"))
        self.assertIn("ab" * 32, self.bus.dones)
        self.assertEqual(self.pace.d, [66.0])

    def test_status_and_cancel_while_running_and_redelivery(self):
        t = item("cd" * 32, "long job")
        self.bus.inbox = [t]
        self.svc.step(wait_ms=0)
        self.bus.inbox = [dict(t, delivery=2), item("01" * 32, "STATUS"), item("02" * 32, "CANCEL cdcdcd")]
        self.svc.step(wait_ms=0)
        self.assertEqual(len(self.agent.calls), 1)                      # redelivery not run twice
        self.assertIn("task cdcdcdcdcdcd running", self.bus.replies[0][1])
        self.assertEqual(self.bus.replies[1][1], "cancel: running cdcdcdcdcdcd")
        self.run_until_idle()
        self.assertTrue(self.bus.replies[-1][1].startswith("result: cancelled"))
        self.assertEqual(self.pace.d, [])                               # only done tasks calibrate

    def test_refusals(self):
        self.bus.inbox = [item("e1" * 32, "x", sender="stranger"), item("e2" * 32, "x", kind="fyi"),
                          item("e3" * 32, "x", passed=12), item("e4" * 32, "TIMEOUT -1\nx")]
        self.svc.step(wait_ms=0)
        self.assertEqual(self.agent.calls, [])
        self.assertEqual(len(self.bus.dones), 4)
        self.assertEqual(len(self.bus.replies), 3)                      # no reply to an fyi
        self.assertIn("deadline passed 12s", self.bus.replies[1][1])

    def test_queue_cancel_and_result_by_reference(self):
        self.agent.text = "R" * 75
        self.bus.inbox = [item("aa" * 32, "one"), item("bb" * 32, "two"), item("cc" * 32, "three")]
        self.svc.step(wait_ms=0)
        self.assertEqual(len(self.svc.queue), 2)
        self.assertIn("queued task cccccccccccc: 2 ahead, eta 180s", [b for _, _, b in self.bus.sent])
        self.bus.inbox = [item("03" * 32, "CANCEL bbbbbb")]
        self.svc.step(wait_ms=0)
        self.assertIn(("bb" * 32, "result: cancelled\n\ncancelled before it started"), self.bus.replies)
        self.run_until_idle()
        res = [b for m, b in self.bus.replies if m == "aa" * 32][0]
        self.assertIn("kept by reference: 75 bytes", res)
        self.assertIn("8 parts", res)
        self.bus.inbox = [item("04" * 32, "FETCH aaaaaaaa 8"), item("05" * 32, "FETCH aaaaaa 9")]
        self.svc.step(wait_ms=0)
        self.assertEqual(self.bus.replies[-2][1], "result aaaaaaaaaaaa part 8/8\n\nRRRRR")
        self.assertIn("out of range", self.bus.replies[-1][1])

    def test_every_reply_fits_the_bus_render_limit(self):
        # The bus client shows at most RENDER_MAX bytes of a body; a larger reply reaches the reader as a
        # placeholder only. Real defaults, multi-byte text, and a result that straddles the inline limit.
        self.assertLess(PART_BYTES + 200, RENDER_MAX)
        self.assertLess(INLINE_MAX + 2000, RENDER_MAX)
        d = self._tmp()
        led = SpendLedger(os.path.join(d, "l.jsonl"), total_stop=190.0, target_date=dt.date(2026, 12, 3),
                          clock=lambda: NOW, pace_factor=1.5)
        svc = Service(self.bus, self.agent, led, self.pace, Results(os.path.join(d, "res")), ["orchestrator"],
                      heartbeat_s=60, clock=self.clock, utcnow=lambda: NOW, finished_dir=os.path.join(d, "tasks"))
        self.svc = svc
        cases = [("a1" * 32, "\u00e9" * 7000),                # 14000 bytes, 7000 chars: by reference
                 ("a2" * 32, "x" * (INLINE_MAX - 10)),       # inline, just under
                 ("a3" * 32, "\u20ac" * 30000)]               # 90000 bytes: 8 parts
        for mid, text in cases:
            self.agent.text = text
            self.bus.inbox = [item(mid, "go")]
            svc.step(wait_ms=0)
            self.run_until_idle()
        res = {m: b for m, b in self.bus.replies}
        self.assertIn("kept by reference", res["a1" * 32])
        self.assertNotIn("kept by reference", res["a2" * 32])
        self.assertIn("8 parts", res["a3" * 32])
        for n in range(1, 9):
            self.bus.inbox = [item(f"{n:02x}" * 32, f"FETCH a3a3a3a3 {n}")]
            svc.step(wait_ms=0)
            self.assertTrue(self.bus.replies[-1][1].startswith(f"result a3a3a3a3a3a3 part {n}/8"))
        joined = "".join(b.split("\n\n", 1)[1] for _, b in self.bus.replies[-8:]).encode()
        self.assertEqual(len(joined), 90000)
        for _, b in self.bus.replies:
            self.assertLessEqual(len(b.encode()), RENDER_MAX)

    def test_parts_never_split_a_character(self):
        # Mixed widths at an odd offset, so a plain 12000-byte cut would land inside a character.
        r = Results(self._tmp())
        text = "a" + "\u20ac" * 20000 + "\u00e9x" * 3001 + "\U0001f600" * 4001
        ref = r.put("t1", text)
        got, n = b"", 1
        while True:
            body, err = r.get("t1", n)
            if err:
                break
            self.assertLessEqual(len(body.encode()), RENDER_MAX)
            self.assertNotIn("\ufffd", body)
            got += body.split("\n\n", 1)[1].encode()
            n += 1
        self.assertEqual(n - 1, ref["parts"])
        self.assertEqual(got, text.encode())
        self.assertEqual(hashlib.sha256(got).hexdigest(), ref["sha256"])
        self.assertEqual(Results(self._tmp()).put("e", "")["parts"], 1)

    def test_redelivered_old_long_reply_is_fit(self):
        self.svc.finished.finished("ab" * 32, "x" * 60000 + "\nspend: total $1 of $38")
        self.bus.inbox = [dict(item("ab" * 32, "go"), delivery=2)]
        self.svc.step(wait_ms=0)
        b = [b for m, b in self.bus.replies if m == "ab" * 32][0]
        self.assertLessEqual(len(b.encode()), RENDER_MAX)
        self.assertTrue(b.endswith("spend: total $1 of $38"))

    def test_fit_keeps_head_and_spend_line(self):
        self.assertEqual(fit("short\nspend: x"), "short\nspend: x")
        out = fit("\u00e9" * 20000 + "\nspend: total $1 of $38", limit=1000)
        self.assertLessEqual(len(out.encode()), 1000)
        self.assertTrue(out.startswith("\u00e9"))
        self.assertTrue(out.endswith("\nspend: total $1 of $38"))
        self.assertIn("cut to fit the bus render limit", out)

    def test_malformed_control_is_never_a_task(self):
        self.bus.inbox = [item("f1" * 32, "CANCEL ab"), item("f2" * 32, "fetch x"), item("f3" * 32, "status now")]
        self.svc.step(wait_ms=0)
        self.assertEqual(self.agent.calls, [])
        self.assertEqual([b.split(":")[0] for _, b in self.bus.replies], ["refused"] * 3)

    def test_redelivery_after_restart_is_never_rerun(self):
        t = item("ab" * 32, "job one")
        self.bus.inbox = [t]
        self.run_until_idle()
        self.assertEqual(len(self.agent.calls), 1)
        first = self.bus.replies[-1][1]
        self.svc = self.fresh()
        self.bus.inbox = [dict(t, delivery=2)]
        self.svc.step(wait_ms=0)
        self.assertEqual(len(self.agent.calls), 1)                      # answered from the stored reply
        self.assertEqual(self.bus.replies[-1], ("ab" * 32, first))
        self.assertIn("ab" * 32, self.bus.dones)
        mode = os.stat(os.path.join(self.d, "tasks", "ab" * 32 + ".reply")).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_started_but_unfinished_is_refused_after_restart(self):
        mid = "ef" * 32
        self.svc.finished.started(mid)                                 # the pod died mid-task
        self.svc = self.fresh()
        self.bus.inbox = [dict(item(mid, "job two"), delivery=2)]
        self.svc.step(wait_ms=0)
        self.assertEqual(self.agent.calls, [])
        self.assertIn("started before a restart", self.bus.replies[-1][1])
        self.assertIn(mid, self.bus.dones)

    def test_non_hex_id_is_refused_not_run(self):
        self.bus.inbox = [item("not-hex!", "job")]
        self.svc.step(wait_ms=0)
        self.assertEqual(self.agent.calls, [])
        self.assertIn("not hex", self.bus.replies[-1][1])
        self.assertIn("not-hex!", self.bus.dones)

    def test_no_report_without_report_to(self):
        self.svc.report_to = None
        self.svc.step(wait_ms=0)
        self.assertFalse([s for s in self.bus.sent if s[2].startswith("DAILY SPEND")])

    def test_daily_report_once(self):
        self.svc.step(wait_ms=0)
        self.svc.step(wait_ms=0)
        reports = [s for s in self.bus.sent if s[2].startswith("DAILY SPEND")]
        self.assertEqual(len(reports), 1)
        self.assertIn("2026-11-23", reports[0][2])


    def test_patch_rides_in_the_reply(self):
        from plasma_agent.service import PATCH_MARK
        p = {"base": "b" * 40, "head": "c" * 40, "commits": 1, "dirty": False, "size": 6,
             "sha256": "d" * 64, "patch": "From x"}
        self.agent.text, self.agent.patch = "ok", p
        self.svc.inline_max = 5000
        self.bus.inbox = [item("aa" * 32, "fix it")]
        self.svc.step(wait_ms=0)
        self.run_until_idle()
        res = [b for m, b in self.bus.replies if m == "aa" * 32][0]
        self.assertTrue(res.startswith("result: done\n\npatch: 1 commits bbbbbbbbbbbb..cccccccccccc, 6 bytes, "
                                       "sha256 " + "d" * 64), res)
        self.assertIn(f"ok\n\n{PATCH_MARK}\nFrom x\n\n", res)

    def test_big_patch_kept_by_reference_with_the_report_as_head(self):
        from plasma_agent.service import PATCH_MARK
        p = {"base": "b" * 40, "head": "c" * 40, "commits": 2, "dirty": False, "size": 80,
             "sha256": "d" * 64, "patch": "P" * 80}
        self.agent.text, self.agent.patch = "report", p
        self.bus.inbox = [item("aa" * 32, "fix it")]
        self.svc.step(wait_ms=0)
        self.run_until_idle()
        res = [b for m, b in self.bus.replies if m == "aa" * 32][0]
        self.assertIn("patch: 2 commits", res)
        self.assertIn("report\n\n[... result kept by reference", res)
        self.assertIn("the patch follows the line " + PATCH_MARK, res)
        self.assertNotIn("PPP", res)
        stored = open(os.path.join(self.d, "res", "aaaaaaaaaaaa.txt")).read()
        self.assertEqual(stored, f"report\n\n{PATCH_MARK}\n" + "P" * 80)

    def test_no_commits_says_so(self):
        self.agent.patch = {"base": "b" * 40, "head": "b" * 40, "commits": 0, "dirty": False, "size": 0,
                            "sha256": "e" * 64, "patch": ""}
        self.bus.inbox = [item("aa" * 32, "look")]
        self.svc.step(wait_ms=0)
        self.run_until_idle()
        res = [b for m, b in self.bus.replies if m == "aa" * 32][0]
        self.assertTrue(res.startswith("result: done\n\npatch: no commits\n\nanswer"), res)

    def test_long_report_without_commits_has_no_patch_note(self):
        """The FETCH note names the patch only when there is one."""
        self.agent.text = "R" * 400
        self.agent.patch = {"base": "b" * 40, "head": "b" * 40, "commits": 0, "dirty": False, "size": 0,
                            "sha256": "e" * 64, "patch": ""}
        self.bus.inbox = [item("aa" * 32, "look")]
        self.svc.step(wait_ms=0)
        self.run_until_idle()
        res = [b for m, b in self.bus.replies if m == "aa" * 32][0]
        self.assertIn("patch: no commits", res)
        self.assertIn("result kept by reference", res)
        self.assertNotIn("the patch follows", res)


class SafeLogTest(unittest.TestCase):
    """A failed bus call logs the error class and a one-line, bounded detail."""

    def _failed_line(self, exc):
        from plasma_agent.service import FAILED
        svc = Service.__new__(Service)
        err = io.StringIO()

        def boom():
            raise exc
        with contextlib.redirect_stderr(err):
            self.assertIs(svc._safe("pickup", boom), FAILED)
        rows = [json.loads(x) for x in err.getvalue().splitlines()]
        self.assertEqual([r["event"] for r in rows], ["pickup_failed"])
        return rows[0]

    def test_detail_names_the_cause(self):
        r = self._failed_line(OSError("[Errno -3] Temporary failure in name resolution"))
        self.assertEqual(r["error"], "OSError")
        self.assertIn("name resolution", r["detail"])

    def test_detail_is_one_line_and_bounded(self):
        r = self._failed_line(RuntimeError("a\nb " + "x" * 500))
        self.assertNotIn("\n", r["detail"])
        self.assertTrue(r["detail"].startswith("a b "))
        self.assertEqual(len(r["detail"]), 200)


class PaceTest(unittest.TestCase):
    def _tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def test_eta_timeout_and_persist(self):
        p = os.path.join(self._tmp(), "p.json")
        a = Pace(p, default_eta=100, min_timeout=600, max_timeout=3600)
        self.assertEqual((a.eta(), a.timeout()), (100, 600))
        for s in [10, 20, 30, 40, 1000]:
            a.add(s)
        b = Pace(p, default_eta=100, min_timeout=600, max_timeout=3600)
        self.assertEqual((b.eta(), b.timeout()), (30, 3600))


if __name__ == "__main__":
    unittest.main()
