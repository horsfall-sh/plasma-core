import datetime as dt
import os
import shutil
import tempfile
import unittest

from plasma_agent.pricing import usage_cost
from plasma_agent.spend import BudgetStop, SpendLedger


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def at(s):
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)


class SpendTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "spend.jsonl")
        self.clock = Clock(at("2026-11-24T10:00:00"))

    def L(self, **kw):
        kw.setdefault("total_stop", 190.0)
        kw.setdefault("target_date", dt.date(2026, 12, 3))
        return SpendLedger(self.path, clock=self.clock, **kw)

    def test_pricing_sonnet(self):
        u = {"input_tokens": 1_000_000, "output_tokens": 1_000_000, "cache_read_input_tokens": 1_000_000,
             "cache_creation_input_tokens": 1_000_000}
        self.assertAlmostEqual(usage_cost("claude-sonnet-5-5", u), 2 + 10 + 0.10 + 2.50)
        u["cache_creation"] = {"ephemeral_1h_input_tokens": 1_000_000}
        self.assertAlmostEqual(usage_cost("claude-sonnet-5-5", u), 2 + 10 + 0.10 + 4.00)

    def test_unknown_model_refused(self):
        with self.assertRaises(ValueError):
            usage_cost("claude-nope", {})

    def test_adaptive_cap(self):
        L = self.L()
        # 2026-11-24 .. 2026-12-03 inclusive = 10 days; 1.5 * 190 / 10 = 28.5
        self.assertEqual(L.days_left(), 10)
        self.assertAlmostEqual(L.day_cap(), 28.5)
        # floor applies late: 12-03 with $10 left -> max(20, 15) = 20
        self.clock.t = at("2026-12-03T01:00:00")
        L2 = self.L(total_stop=10.0)
        self.assertAlmostEqual(L2.day_cap(), 20.0)

    def test_cap_fixed_for_the_day_and_logged(self):
        L = self.L()
        cap = L.day_cap()
        rid = L.reserve(5.0)
        L.settle(rid, 5.0)
        self.assertEqual(L.day_cap(), cap)                 # spending does not move today's cap
        self.assertEqual(self.L().day_cap(), cap)          # nor does a restart
        with open(self.path) as f:
            self.assertIn('"kind": "day_cap"', f.read())

    def test_day_rollover_recomputes(self):
        L = self.L()
        rid = L.reserve(20.0)
        L.settle(rid, 20.0)
        self.clock.t = at("2026-11-25T00:00:01")
        # remaining 170 over 9 days: 1.5 * 170 / 9 = 28.333
        self.assertAlmostEqual(L.day_cap(), 1.5 * 170 / 9, places=3)
        self.assertEqual(L.spent_day(), 0)
        self.assertEqual(L.spent_day("2026-11-24"), 20.0)

    def test_day_stop_boundary(self):
        L = self.L(pace_factor=0.0)        # cap = floor = 20
        rid = L.reserve(19.0)
        L.settle(rid, 19.0)
        L.settle(L.reserve(1.0), 1.0)      # exactly at the cap is allowed
        with self.assertRaises(BudgetStop) as e:
            L.reserve(0.000001)
        self.assertEqual(e.exception.kind, "day")

    def test_total_stop_boundary(self):
        L = self.L(total_stop=5.0)
        L.settle(L.reserve(4.0), 4.0)
        with self.assertRaises(BudgetStop) as e:
            L.reserve(1.01)
        self.assertEqual(e.exception.kind, "total")
        self.clock.t = at("2026-11-30T00:00:00")
        with self.assertRaises(BudgetStop) as e:   # a new day does not reset the total
            self.L(total_stop=5.0).reserve(1.01)
        self.assertEqual(e.exception.kind, "total")

    def test_crash_mid_call_counts_worst_case(self):
        L = self.L()
        L.reserve(0.75)                     # never settled: the process died
        self.assertAlmostEqual(self.L().spent_total(), 0.75)

    def test_settle_replaces_reserve(self):
        L = self.L()
        rid = L.reserve(0.75)
        L.settle(rid, 0.01)
        self.assertAlmostEqual(self.L().spent_total(), 0.01)
        with self.assertRaises(ValueError):
            L.settle(rid, 0.01)

    def test_torn_last_line_tolerated_corrupt_middle_refused(self):
        L = self.L()
        L.settle(L.reserve(1.0), 1.0)
        with open(self.path, "a") as f:
            f.write('{"kind": "res')
        self.assertAlmostEqual(self.L().spent_total(), 1.0)
        with open(self.path, "a") as f:
            f.write('{"kind": "res\n{"kind": "day_cap", "day": "x", "cap": 1}\n')
        with self.assertRaises(ValueError):
            self.L()

    def test_torn_tail_is_cut_before_the_next_append(self):
        L = self.L()
        L.day_cap()
        with open(self.path, "a") as f:
            f.write('{"kind": "res')
        L2 = self.L()
        L2.reserve(10.0)
        with open(self.path, "rb") as f:
            self.assertNotIn(b'"res{', f.read())
        self.assertAlmostEqual(self.L().spent_total(), 10.0)

    def test_burn_line(self):
        L = self.L()
        L.settle(L.reserve(19.0), 19.0)
        b = L.burn()
        self.assertEqual(b["days_left"], 9)
        self.assertAlmostEqual(b["expected_by_now"], 19.0)
        self.assertEqual(b["pace"], "on pace")
        self.clock.t = at("2026-11-26T00:05:00")
        self.assertEqual(L.burn("2026-11-25")["pace"], "behind")
        self.assertIn("behind", L.burn_line("2026-11-25"))

    def test_ledger_file_mode(self):
        self.L().day_cap()
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
