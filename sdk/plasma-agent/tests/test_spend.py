import datetime as dt
import json
import os
import shutil
import tempfile
import unittest

from plasma_agent.pricing import PRICES, usage_cost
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
        # STATED, not inherited: pace_factor has no library default (NIT-2). 1.5 is what these
        # tests were written against, so their expected caps (28.50 etc.) are unchanged.
        kw.setdefault("pace_factor", 1.5)
        return SpendLedger(self.path, clock=self.clock, **kw)

    def test_pricing_sonnet(self):
        u = {"input_tokens": 1_000_000, "output_tokens": 1_000_000, "cache_read_input_tokens": 1_000_000,
             "cache_creation_input_tokens": 1_000_000}
        self.assertAlmostEqual(usage_cost("claude-sonnet-5-5", u), 2 + 10 + 0.10 + 2.50)
        u["cache_creation"] = {"ephemeral_1h_input_tokens": 1_000_000}
        self.assertAlmostEqual(usage_cost("claude-sonnet-5-5", u), 2 + 10 + 0.10 + 4.00)

    def test_pricing_opus_5_5(self):
        u = {"input_tokens": 1_000_000, "output_tokens": 1_000_000, "cache_read_input_tokens": 1_000_000,
             "cache_creation_input_tokens": 1_000_000}
        self.assertAlmostEqual(usage_cost("claude-opus-5-5", u), 4 + 20 + 0.20 + 5.00)
        # the 1h bucket REPLACES the 5m rate for those tokens, it does not add to it
        u["cache_creation"] = {"ephemeral_1h_input_tokens": 1_000_000}
        self.assertAlmostEqual(usage_cost("claude-opus-5-5", u), 4 + 20 + 0.20 + 8.00)

    def test_opus_is_twice_sonnet_in_every_bucket(self):
        o, s = PRICES["claude-opus-5-5"], PRICES["claude-sonnet-5-5"]
        for f in ("input", "output", "cache_read", "cache_write_5m", "cache_write_1h"):
            self.assertAlmostEqual(getattr(o, f), 2 * getattr(s, f), msg=f)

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

    def P(self, factor):
        """A ledger on its OWN file: day_cap is logged at first touch, so sharing a
        file would make the first factor's cap stick for every later one."""
        path = os.path.join(self.d, f"spend-{factor}.jsonl")
        return SpendLedger(path, clock=self.clock, total_stop=190.0,
                           target_date=dt.date(2026, 12, 3), pace_factor=factor)

    def test_pace_factor_has_no_library_default(self):
        """M3 (red-keep): restoring a library default for pace_factor must FAIL the suite.

        pace_factor is keyword-REQUIRED in SpendLedger on purpose (NIT-2). Until this test
        existed, putting `pace_factor=1.5` back in the signature left the suite GREEN: I had
        verified the TypeError by hand, which protects nothing once the transcript is gone.

        It matters because the default cannot be corrected after the fact. day_cap() fixes the
        daily cap at the FIRST TOUCH of a UTC day and returns the stored value for the rest of
        it, so a caller that inherited 1.5 by accident has already spent that day at 1.5x the
        even share - lowering the factor later only affects the next UTC day.
        """
        with self.assertRaises(TypeError) as cm:
            SpendLedger(self.path, total_stop=190.0, target_date=dt.date(2026, 12, 3),
                        clock=self.clock)
        self.assertIn("pace_factor", str(cm.exception))

    def test_pace_factor_sets_the_day_cap(self):
        # 1.3 front-loads: 1.3 * 190 / 10 = 24.70, which exhausts the credit before target_date
        self.assertAlmostEqual(self.P(1.3).day_cap(), 24.70)
        # 1.0 is the "lasts to target_date" setting. Here the $20 floor is the operative term,
        # because an even spread is 190 / 10 = 19.00 and the floor raises it.
        self.assertAlmostEqual(self.P(1.0).day_cap(), 20.00)
        # a tiny factor cannot drop the cap below the floor
        self.assertAlmostEqual(self.P(0.01).day_cap(), 20.00)

    def test_pace_factor_change_does_not_lower_todays_cap(self):
        """Operationally important: the cap is logged at the first touch of the UTC day,
        so lowering pace_factor takes effect at the next UTC day, not on restart."""
        path = os.path.join(self.d, "sticky.jsonl")
        kw = dict(clock=self.clock, total_stop=190.0, target_date=dt.date(2026, 12, 3))
        self.assertAlmostEqual(SpendLedger(path, pace_factor=1.5, **kw).day_cap(), 28.50)
        # same day, restarted with the brake on: still yesterday's number
        self.assertAlmostEqual(SpendLedger(path, pace_factor=1.0, **kw).day_cap(), 28.50)
        # next UTC day: the brake is live. 190 unspent over 9 remaining days = 21.1111,
        # which also shows the self-correction -- an unspent day RAISES the later caps.
        self.clock.t = at("2026-11-25T00:01:00")
        self.assertAlmostEqual(SpendLedger(path, pace_factor=1.0, **kw).day_cap(), 21.1111, places=4)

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

    def test_settle_releases_reserve_in_total_and_day(self):
        # Order 1616d8d80e60: a settle RELEASES its reserve; the caps count settled spend plus
        # OPEN reserves only. Summing raw rows (reserve + settle) over-counts; this pins the rule.
        L = self.L()
        a = L.reserve(0.75)
        L.settle(a, 0.10)                      # settled: counts 0.10, not 0.85 and not 0.75
        b = L.reserve(0.50)                    # open: counts at its worst case
        for led in (L, self.L()):              # live, and after a restart (reload from the file)
            self.assertAlmostEqual(led.spent_total(), 0.60)
            self.assertAlmostEqual(led.spent_day(), 0.60)
        L.settle(b, 0.02)
        for led in (L, self.L()):
            self.assertAlmostEqual(led.spent_total(), 0.12)
            self.assertAlmostEqual(led.spent_day(), 0.12)
        with open(self.path) as f:
            rows = [json.loads(x) for x in f]
        settles = [r for r in rows if r["kind"] == "settle"]
        self.assertEqual(len(settles), 2)
        self.assertTrue(all("day" not in r for r in settles))   # by design: the day is the reserve's

    def test_settle_counts_on_its_reserves_day(self):
        L = self.L()
        rid = L.reserve(0.40)
        self.clock.t = at("2026-11-25T00:00:05")   # the call straddles midnight UTC
        L.settle(rid, 0.05)
        for led in (L, self.L()):                  # live, and after a reload
            self.assertAlmostEqual(led.spent_day("2026-11-24"), 0.05)
            self.assertAlmostEqual(led.spent_day("2026-11-25"), 0.0)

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
