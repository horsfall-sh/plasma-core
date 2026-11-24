"""The api-agent CLI defaults that are operationally load-bearing.

red-keep A-170 NIT-1: the 1.0 pace_factor lived ONLY in agent.py's argparse default, with
nothing reading it, so his mutation back to 1.5 left all 84 tests green. A default that
nothing asserts is not protected by the suite. These tests read the defaults the parser
actually produces, so a change to any of them is a test failure rather than a silent
rollout change.

Why 1.0 matters beyond style: day_cap() fixes the daily cap at the FIRST TOUCH of a UTC day
and returns the stored value for the rest of it. A cap logged under 1.5 cannot be lowered by
changing the factor later that day - only the next UTC day picks up the new value. So an
accidental 1.5 is not a knob that can be turned back; it is a day spent at 1.5x pace.
"""
import datetime as dt
import importlib.util
import os
import unittest

_AGENT = os.path.join(os.path.dirname(__file__), "..", "examples", "api-agent", "agent.py")


def _agent_module():
    """Load agent.py by path: examples/ is not an importable package."""
    spec = importlib.util.spec_from_file_location("_api_agent_under_test", os.path.abspath(_AGENT))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _required_args(ap):
    """Synthesize values for every required option, DERIVED from the parser.

    Hard-coding the required set here would make this test fail the next time agent.py adds a
    required argument - a failure about the wrong thing. My first version did exactly that and
    missed --push-suffix. Deriving it keeps the test about the DEFAULTS it is here to pin.
    """
    out = []
    for act in ap._actions:
        if not getattr(act, "required", False) or not act.option_strings:
            continue
        flag = act.option_strings[-1]
        if act.choices:
            val = str(list(act.choices)[0])
        elif act.type in (int, float):
            val = "1"
        elif "date" in flag:
            val = "2026-12-03"
        else:
            val = "x"
        out += [flag] + ([] if act.nargs == 0 else [val])
    return out


class AgentDefaults(unittest.TestCase):
    def setUp(self):
        ap = _agent_module().build_parser()
        self.a = ap.parse_args(_required_args(ap))

    def test_pace_factor_default_is_1_0(self):
        """THE NIT-1 ASSERTION. 1.5 here spends 1.5x the even daily share; see the module docstring."""
        self.assertEqual(self.a.pace_factor, 1.0)

    def test_day_floor_default_is_20(self):
        self.assertEqual(self.a.day_floor, 20.0)

    def test_pace_factor_is_still_overridable(self):
        """The default must be a default, not a hard-coding - the operator can still pace up."""
        ap = _agent_module().build_parser()
        a = ap.parse_args(_required_args(ap) + ["--pace-factor", "1.3"])
        self.assertEqual(a.pace_factor, 1.3)

    def test_the_default_produces_the_intended_cap(self):
        """Tie the CLI default to the number it actually causes, so the two cannot drift apart.

        1.0 * 190 / 10 days (2026-11-24 .. 2026-12-03 inclusive) = 19.00, which is below the
        20.00 floor, so the cap is the floor. Under 1.5 it would be 28.50 - above the floor,
        and the difference is the whole point of the nit.
        """
        from plasma_agent.spend import SpendLedger
        clock = lambda: dt.datetime(2026, 11, 24, 12, 0, tzinfo=dt.timezone.utc)
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            led = SpendLedger(os.path.join(d, "l.jsonl"), total_stop=190.0,
                              target_date=dt.date(2026, 12, 3),
                              pace_factor=self.a.pace_factor, day_floor=self.a.day_floor,
                              clock=clock)
            self.assertAlmostEqual(led.day_cap(), 20.00)
            led2 = SpendLedger(os.path.join(d, "l2.jsonl"), total_stop=190.0,
                               target_date=dt.date(2026, 12, 3),
                               pace_factor=1.5, day_floor=self.a.day_floor, clock=clock)
            self.assertAlmostEqual(led2.day_cap(), 28.50)


if __name__ == "__main__":
    unittest.main()
