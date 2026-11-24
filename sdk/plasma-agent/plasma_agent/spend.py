"""Token and dollar ledger with hard stops.

Every API call is bracketed by two records in an append-only JSONL file:

  reserve  written BEFORE the call, carrying the call's worst-case cost
  settle   written after the response, carrying the cost measured from `usage`

A reserve without a settle (the process died mid-call) counts as spent at its worst
case, so a crash can only over-count, never under-count. A call whose outcome is
unknown (timeout, dropped connection) is settled at its worst case for the same
reason; a call the API answered with an error status is settled at 0.

Stops, all checked against the worst case before the call is made:
  total   spent + worst > total_stop                      -> BudgetStop("total")
  day     spent_today + worst > day cap                   -> BudgetStop("day")

The day cap is adaptive and fixed once per UTC day, at the first touch of that day:

  cap = max(day_floor, pace_factor * remaining / days_left)

where remaining = total_stop - spent before the day, and days_left counts UTC days
from today to target_date inclusive (at least 1). The computed cap is written to
the ledger as a `day_cap` record, so it is logged and stable across restarts.

One process writes a ledger. Records are appended with O_APPEND and fsync.
"""
import datetime as dt
import json
import os
import sys
import time
import uuid


class BudgetStop(Exception):
    def __init__(self, kind, need, spent, limit):
        self.kind, self.need, self.spent, self.limit = kind, need, spent, limit
        super().__init__(f"budget stop ({kind}): spent ${spent:.4f} + worst case ${need:.4f} "
                         f"> limit ${limit:.2f}")


def log(event, **kw):
    """One JSON line on stderr. Never pass a secret."""
    sys.stderr.write(json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **kw},
                                default=str) + "\n")
    sys.stderr.flush()


def _utcnow():
    return dt.datetime.now(dt.timezone.utc)


class SpendLedger:
    # pace_factor is KEYWORD-REQUIRED ON PURPOSE - no default (red-keep A-170 NIT-2).
    # It used to default to 1.5, which silently front-loads any caller that does not think
    # about pacing: a 1.5 factor spends 1.5x the even daily share of the remaining budget,
    # and because day_cap() fixes the cap at the FIRST TOUCH of a UTC day, a caller that
    # inherited 1.5 by accident could not lower it again that day. Every caller now states
    # the pacing it means. The operational value for api-test-agent is 1.0, set in
    # examples/api-agent/agent.py's argparse default and asserted by test_agent_defaults.
    def __init__(self, path, *, total_stop, target_date, pace_factor, day_floor=20.0,
                 clock=_utcnow):
        self.path, self.total_stop, self.target_date = path, float(total_stop), target_date
        self.day_floor, self.pace_factor, self.clock = float(day_floor), float(pace_factor), clock
        self.reserves = {}   # id -> record (open or settled)
        self.settled = {}    # id -> settle record
        self.caps = {}       # day iso -> day_cap record
        self.first_day = None
        if os.path.exists(path):
            with open(path) as f:
                for n, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        r = json.loads(line)
                    except ValueError:
                        # A torn last line (crash mid-write) is tolerated; anything else is not.
                        if f.readline():
                            raise ValueError(f"{path}:{n}: corrupt spend ledger line") from None
                        continue
                    self._apply(r)
            self._drop_torn_tail()

    def _drop_torn_tail(self):
        """Cut a torn last line, so the next append starts on a line of its own.

        Without this, the next record is appended onto the fragment, the joined line fails to
        parse on the next load, and that record (say a reserve) is lost: an under-count.
        """
        with open(self.path, "r+b") as f:
            data = f.read()
            if data and not data.endswith(b"\n"):
                f.truncate(data.rfind(b"\n") + 1)
                f.flush()
                os.fsync(f.fileno())

    # ---- state
    def _apply(self, r):
        k = r.get("kind")
        if k == "reserve":
            self.reserves[r["id"]] = r
            self.first_day = self.first_day or r["day"]
        elif k == "settle":
            self.settled[r["id"]] = r
        elif k == "day_cap":
            self.caps[r["day"]] = r
            self.first_day = self.first_day or r["day"]

    def _write(self, r):
        r = {"t": self.clock().strftime("%Y-%m-%dT%H:%M:%SZ"), **r}
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (json.dumps(r, sort_keys=True) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        self._apply(r)
        return r

    def _cost(self, rid):
        s = self.settled.get(rid)
        return s["usd"] if s is not None else self.reserves[rid]["usd"]

    def today(self):
        return self.clock().date().isoformat()

    def spent_total(self):
        return sum(self._cost(i) for i in self.reserves)

    def spent_day(self, day=None):
        day = day or self.today()
        return sum(self._cost(i) for i, r in self.reserves.items() if r["day"] == day)

    def days_left(self, day=None):
        d = dt.date.fromisoformat(day or self.today())
        return max((self.target_date - d).days + 1, 1)

    def day_cap(self):
        """Today's cap; computed and logged at the first touch of the UTC day."""
        day = self.today()
        rec = self.caps.get(day)
        if rec is None:
            remaining = max(self.total_stop - self.spent_total() + self.spent_day(day), 0.0)
            dl = self.days_left(day)
            cap = max(self.day_floor, self.pace_factor * remaining / dl)
            rec = self._write({"kind": "day_cap", "day": day, "cap": round(cap, 4),
                               "remaining": round(remaining, 4), "days_left": dl})
        return rec["cap"]

    # ---- the call bracket
    def reserve(self, worst_usd, task=None):
        worst = float(worst_usd)
        cap = self.day_cap()
        total, day = self.spent_total(), self.spent_day()
        if total + worst > self.total_stop:
            raise BudgetStop("total", worst, total, self.total_stop)
        if day + worst > cap:
            raise BudgetStop("day", worst, day, cap)
        return self._write({"kind": "reserve", "id": uuid.uuid4().hex, "day": self.today(),
                            "usd": round(worst, 6), "task": task})["id"]

    def settle(self, rid, usd, usage=None, model=None, task=None, note=None):
        if rid not in self.reserves or rid in self.settled:
            raise ValueError(f"settle of unknown or settled reserve {rid}")
        r = {"kind": "settle", "id": rid, "usd": round(float(usd), 6), "task": task}
        if r["usd"] > self.reserves[rid]["usd"]:
            # The reserve was an estimate; past the stop, the overshoot is this one call's error.
            log("settle_over_reserve", id=rid, reserved=self.reserves[rid]["usd"], usd=r["usd"])
        if usage is not None:
            r["usage"] = usage
        if model:
            r["model"] = model
        if note:
            r["note"] = note
        self._write(r)

    def settle_worst(self, rid, note):
        self.settle(rid, self.reserves[rid]["usd"], note=note)

    # ---- reports
    def burn(self, day=None):
        """Burn line as of the end of `day` (default: today)."""
        day = day or self.today()
        spent = self.spent_total()
        remaining = max(self.total_stop - spent, 0.0)
        dl = max((self.target_date - dt.date.fromisoformat(day)).days, 0)  # days after `day`
        start = dt.date.fromisoformat(self.first_day or day)
        span = max((self.target_date - start).days + 1, 1)
        done = min(max((dt.date.fromisoformat(day) - start).days + 1, 0), span)
        expected = self.total_stop * done / span
        return {"spent": round(spent, 4), "remaining": round(remaining, 4), "days_left": dl,
                "expected_by_now": round(expected, 4),
                "pace": "on pace" if spent >= 0.9 * expected else "behind"}

    def burn_line(self, day=None):
        b = self.burn(day)
        return (f"burn: spent ${b['spent']:.2f}, remaining ${b['remaining']:.2f}, "
                f"{b['days_left']} days left to {self.target_date}, {b['pace']} "
                f"(linear target ${b['expected_by_now']:.2f})")
