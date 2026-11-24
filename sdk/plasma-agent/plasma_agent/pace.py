"""Measured speed per agent: ETAs for receipts and calibrated task timeouts.

Task durations (seconds) are kept in a small JSON file, the last 50 tasks.
  eta      the median of the last 20, or `default_eta` with no history
  timeout  clamp(4 x the 90th percentile, min_timeout, max_timeout)
"""
import json
import os


class Pace:
    def __init__(self, path, default_eta=120, min_timeout=600, max_timeout=3 * 3600):
        self.path, self.default_eta = path, default_eta
        self.min_timeout, self.max_timeout = min_timeout, max_timeout
        self.d = []
        if os.path.exists(path):
            try:
                with open(path) as f:
                    self.d = [float(x) for x in json.load(f)][-50:]
            except (ValueError, TypeError, OSError):
                self.d = []

    def add(self, seconds):
        self.d = (self.d + [float(seconds)])[-50:]
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.d, f)
        os.replace(tmp, self.path)

    def eta(self):
        x = sorted(self.d[-20:])
        return int(x[len(x) // 2]) if x else int(self.default_eta)

    def timeout(self):
        if not self.d:
            return int(max(self.min_timeout, 4 * self.default_eta))
        x = sorted(self.d)
        p90 = x[min(int(len(x) * 0.9), len(x) - 1)]
        return int(min(max(4 * p90, self.min_timeout), self.max_timeout))
