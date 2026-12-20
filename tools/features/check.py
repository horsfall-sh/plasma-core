#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fail when docs/FEATURES.md names a file or a test that is not there.

It proves that the evidence exists, not that it covers the row. Stdlib only.
"""
import re
import sys
from pathlib import Path

DOC = "docs/FEATURES.md"
STATUSES = ("IMPLEMENTED", "PARTIAL", "PLANNED", "NOT STARTED")
AREAS = (
    "Identity and keys", "Envelopes and signing", "Crypto and sealing",
    "Delivery, queues and topics", "Transactions", "Store", "Ledger and compliance",
    "Service calls and shared spaces", "Sidecar and MCP tools", "Console", "Memory", "Agent toolkit",
    "Deploy and kickstart", "Conformance",
)
HEADER = ["Feature", "Status", "Evidence", "Notes"]
TICKED = re.compile(r"`([^`]+)`")


def has_test(path, name):
    """True when `name` is a test (or, for scripts, a whole-word, non-comment label) in `path`."""
    text = path.read_text(encoding="utf-8")
    word = re.escape(name)
    if path.suffix == ".rs":
        attrs = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("#["):
                attrs.append(line)
                continue
            if line.startswith("//") or not line:
                continue
            if re.match(rf"(pub(\([^)]*\))?\s+)?(async\s+)?fn\s+{word}\b", line):
                is_test = any(re.match(r"#\[([a-z_]+::)*test\b", a) for a in attrs)
                ignored = any(a.startswith("#[ignore") for a in attrs)
                if is_test and not ignored:
                    return True
            attrs = []
        return False
    if path.suffix == ".py":
        # unittest and pytest only collect names that start with test
        return name.startswith("test") and re.search(
            rf"^\s*(async\s+)?def\s+{word}\s*\(", text, re.M) is not None
    if path.suffix == ".go":
        # go test only runs func TestXxx(t *testing.T)
        return name.startswith("Test") and re.search(
            rf"^func\s+{word}\s*\(\s*\w+\s+\*testing\.T\s*\)", text, re.M) is not None
    if path.suffix in (".sh", ".mjs"):
        mark = "#" if path.suffix == ".sh" else "//"
        # the whole name, not a piece of a longer word: "turn" is not in "return"
        whole = re.compile(rf"(?<![\w-]){word}(?![\w-])")
        return any(whole.search(l) for l in text.splitlines() if not l.lstrip().startswith(mark))
    return False


def cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def check(root, areas=AREAS):
    """Return a list of problems; empty means the page holds."""
    root = Path(root)
    problems, seen, rows = [], set(), {}
    area = None
    in_table = False
    for n, line in enumerate((root / DOC).read_text(encoding="utf-8").splitlines(), 1):
        if line.startswith("## "):
            area, in_table = line[3:].strip(), False
            continue
        if not line.startswith("|"):
            in_table = False
            continue
        row = cells(line)
        if row == HEADER:
            in_table = True
            seen.add(area)
            continue
        if not in_table or all(set(c) <= set("-: ") for c in row):
            continue
        where = f"{DOC}:{n}"
        if len(row) != len(HEADER):
            problems.append(f"{where}: {len(row)} cells, want {len(HEADER)}")
            continue
        _feature, status, evidence, notes = row
        rows[area] = rows.get(area, 0) + 1
        if status not in STATUSES:
            problems.append(f"{where}: unknown status {status!r}")
            continue
        tests = 0
        refs = 0
        for token in TICKED.findall(evidence):
            path, sep, name = token.partition("::")
            if "/" not in path and not sep:
                continue
            refs += 1
            target = root / path
            if not target.exists() or ".." in Path(path).parts or path.startswith("/"):
                problems.append(f"{where}: no such path {path}")
            elif sep:
                if target.is_file() and has_test(target, name):
                    tests += 1
                else:
                    problems.append(f"{where}: no test {name!r} in {path}")
        if status == "IMPLEMENTED" and not tests:
            problems.append(f"{where}: IMPLEMENTED needs a `path::test`")
        if status == "PARTIAL" and not (refs and notes):
            problems.append(f"{where}: PARTIAL needs a path and the gap in Notes")
        if status == "PLANNED" and not refs:
            problems.append(f"{where}: PLANNED needs a reference path")
    for name in areas:
        if name not in seen or not rows.get(name):
            problems.append(f"{DOC}: area {name!r} is missing or has no row")
    return problems


def main():
    root = Path(__file__).resolve().parents[2]
    problems = check(root)
    for p in problems:
        print(p, file=sys.stderr)
    if problems:
        return 1
    print("features: every named path and test exists")
    return 0


if __name__ == "__main__":
    sys.exit(main())
