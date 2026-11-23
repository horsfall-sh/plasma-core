#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""kb: the knowledge store tool (docs/design/knowledge-store.md). Stdlib only.

Run it as `python3 -I tools/kb/kb.py <command>`. This build has `status` and
`audit`; the search lanes and creators arrive in later steps (design §12).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from kblib import audit, config  # noqa: E402


def _overlay_gate(cfg: config.Config) -> int | None:
    print(config.overlay_line(cfg))
    if config.require_overlay() and not cfg.overlay:
        print("no local overlay", file=sys.stderr)
        return 2
    return None


def cmd_status(cfg: config.Config) -> int:
    rc = _overlay_gate(cfg)
    if rc is not None:
        return rc
    notes = audit.note_paths(cfg, config.tracked_files(cfg.root))
    print(f"topics: {len(cfg.topics)}  types: {len(cfg.types)}  notes: {len(notes)}")
    return 0


def cmd_audit(cfg: config.Config) -> int:
    print(config.overlay_line(cfg))
    probs = audit.run(cfg, config.tracked_files(cfg.root))
    for p in probs:
        print(p)
    print(f"kb audit: {len(probs)} problem{'s' if len(probs) != 1 else ''}")
    return 1 if probs else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kb")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2],
                    help="repository root (default: the one holding this tool)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="overlay state and store counts")
    sub.add_parser("audit", help="check the store's structural rules")
    args = ap.parse_args(argv)
    try:
        cfg = config.load(args.root)
    except config.ConfigError as e:
        print(f"kb: {e}", file=sys.stderr)
        return 2
    return {"status": cmd_status, "audit": cmd_audit}[args.cmd](cfg)


if __name__ == "__main__":
    sys.exit(main())
