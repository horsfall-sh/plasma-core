#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""kb: the knowledge store tool (docs/design/knowledge-store.md). Stdlib only.

Run it as `python3 -I tools/kb/kb.py <command>`. This build has `status`,
`audit`, the keyword lane's `index`, the code graph's `code` and the fused `search`;
the semantic lane and the creators arrive in later steps (design §12).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from kblib import audit, code, config, keyword, search  # noqa: E402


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


LANES = {"index": ("keyword", keyword), "code": ("code", code)}


def _summary(name: str, idx: dict) -> str:
    files = idx["files"].values()
    if name == "keyword":
        return f"{len(idx['files'])} files, {sum(len(f['chunks']) for f in files)} chunks"
    return (f"{len(idx['files'])} files, {sum(len(f['defs']) for f in files)} definitions "
            f"({idx['defs_from']}), {sum(len(f['calls']) for f in files)} call sites (approximate)")


def cmd_lane(cfg: config.Config, cmd: str, action: str) -> int:
    rc = _overlay_gate(cfg)
    if rc is not None:
        return rc
    name, mod = LANES[cmd]
    tracked = config.tracked_files(cfg.root)
    if action == "build":
        print(f"{name} index built: {_summary(name, mod.build(cfg, tracked))}")
        return 0
    if action == "update":
        idx, n = mod.update(cfg, tracked)
        print(f"{name} index updated: {n['reread']} re-read, {n['unchanged']} unchanged, "
              f"{n['removed']} removed")
        return 0
    idx = mod.load(cfg)
    st = mod.staleness(cfg, tracked, idx)
    if idx is not None:
        print(f"{name} index: {_summary(name, idx)}, cursor {(st.cursor or 'no commit')[:12]}")
    banner = st.banner()
    print(banner or f"{name} index current")
    return 0 if banner is None else 1


def cmd_search(cfg: config.Config, query: str, limit: int) -> int:
    """Fused search (design §5). Reads the indexes, never rebuilds one. rc 1 when nothing matched."""
    rc = _overlay_gate(cfg)
    if rc is not None:
        return rc
    res = search.run(cfg, config.tracked_files(cfg.root), query, limit)
    for line in search.render(res):
        print(line)
    return 0 if res.docs else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kb")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2],
                    help="repository root (default: the one holding this tool)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="overlay state and store counts")
    sub.add_parser("audit", help="check the store's structural rules")
    ix = sub.add_parser("index", help="the keyword lane's index under .kb/ (design §5)")
    ix.add_argument("action", choices=["build", "update", "status"])
    cx = sub.add_parser("code", help="the code graph's index under .kb/ (design §5)")
    cx.add_argument("action", choices=["build", "update", "status"])
    sx = sub.add_parser("search", help="fused search over the lanes (design §5)")
    sx.add_argument("query", nargs="+")
    sx.add_argument("--limit", type=int, default=10)
    args = ap.parse_args(argv)
    try:
        cfg = config.load(args.root)
    except config.ConfigError as e:
        print(f"kb: {e}", file=sys.stderr)
        return 2
    try:
        if args.cmd == "search":
            return cmd_search(cfg, " ".join(args.query), args.limit)
        if args.cmd in LANES:
            return cmd_lane(cfg, args.cmd, args.action)
        return {"status": cmd_status, "audit": cmd_audit}[args.cmd](cfg)
    except config.ConfigError as e:
        print(f"kb: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
