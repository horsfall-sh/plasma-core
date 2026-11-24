# SPDX-License-Identifier: AGPL-3.0-only
"""Fused search over the lanes (design §5): reciprocal rank fusion, then tiers.

Search reads the indexes and never writes one. A stale lane is still used and
prints a banner, a missing lane is reported, and a malformed index is an error
(exit 2, from lane.load).

Lanes are fused by document. The keyword lane ranks the documents its chunks
come from. The code lane ranks the source files its symbols come from, and a
note whose `code:` field covers a file shares that file's rank, so a note about
a symbol and the symbol's file meet across lanes.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import code, keyword
from .config import Config

RRF_K = 60
TIER2_RANK = 3        # rank 3 or better in exactly one lane is tier 2
TIER3_UNLESS = 5      # tier 3 is listed only when tiers 1 and 2 hold fewer than this
LANE_DEPTH = 50       # hits read from each lane before fusion
SEMANTIC_OFF = "semantic lane off (not installed)"


@dataclass
class Doc:
    key: str
    origin: str
    ranks: dict[str, int] = field(default_factory=dict)   # lane -> 1-based rank
    cites: dict[str, str] = field(default_factory=dict)   # lane -> the lane's best citation

    @property
    def score(self) -> float:
        return sum(1.0 / (RRF_K + r) for r in self.ranks.values())

    @property
    def tier(self) -> int:
        if len(self.ranks) >= 2:
            return 1
        return 2 if min(self.ranks.values()) <= TIER2_RANK else 3

    def label(self) -> str:
        if self.origin == "overlay":
            return "[overlay] " + self.key.split("/", 2)[2]
        return self.key


@dataclass
class Result:
    banners: list[str]
    lanes: dict[str, str]          # lane -> "<n> hits", "missing" or "off"
    docs: list[Doc]                # fused, tiered and cut


def _keyword_ranks(hits: list[keyword.Hit]) -> list[tuple[str, str, str]]:
    out, seen = [], set()
    for h in hits:
        if h.key not in seen:
            seen.add(h.key)
            cite = h.label() + (f" {h.heading}" if h.heading else "")
            out.append((h.key, h.origin, cite))
    return out


def _code_ranks(hits: list[code.Hit]) -> list[list[tuple[str, str, str]]]:
    """One rank per source file; the notes covering it share the rank."""
    out, seen = [], set()
    for h in hits:
        if h.path in seen:
            continue
        seen.add(h.path)
        group = [(h.path, "repo", h.label())]
        group += [(n, "repo", f"{h.label()} (via code: field)") for n in h.notes if n != h.path]
        out.append(group)
    return out


def fuse(lanes: dict[str, list[list[tuple[str, str, str]]]]) -> list[Doc]:
    """RRF over per-lane rank lists. Each rank is a group of (key, origin, cite) sharing it."""
    docs: dict[str, Doc] = {}
    for lane, groups in lanes.items():
        for rank, group in enumerate(groups, 1):
            for key, origin, cite in group:
                d = docs.setdefault(key, Doc(key, origin))
                if lane not in d.ranks:
                    d.ranks[lane] = rank
                    d.cites[lane] = cite
    return sorted(docs.values(), key=lambda d: (d.tier, -d.score, d.key))


def cut(docs: list[Doc], limit: int) -> list[Doc]:
    top = [d for d in docs if d.tier < 3]
    if len(top) < TIER3_UNLESS:
        top = docs
    return top[:limit]


def run(cfg: Config, tracked: list[str], q: str, limit: int = 10) -> Result:
    banners: list[str] = []
    counts: dict[str, str] = {}
    ranked: dict[str, list[list[tuple[str, str, str]]]] = {}

    kw = keyword.load(cfg)
    st = keyword.staleness(cfg, tracked, kw)
    if st.banner():
        banners.append(st.banner())
    if kw is None:
        counts["keyword"] = "missing"
    else:
        hits = keyword.search(kw, q, LANE_DEPTH)
        counts["keyword"] = f"{len(hits)} hits"
        ranked["keyword"] = [[r] for r in _keyword_ranks(hits)]

    cx = code.load(cfg)
    st = code.staleness(cfg, tracked, cx)
    if st.banner():
        banners.append(st.banner())
    if cx is None:
        counts["code"] = "missing"
    else:
        hits = code.search(cfg, cx, q, tracked, LANE_DEPTH)
        counts["code"] = f"{len(hits)} hits"
        ranked["code"] = _code_ranks(hits)

    counts["semantic"] = "off"
    banners.append(SEMANTIC_OFF)
    return Result(banners, counts, cut(fuse(ranked), limit))


def render(res: Result) -> list[str]:
    lines = list(res.banners)
    lines.append("lanes: " + ", ".join(f"{k} {v}" for k, v in res.lanes.items()))
    tier = None
    for n, d in enumerate(res.docs, 1):
        if d.tier != tier:
            tier = d.tier
            lines.append(f"tier {tier}")
        lanes = ", ".join(f"{k} #{r}" for k, r in sorted(d.ranks.items()))
        lines.append(f"{n:>3}. {d.label()}  [{lanes}]")
        for k in sorted(d.cites):
            lines.append(f"       {k}: {d.cites[k]}")
    if not res.docs:
        lines.append("no results")
    return lines
