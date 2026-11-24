# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for fused search (design §5; §11 items 1, 4, 5 and 7). Stdlib unittest.

Run: python3 -I -m unittest discover -s tools/kb/tests -t tools/kb
"""
from __future__ import annotations

import json
import unittest

from kblib import code, keyword, search

from .test_code import CodeFixture


def ranks(*keys):
    """A lane's rank list, one document per rank."""
    return [[(k, "repo", f"{k}:1")] for k in keys]


class TestFusion(unittest.TestCase):
    def test_rrf_sums_over_lanes(self):
        docs = search.fuse({"keyword": ranks("a", "b"), "code": ranks("x", "y", "z", "a")})
        a = next(d for d in docs if d.key == "a")
        self.assertEqual(a.ranks, {"keyword": 1, "code": 4})
        self.assertAlmostEqual(a.score, 1 / 61 + 1 / 64)

    def test_tiers_acceptance_item_5(self):
        # one document in two lanes, one at rank 2 in one lane, one at rank 7 in one lane
        kw = ranks("two-lane")
        cx = ranks("two-lane", "rank2", "c3", "c4", "c5", "c6", "rank7")
        docs = search.fuse({"keyword": kw, "code": cx})
        tier = {d.key: d.tier for d in docs}
        self.assertEqual((tier["two-lane"], tier["rank2"], tier["rank7"]), (1, 2, 3))
        order = [d.key for d in search.cut(docs, 50)]
        self.assertLess(order.index("two-lane"), order.index("rank2"))
        self.assertLess(order.index("rank2"), order.index("rank7"))

    def test_rank_3_is_tier_2_rank_4_is_tier_3(self):
        docs = {d.key: d.tier for d in search.fuse({"keyword": ranks("a", "b", "c", "d")})}
        self.assertEqual((docs["c"], docs["d"]), (2, 3))

    def test_tier_3_shown_only_when_fewer_than_five_above(self):
        four = search.fuse({"keyword": ranks("a", "b", "c", "t3"), "code": ranks("d")})
        self.assertIn("t3", [d.key for d in search.cut(four, 50)])
        five = search.fuse({"keyword": ranks("a", "b", "c", "t3"), "code": ranks("d", "e")})
        self.assertEqual(len([d for d in five if d.tier < 3]), 5)
        self.assertNotIn("t3", [d.key for d in search.cut(five, 50)])

    def test_tier_orders_before_score(self):
        # two lanes at rank 70 score 2/130, below one lane at rank 1 (1/61); tier 1 still leads
        docs = search.fuse({"keyword": ranks("solo", *[f"k{i}" for i in range(68)], "both"),
                            "code": ranks(*[f"c{i}" for i in range(69)], "both")})
        both = next(d for d in docs if d.key == "both")
        self.assertEqual(both.ranks, {"keyword": 70, "code": 70})
        self.assertLess(both.score, next(d for d in docs if d.key == "solo").score)
        self.assertEqual(docs[0].key, "both")

    def test_first_rank_in_a_lane_counts(self):
        docs = search.fuse({"code": [[("f", "repo", "f:1")], [("f", "repo", "f:9")]]})
        self.assertEqual((docs[0].ranks, docs[0].cites), ({"code": 1}, {"code": "f:1"}))


class SearchFixture(CodeFixture):
    def build_all(self):
        keyword.build(self.cfg(), self.tracked())
        code.build(self.cfg(), self.tracked())


class TestSearchCli(SearchFixture):
    def test_note_meets_its_code_across_lanes(self):
        self.build_all()
        rc, out, _ = self.kb("search", "seal")
        self.assertEqual(rc, 0, out)
        lines = out.splitlines()
        self.assertEqual(lines[0], "local overlay: none")
        self.assertIn("semantic lane off (not installed)", lines)
        self.assertEqual(lines[lines.index("tier 1") + 1].split()[1], "knowledge/store/found/seal-note.md")
        self.assertIn("(via code: field)", out)

    def test_missing_lane_reported_and_never_built(self):
        keyword.build(self.cfg(), self.tracked())
        rc, out, _ = self.kb("search", "replay")
        self.assertEqual(rc, 0, out)
        self.assertIn("code index missing; run /kb-reindex", out)
        self.assertIn("lanes: keyword 1 hits, code missing, semantic off", out)
        self.assertFalse(code.index_path(self.cfg()).exists())

    def test_no_index_at_all_is_reported_not_built(self):
        rc, out, _ = self.kb("search", "replay")
        self.assertEqual(rc, 1)
        self.assertIn("keyword index missing; run /kb-reindex", out)
        self.assertIn("no results", out)
        self.assertFalse((self.root / ".kb").exists())

    def test_stale_lane_banner_and_still_used(self):
        self.commit("one")
        self.build_all()
        p = keyword.index_path(self.cfg())
        before = p.read_bytes()
        self.write("knowledge/store/found/padding.md",
                   (self.root / "knowledge/store/found/padding.md").read_text() + "\nquokka\n")
        self.commit("two")
        rc, out, _ = self.kb("search", "replay")
        self.assertEqual(rc, 0, out)
        self.assertIn("keyword index 1 commit behind, 1 file changed; run /kb-reindex", out)
        self.assertIn("knowledge/store/found/padding.md", out)
        self.assertEqual(p.read_bytes(), before)     # search never rebuilds
        self.assertEqual(self.kb("search", "quokka")[0], 1)

    def test_overlay_hits_labelled(self):
        ov = self.tmp / "overlay"
        ov.mkdir()
        (ov / "team.md").write_text("# Team\n\nplatypus\n")
        self.write("knowledge/kb.local.toml", f'overlay = ["{ov}"]\n')
        self.build_all()
        rc, out, _ = self.kb("search", "platypus")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.splitlines()[0], "local overlay: 1 root")
        self.assertIn("[overlay] team.md  [keyword #1]", out)

    def test_require_overlay_refuses(self):
        self.build_all()
        rc, out, err = self.kb("search", "seal", env={"KB_REQUIRE_OVERLAY": "1"})
        self.assertEqual(rc, 2)
        self.assertEqual(out.splitlines()[0], "local overlay: none")
        self.assertIn("no local overlay", err)

    def test_malformed_index_fails_closed(self):
        self.build_all()
        p = code.index_path(self.cfg())
        idx = json.loads(p.read_text())
        idx["files"] = []
        p.write_text(json.dumps(idx))
        rc, _out, err = self.kb("search", "seal")
        self.assertEqual(rc, 2)
        self.assertIn("malformed files", err)


if __name__ == "__main__":
    unittest.main()
