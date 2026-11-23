# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the keyword lane (design §5 item 1; §11 items 1, 4 and 5). Stdlib unittest.

Run: python3 -I -m unittest discover -s tools/kb/tests -t tools/kb
"""
from __future__ import annotations

import os
import subprocess
import unittest

from kblib import config, keyword

from .test_kb import Fixture, run

GIT = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]

NOTE = """---
date: 2026-01-03
type: finding
tags: [finding]
status: shelved
---

# Envelope padding

The envelope pads every frame to a bucket size.

## Replay window

A receiver keeps a replay window of sequence numbers.
"""


class KwFixture(Fixture):
    def setUp(self):
        super().setUp()
        self.write("knowledge/store/found/padding.md", NOTE)
        self.home_links.append("[padding](store/found/padding.md)")
        self.audit()  # writes home and anchors, stages everything

    def commit(self, msg="c"):
        subprocess.run(["git", "-C", str(self.root), "add", "-A"], check=True)
        subprocess.run(["git", *GIT, "-C", str(self.root), "commit", "-q", "-m", msg], check=True)

    def cfg(self):
        return config.load(self.root)

    def tracked(self):
        subprocess.run(["git", "-C", str(self.root), "add", "-A"], check=True)
        return config.tracked_files(self.root)

    def kb(self, *argv, env=None):
        return run(["--root", str(self.root), *argv], env)


class TestTokeniser(unittest.TestCase):
    def test_lowercase_stopwords_and_compounds(self):
        self.assertEqual(keyword.tokens("The Replay_Window is in kb-search"),
                         ["replay_window", "replay", "window", "kb-search", "kb", "search"])

    def test_field_tokens(self):
        self.assertEqual(sorted(keyword.field_tokens({"status": "Shelved", "tags": ["a", "b"]})),
                         ["status:shelved", "tags:a", "tags:b"])

    def test_markdown_chunks_by_heading_with_lines(self):
        chunks = keyword.chunk("n.md", NOTE)
        self.assertEqual([(c.line, c.heading) for c in chunks],
                         [(8, "Envelope padding"), (12, "Replay window")])
        self.assertIn("status:shelved", chunks[0].words)
        self.assertIn("type:finding", chunks[0].words)
        self.assertNotIn("status:shelved", chunks[1].words)

    def test_heading_inside_fence_is_text(self):
        chunks = keyword.chunk("n.md", "# A\n```\n# not a heading\n```\n")
        self.assertEqual([c.heading for c in chunks], ["A"])
        self.assertIn("heading", chunks[0].words)

    def test_toml_tables_are_chunks(self):
        chunks = keyword.chunk("k.toml", 'a = 1\n[topics.crypto]\npaths = ["x"]\n')
        self.assertEqual([(c.line, c.heading) for c in chunks], [(1, ""), (2, "topics.crypto")])


class TestBM25(KwFixture):
    def test_ranks_the_matching_section(self):
        idx = keyword.build(self.cfg(), self.tracked())
        hits = keyword.search(idx, "replay window")
        self.assertEqual(hits[0].label(), "knowledge/store/found/padding.md:12")

    def test_rarer_term_outweighs_common(self):
        self.write("knowledge/store/found/b.md", "# B\n\nenvelope envelope envelope\n")
        self.write("knowledge/store/found/c.md", "# C\n\nenvelope bucket\n")
        idx = keyword.build(self.cfg(), self.tracked())
        top = keyword.search(idx, "envelope bucket")[0]
        self.assertIn(top.key, {"knowledge/store/found/c.md", "knowledge/store/found/padding.md"})
        self.assertNotEqual(top.key, "knowledge/store/found/b.md")

    def test_field_query(self):
        idx = keyword.build(self.cfg(), self.tracked())
        hits = keyword.search(idx, "status:shelved")
        self.assertEqual([h.label() for h in hits], ["knowledge/store/found/padding.md:8"])

    def test_fuzzy_matches_a_misspelling(self):
        idx = keyword.build(self.cfg(), self.tracked())
        hits = keyword.search(idx, "replai")
        self.assertTrue(hits)
        self.assertEqual(hits[0].line, 12)

    def test_short_terms_are_not_fuzzed(self):
        idx = keyword.build(self.cfg(), self.tracked())
        self.assertEqual(keyword.search(idx, "zzq"), [])

    def test_untracked_store_file_not_indexed(self):
        self.write("knowledge/store/found/loose.md", "# Loose\n\nquokka\n")
        idx = keyword.build(self.cfg(), config.tracked_files(self.root))
        self.assertEqual(keyword.search(idx, "quokka"), [])


class TestIncremental(KwFixture):
    def test_update_rereads_only_changed(self):
        keyword.build(self.cfg(), self.tracked())
        self.write("knowledge/store/found/padding.md", NOTE + "\nquokka\n")
        self.write("knowledge/store/found/new.md", "# New\n\nwombat\n")
        idx, n = keyword.update(self.cfg(), self.tracked())
        self.assertEqual((n["reread"], n["removed"]), (2, 0))
        self.assertTrue(keyword.search(idx, "quokka"))
        self.assertTrue(keyword.search(idx, "wombat"))

    def test_touch_without_change_is_not_reread(self):
        keyword.build(self.cfg(), self.tracked())
        p = self.root / "knowledge/store/found/padding.md"
        os.utime(p, ns=(1, 1))
        _idx, n = keyword.update(self.cfg(), self.tracked())
        self.assertEqual(n["reread"], 0)

    def test_removed_file_drops_out(self):
        keyword.build(self.cfg(), self.tracked())
        (self.root / "knowledge/store/found/padding.md").unlink()
        idx, n = keyword.update(self.cfg(), self.tracked())
        self.assertEqual(n["removed"], 1)
        self.assertEqual(keyword.search(idx, "replay"), [])

    def test_staleness_counts_commits_and_changes(self):
        self.commit("one")
        keyword.build(self.cfg(), self.tracked())
        st = keyword.staleness(self.cfg(), self.tracked(), keyword.load(self.cfg()))
        self.assertIsNone(st.banner())
        self.write("knowledge/store/found/padding.md", NOTE + "\nmore\n")
        self.commit("two")
        st = keyword.staleness(self.cfg(), self.tracked(), keyword.load(self.cfg()))
        self.assertEqual((st.behind, st.changed), (1, 1))
        self.assertEqual(st.banner(), "keyword index 1 commit behind, 1 file changed; run /kb-reindex")

    def test_cli_status_reports_missing_then_current(self):
        rc, out, _ = self.kb("index", "status")
        self.assertEqual(rc, 1)
        self.assertEqual(out.splitlines()[0], "local overlay: none")
        self.assertIn("keyword index missing; run /kb-reindex", out)
        rc, out, _ = self.kb("index", "build")
        self.assertEqual(rc, 0)
        rc, out, _ = self.kb("index", "status")
        self.assertEqual(rc, 0, out)
        self.assertIn("keyword index current", out)

    def test_corrupt_index_fails_closed(self):
        keyword.build(self.cfg(), self.tracked())
        keyword.index_path(self.cfg()).write_text("{not json")
        rc, _out, err = self.kb("index", "update")
        self.assertEqual(rc, 2)
        self.assertIn("run kb index build", err)


class TestIndexSafety(KwFixture):
    def test_refuses_when_index_dir_not_ignored(self):
        (self.root / ".gitignore").write_text("knowledge/kb.local.toml\n")
        rc, _out, err = self.kb("index", "build")
        self.assertEqual(rc, 2)
        self.assertIn("not gitignored", err)
        self.assertFalse((self.root / ".kb").exists())

    def test_require_overlay_blocks_index(self):
        rc, _out, _err = self.kb("index", "build", env={"KB_REQUIRE_OVERLAY": "1"})
        self.assertEqual(rc, 2)


class TestOverlayCorpus(KwFixture):
    def test_overlay_hits_are_labelled(self):
        ov = self.tmp / "overlay"
        (ov / ".git").mkdir(parents=True)
        (ov / "team.md").write_text("# Team\n\nplatypus\n")
        (ov / ".git" / "x.md").write_text("platypus\n")
        self.write("knowledge/kb.local.toml", f'overlay = ["{ov}"]\n')
        cfg = self.cfg()
        self.assertEqual(len(cfg.overlay), 1)
        idx = keyword.build(cfg, self.tracked())
        hits = keyword.search(idx, "platypus")
        self.assertEqual([h.label() for h in hits], ["[overlay] team.md:1"])

    def test_anchor_target_outside_store_indexed(self):
        self.write("docs/guide.md", "# Guide\n\nnumbat\n")
        self.anchor_rows.append("| [docs/guide.md](../docs/guide.md) | core-wire |")
        self.audit()
        idx = keyword.build(self.cfg(), self.tracked())
        self.assertEqual([h.label() for h in keyword.search(idx, "numbat")], ["docs/guide.md:1"])


if __name__ == "__main__":
    unittest.main()
