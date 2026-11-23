# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for kb status and kb audit (design §11 items 3, 6, 7 and 12). Stdlib unittest.

Run: python3 -I -m unittest discover -s tools/kb/tests -t tools/kb
"""
from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

KB = Path(__file__).resolve().parents[1]
REPO = KB.parents[1]
sys.path.insert(0, str(KB))

import kb  # noqa: E402
from kblib import audit, config, frontmatter, links  # noqa: E402

HOME = """---
date: 2026-01-02
type: moc
tags: [moc]
---

# Home

[anchors](anchors.md)
{links}
"""
ANCHORS = """---
date: 2026-01-02
type: meta
tags: [meta]
---

# Anchors

| Document | Topic |
|---|---|
| [README.md](../README.md) | release |
{rows}
"""
SPEC = """---
date: 2026-01-02
type: spec
tags: [spec, store]
status: {status}
topic: store
---

# A spec
{banner}
Body.
"""


def run(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    old = dict(os.environ)
    try:
        os.environ.pop("KB_REQUIRE_OVERLAY", None)
        os.environ.update(env or {})
        with redirect_stdout(out), redirect_stderr(err):
            rc = kb.main(argv)
    finally:
        os.environ.clear()
        os.environ.update(old)
    return rc, out.getvalue(), err.getvalue()


class Fixture(unittest.TestCase):
    """A throwaway git repository with the real kb.toml and templates."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kb-test-"))
        self.root = self.tmp / "repo"
        (self.root / "knowledge").mkdir(parents=True)
        shutil.copy(REPO / "knowledge" / "kb.toml", self.root / "knowledge" / "kb.toml")
        shutil.copytree(REPO / "templates", self.root / "templates")
        (self.root / "README.md").write_text("readme\n")
        (self.root / ".gitignore").write_text("knowledge/kb.local.toml\n.kb/\n")
        self.anchor_rows = []
        self.write("knowledge/store/proposed/a-spec.md", SPEC.format(status="draft", banner="\n> **Status: DRAFT.**\n"))
        self.home_links = ["[spec](store/proposed/a-spec.md)"]
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def audit(self):
        self.write("knowledge/home.md", HOME.format(links="\n".join(self.home_links)))
        self.write("knowledge/anchors.md", ANCHORS.format(rows="\n".join(self.anchor_rows)))
        subprocess.run(["git", "-C", str(self.root), "add", "-A"], check=True)
        cfg = config.load(self.root)
        return audit.run(cfg, config.tracked_files(self.root))

    def rules(self):
        return sorted({p[2] for p in self.audit()})


class TestStorePaths(Fixture):
    """kb.toml paths stay inside the repository (N-3)."""

    def set_store(self, line):
        key = line.split(" ", 1)[0]
        p = self.root / "knowledge" / "kb.toml"
        text, n = re.subn(rf"(?m)^{key} = .*$", line, p.read_text(encoding="utf-8"), count=1)
        self.assertEqual(n, 1)
        p.write_text(text, encoding="utf-8")

    def test_absolute_path_refused(self):
        self.set_store('templates = "/etc"')
        with self.assertRaisesRegex(config.ConfigError, "store.templates.*absolute"):
            config.load(self.root)

    def test_escape_refused(self):
        self.set_store('home = "../outside.md"')
        with self.assertRaisesRegex(config.ConfigError, "store.home.*leaves the repository"):
            config.load(self.root)

    def test_store_root_cannot_be_repo_root(self):
        for value in ('"."', '"knowledge/.."'):
            with self.subTest(value=value):
                self.set_store("root = " + value)
                with self.assertRaisesRegex(config.ConfigError, "store.root.*repository root"):
                    config.load(self.root)

    def test_inner_dotdot_allowed(self):
        self.set_store('anchors = "templates/../knowledge/anchors.md"')
        cfg = config.load(self.root)
        self.assertEqual(cfg.anchors, (self.root / "knowledge" / "anchors.md").resolve())


class TestRealTree(unittest.TestCase):
    def test_store_is_clean(self):
        cfg = config.load(REPO)
        probs = audit.run(cfg, config.tracked_files(REPO))
        self.assertEqual([str(p) for p in probs], [])


class TestAuditRules(Fixture):
    def test_clean_fixture(self):
        self.assertEqual(self.audit(), [])

    def test_no_front_matter(self):
        self.write("knowledge/store/x.md", "# x\n")
        self.home_links.append("[x](store/x.md)")
        self.assertIn("front-matter", self.rules())

    def test_bad_status_and_tags(self):
        self.write("knowledge/store/b.md", SPEC.format(status="shipped", banner="").replace("[spec, store]", "[store]"))
        self.home_links.append("[b](store/b.md)")
        msgs = [p[3] for p in self.audit()]
        self.assertTrue(any("vocabulary" in m for m in msgs), msgs)
        self.assertTrue(any("starting with the type" in m for m in msgs), msgs)

    def test_missing_required(self):
        self.write("knowledge/store/c.md", SPEC.format(status="accepted", banner="").replace("topic: store\n", ""))
        self.home_links.append("[c](store/c.md)")
        self.assertIn("missing 'topic'", [p[3] for p in self.audit()])

    def test_orphan(self):
        self.write("knowledge/store/lonely.md", SPEC.format(status="accepted", banner=""))
        self.assertEqual(self.rules(), ["orphan"])

    def test_broken_link(self):
        self.home_links.append("[gone](store/gone.md)")
        self.assertEqual(self.rules(), ["broken-link"])

    def test_link_in_code_is_ignored(self):
        self.home_links.append("`[gone](store/gone.md)`\n\n```\n[gone](store/gone.md)\n```")
        self.assertEqual(self.audit(), [])

    def test_wrong_folder_for_status(self):
        self.write("knowledge/store/d.md", SPEC.format(status="draft", banner="\n> **Status: DRAFT.**\n"))
        self.write("knowledge/store/proposed/e.md", SPEC.format(status="accepted", banner=""))
        self.home_links += ["[d](store/d.md)", "[e](store/proposed/e.md)"]
        msgs = [p[3] for p in self.audit() if p[2] == "placement"]
        self.assertEqual(len(msgs), 2, msgs)

    def test_superseded_stays(self):
        self.write("knowledge/store/proposed/f.md", SPEC.format(status="superseded", banner="\n> **Status: SUPERSEDED.**\n"))
        self.home_links.append("[f](store/proposed/f.md)")
        self.assertEqual(self.audit(), [])

    def test_unknown_topic_folder(self):
        self.write("knowledge/nope/g.md", SPEC.format(status="accepted", banner=""))
        self.home_links.append("[g](nope/g.md)")
        self.assertIn("placement", self.rules())

    def test_missing_banner(self):
        self.write("knowledge/store/proposed/h.md", SPEC.format(status="review", banner=""))
        self.home_links.append("[h](store/proposed/h.md)")
        self.assertEqual(self.rules(), ["banner"])

    def test_file_name_rule(self):
        self.write("knowledge/store/Bad_Name.md", SPEC.format(status="accepted", banner=""))
        self.home_links.append("[b](store/Bad_Name.md)")
        self.assertEqual(self.rules(), ["file-name"])

    def test_lesson_placement(self):
        lesson = "---\ndate: 2026-01-02\ntype: lesson\ntags: [lesson, store]\ntopic: store\n---\n\n# L\n"
        self.write("knowledge/store/2026-01.md", lesson)
        self.write("knowledge/store/lessons-learned/2026-02.md", lesson)
        self.home_links += ["[l](store/2026-01.md)", "[l](store/lessons-learned/2026-02.md)"]
        bad = [p[0] for p in self.audit()]
        self.assertEqual(set(bad), {"knowledge/store/2026-01.md"})

    def test_raw_is_not_a_note(self):
        self.write("knowledge/store/assessments/raw/dump.md", "no front matter, unlinked\n")
        self.assertEqual(self.audit(), [])

    def test_anchor_path_missing(self):
        self.anchor_rows.append("| [spec/gone.md](../spec/gone.md) | core-wire |")
        self.assertIn("anchors", self.rules())

    def test_missing_template(self):
        (self.root / "templates" / "runbook.md").unlink()
        self.assertEqual(self.rules(), ["template"])

    def test_overlay_link(self):
        (self.tmp / "overlay").mkdir()
        (self.tmp / "overlay" / "secret.md").write_text("x\n")
        self.write("knowledge/kb.local.toml", 'overlay = ["../overlay"]\n')
        self.home_links.append("[s](../../overlay/secret.md)")
        self.assertEqual(self.rules(), ["overlay-link"])

    def test_holdback_names(self):
        (self.tmp / "names.txt").write_text("# private\nzorblax\n")
        self.write("knowledge/kb.local.toml", 'holdback_names = "../names.txt"\n')
        self.write("knowledge/store/proposed/a-spec.md",
                   SPEC.format(status="draft", banner="\n> **Status: DRAFT.**\n\nAsk Zorblax.\n"))
        probs = self.audit()
        self.assertEqual([p[2] for p in probs], ["holdback"])
        self.assertNotIn("zorblax", str(probs[0]).lower())

    def test_holdback_list_unreadable_fails_closed(self):
        self.write("knowledge/kb.local.toml", 'holdback_names = "../absent.txt"\n')
        probs = self.audit()
        self.assertEqual([p[2] for p in probs], ["holdback"])
        # The problem names the local file where config says it is, not a fixed path.
        cfg = config.load(self.root)
        self.assertEqual(probs[0][0], config.local_path(cfg).relative_to(cfg.root).as_posix())

    def test_holdback_unreadable_note_fails_closed(self):
        (self.tmp / "names.txt").write_text("zorblax\n")
        self.write("knowledge/kb.local.toml", 'holdback_names = "../names.txt"\n')
        # A tracked file in the store that cannot be read: a dangling symlink.
        (self.root / "knowledge" / "store" / "gone.txt").symlink_to(self.tmp / "nowhere.txt")
        probs = [p for p in self.audit() if p[2] == "holdback"]
        self.assertEqual([p[0] for p in probs], ["knowledge/store/gone.txt"])
        self.assertIn("not scanned", probs[0][3])

    def test_overlay_leaves_tracked_tree_clean(self):
        (self.tmp / "overlay").mkdir()
        self.write("knowledge/kb.local.toml", 'overlay = ["../overlay"]\n')
        self.audit()
        st = subprocess.run(["git", "-C", str(self.root), "status", "--porcelain", "--ignored"],
                            check=True, capture_output=True, text=True).stdout
        self.assertNotIn("kb.local.toml", st.replace("!! knowledge/kb.local.toml", ""))


class TestOverlayLine(Fixture):
    def test_none_is_said(self):
        self.audit()
        rc, out, _ = run(["--root", str(self.root), "status"])
        self.assertEqual((rc, out.splitlines()[0]), (0, "local overlay: none"))

    def test_require_overlay(self):
        self.audit()
        rc, _, err = run(["--root", str(self.root), "status"], {"KB_REQUIRE_OVERLAY": "1"})
        self.assertNotEqual(rc, 0)
        self.assertIn("no local overlay", err)

    def test_overlay_counted(self):
        self.write("knowledge/kb.local.toml", 'overlay = ["../a", "../b"]\n')
        self.audit()
        rc, out, _ = run(["--root", str(self.root), "status"], {"KB_REQUIRE_OVERLAY": "1"})
        self.assertEqual((rc, out.splitlines()[0]), (0, "local overlay: 2 roots"))

    def test_broken_local_file_is_an_error(self):
        self.write("knowledge/kb.local.toml", "overlay = [\n")
        rc, _, err = run(["--root", str(self.root), "status"])
        self.assertEqual(rc, 2)
        self.assertIn("kb.local.toml", err)

    def test_audit_exit_code(self):
        self.home_links.append("[gone](store/gone.md)")
        self.audit()
        rc, out, _ = run(["--root", str(self.root), "audit"])
        self.assertEqual(rc, 1)
        self.assertTrue(out.startswith("local overlay: none\n"))


class TestFrontMatter(unittest.TestCase):
    def test_subset(self):
        fm, body = frontmatter.split("---\na: 1\nb: [x, 'y']\nc:\n  - p\n  - \"q\"\nd:\n---\nbody\n")
        self.assertEqual(fm, {"a": "1", "b": ["x", "y"], "c": ["p", "q"], "d": []})
        self.assertEqual(body, "body\n")

    def test_errors(self):
        for bad in ("---\na: 1\n", "---\na: 1\na: 2\n---\n", "---\n  - x\n---\n", "---\nnot a key\n---\n", "---\na: [x\n---\n"):
            with self.assertRaises(frontmatter.FrontMatterError, msg=bad):
                frontmatter.split(bad)

    def test_absent(self):
        self.assertEqual(frontmatter.split("# t\n"), (None, "# t\n"))


class TestLinks(unittest.TestCase):
    def test_relative_only(self):
        t = "[a](b.md#x) [w](https://e.org) [h](#top) ![img](i.png) [m](mailto:x) [c](<d e.md>)"
        self.assertEqual([x[1] for x in links.relative_links(t)], ["b.md", "d e.md"])


if __name__ == "__main__":
    unittest.main()
