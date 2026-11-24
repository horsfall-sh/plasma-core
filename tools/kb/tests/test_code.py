# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the code graph lane and the shared lane checks (design §5 item 3; §11 item 7).

Run: python3 -I -m unittest discover -s tools/kb/tests -t tools/kb
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import unittest

from pathlib import Path

from kblib import code, config, keyword, lane

from .test_keyword import KwFixture

RUST = '''use std::collections::{
    HashMap, BTreeMap,
};
pub use crate::wire::Envelope;

/// fn not_a_def() in a doc comment
pub struct Sealer { key: [u8; 32] }

pub(crate) enum Mode { A, B }

pub trait Seal {
    fn seal(&self) -> Vec<u8>;
}

impl Seal for Sealer {
    fn seal(&self) -> Vec<u8> {
        let s = "call_in_string()";
        helper(self.key.len()) /* inline_comment() */
    }
}

impl<T: Clone> Wrapper<T> {}

pub async fn open_box(b: &[u8]) -> Result<(), Error> {
    Sealer::new().seal();
    println!("x");
    Ok(())
}

mod tests {}
'''

GO = '''package verify

import (
\t"fmt"
\tw "example.invalid/wire"
)

import "os"

type (
\tChecker struct{}
\tMode int
)

type Result struct{ ok bool }

// func notADef() in a comment
func (c *Checker) Run(x int) error {
\tfmt.Println("callInString()")
\treturn checkOne(x)
}

func checkOne(x int) error { return nil }

func Generic[T any](t T) {}
'''


def names(rows, kind=None):
    return [r["name"] for r in rows if kind is None or r["kind"] == kind]


class TestRustExtractor(unittest.TestCase):
    def setUp(self):
        self.defs, self.uses, self.calls = code.extract("a.rs", RUST)

    def test_definitions(self):
        self.assertEqual([(d["kind"], d["name"]) for d in self.defs], [
            ("struct", "Sealer"), ("enum", "Mode"), ("trait", "Seal"), ("fn", "seal"),
            ("impl", "Seal for Sealer"), ("fn", "seal"), ("impl", "Wrapper"),
            ("fn", "open_box"), ("mod", "tests"),
        ])
        self.assertEqual(self.defs[0]["line"], 7)

    def test_comments_are_not_definitions(self):
        self.assertNotIn("not_a_def", names(self.defs))

    def test_uses_join_multiline(self):
        self.assertEqual(self.uses, [
            {"line": 1, "path": "std::collections::{HashMap,BTreeMap,}"},
            {"line": 4, "path": "crate::wire::Envelope"},
        ])

    def test_calls_skip_strings_comments_keywords_and_own_name(self):
        c = names(self.calls)
        self.assertIn("helper", c)
        self.assertIn("new", c)
        self.assertIn("println", c)
        self.assertIn("Ok", c)
        for absent in ("call_in_string", "inline_comment", "if", "open_box"):
            self.assertNotIn(absent, c)


class TestGoExtractor(unittest.TestCase):
    def setUp(self):
        self.defs, self.uses, self.calls = code.extract("a.go", GO)

    def test_definitions_with_blocks_and_methods(self):
        self.assertEqual([(d["kind"], d["name"]) for d in self.defs], [
            ("type", "Checker"), ("type", "Mode"), ("type", "Result"),
            ("method", "Checker.Run"), ("func", "checkOne"), ("func", "Generic"),
        ])

    def test_imports(self):
        self.assertEqual([u["path"] for u in self.uses], ["fmt", "example.invalid/wire", "os"])

    def test_calls(self):
        c = names(self.calls)
        self.assertIn("checkOne", c)
        self.assertIn("Println", c)
        self.assertNotIn("callInString", c)
        self.assertNotIn("notADef", c)


class CodeFixture(KwFixture):
    def setUp(self):
        super().setUp()
        self.write("crypto/src/seal.rs", RUST)
        self.write("conformance/verify/check.go", GO)
        self.write("target/debug/build.rs", "fn generated() {}\n")
        self.write("knowledge/store/found/seal-note.md",
                   "---\ndate: 2026-01-04\ntype: finding\ntags: [finding]\nstatus: open\n"
                   "code: [crypto/src/]\n---\n\n# Seal note\n")
        self.home_links.append("[seal](store/found/seal-note.md)")
        self.audit()

    def build(self):
        return code.build(self.cfg(), self.tracked())


class TestCodeGraph(CodeFixture):
    def test_skip_dirs_and_topics(self):
        idx = self.build()
        self.assertEqual(sorted(idx["files"]), ["conformance/verify/check.go", "crypto/src/seal.rs"])
        cfg = self.cfg()
        self.assertEqual(code.topic_of(cfg, "crypto/src/seal.rs"), "crypto")
        self.assertEqual(code.topic_of(cfg, "ci.sh"), "release")
        self.assertIsNone(code.topic_of(cfg, "cipher/x.rs"))

    def test_longest_code_entry_wins(self):
        cfg = self.cfg()
        cfg.topics = {"release": {"code": ["tools/"]}, "kb": {"code": ["tools/kb/"]}}
        self.assertEqual(code.topic_of(cfg, "tools/kb/x.rs"), "kb")
        self.assertEqual(code.topic_of(cfg, "tools/other/x.rs"), "release")
        cfg.topics = dict(reversed(list(cfg.topics.items())))
        self.assertEqual(code.topic_of(cfg, "tools/kb/x.rs"), "kb")

    def test_search_definition_first_with_topic_and_note(self):
        idx = self.build()
        hits = code.search(self.cfg(), idx, "Sealer", self.tracked())
        top = hits[0]
        self.assertEqual((top.path, top.line, top.kind), ("crypto/src/seal.rs", 7, "struct"))
        self.assertEqual(top.topic, "crypto")
        self.assertEqual(top.notes, ["knowledge/store/found/seal-note.md"])

    def test_call_hits_are_labelled_approximate(self):
        idx = self.build()
        hits = code.search(self.cfg(), idx, "checkOne", self.tracked())
        self.assertEqual(hits[0].kind, "func")
        calls = [h for h in hits if h.kind == "call"]
        self.assertTrue(calls)
        self.assertTrue(all(h.label().endswith("(approximate)") for h in calls))
        self.assertFalse(hits[0].label().endswith("(approximate)"))

    def test_word_part_match(self):
        idx = self.build()
        self.assertIn("open_box", [h.name for h in code.search(self.cfg(), idx, "box", self.tracked())])

    def test_incremental_update(self):
        self.build()
        self.write("crypto/src/seal.rs", RUST + "\npub fn added_later() {}\n")
        idx, n = code.update(self.cfg(), self.tracked())
        self.assertEqual((n["reread"], n["unchanged"], n["removed"]), (1, 1, 0))
        self.assertIn("added_later", names(idx["files"]["crypto/src/seal.rs"]["defs"]))

    def test_cli_status_and_staleness(self):
        rc, out, _ = self.kb("code", "status")
        self.assertEqual(rc, 1)
        self.assertIn("code index missing; run /kb-reindex", out)
        rc, out, _ = self.kb("code", "build")
        self.assertEqual(rc, 0)
        self.assertIn("(regex)", out)
        self.assertIn("call sites (approximate)", out)
        self.write("conformance/verify/check.go", GO + "\nfunc more() {}\n")
        rc, out, _ = self.kb("code", "status")
        self.assertEqual(rc, 1)
        self.assertIn("code index 1 file changed; run /kb-reindex", out)


class TestCtags(CodeFixture):
    """A fake Universal Ctags on PATH: definitions come from it, uses and calls do not."""

    def setUp(self):
        super().setUp()
        bin_ = self.tmp / "bin"
        bin_.mkdir()
        exe = bin_ / "ctags"
        tags = [
            {"_type": "tag", "name": "FromCtags", "path": "crypto/src/seal.rs", "line": 3, "kind": "struct"},
            {"_type": "tag", "name": "Run", "path": "conformance/verify/check.go", "line": 9,
             "kind": "func", "scope": "Checker"},
            {"_type": "tag", "name": "Walk", "path": "conformance/verify/check.go", "line": 11,
             "kind": "methodSpec", "scope": "Checker"},
        ]
        exe.write_text("#!/bin/sh\n"
                       "if [ \"$1\" = --version ]; then echo 'Universal Ctags 6.0.0'; exit 0; fi\n"
                       f"echo \"$1\" > {self.tmp / 'argv1'}\n"
                       "cat >/dev/null\n"
                       + "".join(f"echo '{json.dumps(t)}'\n" for t in tags))
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        self.old_path = os.environ["PATH"]
        os.environ["PATH"] = f"{bin_}{os.pathsep}{self.old_path}"

    def tearDown(self):
        os.environ["PATH"] = self.old_path
        super().tearDown()

    def test_definitions_from_ctags(self):
        idx = self.build()
        self.assertEqual(idx["defs_from"], "ctags")
        self.assertEqual(names(idx["files"]["crypto/src/seal.rs"]["defs"]), ["FromCtags"])
        self.assertEqual(names(idx["files"]["conformance/verify/check.go"]["defs"]), ["Run", "Checker.Walk"])
        self.assertTrue(idx["files"]["crypto/src/seal.rs"]["uses"])

    def test_repo_option_files_are_not_loaded(self):
        self.build()
        self.assertEqual((self.tmp / "argv1").read_text().strip(), "--options=NONE")

    def test_ctags_vanishing_forces_full_rebuild(self):
        self.build()
        os.environ["PATH"] = self.old_path
        idx, n = code.update(self.cfg(), self.tracked())
        self.assertEqual(idx["defs_from"], "regex")
        self.assertEqual(n["unchanged"], 0)

    def test_failed_ctags_run_fails_closed(self):
        exe = self.tmp / "bin" / "ctags"
        exe.write_text("#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'Universal Ctags'; exit 0; fi\nexit 3\n")
        rc, _out, err = self.kb("code", "build")
        self.assertEqual(rc, 2)
        self.assertIn("ctags failed", err)


class TestMalformedIndex(CodeFixture):
    """An index that parses but is misshapen is an error (rc 2), never a rebuild."""

    SHAPES = {
        "list": [1],
        "no files": {"version": 1, "cursor": None},
        "files not a dict": {"version": 1, "cursor": None, "files": []},
        "entry not a dict": {"version": 1, "cursor": None, "files": {"a": 1}},
        "entry missing keys": {"version": 1, "cursor": None, "files": {"a": {"origin": "repo"}}},
        "bad cursor": {"version": 1, "cursor": 5, "files": {}},
        "bad origin": {"version": 1, "cursor": None, "files": {"a": {
            "origin": "elsewhere", "hash": "", "mtime": 0, "size": 0, "chunks": [],
            "defs": [], "uses": [], "calls": []}}},
    }

    def _check(self, lane_cmd, path, extra=None):
        for label, shape in self.SHAPES.items():
            if isinstance(shape, dict) and extra:
                shape = dict(shape, **extra)
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps(shape))
            for action in ("status", "update"):
                with self.subTest(shape=label, action=action):
                    rc, _out, err = self.kb(lane_cmd, action)
                    self.assertEqual(rc, 2, err)
                    self.assertIn("run kb", err)

    def test_keyword_shapes(self):
        self._check("index", keyword.index_path(self.cfg()))

    def test_code_shapes(self):
        self._check("code", code.index_path(self.cfg()), {"defs_from": "regex"})

    def test_bad_keyword_chunk(self):
        keyword.build(self.cfg(), self.tracked())
        p = keyword.index_path(self.cfg())
        idx = json.loads(p.read_text())
        next(iter(idx["files"].values()))["chunks"] = [{"line": "x"}]
        p.write_text(json.dumps(idx))
        rc, _out, err = self.kb("index", "status")
        self.assertEqual(rc, 2)
        self.assertIn("malformed chunk", err)

    def test_bad_code_row_and_source(self):
        self.build()
        p = code.index_path(self.cfg())
        idx = json.loads(p.read_text())
        idx["files"]["crypto/src/seal.rs"]["defs"] = [{"line": 1}]
        p.write_text(json.dumps(idx))
        self.assertEqual(self.kb("code", "status")[0], 2)
        idx["files"]["crypto/src/seal.rs"]["defs"] = []
        idx["defs_from"] = "guess"
        p.write_text(json.dumps(idx))
        self.assertEqual(self.kb("code", "update")[0], 2)


class TestSymlinks(CodeFixture):
    """A tracked or overlay symlink is never read into .kb/, in either lane."""

    def setUp(self):
        super().setUp()
        self.secret = self.tmp / "outside"
        self.secret.mkdir()
        (self.secret / "key.rs").write_text("fn leaked_secret_symbol() {}\n")
        (self.secret / "key.md").write_text("# Leak\n\nleakedsecretword\n")
        os.symlink(self.secret / "key.rs", self.root / "crypto/src/link.rs")
        os.symlink(self.secret / "key.md", self.root / "knowledge/store/found/link.md")
        os.symlink(self.secret, self.root / "crypto/linkdir")
        (self.secret / "inner.rs").write_text("fn leaked_via_dir() {}\n")

    def test_code_lane_skips_symlinks(self):
        t = self.tracked()
        self.assertIn("crypto/src/link.rs", t)
        idx = self.build()
        self.assertNotIn("crypto/src/link.rs", idx["files"])
        self.assertNotIn("leaked", (code.index_path(self.cfg())).read_text())

    def test_keyword_lane_skips_symlinks(self):
        idx = keyword.build(self.cfg(), self.tracked())
        self.assertNotIn("knowledge/store/found/link.md", idx["files"])
        self.assertEqual(keyword.search(idx, "leakedsecretword"), [])

    def test_overlay_symlink_skipped(self):
        ov = self.tmp / "overlay"
        ov.mkdir()
        (ov / "real.md").write_text("# Real\n\nplatypus\n")
        os.symlink(self.secret / "key.md", ov / "link.md")
        os.symlink(self.secret, ov / "linkdir")
        self.write("knowledge/kb.local.toml", f'overlay = ["{ov}"]\n')
        idx = keyword.build(self.cfg(), self.tracked())
        self.assertEqual(sorted(idx["files"]).count("overlay/0/link.md"), 0)
        self.assertIn("overlay/0/real.md", idx["files"])
        self.assertEqual([k for k in idx["files"] if "link" in k], [])

    def test_anchor_symlink_skipped(self):
        os.symlink(self.secret / "key.md", self.root / "docs-link.md")
        self.anchor_rows.append("| [docs-link.md](../docs-link.md) | core-wire |")
        self.audit()
        idx = keyword.build(self.cfg(), self.tracked())
        self.assertNotIn("docs-link.md", idx["files"])


class TestRegularFile(unittest.TestCase):
    """Both halves of lane.regular_file stand on their own."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kb-rf-"))
        (self.tmp / "root").mkdir()
        (self.tmp / "out").mkdir()
        (self.tmp / "root" / "a.rs").write_text("x")
        (self.tmp / "out" / "b.rs").write_text("x")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_symlink_inside_root_refused(self):
        os.symlink(self.tmp / "root" / "a.rs", self.tmp / "root" / "l.rs")
        self.assertTrue(lane.regular_file(self.tmp / "root" / "a.rs", self.tmp / "root"))
        self.assertFalse(lane.regular_file(self.tmp / "root" / "l.rs", self.tmp / "root"))

    def test_file_under_symlinked_dir_refused(self):
        os.symlink(self.tmp / "out", self.tmp / "root" / "d")
        self.assertFalse(lane.regular_file(self.tmp / "root" / "d" / "b.rs", self.tmp / "root"))


class TestCursorShape(CodeFixture):
    """A cursor that is not a full hex sha is malformed, so it never reaches git as an argument."""

    def test_option_shaped_cursor_refused(self):
        for lane_cmd, mod in (("index", keyword), ("code", code)):
            mod.build(self.cfg(), self.tracked())
            p = mod.index_path(self.cfg())
            for bad in ("--help", "HEAD", "abc123", "g" * 40, "a" * 40 + "\n"):
                idx = json.loads(p.read_text())
                idx["cursor"] = bad
                p.write_text(json.dumps(idx))
                with self.subTest(lane=lane_cmd, cursor=bad):
                    rc, _out, err = self.kb(lane_cmd, "status")
                    self.assertEqual(rc, 2, err)
                    self.assertIn("malformed cursor", err)

    def test_real_sha_cursor_accepted(self):
        self.commit("one")
        keyword.build(self.cfg(), self.tracked())
        self.assertEqual(self.kb("index", "status")[0], 0)


class TestFieldPathValues(KwFixture):
    """A front matter value holding '/' is reachable as a field query."""

    def test_related_path_field(self):
        self.write("knowledge/store/found/rel.md",
                   "---\ndate: 2026-01-05\ntype: finding\ntags: [finding]\nstatus: open\n"
                   "related: [docs/x.md]\n---\n\n# Rel\n")
        idx = keyword.build(self.cfg(), self.tracked())
        hits = keyword.search(idx, "related:docs/x.md")
        self.assertEqual([h.key for h in hits], ["knowledge/store/found/rel.md"])


if __name__ == "__main__":
    unittest.main()
