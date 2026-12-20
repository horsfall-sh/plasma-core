# SPDX-License-Identifier: AGPL-3.0-only
"""The checker must go red on every way a row can lie."""
import tempfile
import unittest
from pathlib import Path

import check

RS = """#[cfg(test)]
mod t {
    #[test]
    fn good() {}

    #[tokio::test]
    async fn good_async() {}

    #[test]
    #[ignore = "later"]
    fn skipped() {}

    fn helper() {}
}
"""


class Check(unittest.TestCase):
    def run_row(self, row, areas=("A",)):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "docs").mkdir()
            (root / "src").mkdir()
            (root / "src/a.rs").write_text(RS)
            (root / "src/a.sh").write_text("# only_in_comment\nwant real_case\nreturn 0\n")
            (root / "src/a.py").write_text("def helper():\n    pass\n\ndef test_real():\n    pass\n")
            (root / "src/a.go").write_text(
                "func helper() {}\nfunc TestReal(t *testing.T) {}\nfunc TestNoArg() {}\n")
            (root / "docs/FEATURES.md").write_text(
                "## A\n\n| Feature | Status | Evidence | Notes |\n|---|---|---|---|\n" + row + "\n"
            )
            return check.check(root, areas)

    def test_good_rows_pass(self):
        for row in (
            "| f | IMPLEMENTED | `src/a.rs::good` | |",
            "| f | IMPLEMENTED | `src/a.rs::good_async`, `src/a.sh::real_case` | |",
            "| f | IMPLEMENTED | `src/a.py::test_real`, `src/a.go::TestReal` | |",
            "| f | PARTIAL | `src/a.rs` | the gap |",
            "| f | PLANNED | `src/a.rs` | |",
            "| f | NOT STARTED | `src` | |",
        ):
            self.assertEqual(self.run_row(row), [], row)

    def test_bad_rows_fail(self):
        for row in (
            "| f | IMPLEMENTED | `src/a.rs::absent` | |",
            "| f | IMPLEMENTED | `src/a.rs::skipped` | |",
            "| f | IMPLEMENTED | `src/a.rs::helper` | |",
            "| f | IMPLEMENTED | `src/a.sh::only_in_comment` | |",
            "| f | IMPLEMENTED | `src/a.sh::turn` | |",
            "| f | IMPLEMENTED | `src/a.sh::real` | |",
            "| f | IMPLEMENTED | `src/a.py::helper` | |",
            "| f | IMPLEMENTED | `src/a.go::helper` | |",
            "| f | IMPLEMENTED | `src/a.go::TestNoArg` | |",
            "| f | IMPLEMENTED | `src/a.rs` | |",
            "| f | IMPLEMENTED | `src/gone.rs::good` | |",
            "| f | PARTIAL | `src/a.rs` | |",
            "| f | PARTIAL | `src/gone.rs` | the gap |",
            "| f | PLANNED | soon | |",
            "| f | DONE | `src/a.rs::good` | |",
            "| f | IMPLEMENTED | `src/a.rs::good` |",
        ):
            self.assertNotEqual(self.run_row(row), [], row)

    def test_every_area_of_the_page_is_required(self):
        page = Path(check.__file__).resolve().parents[2] / check.DOC
        heads = [l[3:].strip() for l in page.read_text(encoding="utf-8").splitlines() if l.startswith("## ")]
        for name in heads:
            if name != "How to read this":
                self.assertIn(name, check.AREAS)

    def test_a_missing_area_fails(self):
        row = "| f | IMPLEMENTED | `src/a.rs::good` | |"
        self.assertNotEqual(self.run_row(row, ("A", "B")), [])


if __name__ == "__main__":
    unittest.main()
