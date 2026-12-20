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
            (root / "src/a.sh").write_text("# only_in_comment\nwant real_case\n")
            (root / "docs/FEATURES.md").write_text(
                "## A\n\n| Feature | Status | Evidence | Notes |\n|---|---|---|---|\n" + row + "\n"
            )
            return check.check(root, areas)

    def test_good_rows_pass(self):
        for row in (
            "| f | IMPLEMENTED | `src/a.rs::good` | |",
            "| f | IMPLEMENTED | `src/a.rs::good_async`, `src/a.sh::real_case` | |",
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
            "| f | IMPLEMENTED | `src/a.rs` | |",
            "| f | IMPLEMENTED | `src/gone.rs::good` | |",
            "| f | PARTIAL | `src/a.rs` | |",
            "| f | PARTIAL | `src/gone.rs` | the gap |",
            "| f | PLANNED | soon | |",
            "| f | DONE | `src/a.rs::good` | |",
            "| f | IMPLEMENTED | `src/a.rs::good` |",
        ):
            self.assertNotEqual(self.run_row(row), [], row)

    def test_a_missing_area_fails(self):
        row = "| f | IMPLEMENTED | `src/a.rs::good` | |"
        self.assertNotEqual(self.run_row(row, ("A", "B")), [])


if __name__ == "__main__":
    unittest.main()
