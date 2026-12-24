// SPDX-License-Identifier: AGPL-3.0-only

//! Every mark this page can draw in green, decided in one place (A-258 finding 41, T15).
//!
//! A green tick must mean what it says: **this page checked it**. So the page has three looks
//! and no fourth:
//!
//! - **checked**: this page verified it here, in the browser, against pinned keys. Green.
//! - **served, not checked**: the reader said so, or there was nothing to check. Plain, no tick.
//! - **check failed**: this page checked it and it did not hold. Red.
//!
//! (Amber is the fourth colour and it is not a look of its own: it is "checked, and what was
//! found is weaker than it sounds", used for a checkpoint that only the bus signed.)
//!
//! Nothing else in the crate names the green class or the green colour. Each function below
//! that returns a [`Mark`] is one mark on the page; the two lists hold their names, and the
//! tests fail when a mark is added without a place on a list, when a listed mark has no case
//! that keeps it from going green, or when another source file draws green by itself.

use plasma_core_console_verify::CheckpointView;

/// The page's green. Private: a colour that can only be reached through [`Mark::Checked`].
const GREEN: &str = "#5ad19a";
const GREEN_LINE: &str = "rgba(90,209,154,0.55)";
/// Red and amber, for the canvas. The style sheet has the same two as `--bad` and `--warn`.
pub const RED: &str = "#ff6b6b";
pub const AMBER: &str = "#ffd166";
const GREY_LINE: &str = "rgba(125,140,151,0.7)";

/// How one mark is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// This page checked it and it held.
    Checked,
    /// Served and not checked by this page, or nothing to check.
    Plain,
    /// This page checked it and it did not hold.
    Failed,
    /// Checked, and weaker than it sounds.
    Amber,
}

impl Mark {
    /// The class of a chip in the header or the verdict strip.
    pub fn chip(self) -> &'static str {
        match self {
            Mark::Checked => "chip ok",
            Mark::Plain => "chip",
            Mark::Failed => "chip bad",
            Mark::Amber => "chip warn",
        }
    }

    /// The class of a table cell or a value in a list.
    pub fn cell(self) -> &'static str {
        match self {
            Mark::Checked => "ok",
            Mark::Plain => "muted",
            Mark::Failed => "bad",
            Mark::Amber => "warn",
        }
    }

    /// The short word in a table cell.
    pub fn word(self) -> &'static str {
        match self {
            Mark::Checked => "ok",
            Mark::Plain => "not checked",
            Mark::Failed => "FAILED",
            Mark::Amber => "weak",
        }
    }

    /// The words in the chain's chip, for the mark [`chain`] gave a page of `entries` entries.
    /// A page that followed no link says that, and not that it had no entry.
    pub fn chain_words(self, entries: u64) -> &'static str {
        match self {
            Mark::Checked => "chain intact",
            Mark::Failed => "CHAIN BROKEN",
            Mark::Plain | Mark::Amber if entries == 0 => "chain: no entry to check",
            Mark::Plain | Mark::Amber => "chain: no link followed on this page",
        }
    }

    /// The colour of a line on the canvas.
    pub fn stroke(self) -> &'static str {
        match self {
            Mark::Checked => GREEN_LINE,
            Mark::Plain => GREY_LINE,
            Mark::Failed => RED,
            Mark::Amber => AMBER,
        }
    }

    /// The colour of text on the canvas; `None` leaves the text in its ordinary colour.
    pub fn ink(self) -> Option<&'static str> {
        match self {
            Mark::Checked => Some(GREEN),
            Mark::Plain => None,
            Mark::Failed => Some(RED),
            Mark::Amber => Some(AMBER),
        }
    }
}

/// The marks that can be green, by the name of their function. Each has a case in the tests
/// that keeps it from going green.
pub const CAN_BE_GREEN: [&str; 8] = [
    "signatures",
    "chain",
    "head",
    "checkpoint",
    "entry_signature",
    "link",
    "witnessed",
    "roots",
];

/// The marks that are never green, because this page does not check what they show.
pub const NEVER_GREEN: [&str; 1] = ["served_bus"];

/// The bus state in the header, as the reader served it. Never green: this page did not check
/// it. Plain when the reader says the bus is up, red for anything else.
pub fn served_bus(state: &str) -> Mark {
    if state == "ok" || state == "up" {
        Mark::Plain
    } else {
        Mark::Failed
    }
}

/// "n/m signatures verified": green only when every entry on the page verified here and there
/// was at least one. A page with no entry has nothing checked, and says so in plain.
pub fn signatures(verified: u64, failed: u64, entries: u64) -> Mark {
    if entries == 0 {
        Mark::Plain
    } else if failed == 0 && verified == entries {
        Mark::Checked
    } else {
        Mark::Failed
    }
}

/// "chain intact": green only when this page followed at least one link and every link it
/// followed held. `links` is the number of entries whose link to the entry before them was
/// compared on this page, which is not the number of entries: a page that does not start at
/// entry 0 has nothing to compare its first entry's link with. A page of one such entry
/// followed no link, so it is plain, like a page with no entry.
pub fn chain(chain_ok: bool, entries: u64, links: u64) -> Mark {
    if entries == 0 {
        Mark::Plain
    } else if !chain_ok {
        Mark::Failed
    } else if links == 0 {
        Mark::Plain
    } else {
        Mark::Checked
    }
}

/// "head matches": whether the head hash the bus served is the hash of the last entry this
/// page verified. `None` is a page that does not reach the head: not checked.
pub fn head(matches: Option<bool>) -> Mark {
    match matches {
        Some(true) => Mark::Checked,
        Some(false) => Mark::Failed,
        None => Mark::Plain,
    }
}

/// The checkpoint chip. Green only for a note that a pinned witness cosigned, with no error and
/// no root that disagrees. A note signed only by the bus is signed by the thing being checked:
/// amber, never green.
pub fn checkpoint(cp: &CheckpointView) -> Mark {
    if !cp.present {
        Mark::Plain
    } else if cp.root_matches == Some(false) || cp.error.is_some() {
        Mark::Failed
    } else if cp.witnessed {
        Mark::Checked
    } else {
        Mark::Amber
    }
}

/// One entry's signature, verified here under the pinned ledger key.
pub fn entry_signature(verified: bool) -> Mark {
    if verified { Mark::Checked } else { Mark::Failed }
}

/// One entry's link to the entry before it: in the table, on the timeline and in the hover
/// card. `None` is the first entry of a partial page, which has nothing to chain to.
pub fn link(prev_ok: Option<bool>) -> Mark {
    match prev_ok {
        Some(true) => Mark::Checked,
        Some(false) => Mark::Failed,
        None => Mark::Plain,
    }
}

/// "witnessed" on the checkpoint tab.
pub fn witnessed(witnessed: bool) -> Mark {
    if witnessed { Mark::Checked } else { Mark::Amber }
}

/// "roots agree" on the checkpoint tab: the root this page computed over its entries against
/// the signed root. `None` is a page that does not cover the checkpointed prefix.
pub fn roots(root_matches: Option<bool>) -> Mark {
    match root_matches {
        Some(true) => Mark::Checked,
        Some(false) => Mark::Failed,
        None => Mark::Plain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(present: bool, witnessed: bool, root_matches: Option<bool>, error: Option<&str>) -> CheckpointView {
        CheckpointView {
            present,
            signed: present,
            witnessed,
            root_matches,
            error: error.map(str::to_string),
            ..Default::default()
        }
    }

    /// For one listed mark: the case that is green, and the cases that must not be.
    fn cases(name: &str) -> (Mark, Vec<Mark>) {
        match name {
            "signatures" => (
                signatures(3, 0, 3),
                vec![
                    signatures(2, 1, 3),
                    signatures(2, 0, 3),
                    signatures(0, 0, 0),
                    signatures(3, 1, 3),
                ],
            ),
            "chain" => (
                chain(true, 3, 2),
                vec![
                    chain(false, 3, 2),
                    chain(true, 0, 0),
                    chain(true, 1, 0),
                    chain(true, 3, 0),
                    chain(false, 1, 0),
                ],
            ),
            "head" => (head(Some(true)), vec![head(Some(false)), head(None)]),
            "checkpoint" => (
                checkpoint(&note(true, true, Some(true), None)),
                vec![
                    checkpoint(&note(false, false, None, None)),
                    checkpoint(&note(true, false, Some(true), None)),
                    checkpoint(&note(true, true, Some(false), None)),
                    checkpoint(&note(true, true, Some(true), Some("the note did not parse"))),
                ],
            ),
            "entry_signature" => (entry_signature(true), vec![entry_signature(false)]),
            "link" => (link(Some(true)), vec![link(Some(false)), link(None)]),
            "witnessed" => (witnessed(true), vec![witnessed(false)]),
            "roots" => (roots(Some(true)), vec![roots(Some(false)), roots(None)]),
            other => panic!("{other} can be green and has no case here"),
        }
    }

    #[test]
    fn t15_every_green_mark_has_a_case_that_keeps_it_from_going_green() {
        for name in CAN_BE_GREEN {
            let (green, not_green) = cases(name);
            assert_eq!(green, Mark::Checked, "{name}: the checked case");
            assert!(!not_green.is_empty(), "{name}: no failing case");
            for mark in not_green {
                assert_ne!(mark, Mark::Checked, "{name}: green on a case that was not checked");
            }
        }
    }

    /// A page that holds one entry and does not start at entry 0 followed no link. It is not
    /// "chain intact", and it does not say that there was no entry.
    #[test]
    fn t15_a_page_that_followed_no_link_is_not_chain_intact() {
        let one_entry_past_the_start = chain(true, 1, 0);
        assert_eq!(one_entry_past_the_start, Mark::Plain);
        assert_eq!(
            one_entry_past_the_start.chain_words(1),
            "chain: no link followed on this page"
        );
        assert_eq!(chain(true, 0, 0).chain_words(0), "chain: no entry to check");
        assert_eq!(chain(true, 3, 2).chain_words(3), "chain intact");
        assert_eq!(chain(false, 3, 2).chain_words(3), "CHAIN BROKEN");
        // A page the verifier calls broken is red, however few links were followed.
        assert_eq!(chain(false, 1, 0), Mark::Failed);
    }

    #[test]
    fn t15_what_the_reader_served_is_never_green() {
        for state in ["ok", "up", "down", "", "checked", "OK"] {
            assert_ne!(served_bus(state), Mark::Checked, "bus state {state:?}");
        }
        assert_eq!(served_bus("ok"), Mark::Plain);
        assert_eq!(served_bus("down"), Mark::Failed);
    }

    #[test]
    fn t15_only_a_checked_mark_is_drawn_green() {
        for mark in [Mark::Plain, Mark::Failed, Mark::Amber] {
            assert_ne!(mark.chip(), Mark::Checked.chip());
            assert_ne!(mark.cell(), Mark::Checked.cell());
            assert_ne!(mark.word(), Mark::Checked.word());
            assert_ne!(mark.stroke(), GREEN_LINE);
            assert_ne!(mark.ink(), Some(GREEN));
        }
        assert_eq!(Mark::Checked.chip(), "chip ok");
        assert_eq!(Mark::Checked.cell(), "ok");
    }

    /// The part of a source file that is shipped: up to its tests, without comment lines.
    fn shipped(source: &str) -> Vec<&str> {
        source
            .split("\n#[cfg(test)]")
            .next()
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect()
    }

    /// The names called as `marks::name(` in a source file.
    fn called(lines: &[&str]) -> Vec<String> {
        let mut names = Vec::new();
        for line in lines {
            for rest in line.split("marks::").skip(1) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase() || *c == '_')
                    .collect();
                if !name.is_empty() && rest[name.len()..].starts_with('(') {
                    names.push(name);
                }
            }
        }
        names
    }

    #[test]
    fn t15_the_lists_hold_every_mark_and_nothing_else() {
        let mut listed: Vec<&str> = CAN_BE_GREEN.iter().chain(NEVER_GREEN.iter()).copied().collect();
        listed.sort_unstable();
        let mut defined: Vec<&str> = shipped(include_str!("marks.rs"))
            .into_iter()
            .filter(|l| l.starts_with("pub fn ") && l.contains("-> Mark"))
            .filter_map(|l| l.strip_prefix("pub fn ")?.split('(').next())
            .collect();
        defined.sort_unstable();
        assert_eq!(
            defined, listed,
            "a mark that is on no list, or a list entry with no mark"
        );
    }

    #[test]
    fn t15_no_other_file_draws_green_by_itself() {
        let files = [
            ("app.rs", include_str!("app.rs")),
            ("draw.rs", include_str!("draw.rs")),
            ("timeline.rs", include_str!("timeline.rs")),
        ];
        let mut drawn = Vec::new();
        for (file, source) in files {
            let lines = shipped(source);
            for green in ["\"ok\"", " ok\"", "chip ok", "5ad19a", "90,209,154", "class:ok"] {
                let at = lines.iter().position(|l| l.contains(green));
                assert_eq!(at, None, "{file} names the green itself: {green:?}");
            }
            for name in called(&lines) {
                assert!(
                    CAN_BE_GREEN.contains(&name.as_str()) || NEVER_GREEN.contains(&name.as_str()),
                    "{file} draws a mark that is on no list: {name}"
                );
                drawn.push(name);
            }
        }
        for name in CAN_BE_GREEN.iter().chain(NEVER_GREEN.iter()) {
            assert!(drawn.iter().any(|d| d == name), "{name} is on a list and drawn nowhere");
        }
    }

    #[test]
    fn t15_the_style_sheet_uses_green_for_the_checked_classes_only() {
        for line in include_str!("../style.css").lines() {
            let line = line.trim();
            if !(line.contains("--ok") || line.contains("90,209,154") || line.contains("5ad19a")) {
                continue;
            }
            let allowed = line.starts_with("--ok:") || line.starts_with(".ok ") || line.starts_with(".chip.ok ");
            assert!(
                allowed,
                "the style sheet uses green outside the checked classes: {line}"
            );
        }
    }
}
