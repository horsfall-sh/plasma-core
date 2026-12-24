// SPDX-License-Identifier: AGPL-3.0-only

//! The live feed behind `GET /api/live` (A-258 section 6, tests T10 and T13).
//!
//! The reader folds the ledger once, for every page. This module keeps the last entries of
//! that fold, as the same body-free views the reader serves everywhere else, and says what one
//! open page is owed. It holds no socket and no clock: `http` owns the connections, and
//! `index::Live` tells it what was folded.
//!
//! A page is sent three kinds of server-sent event by this module. (`http` adds a fourth on
//! a stream with nothing else to say, `quiet`, which carries nothing: its sign of life.)
//!
//! - `entry`: one ledger entry's view. **Its event id is the entry's ledger index.** A page
//!   keeps the last index it drew and names it when it connects again (`?after=`); it is then
//!   sent every entry after that one, in order, with no gap and no repeat.
//! - `reload`: the page's index is of no use: it is further behind than this feed keeps, or
//!   ahead of the ledger as the reader has it, or the ledger was read again from its first
//!   entry. The page fetches the views whole and says so. A gap is never silent.
//! - `doubt`: the ledger got shorter or was replaced (finding 39). It is an event of its own,
//!   sent at once, to every page, whatever the fold is doing. A `reload` follows when a fold
//!   of the ledger as it is now has taken over.
//!
//! While the fold has not read the whole ledger, only a doubt is sent: the views say how far
//! behind they are, and an entry feed that runs through a catch-up would be noise.

use plasma_core_console_verify::EntryView;
use std::collections::VecDeque;

/// How many entries the feed keeps, and so how far behind a page may be and still be sent
/// every entry it missed. Sized for a phone that slept an hour on a busy bus (T10); at a few
/// hundred bytes an entry it is a few megabytes at most.
pub const KEPT_MAX: usize = 16_384;

/// The most entries sent to one page in one go. A page further behind gets the rest in the
/// next goes, so one sleeping phone's backlog is never one write.
pub const BATCH: usize = 512;

/// The doubt, in the words the refusals lane uses for it.
pub const DOUBT: &str = "the ledger got shorter or was replaced";

/// Why a page is told to fetch the views whole: it is further behind than [`KEPT_MAX`].
pub const BEHIND: &str = "the page is further behind than the reader keeps";
/// Why a page is told to fetch the views whole: it names an entry the reader has not got.
pub const AHEAD: &str = "the page is ahead of the ledger as the reader has it";
/// Why a page is told to fetch the views whole: a new fold took a doubted one's place.
pub const RENEWED: &str = "the ledger was read again from its first entry";
/// Why a page is told to fetch the views whole: it named no index, and the ledger is not
/// empty, so the reader cannot know which entries the page's views already hold.
pub const UNNAMED: &str = "the page named no index";

/// The last entries folded, and what happened to the fold they came from.
#[derive(Default)]
pub struct Feed {
    /// The last entries folded, oldest first, as JSON, with no index left out.
    kept: VecDeque<(u64, String)>,
    /// The index the next entry must have: every entry below it was folded.
    next: u64,
    /// Whether the fold had read the whole ledger when it last reported here.
    caught_up: bool,
    /// How many times the ledger was found changed behind the fold.
    doubts: u64,
    /// The last entry folded before the latest change, once there has been one.
    doubted: Option<u64>,
    /// A doubt stands: no fold of the ledger as it is now has taken over yet.
    standing: bool,
    /// How many times a new fold took the place of a doubted one.
    renewals: u64,
}

/// One open page's place in the feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// The index of the next entry this page is owed. `None` for a page that named no index,
    /// until the feed is caught up: it then starts at the head and is told where that is.
    want: Option<u64>,
    /// The doubts and renewals this page has been told of.
    doubts: u64,
    renewals: u64,
}

fn reload(next: u64, why: &str) -> String {
    let data = serde_json::json!({ "next": next, "why": why });
    match next.checked_sub(1) {
        Some(last) => format!("id: {last}\nevent: reload\ndata: {data}\n\n"),
        None => format!("event: reload\ndata: {data}\n\n"),
    }
}

impl Feed {
    /// The fold on show took a page. `entries` is that page as verified; of it, the entries
    /// with an index in `from..to` are the ones folded just now. `size` is the ledger's size
    /// as the page stated it.
    pub fn add(&mut self, entries: &[EntryView], from: u64, to: u64, size: u64) {
        if from != self.next {
            // The fold is not where this feed left it: the reader started over after a fault
            // of its own. What is kept does not join on to what comes now.
            self.kept.clear();
        }
        let mut at = from;
        for e in entries {
            if at >= to {
                break;
            }
            if e.index != at {
                continue;
            }
            let Ok(json) = serde_json::to_string(e) else {
                break;
            };
            self.kept.push_back((at, json));
            if self.kept.len() > KEPT_MAX {
                self.kept.pop_front();
            }
            at += 1;
        }
        if at != to {
            // An entry was folded and is not kept. Keep nothing, so that a page which needs
            // it is told to reload and is never sent a feed with a hole in it.
            self.kept.clear();
        }
        self.next = to;
        self.caught_up = to >= size;
    }

    /// The ledger was found changed behind the fold on show; `last` is the last entry folded
    /// before the change.
    pub fn doubt(&mut self, last: u64) {
        self.doubts += 1;
        self.doubted = Some(last);
        self.standing = true;
        self.kept.clear();
    }

    /// A fold of the ledger as it is now has read all of it and taken the doubted one's place.
    pub fn renewed(&mut self, next: u64) {
        self.renewals += 1;
        self.standing = false;
        self.kept.clear();
        self.next = next;
        self.caught_up = true;
    }

    /// The reader threw its fold away after a fault of its own and reads the ledger again from
    /// its first entry. The open pages keep their places; what they have been told stays told.
    pub fn restarted(&mut self) {
        if self.standing {
            self.renewals += 1;
        }
        self.standing = false;
        self.kept.clear();
        self.next = 0;
        self.caught_up = false;
    }

    /// The index after the last entry this feed was given.
    pub fn next(&self) -> u64 {
        self.next
    }

    /// The place of a page that has just connected. `after` is the last index it drew, if it
    /// names one.
    pub fn open(&self, after: Option<u64>) -> Place {
        Place {
            want: after.map(|a| a.saturating_add(1)),
            // A page that connects while a doubt stands is told of it.
            doubts: if self.standing {
                self.doubts.saturating_sub(1)
            } else {
                self.doubts
            },
            renewals: self.renewals,
        }
    }

    /// What this page is owed now, as server-sent events, with its place moved past them.
    /// Empty when it is owed nothing.
    pub fn frames(&self, place: &mut Place) -> String {
        let mut out = String::new();
        if place.doubts != self.doubts {
            place.doubts = self.doubts;
            place.want = None;
            let data = serde_json::json!({ "text": DOUBT, "ledger_changed": self.doubted });
            out.push_str(&format!("event: doubt\ndata: {data}\n\n"));
        }
        if self.standing || !self.caught_up {
            return out;
        }
        if place.renewals != self.renewals {
            place.renewals = self.renewals;
            place.want = Some(self.next);
            out.push_str(&reload(self.next, RENEWED));
            return out;
        }
        let Some(want) = place.want else {
            // The page starts at the head. Its views may be older than the head, so unless
            // the ledger is empty it is told to fetch them whole: no entry falls between.
            place.want = Some(self.next);
            if self.next > 0 {
                out.push_str(&reload(self.next, UNNAMED));
            }
            return out;
        };
        let first = self.next.saturating_sub(self.kept.len() as u64);
        if !(first..=self.next).contains(&want) {
            place.want = Some(self.next);
            out.push_str(&reload(self.next, if want < first { BEHIND } else { AHEAD }));
            return out;
        }
        let mut sent = want;
        for (index, json) in self.kept.iter().skip((want - first) as usize).take(BATCH) {
            out.push_str(&format!("id: {index}\nevent: entry\ndata: {json}\n\n"));
            sent = index + 1;
        }
        place.want = Some(sent);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One event as a page's `EventSource` would hand it over.
    #[derive(Debug, PartialEq)]
    struct Event {
        id: Option<u64>,
        kind: String,
        data: serde_json::Value,
    }

    fn field<'a>(frame: &'a str, name: &str) -> Option<&'a str> {
        frame
            .lines()
            .find_map(|l| l.strip_prefix(name).and_then(|v| v.strip_prefix(": ")))
    }

    fn events(frames: &str) -> Vec<Event> {
        frames
            .split("\n\n")
            .filter(|f| !f.is_empty())
            .map(|f| {
                assert_eq!(
                    f.lines().count(),
                    f.lines().filter(|l| l.contains(": ")).count(),
                    "every line of an event is a field: {f:?}"
                );
                Event {
                    id: field(f, "id").map(|v| v.parse().expect("an id is a ledger index")),
                    kind: field(f, "event").expect("every event names its kind").to_string(),
                    data: serde_json::from_str(field(f, "data").expect("every event has data")).expect("data is JSON"),
                }
            })
            .collect()
    }

    fn entry(index: u64) -> EntryView {
        EntryView {
            index,
            verified: true,
            ev: Some("send".to_string()),
            actor: Some("ann".to_string()),
            peer: Some("bob".to_string()),
            entry_hash: Some(format!("hash-{index}")),
            ..EntryView::default()
        }
    }

    /// A feed whose fold took the entries `0..n` in one page and is caught up.
    fn fed(n: u64) -> Feed {
        let mut feed = Feed::default();
        grow(&mut feed, n);
        feed
    }

    /// The fold takes the entries from where the feed is up to `to`, in one page that starts,
    /// as the reader's pages do, one entry before the first one wanted.
    fn grow(feed: &mut Feed, to: u64) {
        let from = feed.next();
        let page: Vec<EntryView> = (from.saturating_sub(1)..to).map(entry).collect();
        feed.add(&page, from, to, to);
    }

    /// Every look until the page is owed nothing more.
    fn drain(feed: &Feed, place: &mut Place) -> Vec<Event> {
        let mut all = Vec::new();
        for _ in 0..1_000 {
            let frames = feed.frames(place);
            if frames.is_empty() {
                return all;
            }
            all.extend(events(&frames));
        }
        panic!("the page is owed something for ever");
    }

    fn ids(events: &[Event]) -> Vec<u64> {
        events
            .iter()
            .map(|e| {
                assert_eq!(e.kind, "entry", "{e:?}");
                assert_eq!(
                    e.data["index"].as_u64(),
                    e.id,
                    "the event id is the ledger index of the entry it carries"
                );
                e.id.unwrap()
            })
            .collect()
    }

    #[test]
    fn a_page_that_names_no_index_starts_at_the_head_and_is_told_where_that_is() {
        let mut feed = fed(10);
        let mut page = feed.open(None);
        let got = drain(&feed, &mut page);
        assert_eq!(got.len(), 1, "no entry from before it connected: {got:?}");
        assert_eq!(got[0].kind, "reload");
        assert_eq!(got[0].data["why"], UNNAMED);
        assert_eq!(got[0].data["next"], 10u64);
        grow(&mut feed, 13);
        assert_eq!(ids(&drain(&feed, &mut page)), vec![10, 11, 12]);
        assert_eq!(drain(&feed, &mut page), Vec::new(), "and none of them twice");
    }

    #[test]
    fn a_page_that_names_no_index_on_an_empty_ledger_is_sent_the_first_entry() {
        let mut feed = fed(0);
        let mut page = feed.open(None);
        assert_eq!(drain(&feed, &mut page), Vec::new());
        grow(&mut feed, 2);
        assert_eq!(ids(&drain(&feed, &mut page)), vec![0, 1]);
    }

    #[test]
    fn an_entry_is_served_as_the_view_the_ledger_route_serves() {
        let feed = fed(3);
        let got = drain(&feed, &mut feed.open(Some(1)));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, serde_json::to_value(entry(2)).unwrap());
    }

    /// T10. A phone drew entry 41, slept while the ledger grew by three thousand entries, and
    /// connects again naming 41. It is sent every entry since, in order, each once, and is
    /// never told to reload.
    #[test]
    fn t10_a_page_that_slept_is_sent_every_entry_since_with_no_gap_and_no_repeat() {
        let mut feed = fed(42);
        let mut before = feed.open(Some(39));
        assert_eq!(ids(&drain(&feed, &mut before)), vec![40, 41]);
        // The connection is lost here. Many refreshes pass, each with its own page.
        for to in (142..=3_042).step_by(100) {
            grow(&mut feed, to);
        }
        let mut again = feed.open(Some(41));
        let got = ids(&drain(&feed, &mut again));
        assert_eq!(got, (42..3_042).collect::<Vec<u64>>());
        grow(&mut feed, 3_043);
        assert_eq!(ids(&drain(&feed, &mut again)), vec![3_042]);
    }

    #[test]
    fn one_go_sends_no_more_than_a_batch() {
        let feed = fed(3 * BATCH as u64);
        let mut page = feed.open(Some(0));
        let first = events(&feed.frames(&mut page));
        assert_eq!(first.len(), BATCH);
        assert_eq!(ids(&first), (1..=BATCH as u64).collect::<Vec<u64>>());
    }

    #[test]
    fn a_page_further_behind_than_the_feed_keeps_is_told_to_reload_and_goes_on_from_the_head() {
        let mut feed = Feed::default();
        let total = KEPT_MAX as u64 + 500;
        for to in (1_000..=total).step_by(1_000).chain([total]) {
            grow(&mut feed, to);
        }
        // Entry 499 is the last one the feed no longer keeps.
        let mut near = feed.open(Some(499));
        assert_eq!(ids(&drain(&feed, &mut near)).first(), Some(&500));

        let mut far = feed.open(Some(100));
        let got = drain(&feed, &mut far);
        assert_eq!(got.len(), 1, "one event, and it is not an entry: {got:?}");
        assert_eq!(got[0].kind, "reload");
        assert_eq!(got[0].data["why"], BEHIND);
        assert_eq!(got[0].data["next"], total);
        assert_eq!(got[0].id, Some(total - 1), "the views it fetches whole run to here");
        grow(&mut feed, total + 2);
        assert_eq!(ids(&drain(&feed, &mut far)), vec![total, total + 1]);
    }

    #[test]
    fn a_page_ahead_of_a_caught_up_ledger_is_told_to_reload() {
        let feed = fed(10);
        let got = drain(&feed, &mut feed.open(Some(30)));
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].kind, "reload");
        assert_eq!(got[0].data["why"], AHEAD);
    }

    #[test]
    fn nothing_is_sent_while_the_fold_is_still_reading_the_ledger() {
        let mut feed = Feed::default();
        let page: Vec<EntryView> = (0..10).map(entry).collect();
        feed.add(&page, 0, 10, 25);
        let mut early = feed.open(Some(3));
        let mut ahead = feed.open(Some(20));
        assert_eq!(feed.frames(&mut early), "");
        assert_eq!(feed.frames(&mut ahead), "");
        let page: Vec<EntryView> = (9..25).map(entry).collect();
        feed.add(&page, 10, 25, 25);
        assert_eq!(ids(&drain(&feed, &mut early)), (4..25).collect::<Vec<u64>>());
        assert_eq!(ids(&drain(&feed, &mut ahead)), vec![21, 22, 23, 24]);
    }

    /// T13, the feed's part. The doubt goes to every open page as an event of its own, at
    /// once; no entry follows it until a fold of the ledger as it is now has taken over, and
    /// then the page is told to reload.
    #[test]
    fn t13_a_doubt_is_an_event_of_its_own_and_a_reload_follows_the_new_fold() {
        let mut feed = fed(10);
        let mut page = feed.open(Some(9));
        assert_eq!(drain(&feed, &mut page), Vec::new());

        feed.doubt(9);
        let got = drain(&feed, &mut page);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].kind, "doubt");
        assert_eq!(got[0].id, None, "a doubt is no entry and moves no index");
        assert_eq!(got[0].data["text"], DOUBT);
        assert_eq!(got[0].data["ledger_changed"], 9u64);
        assert_eq!(drain(&feed, &mut page), Vec::new(), "told once");

        // A page that connects while the doubt stands is told too.
        let mut late = feed.open(Some(9));
        assert_eq!(drain(&feed, &mut late)[0].kind, "doubt");

        feed.renewed(5);
        for p in [&mut page, &mut late] {
            let got = drain(&feed, p);
            assert_eq!(got.len(), 1, "{got:?}");
            assert_eq!(got[0].kind, "reload");
            assert_eq!(got[0].data["why"], RENEWED);
            assert_eq!(got[0].data["next"], 5u64);
        }
        grow(&mut feed, 7);
        assert_eq!(ids(&drain(&feed, &mut page)), vec![5, 6]);

        // A page that connects after all of it is told neither.
        let mut after = feed.open(Some(6));
        assert_eq!(drain(&feed, &mut after), Vec::new());
    }

    #[test]
    fn t13_a_second_change_while_the_first_doubt_stands_is_a_second_doubt() {
        let mut feed = fed(10);
        let mut page = feed.open(Some(9));
        feed.doubt(9);
        assert_eq!(drain(&feed, &mut page).len(), 1);
        feed.doubt(9);
        let got = drain(&feed, &mut page);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, "doubt");
    }

    #[test]
    fn t13_a_doubt_reaches_a_page_even_while_the_fold_is_behind() {
        let mut feed = Feed::default();
        let page: Vec<EntryView> = (0..10).map(entry).collect();
        feed.add(&page, 0, 10, 25);
        let mut open = feed.open(None);
        feed.doubt(9);
        assert_eq!(drain(&feed, &mut open)[0].kind, "doubt");
    }

    /// After a fault of its own the reader folds the ledger again from its first entry. A page
    /// is not sent the ledger a second time: it gets what is new to it once the fold is back.
    #[test]
    fn a_reader_that_started_over_repeats_nothing_to_an_open_page() {
        let mut feed = fed(20);
        let mut page = feed.open(Some(17));
        assert_eq!(ids(&drain(&feed, &mut page)), vec![18, 19]);

        feed.restarted();
        let first: Vec<EntryView> = (0..10).map(entry).collect();
        feed.add(&first, 0, 10, 23);
        assert_eq!(feed.frames(&mut page), "", "the fold is behind: nothing yet");
        let rest: Vec<EntryView> = (9..23).map(entry).collect();
        feed.add(&rest, 10, 23, 23);
        assert_eq!(ids(&drain(&feed, &mut page)), vec![20, 21, 22]);
    }

    #[test]
    fn a_reader_that_started_over_while_a_doubt_stood_still_ends_it_with_a_reload() {
        let mut feed = fed(10);
        let mut page = feed.open(Some(9));
        feed.doubt(9);
        assert_eq!(drain(&feed, &mut page)[0].kind, "doubt");
        feed.restarted();
        let all: Vec<EntryView> = (0..6).map(entry).collect();
        feed.add(&all, 0, 6, 6);
        let got = drain(&feed, &mut page);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].kind, "reload");
        assert_eq!(got[0].data["next"], 6u64);
    }

    #[test]
    fn a_page_of_the_fold_with_an_entry_missing_leaves_no_hole_in_the_feed() {
        let mut feed = fed(10);
        // The fold says it took 10..13; the page it took them from holds only 10 and 12.
        feed.add(&[entry(10), entry(12)], 10, 13, 13);
        let got = drain(&feed, &mut feed.open(Some(9)));
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].kind, "reload");
    }

    #[test]
    fn no_event_holds_a_line_break_inside_its_data() {
        let mut feed = Feed::default();
        let mut odd = entry(0);
        odd.actor = Some("line\nbreak\r\n\nand: more".to_string());
        feed.add(&[odd], 0, 1, 1);
        let mut from_start = Place {
            want: Some(0),
            doubts: 0,
            renewals: 0,
        };
        let got = events(&feed.frames(&mut from_start));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data["actor"], "line\nbreak\r\n\nand: more");
    }
}
