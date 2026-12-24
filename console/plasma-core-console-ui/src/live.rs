// SPDX-License-Identifier: AGPL-3.0-only

//! Following `GET /api/live` (A-258 section 6, tests T10 and T13): what the page does with
//! each event, as a state machine with no socket, no timer and no DOM in it.
//!
//! The reader sends four kinds of event (`plasma-core-console`'s `feed` and `http` modules):
//!
//! - `entry`, whose id is the entry's ledger index. The page draws it when it is the next
//!   one, drops it when it was drawn before, and treats anything else as a hole: it fetches
//!   the views whole and says so. A gap is never silent.
//! - `reload`: the page's index is of no use to the reader. The page fetches the views whole
//!   and says "reloaded the views", with the reader's reason.
//! - `doubt`: the ledger got shorter or was replaced. The page's index then means nothing.
//!   It shows the doubt at once, adds nothing to what it has drawn, and fetches the views
//!   whole. The doubt stays until the reader's `reload` says a new fold has taken over.
//! - `quiet`: the reader had nothing else to send for 15 seconds. It carries nothing and
//!   moves nothing; it is how the page hears that the feed is alive. A feed that says nothing
//!   for [`SILENT_AFTER_S`] is taken for lost: closed, said, and opened again. So "live" is
//!   never read from a line that only failed to say it broke.
//!
//! The page reconnects by itself, naming the last index it drew (`?after=`), so that the
//! reader sends every entry after that one, once, in order.
//!
//! Everything here runs natively: see the tests at the bottom.

use std::collections::VecDeque;

use crate::types::{DoubtEvent, LiveEntry, ReloadEvent};

/// The reader's live feed.
pub const LIVE: &str = "/api/live";

/// How many drawn entries the page keeps for its feed panel. The views hold the counts of
/// everything; these are only the latest lines.
pub const KEPT: usize = 200;

/// The first wait before the page connects again, and the longest one, in milliseconds.
pub const RETRY_FIRST_MS: u32 = 1_000;
pub const RETRY_MAX_MS: u32 = 15_000;

/// How long the feed may say nothing before the page takes it for lost, in seconds: twice
/// the reader's quiet time, so that one late `quiet` event is not a lost feed.
pub const SILENT_AFTER_S: i64 = 30;

/// Whether the feed has said nothing for too long. `sign` is when it last gave a sign of life
/// (it opened, or sent an event), or when the try to open it began; `now` is the same clock,
/// the device's. A clock that was set back gives "not silent".
pub fn silent(sign: i64, now: i64) -> bool {
    now.saturating_sub(sign) > SILENT_AFTER_S
}

/// The words the page shows after it fetched the views whole.
pub const RELOADED: &str = "reloaded the views";

/// What the page must do after an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The entry was the next one and is drawn. The views are now older than the feed, so
    /// they are fetched again soon; nothing on the page is thrown away.
    Drawn,
    /// Nothing to do: the entry was drawn before, or it came while a doubt stands.
    Nothing,
    /// Fetch every view whole, now.
    FetchWhole,
    /// The event could not be read. It is shown as a fault of the feed, and the page
    /// connects again from the last index it drew.
    Reconnect,
}

/// The state of the connection, as the page itself saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Link {
    /// Not open yet, and never lost.
    #[default]
    Connecting,
    Open,
    /// Lost. The page is trying again.
    Lost,
}

/// One open page's place in the live feed.
#[derive(Debug, Clone, Default)]
pub struct Follow {
    /// The index of the last entry drawn, or the entry before the reader's head after a
    /// reload. `None`: nothing drawn, and the next entry wanted is the ledger's first.
    last: Option<u64>,
    /// The reader's doubt, in its own words, while it stands.
    doubt: Option<String>,
    /// Why the views were last fetched whole, if they were: shown as "reloaded the views".
    reloaded: Option<String>,
    /// Whether the feed has said anything yet. The first `reload` of a new page is how the
    /// reader tells it where the head is, and is no news.
    placed: bool,
    /// The last fault of the feed itself: an event this page could not read.
    fault: Option<String>,
    link: Link,
    /// Failed tries in a row since the feed last sent an event this page could read.
    tries: u32,
    /// The latest entries drawn, oldest first.
    kept: VecDeque<LiveEntry>,
}

impl Follow {
    /// The address to connect to: the feed, naming the last index drawn when there is one.
    pub fn url(&self) -> String {
        match self.last {
            Some(last) => format!("{LIVE}?after={last}"),
            None => LIVE.to_string(),
        }
    }

    /// The index the next drawn entry must have.
    fn wanted(&self) -> u64 {
        self.last.map_or(0, |l| l.saturating_add(1))
    }

    /// An `entry` event. `id` is the event's id as the browser gives it, `data` its body.
    pub fn on_entry(&mut self, id: &str, data: &str) -> Step {
        let Ok(entry) = serde_json::from_str::<LiveEntry>(data) else {
            return self.unreadable("an entry of the live feed could not be read");
        };
        // The id and the entry's own index are one number said twice. If they differ, the
        // feed is not what this page was built for, and neither number is taken.
        if id.parse::<u64>().ok() != Some(entry.index) {
            return self.unreadable("an entry of the live feed carried two different numbers");
        }
        self.was_read();
        if self.doubt.is_some() {
            // Nothing is added to a view of a ledger that is no longer the one served.
            return Step::Nothing;
        }
        let wanted = self.wanted();
        if entry.index < wanted {
            return Step::Nothing;
        }
        if entry.index > wanted {
            // A hole. The views hold every entry up to the reader's head, so fetching them
            // whole loses nothing; the feed panel says which lines it never got.
            self.reloaded = Some(format!("the live feed skipped entries {wanted} to {}", entry.index - 1));
            self.placed = true;
            self.last = Some(entry.index);
            self.keep(entry);
            return Step::FetchWhole;
        }
        self.placed = true;
        self.last = Some(entry.index);
        self.keep(entry);
        Step::Drawn
    }

    /// A `reload` event.
    pub fn on_reload(&mut self, data: &str) -> Step {
        let Ok(ev) = serde_json::from_str::<ReloadEvent>(data) else {
            return self.unreadable("a reload of the live feed could not be read");
        };
        self.was_read();
        let news = self.placed || self.doubt.is_some();
        if self.doubt.take().is_some() {
            // The lines drawn so far are from the ledger before the change.
            self.kept.clear();
        }
        self.last = ev.next.checked_sub(1);
        self.placed = true;
        self.reloaded = news.then_some(ev.why);
        Step::FetchWhole
    }

    /// A `doubt` event.
    pub fn on_doubt(&mut self, data: &str) -> Step {
        // A doubt that cannot be read is still a doubt: the event's name alone says it.
        let text = serde_json::from_str::<DoubtEvent>(data)
            .map(|d| d.text)
            .unwrap_or_else(|_| "the ledger got shorter or was replaced".to_string());
        self.was_read();
        self.doubt = Some(text);
        self.last = None;
        self.placed = true;
        Step::FetchWhole
    }

    /// The connection opened. That is not yet a feed this page can read, so the fault and the
    /// count of failed tries stand until the first event that is read. If an open alone
    /// cleared them, an entry this page cannot read would be asked for again every second
    /// for ever, with its fault wiped from the screen each time. On a quiet bus the count
    /// stays until the reader's next `quiet` event; the wait it gives has a limit.
    pub fn on_open(&mut self) {
        self.link = Link::Open;
    }

    /// A `quiet` event: the feed is open and has nothing to send. It is an event this page
    /// read, so the feed works.
    pub fn on_quiet(&mut self) {
        self.was_read();
    }

    /// Whether a `quiet` event has anything to clear. The page asks first, so that a quiet
    /// feed does not draw the screen again every 15 seconds.
    pub fn troubled(&self) -> bool {
        self.tries > 0 || self.fault.is_some()
    }

    /// The feed said nothing for longer than the reader ever leaves it quiet ([`silent`]).
    /// The page closes it and connects again, as after any loss ([`Follow::on_lost`] comes
    /// next); this is the reason it shows. `since` is when the page last heard the feed, as
    /// the device's clock had it.
    pub fn on_silent(&mut self, since: &str) {
        self.fault = Some(format!(
            "the live feed has said nothing since {since}: the page closed it and connects again"
        ));
    }

    /// An event of the feed was read: the feed works.
    fn was_read(&mut self) {
        self.tries = 0;
        self.fault = None;
    }

    /// The connection was lost, or could not be opened. Returns how long to wait before the
    /// next try, in milliseconds.
    pub fn on_lost(&mut self) -> u32 {
        self.link = Link::Lost;
        let wait = RETRY_FIRST_MS
            .saturating_mul(1u32 << self.tries.min(4))
            .min(RETRY_MAX_MS);
        self.tries = self.tries.saturating_add(1);
        wait
    }

    fn unreadable(&mut self, what: &str) -> Step {
        self.fault = Some(what.to_string());
        Step::Reconnect
    }

    fn keep(&mut self, entry: LiveEntry) {
        self.kept.push_back(entry);
        if self.kept.len() > KEPT {
            self.kept.pop_front();
        }
    }

    pub fn link(&self) -> Link {
        self.link
    }

    /// The reader's doubt while it stands.
    pub fn doubt(&self) -> Option<&str> {
        self.doubt.as_deref()
    }

    /// "reloaded the views: <why>", when the views were last fetched whole for a reason the
    /// operator should see.
    pub fn reloaded(&self) -> Option<String> {
        self.reloaded.as_ref().map(|why| format!("{RELOADED}: {why}"))
    }

    pub fn fault(&self) -> Option<&str> {
        self.fault.as_deref()
    }

    /// The index of the last entry drawn.
    pub fn last(&self) -> Option<u64> {
        self.last
    }

    /// The latest entries drawn, oldest first.
    pub fn entries(&self) -> impl DoubleEndedIterator<Item = &LiveEntry> {
        self.kept.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(index: u64) -> String {
        format!(
            r#"{{"index":{index},"verified":true,"ev":"send","ts":{},"labels":[]}}"#,
            1_000 + index
        )
    }

    fn feed(f: &mut Follow, index: u64) -> Step {
        f.on_entry(&index.to_string(), &entry(index))
    }

    fn drawn(f: &Follow) -> Vec<u64> {
        f.entries().map(|e| e.index).collect()
    }

    #[test]
    fn a_new_page_names_no_index_and_its_first_reload_is_no_news() {
        let mut f = Follow::default();
        assert_eq!(f.url(), "/api/live");
        assert_eq!(
            f.on_reload(r#"{"next":40,"why":"the page named no index"}"#),
            Step::FetchWhole
        );
        assert_eq!(f.reloaded(), None, "a page that had no place was not reloaded");
        assert_eq!(f.url(), "/api/live?after=39");
        assert_eq!(feed(&mut f, 40), Step::Drawn);
        assert_eq!(f.url(), "/api/live?after=40");
    }

    #[test]
    fn an_empty_ledger_starts_at_its_first_entry() {
        let mut f = Follow::default();
        assert_eq!(feed(&mut f, 0), Step::Drawn);
        assert_eq!(feed(&mut f, 1), Step::Drawn);
        assert_eq!(drawn(&f), [0, 1]);
        // The reader's head at zero is the same place.
        let mut f = Follow::default();
        assert_eq!(f.on_reload(r#"{"next":0,"why":"x"}"#), Step::FetchWhole);
        assert_eq!(f.url(), "/api/live");
        assert_eq!(feed(&mut f, 0), Step::Drawn);
    }

    /// T10, the page's half: after a lost connection the page names the last index it drew,
    /// and whatever the reader then sends, every entry is drawn once, in order, and nothing
    /// is fetched whole.
    #[test]
    fn t10_a_page_that_slept_draws_every_entry_once_and_reloads_nothing() {
        let mut f = Follow::default();
        f.on_open();
        f.on_reload(r#"{"next":10,"why":"the page named no index"}"#);
        for i in 10..=12 {
            assert_eq!(feed(&mut f, i), Step::Drawn);
        }
        assert_eq!(f.on_lost(), RETRY_FIRST_MS);
        assert_eq!(f.link(), Link::Lost);
        assert_eq!(f.url(), "/api/live?after=12");
        f.on_open();
        assert_eq!(f.link(), Link::Open);
        // An hour of entries, and the reader repeats the two the page already has.
        let mut steps = Vec::new();
        for i in 11..=600 {
            steps.push(feed(&mut f, i));
        }
        assert_eq!(steps[..2], [Step::Nothing, Step::Nothing]);
        assert!(steps[2..].iter().all(|s| *s == Step::Drawn));
        assert_eq!(f.last(), Some(600));
        assert_eq!(f.reloaded(), None, "T10: no reload");
        let kept = drawn(&f);
        assert_eq!(kept.len(), KEPT);
        assert!(kept.windows(2).all(|w| w[1] == w[0] + 1), "in order, no gap, no repeat");
        assert_eq!(kept.last(), Some(&600));
    }

    #[test]
    fn a_hole_in_the_feed_is_said_and_the_views_are_fetched_whole() {
        let mut f = Follow::default();
        feed(&mut f, 0);
        assert_eq!(feed(&mut f, 3), Step::FetchWhole);
        assert_eq!(
            f.reloaded().as_deref(),
            Some("reloaded the views: the live feed skipped entries 1 to 2")
        );
        assert_eq!(f.url(), "/api/live?after=3");
        assert_eq!(feed(&mut f, 4), Step::Drawn);
    }

    #[test]
    fn a_page_too_far_behind_is_told_and_says_so() {
        let mut f = Follow::default();
        f.on_reload(r#"{"next":5,"why":"the page named no index"}"#);
        feed(&mut f, 5);
        let step = f.on_reload(r#"{"next":90000,"why":"the page is further behind than the reader keeps"}"#);
        assert_eq!(step, Step::FetchWhole);
        assert_eq!(
            f.reloaded().as_deref(),
            Some("reloaded the views: the page is further behind than the reader keeps")
        );
        assert_eq!(f.url(), "/api/live?after=89999");
        assert_eq!(drawn(&f), [5], "what was drawn is true and stays");
    }

    /// T13, the page's half: a doubt is shown at once, nothing is added while it stands, the
    /// page's index is dropped, and the views are fetched whole. The reader's reload ends it.
    #[test]
    fn t13_a_doubt_stops_the_feed_and_the_reload_after_it_starts_clean() {
        let mut f = Follow::default();
        f.on_reload(r#"{"next":8,"why":"the page named no index"}"#);
        feed(&mut f, 8);
        feed(&mut f, 9);
        let step = f.on_doubt(r#"{"text":"the ledger got shorter or was replaced","ledger_changed":9}"#);
        assert_eq!(step, Step::FetchWhole);
        assert_eq!(f.doubt(), Some("the ledger got shorter or was replaced"));
        assert_eq!(f.url(), "/api/live", "the page's last index means nothing now");
        // Nothing is added to the lines from before the change.
        assert_eq!(feed(&mut f, 10), Step::Nothing);
        assert_eq!(feed(&mut f, 0), Step::Nothing);
        assert_eq!(drawn(&f), [8, 9]);
        // A second doubt, and a lost connection, change nothing about that.
        f.on_lost();
        f.on_open();
        assert_eq!(f.on_doubt("{}"), Step::FetchWhole);
        assert!(f.doubt().is_some(), "a doubt that cannot be read is still a doubt");
        // A new fold took over.
        let step = f.on_reload(r#"{"next":5,"why":"the ledger was read again from its first entry"}"#);
        assert_eq!(step, Step::FetchWhole);
        assert_eq!(f.doubt(), None);
        assert_eq!(
            f.reloaded().as_deref(),
            Some("reloaded the views: the ledger was read again from its first entry")
        );
        assert!(
            drawn(&f).is_empty(),
            "the old lines are from the ledger before the change"
        );
        assert_eq!(f.url(), "/api/live?after=4");
        assert_eq!(feed(&mut f, 5), Step::Drawn);
    }

    #[test]
    fn an_event_that_cannot_be_read_is_a_fault_and_never_a_line() {
        let mut f = Follow::default();
        feed(&mut f, 0);
        assert_eq!(f.on_entry("1", "not json"), Step::Reconnect);
        assert_eq!(f.fault(), Some("an entry of the live feed could not be read"));
        assert_eq!(f.on_entry("7", &entry(1)), Step::Reconnect);
        assert_eq!(f.on_entry("", &entry(1)), Step::Reconnect);
        assert_eq!(f.on_reload("{}"), Step::Reconnect);
        assert_eq!(drawn(&f), [0]);
        assert_eq!(f.url(), "/api/live?after=0");
        // An open connection alone does not clear the fault: the event that could not be
        // read is the next one the reader sends. The first event that is read clears it.
        f.on_open();
        assert_eq!(f.fault(), Some("a reload of the live feed could not be read"));
        assert_eq!(feed(&mut f, 1), Step::Drawn);
        assert_eq!(f.fault(), None);
    }

    /// Review finding 4: "live" needs a sign of life behind it. A feed that says nothing for
    /// longer than the reader ever leaves it quiet is taken for lost, and the page says why.
    /// The reader's `quiet` event is such a sign: it clears the reason and draws nothing.
    #[test]
    fn a_feed_that_says_nothing_is_lost_and_a_quiet_event_is_a_sign_of_life() {
        assert!(!silent(1_000, 1_000));
        assert!(!silent(1_000, 1_000 + SILENT_AFTER_S), "at the limit it is still heard");
        assert!(silent(1_000, 1_001 + SILENT_AFTER_S));
        assert!(!silent(1_000, 400), "a clock that was set back is not silence");

        let mut f = Follow::default();
        f.on_open();
        assert_eq!(feed(&mut f, 0), Step::Drawn);
        assert!(!f.troubled());
        f.on_silent("14:03:22 EST");
        assert_eq!(f.on_lost(), RETRY_FIRST_MS);
        assert_eq!(f.link(), Link::Lost, "a silent feed is never left reading as open");
        assert_eq!(
            f.fault(),
            Some("the live feed has said nothing since 14:03:22 EST: the page closed it and connects again")
        );
        assert_eq!(f.url(), "/api/live?after=0", "the page's place is kept");
        // Open again is not yet a sign that the feed works. The reader's quiet event is.
        f.on_open();
        assert!(f.troubled());
        assert!(f.fault().is_some());
        f.on_quiet();
        assert!(!f.troubled());
        assert_eq!(f.fault(), None);
        assert_eq!(drawn(&f), [0], "a quiet event draws nothing");
        assert_eq!(f.url(), "/api/live?after=0", "and moves nothing");
        assert_eq!(f.on_lost(), RETRY_FIRST_MS, "the wait starts again after a quiet event");
    }

    #[test]
    fn the_wait_before_the_next_try_grows_to_a_limit_and_starts_again_after_an_event_is_read() {
        let mut f = Follow::default();
        let waits: Vec<u32> = (0..7).map(|_| f.on_lost()).collect();
        assert_eq!(waits, [1_000, 2_000, 4_000, 8_000, 15_000, 15_000, 15_000]);
        // An open alone does not start the wait again: a feed that opens and then sends an
        // entry this page cannot read is not tried every second.
        f.on_open();
        assert_eq!(f.on_entry("0", "not json"), Step::Reconnect);
        assert_eq!(f.on_lost(), 15_000);
        f.on_open();
        assert_eq!(feed(&mut f, 0), Step::Drawn);
        assert_eq!(f.on_lost(), 1_000);
    }
}
