// SPDX-License-Identifier: AGPL-3.0-only

//! Topic feeders (A-304 D16, protocol §9.5): a topic's own auto-post setting. Pure rules. The
//! genesis lists `{feed_id, events}`; the member's own sidecar builds a line from a fixed template
//! and fields that match a pattern, never copying free text. Every receiving sidecar checks the
//! tagged line against the genesis list, per `feed_id`. A feeder never blocks the real action: a
//! line that cannot go out is dropped and a local counter goes up.

use std::collections::VecDeque;

/// Default queue bound (events) and rate cap (lines per member per topic per hour). Open default
/// for the operator (D11 item 15), not a ruling.
pub const QUEUE_MAX: usize = 100;
pub const RATE_PER_HOUR: usize = 60;
pub const RATE_WINDOW_SECS: i64 = 3600;
pub const LINE_PREFIX: &str = "[feed] ";

/// The closed event list. A new kind is a protocol change, not a config string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Event {
    Sent,
    Done,
    Merged,
    Job,
    CiRowDone,
    TagMade,
}

pub const ALL_EVENTS: [Event; 6] = [
    Event::Sent,
    Event::Done,
    Event::Merged,
    Event::Job,
    Event::CiRowDone,
    Event::TagMade,
];

impl Event {
    pub fn name(self) -> &'static str {
        match self {
            Event::Sent => "sent",
            Event::Done => "done",
            Event::Merged => "merged",
            Event::Job => "job",
            Event::CiRowDone => "ci_row_done",
            Event::TagMade => "tag_made",
        }
    }
    pub fn parse(s: &str) -> Option<Event> {
        ALL_EVENTS.into_iter().find(|e| e.name() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refuse {
    FeederNotAllowed,
}

impl Refuse {
    pub fn code(self) -> &'static str {
        match self {
            Refuse::FeederNotAllowed => "feeder_not_allowed",
        }
    }
}

/// One genesis entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Feeder {
    pub feed_id: String,
    pub events: Vec<Event>,
}

fn is_work_item(s: &str) -> bool {
    match s.split_once('-') {
        Some((p, n)) => {
            (1..=6).contains(&p.len())
                && p.bytes().all(|b| b.is_ascii_uppercase())
                && (1..=5).contains(&n.len())
                && n.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

fn is_agent(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_hex12(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_verdict(s: &str) -> bool {
    s == "pass" || s == "fail"
}

fn tagged_hex(s: &str, tag: &str) -> bool {
    s.strip_prefix(tag).is_some_and(is_hex12)
}

/// A genesis list is valid when each `feed_id` is a short lowercase word, unique, and lists at least
/// one distinct event.
pub fn check_genesis(feeders: &[Feeder]) -> bool {
    feeders.iter().enumerate().all(|(i, f)| {
        is_agent(&f.feed_id)
            && !f.events.is_empty()
            && f.events.iter().enumerate().all(|(j, e)| !f.events[..j].contains(e))
            && feeders[..i].iter().all(|g| g.feed_id != f.feed_id)
    })
}

/// Build a line from fields. Any field that does not match its pattern drops the whole line (`None`).
/// `a` and `b` are the event's fields in template order; see `render`.
pub fn build(event: Event, item: &str, a: &str, b: &str) -> Option<String> {
    let ok = is_work_item(item)
        && match event {
            Event::Sent => is_agent(a) && is_hex12(b),
            Event::Done => is_agent(a) && is_hex12(b),
            Event::Merged => is_hex12(a) && b.is_empty(),
            Event::Job | Event::CiRowDone => is_verdict(a) && is_hex12(b),
            Event::TagMade => is_hex12(a) && b.is_empty(),
        };
    if !ok {
        return None;
    }
    let p = LINE_PREFIX;
    let n = event.name();
    Some(match event {
        Event::Sent => format!("{p}{n} {item} to {a} m={b}"),
        Event::Done => format!("{p}{n} {item} from {a} m={b}"),
        Event::Merged => format!("{p}{n} {item} c={a}"),
        Event::Job | Event::CiRowDone => format!("{p}{n} {item} {a} j={b}"),
        Event::TagMade => format!("{p}{n} {item} t={a}"),
    })
}

/// Does `line` match the template of `event`, with an optional trailing ` dropped=N`?
pub fn line_matches(event: Event, line: &str) -> bool {
    let Some(rest) = line.strip_prefix(LINE_PREFIX) else {
        return false;
    };
    let mut t: Vec<&str> = rest.split(' ').collect();
    if let Some(n) = t.last().and_then(|l| l.strip_prefix("dropped=")) {
        if n.is_empty() || n.len() > 6 || !n.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        t.pop();
    }
    if t.first().copied() != Some(event.name()) || t.len() < 2 || !is_work_item(t[1]) {
        return false;
    }
    match (event, &t[2..]) {
        (Event::Sent, [w, a, m]) => *w == "to" && is_agent(a) && tagged_hex(m, "m="),
        (Event::Done, [w, a, m]) => *w == "from" && is_agent(a) && tagged_hex(m, "m="),
        (Event::Merged, [c]) => tagged_hex(c, "c="),
        (Event::Job | Event::CiRowDone, [v, j]) => is_verdict(v) && tagged_hex(j, "j="),
        (Event::TagMade, [x]) => tagged_hex(x, "t="),
        _ => false,
    }
}

/// What a receiving sidecar does with a line tagged `feed_id`: the `feed_id` and the event must be in
/// the genesis list, the event per `feed_id` (an event allowed for one feeder is not allowed for
/// another), and the text must match the event's template.
pub fn check_received(genesis: &[Feeder], feed_id: &str, event: &str, line: &str) -> Result<(), Refuse> {
    let ev = Event::parse(event).ok_or(Refuse::FeederNotAllowed)?;
    let f = genesis
        .iter()
        .find(|f| f.feed_id == feed_id)
        .ok_or(Refuse::FeederNotAllowed)?;
    if !f.events.contains(&ev) || !line_matches(ev, line) {
        return Err(Refuse::FeederNotAllowed);
    }
    Ok(())
}

/// Sidecar-local feed state for one member on one topic: a bounded queue, a rate cap, and a dropped
/// counter held only locally. Nothing here returns an error to the agent.
#[derive(Debug, Default)]
pub struct FeedState {
    queue: VecDeque<String>,
    sent: VecDeque<i64>,
    dropped: u64,
}

impl FeedState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
    pub fn queued(&self) -> usize {
        self.queue.len()
    }
    /// Queue a line. It is dropped (counter up) if the queue is full or the line is longer than the
    /// topic's body cap in characters.
    pub fn enqueue(&mut self, line: String, body_cap: u64) {
        if self.queue.len() >= QUEUE_MAX || line.chars().count() as u64 + 16 > body_cap {
            self.dropped += 1;
        } else {
            self.queue.push_back(line);
        }
    }
    /// The next line to publish at `now`, or `None`. Over the rate cap, the line is dropped (no retry).
    /// When a line goes out after a gap it carries ` dropped=N` and the counter resets.
    pub fn next_out(&mut self, now: i64) -> Option<String> {
        let line = self.queue.pop_front()?;
        while self.sent.front().is_some_and(|t| now - *t >= RATE_WINDOW_SECS) {
            self.sent.pop_front();
        }
        if self.sent.len() >= RATE_PER_HOUR {
            self.dropped += 1;
            return None;
        }
        self.sent.push_back(now);
        if self.dropped > 0 {
            let out = format!("{line} dropped={}", self.dropped.min(999_999));
            self.dropped = 0;
            Some(out)
        } else {
            Some(line)
        }
    }
}

/// The sentence the topic's docs and charter carry when a topic declares feeders.
pub fn charter_note(expiring: bool, has_feeders: bool) -> Option<&'static str> {
    (expiring && has_feeders).then_some(
        "A feeder line is a message: on an expiring topic it resets the 7-day timer, so a feeder keeps this topic alive.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "9a1018ef32e9";

    fn worklog() -> Vec<Feeder> {
        vec![Feeder {
            feed_id: "wl".into(),
            events: vec![Event::Sent, Event::Done, Event::Merged, Event::Job],
        }]
    }

    #[test]
    fn lines_follow_the_templates() {
        assert_eq!(
            build(Event::Sent, "A-304", "red-keep", H).unwrap(),
            "[feed] sent A-304 to red-keep m=9a1018ef32e9"
        );
        assert_eq!(
            build(Event::Merged, "A-304", H, "").unwrap(),
            "[feed] merged A-304 c=9a1018ef32e9"
        );
        assert_eq!(
            build(Event::Job, "A-164", "pass", H).unwrap(),
            "[feed] job A-164 pass j=9a1018ef32e9"
        );
        for e in ALL_EVENTS {
            let l = match e {
                Event::Sent | Event::Done => build(e, "A-1", "hand", H),
                Event::Merged | Event::TagMade => build(e, "A-1", H, ""),
                Event::Job | Event::CiRowDone => build(e, "A-1", "fail", H),
            }
            .unwrap();
            assert!(line_matches(e, &l), "{l}");
            assert!(l.chars().count() < 100);
        }
    }

    #[test]
    fn a_field_off_pattern_drops_the_line() {
        assert!(build(Event::Sent, "a-304", "red-keep", H).is_none());
        assert!(build(Event::Sent, "A-304", "Red Keep", H).is_none());
        assert!(build(Event::Sent, "A-304", "red-keep", "9A1018EF32E9").is_none());
        assert!(build(Event::Sent, "A-304", "red-keep", "short").is_none());
        assert!(build(Event::Job, "A-304", "maybe", H).is_none());
        assert!(build(Event::Sent, "A-123456", "x", H).is_none());
    }

    #[test]
    fn receiver_checks_event_against_genesis_per_feed_id() {
        let g = worklog();
        let l = build(Event::Sent, "A-304", "red-keep", H).unwrap();
        assert_eq!(check_received(&g, "wl", "sent", &l), Ok(()));
        assert_eq!(check_received(&g, "other", "sent", &l), Err(Refuse::FeederNotAllowed));
        assert_eq!(check_received(&g, "wl", "tag_made", &l), Err(Refuse::FeederNotAllowed));
        assert_eq!(check_received(&g, "wl", "unknown", &l), Err(Refuse::FeederNotAllowed));
        // line text that is a different event's template
        assert_eq!(check_received(&g, "wl", "done", &l), Err(Refuse::FeederNotAllowed));
        // free text wearing the tag
        assert_eq!(
            check_received(
                &g,
                "wl",
                "sent",
                "[feed] sent A-304 to red-keep m=9a1018ef32e9 and more"
            ),
            Err(Refuse::FeederNotAllowed)
        );
        // per feed_id: an event listed for one feeder is not allowed for another
        let two = vec![
            Feeder {
                feed_id: "wl".into(),
                events: vec![Event::Sent],
            },
            Feeder {
                feed_id: "ci".into(),
                events: vec![Event::CiRowDone],
            },
        ];
        assert_eq!(check_received(&two, "ci", "sent", &l), Err(Refuse::FeederNotAllowed));
        assert_eq!(Refuse::FeederNotAllowed.code(), "feeder_not_allowed");
    }

    #[test]
    fn genesis_list_rules() {
        assert!(check_genesis(&[]));
        assert!(check_genesis(&worklog()));
        assert!(!check_genesis(&[Feeder {
            feed_id: "wl".into(),
            events: vec![]
        }]));
        assert!(!check_genesis(&[Feeder {
            feed_id: "wl".into(),
            events: vec![Event::Sent, Event::Sent]
        }]));
        assert!(!check_genesis(&[
            Feeder {
                feed_id: "wl".into(),
                events: vec![Event::Sent]
            },
            Feeder {
                feed_id: "wl".into(),
                events: vec![Event::Done]
            },
        ]));
        assert!(!check_genesis(&[Feeder {
            feed_id: "Bad Id".into(),
            events: vec![Event::Sent]
        }]));
    }

    #[test]
    fn dropped_counter_rides_on_the_next_line_and_resets() {
        let mut s = FeedState::new();
        for _ in 0..QUEUE_MAX + 3 {
            s.enqueue("[feed] sent A-1 to hand m=9a1018ef32e9".into(), 140);
        }
        assert_eq!(s.queued(), QUEUE_MAX);
        assert_eq!(s.dropped(), 3);
        let out = s.next_out(0).unwrap();
        assert!(out.ends_with(" dropped=3"));
        assert!(line_matches(Event::Sent, &out));
        assert_eq!(s.dropped(), 0);
        assert!(!s.next_out(1).unwrap().contains("dropped"));
    }

    #[test]
    fn rate_cap_drops_without_retry_and_recovers_after_the_window() {
        let mut s = FeedState::new();
        let l = "[feed] sent A-1 to hand m=9a1018ef32e9";
        let mut sent = 0;
        for _ in 0..RATE_PER_HOUR + 5 {
            s.enqueue(l.into(), 140);
            if s.next_out(10).is_some() {
                sent += 1;
            }
        }
        assert_eq!(sent, RATE_PER_HOUR);
        assert_eq!(s.dropped(), 5);
        s.enqueue(l.into(), 140);
        let out = s.next_out(10 + RATE_WINDOW_SECS).unwrap();
        assert!(out.ends_with(" dropped=5"));
    }

    #[test]
    fn an_overlong_line_is_dropped() {
        let mut s = FeedState::new();
        s.enqueue("[feed] sent A-1 to hand m=9a1018ef32e9".into(), 20);
        assert_eq!((s.queued(), s.dropped()), (0, 1));
    }

    #[test]
    fn expiring_topic_charter_says_a_feeder_keeps_it_alive() {
        assert!(charter_note(true, true).unwrap().contains("keeps this topic alive"));
        assert!(charter_note(false, true).is_none());
        assert!(charter_note(true, false).is_none());
    }
}
