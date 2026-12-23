// SPDX-License-Identifier: AGPL-3.0-only

//! The ledger timeline: layout in Rust, drawing in Rust, hit-testing in Rust.
//!
//! Everything in this module is a pure function of the verified entries and the canvas size.
//! Nothing here reads the DOM, so all of it is testable natively — see the tests at the bottom,
//! which run on the host with no browser.
//!
//! Why a canvas at all: the ledger is a chain of events over time, and the two things a reader
//! needs to see at a glance are *where a link broke* and *what the checkpoint covers*. Those are
//! relationships between entries, not rows, and a table renders them as invisible.

use chrono::DateTime;
use chrono_tz::Tz;
use plasma_core_console_verify::EntryView;

use crate::marks::{self, Mark};

/// A row. One per actor, plus a bus lane for entries that have no actor.
#[derive(Debug, Clone, PartialEq)]
pub struct Lane {
    pub name: String,
    pub y: f64,
}

/// A drawn entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub index: u64,
    pub x: f64,
    pub y: f64,
    pub r: f64,
    pub ev: String,
    /// The signature verified under the pinned ledger key.
    pub verified: bool,
    /// `prev` matched the entry before it. `None` means NOT CHECKED (start of a partial page),
    /// which is drawn differently from `Some(false)` on purpose.
    pub prev_ok: Option<bool>,
    pub tip: Vec<TipLine>,
}

/// One line of the hover card, with the mark it is drawn in. The mark is set here, from what
/// this page checked, and never read off the words, which hold text from the ledger.
#[derive(Debug, Clone, PartialEq)]
pub struct TipLine {
    pub text: String,
    pub mark: Mark,
}

fn plain(text: String) -> TipLine {
    TipLine {
        text,
        mark: Mark::Plain,
    }
}

/// The chain link between two consecutive entries, drawn so a break is visible as a break.
#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    pub from: (f64, f64),
    pub to: (f64, f64),
    /// `None` = not checked; drawn dashed and grey, never as agreement.
    pub ok: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Tick {
    pub x: f64,
    pub label: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Layout {
    pub width: f64,
    pub height: f64,
    pub lanes: Vec<Lane>,
    pub nodes: Vec<Node>,
    pub links: Vec<Link>,
    pub ticks: Vec<Tick>,
    /// Right edge of the band covering the checkpointed prefix, if the page covers it.
    pub checkpoint_x: Option<f64>,
    pub lane_label_w: f64,
}

pub const PAD_T: f64 = 26.0;
pub const PAD_B: f64 = 26.0;
pub const LANE_H: f64 = 34.0;
const PAD_R: f64 = 24.0;

/// The colour for an event kind. Kept beside the layout so the legend and the canvas cannot
/// disagree about what a colour means.
pub fn ev_color(ev: &str) -> &'static str {
    match ev {
        "send" => "#6aa9ff",
        "deliver" => "#4fc3f7",
        // Not green: on this page green means "checked here", and a kind is not a check.
        "ack" => "#e8eef2",
        "nack" => "#ffb347",
        "lease_expired" => "#c0a3ff",
        "dead" => "#ff7b7b",
        "failover" => "#ffd166",
        "deny" => "#ff6b6b",
        "deny_summary" => "#ff8e8e",
        "security" => "#ff4d9d",
        "registry" => "#d4a373",
        "checkin" => "#8fa3b0",
        "checkpoint" => "#ffd166",
        _ => "#8fa3b0",
    }
}

/// Human label for an entry's lane. Bus-level events (a summary, a checkpoint) have no actor and
/// share one lane rather than inventing a fake one.
fn lane_of(e: &EntryView) -> String {
    match e.actor.as_deref() {
        Some(a) if !a.is_empty() => a.to_string(),
        _ => "(bus)".to_string(),
    }
}

/// Lay the entries out.
///
/// The x axis is **time, compressed**: the smoke ledger puts ten entries inside two seconds and a
/// later one half a minute away, so a linear scale would stack everything in one pixel column.
/// Distinct timestamps become evenly spaced columns instead, and the tick labels carry the real
/// clock so the compression is visible rather than hidden.
pub fn layout(entries: &[EntryView], checkpoint_size: Option<u64>, width: f64) -> Layout {
    let mut out = Layout {
        width,
        lane_label_w: 128.0,
        ..Default::default()
    };
    if entries.is_empty() {
        out.height = PAD_T + PAD_B;
        return out;
    }

    // lanes, in first-appearance order: the eye follows the first sender down the page
    let mut lane_names: Vec<String> = Vec::new();
    for e in entries {
        let l = lane_of(e);
        if !lane_names.iter().any(|n| n == &l) {
            lane_names.push(l);
        }
    }
    for (i, name) in lane_names.iter().enumerate() {
        out.lanes.push(Lane {
            name: name.clone(),
            y: PAD_T + LANE_H * (i as f64 + 0.5),
        });
    }
    out.height = PAD_T + LANE_H * lane_names.len() as f64 + PAD_B;

    // distinct timestamps -> columns
    let mut stamps: Vec<i64> = entries.iter().filter_map(|e| e.ts).collect();
    stamps.sort_unstable();
    stamps.dedup();

    let x0 = out.lane_label_w;
    let x1 = (width - PAD_R).max(x0 + 1.0);
    let span = x1 - x0;
    let col_x = |ts: Option<i64>| -> f64 {
        match ts {
            Some(t) => {
                let i = stamps.iter().position(|s| *s == t).unwrap_or(0) as f64;
                let n = stamps.len().saturating_sub(1).max(1) as f64;
                if stamps.len() == 1 {
                    x0 + span * 0.5
                } else {
                    x0 + span * (i / n)
                }
            }
            // An entry that would not parse has no ts. It still belongs on screen — it is the most
            // interesting entry on the page — so it goes at the left edge rather than vanishing.
            None => x0,
        }
    };

    // several entries can share a timestamp AND a lane; fan them out so none is hidden
    let mut used: Vec<(f64, f64)> = Vec::new();
    for e in entries {
        let lane_y = out
            .lanes
            .iter()
            .find(|l| l.name == lane_of(e))
            .map(|l| l.y)
            .unwrap_or(PAD_T);
        let mut x = col_x(e.ts);
        let mut guard = 0;
        while used
            .iter()
            .any(|(ux, uy)| (*uy - lane_y).abs() < 1.0 && (*ux - x).abs() < 13.0)
            && guard < 24
        {
            x += 13.0;
            guard += 1;
        }
        used.push((x, lane_y));

        let mut tip = vec![plain(format!("#{}  {}", e.index, e.ev.as_deref().unwrap_or("?")))];
        if let Some(err) = &e.error {
            tip.push(TipLine {
                text: format!("ERROR: {err}"),
                mark: Mark::Failed,
            });
        }
        if let Some(o) = &e.outcome {
            tip.push(plain(format!("outcome: {o}")));
        }
        if let Some(p) = &e.peer {
            tip.push(plain(format!("peer: {p}")));
        }
        if let Some(m) = &e.msg {
            tip.push(plain(format!("msg: {}", short(m))));
        }
        if !e.labels.is_empty() {
            tip.push(plain(format!("labels: {}", e.labels.join(", "))));
        }
        tip.push(TipLine {
            text: match e.prev_ok {
                Some(true) => "chain: prev matches".into(),
                Some(false) => "chain: PREV DOES NOT MATCH".into(),
                None => "chain: not checked".into(),
            },
            mark: marks::link(e.prev_ok),
        });

        out.nodes.push(Node {
            index: e.index,
            x,
            y: lane_y,
            r: if e.ev.as_deref() == Some("checkpoint") {
                7.0
            } else {
                5.5
            },
            ev: e.ev.clone().unwrap_or_else(|| "?".into()),
            verified: e.verified,
            prev_ok: e.prev_ok,
            tip,
        });
    }

    // chain links follow ledger order, which is not left-to-right once time compresses
    let mut by_index: Vec<&Node> = out.nodes.iter().collect();
    by_index.sort_by_key(|n| n.index);
    for pair in by_index.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        out.links.push(Link {
            from: (a.x, a.y),
            to: (b.x, b.y),
            ok: b.prev_ok,
        });
    }

    // the checkpointed prefix: entries 0..size-1
    if let Some(sz) = checkpoint_size
        && sz > 0
        && let Some(last) = by_index.iter().find(|n| n.index == sz - 1)
    {
        out.checkpoint_x = Some(last.x);
    }

    for (i, ts) in stamps.iter().enumerate() {
        let x = if stamps.len() == 1 {
            x0 + span * 0.5
        } else {
            x0 + span * (i as f64 / (stamps.len() - 1).max(1) as f64)
        };
        out.ticks.push(Tick {
            x,
            label: et_clock(*ts),
        });
    }

    out
}

/// Which node is under the pointer, if any. Rust, not a DOM hit-test: the canvas has no elements.
pub fn hit(layout: &Layout, mx: f64, my: f64) -> Option<&Node> {
    layout
        .nodes
        .iter()
        .filter(|n| {
            let (dx, dy) = (n.x - mx, n.y - my);
            dx * dx + dy * dy <= (n.r + 4.0) * (n.r + 4.0)
        })
        .min_by(|a, b| {
            let da = (a.x - mx).powi(2) + (a.y - my).powi(2);
            let db = (b.x - mx).powi(2) + (b.y - my).powi(2);
            da.partial_cmp(&db).unwrap_or(std::cmp::Ordering::Equal)
        })
}

fn short(s: &str) -> String {
    if s.len() > 12 {
        format!("{}…", &s[..12])
    } else {
        s.to_string()
    }
}

/// The zone every time in this console is displayed in.
///
/// The people reading this are in Eastern, and a UTC wall clock makes them do the subtraction at
/// the moment they can least afford to -- while working out what happened. So the display is
/// Eastern and the recorded UTC instant moves to a tooltip, where an audit can still reach it.
///
/// It is a *named zone from a real database*, never a fixed -5 or -4. An offset is right for
/// about half the year, and the half it is wrong by a whole hour is the half nobody re-checks.
pub const DISPLAY_TZ: Tz = chrono_tz::America::New_York;

/// A recorded second in the display zone. `None` only if the number is not a real instant.
///
/// `ts` is seconds since the epoch (spec/protocol.md:209).
fn in_display_tz(ts: i64) -> Option<DateTime<Tz>> {
    DateTime::from_timestamp(ts, 0).map(|utc| utc.with_timezone(&DISPLAY_TZ))
}

/// Clock time alone: `09:34:49`. For axis ticks, which are dense and share one zone that the
/// axis caption names once -- putting "EST" on every tick would cost more width than it informs.
pub fn et_clock(ts: i64) -> String {
    match in_display_tz(ts) {
        Some(t) => t.format("%H:%M:%S").to_string(),
        None => "—".to_string(),
    }
}

/// Date, clock and the zone's own abbreviation: `2026-11-11 09:34:49 EST`. For anywhere a single
/// time stands on its own and has to be unambiguous without a caption to lean on.
pub fn et_full(ts: i64) -> String {
    match in_display_tz(ts) {
        Some(t) => t.format("%Y-%m-%d %H:%M:%S %Z").to_string(),
        None => "—".to_string(),
    }
}

/// Clock time and the zone: `09:34:49 EST`. For the ledger table, where a row has to stand on
/// its own but the date is almost always the same as the row above and costs width to repeat --
/// so the date, and the recorded UTC instant, go to the row's tooltip instead.
pub fn et_time(ts: i64) -> String {
    match in_display_tz(ts) {
        Some(t) => t.format("%H:%M:%S %Z").to_string(),
        None => "—".to_string(),
    }
}

/// `EST` or `EDT`. Which one is the database's answer, and it changes twice a year.
fn et_zone(ts: i64) -> String {
    match in_display_tz(ts) {
        Some(t) => t.format("%Z").to_string(),
        None => String::new(),
    }
}

/// The instant as recorded, for the tooltip an audit reads: `2026-11-11 14:34:49Z`. This is the
/// number that is actually in the ledger; everything above is a rendering of it.
pub fn utc_full(ts: i64) -> String {
    match DateTime::from_timestamp(ts, 0) {
        Some(t) => t.format("%Y-%m-%d %H:%M:%SZ").to_string(),
        None => "—".to_string(),
    }
}

/// How to caption a set of times: `times in EST`, or both names when the window straddles a
/// changeover. A window that spans the switch is the one case where a single caption would be a
/// lie, so it says both rather than picking the one that happens to be first.
pub fn zone_caption(stamps: &[i64]) -> String {
    let mut names: Vec<String> = Vec::new();
    for ts in stamps {
        let z = et_zone(*ts);
        if !z.is_empty() && !names.contains(&z) {
            names.push(z);
        }
    }
    match names.len() {
        0 => "times in Eastern".to_string(),
        _ => format!("times in {}", names.join("/")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(index: u64, ts: i64, actor: &str, ev: &str) -> EntryView {
        EntryView {
            index,
            verified: true,
            ts: Some(ts),
            actor: Some(actor.into()),
            ev: Some(ev.into()),
            prev_ok: if index == 0 { None } else { Some(true) },
            ..Default::default()
        }
    }

    /// T15: the hover card's colours come from what this page checked, never from the words.
    /// Before this, a line that held "verified" or "chain ok" was drawn green, and those lines
    /// hold text a sender wrote.
    #[test]
    fn t15_words_from_the_ledger_never_turn_a_hover_line_green() {
        let mut forged = e(0, 100, "alice", "send");
        forged.outcome = Some("verified".into());
        forged.peer = Some("chain ok".into());
        forged.msg = Some("verified".into());
        forged.labels = vec!["verified".into(), "chain ok".into()];
        let l = layout(&[forged], None, 800.0);
        let tip = &l.nodes[0].tip;
        assert!(
            tip.iter().any(|line| line.text.contains("verified")),
            "the words are shown"
        );
        assert!(
            tip.iter().all(|line| line.mark != Mark::Checked),
            "and none of them is green"
        );

        // A link this page did check is the one green line, and a broken one is red.
        let l = layout(&[e(0, 100, "alice", "send"), e(1, 101, "bob", "deliver")], None, 800.0);
        let green: Vec<&TipLine> = l.nodes[1]
            .tip
            .iter()
            .filter(|line| line.mark == Mark::Checked)
            .collect();
        assert_eq!(green.len(), 1);
        assert_eq!(green[0].text, "chain: prev matches");
        let mut broken = e(1, 101, "bob", "deliver");
        broken.prev_ok = Some(false);
        let l = layout(&[e(0, 100, "alice", "send"), broken], None, 800.0);
        let last = l.nodes[1].tip.last().unwrap();
        assert_eq!(
            (last.text.as_str(), last.mark),
            ("chain: PREV DOES NOT MATCH", Mark::Failed)
        );
    }

    /// T15: no kind of event is drawn in a green, known kind or not. Green is a colour whose
    /// green part stands clear of both its red and its blue.
    #[test]
    fn t15_no_event_kind_is_drawn_green() {
        let kinds = [
            "send",
            "deliver",
            "ack",
            "nack",
            "lease_expired",
            "dead",
            "failover",
            "deny",
            "deny_summary",
            "security",
            "registry",
            "checkin",
            "checkpoint",
            "a kind this build does not know",
        ];
        for kind in kinds {
            let hex = ev_color(kind).trim_start_matches('#');
            assert_eq!(hex.len(), 6, "{kind}: a six digit colour");
            let part = |at: usize| i32::from_str_radix(&hex[at..at + 2], 16).unwrap();
            let (r, g, b) = (part(0), part(2), part(4));
            assert!(!(g > r + 30 && g > b + 30), "{kind} is drawn in a green: #{hex}");
        }
    }

    #[test]
    fn one_lane_per_actor_in_first_appearance_order() {
        let es = [
            e(0, 100, "alice", "send"),
            e(1, 100, "bob", "deliver"),
            e(2, 101, "alice", "ack"),
        ];
        let l = layout(&es, None, 900.0);
        assert_eq!(
            l.lanes.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(),
            vec!["alice", "bob"]
        );
        assert_eq!(l.nodes.len(), 3);
    }

    #[test]
    fn an_entry_with_no_actor_goes_to_the_bus_lane_not_a_made_up_one() {
        let mut bus = e(1, 100, "", "checkpoint");
        bus.actor = None;
        let es = [e(0, 100, "alice", "send"), bus];
        let l = layout(&es, None, 900.0);
        assert!(l.lanes.iter().any(|x| x.name == "(bus)"));
        assert_eq!(l.lanes.len(), 2);
    }

    #[test]
    fn entries_sharing_a_timestamp_and_a_lane_do_not_land_on_top_of_each_other() {
        let es = [
            e(0, 100, "alice", "send"),
            e(1, 100, "alice", "deliver"),
            e(2, 100, "alice", "ack"),
        ];
        let l = layout(&es, None, 900.0);
        let xs: Vec<f64> = l.nodes.iter().map(|n| n.x).collect();
        for i in 0..xs.len() {
            for j in (i + 1)..xs.len() {
                assert!(
                    (xs[i] - xs[j]).abs() >= 12.0,
                    "nodes overlap at {} and {}",
                    xs[i],
                    xs[j]
                );
            }
        }
    }

    #[test]
    fn time_is_compressed_so_a_distant_entry_cannot_hide_the_cluster() {
        // nine entries inside two seconds, then one half a minute later: on a linear axis the
        // cluster is a single column. Distinct stamps become even columns instead.
        let mut es: Vec<EntryView> = (0..9).map(|i| e(i, 100 + (i as i64 % 2), "a", "send")).collect();
        es.push(e(9, 130, "a", "ack"));
        let l = layout(&es, None, 900.0);
        assert_eq!(l.ticks.len(), 3, "three distinct timestamps, three ticks");
        let gaps: Vec<f64> = l.ticks.windows(2).map(|w| w[1].x - w[0].x).collect();
        assert!(
            (gaps[0] - gaps[1]).abs() < 0.001,
            "columns must be evenly spaced, got {gaps:?}"
        );
    }

    #[test]
    fn a_broken_link_is_carried_into_the_layout_and_not_checked_stays_distinct() {
        let mut es = [e(0, 100, "a", "send"), e(1, 101, "a", "deliver"), e(2, 102, "a", "ack")];
        es[1].prev_ok = Some(false);
        let l = layout(&es, None, 900.0);
        assert_eq!(l.links.len(), 2);
        assert_eq!(l.links[0].ok, Some(false), "0->1 carries the break");
        assert_eq!(l.links[1].ok, Some(true));
        // entry 0 is the start of the page: not checked, which is not the same as false
        assert_eq!(l.nodes.iter().find(|n| n.index == 0).unwrap().prev_ok, None);
    }

    #[test]
    fn the_checkpoint_band_ends_at_the_last_entry_it_covers() {
        let es: Vec<EntryView> = (0..5).map(|i| e(i, 100 + i as i64, "a", "send")).collect();
        let l = layout(&es, Some(3), 900.0);
        let third = l.nodes.iter().find(|n| n.index == 2).unwrap().x;
        assert_eq!(l.checkpoint_x, Some(third));
        // a checkpoint claiming more entries than the page holds must not draw a band at all
        assert_eq!(layout(&es, Some(99), 900.0).checkpoint_x, None);
    }

    #[test]
    fn an_unparseable_entry_still_gets_a_position() {
        let mut bad = EntryView {
            index: 3,
            verified: false,
            error: Some("unknown ev kind".into()),
            ..Default::default()
        };
        bad.ts = None;
        let es = [e(0, 100, "a", "send"), bad];
        let l = layout(&es, None, 900.0);
        assert_eq!(l.nodes.len(), 2, "the bad entry is the interesting one");
        assert!(!l.nodes.iter().find(|n| n.index == 3).unwrap().verified);
    }

    #[test]
    fn hit_testing_finds_the_nearest_node_and_nothing_in_empty_space() {
        let es = [e(0, 100, "a", "send"), e(1, 101, "a", "ack")];
        let l = layout(&es, None, 900.0);
        let n = &l.nodes[0];
        assert_eq!(hit(&l, n.x, n.y).map(|h| h.index), Some(0));
        assert!(hit(&l, n.x, n.y + 200.0).is_none());
    }

    #[test]
    fn an_empty_page_lays_out_without_panicking() {
        let l = layout(&[], None, 900.0);
        assert!(l.nodes.is_empty() && l.lanes.is_empty());
        assert_eq!(l.height, PAD_T + PAD_B);
    }

    // --- Eastern time display -------------------------------------------------------------
    //
    // These are the tests that make a real tz database worth its weight. Every one of them
    // passes trivially with a fixed -5 or -4 for *part* of the year and fails for the rest, so
    // if someone ever swaps chrono-tz for arithmetic, this is where it is caught.

    /// Seconds since the epoch for an ISO instant, so the cases below read as instants.
    fn at(iso: &str) -> i64 {
        DateTime::parse_from_rfc3339(iso).expect("test instant").timestamp()
    }

    #[test]
    fn the_clock_springs_forward_and_two_am_never_exists() {
        // 06:59:59Z is the last second of standard time; one second later the clock is 03:00.
        assert_eq!(et_time(at("2026-03-08T06:59:59Z")), "01:59:59 EST");
        assert_eq!(et_time(at("2026-03-08T07:00:00Z")), "03:00:00 EDT");
    }

    #[test]
    fn the_clock_falls_back_and_one_am_happens_twice() {
        // Both of these are 01:xx local. They are different instants and the zone says which.
        assert_eq!(et_time(at("2026-11-01T05:59:59Z")), "01:59:59 EDT");
        assert_eq!(et_time(at("2026-11-01T06:00:00Z")), "01:00:00 EST");
    }

    #[test]
    fn the_zone_abbreviation_follows_the_season_not_a_constant() {
        assert_eq!(et_zone(at("2026-01-15T17:00:00Z")), "EST");
        assert_eq!(et_zone(at("2026-07-15T17:00:00Z")), "EDT");
    }

    #[test]
    fn midnight_eastern_is_zero_not_twenty_four() {
        assert_eq!(et_clock(at("2026-11-11T05:00:00Z")), "00:00:00");
        assert_eq!(et_full(at("2026-11-11T05:00:00Z")), "2026-11-11 00:00:00 EST");
    }

    #[test]
    fn the_date_can_differ_from_the_utc_date() {
        // 01:30Z on the 12th is still the evening of the 11th in Eastern. A console that showed
        // the UTC date beside an Eastern clock would put this entry on the wrong day.
        let ts = at("2026-11-12T01:30:00Z");
        assert_eq!(et_full(ts), "2026-11-11 20:30:00 EST");
        assert_eq!(utc_full(ts), "2026-11-12 01:30:00Z");
    }

    #[test]
    fn the_tooltip_instant_is_the_recorded_second_unchanged() {
        let ts = at("2026-11-11T14:34:49Z");
        assert_eq!(utc_full(ts), "2026-11-11 14:34:49Z");
    }

    #[test]
    fn ticks_carry_no_zone_because_the_axis_caption_does() {
        let label = et_clock(at("2026-11-11T14:34:49Z"));
        assert_eq!(label, "09:34:49");
        assert!(
            !label.contains("EST"),
            "a zone on every tick costs width it does not repay"
        );
    }

    #[test]
    fn a_window_straddling_the_changeover_names_both_zones() {
        let one = vec![at("2026-07-15T17:00:00Z")];
        assert_eq!(zone_caption(&one), "times in EDT");

        let both = vec![at("2026-11-01T05:59:59Z"), at("2026-11-01T06:00:00Z")];
        assert_eq!(zone_caption(&both), "times in EDT/EST");

        // No timestamps at all still names the zone, without claiming a season.
        assert_eq!(zone_caption(&[]), "times in Eastern");
    }

    #[test]
    fn a_timestamp_that_is_not_an_instant_renders_as_a_dash_not_as_1970() {
        assert_eq!(et_time(i64::MAX), "—");
        assert_eq!(et_full(i64::MIN), "—");
        assert_eq!(utc_full(i64::MAX), "—");
    }
}
