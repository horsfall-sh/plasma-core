// SPDX-License-Identifier: AGPL-3.0-only

//! Canvas drawing. The geometry is already decided in `timeline`; this only puts ink on it.
//!
//! Split this way so the hard part — where things go, and what a broken link looks like — is
//! covered by native unit tests, and the untestable part is reduced to fill/stroke calls.
use web_sys::CanvasRenderingContext2d as Ctx;

use crate::marks::{self, Mark};
use crate::timeline::{LANE_H, Layout, Node, PAD_T, ev_color};

const BG: &str = "#0f1419";
const GRID: &str = "#1d2730";
const INK: &str = "#c8d3da";
const DIM: &str = "#7d8c97";
// There is no green here: a green line or a green word comes from a `Mark`, and only a
// checked one has it.
const BAD: &str = marks::RED;
const AMBER: &str = marks::AMBER;

fn set_fill(c: &Ctx, color: &str) {
    c.set_fill_style_str(color);
}
fn set_stroke(c: &Ctx, color: &str) {
    c.set_stroke_style_str(color);
}

/// Draw the whole timeline. `hover` is an entry index, not a position, so the tooltip survives a
/// relayout at a different width.
pub fn draw(c: &Ctx, l: &Layout, band_label: &str, hover: Option<u64>) {
    set_fill(c, BG);
    c.fill_rect(0.0, 0.0, l.width, l.height);
    c.set_font("12px ui-monospace, SFMono-Regular, Menlo, monospace");
    c.set_text_baseline("middle");

    // The checkpointed prefix, as a band rather than a marker: what a checkpoint covers is a
    // RANGE, and drawing it as a line invites reading it as "the checkpoint happened here".
    if let Some(x) = l.checkpoint_x {
        set_fill(c, "rgba(255,209,102,0.07)");
        c.fill_rect(l.lane_label_w, 0.0, x - l.lane_label_w, l.height);
        set_stroke(c, "rgba(255,209,102,0.45)");
        c.set_line_width(1.0);
        c.begin_path();
        c.move_to(x.floor() + 0.5, 0.0);
        c.line_to(x.floor() + 0.5, l.height);
        c.stroke();
        set_fill(c, AMBER);
        c.set_text_align("right");
        let _ = c.fill_text(band_label, x - 6.0, 12.0);
        c.set_text_align("left");
    }

    // Lanes.
    for lane in &l.lanes {
        set_stroke(c, GRID);
        c.set_line_width(1.0);
        c.begin_path();
        c.move_to(l.lane_label_w, lane.y.floor() + 0.5);
        c.line_to(l.width, lane.y.floor() + 0.5);
        c.stroke();
        set_fill(c, DIM);
        let name = clip(&lane.name, 15);
        let _ = c.fill_text(&name, 8.0, lane.y);
    }

    // Time axis. The labels are the real clock; the spacing is not, and the axis says so.
    let axis_y = PAD_T + l.lanes.len() as f64 * LANE_H + 4.0;
    set_stroke(c, GRID);
    c.begin_path();
    c.move_to(l.lane_label_w, axis_y.floor() + 0.5);
    c.line_to(l.width, axis_y.floor() + 0.5);
    c.stroke();
    set_fill(c, DIM);
    // The end labels are anchored to their own edge, not centred on the tick: a centred label on
    // the last tick hangs half outside the canvas and gets clipped, which reads as a truncated
    // timestamp ("02:33:59" with the Z shaved off) rather than as a layout bug.
    let last = l.ticks.len().saturating_sub(1);
    for (i, t) in l.ticks.iter().enumerate() {
        c.begin_path();
        c.move_to(t.x.floor() + 0.5, axis_y);
        c.line_to(t.x.floor() + 0.5, axis_y + 4.0);
        c.stroke();
        c.set_text_align(if i == 0 {
            "left"
        } else if i == last {
            "right"
        } else {
            "center"
        });
        let _ = c.fill_text(&t.label, t.x, axis_y + 14.0);
    }
    c.set_text_align("left");

    // Chain links under the nodes. A break is drawn as a break, not as a red line that still
    // connects: Some(false) gets a visible gap, None gets a dash and never reads as agreement.
    for link in &l.links {
        let mark = marks::link(link.ok);
        match mark {
            Mark::Checked => {
                set_stroke(c, mark.stroke());
                c.set_line_dash(&js_sys::Array::new()).ok();
                c.set_line_width(1.5);
                seg(c, link.from, link.to, 0.0);
            }
            Mark::Failed => {
                set_stroke(c, mark.stroke());
                c.set_line_dash(&js_sys::Array::new()).ok();
                c.set_line_width(2.0);
                seg(c, link.from, link.to, 7.0);
            }
            Mark::Plain | Mark::Amber => {
                let d = js_sys::Array::new();
                d.push(&3.0.into());
                d.push(&4.0.into());
                c.set_line_dash(&d).ok();
                set_stroke(c, mark.stroke());
                c.set_line_width(1.0);
                seg(c, link.from, link.to, 0.0);
            }
        }
    }
    c.set_line_dash(&js_sys::Array::new()).ok();

    // Nodes.
    for n in &l.nodes {
        set_fill(c, ev_color(&n.ev));
        c.begin_path();
        let _ = c.arc(n.x, n.y, n.r, 0.0, std::f64::consts::TAU);
        c.fill();
        if !n.verified {
            // A failed signature is a cross, not just a colour: colour alone is unreadable to a
            // reader who cannot distinguish red from green.
            set_stroke(c, BAD);
            c.set_line_width(2.0);
            let k = n.r + 2.0;
            seg_raw(c, (n.x - k, n.y - k), (n.x + k, n.y + k));
            seg_raw(c, (n.x + k, n.y - k), (n.x - k, n.y + k));
        } else if n.prev_ok == Some(false) {
            set_stroke(c, BAD);
            c.set_line_width(2.0);
            c.begin_path();
            let _ = c.arc(n.x, n.y, n.r + 3.0, 0.0, std::f64::consts::TAU);
            c.stroke();
        } else if n.prev_ok.is_none() {
            set_stroke(c, "rgba(125,140,151,0.9)");
            c.set_line_width(1.0);
            c.begin_path();
            let _ = c.arc(n.x, n.y, n.r + 3.0, 0.0, std::f64::consts::TAU);
            c.stroke();
        }
        if Some(n.index) == hover {
            set_stroke(c, INK);
            c.set_line_width(1.0);
            c.begin_path();
            let _ = c.arc(n.x, n.y, n.r + 6.0, 0.0, std::f64::consts::TAU);
            c.stroke();
        }
    }

    if let Some(i) = hover
        && let Some(n) = l.nodes.iter().find(|n| n.index == i)
    {
        tooltip(c, l, n);
    }
}

/// A line with an optional gap in the middle, which is how a broken link is drawn.
fn seg(c: &Ctx, from: (f64, f64), to: (f64, f64), gap: f64) {
    if gap <= 0.0 {
        seg_raw(c, from, to);
        return;
    }
    let mid = ((from.0 + to.0) / 2.0, (from.1 + to.1) / 2.0);
    let dx = to.0 - from.0;
    let dy = to.1 - from.1;
    let len = (dx * dx + dy * dy).sqrt().max(1.0);
    let (ux, uy) = (dx / len, dy / len);
    let h = gap / 2.0;
    seg_raw(c, from, (mid.0 - ux * h, mid.1 - uy * h));
    seg_raw(c, (mid.0 + ux * h, mid.1 + uy * h), to);
}

fn seg_raw(c: &Ctx, from: (f64, f64), to: (f64, f64)) {
    c.begin_path();
    c.move_to(from.0, from.1);
    c.line_to(to.0, to.1);
    c.stroke();
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let head: String = s.chars().take(n.saturating_sub(1)).collect();
    format!("{head}…")
}

/// The hover card. Measured with `measure_text` and flipped at the edges, so it never runs off
/// the canvas and never covers the node it describes.
fn tooltip(c: &Ctx, l: &Layout, n: &Node) {
    let lines = &n.tip;
    let lh = 15.0;
    let mut w: f64 = 60.0;
    for line in lines {
        if let Ok(m) = c.measure_text(&line.text) {
            w = w.max(m.width() + 16.0);
        }
    }
    let h = lines.len() as f64 * lh + 10.0;
    let mut x = n.x + n.r + 8.0;
    let mut y = n.y - h / 2.0;
    if x + w > l.width {
        x = n.x - n.r - 8.0 - w;
    }
    if y < 2.0 {
        y = 2.0;
    }
    if y + h > l.height {
        y = l.height - h - 2.0;
    }

    set_fill(c, "rgba(8,12,16,0.94)");
    c.fill_rect(x, y, w, h);
    set_stroke(c, GRID);
    c.set_line_width(1.0);
    c.stroke_rect(x.floor() + 0.5, y.floor() + 0.5, w, h);
    for (i, line) in lines.iter().enumerate() {
        // The colour is the line's own mark, set where the line was made. It is never read
        // off the words: a line carries text from the ledger, and a sender could have written
        // "verified" into it.
        let color = line.mark.ink().unwrap_or(if i == 0 { INK } else { DIM });
        set_fill(c, color);
        let _ = c.fill_text(&line.text, x + 8.0, y + 5.0 + i as f64 * lh + lh / 2.0);
    }
}
