// SPDX-License-Identifier: AGPL-3.0-only

//! The served shape of the A-135 routes, pinned to files the page tests read.
//!
//! An invented ledger story for A-135 is folded through the same index the routes read, and
//! the answers are built by the same functions the routes call (`ask_answer`, `asks_answer`,
//! `leakage_answer`). Each answer is compared, byte for byte as pretty JSON, with a file under
//! `console/web/test/fixtures/served/`. The page tests (`web/test/a135-page.mjs`) render those
//! same files, so the page is tested against exactly what this build serves, with no bus and
//! no live read. When the shape changes on purpose, rewrite the files with
//! `SERVED_SHAPE_WRITE=1 cargo test served_shape` and review the diff. That run writes the files
//! and then FAILS on purpose: a run that writes compares nothing, so it must never read as a
//! pass. Run again without the variable for the verdict.
//!
//! The story is data for the tests only: every name, time, size and count in it is made up.
//! Labels are written in the order the bus writes them (contract v5.2 §2) and never more
//! than 8 per entry.

use super::{
    ConsoleRefusals, SpacesAnswer, ask_answer, asks_answer, calls_answer, factory_answer, leakage_answer,
    overview_answer, run_answer, security_answer,
};
use ciborium::Value;
use plasma_core_console::api::ApiError;
use plasma_core_console::asks::{Ask, AskSet};
use plasma_core_console::calls::{OldDoor, OldDoorCaller, Run};
use plasma_core_console::http::Refused;
use plasma_core_console::index::Index;
use plasma_core_console::reels;
use plasma_core_console_verify::EntryView;
use plasma_core_proto::ledger::space::{Body, SpaceCreate, SpaceEntry, Version};
use plasma_core_proto::space::Kind;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// 2026-11-17 19:30:00Z: the story starts here.
const T0: i64 = 1_794_943_800;
/// 2026-11-18 09:00:00Z: the clock every answer is built with.
const NOW: i64 = 1_794_992_400;
const DAY: i64 = 86_400;

const TXN_CELL1: &str = "a1350000000000000000000000000001";
const TXN_CELL2: &str = "a1350000000000000000000000000002";
const TXN_CELL3: &str = "a1350000000000000000000000000003";
const TXN_ASK: &str = "a1350000000000000000000000000000";
const TXN_OTHER: &str = "a1320000000000000000000000000001";
/// In the map, with no send in the ledger: shown as unseen, never dropped.
const TXN_UNSEEN: &str = "a13500000000000000000000000000ff";

// The first 24 hex of invented commit ids, as the bus writes them in `c-`.
const C1A: &str = "c-1a1a1a1a1a1a1a1a1a1a1a1a";
const C1B: &str = "c-1b1b1b1b1b1b1b1b1b1b1b1b";
const C2A: &str = "c-2a2a2a2a2a2a2a2a2a2a2a2a";
const C2B: &str = "c-2b2b2b2b2b2b2b2b2b2b2b2b";
const C3A: &str = "c-3a3a3a3a3a3a3a3a3a3a3a3a";
const C3B: &str = "c-3b3b3b3b3b3b3b3b3b3b3b3b";
const C3C: &str = "c-3c3c3c3c3c3c3c3c3c3c3c3c";

const ASK: &str = "ask-a-135";

/// The story, written message by message and put in time order before it is folded.
#[derive(Default)]
struct Story {
    entries: Vec<EntryView>,
    msgs: u64,
    steps: BTreeMap<String, u64>,
}

impl Story {
    /// A message id that looks like one: 64 hex, different for every message.
    fn msg_id(&mut self) -> String {
        self.msgs += 1;
        let n = self.msgs;
        [
            0x9e37_79b9_7f4a_7c15_u64,
            0xc2b2_ae3d_27d4_eb4f,
            0x1656_67b1_9e37_79f9,
            0x27d4_eb2f_1656_67c5,
        ]
        .iter()
        .map(|k| format!("{:016x}", n.wrapping_mul(*k)))
        .collect()
    }

    fn push(&mut self, ev: &str, at: i64, actor: &str, peer: &str) -> &mut EntryView {
        self.entries.push(EntryView {
            verified: true,
            ev: Some(ev.into()),
            ts: Some(T0 + at),
            actor: Some(actor.into()),
            peer: Some(format!("inbox:{peer}")),
            ..EntryView::default()
        });
        self.entries.last_mut().expect("just pushed")
    }

    /// One accepted send, `at` seconds into the story. Returns the message id.
    fn send(&mut self, at: i64, from: &str, to: &str, txn: &str, blen: u64, labels: &[&str]) -> String {
        assert!(labels.len() <= 8, "a ledger entry holds at most 8 labels");
        assert!(labels.iter().all(|l| l.len() <= 32), "a label is at most 32 bytes");
        let msg = self.msg_id();
        let step = self.steps.entry(txn.to_owned()).or_default();
        *step += 1;
        let step = *step;
        let e = self.push("send", at, from, to);
        e.msg = Some(msg.clone());
        e.txn = Some(txn.into());
        e.step = Some(step);
        e.blen = Some(blen);
        e.outcome = Some("ok".into());
        e.labels = labels.iter().map(|l| (*l).to_owned()).collect();
        msg
    }

    /// The same, held by a freeze rather than delivered.
    fn held(&mut self, at: i64, from: &str, to: &str, txn: &str, blen: u64, labels: &[&str]) -> String {
        let msg = self.send(at, from, to, txn, blen, labels);
        self.entries.last_mut().expect("just pushed").outcome = Some("held".into());
        msg
    }

    /// The thaw's entry for a held message: a `send` with outcome `released` and the same id.
    fn released(&mut self, at: i64, from: &str, to: &str, msg: &str) {
        let e = self.push("send", at, from, to);
        e.msg = Some(msg.into());
        e.outcome = Some("released".into());
    }

    /// The receiver picks the message up `pickup` seconds after `sent`, and acks `ack` after.
    fn seen(&mut self, sent: i64, to: &str, msg: &str, pickup: i64, ack: Option<i64>) {
        self.push("deliver", sent + pickup, to, to).msg = Some(msg.into());
        if let Some(ack) = ack {
            self.push("ack", sent + ack, to, to).msg = Some(msg.into());
        }
    }

    /// The bus's own notice to the sender about `of`: no message id of its own (contract §2).
    fn notice(&mut self, at: i64, sender: &str, about: &str, of: &str) {
        let e = self.push("send", at, "bus", sender);
        e.r#ref = Some(of.into());
        e.outcome = Some("ok".into());
        e.labels = vec!["k-notice".into(), format!("about-{about}")];
    }

    /// A token report: the sender's running total for one ask and model.
    fn usage(&mut self, at: i64, agent: &str, ask: &str, model: &str, totals: [u64; 4]) -> String {
        let [input, output, cache_read, cache_write] = totals;
        let labels = [
            "k-fyi".to_owned(),
            ask.to_owned(),
            "type-usage".to_owned(),
            format!("m-{model}"),
            format!("in-{input}"),
            format!("out-{output}"),
            format!("cr-{cache_read}"),
            format!("cw-{cache_write}"),
        ];
        let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
        self.send(at, agent, "orchestrator", TXN_ASK, 0, &labels)
    }

    /// Put the entries in time order (stable: one message's own entries keep theirs) and
    /// number them as the ledger would.
    fn numbered(mut self) -> Vec<EntryView> {
        self.entries.sort_by_key(|e| e.ts);
        for (i, e) in self.entries.iter_mut().enumerate() {
            e.index = i as u64;
        }
        self.entries
    }

    /// The same, folded.
    fn fold(self) -> Index {
        folded(&self.numbered())
    }
}

/// A whole ledger of these entries, every one verified, folded from its first entry.
fn folded(entries: &[EntryView]) -> Index {
    let mut index = Index::default();
    index.fold(entries, entries.len() as u64, true);
    index
}

/// A-135 in three cells, with every state the page has a word for.
fn story() -> Index {
    told().fold()
}

/// The story's entries, not yet in order.
fn told() -> Story {
    let mut s = Story::default();

    // The week before: one untyped work message, so the trend has a prior week to compare.
    s.send(
        -8 * DAY,
        "kyle",
        "sara",
        TXN_OTHER,
        300,
        &["k-request", "flag-untyped_work_no_ask"],
    );

    // A send from before the hook wrote labels: nothing can be said about it.
    s.send(30, "orchestrator", "sara", TXN_OTHER, 120, &[]);

    // ---- Cell 1: built by kyle, reviewed by rachel. Two rounds, merged and live.
    let m = s.send(
        0,
        "orchestrator",
        "kyle",
        TXN_CELL1,
        640,
        &["k-handoff", ASK, "cell-1", "type-build"],
    );
    s.seen(0, "kyle", &m, 55, Some(140));
    let m = s.send(
        1800,
        "kyle",
        "rachel",
        TXN_CELL1,
        1840,
        &["k-request", ASK, "cell-1", "type-review", C1A, "round-1"],
    );
    s.seen(1800, "rachel", &m, 42, Some(610));
    let m = s.send(
        2700,
        "rachel",
        "kyle",
        TXN_CELL1,
        2210,
        &["k-reply", ASK, "cell-1", "type-changes", C1A, "round-1"],
    );
    s.seen(2700, "kyle", &m, 30, Some(60));
    let m = s.send(
        4500,
        "kyle",
        "rachel",
        TXN_CELL1,
        1512,
        &["k-request", ASK, "cell-1", "type-review", C1B, "round-2"],
    );
    s.seen(4500, "rachel", &m, 120, Some(480));
    let m = s.send(
        5300,
        "rachel",
        "kyle",
        TXN_CELL1,
        380,
        &["k-reply", ASK, "cell-1", "type-approve", C1B, "round-2"],
    );
    s.seen(5300, "kyle", &m, 15, Some(40));
    let m = s.send(
        6600,
        "gina",
        "kyle",
        TXN_CELL1,
        905,
        &["k-reply", ASK, "cell-1", "type-qa_pass", C1B],
    );
    s.seen(6600, "kyle", &m, 20, Some(45));
    let m = s.send(
        6800,
        "kyle",
        "sara",
        TXN_CELL1,
        420,
        &["k-request", ASK, "cell-1", "type-merge_request", C1B],
    );
    s.seen(6800, "sara", &m, 200, Some(260));
    // A work message the bus flagged in warn and let through: counted as untyped leakage too.
    let m = s.send(
        7000,
        "kyle",
        "sara",
        TXN_CELL1,
        150,
        &["k-handoff", ASK, "cell-1", "flag-untyped_work_no_reply_to"],
    );
    s.seen(7000, "sara", &m, 90, Some(120));
    let m = s.send(
        7700,
        "sara",
        "kyle",
        TXN_CELL1,
        310,
        &["k-reply", ASK, "cell-1", "type-merge_result", "res-ok", C1B],
    );
    s.seen(7700, "kyle", &m, 25, Some(50));
    let m = s.send(
        9200,
        "sara",
        "orchestrator",
        TXN_CELL1,
        290,
        &["k-fyi", ASK, "cell-1", "type-apply_result", "res-ok", C1B],
    );
    s.seen(9200, "orchestrator", &m, 10, Some(20));

    // ---- Cell 2: built by kyra. A QA fail, a hold and release, merged, apply failed.
    let m = s.send(
        100,
        "orchestrator",
        "kyra",
        TXN_CELL2,
        655,
        &["k-handoff", ASK, "cell-2", "type-build"],
    );
    s.seen(100, "kyra", &m, 300, Some(1500));
    let m = s.send(
        10_800,
        "kyra",
        "rachel",
        TXN_CELL2,
        2630,
        &["k-request", ASK, "cell-2", "type-review", C2A, "round-1"],
    );
    s.seen(10_800, "rachel", &m, 75, Some(700));
    let m = s.send(
        12_600,
        "rachel",
        "kyra",
        TXN_CELL2,
        402,
        &["k-reply", ASK, "cell-2", "type-approve", C2A, "round-1"],
    );
    s.seen(12_600, "kyra", &m, 35, Some(70));
    let m = s.send(
        13_800,
        "gina",
        "kyra",
        TXN_CELL2,
        1190,
        &["k-reply", ASK, "cell-2", "type-qa_fail", C2A],
    );
    s.seen(13_800, "kyra", &m, 64, Some(130));
    // Flagged in warn: the review request went out with no deadline.
    let m = s.send(
        16_200,
        "kyra",
        "rachel",
        TXN_CELL2,
        1975,
        &[
            "k-request",
            ASK,
            "cell-2",
            "type-review",
            C2B,
            "round-2",
            "flag-untyped_work_no_deadline",
        ],
    );
    s.seen(16_200, "rachel", &m, 50, Some(300));
    let m = s.send(
        16_800,
        "rachel",
        "kyra",
        TXN_CELL2,
        366,
        &["k-reply", ASK, "cell-2", "type-approve", C2B, "round-2"],
    );
    s.seen(16_800, "kyra", &m, 22, Some(48));
    let m = s.send(
        18_000,
        "gina",
        "kyra",
        TXN_CELL2,
        880,
        &["k-reply", ASK, "cell-2", "type-qa_pass", C2B],
    );
    s.seen(18_000, "kyra", &m, 18, Some(41));
    // Held by a freeze, released at the thaw, then picked up and acked.
    let m = s.held(
        18_300,
        "kyra",
        "sara",
        TXN_CELL2,
        433,
        &["k-request", ASK, "cell-2", "type-merge_request", C2B],
    );
    s.released(18_700, "kyra", "sara", &m);
    s.seen(18_300, "sara", &m, 450, Some(500));
    // A result from someone who is not the merge role: a claim. It dates nothing.
    let m = s.send(
        18_900,
        "kyra",
        "orchestrator",
        TXN_CELL2,
        210,
        &["k-fyi", ASK, "cell-2", "type-merge_result", "res-ok", C2B],
    );
    s.seen(18_900, "orchestrator", &m, 12, Some(30));
    let m = s.send(
        19_600,
        "sara",
        "kyra",
        TXN_CELL2,
        305,
        &["k-reply", ASK, "cell-2", "type-merge_result", "res-ok", C2B],
    );
    s.seen(19_600, "kyra", &m, 28, Some(52));
    // The apply failed: `res-fail` is not live.
    let m = s.send(
        20_800,
        "sara",
        "orchestrator",
        TXN_CELL2,
        512,
        &["k-fyi", ASK, "cell-2", "type-apply_result", "res-fail", C2B],
    );
    s.seen(20_800, "orchestrator", &m, 9, Some(25));

    // ---- Cell 3: built by quinn, reviewed by mallory. Merged, not applied, three stuck.
    let m = s.send(
        200,
        "orchestrator",
        "quinn",
        TXN_CELL3,
        610,
        &["k-handoff", ASK, "cell-3", "type-build"],
    );
    s.seen(200, "quinn", &m, 60, Some(90));
    let m = s.send(
        21_800,
        "quinn",
        "mallory",
        TXN_CELL3,
        3120,
        &["k-request", ASK, "cell-3", "type-review", C3A, "round-1"],
    );
    s.seen(21_800, "mallory", &m, 33, Some(900));
    let m = s.send(
        23_300,
        "mallory",
        "quinn",
        TXN_CELL3,
        2480,
        &["k-reply", ASK, "cell-3", "type-changes", C3A, "round-1"],
    );
    s.seen(23_300, "quinn", &m, 14, Some(36));
    // Picked up and never acked: the bus told the sender so when the ack window closed.
    let m = s.send(
        24_800,
        "quinn",
        "mallory",
        TXN_CELL3,
        1730,
        &["k-request", ASK, "cell-3", "type-review", C3B, "round-2"],
    );
    s.seen(24_800, "mallory", &m, 100, None);
    s.notice(26_600, "quinn", "read_unacked", &m);
    let m = s.send(
        26_800,
        "mallory",
        "quinn",
        TXN_CELL3,
        344,
        &["k-reply", ASK, "cell-3", "type-approve", C3B, "round-2"],
    );
    s.seen(26_800, "quinn", &m, 16, Some(39));
    let m = s.send(
        27_800,
        "gina",
        "quinn",
        TXN_CELL3,
        760,
        &["k-reply", ASK, "cell-3", "type-qa_pass", C3B],
    );
    s.seen(27_800, "quinn", &m, 21, Some(47));
    // Never picked up: the bus's stuck notice.
    let m = s.send(
        28_300,
        "quinn",
        "sara",
        TXN_CELL3,
        398,
        &["k-request", ASK, "cell-3", "type-merge_request", C3B],
    );
    s.notice(30_100, "quinn", "stuck", &m);
    let m = s.send(
        31_000,
        "sara",
        "quinn",
        TXN_CELL3,
        322,
        &["k-reply", ASK, "cell-3", "type-merge_result", "res-ok", C3B],
    );
    s.seen(31_000, "quinn", &m, 40, Some(75));
    // Picked up, no ack, no notice yet, and the 30 minute window is long past: ack overdue.
    let m = s.send(
        44_000,
        "quinn",
        "rachel",
        TXN_CELL3,
        1405,
        &["k-request", ASK, "cell-3", "type-review", C3C, "round-3"],
    );
    s.seen(44_000, "rachel", &m, 20, None);
    // Sent 18 minutes before the clock: still inside the window, so not stuck.
    s.send(
        47_520,
        "quinn",
        "gina",
        TXN_CELL3,
        520,
        &["k-request", ASK, "cell-3", "type-build", C3C],
    );

    // ---- No cell: a ruling, and a note that died in its inbox.
    let m = s.send(
        32_000,
        "orchestrator",
        "quinn",
        TXN_ASK,
        270,
        &["k-fyi", ASK, "type-ruling"],
    );
    s.seen(32_000, "quinn", &m, 11, Some(29));
    let m = s.send(33_000, "mallory", "kyra", TXN_ASK, 190, &["k-fyi", ASK]);
    s.push("dead", 36_600, "kyra", "kyra").msg = Some(m);

    // ---- Another ask on the same ledger: none of it may show under A-135.
    let m = s.send(
        8000,
        "quinn",
        "rachel",
        TXN_OTHER,
        990,
        &["k-request", "ask-a-132", "type-review", "round-1"],
    );
    s.seen(8000, "rachel", &m, 44, Some(380));
    let m = s.send(
        9000,
        "rachel",
        "quinn",
        TXN_OTHER,
        280,
        &["k-reply", "ask-a-132", "type-approve", "round-1"],
    );
    s.seen(9000, "quinn", &m, 19, Some(33));
    s.usage(9100, "quinn", "ask-a-132", "fable-5-2", [41_000, 6200, 310_000, 22_000]);

    // ---- Token reports. Each is a running total: the later one replaces the earlier.
    s.usage(3000, "kyle", ASK, "fable-5-2", [120_000, 18_000, 900_000, 64_000]);
    s.usage(9300, "kyle", ASK, "fable-5-2", [412_500, 61_240, 3_180_000, 201_000]);
    s.usage(17_000, "rachel", ASK, "opus-5-5", [233_100, 28_450, 1_420_000, 96_300]);
    s.usage(20_900, "kyra", ASK, "fable-5-2", [388_000, 54_900, 2_750_000, 187_400]);
    s.usage(20_950, "sara", ASK, "opus-5-5", [52_300, 7100, 318_000, 24_600]);
    s.usage(27_000, "mallory", ASK, "opus-5-5", [146_800, 19_300, 870_000, 58_200]);
    s.usage(27_900, "gina", ASK, "opus-5-5", [98_400, 12_650, 540_000, 37_900]);
    s.usage(31_500, "quinn", ASK, "fable-5-2", [305_700, 47_820, 2_260_000, 149_500]);
    s.usage(46_000, "quinn", ASK, "opus-5-5", [64_200, 8930, 402_000, 31_100]);
    // A report that lost its last total to a flag: left out and counted, never read short.
    s.send(
        28_000,
        "gina",
        "orchestrator",
        TXN_ASK,
        0,
        &[
            "k-fyi",
            ASK,
            "type-usage",
            "m-opus-5-5",
            "in-99000",
            "out-12700",
            "cr-541000",
            "flag-bad_ref",
        ],
    );

    // ---- Leakage: work that went round the typed path.
    s.send(
        34_000,
        "orchestrator",
        "quinn",
        TXN_ASK,
        0,
        &["k-fyi", "type-break_glass", "how-tmux"],
    );
    s.send(
        36_500,
        "orchestrator",
        "kyra",
        TXN_ASK,
        0,
        &["k-fyi", "type-break_glass", "how-other"],
    );
    s.send(
        35_000,
        "quinn",
        "quinn",
        TXN_ASK,
        0,
        &["k-fyi", "type-bypass", "how-memory", "n-3"],
    );
    s.send(
        37_000,
        "mallory",
        "mallory",
        TXN_ASK,
        0,
        &["k-fyi", "type-bypass", "how-council", "n-1"],
    );
    // An off-bus report with no count: unreadable, never guessed.
    s.send(
        38_000,
        "rachel",
        "rachel",
        TXN_ASK,
        0,
        &["k-fyi", "type-bypass", "how-memory"],
    );
    let m = s.send(
        39_000,
        "mallory",
        "quinn",
        TXN_OTHER,
        815,
        &["k-request", "flag-untyped_work_no_ask", "flag-untyped_work_no_deadline"],
    );
    s.seen(39_000, "quinn", &m, 70, Some(160));
    // A refusal, latched: one entry standing for three.
    let e = s.push("deny", 41_000, "mallory", "sara");
    e.outcome = Some("not_a_valid_sender".into());
    e.count = Some(3);
    // Warn mode's per-minute summaries: mail that WAS delivered and only flagged. Never a refusal.
    let e = s.push("deny_summary", 41_060, "unauthenticated", "");
    e.outcome = Some("would_deny".into());
    e.peer = None;
    e.count = Some(4);
    let e = s.push("deny_summary", 41_120, "unauthenticated", "");
    e.outcome = Some("would_hold".into());
    e.peer = None;
    e.count = Some(2);

    s
}

/// The ask list and map as a configured source would give them.
fn listed() -> AskSet {
    let ask = |id: &str, title: &str, status: &str, owner: &str, open: bool| Ask {
        id: id.into(),
        title: title.into(),
        status: status.into(),
        owner: owner.into(),
        open,
    };
    let to = |ids: &[&str]| ids.iter().map(|i| (*i).to_owned()).collect::<Vec<_>>();
    AskSet {
        asks: vec![
            ask("A-132", "Console consolidation", "review", "quinn", true),
            ask("A-135", "Hook chain and measurement", "building", "kyle, quinn", true),
            ask("A-120", "Memory S1", "done", "kyra", false),
        ],
        txns: BTreeMap::from([
            (TXN_CELL1.to_owned(), to(&["A-135"])),
            (TXN_CELL2.to_owned(), to(&["A-135"])),
            (TXN_CELL3.to_owned(), to(&["A-135"])),
            (TXN_ASK.to_owned(), to(&["A-132", "A-135"])),
            (TXN_OTHER.to_owned(), to(&["A-132"])),
            (TXN_UNSEEN.to_owned(), to(&["A-135"])),
        ]),
        skipped_asks: 1,
        skipped_txns: 2,
    }
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../web/test/fixtures/served")
        .join(name)
}

/// What the route would serve for `v`, as a JSON value: the same serializer, no file.
fn served(v: &impl Serialize) -> serde_json::Value {
    let bytes = serde_json::to_string(v).expect("the answer serializes");
    serde_json::from_str(&bytes).expect("and reads back")
}

/// True when this run rewrites the fixture files instead of comparing with them.
fn writing() -> bool {
    std::env::var_os("SERVED_SHAPE_WRITE").is_some()
}

/// Compare the answer with its file, or write the file when `SERVED_SHAPE_WRITE` is set.
fn golden(name: &str, v: &impl Serialize) {
    if let Some(why) = differs(name, v) {
        panic!("{why}");
    }
}

/// What `golden` would refuse `name` for, or nothing when the file is what this build serves.
/// A test of several files collects these, so one run names every file that differs.
fn differs(name: &str, v: &impl Serialize) -> Option<String> {
    let text = serde_json::to_string_pretty(v).expect("the answer serializes") + "\n";
    let path = fixture(name);
    if writing() {
        std::fs::write(&path, &text).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        return None;
    }
    let have = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    (have != text).then(|| {
        format!(
            "{name} is not what this build serves. If the change is meant, rewrite it with \
             SERVED_SHAPE_WRITE=1 cargo test served_shape and review the diff.\n--- file\n{have}\n--- served\n{text}"
        )
    })
}

fn ask(index: &Index, set: &AskSet, id: &str, refresh_error: Option<ApiError>) -> serde_json::Value {
    served(&ask_answer(index, set, id, NOW, refresh_error).expect("the ask is known"))
}

#[test]
fn the_fixture_files_are_what_the_routes_serve() {
    let index = story();
    let none = AskSet::default();
    // The shadow console has no ask source: A-135 is known from message labels alone.
    golden(
        "ask-a135.json",
        &ask_answer(&index, &none, "A-135", NOW, None).expect("labelled"),
    );
    golden("asks.json", &asks_answer(&index, AskSet::default(), "none", None));
    golden("leakage.json", &leakage_answer(&index, NOW, None));
    // With a list and a map configured: the trail, the edges and who is waited on.
    golden(
        "ask-a135-listed.json",
        &ask_answer(&index, &listed(), "A-135", NOW, None).expect("listed"),
    );
    golden("asks-listed.json", &asks_answer(&index, listed(), "configmap", None));
    // The ledger could not be read on this request: the answer is the index as it stood.
    let stale = Some(ApiError::new("bus_unreachable", "ledger: the bus did not answer"));
    golden(
        "ask-a135-stale.json",
        &ask_answer(&index, &none, "A-135", NOW, stale).expect("labelled"),
    );
    // An ask nobody wrote to: a refusal, and the page says so.
    let unknown = ask_answer(&index, &none, "A-999", NOW, None).err().expect("not found");
    golden("ask-unknown.json", &unknown);
    // Before the bus wrote any label: nothing measured, and that is not zero.
    let empty = Index::default();
    golden(
        "ask-a135-unmeasured.json",
        &ask_answer(&empty, &listed(), "A-135", NOW, None).expect("listed"),
    );
    // A run that wrote the files compared nothing, so it is not allowed to pass.
    assert!(
        !writing(),
        "the fixture files were rewritten, nothing was compared: review the diff, then run \
         again without SERVED_SHAPE_WRITE"
    );
}

// ---- The other screens of the page (A-258 T14) -------------------------------------------------
//
// The whole-page test draws every screen, and each needs an answer in the shape this build
// serves. The A-135 story has no service call and no space, so a few of each are put after it.

const RECALL: &str = "memory/homelab/recall";
const REMEMBER: &str = "memory/homelab/remember";
/// The invented space and its one memory, and the two versions of that memory.
const SPACE: [u8; 32] = [0x51; 32];
const MEMORY: [u8; 32] = [0x52; 32];
const V1: [u8; 32] = [0x53; 32];
const V2: [u8; 32] = [0x54; 32];

/// One service call, `at` seconds into the story. A call has no recipient: its peer is a path.
fn call(at: i64, caller: &str, path: &str, outcome: &str, labels: &[&str]) -> EntryView {
    EntryView {
        verified: true,
        ev: Some("call".into()),
        ts: Some(T0 + at),
        actor: Some(caller.into()),
        peer: Some(path.into()),
        outcome: Some(outcome.into()),
        labels: labels.iter().map(|l| (*l).to_owned()).collect(),
        ..EntryView::default()
    }
}

/// One half of a write that is announced first and finished after (`phase` says which).
fn write(at: i64, caller: &str, request: &str, phase: &str, outcome: &str) -> EntryView {
    let mut e = call(
        at,
        caller,
        REMEMBER,
        outcome,
        &["class-write", phase, "rule-team-write"],
    );
    e.r#ref = Some(request.into());
    e
}

/// A space entry as the verifier shows one: kind, time, actor, outcome and labels beside the
/// body. `i` is its place in the ledger.
fn space_entry(i: u64, at: i64, actor: &str, body: Body) -> EntryView {
    let e = SpaceEntry {
        i,
        prev: [0; 32],
        ts: T0 + at,
        actor: actor.into(),
        outcome: "ok".into(),
        labels: vec!["signed".into()],
        body,
    };
    EntryView {
        index: i,
        verified: true,
        ev: Some(e.kind().as_str().to_string()),
        ts: Some(e.ts),
        actor: Some(e.actor.clone()),
        outcome: Some(e.outcome.clone()),
        labels: e.labels.clone(),
        space: Some(Box::new(e)),
        ..EntryView::default()
    }
}

/// The creation record of the invented space: a team space of two parties, not sealed.
fn created() -> Body {
    let t = |s: &str| Value::Text(s.into());
    let grant =
        |who: &str, rights: &[&str]| Value::Array(vec![t(who), Value::Array(rights.iter().map(|r| t(r)).collect())]);
    let record = Value::Map(vec![
        (t("v"), Value::Integer(0.into())),
        (t("class"), t("team")),
        (t("name"), t("served-shape")),
        (
            t("parties"),
            Value::Array(vec![grant("sara", &["read", "write"]), grant("kyle", &["read"])]),
        ),
        (t("sealed"), Value::Bool(false)),
        (t("retention"), t("standard")),
        (t("notice"), t("parties")),
    ]);
    Body::SpaceCreate(SpaceCreate {
        space: SPACE,
        record,
        entry: None,
    })
}

/// One version of the invented memory, put on top of `prev`.
fn put(version: [u8; 32], prev: Option<[u8; 32]>) -> Body {
    Body::Version(Version {
        space: SPACE,
        mid: Some(MEMORY),
        seq: 0,
        version,
        prev,
        op: Kind::Put,
        blen: Some(5),
        class: "team".into(),
        salt: None,
        answers: None,
        restores: None,
    })
}

/// The A-135 story, then service calls of every outcome the Calls screen has a word for and a
/// space with one memory in two versions. The added entries are the newest of the ledger.
fn wide() -> Index {
    let mut entries = told().numbered();
    let calls = [
        call(
            42_000,
            "kyle",
            RECALL,
            "ok",
            &["class-read", "st-200", "rule-team-read"],
        ),
        call(
            42_060,
            "kyle",
            RECALL,
            "ok",
            &["class-read", "st-200", "rule-team-read"],
        ),
        write(42_120, "rachel", "aa", "ph-intent", "pending"),
        write(42_125, "rachel", "aa", "ph-done", "ok"),
        call(
            42_180,
            "quinn",
            RECALL,
            "acl_denied",
            &["class-read", "rule-deny-other-teams"],
        ),
        call(42_240, "sara", RECALL, "svc_timeout", &["class-read", "rule-team-read"]),
        call(
            42_300,
            "sara",
            RECALL,
            "ok",
            &["class-read", "st-200", "rule-team-read"],
        ),
    ];
    for mut e in calls {
        e.index = entries.len() as u64;
        entries.push(e);
    }
    let i = entries.len() as u64;
    entries.push(space_entry(i, 43_000, "sara", created()));
    entries.push(space_entry(i + 1, 43_060, "sara", put(V1, None)));
    entries.push(space_entry(i + 2, 43_120, "sara", put(V2, Some(V1))));
    folded(&entries)
}

/// Every caller the parallel run expects to move, as a roster file would list them.
fn expected() -> Vec<String> {
    ["kyle", "quinn", "rachel", "sara"]
        .iter()
        .map(|n| (*n).to_owned())
        .collect()
}

/// The answers the other screens of the page are drawn from (A-258 T14): Overview, Security,
/// Calls, Parallel run, Spaces with its space page and one memory's history, and Reels.
/// `web/test/a258-page.mjs` draws the whole page from these files and wants rows in each table.
#[test]
fn the_screen_fixtures_are_what_the_routes_serve() {
    let index = wide();
    let names = expected();

    let mut wrong = Vec::new();
    let overview = overview_answer(&index, NOW, Some(names.as_slice()), false, None);
    wrong.extend(differs("overview.json", &overview));

    // This console itself refused two requests and saw no change of the ledger behind it.
    let own = ConsoleRefusals {
        http: Refused {
            bad_requests: 2,
            faults: 0,
        },
        ledger_changes: 0,
    };
    wrong.extend(differs("security.json", &security_answer(&index, NOW, own, None)));

    wrong.extend(differs("calls.json", &calls_answer(&index, NOW, "reader", None)));

    // The old door's own count: one caller still uses it, the rest were not seen there.
    let old = OldDoor {
        as_of: NOW - 600,
        window_s: DAY,
        callers: vec![
            OldDoorCaller {
                caller: "quinn".into(),
                unit: None,
                calls: 3,
                last: Some(NOW - 3_600),
            },
            OldDoorCaller {
                caller: "nightly-job".into(),
                unit: None,
                calls: 1,
                last: Some(NOW - 7_200),
            },
        ],
        calls_total: Some(4),
        ..OldDoor::default()
    };
    let run = Run {
        now: NOW,
        window_s: DAY,
        expected: Some(names.as_slice()),
        unread_lines: 0,
        old: Some(&old),
        ledger_behind: false,
    };
    let answer = run_answer(&index, &run, "the story's list".into(), None, None);
    wrong.extend(differs("parallel-run.json", &answer));

    let (space, memory) = (hex::encode(SPACE), hex::encode(MEMORY));
    let spaces = index.spaces();
    let list = SpacesAnswer {
        answer: spaces.list(index.state()),
        refresh_error: None,
    };
    wrong.extend(differs("spaces.json", &list));
    let page = SpacesAnswer {
        answer: spaces
            .page(Some(space.as_str()), index.state())
            .expect("the space is known"),
        refresh_error: None,
    };
    wrong.extend(differs("space.json", &page));
    let history = SpacesAnswer {
        answer: spaces
            .history(Some(space.as_str()), Some(memory.as_str()), index.state())
            .expect("the memory is known"),
        refresh_error: None,
    };
    wrong.extend(differs("space-history.json", &history));

    // The Reels screen reads its records from a file, not from the ledger: the example file of
    // this repo, asked for with no filter, as the page asks when its window is "all".
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fixtures/reels.example.json");
    let records = reels::load_fixture(&example).expect("the example file is read");
    let all = reels::Filter::parse(None, None, None, None).expect("no filter is a filter");
    let reel = reels::build("fixture", records, &all).expect("the example file is in order");
    wrong.extend(differs("reels.json", &reel));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // A run that wrote the files compared nothing, so it is not allowed to pass.
    assert!(
        !writing(),
        "the fixture files were rewritten, nothing was compared: review the diff, then run \
         again without SERVED_SHAPE_WRITE"
    );
}

/// The Factory screen's answer for the same story (A-258 T14). `web/test/a258-page.mjs` draws the
/// whole page from this file: the story names agents, so every day table must have its rows.
#[test]
fn the_factory_fixture_is_what_the_route_serves() {
    let index = story();
    let answer = factory_answer(&index, NOW, None);
    assert!(
        !answer.factory.factory.agents.is_empty() && answer.factory.doubts.is_empty(),
        "the story must name an agent and leave no doubt, or the page test draws no table"
    );
    golden("factory.json", &answer);
    assert!(
        !writing(),
        "the fixture file was rewritten, nothing was compared: review the diff, then run again \
         without SERVED_SHAPE_WRITE"
    );
}

#[test]
fn the_story_is_a135_cell_by_cell() {
    let v = ask(&story(), &AskSet::default(), "A-135", None);
    let m = &v["measure"];
    let cells: Vec<&serde_json::Value> = m["cells"].as_array().expect("cells").iter().collect();
    let names: Vec<_> = cells.iter().map(|c| c["cell"].as_str()).collect();
    assert_eq!(
        names,
        [Some("1"), Some("2"), Some("3"), None],
        "in number order, no cell last"
    );
    let n = |c: &serde_json::Value, path: &[&str]| path.iter().fold(c, |v, k| &v[*k]).as_u64();
    let count = |what: &[&str]| cells.iter().map(|c| n(c, what)).collect::<Vec<_>>();
    // Delivered messages. Cell 2's held one is counted apart, released or not.
    assert_eq!(count(&["messages"]), [Some(10), Some(10), Some(10), Some(2)]);
    assert_eq!(n(&m["total"], &["messages"]), Some(32));
    assert_eq!(count(&["held"]), [Some(0), Some(1), Some(0), Some(0)]);
    assert_eq!(count(&["flagged"]), [Some(1), Some(1), Some(0), Some(0)]);
    assert_eq!(count(&["rounds"]), [Some(2), Some(2), Some(3), None]);
    // Merged in every cell; live only where the merge role said `res-ok`.
    assert_eq!(count(&["merged", "count"]), [Some(1), Some(1), Some(1), Some(0)]);
    assert_eq!(count(&["live", "count"]), [Some(1), Some(0), Some(0), Some(0)]);
    assert_eq!(m["results_claimed"], 1, "the builder's own merge result is a claim");
    // Who is stuck, oldest first, each with the record's own word.
    let stuck: Vec<_> = m["stuck"]
        .as_array()
        .expect("stuck")
        .iter()
        .map(|s| {
            (
                s["why"].as_str().unwrap_or(""),
                s["cell"].as_str(),
                s["rcp"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        stuck,
        [
            ("read_unacked", Some("3"), "mallory"),
            ("stuck", Some("3"), "sara"),
            ("dead", None, "kyra"),
            ("ack_overdue", Some("3"), "rachel"),
        ]
    );
    // Tokens: one source per agent and model, the later report of each.
    let t = &m["tokens"];
    assert_eq!(t["sources"], 8);
    assert_eq!(
        t["input"],
        412_500 + 233_100 + 388_000 + 52_300 + 146_800 + 98_400 + 305_700 + 64_200
    );
    assert_eq!(t["by_agent"][0]["agent"], "kyle", "the largest first");
    assert_eq!(v["measure_left_out"], 1, "the report that lost a label");
    assert_eq!(v["listed"], false);
    assert_eq!(v["index"]["behind"], 0);
}

#[test]
fn the_list_and_leakage_fixtures_say_what_the_story_did() {
    let index = story();
    let asks = served(&asks_answer(&index, AskSet::default(), "none", None));
    assert_eq!(asks["source"], "none");
    let ids: Vec<_> = asks["asks"]
        .as_array()
        .expect("asks")
        .iter()
        .map(|a| a["id"].as_str())
        .collect();
    assert_eq!(
        ids,
        [Some("A-135"), Some("A-132")],
        "from labels alone, newest id first"
    );
    let leak = served(&leakage_answer(&index, NOW, None));
    assert_eq!(leak["break_glass"], 2);
    assert_eq!(leak["direct_calls"], 4);
    assert_eq!(leak["total"]["direct_unreadable"], 1);
    assert_eq!(leak["total"]["untyped"], 4);
    assert_eq!(
        (&leak["last7"], &leak["prior7"]),
        (&serde_json::json!(3), &serde_json::json!(1))
    );
    assert_eq!(leak["refusals_total"], 3, "warn summaries are not refusals");
    assert_eq!(leak["would_refuse_total"], 6);
    assert_eq!(leak["days"].as_array().map(Vec::len), Some(3));
}
