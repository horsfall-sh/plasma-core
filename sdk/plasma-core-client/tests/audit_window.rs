// SPDX-License-Identifier: AGPL-3.0-only

//! A-283 (§7.1): an `audit_readers` identity lists the messages sent in a time window, metadata
//! only, and one that is not a reader is refused with no rows. The read is on the ledger before
//! the rows come back.

mod rig;

use plasma_core_client::signer::{Error, SendOpts};
use plasma_core_proto::Kind;
use plasma_core_store::{LedgerStore, block_on};
use rig::*;

const FAR: u64 = 4_000_000_000;

fn world_with_reader(tag: &str) -> World {
    let w = world3(tag);
    {
        let mut bus = w.link.bus.borrow_mut();
        bus.cfg.auditors = vec!["carol".into()];
        bus.cfg.audit_readers = vec!["carol".into()];
    }
    w
}

fn code(e: &Error) -> String {
    e.code().to_string()
}

fn count(w: &World, needle: &[u8]) -> usize {
    let n = ledger_len(w);
    let all = block_on(w.link.bus.borrow().ledger.range(0, n)).unwrap();
    all.iter()
        .filter(|e| e.2.windows(needle.len()).any(|x| x == needle))
        .count()
}

#[test]
fn a_reader_lists_metadata_oldest_first_and_the_read_is_ledgered() {
    let w = world_with_reader("audit-window-ok");
    let mut alice = signer(&w, "alice", 1);
    let a = alice
        .send("bob", Kind::Fyi, b"first body", SendOpts::default())
        .unwrap()
        .msg_id;
    let b = alice
        .send("bob", Kind::Fyi, b"second body", SendOpts::default())
        .unwrap()
        .msg_id;
    let mut carol = signer(&w, "carol", 3);
    let got = carol.audit_window(0, FAR, 50, "incident 7").unwrap();
    assert!(!got.truncated);
    let ids: Vec<_> = got.rows.iter().map(|r| r.id).collect();
    assert_eq!(ids, [a, b], "oldest first");
    assert_eq!(got.rows[0].from, "alice");
    assert_eq!(got.rows[0].to, "inbox:bob");
    assert_eq!(got.rows[0].kind, "fyi");
    assert!(got.rows[0].size > 0);
    assert!(got.rows[0].ts <= got.rows[1].ts);
    assert_eq!(count(&w, b"audit-window"), 1, "one audit-window entry for the one read");
}

#[test]
fn max_cuts_the_list_and_says_so() {
    let w = world_with_reader("audit-window-cap");
    let mut alice = signer(&w, "alice", 1);
    for i in 0..3u8 {
        alice.send("bob", Kind::Fyi, &[i], SendOpts::default()).unwrap();
    }
    let mut carol = signer(&w, "carol", 3);
    let got = carol.audit_window(0, FAR, 2, "incident 7").unwrap();
    assert_eq!(got.rows.len(), 2);
    assert!(got.truncated);
}

#[test]
fn a_window_in_the_past_is_empty() {
    let w = world_with_reader("audit-window-empty");
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"x", SendOpts::default()).unwrap();
    let mut carol = signer(&w, "carol", 3);
    let got = carol.audit_window(0, 1, 10, "incident 7").unwrap();
    assert!(got.rows.is_empty());
    assert!(!got.truncated);
}

#[test]
fn a_non_reader_is_refused_acl_denied_and_nothing_is_ledgered() {
    let w = world_with_reader("audit-window-denied");
    let mut alice = signer(&w, "alice", 1);
    alice.send("bob", Kind::Fyi, b"x", SendOpts::default()).unwrap();
    let e = alice.audit_window(0, FAR, 10, "curious").unwrap_err();
    assert_eq!(code(&e), "acl_denied", "alice: {e}");
    let mut bob = signer(&w, "bob", 2);
    let e = bob.audit_window(0, FAR, 10, "curious").unwrap_err();
    assert_eq!(code(&e), "acl_denied", "bob: {e}");
    assert_eq!(
        count(&w, b"audit-window"),
        0,
        "a refused read left an audit-window entry"
    );
}

#[test]
fn a_blank_reason_or_a_bad_window_sends_nothing() {
    let w = world_with_reader("audit-window-args");
    let mut carol = signer(&w, "carol", 3);
    let n = ledger_len(&w);
    for (since, until, max, reason) in [(0, FAR, 10, "  "), (0, FAR, 0, "x"), (9, 3, 10, "x")] {
        let e = carol.audit_window(since, until, max, reason).unwrap_err();
        assert_eq!(code(&e), "state");
    }
    assert_eq!(ledger_len(&w), n, "nothing was sent");
}
