// SPDX-License-Identifier: AGPL-3.0-only

//! The journal's ordered writes across a "crash" (reopen) (client-api §4.1, protocol §8.7,
//! acceptance A4.1 / A4.1b / A4.2 at the journal level): a reservation survives and blocks
//! re-signing, pending bytes are what a restart resends, a burned reservation is reported for
//! abandonment, `done` before the ack survives, duplicates by `msg_id` are never new twice.

use std::path::PathBuf;
use plasma_core_client::journal::{Error, InboxItem, InboxRow, Journal, Outbound, OutboxRow, Seen};
use plasma_core_core::testkit;
use plasma_core_proto::Message;
use plasma_core_proto::message::msg_id;

fn path(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("plasma-core-journal-test-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join(format!("{tag}.sqlite"));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(d.join(format!("{tag}.sqlite{suffix}")));
    }
    p
}

const TXN: [u8; 16] = [0x11; 16];
const T0: i64 = 1_800_000_000;

#[test]
fn opens_in_wal_with_full_sync_and_a_schema_version() {
    let p = path("open");
    let j = Journal::open(&p).unwrap();
    assert_eq!(j.journal_mode().unwrap().to_lowercase(), "wal");
    assert_eq!(j.meta("schema_version").unwrap(), Some(b"1".to_vec()));
    drop(j);
    // a newer on-disk schema is refused rather than misread
    let mut j = Journal::open(&p).unwrap();
    j.set_meta("schema_version", b"99").unwrap();
    drop(j);
    assert!(matches!(Journal::open(&p), Err(Error::SchemaVersion(_))));
}

#[test]
fn reservation_survives_a_crash_and_blocks_a_second_signature() {
    let p = path("reserve");
    let mut j = Journal::open(&p).unwrap();
    j.open_txn(&TXN, &["alice", "bob"], Some("review"), T0).unwrap();
    j.reserve(&TXN, 3, T0).unwrap();
    assert_eq!(j.txn(&TXN).unwrap().unwrap().my_hwm, 3);
    // at or below the high-water mark: refused, in this process too
    assert!(matches!(
        j.reserve(&TXN, 3, T0),
        Err(Error::ResignRefused { step: 3, .. })
    ));
    assert!(matches!(
        j.reserve(&TXN, 2, T0),
        Err(Error::ResignRefused { step: 2, .. })
    ));
    // "crash" between the reservation and the signature
    drop(j);
    let mut j = Journal::open(&p).unwrap();
    assert_eq!(j.txn(&TXN).unwrap().unwrap().my_hwm, 3, "the mark is durable");
    // the restarted process may not sign for the reserved step: the reservation is burned
    let err = j
        .persist_outbox(
            &TXN,
            3,
            &Outbound {
                msg_id: [0xaa; 32],
                seq: 1,
                envelope: b"envelope",
                body: None,
            },
            T0 + 1,
        )
        .unwrap_err();
    assert!(matches!(err, Error::ResignRefused { step: 3, .. }), "{err}");
    assert_eq!(j.burned().unwrap(), vec![(TXN, 3)]);
    // and never for any step at or below it; a higher step is fine until the txn is abandoned
    assert!(matches!(j.reserve(&TXN, 3, T0), Err(Error::ResignRefused { .. })));
    j.abandon_txn(&TXN, T0 + 2).unwrap();
    assert!(matches!(
        j.reserve(&TXN, 4, T0),
        Err(Error::ResignRefused { step: 4, .. })
    ));
    assert!(j.txn(&TXN).unwrap().unwrap().abandoned);
    // a never-reserved step cannot be persisted either
    assert!(matches!(
        j.persist_outbox(
            &[0x22; 16],
            1,
            &Outbound {
                msg_id: [0xab; 32],
                seq: 1,
                envelope: b"x",
                body: None
            },
            T0
        ),
        Err(Error::NotReserved { .. })
    ));
}

#[test]
fn pending_bytes_are_what_a_restart_resends() {
    let p = path("pending");
    let mut j = Journal::open(&p).unwrap();
    j.reserve(&TXN, 1, T0).unwrap();
    j.persist_outbox(
        &TXN,
        1,
        &Outbound {
            msg_id: [0xaa; 32],
            seq: 1,
            envelope: b"exact envelope bytes",
            body: Some(b"body"),
        },
        T0,
    )
    .unwrap();
    assert!(!j.all_acked().unwrap());
    // "crash" between the commit and the HTTP request
    drop(j);
    let mut j = Journal::open(&p).unwrap();
    let pending = j.pending_outbox().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].envelope.as_deref(), Some(b"exact envelope bytes".as_slice()));
    assert_eq!(pending[0].body.as_deref(), Some(b"body".as_slice()));
    assert_eq!((pending[0].step, pending[0].seq), (1, Some(1)));
    assert!(
        j.burned().unwrap().is_empty(),
        "a pending row is not a burned reservation"
    );
    // the bus's receipt closes it; nothing is pending afterwards
    j.mark_acked_by_bus(&[0xaa; 32], b"receipt", 7, T0 + 1).unwrap();
    assert!(j.pending_outbox().unwrap().is_empty());
    assert!(j.all_acked().unwrap());
    // the bus never lowers our own counters (§8.7 rule 2); last_step only moves forward
    j.observe_head(&TXN, 5, &[1; 32], T0 + 2).unwrap();
    j.observe_head(&TXN, 2, &[2; 32], T0 + 3).unwrap();
    let t = j.txn(&TXN).unwrap().unwrap();
    assert_eq!(
        (t.last_step, t.last_step_hash, t.my_hwm, t.my_last_seq),
        (5, Some([1; 32]), 1, 1)
    );
}

#[test]
fn done_before_the_ack_survives_and_duplicates_are_never_new() {
    let p = path("inbox");
    let mut j = Journal::open(&p).unwrap();
    let item = |channel: &'static str, delivery: u64| InboxItem {
        channel,
        msg_id: [0x99; 32],
        txn: Some(TXN),
        step: Some(2),
        sender: "alice",
        kind: "request",
        delivery,
        lease_until: T0 + 1800,
        envelope: b"env",
        body_plain: Some(b"hello"),
        index: Some(4),
        proof: None,
    };
    assert_eq!(j.record_inbox(&item("inbox", 1), T0).unwrap(), Seen::New);
    // the same message redelivered on the same channel (lease expired): not new
    assert_eq!(j.record_inbox(&item("inbox", 2), T0 + 1).unwrap(), Seen::Duplicate);
    // and on another channel (a subscription copy): not new, but it will be acked on its own
    assert_eq!(
        j.record_inbox(&item("sub:00000000000000000000000000000000", 1), T0 + 2)
            .unwrap(),
        Seen::Duplicate
    );
    assert_eq!(j.open_items().unwrap().len(), 1);
    j.mark_done(&[0x99; 32], T0 + 3).unwrap();
    // "crash" before the ack reaches the bus
    drop(j);
    let mut j = Journal::open(&p).unwrap();
    let acks = j.pending_acks().unwrap();
    assert_eq!(acks.len(), 2, "one ack per channel copy");
    let mut channels: Vec<&str> = acks.iter().map(|a| a.channel.as_str()).collect();
    channels.sort();
    assert_eq!(channels, vec!["inbox", "sub:00000000000000000000000000000000"]);
    assert_eq!(
        acks.iter().find(|a| a.channel == "inbox").unwrap().delivery,
        2,
        "the ack names the latest delivery"
    );
    j.mark_ack("inbox", &[0x99; 32], "ok").unwrap();
    j.mark_ack("sub:00000000000000000000000000000000", &[0x99; 32], "store_unavailable")
        .unwrap();
    assert_eq!(
        j.pending_acks().unwrap().len(),
        1,
        "a transient error keeps the ack pending"
    );
    j.mark_ack("sub:00000000000000000000000000000000", &[0x99; 32], "unknown_msg")
        .unwrap();
    assert!(j.pending_acks().unwrap().is_empty());
    assert!(j.open_items().unwrap().is_empty());
    assert_eq!(
        j.inbox_state("inbox", &[0x99; 32]).unwrap(),
        Some(("done".into(), "ok".into()))
    );
}

/// §8.4 "Refresh after `stale_ts`" (design D23 P2, D24): the one exception to rule 1 is
/// enforced here, on the bytes themselves. A re-signature that differs in nothing but `nonce`
/// and `ts` replaces the persisted envelope; any other difference, a row that is no longer
/// `pending`, and a step nobody reserved are all refused.
#[test]
fn a_refresh_replaces_pending_bytes_only_when_nothing_but_nonce_and_ts_changed() {
    const BUS: &str = "testbus";
    let p = path("refresh");
    let alice = testkit::ident("alice", 1);
    let first = testkit::ctl(BUS, &alice, "bob", TXN, 1, 1, None, b"body", 1, T0);
    let refreshed = testkit::ctl(BUS, &alice, "bob", TXN, 1, 1, None, b"body", 2, T0 + 300);
    let other = testkit::ctl(BUS, &alice, "bob", TXN, 1, 1, None, b"another body", 3, T0 + 300);
    fn out(m: &Message) -> Outbound<'_> {
        Outbound {
            msg_id: msg_id(&m.envelope),
            seq: 1,
            envelope: &m.envelope,
            body: m.body.as_deref(),
        }
    }

    let mut j = Journal::open(&p).unwrap();
    j.open_txn(&TXN, &["alice", "bob"], None, T0).unwrap();
    // nothing to refresh before the bytes exist
    assert!(matches!(
        j.refresh_outbox(&TXN, 1, &out(&first), T0),
        Err(Error::NotReserved { step: 1, .. })
    ));
    j.reserve(&TXN, 1, T0).unwrap();
    j.persist_outbox(&TXN, 1, &out(&first), T0).unwrap();

    // a different statement for the step is a re-signature, not a refresh
    let err = j.refresh_outbox(&TXN, 1, &out(&other), T0 + 300).unwrap_err();
    assert!(matches!(err, Error::ResignRefused { step: 1, .. }), "{err}");
    assert_eq!(j.pending_outbox().unwrap()[0].msg_id, Some(msg_id(&first.envelope)));

    // nonce and ts alone: the row carries the new bytes and the new id, same seq
    j.refresh_outbox(&TXN, 1, &out(&refreshed), T0 + 300).unwrap();
    let rows = j.pending_outbox().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].msg_id, Some(msg_id(&refreshed.envelope)));
    assert_eq!(rows[0].envelope.as_deref(), Some(refreshed.envelope.as_slice()));
    assert_eq!(rows[0].seq, Some(1));
    assert_eq!(j.txn(&TXN).unwrap().unwrap().my_last_seq, 1);

    // once the bus has acknowledged them, nothing replaces them
    j.mark_acked_by_bus(&msg_id(&refreshed.envelope), b"receipt", 7, T0 + 301)
        .unwrap();
    let err = j.refresh_outbox(&TXN, 1, &out(&first), T0 + 302).unwrap_err();
    assert!(matches!(err, Error::ResignRefused { step: 1, .. }), "{err}");
}

#[test]
fn burn_leaves_a_step_with_bytes_and_its_transaction_alone() {
    let p = path("burn-pending");
    let mut j = Journal::open(&p).unwrap();
    j.reserve(&TXN, 1, T0).unwrap();
    let out = Outbound {
        msg_id: [0xac; 32],
        seq: 1,
        envelope: b"envelope",
        body: None,
    };
    j.persist_outbox(&TXN, 1, &out, T0).unwrap();
    // the ambiguous-commit edge: the bytes are pending, so nothing is burned or abandoned
    assert!(!j.burn(&TXN, 1, T0 + 1).unwrap());
    assert!(!j.txn(&TXN).unwrap().unwrap().abandoned);
    assert_eq!(j.queued_out().unwrap(), 1, "the pending step is still owed a flush");
    // a reservation without bytes is burned and abandons its transaction
    j.reserve(&[0x33; 16], 1, T0).unwrap();
    assert!(j.burn(&[0x33; 16], 1, T0 + 1).unwrap());
    assert!(j.txn(&[0x33; 16]).unwrap().unwrap().abandoned);
}

/// Q4-14: asking for a step while our own step of the transaction is signed and queued is
/// `StepQueued`, not `ResignRefused`; once the bus has it, the same request is a re-signature.
#[test]
fn a_step_behind_a_queued_one_is_step_queued_not_a_resign() {
    let mut j = Journal::in_memory().unwrap();
    j.open_txn(&TXN, &["alice", "bob"], None, T0).unwrap();
    j.reserve(&TXN, 1, T0).unwrap();
    // reserved but not yet signed: still a re-signature, as before
    assert!(matches!(
        j.reserve(&TXN, 1, T0),
        Err(Error::ResignRefused { step: 1, .. })
    ));
    let id = [0xab; 32];
    j.persist_outbox(
        &TXN,
        1,
        &Outbound {
            msg_id: id,
            seq: 1,
            envelope: b"queued envelope",
            body: None,
        },
        T0,
    )
    .unwrap();
    let err = j.reserve(&TXN, 1, T0).unwrap_err();
    assert!(matches!(err, Error::StepQueued { step: 1, .. }), "{err}");
    assert_eq!(j.txn(&TXN).unwrap().unwrap().my_hwm, 1, "no mark moved");
    assert_eq!(j.pending_outbox().unwrap().len(), 1, "the queued step is untouched");
    j.mark_acked_by_bus(&id, b"receipt", 1, T0 + 1).unwrap();
    assert!(matches!(
        j.reserve(&TXN, 1, T0),
        Err(Error::ResignRefused { step: 1, .. })
    ));
    j.reserve(&TXN, 2, T0 + 1).unwrap();
}

/// A row's `Debug` (what a log line or a panic message prints) carries lengths, never the body
/// or envelope bytes: a held body is plaintext after opening.
#[test]
fn a_row_debug_prints_lengths_not_bytes() {
    let secret = b"the plaintext of a held message".to_vec();
    let as_bytes = format!("{secret:?}");
    let inbox = InboxRow {
        channel: "inbox".into(),
        msg_id: [1; 32],
        txn: Some(TXN),
        step: Some(1),
        sender: "alice".into(),
        kind: "request".into(),
        delivery: 1,
        state: "new".into(),
        received: T0,
        lease_until: T0,
        defer_until: None,
        envelope: secret.clone(),
        body_plain: Some(secret.clone()),
    };
    let outbox = OutboxRow {
        txn: TXN,
        step: 1,
        msg_id: Some([2; 32]),
        seq: Some(1),
        envelope: Some(secret.clone()),
        body: Some(secret.clone()),
        state: "pending".into(),
        receipt: Some(secret.clone()),
        index: None,
    };
    for shown in [format!("{inbox:?}"), format!("{outbox:?}")] {
        assert!(
            !shown.contains(&as_bytes[1..as_bytes.len() - 1]),
            "bytes leaked: {shown}"
        );
        assert!(!shown.contains("plaintext"), "text leaked: {shown}");
        assert!(shown.contains(&format!("Some({})", secret.len())), "{shown}");
    }
}

/// Q4-11: `defer` moves only a held item. A done item stays done and off the open list, and
/// a second defer of the same delivery changes nothing.
#[test]
fn only_a_held_item_can_be_deferred() {
    let p = path("defer");
    let mut j = Journal::open(&p).unwrap();
    let item = |msg: u8| InboxItem {
        channel: "inbox",
        msg_id: [msg; 32],
        txn: Some(TXN),
        step: Some(2),
        sender: "alice",
        kind: "request",
        delivery: 1,
        lease_until: T0 + 1800,
        envelope: b"env",
        body_plain: Some(b"hello"),
        index: Some(4),
        proof: None,
    };
    assert_eq!(j.record_inbox(&item(0xa1), T0).unwrap(), Seen::New);
    assert_eq!(j.record_inbox(&item(0xa2), T0).unwrap(), Seen::New);
    j.mark_in_flight(&[0xa2; 32]).unwrap();

    // a new item and an in-flight item are held: both move
    assert!(j.mark_deferred("inbox", &[0xa1; 32], None).unwrap());
    assert!(j.mark_deferred("inbox", &[0xa2; 32], None).unwrap());
    // already deferred: accepted again, so a retry after a failed nack can re-send it
    assert!(j.mark_deferred("inbox", &[0xa1; 32], None).unwrap());
    assert_eq!(j.inbox_state("inbox", &[0xa1; 32]).unwrap().unwrap().0, "deferred");

    // a done item is not resurrected
    assert_eq!(j.record_inbox(&item(0xa3), T0).unwrap(), Seen::New);
    j.mark_done(&[0xa3; 32], T0 + 1).unwrap();
    assert!(!j.mark_deferred("inbox", &[0xa3; 32], None).unwrap());
    assert_eq!(j.inbox_state("inbox", &[0xa3; 32]).unwrap().unwrap().0, "done");
    assert!(
        !j.open_items().unwrap().iter().any(|(_, m, _)| *m == [0xa3; 32]),
        "a done item is never listed open again"
    );
}

#[cfg(unix)]
#[test]
fn a_new_journal_is_0600_and_a_loose_one_of_ours_is_tightened() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let set = |p: &std::path::Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    let p = path("mode");
    let side = |s: &str| p.with_file_name(format!("mode.sqlite{s}"));
    let mut j = Journal::open(&p).unwrap();
    j.set_meta("probe", b"1").unwrap();
    // the file and the WAL/SHM SQLite made beside it, while open, are owner-only
    assert_eq!(mode(&p), 0o600);
    assert_eq!(mode(&side("-wal")), 0o600);
    assert_eq!(mode(&side("-shm")), 0o600);
    drop(j);
    // a journal from before the rule (created under the umask) is tightened and opens, data
    // intact; so are a loose -wal and -journal beside it (made here if absent)
    set(&p, 0o644);
    for s in ["-wal", "-journal"] {
        if !side(s).exists() {
            std::fs::write(side(s), b"").unwrap();
        }
        set(&side(s), 0o640);
    }
    let j = Journal::open(&p).unwrap();
    assert_eq!(mode(&p), 0o600);
    assert_eq!(mode(&side("-wal")), 0o600);
    // SQLite may remove an empty -journal once it has looked at it; if it is there, it is tight
    if side("-journal").exists() {
        assert_eq!(mode(&side("-journal")), 0o600);
    }
    assert_eq!(j.meta("probe").unwrap(), Some(b"1".to_vec()));
    drop(j);
    let _ = std::fs::remove_file(side("-journal"));
}

#[cfg(unix)]
#[test]
fn a_symlink_at_any_journal_path_is_refused_not_followed() {
    // Q4-20: the mode check followed symlinks, so a dangling one let SQLite create its target
    // under the umask, and a live one had its target chmodded and opened.
    use std::os::unix::fs::{PermissionsExt, symlink};
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let refused = |p: &std::path::Path| match Journal::open(p) {
        Err(Error::NotAFile(n)) => n,
        Err(e) => panic!("wrong refusal: {e}"),
        Ok(_) => panic!("a symlinked journal opened"),
    };
    // a dangling symlink at the main path: refused, and its target is never created
    let p = path("link-dangling");
    let target = p.with_file_name("link-dangling.target");
    let _ = std::fs::remove_file(&target);
    symlink(&target, &p).unwrap();
    assert_eq!(refused(&p), p.display().to_string());
    assert!(!target.exists(), "the dangling target was created");
    std::fs::remove_file(&p).unwrap();
    // a symlink to a real, loose file: refused, and the target is neither chmodded nor opened
    let p = path("link-live");
    let target = p.with_file_name("link-live.target");
    std::fs::write(&target, b"not a journal").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&target, &p).unwrap();
    assert_eq!(refused(&p), p.display().to_string());
    assert_eq!(mode(&target), 0o644, "the symlink's target was chmodded");
    assert_eq!(std::fs::read(&target).unwrap(), b"not a journal");
    std::fs::remove_file(&p).unwrap();
    // a symlink at -wal, -shm or -journal beside a good journal: refused, naming that side file
    for s in ["-wal", "-shm", "-journal"] {
        let p = path(&format!("link-side{s}"));
        drop(Journal::open(&p).unwrap());
        let side = p.with_file_name(format!("link-side{s}.sqlite{s}"));
        let _ = std::fs::remove_file(&side);
        symlink(&target, &side).unwrap();
        assert_eq!(refused(&p), side.display().to_string());
        assert_eq!(mode(&target), 0o644, "{s}: the symlink's target was chmodded");
        std::fs::remove_file(&side).unwrap();
    }
    std::fs::remove_file(&target).unwrap();
    // a dangling symlink at -wal beside a good journal: refused, and SQLite never creates its
    // target (a followed check would see nothing there and let the WAL be made through the link)
    let p = path("link-dangling-wal");
    drop(Journal::open(&p).unwrap());
    let side = p.with_file_name("link-dangling-wal.sqlite-wal");
    let target = p.with_file_name("link-dangling-wal.target");
    let _ = std::fs::remove_file(&side);
    let _ = std::fs::remove_file(&target);
    symlink(&target, &side).unwrap();
    assert_eq!(refused(&p), side.display().to_string());
    assert!(!target.exists(), "-wal: the dangling target was created");
    std::fs::remove_file(&side).unwrap();
}

#[cfg(unix)]
#[test]
fn one_writer_per_journal_and_inspectors_beside_it() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let p = path("one-writer");
    let _ = std::fs::remove_file(p.with_file_name("one-writer.sqlite-lock"));
    let w = Journal::open(&p).unwrap();
    // a second writer while the first lives is refused, naming the journal
    match Journal::open(&p) {
        Err(Error::Locked(n)) => assert_eq!(n, p.display().to_string()),
        Err(e) => panic!("a second writer was refused for the wrong reason: {e}"),
        Ok(_) => panic!("a second writer opened a journal that already has one"),
    }
    // an inspector opens beside the writer, reads, and cannot reserve a step
    let mut i = Journal::open_inspect(&p).unwrap();
    assert_eq!(i.meta("schema_version").unwrap(), Some(b"1".to_vec()));
    assert!(matches!(i.reserve(&[7; 16], 1, 0), Err(Error::Inspecting)));
    drop(i);
    // the lock file is ours and narrow, and a symlink there is refused, not followed
    let lp = p.with_file_name("one-writer.sqlite-lock");
    assert_eq!(mode(&lp), 0o600);
    // the lock goes with the writer: the next one opens and signs
    drop(w);
    let mut w = Journal::open(&p).expect("the writer lock outlived its journal");
    w.reserve(&[7; 16], 1, 0).unwrap();
    drop(w);
    std::fs::remove_file(&lp).unwrap();
    std::os::unix::fs::symlink(p.with_file_name("elsewhere"), &lp).unwrap();
    assert!(matches!(Journal::open(&p), Err(Error::NotAFile(n)) if n == lp.display().to_string()));
    std::fs::remove_file(&lp).unwrap();
}

/// A-139 S14 steps 6 and 7: the writer lock goes across an `exec` as an open file, and the new
/// image adopts that file instead of claiming a fresh one, so the lock is never dropped.
#[cfg(unix)]
#[test]
fn a_handed_over_writer_lock_is_adopted_and_nothing_else_is() {
    use std::fs::File;
    let p = path("adopt-lock");
    let lp = p.with_file_name("adopt-lock.sqlite-lock");
    let _ = std::fs::remove_file(&lp);
    let old = Journal::open(&p).unwrap();
    // step 6 hands over this open file; after the exec the old image is gone, its fd with it
    let handed = File::from(
        old.writer_lock()
            .expect("a writer has a lock")
            .try_clone_to_owned()
            .unwrap(),
    );
    drop(old);
    let mut new = Journal::open_adopted(&p, handed).expect("the handed-over lock was refused");
    match Journal::open(&p) {
        Err(Error::Locked(n)) => assert_eq!(n, p.display().to_string()),
        Err(e) => panic!("a fresh writer beside the adopted one: wrong refusal {e}"),
        Ok(_) => panic!("the lock dropped across the handover"),
    }
    new.reserve(&[9; 16], 1, 0).unwrap();
    assert!(Journal::open_inspect(&p).unwrap().writer_lock().is_none());

    // a fresh open of the lock file while the adopted writer lives is another open file
    let other = File::options().read(true).write(true).open(&lp).unwrap();
    assert!(matches!(Journal::open_adopted(&p, other), Err(Error::Locked(_))));
    drop(new);

    // any file other than the journal's `-lock` is refused before SQLite opens anything, and
    // the refusal takes no lock: the next writer opens
    let stranger = p.with_file_name("adopt-lock.stranger");
    let f = File::create(&stranger).unwrap();
    match Journal::open_adopted(&p, f) {
        Err(Error::HandoverLock(m)) => assert!(m.contains("another file"), "{m}"),
        Err(e) => panic!("wrong refusal for a stranger file: {e}"),
        Ok(_) => panic!("a lock on another file was adopted"),
    }
    drop(Journal::open(&p).expect("a refused adopt left the lock taken"));

    // a lock dropped across the handover is refused, not taken afresh: a fresh open of the
    // lock file after the old writer let go is exactly that, and the refusal leaves it free
    let fresh = File::options().read(true).write(true).open(&lp).unwrap();
    match Journal::open_adopted(&p, fresh) {
        Err(Error::HandoverLock(m)) => assert!(m.contains("dropped across the handover"), "{m}"),
        Err(e) => panic!("wrong refusal for a dropped lock: {e}"),
        Ok(_) => panic!("a lock dropped across the handover was adopted"),
    }
    drop(Journal::open(&p).expect("a refused dropped-lock adopt left the lock taken"));

    // a lock file others can read is narrowed to 0600 through the handed-over file
    {
        use std::os::unix::fs::PermissionsExt;
        let old = Journal::open(&p).unwrap();
        let handed = File::from(old.writer_lock().unwrap().try_clone_to_owned().unwrap());
        drop(old);
        std::fs::set_permissions(&lp, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(Journal::open_adopted(&p, handed).expect("a 0644 lock file was refused, not narrowed"));
        assert_eq!(std::fs::metadata(&lp).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // a symlink at the lock path is refused as for a fresh claim, even when it points at the
    // very file handed over
    std::fs::rename(&lp, &stranger).unwrap();
    std::os::unix::fs::symlink(&stranger, &lp).unwrap();
    let f = File::options().read(true).write(true).open(&stranger).unwrap();
    assert!(matches!(Journal::open_adopted(&p, f), Err(Error::NotAFile(n)) if n == lp.display().to_string()));
    std::fs::remove_file(&lp).unwrap();
    std::fs::remove_file(&stranger).unwrap();
}

/// Q4-22: SQLite creates `-wal` and `-shm` after `guard_mode` has looked at them, so a directory
/// others can write is one where a link can be planted in between. It is refused before
/// anything is created in it, for writers and inspectors alike, and never tightened.
#[cfg(unix)]
#[test]
fn a_journal_directory_group_or_others_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let d = std::env::temp_dir().join(format!("plasma-core-journal-dir-test-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join("j.sqlite");
    let set = |m: u32| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(m)).unwrap();
    for m in [0o777, 0o770, 0o757, 0o1777] {
        set(m);
        let ds = d.display().to_string();
        let w = Journal::open(&p);
        assert!(
            matches!(&w, Err(Error::LooseDirectory(x)) if *x == ds),
            "mode {m:o} opened a writer"
        );
        let i = Journal::open_inspect(&p);
        assert!(
            matches!(&i, Err(Error::LooseDirectory(x)) if *x == ds),
            "mode {m:o} opened an inspector"
        );
        assert!(
            !p.exists(),
            "mode {m:o}: the journal was created before the directory was checked"
        );
        assert!(
            !d.join("j.sqlite-lock").exists(),
            "mode {m:o}: the writer lock was created before the directory was checked"
        );
        let now = std::fs::metadata(&d).unwrap().permissions().mode() & 0o7777;
        assert_eq!(now, m, "the directory was changed, not refused");
    }
    for m in [0o700, 0o755] {
        set(m);
        drop(Journal::open(&p).unwrap_or_else(|e| panic!("mode {m:o} refused: {e}")));
    }
    set(0o700);
    let _ = std::fs::remove_dir_all(&d);
}

/// Q4-13 review: an inspector refuses EVERY write, not only `reserve`, so a future caller that
/// runs pickup or flush through an inspector cannot become a second writer beside a live
/// sidecar. All nineteen `&mut self` methods, each with the arguments a writer would pass; and
/// the journal is unchanged after them. Also: a lock file left loose is narrowed to 0600.
#[cfg(unix)]
#[test]
fn an_inspector_refuses_every_write() {
    use std::os::unix::fs::PermissionsExt;
    let p = path("inspector-writes");
    let lp = p.with_file_name("inspector-writes.sqlite-lock");
    let _ = std::fs::remove_file(&lp);
    let mut w = Journal::open(&p).unwrap();
    w.open_txn(&TXN, &["alice", "bob"], Some("request"), T0).unwrap();
    w.set_meta("keep", b"v").unwrap();
    let before = w.txn(&TXN).unwrap();
    let mut i = Journal::open_inspect(&p).unwrap();
    let out = Outbound {
        msg_id: [0xa1; 32],
        seq: 1,
        envelope: b"envelope",
        body: None,
    };
    let item = InboxItem {
        channel: "inbox",
        msg_id: [0x99; 32],
        txn: Some(TXN),
        step: Some(2),
        sender: "alice",
        kind: "request",
        delivery: 1,
        lease_until: T0 + 1800,
        envelope: b"env",
        body_plain: Some(b"hello"),
        index: Some(4),
        proof: None,
    };
    let m = [0x99; 32];
    let tries: Vec<(&str, Result<(), Error>)> = vec![
        ("set_meta", i.set_meta("k", b"v")),
        ("open_txn", i.open_txn(&[0x22; 16], &["alice"], None, T0)),
        ("add_party", i.add_party(&TXN, "carol")),
        ("reserve", i.reserve(&TXN, 1, T0)),
        ("persist_outbox", i.persist_outbox(&TXN, 1, &out, T0)),
        ("refresh_outbox", i.refresh_outbox(&TXN, 1, &out, T0)),
        ("mark_acked_by_bus", i.mark_acked_by_bus(&out.msg_id, b"r", 1, T0)),
        ("mark_failed", i.mark_failed(&out.msg_id, "x", T0)),
        ("abandon_txn", i.abandon_txn(&TXN, T0)),
        ("record_checkin", i.record_checkin(T0, "working", "qa")),
        ("record_inbox", i.record_inbox(&item, T0).map(|_| ())),
        ("mark_done", i.mark_done(&m, T0)),
        ("mark_read", i.mark_read(&m)),
        ("mark_in_flight", i.mark_in_flight(&m)),
        ("mark_deferred", i.mark_deferred("inbox", &m, None).map(|_| ())),
        ("mark_ack", i.mark_ack("inbox", &m, "done")),
        ("delete_meta", i.delete_meta("keep")),
        ("seq_give_back", i.seq_give_back(&TXN, "alice").map(|_| ())),
        ("seq_keep", i.seq_keep(&TXN, 1)),
    ];
    for (name, r) in tries {
        assert!(
            matches!(r, Err(Error::Inspecting)),
            "an inspector's {name} was not refused: {r:?}"
        );
    }
    assert_eq!(i.meta("k").unwrap(), None, "an inspector wrote meta");
    assert_eq!(
        i.meta("keep").unwrap().as_deref(),
        Some(&b"v"[..]),
        "an inspector deleted meta"
    );
    assert_eq!(
        i.inbox_state("inbox", &m).unwrap(),
        None,
        "an inspector wrote the inbox"
    );
    assert_eq!(i.txn(&TXN).unwrap(), before, "an inspector changed a txn");
    drop(i);
    drop(w);
    std::fs::set_permissions(&lp, std::fs::Permissions::from_mode(0o644)).unwrap();
    drop(Journal::open(&p).unwrap());
    let now = std::fs::metadata(&lp).unwrap().permissions().mode() & 0o777;
    assert_eq!(now, 0o600, "a loose lock file was left loose");
}

/// A-201 LOW: a late refusal never rewrites a row the bus already took.
#[test]
fn mark_failed_leaves_an_acked_row_alone() {
    let mut j = Journal::in_memory().unwrap();
    j.open_txn(&TXN, &["alice", "bob"], None, T0).unwrap();
    j.reserve(&TXN, 1, T0).unwrap();
    let out = Outbound {
        msg_id: [0xad; 32],
        seq: 1,
        envelope: b"envelope",
        body: None,
    };
    j.persist_outbox(&TXN, 1, &out, T0).unwrap();
    j.mark_acked_by_bus(&out.msg_id, b"receipt", 7, T0 + 1).unwrap();
    // `step_taken` on a failed row at the counter would put the seq in doubt
    j.mark_failed(&out.msg_id, "step_taken", T0 + 2).unwrap();
    assert_eq!(j.seq_in_doubt(&TXN).unwrap(), None, "the acked row stayed acked");
}

/// A-201 LOW: `burn` is a write, so an inspector refuses it.
#[cfg(unix)]
#[test]
fn an_inspector_cannot_burn() {
    let p = path("inspector-burn");
    let mut w = Journal::open(&p).unwrap();
    w.reserve(&TXN, 1, T0).unwrap();
    let mut i = Journal::open_inspect(&p).unwrap();
    assert!(matches!(i.burn(&TXN, 1, T0 + 1), Err(Error::Inspecting)));
    drop(i);
    drop(w);
    // a reopened writer sees the reservation as an old one: the refused burn left it reserved
    let w = Journal::open(&p).unwrap();
    assert_eq!(w.burned().unwrap().len(), 1, "still reserved");
}
