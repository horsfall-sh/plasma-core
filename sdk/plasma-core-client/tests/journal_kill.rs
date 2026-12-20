// SPDX-License-Identifier: AGPL-3.0-only

//! F-030: a kill in the middle of a journal write (client-api §4.1, protocol §8.7).
//!
//! The other journal tests "crash" by dropping the handle between two writes, which never
//! interrupts a write. Here a child process writes in a tight loop (reserve, persist, ack,
//! inbox record, done, each its own committed transaction) and is killed with SIGKILL at
//! varied points, mid-transaction included. After each kill the journal is reopened and must
//! hold: the file is intact; every write the child reported as committed is there; no row is
//! half written; a reservation without bytes is burned, never signed again, and nothing at or
//! below the high-water mark can be reserved again. This is a process kill, not a power cut:
//! what the operating system already holds survives it, so it tests the journal's own order
//! of writes and SQLite's atomic commit, not the disk.

use plasma_core_client::journal::{Error, InboxItem, Journal, Outbound};
use rusqlite::{Connection, params};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const CHILD_ENV: &str = "PLASMA_CORE_F030_CHILD";
const T0: i64 = 1_800_000_000;
const ROUNDS: u8 = 16;

fn txn_of(round: u8) -> [u8; 16] {
    [round + 1; 16]
}

fn envelope_of(round: u8, step: u64) -> Vec<u8> {
    // long enough that a write spans more than one page
    let mut e = format!("envelope round {round} step {step} ").into_bytes();
    e.resize(6000, b'0' + (step % 10) as u8);
    e
}

fn msg_of(round: u8, step: u64) -> [u8; 32] {
    let mut m = [0u8; 32];
    m[0] = round;
    m[8..16].copy_from_slice(&step.to_be_bytes());
    m
}

fn inbox_msg_of(round: u8, n: u64) -> [u8; 32] {
    let mut m = msg_of(round, n);
    m[31] = 0xee;
    m
}

/// The child: write until killed. Each line is printed only after its write committed.
#[test]
fn f030_child() {
    let Ok(p) = std::env::var(CHILD_ENV) else {
        return; // run as an ordinary test: nothing to do
    };
    let round: u8 = std::env::var("PLASMA_CORE_F030_ROUND").unwrap().parse().unwrap();
    let txn = txn_of(round);
    let mut j = Journal::open(Path::new(&p)).unwrap();
    let out = std::io::stdout();
    let mut out = out.lock();
    j.open_txn(&txn, &["alice", "bob"], Some("f030"), T0).unwrap();
    writeln!(out, "O").unwrap();
    for step in 1..100_000u64 {
        let now = T0 + step as i64;
        j.reserve(&txn, step, now).unwrap();
        writeln!(out, "R {step}").unwrap();
        let env = envelope_of(round, step);
        j.persist_outbox(
            &txn,
            step,
            &Outbound {
                msg_id: msg_of(round, step),
                seq: step,
                envelope: &env,
                body: Some(&env[..100]),
            },
            now,
        )
        .unwrap();
        writeln!(out, "P {step}").unwrap();
        j.mark_acked_by_bus(&msg_of(round, step), b"receipt", step, now)
            .unwrap();
        writeln!(out, "A {step}").unwrap();
        let im = inbox_msg_of(round, step);
        j.record_inbox(
            &InboxItem {
                channel: "main",
                msg_id: im,
                txn: Some(txn),
                step: Some(step),
                sender: "bob",
                kind: "fyi",
                delivery: 1,
                lease_until: now + 60,
                envelope: &env,
                body_plain: Some(&env[..200]),
                index: Some(step),
                proof: None,
            },
            now,
        )
        .unwrap();
        writeln!(out, "I {step}").unwrap();
        j.mark_done(&im, now).unwrap();
        writeln!(out, "D {step}").unwrap();
        out.flush().unwrap();
    }
}

#[derive(Default, Debug)]
struct Reported {
    opened: bool,
    reserved: u64,
    persisted: u64,
    acked: u64,
    recorded: u64,
    done: u64,
}

/// Spawn the child and kill it `delay` after it reported its first write (or, with `None`,
/// as soon as it is spawned: before the journal may even be open). Timing from the child's
/// own report keeps the kill points the same on a slow builder.
fn run_child_and_kill(path: &Path, round: u8, delay: Option<Duration>) -> Reported {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "f030_child", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, path)
        .env("PLASMA_CORE_F030_ROUND", round.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (started, wait_start) = std::sync::mpsc::channel::<()>();
    let reader = std::thread::spawn(move || {
        let mut r = Reported::default();
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            // the harness prints `test f030_child ... ` with no newline, so the child's first
            // line is glued to it: each report is the line's last two words
            let line = line.rsplit("... ").next().unwrap_or(&line).to_string();
            if line == "O" {
                let _ = started.send(());
            }
            let mut it = line.split(' ');
            let (tag, n) = (it.next(), it.next().and_then(|n| n.parse::<u64>().ok()));
            match (tag, n) {
                (Some("O"), None) => r.opened = true,
                (Some("R"), Some(n)) => r.reserved = n,
                (Some("P"), Some(n)) => r.persisted = n,
                (Some("A"), Some(n)) => r.acked = n,
                (Some("I"), Some(n)) => r.recorded = n,
                (Some("D"), Some(n)) => r.done = n,
                _ => {} // the test harness's own lines
            }
        }
        r
    });
    if let Some(delay) = delay {
        // generous: a cold builder may take long to start a test binary
        wait_start
            .recv_timeout(Duration::from_secs(60))
            .expect("the child never opened its journal");
        std::thread::sleep(delay);
    }
    child.kill().unwrap(); // SIGKILL on unix
    let status = child.wait().unwrap();
    let r = reader.join().unwrap();
    // a child that finished or failed on its own tested nothing: it must have been killed
    assert!(
        !status.success(),
        "round {round}: the child was not killed ({status:?}, {r:?})"
    );
    r
}

/// Every check after a kill, for one round's transaction.
fn check(path: &Path, round: u8, r: &Reported) -> Option<&'static str> {
    let raw = Connection::open(path).unwrap();
    let ok: String = raw.query_row("PRAGMA integrity_check", [], |x| x.get(0)).unwrap();
    assert_eq!(ok, "ok", "round {round}");
    let txn = txn_of(round);

    let mut j = Journal::open(path).unwrap();
    let Some(t) = j.txn(&txn).unwrap() else {
        assert!(!r.opened, "round {round}: a reported open_txn is gone");
        return None;
    };
    // every reported reservation is durable, and at most one write was unreported
    assert!(
        t.my_hwm >= r.reserved,
        "round {round}: hwm {} < reported {}",
        t.my_hwm,
        r.reserved
    );
    assert!(t.my_hwm <= r.reserved + 1, "round {round}: hwm {} ran ahead", t.my_hwm);

    // the outbox rows: contiguous steps 1..=hwm, none half written
    let mut st = raw
        .prepare("SELECT step, state, msg_id, seq, envelope, body FROM outbox WHERE txn = ?1 ORDER BY step")
        .unwrap();
    type Row = (
        i64,
        String,
        Option<Vec<u8>>,
        Option<i64>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    );
    let rows: Vec<Row> = st
        .query_map(params![txn.as_slice()], |x| {
            Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?, x.get(5)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len() as u64, t.my_hwm, "round {round}: one row per reserved step");
    let mut max_seq = 0u64;
    let mut reserved_rows = vec![];
    for (i, (step, state, msg, seq, env, body)) in rows.iter().enumerate() {
        let step = *step as u64;
        assert_eq!(step, i as u64 + 1, "round {round}: steps are contiguous");
        match state.as_str() {
            "reserved" => {
                assert!(
                    msg.is_none() && seq.is_none() && env.is_none() && body.is_none(),
                    "round {round} step {step}: a reserved row with bytes"
                );
                assert!(
                    step > r.persisted,
                    "round {round} step {step}: a reported persist was lost"
                );
                reserved_rows.push(step);
            }
            "pending" | "acked_by_bus" => {
                let expect = envelope_of(round, step);
                assert_eq!(
                    env.as_deref(),
                    Some(expect.as_slice()),
                    "round {round} step {step}: torn envelope"
                );
                assert_eq!(
                    body.as_deref(),
                    Some(&expect[..100]),
                    "round {round} step {step}: torn body"
                );
                assert_eq!(msg.as_deref(), Some(msg_of(round, step).as_slice()));
                assert_eq!(*seq, Some(step as i64));
                if state == "pending" {
                    assert!(step > r.acked, "round {round} step {step}: a reported ack was lost");
                }
                max_seq = max_seq.max(step);
            }
            other => panic!("round {round} step {step}: state {other}"),
        }
    }
    assert!(reserved_rows.len() <= 1, "round {round}: {reserved_rows:?}");
    assert_eq!(
        t.my_last_seq, max_seq,
        "round {round}: my_last_seq matches the persisted rows"
    );

    // a reservation without bytes from before the kill is burned and never signed
    let burned: Vec<u64> = j
        .burned()
        .unwrap()
        .into_iter()
        .filter(|(x, _)| *x == txn)
        .map(|(_, s)| s)
        .collect();
    assert_eq!(burned, reserved_rows, "round {round}");
    for &step in &burned {
        let env = envelope_of(round, step);
        let err = j
            .persist_outbox(
                &txn,
                step,
                &Outbound {
                    msg_id: msg_of(round, step),
                    seq: step,
                    envelope: &env,
                    body: None,
                },
                T0,
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::ResignRefused { .. }),
            "round {round} step {step}: {err}"
        );
    }
    // nothing at or below the mark can be reserved again: refused as resign_refused, or as
    // step_queued while a later step of ours is still queued (7a1d5dfd); both refuse
    if t.my_hwm > 0 {
        for step in [1, t.my_hwm] {
            let got = j.reserve(&txn, step, T0);
            assert!(
                matches!(got, Err(Error::ResignRefused { .. } | Error::StepQueued { .. })),
                "round {round}: step {step} reserved again: {:?}",
                got.map(|_| ())
            );
        }
    }

    let last_state = rows.last().map(|x| match x.1.as_str() {
        "reserved" => "reserved",
        "pending" => "pending",
        _ => "acked_by_bus",
    });
    // the inbox: every reported record and done is there
    for n in 1..=r.recorded {
        let s = j.inbox_state("main", &inbox_msg_of(round, n)).unwrap();
        assert!(s.is_some(), "round {round}: inbox {n} lost");
        if n <= r.done {
            assert_eq!(s.unwrap().0, "done", "round {round}: done {n} lost");
        }
    }
    last_state
}

#[test]
fn a_kill_in_the_middle_of_a_journal_write_leaves_a_journal_that_holds() {
    if std::env::var(CHILD_ENV).is_ok() {
        return;
    }
    let d = std::env::temp_dir().join(format!("plasma-core-journal-kill-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let path: PathBuf = d.join("j.sqlite");
    let mut mid = 0;
    let mut seen: Vec<Reported> = vec![];
    let mut ends = std::collections::BTreeMap::new();
    for round in 0..ROUNDS {
        // spread the kill: round 0 before the journal is open, the rest from the first write
        // to well into the loop, at uneven offsets so they fall on different writes
        let delay =
            (round > 0).then(|| Duration::from_micros(700 * round as u64 * round as u64 + 300 * (round as u64 % 3)));
        let r = run_child_and_kill(&path, round, delay);
        if r.opened {
            mid += 1;
        }
        seen.push(r);
        // every earlier round's transaction must still hold too
        for (back, r) in seen.iter().enumerate() {
            let last = check(&path, back as u8, r);
            if back == round as usize {
                *ends.entry(last.unwrap_or("none")).or_insert(0u32) += 1;
            }
        }
    }
    // most rounds must have died inside the write loop, or the test proved little
    eprintln!("F-030: {mid} of {ROUNDS} kills after the journal opened; last outbox row by round: {ends:?}");
    assert!(mid >= ROUNDS - 1, "only {mid} of {ROUNDS} kills landed in the loop");
    let _ = std::fs::remove_dir_all(&d);
}
