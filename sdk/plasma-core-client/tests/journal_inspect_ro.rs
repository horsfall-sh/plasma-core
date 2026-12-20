// SPDX-License-Identifier: AGPL-3.0-only

//! a139 T3-d2b0: [`Journal::open_inspect`] is read-only. It creates nothing, changes no mode or
//! schema, and its close leaves a live writer's database and WAL exactly as they were. The live
//! writer case runs the inspector in a child process, because POSIX locks are per process.
//!
//! The case that broke the old read-write inspector: the writer's process opens and closes the
//! journal's files itself (a snapshot, a backup copy, a test reading the bytes). Closing any fd
//! of a file drops every POSIX lock the process holds on it, SQLite's included, so the
//! inspector's close believed it was the last connection, checkpointed, and deleted the live
//! writer's -wal and -shm. A read-only connection never does that.

use plasma_core_client::journal::{Error, Journal};
use rusqlite::Connection;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The child's journal path; the child prints what it read and exits.
const CHILD: &str = "PLASMA_CORE_T3D2B0_INSPECT_CHILD";
/// The cold-inspect child's journal path; the child sets umask 000 first.
const LOOSE_CHILD: &str = "PLASMA_CORE_T3D2B1_LOOSE_UMASK_CHILD";

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("t3d2b0-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// Each file in `d`: its name, mode, and a hash of its bytes (`None` for the -shm index, where
/// every WAL reader writes its read mark by design).
fn files(d: &Path) -> Vec<(String, u32, Option<u64>)> {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let hash = |b: Vec<u8>| {
        let mut h = DefaultHasher::new();
        b.hash(&mut h);
        h.finish()
    };
    let mut v: Vec<_> = fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let mode = fs::metadata(&p).unwrap().permissions().mode();
            let bytes = (!name.ends_with("-shm")).then(|| hash(fs::read(&p).unwrap()));
            (name, mode, bytes)
        })
        .collect();
    v.sort();
    v
}

/// Not a check of its own: the body of the child process the live-writer cases spawn.
#[test]
fn inspect_child() {
    let Some(p) = std::env::var_os(CHILD) else { return };
    let j = Journal::open_inspect(Path::new(&p)).unwrap();
    let v = j.meta("probe").unwrap().unwrap();
    println!("child-read={}", String::from_utf8(v).unwrap());
}

/// Run [`inspect_child`] in another process on `p`; what it read.
fn inspect_in_child(p: &Path) -> String {
    let o = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "inspect_child", "--nocapture", "--test-threads=1"])
        .env(CHILD, p)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "child: {out}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // libtest prints the test's name first, so the read is mid-line
    out.lines()
        .find_map(|l| l.split_once("child-read=").map(|(_, v)| v))
        .unwrap_or_else(|| panic!("child printed no read: {out}"))
        .to_string()
}

#[test]
fn beside_a_live_writer_that_dropped_its_locks_another_process_reads_its_wal_and_removes_nothing() {
    let d = dir("live");
    let p = d.join("journal.sqlite");
    let mut w = Journal::open(&p).unwrap();
    // Not checkpointed: the value is only in the WAL, so reading it proves the inspector reads
    // uncheckpointed frames.
    w.set_meta("probe", b"in-wal").unwrap();
    let before = files(&d);
    let names: Vec<_> = before.iter().map(|f| f.0.as_str()).collect();
    assert!(
        names.contains(&"journal.sqlite-wal") && names.contains(&"journal.sqlite-shm"),
        "{names:?}"
    );
    // Read every file in the writer's process, the -shm too: this drops its POSIX locks.
    for e in fs::read_dir(&d).unwrap() {
        fs::read(e.unwrap().path()).unwrap();
    }

    assert_eq!(inspect_in_child(&p), "in-wal");
    assert_eq!(files(&d), before, "the inspector's close changed the writer's files");

    // The writer carries on: it writes, and a checkpoint (on a second connection, as the writer
    // has no checkpoint call of its own) moves the WAL into the database.
    w.set_meta("probe", b"after").unwrap();
    let c = Connection::open(&p).unwrap();
    let (busy, _, _): (i64, i64, i64) = c
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(busy, 0, "the checkpoint was blocked");
    drop(c);
    assert_eq!(inspect_in_child(&p), "after");
    drop(w);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn with_no_writer_and_no_index_it_still_reads() {
    let d = dir("cold");
    let p = d.join("journal.sqlite");
    {
        let mut w = Journal::open(&p).unwrap();
        w.set_meta("probe", b"cold").unwrap();
    }
    // The last writer's close checkpointed and removed the WAL and the index.
    assert!(!d.join("journal.sqlite-wal").exists() && !d.join("journal.sqlite-shm").exists());
    let j = Journal::open_inspect(&p).unwrap();
    assert_eq!(j.meta("probe").unwrap().as_deref(), Some(&b"cold"[..]));
    drop(j);
    let _ = fs::remove_dir_all(&d);
}

/// The failure the doc names: no index beside the journal, and a directory nobody may create
/// one in. It is refused, and nothing is created.
#[test]
fn with_no_index_in_a_read_only_directory_it_is_refused() {
    let d = dir("rodir");
    let p = d.join("journal.sqlite");
    drop(Journal::open(&p).unwrap());
    fs::set_permissions(&d, fs::Permissions::from_mode(0o500)).unwrap();
    // A privileged user (root) may create files whatever the mode; there the open succeeds.
    let privileged = fs::write(d.join("probe"), b"").is_ok();
    let _ = fs::remove_file(d.join("probe"));
    let r = Journal::open_inspect(&p);
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    if privileged {
        assert!(r.is_ok());
    } else {
        let e = r.err().expect("an index-less journal in a read-only directory opened");
        assert!(matches!(e, Error::Db(_)), "{e:?}");
    }
    let left: Vec<_> = files(&d).into_iter().map(|f| f.0).collect();
    assert!(!left.iter().any(|n| n.ends_with("-shm")), "{left:?}");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_missing_journal_is_refused_and_not_created() {
    let d = dir("missing");
    assert!(Journal::open_inspect(&d.join("journal.sqlite")).is_err());
    assert_eq!(files(&d), vec![], "nothing was created");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn an_uninitialised_journal_is_refused_untouched() {
    let d = dir("empty");
    let p = d.join("journal.sqlite");
    fs::write(&p, b"").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let before = files(&d);
    assert!(Journal::open_inspect(&p).is_err());
    assert_eq!(files(&d), before);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_loose_mode_is_refused_not_narrowed() {
    let d = dir("loose");
    let p = d.join("journal.sqlite");
    drop(Journal::open(&p).unwrap());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(Journal::open_inspect(&p), Err(Error::Permissions(_))));
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o644,
        "left as it was"
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn create_makes_a_journal_with_no_lock_that_the_inspector_then_reads() {
    let d = dir("create");
    let p = d.join("journal.sqlite");
    Journal::create(&p).unwrap();
    assert!(!d.join("journal.sqlite-lock").exists(), "create took a lock");
    let j = Journal::open_inspect(&p).unwrap();
    assert_eq!(j.meta("schema_version").unwrap(), Some(b"1".to_vec()));
    drop(j);
    let _ = fs::remove_dir_all(&d);
}

/// Not a check of its own: a cold inspect under umask 000, in a child because umask is per process.
#[test]
fn loose_umask_child() {
    let Some(p) = std::env::var_os(LOOSE_CHILD) else { return };
    rustix::process::umask(rustix::fs::Mode::empty());
    let j = Journal::open_inspect(Path::new(&p)).unwrap();
    println!(
        "child-read={}",
        String::from_utf8(j.meta("probe").unwrap().unwrap()).unwrap()
    );
}

/// a139 T3-d2b1 (red-keep SHOULD): a cold inspect creates the `-shm` index and an empty `-wal`.
/// Even under umask 000 they get the journal's owner and 0600, so the next writer is not locked
/// out of its own journal.
#[test]
fn a_cold_inspect_under_a_loose_umask_creates_only_owner_files_at_0600() {
    use std::os::unix::fs::MetadataExt;
    let d = dir("cold-umask");
    let p = d.join("journal.sqlite");
    {
        let mut w = Journal::open(&p).unwrap();
        w.set_meta("probe", b"cold").unwrap();
    }
    assert!(!d.join("journal.sqlite-shm").exists());
    let o = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "loose_umask_child", "--nocapture", "--test-threads=1"])
        .env(LOOSE_CHILD, &p)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success() && out.contains("child-read=cold"),
        "child: {out}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let owner = fs::metadata(&p).unwrap().uid();
    for e in fs::read_dir(&d).unwrap() {
        let m = fs::metadata(e.as_ref().unwrap().path()).unwrap();
        let name = e.unwrap().file_name();
        assert_eq!(m.uid(), owner, "{name:?}");
        assert_eq!(
            m.permissions().mode() & 0o077,
            0,
            "{name:?} is {:o}",
            m.permissions().mode()
        );
    }
    let _ = fs::remove_dir_all(&d);
}

/// a139 T3-d2b1 (red-keep SHOULD): after a cold inspect, a fresh writer opens the journal with
/// the files the inspector left, writes, reserves a step to sign, and a later inspect reads it.
#[test]
fn after_a_cold_inspect_a_writer_opens_and_writes_normally() {
    let d = dir("cold-then-write");
    let p = d.join("journal.sqlite");
    drop(Journal::open(&p).unwrap());
    let j = Journal::open_inspect(&p).unwrap();
    assert!(d.join("journal.sqlite-shm").exists(), "this case is the cold one");
    drop(j);
    let mut w = Journal::open(&p).unwrap();
    w.set_meta("probe", b"written").unwrap();
    w.reserve(&[7; 16], 1, 1_800_000_000).unwrap();
    assert_eq!(inspect_in_child(&p), "written");
    drop(w);
    let _ = fs::remove_dir_all(&d);
}
