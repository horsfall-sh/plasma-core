// SPDX-License-Identifier: AGPL-3.0-only

//! a139 §5 S14 steps 7 and 8 (slice T3-b): the checks of the handed-over state, the local cap,
//! the migration deferral and the rollback to the `.bak`. `/bin/sh` stands in for a sidecar
//! binary.

use plasma_core_sidecar::selfupdate::{
    self, ENV_LISTEN_FD, ENV_LOCK_FD, ENV_MCP_RESUME, ENV_STDIN_CARRY, ENV_UPGRADE_FROM, ENV_UPGRADE_SHA256, ExecPlan,
    FileId, HeldBinary, Inherited, LOCAL_CHECK_CAP, UpdateError, may_migrate, restore_name, rollback, rollback_target,
    within_cap,
};
use std::ffi::OsString;
use std::fs;
use std::os::fd::{AsFd, AsRawFd as _};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const SH: &str = "/bin/sh";

/// A fresh directory under the build's TMPDIR, removed on drop.
struct Dir(PathBuf);
impl Dir {
    fn new(tag: &str) -> Dir {
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let p = base.join(format!("wb-t3b-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

fn sh_at(path: &Path) {
    fs::copy(SH, path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// The sha256 the old process would have pinned for `path`.
fn dig(path: &Path) -> [u8; 32] {
    HeldBinary::open(path).unwrap().sha256()
}

fn id(path: &Path) -> FileId {
    FileId::of_path(path).unwrap()
}

type Env = Vec<(OsString, OsString)>;

/// More temporary names than one test binary ever takes, so a planted leftover is sure to sit
/// at the one a call picks.
const LEFTOVERS: u64 = 256;

fn env(pairs: &[(&str, String)]) -> Env {
    pairs
        .iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect()
}

/// A listening socket and a locked file, as step 6 hands them over.
struct Handover {
    _d: Dir,
    listen: UnixListener,
    lock: fs::File,
    shared_lock: fs::File,
    unlocked: fs::File,
    /// A connected `AF_UNIX` stream socket: a socket, but not listening.
    connected: (UnixStream, UnixStream),
    /// A listening socket of another family.
    tcp: std::net::TcpListener,
}

fn handover(tag: &str) -> Handover {
    let d = Dir::new(tag);
    let listen = UnixListener::bind(d.path("sock")).unwrap();
    let lock = fs::File::create(d.path("journal.lock")).unwrap();
    lock.try_lock().unwrap();
    let shared_lock = fs::File::create(d.path("shared.lock")).unwrap();
    shared_lock.try_lock_shared().unwrap();
    let unlocked = fs::File::create(d.path("other")).unwrap();
    Handover {
        _d: d,
        listen,
        lock,
        shared_lock,
        unlocked,
        connected: UnixStream::pair().unwrap(),
        tcp: std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    }
}

/// Step 6's value for `fd`: `<fd>:<dev>:<ino>`.
fn hv(fd: &impl AsFd) -> String {
    plasma_core_fdpass::handover_value(fd.as_fd()).unwrap()
}

fn good_env(h: &Handover) -> Vec<(&'static str, String)> {
    vec![
        (ENV_LISTEN_FD, hv(&h.listen)),
        (ENV_LOCK_FD, hv(&h.lock)),
        (ENV_MCP_RESUME, "2025-06-18".into()),
        (
            ENV_UPGRADE_FROM,
            "/opt/plasma-core/bin/plasma-core-sidecar.1.2.0.bak".into(),
        ),
    ]
}

#[test]
fn step7_accepts_what_step6_hands_over() {
    let h = handover("ok");
    let got = Inherited::check(&env(&good_env(&h))).unwrap();
    assert_eq!(got.listen.fd, h.listen.as_raw_fd());
    assert_eq!(got.lock.fd, h.lock.as_raw_fd());
    assert_eq!(got.carry, None);
    assert_eq!(got.mcp_resume, "2025-06-18");
    assert_eq!(
        got.upgrade_from,
        Path::new("/opt/plasma-core/bin/plasma-core-sidecar.1.2.0.bak")
    );
}

#[test]
fn step7_refuses_bad_inherited_state() {
    let h = handover("bad");
    let (listen, lock, other) = (hv(&h.listen), hv(&h.lock), hv(&h.unlocked));
    let (fd, dev, ino) = {
        let m = h
            .listen
            .as_fd()
            .try_clone_to_owned()
            .map(fs::File::from)
            .unwrap()
            .metadata()
            .unwrap();
        (h.listen.as_raw_fd(), m.dev(), m.ino())
    };
    // The lock's and another file's identity too: a number reused for a different file is refused
    // for every fd step 6 hands over, not only the socket (red-keep T3-b.2 SHOULD-1).
    let ident = |f: &fs::File| {
        let m = f.metadata().unwrap();
        (f.as_raw_fd(), m.dev(), m.ino())
    };
    let (kfd, kdev, kino) = ident(&h.lock);
    let (ofd, odev, oino) = ident(&h.unlocked);
    let with = |k: &'static str, v: String| {
        let mut e = good_env(&h);
        e.retain(|(x, _)| *x != k);
        e.push((k, v));
        env(&e)
    };
    let without = |k: &'static str| {
        let mut e = good_env(&h);
        e.retain(|(x, _)| *x != k);
        env(&e)
    };
    let cases: Vec<(&str, Env, &str)> = vec![
        ("no listen fd", without(ENV_LISTEN_FD), "not set"),
        ("no lock fd", without(ENV_LOCK_FD), "not set"),
        ("no MCP state", without(ENV_MCP_RESUME), "not set"),
        ("empty MCP state", with(ENV_MCP_RESUME, String::new()), "not set"),
        ("no rollback target", without(ENV_UPGRADE_FROM), "not set"),
        (
            "relative target",
            with(ENV_UPGRADE_FROM, "x.bak".into()),
            "not absolute",
        ),
        (
            "not a number",
            with(ENV_LISTEN_FD, "3a:1:2".into()),
            "is not <fd>:<dev>:<ino>",
        ),
        (
            "negative",
            with(ENV_LISTEN_FD, "-4:1:2".into()),
            "is not <fd>:<dev>:<ino>",
        ),
        (
            "a bare number",
            with(ENV_LISTEN_FD, fd.to_string()),
            "is not <fd>:<dev>:<ino>",
        ),
        ("stdio", with(ENV_LISTEN_FD, "1:1:2".into()), "names stdio"),
        ("closed fd", with(ENV_LISTEN_FD, "987654:1:2".into()), "987654"),
        (
            "another inode under the number",
            with(ENV_LISTEN_FD, format!("{fd}:{dev}:{}", ino + 1)),
            "not the handed-over",
        ),
        (
            "another device under the number",
            with(ENV_LISTEN_FD, format!("{fd}:{}:{ino}", dev + 1)),
            "not the handed-over",
        ),
        (
            "lock: another inode under the number",
            with(ENV_LOCK_FD, format!("{kfd}:{kdev}:{}", kino + 1)),
            "not the handed-over",
        ),
        (
            "lock: another device under the number",
            with(ENV_LOCK_FD, format!("{kfd}:{}:{kino}", kdev + 1)),
            "not the handed-over",
        ),
        (
            "carry: another inode under the number",
            with(ENV_STDIN_CARRY, format!("{ofd}:{odev}:{}", oino + 1)),
            "not the handed-over",
        ),
        (
            "carry: another device under the number",
            with(ENV_STDIN_CARRY, format!("{ofd}:{}:{oino}", odev + 1)),
            "not the handed-over",
        ),
        ("lock is a socket", with(ENV_LOCK_FD, listen.clone()), "repeat"),
        ("listen is a file", with(ENV_LISTEN_FD, other.clone()), "not a socket"),
        (
            "listen is connected, not listening",
            with(ENV_LISTEN_FD, hv(&h.connected.0)),
            "not a listening AF_UNIX stream socket",
        ),
        (
            "listen is TCP",
            with(ENV_LISTEN_FD, hv(&h.tcp)),
            "not a listening AF_UNIX stream socket",
        ),
        (
            "lock not held",
            with(ENV_LOCK_FD, other.clone()),
            "does not hold the lock",
        ),
        (
            "lock is shared, not exclusive",
            with(ENV_LOCK_FD, hv(&h.shared_lock)),
            "does not hold the lock",
        ),
        ("carry is a file", with(ENV_STDIN_CARRY, other.clone()), "not a memfd"),
        ("carry repeats", with(ENV_STDIN_CARRY, lock.clone()), "repeat"),
    ];
    for (what, e, want) in cases {
        match Inherited::check(&e) {
            Err(UpdateError::Inherited(why)) => assert!(why.contains(want), "{what}: {why}"),
            r => panic!("{what}: {r:?}"),
        }
    }
}

#[test]
fn the_local_cap_and_the_migration_deferral() {
    let t0 = Instant::now();
    assert!(within_cap("local checks", t0, LOCAL_CHECK_CAP).is_ok());
    let late = Instant::now() - Duration::from_millis(400);
    match within_cap("local checks", late, LOCAL_CHECK_CAP) {
        Err(UpdateError::OverBudget { what, cap, took }) => {
            assert_eq!(what, "local checks");
            assert_eq!(cap, Duration::from_millis(300));
            assert!(took >= Duration::from_millis(400));
        }
        r => panic!("{r:?}"),
    }
    // Under an upgrade, config.toml stays at schema 1 until step 7 has passed.
    assert!(may_migrate(&env(&[("HOME", "/h".into())])));
    assert!(!may_migrate(&env(&[(ENV_UPGRADE_FROM, "/x.bak".into())])));
}

#[test]
fn only_a_bak_of_the_name_is_a_rollback_target() {
    let d = Dir::new("target");
    let o = Dir::new("target-other");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"new");
    let bak = d.path("plasma-core-sidecar.1.2.0-rc1.bak");
    write(&bak, b"old");
    assert_eq!(rollback_target(&bak, &exe).unwrap(), "1.2.0-rc1");

    write(&o.path("plasma-core-sidecar.1.2.0.bak"), b"old");
    write(&d.path("plasma-core-other.1.2.0.bak"), b"old");
    write(&d.path("plasma-core-sidecar.1.2.0"), b"old");
    write(&d.path("plasma-core-sidecar..bak"), b"old");
    for bad in [
        o.path("plasma-core-sidecar.1.2.0.bak"),
        d.path("plasma-core-other.1.2.0.bak"),
        d.path("plasma-core-sidecar.1.2.0"),
        d.path("plasma-core-sidecar..bak"),
    ] {
        assert!(
            matches!(
                rollback_target(&bad, &exe),
                Err(UpdateError::BadRollback(_) | UpdateError::BadVersion(_))
            ),
            "{}",
            bad.display()
        );
    }
    let link = d.path("plasma-core-sidecar.1.1.0.bak");
    std::os::unix::fs::symlink(&bak, &link).unwrap();
    assert!(matches!(rollback_target(&link, &exe), Err(UpdateError::NotRegular(_))));
}

#[test]
fn restore_name_puts_the_bak_back_and_keeps_it() {
    let d = Dir::new("restore");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"new");
    let bak = d.path("plasma-core-sidecar.1.2.0.bak");
    write(&bak, b"old");
    let held = HeldBinary::open(&bak).unwrap();
    restore_name(&held, &bak, &exe).unwrap();
    assert_eq!(id(&exe), held.id());
    assert_eq!(id(&bak), held.id(), "the .bak stays");
    assert_eq!(fs::read(&exe).unwrap(), b"old");
    // A re-run is a no-op.
    restore_name(&held, &bak, &exe).unwrap();

    // S-1: a temporary name another process may be using is never touched, and none of ours
    // is left behind.
    let d = Dir::new("restore-tmp");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"new");
    let bak = d.path("plasma-core-sidecar.1.2.0.bak");
    write(&bak, b"old");
    let foreign = std::process::id() + 1;
    let theirs = [
        d.path(".plasma-core-sidecar.rollback.tmp"),
        d.path(".plasma-core-sidecar.1.0.rollback.tmp"),
        // red-keep T3-b.1 SHOULD: the current format, under another pid.
        d.path(&format!(".plasma-core-sidecar.{foreign}.0.rollback.tmp")),
    ];
    // red-keep T3-b.1 NIT: a leftover of this pid at the name the call picks (a crashed process
    // whose pid was reused) is removed, not failed on. The counter is process-wide, so plant
    // every value this test binary can reach.
    let ours: Vec<PathBuf> = (0..LEFTOVERS)
        .map(|n| d.path(&format!(".plasma-core-sidecar.{}.{n}.rollback.tmp", std::process::id())))
        .collect();
    for t in &ours {
        write(t, b"leftover");
    }
    for t in &theirs {
        write(t, b"theirs");
    }
    let held = HeldBinary::open(&bak).unwrap();
    restore_name(&held, &bak, &exe).unwrap();
    assert_eq!(fs::read(&exe).unwrap(), b"old");
    for t in &theirs {
        assert_eq!(fs::read(t).unwrap(), b"theirs", "{} was touched", t.display());
    }
    let mut left: Vec<String> = fs::read_dir(&d.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    let gone = ours.iter().filter(|t| !t.exists()).count();
    assert_eq!(
        gone, 1,
        "exactly the leftover at the picked name is used and renamed away"
    );
    left.retain(|n| !n.starts_with(&format!(".plasma-core-sidecar.{}.", std::process::id())));
    left.sort();
    let mut want = vec![
        ".plasma-core-sidecar.1.0.rollback.tmp".to_string(),
        format!(".plasma-core-sidecar.{foreign}.0.rollback.tmp"),
        ".plasma-core-sidecar.rollback.tmp".to_string(),
    ];
    want.sort();
    assert_eq!(left, want);

    // A .bak swapped after it was held is refused, and the name is untouched.
    let d = Dir::new("restore-swap");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"new");
    let bak = d.path("plasma-core-sidecar.1.2.0.bak");
    write(&bak, b"old");
    let held = HeldBinary::open(&bak).unwrap();
    write(&d.path("evil"), b"evil");
    fs::rename(d.path("evil"), &bak).unwrap();
    assert!(matches!(restore_name(&held, &bak, &exe), Err(UpdateError::NotHeld(_))));
    assert_eq!(fs::read(&exe).unwrap(), b"new");
}

/// The rollback replaces the process, so it runs in a child: this test binary re-run with
/// `T3B_ROLLBACK_CHILD` set, filtered to [`rollback_child`].
#[test]
fn rollback_runs_the_bak_with_the_original_argv_and_no_handover_env() {
    let d = Dir::new("rollback");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"the new binary that failed step 7");
    let bak = d.path("plasma-core-sidecar.1.2.0.bak");
    sh_at(&bak);
    let bak_id = id(&bak);
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["rollback_child", "--exact", "--nocapture", "--test-threads=1"])
        .env("T3B_ROLLBACK_CHILD", &d.0)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "child failed: {stdout}\n{stderr}");
    let line = stdout
        .lines()
        .find_map(|l| l.find("T3B|").map(|i| &l[i..]))
        .unwrap_or_else(|| panic!("no T3B line: {stdout}\n{stderr}"));
    let f: Vec<&str> = line.split('|').collect();
    assert_eq!(f[1], "/opt/plasma-core/bin/plasma-core-sidecar -c", "argv: {line}");
    assert_eq!(f[2], "kept", "the plan's env: {line}");
    assert_eq!(f[3], "scrubbed", "no handover env: {line}");
    let name = fs::canonicalize(&exe).unwrap();
    assert_eq!(
        f[4],
        name.to_str().unwrap(),
        "current_exe is the name, not the .bak: {line}"
    );
    assert_eq!(id(&exe), bak_id, "the name is the .bak again");
    assert_eq!(id(&bak), bak_id, "the .bak stays");
}

#[test]
fn rollback_child() {
    let Some(dir) = std::env::var_os("T3B_ROLLBACK_CHILD") else {
        return; // only meaningful as the child of the test above
    };
    let dir = PathBuf::from(dir);
    let exe = dir.join("plasma-core-sidecar");
    let bak = dir.join("plasma-core-sidecar.1.2.0.bak");
    let script = "printf 'T3B|%s|%s|%s|%s\\n' \
        \"$(tr '\\0' ' ' </proc/$$/cmdline | sed 's/ $//; s/ -c .*/ -c/')\" \
        \"${KEEP:-lost}\" \
        \"${PLASMA_CORE_LISTEN_FD:-}${PLASMA_CORE_LOCK_FD:-}${PLASMA_CORE_STDIN_CARRY:-}${PLASMA_CORE_MCP_RESUME:-}${PLASMA_CORE_UPGRADE_FROM:-scrubbed}\" \
        \"$(readlink /proc/$$/exe)\"";
    let mut env = vec![
        (OsString::from("KEEP"), OsString::from("kept")),
        (OsString::from("PATH"), std::env::var_os("PATH").unwrap_or_default()),
    ];
    for k in selfupdate::HANDOVER_ENV {
        env.push((k.into(), "7".into()));
    }
    let plan = ExecPlan {
        argv: vec![
            "/opt/plasma-core/bin/plasma-core-sidecar".into(),
            "-c".into(),
            script.into(),
        ],
        env,
        inherit: vec![],
    };
    let err = rollback(&bak, &dig(&bak), &exe, &plan);
    panic!("rollback returned: {err}");
}

#[test]
fn rollback_refuses_before_touching_the_name() {
    let d = Dir::new("rollback-refuse");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"new");
    let bak = d.path("plasma-core-sidecar.1.2.0.bak");
    sh_at(&bak);
    let plan = |argv0: &str| ExecPlan {
        argv: vec![argv0.into()],
        env: vec![],
        inherit: vec![],
    };
    // The .bak path is never argv[0] (knights-watch MUST-2).
    let e = rollback(&bak, &[0; 32], &exe, &plan(bak.to_str().unwrap()));
    assert!(matches!(e, UpdateError::BadArgv0(_)), "{e}");
    // A .bak that group can write is not run.
    fs::set_permissions(&bak, fs::Permissions::from_mode(0o775)).unwrap();
    let e = rollback(&bak, &[0; 32], &exe, &plan("plasma-core-sidecar"));
    assert!(matches!(e, UpdateError::Writable { .. }), "{e}");
    // A target outside the name's pattern is not run.
    let e = rollback(&exe, &[0; 32], &exe, &plan("plasma-core-sidecar"));
    assert!(matches!(e, UpdateError::BadRollback(_)), "{e}");
    assert_eq!(fs::read(&exe).unwrap(), b"new", "the name is untouched");
}

/// red-keep: step 7 refuses a hostile or garbled PLASMA_CORE_UPGRADE_FROM itself, before any exec.
#[test]
fn step7_refuses_a_bad_upgrade_from() {
    let d = Dir::new("early");
    let exe = d.path("x-sidecar");
    sh_at(&exe);
    let good = d.path("x-sidecar.1.2.3.bak");
    sh_at(&good);
    let other = Dir::new("early-foreign");
    let foreign = other.path("x-sidecar.1.2.3.bak");
    sh_at(&foreign);
    let at = |v: &str| env(&[(ENV_UPGRADE_FROM, v.to_string()), (ENV_UPGRADE_SHA256, "ab".repeat(32))]);
    assert_eq!(
        selfupdate::check_upgrade_from(&at(good.to_str().unwrap()), &exe).unwrap(),
        "1.2.3"
    );
    let bad = [
        ("relative", "x-sidecar.1.2.3.bak".to_string()),
        (
            "dotdot version",
            d.path("x-sidecar...bak").to_str().unwrap().to_string(),
        ),
        (
            "separator in version",
            d.path("x-sidecar.1/2.bak").to_str().unwrap().to_string(),
        ),
        ("foreign dir", foreign.to_str().unwrap().to_string()),
        (
            "wrong name",
            d.path("y-sidecar.1.2.3.bak").to_str().unwrap().to_string(),
        ),
        (
            "no .bak suffix",
            d.path("x-sidecar.1.2.3").to_str().unwrap().to_string(),
        ),
        (
            "missing file",
            d.path("x-sidecar.9.9.9.bak").to_str().unwrap().to_string(),
        ),
    ];
    for (what, v) in bad {
        match selfupdate::check_upgrade_from(&at(&v), &exe) {
            Err(UpdateError::BadRollback(_) | UpdateError::BadVersion(_) | UpdateError::Io { .. }) => {}
            r => panic!("{what}: {r:?}"),
        }
    }
    assert!(matches!(
        selfupdate::check_upgrade_from(&env(&[]), &exe),
        Err(UpdateError::Inherited(_))
    ));
}

/// S1: an empty argv is refused before the name is touched, as the exec would refuse it.
#[test]
fn rollback_with_an_empty_argv_refuses_before_touching_the_name() {
    let d = Dir::new("rollback-noargv");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"new");
    let bak = d.path("plasma-core-sidecar.1.2.0.bak");
    sh_at(&bak);
    let plan = ExecPlan {
        argv: vec![],
        env: vec![],
        inherit: vec![],
    };
    let e = rollback(&bak, &[0; 32], &exe, &plan);
    assert!(matches!(e, UpdateError::BadPlan(_)), "{e}");
    assert_eq!(fs::read(&exe).unwrap(), b"new", "the name is untouched");
}

/// S2: a symlink is never opened as a binary.
#[test]
fn a_symlink_is_not_opened_as_a_held_binary() {
    let d = Dir::new("nofollow");
    let real = d.path("real-sidecar");
    sh_at(&real);
    let link = d.path("link-sidecar");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(HeldBinary::open(&real).is_ok());
    assert!(HeldBinary::open(&link).is_err(), "O_NOFOLLOW refuses a symlink");
}

/// S4: a failed rename in restore_name leaves no temporary link beside the name.
#[test]
fn a_failed_restore_leaves_no_temporary_link() {
    let d = Dir::new("restore-fail");
    let bak = d.path("plasma-core-sidecar.1.2.0.bak");
    sh_at(&bak);
    let held = HeldBinary::open(&bak).unwrap();
    // A non-empty directory at the name: the rename onto it fails.
    let exe = d.path("plasma-core-sidecar");
    fs::create_dir(&exe).unwrap();
    write(&exe.join("x"), b"x");
    let before: Vec<_> = fs::read_dir(d.path(""))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(restore_name(&held, &bak, &exe).is_err());
    let mut after: Vec<_> = fs::read_dir(d.path(""))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let mut before = before;
    before.sort();
    after.sort();
    assert_eq!(before, after, "no temporary link is left behind");
}

/// H1: a `.bak` that no longer hashes to the digest the old process pinned is never executed, and
/// the name is not touched.
#[test]
fn rollback_refuses_a_bak_that_changed_since_it_was_pinned() {
    let d = Dir::new("rollback-pin");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"new");
    let bak = d.path("plasma-core-sidecar.1.2.0.bak");
    sh_at(&bak);
    let pinned = dig(&bak);
    // Replaced by another file with the same name and mode (the owner can do this).
    fs::remove_file(&bak).unwrap();
    fs::write(&bak, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&bak, fs::Permissions::from_mode(0o755)).unwrap();
    let plan = ExecPlan {
        argv: vec!["plasma-core-sidecar".into()],
        env: vec![],
        inherit: vec![],
    };
    let e = rollback(&bak, &pinned, &exe, &plan);
    assert!(matches!(e, UpdateError::Sha256Mismatch { .. }), "{e}");
    assert_eq!(fs::read(&exe).unwrap(), b"new", "the name is untouched");
}

/// L2: a `.bak` without an execute bit is refused before the name changes.
#[test]
fn rollback_refuses_a_bak_that_is_not_executable() {
    let d = Dir::new("rollback-noexec");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"new");
    let bak = d.path("plasma-core-sidecar.1.2.0.bak");
    sh_at(&bak);
    fs::set_permissions(&bak, fs::Permissions::from_mode(0o644)).unwrap();
    let plan = ExecPlan {
        argv: vec!["plasma-core-sidecar".into()],
        env: vec![],
        inherit: vec![],
    };
    let e = rollback(&bak, &dig(&bak), &exe, &plan);
    assert!(matches!(e, UpdateError::BadRollback(_)), "{e}");
    assert_eq!(fs::read(&exe).unwrap(), b"new", "the name is untouched");
}

/// Syrio nit: a mode with an execute bit that the current user cannot use (here group and other
/// only, on a file this user owns) is refused before the name changes. Skipped as root, where any
/// execute bit counts.
#[test]
fn rollback_refuses_a_bak_the_owner_cannot_exec() {
    use std::os::unix::fs::MetadataExt as _;
    let d = Dir::new("rollback-ownerx");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"new");
    let bak = d.path("plasma-core-sidecar.1.2.0.bak");
    sh_at(&bak);
    fs::set_permissions(&bak, fs::Permissions::from_mode(0o611)).unwrap();
    if fs::metadata(&bak).unwrap().uid() == 0 {
        return;
    }
    let plan = ExecPlan {
        argv: vec!["plasma-core-sidecar".into()],
        env: vec![],
        inherit: vec![],
    };
    let e = rollback(&bak, &dig(&bak), &exe, &plan);
    assert!(matches!(e, UpdateError::BadRollback(_)), "{e}");
    assert_eq!(fs::read(&exe).unwrap(), b"new", "the name is untouched");
}

/// H1: the pin in the environment is required and must be 64 lower-case hex digits.
#[test]
fn the_upgrade_pin_is_required_and_strict() {
    let want = selfupdate::sha256_hex(&[0xab; 32]);
    let at = |v: &str| env(&[(ENV_UPGRADE_SHA256, v.to_string())]);
    assert_eq!(selfupdate::upgrade_digest(&at(&want)).unwrap(), [0xab; 32]);
    assert!(selfupdate::upgrade_digest(&env(&[])).is_err(), "unset");
    assert!(selfupdate::upgrade_digest(&at(&want[..62])).is_err(), "short");
    assert!(
        selfupdate::upgrade_digest(&at(&want.to_uppercase())).is_err(),
        "upper case"
    );
    assert!(
        selfupdate::upgrade_digest(&at(&format!("{}zz", &want[..62]))).is_err(),
        "not hex"
    );
}

/// S5: a FIFO at the path is refused as not regular; it does not hang the open.
#[test]
fn a_fifo_is_refused_without_hanging() {
    let d = Dir::new("fifo");
    let p = d.path("plasma-core-sidecar.fifo");
    let ok = Command::new("mkfifo")
        .arg(&p)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(ok, "mkfifo");
    let e = HeldBinary::open(&p).unwrap_err();
    assert!(matches!(e, UpdateError::NotRegular(_)), "{e}");
}
