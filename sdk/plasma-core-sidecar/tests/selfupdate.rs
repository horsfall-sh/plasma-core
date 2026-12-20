// SPDX-License-Identifier: AGPL-3.0-only

//! a139 §5 S14 mechanics (slice T3-a): the held fd, the `.bak` links, the install rename and
//! the exec of the held bytes. `/bin/sh` stands in for a sidecar binary: what is under test is
//! which bytes run, with which argv and fds, not what they do.

use plasma_core_sidecar::selfupdate::{
    self, BAK_KEEP, ExecPlan, FileId, HeldBinary, UpdateError, compare_versions, hash_fd, install, is_cloexec,
    keep_bak, keep_bak_sparing, set_cloexec,
};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const SH: &str = "/bin/sh";

/// A fresh directory under the build's TMPDIR, removed on drop.
struct Dir(PathBuf);
impl Dir {
    fn new(tag: &str) -> Dir {
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let p = base.join(format!("wb-t3a-{tag}-{}", std::process::id()));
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

fn sha_of(path: &Path) -> [u8; 32] {
    hash_fd(&fs::File::open(path).unwrap()).unwrap()
}

/// Writes a file with an explicit mode, so the umask of the test run cannot decide whether
/// [`HeldBinary::open`] accepts it.
fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn write(path: &Path, bytes: &[u8]) {
    write_mode(path, bytes, 0o644);
}

/// A copy of `/bin/sh` at `path`, mode 0755: the stand-in sidecar binary.
fn sh_at(path: &Path) {
    fs::copy(SH, path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn id(path: &Path) -> FileId {
    FileId::of_path(path).unwrap()
}

#[test]
fn held_fd_runs_the_verified_bytes_after_a_swap() {
    let d = Dir::new("swap");
    let new = d.path("plasma-core-sidecar.new");
    sh_at(&new);
    let want = sha_of(Path::new(SH));
    let held = HeldBinary::open_verified(&new, &want).unwrap();

    // Swapped file (fixture): another file is renamed over `.new` after step 1.
    let evil = d.path("evil");
    write(&evil, b"#!/bin/sh\necho EVIL\n");
    fs::rename(&evil, &new).unwrap();

    assert_eq!(held.sha256(), want);
    held.recheck()
        .expect("a rename over the name does not reach the held inode");
    let out = held
        .preflight(
            OsStr::new("plasma-core-sidecar"),
            &[OsStr::new("-c"), OsStr::new("echo held-ok")],
            Duration::from_secs(10),
        )
        .unwrap();
    assert_eq!(out.trim(), "held-ok");
}

#[test]
fn wrong_sha256_is_refused() {
    let d = Dir::new("sha");
    let new = d.path("plasma-core-sidecar.new");
    sh_at(&new);
    let err = HeldBinary::open_verified(&new, &[0u8; 32]).unwrap_err();
    assert!(matches!(err, UpdateError::Sha256Mismatch { .. }), "{err}");
}

#[test]
fn a_write_into_the_held_inode_is_caught_before_exec() {
    let d = Dir::new("inplace");
    let new = d.path("plasma-core-sidecar.new");
    sh_at(&new);
    let held = HeldBinary::open(&new).unwrap();
    // Same inode, different bytes: only the re-hash can see this.
    let mut f = fs::OpenOptions::new().write(true).open(&new).unwrap();
    f.write_all(b"\x7fELF-tampered").unwrap();
    drop(f);
    let plan = ExecPlan {
        argv: vec![OsString::from("plasma-core-sidecar")],
        env: vec![],
        inherit: vec![],
    };
    let err = held.exec(&plan);
    assert!(matches!(err, UpdateError::ChangedSinceVerify { .. }), "{err}");
    let err = held
        .preflight(OsStr::new("plasma-core-sidecar"), &[], Duration::from_secs(1))
        .unwrap_err();
    assert!(matches!(err, UpdateError::ChangedSinceVerify { .. }), "{err}");
}

#[test]
fn argv0_must_end_in_sidecar() {
    let d = Dir::new("argv0");
    let new = d.path("plasma-core-sidecar.new");
    sh_at(&new);
    let held = HeldBinary::open(&new).unwrap();
    for bad in ["plasma-core-sidecar.1.2.0.bak", "/proc/self/fd/3", ""] {
        let plan = ExecPlan {
            argv: vec![OsString::from(bad)],
            env: vec![],
            inherit: vec![],
        };
        assert!(matches!(held.exec(&plan), UpdateError::BadArgv0(_)), "{bad:?}");
    }
    let empty = ExecPlan {
        argv: vec![],
        env: vec![],
        inherit: vec![],
    };
    assert!(matches!(held.exec(&empty), UpdateError::BadPlan(_)));
}

#[test]
fn preflight_failures_and_the_cap() {
    let d = Dir::new("pre");
    let new = d.path("plasma-core-sidecar.new");
    sh_at(&new);
    let held = HeldBinary::open(&new).unwrap();
    let argv0 = OsStr::new("plasma-core-sidecar");
    // Bad binary (fixture): it exits 1 at start.
    let e = held
        .preflight(
            argv0,
            &[OsStr::new("-c"), OsStr::new("echo no-config >&2; exit 1")],
            Duration::from_secs(10),
        )
        .unwrap_err();
    assert!(
        e.to_string().starts_with("selfcheck ") && e.to_string().contains("no-config"),
        "{e}"
    );
    let t0 = std::time::Instant::now();
    let e = held
        .preflight(
            argv0,
            &[OsStr::new("-c"), OsStr::new("sleep 30")],
            Duration::from_millis(300),
        )
        .unwrap_err();
    assert!(e.to_string().contains("timed out"), "{e}");
    assert!(t0.elapsed() < Duration::from_secs(5), "the cap killed the child");
    // A grandchild that keeps the pipes open is killed with its group, so neither the cap nor
    // a clean exit waits on it (red-keep S-4).
    let t0 = std::time::Instant::now();
    let e = held
        .preflight(
            argv0,
            &[OsStr::new("-c"), OsStr::new("sleep 30 & sleep 30")],
            Duration::from_millis(300),
        )
        .unwrap_err();
    assert!(e.to_string().contains("timed out"), "{e}");
    assert!(t0.elapsed() < Duration::from_secs(5), "the group was killed");
    let t0 = std::time::Instant::now();
    let out = held
        .preflight(
            argv0,
            &[OsStr::new("-c"), OsStr::new("sleep 30 & echo quick")],
            Duration::from_secs(10),
        )
        .unwrap();
    assert_eq!(out.trim(), "quick");
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "a lingering grandchild is not waited on"
    );
}

#[test]
fn only_this_uid_may_write_the_held_file() {
    let d = Dir::new("mode");
    let new = d.path("plasma-core-sidecar.new");
    sh_at(&new);
    for mode in [0o775, 0o757, 0o666] {
        fs::set_permissions(&new, fs::Permissions::from_mode(mode)).unwrap();
        let err = HeldBinary::open(&new).unwrap_err();
        assert!(matches!(err, UpdateError::Writable { .. }), "{mode:o}: {err}");
    }
    fs::set_permissions(&new, fs::Permissions::from_mode(0o755)).unwrap();
    HeldBinary::open(&new).unwrap();
}

/// One update as steps 3 and 4 do it: link the running binary, then install the held `.new`.
fn update(d: &Dir, exe: &Path, running_version: &str, new_bytes: &[u8]) -> PathBuf {
    let new = d.path("plasma-core-sidecar.new");
    write(&new, new_bytes);
    let running = id(exe);
    let o = keep_bak(exe, running_version, running).unwrap();
    assert_eq!(id(&o.bak), running, "the .bak is the running inode");
    let held = HeldBinary::open(&new).unwrap();
    install(&held, &new, exe).unwrap();
    assert_eq!(id(exe), held.id(), "the name is the held inode");
    o.bak
}

#[test]
fn keep_bak_links_and_keeps_two() {
    let d = Dir::new("bak");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"v1.0.0");
    let first = id(&exe);
    let o = keep_bak(&exe, "1.0.0", first).unwrap();
    assert_eq!(o.bak, d.path("plasma-core-sidecar.1.0.0.bak"));
    assert_eq!(id(&o.bak), first);
    // A re-run is a no-op.
    assert_eq!(keep_bak(&exe, "1.0.0", first).unwrap(), o);

    // Installed in order 1.0.0 -> 1.2.0-rc2 -> 1.2.0-rc10 -> 1.10.0; each step links the
    // version that was running.
    let mut ids = vec![];
    for (running, next) in [
        ("1.0.0", "1.2.0-rc2"),
        ("1.2.0-rc2", "1.2.0-rc10"),
        ("1.2.0-rc10", "1.10.0"),
    ] {
        ids.push((running, id(&exe)));
        update(&d, &exe, running, next.as_bytes());
    }
    let mut baks: Vec<String> = fs::read_dir(&d.0)
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().into_string().ok())
        .filter(|n| n.ends_with(".bak"))
        .collect();
    baks.sort();
    assert_eq!(baks.len(), BAK_KEEP);
    // The one just made, plus the newest other version (rc10 beats rc2, which beats 1.0.0).
    assert_eq!(
        baks,
        [
            "plasma-core-sidecar.1.2.0-rc10.bak",
            "plasma-core-sidecar.1.2.0-rc2.bak"
        ]
    );
    for (v, want) in &ids[1..] {
        assert_eq!(id(&d.path(&format!("plasma-core-sidecar.{v}.bak"))), *want, "{v}");
    }
    assert_eq!(fs::read(&exe).unwrap(), b"1.10.0");
}

/// A rollback asks for a `.bak` older than the ones pruning keeps: it must survive step 3.
#[test]
fn keep_bak_sparing_keeps_the_requested_bak() {
    let d = Dir::new("spare");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"v1.2.0");
    for v in ["0.9.0", "1.0.0", "1.1.0"] {
        write(&d.path(&format!("plasma-core-sidecar.{v}.bak")), v.as_bytes());
    }
    let asked = d.path("plasma-core-sidecar.0.9.0.bak");
    let o = keep_bak_sparing(&exe, "1.2.0", id(&exe), Some(&asked)).unwrap();
    assert_eq!(o.pruned, [d.path("plasma-core-sidecar.1.0.0.bak")]);
    assert_eq!(fs::read(&asked).unwrap(), b"0.9.0");
    assert!(d.path("plasma-core-sidecar.1.1.0.bak").exists());
}

#[test]
fn keep_bak_replaces_a_stale_bak_of_the_same_version() {
    let d = Dir::new("stale");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"current");
    write(&d.path("plasma-core-sidecar.1.0.0.bak"), b"something else");
    let o = keep_bak(&exe, "1.0.0", id(&exe)).unwrap();
    assert_eq!(fs::read(&o.bak).unwrap(), b"current");
    assert_eq!(id(&o.bak), id(&exe));
}

/// red-keep T3-b S-1: the link is made at a name of this process's own, so another updater's
/// temporary file in the same directory is never removed or renamed, and none is left behind.
#[test]
fn keep_bak_never_touches_another_processes_tmp() {
    let d = Dir::new("tmp");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"current");
    let pid = std::process::id();
    let theirs = [
        d.path(".plasma-core-sidecar.1.0.0.bak.tmp"),
        // red-keep T3-b.1 SHOULD: the current format, under another pid.
        d.path(&format!(".plasma-core-sidecar.{}.0.1.0.0.bak.tmp", pid + 1)),
    ];
    for t in &theirs {
        write(t, b"theirs");
    }
    // red-keep T3-b.1 NIT: a leftover of this pid at the picked name is removed, not failed on.
    // The counter is process-wide, so plant every value this test binary can reach.
    let ours: Vec<PathBuf> = (0..256)
        .map(|n| d.path(&format!(".plasma-core-sidecar.{pid}.{n}.1.0.0.bak.tmp")))
        .collect();
    for t in &ours {
        write(t, b"leftover");
    }
    let o = keep_bak(&exe, "1.0.0", id(&exe)).unwrap();
    assert_eq!(id(&o.bak), id(&exe));
    for t in &theirs {
        assert_eq!(fs::read(t).unwrap(), b"theirs", "{} was touched", t.display());
    }
    assert_eq!(
        ours.iter().filter(|t| !t.exists()).count(),
        1,
        "only the picked leftover goes"
    );
    let tmps = fs::read_dir(&d.0)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".tmp"))
        .count();
    assert_eq!(tmps, theirs.len() + ours.len() - 1, "nothing else is left");
}

/// red-keep T3-a MUST-2: the rollback target is the running binary, whatever the name holds.
#[test]
fn keep_bak_only_ever_links_the_running_binary() {
    let d = Dir::new("running");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"old");
    let running = id(&exe);
    // Steps 3 and 4 succeed, the exec fails, the update is retried: the name now holds the new
    // binary, and the .bak must stay the old one.
    let bak = update(&d, &exe, "1.0.0", b"new");
    let o = keep_bak(&exe, "1.0.0", running).unwrap();
    assert_eq!(o.bak, bak);
    assert_eq!(id(&bak), running);
    assert_eq!(fs::read(&bak).unwrap(), b"old");

    // A name swapped with no .bak yet is refused, and nothing is linked.
    let d = Dir::new("running2");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"old");
    let running = id(&exe);
    // The running binary stays alive, as it does while it runs, so its inode number is not
    // reused by a file this test creates.
    fs::hard_link(&exe, d.path("still-running")).unwrap();
    write(&d.path("other"), b"swapped");
    fs::rename(d.path("other"), &exe).unwrap();
    let err = keep_bak(&exe, "1.0.0", running).unwrap_err();
    assert!(matches!(err, UpdateError::NotRunning(_)), "{err}");
    assert!(!d.path("plasma-core-sidecar.1.0.0.bak").exists());
    // A stale .bak is not replaced by a name that is not running either.
    write(&d.path("plasma-core-sidecar.1.0.0.bak"), b"stale");
    let err = keep_bak(&exe, "1.0.0", running).unwrap_err();
    assert!(matches!(err, UpdateError::NotRunning(_)), "{err}");
    assert_eq!(fs::read(d.path("plasma-core-sidecar.1.0.0.bak")).unwrap(), b"stale");
    // A symlink at the name is not a regular file (S-2).
    fs::remove_file(&exe).unwrap();
    std::os::unix::fs::symlink(d.path("plasma-core-sidecar.1.0.0.bak"), &exe).unwrap();
    let err = keep_bak(&exe, "1.0.0", running).unwrap_err();
    assert!(matches!(err, UpdateError::NotRegular(_)), "{err}");
}

#[test]
fn bad_versions_cannot_name_a_file() {
    let d = Dir::new("ver");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"x");
    for v in ["", "../x", "a/b", ".hidden", "1 2", &"9".repeat(65)] {
        assert!(
            matches!(keep_bak(&exe, v, id(&exe)), Err(UpdateError::BadVersion(_))),
            "{v:?}"
        );
    }
}

#[test]
fn install_is_one_directory_only() {
    let d = Dir::new("inst");
    let e = Dir::new("inst-other");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"old");
    let new = e.path("plasma-core-sidecar.new");
    write(&new, b"new");
    let held = HeldBinary::open(&new).unwrap();
    assert!(matches!(install(&held, &new, &exe), Err(UpdateError::BadPlan(_))));
    let new = d.path("plasma-core-sidecar.new");
    write(&new, b"new");
    let held = HeldBinary::open(&new).unwrap();
    install(&held, &new, &exe).unwrap();
    assert_eq!(fs::read(&exe).unwrap(), b"new");
    assert!(!new.exists());
}

/// red-keep T3-a MUST-1: what is installed is what was held and hashed.
#[test]
fn install_refuses_a_new_that_is_not_the_held_file() {
    let d = Dir::new("inst-swap");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"old");
    let new = d.path("plasma-core-sidecar.new");
    write(&new, b"verified");
    let held = HeldBinary::open(&new).unwrap();
    // Swapped file (fixture): another file is renamed over `.new` after step 1.
    write(&d.path("evil"), b"evil");
    fs::rename(d.path("evil"), &new).unwrap();
    let err = install(&held, &new, &exe).unwrap_err();
    assert!(matches!(err, UpdateError::NotHeld(_)), "{err}");
    assert_eq!(fs::read(&exe).unwrap(), b"old", "the name is untouched");
    // A symlink to the held file is not the held file either.
    fs::remove_file(&new).unwrap();
    write(&d.path("held"), b"verified");
    let held = HeldBinary::open(&d.path("held")).unwrap();
    std::os::unix::fs::symlink(d.path("held"), &new).unwrap();
    let err = install(&held, &new, &exe).unwrap_err();
    assert!(matches!(err, UpdateError::NotRegular(_)), "{err}");
    assert_eq!(fs::read(&exe).unwrap(), b"old");
}

/// S6: a held file whose bytes moved after the open is not installed, and the name is untouched.
#[test]
fn install_refuses_bytes_that_changed_since_the_hash() {
    let d = Dir::new("inst-moved");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"old");
    let new = d.path("plasma-core-sidecar.new");
    write(&new, b"verified");
    let held = HeldBinary::open(&new).unwrap();
    // Same inode, other bytes: a write into the file after step 1.
    fs::OpenOptions::new()
        .write(true)
        .open(&new)
        .unwrap()
        .write_all(b"EVIL")
        .unwrap();
    let err = install(&held, &new, &exe).unwrap_err();
    assert!(matches!(err, UpdateError::ChangedSinceVerify { .. }), "{err}");
    assert_eq!(fs::read(&exe).unwrap(), b"old", "the name is untouched");
}

/// S6: no private link is left behind by an install, a refused one included.
#[test]
fn install_leaves_no_temporary_link() {
    let d = Dir::new("inst-nolink");
    let exe = d.path("plasma-core-sidecar");
    write(&exe, b"old");
    let new = d.path("plasma-core-sidecar.new");
    write(&new, b"new");
    let held = HeldBinary::open(&new).unwrap();
    install(&held, &new, &exe).unwrap();
    let left: Vec<_> = fs::read_dir(&d.0).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(left, vec![OsString::from("plasma-core-sidecar")], "{left:?}");
}

#[test]
fn version_order() {
    use std::cmp::Ordering::*;
    assert_eq!(compare_versions("1.10.0", "1.9.9"), Greater);
    assert_eq!(compare_versions("1.2.0-rc1", "1.2.0"), Less);
    assert_eq!(compare_versions("1.2.0-rc10", "1.2.0-rc2"), Greater);
    assert_eq!(compare_versions("1.2.0-rc.10", "1.2.0-rc.9"), Greater);
    assert_eq!(compare_versions("1.2.0-beta", "1.2.0-alpha"), Greater);
    assert_eq!(compare_versions("1.2.0+abc", "1.2.0"), Equal);
    assert_eq!(compare_versions("dev", "0.0.1"), Less);
}

#[test]
fn scrub_removes_every_handover_variable() {
    let mut env: Vec<(OsString, OsString)> = selfupdate::HANDOVER_ENV
        .iter()
        .map(|k| (OsString::from(k), OsString::from("1")))
        .collect();
    env.push(("HOME".into(), "/h".into()));
    selfupdate::scrub_handover_env(&mut env);
    assert_eq!(env, vec![(OsString::from("HOME"), OsString::from("/h"))]);
}

/// The exec itself replaces the process, so it runs in a child: this test binary re-run with
/// `T3A_EXEC_CHILD` set, filtered to [`exec_child`].
#[test]
fn exec_keeps_argv_env_and_only_the_named_fds() {
    let d = Dir::new("exec");
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["exec_child", "--exact", "--nocapture", "--test-threads=1"])
        .env("T3A_EXEC_CHILD", &d.0)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "child failed: {stdout}\n{stderr}");
    // The harness prints `test exec_child ... ` with no newline before the exec, so the
    // shell's line lands after it.
    let line = stdout
        .lines()
        .find_map(|l| l.find("T3A|").map(|i| &l[i..]))
        .unwrap_or_else(|| panic!("no T3A line: {stdout}\n{stderr}"));
    let f: Vec<&str> = line.split('|').collect();
    // argv[0] is the original one, never the fd path; the env is exactly the plan's.
    assert_eq!(f[1], "/opt/plasma-core/bin/plasma-core-sidecar -c", "argv: {line}");
    assert_eq!(f[2], "plan-env", "env: {line}");
    assert_eq!(f[3], "unset", "no other env: {line}");
    assert_eq!(f[4], "inherited", "named fd crossed: {line}");
    assert_eq!(f[5], "closed", "unnamed fd did not: {line}");
    assert_eq!(f[6], "lock-bytes", "the inherited fd is the same open file: {line}");
}

#[test]
fn exec_child() {
    let Some(dir) = std::env::var_os("T3A_EXEC_CHILD") else {
        return; // only meaningful as the child of the test above
    };
    let dir = PathBuf::from(dir);
    let new = dir.join("plasma-core-sidecar.new");
    sh_at(&new);
    let held = HeldBinary::open_verified(&new, &sha_of(Path::new(SH))).unwrap();
    let lock = dir.join("journal.lock");
    write(&lock, b"lock-bytes");
    let inherit = fs::File::open(&lock).unwrap();
    let other = fs::File::open(&lock).unwrap();
    let (fi, fo) = (inherit.as_raw_fd(), other.as_raw_fd());
    let script = format!(
        "printf 'T3A|%s|%s|%s|%s|%s|%s\\n' \"$(tr '\\0' ' ' </proc/$$/cmdline | sed 's/ $//; s/ -c .*/ -c/')\" \
         \"$PLAN\" \"${{T3A_EXEC_CHILD:-unset}}\" \
         \"$([ -e /proc/self/fd/{fi} ] && echo inherited || echo closed)\" \
         \"$([ -e /proc/self/fd/{fo} ] && echo open || echo closed)\" \
         \"$(cat <&{fi})\""
    );
    let plan = ExecPlan {
        argv: vec![
            "/opt/plasma-core/bin/plasma-core-sidecar".into(),
            "-c".into(),
            script.into(),
        ],
        env: vec![
            ("PLAN".into(), "plan-env".into()),
            ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
        ],
        inherit: vec![inherit.as_fd()],
    };
    let err = held.exec(&plan);
    panic!("exec returned: {err}");
}

/// red-keep S-7: an inheritable fd nobody named stops the preflight and the exec, and a failed
/// exec leaves the named fds `CLOEXEC` again. In a child, because an inheritable fd is
/// process-wide and would trip the other tests.
#[test]
fn stray_fds_are_refused_and_cloexec_is_restored() {
    let d = Dir::new("stray");
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["stray_child", "--exact", "--nocapture", "--test-threads=1"])
        .env("T3A_STRAY_CHILD", &d.0)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("T3A-STRAY-OK"),
        "child failed: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn stray_child() {
    let Some(dir) = std::env::var_os("T3A_STRAY_CHILD") else {
        return; // only meaningful as the child of the test above
    };
    let dir = PathBuf::from(dir);
    let new = dir.join("plasma-core-sidecar.new");
    sh_at(&new);
    let held = HeldBinary::open(&new).unwrap();
    let lock = dir.join("journal.lock");
    write(&lock, b"lock");
    let named = fs::File::open(&lock).unwrap();
    let leak = named.try_clone().unwrap();
    set_cloexec(leak.as_fd(), false).unwrap();
    let plan = ExecPlan {
        argv: vec!["plasma-core-sidecar".into(), "-c".into(), "echo SHOULD-NOT-RUN".into()],
        env: vec![],
        inherit: vec![named.as_fd()],
    };
    match held.exec(&plan) {
        UpdateError::StrayFds(fds) => assert_eq!(fds, vec![leak.as_raw_fd()]),
        e => panic!("exec: {e}"),
    }
    match held.preflight(OsStr::new("plasma-core-sidecar"), &[], Duration::from_secs(1)) {
        Err(UpdateError::StrayFds(fds)) => assert_eq!(fds, vec![leak.as_raw_fd()]),
        r => panic!("preflight: {r:?}"),
    }
    drop(leak);

    // A held file without exec permission: the exec itself fails (EACCES) after the named fd
    // had CLOEXEC cleared, and it is set again.
    let noexec = dir.join("plasma-core-sidecar.noexec");
    write(&noexec, b"not a program");
    let held = HeldBinary::open(&noexec).unwrap();
    assert!(is_cloexec(named.as_fd()).unwrap());
    match held.exec(&plan) {
        UpdateError::Exec(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}"),
        e => panic!("exec: {e}"),
    }
    assert!(
        is_cloexec(named.as_fd()).unwrap(),
        "CLOEXEC restored after a failed exec"
    );
    assert!(selfupdate::stray_inheritable_fds(&[]).unwrap().is_empty());
    println!("T3A-STRAY-OK");
}
