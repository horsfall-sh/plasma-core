// SPDX-License-Identifier: AGPL-3.0-only

//! The mechanics of the sidecar replacing itself in place (a139 §5 S14, slice T3-a).
//!
//! This module holds the parts of S14 that touch files and the exec itself. When to update,
//! the quiet wait (step 5), the rollback (step 8) and the readback (S15) are later slices and
//! build on these pieces:
//!
//! - [`HeldBinary`]: step 1. The new binary is opened **once** and every later decision is
//!   about that open file, never the path. The hash is taken from the fd, so a swap of the
//!   file after the check changes nothing (red-keep M3).
//! - [`HeldBinary::preflight`]: step 2's runner. A child runs the held bytes with a cap; what
//!   `selfcheck` checks lives with the subcommand.
//! - [`keep_bak`]: step 3. A hard link of the **running** binary (checked against
//!   `/proc/self/exe`) to `<name>.<old-version>.bak`, keeping the last [`BAK_KEEP`].
//! - [`install`]: step 4. An atomic rename of `.new` over the name, refused unless `.new` is
//!   still the held inode, so the name matches what will run.
//! - [`HeldBinary::exec`]: step 6. Re-hash the held fd, then exec those bytes with the
//!   **original** argv and only the named fds inherited.
//!
//! **How the held fd is executed** (red-keep ruling on T3-a: accepted). The spec names
//! `execveat(fd, "", .., AT_EMPTY_PATH)`. This crate is `forbid(unsafe_code)`, and the only
//! safe exec in std is [`CommandExt::exec`], which takes a path. So the path given is
//! `/proc/self/fd/<fd>`. That is a magic link: the kernel resolves it to the open file's
//! path, not to a name in a directory, so it runs the same inode `execveat` would, even after
//! a rename or an unlink; exec permission, `noexec` and `ETXTBSY` apply exactly as they would
//! there. It is how glibc's `fexecve` worked before `execveat` existed. The costs, recorded:
//!
//! - `/proc` must be mounted. Without it [`stray_inheritable_fds`] fails first, so the exec is
//!   refused before any fd is touched.
//! - The new process's `comm` is the fd number (`"3"`), not the binary's name, which is what
//!   `ps`, `pkill` and the audit log show. `argv[0]` and `/proc/<pid>/cmdline`, which the
//!   waiter's resolver reads, are the original ones.
//! - A `#!` script cannot be executed this way (the interpreter gets a path that is gone).
//!   That fails, safely; a sidecar is never a script.
//!
//! **What the re-hash does and does not cover** (red-keep S-3). Hash-then-exec is not atomic:
//! a writer could change an already-hashed block and close it before the exec, which also
//! avoids `ETXTBSY`. So the re-hash is not the guard against a writer; ownership is.
//! [`HeldBinary::open`] refuses a file that is not owned by this process's euid or that group
//! or other can write, so the only writer left is this uid, which can already ptrace this
//! process. The re-hash then catches an accident, not an attacker.
//!
//! **Which fds cross the exec** (red-keep S3). std opens every fd `CLOEXEC`. The fds a caller
//! names in [`ExecPlan::inherit`] have it cleared just before the exec, and set again if the
//! exec fails. Before the exec, and before a preflight child is spawned,
//! [`stray_inheritable_fds`] reads `/proc/self/fdinfo`, and any other fd above stdio that
//! would cross is a refusal, not a warning. Without unsafe code a raw fd number cannot be
//! re-flagged, so the gate fails closed instead of fixing it.
//!
//! **Precondition: no other thread forks during the exec** (red-keep S-5). The stray check,
//! the `CLOEXEC` clear and the exec are three steps, so a `fork` in another thread between
//! them would inherit the named fds. The caller runs [`HeldBinary::exec`] only once the other
//! threads are quiet (S14 step 5); the slice that wires this into `run` enforces it.

use sha2::{Digest as _, Sha256};
use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, Read as _};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// How many `.bak` binaries step 3 keeps beside the installed one: the one it just made and
/// one before it.
pub const BAK_KEEP: usize = 2;

/// The suffix every name the waiter's resolver accepts as a sidecar ends in (knights-watch
/// MUST-2). A `.bak` basename does not, which is why an exec never uses one as `argv[0]`.
pub const ARGV0_SUFFIX: &str = "-sidecar";

/// The most a preflight child's stdout or stderr is kept. More is read and dropped, so a
/// chatty child cannot stall on a full pipe.
pub const PREFLIGHT_OUTPUT_MAX: usize = 64 * 1024;

/// The handover environment of step 6. The new process reads these; a rollback (step 8) and
/// every child that is not the successor get them scrubbed by [`scrub_handover_env`].
pub const ENV_LISTEN_FD: &str = "PLASMA_CORE_LISTEN_FD";
/// The journal lock fd, passed with `CLOEXEC` cleared so the lock never drops.
pub const ENV_LOCK_FD: &str = "PLASMA_CORE_LOCK_FD";
/// A sealed memfd with the stdin bytes read but not yet handled.
pub const ENV_STDIN_CARRY: &str = "PLASMA_CORE_STDIN_CARRY";
/// The MCP session state: protocol version and client capabilities.
pub const ENV_MCP_RESUME: &str = "PLASMA_CORE_MCP_RESUME";
/// The `.bak` path the new process rolls back to if step 7 fails.
pub const ENV_UPGRADE_FROM: &str = "PLASMA_CORE_UPGRADE_FROM";

/// Every handover variable, in one list so a scrub cannot miss one.
pub const HANDOVER_ENV: [&str; 5] = [
    ENV_LISTEN_FD,
    ENV_LOCK_FD,
    ENV_STDIN_CARRY,
    ENV_MCP_RESUME,
    ENV_UPGRADE_FROM,
];

/// Why an update step refused. Each one leaves the running process as it was, except
/// [`UpdateError::InstalledMismatch`], which says exactly what changed.
#[derive(Debug)]
pub enum UpdateError {
    /// An I/O step failed; `what` names the step and the path.
    Io { what: String, err: io::Error },
    /// The file is not a regular file (a symlink is not one).
    NotRegular(PathBuf),
    /// The held file could be written by someone other than this uid.
    Writable { path: PathBuf, uid: u32, mode: u32 },
    /// The held bytes do not hash to the sha256 the order or the command line pinned.
    Sha256Mismatch { want: [u8; 32], got: [u8; 32] },
    /// The held bytes changed between the check and the exec: a write into the same inode.
    ChangedSinceVerify { want: [u8; 32], got: [u8; 32] },
    /// `.new` is no longer the inode that was held and hashed (red-keep T3-a MUST-1).
    NotHeld(PathBuf),
    /// After the rename, the name is not the held inode: something raced the rename. The name
    /// now holds unverified bytes and must not be trusted for a restart.
    InstalledMismatch(PathBuf),
    /// The name is not the running binary, so it cannot become the rollback target
    /// (red-keep T3-a MUST-2).
    NotRunning(PathBuf),
    /// A version string that cannot be part of a `.bak` file name.
    BadVersion(String),
    /// `argv[0]` does not end in [`ARGV0_SUFFIX`].
    BadArgv0(OsString),
    /// The exec plan is not usable as given (an empty argv, `.new` in another directory).
    BadPlan(String),
    /// Fds above stdio that are not `CLOEXEC` and were not named to inherit.
    StrayFds(Vec<RawFd>),
    /// The preflight child failed, crashed or ran past its cap. Nothing has changed.
    Selfcheck(String),
    /// The exec itself failed. The process carries on unchanged.
    Exec(io::Error),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::Io { what, err } => write!(f, "{what}: {err}"),
            UpdateError::NotRegular(p) => write!(f, "{} is not a regular file", p.display()),
            UpdateError::Writable { path, uid, mode } => write!(
                f,
                "{} is owned by uid {uid} with mode {mode:o}: only this uid may be able to write it",
                path.display()
            ),
            UpdateError::Sha256Mismatch { want, got } => {
                write!(
                    f,
                    "sha256 {} does not match the pinned {}",
                    hex::encode(got),
                    hex::encode(want)
                )
            }
            UpdateError::ChangedSinceVerify { want, got } => write!(
                f,
                "the held binary changed after it was verified ({} -> {})",
                hex::encode(want),
                hex::encode(got)
            ),
            UpdateError::NotHeld(p) => write!(f, "{} is no longer the verified file", p.display()),
            UpdateError::InstalledMismatch(p) => write!(
                f,
                "{} is not the verified file after the rename; do not restart from it",
                p.display()
            ),
            UpdateError::NotRunning(p) => write!(f, "{} is not the running binary", p.display()),
            UpdateError::BadVersion(v) => write!(f, "version {v:?} cannot name a .bak file"),
            UpdateError::BadArgv0(a) => {
                write!(f, "argv[0] {:?} does not end in {ARGV0_SUFFIX}", a.to_string_lossy())
            }
            UpdateError::BadPlan(why) => write!(f, "exec plan: {why}"),
            UpdateError::StrayFds(fds) => write!(f, "fds {fds:?} would cross the exec without being named"),
            UpdateError::Selfcheck(why) => write!(f, "selfcheck {why}"),
            UpdateError::Exec(e) => write!(f, "exec: {e}"),
        }
    }
}

impl std::error::Error for UpdateError {}

fn io_err(what: impl Into<String>) -> impl FnOnce(io::Error) -> UpdateError {
    let what = what.into();
    move |err| UpdateError::Io { what, err }
}

/// A file's identity: device and inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

impl FileId {
    fn of(m: &Metadata) -> FileId {
        FileId {
            dev: m.dev(),
            ino: m.ino(),
        }
    }

    /// The running binary: `stat` follows the `/proc/self/exe` magic link to the inode this
    /// process was executed from, whatever its name is now.
    pub fn running() -> Result<FileId, UpdateError> {
        let m = fs::metadata("/proc/self/exe").map_err(io_err("stat /proc/self/exe"))?;
        Ok(FileId::of(&m))
    }

    /// The file a name points at now, without following a symlink. Refused unless it is a
    /// regular file.
    pub fn of_path(path: &Path) -> Result<FileId, UpdateError> {
        let m = fs::symlink_metadata(path).map_err(io_err(format!("stat {}", path.display())))?;
        if !m.file_type().is_file() {
            return Err(UpdateError::NotRegular(path.to_path_buf()));
        }
        Ok(FileId::of(&m))
    }
}

/// The new binary, opened once (step 1). Everything after the open is about this fd.
#[derive(Debug)]
pub struct HeldBinary {
    file: File,
    id: FileId,
    sha256: [u8; 32],
}

/// The sha256 of everything an fd reads, from offset 0. `read_at` does not move the file
/// position, so two hashes of one fd never disturb each other or a later exec.
pub fn hash_fd(file: &File) -> io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut off = 0u64;
    loop {
        let n = file.read_at(&mut buf, off)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        off += n as u64;
    }
    Ok(h.finalize().into())
}

impl HeldBinary {
    /// Opens `path` once and hashes the fd. The open is read-only and `CLOEXEC`. Refused unless
    /// the file is regular, owned by this euid, and not writable by group or other (S-3).
    pub fn open(path: &Path) -> Result<HeldBinary, UpdateError> {
        let file = File::open(path).map_err(io_err(format!("open {}", path.display())))?;
        // fstat, not stat: the question is what this fd is, not what the name is now.
        let meta = file.metadata().map_err(io_err(format!("fstat {}", path.display())))?;
        if !meta.is_file() {
            return Err(UpdateError::NotRegular(path.to_path_buf()));
        }
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid || meta.mode() & 0o022 != 0 {
            return Err(UpdateError::Writable {
                path: path.to_path_buf(),
                uid: meta.uid(),
                mode: meta.mode() & 0o7777,
            });
        }
        let sha256 = hash_fd(&file).map_err(io_err(format!("hash {}", path.display())))?;
        Ok(HeldBinary {
            file,
            id: FileId::of(&meta),
            sha256,
        })
    }

    /// [`HeldBinary::open`], refused unless the bytes hash to `want` (red-keep M3).
    pub fn open_verified(path: &Path, want: &[u8; 32]) -> Result<HeldBinary, UpdateError> {
        let held = HeldBinary::open(path)?;
        if &held.sha256 != want {
            return Err(UpdateError::Sha256Mismatch {
                want: *want,
                got: held.sha256,
            });
        }
        Ok(held)
    }

    /// The sha256 taken when the binary was opened.
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// The held file's device and inode.
    pub fn id(&self) -> FileId {
        self.id
    }

    /// The path that executes this fd's open file and nothing else (see the module docs).
    pub fn proc_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    /// Hashes the fd again and refuses if the bytes moved since [`HeldBinary::open`]. See the
    /// module docs for what this does and does not cover.
    pub fn recheck(&self) -> Result<(), UpdateError> {
        let got = hash_fd(&self.file).map_err(io_err("re-hash the held binary"))?;
        if got != self.sha256 {
            return Err(UpdateError::ChangedSinceVerify { want: self.sha256, got });
        }
        Ok(())
    }

    /// Step 2's runner: a child runs the held bytes as `argv0 args..` in its own process group,
    /// with the handover environment scrubbed, stdin closed and a wall-clock `cap`. Its stdout
    /// (at most [`PREFLIGHT_OUTPUT_MAX`]) is returned on exit 0. A non-zero exit, a signal or
    /// the cap is [`UpdateError::Selfcheck`]; at the cap the whole group is killed, so a
    /// grandchild holding the pipes cannot keep this waiting (S-4). The parent is not changed
    /// by any of it. Refused, like the exec, if an unnamed fd would leak into the child (S-6).
    pub fn preflight(&self, argv0: &OsStr, args: &[&OsStr], cap: Duration) -> Result<String, UpdateError> {
        check_argv0(argv0)?;
        self.recheck()?;
        let stray = stray_inheritable_fds(&[]).map_err(io_err("read /proc/self/fdinfo"))?;
        if !stray.is_empty() {
            return Err(UpdateError::StrayFds(stray));
        }
        let start = Instant::now();
        let deadline = start
            .checked_add(cap)
            .ok_or_else(|| UpdateError::BadPlan(format!("cap {cap:?} is too large")))?;
        let mut cmd = Command::new(self.proc_path());
        cmd.arg0(argv0)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        for k in HANDOVER_ENV {
            cmd.env_remove(k);
        }
        let mut child = cmd.spawn().map_err(|e| UpdateError::Selfcheck(format!("spawn: {e}")))?;
        let pgid = rustix::process::Pid::from_child(&child);
        let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
        for (is_out, pipe) in [
            (
                true,
                child.stdout.take().map(|p| Box::new(p) as Box<dyn io::Read + Send>),
            ),
            (
                false,
                child.stderr.take().map(|p| Box::new(p) as Box<dyn io::Read + Send>),
            ),
        ] {
            let Some(mut pipe) = pipe else { continue };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut kept = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let room = PREFLIGHT_OUTPUT_MAX.saturating_sub(kept.len());
                            kept.extend_from_slice(&buf[..n.min(room)]);
                        }
                    }
                }
                let _ = tx.send((is_out, kept));
            });
        }
        drop(tx);
        // A wait on our own child with a cap, not a poll of anything shared: the loop ends at
        // the child's exit or at the cap, whichever is first.
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
                    let _ = child.wait();
                    return Err(UpdateError::Selfcheck(format!(
                        "timed out after {}s",
                        cap.as_secs_f32()
                    )));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(e) => return Err(UpdateError::Selfcheck(format!("wait: {e}"))),
            }
        };
        // The child has exited; anything it left behind in its group goes too, so the pipes
        // close and the readers finish.
        let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let drain_until = Instant::now() + Duration::from_secs(1);
        for _ in 0..2 {
            let left = drain_until.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok((true, v)) => out = v,
                Ok((false, v)) => err = v,
                Err(_) => break,
            }
        }
        if !status.success() {
            let err = String::from_utf8_lossy(&err);
            let last = err.lines().last().unwrap_or("").trim();
            return Err(UpdateError::Selfcheck(format!("{status}: {last}")));
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Step 6: re-hash the held fd, then exec those bytes. On success this never returns; on
    /// failure the inherited fds are `CLOEXEC` again and the process carries on unchanged.
    /// Only call it once no other thread can fork (see the module docs).
    pub fn exec(&self, plan: &ExecPlan<'_>) -> UpdateError {
        match self.exec_inner(plan) {
            Ok(never) => match never {},
            Err(e) => e,
        }
    }

    fn exec_inner(&self, plan: &ExecPlan<'_>) -> Result<std::convert::Infallible, UpdateError> {
        let (argv0, rest) = plan
            .argv
            .split_first()
            .ok_or_else(|| UpdateError::BadPlan("argv is empty".into()))?;
        check_argv0(argv0)?;
        self.recheck()?;
        let allowed: Vec<RawFd> = plan.inherit.iter().map(|fd| fd.as_raw_fd()).collect();
        let stray = stray_inheritable_fds(&allowed).map_err(io_err("read /proc/self/fdinfo"))?;
        if !stray.is_empty() {
            return Err(UpdateError::StrayFds(stray));
        }
        let mut cleared = Vec::with_capacity(plan.inherit.len());
        for fd in &plan.inherit {
            if let Err(e) = set_cloexec(*fd, false) {
                restore(&cleared);
                return Err(UpdateError::Io {
                    what: format!("clear CLOEXEC on fd {}", fd.as_raw_fd()),
                    err: e,
                });
            }
            cleared.push(*fd);
        }
        let mut cmd = Command::new(self.proc_path());
        cmd.arg0(argv0)
            .args(rest)
            .env_clear()
            .envs(plan.env.iter().map(|(k, v)| (k, v)));
        let e = cmd.exec();
        restore(&cleared);
        Err(UpdateError::Exec(e))
    }
}

fn restore(fds: &[BorrowedFd<'_>]) {
    for fd in fds {
        // Best effort: the exec already failed, and an fd left inheritable is caught by the
        // stray check of the next attempt, which refuses.
        let _ = set_cloexec(*fd, true);
    }
}

/// Sets or clears `CLOEXEC` on an fd.
pub fn set_cloexec(fd: BorrowedFd<'_>, on: bool) -> io::Result<()> {
    use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
    let mut flags = fcntl_getfd(fd)?;
    flags.set(FdFlags::CLOEXEC, on);
    fcntl_setfd(fd, flags)?;
    Ok(())
}

/// Whether an fd has `CLOEXEC` set.
pub fn is_cloexec(fd: BorrowedFd<'_>) -> io::Result<bool> {
    Ok(rustix::io::fcntl_getfd(fd)?.contains(rustix::io::FdFlags::CLOEXEC))
}

/// What step 6 execs with. `argv` is the **original** argv, `argv[0]` first.
#[derive(Debug, Clone)]
pub struct ExecPlan<'a> {
    pub argv: Vec<OsString>,
    /// The whole environment of the new process; nothing is inherited implicitly.
    pub env: Vec<(OsString, OsString)>,
    /// The fds that cross the exec besides stdio.
    pub inherit: Vec<BorrowedFd<'a>>,
}

impl ExecPlan<'_> {
    /// The plan that re-runs this process as it was started: its argv and environment, with
    /// the handover variables of any previous generation dropped and no fds handed over yet.
    pub fn current() -> ExecPlan<'static> {
        let mut env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        scrub_handover_env(&mut env);
        ExecPlan {
            argv: std::env::args_os().collect(),
            env,
            inherit: Vec::new(),
        }
    }
}

/// Removes every [`HANDOVER_ENV`] variable from `env` (step 8, and any child that is not the
/// successor).
pub fn scrub_handover_env(env: &mut Vec<(OsString, OsString)>) {
    env.retain(|(k, _)| !HANDOVER_ENV.iter().any(|h| OsStr::new(h) == k));
}

fn check_argv0(argv0: &OsStr) -> Result<(), UpdateError> {
    let base = Path::new(argv0).file_name().unwrap_or_default();
    if base.as_bytes().ends_with(ARGV0_SUFFIX.as_bytes()) {
        Ok(())
    } else {
        Err(UpdateError::BadArgv0(argv0.to_os_string()))
    }
}

/// The fds above stdio that would survive an exec and are not in `allowed`: their
/// `/proc/self/fdinfo` flags lack `O_CLOEXEC`. An fd that closes while the directory is read
/// is skipped.
pub fn stray_inheritable_fds(allowed: &[RawFd]) -> io::Result<Vec<RawFd>> {
    const O_CLOEXEC: u32 = 0o2_000_000;
    let mut stray = Vec::new();
    for entry in fs::read_dir("/proc/self/fdinfo")? {
        let entry = entry?;
        let Some(fd) = entry.file_name().to_str().and_then(|s| s.parse::<RawFd>().ok()) else {
            continue;
        };
        if fd <= 2 || allowed.contains(&fd) {
            continue;
        }
        let info = match fs::read_to_string(entry.path()) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
            .ok_or_else(|| io::Error::other(format!("fdinfo {fd} has no flags line")))?;
        if flags & O_CLOEXEC == 0 {
            stray.push(fd);
        }
    }
    stray.sort_unstable();
    Ok(stray)
}

/// A version is part of a file name, so it is held to a short, safe alphabet.
fn check_version(v: &str) -> Result<(), UpdateError> {
    let ok = !v.is_empty()
        && v.len() <= 64
        && !v.starts_with('.')
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(UpdateError::BadVersion(v.to_string()))
    }
}

/// Compares two strings as runs of text and numbers, so `rc10` sorts after `rc2`.
fn natural_cmp(a: &str, b: &str) -> Ordering {
    fn runs(s: &str) -> Vec<Result<u64, &str>> {
        let mut out = Vec::new();
        let mut rest = s;
        while let Some(c) = rest.chars().next() {
            let digit = c.is_ascii_digit();
            let end = rest.find(|ch: char| ch.is_ascii_digit() != digit).unwrap_or(rest.len());
            let (run, tail) = rest.split_at(end);
            out.push(if digit {
                run.parse::<u64>().map_err(|_| run)
            } else {
                Err(run)
            });
            rest = tail;
        }
        out
    }
    let (ra, rb) = (runs(a), runs(b));
    for (x, y) in ra.iter().zip(rb.iter()) {
        let o = match (x, y) {
            (Ok(m), Ok(n)) => m.cmp(n),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(s), Err(t)) => s.cmp(t),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    ra.len().cmp(&rb.len())
}

/// Orders two versions the way the `.bak` pruning needs: dotted numeric parts compared as
/// numbers, a pre-release (`-rc1`) below its release and compared naturally (`rc10` after
/// `rc2`), build metadata (`+x`) ignored, and anything unparsable compared as text after
/// every parsable version.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    fn split(v: &str) -> (Option<Vec<u64>>, Option<&str>) {
        let v = v.split('+').next().unwrap_or(v);
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (v, None),
        };
        let nums: Option<Vec<u64>> = core.split('.').map(|p| p.parse().ok()).collect();
        (nums, pre)
    }
    match (split(a), split(b)) {
        ((Some(na), pa), (Some(nb), pb)) => na.cmp(&nb).then_with(|| match (pa, pb) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(x), Some(y)) => natural_cmp(x, y),
        }),
        ((Some(_), _), (None, _)) => Ordering::Greater,
        ((None, _), (Some(_), _)) => Ordering::Less,
        _ => a.cmp(b),
    }
}

/// What [`keep_bak`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BakOutcome {
    /// `<dir>/<name>.<old-version>.bak`, a hard link to the running binary.
    pub bak: PathBuf,
    /// Older `.bak` files removed to keep [`BAK_KEEP`].
    pub pruned: Vec<PathBuf>,
}

fn split_exe(exe: &Path) -> Result<(&Path, &str), UpdateError> {
    let dir = exe
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = exe
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| UpdateError::BadPlan(format!("{} has no usable file name", exe.display())))?;
    Ok((dir, name))
}

/// Step 3: hard-links the running binary, by its name `exe`, to `<exe>.<old_version>.bak`,
/// and keeps the newest [`BAK_KEEP`] `.bak` files by version. `running` is
/// [`FileId::running`] in the sidecar; a test passes its own.
///
/// - If the `.bak` already is the running inode, nothing is linked: that is a re-run, or a
///   retry after steps 3 and 4 succeeded and the exec failed, when `exe` already names the new
///   binary. The rollback target is intact either way.
/// - Otherwise `exe` must be a regular file and the running inode (red-keep T3-a MUST-2,
///   S-2), or the step is refused and nothing is touched. Only then is a missing `.bak`
///   linked, or a stale one of the same version replaced atomically.
pub fn keep_bak(exe: &Path, old_version: &str, running: FileId) -> Result<BakOutcome, UpdateError> {
    check_version(old_version)?;
    let (dir, name) = split_exe(exe)?;
    let bak = dir.join(format!("{name}.{old_version}.bak"));
    let bak_id = match fs::symlink_metadata(&bak) {
        Ok(m) => Some((m.file_type().is_file(), FileId::of(&m))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(io_err(format!("stat {}", bak.display()))(e)),
    };
    if bak_id != Some((true, running)) {
        if FileId::of_path(exe)? != running {
            return Err(UpdateError::NotRunning(exe.to_path_buf()));
        }
        // Link to a temporary name and rename it into place, so a stale `.bak` is replaced in
        // one step and a missing one appears whole.
        let tmp = dir.join(format!(".{name}.{old_version}.bak.tmp"));
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(format!("remove {}", tmp.display()))(e)),
        }
        fs::hard_link(exe, &tmp).map_err(io_err(format!("link {}", tmp.display())))?;
        if FileId::of_path(&tmp)? != running {
            // `exe` was renamed between the check and the link.
            let _ = fs::remove_file(&tmp);
            return Err(UpdateError::NotRunning(exe.to_path_buf()));
        }
        fs::rename(&tmp, &bak).map_err(io_err(format!("rename to {}", bak.display())))?;
    }
    let prefix = format!("{name}.");
    let mut others: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir).map_err(io_err(format!("read {}", dir.display())))? {
        let entry = entry.map_err(io_err(format!("read {}", dir.display())))?;
        let file_name = entry.file_name();
        let Some(fname) = file_name.to_str() else { continue };
        let Some(ver) = fname.strip_prefix(&prefix).and_then(|r| r.strip_suffix(".bak")) else {
            continue;
        };
        if ver == old_version || check_version(ver).is_err() {
            continue;
        }
        others.push((ver.to_string(), entry.path()));
    }
    others.sort_by(|a, b| compare_versions(&b.0, &a.0));
    let mut pruned = Vec::new();
    for (_, path) in others.into_iter().skip(BAK_KEEP - 1) {
        fs::remove_file(&path).map_err(io_err(format!("remove {}", path.display())))?;
        pruned.push(path);
    }
    pruned.sort();
    Ok(BakOutcome { bak, pruned })
}

/// Step 4: renames `new` over `exe` (one directory, so the rename is atomic) and syncs the
/// directory. Refused unless `new` is still the held inode (red-keep T3-a MUST-1); the held
/// file's data is synced first, so a crash cannot leave the name empty (S-1). After the
/// rename `exe` is checked again; a mismatch is [`UpdateError::InstalledMismatch`].
pub fn install(held: &HeldBinary, new: &Path, exe: &Path) -> Result<(), UpdateError> {
    let (dir, _) = split_exe(exe)?;
    let (new_dir, _) = split_exe(new)?;
    if new_dir != dir {
        return Err(UpdateError::BadPlan(format!(
            "{} and {} are not in one directory, so the rename would not be atomic",
            new.display(),
            exe.display()
        )));
    }
    if FileId::of_path(new)? != held.id {
        return Err(UpdateError::NotHeld(new.to_path_buf()));
    }
    held.file
        .sync_all()
        .map_err(io_err(format!("sync {}", new.display())))?;
    fs::rename(new, exe).map_err(io_err(format!("rename {} -> {}", new.display(), exe.display())))?;
    if FileId::of_path(exe).ok() != Some(held.id) {
        return Err(UpdateError::InstalledMismatch(exe.to_path_buf()));
    }
    let d = File::open(dir).map_err(io_err(format!("open {}", dir.display())))?;
    d.sync_all().map_err(io_err(format!("sync {}", dir.display())))?;
    Ok(())
}

/// The held binary's fd, for a caller that has to name it (the readback, a test).
impl AsFd for HeldBinary {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}
