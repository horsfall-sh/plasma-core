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
//! - [`handover_env`]: step 6's fd variables, each `<fd>:<dev>:<ino>` (the number and the file
//!   it is), so step 7 can refuse a number that names another file.
//! - [`Inherited::check`] and [`within_cap`]: step 7's fd checks and the [`LOCAL_CHECK_CAP`].
//!   [`Inherited::adopt`] then owns the checked fds, through `plasma-core-fdpass`.
//!   [`may_migrate`] keeps `config.toml` at schema 1 until the rollback is no longer possible.
//! - [`rollback`]: step 8. The `.bak` is held, put back at the name and executed with the
//!   original argv and a scrubbed environment.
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
//! [`HeldBinary::open`] refuses a file that is not owned by this process's euid (or root) or
//! that group or other can write, so the only writers left are this uid, which can already
//! ptrace this process, and root. The re-hash then catches an accident, not an attacker.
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

use plasma_core_fdpass::{Handed, Kind};
use sha2::{Digest as _, Sha256};
use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, Read as _};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::net::UnixListener;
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
/// The sha256 (64 lower-case hex digits) of that `.bak`, taken by the old process before the
/// install. A rollback executes the `.bak` only if it still hashes to this.
pub const ENV_UPGRADE_SHA256: &str = "PLASMA_CORE_UPGRADE_SHA256";

/// Every handover variable, in one list so a scrub cannot miss one.
pub const HANDOVER_ENV: [&str; 6] = [
    ENV_LISTEN_FD,
    ENV_LOCK_FD,
    ENV_STDIN_CARRY,
    ENV_MCP_RESUME,
    ENV_UPGRADE_FROM,
    ENV_UPGRADE_SHA256,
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
    /// Step 7: a handed-over fd or value is missing or not what it should be.
    Inherited(String),
    /// A step ran past its cap (step 7's local checks: [`LOCAL_CHECK_CAP`]).
    OverBudget {
        what: &'static str,
        took: Duration,
        cap: Duration,
    },
    /// The rollback target is not a `.bak` of the name in its directory.
    BadRollback(String),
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
            UpdateError::Inherited(why) => write!(f, "inherited state: {why}"),
            UpdateError::OverBudget { what, took, cap } => {
                write!(
                    f,
                    "{what} took {}ms, over the {}ms cap",
                    took.as_millis(),
                    cap.as_millis()
                )
            }
            UpdateError::BadRollback(why) => write!(f, "rollback target: {why}"),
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
    /// the file is regular, owned by this euid or root, and not writable by group or other (S-3).
    pub fn open(path: &Path) -> Result<HeldBinary, UpdateError> {
        // S2: O_NOFOLLOW, so a symlink swapped in for the name is refused, not followed.
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
            .open(path)
            .map_err(io_err(format!("open {}", path.display())))?;
        // fstat, not stat: the question is what this fd is, not what the name is now.
        let meta = file.metadata().map_err(io_err(format!("fstat {}", path.display())))?;
        if !meta.is_file() {
            return Err(UpdateError::NotRegular(path.to_path_buf()));
        }
        // S5: NONBLOCK only so that a FIFO at the path cannot hang open(2); a regular file ignores it.
        // It is cleared now so no later read of the held fd is affected by it.
        rustix::fs::fcntl_setfl(&file, rustix::fs::OFlags::empty())
            .map_err(|e| io_err(format!("clear O_NONBLOCK on {}", path.display()))(e.into()))?;
        let euid = rustix::process::geteuid().as_raw();
        // Root may own it too (an image-installed binary, a `.bak` of it): root can write
        // anything anyway, so that adds no writer.
        if (meta.uid() != euid && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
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
    const O_CLOEXEC: u32 = rustix::fs::OFlags::CLOEXEC.bits();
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
pub fn check_version(v: &str) -> Result<(), UpdateError> {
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

/// A temporary name in `dir` that no other process and no other call in this one uses:
/// `.<name>.<pid>.<n>.<what>.tmp`. A fixed name would let two updaters (or an update and a
/// rollback) racing in one directory remove or rename each other's link (red-keep T3-b S-1).
/// A leftover from a crashed process with a reused pid is removed before the link is made.
fn tmp_path(dir: &Path, name: &str, what: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, AtomicOrdering::Relaxed);
    dir.join(format!(".{name}.{}.{n}.{what}.tmp", std::process::id()))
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
    keep_bak_sparing(exe, old_version, running, None)
}

/// [`keep_bak`], never pruning `spare`: the file the update is about to install, which for a
/// rollback is itself a `.bak` and may be the oldest. It does not count towards [`BAK_KEEP`].
pub fn keep_bak_sparing(
    exe: &Path,
    old_version: &str,
    running: FileId,
    spare: Option<&Path>,
) -> Result<BakOutcome, UpdateError> {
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
        let tmp = tmp_path(dir, name, &format!("{old_version}.bak"));
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(format!("remove {}", tmp.display()))(e)),
        }
        fs::hard_link(exe, &tmp).map_err(io_err(format!("link {}", tmp.display())))?;
        let linked = FileId::of_path(&tmp);
        if linked.as_ref().ok() != Some(&running) {
            // `exe` was renamed between the check and the link. The temporary link goes first, so
            // a failed stat cannot leave it behind either.
            let _ = fs::remove_file(&tmp);
            linked?;
            return Err(UpdateError::NotRunning(exe.to_path_buf()));
        }
        if let Err(e) = fs::rename(&tmp, &bak) {
            // S4: a failed rename leaves no temporary link behind.
            let _ = fs::remove_file(&tmp);
            return Err(io_err(format!("rename to {}", bak.display()))(e));
        }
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
        let spared = spare.and_then(Path::file_name) == Some(file_name.as_os_str());
        if spared || ver == old_version || check_version(ver).is_err() {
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
    // S6: the bytes are the ones that were verified, as of now.
    held.recheck()?;
    held.file
        .sync_all()
        .map_err(io_err(format!("sync {}", new.display())))?;
    // S6: rename a private link of the held inode, not the name `new` itself, so a swap of `new`
    // after the check above cannot be what lands on `exe`. `new` is removed after the rename.
    let (_, name) = split_exe(exe)?;
    let tmp = tmp_path(dir, name, "install");
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(format!("remove {}", tmp.display()))(e)),
    }
    fs::hard_link(new, &tmp).map_err(io_err(format!("link {}", tmp.display())))?;
    let linked = FileId::of_path(&tmp);
    if linked.as_ref().ok() != Some(&held.id) {
        let _ = fs::remove_file(&tmp);
        linked?;
        return Err(UpdateError::NotHeld(new.to_path_buf()));
    }
    if let Err(e) = fs::rename(&tmp, exe) {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(format!("rename {} -> {}", tmp.display(), exe.display()))(e));
    }
    // The old behaviour consumed `new` by the rename; keep that: the name is now `exe`.
    let _ = fs::remove_file(new);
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

// ---- T3-b: step 7's local checks, the budget and step 8's rollback --------------------------

/// Step 5.1's long cap: how long an MCP call or a journal transaction may keep the process
/// busy before the update is deferred (`update deferred: busy`).
pub const MCP_QUIET_CAP: Duration = Duration::from_secs(120);
/// Step 5.2's cap: how long `accept()` may be stopped before the exec.
pub const ACCEPT_STOP_CAP: Duration = Duration::from_secs(2);
/// The waiter start budget: 5.2, 5.3, the exec and step 7's local checks together. A waiter
/// that connects just after `accept()` stops has 3 s for its first answer. This is a design
/// budget that T3 measures; what is enforced in the process is [`LOCAL_CHECK_CAP`].
pub const SWITCH_BUDGET: Duration = Duration::from_millis(2500);
/// Step 7's local checks (fd types, config parse, journal open, MCP protocol version). Over it,
/// the process rolls back with nothing served.
pub const LOCAL_CHECK_CAP: Duration = Duration::from_millis(300);

/// Refuses if `started.elapsed()` is over `cap`. A check cannot be pre-empted without threads,
/// so the cap is applied when the checks end: a slow check still rolls back before anything
/// is served.
pub fn within_cap(what: &'static str, started: Instant, cap: Duration) -> Result<Duration, UpdateError> {
    let took = started.elapsed();
    if took > cap {
        return Err(UpdateError::OverBudget { what, took, cap });
    }
    Ok(took)
}

/// Whether this start may migrate `config.toml` now. Under [`ENV_UPGRADE_FROM`] the process may
/// still roll back to a binary that refuses schema 2, so the config is resolved without
/// migrating (`Settings::resolve_with(home, flags, false)`) and migrated only once step 7 has
/// passed and the rollback is no longer possible. A rollback therefore never has a migrated
/// config to restore.
///
/// Set but empty counts as set: the migration is deferred (fail closed), and step 7 then
/// refuses the empty value as not an absolute path.
pub fn may_migrate(env: &[(OsString, OsString)]) -> bool {
    lookup(env, ENV_UPGRADE_FROM).is_none()
}

fn lookup<'e>(env: &'e [(OsString, OsString)], key: &str) -> Option<&'e OsStr> {
    env.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_os_str())
}

/// Step 6's fd variables: [`ENV_LISTEN_FD`], [`ENV_LOCK_FD`] and, when there is a carry,
/// [`ENV_STDIN_CARRY`], each `<fd>:<dev>:<ino>` from `fstat`. The caller adds the rest of the
/// environment and clears `CLOEXEC` on exactly these fds ([`ExecPlan::inherit`]).
pub fn handover_env(
    listen: BorrowedFd<'_>,
    lock: BorrowedFd<'_>,
    carry: Option<BorrowedFd<'_>>,
) -> io::Result<Vec<(OsString, OsString)>> {
    let mut env = Vec::with_capacity(3);
    for (k, fd) in [
        (ENV_LISTEN_FD, Some(listen)),
        (ENV_LOCK_FD, Some(lock)),
        (ENV_STDIN_CARRY, carry),
    ] {
        if let Some(fd) = fd {
            env.push((
                OsString::from(k),
                OsString::from(plasma_core_fdpass::handover_value(fd)?),
            ));
        }
    }
    Ok(env)
}

/// [`ENV_MCP_RESUME`]: the MCP session the old process negotiated, as one JSON object,
/// `{"protocolVersion": "<rev>", "capabilities": {...}}`, or [`NO_SESSION`] when there is none
/// (no `--mcp-stdio`, or no `initialize` yet; red-keep SHOULD-1). Step 6 is to set it every time
/// (its caller is d2b2's; only the tests call [`McpResume::encode_opt`] so far). Step 7
/// reads the protocol version from here and never waits on stdin for a second `initialize`: the
/// client sent its only one to the old process (spec §S14 step 7). The capabilities are carried
/// for the record; the dispatcher keeps no per-session state ([`crate::mcp::Service`]), so
/// nothing else needs restoring.
#[derive(Debug, Clone, PartialEq)]
pub struct McpResume {
    pub protocol_version: String,
    pub capabilities: serde_json::Value,
}

impl McpResume {
    /// The value step 6 puts in [`ENV_MCP_RESUME`] for a session.
    pub fn encode(&self) -> String {
        serde_json::json!({"protocolVersion": self.protocol_version, "capabilities": self.capabilities}).to_string()
    }

    /// The value step 6 puts in [`ENV_MCP_RESUME`], with or without a session.
    pub fn encode_opt(session: Option<&McpResume>) -> String {
        session.map_or_else(|| NO_SESSION.to_string(), McpResume::encode)
    }

    /// Step 7's MCP check: the handed-over state parses, and, when a session was handed over,
    /// this binary serves the revision the old one negotiated (`serves`,
    /// [`crate::mcp::PROTOCOL_VERSION`]). [`NO_SESSION`] is `Ok(None)`: nobody agreed a revision
    /// with the old process, so there is nothing to compare. Anything else fails closed, and
    /// step 8 rolls back to the binary that agreed that revision with the client.
    pub fn check(value: &OsStr, serves: &str) -> Result<Option<McpResume>, UpdateError> {
        let bad = |why: &str| UpdateError::Inherited(format!("{ENV_MCP_RESUME}: {why}"));
        let text = value.to_str().ok_or_else(|| bad("not UTF-8"))?;
        let v: serde_json::Value = serde_json::from_str(text).map_err(|e| bad(&format!("not JSON: {e}")))?;
        if let Some(o) = v.as_object().filter(|o| o.contains_key("session")) {
            // Exactly `{"session": null}`: a "session" key beside anything else, or not null, was
            // not written by step 6.
            if o.len() != 1 || !o["session"].is_null() {
                return Err(bad(r#"a "session" key is only ever {"session": null}"#));
            }
            return Ok(None);
        }
        let version = v
            .get("protocolVersion")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| bad("no protocolVersion string"))?;
        // Required, as step 6 always writes it: a value without it did not come from step 6.
        let capabilities = v.get("capabilities").cloned().unwrap_or(serde_json::Value::Null);
        if !capabilities.is_object() {
            return Err(bad("capabilities is not an object"));
        }
        if version != serves {
            return Err(bad(&format!(
                "the session speaks MCP {version:?}; this binary serves {serves:?}"
            )));
        }
        Ok(Some(McpResume {
            protocol_version: version.to_string(),
            capabilities,
        }))
    }
}

/// [`ENV_MCP_RESUME`] when no MCP session is handed over (spec §S14 step 6, red-keep SHOULD-1).
pub const NO_SESSION: &str = r#"{"session":null}"#;

/// The most a carry may hold: one request line ([`crate::rpc::MAX_LINE`]). Step 5.1 stops
/// reading stdin at a message boundary, so the carry is what the old reader had buffered
/// past it, well under this.
pub const CARRY_MAX: usize = crate::rpc::MAX_LINE;

/// Reads the carry step 6 handed over, from its start. Refused unless it is sealed against
/// write, grow and shrink (spec §S14 step 6: "a sealed memfd"), so the bytes replayed are the
/// bytes the old process read, and unless it fits in [`CARRY_MAX`].
#[cfg(target_os = "linux")]
pub fn read_carry(carry: File) -> Result<Vec<u8>, UpdateError> {
    use rustix::fs::SealFlags;
    let bad = |why: String| UpdateError::Inherited(format!("{ENV_STDIN_CARRY}: {why}"));
    let seals = rustix::fs::fcntl_get_seals(&carry).map_err(|e| bad(format!("F_GET_SEALS: {e}")))?;
    let need = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK;
    if !seals.contains(need) {
        return Err(bad(format!(
            "not sealed against write, grow and shrink (seals {seals:?})"
        )));
    }
    let mut out = Vec::new();
    let mut at = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = carry.read_at(&mut buf, at).map_err(|e| bad(format!("read: {e}")))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() > CARRY_MAX {
            return Err(bad(format!("over {CARRY_MAX} bytes")));
        }
        at += n as u64;
    }
    Ok(out)
}

#[cfg(not(target_os = "linux"))]
pub fn read_carry(_carry: File) -> Result<Vec<u8>, UpdateError> {
    Err(UpdateError::Inherited(format!(
        "{ENV_STDIN_CARRY}: {}",
        crate::update::NOT_ON_THIS_OS
    )))
}

/// What step 6 handed over, as step 7 found it. The fds are still numbers, each with the
/// identity step 6 named; [`Inherited::adopt`] takes ownership of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inherited {
    /// The listening socket.
    pub listen: Handed,
    /// The journal lock, with the lock held through this open file.
    pub lock: Handed,
    /// The stdin bytes read but not yet handled, if there were any.
    pub carry: Option<Handed>,
    /// The MCP session state the old process negotiated.
    pub mcp_resume: OsString,
    /// The `.bak` to roll back to.
    pub upgrade_from: PathBuf,
}

fn fd_var(env: &[(OsString, OsString)], key: &'static str) -> Result<Option<Handed>, UpdateError> {
    let Some(v) = lookup(env, key) else { return Ok(None) };
    plasma_core_fdpass::parse(key, v).map(Some).map_err(fdpass_err)
}

fn fdpass_err(e: plasma_core_fdpass::AdoptError) -> UpdateError {
    UpdateError::Inherited(e.to_string())
}

/// The fd behind `h.fd` must be the file step 6 named, so a number that was closed and reused
/// is refused.
fn same_file(key: &str, h: Handed, meta: &Metadata) -> Result<(), UpdateError> {
    let got = (meta.dev(), meta.ino());
    if got != (h.dev, h.ino) {
        return Err(UpdateError::Inherited(format!(
            "{key}={} is inode {got:?}, not the handed-over {:?}",
            h.fd,
            (h.dev, h.ino)
        )));
    }
    Ok(())
}

fn fd_path(fd: RawFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{fd}"))
}

fn fd_meta(key: &str, fd: RawFd) -> Result<Metadata, UpdateError> {
    fs::metadata(fd_path(fd)).map_err(|e| UpdateError::Inherited(format!("{key}={fd}: {e}")))
}

/// Whether this open file holds an exclusive `FLOCK` lock: `/proc/self/fdinfo` lists each lock
/// the file description owns as `lock:\t<n>: FLOCK  ADVISORY  WRITE ...`.
fn fd_holds_lock(fd: RawFd) -> io::Result<bool> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
    Ok(info.lines().any(|l| {
        let Some(rest) = l.strip_prefix("lock:") else {
            return false;
        };
        let mut fields = rest.split_whitespace();
        let _num = fields.next();
        matches!(
            (fields.next(), fields.next(), fields.next()),
            (Some("FLOCK"), Some(_), Some("WRITE"))
        )
    }))
}

/// `__SO_ACCEPTCON` in a `/proc/net/unix` row's flags: the socket is listening.
const SO_ACCEPTCON: u32 = 0x0001_0000;
/// `SOCK_STREAM` in a `/proc/net/unix` row's type.
const UNIX_TYPE_STREAM: u32 = 1;

/// Whether the socket with inode `ino` is an `AF_UNIX` stream socket that is listening.
/// `/proc/net/unix` lists every `AF_UNIX` socket in this network namespace, one row each:
/// `Num RefCount Protocol Flags Type St Inode [Path]`, with Flags and Type in hex. A socket of
/// another family is not listed at all, so it is refused as not found.
fn unix_stream_listening(ino: u64) -> io::Result<bool> {
    let table = fs::read_to_string("/proc/net/unix")?;
    for row in table.lines().skip(1) {
        let f: Vec<&str> = row.split_whitespace().collect();
        if f.len() < 7 || f[6].parse::<u64>().ok() != Some(ino) {
            continue;
        }
        let hex = |s: &str| u32::from_str_radix(s, 16).ok();
        return Ok(hex(f[3]).is_some_and(|flags| flags & SO_ACCEPTCON != 0) && hex(f[4]) == Some(UNIX_TYPE_STREAM));
    }
    Ok(false)
}

impl Inherited {
    /// Step 7's fd and value checks, all local. `env` is this process's environment. Each fd is
    /// looked at by its `/proc/self/fd` path, which needs no ownership of it:
    ///
    /// - each fd variable is `<fd>:<dev>:<ino>` ([`handover_env`]), and the fd is that file;
    /// - [`ENV_LISTEN_FD`] is a listening `AF_UNIX` stream socket (its inode's row in
    ///   `/proc/net/unix`);
    /// - [`ENV_LOCK_FD`] is a regular file whose open file description holds a lock;
    /// - [`ENV_STDIN_CARRY`], if set, is a memfd;
    /// - [`ENV_MCP_RESUME`] is set and not empty, and [`ENV_UPGRADE_FROM`] is an absolute path;
    /// - no two of the fds are the same number.
    pub fn check(env: &[(OsString, OsString)]) -> Result<Inherited, UpdateError> {
        let need = |key: &str| UpdateError::Inherited(format!("{key} is not set"));
        let listen = fd_var(env, ENV_LISTEN_FD)?.ok_or_else(|| need(ENV_LISTEN_FD))?;
        let lock = fd_var(env, ENV_LOCK_FD)?.ok_or_else(|| need(ENV_LOCK_FD))?;
        let carry = fd_var(env, ENV_STDIN_CARRY)?;
        let mcp_resume = lookup(env, ENV_MCP_RESUME)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| need(ENV_MCP_RESUME))?
            .to_os_string();
        let upgrade_from = PathBuf::from(lookup(env, ENV_UPGRADE_FROM).ok_or_else(|| need(ENV_UPGRADE_FROM))?);
        if !upgrade_from.is_absolute() {
            return Err(UpdateError::Inherited(format!(
                "{ENV_UPGRADE_FROM}={} is not absolute",
                upgrade_from.display()
            )));
        }
        let mut seen = vec![listen.fd, lock.fd];
        seen.extend(carry.map(|c| c.fd));
        let mut sorted = seen.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != seen.len() {
            return Err(UpdateError::Inherited(format!(
                "the handed-over fds repeat a number: {seen:?}"
            )));
        }

        use std::os::unix::fs::FileTypeExt as _;
        let l = listen.fd;
        let listen_meta = fd_meta(ENV_LISTEN_FD, l)?;
        same_file(ENV_LISTEN_FD, listen, &listen_meta)?;
        if !listen_meta.file_type().is_socket() {
            return Err(UpdateError::Inherited(format!("{ENV_LISTEN_FD}={l} is not a socket")));
        }
        let listening = unix_stream_listening(listen_meta.ino())
            .map_err(|e| UpdateError::Inherited(format!("{ENV_LISTEN_FD}={l}: /proc/net/unix: {e}")))?;
        if !listening {
            return Err(UpdateError::Inherited(format!(
                "{ENV_LISTEN_FD}={l} is not a listening AF_UNIX stream socket"
            )));
        }
        let k = lock.fd;
        let lock_meta = fd_meta(ENV_LOCK_FD, k)?;
        same_file(ENV_LOCK_FD, lock, &lock_meta)?;
        if !lock_meta.file_type().is_file() {
            return Err(UpdateError::Inherited(format!(
                "{ENV_LOCK_FD}={k} is not a regular file"
            )));
        }
        let locked = fd_holds_lock(k).map_err(|e| UpdateError::Inherited(format!("{ENV_LOCK_FD}={k}: {e}")))?;
        if !locked {
            return Err(UpdateError::Inherited(format!(
                "{ENV_LOCK_FD}={k} does not hold the lock"
            )));
        }
        if let Some(h) = carry {
            let c = h.fd;
            same_file(ENV_STDIN_CARRY, h, &fd_meta(ENV_STDIN_CARRY, c)?)?;
            let target =
                fs::read_link(fd_path(c)).map_err(|e| UpdateError::Inherited(format!("{ENV_STDIN_CARRY}={c}: {e}")))?;
            if !target.as_os_str().as_bytes().starts_with(b"/memfd:") {
                return Err(UpdateError::Inherited(format!("{ENV_STDIN_CARRY}={c} is not a memfd")));
            }
        }
        Ok(Inherited {
            listen,
            lock,
            carry,
            mcp_resume,
            upgrade_from,
        })
    }

    /// Take ownership of the fds [`Inherited::check`] passed, through [`plasma_core_fdpass::adopt_handed`]:
    /// only while the process has one thread (the top of `main`), each number once, and only if
    /// it is still the file step 6 named and was handed over (`CLOEXEC` clear). Each fd comes
    /// back with `CLOEXEC` set, so no later spawn inherits it.
    ///
    /// If one of them is refused, the ones already adopted are dropped and so closed. That is
    /// what step 8 needs anyway: the old binary takes the lock and binds the socket itself.
    pub fn adopt(&self) -> Result<Adopted, UpdateError> {
        fn one(var: &'static str, h: Handed, kind: Kind) -> Result<OwnedFd, UpdateError> {
            plasma_core_fdpass::adopt_handed(var, h, kind).map_err(fdpass_err)
        }
        let listen = UnixListener::from(one(ENV_LISTEN_FD, self.listen, Kind::Socket)?);
        let lock = File::from(one(ENV_LOCK_FD, self.lock, Kind::LockHolder)?);
        let carry = match self.carry {
            Some(h) => Some(File::from(one(ENV_STDIN_CARRY, h, Kind::Memfd)?)),
            None => None,
        };
        Ok(Adopted { listen, lock, carry })
    }
}

/// Step 8's first move when step 7 failed before [`Inherited::adopt`] took every fd: each fd
/// variable that still names a handed-over fd is adopted ([`plasma_core_fdpass::adopt_handed`], all
/// its checks) and dropped at once, so it closes instead of reaching the rollback's exec. A
/// number that cannot be adopted (not the file or kind step 6 named, already adopted, closed) is
/// left as it is: [`rollback`] then refuses it as a stray fd, and the process exits rather than
/// exec the old binary with a number it cannot account for (fail closed). Returns the
/// variables released.
pub fn release_handed(env: &[(OsString, OsString)]) -> Vec<&'static str> {
    let mut released = Vec::new();
    for (var, kind) in [
        (ENV_LISTEN_FD, Kind::Socket),
        (ENV_LOCK_FD, Kind::LockHolder),
        (ENV_STDIN_CARRY, Kind::Memfd),
    ] {
        let Ok(Some(h)) = fd_var(env, var) else { continue };
        if plasma_core_fdpass::adopt_handed(var, h, kind).is_ok() {
            released.push(var);
        }
    }
    released
}

/// The fds step 6 handed over, owned by this process ([`Inherited::adopt`]).
#[derive(Debug)]
pub struct Adopted {
    /// The listening socket, still bound to the same path.
    pub listen: UnixListener,
    /// The journal lock file; the lock is held through it.
    pub lock: File,
    /// The stdin carry memfd, if there was one.
    pub carry: Option<File>,
}

/// Checks that `bak` is a rollback target for the name `exe`: a regular file in the same
/// directory, named `<name>.<version>.bak` with a valid version. Returns the version. The path
/// comes from the environment, so it is never trusted to name anything else.
pub fn rollback_target(bak: &Path, exe: &Path) -> Result<String, UpdateError> {
    let (dir, name) = split_exe(exe)?;
    let (bak_dir, bak_name) = split_exe(bak)?;
    if bak_dir != dir {
        return Err(UpdateError::BadRollback(format!(
            "{} is not in the directory of {}",
            bak.display(),
            exe.display()
        )));
    }
    let version = bak_name
        .strip_prefix(name)
        .and_then(|r| r.strip_prefix('.'))
        .and_then(|r| r.strip_suffix(".bak"))
        .ok_or_else(|| UpdateError::BadRollback(format!("{bak_name} is not {name}.<version>.bak")))?;
    check_version(version)?;
    FileId::of_path(bak)?;
    Ok(version.to_string())
}

/// Step 7, early: [`ENV_UPGRADE_FROM`] must already be a rollback target for `exe` (same
/// directory, `<exe>.<version>.bak`, a safe version, an existing file), so a hostile or garbled
/// value is refused here, before any fd is adopted, and not only when step 8 needs it. Same
/// check, same error ([`UpdateError::BadRollback`]) as [`rollback_target`].
pub fn check_upgrade_from(env: &[(OsString, OsString)], exe: &Path) -> Result<String, UpdateError> {
    let bak = lookup(env, ENV_UPGRADE_FROM)
        .ok_or_else(|| UpdateError::Inherited(format!("{ENV_UPGRADE_FROM} is not set")))?;
    let version = rollback_target(Path::new(bak), exe)?;
    // The pin must be there and well formed too: without it a rollback could not tell the `.bak`
    // from whatever replaced it (H1), so step 7 refuses here rather than at step 8.
    upgrade_digest(env)?;
    Ok(version)
}

/// The sha256 the old process took of the `.bak` ([`ENV_UPGRADE_SHA256`]): exactly 64 lower-case
/// hex digits, or an error. Never defaulted: no pin means no rollback exec (fail closed).
pub fn upgrade_digest(env: &[(OsString, OsString)]) -> Result<[u8; 32], UpdateError> {
    let v = lookup(env, ENV_UPGRADE_SHA256)
        .ok_or_else(|| UpdateError::Inherited(format!("{ENV_UPGRADE_SHA256} is not set")))?;
    parse_sha256_hex(v.as_bytes())
        .ok_or_else(|| UpdateError::Inherited(format!("{ENV_UPGRADE_SHA256} is not 64 lower-case hex digits")))
}

/// `64` lower-case hex digits to 32 bytes.
pub fn parse_sha256_hex(b: &[u8]) -> Option<[u8; 32]> {
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = nib(b[2 * i])? << 4 | nib(b[2 * i + 1])?;
    }
    Some(out)
}

/// A sha256 as the 64 lower-case hex digits [`ENV_UPGRADE_SHA256`] carries.
pub fn sha256_hex(d: &[u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn sync_dir(dir: &Path) -> Result<(), UpdateError> {
    let d = File::open(dir).map_err(io_err(format!("open {}", dir.display())))?;
    d.sync_all().map_err(io_err(format!("sync {}", dir.display())))?;
    Ok(())
}

/// Puts the held `.bak` back at the name `exe`, so a later restart runs what the rollback
/// runs. The `.bak` stays: a link of it is made at a temporary name, checked to be the held
/// inode, and renamed over `exe`; the directory is synced. A re-run still syncs the directory.
pub fn restore_name(held: &HeldBinary, bak: &Path, exe: &Path) -> Result<(), UpdateError> {
    let (dir, name) = split_exe(exe)?;
    if FileId::of_path(bak)? != held.id {
        return Err(UpdateError::NotHeld(bak.to_path_buf()));
    }
    if FileId::of_path(exe).ok() == Some(held.id) {
        return sync_dir(dir);
    }
    let tmp = tmp_path(dir, name, "rollback");
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(format!("remove {}", tmp.display()))(e)),
    }
    fs::hard_link(bak, &tmp).map_err(io_err(format!("link {}", tmp.display())))?;
    let linked = FileId::of_path(&tmp);
    if linked.as_ref().ok() != Some(&held.id) {
        let _ = fs::remove_file(&tmp);
        linked?;
        return Err(UpdateError::NotHeld(bak.to_path_buf()));
    }
    if let Err(e) = fs::rename(&tmp, exe) {
        // S4: a failed rename leaves no temporary link behind.
        let _ = fs::remove_file(&tmp);
        return Err(io_err(format!("rename {} -> {}", tmp.display(), exe.display()))(e));
    }
    if FileId::of_path(exe).ok() != Some(held.id) {
        return Err(UpdateError::InstalledMismatch(exe.to_path_buf()));
    }
    sync_dir(dir)
}

/// Whether a process with this effective uid and gid can exec a file with this metadata, by the
/// mode bits alone (no ACLs, no supplementary groups, so it errs toward refusing). Root needs any
/// execute bit; the owner needs the owner bit; a group member the group bit; anyone else the
/// other bit. A mode the current uid cannot exec would fail the exec after the name had changed.
fn exec_permitted(meta: &fs::Metadata, euid: u32, egid: u32) -> bool {
    let mode = meta.mode();
    if euid == 0 {
        mode & 0o111 != 0
    } else if meta.uid() == euid {
        mode & 0o100 != 0
    } else if meta.gid() == egid {
        mode & 0o010 != 0
    } else {
        mode & 0o001 != 0
    }
}

/// Step 8: roll back to `bak` (from [`ENV_UPGRADE_FROM`]) after step 7 failed. The `.bak` is
/// checked with [`rollback_target`] and opened as a [`HeldBinary`] (owner and mode, S-3), the
/// name is restored to it ([`restore_name`]), and it is executed with the **original** argv of
/// `plan` (whose `argv[0]` ends in `-sidecar`, never the `.bak` path), the plan's environment
/// with every handover variable scrubbed, and no fd inherited besides stdio. On success this
/// never returns.
///
/// Every handed-over fd must be `CLOEXEC` again first, or the exec is refused
/// ([`UpdateError::StrayFds`]): the old binary starts afresh, takes the journal lock and binds
/// the socket itself.
///
/// So this path is **not** seamless (red-keep T3-b S-2). From the exec until the old binary is
/// up, nobody holds the journal lock and nobody listens: the listening socket closed with the
/// exec, so accepting stops there, and a client that connects in that window is refused and must
/// retry. Nothing already accepted is lost: step 7 failed before the new process accepted.
///
/// Accepted limit for v1.3 (Hand ruling 841baf08f8e0, M2; the v1.4 follow-up is filed by Hand): the
/// rollback does not preserve the carried stdin bytes or the MCP session. On a step-7 failure the
/// bytes the old process had already read from stdin, and its MCP session, are dropped with the
/// scrubbed handover environment. The old binary reads a carry only when it starts as a successor, so
/// keeping them would be a protocol change. The client therefore re-initialises its MCP session after
/// the restart.
pub fn rollback(bak: &Path, want: &[u8; 32], exe: &Path, plan: &ExecPlan<'_>) -> UpdateError {
    match rollback_inner(bak, want, exe, plan) {
        Ok(never) => match never {},
        Err(e) => e,
    }
}

fn rollback_inner(
    bak: &Path,
    want: &[u8; 32],
    exe: &Path,
    plan: &ExecPlan<'_>,
) -> Result<std::convert::Infallible, UpdateError> {
    // S1: an empty argv is a refusal here, before the name changes, as the exec would refuse it.
    let argv0 = plan
        .argv
        .first()
        .ok_or_else(|| UpdateError::BadPlan("argv is empty".into()))?;
    check_argv0(argv0)?;
    rollback_target(bak, exe)?;
    // H1: the `.bak` is the one the old process hashed, not whatever sits at that path now.
    let held = HeldBinary::open_verified(bak, want)?;
    // L2: an exec of it would fail after the name had already changed, so refuse first.
    let meta = held.file.metadata().map_err(io_err("fstat the .bak"))?;
    if !exec_permitted(
        &meta,
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    ) {
        return Err(UpdateError::BadRollback(format!("{} is not executable", bak.display())));
    }
    let mut env = plan.env.clone();
    scrub_handover_env(&mut env);
    let back = ExecPlan {
        argv: plan.argv.clone(),
        env,
        inherit: Vec::new(),
    };
    // Refuse before the name changes if the exec would be refused anyway.
    let stray = stray_inheritable_fds(&[]).map_err(io_err("read /proc/self/fdinfo"))?;
    if !stray.is_empty() {
        return Err(UpdateError::StrayFds(stray));
    }
    restore_name(&held, bak, exe)?;
    // Execute through the name, not through the `.bak` the first open used: the kernel takes
    // the old binary's `current_exe` from that path, and its next update works beside it.
    let named = HeldBinary::open_verified(exe, want)?;
    if named.id != held.id {
        return Err(UpdateError::InstalledMismatch(exe.to_path_buf()));
    }
    Err(named.exec(&back))
}
