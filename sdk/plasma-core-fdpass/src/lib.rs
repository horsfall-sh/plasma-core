// SPDX-License-Identifier: AGPL-3.0-only

//! Adopt the fds a sidecar hands across `exec` (a139 §5 S14, step 6 to step 7).
//!
//! The old sidecar clears `CLOEXEC` on its listening socket, its journal lock and the stdin
//! carry memfd, and names them in the environment of the new one. Taking them over as
//! [`OwnedFd`] is one `from_raw_fd`, and that is the only `unsafe` in this crate. D87 records it
//! (lead AUTHORITY 22f789483879); `ci/unsafe-sites.txt` lists every unsafe site in the project,
//! and `ci/unsafe-sites.sh` fails on one that is not listed.
//!
//! Each fd travels as `<fd>:<dev>:<ino>` ([`handover_value`] on the old side): the number and the
//! identity of the file it was when the old process handed it over.
//!
//! `from_raw_fd` is sound when the number is open and nothing else in the process owns it.
//! [`adopt`] makes that true rather than assumed:
//!
//! - it refuses unless the process has exactly one thread, so it runs at the top of `main`,
//!   before anything has had a chance to wrap an inherited number;
//! - a number is adopted at most once per process (a claim-once set), so two [`OwnedFd`]s never
//!   alias;
//! - the number is above stdio, open, of the kind the variable names, and the very file the old
//!   process named: its `(dev, ino)` match, so a recycled number is refused. Before the fd is
//!   owned, this can only be looked at through `/proc/self/fd/N`, whose stat is the fd's own
//!   inode (the magic link resolves to the open file, not to a name);
//! - right after it is owned, `fstat` on the new [`OwnedFd`] must give the same `(dev, ino)`; on
//!   a mismatch the number is released unclosed and the call fails;
//! - its `CLOEXEC` is clear. Step 6 clears it on what it hands over, and std opens everything
//!   with it set, so a number that a `File` or socket of this process already owns is refused;
//! - `CLOEXEC` is set again on the new [`OwnedFd`] at once, so a later spawn does not leak it.
//!
//! The variables themselves are not removed from this process's environment
//! (`std::env::remove_var` is `unsafe` in edition 2024 and sound only single-threaded). The
//! claim-once set is what stops a second adoption, and every exec or spawn site removes the
//! variables from the child with [`scrub`].

#![deny(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, IntoRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::process::Command;
use std::sync::Mutex;

/// What a handed-over fd must be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A socket (the listener).
    Socket,
    /// A regular file whose open file description holds a lock (the journal lock).
    LockHolder,
    /// A memfd (the stdin carry).
    Memfd,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Kind::Socket => "a socket",
            Kind::LockHolder => "a regular file holding a lock",
            Kind::Memfd => "a memfd",
        })
    }
}

/// Why an fd was not adopted. Every case leaves the number untouched.
#[derive(Debug)]
pub enum AdoptError {
    /// The value is not `<fd>:<dev>:<ino>` in decimal.
    NotAnFd { var: &'static str, value: String },
    /// The number is 0, 1 or 2.
    Stdio { var: &'static str, fd: RawFd },
    /// The number is not open.
    Closed {
        var: &'static str,
        fd: RawFd,
        err: io::Error,
    },
    /// The fd is not the kind the variable names.
    WrongKind { var: &'static str, fd: RawFd, want: Kind },
    /// `CLOEXEC` is set, so this process opened it: it was not handed over.
    NotInherited { var: &'static str, fd: RawFd },
    /// The fd is not the file the old process handed over: its `(dev, ino)` differ.
    Mismatch {
        var: &'static str,
        fd: RawFd,
        want: (u64, u64),
        got: (u64, u64),
    },
    /// The number was adopted already in this process.
    Claimed { var: &'static str, fd: RawFd },
    /// The process has more than one thread, so this is not the top of `main`.
    Threads(usize),
    /// Reading `/proc`, or setting `CLOEXEC`, failed.
    Io { var: &'static str, err: io::Error },
}

impl fmt::Display for AdoptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdoptError::NotAnFd { var, value } => write!(f, "{var}={value:?} is not <fd>:<dev>:<ino>"),
            AdoptError::Mismatch { var, fd, want, got } => {
                write!(f, "{var}={fd} is inode {got:?}, not the handed-over {want:?}")
            }
            AdoptError::Stdio { var, fd } => write!(f, "{var}={fd} names stdio"),
            AdoptError::Closed { var, fd, err } => write!(f, "{var}={fd} is not open: {err}"),
            AdoptError::WrongKind { var, fd, want } => write!(f, "{var}={fd} is not {want}"),
            AdoptError::NotInherited { var, fd } => write!(f, "{var}={fd} has CLOEXEC set: not handed over"),
            AdoptError::Claimed { var, fd } => write!(f, "{var}={fd} was adopted already"),
            AdoptError::Threads(n) => write!(f, "{n} threads: fds are adopted only before the first spawn"),
            AdoptError::Io { var, err } => write!(f, "{var}: {err}"),
        }
    }
}

impl std::error::Error for AdoptError {}

/// The numbers adopted in this process. Never shrinks: a number is adopted once, even after its
/// [`OwnedFd`] is dropped and the kernel reuses it.
static CLAIMED: Mutex<BTreeSet<RawFd>> = Mutex::new(BTreeSet::new());

/// An fd as it is handed over: its number and the `(dev, ino)` of the file it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handed {
    pub fd: RawFd,
    pub dev: u64,
    pub ino: u64,
}

/// `<fd>:<dev>:<ino>`, each decimal digits only; the number above stdio.
pub fn parse(var: &'static str, value: &OsStr) -> Result<Handed, AdoptError> {
    let bad = || AdoptError::NotAnFd {
        var,
        value: value.to_string_lossy().into_owned(),
    };
    let s = value.to_str().ok_or_else(bad)?;
    let mut parts = s.split(':');
    let mut num = || {
        parts
            .next()
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(bad)
    };
    let (fd, dev, ino) = (num()?, num()?, num()?);
    if parts.next().is_some() {
        return Err(bad());
    }
    let fd = fd.parse::<RawFd>().map_err(|_| bad())?;
    let (dev, ino) = (
        dev.parse::<u64>().map_err(|_| bad())?,
        ino.parse::<u64>().map_err(|_| bad())?,
    );
    if fd <= 2 {
        return Err(AdoptError::Stdio { var, fd });
    }
    Ok(Handed { fd, dev, ino })
}

/// The value the old process puts in the new one's environment for `fd`: `<fd>:<dev>:<ino>`,
/// the identity from `fstat` (on a dup, which shares the open file).
pub fn handover_value(fd: BorrowedFd<'_>) -> io::Result<String> {
    let meta = fs::File::from(fd.try_clone_to_owned()?).metadata()?;
    Ok(format!("{}:{}:{}", fd.as_raw_fd(), meta.dev(), meta.ino()))
}

/// Whether `fd` is open and of `kind`, looked at by its `/proc/self` path, which needs no
/// ownership of it.
pub fn check_kind(var: &'static str, fd: RawFd, kind: Kind) -> Result<(), AdoptError> {
    let info =
        fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).map_err(|err| AdoptError::Closed { var, fd, err })?;
    let path = format!("/proc/self/fd/{fd}");
    let wrong = || AdoptError::WrongKind { var, fd, want: kind };
    let ok = match kind {
        Kind::Socket => fs::metadata(&path)
            .map_err(|err| AdoptError::Io { var, err })?
            .file_type()
            .is_socket(),
        Kind::LockHolder => {
            fs::metadata(&path)
                .map_err(|err| AdoptError::Io { var, err })?
                .file_type()
                .is_file()
                && info.lines().any(is_exclusive_flock)
        }
        Kind::Memfd => {
            use std::os::unix::ffi::OsStrExt as _;
            fs::read_link(&path)
                .map_err(|err| AdoptError::Io { var, err })?
                .as_os_str()
                .as_bytes()
                .starts_with(b"/memfd:")
        }
    };
    if ok { Ok(()) } else { Err(wrong()) }
}

/// Whether a `/proc/self/fdinfo` `lock:` line describes an exclusive `FLOCK` lock
/// (`lock:\t<n>: FLOCK  ADVISORY  WRITE ...`).
fn is_exclusive_flock(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("lock:") else {
        return false;
    };
    let mut fields = rest.split_whitespace();
    let _num = fields.next();
    matches!(
        (fields.next(), fields.next(), fields.next()),
        (Some("FLOCK"), Some(_), Some("WRITE"))
    )
}

/// `O_CLOEXEC` as `/proc/self/fdinfo` prints it in `flags:` (octal).
const O_CLOEXEC: u32 = rustix::fs::OFlags::CLOEXEC.bits();

/// Whether `fd` has `CLOEXEC` clear, as a handed-over fd does, read from its fdinfo.
pub fn is_inherited(var: &'static str, fd: RawFd) -> Result<bool, AdoptError> {
    let info =
        fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).map_err(|err| AdoptError::Closed { var, fd, err })?;
    let flags = info
        .lines()
        .find_map(|l| l.strip_prefix("flags:"))
        .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
        .ok_or_else(|| AdoptError::Io {
            var,
            err: io::Error::other(format!("fdinfo {fd} has no flags line")),
        })?;
    Ok(flags & O_CLOEXEC == 0)
}

/// The number of threads in this process.
pub fn threads() -> io::Result<usize> {
    Ok(fs::read_dir("/proc/self/task")?.count())
}

/// Adopt the fd named by `var`, whose value is `value` (`None` when `var` is unset: `Ok(None)`).
/// See the crate docs for what is checked first. On `Ok(Some)` the caller owns the fd, with
/// `CLOEXEC` set.
pub fn adopt(var: &'static str, value: Option<&OsStr>, kind: Kind) -> Result<Option<OwnedFd>, AdoptError> {
    let Some(value) = value else { return Ok(None) };
    adopt_handed(var, parse(var, value)?, kind).map(Some)
}

/// [`adopt`] for a value already parsed, as step 7 holds it after its own checks: the same
/// checks again, here, because only this call can make them and the claim one step. `var` names
/// the variable in errors. A number at or below stdio is refused as [`parse`] refuses it.
pub fn adopt_handed(var: &'static str, h: Handed, kind: Kind) -> Result<OwnedFd, AdoptError> {
    let fd = h.fd;
    if fd <= 2 {
        return Err(AdoptError::Stdio { var, fd });
    }
    let n = threads().map_err(|err| AdoptError::Io { var, err })?;
    if n != 1 {
        return Err(AdoptError::Threads(n));
    }
    // Held to the end, so the check and the claim are one step.
    let mut claimed = CLAIMED.lock().unwrap_or_else(|p| p.into_inner());
    if claimed.contains(&fd) {
        return Err(AdoptError::Claimed { var, fd });
    }
    check_kind(var, fd, kind)?;
    if !is_inherited(var, fd)? {
        return Err(AdoptError::NotInherited { var, fd });
    }
    // The fd's own inode, through the magic link: the only look at it possible before owning it.
    let pre = fs::metadata(format!("/proc/self/fd/{fd}")).map_err(|err| AdoptError::Io { var, err })?;
    let mismatch = |got: (u64, u64)| AdoptError::Mismatch {
        var,
        fd,
        want: (h.dev, h.ino),
        got,
    };
    if (pre.dev(), pre.ino()) != (h.dev, h.ino) {
        return Err(mismatch((pre.dev(), pre.ino())));
    }
    claimed.insert(fd);
    let owned = take(fd);
    drop(claimed);
    // And `fstat` on what is now owned. One thread, so nothing changed the number in between; if
    // it differs anyway, give the number back unclosed (its owner, if any, is not us) and stop.
    let file = fs::File::from(owned);
    let post = match file.metadata() {
        Ok(m) => m,
        Err(err) => {
            let _ = file.into_raw_fd();
            return Err(AdoptError::Io { var, err });
        }
    };
    if (post.dev(), post.ino()) != (h.dev, h.ino) {
        let _ = file.into_raw_fd();
        return Err(mismatch((post.dev(), post.ino())));
    }
    let owned = OwnedFd::from(file);
    set_cloexec(&owned).map_err(|err| AdoptError::Io { var, err })?;
    Ok(owned)
}

/// [`adopt`] with the value read from this process's environment.
pub fn adopt_env(var: &'static str, kind: Kind) -> Result<Option<OwnedFd>, AdoptError> {
    adopt(var, std::env::var_os(var).as_deref(), kind)
}

/// Remove `vars` from a child's environment. Every exec or spawn site in a process that adopted
/// fds calls this, because the variables stay in this process's own environment.
pub fn scrub<'c>(cmd: &'c mut Command, vars: &[&str]) -> &'c mut Command {
    for v in vars {
        cmd.env_remove(v);
    }
    cmd
}

#[allow(unsafe_code)]
fn take(fd: RawFd) -> OwnedFd {
    use std::os::fd::FromRawFd as _;
    // SAFETY: `adopt` calls this only when all of these hold:
    // - `fd` is open: its fdinfo was just read;
    // - it is the file handed over: kind and (dev, ino) were checked (and fstat confirms after);
    // - nothing else owns it: its CLOEXEC is clear, which no fd std opens has, so no File or
    //   socket of this process wraps it; the process has one thread, so nothing ran
    //   concurrently to wrap it between the check and here; and the number is not in CLAIMED
    //   (whose lock is held across the check and the insert), so no earlier `adopt` made an
    //   OwnedFd for it;
    // - it is not stdio, which std's own handles own.
    // An inherited number is owned by nobody until it is adopted; the caller adopts at the top
    // of main, before ANY thread exists: its own, and any a dependency spawns lazily (a runtime,
    // a logger, a signal thread). That is checked, not assumed: `threads()` counts
    // /proc/self/task, so such a thread fails the adopt with `Threads(n)` instead of racing it.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn set_cloexec(fd: &OwnedFd) -> io::Result<()> {
    use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
    let flags = fcntl_getfd(fd)?;
    fcntl_setfd(fd, flags | FdFlags::CLOEXEC)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    /// The one `unsafe` line, where Miri can see it. [`adopt`] cannot run there: it asks `/proc`
    /// about the number, and Miri's numbers are its own. So a number is given up and taken here.
    #[test]
    fn a_number_its_owner_gave_up_is_owned_again() {
        let number = fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap()
            .into_raw_fd();
        let owned = take(number);
        assert_eq!(owned.as_raw_fd(), number);
        fs::File::from(owned).write_all(b"x").unwrap();
    }
}
