// SPDX-License-Identifier: AGPL-3.0-only

//! The local Unix socket: `0600`, inside a `0700` directory, fail-closed on anything else.
//!
//! client-api §1 puts the SDK bindings on a local socket. The only thing standing between
//! another user on the box and an agent's signing key is this file's mode, so binding it is
//! written to refuse rather than to cope:
//!
//! - the parent directory is created `0700` and **checked** `0700` — a socket at `0600` in a
//!   world-writable directory is not protected, because the path can be replaced;
//! - a path that already exists is probed: if something answers, another sidecar is live and
//!   this one exits instead of stealing its socket; only a **socket** whose connection is
//!   refused counts as stale and is unlinked, and anything else at the path is refused, never
//!   removed;
//! - the mode is set immediately after `bind` and then read back, because `bind` uses the
//!   process umask and a socket that ended up group-readable must not be served. The window
//!   between the two is why the directory is `0700`: during it the path cannot be reached.
//!
//! What this does **not** do is identify the peer. Any process running as this user can
//! connect, which is the same trust boundary as the key files themselves (`0600`, same user).
//! Peer credentials (`SO_PEERCRED`) would need libc and would not buy a new boundary; R4 is
//! invited to disagree.

use std::io::{self, BufReader, ErrorKind};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

/// Mode for the socket and for its directory.
pub const SOCK_MODE: u32 = 0o600;
pub const DIR_MODE: u32 = 0o700;

fn deny(msg: String) -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, msg)
}

/// Prepare the parent directory: a real directory (not a symlink), mode `0700`, created if
/// absent.
///
/// It does **not** check the owner, and the old wording claiming it did was wrong (R4 finding
/// 12). It does not need to: a `0700` directory belonging to another user is one this process
/// cannot traverse, so `bind` fails closed a moment later. What remains unchecked is the case
/// the mode cannot express — the same uid is the boundary, as the module header says.
fn prepare_dir(dir: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(md) if md.is_dir() => {
            let mode = md.permissions().mode() & 0o777;
            if mode != DIR_MODE {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(DIR_MODE))?;
                let now = std::fs::symlink_metadata(dir)?.permissions().mode() & 0o777;
                if now != DIR_MODE {
                    return Err(deny(format!("{} is mode {:o}, not {:o}", dir.display(), now, DIR_MODE)));
                }
            }
            Ok(())
        }
        // A symlink is refused outright: the thing we checked and the thing we bind in would
        // not have to be the same directory.
        Ok(_) => Err(deny(format!("{} is not a directory", dir.display()))),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(DIR_MODE))?;
            // Read it back, as the existing-directory branch does: a mode that did not take is
            // refused, not served.
            let now = std::fs::symlink_metadata(dir)?.permissions().mode() & 0o777;
            if now != DIR_MODE {
                return Err(deny(format!("{} is mode {:o}, not {:o}", dir.display(), now, DIR_MODE)));
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Probe a socket path: `Ok(true)` if a sidecar answers, `Ok(false)` only if the connection
/// is refused (a dead socket), and the error for anything else, which is not proof of death.
fn someone_is_listening(path: &Path) -> io::Result<bool> {
    match UnixStream::connect(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Ok(false),
        Err(e) => Err(e),
    }
}

/// Hold an exclusive `flock` on the (0700) parent directory until the guard is dropped.
///
/// The check, the unlink and the bind below are three steps. Without a lock, two sidecars
/// starting together can both see a stale socket, and the slower one unlinks the path the
/// faster one has just bound: a live socket nobody can reach (K1). The lock is held only for
/// those steps, so a live sidecar never holds it while serving.
fn lock_dir(dir: &Path) -> io::Result<std::fs::File> {
    let f = std::fs::File::open(dir)?;
    loop {
        match rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive) {
            Ok(()) => return Ok(f),
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

/// Set the socket's mode and read it back; refuse if it did not take.
fn secure(path: &Path) -> io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(SOCK_MODE))?;
    let mode = std::fs::symlink_metadata(path)?.permissions().mode() & 0o777;
    if mode != SOCK_MODE {
        return Err(deny(format!("socket ended up mode {mode:o}, not {SOCK_MODE:o}")));
    }
    Ok(())
}

/// Bind the socket, or refuse and say why.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    bind_with(path, secure)
}

/// [`bind`] with the permission step injected, so a failure of it can be tested.
fn bind_with(path: &Path, secure: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<UnixListener> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "socket path has no directory"))?;
    prepare_dir(dir)?;
    let _lock = lock_dir(dir)?;

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        // Only a socket can be a dead sidecar's leftover. Anything else at this path (a file,
        // a directory, a symlink) is someone's data, possibly the live journal, and a failed
        // connect says nothing about it: refuse and leave it where it is (Q5 MUST 2).
        if !meta.file_type().is_socket() {
            return Err(deny(format!(
                "{} exists and is not a socket; refusing to remove it",
                path.display()
            )));
        }
        let live = someone_is_listening(path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "{}: connect failed ({e}); not proof the socket is dead, refusing to remove it",
                    path.display()
                ),
            )
        })?;
        if live {
            return Err(io::Error::new(
                ErrorKind::AddrInUse,
                format!("{} is already served by another sidecar", path.display()),
            ));
        }
        // Nothing answered: a leftover from a killed process. Remove only the path we probed.
        std::fs::remove_file(path)?;
    }

    let listener = UnixListener::bind(path)?;
    // K3: whatever fails after the bind, the socket must not be left at a mode we did not
    // choose.
    if let Err(e) = secure(path) {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(listener)
}

/// Which file the socket path pointed at when we bound it: device and inode.
///
/// A path is not an identity. Unlinking the path at shutdown without checking can delete a
/// **successor's** live socket — our process exits, a new sidecar binds the same path, our
/// cleanup runs and the new one is unreachable with no error anywhere (R4 finding 8). The pair
/// is read with `std::os::unix::fs::MetadataExt`, so no `libc` (ADR 0001).
pub fn ident(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    // `symlink_metadata`: a symlink put at the path is its own identity, never the target's.
    let m = std::fs::symlink_metadata(path)?;
    Ok((m.dev(), m.ino()))
}

/// Unlink the socket only if the path still names the file we bound.
///
/// Anything else — a different inode, a vanished path, an unreadable parent — is left alone:
/// the worst outcome of not unlinking is a stale socket the next `bind` probes and replaces,
/// and the worst outcome of unlinking wrongly is a live sidecar nobody can reach.
pub fn remove_if_ours(path: &Path, bound: (u64, u64)) {
    match ident(path) {
        Ok(now) if now == bound => {
            if let Err(e) = std::fs::remove_file(path) {
                eprintln!("plasma-core-sidecar: could not remove {}: {e}", path.display());
            }
        }
        Ok(_) => eprintln!(
            "plasma-core-sidecar: {} is no longer the socket this process bound; left in place",
            path.display()
        ),
        Err(_) => {}
    }
}

/// Serve one connection to exhaustion: newline-delimited JSON-RPC, same dispatcher as stdio.
pub fn serve_conn<D: crate::Dispatch>(d: &mut D, stream: UnixStream) -> io::Result<()> {
    let w = stream.try_clone()?;
    crate::serve(d, BufReader::new(stream), w)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("plasma-core-sock-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn bind_creates_a_0600_socket_in_a_0700_directory() {
        let dir = tmp("mode");
        let path = dir.join("sidecar.sock");
        let l = bind(&path).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
            SOCK_MODE
        );
        assert_eq!(
            std::fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o777,
            DIR_MODE
        );
        drop(l);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_loose_directory_is_tightened_before_the_socket_exists() {
        let dir = tmp("loose");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let path = dir.join("sidecar.sock");
        let l = bind(&path).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o777,
            DIR_MODE
        );
        drop(l);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_live_socket_is_never_stolen_and_a_dead_one_is_replaced() {
        let dir = tmp("live");
        let path = dir.join("sidecar.sock");
        let first = bind(&path).unwrap();
        let err = bind(&path).expect_err("a second sidecar must refuse");
        assert_eq!(err.kind(), ErrorKind::AddrInUse);
        // Drop the listener: the path stays, but nothing answers it any more.
        drop(first);
        let second = bind(&path).expect("a stale path is reclaimed");
        assert_eq!(
            std::fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
            SOCK_MODE
        );
        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_path_that_is_not_a_socket_is_refused_and_never_removed() {
        let dir = tmp("notsock");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(DIR_MODE)).unwrap();
        // A regular file (say, the journal) sits where the socket would go.
        let path = dir.join("sidecar.sock");
        std::fs::write(&path, b"journal bytes").unwrap();
        let err = bind(&path).expect_err("a non-socket path must be refused");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(&path).unwrap(), b"journal bytes");
        // A symlink at the path is refused too, and both it and its target stay.
        let target = dir.join("target");
        std::fs::write(&target, b"kept").unwrap();
        let link = dir.join("link.sock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = bind(&link).expect_err("a symlink at the socket path must be refused");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"kept");
        // A directory at the path is refused, and it and its contents stay.
        let sub = dir.join("dir.sock");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("inside"), b"kept").unwrap();
        let err = bind(&sub).expect_err("a directory at the socket path must be refused");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(sub.join("inside")).unwrap(), b"kept");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_dead_socket_is_kept_unless_the_connect_was_refused() {
        let dir = tmp("unrefused");
        let path = dir.join("sidecar.sock");
        drop(bind(&path).unwrap());
        // Mode 000: connect fails with EACCES, which says nothing about whether it is dead.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Under root (some CI runners), mode 000 does not stop the connect, which is then
        // refused and the path rightly reclaimed: this case only exists where EACCES happens.
        if UnixStream::connect(&path).is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused) {
            eprintln!("skipped: mode 000 does not deny connect here (running as root?)");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let ino = std::fs::symlink_metadata(&path).unwrap().ino();
        let err = bind(&path).expect_err("an unrefused connect failure must not reclaim the path");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(err.to_string().contains(&path.display().to_string()), "{err}");
        assert_eq!(std::fs::symlink_metadata(&path).unwrap().ino(), ino);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_symlinked_directory_is_refused() {
        let dir = tmp("link");
        let real = dir.with_extension("real");
        let _ = std::fs::remove_dir_all(&real);
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &dir).unwrap();
        let err = bind(&dir.join("sidecar.sock")).expect_err("a symlinked directory must be refused");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        let _ = std::fs::remove_file(&dir);
        let _ = std::fs::remove_dir_all(&real);
    }

    #[test]
    fn a_failed_permission_step_leaves_no_socket_behind() {
        let dir = tmp("k3");
        let path = dir.join("sidecar.sock");
        let r = bind_with(&path, |_| Err(deny("forced".into())));
        assert!(r.is_err());
        assert!(std::fs::symlink_metadata(&path).is_err(), "the bound socket is removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ident_does_not_follow_a_symlink() {
        let dir = tmp("k4");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let t = std::fs::metadata(&target).unwrap();
        assert_ne!(ident(&link).unwrap(), (t.dev(), t.ino()), "a symlink is not its target");
        assert_eq!(ident(&target).unwrap(), (t.dev(), t.ino()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_waits_while_the_directory_lock_is_held() {
        let dir = tmp("k1");
        let path = dir.join("sidecar.sock");
        prepare_dir(&dir).unwrap();
        let guard = lock_dir(&dir).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        let h = std::thread::spawn(move || {
            let r = bind(&p);
            tx.send(r.is_ok()).unwrap();
            r
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300)).is_err(),
            "bind must not proceed while another holder has the lock"
        );
        drop(guard);
        assert!(rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap());
        let _l = h.join().unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_concurrent_starts_over_a_stale_socket_leave_one_live_socket() {
        let dir = tmp("k1b");
        let path = dir.join("sidecar.sock");
        drop(bind(&path).unwrap()); // leaves a dead socket file behind
        let hs: Vec<_> = (0..2)
            .map(|_| {
                let p = path.clone();
                std::thread::spawn(move || bind(&p))
            })
            .collect();
        let rs: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(rs.iter().filter(|r| r.is_ok()).count(), 1, "exactly one start wins");
        assert!(UnixStream::connect(&path).is_ok(), "the winner's socket is reachable");
        drop(rs);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
