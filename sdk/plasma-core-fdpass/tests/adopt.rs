// SPDX-License-Identifier: AGPL-3.0-only

//! T3-b.0: what `adopt` takes and what it refuses. `harness = false`: a plain `main` with one
//! thread, as the top of the sidecar's `main` is, so adoption is allowed at all. Each case
//! prints its name; any failure panics and fails the binary.

use plasma_core_fdpass::{AdoptError, Kind, adopt, handover_value, scrub, threads};
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::{AsFd as _, AsRawFd as _, IntoRawFd as _, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::Command;

const VARS: [&str; 3] = [
    "PLASMA_CORE_LISTEN_FD",
    "PLASMA_CORE_LOCK_FD",
    "PLASMA_CORE_STDIN_CARRY",
];

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn dir() -> Dir {
    let base = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let p = base.join(format!("wb-fdpass-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    Dir(p)
}

/// What step 6 does to an fd before exec: clear CLOEXEC and write its `<fd>:<dev>:<ino>`. Then
/// give up ownership of the number, as the old process image does when it is replaced.
fn hand_over(fd: OwnedFd) -> (RawFd, String) {
    use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
    let flags = fcntl_getfd(fd.as_fd()).unwrap();
    fcntl_setfd(fd.as_fd(), flags - FdFlags::CLOEXEC).unwrap();
    let value = handover_value(fd.as_fd()).unwrap();
    (fd.into_raw_fd(), value)
}

fn os(v: &str) -> Option<&OsStr> {
    Some(OsStr::new(v))
}

fn has_cloexec(fd: &OwnedFd) -> bool {
    rustix::io::fcntl_getfd(fd)
        .unwrap()
        .contains(rustix::io::FdFlags::CLOEXEC)
}

fn case(name: &str) {
    println!("case {name}");
}

fn main() {
    if std::env::var_os("FDPASS_SCRUB_CHILD").is_some() {
        return scrub_child();
    }
    if cfg!(miri) {
        // Miri answers /proc for itself and not for the program, so nothing can be adopted; the
        // one unsafe line has its own test in src/lib.rs.
        println!("adopt: not run under Miri, see the test in src/lib.rs");
        return;
    }
    assert_eq!(threads().unwrap(), 1, "the test main is single-threaded");
    let d = dir();

    case("unset is Ok(None)");
    assert!(adopt("PLASMA_CORE_STDIN_CARRY", None, Kind::Memfd).unwrap().is_none());

    case("garbage is an Err, never a panic");
    for v in [
        "",
        "3a",
        "-4",
        " 5",
        "5 ",
        "+5",
        "\u{663}",
        "5",
        "5:1",
        "5:1:2:3",
        "5::2",
        "5:1:",
        ":1:2",
        "5:-1:2",
        "5:1:+2",
        "99999999999:1:2",
        "5:1:99999999999999999999999",
    ] {
        match adopt("PLASMA_CORE_LISTEN_FD", Some(OsStr::new(v)), Kind::Socket) {
            Err(AdoptError::NotAnFd { .. }) => {}
            r => panic!("{v:?}: {r:?}"),
        }
    }

    case("stdio is refused");
    for v in ["0:1:2", "1:1:2", "2:1:2"] {
        assert!(matches!(
            adopt("PLASMA_CORE_LISTEN_FD", Some(OsStr::new(v)), Kind::Socket),
            Err(AdoptError::Stdio { .. })
        ));
    }

    case("a closed fd is refused");
    let closed = {
        let f = File::open("/dev/null").unwrap();
        f.as_raw_fd()
    };
    assert!(matches!(
        adopt("PLASMA_CORE_LISTEN_FD", os(&format!("{closed}:1:2")), Kind::Socket),
        Err(AdoptError::Closed { .. })
    ));

    case("each kind is adopted, with CLOEXEC set again");
    let (listen, listen_v) = hand_over(UnixListener::bind(d.0.join("sock")).unwrap().into());
    let lockf = File::create(d.0.join("journal.lock")).unwrap();
    lockf.try_lock().unwrap();
    let (lock, lock_v) = hand_over(lockf.into());
    let (carry, carry_v) =
        hand_over(rustix::fs::memfd_create("plasma-core-carry", rustix::fs::MemfdFlags::empty()).unwrap());
    let a = adopt("PLASMA_CORE_LISTEN_FD", os(&listen_v), Kind::Socket)
        .unwrap()
        .unwrap();
    let b = adopt("PLASMA_CORE_LOCK_FD", os(&lock_v), Kind::LockHolder)
        .unwrap()
        .unwrap();
    let c = adopt("PLASMA_CORE_STDIN_CARRY", os(&carry_v), Kind::Memfd)
        .unwrap()
        .unwrap();
    assert_eq!((a.as_raw_fd(), b.as_raw_fd(), c.as_raw_fd()), (listen, lock, carry));
    assert!(has_cloexec(&a) && has_cloexec(&b) && has_cloexec(&c));

    case("a second adopt of the same number is refused");
    assert!(matches!(
        adopt("PLASMA_CORE_LISTEN_FD", os(&listen_v), Kind::Socket),
        Err(AdoptError::Claimed { .. })
    ));

    case("a wrong kind is refused and the number is not claimed");
    let (sock2, sock2_v) = hand_over(UnixListener::bind(d.0.join("sock2")).unwrap().into());
    let (plain, plain_v) = hand_over(File::create(d.0.join("plain")).unwrap().into());
    for (fd, v, kind) in [
        (sock2, &sock2_v, Kind::Memfd),
        (sock2, &sock2_v, Kind::LockHolder),
        (plain, &plain_v, Kind::Socket),
        (plain, &plain_v, Kind::LockHolder),
    ] {
        match adopt("PLASMA_CORE_LOCK_FD", os(v), kind) {
            Err(AdoptError::WrongKind { want, .. }) => assert_eq!(want, kind),
            r => panic!("{fd} as {kind}: {r:?}"),
        }
    }
    let s2 = adopt("PLASMA_CORE_LISTEN_FD", os(&sock2_v), Kind::Socket)
        .unwrap()
        .unwrap();
    assert_eq!(s2.as_raw_fd(), sock2);
    drop(adopt("PLASMA_CORE_LOCK_FD", os(&plain_v), Kind::Memfd)); // leaves it unclaimed and open

    case("a shared flock is refused as LockHolder and not claimed");
    let sharedf = File::create(d.0.join("shared.lock")).unwrap();
    sharedf.try_lock_shared().unwrap();
    let (shared, shared_v) = hand_over(sharedf.into());
    match adopt("PLASMA_CORE_LOCK_FD", os(&shared_v), Kind::LockHolder) {
        Err(AdoptError::WrongKind {
            want: Kind::LockHolder, ..
        }) => {}
        r => panic!("shared lock {shared}: {r:?}"),
    }

    case("a different inode under the handed-over number is refused and not claimed");
    let (sock5, sock5_v) = hand_over(UnixListener::bind(d.0.join("sock5")).unwrap().into());
    let mut parts = sock5_v.split(':').map(|p| p.parse::<u64>().unwrap());
    let (_, dev, ino) = (parts.next(), parts.next().unwrap(), parts.next().unwrap());
    for wrong in [
        format!("{sock5}:{dev}:{}", ino + 1),
        format!("{sock5}:{}:{ino}", dev + 1),
    ] {
        match adopt("PLASMA_CORE_LISTEN_FD", os(&wrong), Kind::Socket) {
            Err(AdoptError::Mismatch { got, .. }) => assert_eq!(got, (dev, ino)),
            r => panic!("{wrong}: {r:?}"),
        }
    }
    let s5 = adopt("PLASMA_CORE_LISTEN_FD", os(&sock5_v), Kind::Socket)
        .unwrap()
        .unwrap();
    assert_eq!(s5.as_raw_fd(), sock5);

    case("a recycled number (closed, then reused by another file) is refused");
    let old_fd: OwnedFd = UnixListener::bind(d.0.join("sock6")).unwrap().into();
    let (old, old_v) = (old_fd.as_raw_fd(), handover_value(old_fd.as_fd()).unwrap());
    drop(old_fd);
    let (new, _) = hand_over(UnixListener::bind(d.0.join("sock7")).unwrap().into());
    assert_eq!(new, old, "the lowest free number is reused");
    assert!(matches!(
        adopt("PLASMA_CORE_LISTEN_FD", os(&old_v), Kind::Socket),
        Err(AdoptError::Mismatch { .. })
    ));

    case("an fd this process owns (CLOEXEC set) is refused");
    let mine = UnixListener::bind(d.0.join("sock3")).unwrap();
    assert!(matches!(
        adopt(
            "PLASMA_CORE_LISTEN_FD",
            os(&format!("{}:1:2", mine.as_raw_fd())),
            Kind::Socket
        ),
        Err(AdoptError::NotInherited { .. })
    ));
    drop(mine);

    case("a spawned child sees none of the variables");
    let out = Command::new(std::env::current_exe().unwrap())
        .env("FDPASS_SCRUB_CHILD", "1")
        .envs(VARS.map(|v| (v, "7")))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "unset unset unset");

    case("more than one thread is refused");
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let t = std::thread::spawn(move || rx.recv());
    let (_, other_v) = hand_over(UnixListener::bind(d.0.join("sock4")).unwrap().into());
    assert!(matches!(
        adopt("PLASMA_CORE_LISTEN_FD", os(&other_v), Kind::Socket),
        Err(AdoptError::Threads(2))
    ));
    tx.send(()).unwrap();
    let _ = t.join();

    println!("ok: all adopt cases passed");
}

/// Runs with the three variables in its own environment and spawns `sh` through [`scrub`].
fn scrub_child() {
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "echo ${PLASMA_CORE_LISTEN_FD-unset} ${PLASMA_CORE_LOCK_FD-unset} ${PLASMA_CORE_STDIN_CARRY-unset}",
    ]);
    let out = scrub(&mut cmd, &VARS).output().unwrap();
    print!("{}", String::from_utf8_lossy(&out.stdout));
}
