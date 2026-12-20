// SPDX-License-Identifier: AGPL-3.0-only

//! T3-b.2: step 6's fd variables ([`handover_env`]) through step 7 ([`Inherited::check`], then
//! [`Inherited::adopt`]). `harness = false`: adoption is refused once a second thread exists,
//! so this is a plain single-threaded `main`, as the top of the sidecar's is. Each case prints
//! its name; any failure panics and fails the binary.

use plasma_core_sidecar::selfupdate::{
    ENV_MCP_RESUME, ENV_UPGRADE_FROM, Inherited, UpdateError, handover_env, is_cloexec, set_cloexec,
};
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, IntoRawFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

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
    let p = base.join(format!("wb-t3b2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    Dir(p)
}

fn case(name: &str) {
    println!("case {name}");
}

/// What the rest of step 6's environment carries.
fn rest() -> Vec<(OsString, OsString)> {
    vec![
        (ENV_MCP_RESUME.into(), "2025-06-18".into()),
        (
            ENV_UPGRADE_FROM.into(),
            "/opt/plasma-core/bin/plasma-core-sidecar.1.2.0.bak".into(),
        ),
    ]
}

/// Step 6 on `listen`, `lock` and `carry`: clear `CLOEXEC`, write the variables, then give up
/// the numbers, as the old process image does when it is replaced.
fn hand_over(listen: OwnedFd, lock: OwnedFd, carry: Option<OwnedFd>) -> Vec<(OsString, OsString)> {
    for fd in [Some(&listen), Some(&lock), carry.as_ref()].into_iter().flatten() {
        set_cloexec(fd.as_fd(), false).unwrap();
    }
    let mut env = handover_env(listen.as_fd(), lock.as_fd(), carry.as_ref().map(|c| c.as_fd())).unwrap();
    env.extend(rest());
    let _ = (listen.into_raw_fd(), lock.into_raw_fd(), carry.map(|c| c.into_raw_fd()));
    env
}

fn locked(d: &Dir, name: &str) -> OwnedFd {
    let f = File::create(d.0.join(name)).unwrap();
    f.try_lock().unwrap();
    f.into()
}

fn main() {
    let d = dir();

    case("handover_env names each fd as <fd>:<dev>:<ino>, the carry only when there is one");
    let probe = UnixListener::bind(d.0.join("probe")).unwrap();
    let probe_lock = locked(&d, "probe.lock");
    let env = handover_env(probe.as_fd(), probe_lock.as_fd(), None).unwrap();
    assert_eq!(env.len(), 2, "{env:?}");
    for (k, v) in &env {
        let v = v.to_str().unwrap();
        assert_eq!(v.split(':').count(), 3, "{k:?}={v}");
        assert!(
            v.split(':')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
            "{v}"
        );
    }
    drop((probe, probe_lock));

    case("what step 6 hands over is checked, then adopted with CLOEXEC set again");
    let sock = d.0.join("sock");
    let listen: OwnedFd = UnixListener::bind(&sock).unwrap().into();
    let carry = rustix::fs::memfd_create("plasma-core-carry", rustix::fs::MemfdFlags::empty()).unwrap();
    let nums = (listen.as_raw_fd(), carry.as_raw_fd());
    let lock = locked(&d, "journal.lock");
    let lock_num = lock.as_raw_fd();
    let env = hand_over(listen, lock, Some(carry));
    let got = Inherited::check(&env).unwrap();
    let a = got.adopt().unwrap();
    assert_eq!(a.listen.as_raw_fd(), nums.0);
    assert_eq!(a.lock.as_raw_fd(), lock_num);
    assert_eq!(a.carry.as_ref().map(|c| c.as_raw_fd()), Some(nums.1));
    assert!(is_cloexec(a.listen.as_fd()).unwrap() && is_cloexec(a.lock.as_fd()).unwrap());
    assert!(is_cloexec(a.carry.as_ref().unwrap().as_fd()).unwrap());

    case("the adopted listener still accepts on the same path");
    let mut client = UnixStream::connect(&sock).unwrap();
    let (mut server, _) = a.listen.accept().unwrap();
    client.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    server.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");

    case("the lock is still held through the adopted file");
    let again = File::open(d.0.join("journal.lock")).unwrap();
    assert!(again.try_lock().is_err(), "a second open file must not get the lock");

    case("a second adopt of the same handover is refused");
    match got.adopt() {
        Err(UpdateError::Inherited(why)) => assert!(why.contains("adopted already"), "{why}"),
        r => panic!("{r:?}"),
    }

    case("a number this process still owns (CLOEXEC set) passes check but is refused by adopt");
    let mine = UnixListener::bind(d.0.join("mine")).unwrap();
    let mine_lock = locked(&d, "mine.lock");
    let mut env = handover_env(mine.as_fd(), mine_lock.as_fd(), None).unwrap();
    env.extend(rest());
    let checked = Inherited::check(&env).unwrap();
    match checked.adopt() {
        Err(UpdateError::Inherited(why)) => assert!(why.contains("CLOEXEC set"), "{why}"),
        r => panic!("{r:?}"),
    }
    assert!(
        mine.local_addr().is_ok(),
        "a refused adopt leaves the fd open and its owner's"
    );

    case("adopt is refused once a second thread exists");
    let l2: OwnedFd = UnixListener::bind(d.0.join("sock2")).unwrap().into();
    let env = hand_over(l2, locked(&d, "two.lock"), None);
    let checked = Inherited::check(&env).unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let t = std::thread::spawn(move || rx.recv());
    match checked.adopt() {
        Err(UpdateError::Inherited(why)) => assert!(why.contains("threads"), "{why}"),
        r => panic!("{r:?}"),
    }
    tx.send(()).unwrap();
    let _ = t.join();

    case("a number reused by another file after the handover is refused by check");
    let old: OwnedFd = UnixListener::bind(d.0.join("old")).unwrap().into();
    let old_lock = locked(&d, "old.lock");
    let mut env = handover_env(old.as_fd(), old_lock.as_fd(), None).unwrap();
    env.extend(rest());
    let n = old.as_raw_fd();
    drop(old);
    let new = UnixListener::bind(d.0.join("new")).unwrap();
    assert_eq!(new.as_raw_fd(), n, "the lowest free number is reused");
    match Inherited::check(&env) {
        Err(UpdateError::Inherited(why)) => assert!(why.contains("not the handed-over"), "{why}"),
        r => panic!("{r:?}"),
    }
    drop((new, old_lock));

    println!("ok: all step 7 adopt cases passed");
}
