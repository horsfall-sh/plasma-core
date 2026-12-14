// SPDX-License-Identifier: AGPL-3.0-only

//! a139 §5 S14 steps 1 to 6 as one driver (slice S-a a1). A shell script stands in for the new
//! binary (it prints a passing selfcheck line) and a copy of `/bin/sh` for the running one; the
//! exec is injected, so the test process is never replaced.

use std::ffi::OsString;
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
mod common;

use plasma_core_sidecar::quiesce::{Deferred, Gate, Plan};
use plasma_core_sidecar::selfupdate::{
    ENV_LISTEN_FD, ENV_LOCK_FD, ENV_MCP_RESUME, ENV_STDIN_CARRY, ENV_UPGRADE_FROM, ExecPlan, FileId, UpdateError,
    hash_fd, read_carry,
};
use plasma_core_sidecar::update::{Host, Refused, Request, drive, parse_selfcheck_version, seal_carry};

struct Dir(PathBuf);
impl Dir {
    fn new(tag: &str) -> Dir {
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let p = base.join(format!("wb-a1-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn exe_in(d: &Dir) -> PathBuf {
    let exe = d.0.join("x-sidecar");
    fs::copy("/bin/sh", &exe).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    exe
}

/// The version the real sidecar binary (the "new binary" here) reports from `selfcheck`.
const NEW: &str = env!("CARGO_PKG_VERSION");

/// A "new binary" that passes selfcheck: a copy of the real sidecar, named `.new` beside `exe`.
fn new_bin(d: &Dir) -> (PathBuf, [u8; 32]) {
    let p = d.0.join("x-sidecar.new");
    fs::copy(env!("CARGO_BIN_EXE_plasma-core-sidecar"), &p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    let f = fs::File::open(&p).unwrap();
    (p, hash_fd(&f).unwrap())
}

fn req(new: &Path, sha: [u8; 32], version: &str, rollback: bool) -> Request {
    Request {
        new: new.to_path_buf(),
        sha256: sha,
        version: version.into(),
        rollback,
    }
}

struct Fds {
    listen: UnixListener,
    lock: fs::File,
}
fn fds(d: &Dir) -> Fds {
    Fds {
        listen: UnixListener::bind(d.0.join("sock")).unwrap(),
        lock: fs::File::create(d.0.join("journal.lock")).unwrap(),
    }
}

/// One enrolled home on a test bus for the whole process: the selfcheck child is told
/// `--home` this, so the test never reads the operator's own home (hermetic).
fn test_home() -> PathBuf {
    static HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    HOME.get_or_init(|| common::enrolled_home("drive")).clone()
}

fn host<'a>(exe: &Path, running_version: &str, f: &'a Fds) -> Host<'a> {
    Host {
        exe: exe.to_path_buf(),
        running_version: running_version.into(),
        running: FileId::of_path(exe).unwrap(),
        listen: f.listen.as_fd(),
        lock: f.lock.as_fd(),
        mcp: None,
        home: test_home(),
        plan: ExecPlan {
            argv: vec![OsString::from("x-sidecar"), OsString::from("run")],
            env: vec![(OsString::from("KEEP"), OsString::from("1"))],
            inherit: vec![],
        },
    }
}

#[test]
fn the_carry_is_sealed_and_bounded() {
    let c = seal_carry(b"{\"id\":1}\n{\"id\"").unwrap();
    assert_eq!(read_carry(fs::File::from(c)).unwrap(), b"{\"id\":1}\n{\"id\"");
    assert!(matches!(
        seal_carry(&vec![0u8; plasma_core_sidecar::selfupdate::CARRY_MAX + 1]),
        Err(Refused::Carry(_))
    ));
}

#[test]
fn the_selfcheck_version_is_read_from_its_last_ok_line() {
    assert_eq!(
        parse_selfcheck_version("noise\nselfcheck ok version=1.2.3 mcp=2025-06-18\n"),
        Some("1.2.3")
    );
    assert_eq!(parse_selfcheck_version("selfcheck failed\n"), None);
}

#[test]
fn an_upgrade_runs_steps_one_to_six_and_hands_over() {
    let d = Dir::new("up");
    let exe = exe_in(&d);
    let old_bytes = fs::read(&exe).unwrap();
    let (new, sha) = new_bin(&d);
    let f = fds(&d);
    let h = host(&exe, "0.0.1", &f);
    let gate = Gate::new(Some(b"{\"id\":9,\"me".to_vec()));
    let mut seen: Option<ExecPlan<'static>> = None;
    let r = drive(
        &req(&new, sha, NEW, false),
        &h,
        &gate,
        &Plan::default(),
        || true,
        |held, plan| {
            // The exec sees the verified bytes and the original argv; this stand-in fails it.
            assert_eq!(held.sha256(), sha);
            assert_eq!(
                fs::read(&exe).unwrap(),
                fs::read(env!("CARGO_BIN_EXE_plasma-core-sidecar")).unwrap()
            );
            let keys: Vec<_> = plan.env.iter().map(|(k, _)| k.to_str().unwrap().to_string()).collect();
            for k in [
                ENV_LISTEN_FD,
                ENV_LOCK_FD,
                ENV_STDIN_CARRY,
                ENV_MCP_RESUME,
                ENV_UPGRADE_FROM,
                plasma_core_sidecar::selfupdate::ENV_UPGRADE_SHA256,
                "KEEP",
            ] {
                assert!(keys.iter().any(|x| x == k), "{k} missing from {keys:?}");
            }
            assert_eq!(plan.argv, vec![OsString::from("x-sidecar"), OsString::from("run")]);
            assert_eq!(plan.inherit.len(), 3);
            seen = Some(ExecPlan {
                argv: plan.argv.clone(),
                env: plan.env.clone(),
                inherit: vec![],
            });
            UpdateError::Exec(std::io::Error::other("stand-in"))
        },
    );
    assert!(matches!(r, Refused::Update(UpdateError::Exec(_))), "{r}");
    let seen = seen.expect("exec reached");
    let up = seen.env.iter().find(|(k, _)| k == ENV_UPGRADE_FROM).unwrap();
    let bak = d.0.join("x-sidecar.0.0.1.bak");
    assert_eq!(
        std::path::Path::new(&up.1),
        bak,
        "step 7 reads this as the absolute .bak path"
    );
    assert!(std::path::Path::new(&up.1).is_absolute());
    // The exec failed: the name is the old bytes again, so is the .bak, and the gate is open.
    assert_eq!(fs::read(&exe).unwrap(), old_bytes);
    assert_eq!(fs::read(d.0.join("x-sidecar.0.0.1.bak")).unwrap(), old_bytes);
    // The .new was renamed over the name, then the name was restored; the new bytes are kept
    // under their old name so a retry finds them.
    assert_eq!(
        fs::read(&new).unwrap(),
        fs::read(env!("CARGO_BIN_EXE_plasma-core-sidecar")).unwrap(),
        "the new bytes are re-linked at the .new"
    );
    gate.quiesce(&Plan::default(), || true)
        .expect("the gate was resumed, so it can quiesce again");
}

#[test]
fn a_downgrade_is_refused_unless_it_is_a_rollback() {
    let d = Dir::new("down");
    let exe = exe_in(&d);
    let before = fs::read(&exe).unwrap();
    let (new, sha) = new_bin(&d);
    let f = fds(&d);
    let h = host(&exe, "999.0.0", &f);
    let gate = Gate::new(None);
    let r = drive(
        &req(&new, sha, NEW, false),
        &h,
        &gate,
        &Plan::default(),
        || true,
        |_, _| panic!("no exec on a refused downgrade"),
    );
    assert!(matches!(r, Refused::Downgrade { .. }), "{r}");
    assert_eq!(fs::read(&exe).unwrap(), before, "nothing installed");
    assert!(
        !d.0.join("x-sidecar.999.0.0.bak").exists(),
        "no .bak for a refused update"
    );
    assert!(new.exists());
    // The same request as a rollback goes through to the exec.
    let r = drive(
        &req(&new, sha, NEW, true),
        &h,
        &gate,
        &Plan::default(),
        || true,
        |_, _| UpdateError::Exec(std::io::Error::other("stand-in")),
    );
    assert!(matches!(r, Refused::Update(UpdateError::Exec(_))), "{r}");
}

#[test]
fn the_running_version_is_refused_even_as_a_rollback() {
    let d = Dir::new("same");
    let exe = exe_in(&d);
    let before = fs::read(&exe).unwrap();
    let (new, sha) = new_bin(&d);
    let f = fds(&d);
    let h = host(&exe, NEW, &f);
    let gate = Gate::new(None);
    for rollback in [false, true] {
        let r = drive(
            &req(&new, sha, NEW, rollback),
            &h,
            &gate,
            &Plan::default(),
            || true,
            |_, _| panic!("no exec for the running version"),
        );
        assert!(matches!(r, Refused::SameVersion { .. }), "{r}");
    }
    assert_eq!(fs::read(&exe).unwrap(), before, "nothing installed");
}

#[test]
fn installing_from_a_bak_keeps_that_bak() {
    let d = Dir::new("frombak");
    let exe = exe_in(&d);
    let (new, sha) = new_bin(&d);
    let from = d.0.join("x-sidecar.0.0.0.bak");
    fs::rename(&new, &from).unwrap();
    let f = fds(&d);
    let h = host(&exe, "999.0.0", &f);
    let r = drive(
        &req(&from, sha, NEW, true),
        &h,
        &Gate::new(None),
        &Plan::default(),
        || true,
        |_, _| {
            assert!(from.exists(), "the .bak survives the install");
            UpdateError::Exec(std::io::Error::other("stand-in"))
        },
    );
    assert!(matches!(r, Refused::Update(UpdateError::Exec(_))), "{r}");
    assert!(from.exists());
    assert_eq!(
        fs::read(&exe).unwrap(),
        fs::read("/bin/sh").unwrap(),
        "the name is restored"
    );
}

#[test]
fn a_binary_that_reports_another_version_is_refused_before_anything_changes() {
    let d = Dir::new("ver");
    let exe = exe_in(&d);
    let before = fs::read(&exe).unwrap();
    let (new, sha) = new_bin(&d);
    let f = fds(&d);
    let h = host(&exe, "0.0.1", &f);
    let r = drive(
        &req(&new, sha, "3.0.0", false),
        &h,
        &Gate::new(None),
        &Plan::default(),
        || true,
        |_, _| panic!("no exec"),
    );
    assert!(matches!(r, Refused::VersionMismatch { .. }), "{r}");
    assert_eq!(fs::read(&exe).unwrap(), before);
    assert!(!d.0.join("x-sidecar.0.0.1.bak").exists());
}

#[test]
fn a_wrong_sha_never_reaches_selfcheck() {
    let d = Dir::new("sha");
    let exe = exe_in(&d);
    let (new, mut sha) = new_bin(&d);
    sha[0] ^= 1;
    let f = fds(&d);
    let h = host(&exe, "0.0.1", &f);
    let r = drive(
        &req(&new, sha, NEW, false),
        &h,
        &Gate::new(None),
        &Plan::default(),
        || true,
        |_, _| panic!("no exec"),
    );
    assert!(matches!(r, Refused::Update(UpdateError::Sha256Mismatch { .. })), "{r}");
}

#[test]
fn an_open_journal_defers_without_installing_and_reopens() {
    let d = Dir::new("jr");
    let exe = exe_in(&d);
    let (new, sha) = new_bin(&d);
    let f = fds(&d);
    let h = host(&exe, "0.0.1", &f);
    let gate = Gate::new(None);
    let r = drive(
        &req(&new, sha, NEW, false),
        &h,
        &gate,
        &Plan::default(),
        || false,
        |_, _| panic!("no exec while a journal transaction is open"),
    );
    assert!(matches!(r, Refused::Deferred(_)), "{r}");
    assert_eq!(
        fs::read(&exe).unwrap(),
        fs::read("/bin/sh").unwrap(),
        "nothing installed"
    );
    assert!(new.exists(), "a retry finds the .new");
    gate.quiesce(&Plan::default(), || true).expect("serving again");
}

#[test]
fn a_second_update_while_one_is_in_flight_is_deferred_busy() {
    let d = Dir::new("flight");
    let exe = exe_in(&d);
    let (new, sha) = new_bin(&d);
    let f = fds(&d);
    let h = host(&exe, "0.0.1", &f);
    let gate = Gate::new(None);
    let (in_idle, idle_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    // a `Receiver` is not `Sync`; the scoped thread borrows it
    let go_rx = std::sync::Mutex::new(go_rx);
    std::thread::scope(|sc| {
        let first = sc.spawn(|| {
            drive(
                &req(&new, sha, NEW, false),
                &h,
                &gate,
                &Plan::default(),
                || {
                    // Step 5.3: parked here, with the slot held.
                    in_idle.send(()).unwrap();
                    go_rx.lock().unwrap().recv().unwrap();
                    false
                },
                |_, _| panic!("the journal is not idle"),
            )
        });
        idle_rx.recv().unwrap();
        // A second drive, and a bare quiesce, are both turned away at once.
        let r = drive(
            &req(&new, sha, NEW, false),
            &h,
            &gate,
            &Plan::default(),
            || true,
            |_, _| panic!("no exec for a second update"),
        );
        assert!(matches!(r, Refused::Deferred(Deferred::Busy)), "{r}");
        assert_eq!(gate.quiesce(&Plan::default(), || true).unwrap_err(), Deferred::Busy);
        go_tx.send(()).unwrap();
        assert!(matches!(first.join().unwrap(), Refused::Deferred(Deferred::Journal)));
    });
    // The slot is free again.
    gate.quiesce(&Plan::default(), || true)
        .expect("single-flight slot released");
}

mod request_and_client {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::time::Duration;
    use plasma_core_sidecar::update::{Outcome, client, request_from_params};

    const SHA: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn params_are_parsed_and_the_file_must_sit_beside_the_binary() {
        let exe = Path::new("/opt/w/x-sidecar");
        let ok = serde_json::json!({"file": "/opt/w/x-sidecar.new", "sha256": SHA, "version": "1.2.3"});
        let r = request_from_params(&ok, exe).unwrap();
        assert_eq!(
            (r.version.as_str(), r.rollback, r.sha256[0], r.sha256[31]),
            ("1.2.3", false, 0x00, 0xff)
        );
        let with = |k: &str, v: serde_json::Value| {
            let mut p = ok.clone();
            p[k] = v;
            request_from_params(&p, exe)
        };
        assert!(with("file", "/tmp/elsewhere".into()).is_err());
        assert!(with("file", "/opt/w/x-sidecar".into()).is_err(), "its own name");
        assert!(with("sha256", "abcd".into()).is_err());
        assert!(with("sha256", ("zz".repeat(32)).into()).is_err());
        assert!(with("version", "".into()).is_err());
        assert!(with("rollback", "yes".into()).is_err());
        assert!(with("rollback", true.into()).unwrap().rollback);
    }

    /// A stub socket. An update request gets the next canned line, or is closed on `None` (or
    /// when the lines run out). A `bus_whoami` gets `{version}` if `whoami` is set, else is
    /// closed. Serves until the test process ends; the counter is the update requests seen.
    fn stub(
        d: &Dir,
        answers: Vec<Option<&'static str>>,
        whoami: Option<&'static str>,
    ) -> (PathBuf, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let path = d.0.join("stub.sock");
        let l = UnixListener::bind(&path).unwrap();
        let seen = std::sync::Arc::new(AtomicUsize::new(0));
        let n = seen.clone();
        std::thread::spawn(move || {
            let mut answers = answers.into_iter();
            while let Ok((s, _)) = l.accept() {
                let mut line = String::new();
                if BufReader::new(&s).read_line(&mut line).is_err() {
                    continue;
                }
                let reply = if line.contains("bus_whoami") {
                    whoami.map(|v| {
                        format!(r#"{{"jsonrpc":"2.0","id":2,"result":{{"structuredContent":{{"version":"{v}"}}}}}}"#)
                    })
                } else {
                    assert!(line.contains("sidecar.update"), "{line}");
                    n.fetch_add(1, Ordering::SeqCst);
                    answers.next().flatten().map(str::to_string)
                };
                if let Some(a) = reply {
                    (&s).write_all(format!("{a}\n").as_bytes()).unwrap();
                }
            }
        });
        (path, seen)
    }

    fn count(c: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> usize {
        c.load(std::sync::atomic::Ordering::SeqCst)
    }

    const BUSY: &str = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"update deferred: busy (a journal transaction is open)"}}"#;
    const NO: &str = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"UPDATE REFUSED: nope"}}"#;

    #[test]
    fn a_deferral_is_retried_and_a_closed_connection_is_a_handover_only_if_the_new_version_answers() {
        let d = Dir::new("cli-ok");
        let (sock, seen) = stub(&d, vec![Some(BUSY), Some(BUSY), None], Some("1.2.3"));
        let p = serde_json::json!({"version": "1.2.3"});
        let out = client(&sock, &p, 5, Duration::from_millis(10)).unwrap();
        assert_eq!(out, Outcome::HandedOver);
        assert_eq!(count(&seen), 3);
    }

    #[test]
    fn a_closed_connection_with_no_new_version_is_an_error_not_a_handover() {
        // The sidecar dropped this connection (the connection cap) and is still the old version.
        let d = Dir::new("cli-old");
        let (sock, seen) = stub(&d, vec![None], Some("1.0.0"));
        let p = serde_json::json!({"version": "1.2.3"});
        let e = client(&sock, &p, 5, Duration::from_millis(10)).unwrap_err();
        assert!(e.contains("not confirmed") && e.contains("1.0.0"), "{e}");
        assert_eq!(count(&seen), 1, "no second update request");

        // Nothing answers whoami at all.
        let d = Dir::new("cli-dead");
        let (sock, _) = stub(&d, vec![None], None);
        let e = client(&sock, &p, 5, Duration::from_millis(10)).unwrap_err();
        assert!(e.contains("not confirmed"), "{e}");

        // No version to confirm against: never a silent success.
        let d = Dir::new("cli-nover");
        let (sock, _) = stub(&d, vec![None], Some("1.2.3"));
        assert!(client(&sock, &serde_json::json!({}), 5, Duration::from_millis(10)).is_err());
    }

    #[test]
    fn any_other_refusal_is_final_and_deferrals_are_bounded() {
        let d = Dir::new("cli-no");
        let (sock, seen) = stub(&d, vec![Some(NO)], None);
        let out = client(&sock, &serde_json::json!({}), 5, Duration::from_millis(10)).unwrap();
        assert_eq!(out, Outcome::Refused("UPDATE REFUSED: nope".into()));
        assert_eq!(count(&seen), 1);

        let d = Dir::new("cli-busy");
        let (sock, seen) = stub(&d, vec![Some(BUSY), Some(BUSY)], None);
        let out = client(&sock, &serde_json::json!({}), 2, Duration::from_millis(10)).unwrap();
        assert!(matches!(out, Outcome::Refused(m) if m.starts_with("update deferred")));
        assert_eq!(count(&seen), 2);
    }
}

mod readback {
    #[test]
    fn the_readback_names_the_running_binary() {
        let v = plasma_core_sidecar::readback::json();
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["pid"], std::process::id());
        assert_eq!(v["source_sha"], plasma_core_sidecar::readback::SOURCE_SHA);
        let sha = v["exe_sha256"].as_str().expect("hashed");
        assert_eq!(sha.len(), 64);
        let bytes = std::fs::read("/proc/self/exe").unwrap();
        use sha2::{Digest, Sha256};
        assert_eq!(sha, hex::encode(Sha256::digest(&bytes)));
        assert!(v["previous_version"].is_null() && v["bak"].is_null());
        assert!(v["started_unix"].as_u64().unwrap() > 1_700_000_000);
        use plasma_core_sidecar::readback::parse_previous;
        assert_eq!(parse_previous("/opt/w/x-sidecar.1.2.3.bak").unwrap().0, "1.2.3");
        for bad in [
            "x-sidecar.1.bak",
            "/opt/w/x-sidecar.bak",
            "/opt/w/x-sidecar..bak",
            "/opt/w/x-sidecar.1/../2.bak",
            "/opt/w/.1.bak",
            "/opt/w/x-sidecar.1.2",
            "",
        ] {
            assert!(parse_previous(bad).is_none(), "{bad}");
        }
        let m = plasma_core_sidecar::readback::message("UPDATED");
        assert!(m.starts_with("UPDATED\n{") && m.contains(&sha[..16]));
    }
}

#[test]
fn the_selfcheck_child_checks_the_hosts_home_not_the_ambient_one() {
    // The same binary passes with the enrolled home (the tests above) and is refused with a
    // home that holds nothing: only `--home` can make the difference, so the driver passes it.
    let d = Dir::new("home");
    let exe = exe_in(&d);
    let before = fs::read(&exe).unwrap();
    let (new, sha) = new_bin(&d);
    let f = fds(&d);
    let mut h = host(&exe, "0.0.1", &f);
    h.home = d.0.join("no-such-home");
    let r = drive(
        &req(&new, sha, NEW, false),
        &h,
        &Gate::new(None),
        &Plan::default(),
        || true,
        |_, _| panic!("no exec"),
    );
    assert!(matches!(r, Refused::Update(UpdateError::Selfcheck(_))), "{r}");
    assert_eq!(fs::read(&exe).unwrap(), before);
}
