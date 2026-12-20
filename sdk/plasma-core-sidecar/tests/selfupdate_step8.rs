// SPDX-License-Identifier: AGPL-3.0-only

//! a139 T3-b.4b/4c: the successor start in `main`, end to end, on the real binary.
//!
//! Each case copies the built `plasma-core-sidecar` into a fresh directory with a `.bak` beside it,
//! hands it fds as step 6 would (`CLOEXEC` cleared, `<fd>:<dev>:<ino>` in the environment) and
//! runs `run --socket`. The `.bak` is a copy of `/bin/sh`, so a rollback that keeps the original
//! argv (`<exe> run --home H --socket S ...`) has sh run the script `run` in the working directory,
//! which prints what it was given.
//!
//! Plain `main`, not libtest: the handed fds have `CLOEXEC` cleared in this process, and no
//! other test may spawn a child while they are.

mod common;

use plasma_core_client::journal::Journal;
use plasma_core_sidecar::fault::ENV_T3_FAULT;
use plasma_core_sidecar::selfupdate::{
    ENV_LISTEN_FD, ENV_LOCK_FD, ENV_MCP_RESUME, ENV_STDIN_CARRY, ENV_UPGRADE_FROM, ENV_UPGRADE_SHA256, HeldBinary,
    McpResume, NO_SESSION, set_cloexec, sha256_hex,
};
use plasma_core_sidecar::settings::journal_path;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead as _, BufReader};
#[cfg(feature = "t3-faults")]
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BOOT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
/// The discard port: nothing listens, so the bus is refused at once.
const BUS: &str = "http://127.0.0.1:9";

struct Case {
    dir: PathBuf,
    exe: PathBuf,
    bak: PathBuf,
    home: PathBuf,
    sock: PathBuf,
}

fn case(tag: &str) -> Case {
    let dir = std::env::temp_dir().join(format!("t3b4b-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("plasma-core-sidecar");
    fs::copy(env!("CARGO_BIN_EXE_plasma-core-sidecar"), &exe).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    let bak = dir.join("plasma-core-sidecar.1.0.0.bak");
    fs::copy("/bin/sh", &bak).unwrap();
    fs::set_permissions(&bak, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        dir.join("run"),
        // The second line lists what is open in the rolled-back process: no handed fd may be.
        "echo \"T3B4B|$*|${PLASMA_CORE_UPGRADE_FROM-unset}|${PLASMA_CORE_LOCK_FD-unset}\"\n\
         for f in /proc/$$/fd/*; do echo \"T3FD|$(readlink \"$f\")\"; done\n",
    )
    .unwrap();
    let home = dir.join("home");
    let sock = dir.join("sock");
    Case {
        dir,
        exe,
        bak,
        home,
        sock,
    }
}

impl Case {
    fn args(&self) -> Vec<OsString> {
        let mut v: Vec<OsString> = vec!["run".into(), "--home".into(), self.home.clone().into()];
        v.extend(["--socket".into(), self.sock.clone().into()]);
        v
    }

    fn cmd(&self, env: &[(&str, String)]) -> Command {
        let mut c = Command::new(&self.exe);
        c.args(self.args()).current_dir(&self.dir).env_clear();
        c.env("PATH", "/usr/bin:/bin");
        c.env(ENV_UPGRADE_FROM, &self.bak);
        // The old process pins the `.bak` it made (H1); the successor refuses a start without it.
        let pin = HeldBinary::open(&self.bak).unwrap().sha256();
        c.env(ENV_UPGRADE_SHA256, sha256_hex(&pin));
        for (k, v) in env {
            c.env(k, v);
        }
        c
    }

    fn init(&self) {
        let o = Command::new(&self.exe)
            .args(["init", "--home"])
            .arg(&self.home)
            .args(["--id", "bob", "--bus", BUS, "--bus-id", "t3b4b", "--bootstrap", BOOT])
            .output()
            .unwrap();
        assert!(o.status.success(), "init: {}", String::from_utf8_lossy(&o.stderr));
        // The writer lock file exists once a writer has opened the journal, as it does under
        // a running old binary.
        drop(Journal::open(&journal_path(&self.home)).unwrap());
    }

    /// As [`Case::init`], against a real bus with bob enrolled: for the cases whose signed
    /// `whoami` must pass. The bus thread spawns no process, so it hands no fd anywhere.
    fn init_live(&self) {
        let (base, boot, _ops) = common::serve();
        fs::create_dir_all(&self.home).unwrap();
        common::provision(&self.home, common::BOB);
        let o = Command::new(&self.exe)
            .args(["init", "--home"])
            .arg(&self.home)
            .args([
                "--id",
                "bob",
                "--bus",
                &base,
                "--bus-id",
                common::BUS_ID,
                "--bootstrap",
                &boot,
            ])
            .output()
            .unwrap();
        assert!(o.status.success(), "init: {}", String::from_utf8_lossy(&o.stderr));
        drop(Journal::open(&journal_path(&self.home)).unwrap());
    }

    fn ino(&self, p: &Path) -> u64 {
        fs::metadata(p).unwrap().ino()
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn hv(fd: &impl AsFd) -> String {
    plasma_core_fdpass::handover_value(fd.as_fd()).unwrap()
}

/// Hand `fd` to the next child, as step 6 does.
fn hand(fd: &impl AsFd) {
    set_cloexec(fd.as_fd(), false).unwrap();
}

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// `output()` with a bound: a successor that serves (or blocks) where it should roll back is
/// killed after 30 s and fails its own case, not the watchdog.
fn bounded(mut cmd: Command) -> Output {
    use std::io::Read as _;
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let pipe = |mut r: Box<dyn std::io::Read + Send>| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = r.read_to_end(&mut v);
            v
        })
    };
    let out = pipe(Box::new(child.stdout.take().unwrap()));
    let err = pipe(Box::new(child.stderr.take().unwrap()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            let err = String::from_utf8_lossy(&err.join().unwrap()).into_owned();
            panic!("the successor did not exit within 30 s (served or blocked):\n{err}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    Output {
        status,
        stdout: out.join().unwrap(),
        stderr: err.join().unwrap(),
    }
}

/// The rollback's line from the `run` script: the argv after `run`, and the two variables.
fn rolled(out: &str) -> Vec<String> {
    let line = out
        .lines()
        .find(|l| l.starts_with("T3B4B|"))
        .unwrap_or_else(|| panic!("no rollback line: {out}"));
    line.split('|').skip(1).map(str::to_string).collect()
}

/// Nothing handed over but the rollback target: step 7 fails on the first check, and step 8
/// runs the `.bak` with the original argv, no handover variable, and the name restored.
fn nothing_handed_over_rolls_back_with_the_original_argv() {
    let c = case("none");
    let bak_ino = c.ino(&c.bak);
    let o = bounded(c.cmd(&[]));
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    assert!(err.contains("step 7 failed: "), "{err}");
    assert!(err.contains(&format!("{ENV_LISTEN_FD} is not set")), "{err}");
    let f = rolled(&out);
    assert_eq!(
        f[0],
        format!("--home {} --socket {}", c.home.display(), c.sock.display())
    );
    assert_eq!(f[1], "unset", "the rollback is not told to roll back again");
    assert_eq!(c.ino(&c.exe), bak_ino, "the name is the .bak again");
    println!("ok: nothing handed over: rolled back");
}

/// A locked file that is not the journal's `-lock` handed over as the writer lock: the journal
/// refuses it (HandoverLock), and step 8 rolls back. This binary never claims the lock itself,
/// and the real lock is free afterwards for the old binary's fresh claim.
fn a_refused_writer_lock_rolls_back_and_never_claims() {
    let c = case("lock");
    c.init();
    let jp = journal_path(&c.home);
    let listen = UnixListener::bind(&c.sock).unwrap();
    let stranger = fs::File::create(c.dir.join("stranger")).unwrap();
    stranger.try_lock().unwrap();
    hand(&listen);
    hand(&stranger);
    let o = bounded(c.cmd(&[
        (ENV_LISTEN_FD, hv(&listen)),
        (ENV_LOCK_FD, hv(&stranger)),
        (ENV_MCP_RESUME, NO_SESSION.to_string()),
    ]));
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    assert!(err.contains("journal: HandoverLock("), "{err}");
    assert!(!err.contains("step 7 passed"), "{err}");
    let f = rolled(&out);
    assert_eq!(f[2], "unset", "no handover variable reaches the old binary");
    drop(listen);
    drop(stranger);
    Journal::open(&jp).expect("the journal lock is free for the old binary's fresh claim");
    println!("ok: refused writer lock: rolled back, no claim");
}

/// A number step 8 cannot account for (a file that holds no lock, handed as the lock) stays
/// open, so the rollback refuses to exec with it and the process exits 1; the name is untouched.
fn a_stray_handed_fd_fails_closed() {
    let c = case("stray");
    let exe_ino = c.ino(&c.exe);
    let listen = UnixListener::bind(&c.sock).unwrap();
    let unlocked = fs::File::create(c.dir.join("unlocked")).unwrap();
    hand(&listen);
    hand(&unlocked);
    let o = bounded(c.cmd(&[
        (ENV_LISTEN_FD, hv(&listen)),
        (ENV_LOCK_FD, hv(&unlocked)),
        (ENV_MCP_RESUME, NO_SESSION.to_string()),
    ]));
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(1), "{out}\n{err}");
    assert!(err.contains("does not hold the lock"), "{err}");
    assert!(err.contains(&format!("released {ENV_LISTEN_FD}")), "{err}");
    assert!(err.contains("refused: step 8"), "{err}");
    assert!(!out.contains("T3B4B|"), "nothing was executed: {out}");
    assert_eq!(c.ino(&c.exe), exe_ino, "the name is untouched");
    println!("ok: stray handed fd: exit 1, name untouched");
}

/// [`ENV_MCP_RESUME`] as step 6 writes it.
fn resume(version: &str) -> String {
    McpResume {
        protocol_version: version.into(),
        capabilities: serde_json::json!({}),
    }
    .encode()
}

/// The socket and the writer lock, as a good step 6 hands them over.
fn good_fds(c: &Case) -> (UnixListener, fs::File) {
    let listen = UnixListener::bind(&c.sock).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(c.home.join("journal.sqlite-lock"))
        .unwrap();
    lock.try_lock().unwrap();
    hand(&listen);
    hand(&lock);
    (listen, lock)
}

/// A memfd holding `bytes`, sealed as step 6 seals the carry when `seal` is set.
fn carry(bytes: &[u8], seal: bool) -> fs::File {
    use rustix::fs::{MemfdFlags, SealFlags};
    let fd = rustix::fs::memfd_create("plasma-core-carry", MemfdFlags::ALLOW_SEALING).unwrap();
    let f = fs::File::from(fd);
    std::io::Write::write_all(&mut &f, bytes).unwrap();
    if seal {
        rustix::fs::fcntl_add_seals(&f, SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK).unwrap();
    }
    hand(&f);
    f
}

/// The MCP session resumes across the update: the client sent `initialize` to the old process
/// only. The carry holds one whole request and the start of the next; stdin holds the rest. The
/// successor answers both, in order, with no `initialize` of its own, then stops on EOF.
fn a_stdio_successor_replays_the_carry() {
    let c = case("stdio");
    c.init_live();
    let (listen, lock) = good_fds(&c);
    let first = r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#;
    let second = r#"{"jsonrpc":"2.0","id":8,"method":"ping"}"#;
    let (head, tail) = second.split_at(12);
    let carried = carry(format!("{first}\n{head}").as_bytes(), true);
    let stdin = c.dir.join("stdin");
    fs::write(&stdin, format!("{tail}\n")).unwrap();
    let mut cmd = c.cmd(&[
        (ENV_LISTEN_FD, hv(&listen)),
        (ENV_LOCK_FD, hv(&lock)),
        (ENV_STDIN_CARRY, hv(&carried)),
        (ENV_MCP_RESUME, resume("2025-06-18")),
    ]);
    cmd.arg("--mcp-stdio").stdin(fs::File::open(&stdin).unwrap());
    let o = bounded(cmd);
    for f in [listen.as_fd(), lock.as_fd(), carried.as_fd()] {
        set_cloexec(f, true).unwrap();
    }
    let (out, err) = text(&o);
    assert!(err.contains("step 7 passed"), "{err}");
    assert!(
        err.contains(&format!(
            "resumed MCP 2025-06-18, {} carried bytes",
            first.len() + 1 + 12
        )),
        "{err}"
    );
    let ids: Vec<serde_json::Value> = out
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect();
    assert_eq!(ids.len(), 2, "{out}");
    assert_eq!(ids[0]["id"], 7, "{out}");
    assert!(
        ids[0]["result"]["tools"].is_array(),
        "the carried request is answered: {out}"
    );
    assert_eq!(ids[1]["id"], 8, "{out}");
    assert_eq!(
        ids[1]["result"],
        serde_json::json!({}),
        "the split request is answered: {out}"
    );
    println!("ok: stdio successor: carry replayed, no initialize");
}

/// Each way the MCP state or the carry can be wrong rolls back, original argv kept.
fn a_bad_resume_or_carry_rolls_back() {
    let line = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}
"#;
    let cases: [(&str, String, Option<bool>, bool, &str); 6] = [
        (
            "version",
            resume("1999-01-01"),
            None,
            true,
            "this binary serves \"2025-06-18\"",
        ),
        ("notjson", "2025-06-18".into(), None, true, "not JSON"),
        (
            "unsealed",
            resume("2025-06-18"),
            Some(false),
            true,
            "not sealed against write, grow and shrink",
        ),
        (
            "nostdio",
            NO_SESSION.to_string(),
            Some(true),
            false,
            "a stdin carry, but this run has no --mcp-stdio",
        ),
        // red-keep SHOULD-1: a session is stdio's, like a carry.
        (
            "session-nostdio",
            resume("2025-06-18"),
            None,
            false,
            "an MCP session, but this run has no --mcp-stdio",
        ),
        (
            "badsession",
            r#"{"session":{}}"#.into(),
            None,
            true,
            r#"a "session" key is only ever {"session": null}"#,
        ),
    ];
    for (tag, value, sealed, stdio, want) in cases {
        let c = case(tag);
        c.init();
        let (listen, lock) = good_fds(&c);
        let carried = sealed.map(|s| carry(line, s));
        let mut env = vec![
            (ENV_LISTEN_FD, hv(&listen)),
            (ENV_LOCK_FD, hv(&lock)),
            (ENV_MCP_RESUME, value),
        ];
        if let Some(f) = &carried {
            env.push((ENV_STDIN_CARRY, hv(f)));
        }
        let mut cmd = c.cmd(&env);
        if stdio {
            cmd.arg("--mcp-stdio");
        }
        cmd.stdin(Stdio::null());
        let o = bounded(cmd);
        set_cloexec(listen.as_fd(), true).unwrap();
        set_cloexec(lock.as_fd(), true).unwrap();
        if let Some(f) = &carried {
            set_cloexec(f.as_fd(), true).unwrap();
        }
        let (out, err) = text(&o);
        assert!(o.status.success(), "{tag}: {out}\n{err}");
        assert!(err.contains("step 7 failed: "), "{tag}: {err}");
        assert!(err.contains(want), "{tag}: {err}");
        assert!(!err.contains("step 7 passed"), "{tag}: {err}");
        assert_eq!(rolled(&out)[0].ends_with("--mcp-stdio"), stdio, "{tag}: {out}");
        println!("ok: {tag}: rolled back");
    }
}

/// What step 6 hands over is adopted: the socket at `--socket` and the journal's writer lock,
/// held through the open file this process shares with the child. Step 7 passes and the
/// successor serves; the test then stops it.
/// With `fault` set, the same run carries `PLASMA_CORE_T3_FAULT`: a build without `t3-faults` must
/// ignore it and pass step 7 all the same (no fault path in a release binary).
fn a_good_handover_passes_step_7(fault: Option<&str>) {
    let c = case(if fault.is_some() { "good-fault" } else { "good" });
    c.init_live();
    let listen = UnixListener::bind(&c.sock).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(c.home.join("journal.sqlite-lock"))
        .unwrap();
    lock.try_lock().unwrap();
    hand(&listen);
    hand(&lock);
    let mut env = vec![
        (ENV_LISTEN_FD, hv(&listen)),
        (ENV_LOCK_FD, hv(&lock)),
        (ENV_MCP_RESUME, NO_SESSION.to_string()),
    ];
    if let Some(f) = fault {
        env.push((ENV_T3_FAULT, f.to_string()));
    }
    let mut child = c
        .cmd(&env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Not handed to any later child of this process.
    set_cloexec(listen.as_fd(), true).unwrap();
    set_cloexec(lock.as_fd(), true).unwrap();
    // Read on a thread so the wait is bounded: a successor that blocks before serving (a
    // fresh claim waiting on the handed-over lock, say) fails this case, not the watchdog.
    // The thread spawns nothing, and both fds are CLOEXEC again by now.
    let (tx, rx) = std::sync::mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for l in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut seen = Vec::new();
    let mut passed = false;
    let mut serving = false;
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
        let Ok(l) = rx.recv_timeout(left) else { break };
        passed |= l.contains("step 7 passed");
        serving = l.contains("socket at ");
        seen.push(l);
        if serving {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(serving, "not serving within 30 s:\n{}", seen.join("\n"));
    assert!(passed, "{}", seen.join("\n"));
    assert!(
        seen.iter().any(|l| l.contains("no MCP session handed over")),
        "a socket-only run hands over no session (SHOULD-1): {}",
        seen.join("\n")
    );
    assert!(!seen.iter().any(|l| l.contains("step 7 failed")), "{}", seen.join("\n"));
    assert!(!seen.iter().any(|l| l.starts_with("t3-fault ")), "{}", seen.join("\n"));
    println!("ok: good handover (fault var {fault:?}): step 7 passed and the successor serves");
}

/// `t3-faults` builds only: the "bad inherited state" fixture. Step 7 adopts everything and
/// opens the journal, then fails; step 8 rolls back with the argv kept, the markers bracket the
/// failure, and the writer lock is free once this process lets go.
#[cfg(feature = "t3-faults")]
fn the_fail_step7_fault_rolls_back() {
    let c = case("fail-step7");
    c.init();
    let (listen, lock) = good_fds(&c);
    let cmd = c.cmd(&[
        (ENV_LISTEN_FD, hv(&listen)),
        (ENV_LOCK_FD, hv(&lock)),
        (ENV_MCP_RESUME, NO_SESSION.to_string()),
        (ENV_T3_FAULT, "fail-step7".into()),
    ]);
    let o = bounded(cmd);
    set_cloexec(listen.as_fd(), true).unwrap();
    set_cloexec(lock.as_fd(), true).unwrap();
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    let at = |edge: &str| {
        err.lines()
            .position(|l| l.starts_with(&format!("t3-fault fail-step7 {edge} ")))
            .unwrap_or_else(|| panic!("no {edge} marker: {err}"))
    };
    let failed = err
        .lines()
        .position(|l| l.contains("step 7 failed: t3-fault fail-step7"))
        .expect(&err);
    assert!(at("start") < at("end") && at("end") < failed, "{err}");
    // The fault sits after the adopt: the successor held the handed lock when it failed, so the
    // rollback is releasing state it really took (red-keep d1 SHOULD-2).
    let adopted = err
        .lines()
        .position(|l| l.contains("step 7: journal open on the handed-over lock"))
        .unwrap_or_else(|| panic!("the fault fired before the adopt: {err}"));
    assert!(adopted < at("start"), "{err}");
    assert_eq!(rolled(&out)[2], "unset", "no handover variable reaches the old binary");
    drop(lock);
    let fresh = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(c.home.join("journal.sqlite-lock"))
        .unwrap();
    fresh.try_lock().expect("the writer lock is free after the rollback");
    println!("ok: fail-step7 fault: markers, rolled back, lock free");
}

/// A good handover, but the argv carries a flag this binary rejects (one renamed or removed
/// since the old binary): step 8 rolls back with the original argv, flag included, and the
/// name is the `.bak` again. Never a usage exit that drops the handover (red-keep MUST-1).
fn a_rejected_flag_after_a_good_handover_rolls_back() {
    let c = case("bogus");
    c.init();
    let bak_ino = c.ino(&c.bak);
    let listen = UnixListener::bind(&c.sock).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(c.home.join("journal.sqlite-lock"))
        .unwrap();
    lock.try_lock().unwrap();
    hand(&listen);
    hand(&lock);
    let mut cmd = c.cmd(&[
        (ENV_LISTEN_FD, hv(&listen)),
        (ENV_LOCK_FD, hv(&lock)),
        (ENV_MCP_RESUME, NO_SESSION.to_string()),
    ]);
    cmd.arg("--bogus");
    let o = bounded(cmd);
    set_cloexec(listen.as_fd(), true).unwrap();
    set_cloexec(lock.as_fd(), true).unwrap();
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    assert!(err.contains("step 7 failed: this binary refuses the run argv"), "{err}");
    assert!(!err.contains("step 7 passed"), "{err}");
    let f = rolled(&out);
    assert_eq!(
        f[0],
        format!("--home {} --socket {} --bogus", c.home.display(), c.sock.display())
    );
    assert_eq!(f[1], "unset", "the rollback is not told to roll back again");
    assert_eq!(f[2], "unset", "no handover variable reaches the old binary");
    assert_eq!(c.ino(&c.exe), bak_ino, "the name is the .bak again");
    // Nothing the successor started still holds the writer lock: once this process lets go,
    // the old binary can claim it afresh (red-keep T3-b.4b note).
    drop(lock);
    let fresh = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(c.home.join("journal.sqlite-lock"))
        .unwrap();
    fresh.try_lock().expect("the writer lock is free after the rollback");
    println!("ok: rejected flag after a good handover: rolled back with it");
}

/// After a rollback from the read-only stage: the `.bak` ran with no handed fd (no socket, no
/// journal file, no memfd), and the lock and the socket are free for the old binary.
fn assert_nothing_survived(c: &Case, out: &str, listen: UnixListener, lock: fs::File) {
    let fds: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix("T3FD|")).collect();
    assert!(!fds.is_empty(), "the rollback listed no fds: {out}");
    for held in ["socket:", "journal.sqlite", "memfd:"] {
        assert!(
            !fds.iter().any(|f| f.contains(held)),
            "{held} survived the exec: {fds:?}"
        );
    }
    drop(listen);
    drop(lock);
    let fresh = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(c.home.join("journal.sqlite-lock"))
        .unwrap();
    fresh.try_lock().expect("the writer lock is free after the rollback");
    let e = UnixStream::connect(&c.sock).expect_err("nothing still listens");
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused, "{e}");
    fs::remove_file(&c.sock).unwrap();
    UnixListener::bind(&c.sock).expect("the old binary can bind");
}

/// Step 7's local checks pass and the signed `whoami` cannot reach the bus: step 8 rolls back.
/// Needs no fault build.
fn an_unreachable_bus_fails_whoami_and_rolls_back() {
    let c = case("whoami-nobus");
    c.init();
    let (listen, lock) = good_fds(&c);
    let mut cmd = c.cmd(&[
        (ENV_LISTEN_FD, hv(&listen)),
        (ENV_LOCK_FD, hv(&lock)),
        (ENV_MCP_RESUME, NO_SESSION.to_string()),
    ]);
    cmd.stdin(Stdio::null());
    let o = bounded(cmd);
    set_cloexec(listen.as_fd(), true).unwrap();
    set_cloexec(lock.as_fd(), true).unwrap();
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    assert!(err.contains("step 7 failed: whoami: "), "{err}");
    assert_eq!(rolled(&out)[2], "unset", "no handover variable reaches the old binary");
    assert_nothing_survived(&c, &out, listen, lock);
    println!("ok: unreachable bus: whoami failed, rolled back");
}

/// `t3-faults` builds only: `whoami` fails while clients are connected, one idle, one half way
/// through a request and one asking. The read-only stage answers the allowlist, refuses the rest
/// as retryable, and the rollback closes every client.
#[cfg(feature = "t3-faults")]
fn the_fail_whoami_fault_rolls_back_with_clients_connected() {
    let c = case("fail-whoami");
    c.init();
    let (listen, lock) = good_fds(&c);
    let client = || {
        let s = UnixStream::connect(&c.sock).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
        s
    };
    let idle = client();
    let mid = client();
    (&mid).write_all(br#"{"jsonrpc":"2.0","id":1,"meth"#).unwrap();
    let asking = client();
    for (id, name) in [(2, "bus_whoami"), (3, "bus_send")] {
        let line = serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": {}}});
        writeln!(&asking, "{line}").unwrap();
    }
    let mut cmd = c.cmd(&[
        (ENV_LISTEN_FD, hv(&listen)),
        (ENV_LOCK_FD, hv(&lock)),
        (ENV_MCP_RESUME, NO_SESSION.to_string()),
        (ENV_T3_FAULT, "whoami-delay:1500,fail-whoami".into()),
    ]);
    cmd.stdin(Stdio::null());
    let o = bounded(cmd);
    set_cloexec(listen.as_fd(), true).unwrap();
    set_cloexec(lock.as_fd(), true).unwrap();
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    assert!(err.contains("step 7 failed: whoami: t3-fault fail-whoami"), "{err}");
    let all = |mut s: UnixStream| {
        let mut v = String::new();
        s.read_to_string(&mut v).expect("the rollback closed the connection");
        v
    };
    assert_eq!(all(idle), "", "an idle client is only closed");
    assert_eq!(all(mid), "", "half a request is not answered");
    let replies = all(asking);
    let replies: Vec<&str> = replies.lines().collect();
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(
        !replies[0].contains("retry shortly"),
        "bus_whoami is served: {replies:?}"
    );
    assert!(replies[1].contains("retry shortly"), "bus_send is refused: {replies:?}");
    assert_nothing_survived(&c, &out, listen, lock);
    println!("ok: fail-whoami with clients: refused, rolled back, nothing survived");
}

fn main() {
    // A regression that lets a successor serve where it should roll back would leave `output()`
    // waiting forever; fail instead. The thread spawns nothing, so it hands no fd anywhere.
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(120));
        eprintln!("FAIL: a successor start case did not finish in 120 s");
        std::process::exit(101);
    });
    // Only this test's own handed fds: no other env var leaks in.
    for v in [
        ENV_LISTEN_FD,
        ENV_LOCK_FD,
        ENV_STDIN_CARRY,
        ENV_MCP_RESUME,
        ENV_UPGRADE_FROM,
        ENV_UPGRADE_SHA256,
    ] {
        assert!(
            std::env::var_os(v).is_none(),
            "{v} is set in the test's own environment"
        );
    }
    nothing_handed_over_rolls_back_with_the_original_argv();
    a_refused_writer_lock_rolls_back_and_never_claims();
    a_stray_handed_fd_fails_closed();
    a_stdio_successor_replays_the_carry();
    a_bad_resume_or_carry_rolls_back();
    a_rejected_flag_after_a_good_handover_rolls_back();
    a_good_handover_passes_step_7(None);
    #[cfg(not(feature = "t3-faults"))]
    a_good_handover_passes_step_7(Some("fail-step7"));
    #[cfg(feature = "t3-faults")]
    the_fail_step7_fault_rolls_back();
    an_unreachable_bus_fails_whoami_and_rolls_back();
    #[cfg(feature = "t3-faults")]
    the_fail_whoami_fault_rolls_back_with_clients_connected();
    println!("ok: all T3-b.4b successor start cases passed");
}
