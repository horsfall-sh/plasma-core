// SPDX-License-Identifier: AGPL-3.0-only

//! a139 T3-d2b1: `selfcheck`, step 2's preflight (spec §S14 step 2). It checks the config, the
//! journal (read-only, beside a live writer), the MCP session step 6 would hand over and
//! `whoami` against the bus (check 4), and it changes nothing on the host whether it passes or
//! fails. The bus is a real one served over HTTP, so the child binary reaches it as it would in
//! production.

use plasma_core_client::journal::Journal;
use plasma_core_client::keys::{KEM_FILE, SIG_FILE};
use plasma_core_client::signer::system_clock;
use plasma_core_core::testkit::{self, TestBus};
use plasma_core_proto::registry;
use plasma_core_sidecar::selfcheck::OK_PREFIX;
use plasma_core_sidecar::selfupdate::{McpResume, NO_SESSION};
use plasma_core_sidecar::settings::{config_path, journal_path};
use plasma_core_store::block_on;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

const BUS_ID: &str = "t3d2b1";
/// bob's key seed on the bus (the testkit's `ident("bob", 2)`).
const BOB: u8 = 2;
/// The discard port: nothing listens.
const NO_BUS: &str = "http://127.0.0.1:9";

/// The ops the bus was asked, in order.
type Ops = Arc<Mutex<Vec<String>>>;

/// One request on one connection, then close: enough of HTTP/1.1 for `HttpLink`.
fn one_call(c: &mut TcpStream, bus: &Mutex<TestBus>, ops: &Ops) -> std::io::Result<()> {
    let mut r = BufReader::new(c.try_clone()?);
    let mut start = String::new();
    r.read_line(&mut start)?;
    let op = start
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .trim_start_matches("/v1/")
        .to_string();
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 {
            break;
        }
        let h = h.trim_end().to_ascii_lowercase();
        if h.is_empty() {
            break;
        }
        if let Some(v) = h.strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    ops.lock().unwrap().push(op.clone());
    let reply = {
        let mut b = bus.lock().expect("bus lock");
        block_on(b.handle(&op, &body, system_clock(), "test")).to_cbor()
    };
    c.write_all(
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/cbor\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            reply.len()
        )
        .as_bytes(),
    )?;
    c.write_all(&reply)?;
    c.flush()
}

/// A bus with alice and bob enrolled, served on a fresh port: its base URL, its bootstrap hash
/// and the log of what it was asked.
fn serve() -> (String, String, Ops) {
    let now = system_clock();
    let adm = testkit::admins(BUS_ID, now - 86_400);
    let (alice, bob) = (testkit::ident("alice", 1), testkit::ident("bob", BOB));
    let bus = block_on(testkit::bus_with(BUS_ID, &adm, &[&alice, &bob], now - 3600, now - 3600));
    let bus = Arc::new(Mutex::new(bus));
    let ops: Ops = Arc::default();
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!("http://{}", l.local_addr().unwrap());
    let log = ops.clone();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut c) = conn else { continue };
            let (bus, log) = (bus.clone(), log.clone());
            std::thread::spawn(move || {
                let _ = one_call(&mut c, &bus, &log);
            });
        }
    });
    (base, hex::encode(registry::entry_hash(&adm.bootstrap)), ops)
}

/// Write `seed` as bob's keys, the way `init` would find a provisioned home's.
fn provision(dir: &Path, seed: u8) {
    let keys = dir.join("keys");
    fs::create_dir_all(&keys).unwrap();
    for d in [dir, keys.as_path()] {
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    for f in [SIG_FILE, KEM_FILE] {
        let p = keys.join(f);
        fs::write(&p, format!("{}\n", hex::encode([seed; 32]))).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

struct Home(PathBuf, Ops);

impl Home {
    /// bob's home, holding the key the bus enrolled.
    fn new(tag: &str) -> Home {
        let (base, boot, ops) = serve();
        Home::init(tag, &base, &boot, Some(BOB), ops)
    }

    fn init(tag: &str, bus: &str, boot: &str, seed: Option<u8>, ops: Ops) -> Home {
        let dir = std::env::temp_dir().join(format!("t3d2b1-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        if let Some(seed) = seed {
            provision(&dir, seed);
        }
        let o = Command::new(env!("CARGO_BIN_EXE_plasma-core-sidecar"))
            .args(["init", "--home"])
            .arg(&dir)
            .args(["--id", "bob", "--bus", bus, "--bus-id", BUS_ID, "--bootstrap", boot])
            .output()
            .unwrap();
        assert!(o.status.success(), "init: {}", String::from_utf8_lossy(&o.stderr));
        Home(dir, ops)
    }

    fn ops(&self) -> Vec<String> {
        self.1.lock().unwrap().clone()
    }

    fn selfcheck(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_plasma-core-sidecar"))
            .args(["selfcheck", "--home"])
            .arg(&self.0)
            .args(extra)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap()
    }

    /// Every file in the home, with its length and a hash of its bytes, to show a selfcheck
    /// changed none of them. The -shm index is hashed as 0: a WAL reader writes its read mark
    /// there by design.
    ///
    /// Reading the files here, in the writer's process, drops that writer's POSIX locks (a
    /// close drops every lock the process holds on the file). That is the hard case on purpose:
    /// the old read-write inspector would then checkpoint and delete the -wal and -shm, and the
    /// read-only one must not (T3-d2b0).
    fn snapshot(&self) -> Vec<(String, usize, u64)> {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut v: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .map(|p| {
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                let b = fs::read(&p).unwrap();
                let mut h = DefaultHasher::new();
                b.hash(&mut h);
                let hash = if name.ends_with("-shm") { 0 } else { h.finish() };
                (name, b.len(), hash)
            })
            .collect();
        v.sort();
        v
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn a_good_home_passes_beside_a_live_writer_and_changes_nothing() {
    let h = Home::new("good");
    // The running old binary holds the writer lock; the preflight must not need it.
    let writer = Journal::open(&journal_path(&h.0)).unwrap();
    let before = h.snapshot();
    let session = McpResume {
        protocol_version: plasma_core_sidecar::PROTOCOL_VERSION.into(),
        capabilities: serde_json::json!({}),
    }
    .encode();
    for extra in [vec![], vec!["--mcp-resume", NO_SESSION], vec!["--mcp-resume", &session]] {
        let o = h.selfcheck(&extra);
        let (out, err) = text(&o);
        assert!(o.status.success(), "{extra:?}: {out}\n{err}");
        assert_eq!(
            out,
            format!(
                "{OK_PREFIX}version={} mcp={}\n",
                env!("CARGO_PKG_VERSION"),
                plasma_core_sidecar::PROTOCOL_VERSION
            ),
            "{extra:?}"
        );
    }
    assert_eq!(h.snapshot(), before, "a selfcheck writes nothing in the home");
    assert!(writer.writer_lock().is_some(), "the live writer still holds its lock");
    let ops = h.ops();
    assert!(!ops.is_empty(), "check 4 asked the bus nothing");
    assert!(
        ops.iter().all(|op| op == "registry_get"),
        "a selfcheck only reads: {ops:?}"
    );
}

#[test]
fn a_session_this_binary_cannot_serve_is_refused() {
    let h = Home::new("rev");
    let old = McpResume {
        protocol_version: "1999-01-01".into(),
        capabilities: serde_json::json!({}),
    }
    .encode();
    let o = h.selfcheck(&["--mcp-resume", &old]);
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(1), "{out}\n{err}");
    assert!(err.contains("this binary serves"), "{err}");
    assert!(!out.contains(OK_PREFIX), "{out}");
}

#[test]
fn a_config_that_does_not_parse_is_refused_untouched() {
    let h = Home::new("cfg");
    let cfg = config_path(&h.0);
    fs::write(&cfg, "this is = = not toml\n").unwrap();
    let before = h.snapshot();
    let o = h.selfcheck(&[]);
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(1), "{out}\n{err}");
    assert!(err.contains("refused: config: "), "{err}");
    assert_eq!(h.snapshot(), before, "a failed selfcheck writes nothing either");
}

#[test]
fn a_missing_journal_is_refused_not_created() {
    let h = Home::new("jrn");
    let j = journal_path(&h.0);
    let _ = fs::remove_file(&j);
    let o = h.selfcheck(&[]);
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(1), "{out}\n{err}");
    assert!(err.contains("refused: journal: "), "{err}");
    assert!(!j.exists(), "the read-only open must not create the journal");
}

#[test]
fn a_stray_argument_is_a_usage_error() {
    let h = Home::new("usage");
    assert_eq!(h.selfcheck(&["extra"]).status.code(), Some(2));
}

/// Check 4 fails closed: with no bus to answer, nothing vouches for the identity.
#[test]
fn with_no_bus_to_answer_whoami_is_refused_untouched() {
    let (_, boot, _) = serve();
    let h = Home::init("nobus", NO_BUS, &boot, Some(BOB), Ops::default());
    let before = h.snapshot();
    let o = h.selfcheck(&[]);
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(1), "{out}\n{err}");
    assert!(err.contains("refused: whoami: "), "{err}");
    assert!(!out.contains(OK_PREFIX), "{out}");
    // No writer runs here, so the read-only open of a cold journal leaves SQLite's empty -wal
    // and its -shm index behind (T3-d2b0). Every file that was there is unchanged.
    let after = h.snapshot();
    assert!(before.iter().all(|f| after.contains(f)), "{before:?}\n{after:?}");
    for (name, len, _) in after.iter().filter(|f| !before.contains(f)) {
        assert!(
            name.ends_with("-shm") || (name.ends_with("-wal") && *len == 0),
            "{name} {len}"
        );
    }
}

/// A home whose key is not the one the bus enrolled for its name: `init` made fresh keys.
#[test]
fn a_key_the_bus_never_enrolled_is_refused() {
    let (base, boot, ops) = serve();
    let h = Home::init("stranger", &base, &boot, None, ops);
    let o = h.selfcheck(&[]);
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(1), "{out}\n{err}");
    assert!(err.contains("refused: whoami: "), "{err}");
    assert!(h.ops().iter().all(|op| op == "registry_get"), "{:?}", h.ops());
}
