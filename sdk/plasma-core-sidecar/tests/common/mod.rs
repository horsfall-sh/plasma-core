// SPDX-License-Identifier: AGPL-3.0-only

//! A hermetic enrolled home for tests that run the real binary: a real bus served over HTTP
//! (copied from `tests/selfcheck.rs`, which stays as reviewed) and `init` run into a temp dir,
//! so no test reads the operator's own `$HOME/.plasma-core`.
#![allow(dead_code)]

use plasma_core_client::keys::{KEM_FILE, SIG_FILE};
use plasma_core_client::signer::system_clock;
use plasma_core_core::testkit::{self, TestBus};
use plasma_core_proto::registry;
use plasma_core_store::block_on;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

pub const BUS_ID: &str = "t3d2b1";
/// bob's key seed on the bus (the testkit's `ident("bob", 2)`).
pub const BOB: u8 = 2;
/// The ops the bus was asked, in order.
pub type Ops = Arc<Mutex<Vec<String>>>;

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
pub fn serve() -> (String, String, Ops) {
    let (base, boot, ops, _bus) = serve_shared();
    (base, boot, ops)
}

/// [`serve`], with the bus itself, for a test that reads what it stored.
pub fn serve_shared() -> (String, String, Ops, Arc<Mutex<TestBus>>) {
    let now = system_clock();
    let adm = testkit::admins(BUS_ID, now - 86_400);
    let (alice, bob) = (testkit::ident("alice", 1), testkit::ident("bob", BOB));
    let bus = block_on(testkit::bus_with(BUS_ID, &adm, &[&alice, &bob], now - 3600, now - 3600));
    let bus = Arc::new(Mutex::new(bus));
    let ops: Ops = Arc::default();
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!("http://{}", l.local_addr().unwrap());
    let log = ops.clone();
    let shared = bus.clone();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut c) = conn else { continue };
            let (bus, log) = (bus.clone(), log.clone());
            std::thread::spawn(move || {
                let _ = one_call(&mut c, &bus, &log);
            });
        }
    });
    (base, hex::encode(registry::entry_hash(&adm.bootstrap)), ops, shared)
}

/// Write `seed` as bob's keys, the way `init` would find a provisioned home's.
pub fn provision(dir: &Path, seed: u8) {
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

/// bob's enrolled home under `$TMPDIR`, on a fresh bus. The bus thread lives as long as the test
/// process.
pub fn enrolled_home(tag: &str) -> PathBuf {
    let (base, boot, _ops) = serve();
    init_home(tag, &base, &boot)
}

/// bob's enrolled home under `$TMPDIR`, on the bus at `base`.
pub fn init_home(tag: &str, base: &str, boot: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hermetic-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    provision(&dir, BOB);
    let o = Command::new(env!("CARGO_BIN_EXE_plasma-core-sidecar"))
        .args(["init", "--home"])
        .arg(&dir)
        .args(["--id", "bob", "--bus", base, "--bus-id", BUS_ID, "--bootstrap", boot])
        .output()
        .unwrap();
    assert!(o.status.success(), "init: {}", String::from_utf8_lossy(&o.stderr));
    dir
}
