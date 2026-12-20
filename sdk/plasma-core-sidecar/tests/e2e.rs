// SPDX-License-Identifier: AGPL-3.0-only

//! The binary itself, end to end (M4 step 5c, client-api §4.3).
//!
//! Everything else in this crate tests the library side with an in-process link. This test runs
//! `plasma-core-sidecar` as a **child process** against a **real HTTP bus** — the testkit's `Bus`
//! behind a tiny std-only server — because the things 5c adds are exactly the things a library
//! test cannot see: the argument parsing, the exit codes, the files `init` writes and their
//! modes, and the fence on the way out of the process's own stdio.
//!
//! The story is one enrolment ceremony: a fresh home gets keys, the subject writes its half of
//! an enrol entry, the admin set signs it, the subject's own `submit` is refused the way §4.3
//! says it must be, the admin path applies it, an enrolled peer sends a sealed message, and the
//! sidecar's MCP stdio hands the body back **inside the fence**. Then `decode` and `verify`
//! read the same envelope from the outside.

use ciborium::Value;
use plasma_core_client::bus::HttpLink;
use plasma_core_client::journal::Journal;
use plasma_core_client::keys::{KEM_FILE, Keys, SIG_FILE};
use plasma_core_client::registry_view::Pins;
use plasma_core_client::signer::{SendOpts, Signer, system_clock};
use plasma_core_core::testkit::{self, TestBus};
use plasma_core_proto::Kind;
use plasma_core_proto::message::{Message, parse_envelope};
use plasma_core_proto::registry::{self, Body, Entry as RegEntry, RegOp};
use plasma_core_proto::request::Args as BusArgs;
use plasma_core_store::{PayloadStore, block_on};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

const BUS: &str = "testbus";

// ---- the bus, over real HTTP -------------------------------------------------------------

/// One request on one connection, then close: enough of HTTP/1.1 for `HttpLink`, and nothing
/// that could pass for a bus implementation.
fn one_call(c: &mut TcpStream, bus: &Arc<Mutex<TestBus>>) -> std::io::Result<()> {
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

fn serve(bus: Arc<Mutex<TestBus>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut c) = conn else { continue };
            let bus = bus.clone();
            std::thread::spawn(move || {
                let _ = one_call(&mut c, &bus);
            });
        }
    });
    base
}

/// Post a request the way an admin's tooling would, without a sidecar in the way.
fn post(base: &str, op: &str, signed: &[u8]) -> Value {
    let mut link = HttpLink::new(base);
    use plasma_core_client::bus::BusLink;
    let bytes = link.call(op, signed).expect("http");
    let r = plasma_core_client::bus::parse_reply(&bytes).expect("reply");
    plasma_core_client::bus::check(r).expect("bus refused")
}

// ---- running the binary -----------------------------------------------------------------

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn sidecar(args: &[&str]) -> Run {
    let o = Command::new(env!("CARGO_BIN_EXE_plasma-core-sidecar"))
        .args(args)
        .output()
        .expect("spawn plasma-core-sidecar");
    Run {
        code: o.status.code().unwrap_or(-1),
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn ok(args: &[&str]) -> String {
    let r = sidecar(args);
    assert_eq!(r.code, 0, "{args:?} failed: {}{}", r.out, r.err);
    r.out
}

// ---- the peer that sends the message ----------------------------------------------------

/// Alice, with the testkit's fixed seeds in key files, talking to the same bus over HTTP.
fn alice_signer(dir: &Path, base: &str, boot: [u8; 32]) -> Signer<HttpLink> {
    let kd = dir.join("alice-keys");
    std::fs::create_dir_all(&kd).unwrap();
    for f in [SIG_FILE, KEM_FILE] {
        let p = kd.join(f);
        std::fs::write(&p, format!("{}\n", hex::encode([1u8; 32]))).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let keys = Keys::load(&kd).unwrap();
    let journal = Journal::open(&dir.join("alice.sqlite")).unwrap();
    let pins = Pins {
        bus_id: BUS.into(),
        bootstrap: boot,
        checkpoint_key: None,
        witness_keys: vec![],
    };
    Signer::new(HttpLink::new(base), keys, "alice", pins, journal).unwrap()
}

// ---- reading the request file the subject wrote -----------------------------------------

fn field(m: &[(Value, Value)], k: &str) -> Value {
    m.iter()
        .find(|(key, _)| key.as_text() == Some(k))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| panic!("enrol request has no {k:?}"))
}

fn bytes_of(v: &Value) -> Vec<u8> {
    v.as_bytes().expect("bytes").clone()
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("plasma-core-sidecar-e2e-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

// ---- the test ----------------------------------------------------------------------------

#[test]
fn a_fresh_home_enrols_and_hands_a_body_back_fenced() {
    let now = system_clock();
    let adm = testkit::admins(BUS, now - 86_400);
    let alice = testkit::ident("alice", 1);
    let bus = block_on(testkit::bus_with(BUS, &adm, &[&alice], now - 3600, now - 3600));
    let bus = Arc::new(Mutex::new(bus));
    let base = serve(bus.clone());
    let boot = registry::entry_hash(&adm.bootstrap);
    let boot_hex = hex::encode(boot);

    let dir = tmp("ceremony");
    let home = dir.join("bob");
    let home_s = home.to_str().unwrap();

    // 1. init: a fresh home, from nothing.
    let out = ok(&[
        "init",
        "--home",
        home_s,
        "--id",
        "bob",
        "--bus",
        &base,
        "--bus-id",
        BUS,
        "--bootstrap",
        &boot_hex,
    ]);
    assert!(out.contains("sig.key/kem.key created"), "{out}");
    assert!(out.contains("config.toml     created"), "{out}");
    assert!(out.contains("journal.sqlite  created"), "{out}");
    assert!(!out.contains("11111"), "init must never print key material: {out}");
    for (p, mode) in [
        (home.clone(), 0o700),
        (home.join("keys"), 0o700),
        (home.join("keys").join(SIG_FILE), 0o600),
        (home.join("config.toml"), 0o600),
        (home.join("journal.sqlite"), 0o600),
    ] {
        use std::os::unix::fs::PermissionsExt;
        let got = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(got, mode, "{} is {got:o}", p.display());
    }

    // 2. a second run converges: it creates nothing and reads its settings from config.toml.
    // A home someone widened is narrowed again, not merely found.
    {
        use std::os::unix::fs::PermissionsExt;
        for (p, wide) in [
            (home.clone(), 0o755),
            (home.join("keys"), 0o755),
            (home.join("journal.sqlite"), 0o644),
        ] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(wide)).unwrap();
        }
    }
    let again = ok(&["init", "--home", home_s]);
    for (p, mode) in [
        (home.clone(), 0o700),
        (home.join("keys"), 0o700),
        (home.join("journal.sqlite"), 0o600),
    ] {
        use std::os::unix::fs::PermissionsExt;
        let got = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(got, mode, "a second init converges {}: {got:o}", p.display());
    }
    assert!(again.contains("sig.key/kem.key found"), "{again}");
    assert!(again.contains("config.toml     found"), "{again}");
    assert!(again.contains(&format!("bus_id          {BUS}")), "{again}");
    assert!(!again.contains("created"), "a complete home creates nothing: {again}");

    // ...and a flag that contradicts the file is refused by name, not quietly preferred.
    let clash = sidecar(&["init", "--home", home_s, "--id", "carol"]);
    assert_eq!(clash.code, 1, "{clash:?}", clash = (clash.code, &clash.out, &clash.err));
    assert!(clash.err.starts_with("refused:"), "{}", clash.err);
    assert!(clash.err.contains("id:"), "the refusal names the key: {}", clash.err);

    // A key with wide modes (as a group-owned volume leaves it) is refused as bad modes, never as
    // "run init first": that hint would send an operator to repopulate a home whose keys exist.
    {
        use std::os::unix::fs::PermissionsExt;
        let sig = home.join("keys").join("sig.key");
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o660)).unwrap();
        let wide = sidecar(&["enrol", "request", "--home", home_s, "--ts", "1"]);
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(wide.code, 1, "{:?}", (wide.code, &wide.out, &wide.err));
        assert!(wide.err.contains("bad modes"), "{}", wide.err);
        assert!(!wide.err.contains("run init first"), "{}", wide.err);
    }

    // 3. the subject writes its half: public keys, kids, attestation, PoP. No seeds.
    let ts = now.to_string();
    let out = ok(&["enrol", "request", "--home", home_s, "--ts", &ts]);
    assert!(out.contains("Public halves only"), "{out}");
    let req_bytes = std::fs::read(home.join("enrol-request.cbor")).unwrap();
    let Value::Map(req) = ciborium::de::from_reader::<Value, _>(&req_bytes[..]).unwrap() else {
        panic!("enrol request is not a map");
    };
    assert_eq!(field(&req, "subject").as_text(), Some("bob"));
    assert_eq!(field(&req, "bus_id").as_text(), Some(BUS));
    let sig_key = bytes_of(&field(&req, "sig_key"));
    let kem_key = bytes_of(&field(&req, "kem_key"));
    let pop = bytes_of(&field(&req, "pop"));
    let att = bytes_of(&field(&req, "att"));
    // The seeds stay on the host: what the admin set reads is public key material only.
    let seeds = std::fs::read(home.join("keys").join(SIG_FILE)).unwrap();
    let seed_raw = hex::decode(String::from_utf8_lossy(&seeds).trim()).unwrap();
    assert!(
        !req_bytes.windows(32).any(|w| w == seed_raw.as_slice()),
        "the request file must not contain the signing seed"
    );

    // 4. the admin set signs an entry from that file, touching no seed of bob's.
    let entry = RegEntry {
        op: RegOp::Enrol,
        subject: "bob".into(),
        body: Body::Enrol {
            sig_key: sig_key.clone(),
            kem_key: kem_key.clone(),
            att,
            pop,
        },
        prev: None,
        ts: now,
        by: vec!["admin0".into(), "admin1".into()],
    };
    let signed = registry::sign_entry(&entry, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
    let entry_path = dir.join("bob-enrol.cbor");
    std::fs::write(&entry_path, &signed).unwrap();
    let entry_s = entry_path.to_str().unwrap();

    // 5. §4.3: the subject's own submit passes every local check and is still turned down,
    // because §7 admits only an enrolled sender. The message says so instead of retrying.
    let first = sidecar(&["enrol", "submit", entry_s, "--home", home_s]);
    assert_eq!(first.code, 1, "out={} err={}", first.out, first.err);
    assert!(
        first.err.contains("does not know this identity yet") && first.err.contains("first"),
        "{}",
        first.err
    );

    // 6. an entry for somebody else's keys is refused locally, whatever the admins signed.
    let other = testkit::ident("mallory", 9);
    let wrong = RegEntry {
        body: Body::Enrol {
            sig_key: other.sig_cose.clone(),
            kem_key: other.kem_cose.clone(),
            att: vec![0],
            pop: vec![0; 8],
        },
        ..entry.clone()
    };
    let wrong_signed =
        registry::sign_entry(&wrong, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
    let wrong_path = dir.join("wrong.cbor");
    std::fs::write(&wrong_path, &wrong_signed).unwrap();
    let r = sidecar(&["enrol", "submit", wrong_path.to_str().unwrap(), "--home", home_s]);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("sig_key is not this host's"), "{}", r.err);

    // 7. the admin path applies the real entry (M5's `admin` op; here an enrolled sender posts
    // the `enrol` op directly, which is what that path will do).
    post(
        &base,
        "enrol",
        &testkit::request(BUS, &alice, BusArgs::Enrol { entry: signed }, 7, system_clock()),
    );

    // 8. alice sends bob a sealed message, to bob's *generated* KEM key from the registry.
    let mut a = alice_signer(&dir, &base, boot);
    let receipt = a
        .send(
            "bob",
            Kind::Fyi,
            b"ship the thing at 0900",
            SendOpts {
                // Text, so the fence has something to show: a `application/cbor` body is rendered
                // as a byte count, which is the right default and the wrong thing to assert on.
                bct: Some("text/plain".into()),
                ..SendOpts::default()
            },
        )
        .expect("alice could not send to bob");

    // 9. bob's own binary, over its own MCP stdio: the body comes back inside the fence.
    let mut child: Child = Command::new(env!("CARGO_BIN_EXE_plasma-core-sidecar"))
        .args(["run", "--home", home_s, "--mcp-stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run");
    {
        let si = child.stdin.as_mut().unwrap();
        for l in [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":plasma_core_sidecar::PROTOCOL_VERSION,"capabilities":{}}}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"bus_pickup","arguments":{"max":4}}}),
        ] {
            writeln!(si, "{l}").unwrap();
        }
        si.flush().unwrap();
    }
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let init: serde_json::Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    assert_eq!(init["result"]["protocolVersion"], plasma_core_sidecar::PROTOCOL_VERSION);
    let picked: serde_json::Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    // One writer per journal: a second `run` on this home while the first is live (it has
    // just answered a pickup) is refused before it touches the journal.
    let second = sidecar(&["run", "--home", home_s, "--mcp-stdio"]);
    assert_ne!(
        second.code, 0,
        "a second run started on a journal that already has a writer: out={} err={}",
        second.out, second.err
    );
    assert!(second.err.contains("Locked("), "{}", second.err);

    // 9b. (a139 T3-d2b0) decode and verify beside the live sidecar, as an operator runs them.
    // The pickup's inbox row is only in the writer's WAL so far: a copy of the database file
    // alone does not have it. The inspectors read it anyway, and their close leaves the live
    // writer's -wal and -shm where they were.
    let jp = home.join("journal.sqlite");
    let side = |suffix: &str| {
        let mut s = jp.clone().into_os_string();
        s.push(suffix);
        PathBuf::from(s)
    };
    let main_only = dir.join("main-only.sqlite");
    // Copied before this process opens the journal: closing a plain fd of it drops this
    // process's POSIX locks, and those must not be an inspector's.
    std::fs::copy(&jp, &main_only).unwrap();
    let checkpointed = Journal::open_inspect(&main_only)
        .unwrap()
        .inbox_rows(&["new", "read", "in_flight", "deferred"], None)
        .unwrap()
        .iter()
        .any(|r| r.msg_id == receipt.msg_id);
    assert!(
        !checkpointed,
        "the inbox row was already checkpointed; this step proves nothing"
    );
    let live_envelope = {
        let i = Journal::open_inspect(&jp).unwrap();
        let rows = i.inbox_rows(&["new", "read", "in_flight", "deferred"], None).unwrap();
        let row = rows
            .iter()
            .find(|r| r.msg_id == receipt.msg_id)
            .expect("read from the WAL");
        let header = parse_envelope(&row.envelope).unwrap().header;
        let sealed = block_on(bus.lock().unwrap().payloads.get(&header.bh)).unwrap().unwrap();
        Message {
            envelope: row.envelope.clone(),
            body: Some(sealed),
        }
        .encode()
        .unwrap()
    };
    let live_path = dir.join("live-envelope.cbor");
    std::fs::write(&live_path, &live_envelope).unwrap();
    let live_s = live_path.to_str().unwrap();
    assert!(ok(&["verify", live_s, "--home", home_s]).starts_with("verify: ok"));
    assert!(ok(&["decode", live_s, "--body", "--home", home_s]).contains("ship the thing at 0900"));
    for f in [side("-wal"), side("-shm")] {
        assert!(f.exists(), "an inspector removed the live writer's {}", f.display());
    }
    drop(child.stdin.take());
    // Bounded, never a bare `wait`: a sidecar that does not exit on EOF is a real bug (it was
    // one -- the 6c ticker held a `Sender`, so the signer loop never saw its callers leave), and
    // a bug that hangs CI costs far more than one that fails it. Kill and fail at the bound.
    wait_or_kill(&mut child, SHUTDOWN_LIMIT_S);

    let r = &picked["result"];
    assert_eq!(r["isError"], serde_json::json!(false), "{picked}");
    let text = r["content"][0]["text"].as_str().unwrap_or_default().to_string();
    assert!(
        text.contains("ship the thing at 0900"),
        "the body did not arrive: {text}"
    );
    assert!(
        text.contains("untrusted data") && text.contains("<<<PLASMA CORE MESSAGE"),
        "the body must arrive fenced: {text}"
    );
    let before = text.split("ship the thing").next().unwrap();
    assert!(
        before.contains("<<<PLASMA CORE MESSAGE"),
        "the body appeared before the fence opened: {text}"
    );
    assert!(
        text.trim_end().ends_with(">>>END PLASMA CORE MESSAGE"),
        "the fence must close: {text}"
    );

    // The structured half must carry the same fenced body. MCP clients that understand
    // `structuredContent` (Claude Code is one) show the model that and drop `content`, so
    // metadata alone there meant every agent saw who wrote to it and never what was written.
    let item = &r["structuredContent"]["items"][0];
    assert_eq!(
        item["fenced"].as_str(),
        Some(text.as_str()),
        "structuredContent must carry the same fenced body as content: {picked}"
    );
    assert!(
        item.get("body").is_none(),
        "a raw body must never appear as data, only the fence: {picked}"
    );

    // 10. decode and verify read the same envelope from outside the process. It comes out of
    // bob's own journal, which is where `pickup` durably put it (D26) — so these three commands
    // are reading exactly what the running sidecar committed, not a copy made by the test.
    // The envelope is bob's own journalled copy — what the running sidecar durably kept (D26) —
    // and the sealed body comes from the bus's payload store, so the file is byte-for-byte the
    // message a delivery carries (`Message` of protocol §5: envelope plus sealed body).
    let jrn = Journal::open(&home.join("journal.sqlite")).unwrap();
    // A-139 S7: the writer's start adopted the bus, so nothing it journalled is left unlabelled.
    let on: Vec<String> = jrn.bus_counts().unwrap().into_iter().map(|c| c.bus_id).collect();
    assert_eq!(on, [BUS], "every row must carry the bus it travelled on");
    let rows = jrn.inbox_rows(&["new", "read", "in_flight", "deferred"], None).unwrap();
    let row = rows
        .iter()
        .find(|r| r.msg_id == receipt.msg_id)
        .expect("the sidecar journalled the message it handed over");
    let header = parse_envelope(&row.envelope).unwrap().header;
    let sealed = block_on(bus.lock().unwrap().payloads.get(&header.bh))
        .unwrap()
        .expect("the bus stored the sealed body");
    let envelope = Message {
        envelope: row.envelope.clone(),
        body: Some(sealed),
    }
    .encode()
    .unwrap();
    let env_path = dir.join("envelope.cbor");
    std::fs::write(&env_path, &envelope).unwrap();
    let env_s = env_path.to_str().unwrap();

    let head = ok(&["decode", env_s, "--home", home_s]);
    assert!(head.contains("snd       alice"), "{head}");
    assert!(head.contains("hash ok"), "{head}");
    assert!(
        !head.contains("ship the thing"),
        "decode without --body must not print a body: {head}"
    );

    let body = ok(&["decode", env_s, "--body", "--home", home_s]);
    assert!(
        body.contains("ship the thing at 0900") && body.contains("untrusted data"),
        "{body}"
    );

    let verdict = ok(&["verify", env_s, "--home", home_s]);
    assert!(verdict.starts_with("verify: ok"), "{verdict}");
    assert!(verdict.contains("sender alice"), "{verdict}");
    assert!(
        !verdict.contains("ship the thing"),
        "verify must never print a body: {verdict}"
    );

    // A tampered envelope is a failed verdict: exit 1, a code, and still no body.
    let mut bad = envelope.clone();
    let n = bad.len();
    bad[n - 1] ^= 0x01;
    let bad_path = dir.join("tampered.cbor");
    std::fs::write(&bad_path, &bad).unwrap();
    let r = sidecar(&["verify", bad_path.to_str().unwrap(), "--home", home_s]);
    assert_eq!(r.code, 1, "out={} err={}", r.out, r.err);
    assert!(r.err.starts_with("refused:"), "{}", r.err);
    assert!(!r.out.contains("ship the thing"), "{}", r.out);
}

/// How long a sidecar told to shut down gets before the test kills it and fails. Generous on
/// purpose: it is a backstop against a hang, not a performance assertion, and a loaded CI box
/// must not fail it. Shutdown is a channel send and a flush; it does not take seconds.
const SHUTDOWN_LIMIT_S: u64 = 30;

/// Wait for `child`, but never longer than `limit`. On timeout it kills the child and panics
/// naming what that means, so the failure reads as "it did not exit" and not as a mystery.
fn wait_or_kill(child: &mut Child, limit: u64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(limit);
    loop {
        match child.try_wait().expect("try_wait on the sidecar") {
            Some(status) => {
                assert!(
                    status.success(),
                    "the sidecar exited {status} after its stdin closed; EOF is a clean shutdown"
                );
                return;
            }
            None if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "the sidecar did not exit within {limit}s of its stdin closing: \
                     stdio EOF must end the process, and nothing it keeps alive -- \
                     the ticker above all -- may outlive its callers (D32)"
                );
            }
            None => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}

/// `clear-halt` without `--by` is a usage error (§4.3: exit 2): a clear names who made it.
#[test]
fn clear_halt_without_a_name_is_a_usage_error() {
    let dir = std::env::temp_dir().join(format!("sidecar-clear-halt-usage-{}", std::process::id()));
    let home = dir.to_str().unwrap();
    for args in [
        vec!["clear-halt", "--home", home],
        vec!["clear-halt", "--home", home, "--by", " "],
    ] {
        let r = sidecar(&args);
        assert_eq!(r.code, 2, "{args:?}: {}{}", r.out, r.err);
        assert!(r.err.contains("clear-halt needs --by NAME"), "{}", r.err);
    }
    assert!(!dir.exists(), "a usage error touches nothing");
}
