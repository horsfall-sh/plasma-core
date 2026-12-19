// SPDX-License-Identifier: AGPL-3.0-only

//! a139 T3-d2a: step 5's quiet wait through the gate. Real sockets, a stand-in dispatcher.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use plasma_core_sidecar::quiesce::{Deferred, Gate, Lane, Plan, accept_gated, serve_gated};
use plasma_core_sidecar::rpc::{Dispatch, MAX_LINE, METHOD_NOT_FOUND, RpcError};

struct Echo;
impl Dispatch for Echo {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, RpcError> {
        match method {
            "echo" => Ok(params),
            "slow" => {
                thread::sleep(Duration::from_millis(params["ms"].as_u64().unwrap()));
                Ok(json!("slept"))
            }
            _ => Err(RpcError::new(METHOD_NOT_FOUND, method)),
        }
    }
}

fn req(id: u64, method: &str, params: Value) -> String {
    format!(
        "{}\n",
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    )
}

fn plan(mcp_ms: u64, drain_ms: u64, own: usize) -> Plan {
    Plan {
        mcp_cap: Duration::from_millis(mcp_ms),
        drain_cap: Duration::from_millis(drain_ms),
        own_socket_calls: own,
    }
}

/// The answering side of one connection: the next answer, or `None` if none came within `ms`.
struct Peer {
    w: UnixStream,
    r: BufReader<UnixStream>,
}

impl Peer {
    fn new(s: UnixStream) -> Peer {
        Peer {
            r: BufReader::new(s.try_clone().unwrap()),
            w: s,
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.w.write_all(bytes).unwrap();
    }

    fn next(&mut self, ms: u64) -> Option<Value> {
        self.r
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(ms)))
            .unwrap();
        let mut line = String::new();
        match self.r.read_line(&mut line) {
            Ok(0) => None,
            Ok(_) => Some(serde_json::from_str(&line).unwrap()),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => None,
            Err(e) => panic!("{e}"),
        }
    }
}

/// A stdio session on a socket pair, so the test holds the other end.
fn stdio(gate: &Arc<Gate>) -> (Peer, JoinHandle<std::io::Result<()>>) {
    let (client, server) = UnixStream::pair().unwrap();
    let g = gate.clone();
    let h = thread::spawn(move || {
        let w = server.try_clone().unwrap();
        serve_gated(&g, Lane::Stdio, &mut Echo, &server, w)
    });
    (Peer::new(client), h)
}

/// A listening socket served through the gate, one thread per connection.
fn listening(gate: &Arc<Gate>, tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("plasma-core-quiesce-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s.sock");
    let l = UnixListener::bind(&path).unwrap();
    let g = gate.clone();
    thread::spawn(move || {
        accept_gated(&g, &l, |c| {
            let s = c.unwrap();
            let g = g.clone();
            thread::spawn(move || serve_gated(&g, Lane::Socket, &mut Echo, &s, &s));
        })
    });
    path
}

fn connect(p: &PathBuf) -> Peer {
    Peer::new(UnixStream::connect(p).unwrap())
}

/// Long enough for a reader thread to take bytes off its fd.
fn settle() {
    thread::sleep(Duration::from_millis(100));
}

#[test]
fn the_carry_is_read_before_stdin_and_eof_ends_the_session() {
    let line = req(1, "echo", json!({"a": 1}));
    let (head, tail) = line.as_bytes().split_at(12);
    let gate = Arc::new(Gate::new(Some(head.to_vec())));
    let (mut c, h) = stdio(&gate);
    c.send(tail);
    c.send(req(2, "echo", json!({"b": 2})).as_bytes());
    assert_eq!(c.next(2000).unwrap()["result"]["a"], 1);
    assert_eq!(c.next(2000).unwrap()["result"]["b"], 2);
    // A last line without its newline is still answered at EOF, as rpc::serve does.
    c.send(req(3, "echo", json!({"c": 3})).trim_end().as_bytes());
    c.w.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(c.next(2000).unwrap()["result"]["c"], 3);
    h.join().unwrap().unwrap();
}

#[test]
fn quiet_stops_stdin_at_a_message_boundary_and_carries_the_partial_line() {
    let gate = Arc::new(Gate::new(Some(Vec::new())));
    let (mut c, _h) = stdio(&gate);
    c.send(req(1, "echo", json!({})).as_bytes());
    assert!(c.next(2000).is_some());
    let line = req(2, "echo", json!({"late": true}));
    let (head, tail) = line.as_bytes().split_at(20);
    c.send(head);
    settle();
    let q = gate.quiesce(&plan(1000, 1000, 0), || true).unwrap();
    assert_eq!(q.carry, head, "the carry is exactly the unread partial line");
    // Stopped: the rest of the line stays in the pipe, unread and unanswered.
    c.send(tail);
    assert!(c.next(300).is_none(), "a stopped stdin lane answers nothing");
    // Resumed (an update that did not go ahead): the line is whole again and answered once.
    gate.resume();
    assert_eq!(c.next(2000).unwrap()["result"]["late"], true);
    assert!(c.next(200).is_none());
}

#[test]
fn an_mcp_call_past_the_quiet_cap_defers_with_nothing_stopped() {
    let gate = Arc::new(Gate::new(Some(Vec::new())));
    let (mut c, _h) = stdio(&gate);
    let sock = listening(&gate, "busy");
    c.send(req(1, "slow", json!({"ms": 600})).as_bytes());
    settle();
    let t = Instant::now();
    assert_eq!(gate.quiesce(&plan(150, 1000, 0), || true).unwrap_err(), Deferred::Busy);
    assert!(t.elapsed() >= Duration::from_millis(140));
    assert!(Deferred::Busy.to_string().starts_with("update deferred: busy"));
    // accept() never stopped, and the call in flight still gets its answer.
    let mut s = connect(&sock);
    s.send(req(9, "echo", json!({"sock": 1})).as_bytes());
    assert_eq!(s.next(2000).unwrap()["result"]["sock"], 1);
    assert_eq!(c.next(2000).unwrap()["result"], "slept");
    c.send(req(2, "echo", json!({"again": 1})).as_bytes());
    assert_eq!(c.next(2000).unwrap()["result"]["again"], 1);
}

#[test]
fn a_socket_call_past_the_drain_cap_reopens_everything_and_defers() {
    let gate = Arc::new(Gate::new(Some(Vec::new())));
    let (mut c, _h) = stdio(&gate);
    let sock = listening(&gate, "drain");
    let mut a = connect(&sock);
    a.send(req(1, "slow", json!({"ms": 700})).as_bytes());
    settle();
    assert_eq!(gate.quiesce(&plan(1000, 150, 0), || true).unwrap_err(), Deferred::Drain);
    // Both stdin and accept() are serving again.
    let mut b = connect(&sock);
    b.send(req(2, "echo", json!({"b": 1})).as_bytes());
    assert_eq!(b.next(2000).unwrap()["result"]["b"], 1);
    c.send(req(3, "echo", json!({"c": 1})).as_bytes());
    assert_eq!(c.next(2000).unwrap()["result"]["c"], 1);
    assert_eq!(a.next(2000).unwrap()["result"], "slept");
}

#[test]
fn a_drained_gate_leaves_new_connections_and_requests_waiting_until_resumed() {
    let gate = Arc::new(Gate::new(None));
    let sock = listening(&gate, "backlog");
    let mut a = connect(&sock);
    a.send(req(1, "slow", json!({"ms": 250})).as_bytes());
    settle();
    let t = Instant::now();
    let q = gate.quiesce(&plan(1000, 1500, 0), || true).unwrap();
    assert!(q.carry.is_empty(), "no stdio session, no carry");
    assert!(
        t.elapsed() < Duration::from_millis(1400),
        "the drain ended when the call did"
    );
    assert_eq!(a.next(100).unwrap()["result"], "slept", "the call in flight finished");
    // The listen backlog takes the connection, and nothing reads it.
    let mut b = connect(&sock);
    b.send(req(2, "echo", json!({"b": 1})).as_bytes());
    a.send(req(3, "echo", json!({"a": 3})).as_bytes());
    assert!(b.next(300).is_none(), "nothing is accepted while stopped");
    assert!(
        a.next(100).is_none(),
        "an open connection takes no new request while stopped"
    );
    gate.resume();
    assert_eq!(b.next(2000).unwrap()["result"]["b"], 1);
    assert_eq!(a.next(2000).unwrap()["result"]["a"], 3);
}

#[test]
fn the_updates_own_socket_call_is_not_waited_for() {
    let gate = Arc::new(Gate::new(None));
    let sock = listening(&gate, "own");
    let mut a = connect(&sock);
    a.send(req(1, "slow", json!({"ms": 1500})).as_bytes());
    settle();
    let t = Instant::now();
    gate.quiesce(&plan(1000, 200, 1), || true).unwrap();
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    gate.resume();
}

#[test]
fn an_open_journal_transaction_after_the_drain_defers() {
    let gate = Arc::new(Gate::new(Some(Vec::new())));
    let (mut c, _h) = stdio(&gate);
    let sock = listening(&gate, "journal");
    assert_eq!(
        gate.quiesce(&plan(1000, 1000, 0), || false).unwrap_err(),
        Deferred::Journal
    );
    c.send(req(1, "echo", json!({"c": 1})).as_bytes());
    assert_eq!(c.next(2000).unwrap()["result"]["c"], 1);
    let mut s = connect(&sock);
    s.send(req(2, "echo", json!({"s": 1})).as_bytes());
    assert_eq!(s.next(2000).unwrap()["result"]["s"], 1);
}

#[test]
fn an_oversize_line_is_refused_once_and_never_carried() {
    let gate = Arc::new(Gate::new(Some(Vec::new())));
    let (mut c, _h) = stdio(&gate);
    let mut w = c.w.try_clone().unwrap();
    let big = thread::spawn(move || {
        w.write_all(&vec![b'x'; MAX_LINE + 10]).unwrap();
        w.write_all(br#"{"jsonrpc":"2.0","id":5,"method":"echo","params":{}}"#)
            .unwrap();
        w.write_all(b"\n").unwrap();
        w.write_all(req(6, "echo", json!({"after": 1})).as_bytes()).unwrap();
    });
    let first = c.next(5000).unwrap();
    assert_eq!(first["error"]["message"], "request too large");
    // The suffix after the oversize bytes, id 5, is part of the refused line and gets no answer.
    assert_eq!(c.next(5000).unwrap()["result"]["after"], 1);
    big.join().unwrap();
    settle();
    assert!(gate.quiesce(&plan(500, 500, 0), || true).unwrap().carry.is_empty());
    gate.resume();
}

/// `t3-faults` builds only: drain-hold holds 5.2 for its `<ms>` between the markers, and a drain
/// held to its full cap still reaches step 6 when nothing is in flight. The variable can only be
/// given to a child, so the test re-runs itself.
#[cfg(feature = "t3-faults")]
#[test]
fn the_drain_hold_fault_holds_the_drain_between_its_markers() {
    use plasma_core_sidecar::fault::ENV_T3_FAULT;
    if std::env::var_os(ENV_T3_FAULT).is_some() {
        let gate = Gate::new(None);
        let t = Instant::now();
        gate.quiesce(&plan(1000, 300, 0), || true).unwrap();
        assert!(t.elapsed() >= Duration::from_millis(300));
        return;
    }
    let o = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "the_drain_hold_fault_holds_the_drain_between_its_markers",
            "--nocapture",
        ])
        .env(ENV_T3_FAULT, "drain-hold:300")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    let at = |edge: &str| -> u128 {
        let l = err
            .lines()
            .find(|l| l.starts_with(&format!("t3-fault drain-hold {edge} ")))
            .unwrap_or_else(|| panic!("no {edge} marker: {err}"));
        l.rsplit(' ').next().unwrap().parse().unwrap()
    };
    assert!(at("end") - at("start") >= 300, "{err}");
}

#[test]
fn a_second_quiesce_while_one_holds_the_gate_is_deferred_busy_until_resumed() {
    let gate = Gate::new(None);
    gate.quiesce(&plan(100, 100, 0), || true).unwrap();
    // Two callers cannot both stop and reopen the lanes under each other.
    assert_eq!(gate.quiesce(&plan(100, 100, 0), || true).unwrap_err(), Deferred::Busy);
    gate.resume();
    gate.quiesce(&plan(100, 100, 0), || true).expect("free after resume");
}

#[test]
fn concurrent_quiesces_let_exactly_one_through() {
    let gate = Arc::new(Gate::new(None));
    let wins: usize = (0..8)
        .map(|_| {
            let g = gate.clone();
            thread::spawn(move || g.quiesce(&plan(50, 50, 0), || true).is_ok())
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| usize::from(h.join().unwrap()))
        .sum();
    assert_eq!(wins, 1);
}

struct Boom;
impl Dispatch for Boom {
    fn call(&mut self, _m: &str, _p: Value) -> Result<Value, RpcError> {
        panic!("dispatcher panic");
    }
}

#[test]
fn a_panicking_call_gives_its_busy_count_back_so_a_drain_does_not_wait_for_it() {
    let gate = Arc::new(Gate::new(None));
    let (a, b) = UnixStream::pair().unwrap();
    let g = gate.clone();
    let h = thread::spawn(move || {
        let w = a.try_clone().unwrap();
        serve_gated(&g, Lane::Socket, &mut Boom, &a, w)
    });
    (&b).write_all(req(1, "x", json!({})).as_bytes()).unwrap();
    let _ = h.join(); // the panic, or an error: either way the call is over
    let t = Instant::now();
    gate.quiesce(&plan(100, 1500, 0), || true)
        .expect("no call in flight, so no drain wait");
    assert!(t.elapsed() < Duration::from_millis(1000), "drained at once");
}

/// excluded-agent-2 U2-a: the error path of a held `Flight` must not free the slot before the flight drops.
#[test]
fn a_second_enter_cannot_slip_in_while_a_flight_is_held_on_the_error_paths() {
    let gate = Gate::new(None);
    // Step 5.3 refuses (journal busy): lanes reopen, the slot stays with the flight.
    let f = gate.enter().unwrap();
    assert!(matches!(
        gate.quiesce_in(&f, &plan(100, 100, 0), || false),
        Err(Deferred::Journal)
    ));
    assert!(
        matches!(gate.enter(), Err(Deferred::Busy)),
        "still held after the 5.3 refusal"
    );
    // A later step fails after a good quiesce: lanes reopen, the slot still stays.
    assert!(gate.quiesce_in(&f, &plan(100, 100, 0), || true).is_ok());
    gate.reopen_lanes();
    assert!(
        matches!(gate.enter(), Err(Deferred::Busy)),
        "still held after reopen_lanes"
    );
    drop(f);
    // The drop is the single release: one caller gets in, a second is still refused.
    let Ok(g2) = gate.enter() else {
        panic!("free once the flight drops");
    };
    assert!(matches!(gate.enter(), Err(Deferred::Busy)));
    drop(g2);
    assert!(gate.enter().is_ok());
}
