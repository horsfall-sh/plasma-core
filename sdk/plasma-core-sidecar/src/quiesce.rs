// SPDX-License-Identifier: AGPL-3.0-only

//! Step 5 of a self-update: wait until the process is quiet (a139 §S14 step 5, T3-d2a).
//!
//! Every way in reads through one [`Gate`]: the stdio session ([`Lane::Stdio`]), the accept
//! loop and each socket connection ([`Lane::Socket`]). A reader checks the gate, under its lock,
//! before every `read` and every `accept`, and it blocks in `poll` only with the lock released.
//! So once a lane is stopped, nothing more is read on it. Later bytes stay in the pipe and later
//! connections wait in the listen backlog, for the successor to read or accept.
//!
//! The stdio lane's buffer lives inside the gate, not on the reader's stack. That way
//! [`Gate::quiesce`] can lift the unread bytes out as the step-6 carry at the instant it stops
//! the lane, without the reader's help. The reader may be blocked in `poll` at that moment.
//!
//! [`Gate::quiesce`] runs the spec's order with its two caps:
//!
//! 1. Wait for MCP quiet with `accept()` still running: no stdio call in progress, no complete
//!    line waiting, no oversize line being discarded. Then stop stdin at that message boundary.
//!    The cap is [`MCP_QUIET_CAP`], and reaching it defers with nothing stopped.
//! 2. Stop `accept()` and new requests on open connections, then let the socket calls in flight
//!    finish within [`ACCEPT_STOP_CAP`]. Reaching it reopens everything and defers.
//! 3. Ask the caller whether a journal transaction is open (option ii). If one is, reopen and
//!    defer. Each call opens and commits its own transaction on the signer thread, so a barrier
//!    job that the signer thread answers proves none is open.
//!
//! Quiesce must not run on the signer thread. The drain waits for socket calls, and those
//! calls wait on the signer thread.

use crate::rpc::{Dispatch, INVALID_REQUEST, MAX_LINE, PARSE_ERROR, RpcError, handle_line};
use crate::selfupdate::{ACCEPT_STOP_CAP, MCP_QUIET_CAP};
use rustix::event::{PollFd, PollFlags, poll};
use serde_json::Value;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How much one `read` takes. A line still ends wherever its newline is.
const CHUNK: usize = 64 * 1024;

/// Which way in a reader serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    /// The MCP session on stdin. There is at most one, and its unread bytes are the carry.
    Stdio,
    /// The accept loop and every socket connection.
    Socket,
}

/// Why an update did not reach step 6. Every case leaves the process serving as before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deferred {
    /// 5.1: MCP was not quiet within its cap.
    Busy,
    /// 5.2: the socket calls in flight did not finish within the drain cap.
    Drain,
    /// 5.3: a journal transaction was open after the drain.
    Journal,
}

impl std::fmt::Display for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Deferred::Busy => "update deferred: busy (an MCP call did not finish within the quiet cap)",
            Deferred::Drain => "update deferred: busy (socket calls did not finish within the drain cap)",
            Deferred::Journal => "update deferred: busy (a journal transaction is open)",
        })
    }
}

/// The caps for one quiesce, plus the caller's own socket calls.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    pub mcp_cap: Duration,
    pub drain_cap: Duration,
    /// Socket calls that belong to the update itself (the `sidecar.update` request waiting on
    /// its own answer). The drain does not wait for these, or it would wait for itself.
    pub own_socket_calls: usize,
}

impl Default for Plan {
    fn default() -> Self {
        Plan {
            mcp_cap: MCP_QUIET_CAP,
            drain_cap: ACCEPT_STOP_CAP,
            own_socket_calls: 0,
        }
    }
}

/// A quiet process: every lane is stopped, and `carry` holds the stdin bytes read but not yet
/// served (at most one partial line, never more than [`MAX_LINE`]).
#[derive(Debug)]
pub struct Quiet {
    pub carry: Vec<u8>,
}

#[derive(Default)]
struct LineBuf {
    bytes: Vec<u8>,
    /// Inside an oversize line that was refused, so its bytes up to the next newline are dropped.
    discarding: bool,
}

/// What a reader found in its buffer.
enum Take {
    Line(Vec<u8>),
    TooLarge,
}

impl LineBuf {
    fn has_line(&self) -> bool {
        self.bytes.contains(&b'\n')
    }

    /// The next thing to answer, if the buffer holds one.
    fn take(&mut self) -> Option<Take> {
        if self.discarding {
            let p = self.bytes.iter().position(|&b| b == b'\n');
            match p {
                Some(p) => {
                    self.bytes.drain(..=p);
                    self.discarding = false;
                }
                None => {
                    self.bytes.clear();
                    return None;
                }
            }
        }
        match self.bytes.iter().position(|&b| b == b'\n') {
            Some(p) => {
                let mut line: Vec<u8> = self.bytes.drain(..=p).collect();
                line.pop();
                Some(if line.len() > MAX_LINE {
                    Take::TooLarge
                } else {
                    Take::Line(line)
                })
            }
            None if self.bytes.len() > MAX_LINE => {
                // The same rule as `rpc::serve`: refuse an oversize line once, then skip to the
                // next newline, so an attacker-chosen suffix is never framed as a request.
                self.bytes.clear();
                self.discarding = true;
                Some(Take::TooLarge)
            }
            None => None,
        }
    }
}

struct State {
    /// `Some` when this process has a stdio session: its buffer, seeded with the carry a
    /// predecessor handed over.
    stdin: Option<LineBuf>,
    stdin_stopped: bool,
    stdin_busy: bool,
    sockets_stopped: bool,
    socket_busy: usize,
    /// An update (or a bare quiesce) is in flight. See [`Gate::enter`].
    updating: bool,
}

impl State {
    fn stopped(&self, lane: Lane) -> bool {
        match lane {
            Lane::Stdio => self.stdin_stopped,
            Lane::Socket => self.sockets_stopped,
        }
    }

    fn mcp_quiet(&self) -> bool {
        match &self.stdin {
            None => true,
            Some(b) => !self.stdin_busy && !b.has_line() && !b.discarding,
        }
    }

    fn busy(&mut self, lane: Lane, on: bool) {
        match (lane, on) {
            (Lane::Stdio, on) => self.stdin_busy = on,
            (Lane::Socket, true) => self.socket_busy += 1,
            (Lane::Socket, false) => self.socket_busy -= 1,
        }
    }

    fn reopen(&mut self) {
        self.stdin_stopped = false;
        self.sockets_stopped = false;
    }
}

/// The gate every transport reads through. Share it as an `Arc`.
pub struct Gate {
    state: Mutex<State>,
    cv: Condvar,
}

impl Gate {
    /// `stdio` is `Some(carry)` when this process serves MCP on stdin. The carry is the bytes a
    /// predecessor handed over, read before stdin itself. It is `None` with no stdio session.
    pub fn new(stdio: Option<Vec<u8>>) -> Gate {
        Gate {
            state: Mutex::new(State {
                stdin: stdio.map(|bytes| LineBuf {
                    bytes,
                    discarding: false,
                }),
                stdin_stopped: false,
                stdin_busy: false,
                sockets_stopped: false,
                socket_busy: 0,
                updating: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A reader that panicked holding the lock leaves the state as it was mid-step. Every
        // field is still meaningful, so carry on rather than take the whole sidecar down.
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn wait<'a>(&self, g: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.cv.wait(g).unwrap_or_else(|p| p.into_inner())
    }

    fn wait_for<'a>(&self, g: MutexGuard<'a, State>, d: Duration) -> MutexGuard<'a, State> {
        self.cv.wait_timeout(g, d).unwrap_or_else(|p| p.into_inner()).0
    }

    /// Take the single-flight slot: only one update runs at a time. A second caller gets
    /// `Deferred::Busy` at once (the client retries a deferral), rather than racing the first
    /// over the lanes' stop flags, the `.bak` and the install. The slot is held until the
    /// returned [`Flight`] is dropped.
    pub fn enter(&self) -> Result<Flight<'_>, Deferred> {
        let mut g = self.lock();
        if g.updating {
            return Err(Deferred::Busy);
        }
        g.updating = true;
        Ok(Flight { gate: self })
    }

    /// Step 5.1 to 5.3 with the single-flight slot already held. See [`Gate::quiesce`].
    pub fn quiesce_in(
        &self,
        _flight: &Flight<'_>,
        plan: &Plan,
        journal_idle: impl FnOnce() -> bool,
    ) -> Result<Quiet, Deferred> {
        self.quiesce_inner(plan, journal_idle)
    }

    /// Step 5.1 to 5.3. On `Ok` every lane is stopped, and the caller goes on to step 6. If step
    /// 6 or anything after it fails before the exec, the caller must call [`Gate::resume`]. On
    /// `Err` the process is already serving again.
    ///
    /// Single-flight: a call while another quiesce or update is in flight is `Deferred::Busy`.
    /// On `Ok` the slot stays taken until [`Gate::resume`].
    pub fn quiesce(&self, plan: &Plan, journal_idle: impl FnOnce() -> bool) -> Result<Quiet, Deferred> {
        let flight = self.enter()?;
        let r = self.quiesce_inner(plan, journal_idle);
        if r.is_ok() {
            // Held until `resume`, which clears the slot.
            std::mem::forget(flight);
        }
        r
    }

    fn quiesce_inner(&self, plan: &Plan, journal_idle: impl FnOnce() -> bool) -> Result<Quiet, Deferred> {
        // 5.1: MCP quiet, with accept() still running.
        let mut g = self.lock();
        let until = Instant::now() + plan.mcp_cap;
        while !g.mcp_quiet() {
            match until.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => g = self.wait_for(g, left),
                _ => return Err(Deferred::Busy),
            }
        }
        g.stdin_stopped = true;
        let carry = g.stdin.as_ref().map(|b| b.bytes.clone()).unwrap_or_default();

        // 5.2: stop accept() and new requests, then drain the calls in flight.
        g.sockets_stopped = true;
        drop(g);
        let until = Instant::now() + plan.drain_cap;
        crate::fault::pause("drain-hold");
        let mut g = self.lock();
        while g.socket_busy > plan.own_socket_calls {
            match until.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => g = self.wait_for(g, left),
                _ => {
                    g.reopen();
                    self.cv.notify_all();
                    return Err(Deferred::Drain);
                }
            }
        }
        drop(g);

        // 5.3: no journal transaction open.
        if !journal_idle() {
            // Reopen the lanes only: the slot belongs to whoever holds the `Flight` (or to
            // `quiesce`, which drops it on `Err`). Clearing it here let a second `enter()` in
            // before the `Flight` dropped, and the drop then cleared that caller's slot (excluded-agent-2 U2-a).
            {
                let mut g = self.lock();
                g.reopen();
            }
            self.cv.notify_all();
            return Err(Deferred::Journal);
        }
        Ok(Quiet { carry })
    }

    /// Reopen every lane and leave the single-flight slot alone. For a caller that holds a
    /// [`Flight`]: the `Flight`'s drop is then the one and only release of the slot.
    pub fn reopen_lanes(&self) {
        {
            let mut g = self.lock();
            g.reopen();
        }
        self.cv.notify_all();
    }

    /// Reopen every lane after a [`Gate::quiesce`] (no `Flight` held) whose update did not go
    /// ahead, and release the slot `quiesce` kept. NOT for a caller holding a `Flight`: use
    /// [`Gate::reopen_lanes`] there, or the slot is cleared twice (excluded-agent-2 U2-a).
    pub fn resume(&self) {
        {
            let mut g = self.lock();
            g.reopen();
            g.updating = false;
        }
        self.cv.notify_all();
    }

    /// Block until `lane` is open. Returns the guard so the caller can act before the lane can be
    /// stopped again.
    fn open(&self, lane: Lane) -> MutexGuard<'_, State> {
        let mut g = self.lock();
        while g.stopped(lane) {
            g = self.wait(g);
        }
        g
    }
}

/// The single-flight slot, held for one update. Dropping it frees the slot.
pub struct Flight<'a> {
    gate: &'a Gate,
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        self.gate.lock().updating = false;
        self.gate.cv.notify_all();
    }
}

/// One counted in-flight call on a lane. The count is already taken (under the gate lock, in the
/// same step as taking the line); dropping this gives it back even if the dispatcher panics, so
/// a drain never waits on a call that is gone.
struct BusyGuard<'a> {
    gate: &'a Gate,
    lane: Lane,
}

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.gate.lock().busy(self.lane, false);
        self.gate.cv.notify_all();
    }
}

/// Wait until `fd` is readable (or hung up, or in error: the next `read` or `accept` says which).
fn wait_readable<F: AsFd>(fd: &F) -> io::Result<()> {
    loop {
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        match poll(&mut fds, None) {
            Ok(_) => return Ok(()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

fn answer<D: Dispatch, W: Write>(d: &mut D, t: Take, w: &mut W) -> io::Result<()> {
    let out = match t {
        Take::TooLarge => Some(crate::rpc::fail(
            Value::Null,
            &RpcError::new(INVALID_REQUEST, "request too large"),
        )),
        // Not text, so not JSON: a parse error, never a lossy guess at what the caller meant.
        Take::Line(l) => match std::str::from_utf8(&l) {
            Ok(line) => handle_line(d, line),
            Err(_) => Some(crate::rpc::fail(
                Value::Null,
                &RpcError::new(PARSE_ERROR, "request is not valid UTF-8"),
            )),
        },
    };
    if let Some(out) = out {
        w.write_all(out.as_bytes())?;
        w.write_all(b"\n")?;
        w.flush()?;
    }
    Ok(())
}

/// `rpc::serve` through the gate: read lines until EOF, answering each. The framing is the
/// same, and so is the oversize rule and the flush after every answer. The difference is that
/// a stopped lane neither reads nor answers until it is reopened.
pub fn serve_gated<D: Dispatch, F: AsFd, W: Write>(
    gate: &Gate,
    lane: Lane,
    d: &mut D,
    src: &F,
    w: W,
) -> io::Result<()> {
    serve_from(gate, lane, d, src, w, LineBuf::default())
}

/// A connection [`serve_stage`] was serving when its stage ended, with the bytes it had read
/// and not yet answered.
pub struct Staged {
    pub stream: UnixStream,
    buf: LineBuf,
}

/// [`serve_gated`] for a connection taken over from [`serve_stage`].
pub fn serve_staged<D: Dispatch>(gate: &Gate, d: &mut D, c: &Staged) -> io::Result<()> {
    let buf = LineBuf {
        bytes: c.buf.bytes.clone(),
        discarding: c.buf.discarding,
    };
    // The stage's write cap does not apply to the full service.
    c.stream.set_write_timeout(None)?;
    serve_from(gate, Lane::Socket, d, &c.stream, &c.stream, buf)
}

/// Serve `l` and its connections on the calling thread until `done` is readable or hung up.
///
/// a139 §S14 step 7, before `whoami` has passed. There are no threads to join: on return only
/// the returned connections are still open, and dropping them closes them. Every whole line
/// read is answered before `done` is looked at again, so a returned buffer holds at most part
/// of a line. A client that does not take its answer within `write_cap` is dropped; one past
/// `max` connections is closed at once.
pub fn serve_stage<D: Dispatch>(
    d: &mut D,
    l: &UnixListener,
    done: &UnixStream,
    max: usize,
    write_cap: Duration,
) -> io::Result<Vec<Staged>> {
    let mut conns: Vec<Staged> = Vec::new();
    let mut chunk = vec![0u8; CHUNK];
    loop {
        let ready: Vec<bool> = {
            let mut fds = vec![PollFd::new(done, PollFlags::IN), PollFd::new(l, PollFlags::IN)];
            fds.extend(conns.iter().map(|c| PollFd::new(&c.stream, PollFlags::IN)));
            match poll(&mut fds, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
            fds.iter().map(|f| !f.revents().is_empty()).collect()
        };
        if ready[0] {
            return Ok(conns);
        }
        let mut i = 2;
        conns.retain_mut(|c| {
            let hit = ready[i];
            i += 1;
            !hit || serve_ready(d, c, &mut chunk).unwrap_or(false)
        });
        if ready[1] {
            let (stream, _) = match l.accept() {
                Ok(c) => c,
                Err(e) => match accept_backoff(&e) {
                    Some(wait) => {
                        if !wait.is_zero() {
                            std::thread::sleep(wait);
                        }
                        continue;
                    }
                    None => return Err(e),
                },
            };
            if conns.len() < max && stream.set_write_timeout(Some(write_cap)).is_ok() {
                conns.push(Staged {
                    stream,
                    buf: LineBuf::default(),
                });
            }
        }
    }
}

/// What to do with an `accept` error in the stage: `Some(wait)` to carry on after `wait`, `None`
/// to give up. A peer that went away before the accept (ECONNABORTED), a signal (EINTR) and a
/// spurious wake-up (EAGAIN) are retried at once; running out of descriptors (EMFILE, ENFILE) is
/// retried after a short back-off so the loop does not spin.
fn accept_backoff(e: &io::Error) -> Option<Duration> {
    use rustix::io::Errno;
    if matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    ) {
        return Some(Duration::ZERO);
    }
    match e.raw_os_error() {
        Some(n) if n == Errno::MFILE.raw_os_error() || n == Errno::NFILE.raw_os_error() => {
            Some(Duration::from_millis(50))
        }
        _ => None,
    }
}

/// One read from a readable staged connection and an answer to each line it completed.
/// `Ok(false)` at EOF.
fn serve_ready<D: Dispatch>(d: &mut D, c: &mut Staged, chunk: &mut [u8]) -> io::Result<bool> {
    let n = rustix::io::read(&c.stream, &mut chunk[..])?;
    if n == 0 {
        if !c.buf.discarding && !c.buf.bytes.is_empty() {
            let tail = std::mem::take(&mut c.buf.bytes);
            answer(d, Take::Line(tail), &mut &c.stream)?;
        }
        return Ok(false);
    }
    c.buf.bytes.extend_from_slice(&chunk[..n]);
    while let Some(t) = c.buf.take() {
        answer(d, t, &mut &c.stream)?;
    }
    Ok(true)
}

/// `serve_gated`'s loop, starting from `local`.
fn serve_from<D: Dispatch, F: AsFd, W: Write>(
    gate: &Gate,
    lane: Lane,
    d: &mut D,
    src: &F,
    mut w: W,
    mut local: LineBuf,
) -> io::Result<()> {
    let mut chunk = vec![0u8; CHUNK];
    loop {
        // Take a line if one is waiting. Taking it marks the lane busy, under the same lock
        // that a quiesce checks, so a quiesce never stops the lane between the two.
        let took = {
            let mut g = gate.open(lane);
            let t = match lane {
                Lane::Stdio => g.stdin.as_mut().expect("a stdio reader needs a stdio gate").take(),
                Lane::Socket => local.take(),
            };
            if t.is_some() {
                g.busy(lane, true);
            }
            t
        };
        if let Some(t) = took {
            let _busy = BusyGuard { gate, lane };
            answer(d, t, &mut w)?;
            continue;
        }

        wait_readable(src)?;
        let mut g = gate.lock();
        if g.stopped(lane) {
            // Stopped while this reader was in poll: the bytes stay where they are.
            continue;
        }
        // Readable, so this read does not block, and the lock is held across it: a quiesce
        // sees either the bytes in the buffer or the bytes still in the pipe, never neither.
        let n = rustix::io::read(src, &mut chunk[..])?;
        let buf = match lane {
            Lane::Stdio => g.stdin.as_mut().expect("a stdio reader needs a stdio gate"),
            Lane::Socket => &mut local,
        };
        if n == 0 {
            // EOF. A last line without its newline is still answered, as `rpc::serve` does.
            let tail = (!buf.discarding && !buf.bytes.is_empty()).then(|| std::mem::take(&mut buf.bytes));
            if tail.is_some() {
                g.busy(lane, true);
            }
            drop(g);
            if let Some(t) = tail {
                let _busy = BusyGuard { gate, lane };
                answer(d, Take::Line(t), &mut w)?;
            }
            return Ok(());
        }
        buf.bytes.extend_from_slice(&chunk[..n]);
        drop(g);
        gate.cv.notify_all();
    }
}

/// The accept loop through the gate. Each accepted connection, or each accept error, goes to
/// `on`. A stopped gate leaves new connections in the listen backlog.
///
/// `accept` runs under the gate's lock, after `poll` has said a connection is waiting. Only this
/// thread accepts on the fd, and a Unix-socket connection stays queued even if its peer has
/// closed it, so the `accept` does not block.
pub fn accept_gated(gate: &Gate, l: &UnixListener, mut on: impl FnMut(io::Result<UnixStream>)) -> io::Result<()> {
    loop {
        drop(gate.open(Lane::Socket));
        wait_readable(l)?;
        let got = {
            let g = gate.lock();
            if g.stopped(Lane::Socket) {
                continue;
            }
            l.accept().map(|(s, _)| s)
        };
        on(got);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_accept_errors_are_retried_and_others_are_not() {
        for k in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
        ] {
            assert_eq!(accept_backoff(&io::Error::from(k)), Some(Duration::ZERO), "{k:?}");
        }
        let emfile = io::Error::from_raw_os_error(rustix::io::Errno::MFILE.raw_os_error());
        assert!(accept_backoff(&emfile).is_some_and(|d| !d.is_zero()));
        assert_eq!(accept_backoff(&io::Error::from(io::ErrorKind::PermissionDenied)), None);
    }

    struct Nop;
    impl Dispatch for Nop {
        fn call(&mut self, _m: &str, _p: Value) -> Result<Value, RpcError> {
            Ok(Value::Null)
        }
    }

    #[test]
    fn invalid_utf8_line_is_refused_not_repaired() {
        let mut out = Vec::new();
        answer(
            &mut Nop,
            Take::Line(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"x\":\"\xff\"}".to_vec()),
            &mut out,
        )
        .unwrap();
        let v: Value = serde_json::from_slice(out.trim_ascii()).unwrap();
        assert_eq!(v["error"]["code"], PARSE_ERROR);
        assert!(v["id"].is_null());
    }
}
