// SPDX-License-Identifier: AGPL-3.0-only

//! A deliberately small HTTP/1.1 server: enough to serve one operator's browser, and no
//! dependency added to an in-house repo for the privilege.
//!
//! One thread reads and answers, one request at a time, with `Connection: close` and read/write
//! timeouts. That is a real limitation and an intentional one — the console binds loopback (or
//! the LAN, behind the operator's own authentication) and serves one or two readers, so a
//! connection pool would be machinery without a job. The timeouts are what stop a stalled
//! reader from wedging it.
//!
//! The one kind of connection that stays open is an event stream (`/api/live`, A-258 section 6
//! and test T10). The same thread writes to the open streams between requests and never waits
//! for one: a stream takes what its connection takes at once, and a page that stops reading is
//! closed. A second thread only accepts connections and hands them over.
//!
//! No request stops it (A-258 section 6, test T12). Bytes that are not a well-formed request
//! get a 400 and are counted; a fault inside one request ends that request only, with a 500,
//! and is counted too. Neither count holds anything the client sent.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

const MAX_HEADERS: usize = 64;
const MAX_LINE: u64 = 8 * 1024;
const MAX_BODY: usize = 256 * 1024;
/// For one request in all, from its first byte to its last, and again for the answer. It used
/// to bound each read on its own, so a client sending a byte at a time could hold the one
/// thread for as long as it liked.
const IO_TIMEOUT: Duration = Duration::from_secs(15);

static BAD_REQUESTS: AtomicU64 = AtomicU64::new(0);
static FAULTS: AtomicU64 = AtomicU64::new(0);

/// What this server refused since the process started, as two counts and nothing else.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Refused {
    /// Requests answered 400: not well formed, over a limit, or not finished in time.
    pub bad_requests: u64,
    /// Requests that ended in a fault of this program and were answered 500. After one, the
    /// caller's own state may be half changed: it is the caller's to rebuild what it shows.
    pub faults: u64,
}

/// The counts so far. Process-wide: the console runs one server.
pub fn refused() -> Refused {
    Refused {
        bad_requests: BAD_REQUESTS.load(Ordering::Relaxed),
        faults: FAULTS.load(Ordering::Relaxed),
    }
}

pub struct Request {
    pub method: String,
    pub path: String,
    /// Parsed query parameters. **Unknown keys are kept here and simply never looked at**: a
    /// console endpoint ignores a parameter it does not know rather than failing the request,
    /// mirroring the protocol's own forward-compatibility rule for unknown map keys (§7).
    pub query: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn q(&self, k: &str) -> Option<&str> {
        self.query.get(k).map(|s| s.as_str())
    }

    pub fn q_u64(&self, k: &str) -> Option<u64> {
        self.q(k).and_then(|v| v.parse().ok())
    }
}

pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    /// The Content-Security-Policy sent with this response: [`CSP`] unless a route says otherwise.
    pub csp: &'static str,
}

impl Response {
    pub fn json(status: u16, body: String) -> Response {
        Response {
            status,
            content_type: "application/json; charset=utf-8".into(),
            body: body.into_bytes(),
            csp: CSP,
        }
    }

    pub fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Response {
        Response {
            status,
            content_type: content_type.to_string(),
            body,
            csp: CSP,
        }
    }

    pub fn text(status: u16, body: &str) -> Response {
        Response {
            status,
            content_type: "text/plain; charset=utf-8".into(),
            body: body.as_bytes().to_vec(),
            csp: CSP,
        }
    }

    /// The same response under another policy (the Leptos UI, [`UI_CSP`]).
    pub fn with_csp(mut self, csp: &'static str) -> Response {
        self.csp = csp;
        self
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Percent-decoding of one query key or value. `None` unless it is well formed: every `%` is
/// followed by two hex digits, and the decoded bytes are UTF-8.
///
/// The digits are read from the bytes. Slicing the text at a computed offset is a fault when the
/// cut falls inside a character, and that fault used to stop the console (finding 38).
fn pct(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hi = hex_digit(*b.get(i + 1)?)?;
                let lo = hex_digit(*b.get(i + 2)?)?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn parse_query(raw: &str) -> Option<BTreeMap<String, String>> {
    raw.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => Some((pct(k)?, pct(v)?)),
            None => Some((pct(p)?, String::new())),
        })
        .collect()
}

/// One request's bytes, with one time limit for all of them however they are cut into reads.
struct Timed<'a> {
    stream: &'a TcpStream,
    until: Instant,
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        let mut stream = self.stream;
        stream.read(buf)
    }
}

/// One line of the head, without its line end. `None` when the line is not UTF-8, is longer
/// than [`MAX_LINE`], or the bytes stop before its end.
fn head_line(r: &mut impl BufRead) -> Option<String> {
    let mut line = String::new();
    r.by_ref().take(MAX_LINE).read_line(&mut line).ok()?;
    let line = line.strip_suffix('\n')?;
    Some(line.strip_suffix('\r').unwrap_or(line).to_string())
}

/// Read one request, or `None` for anything that is not one. Nothing is guessed and nothing is
/// repaired: the caller answers 400.
fn read_request(stream: &TcpStream, within: Duration) -> Option<Request> {
    let mut r = BufReader::new(Timed {
        stream,
        until: Instant::now() + within,
    });
    let line = head_line(&mut r)?;
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || method.is_empty() || !version.starts_with("HTTP/1.") {
        return None;
    }
    // A target is visible ASCII (RFC 3986). A browser encodes everything else; bytes sent raw
    // are a hand-made request, and there is no rule here for what they would mean.
    if !target.starts_with('/') || !target.bytes().all(|c| c.is_ascii_graphic()) {
        return None;
    }

    // The head ends with an empty line, within the limit. A head that never ends is refused,
    // not passed on as if it had.
    let mut length = 0usize;
    let mut ended = false;
    for _ in 0..=MAX_HEADERS {
        let h = head_line(&mut r)?;
        if h.is_empty() {
            ended = true;
            break;
        }
        if let Some((k, v)) = h.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            length = v.trim().parse().ok()?;
        }
    }
    if !ended || length > MAX_BODY {
        return None;
    }
    let mut body = vec![0u8; length];
    if length > 0 {
        r.read_exact(&mut body).ok()?;
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)?),
        None => (target.to_string(), BTreeMap::new()),
    };
    Some(Request {
        method: method.to_string(),
        path,
        query,
        body,
    })
}

/// Sent on every response. Only this origin may supply anything: no inline script or style, no
/// other host, and no framing (`frame-ancestors 'none'`, against clickjacking). The one addition is
/// `'wasm-unsafe-eval'`: the page compiles `verify.wasm` with `WebAssembly.instantiate`, which a
/// bare `script-src 'self'` blocks. It allows wasm compilation only, never `eval` of JS.
/// `el.style.x = …` in app.js is CSSOM, which `style-src` does not govern; a `style=` attribute is
/// governed, so index.html has none (the widths are in style.css).
pub const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
                       object-src 'none'; base-uri 'none'; form-action 'self'; \
                       frame-ancestors 'none'";

/// The Leptos UI under /ui/. Scripts are held to the same rule: build-ui.sh moves trunk's inline
/// bootstrap into a file, so `script-src` needs no inline allowance. Styles are looser: Leptos
/// writes `style=` attributes (the event colours), which a strict `style-src` blocks. An injected
/// style can restyle the page but cannot run code; scripts, framing, objects and forms stay as
/// strict as [`CSP`].
pub const UI_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
                          style-src 'self' 'unsafe-inline'; object-src 'none'; \
                          base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

fn write_response(stream: &mut TcpStream, res: &Response) {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\nContent-Security-Policy: {}\r\n\r\n",
        res.status,
        reason(res.status),
        res.content_type,
        res.body.len(),
        res.csp
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&res.body);
    let _ = stream.flush();
}

/// What a handler answers a request with.
pub enum Reply<P> {
    /// One whole response, after which the connection is closed: every route but a live one.
    Whole(Response),
    /// The connection stays open and carries server-sent events. `P` is this page's place in
    /// whatever the host sends; the host is asked for the page's bytes with it from then on.
    Events(P),
}

/// What [`serve_events`] serves for: one request at a time and, between requests, the open
/// event streams.
pub trait Host<P> {
    /// Answer one request.
    fn answer(&mut self, req: Request) -> Reply<P>;
    /// Called about once per [`Pace::every`] while a stream is open, before the streams are
    /// asked what they are owed: the moment to look for news.
    fn tick(&mut self);
    /// The bytes one open stream is owed now, as whole server-sent events; empty when it is
    /// owed nothing. The place is moved past what is returned.
    fn frames(&mut self, place: &mut P) -> Vec<u8>;
}

/// The times one server keeps.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// One request in all, from its first byte to its last, and again for its answer.
    pub within: Duration,
    /// How often the open streams are looked at when nothing else happens.
    pub every: Duration,
    /// A stream that was sent nothing for this long is sent [`QUIET_EVENT`], so that the page
    /// hears the feed is alive, a connection which has gone away is found out, and nothing
    /// between closes a quiet one.
    pub quiet: Duration,
    /// A stream that is owed bytes and takes none for this long is closed.
    pub stall: Duration,
}

impl Default for Pace {
    fn default() -> Pace {
        Pace {
            within: IO_TIMEOUT,
            every: Duration::from_secs(1),
            quiet: Duration::from_secs(15),
            stall: Duration::from_secs(30),
        }
    }
}

/// How many event streams stay open at once. One more closes the oldest: its page, if it is
/// still there, connects again with the last index it drew and misses nothing.
pub const MAX_STREAMS: usize = 16;

/// How soon the streams are looked at again after a look in which one was opened, was sent
/// something, or could not take all it was owed.
const SOON: Duration = Duration::from_millis(20);

/// What a stream with nothing else to say is sent: an event with a name and no id. A page
/// cannot see a comment line, so a comment would hold the connection open and tell the page
/// nothing. This one the page hears; a feed that says nothing for twice [`Pace::quiet`] it
/// takes for lost, and it reads "live" from no other. With no id, the page's place in the
/// feed is not moved.
pub const QUIET_EVENT: &[u8] = b"event: quiet\ndata: {}\n\n";

/// One open event stream.
struct Open<P> {
    stream: TcpStream,
    place: P,
    /// Bytes owed to the page that the connection has not taken yet.
    owed: Vec<u8>,
    /// When the connection last took a byte.
    moved: Instant,
}

/// The head of an event stream, and the page's wait before it connects again: one second.
fn events_head() -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\nX-Accel-Buffering: no\r\n\
         Content-Security-Policy: {CSP}\r\n\r\nretry: 1000\n\n"
    )
}

/// Whether the far end has closed. A page sends nothing after its request, so the end of its
/// bytes is the end of the page.
fn gone(stream: &TcpStream) -> bool {
    let mut some = [0u8; 64];
    let mut stream = stream;
    match stream.read(&mut some) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted),
    }
}

/// One look at one open stream: ask the host what it is owed, and write what the connection
/// takes without waiting. `false` when the stream is to be closed. A stream is never waited
/// for, so a page that reads slowly, or not at all, holds nobody else up.
fn look<P, H: Host<P>>(host: &mut H, o: &mut Open<P>, pace: &Pace, soon: &mut bool) -> bool {
    if gone(&o.stream) {
        return false;
    }
    if o.owed.is_empty() {
        match catch_unwind(AssertUnwindSafe(|| host.frames(&mut o.place))) {
            Ok(bytes) => o.owed = bytes,
            Err(_) => {
                // The fault ends this stream only. The host's own state is the host's to
                // doubt afterwards: see `Refused::faults`.
                FAULTS.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        if !o.owed.is_empty() {
            *soon = true;
        } else if o.moved.elapsed() >= pace.quiet {
            o.owed.extend_from_slice(QUIET_EVENT);
        }
    }
    while !o.owed.is_empty() {
        match o.stream.write(&o.owed) {
            Ok(0) => return false,
            Ok(n) => {
                o.owed.drain(..n);
                o.moved = Instant::now();
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                *soon = true;
                break;
            }
            Err(_) => return false,
        }
    }
    o.owed.is_empty() || o.moved.elapsed() < pace.stall
}

/// Read one request and answer it. `true` when it opened an event stream.
fn request<P, H: Host<P>>(mut stream: TcpStream, pace: &Pace, host: &mut H, open: &mut Vec<Open<P>>) -> bool {
    let _ = stream.set_write_timeout(Some(pace.within));
    // A fault while reading or answering one request ends that request, not the server.
    // The host's own state is the host's to doubt afterwards: see `Refused::faults`.
    let answered = catch_unwind(AssertUnwindSafe(|| {
        read_request(&stream, pace.within).map(|req| host.answer(req))
    }));
    let res = match answered {
        Ok(Some(Reply::Whole(res))) => res,
        Ok(Some(Reply::Events(place))) => {
            if stream.set_nonblocking(true).is_err() {
                return false;
            }
            open.push(Open {
                stream,
                place,
                owed: events_head().into_bytes(),
                moved: Instant::now(),
            });
            if open.len() > MAX_STREAMS {
                open.remove(0);
            }
            return true;
        }
        Ok(None) => {
            BAD_REQUESTS.fetch_add(1, Ordering::Relaxed);
            Response::text(400, "bad request\n")
        }
        Err(_) => {
            FAULTS.fetch_add(1, Ordering::Relaxed);
            Response::text(500, "this request failed inside the console\n")
        }
    };
    write_response(&mut stream, &res);
    false
}

/// Serve until the process is stopped: requests one at a time, and the event streams the host
/// opens, each looked at about once per [`Pace::every`] and sooner while there is news.
pub fn serve_events<P, H: Host<P>>(listener: TcpListener, pace: Pace, mut host: H) -> std::io::Result<()> {
    // Accepting is all the second thread does. Requests are read and answered on this one,
    // one at a time, so the host needs no lock and never sees two things at once. It hands
    // over a few connections at most: the rest wait where they always did, with the system.
    let (tx, rx) = mpsc::sync_channel::<TcpStream>(MAX_STREAMS);
    std::thread::Builder::new().name("accept".to_string()).spawn(move || {
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            if tx.send(stream).is_err() {
                break;
            }
        }
    })?;
    let mut open: Vec<Open<P>> = Vec::new();
    let mut ticked = Instant::now();
    let mut soon = false;
    loop {
        let got = if open.is_empty() {
            rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
        } else if soon {
            rx.recv_timeout(SOON)
        } else {
            rx.recv_timeout(pace.every.saturating_sub(ticked.elapsed()))
        };
        soon = match got {
            Ok(stream) => request(stream, &pace, &mut host, &mut open),
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        if open.is_empty() {
            continue;
        }
        if ticked.elapsed() >= pace.every {
            ticked = Instant::now();
            if catch_unwind(AssertUnwindSafe(|| host.tick())).is_err() {
                FAULTS.fetch_add(1, Ordering::Relaxed);
            }
        }
        let mut i = 0;
        while i < open.len() {
            if look(&mut host, &mut open[i], &pace, &mut soon) {
                i += 1;
            } else {
                open.remove(i);
            }
        }
    }
}

/// A handler of whole responses, as a host with no event stream.
struct Plain<F>(F);

impl<F> Host<()> for Plain<F>
where
    F: FnMut(Request) -> Response,
{
    fn answer(&mut self, req: Request) -> Reply<()> {
        Reply::Whole((self.0)(req))
    }

    fn tick(&mut self) {}

    fn frames(&mut self, _place: &mut ()) -> Vec<u8> {
        Vec::new()
    }
}

/// Serve until the process is stopped. `handler` sees one request at a time.
pub fn serve<F>(listener: TcpListener, handler: F) -> std::io::Result<()>
where
    F: FnMut(Request) -> Response,
{
    serve_within(listener, IO_TIMEOUT, handler)
}

/// [`serve`], with the time one request may take in all.
fn serve_within<F>(listener: TcpListener, within: Duration, handler: F) -> std::io::Result<()>
where
    F: FnMut(Request) -> Response,
{
    serve_events(
        listener,
        Pace {
            within,
            ..Pace::default()
        },
        Plain(handler),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_query_keys_are_kept_and_ignored() {
        let q = parse_query("from=0&to=10&nonsense=1&utm_source=x").unwrap();
        let req = Request {
            method: "GET".into(),
            path: "/api/ledger".into(),
            query: q,
            body: Vec::new(),
        };
        // The handler reads only what it knows; the unknown keys are simply never consulted.
        assert_eq!(req.q_u64("from"), Some(0));
        assert_eq!(req.q_u64("to"), Some(10));
        assert_eq!(req.q("nope"), None);
    }

    #[test]
    fn percent_and_plus_decode() {
        assert_eq!(pct("smoke%2Dauditor").as_deref(), Some("smoke-auditor"));
        assert_eq!(pct("a+b").as_deref(), Some("a b"));
        assert_eq!(pct("caf%C3%A9").as_deref(), Some("caf\u{e9}"));
    }

    #[test]
    fn a_percent_sign_that_starts_no_escape_is_refused_not_guessed() {
        // Finding 38: `%a` and then a two-byte character used to cut the text inside that
        // character, and the fault stopped the console.
        assert_eq!(pct("%a\u{e9}"), None);
        assert_eq!(pct("100%"), None);
        assert_eq!(pct("%4"), None);
        assert_eq!(pct("%zz"), None);
        // Decoded bytes that are not UTF-8 are no text.
        assert_eq!(pct("%ff%fe"), None);
        assert!(parse_query("from=0&to=1%").is_none());
    }

    // ---- T12 (finding 38): no request stops the server --------------------------------------
    //
    // Each case starts a server of its own, sends one malformed request, and then a good one.
    // The malformed one gets a 400 or a closed connection. The good one is answered, and by the
    // same server: the handler answers with a token made when that server started.

    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};

    static T12_SERVERS: AtomicU64 = AtomicU64::new(0);

    const T12_GOOD: &[u8] = b"GET /api/health HTTP/1.1\r\nHost: console\r\n\r\n";

    fn t12_server() -> (SocketAddr, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let started = format!("started-{}", T12_SERVERS.fetch_add(1, Ordering::SeqCst));
        let token = started.clone();
        std::thread::spawn(move || {
            let _ = serve(listener, move |req| {
                if req.path == "/boom" {
                    panic!("a fault inside one request");
                }
                Response::text(200, &token)
            });
        });
        (addr, started)
    }

    /// The status and the body, or `None` when the connection closed with no answer.
    fn t12_send(addr: SocketAddr, raw: &[u8]) -> Option<(u16, String)> {
        let mut s = TcpStream::connect(addr).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
        // The server may answer and close before it has read everything: not an error here.
        let _ = s.write_all(raw);
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        let (head, body) = text.split_once("\r\n\r\n")?;
        let status = head.split_whitespace().nth(1)?.parse().ok()?;
        Some((status, body.to_string()))
    }

    fn t12_refused_then_served(raw: &[u8]) {
        let (addr, started) = t12_server();
        let got = t12_send(addr, raw);
        assert!(
            matches!(got, None | Some((400, _))),
            "want a 400 or a closed connection, got {got:?}"
        );
        assert_eq!(
            t12_send(addr, T12_GOOD),
            Some((200, started)),
            "a good request straight after must be answered, by the same server"
        );
    }

    #[test]
    fn t12_percent_a_then_a_two_byte_character_sent_raw() {
        t12_refused_then_served("GET /api/ledger?from=%a\u{e9} HTTP/1.1\r\n\r\n".as_bytes());
    }

    #[test]
    fn t12_percent_as_the_last_byte_of_the_query() {
        t12_refused_then_served(b"GET /api/ledger?from=100% HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn t12_bytes_that_are_not_utf8() {
        t12_refused_then_served(b"GET /api/ledger?from=\xff\xfe\xc3 HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn t12_a_request_line_over_the_limit() {
        let mut raw = b"GET /api/ledger?from=".to_vec();
        raw.resize(raw.len() + 2 * MAX_LINE as usize, b'1');
        raw.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        t12_refused_then_served(&raw);
    }

    #[test]
    fn t12_headers_that_never_end() {
        let mut raw = b"GET /api/health HTTP/1.1\r\n".to_vec();
        for i in 0..4 * MAX_HEADERS {
            raw.extend_from_slice(format!("X-Filler-{i}: 1\r\n").as_bytes());
        }
        // No empty line: the header block is never closed.
        t12_refused_then_served(&raw);
    }

    #[test]
    fn t12_a_fault_inside_one_request_ends_that_request_only() {
        let (addr, started) = t12_server();
        let got = t12_send(addr, b"GET /boom HTTP/1.1\r\n\r\n");
        assert!(
            matches!(got, None | Some((500, _))),
            "want a 500 or a closed connection, got {got:?}"
        );
        assert_eq!(t12_send(addr, T12_GOOD), Some((200, started)));
    }

    // ---- event streams beside requests (A-258 section 6; T10 and T12 on the wire) ------------
    //
    // The host here counts. A test sets how far the count has come; a stream is sent, as
    // events, every number from its place on.

    use std::sync::Arc;

    struct Numbers(Arc<AtomicU64>);

    /// The place of a stream on `/flood`: it is owed [`FLOOD_BYTES`] at once, as one comment,
    /// which is more than a connection takes unread.
    const FLOOD: u64 = u64::MAX - 1;
    const FLOOD_BYTES: usize = 64 << 20;

    impl Host<u64> for Numbers {
        fn answer(&mut self, req: Request) -> Reply<u64> {
            match req.path.as_str() {
                "/live" => Reply::Events(req.q_u64("after").map_or(0, |a| a + 1)),
                "/flood" => Reply::Events(FLOOD),
                _ => Reply::Whole(Response::text(200, "answered")),
            }
        }

        fn tick(&mut self) {}

        fn frames(&mut self, place: &mut u64) -> Vec<u8> {
            if *place == 13 {
                panic!("a fault while one stream is asked what it is owed");
            }
            if *place == FLOOD {
                *place = u64::MAX;
                let mut all = vec![b':'; FLOOD_BYTES];
                all.extend_from_slice(b"\n\n");
                return all;
            }
            let mut out = String::new();
            while *place < self.0.load(Ordering::SeqCst) {
                out.push_str(&format!("id: {place}\ndata: a number\n\n"));
                *place += 1;
            }
            out.into_bytes()
        }
    }

    fn quick() -> Pace {
        Pace {
            every: Duration::from_millis(10),
            ..Pace::default()
        }
    }

    fn numbers(pace: Pace) -> (SocketAddr, Arc<AtomicU64>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicU64::new(0));
        let host = Numbers(count.clone());
        std::thread::spawn(move || {
            let _ = serve_events(listener, pace, host);
        });
        (addr, count)
    }

    /// Reads up to and with `end`, a byte at a time so that nothing after it is taken. A stream
    /// that ends first, or says nothing for five seconds, fails the test.
    fn read_until(s: &mut TcpStream, end: &str) -> String {
        let mut got = Vec::new();
        let mut one = [0u8; 1];
        while !got.ends_with(end.as_bytes()) {
            match s.read(&mut one) {
                Ok(1) => got.push(one[0]),
                other => panic!(
                    "the stream ended or stalled ({other:?}) after {:?}",
                    String::from_utf8_lossy(&got)
                ),
            }
        }
        String::from_utf8(got).unwrap()
    }

    /// Asks for `target` and reads the head of the answer.
    fn open_stream(addr: SocketAddr, target: &str) -> (TcpStream, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(format!("GET {target} HTTP/1.1\r\nHost: console\r\n\r\n").as_bytes())
            .unwrap();
        let head = read_until(&mut s, "\r\n\r\n");
        (s, head)
    }

    /// An event stream on `target`: the head must say so.
    fn live(addr: SocketAddr, target: &str) -> TcpStream {
        let (s, head) = open_stream(addr, target);
        assert!(head.starts_with("HTTP/1.1 200 "), "want an open stream, got {head:?}");
        assert!(head.contains("\r\nContent-Type: text/event-stream\r\n"), "{head:?}");
        assert!(!head.contains("Content-Length"), "a stream has no length: {head:?}");
        s
    }

    /// The ids of the next `n` events that carry one.
    fn next_ids(s: &mut TcpStream, n: usize) -> Vec<u64> {
        let mut ids = Vec::new();
        while ids.len() < n {
            let event = read_until(s, "\n\n");
            if let Some(id) = event.lines().find_map(|l| l.strip_prefix("id: ")) {
                ids.push(id.parse().unwrap());
            }
        }
        ids
    }

    /// Whether the server closed the stream, within the five seconds a read waits.
    fn closed(s: &mut TcpStream) -> bool {
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).is_ok()
    }

    #[test]
    fn a_stream_is_sent_what_it_is_owed_as_it_comes_and_requests_are_answered_beside_it() {
        let (addr, count) = numbers(quick());
        count.store(3, Ordering::SeqCst);
        let mut s = live(addr, "/live");
        assert_eq!(next_ids(&mut s, 3), vec![0, 1, 2]);
        // The stream is open and the one thread is not held by it.
        assert_eq!(t12_send(addr, T12_GOOD), Some((200, "answered".to_string())));
        count.store(5, Ordering::SeqCst);
        assert_eq!(
            next_ids(&mut s, 2),
            vec![3, 4],
            "what comes later arrives with no new request"
        );
    }

    #[test]
    fn a_stream_tells_the_page_to_come_back_after_one_second() {
        let (addr, _count) = numbers(quick());
        let mut s = live(addr, "/live");
        assert_eq!(read_until(&mut s, "\n\n"), "retry: 1000\n\n");
    }

    /// T10 on the wire. The first connection is lost after the page drew number 3. The page
    /// connects again naming 3 and is sent 4 to 8: none it had, none left out.
    #[test]
    fn t10_a_page_that_connects_again_is_sent_what_it_missed_and_nothing_twice() {
        let (addr, count) = numbers(quick());
        count.store(4, Ordering::SeqCst);
        let mut first = live(addr, "/live");
        assert_eq!(next_ids(&mut first, 4), vec![0, 1, 2, 3]);
        drop(first);
        count.store(9, Ordering::SeqCst);
        let mut again = live(addr, "/live?after=3");
        assert_eq!(next_ids(&mut again, 5), vec![4, 5, 6, 7, 8]);
    }

    /// The sign of life is an event with a name, because a page cannot see a comment line.
    /// It has no id: the page's place in the feed is not moved by it.
    #[test]
    fn a_quiet_stream_is_sent_an_event_the_page_can_hear_and_it_names_no_index() {
        let (addr, _count) = numbers(Pace {
            quiet: Duration::from_millis(50),
            ..quick()
        });
        let mut s = live(addr, "/live");
        let got = read_until(&mut s, "event: quiet\ndata: {}\n\n");
        assert!(!got.contains("id: "), "the quiet event names no index: {got:?}");
        assert!(
            !got.contains("\n: "),
            "a comment line is not what the page hears: {got:?}"
        );
    }

    #[test]
    fn one_stream_more_than_the_most_closes_the_oldest_and_the_rest_go_on() {
        let (addr, count) = numbers(quick());
        let mut all: Vec<TcpStream> = (0..=MAX_STREAMS).map(|_| live(addr, "/live")).collect();
        assert!(closed(&mut all[0]), "the oldest stream is closed");
        count.store(1, Ordering::SeqCst);
        for s in &mut all[1..] {
            assert_eq!(next_ids(s, 1), vec![0]);
        }
    }

    #[test]
    fn a_fault_while_one_stream_is_asked_closes_that_stream_only() {
        let (addr, count) = numbers(quick());
        let mut other = live(addr, "/live");
        let mut faulty = live(addr, "/live?after=12");
        assert!(closed(&mut faulty), "the stream whose asking failed is closed");
        assert_eq!(t12_send(addr, T12_GOOD), Some((200, "answered".to_string())));
        count.store(2, Ordering::SeqCst);
        assert_eq!(next_ids(&mut other, 2), vec![0, 1]);
    }

    /// T12 with a stream open: a malformed request is refused, the next good one is answered,
    /// and the stream goes on.
    #[test]
    fn t12_a_malformed_request_beside_an_open_stream_stops_neither() {
        let (addr, count) = numbers(quick());
        let mut s = live(addr, "/live");
        let got = t12_send(addr, b"GET /live?after=100% HTTP/1.1\r\n\r\n");
        assert!(
            matches!(got, None | Some((400, _))),
            "want a 400 or a closed connection, got {got:?}"
        );
        assert_eq!(t12_send(addr, T12_GOOD), Some((200, "answered".to_string())));
        count.store(1, Ordering::SeqCst);
        assert_eq!(next_ids(&mut s, 1), vec![0]);
    }

    #[test]
    fn a_page_that_stops_reading_is_closed_and_holds_nobody_up() {
        // One second of stall is allowed here. The page asks for a stream that owes it far
        // more than a connection takes unread, and never reads it.
        let stall = Duration::from_secs(1);
        let (addr, count) = numbers(Pace { stall, ..quick() });
        let mut deaf = TcpStream::connect(addr).unwrap();
        deaf.write_all(b"GET /flood HTTP/1.1\r\nHost: console\r\n\r\n").unwrap();
        let mut s = live(addr, "/live");
        count.store(2, Ordering::SeqCst);
        assert_eq!(
            next_ids(&mut s, 2),
            vec![0, 1],
            "a page that reads is served while another does not"
        );
        assert_eq!(t12_send(addr, T12_GOOD), Some((200, "answered".to_string())));
        // Well past the stall the server has closed the deaf page's connection. Reading it now
        // reaches an end (or a reset) short of all it was owed, not a silence.
        std::thread::sleep(3 * stall);
        deaf.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut rest = Vec::new();
        let end = deaf.read_to_end(&mut rest);
        let silent = matches!(
            &end,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        );
        assert!(!silent, "the page that stopped reading was never closed: {end:?}");
        assert!(
            rest.len() < FLOOD_BYTES,
            "the connection took all {FLOOD_BYTES} bytes unread, so this showed nothing"
        );
    }
}
