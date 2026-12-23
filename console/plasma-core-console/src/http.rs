// SPDX-License-Identifier: AGPL-3.0-only

//! A deliberately small HTTP/1.1 server: enough to serve one operator's browser, and no
//! dependency added to an in-house repo for the privilege.
//!
//! It is single-threaded with `Connection: close` and read/write timeouts. That is a real
//! limitation and an intentional one — the console binds loopback (or the LAN, behind the
//! operator's own authentication) and serves one or two readers, so a connection pool would be
//! machinery without a job. The timeouts are what stop a stalled reader from wedging it.
//!
//! No request stops it (A-258 section 6, test T12). Bytes that are not a well-formed request
//! get a 400 and are counted; a fault inside one request ends that request only, with a 500,
//! and is counted too. Neither count holds anything the client sent.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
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

/// Serve until the process is stopped. `handler` sees one request at a time.
pub fn serve<F>(listener: TcpListener, handler: F) -> std::io::Result<()>
where
    F: FnMut(Request) -> Response,
{
    serve_within(listener, IO_TIMEOUT, handler)
}

/// [`serve`], with the time one request may take in all.
fn serve_within<F>(listener: TcpListener, within: Duration, mut handler: F) -> std::io::Result<()>
where
    F: FnMut(Request) -> Response,
{
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = stream.set_write_timeout(Some(within));
        // A fault while reading or answering one request ends that request, not the server.
        // The handler's own state is the handler's to doubt afterwards: see `Refused::faults`.
        let answered = catch_unwind(AssertUnwindSafe(|| read_request(&stream, within).map(&mut handler)));
        let res = match answered {
            Ok(Some(res)) => res,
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
    }
    Ok(())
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
}
