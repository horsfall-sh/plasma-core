// SPDX-License-Identifier: AGPL-3.0-only

//! The desk's HTTP/1.1 server: as small as the reader's, and read as strictly.
//!
//! It is not the reader's module, for two reasons. The desk needs what the reader's drops: the
//! `Cookie` and `Origin` of a request, and headers of its own on an answer (`Set-Cookie`). And
//! the desk relays live streams, each for as long as its page stays, so one connection must not
//! hold up the next: here every connection has its own thread, up to [`MAX_CONNECTIONS`].
//!
//! What is the same, on purpose (A-258 section 6, test T12): bytes that are not a well-formed
//! request get a 400 and are counted; a fault inside one request ends that request only, with
//! a 500, and is counted; neither count holds anything the client sent. One request per
//! connection, `Connection: close`, one time limit for a whole request.
//!
//! What is stricter, because this is the part with a route: a header line without a colon, two
//! `Content-Length` headers, a length that is not plain digits, any `Transfer-Encoding`, and a
//! `GET` with a body are all refused.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const MAX_HEADERS: usize = 64;
pub const MAX_LINE: u64 = 8 * 1024;
/// The reader's own limit: the one body the desk passes on is the reader's to judge.
pub const MAX_BODY: usize = 256 * 1024;
/// For one request in all, from its first byte to its last, and again for the answer.
pub const IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Connections served at once, live streams among them. One more is answered 503 at once.
pub const MAX_CONNECTIONS: usize = 64;
/// A page that takes no byte of its stream for this long is closed.
const STALL: Duration = Duration::from_secs(30);

/// The reader's policy for its pages, sent by the desk on what it passes on and on its own
/// pages. A test holds this text equal to the reader's.
pub const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
                       object-src 'none'; base-uri 'none'; form-action 'self'; \
                       frame-ancestors 'none'";

/// The reader's policy for the Leptos page under `/ui/`. Held equal to the reader's by a test.
pub const UI_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
                          style-src 'self' 'unsafe-inline'; object-src 'none'; \
                          base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// What a server refused since it started, as counts and nothing else.
#[derive(Debug, Default)]
pub struct Counts {
    /// Requests answered 400: not well formed, over a limit, or not finished in time.
    pub bad_requests: AtomicU64,
    /// Requests that ended in a fault of this program and were answered 500.
    pub faults: AtomicU64,
    /// Connections answered 503 because [`MAX_CONNECTIONS`] were open.
    pub busy: AtomicU64,
}

pub struct Request {
    pub method: String,
    pub path: String,
    /// The query, decoded. A key sent twice is held once, with its last value.
    pub query: BTreeMap<String, String>,
    /// The header lines, names in lower case, in the order sent.
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// A request as a test or another part of the desk builds one.
    pub fn new(method: &str, path: &str) -> Request {
        Request {
            method: method.to_string(),
            path: path.to_string(),
            query: BTreeMap::new(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Request {
        self.headers.push((name.to_ascii_lowercase(), value.to_string()));
        self
    }

    pub fn with_query(mut self, key: &str, value: &str) -> Request {
        self.query.insert(key.to_string(), value.to_string());
        self
    }

    pub fn with_body(mut self, body: &[u8]) -> Request {
        self.body = body.to_vec();
        self
    }

    pub fn q(&self, k: &str) -> Option<&str> {
        self.query.get(k).map(String::as_str)
    }

    /// A header's value, when the request carries that header exactly once.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut all = self.headers.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str());
        let first = all.next()?;
        all.next().is_none().then_some(first)
    }

    /// A cookie's value, when the request carries a cookie of that name exactly once. A name
    /// sent twice is no cookie: there is no rule here for which of the two would count.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        let mut all = self
            .headers
            .iter()
            .filter(|(k, _)| k == "cookie")
            .flat_map(|(_, v)| v.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(k, _)| *k == name)
            .map(|(_, v)| v);
        let first = all.next()?;
        all.next().is_none().then_some(first)
    }
}

pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    /// The Content-Security-Policy sent with this response.
    pub csp: &'static str,
    /// Headers of the desk's own making (`Set-Cookie`, `Location`). Never a client's text.
    pub extra: Vec<(&'static str, String)>,
}

impl Response {
    pub fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Response {
        Response {
            status,
            content_type: content_type.to_string(),
            body,
            csp: CSP,
            extra: Vec::new(),
        }
    }

    pub fn json(status: u16, body: String) -> Response {
        Response::bytes(status, "application/json; charset=utf-8", body.into_bytes())
    }

    pub fn text(status: u16, body: &str) -> Response {
        Response::bytes(status, "text/plain; charset=utf-8", body.as_bytes().to_vec())
    }

    pub fn with_csp(mut self, csp: &'static str) -> Response {
        self.csp = csp;
        self
    }

    pub fn with_header(mut self, name: &'static str, value: String) -> Response {
        self.extra.push((name, value));
        self
    }

    /// The value of a header this response carries, for a test to read.
    pub fn extra(&self, name: &str) -> Option<&str> {
        self.extra.iter().find(|(k, _)| *k == name).map(|(_, v)| v.as_str())
    }
}

/// A live stream being passed on: the reader's connection, after its head.
pub struct Events {
    pub upstream: BufReader<TcpStream>,
    /// Asked once per [`Events::tick`]: whether this page may still read. `false` ends the
    /// stream at once.
    pub keep: Box<dyn FnMut() -> bool + Send>,
    /// How often `keep` is asked while the reader sends nothing.
    pub tick: Duration,
}

/// What a handler answers a request with.
pub enum Reply {
    /// One whole response, after which the connection is closed.
    Whole(Response),
    /// The connection stays open and carries the reader's server-sent events.
    Events(Events),
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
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

/// Percent-decoding of one query key or value, as the reader does it. `None` unless it is well
/// formed: every `%` is followed by two hex digits, and the decoded bytes are UTF-8. The digits
/// are read from the bytes, never by cutting the text at a computed place (finding 38).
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
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        let mut stream = self.stream;
        stream.read(buf)
    }
}

/// One line of a head, without its line end. `None` when the line is not UTF-8, is longer than
/// [`MAX_LINE`], or the bytes stop before its end.
pub(crate) fn head_line(r: &mut impl BufRead) -> Option<String> {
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

    // The head ends with an empty line, within the limit. A head that never ends is refused.
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut ended = false;
    for _ in 0..=MAX_HEADERS {
        let h = head_line(&mut r)?;
        if h.is_empty() {
            ended = true;
            break;
        }
        let (k, v) = h.split_once(':')?;
        if k.is_empty() || k.bytes().any(|c| !c.is_ascii_graphic()) {
            return None;
        }
        headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
    }
    if !ended {
        return None;
    }
    if headers.iter().any(|(k, _)| k == "transfer-encoding") {
        return None;
    }
    let mut lengths = headers.iter().filter(|(k, _)| k == "content-length").map(|(_, v)| v);
    let length: usize = match (lengths.next(), lengths.next()) {
        (None, _) => 0,
        (Some(v), None) if !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) => v.parse().ok()?,
        _ => return None,
    };
    if length > MAX_BODY || (method == "GET" && length > 0) {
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
        headers,
        body,
    })
}

/// The lines every answer of the desk carries. The page may not be framed: said twice, for a
/// browser that knows only the older header.
fn common_head(csp: &str) -> String {
    format!(
        "Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: {csp}\r\n"
    )
}

/// A value fit for a header line: visible ASCII and spaces.
fn header_safe(v: &str) -> bool {
    v.bytes().all(|c| c == b' ' || c.is_ascii_graphic())
}

fn write_response(stream: &mut TcpStream, res: &Response) {
    let content_type = if header_safe(&res.content_type) {
        res.content_type.as_str()
    } else {
        "application/octet-stream"
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}",
        res.status,
        reason(res.status),
        content_type,
        res.body.len(),
        common_head(res.csp)
    );
    for (name, value) in &res.extra {
        if header_safe(value) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&res.body);
    let _ = stream.flush();
}

/// Whether the far end has closed. A page sends nothing after its request, so the end of its
/// bytes is the end of the page.
fn gone(stream: &TcpStream) -> bool {
    if stream.set_read_timeout(Some(Duration::from_millis(1))).is_err() {
        return true;
    }
    let mut some = [0u8; 64];
    let mut stream = stream;
    match stream.read(&mut some) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
        ),
    }
}

/// Pass the reader's events on to one page until the page goes, the reader closes, or `keep`
/// says the page may no longer read.
fn relay(mut client: TcpStream, mut events: Events) {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Accel-Buffering: no\r\n{}\r\n",
        common_head(CSP)
    );
    let _ = client.set_write_timeout(Some(STALL));
    if client.write_all(head.as_bytes()).is_err() {
        return;
    }
    if events.upstream.get_ref().set_read_timeout(Some(events.tick)).is_err() {
        return;
    }
    loop {
        if !(events.keep)() || gone(&client) {
            return;
        }
        let n = match events.upstream.fill_buf() {
            Ok([]) => return,
            Ok(bytes) => {
                if client.write_all(bytes).is_err() || client.flush().is_err() {
                    return;
                }
                bytes.len()
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return,
        };
        events.upstream.consume(n);
    }
}

fn connection<H>(mut stream: TcpStream, within: Duration, counts: &Counts, handler: &H)
where
    H: Fn(Request) -> Reply,
{
    let _ = stream.set_write_timeout(Some(within));
    let Some(req) = read_request(&stream, within) else {
        counts.bad_requests.fetch_add(1, Ordering::Relaxed);
        write_response(&mut stream, &Response::text(400, "bad request\n"));
        return;
    };
    // A fault in a handler ends this request and nothing else. What the handler shares with
    // other requests it holds behind locks that are taken again after a fault (`desk`).
    match catch_unwind(AssertUnwindSafe(|| handler(req))) {
        Ok(Reply::Whole(res)) => write_response(&mut stream, &res),
        Ok(Reply::Events(events)) => relay(stream, events),
        Err(_) => {
            counts.faults.fetch_add(1, Ordering::Relaxed);
            write_response(&mut stream, &Response::text(500, "fault\n"));
        }
    }
}

/// One open connection, counted while it lives, whatever ends it.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serve until the listener fails. Each connection is one request, on its own thread.
pub fn serve<H>(listener: TcpListener, counts: Arc<Counts>, handler: H) -> std::io::Result<()>
where
    H: Fn(Request) -> Reply + Send + Sync + 'static,
{
    serve_within(listener, IO_TIMEOUT, counts, handler)
}

pub(crate) fn serve_within<H>(
    listener: TcpListener,
    within: Duration,
    counts: Arc<Counts>,
    handler: H,
) -> std::io::Result<()>
where
    H: Fn(Request) -> Reply + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            // Out of descriptors, most likely: wait for a connection to end.
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            counts.busy.fetch_add(1, Ordering::Relaxed);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            write_response(&mut stream, &Response::text(503, "the desk is busy\n"));
            continue;
        }
        let slot = Slot(open.clone());
        let (handler, counts) = (handler.clone(), counts.clone());
        // When no thread can be made the closure is dropped, and with it the connection and
        // its slot.
        let _ = std::thread::Builder::new()
            .name("desk-connection".into())
            .spawn(move || {
                let _slot = slot;
                connection(stream, within, &counts, &*handler);
            });
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn the_page_policies_are_the_readers() {
        assert_eq!(CSP, plasma_core_console::http::CSP);
        assert_eq!(UI_CSP, plasma_core_console::http::UI_CSP);
    }

    #[test]
    fn percent_and_plus_decode() {
        let q = parse_query("a=1&b=two+words&c=%41%2f&d&=x&a=2").unwrap();
        assert_eq!(q.get("a").map(String::as_str), Some("2"));
        assert_eq!(q.get("b").map(String::as_str), Some("two words"));
        assert_eq!(q.get("c").map(String::as_str), Some("A/"));
        assert_eq!(q.get("d").map(String::as_str), Some(""));
        assert!(parse_query("a=%").is_none());
        assert!(parse_query("a=%4").is_none());
        assert!(parse_query("a=%zz").is_none());
        assert!(parse_query("a=%ff").is_none());
        assert!(parse_query("a=%a\u{e9}").is_none());
    }

    #[test]
    fn a_header_or_a_cookie_sent_twice_is_not_one() {
        let req = Request::new("POST", "/desk/sign-in")
            .with_header("Origin", "https://console.test")
            .with_header("Cookie", "a=1; __Host-desk=abc.def; b=2");
        assert_eq!(req.header("origin"), Some("https://console.test"));
        assert_eq!(req.header("cookie"), Some("a=1; __Host-desk=abc.def; b=2"));
        assert_eq!(req.header("host"), None);
        assert_eq!(req.cookie("__Host-desk"), Some("abc.def"));
        assert_eq!(req.cookie("a"), Some("1"));
        assert_eq!(req.cookie("desk"), None);

        let twice = req
            .with_header("origin", "https://other.test")
            .with_header("cookie", "__Host-desk=x.y");
        assert_eq!(twice.header("origin"), None);
        assert_eq!(twice.cookie("__Host-desk"), None);
        assert_eq!(
            twice.cookie("b"),
            Some("2"),
            "a cookie split over two header lines is still read"
        );

        let same_line = Request::new("GET", "/").with_header("cookie", "__Host-desk=a.b; __Host-desk=c.d");
        assert_eq!(same_line.cookie("__Host-desk"), None);
    }

    /// A server whose every answer names it, and which has one path that faults.
    pub(crate) fn token_server(token: &'static str) -> (SocketAddr, Arc<Counts>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let counts = Arc::new(Counts::default());
        let theirs = counts.clone();
        std::thread::spawn(move || {
            let _ = serve_within(listener, Duration::from_secs(2), theirs, move |req| {
                if req.path == "/boom" {
                    panic!("a fault inside one request");
                }
                let seen = format!(
                    "{token} {} {} origin={:?} body={}",
                    req.method,
                    req.path,
                    req.header("origin"),
                    req.body.len()
                );
                Reply::Whole(Response::text(200, &seen).with_header("Set-Cookie", "k=v; Path=/".to_string()))
            });
        });
        (addr, counts)
    }

    /// The status, the head and the body, or `None` when the connection closed with no answer.
    pub(crate) fn send(addr: SocketAddr, raw: &[u8]) -> Option<(u16, String, String)> {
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
        Some((status, head.to_string(), body.to_string()))
    }

    /// The requests of test T12: each is refused, and none stops what comes after.
    pub(crate) fn t12_list() -> Vec<(&'static str, Vec<u8>)> {
        let mut long = b"GET /api/ledger?from=".to_vec();
        long.resize(long.len() + 2 * MAX_LINE as usize, b'1');
        long.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        let mut endless = b"GET /api/health HTTP/1.1\r\n".to_vec();
        for i in 0..4 * MAX_HEADERS {
            endless.extend_from_slice(format!("X-Filler-{i}: 1\r\n").as_bytes());
        }
        vec![
            (
                "%a then a two-byte character sent raw",
                "GET /api/ledger?from=%a\u{e9} HTTP/1.1\r\n\r\n".as_bytes().to_vec(),
            ),
            (
                "% as the last byte of the query",
                b"GET /api/ledger?from=100% HTTP/1.1\r\n\r\n".to_vec(),
            ),
            (
                "bytes that are not UTF-8",
                b"GET /api/ledger?from=\xff\xfe\xc3 HTTP/1.1\r\n\r\n".to_vec(),
            ),
            ("a request line over the limit", long),
            ("headers that never end", endless),
        ]
    }

    #[test]
    fn t12_each_malformed_request_is_refused_and_a_good_one_after_it_is_answered() {
        let (addr, counts) = token_server("t12");
        for (i, (what, raw)) in t12_list().into_iter().enumerate() {
            let got = send(addr, &raw);
            assert!(
                matches!(got, None | Some((400, _, _))),
                "{what}: want a 400 or a closed connection, got {got:?}"
            );
            let good = send(addr, b"GET /api/health HTTP/1.1\r\nHost: desk\r\n\r\n");
            assert_eq!(good.map(|g| g.0), Some(200), "{what}: a good request straight after");
            assert_eq!(counts.bad_requests.load(Ordering::Relaxed), i as u64 + 1, "{what}");
        }
        assert_eq!(counts.faults.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn what_the_reader_lets_pass_and_the_desk_does_not() {
        let (addr, counts) = token_server("strict");
        let cases: [&[u8]; 7] = [
            b"GET / HTTP/1.1\r\nno colon here\r\n\r\n",
            b"POST /x HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
            b"POST /x HTTP/1.1\r\nContent-Length: +1\r\n\r\na",
            b"POST /x HTTP/1.1\r\nContent-Length: \r\n\r\n",
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"GET /x HTTP/1.1\r\nContent-Length: 1\r\n\r\na",
            b"GET /x HTTP/2\r\n\r\n",
        ];
        for (i, raw) in cases.iter().enumerate() {
            let got = send(addr, raw);
            assert!(matches!(got, None | Some((400, _, _))), "case {i}: {got:?}");
        }
        assert_eq!(counts.bad_requests.load(Ordering::Relaxed), cases.len() as u64);
        // A body over the limit is refused before it is read.
        let over = format!("POST /x HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1);
        assert!(matches!(send(addr, over.as_bytes()), None | Some((400, _, _))));
    }

    #[test]
    fn a_good_request_is_handed_over_whole_and_the_answer_carries_the_desks_head() {
        let (addr, _) = token_server("whole");
        let (status, head, body) = send(
            addr,
            b"POST /desk/sign-in?x=1 HTTP/1.1\r\nOrigin: https://console.test\r\nContent-Length: 3\r\n\r\nabc",
        )
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            body,
            "whole POST /desk/sign-in origin=Some(\"https://console.test\") body=3"
        );
        for line in [
            "Connection: close",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: no-referrer",
            "X-Frame-Options: DENY",
            "Set-Cookie: k=v; Path=/",
        ] {
            assert!(head.contains(line), "{line} in {head}");
        }
        assert!(head.contains("frame-ancestors 'none'"), "{head}");
    }

    #[test]
    fn t12_a_fault_inside_one_request_ends_that_request_only() {
        let (addr, counts) = token_server("fault");
        let got = send(addr, b"GET /boom HTTP/1.1\r\n\r\n");
        assert!(matches!(got, None | Some((500, _, _))), "{got:?}");
        let good = send(addr, b"GET /fine HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((good.0, good.2.starts_with("fault GET /fine")), (200, true));
        assert_eq!(counts.faults.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_connection_that_sends_nothing_holds_nobody_up() {
        let (addr, counts) = token_server("slow");
        // Three connections that never send their request.
        let idle: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(addr).unwrap()).collect();
        let began = Instant::now();
        let good = send(addr, b"GET /fine HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(good.0, 200);
        assert!(
            began.elapsed() < Duration::from_secs(1),
            "answered beside the idle ones"
        );
        // The idle ones are given up after the time limit and counted as bad requests.
        drop(idle);
        let _ = counts;
    }

    #[test]
    fn a_header_value_that_is_not_one_line_is_not_sent() {
        assert!(header_safe("text/html; charset=utf-8"));
        assert!(!header_safe("text/html\r\nSet-Cookie: x=y"));
        assert!(!header_safe("caf\u{e9}"));
    }
}
