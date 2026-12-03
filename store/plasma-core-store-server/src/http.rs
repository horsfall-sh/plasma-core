// SPDX-License-Identifier: AGPL-3.0-only

//! The socket layer: HTTP/1.1, as little of it as the pinned client needs.
//!
//! The client sends `POST` with a `Content-Length` body and no expectations beyond a 200 with a
//! body, so that is what is implemented: a request line, headers to a cap, a `Content-Length` body
//! to a cap, and a response with a length. Chunked *requests* are refused, `Transfer-Encoding` is
//! refused, and nothing is buffered without a bound. Keep-alive is honoured because the client's
//! pool reuses a connection sometimes and opens a new one otherwise — both were measured.
//!
//! The head is read and authenticated *before the body is read off the socket* (D52). A 401 then
//! costs the 8 KiB of headers the sender already sent rather than the 8 MiB body it was about to
//! send, which is what removes the amplification an unauthenticated caller had against this pod's
//! memory limit, and the slowloris window that came with it. A duplicate `content-length` or
//! `authorization` header is refused in the same pass instead of resolved last-wins (S19): two
//! answers to "how long is this body" is a request two readers would frame differently.
//!
//! A hand-written parser on a security boundary needs a reason. It is here because the alternative
//! is a general HTTP stack (and a runtime, and about a hundred crates) to serve two routes; because
//! this one can refuse everything it does not understand instead of interpreting it; and because
//! `tests/fuzz_http.rs` throws mutated bytes at exactly this code.

use crate::auth::AuthError;
use crate::{Server, limits};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Response {
    pub fn text(status: u16, message: &str) -> Response {
        Response {
            status,
            content_type: "text/plain",
            body: message.as_bytes().to_vec(),
        }
    }

    pub fn json<T: serde::Serialize>(status: u16, value: &T) -> Response {
        match serde_json::to_vec(value) {
            Ok(body) => Response {
                status,
                content_type: "application/json",
                body,
            },
            // Unreachable for our own types; a 500 beats a panic in an accept loop.
            Err(_) => Response::text(500, "could not serialize the response"),
        }
    }

    fn reason(&self) -> &'static str {
        match self.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            411 => "Length Required",
            413 => "Payload Too Large",
            431 => "Request Header Fields Too Large",
            503 => "Service Unavailable",
            _ => "Error",
        }
    }

    fn write_to(&self, out: &mut impl Write, keep_alive: bool) -> std::io::Result<()> {
        let head = format!(
            "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: {}\r\n\r\n",
            self.status,
            self.reason(),
            self.content_type,
            self.body.len(),
            if keep_alive { "keep-alive" } else { "close" }
        );
        out.write_all(head.as_bytes())?;
        out.write_all(&self.body)?;
        out.flush()
    }
}

pub struct Request {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

/// Everything the request line and the headers said. Enough to route and to authenticate, and
/// deliberately not the body — which is still on the socket when this is in hand.
pub struct Head {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    /// The `Content-Length`, if one was sent. A `POST` without one is refused (411).
    pub length: Option<usize>,
}

/// Why a request was not understood, and what to answer.
#[derive(Debug, PartialEq, Eq)]
pub enum Bad {
    Eof,
    HeaderTooLarge,
    BodyTooLarge,
    LengthRequired,
    Malformed(&'static str),
}

impl Bad {
    pub fn response(&self) -> Response {
        match self {
            Bad::Eof => Response::text(400, "empty request"),
            Bad::HeaderTooLarge => Response::text(431, "headers too large"),
            Bad::BodyTooLarge => Response::text(413, "body too large"),
            Bad::LengthRequired => Response::text(411, "a content-length is required"),
            Bad::Malformed(what) => Response::text(400, what),
        }
    }
}

/// Read one request whole: the head, then its body. The server's own loop reads the two halves
/// separately so it can authenticate between them; this is for callers with no door to guard
/// (the canary) and for the fuzzer, which wants one entry point to throw bytes at.
pub fn read_request(reader: &mut impl BufRead) -> Result<Request, Bad> {
    let head = read_head(reader)?;
    let body = read_body(reader, &head)?;
    Ok(Request {
        method: head.method,
        path: head.path,
        authorization: head.authorization,
        body,
    })
}

/// Read the request line and the headers, to a cap. The body is left on the socket.
pub fn read_head(reader: &mut impl BufRead) -> Result<Head, Bad> {
    let mut head = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = read_line(reader, &mut line, limits::MAX_HEADER_BYTES)?;
        if n == 0 {
            return Err(if head.is_empty() {
                Bad::Eof
            } else {
                Bad::Malformed("truncated headers")
            });
        }
        head.extend_from_slice(&line);
        if head.len() > limits::MAX_HEADER_BYTES {
            return Err(Bad::HeaderTooLarge);
        }
        // CRLF ends a line and nothing else does (K1). A server that also framed on a bare LF, or
        // let a lone CR through, would disagree with a CRLF-framing proxy about where a header —
        // and so a request — ends: the request-smuggling seam. Refused, never repaired.
        match line.strip_suffix(b"\r\n") {
            Some(content) if !content.contains(&b'\r') => {}
            _ => return Err(Bad::Malformed("a line not ended by CRLF")),
        }
        if line == b"\r\n" {
            break;
        }
    }
    let text = String::from_utf8(head).map_err(|_| Bad::Malformed("headers are not text"))?;
    // Split on CRLF only: `str::lines` would also split on a bare LF, which is what K1 refuses.
    let mut lines = text.split("\r\n");
    let start = lines.next().ok_or(Bad::Malformed("no request line"))?;
    let mut parts = start.split(' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Bad::Malformed("malformed request line"));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(Bad::Malformed("only HTTP/1.x is served"));
    }
    // The path only: a query string is not part of any route we serve.
    let path = target.split('?').next().unwrap_or(target).to_string();

    let mut authorization = None;
    let mut length: Option<usize> = None;
    for line in lines {
        if line.trim().is_empty() {
            continue; // the blank line that ends the headers
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(Bad::Malformed("malformed header"));
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            // Twice is refused, not resolved: whichever of the two a proxy on the path believed
            // is the one this server would have had to agree with, and it cannot know which.
            "authorization" if authorization.is_some() => {
                return Err(Bad::Malformed("a duplicate authorization header"));
            }
            "authorization" => authorization = Some(value.to_string()),
            "content-length" if length.is_some() => return Err(Bad::Malformed("a duplicate content-length header")),
            "content-length" => length = Some(value.parse().map_err(|_| Bad::Malformed("malformed content-length"))?),
            // Chunked or otherwise encoded request bodies are not served, rather than guessed at.
            "transfer-encoding" => return Err(Bad::Malformed("transfer-encoding is not served")),
            _ => {}
        }
    }

    // The length is bounded here, where it is only a number, rather than after the allocation it
    // would otherwise authorise.
    if method == "POST" {
        match length {
            None => return Err(Bad::LengthRequired),
            Some(n) if n > limits::MAX_BODY_BYTES => return Err(Bad::BodyTooLarge),
            Some(_) => {}
        }
    }

    Ok(Head {
        method: method.to_string(),
        path,
        authorization,
        length,
    })
}

/// Read the body the head promised. Called only once the request has been authenticated.
pub fn read_body(reader: &mut impl BufRead, head: &Head) -> Result<Vec<u8>, Bad> {
    let n = match (head.method.as_str(), head.length) {
        ("POST", Some(n)) => n,
        // `read_head` already refused a `POST` with no length and one over the cap; any other
        // method has no body this server will read.
        _ => return Ok(Vec::new()),
    };
    if n > limits::MAX_BODY_BYTES {
        return Err(Bad::BodyTooLarge);
    }
    let mut body = vec![0u8; n];
    reader
        .read_exact(&mut body)
        .map_err(|_| Bad::Malformed("truncated body"))?;
    Ok(body)
}

/// `BufRead::read_until` with a cap, so a line without an end cannot grow without one.
fn read_line(reader: &mut impl BufRead, out: &mut Vec<u8>, cap: usize) -> Result<usize, Bad> {
    let mut total = 0;
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Bad::Malformed("read failed")),
        };
        if available.is_empty() {
            return Ok(total);
        }
        match available.iter().position(|b| *b == b'\n') {
            Some(i) => {
                out.extend_from_slice(&available[..=i]);
                reader.consume(i + 1);
                return Ok(total + i + 1);
            }
            None => {
                let n = available.len();
                out.extend_from_slice(available);
                reader.consume(n);
                total += n;
                if total > cap {
                    return Err(Bad::HeaderTooLarge);
                }
            }
        }
    }
}

/// Serve until `stop` is set. One thread per connection, bounded.
pub fn serve(server: Arc<Server>, listener: TcpListener, stop: Arc<AtomicBool>) {
    serve_signalled(server, listener, &stop, &AtomicBool::new(false));
}

/// Serve until `stop` is set, re-reading the identities file whenever `reload` is.
///
/// Both flags are written by a signal handler that does nothing else, so everything they cause
/// happens here, on this thread, where it can take a lock and log. `stop` is checked between
/// `accept` attempts, which is why the listener is non-blocking: a blocking `accept` would hold a
/// stopping server open until somebody happened to connect.
///
/// When `stop` is seen, in-flight requests get `limits::DRAIN` to finish, then every stream is
/// closed with an explicit `ROLLBACK` and the WAL is checkpointed. The caller exits 0 after this
/// returns; nothing here is left for the kubelet's `SIGKILL` to do.
pub fn serve_signalled(server: Arc<Server>, listener: TcpListener, stop: &AtomicBool, reload: &AtomicBool) {
    let live = Arc::new(AtomicUsize::new(0));
    // The listener polls; every socket it hands out is set back to blocking below, because the
    // request path is written against blocking reads and a non-blocking one would read a partial
    // head as a malformed one.
    if let Err(e) = listener.set_nonblocking(true) {
        eprintln!("store could not make the listener non-blocking ({e}): shutdown will wait for a connection");
    }
    while !stop.load(Ordering::Relaxed) {
        if reload.swap(false, Ordering::Relaxed) {
            match server.reload_identities() {
                Ok(n) => eprintln!("store identities reloaded: {n} identities"),
                // The old map still stands: a typo in the identities file must not disarm the door.
                Err(e) => eprintln!("store identities NOT reloaded, the previous set still stands: {e}"),
            }
        }
        let socket = match listener.accept() {
            Ok((socket, _)) => socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // with no new connection too: an idle holder's write lock has a time bound
                let _ = server.sweep();
                std::thread::sleep(limits::ACCEPT_POLL);
                continue;
            }
            Err(_) => continue,
        };
        if socket.set_nonblocking(false).is_err() {
            continue;
        }
        let _ = server.sweep();
        if live.load(Ordering::Relaxed) >= limits::MAX_CONNECTIONS {
            let mut socket = socket;
            let _ = Response::text(503, "too many connections").write_to(&mut socket, false);
            continue;
        }
        live.fetch_add(1, Ordering::Relaxed);
        let server = server.clone();
        let counter = live.clone();
        let spawned = std::thread::Builder::new().name("store-conn".into()).spawn(move || {
            connection(&server, socket);
            counter.fetch_sub(1, Ordering::Relaxed);
        });
        if spawned.is_err() {
            live.fetch_sub(1, Ordering::Relaxed);
        }
    }

    let deadline = std::time::Instant::now() + limits::DRAIN;
    while live.load(Ordering::Relaxed) > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(limits::ACCEPT_POLL);
    }
    let still_running = live.load(Ordering::Relaxed);
    if still_running > 0 {
        eprintln!("store drained with {still_running} request(s) still running: closing anyway");
    }
    server.close_all_streams();
    if let Err(e) = server.checkpoint() {
        // Worth a line and not worth refusing to exit: the WAL is still valid, the next open
        // recovers it, and a process that will not stop is the worse failure.
        eprintln!("store could not checkpoint the WAL on the way out: {e}");
    }
}

/// One connection: requests in sequence until it ends.
pub fn connection(server: &Server, socket: TcpStream) {
    let _ = socket.set_read_timeout(Some(limits::READ_TIMEOUT));
    let _ = socket.set_write_timeout(Some(limits::READ_TIMEOUT));
    let _ = socket.set_nodelay(true);
    let mut out = match socket.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(socket);
    loop {
        let head = match read_head(&mut reader) {
            Ok(h) => h,
            Err(Bad::Eof) => return,
            Err(bad) => {
                let _ = bad.response().write_to(&mut out, false);
                return;
            }
        };
        // The body is still on the socket. `respond_head` reads it only after the token checks
        // out, and every refusal it can answer with closes the connection below (nothing but a
        // 200 keeps it alive), so an unread body is never mistaken for the next request's head.
        let response = respond_head(server, &mut reader, &head);
        let keep_alive = response.status == 200;
        if response.write_to(&mut out, keep_alive).is_err() || !keep_alive {
            return;
        }
    }
}

/// Health, then authentication, then the body, then the route. In that order: an unauthenticated
/// request reaches neither the body reader nor the body parser.
pub fn respond_head(server: &Server, reader: &mut impl BufRead, head: &Head) -> Response {
    if head.method == "GET" && head.path == "/health" {
        // Unauthenticated on purpose, and says nothing but that this process is listening: a pod
        // probe cannot hold a token, and a probe answer must not be a status page.
        return Response::text(200, "ok");
    }
    if head.method != "POST" {
        return Response::text(405, "method not served");
    }
    let who = match server.authenticate(head.authorization.as_deref()) {
        Ok(who) => who,
        Err(e) => {
            log_unauthorized(&head.path, &e);
            // One line, no detail: the client turns a non-200 into an opaque string, and the
            // detail belongs in our log, not in an answer to whoever is probing.
            return Response::text(401, "unauthorized");
        }
    };
    let body = match read_body(reader, head) {
        Ok(body) => body,
        Err(bad) => return bad.response(),
    };
    let started = std::time::Instant::now();
    let response = server.handle(&head.method, &head.path, &body, &who);
    log_request(
        &who.identity.0,
        &head.path,
        response.status,
        body.len(),
        started.elapsed(),
    );
    response
}

/// The same answer for a request whose body is already in hand. The fuzzer and the in-process
/// tests build one directly; the socket loop does not use it, because the point of the split is
/// not to have the body yet.
pub fn respond(server: &Server, request: &Request) -> Response {
    let head = Head {
        method: request.method.clone(),
        path: request.path.clone(),
        authorization: request.authorization.clone(),
        length: Some(request.body.len()),
    };
    let mut reader = BufReader::new(std::io::Cursor::new(request.body.clone()));
    respond_head(server, &mut reader, &head)
}

/// One line per request: who, where, what came back. Never the arguments — those carry the bus's
/// channel names, message ids and sealed bodies — and never a token.
fn log_request(identity: &str, path: &str, status: u16, body_len: usize, took: std::time::Duration) {
    eprintln!(
        "store {identity} {path} {status} in={body_len}B {:.1}ms",
        took.as_secs_f64() * 1000.0
    );
}

fn log_unauthorized(path: &str, e: &AuthError) {
    eprintln!("store - {path} 401 ({e})");
}
