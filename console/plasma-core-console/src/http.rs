// SPDX-License-Identifier: AGPL-3.0-only

//! A deliberately small HTTP/1.1 server: enough to serve one operator's browser, and no
//! dependency added to an in-house repo for the privilege.
//!
//! It is single-threaded with `Connection: close` and read/write timeouts. That is a real
//! limitation and an intentional one — the console binds loopback (or the LAN, behind the
//! operator's own authentication) and serves one or two readers, so a connection pool would be
//! machinery without a job. The timeouts are what stop a stalled reader from wedging it.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

const MAX_HEADERS: usize = 64;
const MAX_LINE: u64 = 8 * 1024;
const MAX_BODY: usize = 256 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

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
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Percent-decoding, enough for query values (hex ids and identity names).
fn pct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(v) => {
                    out.push(v);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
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
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(raw: &str) -> BTreeMap<String, String> {
    raw.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (pct(k), pct(v)),
            None => (pct(p), String::new()),
        })
        .collect()
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut r = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    r.by_ref().take(MAX_LINE).read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut length = 0usize;
    for _ in 0..MAX_HEADERS {
        let mut h = String::new();
        if r.by_ref().take(MAX_LINE).read_line(&mut h).ok()? == 0 {
            break;
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            length = v.trim().parse().unwrap_or(0);
        }
    }
    if length > MAX_BODY {
        return None;
    }
    let mut body = vec![0u8; length];
    if length > 0 {
        r.read_exact(&mut body).ok()?;
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)),
        None => (target, BTreeMap::new()),
    };
    Some(Request {
        method,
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
pub fn serve<F>(listener: TcpListener, mut handler: F) -> std::io::Result<()>
where
    F: FnMut(Request) -> Response,
{
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        let res = match read_request(&mut stream) {
            Some(req) => handler(req),
            None => Response::text(400, "bad request\n"),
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
        let q = parse_query("from=0&to=10&nonsense=1&utm_source=x");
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
        assert_eq!(pct("smoke%2Dauditor"), "smoke-auditor");
        assert_eq!(pct("a+b"), "a b");
        assert_eq!(pct("100%"), "100%");
    }
}
