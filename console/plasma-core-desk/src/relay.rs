// SPDX-License-Identifier: AGPL-3.0-only

//! The desk's side of its connection to the reader.
//!
//! The desk passes on to the reader only what it has parsed itself and written out again
//! (finding 38). A request to the reader is made here from three things the desk holds as
//! values: a path whose every segment is plain, a map of query keys and values, and a body.
//! No byte of the page's own request line or headers reaches the reader. In a query every
//! byte outside `A-Z a-z 0-9 . _ ~ -` is written as `%XX`.
//!
//! The answer is read the same way: a status, a content type, a length and that many bytes.
//! Of the reader's headers only the content type is passed on. The page policy is one of the
//! two this desk knows, chosen by which one the reader named.

use std::collections::BTreeMap;
use std::io::{BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::http::{self, Response};

/// The largest answer taken from the reader.
pub const MAX_ANSWER: usize = 64 * 1024 * 1024;
const MAX_PATH: usize = 1024;

/// Where the reader listens, and how long one step of a call to it may take.
#[derive(Clone, Debug)]
pub struct Reader {
    /// `host:port`. The name is looked up again for every call.
    pub addr: String,
    pub within: Duration,
}

/// What the reader answered.
pub enum Answer {
    Whole(Response),
    /// A live stream: the reader's connection after its head.
    Events(BufReader<TcpStream>),
}

/// Whether `path` is one the desk passes on: it starts with `/`, and every segment is made of
/// `A-Z a-z 0-9 . _ -` and is neither empty, `.` nor `..`. `/` alone, and one `/` at the end,
/// are allowed.
pub fn clean_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if path.len() > MAX_PATH {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    let segment = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    };
    rest.strip_suffix('/').unwrap_or(rest).split('/').all(segment)
}

fn encode(text: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &c in text.as_bytes() {
        if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'-') {
            out.push(char::from(c));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(c >> 4)]));
            out.push(char::from(HEX[usize::from(c & 15)]));
        }
    }
}

/// The request target: the path, and the query written out again.
pub fn target(path: &str, query: &BTreeMap<String, String>) -> String {
    let mut out = path.to_string();
    for (i, (k, v)) in query.iter().enumerate() {
        out.push(if i == 0 { '?' } else { '&' });
        encode(k, &mut out);
        out.push('=');
        encode(v, &mut out);
    }
    out
}

fn bad(why: &'static str) -> Result<Answer, &'static str> {
    Err(why)
}

impl Reader {
    fn connect(&self) -> Option<TcpStream> {
        let addrs = self.addr.to_socket_addrs().ok()?;
        for addr in addrs {
            if let Ok(stream) = TcpStream::connect_timeout(&addr, self.within) {
                stream.set_read_timeout(Some(self.within)).ok()?;
                stream.set_write_timeout(Some(self.within)).ok()?;
                return Some(stream);
            }
        }
        None
    }

    /// One call. `method` is `GET`, or `POST` with a body.
    pub fn ask(
        &self,
        method: &'static str,
        path: &str,
        query: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<Answer, &'static str> {
        if !clean_path(path) {
            return bad("the path is not one the desk passes on");
        }
        let mut head = format!(
            "{method} {} HTTP/1.1\r\nHost: reader\r\nConnection: close\r\n",
            target(path, query)
        );
        if method == "POST" {
            head.push_str(&format!(
                "Content-Type: text/plain\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        head.push_str("\r\n");

        let Some(mut stream) = self.connect() else {
            return bad("the reader does not answer");
        };
        let sent =
            stream.write_all(head.as_bytes()).is_ok() && stream.write_all(body).is_ok() && stream.flush().is_ok();
        if !sent {
            return bad("the reader closed while the desk was asking");
        }

        const FORM: &str = "the reader's answer is not one the desk can read";
        let mut r = BufReader::new(stream);
        let line = http::head_line(&mut r).ok_or(FORM)?;
        let mut parts = line.splitn(3, ' ');
        let (version, status) = (parts.next().ok_or(FORM)?, parts.next().ok_or(FORM)?);
        if !version.starts_with("HTTP/1.") || status.len() != 3 || !status.bytes().all(|c| c.is_ascii_digit()) {
            return bad(FORM);
        }
        let status: u16 = status.parse().map_err(|_| FORM)?;
        if !(200..=599).contains(&status) {
            return bad(FORM);
        }

        let (mut content_type, mut length, mut policy) = (None, None, None);
        let mut ended = false;
        for _ in 0..=http::MAX_HEADERS {
            let h = http::head_line(&mut r).ok_or(FORM)?;
            if h.is_empty() {
                ended = true;
                break;
            }
            let (k, v) = h.split_once(':').ok_or(FORM)?;
            let v = v.trim();
            match k.to_ascii_lowercase().as_str() {
                "content-type" => content_type = Some(v.to_string()),
                "content-length" => {
                    if length.is_some() || v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) {
                        return bad(FORM);
                    }
                    length = Some(v.parse::<usize>().map_err(|_| FORM)?);
                }
                "content-security-policy" => policy = Some(v.to_string()),
                _ => {}
            }
        }
        let content_type = match content_type {
            Some(t) if ended => t,
            _ => return bad(FORM),
        };

        if status == 200 && content_type.starts_with("text/event-stream") {
            return Ok(Answer::Events(r));
        }
        let length = length.ok_or(FORM)?;
        if length > MAX_ANSWER {
            return bad("the reader's answer is larger than the desk passes on");
        }
        let mut body = vec![0u8; length];
        r.read_exact(&mut body)
            .map_err(|_| "the reader's answer stopped before its end")?;
        let csp = if policy.as_deref() == Some(http::UI_CSP) {
            http::UI_CSP
        } else {
            http::CSP
        };
        Ok(Answer::Whole(
            Response::bytes(status, &content_type, body).with_csp(csp),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener};

    /// A reader made of one canned answer per connection. What each connection sent comes back
    /// on the channel.
    fn canned(answers: Vec<&'static [u8]>) -> (Reader, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for answer in answers {
                let Ok((mut s, _)) = listener.accept() else { return };
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut got = String::new();
                let mut length = 0usize;
                loop {
                    let Some(line) = http::head_line(&mut r) else { break };
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap_or(0);
                    }
                    got.push_str(&line);
                    got.push('\n');
                    if line.is_empty() {
                        break;
                    }
                }
                let mut body = vec![0u8; length];
                let _ = r.read_exact(&mut body);
                got.push_str(&String::from_utf8_lossy(&body));
                let _ = tx.send(got);
                let _ = s.write_all(answer);
            }
        });
        let reader = Reader {
            addr: addr.to_string(),
            within: Duration::from_secs(5),
        };
        (reader, rx)
    }

    /// What is left of a stream.
    fn rest(mut r: impl Read) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = r.read_to_end(&mut out);
        out
    }

    fn query(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn only_a_plain_path_is_passed_on() {
        for good in [
            "/",
            "/api/health",
            "/ui/",
            "/ui/app-0f3a.js",
            "/api/space/history",
            "/a_b/c.d-e",
            "/...",
        ] {
            assert!(clean_path(good), "{good}");
        }
        for bad in [
            "",
            "api/health",
            "//",
            "/api//health",
            "/api/../desk",
            "/..",
            "/./x",
            "/api/health/.",
            "/a b",
            "/a%2e",
            "/a?b",
            "/a#b",
            "/a\\b",
            "/a;b",
            "/\u{e9}",
            "/a\r\nHost: x",
            "/a//",
        ] {
            assert!(!clean_path(bad), "{bad:?}");
        }
        assert!(!clean_path(&format!("/{}", "a".repeat(MAX_PATH))));
    }

    #[test]
    fn a_query_is_written_out_again_byte_by_byte() {
        assert_eq!(target("/api/ledger", &query(&[])), "/api/ledger");
        assert_eq!(
            target("/api/ledger", &query(&[("from", "10"), ("to", "20")])),
            "/api/ledger?from=10&to=20"
        );
        assert_eq!(
            target("/x", &query(&[("a b", "100%"), ("k", "\u{e9}&x=1"), ("n", "a\r\nb")])),
            "/x?a%20b=100%25&k=%C3%A9%26x%3D1&n=a%0D%0Ab"
        );
        assert_eq!(target("/x", &query(&[("k", "")])), "/x?k=");
        assert_eq!(target("/x", &query(&[("k", "A-z.0_9~")])), "/x?k=A-z.0_9~");
    }

    #[test]
    fn the_reader_sees_only_what_the_desk_wrote() {
        let (reader, seen) = canned(vec![
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 2\r\nX-Other: 1\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\ntrue",
        ]);
        let Ok(Answer::Whole(res)) = reader.ask("GET", "/api/ledger", &query(&[("from", "1 2")]), b"") else {
            panic!("an answer");
        };
        assert_eq!((res.status, res.body.as_slice()), (200, b"{}".as_slice()));
        assert_eq!(res.content_type, "application/json; charset=utf-8");
        assert_eq!(res.csp, http::CSP);
        assert!(
            res.extra.is_empty(),
            "no header of the reader's is passed on as it came"
        );
        assert_eq!(
            seen.recv().unwrap(),
            "GET /api/ledger?from=1%202 HTTP/1.1\nHost: reader\nConnection: close\n\n"
        );

        let Ok(Answer::Whole(res)) = reader.ask("POST", "/api/verify", &query(&[]), b"00ff") else {
            panic!("an answer");
        };
        assert_eq!(res.body, b"true");
        assert_eq!(
            seen.recv().unwrap(),
            "POST /api/verify HTTP/1.1\nHost: reader\nConnection: close\nContent-Type: text/plain\nContent-Length: 4\n\n00ff"
        );
    }

    #[test]
    fn the_readers_status_and_page_policy_are_passed_on() {
        let ui: &'static [u8] = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 1\r\nContent-Security-Policy: {}\r\n\r\nx",
                http::UI_CSP
            )
            .into_bytes()
            .into_boxed_slice(),
        );
        let (reader, _seen) = canned(vec![
            ui,
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 3\r\nContent-Security-Policy: default-src *\r\n\r\nno\n",
        ]);
        let Ok(Answer::Whole(res)) = reader.ask("GET", "/ui/", &query(&[]), b"") else {
            panic!("an answer");
        };
        assert_eq!(res.csp, http::UI_CSP);
        let Ok(Answer::Whole(res)) = reader.ask("GET", "/nothing", &query(&[]), b"") else {
            panic!("an answer");
        };
        assert_eq!(
            (res.status, res.csp),
            (404, http::CSP),
            "a policy the desk does not know is not passed on"
        );
    }

    #[test]
    fn a_live_stream_is_handed_over_after_its_head() {
        let (reader, _seen) = canned(vec![
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nretry: 1000\n\nevent: entry\ndata: {}\n\n",
        ]);
        let Ok(Answer::Events(stream)) = reader.ask("GET", "/api/live", &query(&[("after", "7")]), b"") else {
            panic!("a stream");
        };
        assert_eq!(rest(stream), b"retry: 1000\n\nevent: entry\ndata: {}\n\n");
    }

    #[test]
    fn an_answer_the_desk_cannot_read_is_an_error_and_never_passed_on() {
        let cases: Vec<&'static [u8]> = vec![
            b"",
            b"hello\r\n\r\n",
            b"HTTP/1.1 abc OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 99999999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nno colon here\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n",
        ];
        let n = cases.len();
        let (reader, _seen) = canned(cases);
        for i in 0..n {
            assert!(reader.ask("GET", "/api/health", &query(&[]), b"").is_err(), "case {i}");
        }
        // And a reader that is not there at all, and a path that is not plain.
        assert!(reader.ask("GET", "/api/../x", &query(&[]), b"").is_err());
        let nobody = Reader {
            addr: "127.0.0.1:1".to_string(),
            within: Duration::from_secs(2),
        };
        assert_eq!(
            nobody.ask("GET", "/api/health", &query(&[]), b"").err(),
            Some("the reader does not answer")
        );
    }
}
