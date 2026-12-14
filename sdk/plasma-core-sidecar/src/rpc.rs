// SPDX-License-Identifier: AGPL-3.0-only

//! JSON-RPC 2.0 over a newline-delimited byte stream.
//!
//! The framing is MCP's stdio framing — one JSON object per line, no embedded newlines — and
//! the Unix socket uses it unchanged, so both transports share this reader loop and the
//! [`Dispatch`] below. Nothing in here knows what a tool is.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead, Write};

/// A request body longer than this is refused without being parsed. The sidecar is talking to
/// a local process over a `0600` socket, but "local" is not "trusted": an agent that can be
/// talked into sending a gigabyte should not be able to make its own signer run out of memory.
pub const MAX_LINE: usize = 4 * 1024 * 1024;

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;

/// An error with a JSON-RPC code. `data` carries the client-api §8 code when there is one, so
/// a caller can branch on `bus_unreachable` without parsing English.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<String>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }
    pub fn with_data(code: i64, message: impl Into<String>, data: impl Into<String>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
            data: Some(data.into()),
        }
    }
    pub fn params(message: impl Into<String>) -> RpcError {
        RpcError::new(INVALID_PARAMS, message)
    }
}

#[derive(Debug, Deserialize)]
struct Req {
    #[serde(default)]
    jsonrpc: String,
    /// Absent means a notification: it gets no response, whatever happens. An explicit
    /// `null` is a request with a null id, so it is answered (with `id: null`).
    #[serde(default, deserialize_with = "keep_null")]
    id: Option<Value>,
    #[serde(default)]
    method: String,
    #[serde(default)]
    params: Value,
}

fn keep_null<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

#[derive(Debug, Serialize)]
struct Resp {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

fn ok(id: Value, result: Value) -> String {
    let r = Resp {
        jsonrpc: "2.0",
        id,
        result: Some(result),
        error: None,
    };
    serde_json::to_string(&r).unwrap_or_else(|e| fail(Value::Null, &RpcError::new(INTERNAL_ERROR, e.to_string())))
}

pub(crate) fn fail(id: Value, e: &RpcError) -> String {
    let mut err = json!({"code": e.code, "message": e.message});
    if let Some(d) = &e.data {
        err["data"] = json!({"code": d});
    }
    let r = Resp {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(err),
    };
    // A failure to serialise an error object is not recoverable into JSON, so hand-write it.
    serde_json::to_string(&r)
        .unwrap_or_else(|_| r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"unserialisable"}}"#.into())
}

/// What a transport hands a line to. One implementation ([`crate::Service`]) serves both.
pub trait Dispatch {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, RpcError>;
}

/// Handle one line. `None` means "say nothing": the line was a notification.
///
/// A malformed line still gets an answer when it carries an `id`, because a caller waiting on
/// an id must not be left hanging; a malformed line with no usable id is answered with
/// `id: null`, which is what JSON-RPC 2.0 says to do for a parse error.
pub fn handle_line<D: Dispatch>(d: &mut D, line: &str) -> Option<String> {
    if line.trim().is_empty() {
        return None;
    }
    if line.len() > MAX_LINE {
        return Some(fail(Value::Null, &RpcError::new(INVALID_REQUEST, "request too large")));
    }
    // Not JSON at all is a parse error (-32700). Valid JSON of the wrong shape (a field of the
    // wrong type, or not an object) is an invalid request (-32600).
    let raw: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return Some(fail(Value::Null, &RpcError::new(PARSE_ERROR, e.to_string()))),
    };
    let req: Req = match serde_json::from_value(raw.clone()) {
        Ok(r) => r,
        Err(e) => {
            let id = match raw.get("id") {
                Some(i) if i.is_string() || i.is_number() => i.clone(),
                _ => Value::Null,
            };
            return Some(fail(id, &RpcError::new(INVALID_REQUEST, e.to_string())));
        }
    };
    // JSON-RPC 2.0: an id is a string, a number or null. Any other type is an invalid request,
    // answered with a null id so the bad value is never echoed back.
    if let Some(i) = &req.id
        && !(i.is_string() || i.is_number() || i.is_null())
    {
        return Some(fail(
            Value::Null,
            &RpcError::new(INVALID_REQUEST, "id must be a string, a number or null"),
        ));
    }
    let id = req.id.clone();
    let answer = |e: RpcError| id.clone().map(|i| fail(i, &e));
    // F-031: the parser keeps the last of two values for one key and says nothing. What is
    // signed and sent would then be one reading of a request that had two, so no reading is
    // taken: the request is refused before anything looks at it.
    if key_named_twice(line) {
        return answer(RpcError::new(INVALID_REQUEST, "a key is named twice in one object"));
    }
    if req.jsonrpc != "2.0" {
        return answer(RpcError::new(INVALID_REQUEST, "jsonrpc must be \"2.0\""));
    }
    if req.method.is_empty() {
        return answer(RpcError::new(INVALID_REQUEST, "method is required"));
    }
    match d.call(&req.method, req.params) {
        Ok(v) => req.id.map(|i| ok(i, v)),
        Err(e) => answer(e),
    }
}

/// Whether any object in `line`, at any depth, names one key twice. `line` has already parsed
/// as JSON, so a failure here can only be the duplicate.
fn key_named_twice(line: &str) -> bool {
    use serde::de::{Deserializer, Error, MapAccess, SeqAccess, Visitor};
    struct Once;
    impl<'de> Deserialize<'de> for Once {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Once, D::Error> {
            d.deserialize_any(Walk)
        }
    }
    struct Walk;
    impl<'de> Visitor<'de> for Walk {
        type Value = Once;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, _: bool) -> Result<Once, E> {
            Ok(Once)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Once, E> {
            Ok(Once)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Once, E> {
            Ok(Once)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Once, E> {
            Ok(Once)
        }
        fn visit_str<E>(self, _: &str) -> Result<Once, E> {
            Ok(Once)
        }
        fn visit_unit<E>(self) -> Result<Once, E> {
            Ok(Once)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Once, A::Error> {
            while a.next_element::<Once>()?.is_some() {}
            Ok(Once)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Once, A::Error> {
            let mut seen = std::collections::HashSet::new();
            // Keys are compared after unescaping, as the parser that builds the request
            // compares them: "a" and "\u0061" are one key.
            while let Some(k) = a.next_key::<String>()? {
                if !seen.insert(k) {
                    return Err(A::Error::custom("twice"));
                }
                a.next_value::<Once>()?;
            }
            Ok(Once)
        }
    }
    serde_json::from_str::<Once>(line).is_err()
}

/// Throw away the rest of the physical line the reader is standing in the middle of.
///
/// Used after an oversize line is refused: without it the tail of that line becomes the next
/// read, and an attacker-chosen suffix is re-framed as a request of its own (R4 finding 6).
/// Memory stays bounded — the bytes are read in [`MAX_LINE`] chunks and dropped.
fn drain_line<R: BufRead>(r: &mut R) -> std::io::Result<()> {
    let mut sink: Vec<u8> = Vec::new();
    loop {
        sink.clear();
        let n = std::io::Read::take(&mut *r, MAX_LINE as u64 + 1).read_until(b'\n', &mut sink)?;
        if n == 0 || sink.last() == Some(&b'\n') {
            return Ok(());
        }
    }
}

/// Read lines until EOF, answering each. One connection, or one stdio session.
///
/// Flushed after every response: a caller is blocked on it, and a sidecar that answers only
/// when its buffer fills looks exactly like a sidecar that has hung.
///
/// **Bytes, not a `String`** (D30, R4 finding 5). `read_line` fails with `InvalidData` on a
/// single invalid UTF-8 byte, and `?` on that error ended the session — which D27 says must
/// not happen, and which anything able to write one byte to stdin or the socket could cause.
/// The line is read to its delimiter as bytes and decoded lossily, so bad UTF-8 is a malformed
/// line like any other: answered with a parse error, session intact.
///
/// **One physical line, one answer** (R4 finding 6). An oversize line is refused once and its
/// remainder drained; the size is measured on the payload, without the newline that framed it.
pub fn serve<D: Dispatch, R: BufRead, W: Write>(d: &mut D, mut r: R, mut w: W) -> std::io::Result<()> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        buf.clear();
        // Cap the read itself: a peer that never sends a newline must not grow this buffer
        // without bound. One byte over the cap is enough to know the line is too long.
        let n = std::io::Read::take(&mut r, MAX_LINE as u64 + 1).read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Ok(());
        }
        let framed = buf.last() == Some(&b'\n');
        let answer = if !framed && n > MAX_LINE {
            // The cap stopped us inside a line. Refuse it once, then skip to the next one.
            drain_line(&mut r)?;
            Some(fail(Value::Null, &RpcError::new(INVALID_REQUEST, "request too large")))
        } else {
            let payload = if framed { &buf[..buf.len() - 1] } else { &buf[..] };
            match std::str::from_utf8(payload) {
                Ok(line) => handle_line(d, line),
                // Not text, so not JSON: a parse error, never a lossy guess at what the
                // caller meant. The session goes on with the next line.
                Err(_) => Some(fail(
                    Value::Null,
                    &RpcError::new(PARSE_ERROR, "request is not valid UTF-8"),
                )),
            }
        };
        if let Some(out) = answer {
            w.write_all(out.as_bytes())?;
            w.write_all(b"\n")?;
            w.flush()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo;
    impl Dispatch for Echo {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, RpcError> {
            match method {
                "echo" => Ok(params),
                "boom" => Err(RpcError::with_data(INTERNAL_ERROR, "boom", "bus_unreachable")),
                _ => Err(RpcError::new(METHOD_NOT_FOUND, method)),
            }
        }
    }

    fn one(line: &str) -> Value {
        let out = handle_line(&mut Echo, line).expect("a request gets an answer");
        serde_json::from_str(&out).unwrap()
    }

    #[test]
    fn a_result_carries_the_callers_id() {
        let v = one(r#"{"jsonrpc":"2.0","id":7,"method":"echo","params":{"a":1}}"#);
        assert_eq!(v["id"], 7);
        assert_eq!(v["result"]["a"], 1);
        assert!(v.get("error").is_none());
    }

    #[test]
    fn a_notification_is_never_answered() {
        assert!(handle_line(&mut Echo, r#"{"jsonrpc":"2.0","method":"echo"}"#).is_none());
        // Even a bad notification: an unanswerable request must not become a stray response
        // that the next request's id would be matched against.
        assert!(handle_line(&mut Echo, r#"{"jsonrpc":"2.0","method":"nope"}"#).is_none());
        assert!(handle_line(&mut Echo, "   ").is_none());
    }

    #[test]
    fn errors_keep_their_code_and_the_client_api_code() {
        let v = one(r#"{"jsonrpc":"2.0","id":"x","method":"boom"}"#);
        assert_eq!(v["error"]["code"], INTERNAL_ERROR);
        assert_eq!(v["error"]["data"]["code"], "bus_unreachable");
        assert_eq!(v["id"], "x");
        let v = one(r#"{"jsonrpc":"2.0","id":1,"method":"nope"}"#);
        assert_eq!(v["error"]["code"], METHOD_NOT_FOUND);
    }

    /// F-031. The scope argument is what the path is built from; a request that names it twice
    /// has two readings, and neither is taken.
    #[test]
    fn a_key_named_twice_is_refused_at_any_depth_and_never_dispatched() {
        struct Never;
        impl Dispatch for Never {
            fn call(&mut self, _: &str, _: Value) -> Result<Value, RpcError> {
                panic!("dispatched")
            }
        }
        for line in [
            r#"{"jsonrpc":"2.0","id":7,"method":"echo","params":{"scope":"a","scope":"b"}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"echo","params":{"arguments":{"x":[{"k":1,"k":1}]}}}"#,
            // the same key written two ways
            r#"{"jsonrpc":"2.0","id":7,"method":"echo","params":{"scope":"a","\u0073cope":"b"}}"#,
        ] {
            let v: Value = serde_json::from_str(&handle_line(&mut Never, line).unwrap()).unwrap();
            assert_eq!(v["error"]["code"], INVALID_REQUEST, "{line}");
            assert_eq!(v["id"], 7, "the caller waiting on the id is answered");
        }
        // a notification that does it is dropped, not answered and not dispatched
        assert!(handle_line(&mut Never, r#"{"jsonrpc":"2.0","method":"n","params":{"a":1,"a":2}}"#).is_none());
        // the same key in two different objects is not a duplicate
        let v = one(r#"{"jsonrpc":"2.0","id":1,"method":"echo","params":[{"a":1},{"a":2},{"b":{"a":3}}]}"#);
        assert_eq!(v["result"][1]["a"], 2);
    }

    #[test]
    fn malformed_input_is_answered_not_crashed() {
        let v = one("{not json");
        assert_eq!(v["error"]["code"], PARSE_ERROR);
        assert_eq!(v["id"], Value::Null);
        let v = one(r#"{"jsonrpc":"1.0","id":1,"method":"echo"}"#);
        assert_eq!(v["error"]["code"], INVALID_REQUEST);
        let v = one(r#"{"jsonrpc":"2.0","id":1}"#);
        assert_eq!(v["error"]["code"], INVALID_REQUEST);
    }

    #[test]
    fn a_null_id_is_a_request_and_is_answered() {
        let v = one(r#"{"jsonrpc":"2.0","id":null,"method":"echo","params":5}"#);
        assert_eq!(v["result"], 5);
        assert!(v["id"].is_null());
        let v = one(r#"{"jsonrpc":"2.0","id":null,"method":"nope"}"#);
        assert_eq!(v["error"]["code"], METHOD_NOT_FOUND);
        // an absent id is still a notification
        assert!(handle_line(&mut Echo, r#"{"jsonrpc":"2.0","method":"echo","params":5}"#).is_none());
    }

    #[test]
    fn wrong_field_types_are_an_invalid_request_not_a_parse_error() {
        let v = one(r#"{"jsonrpc":"2.0","id":3,"method":5}"#);
        assert_eq!(v["error"]["code"], INVALID_REQUEST);
        assert_eq!(v["id"], 3, "a usable id is echoed");
        let v = one(r#"{"jsonrpc":2,"id":1,"method":"echo"}"#);
        assert_eq!(v["error"]["code"], INVALID_REQUEST);
        let v = one(r#"[1,2]"#);
        assert_eq!(v["error"]["code"], INVALID_REQUEST);
        assert!(v["id"].is_null());
        // unusable id types are not echoed
        let v = one(r#"{"jsonrpc":"2.0","id":{"a":1},"method":5}"#);
        assert_eq!(v["error"]["code"], INVALID_REQUEST);
        assert!(v["id"].is_null());
        // a wrong-typed id on an otherwise valid request is refused, never dispatched or echoed
        for bad in [r#"{"a":1}"#, "true", "[1]"] {
            let line = format!(r#"{{"jsonrpc":"2.0","id":{bad},"method":"echo","params":5}}"#);
            let v = one(&line);
            assert_eq!(v["error"]["code"], INVALID_REQUEST, "{line}");
            assert!(v["id"].is_null(), "{line}");
            assert!(v.get("result").is_none(), "{line}");
        }
        // genuinely malformed JSON is still -32700
        assert_eq!(one("{\"id\":").get("error").unwrap()["code"], PARSE_ERROR);
    }

    #[test]
    fn an_oversized_line_is_refused_without_being_parsed() {
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"echo","params":"{}"}}"#,
            "x".repeat(MAX_LINE)
        );
        let v: Value = serde_json::from_str(&handle_line(&mut Echo, &line).unwrap()).unwrap();
        assert_eq!(v["error"]["code"], INVALID_REQUEST);
    }

    #[test]
    fn invalid_utf8_is_a_malformed_line_not_the_end_of_the_session() {
        // R4 finding 5: `read_line` returned `InvalidData` on the 0xff, and `?` on that ended
        // the session — one byte from anything that can write to the socket, and the agent
        // loses its queue.
        let mut input: Vec<u8> = Vec::new();
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"echo\",\"params\":\"\xff\xfe\"}\n");
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":2,"method":"echo","params":2}"#);
        input.push(b'\n');
        let mut out = Vec::new();
        serve(&mut Echo, std::io::BufReader::new(&input[..]), &mut out).unwrap();
        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(lines.len(), 2, "the session must survive the bad bytes: {lines:?}");
        // The bad line is answered with a parse error, never decoded lossily into something
        // that might parse; and the *next* line is served.
        let bad: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(bad["error"]["code"], PARSE_ERROR);
        assert!(bad["id"].is_null());
        assert_eq!(serde_json::from_str::<Value>(lines[1]).unwrap()["result"], 2);
    }

    #[test]
    fn an_oversize_lines_tail_is_not_reframed_as_a_request() {
        // R4 finding 6: the refusal left the rest of the physical line in the buffer, so the
        // attacker-chosen tail became the next request.
        let mut input: Vec<u8> = Vec::new();
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"echo\",\"params\":\"");
        input.extend_from_slice("x".repeat(MAX_LINE).as_bytes());
        input.extend_from_slice(br#""}{"jsonrpc":"2.0","id":99,"method":"echo","params":"TAIL"}"#);
        input.push(b'\n');
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":2,"method":"echo","params":2}"#);
        input.push(b'\n');
        let mut out = Vec::new();
        serve(&mut Echo, std::io::BufReader::new(&input[..]), &mut out).unwrap();
        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(lines.len(), 2, "one answer per physical line: {lines:?}");
        assert!(
            !out.windows(4).any(|w| w == b"TAIL"),
            "the tail was served as a request"
        );
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["error"]["code"], INVALID_REQUEST);
        assert_eq!(serde_json::from_str::<Value>(lines[1]).unwrap()["result"], 2);
    }

    #[test]
    fn the_cap_is_measured_on_the_payload_not_on_its_newline() {
        // R4 finding 6, the off-by-one half: a line of exactly MAX_LINE bytes plus its
        // delimiter is a legal request, and used to be refused.
        let pad = MAX_LINE - r#"{"jsonrpc":"2.0","id":1,"method":"echo","params":""}"#.len();
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"echo","params":"{}"}}"#,
            "x".repeat(pad)
        );
        assert_eq!(line.len(), MAX_LINE);
        let mut input = line.into_bytes();
        input.push(b'\n');
        let mut out = Vec::new();
        serve(&mut Echo, std::io::BufReader::new(&input[..]), &mut out).unwrap();
        let v: Value = serde_json::from_str(std::str::from_utf8(&out).unwrap().trim()).unwrap();
        assert!(v.get("error").is_none(), "a line at the cap is legal: {v}");
    }

    #[test]
    fn serve_answers_every_line_in_order_and_stops_at_eof() {
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"echo","params":1}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"echo"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"echo","params":2}"#,
            "\n",
        );
        let mut out = Vec::new();
        serve(&mut Echo, std::io::BufReader::new(input.as_bytes()), &mut out).unwrap();
        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(lines.len(), 2, "the notification produced no line: {lines:?}");
        assert_eq!(serde_json::from_str::<Value>(lines[0]).unwrap()["result"], 1);
        assert_eq!(serde_json::from_str::<Value>(lines[1]).unwrap()["result"], 2);
    }
}
