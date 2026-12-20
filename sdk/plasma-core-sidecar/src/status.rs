// SPDX-License-Identifier: AGPL-3.0-only

//! `plasma-core-sidecar status-set <state> [<ref>]`: set this sidecar's own status from a shell hook.
//!
//! A-253. A hook script (the quota and login hook) cannot call the MCP tool `bus_status_set`,
//! so this subcommand is the one door for it. It is a client of the running sidecar's local
//! socket (`0600` inside a `0700` directory, see [`crate::socket`]); it signs nothing and holds
//! no key. It names no identity: the sidecar signs the set with its own key, so a caller can
//! only ever set its own row.
//!
//! The checks run here **and** in the tool: the ref and state rules below are the tool's, so a
//! bad call is refused before it reaches the socket and no sequence number is spent on it.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use plasma_core_proto::request::{Status, valid_status_ref};
use serde_json::{Value, json};

/// The longest this client waits for an answer. The sidecar answers a set from its own journal;
/// a hook must never hang a turn behind it.
pub const ANSWER_CAP: Duration = Duration::from_secs(5);

/// The longest answer line read back. A well-behaved sidecar answers in a few hundred bytes.
const MAX_ANSWER: u64 = 64 * 1024;

/// Check a state and ref the way the tool does. The only states a hook may set are `working`,
/// `idle` and `blocked`: `paused` is the operator's and `silent` is derived, never sent.
pub fn check(state: &str, r: &str) -> Result<(Status, String), String> {
    let s = Status::parse(state)
        .filter(|s| *s != Status::Paused)
        .ok_or_else(|| format!("state {state:?}: say working, idle or blocked"))?;
    match s {
        Status::Idle if !r.is_empty() => Err("an idle status takes no ref".into()),
        Status::Idle => Ok((s, String::new())),
        _ if valid_status_ref(r) => Ok((s, r.to_string())),
        _ => Err("ref: 1 to 64 characters of A-Z a-z 0-9 . _ : - (required unless idle)".into()),
    }
}

/// The JSON-RPC line that asks the sidecar to set the status.
pub fn request_line(state: Status, r: &str) -> String {
    let req = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "bus_status_set", "arguments": {"state": state.as_str(), "ref": r}},
    });
    format!("{req}\n")
}

/// Read the sidecar's answer: `Ok` only for a result with no error and no tool-level error.
pub fn parse_answer(line: &str) -> Result<(), String> {
    let v: Value = serde_json::from_str(line).map_err(|e| format!("answer is not JSON: {e}"))?;
    if let Some(m) = v.pointer("/error/message").and_then(Value::as_str) {
        return Err(m.to_string());
    }
    if v.pointer("/result/isError").and_then(Value::as_bool) == Some(true) {
        let t = v
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or("tool error");
        return Err(t.to_string());
    }
    if v.get("result").is_none() {
        return Err(format!("unexpected answer: {}", line.trim()));
    }
    Ok(())
}

/// Connect, send one set, read one answer. Every wait is capped by [`ANSWER_CAP`]; an unknown
/// answer is a refusal, never a success.
pub fn client(socket: &Path, state: &str, r: &str) -> Result<(), String> {
    let (s, r) = check(state, r)?;
    let stream = UnixStream::connect(socket).map_err(|e| format!("connect {}: {e}", socket.display()))?;
    stream
        .set_read_timeout(Some(ANSWER_CAP))
        .map_err(|e| format!("timeout: {e}"))?;
    stream
        .set_write_timeout(Some(ANSWER_CAP))
        .map_err(|e| format!("timeout: {e}"))?;
    (&stream)
        .write_all(request_line(s, &r).as_bytes())
        .map_err(|e| format!("send: {e}"))?;
    let mut line = String::new();
    let n = BufReader::new((&stream).take(MAX_ANSWER))
        .read_line(&mut line)
        .map_err(|e| format!("no answer: {e}"))?;
    if n == 0 {
        return Err("the sidecar closed the connection without an answer".into());
    }
    parse_answer(&line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn only_working_idle_and_blocked_pass() {
        assert!(check("working", "A-253").is_ok());
        assert!(check("blocked", "quota").is_ok());
        assert_eq!(check("idle", "").unwrap().1, "");
        for bad in ["paused", "silent", "", "WORKING", "done"] {
            assert!(check(bad, "A-253").is_err(), "{bad}");
        }
    }

    #[test]
    fn a_bad_ref_is_refused_before_the_socket() {
        assert!(check("working", "").is_err());
        assert!(check("working", "has space").is_err());
        assert!(check("working", &"x".repeat(65)).is_err());
        assert!(check("working", &"x".repeat(64)).is_ok());
        assert!(check("idle", "A-253").is_err());
        // no socket exists: a refusal here proves nothing was sent
        let e = client(Path::new("/nonexistent/s.sock"), "working", "bad ref").unwrap_err();
        assert!(e.starts_with("ref:"), "{e}");
    }

    #[test]
    fn the_request_names_no_identity() {
        let l = request_line(Status::Blocked, "quota");
        let v: Value = serde_json::from_str(&l).unwrap();
        let a = v.pointer("/params/arguments").unwrap().as_object().unwrap();
        let mut k: Vec<_> = a.keys().cloned().collect();
        k.sort();
        assert_eq!(k, ["ref", "state"]);
    }

    #[test]
    fn an_error_or_unknown_answer_is_a_refusal() {
        assert!(parse_answer(r#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#).is_ok());
        assert!(
            parse_answer(r#"{"error":{"code":-32602,"message":"ref: bad"}}"#)
                .unwrap_err()
                .contains("ref")
        );
        assert!(parse_answer(r#"{"result":{"isError":true,"content":[{"text":"conflict"}]}}"#).is_err());
        assert!(parse_answer("{}").is_err());
        assert!(parse_answer("not json").is_err());
    }

    fn serve_once(reply: &'static str) -> (std::path::PathBuf, std::thread::JoinHandle<String>) {
        let dir = std::env::temp_dir().join(format!("a253-ss-{}-{}", std::process::id(), reply.len()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("s.sock");
        let l = UnixListener::bind(&p).unwrap();
        let h = std::thread::spawn(move || {
            let (c, _) = l.accept().unwrap();
            let mut got = String::new();
            BufReader::new(&c).read_line(&mut got).unwrap();
            (&c).write_all(reply.as_bytes()).unwrap();
            got
        });
        (p, h)
    }

    #[test]
    fn a_set_reaches_the_socket_and_an_ok_answer_passes() {
        let (p, h) = serve_once("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n");
        client(&p, "working", "A-253").unwrap();
        assert!(h.join().unwrap().contains("bus_status_set"));
    }

    #[test]
    fn a_refusal_from_the_sidecar_is_an_error() {
        let (p, h) =
            serve_once("{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"conflict\"}}\n");
        assert_eq!(client(&p, "blocked", "quota").unwrap_err(), "conflict");
        h.join().unwrap();
    }
}
