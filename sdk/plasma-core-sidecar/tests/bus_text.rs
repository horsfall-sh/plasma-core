// SPDX-License-Identifier: AGPL-3.0-only

//! The whole way, with one shared set of messages (`sdk/testdata/bus-text-cases.json`).
//!
//! Every case goes through every sender of the client library and the sidecar's MCP tools (there
//! is no CLI send), over an HTTP test bus, and is read back through every reader: `bus_pickup`,
//! `bus_inbox`, `bus_fetch`, the library's `inbox` and `plasma-core-sidecar decode --body`. What a
//! reader shows equals what was sent. For a case marked `changed`, every fence shows exactly the
//! case's `shown` text and says so (the `CHANGED` line, and the `changed` field with the case's
//! `report` counts), and the library's
//! `inbox`, which has no fence, gives the body as sent. A placeholder may stand only for a body
//! over the render cap. All failures are collected and reported once.

mod common;

use plasma_core_client::bus::HttpLink;
use plasma_core_client::journal::Journal;
use plasma_core_client::keys::Keys;
use plasma_core_client::registry_view::Pins;
use plasma_core_client::signer::{Error, SendOpts, SendReceipt, Signer, system_clock};
use plasma_core_client::summary::InboxFilter;
use plasma_core_client::{CHANGED, FENCE_CLOSE, FENCE_MAX_BODY, FENCE_OPEN};
use plasma_core_core::testkit::TestBus;
use plasma_core_proto::Kind;
use plasma_core_proto::message::{Message, parse_envelope};
use plasma_core_sidecar::Service;
use plasma_core_store::{PayloadStore, block_on};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};

type Sidecar = Service<HttpLink>;
/// A message id.
type Id = [u8; 48];
/// What a `changed` field counts, by kind.
type Report = BTreeMap<String, u64>;
/// What a reader showed: the body, whether it said the body was changed and, where it has a
/// `changed` field, what that counts. `None` when a placeholder named the loss, an error when it
/// showed nothing.
type Shown = Result<Option<(Vec<u8>, bool, Option<Report>)>, String>;

struct Case {
    name: String,
    body: Vec<u8>,
    /// The sender must refuse it.
    refused: bool,
    /// What every fence must show instead of the body, saying that it changed it.
    changed: Option<Vec<u8>>,
    /// What the `changed` field must count; empty for a body shown as sent.
    report: Report,
}

fn cases() -> Vec<Case> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/bus-text-cases.json");
    let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let part = |p: &Value| match p.as_str() {
        Some(literal) => literal.to_string(),
        None => {
            let unit = p["repeat"].as_str().unwrap();
            let bytes = p["bytes"].as_u64().unwrap() as usize;
            assert_eq!(bytes % unit.len(), 0, "a whole number of units");
            unit.repeat(bytes / unit.len())
        }
    };
    let joined = |p: &Value| {
        let parts = p.as_array().unwrap();
        parts.iter().map(part).collect::<String>().into_bytes()
    };
    let case = |c: &Value| {
        let body = if let Some(text) = c["content"].as_str() {
            text.as_bytes().to_vec()
        } else if let Some(raw) = c["hex"].as_str() {
            hex::decode(raw).unwrap()
        } else {
            joined(&c["gen"])
        };
        let shown = c["shown"].as_str().map(|text| text.as_bytes().to_vec());
        let shown = shown.or_else(|| c["shown"].is_array().then(|| joined(&c["shown"])));
        assert_eq!(shown.is_some(), c["expect"] == "changed", "{}: shown", c["name"]);
        let counts = c["report"].as_object().into_iter().flatten();
        let report: Report = counts.map(|(kind, n)| (kind.clone(), n.as_u64().unwrap())).collect();
        assert_eq!(!report.is_empty(), c["expect"] == "changed", "{}: report", c["name"]);
        Case {
            report,
            name: c["name"].as_str().unwrap().to_string(),
            body,
            refused: c["expect"] == "refused",
            changed: shown,
        }
    };
    file["cases"].as_array().unwrap().iter().map(case).collect()
}

// ---- the bus and the two agents on it -----------------------------------------------------

struct World {
    /// bob's enrolled home, for the CLI reader; alice's keys and journal live in it too.
    home: PathBuf,
    bus: Arc<Mutex<TestBus>>,
    alice: Sidecar,
    bob: Sidecar,
}

fn world(tag: &str) -> World {
    let (base, boot, _ops, bus) = common::serve_shared();
    let home = common::init_home(tag, &base, &boot);
    common::provision(&home.join("alice"), 1);
    let bootstrap: Id = hex::decode(boot).unwrap().try_into().unwrap();
    let side = |name: &str, keys: &str, journal: &str| {
        let pins = Pins {
            bus_id: common::BUS_ID.into(),
            bootstrap,
            checkpoint_key: None,
            witness_keys: vec![],
        };
        let keys = Keys::load(&home.join(keys)).unwrap();
        let journal = Journal::open(&home.join(journal)).unwrap();
        Service::new(Signer::new(HttpLink::new(&base), keys, name, pins, journal).unwrap())
    };
    let alice = side("alice", "alice/keys", "alice.sqlite");
    let bob = side("bob", "keys", "journal.sqlite");
    World { home, bus, alice, bob }
}

/// One JSON-RPC line through the sidecar's own stdio loop, and the answer.
fn rpc(svc: &mut Sidecar, mut line: Vec<u8>) -> Value {
    line.push(b'\n');
    let mut out = Vec::new();
    plasma_core_sidecar::serve(svc, line.as_slice(), &mut out).unwrap();
    serde_json::from_slice(&out).unwrap()
}

/// A tool call: its result, or how it was refused.
fn tool(svc: &mut Sidecar, name: &str, args: Value) -> Result<Value, String> {
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": name, "arguments": args}});
    let resp = rpc(svc, req.to_string().into_bytes());
    if let Some(e) = resp.get("error") {
        return Err(format!("refused: {}", e["message"]));
    }
    let result = &resp["result"];
    if result["isError"] == true {
        return Err(format!("refused: {}", result["structuredContent"]["error"]));
    }
    Ok(result.clone())
}

// ---- senders -------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Sender {
    LibSend,
    LibReply,
    McpSend,
    McpReply,
}

const SENDERS: [(Sender, &str); 4] = [
    (Sender::LibSend, "lib-send"),
    (Sender::LibReply, "lib-reply"),
    (Sender::McpSend, "mcp-send"),
    (Sender::McpReply, "mcp-reply"),
];
const READERS: [&str; 5] = ["pickup", "inbox", "fetch", "lib-inbox", "cli-decode"];

/// bob asks alice something, so there is a message to reply to.
fn ask(w: &mut World) -> Id {
    let opts = SendOpts {
        deadline: Some(system_clock() + 3600),
        ..Default::default()
    };
    let req = w.bob.signer.send("alice", Kind::Request, b"please answer", opts);
    let id = req.expect("the request is sent").msg_id;
    let got = w.alice.signer.pickup(8, 0).expect("alice picks up");
    assert!(
        got.items.iter().any(|i| i.msg_id[..] == id[..]),
        "alice holds the request"
    );
    id
}

fn acked(sent: Result<SendReceipt, Error>) -> Result<Id, String> {
    let r = sent.map_err(|e| format!("refused: {e}"))?;
    if r.state != "acked_by_bus" {
        return Err(format!("send state {}", r.state));
    }
    Ok(r.msg_id)
}

/// Text goes in `body`; bytes that are not UTF-8 cannot, and go in `body_hex` as text/plain.
fn mcp_send(svc: &mut Sidecar, name: &str, mut args: Value, body: &[u8]) -> Result<Id, String> {
    match std::str::from_utf8(body) {
        Ok(text) => args["body"] = json!(text),
        Err(_) => {
            args["body_hex"] = json!(hex::encode(body));
            args["content_type"] = json!("text/plain");
        }
    }
    let result = tool(svc, name, args)?;
    let receipt = &result["structuredContent"];
    if receipt["state"] != "acked_by_bus" {
        return Err(format!("send state {}", receipt["state"]));
    }
    let id = hex::decode(receipt["msg_id"].as_str().ok_or("no msg_id")?).unwrap();
    Ok(id.try_into().unwrap())
}

fn send(how: Sender, w: &mut World, body: &[u8]) -> Result<Id, String> {
    let plain = || SendOpts {
        bct: Some("text/plain".into()),
        ..Default::default()
    };
    match how {
        Sender::LibSend => acked(w.alice.signer.send("bob", Kind::Fyi, body, plain())),
        Sender::LibReply => {
            let to = ask(w);
            acked(w.alice.signer.reply(to, body, plain()))
        }
        Sender::McpSend => mcp_send(&mut w.alice, "bus_send", json!({"to": "bob", "kind": "fyi"}), body),
        Sender::McpReply => {
            let to = hex::encode(ask(w));
            mcp_send(&mut w.alice, "bus_reply", json!({"to_msg": to}), body)
        }
    }
}

/// Bytes typed straight into a JSON string argument, past any encoder: the line must be refused.
fn splice_refused(svc: &mut Sidecar, name: &str, raw: &[u8]) -> bool {
    let mut line = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{name}","arguments":{{"to":"bob","kind":"fyi","body":""#
    )
    .into_bytes();
    line.extend_from_slice(raw);
    line.extend_from_slice(br#""}}}"#);
    // a parse error, and no other refusal
    rpc(svc, line)["error"]["code"] == -32700
}

// ---- readers -------------------------------------------------------------------------------

/// The body inside one fence: after the marker line and the sidecar's own lines, before the
/// closing marker. Nothing is trimmed: a lost newline is a loss.
fn inside(fenced: &str) -> Option<&str> {
    let (_, mut rest) = fenced.split_once('\n')?;
    while rest.starts_with("[plasma-mcp] ") {
        rest = rest.split_once('\n')?.1;
    }
    rest.strip_suffix(FENCE_CLOSE)?.strip_suffix('\n')
}

/// What a rendered fence shows of a `len`-byte body.
fn shown(fenced: &str, len: usize) -> Shown {
    if fenced.matches(FENCE_OPEN).count() != 1 || fenced.matches(FENCE_CLOSE).count() != 1 {
        return Err("the output does not hold exactly one fence".into());
    }
    let body = inside(fenced).ok_or("the output is not a well-formed fence")?;
    // the renderer's placeholders: too large, a byte count, withheld
    let named = body.ends_with('>')
        && (body.starts_with(&format!("<{len} bytes"))
            || (body.starts_with('<') && body.contains(" bytes withheld: ")));
    let said = fenced
        .lines()
        .skip(1)
        .take_while(|l| l.starts_with("[plasma-mcp] "))
        .any(|l| l.starts_with(CHANGED));
    Ok((!named).then(|| (body.as_bytes().to_vec(), said, None)))
}

/// The item of message `id` in a `bus_inbox` or `bus_pickup` answer.
fn listed<'a>(answer: &'a Value, id: &str) -> Option<&'a Value> {
    let items = answer["structuredContent"]["items"].as_array()?;
    items.iter().find(|i| i["msg_id"] == id)
}

/// The `changed` field is there exactly when the fence says so; its counts go along.
fn agreed(seen: Shown, structured: &Value) -> Shown {
    let Some((body, said, _)) = seen? else {
        return Ok(None);
    };
    if said != structured["changed"].is_object() {
        return Err("the CHANGED line and the changed field disagree".into());
    }
    let mut report = Report::new();
    for (kind, n) in structured["changed"].as_object().into_iter().flatten() {
        report.insert(kind.clone(), n.as_u64().ok_or("a count that is no number")?);
    }
    Ok(Some((body, said, Some(report))))
}

fn in_listing(answer: &Value, id: &str, len: usize) -> Shown {
    let item = listed(answer, id).ok_or("the message is not listed")?;
    let fenced = item["fenced"].as_str().ok_or("an item with no fence")?;
    let mut texts = answer["content"].as_array().into_iter().flatten();
    if !texts.any(|c| c["text"] == fenced) {
        return Err("the content[] text differs from structuredContent".into());
    }
    agreed(shown(fenced, len), item)
}

fn pickup(bob: &mut Sidecar, id: &str, len: usize) -> Shown {
    let mut answer = tool(bob, "bus_pickup", json!({"max": 8}))?;
    for _ in 0..2 {
        if listed(&answer, id).is_none() {
            answer = tool(bob, "bus_pickup", json!({"max": 8}))?;
        }
    }
    in_listing(&answer, id, len)
}

/// Every window of `bus_fetch`, joined.
fn fetch(bob: &mut Sidecar, id: &str, len: usize) -> Shown {
    let (mut offset, mut all, mut said, mut report) = (0, Vec::new(), false, Report::new());
    loop {
        let result = match tool(bob, "bus_fetch", json!({"msg_id": id, "offset": offset})) {
            // an empty body has no window, and the refusal says so
            Err(e) if len == 0 && e.contains("offset_past_end") => return Ok(Some((all, said, Some(report)))),
            other => other?,
        };
        let chunk = &result["structuredContent"];
        if chunk["total"] != len {
            return Err(format!("total {} for a body of {len} bytes", chunk["total"]));
        }
        let seen = shown(chunk["fenced"].as_str().ok_or("no fenced chunk")?, len);
        match agreed(seen, chunk)? {
            Some((part, window_said, window)) => {
                all.extend(part);
                said |= window_said;
                for (kind, n) in window.into_iter().flatten() {
                    *report.entry(kind).or_default() += n;
                }
            }
            None => return Ok(None),
        }
        match chunk["next_offset"].as_u64() {
            None => return Ok(Some((all, said, Some(report)))),
            Some(next) if next > offset => offset = next,
            Some(next) => return Err(format!("next_offset {next} does not advance")),
        }
    }
}

fn lib_inbox(bob: &mut Sidecar, id: &Id) -> Shown {
    let items = bob.signer.inbox(InboxFilter::unbounded()).map_err(|e| e.to_string())?;
    let item = items.iter().find(|i| i.msg_id[..] == id[..]);
    let item = item.ok_or("the message is not listed")?;
    Ok(Some((item.body.as_data().bytes.clone(), false, None)))
}

/// `decode --body` on the message as delivered: bob's journalled envelope and the bus's payload.
fn cli_decode(w: &World, id: &Id, len: usize) -> Shown {
    let open = ["new", "read", "in_flight", "deferred"];
    let rows = w.bob.signer.journal().inbox_rows(&open, None);
    let rows = rows.map_err(|e| format!("journal: {e:?}"))?;
    let row = rows.iter().find(|r| r.msg_id == *id).ok_or("not in the journal")?;
    let bh = parse_envelope(&row.envelope).unwrap().header.bh;
    let body = block_on(w.bus.lock().unwrap().payloads.get(&bh)).unwrap();
    let message = Message {
        envelope: row.envelope.clone(),
        body,
    };
    let file = w.home.join("envelope.cbor");
    std::fs::write(&file, message.encode().unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_plasma-core-sidecar"))
        .arg("decode")
        .arg(file)
        .args(["--body", "--home"])
        .arg(&w.home)
        .output()
        .unwrap();
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        return Err(format!("decode failed: {}", why.trim()));
    }
    let text = String::from_utf8(out.stdout).map_err(|_| "stdout is not UTF-8")?;
    let at = text.find(FENCE_OPEN).ok_or("no fence in the output")?;
    shown(text[at..].strip_suffix('\n').ok_or("no final newline")?, len)
}

// ---- the report ----------------------------------------------------------------------------

/// How `got` differs from `sent`, in code points.
fn change(sent: &[u8], got: &[u8]) -> String {
    let mut count: BTreeMap<char, i64> = BTreeMap::new();
    for c in String::from_utf8_lossy(sent).chars() {
        *count.entry(c).or_default() -= 1;
    }
    for c in String::from_utf8_lossy(got).chars() {
        *count.entry(c).or_default() += 1;
    }
    let mut what = Vec::new();
    if std::str::from_utf8(sent).is_err() {
        what.push("broken bytes replaced without notice".to_string());
    }
    for (sign, verb) in [(-1, "removed"), (1, "added")] {
        let points: Vec<String> = count
            .iter()
            .filter(|(_, n)| n.signum() == sign)
            .map(|(c, n)| format!("U+{:04X}x{}", u32::from(*c), n.abs()))
            .collect();
        if !points.is_empty() {
            let more = if points.len() > 8 { " ..." } else { "" };
            what.push(format!("{verb} {}{more}", points[..points.len().min(8)].join(" ")));
        }
    }
    if what.is_empty() {
        what.push("the same characters in another order".to_string());
    }
    what.join("; ")
}

#[test]
fn every_case_arrives_whole_or_the_loss_is_named() {
    let cases = cases();
    // (case, what went wrong) -> the sender>reader pairs it happened to
    let mut failures: BTreeMap<(usize, String), Vec<String>> = BTreeMap::new();
    for (n, case) in cases.iter().enumerate() {
        let mut w = world(&format!("bus-text-{n}"));
        let mut fail = |what: String, pair: String| failures.entry((n, what)).or_default().push(pair);
        let len = case.body.len();
        if std::str::from_utf8(&case.body).is_err() {
            for name in ["bus_send", "bus_reply"] {
                if !splice_refused(&mut w.alice, name, &case.body) {
                    fail("raw broken bytes in JSON were not refused".into(), name.into());
                }
            }
            let got = w.bob.signer.pickup(8, 0).expect("bob picks up");
            if !got.items.is_empty() {
                fail("a refused line still delivered a message".into(), "mcp".into());
            }
        }
        for (how, sender) in SENDERS {
            let id = match (send(how, &mut w, &case.body), case.refused) {
                (Err(e), true) if e.contains("body_too_large") => continue,
                (Err(e), true) => {
                    fail(format!("refused, but not for its size: {e}"), sender.into());
                    continue;
                }
                (Ok(_), true) => {
                    fail("accepted a body over the cap".into(), sender.into());
                    continue;
                }
                (Err(e), false) => {
                    fail(e, sender.into());
                    continue;
                }
                (Ok(id), false) => id,
            };
            let hex_id = hex::encode(id);
            // in the order of READERS; pickup first, it is what puts the message in the journal
            let got = [
                pickup(&mut w.bob, &hex_id, len),
                tool(&mut w.bob, "bus_inbox", json!({})).and_then(|a| in_listing(&a, &hex_id, len)),
                fetch(&mut w.bob, &hex_id, len),
                lib_inbox(&mut w.bob, &id),
                cli_decode(&w, &id, len),
            ];
            for (reader, got) in READERS.iter().zip(got) {
                // the library's inbox has no fence: it changes nothing and says nothing
                let fenced = case.changed.as_ref().filter(|_| *reader != "lib-inbox");
                let (want, told) = match fenced {
                    Some(text) => (text, true),
                    None => (&case.body, false),
                };
                let what = match got {
                    Ok(None) if len > FENCE_MAX_BODY => continue,
                    Ok(None) => "a placeholder for a body under the render cap".into(),
                    Ok(Some((body, said, report)))
                        if body == *want && said == told && report.as_ref().is_none_or(|r| *r == case.report) =>
                    {
                        continue;
                    }
                    Ok(Some((body, said, report))) => {
                        let told_so = if said { "said" } else { "not said" };
                        if body != *want {
                            format!("{} from the expected text ({told_so})", change(want, &body))
                        } else if said != told {
                            format!("the right text, CHANGED wrongly {told_so}")
                        } else {
                            format!("the right text, counted {report:?}, not {:?}", case.report)
                        }
                    }
                    Err(e) => e,
                };
                fail(what, format!("{sender}>{reader}"));
            }
        }
        // a lone surrogate is not text either; checked once, after the reads
        if n == 0 && !splice_refused(&mut w.alice, "bus_send", br"\ud800") {
            fail("a lone surrogate escape was not refused".into(), "mcp-send".into());
        }
        let home = w.home.clone();
        drop(w);
        let _ = std::fs::remove_dir_all(home);
    }
    let all = SENDERS.len() * READERS.len();
    let lines: Vec<String> = failures
        .iter()
        .map(|((n, what), pairs)| {
            let who = if pairs.len() == all {
                "every sender and reader".to_string()
            } else {
                pairs.join(", ")
            };
            format!("{}: {what} [{who}]", cases[*n].name)
        })
        .collect();
    assert!(
        lines.is_empty(),
        "{} failures over {} cases:\n{}",
        lines.len(),
        cases.len(),
        lines.join("\n")
    );
}
