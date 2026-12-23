// SPDX-License-Identifier: AGPL-3.0-only

//! The tool table: one tool per client-api §2 call, `bus_*` names (client-api §1), JSON in and
//! JSON out.
//!
//! This is the thin translation layer §1 asks for and nothing more: it parses arguments,
//! calls the signer, and renders the answer. Every tool that can return a held message
//! returns [`ItemOut`]s, which is the whole of the "fence on every path" guarantee — see
//! [`crate::render`].

use crate::render::{self, ItemOut, NOTHING_HELD};
use crate::rpc::{INTERNAL_ERROR, RpcError};
use plasma_core_client::bus::BusLink;
use plasma_core_client::signer::{Pickup, SendOpts, Signer};
use plasma_core_client::summary::{InboxFilter, STALE_UNACKED_MIN};
use plasma_core_client::{ItemState, Kind};
use plasma_core_proto::header::{MAX_REF_ENTRIES, MAX_REF_KEY, MAX_REF_VALUE};
use plasma_core_proto::request::{MAX_PICKUP, MAX_WAIT_MS};
use serde_json::{Value, json};

/// What a tool produced: content blocks for the model, structured JSON for a program.
pub struct Output {
    pub content: Vec<Value>,
    pub structured: Value,
}

impl Output {
    fn data(v: Value) -> Output {
        Output {
            content: vec![json!({"type": "text", "text": v.to_string()})],
            structured: v,
        }
    }
    /// Items: the content half is one fence per item, and the structured half is each item's
    /// metadata plus the **same fenced text** (`fenced`), never a raw body.
    ///
    /// Both halves must carry the message. An MCP client that understands
    /// `structuredContent` may show the model only that and drop `content`; Claude Code does.
    /// When this half held metadata alone, every agent on such a client saw who had written
    /// to it and never what was written. `ItemOut` has no field for an unfenced body, so
    /// serialising it whole keeps the fence guarantee of [`crate::render`].
    fn items(outs: Vec<ItemOut>, extra: Value) -> Output {
        let mut content: Vec<Value> = outs.iter().map(render::text_block).collect();
        if content.is_empty() {
            content.push(json!({"type": "text", "text": NOTHING_HELD}));
        }
        let mut structured = json!({"items": outs});
        if let (Value::Object(s), Value::Object(e)) = (&mut structured, extra) {
            s.extend(e);
        }
        Output { content, structured }
    }
}

/// One tool's advertised shape. `schema` is the MCP `inputSchema`.
pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub schema: fn() -> Value,
}

fn s_whoami() -> Value {
    json!({"type": "object", "properties": {}, "additionalProperties": false})
}
fn s_summary() -> Value {
    json!({"type": "object", "properties": {}, "additionalProperties": false})
}
fn s_inbox() -> Value {
    json!({
        "type": "object",
        "properties": {
            "states": {"type": "array", "items": {"enum": ItemState::ALL.map(ItemState::as_str)},
                        "description": "default: everything open"},
            "max": {"type": "integer", "minimum": 1, "maximum": 255, "default": 8}
        },
        "additionalProperties": false
    })
}
fn s_pickup() -> Value {
    // The bounds are the protocol's (§7.1), not this layer's: a larger value is refused.
    json!({
        "type": "object",
        "properties": {
            "max": {"type": "integer", "minimum": 1, "maximum": MAX_PICKUP, "default": 8},
            "wait_ms": {"type": "integer", "minimum": 0, "maximum": MAX_WAIT_MS, "default": 0}
        },
        "additionalProperties": false
    })
}

/// One `bus_pickup` page, never empty while it says `more`.
///
/// The bus counts a lapsed lease on a message the journal already holds as deliverable, and the
/// signer drops that redelivery before the agent sees it. Such a page is empty with
/// `more: true`, and an agent that loops on `more` spins on it. So an empty page with `more` is
/// retried once (the redelivery is leased again by then, so the next message comes through). If
/// that is empty too, the page says `more: false` and the second value is true, reported as
/// `reason: "bus_pending"`: there is work on the bus, but nothing to show yet.
fn pickup_page<L: BusLink>(sg: &mut Signer<L>, max: u8, wait_ms: u32) -> Result<(Pickup, bool), RpcError> {
    let shown = |p: &Pickup| !(p.items.is_empty() && p.forks.is_empty() && p.gaps.is_empty());
    let first = sg.pickup(max, wait_ms).map_err(signer_err)?;
    if shown(&first) || !first.more {
        return Ok((first, false));
    }
    let mut second = sg.pickup(max, 0).map_err(signer_err)?;
    if shown(&second) {
        return Ok((second, false));
    }
    second.more = false;
    Ok((second, true))
}

/// The line `bus_pickup` and `bus_inbox` lead with when the agent holds unacknowledged work.
///
/// An empty page while items are held is held-back work, not an empty bus, and an agent that
/// reads "nothing held" there waits forever. So it is said in words, with the count and the
/// limit. Built from two numbers only: nothing derived from a message can reach it.
fn unacked_warning(held: u32, page_empty: bool) -> Option<String> {
    let stale = held >= STALE_UNACKED_MIN;
    if held == 0 || !(stale || page_empty) {
        return None;
    }
    let mut w = format!("WARNING: {held} items held unacked (stale-unacked limit {STALE_UNACKED_MIN}).");
    if page_empty {
        w.push_str(" This page is empty because held work is not redelivered: act or reply first, then bus_done; list it with states all.");
    }
    if stale {
        w.push_str(&format!(" STALE-UNACKED: {STALE_UNACKED_MIN} or more items are held; new deliveries may be starved until you clear the backlog."));
    }
    Some(w)
}

/// An empty page is only "held work not redelivered" when the filter could have shown held work: a read of
/// done or dead alone is empty for its own reasons.
fn filter_could_show_held(states: Option<&[ItemState]>) -> bool {
    states.is_none_or(|s| {
        s.iter()
            .any(|x| matches!(x, ItemState::New | ItemState::Read | ItemState::InFlight))
    })
}

/// Add the warning, when there is one, to both halves of an output.
fn warn_unacked<L: BusLink>(sg: &Signer<L>, out: &mut Output, page_empty: bool) {
    // A summary failure must not fail the tool: the warning is advice on top of the result.
    let Ok(held) = sg.summary().map(|s| s.held_unacked) else {
        return;
    };
    if let Some(w) = unacked_warning(held, page_empty) {
        if page_empty {
            out.content.clear();
        }
        out.content.insert(0, json!({"type": "text", "text": w}));
        if let Value::Object(o) = &mut out.structured {
            o.insert("warning".into(), json!(w));
            o.insert("held_unacked".into(), json!(held));
        }
    }
}

/// `bus_pickup`'s arguments, clamped to the protocol's bounds as `bus_inbox` clamps to its own.
fn pickup_args(m: &serde_json::Map<String, Value>) -> Result<(u8, u32), RpcError> {
    let max = opt_u64(m, "max")?.unwrap_or(8).clamp(1, MAX_PICKUP) as u8;
    let wait = opt_u64(m, "wait_ms")?.unwrap_or(0).min(MAX_WAIT_MS) as u32;
    Ok((max, wait))
}
/// Every protocol `kind` (§5.1 field 10), in order. `agent_sends` is an exhaustive match, so
/// a new variant does not build until it is judged there. Its place here is checked only by the
/// test against `kind_index` (also exhaustive, test-only); a variant missing here is not offered
/// by the schema, and `send_kind` still judges it through `agent_sends`, so it fails closed.
const KINDS: [Kind; 7] = [
    Kind::Request,
    Kind::Reply,
    Kind::Fyi,
    Kind::Urgent,
    Kind::Handoff,
    Kind::Notice,
    Kind::Receipt,
];
#[cfg(test)]
fn kind_index(k: Kind) -> usize {
    match k {
        Kind::Request => 0,
        Kind::Reply => 1,
        Kind::Fyi => 2,
        Kind::Urgent => 3,
        Kind::Handoff => 4,
        Kind::Notice => 5,
        Kind::Receipt => 6,
    }
}
/// The kinds an agent may put on `bus_send` (Q8-09). A `receipt` is a `ctl` envelope with an
/// empty body that only the recipient's signer sends (protocol §5.1, §8.8; ask for one with
/// `receipt: true`), and a `notice` is a `ctl` control kind (§5.1 `typ`); `send` seals a `msg`.
fn agent_sends(k: Kind) -> bool {
    match k {
        Kind::Request | Kind::Reply | Kind::Fyi | Kind::Urgent | Kind::Handoff => true,
        Kind::Notice | Kind::Receipt => false,
    }
}
/// `bus_send`'s `kind`: a protocol kind that an agent may send, else a params error naming it.
fn send_kind(m: &serde_json::Map<String, Value>) -> Result<Kind, RpcError> {
    let s = req_str(m, "kind")?;
    match Kind::parse(s) {
        Some(k) if agent_sends(k) => Ok(k),
        Some(_) => Err(RpcError::params(format!(
            "kind {s} is not sent by an agent: a receipt comes from the recipient's signer \
             (ask with receipt: true), a notice is a control kind"
        ))),
        None => Err(RpcError::params("unknown kind")),
    }
}
fn s_send() -> Value {
    let kinds: Vec<&str> = KINDS
        .iter()
        .copied()
        .filter(|k| agent_sends(*k))
        .map(Kind::as_str)
        .collect();
    json!({
        "type": "object",
        "properties": {
            "to": {"type": "string"},
            "kind": {"enum": kinds},
            "body": {"type": "string", "description": "UTF-8 text; use body_hex for bytes. Exactly one of body or body_hex is required"},
            "body_hex": {"type": "string", "pattern": "^([0-9a-f]{2})*$"},
            "content_type": {"type": "string", "description": "default text/plain for body, application/cbor for body_hex"},
            "txn": {"type": "string", "description": "32 hex characters (16 bytes); omit to open one. Only a transaction this peer is a party to: one transaction per peer, never the same one fanned out to several (refused txn_not_party)"},
            "reply_to": {"type": "string", "description": "the full 64-hex msg_id being answered; required for kind=reply"},
            "class": {"type": "string"},
            "deadline": {"type": "integer", "description": "absolute unix seconds; request only"},
            "ask": {"type": "string", "maxLength": MAX_REF_VALUE, "description": "the ask this message works on, e.g. A-135; a request or handoff needs one"},
            "reply": {"type": "string", "maxLength": MAX_REF_VALUE, "description": "who takes the answer to a request or handoff; default: me"},
            "due": {"type": "integer", "description": "absolute unix seconds; the deadline of a handoff"},
            "ref": {
                "type": "object",
                "description": "signed reference pairs, e.g. type, review, sha; own/until/re are reserved for ownership moves; a key or value that is unprintable, secret-shaped or ticker/account-shaped (including any run of 9 or more digits) is refused",
                "maxProperties": MAX_REF_ENTRIES,
                "additionalProperties": {"type": "string", "maxLength": MAX_REF_VALUE}
            },
            "receipt": {"type": "boolean", "default": false}
        },
        "required": ["to", "kind"],
        "additionalProperties": false
    })
}
fn s_reply() -> Value {
    json!({
        "type": "object",
        "properties": {
            "to_msg": {"type": "string", "description": "hex msg_id being answered"},
            "body": {"type": "string", "description": "exactly one of body or body_hex is required"},
            "body_hex": {"type": "string", "pattern": "^([0-9a-f]{2})*$"},
            "content_type": {"type": "string"},
            "ref": {
                "type": "object",
                "description": "signed reference pairs, e.g. task; the parent's task ref is copied when you give none; own/until/re are reserved for ownership moves; a key or value that is unprintable, secret-shaped or ticker/account-shaped (including any run of 9 or more digits) is refused",
                "maxProperties": MAX_REF_ENTRIES,
                "additionalProperties": {"type": "string", "maxLength": MAX_REF_VALUE}
            },
            "receipt": {"type": "boolean", "default": false}
        },
        "required": ["to_msg"],
        "additionalProperties": false
    })
}
fn s_msg_id() -> Value {
    json!({
        "type": "object",
        "properties": {"msg_id": {"type": "string", "description": "hex"}},
        "required": ["msg_id"],
        "additionalProperties": false
    })
}
fn s_defer() -> Value {
    json!({
        "type": "object",
        "properties": {
            "msg_id": {"type": "string"},
            "reason": {"type": "string"},
            "until": {
                "type": "integer",
                "description": "optional absolute unix seconds (bus time): park it until then. A parked item is counted apart and never blocks a stop or wakes the pane"
            }
        },
        "required": ["msg_id", "reason"],
        "additionalProperties": false
    })
}
fn s_txn_open() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": {"type": "string"},
            "parties": {"type": "array", "items": {"type": "string"}}
        },
        "additionalProperties": false
    })
}
fn s_flush() -> Value {
    json!({"type": "object", "properties": {}, "additionalProperties": false})
}
fn s_status_set() -> Value {
    json!({
        "type": "object",
        "properties": {
            "state": {"enum": ["working", "idle", "blocked"]},
            "ref": {"type": "string", "description": "task id, up to 64 characters of A-Z a-z 0-9 . _ : -; leave out for idle"}
        },
        "required": ["state"],
        "additionalProperties": false
    })
}
fn s_status_summary() -> Value {
    json!({"type": "object", "properties": {}, "additionalProperties": false})
}

fn s_sent_status() -> Value {
    json!({
        "type": "object",
        "properties": {"to": {"type": "string", "description": "the one recipient whose rows you want"}},
        "required": ["to"],
        "additionalProperties": false
    })
}

fn s_audit_get() -> Value {
    json!({
        "type": "object",
        "properties": {
            "msg_id": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "the 64-hex msg_id to read"},
            "reason": {"type": "string", "description": "why this is read; kept on the ledger. Required, not blank"}
        },
        "required": ["msg_id", "reason"],
        "additionalProperties": false
    })
}
fn s_audit_window() -> Value {
    json!({
        "type": "object",
        "properties": {
            "since": {"type": "integer", "minimum": 0, "description": "window start, unix seconds"},
            "until": {"type": "integer", "minimum": 0, "description": "window end, unix seconds (not before since)"},
            "max": {"type": "integer", "minimum": 1, "maximum": 500, "description": "most rows to return (the bus caps at 500)"},
            "reason": {"type": "string", "description": "why this is read; kept on the ledger. Required, not blank"}
        },
        "required": ["since", "until", "max", "reason"],
        "additionalProperties": false
    })
}
fn s_audit_key_get() -> Value {
    json!({
        "type": "object",
        "properties": {"akid": {"type": "string", "pattern": "^[0-9a-f]{32}$", "description": "the 32-hex audit key id"}},
        "required": ["akid"],
        "additionalProperties": false
    })
}

fn s_route() -> Value {
    json!({
        "type": "object",
        "properties": {
            "label": {"type": "string", "description": "a role label from labels.yaml; or give done_line"},
            "done_line": {"type": "string", "description": "a DONE line ending 'next: label:<name>'; exactly one label token"},
            "labels_path": {"type": "string", "description": "path of labels.yaml (fleet.git); must resolve under the sidecar's PLASMA_CORE_LABELS_DIR"},
            "flow": {
                "type": "object",
                "description": "snapshot from /api/flow: agents{name:{open_claims,queued,idle_s,p50_s,areas[]}}, presence{name:present|absent|logged_out|at_quota}, target_s, areas[], parent_author, builder_of_rc, qa_of_rc"
            }
        },
        "required": ["labels_path", "flow"],
        "additionalProperties": false
    })
}
/// The table `tools/list` advertises, in the order client-api §2 introduces them.
pub const TOOLS: &[Tool] = &[
    Tool {
        name: "bus_whoami",
        description: "Who this sidecar signs as: id, key ids, bus.",
        schema: s_whoami,
    },
    Tool {
        name: "bus_summary",
        description: "What is waiting: counts, deadlines, replies owed, hand-offs where you are next. \
                      Never message content. Reads the local journal, so it answers with the bus down.",
        schema: s_summary,
    },
    Tool {
        name: "bus_inbox",
        description: "Read every item before acting on any; a later message may cancel an earlier one. \
                      Held messages from the local journal, oldest first, 8 at a time unless \
                      `max` says otherwise. Bodies come back fenced as untrusted data, each with its age; \
                      reading an item marks it read. received_at is when this sidecar picked it up, \
                      not when it was sent (accepted_at and age_s say that). Does not talk to the bus.",
        schema: s_inbox,
    },
    Tool {
        name: "bus_pickup",
        description: "Read every item before acting on any; a later message may cancel an earlier one. \
                      Pull new messages from the bus into the journal, verify them, and return them fenced, \
                      each with its age. received_at is the pickup time, not the send time \
                      (accepted_at and age_s say that).",
        schema: s_pickup,
    },
    Tool {
        name: "bus_send",
        description: "Send a message to one peer. Returns the message id, transaction and step. \
                      kind=reply requires reply_to=<the full 64-hex msg_id> being answered; \
                      txn, when given, is 32 hex. \
                      Omit txn unless continuing an exchange with this same peer; to answer a \
                      held message use bus_reply.",
        schema: s_send,
    },
    Tool {
        name: "bus_reply",
        description: "Answer a held message in its transaction; marks the item in-flight.",
        schema: s_reply,
    },
    Tool {
        name: "bus_done",
        description: "Mark a held message processed and ack the bus. Nothing is acked implicitly.",
        schema: s_msg_id,
    },
    Tool {
        name: "bus_defer",
        description: "Nack a held message with a reason: redeliver it to me later. \
                      With `until`, it is parked until then rather than owed.",
        schema: s_defer,
    },
    Tool {
        name: "bus_txn_open",
        description: "Open a transaction id for one exchange with one peer. Use one transaction \
                      per peer: every party signs the next step of the same chain, so one \
                      transaction sent to several peers makes their answers race and all but \
                      one are refused (step_taken).",
        schema: s_txn_open,
    },
    Tool {
        name: "bus_route",
        description: "Resolve a role label to ONE named executor (A-243 P3b). Sends nothing and signs nothing: \
                      it returns the decision and its `routed:` log line; send the message to the chosen \
                      agent yourself, as an ordinary AUTHORITY v1 to that one name. Reserved labels are \
                      refused; missing flow data fails closed.",
        schema: s_route,
    },
    Tool {
        name: "bus_flush",
        description: "Resend anything queued while the bus was unreachable. Returns how many went out.",
        schema: s_flush,
    },
    Tool {
        name: "bus_status_set",
        description: "Set your own status row: working, idle or blocked, with a task id (none for idle). \
                      Not a message: it is never delivered or ledgered and wakes no one.",
        schema: s_status_set,
    },
    Tool {
        name: "bus_status_summary",
        description: "Counts of active, idle, blocked and silent agents, and one line per agent with its \
                      state, task id and age. Not a message; wakes no one.",
        schema: s_status_summary,
    },
    Tool {
        name: "bus_sent_status",
        description: "What became of the messages you sent to one peer, newest first: id, state (waiting, \
                      picked_up, answered, done, expired) and unix time. No content. picked_up means the \
                      peer's client took delivery, not that anyone read it. Wakes no one.",
        schema: s_sent_status,
    },
    Tool {
        name: "bus_audit_get",
        description: "Read one message through the inbox audit (6.4). Only an identity the bus lists in \
                      audit_readers may; anyone else gets acl_denied and no bytes. The read is ledgered \
                      with your reason before any byte returns. Changes no queue state. Returns the signed \
                      envelope and the body as hex (an audited body is still sealed).",
        schema: s_audit_get,
    },
    Tool {
        name: "bus_audit_window",
        description: "List the messages sent in a time window (7.1), metadata only: id, from, to, kind, re, \
                      ts, size, oldest first, never a body. Only an audit_readers identity may; anyone else \
                      gets acl_denied and no rows. The read is ledgered with your reason before any row \
                      returns. Capped at 500 rows; truncated says more matched.",
        schema: s_audit_window,
    },
    Tool {
        name: "bus_audit_key_get",
        description: "Read the wrapped audit key for an akid (audit_readers only; acl_denied otherwise, \
                      shredded once destroyed). Returns it as hex.",
        schema: s_audit_key_get,
    },
];

pub fn list() -> Value {
    Value::Array(
        TOOLS
            .iter()
            .map(|t| json!({"name": t.name, "description": t.description, "inputSchema": (t.schema)()}))
            .collect(),
    )
}

// ---- argument parsing: strict, and a bad argument is never a signer call ----

fn obj(args: &Value) -> Result<&serde_json::Map<String, Value>, RpcError> {
    match args {
        Value::Object(m) => Ok(m),
        Value::Null => Err(RpcError::params("arguments must be an object")),
        _ => Err(RpcError::params("arguments must be an object")),
    }
}

/// The arguments of a call to `name`: an object whose every key that tool's advertised schema
/// names. Every schema says `additionalProperties: false`, and this is where that becomes true
/// (Q5 MUST 3): a misspelt key (`text` for `body`) is refused, never dropped while the call
/// goes ahead without it. The keys come from the same schema `tools/list` serves, so what is
/// advertised and what is enforced cannot drift apart. An unknown tool is left to `call`.
fn args_of<'a>(name: &str, args: &'a Value) -> Result<&'a serde_json::Map<String, Value>, RpcError> {
    let m = obj(args)?;
    if let Some(t) = TOOLS.iter().find(|t| t.name == name) {
        let schema = (t.schema)();
        let known = schema["properties"].as_object();
        if let Some(k) = m.keys().find(|k| !known.is_some_and(|p| p.contains_key(*k))) {
            let k: String = k.chars().take(64).collect();
            return Err(RpcError::params(format!("unknown argument {k:?} for {name}")));
        }
    }
    Ok(m)
}

fn opt_str<'a>(m: &'a serde_json::Map<String, Value>, k: &str) -> Result<Option<&'a str>, RpcError> {
    match m.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(RpcError::params(format!("{k} must be a string"))),
    }
}

fn req_str<'a>(m: &'a serde_json::Map<String, Value>, k: &str) -> Result<&'a str, RpcError> {
    opt_str(m, k)?.ok_or_else(|| RpcError::params(format!("{k} is required")))
}

fn opt_u64(m: &serde_json::Map<String, Value>, k: &str) -> Result<Option<u64>, RpcError> {
    match m.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| RpcError::params(format!("{k} must be a non-negative integer"))),
        Some(_) => Err(RpcError::params(format!("{k} must be an integer"))),
    }
}

fn opt_i64(m: &serde_json::Map<String, Value>, k: &str) -> Result<Option<i64>, RpcError> {
    match m.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| RpcError::params(format!("{k} must be an integer"))),
        Some(_) => Err(RpcError::params(format!("{k} must be an integer"))),
    }
}

fn opt_bool(m: &serde_json::Map<String, Value>, k: &str) -> Result<bool, RpcError> {
    match m.get(k) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(RpcError::params(format!("{k} must be a boolean"))),
    }
}

fn fixed<const N: usize>(m: &serde_json::Map<String, Value>, k: &str) -> Result<Option<[u8; N]>, RpcError> {
    let Some(s) = opt_str(m, k)? else { return Ok(None) };
    let b = hex::decode(s).map_err(|_| RpcError::params(format!("{k} must be hex")))?;
    let got = b.len();
    b.try_into()
        .map(Some)
        .map_err(|_| RpcError::params(format!("{k} must be {N} bytes, got {got}")))
}

/// The body: text or hex, exactly one of them, with a content type that follows from which was
/// used. Neither is refused (Q5 MUST 3): it used to become an empty body labelled cbor, which
/// seals to more than `MIN_SEALED_BODY`, so a send with its body under the wrong key signed and
/// delivered an empty message and reported success. An empty message is still `"body": ""`.
fn body_of(m: &serde_json::Map<String, Value>) -> Result<(Vec<u8>, Option<String>), RpcError> {
    let text = opt_str(m, "body")?;
    let hexed = opt_str(m, "body_hex")?;
    let (bytes, default_ct) = match (text, hexed) {
        (Some(_), Some(_)) => return Err(RpcError::params("give body or body_hex, not both")),
        (Some(t), None) => (t.as_bytes().to_vec(), "text/plain"),
        (None, Some(h)) => (
            hex::decode(h).map_err(|_| RpcError::params("body_hex must be hex"))?,
            "application/cbor",
        ),
        (None, None) => return Err(RpcError::params("body or body_hex is required")),
    };
    let ct = match opt_str(m, "content_type")? {
        Some(c) => c.to_string(),
        None => default_ct.to_string(),
    };
    Ok((bytes, Some(ct)))
}

fn state_of(s: &str) -> Result<ItemState, RpcError> {
    ItemState::parse(s).ok_or_else(|| RpcError::params(format!("unknown state {s:?}")))
}

/// The bit a state holds in a state set. An exhaustive match, not a list: a seventh
/// `ItemState` fails to compile here instead of being silently unfilterable.
fn state_bit(s: ItemState) -> usize {
    match s {
        ItemState::New => 0,
        ItemState::Read => 1,
        ItemState::InFlight => 2,
        ItemState::Done => 3,
        ItemState::Deferred => 4,
        ItemState::Dead => 5,
    }
}

/// `InboxFilter::states` is `&'static [ItemState]`. Every subset of the six states is built
/// once into a static table indexed by bitmask, so any set a caller names is honoured exactly
/// (Q8-13): no leak per call, and nothing widened or narrowed. The order of the request and
/// any repeats do not matter, since it is a set. The empty set names nothing, so it is refused
/// with a params error that names it rather than read as "open".
fn states_of(want: &[ItemState]) -> Result<&'static [ItemState], RpcError> {
    use std::sync::OnceLock;
    const ALL: [ItemState; 6] = [
        ItemState::New,
        ItemState::Read,
        ItemState::InFlight,
        ItemState::Done,
        ItemState::Deferred,
        ItemState::Dead,
    ];
    static TABLE: OnceLock<Vec<Vec<ItemState>>> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        (0..1usize << ALL.len())
            .map(|mask| {
                ALL.iter()
                    .copied()
                    .filter(|s| mask & (1 << state_bit(*s)) != 0)
                    .collect()
            })
            .collect()
    });
    let mask = want.iter().fold(0usize, |m, s| m | 1 << state_bit(*s));
    if mask == 0 {
        return Err(RpcError::params(
            "states [] names no state; omit states for the open ones",
        ));
    }
    Ok(&table[mask])
}

fn filter_of(m: &serde_json::Map<String, Value>) -> Result<InboxFilter, RpcError> {
    let mut f = InboxFilter::open();
    if let Some(max) = opt_u64(m, "max")? {
        // Clamped, not refused: an over-large `max` is a caller being greedy, not an attack,
        // and `InboxFilter::open()` already carries the default cap (D30, R4 finding 3).
        f = f.with_max(max.clamp(1, plasma_core_client::summary::INBOX_HARD_MAX as u64) as usize);
    }
    let want: Vec<ItemState> = match m.get("states") {
        None | Some(Value::Null) => return Ok(f),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| RpcError::params("states must be strings"))
                    .and_then(state_of)
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(RpcError::params("states must be an array")),
    };
    f.states = Some(states_of(&want)?);
    Ok(f)
}

/// security (F-199 review): the bus holding envelopes of ours the journal never made may be a
/// second signer with this key, so it is said at every start and at the event.
pub fn warn_ahead(a: &plasma_core_client::signer::BusAhead) {
    eprintln!(
        "plasma-core-sidecar: warning: txn {} abandoned: the bus counts {} of our envelopes, the journal {} (at {}). Possible second signer with this key, or a restored journal: check the registry kid and the other pods",
        hex::encode(a.txn),
        a.bus_seq,
        a.journal_seq,
        a.at
    );
    if a.later > 0 {
        eprintln!(
            "plasma-core-sidecar: warning: {} later txn(s) abandoned the same way, the last {}",
            a.later,
            hex::encode(a.last_txn)
        );
    }
}

/// A `resync_bus_ahead` note that does not parse: kept for a human, said at every start.
pub fn warn_ahead_unreadable(len: usize) {
    eprintln!(
        "plasma-core-sidecar: warning: unparsable resync_bus_ahead note kept: {len} bytes. A txn may have been abandoned with the bus ahead (possible second signer with this key): read the journal meta row and clear it by hand"
    );
}

/// `ref` pairs on `bus_send`, bounded as the header bounds them (protocol §5.1) so a bad one
/// is a params error before anything is signed. `own`, `until` and `re` are the ownership-move
/// tokens and are not hand-written on a send.
fn refs_of(m: &serde_json::Map<String, Value>) -> Result<Vec<(String, String)>, RpcError> {
    let Some(v) = m.get("ref") else { return Ok(vec![]) };
    let Value::Object(o) = v else {
        return Err(RpcError::params("ref must be an object of strings"));
    };
    if o.len() > MAX_REF_ENTRIES {
        return Err(RpcError::params(format!("ref: at most {MAX_REF_ENTRIES} entries")));
    }
    let mut out = Vec::with_capacity(o.len());
    for (k, v) in o {
        let Value::String(v) = v else {
            return Err(RpcError::params(format!("ref.{k} must be a string")));
        };
        if k.is_empty() || k.len() > MAX_REF_KEY || v.len() > MAX_REF_VALUE {
            return Err(RpcError::params("ref: entry size"));
        }
        if matches!(k.as_str(), "own" | "until" | "re") {
            return Err(RpcError::params(format!("ref.{k}: reserved for ownership moves")));
        }
        // excluded-agent-2 F9: `due` has one encoding, the argument; a `ref.due` gets the same range check
        // (A-201 rk LOW: a valid `due` skips the 9+ digit lint exactly as `work_refs` does)
        if k == "due" {
            if !due_in_range(v) {
                return Err(RpcError::params(
                    "ref.due: a ten-digit unix time between 1600000000 and 4100000000",
                ));
            }
        } else if let Err(e) = crate::reflint::check_pair(k, v) {
            return Err(RpcError::params(format!("ref.{k}: {}", e.why())));
        }
        out.push((k.clone(), v.clone()));
    }
    Ok(out)
}

/// A-135 hook contract, section 1.1: a work message carries its ask, who takes the answer
/// and, on a handoff, its deadline as the signed refs `ask`, `reply` and `due`. `bus_send`
/// takes each as an argument of its own name and writes the ref, so the caller cannot
/// misspell the key. One encoding: an argument and a `ref` entry of the same name are
/// refused together rather than one silently winning.
fn work_refs(
    m: &serde_json::Map<String, Value>,
    kind: Kind,
    me: &str,
    mut refs: Vec<(String, String)>,
) -> Result<Vec<(String, String)>, RpcError> {
    let ask = opt_str(m, "ask")?.map(str::to_string);
    let reply = opt_str(m, "reply")?.map(str::to_string);
    let due = opt_i64(m, "due")?.map(|d| d.to_string());
    for (k, v) in [("ask", ask), ("reply", reply), ("due", due)] {
        let Some(v) = v else { continue };
        if refs.iter().any(|(rk, _)| rk == k) {
            return Err(RpcError::params(format!("{k}: given both as an argument and in ref")));
        }
        if v.is_empty() || v.len() > MAX_REF_VALUE {
            return Err(RpcError::params(format!("{k}: 1 to {MAX_REF_VALUE} bytes")));
        }
        // A-243 P0b (red-keep F1): `ask` and `reply` are free strings and get the same content
        // lint as a `ref` entry. `due` is a unix time: ten digits in a sane range (2020 to 2099,
        // A-201), so the 9+ digit rule skips it only then; anything else is refused.
        if k == "due" {
            if !due_in_range(&v) {
                return Err(RpcError::params(
                    "due: a ten-digit unix time between 1600000000 and 4100000000",
                ));
            }
        } else if let Err(e) = crate::reflint::check_pair(k, &v) {
            return Err(RpcError::params(format!("{k}: {}", e.why())));
        }
        refs.push((k.to_string(), v));
    }
    // the answer to work comes back to its sender unless the sender names someone else
    if is_work(kind) && !refs.iter().any(|(k, _)| k == "reply") {
        refs.push(("reply".to_string(), me.to_string()));
    }
    if refs.len() > MAX_REF_ENTRIES {
        return Err(RpcError::params(format!("ref: at most {MAX_REF_ENTRIES} entries")));
    }
    Ok(refs)
}

/// A-201: `due` is exempt from the 9+ digit rule only as a ten-digit unix time in range.
fn due_in_range(v: &str) -> bool {
    v.len() == 10
        && v.bytes().all(|b| b.is_ascii_digit())
        && v.parse::<u64>()
            .is_ok_and(|n| (1_600_000_000..=4_100_000_000).contains(&n))
}

/// excluded-agent-2 F10: a `label` argument reaches the stderr log line verbatim, so it gets the same shape
/// a label named on a DONE line has (lower-case letters, digits, `-`), and a bounded length.
/// A newline or any other control byte can then never forge a log line.
fn label_arg(l: &str) -> Result<String, RpcError> {
    if l.is_empty() || l.len() > 64 {
        return Err(RpcError::params("label: 1 to 64 bytes"));
    }
    if !l
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(RpcError::params("label: odd characters"));
    }
    Ok(l.to_string())
}

fn is_work(kind: Kind) -> bool {
    matches!(kind, Kind::Request | Kind::Handoff)
}

/// What the bus's `work_typed` check (contract section 1.3) will miss on this message, by
/// the contract's field names. Said to the sender in the send's own answer and never a
/// refusal here: the bus decides, and while its check is in `warn` the message is delivered
/// with a flag. The deadline's range is the bus's to judge (it has the accepted time).
fn work_gaps(kind: Kind, refs: &[(String, String)], deadline: Option<i64>) -> Vec<&'static str> {
    if !is_work(kind) {
        return vec![];
    }
    let has = |k: &str| refs.iter().any(|(rk, v)| rk == k && !v.is_empty());
    let mut gaps = vec![];
    if !has("ask") {
        gaps.push("ask");
    }
    let timed = match kind {
        Kind::Request => deadline.is_some(),
        _ => refs.iter().any(|(k, v)| k == "due" && v.parse::<i64>().is_ok()),
    };
    if !timed {
        gaps.push(if kind == Kind::Request { "deadline" } else { "due" });
    }
    if !has("reply") {
        gaps.push("reply");
    }
    gaps
}

/// A step refused as `txn_abandoned` where the bus was ahead: warn on stderr, then answer.
fn ahead_then<L: BusLink>(sg: &Signer<L>, e: plasma_core_client::signer::Error) -> RpcError {
    if let plasma_core_client::signer::Error::TxnAbandoned(t) = &e {
        match sg.bus_ahead() {
            Ok(Some(a)) if a.txn == *t || a.last_txn == *t => warn_ahead(&a),
            Ok(None) => {
                if let Ok(Some(n)) = sg.bus_ahead_unreadable() {
                    warn_ahead_unreadable(n);
                }
            }
            _ => {}
        }
    }
    signer_err(e)
}

fn signer_err(e: plasma_core_client::signer::Error) -> RpcError {
    // The §8 code is machine-readable in `data`; the message is for a human reading a log.
    RpcError::with_data(INTERNAL_ERROR, e.to_string(), e.code())
}

/// A halt's detail, for the operator: stderr is this sidecar's log, never the agent's context
/// (the same split `mcp` makes for a refusal). Logged once per process: a halt is sticky and the
/// doorbell asks for `bus_summary` every turn, so repeating it would only bury it (pair review N1).
/// The detail is the bus's text, so control characters are escaped before it reaches a
/// terminal (pair review N2, S11).
fn log_halt(code: &str, detail: &str) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        eprintln!("plasma-core-sidecar: halted ({code}): {}", detail.escape_debug());
    }
}

fn receipt_json(r: &plasma_core_client::signer::SendReceipt) -> Value {
    // a held send has no id yet, and must not be given one a caller could quote
    if r.state == plasma_core_client::signer::HELD {
        return json!({
            "state": r.state,
            "note": "not sent yet: stored here, goes out by itself when the bus answers; do not send it again",
        });
    }
    let mut v = json!({
        "msg_id": hex::encode(r.msg_id),
        "txn": hex::encode(r.txn),
        "step": r.step,
        "index": r.index,
        "state": r.state,
    });
    // A-282: absent from a queued send and from a bus without the counter
    if let Some(line) = &r.pair {
        v["pair"] = json!(line);
    }
    v
}

/// Call one tool. An unknown name is the caller's mistake, not a crash.
pub fn call<L: BusLink>(sg: &mut Signer<L>, name: &str, args: &Value) -> Result<Output, RpcError> {
    let m = args_of(name, args)?;
    let now = sg.now();
    match name {
        "bus_whoami" => Ok(Output::data(json!({
            "id": sg.me().name(),
            "sig_kid": hex::encode(sg.me().kid()),
            "bus": sg.pins().bus_id,
            "version": env!("CARGO_PKG_VERSION"),
            "readback": crate::readback::json(),
        }))),
        "bus_summary" => {
            let mut s = sg.summary().map_err(signer_err)?;
            // `halted` is the code alone: the detail can quote the bus, unfenced (Q5 MUST 1)
            let halted = s.halted.take();
            let mut v = serde_json::to_value(&s).map_err(|e| RpcError::new(INTERNAL_ERROR, e.to_string()))?;
            if let Some((code, detail)) = halted {
                log_halt(&code, &detail);
                v["halted"] = json!(code);
            }
            Ok(Output::data(v))
        }
        "bus_inbox" => {
            let f = filter_of(m)?;
            let could_show_held = filter_could_show_held(f.states);
            let items = sg.inbox(f).map_err(signer_err)?;
            let empty = items.is_empty() && could_show_held;
            let mut out = Output::items(render::fenced(&items, now), json!({}));
            warn_unacked(sg, &mut out, empty);
            Ok(out)
        }
        "bus_pickup" => {
            let (max, wait) = pickup_args(m)?;
            let (p, pending) = pickup_page(sg, max, wait)?;
            let mut extra = json!({
                "more": p.more,
                "forks": p.forks.iter().map(|f| json!({"txn": hex::encode(f.txn), "step": f.step, "sender": f.sender})).collect::<Vec<_>>(),
                "gaps": p.gaps.iter().map(|g| json!({"txn": hex::encode(g.txn)})).collect::<Vec<_>>(),
                "rejected": p.rejected.iter().map(|r| json!({
                    "msg_id": r.msg_id.map(hex::encode),
                    "code": r.code,
                    "detail": r.detail,
                    "journaled": r.journaled,
                    "nacked": r.nacked,
                    "security": r.security,
                })).collect::<Vec<_>>(),
            });
            if pending {
                extra["reason"] = json!("bus_pending");
            }
            // A-253: a pickup that returned work sets `working` on its txn. A refusal is logged
            // and never fails the pickup (the items are already journaled).
            if let Some(it) = p
                .items
                .iter()
                .find(|i| matches!(i.kind, Kind::Request | Kind::Urgent | Kind::Handoff))
                && let Err(e) = sg.task_seen(&it.txn)
            {
                eprintln!("plasma-core-sidecar: status_set on pickup refused: {e}");
            }
            let empty = p.items.is_empty();
            let mut out = Output::items(render::fenced(&p.items, now), extra);
            warn_unacked(sg, &mut out, empty);
            Ok(out)
        }
        "bus_send" => {
            let to = req_str(m, "to")?.to_string();
            let kind = send_kind(m)?;
            let (body, bct) = body_of(m)?;
            let refs = work_refs(m, kind, sg.me().name(), refs_of(m)?)?;
            let deadline = opt_i64(m, "deadline")?;
            let gaps = work_gaps(kind, &refs, deadline);
            let opts = SendOpts {
                txn: fixed::<16>(m, "txn")?,
                reply_to: fixed::<32>(m, "reply_to")?,
                class: opt_str(m, "class")?.map(str::to_string),
                refs,
                deadline,
                bct,
                receipt: opt_bool(m, "receipt")?,
            };
            let r = sg.send(&to, kind, &body, opts).map_err(|e| ahead_then(sg, e))?;
            let mut v = receipt_json(&r);
            if !gaps.is_empty() {
                // sent all the same: the bus's check is the gate, this is the sender's notice
                v["work_typed_missing"] = json!(gaps);
            }
            Ok(Output::data(v))
        }
        "bus_reply" => {
            let to_msg = fixed::<32>(m, "to_msg")?.ok_or_else(|| RpcError::params("to_msg is required"))?;
            let (body, bct) = body_of(m)?;
            let opts = SendOpts {
                bct,
                refs: refs_of(m)?,
                receipt: opt_bool(m, "receipt")?,
                ..Default::default()
            };
            let r = sg.reply(to_msg, &body, opts).map_err(|e| ahead_then(sg, e))?;
            Ok(Output::data(receipt_json(&r)))
        }
        "bus_done" => {
            let id = fixed::<32>(m, "msg_id")?.ok_or_else(|| RpcError::params("msg_id is required"))?;
            sg.done(id).map_err(signer_err)?;
            Ok(Output::data(json!({"msg_id": hex::encode(id), "state": "done"})))
        }
        "bus_defer" => {
            let id = fixed::<32>(m, "msg_id")?.ok_or_else(|| RpcError::params("msg_id is required"))?;
            let reason = req_str(m, "reason")?.to_string();
            let until = opt_i64(m, "until")?;
            sg.defer(id, &reason, until).map_err(signer_err)?;
            Ok(Output::data(
                json!({"msg_id": hex::encode(id), "state": "deferred", "until": until}),
            ))
        }
        "bus_txn_open" => {
            let kind = opt_str(m, "kind")?.map(str::to_string);
            let parties: Vec<String> = match m.get("parties") {
                None | Some(Value::Null) => vec![],
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .ok_or_else(|| RpcError::params("parties must be strings"))
                    })
                    .collect::<Result<_, _>>()?,
                Some(_) => return Err(RpcError::params("parties must be an array")),
            };
            let refs: Vec<&str> = parties.iter().map(String::as_str).collect();
            let txn = sg.txn_open(kind.as_deref(), &refs).map_err(signer_err)?;
            Ok(Output::data(json!({"txn": hex::encode(txn)})))
        }
        "bus_route" => {
            let label = match (opt_str(m, "label")?, opt_str(m, "done_line")?) {
                (Some(l), None) => label_arg(l)?,
                (None, Some(d)) => {
                    crate::route::parse_next_label(d).map_err(|e| RpcError::params(format!("done_line: {e}")))?
                }
                _ => return Err(RpcError::params("give exactly one of label and done_line")),
            };
            let path = req_str(m, "labels_path")?;
            let text = crate::route::read_labels_file(std::env::var("PLASMA_CORE_LABELS_DIR").ok().as_deref(), path)
                .map_err(|e| RpcError::params(format!("labels_path: {e}")))?;
            let labels = crate::route::Labels::parse(&text).map_err(|e| RpcError::params(format!("labels: {e}")))?;
            let flow = m
                .get("flow")
                .filter(|f| f.is_object())
                .ok_or_else(|| RpcError::params("flow: an object is required"))?;
            if let Some(ts) = flow.get("as_of_ts") {
                // optional on the wire; when given it must be fresh (same bounds as from_api_flow)
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs() as i64);
                let age = ts
                    .as_i64()
                    .map(|t| now.saturating_sub(t))
                    .ok_or_else(|| RpcError::params("flow: as_of_ts is not an integer"))?;
                if !(-60..=crate::route::FLOW_MAX_AGE_S).contains(&age) {
                    return Err(RpcError::params(format!("flow: as_of_ts out of bounds ({age}s)")));
                }
            }
            let inputs = crate::route::Inputs::from_json(flow).map_err(|e| RpcError::params(format!("flow: {e}")))?;
            let d = crate::route::resolve(&labels, &label, &inputs);
            eprintln!("plasma-core-sidecar: {}", d.log_line());
            Ok(Output::data(d.to_json()))
        }
        "bus_status_set" => {
            let state = plasma_core_proto::request::Status::parse(req_str(m, "state")?)
                .filter(|s| *s != plasma_core_proto::request::Status::Paused)
                .ok_or_else(|| RpcError::params("state must be working, idle or blocked"))?;
            let r = opt_str(m, "ref")?.unwrap_or("");
            // refuse here, before the signer spends a sequence number on it
            let idle = state == plasma_core_proto::request::Status::Idle;
            if (r.is_empty() && !idle) || (!r.is_empty() && (idle || !plasma_core_proto::request::valid_status_ref(r)))
            {
                return Err(RpcError::params(
                    "ref: up to 64 characters of A-Z a-z 0-9 . _ : - (required unless idle; idle takes none)",
                ));
            }
            sg.set_status(state, r).map_err(signer_err)?;
            Ok(Output::data(json!({"state": state.as_str(), "ref": r})))
        }
        "bus_status_summary" => {
            let v = sg.status_summary().map_err(signer_err)?;
            let v = serde_json::to_value(&v).map_err(|e| RpcError::new(INTERNAL_ERROR, e.to_string()))?;
            Ok(Output::data(v))
        }
        "bus_sent_status" => {
            let to = req_str(m, "to")?;
            if !plasma_core_proto::id::valid_id(to) {
                return Err(RpcError::params("to: an identity id"));
            }
            let rows = sg.sent_status(to).map_err(signer_err)?;
            let rows = serde_json::to_value(&rows).map_err(|e| RpcError::new(INTERNAL_ERROR, e.to_string()))?;
            Ok(Output::data(json!({"to": to, "messages": rows})))
        }
        "bus_audit_get" => {
            let id = fixed::<32>(m, "msg_id")?.ok_or_else(|| RpcError::params("msg_id is required"))?;
            let reason = req_str(m, "reason")?;
            if reason.trim().is_empty() {
                return Err(RpcError::params("reason must not be blank"));
            }
            let r = sg.audit_get(id, reason).map_err(signer_err)?;
            Ok(Output::data(json!({
                "msg_id": hex::encode(id),
                "envelope_hex": hex::encode(&r.envelope),
                "body_hex": r.body.as_ref().map(hex::encode),
            })))
        }
        "bus_audit_window" => {
            let n = |k: &str| {
                m.get(k)
                    .and_then(Value::as_u64)
                    .ok_or_else(|| RpcError::params(format!("{k} is required (a non-negative integer)")))
            };
            let (since, until, max) = (n("since")?, n("until")?, n("max")?);
            let reason = req_str(m, "reason")?;
            if reason.trim().is_empty() {
                return Err(RpcError::params("reason must not be blank"));
            }
            if max == 0 || since > until {
                return Err(RpcError::params("max must be > 0 and since <= until"));
            }
            let w = sg.audit_window(since, until, max, reason).map_err(signer_err)?;
            let rows: Vec<Value> = w
                .rows
                .iter()
                .map(|r| {
                    json!({
                        "id": hex::encode(r.id),
                        "from": r.from,
                        "to": r.to,
                        "kind": r.kind,
                        "re": r.re.as_ref().map(hex::encode),
                        "ts": r.ts,
                        "size": r.size,
                    })
                })
                .collect();
            Ok(Output::data(json!({"rows": rows, "truncated": w.truncated})))
        }
        "bus_audit_key_get" => {
            let akid = fixed::<16>(m, "akid")?.ok_or_else(|| RpcError::params("akid is required"))?;
            let w = sg.audit_key_get(akid).map_err(signer_err)?;
            Ok(Output::data(
                json!({"akid": hex::encode(akid), "wrapped_hex": hex::encode(w)}),
            ))
        }
        "bus_flush" => {
            let n = sg.flush().map_err(signer_err)?;
            Ok(Output::data(json!({"sent": n})))
        }
        _ => Err(RpcError::new(
            crate::rpc::METHOD_NOT_FOUND,
            format!("unknown tool {name:?}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plasma_core_client::summary::{INBOX_DEFAULT_MAX, INBOX_HARD_MAX};

    fn args(j: Value) -> serde_json::Map<String, Value> {
        j.as_object().unwrap().clone()
    }

    #[test]
    fn work_arguments_become_refs_and_gaps_are_named() {
        let w = |kind, v: Value| refs_of(&args(v.clone())).and_then(|refs| work_refs(&args(v), kind, "me", refs));
        let get = |r: &[(String, String)], k: &str| r.iter().find(|(rk, _)| rk == k).map(|(_, v)| v.clone());
        // a handoff with all three: refs ask, reply, due; nothing missing
        let r = w(
            Kind::Handoff,
            json!({"ask": "A-135", "reply": "lead", "due": 1794950000i64}),
        )
        .unwrap();
        assert_eq!(get(&r, "ask").as_deref(), Some("A-135"));
        assert_eq!(get(&r, "reply").as_deref(), Some("lead"));
        assert_eq!(get(&r, "due").as_deref(), Some("1794950000"));
        assert!(work_gaps(Kind::Handoff, &r, None).is_empty());
        // work with no reply named: the answer comes back to the sender
        let r = w(Kind::Request, json!({"ask": "A-135"})).unwrap();
        assert_eq!(get(&r, "reply").as_deref(), Some("me"));
        assert_eq!(work_gaps(Kind::Request, &r, None), vec!["deadline"]);
        assert!(work_gaps(Kind::Request, &r, Some(1)).is_empty());
        // a request's deadline is the header's, a handoff's is `due`
        let r = w(Kind::Handoff, json!({})).unwrap();
        assert_eq!(work_gaps(Kind::Handoff, &r, Some(1)), vec!["ask", "due"]);
        // other kinds: no default reply, nothing missing, but an ask given is still carried
        let r = w(Kind::Fyi, json!({"ask": "A-135", "ref": {"type": "usage"}})).unwrap();
        assert_eq!(r.len(), 2);
        assert!(work_gaps(Kind::Fyi, &r, None).is_empty());
        // one encoding: the argument and the ref entry together are refused
        for bad in [
            json!({"ask": "A-1", "ref": {"ask": "A-1"}}),
            json!({"due": 5, "ref": {"due": "5"}}),
            json!({"ask": ""}),
            json!({"ask": 7}),
            json!({"due": "soon"}),
            json!({"reply": "r".repeat(MAX_REF_VALUE + 1)}),
        ] {
            assert!(w(Kind::Request, bad.clone()).is_err(), "{bad}");
        }
        // the default reply counts toward the entry limit
        let full: serde_json::Map<_, _> = (0..MAX_REF_ENTRIES).map(|i| (format!("k{i}"), json!("v"))).collect();
        assert!(w(Kind::Request, json!({"ref": full.clone()})).is_err());
        assert!(w(Kind::Fyi, json!({"ref": full})).is_ok());
    }

    #[test]
    fn a_route_label_argument_cannot_carry_a_newline_into_the_log() {
        // excluded-agent-2 F10
        for ok in ["builder", "qa-2", "a"] {
            assert_eq!(label_arg(ok).unwrap(), ok);
        }
        for bad in [
            "",
            "a\nb",
            "a\rb",
            "x\nrouted: label=builder chosen=a",
            "Builder",
            "a b",
            "a\u{1b}[0m",
            &"a".repeat(65),
        ] {
            assert!(label_arg(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn due_is_a_ten_digit_unix_time_in_range_and_nothing_else() {
        for ok in ["1600000000", "1796838929", "4100000000"] {
            assert!(due_in_range(ok), "{ok}");
        }
        for bad in [
            "1599999999",
            "4100000001",
            "159999999",
            "41000000000",
            "",
            "17968389a9",
            "-179683892",
            "+179683892",
        ] {
            assert!(!due_in_range(bad), "{bad}");
        }
        // excluded-agent-2 F9: the same range holds when `due` comes in as a ref entry
        for bad in ["12345678", "1", "soon", "1599999999", "4100000001"] {
            assert!(refs_of(&args(json!({"ref": {"due": bad}}))).is_err(), "ref.due {bad}");
        }
        // a valid ref.due passes the same way the argument does (it is not a 9+ digit refusal)
        let ok = refs_of(&args(json!({"ref": {"due": "1796838929"}}))).unwrap();
        assert_eq!(ok, vec![("due".to_string(), "1796838929".to_string())]);
        let m = args(json!({"due": 123456789012345i64, "ask": "A-1"}));
        assert!(work_refs(&m, Kind::Request, "me", vec![]).is_err());
        let m = args(json!({"due": 1796838929i64, "ask": "A-1"}));
        assert!(work_refs(&m, Kind::Request, "me", vec![]).is_ok());
    }

    #[test]
    fn send_refs_are_bounded_and_moves_are_reserved() {
        assert!(refs_of(&args(json!({}))).unwrap().is_empty());
        let r = refs_of(&args(json!({"ref": {"review": "slice-4", "sha": "abc"}}))).unwrap();
        assert_eq!(r.len(), 2);
        for bad in [
            json!({"ref": "x"}),
            json!({"ref": {"k": 1}}),
            json!({"ref": {"": "v"}}),
            json!({"ref": {"k": "v".repeat(MAX_REF_VALUE + 1)}}),
            json!({"ref": {"k".repeat(MAX_REF_KEY + 1): "v"}}),
            json!({"ref": (0..=MAX_REF_ENTRIES).map(|i| (format!("k{i}"), json!("v"))).collect::<serde_json::Map<_, _>>()}),
            json!({"ref": {"own": "take"}}),
            json!({"ref": {"until": "1"}}),
            json!({"ref": {"re": "00"}}),
        ] {
            assert!(refs_of(&args(bad.clone())).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_bare_inbox_call_is_capped_and_a_greedy_one_is_clamped() {
        // R4 finding 3: `bus_inbox {}` used to mean "every held row, bodies included", while
        // the tool's own schema advertised a maximum of 255. The per-body cap is not a cap on
        // the response.
        assert_eq!(filter_of(&args(json!({}))).unwrap().max, Some(INBOX_DEFAULT_MAX));
        assert_eq!(filter_of(&args(json!({"max": 3}))).unwrap().max, Some(3));
        // p3e NEW-4: max=0 is clamped to 1, as the schema's minimum says
        assert_eq!(filter_of(&args(json!({"max": 0}))).unwrap().max, Some(1));
        assert_eq!(
            filter_of(&args(json!({"max": 99_999}))).unwrap().max,
            Some(INBOX_HARD_MAX)
        );
        // The schema says what the code does.
        assert_eq!(s_inbox()["properties"]["max"]["default"], json!(INBOX_DEFAULT_MAX));
        assert_eq!(s_inbox()["properties"]["max"]["maximum"], json!(INBOX_HARD_MAX));
    }

    #[test]
    fn the_unacked_warning_names_the_count_and_the_limit() {
        // nothing held: silent, empty page or not
        assert_eq!(unacked_warning(0, true), None);
        assert_eq!(unacked_warning(0, false), None);
        // held but the page has items and is under the limit: silent
        assert_eq!(unacked_warning(5, false), None);
        // an empty page while work is held is said in words, with the count
        let w = unacked_warning(5, true).unwrap();
        assert!(w.contains("5 items held unacked") && w.contains("limit 30"), "{w}");
        assert!(!w.contains("STALE-UNACKED"), "{w}");
        // at the limit it flags STALE-UNACKED even on a full page
        assert!(unacked_warning(29, false).is_none());
        let w = unacked_warning(30, false).unwrap();
        assert!(
            w.contains("30 items held unacked") && w.contains("STALE-UNACKED"),
            "{w}"
        );
        let w = unacked_warning(49, true).unwrap();
        assert!(
            w.contains("49 items") && w.contains("STALE-UNACKED") && w.contains("bus_done"),
            "{w}"
        );
    }

    #[test]
    fn an_empty_page_is_held_back_work_only_when_the_filter_could_show_it() {
        assert!(filter_could_show_held(None));
        assert!(filter_could_show_held(Some(&[ItemState::New])));
        assert!(filter_could_show_held(Some(&[ItemState::Done, ItemState::InFlight])));
        assert!(!filter_could_show_held(Some(&[ItemState::Done])));
        assert!(!filter_could_show_held(Some(&[ItemState::Dead, ItemState::Deferred])));
        let w = unacked_warning(5, true).unwrap();
        assert!(
            w.contains("act or reply first, then bus_done") && w.contains("states all"),
            "{w}"
        );
    }

    #[test]
    fn every_state_set_is_honoured_exactly() {
        // Q8-13: `[dead]` used to fall through to "open" and return the open items instead,
        // so the dead letters this filter exists to find never came back.
        let st = |j| filter_of(&args(j)).unwrap().states;
        assert_eq!(st(json!({"states": ["dead"]})), Some(&[ItemState::Dead][..]));
        assert_eq!(
            st(json!({"states": ["done", "dead"]})),
            Some(&[ItemState::Done, ItemState::Dead][..])
        );
        // A set: order and repeats do not matter.
        assert_eq!(
            st(json!({"states": ["read", "new", "read"]})),
            Some(&[ItemState::New, ItemState::Read][..])
        );
        let all = json!({"states": ["new", "read", "in_flight", "deferred", "done", "dead"]});
        assert_eq!(st(all).map(<[_]>::len), Some(6));
        assert_eq!(st(json!({})), None, "no states is the open default");
        // The empty set names nothing: refused, never read as "open".
        assert!(filter_of(&args(json!({"states": []}))).is_err());
    }

    #[test]
    fn pickup_bounds_are_the_protocol_s() {
        // The schema used to advertise `max` ≤ 255 and `wait_ms` ≤ 60000 while the protocol
        // (§7.1) allows 16 and 30000, so a model that believed the schema had its call refused.
        assert_eq!(s_pickup()["properties"]["max"]["maximum"], json!(MAX_PICKUP));
        assert_eq!(s_pickup()["properties"]["wait_ms"]["maximum"], json!(MAX_WAIT_MS));
        assert_eq!(pickup_args(&args(json!({}))).unwrap(), (8, 0));
        assert_eq!(pickup_args(&args(json!({"max": 3, "wait_ms": 500}))).unwrap(), (3, 500));
        // Past the bound is clamped to it, as `bus_inbox` clamps: never to a value the bus refuses.
        assert_eq!(
            pickup_args(&args(json!({"max": 20, "wait_ms": 60_000}))).unwrap(),
            (MAX_PICKUP as u8, MAX_WAIT_MS as u32)
        );
    }
    #[test]
    fn a_ref_with_secret_or_ticker_shaped_text_is_refused_by_both_tools() {
        for bad in ["sk-ant-abc123", "$ABC", "ABC 100 calls"] {
            let m = serde_json::json!({ "ref": { "note": bad } });
            let m = m.as_object().unwrap();
            assert!(refs_of(m).is_err(), "{bad}");
        }
        let ok = serde_json::json!({ "ref": { "task": "T-7" } });
        assert!(refs_of(ok.as_object().unwrap()).is_ok());
    }
    #[test]
    fn a_ref_is_refused_when_key_and_value_together_look_like_an_account_or_are_invisible() {
        // A-243 P0b follow-up, notes 2 and 3: joined text, and zero-width or bidi characters.
        for (k, v) in [("acct", "12345"), ("task", "T-7\u{200b}"), ("task", "\u{202e}T-7")] {
            let m = serde_json::json!({ "ref": { k: v } });
            assert!(refs_of(m.as_object().unwrap()).is_err(), "{k} {v:?}");
        }
    }
    #[test]
    fn ask_and_reply_arguments_get_the_same_content_lint_as_a_ref() {
        // A-243 P0b, red-keep F1: they are pushed into refs after refs_of ran.
        let w = |v: Value| work_refs(&args(v), Kind::Request, "me", vec![]);
        for bad in [
            json!({"ask": "sk-ant-abc123"}),
            json!({"ask": "$ABC"}),
            json!({"reply": "acct 12345"}),
            json!({"reply": "bob\u{200b}"}),
            json!({"ask": "A-243", "reply": "id 123456789"}),
        ] {
            assert!(w(bad.clone()).is_err(), "{bad}");
        }
        // a plain ask, a plain reply and a unix-time due still pass
        let ok = work_refs(
            &args(json!({"ask": "A-243", "reply": "kingsguard", "due": 1796879243})),
            Kind::Handoff,
            "me",
            vec![],
        )
        .unwrap();
        assert_eq!(ok.len(), 3);
    }
    #[test]
    fn both_ref_descriptions_say_that_nine_or_more_digits_are_refused() {
        // A-243 P0b follow-up, note 5.
        for schema in [s_send(), s_reply()] {
            let d = schema["properties"]["ref"]["description"].as_str().unwrap();
            assert!(d.contains("9 or more digits"), "{d}");
        }
    }
    #[test]
    fn bus_reply_takes_the_same_bounded_ref_as_bus_send() {
        // A-243 P0b: same shape and bounds on both tools.
        let (r, s) = (s_reply(), s_send());
        for k in ["type", "maxProperties", "additionalProperties"] {
            assert_eq!(r["properties"]["ref"][k], s["properties"]["ref"][k], "{k}");
        }
        let refs = refs_of(&args(json!({"ref": {"task": "T-7"}}))).unwrap();
        assert_eq!(refs, vec![("task".to_string(), "T-7".to_string())]);
    }
    #[test]
    fn the_advertised_kinds_are_exactly_the_ones_bus_send_takes() {
        // Q8-09: the schema offered ack and nack (not protocol kinds; bus_send refused them) and
        // receipt (the recipient's signer's ctl envelope), and left out urgent.
        for (i, k) in KINDS.iter().enumerate() {
            assert_eq!(kind_index(*k), i);
            assert_eq!(Kind::parse(k.as_str()), Some(*k));
        }
        let schema = s_send();
        let offered: Vec<&str> = schema["properties"]["kind"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(offered, ["request", "reply", "fyi", "urgent", "handoff"]);
        let call = |kind: &str| {
            let m = json!({"to": "peer", "kind": kind});
            send_kind(m.as_object().unwrap())
        };
        for name in &offered {
            assert!(call(name).is_ok(), "{name} offered but refused");
        }
        for name in ["receipt", "notice", "ack", "nack"] {
            assert!(!offered.contains(&name));
            assert!(call(name).is_err(), "{name} not offered but taken");
        }
    }
}
