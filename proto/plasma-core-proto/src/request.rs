// SPDX-License-Identifier: AGPL-3.0-only

//! Requests (protocol §7): the COSE_Sign1 payload `{1: v, 2: op, 3: snd, 4: nonce, 5: ts, 6: args,
//! 7: att?}` with purpose `req`, and the per-op argument tables of §7.1. Replay protection,
//! status, signature and the op's effect are the bus's (§7.4); this module gets the bytes right
//! and rejects what the tables forbid, naming the field.

use crate::header::{MAX_ATT, MAX_BODY, MAX_ENVELOPE};
use crate::{Error, Message, id, topic};
use ciborium::Value;
use plasma_core_crypto::canonical;
use serde::{Deserialize, Serialize};

/// `pickup.max` cap and `pickup.wait_ms` cap (§7.1).
pub const MAX_PICKUP: u64 = 16;
pub const MAX_WAIT_MS: u64 = 30_000;
/// `nack.reason` is a short token-ish string, never free text about the message.
pub const MAX_REASON: usize = 64;
/// `ledger_get`: entries per page (§7.1).
pub const MAX_LEDGER_PAGE: u64 = 256;
/// `checkpoint_put`: note size in bytes (§7.1).
pub const MAX_NOTE: usize = 4096;
/// Request size cap on the wire (the signed COSE_Sign1), §7: a `send` carries a Message and may
/// carry `att`, so the largest envelope + the largest body + the largest `att` + 1 KiB for the
/// rest of the payload and the COSE_Sign1 frame. Built from its parts so it cannot fall below
/// a legal request again (Q3-18: the old `4096 + 256 KiB + 1024` refused a send with a 2 KiB `att`).
pub const MAX_REQUEST: usize = MAX_ENVELOPE + MAX_BODY as usize + MAX_ATT + 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Send,
    Pickup,
    Ack,
    Nack,
    Hold,
    TxnState,
    Subscribe,
    Unsubscribe,
    Checkin,
    InboxSummary,
    RegistryGet,
    Verify,
    Enrol,
    Admin,
    LedgerGet,
    CheckpointPut,
    /// A-119: one call to a service behind the bus (contract §3). Refused as an unknown op
    /// while the `svc-switch` record is off or absent.
    Call,
    /// A-119: what the caller, or a named identity, may call (contract §3).
    Options,
    AuditKeyInfo,
    /// A-283 (§6.4): store a wrapped audit key; a current admin only.
    AuditKeyPut,
    /// A-283: read a wrapped audit key; `audit_readers` only.
    AuditKeyGet,
    /// A-283: destroy a wrapped audit key under an admin threshold.
    AuditKeyShred,
    /// A-283: read one audited message; `audit_readers` only, ledgered.
    AuditGet,
    /// A-283: list sent inbox messages in a time window, metadata only; `audit_readers` only, ledgered.
    AuditWindow,
    /// A-283 import: upload staged rows of the one historical batch; a current admin only.
    AuditImportPut,
    /// A-283 import: seal the staged batch under an admin threshold; one anchor entry.
    AuditImportSeal,
    /// A-167: hold one slot for a swap window (docs/a167-quiesce-wire.md); switchers only.
    Quiesce,
    /// A-167: release this caller's session.
    Unquiesce,
    /// A-167: hand the active slot over (docs/design/a167-store-fence.md); switchers only.
    Advance,
    /// A-304/A-305: one topic or cubby action (`action` names it, `params` is its CBOR map).
    Topic,
    /// A-253: set the caller's own status row (state, ref, sequence). Signed under its own
    /// domain label ([`STATUS_SET_PURPOSE`]). Not a message: no inbox, no ack, wakes no one.
    StatusSet,
    /// A-253: counts and one row per agent (name, state, ref, age). No content.
    StatusSummary,
    /// A-282: one row per inbox message the caller sent to one peer (id, state, time). Read only.
    SentStatus,
}

/// A-253: the signing purpose of a `status_set` request. The COSE envelope and its content type
/// are the request's own; only the domain string the signature is bound to differs, so a
/// signature made for any other call cannot be accepted as a set, nor a set as another call.
pub const STATUS_SET_PURPOSE: &str = "status-set-v1";

/// The domain purpose a request of `op` is signed under (`req`, except [`Op::StatusSet`]).
pub fn request_purpose(op: Op) -> &'static str {
    if op == Op::StatusSet { STATUS_SET_PURPOSE } else { "req" }
}

/// A-253: longest `ref` of a status set.
pub const MAX_STATUS_REF: usize = 64;

/// A-253: a status `ref` is an id such as an ask id: 1 to 64 characters of `A-Za-z0-9._:-`.
pub fn valid_status_ref(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_STATUS_REF
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

impl Op {
    /// The swap driver's three ops: outside the cross-implementation request vectors for now.
    pub fn is_switch(self) -> bool {
        matches!(self, Op::Quiesce | Op::Unquiesce | Op::Advance)
    }
    /// A-253's two ops: also outside the cross-implementation request vectors (the old
    /// `checkin` vectors are unchanged).
    pub fn is_status(self) -> bool {
        matches!(self, Op::StatusSet | Op::StatusSummary)
    }
    /// A-282's status call: also outside the cross-implementation request vectors for now.
    pub fn is_pair(self) -> bool {
        matches!(self, Op::SentStatus)
    }
    /// A-283's four key-store and audit-read ops: outside the cross-implementation request
    /// vectors; the codec tests below cover their round trip.
    pub fn is_audit_store(self) -> bool {
        matches!(
            self,
            Op::AuditKeyPut
                | Op::AuditKeyGet
                | Op::AuditKeyShred
                | Op::AuditGet
                | Op::AuditWindow
                | Op::AuditImportPut
                | Op::AuditImportSeal
        )
    }
    /// A-304's one op: outside the cross-implementation request vectors for now.
    pub fn is_topic(self) -> bool {
        matches!(self, Op::Topic)
    }
    pub const ALL: [Op; 33] = [
        Op::Send,
        Op::Pickup,
        Op::Ack,
        Op::Nack,
        Op::Hold,
        Op::TxnState,
        Op::Subscribe,
        Op::Unsubscribe,
        Op::Checkin,
        Op::InboxSummary,
        Op::RegistryGet,
        Op::Verify,
        Op::Enrol,
        Op::Admin,
        Op::LedgerGet,
        Op::CheckpointPut,
        Op::Call,
        Op::Options,
        Op::AuditKeyInfo,
        Op::AuditKeyPut,
        Op::AuditKeyGet,
        Op::AuditKeyShred,
        Op::AuditGet,
        Op::AuditWindow,
        Op::AuditImportPut,
        Op::AuditImportSeal,
        Op::Quiesce,
        Op::Unquiesce,
        Op::StatusSet,
        Op::StatusSummary,
        Op::Advance,
        Op::Topic,
        Op::SentStatus,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Op::Send => "send",
            Op::Pickup => "pickup",
            Op::Ack => "ack",
            Op::Nack => "nack",
            Op::Hold => "hold",
            Op::TxnState => "txn_state",
            Op::Subscribe => "subscribe",
            Op::Unsubscribe => "unsubscribe",
            Op::Checkin => "checkin",
            Op::InboxSummary => "inbox_summary",
            Op::RegistryGet => "registry_get",
            Op::Verify => "verify",
            Op::Enrol => "enrol",
            Op::Admin => "admin",
            Op::LedgerGet => "ledger_get",
            Op::CheckpointPut => "checkpoint_put",
            Op::Call => "call",
            Op::Options => "options",
            Op::AuditKeyInfo => "audit_key_info",
            Op::AuditKeyPut => "audit_key_put",
            Op::AuditKeyGet => "audit_key_get",
            Op::AuditKeyShred => "audit_key_shred",
            Op::AuditGet => "audit_get",
            Op::AuditWindow => "audit_window",
            Op::AuditImportPut => "audit_import_put",
            Op::AuditImportSeal => "audit_import_seal",
            Op::Quiesce => "quiesce",
            Op::Unquiesce => "unquiesce",
            Op::StatusSet => "status_set",
            Op::StatusSummary => "status_summary",
            Op::Advance => "advance",
            Op::Topic => "topic_op",
            Op::SentStatus => "sent_status",
        }
    }
    /// The two service ops, which exist only while the switch record is on.
    pub fn is_svc(self) -> bool {
        matches!(self, Op::Call | Op::Options)
    }
    pub fn parse(s: &str) -> Option<Op> {
        Op::ALL.into_iter().find(|o| o.as_str() == s)
    }
}

/// A delivery channel (§7.1): the caller's inbox, one of its fanout subscriptions, or a shared
/// work queue (version 1.x).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Channel {
    Inbox,
    Sub([u8; 16]),
    Queue(String),
}

impl Channel {
    pub fn parse(s: &str) -> Option<Channel> {
        if s == "inbox" {
            return Some(Channel::Inbox);
        }
        if let Some(h) = s.strip_prefix("sub:") {
            if h.len() != 32 || !h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return None;
            }
            let v = hex::decode(h).ok()?;
            return Some(Channel::Sub(v.try_into().ok()?));
        }
        if let Some(q) = s.strip_prefix("queue:") {
            return id::valid_id(q).then(|| Channel::Queue(q.to_string()));
        }
        None
    }
}

impl core::fmt::Display for Channel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Channel::Inbox => f.write_str("inbox"),
            Channel::Sub(id) => write!(f, "sub:{}", hex::encode(id)),
            Channel::Queue(q) => write!(f, "queue:{q}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubMode {
    Fanout,
    Queue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Working,
    Idle,
    Blocked,
    Paused,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Working => "working",
            Status::Idle => "idle",
            Status::Blocked => "blocked",
            Status::Paused => "paused",
        }
    }

    pub fn parse(s: &str) -> Option<Status> {
        match s {
            "working" => Some(Status::Working),
            "idle" => Some(Status::Idle),
            "blocked" => Some(Status::Blocked),
            "paused" => Some(Status::Paused),
            _ => None,
        }
    }
}

/// Per-op arguments (§7.1). Registry entries are carried as bytes until the COSE_Sign codec
/// lands in M2; everything else is typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Args {
    Send {
        message: Message,
    },
    Pickup {
        channel: Channel,
        max: u64,
        wait_ms: u64,
    },
    Ack {
        channel: Channel,
        msg_id: [u8; 32],
        delivery: u64,
    },
    Nack {
        channel: Channel,
        msg_id: [u8; 32],
        delivery: u64,
        reason: String,
    },
    /// F4 (§8.5): the claimant has the entry journaled and is still processing it.
    Hold {
        channel: Channel,
        msg_id: [u8; 32],
        delivery: u64,
    },
    TxnState {
        txn: [u8; 16],
    },
    Subscribe {
        pattern: String,
        mode: SubMode,
    },
    Unsubscribe {
        sub_id: [u8; 16],
    },
    Checkin {
        status: Status,
        task_class: String,
    },
    InboxSummary,
    /// A-282 (§8.5): what became of the messages the caller sent to `peer`.
    SentStatus {
        peer: String,
    },
    /// The bus's current deployment auditor key set (§6.4); a consistency check, never a pin.
    AuditKeyInfo,
    /// §6.4 key store: keep the wrapped auditor seed `blob_d` for `akid`.
    AuditKeyPut {
        akid: [u8; 16],
        wrapped: Vec<u8>,
    },
    AuditKeyGet {
        akid: [u8; 16],
    },
    /// Destroy it; `sigs` are `(admin, signature)` pairs (§6.4).
    AuditKeyShred {
        akid: [u8; 16],
        reason: String,
        sigs: Vec<(String, Vec<u8>)>,
    },
    /// §6.4 reading: one direct message, by an audit reader, logged before it is returned.
    AuditGet {
        msg_id: [u8; 32],
        reason: String,
    },
    /// §6.4 reading: metadata of sent inbox messages with `since <= ts <= until`, oldest first, at most `max`.
    AuditWindow {
        since: u64,
        until: u64,
        max: u64,
        reason: String,
    },
    /// A-283 import: the manifest (deterministic CBOR) and a batch of staged rows, each one a
    /// deterministic-CBOR row; the signed request is the admin's signature over both.
    AuditImportPut {
        manifest: Vec<u8>,
        rows: Vec<Vec<u8>>,
    },
    /// A-283 import: `sigs` are `(admin, signature)` over `["audit_import_seal", bus_id, head, manifest_hash]`.
    AuditImportSeal {
        head: [u8; 32],
        manifest_hash: [u8; 32],
        sigs: Vec<(String, Vec<u8>)>,
    },
    RegistryGet {
        subject: String,
    },
    Verify {
        envelope: Vec<u8>,
    },
    Enrol {
        entry: Vec<u8>,
    },
    Admin {
        entry: Vec<u8>,
    },
    LedgerGet {
        from: u64,
        to: u64,
    },
    CheckpointPut {
        note: String,
    },
    /// Contract §3. The path grammar and the body size are the bus's checks (they have their
    /// own codes and a fixed place in the order, contract §6.3); the rest is checked here.
    Call {
        path: String,
        body: Vec<u8>,
        bct: String,
        /// Key 4. Absent or `false`; `true` is refused in v1.
        is_async: Option<bool>,
        /// Key 5: the caller's sub-agent name, recorded and forwarded, never trusted.
        squire: Option<String>,
    },
    Options {
        path: String,
        identity: Option<String>,
    },
    Quiesce {
        slot: String,
        session: [u8; 16],
        until: u64,
    },
    Unquiesce {
        slot: String,
        session: [u8; 16],
    },
    /// A-253. `ref_id` is empty exactly when `state` is `idle`. `seq` must beat the stored row's.
    StatusSet {
        state: Status,
        ref_id: String,
        seq: u64,
    },
    StatusSummary,
    /// `slot` takes over; `epoch` is the fence epoch the signer read.
    Advance {
        slot: String,
        epoch: u64,
    },
    /// A-304/A-305: `action` is one of the topic or cubby actions; `params` is a CBOR map.
    Topic {
        action: String,
        params: Vec<u8>,
    },
}

/// The one body content type a v1 call carries (contract §3).
pub const CALL_BCT: &str = "application/json";
/// Call body cap in bytes (contract §3). Checked by the bus: `body_too_large`.
pub const MAX_CALL_BODY: usize = 65_536;

/// `[a-z0-9][a-z0-9-]{0,23}` (contract §3, call arg 5).
pub fn valid_squire(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 24
        && b[0] != b'-'
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

impl Args {
    pub fn op(&self) -> Op {
        match self {
            Args::Send { .. } => Op::Send,
            Args::Pickup { .. } => Op::Pickup,
            Args::Ack { .. } => Op::Ack,
            Args::Nack { .. } => Op::Nack,
            Args::Hold { .. } => Op::Hold,
            Args::TxnState { .. } => Op::TxnState,
            Args::Subscribe { .. } => Op::Subscribe,
            Args::Unsubscribe { .. } => Op::Unsubscribe,
            Args::Checkin { .. } => Op::Checkin,
            Args::InboxSummary => Op::InboxSummary,
            Args::AuditKeyInfo => Op::AuditKeyInfo,
            Args::AuditKeyPut { .. } => Op::AuditKeyPut,
            Args::AuditKeyGet { .. } => Op::AuditKeyGet,
            Args::AuditKeyShred { .. } => Op::AuditKeyShred,
            Args::AuditGet { .. } => Op::AuditGet,
            Args::AuditWindow { .. } => Op::AuditWindow,
            Args::AuditImportPut { .. } => Op::AuditImportPut,
            Args::AuditImportSeal { .. } => Op::AuditImportSeal,
            Args::RegistryGet { .. } => Op::RegistryGet,
            Args::Verify { .. } => Op::Verify,
            Args::Enrol { .. } => Op::Enrol,
            Args::Admin { .. } => Op::Admin,
            Args::LedgerGet { .. } => Op::LedgerGet,
            Args::CheckpointPut { .. } => Op::CheckpointPut,
            Args::Call { .. } => Op::Call,
            Args::Options { .. } => Op::Options,
            Args::Quiesce { .. } => Op::Quiesce,
            Args::Unquiesce { .. } => Op::Unquiesce,
            Args::StatusSet { .. } => Op::StatusSet,
            Args::StatusSummary => Op::StatusSummary,
            Args::Advance { .. } => Op::Advance,
            Args::Topic { .. } => Op::Topic,
            Args::SentStatus { .. } => Op::SentStatus,
        }
    }
}

/// A request payload. `v` is implicit (1); `op` is implied by `args`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub snd: String,
    pub nonce: [u8; 16],
    pub ts: i64,
    pub args: Args,
    pub att: Option<Vec<u8>>,
}

fn int(v: i128) -> Value {
    Value::Integer(v.try_into().expect("fits"))
}
fn ikey(k: i128) -> Value {
    int(k)
}

impl Request {
    pub fn op(&self) -> Op {
        self.args.op()
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(canonical::encode(&self.to_value()?)?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Request, Error> {
        Request::decode_gated(bytes, true)
    }

    /// As [`Request::decode`], but with `svc_on` false the two service ops are not ops at all:
    /// they fail exactly where an unknown op name fails, before their arguments are looked at,
    /// so a bus with the switch off answers them as it always did (contract §3).
    pub fn decode_gated(bytes: &[u8], svc_on: bool) -> Result<Request, Error> {
        let v = canonical::decode_strict(bytes)?;
        let r = Request::from_value_gated(&v, svc_on)?;
        r.validate()?;
        Ok(r)
    }

    pub fn to_value(&self) -> Result<Value, Error> {
        let args = match &self.args {
            Args::Send { message } => {
                // the Message map is nested as a value, not as bytes
                canonical::decode_strict(&message.encode()?)?
            }
            Args::Pickup { channel, max, wait_ms } => Value::Map(vec![
                (ikey(1), Value::Text(channel.to_string())),
                (ikey(2), int(*max as i128)),
                (ikey(3), int(*wait_ms as i128)),
            ]),
            Args::Ack {
                channel,
                msg_id,
                delivery,
            }
            | Args::Hold {
                channel,
                msg_id,
                delivery,
            } => Value::Map(vec![
                (ikey(1), Value::Text(channel.to_string())),
                (ikey(2), Value::Bytes(msg_id.to_vec())),
                (ikey(3), int(*delivery as i128)),
            ]),
            Args::Nack {
                channel,
                msg_id,
                delivery,
                reason,
            } => Value::Map(vec![
                (ikey(1), Value::Text(channel.to_string())),
                (ikey(2), Value::Bytes(msg_id.to_vec())),
                (ikey(3), int(*delivery as i128)),
                (ikey(4), Value::Text(reason.clone())),
            ]),
            Args::TxnState { txn } => Value::Map(vec![(ikey(1), Value::Bytes(txn.to_vec()))]),
            Args::Subscribe { pattern, mode } => Value::Map(vec![
                (ikey(1), Value::Text(pattern.clone())),
                (
                    ikey(2),
                    Value::Text(
                        match mode {
                            SubMode::Fanout => "fanout",
                            SubMode::Queue => "queue",
                        }
                        .into(),
                    ),
                ),
            ]),
            Args::Unsubscribe { sub_id } => Value::Map(vec![(ikey(1), Value::Bytes(sub_id.to_vec()))]),
            Args::Checkin { status, task_class } => Value::Map(vec![
                (ikey(1), Value::Text(status.as_str().into())),
                (ikey(2), Value::Text(task_class.clone())),
            ]),
            Args::InboxSummary | Args::AuditKeyInfo => Value::Map(vec![]),
            Args::SentStatus { peer } => Value::Map(vec![(ikey(1), Value::Text(peer.clone()))]),
            Args::AuditKeyPut { akid, wrapped } => Value::Map(vec![
                (ikey(1), Value::Bytes(akid.to_vec())),
                (ikey(2), Value::Bytes(wrapped.clone())),
            ]),
            Args::AuditKeyGet { akid } => Value::Map(vec![(ikey(1), Value::Bytes(akid.to_vec()))]),
            Args::AuditKeyShred { akid, reason, sigs } => Value::Map(vec![
                (ikey(1), Value::Bytes(akid.to_vec())),
                (ikey(2), Value::Text(reason.clone())),
                (
                    ikey(3),
                    Value::Array(
                        sigs.iter()
                            .map(|(a, s)| Value::Array(vec![Value::Text(a.clone()), Value::Bytes(s.clone())]))
                            .collect(),
                    ),
                ),
            ]),
            Args::AuditGet { msg_id, reason } => Value::Map(vec![
                (ikey(1), Value::Bytes(msg_id.to_vec())),
                (ikey(2), Value::Text(reason.clone())),
            ]),
            Args::AuditWindow {
                since,
                until,
                max,
                reason,
            } => Value::Map(vec![
                (ikey(1), int(*since as i128)),
                (ikey(2), int(*until as i128)),
                (ikey(3), int(*max as i128)),
                (ikey(4), Value::Text(reason.clone())),
            ]),
            Args::AuditImportPut { manifest, rows } => Value::Map(vec![
                (ikey(1), Value::Bytes(manifest.clone())),
                (
                    ikey(2),
                    Value::Array(rows.iter().map(|r| Value::Bytes(r.clone())).collect()),
                ),
            ]),
            Args::AuditImportSeal {
                head,
                manifest_hash,
                sigs,
            } => Value::Map(vec![
                (ikey(1), Value::Bytes(head.to_vec())),
                (ikey(2), Value::Bytes(manifest_hash.to_vec())),
                (
                    ikey(3),
                    Value::Array(
                        sigs.iter()
                            .map(|(a, s)| Value::Array(vec![Value::Text(a.clone()), Value::Bytes(s.clone())]))
                            .collect(),
                    ),
                ),
            ]),
            Args::RegistryGet { subject } => Value::Map(vec![(ikey(1), Value::Text(subject.clone()))]),
            Args::Verify { envelope } => Value::Map(vec![(ikey(1), Value::Bytes(envelope.clone()))]),
            Args::Enrol { entry } | Args::Admin { entry } => Value::Map(vec![(ikey(1), Value::Bytes(entry.clone()))]),
            Args::LedgerGet { from, to } => {
                Value::Map(vec![(ikey(1), int(*from as i128)), (ikey(2), int(*to as i128))])
            }
            Args::CheckpointPut { note } => Value::Map(vec![(ikey(1), Value::Text(note.clone()))]),
            Args::Quiesce { slot, session, until } => Value::Map(vec![
                (ikey(1), Value::Text(slot.clone())),
                (ikey(2), Value::Bytes(session.to_vec())),
                (ikey(3), Value::Integer((*until).into())),
            ]),
            Args::Unquiesce { slot, session } => Value::Map(vec![
                (ikey(1), Value::Text(slot.clone())),
                (ikey(2), Value::Bytes(session.to_vec())),
            ]),
            Args::StatusSet { state, ref_id, seq } => Value::Map(vec![
                (ikey(1), Value::Text(state.as_str().into())),
                (ikey(2), Value::Text(ref_id.clone())),
                (ikey(3), Value::Integer((*seq).into())),
            ]),
            Args::StatusSummary => Value::Map(vec![]),
            Args::Advance { slot, epoch } => Value::Map(vec![
                (ikey(1), Value::Text(slot.clone())),
                (ikey(2), Value::Integer((*epoch).into())),
            ]),
            Args::Topic { action, params } => Value::Map(vec![
                (ikey(1), Value::Text(action.clone())),
                (ikey(2), Value::Bytes(params.clone())),
            ]),
            Args::Call {
                path,
                body,
                bct,
                is_async,
                squire,
            } => {
                let mut m = vec![
                    (ikey(1), Value::Text(path.clone())),
                    (ikey(2), Value::Bytes(body.clone())),
                    (ikey(3), Value::Text(bct.clone())),
                ];
                if let Some(a) = is_async {
                    m.push((ikey(4), Value::Bool(*a)));
                }
                if let Some(s) = squire {
                    m.push((ikey(5), Value::Text(s.clone())));
                }
                Value::Map(m)
            }
            Args::Options { path, identity } => {
                let mut m = vec![(ikey(1), Value::Text(path.clone()))];
                if let Some(i) = identity {
                    m.push((ikey(2), Value::Text(i.clone())));
                }
                Value::Map(m)
            }
        };
        let mut m = vec![
            (ikey(1), int(1)),
            (ikey(2), Value::Text(self.op().as_str().into())),
            (ikey(3), Value::Text(self.snd.clone())),
            (ikey(4), Value::Bytes(self.nonce.to_vec())),
            (ikey(5), int(self.ts as i128)),
            (ikey(6), args),
        ];
        if let Some(a) = &self.att {
            m.push((ikey(7), Value::Bytes(a.clone())));
        }
        Ok(Value::Map(m))
    }

    pub fn from_value(v: &Value) -> Result<Request, Error> {
        Request::from_value_gated(v, true)
    }

    pub fn from_value_gated(v: &Value, svc_on: bool) -> Result<Request, Error> {
        let Value::Map(m) = v else {
            return Err(Error::header("request: not a map"));
        };
        let mut f: [Option<&Value>; 8] = [None; 8];
        for (k, val) in m {
            let Value::Integer(i) = k else {
                return Err(Error::header("request: non-integer key"));
            };
            let i: i128 = (*i).into();
            if !(1..=7).contains(&i) {
                return Err(Error::header("request: unknown key"));
            }
            f[i as usize] = Some(val);
        }
        let req = |k: usize, name: &str| f[k].ok_or_else(|| Error::header(name));
        if !matches!(req(1, "v")?, Value::Integer(i) if *i == 1.into()) {
            return Err(Error::header("v"));
        }
        let op = match req(2, "op")? {
            Value::Text(t) => Op::parse(t)
                .filter(|o| svc_on || !o.is_svc())
                .ok_or_else(|| Error::header("op"))?,
            _ => return Err(Error::header("op")),
        };
        let snd = match req(3, "snd")? {
            Value::Text(t) => t.clone(),
            _ => return Err(Error::header("snd")),
        };
        let nonce: [u8; 16] = match req(4, "nonce")? {
            Value::Bytes(b) => b.as_slice().try_into().map_err(|_| Error::header("nonce"))?,
            _ => return Err(Error::header("nonce")),
        };
        let ts = match req(5, "ts")? {
            Value::Integer(i) => i64::try_from(i128::from(*i)).map_err(|_| Error::header("ts"))?,
            _ => return Err(Error::header("ts")),
        };
        let Value::Map(am) = req(6, "args")? else {
            return Err(Error::header("args"));
        };
        let att = match f[7] {
            None => None,
            Some(Value::Bytes(b)) => Some(b.clone()),
            Some(_) => return Err(Error::header("att")),
        };
        let args = parse_args(op, am)?;
        Ok(Request {
            snd,
            nonce,
            ts,
            args,
            att,
        })
    }

    /// Range and grammar rules (§7.1). Structural checks are in [`Request::from_value`].
    pub fn validate(&self) -> Result<(), Error> {
        if !id::valid_id(&self.snd) {
            return Err(Error::header("snd"));
        }
        if self.ts < 0 {
            return Err(Error::header("ts"));
        }
        if let Some(a) = &self.att
            && (a.is_empty() || a.len() > MAX_ATT)
        {
            return Err(Error::header("att"));
        }
        match &self.args {
            Args::Send { message } => {
                // the envelope is parsed and the body checked by the bus (§7.4 step 7); here
                // only the size caps that keep a bad request cheap
                if message.envelope.len() > crate::header::MAX_ENVELOPE {
                    return Err(Error::header("envelope: over 4 KiB"));
                }
                if message
                    .body
                    .as_ref()
                    .is_some_and(|b| b.len() as u64 > crate::header::MAX_BODY)
                {
                    return Err(Error::BodyTooLarge);
                }
            }
            Args::Pickup { max, wait_ms, .. } => {
                if *max == 0 || *max > MAX_PICKUP {
                    return Err(Error::header("pickup.max"));
                }
                if *wait_ms > MAX_WAIT_MS {
                    return Err(Error::header("pickup.wait_ms"));
                }
            }
            Args::Ack { delivery, .. } => {
                if *delivery == 0 {
                    return Err(Error::header("ack.delivery"));
                }
            }
            Args::Hold { delivery, .. } => {
                if *delivery == 0 {
                    return Err(Error::header("hold.delivery"));
                }
            }
            Args::Nack { delivery, reason, .. } => {
                if *delivery == 0 {
                    return Err(Error::header("nack.delivery"));
                }
                if reason.is_empty() || reason.len() > MAX_REASON {
                    return Err(Error::header("nack.reason"));
                }
            }
            Args::Subscribe { pattern, .. } => {
                if !topic::valid_pattern(pattern) {
                    return Err(Error::header("subscribe.pattern"));
                }
            }
            Args::Checkin { task_class, .. } => {
                if !id::valid_token(task_class) {
                    return Err(Error::header("checkin.task_class"));
                }
            }
            Args::RegistryGet { subject } => {
                // an identity, a topic pattern or a policy name: all ids or patterns (`admins`
                // and `svc-switch` are ids too); or a record subject of the A-119 contract §4,
                // `svc:<service>`, `rule:<id>`, `group:<name>`, whose chain an admin tool needs
                // for `prev` and a client needs to check a table for itself
                if !(id::valid_id(subject) || topic::valid_pattern(subject) || crate::svc::Kind::of(subject).is_some())
                {
                    return Err(Error::header("registry_get.subject"));
                }
            }
            Args::Verify { envelope } => {
                if envelope.is_empty() || envelope.len() > crate::header::MAX_ENVELOPE {
                    return Err(Error::header("verify.envelope"));
                }
            }
            Args::Enrol { entry } | Args::Admin { entry } => {
                if entry.is_empty() || entry.len() > 16 * 1024 {
                    return Err(Error::header("entry"));
                }
            }
            Args::LedgerGet { from, to } => {
                if from >= to || *to - *from > MAX_LEDGER_PAGE {
                    return Err(Error::header("ledger_get.range"));
                }
            }
            Args::CheckpointPut { note } => {
                if note.is_empty() || note.len() > MAX_NOTE {
                    return Err(Error::header("checkpoint_put.note"));
                }
            }
            Args::Call {
                bct, is_async, squire, ..
            } => {
                if bct != CALL_BCT {
                    return Err(Error::header("call.bct"));
                }
                if *is_async == Some(true) {
                    return Err(Error::header("call.async"));
                }
                if squire.as_deref().is_some_and(|s| !valid_squire(s)) {
                    return Err(Error::header("call.squire"));
                }
            }
            Args::Options { identity, .. } => {
                if identity.as_deref().is_some_and(|i| !id::valid_id(i)) {
                    return Err(Error::header("options.identity"));
                }
            }
            Args::Quiesce { slot, .. } => {
                if slot != "blue" && slot != "green" {
                    return Err(Error::header("quiesce.slot"));
                }
            }
            Args::Unquiesce { slot, .. } => {
                if slot != "blue" && slot != "green" {
                    return Err(Error::header("unquiesce.slot"));
                }
            }
            Args::Advance { slot, .. } => {
                if slot != "blue" && slot != "green" {
                    return Err(Error::header("advance.slot"));
                }
            }
            Args::StatusSet { state, ref_id, .. } => {
                // `paused` is the admin's word, never a self-set; `idle` carries no ref and the
                // other two must name one
                match state {
                    Status::Idle if ref_id.is_empty() => {}
                    Status::Working | Status::Blocked if valid_status_ref(ref_id) => {}
                    Status::Idle => return Err(Error::header("status_set.ref")),
                    Status::Working | Status::Blocked => return Err(Error::header("status_set.ref")),
                    Status::Paused => return Err(Error::header("status_set.state")),
                }
            }
            Args::TxnState { .. }
            | Args::Unsubscribe { .. }
            | Args::InboxSummary
            | Args::SentStatus { .. }
            | Args::AuditKeyInfo
            // the audit ops' checks are the bus's (§6.4): a refusal there is a ledgered deny
            | Args::AuditKeyPut { .. }
            | Args::AuditKeyGet { .. }
            | Args::AuditKeyShred { .. }
            | Args::AuditGet { .. }
            | Args::AuditWindow { .. }
            | Args::AuditImportPut { .. }
            | Args::AuditImportSeal { .. }
            | Args::StatusSummary => {}
            Args::Topic { action, params } => {
                if action.is_empty() || action.len() > 32 || params.len() > 65536 {
                    return Err(Error::header("topic_op.args"));
                }
            }
        }
        Ok(())
    }
}

fn parse_args(op: Op, am: &[(Value, Value)]) -> Result<Args, Error> {
    let get = |k: i128| am.iter().find(|(kk, _)| *kk == ikey(k)).map(|(_, v)| v);
    let expect_keys = |n: usize, name: &str| -> Result<(), Error> {
        if am.len() != n
            || am
                .iter()
                .any(|(k, _)| !matches!(k, Value::Integer(i) if (1..=n as i128).contains(&i128::from(*i))))
        {
            return Err(Error::header(name));
        }
        Ok(())
    };
    let text = |k: i128, name: &str| -> Result<String, Error> {
        match get(k) {
            Some(Value::Text(t)) => Ok(t.clone()),
            _ => Err(Error::header(name)),
        }
    };
    let uint = |k: i128, name: &str| -> Result<u64, Error> {
        match get(k) {
            Some(Value::Integer(i)) => u64::try_from(i128::from(*i)).map_err(|_| Error::header(name)),
            _ => Err(Error::header(name)),
        }
    };
    fn bytes<const N: usize>(v: Option<&Value>, name: &str) -> Result<[u8; N], Error> {
        match v {
            Some(Value::Bytes(b)) => b.as_slice().try_into().map_err(|_| Error::header(name)),
            _ => Err(Error::header(name)),
        }
    }
    let channel =
        |name: &str| -> Result<Channel, Error> { Channel::parse(&text(1, name)?).ok_or_else(|| Error::header(name)) };
    Ok(match op {
        Op::Send => {
            // args is the Message map itself: {1: Envelope, 2: body?}
            let message = Message::decode(&canonical::encode(&Value::Map(am.to_vec()))?)?;
            Args::Send { message }
        }
        Op::Pickup => {
            expect_keys(3, "pickup.args")?;
            Args::Pickup {
                channel: channel("pickup.channel")?,
                max: uint(2, "pickup.max")?,
                wait_ms: uint(3, "pickup.wait_ms")?,
            }
        }
        Op::Ack => {
            expect_keys(3, "ack.args")?;
            Args::Ack {
                channel: channel("ack.channel")?,
                msg_id: bytes::<32>(get(2), "ack.msg_id")?,
                delivery: uint(3, "ack.delivery")?,
            }
        }
        Op::Nack => {
            expect_keys(4, "nack.args")?;
            Args::Nack {
                channel: channel("nack.channel")?,
                msg_id: bytes::<32>(get(2), "nack.msg_id")?,
                delivery: uint(3, "nack.delivery")?,
                reason: text(4, "nack.reason")?,
            }
        }
        Op::Hold => {
            expect_keys(3, "hold.args")?;
            Args::Hold {
                channel: channel("hold.channel")?,
                msg_id: bytes::<32>(get(2), "hold.msg_id")?,
                delivery: uint(3, "hold.delivery")?,
            }
        }
        Op::TxnState => {
            expect_keys(1, "txn_state.args")?;
            Args::TxnState {
                txn: bytes::<16>(get(1), "txn_state.txn")?,
            }
        }
        Op::Subscribe => {
            expect_keys(2, "subscribe.args")?;
            let mode = match text(2, "subscribe.mode")?.as_str() {
                "fanout" => SubMode::Fanout,
                "queue" => SubMode::Queue,
                _ => return Err(Error::header("subscribe.mode")),
            };
            Args::Subscribe {
                pattern: text(1, "subscribe.pattern")?,
                mode,
            }
        }
        Op::Unsubscribe => {
            expect_keys(1, "unsubscribe.args")?;
            Args::Unsubscribe {
                sub_id: bytes::<16>(get(1), "unsubscribe.sub_id")?,
            }
        }
        Op::Checkin => {
            expect_keys(2, "checkin.args")?;
            let status = Status::parse(&text(1, "checkin.status")?).ok_or_else(|| Error::header("checkin.status"))?;
            Args::Checkin {
                status,
                task_class: text(2, "checkin.task_class")?,
            }
        }
        Op::InboxSummary => {
            expect_keys(0, "inbox_summary.args")?;
            Args::InboxSummary
        }
        Op::SentStatus => {
            expect_keys(1, "sent_status.args")?;
            let peer = text(1, "sent_status.peer")?;
            if !id::valid_id(&peer) {
                return Err(Error::header("sent_status.peer"));
            }
            Args::SentStatus { peer }
        }
        Op::AuditKeyInfo => {
            expect_keys(0, "audit_key_info.args")?;
            Args::AuditKeyInfo
        }
        Op::AuditKeyPut => {
            expect_keys(2, "audit_key_put.args")?;
            Args::AuditKeyPut {
                akid: bytes(get(1), "audit_key_put.akid")?,
                wrapped: match get(2) {
                    Some(Value::Bytes(b)) => b.clone(),
                    _ => return Err(Error::header("audit_key_put.wrapped")),
                },
            }
        }
        Op::AuditKeyGet => {
            expect_keys(1, "audit_key_get.args")?;
            Args::AuditKeyGet {
                akid: bytes(get(1), "audit_key_get.akid")?,
            }
        }
        Op::AuditKeyShred => {
            expect_keys(3, "audit_key_shred.args")?;
            let bad = || Error::header("audit_key_shred.sigs");
            let Some(Value::Array(list)) = get(3) else {
                return Err(bad());
            };
            let sigs = list
                .iter()
                .map(|p| match p {
                    Value::Array(p) => match p.as_slice() {
                        [Value::Text(a), Value::Bytes(s)] => Ok((a.clone(), s.clone())),
                        _ => Err(bad()),
                    },
                    _ => Err(bad()),
                })
                .collect::<Result<Vec<_>, _>>()?;
            Args::AuditKeyShred {
                akid: bytes(get(1), "audit_key_shred.akid")?,
                reason: text(2, "audit_key_shred.reason")?,
                sigs,
            }
        }
        Op::AuditGet => {
            expect_keys(2, "audit_get.args")?;
            Args::AuditGet {
                msg_id: bytes(get(1), "audit_get.msg_id")?,
                reason: text(2, "audit_get.reason")?,
            }
        }
        Op::AuditWindow => {
            expect_keys(4, "audit_window.args")?;
            Args::AuditWindow {
                since: uint(1, "audit_window.since")?,
                until: uint(2, "audit_window.until")?,
                max: uint(3, "audit_window.max")?,
                reason: text(4, "audit_window.reason")?,
            }
        }
        Op::AuditImportPut => {
            expect_keys(2, "audit_import_put.args")?;
            let Some(Value::Array(list)) = get(2) else {
                return Err(Error::header("audit_import_put.rows"));
            };
            let rows = list
                .iter()
                .map(|r| match r {
                    Value::Bytes(b) => Ok(b.clone()),
                    _ => Err(Error::header("audit_import_put.rows")),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let Some(Value::Bytes(manifest)) = get(1) else {
                return Err(Error::header("audit_import_put.manifest"));
            };
            Args::AuditImportPut {
                manifest: manifest.clone(),
                rows,
            }
        }
        Op::AuditImportSeal => {
            expect_keys(3, "audit_import_seal.args")?;
            let bad = || Error::header("audit_import_seal.sigs");
            let Some(Value::Array(list)) = get(3) else {
                return Err(bad());
            };
            let sigs = list
                .iter()
                .map(|p| match p {
                    Value::Array(p) => match p.as_slice() {
                        [Value::Text(a), Value::Bytes(s)] => Ok((a.clone(), s.clone())),
                        _ => Err(bad()),
                    },
                    _ => Err(bad()),
                })
                .collect::<Result<Vec<_>, _>>()?;
            Args::AuditImportSeal {
                head: bytes(get(1), "audit_import_seal.head")?,
                manifest_hash: bytes(get(2), "audit_import_seal.manifest_hash")?,
                sigs,
            }
        }
        Op::RegistryGet => {
            expect_keys(1, "registry_get.args")?;
            Args::RegistryGet {
                subject: text(1, "registry_get.subject")?,
            }
        }
        Op::Verify => {
            expect_keys(1, "verify.args")?;
            match get(1) {
                Some(Value::Bytes(b)) => Args::Verify { envelope: b.clone() },
                _ => return Err(Error::header("verify.envelope")),
            }
        }
        Op::LedgerGet => {
            expect_keys(2, "ledger_get.args")?;
            Args::LedgerGet {
                from: uint(1, "ledger_get.from")?,
                to: uint(2, "ledger_get.to")?,
            }
        }
        Op::Quiesce => {
            expect_keys(3, "quiesce.args")?;
            Args::Quiesce {
                slot: text(1, "quiesce.slot")?,
                session: bytes(get(2), "quiesce.session")?,
                until: uint(3, "quiesce.until")?,
            }
        }
        Op::Unquiesce => {
            expect_keys(2, "unquiesce.args")?;
            Args::Unquiesce {
                slot: text(1, "unquiesce.slot")?,
                session: bytes(get(2), "unquiesce.session")?,
            }
        }
        Op::StatusSet => {
            expect_keys(3, "status_set.args")?;
            let state =
                Status::parse(&text(1, "status_set.state")?).ok_or_else(|| Error::header("status_set.state"))?;
            Args::StatusSet {
                state,
                ref_id: text(2, "status_set.ref")?,
                seq: uint(3, "status_set.seq")?,
            }
        }
        Op::StatusSummary => {
            expect_keys(0, "status_summary.args")?;
            Args::StatusSummary
        }
        Op::Advance => {
            expect_keys(2, "advance.args")?;
            Args::Advance {
                slot: text(1, "advance.slot")?,
                epoch: uint(2, "advance.epoch")?,
            }
        }
        Op::Topic => {
            expect_keys(2, "topic_op.args")?;
            Args::Topic {
                action: text(1, "topic_op.action")?,
                params: match get(2) {
                    Some(Value::Bytes(b)) => b.clone(),
                    _ => return Err(Error::header("topic_op.params")),
                },
            }
        }
        Op::CheckpointPut => {
            expect_keys(1, "checkpoint_put.args")?;
            Args::CheckpointPut {
                note: text(1, "checkpoint_put.note")?,
            }
        }
        Op::Call => {
            // keys 1-3 required, 4 and 5 optional, nothing else (contract §3)
            let known = am
                .iter()
                .all(|(k, _)| matches!(k, Value::Integer(i) if (1..=5).contains(&i128::from(*i))));
            if !known || (1..=3).any(|k| get(k).is_none()) {
                return Err(Error::header("call.args"));
            }
            let body = match get(2) {
                Some(Value::Bytes(b)) => b.clone(),
                _ => return Err(Error::header("call.body")),
            };
            let is_async = match get(4) {
                None => None,
                Some(Value::Bool(b)) => Some(*b),
                Some(_) => return Err(Error::header("call.async")),
            };
            let squire = match get(5) {
                None => None,
                Some(Value::Text(t)) => Some(t.clone()),
                Some(_) => return Err(Error::header("call.squire")),
            };
            Args::Call {
                path: text(1, "call.path")?,
                body,
                bct: text(3, "call.bct")?,
                is_async,
                squire,
            }
        }
        Op::Options => {
            let known = am
                .iter()
                .all(|(k, _)| matches!(k, Value::Integer(i) if (1..=2).contains(&i128::from(*i))));
            if !known || get(1).is_none() {
                return Err(Error::header("options.args"));
            }
            let identity = match get(2) {
                None => None,
                Some(Value::Text(t)) => Some(t.clone()),
                Some(_) => return Err(Error::header("options.identity")),
            };
            Args::Options {
                path: text(1, "options.path")?,
                identity,
            }
        }
        Op::Enrol | Op::Admin => {
            expect_keys(1, "entry.args")?;
            let entry = match get(1) {
                Some(Value::Bytes(b)) => b.clone(),
                _ => return Err(Error::header("entry")),
            };
            if op == Op::Enrol {
                Args::Enrol { entry }
            } else {
                Args::Admin { entry }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Q3-18: the largest legal `send` (largest envelope, largest body, largest `att`), signed as
    /// a client signs it, fits under `MAX_REQUEST`.
    #[test]
    fn the_largest_legal_send_signed_fits_max_request() {
        use ed25519_dalek::SigningKey;
        use plasma_core_crypto::sign;
        let mut r = base(Args::Send {
            message: Message {
                envelope: vec![0xa5; MAX_ENVELOPE],
                body: Some(vec![0x5a; MAX_BODY as usize]),
            },
        });
        r.snd = "a".repeat(63);
        r.att = Some(vec![0x33; MAX_ATT]);
        let payload = r.encode().unwrap();
        let sk = SigningKey::from_bytes(&[7; 32]);
        let signed = sign::sign1(
            &sk,
            &[9; 16],
            &sign::content_type("req"),
            &plasma_core_crypto::domain(&"b".repeat(63), "req"),
            &payload,
        )
        .unwrap();
        assert!(signed.len() <= MAX_REQUEST, "{} > {}", signed.len(), MAX_REQUEST);
    }

    fn base(args: Args) -> Request {
        Request {
            snd: "heidi".into(),
            nonce: [1; 16],
            ts: 1_800_000_000,
            args,
            att: None,
        }
    }

    #[test]
    fn every_op_round_trips() {
        let all = vec![
            Args::Send {
                message: Message {
                    envelope: vec![0xd2, 0x84],
                    body: Some(vec![1, 2]),
                },
            },
            Args::Pickup {
                channel: Channel::Inbox,
                max: 16,
                wait_ms: 30_000,
            },
            Args::Ack {
                channel: Channel::Sub([7; 16]),
                msg_id: [9; 32],
                delivery: 2,
            },
            Args::Nack {
                channel: Channel::Queue("builds".into()),
                msg_id: [9; 32],
                delivery: 1,
                reason: "busy".into(),
            },
            Args::Hold {
                channel: Channel::Inbox,
                msg_id: [9; 32],
                delivery: 3,
            },
            Args::TxnState { txn: [3; 16] },
            Args::Subscribe {
                pattern: "release.#".into(),
                mode: SubMode::Fanout,
            },
            Args::Unsubscribe { sub_id: [4; 16] },
            Args::Checkin {
                status: Status::Working,
                task_class: "qa_gate".into(),
            },
            Args::InboxSummary,
            Args::SentStatus { peer: "bob".into() },
            Args::AuditKeyInfo,
            Args::AuditKeyPut {
                akid: [4; 16],
                wrapped: vec![1, 2, 3],
            },
            Args::AuditKeyGet { akid: [4; 16] },
            Args::AuditKeyShred {
                akid: [4; 16],
                reason: "lost".into(),
                sigs: vec![("ada".into(), vec![9; 64])],
            },
            Args::AuditGet {
                msg_id: [5; 32],
                reason: "incident".into(),
            },
            Args::AuditWindow {
                since: 100,
                until: 200,
                max: 50,
                reason: "incident".into(),
            },
            Args::AuditImportPut {
                manifest: vec![0xa0],
                rows: vec![vec![1, 2], vec![3]],
            },
            Args::AuditImportSeal {
                head: [6; 32],
                manifest_hash: [7; 32],
                sigs: vec![("ada".into(), vec![9; 64])],
            },
            Args::RegistryGet { subject: "ivan".into() },
            Args::Verify { envelope: vec![0xd2] },
            Args::Enrol {
                entry: vec![0xd8, 0x62],
            },
            Args::Admin {
                entry: vec![0xd8, 0x62],
            },
            Args::LedgerGet { from: 7, to: 263 },
            Args::CheckpointPut {
                note: "plasma-core/b/ledger\n1\nAA==\n\n\u{2014} ck AAAAAAAA\n".into(),
            },
            Args::Call {
                path: "/s/svc/memory/homelab/memory_recall".into(),
                body: b"{}".to_vec(),
                bct: CALL_BCT.into(),
                is_async: Some(false),
                squire: Some("scout-1".into()),
            },
            Args::Options {
                path: "/s/svc/memory/**".into(),
                identity: Some("victor".into()),
            },
            Args::Quiesce {
                slot: "blue".into(),
                session: [3; 16],
                until: 130,
            },
            Args::Unquiesce {
                slot: "green".into(),
                session: [3; 16],
            },
            Args::StatusSet {
                state: Status::Working,
                ref_id: "A-253".into(),
                seq: 7,
            },
            Args::StatusSummary,
            Args::Advance {
                slot: "green".into(),
                epoch: 4,
            },
            Args::Topic {
                action: "topic_create".into(),
                params: vec![0xa0],
            },
        ];
        assert_eq!(all.len(), Op::ALL.len());
        for a in all {
            let r = base(a);
            let b = r.encode().unwrap();
            let r2 = Request::decode(&b).unwrap();
            assert_eq!(r, r2);
            assert_eq!(r2.encode().unwrap(), b);
        }
    }

    #[test]
    fn rules_name_their_field() {
        fn err(r: Request) -> String {
            match r.encode().unwrap_err() {
                Error::BadHeader(s) => s,
                e => panic!("{e}"),
            }
        }
        assert!(
            err(Request {
                snd: "X".into(),
                ..base(Args::InboxSummary)
            })
            .starts_with("snd")
        );
        assert!(
            err(base(Args::Pickup {
                channel: Channel::Inbox,
                max: 17,
                wait_ms: 0
            }))
            .starts_with("pickup.max")
        );
        assert!(
            err(base(Args::Pickup {
                channel: Channel::Inbox,
                max: 1,
                wait_ms: 30_001
            }))
            .starts_with("pickup.wait")
        );
        assert!(
            err(base(Args::Ack {
                channel: Channel::Inbox,
                msg_id: [0; 32],
                delivery: 0
            }))
            .starts_with("ack.delivery")
        );
        assert!(
            err(base(Args::Subscribe {
                pattern: "a.**".into(),
                mode: SubMode::Fanout
            }))
            .starts_with("subscribe.pattern")
        );
        assert!(
            err(base(Args::Checkin {
                status: Status::Idle,
                task_class: "Free text!".into()
            }))
            .starts_with("checkin.task_class")
        );
        let call = |bct: &str, is_async, squire: Option<&str>| {
            base(Args::Call {
                path: "/s/svc/memory/homelab/memory_recall".into(),
                body: vec![],
                bct: bct.into(),
                is_async,
                squire: squire.map(Into::into),
            })
        };
        assert!(err(call("text/plain", None, None)).starts_with("call.bct"));
        assert!(err(call(CALL_BCT, Some(true), None)).starts_with("call.async"));
        for bad in ["", "-a", "A", "a_b", "abcdefghijklmnopqrstuvwxy"] {
            assert!(err(call(CALL_BCT, None, Some(bad))).starts_with("call.squire"), "{bad}");
        }
        assert!(call(CALL_BCT, None, Some("abcdefghijklmnopqrstuvwx")).encode().is_ok());
        assert!(
            err(base(Args::Options {
                path: "/s/svc/memory/**".into(),
                identity: Some("Not An Id".into())
            }))
            .starts_with("options.identity")
        );
        assert_eq!(Channel::parse("sub:zz"), None);
        assert_eq!(Channel::parse("queue:Builds"), None);
        assert_eq!(
            Channel::parse("inbox:heidi"),
            None,
            "inbox takes no id: it is the caller's own"
        );
        // structural: extra arg key, unknown op, wrong arg type
        let r = base(Args::TxnState { txn: [3; 16] });
        let Value::Map(mut m) = r.to_value().unwrap() else {
            unreachable!()
        };
        if let Value::Map(am) = &mut m[5].1 {
            am.push((ikey(2), int(1)));
        }
        let b = canonical::encode(&Value::Map(m)).unwrap();
        assert!(matches!(Request::decode(&b), Err(Error::BadHeader(s)) if s == "txn_state.args"));
        let Value::Map(mut m) = r.to_value().unwrap() else {
            unreachable!()
        };
        m[1].1 = Value::Text("fetch".into());
        let b = canonical::encode(&Value::Map(m)).unwrap();
        assert!(matches!(Request::decode(&b), Err(Error::BadHeader(s)) if s == "op"));
    }

    #[test]
    fn the_service_ops_do_not_exist_while_the_switch_is_off() {
        let call = base(Args::Call {
            path: "/s/svc/memory/homelab/memory_recall".into(),
            body: b"{}".to_vec(),
            bct: CALL_BCT.into(),
            is_async: None,
            squire: None,
        })
        .encode()
        .unwrap();
        let options = base(Args::Options {
            path: "/s/svc/memory/**".into(),
            identity: None,
        })
        .encode()
        .unwrap();
        // an op name the protocol never had: the reference answer
        let mut v = base(Args::InboxSummary).to_value().unwrap();
        if let Value::Map(m) = &mut v {
            m[1].1 = Value::Text("no_such_op".into());
        }
        let unknown = canonical::encode(&v).unwrap();
        let reference = Request::decode_gated(&unknown, false).unwrap_err().to_string();
        for b in [&call, &options] {
            assert!(Request::decode_gated(b, true).is_ok());
            assert_eq!(Request::decode_gated(b, false).unwrap_err().to_string(), reference);
        }
        // off, the arguments are never looked at: a malformed call is the same unknown op
        let mut bad = base(Args::Options {
            path: "/s/svc/memory/**".into(),
            identity: None,
        })
        .to_value()
        .unwrap();
        if let Value::Map(m) = &mut bad {
            m[5].1 = Value::Map(vec![(ikey(9), Value::Null)]);
        }
        let bad = canonical::encode(&bad).unwrap();
        assert_eq!(Request::decode_gated(&bad, false).unwrap_err().to_string(), reference);
        assert!(
            Request::decode_gated(&bad, true)
                .unwrap_err()
                .to_string()
                .contains("options.args")
        );
    }

    #[test]
    fn registry_get_takes_a_record_subject() {
        let get = |subject: &str| {
            base(Args::RegistryGet {
                subject: subject.into(),
            })
            .validate()
        };
        for s in [
            "ivan",
            "admins",
            "svc-switch",
            "svc:memory",
            "rule:agents-memory",
            "group:agents",
            "a.*.b",
        ] {
            assert!(get(s).is_ok(), "{s}");
        }
        // a prefix alone, an unknown prefix, a name the record grammar refuses
        for s in ["svc:", "rule:", "group:", "key:memory", "svc:Memory", "svc:a:b", ""] {
            assert!(get(s).is_err(), "{s}");
        }
    }

    #[test]
    fn call_arguments_are_a_closed_set() {
        let v = |extra: Vec<(Value, Value)>, drop: Option<i128>| {
            let mut args = vec![
                (ikey(1), Value::Text("/s/svc/memory/homelab/memory_recall".into())),
                (ikey(2), Value::Bytes(vec![])),
                (ikey(3), Value::Text(CALL_BCT.into())),
            ];
            args.retain(|(k, _)| Some(k) != drop.map(ikey).as_ref());
            args.extend(extra);
            let mut r = base(Args::InboxSummary).to_value().unwrap();
            if let Value::Map(m) = &mut r {
                m[1].1 = Value::Text("call".into());
                m[5].1 = Value::Map(args);
            }
            canonical::encode(&r).unwrap()
        };
        assert!(Request::decode(&v(vec![], None)).is_ok());
        for k in 1..=3 {
            assert!(
                Request::decode(&v(vec![], Some(k)))
                    .unwrap_err()
                    .to_string()
                    .contains("call.args")
            );
        }
        let e = Request::decode(&v(vec![(ikey(6), Value::Null)], None)).unwrap_err();
        assert!(e.to_string().contains("call.args"), "{e}");
        let e = Request::decode(&v(vec![(ikey(4), int(0))], None)).unwrap_err();
        assert!(e.to_string().contains("call.async"), "{e}");
        let e = Request::decode(&v(vec![(ikey(5), Value::Bytes(vec![1]))], None)).unwrap_err();
        assert!(e.to_string().contains("call.squire"), "{e}");
    }
}
