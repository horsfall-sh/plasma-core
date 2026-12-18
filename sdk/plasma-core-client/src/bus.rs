// SPDX-License-Identifier: AGPL-3.0-only

//! The bus link shared by every client of the bus (design D16): `POST /v1/<op>` with a signed
//! §7 request, a §13 CBOR reply. The sidecar and the checkpoint signer both use this; the trait
//! lets their logic run against an in-process bus in tests.

use ciborium::Value;
use core::fmt;
use ed25519_dalek::{SigningKey, VerifyingKey};
use plasma_core_crypto::sign;
use plasma_core_proto::registry::{cose_key_ed25519, kid_of};
use plasma_core_proto::request::{Args, Request};

#[derive(Debug)]
pub enum Error {
    /// Transport failure (no reply, or an unreadable one).
    Http(String),
    /// A reply that does not have the §13 shape: the bus (or something answering as it) was
    /// reached, and what came back cannot be read.
    Reply(String),
    /// This process could not get random bytes for a nonce. Local; nothing was sent.
    Rng(String),
    /// The bus answered with an error code.
    Bus {
        code: String,
        detail: String,
    },
    Proto(plasma_core_proto::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Http(m) => write!(f, "http: {m}"),
            Error::Reply(m) => write!(f, "reply: {m}"),
            Error::Rng(m) => write!(f, "rng: {m}"),
            Error::Bus { code, detail } => write!(f, "bus: {code}: {detail}"),
            Error::Proto(e) => write!(f, "protocol: {e}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<plasma_core_proto::Error> for Error {
    fn from(e: plasma_core_proto::Error) -> Self {
        Error::Proto(e)
    }
}
impl From<plasma_core_crypto::Error> for Error {
    fn from(e: plasma_core_crypto::Error) -> Self {
        Error::Proto(e.into())
    }
}

pub trait BusLink {
    /// Post a signed request to `/v1/<op>` and return the raw reply body, whatever the status.
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, Error>;

    /// Whether the most recent [`call`](BusLink::call) reached the bus at the transport level.
    ///
    /// `None` means this link does not track it, and a caller must not claim either way — a
    /// link that cannot tell is not the same as a bus that is up. `summary` reports the
    /// optimistic reading (nothing has failed yet); what makes this authoritative is the
    /// degraded-mode bookkeeping in M4 step 6 (A4.7).
    fn last_reachable(&self) -> Option<bool> {
        None
    }
}

/// Plain HTTP over `ureq`. TLS (or mTLS) between a client and the bus is a deployment duty
/// (threat-model B2); every client verifies what it receives anyway (§7.5).
pub struct HttpLink {
    base: String,
    agent: ureq::Agent,
    /// Transport outcome of the last `call`: `Some(false)` only for [`Error::Http`], since a
    /// bus that answers with an error code *is* reachable.
    reachable: std::cell::Cell<Option<bool>>,
}

impl HttpLink {
    pub fn new(base: &str) -> HttpLink {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(std::time::Duration::from_secs(60)))
            // The bus address is the only peer. A redirect is never followed: followed, it
            // sends the signed request to a second host the caller never named. Unfollowed, a
            // 3xx is a reply that is not a bus reply. And no proxy is taken from the environment.
            .max_redirects(0)
            .proxy(None)
            .build();
        HttpLink {
            base: base.trim_end_matches('/').to_string(),
            reachable: std::cell::Cell::new(None),
            agent: config.into(),
        }
    }
}

impl BusLink for HttpLink {
    fn call(&mut self, op: &str, request: &[u8]) -> Result<Vec<u8>, Error> {
        let url = format!("{}/v1/{op}", self.base);
        let out = (|| {
            let mut resp = self
                .agent
                .post(&url)
                .header("content-type", "application/cbor")
                .send(request)
                .map_err(|e| Error::Http(e.to_string()))?;
            resp.body_mut().read_to_vec().map_err(|e| Error::Http(e.to_string()))
        })();
        // An error *code* from the bus still proves the bus is there; only a transport failure
        // says otherwise, and that is the only case `Error::Http` covers here.
        self.reachable.set(Some(!matches!(out, Err(Error::Http(_)))));
        out
    }

    fn last_reachable(&self) -> Option<bool> {
        self.reachable.get()
    }
}

/// An enrolled identity's request-signing key: the name, the Ed25519 key and its kid. The key
/// stays inside this crate (keys.rs: nothing returns seed bytes); a caller gets the name, the
/// kid, the public key and the signatures this type makes.
///
/// ```compile_fail
/// fn leak(id: &plasma_core_client::bus::Identity) -> [u8; 32] {
///     id.sk.to_bytes() // crate-private
/// }
/// ```
pub struct Identity {
    pub(crate) name: String,
    pub(crate) sk: SigningKey,
    pub(crate) kid: [u8; 16],
}

impl Identity {
    pub fn new(name: &str, sk: SigningKey) -> Identity {
        let kid = kid_of(&cose_key_ed25519(&sk.verifying_key().to_bytes()));
        Identity {
            name: name.to_string(),
            sk,
            kid,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn kid(&self) -> [u8; 16] {
        self.kid
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.sk.verifying_key()
    }

    /// A raw Ed25519 signature over `msg`, for a detached approval made out of band (the A-283
    /// `audit_import_seal` admin signatures). Not a request: the caller picks the bytes, so it
    /// must be a domain-separated payload such as `plasma_core_proto::import::seal_signed`.
    pub fn sign_raw(&self, msg: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer as _;
        self.sk.sign(msg).to_bytes()
    }

    /// A proof of possession by this signing key for enrolment or rotation (§9.2).
    pub fn pop(&self, kid_kem: &[u8; 16], ts: i64, bus_id: &str) -> Result<Vec<u8>, Error> {
        Ok(plasma_core_proto::registry::make_pop(
            &self.sk, &self.name, &self.kid, kid_kem, ts, bus_id,
        )?)
    }
}

/// A signed §7 request from `identity` with a fresh random nonce (§7.2).
pub fn sign_request(identity: &Identity, bus_id: &str, args: Args, now: i64) -> Result<Vec<u8>, Error> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| Error::Rng(e.to_string()))?;
    let r = Request {
        snd: identity.name.clone(),
        nonce,
        ts: now,
        args,
        att: None,
    };
    // A-253: a status set is signed under its own domain label; every other op under `req`
    let purpose = plasma_core_proto::request::request_purpose(r.op());
    Ok(sign::sign1(
        &identity.sk,
        &identity.kid,
        &sign::content_type("req"),
        &plasma_core_crypto::domain(bus_id, purpose),
        &r.encode()?,
    )?)
}

/// A parsed `{1: ok, 2: result | error}` reply (§13).
pub struct Reply {
    pub ok: bool,
    pub body: Value,
}

pub fn field(m: &[(Value, Value)], k: i128) -> Option<&Value> {
    m.iter()
        .find(|(kk, _)| matches!(kk, Value::Integer(i) if i128::from(*i) == k))
        .map(|(_, v)| v)
}

pub fn parse_reply(bytes: &[u8]) -> Result<Reply, Error> {
    let v: Value = ciborium::de::from_reader(bytes).map_err(|e| Error::Reply(format!("cbor: {e}")))?;
    let Value::Map(m) = v else {
        return Err(Error::Reply("not a map".into()));
    };
    let ok = match field(&m, 1) {
        Some(Value::Bool(b)) => *b,
        _ => return Err(Error::Reply("no ok flag".into())),
    };
    let body = field(&m, 2).cloned().ok_or_else(|| Error::Reply("no body".into()))?;
    Ok(Reply { ok, body })
}

/// The result of an ok reply, or the bus's error as [`Error::Bus`].
pub fn check(reply: Reply) -> Result<Value, Error> {
    if reply.ok {
        return Ok(reply.body);
    }
    let Value::Map(m) = &reply.body else {
        return Err(Error::Reply("error body is not a map".into()));
    };
    let text = |k: i128| field(m, k).and_then(|v| v.as_text()).unwrap_or("").to_string();
    Err(Error::Bus {
        code: text(1),
        detail: text(2),
    })
}

pub fn uint(m: &[(Value, Value)], k: i128, what: &str) -> Result<u64, Error> {
    match field(m, k) {
        Some(Value::Integer(i)) => u64::try_from(i128::from(*i)).map_err(|_| Error::Reply(format!("{what}: range"))),
        _ => Err(Error::Reply(format!("{what}: missing"))),
    }
}

/// `call` + `parse_reply` + `check` in one step.
pub fn request<L: BusLink>(link: &mut L, op: &str, signed: &[u8]) -> Result<Value, Error> {
    check(parse_reply(&link.call(op, signed)?)?)
}
