// SPDX-License-Identifier: AGPL-3.0-only

//! A-139 S2: `/v1/info`, the backend says what it is.
//!
//! The op is read-only and gated by a bearer token (`info_token` Spin variable, fail-closed when
//! unset or empty). Unauthenticated or malformed callers are refused with a fixed-label error
//! before the store is opened or any internal metadata is assembled: no nonce, no counter row, no
//! flush, no timer. Health is the HTTP status: an authenticated request answers only after the
//! deployment config has loaded and the store has opened and passed its schema gate, so 200 means
//! "a real request would get a store"; a fault before that is the usual fixed-label refusal
//! (Q3-12). The answer is never gated by a quiesce.
//!
//! POST answers CBOR like every other op. GET (info only) answers JSON with the same keys: the
//! swap driver is Go stdlib only, and a read-only answer loses nothing as JSON. Keys:
//!
//! | key | value |
//! |---|---|
//! | `crate_version` | the workspace version (S22: one version everywhere) |
//! | `wire_major` | [`plasma_core_crypto::PROTOCOL_VERSION`] |
//! | `bus_id` | the deployment's `bus_id` |
//! | `slot` | `blue`, `green`, or null when unset |
//! | `store_schema` | [`plasma_core_store::sql::SCHEMA_V`], the schema the store gate enforces |
//! | `quiesced` | true while a quiesce of this slot is in force |
//! | `quiesce_until` | the quiesce's end (unix seconds), or null when none is in force |
//! | `build` | the build id baked in at compile time (`PLASMA_CORE_BUILD`), or null |
//!
//! Public trust values (order ee293b40a74b), for the switch tool to compare between the slots.
//! Each is present only when it is known: an unknown value is OMITTED, never defaulted. A
//! fingerprint is the hex SHA-256 of the raw 32-byte Ed25519 public key.
//!
//! | key | value |
//! |---|---|
//! | `ledger_key_fp` | of the ledger key this process loaded |
//! | `checkpoint_key_fp` | of the pinned checkpoint key this process loaded |
//! | `witness_key_fps` | of the pinned witness keys this process loaded, sorted |
//! | `admin_fps` | of the current admin set, from the `admins` chain verified at read time, sorted |
//! | `admin_threshold` | that set's threshold |
//! | `admins_seq` | the number of entries in the `admins` chain |
//! | `admins_head` | hex entry hash of the chain's last entry |
//!
//! A null `build` is never a match: the driver's blue/green identity check fails closed on it,
//! so the release pipeline must set `PLASMA_CORE_BUILD`.

use crate::bus::Response;
use ciborium::Value;
use plasma_core_proto::registry;

/// The ops the component answers on GET as well as POST: a Kubernetes `httpGet` probe cannot
/// POST, and a Spin pod has no exec probe.
pub const GET_OPS: &[&str] = &["info"];

/// Maximum body size accepted on `POST /v1/info` (empty body or `{}` CBOR map).
pub const MAX_INFO_BODY: usize = 64;

/// Constant-time equality over SHA-256 digests so neither token bytes nor length leak via timing.
fn ct_token_eq(presented: &str, expected: &str) -> bool {
    let a = plasma_core_crypto::hash::sha256(presented.as_bytes());
    let b = plasma_core_crypto::hash::sha256(expected.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn unauthorized() -> (http::StatusCode, Response) {
    (
        http::StatusCode::UNAUTHORIZED,
        Response::error("acl_denied", "info", None),
    )
}

/// Gate a `/v1/info` request before touching the store or exposing any internal metadata.
///
/// Fails closed:
/// - Non-GET/POST methods return `405 Method Not Allowed`.
/// - Missing/empty configured `expected_token` or missing/duplicate/malformed/mismatched
///   `Authorization: Bearer <token>` header returns `401 Unauthorized` (`acl_denied`).
/// - Any query string returns `400 Bad Request` (`bad_header`).
/// - `GET` with `Transfer-Encoding` or non-zero/malformed/duplicate `Content-Length` returns
///   `400 Bad Request` (`bad_header`).
/// - `POST` with duplicate `Content-Length` returns `400`, and unreadable or over-ceiling
///   `Content-Length` returns `413 Payload Too Large` (`body_too_large`).
pub fn authorize_request(
    method: &http::Method,
    query: Option<&str>,
    headers: &http::HeaderMap,
    expected_token: Option<&str>,
) -> Result<(), (http::StatusCode, Response)> {
    if *method != http::Method::GET && *method != http::Method::POST {
        return Err((
            http::StatusCode::METHOD_NOT_ALLOWED,
            Response::error("bad_header", "GET or POST only", None),
        ));
    }
    let mut auth = headers.get_all(http::header::AUTHORIZATION).iter();
    let Some(first) = auth.next() else {
        return Err(unauthorized());
    };
    if auth.next().is_some() {
        return Err(unauthorized());
    }
    let Ok(raw) = first.to_str() else {
        return Err(unauthorized());
    };
    let Some(presented) = raw.strip_prefix("Bearer ") else {
        return Err(unauthorized());
    };
    if presented.is_empty() || presented.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(unauthorized());
    }
    let Some(expected) = expected_token.filter(|t| !t.is_empty()) else {
        return Err(unauthorized());
    };
    if !ct_token_eq(presented, expected) {
        return Err(unauthorized());
    }
    if query.is_some() {
        return Err((
            http::StatusCode::BAD_REQUEST,
            Response::error("bad_header", "query", None),
        ));
    }
    if *method == http::Method::GET {
        if headers.contains_key(http::header::TRANSFER_ENCODING) {
            return Err((
                http::StatusCode::BAD_REQUEST,
                Response::error("bad_header", "body", None),
            ));
        }
        let mut cl = headers.get_all(http::header::CONTENT_LENGTH).iter();
        if let Some(first) = cl.next()
            && (cl.next().is_some() || first.to_str().ok().and_then(|v| v.trim().parse::<u64>().ok()) != Some(0))
        {
            return Err((
                http::StatusCode::BAD_REQUEST,
                Response::error("bad_header", "body", None),
            ));
        }
    } else {
        crate::http_map::check_content_length(headers, MAX_INFO_BODY as u64)?;
    }
    Ok(())
}

/// Validate the body bytes of an authenticated `/v1/info` request.
///
/// `GET` must carry an empty body. `POST` accepts an empty body or the canonical empty CBOR map
/// (`0xa0`) up to [`MAX_INFO_BODY`] bytes; any other payload is refused.
pub fn validate_body(method: &http::Method, body: &[u8]) -> Result<(), (http::StatusCode, Response)> {
    if *method == http::Method::GET {
        if !body.is_empty() {
            return Err((
                http::StatusCode::BAD_REQUEST,
                Response::error("bad_header", "body", None),
            ));
        }
        return Ok(());
    }
    if body.len() > MAX_INFO_BODY {
        return Err((
            http::StatusCode::PAYLOAD_TOO_LARGE,
            Response::error("body_too_large", "request", None),
        ));
    }
    if !body.is_empty() && body != [0xa0] {
        return Err((http::StatusCode::BAD_REQUEST, Response::error("bad_cbor", "body", None)));
    }
    Ok(())
}

/// The build id, when the build set `PLASMA_CORE_BUILD`.
pub const BUILD: Option<&str> = option_env!("PLASMA_CORE_BUILD");

/// The fingerprint of a public key.
pub fn fingerprint(public: &[u8; 32]) -> String {
    hex::encode(plasma_core_crypto::hash::sha256(public))
}

/// The current admin set, as the verified `admins` chain gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminInfo {
    pub fps: Vec<String>,
    pub threshold: u64,
    pub seq: u64,
    pub head: String,
}

impl AdminInfo {
    /// `None` for a chain that is empty or does not verify from the pinned bootstrap entry.
    pub fn from_chain(entries: &[Vec<u8>], pin: &[u8; 32], bus_id: &str) -> Option<AdminInfo> {
        let sets = registry::verify_admins_chain(entries, pin, bus_id).ok()?;
        let current = sets.last()?;
        let mut fps: Vec<String> = current.members.iter().map(|(_, _, pk)| fingerprint(pk)).collect();
        fps.sort();
        Some(AdminInfo {
            fps,
            threshold: current.t,
            seq: entries.len() as u64,
            head: hex::encode(registry::entry_hash(entries.last()?)),
        })
    }

    /// Like [`Self::from_chain`], but distinguishes an empty (unbootstrapped) chain (`Ok(None)`)
    /// from a non-empty chain that fails verification (`Err`), so `/v1/info` fails closed on a
    /// tampered or corrupted `admins` chain instead of answering 200 with admin fields omitted.
    pub fn from_chain_checked(
        entries: &[Vec<u8>],
        pin: &[u8; 32],
        bus_id: &str,
    ) -> Result<Option<AdminInfo>, &'static str> {
        if entries.is_empty() {
            return Ok(None);
        }
        Self::from_chain(entries, pin, bus_id)
            .map(Some)
            .ok_or("admins chain does not verify")
    }
}

/// The public trust values of a backend; each is absent when unknown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Trust {
    pub ledger_key_fp: Option<String>,
    pub checkpoint_key_fp: Option<String>,
    pub witness_key_fps: Vec<String>,
    pub admins: Option<AdminInfo>,
}

/// What a backend is, as `/v1/info` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub bus_id: String,
    pub slot: Option<String>,
    /// The end of this slot's quiesce, when one is in force.
    pub quiesce_until: Option<i64>,
    /// A-167: the store fence as (active slot, epoch); absent when unarmed or unread.
    pub fence: Option<(String, u64)>,
    /// A-167: when the driver store token moved the fence back; absent otherwise.
    pub fence_flipback_at: Option<i64>,
    pub trust: Trust,
}

impl Info {
    /// `quiesce_until` is the end of this slot's quiesce row, if any; a row whose end is not
    /// after `now` has expired and reads as no quiesce.
    pub fn new(bus_id: &str, slot: Option<&str>, quiesce_until: Option<i64>, now: i64) -> Info {
        Info {
            bus_id: bus_id.to_string(),
            slot: slot.map(str::to_string),
            quiesce_until: quiesce_until.filter(|&u| u > now),
            fence: None,
            fence_flipback_at: None,
            trust: Trust::default(),
        }
    }

    /// The fence and trust keys that are known, in the order the table lists them.
    fn known_fields(&self) -> Vec<(&'static str, Value)> {
        let t = &self.trust;
        let texts = |l: &[String]| Value::Array(l.iter().map(|s| Value::Text(s.clone())).collect());
        let mut out = Vec::new();
        if let Some((slot, epoch)) = &self.fence {
            out.push(("fence_slot", Value::Text(slot.clone())));
            out.push(("fence_epoch", Value::Integer((*epoch).into())));
        }
        if let Some(at) = self.fence_flipback_at {
            out.push(("fence_flipback_at", Value::Integer(at.into())));
        }
        if let Some(fp) = &t.ledger_key_fp {
            out.push(("ledger_key_fp", Value::Text(fp.clone())));
        }
        if let Some(fp) = &t.checkpoint_key_fp {
            out.push(("checkpoint_key_fp", Value::Text(fp.clone())));
        }
        if !t.witness_key_fps.is_empty() {
            out.push(("witness_key_fps", texts(&t.witness_key_fps)));
        }
        if let Some(a) = &t.admins {
            out.push(("admin_fps", texts(&a.fps)));
            out.push(("admin_threshold", Value::Integer(a.threshold.into())));
            out.push(("admins_seq", Value::Integer(a.seq.into())));
            out.push(("admins_head", Value::Text(a.head.clone())));
        }
        out
    }

    /// The answer as the POST (CBOR) envelope carries it.
    pub fn response(&self) -> Response {
        let text = |s: &str| Value::Text(s.into());
        let opt = |s: Option<&str>| s.map_or(Value::Null, text);
        let mut fields = vec![
            (text("crate_version"), text(env!("CARGO_PKG_VERSION"))),
            (
                text("wire_major"),
                Value::Integer(plasma_core_crypto::PROTOCOL_VERSION.into()),
            ),
            (text("bus_id"), text(&self.bus_id)),
            (text("slot"), opt(self.slot.as_deref())),
            (
                text("store_schema"),
                Value::Integer(plasma_core_store::sql::SCHEMA_V.into()),
            ),
            (text("quiesced"), Value::Bool(self.quiesce_until.is_some())),
            (
                text("quiesce_until"),
                self.quiesce_until.map_or(Value::Null, |u| Value::Integer(u.into())),
            ),
            (text("build"), opt(BUILD)),
        ];
        fields.extend(self.known_fields().into_iter().map(|(k, v)| (text(k), v)));
        Response::result(Value::Map(fields))
    }

    /// The answer as GET carries it: the same keys and values, as one JSON object.
    pub fn json(&self) -> Vec<u8> {
        let mut out = serde_json::json!({
            "crate_version": env!("CARGO_PKG_VERSION"),
            "wire_major": plasma_core_crypto::PROTOCOL_VERSION,
            "bus_id": self.bus_id,
            "slot": self.slot,
            "store_schema": plasma_core_store::sql::SCHEMA_V,
            "quiesced": self.quiesce_until.is_some(),
            "quiesce_until": self.quiesce_until,
            "build": BUILD,
        });
        // these values are text, text lists, and integers (signed timestamps or unsigned counts)
        let plain = |v: &Value| match v {
            Value::Text(s) => serde_json::json!(s),
            Value::Integer(i) => i64::try_from(*i)
                .map(|n| serde_json::json!(n))
                .or_else(|_| u64::try_from(*i).map(|n| serde_json::json!(n)))
                .unwrap_or(serde_json::Value::Null),
            Value::Array(l) => serde_json::json!(l.iter().filter_map(Value::as_text).collect::<Vec<_>>()),
            _ => serde_json::Value::Null,
        };
        for (k, v) in self.known_fields() {
            out[k] = plain(&v);
        }
        out.to_string().into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_map::status_for;

    fn answer(bus_id: &str, slot: Option<&str>, until: Option<i64>, now: i64) -> Response {
        Info::new(bus_id, slot, until, now).response()
    }

    fn field<'a>(r: &'a Response, k: &str) -> &'a Value {
        let Value::Map(m) = &r.body else { panic!("not a map") };
        let hits: Vec<_> = m.iter().filter(|(key, _)| *key == Value::Text(k.into())).collect();
        assert_eq!(hits.len(), 1, "{k} once");
        &hits[0].1
    }

    /// ee293b40a74b: a verified chain gives the admin set; a wrong pin or no chain gives nothing,
    /// and what is unknown is not sent.
    #[test]
    fn trust_values_are_sent_only_when_known() {
        let adm = crate::testkit::admins("b", 1);
        let chain = vec![adm.bootstrap.clone()];
        let pin = registry::entry_hash(&adm.bootstrap);
        let admins = AdminInfo::from_chain(&chain, &pin, "b").unwrap();
        assert_eq!((admins.fps.len(), admins.seq), (2, 1));
        assert_eq!(admins.head, hex::encode(pin));
        assert_eq!(AdminInfo::from_chain(&chain, &[0; 32], "b"), None);
        assert_eq!(AdminInfo::from_chain(&[], &pin, "b"), None);

        let mut info = Info::new("b", None, None, 0);
        info.trust.ledger_key_fp = Some(fingerprint(&[7; 32]));
        info.trust.admins = Some(admins.clone());
        let r = info.response();
        assert_eq!(field(&r, "admin_threshold"), &Value::Integer(admins.threshold.into()));
        let j: serde_json::Value = serde_json::from_slice(&info.json()).unwrap();
        assert_eq!(j["admin_fps"], serde_json::json!(admins.fps));
        assert_eq!(j["ledger_key_fp"], serde_json::json!(fingerprint(&[7; 32])));
        assert!(j.get("checkpoint_key_fp").is_none() && j.get("witness_key_fps").is_none());
    }

    /// A-167: the route follows the fence row, so both forms carry it, and neither when unarmed.
    #[test]
    fn the_fence_is_sent_only_when_armed() {
        let mut info = Info::new("b", Some("green"), None, 0);
        let j: serde_json::Value = serde_json::from_slice(&info.json()).unwrap();
        assert!(j.get("fence_slot").is_none() && j.get("fence_epoch").is_none());
        info.fence = Some(("blue".to_string(), 3));
        let r = info.response();
        assert_eq!(field(&r, "fence_slot"), &Value::Text("blue".into()));
        assert_eq!(field(&r, "fence_epoch"), &Value::Integer(3.into()));
        let j: serde_json::Value = serde_json::from_slice(&info.json()).unwrap();
        assert_eq!(
            (&j["fence_slot"], &j["fence_epoch"]),
            (&serde_json::json!("blue"), &serde_json::json!(3))
        );
    }

    /// S2: every field the driver checks is there, by name, with the right value.
    #[test]
    fn info_reports_what_the_backend_is() {
        let r = answer("bus-1", Some("green"), None, 100);
        assert!(r.ok);
        assert_eq!(status_for(&r), 200);
        assert_eq!(
            field(&r, "crate_version"),
            &Value::Text(env!("CARGO_PKG_VERSION").into())
        );
        assert_eq!(field(&r, "wire_major"), &Value::Integer(1.into()));
        assert_eq!(field(&r, "bus_id"), &Value::Text("bus-1".into()));
        assert_eq!(field(&r, "slot"), &Value::Text("green".into()));
        assert_eq!(
            field(&r, "store_schema"),
            &Value::Integer(plasma_core_store::sql::SCHEMA_V.into())
        );
        assert_eq!(field(&r, "quiesced"), &Value::Bool(false));
        assert_eq!(field(&r, "quiesce_until"), &Value::Null);
        let Value::Map(m) = &r.body else { unreachable!() };
        assert_eq!(m.len(), 8, "no field beyond the documented eight");
    }

    /// A-161: the wire major is the crate's MAJOR, so the two can never disagree in a release.
    #[test]
    fn wire_major_is_the_crate_major() {
        let major: u64 = env!("CARGO_PKG_VERSION").split('.').next().unwrap().parse().unwrap();
        assert_eq!(major, plasma_core_crypto::PROTOCOL_VERSION);
    }

    /// An unset slot is null, never a guessed default.
    #[test]
    fn unset_slot_is_null() {
        assert_eq!(field(&answer("b", None, None, 0), "slot"), &Value::Null);
    }

    /// A quiesce row in force shows; one whose end has come reads as none (it expired).
    #[test]
    fn quiesce_shows_until_it_expires() {
        let r = answer("b", Some("blue"), Some(130), 100);
        assert_eq!(field(&r, "quiesced"), &Value::Bool(true));
        assert_eq!(field(&r, "quiesce_until"), &Value::Integer(130.into()));
        for now in [130, 131] {
            let r = answer("b", Some("blue"), Some(130), now);
            assert_eq!(field(&r, "quiesced"), &Value::Bool(false), "now={now}");
            assert_eq!(field(&r, "quiesce_until"), &Value::Null, "now={now}");
        }
    }

    /// The answer is canonical CBOR in the usual {1: ok, 2: body} envelope, and decodes back.
    #[test]
    fn answer_round_trips_as_cbor() {
        let bytes = answer("b", Some("blue"), Some(5), 1).to_cbor();
        let v: Value = ciborium::from_reader(&bytes[..]).unwrap();
        let Value::Map(m) = v else { panic!("envelope") };
        assert_eq!(m[0], (Value::Integer(1.into()), Value::Bool(true)));
    }

    /// GET's JSON carries the same eight keys and values as POST's CBOR, nothing more.
    #[test]
    fn json_matches_cbor_key_for_key() {
        for info in [
            Info::new("bus-1", Some("blue"), Some(9), 1),
            Info::new("b", None, None, 1),
        ] {
            let j: serde_json::Value = serde_json::from_slice(&info.json()).unwrap();
            let obj = j.as_object().unwrap();
            let r = info.response();
            let Value::Map(m) = &r.body else { unreachable!() };
            assert_eq!(obj.len(), m.len());
            for (k, v) in m {
                let Value::Text(k) = k else { panic!("text keys") };
                let want = match v {
                    Value::Text(s) => serde_json::json!(s),
                    Value::Integer(i) => serde_json::json!(i128::from(*i) as i64),
                    Value::Bool(b) => serde_json::json!(b),
                    Value::Null => serde_json::Value::Null,
                    other => panic!("{k}: unexpected {other:?}"),
                };
                assert_eq!(obj.get(k), Some(&want), "{k}");
            }
        }
    }

    /// Only info answers a GET.
    #[test]
    fn only_info_answers_get() {
        assert_eq!(GET_OPS, &["info"]);
    }

    fn bearer_headers(tok: &str) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        h.insert(http::header::AUTHORIZATION, format!("Bearer {tok}").parse().unwrap());
        h
    }

    #[test]
    fn info_fails_closed_when_token_unset_or_empty() {
        let empty = http::HeaderMap::new();
        let with_auth = bearer_headers("anything");
        for expected in [None, Some("")] {
            for headers in [&empty, &with_auth] {
                let (status, r) = authorize_request(&http::Method::GET, None, headers, expected).unwrap_err();
                assert_eq!(status, http::StatusCode::UNAUTHORIZED);
                assert_eq!(r.code().as_deref(), Some("acl_denied"));
            }
        }
    }

    #[test]
    fn info_refuses_unauthenticated_and_malformed_auth_headers() {
        let cases: Vec<http::HeaderMap> = vec![
            http::HeaderMap::new(),
            {
                let mut h = http::HeaderMap::new();
                h.insert(http::header::AUTHORIZATION, "Basic dXNlcjpwYXNz".parse().unwrap());
                h
            },
            {
                let mut h = http::HeaderMap::new();
                h.insert(http::header::AUTHORIZATION, "bearer secret".parse().unwrap());
                h
            },
            {
                let mut h = http::HeaderMap::new();
                h.insert(http::header::AUTHORIZATION, "Bearer ".parse().unwrap());
                h
            },
            {
                let mut h = http::HeaderMap::new();
                h.insert(http::header::AUTHORIZATION, "Bearer secret extra".parse().unwrap());
                h
            },
            bearer_headers("wrong"),
            {
                let mut h = http::HeaderMap::new();
                h.append(http::header::AUTHORIZATION, "Bearer secret".parse().unwrap());
                h.append(http::header::AUTHORIZATION, "Bearer secret".parse().unwrap());
                h
            },
            {
                let mut h = http::HeaderMap::new();
                h.insert(
                    http::header::AUTHORIZATION,
                    http::HeaderValue::from_bytes(b"Bearer \xff\xfe").unwrap(),
                );
                h
            },
        ];
        for headers in cases {
            let (status, r) = authorize_request(&http::Method::GET, None, &headers, Some("secret")).unwrap_err();
            assert_eq!(status, http::StatusCode::UNAUTHORIZED);
            assert_eq!(r.code().as_deref(), Some("acl_denied"));
        }
    }

    #[test]
    fn info_refuses_malformed_requests_even_when_authenticated() {
        let auth = bearer_headers("secret");

        let (status, r) = authorize_request(&http::Method::PUT, None, &auth, Some("secret")).unwrap_err();
        assert_eq!(status, http::StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(r.code().as_deref(), Some("bad_header"));

        for q in [Some(""), Some("a=1")] {
            let (status, r) = authorize_request(&http::Method::GET, q, &auth, Some("secret")).unwrap_err();
            assert_eq!(status, http::StatusCode::BAD_REQUEST);
            assert_eq!(r.code().as_deref(), Some("bad_header"));
        }

        let mut get_te = auth.clone();
        get_te.insert(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        let (status, _) = authorize_request(&http::Method::GET, None, &get_te, Some("secret")).unwrap_err();
        assert_eq!(status, http::StatusCode::BAD_REQUEST);

        for bad_cl in ["1", "abc"] {
            let mut get_cl = auth.clone();
            get_cl.insert(http::header::CONTENT_LENGTH, bad_cl.parse().unwrap());
            let (status, _) = authorize_request(&http::Method::GET, None, &get_cl, Some("secret")).unwrap_err();
            assert_eq!(status, http::StatusCode::BAD_REQUEST);
        }

        let mut get_dup_cl = auth.clone();
        get_dup_cl.append(http::header::CONTENT_LENGTH, "0".parse().unwrap());
        get_dup_cl.append(http::header::CONTENT_LENGTH, "0".parse().unwrap());
        let (status, _) = authorize_request(&http::Method::GET, None, &get_dup_cl, Some("secret")).unwrap_err();
        assert_eq!(status, http::StatusCode::BAD_REQUEST);

        let mut post_big = auth.clone();
        post_big.insert(
            http::header::CONTENT_LENGTH,
            (MAX_INFO_BODY + 1).to_string().parse().unwrap(),
        );
        let (status, r) = authorize_request(&http::Method::POST, None, &post_big, Some("secret")).unwrap_err();
        assert_eq!(status, http::StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(r.code().as_deref(), Some("body_too_large"));
    }

    #[test]
    fn info_validates_request_body_for_get_and_post() {
        assert!(validate_body(&http::Method::GET, b"").is_ok());
        assert_eq!(
            validate_body(&http::Method::GET, b"x").unwrap_err().0,
            http::StatusCode::BAD_REQUEST
        );

        assert!(validate_body(&http::Method::POST, b"").is_ok());
        assert!(validate_body(&http::Method::POST, &[0xa0]).is_ok());
        let (status, r) = validate_body(&http::Method::POST, b"garbage").unwrap_err();
        assert_eq!(status, http::StatusCode::BAD_REQUEST);
        assert_eq!(r.code().as_deref(), Some("bad_cbor"));

        let oversized = vec![0u8; MAX_INFO_BODY + 1];
        let (status, r) = validate_body(&http::Method::POST, &oversized).unwrap_err();
        assert_eq!(status, http::StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(r.code().as_deref(), Some("body_too_large"));
    }

    #[test]
    fn info_accepts_valid_bearer_get_and_post() {
        let auth = bearer_headers("secret-token-123");
        assert!(authorize_request(&http::Method::GET, None, &auth, Some("secret-token-123")).is_ok());
        assert!(authorize_request(&http::Method::POST, None, &auth, Some("secret-token-123")).is_ok());

        let mut get_zero = auth.clone();
        get_zero.insert(http::header::CONTENT_LENGTH, "0".parse().unwrap());
        assert!(authorize_request(&http::Method::GET, None, &get_zero, Some("secret-token-123")).is_ok());

        let mut post_one = auth;
        post_one.insert(http::header::CONTENT_LENGTH, "1".parse().unwrap());
        assert!(authorize_request(&http::Method::POST, None, &post_one, Some("secret-token-123")).is_ok());
    }

    #[test]
    fn admins_chain_checked_fails_closed_on_tampered_chain() {
        let adm = crate::testkit::admins("b", 1);
        let chain = vec![adm.bootstrap.clone()];
        let pin = registry::entry_hash(&adm.bootstrap);
        assert_eq!(AdminInfo::from_chain_checked(&[], &pin, "b"), Ok(None));
        assert!(AdminInfo::from_chain_checked(&chain, &pin, "b").unwrap().is_some());
        assert!(AdminInfo::from_chain_checked(&chain, &[0; 32], "b").is_err());
    }

    #[test]
    fn json_preserves_signed_and_large_unsigned_integers() {
        let mut info = Info::new("b", Some("blue"), None, 0);
        info.fence = Some(("blue".to_string(), u64::MAX));
        info.fence_flipback_at = Some(-5);
        let j: serde_json::Value = serde_json::from_slice(&info.json()).unwrap();
        assert_eq!(j["fence_epoch"], serde_json::json!(u64::MAX));
        assert_eq!(j["fence_flipback_at"], serde_json::json!(-5));
    }
}
