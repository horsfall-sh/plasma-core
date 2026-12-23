// SPDX-License-Identifier: AGPL-3.0-only

//! plasma-core: the bus functions as a Spin (Wasm) HTTP component.
//!
//! `bus` is the protocol logic over the async store traits (tested natively on the in-memory
//! stores); `view` rebuilds the registry view from the signed log; `spin_store` is the
//! store set over Spin's hosted SQLite, and the handler below is the `POST /v1/<op>` surface
//! (protocol §13). Config comes from Spin variables: `bus_id`, `bootstrap_pin` (hex of the
//! `admins` bootstrap entry hash), `ledger_key` (hex Ed25519 seed, a secret), and optionally
//! `bootstrap_entries` (hex, comma-separated signed registry entries applied once when the log
//! is empty: the admins bootstrap first, then enrolments).
#![forbid(unsafe_code)]

pub mod ask_hook;
pub mod bus;
pub mod call;
pub mod counter;
pub mod hooks;
pub mod http_map;
mod import;
pub mod info;
pub mod ops;
mod pairs;
pub mod quiesce;
pub mod refusals;
pub mod space_call;
#[cfg(target_arch = "wasm32")]
pub mod spin_store;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
pub mod topics;
pub mod view;
pub use plasma_core_proto::topic;

#[cfg(target_arch = "wasm32")]
mod component {
    use crate::bus::{Bus, Response};
    use crate::call::{Answer, Forward, Outgoing};
    use crate::http_map::{Deployment, VarError, check_content_length, config_invalid, load_config, status_for};
    use crate::spin_store::SpinStores;
    use ed25519_dalek::SigningKey;
    use plasma_core_proto::checkpoint::{Known, parse_verifier_key};
    use plasma_core_store::RegistryStore;
    use spin_sdk::http::body::IncomingBodyExt;
    use spin_sdk::http::{IntoResponse, Request, StatusCode};
    use spin_sdk::http_service;

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn cbor_response(status: StatusCode, r: &Response) -> http::Response<spin_sdk::http::FullBody<bytes::Bytes>> {
        http::Response::builder()
            .status(status)
            .header("content-type", "application/cbor")
            .body(spin_sdk::http::FullBody::new(bytes::Bytes::from(r.to_cbor())))
            .expect("static response")
    }

    /// The outbound door of contract §5: one POST to the adaptor, nothing followed, nothing
    /// retried. Spin refuses any host the manifest does not allow, which reads as `Broken`.
    struct SpinForward;

    impl Forward for SpinForward {
        async fn post(&mut self, out: &Outgoing) -> Answer {
            use http_body_util::{BodyExt, Limited};
            use spin_sdk::wasip3::http::types::{ErrorCode, RequestOptions};
            use spin_sdk::wasip3::http_compat::RequestOptionsExtension;
            let timed_out = |e: &ErrorCode| {
                matches!(
                    e,
                    ErrorCode::ConnectionTimeout
                        | ErrorCode::ConnectionReadTimeout
                        | ErrorCode::ConnectionWriteTimeout
                        | ErrorCode::HttpResponseTimeout
                        | ErrorCode::DnsTimeout
                )
            };
            // Each phase gets the table's timeout; the host has no single deadline to set.
            let ns = out.timeout_ms.saturating_mul(1_000_000);
            let options = RequestOptions::new();
            if options.set_connect_timeout(Some(ns)).is_err()
                || options.set_first_byte_timeout(Some(ns)).is_err()
                || options.set_between_bytes_timeout(Some(ns)).is_err()
            {
                return Answer::Broken("the host takes no timeout".into());
            }
            let mut b = http::Request::post(&out.url).extension(RequestOptionsExtension(options));
            for (name, value) in &out.headers {
                b = b.header(*name, value);
            }
            let Ok(request) = b.body(spin_sdk::http::FullBody::new(bytes::Bytes::from(out.body.clone()))) else {
                return Answer::Broken("request".into());
            };
            let response = match spin_sdk::http::send(request).await {
                Ok(r) => r,
                Err(e) if timed_out(&e) => return Answer::Timeout,
                Err(e) => return Answer::Broken(format!("{e:?}")),
            };
            let (parts, body) = response.into_parts();
            let header = |name: &str| {
                parts
                    .headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            // stop reading at the table's size: one byte over is already too many
            let limit = usize::try_from(out.max_answer).unwrap_or(usize::MAX);
            match Limited::new(body, limit).collect().await {
                Ok(c) => Answer::Got {
                    status: parts.status.as_u16(),
                    body: c.to_bytes().to_vec(),
                    content_type: header("content-type"),
                    record_key: header("x-record-key"),
                },
                Err(e) => match e.downcast_ref::<ErrorCode>() {
                    Some(code) if timed_out(code) => Answer::Timeout,
                    _ => Answer::Broken(e.to_string()),
                },
            }
        }

        fn clock(&self) -> Option<i64> {
            Some(now())
        }
    }

    /// Q3-12: a fault before authentication answers a fixed label; the cause goes only to the
    /// component log, never to the (possibly unauthenticated) caller.
    fn unavailable(what: &str, e: impl std::fmt::Display, retry_after: u64) -> Response {
        eprintln!("store_unavailable: {what}: {}", e.to_string().escape_debug());
        Response::error("store_unavailable", what, Some(retry_after))
    }

    /// §15 `config_invalid`: only `Undefined` is "unset"; every other variables error is a fault.
    async fn var(name: &'static str) -> Result<String, VarError> {
        spin_sdk::variables::get(name).await.map_err(|e| match e {
            spin_sdk::variables::Error::Undefined(_) => VarError::Undefined,
            other => VarError::Other(other.to_string()),
        })
    }

    async fn serve(req: Request) -> Result<http::Response<spin_sdk::http::FullBody<bytes::Bytes>>, Response> {
        let (parts, body) = req.into_parts();
        let path = parts.uri.path().to_string();
        let Some(op) = path.strip_prefix("/v1/") else {
            return Ok(cbor_response(
                StatusCode::NOT_FOUND,
                &Response::error("bad_header", "POST /v1/<op>", None),
            ));
        };
        // A-139 S2 / ADR 0023: info is read-only and gated by `info_token` (fail-closed when unset
        // or empty). Unauthenticated or malformed callers are refused before the store opens or any
        // internal metadata is assembled: no Bus::new, counter, nonce or bus write. GET answers JSON
        // for the swap driver; POST answers CBOR like every other op.
        if op == "info" {
            let Deployment {
                cfg,
                slot,
                seed,
                checkpoint_key,
                witness_keys,
                info_token,
                ..
            } = load_config(var).await?;
            if let Err((status, r)) = crate::info::authorize_request(
                &parts.method,
                parts.uri.query(),
                &parts.headers,
                info_token.as_deref().map(String::as_str),
            ) {
                return Ok(cbor_response(status, &r));
            }
            let bytes = body.bytes().await.map_err(|e| {
                eprintln!("bad_cbor: body: {}", e.to_string().escape_debug());
                Response::error("bad_cbor", "body", None)
            })?;
            if let Err((status, r)) = crate::info::validate_body(&parts.method, &bytes) {
                return Ok(cbor_response(status, &r));
            }
            let t = now();
            let stores = SpinStores::open(t).await.map_err(|e| unavailable("store", e, 1))?;
            // read-only: this slot's quiesce row. One that does not decode is a refusal
            let mut until = None;
            if let Some(s) = slot.as_deref() {
                let row = plasma_core_store::QueueStore::quiesce_row(&stores.queue, s)
                    .await
                    .map_err(|e| unavailable("store", e, 1))?;
                if let Some(bytes) = row {
                    let row = crate::quiesce::Row::decode(&bytes)
                        .ok_or_else(|| unavailable("store", "quiesce row does not decode", 1))?;
                    until = Some(row.until);
                }
            }
            let mut info = crate::info::Info::new(&cfg.bus_id, slot.as_deref(), until, t);
            // only a slotted bus has a route to follow. A token minted before the fence read grants is
            // refused here: the keys are then absent, and the rest of the answer still stands
            if slot.is_some() {
                info.fence = plasma_core_store::LedgerStore::active_fence(&stores.ledger)
                    .await
                    .unwrap_or(None);
                info.fence_flipback_at = plasma_core_store::LedgerStore::fence_flipback_at(&stores.ledger)
                    .await
                    .unwrap_or(None);
            }
            // a pinned key that does not parse is a refusal here as on POST /v1/<op>: answering 200
            // with the key dropped would let a blue/green probe cut over to a broken slot
            let parse_keys = |what: &str, list: &[String]| -> Result<Vec<Known>, Response> {
                list.iter()
                    .map(|k| parse_verifier_key(k).map_err(|e| config_invalid(what, e)))
                    .collect()
            };
            let parsed_checkpoint = parse_keys("checkpoint_key", &checkpoint_key)?;
            let parsed_witness = parse_keys("witness_keys", &witness_keys)?;
            // public values only, from what this process loaded and the chain as it is now
            let ledger_public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            info.trust.ledger_key_fp = Some(crate::info::fingerprint(&ledger_public));
            info.trust.checkpoint_key_fp = parsed_checkpoint.first().map(|k| crate::info::fingerprint(&k.pubkey));
            let mut witness_fps: Vec<_> = parsed_witness
                .iter()
                .map(|k| crate::info::fingerprint(&k.pubkey))
                .collect();
            witness_fps.sort();
            info.trust.witness_key_fps = witness_fps;
            let chain: Vec<Vec<u8>> = stores
                .registry
                .entries(plasma_core_proto::registry::SUBJECT_ADMINS)
                .await
                .map_err(|e| unavailable("store", e, 1))?
                .into_iter()
                .map(|(_, bytes)| bytes)
                .collect();
            info.trust.admins = crate::info::AdminInfo::from_chain_checked(&chain, &cfg.bootstrap_pin, &cfg.bus_id)
                .map_err(|e| unavailable("store", e, 1))?;
            return Ok(if parts.method == http::Method::GET {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(spin_sdk::http::FullBody::new(bytes::Bytes::from(info.json())))
                    .expect("static response")
            } else {
                cbor_response(StatusCode::OK, &info.response())
            });
        }
        if parts.method != http::Method::POST {
            return Ok(cbor_response(
                StatusCode::METHOD_NOT_ALLOWED,
                &Response::error("bad_header", "POST only", None),
            ));
        }
        // The transport caller is a counter key (§10.1), so it must be a fact we can trust.
        // `x-forwarded-for` is written by the client: keying on it let one request per distinct
        // header value add a row to the minute's counters, and it never named the sender anyway.
        // Nothing in front of this guest authenticates an address today, so every unauthenticated
        // failure lands in one bucket per code and the cardinality is the code set (D35). A
        // deployment that *does* control a stripping proxy can pass the address at this call site;
        // the trusted-proxy model and the rate-limit parameters it needs are open questions, not
        // v1. Diagnostics keep the real client address in the platform's own access log, which is
        // where an unauthenticated address belongs.
        let transport = "unattributed";
        // Q3-18: a declared length over the read ceiling is refused before any of the body is
        // read, so the guest never buffers it. The ceiling is coarse (a request is about 263 KiB);
        // the exact cap is the check after the read. A body sent without a length is still read
        // whole; bounding that read is the residual.
        const READ_CEILING: u64 = 1 << 20;
        if let Err((status, r)) = check_content_length(&parts.headers, READ_CEILING) {
            return Ok(cbor_response(status, &r));
        }
        let bytes = body.bytes().await.map_err(|e| {
            eprintln!("bad_cbor: body: {}", e.to_string().escape_debug());
            Response::error("bad_cbor", "body", None)
        })?;
        if bytes.len() > plasma_core_proto::request::MAX_REQUEST {
            return Ok(cbor_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &Response::error("body_too_large", "request", None),
            ));
        }
        // Q3-29: every variable is read and checked natively in http_map; only the verifier
        // keys are parsed here, where the checkpoint types are in scope
        let Deployment {
            mut cfg,
            seed,
            bootstrap,
            checkpoint_key,
            witness_keys,
            ..
        } = load_config(var).await?;
        let keys = |what: &str, list: &[String]| -> Result<Vec<Known>, Response> {
            list.iter()
                .map(|k| parse_verifier_key(k).map_err(|e| config_invalid(what, e)))
                .collect()
        };
        cfg.checkpoint_key = keys("checkpoint_key", &checkpoint_key)?.into_iter().next();
        cfg.witness_keys = keys("witness_keys", &witness_keys)?;
        let (bus_id, pin) = (cfg.bus_id.clone(), cfg.bootstrap_pin);
        let t = now();
        let mut stores = SpinStores::open(t).await.map_err(|e| unavailable("store", e, 1))?;
        if stores
            .registry
            .entries(plasma_core_proto::registry::SUBJECT_ADMINS)
            .await
            .map_err(|e| unavailable("store", e, 1))?
            .is_empty()
        {
            // Q3-08: every entry verified before any is written; `admins` last, so this gate
            // stays open until the whole set is in, and a rerun skips what is already written
            let order =
                crate::view::bootstrap_order(&bootstrap, &pin, &bus_id).map_err(|e| unavailable("bootstrap", e, 5))?;
            for (hash, bytes) in order {
                let (_, e) = plasma_core_proto::registry::parse_entry(&bytes)
                    .map_err(|e| unavailable("bootstrap entry", e, 5))?;
                let existing = stores
                    .registry
                    .entries(&e.subject)
                    .await
                    .map_err(|e| unavailable("store", e, 1))?;
                if existing.iter().any(|(h, _)| *h == hash) {
                    continue;
                }
                let prev = existing.last().map(|(h, _)| *h);
                stores
                    .registry
                    .append_entry(
                        &e.subject,
                        plasma_core_proto::registry::entry_hash(&bytes),
                        bytes.clone(),
                        prev,
                    )
                    .await
                    .map_err(|e| unavailable("store", e, 1))?;
            }
        }
        let mut bus = Bus::new(
            cfg,
            SigningKey::from_bytes(&seed),
            (
                stores.queue,
                stores.blobs,
                stores.payloads,
                stores.ledger,
                stores.counters,
                stores.registry,
            ),
        );
        // F-215 cond 6: the first start pins the exempt set at ledger entry 0; a later start
        // whose set differs, or whose entry 0 is not the anchor, serves nothing
        bus.anchor_bootstrap(t).await?;
        bus.audit_start_check(t).await?;
        let r = bus.handle_with(op, &bytes, t, transport, &mut SpinForward).await;
        let status = StatusCode::from_u16(status_for(&r)).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Ok(cbor_response(status, &r))
    }

    /// `POST /v1/<op>` (protocol §13): the signed request is the body; the response is CBOR.
    #[http_service]
    async fn handle(req: Request) -> impl IntoResponse {
        match serve(req).await {
            Ok(resp) => resp,
            // a refusal before the bus ran: its own status, and never 200
            Err(r) => {
                let status = match status_for(&r) {
                    200 => StatusCode::SERVICE_UNAVAILABLE,
                    s => StatusCode::from_u16(s).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                };
                cbor_response(status, &r)
            }
        }
    }
}
