//! a139 §S14 step 7: what a successor serves between its local checks and the signed `whoami`.
//!
//! The MCP handshake is answered (a client opens every connection with it). Beyond that, an explicit allowlist over a signer on a read-only journal ([`Settings::open_inspector`]).
//! Everything else is refused at once, never queued, so a rollback has no pending work to
//! settle. It calls [`tools::call`] directly: no activity is noted and nothing is written.
//!
//! [`Settings::open_inspector`]: crate::Settings::open_inspector

use serde_json::{Value, json};
use plasma_core_client::bus::BusLink;
use plasma_core_client::signer::Signer;

use crate::rpc::{Dispatch, INTERNAL_ERROR, RpcError};
use crate::{mcp, tools};

/// The `data` code of a refusal the caller should retry shortly.
pub const STARTING: &str = "starting";

/// The tools that neither write nor sign. `bus_inbox` is absent: it marks rows read.
const ALLOWED: [&str; 2] = ["bus_whoami", "bus_summary"];

/// The answer to a handshake method, which reads and writes nothing.
fn handshake(method: &str) -> Option<Value> {
    match method {
        "initialize" => Some(mcp::initialize_result()),
        "ping" => Some(json!({})),
        m if m.starts_with("notifications/") => Some(json!({})),
        _ => None,
    }
}

/// The tool this request may run in the read-only stage, if any.
fn allowed<'a>(method: &str, params: &'a Value) -> Option<&'a str> {
    if method != "tools/call" {
        return None;
    }
    params
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| ALLOWED.contains(n))
}

fn refusal() -> RpcError {
    RpcError::with_data(
        INTERNAL_ERROR,
        "the sidecar is starting after an update; retry shortly",
        STARTING,
    )
}

/// The read-only dispatcher. Drop it to release the inspector.
pub struct ReadOnly<L: BusLink> {
    inspector: Signer<L>,
}

impl<L: BusLink> ReadOnly<L> {
    /// `inspector` must be over a read-only journal.
    pub fn new(inspector: Signer<L>) -> ReadOnly<L> {
        ReadOnly { inspector }
    }
}

impl<L: BusLink> Dispatch for ReadOnly<L> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, RpcError> {
        if let Some(answer) = handshake(method) {
            return Ok(answer);
        }
        let name = allowed(method, &params).ok_or_else(refusal)?;
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
        let out = tools::call(&mut self.inspector, name, &args)?;
        Ok(json!({
            "content": out.content,
            "structuredContent": out.structured,
            "isError": false,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_handshake_is_answered_and_nothing_else_is() {
        for method in ["initialize", "ping", "notifications/initialized"] {
            assert!(handshake(method).is_some(), "{method}");
        }
        for method in ["tools/call", "tools/list", "sidecar.update", ""] {
            assert!(handshake(method).is_none(), "{method}");
        }
    }

    #[test]
    fn only_the_two_read_tools_are_allowed() {
        for name in ALLOWED {
            assert_eq!(allowed("tools/call", &json!({"name": name})), Some(name));
        }
        for tool in tools::list().as_array().expect("tool list") {
            let name = tool["name"].as_str().expect("tool name");
            assert_eq!(
                allowed("tools/call", &json!({"name": name})).is_some(),
                ALLOWED.contains(&name),
                "{name}"
            );
        }
        for method in ["sidecar.update", "initialize", "ping", "tools/list", "bus_whoami", ""] {
            assert_eq!(allowed(method, &json!({"name": "bus_whoami"})), None, "{method}");
        }
        assert_eq!(allowed("tools/call", &json!({})), None);
    }
}
