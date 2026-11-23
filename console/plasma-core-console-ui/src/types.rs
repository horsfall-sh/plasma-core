// SPDX-License-Identifier: AGPL-3.0-only

//! The JSON the console proxy serves, as the UI reads it.
//!
//! These mirror the view structs in `plasma-core-console::api`. The duplication is deliberate: that
//! crate is a std-only server (it opens sockets) and cannot be compiled to wasm32. What is
//! duplicated here is the SHAPE of a reply, never a check — the verdicts all come from
//! `plasma-core-console-verify`.
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct KeyPinJson {
    pub name: String,
    pub pubkey: String,
    pub sig_type: u8,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Pins {
    pub bus_id: String,
    pub bus_url: String,
    pub console_name: String,
    pub ledger_pk: String,
    #[serde(default)]
    pub checkpoint_keys: Vec<KeyPinJson>,
    #[serde(default)]
    pub witness_keys: Vec<KeyPinJson>,
    pub max_page: u64,
    #[serde(default)]
    pub read_ops: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LedgerPage {
    pub entries: Vec<String>,
    pub size: u64,
    pub head_hash: Option<String>,
    pub note: Option<String>,
    pub from: u64,
    pub to: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Health {
    pub bus: String,
    pub bus_url: String,
    pub detail: Option<String>,
    pub ledger_size: Option<u64>,
}

/// The proxy's error envelope. `retryable` is the bus's own judgement and is shown as given —
/// in particular a denied `ledger_get` is NOT retryable, because a denial appends to the ledger.
#[derive(Debug, Clone, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub detail: String,
    #[serde(default)]
    pub retryable: bool,
}
