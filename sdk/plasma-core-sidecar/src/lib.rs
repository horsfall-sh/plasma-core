// SPDX-License-Identifier: AGPL-3.0-only

//! The signer sidecar's transports (M4 step 5b, design D27).
//!
//! One dispatcher, two ways in:
//!
//! - **MCP over stdio** — what a Claude Code session talks to (`initialize`, `tools/list`,
//!   `tools/call`), newline-delimited JSON-RPC 2.0 on stdin/stdout.
//! - **A `0600` Unix socket** — where client-api §1 puts the SDK language bindings, speaking
//!   the *same* JSON-RPC: the same methods, the same tool names, the same results. No binding
//!   ships in this tree yet; the socket's own tests are its only other caller today.
//!
//! The point of "the same JSON" is that there is exactly one parser, one tool table and one
//! place a body can be rendered. A second vocabulary on the socket would be a second place to
//! review and a second place for the fence to be missing ([`render::ItemOut`] is the only way
//! an [`plasma_core_client::Item`] leaves this process, and building one fences it).
#![forbid(unsafe_code)]

pub mod admin;
pub mod config;
pub mod fault;
pub mod mcp;
pub mod quiesce;
pub mod readback;
pub mod readonly;
pub use plasma_core_client::reflint;
pub mod render;
pub mod route;
pub mod rpc;
pub mod selfcheck;
pub mod selfupdate;
pub mod settings;
pub mod socket;
pub mod status;
pub mod tools;
pub mod update;

pub use config::Config;
pub use mcp::{PROTOCOL_VERSION, Service};
pub use render::ItemOut;
pub use rpc::{Dispatch, RpcError, serve};
pub use settings::Settings;
