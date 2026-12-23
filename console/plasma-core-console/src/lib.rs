// SPDX-License-Identifier: AGPL-3.0-only

//! The plasma-core read-only console: a server-side proxy that holds the console identity's key, and
//! a browser that holds none.
//!
//! The split is the point. The browser never sees a signing key and never talks to the bus.
//! Verification happens in the browser, under keys the operator pinned, using this repo's own
//! `plasma-core-proto` compiled to WebAssembly — so there is no second verifier implementation to
//! drift from the first.
//!
//! The proxy forwards entries without interpreting them, with one declared exception: `index`
//! aggregates, because counting a roster of hundreds of thousands of agents in the browser does
//! not work. That moves a trust boundary, so the index verifies every entry it counts through
//! `plasma-core-console-verify` — the same crate, used natively — leaves the raw entry endpoint
//! untouched, and reports with every answer how it was built, including any entry that failed to
//! verify. `docs/design/console-audit-views.md` argues the terms.

pub mod api;
pub mod asks;
pub mod calls;
pub mod drift;
pub mod factory;
pub mod feed;
pub mod flow;
pub mod http;
pub mod index;
pub mod measure;
pub mod reels;
pub mod spaces;
pub mod week;
