// SPDX-License-Identifier: AGPL-3.0-only

//! The console's browser UI, Leptos CSR.
//!
//! Layering, which is the point of the crate split: this crate may depend on the verifier, and
//! the verifier may not depend on this one. Every check a reader is asked to believe happens in
//! `plasma-core-console-verify`, which is a shell over this repo's own `plasma-core-proto`. Nothing in here
//! decides whether anything verified; it only draws the answer.
pub mod app;
pub mod draw;
pub mod first;
pub mod first_view;
pub mod live;
pub mod marks;
pub mod net;
pub mod timeline;
pub mod types;
