// SPDX-License-Identifier: AGPL-3.0-only

//! Recall over shared spaces (A-120, spec section 8).
//!
//! Four small parts, each a pure function with no I/O:
//!
//! - [`terms`]: text to terms. The indexer uses it on a body and the bus on a query, so both
//!   sides always cut words the same way.
//! - [`text`]: the text lane. A BM25 score from rows of the `term` table.
//! - [`fuse`]: the vector lane and the text lane joined into one ranking.
//! - [`compare`]: how close a shadow ranking is to live's, for the copy comparison (8.5).
//!
//! The database work (reading `vec` and `term` rows, deciding which spaces the caller may
//! read) is the space handler's. It hands rows in and gets a ranking back.

pub mod compare;
pub mod fuse;
pub mod terms;
pub mod text;

/// How many candidates each lane brings to the fusion for an answer of `max` hits.
/// Live memory uses four times the answer size, so shadow does too.
pub fn pool(max: usize) -> usize {
    max.max(1) * 4
}
