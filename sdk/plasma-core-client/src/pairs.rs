// SPDX-License-Identifier: AGPL-3.0-only

//! A-282: the pair counter and the status call as this client reads them. The bus answers
//! counts, ids, ages and times; the words are made here, so no text from the bus reaches a
//! caller.

use crate::bus::field;
use ciborium::Value;
use plasma_core_proto::id::valid_id;
use serde::{Deserialize, Serialize};

/// Where the last pickup's reading is kept in the journal.
pub(crate) const META_KEY: &str = "pair_lines";

/// One peer's line in the summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairLine {
    pub peer: String,
    pub line: String,
    /// How old the reading is.
    pub age_s: i64,
}

/// One message this identity sent, as the bus last saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SentRow {
    /// 64 hex, as the send returned it.
    pub msg_id: String,
    /// `waiting`, `picked_up` (the recipient's client took delivery, not that anyone read it),
    /// `answered`, `done` or `expired`; `?` for a state this client does not know.
    pub state: &'static str,
    /// Unix seconds: when it was sent (waiting), picked up, answered, done or passed its limit.
    pub at: i64,
}

const STATES: [&str; 5] = ["waiting", "picked_up", "answered", "done", "expired"];

/// The rows of a `sent_status` result, `{1: [[msg_id, state, at], ...]}`. `None` for anything
/// off-shape.
pub(crate) fn from_sent(result: &Value) -> Option<Vec<SentRow>> {
    let Value::Array(rows) = field(result.as_map()?, 1)? else {
        return None;
    };
    rows.iter()
        .map(|row| {
            let [Value::Bytes(id), Value::Text(state), at] = row.as_array()?.as_slice() else {
                return None;
            };
            Some(SentRow {
                msg_id: (id.len() == 32).then(|| hex::encode(id))?,
                state: STATES.into_iter().find(|s| *s == state.as_str()).unwrap_or("?"),
                at: i64::try_from(i128::from(at.as_integer()?)).ok()?,
            })
        })
        .collect()
}

fn uint(v: &Value) -> Option<u64> {
    v.as_integer().and_then(|i| u64::try_from(i128::from(i)).ok())
}

fn age(s: u64) -> String {
    match s {
        0..60 => format!("{s} s"),
        60..3_600 => format!("{} min", s / 60),
        _ => format!("{} h", s / 3_600),
    }
}

/// `peer: W waiting, P in progress, E expired since your last send[, oldest waiting A]` from
/// `[W, P, E, A | null]`. `None` for anything else.
pub(crate) fn line(peer: &str, counts: &Value) -> Option<String> {
    let [waiting, in_progress, expired, oldest] = counts.as_array()?.as_slice() else {
        return None;
    };
    if !valid_id(peer) {
        return None;
    }
    let mut out = format!(
        "{peer}: {} waiting, {} in progress, {} expired since your last send",
        uint(waiting)?,
        uint(in_progress)?,
        uint(expired)?
    );
    if !oldest.is_null() {
        out.push_str(&format!(", oldest waiting {}", age(uint(oldest)?)));
    }
    Some(out)
}

/// The lines of a pickup result (field 4: `[[peer, counts], ...]`). A bus without the counter,
/// or with nothing to report, answers none.
pub(crate) fn from_pickup(result: &[(Value, Value)]) -> Vec<(String, String)> {
    let Some(Value::Array(rows)) = field(result, 4) else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|row| {
            let [Value::Text(peer), counts] = row.as_array()?.as_slice() else {
                return None;
            };
            Some((peer.clone(), line(peer, counts)?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(v: [Option<u64>; 4]) -> Value {
        Value::Array(
            v.iter()
                .map(|n| n.map_or(Value::Null, |n| Value::Integer(n.into())))
                .collect(),
        )
    }

    #[test]
    fn the_line_reads_as_specified() {
        assert_eq!(
            line("bob", &counts([Some(2), Some(1), Some(3), Some(18_100)])).as_deref(),
            Some("bob: 2 waiting, 1 in progress, 3 expired since your last send, oldest waiting 5 h")
        );
        assert_eq!(
            line("bob", &counts([Some(0), Some(0), Some(0), None])).as_deref(),
            Some("bob: 0 waiting, 0 in progress, 0 expired since your last send")
        );
    }

    #[test]
    fn a_peer_that_is_not_an_id_and_counts_that_are_not_numbers_give_no_line() {
        assert_eq!(line("Bob says hi", &counts([Some(1), Some(0), Some(0), None])), None);
        assert_eq!(line("bob", &Value::Array(vec![Value::Text("1".into())])), None);
    }
}
