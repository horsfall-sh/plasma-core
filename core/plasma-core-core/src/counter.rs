// SPDX-License-Identifier: AGPL-3.0-only

//! The step and seq counters are u64 on the wire and i64 in the store. The successor check lives
//! here, not in `spin_store` (wasm only), so it is tested natively.

/// `Some(n)` only when the wire value `wire` equals the stored `last + 1` and both fit an i64.
/// If either side does not exist (`last` at `i64::MAX`, or `wire` above it) there is no match:
/// two `None`s must never compare equal, and the caller never casts `wire` with `as i64`.
pub fn successor(wire: u64, last: i64) -> Option<i64> {
    match (i64::try_from(wire).ok(), last.checked_add(1)) {
        (Some(a), Some(b)) if a == b => Some(a),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::successor;

    #[test]
    fn the_next_value_matches_and_nothing_else_does() {
        assert_eq!(successor(1, 0), Some(1));
        assert_eq!(successor(5, 4), Some(5));
        assert_eq!(successor(5, 5), None);
        assert_eq!(successor(7, 4), None);
    }

    #[test]
    fn at_i64_max_there_is_no_successor_and_two_nones_do_not_match() {
        // last = i64::MAX has no +1; wire = i64::MAX + 1 has no i64. Before the fix the pair
        // None == None passed, and the later `as i64` wrote a wrapped negative value.
        assert_eq!(successor(i64::MAX as u64 + 1, i64::MAX), None);
        assert_eq!(successor(u64::MAX, i64::MAX), None);
        assert_eq!(successor(i64::MAX as u64, i64::MAX), None);
        assert_eq!(successor(i64::MAX as u64, i64::MAX - 1), Some(i64::MAX));
    }
}
