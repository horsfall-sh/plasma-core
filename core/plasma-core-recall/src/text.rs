// SPDX-License-Identifier: AGPL-3.0-only

//! The text lane: a BM25 score from rows of the `term` table.
//!
//! The space handler selects the rows of the query's terms **in the spaces the caller may
//! read and in no others**, and counts the entries and terms of those same spaces. Every
//! number that enters a score therefore comes from readable spaces only: an unreadable
//! space cannot move a score, so it cannot be noticed (gate Q-G4).

use std::collections::BTreeMap;

/// The usual BM25 constants: how fast a repeated term stops adding, and how much a long
/// entry is held back.
pub const K1: f64 = 1.2;
pub const B: f64 = 0.75;

/// One row of the `term` table that matched a query term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Posting<D> {
    /// The entry the row belongs to.
    pub doc: D,
    /// Which query term matched: an index into the query's term list.
    pub term: usize,
    /// How often the term occurs in the entry.
    pub count: u32,
    /// The entry's length in terms.
    pub length: u32,
}

/// The size of what the caller may read: indexed entries, and the terms in them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Readable {
    pub entries: u64,
    pub terms: u64,
}

/// How much a term is worth: more when few entries hold it. Never negative.
pub fn rarity(entries: u64, entries_with_term: u64) -> f64 {
    let all = entries as f64;
    let with = entries_with_term as f64;
    (1.0 + (all - with + 0.5) / (with + 0.5)).ln()
}

/// The score one term gives one entry.
pub fn term_score(count: u32, length: u32, mean_length: f64, rarity: f64) -> f64 {
    let count = f64::from(count);
    let relative_length = if mean_length > 0.0 {
        f64::from(length) / mean_length
    } else {
        1.0
    };
    rarity * count * (K1 + 1.0) / (count + K1 * (1.0 - B + B * relative_length))
}

/// Rank the entries that hold at least one query term: best first, at most `max`.
/// Equal scores are ordered by `doc`, largest first, so the answer never depends on the
/// order the rows came in.
pub fn rank<D: Ord + Clone>(postings: &[Posting<D>], readable: Readable, max: usize) -> Vec<(D, f64)> {
    let mean_length = if readable.entries > 0 {
        readable.terms as f64 / readable.entries as f64
    } else {
        0.0
    };

    // In how many entries each query term occurs. One row is one (entry, term) pair.
    let mut entries_with: BTreeMap<usize, u64> = BTreeMap::new();
    for posting in postings {
        *entries_with.entry(posting.term).or_insert(0) += 1;
    }

    let mut scores: BTreeMap<&D, f64> = BTreeMap::new();
    for posting in postings {
        let rarity = rarity(readable.entries, entries_with[&posting.term]);
        *scores.entry(&posting.doc).or_insert(0.0) += term_score(posting.count, posting.length, mean_length, rarity);
    }

    let mut ranked: Vec<(D, f64)> = scores.into_iter().map(|(doc, score)| (doc.clone(), score)).collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    ranked.truncate(max);
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn posting(doc: u32, term: usize, count: u32, length: u32) -> Posting<u32> {
        Posting {
            doc,
            term,
            count,
            length,
        }
    }

    const TEN: Readable = Readable {
        entries: 10,
        terms: 1000,
    };

    #[test]
    fn a_rare_term_is_worth_more_than_a_common_one() {
        assert!(rarity(1000, 1) > rarity(1000, 500));
        assert!(rarity(1000, 1000) > 0.0);
    }

    #[test]
    fn known_value() {
        // 10 entries, 1 holds the term: ln(1 + 9.5 / 1.5). Count 1 in an entry of mean
        // length: 1 * 2.2 / (1 + 1.2) = 1.
        let expected = (1.0f64 + 9.5 / 1.5).ln();
        let ranked = rank(&[posting(7, 0, 1, 100)], TEN, 10);
        assert_eq!(ranked.len(), 1);
        assert!((ranked[0].1 - expected).abs() < 1e-12);
    }

    #[test]
    fn more_matching_terms_win_and_a_long_entry_is_held_back() {
        let rows = [
            posting(1, 0, 1, 100),
            posting(1, 1, 1, 100),
            posting(2, 0, 1, 100),
            posting(3, 0, 1, 900), // the same match in an entry nine times as long
        ];
        let order: Vec<u32> = rank(&rows, TEN, 10).into_iter().map(|(doc, _)| doc).collect();
        assert_eq!(order, [1, 2, 3]);
    }

    #[test]
    fn a_repeated_term_adds_less_each_time() {
        let once = term_score(1, 100, 100.0, 1.0);
        let twice = term_score(2, 100, 100.0, 1.0);
        let often = term_score(50, 100, 100.0, 1.0);
        assert!(twice > once && twice < 2.0 * once);
        assert!(often < K1 + 1.0);
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri changes the last bits of ln on purpose, and the scores are compared whole"
    )]
    fn the_answer_does_not_depend_on_row_order_and_ties_go_to_the_larger_doc() {
        let mut rows = vec![posting(4, 0, 1, 100), posting(9, 0, 1, 100), posting(5, 0, 1, 100)];
        let forward = rank(&rows, TEN, 2);
        rows.reverse();
        assert_eq!(forward, rank(&rows, TEN, 2));
        assert_eq!(forward.iter().map(|(doc, _)| *doc).collect::<Vec<_>>(), [9, 5]);
    }

    #[test]
    fn nothing_in_nothing_out() {
        assert!(rank::<u32>(&[], Readable { entries: 0, terms: 0 }, 10).is_empty());
    }
}
