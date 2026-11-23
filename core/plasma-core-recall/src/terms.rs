// SPDX-License-Identifier: AGPL-3.0-only

//! Text to terms: one fixed function for bodies and for queries.
//!
//! The rule: lower case; split on every character that is not a letter or a digit; keep a
//! term of 2 to 32 bytes; drop the stop words. Changing any of this changes what every
//! stored `term` row means, so a change needs the index rebuilt.

use std::collections::BTreeMap;

/// The shortest and longest term kept, in bytes of UTF-8.
pub const MIN_TERM: usize = 2;
pub const MAX_TERM: usize = 32;

/// The words live memory drops from a recall query, in alphabetical order. They carry no
/// meaning and would let a long entry win on "how", "is" and "the".
pub const STOP_WORDS: &[&str] = &[
    "about", "all", "an", "and", "any", "are", "as", "at", "be", "by", "can", "could", "did", "do", "does", "for",
    "from", "get", "got", "has", "have", "how", "in", "into", "is", "it", "its", "no", "not", "of", "on", "or", "our",
    "out", "over", "per", "should", "than", "that", "the", "their", "them", "then", "there", "these", "they", "this",
    "those", "to", "under", "use", "used", "using", "via", "vs", "was", "we", "what", "when", "where", "which", "who",
    "why", "will", "with", "would", "yes",
];

/// The terms of `text`, in order, repeats kept.
pub fn terms(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|w| (MIN_TERM..=MAX_TERM).contains(&w.len()))
        .filter(|w| STOP_WORDS.binary_search(&w.as_str()).is_err())
        .collect()
}

/// What the indexer stores for one entry: each term with its count, and the entry's length.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Counted {
    /// Term to the number of times it occurs. Sorted, so two indexers send the same bytes.
    pub counts: BTreeMap<String, u32>,
    /// The number of terms in the entry, repeats included.
    pub length: u32,
}

/// Count the terms of a body.
pub fn count(text: &str) -> Counted {
    let mut counted = Counted::default();
    for term in terms(text) {
        *counted.counts.entry(term).or_insert(0) += 1;
        counted.length += 1;
    }
    counted
}

/// The terms of a query: each once, in the order they first appear. An empty answer means
/// the text lane does not run (the query had only stop words, or no word at all).
pub fn query_terms(query: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for term in terms(query) {
        if !seen.contains(&term) {
            seen.push(term);
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_words_are_sorted_so_the_binary_search_is_right() {
        assert!(STOP_WORDS.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn splits_lowers_and_drops() {
        assert_eq!(
            terms("How is the Redis-backup restored? See A-094, step_2."),
            // "a" and "2" are too short; "how", "is" and "the" are stop words.
            ["redis", "backup", "restored", "see", "094", "step"]
                .map(String::from)
                .to_vec()
        );
    }

    #[test]
    fn keeps_terms_of_2_to_32_bytes() {
        let long = "a".repeat(33);
        let edge = "b".repeat(32);
        assert_eq!(terms(&format!("x yz {long} {edge}")), vec!["yz".to_string(), edge]);
        // Length is counted in bytes: one two-byte letter is a term, as it is on live.
        assert_eq!(terms("é"), vec!["é".to_string()]);
    }

    #[test]
    fn counts_repeats_and_length() {
        let counted = count("backup of the backup volume");
        assert_eq!(counted.length, 3);
        assert_eq!(counted.counts.get("backup"), Some(&2));
        assert_eq!(counted.counts.get("volume"), Some(&1));
        assert_eq!(counted.counts.len(), 2);
    }

    #[test]
    fn a_query_lists_each_term_once() {
        assert_eq!(
            query_terms("backup the Backup volume"),
            vec!["backup".to_string(), "volume".to_string()]
        );
        assert!(query_terms("how is it?").is_empty());
        assert!(query_terms("").is_empty());
    }
}
