// SPDX-License-Identifier: AGPL-3.0-only

//! The comparison of the copy (spec 8.5): how close is shadow's ranking to live's?
//!
//! One [`Pair`] per query holds the keys both sides answered, best first. The numbers here
//! are the ones the gates Q-G1 and Q-G2 are written in.

/// How many hits of each answer are compared.
pub const TOP: usize = 10;

/// Both answers to one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub query: String,
    pub live: Vec<String>,
    pub shadow: Vec<String>,
}

impl Pair {
    /// How many of live's top hits are among shadow's top hits.
    pub fn shared(&self) -> usize {
        let shadow = top(&self.shadow);
        top(&self.live).iter().filter(|key| shadow.contains(key)).count()
    }

    /// How many hits live gave, up to [`TOP`]: the most `shared` can be.
    pub fn live_hits(&self) -> usize {
        top(&self.live).len()
    }

    /// Both sides have the same first hit, or both have none.
    pub fn first_same(&self) -> bool {
        self.live.first() == self.shadow.first()
    }
}

fn top(keys: &[String]) -> &[String] {
    &keys[..keys.len().min(TOP)]
}

/// 1 / the rank of the first right answer, 0 when none of `ranked` is right.
pub fn reciprocal_rank(ranked: &[String], right: &[String]) -> f64 {
    match ranked.iter().position(|key| right.contains(key)) {
        Some(position) => 1.0 / (position as f64 + 1.0),
        None => 0.0,
    }
}

/// The numbers over a whole run.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    pub queries: usize,
    /// Queries whose first hit is the same on both sides.
    pub first_same: usize,
    /// Queries where shadow misses at most one of live's top hits.
    pub near_whole: usize,
    /// The median of `shared` over the queries (the lower middle when the count is even).
    pub median_shared: usize,
    /// The queries whose first hit differs: each needs a written cause (8.5).
    pub first_differs: Vec<String>,
}

pub fn summarise(pairs: &[Pair]) -> Summary {
    let mut shared: Vec<usize> = pairs.iter().map(Pair::shared).collect();
    shared.sort_unstable();
    Summary {
        queries: pairs.len(),
        first_same: pairs.iter().filter(|pair| pair.first_same()).count(),
        near_whole: pairs
            .iter()
            .filter(|pair| pair.shared() + 1 >= pair.live_hits())
            .count(),
        median_shared: if shared.is_empty() {
            0
        } else {
            shared[(shared.len() - 1) / 2]
        },
        first_differs: pairs
            .iter()
            .filter(|pair| !pair.first_same())
            .map(|pair| pair.query.clone())
            .collect(),
    }
}

impl Summary {
    /// `part` of the queries, as a whole percentage rounded down.
    fn percent(&self, part: usize) -> usize {
        (part * 100).checked_div(self.queries).unwrap_or(0)
    }

    /// Gate Q-G1 (vector lane alone): shadow holds all but one of live's top hits for at
    /// least 95% of the queries.
    pub fn passes_q_g1(&self) -> bool {
        self.queries > 0 && self.percent(self.near_whole) >= 95
    }

    /// The two rank parts of gate Q-G2 (both lanes): the same first hit for at least 85% of
    /// the queries, and a median of at least 8 shared. The gold-set part is [`gold_holds`].
    pub fn passes_q_g2_ranks(&self) -> bool {
        self.queries > 0 && self.percent(self.first_same) >= 85 && self.median_shared >= 8
    }
}

/// The mean reciprocal rank of one side over the gold queries: `(ranked, right)` each.
pub fn mean_reciprocal_rank(gold: &[(Vec<String>, Vec<String>)]) -> f64 {
    if gold.is_empty() {
        return 0.0;
    }
    gold.iter()
        .map(|(ranked, right)| reciprocal_rank(ranked, right))
        .sum::<f64>()
        / gold.len() as f64
}

/// The gold-set part of gate Q-G2: shadow's mean is at most 0.02 under live's.
pub fn gold_holds(live_mean: f64, shadow_mean: f64) -> bool {
    shadow_mean >= live_mean - 0.02
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(names: &str) -> Vec<String> {
        names.split_whitespace().map(String::from).collect()
    }

    fn pair(live: &str, shadow: &str) -> Pair {
        Pair {
            query: format!("{live} / {shadow}"),
            live: keys(live),
            shadow: keys(shadow),
        }
    }

    #[test]
    fn shared_counts_only_the_top_ten_of_each_side() {
        let p = pair("a b c d e f g h i j k", "k j i h g f e d c b a");
        // Live's top ten is a..j; shadow's is k..b. They share b..j: nine.
        assert_eq!(p.shared(), 9);
        assert_eq!(p.live_hits(), 10);
        assert!(!p.first_same());
    }

    #[test]
    fn two_empty_answers_agree() {
        let p = pair("", "");
        assert!(p.first_same());
        assert_eq!((p.shared(), p.live_hits()), (0, 0));
    }

    #[test]
    fn reciprocal_rank_of_the_first_right_answer() {
        assert_eq!(reciprocal_rank(&keys("x y z"), &keys("z y")), 0.5);
        assert_eq!(reciprocal_rank(&keys("x"), &keys("q")), 0.0);
        assert_eq!(
            mean_reciprocal_rank(&[(keys("a"), keys("a")), (keys("b a"), keys("a"))]),
            0.75
        );
        assert_eq!(mean_reciprocal_rank(&[]), 0.0);
    }

    #[test]
    fn summary_and_gates() {
        let mut pairs = vec![pair("a b c", "a b c"); 19];
        pairs.push(pair("a b c", "c x y")); // first differs, 1 of 3 shared
        let summary = summarise(&pairs);
        assert_eq!((summary.queries, summary.first_same, summary.near_whole), (20, 19, 19));
        assert_eq!(summary.median_shared, 3);
        assert_eq!(summary.first_differs.len(), 1);
        assert!(summary.passes_q_g1()); // 95%
        assert!(!summary.passes_q_g2_ranks()); // the median is 3 because live gave only 3 hits
        pairs.push(pair("a b c", "x y z"));
        assert!(!summarise(&pairs).passes_q_g1()); // 19 of 21 is 90%
    }

    #[test]
    fn an_empty_run_passes_nothing() {
        let summary = summarise(&[]);
        assert!(!summary.passes_q_g1() && !summary.passes_q_g2_ranks());
    }

    #[test]
    fn the_gold_margin() {
        assert!(gold_holds(0.844, 0.83));
        assert!(!gold_holds(0.844, 0.82));
    }
}
