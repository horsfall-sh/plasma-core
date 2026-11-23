// SPDX-License-Identifier: AGPL-3.0-only

//! Rank fusion: several rankings of the same entries joined into one.
//!
//! Each lane gives an entry `weight / (K + rank)`, rank 1 for its best. The sums are the
//! fused scores. Only ranks enter, never a lane's own score, so a distance and a BM25
//! score need no common scale. This is what live memory does, with the same numbers.

use std::collections::BTreeMap;

/// The fusion constant live memory uses.
pub const K: f64 = 60.0;
/// Live's lane weights: the vector lane decides, and the text lane's best hit lifts an entry
/// at most three places.
/// Measured on live's gold queries on 2026-11-01; an equal text weight let long entries win.
pub const VECTOR_WEIGHT: f64 = 1.0;
pub const TEXT_WEIGHT: f64 = 0.05;

/// One lane: a name for the answer's `lanes` field, its weight, and its entries best first.
#[derive(Debug, Clone)]
pub struct Lane<'a, D> {
    pub name: &'static str,
    pub weight: f64,
    pub ranked: &'a [D],
}

/// One fused hit.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit<D> {
    pub doc: D,
    pub score: f64,
    /// The lanes that found it, in the order the lanes were given.
    pub lanes: Vec<&'static str>,
}

/// Fuse the lanes: best first, at most `max`. Equal scores keep the order of first
/// appearance (the first lane's order, then the next lane's), as on live. A lane of
/// weight zero or less is left out whole.
pub fn fuse<D: Ord + Clone>(lanes: &[Lane<'_, D>], max: usize) -> Vec<Hit<D>> {
    // doc -> (score, first appearance, lanes)
    let mut found: BTreeMap<&D, (f64, usize, Vec<&'static str>)> = BTreeMap::new();
    let mut appearance = 0;
    for lane in lanes.iter().filter(|lane| lane.weight > 0.0) {
        for (position, doc) in lane.ranked.iter().enumerate() {
            let entry = found.entry(doc).or_insert_with(|| {
                appearance += 1;
                (0.0, appearance, Vec::new())
            });
            // An entry listed twice in one lane counts once, at its better rank.
            if entry.2.last() != Some(&lane.name) {
                entry.0 += lane.weight / (K + position as f64 + 1.0);
                entry.2.push(lane.name);
            }
        }
    }
    let mut hits: Vec<(usize, Hit<D>)> = found
        .into_iter()
        .map(|(doc, (score, first, lanes))| {
            (
                first,
                Hit {
                    doc: doc.clone(),
                    score,
                    lanes,
                },
            )
        })
        .collect();
    hits.sort_by(|a, b| b.1.score.total_cmp(&a.1.score).then(a.0.cmp(&b.0)));
    hits.into_iter().take(max).map(|(_, hit)| hit).collect()
}

/// The two lanes of `recall` with live's weights. An empty lane did not run.
pub fn recall<D: Ord + Clone>(vector: &[D], text: &[D], max: usize) -> Vec<Hit<D>> {
    fuse(
        &[
            Lane {
                name: "vector",
                weight: VECTOR_WEIGHT,
                ranked: vector,
            },
            Lane {
                name: "text",
                weight: TEXT_WEIGHT,
                ranked: text,
            },
        ],
        max,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn docs(hits: &[Hit<&'static str>]) -> Vec<&'static str> {
        hits.iter().map(|hit| hit.doc).collect()
    }

    #[test]
    fn known_scores() {
        let hits = recall(&["a", "b"], &["b"], 10);
        assert_eq!(docs(&hits), ["b", "a"]);
        assert!((hits[0].score - (1.0 / 62.0 + 0.05 / 61.0)).abs() < 1e-15);
        assert!((hits[1].score - 1.0 / 61.0).abs() < 1e-15);
        assert_eq!(hits[0].lanes, ["vector", "text"]);
        assert_eq!(hits[1].lanes, ["vector"]);
    }

    #[test]
    fn the_text_lane_lifts_a_hit_at_most_three_places() {
        // The text lane's best hit adds 0.05 / 61. That carries the vector lane's fourth
        // over its first (1 / 64 + 0.05 / 61 > 1 / 61) and its fifth over nothing above the second.
        let vector = ["a", "b", "c", "d", "e"];
        assert_eq!(docs(&recall(&vector, &["d"], 10)), ["d", "a", "b", "c", "e"]);
        assert_eq!(docs(&recall(&vector, &["e"], 10)), ["a", "e", "b", "c", "d"]);
    }

    #[test]
    fn one_lane_alone_keeps_its_order() {
        assert_eq!(docs(&recall(&[], &["x", "y", "z"], 2)), ["x", "y"]);
        assert_eq!(docs(&recall(&["x", "y"], &[], 10)), ["x", "y"]);
        assert!(recall::<&str>(&[], &[], 10).is_empty());
    }

    #[test]
    fn equal_scores_keep_first_appearance() {
        let lanes = [
            Lane {
                name: "one",
                weight: 1.0,
                ranked: &["m", "z"][..],
            },
            Lane {
                name: "two",
                weight: 1.0,
                ranked: &["z", "m"][..],
            },
        ];
        assert_eq!(docs(&fuse(&lanes, 10)), ["m", "z"]);
    }

    #[test]
    fn a_zero_weight_lane_is_left_out() {
        let lanes = [
            Lane {
                name: "one",
                weight: 1.0,
                ranked: &["a"][..],
            },
            Lane {
                name: "off",
                weight: 0.0,
                ranked: &["b"][..],
            },
        ];
        let hits = fuse(&lanes, 10);
        assert_eq!(docs(&hits), ["a"]);
    }

    #[test]
    fn a_repeat_inside_one_lane_counts_once() {
        let hits = recall(&["a", "a", "b"], &[], 10);
        assert!((hits[0].score - 1.0 / 61.0).abs() < 1e-15);
        assert_eq!(hits[0].lanes, ["vector"]);
    }
}
