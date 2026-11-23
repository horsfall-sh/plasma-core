// SPDX-License-Identifier: AGPL-3.0-only

//! Unauthenticated failures: what each one is counted against, and how a closed minute's
//! counters become `deny_summary` entries (protocol §10.1, design D6).
//!
//! Everything here is pure. `bus.rs` bumps the counters and appends the entries.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use plasma_core_proto::ledger;
use plasma_core_proto::validate::Reject;
use plasma_core_store::ClosedCounter;

/// How many claimed key ids get their own `deny_summary` per minute, code and claimed name.
/// The rest fold into one entry, so a sender who invents key ids cannot grow the ledger.
pub const MAX_KIDS: usize = 8;

/// How many claimed names get their own `deny_summary` groups per minute and code (§10.1, F20).
/// Every other failure, named or not, folds into the group with `claimed = null`, so a sender who
/// invents names cannot choose how many entries a minute writes.
pub const MAX_NAMES: usize = 8;

/// How many counters one minute may hold before failures stop being counted by name. Past it a
/// failure is counted against the transport alone, so a sender who invents key ids or names
/// cannot grow the store, or the flush the next request pays for. Honest traffic is a few
/// counters a minute. Such a failure is counted apart ([`Name::Capped`]) and its
/// `deny_summary` says so, because 256 requests are enough to bring a minute to the cap: a
/// reader must be able to tell "nobody was named" from "the names were dropped".
///
/// The cap is per minute and across all codes, on purpose (F-163): it has to bound the store
/// whatever an attacker sends, and a per-code cap would only multiply it by the number of codes.
/// So a flood of one code drops the claims of another (the unverified name and kid), never its
/// counts: every failure is still counted, per code, on its own capped row.
pub const MAX_OPEN_ROWS: u64 = 256;

type Kid = [u8; 16];

/// Who one unauthenticated failure is counted against. Nothing in it is verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub name: Name,
    /// The key id the request named, when it parsed far enough to have one.
    pub kid: Option<Kid>,
}

/// A claimed sender and a transport address stay apart, so an address never lands in a
/// `claimed` field: a dotted IPv4 address fits the id grammar (§10.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Name {
    Claimed(String),
    Transport(String),
    /// A transport address, for a failure whose claims were dropped because its minute was
    /// full.
    Capped(String),
    /// A transport address, for a failure whose claims were dropped because the store could
    /// not count its minute. Kept apart from `Capped`: a store that can never count would
    /// otherwise make every minute read as one under attack.
    Uncounted(String),
}

/// Why a `deny_summary` names nobody although its requests may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dropped {
    /// The minute already held [`MAX_OPEN_ROWS`] counters.
    Full,
    /// The store could not say how many counters the minute held.
    Uncounted,
}

impl Source {
    /// What a rejected request is counted against, given how many counters its minute already
    /// holds. A full minute keeps the count and drops the claims (see [`MAX_OPEN_ROWS`]). So
    /// does a minute whose counters could not be counted (`None`): the bound must hold when
    /// the store cannot say how close it is.
    pub fn of(reject: &Reject, transport: &str, rows_in_minute: Option<u64>) -> Source {
        let dropped = match rows_in_minute {
            None => Some(Name::Uncounted(transport.to_string())),
            Some(rows) if rows >= MAX_OPEN_ROWS => Some(Name::Capped(transport.to_string())),
            Some(_) => None,
        };
        if let Some(name) = dropped {
            return Source { name, kid: None };
        }
        let transport = || Name::Transport(transport.to_string());
        Source {
            name: reject.claimed.clone().map_or_else(transport, Name::Claimed),
            kid: reject.claimed_kid,
        }
    }

    /// The counter key: `[kid:<32 hex>;]claimed:<snd>`, `[kid:<32 hex>;]transport:<caller>`,
    /// `capped:<caller>` or `uncounted:<caller>`.
    pub fn key(&self) -> String {
        let name = match &self.name {
            Name::Claimed(c) => format!("claimed:{c}"),
            Name::Transport(t) => format!("transport:{t}"),
            Name::Capped(t) => format!("capped:{t}"),
            Name::Uncounted(t) => format!("uncounted:{t}"),
        };
        match &self.kid {
            Some(kid) => format!("kid:{};{name}", hex::encode(kid)),
            None => name,
        }
    }

    /// Reads a counter key back. A key with no `kid:` part is valid: it is what the bus wrote
    /// before it kept key ids, and what it still writes when no key id could be read.
    pub fn parse(key: &str) -> Option<Source> {
        let (kid, name) = match key.strip_prefix("kid:").and_then(|rest| rest.split_once(';')) {
            Some((hex_kid, name)) => (Some(parse_kid(hex_kid)?), name),
            None => (None, key),
        };
        let name = if let Some(c) = name.strip_prefix("claimed:") {
            Name::Claimed(c.to_string())
        } else if let Some(t) = name.strip_prefix("capped:") {
            Name::Capped(t.to_string())
        } else if let Some(t) = name.strip_prefix("uncounted:") {
            Name::Uncounted(t.to_string())
        } else {
            Name::Transport(name.strip_prefix("transport:")?.to_string())
        };
        Some(Source { name, kid })
    }
}

fn parse_kid(hex_kid: &str) -> Option<Kid> {
    let mut kid = [0u8; 16];
    hex::decode_to_slice(hex_kid, &mut kid).ok()?;
    Some(kid)
}

/// One `deny_summary` entry to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub minute: i64,
    pub code: String,
    /// The claimed sender, when the requests carried a well-formed one.
    pub claimed: Option<String>,
    /// The `kid-…` label, when this entry is for one claimed key id.
    pub kid_label: Option<String>,
    /// Set when the claims of these failures were dropped, with the reason.
    pub dropped: Option<Dropped>,
    pub count: u64,
}

impl Summary {
    /// The labels of the `deny_summary` entry: the key id, or why there is none, or neither.
    pub fn labels(&self) -> Vec<String> {
        let mark = self.dropped.map(|why| match why {
            Dropped::Full => ledger::CAPPED_LABEL.to_string(),
            Dropped::Uncounted => ledger::UNCOUNTED_LABEL.to_string(),
        });
        self.kid_label.iter().cloned().chain(mark).collect()
    }
}

/// The `deny_summary` entries for a set of closed counters, oldest minute first.
///
/// For each minute and code, the [`MAX_NAMES`] claimed names with the highest counts keep their
/// name (ties go to the lower name) and every other failure folds into `claimed = null`. Then
/// for each minute, code and claimed name: the [`MAX_KIDS`] key ids with the highest counts get
/// one entry each (ties go to the lower key id), and every other failure folds into one entry
/// with no key id. Failures counted after the minute was full come out as one more entry per
/// code, marked capped; those of a minute the store could not count as one more, marked
/// uncounted. The counts of the entries add up to the counts given.
///
/// A key id is counted as its label, which keeps 14 of the 16 bytes: key ids that differ only
/// in the last two share one entry, so no two entries of a group carry the same label.
pub fn summaries(closed: Vec<ClosedCounter>) -> Vec<Summary> {
    type Group = (i64, String, Option<String>, Option<Dropped>);
    type KidLabel = String;
    let mut rows = Vec::with_capacity(closed.len());
    for (minute, code, key, count) in closed {
        let (claimed, kid, dropped) = match Source::parse(&key) {
            Some(Source {
                name: Name::Claimed(c),
                kid,
            }) if plasma_core_proto::id::valid_id(&c) => (Some(c), kid, None),
            Some(Source {
                name: Name::Capped(_), ..
            }) => (None, None, Some(Dropped::Full)),
            Some(Source {
                name: Name::Uncounted(_),
                ..
            }) => (None, None, Some(Dropped::Uncounted)),
            Some(source) => (None, source.kid, None),
            // a key this code cannot read is still a failure that happened: count it
            None => (None, None, None),
        };
        rows.push((minute, code, claimed, kid, dropped, count));
    }

    // F20: per minute and code, the MAX_NAMES claimed names with the highest counts keep their
    // name (ties go to the lower name); every other name folds into `claimed = null`
    let mut by_name: BTreeMap<(i64, String), BTreeMap<String, u64>> = BTreeMap::new();
    for (minute, code, claimed, _, _, count) in &rows {
        if let Some(c) = claimed {
            *by_name
                .entry((*minute, code.clone()))
                .or_default()
                .entry(c.clone())
                .or_default() += count;
        }
    }
    let mut kept: std::collections::BTreeSet<(i64, String, String)> = Default::default();
    for ((minute, code), names) in by_name {
        // the map yields names in ascending order and the sort is stable: ties go to the lower
        let mut names: Vec<(String, u64)> = names.into_iter().collect();
        names.sort_by_key(|(_, n)| Reverse(*n));
        for (name, _) in names.into_iter().take(MAX_NAMES) {
            kept.insert((minute, code.clone(), name));
        }
    }

    let mut groups: BTreeMap<Group, BTreeMap<Option<KidLabel>, u64>> = BTreeMap::new();
    for (minute, code, claimed, kid, dropped, count) in rows {
        let claimed = claimed.filter(|c| kept.contains(&(minute, code.clone(), c.clone())));
        *groups
            .entry((minute, code, claimed, dropped))
            .or_default()
            .entry(kid.as_ref().map(ledger::kid_label))
            .or_default() += count;
    }

    let mut out = vec![];
    for ((minute, code, claimed, dropped), by_label) in groups {
        let mut folded = by_label.get(&None).copied().unwrap_or(0);
        // the map yields labels in ascending order and the sort is stable: ties go to the lower
        let mut labels: Vec<(KidLabel, u64)> = by_label.into_iter().filter_map(|(l, n)| Some((l?, n))).collect();
        labels.sort_by_key(|(_, n)| Reverse(*n));
        let summary = |kid_label, count| Summary {
            minute,
            code: code.clone(),
            claimed: claimed.clone(),
            kid_label,
            dropped,
            count,
        };
        for (rank, (label, n)) in labels.into_iter().enumerate() {
            if rank < MAX_KIDS {
                out.push(summary(Some(label), n));
            } else {
                folded += n;
            }
        }
        if folded > 0 {
            out.push(summary(None, folded));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kid(n: u8) -> Kid {
        [n; 16]
    }

    fn claimed(name: &str, kid: Option<Kid>) -> String {
        Source {
            name: Name::Claimed(name.into()),
            kid,
        }
        .key()
    }

    fn total(s: &[Summary]) -> u64 {
        s.iter().map(|x| x.count).sum()
    }

    #[test]
    fn a_counter_key_reads_back_as_written() {
        for name in [
            Name::Claimed("alice".into()),
            Name::Transport("192.0.2.9".into()),
            Name::Capped("192.0.2.9".into()),
            Name::Uncounted("192.0.2.9".into()),
        ] {
            for kid in [None, Some(kid(7))] {
                let source = Source {
                    name: name.clone(),
                    kid,
                };
                assert_eq!(Source::parse(&source.key()), Some(source));
            }
        }
    }

    #[test]
    fn a_key_written_before_key_ids_were_kept_still_reads() {
        assert_eq!(
            Source::parse("claimed:alice"),
            Some(Source {
                name: Name::Claimed("alice".into()),
                kid: None
            })
        );
    }

    #[test]
    fn a_malformed_key_id_is_not_a_key_id() {
        assert_eq!(Source::parse("kid:zz;claimed:alice"), None);
        assert_eq!(Source::parse("kid:0707;claimed:alice"), None);
    }

    #[test]
    fn one_key_id_gets_one_entry_with_its_label() {
        let s = summaries(vec![(5, "unknown_kid".into(), claimed("alice", Some(kid(0xab))), 324)]);
        assert_eq!(
            s,
            vec![Summary {
                minute: 5,
                code: "unknown_kid".into(),
                claimed: Some("alice".into()),
                kid_label: Some("kid-abababababababababababababab".into()),
                dropped: None,
                count: 324,
            }]
        );
        assert_eq!(s[0].kid_label.as_ref().unwrap().len(), ledger::MAX_LABEL);
    }

    #[test]
    fn invented_key_ids_cannot_grow_the_ledger_and_no_failure_is_lost() {
        // 200 key ids, key id n seen n + 1 times, plus 3 failures with no readable key id
        let mut closed: Vec<ClosedCounter> = (0..200u8)
            .map(|n| {
                (
                    5,
                    "unknown_kid".to_string(),
                    claimed("alice", Some(kid(n))),
                    u64::from(n) + 1,
                )
            })
            .collect();
        closed.push((5, "unknown_kid".into(), claimed("alice", None), 3));
        let given: u64 = closed.iter().map(|c| c.3).sum();

        let s = summaries(closed);
        assert_eq!(s.len(), MAX_KIDS + 1);
        assert_eq!(total(&s), given);
        // the most frequent key ids are the ones named, most frequent first
        let named: Vec<u64> = s.iter().filter(|x| x.kid_label.is_some()).map(|x| x.count).collect();
        assert_eq!(named, vec![200, 199, 198, 197, 196, 195, 194, 193]);
        assert_eq!(s.last().unwrap().kid_label, None);
    }

    #[test]
    fn equal_counts_are_ranked_by_key_id_so_the_result_does_not_depend_on_input_order() {
        let rows = |order: &[u8]| -> Vec<ClosedCounter> {
            order
                .iter()
                .map(|n| (5, "unknown_kid".to_string(), claimed("alice", Some(kid(*n))), 1))
                .collect()
        };
        let forward: Vec<u8> = (0..12).collect();
        let backward: Vec<u8> = (0..12).rev().collect();
        assert_eq!(summaries(rows(&forward)), summaries(rows(&backward)));
        assert_eq!(summaries(rows(&forward))[0].kid_label, Some(ledger::kid_label(&kid(0))));
    }

    #[test]
    fn key_ids_that_share_a_label_share_one_entry() {
        // nine key ids that differ only in the two bytes the label drops
        let closed: Vec<ClosedCounter> = (0..9u8)
            .map(|n| {
                let mut k = kid(0xab);
                k[15] = n;
                (5, "unknown_kid".to_string(), claimed("alice", Some(k)), 2)
            })
            .collect();
        let s = summaries(closed);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].kid_label, Some(ledger::kid_label(&kid(0xab))));
        assert_eq!(s[0].count, 18);
    }

    fn reject(claimed: Option<&str>, claimed_kid: Option<Kid>) -> Reject {
        Reject {
            code: "unknown_kid",
            detail: "kid".into(),
            authenticated: false,
            claimed: claimed.map(String::from),
            claimed_kid,
            security: false,
        }
    }

    #[test]
    fn a_failure_is_counted_by_its_claims_while_the_minute_has_room() {
        let by_name = Source::of(
            &reject(Some("alice"), Some(kid(1))),
            "front-door",
            Some(MAX_OPEN_ROWS - 1),
        );
        assert_eq!(by_name.key(), claimed("alice", Some(kid(1))));
        let no_name = Source::of(&reject(None, Some(kid(1))), "front-door", Some(0));
        assert_eq!(no_name.name, Name::Transport("front-door".into()));
        assert_eq!(no_name.kid, Some(kid(1)));
    }

    #[test]
    fn a_full_minute_counts_every_failure_on_one_row_per_code() {
        let full = MAX_OPEN_ROWS;
        let a = Source::of(&reject(Some("alice"), Some(kid(1))), "front-door", Some(full));
        let b = Source::of(&reject(Some("mallory"), Some(kid(2))), "front-door", Some(full + 7));
        let c = Source::of(&reject(None, None), "front-door", Some(full));
        assert_eq!(a.key(), "capped:front-door");
        assert_eq!((a.key(), b.key()), (b.key(), c.key()));
    }

    #[test]
    fn a_minute_that_could_not_be_counted_keeps_no_claim_and_says_why() {
        let unknown = Source::of(&reject(Some("alice"), Some(kid(1))), "front-door", None);
        assert_eq!(unknown.key(), "uncounted:front-door");
        let other = Source::of(&reject(Some("mallory"), Some(kid(2))), "front-door", None);
        assert_eq!(unknown.key(), other.key(), "one row, whoever was claimed");
    }

    /// A store that can never count must not make every minute read as one under attack.
    #[test]
    fn a_blind_minute_and_a_full_minute_get_different_marks() {
        let s = summaries(vec![
            (5, "unknown_kid".into(), "capped:front-door".into(), 40),
            (5, "unknown_kid".into(), "uncounted:front-door".into(), 6),
        ]);
        assert_eq!(total(&s), 46);
        let count_of = |why| s.iter().find(|x| x.dropped == Some(why)).map(|x| (x.count, x.labels()));
        assert_eq!(
            count_of(Dropped::Full),
            Some((40, vec![ledger::CAPPED_LABEL.to_string()]))
        );
        assert_eq!(
            count_of(Dropped::Uncounted),
            Some((6, vec![ledger::UNCOUNTED_LABEL.to_string()]))
        );
    }

    /// 256 requests fill a minute, so "nobody was named" and "the names were dropped" must not
    /// read the same in the ledger.
    #[test]
    fn failures_counted_past_the_cap_get_their_own_marked_entry() {
        let s = summaries(vec![
            (5, "unknown_kid".into(), "transport:front-door".into(), 3),
            (5, "unknown_kid".into(), "capped:front-door".into(), 40),
            (5, "unknown_kid".into(), claimed("alice", Some(kid(1))), 2),
        ]);
        assert_eq!(total(&s), 45);
        let marked: Vec<&Summary> = s.iter().filter(|x| x.dropped == Some(Dropped::Full)).collect();
        assert_eq!(marked.len(), 1);
        assert_eq!(
            (marked[0].count, &marked[0].claimed, &marked[0].kid_label),
            (40, &None, &None)
        );
        assert_eq!(marked[0].labels(), vec![ledger::CAPPED_LABEL.to_string()]);
        let unnamed = s.iter().find(|x| x.dropped.is_none() && x.claimed.is_none()).unwrap();
        assert_eq!((unnamed.count, unnamed.labels()), (3, vec![]));
    }

    #[test]
    fn minutes_codes_and_claimed_names_are_never_mixed() {
        let s = summaries(vec![
            (6, "unknown_kid".into(), claimed("alice", Some(kid(1))), 1),
            (5, "unknown_kid".into(), claimed("alice", Some(kid(1))), 2),
            (5, "bad_signature".into(), claimed("alice", Some(kid(1))), 4),
            (5, "unknown_kid".into(), claimed("bob", Some(kid(1))), 8),
        ]);
        let seen: Vec<(i64, &str, Option<&str>, u64)> = s
            .iter()
            .map(|x| (x.minute, x.code.as_str(), x.claimed.as_deref(), x.count))
            .collect();
        assert_eq!(
            seen,
            vec![
                (5, "bad_signature", Some("alice"), 4),
                (5, "unknown_kid", Some("alice"), 2),
                (5, "unknown_kid", Some("bob"), 8),
                (6, "unknown_kid", Some("alice"), 1),
            ]
        );
    }

    #[test]
    fn a_transport_caller_or_a_malformed_name_never_reaches_claimed() {
        let transport = Source {
            name: Name::Transport("192.0.2.9".into()),
            kid: Some(kid(2)),
        };
        let s = summaries(vec![
            (5, "bad_header".into(), transport.key(), 1),
            (5, "bad_header".into(), claimed("not a valid id!", Some(kid(2))), 1),
            (5, "bad_header".into(), "a key from some other version".into(), 1),
        ]);
        assert!(s.iter().all(|x| x.claimed.is_none()));
        assert_eq!(total(&s), 3);
    }

    /// F20: more invented names than a minute can count still give at most MAX_NAMES named
    /// groups, the loudest ones, and at most (MAX_NAMES + 1) * (MAX_KIDS + 1) entries.
    #[test]
    fn invented_names_cannot_choose_how_many_entries_a_minute_writes() {
        // 300 names, name n seen n + 1 times under its own key id, plus 5 with no name
        let mut closed: Vec<ClosedCounter> = (0..300u32)
            .map(|n| {
                let name = format!("n{n:03}");
                (
                    5,
                    "unknown_kid".to_string(),
                    claimed(&name, Some(kid((n % 251) as u8))),
                    u64::from(n) + 1,
                )
            })
            .collect();
        closed.push((5, "unknown_kid".into(), "transport:192.0.2.1".into(), 5));
        let given: u64 = closed.iter().map(|c| c.3).sum();

        let s = summaries(closed);
        assert_eq!(total(&s), given, "no failure is lost");
        let mut names: Vec<String> = s.iter().filter_map(|x| x.claimed.clone()).collect();
        names.dedup();
        let want: Vec<String> = (292..300).rev().map(|n| format!("n{n:03}")).collect();
        let mut sorted = names.clone();
        sorted.sort();
        let mut want_sorted = want.clone();
        want_sorted.sort();
        assert_eq!(sorted, want_sorted, "the 8 loudest names keep their name");
        assert!(s.len() <= (MAX_NAMES + 1) * (MAX_KIDS + 1), "{} entries", s.len());
        // everything else, named or not, is in the claimed = null group
        let folded: u64 = s.iter().filter(|x| x.claimed.is_none()).map(|x| x.count).sum();
        let kept: u64 = (292..300u64).map(|n| n + 1).sum();
        assert_eq!(folded, given - kept);
    }

    #[test]
    fn names_with_equal_counts_are_ranked_by_name() {
        let closed: Vec<ClosedCounter> = (0..12u8)
            .rev()
            .map(|n| (5, "unknown_kid".to_string(), claimed(&format!("n{n:02}"), None), 1))
            .collect();
        let mut named: Vec<String> = summaries(closed).into_iter().filter_map(|x| x.claimed).collect();
        named.sort();
        assert_eq!(named, (0..8).map(|n| format!("n{n:02}")).collect::<Vec<_>>());
    }
}
