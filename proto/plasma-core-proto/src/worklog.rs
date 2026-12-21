// SPDX-License-Identifier: AGPL-3.0-only

//! The fleet work log as the first persistent topic (A-304 D7, D13), behind a flag. Pure rules:
//! the flag is off unless set explicitly, the topic is persistent with a short body cap, and a
//! joiner trusts a history snapshot only with enough member countersigns.

/// The environment flag that turns the work-log topic on. Absent, empty or anything but `1` is off.
pub const FLAG_ENV: &str = "PLASMA_CORE_WORKLOG_TOPIC";
/// Routing key of the fleet work log topic.
pub const TOPIC_KEY: &str = "fleet.worklog";
/// Persistent topics carry short bodies: 140 characters by default (D13).
pub const BODY_CAP: u64 = 140;

pub fn enabled(flag: Option<&str>) -> bool {
    matches!(flag.map(str::trim), Some("1"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Persistent,
    Expiring,
}

/// What a snapshot message may carry (the charter's `snapshot_policy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotPolicy {
    None,
    WorkLog,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicSpec {
    pub key: &'static str,
    pub class: Class,
    pub body_cap: u64,
    pub snapshot: SnapshotPolicy,
}

/// The work-log topic's creation parameters, or `None` while the flag is off.
pub fn spec(flag: Option<&str>) -> Option<TopicSpec> {
    enabled(flag).then_some(TopicSpec {
        key: TOPIC_KEY,
        class: Class::Persistent,
        body_cap: BODY_CAP,
        snapshot: SnapshotPolicy::WorkLog,
    })
}

/// Countersigns a joiner needs before it trusts a snapshot: all other members when the topic has 3
/// or fewer members, otherwise 2. The poster does not countersign its own snapshot.
pub fn countersigns_needed(members: usize) -> usize {
    if members <= 3 { members.saturating_sub(1) } else { 2 }
}

/// `distinct_valid` is the count of distinct members other than the poster whose countersign over
/// the same `snapshot_digest` verified.
pub fn snapshot_trusted(members: usize, distinct_valid: usize) -> bool {
    members >= 2 && distinct_valid >= countersigns_needed(members)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topic::valid_key;

    #[test]
    fn flag_is_off_unless_exactly_one() {
        assert!(!enabled(None));
        assert!(!enabled(Some("")));
        assert!(!enabled(Some("true")));
        assert!(!enabled(Some("0")));
        assert!(enabled(Some("1")));
        assert!(enabled(Some(" 1\n")));
        assert_eq!(spec(None), None);
    }

    #[test]
    fn spec_is_persistent_short_and_a_valid_key() {
        let s = spec(Some("1")).unwrap();
        assert!(valid_key(s.key));
        assert_eq!(s.class, Class::Persistent);
        assert_eq!(s.body_cap, 140);
        assert_eq!(s.snapshot, SnapshotPolicy::WorkLog);
    }

    #[test]
    fn snapshot_needs_all_when_small_and_two_when_large() {
        assert_eq!(countersigns_needed(2), 1);
        assert_eq!(countersigns_needed(3), 2);
        assert_eq!(countersigns_needed(4), 2);
        assert_eq!(countersigns_needed(20), 2);
        assert!(!snapshot_trusted(3, 1));
        assert!(snapshot_trusted(3, 2));
        assert!(!snapshot_trusted(5, 1));
        assert!(snapshot_trusted(5, 2));
        assert!(!snapshot_trusted(1, 0));
    }
}
