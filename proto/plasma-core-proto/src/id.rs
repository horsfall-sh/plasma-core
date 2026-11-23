// SPDX-License-Identifier: AGPL-3.0-only

//! Identity ids, tokens and recipients (protocol §1, §5.1 `rcp`, §11).

use crate::topic;
use core::fmt;

pub const MAX_ID: usize = 63;
pub const MAX_TOKEN: usize = 32;

/// An identity id (also the bus id): `[a-z0-9][a-z0-9._-]{0,62}` (§1).
pub fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_ID
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

/// A class or task-class token: `[a-z0-9_-]{1,32}` (§5.1 `class`, §11 `task_class`).
pub fn valid_token(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_TOKEN
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// The recipient of an envelope: `inbox:<id>` or `topic:<routing key>` (§5.1 field 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rcp {
    Inbox(String),
    Topic(String),
}

impl Rcp {
    pub fn parse(s: &str) -> Option<Rcp> {
        if let Some(id) = s.strip_prefix("inbox:") {
            valid_id(id).then(|| Rcp::Inbox(id.to_string()))
        } else if let Some(key) = s.strip_prefix("topic:") {
            topic::valid_key(key).then(|| Rcp::Topic(key.to_string()))
        } else {
            None
        }
    }
}

impl fmt::Display for Rcp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rcp::Inbox(id) => write!(f, "inbox:{id}"),
            Rcp::Topic(k) => write!(f, "topic:{k}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_grammar() {
        assert!(valid_id("heidi") && valid_id("a") && valid_id("0x.y_z") && valid_id(&"a".repeat(63)));
        assert!(!valid_id("") && !valid_id("-a") && !valid_id(".a") && !valid_id("Red") && !valid_id("a/b"));
        assert!(!valid_id(&"a".repeat(64)));
    }

    #[test]
    fn token_grammar() {
        assert!(valid_token("standard") && valid_token("qa_gate-2"));
        assert!(!valid_token("") && !valid_token("Std") && !valid_token("a.b") && !valid_token(&"a".repeat(33)));
    }

    #[test]
    fn rcp_parse_and_display() {
        assert_eq!(Rcp::parse("inbox:ivan"), Some(Rcp::Inbox("ivan".into())));
        assert_eq!(
            Rcp::parse("topic:release.display.applied"),
            Some(Rcp::Topic("release.display.applied".into()))
        );
        assert_eq!(Rcp::parse("inbox:Ivan"), None);
        assert_eq!(Rcp::parse("topic:a..b"), None);
        assert_eq!(Rcp::parse("queue:x"), None);
        assert_eq!(Rcp::parse("ivan"), None);
        assert_eq!(Rcp::Inbox("a".into()).to_string(), "inbox:a");
    }
}
