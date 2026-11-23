// SPDX-License-Identifier: AGPL-3.0-only

//! Reels: the agents' conversations, for the operator to read and analyse.
//! `docs/design/console-audit-views.md` § Reels is the specification; this module implements it.
//!
//! The input is a list of [`Record`]s. A record is the shape the decrypt path will produce once
//! rachel's auditor-sealing spec is frozen, not a wire format, so nothing here guesses at that
//! spec. Until then the records come from a JSON fixture (`--reels-fixture`).
//!
//! The rules:
//!
//! - **A conversation is a transaction.** Its messages are ordered by time, then step, then id.
//!   Conversations are listed newest first, by their first message.
//! - **The window trims; the filters choose.** The time window keeps only the messages inside
//!   it (`since <= at < until`) and is applied first. The agent and ask filters then choose
//!   whole conversations from what is left, because the point is the conversation, not a line.
//! - **The ask filter reads opened bodies only.** A sealed message cannot match, so the answer
//!   counts the sealed messages the filter could not read: "no match" is never claimed over mail
//!   the console cannot see.
//! - **Fail closed.** A record with an empty field, or a repeated `msg_id`, refuses the whole
//!   answer. A partial reel would look complete.
//!
//! A body is untrusted text an agent wrote. This module never logs it, and the page renders it as
//! text, never as HTML.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::api::ApiError;

/// At most this many conversations per answer; the answer says when more matched.
pub const MAX_CONVERSATIONS: usize = 200;

/// The largest fixture read, in bytes. The fixture is re-read on every request.
pub const MAX_FIXTURE_BYTES: u64 = 16 * 1024 * 1024;

/// One message, as the source supplies it.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub msg_id: String,
    pub txn: String,
    pub step: u32,
    pub from: String,
    pub to: String,
    pub kind: String,
    /// Unix seconds.
    pub at: u64,
    /// The opened body, or `None` when the message is sealed: sent before auditing, so it carries
    /// no auditor wrap and will never open.
    #[serde(default)]
    pub body: Option<String>,
}

/// What the operator asked to see. Every field is optional.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Filter {
    /// Keep conversations this agent sent or received a message in.
    pub agent: Option<String>,
    /// Keep conversations with an opened body that names this ask, as `A-` and digits.
    pub ask: Option<String>,
    /// Keep messages at or after this unix second.
    pub since: Option<u64>,
    /// Keep messages before this unix second.
    pub until: Option<u64>,
}

impl Filter {
    /// Read the filter from the query, refusing a value that cannot mean what it says.
    pub fn parse(
        agent: Option<&str>,
        ask: Option<&str>,
        since: Option<&str>,
        until: Option<&str>,
    ) -> Result<Filter, ApiError> {
        let text = |v: Option<&str>| v.map(str::trim).filter(|v| !v.is_empty()).map(String::from);
        let second = |name: &str, v: Option<&str>| match text(v) {
            None => Ok(None),
            Some(v) => v
                .parse::<u64>()
                .map(Some)
                .map_err(|_| ApiError::new("bad_request", format!("reels: {name} must be unix seconds"))),
        };
        let ask = text(ask);
        if let Some(a) = &ask
            && !is_ask_id(a)
        {
            return Err(ApiError::new(
                "bad_request",
                "reels: ask must be an ask id, A- and 1 to 5 digits, such as A-501",
            ));
        }
        let filter = Filter {
            agent: text(agent),
            ask,
            since: second("since", since)?,
            until: second("until", until)?,
        };
        if let (Some(s), Some(u)) = (filter.since, filter.until)
            && s >= u
        {
            return Err(ApiError::new("bad_request", "reels: since must be before until"));
        }
        Ok(filter)
    }
}

/// `A-` followed by 1 to 5 ASCII digits.
fn is_ask_id(s: &str) -> bool {
    s.strip_prefix("A-")
        .is_some_and(|n| (1..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// True when `body` names `ask` as a whole id: `A-501` is in "re A-501." but not in "A-5012" or
/// "XA-101".
fn names_ask(body: &str, ask: &str) -> bool {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '-' || c == '_');
    body.match_indices(ask)
        .any(|(i, _)| !word(body[..i].chars().next_back()) && !word(body[i + ask.len()..].chars().next()))
}

/// The answer the page renders.
#[derive(Debug, Serialize)]
pub struct Reels {
    /// Where the records came from: `fixture`, or `none` when no source is configured.
    pub source: String,
    /// Conversations that matched, before the cap.
    pub matched: usize,
    pub conversations: Vec<Conversation>,
    /// Over every matched conversation, not only those shown.
    pub messages: usize,
    pub opened: usize,
    pub sealed: usize,
    /// With an ask filter only: the sealed messages it could not read, in the conversations it
    /// looked at.
    pub ask_unread_sealed: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Conversation {
    pub txn: String,
    pub first_at: u64,
    pub last_at: u64,
    /// Every agent that sent or received a message here, sorted.
    pub agents: Vec<String>,
    pub messages: Vec<Message>,
}

#[derive(Debug, Serialize)]
pub struct Message {
    pub msg_id: String,
    pub step: u32,
    pub from: String,
    pub to: String,
    pub kind: String,
    pub at: u64,
    /// True when there is no body to show: sent before auditing, metadata only.
    pub sealed: bool,
    pub body: Option<String>,
}

/// The answer when no source is configured: the page says so instead of showing an empty reel,
/// which would read as "nobody talked".
pub fn unconfigured() -> Reels {
    Reels {
        source: "none".into(),
        matched: 0,
        conversations: vec![],
        messages: 0,
        opened: 0,
        sealed: 0,
        ask_unread_sealed: None,
    }
}

/// Read a fixture file: a JSON array of records.
pub fn load_fixture(path: &Path) -> Result<Vec<Record>, ApiError> {
    load_fixture_capped(path, MAX_FIXTURE_BYTES)
}

fn load_fixture_capped(path: &Path, max_bytes: u64) -> Result<Vec<Record>, ApiError> {
    use std::io::Read;
    let refuse = |what: String| ApiError::new("reels_source", format!("reels: fixture {}: {what}", path.display()));
    let file = std::fs::File::open(path).map_err(|e| refuse(e.to_string()))?;
    // Read one byte past the cap, so a file that grows while it is read is still caught.
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| refuse(e.to_string()))?;
    if bytes.len() as u64 > max_bytes {
        return Err(refuse(format!("larger than {max_bytes} bytes")));
    }
    // The parse error names a line and column, never the content.
    serde_json::from_slice(&bytes).map_err(|e| {
        ApiError::new(
            "reels_source",
            format!(
                "reels: fixture {} does not parse: line {}, column {}",
                path.display(),
                e.line(),
                e.column()
            ),
        )
    })
}

/// Group, filter and order the records.
pub fn build(source: &str, records: Vec<Record>, filter: &Filter) -> Result<Reels, ApiError> {
    check(&records)?;

    let mut by_txn: BTreeMap<String, Vec<Record>> = BTreeMap::new();
    for r in records {
        let inside = filter.since.is_none_or(|s| r.at >= s) && filter.until.is_none_or(|u| r.at < u);
        if inside {
            by_txn.entry(r.txn.clone()).or_default().push(r);
        }
    }

    let mut ask_unread_sealed = filter.ask.as_ref().map(|_| 0);
    let mut chosen: Vec<Conversation> = Vec::new();
    for (txn, mut msgs) in by_txn {
        if let Some(agent) = &filter.agent
            && !msgs.iter().any(|m| &m.from == agent || &m.to == agent)
        {
            continue;
        }
        if let Some(ask) = &filter.ask {
            let sealed = msgs.iter().filter(|m| m.body.is_none()).count();
            *ask_unread_sealed.as_mut().expect("set with the ask") += sealed;
            if !msgs
                .iter()
                .any(|m| m.body.as_deref().is_some_and(|b| names_ask(b, ask)))
            {
                continue;
            }
        }
        msgs.sort_by(|a, b| (a.at, a.step, &a.msg_id).cmp(&(b.at, b.step, &b.msg_id)));
        let agents: BTreeSet<String> = msgs.iter().flat_map(|m| [m.from.clone(), m.to.clone()]).collect();
        chosen.push(Conversation {
            first_at: msgs.first().map_or(0, |m| m.at),
            last_at: msgs.last().map_or(0, |m| m.at),
            txn,
            agents: agents.into_iter().collect(),
            messages: msgs
                .into_iter()
                .map(|m| Message {
                    sealed: m.body.is_none(),
                    msg_id: m.msg_id,
                    step: m.step,
                    from: m.from,
                    to: m.to,
                    kind: m.kind,
                    at: m.at,
                    body: m.body,
                })
                .collect(),
        });
    }

    // Newest first; the transaction id breaks a tie so the order never depends on the input's.
    chosen.sort_by(|a, b| b.first_at.cmp(&a.first_at).then_with(|| a.txn.cmp(&b.txn)));

    let messages = chosen.iter().map(|c| c.messages.len()).sum();
    let sealed = chosen.iter().flat_map(|c| &c.messages).filter(|m| m.sealed).count();
    let matched = chosen.len();
    chosen.truncate(MAX_CONVERSATIONS);
    Ok(Reels {
        source: source.into(),
        matched,
        conversations: chosen,
        messages,
        opened: messages - sealed,
        sealed,
        ask_unread_sealed,
    })
}

/// Refuse records the reel cannot place: an empty field, or a `msg_id` seen twice.
fn check(records: &[Record]) -> Result<(), ApiError> {
    let mut seen = BTreeSet::new();
    for (i, r) in records.iter().enumerate() {
        let empty = [
            ("msg_id", &r.msg_id),
            ("txn", &r.txn),
            ("from", &r.from),
            ("to", &r.to),
            ("kind", &r.kind),
        ]
        .into_iter()
        .find(|(_, v)| v.trim().is_empty());
        if let Some((field, _)) = empty {
            return Err(ApiError::new(
                "reels_source",
                format!("reels: record {i} has an empty {field}"),
            ));
        }
        if !seen.insert(r.msg_id.as_str()) {
            return Err(ApiError::new(
                "reels_source",
                format!("reels: record {i} repeats msg_id {}", r.msg_id),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: &str, txn: &str, step: u32, from: &str, to: &str, at: u64, body: Option<&str>) -> Record {
        Record {
            msg_id: id.into(),
            txn: txn.into(),
            step,
            from: from.into(),
            to: to.into(),
            kind: "request".into(),
            at,
            body: body.map(String::from),
        }
    }

    fn crew() -> Vec<Record> {
        vec![
            rec("m3", "t1", 2, "rachel", "quinn", 130, Some("approved A-501")),
            rec("m1", "t1", 1, "quinn", "rachel", 100, Some("please review A-501.")),
            rec("m2", "t2", 1, "lead", "sara", 200, None),
            rec("m4", "t3", 1, "mallory", "quinn", 300, Some("A-5012 is unrelated")),
            rec("m5", "t3", 2, "quinn", "mallory", 310, None),
        ]
    }

    fn txns(r: &Reels) -> Vec<&str> {
        r.conversations.iter().map(|c| c.txn.as_str()).collect()
    }

    #[test]
    fn conversations_are_newest_first_and_messages_in_time_order() {
        let r = build("fixture", crew(), &Filter::default()).unwrap();
        assert_eq!(txns(&r), ["t3", "t2", "t1"]);
        let t1 = &r.conversations[2];
        assert_eq!(
            t1.messages.iter().map(|m| m.msg_id.as_str()).collect::<Vec<_>>(),
            ["m1", "m3"]
        );
        assert_eq!((t1.first_at, t1.last_at), (100, 130));
        assert_eq!(t1.agents, ["quinn", "rachel"]);
        assert_eq!((r.messages, r.opened, r.sealed, r.matched), (5, 3, 2, 3));
        assert_eq!(r.ask_unread_sealed, None);
    }

    #[test]
    fn a_tie_in_time_is_ordered_by_step() {
        // The ids sort the other way, so only the step can put step 1 first.
        let recs = vec![rec("a", "t", 2, "x", "y", 5, None), rec("z", "t", 1, "y", "x", 5, None)];
        let r = build("fixture", recs, &Filter::default()).unwrap();
        assert_eq!(r.conversations[0].messages[0].step, 1);
    }

    #[test]
    fn a_sealed_message_has_metadata_only() {
        let r = build("fixture", crew(), &Filter::default()).unwrap();
        let m2 = &r.conversations[1].messages[0];
        assert!(m2.sealed);
        assert_eq!(m2.body, None);
        assert_eq!((m2.from.as_str(), m2.to.as_str()), ("lead", "sara"));
    }

    #[test]
    fn the_agent_filter_keeps_whole_conversations_either_way_round() {
        let f = Filter {
            agent: Some("rachel".into()),
            ..Filter::default()
        };
        let r = build("fixture", crew(), &f).unwrap();
        assert_eq!(txns(&r), ["t1"]);
        assert_eq!(
            r.conversations[0].messages.len(),
            2,
            "the whole conversation, not a line"
        );
        let f = Filter {
            agent: Some("sara".into()),
            ..Filter::default()
        };
        assert_eq!(txns(&build("fixture", crew(), &f).unwrap()), ["t2"], "as recipient too");
    }

    #[test]
    fn the_ask_filter_matches_a_whole_id_and_counts_what_it_could_not_read() {
        let f = Filter {
            ask: Some("A-501".into()),
            ..Filter::default()
        };
        let r = build("fixture", crew(), &f).unwrap();
        assert_eq!(txns(&r), ["t1"], "A-5012 in t3 is not A-501");
        assert_eq!(r.ask_unread_sealed, Some(2), "m2 and m5 are sealed and were looked at");
    }

    #[test]
    fn names_ask_needs_a_boundary_on_both_sides() {
        assert!(names_ask("A-501", "A-501"));
        assert!(names_ask("re: A-501.", "A-501"));
        assert!(names_ask("(A-501)", "A-501"));
        assert!(!names_ask("A-5012", "A-501"));
        assert!(!names_ask("XA-101", "A-501"));
        assert!(!names_ask("A-501-b", "A-501"));
        assert!(names_ask("A-5012 then A-501", "A-501"), "a later whole match counts");
    }

    #[test]
    fn the_window_trims_messages_and_drops_an_emptied_conversation() {
        let f = Filter {
            since: Some(120),
            until: Some(300),
            ..Filter::default()
        };
        let r = build("fixture", crew(), &f).unwrap();
        assert_eq!(txns(&r), ["t2", "t1"], "t3 starts at 300, which is outside");
        assert_eq!(r.conversations[1].messages.len(), 1, "m1 at 100 is trimmed");
    }

    #[test]
    fn the_window_is_applied_before_the_filters() {
        // Only the trimmed message names the ask, and only it involves c. Filtering first would
        // keep t with m2 left in it; trimming first leaves nothing to match.
        let recs = || {
            vec![
                rec("m1", "t", 1, "c", "a", 10, Some("about A-7")),
                rec("m2", "t", 2, "a", "b", 20, Some("noted")),
            ]
        };
        let f = Filter {
            ask: Some("A-7".into()),
            since: Some(15),
            ..Filter::default()
        };
        assert!(build("fixture", recs(), &f).unwrap().conversations.is_empty());
        let f = Filter {
            agent: Some("c".into()),
            since: Some(15),
            ..Filter::default()
        };
        assert!(build("fixture", recs(), &f).unwrap().conversations.is_empty());
        let f = Filter {
            agent: Some("a".into()),
            since: Some(15),
            ..Filter::default()
        };
        assert_eq!(build("fixture", recs(), &f).unwrap().conversations[0].messages.len(), 1);
    }

    #[test]
    fn the_cap_keeps_the_newest_and_says_how_many_matched() {
        let recs = (0..MAX_CONVERSATIONS as u64 + 3)
            .map(|i| rec(&format!("m{i}"), &format!("t{i}"), 1, "a", "b", i, None))
            .collect();
        let r = build("fixture", recs, &Filter::default()).unwrap();
        assert_eq!(r.matched, MAX_CONVERSATIONS + 3);
        assert_eq!(r.conversations.len(), MAX_CONVERSATIONS);
        assert_eq!(r.conversations[0].first_at, MAX_CONVERSATIONS as u64 + 2);
        assert_eq!(r.messages, MAX_CONVERSATIONS + 3, "counts cover every match");
    }

    #[test]
    fn a_repeated_msg_id_or_an_empty_field_refuses_the_whole_answer() {
        let mut recs = crew();
        recs.push(rec("m1", "t9", 1, "a", "b", 1, None));
        let e = build("fixture", recs, &Filter::default()).unwrap_err();
        assert_eq!(e.code, "reels_source");
        assert!(e.detail.contains("repeats msg_id m1"), "{}", e.detail);

        for field in ["msg_id", "txn", "from", "to", "kind"] {
            let mut r = rec("x", "t", 1, "a", "b", 1, None);
            match field {
                "msg_id" => r.msg_id = " ".into(),
                "txn" => r.txn = String::new(),
                "from" => r.from = String::new(),
                "to" => r.to = String::new(),
                _ => r.kind = String::new(),
            }
            let e = build("fixture", vec![r], &Filter::default()).unwrap_err();
            assert!(e.detail.ends_with(&format!("an empty {field}")), "{}", e.detail);
        }
    }

    #[test]
    fn filter_parse_refuses_what_cannot_mean_what_it_says() {
        let p = |a, k, s, u| Filter::parse(a, k, s, u);
        assert_eq!(p(None, None, None, None).unwrap(), Filter::default());
        assert_eq!(
            p(Some(" "), Some(""), None, None).unwrap(),
            Filter::default(),
            "blank is unset"
        );
        let f = p(Some("quinn"), Some("A-501"), Some("10"), Some("20")).unwrap();
        assert_eq!(f.agent.as_deref(), Some("quinn"));
        assert_eq!((f.since, f.until), (Some(10), Some(20)));
        for bad in ["A-", "A-123456", "a-501", "B-101", "A-1x"] {
            let e = p(None, Some(bad), None, None).unwrap_err();
            assert_eq!(e.code, "bad_request", "{bad}");
            assert!(e.detail.contains("ask id"), "{bad}: {}", e.detail);
        }
        assert!(
            p(None, None, Some("yesterday"), None)
                .unwrap_err()
                .detail
                .contains("since must be unix")
        );
        assert!(
            p(None, None, None, Some("-1"))
                .unwrap_err()
                .detail
                .contains("until must be unix")
        );
        assert!(
            p(None, None, Some("20"), Some("20"))
                .unwrap_err()
                .detail
                .contains("before until")
        );
    }

    #[test]
    fn a_fixture_parses_and_refuses_unknown_fields() {
        let dir = std::env::temp_dir().join(format!("reels-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.json");
        std::fs::write(
            &good,
            r#"[{"msg_id":"m","txn":"t","step":1,"from":"a","to":"b","kind":"fyi","at":5,"body":"hi"},
                {"msg_id":"n","txn":"t","step":2,"from":"b","to":"a","kind":"reply","at":6}]"#,
        )
        .unwrap();
        let recs = load_fixture(&good).unwrap();
        assert_eq!(recs.len(), 2);
        let size = std::fs::metadata(&good).unwrap().len();
        assert_eq!(
            load_fixture_capped(&good, size).unwrap().len(),
            2,
            "a file exactly at the cap is read"
        );
        let e = load_fixture_capped(&good, size - 1).unwrap_err();
        assert_eq!(e.code, "reels_source");
        assert!(
            e.detail.contains(&format!("larger than {} bytes", size - 1)),
            "{}",
            e.detail
        );
        assert_eq!(recs[1].body, None, "an absent body is sealed");

        let bad = dir.join("bad.json");
        std::fs::write(
            &bad,
            r#"[{"msg_id":"m","txn":"t","step":1,"from":"a","to":"b","kind":"fyi","at":5,"secret":"x"}]"#,
        )
        .unwrap();
        let e = load_fixture(&bad).unwrap_err();
        assert_eq!(e.code, "reels_source");
        assert!(e.detail.contains("does not parse: line 1"), "{}", e.detail);
        assert!(
            !e.detail.contains("secret"),
            "the error names a place, never the content"
        );

        let e = load_fixture(&dir.join("absent.json")).unwrap_err();
        assert_eq!(e.code, "reels_source");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
