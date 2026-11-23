// SPDX-License-Identifier: AGPL-3.0-only

//! Service paths, patterns and the permission decision (`docs/a119-contract.md` §2 and §6).
//!
//! There is one spelling of a path. Everything here **validates and never repairs**: no case
//! folding, no trimming, no decoding. The functions are pure, so the bus, the adaptor and the
//! console can share them, and `spec/vectors/call/path.json` (written by an independent Python
//! reference) tests them as functions.

/// Longest path or pattern, in bytes.
pub const MAX_PATH: usize = 128;
/// Longest segment, in bytes.
pub const MAX_SEGMENT: usize = 32;
/// A path has exactly this many segments: `s`, `svc`, service, scope, tool.
pub const SEGMENTS: usize = 5;
pub const MAX_RULE_ID: usize = 19;
pub const MAX_WHO: usize = 16;

/// `[a-z0-9][a-z0-9_-]{0,31}`.
pub fn valid_segment(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_SEGMENT
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// The segments after the leading slash, or `None` when there is no leading slash or the
/// string is too long. `split` keeps empty segments, so `//` and a trailing slash both show
/// up as an empty segment and fail [`valid_segment`].
fn segments(p: &str) -> Option<Vec<&str>> {
    if p.len() > MAX_PATH {
        return None;
    }
    Some(p.strip_prefix('/')?.split('/').collect())
}

/// A canonical service path, borrowed from the string that was validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Path<'a> {
    pub service: &'a str,
    pub scope: &'a str,
    pub tool: &'a str,
}

/// Parse `/s/svc/<service>/<scope>/<tool>`; `None` is `bad_path`.
pub fn parse(p: &str) -> Option<Path<'_>> {
    let s = segments(p)?;
    if s.len() != SEGMENTS || s[0] != "s" || s[1] != "svc" || !s[2..].iter().all(|x| valid_segment(x)) {
        return None;
    }
    Some(Path {
        service: s[2],
        scope: s[3],
        tool: s[4],
    })
}

/// The code for a path as it arrives, in bytes (§2.2): bytes that are not UTF-8 never reach the
/// grammar, and are `bad_cbor`. `None` is a valid path.
pub fn code_for_bytes(b: &[u8]) -> Option<&'static str> {
    match std::str::from_utf8(b) {
        Err(_) => Some("bad_cbor"),
        Ok(s) if valid_path(s) => None,
        Ok(_) => Some("bad_path"),
    }
}

pub fn valid_path(p: &str) -> bool {
    parse(p).is_some()
}

/// A pattern: `/s`, then one to four segments each a literal or `*`, where the last may be
/// `**`. Without `**` it has exactly five segments.
pub fn valid_pattern(p: &str) -> bool {
    let Some(s) = segments(p) else { return false };
    if !(2..=SEGMENTS).contains(&s.len()) || s[0] != "s" {
        return false;
    }
    let last = s.len() - 1;
    for (i, x) in s.iter().enumerate().skip(1) {
        let ok = match *x {
            "**" => i == last,
            "*" => true,
            lit => valid_segment(lit),
        };
        if !ok {
            return false;
        }
    }
    s[last] == "**" || s.len() == SEGMENTS
}

/// Whether a **valid** pattern matches a **valid** path. `*` is exactly one segment; `**` is
/// one or more remaining segments. An invalid pattern or path never matches.
pub fn matches(pattern: &str, path: &str) -> bool {
    if !valid_pattern(pattern) || !valid_path(path) {
        return false;
    }
    let (Some(ps), Some(ks)) = (segments(pattern), segments(path)) else {
        return false;
    };
    for (i, x) in ps.iter().enumerate() {
        if *x == "**" {
            return ks.len() > i;
        }
        if i >= ks.len() || (*x != "*" && *x != ks[i]) {
            return false;
        }
    }
    ps.len() == ks.len()
}

/// Whether two **valid** patterns can match the same path (contract §9: `options` with a
/// pattern lists the rules whose pattern overlaps the asked one). Invalid input never overlaps.
pub fn overlaps(a: &str, b: &str) -> bool {
    if !valid_pattern(a) || !valid_pattern(b) {
        return false;
    }
    let (Some(x), Some(y)) = (segments(a), segments(b)) else {
        return false;
    };
    for i in 0.. {
        match (x.get(i), y.get(i)) {
            (None, None) => return true,
            // `**` is last and takes one or more segments, so the other side needs one here
            (Some(&"**"), Some(_)) | (Some(_), Some(&"**")) => return true,
            (Some(p), Some(q)) if *p == "*" || *q == "*" || p == q => {}
            _ => return false,
        }
    }
    unreachable!()
}

/// A tool's class (§4). Shown to people as an HTTP method; rules name the class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    Read,
    Write,
    Destroy,
    Admin,
}

impl Class {
    pub const ALL: [Class; 4] = [Class::Read, Class::Write, Class::Destroy, Class::Admin];

    pub fn as_str(self) -> &'static str {
        match self {
            Class::Read => "read",
            Class::Write => "write",
            Class::Destroy => "destroy",
            Class::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Option<Class> {
        Class::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// The display alias. `admin` has none.
    pub fn method(self) -> Option<&'static str> {
        match self {
            Class::Read => Some("GET"),
            Class::Write => Some("POST"),
            Class::Destroy => Some("DELETE"),
            Class::Admin => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Allow => "allow",
            Effect::Deny => "deny",
        }
    }

    pub fn parse(s: &str) -> Option<Effect> {
        match s {
            "allow" => Some(Effect::Allow),
            "deny" => Some(Effect::Deny),
            _ => None,
        }
    }
}

/// `[a-z0-9][a-z0-9-]{0,18}`: `rule:<id>` fits a registry subject label whole.
pub fn valid_rule_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_RULE_ID
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// One live rule (§6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub effect: Effect,
    /// Each: an identity id, `group:<name>`, or `*`.
    pub who: Vec<String>,
    pub path: String,
    pub classes: Vec<Class>,
}

impl Rule {
    /// The field that breaks a rule, if any. A retired rule (`classes` empty) is valid.
    pub fn invalid_field(&self) -> Option<&'static str> {
        if !valid_rule_id(&self.id) {
            return Some("id");
        }
        let who_ok = |w: &String| {
            w == "*" || crate::id::valid_id(w) || w.strip_prefix("group:").is_some_and(crate::id::valid_id)
        };
        if self.who.is_empty() || self.who.len() > MAX_WHO || !self.who.iter().all(who_ok) {
            return Some("who");
        }
        let allow = self.effect == Effect::Allow;
        // No allow to everyone for anything but reading.
        if allow && self.who.iter().any(|w| w == "*") && self.classes.iter().any(|c| *c != Class::Read) {
            return Some("who");
        }
        if !valid_pattern(&self.path) {
            return Some("path");
        }
        // No allow spans services: the pattern starts with the literal `/s/svc/<service>/`.
        if allow {
            let s: Vec<&str> = self.path[1..].split('/').collect();
            if !(s.len() >= 4 && s[1] == "svc" && valid_segment(s[2])) {
                return Some("path");
            }
        }
        let mut c = self.classes.clone();
        c.sort();
        c.dedup();
        if c.len() != self.classes.len() {
            return Some("classes");
        }
        None
    }

    fn names(&self, caller: &str, groups: &[&str]) -> bool {
        self.who
            .iter()
            .any(|w| w == "*" || w == caller || w.strip_prefix("group:").is_some_and(|g| groups.contains(&g)))
    }

    /// §6.2 step 1.
    pub fn applies(&self, caller: &str, groups: &[&str], path: &str, class: Class) -> bool {
        self.classes.contains(&class) && self.names(caller, groups) && matches(&self.path, path)
    }
}

/// The outcome of §6.2, with the rule id the ledger reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// An allow applied and no deny did.
    Allow { rule: String },
    /// An explicit deny applied: `policy_denied`.
    Denied { rule: String },
    /// Nothing applied: `acl_denied`. Default deny.
    NoRule,
}

impl Decision {
    pub fn allowed(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }

    pub fn rule(&self) -> Option<&str> {
        match self {
            Decision::Allow { rule } | Decision::Denied { rule } => Some(rule),
            Decision::NoRule => None,
        }
    }

    /// `None` when allowed.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Decision::Allow { .. } => None,
            Decision::Denied { .. } => Some("policy_denied"),
            Decision::NoRule => Some("acl_denied"),
        }
    }
}

/// §6.2: default deny; an explicit deny beats any allow; allows add up. The reported rule is
/// the applying deny with the lowest id in byte order, else the applying allow with the lowest.
/// An invalid path is never allowed: the caller should have refused it as `bad_path` already.
pub fn decide(rules: &[Rule], caller: &str, groups: &[&str], path: &str, class: Class) -> Decision {
    let lowest = |effect: Effect| {
        rules
            .iter()
            .filter(|r| r.effect == effect && r.applies(caller, groups, path, class))
            .map(|r| r.id.as_str())
            .min()
    };
    if let Some(id) = lowest(Effect::Deny) {
        return Decision::Denied { rule: id.to_string() };
    }
    match lowest(Effect::Allow) {
        Some(id) => Decision::Allow { rule: id.to_string() },
        None => Decision::NoRule,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_overlap() {
        let yes = [
            ("/s/**", "/s/svc/memory/homelab/recall"),
            ("/s/svc/memory/**", "/s/svc/*/homelab/*"),
            ("/s/svc/memory/*/recall", "/s/svc/*/homelab/*"),
            ("/s/svc/**", "/s/**"),
        ];
        let no = [
            ("/s/svc/memory/**", "/s/svc/council/**"),
            ("/s/svc/memory/a/recall", "/s/svc/memory/b/*"),
            ("/s/svc/memory/a/b/**", "/s/svc/memory/a/b"),
            ("/s/svc", "/s/**"),
            ("/**", "/s/**"),
        ];
        for (a, b) in yes {
            assert!(overlaps(a, b) && overlaps(b, a), "{a} {b}");
        }
        for (a, b) in no {
            assert!(!overlaps(a, b) && !overlaps(b, a), "{a} {b}");
        }
    }

    fn rule(id: &str, effect: Effect, who: &[&str], path: &str, classes: &[Class]) -> Rule {
        Rule {
            id: id.into(),
            effect,
            who: who.iter().map(|s| s.to_string()).collect(),
            path: path.into(),
            classes: classes.to_vec(),
        }
    }

    #[test]
    fn parse_gives_the_three_parts_and_nothing_is_repaired() {
        let p = parse("/s/svc/memory/homelab/memory_recall").unwrap();
        assert_eq!((p.service, p.scope, p.tool), ("memory", "homelab", "memory_recall"));
        for bad in [
            "/s/svc/memory/homelab/memory_recall/",
            "/s/svc/memory/homelab/Memory_recall",
            " /s/svc/memory/homelab/memory_recall",
            "/s/svc/memory/homelab/memory_recall ",
            "/s/svc//homelab/memory_recall",
        ] {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn an_invalid_pattern_or_path_never_matches() {
        assert!(!matches("/s/svc/**/x", "/s/svc/memory/homelab/x"));
        assert!(!matches("/s/**", "/s/svc/memory/homelab/x/"));
        assert!(!matches("/s/**", "/s/svc/memory/homelab"));
    }

    #[test]
    fn a_deny_beats_every_allow_and_an_invalid_path_is_never_allowed() {
        let rules = [
            rule("a", Effect::Allow, &["*"], "/s/**", &Class::ALL),
            rule("z", Effect::Deny, &["canary"], "/s/**", &Class::ALL),
        ];
        let p = "/s/svc/memory/homelab/memory_recall";
        assert_eq!(
            decide(&rules, "peggy", &[], p, Class::Read),
            Decision::Allow { rule: "a".into() }
        );
        assert_eq!(
            decide(&rules, "canary", &[], p, Class::Read),
            Decision::Denied { rule: "z".into() }
        );
        assert_eq!(
            decide(&rules, "peggy", &[], "/s/svc/memory/homelab/../x", Class::Read),
            Decision::NoRule
        );
        assert_eq!(decide(&[], "peggy", &[], p, Class::Read), Decision::NoRule);
    }

    #[test]
    fn a_group_name_is_not_an_identity_and_the_reverse() {
        let rules = [rule("g", Effect::Allow, &["group:agents"], "/s/**", &[Class::Read])];
        let p = "/s/svc/memory/homelab/memory_recall";
        assert!(decide(&rules, "x", &["agents"], p, Class::Read).allowed());
        // an identity that happens to be called `agents` is not the group
        assert!(!decide(&rules, "agents", &[], p, Class::Read).allowed());
        // and an identity cannot be called `group:agents` at all
        assert!(!crate::id::valid_id("group:agents"));
    }

    #[test]
    fn rule_field_rules() {
        let ok = rule("mem-read", Effect::Allow, &["*"], "/s/svc/memory/**", &[Class::Read]);
        assert_eq!(ok.invalid_field(), None);
        let f = |m: fn(&mut Rule)| {
            let mut r = rule("mem-read", Effect::Allow, &["*"], "/s/svc/memory/**", &[Class::Read]);
            m(&mut r);
            r.invalid_field()
        };
        assert_eq!(f(|r| r.id = "Mem".into()), Some("id"));
        assert_eq!(f(|r| r.id = "a".repeat(25)), Some("id"));
        assert_eq!(f(|r| r.who.clear()), Some("who"));
        assert_eq!(f(|r| r.who = vec!["group:".into()]), Some("who"));
        assert_eq!(f(|r| r.who = vec!["x".into(); 17]), Some("who"));
        assert_eq!(f(|r| r.path = "/s/svc/memory".into()), Some("path"));
        assert_eq!(f(|r| r.classes = vec![Class::Read, Class::Read]), Some("classes"));
        assert_eq!(f(|r| r.classes.clear()), None); // retired
    }
}
