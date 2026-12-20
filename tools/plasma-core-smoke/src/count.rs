// SPDX-License-Identifier: AGPL-3.0-only

//! `registry-count`: how big is a bus's registry, by read only.
//!
//! The bus has no "list every subject" op and the contract is frozen, so the count is made
//! from two reads an auditor already has: the ledger (every registry write leaves an entry that
//! names its subject in a label) and `registry_get` for each name found. Every chain is verified
//! the way the bus verifies it before it is counted. Nothing here signs or posts a registry
//! entry.
//!
//! `--kids FILE` also writes one line per identity, `name status kid_sig kid_kem`, from the
//! verified chains. That list, taken from the old bus while it still serves, is what a new
//! enrol request is held against at a move to a new bus id: an agent that keeps its keys makes
//! the new request with the same signing key, so the request's `kid_sig` must equal this
//! name's line (the request's proof of possession is then a signature by the old identity key
//! over the new bus id). That use is the proposal for the move (the lead's item K7); it is in
//! no frozen spec and binds nobody until the lead rules.
//!
//! The list is NOT complete by itself. It has the limits of the count below: a bootstrap
//! identity has a line only when named with `--subjects`. (When a chain does not verify, or a
//! name would not read as one column, no file is written at all.) So a name with NO line is refused or looked up by hand, never waved through; and the
//! holder reads the status column, since a suspended or revoked identity has its line too.
//!
//! What it cannot see, and says so in its output:
//! * a subject written with no ledger entry (the bootstrap entries, or anything older than the
//!   ledger): name it with `--subjects`;
//! * a subject whose name is not printable ASCII: the ledger holds only a hash of the name;
//! * a subject longer than the label's room: the ledger holds only the first part of the name;
//! * a subject whose first registry write lost its ledger append and is not repaired yet (the
//!   core repairs it at the next write to that subject).

use plasma_core_proto::registry::{self, AdminSet, Body};
use plasma_core_proto::{IdentityStatus, KeyKind, ledger, svc};
use std::collections::{BTreeMap, BTreeSet};

/// `subject_label` in the bus core: `subject-<name>`, or `subject-~<hash>` for a name that is
/// not printable ASCII.
const LABEL_PREFIX: &str = "subject-";
const OP_PREFIX: &str = "op-";

/// The subject names a ledger gives up.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Names {
    /// Names as written. A name in `cut` is in here too: it is tried as it stands.
    pub named: BTreeSet<String>,
    /// Names exactly as long as the label's room: the real name may be longer.
    pub cut: BTreeSet<String>,
    /// Labels that hold a hash of the name. Each is one subject that cannot be fetched.
    pub hashed: BTreeSet<String>,
}

/// Every subject an accepted registry write names. A `recover` is ledgered as a security event,
/// so both kinds are read; a security event that names no subject is passed over. An entry the
/// core wrote again after a lost ledger write (`recovered`) carries the same `subject-` label.
pub fn names_from_ledger(entries: &[ledger::Entry]) -> Names {
    let room = ledger::MAX_LABEL - LABEL_PREFIX.len();
    let mut out = Names::default();
    for e in entries {
        if !matches!(e.ev, ledger::Ev::Registry | ledger::Ev::Security) || e.outcome != "ok" {
            continue;
        }
        if !e.labels.iter().any(|l| l.starts_with(OP_PREFIX)) {
            continue;
        }
        for l in &e.labels {
            if let Some(name) = l.strip_prefix(LABEL_PREFIX) {
                if name.starts_with('~') {
                    out.hashed.insert(name.to_string());
                } else if !name.is_empty() {
                    if name.len() == room {
                        out.cut.insert(name.to_string());
                    }
                    out.named.insert(name.to_string());
                }
            }
        }
    }
    out
}

/// The counts, by a fixed set of plain names, and the subject names behind each (printed only
/// with `--names`).
#[derive(Debug, Default)]
pub struct Counts {
    pub n: BTreeMap<&'static str, u64>,
    pub who: BTreeMap<&'static str, Vec<String>>,
    /// Chains that did not verify: subject and reason. Any of these fails the run.
    pub bad: Vec<(String, String)>,
    /// One per identity: name, status, and the key ids of its current signing and sealing keys
    /// (`-` where it has none). Key ids are hashes of public keys; written only with `--kids`.
    pub kids: Vec<KidLine>,
}

/// One identity's line of the `--kids` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KidLine {
    pub name: String,
    pub status: &'static str,
    pub kid_sig: String,
    pub kid_kem: String,
}

impl KidLine {
    pub fn line(&self) -> String {
        format!("{} {} {} {}", self.name, self.status, self.kid_sig, self.kid_kem)
    }
}

impl Counts {
    fn add(&mut self, key: &'static str, subject: &str) {
        *self.n.entry(key).or_insert(0) += 1;
        self.who.entry(key).or_default().push(subject.to_string());
    }
    fn bump(&mut self, key: &'static str, by: u64) {
        *self.n.entry(key).or_insert(0) += by;
    }
    #[cfg(test)]
    pub fn get(&self, key: &str) -> u64 {
        self.n.get(key).copied().unwrap_or(0)
    }
}

/// Count one subject's chain. An empty chain is a name with nothing behind it (a cut name, or
/// one given by hand that the bus does not hold).
pub fn count_subject(c: &mut Counts, subject: &str, chain: &[Vec<u8>], sets: &[AdminSet], bus_id: &str) {
    if chain.is_empty() {
        c.add("names with no chain", subject);
        return;
    }
    if let Some(kind) = svc::Kind::of(subject) {
        let st = match svc::verify_record_chain(subject, chain, sets, bus_id) {
            Ok(st) => st,
            Err(e) => {
                c.bad.push((subject.to_string(), e.to_string()));
                return;
            }
        };
        let key = match (kind, &st.current.body) {
            (svc::Kind::Table(_), _) => "service tables",
            (svc::Kind::Switch, _) => "service switch records",
            (svc::Kind::Freeze, _) => "bus freeze records",
            (svc::Kind::Rule(_), Body::Rule(r)) if r.retired() => "rules, retired",
            (svc::Kind::Rule(_), _) => "rules, live",
            (svc::Kind::Group(_), Body::Group(g)) if g.retired() => "groups, retired",
            (svc::Kind::Group(_), _) => "groups, live",
            (svc::Kind::Space(_), _) => "spaces",
            (svc::Kind::Inbox(_), _) => "inbox lists",
        };
        c.add(key, subject);
        c.bump("registry entries", chain.len() as u64);
        return;
    }
    let st = match registry::verify_subject_chain(subject, chain, sets, bus_id) {
        Ok(st) => st,
        Err(e) => {
            c.bad.push((subject.to_string(), e.to_string()));
            return;
        }
    };
    let (key, status) = match st.status {
        IdentityStatus::Active => ("identities, active", "active"),
        IdentityStatus::Suspended => ("identities, suspended", "suspended"),
        IdentityStatus::Frozen => ("identities, frozen", "frozen"),
        IdentityStatus::Revoked => ("identities, revoked", "revoked"),
        IdentityStatus::Unknown => ("identities, status unknown", "unknown"),
    };
    c.add(key, subject);
    c.bump("registry entries", chain.len() as u64);
    let kid_now = |kind: KeyKind| {
        st.keys
            .iter()
            .rev()
            .find(|k| k.kind == kind && k.retired_at.is_none() && k.revoked_at.is_none())
            .map_or_else(|| "-".to_string(), |k| hex::encode(k.kid))
    };
    c.kids.push(KidLine {
        name: subject.to_string(),
        status,
        kid_sig: kid_now(KeyKind::Sig),
        kid_kem: kid_now(KeyKind::Kem),
    });
    c.bump("identity keys, all", st.keys.len() as u64);
    let current = |kind: KeyKind| {
        st.keys
            .iter()
            .filter(|k| k.kind == kind && k.retired_at.is_none() && k.revoked_at.is_none())
            .count() as u64
    };
    c.bump("identity keys, current signing", current(KeyKind::Sig));
    c.bump("identity keys, current sealing", current(KeyKind::Kem));
}

/// The lines of the `--kids` file, sorted. Refused, so that no file is written, when a chain did
/// not verify (the list would lack that name and a file cannot say so) or when a name holds
/// white space or a control character (its line would read as other columns).
pub fn kids_file(c: &Counts) -> Result<Vec<String>, String> {
    if !c.bad.is_empty() {
        let mut out: Vec<&str> = c.bad.iter().map(|(s, _)| s.as_str()).collect();
        out.sort_unstable();
        return Err(format!(
            "{} chain(s) did not verify, so the list would not be whole: {}",
            out.len(),
            out.join(", ")
        ));
    }
    if let Some(k) = c
        .kids
        .iter()
        .find(|k| k.name.is_empty() || k.name.chars().any(|ch| ch.is_whitespace() || ch.is_control()))
    {
        return Err(format!(
            "the name {:?} holds white space or a control character and cannot be one column of a line",
            k.name
        ));
    }
    let mut lines: Vec<String> = c.kids.iter().map(KidLine::line).collect();
    lines.sort();
    Ok(lines)
}

/// The report, one `key: number` line each, in a fixed order; names follow a count only when
/// asked for. No key id and no key is in it (key ids go only to the `--kids` file).
pub fn report(c: &Counts, names: bool) -> Vec<String> {
    let mut out = Vec::new();
    for (key, n) in &c.n {
        out.push(format!("{key}: {n}"));
        if names && let Some(who) = c.who.get(key) {
            let mut who = who.clone();
            who.sort();
            for w in who {
                out.push(format!("    {w}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ev: ledger::Ev, outcome: &str, labels: &[&str]) -> ledger::Entry {
        ledger::Entry {
            i: 0,
            prev: [0; 32],
            ts: 1,
            ev,
            actor: "admin0".into(),
            peer: None,
            txn: None,
            step: None,
            seq: None,
            msg: None,
            bh: None,
            blen: None,
            outcome: outcome.into(),
            labels: labels.iter().map(|l| l.to_string()).collect(),
            ref_: None,
            claimed: None,
            count: None,
        }
    }

    #[test]
    fn the_ledger_gives_names_only_from_accepted_registry_writes() {
        let room = ledger::MAX_LABEL - LABEL_PREFIX.len();
        let long = "x".repeat(room);
        let long_label = format!("subject-{long}");
        let entries = vec![
            entry(ledger::Ev::Registry, "ok", &["op-enrol", "subject-bob"]),
            entry(ledger::Ev::Registry, "ok", &["op-suspend", "subject-bob"]),
            entry(ledger::Ev::Registry, "acl_denied", &["op-enrol", "subject-mallory"]),
            entry(ledger::Ev::Security, "ok", &["op-recover", "subject-carol"]),
            // a security event that is not a registry write
            entry(ledger::Ev::Security, "ok", &["subject-dave"]),
            entry(ledger::Ev::Send, "ok", &["op-x", "subject-erin"]),
            entry(
                ledger::Ev::Registry,
                "ok",
                &["op-group", "subject-group:agents", "recovered"],
            ),
            // a plain label is never a name
            entry(
                ledger::Ev::Registry,
                "ok",
                &["op-suspend", "subject-bob", "recovered", "stray"],
            ),
            entry(ledger::Ev::Registry, "ok", &["op-enrol", "subject-~0123abcd"]),
            entry(ledger::Ev::Registry, "ok", &["op-inbox_acl", &long_label]),
        ];
        let got = names_from_ledger(&entries);
        let named: Vec<&str> = got.named.iter().map(String::as_str).collect();
        assert_eq!(named, vec!["bob", "carol", "group:agents", long.as_str()]);
        assert_eq!(got.cut.iter().collect::<Vec<_>>(), vec![&long]);
        assert_eq!(got.hashed.iter().collect::<Vec<_>>(), vec!["~0123abcd"]);
    }

    #[test]
    fn an_empty_chain_is_counted_and_never_verified() {
        let mut c = Counts::default();
        count_subject(&mut c, "ghost", &[], &[], "bus");
        assert_eq!(c.get("names with no chain"), 1);
        assert_eq!(c.get("registry entries"), 0);
        assert!(c.bad.is_empty());
    }

    #[test]
    fn a_chain_that_does_not_verify_is_reported_and_not_counted() {
        let mut c = Counts::default();
        count_subject(&mut c, "bob", &[vec![0xff, 0x00]], &[], "bus");
        count_subject(&mut c, "group:agents", &[vec![0xff, 0x00]], &[], "bus");
        assert_eq!(c.bad.len(), 2);
        assert_eq!(c.get("identities, active"), 0);
        assert_eq!(c.get("groups, live"), 0);
    }

    #[test]
    fn the_kids_file_is_whole_or_not_written() {
        let kid = |name: &str| KidLine {
            name: name.into(),
            status: "active",
            kid_sig: "aa".into(),
            kid_kem: "-".into(),
        };
        let mut c = Counts {
            kids: vec![kid("zed"), kid("amy")],
            ..Counts::default()
        };
        assert_eq!(kids_file(&c).unwrap(), vec!["amy active aa -", "zed active aa -"]);
        // a chain that did not verify: no list at all, and the error names it
        c.bad.push(("bob".into(), "bad".into()));
        let e = kids_file(&c).unwrap_err();
        assert!(e.contains("1 chain(s) did not verify") && e.ends_with(": bob"), "{e}");
        c.bad.clear();
        // a name that would read as two columns
        for name in ["two words", "tab\tname", "line\nbreak", ""] {
            c.kids = vec![kid("amy"), kid(name)];
            assert!(kids_file(&c).unwrap_err().contains("white space"), "{name:?}");
        }
    }

    #[test]
    fn the_report_prints_names_only_when_asked() {
        let mut c = Counts::default();
        c.add("identities, active", "zed");
        c.add("identities, active", "amy");
        assert_eq!(report(&c, false), vec!["identities, active: 2"]);
        assert_eq!(report(&c, true), vec!["identities, active: 2", "    amy", "    zed"]);
    }
}
