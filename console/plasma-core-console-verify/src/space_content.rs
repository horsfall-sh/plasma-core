// SPDX-License-Identifier: AGPL-3.0-only

//! Whether a version's header and body from the space may be believed (spaces spec §9.2).
//!
//! The ledger is believed over the space. The ledger's version entry carries `version`, and
//! `version` is the hash of the header (§5.3), so a header from `get` is believed only when it
//! hashes to that `version`. The header carries `body_hash` = SHA-256(salt ‖ body), so a body
//! from `read` is believed only when it and its salt hash to that `body_hash`. Only then may the
//! body be shown.
//!
//! A header that hashes right but disagrees with its own ledger entry on a field both carry is
//! a finding too: the ledger contradicts itself.
//!
//! [`check_entry`] takes the whole ledger entry and also ties the header to what only the entry
//! says: the header's `author` is the entry's actor, a `signed` or `attested` label says whether
//! the header carries a signature, and an `sq-<name>` label names the header's squire (§5.5,
//! §7.2). Whether a signature is good needs the author's key from the registry; that is not
//! checked here.
//!
//! Nothing here is shown yet. Section 9 wiring decides how the views use it.

use plasma_core_proto::ledger::space::{self as ledger_space, SpaceEntry, Version};
use plasma_core_proto::space::{self, Header, Lane, SALT_LEN};

type Hash = [u8; 32];

/// What the space returned for a body: the salt and exactly the bytes `read` gave.
pub struct Body<'a> {
    pub salt: &'a [u8; SALT_LEN],
    pub bytes: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content<'a> {
    /// The body hashes to the header's `body_hash`, and the header to the ledger's `version`.
    /// Only this may be shown as content.
    Matches(&'a [u8]),
    /// The version has no body (a tombstone or a close). Nothing to show, and nothing wrong.
    NoBody,
    /// The ledger records a body and the space returned none: "recorded, content not
    /// available", with the reason the space gave.
    NotAvailable,
    /// Red: the header does not hash to the ledger's `version`. Nothing from it is fact.
    HeaderNotLedger { ledger: Hash, header: Hash },
    /// Red: the header hashes to the ledger's `version` but is not a well-formed header.
    HeaderBad,
    /// Red: the header and its ledger entry disagree on `field`.
    HeaderDisagrees { field: &'static str },
    /// Red: the ledger entry handed to [`check_entry`] is not a version entry.
    NotAVersion,
    /// Red: the space returned a body for a version with no body.
    UnexpectedBody,
    /// Red: "content does not match the ledger", with the two hashes.
    BodyNotLedger { ledger: Hash, body: Hash },
    /// Red: the body hashes right but its length is not the header's `blen`. The hash covers
    /// the bytes; this ties the header's own length claim to them too.
    BodyLengthNotHeader { header: u64, body: u64 },
}

/// Check what the space returned for the version the ledger records in `entry`.
pub fn check<'a>(entry: &Version, header_bytes: &[u8], body: Option<Body<'a>>) -> Content<'a> {
    let header_version = space::version(header_bytes);
    if header_version != entry.version {
        return Content::HeaderNotLedger {
            ledger: entry.version,
            header: header_version,
        };
    }
    let Ok(header) = Header::decode(header_bytes) else {
        return Content::HeaderBad;
    };
    if let Some(field) = disagreement(entry, &header) {
        return Content::HeaderDisagrees { field };
    }
    match (header.body_hash, body) {
        (None, None) => Content::NoBody,
        (None, Some(_)) => Content::UnexpectedBody,
        (Some(_), None) => Content::NotAvailable,
        (Some(ledger), Some(body)) => {
            let computed = space::body_hash(body.salt, body.bytes);
            let length = body.bytes.len() as u64;
            if computed != ledger {
                Content::BodyNotLedger { ledger, body: computed }
            } else if length != header.blen {
                Content::BodyLengthNotHeader {
                    header: header.blen,
                    body: length,
                }
            } else {
                Content::Matches(body.bytes)
            }
        }
    }
}

/// [`check`], with the whole ledger entry: a header that is believed must also agree with the
/// entry's actor and labels.
///
/// One finding is returned, and the first red wins, in this order: the header against the
/// ledger (`HeaderNotLedger`, `HeaderBad`, `HeaderDisagrees` on a version field), then the
/// header against the entry's actor and labels (`HeaderDisagrees` on `author`, `signed` or
/// `squire`), then the body. So when the attribution disagrees, a body red on the same version
/// is not reported as well: a ledger that contradicts itself outranks content that does not
/// match it, and the page shows one finding per version.
pub fn check_entry<'a>(entry: &SpaceEntry, header_bytes: &[u8], body: Option<Body<'a>>) -> Content<'a> {
    let ledger_space::Body::Version(version) = &entry.body else {
        return Content::NotAVersion;
    };
    let content = check(version, header_bytes, body);
    if matches!(
        content,
        Content::HeaderNotLedger { .. } | Content::HeaderBad | Content::HeaderDisagrees { .. }
    ) {
        return content;
    }
    let header = Header::decode(header_bytes).expect("check decoded it");
    match attribution(entry, &header) {
        Some(field) => Content::HeaderDisagrees { field },
        None => content,
    }
}

/// The first of the header's author, signature and squire on which the entry's actor and
/// labels disagree, if any.
fn attribution(entry: &SpaceEntry, header: &Header) -> Option<&'static str> {
    let has = |label: &str| entry.labels.iter().any(|l| l == label);
    let signed = has("signed");
    let attested = has("attested");
    let squires: Vec<&str> = entry.labels.iter().filter_map(|l| l.strip_prefix("sq-")).collect();
    let squire_label = match squires[..] {
        [] => Some(None),
        [name] => Some(Some(name)),
        _ => None,
    };
    [
        ("author", header.author == entry.actor),
        ("signed", signed != attested && signed == header.sig.is_some()),
        ("squire", squire_label == Some(header.squire.as_deref())),
    ]
    .into_iter()
    .find_map(|(field, agrees)| (!agrees).then_some(field))
}

/// The first field on which the header and its ledger entry disagree, if any.
fn disagreement(entry: &Version, header: &Header) -> Option<&'static str> {
    let mid = header.key.as_deref().map(|key| space::mid(&header.space, key));
    let blen = header.body_hash.map(|_| header.blen);
    [
        ("lane", header.lane == Lane::Main),
        ("space", header.space == entry.space),
        ("mid", mid == entry.mid),
        ("seq", header.n == entry.seq),
        ("prev", header.prev == entry.prev),
        ("op", header.kind == entry.op),
        ("blen", blen == entry.blen),
        ("answers", header.answers == entry.answers),
        ("restores", header.restores == entry.restores),
        ("salt", header.salt_source == entry.salt),
    ]
    .into_iter()
    .find_map(|(field, agrees)| (!agrees).then_some(field))
}
