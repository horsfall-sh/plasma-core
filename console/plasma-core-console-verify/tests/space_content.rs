// SPDX-License-Identifier: AGPL-3.0-only

//! Spaces spec §9.2: the ledger is believed over the space. A header from the space is believed
//! only when it hashes to the ledger's `version`, and a body only when it hashes to the header's
//! `body_hash`. Fed by the spec's own header vectors (spec/vectors/space/header.json).

use serde_json::Value;
use plasma_core_console_verify::space_content::{Body, Content, check, check_entry};
use plasma_core_proto::ledger::space::{self as ledger_space, Leave, SpaceEntry, Version};
use plasma_core_proto::space::Header;

const VECTORS: &str = include_str!("../../../spec/vectors/space/header.json");

/// One positive vector: the header bytes, the salt and body `read` would return, and the
/// ledger's version entry for it, built from the header so that the two agree.
struct Case {
    header: Vec<u8>,
    salt: [u8; 32],
    body: Vec<u8>,
    entry: Version,
}

fn hex32(v: &Value) -> Option<[u8; 32]> {
    v.as_str().map(|s| hex::decode(s).unwrap().try_into().unwrap())
}

fn case(name: &str) -> Case {
    let all: Value = serde_json::from_str(VECTORS).unwrap();
    let v = all["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("no vector {name}"));
    let header = hex::decode(v["expected"]["header"].as_str().unwrap()).unwrap();
    let h = Header::decode(&header).unwrap();
    let entry = Version {
        space: h.space,
        mid: hex32(&v["expected"]["mid"]),
        seq: h.n,
        version: hex32(&v["expected"]["version"]).unwrap(),
        prev: h.prev,
        op: h.kind,
        blen: h.body_hash.map(|_| h.blen),
        class: "standard".into(),
        salt: h.salt_source,
        answers: h.answers,
        restores: h.restores,
    };
    Case {
        header,
        salt: hex32(&v["inputs"]["salt"]).unwrap_or([0; 32]),
        body: hex::decode(v["inputs"]["body"].as_str().unwrap_or("")).unwrap(),
        entry,
    }
}

impl Case {
    fn body(&self) -> Option<Body<'_>> {
        Some(Body {
            salt: &self.salt,
            bytes: &self.body,
        })
    }
}

const WITH_BODY: [&str; 6] = [
    "put-first",
    "put-second",
    "restore",
    "put-empty-body",
    "put-with-sig-field",
    "put-answers",
];

#[test]
fn every_vector_with_a_body_matches_and_may_be_shown() {
    for name in WITH_BODY {
        let c = case(name);
        assert_eq!(
            check(&c.entry, &c.header, c.body()),
            Content::Matches(&c.body[..]),
            "{name}"
        );
    }
}

#[test]
fn a_tombstone_and_a_close_have_no_body_and_nothing_is_wrong() {
    for name in ["tombstone", "close"] {
        let c = case(name);
        assert_eq!(check(&c.entry, &c.header, None), Content::NoBody, "{name}");
    }
}

#[test]
fn a_body_the_space_did_not_return_is_recorded_but_not_available() {
    let c = case("put-first");
    assert_eq!(check(&c.entry, &c.header, None), Content::NotAvailable);
}

#[test]
fn a_body_returned_for_a_version_with_none_is_red() {
    let c = case("tombstone");
    let body = Body {
        salt: &[1; 32],
        bytes: b"x",
    };
    assert_eq!(check(&c.entry, &c.header, Some(body)), Content::UnexpectedBody);
}

#[test]
fn a_changed_body_or_salt_is_not_shown_and_both_hashes_are_given() {
    let c = case("put-first");
    let mut changed = c.body.clone();
    changed[0] ^= 1;
    let body = Body {
        salt: &c.salt,
        bytes: &changed,
    };
    assert!(matches!(
        check(&c.entry, &c.header, Some(body)),
        Content::BodyNotLedger { ledger, body } if ledger != body
    ));
    let salt = [0xb2; 32];
    let body = Body {
        salt: &salt,
        bytes: &c.body,
    };
    assert!(matches!(
        check(&c.entry, &c.header, Some(body)),
        Content::BodyNotLedger { .. }
    ));
}

#[test]
fn a_header_that_does_not_hash_to_the_ledger_version_is_red() {
    let c = case("put-second");
    let mut header = c.header.clone();
    let last = header.len() - 1;
    header[last] ^= 1;
    assert!(matches!(
        check(&c.entry, &header, c.body()),
        Content::HeaderNotLedger { ledger, .. } if ledger == c.entry.version
    ));
}

#[test]
fn a_header_the_ledger_records_but_that_is_not_well_formed_is_red() {
    let mut c = case("put-first");
    c.header = hex::decode("b201000258205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a0300").unwrap();
    c.entry.version = plasma_core_proto::space::version(&c.header);
    assert_eq!(check(&c.entry, &c.header, c.body()), Content::HeaderBad);
}

/// A change to a ledger entry.
type Edit = fn(&mut Version);

#[test]
fn a_ledger_entry_that_disagrees_with_its_own_header_names_the_field() {
    let edits: [(&str, Edit); 9] = [
        ("space", |e| e.space[0] ^= 1),
        ("mid", |e| e.mid = None),
        ("seq", |e| e.seq += 1),
        ("prev", |e| e.prev = Some([7; 32])),
        ("op", |e| e.op = plasma_core_proto::space::Kind::Tombstone),
        ("blen", |e| e.blen = Some(99)),
        ("answers", |e| e.answers = Some([7; 32])),
        ("restores", |e| e.restores = Some([7; 32])),
        ("salt", |e| e.salt = None),
    ];
    for (field, edit) in edits {
        let mut c = case("put-second");
        edit(&mut c.entry);
        assert_eq!(
            check(&c.entry, &c.header, c.body()),
            Content::HeaderDisagrees { field },
            "{field}"
        );
    }
}

#[test]
fn a_header_from_the_ask_lane_is_not_a_main_log_version() {
    let c = case("ask");
    assert_eq!(
        check(&c.entry, &c.header, c.body()),
        Content::HeaderDisagrees { field: "lane" }
    );
}

#[test]
fn a_body_that_hashes_right_but_is_not_the_headers_length_is_red() {
    let mut c = case("put-first");
    let mut h = Header::decode(&c.header).unwrap();
    h.blen += 1;
    c.header = h.encode().unwrap();
    c.entry.version = plasma_core_proto::space::version(&c.header);
    c.entry.blen = Some(h.blen);
    assert_eq!(
        check(&c.entry, &c.header, c.body()),
        Content::BodyLengthNotHeader {
            header: h.blen,
            body: c.body.len() as u64,
        }
    );
}

/// The whole ledger entry for case `c`, with the actor and labels the bus writes for its header.
fn entry_for(c: &Case) -> SpaceEntry {
    let h = Header::decode(&c.header).unwrap();
    let mut labels = vec!["file".to_string()];
    if let Some(squire) = &h.squire {
        labels.push(format!("sq-{squire}"));
    }
    labels.push(if h.sig.is_some() { "signed" } else { "attested" }.into());
    SpaceEntry {
        i: 9,
        prev: [0; 32],
        ts: h.time,
        actor: h.author,
        outcome: "ok".into(),
        labels,
        body: ledger_space::Body::Version(c.entry.clone()),
    }
}

fn relabel(entry: &SpaceEntry, from: &str, to: &[&str]) -> SpaceEntry {
    let mut e = entry.clone();
    let at = e.labels.iter().position(|l| l == from).unwrap();
    e.labels.splice(at..=at, to.iter().map(|l| l.to_string()));
    e
}

#[test]
fn an_entry_whose_actor_and_labels_agree_answers_as_the_version_check_does() {
    for name in WITH_BODY {
        let c = case(name);
        assert_eq!(
            check_entry(&entry_for(&c), &c.header, c.body()),
            Content::Matches(&c.body[..]),
            "{name}"
        );
    }
    let c = case("tombstone");
    assert_eq!(check_entry(&entry_for(&c), &c.header, None), Content::NoBody);
}

#[test]
fn an_author_that_is_not_the_entry_actor_is_red() {
    let c = case("put-first");
    let mut e = entry_for(&c);
    e.actor = "sara".into();
    assert_eq!(
        check_entry(&e, &c.header, c.body()),
        Content::HeaderDisagrees { field: "author" }
    );
    // Red even with no body to show: the header itself is not believed.
    assert_eq!(
        check_entry(&e, &c.header, None),
        Content::HeaderDisagrees { field: "author" }
    );
}

#[test]
fn the_signed_or_attested_label_must_say_whether_the_header_is_signed() {
    let unsigned = case("put-first");
    let e = entry_for(&unsigned);
    let signed = case("put-with-sig-field");
    let s = entry_for(&signed);
    let red = Content::HeaderDisagrees { field: "signed" };
    assert_eq!(
        check_entry(&relabel(&e, "attested", &["signed"]), &unsigned.header, unsigned.body()),
        red
    );
    assert_eq!(
        check_entry(&relabel(&s, "signed", &["attested"]), &signed.header, signed.body()),
        red
    );
    assert_eq!(
        check_entry(&relabel(&e, "attested", &[]), &unsigned.header, unsigned.body()),
        red
    );
    assert_eq!(
        check_entry(
            &relabel(&s, "signed", &["signed", "attested"]),
            &signed.header,
            signed.body()
        ),
        red
    );
}

#[test]
fn the_squire_label_must_name_the_header_squire() {
    let c = case("put-second");
    let e = entry_for(&c);
    let red = Content::HeaderDisagrees { field: "squire" };
    assert_eq!(check_entry(&relabel(&e, "sq-scribe", &[]), &c.header, c.body()), red);
    assert_eq!(
        check_entry(&relabel(&e, "sq-scribe", &["sq-other"]), &c.header, c.body()),
        red
    );
    assert_eq!(
        check_entry(
            &relabel(&e, "sq-scribe", &["sq-scribe", "sq-other"]),
            &c.header,
            c.body()
        ),
        red
    );
    let plain = case("put-first");
    let p = entry_for(&plain);
    assert_eq!(
        check_entry(
            &relabel(&p, "file", &["file", "sq-scribe"]),
            &plain.header,
            plain.body()
        ),
        red
    );
}

#[test]
fn a_header_the_ledger_does_not_believe_is_reported_before_its_attribution() {
    let c = case("put-first");
    let mut e = entry_for(&c);
    e.actor = "sara".into();
    let mut other = c.header.clone();
    let last = other.len() - 1;
    other[last] ^= 1;
    assert!(matches!(
        check_entry(&e, &other, c.body()),
        Content::HeaderNotLedger { .. }
    ));
}

#[test]
fn an_entry_that_is_not_a_version_is_not_checked_as_one() {
    let c = case("put-first");
    let mut e = entry_for(&c);
    e.body = ledger_space::Body::Leave(Leave {
        space: c.entry.space,
        seq: 2,
        version: c.entry.version,
        rights: vec!["write".into()],
        ownerless: false,
        prev: [0; 32],
    });
    assert_eq!(check_entry(&e, &c.header, c.body()), Content::NotAVersion);
}
