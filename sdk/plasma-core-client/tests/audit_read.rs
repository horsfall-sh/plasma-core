// SPDX-License-Identifier: AGPL-3.0-only

//! A-283 (§6.4): an `audit_readers` identity reads a message and an audit key through its own
//! signer, and one that is not a reader is refused with no bytes. The read is on the ledger
//! before the bytes come back.

mod rig;

use plasma_core_client::audit::{AuditMode, AuditPin, AuditPins, AuditPolicy};
use plasma_core_client::signer::{Error, SendOpts};
use plasma_core_crypto::kem::{Default as Kem, HybridKem};
use plasma_core_proto::Kind;
use plasma_core_store::{KeyStore, LedgerStore, block_on};
use rig::*;

/// alice, bob and carol are enrolled; carol is the one auditor and the one reader.
fn world_with_reader(tag: &str) -> World {
    let w = world3(tag);
    {
        let mut bus = w.link.bus.borrow_mut();
        bus.cfg.audit_mode = plasma_core_core::bus::AuditMode::Accept;
        bus.cfg.audit_canary = ["alice".to_string(), "bob".to_string()].into();
        bus.cfg.auditors = vec!["carol".into()];
        bus.cfg.audit_readers = vec!["carol".into()];
        bus.set_audit_akids_for_test(vec![[0xa1; 16]]);
    }
    block_on(w.link.bus.borrow_mut().registry.key_put_once(&[0xa1; 16], vec![7, 7])).unwrap();
    w
}

fn sealed_send(w: &World) -> [u8; 32] {
    let (_dk, ek) = Kem::keygen_derand(&[0xa1; 32]);
    let mut alice = signer(w, "alice", 1);
    alice.set_audit_policy(AuditPolicy {
        mode: AuditMode::Required,
        canary: Default::default(),
    });
    alice.set_audit_pins(Some(AuditPins {
        current: AuditPin {
            akid: [0xa1; 16],
            pk: ek,
        },
        retiring: None,
    }));
    alice
        .send("bob", Kind::Fyi, b"for the record", SendOpts::default())
        .unwrap()
        .msg_id
}

fn code(e: &Error) -> String {
    e.code().to_string()
}

#[test]
fn a_reader_gets_the_envelope_and_the_read_is_ledgered_first() {
    let w = world_with_reader("audit-read-ok");
    let id = sealed_send(&w);
    let before = ledger_len(&w);
    let mut carol = signer(&w, "carol", 3);
    let got = carol.audit_get(id, "incident 7").unwrap();
    assert_eq!(plasma_core_proto::msg_id(&got.envelope), id);
    assert!(got.body.is_some(), "an audited message returns its (sealed) frame");
    assert_eq!(
        ledger_len(&w),
        before + 1,
        "exactly one audit-read entry, appended with the read"
    );
}

#[test]
fn a_reader_reads_the_wrapped_key_and_a_non_reader_is_refused() {
    let w = world_with_reader("audit-read-key");
    let mut carol = signer(&w, "carol", 3);
    assert_eq!(carol.audit_key_get([0xa1; 16]).unwrap(), vec![7, 7]);
    let mut bob = signer(&w, "bob", 2);
    let e = bob.audit_key_get([0xa1; 16]).unwrap_err();
    assert_eq!(code(&e), "acl_denied", "{e}");
}

#[test]
fn a_non_reader_is_refused_acl_denied_and_nothing_is_ledgered() {
    let w = world_with_reader("audit-read-denied");
    let id = sealed_send(&w);
    for who in [("alice", 1u8), ("bob", 2u8)] {
        let mut s = signer(&w, who.0, who.1);
        let e = s.audit_get(id, "curious").unwrap_err();
        assert_eq!(code(&e), "acl_denied", "{}: {e}", who.0);
    }
    // a refusal may be ledgered as a refusal, but no entry is an audit-read
    let n = ledger_len(&w);
    let all = block_on(w.link.bus.borrow().ledger.range(0, n)).unwrap();
    assert!(
        all.iter().all(|e| !e.2.windows(10).any(|w| w == b"audit-read")),
        "a refused read left an audit-read entry"
    );
}

#[test]
fn an_empty_reason_sends_nothing_and_an_unknown_message_is_not_found() {
    let w = world_with_reader("audit-read-reason");
    let id = sealed_send(&w);
    let mut carol = signer(&w, "carol", 3);
    let e = carol.audit_get(id, "  ").unwrap_err();
    assert_eq!(code(&e), "state");
    let e = carol.audit_get([0xee; 32], "incident 7").unwrap_err();
    assert_eq!(code(&e), "not_found", "{e}");
}
