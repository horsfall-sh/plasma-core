// SPDX-License-Identifier: AGPL-3.0-only

//! The store conformance harness against a database encrypted at rest with AES-256-GCM, and
//! the nonce-epoch rule (§7.2) on a fresh or wiped database.

mod rig;

use rig::{fresh, world};
use plasma_core_store::{QueueStore as _, block_on, conformance};
use plasma_core_store_turso::Cipher;

#[test]
fn an_encrypted_database_passes_the_conformance_harness() {
    let w = world("conformance-gcm", Cipher::Aes256Gcm);
    block_on(conformance::queue(fresh(&w, "queue").queue)).unwrap();
    block_on(conformance::registry(fresh(&w, "registry").registry)).unwrap();
    block_on(conformance::ledger(fresh(&w, "ledger").ledger)).unwrap();
    block_on(conformance::payload(fresh(&w, "payload").payloads)).unwrap();
    block_on(conformance::blob(fresh(&w, "blob").blobs)).unwrap();
    block_on(conformance::counter(fresh(&w, "counter").counters)).unwrap();
    block_on(conformance::no_write_on_reject(fresh(&w, "no-write").queue)).unwrap();
    // F4 schema B (§8.5): strikes, hold, dead_after, on the side table
    block_on(conformance::queue_f4(fresh(&w, "queue-f4").queue)).unwrap();
    block_on(conformance::no_write_on_reject_f4(fresh(&w, "no-write-f4").queue)).unwrap();
}

/// AEGIS-256 is the documented alternative; it must pass the same harness to stay an option.
#[test]
fn an_aegis_256_database_passes_the_conformance_harness() {
    let w = world("conformance-aegis", Cipher::Aegis256);
    block_on(conformance::queue(fresh(&w, "queue").queue)).unwrap();
    block_on(conformance::ledger(fresh(&w, "ledger").ledger)).unwrap();
    block_on(conformance::no_write_on_reject(fresh(&w, "no-write").queue)).unwrap();
}

/// Erratum 9 item 7 (architect Q1): a trigger refuses the pair's second insert (index 1); the
/// transaction rolls the first back with it.
#[test]
fn a_pair_whose_second_write_fails_writes_neither() {
    let w = world("pair-fault", Cipher::Aes256Gcm);
    let path = w.path("pair");
    block_on(async {
        drop(w.open(&path, 0).await.unwrap());
        let (db, _) = plasma_core_store_turso::open_database(&path, Cipher::Aes256Gcm, &w.key(), 0, "pair")
            .await
            .unwrap();
        db.connect()
            .unwrap()
            .execute(
                "CREATE TRIGGER fault_pair BEFORE INSERT ON ledger WHEN NEW.idx = 1 \
                 BEGIN SELECT RAISE(ABORT, 'injected fault'); END",
                (),
            )
            .await
            .unwrap();
        drop(db);
        let s = w.open(&path, 0).await.unwrap();
        conformance::ledger_pair_fault(s.ledger).await.unwrap();
    });
}

#[test]
fn a_fresh_or_wiped_database_reports_the_nonce_epoch_as_the_time_of_the_loss() {
    let w = world("nonce-epoch", Cipher::Aes256Gcm);
    block_on(async {
        let path = w.path("epoch");
        let s = w.open(&path, 1000).await.unwrap();
        assert_eq!(s.queue.nonce_epoch().await.unwrap(), 1000);

        // a flush of the nonce set alone moves the epoch to the time of the loss
        s.queue.lose_nonces(1050).await.unwrap();
        assert_eq!(s.queue.nonce_epoch().await.unwrap(), 1050);
        drop(s);

        // reopening an existing database keeps the epoch it already had: never earlier
        let s = w.open(&path, 900).await.unwrap();
        assert_eq!(s.queue.nonce_epoch().await.unwrap(), 1050);
        drop(s);

        // a wiped database reports the time of the wipe, not the time the rows were written
        rig::wipe(&path);
        let s = w.open(&path, 2000).await.unwrap();
        assert_eq!(s.queue.nonce_epoch().await.unwrap(), 2000);
    });
}
