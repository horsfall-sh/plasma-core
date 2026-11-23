// SPDX-License-Identifier: AGPL-3.0-only

//! Encryption at rest: the file carries no plaintext, every key error is fatal, tampering is
//! caught, and a key never reaches a message or a committed file.

mod rig;

use rig::{key_hex, world};
use plasma_core_store::{BlobStore as _, PayloadStore as _, QueueStore as _, StoreError, block_on};
use plasma_core_store_turso::{Cipher, DbKey, KeyError, TursoStores};

const CANARY_BODY: &[u8] = b"CANARY-BODY-5f21-must-never-touch-the-disk";
const CANARY_CHANNEL: &str = "inbox:canary-5f21";
const CANARY_BLOB: &[u8] = b"CANARY-BLOB-5f21-registry-entry-bytes";

/// Write the canaries through the real store API, then close the database.
fn write_canaries(w: &rig::World, path: &str) {
    block_on(async {
        let mut s = w.open(path, 1000).await.expect("open");
        s.queue.enqueue(CANARY_CHANNEL, [5u8; 32], 1000).await.unwrap();
        s.payloads
            .put([6u8; 32], CANARY_BODY.to_vec(), "work", None)
            .await
            .unwrap();
        s.blobs.put([7u8; 32], CANARY_BLOB.to_vec(), None).await.unwrap();
    });
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn the_files_on_disk_carry_no_plaintext_canary() {
    let w = world("canary", Cipher::Aes256Gcm);
    let path = w.path("bus");
    write_canaries(&w, &path);

    let mut looked_at = 0;
    for suffix in ["", "-wal"] {
        let p = format!("{path}{suffix}");
        let Ok(bytes) = std::fs::read(&p) else { continue };
        if bytes.is_empty() {
            continue;
        }
        looked_at += 1;
        for (what, needle) in [
            ("a message body", CANARY_BODY),
            ("a channel name", CANARY_CHANNEL.as_bytes()),
            ("blob bytes", CANARY_BLOB),
            ("a table name", b"payload".as_slice()),
            ("the SQLite magic", b"SQLite format 3".as_slice()),
        ] {
            assert!(!contains(&bytes, needle), "{p} contains {what} in the clear");
        }
    }
    assert!(looked_at > 0, "no database file was written");
    // and the main file announces itself as encrypted
    let head = std::fs::read(&path).expect("read");
    assert_eq!(&head[..5], b"Turso", "the first page must carry the Turso header");
}

#[test]
fn a_wrong_key_is_refused_and_never_opens_an_empty_database() {
    let w = world("wrong-key", Cipher::Aes256Gcm);
    let path = w.path("bus");
    write_canaries(&w, &path);

    let other = DbKey::from_hex(&key_hex("a-different-key")).unwrap();
    let opened = block_on(TursoStores::open(&path, Cipher::Aes256Gcm, &other, 2000));
    assert!(
        matches!(opened, Err(StoreError::Unavailable(_))),
        "a wrong key must be an error, got {:?}",
        opened.map(|_| "an open database")
    );

    // the right key still works, and the rows are still there: the failed open wrote nothing
    block_on(async {
        let s = w.open(&path, 3000).await.expect("reopen with the right key");
        assert_eq!(s.queue.nonce_epoch().await.unwrap(), 1000);
        let got = s.payloads.get(&[6u8; 32]).await.unwrap();
        assert_eq!(got.as_deref(), Some(CANARY_BODY));
    });
}

#[test]
fn the_same_database_under_a_different_cipher_is_refused() {
    let w = world("cipher-mismatch", Cipher::Aes256Gcm);
    let path = w.path("bus");
    write_canaries(&w, &path);
    let opened = block_on(TursoStores::open(&path, Cipher::Aegis256, &w.key(), 2000));
    assert!(
        matches!(opened, Err(StoreError::Unavailable(_))),
        "the wrong cipher must be an error"
    );
}

#[test]
fn a_plaintext_sqlite_database_is_refused_before_the_engine_touches_it() {
    // the directory name must not contain the words the assertion looks for: the error quotes
    // the path, and an assertion satisfied by the path would pass however the open failed
    let w = world("refuses-a-sqlite-file", Cipher::Aes256Gcm);
    let path = w.path("bus");
    // a real plaintext database with this very schema, made by the same engine with no cipher
    block_on(async {
        let db = turso::Builder::new_local(&path).build().await.expect("plain open");
        let c = db.connect().expect("plain connect");
        for stmt in plasma_core_store::sql::SCHEMA {
            c.execute(*stmt, ()).await.unwrap_or_else(|e| panic!("{stmt}: {e}"));
        }
        // the main file, not only the write-ahead log, must hold the plaintext header
        let mut rows = c
            .query("PRAGMA wal_checkpoint(TRUNCATE)", ())
            .await
            .expect("checkpoint");
        while rows.next().await.expect("checkpoint row").is_some() {}
    });
    let head = std::fs::read(&path).expect("read");
    assert_eq!(
        &head[..15],
        b"SQLite format 3",
        "the fixture must be a plaintext database"
    );
    let opened = block_on(w.open(&path, 2000));
    match opened {
        Err(StoreError::Unavailable(m)) => {
            assert!(
                m.contains("refusing a plaintext SQLite database"),
                "the error must name the reason, got {m}"
            );
        }
        other => panic!("a plaintext database must be refused, got {:?}", other.map(|_| "open")),
    }
    // and it is still the plaintext database it was: nothing was created or overwritten
    let head = std::fs::read(&path).expect("read");
    assert_eq!(&head[..15], b"SQLite format 3");
}

#[test]
fn an_empty_or_missing_path_is_created_encrypted() {
    let w = world("fresh-paths", Cipher::Aes256Gcm);
    // missing
    let missing = w.path("missing");
    block_on(w.open(&missing, 1000)).expect("a missing path is created");
    assert_eq!(&std::fs::read(&missing).unwrap()[..5], b"Turso");
    // zero length
    let empty = w.path("empty");
    std::fs::write(&empty, []).unwrap();
    block_on(w.open(&empty, 1000)).expect("a zero-length file is a fresh database");
    assert_eq!(&std::fs::read(&empty).unwrap()[..5], b"Turso");
    // something else entirely
    let junk = w.path("junk");
    std::fs::write(&junk, b"this is not a database, it is a note to self").unwrap();
    let opened = block_on(w.open(&junk, 1000));
    assert!(
        matches!(opened, Err(StoreError::Unavailable(_))),
        "a file that is not a database must be refused, never overwritten"
    );
    assert!(std::fs::read(&junk).unwrap().starts_with(b"this is not"));
}

#[test]
fn a_tampered_page_is_an_error_and_not_wrong_data() {
    let w = world("tamper", Cipher::Aes256Gcm);
    let path = w.path("bus");
    write_canaries(&w, &path);
    // checkpoint the WAL into the database so the tampering lands on a real page
    block_on(async {
        let s = w.open(&path, 1000).await.expect("open");
        drop(s);
    });

    let mut bytes = std::fs::read(&path).expect("read");
    assert!(bytes.len() >= 4096, "expected at least one page, got {}", bytes.len());
    // flip a bit well past the Turso header, inside the encrypted body of page 1
    let at = 1024;
    bytes[at] ^= 0x01;
    std::fs::write(&path, &bytes).expect("write");

    let opened = block_on(w.open(&path, 1000));
    let result = match opened {
        Err(e) => Err(e),
        // the engine may only notice when the page is read
        Ok(s) => block_on(s.payloads.get(&[6u8; 32])).map(|_| ()),
    };
    assert!(
        matches!(result, Err(StoreError::Unavailable(_))),
        "a tampered page must be an error (the AEAD tag is the point), got {result:?}"
    );
}

#[test]
fn a_key_is_rejected_unless_it_is_thirty_two_bytes_of_hex() {
    assert_eq!(DbKey::from_hex("aabb").err(), Some(KeyError::NotThirtyTwoBytes));
    assert_eq!(DbKey::from_hex(&"z".repeat(64)).err(), Some(KeyError::NotHex));
    assert!(
        DbKey::from_hex(&format!("  {}\n", key_hex("padded"))).is_ok(),
        "whitespace is allowed"
    );
}

#[test]
fn a_key_file_must_be_private_and_a_key_never_prints_itself() {
    let w = world("key-file", Cipher::Aes256Gcm);
    let hex = key_hex("on-disk");
    let p = std::path::Path::new(&w.path("ignored")).with_file_name("bus.key");
    std::fs::write(&p, &hex).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        match DbKey::from_file(&p) {
            Err(KeyError::TooOpen(_)) => {}
            other => panic!("a group-readable key file must be refused, got {other:?}"),
        }
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let key = DbKey::from_file(&p).expect("a 0600 key file loads");

    // neither the key nor its hex may appear in anything the key can print
    let shown = format!("{key:?}");
    assert_eq!(shown, "DbKey(<redacted>)");
    assert!(!shown.contains(&hex[..8]));

    // and a failed open does not put the key in the error either
    let path = w.path("bus");
    std::fs::write(&path, b"not a database").unwrap();
    let msg = match block_on(TursoStores::open(&path, Cipher::Aes256Gcm, &key, 1000)) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("a file that is not a database must be refused"),
    };
    assert!(!msg.contains(&hex[..8]), "the error names the key: {msg}");
}

#[test]
fn an_encrypted_database_is_not_readable_by_an_engine_without_the_key() {
    let w = world("not-sqlite", Cipher::Aes256Gcm);
    let path = w.path("bus");
    write_canaries(&w, &path);
    let head = std::fs::read(&path).expect("read");
    assert_ne!(
        &head[..15],
        b"SQLite format 3",
        "the file must not carry the plaintext header"
    );
    let read = block_on(async {
        let db = turso::Builder::new_local(&path).build().await?;
        let c = db.connect()?;
        let mut rows = c.query("SELECT count(*) FROM queue", ()).await?;
        rows.next().await.map(|_| ())
    });
    assert!(
        read.is_err(),
        "the engine with no key must not be able to read an encrypted database"
    );
}
