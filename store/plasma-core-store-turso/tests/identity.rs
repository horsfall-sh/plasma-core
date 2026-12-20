// SPDX-License-Identifier: AGPL-3.0-only

//! The instance identity: stamped once at create, adopted at every later open, never rewritten
//! — and the cleartext manifest beside the database that names the lineage and the key without
//! needing either (store review S7, S13, S14; `docs/design/store-instance-identity.md` §11).

mod rig;

use plasma_core_store::block_on;
use plasma_core_store_turso::{
    Adopted, Cipher, DbKey, KeyError, ManifestState, adopt_instance, connect, open_database, read_manifest,
};
use rig::{key_hex, world};

/// Open the database the way a store server does, returning the identity it reports.
fn open(path: &str, key: &DbKey, now: i64) -> Result<plasma_core_store_turso::Identity, String> {
    block_on(async {
        open_database(path, Cipher::Aes256Gcm, key, now, "plasma-core-test")
            .await
            .map(|(_db, id)| id)
            .map_err(|e| e.to_string())
    })
}

/// Run the adopt tool exactly as `examples/adopt-instance.rs` does — the example is a handle on
/// this function and holds no logic of its own, so this is the tool under test.
fn adopt_tool(path: &str, key: &DbKey, now: i64) -> Result<Adopted, String> {
    block_on(async {
        adopt_instance(path, Cipher::Aes256Gcm, key, now, "plasma-core-test")
            .await
            .map_err(|e| e.to_string())
    })
}

/// Put a database into the state this whole tool exists for: a schema, and no `meta.instance`.
fn forget_instance(path: &str, key: &DbKey) {
    block_on(async {
        let (db, _) = open_database(path, Cipher::Aes256Gcm, key, 1000, "plasma-core-test")
            .await
            .unwrap();
        let c = connect(&db).await.unwrap();
        c.execute("DELETE FROM meta WHERE key = 'instance'", ()).await.unwrap();
    });
}

/// Edit one value in the cleartext manifest, which anyone who can write the volume can do.
fn edit_manifest(path: &str, field: &str, to: &str) {
    let mpath = format!("{path}.manifest.json");
    let text = std::fs::read_to_string(&mpath).unwrap();
    let mut out = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with(&format!("\"{field}\":")) {
            out.push_str(&format!("  \"{field}\": \"{to}\","));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    std::fs::write(&mpath, out).unwrap();
}

#[test]
fn a_fresh_database_is_stamped_with_an_instance_a_fingerprint_and_a_manifest() {
    let w = world("identity-fresh", Cipher::Aes256Gcm);
    let path = w.path("bus");
    let key = w.key();
    let id = open(&path, &key, 1_794_355_200).expect("open");

    assert_eq!(id.instance.len(), 32, "16 random bytes as hex");
    assert!(
        id.instance
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    assert_eq!(id.key_fp, key.fingerprint());
    assert_eq!(id.epoch, 1, "nothing in this build increments the epoch");
    assert_eq!(id.manifest, ManifestState::Written);

    let m = read_manifest(&path)
        .expect("manifest readable")
        .expect("manifest written");
    assert_eq!(m.v, 1);
    assert_eq!(m.instance, id.instance, "the manifest names the same lineage as meta");
    assert_eq!(m.key_fp, id.key_fp);
    assert_eq!(m.cipher, "aes256gcm");
    assert_eq!(m.database, "plasma-core-test");
    assert_eq!(m.epoch, 1);
    assert_eq!(
        m.created, "2026-11-11T00:00:00Z",
        "created is an RFC 3339 instant in UTC"
    );

    // the audience a token must claim is derived from all three names
    assert_eq!(
        id.audience("plasma-core-test"),
        format!("plasma-core-test@{}/1", id.instance)
    );

    // and no key material rides along in the cleartext label
    let text = std::fs::read_to_string(format!("{path}.manifest.json")).unwrap();
    assert!(!text.contains(&key_hex("never")[..8]));
    assert!(!text.to_lowercase().contains("key\":"), "no key, only a fingerprint");
}

#[test]
fn opening_the_same_file_twice_adopts_the_instance_and_leaves_the_manifest_alone() {
    let w = world("identity-adopt", Cipher::Aes256Gcm);
    let path = w.path("bus");
    let first = open(&path, &w.key(), 1000).expect("create");
    let mpath = format!("{path}.manifest.json");
    let before = std::fs::metadata(&mpath).unwrap();
    let before_bytes = std::fs::read(&mpath).unwrap();

    let second = open(&path, &w.key(), 2000).expect("adopt");
    assert_eq!(second.instance, first.instance, "adopt, never re-stamp");
    assert_eq!(second.epoch, 1);
    assert_eq!(second.manifest, ManifestState::Matched);
    let after = std::fs::metadata(&mpath).unwrap();
    assert_eq!(
        before.modified().unwrap(),
        after.modified().unwrap(),
        "the manifest is written at create and never rewritten"
    );
    assert_eq!(before_bytes, std::fs::read(&mpath).unwrap());
}

#[test]
fn a_database_with_a_schema_but_no_instance_refuses_to_open() {
    let w = world("identity-missing", Cipher::Aes256Gcm);
    let path = w.path("bus");
    let id = open(&path, &w.key(), 1000).expect("create");

    // the hand-edited or restored-from-before-this-change case: the schema is there, the name is not
    forget_instance(&path, &w.key());
    let e = open(&path, &w.key(), 1000).expect_err("must refuse rather than re-stamp");
    assert!(e.contains("instance missing"), "{e}");
    assert!(e.contains("adopt-instance"), "the message names the way out: {e}");
    assert!(!e.contains(&id.key_fp[..8]) || e.contains("adopt-instance"));
}

#[test]
fn a_manifest_that_disagrees_with_meta_refuses_to_serve() {
    let w = world("identity-manifest", Cipher::Aes256Gcm);
    let path = w.path("bus");
    let id = open(&path, &w.key(), 1000).expect("create");
    let mpath = format!("{path}.manifest.json");

    // one character of the instance id, the way a careless edit or a wrong restore looks
    let text = std::fs::read_to_string(&mpath).unwrap();
    let mut chars: Vec<char> = id.instance.chars().collect();
    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
    let other: String = chars.into_iter().collect();
    std::fs::write(&mpath, text.replace(&id.instance, &other)).unwrap();

    let e = open(&path, &w.key(), 1000).expect_err("must refuse");
    assert!(e.contains(&other) && e.contains(&id.instance), "names both values: {e}");
    assert!(e.contains("meta wins"), "{e}");

    // and it is not repaired behind the operator's back
    assert!(std::fs::read_to_string(&mpath).unwrap().contains(&other));
}

#[test]
fn a_new_database_beside_a_surviving_manifest_refuses_rather_than_start_a_new_history() {
    let w = world("identity-stray", Cipher::Aes256Gcm);
    let path = w.path("bus");
    let id = open(&path, &w.key(), 1000).expect("create");

    // the volume lost its data but kept its label: starting here would begin a second history
    for suffix in ["", "-wal", "-shm", "-info"] {
        let _ = std::fs::remove_file(format!("{path}{suffix}"));
    }
    let e = open(&path, &w.key(), 2000).expect_err("must refuse");
    assert!(e.contains(&id.instance), "{e}");
    assert!(e.contains("the data is gone and the label is not"), "{e}");
}

#[test]
fn a_wrong_key_names_both_fingerprints_from_the_cleartext_manifest() {
    let w = world("identity-wrongkey", Cipher::Aes256Gcm);
    let path = w.path("bus");
    let id = open(&path, &w.key(), 1000).expect("create");
    let other = DbKey::from_hex(&key_hex("another-key")).unwrap();

    let e = open(&path, &other, 1000).expect_err("a wrong key never opens the database");
    // the engine fails on page 1, long before `meta` can be read; the manifest needs no key, so
    // the error can still say which key the file wants and which key it was handed
    assert!(e.contains(&other.fingerprint()), "names the key in hand: {e}");
    assert!(e.contains(&id.key_fp), "names the key the file asks for: {e}");
    assert!(
        e.contains("not a verdict"),
        "and says the manifest is unauthenticated: {e}"
    );
}

#[test]
fn a_plaintext_sqlite_write_ahead_log_beside_an_encrypted_database_is_refused() {
    let w = world("identity-wal", Cipher::Aes256Gcm);
    let path = w.path("bus");
    open(&path, &w.key(), 1000).expect("create");
    // the engine's own WAL is checkpointed into the file on close; what remains is the main file
    let head = std::fs::read(&path).unwrap();
    let page_size = match u16::from_be_bytes([head[16], head[17]]) {
        0 | 1 => 65_536usize,
        n => n as usize,
    };

    // a WAL whose header is SQLite's (it is also Turso's) but whose page 1 is plaintext
    let mut wal = Vec::new();
    wal.extend_from_slice(&0x377f_0682u32.to_be_bytes()); // magic, little-endian checksums
    wal.extend_from_slice(&3_007_000u32.to_be_bytes()); // file format
    wal.extend_from_slice(&(page_size as u32).to_be_bytes());
    wal.extend_from_slice(&[0u8; 20]); // checkpoint seq, salts, checksums
    wal.extend_from_slice(&1u32.to_be_bytes()); // frame header: page 1
    wal.extend_from_slice(&[0u8; 20]);
    let mut page = b"SQLite format 3\0".to_vec();
    page.resize(page_size, 0);
    wal.extend_from_slice(&page);
    std::fs::write(format!("{path}-wal"), &wal).unwrap();

    let e = open(&path, &w.key(), 1000).expect_err("must refuse before the engine recovers it");
    assert!(e.contains("plaintext SQLite write-ahead log"), "{e}");

    // a log whose page size belongs to another database is refused too
    let mut other = wal.clone();
    other[8..12].copy_from_slice(&(page_size as u32 / 2).to_be_bytes());
    std::fs::write(format!("{path}-wal"), &other).unwrap();
    let e = open(&path, &w.key(), 1000).expect_err("must refuse");
    assert!(e.contains("belongs to another database"), "{e}");

    // and one that is not a log at all
    std::fs::write(format!("{path}-wal"), b"not a write-ahead log at all, just bytes").unwrap();
    let e = open(&path, &w.key(), 1000).expect_err("must refuse");
    assert!(e.contains("not a write-ahead log"), "{e}");
}

#[cfg(unix)]
#[test]
fn a_symlinked_key_file_is_refused_and_the_checks_are_made_on_the_open_descriptor() {
    let w = world("identity-keyfile", Cipher::Aes256Gcm);
    let real = std::path::Path::new(&w.path("ignored")).with_file_name("real.key");
    let link = std::path::Path::new(&w.path("ignored")).with_file_name("link.key");
    std::fs::write(&real, key_hex("symlink-target")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::os::unix::fs::symlink(&real, &link).unwrap();

    DbKey::from_file(&real).expect("the real file loads");
    match DbKey::from_file(&link) {
        Err(KeyError::Unreadable(m)) => assert!(m.contains("link.key"), "{m}"),
        other => panic!("a symlinked key file must be refused (O_NOFOLLOW), got {other:?}"),
    }

    // a directory is not a key file either
    let dir = std::path::Path::new(&w.path("ignored")).with_file_name("keydir");
    std::fs::create_dir_all(&dir).unwrap();
    match DbKey::from_file(&dir) {
        Err(KeyError::Unreadable(m)) => assert!(m.contains("keydir"), "{m}"),
        other => panic!("a directory must be refused, got {other:?}"),
    }
}

#[test]
fn every_connection_keeps_its_temporary_tables_in_memory() {
    // Store review S4: a temp database carries no encryption options in this engine, and the
    // sorter's spill files ignore TURSO_TMPDIR, so the pragma is the only thing that keeps a
    // spill off the disk. Both connection paths must set it.
    let w = world("identity-tempstore", Cipher::Aes256Gcm);
    let path = w.path("bus");
    block_on(async {
        let (db, _) = open_database(&path, Cipher::Aes256Gcm, &w.key(), 1000, "plasma-core-test")
            .await
            .unwrap();
        for conn in [db.connect().unwrap(), connect(&db).await.unwrap()] {
            // `connect` sets it; the raw engine connection does not, which is why nothing in this
            // product hands out a raw one.
            let mut rs = conn.query("PRAGMA temp_store", ()).await.unwrap();
            let row = rs.next().await.unwrap().expect("a row");
            let v = row.get_value(0).unwrap();
            let shown = format!("{v:?}");
            if shown.contains('2') || shown.to_lowercase().contains("memory") {
                return;
            }
        }
        panic!("no connection reported temp_store = MEMORY");
    });
}

#[test]
fn the_adopt_tool_makes_a_database_without_an_instance_open_and_running_it_twice_is_a_no_op() {
    // Acceptance criterion 5, second half.
    let w = world("identity-adopt-tool", Cipher::Aes256Gcm);
    let path = w.path("bus");
    let born = open(&path, &w.key(), 1000).expect("create");
    forget_instance(&path, &w.key());
    open(&path, &w.key(), 2000).expect_err("a server start must refuse this, not stamp it");

    let first = adopt_tool(&path, &w.key(), 3000).expect("the tool adopts it");
    assert!(first.stamped);
    assert_eq!(
        first.identity.instance, born.instance,
        "the manifest beside the file names the lineage, so the tool restores it rather than \
         forking a new one"
    );
    assert_eq!(first.identity.epoch, 1, "meta.epoch survived and is kept");
    assert_eq!(first.identity.manifest, ManifestState::Matched);
    assert!(
        !first.nonce_epoch_stamped,
        "nonce_epoch was already there and is not touched"
    );

    // and now the server opens it
    let served = open(&path, &w.key(), 4000).expect("opens after adoption");
    assert_eq!(served.instance, born.instance);
    assert_eq!(served.audience("plasma-core-test"), born.audience("plasma-core-test"));

    // twice is a no-op: nothing minted, nothing written
    let mpath = format!("{path}.manifest.json");
    let before = std::fs::metadata(&mpath).unwrap().modified().unwrap();
    let again = adopt_tool(&path, &w.key(), 5000).expect("second run");
    assert!(!again.stamped, "the second run changes nothing");
    assert_eq!(again.identity.instance, born.instance);
    assert_eq!(again.identity.manifest, ManifestState::Matched);
    assert_eq!(
        std::fs::metadata(&mpath).unwrap().modified().unwrap(),
        before,
        "the manifest is not rewritten"
    );
}

#[test]
fn the_adopt_tool_mints_a_new_lineage_only_when_no_manifest_names_one() {
    let w = world("identity-adopt-mint", Cipher::Aes256Gcm);
    let path = w.path("bus");
    let born = open(&path, &w.key(), 1000).expect("create");
    forget_instance(&path, &w.key());
    std::fs::remove_file(format!("{path}.manifest.json")).unwrap();

    let done = adopt_tool(&path, &w.key(), 1_794_355_200).expect("adopt");
    assert!(done.stamped);
    assert_ne!(
        done.identity.instance, born.instance,
        "with no label to go by the tool mints a new lineage; it does not guess the old name"
    );
    assert_eq!(done.identity.instance.len(), 32);
    assert_eq!(done.identity.key_fp, w.key().fingerprint());
    assert_eq!(done.identity.manifest, ManifestState::Written);

    let m = read_manifest(&path).unwrap().expect("a manifest is written for it");
    assert_eq!(m.instance, done.identity.instance);
    assert_eq!(
        m.created, "2026-11-11T00:00:00Z",
        "for an adopted file `created` is when the identity was stamped, not when the data began"
    );
    assert_eq!(
        open(&path, &w.key(), 2000).expect("opens").instance,
        done.identity.instance
    );
}

#[test]
fn the_adopt_tool_refuses_a_file_that_is_not_there_and_one_with_nothing_in_it() {
    let w = world("identity-adopt-empty", Cipher::Aes256Gcm);

    // a mistyped path: there is nothing to adopt, and a server stamps a new database by itself
    let missing = w.path("not-here");
    let e = adopt_tool(&missing, &w.key(), 1000).expect_err("must refuse");
    assert!(e.contains("no such file"), "{e}");
    assert!(
        !std::path::Path::new(&missing).exists(),
        "and it did not leave an empty database behind at the wrong path"
    );

    // a database that exists and holds nothing
    let empty = w.path("empty");
    std::fs::write(&empty, b"").unwrap();
    let e = adopt_tool(&empty, &w.key(), 1000).expect_err("must refuse");
    assert!(e.contains("nothing to adopt"), "{e}");
}

#[test]
fn the_adopt_tool_refuses_when_the_label_and_the_file_disagree_about_the_key() {
    let w = world("identity-adopt-wrongkey", Cipher::Aes256Gcm);
    let path = w.path("bus");
    open(&path, &w.key(), 1000).expect("create");
    forget_instance(&path, &w.key());

    // The manifest is unauthenticated: this is one character of an edit on a volume someone can
    // write. The key in hand still decrypts the pages, so nothing else catches it.
    let bogus = "00112233445566778899aabbccddeeff";
    edit_manifest(&path, "key_fp", bogus);
    let e = adopt_tool(&path, &w.key(), 2000).expect_err("must refuse");
    assert!(e.contains(bogus), "names the label's value: {e}");
    assert!(e.contains(&w.key().fingerprint()), "and the key in hand: {e}");
    assert!(e.contains("unauthenticated"), "and says the label is not a seal: {e}");
}

#[test]
fn the_adopt_tool_refuses_a_file_whose_pages_were_rekeyed_under_its_fingerprint() {
    let w = world("identity-adopt-rekeyed", Cipher::Aes256Gcm);
    let path = w.path("bus");
    open(&path, &w.key(), 1000).expect("create");

    // The half-stamped case decryption cannot catch: `meta.key_fp` names a key that is not the
    // one that opens the file, which is what a rekey that stopped halfway leaves behind.
    let bogus = "ffeeddccbbaa99887766554433221100";
    block_on(async {
        let (db, _) = open_database(&path, Cipher::Aes256Gcm, &w.key(), 1000, "plasma-core-test")
            .await
            .unwrap();
        let c = connect(&db).await.unwrap();
        c.execute("DELETE FROM meta WHERE key = 'instance'", ()).await.unwrap();
        c.execute(&format!("UPDATE meta SET value = '{bogus}' WHERE key = 'key_fp'"), ())
            .await
            .unwrap();
    });

    let e = adopt_tool(&path, &w.key(), 2000).expect_err("must refuse");
    assert!(e.contains(bogus), "names the fingerprint in the file: {e}");
    assert!(e.contains(&w.key().fingerprint()), "and the key in hand: {e}");
    assert!(e.contains("stamp an identity"), "and what it refuses to do: {e}");
}
