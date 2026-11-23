// SPDX-License-Identifier: AGPL-3.0-only

//! `SPACE_SCHEMA` on the encrypted engine (spaces spec §5.5): the space tables and their
//! insert-only triggers are created, and the engine honours `RAISE(ABORT, …)` for an update, a
//! delete and a `REPLACE` of the record tables, and leaves the derived tables and the body
//! writable. Measured on turso 0.8.3, where triggers need no
//! builder switch; this test is what notices if an engine upgrade changes that.
//!
//! The Turso backend does not apply `SPACE_SCHEMA` yet (there is no durable space store on this
//! engine yet; the rusqlite spike is shelved, see docs/SHELF.md), so the test applies it itself.

mod rig;

use rig::world;
use plasma_core_store::block_on;
use plasma_core_store_turso::{Cipher, open_database};

#[test]
fn the_encrypted_engine_honours_the_insert_only_triggers() {
    let w = world("space-schema", Cipher::Aes256Gcm);
    block_on(async {
        let (db, _) = open_database(&w.path("s"), Cipher::Aes256Gcm, &w.key(), 0, "s")
            .await
            .unwrap();
        let c = db.connect().unwrap();
        // Twice: every statement is IF NOT EXISTS.
        for stmt in plasma_core_store::sql::SPACE_SCHEMA
            .iter()
            .chain(plasma_core_store::sql::SPACE_SCHEMA)
        {
            c.execute(*stmt, ()).await.unwrap_or_else(|e| panic!("{stmt}: {e}"));
        }
        let sp = "x'0101010101010101010101010101010101010101010101010101010101010101'";
        let log = "INSERT INTO space_log(space, lane, n, version, key, kind, author, header, ledger, len)";
        for sql in [
            "INSERT INTO ledger(idx, hash, bytes) VALUES (0, x'a0', x'00')".to_string(),
            "INSERT INTO ledger(idx, hash, bytes) VALUES (1, x'a1', x'00')".to_string(),
            format!(
                "INSERT INTO space(id, name, class, record, ledger, notice) VALUES ({sp}, 'room', 'c', x'00', 0, 0)"
            ),
            format!("{log} VALUES ({sp}, 0, 1, x'02', 'k', 'note', 'alice', x'00', 1, 0)"),
        ] {
            assert_eq!(
                c.execute(sql.as_str(), ())
                    .await
                    .unwrap_or_else(|e| panic!("{sql}: {e}")),
                1
            );
        }
        let replace = log.replacen("INSERT", "INSERT OR REPLACE", 1);
        for sql in [
            "UPDATE space_log SET header = x'01' WHERE n = 1".to_string(),
            "DELETE FROM space_log".to_string(),
            "UPDATE space SET name = 'other'".to_string(),
            "DELETE FROM space".to_string(),
            "UPDATE ledger SET bytes = x'01' WHERE idx = 0".to_string(),
            "DELETE FROM ledger WHERE idx = 1".to_string(),
            // the same (space, lane, n); then a new n with the stored version
            format!("{replace} VALUES ({sp}, 0, 1, x'09', 'k', 'note', 'mallory', x'00', 1, 0)"),
            format!("{replace} VALUES ({sp}, 0, 2, x'02', 'k', 'note', 'mallory', x'00', 1, 0)"),
            "INSERT OR REPLACE INTO ledger(idx, hash, bytes) VALUES (0, x'00', x'00')".to_string(),
            format!("REPLACE INTO space(id, name, class, record, ledger) VALUES ({sp}, 'other', 'c', x'00', 0)"),
        ] {
            let e = c.execute(sql.as_str(), ()).await.expect_err(&sql).to_string();
            assert!(e.contains("insert_only"), "{sql}: {e}");
        }
        // An honest append still goes in, and nothing above changed a row.
        assert_eq!(
            c.execute("INSERT INTO ledger(idx, hash, bytes) VALUES (2, x'a2', x'00')", ())
                .await
                .unwrap(),
            1
        );
        // The triggers stay out of the way of what the design does rewrite: the derived rows,
        // and a body (a shred removes the body and keeps the log row).
        for sql in [
            format!("INSERT INTO space_body(space, lane, n, salt, body) VALUES ({sp}, 0, 1, x'00', x'00')"),
            format!("INSERT INTO space_head(space, seq, aseq, closed, ledger) VALUES ({sp}, 1, 0, 0, 1)"),
            "UPDATE space_head SET seq = 2, ledger = 2".to_string(),
            format!("INSERT INTO space_memory(space, key, n, version, kind) VALUES ({sp}, 'k', 1, x'02', 'note')"),
            format!(
                "INSERT OR REPLACE INTO space_memory(space, key, n, version, kind) VALUES ({sp}, 'k', 2, x'03', 'note')"
            ),
            format!("INSERT INTO space_cursor(space, reader, upto) VALUES ({sp}, 'alice', 1)"),
            format!("INSERT OR REPLACE INTO space_cursor(space, reader, upto) VALUES ({sp}, 'alice', 2)"),
            "DELETE FROM space_body WHERE n = 1".to_string(),
        ] {
            assert_eq!(
                c.execute(sql.as_str(), ())
                    .await
                    .unwrap_or_else(|e| panic!("{sql}: {e}")),
                1,
                "{sql}"
            );
        }
        let mut rows = c
            .query("SELECT (SELECT COUNT(*) FROM ledger), (SELECT COUNT(*) FROM space_log WHERE author = 'alice'), (SELECT COUNT(*) FROM space WHERE name = 'room')", ())
            .await
            .unwrap();
        let row = rows.next().await.unwrap().expect("one row");
        let n = |i: usize| *row.get_value(i).unwrap().as_integer().expect("an integer");
        assert_eq!((n(0), n(1), n(2)), (3, 1, 1));
    });
}
