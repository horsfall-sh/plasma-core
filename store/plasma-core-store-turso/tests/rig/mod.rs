// SPDX-License-Identifier: AGPL-3.0-only

//! Shared test rig. Every database gets a fresh key, generated here at run time: a key for a
//! bus database must never be a committed fixture (operator, 2026-11-10).
//!
//! Both test binaries include this module and each uses part of it.
#![allow(dead_code)]

use plasma_core_store_turso::{Cipher, DbKey, TursoStores};
use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};

pub struct World {
    dir: PathBuf,
    cipher: Cipher,
    hexkey: String,
}

/// A directory of its own under the test target dir, and one key for all of its databases.
pub fn world(name: &str, cipher: Cipher) -> World {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test dir");
    World {
        dir,
        cipher,
        hexkey: key_hex(name),
    }
}

/// 32 bytes derived from the test name and the clock: unpredictable, never written down.
pub fn key_hex(name: &str) -> String {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
            .to_be_bytes(),
    );
    h.update(std::process::id().to_be_bytes());
    hex::encode(h.finalize())
}

impl World {
    pub fn path(&self, db: &str) -> String {
        self.dir.join(format!("{db}.db")).to_string_lossy().into_owned()
    }

    pub fn key(&self) -> DbKey {
        DbKey::from_hex(&self.hexkey).expect("key")
    }

    pub async fn open(&self, path: &str, now: i64) -> Result<TursoStores, plasma_core_store::StoreError> {
        TursoStores::open(path, self.cipher, &self.key(), now).await
    }
}

/// A new, empty encrypted database for one harness function.
pub fn fresh(w: &World, db: &str) -> TursoStores {
    let path = w.path(db);
    plasma_core_store::block_on(w.open(&path, 0)).expect("open")
}

/// Delete a database and everything the engine keeps beside it.
pub fn wipe(path: &str) {
    for suffix in ["", "-wal", "-shm", "-info", ".manifest.json"] {
        let _ = std::fs::remove_file(format!("{path}{suffix}"));
    }
}
