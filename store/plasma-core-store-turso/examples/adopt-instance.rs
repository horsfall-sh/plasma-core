// SPDX-License-Identifier: AGPL-3.0-only

//! `adopt-instance`: give a database that predates store identity an instance, a key
//! fingerprint, an epoch and a manifest. Run once, by an operator, with the server stopped.
//!
//! It takes the **server's own environment**, so the operator runs it with the same values the
//! server runs with rather than retyping them as flags — a path retyped is a path mistyped, and
//! the one failure this tool must not have is adopting the wrong file:
//!
//!     PLASMA_CORE_STORE_DB=/data/bus.db \
//!     PLASMA_CORE_STORE_KEY_FILE=/run/secrets/database-key \
//!     PLASMA_CORE_STORE_DATABASE=example \
//!     cargo run --example adopt-instance
//!
//! `PLASMA_CORE_STORE_CIPHER` defaults to `aes256gcm`, as in the server. Running it a second time
//! prints "already adopted" and changes nothing.
//!
//! All the work is in [`plasma_core_store_turso::adopt_instance`], which is where the tests reach it;
//! this file is the operator's handle on it and nothing else.

use plasma_core_store_turso::{Cipher, DbKey, ManifestState, adopt_instance};
use std::path::Path;

fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} must be set"))
}

fn run() -> Result<(), String> {
    let db_path = var("PLASMA_CORE_STORE_DB")?;
    let key_file = var("PLASMA_CORE_STORE_KEY_FILE")?;
    let database = var("PLASMA_CORE_STORE_DATABASE")?;
    let cipher = match std::env::var("PLASMA_CORE_STORE_CIPHER").as_deref() {
        Ok("aes256gcm") | Err(_) => Cipher::Aes256Gcm,
        Ok("aegis256") => Cipher::Aegis256,
        Ok(other) => {
            return Err(format!(
                "PLASMA_CORE_STORE_CIPHER={other}: this store serves aes256gcm or aegis256, and \
                 substitutes nothing silently"
            ));
        }
    };
    let key = DbKey::from_file(Path::new(&key_file)).map_err(|e| format!("{key_file}: {e}"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock before the Unix epoch: {e}"))?
        .as_secs() as i64;

    let done = plasma_core_store::block_on(adopt_instance(&db_path, cipher, &key, now, &database))
        .map_err(|e| e.to_string())?;
    let id = &done.identity;

    if done.stamped {
        println!(
            "adopted {db_path}: instance {}, key {}, epoch {}",
            id.instance, id.key_fp, id.epoch
        );
        match id.manifest {
            // The lineage came from the label, so say so: the manifest is unauthenticated, and an
            // operator who sees which value was trusted can still stop and check it.
            ManifestState::Matched => println!("  lineage taken from the manifest beside the file"),
            ManifestState::Written => println!("  manifest written beside the file"),
            ManifestState::Missing => println!("  no manifest (nothing was written)"),
        }
        if done.nonce_epoch_stamped {
            println!("  nonce_epoch set to {now}: nonces older than this moment are refused");
        }
        println!("the server will serve tokens for audience {}", id.audience(&database));
    } else {
        println!(
            "{db_path} is already adopted: instance {}, epoch {} — nothing changed",
            id.instance, id.epoch
        );
        println!("audience {}", id.audience(&database));
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("adopt-instance: {e}");
        std::process::exit(1);
    }
}
