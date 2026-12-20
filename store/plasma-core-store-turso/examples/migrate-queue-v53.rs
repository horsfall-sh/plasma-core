// SPDX-License-Identifier: AGPL-3.0-only

//! `migrate-queue-v53`: take a v52 store to F4 schema B (protocol §8.5), or back. Run by an
//! operator with the server stopped, with the **server's own environment**, as `adopt-instance`:
//!
//!     PLASMA_CORE_STORE_DB=/data/bus.db \
//!     PLASMA_CORE_STORE_KEY_FILE=/run/secrets/database-key \
//!     cargo run --example migrate-queue-v53 -- plan|apply|rollback [--force-lose-holds]
//!
//! `PLASMA_CORE_STORE_DEAD_AFTER_S` is the server's `dead_after` (default 86400). `plan` writes
//! nothing. All the work is in [`plasma_core_store_turso::migrate_queue_v53`]; this file only reads
//! the environment, the arguments and the envelope deadline, and prints counts.

use plasma_core_store_turso::{Cipher, DbKey, V53Mode, migrate_queue_v53};
use std::path::Path;

fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} must be set"))
}

fn deadline_of(bytes: &[u8]) -> Result<Option<i64>, String> {
    plasma_core_proto::message::parse_envelope(bytes)
        .map(|p| p.header.deadline)
        .map_err(|e| e.to_string())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let force = args.iter().any(|a| a == "--force-lose-holds");
    let mode = match args.first().map(String::as_str) {
        Some("plan") => V53Mode::Plan,
        Some("apply") => V53Mode::Apply,
        Some("rollback") => V53Mode::Rollback {
            force_lose_holds: force,
        },
        _ => return Err("usage: migrate-queue-v53 plan|apply|rollback [--force-lose-holds]".into()),
    };
    if force && !matches!(mode, V53Mode::Rollback { .. }) {
        return Err("--force-lose-holds applies to rollback only".into());
    }
    let db_path = var("PLASMA_CORE_STORE_DB")?;
    let key_file = var("PLASMA_CORE_STORE_KEY_FILE")?;
    let cipher = match std::env::var("PLASMA_CORE_STORE_CIPHER").as_deref() {
        Ok("aes256gcm") | Err(_) => Cipher::Aes256Gcm,
        Ok("aegis256") => Cipher::Aegis256,
        Ok(other) => return Err(format!("PLASMA_CORE_STORE_CIPHER={other}: aes256gcm or aegis256")),
    };
    let dead_after_s: i64 = match std::env::var("PLASMA_CORE_STORE_DEAD_AFTER_S") {
        Ok(v) => v
            .parse()
            .map_err(|e| format!("PLASMA_CORE_STORE_DEAD_AFTER_S={v}: {e}"))?,
        Err(_) => 86_400,
    };
    if dead_after_s <= 0 {
        return Err("PLASMA_CORE_STORE_DEAD_AFTER_S must be positive".into());
    }
    let key = DbKey::from_file(Path::new(&key_file)).map_err(|e| format!("{key_file}: {e}"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock before the Unix epoch: {e}"))?
        .as_secs() as i64;

    let r = plasma_core_store::block_on(migrate_queue_v53(
        &db_path,
        cipher,
        &key,
        now,
        dead_after_s,
        &deadline_of,
        mode,
    ))
    .map_err(|e| e.to_string())?;
    let from = r.from_v.map_or("v52".to_string(), |v| format!("v{v}"));
    println!(
        "{mode:?} {db_path}: from {from}; inbox entries {}, side rows {}, without envelope {}, held {}, anomalies {}; {}",
        r.inbox_entries,
        r.side_rows,
        r.no_envelope,
        r.held,
        r.anomalies,
        if r.changed { "committed" } else { "nothing written" }
    );
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("migrate-queue-v53: {e}");
        std::process::exit(1);
    }
}
