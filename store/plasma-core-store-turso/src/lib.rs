// SPDX-License-Identifier: AGPL-3.0-only

//! The store traits over a **local database encrypted at rest with a 256-bit AEAD**, on the
//! Turso engine (`turso` 0.8.3, MIT).
//!
//! Why this engine and not the C libSQL fork: libSQL's only cipher is `aes256cbc` —
//! `libsql_sys::Cipher` has exactly one variant and `sqld` hardcodes it — which is CBC without
//! an HMAC, so it is neither authenticated nor a 256-bit AEAD. The Turso engine encrypts each
//! page with AES-256-GCM (or AEGIS-256) and stores the nonce and tag in the page's reserved
//! bytes; page 1 keeps the SQLite header in the clear and uses it as associated data, and its
//! magic becomes `Turso` + version + cipher id. See `docs/design/storage-libsql.md`.
//!
//! Everything here is fail closed:
//!
//! * There is no unencrypted constructor. [`TursoStores::open`] always takes a [`DbKey`].
//! * A file that is a plaintext SQLite database is refused before the engine sees it, by its
//!   magic bytes, so a key is never silently ignored.
//! * A wrong key is an error from the engine (`Decryption failed for page=1`) on open, never a
//!   fallback to plaintext and never an empty database.
//! * A [`DbKey`] is zeroed on drop and its `Debug` prints `<redacted>`: the key must not reach
//!   logs, error messages, manifests or the repo. Keys come from a file or the environment at
//!   startup — see [`DbKey::from_file`] and [`DbKey::from_env`].
//!
//! The SQL is [`plasma_core_store::sql::SCHEMA`] and the statements are the same ones the
//! Spin-hosted backend issues, so the two backends stay one schema. The engine is async
//! and has no drop-time rollback, so every early return inside a transaction rolls back
//! explicitly (the `bail!` macro), exactly as the Spin backend does.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use turso::{Connection, Value};
use plasma_core_store::*;
use zeroize::{Zeroize, Zeroizing};

mod migrate_v53;
mod stores;

pub use migrate_v53::{DeadlineFn, V53Mode, V53Report, migrate_queue_v53};
pub use stores::{TursoBlob, TursoCounter, TursoLedger, TursoPayload, TursoQueue, TursoRegistry};

/// The at-rest cipher. Both are AEADs with a 256-bit key; nothing else is offered, because a
/// mode without authentication (CBC, SQLCipher's CBC+HMAC) and a 128-bit key (Grover halves the
/// exponent) are both out (operator, 2026-11-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Cipher {
    /// AES-256-GCM: 32-byte key, 12-byte random nonce and 16-byte tag per page. The default.
    #[default]
    Aes256Gcm,
    /// AEGIS-256: 32-byte key, 32-byte nonce and 16-byte tag per page. Faster, and its nonce is
    /// wide enough that random per-page nonces have no birthday bound worth stating; it is a
    /// CFRG draft rather than a FIPS mode, so it is opt-in.
    Aegis256,
}

impl Cipher {
    /// The engine's name for the cipher, as `PRAGMA cipher` and `EncryptionOpts` take it.
    pub fn name(self) -> &'static str {
        match self {
            Cipher::Aes256Gcm => "aes256gcm",
            Cipher::Aegis256 => "aegis256",
        }
    }
}

/// What can go wrong loading a key. No variant carries key material.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The file or variable is missing, or the file could not be read.
    Unreadable(String),
    /// Not 64 hex characters (32 bytes).
    NotThirtyTwoBytes,
    /// Not hexadecimal.
    NotHex,
    /// The key file is readable by group or other; a bus key must be mode 0600.
    TooOpen(String),
    /// The key file is owned by another user, so another user can replace its contents
    /// (store review S13). The mode alone does not say who may write the file.
    NotOurs(String),
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::Unreadable(w) => write!(f, "database key unreadable: {w}"),
            KeyError::NotThirtyTwoBytes => write!(f, "database key must be 32 bytes (64 hex characters)"),
            KeyError::NotHex => write!(f, "database key must be hexadecimal"),
            KeyError::TooOpen(w) => write!(f, "database key file {w} must be mode 0600"),
            KeyError::NotOurs(w) => write!(f, "database key file {w} must be owned by this process's user"),
        }
    }
}

impl std::error::Error for KeyError {}

/// One bus database's at-rest key: 32 bytes, zeroed on drop, never printed.
///
/// One key per database, never shared between buses or environments. It is supplied at startup
/// from a file (mode 0600) or an environment variable, and it belongs in neither `spin.toml`, a
/// Spin runtime-config file, a manifest, a log line nor the repository.
pub struct DbKey([u8; 32]);

impl DbKey {
    /// 64 hex characters. Surrounding whitespace and a trailing newline are allowed.
    pub fn from_hex(s: &str) -> Result<DbKey, KeyError> {
        let s = s.trim();
        if s.len() != 64 {
            return Err(KeyError::NotThirtyTwoBytes);
        }
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(s, &mut bytes).map_err(|_| KeyError::NotHex)?;
        Ok(DbKey(bytes))
    }

    /// Read the key from a file holding the hex key, which must be a regular file, mode 0600 and
    /// owned by this process's user (A-092: a secret readable only by the workload that needs it).
    ///
    /// The checks are made against **the open descriptor**, not the path (store review S13): the
    /// file is opened with `O_NOFOLLOW`, so a symlink planted where the key file belongs is
    /// refused rather than followed, and the mode and owner come from an `fstat` of the handle the
    /// bytes are then read from. A stat of the path followed by a separate open is a window in
    /// which the path can be swapped.
    pub fn from_file(path: &Path) -> Result<DbKey, KeyError> {
        let shown = path.display().to_string();
        let unreadable = |e: std::io::Error| KeyError::Unreadable(format!("{shown}: {e}"));
        #[cfg(unix)]
        {
            use std::io::Read as _;
            use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(unreadable)?;
            let meta = f.metadata().map_err(unreadable)?;
            if !meta.is_file() {
                return Err(KeyError::Unreadable(format!("{shown}: not a regular file")));
            }
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(KeyError::TooOpen(shown.clone()));
            }
            // `geteuid` is an unsafe `libc` call and this crate forbids `unsafe`, so the effective
            // uid comes from `/proc/self/status`, which is exact on Linux — where the store runs.
            // Where that file does not exist the owner check is skipped and the mode check stands;
            // it is a defence in depth, not the only guard.
            if let Some(uid) = effective_uid()
                && meta.uid() != uid
            {
                return Err(KeyError::NotOurs(shown.clone()));
            }
            let mut text = Zeroizing::new(String::new());
            f.read_to_string(&mut text).map_err(unreadable)?;
            DbKey::from_hex(&text)
        }
        #[cfg(not(unix))]
        {
            let text = Zeroizing::new(std::fs::read_to_string(path).map_err(unreadable)?);
            DbKey::from_hex(&text)
        }
    }

    /// Read the key from an environment variable holding the hex key.
    pub fn from_env(var: &str) -> Result<DbKey, KeyError> {
        let text = Zeroizing::new(std::env::var(var).map_err(|_| KeyError::Unreadable(format!("${var} is not set")))?);
        DbKey::from_hex(&text)
    }

    /// The hex form `turso::EncryptionOpts` requires, built once and handed straight over.
    ///
    /// This copy is **not** zeroized, and nothing in this crate can make it so: the engine keeps
    /// the hex key in its own options for the lifetime of the `Database` and exposes no way to
    /// clear it. Store review S3 measured exactly that, and the earlier
    /// `hexkey: key.hex().to_string()` made a second, equally un-zeroized copy on the way in.
    /// Only `open_database` may call this, and `storage-libsql.md` §10 states the limit.
    fn hexkey_for_engine(&self) -> String {
        hex::encode(self.0)
    }

    /// `SHA-256(b"plasma-core-store-key-fp\0" || key)[..16]`, as 32 lowercase hex characters.
    ///
    /// A fingerprint, not an oracle: 128 bits of a preimage-resistant hash over a 256-bit key
    /// confirms "the key I hold is the key this file was built with" and tells whoever reads the
    /// cleartext manifest nothing he could not learn by trying his candidate key against the
    /// ciphertext. The domain-separating prefix keeps it from ever colliding with another hash
    /// this project takes over key material.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"plasma-core-store-key-fp\0");
        h.update(self.0);
        hex::encode(&h.finalize()[..16])
    }
}

impl std::fmt::Debug for DbKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DbKey(<redacted>)")
    }
}

impl Drop for DbKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The SQLite magic a plaintext database starts with; an encrypted one starts with `Turso`.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const TURSO_MAGIC: &[u8; 5] = b"Turso";

fn err(e: turso::Error) -> StoreError {
    StoreError::Unavailable(e.to_string())
}

/// All six stores over one encrypted database.
pub struct TursoStores {
    pub queue: TursoQueue,
    pub blobs: TursoBlob,
    pub payloads: TursoPayload,
    pub ledger: TursoLedger,
    pub counters: TursoCounter,
    pub registry: TursoRegistry,
}

impl TursoStores {
    /// Open (or create) the encrypted database at `path`. `now` becomes the nonce epoch when
    /// the nonce set did not exist yet (§7.2), so a fresh or wiped database reports the time of
    /// the loss and never an earlier one.
    ///
    /// Refuses, without writing anything: a plaintext database, a database under another key,
    /// and anything that is not a database.
    pub async fn open(path: &str, cipher: Cipher, key: &DbKey, now: i64) -> Result<TursoStores, StoreError> {
        // An in-process bus has no hrana database name, so the manifest records the file's own
        // stem. It is a label for a restore operator, never an identity the code trusts (§4).
        let database = Path::new(path)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "plasma-core".to_string());
        let (db, _identity) = open_database(path, cipher, key, now, &database).await?;
        let conn = connect(&db).await?;
        let c = Rc::new(conn);
        Ok(TursoStores {
            queue: TursoQueue(c.clone()),
            blobs: TursoBlob(c.clone()),
            payloads: TursoPayload(c.clone()),
            ledger: TursoLedger(c.clone()),
            counters: TursoCounter(c.clone()),
            registry: TursoRegistry(c),
        })
    }
}

/// The three names a store instance answers to, established at create and verified at every
/// later open (store review S7, B5, B6; `docs/design/store-instance-identity.md`).
///
/// None of them is a secret. The instance id identifies a *lineage of bytes* — this file and
/// every honest copy of it — and grants nothing; the fingerprint is a hash of the key, not the
/// key; the epoch is the fence M5 will turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// 16 bytes from the OS CSPRNG as 32 lowercase hex characters, from `meta.instance`.
    pub instance: String,
    /// `DbKey::fingerprint` of the key this database was created with, from `meta.key_fp`.
    pub key_fp: String,
    /// `meta.epoch`, stamped `1` at create. **Nothing in this build increments it**: the fence
    /// that makes an old copy's tokens worthless is M5's witnessed freeze-and-thaw.
    pub epoch: i64,
    /// What happened with the cleartext manifest beside the database.
    pub manifest: ManifestState,
}

impl Identity {
    /// The token audience for this instance: `<database>@<instance>/<epoch>` (B6).
    ///
    /// A token minted for another database, another lineage or another epoch is refused by the
    /// audience check alone. A token minted for *this* lineage at this epoch still works against
    /// a byte-identical copy of it — that is split brain, and it is M5's epoch bump, not this.
    pub fn audience(&self, database: &str) -> String {
        format!("{database}@{}/{}", self.instance, self.epoch)
    }
}

/// What `open_database` found beside the database file. The caller logs it; a library does not
/// own the process's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestState {
    /// Written by this call, because this call created the database.
    Written,
    /// Present and in agreement with `meta`.
    Matched,
    /// Absent. A warning, never a refusal: a snapshot restore may legitimately drop it.
    Missing,
}

/// The cleartext label beside the database: `<db-path>.manifest.json`.
///
/// Its one job is to let a restore operator holding a PVC snapshot and a box of wrapped keys
/// answer "which key does this file want, and is this the lineage I think it is?" without
/// decrypting anything — `meta` cannot answer that, because reading `meta` needs the key.
///
/// It is **not authenticated**: anyone who can write the volume can write it. It is a label on a
/// box, not a seal. `meta` wins on disagreement, and the disagreement is a refusal rather than a
/// repair, because a file that was moved, a key that was swapped and a label that was edited all
/// deserve a human. It carries no key material and no token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub v: u32,
    pub instance: String,
    pub key_fp: String,
    pub cipher: String,
    pub database: String,
    pub created: String,
    pub epoch: i64,
}

fn manifest_path(db_path: &str) -> PathBuf {
    PathBuf::from(format!("{db_path}.manifest.json"))
}

/// The manifest beside the database at `db_path`, if there is one. Needs no key.
pub fn read_manifest(db_path: &str) -> Result<Option<Manifest>, StoreError> {
    let mpath = manifest_path(db_path);
    match std::fs::read(&mpath) {
        Ok(bytes) => Ok(Some(serde_json::from_slice::<Manifest>(&bytes).map_err(|e| {
            StoreError::Unavailable(format!(
                "{}: the manifest beside this database does not parse ({e}); refusing to serve",
                mpath.display()
            ))
        })?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(StoreError::Unavailable(format!("{}: {e}", mpath.display()))),
    }
}

/// Add the one sentence an operator needs when a database will not open: which key it was handed
/// and which key the file's cleartext label asks for.
///
/// A wrong key fails inside the engine, decrypting page 1, long before `meta.key_fp` can be read
/// — `meta` is behind the encryption. So the fingerprint earns its keep twice: here, where the
/// *manifest* can be read without a key and the two values can be named side by side, and in
/// `adopt`, where it catches a file whose pages were rekeyed without `meta` being updated. The
/// manifest is unauthenticated, so this is a hint for a human, never a verdict.
fn key_hint(path: &str, key_fp: &str, e: StoreError) -> StoreError {
    let StoreError::Unavailable(msg) = e else { return e };
    match read_manifest(path) {
        Ok(Some(m)) if m.key_fp != key_fp => StoreError::Unavailable(format!(
            "{msg} — the key in hand has fingerprint {key_fp}, and the manifest beside this \
             database asks for {}; the manifest is cleartext and unauthenticated, so this is a \
             hint for whoever holds the keys, not a verdict",
            m.key_fp
        )),
        Ok(Some(_)) => StoreError::Unavailable(format!(
            "{msg} — the key in hand ({key_fp}) is the one the manifest beside this database asks \
             for, so the file itself is the suspect"
        )),
        _ => StoreError::Unavailable(msg),
    }
}

/// Open the engine on `path` with `key` and set the pragmas, proving the key on the way past.
///
/// [`open_database`] and [`adopt_instance`] share it so that the server and the one-shot tool
/// open a file in exactly the same way — a tool that opened it a little differently is a tool
/// whose answer does not transfer.
async fn open_engine(
    path: &str,
    cipher: Cipher,
    key: &DbKey,
    key_fp: &str,
) -> Result<(turso::Database, Connection), StoreError> {
    preflight(Path::new(path))?;
    let db = turso::Builder::new_local(path)
        .experimental_encryption(true)
        .with_encryption(turso::EncryptionOpts {
            cipher: cipher.name().to_string(),
            hexkey: key.hexkey_for_engine(),
        })
        .build()
        .await
        .map_err(|e| key_hint(path, key_fp, err(e)))?;
    let conn = db.connect().map_err(err)?;
    // The first statement is what proves the key: the engine decrypts page 1 to run it.
    // `journal_mode` answers with a row, so it goes through `query`. It is a property of the
    // file, so it is set here once; `synchronous` and `temp_store` are per connection and are
    // also set in `connect`.
    let _ = conn
        .query("PRAGMA journal_mode=WAL", ())
        .await
        .map_err(|e| key_hint(path, key_fp, err(e)))?;
    conn.execute("PRAGMA synchronous=FULL", ()).await.map_err(err)?;
    conn.execute("PRAGMA temp_store=MEMORY", ()).await.map_err(err)?;
    Ok((db, conn))
}

/// The statement that answers "was there anything here before this call?". `meta` is created by
/// the schema, so the question has to be asked before the schema is applied — it is what
/// separates "create and stamp" from "adopt".
const ANY_TABLE: &str = "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' LIMIT 1";

/// One wording for "this is not the key this file was made with", so the server and the tool
/// cannot drift apart on the sentence an operator reads at 3am. `refusing` completes it.
fn fp_mismatch(found: &str, have: &str, refusing: &str) -> StoreError {
    StoreError::Unavailable(format!(
        "key fingerprint does not match this database: the file was created with key {found}, \
         the key in hand is {have}; refusing to {refusing}"
    ))
}

/// Open (or create) the encrypted database at `path` and return the handle and its [`Identity`],
/// with the schema applied, the identity stamped or adopted, and the nonce epoch seeded —
/// everything [`TursoStores::open`] does except binding the six stores to one connection.
///
/// This is the only way anything in plasma-core opens an encrypted store, so the key rules, the
/// pre-flight and the identity checks live in one place: [`TursoStores::open`] uses it for an
/// in-process bus, and the store server (`plasma-core-store-server`) uses it for a bus that reaches
/// the engine over hrana. There is still no constructor that opens a database unencrypted.
///
/// It refuses, having written nothing: a plaintext database or a foreign WAL beside it, a
/// database whose `meta.key_fp` is not this key's fingerprint, a database that has a schema but
/// no `meta.instance` (the "restored from before this change, or edited by hand" case — the
/// migration is the one-shot adopt tool, run by an operator, never an implicit stamp), and a
/// manifest that disagrees with `meta`.
pub async fn open_database(
    path: &str,
    cipher: Cipher,
    key: &DbKey,
    now: i64,
    database: &str,
) -> Result<(turso::Database, Identity), StoreError> {
    let key_fp = key.fingerprint();
    let (db, conn) = open_engine(path, cipher, key, &key_fp).await?;

    let fresh = rows(&conn, ANY_TABLE, vec![]).await?.is_empty();

    let identity = if fresh {
        create(&conn, now, &key_fp).await?
    } else {
        // Before SCHEMA, which would otherwise create the v53 side table in a v52 file and make it
        // look migrated (protocol §8.5, F4 schema B).
        schema_gate(&conn).await?;
        for stmt in plasma_core_store::sql::SCHEMA {
            conn.execute(*stmt, ()).await.map_err(err)?;
        }
        adopt(&conn, &key_fp).await?
    };
    let why = if fresh { Reconcile::Created } else { Reconcile::Opened };
    let manifest = reconcile_manifest(path, &identity, cipher, database, now, why)?;
    Ok((db, Identity { manifest, ..identity }))
}

/// What [`adopt_instance`] did, for the line the tool prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adopted {
    /// The identity the database has now: stamped by this call, or already there.
    pub identity: Identity,
    /// `false` when the database was already stamped — the second run, which changes nothing.
    pub stamped: bool,
    /// `true` when this call also stamped `meta.nonce_epoch`, because the file had none.
    pub nonce_epoch_stamped: bool,
}

/// Stamp `instance`, `key_fp` and `epoch` into a database that already holds data, and write its
/// manifest: the one-shot migration for a file created before this change (§9 item 6). It is run
/// by an operator with the server stopped, and running it twice is a no-op.
///
/// This is deliberately not something a server start does. [`open_database`] refuses a database
/// that has a schema and no `meta.instance` instead of stamping one, because nothing in the file
/// distinguishes "this predates identity" from "someone deleted the row", and the second case
/// wants a human. Here the human is present; that is the whole difference, and it is why this
/// lives behind its own entry point rather than behind a flag on the open path.
///
/// Where the lineage comes from, in order:
///
/// 1. `meta.instance`, when it is already there: nothing is minted, nothing is written.
/// 2. the manifest beside the file, when there is one. It *names* the lineage this file belongs
///    to, and minting a fresh id while that label sits beside the file would fork the history the
///    label still points at. The manifest is unauthenticated, so the tool prints what it took.
/// 3. otherwise 16 fresh bytes from the OS CSPRNG, exactly as at create.
///
/// `meta` still wins over the manifest where both exist: an existing `meta.epoch` is kept, and a
/// manifest that disagrees with it refuses rather than being overwritten.
///
/// It refuses a file that is **not there** and a file with **nothing in it**, before the engine is
/// asked to open either — a new database stamps its own identity the moment a server opens it, so
/// there is nothing here to adopt, and a path that names no data is far more likely to be a typo
/// than an intention. Failing closed costs the operator one command and leaves no empty database
/// at the wrong path (D56).
///
/// `meta.nonce_epoch` is stamped only when the file has none, and then to `now`: for a file whose
/// nonce history cannot be vouched for, "every nonce older than this moment is refused" is the
/// conservative claim, and it is the same claim a wipe makes. An existing value is never touched.
///
/// One honest limit: the manifest's `created` is when the identity was stamped, not when the data
/// began. The file predates its own label here, and nothing in it records its birth.
pub async fn adopt_instance(
    path: &str,
    cipher: Cipher,
    key: &DbKey,
    now: i64,
    database: &str,
) -> Result<Adopted, StoreError> {
    // Asked before the engine is told to open anything, so a mistyped path does not come back
    // with an empty database created at it.
    if !Path::new(path).exists() {
        return Err(StoreError::Unavailable(format!(
            "{path}: no such file — there is nothing to adopt, and a server creates and stamps a \
             new database by itself. Check the path."
        )));
    }
    let key_fp = key.fingerprint();
    let (_db, conn) = open_engine(path, cipher, key, &key_fp).await?;

    if rows(&conn, ANY_TABLE, vec![]).await?.is_empty() {
        return Err(StoreError::Unavailable(format!(
            "{path}: this database is empty, so there is nothing to adopt — a new database stamps \
             its own identity when a server opens it. Check the path."
        )));
    }
    // Every statement in the schema is `CREATE TABLE IF NOT EXISTS`, so this creates `meta` for a
    // file old enough to lack it and changes nothing for a file that has it.
    for stmt in plasma_core_store::sql::SCHEMA {
        conn.execute(*stmt, ()).await.map_err(err)?;
    }

    // Already stamped: `adopt` makes the same checks a server start makes and answers with the
    // identity that is there. Nothing is written, which is what "twice is a no-op" means.
    if meta_text(&conn, "instance").await?.is_some() {
        let identity = adopt(&conn, &key_fp).await?;
        let manifest = reconcile_manifest(path, &identity, cipher, database, now, Reconcile::Adopted)?;
        return Ok(Adopted {
            identity: Identity { manifest, ..identity },
            stamped: false,
            nonce_epoch_stamped: false,
        });
    }

    // A half-stamped file: the key fingerprint is here and the instance is not. The key still has
    // to be the file's own key, or this would stamp a lineage onto someone else's pages.
    if let Some(found_fp) = meta_text(&conn, "key_fp").await?
        && found_fp != key_fp
    {
        return Err(fp_mismatch(&found_fp, &key_fp, "stamp an identity into it"));
    }
    let have_epoch = match one(
        &conn,
        "SELECT value FROM meta WHERE key = ?1",
        vec![Value::Text("epoch".to_string())],
    )
    .await?
    {
        Some(r) => Some(int(&r, 0)?),
        None => None,
    };

    let (instance, epoch) = match read_manifest(path)? {
        Some(m) => {
            if m.key_fp != key_fp {
                return Err(StoreError::Unavailable(format!(
                    "{}: the manifest beside this database asks for key {}, and the key in hand is \
                     {key_fp}; refusing to stamp a lineage with a key its own label does not name. \
                     The manifest is unauthenticated: if it is the manifest that is wrong, move it \
                     aside deliberately and run this again.",
                    manifest_path(path).display(),
                    m.key_fp
                )));
            }
            if m.cipher != cipher.name() {
                return Err(StoreError::Unavailable(format!(
                    "{}: the manifest says cipher {}, and this run was given {}; refusing",
                    manifest_path(path).display(),
                    m.cipher,
                    cipher.name()
                )));
            }
            if let Some(have) = have_epoch
                && have != m.epoch
            {
                return Err(StoreError::Unavailable(format!(
                    "{}: the manifest says epoch {}, the database says {have}; meta wins and \
                     this disagreement is not repaired automatically — refusing",
                    manifest_path(path).display(),
                    m.epoch
                )));
            }
            (m.instance.clone(), m.epoch)
        }
        None => {
            let mut raw = [0u8; 16];
            getrandom::fill(&mut raw).map_err(|e| StoreError::Unavailable(format!("rng: {e}")))?;
            (hex::encode(raw), have_epoch.unwrap_or(1))
        }
    };

    // `nonce_epoch` is an integer, so this asks whether the row is there and not what it says:
    // the value belongs to whoever set it and is never rewritten here.
    let nonce_epoch_stamped = one(
        &conn,
        "SELECT value FROM meta WHERE key = ?1",
        vec![Value::Text("nonce_epoch".to_string())],
    )
    .await?
    .is_none();
    let mut stamp = vec![
        ("instance", Value::Text(instance.clone())),
        ("key_fp", Value::Text(key_fp.clone())),
        ("epoch", Value::Integer(epoch)),
    ];
    if nonce_epoch_stamped {
        stamp.push(("nonce_epoch", Value::Integer(now)));
    }
    // One transaction, as at create: a file cannot come out of this with an instance and no
    // fingerprint. `OR IGNORE` keeps whatever `meta` already said, which is why the values above
    // were read out of `meta` first.
    let tx = Tx::begin(&conn).await?;
    for (k, v) in stamp {
        let sql = "INSERT OR IGNORE INTO meta(key, value) VALUES (?1, ?2)";
        if let Err(e) = exec(&conn, sql, vec![Value::Text(k.to_string()), v]).await {
            let _ = tx.rollback().await;
            return Err(e);
        }
    }
    tx.commit().await?;

    let identity = Identity {
        instance,
        key_fp,
        epoch,
        manifest: ManifestState::Missing,
    };
    let manifest = reconcile_manifest(path, &identity, cipher, database, now, Reconcile::Adopted)?;
    Ok(Adopted {
        identity: Identity { manifest, ..identity },
        stamped: true,
        nonce_epoch_stamped,
    })
}

/// Apply the schema and stamp the identity in **one** transaction, so a database can never exist
/// with a schema and no identity — the state `adopt` refuses to guess about.
async fn create(conn: &Connection, now: i64, key_fp: &str) -> Result<Identity, StoreError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|e| StoreError::Unavailable(format!("rng: {e}")))?;
    let instance = hex::encode(raw);
    let tx = Tx::begin(conn).await?;
    for stmt in plasma_core_store::sql::SCHEMA {
        if let Err(e) = conn.execute(*stmt, ()).await.map_err(err) {
            let _ = tx.rollback().await;
            return Err(e);
        }
    }
    for (k, v) in [
        ("instance", Value::Text(instance.clone())),
        ("key_fp", Value::Text(key_fp.to_string())),
        ("epoch", Value::Integer(1)),
        ("nonce_epoch", Value::Integer(now)),
        ("schema_v", Value::Integer(plasma_core_store::sql::SCHEMA_V)),
    ] {
        let sql = "INSERT OR IGNORE INTO meta(key, value) VALUES (?1, ?2)";
        if let Err(e) = exec(conn, sql, vec![Value::Text(k.to_string()), v]).await {
            let _ = tx.rollback().await;
            return Err(e);
        }
    }
    tx.commit().await?;
    Ok(Identity {
        instance,
        key_fp: key_fp.to_string(),
        epoch: 1,
        manifest: ManifestState::Missing,
    })
}

/// Refuse to serve a file whose `meta.schema_v` is not [`plasma_core_store::sql::SCHEMA_V`]. A
/// missing row is a v52 file: it is served only after `migrate-queue-v53` has run against it, with
/// the server stopped, because the migration reads every queued envelope to set its `dead_at`.
/// A file with no `meta` table at all fails the read and is refused the same way. Nothing here
/// writes.
async fn schema_gate(conn: &Connection) -> Result<(), StoreError> {
    let found = one(
        conn,
        "SELECT value FROM meta WHERE key = ?1",
        vec![Value::Text("schema_v".to_string())],
    )
    .await?;
    match found {
        Some(r) if int(&r, 0)? == plasma_core_store::sql::SCHEMA_V => Ok(()),
        Some(r) => Err(StoreError::Unavailable(format!(
            "schema_v {} is not the {} this server serves",
            int(&r, 0)?,
            plasma_core_store::sql::SCHEMA_V
        ))),
        None => Err(StoreError::Unavailable(
            "schema_v missing: a v52 database; stop the server and run migrate-queue-v53 against it".into(),
        )),
    }
}

/// Read the identity of a database that already exists. Nothing here writes: `meta.instance` is
/// adopted, never re-stamped — rewriting it forks a lineage, and that belongs to a deliberate
/// admin tool (M5), not to a server start.
async fn adopt(conn: &Connection, key_fp: &str) -> Result<Identity, StoreError> {
    let instance = meta_text(conn, "instance").await?.ok_or_else(|| {
        StoreError::Unavailable(
            "instance missing from a database that already has a schema; \
             run the adopt-instance tool against it (store review S7)"
                .into(),
        )
    })?;
    let found_fp = meta_text(conn, "key_fp").await?.ok_or_else(|| {
        StoreError::Unavailable(
            "key_fp missing from a database that already has a schema; \
             run the adopt-instance tool against it (store review S7)"
                .into(),
        )
    })?;
    if found_fp != key_fp {
        // A wrong key already fails to decrypt page 1. This is the case that decryption cannot
        // catch: two databases the same server can open, and the keys swapped between them.
        return Err(fp_mismatch(&found_fp, key_fp, "serve"));
    }
    let epoch = match one(
        conn,
        "SELECT value FROM meta WHERE key = ?1",
        vec![Value::Text("epoch".to_string())],
    )
    .await?
    {
        Some(r) => int(&r, 0)?,
        None => {
            return Err(StoreError::Unavailable(
                "epoch missing from a database that already has a schema; \
                 run the adopt-instance tool against it (store review S7)"
                    .into(),
            ));
        }
    };
    Ok(Identity {
        instance,
        key_fp: found_fp,
        epoch,
        manifest: ManifestState::Missing,
    })
}

async fn meta_text(conn: &Connection, k: &str) -> Result<Option<String>, StoreError> {
    match one(
        conn,
        "SELECT value FROM meta WHERE key = ?1",
        vec![Value::Text(k.to_string())],
    )
    .await?
    {
        Some(r) => Ok(Some(text(&r, 0)?)),
        None => Ok(None),
    }
}

/// Why [`reconcile_manifest`] was called, which decides what it may write and what it refuses.
///
/// A server start never writes a manifest — a file that appeared under a running server is a
/// change nobody asked for, and the server's job is to notice it, not to paper over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reconcile {
    /// This call created the database: write the manifest, and refuse one that names another
    /// lineage (the wiped-volume case).
    Created,
    /// A server start on a database that already existed: compare only, never write.
    Opened,
    /// The adopt tool, with an operator present: compare, and write a manifest that is absent.
    Adopted,
}

/// Write the manifest when this call is allowed to ([`Reconcile`]) and there is none, and
/// otherwise check the one that is there. `meta` wins; a disagreement names both values and
/// refuses; absent is a warning the caller logs ([`ManifestState::Missing`]).
fn reconcile_manifest(
    path: &str,
    identity: &Identity,
    cipher: Cipher,
    database: &str,
    now: i64,
    why: Reconcile,
) -> Result<ManifestState, StoreError> {
    let mpath = manifest_path(path);
    let want = Manifest {
        v: 1,
        instance: identity.instance.clone(),
        key_fp: identity.key_fp.clone(),
        cipher: cipher.name().to_string(),
        database: database.to_string(),
        created: rfc3339(now),
        epoch: identity.epoch,
    };
    let found = read_manifest(path)?;
    if let Some(found) = found {
        if why == Reconcile::Created && found.instance != want.instance {
            // The database is new and a manifest for another lineage is already here: a wiped or
            // replaced volume whose label survived, not a fresh deployment. Starting would begin
            // a new history over the top of a loss nobody has acknowledged, so this refuses and
            // says what it found — the deliberate way to start a new lineage is to move the
            // manifest aside first.
            return Err(StoreError::Unavailable(format!(
                "{}: this database is new, but a manifest for instance {} is already beside it; \
                 the data is gone and the label is not — move the manifest aside to start a new \
                 lineage deliberately",
                mpath.display(),
                found.instance
            )));
        }
        // `created` is the one field this call cannot know for a database it did not create, and
        // `database` is a label a deployment may legitimately rename; the three that identify the
        // lineage and the key are the ones that must agree.
        for (what, a, b) in [
            ("instance", found.instance.as_str(), want.instance.as_str()),
            ("key_fp", found.key_fp.as_str(), want.key_fp.as_str()),
            ("cipher", found.cipher.as_str(), want.cipher.as_str()),
        ] {
            if a != b {
                return Err(StoreError::Unavailable(format!(
                    "{}: the manifest says {what} {a}, the database says {b}; \
                     meta wins and this disagreement is not repaired automatically — refusing to serve",
                    mpath.display()
                )));
            }
        }
        if found.epoch != want.epoch {
            return Err(StoreError::Unavailable(format!(
                "{}: the manifest says epoch {}, the database says {}; refusing to serve",
                mpath.display(),
                found.epoch,
                want.epoch
            )));
        }
        return Ok(ManifestState::Matched);
    }
    if why != Reconcile::Opened {
        // Written at create, or by the adopt tool, and never rewritten by a server start. A
        // pretty-printed file, because the only reader
        // that matters is a person holding a snapshot and no key.
        let body =
            serde_json::to_string_pretty(&want).map_err(|e| StoreError::Unavailable(format!("manifest: {e}")))?;
        std::fs::write(&mpath, format!("{body}\n"))
            .map_err(|e| StoreError::Unavailable(format!("{}: {e}", mpath.display())))?;
        return Ok(ManifestState::Written);
    }
    Ok(ManifestState::Missing)
}

/// `secs` since the Unix epoch as an RFC 3339 instant in UTC, for the manifest's `created`.
///
/// Days-to-civil by the usual shift-the-epoch-to-March algorithm, so the manifest needs no date
/// dependency. Leap seconds do not exist in Unix time, so neither do they here.
fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// This process's effective uid, from `/proc/self/status`. `None` where that file does not exist.
#[cfg(unix)]
fn effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    // "Uid:\t<real>\t<effective>\t<saved>\t<fs>"
    line.split_whitespace().nth(2)?.parse().ok()
}

/// A fresh connection on an open database, with the pragmas the backend relies on.
///
/// `synchronous=FULL` is the durability one. `temp_store=MEMORY` is a confidentiality one (store
/// review S4, D51): in `turso_core` 0.8.3 a temp database is created by `make_temp_database_opts`,
/// which carries **no encryption options at all**, and the sorter's spill chunks go through
/// `TempFile::new` → `tempfile::tempdir()`, which ignores `TURSO_TMPDIR` and `SQLITE_TMPDIR`. So
/// the environment cannot redirect that path and the pragma is the fix; `/tmp` on a tmpfs
/// (deployment D1) is the belt.
///
/// The pragmas are set here, in process, and never accepted from a caller: a store server must be
/// able to refuse every `PRAGMA` on the wire without weakening what its own connections do.
pub async fn connect(db: &turso::Database) -> Result<Connection, StoreError> {
    let conn = db.connect().map_err(err)?;
    conn.execute("PRAGMA synchronous=FULL", ()).await.map_err(err)?;
    conn.execute("PRAGMA temp_store=MEMORY", ()).await.map_err(err)?;
    Ok(conn)
}

/// Refuse an existing file that is not an encrypted database — **and a foreign write-ahead log
/// beside it** — before the engine opens either.
///
/// A plaintext SQLite main file is the first dangerous case: with a key configured the engine
/// would fail to decrypt it, but the error would not say why, and without one it would open and
/// quietly serve a bus from plaintext.
///
/// The WAL is the second (store review S14). Turso's WAL header is SQLite's, byte for byte — the
/// same two magic numbers, the same page size field — so the main-file check alone passes a
/// restore that put the encrypted main file and *another database's* WAL in the same directory,
/// which is exactly the order a hand-made restore gets wrong. What distinguishes the two is the
/// content of a page-1 frame: in an encrypted WAL it begins with the Turso header, in a plaintext
/// one with `SQLite format 3\0`. That is what is checked here, along with the page size, before
/// the engine is allowed to recover anything out of it.
fn preflight(path: &Path) -> Result<(), StoreError> {
    let bad = |m: String| StoreError::Unavailable(m);
    let page_size = main_file_page_size(path)?;
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    let wal_bytes = match std::fs::read(&wal) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(bad(format!("{}: {e}", wal.display()))),
    };
    if wal_bytes.is_empty() {
        return Ok(());
    }
    let page_size = match page_size {
        Some(p) => p,
        // A write-ahead log with no database in front of it. The engine would create a fresh
        // encrypted database here and then be handed someone else's recovery; refuse instead.
        None => {
            return Err(bad(format!(
                "{}: a write-ahead log with no database beside it; move it away before starting",
                wal.display()
            )));
        }
    };
    if wal_bytes.len() < 32 {
        return Err(bad(format!(
            "{}: a truncated write-ahead log ({} bytes) beside an encrypted database",
            wal.display(),
            wal_bytes.len()
        )));
    }
    let magic = u32::from_be_bytes(wal_bytes[0..4].try_into().expect("4 bytes"));
    if magic != 0x377f_0682 && magic != 0x377f_0683 {
        return Err(bad(format!(
            "{}: not a write-ahead log (magic {magic:#010x})",
            wal.display()
        )));
    }
    let wal_page = u32::from_be_bytes(wal_bytes[8..12].try_into().expect("4 bytes"));
    if wal_page != page_size {
        return Err(bad(format!(
            "{}: the log's page size is {wal_page}, the database's is {page_size}; \
             this log belongs to another database",
            wal.display()
        )));
    }
    // Frames are a 24-byte header then one page. Walk them until a page-1 frame answers the
    // question; a log with no page-1 frame yet says nothing either way, which is not a refusal.
    let frame = 24usize + page_size as usize;
    let mut off = 32usize;
    let mut frames = 0;
    while off + frame <= wal_bytes.len() && frames < 4096 {
        let pgno = u32::from_be_bytes(wal_bytes[off..off + 4].try_into().expect("4 bytes"));
        let page = &wal_bytes[off + 24..off + 24 + page_size as usize];
        if pgno == 1 && page.len() >= 16 {
            if &page[..16] == SQLITE_MAGIC {
                return Err(bad(format!(
                    "{}: a plaintext SQLite write-ahead log beside an encrypted database; \
                     refusing to recover from it",
                    wal.display()
                )));
            }
            if &page[..5] != TURSO_MAGIC {
                return Err(bad(format!(
                    "{}: the log's page 1 is neither this engine's nor SQLite's; refusing to \
                     recover from it",
                    wal.display()
                )));
            }
            return Ok(());
        }
        off += frame;
        frames += 1;
    }
    Ok(())
}

/// `None` when there is no database file yet (or it is zero length — a fresh one), otherwise the
/// page size out of its cleartext header. Refuses a plaintext or foreign main file on the way.
fn main_file_page_size(path: &Path) -> Result<Option<u32>, StoreError> {
    use std::io::Read as _;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None), // created encrypted
        Err(e) => return Err(StoreError::Unavailable(format!("{}: {e}", path.display()))),
    };
    let mut head = [0u8; 18];
    let n = f
        .read(&mut head)
        .map_err(|e| StoreError::Unavailable(format!("{}: {e}", path.display())))?;
    if n == 0 {
        return Ok(None); // a zero-length file is a fresh database
    }
    if n >= 16 && &head[..16] == SQLITE_MAGIC {
        return Err(StoreError::Unavailable(format!(
            "{}: refusing a plaintext SQLite database; this bus only runs on a database encrypted at rest",
            path.display()
        )));
    }
    if n >= 18 && &head[..5] == TURSO_MAGIC {
        // Page 1's SQLite header stays in the clear from byte 16 on: it is the associated data
        // page 1 is authenticated under, and the engine needs it before it has a key.
        let raw = u16::from_be_bytes([head[16], head[17]]);
        return Ok(Some(if raw <= 1 { 65_536 } else { raw as u32 }));
    }
    if n >= 5 && &head[..5] == TURSO_MAGIC {
        return Ok(None); // an encrypted file too short to hold a header: nothing to compare to
    }
    Err(StoreError::Unavailable(format!(
        "{}: not an encrypted database (no Turso header)",
        path.display()
    )))
}

// ---- the thin statement helpers the stores share -------------------------------------------

pub(crate) async fn exec(c: &Connection, sql: &str, params: Vec<Value>) -> Result<u64, StoreError> {
    c.execute(sql, params).await.map_err(err)
}

pub(crate) async fn rows(c: &Connection, sql: &str, params: Vec<Value>) -> Result<Vec<Vec<Value>>, StoreError> {
    let mut rs = c.query(sql, params).await.map_err(err)?;
    let mut out = Vec::new();
    while let Some(r) = rs.next().await.map_err(err)? {
        let n = r.column_count();
        let mut row = Vec::with_capacity(n);
        for i in 0..n {
            row.push(r.get_value(i).map_err(err)?);
        }
        out.push(row);
    }
    Ok(out)
}

pub(crate) async fn one(c: &Connection, sql: &str, params: Vec<Value>) -> Result<Option<Vec<Value>>, StoreError> {
    Ok(rows(c, sql, params).await?.into_iter().next())
}

pub(crate) fn int(r: &[Value], i: usize) -> Result<i64, StoreError> {
    match r.get(i) {
        Some(Value::Integer(n)) => Ok(*n),
        _ => Err(StoreError::Unavailable(format!("column {i}: integer"))),
    }
}

pub(crate) fn text(r: &[Value], i: usize) -> Result<String, StoreError> {
    match r.get(i) {
        Some(Value::Text(t)) => Ok(t.clone()),
        _ => Err(StoreError::Unavailable(format!("column {i}: text"))),
    }
}

pub(crate) fn opt_text(r: &[Value], i: usize) -> Option<String> {
    match r.get(i) {
        Some(Value::Text(t)) => Some(t.clone()),
        _ => None,
    }
}

pub(crate) fn blob(r: &[Value], i: usize) -> Result<Vec<u8>, StoreError> {
    match r.get(i) {
        Some(Value::Blob(b)) => Ok(b.clone()),
        _ => Err(StoreError::Unavailable(format!("column {i}: blob"))),
    }
}

pub(crate) fn opt_blob(r: &[Value], i: usize) -> Option<Vec<u8>> {
    match r.get(i) {
        Some(Value::Blob(b)) => Some(b.clone()),
        _ => None,
    }
}

pub(crate) fn h32(v: Vec<u8>) -> Result<Hash, StoreError> {
    v.as_slice()
        .try_into()
        .map_err(|_| StoreError::Unavailable("hash width".into()))
}

/// A `BEGIN IMMEDIATE` transaction with an explicit end: the engine has no drop-time rollback.
pub(crate) struct Tx<'a>(&'a Connection);

impl<'a> Tx<'a> {
    pub(crate) async fn begin(c: &'a Connection) -> Result<Tx<'a>, StoreError> {
        exec(c, "BEGIN IMMEDIATE", vec![]).await?;
        Ok(Tx(c))
    }
    pub(crate) async fn commit(self) -> Result<(), StoreError> {
        exec(self.0, "COMMIT", vec![]).await.map(|_| ())
    }
    pub(crate) async fn rollback(self) -> Result<(), StoreError> {
        exec(self.0, "ROLLBACK", vec![]).await.map(|_| ())
    }
}

/// Roll back and return the error. Every early return inside a transaction goes through this:
/// a statement that fails leaves the connection in autocommit, so a later statement issued
/// after an ignored error would commit on its own (proved against a remote libSQL server,
/// `docs/design/storage-libsql.md` §3).
macro_rules! bail {
    ($tx:expr, $e:expr) => {{
        let _ = $tx.rollback().await;
        return Err($e);
    }};
}

pub(crate) use bail;

/// Hash every row of the named tables, for the conformance harness's no-write checks.
pub(crate) async fn digest_of(c: &Connection, queries: &[&str]) -> Result<Hash, StoreError> {
    let mut h = Sha256::new();
    for sql in queries {
        for row in rows(c, sql, vec![]).await? {
            for v in row {
                match v {
                    Value::Null => h.update([0u8]),
                    Value::Integer(n) => h.update(n.to_be_bytes()),
                    Value::Real(f) => h.update(f.to_be_bytes()),
                    Value::Text(t) => h.update(t.as_bytes()),
                    Value::Blob(b) => h.update(&b),
                }
                h.update([0xffu8]);
            }
        }
    }
    Ok(h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::rfc3339;

    #[test]
    fn the_manifest_timestamp_is_a_utc_instant_including_leap_years() {
        // No date crate is in the dependency set, so the civil-date arithmetic is ours and the
        // cases that break hand-rolled versions of it are worth pinning: an epoch, a leap day, the
        // day after one, a century that is a leap year, the last second of a year, and a time that
        // is not midnight.
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(68_169_600), "1972-02-29T00:00:00Z");
        assert_eq!(rfc3339(68_256_000), "1972-03-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_041_379_199), "2002-12-31T23:59:59Z");
        assert_eq!(rfc3339(1_794_355_200), "2026-11-11T00:00:00Z");
        assert_eq!(rfc3339(1_794_412_496), "2026-11-11T15:54:56Z");
    }
}
