// SPDX-License-Identifier: AGPL-3.0-only

//! The journal (client-api §4.1, design D17): the sidecar's single source of truth for
//! messages and transactions. SQLite, WAL, `synchronous=FULL`. Every ordered write of §8.4
//! and §8.7 is its own function and its own committed transaction, so a crash between any two
//! of them is a testable state, not a race.
//!
//! §8.7 rule 1 in journal terms: `reserve` commits `(txn, step)` and raises `my_hwm` before
//! any signature exists; `persist_outbox` stores the exact envelope bytes before they leave.
//! A `reserved` row without bytes that survives a restart is **burned**: this process cannot
//! know whether a signature was released before the crash, so it refuses to sign that step
//! (`ResignRefused`) and reports the transaction for abandonment (rule 3 style). Only the
//! process that reserved a step may persist its bytes. [`Journal::burn`] makes that terminal:
//! the row becomes `failed` with error `burned` as its transaction is abandoned, so it leaves
//! `queued_out` and `all_acked` and is reported once.
//!
//! The journal holds decrypted bodies (`inbox.body_plain`), so on Unix it is created `0600`
//! before SQLite touches it (SQLite gives `-wal` and `-shm` the main file's mode), and `open`
//! converges an existing one (and its `-wal`, `-shm`, `-journal`) to `0600`, refusing it only
//! when it cannot be tightened (client-api §2). A symlink (dangling or not) or any other
//! non-regular file at any of those four paths is refused, never followed.
//!
//! One writer per journal. The state machine above assumes a single process: `fresh` is
//! per-process memory, and a reservation another live process made looks exactly like a burned
//! one. So [`Journal::open`] takes an exclusive advisory lock on a sibling `-lock` file before
//! SQLite opens anything, holds it for the life of the [`Journal`], and refuses a second writer
//! with [`Error::Locked`]. The kernel drops the lock when the holder exits, however it exits
//! (an OOM kill included), so there is never a stale lock to clear. Tools that only look, such
//! as `decode` and `verify`, use [`Journal::open_inspect`]: no lock, so they work beside a live
//! sidecar, and every write refuses on it with [`Error::Inspecting`], so nothing opened that
//! way can sign or move inbox state. SQLite opens it read-only, so it creates nothing, changes
//! no mode or schema, and its close cannot checkpoint or remove the writer's `-wal`/`-shm`
//! (a139 T3-d2b0). Only `init` creates a journal without a lock ([`Journal::create`]).
//!
//! The lock is advisory, and it holds only among `Journal`s. Two limits: a process that opens
//! the SQLite file directly (the `sqlite3` shell, say) is not stopped; and `flock` is not
//! guaranteed across hosts on a network filesystem, so two pods on two nodes sharing one RWX
//! volume could both take it. One home per pod is what makes it hold.

use core::fmt;
use plasma_core_proto::message::parse_envelope;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::collections::HashSet;
use std::path::Path;

pub const SCHEMA_VERSION: i64 = 1;

/// The schema of client-api §4.1, idempotent.
pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS outbox (
  txn BLOB NOT NULL, step INTEGER NOT NULL, msg_id BLOB, seq INTEGER,
  envelope BLOB, body BLOB,
  state TEXT NOT NULL CHECK (state IN ('reserved','pending','acked_by_bus','failed')),
  receipt BLOB, idx INTEGER, error TEXT,
  created INTEGER NOT NULL, updated INTEGER NOT NULL,
  bus_id TEXT NOT NULL DEFAULT '', archived INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (txn, step)
);
CREATE UNIQUE INDEX IF NOT EXISTS outbox_msg ON outbox(msg_id) WHERE msg_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS inbox (
  channel TEXT NOT NULL, msg_id BLOB NOT NULL, txn BLOB, step INTEGER, sender TEXT NOT NULL,
  kind TEXT NOT NULL, delivery INTEGER NOT NULL, lease_until INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('new','read','in_flight','done','deferred','dead')),
  envelope BLOB NOT NULL, body_plain BLOB, received INTEGER NOT NULL, done_at INTEGER,
  ack_state TEXT NOT NULL DEFAULT 'none' CHECK (ack_state IN ('none','pending','ok','unknown_msg','failed')),
  idx INTEGER, proof BLOB, defer_until INTEGER, bus_id TEXT NOT NULL DEFAULT '',
  archived INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (channel, msg_id)
);
CREATE INDEX IF NOT EXISTS inbox_txn ON inbox(txn, step);
CREATE TABLE IF NOT EXISTS txn (
  txn BLOB PRIMARY KEY, last_step INTEGER NOT NULL DEFAULT 0, last_step_hash BLOB,
  my_last_seq INTEGER NOT NULL DEFAULT 0, my_hwm INTEGER NOT NULL DEFAULT 0,
  parties TEXT NOT NULL DEFAULT '', kind TEXT, refs TEXT, opened INTEGER NOT NULL,
  abandoned INTEGER NOT NULL DEFAULT 0, bus_id TEXT NOT NULL DEFAULT '',
  archived INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS registry (
  subject TEXT PRIMARY KEY, chain BLOB NOT NULL, last_hash BLOB NOT NULL,
  last_checked INTEGER NOT NULL, provisional_from INTEGER
);
CREATE TABLE IF NOT EXISTS nonces (nonce BLOB PRIMARY KEY, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS checkins (ts INTEGER NOT NULL, status TEXT NOT NULL, task_class TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value NOT NULL);
CREATE TABLE IF NOT EXISTS held (
  id BLOB PRIMARY KEY, rcpt TEXT NOT NULL, kind TEXT NOT NULL, class TEXT, refs TEXT NOT NULL,
  deadline INTEGER, bct TEXT, receipt INTEGER NOT NULL, body BLOB, held INTEGER NOT NULL,
  bus_id TEXT NOT NULL, dropped TEXT, dropped_at INTEGER
);
"#;

#[derive(Debug)]
pub enum Error {
    Db(String),
    /// §8.7 rule 1: the step is at or below the high-water mark, or its reservation is burned.
    ResignRefused {
        txn: [u8; 16],
        step: u64,
    },
    /// A step at or below the high-water mark was asked for while this signer's own step of
    /// that transaction is signed and still queued in the outbox: the send came before the
    /// flush, not a re-signature (client-api §8 `step_queued`).
    StepQueued {
        txn: [u8; 16],
        step: u64,
    },
    /// `persist_outbox` without a reservation by this process.
    NotReserved {
        txn: [u8; 16],
        step: u64,
    },
    /// The on-disk schema is newer than this build.
    SchemaVersion(i64),
    /// A journal file (or its `-wal` / `-shm` / `-journal`) is accessible by group or others and
    /// could not be tightened to `0600` (not ours to chmod).
    Permissions(String),
    /// A journal path (or its `-wal` / `-shm` / `-journal`) is a symlink, dangling or not, or
    /// another non-regular file. It is refused rather than followed: following it would let
    /// the decrypted bodies land wherever it points, under that file's mode.
    NotAFile(String),
    /// Another live [`Journal`] (in this process or another) holds the journal's writer lock.
    /// Two writers would each take the other's fresh reservations for burned ones.
    Locked(String),
    /// A writer lock handed across an `exec` (A-139 S14 step 7) is not the one this journal's
    /// writer held: another file, a lock file replaced in between, or a lock that was dropped
    /// across the handover. Distinct from [`Error::Db`] so the rollback and the logs can tell
    /// a bad handover from an I/O fault.
    HandoverLock(String),
    /// A write (any `&mut self` method: [`Journal::reserve`], the inbox and outbox marks,
    /// `set_meta`, `abandon_txn` and the rest) on a journal opened with [`Journal::open_inspect`].
    Inspecting,
    /// The journal's directory is not a private directory: not a directory at all, or one with a
    /// group/other write bit.
    /// Whoever can write there can plant a symlink at `-wal` or `-shm` after [`Journal::open`]
    /// checked them and before SQLite creates them, so the decrypted bodies would follow it.
    LooseDirectory(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Db(m) => write!(f, "journal: {m}"),
            Error::ResignRefused { txn, step } => {
                write!(f, "resign_refused: txn {} step {step}", hex::encode(txn))
            }
            Error::StepQueued { txn, step } => {
                write!(
                    f,
                    "step_queued: txn {} step {step}: our previous step is still queued",
                    hex::encode(txn)
                )
            }
            Error::NotReserved { txn, step } => {
                write!(f, "not reserved by this process: txn {} step {step}", hex::encode(txn))
            }
            Error::SchemaVersion(v) => write!(f, "journal schema version {v} is newer than this build"),
            Error::Permissions(p) => write!(f, "journal: {p} is accessible by group or others (want 0600)"),
            Error::NotAFile(p) => write!(
                f,
                "journal: {p} is a symlink or not a regular file (refused, not followed)"
            ),
            Error::Locked(p) => write!(
                f,
                "journal: {p} already has a writer (another sidecar on this home is running)"
            ),
            Error::HandoverLock(m) => write!(f, "journal: handed-over writer lock refused: {m}"),
            Error::Inspecting => write!(f, "journal: opened for inspection only; it cannot write"),
            Error::LooseDirectory(p) => write!(
                f,
                "journal: {p} is not a private directory (it must be a directory with no group/other write)"
            ),
        }
    }
}
impl std::error::Error for Error {}

/// The stored `schema_version`, written as an integer or as text/blob digits.
fn read_schema_version(conn: &Connection) -> Result<Option<i64>, Error> {
    conn.query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |r| {
        r.get::<_, rusqlite::types::Value>(0)
    })
    .optional()
    .map_err(db)?
    .map(|v| match v {
        rusqlite::types::Value::Integer(i) => Ok(i),
        rusqlite::types::Value::Text(t) => t.parse::<i64>().map_err(|_| Error::Db("schema_version".into())),
        rusqlite::types::Value::Blob(b) => String::from_utf8_lossy(&b)
            .parse::<i64>()
            .map_err(|_| Error::Db("schema_version".into())),
        _ => Err(Error::Db("schema_version".into())),
    })
    .transpose()
}

fn db(e: rusqlite::Error) -> Error {
    Error::Db(e.to_string())
}

/// Create the journal `0600` if it is new, then converge it and its `-wal`, `-shm` and
/// `-journal` to `0600`: a file with any group/other bit is tightened (journals made before this
/// rule were created under the umask, typically `0644`, and refusing them would stop every
/// existing sidecar at upgrade). Tightening never widens anything. Only the file's owner (or a
/// privileged process) can chmod it, so a file this process does not own fails the chmod and is
/// refused with [`Error::Permissions`], as is one still loose after the chmod.
///
/// Every path is examined with `symlink_metadata`, so nothing is followed: a symlink (dangling
/// or not) or any other non-regular file there is refused with [`Error::NotAFile`] before the
/// chmod (which would follow it) and before SQLite opens it (which would too). `create_new`
/// does not follow a symlink either: a dangling one makes it fail `AlreadyExists`, so the
/// check below still sees it.
///
/// That check is only as good as the directory. SQLite creates `-wal` and `-shm` later, at its
/// own open, so a swap or a planted link between this check and then needs write access to
/// the journal's directory. So the directory is checked first, before anything is created in
/// it: it must have no group/other write bit, else [`Error::LooseDirectory`] (a sticky bit does
/// not help, since a planted name is a new name). It is refused, never tightened: the
/// directory is the operator's, and a sidecar home is created `0700` anyway. Not checked: the
/// directory's owner (that needs the effective uid, which std does not expose) and its
/// ancestors.
#[cfg(unix)]
fn guard_mode(path: &Path) -> Result<(), Error> {
    guard_mode_as(path, false)
}

/// [`guard_mode`]; with `read_only` it creates nothing and narrows nothing: a missing journal or
/// a loose mode is refused instead.
#[cfg(unix)]
fn guard_mode_as(path: &Path, read_only: bool) -> Result<(), Error> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let io = |p: &Path, e: std::io::Error| Error::Db(format!("{}: {e}", p.display()));
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let dir_md = std::fs::metadata(dir).map_err(|e| io(dir, e))?;
    if !dir_md.is_dir() || dir_md.permissions().mode() & 0o022 != 0 {
        return Err(Error::LooseDirectory(dir.display().to_string()));
    }
    if read_only {
        // Checked again below without following a symlink; this only refuses a missing file.
        std::fs::symlink_metadata(path).map_err(|e| io(path, e))?;
    } else {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io(path, e)),
        }
    }
    // Some(true): has a group/other bit; None: absent. Never follows a symlink.
    let loose = |p: &Path| -> Result<Option<bool>, Error> {
        match std::fs::symlink_metadata(p) {
            Ok(m) if !m.file_type().is_file() => Err(Error::NotAFile(p.display().to_string())),
            Ok(m) => Ok(Some(m.permissions().mode() & 0o077 != 0)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(p, e)),
        }
    };
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let p = Path::new(&name);
        if loose(p)? == Some(true) {
            let refuse = || Error::Permissions(p.display().to_string());
            if read_only {
                return Err(refuse());
            }
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).map_err(|_| refuse())?;
            if loose(p)? != Some(false) {
                return Err(refuse());
            }
        }
    }
    Ok(())
}

/// Test seams for the inspect wiring in `open_as`, which otherwise only fires across uids, so
/// rows that call the guards directly never reach it (red-keep d2b1 review, mutants E1/E2/E6).
/// Per thread, and not compiled outside tests.
#[cfg(all(test, unix))]
mod inspect_seam {
    use std::cell::Cell;
    use std::path::Path;
    thread_local! {
        /// The euid `open_as` passes to `guard_cold_inspect`, in place of the process's own.
        pub static EUID: Cell<Option<u32>> = const { Cell::new(None) };
        /// The journal owner `guard_same_owner` compares against, in place of the file's.
        pub static OWNER: Cell<Option<u32>> = const { Cell::new(None) };
        /// Runs after `open_as` notes which side files exist and before SQLite opens: what a
        /// writer closing in between, or SQLite itself, could leave behind.
        pub static BEFORE_OPEN: Cell<Option<fn(&Path)>> = const { Cell::new(None) };
    }
}

/// The euid a cold inspect is checked as: the process's own.
#[cfg(unix)]
fn inspect_euid() -> u32 {
    #[cfg(test)]
    if let Some(u) = inspect_seam::EUID.get() {
        return u;
    }
    rustix::process::geteuid().as_raw()
}

/// The journal's `-wal` and `-shm` paths, in that order.
#[cfg(unix)]
fn side_files(path: &Path) -> [std::path::PathBuf; 2] {
    ["-wal", "-shm"].map(|suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        std::path::PathBuf::from(name)
    })
}

/// A cold inspect (no `-wal` or no `-shm` beside the journal) makes SQLite create the missing
/// one. Made by another uid it would lock the next writer out of its own journal, so a cold
/// inspect runs as the journal's owner or is refused. SQLite gives what it creates the
/// database's mode (0600, checked by [`guard_mode_as`]) whatever the umask. A warm inspect
/// (both there) creates nothing and needs only read access. `euid` is a parameter so the unit
/// rows can pass another uid; the only caller outside them passes the process's own.
#[cfg(unix)]
fn guard_cold_inspect(path: &Path, euid: u32) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    if side_files(path).iter().all(|p| std::fs::symlink_metadata(p).is_ok()) {
        return Ok(());
    }
    let owner = std::fs::symlink_metadata(path)
        .map_err(|e| Error::Db(format!("{}: {e}", path.display())))?
        .uid();
    if owner != euid {
        return Err(Error::Db(format!(
            "{}: no writer has it open, so inspecting it would create its index as uid {euid}; run as its owner, uid {owner}",
            path.display()
        )));
    }
    Ok(())
}

/// Every `-wal` and `-shm` beside the journal has the journal's owner.
#[cfg(unix)]
fn guard_same_owner(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    let io = |p: &Path, e: std::io::Error| Error::Db(format!("{}: {e}", p.display()));
    let owner = std::fs::symlink_metadata(path).map_err(|e| io(path, e))?.uid();
    #[cfg(test)]
    let owner = inspect_seam::OWNER.get().unwrap_or(owner);
    for p in &side_files(path) {
        let p = p.as_path();
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.uid() != owner => {
                return Err(Error::Db(format!(
                    "{}: owned by uid {}, not the journal's {owner}",
                    p.display(),
                    m.uid()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(p, e)),
        }
    }
    Ok(())
}

/// After a refused inspect (the journal's owner and mode are re-checked once SQLite has
/// opened, see `open_as`): remove each side file that was not there before the inspect
/// (`existed`) and does not have the journal's owner and 0600, so a refusal does not leave
/// behind the file that would lock the writer out. A file that was there before is never
/// removed. The re-check is load-bearing, not only a second layer: [`guard_cold_inspect`]
/// checks and then SQLite opens, so a writer that closes in between (and unlinks its `-shm`)
/// turns a warm inspect cold.
#[cfg(unix)]
fn remove_inspect_leftovers(path: &Path, existed: [bool; 2]) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let owner = std::fs::symlink_metadata(path).map(|m| m.uid()).ok();
    for (p, was) in side_files(path).iter().zip(existed) {
        let bad = std::fs::symlink_metadata(p)
            .map(|m| Some(m.uid()) != owner || m.permissions().mode() & 0o077 != 0)
            .unwrap_or(false);
        if !was && bad {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnRow {
    pub txn: [u8; 16],
    pub last_step: u64,
    pub last_step_hash: Option<[u8; 32]>,
    pub my_last_seq: u64,
    pub my_hwm: u64,
    pub parties: Vec<String>,
    pub abandoned: bool,
    /// The bus this transaction runs on (A-139 S7); '' for a row not yet adopted, which can
    /// only be from the one bus a schema-1 build knew.
    pub bus_id: String,
}

/// `Debug` prints body and envelope lengths, never their bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct OutboxRow {
    pub txn: [u8; 16],
    pub step: u64,
    pub msg_id: Option<[u8; 32]>,
    pub seq: Option<u64>,
    pub envelope: Option<Vec<u8>>,
    pub body: Option<Vec<u8>>,
    pub state: String,
    pub receipt: Option<Vec<u8>>,
    pub index: Option<u64>,
}

/// The signed envelope (and body) for a reserved step, as persisted before it leaves.
pub struct Outbound<'a> {
    pub msg_id: [u8; 32],
    pub seq: u64,
    pub envelope: &'a [u8],
    pub body: Option<&'a [u8]>,
}

/// `(chain blob, last hash, provisional_from)` as stored for a subject.
pub type RegistryRow = (Vec<u8>, [u8; 32], Option<i64>);

/// A step this signer already holds from one sender: its `msg_id` and the envelope bytes.
pub type HeldStep = ([u8; 32], Vec<u8>);

/// What `record_inbox` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    New,
    /// The same `msg_id` is already in the journal (on this or another channel): the agent
    /// never sees it twice (§8.5 exactly-once processing).
    Duplicate,
}

pub struct InboxItem<'a> {
    pub channel: &'a str,
    pub msg_id: [u8; 32],
    pub txn: Option<[u8; 16]>,
    pub step: Option<u64>,
    pub sender: &'a str,
    pub kind: &'a str,
    pub delivery: u64,
    pub lease_until: i64,
    pub envelope: &'a [u8],
    pub body_plain: Option<&'a [u8]>,
    pub index: Option<u64>,
    pub proof: Option<&'a [u8]>,
}

/// A held message's place in its transaction (what `reply` needs) and the delivery it arrived
/// on (what an `ack` or a `nack` has to name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxRef {
    pub channel: String,
    pub msg_id: [u8; 32],
    pub txn: Option<[u8; 16]>,
    pub step: Option<u64>,
    pub sender: String,
    pub kind: String,
    pub delivery: u64,
}

/// A full inbox row (what `inbox_rows` returns). `Debug` prints body and envelope lengths,
/// never their bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct InboxRow {
    pub channel: String,
    pub msg_id: [u8; 32],
    pub txn: Option<[u8; 16]>,
    pub step: Option<u64>,
    pub sender: String,
    pub kind: String,
    pub delivery: u64,
    pub state: String,
    pub received: i64,
    pub lease_until: i64,
    pub envelope: Vec<u8>,
    pub body_plain: Option<Vec<u8>>,
    /// `bus_defer`'s until, when the row is deferred with one (S0.1).
    pub defer_until: Option<i64>,
}

impl fmt::Debug for OutboxRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboxRow")
            .field("txn", &hex::encode(self.txn))
            .field("step", &self.step)
            .field("msg_id", &self.msg_id.map(hex::encode))
            .field("seq", &self.seq)
            .field("envelope_len", &self.envelope.as_ref().map(Vec::len))
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .field("state", &self.state)
            .field("receipt_len", &self.receipt.as_ref().map(Vec::len))
            .field("index", &self.index)
            .finish()
    }
}

impl fmt::Debug for InboxRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboxRow")
            .field("channel", &self.channel)
            .field("msg_id", &hex::encode(self.msg_id))
            .field("txn", &self.txn.map(hex::encode))
            .field("step", &self.step)
            .field("sender", &self.sender)
            .field("kind", &self.kind)
            .field("delivery", &self.delivery)
            .field("state", &self.state)
            .field("received", &self.received)
            .field("lease_until", &self.lease_until)
            .field("envelope_len", &self.envelope.len())
            .field("body_plain_len", &self.body_plain.as_ref().map(Vec::len))
            .finish()
    }
}

/// An open inbox row whose bus lease is due for renewal (A-282).
#[derive(Debug, Clone)]
pub struct RenewRow {
    pub channel: String,
    pub msg_id: [u8; 32],
    pub delivery: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAck {
    pub channel: String,
    pub msg_id: [u8; 32],
    pub delivery: u64,
}

pub struct Journal {
    conn: Connection,
    /// Reservations made by this process: the only ones whose bytes may still be persisted.
    fresh: HashSet<([u8; 16], u64)>,
    /// The writer lock, held until drop. Declared after `conn` so the connection closes first.
    /// `None` for an in-memory journal (nothing to share) and for an inspector.
    _writer: Option<std::fs::File>,
    /// Opened with [`Journal::open_inspect`]: `reserve` refuses.
    inspect: bool,
    /// The `bus_id` stamped on rows this journal inserts; '' until [`Journal::adopt_bus`] or
    /// [`Journal::stamp_bus`].
    bus: String,
}

/// The writer lock's path: the journal's name with `-lock`, beside it.
fn lock_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push("-lock");
    path.with_file_name(name)
}

/// Take the journal's writer lock, or say who has it. The lock file holds nothing; it exists so
/// that the lock never touches the file SQLite locks (its own locks are `fcntl` ones, and
/// closing any other descriptor on the database would drop them). It is refused like the
/// journal's own files if it is a symlink or not a regular file, and created `0600`.
fn claim_writer(path: &Path) -> Result<std::fs::File, Error> {
    let lp = lock_path(path);
    let shown = || lp.display().to_string();
    if let Ok(m) = std::fs::symlink_metadata(&lp)
        && !m.file_type().is_file()
    {
        return Err(Error::NotAFile(shown()));
    }
    let mut o = std::fs::OpenOptions::new();
    o.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let f = o.open(&lp).map_err(|e| Error::Db(format!("{}: {e}", shown())))?;
    // `mode` applies on create only; a lock file left at 0644 is narrowed through the fd.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| Error::Db(format!("{}: {e}", shown())))?;
    }
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::Locked(path.display().to_string())),
        Err(std::fs::TryLockError::Error(e)) => Err(Error::Db(format!("{}: lock: {e}", shown()))),
    }
}

/// Take over a writer lock handed across an `exec` (A-139 S14 steps 6 and 7). `lock` must be
/// an open file of this journal's `-lock` file: the path is checked as [`claim_writer`] checks
/// it, and its device and inode must be the ones `lock` has open, so a lock on any other file
/// is refused before SQLite opens anything. A lock file group or others can reach is narrowed
/// to `0600` through `lock`, as a claim narrows it.
///
/// The lock must still be held across the handover, and that is checked, not assumed: a probe
/// opened on the path must find it taken. A free lock means step 6 handed over the wrong open
/// file or the old image let go early, and a second writer could have claimed, reserved and
/// exited in the gap, so it is refused ([`Error::HandoverLock`]) rather than taken afresh.
/// Then the lock is taken on `lock` itself: `flock` belongs to the open file, so when it is
/// the one the old image held this is a no-op, and when another open file holds it this is
/// [`Error::Locked`], as for a second writer. A holder letting go between the probe and that
/// is itself a drop inside the window, and is taken.
///
/// A refused `lock` is closed, which drops the lock if it held one: step 8's rollback starts
/// the restored image without the handover, so it claims afresh.
#[cfg(unix)]
fn adopt_writer(path: &Path, lock: std::fs::File) -> Result<std::fs::File, Error> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let lp = lock_path(path);
    let shown = || lp.display().to_string();
    let refuse = |why: String| Error::HandoverLock(format!("{}: {why}", shown()));
    let named = match std::fs::symlink_metadata(&lp) {
        Ok(m) if m.file_type().is_file() => m,
        Ok(_) => return Err(Error::NotAFile(shown())),
        Err(e) => return Err(Error::Db(format!("{}: {e}", shown()))),
    };
    let held = lock
        .metadata()
        .map_err(|e| Error::Db(format!("{}: handed-over lock: {e}", shown())))?;
    let id = (held.dev(), held.ino());
    if id != (named.dev(), named.ino()) {
        return Err(refuse(format!(
            "the handed-over lock is another file (inode {}:{}, not {}:{})",
            id.0,
            id.1,
            named.dev(),
            named.ino()
        )));
    }
    if held.permissions().mode() & 0o077 != 0 {
        lock.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::Permissions(shown()))?;
    }
    let probe = std::fs::File::open(&lp).map_err(|e| Error::Db(format!("{}: probe: {e}", shown())))?;
    let probed = probe
        .metadata()
        .map_err(|e| Error::Db(format!("{}: probe: {e}", shown())))?;
    // Race-only, defence in depth: a file replaced before this call is already refused by the
    // named-vs-held check above, so only a rename landing between that lstat and this open can
    // reach it, and no test can (red-keep T3-b.4a, mutant M1).
    if (probed.dev(), probed.ino()) != id {
        return Err(refuse("the lock file was replaced during the handover".into()));
    }
    match probe.try_lock() {
        Ok(()) => {
            let _ = probe.unlock();
            return Err(refuse("the writer lock was dropped across the handover".into()));
        }
        Err(std::fs::TryLockError::WouldBlock) => {}
        Err(std::fs::TryLockError::Error(e)) => return Err(Error::Db(format!("{}: probe lock: {e}", shown()))),
    }
    drop(probe);
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::Locked(path.display().to_string())),
        Err(std::fs::TryLockError::Error(e)) => Err(Error::Db(format!("{}: lock: {e}", shown()))),
    }
}

/// Where [`Journal::open_as`] gets its writer lock.
enum Writer {
    /// None: an inspector, opened read-only.
    Inspect,
    /// None: `init`'s one-time creation of a new journal ([`Journal::create`]).
    Create,
    /// [`claim_writer`]: a fresh open of the `-lock` file.
    Claim,
    /// [`adopt_writer`]: the open file a previous process image handed over.
    #[cfg(unix)]
    Adopt(std::fs::File),
}

fn h32(v: Vec<u8>) -> Result<[u8; 32], Error> {
    v.try_into().map_err(|_| Error::Db("hash width".into()))
}
fn h16(v: Vec<u8>) -> Result<[u8; 16], Error> {
    v.try_into().map_err(|_| Error::Db("txn width".into()))
}

/// Additive column migrations, each idempotent and each guarded by `PRAGMA table_info`, so
/// re-opening is a no-op. They do not bump [`SCHEMA_VERSION`]: an older build opening a
/// migrated journal ignores the extra column, so rolling the sidecar back stays possible.
///
/// Only the writer migrates (see `open_as`): an inspector beside an older running sidecar must
/// not change the schema under it. All of them run in one transaction, so a journal is never
/// left half-migrated.
fn migrate(conn: &Connection) -> Result<(), Error> {
    let tx = conn.unchecked_transaction().map_err(db)?;
    // S0.1: `bus_defer`'s optional until (unix seconds, bus-corrected). NULL is "no until",
    // which counts as owed.
    if !has_column(&tx, "inbox", "defer_until")? {
        tx.execute_batch("ALTER TABLE inbox ADD COLUMN defer_until INTEGER")
            .map_err(db)?;
    }
    // A-282: 0 renews a row when its lease is due. 1 does not: the item was handed back, or the
    // bus refused a renewal. 2 renews it on the next pass: it has just been delivered again.
    if !has_column(&tx, "inbox", "renew_off")? {
        tx.execute_batch("ALTER TABLE inbox ADD COLUMN renew_off INTEGER NOT NULL DEFAULT 0")
            .map_err(db)?;
    }
    // A-139 S7: the bus each row travelled on. '' is "not yet adopted" (rows written before
    // the column existed, or by a rolled-back build); [`Journal::adopt_bus`] fills it.
    // A-139 S10: 1 once a retired bus's rows are copied to its archive file. The rows stay
    // readable; an open inbox item on an archived row is `carried`.
    for table in BUS_TABLES {
        for (column, decl) in [
            ("bus_id", "TEXT NOT NULL DEFAULT ''"),
            ("archived", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            if !has_column(&tx, table, column)? {
                tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))
                    .map_err(db)?;
            }
        }
    }
    tx.commit().map_err(db)
}

/// The meta key [`Journal::adopt_bus`] writes: the bus the unlabelled rows were given.
const ADOPTED: &str = "bus_adopted";

/// Inbox states an agent has not finished.
const OPEN_STATES: &str = "('new','read','in_flight','deferred')";

/// The tables whose rows carry a `bus_id`. A fixed vocabulary, so interpolating it is safe.
const BUS_TABLES: [&str; 3] = ["outbox", "inbox", "txn"];

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, Error> {
    let mut st = conn.prepare(&format!("PRAGMA table_info({table})")).map_err(db)?;
    let names = st.query_map([], |r| r.get::<_, String>(1)).map_err(db)?;
    for n in names {
        if n.map_err(db)? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// One inbox row's identity and envelope, for the S0.4 `newer` facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelatedRow {
    pub msg_id: [u8; 32],
    pub sender: String,
    pub txn: Option<[u8; 16]>,
    pub envelope: Vec<u8>,
}

/// A send this signer could not seal yet: the recipient's key could not be read. Unsealed, and
/// never posted as it stands; it becomes an outbox row, or a drop note, and is then gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldSend {
    pub id: [u8; 16],
    pub rcpt: String,
    pub kind: String,
    pub class: Option<String>,
    pub refs: Vec<(String, String)>,
    pub deadline: Option<i64>,
    pub bct: Option<String>,
    pub receipt: bool,
    pub body: Vec<u8>,
    pub held: i64,
}

/// How long a drop note is kept for `bus_summary`.
const HELD_NOTE_S: i64 = 7 * 86_400;

/// One of this identity's sends that nothing later in its txn has followed (S0.1 `awaiting:`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwaitRow {
    pub txn: [u8; 16],
    pub step: u64,
    pub msg_id: [u8; 32],
    pub envelope: Vec<u8>,
    pub created: i64,
}

impl Journal {
    /// Open the journal as its one writer: the sidecar that signs, picks up and acks. A second
    /// writer while this one lives is refused with [`Error::Locked`] before SQLite opens the
    /// file. See the module doc.
    pub fn open(path: &Path) -> Result<Journal, Error> {
        Self::open_as(path, Writer::Claim)
    }

    /// [`Journal::open`] on a writer lock this process inherited across an `exec` instead of a
    /// fresh one (A-139 S14 step 7), so the lock is never dropped between the two images. A
    /// fresh claim would be refused here: `flock` belongs to the open file, and the handed-over
    /// one already holds it. `lock` is refused unless it is this journal's `-lock` file; see
    /// [`Journal::writer_lock`] for the handing side.
    #[cfg(unix)]
    pub fn open_adopted(path: &Path, lock: std::fs::File) -> Result<Journal, Error> {
        Self::open_as(path, Writer::Adopt(lock))
    }

    /// The writer lock's open file, for step 6 of a self-update to hand over (A-139 S14). `None`
    /// for an inspector and for an in-memory journal.
    #[cfg(unix)]
    pub fn writer_lock(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        use std::os::fd::AsFd;
        self._writer.as_ref().map(|f| f.as_fd())
    }

    /// Open the journal to look at it beside a live writer: no lock, and every write (including
    /// [`Journal::reserve`]) refuses with [`Error::Inspecting`], so nothing opened this way can
    /// sign. For `decode` and `verify`, which only read and must not be stopped by a running
    /// sidecar.
    ///
    /// SQLite opens the file read-only (a139 T3-d2b0): no create, no `journal_mode` change, no
    /// schema statement, and a loose mode or a journal no writer initialised is refused rather
    /// than fixed. A read-write connection here could, on close, checkpoint and remove a live
    /// writer's `-wal`/`-shm`. The one thing it touches is SQLite's own read mark in the `-shm`
    /// index, as every WAL reader does. A WAL journal with no `-shm` beside it (no writer has it
    /// open) is still read when the directory is writable, because SQLite creates the index; in
    /// a read-only directory that open fails with SQLite's "unable to open database file".
    /// That cold open runs only as the journal's owner (anyone else is refused before SQLite
    /// creates anything), and the files it leaves must have the journal's owner and 0600, so the
    /// next writer opens them as its own (a139 T3-d2b1).
    pub fn open_inspect(path: &Path) -> Result<Journal, Error> {
        Self::open_as(path, Writer::Inspect)
    }

    /// `init`: create a journal that does not exist yet, with its schema, and take no lock, so
    /// it never competes with a writer. For an existing journal, `init` checks it with
    /// [`Journal::open_inspect`] instead.
    pub fn create(path: &Path) -> Result<(), Error> {
        Self::open_as(path, Writer::Create).map(drop)
    }

    fn open_as(path: &Path, how: Writer) -> Result<Journal, Error> {
        let memory = path == Path::new(":memory:");
        let inspect = matches!(how, Writer::Inspect | Writer::Create);
        let read_only = matches!(how, Writer::Inspect) && !memory;
        #[cfg(unix)]
        if !memory {
            guard_mode_as(path, read_only)?;
            if read_only {
                guard_cold_inspect(path, inspect_euid())?;
            }
        }
        #[cfg(unix)]
        let existed = side_files(path).map(|p| std::fs::symlink_metadata(p).is_ok());
        #[cfg(all(test, unix))]
        if let Some(f) = inspect_seam::BEFORE_OPEN.get() {
            f(path);
        }
        let writer = match how {
            Writer::Inspect | Writer::Create => None,
            Writer::Claim if memory => None,
            Writer::Claim => Some(claim_writer(path)?),
            #[cfg(unix)]
            Writer::Adopt(_) if memory => return Err(Error::Db("an in-memory journal has no lock to adopt".into())),
            #[cfg(unix)]
            Writer::Adopt(lock) => Some(adopt_writer(path, lock)?),
        };
        // Every refusal once SQLite may have created a side file comes back through here, so a
        // refused inspect never leaves one the writer cannot open (red-keep d2b1 SHOULD-1). The
        // connection is closed by then.
        let opened = Self::connect(path, inspect, read_only);
        #[cfg(unix)]
        if read_only && opened.is_err() {
            remove_inspect_leftovers(path, existed);
        }
        let conn = opened?;
        Ok(Journal {
            conn,
            fresh: HashSet::new(),
            _writer: writer,
            inspect,
            bus: String::new(),
        })
    }

    /// `open_as` from SQLite's open to the last check: the connection, its pragmas (and for a
    /// writer the schema and migrations), the schema_version gate, and for an inspect the
    /// post-open owner and mode re-check. On an error the connection is dropped on return.
    fn connect(path: &Path, inspect: bool, read_only: bool) -> Result<Connection, Error> {
        let conn = if read_only {
            let c =
                Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
                    .map_err(db)?;
            c.execute_batch("PRAGMA query_only=ON; PRAGMA foreign_keys=ON;")
                .map_err(db)?;
            c
        } else {
            let c = Connection::open(path).map_err(db)?;
            c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")
                .map_err(db)?;
            c.execute_batch(SCHEMA).map_err(db)?;
            c
        };
        // A-201: a newer schema is refused BEFORE any migration step touches it.
        if let Some(v) = read_schema_version(&conn)?
            && v > SCHEMA_VERSION
        {
            return Err(Error::SchemaVersion(v));
        }
        if !inspect {
            migrate(&conn)?;
        }
        let version = read_schema_version(&conn)?;
        match version {
            // A read-only open writes nothing, so a journal no writer initialised is refused.
            None if read_only => return Err(Error::Db("journal has no schema_version".into())),
            None => {
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('schema_version', ?1)",
                    params![SCHEMA_VERSION],
                )
                .map_err(db)?;
            }
            Some(v) if v > SCHEMA_VERSION => return Err(Error::SchemaVersion(v)),
            // The day a version gets a real migration step, that step must require the writer
            // lock (refuse when `inspect`): otherwise a newer `decode` would migrate the schema
            // under an older running sidecar.
            Some(_) => {}
        }
        // Load-bearing for the check-then-open race in guard_cold_inspect (see
        // remove_inspect_leftovers): refuse, and `open_as` removes what this inspect created,
        // rather than leave the writer locked out.
        #[cfg(unix)]
        if read_only {
            guard_mode_as(path, true)?;
            guard_same_owner(path)?;
        }
        Ok(conn)
    }

    /// In-memory journal for tests of the state machine.
    pub fn in_memory() -> Result<Journal, Error> {
        Self::open(Path::new(":memory:"))
    }

    /// Every `&mut self` method starts here: an inspector journal refuses all writes, not just
    /// [`Journal::reserve`], so a future inspect caller cannot become a second writer beside a
    /// live sidecar (Q4-13 review). No `&self` method writes.
    /// `alias` + `column` when `table` has it, else `fallback`. Only an inspector can meet a
    /// journal its writer has not migrated yet (an older sidecar still running), so the S7 and
    /// S10 reads use this and read such a journal as all '' and nothing archived (review
    /// S-1). Every name here is a fixed literal.
    fn col(&self, table: &str, alias: &str, column: &str, fallback: &str) -> Result<String, Error> {
        if !self.inspect || has_column(&self.conn, table, column)? {
            Ok(format!("{alias}{column}"))
        } else {
            Ok(fallback.to_string())
        }
    }

    /// Whether `table` can be read. An inspector opens read-only and runs no schema, so an old
    /// journal may lack a table added since; like [`Journal::col`]'s fallback for a column, each
    /// read of it then answers as an empty table would. The writer always has every table.
    fn has_table(&self, table: &str) -> Result<bool, Error> {
        if !self.inspect {
            return Ok(true);
        }
        self.conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![table],
                |_| Ok(()),
            )
            .optional()
            .map(|r| r.is_some())
            .map_err(db)
    }

    fn writable(&self) -> Result<(), Error> {
        if self.inspect { Err(Error::Inspecting) } else { Ok(()) }
    }

    pub fn journal_mode(&self) -> Result<String, Error> {
        self.conn.query_row("PRAGMA journal_mode", [], |r| r.get(0)).map_err(db)
    }

    // ---- meta ------------------------------------------------------------------------

    pub fn meta(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get::<_, rusqlite::types::Value>(0)
            })
            .optional()
            .map_err(db)
            .map(|o| {
                o.map(|v| match v {
                    rusqlite::types::Value::Blob(b) => b,
                    rusqlite::types::Value::Text(t) => t.into_bytes(),
                    rusqlite::types::Value::Integer(i) => i.to_string().into_bytes(),
                    rusqlite::types::Value::Real(f) => f.to_string().into_bytes(),
                    rusqlite::types::Value::Null => vec![],
                })
            })
    }

    pub fn set_meta(&mut self, key: &str, value: &[u8]) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(db)?;
        Ok(())
    }

    pub fn delete_meta(&mut self, key: &str) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute("DELETE FROM meta WHERE key = ?1", params![key])
            .map_err(db)?;
        Ok(())
    }

    // ---- transactions and the outbox (§8.4, §8.7) --------------------------------------

    pub fn txn(&self, txn: &[u8; 16]) -> Result<Option<TxnRow>, Error> {
        let bus = self.col("txn", "", "bus_id", "''")?;
        self.conn
            .query_row(
                &format!(
                    "SELECT last_step, last_step_hash, my_last_seq, my_hwm, parties, abandoned, {bus} \
                     FROM txn WHERE txn = ?1"
                ),
                params![txn.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                },
            )
            .optional()
            .map_err(db)?
            .map(|(ls, lsh, seq, hwm, parties, ab, bus_id)| {
                Ok(TxnRow {
                    txn: *txn,
                    last_step: ls as u64,
                    last_step_hash: lsh.map(h32).transpose()?,
                    my_last_seq: seq as u64,
                    my_hwm: hwm as u64,
                    parties: parties
                        .split(',')
                        .filter(|p| !p.is_empty())
                        .map(str::to_string)
                        .collect(),
                    abandoned: ab != 0,
                    bus_id,
                })
            })
            .transpose()
    }

    /// Open (or touch) a transaction row with its parties.
    pub fn open_txn(&mut self, txn: &[u8; 16], parties: &[&str], kind: Option<&str>, now: i64) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "INSERT INTO txn(txn, parties, kind, opened, bus_id) VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(txn) DO NOTHING",
                params![txn.as_slice(), parties.join(","), kind, now, self.bus],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Add one party to a transaction row (a hand-off brings one in). Idempotent.
    pub fn add_party(&mut self, txn: &[u8; 16], who: &str) -> Result<(), Error> {
        self.writable()?;
        let Some(row) = self.txn(txn)? else {
            return Ok(());
        };
        if row.parties.iter().any(|p| p == who) {
            return Ok(());
        }
        let mut parties = row.parties;
        parties.push(who.to_string());
        self.conn
            .execute(
                "UPDATE txn SET parties = ?2 WHERE txn = ?1",
                params![txn.as_slice(), parties.join(",")],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Learn the chain head from an accepted step or a verified pickup: never lowers `my_hwm`
    /// or `my_last_seq` (§8.7 rule 2); `last_step` only moves forward.
    pub fn observe_head(
        &mut self,
        txn: &[u8; 16],
        last_step: u64,
        last_step_hash: &[u8; 32],
        now: i64,
    ) -> Result<(), Error> {
        self.open_txn(txn, &[], None, now)?;
        self.conn
            .execute(
                "UPDATE txn SET last_step = ?2, last_step_hash = ?3 WHERE txn = ?1 AND last_step < ?2",
                params![txn.as_slice(), last_step as i64, last_step_hash.as_slice()],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Whether a step of ours at or above `step` of `txn` is signed and still queued
    /// (`pending` in the outbox): a send for `step` now is early, not a re-signature.
    pub fn step_queued(&self, txn: &[u8; 16], step: u64) -> Result<bool, Error> {
        Self::queued_from(&self.conn, txn, step)
    }

    fn queued_from(conn: &Connection, txn: &[u8; 16], step: u64) -> Result<bool, Error> {
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM outbox WHERE txn = ?1 AND step >= ?2 AND state = 'pending'",
                params![txn.as_slice(), step as i64],
                |r| r.get(0),
            )
            .map_err(db)?;
        Ok(n > 0)
    }

    /// §8.7 rule 1, first half: reserve `(txn, step)` and raise the high-water mark, committed
    /// before any signature exists. Refused for `step <= my_hwm` and for an abandoned txn:
    /// `StepQueued` when a step of ours at or above it is signed and still queued, otherwise
    /// `ResignRefused`; and with [`Error::Inspecting`] on a journal opened by
    /// [`Journal::open_inspect`].
    pub fn reserve(&mut self, txn: &[u8; 16], step: u64, now: i64) -> Result<(), Error> {
        self.writable()?;
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        tx.execute(
            "INSERT INTO txn(txn, opened, bus_id) VALUES (?1, ?2, ?3) ON CONFLICT(txn) DO NOTHING",
            params![txn.as_slice(), now, self.bus],
        )
        .map_err(db)?;
        let (hwm, abandoned): (i64, i64) = tx
            .query_row(
                "SELECT my_hwm, abandoned FROM txn WHERE txn = ?1",
                params![txn.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(db)?;
        if abandoned == 0 && step as i64 <= hwm && Self::queued_from(&tx, txn, step)? {
            return Err(Error::StepQueued { txn: *txn, step });
        }
        if abandoned != 0 || step as i64 <= hwm {
            return Err(Error::ResignRefused { txn: *txn, step });
        }
        tx.execute(
            "UPDATE txn SET my_hwm = ?2 WHERE txn = ?1",
            params![txn.as_slice(), step as i64],
        )
        .map_err(db)?;
        tx.execute(
            "INSERT INTO outbox(txn, step, state, created, updated, bus_id) VALUES (?1, ?2, 'reserved', ?3, ?3, ?4)",
            params![txn.as_slice(), step as i64, now, self.bus],
        )
        .map_err(db)?;
        tx.commit().map_err(db)?;
        self.fresh.insert((*txn, step));
        Ok(())
    }

    /// §8.7 rule 1, second half: the exact envelope bytes (and body) for a step this process
    /// reserved, committed before the request leaves. A reservation from before a restart is
    /// burned: `ResignRefused`.
    pub fn persist_outbox(&mut self, txn: &[u8; 16], step: u64, out: &Outbound<'_>, now: i64) -> Result<(), Error> {
        self.persist_outbox_releasing(txn, step, out, None, now)
    }

    /// [`Journal::persist_outbox`] for a held send: the held row goes in the same transaction
    /// that makes the outbox row, so no crash leaves both (two sends) or neither (none).
    pub fn persist_outbox_releasing(
        &mut self,
        txn: &[u8; 16],
        step: u64,
        out: &Outbound<'_>,
        held: Option<&[u8; 16]>,
        now: i64,
    ) -> Result<(), Error> {
        self.writable()?;
        let (msg_id, seq, envelope, body) = (&out.msg_id, out.seq, out.envelope, out.body);
        let state: Option<String> = self
            .conn
            .query_row(
                "SELECT state FROM outbox WHERE txn = ?1 AND step = ?2",
                params![txn.as_slice(), step as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        match state.as_deref() {
            None => return Err(Error::NotReserved { txn: *txn, step }),
            Some("reserved") if self.fresh.contains(&(*txn, step)) => {}
            Some(_) => return Err(Error::ResignRefused { txn: *txn, step }),
        }
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        tx.execute(
            "UPDATE outbox SET msg_id = ?3, seq = ?4, envelope = ?5, body = ?6, state = 'pending', updated = ?7 WHERE txn = ?1 AND step = ?2",
            params![txn.as_slice(), step as i64, msg_id.as_slice(), seq as i64, envelope, body, now],
        )
        .map_err(db)?;
        tx.execute(
            "UPDATE txn SET my_last_seq = MAX(my_last_seq, ?2) WHERE txn = ?1",
            params![txn.as_slice(), seq as i64],
        )
        .map_err(db)?;
        if let Some(id) = held {
            tx.execute("DELETE FROM held WHERE id = ?1", params![id.as_slice()])
                .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        self.fresh.remove(&(*txn, step));
        Ok(())
    }

    /// Store a send that waits for its recipient's key.
    pub fn hold(&mut self, h: &HeldSend, bus_id: &str) -> Result<(), Error> {
        self.writable()?;
        // the values passed the header's own checks, which refuse control characters
        let refs: String = h.refs.iter().map(|(k, v)| format!("{k}\0{v}\0")).collect();
        self.conn
            .execute(
                "INSERT INTO held(id, rcpt, kind, class, refs, deadline, bct, receipt, body, held, bus_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    h.id.as_slice(),
                    h.rcpt,
                    h.kind,
                    h.class,
                    refs,
                    h.deadline,
                    h.bct,
                    h.receipt,
                    h.body,
                    h.held,
                    bus_id
                ],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Whether this journal has the table: an inspector beside an older sidecar may not.
    fn has_held_table(&self) -> Result<bool, Error> {
        has_column(&self.conn, "held", "id")
    }

    /// Sends still waiting on `bus_id`, oldest first.
    pub fn held_sends(&self, bus_id: &str) -> Result<Vec<HeldSend>, Error> {
        if !self.has_held_table()? {
            return Ok(Vec::new());
        }
        let mut st = self
            .conn
            .prepare(
                "SELECT id, rcpt, kind, class, refs, deadline, bct, receipt, body, held FROM held
                 WHERE bus_id = ?1 AND dropped IS NULL ORDER BY rowid",
            )
            .map_err(db)?;
        let rows = st
            .query_map(params![bus_id], |r| {
                let refs: String = r.get(4)?;
                let mut parts = refs.split_terminator('\0');
                let mut pairs = Vec::new();
                while let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    pairs.push((k.to_string(), v.to_string()));
                }
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    HeldSend {
                        id: [0; 16],
                        rcpt: r.get(1)?,
                        kind: r.get(2)?,
                        class: r.get(3)?,
                        refs: pairs,
                        deadline: r.get(5)?,
                        bct: r.get(6)?,
                        receipt: r.get(7)?,
                        body: r.get(8)?,
                        held: r.get(9)?,
                    },
                ))
            })
            .map_err(db)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, mut h) = row.map_err(db)?;
            h.id = id.try_into().map_err(|_| Error::Db("held id width".into()))?;
            out.push(h);
        }
        Ok(out)
    }

    /// A held send that will never go: its plaintext is deleted and a note of why is kept.
    pub fn drop_held(&mut self, h: &HeldSend, bus_id: &str, code: &str, now: i64) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO held(id, rcpt, kind, refs, receipt, body, held, bus_id, dropped, dropped_at)
                 VALUES (?1, ?2, ?3, '', 0, NULL, ?4, ?5, ?6, ?7)",
                params![h.id.as_slice(), h.rcpt, h.kind, h.held, bus_id, code, now],
            )
            .map_err(db)?;
        self.conn
            .execute("DELETE FROM held WHERE dropped_at < ?1", params![now - HELD_NOTE_S])
            .map_err(db)?;
        Ok(())
    }

    /// Sends held for a bus other than `bus_id` since `before` or longer: the plaintext goes and
    /// the note says `held_expired`.
    pub fn expire_held_elsewhere(&mut self, bus_id: &str, before: i64, now: i64) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "UPDATE held SET body = NULL, refs = '', class = NULL, bct = NULL, dropped = 'held_expired',
                 dropped_at = ?3 WHERE dropped IS NULL AND bus_id <> ?1 AND held <= ?2",
                params![bus_id, before, now],
            )
            .map_err(db)?;
        Ok(())
    }

    /// `(recipient, held since, code if dropped)` for every held send and drop note.
    pub fn held_notes(&self) -> Result<Vec<(String, i64, Option<String>)>, Error> {
        if !self.has_held_table()? {
            return Ok(Vec::new());
        }
        let mut st = self
            .conn
            .prepare("SELECT rcpt, held, dropped FROM held ORDER BY rowid")
            .map_err(db)?;
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(db)?;
        rows.collect::<Result<_, _>>().map_err(db)
    }

    /// §8.4 "Refresh after `stale_ts`" (design D23 P2, D24): replace a `pending` row's bytes
    /// with a re-signed envelope for the same step. The one exception to rule 1 is enforced
    /// here, on the bytes themselves: the new header must differ from the persisted one in
    /// nothing but `nonce` and `ts`, and carry the same `(txn, step, seq)`. Anything else is a
    /// re-signature of a different statement and is refused (`ResignRefused`), as is a row
    /// that is not `pending`.
    pub fn refresh_outbox(&mut self, txn: &[u8; 16], step: u64, out: &Outbound<'_>, now: i64) -> Result<(), Error> {
        self.writable()?;
        let refused = || Error::ResignRefused { txn: *txn, step };
        let row: Option<(String, Option<Vec<u8>>, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT state, envelope, seq FROM outbox WHERE txn = ?1 AND step = ?2",
                params![txn.as_slice(), step as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(db)?;
        let (state, old_envelope, seq) = row.ok_or(Error::NotReserved { txn: *txn, step })?;
        if state != "pending" {
            return Err(refused());
        }
        let (old_bytes, seq) = (old_envelope.ok_or_else(refused)?, seq.ok_or_else(refused)?);
        let old = parse_envelope(&old_bytes).map_err(|_| refused())?.header;
        let new = parse_envelope(out.envelope).map_err(|_| refused())?.header;
        if old.differs_except_nonce_ts(&new) {
            return Err(refused());
        }
        if new.txn != *txn || new.step != step || new.seq != seq as u64 || out.seq != seq as u64 {
            return Err(refused());
        }
        self.conn
            .execute(
                "UPDATE outbox SET msg_id = ?3, envelope = ?4, body = ?5, updated = ?6 WHERE txn = ?1 AND step = ?2 AND state = 'pending'",
                params![
                    txn.as_slice(),
                    step as i64,
                    out.msg_id.as_slice(),
                    out.envelope,
                    out.body,
                    now
                ],
            )
            .map_err(db)?;
        Ok(())
    }

    /// The bus accepted the send: receipt and ledger index, state `acked_by_bus`.
    pub fn mark_acked_by_bus(&mut self, msg_id: &[u8; 32], receipt: &[u8], index: u64, now: i64) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "UPDATE outbox SET state = 'acked_by_bus', receipt = ?2, idx = ?3, updated = ?4 WHERE msg_id = ?1 AND state = 'pending'",
                params![msg_id.as_slice(), receipt, index as i64, now],
            )
            .map_err(db)?;
        Ok(())
    }

    /// A typed, final error from the bus for this envelope (never retried as-is).
    ///
    /// The row's sequence number is **not** handed back here. A refusal is the bus's word, and
    /// the bus's word alone never lowers this signer's counter (§8.7 rule 2): see
    /// [`Journal::seq_give_back`].
    pub fn mark_failed(&mut self, msg_id: &[u8; 32], code: &str, now: i64) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "UPDATE outbox SET state = 'failed', error = ?2, updated = ?3 WHERE msg_id = ?1 AND state = 'pending'",
                params![msg_id.as_slice(), code, now],
            )
            .map_err(db)?;
        Ok(())
    }

    /// The step whose sequence number is in doubt, if any: a row the bus refused `step_taken`,
    /// whose number the counter still stands on, and for which nothing has yet shown whose
    /// statement holds the step. `(step, seq)`.
    ///
    /// `step_taken` has two meanings (§8.4): another sender won the step, or this signer's own
    /// statement is already stored there. In the first the number was never used; in the second
    /// it was. Until one of them is shown, no new step is signed in the transaction.
    pub fn seq_in_doubt(&self, txn: &[u8; 16]) -> Result<Option<(u64, u64)>, Error> {
        self.conn
            .query_row(
                "SELECT o.step, o.seq FROM outbox o JOIN txn t ON t.txn = o.txn
                 WHERE o.txn = ?1 AND o.state = 'failed' AND o.error = 'step_taken'
                   AND o.seq IS NOT NULL AND o.seq > 0 AND o.seq = t.my_last_seq
                 ORDER BY o.step DESC LIMIT 1",
                params![txn.as_slice()],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(db)
            .map(|o| o.map(|(step, seq)| (step as u64, seq as u64)))
    }

    /// Give the doubted number back, **only** on proof: the journal holds a verified envelope
    /// for that `(txn, step)` signed by a sender other than `me`. An inbox row exists only
    /// after its signature was checked against the registry view, and the bus cannot make one.
    /// The row becomes `step_lost` and the counter steps back by one, once: a second call
    /// finds no row in doubt. Returns whether a number came back.
    pub fn seq_give_back(&mut self, txn: &[u8; 16], me: &str) -> Result<bool, Error> {
        self.writable()?;
        let Some((step, seq)) = self.seq_in_doubt(txn)? else {
            return Ok(false);
        };
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let shown: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM inbox WHERE txn = ?1 AND step = ?2 AND sender <> ?3",
                params![txn.as_slice(), step as i64, me],
                |r| r.get(0),
            )
            .map_err(db)?;
        if shown == 0 {
            return Ok(false);
        }
        let marked = tx
            .execute(
                "UPDATE outbox SET error = 'step_lost' WHERE txn = ?1 AND step = ?2 AND state = 'failed' AND error = 'step_taken'",
                params![txn.as_slice(), step as i64],
            )
            .map_err(db)?;
        if marked == 1 {
            tx.execute(
                "UPDATE txn SET my_last_seq = my_last_seq - 1 WHERE txn = ?1 AND my_last_seq = ?2",
                params![txn.as_slice(), seq as i64],
            )
            .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        Ok(marked == 1)
    }

    /// The bus itself counts the doubted number among this signer's stored envelopes: the
    /// refused bytes were a second signing of a statement already in the chain. The number
    /// stays used and the row is `step_stored`. Believing the bus here can only cost a gap,
    /// never a second envelope with one number.
    pub fn seq_keep(&mut self, txn: &[u8; 16], step: u64) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "UPDATE outbox SET error = 'step_stored' WHERE txn = ?1 AND step = ?2 AND state = 'failed' AND error = 'step_taken'",
                params![txn.as_slice(), step as i64],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Every `pending` row, oldest first: what a restart resends byte-identically (§8.4).
    pub fn pending_outbox(&self) -> Result<Vec<OutboxRow>, Error> {
        self.outbox_where("state = 'pending'")
    }

    /// Reservations without bytes that did not come from this process: burned steps whose
    /// transactions the state machine abandons (§8.7 rules 1 and 3).
    pub fn burned(&self) -> Result<Vec<([u8; 16], u64)>, Error> {
        Ok(self
            .outbox_where("state = 'reserved'")?
            .into_iter()
            .filter(|r| !self.fresh.contains(&(r.txn, r.step)))
            .map(|r| (r.txn, r.step))
            .collect())
    }

    /// A burned step, made terminal: its transaction is abandoned and its row moves from
    /// `reserved` to `failed` (error `burned`) in one committed transaction, so it is never again
    /// counted as owed (`queued_out`, `all_acked`) nor reported by [`Journal::burned`]. A row that
    /// already holds bytes is not `reserved`: it is left alone and the transaction is **not**
    /// abandoned, since its pending step is still due for flush (the ambiguous-commit edge of
    /// `persist_outbox`). Returns whether the step was burned.
    pub fn burn(&mut self, txn: &[u8; 16], step: u64, now: i64) -> Result<bool, Error> {
        self.writable()?;
        self.open_txn(txn, &[], None, now)?;
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let burned = tx
            .execute(
                "UPDATE outbox SET state = 'failed', error = 'burned', updated = ?3 WHERE txn = ?1 AND step = ?2 AND state = 'reserved'",
                params![txn.as_slice(), step as i64, now],
            )
            .map_err(db)?
            == 1;
        if burned {
            tx.execute("UPDATE txn SET abandoned = 1 WHERE txn = ?1", params![txn.as_slice()])
                .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        self.fresh.remove(&(*txn, step));
        Ok(burned)
    }

    /// Mark a transaction abandoned: no step of it is ever signed again by this signer.
    pub fn abandon_txn(&mut self, txn: &[u8; 16], now: i64) -> Result<(), Error> {
        self.writable()?;
        self.open_txn(txn, &[], None, now)?;
        self.conn
            .execute("UPDATE txn SET abandoned = 1 WHERE txn = ?1", params![txn.as_slice()])
            .map_err(db)?;
        Ok(())
    }

    /// Is every outbox row acknowledged by the bus (§8.7 rule 4, first condition)?
    pub fn all_acked(&self) -> Result<bool, Error> {
        let n: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM outbox WHERE state IN ('reserved', 'pending')",
                [],
                |r| r.get(0),
            )
            .map_err(db)?;
        Ok(n == 0)
    }

    fn outbox_where(&self, cond: &str) -> Result<Vec<OutboxRow>, Error> {
        let sql = format!(
            "SELECT txn, step, msg_id, seq, envelope, body, state, receipt, idx FROM outbox WHERE {cond} ORDER BY created, step"
        );
        let mut st = self.conn.prepare(&sql).map_err(db)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<Vec<u8>>>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                ))
            })
            .map_err(db)?;
        let mut out = Vec::new();
        for r in rows {
            let (txn, step, msg_id, seq, envelope, body, state, receipt, idx) = r.map_err(db)?;
            out.push(OutboxRow {
                txn: h16(txn)?,
                step: step as u64,
                msg_id: msg_id.map(h32).transpose()?,
                seq: seq.map(|s| s as u64),
                envelope,
                body,
                state,
                receipt,
                index: idx.map(|i| i as u64),
            });
        }
        Ok(out)
    }

    // ---- registry view (§9.6) -------------------------------------------------------------

    /// Store a subject's verified chain blob (the view's own encoding) and its last hash.
    pub fn put_registry(
        &mut self,
        subject: &str,
        chain: &[u8],
        last_hash: &[u8; 32],
        now: i64,
        provisional_from: Option<i64>,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT INTO registry(subject, chain, last_hash, last_checked, provisional_from) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(subject) DO UPDATE SET chain = excluded.chain, last_hash = excluded.last_hash, last_checked = excluded.last_checked, provisional_from = excluded.provisional_from",
                params![subject, chain, last_hash.as_slice(), now, provisional_from],
            )
            .map_err(db)?;
        Ok(())
    }

    /// `(chain blob, last hash, provisional_from)` for a subject.
    pub fn registry(&self, subject: &str) -> Result<Option<RegistryRow>, Error> {
        if !self.has_table("registry")? {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT chain, last_hash, provisional_from FROM registry WHERE subject = ?1",
                params![subject],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(db)?
            .map(|(c, h, p)| Ok((c, h32(h)?, p)))
            .transpose()
    }

    /// When `subject`'s chain was last confirmed against the registry (D29's staleness clock).
    pub fn registry_checked(&self, subject: &str) -> Result<Option<i64>, Error> {
        if !self.has_table("registry")? {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT last_checked FROM registry WHERE subject = ?1",
                params![subject],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(db)
    }

    /// The newest confirmation of any subject: when this view last heard from the registry at
    /// all. `None` with a non-empty registry cannot happen — `last_checked` is NOT NULL.
    pub fn registry_last_checked(&self) -> Result<Option<i64>, Error> {
        if !self.has_table("registry")? {
            return Ok(None);
        }
        self.conn
            .query_row("SELECT MAX(last_checked) FROM registry", [], |r| {
                r.get::<_, Option<i64>>(0)
            })
            .map_err(db)
    }

    // ---- presence (A4.6, D29) ------------------------------------------------------------

    /// Record a check-in locally, **whatever the bus made of it** (D29). The bus answers
    /// `not_implemented` until the M5 evaluator exists; the local row is the presence history
    /// that survives that, and the one the agent's own `summary` can read back. Rows older
    /// than a day are dropped on the way past (client-api §6: `checkins` keeps the last 24 h);
    /// this is a working record, not an audit log.
    pub fn record_checkin(&mut self, now: i64, status: &str, task_class: &str) -> Result<(), Error> {
        self.writable()?;
        let tx = self.conn.transaction().map_err(db)?;
        tx.execute(
            "INSERT INTO checkins(ts, status, task_class) VALUES (?1, ?2, ?3)",
            params![now, status, task_class],
        )
        .map_err(db)?;
        tx.execute(
            "DELETE FROM checkins WHERE ts < ?1",
            params![now - crate::health::CHECKIN_RETENTION_S],
        )
        .map_err(db)?;
        tx.commit().map_err(db)
    }

    /// The last check-in this host recorded: `(ts, status, task_class)`.
    pub fn last_checkin(&self) -> Result<Option<(i64, String, String)>, Error> {
        if !self.has_table("checkins")? {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT ts, status, task_class FROM checkins ORDER BY ts DESC LIMIT 1",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
            )
            .optional()
            .map_err(db)
    }

    pub fn registry_subjects(&self) -> Result<Vec<String>, Error> {
        if !self.has_table("registry")? {
            return Ok(Vec::new());
        }
        let mut st = self
            .conn
            .prepare("SELECT subject FROM registry ORDER BY subject")
            .map_err(db)?;
        let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
        rows.map(|r| r.map_err(db)).collect()
    }

    // ---- inbox (§8.5) --------------------------------------------------------------------

    /// Record a picked-up item before it is returned to the agent. The same `msg_id` on any
    /// channel is a duplicate: it is recorded (so its own ack can be sent) but never shown.
    pub fn record_inbox(&mut self, item: &InboxItem<'_>, now: i64) -> Result<Seen, Error> {
        self.writable()?;
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let already: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM inbox WHERE msg_id = ?1",
                params![item.msg_id.as_slice()],
                |r| r.get(0),
            )
            .map_err(db)?;
        let seen = if already > 0 { Seen::Duplicate } else { Seen::New };
        // a duplicate copy is marked done at once: the agent processed (or will process) the first
        let state = if seen == Seen::New { "new" } else { "done" };
        let ack_state = if seen == Seen::New { "none" } else { "pending" };
        tx.execute(
            "INSERT INTO inbox(channel, msg_id, txn, step, sender, kind, delivery, lease_until, state, envelope,
             body_plain, received, done_at, ack_state, idx, proof, bus_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT(channel, msg_id) DO UPDATE SET delivery = excluded.delivery, lease_until = excluded.lease_until,
             renew_off = 2",
            params![
                item.channel,
                item.msg_id.as_slice(),
                item.txn.as_ref().map(|t| t.as_slice()),
                item.step.map(|s| s as i64),
                item.sender,
                item.kind,
                item.delivery as i64,
                item.lease_until,
                state,
                item.envelope,
                item.body_plain,
                now,
                if seen == Seen::Duplicate { Some(now) } else { None },
                ack_state,
                item.index.map(|i| i as i64),
                item.proof,
                self.bus,
            ],
        )
        .map_err(db)?;
        tx.commit().map_err(db)?;
        Ok(seen)
    }

    /// `done`: committed before the ack is attempted; survives a crash before the ack lands.
    pub fn mark_done(&mut self, msg_id: &[u8; 32], now: i64) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "UPDATE inbox SET state = 'done', done_at = ?2, ack_state = 'pending' WHERE msg_id = ?1 AND state != 'done'",
                params![msg_id.as_slice(), now],
            )
            .map_err(db)?;
        Ok(())
    }

    /// A `new` item whose body has now been handed to the agent: `new` -> `read` (client-api §2).
    ///
    /// Only `new` moves, so `read` means "some session has seen this body" and stays true; it is
    /// what lets a fresh session tell an item nobody has looked at from one its predecessor read
    /// and left unanswered (A4.3).
    pub fn mark_read(&mut self, msg_id: &[u8; 32]) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "UPDATE inbox SET state = 'read' WHERE msg_id = ?1 AND state = 'new'",
                params![msg_id.as_slice()],
            )
            .map_err(db)?;
        Ok(())
    }

    /// A held item the agent has started answering: `new`/`read` -> `in_flight` (client-api §2).
    ///
    /// Only those two states move. A `done`, `deferred` or `dead` row is left alone, so a late
    /// or replayed `reply` can never resurrect work the agent has already closed out.
    pub fn mark_in_flight(&mut self, msg_id: &[u8; 32]) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "UPDATE inbox SET state = 'in_flight' WHERE msg_id = ?1 AND state IN ('new','read')",
                params![msg_id.as_slice()],
            )
            .map_err(db)?;
        Ok(())
    }

    /// A held item handed back for a later delivery: `new`/`read`/`in_flight`/`deferred` ->
    /// `deferred` (client-api §3 `defer`), with an optional until (S0.1). A later defer
    /// replaces the until, so deferring again without one makes the item owed again. Returns
    /// whether the row is now `deferred`.
    ///
    /// A `done` item stays done, so a late `defer` cannot turn closed work back into an open
    /// item, and a `dead` row is left as it is. An already `deferred` row is accepted again: the
    /// decision is recorded before the nack is sent, so when that nack fails the caller's retry
    /// has to be able to send it once more.
    pub fn mark_deferred(&mut self, channel: &str, msg_id: &[u8; 32], until: Option<i64>) -> Result<bool, Error> {
        self.writable()?;
        let n = self
            .conn
            .execute(
                "UPDATE inbox SET state = 'deferred', defer_until = ?3, renew_off = 1 WHERE channel = ?1 \
                 AND msg_id = ?2 AND state IN ('new','read','in_flight','deferred')",
                params![channel, msg_id.as_slice(), until],
            )
            .map_err(db)?;
        Ok(n > 0)
    }

    /// A-282: the open rows of this bus whose lease ends at or before `before`, soonest first.
    /// A handed-back or refused delivery is left out until the bus delivers the message again; a
    /// redelivered one is due at once (client-api §3).
    pub fn renew_due(&self, before: i64, limit: usize) -> Result<Vec<RenewRow>, Error> {
        self.writable()?;
        let mut st = self
            .conn
            .prepare(&format!(
                "SELECT channel, msg_id, delivery FROM inbox WHERE bus_id = ?1 AND archived = 0 \
                 AND state IN {OPEN_STATES} AND (renew_off = 2 OR (renew_off = 0 AND lease_until <= ?2)) \
                 ORDER BY lease_until LIMIT ?3"
            ))
            .map_err(db)?;
        let rows = st
            .query_map(params![self.bus, before, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?))
            })
            .map_err(db)?;
        let mut out = Vec::new();
        for r in rows {
            let (channel, msg_id, delivery) = r.map_err(db)?;
            out.push(RenewRow {
                channel,
                msg_id: h32(msg_id)?,
                delivery: delivery as u64,
            });
        }
        Ok(out)
    }

    /// The bus renewed this delivery's lease.
    pub fn renewed(&mut self, row: &RenewRow, lease_until: i64) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "UPDATE inbox SET lease_until = ?4, renew_off = 0 WHERE channel = ?1 AND msg_id = ?2 \
                 AND delivery = ?3",
                params![row.channel, row.msg_id.as_slice(), row.delivery as i64, lease_until],
            )
            .map_err(db)?;
        Ok(())
    }

    /// The bus refused to renew this delivery: stop asking until a later one.
    pub fn stop_renew(&mut self, row: &RenewRow) -> Result<(), Error> {
        self.writable()?;
        self.conn
            .execute(
                "UPDATE inbox SET renew_off = 1 WHERE channel = ?1 AND msg_id = ?2 AND delivery = ?3",
                params![row.channel, row.msg_id.as_slice(), row.delivery as i64],
            )
            .map_err(db)?;
        Ok(())
    }

    /// When this `msg_id` was first journaled: its first pickup (S0.4 `first_collected`).
    pub fn first_received(&self, msg_id: &[u8; 32]) -> Result<Option<i64>, Error> {
        self.conn
            .query_row(
                "SELECT MIN(received) FROM inbox WHERE msg_id = ?1",
                params![msg_id.as_slice()],
                |r| r.get::<_, Option<i64>>(0),
            )
            .map_err(db)
    }

    /// Inbox rows journaled since `since` from any of `senders` or in any of `txns`, in any
    /// state, one per `msg_id`: what the S0.4 `newer` facts are counted from.
    pub fn related(&self, senders: &[&str], txns: &[[u8; 16]], since: i64) -> Result<Vec<RelatedRow>, Error> {
        if senders.is_empty() && txns.is_empty() {
            return Ok(Vec::new());
        }
        let mut conds = Vec::new();
        let mut args: Vec<rusqlite::types::Value> = vec![since.into()];
        if !senders.is_empty() {
            conds.push(format!("sender IN ({})", vec!["?"; senders.len()].join(",")));
            args.extend(senders.iter().map(|s| rusqlite::types::Value::from(s.to_string())));
        }
        if !txns.is_empty() {
            conds.push(format!("txn IN ({})", vec!["?"; txns.len()].join(",")));
            args.extend(txns.iter().map(|t| rusqlite::types::Value::from(t.to_vec())));
        }
        let sql = format!(
            "SELECT msg_id, sender, txn, envelope FROM inbox WHERE received >= ? AND ({}) \
             GROUP BY msg_id",
            conds.join(" OR ")
        );
        let mut st = self.conn.prepare(&sql).map_err(db)?;
        let rows = st
            .query_map(rusqlite::params_from_iter(args.iter()), |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(db)?;
        let mut out = Vec::new();
        for r in rows {
            let (msg_id, sender, txn, envelope) = r.map_err(db)?;
            out.push(RelatedRow {
                msg_id: h32(msg_id)?,
                sender,
                txn: txn.map(h16).transpose()?,
                envelope,
            });
        }
        Ok(out)
    }

    /// Sends created in `[since, before]` that the bus has (or may yet) accept, with no later
    /// step in their txn from either side, newest first, at most `limit` (S0.1 `awaiting:`).
    /// The caller keeps the requests; kind is in the envelope header.
    pub fn unanswered_sends(&self, since: i64, before: i64, limit: usize) -> Result<Vec<AwaitRow>, Error> {
        let mut st = self
            .conn
            .prepare(
                "SELECT o.txn, o.step, o.msg_id, o.envelope, o.created FROM outbox o
                 WHERE o.state IN ('pending','acked_by_bus') AND o.msg_id IS NOT NULL
                   AND o.envelope IS NOT NULL AND o.created >= ?1 AND o.created <= ?2
                   AND NOT EXISTS (SELECT 1 FROM inbox i WHERE i.txn = o.txn AND i.step > o.step)
                   AND NOT EXISTS (SELECT 1 FROM outbox p WHERE p.txn = o.txn AND p.step > o.step)
                   AND NOT EXISTS (SELECT 1 FROM txn t WHERE t.txn = o.txn
                                   AND (t.last_step > o.step OR t.abandoned != 0))
                 ORDER BY o.created DESC LIMIT ?3",
            )
            .map_err(db)?;
        let rows = st
            .query_map(params![since, before, limit as i64], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .map_err(db)?;
        let mut out = Vec::new();
        for r in rows {
            let (txn, step, msg_id, envelope, created) = r.map_err(db)?;
            out.push(AwaitRow {
                txn: h16(txn)?,
                step: step as u64,
                msg_id: h32(msg_id)?,
                envelope,
                created,
            });
        }
        Ok(out)
    }

    /// Every done item whose ack has not reached the bus, per channel and delivery.
    pub fn pending_acks(&self) -> Result<Vec<PendingAck>, Error> {
        let mut st = self
            .conn
            .prepare("SELECT channel, msg_id, delivery FROM inbox WHERE ack_state = 'pending' ORDER BY done_at")
            .map_err(db)?;
        let rows = st
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?))
            })
            .map_err(db)?;
        let mut out = Vec::new();
        for r in rows {
            let (channel, msg_id, delivery) = r.map_err(db)?;
            out.push(PendingAck {
                channel,
                msg_id: h32(msg_id)?,
                delivery: delivery as u64,
            });
        }
        Ok(out)
    }

    /// The bus answered the ack: `ok` or `unknown_msg` end the retries, anything else keeps it pending.
    pub fn mark_ack(&mut self, channel: &str, msg_id: &[u8; 32], outcome: &str) -> Result<(), Error> {
        self.writable()?;
        let state = match outcome {
            "ok" => "ok",
            "unknown_msg" => "unknown_msg",
            _ => "pending",
        };
        self.conn
            .execute(
                "UPDATE inbox SET ack_state = ?3 WHERE channel = ?1 AND msg_id = ?2",
                params![channel, msg_id.as_slice(), state],
            )
            .map_err(db)?;
        Ok(())
    }

    pub fn inbox_state(&self, channel: &str, msg_id: &[u8; 32]) -> Result<Option<(String, String)>, Error> {
        self.conn
            .query_row(
                "SELECT state, ack_state FROM inbox WHERE channel = ?1 AND msg_id = ?2",
                params![channel, msg_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db)
    }

    /// Where a held message sits in its transaction: what `reply` needs to build the next step
    /// (the sender becomes the recipient, the transaction and `reply_to` are the original's).
    pub fn inbox_ref(&self, msg_id: &[u8; 32]) -> Result<Option<InboxRef>, Error> {
        self.conn
            .query_row(
                "SELECT channel, txn, step, sender, kind, delivery FROM inbox WHERE msg_id = ?1 ORDER BY received LIMIT 1",
                params![msg_id.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(db)?
            .map(|(channel, txn, step, sender, kind, delivery)| {
                Ok(InboxRef {
                    channel,
                    msg_id: *msg_id,
                    txn: txn.map(h16).transpose()?,
                    step: step.map(|s| s as u64),
                    sender,
                    kind,
                    delivery: delivery as u64,
                })
            })
            .transpose()
    }

    /// The signed `refs` of a held message, read from its envelope. Empty when the message is
    /// unknown or its envelope does not parse: a reply then carries no copied ref.
    pub fn inbox_refs(&self, msg_id: &[u8; 32]) -> Result<Vec<(String, String)>, Error> {
        let env: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT envelope FROM inbox WHERE msg_id = ?1 ORDER BY received LIMIT 1",
                params![msg_id.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        Ok(env
            .and_then(|e| parse_envelope(&e).ok().map(|p| p.header.refs))
            .unwrap_or_default())
    }

    /// The envelope of a step already held from one sender, if any.
    ///
    ///
    /// This is what tells a refresh (§8.4: the same statement, new `nonce` and `ts`) apart from a
    /// fork (§8.6: two different statements for one step) when a second envelope arrives for a
    /// `(txn, step)` the journal already holds — D23 P3. The comparison is on the bytes, as
    /// `refresh_outbox` does for the sending half: the two halves of that rule are the same rule.
    pub fn held_step(&self, txn: &[u8; 16], step: u64, sender: &str) -> Result<Option<HeldStep>, Error> {
        self.conn
            .query_row(
                "SELECT msg_id, envelope FROM inbox WHERE txn = ?1 AND step = ?2 AND sender = ?3 ORDER BY received LIMIT 1",
                params![txn.as_slice(), step as i64, sender],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .map_err(db)?
            .map(|(id, envelope)| Ok((h32(id)?, envelope)))
            .transpose()
    }

    /// Open inbox rows in full, oldest first — what `summary` and `inbox` are built from.
    ///
    /// `states` is the state filter (`&[]` means every state). The envelope comes back with the
    /// row because the deadline and the content type live in its header, not in a column.
    /// Held rows, oldest first. `limit` caps the number returned **in SQL** — a cap applied
    /// after the fact is not a cap on what the database had to build (D30, R4 finding 3).
    ///
    /// The state list is **bound**, not interpolated: it is a `&'static` vocabulary today
    /// (`filter_of` maps the caller's strings onto it), so interpolating it was safe, but a
    /// query whose safety rests on where its inputs came from is one refactor from not being
    /// safe (R4 finding 13). The `LIMIT` is interpolated and that is injection-free by type:
    /// a `usize` cannot carry SQL.
    pub fn inbox_rows(&self, states: &[&str], limit: Option<usize>) -> Result<Vec<InboxRow>, Error> {
        self.inbox_rows_on(None, states, limit)
    }

    /// [`Journal::inbox_rows`] for one bus (A-139 S7). `None` is every bus; `Some("")` is the
    /// rows not yet adopted. The bus id is bound like the states.
    pub fn inbox_rows_on(
        &self,
        bus: Option<&str>,
        states: &[&str],
        limit: Option<usize>,
    ) -> Result<Vec<InboxRow>, Error> {
        let defer = self.col("inbox", "", "defer_until", "NULL")?;
        let bus_col = self.col("inbox", "", "bus_id", "''")?;
        let mut sql = format!(
            "SELECT channel, msg_id, txn, step, sender, kind, delivery, state, received, \
             lease_until, envelope, body_plain, {defer} FROM inbox"
        );
        let mut binds: Vec<&str> = states.to_vec();
        let mut conds = Vec::new();
        if !states.is_empty() {
            let marks = vec!["?"; states.len()].join(",");
            conds.push(format!("state IN ({marks})"));
        }
        if let Some(b) = bus {
            conds.push(format!("{bus_col} = ?"));
            binds.push(b);
        }
        if !conds.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conds.join(" AND "));
        }
        sql.push_str(" ORDER BY received");
        if let Some(n) = limit {
            sql.push_str(&format!(" LIMIT {n}"));
        }
        let mut st = self.conn.prepare(&sql).map_err(db)?;
        let rows = st
            .query_map(rusqlite::params_from_iter(binds.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, Vec<u8>>(10)?,
                    r.get::<_, Option<Vec<u8>>>(11)?,
                    r.get::<_, Option<i64>>(12)?,
                ))
            })
            .map_err(db)?;
        let mut out = Vec::new();
        for r in rows {
            let (
                channel,
                msg_id,
                txn,
                step,
                sender,
                kind,
                delivery,
                state,
                received,
                lease_until,
                envelope,
                body_plain,
                defer_until,
            ) = r.map_err(db)?;
            out.push(InboxRow {
                channel,
                msg_id: h32(msg_id)?,
                txn: txn.map(h16).transpose()?,
                step: step.map(|s| s as u64),
                sender,
                kind,
                delivery: delivery as u64,
                state,
                received,
                lease_until,
                envelope,
                body_plain,
                defer_until,
            });
        }
        Ok(out)
    }

    /// Transactions that are neither abandoned nor complete, for the hand-off question.
    pub fn open_txns(&self) -> Result<Vec<TxnRow>, Error> {
        let mut st = self
            .conn
            .prepare("SELECT txn FROM txn WHERE abandoned = 0 ORDER BY opened")
            .map_err(db)?;
        let ids = st
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .map_err(db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db)?;
        let mut out = Vec::new();
        for id in ids {
            let txn = h16(id)?;
            if let Some(row) = self.txn(&txn)? {
                out.push(row);
            }
        }
        Ok(out)
    }

    /// Sends persisted but not yet accepted by the bus (`reserved` or `pending`): client-api §7's
    /// degraded queue, which `summary` reports as `queued_out`.
    pub fn queued_out(&self) -> Result<u32, Error> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM outbox WHERE state IN ('reserved','pending')",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map_err(db)
            .map(|n| n as u32)
    }

    /// Items the agent has not finished, oldest first: `(channel, msg_id, state)`.
    pub fn open_items(&self) -> Result<Vec<(String, [u8; 32], String)>, Error> {
        let mut st = self
            .conn
            .prepare("SELECT channel, msg_id, state FROM inbox WHERE state IN ('new','read','in_flight','deferred') ORDER BY received")
            .map_err(db)?;
        let rows = st
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(2)?))
            })
            .map_err(db)?;
        let mut out = Vec::new();
        for r in rows {
            let (c, m, s) = r.map_err(db)?;
            out.push((c, h32(m)?, s));
        }
        Ok(out)
    }

    /// The `bus_id` this journal stamps on the rows it inserts ('' before adoption).
    pub fn bus(&self) -> &str {
        &self.bus
    }

    /// A-139 S7: take `bus_id` as this journal's bus. In one transaction every row still
    /// carrying '' (written before the column existed, or by a rolled-back build) is filled
    /// with it, and later inserts are stamped with it. Returns the number of rows filled; a
    /// second call fills nothing, so it is safe at every start.
    ///
    /// Order matters (review S-3): the '' rows can only have travelled on the one bus a
    /// schema-1 build knew, so every start must adopt `send_on` (or the schema-1 `bus_id`)
    /// **before** any [`Journal::stamp_bus`], never after. `stamp_bus` refuses on a journal
    /// that has never been adopted. Writer only.
    pub fn adopt_bus(&mut self, bus_id: &str) -> Result<u64, Error> {
        self.writable()?;
        if bus_id.is_empty() {
            return Err(Error::Db("adopt_bus: empty bus id".into()));
        }
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let mut filled = 0u64;
        for table in BUS_TABLES {
            filled += tx
                .execute(
                    &format!("UPDATE {table} SET bus_id = ?1 WHERE bus_id = ''"),
                    params![bus_id],
                )
                .map_err(db)? as u64;
        }
        tx.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![ADOPTED, bus_id.as_bytes()],
        )
        .map_err(db)?;
        tx.commit().map_err(db)?;
        self.bus = bus_id.to_string();
        Ok(filled)
    }

    /// Stamp later inserts with `bus_id` without filling older rows: for a second bus that
    /// carried none of them. Refused until the journal has been adopted once, so the '' rows
    /// cannot be left for a later adoption to label with the wrong bus. Writer only.
    pub fn stamp_bus(&mut self, bus_id: &str) -> Result<(), Error> {
        self.writable()?;
        if bus_id.is_empty() {
            return Err(Error::Db("stamp_bus: empty bus id".into()));
        }
        if self.meta(ADOPTED)?.is_none() {
            return Err(Error::Db("stamp_bus: adopt_bus first".into()));
        }
        self.bus = bus_id.to_string();
        Ok(())
    }

    /// A-139 S7, run by the writer at every start: adopt the right bus for the '' rows, then
    /// stamp later inserts with `send_on`. The bus adopted before is adopted again, so a start
    /// after a bus move never relabels rows that travelled on the old bus. A journal never
    /// adopted takes `send_on` when that cannot be wrong: the home knows one bus, or no row is
    /// unlabelled. Otherwise it fails closed and changes nothing, because the '' rows travelled
    /// on a bus this start cannot name. Returns the number of rows filled; 0 on every later
    /// start. Writer only.
    pub fn adopt_on_start(&mut self, send_on: &str, one_bus: bool) -> Result<u64, Error> {
        self.writable()?;
        let target = match self.meta(ADOPTED)? {
            Some(v) => String::from_utf8(v).map_err(|_| Error::Db("bus_adopted: not text".into()))?,
            None if one_bus || self.unlabelled()? == 0 => send_on.to_string(),
            None => {
                return Err(Error::Db(
                    "adopt_on_start: rows with no bus and several buses configured; \
                     start once with only the bus they travelled on"
                        .into(),
                ));
            }
        };
        let filled = self.adopt_bus(&target)?;
        if target != send_on {
            self.stamp_bus(send_on)?;
        }
        Ok(filled)
    }

    /// The rows in every bus-scoped table that carry no bus yet.
    fn unlabelled(&self) -> Result<u64, Error> {
        let mut n = 0u64;
        for table in BUS_TABLES {
            n += self
                .conn
                .query_row(&format!("SELECT COUNT(*) FROM {table} WHERE bus_id = ''"), [], |r| {
                    r.get::<_, i64>(0)
                })
                .map_err(db)? as u64;
        }
        Ok(n)
    }

    /// Per-bus counts for `bus list` (A-139 S7), ordered by bus id; '' is the rows not yet
    /// adopted. A bus with no rows is absent: the caller joins this with its config. Archived
    /// rows count only as `carried`. Safe for an inspector on an unmigrated journal.
    pub fn bus_counts(&self) -> Result<Vec<BusCounts>, Error> {
        let (ib, ia) = (
            self.col("inbox", "i.", "bus_id", "''")?,
            self.col("inbox", "i.", "archived", "0")?,
        );
        let (ob, oa) = (
            self.col("outbox", "o.", "bus_id", "''")?,
            self.col("outbox", "o.", "archived", "0")?,
        );
        let tb = self.col("txn", "t.", "bus_id", "''")?;
        let sql = format!(
            "SELECT b.bus_id,
               (SELECT COUNT(*) FROM inbox i WHERE {ib} = b.bus_id AND {ia} = 0 AND i.state = 'new'),
               (SELECT COUNT(*) FROM inbox i WHERE {ib} = b.bus_id AND {ia} = 0 AND i.state IN {OPEN_STATES}),
               (SELECT COUNT(*) FROM outbox o WHERE {ob} = b.bus_id AND {oa} = 0
                  AND o.state IN ('reserved','pending')),
               (SELECT COUNT(*) FROM outbox o WHERE {ob} = b.bus_id AND {oa} = 0
                  AND o.state IN ('pending','acked_by_bus') AND o.msg_id IS NOT NULL
                  AND NOT EXISTS (SELECT 1 FROM inbox i WHERE i.txn = o.txn AND i.step > o.step)
                  AND NOT EXISTS (SELECT 1 FROM outbox p WHERE p.txn = o.txn AND p.step > o.step)
                  AND NOT EXISTS (SELECT 1 FROM txn t WHERE t.txn = o.txn
                                  AND (t.last_step > o.step OR t.abandoned != 0))),
               (SELECT COUNT(*) FROM inbox i WHERE {ib} = b.bus_id AND {ia} != 0 AND i.state IN {OPEN_STATES})
             FROM (SELECT {ib} AS bus_id FROM inbox i UNION SELECT {ob} FROM outbox o
                   UNION SELECT {tb} FROM txn t) b
             ORDER BY b.bus_id"
        );
        let mut st = self.conn.prepare(&sql).map_err(db)?;
        let n = |r: &rusqlite::Row<'_>, i| r.get::<_, i64>(i).map(|v| v as u64);
        let rows = st
            .query_map([], |r| {
                Ok(BusCounts {
                    bus_id: r.get(0)?,
                    unread: n(r, 1)?,
                    open: n(r, 2)?,
                    queued_out: n(r, 3)?,
                    awaiting: n(r, 4)?,
                    carried: n(r, 5)?,
                })
            })
            .map_err(db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db)
    }

    /// The bus an inbox item travelled on and whether its rows are archived (S7 read-back; the
    /// row structs do not carry it). `msg_id` is unique across buses (S7).
    pub fn item_bus(&self, msg_id: &[u8; 32]) -> Result<Option<(String, bool)>, Error> {
        let (b, a) = (
            self.col("inbox", "", "bus_id", "''")?,
            self.col("inbox", "", "archived", "0")?,
        );
        self.conn
            .query_row(
                &format!("SELECT {b}, {a} FROM inbox WHERE msg_id = ?1 LIMIT 1"),
                params![msg_id.as_slice()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0)),
            )
            .optional()
            .map_err(db)
    }

    /// A-139 S10 retire: copy every row of `bus_id` to a new archive journal at `dest`, check
    /// the copy, and only then mark those rows archived here. Fails closed: if the copy or its
    /// check fails, nothing here changes and the partial file is removed. `dest` must not exist
    /// and must be an absolute path that does not start with `file:` (SQLite would read that as
    /// a URI, not the file made here). It is created `0600`, in a directory with no group/other
    /// write bit; SQLite's short-lived rollback file beside it (`-journal`) follows the process
    /// umask. The archive and its directory entry are synced to disk before the mark, so a crash
    /// cannot leave rows marked with no archive. The bus this journal stamps is refused. Open
    /// inbox items on the bus stay readable and are reported as `carried`. A second retire of the
    /// same bus copies it again and marks nothing new. Writer only.
    pub fn archive_bus(&mut self, bus_id: &str, dest: &Path) -> Result<ArchiveReport, Error> {
        self.writable()?;
        if bus_id.is_empty() {
            return Err(Error::Db("archive_bus: empty bus id".into()));
        }
        if bus_id == self.bus {
            return Err(Error::Db("archive_bus: that is the bus this journal sends on".into()));
        }
        let name = dest
            .to_str()
            .ok_or_else(|| Error::Db("archive_bus: path is not UTF-8".into()))?;
        if !dest.is_absolute() || name.starts_with("file:") {
            return Err(Error::Db(
                "archive_bus: the archive path must be absolute and not a URI".into(),
            ));
        }
        create_archive(dest)?;
        let copied = self.copy_bus(bus_id, name);
        let _ = self.conn.execute_batch("DETACH DATABASE arch");
        let copied = copied.and_then(|c| sync_archive(dest).map(|()| c));
        let copied = match copied {
            Ok(c) => c,
            Err(e) => {
                for suffix in ["", "-journal"] {
                    let mut p = dest.as_os_str().to_owned();
                    p.push(suffix);
                    let _ = std::fs::remove_file(Path::new(&p));
                }
                return Err(e);
            }
        };
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        for table in BUS_TABLES {
            tx.execute(
                &format!("UPDATE {table} SET archived = 1 WHERE bus_id = ?1 AND archived = 0"),
                params![bus_id],
            )
            .map_err(db)?;
        }
        let carried: i64 = tx
            .query_row(
                &format!("SELECT COUNT(*) FROM inbox WHERE bus_id = ?1 AND state IN {OPEN_STATES}"),
                params![bus_id],
                |r| r.get(0),
            )
            .map_err(db)?;
        tx.commit().map_err(db)?;
        Ok(ArchiveReport {
            outbox: copied[0],
            inbox: copied[1],
            txn: copied[2],
            carried: carried as u64,
        })
    }

    /// The copy half of [`Journal::archive_bus`]: rows per table, in [`BUS_TABLES`] order.
    fn copy_bus(&self, bus_id: &str, dest: &str) -> Result<[u64; 3], Error> {
        {
            let arch = Connection::open(dest).map_err(db)?;
            arch.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")
                .map_err(db)?;
            arch.execute_batch(SCHEMA).map_err(db)?;
            migrate(&arch)?;
            arch.execute(
                "INSERT INTO meta(key, value) VALUES ('schema_version', ?1)",
                params![SCHEMA_VERSION],
            )
            .map_err(db)?;
        }
        self.conn
            .execute("ATTACH DATABASE ?1 AS arch", params![dest])
            .map_err(db)?;
        self.conn.execute_batch("PRAGMA arch.synchronous=FULL;").map_err(db)?;
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let mut out = [0u64; 3];
        for (i, table) in BUS_TABLES.iter().enumerate() {
            // by name: an old journal's migrated columns sit in a different order
            let mut st = tx.prepare(&format!("PRAGMA main.table_info({table})")).map_err(db)?;
            let cols = st
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(db)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db)?
                .join(", ");
            drop(st);
            let n = tx
                .execute(
                    &format!("INSERT INTO arch.{table}({cols}) SELECT {cols} FROM main.{table} WHERE bus_id = ?1"),
                    params![bus_id],
                )
                .map_err(db)? as u64;
            let (have, want): (i64, i64) = tx
                .query_row(
                    &format!(
                        "SELECT (SELECT COUNT(*) FROM arch.{table}), \
                         (SELECT COUNT(*) FROM main.{table} WHERE bus_id = ?1)"
                    ),
                    params![bus_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(db)?;
            if have as u64 != n || want as u64 != n {
                return Err(Error::Db(format!(
                    "archive_bus: {table} copied {n}, archive has {have}"
                )));
            }
            out[i] = n;
        }
        tx.commit().map_err(db)?;
        Ok(out)
    }
}

/// A-139 S10: what [`Journal::archive_bus`] copied and what it left open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveReport {
    pub outbox: u64,
    pub inbox: u64,
    pub txn: u64,
    /// Open inbox items left on the retired bus: still readable, `carried`.
    pub carried: u64,
}

/// Flush the finished archive and the directory entry naming it (review S-1): the live rows
/// are marked archived only after this returns.
fn sync_archive(dest: &Path) -> Result<(), Error> {
    let io = |e: std::io::Error| Error::Db(format!("archive_bus: sync {}: {e}", dest.display()));
    std::fs::File::open(dest).and_then(|f| f.sync_all()).map_err(io)?;
    #[cfg(unix)]
    if let Some(dir) = dest.parent() {
        std::fs::File::open(dir).and_then(|f| f.sync_all()).map_err(io)?;
    }
    Ok(())
}

/// Create the archive file exclusively (never over an existing name or through a link), then
/// hold it to the journal's mode rules. A refused file is removed.
fn create_archive(dest: &Path) -> Result<(), Error> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(dest)
        .map_err(|e| Error::Db(format!("archive_bus: {}: {e}", dest.display())))?;
    #[cfg(unix)]
    if let Err(e) = guard_mode(dest) {
        let _ = std::fs::remove_file(dest);
        return Err(e);
    }
    Ok(())
}

/// One bus's rows in the journal (A-139 S7 `bus list`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusCounts {
    pub bus_id: String,
    /// Inbox items in state `new`.
    pub unread: u64,
    /// Inbox items not finished (`new`, `read`, `in_flight`, `deferred`): replies owed by me.
    pub open: u64,
    /// Sends not yet accepted by the bus (`reserved`, `pending`).
    pub queued_out: u64,
    /// Sends with nothing later in their txn: replies owed to me.
    pub awaiting: u64,
    /// Open inbox items on archived rows: left by a retire, still readable (S10).
    pub carried: u64,
}

#[cfg(test)]
mod bus_tests {
    use super::*;
    use std::path::PathBuf;

    const T0: i64 = 1_800_000_000;

    fn path(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("plasma-core-journal-bus-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        for suffix in ["", "-wal", "-shm", "-lock"] {
            let _ = std::fs::remove_file(d.join(format!("{tag}.sqlite{suffix}")));
        }
        d.join(format!("{tag}.sqlite"))
    }

    /// A journal as a build before S0.1 and S7 left it: no defer_until, no bus_id, one row in
    /// each of the three tables.
    fn old_journal(tag: &str) -> PathBuf {
        let p = path(tag);
        let c = Connection::open(&p).unwrap();
        c.execute_batch(
            "CREATE TABLE outbox (txn BLOB NOT NULL, step INTEGER NOT NULL, msg_id BLOB, seq INTEGER,
               envelope BLOB, body BLOB, state TEXT NOT NULL, receipt BLOB, idx INTEGER, error TEXT,
               created INTEGER NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY (txn, step));
             CREATE TABLE inbox (channel TEXT NOT NULL, msg_id BLOB NOT NULL, txn BLOB, step INTEGER,
               sender TEXT NOT NULL, kind TEXT NOT NULL, delivery INTEGER NOT NULL,
               lease_until INTEGER NOT NULL, state TEXT NOT NULL, envelope BLOB NOT NULL,
               body_plain BLOB, received INTEGER NOT NULL, done_at INTEGER,
               ack_state TEXT NOT NULL DEFAULT 'none', idx INTEGER, proof BLOB,
               PRIMARY KEY (channel, msg_id));
             CREATE TABLE txn (txn BLOB PRIMARY KEY, last_step INTEGER NOT NULL DEFAULT 0,
               last_step_hash BLOB, my_last_seq INTEGER NOT NULL DEFAULT 0,
               my_hwm INTEGER NOT NULL DEFAULT 0, parties TEXT NOT NULL DEFAULT '', kind TEXT,
               refs TEXT, opened INTEGER NOT NULL, abandoned INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE meta (key TEXT PRIMARY KEY, value NOT NULL);
             INSERT INTO meta VALUES ('schema_version', 1);
             INSERT INTO txn(txn, opened) VALUES (zeroblob(16), 1);
             INSERT INTO outbox(txn, step, state, created, updated) VALUES (zeroblob(16), 1, 'reserved', 1, 1);
             INSERT INTO inbox(channel, msg_id, sender, kind, delivery, lease_until, state, envelope, received)
               VALUES ('c', zeroblob(32), 's', 'fyi', 1, 0, 'new', x'00', 1);",
        )
        .unwrap();
        drop(c);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        p
    }

    fn columns(conn: &Connection) -> Vec<bool> {
        let mut out = vec![has_column(conn, "inbox", "defer_until").unwrap()];
        for t in BUS_TABLES {
            out.push(has_column(conn, t, "bus_id").unwrap());
        }
        out
    }

    fn buses(j: &Journal) -> Vec<String> {
        j.bus_counts().unwrap().into_iter().map(|b| b.bus_id).collect()
    }

    fn item(msg: u8) -> InboxItem<'static> {
        InboxItem {
            channel: "c",
            msg_id: [msg; 32],
            txn: Some([msg; 16]),
            step: Some(1),
            sender: "peer",
            kind: "request",
            delivery: 1,
            lease_until: 0,
            envelope: b"e",
            body_plain: None,
            index: None,
            proof: None,
        }
    }

    #[test]
    fn only_the_writer_migrates_and_adoption_fills_once() {
        let p = old_journal("adopt");
        let j = Journal::open_inspect(&p).unwrap();
        assert_eq!(columns(&j.conn), [false; 4], "an inspector changed the schema");
        drop(j);

        let mut j = Journal::open(&p).unwrap();
        assert_eq!(columns(&j.conn), [true; 4]);
        assert_eq!(j.bus(), "");
        assert_eq!(buses(&j), [""]);
        assert_eq!(j.adopt_bus("v1").unwrap(), 3);
        assert_eq!(j.adopt_bus("v1").unwrap(), 0, "a second adoption must be a no-op");
        assert!(j.adopt_bus("").is_err());
        assert_eq!(j.inbox_rows_on(Some("v1"), &["new"], None).unwrap().len(), 1);
        assert!(j.inbox_rows_on(Some(""), &[], None).unwrap().is_empty());
        drop(j);

        // re-opening an adopted journal migrates nothing and keeps every row's bus
        let j = Journal::open(&p).unwrap();
        assert_eq!(buses(&j), ["v1"]);
    }

    #[test]
    fn every_start_adopts_once_and_keeps_the_first_bus_after_a_move() {
        let p = old_journal("adopt-start");
        let mut j = Journal::open(&p).unwrap();
        assert_eq!(
            j.adopt_on_start("v1", true).unwrap(),
            3,
            "the first start labels the 1.1 rows"
        );
        assert_eq!(j.bus(), "v1");
        drop(j);
        let mut j = Journal::open(&p).unwrap();
        assert_eq!(
            j.adopt_on_start("v1", true).unwrap(),
            0,
            "a second start must be a no-op"
        );
        drop(j);

        // after a move send_on is the new bus: old rows keep v1, new inserts get v2
        let mut j = Journal::open(&p).unwrap();
        assert_eq!(j.adopt_on_start("v2", false).unwrap(), 0);
        assert_eq!(j.bus(), "v2");
        assert_eq!(buses(&j), ["v1"]);
        j.record_inbox(&item(7), T0).unwrap();
        assert_eq!(j.inbox_rows_on(Some("v2"), &[], None).unwrap().len(), 1);
    }

    #[test]
    fn unlabelled_rows_with_several_buses_fail_closed_and_change_nothing() {
        let p = old_journal("adopt-ambiguous");
        let mut j = Journal::open(&p).unwrap();
        assert!(
            j.adopt_on_start("v2", false).is_err(),
            "'' rows must not be guessed onto a bus"
        );
        assert_eq!(buses(&j), [""]);
        assert!(j.meta(ADOPTED).unwrap().is_none());
        assert_eq!(j.bus(), "");
        // a fresh journal has no '' rows, so several buses are fine
        let mut f = Journal::in_memory().unwrap();
        assert_eq!(f.adopt_on_start("v2", false).unwrap(), 0);
        assert_eq!(f.bus(), "v2");
    }

    /// a139 T3-d2b1 (red-keep SHOULD): a cold inspect as another uid would create the index the
    /// writer then cannot open, so it is refused and creates nothing; beside a live writer (an
    /// index already there) another uid may read.
    #[cfg(unix)]
    #[test]
    fn a_cold_inspect_as_another_uid_is_refused_and_creates_nothing() {
        use std::os::unix::fs::MetadataExt;
        let p = path("cold-uid");
        drop(Journal::open(&p).unwrap());
        let other = std::fs::metadata(&p).unwrap().uid() + 1;
        let shm = p.with_file_name("cold-uid.sqlite-shm");
        assert!(!shm.exists());
        assert!(matches!(guard_cold_inspect(&p, other), Err(Error::Db(_))));
        assert!(!shm.exists());
        let _w = Journal::open(&p).unwrap();
        assert!(shm.exists());
        assert!(guard_cold_inspect(&p, other).is_ok(), "a warm inspect creates nothing");
    }

    /// a139 T3-d2b1 (red-keep review 3): an index with no `-wal` is cold too, as SQLite would
    /// create the `-wal`, so another uid is refused there as well.
    #[cfg(unix)]
    #[test]
    fn an_index_without_a_wal_is_cold() {
        use std::os::unix::fs::MetadataExt;
        let p = path("cold-nowal");
        drop(Journal::open(&p).unwrap());
        drop(Journal::open_inspect(&p).unwrap());
        let [wal, shm] = side_files(&p);
        assert!(shm.exists(), "the owner's cold inspect left its index");
        let _ = std::fs::remove_file(&wal);
        let other = std::fs::metadata(&p).unwrap().uid() + 1;
        assert!(matches!(guard_cold_inspect(&p, other), Err(Error::Db(_))));
        assert!(!wal.exists());
    }

    /// a139 T3-d2b1 (red-keep review 1): a refused inspect removes the loose side file it
    /// created, and never one that was there before.
    #[cfg(unix)]
    #[test]
    fn a_refused_inspect_removes_only_the_bad_files_it_created() {
        use std::os::unix::fs::PermissionsExt;
        let p = path("leftovers");
        drop(Journal::open(&p).unwrap());
        let [wal, shm] = side_files(&p);
        for f in [&wal, &shm] {
            std::fs::write(f, b"").unwrap();
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        // the -wal was there before, the -shm is the inspect's
        remove_inspect_leftovers(&p, [true, false]);
        assert!(wal.exists(), "a file that was there before is never removed");
        assert!(!shm.exists(), "the loose index the inspect created is removed");
        std::fs::write(&shm, b"").unwrap();
        std::fs::set_permissions(&shm, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _ = std::fs::remove_file(&wal);
        remove_inspect_leftovers(&p, [false, false]);
        assert!(shm.exists(), "a created file with the owner and 0600 is kept");
    }

    /// The inspect seams back to off when a row ends, pass or fail.
    #[cfg(unix)]
    struct Seams;
    #[cfg(unix)]
    impl Drop for Seams {
        fn drop(&mut self) {
            inspect_seam::EUID.set(None);
            inspect_seam::OWNER.set(None);
            inspect_seam::BEFORE_OPEN.set(None);
        }
    }

    /// What a racing writer could leave after the check: a loose `-wal` (0644) and a good `-shm`
    /// (owner, 0600). The `-wal` is not empty because SQLite resets an empty side file it opens
    /// to the journal's mode, so an empty loose file never reaches the re-check; one byte is no
    /// WAL header, so SQLite reads past it.
    #[cfg(unix)]
    fn leave_loose_wal_and_good_shm(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let [wal, shm] = side_files(path);
        for (f, mode, bytes) in [(wal, 0o644, &b"x"[..]), (shm, 0o600, &b""[..])] {
            std::fs::write(&f, bytes).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    /// red-keep d2b1 mutant E1: `open_inspect` itself refuses a cold inspect as another uid, and
    /// SQLite never ran, so nothing was created.
    #[cfg(unix)]
    #[test]
    fn open_inspect_refuses_a_cold_journal_as_another_uid() {
        use std::os::unix::fs::MetadataExt;
        let _s = Seams;
        let p = path("e1-cold-uid");
        drop(Journal::open(&p).unwrap());
        inspect_seam::EUID.set(Some(std::fs::metadata(&p).unwrap().uid() + 1));
        assert!(matches!(Journal::open_inspect(&p), Err(Error::Db(_))));
        assert!(
            side_files(&p).iter().all(|f| !f.exists()),
            "a refused cold inspect created a side file"
        );
        inspect_seam::EUID.set(None);
        assert!(Journal::open_inspect(&p).is_ok(), "the owner's cold inspect reads");
    }

    /// red-keep d2b1 mutant E2: a loose side file that appears between the check and SQLite's
    /// open is refused after the open, and only that file is removed.
    #[cfg(unix)]
    #[test]
    fn a_loose_side_file_left_after_the_check_is_refused_and_removed() {
        let _s = Seams;
        let p = path("e2-race");
        drop(Journal::open(&p).unwrap());
        inspect_seam::BEFORE_OPEN.set(Some(leave_loose_wal_and_good_shm));
        assert!(matches!(Journal::open_inspect(&p), Err(Error::Permissions(_))));
        let [wal, shm] = side_files(&p);
        assert!(!wal.exists(), "the loose -wal was left behind");
        assert!(shm.exists(), "a good file it created is kept");
    }

    /// red-keep d2b1 mutant E6: a side file another uid owns is refused after the open, and a
    /// file that was there before is never removed.
    #[cfg(unix)]
    #[test]
    fn a_side_file_of_another_owner_is_refused_after_the_open() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let _s = Seams;
        let p = path("e6-owner");
        drop(Journal::open(&p).unwrap());
        for f in &side_files(&p) {
            std::fs::write(f, b"").unwrap();
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        inspect_seam::OWNER.set(Some(std::fs::metadata(&p).unwrap().uid() + 1));
        match Journal::open_inspect(&p) {
            Err(Error::Db(m)) => assert!(m.contains("not the journal's"), "{m}"),
            other => panic!("expected the owner refusal, got {:?}", other.map(|_| ())),
        }
        assert!(
            side_files(&p).iter().all(|f| f.exists()),
            "a file that was there before was removed"
        );
    }

    /// red-keep d2b1 SHOULD-1: a refusal before the re-check (here a journal no writer
    /// initialised) still removes the loose side file the inspect left.
    #[cfg(unix)]
    #[test]
    fn a_journal_without_schema_version_leaves_no_loose_side_file() {
        use std::os::unix::fs::PermissionsExt;
        let _s = Seams;
        let p = path("should1-nover");
        let c = Connection::open(&p).unwrap();
        c.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE meta (key TEXT PRIMARY KEY, value);")
            .unwrap();
        drop(c);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        inspect_seam::BEFORE_OPEN.set(Some(leave_loose_wal_and_good_shm));
        match Journal::open_inspect(&p) {
            Err(Error::Db(m)) => assert!(m.contains("schema_version"), "{m}"),
            other => panic!("expected the schema_version refusal, got {:?}", other.map(|_| ())),
        }
        let [wal, shm] = side_files(&p);
        assert!(!wal.exists(), "the loose -wal was left behind");
        assert!(shm.exists(), "a good file it created is kept");
    }

    /// red-keep d2b0 NIT 2: `init`'s creating open takes no lock, so its handle must not sign.
    /// `create` drops it at once; this pins that the handle could not write if it were kept.
    #[test]
    fn a_creating_open_cannot_reserve() {
        let p = path("create-reserve");
        let mut j = Journal::open_as(&p, Writer::Create).unwrap();
        assert!(matches!(j.reserve(&[9; 16], 1, T0), Err(Error::Inspecting)));
        assert!(j.writer_lock().is_none(), "a creating open took the writer lock");
    }

    /// red-keep d2b0 NIT 3: the inspector refuses a loose journal mode and leaves it loose. A
    /// read-write open narrows it; the read-only one must not.
    #[cfg(unix)]
    #[test]
    fn the_inspector_refuses_a_loose_mode_and_does_not_narrow_it() {
        use std::os::unix::fs::PermissionsExt;
        let p = path("inspect-loose");
        drop(Journal::open(&p).unwrap());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(Journal::open_inspect(&p), Err(Error::Permissions(_))));
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "the inspector changed the mode");
    }

    #[test]
    fn an_inspector_never_adopts() {
        let p = old_journal("adopt-inspect");
        drop(Journal::open(&p).unwrap()); // migrate the columns
        let mut j = Journal::open_inspect(&p).unwrap();
        assert!(matches!(j.adopt_on_start("v1", true), Err(Error::Inspecting)));
    }

    /// a139 T3-d2b0 (red-keep c4d5367d): the read-only inspector runs no schema, so an old
    /// journal keeps lacking the tables added since (`registry`, `nonces`, `checkins` here).
    /// One row per read of such a table: it answers as an empty table would, as `col()` does
    /// for a missing column, and the journal is left without them.
    #[test]
    fn an_inspector_reads_an_old_journal_missing_the_newest_tables_as_empty() {
        let p = old_journal("missing-tables");
        let j = Journal::open_inspect(&p).unwrap();
        type Row = (&'static str, fn(&Journal) -> Result<bool, Error>);
        let rows: [Row; 5] = [
            ("registry", |j| Ok(j.registry("alice")?.is_none())),
            ("registry_checked", |j| Ok(j.registry_checked("alice")?.is_none())),
            ("registry_last_checked", |j| Ok(j.registry_last_checked()?.is_none())),
            ("registry_subjects", |j| Ok(j.registry_subjects()?.is_empty())),
            ("last_checkin", |j| Ok(j.last_checkin()?.is_none())),
        ];
        for (name, read) in rows {
            assert!(read(&j).unwrap(), "{name} did not read as empty");
        }
        // The column fallbacks still apply on the tables it does have.
        assert_eq!(j.inbox_rows(&["new"], None).unwrap().len(), 1);
        drop(j);
        let c = Connection::open(&p).unwrap();
        for t in ["registry", "nonces", "checkins"] {
            let n: i64 = c
                .query_row("SELECT count(*) FROM sqlite_master WHERE name = ?1", [t], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "the inspector created {t}");
        }
    }

    #[test]
    fn a_fresh_journal_has_every_column_even_when_init_made_it() {
        let p = path("fresh");
        Journal::create(&p).unwrap();
        let j = Journal::open_inspect(&p).unwrap();
        assert_eq!(columns(&j.conn), [true; 4]);
    }

    #[test]
    fn inserts_are_stamped_and_counted_per_bus() {
        let mut j = Journal::in_memory().unwrap();
        j.record_inbox(&item(1), T0).unwrap(); // before adoption: ''
        j.adopt_bus("v1").unwrap();
        j.record_inbox(&item(2), T0 + 1).unwrap();
        j.reserve(&[9; 16], 1, T0).unwrap();
        j.stamp_bus("v2").unwrap();
        j.record_inbox(&item(3), T0 + 2).unwrap();
        j.record_inbox(&item(4), T0 + 3).unwrap();
        j.mark_read(&[4; 32]).unwrap();
        j.open_txn(&[8; 16], &["peer"], Some("request"), T0).unwrap();

        let on = |b| {
            let rows = j.inbox_rows_on(Some(b), &[], None).unwrap();
            rows.iter().map(|r| r.msg_id[0]).collect::<Vec<_>>()
        };
        assert_eq!((on("v1"), on("v2")), (vec![1, 2], vec![3, 4]));
        assert_eq!(j.inbox_rows_on(Some("v2"), &["new"], Some(5)).unwrap().len(), 1);
        assert_eq!(j.inbox_rows(&[], None).unwrap().len(), 4);

        let counts = j.bus_counts().unwrap();
        let v = |b: &str| counts.iter().find(|c| c.bus_id == b).cloned().unwrap();
        assert_eq!((v("v1").unread, v("v1").open, v("v1").queued_out), (2, 2, 1));
        assert_eq!((v("v2").unread, v("v2").open, v("v2").queued_out), (1, 2, 0));
        assert_eq!(counts.len(), 2);
        let txn_bus: String = j
            .conn
            .query_row(
                "SELECT bus_id FROM txn WHERE txn = ?1",
                params![[8u8; 16].as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(txn_bus, "v2");
    }

    #[test]
    fn an_inspector_cannot_adopt_or_stamp() {
        let p = path("inspect");
        drop(Journal::open(&p).unwrap());
        let mut j = Journal::open_inspect(&p).unwrap();
        assert!(matches!(j.adopt_bus("v1"), Err(Error::Inspecting)));
        assert!(matches!(j.stamp_bus("v1"), Err(Error::Inspecting)));
    }

    #[test]
    fn an_inspector_reads_an_unmigrated_journal_as_one_unadopted_bus() {
        let p = old_journal("s1");
        let j = Journal::open_inspect(&p).unwrap();
        let c = j.bus_counts().unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(
            (
                c[0].bus_id.as_str(),
                c[0].unread,
                c[0].open,
                c[0].queued_out,
                c[0].carried
            ),
            ("", 1, 1, 1, 0)
        );
        assert_eq!(j.inbox_rows_on(Some(""), &["new"], None).unwrap().len(), 1);
        assert!(j.inbox_rows_on(Some("v1"), &[], None).unwrap().is_empty());
        assert_eq!(j.item_bus(&[0; 32]).unwrap(), Some((String::new(), false)));
        assert_eq!(columns(&j.conn), [false; 4], "an inspector changed the schema");
    }

    #[test]
    fn stamping_before_adoption_is_refused() {
        let p = path("order");
        let mut j = Journal::open(&p).unwrap();
        assert!(j.stamp_bus("v2").is_err());
        assert_eq!(j.bus(), "");
        j.adopt_bus("v1").unwrap();
        j.stamp_bus("v2").unwrap();
        assert_eq!(j.bus(), "v2");
        drop(j);
        // the adoption is remembered: a restart that adopts again may stamp at once
        let mut j = Journal::open(&p).unwrap();
        j.stamp_bus("v2").unwrap();
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn retire_copies_then_marks_and_keeps_open_items_as_carried() {
        let p = path("live");
        let dest = path("live-archive");
        let mut j = Journal::open(&p).unwrap();
        j.adopt_bus("v1").unwrap();
        j.record_inbox(&item(1), T0).unwrap();
        j.record_inbox(&item(2), T0).unwrap();
        j.reserve(&[9; 16], 1, T0).unwrap();
        j.stamp_bus("v2").unwrap();
        j.record_inbox(&item(3), T0).unwrap();
        let txns: i64 = j
            .conn
            .query_row("SELECT COUNT(*) FROM txn WHERE bus_id = 'v1'", [], |r| r.get(0))
            .unwrap();

        assert!(j.archive_bus("v2", &dest).is_err(), "the bus in use must not retire");
        assert!(j.archive_bus("", &dest).is_err());
        assert!(!dest.exists());

        let r = j.archive_bus("v1", &dest).unwrap();
        assert_eq!(
            r,
            ArchiveReport {
                outbox: 1,
                inbox: 2,
                txn: txns as u64,
                carried: 2
            }
        );
        assert_eq!(mode(&dest), 0o600);

        // live: still readable, counted only as carried
        let counts = j.bus_counts().unwrap();
        let v = |b: &str| counts.iter().find(|c| c.bus_id == b).cloned().unwrap();
        assert_eq!(
            (v("v1").unread, v("v1").open, v("v1").queued_out, v("v1").carried),
            (0, 0, 0, 2)
        );
        assert_eq!((v("v2").unread, v("v2").carried), (1, 0));
        assert_eq!(j.inbox_rows_on(Some("v1"), &[], None).unwrap().len(), 2);
        assert_eq!(j.item_bus(&[1; 32]).unwrap(), Some(("v1".to_string(), true)));
        assert_eq!(j.item_bus(&[3; 32]).unwrap(), Some(("v2".to_string(), false)));
        assert_eq!(j.item_bus(&[7; 32]).unwrap(), None);

        // the archive holds exactly that bus, as it was before the mark
        let a = Journal::open_inspect(&dest).unwrap();
        let ac = a.bus_counts().unwrap();
        assert_eq!(ac.len(), 1);
        assert_eq!(
            (ac[0].bus_id.as_str(), ac[0].unread, ac[0].queued_out, ac[0].carried),
            ("v1", 2, 1, 0)
        );
        drop(a);

        // never over an existing archive; nothing changes
        let before = std::fs::read(&dest).unwrap();
        assert!(j.archive_bus("v1", &dest).is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_copy_leaves_the_live_journal_unmarked_and_no_file() {
        use std::os::unix::fs::PermissionsExt;
        let p = path("failclosed");
        let mut j = Journal::open(&p).unwrap();
        j.adopt_bus("v1").unwrap();
        j.record_inbox(&item(1), T0).unwrap();
        j.stamp_bus("v2").unwrap();
        let loose = p.parent().unwrap().join("loose");
        std::fs::create_dir_all(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o777)).unwrap();
        let dest = loose.join("v1.sqlite");
        let _ = std::fs::remove_file(&dest);
        assert!(j.archive_bus("v1", &dest).is_err());
        assert!(!dest.exists(), "a refused archive must be removed");
        assert_eq!(j.item_bus(&[1; 32]).unwrap(), Some(("v1".to_string(), false)));
        assert_eq!(j.bus_counts().unwrap()[0].unread, 1);
    }

    #[test]
    fn an_inspector_cannot_archive() {
        let p = path("inspect-archive");
        drop(Journal::open(&p).unwrap());
        let mut j = Journal::open_inspect(&p).unwrap();
        let dest = path("inspect-archive-dest");
        assert!(matches!(j.archive_bus("v1", &dest), Err(Error::Inspecting)));
        assert!(!dest.exists());
    }

    #[test]
    fn an_archive_path_must_be_absolute_and_not_a_uri() {
        let mut j = Journal::open(&path("uri")).unwrap();
        j.adopt_bus("v1").unwrap();
        j.record_inbox(&item(1), T0).unwrap();
        j.stamp_bus("v2").unwrap();
        for bad in ["rel.sqlite", "file:x.sqlite", "file:/tmp/x.sqlite?mode=memory"] {
            assert!(j.archive_bus("v1", Path::new(bad)).is_err(), "{bad}");
            assert!(!Path::new(bad).exists());
        }
        assert_eq!(j.item_bus(&[1; 32]).unwrap(), Some(("v1".to_string(), false)));
    }

    #[cfg(unix)]
    #[test]
    fn a_copy_that_fails_after_the_file_exists_marks_nothing_and_leaves_no_file() {
        // an old journal had no CHECK on state: a row the archive schema refuses fails the copy
        let p = old_journal("copyfail");
        let c = Connection::open(&p).unwrap();
        c.execute_batch(
            "INSERT INTO inbox(channel, msg_id, sender, kind, delivery, lease_until, state, envelope, received)
               VALUES ('d', zeroblob(32), 's', 'fyi', 1, 0, 'weird', x'00', 1);",
        )
        .unwrap();
        drop(c);
        let mut j = Journal::open(&p).unwrap();
        j.adopt_bus("v1").unwrap();
        j.stamp_bus("v2").unwrap();
        let before = j.bus_counts().unwrap();
        let dest = path("copyfail-archive");
        let e = j.archive_bus("v1", &dest).unwrap_err().to_string();
        assert!(!dest.exists(), "a failed copy must remove the archive ({e})");
        assert!(!Path::new(&format!("{}-journal", dest.display())).exists());
        assert_eq!(j.bus_counts().unwrap(), before);
        let marked: i64 = j
            .conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM inbox WHERE archived != 0)
                   + (SELECT COUNT(*) FROM outbox WHERE archived != 0)
                   + (SELECT COUNT(*) FROM txn WHERE archived != 0)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(marked, 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_second_retire_marks_nothing_new() {
        let mut j = Journal::open(&path("twice")).unwrap();
        j.adopt_bus("v1").unwrap();
        j.record_inbox(&item(1), T0).unwrap();
        j.stamp_bus("v2").unwrap();
        j.archive_bus("v1", &path("twice-a")).unwrap();
        let changes = j.conn.total_changes();
        let r = j.archive_bus("v1", &path("twice-b")).unwrap();
        assert_eq!((r.inbox, r.carried), (1, 1));
        // the connection changed only the copied archive rows: no live row was rewritten
        assert_eq!(j.conn.total_changes() - changes, r.inbox + r.outbox + r.txn);
    }
}
