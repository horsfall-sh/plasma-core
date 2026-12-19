//! a139 S15: the proof of an update is one readback. [`Readback`] is what `bus_whoami` returns,
//! what `version` prints and what a pod sends to the lead and sauron after a swap.
//!
//! `previous_version` and `bak` come from the handover env (the `.bak` path), which step 7 scrubs: call [`init`] first
//! thing in `main`, before anything reads or clears the environment.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::selfupdate::{ENV_UPGRADE_FROM, check_version, hash_fd};

/// The commit the binary was built from, or "unknown".
pub const SOURCE_SHA: &str = env!("PLASMA_CORE_SOURCE_SHA");

struct Boot {
    started_unix: u64,
    /// `(version, path)` of the `.bak` this process replaced.
    previous: Option<(String, PathBuf)>,
}

/// Reads `PLASMA_CORE_UPGRADE_FROM`, which step 6 sets to the absolute `.bak` path, as
/// `<dir>/<name>.<version>.bak`. Anything else (relative, wrong shape, a version that could not
/// name a `.bak`) is not reported: the env is input.
pub fn parse_previous(value: &str) -> Option<(String, PathBuf)> {
    let p = PathBuf::from(value);
    if !p.is_absolute() {
        return None;
    }
    let file = p.file_name()?.to_str()?;
    let stem = file.strip_suffix(".bak")?;
    // The version is the part after the binary's name; the name has no dot-separated version
    // in it, so split at the first dot that leaves a valid version.
    let (name, ver) = stem.split_once('.')?;
    if name.is_empty() || check_version(ver).is_err() {
        return None;
    }
    Some((ver.to_string(), p))
}

static BOOT: OnceLock<Boot> = OnceLock::new();
static EXE_SHA: OnceLock<Result<String, String>> = OnceLock::new();

/// Records the exec time and the version this process replaced. Idempotent.
pub fn init() {
    BOOT.get_or_init(|| Boot {
        started_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        previous: std::env::var(ENV_UPGRADE_FROM).ok().and_then(|v| parse_previous(&v)),
    });
}

/// sha256 of `/proc/self/exe`, hashed once per process.
fn exe_sha256() -> Result<String, String> {
    EXE_SHA
        .get_or_init(|| {
            std::fs::File::open("/proc/self/exe")
                .and_then(|f| hash_fd(&f))
                .map(hex::encode)
                .map_err(|e| format!("hash /proc/self/exe: {e}"))
        })
        .clone()
}

/// The readback as JSON. The bus list (S7) is added by the caller that owns the roster.
pub fn json() -> Value {
    init();
    let b = BOOT.get().expect("init ran");
    let (sha, sha_err) = match exe_sha256() {
        Ok(s) => (Some(s), None),
        Err(e) => (None, Some(e)),
    };
    let mut v = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "source_sha": SOURCE_SHA,
        "exe_sha256": sha,
        "pid": std::process::id(),
        "started_unix": b.started_unix,
        "previous_version": b.previous.as_ref().map(|(v, _)| v),
        "bak": b.previous.as_ref().filter(|(_, p)| p.exists()).map(|(_, p)| p.display().to_string()),
    });
    if let Some(e) = sha_err {
        v["exe_sha256_error"] = json!(e);
    }
    v
}

/// One line for the bus message and the journal: `verdict` is "UPDATED", "UPDATE REFUSED: why",
/// "update deferred: why" or "ROLLED BACK: why".
pub fn message(verdict: &str) -> String {
    format!("{verdict}\n{}", json())
}
