// SPDX-License-Identifier: AGPL-3.0-only

//! The `self-update` driver: a139 §S14 steps 1 to 6 in one place (T3 S-a a1).
//!
//! [`crate::selfupdate`] has the mechanics (hold and hash, the selfcheck child, the `.bak`, the
//! atomic install, the exec, step 7's checks, the rollback) and [`crate::quiesce`] has the gate
//! (5.1 to 5.3). Nothing called them in order until this module. [`drive`] is that order:
//!
//! 1. hold the new binary and hash the fd against the pinned sha256;
//! 2. run `selfcheck` from the held bytes as a child (10 s cap), and require that it reports
//!    the version the request named;
//! 3. refuse a downgrade (or a re-install of the running version) unless the request says it is
//!    a rollback; then hard-link the `.bak` and keep the last two;
//! 4. quiesce (5.1 MCP quiet, 5.2 drain, 5.3 journal idle);
//! 5. only once quiet, install atomically over the name, so a deferred update leaves the name
//!    as it was (excluded-agent-2 PC-1; this swaps the spec's steps 4 and 5);
//! 6. seal the stdin carry in a memfd, build the handover and exec the verified bytes with the
//!    **original** argv.
//!
//! [`drive`] never returns success: a successful exec replaces the process. It returns the
//! reason the update did not go ahead, and when it does the process is serving as before (the
//! gate is resumed). The `.bak` from step 3 stays; it is a hard link and
//! [`crate::selfupdate::keep_bak`] treats an existing one of the running inode as done. A
//! failure after the install puts the running binary back under the name.
//!
//! The exec is a parameter so a test can stop at step 6 without replacing the test process;
//! the sidecar passes [`HeldBinary::exec`].

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::time::Duration;

#[cfg(target_os = "linux")]
use rustix::fs::{MemfdFlags, SealFlags};

use crate::quiesce::{Deferred, Gate, Plan};
use crate::selfcheck::{MCP_RESUME_FLAG, OK_PREFIX};
use crate::selfupdate::{
    self, CARRY_MAX, ENV_MCP_RESUME, ENV_UPGRADE_FROM, ExecPlan, FileId, HeldBinary, McpResume, UpdateError,
    compare_versions, handover_env, install, keep_bak_sparing, restore_name,
};

/// Step 2's cap.
pub const SELFCHECK_CAP: Duration = Duration::from_secs(10);

/// The one answer of every update path off Linux. The swap needs a sealed memfd and `/proc`, so
/// there is no update there and no weaker substitute: the operator installs the file.
#[cfg(not(target_os = "linux"))]
pub const NOT_ON_THIS_OS: &str = "not available on macOS, install the file by hand";

/// What the operator or an order asked for.
#[derive(Debug, Clone)]
pub struct Request {
    /// The new binary, in the same directory as the running one (the rename must be atomic).
    pub new: PathBuf,
    /// The sha256 the bytes must have.
    pub sha256: [u8; 32],
    /// The version the new binary must report from `selfcheck`.
    pub version: String,
    /// Allows a version at or below the running one. A downgrade without it is refused.
    pub rollback: bool,
}

/// What the driver needs to know about the running process.
pub struct Host<'a> {
    /// The running binary's name (what [`ExecPlan::current`]'s `argv[0]` execs through).
    pub exe: PathBuf,
    pub running_version: String,
    pub running: FileId,
    /// The listening socket, the journal writer's lock and the MCP session to hand over.
    pub listen: BorrowedFd<'a>,
    pub lock: BorrowedFd<'a>,
    pub mcp: Option<McpResume>,
    /// The home this process serves. The selfcheck child gets it as `--home`, so it checks the
    /// same config, journal and bus identity and never the ambient default.
    pub home: PathBuf,
    /// The original argv and environment, as [`ExecPlan::current`] gives them.
    pub plan: ExecPlan<'static>,
}

/// Why the update did not go ahead. The process is serving as before.
#[derive(Debug)]
pub enum Refused {
    /// Steps 1 to 4 or 6 failed.
    Update(UpdateError),
    /// Step 5: busy. The caller may try again at the next quiet moment.
    Deferred(Deferred),
    /// The new version is not above the running one and the request is not a rollback.
    Downgrade { running: String, new: String },
    /// The request names the running version, rollback or not. The CLI confirms a handover by
    /// the version `bus_whoami` reports, so a same-version swap could not be told from no swap.
    SameVersion { running: String },
    /// `selfcheck` reported a different version from the one the request named.
    VersionMismatch { asked: String, got: String },
    /// The carry does not fit, or the memfd could not be made.
    Carry(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Update(e) => write!(f, "UPDATE REFUSED: {e}"),
            Refused::Deferred(d) => write!(f, "{d}"),
            Refused::Downgrade { running, new } => write!(
                f,
                "UPDATE REFUSED: {new} is not above the running {running}; a rollback must say so"
            ),
            Refused::SameVersion { running } => write!(
                f,
                "UPDATE REFUSED: the request names the running version {running}; a handover is confirmed by a changed version"
            ),
            Refused::VersionMismatch { asked, got } => write!(
                f,
                "UPDATE REFUSED: the request names version {asked} but the binary reports {got}"
            ),
            Refused::Carry(why) => write!(f, "UPDATE REFUSED: stdin carry: {why}"),
        }
    }
}

impl std::error::Error for Refused {}

impl From<UpdateError> for Refused {
    fn from(e: UpdateError) -> Self {
        Refused::Update(e)
    }
}

/// A sealed memfd holding `bytes`, as step 6 hands over the stdin carry: sealed against write,
/// grow and shrink, so what the successor replays is what this process read.
#[cfg(target_os = "linux")]
pub fn seal_carry(bytes: &[u8]) -> Result<OwnedFd, Refused> {
    if bytes.len() > CARRY_MAX {
        return Err(Refused::Carry(format!("{} bytes is over {CARRY_MAX}", bytes.len())));
    }
    let bad = |what: &str, e: io::Error| Refused::Carry(format!("{what}: {e}"));
    let fd = rustix::fs::memfd_create("plasma-core-carry", MemfdFlags::ALLOW_SEALING | MemfdFlags::CLOEXEC)
        .map_err(|e| bad("memfd_create", e.into()))?;
    let f = std::fs::File::from(fd);
    (&f).write_all(bytes).map_err(|e| bad("write", e))?;
    rustix::fs::fcntl_add_seals(&f, SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK)
        .map_err(|e| bad("seal", e.into()))?;
    Ok(f.into())
}

#[cfg(not(target_os = "linux"))]
pub fn seal_carry(_bytes: &[u8]) -> Result<OwnedFd, Refused> {
    Err(Refused::Carry(NOT_ON_THIS_OS.into()))
}

/// The version a passing `selfcheck` printed (`selfcheck ok version=<V> mcp=<rev>`).
pub fn parse_selfcheck_version(out: &str) -> Option<&str> {
    out.lines()
        .rev()
        .find_map(|l| l.strip_prefix(OK_PREFIX))?
        .split_whitespace()
        .find_map(|w| w.strip_prefix("version="))
}

/// Steps 1 to 3: nothing in the running process or under its name changes; the `.bak` does.
/// Split from [`drive`] so each half is testable on its own.
#[cfg(target_os = "linux")]
pub fn prepare(req: &Request, host: &Host<'_>) -> Result<(HeldBinary, std::path::PathBuf), Refused> {
    // 1. Hold and hash.
    let held = HeldBinary::open_verified(&req.new, &req.sha256)?;
    // 2. Selfcheck from the held bytes. The argv0 must end in `-sidecar`; the running one does.
    let argv0 = host
        .plan
        .argv
        .first()
        .cloned()
        .ok_or_else(|| UpdateError::BadPlan("argv is empty".into()))?;
    let resume = McpResume::encode_opt(host.mcp.as_ref());
    let flag = OsString::from(format!("--{MCP_RESUME_FLAG}"));
    let out = held.preflight(
        &argv0,
        &[
            OsStr::new("selfcheck"),
            OsStr::new("--home"),
            host.home.as_os_str(),
            flag.as_os_str(),
            OsStr::new(&resume),
        ],
        SELFCHECK_CAP,
    )?;
    let got = parse_selfcheck_version(&out)
        .ok_or_else(|| UpdateError::Selfcheck(format!("printed no version line: {out:?}")))?;
    if got != req.version {
        return Err(Refused::VersionMismatch {
            asked: req.version.clone(),
            got: got.to_string(),
        });
    }
    // 3. Never the running version (a rollback included), then no downgrade without a rollback.
    if compare_versions(&req.version, &host.running_version) == std::cmp::Ordering::Equal {
        return Err(Refused::SameVersion {
            running: host.running_version.clone(),
        });
    }
    if !req.rollback && compare_versions(&req.version, &host.running_version) != std::cmp::Ordering::Greater {
        return Err(Refused::Downgrade {
            running: host.running_version.clone(),
            new: req.version.clone(),
        });
    }
    let bak = keep_bak_sparing(&host.exe, &host.running_version, host.running, Some(&req.new))?.bak;
    Ok((held, bak))
}

/// Steps 1 to 6. Returns only when the update did not go ahead (a successful exec does not
/// return); in that case the gate is open again. `journal_idle` is step 5.3's check;
/// `exec` is [`HeldBinary::exec`] in the sidecar.
#[cfg(target_os = "linux")]
pub fn drive(
    req: &Request,
    host: &Host<'_>,
    gate: &Gate,
    plan: &Plan,
    journal_idle: impl FnOnce() -> bool,
    exec: impl FnOnce(&HeldBinary, &ExecPlan<'_>) -> UpdateError,
) -> Refused {
    // One update at a time: a second caller is deferred before it touches the `.bak`, the
    // install or the gate. Held until this function returns (or the exec replaces the process).
    let flight = match gate.enter() {
        Ok(f) => f,
        Err(d) => return Refused::Deferred(d),
    };
    let (held, bak) = match prepare(req, host) {
        Ok(h) => h,
        Err(r) => return r,
    };
    // 4. Quiet.
    let quiet = match gate.quiesce_in(&flight, plan, journal_idle) {
        Ok(q) => q,
        Err(d) => return Refused::Deferred(d),
    };
    // A panic between here and the exec drops the flight, which frees the slot but leaves the
    // lanes stopped. This guard reopens them on any unwind; reopening twice is harmless.
    let reopen = ReopenOnDrop(gate);
    // 5 and 6. Install, carry, handover, exec. Anything that fails from here restores the name
    // and reopens the gate.
    let go = || -> Result<UpdateError, Refused> {
        // The `.bak` is hashed here, before anything changes, so step 8 can pin it (H1).
        let bak_sha = HeldBinary::open(&bak)?.sha256();
        install(&held, &req.new, &host.exe)?;
        // A rollback installed from a `.bak` keeps that `.bak`. The rename comes first so the
        // successor's `current_exe` is the name, not the `.bak`.
        if req.new.extension().is_some_and(|e| e == "bak")
            && let Err(e) = std::fs::hard_link(&host.exe, &req.new)
        {
            eprintln!("plasma-core-sidecar: could not keep {}: {e}", req.new.display());
        }
        let carry = if quiet.carry.is_empty() {
            None
        } else {
            Some(seal_carry(&quiet.carry)?)
        };
        let mut env = host.plan.env.clone();
        selfupdate::scrub_handover_env(&mut env);
        env.extend(
            handover_env(host.listen, host.lock, carry.as_ref().map(|c| c.as_fd()))
                .map_err(|e| Refused::Carry(format!("handover: {e}")))?,
        );
        env.push((
            OsString::from(ENV_MCP_RESUME),
            OsString::from(McpResume::encode_opt(host.mcp.as_ref())),
        ));
        // Step 7 reads this as the absolute `.bak` path to roll back to (Inherited::check), not a version.
        env.push((OsString::from(ENV_UPGRADE_FROM), bak.clone().into_os_string()));
        env.push((
            OsString::from(selfupdate::ENV_UPGRADE_SHA256),
            OsString::from(selfupdate::sha256_hex(&bak_sha)),
        ));
        let mut inherit = vec![host.listen, host.lock];
        if let Some(c) = &carry {
            inherit.push(c.as_fd());
        }
        let plan = ExecPlan {
            argv: host.plan.argv.clone(),
            env,
            inherit,
        };
        Ok(exec(&held, &plan))
    };
    let out = go();
    // `go` only comes back when this process carries on, so the name must be what is running.
    // A plain `.new` was renamed over the name, so a retry would find nothing: keep the new
    // bytes under their old name too, if the name still holds them.
    if req.new.extension().is_none_or(|e| e != "bak")
        && !req.new.exists()
        && selfupdate::FileId::of_path(&host.exe).ok() == Some(held.id())
        && let Err(e) = std::fs::hard_link(&host.exe, &req.new)
    {
        eprintln!("plasma-core-sidecar: could not re-link {}: {e}", req.new.display());
    }
    if let Err(e) = HeldBinary::open(&bak).and_then(|kept| restore_name(&kept, &bak, &host.exe)) {
        eprintln!("plasma-core-sidecar: could not restore {}: {e}", host.exe.display());
    }
    // Lanes first, then the slot: the slot is released once, by dropping the flight.
    drop(reopen);
    drop(flight);
    match out {
        Ok(e) => Refused::Update(e),
        Err(r) => r,
    }
}

/// Reopens the lanes when dropped, so an unwind after a quiesce cannot leave them stopped.
struct ReopenOnDrop<'a>(&'a Gate);

impl Drop for ReopenOnDrop<'_> {
    fn drop(&mut self) {
        self.0.reopen_lanes();
    }
}

/// The socket method that asks a running sidecar to update itself.
pub const METHOD: &str = "sidecar.update";

/// Parse `sidecar.update`'s params: `{"file": PATH, "sha256": HEX64, "version": V, "rollback"?: bool}`.
///
/// `file` must sit in the running binary's directory (the install is a rename, so it must be the
/// same filesystem; and the name it replaces is not the caller's to choose). The sha256 is the
/// caller's pin: this does not make the socket a trust boundary, which is the socket's own mode
/// (0600 in a 0700 directory), the same as every other call on it.
pub fn request_from_params(params: &serde_json::Value, exe: &std::path::Path) -> Result<Request, String> {
    let s = |k: &str| {
        params
            .get(k)
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("{k} is required and must be a string"))
    };
    let file = PathBuf::from(s("file")?);
    let version = s("version")?.to_string();
    if version.is_empty() || version.len() > 64 {
        return Err("version must be 1 to 64 characters".into());
    }
    let hex = s("sha256")?;
    let mut sha256 = [0u8; 32];
    if hex.len() != 64 || hex::decode_to_slice(hex, &mut sha256).is_err() {
        return Err("sha256 must be 64 hex characters".into());
    }
    let dir = exe.parent().ok_or("the running binary has no directory")?;
    if file.parent() != Some(dir) {
        return Err(format!("file must be in {}", dir.display()));
    }
    if file == exe {
        return Err("file is the running binary's own name".into());
    }
    let rollback = match params.get("rollback") {
        None => false,
        Some(v) => v.as_bool().ok_or("rollback must be a boolean")?,
    };
    Ok(Request {
        new: file,
        sha256,
        version,
        rollback,
    })
}

/// What the CLI saw.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The connection closed without an answer: the process exec'd, which drops its connections.
    HandedOver,
    /// The sidecar answered with this refusal.
    Refused(String),
}

/// Send one `sidecar.update` request and read the answer. A deferral ("update deferred: ...") is
/// retried up to `attempts` times, `wait` apart, because busy is the normal answer for a
/// sidecar in the middle of a call and the next quiet moment is soon. Any other refusal is final.
pub fn client(
    socket: &std::path::Path,
    params: &serde_json::Value,
    attempts: u32,
    wait: Duration,
) -> Result<Outcome, String> {
    use std::io::{BufRead, BufReader};
    let mut last = String::new();
    for n in 0..attempts.max(1) {
        if n > 0 {
            std::thread::sleep(wait);
        }
        let stream = std::os::unix::net::UnixStream::connect(socket)
            .map_err(|e| format!("connect {}: {e}", socket.display()))?;
        let req = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": METHOD, "params": params});
        (&stream)
            .write_all(format!("{req}\n").as_bytes())
            .map_err(|e| format!("send: {e}"))?;
        let mut line = String::new();
        let got = BufReader::new(&stream).read_line(&mut line);
        match got {
            // A closed connection is what an exec looks like, but also what a sidecar that
            // dropped this connection (the connection cap) or died looks like. Only the new
            // version answering `bus_whoami` is a handover.
            Ok(0) | Err(_) => return confirm_handover(socket, params, wait),
            Ok(_) => {}
        }
        let v: serde_json::Value = serde_json::from_str(&line).map_err(|e| format!("answer is not JSON: {e}"))?;
        let msg = v
            .pointer("/error/message")
            .and_then(|m| m.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("unexpected answer: {}", line.trim()));
        if msg.starts_with("update deferred") {
            last = msg;
            continue;
        }
        return Ok(Outcome::Refused(msg));
    }
    Ok(Outcome::Refused(last))
}

/// How many times [`confirm_handover`] asks, and the longest gap between asks.
const CONFIRM_TRIES: u32 = 50;
const CONFIRM_GAP: Duration = Duration::from_millis(200);

/// After the update connection closed without an answer: ask the socket `bus_whoami` until the
/// version it reports is the one asked for. `HandedOver` only on that positive signal; anything
/// else is an error the operator sees, never a silent success.
fn confirm_handover(socket: &std::path::Path, params: &serde_json::Value, wait: Duration) -> Result<Outcome, String> {
    use std::io::{BufRead, BufReader};
    let want = params
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or("the connection closed without an answer, and no version was given to confirm the handover")?;
    let gap = wait.min(CONFIRM_GAP);
    let mut seen = String::from("no answer");
    for n in 0..CONFIRM_TRIES {
        if n > 0 {
            std::thread::sleep(gap);
        }
        let Ok(stream) = std::os::unix::net::UnixStream::connect(socket) else {
            seen = "socket not accepting".into();
            continue;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let ask = serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "bus_whoami", "arguments": {}}
        });
        if (&stream).write_all(format!("{ask}\n").as_bytes()).is_err() {
            continue;
        }
        let mut line = String::new();
        if BufReader::new(&stream).read_line(&mut line).unwrap_or(0) == 0 {
            seen = "connection closed".into();
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        match v.pointer("/result/structuredContent/version").and_then(|x| x.as_str()) {
            Some(got) if got == want => return Ok(Outcome::HandedOver),
            Some(got) => seen = format!("running version is {got}"),
            None => seen = "no version in the answer".into(),
        }
    }
    Err(format!(
        "the connection closed without an answer and the handover to {want} was not confirmed ({seen})"
    ))
}
