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
//! 4. install atomically over the name;
//! 5. quiesce (5.1 MCP quiet, 5.2 drain, 5.3 journal idle);
//! 6. seal the stdin carry in a memfd, build the handover and exec the verified bytes with the
//!    **original** argv.
//!
//! [`drive`] never returns success: a successful exec replaces the process. It returns the
//! reason the update did not go ahead, and when it does the process is serving as before (the
//! gate is resumed). A step 3 or 4 that already ran is not undone: the `.bak` is a hard link
//! and the install leaves a verified file under the name, so a retry re-runs from step 1 and
//! [`crate::selfupdate::keep_bak`] treats an existing `.bak` of the running inode as done.
//!
//! The exec is a parameter so a test can stop at step 6 without replacing the test process;
//! the sidecar passes [`HeldBinary::exec`].

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::time::Duration;

use rustix::fs::{MemfdFlags, SealFlags};

use crate::quiesce::{Deferred, Gate, Plan};
use crate::selfcheck::{MCP_RESUME_FLAG, OK_PREFIX};
use crate::selfupdate::{
    self, compare_versions, handover_env, install, keep_bak, ExecPlan, FileId, HeldBinary, McpResume, UpdateError,
    CARRY_MAX, ENV_MCP_RESUME, ENV_UPGRADE_FROM,
};

/// Step 2's cap.
pub const SELFCHECK_CAP: Duration = Duration::from_secs(10);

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

/// The version a passing `selfcheck` printed (`selfcheck ok version=<V> mcp=<rev>`).
pub fn parse_selfcheck_version(out: &str) -> Option<&str> {
    out.lines()
        .rev()
        .find_map(|l| l.strip_prefix(OK_PREFIX))?
        .split_whitespace()
        .find_map(|w| w.strip_prefix("version="))
}

/// Steps 1 to 4: nothing in the running process changes, but the `.bak` and the name do.
/// Split from [`drive`] so each half is testable on its own.
pub fn prepare(req: &Request, host: &Host<'_>) -> Result<HeldBinary, Refused> {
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
        &[OsStr::new("selfcheck"), flag.as_os_str(), OsStr::new(&resume)],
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
    // 3. No downgrade without a rollback; then the `.bak`.
    if !req.rollback && compare_versions(&req.version, &host.running_version) != std::cmp::Ordering::Greater {
        return Err(Refused::Downgrade {
            running: host.running_version.clone(),
            new: req.version.clone(),
        });
    }
    keep_bak(&host.exe, &host.running_version, host.running)?;
    // 4. Install.
    install(&held, &req.new, &host.exe)?;
    Ok(held)
}

/// Steps 1 to 6. Returns only when the update did not go ahead (a successful exec does not
/// return); in that case the gate is open again. `journal_idle` is step 5.3's check;
/// `exec` is [`HeldBinary::exec`] in the sidecar.
pub fn drive(
    req: &Request,
    host: &Host<'_>,
    gate: &Gate,
    plan: &Plan,
    journal_idle: impl FnOnce() -> bool,
    exec: impl FnOnce(&HeldBinary, &ExecPlan<'_>) -> UpdateError,
) -> Refused {
    let held = match prepare(req, host) {
        Ok(h) => h,
        Err(r) => return r,
    };
    // 5. Quiet.
    let quiet = match gate.quiesce(plan, journal_idle) {
        Ok(q) => q,
        Err(d) => return Refused::Deferred(d),
    };
    // 6. Carry, handover, exec. Anything that fails from here reopens the gate.
    let go = || -> Result<UpdateError, Refused> {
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
        env.push((OsString::from(ENV_UPGRADE_FROM), OsString::from(&host.running_version)));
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
    gate.resume();
    match out {
        Ok(e) => Refused::Update(e),
        Err(r) => r,
    }
}
