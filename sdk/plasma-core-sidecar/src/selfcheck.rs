// SPDX-License-Identifier: AGPL-3.0-only

//! `selfcheck`: what step 2 of a self-update runs in a child, from the held bytes of the new
//! binary, before anything changes (a139 §S14 step 2, red-keep M1 option a).
//!
//! It changes nothing on the host. The config is resolved without the schema-2 migration, and
//! the journal is opened by the read-only inspector beside the live writer
//! ([`Settings::open_inspector`], T3-d2b0: no create, no mode change, no checkpoint), so a
//! selfcheck that passes or fails leaves the old process exactly as it was.
//!
//! The checks, in order:
//!
//! 1. the real config parses;
//! 2. the journal opens read-only;
//! 3. with `--mcp-resume`, this binary can serve the MCP session step 6 would hand over
//!    ([`McpResume::check`]; `{"session": null}` passes whatever the revision, red-keep
//!    SHOULD-1);
//! 4. `whoami` ([`Signer::preflight_whoami`], S14 as acked): one signed `registry_get` of my own
//!    subject, read and verified through my pins without persisting it, then the client's own
//!    stops (a halt kept in the journal, an admin revoke or suspend on my subject) and a fresh
//!    nonce signed by my key and verified against the chain's current signing key. A bus that
//!    does not answer fails it: the check is the bus's view, so it fails closed.
//!
//! The selfcheck's one bus request is that read. It sends no message and writes nothing.
//!
//! On a pass it prints one line on stdout, which step 2 parses:
//! `selfcheck ok version=<V> mcp=<rev>`.

use crate::admin::Fail;
use crate::selfupdate::McpResume;
use crate::settings::{self, Argv, Flags, Settings};
use std::ffi::OsStr;
#[cfg(doc)]
use plasma_core_client::signer::Signer;

/// The value flag that carries step 6's [`crate::selfupdate::ENV_MCP_RESUME`] to the child. It is
/// a flag, not the variable: the preflight child runs with every handover variable scrubbed.
pub const MCP_RESUME_FLAG: &str = "mcp-resume";

/// The first word of the line a passing selfcheck prints.
pub const OK_PREFIX: &str = "selfcheck ok ";

/// Run the checks. `Fail::Refused` is a failed check (exit 1); step 2 reports its last line as
/// `UPDATE REFUSED: selfcheck <reason>`.
pub fn selfcheck(a: &Argv) -> Result<(), Fail> {
    let home = settings::home_of(a).map_err(Fail::Usage)?;
    let flags = Flags::of(a).map_err(Fail::Usage)?;
    let set = Settings::resolve_with(home, &flags, false).map_err(|e| Fail::Refused(format!("config: {e}")))?;
    let mut signer = set
        .open_inspector()
        .map_err(|e| Fail::Refused(format!("journal: {e}")))?;
    if let Some(v) = a.flag(MCP_RESUME_FLAG) {
        McpResume::check(OsStr::new(v), crate::mcp::PROTOCOL_VERSION).map_err(|e| Fail::Refused(e.to_string()))?;
    }
    signer
        .preflight_whoami()
        .map_err(|e| Fail::Refused(format!("whoami: {e}")))?;
    println!(
        "{OK_PREFIX}version={} mcp={}",
        env!("CARGO_PKG_VERSION"),
        crate::mcp::PROTOCOL_VERSION
    );
    Ok(())
}
