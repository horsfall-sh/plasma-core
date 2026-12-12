//! The signed quiesce calls of `tools/bus-upgrade` (docs/a167-quiesce-wire.md).
//!
//!   plasma-core-quiesce quiesce   --slot blue|green --session HEX32 --until UNIX
//!   plasma-core-quiesce unquiesce --slot blue|green --session HEX32
//!   plasma-core-quiesce advance   --slot blue|green --epoch N
//!
//! `advance` hands the store fence to `--slot`. Send it to the ACTIVE slot, with the epoch
//! that slot's `info` reports. Its ok line also carries `"epoch"`, the new one. An error
//! leaves the outcome unknown: read `info` before anything else.
//!
//! The switch identity comes from PLASMA_CORE_SWITCH_URL, PLASMA_CORE_SWITCH_BUS_ID,
//! PLASMA_CORE_SWITCH_NAME and PLASMA_CORE_SWITCH_KEYS (a key directory). Prints one JSON
//! line `{ok,until,drain_ms,error}`; a refusal is `ok:false` with exit 0.

use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ciborium::value::Value;
use plasma_core_client::bus::{self, HttpLink};
use plasma_core_client::keys::Keys;
use plasma_core_proto::request::Args;

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].as_str())
        .ok_or_else(|| format!("{name} is required"))
}

/// `(until, drain_ms, epoch)`: the first two are 0 unless quiescing, `epoch` only for advance.
fn run(args: &[String]) -> Result<(u64, u64, Option<u64>), String> {
    let op = args.first().map(String::as_str).unwrap_or("");
    let slot = flag(args, "--slot")?.to_string();
    let session = || -> Result<[u8; 16], String> {
        let mut session = [0u8; 16];
        hex::decode_to_slice(flag(args, "--session")?, &mut session).map_err(|e| format!("--session: {e}"))?;
        Ok(session)
    };
    let call = match op {
        "quiesce" => Args::Quiesce {
            slot,
            session: session()?,
            until: flag(args, "--until")?.parse().map_err(|e| format!("--until: {e}"))?,
        },
        "unquiesce" => Args::Unquiesce {
            slot,
            session: session()?,
        },
        "advance" => Args::Advance {
            slot,
            epoch: flag(args, "--epoch")?.parse().map_err(|e| format!("--epoch: {e}"))?,
        },
        _ => return Err("usage: plasma-core-quiesce quiesce|unquiesce|advance".into()),
    };
    let keys = Keys::load(Path::new(&env("PLASMA_CORE_SWITCH_KEYS")?)).map_err(|e| e.to_string())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let signed = bus::sign_request(
        &keys.identity(&env("PLASMA_CORE_SWITCH_NAME")?),
        &env("PLASMA_CORE_SWITCH_BUS_ID")?,
        call,
        i64::try_from(now).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let mut link = HttpLink::new(&env("PLASMA_CORE_SWITCH_URL")?);
    let result = bus::request(&mut link, op, &signed).map_err(|e| e.to_string())?;
    let Value::Map(m) = result else {
        return Err("result is not a map".into());
    };
    if op == "unquiesce" {
        return Ok((0, 0, None));
    }
    if op == "advance" {
        let epoch = bus::uint(&m, 1, "epoch").map_err(|e| e.to_string())?;
        return Ok((0, 0, Some(epoch)));
    }
    Ok((
        bus::uint(&m, 1, "until").map_err(|e| e.to_string())?,
        bus::uint(&m, 4, "drain_ms").map_err(|e| e.to_string())?,
        None,
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok((until, drain_ms, epoch)) => {
            let epoch = epoch.map(|e| format!(r#","epoch":{e}"#)).unwrap_or_default();
            println!(r#"{{"ok":true,"until":{until},"drain_ms":{drain_ms},"error":""{epoch}}}"#)
        }
        Err(error) => {
            // The text may hold bus-supplied bytes: keep only what needs no JSON escape.
            let safe: String = error
                .chars()
                .filter(|c| (c.is_ascii_graphic() || *c == ' ') && !matches!(c, '"' | '\\'))
                .take(200)
                .collect();
            println!(r#"{{"ok":false,"until":0,"drain_ms":0,"error":"{safe}"}}"#);
        }
    }
    ExitCode::SUCCESS
}
