// SPDX-License-Identifier: AGPL-3.0-only

//! `plasma-core-store-server`: serve one encrypted database to one bus.
//!
//! Configuration is environment only, because every value that matters is a path to a mounted
//! Secret or a name, and a flag in a manifest is a value in a manifest. Nothing here has a
//! default that weakens it: no key, no identities, no database name, no server.
//!
//!     PLASMA_CORE_STORE_DB=/data/bus.db \
//!     PLASMA_CORE_STORE_KEY_FILE=/run/secrets/database-key \
//!     PLASMA_CORE_STORE_IDENTITIES=/run/config/identities \
//!     PLASMA_CORE_STORE_DATABASE=example \
//!     PLASMA_CORE_STORE_LISTEN=0.0.0.0:8080 \
//!     plasma-core-store-server
//!
//! A-167 store fence, operator only, with the server **stopped** and the same environment:
//! `plasma-core-store-server fence arm <blue|green> <epoch>` or `plasma-core-store-server fence disarm`.
//! Either one exits without listening.
//!
//! The key file holds 64 hex characters and must not be group- or world-readable; the identities
//! file holds one `identity <64 hex>` line per bus identity (public keys, so it may be a
//! ConfigMap). The cipher defaults to `aes256gcm`; `aegis256` is the only other value.
//!
//! This file carries one `unsafe` (every site is listed in `ci/unsafe-sites.txt`, D87): a
//! `sigaction` whose handler sets one `AtomicBool` and returns. `SIGTERM`/`SIGINT` stop the
//! accept loop, which then drains, rolls every open transaction back and checkpoints the WAL
//! before exiting 0; `SIGHUP` re-reads the identities file, which is how an identity is revoked
//! without a restart. The libraries forbid or deny `unsafe_code`; neither `signal-hook` nor `nix`
//! is in the offline registry, and either would be a dependency for twenty lines.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use plasma_core_store_server::{Config, Identities, Server, http, limits};
use plasma_core_store_turso::{Cipher, DbKey};

/// Set by the signal handler, read by the accept loop. Statics rather than fields because a signal
/// handler is given no context to carry a pointer in, and the loop that owns the response is the
/// only reader.
static STOP: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);

/// The whole of the handler: one relaxed store, then return. Nothing here allocates, takes a lock
/// or calls anything that is not async-signal-safe — which is the entire reason the work it asks
/// for happens on the serving thread instead of here.
extern "C" fn on_signal(signum: libc::c_int) {
    match signum {
        libc::SIGHUP => RELOAD.store(true, Ordering::Relaxed),
        _ => STOP.store(true, Ordering::Relaxed),
    }
}

/// Install `on_signal` for `SIGTERM`, `SIGINT` and `SIGHUP`.
///
/// `SA_RESTART` so an interrupted `accept` or `read` resumes rather than failing with `EINTR`: the
/// flag is noticed on the next poll, which is soon enough, and a request half-read because a
/// signal arrived mid-header would be a refusal the sender did not earn.
fn install_handlers() -> Result<(), String> {
    // SAFETY: `action` is a fully initialised `sigaction` whose handler is an `extern "C"` function
    // that only stores to a `static AtomicBool`. `sigaction` is called before any thread is
    // spawned, with a null `oldact` we do not read, for three signals that exist on every platform
    // this binary is built for (linux/amd64, darwin/arm64). Listed in ci/unsafe-sites.txt (D87).
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_signal as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        for signum in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            if libc::sigaction(signum, &action, std::ptr::null_mut()) != 0 {
                return Err(format!("could not install a handler for signal {signum}"));
            }
        }
    }
    Ok(())
}

fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} must be set"))
}

#[derive(Debug, PartialEq)]
enum Command {
    Serve,
    Arm(String, i64),
    Disarm,
}

/// No arguments serves. Anything not exactly a fence command is refused, never served.
fn command(args: &[String]) -> Result<Command, String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => Ok(Command::Serve),
        ["fence", "arm", slot @ ("blue" | "green"), epoch] => match epoch.parse::<i64>() {
            Ok(epoch) if epoch > 0 => Ok(Command::Arm((*slot).to_string(), epoch)),
            _ => Err("fence arm: the epoch must be a positive number".into()),
        },
        ["fence", "disarm"] => Ok(Command::Disarm),
        _ => Err("usage: plasma-core-store-server [fence arm <blue|green> <epoch> | fence disarm]".into()),
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = command(&args)?;
    let db_path = var("PLASMA_CORE_STORE_DB")?;
    let key_file = var("PLASMA_CORE_STORE_KEY_FILE")?;
    let identities = var("PLASMA_CORE_STORE_IDENTITIES")?;
    let database_name = var("PLASMA_CORE_STORE_DATABASE")?;
    let listen = std::env::var("PLASMA_CORE_STORE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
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
    let max_streams = match std::env::var("PLASMA_CORE_STORE_MAX_STREAMS") {
        Ok(v) => v
            .parse()
            .map_err(|_| "PLASMA_CORE_STORE_MAX_STREAMS must be a number".to_string())?,
        Err(_) => limits::MAX_STREAMS,
    };

    // A-167 store fence: `1` refuses every write unless the fence row names the caller's slot.
    let require_fence = match std::env::var("PLASMA_CORE_STORE_REQUIRE_FENCE") {
        Err(std::env::VarError::NotPresent) => false,
        Ok(v) if v == "0" => false,
        Ok(v) if v == "1" => true,
        _ => return Err("PLASMA_CORE_STORE_REQUIRE_FENCE must be 0 or 1".into()),
    };

    // Before the database, so a signal during a slow open is remembered rather than fatal.
    install_handlers()?;

    // A fence command on a wrong path must not create a new database and arm that.
    if command != Command::Serve && !Path::new(&db_path).is_file() {
        return Err(format!("{db_path}: no database to fence"));
    }

    let key = DbKey::from_file(Path::new(&key_file)).map_err(|e| format!("{key_file}: {e}"))?;
    // The database opens first and the identities are read inside `Server::open`, after it: the
    // audience every token must name is `<database>@<instance>/<epoch>`, and two of those three
    // parts are only knowable once the file has been decrypted and read.
    let server = Arc::new(
        Server::open(Config {
            listen: listen.clone(),
            db_path: db_path.clone(),
            cipher,
            key,
            identities: Identities::File(PathBuf::from(&identities)),
            database_name: database_name.clone(),
            max_streams,
            require_fence,
        })
        .map_err(|e| e.to_string())?,
    );

    let fenced = match &command {
        Command::Serve => None,
        Command::Arm(slot, epoch) => Some((
            server.fence_arm(slot, *epoch),
            format!("armed: {slot} at epoch {epoch}"),
        )),
        Command::Disarm => Some((server.fence_disarm(), "disarmed".to_string())),
    };
    if let Some((result, done)) = fenced {
        result.map_err(|e| format!("fence: {}: {}", e.code, e.message))?;
        // The process stops here, so the fence state is made whole in the file before an operator
        // copies or snapshots it, not left in the `-wal`.
        server.checkpoint().map_err(|e| format!("fence: checkpoint: {e}"))?;
        eprintln!("plasma-core-store-server: fence {done}, audience {}", server.audience());
        return Ok(());
    }

    let listener = TcpListener::bind(&listen).map_err(|e| format!("{listen}: {e}"))?;
    // The audience is on the startup line because it is the one value an operator cannot derive
    // from the manifest: it names the lineage of the file this process actually opened, so a token
    // that will not work can be diagnosed by reading two lines instead of decrypting a database.
    eprintln!(
        "plasma-core-store-server listening on {listen}: database {database_name} at {db_path}, \
         {} at rest, audience {}, {} identities, {} statements allowed, {max_streams} streams max",
        cipher.name(),
        server.audience(),
        server.identities(),
        server.allowlist_len(),
    );
    http::serve_signalled(server, listener, &STOP, &RELOAD);
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("plasma-core-store-server: {e}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, command};

    fn parse(line: &str) -> Result<Command, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        command(&args)
    }

    #[test]
    fn only_an_exact_fence_command_is_taken_and_nothing_else_serves() {
        assert_eq!(parse(""), Ok(Command::Serve));
        assert_eq!(parse("fence arm green 7"), Ok(Command::Arm("green".into(), 7)));
        assert_eq!(parse("fence disarm"), Ok(Command::Disarm));
        for bad in [
            "fence",
            "fence arm",
            "fence arm red 1",
            "fence arm blue 0",
            "fence arm blue x",
            "fence disarm now",
            "serve",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
