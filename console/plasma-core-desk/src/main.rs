// SPDX-License-Identifier: AGPL-3.0-only

//! `plasma-core-desk serve`: the sign-in desk in front of the console's reader.
//!
//! The desk starts only with the provider active, and with every flag it needs. It does start
//! with no device list, or with one it refuses: then nobody signs in, and `/desk/health` and
//! the log say why. The log names the number of the list in force at the start and at every
//! change of the list's folder.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use plasma_core_desk::desk::{Config, Desk};
use plasma_core_desk::http::{self, Counts};
use plasma_core_desk::list::Keeper;
use plasma_core_desk::passkey::Rp;
use plasma_core_desk::relay::Reader;
use plasma_core_desk::sshsig::Signer;
use plasma_core_desk::when;
use plasma_core_ossl_fips as ossl;

const USAGE: &str = "\
usage: plasma-core-desk serve
         --listen <addr:port>     where the desk listens (behind the route's TLS)
         --reader <host:port>     the console's reader
         --origin <https://name>  the one origin the page is opened under
         --rp-id <name>           the name the passkeys are made for: the origin's host, or a parent
         --list <dir>             the folder that holds device-list and device-list.sig
         --store <dir>            a folder that survives the pod, for the list's number
         --signer <file>          the SSH public key the device list is signed with
         --list-floor <n>         the list's number when this desk was installed
        [--terminals <file>]      the terminals the page may link to
";

/// How often the list's folder is looked at.
const LOOK_EVERY: Duration = Duration::from_secs(2);
/// How often an open live stream is asked whether its page may still read.
const STREAM_TICK: Duration = Duration::from_secs(1);
const MAX_SIGNER_FILE: u64 = 16 * 1024;

const FLAGS: [&str; 9] = [
    "--listen",
    "--reader",
    "--origin",
    "--rp-id",
    "--list",
    "--store",
    "--signer",
    "--list-floor",
    "--terminals",
];

/// The flags, each with its value. A flag this desk does not know, a flag named twice, or a
/// flag with no value is an error: nothing is guessed.
fn flags(args: &[String]) -> Result<BTreeMap<&str, &str>, String> {
    let mut found = BTreeMap::new();
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let Some(known) = FLAGS.iter().find(|f| **f == flag.as_str()) else {
            return Err(format!("{flag}: not a flag of this command"));
        };
        let Some(value) = rest.next().filter(|v| !v.is_empty()) else {
            return Err(format!("{known}: needs a value"));
        };
        if found.insert(*known, value.as_str()).is_some() {
            return Err(format!("{known}: named twice"));
        }
    }
    Ok(found)
}

/// The one key line of an SSH public key file.
fn signer(path: &Path) -> Result<Signer, String> {
    let fits = std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_SIGNER_FILE);
    let text = fits.then(|| std::fs::read_to_string(path).ok()).flatten();
    let Some(text) = text else {
        return Err(format!("--signer {}: not a readable public key file", path.display()));
    };
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    match (lines.next(), lines.next()) {
        (Some(line), None) => Signer::parse(line).map_err(|why| format!("--signer: {why}")),
        _ => Err("--signer: the file must hold exactly one key".to_string()),
    }
}

fn serve(args: &[String]) -> Result<(), String> {
    let flags = flags(args)?;
    let need = |name: &str| flags.get(name).copied().ok_or_else(|| format!("{name}: missing"));
    let listen = need("--listen")?;
    let reader = need("--reader")?;
    let rp = Rp::new(need("--origin")?, need("--rp-id")?).map_err(str::to_string)?;
    let list_dir = PathBuf::from(need("--list")?);
    let store = PathBuf::from(need("--store")?);
    let signer = signer(Path::new(need("--signer")?))?;
    let floor: u64 = need("--list-floor")?
        .parse()
        .map_err(|_| "--list-floor: not a number".to_string())?;
    let terminals = flags.get("--terminals").map(|file| PathBuf::from(*file));

    ossl::require_fips().map_err(|e| format!("the desk does not start: {e}"))?;
    let keeper = Keeper::open(signer, floor, &store).map_err(str::to_string)?;
    let config = Config {
        rp,
        reader: Reader {
            addr: reader.to_string(),
            within: http::IO_TIMEOUT,
        },
        list_dir,
        terminals,
        tick: STREAM_TICK,
    };
    let counts = Arc::new(Counts::default());
    let desk = Desk::open(config, keeper, counts.clone(), Box::new(when::now))
        .map_err(|e| format!("the desk does not start: {e}"))?;

    let listener = TcpListener::bind(listen).map_err(|e| format!("--listen {listen}: {e}"))?;
    eprintln!(
        "desk: started at={} listen={listen} reader={reader} list-floor={floor}",
        when::text(when::now())
    );
    match desk.look() {
        Some(line) => eprintln!("desk: {line}"),
        None => eprintln!("desk: device list: nothing to judge"),
    }

    let watcher = desk.clone();
    std::thread::Builder::new()
        .name("desk-list".into())
        .spawn(move || {
            loop {
                std::thread::sleep(LOOK_EVERY);
                if let Some(line) = watcher.look() {
                    eprintln!("desk: {line}");
                }
            }
        })
        .map_err(|e| format!("the list's watcher did not start: {e}"))?;

    http::serve(listener, counts, move |req| desk.answer(req)).map_err(|e| format!("the listener failed: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((command, rest)) if command == "serve" => match serve(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("plasma-core-desk: {why}");
                ExitCode::FAILURE
            }
        },
        Some((help, _)) if help == "--help" || help == "-h" || help == "help" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
