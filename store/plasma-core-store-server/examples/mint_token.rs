// SPDX-License-Identifier: AGPL-3.0-only

//! Mint a token for one bus identity, from a signing key that outlives it.
//!
//!     cargo run -p plasma-core-store-server --example mint-token -- \
//!         --key-file ./bus.key --identity bus-a \
//!         --audience 'example@<instance>/<epoch>' [--caps bus] [--seconds 3600] [--slot blue|green]
//!
//! The signing key is read from `--key-file`, and generated into it at mode 0600 only when the
//! file is not there. Minting twice for the same identity therefore produces two tokens the same
//! identities-file line verifies, which is what revocation-by-re-mint needs and what this tool
//! used to make impossible: it generated a key per run, signed with it and dropped it (S2).
//!
//! The audience is not derived here. It is `<database>@<instance>/<epoch>`, read off the open
//! database, and the server prints it at startup — so the operator copies that line rather than
//! this tool opening the file, which would mean the host that holds the signing key also holds the
//! database key. Two keys on one host is a worse trade than one line copied by hand.
//!
//! `--caps` is expanded **here, at mint time** (D48): `bus` becomes the explicit list of grants
//! the token carries, and the store never re-expands a role behind an issued token. An unknown
//! grant is refused at minting rather than at the door, and so is a lifetime past the server's
//! 90-day maximum: a tool that can mint what the door will not open teaches the operator to
//! distrust the door.
use ed25519_dalek::{Signer as _, SigningKey};
use plasma_core_store_server::auth::MAX_LIFETIME_SECS;
use plasma_core_store_server::sql::{Allowlist, Grant};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroize as _;

fn b64url(bytes: &[u8]) -> String {
    plasma_core_store_server::b64url_encode(bytes)
}

fn fail(message: &str) -> ! {
    eprintln!("mint-token: {message}");
    std::process::exit(2);
}

const USAGE: &str = "usage: mint-token --key-file <path> --identity <name> --audience <aud> \
                     [--caps bus|<grant,…>] [--seconds <n>] [--slot blue|green]";

struct Args {
    key_file: PathBuf,
    identity: String,
    audience: String,
    caps: String,
    seconds: i64,
    slot: Option<String>,
}

fn parse_args() -> Args {
    let (mut key_file, mut identity, mut audience) = (None, None, None);
    let mut caps = "bus".to_string();
    let mut seconds: i64 = 3600;
    let mut slot = None;
    let mut argv = std::env::args().skip(1);
    while let Some(flag) = argv.next() {
        let mut value = || argv.next().unwrap_or_else(|| fail(&format!("{flag} wants a value")));
        match flag.as_str() {
            "--key-file" => key_file = Some(PathBuf::from(value())),
            "--identity" => identity = Some(value()),
            "--audience" => audience = Some(value()),
            "--caps" => caps = value(),
            "--seconds" => {
                let raw = value();
                seconds = raw
                    .parse()
                    .unwrap_or_else(|_| fail(&format!("--seconds {raw} is not a number")));
            }
            "--slot" => {
                let raw = value();
                if raw != "blue" && raw != "green" {
                    fail(&format!("--slot {raw}: blue or green"));
                }
                slot = Some(raw);
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => fail(&format!("unknown argument {other}\n{USAGE}")),
        }
    }
    match (key_file, identity, audience) {
        (Some(key_file), Some(identity), Some(audience)) => Args {
            key_file,
            identity,
            audience,
            caps,
            seconds,
            slot,
        },
        _ => fail(&format!(
            "--key-file, --identity and --audience are all required\n{USAGE}"
        )),
    }
}

/// The signing key at `path`, created there at 0600 if it is not there yet.
///
/// An existing file readable by anyone but its owner is refused. The whole point of the flag is
/// that this key outlives the tokens it signs; a key the pod's other processes can read is one
/// token holder pretending to be another, and the fix is a `chmod`, not a warning the operator
/// scrolls past.
fn signing_key(path: &Path) -> SigningKey {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let mode = std::fs::metadata(path)
                .unwrap_or_else(|e| fail(&format!("cannot stat {}: {e}", path.display())))
                .permissions()
                .mode()
                & 0o777;
            if mode & 0o077 != 0 {
                fail(&format!(
                    "{} is mode {mode:04o}: a signing key must not be readable beyond its owner (chmod 600)",
                    path.display()
                ));
            }
            let mut seed = [0u8; 32];
            let trimmed = text.trim();
            hex::decode_to_slice(trimmed, &mut seed)
                .unwrap_or_else(|e| fail(&format!("{} is not 64 hex characters of seed: {e}", path.display())));
            let key = SigningKey::from_bytes(&seed);
            seed.zeroize();
            key
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).expect("the OS must provide randomness");
            let mut hexed = hex::encode(seed);
            hexed.push('\n');
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap_or_else(|e| fail(&format!("cannot create {}: {e}", path.display())));
            file.write_all(hexed.as_bytes())
                .unwrap_or_else(|e| fail(&format!("cannot write {}: {e}", path.display())));
            let key = SigningKey::from_bytes(&seed);
            seed.zeroize();
            hexed.zeroize();
            eprintln!(
                "mint-token: generated a new signing key at {} (mode 0600)",
                path.display()
            );
            key
        }
        Err(e) => fail(&format!("cannot read {}: {e}", path.display())),
    }
}

/// `bus` expands to every grant the wire protocol needs; anything else is a literal list, and each
/// entry must be a grant the server's own parser accepts.
fn expand(caps: &str) -> Vec<Grant> {
    if caps == "bus" {
        let allowlist = Allowlist::new().unwrap_or_else(|e| fail(&format!("the allowlist does not build: {e:?}")));
        return allowlist.bus_role();
    }
    let mut grants = Vec::new();
    for entry in caps.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        match Grant::parse(entry) {
            Some(grant) => grants.push(grant),
            None => fail(&format!(
                "{entry:?} is not a grant: use <table>:read, <table>:write, tx, schema, flipback, or the role `bus`"
            )),
        }
    }
    if grants.is_empty() {
        fail("--caps names no grants, and a token with no capabilities is refused at verification");
    }
    grants.sort();
    grants.dedup();
    grants
}

fn main() {
    let args = parse_args();
    if args.seconds <= 0 {
        fail("--seconds must be positive");
    }
    if args.seconds > MAX_LIFETIME_SECS {
        fail(&format!(
            "--seconds {} is past the server's maximum token lifetime of {MAX_LIFETIME_SECS}s (90 days), \
             and would be refused at verification",
            args.seconds
        ));
    }
    let grants = expand(&args.caps);
    // the driver token is `flipback` alone with no slot; the server refuses any other shape
    if grants.contains(&Grant::Flipback) {
        if args.slot.is_some() {
            fail("a flipback token carries no slot");
        }
        if grants.len() > 1 {
            fail("a flipback token carries no other grant: the server refuses every statement of a mixed one");
        }
    }
    let signer = signing_key(&args.key_file);
    let exp = plasma_core_store_server::now_secs() + args.seconds;

    let cap: Vec<String> = grants.iter().map(|g| g.to_string()).collect();
    let mut claims = serde_json::json!({"sub": args.identity, "aud": args.audience, "exp": exp, "cap": cap});
    if let Some(slot) = args.slot {
        claims["slot"] = serde_json::Value::String(slot);
    }
    let header = b64url(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let claims = b64url(claims.to_string().as_bytes());
    let signing_input = format!("{header}.{claims}");
    let signature = signer.sign(signing_input.as_bytes());

    println!("# identities file line (public key: safe to put in a ConfigMap)");
    println!("{} {}", args.identity, hex::encode(signer.verifying_key().to_bytes()));
    println!(
        "# token for {} on {}, valid for {}s, {} grants",
        args.identity,
        args.audience,
        args.seconds,
        grants.len()
    );
    println!("{signing_input}.{}", b64url(&signature.to_bytes()));
}
