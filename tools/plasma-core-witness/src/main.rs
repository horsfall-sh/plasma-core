// SPDX-License-Identifier: AGPL-3.0-only

//! `plasma-core-witness`: the reference witness's command line (protocol §10.4).
//!
//! ```text
//! plasma-core-witness keygen <dir>                      a new witness.seed (refuses to overwrite)
//! plasma-core-witness show  --key F --name N            the `witness_keys` pin string for the bus
//! plasma-core-witness serve --key F --name N --state DIR --origin <origin>=<checkpoint verifier key> [--origin ...] [--git]
//! ```
//!
//! `serve` reads one signer message on stdin and writes the cosigned note on stdout (exit 0),
//! or `conflict <size>` (exit 3), `fork <root hex>` (exit 4), `refused <why>` (exit 1).
//! It is the `--witness-cmd` of `plasma-core-checkpoint`.
#![forbid(unsafe_code)]

use ed25519_dalek::SigningKey;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use plasma_core_proto::checkpoint::{self, parse_verifier_key};
use plasma_core_witness::{Origin, Verdict, Witness};

fn usage() -> ! {
    eprintln!(
        "usage:\n  plasma-core-witness keygen <dir>\n  plasma-core-witness show --key F --name N\n  plasma-core-witness serve --key F --name N --state DIR --origin <origin>=<checkpoint verifier key> [--origin ...] [--git]"
    );
    std::process::exit(2)
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn args_all(args: &[String], name: &str) -> Vec<String> {
    args.windows(2).filter(|w| w[0] == name).map(|w| w[1].clone()).collect()
}

fn need(args: &[String], name: &str) -> String {
    arg(args, name).unwrap_or_else(|| {
        eprintln!("missing {name}");
        usage()
    })
}

fn fail(msg: &str) -> ! {
    eprintln!("plasma-core-witness: {msg}");
    std::process::exit(1)
}

fn read_seed(path: &str) -> [u8; 32] {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    hex::decode(text.trim())
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .unwrap_or_else(|| fail(&format!("{path}: expected 32 bytes of hex")))
}

fn write_seed(path: &Path, seed: &[u8; 32]) {
    if path.exists() {
        fail(&format!("{}: exists, refusing to overwrite a key", path.display()));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .unwrap_or_else(|e| fail(&format!("{}: {e}", path.display())));
    writeln!(f, "{}", hex::encode(seed)).unwrap_or_else(|e| fail(&e.to_string()));
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("keygen") => {
            let dir = PathBuf::from(args.get(2).unwrap_or_else(|| usage()));
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| fail(&e.to_string()));
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).unwrap_or_else(|e| fail(&format!("rng: {e}")));
            write_seed(&dir.join("witness.seed"), &seed);
            println!("wrote {}/witness.seed (mode 0600)", dir.display());
        }
        Some("show") => {
            let sk = SigningKey::from_bytes(&read_seed(&need(&args, "--key")));
            let name = need(&args, "--name");
            println!(
                "witness_keys  {}",
                checkpoint::verifier_key(&checkpoint::Known {
                    name,
                    pubkey: sk.verifying_key().to_bytes(),
                    sig_type: checkpoint::SIG_TYPE_COSIGNATURE_V1,
                })
            );
        }
        Some("serve") => {
            let sk = SigningKey::from_bytes(&read_seed(&need(&args, "--key")));
            let origins: Vec<Origin> = args_all(&args, "--origin")
                .iter()
                .map(|spec| {
                    let (origin, key) = spec
                        .split_once('=')
                        .unwrap_or_else(|| fail("--origin takes <origin>=<checkpoint verifier key>"));
                    Origin {
                        origin: origin.to_string(),
                        checkpoint_key: parse_verifier_key(key).unwrap_or_else(|e| fail(&format!("{origin}: {e}"))),
                    }
                })
                .collect();
            if origins.is_empty() {
                fail("at least one --origin is required: a witness only serves logs it knows");
            }
            let mut w = Witness {
                name: need(&args, "--name"),
                sk,
                dir: PathBuf::from(need(&args, "--state")),
                origins,
                git: args.iter().any(|a| a == "--git"),
            };
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .unwrap_or_else(|e| fail(&format!("stdin: {e}")));
            match w.process(&text, now()) {
                Ok(Verdict::Cosigned(note)) => print!("{note}"),
                Ok(Verdict::Conflict(size)) => {
                    println!("conflict {size}");
                    std::process::exit(3)
                }
                Ok(Verdict::Fork(root)) => {
                    println!("fork {}", hex::encode(root));
                    std::process::exit(4)
                }
                Ok(Verdict::Refused(why)) => {
                    println!("refused {why}");
                    std::process::exit(1)
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        _ => usage(),
    }
}
