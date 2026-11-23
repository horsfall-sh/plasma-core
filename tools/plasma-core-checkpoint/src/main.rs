// SPDX-License-Identifier: AGPL-3.0-only

//! `plasma-core-checkpoint`: the native checkpoint signer's command line.
//!
//! ```text
//! plasma-core-checkpoint keygen <dir>                       new identity.seed and checkpoint.seed (refuses to overwrite)
//! plasma-core-checkpoint show   --identity F --checkpoint-key F --name N --checkpoint-name CN --bus-id B
//!                                                      enrolment material (keys, pop) and the checkpoint_key pin
//! plasma-core-checkpoint once|run --bus URL --bus-id B --name N --identity F --checkpoint-key F
//!                          --checkpoint-name CN --ledger-pk HEX --state DIR
//!                          [--witness-cmd CMD] [--interval SECS]
//! ```
//!
//! Seeds are 32-byte hex files. The identity's signing and KEM keys are derived from
//! `identity.seed` (`registry::seeds_from_master`), so one file enrols it. `--witness-cmd` is run
//! with `sh -c`; it reads the note on stdin and writes the cosigned note on stdout.
#![forbid(unsafe_code)]

use ed25519_dalek::{SigningKey, VerifyingKey};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use plasma_core_checkpoint::mirror::Mirror;
use plasma_core_checkpoint::signer::{self, Outcome, Pins, WitnessReply};
use plasma_core_client::bus::{HttpLink, Identity};
use plasma_core_crypto::kem::{Default as Kem, HybridKem};
use plasma_core_proto::checkpoint;
use plasma_core_proto::registry::{cose_key_ed25519, cose_key_xwing, kid_of, seeds_from_master};

fn usage() -> ! {
    eprintln!(
        "usage:\n  plasma-core-checkpoint keygen <dir>\n  plasma-core-checkpoint show --identity F --checkpoint-key F --name N --checkpoint-name CN --bus-id B\n  plasma-core-checkpoint once|run --bus URL --bus-id B --name N --identity F --checkpoint-key F --checkpoint-name CN --ledger-pk HEX --state DIR [--witness-cmd CMD] [--interval SECS]"
    );
    std::process::exit(2)
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn need(args: &[String], name: &str) -> String {
    arg(args, name).unwrap_or_else(|| {
        eprintln!("missing {name}");
        usage()
    })
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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

fn fail(msg: &str) -> ! {
    eprintln!("plasma-core-checkpoint: {msg}");
    std::process::exit(1)
}

fn identity_from_master(name: &str, master: &[u8; 32]) -> (Identity, Vec<u8>) {
    let (sig_seed, kem_seed) = seeds_from_master(master);
    let id = Identity::new(name, SigningKey::from_bytes(&sig_seed));
    let (_dk, kem_pk) = Kem::keygen_derand(&kem_seed);
    (id, cose_key_xwing(&kem_pk))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("keygen") => {
            let dir = PathBuf::from(args.get(2).unwrap_or_else(|| usage()));
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| fail(&e.to_string()));
            let mut a = [0u8; 32];
            let mut b = [0u8; 32];
            getrandom::fill(&mut a).unwrap_or_else(|e| fail(&format!("rng: {e}")));
            getrandom::fill(&mut b).unwrap_or_else(|e| fail(&format!("rng: {e}")));
            write_seed(&dir.join("identity.seed"), &a);
            write_seed(&dir.join("checkpoint.seed"), &b);
            println!(
                "wrote {}/identity.seed and {}/checkpoint.seed (mode 0600)",
                dir.display(),
                dir.display()
            );
            println!("next: `plasma-core-checkpoint show ...` for the enrolment material and the checkpoint_key pin");
        }
        Some("show") => {
            let master = read_seed(&need(&args, "--identity"));
            let ck = SigningKey::from_bytes(&read_seed(&need(&args, "--checkpoint-key")));
            let name = need(&args, "--name");
            let cn = need(&args, "--checkpoint-name");
            let bus = need(&args, "--bus-id");
            let (id, kem_cose) = identity_from_master(&name, &master);
            let sig_cose = cose_key_ed25519(&id.verifying_key().to_bytes());
            let ts = now();
            let pop = id
                .pop(&kid_of(&kem_cose), ts, &bus)
                .unwrap_or_else(|e| fail(&e.to_string()));
            println!("identity        {name}");
            println!("sig_key (COSE)  {}", hex::encode(&sig_cose));
            println!("kid_sig         {}", hex::encode(id.kid()));
            println!("kem_key (COSE)  {}", hex::encode(&kem_cose));
            println!("kid_kem         {}", hex::encode(kid_of(&kem_cose)));
            println!("pop (ts {ts})   {}", hex::encode(&pop));
            println!(
                "checkpoint_key  {}",
                checkpoint::verifier_key(&checkpoint::Known {
                    name: cn,
                    pubkey: ck.verifying_key().to_bytes(),
                    sig_type: checkpoint::SIG_TYPE_ED25519,
                })
            );
            println!(
                "the admins wrap sig_key/kem_key/pop in an `enrol` entry (§9.2) and list `{name}` in the bus's `auditors`"
            );
        }
        Some(mode @ ("once" | "run")) => {
            let master = read_seed(&need(&args, "--identity"));
            let (identity, _) = identity_from_master(&need(&args, "--name"), &master);
            let ledger_pk = hex::decode(need(&args, "--ledger-pk"))
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
                .and_then(|b| VerifyingKey::from_bytes(&b).ok())
                .unwrap_or_else(|| fail("--ledger-pk: 32 bytes of hex, a valid Ed25519 key"));
            let pins = Pins {
                bus_id: need(&args, "--bus-id"),
                identity,
                checkpoint_name: need(&args, "--checkpoint-name"),
                checkpoint_key: SigningKey::from_bytes(&read_seed(&need(&args, "--checkpoint-key"))),
                ledger_pk,
            };
            let mut link = HttpLink::new(&need(&args, "--bus"));
            let mut mirror = Mirror::open(Path::new(&need(&args, "--state"))).unwrap_or_else(|e| fail(&e.to_string()));
            let witness_cmd = arg(&args, "--witness-cmd");
            let interval: u64 = arg(&args, "--interval")
                .map(|s| s.parse().unwrap_or_else(|_| usage()))
                .unwrap_or(300);
            let mut witness = witness_cmd.map(|cmd| {
                move |message: &str| -> Result<WitnessReply, plasma_core_checkpoint::Error> {
                    let mut child = Command::new("sh")
                        .arg("-c")
                        .arg(&cmd)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .map_err(|e| plasma_core_checkpoint::Error::Witness(e.to_string()))?;
                    child
                        .stdin
                        .take()
                        .expect("piped")
                        .write_all(message.as_bytes())
                        .map_err(|e| plasma_core_checkpoint::Error::Witness(e.to_string()))?;
                    let out = child
                        .wait_with_output()
                        .map_err(|e| plasma_core_checkpoint::Error::Witness(e.to_string()))?;
                    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                    if out.status.success() {
                        return Ok(WitnessReply::Cosigned(stdout));
                    }
                    if let Some(n) = stdout.trim().strip_prefix("conflict ")
                        && let Ok(size) = n.trim().parse::<u64>()
                    {
                        return Ok(WitnessReply::Conflict(size));
                    }
                    Err(plasma_core_checkpoint::Error::Witness(format!(
                        "exit {}: {} {}",
                        out.status,
                        stdout.trim(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    )))
                }
            });
            loop {
                let w = witness
                    .as_mut()
                    .map(|f| f as &mut dyn FnMut(&str) -> Result<WitnessReply, plasma_core_checkpoint::Error>);
                match signer::round(&mut link, &pins, &mut mirror, w, now()) {
                    Ok(Outcome::Unchanged { size }) => println!("{} unchanged: size {size}", now()),
                    Ok(Outcome::Signed {
                        size,
                        root,
                        witnessed,
                        index,
                    }) => println!(
                        "{} signed: size {size} root {} {} (ledger entry {index})",
                        now(),
                        hex::encode(root),
                        if witnessed { "witnessed" } else { "unwitnessed" }
                    ),
                    Err(e) => {
                        eprintln!("{} REFUSED: {e}", now());
                        if mode == "once" {
                            std::process::exit(1);
                        }
                    }
                }
                if mode == "once" {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(interval));
            }
        }
        _ => usage(),
    }
}
