// SPDX-License-Identifier: AGPL-3.0-only

//! `plasma-core-audit-mint` — protocol §6.4 Custody. One run, one key.
//!
//! ```text
//! plasma-core-audit-mint --bus-id ID --master-pk FILE --expect-master KID
//!     [--verifier-pk FILE --expect-verifier KID] --out DIR
//! ```
//!
//! `FILE` holds a raw X-Wing public key as hex. Writes `DIR/blob_d.cbor`, `DIR/pk.cose` and,
//! with a verifier key, `DIR/blob_v.cbor`; refuses to overwrite any of them. Prints only public
//! values. The seed comes from the OS, is never written anywhere and is zeroized before exit.
//!
//! `--gen-master` (A-283 live enrol) replaces `--master-pk` and `--expect-master`: the master
//! X-Wing key is generated here, in the same process, and its 32-byte seed is written to
//! `DIR/master.seed.hex` (mode 0600, for a sealed Secret and nowhere else) with the public key in
//! `DIR/master.pk.hex`. The seed of the auditor key itself is still never written. The master's
//! kid is derived from the key just made, so there is no custody kid to check it against.
//!
//! `KID` is 32 hex digits from the custody record, never from a previous run's printout: each
//! input key must have that kid, checked before any randomness is drawn.
//!
//! If a write fails partway (say after `blob_d.cbor`), discard the whole `DIR` and run again.
//! The seed is already gone, so an orphan blob opens to a key nobody pins.

use plasma_core_audit_mint::{Expect, check_inputs, mint};
use plasma_core_crypto::kem::{Default as Kem, HybridKem};
use plasma_core_proto::registry::{cose_key_xwing, kid_of};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroize;

fn fail(why: &str) -> ! {
    eprintln!("plasma-core-audit-mint: {why}");
    std::process::exit(2)
}

fn read_pk(path: &str) -> Vec<u8> {
    let s = std::fs::read_to_string(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    hex::decode(s.trim()).unwrap_or_else(|_| fail(&format!("{path}: not hex")))
}

fn write_new(dir: &Path, name: &str, bytes: &[u8]) {
    let p = dir.join(name);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&p)
        .unwrap_or_else(|e| fail(&format!("{}: {e}", p.display())));
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .unwrap_or_else(|e| fail(&format!("{}: {e}", p.display())));
}

/// A new file of mode 0600 that never replaces an existing one.
fn write_private(dir: &Path, name: &str, bytes: &[u8]) {
    use std::os::unix::fs::OpenOptionsExt;
    let p = dir.join(name);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p)
        .unwrap_or_else(|e| fail(&format!("{}: {e}", p.display())));
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .unwrap_or_else(|e| fail(&format!("{}: {e}", p.display())));
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let gen_master = args.iter().any(|a| a == "--gen-master");
    args.retain(|a| a != "--gen-master");
    let mut args = args.into_iter();
    let (mut bus_id, mut master, mut verifier, mut out) = (None, None, None, None);
    let (mut expect_master, mut expect_verifier) = (None, None);
    while let Some(a) = args.next() {
        let slot = match a.as_str() {
            "--bus-id" => &mut bus_id,
            "--master-pk" => &mut master,
            "--verifier-pk" => &mut verifier,
            "--out" => &mut out,
            "--expect-master" => &mut expect_master,
            "--expect-verifier" => &mut expect_verifier,
            other => fail(&format!("unknown argument {other:?}")),
        };
        if slot.is_some() {
            fail(&format!("{a} given twice"));
        }
        *slot = Some(args.next().unwrap_or_else(|| fail(&format!("{a} needs a value"))));
    }
    let bus_id = bus_id.unwrap_or_else(|| fail("--bus-id is required"));
    let out_dir = out.clone().unwrap_or_else(|| fail("--out is required"));
    if gen_master && (master.is_some() || expect_master.is_some() || verifier.is_some()) {
        fail("--gen-master takes no --master-pk, --expect-master or --verifier-pk");
    }
    // before any file is written: a bad --expect-verifier must not leave a master seed behind
    if let Some(v) = &expect_verifier {
        let ok = hex::decode(v.trim()).map(|b| b.len() == 16).unwrap_or(false);
        if !ok {
            fail("--expect-verifier: not 16 bytes of hex");
        }
    }
    let mut master_seed = [0u8; 32];
    let master = if gen_master {
        if !Path::new(&out_dir).is_dir() {
            fail(&format!("{out_dir}: not a directory"));
        }
        getrandom::fill(&mut master_seed).unwrap_or_else(|e| fail(&format!("rng: {e}")));
        let (mut dk, raw) = Kem::keygen_derand(&master_seed);
        dk.zeroize();
        expect_master = Some(hex::encode(kid_of(&cose_key_xwing(&raw))));
        let mut seed_hex = hex::encode(master_seed);
        write_private(Path::new(&out_dir), "master.seed.hex", seed_hex.as_bytes());
        seed_hex.zeroize();
        write_new(Path::new(&out_dir), "master.pk.hex", hex::encode(&raw).as_bytes());
        master_seed.zeroize();
        raw.to_vec()
    } else {
        read_pk(&master.unwrap_or_else(|| fail("--master-pk is required")))
    };
    let verifier = verifier.map(|p| read_pk(&p));
    let out = out.unwrap_or_else(|| fail("--out is required"));
    let out = Path::new(&out);
    if !out.is_dir() {
        fail(&format!("{}: not a directory", out.display()));
    }
    let kid = |s: String, what: &str| -> [u8; 16] {
        hex::decode(s.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .unwrap_or_else(|| fail(&format!("{what}: not 16 bytes of hex")))
    };
    let expect = Expect {
        master: kid(
            expect_master.unwrap_or_else(|| fail("--expect-master is required")),
            "--expect-master",
        ),
        verifier: expect_verifier.map(|v| kid(v, "--expect-verifier")),
    };
    // before any randomness: a swapped key file must not receive a seed
    check_inputs(&master, verifier.as_deref(), &expect).unwrap_or_else(|e| fail(&e));
    let (mut seed, mut ed, mut ev) = ([0u8; 32], [0u8; 64], [0u8; 64]);
    if let Err(e) = getrandom::fill(&mut seed)
        .and_then(|_| getrandom::fill(&mut ed))
        .and_then(|_| getrandom::fill(&mut ev))
    {
        seed.zeroize();
        ed.zeroize();
        ev.zeroize();
        fail(&format!("rng: {e}"));
    }
    let m = mint(
        &bus_id,
        &master,
        verifier.as_deref(),
        &expect,
        &mut seed,
        &mut ed,
        &mut ev,
    )
    .unwrap_or_else(|e| fail(&e));
    write_new(out, "blob_d.cbor", &m.blob_d);
    write_new(out, "pk.cose", &m.pk);
    if let Some((b, _)) = &m.blob_v {
        write_new(out, "blob_v.cbor", b);
    }
    if gen_master {
        println!("master_written master.seed.hex (0600), master.pk.hex");
    }
    println!("akid           {}", hex::encode(m.akid));
    println!("pk_hash        {}", hex::encode(m.pk_hash));
    println!("blob_hash      {}", hex::encode(m.blob_hash));
    println!("auditor_master {}", hex::encode(m.auditor_master));
    if let Some((b, vekid)) = &m.blob_v {
        println!("vekid          {}", hex::encode(vekid));
        println!("blob_v_hash    {}", hex::encode(plasma_core_crypto::hash::sha256(b)));
    }
}
