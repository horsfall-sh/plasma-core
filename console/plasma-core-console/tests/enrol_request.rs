// SPDX-License-Identifier: AGPL-3.0-only

//! `enrol-request` is the one place the console touches its master for a reason other than
//! signing a read, so it is tested through the real binary: flag strictness and all.
//!
//! The admin side defaults to a 24-hour window, so what matters is that the file it writes
//! actually passes `EnrolRequest::check` -- the same function the tool that signs the entry
//! calls -- and that the master is nowhere in it.

use std::path::PathBuf;
use std::process::Command;
use plasma_core_client::enrol_request::EnrolRequest;
use plasma_core_client::keys::Keys;

const MASTER_HEX: &str = "7f3a1c0e5b9d2648a1f0c3e7b5d94826fa0e1c3b5d79824610fe3c5a7b9d2648";
const BUS: &str = "plasma-core-dev";
const NAME: &str = "console";

fn master_bytes() -> [u8; 32] {
    let v = hex::decode(MASTER_HEX).expect("test master is hex");
    <[u8; 32]>::try_from(v).expect("32 bytes")
}

/// Run `enrol-request` in a fresh temp dir and return (request bytes, stdout).
fn run(ts: &str) -> (Vec<u8>, String, PathBuf) {
    // One directory per CALL, not per (pid, ts): two tests that ask for the same ts would
    // otherwise share a directory, and the first to finish deletes the file the second is still
    // reading -- which surfaces as a bogus "--identity" failure rather than as a test race.
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("wc-enrol-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let id = dir.join("master.hex");
    // A trailing newline is what `printf '%s\n'` and every editor write; the reader tolerates it.
    std::fs::write(&id, format!("{MASTER_HEX}\n")).unwrap();
    let out = dir.join("console.request.cbor");
    let o = Command::new(env!("CARGO_BIN_EXE_plasma-core-console"))
        .args(["enrol-request", "--bus-id", BUS, "--name", NAME])
        .arg("--identity")
        .arg(&id)
        .arg("--out")
        .arg(&out)
        .args(["--ts", ts])
        .output()
        .expect("run the binary");
    assert!(o.status.success(), "stderr: {}", String::from_utf8_lossy(&o.stderr));
    (
        std::fs::read(&out).unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        dir,
    )
}

#[test]
fn the_file_passes_the_check_the_signer_runs() {
    let ts = 1_794_400_821i64;
    let (bytes, _, dir) = run(&ts.to_string());
    let req = EnrolRequest::parse(&bytes).expect("parses with the shared codec");

    // The keys in the file are the ones this master derives -- not a fresh pair.
    let keys = Keys::from_master(&master_bytes());
    assert_eq!(req.subject, NAME);
    assert_eq!(req.bus_id, BUS);
    assert_eq!(req.ts, ts);
    assert_eq!(req.kid_sig, keys.kid_sig());
    assert_eq!(req.kid_kem, keys.kid_kem());
    assert_eq!(req.sig_key, keys.sig_cose());
    assert_eq!(req.kem_key, keys.kem_cose());

    // The admin side's own gate, at the admin side's own default window.
    req.check(BUS, ts + 60, 86_400).expect("a fresh request is signable");

    // A file that names another bus must not be signable against this one: the console is
    // enrolled on exactly one bus and a cross-bus request is a configuration error, not a retry.
    assert!(req.check("other-bus", ts + 60, 86_400).is_err());
    // Older than the window: re-made from the same master, never re-dated (the PoP binds ts).
    assert!(req.check(BUS, ts + 86_401, 86_400).is_err());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn canonical_so_a_re_run_is_byte_identical() {
    let (a, _, da) = run("1794400821");
    let (b, _, db) = run("1794400821");
    assert_eq!(a, b, "same master + same ts must give the same file");
    std::fs::remove_dir_all(da).ok();
    std::fs::remove_dir_all(db).ok();
}

/// The tripwire. Everything in the request is public by construction, but "by construction" is
/// an argument and this is a measurement: the master's bytes, and its hex, must appear in
/// neither the file nor anything the command printed.
#[test]
fn the_master_is_in_neither_the_file_nor_the_output() {
    let (bytes, stdout, dir) = run("1794400821");
    let m = master_bytes();
    assert!(
        !bytes.windows(32).any(|w| w == m),
        "the master's bytes are in the request file"
    );
    let lower = MASTER_HEX.to_ascii_lowercase();
    assert!(!stdout.to_ascii_lowercase().contains(&lower), "the master was printed");
    // The derived sig seed is secret too, and it is what an accidental `keys.sig` print would leak.
    let (sig_seed, _kem_seed) = plasma_core_proto::registry::seeds_from_master(&m);
    assert!(
        !bytes.windows(32).any(|w| w == sig_seed),
        "the derived signing seed is in the request file"
    );
    assert!(
        !stdout.to_ascii_lowercase().contains(&hex::encode(sig_seed)),
        "the derived signing seed was printed"
    );
    std::fs::remove_dir_all(dir).ok();
}

/// A mistyped flag must be an error, not a silent drop: a dropped `--name` would enrol the
/// console under the wrong subject and the refusal would come much later and read as a bus fault.
#[test]
fn an_unknown_flag_is_refused() {
    let o = Command::new(env!("CARGO_BIN_EXE_plasma-core-console"))
        .args([
            "enrol-request",
            "--bus-id",
            BUS,
            "--nmae",
            NAME,
            "--identity",
            "x",
            "--out",
            "y",
        ])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("unknown flag"));
}

/// A path that is not there must say so. `hex32` falls back to reading its argument as a hex
/// literal, so without a path arm a Secret that failed to mount is reported as "not hex" and the
/// search starts at the wrong end.
#[test]
fn a_missing_identity_file_names_the_mount_not_the_hex() {
    let o = Command::new(env!("CARGO_BIN_EXE_plasma-core-console"))
        .args(["enrol-request", "--bus-id", BUS, "--name", NAME])
        .args(["--identity", "/secrets/console/master.hex", "--out", "/dev/null"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(e.contains("no such file"), "stderr was: {e}");
    assert!(!e.contains("not hex"), "still blames the value: {e}");
}
