//! The admin side of the A-283 historical import: stage the importer's output on the bus, then
//! seal it. The importer (`plasma-core-import`) holds no bus key; this tool holds the admin's.
//!
//! ```text
//! plasma-core-import-admin put  --dir DIR [--dry-run]
//! plasma-core-import-admin sign --dir DIR
//! plasma-core-import-admin seal --dir DIR --sig NAME:HEX [--sig NAME:HEX ...] [--dry-run]
//! ```
//! `DIR` holds `rows.bin` and `manifest.cbor`. Every subcommand first checks the staged file
//! on its own: the manifest parses, the row count and sequence numbers match it, and the hash
//! chain over the rows ends at the manifest head. `--dry-run` stops after that check and sends
//! nothing (it needs no key and no URL). `put` uploads 64 rows a call and is safe to repeat.
//! `sign` prints this admin's detached approval `NAME:HEX` for the seal (not a secret); `seal`
//! sends the `t` approvals collected from the admins. Prints counts and hashes only, never a body.
//!
//! The admin identity comes from PLASMA_CORE_ADMIN_URL, PLASMA_CORE_ADMIN_BUS_ID, PLASMA_CORE_ADMIN_NAME and
//! PLASMA_CORE_ADMIN_KEYS (a key directory). A bus refusal exits 1 with the code on stderr.

use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use plasma_core_client::bus::{self, HttpLink};
use plasma_core_client::keys::Keys;
use plasma_core_proto::import::{ImportRow, MAX_PUT_ROWS, Manifest, chain_next, manifest_hash, seal_signed};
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

/// Split `rows.bin` (`u32` BE length ‖ canonical row, repeated) back into rows.
fn read_rows(mut bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let (len, rest) = bytes.split_at_checked(4).ok_or("rows.bin: truncated length")?;
        let n = u32::from_be_bytes(len.try_into().map_err(|_| "rows.bin")?) as usize;
        let (row, rest) = rest.split_at_checked(n).ok_or("rows.bin: truncated row")?;
        out.push(row.to_vec());
        bytes = rest;
    }
    Ok(out)
}

struct Staged {
    manifest_bytes: Vec<u8>,
    manifest: Manifest,
    mh: [u8; 32],
    rows: Vec<Vec<u8>>,
}

/// Read the staged files and check them against each other, offline.
fn load(dir: &Path) -> Result<Staged, String> {
    let manifest_bytes = std::fs::read(dir.join("manifest.cbor")).map_err(|e| format!("manifest.cbor: {e}"))?;
    let manifest = Manifest::parse(&manifest_bytes).map_err(|e| format!("manifest.cbor: {e}"))?;
    let rows = read_rows(&std::fs::read(dir.join("rows.bin")).map_err(|e| format!("rows.bin: {e}"))?)?;
    if rows.len() as u64 != manifest.count {
        return Err(format!(
            "rows.bin holds {} rows, the manifest says {}",
            rows.len(),
            manifest.count
        ));
    }
    let mut head: Option<[u8; 32]> = None;
    for (i, raw) in rows.iter().enumerate() {
        let row = ImportRow::parse(raw).map_err(|e| format!("row {i}: {e}"))?;
        if row.seq != i as u64 {
            return Err(format!("row {i}: sequence number is {}", row.seq));
        }
        if row.akid != manifest.akid {
            return Err(format!("row {i}: sealed to a different auditor key than the manifest"));
        }
        head = Some(chain_next(head.as_ref(), raw));
    }
    if head != Some(manifest.head) {
        return Err("the hash chain over rows.bin does not end at the manifest head".into());
    }
    let mh = manifest_hash(&manifest_bytes);
    Ok(Staged {
        manifest_bytes,
        manifest,
        mh,
        rows,
    })
}

fn report(s: &Staged) {
    println!("rows          {}", s.manifest.count);
    println!("head          {}", hex::encode(s.manifest.head));
    println!("manifest_hash {}", hex::encode(s.mh));
    println!("akid          {}", hex::encode(s.manifest.akid));
    println!("cutoff        {}", s.manifest.cutoff);
}

fn now() -> Result<i64, String> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    i64::try_from(secs).map_err(|e| e.to_string())
}

fn identity() -> Result<(bus::Identity, String), String> {
    let keys = Keys::load(Path::new(&env("PLASMA_CORE_ADMIN_KEYS")?)).map_err(|e| e.to_string())?;
    Ok((
        keys.identity(&env("PLASMA_CORE_ADMIN_NAME")?),
        env("PLASMA_CORE_ADMIN_BUS_ID")?,
    ))
}

fn run(args: &[String]) -> Result<(), String> {
    let op = args.first().map(String::as_str).unwrap_or("");
    let dir = flag(args, "--dir")?;
    let dry = args.iter().any(|a| a == "--dry-run");
    let s = load(Path::new(dir))?;
    if s.manifest.bus_id != env("PLASMA_CORE_ADMIN_BUS_ID").unwrap_or_else(|_| s.manifest.bus_id.clone()) {
        return Err("the manifest is for a different bus than PLASMA_CORE_ADMIN_BUS_ID".into());
    }
    report(&s);
    match op {
        "put" => {
            if dry {
                println!("dry run: checked offline, nothing sent");
                return Ok(());
            }
            let (id, bus_id) = identity()?;
            let mut link = HttpLink::new(&env("PLASMA_CORE_ADMIN_URL")?);
            let mut stored = 0u64;
            for batch in s.rows.chunks(MAX_PUT_ROWS) {
                let call = Args::AuditImportPut {
                    manifest: s.manifest_bytes.clone(),
                    rows: batch.to_vec(),
                };
                let signed = bus::sign_request(&id, &bus_id, call, now()?).map_err(|e| e.to_string())?;
                let v = bus::request(&mut link, "audit_import_put", &signed)
                    .map_err(|e| format!("after {stored} rows: {e}"))?;
                let ciborium::value::Value::Map(m) = v else {
                    return Err("put reply is not a map".into());
                };
                stored += bus::uint(&m, 1, "staged").map_err(|e| e.to_string())?;
            }
            println!("put           {stored} rows staged; nothing is readable until the seal");
            Ok(())
        }
        "sign" => {
            if dry {
                println!("dry run: checked offline, nothing signed");
                return Ok(());
            }
            let (id, bus_id) = identity()?;
            if bus_id != s.manifest.bus_id {
                return Err("the manifest is for a different bus".into());
            }
            let signed = seal_signed(&bus_id, &s.manifest.head, &s.mh).map_err(|e| e.to_string())?;
            println!("sig           {}:{}", id.name(), hex::encode(id.sign_raw(&signed)));
            Ok(())
        }
        "seal" => {
            let mut sigs = Vec::new();
            for w in args.windows(2).filter(|w| w[0] == "--sig") {
                let (name, h) = w[1].split_once(':').ok_or("--sig: want NAME:HEX")?;
                let sig = hex::decode(h).map_err(|e| format!("--sig {name}: {e}"))?;
                if sig.len() != 64 {
                    return Err(format!("--sig {name}: not 64 bytes"));
                }
                if sigs.iter().any(|(n, _): &(String, Vec<u8>)| n == name) {
                    return Err(format!("--sig {name}: given twice"));
                }
                sigs.push((name.to_string(), sig));
            }
            if sigs.is_empty() {
                return Err("--sig is required (at least one)".into());
            }
            println!("signatures    {}", sigs.len());
            if dry {
                println!("dry run: checked offline, nothing sent");
                return Ok(());
            }
            let (id, bus_id) = identity()?;
            let call = Args::AuditImportSeal {
                head: s.manifest.head,
                manifest_hash: s.mh,
                sigs,
            };
            let signed = bus::sign_request(&id, &bus_id, call, now()?).map_err(|e| e.to_string())?;
            let mut link = HttpLink::new(&env("PLASMA_CORE_ADMIN_URL")?);
            let v = bus::request(&mut link, "audit_import_seal", &signed).map_err(|e| e.to_string())?;
            let ciborium::value::Value::Map(m) = v else {
                return Err("seal reply is not a map".into());
            };
            println!(
                "anchor        {}",
                bus::uint(&m, 1, "anchor").map_err(|e| e.to_string())?
            );
            println!("sealed rows   {}", bus::uint(&m, 2, "rows").map_err(|e| e.to_string())?);
            Ok(())
        }
        _ => Err("usage: plasma-core-import-admin put|sign|seal --dir DIR".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // the text may carry bus-supplied bytes: keep it to printable ASCII
            let safe: String = e
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(300)
                .collect();
            eprintln!("plasma-core-import-admin: {safe}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(seq: u64) -> ImportRow {
        ImportRow {
            import_id: plasma_core_proto::import::import_id(&format!("m{seq}")),
            source_file: "a.jsonl".into(),
            source_line: seq + 1,
            source_sha256: [9; 32],
            ts: 1_700_000_000 + seq,
            from: "x".into(),
            to: "y".into(),
            kind: "note".into(),
            order: None,
            ask: None,
            source_msg_id: format!("m{seq}"),
            body_ct: vec![7; 40],
            akid: [3; 16],
            seq,
        }
    }

    /// Write a staged dir of `n` rows; `skew` breaks the manifest head.
    fn stage_dir(name: &str, n: u64, skew: bool) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wia-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut bin, mut head) = (Vec::new(), None);
        for i in 0..n {
            let b = row(i).canonical().unwrap();
            head = Some(chain_next(head.as_ref(), &b));
            bin.extend_from_slice(&(b.len() as u32).to_be_bytes());
            bin.extend_from_slice(&b);
        }
        let mut head = head.unwrap();
        if skew {
            head[0] ^= 1;
        }
        let m = Manifest {
            bus_id: "bus".into(),
            akid: [3; 16],
            cutoff: 1_800_000_000,
            count: n,
            head,
            files: vec![("a.jsonl".into(), [1; 32], n)],
            counts: [n, 0, 0, 0, 0, 0],
        };
        std::fs::write(dir.join("rows.bin"), bin).unwrap();
        std::fs::write(dir.join("manifest.cbor"), m.canonical().unwrap()).unwrap();
        dir
    }

    #[test]
    fn a_staged_dir_is_checked_offline() {
        let ok = stage_dir("ok", 3, false);
        let s = load(&ok).unwrap();
        assert_eq!((s.rows.len(), s.manifest.count), (3, 3));
        let bad = stage_dir("skew", 3, true);
        assert!(load(&bad).err().unwrap().contains("hash chain"));
        // a row file with one row cut off no longer matches the manifest count
        let cut = stage_dir("cut", 3, false);
        let mut b = std::fs::read(cut.join("rows.bin")).unwrap();
        let first = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize + 4;
        b.drain(..first);
        std::fs::write(cut.join("rows.bin"), b).unwrap();
        assert!(load(&cut).err().unwrap().contains("manifest says"));
    }
}
