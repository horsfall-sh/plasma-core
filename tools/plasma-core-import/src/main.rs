//! `plasma-core-import`: the one-shot A-283 importer. Holds no bus key. Prints counts, file names and
//! line numbers only; never a body, a sender or a subject.
//!
//! ```text
//! plasma-core-import --archive DIR --bus-id ID --cutoff SECS [--dry-run]
//!               [--auditor-key FILE --expect-akid HEX --out DIR]
//! ```
//! `--cutoff` is the value an admin client read from the bus (`audit_import_put` recomputes it
//! and refuses a different one). `--auditor-key` is the public `pk.cose` of the auditor entry the
//! admin client read and verified; `--expect-akid` pins it. `--dry-run` counts and writes nothing.

use plasma_core_import::{list_files, load_auditor, plan, stage};
use plasma_core_proto::import::{COUNT_NAMES, manifest_hash};
use std::io::Write;
use std::path::Path;

fn fail(why: &str) -> ! {
    eprintln!("plasma-core-import: {why}");
    std::process::exit(2)
}

fn main() {
    let (mut archive, mut bus_id, mut cutoff, mut key, mut expect, mut out) = (None, None, None, None, None, None);
    let mut dry = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let slot = match a.as_str() {
            "--dry-run" => {
                dry = true;
                continue;
            }
            "--archive" => &mut archive,
            "--bus-id" => &mut bus_id,
            "--cutoff" => &mut cutoff,
            "--auditor-key" => &mut key,
            "--expect-akid" => &mut expect,
            "--out" => &mut out,
            other => fail(&format!("unknown argument {other:?}")),
        };
        if slot.is_some() {
            fail(&format!("{a} given twice"));
        }
        *slot = Some(args.next().unwrap_or_else(|| fail(&format!("{a} needs a value"))));
    }
    let archive = archive.unwrap_or_else(|| fail("--archive is required"));
    let bus_id: String = bus_id.unwrap_or_else(|| fail("--bus-id is required"));
    let cutoff: u64 = cutoff
        .unwrap_or_else(|| fail("--cutoff is required"))
        .parse()
        .unwrap_or_else(|_| fail("--cutoff: not a number"));
    let files = list_files(Path::new(&archive)).unwrap_or_else(|e| fail(&e));
    if files.is_empty() {
        fail("no *.jsonl files in the archive directory");
    }
    let p = plan(&files, cutoff).unwrap_or_else(|e| fail(&e));
    for (n, c) in COUNT_NAMES.iter().zip(p.counts) {
        println!("{n:<13} {c}");
    }
    for (name, _, rows) in &p.files {
        println!("file {name} rows {rows}");
    }
    for n in &p.notes {
        match n.sha {
            Some(h) => println!("note {} {}:{} sha256 {}", n.what, n.file, n.line, hex::encode(h)),
            None => println!("note {} {}:{}", n.what, n.file, n.line),
        }
    }
    if dry {
        println!("dry run: nothing written, nothing sealed");
        return;
    }
    let key = key.unwrap_or_else(|| fail("--auditor-key is required"));
    let expect: [u8; 16] = hex::decode(expect.unwrap_or_else(|| fail("--expect-akid is required")).trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .unwrap_or_else(|| fail("--expect-akid: not 16 bytes of hex"));
    let out = out.unwrap_or_else(|| fail("--out is required"));
    let out = Path::new(&out);
    if !out.is_dir() {
        fail(&format!("{}: not a directory", out.display()));
    }
    let cose = std::fs::read(&key).unwrap_or_else(|e| fail(&format!("{key}: {e}")));
    // before any randomness or any output: a wrong key file must not receive a body
    let (pk, akid) = load_auditor(&cose, &expect).unwrap_or_else(|e| fail(&e));
    let new = |name: &str| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out.join(name))
            .unwrap_or_else(|e| fail(&format!("{name}: {e}")))
    };
    let mut rows = std::io::BufWriter::new(new("rows.bin"));
    let m = stage(&files, &p, &bus_id, cutoff, &pk, &akid, &mut rows).unwrap_or_else(|e| fail(&e));
    rows.flush().unwrap_or_else(|e| fail(&format!("rows.bin: {e}")));
    let mb = m.canonical().unwrap_or_else(|e| fail(&e.to_string()));
    new("manifest.cbor")
        .write_all(&mb)
        .unwrap_or_else(|e| fail(&format!("manifest.cbor: {e}")));
    println!("rows          {}", m.count);
    println!("head          {}", hex::encode(m.head));
    println!("manifest_hash {}", hex::encode(manifest_hash(&mb)));
    println!("akid          {}", hex::encode(akid));
}
