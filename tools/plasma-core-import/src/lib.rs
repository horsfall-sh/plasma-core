//! The A-283 historical importer (design `docs/design/a283-historical-import.md`).
//!
//! It reads the archive JSONL and the PUBLIC auditor key, and writes a staged file of
//! ciphertext only (`rows.bin`, `manifest.cbor`). It holds no bus key and no admin key: an admin
//! client uploads the staged file with `audit_import_put` and seals it with `audit_import_seal`.
//!
//! Handling rule: no plaintext on disk and none in logs. Everything this crate prints is a count,
//! a file name or a line number. A body is held only while it is being sealed, then dropped.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use ciborium::Value;
use plasma_core_crypto::kem::{Default as Kem, ESEED_LEN};
use plasma_core_crypto::seal::seal;
use plasma_core_crypto::{canonical, sha256};
use plasma_core_proto::import::{
    ImportRow, MAX_IMPORT_BODY, MAX_IMPORT_ROWS, Manifest, body_aad, body_info, chain_next, import_id, label_ok,
};
use plasma_core_proto::registry::{cose_key_xwing, kid_of, parse_xwing};

/// Index into `Manifest::counts` / `COUNT_NAMES`.
pub const STORED: usize = 0;
pub const DUPLICATE: usize = 1;
pub const CONFLICT: usize = 2;
pub const REFUSED_LATE: usize = 3;
pub const REFUSED_BAD: usize = 4;
pub const OVERSIZE: usize = 5;

/// Everything about an archive row except its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub ts: u64,
    pub from: String,
    pub to: String,
    pub kind: String,
    pub order: Option<String>,
    pub ask: Option<String>,
    pub source_msg_id: String,
}

/// Why a line is not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not JSON, not an object, or a required field missing or unusable.
    Bad,
    /// The body is larger than `MAX_IMPORT_BODY`.
    Oversize,
}

/// One kept line, located but not held: the body is re-read when it is sealed.
#[derive(Debug, Clone)]
pub struct Kept {
    pub meta: Meta,
    pub file: usize,
    pub line: u64,
    pub offset: u64,
    pub len: u64,
    pub sha: [u8; 32],
}

/// A conflict or a refusal, named by file and line only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub what: &'static str,
    pub file: String,
    pub line: u64,
    /// The sha-256 of the raw line, named for a conflict (both rows) so an operator can tell them apart.
    pub sha: Option<[u8; 32]>,
}

/// The result of the first pass: what would be stored, and the six counts.
#[derive(Debug, Default)]
pub struct Plan {
    pub files: Vec<(String, [u8; 32], u64)>,
    pub kept: Vec<Kept>,
    pub counts: [u64; 6],
    pub notes: Vec<Note>,
}

/// `YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)` → unix seconds.
pub fn parse_rfc3339(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !(b[10] == b'T' || b[10] == b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse::<i64>().ok() };
    let (y, mo, d, h, mi, se) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&mi)
        || !(0..=60).contains(&se)
    {
        return None;
    }
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let st = i;
        while b.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        if i == st {
            return None;
        }
    }
    let off = match b.get(i)? {
        b'Z' | b'z' if i + 1 == b.len() => 0,
        b'+' | b'-' if i + 6 == b.len() && b[i + 3] == b':' => {
            let (oh, om) = (n(i + 1..i + 3)?, n(i + 4..i + 6)?);
            if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
                return None;
            }
            let v = oh * 3600 + om * 60;
            if b[i] == b'+' { v } else { -v }
        }
        _ => return None,
    };
    // days from civil (Howard Hinnant)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let t = days * 86_400 + h * 3600 + mi * 60 + se - off;
    u64::try_from(t).ok()
}

fn ts_of(v: &serde_json::Value) -> Option<u64> {
    match v {
        serde_json::Value::Number(n) => {
            let t = n
                .as_u64()
                .or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))?;
            // milliseconds are recognised by size (1e11 s is the year 5138)
            Some(if t >= 100_000_000_000 { t / 1000 } else { t })
        }
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.bytes().all(|c| c.is_ascii_digit()) && !t.is_empty() {
                let n: u64 = t.parse().ok()?;
                Some(if n >= 100_000_000_000 { n / 1000 } else { n })
            } else {
                parse_rfc3339(t)
            }
        }
        _ => None,
    }
}

fn text_of(v: Option<&serde_json::Value>) -> Option<String> {
    match v? {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn opt_text(v: Option<&serde_json::Value>) -> Result<Option<String>, Refusal> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) if s.is_empty() => Ok(None),
        other => text_of(other).map(Some).ok_or(Refusal::Bad),
    }
}

/// Parse one raw line into its metadata and its body bytes.
pub fn parse_line(raw: &[u8]) -> Result<(Meta, Vec<u8>), Refusal> {
    let v: serde_json::Value = serde_json::from_slice(raw).map_err(|_| Refusal::Bad)?;
    let o = v.as_object().ok_or(Refusal::Bad)?;
    let ts = o.get("ts").and_then(ts_of).ok_or(Refusal::Bad)?;
    let from = text_of(o.get("from")).ok_or(Refusal::Bad)?;
    let to = text_of(o.get("to")).ok_or(Refusal::Bad)?;
    let kind = text_of(o.get("kind")).ok_or(Refusal::Bad)?;
    // the bus refuses a row whose from, to or kind is not a label: refuse it here, counted
    if !(label_ok(&from) && label_ok(&to) && label_ok(&kind)) {
        return Err(Refusal::Bad);
    }
    let source_msg_id = text_of(o.get("msg_id")).ok_or(Refusal::Bad)?;
    let order = opt_text(o.get("order").or_else(|| o.get("order_id")))?;
    let ask = opt_text(o.get("ask"))?;
    let body = match o.get("body").ok_or(Refusal::Bad)? {
        serde_json::Value::String(s) => s.as_bytes().to_vec(),
        serde_json::Value::Null => return Err(Refusal::Bad),
        other => serde_json::to_vec(other).map_err(|_| Refusal::Bad)?,
    };
    if body.len() > MAX_IMPORT_BODY {
        return Err(Refusal::Oversize);
    }
    Ok((
        Meta {
            ts,
            from,
            to,
            kind,
            order,
            ask,
            source_msg_id,
        },
        body,
    ))
}

/// The archive files of a directory, in name order (`*.jsonl`).
pub fn list_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    v.sort();
    Ok(v)
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// First pass: dedupe, refuse, count. Holds no body.
pub fn plan(files: &[PathBuf], cutoff: u64) -> Result<Plan, String> {
    let mut p = Plan::default();
    // first sighting of each source id: (file name, line, sha)
    let mut seen: HashMap<String, (String, u64, [u8; 32])> = HashMap::new();
    for (fi, path) in files.iter().enumerate() {
        let name = file_name(path);
        let mut rd = BufReader::new(File::open(path).map_err(|e| format!("{name}: {e}"))?);
        let (mut line, mut offset, mut rows) = (0u64, 0u64, 0u64);
        let mut whole = Vec::new();
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = rd.read_until(b'\n', &mut buf).map_err(|e| format!("{name}: {e}"))?;
            if n == 0 {
                break;
            }
            line += 1;
            let start = offset;
            offset += n as u64;
            whole.extend_from_slice(&buf);
            let raw = buf.strip_suffix(b"\n").unwrap_or(&buf);
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            if raw.iter().all(|c| c.is_ascii_whitespace()) {
                continue;
            }
            let note = |p: &mut Plan, what: &'static str| {
                p.notes.push(Note {
                    what,
                    file: name.clone(),
                    line,
                    sha: None,
                });
            };
            match parse_line(raw) {
                Err(Refusal::Bad) => {
                    p.counts[REFUSED_BAD] += 1;
                    note(&mut p, "refused_bad");
                }
                Err(Refusal::Oversize) => {
                    p.counts[OVERSIZE] += 1;
                    note(&mut p, "oversize");
                }
                Ok((meta, _body)) => {
                    let sha = sha256(raw);
                    if meta.ts >= cutoff {
                        p.counts[REFUSED_LATE] += 1;
                        note(&mut p, "refused_late");
                    } else if let Some(prev) = seen.get(&meta.source_msg_id) {
                        if prev.2 == sha {
                            p.counts[DUPLICATE] += 1;
                        } else {
                            // name both rows: the kept one and this one, each by file, line and sha
                            p.counts[CONFLICT] += 1;
                            let (pf, pl, ps) = (prev.0.clone(), prev.1, prev.2);
                            p.notes.push(Note {
                                what: "conflict_with",
                                file: pf,
                                line: pl,
                                sha: Some(ps),
                            });
                            p.notes.push(Note {
                                what: "conflict",
                                file: name.clone(),
                                line,
                                sha: Some(sha),
                            });
                        }
                    } else {
                        seen.insert(meta.source_msg_id.clone(), (name.clone(), line, sha));
                        p.counts[STORED] += 1;
                        rows += 1;
                        p.kept.push(Kept {
                            meta,
                            file: fi,
                            line,
                            offset: start,
                            len: raw.len() as u64,
                            sha,
                        });
                    }
                }
            }
        }
        p.files.push((name, sha256(&whole), rows));
        if p.counts[STORED] > MAX_IMPORT_ROWS {
            return Err("more rows than MAX_IMPORT_ROWS".into());
        }
    }
    // the fixed order: (ts, file name, line); files were read in name order so file index orders names
    p.kept.sort_by_key(|a| (a.meta.ts, a.file, a.line));
    Ok(p)
}

/// The auditor public key from a COSE_Key file, checked against the pinned key id.
pub fn load_auditor(cose: &[u8], expect_akid: &[u8; 16]) -> Result<(Vec<u8>, [u8; 16]), String> {
    let pk = parse_xwing(cose).map_err(|_| "auditor key: not an X-Wing COSE_Key".to_string())?;
    let akid = kid_of(&cose_key_xwing(&pk));
    if &akid != expect_akid {
        return Err("auditor key does not match the pinned akid".into());
    }
    Ok((pk, akid))
}

/// Seal one body: canonical `[enc, ct]`.
pub fn seal_body(
    pk: &[u8],
    bus_id: &str,
    akid: &[u8; 16],
    id: &[u8; 32],
    sha: &[u8; 32],
    body: &[u8],
    eseed: &[u8; ESEED_LEN],
) -> Result<Vec<u8>, String> {
    let aad = body_aad(id, sha).map_err(|e| e.to_string())?;
    let (enc, ct) = seal::<Kem>(pk, &body_info(bus_id, akid), &aad, body, eseed).map_err(|e| format!("seal: {e}"))?;
    canonical::encode(&Value::Array(vec![Value::Bytes(enc), Value::Bytes(ct)])).map_err(|e| e.to_string())
}

/// Second pass: re-read each kept line, seal it, chain it, write `rows.bin` (`u32` BE length ‖
/// canonical row) and return the manifest. The staged file holds ciphertext only.
pub fn stage(
    files: &[PathBuf],
    plan: &Plan,
    bus_id: &str,
    cutoff: u64,
    pk: &[u8],
    akid: &[u8; 16],
    rows_out: &mut impl std::io::Write,
) -> Result<Manifest, String> {
    let mut handles: HashMap<usize, File> = HashMap::new();
    let mut head: Option<[u8; 32]> = None;
    for (seq, k) in plan.kept.iter().enumerate() {
        let f = match handles.entry(k.file) {
            std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(File::open(&files[k.file]).map_err(|e| format!("{}: {e}", file_name(&files[k.file])))?)
            }
        };
        let name = file_name(&files[k.file]);
        let mut raw = vec![0u8; k.len as usize];
        f.seek(SeekFrom::Start(k.offset)).map_err(|e| format!("{name}: {e}"))?;
        f.read_exact(&mut raw).map_err(|e| format!("{name}: {e}"))?;
        // the file changed under us: refuse rather than seal something else
        if sha256(&raw) != k.sha {
            return Err(format!("{name}:{}: changed since the first pass", k.line));
        }
        let (meta, mut body) = parse_line(&raw).map_err(|_| format!("{name}:{}: unreadable on second pass", k.line))?;
        let id = import_id(&meta.source_msg_id);
        let mut eseed = [0u8; ESEED_LEN];
        getrandom::fill(&mut eseed).map_err(|e| format!("rng: {e}"))?;
        let sealed = seal_body(pk, bus_id, akid, &id, &k.sha, &body, &eseed);
        zeroize_all(&mut body, &mut eseed);
        let row = ImportRow {
            import_id: id,
            source_file: name.clone(),
            source_line: k.line,
            source_sha256: k.sha,
            ts: meta.ts,
            from: meta.from,
            to: meta.to,
            kind: meta.kind,
            order: meta.order,
            ask: meta.ask,
            source_msg_id: meta.source_msg_id,
            body_ct: sealed.map_err(|e| format!("{name}:{}: {e}", k.line))?,
            akid: *akid,
            seq: seq as u64,
        };
        let bytes = row.canonical().map_err(|e| e.to_string())?;
        head = Some(chain_next(head.as_ref(), &bytes));
        rows_out
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .map_err(|e| e.to_string())?;
        rows_out.write_all(&bytes).map_err(|e| e.to_string())?;
    }
    Ok(Manifest {
        bus_id: bus_id.to_string(),
        akid: *akid,
        cutoff,
        count: plan.kept.len() as u64,
        head: head.ok_or("nothing to import")?,
        files: plan.files.clone(),
        counts: plan.counts,
    })
}

fn zeroize_all(body: &mut Vec<u8>, eseed: &mut [u8; ESEED_LEN]) {
    use zeroize::Zeroize;
    body.zeroize();
    eseed.zeroize();
}

/// Split `rows.bin` back into canonical rows (what the admin client uploads, 64 at a time).
pub fn read_rows(mut bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use plasma_core_proto::import::manifest_hash;

    fn line(ts: &str, id: &str, body: &str) -> String {
        format!(
            r#"{{"ts":{ts},"from":"a","to":"b","kind":"k","msg_id":"{id}","order":"o1","ask":null,"body":"{body}"}}"#
        )
    }

    fn dir(tag: &str, files: &[(&str, Vec<String>)]) -> (PathBuf, Vec<PathBuf>) {
        let d = std::env::temp_dir().join(format!("plasma-core-import-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for (n, ls) in files {
            std::fs::write(d.join(n), ls.join("\n") + "\n").unwrap();
        }
        let l = list_files(&d).unwrap();
        (d, l)
    }

    #[test]
    fn rfc3339_and_numbers_give_seconds() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2026-12-16T18:28:00Z"), Some(1_797_445_680));
        assert_eq!(parse_rfc3339("2026-12-16T13:28:00-05:00"), Some(1_797_445_680));
        assert_eq!(parse_rfc3339("2026-12-16T18:28:00.250Z"), Some(1_797_445_680));
        assert_eq!(parse_rfc3339("nope"), None);
        // out-of-range clock fields and offsets are no time
        assert_eq!(parse_rfc3339("2026-12-16T24:00:00Z"), None);
        assert_eq!(parse_rfc3339("2026-12-16T12:60:00Z"), None);
        assert_eq!(parse_rfc3339("2026-12-16T12:00:61Z"), None);
        assert_eq!(parse_rfc3339("2026-12-16T12:00:00+24:00"), None);
        assert_eq!(parse_rfc3339("2026-12-16T12:00:00+05:60"), None);
        let v: serde_json::Value = serde_json::json!(1_797_445_680_000u64);
        assert_eq!(ts_of(&v), Some(1_797_445_680));
    }

    #[test]
    fn a_bad_or_oversize_line_is_refused() {
        assert_eq!(parse_line(b"not json").unwrap_err(), Refusal::Bad);
        assert_eq!(parse_line(br#"{"ts":1}"#).unwrap_err(), Refusal::Bad);
        let big = line("5", "m", &"x".repeat(MAX_IMPORT_BODY + 1));
        assert_eq!(parse_line(big.as_bytes()).unwrap_err(), Refusal::Oversize);
        let (m, b) = parse_line(line("5", "m1", "hi").as_bytes()).unwrap();
        assert_eq!(
            (m.ts, m.source_msg_id.as_str(), m.order.as_deref(), m.ask),
            (5, "m1", Some("o1"), None)
        );
        assert_eq!(b, b"hi");
    }

    #[test]
    fn dedupe_conflict_late_and_order() {
        let a = vec![
            line("30", "m3", "c"),
            line("10", "m1", "a"),
            line("20", "m2", "b"),
            line("20", "m2", "b"), // duplicate: same bytes
            "garbage".to_string(),
            line("999", "m9", "late"),
        ];
        let b = vec![line("10", "m1", "different"), line("5", "m0", "z")]; // conflict + earliest
        let (d, files) = dir("plan", &[("a.jsonl", a), ("b.jsonl", b)]);
        let p = plan(&files, 100).unwrap();
        // stored, duplicate, conflict, refused_late, refused_bad, oversize
        assert_eq!(p.counts, [4, 1, 1, 1, 1, 0]);
        let ids: Vec<&str> = p.kept.iter().map(|k| k.meta.source_msg_id.as_str()).collect();
        assert_eq!(ids, ["m0", "m1", "m2", "m3"]);
        assert_eq!(p.files.len(), 2);
        assert!(
            p.notes
                .iter()
                .any(|n| n.what == "conflict" && n.file == "b.jsonl" && n.line == 1)
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_label_the_bus_would_refuse_is_refused_here() {
        let mk = |from: &str, to: &str, kind: &str| {
            serde_json::json!({"ts": 5, "from": from, "to": to, "kind": kind, "msg_id": "m", "body": "b"}).to_string()
        };
        assert!(parse_line(mk("a", "b", "c").as_bytes()).is_ok());
        assert_eq!(
            parse_line(mk("a\u{e9}", "b", "c").as_bytes()).unwrap_err(),
            Refusal::Bad
        );
        assert_eq!(parse_line(mk("a", "b\tx", "c").as_bytes()).unwrap_err(), Refusal::Bad);
        assert_eq!(
            parse_line(mk("a", "b", &"k".repeat(129)).as_bytes()).unwrap_err(),
            Refusal::Bad
        );
    }

    #[test]
    fn a_conflict_names_both_rows_with_their_shas() {
        let a = vec![line("10", "m1", "first")];
        let b = vec![line("20", "m1", "second")];
        let (d, files) = dir("conf", &[("a.jsonl", a.clone()), ("b.jsonl", b.clone())]);
        let p = plan(&files, 100).unwrap();
        assert_eq!(p.counts[CONFLICT], 1);
        let sha_of = |l: &String| Some(sha256(l.as_bytes()));
        let kept = p.notes.iter().find(|n| n.what == "conflict_with").unwrap();
        let dropped = p.notes.iter().find(|n| n.what == "conflict").unwrap();
        assert_eq!((kept.file.as_str(), kept.line, kept.sha), ("a.jsonl", 1, sha_of(&a[0])));
        assert_eq!(
            (dropped.file.as_str(), dropped.line, dropped.sha),
            ("b.jsonl", 1, sha_of(&b[0]))
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn staged_rows_chain_and_hold_no_plaintext() {
        let (d, files) = dir(
            "stage",
            &[(
                "a.jsonl",
                vec![line("10", "m1", "SECRETWORDS"), line("20", "m2", "other")],
            )],
        );
        let p = plan(&files, 100).unwrap();
        // a throwaway public key is not available without the key crate's keygen; the check here is
        // the structure, so use the mint's own key shape through the COSE path when it can be built
        let Some((pk, akid)) = test_key() else {
            let _ = std::fs::remove_dir_all(d);
            return;
        };
        let mut out = Vec::new();
        let m = stage(&files, &p, "bus", 100, &pk, &akid, &mut out).unwrap();
        assert_eq!(m.count, 2);
        assert!(!out.windows(11).any(|w| w == b"SECRETWORDS"));
        let rows = read_rows(&out).unwrap();
        assert_eq!(rows.len(), 2);
        let mut head = None;
        for (i, r) in rows.iter().enumerate() {
            let row = ImportRow::parse(r).unwrap();
            assert_eq!(row.seq, i as u64);
            head = Some(chain_next(head.as_ref(), r));
        }
        assert_eq!(head, Some(m.head));
        assert_eq!(
            manifest_hash(&m.canonical().unwrap()),
            manifest_hash(&m.canonical().unwrap())
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_changed_file_is_refused_on_the_second_pass() {
        let (d, files) = dir("chg", &[("a.jsonl", vec![line("10", "m1", "a")])]);
        let p = plan(&files, 100).unwrap();
        std::fs::write(&files[0], line("10", "m1", "b") + "\n").unwrap();
        let Some((pk, akid)) = test_key() else {
            let _ = std::fs::remove_dir_all(d);
            return;
        };
        let e = stage(&files, &p, "bus", 100, &pk, &akid, &mut Vec::new()).unwrap_err();
        assert!(e.contains("changed since"));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_wrong_pin_is_refused() {
        assert!(load_auditor(b"junk", &[0u8; 16]).is_err());
    }

    /// A throwaway X-Wing key pair for the structural tests: (decapsulation seed, public key, akid).
    fn keys() -> ([u8; 32], Vec<u8>, [u8; 16]) {
        use plasma_core_crypto::kem::HybridKem;
        let (dk, pk) = <Kem as HybridKem>::keygen_derand(&[7u8; 32]);
        let akid = kid_of(&cose_key_xwing(&pk));
        (*dk, pk, akid)
    }

    fn test_key() -> Option<(Vec<u8>, [u8; 16])> {
        let (_, pk, akid) = keys();
        Some((pk, akid))
    }

    #[test]
    fn a_sealed_body_opens_only_with_its_own_row_bound_aad() {
        let (dk, pk, akid) = keys();
        let id = import_id("m1");
        let sha = [9u8; 32];
        let ct = seal_body(&pk, "bus", &akid, &id, &sha, b"hello", &[3u8; ESEED_LEN]).unwrap();
        let v: Value = ciborium::de::from_reader(ct.as_slice()).unwrap();
        let Value::Array(a) = v else { panic!("not an array") };
        let (Value::Bytes(enc), Value::Bytes(c)) = (&a[0], &a[1]) else {
            panic!("not bytes")
        };
        let info = body_info("bus", &akid);
        let open = |aad: &[u8]| plasma_core_crypto::seal::open::<Kem>(&dk, enc, &info, aad, c);
        assert_eq!(open(&body_aad(&id, &sha).unwrap()).unwrap(), b"hello");
        assert!(open(&body_aad(&import_id("m2"), &sha).unwrap()).is_err());
        assert!(open(&body_aad(&id, &[8u8; 32]).unwrap()).is_err());
    }
}
