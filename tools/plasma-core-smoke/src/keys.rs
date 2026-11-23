// SPDX-License-Identifier: AGPL-3.0-only

//! S1 key files (A-120 stage 1, ceremony §3): `keygen` writes one, `enrol --self` and
//! `call --keys --as` read one. security's conditions C1-C7 (590ffcd7) are the contract here:
//!
//! * C1/C2: FILE is `<root>/DIR/NAME`, depth one, never a string prefix: no `..` or `.`, and
//!   the path's grandparent must resolve to the root. DIR is then opened *from a descriptor on
//!   the root* (`O_PATH|O_NOFOLLOW`) and judged on that descriptor (`fstat`): a real directory,
//!   not a symlink, owned by us at 0700 or tighter. NAME is opened with `openat` on DIR's
//!   descriptor, so no path component can be swapped between the check and the open (engineer
//!   M1, security LOW-1). A write is `O_CREAT|O_EXCL|O_NOFOLLOW` at 0600, so a planted file or
//!   symlink at FILE fails. A read is `O_NOFOLLOW|O_NONBLOCK` (a planted FIFO cannot block),
//!   then `fstat` on that same descriptor: a regular file, ours, mode exactly 0600, else refused.
//! * C3: a [`Seed`] prints as `<redacted>` and is zeroized on drop. A parse error names the
//!   file and the field, never a byte of its value: the JSON is read as a `Value` (whose
//!   syntax errors carry only a line and column), and every field is judged by hand.
//! * C6: the `/dev/shm` root is a parameter only so tests can pass a temporary one. The
//!   binary passes [`SHM`], always: no env var, flag or feature changes it.
//! * C7: one file per run, `audit-reader` alone in its own file.
//!
//! Seeds come from the OS, two per identity (signing, KEM), never derived from one master.

use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The only root a key file may live under.
pub const SHM: &str = "/dev/shm";
/// The audit identity (ceremony §3): always in a file of its own (C7).
pub const AUDIT_READER: &str = "audit-reader";
/// The S1 identities a key file may hold.
pub const NAMES: [&str; 4] = ["s1-qa", "s1-agent", "s1-outsider", AUDIT_READER];
/// The file's `format`.
const FORMAT: &str = "plasma-core-smoke-keys";
/// Four identities of two seeds each fit in well under this; a bigger file is not ours.
const MAX_FILE: u64 = 16 * 1024;

type R<T> = Result<T, String>;

/// A 32-byte secret seed. Never printed, never cloned, wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Seed([u8; 32]);

impl Seed {
    fn random() -> R<Seed> {
        let mut s = Seed([0; 32]);
        getrandom::fill(&mut s.0).map_err(|_| "the OS gave no randomness".to_string())?;
        Ok(s)
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(test)]
    pub fn from_bytes(b: [u8; 32]) -> Seed {
        Seed(b)
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed(<redacted>)")
    }
}

impl fmt::Display for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// One identity's two seeds.
pub struct Keys {
    pub name: String,
    pub sig: Seed,
    pub kem: Seed,
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keys({}, <redacted>)", self.name)
    }
}

/// The names one file may hold: one to four S1 names, no repeats, `audit-reader` alone (C7).
pub fn check_names<S: AsRef<str>>(names: &[S]) -> R<()> {
    if names.is_empty() {
        return Err("no identity named".into());
    }
    for (i, n) in names.iter().enumerate() {
        let n = n.as_ref();
        if !NAMES.contains(&n) {
            return Err(format!("{n:?} is not an S1 identity (one of {})", NAMES.join(", ")));
        }
        if names[..i].iter().any(|m| m.as_ref() == n) {
            return Err(format!("{n} is named twice"));
        }
    }
    if names.len() > 1 && names.iter().any(|n| n.as_ref() == AUDIT_READER) {
        return Err(format!("{AUDIT_READER} goes in a file of its own (one file per run)"));
    }
    Ok(())
}

/// Fresh seeds for each name, from the OS.
pub fn generate<S: AsRef<str>>(names: &[S]) -> R<Vec<Keys>> {
    check_names(names)?;
    names
        .iter()
        .map(|n| {
            Ok(Keys {
                name: n.as_ref().to_string(),
                sig: Seed::random()?,
                kem: Seed::random()?,
            })
        })
        .collect()
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// C1: where a key file may be, already opened: DIR's descriptor and NAME in it.
struct At {
    dir: OwnedFd,
    name: std::ffi::OsString,
    /// `<canonical root>/DIR/NAME`, for messages and the caller.
    shown: PathBuf,
}

/// C1: judge `path` and open its parent from the root, depth one. With `create`, a missing
/// parent is made at 0700, under the root's descriptor.
fn checked_path(path: &Path, root: &Path, create: bool) -> R<At> {
    let shown = path.display();
    if !path.is_absolute() {
        return Err(format!("{shown}: must be an absolute path under {}/", root.display()));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(format!("{shown}: no `..` or `.` components"));
    }
    let (Some(name), Some(parent)) = (path.file_name(), path.parent()) else {
        return Err(format!("{shown}: names no file"));
    };
    let root = std::fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))?;
    let not_under = || {
        format!(
            "{shown}: not under {}/ at depth one (FILE is {}/DIR/NAME)",
            root.display(),
            root.display()
        )
    };
    let (Some(dir_name), Some(grand)) = (parent.file_name(), parent.parent()) else {
        return Err(not_under());
    };
    // only the user's intent: what is opened below is reached from the root's own descriptor
    if std::fs::canonicalize(grand).ok().as_deref() != Some(root.as_path()) {
        return Err(not_under());
    }
    let root_fd = rustix::fs::open(&root, OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
        .map_err(|e| format!("{}: {e}", root.display()))?;
    let p = root.join(dir_name);
    let pd = p.display();
    let open_dir = || {
        rustix::fs::openat(
            &root_fd,
            dir_name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    };
    let dir = match open_dir() {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) if create => {
            rustix::fs::mkdirat(&root_fd, dir_name, Mode::from_raw_mode(0o700)).map_err(|e| format!("{pd}: {e}"))?;
            open_dir().map_err(|e| format!("{pd}: {e}"))?
        }
        Err(e) => return Err(format!("{pd}: {e}")),
    };
    let st = rustix::fs::fstat(&dir).map_err(|e| format!("{pd}: {e}"))?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::Directory => {}
        FileType::Symlink => return Err(format!("{pd}: the parent is a symlink")),
        _ => return Err(format!("{pd}: the parent is not a directory")),
    }
    if st.st_uid != euid() {
        return Err(format!("{pd}: the parent is not owned by uid {}", euid()));
    }
    if st.st_mode & 0o077 != 0 {
        return Err(format!(
            "{pd}: the parent is mode {:o}; 0700 or tighter",
            st.st_mode & 0o7777
        ));
    }
    Ok(At {
        dir,
        name: name.to_os_string(),
        shown: p.join(name),
    })
}

/// `keygen`'s write: a new file only, at 0600, never over anything (C1).
pub fn write_new(path: &Path, root: &Path, keys: &[Keys]) -> R<PathBuf> {
    check_names(&keys.iter().map(|k| k.name.as_str()).collect::<Vec<_>>())?;
    let at = checked_path(path, root, true)?;
    write_at(&at, keys)?;
    Ok(at.shown)
}

fn write_at(at: &At, keys: &[Keys]) -> R<()> {
    let shown = at.shown.display();
    let fd = rustix::fs::openat(
        &at.dir,
        &at.name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| format!("{shown}: cannot create a new file: {e}"))?;
    // the umask can only take bits away; say the mode outright anyway
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o600)).map_err(|e| format!("{shown}: {e}"))?;
    let mut f = File::from(fd);
    let text = render(keys);
    if let Err(e) = f.write_all(text.as_bytes()).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = rustix::fs::unlinkat(&at.dir, &at.name, AtFlags::empty()); // ours: made a moment ago
        return Err(format!("{shown}: {e}"));
    }
    Ok(())
}

/// C2: read a key file, fail closed.
pub fn read(path: &Path, root: &Path) -> R<Vec<Keys>> {
    read_at(&checked_path(path, root, false)?)
}

fn read_at(at: &At) -> R<Vec<Keys>> {
    let shown = at.shown.display().to_string();
    let fd = rustix::fs::openat(
        &at.dir,
        &at.name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|e| format!("{shown}: cannot open (a symlink is refused): {e}"))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| format!("{shown}: {e}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!("{shown}: not a regular file"));
    }
    if st.st_uid != euid() {
        return Err(format!("{shown}: not owned by uid {}", euid()));
    }
    let mode = st.st_mode & 0o7777;
    if mode != 0o600 {
        return Err(format!("{shown}: mode {mode:o}; it must be exactly 600"));
    }
    let size = st.st_size as u64;
    if size > MAX_FILE {
        return Err(format!("{shown}: larger than {MAX_FILE} bytes"));
    }
    let bytes = read_sized(&mut File::from(fd), size as usize).map_err(|e| format!("{shown}: {e}"))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{shown}: not UTF-8 text"))?;
    parse(text, &shown)
}

/// Exactly `size` bytes (the fstat's), into a fixed buffer of `size + 1` that is never grown: a
/// regrow would free an unwiped copy (engineer L1). Filling the spare byte means the file grew
/// after the fstat, and ending short means it shrank: either way it changed, so refused.
fn read_sized(r: &mut impl Read, size: usize) -> R<Zeroizing<Vec<u8>>> {
    let cap = size + 1;
    let mut bytes = Zeroizing::new(vec![0u8; cap]);
    let mut n = 0;
    while n < cap {
        match r.read(&mut bytes[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    if n != size {
        return Err("changed size while being read".into());
    }
    bytes.truncate(n);
    Ok(bytes)
}

/// Every string in `v`, wiped: the parsed copy of the file held the seeds' hex too.
fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(m) => m.values_mut().for_each(wipe),
        _ => {}
    }
}

/// The file's text, judged field by field. Errors name `file` and the field, never a value.
pub fn parse(text: &str, file: &str) -> R<Vec<Keys>> {
    // A syntax error frees whatever partial `Value` serde built without wiping it; only a
    // complete parse is wiped below. Accepted: the bytes are still in `text`, which the caller
    // wipes, and the partial copies are freed heap, never printed.
    let mut v: Value = serde_json::from_str(text)
        .map_err(|e| format!("{file}: not JSON (line {}, column {})", e.line(), e.column()))?;
    let out = parse_value(&v, file);
    wipe(&mut v);
    out
}

fn only(m: &serde_json::Map<String, Value>, keys: &[&str], file: &str, at: &str) -> R<()> {
    for k in keys {
        if !m.contains_key(*k) {
            return Err(format!("{file}: {at}{k}: missing"));
        }
    }
    if m.len() != keys.len() {
        return Err(format!("{file}: {at}: only {} are allowed", keys.join(", ")));
    }
    Ok(())
}

fn seed_of(v: &Value, file: &str, at: &str) -> R<Seed> {
    let bad = || format!("{file}: {at}: not 32 bytes as 64 lowercase hex");
    let s = v.as_str().ok_or_else(bad)?;
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(bad());
    }
    let mut seed = Seed([0; 32]);
    hex::decode_to_slice(s, &mut seed.0).map_err(|_| bad())?;
    Ok(seed)
}

fn parse_value(v: &Value, file: &str) -> R<Vec<Keys>> {
    let top = v.as_object().ok_or_else(|| format!("{file}: not a JSON object"))?;
    only(top, &["v", "format", "identities"], file, "")?;
    if top["v"].as_u64() != Some(1) {
        return Err(format!("{file}: v: must be 1"));
    }
    if top["format"].as_str() != Some(FORMAT) {
        return Err(format!("{file}: format: must be {FORMAT:?}"));
    }
    let ids = top["identities"]
        .as_array()
        .ok_or_else(|| format!("{file}: identities: not an array"))?;
    if ids.is_empty() || ids.len() > NAMES.len() {
        return Err(format!("{file}: identities: one to {} entries", NAMES.len()));
    }
    let mut out = Vec::with_capacity(ids.len());
    for (i, e) in ids.iter().enumerate() {
        let at = format!("identities[{i}]");
        let m = e.as_object().ok_or_else(|| format!("{file}: {at}: not an object"))?;
        only(m, &["name", "sig_seed", "kem_seed"], file, &format!("{at}."))?;
        let name = match m["name"].as_str() {
            Some(n) if NAMES.contains(&n) => n.to_string(),
            _ => return Err(format!("{file}: {at}.name: not an S1 identity")),
        };
        out.push(Keys {
            sig: seed_of(&m["sig_seed"], file, &format!("{at}.sig_seed"))?,
            kem: seed_of(&m["kem_seed"], file, &format!("{at}.kem_seed"))?,
            name,
        });
    }
    check_names(&out.iter().map(|k| k.name.as_str()).collect::<Vec<_>>()).map_err(|e| format!("{file}: {e}"))?;
    Ok(out)
}

/// The file's bytes, in a buffer wiped on drop.
fn render(keys: &[Keys]) -> Zeroizing<String> {
    // sized up front, so it never regrows and frees an unwiped copy (engineer L1)
    let cap = 64 + FORMAT.len() + keys.iter().map(|k| k.name.len() + 192).sum::<usize>();
    let mut s = Zeroizing::new(String::with_capacity(cap));
    s.push_str("{\"v\":1,\"format\":\"");
    s.push_str(FORMAT);
    s.push_str("\",\"identities\":[");
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str("{\"name\":\"");
        s.push_str(&k.name); // one of NAMES: no character needs escaping
        s.push_str("\",\"sig_seed\":\"");
        s.push_str(&Zeroizing::new(hex::encode(&k.sig.0)));
        s.push_str("\",\"kem_seed\":\"");
        s.push_str(&Zeroizing::new(hex::encode(&k.kem.0)));
        s.push_str("\"}");
    }
    s.push_str("]}\n");
    debug_assert!(s.capacity() == cap, "render regrew its buffer");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A private directory standing in for `/dev/shm` (C6: the seam is this parameter only).
    struct Root(PathBuf);

    impl Root {
        fn new() -> Root {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).unwrap();
            let p = std::env::temp_dir().join(format!("smoke-keys-{}", hex::encode(b)));
            std::fs::create_dir(&p).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            Root(std::fs::canonicalize(p).unwrap())
        }

        /// A 0700 directory of ours under the root.
        fn dir(&self, name: &str) -> PathBuf {
            let d = self.0.join(name);
            std::fs::create_dir(&d).unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
            d
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn keys(names: &[&str]) -> Vec<Keys> {
        names
            .iter()
            .enumerate()
            .map(|(i, n)| Keys {
                name: n.to_string(),
                sig: Seed([0x10 + i as u8; 32]),
                kem: Seed([0x20 + i as u8; 32]),
            })
            .collect()
    }

    const SECRET_HEX: &str = "abababababababababababababababababababababababababababababababab";

    #[test]
    fn a_key_file_that_changed_size_while_read_is_refused() {
        let body = b"0123456789";
        let ok = read_sized(&mut &body[..], body.len()).unwrap();
        assert_eq!(&ok[..], body);
        // grew after the fstat: the spare byte fills
        let e = read_sized(&mut &body[..], body.len() - 1).unwrap_err();
        assert!(e.contains("changed size"), "{e}");
        // shrank after the fstat: the read ends short (NIT-K)
        let e = read_sized(&mut &body[..], body.len() + 1).unwrap_err();
        assert!(e.contains("changed size"), "{e}");
        let e = read_sized(&mut &b""[..], 1).unwrap_err();
        assert!(e.contains("changed size"), "{e}");
    }

    #[test]
    fn a_seed_never_prints() {
        let k = Keys {
            name: "s1-qa".into(),
            sig: Seed([0xab; 32]),
            kem: Seed([0xab; 32]),
        };
        for s in [format!("{k:?}"), format!("{:?}", k.sig), format!("{}", k.kem)] {
            assert!(!s.contains("abab") && !s.contains("171"), "{s}");
            assert!(s.contains("redacted"), "{s}");
        }
    }

    #[test]
    fn names_are_s1_ones_with_audit_reader_alone() {
        check_names(&["s1-qa", "s1-agent", "s1-outsider"]).unwrap();
        check_names(&[AUDIT_READER]).unwrap();
        assert!(check_names::<&str>(&[]).is_err());
        assert!(
            check_names(&["s1-qa", AUDIT_READER])
                .unwrap_err()
                .contains("of its own")
        );
        assert!(check_names(&["s1-qa", "s1-qa"]).unwrap_err().contains("twice"));
        assert!(check_names(&["smoke-sender"]).is_err());
        assert!(generate(&["s1-qa", AUDIT_READER]).is_err());
    }

    #[test]
    fn generated_seeds_are_fresh_and_two_per_identity() {
        let a = generate(&["s1-qa", "s1-agent"]).unwrap();
        let b = generate(&["s1-qa"]).unwrap();
        let all = [&a[0].sig, &a[0].kem, &a[1].sig, &a[1].kem, &b[0].sig];
        for (i, x) in all.iter().enumerate() {
            for y in &all[..i] {
                assert_ne!(x.bytes(), y.bytes());
            }
        }
    }

    #[test]
    fn a_rendered_file_parses_back() {
        let k = keys(&["s1-qa", "s1-agent", "s1-outsider"]);
        let back = parse(&render(&k), "f").unwrap();
        assert_eq!(back.len(), 3);
        for (x, y) in k.iter().zip(&back) {
            assert_eq!(x.name, y.name);
            assert_eq!(x.sig.bytes(), y.sig.bytes());
            assert_eq!(x.kem.bytes(), y.kem.bytes());
        }
    }

    #[test]
    fn a_parse_error_names_the_field_and_never_its_bytes() {
        let ok_id = |name: &str| format!(r#"{{"name":"{name}","sig_seed":"{SECRET_HEX}","kem_seed":"{SECRET_HEX}"}}"#);
        let file = |ids: &str| format!(r#"{{"v":1,"format":"plasma-core-smoke-keys","identities":[{ids}]}}"#);
        let near = &SECRET_HEX[..63]; // one short
        let upper = SECRET_HEX.to_uppercase();
        let cases = [
            (format!("{{\"v\":1,\"x\":\"{SECRET_HEX}"), "not JSON"),
            (
                file(&ok_id("s1-qa").replace(
                    &format!("\"sig_seed\":\"{SECRET_HEX}\""),
                    &format!("\"sig_seed\":\"{near}\""),
                )),
                "identities[0].sig_seed",
            ),
            (
                file(&ok_id("s1-qa").replace(
                    &format!("\"kem_seed\":\"{SECRET_HEX}\""),
                    &format!("\"kem_seed\":\"{upper}\""),
                )),
                "identities[0].kem_seed",
            ),
            (
                file(&ok_id("s1-qa").replace(
                    &format!("\"kem_seed\":\"{SECRET_HEX}\""),
                    &format!("\"kem_seed\":[\"{SECRET_HEX}\"]"),
                )),
                "identities[0].kem_seed",
            ),
            (file(&ok_id(SECRET_HEX)), "identities[0].name"),
            (
                file(&format!("{},{}", ok_id("s1-qa"), ok_id(AUDIT_READER))),
                "of its own",
            ),
            (
                file(&ok_id("s1-qa").replace("}", &format!(",\"extra\":\"{SECRET_HEX}\"}}"))),
                "identities[0]",
            ),
            (
                format!(
                    r#"{{"v":2,"format":"plasma-core-smoke-keys","identities":[{}]}}"#,
                    ok_id("s1-qa")
                ),
                "v: must be 1",
            ),
        ];
        for (text, want) in cases {
            let e = parse(&text, "/dev/shm/a120-s1/f.json").unwrap_err();
            assert!(e.starts_with("/dev/shm/a120-s1/f.json: "), "{e}");
            assert!(e.contains(want), "{want:?} not in {e}");
            assert!(!e.to_lowercase().contains("abab"), "an error echoed the seed: {e}");
        }
    }

    #[test]
    fn a_good_file_round_trips_at_0600() {
        let r = Root::new();
        let f = r.0.join("a120-s1").join("s1-identities.json"); // the parent is made at 0700
        let at = write_new(&f, &r.0, &keys(&["s1-qa", "s1-agent"])).unwrap();
        assert_eq!(at, f);
        let parent_mode = std::fs::metadata(f.parent().unwrap()).unwrap().permissions().mode();
        assert_eq!(parent_mode & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777, 0o600);
        let back = read(&f, &r.0).unwrap();
        assert_eq!(back[1].name, "s1-agent");
        assert_eq!(back[1].kem.bytes(), &[0x21; 32]);
        // never over an existing file
        let e = write_new(&f, &r.0, &keys(&["s1-qa"])).unwrap_err();
        assert!(e.contains("cannot create"), "{e}");
        assert_eq!(read(&f, &r.0).unwrap().len(), 2, "the first file is untouched");
    }

    #[test]
    fn a_path_is_judged_on_its_canonical_parent() {
        let r = Root::new();
        let other = Root::new(); // a private dir outside the root
        let d = r.dir("a120-s1");
        let k = keys(&["s1-qa"]);
        let refuse = |p: &Path, want: &str| {
            let e = write_new(p, &r.0, &k).unwrap_err();
            assert!(e.contains(want), "{want:?} not in {e}");
            let e = read(p, &r.0).unwrap_err();
            assert!(!e.is_empty());
        };
        refuse(Path::new("a120-s1/f.json"), "absolute");
        refuse(&d.join("..").join("a120-s1").join("f.json"), "`..`");
        refuse(&r.0.join("f.json"), "not under"); // the root itself is not a parent
        refuse(&other.0.join("f.json"), "not under");
        refuse(&other.0.join("new").join("f.json"), "not under"); // never made outside
        assert!(!other.0.join("new").exists());
        // a symlinked parent, even one pointing inside the root
        let link = r.0.join("link");
        std::os::unix::fs::symlink(&d, &link).unwrap();
        refuse(&link.join("f.json"), "symlink");
        // a symlink inside the root to a directory outside it, under a real parent
        let out = d.join("out");
        std::os::unix::fs::symlink(&other.0, &out).unwrap();
        refuse(&out.join("f.json"), "not under"); // and depth two, besides
        // a parent open to others
        let open = r.dir("open");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).unwrap();
        refuse(&open.join("f.json"), "0700 or tighter");
        // a parent that is a file
        let file = r.0.join("plain");
        std::fs::write(&file, b"x").unwrap();
        refuse(&file.join("f.json"), "not a directory");
        // depth two, even through a real 0700 directory of ours (engineer M1)
        let deeper = r.dir("a120-s1/deeper");
        refuse(&deeper.join("f.json"), "not under");
    }

    /// engineer M1: once judged, DIR is held by its descriptor. Swapping it for a symlink to a
    /// directory elsewhere before the open cannot move the file there.
    #[test]
    fn a_parent_swapped_after_the_check_does_not_move_the_file() {
        let r = Root::new();
        let other = Root::new();
        let d = r.dir("a120-s1");
        let at = checked_path(&d.join("k.json"), &r.0, false).unwrap();
        let moved = r.0.join("moved");
        std::fs::rename(&d, &moved).unwrap();
        std::os::unix::fs::symlink(&other.0, &d).unwrap();
        write_at(&at, &keys(&["s1-qa"])).unwrap();
        assert!(
            moved.join("k.json").exists(),
            "written in the directory that was judged"
        );
        assert!(!other.0.join("k.json").exists(), "never through the swapped-in symlink");
        assert_eq!(read_at(&at).unwrap()[0].name, "s1-qa");
    }

    #[test]
    fn render_is_sized_up_front() {
        let k = keys(&["s1-qa", "s1-agent", "s1-outsider"]);
        let s = render(&k);
        assert!(s.len() <= s.capacity());
        assert_eq!(parse(&s, "f").unwrap().len(), 3);
    }

    #[test]
    fn a_key_file_is_read_only_when_regular_ours_and_0600() {
        let r = Root::new();
        let d = r.dir("a120-s1");
        let f = d.join("k.json");
        write_new(&f, &r.0, &keys(&["s1-qa"])).unwrap();
        for mode in [0o640, 0o644, 0o400, 0o700, 0o4600] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            let e = read(&f, &r.0).unwrap_err();
            assert!(e.contains("exactly 600"), "{mode:o}: {e}");
        }
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        read(&f, &r.0).unwrap();
        // a symlink at FILE, to a good file: O_NOFOLLOW refuses it
        let link = d.join("link.json");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(read(&link, &r.0).unwrap_err().contains("symlink"));
        // and a write over that symlink fails too (O_EXCL)
        assert!(
            write_new(&link, &r.0, &keys(&["s1-qa"]))
                .unwrap_err()
                .contains("cannot create")
        );
        // a directory is not a key file
        let sub = r.dir("a120-s1/sub.json");
        assert!(read(&sub, &r.0).unwrap_err().contains("regular"));
        // too big
        let big = d.join("big.json");
        std::fs::write(&big, vec![b' '; MAX_FILE as usize + 1]).unwrap();
        std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read(&big, &r.0).unwrap_err().contains("larger"));
    }
}
