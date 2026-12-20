// SPDX-License-Identifier: AGPL-3.0-only

//! `key-lines`: what a key file holds, said in lines that are safe to print and to compare.
//!
//! A-135 item 1. A ceremony used to check a Secret by reading it back. Nothing here needs that:
//! a Job that makes a key or mounts one prints these lines, and every check is a comparison of
//! lines with lines, or of lines with the bus's public variables.
//!
//! A line is one of:
//! * `file LABEL bytes=N sha256=H`: the length and the SHA-256 of a private file, byte for byte.
//!   Every such file holds at least one 32-byte seed from the OS, so the hash gives nothing
//!   away; it is the same number `sha256sum` prints where the file was made.
//! * a fact, `KEY VALUE`, that is public by construction: the bus id, the bootstrap pin, a key
//!   id (a hash of a public key), the checkpoint verifier key, the ledger's public key.
//!
//! The same facts are worked out from the public side ([`public_of`], from `bus-vars.env`: the
//! pin and the signed bootstrap entries, verified the way the bus verifies them). So "is the
//! Secret the Job mounts the key the bus trusts" is `kid NAME ...` from the Job's log equal to
//! `kid NAME ...` from the public file, and no key is read by anybody.
//!
//! No error from this module quotes a byte of a private file: a parse error is a line and a
//! column, a bad key file is a length.

use super::{ADMIN_NAMES, Id, Identities, R, identity, master_of, parse_admins};
use ed25519_dalek::SigningKey;
use plasma_core_proto::checkpoint::{self, Known};
use plasma_core_proto::registry::{self, AdminSet};
use plasma_core_proto::{IdentityStatus, svc};

/// Facts in the order they were found. A fact stated twice must be stated the same way.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Facts(Vec<(String, String)>);

impl Facts {
    fn put(&mut self, key: impl Into<String>, value: impl Into<String>) -> R<()> {
        let (key, value) = (key.into(), value.into());
        match self.get(&key) {
            Some(old) if old == value => Ok(()),
            Some(_) => Err(format!("two of the files disagree on `{key}`")),
            None => {
                self.0.push((key, value));
                Ok(())
            }
        }
    }
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
    pub fn lines(&self) -> Vec<String> {
        self.0.iter().map(|(k, v)| format!("{k} {v}")).collect()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

fn kid_value(sig: &[u8; 16], kem: Option<&[u8; 16]>) -> String {
    match kem {
        Some(kem) => format!("sig={} kem={}", hex::encode(sig), hex::encode(kem)),
        None => format!("sig={}", hex::encode(sig)),
    }
}

fn id_value(id: &Id) -> String {
    kid_value(&id.kid, Some(&registry::kid_of(&id.kem_cose)))
}

pub(super) fn checkpoint_key_of(name: &str, seed: &[u8; 32]) -> String {
    checkpoint::verifier_key(&Known {
        name: name.to_string(),
        pubkey: SigningKey::from_bytes(seed).verifying_key().to_bytes(),
        sig_type: checkpoint::SIG_TYPE_ED25519,
    })
}

// ---- the public side -------------------------------------------------------------------------

/// What a bus's public variables establish, once the bootstrap entries are verified from the pin.
#[derive(Debug)]
pub struct Public {
    pub bus_id: String,
    pub pin: [u8; 32],
    pub facts: Facts,
    /// The admin sets of the bootstrap chain, oldest first; never empty.
    pub sets: Vec<AdminSet>,
    pub auditors: Vec<String>,
    pub checkpoint: Known,
    /// The signed bootstrap entries, by subject, in the order given.
    pub entries: Vec<(String, Vec<Vec<u8>>)>,
    /// Every key the entries give an identity, whatever its state: `(name, kid, public key)`.
    pub kids: Vec<(String, [u8; 16], Vec<u8>)>,
}

fn var<'a>(text: &'a str, key: &str) -> R<&'a str> {
    let prefix = format!("{key}=");
    let mut found = text.lines().filter_map(|l| l.strip_prefix(prefix.as_str()));
    let first = found.next().ok_or_else(|| format!("the public file has no {key}"))?;
    if found.next().is_some() {
        return Err(format!("the public file has {key} twice"));
    }
    if first.is_empty() || first != first.trim() {
        return Err(format!("the public file's {key} is empty or padded"));
    }
    Ok(first)
}

/// Read `bus-vars.env` and verify it: the admin chain from the pin, then every other entry
/// under those admins. A file that does not verify establishes nothing and is an error.
pub fn public_of(text: &str) -> R<Public> {
    let bus_id = var(text, "bus_id")?.to_string();
    let pin_hex = var(text, "bootstrap_pin")?;
    if pin_hex.len() != 64 {
        return Err("the public file's bootstrap_pin is not 64 hex characters".into());
    }
    let pin = plasma_core_proto::hex32(pin_hex).ok_or("the public file's bootstrap_pin is not hex")?;
    let auditors: Vec<String> = var(text, "auditors")?.split(',').map(str::to_string).collect();
    let checkpoint_text = var(text, "checkpoint_key")?;
    let checkpoint = checkpoint::parse_verifier_key(checkpoint_text)
        .map_err(|e| format!("the public file's checkpoint_key: {e}"))?;

    let mut entries: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
    for (n, h) in var(text, "bootstrap_entries")?.split(',').enumerate() {
        let bytes = hex::decode(h).map_err(|_| format!("bootstrap entry {n} is not hex"))?;
        let (_, entry) = registry::parse_entry(&bytes).map_err(|e| format!("bootstrap entry {n}: {e}"))?;
        match entries.iter_mut().find(|(s, _)| *s == entry.subject) {
            Some((_, chain)) => chain.push(bytes),
            None => entries.push((entry.subject, vec![bytes])),
        }
    }
    let admin_chain = entries
        .iter()
        .find(|(s, _)| s == registry::SUBJECT_ADMINS)
        .map(|(_, c)| c.as_slice())
        .ok_or("the bootstrap entries hold no admin set")?;
    let sets = registry::verify_admins_chain(admin_chain, &pin, &bus_id)
        .map_err(|e| format!("the admin entries do not verify from the pin: {e}"))?;
    let current = sets.last().ok_or("the bootstrap entries establish no admin set")?;

    let mut facts = Facts::default();
    facts.put("bus", bus_id.as_str())?;
    facts.put("pin", hex::encode(pin))?;
    facts.put("admin-threshold", format!("{} of {}", current.t, current.members.len()))?;
    for (name, kid, _) in &current.members {
        facts.put(format!("admin {name}"), kid_value(kid, None))?;
    }
    let mut kids = Vec::new();
    for (subject, chain) in &entries {
        if subject == registry::SUBJECT_ADMINS {
            continue;
        }
        if svc::Kind::of(subject).is_some() {
            svc::verify_record_chain(subject, chain, &sets, &bus_id).map_err(|e| format!("{subject}: {e}"))?;
            facts.put(format!("record {subject}"), format!("entries={}", chain.len()))?;
            continue;
        }
        let st =
            registry::verify_subject_chain(subject, chain, &sets, &bus_id).map_err(|e| format!("{subject}: {e}"))?;
        kids.extend(st.keys.iter().map(|k| (subject.clone(), k.kid, k.public.clone())));
        match (st.status, st.current_sig()) {
            (IdentityStatus::Active, Some(sig)) => {
                facts.put(
                    format!("kid {subject}"),
                    kid_value(&sig.kid, st.current_kem().map(|k| &k.kid)),
                )?;
            }
            (status, _) => facts.put(format!("not-active {subject}"), format!("{status:?}").to_lowercase())?,
        }
    }
    facts.put("auditors", auditors.join(","))?;
    facts.put("checkpoint-key", checkpoint_text)?;
    Ok(Public {
        bus_id,
        pin,
        facts,
        sets,
        auditors,
        checkpoint,
        entries,
        kids,
    })
}

// ---- the private side ------------------------------------------------------------------------

/// The bytes of the private files a run was given. Any may be missing.
#[derive(Default)]
pub struct Files {
    pub identities: Option<Vec<u8>>,
    pub admins: Option<Vec<u8>>,
    pub ledger_key: Option<Vec<u8>>,
    pub note_key: Option<Vec<u8>>,
    pub auditor_master: Option<Vec<u8>>,
}

/// What the private files hold, as lines.
#[derive(Debug, Default)]
pub struct Held {
    /// One `file ...` line per file given.
    pub files: Vec<String>,
    pub facts: Facts,
    /// The admin keys held: `(name, kid)`.
    pub admins: Vec<(String, [u8; 16])>,
    pub auditor: Option<String>,
}

fn file_line(label: &str, bytes: &[u8]) -> String {
    format!(
        "file {label} bytes={} sha256={}",
        bytes.len(),
        hex::encode(plasma_core_crypto::sha256(bytes))
    )
}

/// A key file is exactly the key: 64 hex characters and nothing after. `kubectl create secret
/// --from-file` keeps every byte, and a trailing newline in one refused every request once.
fn hex_key(bytes: &[u8], what: &str) -> R<[u8; 32]> {
    if bytes.len() != 64 {
        let newline = if bytes.len() == 65 && bytes.ends_with(b"\n") {
            " (it ends in a newline)"
        } else {
            ""
        };
        return Err(format!(
            "{what} is {} bytes{newline}; it must be exactly 64 hex characters",
            bytes.len()
        ));
    }
    std::str::from_utf8(bytes)
        .ok()
        .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(plasma_core_proto::hex32)
        .ok_or_else(|| format!("{what} is 64 bytes that are not hex"))
}

fn text<'a>(bytes: &'a [u8], what: &str) -> R<&'a str> {
    std::str::from_utf8(bytes).map_err(|_| format!("{what} is not text"))
}

/// An identities file, with an error that never quotes it.
pub fn parse_identities(text: &str) -> R<Identities> {
    serde_json::from_str(text).map_err(|e| format!("not an identities file (line {}, column {})", e.line(), e.column()))
}

/// The lines of the files given. `public` only supplies what a lone file cannot say for itself:
/// the bus an admin masters file must be bound to, the checkpoint key's name, the auditor's name.
pub fn held(f: &Files, public: Option<&Public>) -> R<Held> {
    let mut h = Held::default();
    let seed = |s: &String, what: &str| {
        master_of(s).map_err(|_| format!("{what} in the identities file is not 32 bytes of hex"))
    };
    let ids = match &f.identities {
        Some(bytes) => Some(parse_identities(text(bytes, "the identities file")?)?),
        None => None,
    };
    if let (Some(ids), Some(bytes)) = (&ids, &f.identities) {
        h.files.push(file_line("identities", bytes));
        h.facts.put("bus", ids.bus_id.as_str())?;
        let pin = plasma_core_proto::hex32(&ids.pin).ok_or("the pin in the identities file is not 32 bytes of hex")?;
        h.facts.put("pin", hex::encode(pin))?;
        if let Some(a) = &ids.admins {
            for (name, master) in ADMIN_NAMES.iter().zip(a) {
                let id = identity(name, &seed(master, "an admin master")?);
                h.facts.put(format!("admin {name}"), kid_value(&id.kid, None))?;
                h.admins.push((name.to_string(), id.kid));
            }
        }
        let caller = identity(&ids.sender_name, &seed(&ids.sender, "the caller's master")?);
        h.facts.put(format!("kid {}", caller.name), id_value(&caller))?;
        for (name, master) in super::RECIPIENTS.iter().zip(&ids.recipients) {
            let id = identity(name, &seed(master, "a recipient's master")?);
            h.facts.put(format!("kid {name}"), id_value(&id))?;
        }
        let auditor = identity(&ids.auditor_name, &seed(&ids.auditor, "the auditor's master")?);
        h.facts.put(format!("kid {}", auditor.name), id_value(&auditor))?;
        h.auditor = Some(ids.auditor_name.clone());
        h.facts.put(
            "checkpoint-key",
            checkpoint_key_of(
                &ids.checkpoint_name,
                &seed(&ids.checkpoint_seed, "the checkpoint seed")?,
            ),
        )?;
        let ledger_pub = plasma_core_proto::hex32(&ids.ledger_pub)
            .ok_or("ledger_pub in the identities file is not 32 bytes of hex")?;
        h.facts.put("ledger-pub", hex::encode(ledger_pub))?;
    }
    if let Some(bytes) = &f.admins {
        let bus = ids
            .as_ref()
            .map(|i| i.bus_id.as_str())
            .or(public.map(|p| p.bus_id.as_str()))
            .ok_or("an admin masters file is bound to a bus: give --identities or --vars to say which")?;
        let masters = parse_admins(text(bytes, "the admin masters file")?, bus)
            .map_err(|e| format!("the admin masters file: {e}"))?;
        h.files.push(file_line("admin-masters", bytes));
        for (name, master) in ADMIN_NAMES.iter().zip(&masters) {
            let id = identity(name, &master_of(master)?);
            h.facts.put(format!("admin {name}"), kid_value(&id.kid, None))?;
            if !h.admins.iter().any(|(_, kid)| *kid == id.kid) {
                h.admins.push((name.to_string(), id.kid));
            }
        }
    }
    if let Some(bytes) = &f.ledger_key {
        let seed = hex_key(bytes, "the ledger key file")?;
        h.files.push(file_line("ledger-key", bytes));
        h.facts.put(
            "ledger-pub",
            hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()),
        )?;
    }
    if let Some(bytes) = &f.note_key {
        let seed = hex_key(bytes, "the checkpoint note key file")?;
        let name = ids
            .as_ref()
            .map(|i| i.checkpoint_name.as_str())
            .or(public.map(|p| p.checkpoint.name.as_str()))
            .ok_or("the checkpoint key has a name: give --identities or --vars to say which")?;
        h.files.push(file_line("checkpoint-note-key", bytes));
        h.facts.put("checkpoint-key", checkpoint_key_of(name, &seed))?;
    }
    if let Some(bytes) = &f.auditor_master {
        let master = hex_key(bytes, "the auditor master file")?;
        let name = match (&ids, public) {
            (Some(i), _) => i.auditor_name.clone(),
            (None, Some(p)) if p.auditors.len() == 1 => p.auditors[0].clone(),
            (None, Some(_)) => {
                return Err("the public file names several auditors: give --identities to say which".into());
            }
            (None, None) => return Err("the auditor has a name: give --identities or --vars to say which".into()),
        };
        h.files.push(file_line("auditor-master", bytes));
        h.facts
            .put(format!("kid {name}"), id_value(&identity(&name, &master)))?;
        h.auditor = Some(name);
    }
    Ok(h)
}

/// Hold the private side to the public side. Returns the lines to print and the differences;
/// any difference fails the run. Only two kinds of held fact may go unstated by the public
/// file, and are then said, not failed: a recipient's key (enrolled after bootstrap) and the
/// ledger's public key (in no variable; held to step 1's record by the step script). Any other
/// held fact the public file does not state fails (pair review B1: a caller renamed to a name the
/// bus does not know passed), and so does a held key whose identity is not active.
pub fn compare(held: &Held, public: &Public) -> (Vec<String>, Vec<String>) {
    let (mut out, mut bad) = (Vec::new(), Vec::new());
    for (k, v) in held.facts.iter() {
        match public.facts.get(k) {
            Some(p) if p == v => out.push(format!("ok {k}")),
            Some(p) => bad.push(format!("{k}: the files say `{v}`, the public file says `{p}`")),
            None => {
                let subject = k.strip_prefix("kid ");
                let state = subject.and_then(|s| public.facts.get(&format!("not-active {s}")));
                if let Some(state) = state {
                    bad.push(format!(
                        "{k}: the public file says this identity is {state}, not active"
                    ));
                } else if k == "ledger-pub" || subject.is_some_and(|s| super::RECIPIENTS.contains(&s)) {
                    out.push(format!("-- {k}: not stated by the public file"));
                } else {
                    bad.push(format!("{k}: the files hold it, the public file does not state it"));
                }
            }
        }
    }
    let current = public.sets.last().expect("a verified public side has an admin set");
    if !held.admins.is_empty() {
        let mut members = 0;
        for (name, kid) in &held.admins {
            if current.members.iter().any(|(_, k, _)| k == kid) {
                members += 1;
            } else {
                bad.push(format!(
                    "the admin key held as {name} is not in the bus's current admin set"
                ));
            }
        }
        if (members as u64) < current.t {
            bad.push(format!(
                "the files hold {members} of the bus's admins and the threshold is {}",
                current.t
            ));
        } else {
            out.push(format!(
                "ok the admin masters are {members} of the {} current admins (threshold {})",
                current.members.len(),
                current.t
            ));
        }
    }
    if let Some(a) = &held.auditor {
        if public.auditors.contains(a) {
            out.push(format!("ok {a} is an auditor of this bus"));
        } else {
            bad.push(format!("{a} is not in the public file's auditors"));
        }
    }
    (out, bad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    /// A real bootstrap into a directory of the test's own: OS seeds, removed at the end.
    fn boot(tag: &str, bus: &str, extra: &[&str]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("plasma-core-smoke-lines-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut args: Vec<String> = ["bootstrap", "--out", dir.to_str().unwrap(), "--bus-id", bus]
            .iter()
            .map(|s| s.to_string())
            .collect();
        args.extend(extra.iter().map(|s| s.to_string()));
        super::super::bootstrap(&args);
        dir
    }
    fn read(dir: &Path, name: &str) -> Vec<u8> {
        std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    }
    fn files(dir: &Path, admins: bool) -> Files {
        Files {
            identities: Some(read(dir, "smoke-identities.json")),
            admins: admins.then(|| read(dir, super::super::ADMINS_FILE)),
            ledger_key: Some(read(dir, "ledger-key.hex")),
            note_key: Some(read(dir, "checkpoint-note-key.hex")),
            auditor_master: Some(read(dir, "auditor-master.hex")),
        }
    }
    fn public(dir: &Path) -> Public {
        public_of(std::str::from_utf8(&read(dir, "bus-vars.env")).unwrap()).expect("the public file verifies")
    }
    /// Every seed a bootstrap directory holds, as the hex it is stored in.
    fn secrets(dir: &Path) -> Vec<String> {
        let mut out: Vec<String> = ["ledger-key.hex", "checkpoint-note-key.hex", "auditor-master.hex"]
            .iter()
            .map(|n| String::from_utf8(read(dir, n)).unwrap())
            .collect();
        let ids = parse_identities(std::str::from_utf8(&read(dir, "smoke-identities.json")).unwrap()).unwrap();
        out.extend([ids.sender, ids.auditor, ids.checkpoint_seed]);
        out.extend(ids.recipients);
        out.extend(ids.admins.into_iter().flatten());
        if let Ok(text) = std::fs::read_to_string(dir.join(super::super::ADMINS_FILE)) {
            out.extend(parse_admins(&text, "lines-bus").unwrap());
        }
        out
    }

    #[test]
    fn every_check_is_lines_against_public_material_and_no_line_holds_a_key() {
        let dir = boot(
            "split",
            "lines-bus",
            &[
                "--caller",
                "ops-caller",
                "--auditor",
                "ledger-auditor",
                "--split-admins",
            ],
        );
        let p = public(&dir);
        let h = held(&files(&dir, true), Some(&p)).expect("the files read");
        let (out, bad) = compare(&h, &p);
        assert!(bad.is_empty(), "{bad:?}");
        for want in [
            "ok bus",
            "ok pin",
            "ok admin admin0",
            "ok admin admin1",
            "ok kid ops-caller",
            "ok kid ledger-auditor",
            "ok checkpoint-key",
            "ok the admin masters are 2 of the 2 current admins (threshold 2)",
            "ok ledger-auditor is an auditor of this bus",
            "-- kid smoke-recipient-0: not stated by the public file",
            "-- ledger-pub: not stated by the public file",
        ] {
            assert!(out.iter().any(|l| l == want), "no line {want:?} in {out:?}");
        }

        // the file lines are what sha256sum and wc -c say where the file was made
        let key = read(&dir, "ledger-key.hex");
        let line = format!(
            "file ledger-key bytes=64 sha256={}",
            hex::encode(plasma_core_crypto::sha256(&key))
        );
        assert!(h.files.contains(&line), "{:?}", h.files);
        assert_eq!(h.files.len(), 5);

        // nothing printed, from either side, holds a seed
        let printed = [h.files.clone(), h.facts.lines(), p.facts.lines(), out]
            .concat()
            .join("\n");
        for s in secrets(&dir) {
            assert_eq!(s.len(), 64);
            assert!(!printed.contains(&s), "a seed is in the lines");
        }

        // the Job that only sends and reads mounts the identities file alone: same public facts,
        // and it says nothing of an admin
        let gate = held(
            &Files {
                identities: Some(read(&dir, "smoke-identities.json")),
                ..Files::default()
            },
            None,
        )
        .unwrap();
        assert!(gate.admins.is_empty());
        assert!(gate.facts.lines().iter().all(|l| !l.starts_with("admin ")));
        assert_eq!(gate.facts.get("kid ops-caller"), p.facts.get("kid ops-caller"));
        assert!(compare(&gate, &p).1.is_empty());

        // each key file alone, named by the public file, gives the same fact
        let alone = held(
            &Files {
                auditor_master: Some(read(&dir, "auditor-master.hex")),
                note_key: Some(read(&dir, "checkpoint-note-key.hex")),
                admins: Some(read(&dir, super::super::ADMINS_FILE)),
                ..Files::default()
            },
            Some(&p),
        )
        .unwrap();
        assert!(compare(&alone, &p).1.is_empty());
        assert_eq!(alone.facts.get("checkpoint-key"), p.facts.get("checkpoint-key"));
        // and without anything to name the bus or the key, it is refused rather than guessed
        for lone in [
            Files {
                admins: Some(read(&dir, super::super::ADMINS_FILE)),
                ..Files::default()
            },
            Files {
                note_key: Some(read(&dir, "checkpoint-note-key.hex")),
                ..Files::default()
            },
            Files {
                auditor_master: Some(read(&dir, "auditor-master.hex")),
                ..Files::default()
            },
        ] {
            assert!(held(&lone, None).unwrap_err().contains("--identities or --vars"));
        }
        std::fs::remove_dir_all(&dir).expect("the test cleans up its keys");
    }

    #[test]
    fn a_wrong_file_is_a_named_difference_and_never_a_quoted_key() {
        let a = boot("a", "lines-bus", &["--split-admins"]);
        let b = boot("b", "lines-bus", &["--split-admins"]);
        let (pa, pb) = (public(&a), public(&b));
        let all_secrets = [secrets(&a), secrets(&b)].concat();
        let clean = |text: &str| {
            for s in &all_secrets {
                assert!(!text.contains(s.as_str()), "a seed is in: {text}");
            }
        };

        // another bus's keys under the same bus id: every held fact differs from the public one
        let h = held(&files(&b, true), Some(&pa)).unwrap();
        let (_, bad) = compare(&h, &pa);
        let bad_text = bad.join("\n");
        for part in [
            "pin:",
            "kid smoke-sender:",
            "kid smoke-auditor:",
            "checkpoint-key:",
            "admin admin0:",
            "threshold",
        ] {
            assert!(bad_text.contains(part), "no {part:?} in {bad_text}");
        }
        clean(&bad_text);
        assert!(compare(&held(&files(&b, true), Some(&pb)).unwrap(), &pb).1.is_empty());

        // one file from the other bootstrap among the right ones: the files disagree
        let mut mixed = files(&a, true);
        mixed.ledger_key = Some(read(&b, "ledger-key.hex"));
        let e = held(&mixed, Some(&pa)).unwrap_err();
        assert!(e.contains("disagree on `ledger-pub`"), "{e}");
        clean(&e);
        let mut mixed = files(&a, true);
        mixed.auditor_master = Some(read(&b, "auditor-master.hex"));
        assert!(
            held(&mixed, Some(&pa))
                .unwrap_err()
                .contains("disagree on `kid smoke-auditor`")
        );
        let mut mixed = files(&a, true);
        mixed.admins = Some(read(&b, super::super::ADMINS_FILE));
        // a split bootstrap's identities file names no admin, so the files cannot disagree with
        // each other here: it is the public file that says these are not this bus's admins
        let (_, bad) = compare(&held(&mixed, Some(&pa)).unwrap(), &pa);
        let bad_text = bad.join("\n");
        assert!(bad_text.contains("admin admin0:"), "{bad_text}");
        assert!(bad_text.contains("is not in the bus's current admin set"), "{bad_text}");
        assert!(
            bad_text.contains("hold 0 of the bus's admins and the threshold is 2"),
            "{bad_text}"
        );
        clean(&bad_text);

        // the newline that once refused every request, and other files that are not the key
        let mut newline = read(&a, "ledger-key.hex");
        newline.push(b'\n');
        let mut f = files(&a, true);
        f.ledger_key = Some(newline);
        let e = held(&f, None).unwrap_err();
        assert!(e.contains("65 bytes (it ends in a newline)"), "{e}");
        clean(&e);
        let mut f = files(&a, true);
        f.note_key = Some(vec![b'z'; 64]);
        assert!(held(&f, None).unwrap_err().contains("not hex"));
        let mut f = files(&a, true);
        f.identities = Some(read(&a, "ledger-key.hex"));
        let e = held(&f, None).unwrap_err();
        assert!(e.contains("not an identities file"), "{e}");
        clean(&e);
        // an admin masters file of another bus id is refused before a key is derived from it
        let c = boot("c", "other-bus", &["--split-admins"]);
        let mut f = files(&a, true);
        f.admins = Some(read(&c, super::super::ADMINS_FILE));
        let e = held(&f, None).unwrap_err();
        assert!(e.contains("other-bus"), "{e}");

        for d in [a, b, c] {
            std::fs::remove_dir_all(&d).expect("the test cleans up its keys");
        }
    }

    #[test]
    fn a_public_file_that_does_not_verify_establishes_nothing() {
        let dir = boot("pub", "lines-bus", &[]);
        let vars = String::from_utf8(read(&dir, "bus-vars.env")).unwrap();
        let p = public_of(&vars).unwrap();
        assert_eq!(p.facts.get("bus"), Some("lines-bus"));
        assert_eq!(p.facts.get("admin-threshold"), Some("2 of 2"));
        assert_eq!(p.facts.get("auditors"), Some("smoke-auditor"));
        // the one-file form: the identities file alone holds the admins, and they are the bus's
        let h = held(&files(&dir, false), None).unwrap();
        let (out, bad) = compare(&h, &p);
        assert!(bad.is_empty(), "{bad:?}");
        assert!(out.iter().any(|l| l.starts_with("ok the admin masters are 2 of the 2")));

        let pin = p.facts.get("pin").unwrap().to_string();
        let other_pin = "0".repeat(64);
        assert!(
            public_of(&vars.replace(&pin, &other_pin))
                .unwrap_err()
                .contains("do not verify from the pin")
        );
        assert!(public_of(&vars.replace("bus_id=lines-bus", "bus_id=other")).is_err());
        // one bit of the caller's entry
        let entries = var(&vars, "bootstrap_entries").unwrap();
        let caller = entries.split(',').nth(1).unwrap();
        let mut bytes = hex::decode(caller).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(public_of(&vars.replace(caller, &hex::encode(bytes))).is_err());
        // a variable missing, doubled or padded
        assert!(
            public_of(&vars.replace("auditors=", "auditor="))
                .unwrap_err()
                .contains("no auditors")
        );
        assert!(
            public_of(&format!("{vars}bus_id=lines-bus\n"))
                .unwrap_err()
                .contains("twice")
        );
        assert!(public_of(&vars.replace("bus_id=lines-bus", "bus_id=lines-bus ")).is_err());
        std::fs::remove_dir_all(&dir).expect("the test cleans up its keys");
    }
}
