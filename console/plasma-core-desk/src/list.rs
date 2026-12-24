// SPDX-License-Identifier: AGPL-3.0-only

//! The device list: which passkeys may sign in, signed on the Mac with the operator's signing
//! key, numbered upward, with an end date (A-258 section 7).
//!
//! The list is a small text file, read strictly:
//!
//! ```text
//! plasma-core device list 1
//! number 7
//! signed 2026-12-23T19:00:00Z
//! ends 2027-01-22T19:00:00Z
//! device mac es256 <credential id> <public key> read 1
//! device phone es256 <credential id> <public key> read 2
//! ```
//!
//! A device line is: a name, the algorithm (`es256` only), the passkey's credential id and its
//! public key (the uncompressed P-256 point), both in URL base64 without padding, what the key
//! opens (a comma list; slice 0 knows `read`), and on how many devices that one key lives
//! ("one key on n devices").
//!
//! [`Keeper`] holds the rules that make a signed list more than a signed file: the desk keeps
//! the highest number it has accepted on storage that survives its pod, refuses a lower number,
//! refuses the same number with other content, and with nothing stored refuses a number under
//! the one it was installed with. A refused list changes nothing: the list held before stays.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use plasma_core_ossl_fips as ossl;

use crate::sshsig::{self, Signer};
use crate::{b64, when};

/// The two files of the list's folder.
pub const LIST_FILE: &str = "device-list";
pub const SIG_FILE: &str = "device-list.sig";
/// Where the highest accepted number is kept, in the desk's own folder.
pub const MARK_FILE: &str = "list-number";

pub const MAX_LIST: usize = 64 * 1024;
pub const MAX_DEVICES: usize = 64;
/// A list lives 30 days from its signing at most.
pub const LIFE: i64 = 30 * when::DAY;
/// The page warns from 7 days before the end.
pub const WARN: i64 = 7 * when::DAY;
/// What a key must open to sign in and read.
pub const READ: &str = "read";

const HEAD: &str = "plasma-core device list 1";
const ES256: &str = "es256";
const MAX_CREDENTIAL_ID: usize = 1023;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub name: String,
    /// The credential id, as the text on the list.
    pub id: String,
    /// The public key, as the text on the list.
    pub key: String,
    /// The public key's bytes: an uncompressed P-256 point.
    pub point: Vec<u8>,
    pub opens: Vec<String>,
    /// On how many devices this one key lives. More than one: removing a device removes the
    /// key for all of them.
    pub devices: u32,
}

impl Device {
    pub fn reads(&self) -> bool {
        self.opens.iter().any(|o| o == READ)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    pub number: u64,
    pub signed: i64,
    pub ends: i64,
    pub devices: Vec<Device>,
    /// SHA-256 of the file's bytes, in hex: what "the same content" means.
    pub digest: String,
}

impl List {
    pub fn ended(&self, now: i64) -> bool {
        now >= self.ends
    }

    /// Within the last 7 days before the end.
    pub fn warns(&self, now: i64) -> bool {
        !self.ended(now) && now >= self.ends - WARN
    }

    pub fn device(&self, id: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.id == id)
    }
}

/// The next line of the head, when it is `<name> <value>`: its value.
fn field<'a>(lines: &mut std::str::Split<'a, char>, name: &str) -> Option<&'a str> {
    lines.next()?.strip_prefix(name)?.strip_prefix(' ')
}

/// A whole number written with digits only and no leading zero.
fn number(text: &str) -> Option<u64> {
    let plain = !text.is_empty() && text.len() <= 18 && text.bytes().all(|c| c.is_ascii_digit());
    if !plain || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

fn name_ok(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && !name.starts_with('-')
}

/// Whether `name` may stand as a device's name on a list.
pub fn device_name(name: &str) -> bool {
    name_ok(name)
}

fn opens_ok(word: &str) -> bool {
    (1..=32).contains(&word.len())
        && word
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b':')
}

fn device(line: &str) -> Result<Device, &'static str> {
    const FORM: &str = "a device line is not: device, name, es256, id, key, what it opens, how many devices";
    let fields: Vec<&str> = line.split(' ').collect();
    let [word, name, alg, id, key, opens, devices] = fields.as_slice() else {
        return Err(FORM);
    };
    if *word != "device" || !name_ok(name) {
        return Err(FORM);
    }
    if *alg != ES256 {
        return Err("a device's key is not es256");
    }
    let id_bytes = b64::url_decode(id).ok_or("a credential id is not URL base64")?;
    if id_bytes.is_empty() || id_bytes.len() > MAX_CREDENTIAL_ID {
        return Err("a credential id is empty or too long");
    }
    let point = b64::url_decode(key).ok_or("a device's key is not URL base64")?;
    if point.len() != ossl::P256_POINT_LEN || point[0] != 0x04 {
        return Err("a device's key is not an uncompressed P-256 point");
    }
    let opens: Vec<String> = opens.split(',').map(str::to_string).collect();
    if !opens.iter().all(|o| opens_ok(o)) {
        return Err(FORM);
    }
    let devices = number(devices)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=99).contains(n))
        .ok_or("the number of devices a key lives on is not 1 to 99")?;
    Ok(Device {
        name: (*name).to_string(),
        id: (*id).to_string(),
        key: (*key).to_string(),
        point,
        opens,
        devices,
    })
}

/// Read a list's bytes. The signature is not looked at here: see [`Keeper::offer`].
pub fn parse(bytes: &[u8]) -> Result<List, &'static str> {
    const FORM: &str = "the list is not in the form of a device list";
    if bytes.len() > MAX_LIST {
        return Err("the list is too long");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| FORM)?;
    if !text.is_ascii() {
        return Err(FORM);
    }
    let mut lines = text.strip_suffix('\n').ok_or(FORM)?.split('\n');
    if lines.next() != Some(HEAD) {
        return Err(FORM);
    }
    let number = field(&mut lines, "number")
        .and_then(number)
        .filter(|n| *n >= 1)
        .ok_or(FORM)?;
    let signed = field(&mut lines, "signed").and_then(when::parse).ok_or(FORM)?;
    let ends = field(&mut lines, "ends").and_then(when::parse).ok_or(FORM)?;
    if ends <= signed || ends - signed > LIFE {
        return Err("the list's end date is not within 30 days after its signing");
    }
    let mut devices: Vec<Device> = Vec::new();
    for line in lines {
        if devices.len() == MAX_DEVICES {
            return Err("the list names too many devices");
        }
        let d = device(line)?;
        if devices
            .iter()
            .any(|o| o.name == d.name || o.id == d.id || o.key == d.key)
        {
            return Err("the list names a device, a credential id or a key twice");
        }
        devices.push(d);
    }
    let digest = ossl::sha256(bytes).map_err(|_| "the provider refused to digest the list")?;
    Ok(List {
        number,
        signed,
        ends,
        devices,
        digest: hex::encode(digest),
    })
}

/// How many characters of the digest the enrolment code shows: 96 bits.
const CODE_HEX: usize = 24;

/// The enrolment code of a key: a digest of the key as it will stand on the list, which is the
/// text `es256 <credential id> <public key>`. The first 96 bits, in hex, in groups of four.
/// The Mac computes the same from the line it is about to sign:
/// `printf '%s' "es256 $id $key" | shasum -a 256 | cut -c1-24`.
pub fn code(id: &str, key: &str) -> Result<String, &'static str> {
    let stands = format!("{ES256} {id} {key}");
    let digest = ossl::sha256(stands.as_bytes()).map_err(|_| "the provider refused to digest the key")?;
    let text = hex::encode(digest);
    let groups: Vec<&str> = (0..CODE_HEX).step_by(4).map(|i| &text[i..i + 4]).collect();
    Ok(groups.join("-"))
}

/// The line a new device would stand on the list with.
pub fn line(name: &str, id: &str, key: &str, devices: u32) -> String {
    format!("device {name} {ES256} {id} {key} {READ} {devices}")
}

/// The highest number accepted so far, and the digest of the list that carried it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Mark {
    number: u64,
    digest: String,
}

fn read_mark(path: &Path) -> Result<Option<Mark>, &'static str> {
    const FORM: &str = "the stored list number is not readable: the desk does not guess it";
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(FORM),
    };
    let mut lines = text.lines();
    let number = lines
        .next()
        .and_then(|l| l.strip_prefix("number "))
        .and_then(number)
        .ok_or(FORM)?;
    let digest = lines.next().and_then(|l| l.strip_prefix("digest ")).ok_or(FORM)?;
    let hex_ok = digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    if !hex_ok || lines.next().is_some() {
        return Err(FORM);
    }
    Ok(Some(Mark {
        number,
        digest: digest.to_string(),
    }))
}

/// Write the mark so that a crash leaves the old file or the new one, never half of one.
fn write_mark(path: &Path, mark: &Mark) -> std::io::Result<()> {
    let new = path.with_extension("new");
    let mut file = fs::File::create(&new)?;
    file.write_all(format!("number {}\ndigest {}\n", mark.number, mark.digest).as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&new, path)?;
    if let Some(dir) = path.parent()
        && let Ok(dir) = fs::File::open(dir)
    {
        // Best effort: not every file system lets a folder be synced.
        let _ = dir.sync_all();
    }
    Ok(())
}

const NOT_STORED: &str = "the list's number could not be stored";

/// A refusal whose cause is this desk and not the two files: the store could not be written, or
/// the provider refused. It may be gone at the next look.
fn passes(why: &str) -> bool {
    why == NOT_STORED || why.starts_with("the provider refused")
}

/// What the desk holds of the list, and the rules for taking a new one.
pub struct Keeper {
    signer: Signer,
    /// The number that was current when this desk was installed.
    floor: u64,
    mark_path: PathBuf,
    mark: Option<Mark>,
    list: Option<List>,
    /// Why the last offered list was refused, until one is accepted.
    refusal: Option<&'static str>,
    /// The two files as last read from the folder, so that an unchanged folder is not judged
    /// again every time it is looked at.
    seen: Option<(Vec<u8>, Vec<u8>)>,
    /// The last look ended in a refusal that may pass ([`passes`]): the same two files are
    /// judged again at the next look. A list that removes a device must not wait for a
    /// restart because the store was full for a moment.
    again: bool,
}

impl Keeper {
    /// `store` is a folder that survives the pod. A stored number that cannot be read stops
    /// the desk from starting: guessing it could bring a removed device back.
    pub fn open(signer: Signer, floor: u64, store: &Path) -> Result<Keeper, &'static str> {
        let mark_path = store.join(MARK_FILE);
        let mark = read_mark(&mark_path)?;
        Ok(Keeper {
            signer,
            floor,
            mark_path,
            mark,
            list: None,
            refusal: None,
            seen: None,
            again: false,
        })
    }

    pub fn list(&self) -> Option<&List> {
        self.list.as_ref()
    }

    /// The highest number accepted so far: by this process or by one before it.
    pub fn number(&self) -> Option<u64> {
        self.mark.as_ref().map(|m| m.number)
    }

    /// The key a list must be signed with.
    pub fn signer(&self) -> &Signer {
        &self.signer
    }

    /// The number the first list may have, while this desk has never taken one. After that there
    /// is no first list: a new one goes on from the list before it, or it would leave out the
    /// devices that stand on that one.
    pub fn first(&self) -> Option<u64> {
        self.mark.is_none().then_some(self.floor)
    }

    pub fn refusal(&self) -> Option<&'static str> {
        self.refusal
    }

    /// Judge one list with its signature file. `Ok(true)` when it is now the list in force,
    /// `Ok(false)` when it already was.
    pub fn offer(&mut self, bytes: &[u8], sig_text: &str) -> Result<bool, &'static str> {
        let outcome = self.judge(bytes, sig_text);
        self.refusal = outcome.err();
        outcome
    }

    fn judge(&mut self, bytes: &[u8], sig_text: &str) -> Result<bool, &'static str> {
        sshsig::verify(&self.signer, sig_text, bytes)?;
        let list = parse(bytes)?;
        if list.number < self.floor {
            return Err("the list's number is under the number this desk was installed with");
        }
        match &self.mark {
            Some(mark) if list.number < mark.number => {
                return Err("the list's number is lower than one this desk has accepted");
            }
            Some(mark) if list.number == mark.number && list.digest != mark.digest => {
                return Err("the list has an accepted number but other content");
            }
            Some(mark) if list.number == mark.number => {}
            _ => {
                // The number is stored before the list is used: a desk that cannot store it
                // would forget it at the next restart.
                let mark = Mark {
                    number: list.number,
                    digest: list.digest.clone(),
                };
                write_mark(&self.mark_path, &mark).map_err(|_| NOT_STORED)?;
                self.mark = Some(mark);
            }
        }
        let changed = self.list.as_ref() != Some(&list);
        self.list = Some(list);
        Ok(changed)
    }

    /// Look at the list's folder. `None` when the two files are what they were at the last
    /// look; otherwise the outcome of offering them. After a refusal that may pass, unchanged
    /// files are offered again at every look, and `None` is given while the refusal stays the
    /// same: it is said once.
    pub fn look(&mut self, dir: &Path) -> Option<Result<bool, &'static str>> {
        let read = |name: &str| -> Option<Vec<u8>> {
            let bytes = fs::read(dir.join(name)).ok()?;
            (bytes.len() <= MAX_LIST).then_some(bytes)
        };
        let now = match (read(LIST_FILE), read(SIG_FILE)) {
            (Some(list), Some(sig)) => (list, sig),
            _ => {
                if self.seen.is_none() && self.refusal.is_some() {
                    return None;
                }
                self.seen = None;
                self.again = false;
                self.refusal = Some("the list's folder does not hold the list and its signature");
                return Some(Err("the list's folder does not hold the list and its signature"));
            }
        };
        let unchanged = self.seen.as_ref() == Some(&now);
        if unchanged && !self.again {
            return None;
        }
        let before = self.refusal;
        let outcome = match std::str::from_utf8(&now.1) {
            Ok(sig) => self.offer(&now.0, sig),
            Err(_) => {
                self.refusal = Some("the list's signature file is not an SSH signature");
                Err("the list's signature file is not an SSH signature")
            }
        };
        self.seen = Some(now);
        self.again = matches!(outcome, Err(why) if passes(why));
        if unchanged && outcome.is_err() && outcome.err() == before {
            return None;
        }
        Some(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures as fx;

    fn keeper(floor: u64, store: &Path) -> Keeper {
        Keeper::open(Signer::parse(fx::SIGNER_ED).unwrap(), floor, store).unwrap()
    }

    #[test]
    fn a_first_number_is_given_only_while_no_list_was_ever_taken() {
        let store = fx::folder("list-first");
        let mut desk = keeper(6, &store);
        assert_eq!(desk.first(), Some(6));
        assert_eq!(desk.signer().text(), fx::SIGNER_ED.split(' ').nth(1).unwrap());
        assert!(desk.offer(fx::LIST_7.as_bytes(), fx::LIST_6_SIG).is_err());
        assert_eq!(desk.first(), Some(6), "a refused list is no list");
        assert_eq!(desk.offer(fx::LIST_7.as_bytes(), fx::LIST_7_SIG), Ok(true));
        assert_eq!(desk.first(), None);
        // The next desk on the same store holds no list yet, and knows that there was one.
        let next = keeper(6, &store);
        assert!(next.list().is_none());
        assert_eq!(next.first(), None);
    }

    #[test]
    fn a_list_is_read() {
        let list = parse(fx::LIST_7.as_bytes()).unwrap();
        assert_eq!(list.number, 7);
        assert_eq!(list.signed, when::parse("2026-12-23T19:00:00Z").unwrap());
        assert_eq!(list.ends - list.signed, LIFE);
        let names: Vec<&str> = list.devices.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["mac", "phone"]);
        assert_eq!(list.devices[0].devices, 1);
        assert_eq!(list.devices[1].devices, 2);
        assert!(list.devices.iter().all(Device::reads));
        assert_eq!(list.devices[0].point, b64::url_decode(fx::MAC_KEY).unwrap());
        assert_eq!(list.device(fx::MAC_ID).map(|d| d.name.as_str()), Some("mac"));
        assert_eq!(list.device("nobody"), None);
        assert_eq!(list.digest.len(), 64);
    }

    #[test]
    fn the_end_date_and_its_warning() {
        let list = parse(fx::LIST_7.as_bytes()).unwrap();
        assert!(!list.warns(list.signed) && !list.ended(list.signed));
        assert!(!list.warns(list.ends - WARN - 1));
        assert!(list.warns(list.ends - WARN));
        assert!(list.warns(list.ends - 1) && !list.ended(list.ends - 1));
        assert!(list.ended(list.ends) && !list.warns(list.ends));
    }

    #[test]
    fn a_list_in_any_other_form_is_refused() {
        let good = fx::LIST_7;
        assert!(parse(good.as_bytes()).is_ok());
        let cases: Vec<String> = vec![
            String::new(),
            good.trim_end().to_string(),
            format!("{good}\n"),
            good.replace('\n', "\r\n"),
            good.replace("list 1", "list 2"),
            good.replace("number 7", "number 07"),
            good.replace("number 7", "number 0"),
            good.replace("number 7", "number -7"),
            good.replace("number 7", "number 7 "),
            good.replace("number 7\n", ""),
            good.replace("signed 2026-12-23T19:00:00Z", "signed 2026-12-23"),
            good.replace("ends 2027-01-22T19:00:00Z", "ends 2027-01-22T19:00:01Z"),
            good.replace("ends 2027-01-22T19:00:00Z", "ends 2026-12-23T19:00:00Z"),
            good.replace("device mac", "device Mac"),
            good.replace("device mac", "device  mac"),
            good.replace("device mac", "devise mac"),
            good.replace("es256", "rs256"),
            good.replace(" read 1", " read 0"),
            good.replace(" read 1", " read 100"),
            good.replace(" read 1", " Read 1"),
            good.replace(" read 1", " read"),
            good.replace(" read 1", " read 1 x"),
            good.replace("device phone", "device mac"),
            good.replace(fx::PHONE_ID, fx::MAC_ID),
            good.replace(fx::PHONE_KEY, fx::MAC_KEY),
            good.replace(fx::MAC_KEY, &fx::MAC_KEY[..fx::MAC_KEY.len() - 4]),
            good.replace(fx::MAC_ID, "not+url"),
            good.replace("device mac", "device m\u{e4}c"),
        ];
        for (i, case) in cases.iter().enumerate() {
            assert!(parse(case.as_bytes()).is_err(), "case {i}: {case:?}");
        }
        assert!(parse(&[0xff, 0xfe]).is_err());
        assert!(parse(&vec![b'a'; MAX_LIST + 1]).is_err());
    }

    #[test]
    fn a_list_may_name_nobody() {
        let none = "plasma-core device list 1\nnumber 9\nsigned 2026-12-23T19:00:00Z\nends 2026-12-24T19:00:00Z\n";
        assert_eq!(parse(none.as_bytes()).unwrap().devices.len(), 0);
    }

    #[test]
    fn the_code_is_a_digest_of_the_key_as_it_stands_on_the_list() {
        let code = code(fx::MAC_ID, fx::MAC_KEY).unwrap();
        // What `printf '%s' "es256 $id $key" | shasum -a 256 | cut -c1-24` gave for this key.
        assert_eq!(code, fx::MAC_CODE);
        assert_eq!(code.len(), CODE_HEX + 5);
        assert_ne!(code, super::code(fx::PHONE_ID, fx::MAC_KEY).unwrap());
        assert_ne!(code, super::code(fx::MAC_ID, fx::PHONE_KEY).unwrap());
        let line = line("mac", fx::MAC_ID, fx::MAC_KEY, 1);
        assert!(fx::LIST_7.contains(&format!("{line}\n")), "{line}");
    }

    #[test]
    fn the_number_only_goes_up() {
        let store = fx::folder("number-up");
        let mut k = keeper(7, &store);
        assert_eq!(k.number(), None);
        // under the number of the install
        assert_eq!(
            k.offer(fx::LIST_6.as_bytes(), fx::LIST_6_SIG),
            Err("the list's number is under the number this desk was installed with")
        );
        assert!(k.list().is_none() && k.number().is_none());
        assert_eq!(k.offer(fx::LIST_7.as_bytes(), fx::LIST_7_SIG), Ok(true));
        assert_eq!(k.number(), Some(7));
        assert_eq!(k.refusal(), None);
        // the same list again changes nothing
        assert_eq!(k.offer(fx::LIST_7.as_bytes(), fx::LIST_7_SIG), Ok(false));
        // the same number, other content, well signed
        assert_eq!(
            k.offer(fx::LIST_7B.as_bytes(), fx::LIST_7B_SIG),
            Err("the list has an accepted number but other content")
        );
        assert_eq!(k.refusal(), Some("the list has an accepted number but other content"));
        assert_eq!(k.list().unwrap().devices.len(), 2, "the list held before stays");
        // a higher number, without the phone
        assert_eq!(k.offer(fx::LIST_8.as_bytes(), fx::LIST_8_SIG), Ok(true));
        assert_eq!(k.number(), Some(8));
        assert_eq!(k.list().unwrap().devices.len(), 1);
        // the old list, which would bring the phone back
        assert_eq!(
            k.offer(fx::LIST_7.as_bytes(), fx::LIST_7_SIG),
            Err("the list's number is lower than one this desk has accepted")
        );
        assert_eq!(k.list().unwrap().number, 8);
    }

    #[test]
    fn the_number_survives_a_restart() {
        let store = fx::folder("number-restart");
        let mut k = keeper(1, &store);
        assert_eq!(k.offer(fx::LIST_8.as_bytes(), fx::LIST_8_SIG), Ok(true));
        drop(k);
        // A new desk on the same folder, installed with a lower number: the stored one binds.
        let mut k = keeper(1, &store);
        assert_eq!(k.number(), Some(8));
        assert!(k.list().is_none(), "the number is kept, the list is read again");
        assert_eq!(
            k.offer(fx::LIST_7.as_bytes(), fx::LIST_7_SIG),
            Err("the list's number is lower than one this desk has accepted")
        );
        assert!(k.list().is_none());
        assert_eq!(k.offer(fx::LIST_8.as_bytes(), fx::LIST_8_SIG), Ok(true));
        assert_eq!(k.list().unwrap().number, 8);
    }

    #[test]
    fn a_stored_number_that_cannot_be_read_stops_the_start() {
        let store = fx::folder("number-broken");
        for text in ["", "number 8\n", "number x\ndigest 00\n", "8\n"] {
            fs::write(store.join(MARK_FILE), text).unwrap();
            let k = Keeper::open(Signer::parse(fx::SIGNER_ED).unwrap(), 1, &store);
            assert!(k.is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_number_that_cannot_be_stored_is_not_accepted() {
        let store = fx::folder("number-no-store").join("not-there");
        let mut k = keeper(1, &store);
        assert_eq!(
            k.offer(fx::LIST_7.as_bytes(), fx::LIST_7_SIG),
            Err("the list's number could not be stored")
        );
        assert!(k.list().is_none() && k.number().is_none());
    }

    #[test]
    fn an_unsigned_or_badly_signed_list_changes_nothing() {
        let store = fx::folder("number-unsigned");
        let mut k = keeper(1, &store);
        assert_eq!(k.offer(fx::LIST_7.as_bytes(), fx::LIST_7_SIG), Ok(true));
        // list 8's bytes under list 7's signature
        assert_eq!(
            k.offer(fx::LIST_8.as_bytes(), fx::LIST_7_SIG),
            Err("the list's signature does not verify")
        );
        assert_eq!(
            k.offer(fx::LIST_8.as_bytes(), fx::LIST_7_SIG_STRANGER),
            Err("the list is not signed with the key this desk was installed with")
        );
        assert_eq!(k.number(), Some(7));
        assert_eq!(k.list().unwrap().number, 7);
    }

    /// The reviewer's test: a new list reaches the running desk without a restart, and an
    /// older number is refused.
    #[test]
    fn a_new_list_in_the_folder_is_taken_and_an_older_one_refused() {
        let store = fx::folder("look-store");
        let dir = fx::folder("look-list");
        let mut k = keeper(1, &store);
        // an empty folder: said once, not at every look
        assert_eq!(
            k.look(&dir),
            Some(Err("the list's folder does not hold the list and its signature"))
        );
        assert_eq!(k.look(&dir), None);

        fx::put_list(&dir, fx::LIST_7, fx::LIST_7_SIG);
        assert_eq!(k.look(&dir), Some(Ok(true)));
        assert_eq!(k.look(&dir), None, "an unchanged folder is not judged again");
        assert_eq!(k.list().unwrap().number, 7);

        fx::put_list(&dir, fx::LIST_8, fx::LIST_8_SIG);
        assert_eq!(k.look(&dir), Some(Ok(true)));
        assert_eq!(k.list().unwrap().number, 8);
        assert!(k.list().unwrap().device(fx::PHONE_ID).is_none());

        fx::put_list(&dir, fx::LIST_7, fx::LIST_7_SIG);
        assert_eq!(
            k.look(&dir),
            Some(Err("the list's number is lower than one this desk has accepted"))
        );
        assert_eq!(k.look(&dir), None);
        assert_eq!(k.list().unwrap().number, 8, "the list held before stays");
        assert_eq!(
            k.refusal(),
            Some("the list's number is lower than one this desk has accepted")
        );

        // The signature file alone changed to something that is not text.
        fs::write(dir.join(SIG_FILE), [0xff, 0xfe]).unwrap();
        assert_eq!(
            k.look(&dir),
            Some(Err("the list's signature file is not an SSH signature"))
        );
        assert_eq!(k.list().unwrap().number, 8);

        fx::put_list(&dir, fx::LIST_8, fx::LIST_8_SIG);
        assert_eq!(k.look(&dir), Some(Ok(false)));
        assert_eq!(k.refusal(), None);
    }

    /// The security reader's test: a store that cannot be written, and then can. The fault is
    /// the desk's and not the list's, so the same list is tried again without a restart and
    /// without a change to the folder.
    #[test]
    fn a_list_refused_for_a_passing_fault_is_tried_again() {
        let store = fx::folder("retry-store").join("not-there-yet");
        let dir = fx::folder("retry-list");
        let mut k = keeper(1, &store);

        fx::put_list(&dir, fx::LIST_7, fx::LIST_7_SIG);
        assert_eq!(k.look(&dir), Some(Err(NOT_STORED)));
        assert_eq!(k.look(&dir), None, "a fault that is still there is said once");
        assert_eq!(k.refusal(), Some(NOT_STORED));
        assert!(k.list().is_none() && k.number().is_none());
        fs::create_dir_all(&store).unwrap();
        assert_eq!(k.look(&dir), Some(Ok(true)), "the unchanged list is tried again");
        assert_eq!(k.list().unwrap().number, 7);
        assert_eq!(k.refusal(), None);
        assert_eq!(k.look(&dir), None, "an accepted list is not judged again");

        // The case that matters: the list that removes a device comes while the store is gone.
        fs::remove_dir_all(&store).unwrap();
        fx::put_list(&dir, fx::LIST_8, fx::LIST_8_SIG);
        assert_eq!(k.look(&dir), Some(Err(NOT_STORED)));
        assert!(
            k.list().unwrap().device(fx::PHONE_ID).is_some(),
            "the list before stays"
        );
        assert_eq!(k.look(&dir), None);
        assert_eq!(k.refusal(), Some(NOT_STORED));
        fs::create_dir_all(&store).unwrap();
        assert_eq!(k.look(&dir), Some(Ok(true)));
        assert_eq!(k.list().unwrap().number, 8);
        assert!(
            k.list().unwrap().device(fx::PHONE_ID).is_none(),
            "the removed device is out"
        );
        assert_eq!(k.look(&dir), None);

        // A refusal that lies in the files is not tried again: nothing new could come of it.
        fx::put_list(&dir, fx::LIST_7, fx::LIST_7_SIG);
        assert!(matches!(k.look(&dir), Some(Err(why)) if !passes(why)));
        assert!(!k.again);
        assert!(passes("the provider refused to check the list's signature"));
        assert!(passes("the provider refused to digest the list"));
    }
}
