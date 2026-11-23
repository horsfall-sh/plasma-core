// SPDX-License-Identifier: AGPL-3.0-only

//! Asks: the work items the One ask view is picked from (A-132, P0).
//!
//! An ask is a **generic work-item label**: an id, a title, a status and an owner. Nothing in the
//! console core knows where asks come from. It reads them through [`AskSource`], and this homelab
//! has one adapter, [`FileSource`], over two JSON files that a ConfigMap mounts:
//!
//! - `asks.json`: `{"asks": [{"id", "title", "status", "owner"}, ...]}`. Other fields are ignored.
//! - `txn-ask-map.json`: `{"<32 hex txn>": ["<ask id>", ...], ...}` (a single id string is taken
//!   too), written by whoever opened the transactions. It is what ties traffic to an ask in P0,
//!   before any message carries a label. A txn may name several asks: it is drawn under each, and
//!   marked shared.
//!
//! Three rules, because a list shown to the operator as "the asks" must not quietly lie:
//!
//! 1. **No body is read.** An ask's traffic is the verified ledger entries of its transactions,
//!    which are metadata. Nothing here scans text for an ask id.
//! 2. **A bad row is left out and counted**, never shown half-read. The page says how many.
//! 3. **No source is said as no source**, never as "no asks".
//!
//! Titles are text from a file, so the page renders them as text, never as markup.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::api::ApiError;

/// The longest title kept. A longer one is a row left out, not a row cut short.
pub const MAX_TITLE: usize = 200;
/// The longest status token kept. (An owner is free text, checked like a title: "kyle, sara".)
pub const MAX_TOKEN: usize = 64;
/// The most asks one transaction may name.
pub const MAX_ASKS_PER_TXN: usize = 8;
/// The most asks or map entries read; more than this is a refusal of the whole file, since a
/// list cut at an arbitrary row would read as complete.
pub const MAX_ROWS: usize = 20_000;
/// The most bytes read from either file: a ConfigMap's own ceiling. A bigger file is refused
/// before it is parsed, never read whole.
pub const MAX_BYTES: u64 = 1 << 20;

/// One ask, as the source gave it and the console checked it.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub id: String,
    pub title: String,
    pub status: String,
    pub owner: String,
    /// Whether the status counts as still open. Open asks are listed first.
    pub open: bool,
}

/// Everything a source supplies.
#[derive(Default, Debug, Clone)]
pub struct AskSet {
    pub asks: Vec<Ask>,
    /// Transaction id (lowercase hex) to the ask ids it serves, sorted, without repeats.
    pub txns: BTreeMap<String, Vec<String>>,
    /// Ask rows left out because they did not check.
    pub skipped_asks: usize,
    /// Map entries left out because they did not check.
    pub skipped_txns: usize,
}

/// Where asks come from. The core reads through this; an adapter knows the place.
pub trait AskSource {
    /// A short name for the page: what kind of source answered.
    fn kind(&self) -> &'static str;
    /// `Ok(None)` when the source is simply not there: the normal case before it is set up.
    fn read(&self) -> Result<Option<AskSet>, ApiError>;
}

/// The homelab adapter: two files in one directory. A new list needs no restart: each request
/// looks at the two files' size and modified time, and reads and parses them again only when
/// one has changed, so a request cannot make the console parse megabytes it already parsed.
pub struct FileSource {
    pub dir: PathBuf,
    cache: std::sync::Mutex<Option<(Stamps, Result<AskSet, ApiError>)>>,
}

/// Size and modified time of the ask list and of the map; `None` for a file that is not there
/// or cannot be looked at.
type Stamp = Option<(Option<std::time::SystemTime>, u64)>;
type Stamps = (Stamp, Stamp);

fn stamp(path: &Path) -> Stamp {
    std::fs::metadata(path).ok().map(|m| (m.modified().ok(), m.len()))
}

impl FileSource {
    pub fn new(dir: PathBuf) -> FileSource {
        FileSource {
            dir,
            cache: std::sync::Mutex::new(None),
        }
    }
}

pub const ASKS_FILE: &str = "asks.json";
pub const MAP_FILE: &str = "txn-ask-map.json";

impl AskSource for FileSource {
    fn kind(&self) -> &'static str {
        "files"
    }

    fn read(&self) -> Result<Option<AskSet>, ApiError> {
        let (asks_path, map_path) = (self.dir.join(ASKS_FILE), self.dir.join(MAP_FILE));
        // Stamped before the read: a file that changes in between is read again next time.
        let stamps = (stamp(&asks_path), stamp(&map_path));
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, parsed)) = cache.as_ref()
            && *at == stamps
        {
            return parsed.clone().map(Some);
        }
        // What a parse said is kept by stamp, a refusal like a good list, so a refused file is
        // not parsed again on every request. A file that is absent or cannot be read is not
        // kept: it is looked at afresh.
        *cache = None;
        for (stamp, name) in [(&stamps.0, ASKS_FILE), (&stamps.1, MAP_FILE)] {
            if let Some((_, len)) = stamp
                && *len > MAX_BYTES
            {
                return Err(too_big(name));
            }
        }
        let Some(asks) = read_opt(&asks_path, ASKS_FILE)? else {
            return Ok(None);
        };
        let map = read_opt(&map_path, MAP_FILE)?;
        let parsed = parse(&asks, map.as_deref());
        *cache = Some((stamps, parsed.clone()));
        parsed.map(Some)
    }
}

fn too_big(name: &str) -> ApiError {
    ApiError::new("asks_source", format!("asks: {name}: more than {MAX_BYTES} bytes"))
}

/// The caller is told which of the two fixed file names failed, never the path or the system's
/// error text: those go to the console's own log.
fn read_opt(path: &Path, name: &str) -> Result<Option<String>, ApiError> {
    use std::io::Read;
    let fail = |e: std::io::Error| {
        eprintln!("plasma-core-console: asks: {}: {e}", path.display());
        ApiError::new("asks_source", format!("asks: {name} could not be read"))
    };
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(fail(e)),
    };
    let mut s = String::new();
    file.take(MAX_BYTES + 1).read_to_string(&mut s).map_err(fail)?;
    if s.len() as u64 > MAX_BYTES {
        return Err(too_big(name));
    }
    Ok(Some(s))
}

/// An ask id as given: `A-` and 1 to 5 digits, as Reels takes it, any case, space around it
/// ignored. The answer is the one spelling the console keys on: the number, at least three digits
/// wide (`A-12`, `A-012` and `A-0012` are all `A-012`), so two spellings of one ask can never be
/// two asks, and a map entry finds its row. `A-0` is no ask.
pub fn ask_id(raw: &str) -> Option<String> {
    let up = raw.trim().to_ascii_uppercase();
    let d = up.strip_prefix("A-")?;
    if !(1..=5).contains(&d.len()) || !d.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = d.parse().ok()?;
    (n > 0).then(|| format!("A-{n:03}"))
}

/// Whether `s` is an ask id in the console's own spelling (see `ask_id`).
pub fn is_ask_id(s: &str) -> bool {
    ask_id(s).as_deref() == Some(s)
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TOKEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_title(s: &str) -> bool {
    let n = s.chars().count();
    (1..=MAX_TITLE).contains(&n) && !s.chars().any(|c| c.is_control() || is_invisible(c)) && s.trim() == s
}

/// Format characters (Unicode general category Cf) and the line and paragraph separators: none
/// prints, and the bidi overrides among them reorder what does, so one title could pass for
/// another in the picker. `char::is_control` catches none of them. The table is Cf as of
/// Unicode 15.1.
fn is_invisible(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2 | 0x180E
        | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF
        | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

fn is_txn(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Statuses that mean the ask is finished. Every other status counts as open, so an unfamiliar
/// word puts an ask at the top of the list rather than hiding it under "closed".
const CLOSED: &[&str] = &[
    "done",
    "closed",
    "parked",
    "idea",
    "cut",
    "cancelled",
    "canceled",
    "merged",
    "wontfix",
];

pub fn is_open(status: &str) -> bool {
    !CLOSED.contains(&status)
}

/// Check both files. A file that is not the expected JSON shape is refused whole; a row that
/// does not check is left out and counted.
pub fn parse(asks: &str, map: Option<&str>) -> Result<AskSet, ApiError> {
    let refuse = |what: &str, e: String| ApiError::new("asks_source", format!("asks: {what}: {e}"));
    let v: serde_json::Value = serde_json::from_str(asks).map_err(|e| refuse(ASKS_FILE, e.to_string()))?;
    let rows = v
        .get("asks")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| refuse(ASKS_FILE, "no \"asks\" array".into()))?;
    if rows.len() > MAX_ROWS {
        return Err(refuse(ASKS_FILE, format!("{} rows, more than {MAX_ROWS}", rows.len())));
    }
    let mut set = AskSet::default();
    let mut seen = std::collections::BTreeSet::new();
    for r in rows {
        let s = |k: &str| r.get(k).and_then(serde_json::Value::as_str).map(str::trim);
        let id = s("id").and_then(ask_id);
        // Trimmed: an export that cuts titles to a width leaves a trailing space.
        let title = s("title");
        let status = s("status").map(str::to_ascii_lowercase);
        let owner = s("owner").filter(|o| !o.is_empty()).unwrap_or("none");
        match (id, title, status) {
            (Some(id), Some(title), Some(status))
                if is_title(title) && is_token(&status) && is_title(owner) && seen.insert(id.clone()) =>
            {
                set.asks.push(Ask {
                    open: is_open(&status),
                    id,
                    title: title.to_string(),
                    status,
                    owner: owner.to_string(),
                });
            }
            _ => set.skipped_asks += 1,
        }
    }
    if let Some(map) = map {
        let v: serde_json::Value = serde_json::from_str(map).map_err(|e| refuse(MAP_FILE, e.to_string()))?;
        let obj = v
            .as_object()
            .ok_or_else(|| refuse(MAP_FILE, "not a JSON object".into()))?;
        if obj.len() > MAX_ROWS {
            return Err(refuse(MAP_FILE, format!("{} entries, more than {MAX_ROWS}", obj.len())));
        }
        for (txn, asks) in obj {
            let txn = txn.to_ascii_lowercase();
            match ask_list(asks) {
                // Two keys differing only in case are one txn; the second is a repeat, left out.
                Some(a) if is_txn(&txn) && !set.txns.contains_key(&txn) => {
                    set.txns.insert(txn, a);
                }
                _ => set.skipped_txns += 1,
            }
        }
    }
    Ok(set)
}

/// A map value: one id, or a list of 1 to [`MAX_ASKS_PER_TXN`] ids. One bad id refuses the entry
/// whole, so a txn is never shown under some of its asks and silently missing from another.
fn ask_list(v: &serde_json::Value) -> Option<Vec<String>> {
    let raw: Vec<&serde_json::Value> = match v {
        serde_json::Value::Array(a) => a.iter().collect(),
        one => vec![one],
    };
    if raw.is_empty() || raw.len() > MAX_ASKS_PER_TXN {
        return None;
    }
    let mut ids = Vec::with_capacity(raw.len());
    for r in raw {
        ids.push(ask_id(r.as_str()?)?);
    }
    ids.sort();
    ids.dedup();
    Some(ids)
}

/// One row of the picker: the ask and how much of the record it has.
#[derive(Serialize, Debug)]
pub struct AskRow {
    #[serde(flatten)]
    pub ask: Ask,
    /// False for an id the map names but the list does not hold: shown by id only.
    pub listed: bool,
    /// Transactions the map ties to this ask.
    pub txns: u64,
    /// Messages sent in those transactions, as the console's index has folded them.
    pub messages: u64,
    /// The newest of those sends, unix seconds.
    pub last: Option<i64>,
}

/// `/api/asks`: the picker's list. Ordering is the page's: open first, then by id, newest first.
#[derive(Serialize, Debug)]
pub struct AsksAnswer {
    /// The source's kind, or `none` when no source is configured or its files are absent.
    pub source: String,
    pub asks: Vec<AskRow>,
    pub skipped_asks: usize,
    pub skipped_txns: usize,
}

/// An ask the map names but the list does not hold: id only, counted as open so it is seen.
pub fn unlisted(id: &str) -> Ask {
    Ask {
        id: id.to_string(),
        title: String::new(),
        status: "unlisted".into(),
        owner: "none".into(),
        open: true,
    }
}

/// How many asks named only on message labels the picker lists. A label is sender text, so the
/// list it can grow is bounded; the rest are counted.
pub const LABEL_ASKS_MAX: usize = 256;

/// Adds the asks that message labels name (A-135) and the list and the map do not, by id only,
/// with their record count as the message count. Returns how many were left out: past `max`,
/// or not an ask id at all.
/// A row the list or the map already gave is left as it is.
pub fn add_labelled(rows: &mut BTreeMap<String, AskRow>, labelled: BTreeMap<String, u64>, max: usize) -> u64 {
    let (mut added, mut more) = (0, 0);
    for (id, messages) in labelled {
        if rows.contains_key(&id) {
            continue;
        }
        // A label value that is not an ask id cannot be opened, and it must not take a real
        // ask's place under the cap: it is counted with the ones that did not fit.
        if added == max || !is_ask_id(&id) {
            more += 1;
            continue;
        }
        added += 1;
        let row = AskRow {
            ask: unlisted(&id),
            listed: false,
            txns: 0,
            messages,
            last: None,
        };
        rows.insert(id, row);
    }
    more
}

/// The transactions the map ties to one ask, each with every ask it names.
pub fn txns_of(set: &AskSet, id: &str) -> Vec<(String, Vec<String>)> {
    set.txns
        .iter()
        .filter(|(_, a)| a.iter().any(|x| x == id))
        .map(|(t, a)| (t.clone(), a.clone()))
        .collect()
}

/// The id order the picker uses: open first, then the highest number first.
pub fn order(a: &AskRow, b: &AskRow) -> std::cmp::Ordering {
    let n = |r: &AskRow| r.ask.id[2..].parse::<u32>().unwrap_or(0);
    b.ask.open.cmp(&a.ask.open).then_with(|| n(b).cmp(&n(a)))
}

/// What one transaction looks like to the ask view: its sends, in ledger order.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// The ledger index of the send entry: the page drills down to it and verifies it there.
    pub index: u64,
    pub at: Option<i64>,
    pub from: String,
    pub to: String,
    pub step: Option<u64>,
    pub msg: Option<String>,
    /// `ok`, or the bus's refusal code for a send it did not take.
    pub outcome: String,
    /// `undelivered` (never collected), `unacked` (collected, not acked) or none.
    pub waiting: Option<&'static str>,
}

#[derive(Serialize, Debug)]
pub struct TxnTrail {
    pub txn: String,
    /// The other asks the map ties this txn to. Non-empty means the txn is shared.
    pub also: Vec<String>,
    pub sends: Vec<Sent>,
    /// Sends past the index's per-transaction cap: counted, not listed.
    pub over: u64,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub count: u64,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct WaitingOn {
    pub agent: String,
    pub messages: u64,
    /// The oldest waiting send, unix seconds.
    pub since: Option<i64>,
}

/// `/api/ask?id=`: one ask end to end, from metadata only.
#[derive(Serialize, Debug)]
pub struct AskAnswer {
    pub ask: Ask,
    pub trails: Vec<TxnTrail>,
    pub edges: Vec<Edge>,
    pub waiting_on: Vec<WaitingOn>,
    /// Mapped transactions with no send in the folded ledger yet: older than the console's
    /// start, not yet folded, or a wrong id in the map. Said, never dropped.
    pub unseen_txns: Vec<String>,
}

/// Build the ask view from the transactions the map ties to it. `sends` answers one txn.
pub fn trail(ask: Ask, txns: &[(String, Vec<String>)], sends: impl Fn(&str) -> Option<(Vec<Sent>, u64)>) -> AskAnswer {
    let mut trails = Vec::new();
    let mut unseen = Vec::new();
    for (t, asks) in txns {
        let also = asks.iter().filter(|a| **a != ask.id).cloned().collect();
        match sends(t) {
            Some((s, over)) if !s.is_empty() => trails.push(TxnTrail {
                txn: t.clone(),
                also,
                sends: s,
                over,
            }),
            _ => unseen.push(t.clone()),
        }
    }
    // Oldest transaction first: an ask is read as a story.
    trails.sort_by_key(|t| (t.sends.first().map(|s| s.index), t.txn.clone()));
    let mut edges: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut waiting: BTreeMap<String, (u64, Option<i64>)> = BTreeMap::new();
    for s in trails.iter().flat_map(|t| &t.sends) {
        *edges.entry((s.from.clone(), s.to.clone())).or_default() += 1;
        if s.waiting.is_some() {
            let w = waiting.entry(s.to.clone()).or_default();
            w.0 += 1;
            w.1 = match (w.1, s.at) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
    }
    AskAnswer {
        ask,
        trails,
        edges: edges
            .into_iter()
            .map(|((from, to), count)| Edge { from, to, count })
            .collect(),
        waiting_on: waiting
            .into_iter()
            .map(|(agent, (messages, since))| WaitingOn { agent, messages, since })
            .collect(),
        unseen_txns: unseen,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T1: &str = "0123456789abcdef0123456789abcdef";
    const T2: &str = "fedcba9876543210fedcba9876543210";
    const T3: &str = "11111111111111111111111111111111";
    const T4: &str = "22222222222222222222222222222222";

    fn ok(asks: &str, map: Option<&str>) -> AskSet {
        parse(asks, map).expect("parses")
    }

    #[test]
    fn a_good_list_and_map_read_whole() {
        let s = ok(
            r#"{"asks":[{"id":"a-132","title":"Console core","status":"Open","owner":"quinn","extra":1},
                        {"id":"A-7","title":"Old","status":"done"}]}"#,
            Some(&format!(
                r#"{{"{}":["A-132","a-7","A-132"],"{}":"a-7"}}"#,
                T1.to_uppercase(),
                T2
            )),
        );
        assert_eq!(s.asks.len(), 2);
        assert_eq!(s.asks[0].id, "A-132");
        assert_eq!(s.asks[0].status, "open");
        assert!(s.asks[0].open);
        assert_eq!(s.asks[1].owner, "none", "a missing owner reads as none");
        assert!(!s.asks[1].open);
        assert_eq!(
            s.txns[T1],
            ["A-007", "A-132"],
            "txn hex folded to lowercase, ids sorted, no repeats"
        );
        assert_eq!(s.txns[T2], ["A-007"], "a single id string is one ask");
        assert_eq!(s.asks[1].id, "A-007", "an id is kept in one spelling");
        assert_eq!(txns_of(&s, "A-007").len(), 2, "a shared txn is under each ask it names");
        assert_eq!((s.skipped_asks, s.skipped_txns), (0, 0));
    }

    #[test]
    fn a_bad_row_is_left_out_and_counted() {
        let long = "x".repeat(MAX_TITLE + 1);
        let s = ok(
            &format!(
                r#"{{"asks":[{{"id":"A-1","title":"ok","status":"open"}},
                    {{"id":"A-123456","title":"t","status":"open"}},
                    {{"id":"A-2","title":"line\nbreak","status":"open"}},
                    {{"id":"A-3","title":"{long}","status":"open"}},
                    {{"id":"A-4","title":"t","status":"<b>"}},
                    {{"id":"A-1","title":"dup","status":"open"}},
                    {{"id":"A-5","status":"open"}}]}}"#
            ),
            Some(&format!(
                r#"{{"{T1}":["A-1"],"nothex":"A-1","{T2}":["A-2","B-2"],"{T3}":[],"{T4}":["A-1","A-2","A-3","A-4","A-5","A-6","A-7","A-8","A-9"]}}"#
            )),
        );
        assert_eq!(s.asks.len(), 1);
        assert_eq!(s.skipped_asks, 6);
        assert_eq!(
            s.skipped_txns, 4,
            "bad hex, one bad id in a list, an empty list, too many ids"
        );
    }

    #[test]
    fn two_spellings_of_one_ask_are_one_ask() {
        for raw in ["A-12", "a-012", " A-0012 ", "A-00012"] {
            assert_eq!(ask_id(raw).as_deref(), Some("A-012"), "{raw:?}");
        }
        assert_eq!(
            ask_id("A-089").as_deref(),
            Some("A-089"),
            "the lead's own spelling stands"
        );
        assert_eq!(ask_id("A-12345").as_deref(), Some("A-12345"));
        for raw in ["A-0", "A-000", "A-", "A-123456", "A-1x", "B-12", "12", "A-+1", "A- 1"] {
            assert_eq!(ask_id(raw), None, "{raw:?}");
        }
        assert!(is_ask_id("A-012") && !is_ask_id("A-12") && !is_ask_id("a-012"));
        let s = ok(
            r#"{"asks":[{"id":"A-12","title":"one","status":"open"},{"id":"A-012","title":"again","status":"open"}]}"#,
            Some(&format!(r#"{{"{T1}":["A-0012"]}}"#)),
        );
        assert_eq!(s.asks.len(), 1, "the second spelling is a duplicate");
        assert_eq!(s.skipped_asks, 1);
        assert_eq!(
            txns_of(&s, "A-012").len(),
            1,
            "the map finds the row whatever its spelling"
        );
    }

    #[test]
    fn a_title_that_could_pass_for_another_is_left_out() {
        // JSON escapes, decoded by the parser: the last is U+E0041 (a tag letter) as a surrogate pair.
        for bad in [
            r"evil\u202eTXT",
            r"a\u200bb",
            r"a\u2066b\u2069",
            r"a\u00adb",
            r"a\u2028b",
            r"a\ufeffb",
            r"tag\udb40\udc41",
        ] {
            let s = ok(
                &format!(r#"{{"asks":[{{"id":"A-1","title":"{bad}","status":"open"}}]}}"#),
                None,
            );
            assert_eq!((s.asks.len(), s.skipped_asks), (0, 1), "{bad}");
        }
        let s = ok(
            r#"{"asks":[{"id":"A-1","title":"caf\u00e9 \u2014 \u65e5\u672c","status":"open"}]}"#,
            None,
        );
        assert_eq!(s.asks.len(), 1, "printing non-ASCII is fine");
    }

    #[test]
    fn a_file_past_the_byte_cap_is_refused_not_read_whole() {
        let dir = std::env::temp_dir().join(format!("asks-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pad = " ".repeat(MAX_BYTES as usize);
        std::fs::write(dir.join(ASKS_FILE), format!(r#"{{"asks":[]}}{pad}"#)).unwrap();
        let err = FileSource::new(dir.clone()).read().unwrap_err();
        assert_eq!(err.code, "asks_source");
        assert!(err.detail.contains("bytes"), "{}", err.detail);
        std::fs::write(dir.join(ASKS_FILE), r#"{"asks":[]}"#).unwrap();
        assert!(
            FileSource::new(dir.clone()).read().unwrap().is_some(),
            "under the cap reads"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unchanged_file_is_not_parsed_again_and_a_changed_one_is() {
        let dir = std::env::temp_dir().join(format!("asks-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(ASKS_FILE);
        let one = r#"{"asks":[{"id":"A-1","title":"one","status":"open"}]}"#;
        std::fs::write(&path, one).unwrap();
        let src = FileSource::new(dir.clone());
        assert_eq!(src.read().unwrap().unwrap().asks[0].title, "one");
        // Same size and the same modified time: the stamp is all the source looks at, so this
        // proves the second answer came from the cache and not from a parse.
        let at = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::write(&path, one.replace("one", "two")).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(at)
            .unwrap();
        assert_eq!(src.read().unwrap().unwrap().asks[0].title, "one");
        // A change of size is seen at once.
        std::fs::write(&path, one.replace("one", "three")).unwrap();
        assert_eq!(src.read().unwrap().unwrap().asks[0].title, "three");
        // A refused file is refused, not answered with the good parse before it; and the
        // refusal is kept by stamp like a good list.
        std::fs::write(&path, "[]").unwrap();
        assert_eq!(src.read().unwrap_err().code, "asks_source");
        let at = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::write(&path, "{}").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(at)
            .unwrap();
        assert!(src.read().unwrap_err().detail.contains("asks"), "the kept refusal");
        std::fs::remove_file(&path).unwrap();
        assert!(src.read().unwrap().is_none(), "no file: no list, not the old one");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_read_failure_names_the_file_only_never_the_path_or_the_system_error() {
        let dir = std::env::temp_dir().join(format!("asks-io-{}", std::process::id()));
        // A directory where the file should be: it opens, and the read fails.
        std::fs::create_dir_all(dir.join(ASKS_FILE)).unwrap();
        let err = FileSource::new(dir.clone()).read().unwrap_err();
        assert_eq!(err.code, "asks_source");
        assert_eq!(err.detail, "asks: asks.json could not be read");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_of_the_wrong_shape_is_refused_whole() {
        assert_eq!(parse("[]", None).unwrap_err().code, "asks_source");
        assert_eq!(parse("not json", None).unwrap_err().code, "asks_source");
        assert_eq!(parse(r#"{"asks":[]}"#, Some("[]")).unwrap_err().code, "asks_source");
    }

    #[test]
    fn an_unfamiliar_status_counts_as_open() {
        assert!(is_open("blocked"));
        assert!(is_open("review"));
        assert!(is_open("someday"));
        assert!(!is_open("parked"));
        assert!(
            !is_open("idea"),
            "the lead's record: open is everything but done, parked and idea"
        );
        for st in [
            "in-progress",
            "needs-design",
            "blocked",
            "standing",
            "researched",
            "accepted",
            "mostly-done",
            "in",
            "needs-decision",
        ] {
            assert!(is_open(st), "{st}");
        }
    }

    #[test]
    fn absent_files_are_no_source_not_no_asks() {
        let src = FileSource::new(PathBuf::from("/nonexistent/asks"));
        assert!(src.read().expect("absent is not an error").is_none());
    }

    #[test]
    fn the_picker_puts_open_asks_first_then_newest() {
        let row = |id: &str, open| AskRow {
            ask: Ask {
                id: id.into(),
                title: "t".into(),
                status: "s".into(),
                owner: "o".into(),
                open,
            },
            listed: true,
            txns: 0,
            messages: 0,
            last: None,
        };
        let mut v = [
            row("A-9", false),
            row("A-10", true),
            row("A-100", true),
            row("A-200", false),
        ];
        v.sort_by(order);
        let ids: Vec<&str> = v.iter().map(|r| r.ask.id.as_str()).collect();
        assert_eq!(ids, ["A-100", "A-10", "A-200", "A-9"]);
    }

    #[test]
    fn the_trail_counts_edges_and_who_it_waits_on() {
        let send = |index, from: &str, to: &str, waiting| Sent {
            index,
            at: Some(1000 + index as i64),
            from: from.into(),
            to: to.into(),
            step: Some(1),
            msg: None,
            outcome: "ok".into(),
            waiting,
        };
        let ask = Ask {
            id: "A-1".into(),
            title: "t".into(),
            status: "open".into(),
            owner: "o".into(),
            open: true,
        };
        let txns = [
            (T2.to_string(), vec!["A-1".to_string()]),
            (T1.to_string(), vec!["A-1".to_string(), "A-9".to_string()]),
            ("00".repeat(16), vec!["A-1".to_string()]),
        ];
        let a = trail(ask, &txns, |t| match t {
            T1 => Some((
                vec![
                    send(5, "lead", "quinn", None),
                    send(9, "quinn", "rachel", Some("unacked")),
                ],
                0,
            )),
            T2 => Some((vec![send(20, "quinn", "rachel", Some("undelivered"))], 0)),
            _ => None,
        });
        assert_eq!(a.trails[0].txn, T1, "the oldest transaction first");
        assert_eq!(a.trails[0].also, ["A-9"], "a shared txn names its other asks");
        assert!(a.trails[1].also.is_empty());
        assert_eq!(
            a.edges,
            [
                Edge {
                    from: "lead".into(),
                    to: "quinn".into(),
                    count: 1
                },
                Edge {
                    from: "quinn".into(),
                    to: "rachel".into(),
                    count: 2
                },
            ]
        );
        assert_eq!(
            a.waiting_on,
            [WaitingOn {
                agent: "rachel".into(),
                messages: 2,
                since: Some(1009)
            }]
        );
        assert_eq!(a.unseen_txns, ["00".repeat(16)], "a mapped txn with no traffic is said");
    }

    #[test]
    fn the_leads_map_shape_reads_whole() {
        // The shape the lead sent for P0: lists of zero-padded ids, some txns shared.
        let s = ok(
            r#"{"asks":[]}"#,
            Some(
                r#"{"01b620748500b8605a0b7fa9dfd34a01":["A-089"],"a4b863e99906fcf034cb6d14510cfa55":["A-085","A-087","A-091","A-100"]}"#,
            ),
        );
        assert_eq!(s.skipped_txns, 0);
        assert_eq!(s.txns.len(), 2);
        assert_eq!(txns_of(&s, "A-087").len(), 1);
    }

    #[test]
    fn nothing_in_an_answer_can_carry_a_body() {
        // The ask view is metadata only: no field of its answer is a message body.
        let ask = Ask {
            id: "A-1".into(),
            title: "t".into(),
            status: "open".into(),
            owner: "o".into(),
            open: true,
        };
        let a = trail(ask, &[(T1.to_string(), vec!["A-1".to_string()])], |_| {
            Some((
                vec![Sent {
                    index: 1,
                    at: None,
                    from: "a".into(),
                    to: "b".into(),
                    step: None,
                    msg: Some("m".into()),
                    outcome: "ok".into(),
                    waiting: None,
                }],
                0,
            ))
        });
        let json = serde_json::to_string(&a).expect("serializes");
        assert!(!json.contains("\"body\""), "{json}");
    }

    #[test]
    fn an_owner_is_free_text_checked_like_a_title() {
        let s = ok(
            r#"{"asks":[{"id":"A-1","title":"t","status":"open","owner":"kyle (API/publisher), sara (dep"},
                        {"id":"A-2","title":"t","status":"open","owner":"\u2014"},
                        {"id":"A-3","title":"t","status":"open","owner":"a\u202eb"}]}"#,
            None,
        );
        assert_eq!(s.asks.len(), 2, "a list, parentheses and a dash are fine");
        assert_eq!(s.skipped_asks, 1, "an owner that could pass for another is not");
    }

    #[test]
    fn a_title_cut_to_a_width_keeps_its_row() {
        let s = ok(
            r#"{"asks":[{"id":"A-40","title":"Ongoing asks over time (hosts, agents, cloud) ","status":"in-progress"}]}"#,
            None,
        );
        assert_eq!(s.asks[0].title, "Ongoing asks over time (hosts, agents, cloud)");
    }

    #[test]
    fn asks_named_only_on_labels_are_listed_by_id_up_to_a_cap() {
        let mut rows = BTreeMap::new();
        let listed = AskRow {
            ask: unlisted("A-135"),
            listed: true,
            txns: 2,
            messages: 9,
            last: Some(5),
        };
        rows.insert("A-135".to_string(), listed);
        let labelled: BTreeMap<String, u64> = [("A-135", 40), ("A-136", 3), ("A-1375", 1), ("A-138", 1)]
            .map(|(a, n)| (a.to_string(), n))
            .into();
        let more = add_labelled(&mut rows, labelled, 2);
        assert_eq!(more, 1, "the third new one is counted, not listed");
        assert_eq!(rows.len(), 3);
        // A row the list gave keeps its own counts.
        assert_eq!((rows["A-135"].listed, rows["A-135"].messages), (true, 9));
        let new = &rows["A-136"];
        assert_eq!((new.listed, new.txns, new.messages), (false, 0, 3));
        assert_eq!((new.ask.status.as_str(), new.ask.title.as_str()), ("unlisted", ""));
        assert!(!rows.contains_key("A-138"));
    }

    #[test]
    fn a_label_that_is_not_an_ask_id_takes_no_place_in_the_picker() {
        // Digits and '-' sort before 'A': made-up labels must not push the real asks out.
        let mut rows = BTreeMap::new();
        let labelled: BTreeMap<String, u64> = [
            ("0aaa", 9),
            ("-x", 9),
            ("0bbb", 9),
            ("a-135", 1),
            ("A-135", 4),
            ("A-136", 2),
        ]
        .map(|(a, n)| (a.to_string(), n))
        .into();
        let more = add_labelled(&mut rows, labelled, 2);
        assert_eq!(more, 4, "the four that are not ask ids are counted");
        assert_eq!(rows.keys().collect::<Vec<_>>(), ["A-135", "A-136"]);
    }
}
