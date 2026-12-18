// SPDX-License-Identifier: AGPL-3.0-only

//! `config.toml` (client-api §4.3, design D28): a **documented strict subset** of TOML, parsed
//! here rather than by a dependency.
//!
//! The file the spec defines is flat strings, string lists, booleans, integers and one level of
//! tables. A parser for that is this module; a TOML crate would be a dependency tree on the one
//! binary that holds the signing and KEM seeds, and the workspace's dependency floor is a
//! security property rather than thrift.
//!
//! It is fail-closed in **both** directions (principle 5):
//!
//! - anything outside the subset — a dotted key, an inline table, a multi-line or literal
//!   string, an array over several lines — is refused with its line number, never half-read;
//! - an unknown key, a repeated key or a value of the wrong type is refused too. A config the
//!   sidecar silently ignores is how a bus pin or a KEK stops being applied without anyone
//!   noticing.
//!
//! What it does *not* do is decide anything: `Config` is the file's content, and merging it with
//! the flags and the environment is [`crate::settings`]'s job.
//!
//! **Schema 2 (A-139 S6): one home, several buses.** `schema = 2` moves the top-level `bus`,
//! `bus_id`, `bootstrap`, `checkpoint_key` and `witness_keys` into one `[bus.<label>]` table per
//! bus, each with a `state` ([`BusState`]), and `send_on = "<label>"` names the bus new
//! transactions go on. `[bus.<label>]` is the one header with a dot in it; it is still one level
//! of keys. A file with no `schema` key is schema 1, and is read as a single bus named after
//! its `bus_id` ([`Config::buses`]). [`migrate_in_place`] rewrites a complete schema-1 file as
//! schema 2 after a `.bak`; [`add_bus`], [`set_state`], [`set_send_on`] and [`remove_bus`] are
//! the only edits to the tables, each one locked, backed up and written atomically, so no
//! caller ever edits the TOML.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const CONFIG_FILE: &str = "config.toml";

/// A refusal, with the line it is on (1-based; 0 for whole-file problems).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub line: usize,
    pub why: String,
}

impl ConfigError {
    fn at(line: usize, why: impl Into<String>) -> ConfigError {
        ConfigError { line, why: why.into() }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "{CONFIG_FILE}: {}", self.why)
        } else {
            write!(f, "{CONFIG_FILE}:{}: {}", self.line, self.why)
        }
    }
}

impl std::error::Error for ConfigError {}

/// The settings `config.toml` may carry. `None` means "not in the file", which is not the same
/// as a default: only the caller knows whether a flag or the environment supplies it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub id: Option<String>,
    pub bus: Option<String>,
    pub bus_id: Option<String>,
    /// The pinned bootstrap admin entry hash (§9.6), as it was written: 32 bytes of hex.
    pub bootstrap: Option<[u8; 32]>,
    /// The pinned checkpoint verifier key, `name+keyid+base64`, as written: parsing it is
    /// [`crate::settings`]'s job, because a pin that does not parse is a settings refusal that
    /// names the key, not a config line this module can repair (§4.3.1, D33).
    pub checkpoint_key: Option<String>,
    /// The pinned witness verifier keys, as written. Empty is "no witness pinned", which means
    /// nothing can ever be witnessed — a legitimate deployment, but a declared one (§4.3.1).
    pub witness_keys: Vec<String>,
    pub classes: Vec<String>,
    /// `env:NAME | file:PATH | none` — the seed-encryption key (M7; only `none` works today).
    pub kek: Option<String>,
    /// The attestation plugin (M7; only `none` works today).
    pub attestation: Option<String>,
    /// The client hook of M4 step 7 (A4.5).
    pub on_item: Option<String>,
    /// The bus lease in seconds, for the S0.4 clock measurement. Core's 1 800 when unset;
    /// Stage 1a returns it in the pickup response and this setting goes.
    pub lease_s: Option<i64>,
    /// The bus dead limit, for the fence's `max=` and `LAST CHANCE`. Core's 5 when unset.
    pub max_deliveries: Option<u64>,
    /// §6.4 `audit_mode`: `off | accept | required`, as written; parsed in [`crate::settings`].
    pub audit_mode: Option<String>,
    /// §6.4 `audit_canary`: in `accept`, the agents whose sends are framed.
    pub audit_canary: Vec<String>,
    /// `schema` as written: `None` is schema 1. Only 1 and 2 parse.
    pub schema: Option<i64>,
    /// Schema 2: the label of the bus new transactions go on (S6, S10).
    pub send_on: Option<String>,
    /// Schema 2: the `[bus.<label>]` tables, in file order. Empty in schema 1, where the five
    /// top-level fields above are the one bus; in schema 2 those five are a read-only view of
    /// the `send_on` bus, so a caller that knows one bus keeps working unchanged.
    pub buses: Vec<BusTable>,
}

/// Where a bus is in its life (A-139 S9, S10). Every bus in `Dual` or `Draining` is read; only
/// the `send_on` bus is written to, and it is always `Dual`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusState {
    /// Added by a verified `bus-move`; its roster entry is not checked yet. Not read.
    Joining,
    /// Read, and written to if it is the `send_on` bus.
    Dual,
    /// Read, takes replies to open transactions, nothing new.
    Draining,
    /// Not read; its table is removed once its journal rows are archived.
    Retired,
}

impl BusState {
    pub fn as_str(self) -> &'static str {
        match self {
            BusState::Joining => "joining",
            BusState::Dual => "dual",
            BusState::Draining => "draining",
            BusState::Retired => "retired",
        }
    }

    pub fn parse(s: &str) -> Option<BusState> {
        match s {
            "joining" => Some(BusState::Joining),
            "dual" => Some(BusState::Dual),
            "draining" => Some(BusState::Draining),
            "retired" => Some(BusState::Retired),
            _ => None,
        }
    }

    /// Whether the sidecar reads this bus.
    pub fn is_read(self) -> bool {
        matches!(self, BusState::Dual | BusState::Draining)
    }

    /// Forward only: joining -> dual | retired, dual -> draining | retired, draining -> retired.
    fn may_become(self, to: BusState) -> bool {
        use BusState::*;
        matches!(
            (self, to),
            (Joining, Dual | Retired) | (Dual, Draining | Retired) | (Draining, Retired)
        )
    }
}

impl fmt::Display for BusState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One `[bus.<label>]` table. Every field but the two finality pins is required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusTable {
    pub label: String,
    pub url: String,
    pub bus_id: String,
    pub bootstrap: [u8; 32],
    pub checkpoint_key: Option<String>,
    pub witness_keys: Vec<String>,
    pub state: BusState,
}

/// A table being read: everything optional until the file has ended.
#[derive(Default)]
struct TableDraft {
    label: String,
    line: usize,
    url: Option<String>,
    bus_id: Option<String>,
    bootstrap: Option<[u8; 32]>,
    checkpoint_key: Option<String>,
    witness_keys: Vec<String>,
    state: Option<BusState>,
}

/// A bare TOML key: what a label must be.
fn bare_key(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// The label a schema-1 bus gets: its `bus_id`, with anything a bare key cannot hold turned
/// into `-`.
pub fn label_of(bus_id: &str) -> String {
    let l: String = bus_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if l.is_empty() { "bus".into() } else { l }
}

fn parse_bootstrap(v: &str, line: usize) -> Result<[u8; 32], ConfigError> {
    let b = hex::decode(v).map_err(|_| ConfigError::at(line, "bootstrap must be hex"))?;
    b.try_into()
        .map_err(|_| ConfigError::at(line, "bootstrap must be 32 bytes of hex"))
}

/// One value in the subset.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Str(String),
    List(Vec<String>),
    Bool(bool),
    Int(i64),
}

impl Val {
    fn kind(&self) -> &'static str {
        match self {
            Val::Str(_) => "a string",
            Val::List(_) => "a list of strings",
            Val::Bool(_) => "a boolean",
            Val::Int(_) => "an integer",
        }
    }
}

/// A double-quoted string with the four escapes the subset allows.
fn parse_string(s: &str, line: usize) -> Result<String, ConfigError> {
    let b = s.as_bytes();
    if b.len() < 2 || b[0] != b'"' || !s.ends_with('"') {
        if s.starts_with('\'') {
            return Err(ConfigError::at(
                line,
                "literal strings are outside the subset; use \"...\"",
            ));
        }
        return Err(ConfigError::at(line, "expected a double-quoted string"));
    }
    if s.starts_with("\"\"\"") {
        return Err(ConfigError::at(line, "multi-line strings are outside the subset"));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut it = inner.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(ConfigError::at(line, format!("escape \\{other} is outside the subset")));
                }
                None => return Err(ConfigError::at(line, "a string ends in a backslash")),
            },
            // An unescaped quote inside means the line has more than one string on it.
            '"' => return Err(ConfigError::at(line, "unescaped quote inside a string")),
            _ => out.push(c),
        }
    }
    Ok(out)
}

/// A string as [`parse_string`] reads it back: only `\\ \" \n \t` are escaped, everything else
/// (non-ASCII, combining marks, other control characters) is written as it is. Rust's `{:?}`
/// would write `\u{..}` or `\r`, which the subset refuses, so a value that reads fine today
/// would fail the read-back check and refuse start.
struct Q<'a>(&'a str);

impl std::fmt::Debug for Q<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("\"")?;
        for c in self.0.chars() {
            match c {
                '\\' => f.write_str("\\\\")?,
                '"' => f.write_str("\\\"")?,
                '\n' => f.write_str("\\n")?,
                '\t' => f.write_str("\\t")?,
                c => write!(f, "{c}")?,
            }
        }
        f.write_str("\"")
    }
}

/// `["a", "b"]` on one line; an empty list is allowed, a trailing comma is not.
fn parse_list(s: &str, line: usize) -> Result<Vec<String>, ConfigError> {
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    split_quoted(inner)
        .into_iter()
        .map(|part| parse_string(part.trim(), line))
        .collect::<Result<Vec<_>, _>>()
}

/// Split a list body on the commas that sit outside a double-quoted string (`\"` inside one is
/// an escaped quote), so an element that holds a comma stays whole.
fn split_quoted(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut in_str, mut esc) = (0, false, false);
    for (i, c) in inner.char_indices() {
        match c {
            _ if esc => esc = false,
            '\\' if in_str => esc = true,
            '"' => in_str = !in_str,
            ',' if !in_str => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    parts
}

fn parse_value(s: &str, line: usize) -> Result<Val, ConfigError> {
    if s.is_empty() {
        return Err(ConfigError::at(line, "a key with no value"));
    }
    if s.starts_with('{') {
        return Err(ConfigError::at(line, "inline tables are outside the subset"));
    }
    if s.starts_with('[') {
        if !s.ends_with(']') {
            return Err(ConfigError::at(line, "a list must be closed on one line"));
        }
        return Ok(Val::List(parse_list(s, line)?));
    }
    if s == "true" || s == "false" {
        return Ok(Val::Bool(s == "true"));
    }
    if s.starts_with('"') || s.starts_with('\'') {
        return Ok(Val::Str(parse_string(s, line)?));
    }
    match s.parse::<i64>() {
        Ok(i) => Ok(Val::Int(i)),
        Err(_) => Err(ConfigError::at(
            line,
            format!("{s:?} is not a string, list, boolean or integer"),
        )),
    }
}

/// Strip an unquoted trailing comment. A `#` inside a string is content, not a comment.
fn strip_comment(s: &str) -> &str {
    let mut in_str = false;
    let mut esc = false;
    for (i, c) in s.char_indices() {
        match c {
            _ if esc => esc = false,
            '\\' if in_str => esc = true,
            '"' => in_str = !in_str,
            '#' if !in_str => return s[..i].trim_end(),
            _ => {}
        }
    }
    s
}

impl Config {
    /// Read and parse the file. A missing file is `Ok(None)`: `init` writes one, and `run` can
    /// be given everything on the command line.
    pub fn read(path: &Path) -> Result<Option<Config>, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Config::parse(&text).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ConfigError::at(0, e.to_string())),
        }
    }

    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let mut cfg = Config::default();
        let mut table = String::new();
        let mut seen: Vec<String> = Vec::new();
        let mut drafts: Vec<TableDraft> = Vec::new();
        for (n, raw) in text.lines().enumerate() {
            let line = n + 1;
            let s = strip_comment(raw).trim();
            if s.is_empty() {
                continue;
            }
            if let Some(rest) = s.strip_prefix('[') {
                if s.starts_with("[[") {
                    return Err(ConfigError::at(line, "arrays of tables are outside the subset"));
                }
                let name = rest
                    .strip_suffix(']')
                    .ok_or_else(|| ConfigError::at(line, "a table header must end in ]"))?
                    .trim();
                if let Some(label) = name.strip_prefix("bus.") {
                    if !bare_key(label) {
                        return Err(ConfigError::at(
                            line,
                            format!("[bus.{label}]: {label:?} is not a bare key"),
                        ));
                    }
                    if drafts.iter().any(|d| d.label == label) {
                        return Err(ConfigError::at(line, format!("[bus.{label}] is given twice")));
                    }
                    drafts.push(TableDraft {
                        label: label.to_string(),
                        line,
                        ..TableDraft::default()
                    });
                } else if !matches!(name, "keys" | "attestation" | "hooks") {
                    return Err(ConfigError::at(line, format!("unknown table [{name}]")));
                }
                table = name.to_string();
                continue;
            }
            let (key, value) = s
                .split_once('=')
                .ok_or_else(|| ConfigError::at(line, "expected key = value"))?;
            let key = key.trim();
            if key.contains('.') {
                return Err(ConfigError::at(line, "dotted keys are outside the subset"));
            }
            if !bare_key(key) {
                return Err(ConfigError::at(line, format!("{key:?} is not a bare key")));
            }
            let full = if table.is_empty() {
                key.to_string()
            } else {
                format!("{table}.{key}")
            };
            if seen.contains(&full) {
                return Err(ConfigError::at(line, format!("{full} is set twice")));
            }
            seen.push(full.clone());
            let val = parse_value(value.trim(), line)?;
            let wrong =
                |want: &str, got: &Val| ConfigError::at(line, format!("{full} must be {want}, not {}", got.kind()));
            // An empty value is **not set**, not a setting whose value is the empty string: the
            // template [`Config::render`] writes leaves every setting it was not given empty,
            // so `init` has to be able to read back the file it just wrote and a later `--id`
            // or `PLASMA_CORE_ID` has to still reach it. Before this, an `init` with no `--bootstrap`
            // wrote `bootstrap = ""` and then refused its own file with "must be 32 bytes of hex".
            let set = |v: String| Some(v).filter(|s| !s.is_empty());
            if table.starts_with("bus.") {
                let d = drafts.last_mut().expect("a bus table header pushed a draft");
                match (key, val) {
                    ("url", Val::Str(v)) => d.url = set(v),
                    ("bus_id", Val::Str(v)) => d.bus_id = set(v),
                    ("bootstrap", Val::Str(v)) => {
                        d.bootstrap = set(v).map(|v| parse_bootstrap(&v, line)).transpose()?;
                    }
                    ("checkpoint_key", Val::Str(v)) => d.checkpoint_key = set(v),
                    ("witness_keys", Val::List(v)) => {
                        d.witness_keys = v.into_iter().filter(|s| !s.is_empty()).collect();
                    }
                    ("state", Val::Str(v)) => {
                        d.state = Some(BusState::parse(&v).ok_or_else(|| {
                            ConfigError::at(
                                line,
                                format!("{full} must be joining, dual, draining or retired, not {v:?}"),
                            )
                        })?);
                    }
                    ("url" | "bus_id" | "bootstrap" | "checkpoint_key" | "state", ref other) => {
                        return Err(wrong("a string", other));
                    }
                    ("witness_keys", ref other) => return Err(wrong("a list of strings", other)),
                    _ => return Err(ConfigError::at(line, format!("unknown key {full}"))),
                }
                continue;
            }
            match (full.as_str(), val) {
                ("schema", Val::Int(v)) if v == 1 || v == 2 => cfg.schema = Some(v),
                ("schema", Val::Int(v)) => {
                    return Err(ConfigError::at(
                        line,
                        format!("schema {v} is not one this sidecar reads (1 or 2)"),
                    ));
                }
                ("schema", ref other) => return Err(wrong("an integer", other)),
                ("send_on", Val::Str(v)) => cfg.send_on = set(v),
                ("id", Val::Str(v)) => cfg.id = set(v),
                ("bus", Val::Str(v)) => cfg.bus = set(v),
                ("bus_id", Val::Str(v)) => cfg.bus_id = set(v),
                ("bootstrap", Val::Str(v)) => {
                    cfg.bootstrap = set(v).map(|v| parse_bootstrap(&v, line)).transpose()?;
                }
                ("checkpoint_key", Val::Str(v)) => cfg.checkpoint_key = set(v),
                ("witness_keys", Val::List(v)) => cfg.witness_keys = v.into_iter().filter(|s| !s.is_empty()).collect(),
                ("classes", Val::List(v)) => cfg.classes = v,
                ("audit_mode", Val::Str(v)) => cfg.audit_mode = set(v),
                ("audit_canary", Val::List(v)) => cfg.audit_canary = v.into_iter().filter(|s| !s.is_empty()).collect(),
                ("keys.kek", Val::Str(v)) => cfg.kek = set(v),
                ("attestation.plugin", Val::Str(v)) => cfg.attestation = set(v),
                ("hooks.on_item", Val::Str(v)) => cfg.on_item = set(v),
                ("lease_s", Val::Int(v)) if (60..=86_400).contains(&v) => cfg.lease_s = Some(v),
                ("max_deliveries", Val::Int(v)) if (1..=100).contains(&v) => cfg.max_deliveries = Some(v as u64),
                ("lease_s", Val::Int(_)) => return Err(ConfigError::at(line, "lease_s must be 60..=86400")),
                ("max_deliveries", Val::Int(_)) => return Err(ConfigError::at(line, "max_deliveries must be 1..=100")),
                ("lease_s" | "max_deliveries", ref other) => return Err(wrong("an integer", other)),
                (
                    "id" | "bus" | "bus_id" | "bootstrap" | "checkpoint_key" | "keys.kek" | "attestation.plugin"
                    | "hooks.on_item" | "audit_mode" | "send_on",
                    ref other,
                ) => return Err(wrong("a string", other)),
                ("classes" | "witness_keys" | "audit_canary", ref other) => {
                    return Err(wrong("a list of strings", other));
                }
                (other, _) => return Err(ConfigError::at(line, format!("unknown key {other}"))),
            }
        }
        cfg.close_tables(drafts)?;
        Ok(cfg)
    }

    /// The end of the file: check the tables against the schema and fill the one-bus view.
    fn close_tables(&mut self, drafts: Vec<TableDraft>) -> Result<(), ConfigError> {
        if self.schema != Some(2) {
            if let Some(d) = drafts.first() {
                return Err(ConfigError::at(d.line, format!("[bus.{}] needs schema = 2", d.label)));
            }
            if self.send_on.is_some() {
                return Err(ConfigError::at(0, "send_on needs schema = 2"));
            }
            return Ok(());
        }
        // In schema 2 the tables are the only place a bus is described: a top-level one as well
        // would be two answers to "which bus", and the file would not say which wins.
        let top = [
            ("bus", self.bus.is_some()),
            ("bus_id", self.bus_id.is_some()),
            ("bootstrap", self.bootstrap.is_some()),
            ("checkpoint_key", self.checkpoint_key.is_some()),
            ("witness_keys", !self.witness_keys.is_empty()),
        ];
        if let Some((k, _)) = top.iter().find(|(_, set)| *set) {
            return Err(ConfigError::at(
                0,
                format!("schema 2 keeps {k} in a [bus.<label>] table, not at the top"),
            ));
        }
        if drafts.is_empty() {
            return Err(ConfigError::at(0, "schema 2 needs at least one [bus.<label>] table"));
        }
        let mut buses = Vec::with_capacity(drafts.len());
        for d in drafts {
            let need = |what: &str| ConfigError::at(d.line, format!("[bus.{}] has no {what}", d.label));
            let bus_id = d.bus_id.ok_or_else(|| need("bus_id"))?;
            if buses.iter().any(|b: &BusTable| b.bus_id == bus_id) {
                return Err(ConfigError::at(
                    d.line,
                    format!("[bus.{}]: bus_id {bus_id:?} is in two tables", d.label),
                ));
            }
            buses.push(BusTable {
                url: d.url.ok_or_else(|| need("url"))?,
                bus_id,
                bootstrap: d.bootstrap.ok_or_else(|| need("bootstrap"))?,
                checkpoint_key: d.checkpoint_key,
                witness_keys: d.witness_keys,
                state: d.state.ok_or_else(|| need("state"))?,
                label: d.label,
            });
        }
        let on = self
            .send_on
            .as_deref()
            .ok_or_else(|| ConfigError::at(0, "schema 2 needs send_on"))?;
        let b = buses
            .iter()
            .find(|b| b.label == on)
            .ok_or_else(|| ConfigError::at(0, format!("send_on = {on:?} names no [bus.<label>] table")))?;
        if b.state != BusState::Dual {
            return Err(ConfigError::at(
                0,
                format!("send_on bus {on:?} is {}, not dual", b.state),
            ));
        }
        self.bus = Some(b.url.clone());
        self.bus_id = Some(b.bus_id.clone());
        self.bootstrap = Some(b.bootstrap);
        self.checkpoint_key = b.checkpoint_key.clone();
        self.witness_keys = b.witness_keys.clone();
        self.buses = buses;
        Ok(())
    }

    /// Every bus this file describes. Schema 1 is one bus named after its `bus_id`, in state
    /// `dual`, when the file holds all three of `bus`, `bus_id` and `bootstrap`; otherwise none
    /// (the flags or the environment supply the bus, as today).
    pub fn buses(&self) -> Vec<BusTable> {
        if self.schema == Some(2) {
            return self.buses.clone();
        }
        match (&self.bus, &self.bus_id, self.bootstrap) {
            (Some(url), Some(id), Some(bootstrap)) => vec![BusTable {
                label: label_of(id),
                url: url.clone(),
                bus_id: id.clone(),
                bootstrap,
                checkpoint_key: self.checkpoint_key.clone(),
                witness_keys: self.witness_keys.clone(),
                state: BusState::Dual,
            }],
            _ => Vec::new(),
        }
    }

    /// The bus new transactions go on, if the file names one.
    pub fn send_on_bus(&self) -> Option<BusTable> {
        let all = self.buses();
        match self.send_on.as_deref() {
            Some(on) => all.into_iter().find(|b| b.label == on),
            None => all.into_iter().next(),
        }
    }

    /// This file at schema 2, if it is schema 1 and complete enough to name its bus.
    fn to_schema2(&self) -> Option<Config> {
        if self.schema == Some(2) {
            return Some(self.clone());
        }
        let b = self.buses().into_iter().next()?;
        Some(Config {
            schema: Some(2),
            send_on: Some(b.label.clone()),
            buses: vec![b],
            ..self.clone()
        })
    }

    /// Schema 2 as text, every setting the file holds and nothing it does not, so that
    /// `parse(render_schema2(c)) == c`; [`write_checked`] refuses to write a file for which
    /// that fails.
    fn render_schema2(&self) -> String {
        let quoted = |xs: &[String]| xs.iter().map(|c| format!("{:?}", Q(c))).collect::<Vec<_>>().join(", ");
        let mut o = String::from(
            "# plasma-core-sidecar — client-api §4.3, schema 2 (A-139 S6). A strict subset of TOML: flat\n\
             # strings, string lists, booleans, integers and one level of tables. Anything else is\n\
             # refused with its line number rather than ignored. The [bus.<label>] tables are\n\
             # edited by the sidecar (bus-move, retire), never by hand.\n",
        );
        o += "schema    = 2\n";
        if let Some(v) = &self.id {
            o += &format!("id        = {:?}\n", Q(v));
        }
        o += &format!("send_on   = {:?}\n", Q(self.send_on.as_deref().unwrap_or_default()));
        o += &format!("classes   = [{}]\n", quoted(&self.classes));
        if let Some(v) = &self.audit_mode {
            o += &format!("audit_mode = {:?}\n", Q(v));
        }
        if !self.audit_canary.is_empty() {
            o += &format!("audit_canary = [{}]\n", quoted(&self.audit_canary));
        }
        if let Some(v) = self.lease_s {
            o += &format!("lease_s = {v}\n");
        }
        if let Some(v) = self.max_deliveries {
            o += &format!("max_deliveries = {v}\n");
        }
        if let Some(v) = &self.kek {
            o += &format!(
                "\n[keys]\nkek = {:?}        # env:NAME | file:PATH | none   (M7)\n",
                Q(v)
            );
        }
        if let Some(v) = &self.attestation {
            o += &format!("\n[attestation]\nplugin = {:?}     # M7\n", Q(v));
        }
        if let Some(v) = &self.on_item {
            o += &format!("\n[hooks]\non_item = {:?}    # M4 step 7 (A4.5)\n", Q(v));
        }
        for b in &self.buses {
            o += &format!(
                "\n[bus.{}]\n\
                 url       = {:?}\n\
                 bus_id    = {:?}\n\
                 bootstrap = {:?}\n\
                 checkpoint_key = {:?}\n\
                 witness_keys   = [{}]\n\
                 state     = {:?}\n",
                b.label,
                Q(&b.url),
                Q(&b.bus_id),
                hex::encode(b.bootstrap),
                Q(b.checkpoint_key.as_deref().unwrap_or_default()),
                quoted(&b.witness_keys),
                b.state.as_str(),
            );
        }
        o
    }

    /// The file `init` writes: the spec's template with this identity's settings filled in.
    ///
    /// A config that names its whole bus (`bus`, `bus_id` and `bootstrap`) is written at
    /// schema 2, so a fresh home never needs a migration; one that does not is the schema-1
    /// template with the gaps left empty, for the flags or the environment to fill.
    pub fn render(&self) -> String {
        if let Some(mut c) = self.to_schema2() {
            c.kek.get_or_insert_with(|| "none".into());
            c.attestation.get_or_insert_with(|| "none".into());
            c.on_item.get_or_insert_with(String::new);
            return c.render_schema2();
        }
        let quoted = |xs: &[String]| xs.iter().map(|c| format!("{:?}", Q(c))).collect::<Vec<_>>().join(", ");
        let classes = quoted(&self.classes);
        let witnesses = quoted(&self.witness_keys);
        format!(
            "# plasma-core-sidecar — client-api §4.3. A strict subset of TOML: flat strings, string\n\
             # lists, booleans, integers and one level of tables. Anything else is refused with\n\
             # its line number rather than ignored.\n\
             id        = {:?}\n\
             bus       = {:?}\n\
             bus_id    = {:?}\n\
             bootstrap = {:?}\n\
             checkpoint_key = {:?}  # the bus's checkpoint verifier key: name+keyid+base64\n\
             witness_keys   = [{}]  # the witnesses whose cosignature makes a note witnessed\n\
             \n\
             # Without BOTH of the two above, nothing can ever be witnessed: every registry\n\
             # entry stays provisional and `verify` never says final (client-api §4.3.1).\n\
             classes   = [{}]\n\
             \n\
             [keys]\n\
             kek = {:?}        # env:NAME | file:PATH | none   (M7)\n\
             \n\
             [attestation]\n\
             plugin = {:?}     # M7\n\
             \n\
             [hooks]\n\
             on_item = {:?}    # M4 step 7 (A4.5)\n",
            Q(self.id.as_deref().unwrap_or_default()),
            Q(self.bus.as_deref().unwrap_or_default()),
            Q(self.bus_id.as_deref().unwrap_or_default()),
            self.bootstrap.map(hex::encode).unwrap_or_default(),
            Q(self.checkpoint_key.as_deref().unwrap_or_default()),
            witnesses,
            classes,
            Q(self.kek.as_deref().unwrap_or("none")),
            Q(self.attestation.as_deref().unwrap_or("none")),
            Q(self.on_item.as_deref().unwrap_or_default()),
        )
    }
}

// ---- the file on disk: migration, backups and the table edits (A-139 S6, S9, S10) -----------

/// What [`migrate_in_place`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Migration {
    /// No `config.toml`: nothing to migrate (`init` writes schema 2).
    Absent,
    /// Already schema 2: a re-run is a no-op.
    Current,
    /// Schema 1 without all of `bus`, `bus_id` and `bootstrap`: the flags or the environment
    /// supply the bus, so there is no table to name. Left as it is, and read as today.
    Incomplete,
    /// Rewritten at schema 2; the old file is at `bak`.
    Migrated { bak: PathBuf },
    /// Not looked at: the caller asked to resolve without migrating (an upgrade that must keep
    /// schema 1 readable by the binary it may roll back to, until it is known to work).
    Skipped,
}

/// How long [`lock`] waits for another edit before it gives up. An edit holds the lock for one
/// read-check-write, well under a second; a holder still there after this is wedged, and a start
/// that waits on it forever would be an outage, so it fails instead.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The edit lock, a sibling of the config. Held only for the length of one edit: the running
/// sidecar and a `bus retire` from the shell are the two writers, and each read-modify-write
/// must see the other's result. The kernel drops it however the holder exits.
fn lock(path: &Path) -> Result<std::fs::File, ConfigError> {
    let lp = path.with_extension("lock");
    let bad = |why: String| ConfigError::at(0, format!("{}: {why}", lp.display()));
    if let Ok(m) = std::fs::symlink_metadata(&lp)
        && !m.file_type().is_file()
    {
        return Err(bad("not a regular file".into()));
    }
    let f = open_0600(&lp, false).map_err(|e| bad(e.to_string()))?;
    // No O_NOFOLLOW without libc: check instead that what was opened is what is at the path now,
    // a regular file and not a symlink, so a lock file swapped for a link is refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let here = std::fs::symlink_metadata(&lp).map_err(|e| bad(e.to_string()))?;
        let open = f.metadata().map_err(|e| bad(e.to_string()))?;
        if !here.file_type().is_file() || (here.dev(), here.ino()) != (open.dev(), open.ino()) {
            return Err(bad(
                "changed while it was opened; refusing to lock through a link".into()
            ));
        }
    }
    let start = std::time::Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < LOCK_WAIT => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(bad(format!(
                    "held by another edit for over {}s; refusing to wait",
                    LOCK_WAIT.as_secs()
                )));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(bad(format!("lock: {e}"))),
        }
    }
}

fn open_0600(p: &Path, create_new: bool) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true);
    if create_new {
        o.create_new(true);
    } else {
        o.read(true).create(true).truncate(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p)
}

/// The directory `dest` lives in. A bare relative name has parent `Some("")`, and
/// `File::open("")` fails ENOENT after the rename has already replaced `dest` (S1U3-1), so an
/// empty parent is the current directory.
fn parent_dir(dest: &Path) -> &Path {
    dest.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Write `bytes` to `dest` atomically: a new 0600 temp file beside it, fsync, rename, fsync the
/// directory. A crash leaves the old file or the new one, never half of either.
fn write_atomic(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = parent_dir(dest);
    let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("config");
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    // A per-call counter: two writers in one process never share a temp name.
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp); // a leftover from a killed run of this same pid
    let mut f = open_0600(&tmp, true)?;
    let done = f
        .write_all(bytes)
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, dest));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done?;
    std::fs::File::open(dir)?.sync_all()
}

/// Copy the config to `config.toml.<reason>.<unix-ts>.bak` beside it, atomically (temp, fsync,
/// rename), never as a hard link, because the config is rewritten in place. An existing backup
/// is never overwritten: a second one in the same second gets `-1`, `-2`, ... Returns the path.
///
/// `reason` is a bare key such as `schema1` or `retire-<label>`.
pub fn backup_config(path: &Path, reason: &str) -> Result<PathBuf, ConfigError> {
    if !bare_key(reason) {
        return Err(ConfigError::at(
            0,
            format!("backup reason {reason:?} is not a bare key"),
        ));
    }
    let io = |e: std::io::Error| ConfigError::at(0, format!("backup of {}: {e}", path.display()));
    let bytes = std::fs::read(path).map_err(io)?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or(CONFIG_FILE);
    for n in 0..100 {
        let suffix = if n == 0 { String::new() } else { format!("-{n}") };
        let bak = path.with_file_name(format!("{name}.{reason}.{ts}{suffix}.bak"));
        if std::fs::symlink_metadata(&bak).is_ok() {
            continue;
        }
        write_atomic(&bak, &bytes).map_err(io)?;
        return Ok(bak);
    }
    Err(ConfigError::at(
        0,
        format!("backup of {}: 100 backups in one second", path.display()),
    ))
}

/// Render `cfg`, check that it parses back to exactly `cfg`, back up the old file and write the
/// new one. Fail closed: a render the parser would read differently is never written.
fn write_checked(path: &Path, cfg: &Config, reason: &str) -> Result<PathBuf, ConfigError> {
    let text = cfg.render_schema2();
    let back = Config::parse(&text).map_err(|e| ConfigError::at(0, format!("refusing to write: {e}")))?;
    if &back != cfg {
        return Err(ConfigError::at(
            0,
            "refusing to write: the new file would not read back as written",
        ));
    }
    let bak = backup_config(path, reason)?;
    write_atomic(path, text.as_bytes()).map_err(|e| ConfigError::at(0, format!("{}: {e}", path.display())))?;
    Ok(bak)
}

fn migrate_locked(path: &Path) -> Result<(Migration, Option<Config>), ConfigError> {
    let Some(cfg) = Config::read(path)? else {
        return Ok((Migration::Absent, None));
    };
    if cfg.schema == Some(2) {
        return Ok((Migration::Current, Some(cfg)));
    }
    let Some(new) = cfg.to_schema2() else {
        return Ok((Migration::Incomplete, Some(cfg)));
    };
    let bak = write_checked(path, &new, "schema1")?;
    Ok((Migration::Migrated { bak }, Some(new)))
}

/// Rewrite a schema-1 `config.toml` as schema 2, in place, after a `.bak` (S6). Unattended and
/// idempotent: no prompt, a second run is [`Migration::Current`], and every failure is an
/// error with nothing changed. Only the file at `path` is touched: the home is whichever one
/// the caller resolved (`--home`, else `PLASMA_CORE_HOME`), and a second home on the pod is left
/// alone for the retire path to archive.
pub fn migrate_in_place(path: &Path) -> Result<Migration, ConfigError> {
    // Never create a lock file in a home that has no config (or does not exist yet).
    match std::fs::symlink_metadata(path) {
        Err(_) => return Ok(Migration::Absent),
        // A rewrite renames a new file over `path`, which would replace a link with a file
        // (or write through it to somewhere else): refuse, change nothing.
        Ok(m) if m.file_type().is_symlink() => {
            return Err(ConfigError::at(
                0,
                "config.toml is a symlink: refusing to migrate it in place",
            ));
        }
        Ok(_) => {}
    }
    let _l = lock(path)?;
    migrate_locked(path).map(|(m, _)| m)
}

/// One locked edit of the tables: migrate first if the file is schema 1, apply `f`, and write
/// with a backup only if anything changed. Returns the backup, `None` for a no-op.
fn edit(
    path: &Path,
    reason: &str,
    f: impl FnOnce(&mut Config) -> Result<(), ConfigError>,
) -> Result<Option<PathBuf>, ConfigError> {
    // An edit needs a config; checking first keeps it from leaving a config.lock in a home
    // that has none.
    if !path.exists() {
        return Err(ConfigError::at(0, "no config.toml to edit"));
    }
    let _l = lock(path)?;
    let (m, cfg) = migrate_locked(path)?;
    let mut cfg = match (m, cfg) {
        (Migration::Absent, _) | (_, None) => return Err(ConfigError::at(0, "no config.toml to edit")),
        (Migration::Incomplete, _) => {
            return Err(ConfigError::at(
                0,
                "config.toml does not name its bus (bus, bus_id, bootstrap): run init",
            ));
        }
        (_, Some(c)) => c,
    };
    let before = cfg.clone();
    f(&mut cfg)?;
    if cfg == before {
        return Ok(None);
    }
    // The one-bus view follows send_on, as `parse` would set it.
    let text = cfg.render_schema2();
    let cfg = Config::parse(&text).map_err(|e| ConfigError::at(0, format!("refusing to write: {e}")))?;
    write_checked(path, &cfg, reason).map(Some)
}

fn find<'a>(cfg: &'a mut Config, label: &str) -> Result<&'a mut BusTable, ConfigError> {
    cfg.buses
        .iter_mut()
        .find(|b| b.label == label)
        .ok_or_else(|| ConfigError::at(0, format!("no [bus.{label}] table")))
}

/// Add a `[bus.<label>]` table (S9 step 4). It must be new, in state `joining`, and its label
/// and `bus_id` must be unused. Re-adding the identical table is a no-op.
pub fn add_bus(path: &Path, bus: &BusTable) -> Result<Option<PathBuf>, ConfigError> {
    if !bare_key(&bus.label) {
        return Err(ConfigError::at(0, format!("{:?} is not a bare key", bus.label)));
    }
    edit(path, &format!("add-{}", bus.label), |cfg| {
        if let Some(have) = cfg.buses.iter().find(|b| b.label == bus.label) {
            return if have == bus {
                Ok(())
            } else {
                Err(ConfigError::at(0, format!("[bus.{}] exists and differs", bus.label)))
            };
        }
        if bus.state != BusState::Joining {
            return Err(ConfigError::at(
                0,
                format!("a new bus starts joining, not {}", bus.state),
            ));
        }
        if cfg.buses.iter().any(|b| b.bus_id == bus.bus_id) {
            return Err(ConfigError::at(
                0,
                format!("bus_id {:?} is already in a table", bus.bus_id),
            ));
        }
        cfg.buses.push(bus.clone());
        Ok(())
    })
}

/// Move a bus forward in its life (S9, S10). Forward only; the same state is a no-op; the
/// `send_on` bus cannot drain or retire (move `send_on` first).
pub fn set_state(path: &Path, label: &str, to: BusState) -> Result<Option<PathBuf>, ConfigError> {
    edit(path, &format!("{}-{label}", to.as_str()), |cfg| {
        let on = cfg.send_on.clone();
        let b = find(cfg, label)?;
        if b.state == to {
            return Ok(());
        }
        if !b.state.may_become(to) {
            return Err(ConfigError::at(
                0,
                format!("[bus.{label}] cannot go from {} to {to}", b.state),
            ));
        }
        if on.as_deref() == Some(label) && !matches!(to, BusState::Dual) {
            return Err(ConfigError::at(
                0,
                format!("[bus.{label}] is send_on; move send_on before it goes {to}"),
            ));
        }
        b.state = to;
        Ok(())
    })
}

/// Point new transactions at another bus (S10, from `send_on_from`). It must be `dual`.
pub fn set_send_on(path: &Path, label: &str) -> Result<Option<PathBuf>, ConfigError> {
    edit(path, &format!("send-on-{label}"), |cfg| {
        let b = find(cfg, label)?;
        if b.state != BusState::Dual {
            return Err(ConfigError::at(
                0,
                format!("send_on must be a dual bus; [bus.{label}] is {}", b.state),
            ));
        }
        cfg.send_on = Some(label.to_string());
        Ok(())
    })
}

/// Remove a retired bus's table (S10, after its journal rows are archived). Removing a table
/// that is already gone is a no-op.
pub fn remove_bus(path: &Path, label: &str) -> Result<Option<PathBuf>, ConfigError> {
    edit(path, &format!("retire-{label}"), |cfg| {
        let Some(i) = cfg.buses.iter().position(|b| b.label == label) else {
            return Ok(());
        };
        if cfg.buses[i].state != BusState::Retired {
            let state = cfg.buses[i].state;
            return Err(ConfigError::at(
                0,
                format!("[bus.{label}] is {state}; only a retired bus is removed"),
            ));
        }
        cfg.buses.remove(i);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    const PIN2: &str = "0202020202020202020202020202020202020202020202020202020202020202";

    fn home(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("plasma-core-config-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn schema1() -> String {
        format!(
            "# hand comment\nid = \"a\"\nbus = \"http://bus-a:8080\"\nbus_id = \"plasma-core-v1\"\nbootstrap = \"{PIN}\"\n\
             checkpoint_key = \"ck+1+AA\"\nwitness_keys = [\"w1\"]\nclasses = [\"build\"]\nlease_s = 900\n\
             audit_mode = \"accept\"\naudit_canary = [\"b\"]\n\
             [keys]\nkek = \"none\"\n[hooks]\non_item = \"/bin/true\"\n"
        )
    }

    fn table(label: &str, id: &str, state: &str) -> String {
        format!(
            "[bus.{label}]\nurl = \"http://{label}\"\nbus_id = \"{id}\"\n\
             bootstrap = \"{PIN}\"\nstate = \"{state}\"\n"
        )
    }

    fn baks(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".bak"))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn schema_1_is_one_dual_bus_named_after_its_bus_id() {
        let c = Config::parse(&schema1()).unwrap();
        assert_eq!(c.schema, None);
        let b = c.buses();
        assert_eq!(b.len(), 1);
        assert_eq!((b[0].label.as_str(), b[0].state), ("plasma-core-v1", BusState::Dual));
        assert_eq!(c.send_on_bus().unwrap().url, "http://bus-a:8080");
        assert_eq!(label_of("bus.v1/x"), "bus-v1-x");
        // incomplete: the flags supply the bus
        assert!(Config::parse("bus_id = \"x\"\n").unwrap().buses().is_empty());
    }

    #[test]
    fn schema_2_reads_every_table_and_views_the_send_on_bus() {
        let t = format!(
            "schema = 2\nsend_on = \"v2\"\n{}witness_keys = [\"w\"]\n{}",
            table("v1", "id-1", "draining"),
            table("v2", "id-2", "dual")
        );
        let c = Config::parse(&t).unwrap();
        assert_eq!(c.buses.len(), 2);
        assert_eq!(c.buses[0].witness_keys, vec!["w".to_string()]);
        assert_eq!(
            (c.bus_id.as_deref(), c.bus.as_deref()),
            (Some("id-2"), Some("http://v2"))
        );
        assert!(c.witness_keys.is_empty());
        assert!(c.buses[0].state.is_read() && !BusState::Joining.is_read());
    }

    #[test]
    fn schema_2_refuses_what_would_be_ambiguous_or_incomplete() {
        let ok = table("v1", "i", "dual");
        let cases = [
            (ok.clone(), "needs schema = 2"),
            ("send_on = \"v1\"\n".to_string(), "send_on needs schema = 2"),
            ("schema = 3\n".to_string(), "schema 3"),
            (
                format!("schema = 2\nsend_on = \"v1\"\nbus_id = \"i\"\n{ok}"),
                "keeps bus_id",
            ),
            ("schema = 2\nsend_on = \"v1\"\n".to_string(), "at least one"),
            (format!("schema = 2\n{ok}"), "needs send_on"),
            (format!("schema = 2\nsend_on = \"v9\"\n{ok}"), "names no"),
            (
                format!("schema = 2\nsend_on = \"v1\"\n{}", table("v1", "i", "draining")),
                "not dual",
            ),
            (
                format!("schema = 2\nsend_on = \"v1\"\n{ok}{}", table("v2", "i", "joining")),
                "in two tables",
            ),
            (format!("schema = 2\nsend_on = \"v1\"\n{ok}[bus.v1]\n"), "given twice"),
            (
                format!("schema = 2\nsend_on = \"v1\"\n{ok}{}", "[bus.v2]\nbus_id = \"j\"\n"),
                "has no url",
            ),
            (
                format!("schema = 2\nsend_on = \"v1\"\n{}", table("v1", "i", "gone")),
                "must be joining",
            ),
            (
                format!("schema = 2\nsend_on = \"v1\"\n{ok}color = \"x\"\n"),
                "unknown key bus.v1.color",
            ),
            (
                "schema = 2\nsend_on = \"v1\"\n[bus.a.b]\n".to_string(),
                "not a bare key",
            ),
        ];
        for (text, want) in cases {
            let e = Config::parse(&text).unwrap_err().to_string();
            assert!(e.contains(want), "{text:?}: {e}");
        }
    }

    #[test]
    fn render_writes_schema_2_for_a_complete_bus_and_the_template_otherwise() {
        let c = Config {
            id: Some("a".into()),
            bus: Some("http://b".into()),
            bus_id: Some("bid".into()),
            bootstrap: Some([1; 32]),
            ..Config::default()
        };
        let back = Config::parse(&c.render()).unwrap();
        assert_eq!((back.schema, back.send_on.as_deref()), (Some(2), Some("bid")));
        assert_eq!(back.kek.as_deref(), Some("none"));
        let partial = Config {
            bus_id: Some("bid".into()),
            ..Config::default()
        };
        let back = Config::parse(&partial.render()).unwrap();
        assert_eq!((back.schema, back.bus_id.as_deref()), (None, Some("bid")));
    }

    #[test]
    fn migration_is_in_place_after_a_bak_and_a_rerun_is_a_no_op() {
        let d = home("migrate");
        let p = d.join(CONFIG_FILE);
        std::fs::write(&p, schema1()).unwrap();
        let old = Config::parse(&schema1()).unwrap();
        let Migration::Migrated { bak } = migrate_in_place(&p).unwrap() else {
            panic!("not migrated")
        };
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), schema1());
        assert!(
            bak.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("config.toml.schema1.")
        );
        let new = Config::read(&p).unwrap().unwrap();
        assert_eq!(new.schema, Some(2));
        assert_eq!(new.buses, old.buses());
        // every other setting survives, and the one-bus view is the old top level
        let view = Config {
            schema: None,
            send_on: None,
            buses: Vec::new(),
            ..new.clone()
        };
        assert_eq!(view, old);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(&bak).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let text = std::fs::read(&p).unwrap();
        assert_eq!(migrate_in_place(&p).unwrap(), Migration::Current);
        assert_eq!(std::fs::read(&p).unwrap(), text);
        assert_eq!(baks(&d).len(), 1);
        assert!(
            !d.read_dir()
                .unwrap()
                .any(|e| e.unwrap().file_name().to_string_lossy().ends_with(".tmp"))
        );
    }

    #[test]
    fn migration_leaves_incomplete_absent_and_broken_files_alone() {
        let d = home("leave");
        let p = d.join(CONFIG_FILE);
        assert_eq!(migrate_in_place(&p).unwrap(), Migration::Absent);
        assert!(!d.join("config.lock").exists(), "no lock file in a home with no config");
        assert_eq!(
            migrate_in_place(&d.join("nohome").join(CONFIG_FILE)).unwrap(),
            Migration::Absent
        );
        std::fs::write(&p, "bus_id = \"x\"\n").unwrap();
        assert_eq!(migrate_in_place(&p).unwrap(), Migration::Incomplete);
        std::fs::write(&p, "bus_id = \"x\"\nbogus = 1\n").unwrap();
        assert!(migrate_in_place(&p).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "bus_id = \"x\"\nbogus = 1\n");
        assert!(baks(&d).is_empty());
    }

    #[test]
    fn a_bus_moves_forward_through_its_life_and_each_step_is_idempotent() {
        let d = home("life");
        let p = d.join(CONFIG_FILE);
        std::fs::write(&p, schema1()).unwrap();
        let v2 = BusTable {
            label: "v2".into(),
            url: "http://bus-b".into(),
            bus_id: "plasma-core-v2".into(),
            bootstrap: hex::decode(PIN2).unwrap().try_into().unwrap(),
            checkpoint_key: None,
            witness_keys: Vec::new(),
            state: BusState::Joining,
        };
        // the first edit migrates first (schema1 bak), then backs up again for itself
        assert!(add_bus(&p, &v2).unwrap().is_some());
        assert_eq!(baks(&d).len(), 2);
        assert_eq!(add_bus(&p, &v2).unwrap(), None);
        let c = Config::read(&p).unwrap().unwrap();
        assert_eq!(
            c.buses.iter().map(|b| b.state).collect::<Vec<_>>(),
            [BusState::Dual, BusState::Joining]
        );
        assert_eq!(c.bus_id.as_deref(), Some("plasma-core-v1"));

        assert!(set_send_on(&p, "v2").unwrap_err().to_string().contains("joining"));
        assert!(set_state(&p, "v2", BusState::Dual).unwrap().is_some());
        assert_eq!(set_state(&p, "v2", BusState::Dual).unwrap(), None);
        let e = set_state(&p, "plasma-core-v1", BusState::Draining)
            .unwrap_err()
            .to_string();
        assert!(e.contains("is send_on"), "{e}");
        set_send_on(&p, "v2").unwrap();
        let c = Config::read(&p).unwrap().unwrap();
        assert_eq!(
            (c.bus_id.as_deref(), c.bus.as_deref()),
            (Some("plasma-core-v2"), Some("http://bus-b"))
        );
        // the settings outside the tables survive every edit
        assert_eq!((c.lease_s, c.on_item.as_deref()), (Some(900), Some("/bin/true")));

        assert!(
            remove_bus(&p, "plasma-core-v1")
                .unwrap_err()
                .to_string()
                .contains("only a retired")
        );
        set_state(&p, "plasma-core-v1", BusState::Draining).unwrap();
        assert!(
            set_state(&p, "plasma-core-v1", BusState::Dual)
                .unwrap_err()
                .to_string()
                .contains("cannot go")
        );
        set_state(&p, "plasma-core-v1", BusState::Retired).unwrap();
        let bak = remove_bus(&p, "plasma-core-v1").unwrap().unwrap();
        assert!(
            bak.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("config.toml.retire-plasma-core-v1.")
        );
        assert_eq!(remove_bus(&p, "plasma-core-v1").unwrap(), None);
        let c = Config::read(&p).unwrap().unwrap();
        assert_eq!(c.buses.len(), 1);
        assert_eq!(c.buses[0].label, "v2");
    }

    #[test]
    fn add_bus_refuses_a_bus_that_is_not_new() {
        let d = home("addref");
        let p = d.join(CONFIG_FILE);
        std::fs::write(&p, schema1()).unwrap();
        let mut b = Config::parse(&schema1()).unwrap().buses().remove(0);
        b.label = "other".into();
        b.state = BusState::Joining;
        assert!(add_bus(&p, &b).unwrap_err().to_string().contains("already in a table"));
        b.bus_id = "fresh".into();
        b.state = BusState::Dual;
        assert!(add_bus(&p, &b).unwrap_err().to_string().contains("starts joining"));
        b.label = "plasma-core-v1".into();
        assert!(add_bus(&p, &b).unwrap_err().to_string().contains("exists and differs"));
        b.label = "a b".into();
        assert!(add_bus(&p, &b).unwrap_err().to_string().contains("bare key"));
        std::fs::write(d.join("inc.toml"), "bus_id = \"x\"\n").unwrap();
        assert!(
            set_state(&d.join("inc.toml"), "x", BusState::Dual)
                .unwrap_err()
                .to_string()
                .contains("run init")
        );
    }

    #[test]
    fn values_round_trip_through_the_subset_escaper() {
        // \r, a control character, a combining mark and non-ASCII: Debug would write \r or
        // \u{..}, which the parser refuses.
        let odd = "a\rb\u{1}c e\u{301} \u{e9}\\\"\t\n#x";
        let mut c = Config::parse(&format!("schema = 2\nsend_on = \"v1\"\n{}", table("v1", "i", "dual"))).unwrap();
        c.on_item = Some(odd.into());
        c.buses[0].url = odd.into();
        let back = Config::parse(&c.render_schema2()).unwrap();
        assert_eq!((back.on_item.as_deref(), back.buses[0].url.as_str()), (Some(odd), odd));
    }

    #[test]
    fn an_edit_waits_a_bounded_time_for_the_lock_and_never_makes_one_without_a_config() {
        let d = home("lockwait");
        let p = d.join(CONFIG_FILE);
        assert!(set_state(&p, "x", BusState::Dual).is_err());
        assert!(!d.join("config.lock").exists());
        std::fs::write(&p, schema1()).unwrap();
        let held = lock(&p).unwrap();
        let t = std::time::Instant::now();
        let e = set_state(&p, "plasma-core-v1", BusState::Dual).unwrap_err().to_string();
        assert!(e.contains("refusing to wait"), "{e}");
        assert!(t.elapsed() >= LOCK_WAIT);
        drop(held);
        assert!(set_state(&p, "plasma-core-v1", BusState::Dual).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_file_that_is_a_link_is_refused() {
        let d = home("locklink");
        let p = d.join(CONFIG_FILE);
        std::fs::write(&p, schema1()).unwrap();
        std::fs::write(d.join("target"), "").unwrap();
        std::os::unix::fs::symlink(d.join("target"), d.join("config.lock")).unwrap();
        assert!(
            migrate_in_place(&p)
                .unwrap_err()
                .to_string()
                .contains("not a regular file")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_config_that_is_a_symlink_is_refused_and_left_alone() {
        let d = home("cfglink");
        let real = d.join("real.toml");
        std::fs::write(&real, schema1()).unwrap();
        let p = d.join(CONFIG_FILE);
        std::os::unix::fs::symlink(&real, &p).unwrap();
        let e = migrate_in_place(&p).unwrap_err().to_string();
        assert!(e.contains("symlink"), "{e}");
        assert!(std::fs::symlink_metadata(&p).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), schema1());
        assert!(!d.join("config.lock").exists());
    }

    #[test]
    fn backups_never_overwrite_and_take_a_bare_reason() {
        let d = home("bak");
        let p = d.join(CONFIG_FILE);
        std::fs::write(&p, "id = \"a\"\n").unwrap();
        let a = backup_config(&p, "schema1").unwrap();
        let b = backup_config(&p, "schema1").unwrap();
        assert_ne!(a, b);
        assert_eq!(std::fs::read(&b).unwrap(), b"id = \"a\"\n");
        assert!(backup_config(&p, "../x").is_err());
    }

    #[test]
    fn a_list_element_may_hold_a_comma() {
        let got = parse_list(r#"["a,b", "c", "d\"e,f"]"#, 1).unwrap();
        assert_eq!(got, vec!["a,b".to_string(), "c".to_string(), "d\"e,f".to_string()]);
        assert_eq!(parse_list("[]", 1).unwrap(), Vec::<String>::new());
        assert_eq!(parse_list(r#"["x"]"#, 1).unwrap(), vec!["x".to_string()]);
    }

    #[test]
    fn two_atomic_writes_never_share_a_temp_name() {
        let d = home("tmpseq");
        let dest = d.join("config.toml");
        for i in 0..4 {
            write_atomic(&dest, format!("n = {i}\n").as_bytes()).unwrap();
        }
        let left: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left.len(), 1, "no temp file is left behind: {left:?}");
    }

    /// S1U3-1: a bare file name is written in the current directory, not at an empty path.
    #[test]
    fn parent_dir_of_a_bare_name_is_the_current_directory() {
        assert_eq!(parent_dir(Path::new("config.toml")), Path::new("."));
        assert_eq!(parent_dir(Path::new("/x/config.toml")), Path::new("/x"));
        assert_eq!(parent_dir(Path::new("d/config.toml")), Path::new("d"));
    }
}
