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

use std::fmt;
use std::path::Path;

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

/// `["a", "b"]` on one line; an empty list is allowed, a trailing comma is not.
fn parse_list(s: &str, line: usize) -> Result<Vec<String>, ConfigError> {
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    inner
        .split(',')
        .map(|part| parse_string(part.trim(), line))
        .collect::<Result<Vec<_>, _>>()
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
                if !matches!(name, "keys" | "attestation" | "hooks") {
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
            if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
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
            match (full.as_str(), val) {
                ("id", Val::Str(v)) => cfg.id = set(v),
                ("bus", Val::Str(v)) => cfg.bus = set(v),
                ("bus_id", Val::Str(v)) => cfg.bus_id = set(v),
                ("bootstrap", Val::Str(v)) => {
                    cfg.bootstrap = match set(v) {
                        None => None,
                        Some(v) => {
                            let b = hex::decode(&v).map_err(|_| ConfigError::at(line, "bootstrap must be hex"))?;
                            Some(
                                b.try_into()
                                    .map_err(|_| ConfigError::at(line, "bootstrap must be 32 bytes of hex"))?,
                            )
                        }
                    };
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
                    | "hooks.on_item" | "audit_mode",
                    ref other,
                ) => return Err(wrong("a string", other)),
                ("classes" | "witness_keys" | "audit_canary", ref other) => {
                    return Err(wrong("a list of strings", other));
                }
                (other, _) => return Err(ConfigError::at(line, format!("unknown key {other}"))),
            }
        }
        Ok(cfg)
    }

    /// The file `init` writes: the spec's template with this identity's settings filled in.
    pub fn render(&self) -> String {
        let quoted = |xs: &[String]| xs.iter().map(|c| format!("{c:?}")).collect::<Vec<_>>().join(", ");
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
            self.id.clone().unwrap_or_default(),
            self.bus.clone().unwrap_or_default(),
            self.bus_id.clone().unwrap_or_default(),
            self.bootstrap.map(hex::encode).unwrap_or_default(),
            self.checkpoint_key.clone().unwrap_or_default(),
            witnesses,
            classes,
            self.kek.clone().unwrap_or_else(|| "none".into()),
            self.attestation.clone().unwrap_or_else(|| "none".into()),
            self.on_item.clone().unwrap_or_default(),
        )
    }
}
