// SPDX-License-Identifier: AGPL-3.0-only

//! Where the sidecar's settings come from, and in which order (client-api §4.3).
//!
//! Precedence is **flag, then `config.toml`, then the environment, then the default** — with two
//! exceptions that are not settings at all: a key file is never written over by any of them
//! (`init` refuses), and the bootstrap pin in `config.toml` is an operator's deliberate edit
//! rather than something a command rewrites (D28).
//!
//! The argument splitter lives here too, because every subcommand shares the same four settings
//! flags and an unknown flag has to be a usage error rather than a silent default: a sidecar
//! started with `--bus-url` instead of `--bus` must not come up pointed at nothing.

use crate::config::{BusState, BusTable, Config, Migration, label_of, migrate_in_place};
use plasma_core_client::audit::{AuditMode, AuditPolicy};
use plasma_core_client::bus::HttpLink;
use plasma_core_client::health::TASK_CLASS_NONE;
use plasma_core_client::journal::{Error as JournalError, Journal};
use plasma_core_client::keys::Keys;
use plasma_core_client::registry_view::Pins;
use plasma_core_client::signer::Signer;
use plasma_core_proto::checkpoint::{Known, parse_verifier_key};
use std::path::{Path, PathBuf};

pub const KEYS_DIR: &str = "keys";
pub const JOURNAL_FILE: &str = "journal.sqlite";
pub const HOME_DEFAULT: &str = ".plasma-core";

/// One command's arguments, split but not yet interpreted.
pub struct Argv {
    pub flags: Vec<(String, String)>,
    pub switches: Vec<String>,
    pub positional: Vec<String>,
}

impl Argv {
    pub fn flag(&self, name: &str) -> Option<&str> {
        self.flags.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    pub fn has(&self, name: &str) -> bool {
        self.switches.iter().any(|s| s == name)
    }
}

/// Split `args` into value flags, switches and positionals, refusing anything not named.
pub fn split(args: impl Iterator<Item = String>, value_flags: &[&str], switches: &[&str]) -> Result<Argv, String> {
    let mut out = Argv {
        flags: Vec::new(),
        switches: Vec::new(),
        positional: Vec::new(),
    };
    let mut it = args.peekable();
    while let Some(a) = it.next() {
        // T2: a bare `--` ends the flags; everything after it is positional.
        if a == "--" {
            out.positional.extend(it.by_ref());
            break;
        }
        if let Some(name) = a.strip_prefix("--") {
            if value_flags.contains(&name) {
                // T2: the next token is the value unless it is itself a flag.
                let v = it
                    .next_if(|n| !n.starts_with("--"))
                    .ok_or_else(|| format!("--{name} needs a value"))?;
                if out.flags.iter().any(|(k, _)| k == name) {
                    return Err(format!("--{name} given twice"));
                }
                out.flags.push((name.to_string(), v));
            } else if switches.contains(&name) {
                out.switches.push(name.to_string());
            } else {
                return Err(format!("unknown argument \"--{name}\""));
            }
        } else {
            out.positional.push(a);
        }
    }
    Ok(out)
}

pub fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

/// Flag, then `config.toml`, then the environment — the one place that order is written down.
pub fn pick(flag: Option<String>, file: Option<String>, var: &str) -> Option<String> {
    flag.or(file).or_else(|| env(var))
}

pub fn hex32(s: &str, what: &str) -> Result<[u8; 32], String> {
    let b = hex::decode(s).map_err(|_| format!("{what} must be hex"))?;
    b.try_into().map_err(|_| format!("{what} must be 32 bytes of hex"))
}

/// The settings a command may be given, as given — `None` is "not on the command line".
#[derive(Debug, Default, Clone)]
pub struct Flags {
    pub id: Option<String>,
    pub bus: Option<String>,
    pub bus_id: Option<String>,
    pub bootstrap: Option<[u8; 32]>,
    /// The checkpoint verifier key, still a string: parsing happens once, in [`Settings::resolve`],
    /// so a malformed pin is refused with the same message wherever it came from (§4.3.1, D33).
    pub checkpoint_key: Option<String>,
    /// The witness verifier keys, comma-separated on the command line. `None` is "not given";
    /// an empty list given on purpose is still no witness, and so still no finality.
    pub witness_keys: Option<Vec<String>>,
}

impl Flags {
    pub const VALUE_FLAGS: &'static [&'static str] = &[
        "home",
        "id",
        "bus",
        "bus-id",
        "bootstrap",
        "checkpoint-key",
        "witness-keys",
    ];

    pub fn of(a: &Argv) -> Result<Flags, String> {
        Ok(Flags {
            id: a.flag("id").map(str::to_string),
            bus: a.flag("bus").map(str::to_string),
            bus_id: a.flag("bus-id").map(str::to_string),
            bootstrap: match a.flag("bootstrap") {
                Some(h) => Some(hex32(h, "--bootstrap")?),
                None => None,
            },
            checkpoint_key: a.flag("checkpoint-key").map(str::to_string),
            witness_keys: a.flag("witness-keys").map(comma_list),
        })
    }
}

/// A comma-separated flag value as a list, the way the bus reads its own pin variables
/// (`core/plasma-core-core/src/lib.rs`): blanks dropped, so a trailing comma is not a key.
pub fn comma_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

/// `--home`, else `PLASMA_CORE_HOME`, else `$HOME/.plasma-core` (client-api §4).
pub fn home_of(a: &Argv) -> Result<PathBuf, String> {
    // T2: an empty `--home` is "not given", as an empty variable already is.
    if let Some(h) = a.flag("home").filter(|h| !h.is_empty()) {
        return Ok(PathBuf::from(h));
    }
    if let Some(h) = env("PLASMA_CORE_HOME") {
        return Ok(PathBuf::from(h));
    }
    env("HOME")
        .map(|h| PathBuf::from(h).join(HOME_DEFAULT))
        .ok_or_else(|| "no --home and no HOME".to_string())
}

pub fn keys_dir(home: &Path) -> PathBuf {
    home.join(KEYS_DIR)
}

pub fn journal_path(home: &Path) -> PathBuf {
    home.join(JOURNAL_FILE)
}

pub fn config_path(home: &Path) -> PathBuf {
    home.join(crate::config::CONFIG_FILE)
}

/// Everything a command needs to act as this identity.
pub struct Settings {
    pub home: PathBuf,
    pub id: String,
    pub bus: String,
    pub bus_id: String,
    pub bootstrap: [u8; 32],
    /// The checkpoint verifier key, parsed. `None` means no checkpoint can ever be verified, so
    /// every registry entry stays provisional — a legitimate deployment, but a loud one (§4.3.1).
    pub checkpoint_key: Option<Known>,
    /// The witness verifier keys, parsed. Empty means nothing can ever be witnessed.
    pub witness_keys: Vec<Known>,
    /// `audit_mode` and `audit_canary` (§6.4): file, then environment, then `off`.
    pub audit: AuditPolicy,
    /// The file as read, for the settings that are not resolved here (classes, kek, hooks).
    pub config: Config,
    /// Every bus, from the file (S6). One `dual` bus named after `bus_id` when the file is
    /// schema 1 or the bus came from the flags or the environment.
    pub buses: Vec<BusTable>,
    /// The label of the bus new transactions go on; `bus`, `bus_id`, `bootstrap` and the pins
    /// above are that bus's.
    pub send_on: String,
    /// What resolving did to `config.toml`: a schema-1 file is migrated in place (S6).
    pub migration: Migration,
}

/// The startup error for a failed in-place migration. A read-only or unwritable home is named
/// as such, with what to do, instead of a bare I/O message.
fn migration_error(path: &Path, m: &str) -> String {
    let low = m.to_lowercase();
    if low.contains("read-only") || low.contains("permission denied") {
        format!(
            "schema-2 migration of {}: {m} (the home looks read-only: make it writable, or migrate the config elsewhere and mount the result)",
            path.display()
        )
    } else {
        format!("schema-2 migration: {m}")
    }
}

impl Settings {
    /// Resolve flags against `config.toml` and the environment (flag > file > env > default).
    ///
    /// A complete schema-1 `config.toml` is first migrated to schema 2 in place, after a
    /// `.bak` (S6): unattended, idempotent, and an error with nothing changed if it fails. In
    /// schema 2 the bus lives in the file, so a flag that contradicts the `send_on` bus is
    /// refused rather than preferred.
    pub fn resolve(home: PathBuf, f: &Flags) -> Result<Settings, String> {
        Self::resolve_with(home, f, true)
    }

    /// [`Settings::resolve`], with the schema-2 migration on start made optional. With `migrate`
    /// false the file is read as it is (schema 1 stays one bus) and [`migrate_in_place`] is left
    /// for the caller to run once it is safe to.
    pub fn resolve_with(home: PathBuf, f: &Flags, migrate: bool) -> Result<Settings, String> {
        let path = config_path(&home);
        let migration = if migrate {
            migrate_in_place(&path).map_err(|e| migration_error(&path, &e.to_string()))?
        } else {
            Migration::Skipped
        };
        let config = Config::read(&path).map_err(|e| e.to_string())?.unwrap_or_default();
        if config.schema == Some(2) {
            let bad = conflicts(f, &config);
            if !bad.is_empty() {
                return Err(format!(
                    "config.toml (schema 2) names the bus; refusing a flag that says otherwise — {}",
                    bad.join("; ")
                ));
            }
        }
        let id = pick(f.id.clone(), config.id.clone(), "PLASMA_CORE_ID").ok_or("no identity: give --id")?;
        let bus = pick(f.bus.clone(), config.bus.clone(), "PLASMA_CORE_BUS_URL").ok_or("no bus: give --bus")?;
        let bus_id =
            pick(f.bus_id.clone(), config.bus_id.clone(), "PLASMA_CORE_BUS_ID").ok_or("no bus id: give --bus-id")?;
        let bootstrap = match f.bootstrap.or(config.bootstrap) {
            Some(b) => b,
            None => hex32(
                &env("PLASMA_CORE_BOOTSTRAP")
                    .ok_or("no bootstrap pin: give --bootstrap (the admin entry hash, §9.6)")?,
                "PLASMA_CORE_BOOTSTRAP",
            )?,
        };
        let (checkpoint_key, witness_keys) = resolve_pins(f, &config)?;
        let audit = resolve_audit(&config)?;
        let mut buses = config.buses();
        let send_on = match config.send_on_bus() {
            Some(b) if b.bus_id == bus_id && b.url == bus && b.bootstrap == bootstrap => b.label,
            // Schema 1 or no file, with the bus from the flags or the environment: one bus.
            _ => {
                let label = label_of(&bus_id);
                buses = vec![BusTable {
                    label: label.clone(),
                    url: bus.clone(),
                    bus_id: bus_id.clone(),
                    bootstrap,
                    // T1: the same resolution as the Settings pins (flag, file, then the
                    // environment), so the one-bus table cannot disagree with them.
                    checkpoint_key: pin_strings(f, &config).0,
                    witness_keys: pin_strings(f, &config).1,
                    state: BusState::Dual,
                }];
                label
            }
        };
        // S1U11-1: in schema 2 a bus table that omits its pins would otherwise disagree with the
        // `Settings` pins above, which also take the flag and the environment. The send-on bus
        // is the one those pins describe, so an absent pin there is filled from the same
        // resolution; a pin the table does state is kept (`conflicts` already refused a flag
        // that contradicts it).
        {
            let (ck, wk) = pin_strings(f, &config);
            fill_send_on_pins(&mut buses, &send_on, ck, &wk);
        }
        Ok(Settings {
            home,
            id,
            bus,
            bus_id,
            bootstrap,
            checkpoint_key,
            witness_keys,
            audit,
            config,
            buses,
            send_on,
            migration,
        })
    }

    pub fn pins(&self) -> Pins {
        Pins {
            bus_id: self.bus_id.clone(),
            bootstrap: self.bootstrap,
            checkpoint_key: self.checkpoint_key.clone(),
            witness_keys: self.witness_keys.clone(),
        }
    }

    /// One line about finality, for `init` and `run` to print (§4.3.1, D33).
    pub fn finality_note(&self) -> String {
        finality_note(self.checkpoint_key.as_ref(), &self.witness_keys)
    }

    /// Load the keys and the journal and build the signer: the one place that does it, so
    /// `run`, `enrol`, `decode` and `verify` cannot drift apart on what a home directory means.
    /// This is the journal's one writer (`run`, `enrol`): a second one on the same home while
    /// this one lives is refused (`Locked`).
    ///
    /// Every writer start adopts the journal's bus first (A-139 S7, [`Journal::adopt_on_start`]):
    /// rows from before the bus column get the bus they travelled on, and later rows `send_on`.
    pub fn open_signer(&self) -> Result<Signer<HttpLink>, String> {
        let journal = Journal::open(&journal_path(&self.home)).and_then(|mut j| {
            j.adopt_on_start(&self.bus_id, self.buses.len() == 1)?;
            Ok(j)
        });
        self.signer_on(journal)
    }

    /// [`Settings::open_signer`] for a successor start (a139 step 7): the journal is opened with
    /// the writer lock step 6 handed over ([`Journal::open_adopted`]) instead of a fresh claim.
    /// A refused lock is an error like any other here; the caller rolls back (step 8) and never
    /// falls back to claiming the lock itself.
    pub fn open_signer_adopted(&self, lock: std::fs::File) -> Result<Signer<HttpLink>, String> {
        let journal = Journal::open_adopted(&journal_path(&self.home), lock).and_then(|mut j| {
            j.adopt_on_start(&self.bus_id, self.buses.len() == 1)?;
            Ok(j)
        });
        self.signer_on(journal)
    }

    /// The same signer over an inspect-only journal, for `decode` and `verify`: they only look,
    /// so they work beside a running sidecar, and the journal refuses to reserve a step for them.
    pub fn open_inspector(&self) -> Result<Signer<HttpLink>, String> {
        self.signer_on(Journal::open_inspect(&journal_path(&self.home)))
    }

    /// [`Settings::open_inspector`] for another thread: a [`Signer`] is not `Send`, so what
    /// crosses is this closure over what it is built from, and the signer is built where it runs.
    pub fn inspector_opener(&self) -> impl FnOnce() -> Result<Signer<HttpLink>, String> + Send + 'static {
        let (home, bus, id) = (self.home.clone(), self.bus.clone(), self.id.clone());
        let (pins, audit) = (self.pins(), self.audit.clone());
        move || {
            let journal = Journal::open_inspect(&journal_path(&home));
            build_signer(&home, &bus, &id, pins, audit, journal)
        }
    }

    fn signer_on(&self, journal: Result<Journal, JournalError>) -> Result<Signer<HttpLink>, String> {
        build_signer(
            &self.home,
            &self.bus,
            &self.id,
            self.pins(),
            self.audit.clone(),
            journal,
        )
    }
}

fn build_signer(
    home: &Path,
    bus: &str,
    id: &str,
    pins: Pins,
    audit: AuditPolicy,
    journal: Result<Journal, JournalError>,
) -> Result<Signer<HttpLink>, String> {
    let keys = Keys::load(&keys_dir(home)).map_err(|e| e.to_string())?;
    let journal = journal.map_err(|e| format!("journal: {e:?}"))?;
    let mut signer = Signer::new(HttpLink::new(bus), keys, id, pins, journal).map_err(|e| format!("signer: {e}"))?;
    signer.set_audit_policy(audit);
    Ok(signer)
}

/// The class to check in with until the agent declares one: the first of `classes`
/// (client-api §3's `checkin` row, D31), validated against protocol §11's token rule.
///
/// An invalid token fails closed on the *value*, not on the process: the caller is handed the
/// complaint to log and checks in as [`TASK_CLASS_NONE`], because a sidecar that refuses to
/// start over a cosmetic config string would cost the agent its whole queue.
pub fn task_class(classes: &[String]) -> Result<String, String> {
    let Some(first) = classes.first() else {
        return Ok(TASK_CLASS_NONE.to_string());
    };
    if class_token(first) {
        return Ok(first.clone());
    }
    Err(format!(
        "classes[0] {first:?} is not a class token ([a-z0-9_-]{{1,32}}, protocol §11); \
         checking in as {TASK_CLASS_NONE}"
    ))
}

/// The §6.4 audit policy: `audit_mode` and `audit_canary` from the file, else
/// `PLASMA_CORE_AUDIT_MODE` and `PLASMA_CORE_AUDIT_CANARY` (comma list), else `off`. An unknown mode is a
/// refusal, never a guess: a typo must not silently turn the audit off.
pub fn resolve_audit(config: &Config) -> Result<AuditPolicy, String> {
    let mode = match pick(None, config.audit_mode.clone(), "PLASMA_CORE_AUDIT_MODE").as_deref() {
        None | Some("off") => AuditMode::Off,
        Some("accept") => AuditMode::Accept,
        Some("required") => AuditMode::Required,
        Some(other) => return Err(format!("audit_mode {other:?} is not off, accept or required")),
    };
    let canary = if config.audit_canary.is_empty() {
        env("PLASMA_CORE_AUDIT_CANARY")
            .map(|v| comma_list(&v))
            .unwrap_or_default()
    } else {
        config.audit_canary.clone()
    };
    Ok(AuditPolicy {
        mode,
        canary: canary.into_iter().collect(),
    })
}

/// The two finality pins, resolved flag > file > env and parsed — on their own, because `init`
/// needs them before there is an identity or a bootstrap pin to resolve.
///
/// A pin that does not parse is a refusal naming the pin, never a silent `None`: the difference
/// between "no finality was configured" and "finality was configured and is broken" has to
/// survive startup (§4.3.1, D33).
pub fn resolve_pins(f: &Flags, config: &Config) -> Result<(Option<Known>, Vec<Known>), String> {
    let (checkpoint, witnesses) = pin_strings(f, config);
    let checkpoint_key = match checkpoint {
        Some(k) => Some(verifier_key(&k, "checkpoint_key")?),
        None => None,
    };
    let witness_keys = witnesses
        .iter()
        .map(|k| verifier_key(k, "witness_keys"))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((checkpoint_key, witness_keys))
}

/// The pin strings before they are parsed: flag, then `config.toml`, then the environment.
/// The one place that order is written down for the pins, so no caller can skip the
/// environment (T1).
pub fn pin_strings(f: &Flags, config: &Config) -> (Option<String>, Vec<String>) {
    pin_strings_with(f, config, env)
}

/// [`pin_strings`] with the environment lookup injected (the crate forbids `unsafe`, so a test
/// cannot set a variable).
fn pin_strings_with(f: &Flags, config: &Config, var: impl Fn(&str) -> Option<String>) -> (Option<String>, Vec<String>) {
    let checkpoint = f
        .checkpoint_key
        .clone()
        .or_else(|| config.checkpoint_key.clone())
        .or_else(|| var("PLASMA_CORE_CHECKPOINT_KEY"));
    let witnesses = f
        .witness_keys
        .clone()
        .or_else(|| (!config.witness_keys.is_empty()).then(|| config.witness_keys.clone()))
        .or_else(|| var("PLASMA_CORE_WITNESS_KEYS").map(|v| comma_list(&v)))
        .unwrap_or_default();
    (checkpoint, witnesses)
}

/// What finality costs without the pins, in one line. Without **both** of them nothing a
/// checkpoint says can be checked, so the sidecar says so rather than looking healthy while
/// every entry it verifies stays provisional (§4.3.1, D33).
pub fn finality_note(checkpoint_key: Option<&Known>, witness_keys: &[Known]) -> String {
    match (checkpoint_key, witness_keys.len()) {
        (Some(k), 0) => format!(
            "finality: UNREACHABLE — checkpoint key {:?} pinned, no witness_keys; entries stay provisional",
            k.name
        ),
        (Some(k), n) => format!("finality: checkpoint key {:?}, {n} witness key(s) pinned", k.name),
        (None, 0) => {
            "finality: UNREACHABLE — no checkpoint_key and no witness_keys pinned; entries stay provisional".to_string()
        }
        (None, n) => {
            format!("finality: UNREACHABLE — {n} witness key(s) pinned but no checkpoint_key; entries stay provisional")
        }
    }
}

/// Fill an absent pin on the send-on bus table from the resolved pin strings (S1U11-1). A pin
/// the table states is kept.
fn fill_send_on_pins(buses: &mut [BusTable], send_on: &str, ck: Option<String>, wk: &[String]) {
    for t in buses.iter_mut().filter(|t| t.label == send_on) {
        if t.checkpoint_key.is_none() {
            t.checkpoint_key = ck.clone();
        }
        if t.witness_keys.is_empty() {
            t.witness_keys = wk.to_vec();
        }
    }
}

/// Parse one verifier-key pin, naming the setting it came from. [`parse_verifier_key`]
/// recomputes the key id, so a typo in the name or the key is caught here and not at the first
/// checkpoint — and `what` tells the operator which of the two pins to look at.
fn verifier_key(s: &str, what: &str) -> Result<Known, String> {
    parse_verifier_key(s).map_err(|e| format!("{what} {s:?}: {e}"))
}

/// Protocol §11's class token: lowercase, digits, `_` and `-`, 1 to 32 of them.
fn class_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Settings a flag and `config.toml` disagree about, named for `init`'s refusal (D28).
pub fn conflicts(f: &Flags, cfg: &Config) -> Vec<String> {
    let mut out = Vec::new();
    let mut check = |name: &str, flag: Option<&str>, file: Option<&str>| {
        if let (Some(a), Some(b)) = (flag, file)
            && a != b
        {
            out.push(format!("{name}: config.toml says {b:?}, --{name} says {a:?}"));
        }
    };
    check("id", f.id.as_deref(), cfg.id.as_deref());
    check("bus", f.bus.as_deref(), cfg.bus.as_deref());
    check("bus-id", f.bus_id.as_deref(), cfg.bus_id.as_deref());
    check(
        "checkpoint-key",
        f.checkpoint_key.as_deref(),
        cfg.checkpoint_key.as_deref(),
    );
    if let (Some(a), false) = (f.witness_keys.as_ref(), cfg.witness_keys.is_empty())
        && a != &cfg.witness_keys
    {
        out.push(format!(
            "witness-keys: config.toml lists {}, --witness-keys says {}",
            cfg.witness_keys.join(","),
            a.join(",")
        ));
    }
    if let (Some(a), Some(b)) = (f.bootstrap, cfg.bootstrap)
        && a != b
    {
        out.push(format!(
            "bootstrap: config.toml pins {}, --bootstrap says {}",
            hex::encode(b),
            hex::encode(a)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flag_after_a_value_flag_is_not_its_value_and_double_dash_ends_flags() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>().into_iter();
        let e = split(args(&["--home", "--id", "x"]), &["home", "id"], &[])
            .err()
            .expect("must be refused");
        assert!(e.contains("--home needs a value"), "{e}");
        let a = split(args(&["--id", "x", "--", "--home", "y"]), &["home", "id"], &[]).unwrap();
        assert_eq!(a.flag("id"), Some("x"));
        assert_eq!(a.flag("home"), None, "after `--` nothing is a flag");
        assert_eq!(a.positional, vec!["--home", "y"]);
    }

    #[test]
    fn an_empty_home_flag_is_ignored() {
        let args = ["--home".to_string(), String::new()].into_iter();
        let a = split(args, &["home"], &[]).unwrap();
        assert_eq!(a.flag("home"), Some(""));
        let h = home_of(&a);
        assert_ne!(h.ok(), Some(PathBuf::new()), "an empty --home is never the home");
    }

    fn flags() -> Flags {
        Flags {
            id: None,
            bus: None,
            bus_id: None,
            bootstrap: None,
            checkpoint_key: None,
            witness_keys: None,
        }
    }

    /// T1: one resolution order for the pins (flag, file, environment), whichever table a caller
    /// then puts them in.
    #[test]
    fn pins_come_from_the_flag_then_the_file_then_the_environment() {
        let var = |k: &str| match k {
            "PLASMA_CORE_CHECKPOINT_KEY" => Some("env-ck".to_string()),
            "PLASMA_CORE_WITNESS_KEYS" => Some("e1, e2,".to_string()),
            _ => None,
        };
        // environment only
        let (ck, w) = pin_strings_with(&flags(), &Config::default(), var);
        assert_eq!(ck.as_deref(), Some("env-ck"));
        assert_eq!(w, vec!["e1", "e2"], "blanks are dropped");
        // the file beats the environment
        let c = Config {
            checkpoint_key: Some("file-ck".into()),
            witness_keys: vec!["f1".into()],
            ..Config::default()
        };
        let (ck, w) = pin_strings_with(&flags(), &c, var);
        assert_eq!(ck.as_deref(), Some("file-ck"));
        assert_eq!(w, vec!["f1"]);
        // a flag beats both
        let f = Flags {
            checkpoint_key: Some("flag-ck".into()),
            witness_keys: Some(vec!["g1".into()]),
            ..flags()
        };
        let (ck, w) = pin_strings_with(&f, &c, var);
        assert_eq!(ck.as_deref(), Some("flag-ck"));
        assert_eq!(w, vec!["g1"]);
        // nothing anywhere is no pin
        let (ck, w) = pin_strings_with(&flags(), &Config::default(), |_| None);
        assert!(ck.is_none() && w.is_empty());
    }

    #[test]
    fn no_classes_means_none_and_the_first_class_is_the_default() {
        assert_eq!(task_class(&[]).unwrap(), TASK_CLASS_NONE);
        assert_eq!(task_class(&["ops".into(), "qa".into()]).unwrap(), "ops");
    }

    #[test]
    fn a_class_that_is_not_a_token_is_refused_with_its_value_named() {
        for bad in ["Ops", "ops qa", "ops/qa", "", &"o".repeat(33)] {
            let why = task_class(&[bad.to_string()]).expect_err(bad);
            assert!(why.contains("not a class token"), "{why}");
            assert!(why.contains(TASK_CLASS_NONE), "it says what it will do instead: {why}");
        }
    }

    /// The file's audit settings reach the policy, and an unknown mode refuses rather than
    /// guesses.
    #[test]
    fn audit_settings_come_from_the_file_and_a_bad_mode_refuses() {
        let c = Config {
            audit_mode: Some("off".into()),
            audit_canary: vec!["heidi".into(), "judy".into()],
            ..Config::default()
        };
        let p = resolve_audit(&c).unwrap();
        assert_eq!(p.mode, AuditMode::Off);
        assert_eq!(p.canary.len(), 2);
        assert!(!p.frames("heidi", "judy"), "off frames nothing");
        for (w, mode) in [("accept", AuditMode::Accept), ("required", AuditMode::Required)] {
            let c = Config {
                audit_mode: Some(w.into()),
                audit_canary: vec!["heidi".into(), "judy".into()],
                ..Config::default()
            };
            assert_eq!(resolve_audit(&c).unwrap().mode, mode, "{w}");
        }
        let bad = Config {
            audit_mode: Some("acept".into()),
            ..Config::default()
        };
        assert!(resolve_audit(&bad).unwrap_err().contains("acept"));
    }

    #[test]
    fn a_read_only_home_is_named_in_the_migration_error() {
        let p = Path::new("/h/config.toml");
        let e = migration_error(p, "Read-only file system (os error 30)");
        assert!(e.contains("/h/config.toml") && e.contains("looks read-only"), "{e}");
        assert!(migration_error(p, "Permission denied").contains("looks read-only"));
        assert_eq!(migration_error(p, "bad toml"), "schema-2 migration: bad toml");
    }

    /// A schema-1 home is migrated once on start; the next start finds it current, and a flag
    /// that contradicts a schema-2 file is refused rather than silently preferred.
    #[test]
    fn resolve_migrates_once_and_refuses_a_flag_against_the_file() {
        let home = std::env::temp_dir().join(format!("plasma-core-settings-mig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let pin = "03".repeat(32);
        std::fs::write(
            config_path(&home),
            format!("id = \"a\"\nbus = \"http://b\"\nbus_id = \"bid\"\nbootstrap = \"{pin}\"\n"),
        )
        .unwrap();
        let s = Settings::resolve_with(home.clone(), &Flags::default(), false).unwrap();
        assert_eq!(
            (s.migration, s.buses.len(), s.send_on.as_str()),
            (Migration::Skipped, 1, "bid")
        );
        assert!(
            !std::fs::read_to_string(config_path(&home)).unwrap().contains("schema"),
            "untouched"
        );
        assert!(!home.join("config.lock").exists());
        let s = Settings::resolve(home.clone(), &Flags::default()).unwrap();
        assert!(matches!(s.migration, Migration::Migrated { .. }), "{:?}", s.migration);
        assert_eq!((s.buses.len(), s.send_on.as_str()), (1, "bid"));
        assert_eq!(s.buses[0].state, BusState::Dual);
        let s = Settings::resolve(home.clone(), &Flags::default()).unwrap();
        assert_eq!(s.migration, Migration::Current);
        let f = Flags {
            bus_id: Some("other".into()),
            ..Flags::default()
        };
        let e = Settings::resolve(home.clone(), &f).err().unwrap();
        assert!(e.contains("schema 2"), "{e}");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// S1U11-1: a send-on bus table without pins takes the resolved ones; a table that states
    /// its own keeps them; another bus is never touched.
    #[test]
    fn send_on_bus_pins_follow_the_resolution() {
        let table = |label: &str, ck: Option<&str>, wk: &[&str]| BusTable {
            label: label.into(),
            url: "http://b".into(),
            bus_id: label.into(),
            bootstrap: [0; 32],
            checkpoint_key: ck.map(str::to_string),
            witness_keys: wk.iter().map(|w| w.to_string()).collect(),
            state: BusState::Dual,
        };
        let mut buses = vec![
            table("a", None, &[]),
            table("b", Some("own"), &["ow"]),
            table("c", None, &[]),
        ];
        fill_send_on_pins(&mut buses, "a", Some("flag".into()), &["w1".into(), "w2".into()]);
        assert_eq!(buses[0].checkpoint_key.as_deref(), Some("flag"));
        assert_eq!(buses[0].witness_keys, ["w1", "w2"]);
        fill_send_on_pins(&mut buses, "b", Some("flag".into()), &["w1".into()]);
        assert_eq!(
            (buses[1].checkpoint_key.as_deref(), buses[1].witness_keys.len()),
            (Some("own"), 1)
        );
        assert_eq!(
            (buses[2].checkpoint_key.clone(), buses[2].witness_keys.len()),
            (None, 0)
        );
    }
}
