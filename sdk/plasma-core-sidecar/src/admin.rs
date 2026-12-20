// SPDX-License-Identifier: AGPL-3.0-only

//! The commands that are not `run`: `init`, `enrol request`, `enrol submit`, `decode`, `verify`,
//! `clear-halt` (client-api §4.3, design D28).
//!
//! Three rules shape the first five:
//!
//! - **`init` converges.** It creates what is missing and touches nothing that exists; a second
//!   run on a complete home creates nothing, which is what lets it be an init container. It
//!   never writes over a seed (that is [`Keys::generate`]'s own refusal) and never prints key
//!   material — only the two kids, which are public.
//! - **`enrol` is two halves on purpose.** `request` writes public halves and a PoP; the private
//!   seeds never leave the host, so what the admin set signs is a file it can read. `submit`
//!   re-checks the signed entry *locally* — my subject, my two keys byte for byte, a PoP that
//!   verifies, admin signatures that verify from the pinned bootstrap — before it posts it. A
//!   bus that would have accepted it anyway is not the check: the point is that a sidecar does
//!   not hand the bus an entry enrolling keys it does not hold.
//! - **A body leaves this process through the fence or not at all.** `decode --body` renders
//!   through [`ItemOut`], the same renderer the socket uses; `verify` prints a verdict and never
//!   a body. Ciphertext is never printed by either.

use crate::config::Config;
use crate::render::ItemOut;
use crate::settings::{self, Argv, Flags, Settings};
use plasma_core_client::bus;
use plasma_core_client::enrol_request::EnrolRequest;
use plasma_core_client::inspect::Plain;
use plasma_core_client::journal::Journal;
use plasma_core_client::keys::{KEM_FILE, KeyError, Keys, SIG_FILE};
use plasma_core_proto::registry::{self, Body, RegOp};
use plasma_core_proto::request::Args as BusArgs;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// What went wrong, and therefore which exit code (§4.3: `1` refused, `2` usage).
pub enum Fail {
    Usage(String),
    Refused(String),
}

impl Fail {
    fn refused<T>(m: impl Into<String>) -> Result<T, Fail> {
        Err(Fail::Refused(m.into()))
    }
}

/// Any `Result<_, String>` from the settings layer is a usage error: it says a flag is missing,
/// malformed or contradicted. Failures that are *verdicts* are built with [`Fail::refused`].
fn usage<T>(r: Result<T, String>) -> Result<T, Fail> {
    r.map_err(Fail::Usage)
}

fn read_file(p: &Path) -> Result<Vec<u8>, Fail> {
    fs::read(p).map_err(|e| Fail::Refused(format!("{}: {e}", p.display())))
}

/// Create `dir` if it is not there and leave it at mode `0700` either way; report whether it
/// was created. A home found at a wider mode is narrowed, because `init` converges.
fn mkdir_0700(dir: &Path) -> Result<bool, Fail> {
    let created = !dir.is_dir();
    if created {
        fs::create_dir_all(dir).map_err(|e| Fail::Refused(format!("{}: {e}", dir.display())))?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| Fail::Refused(format!("{}: {e}", dir.display())))?;
    Ok(created)
}

/// Leave `p` at mode `0600`, if it exists.
fn narrow_0600(p: &Path) -> Result<(), Fail> {
    if p.exists() {
        fs::set_permissions(p, fs::Permissions::from_mode(0o600))
            .map_err(|e| Fail::Refused(format!("{}: {e}", p.display())))?;
    }
    Ok(())
}

fn said(created: bool) -> &'static str {
    if created { "created" } else { "found" }
}

fn shown(v: Option<&str>) -> &str {
    v.unwrap_or("(not set)")
}

/// `init` — converge the home directory (§4.3).
pub fn init(a: &Argv) -> Result<(), Fail> {
    let home = usage(settings::home_of(a))?;
    let flags = usage(Flags::of(a))?;
    let cfg_path = settings::config_path(&home);
    let existing = Config::read(&cfg_path).map_err(|e| Fail::Usage(e.to_string()))?;

    // A flag that contradicts the file is refused, not silently preferred: on a configured home
    // the file is the operator's intent, and overriding it here would be a one-run divergence
    // nothing records. The refusal names the key so the caller can see which one (§4.3).
    if let Some(cfg) = &existing {
        let bad = settings::conflicts(&flags, cfg);
        if !bad.is_empty() {
            return Fail::refused(format!("config.toml already says otherwise — {}", bad.join("; ")));
        }
    }

    // The pins are parsed before anything is written, so a malformed one refuses on a home it
    // has not touched: a pin that cannot be read is an operator typo to fix in the flag, not a
    // line persisted into `config.toml` that every later `init` then refuses too. Parsed here
    // rather than through `Settings`, because `init` must still converge a home with no identity
    // or bootstrap pin yet (§4.3.1, D33).
    let pins = usage(settings::resolve_pins(
        &flags,
        existing.as_ref().unwrap_or(&Config::default()),
    ))?;

    let home_new = mkdir_0700(&home)?;
    let kd = settings::keys_dir(&home);
    let keys_new_dir = mkdir_0700(&kd)?;
    let have_keys = kd.join(SIG_FILE).exists() && kd.join(KEM_FILE).exists();
    let keys = if have_keys {
        Keys::load(&kd).map_err(|e| Fail::Refused(format!("keys: {e}")))?
    } else {
        Keys::generate(&kd).map_err(|e| Fail::Refused(format!("keys: {e}")))?
    };

    let cfg_new = existing.is_none();
    if cfg_new {
        let cfg = Config {
            id: flags.id.clone(),
            bus: flags.bus.clone(),
            bus_id: flags.bus_id.clone(),
            bootstrap: flags.bootstrap,
            checkpoint_key: flags.checkpoint_key.clone(),
            witness_keys: flags.witness_keys.clone().unwrap_or_default(),
            ..Config::default()
        };
        fs::write(&cfg_path, cfg.render()).map_err(|e| Fail::Refused(format!("{}: {e}", cfg_path.display())))?;
        // No secret in it, but it carries the pin, and the home is 0700 already: keep the file
        // as narrow as the directory around it.
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| Fail::Refused(format!("{}: {e}", cfg_path.display())))?;
    }
    let cfg = Config::read(&cfg_path)
        .map_err(|e| Fail::Usage(e.to_string()))?
        .unwrap_or_default();

    let jp = settings::journal_path(&home);
    let journal_new = !jp.exists();
    // It holds the outbox and every sequence number this identity has used: as narrow as the
    // config beside it, on every run, and the SQLite side files with it.
    let narrow_journal = || -> Result<(), Fail> {
        narrow_0600(&jp)?;
        for side in ["-wal", "-shm", "-journal"] {
            let mut s = jp.clone().into_os_string();
            s.push(side);
            narrow_0600(Path::new(&s))?;
        }
        Ok(())
    };
    // A new journal is created with its schema and no writer lock. An existing one is narrowed
    // first (the read-only inspector refuses a loose mode rather than change it) and then only
    // checked, by an inspect open, so a re-run of `init` beside a running sidecar is neither
    // refused for its lock nor touches the live writer's WAL.
    if journal_new {
        Journal::create(&jp)
    } else {
        narrow_journal()?;
        Journal::open_inspect(&jp).map(drop)
    }
    .map_err(|e| Fail::Refused(format!("journal: {e:?}")))?;
    narrow_journal()?;

    let id = settings::pick(flags.id.clone(), cfg.id.clone(), "PLASMA_CORE_ID");
    let bus_url = settings::pick(flags.bus.clone(), cfg.bus.clone(), "PLASMA_CORE_BUS_URL");
    let bus_id = settings::pick(flags.bus_id.clone(), cfg.bus_id.clone(), "PLASMA_CORE_BUS_ID");
    let boot = flags.bootstrap.or(cfg.bootstrap).map(hex::encode);
    println!("plasma-core-sidecar init: {} ({})", home.display(), said(home_new));
    println!("  keys/           {}", said(keys_new_dir || !have_keys));
    println!("  sig.key/kem.key {}", said(!have_keys));
    println!("  config.toml     {}", said(cfg_new));
    println!("  journal.sqlite  {}", said(journal_new));
    println!("  id              {}", shown(id.as_deref()));
    println!("  bus             {}", shown(bus_url.as_deref()));
    println!("  bus_id          {}", shown(bus_id.as_deref()));
    println!("  bootstrap       {}", shown(boot.as_deref()));
    println!("  kid_sig         {}", hex::encode(keys.kid_sig()));
    println!("  kid_kem         {}", hex::encode(keys.kid_kem()));
    // Both pins, by name, and what finality costs without them: a sidecar with neither verifies
    // checkpoints against nothing, so `init` says so instead of looking configured (§4.3.1).
    let (ck, witnesses) = pins;
    println!("  checkpoint_key  {}", shown(ck.as_ref().map(|k| k.name.as_str())));
    println!(
        "  witness_keys    {}",
        if witnesses.is_empty() {
            "(none)".to_string()
        } else {
            witnesses.iter().map(|k| k.name.clone()).collect::<Vec<_>>().join(", ")
        }
    );
    println!("  {}", settings::finality_note(ck.as_ref(), &witnesses));
    Ok(())
}

/// The hint after a key-load refusal. Only a missing key points at `init`: keys that exist with
/// wide modes say so, because re-running setup on a populated home is how keys get destroyed.
fn keys_hint(e: &KeyError) -> &'static str {
    match e {
        KeyError::Permissions(_) => " (bad modes: the keys exist; set the dir 0700, files 0600; do not re-init)",
        KeyError::Io(_) => " (run init first if this home was never initialised)",
        _ => "",
    }
}

/// The settings `enrol request` needs: an identity and a bus id, but no bus and no pin — it
/// talks to nobody.
fn subject_of(a: &Argv) -> Result<(PathBuf, Keys, String, String), Fail> {
    let home = usage(settings::home_of(a))?;
    let flags = usage(Flags::of(a))?;
    let cfg = Config::read(&settings::config_path(&home))
        .map_err(|e| Fail::Usage(e.to_string()))?
        .unwrap_or_default();
    let id = settings::pick(flags.id, cfg.id, "PLASMA_CORE_ID")
        .ok_or_else(|| Fail::Usage("no identity: give --id".into()))?;
    let bus_id = settings::pick(flags.bus_id, cfg.bus_id, "PLASMA_CORE_BUS_ID")
        .ok_or_else(|| Fail::Usage("no bus id: give --bus-id".into()))?;
    let keys =
        Keys::load(&settings::keys_dir(&home)).map_err(|e| Fail::Refused(format!("keys: {e}{}", keys_hint(&e))))?;
    Ok((home, keys, id, bus_id))
}

/// `enrol request` — the subject's half of an enrol entry (§9.2), public halves only.
pub fn enrol_request(a: &Argv) -> Result<(), Fail> {
    let (home, keys, id, bus_id) = subject_of(a)?;
    let ts = match a.flag("ts") {
        Some(s) => s
            .parse::<i64>()
            .map_err(|_| Fail::Usage("--ts must be a unix time".into()))?,
        None => plasma_core_client::signer::system_clock(),
    };
    // M7 replaces this with the attestation plugin's output; until then one byte stands in, and
    // the shape of the entry does not change when it arrives.
    let att = match a.flag("att") {
        Some(p) => read_file(Path::new(p))?,
        None => vec![0u8],
    };
    let pop = keys
        .pop(&id, ts, &bus_id)
        .map_err(|e| Fail::Refused(format!("pop: {e}")))?;
    // One codec for the file, shared with the admin-side tool that reads it:
    // the two sides of a hand-off are not two hand-written maps.
    let req = EnrolRequest {
        bus_id: bus_id.clone(),
        subject: id.clone(),
        sig_key: keys.sig_cose(),
        kem_key: keys.kem_cose(),
        kid_sig: keys.kid_sig(),
        kid_kem: keys.kid_kem(),
        att: att.clone(),
        ts,
        pop,
    }
    .encode()
    .map_err(|e| Fail::Refused(format!("encode: {e}")))?;
    let out = a
        .flag("out")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("enrol-request.cbor"));
    fs::write(&out, &req).map_err(|e| Fail::Refused(format!("{}: {e}", out.display())))?;
    println!(
        "plasma-core-sidecar enrol request: {} ({} bytes)",
        out.display(),
        req.len()
    );
    println!("  subject   {id}");
    println!("  bus_id    {bus_id}");
    println!("  ts        {ts}");
    println!("  kid_sig   {}", hex::encode(keys.kid_sig()));
    println!("  kid_kem   {}", hex::encode(keys.kid_kem()));
    println!("  att       {} bytes", att.len());
    println!("Public halves only. Hand this to the admin set; the seeds stay here.");
    Ok(())
}

/// `enrol submit <entry.cbor>` — check an admin-signed entry, then post it (§4.3, §9.2).
pub fn enrol_submit(a: &Argv, path: &str) -> Result<(), Fail> {
    let home = usage(settings::home_of(a))?;
    let settings = usage(Settings::resolve(home, &usage(Flags::of(a))?))?;
    let bytes = read_file(Path::new(path))?;
    let (_signed, entry) = registry::parse_entry(&bytes).map_err(|e| Fail::Refused(format!("entry: {e}")))?;
    if entry.op != RegOp::Enrol {
        return Fail::refused(format!("entry is an {:?} op, not enrol", entry.op));
    }
    if entry.subject != settings.id {
        return Fail::refused(format!("entry enrols {:?}, but I am {:?}", entry.subject, settings.id));
    }
    let Body::Enrol {
        sig_key, kem_key, pop, ..
    } = &entry.body
    else {
        return Fail::refused("entry has no enrol body");
    };

    let mut signer = usage(settings.open_signer())?;
    // The keys the entry names must be the ones this host holds. Without this a sidecar would
    // happily enrol somebody else's keys under its own name and then be unable to use them.
    if *sig_key != signer.keys().sig_cose() {
        return Fail::refused("entry's sig_key is not this host's signing key");
    }
    if *kem_key != signer.keys().kem_cose() {
        return Fail::refused("entry's kem_key is not this host's KEM key");
    }
    registry::verify_pop(
        pop,
        &signer.keys().sig_public(),
        &entry.subject,
        &signer.keys().kid_sig(),
        &signer.keys().kid_kem(),
        entry.ts,
        &settings.bus_id,
    )
    .map_err(|e| Fail::Refused(format!("pop: {e}")))?;

    // The admin signatures, against the chain that descends from the pinned bootstrap, read
    // fresh: a held chain is refreshed (Q4-23), and with none held one is fetched, itself
    // verified from the pin. Fetching is a signed op like any other, so on a first enrolment it
    // is *this* call that the bus turns down, not the submission; both answers mean the same
    // thing and say so.
    match signer.fetch_admins() {
        Ok(()) => {}
        Err(plasma_core_client::registry_view::ViewError::Bus(bus::Error::Bus { code, detail }))
            if code == "unknown_kid" =>
        {
            return Err(first_enrolment(&code, &detail));
        }
        Err(e) => return Fail::refused(format!("admins chain: {e}")),
    }
    registry::verify_subject_chain(
        &entry.subject,
        std::slice::from_ref(&bytes),
        signer.view().admins(),
        &settings.bus_id,
    )
    .map_err(|e| Fail::Refused(format!("admin signatures: {e}")))?;

    let now = signer.now();
    let req = bus::sign_request(signer.me(), &settings.bus_id, BusArgs::Enrol { entry: bytes }, now)
        .map_err(|e| Fail::Refused(format!("request: {e}")))?;
    match bus::request(signer.link_mut(), "enrol", &req) {
        Ok(_) => {
            println!("plasma-core-sidecar enrol submit: accepted for {:?}", entry.subject);
            Ok(())
        }
        Err(bus::Error::Bus { code, detail }) if code == "unknown_kid" => Err(first_enrolment(&code, &detail)),
        Err(e) => Fail::refused(format!("bus: {e}")),
    }
}

/// §7 admits only an enrolled sender, so a subject's *first* enrolment cannot be submitted by
/// the subject: the expected outcome, said once, with what actually applies it (client-api §4.3).
fn first_enrolment(code: &str, detail: &str) -> Fail {
    Fail::Refused(format!(
        "the bus does not know this identity yet ({code}: {detail}) — expected for a first \
         enrolment, which the admin set applies itself; retrying cannot change it"
    ))
}

/// Text from an envelope header is the sender's, checked by nothing yet: control characters
/// (ANSI escapes, CR, LF) are shown escaped, so a crafted header cannot forge lines or colour
/// in operator or script output.
fn safe(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

fn print_header(p: &Plain) {
    let h = &p.header;
    println!("msg_id    {}", hex::encode(p.msg_id));
    println!("typ       {:?}", h.typ);
    println!("kind      {}", h.kind.as_str());
    println!("snd       {}", safe(&h.snd));
    println!("rcp       {:?}", h.rcp);
    println!("txn/step  {}/{}", hex::encode(h.txn), h.step);
    println!("seq       {}", h.seq);
    println!("ts        {}", h.ts);
    println!(
        "class     {}",
        safe(&h.class.clone().unwrap_or_else(|| "standard".into()))
    );
    println!(
        "bct       {}",
        safe(&h.bct.clone().unwrap_or_else(|| "application/cbor".into()))
    );
    if let Some(d) = h.deadline {
        println!("deadline  {d}");
    }
    for (k, v) in &h.refs {
        println!("ref       {}={}", safe(k), safe(v));
    }
    println!("sealed    {}", if p.sealed { "yes" } else { "no" });
    println!(
        "body      {} bytes, hash {}",
        p.body_len,
        if p.body_hash_ok { "ok" } else { "MISMATCH" }
    );
}

/// `decode <envelope.cbor> [--body]` — the plaintext header, and the body only through the fence.
pub fn decode(a: &Argv, path: &str) -> Result<(), Fail> {
    let bytes = read_file(Path::new(path))?;
    let plain =
        plasma_core_client::inspect::parse_message(&bytes).map_err(|e| Fail::Refused(format!("envelope: {e}")))?;
    print_header(&plain);
    if !a.has("body") {
        return Ok(());
    }
    let home = usage(settings::home_of(a))?;
    let settings = usage(Settings::resolve_with(home, &usage(Flags::of(a))?, false))?;
    let mut signer = usage(settings.open_inspector())?;
    let item = signer
        .open_envelope(&bytes)
        .map_err(|e| Fail::Refused(format!("body: {e}")))?;
    let out = ItemOut::new(&item).at(signer.now());
    println!("\n{}", out.fenced);
    Ok(())
}

/// `verify <envelope.cbor>` — a verdict and the sender's chain state. Never a body.
pub fn verify(a: &Argv, path: &str) -> Result<(), Fail> {
    let bytes = read_file(Path::new(path))?;
    let home = usage(settings::home_of(a))?;
    let settings = usage(Settings::resolve_with(home, &usage(Flags::of(a))?, false))?;
    let mut signer = usage(settings.open_inspector())?;
    let v = signer
        .verify_envelope(&bytes)
        .map_err(|e| Fail::Refused(format!("envelope: {e}")))?;
    let who = safe(&v.plain.header.snd);
    if v.ok {
        println!(
            "verify: ok — sender {who}, chain {}, body {}",
            v.chain.as_str(),
            if v.plain.sealed { "sealed to me" } else { "plain" }
        );
        return Ok(());
    }
    Fail::refused(format!(
        "{} — sender {who}, chain {}{}",
        v.code.unwrap_or("failed"),
        v.chain.as_str(),
        if v.detail.is_empty() {
            String::new()
        } else {
            format!(" ({})", safe(&v.detail))
        }
    ))
}

/// The journal key that keeps the last operator clear of a halt: `at`, `by`, `uid` and the
/// code that was cleared, one `key=value` per line. The halt's detail is not copied: it can
/// quote the bus.
pub const HALT_CLEARED_KEY: &str = "halt_cleared";

/// What [`clear_halt_on`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Cleared {
    /// There was no halt: nothing was written (a second run is a no-op).
    NotHalted,
    /// This code was cleared, and the record kept under [`HALT_CLEARED_KEY`].
    Code(&'static str),
}

/// The operator's §9.6 clear, as a step a test can drive: forget the halt through
/// [`Signer::clear_halt`] and keep who cleared it and when in the journal, so the record
/// outlives the process and the log the host may not keep (lead order clear-halt).
pub fn clear_halt_on<L: bus::BusLink>(
    signer: &mut plasma_core_client::signer::Signer<L>,
    by: &str,
    uid: u32,
    now: i64,
) -> Result<Cleared, Fail> {
    let Some((code, _detail)) = signer.halted() else {
        return Ok(Cleared::NotHalted);
    };
    let record = format!("at={now}\nby={by}\nuid={uid}\ncode={code}");
    // The record first: a clear that cannot be recorded is not made. That ordering lives in
    // `Signer::clear_halt_recording` rather than here, because the journal is not this
    // crate's to write through: the writable accessor it used to call (`journal_mut`) exists
    // only under the client's `testkit` feature, so this shipped function could not be built
    // without a test feature enabled.
    let cleared = signer
        .clear_halt_recording(HALT_CLEARED_KEY, record.as_bytes())
        .map_err(|e| Fail::Refused(format!("clear: {e}")))?;
    match cleared {
        Some(code) => Ok(Cleared::Code(code)),
        // Lost the halt between the two reads: nothing was written, nothing to report.
        None => Ok(Cleared::NotHalted),
    }
}

/// `clear-halt --by NAME` — the operator's way out of a halt that survives a restart
/// (§9.6). Run it inside the pod, with the sidecar stopped: a running sidecar keeps its own
/// halt in memory until it restarts. It is a command line step only and never an MCP tool,
/// so the model cannot clear its own halt.
pub fn clear_halt(a: &Argv) -> Result<(), Fail> {
    let by = match a.flag("by") {
        Some(b) if !b.trim().is_empty() => b.to_string(),
        _ => return Err(Fail::Usage("clear-halt needs --by NAME (who is clearing it)".into())),
    };
    // `by` goes into a newline-delimited key=value journal record and the audit line.
    if by.chars().any(char::is_control) {
        return Err(Fail::Usage(
            "clear-halt --by NAME must not contain control characters".into(),
        ));
    }
    let home = usage(settings::home_of(a))?;
    let settings = usage(Settings::resolve(home, &usage(Flags::of(a))?))?;
    let mut signer = usage(settings.open_signer())?;
    // the uid this process runs as, from /proc: no libc in this crate
    let uid = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(u32::MAX)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match clear_halt_on(&mut signer, &by, uid, now)? {
        Cleared::NotHalted => println!("not halted: nothing to clear"),
        Cleared::Code(code) => {
            eprintln!("plasma-core-sidecar: halt {code} cleared by {by} (uid {uid}) at {now}");
            println!("cleared {code}; start the sidecar again");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::safe;

    #[test]
    fn header_text_shows_control_characters_escaped() {
        assert_eq!(safe("plain-name"), "plain-name");
        let shown = safe("a\x1b[31mred\nfake line\r");
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert!(shown.contains("\\u{1b}") && shown.contains("\\n"), "{shown:?}");
    }
}
