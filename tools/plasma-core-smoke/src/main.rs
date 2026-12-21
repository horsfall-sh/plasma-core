// SPDX-License-Identifier: AGPL-3.0-only

//! `plasma-core-smoke`: does a deployed bus actually work, end to end, and is its database really
//! encrypted at rest?
//!
//! Its subcommands are separate, because a deployment needs each half and they run at different times.
//!
//! * `bootstrap` mints a bus's identities once: two admin keys at threshold 2, a sender, two
//!   recipients, an auditor, the ledger key and the checkpoint key. It writes the *public* half as
//!   Spin variables (the bootstrap pin and entries, the auditor list, the checkpoint key) and the
//!   *private* half as one file for the smoke's own Secret. Every seed comes from the OS, never
//!   from a fixture: a bus's keys are not a committed constant, not even in a proof of concept.
//! * `run` drives the deployment: it registers the two recipients at run time, sends an inbox
//!   message, picks it up, acks it, repeats for the second recipient, checks that topics are still
//!   the M5 gap they are, verifies the ledger's signatures and hash chain as an auditor, and asks
//!   the at-rest canary whether any of the plaintext it just wrote can be found in the database
//!   file. `checkpoint` is the same thing for the signed checkpoint note, after
//!   `plasma-core-checkpoint once` has had a turn.
//!
//! * `enrol` is the administrator's side of a first enrolment: it takes the request file a
//!   subject's own host wrote with `plasma-core-sidecar enrol request`, verifies everything it can
//!   before signing anything, countersigns it with both admin masters and posts it — and carries
//!   `--op suspend|reactivate` on the same signing path, which is how an enrolment is rolled back, and
//!   `--op revoke --confirm NAME`, which is final and is refused for the tool's own caller and
//!   auditor.
//!
//! * `service` writes the three admin records one service call needs (A-119 contract §4): the
//!   service's tool table, one allow rule and the service switch. It reads each record's chain
//!   first and writes only what differs, so a second run is a no-op, and `--dry-run` prints the
//!   plan and posts nothing. The table file is the adaptor's own: either the whole record as
//!   its repository keeps it or the bare `tools` map its `tool_table` variable takes, so the
//!   two copies of a table come from one file.
//! * `call` makes one signed service call and prints what the bus answered: status, code, the
//!   rule that decided and the ledger index. It exits non-zero unless the call was served, or,
//!   with `--expect CODE`, unless it was refused with exactly that code. `--as` picks which of
//!   the file's identities signs it (default the sender), so a refused caller is a real,
//!   enrolled identity signing with its own key and never a swapped seed.
//! * `options` asks the bus what a caller may do on a path or a pattern (A-119 contract §9) and
//!   prints the answer: the classes allowed, the methods, the tool's class and the rules that
//!   applied. It takes `--as` and `--expect` exactly as `call` does, and `--identity` asks about
//!   another identity, which only an auditor may do: anyone else is refused `acl_denied`, and that
//!   refusal is ledgered. `options` is a read; it never reaches the service.
//!
//! * `space` and `group` write the admin-threshold records a space stands on (A-120 stage 1):
//!   `space --record FILE` the registry op `space` from a record file, and `group` a role. Both
//!   read the record's chain first and write only what differs, like `service`, and `--dry-run`
//!   posts nothing.
//!
//! `enrol --self recipient-0|recipient-1` (or the full name, as `--as` takes) enrols one of the
//! file's own recipients and nothing else, on the same path as an operator's `--request` (plan,
//! dry run, sign, post): a stage that needs one enrolled identity no rule names does not have to
//! run `run`'s inbox traffic.
//!
//! * `keygen --out FILE --name NAME[,NAME..]` mints A-120 stage 1's own identities (ceremony §3:
//!   `s1-qa`, `s1-agent`, `s1-outsider`, and `audit-reader` in a file of its own) into one new
//!   0600 file under `/dev/shm/`, two OS seeds per identity, and prints only public lines.
//!   `enrol --self NAME --keys FILE` enrols one of them, the PoP signed with FILE's key, and
//!   `call`/`options --keys FILE --as NAME` speak as one, after checking FILE's keys are NAME's
//!   Active keys on the bus (security's C1-C7; see `keys.rs`). `space` and `group` are
//!   admin-signed and take neither.
//!
//! * `key-lines` prints what key files hold as length, hash and key-id lines and holds them to
//!   the bus's public variables (`lines.rs`): it is how a Job shows which key it mounts without
//!   anybody reading the key back. `bootstrap` ends by printing the same lines for what it wrote.
//!
//! * `trust-apart` takes the public variables of the real and the shadow bus (and their
//!   `registry-count --kids` lists) and fails if any key is on both sides or any entry of one
//!   verifies under the other (`apart.rs`). Public files only.
//!
//! * `registry-count` says how big a bus's registry is, from an auditor's reads only (the ledger,
//!   then `registry_get` per subject the ledger names): identities by status, keys, groups,
//!   rules, spaces, inbox lists, tables and switches. It signs and posts no registry entry and
//!   prints no key and no key id; `--kids FILE` writes each identity's current key ids to a file. It is how a re-enrolment is sized before a cutover.
//!
//! It is the acceptance test of a deployment rather than of the code: everything it calls is the
//! real protocol over real HTTP, and it exits non-zero on the first failure with the step named.
#![forbid(unsafe_code)]

mod apart;
mod count;
mod keys;
mod lines;

use ciborium::Value;
use ed25519_dalek::{SigningKey, VerifyingKey};
use plasma_core_client::bus::{self, BusLink, HttpLink, Identity};
use plasma_core_client::enrol_request::EnrolRequest;
use plasma_core_crypto::kem::{Default as Kem, HybridKem};
use plasma_core_proto::checkpoint::{self, Checkpoint, Known};
use plasma_core_proto::header::Header;
use plasma_core_proto::ledger;
use plasma_core_proto::path::{Class, Effect};
use plasma_core_proto::registry::{
    self, Admin, Body, Entry as RegEntry, RegOp, SubjectState, cose_key_ed25519, cose_key_xwing, entry_hash, kid_of,
    make_pop, sign_entry,
};
use plasma_core_proto::request::{Args, CALL_BCT, Channel};
use plasma_core_proto::space_record::{self, SpaceRecord};
use plasma_core_proto::svc::{self, GroupBody, GroupMode, RuleBody, SvcTable, Tool};
use plasma_core_proto::{IdentityStatus, Kind, Message, Rcp, Typ};
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

type R<T> = Result<T, String>;

fn fail(step: &str, why: impl std::fmt::Display) -> ! {
    eprintln!("\nSMOKE FAIL at {step}: {why}");
    std::process::exit(1)
}

fn ok(step: &str, detail: impl std::fmt::Display) {
    println!("  ok   {step}: {detail}");
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs() as i64
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the OS must provide randomness");
    b
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn need(args: &[String], name: &str) -> String {
    arg(args, name).unwrap_or_else(|| {
        eprintln!("missing {name}");
        usage()
    })
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         plasma-core-smoke bootstrap --out DIR --bus-id ID [--caller NAME] [--auditor NAME] [--split-admins]\n  \
         plasma-core-smoke keygen --out /dev/shm/DIR/FILE --name S1NAME[,S1NAME..]\n  \
         plasma-core-smoke key-lines [--identities FILE] [--admins FILE] [--ledger-key FILE] [--note-key FILE]\n      \
         [--auditor-master FILE] [--vars bus-vars.env]   (length, hash and key-id lines; no bus, no key printed)\n  \
         plasma-core-smoke trust-apart --real bus-vars.env --shadow bus-vars.env [--real-kids FILE] [--shadow-kids FILE]\n      \
         (public files only: the real bus trusts no key of the shadow bus)\n  \
         plasma-core-smoke run --url URL --identities FILE [--canary URL]\n  \
         plasma-core-smoke checkpoint --url URL --identities FILE\n  \
         plasma-core-smoke enrol --url URL --identities FILE --request FILE [--out FILE] [--dry-run]\n  \
         plasma-core-smoke enrol --url URL --identities FILE --self recipient-0|recipient-1 [--out FILE] [--dry-run]\n  \
         plasma-core-smoke enrol --url URL --identities FILE --self S1NAME --keys FILE [--dry-run]\n  \
         plasma-core-smoke enrol --url URL --identities FILE --op suspend|reactivate --subject NAME [--reason TEXT]\n  \
         plasma-core-smoke enrol --url URL --identities FILE --op revoke --subject NAME --confirm NAME [--reason TEXT]\n      \
         [--dry-run]   (a revoke is final: NAME can never be enrolled again on this bus)\n  \
         plasma-core-smoke service --url URL --identities FILE --table FILE [--owner NAME] [--service memory]\n      \
         [--who NAME[,NAME]] [--classes read[,write]] [--rule-id ID] [--rule-path PATTERN]\n      \
         [--timeout-ms N] [--max-answer N] [--audit-tool TOOL] [--switch on|off] [--dry-run]\n  \
         plasma-core-smoke call --url URL --identities FILE --path /s/svc/SERVICE/SCOPE/TOOL [--body JSON]\n      \
         [--as sender|recipient-0|recipient-1|auditor | --keys FILE --as s1-qa|s1-agent|s1-outsider] [--expect CODE]\n  \
         plasma-core-smoke options --url URL --identities FILE --path PATH|PATTERN [--identity NAME]\n      \
         [--as sender|recipient-0|recipient-1|auditor | --keys FILE --as s1-qa|s1-agent|s1-outsider] [--expect CODE] [--once]\n  \
         plasma-core-smoke space --url URL --identities FILE --record FILE [--dry-run]\n  \
         plasma-core-smoke group --url URL --identities FILE --name GROUP --members NAME[,NAME] [--mode broadcast|queue]\n      \
         [--dry-run]\n  \
         plasma-core-smoke freeze --url URL --identities FILE --switch on|off [--dry-run]\n  \
         plasma-core-smoke inbox --url URL --identities FILE --name INBOX --senders NAME|group:G[,..] [--dry-run]\n  \
         plasma-core-smoke deliver --url URL --identities FILE [--count N] [--wait-ms N]\n  \
         plasma-core-smoke step --url URL --identities FILE\n  \
         plasma-core-smoke ledger --url URL --identities FILE [--json FILE]\n  \
         plasma-core-smoke registry-count --url URL --identities FILE [--subjects NAME[,NAME..]] [--names] [--kids FILE]\n\
         plasma-core-smoke admin-read --url URL --identities FILE --out DIR [--admins FILE]\n\
         plasma-core-smoke audit-first --url URL --identities FILE\n\
         plasma-core-smoke audit-enrol --url URL --identities FILE --admins FILE --dir DIR [--enrol-admin0] [--dry-run]\n\
         S1NAME is s1-qa, s1-agent, s1-outsider or audit-reader (audit-reader alone in its file)\n\
         --admins FILE: the admin masters file of `bootstrap --split-admins`, for a verb that signs an admin\n\
         record (enrol, service, space, group, freeze, inbox); run, checkpoint, call, options, deliver, step,\n\
         ledger and registry-count never need it"
    );
    std::process::exit(2)
}

// ---- the identity file ---------------------------------------------------------------------

/// What the smoke Job needs to drive a bus, and nothing the bus itself needs.
///
/// It holds private keys: the identity masters of the caller, the two test recipients and the
/// auditor, and the checkpoint note key. In a deployment it is one Secret, mounted only by the
/// smoke Job.
///
/// The two admin masters are in it only in the one-file form (`bootstrap` without
/// `--split-admins`, and every file written before A-135): that form lets `run` enrol the
/// recipients itself and is a proof of concept, not a template. With `--split-admins` they are
/// in `admin-masters.json` and nowhere else; a verb that signs an admin record takes that file
/// with `--admins`, and a verb that only sends and reads never opens it.
///
/// `sender_name` and `auditor_name` are the registry names of the caller and the auditor. A file
/// without them is an older file, and its names are the two this tool always used.
#[derive(Serialize, Deserialize)]
struct Identities {
    bus_id: String,
    pin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admins: Option<[String; 2]>,
    sender: String,
    recipients: [String; 2],
    auditor: String,
    #[serde(default = "default_caller")]
    sender_name: String,
    #[serde(default = "default_auditor")]
    auditor_name: String,
    checkpoint_seed: String,
    checkpoint_name: String,
    ledger_pub: String,
    /// The plaintext the canary looks for: written into a message body and a channel name.
    canary: String,
}

/// The names this tool gave its caller and its auditor before they could be chosen.
const CALLER: &str = "smoke-sender";
const AUDITOR: &str = "smoke-auditor";
/// The two test recipients: the only names of this tool's own that are test entries by name.
const RECIPIENTS: [&str; 2] = ["smoke-recipient-0", "smoke-recipient-1"];
const ADMIN_NAMES: [&str; 2] = ["admin0", "admin1"];
/// The file `bootstrap --split-admins` writes, and `--admins` reads.
const ADMINS_FILE: &str = "admin-masters.json";

fn default_caller() -> String {
    CALLER.to_string()
}
fn default_auditor() -> String {
    AUDITOR.to_string()
}

/// The admin masters, in a file of their own. It names its bus, so the file of one bus is
/// refused for another before any key is derived from it.
#[derive(Serialize, Deserialize)]
struct AdminsFile {
    bus_id: String,
    admins: [String; 2],
}

/// The masters of an `--admins` file, if it is this bus's file. An error never quotes the file.
fn parse_admins(text: &str, bus_id: &str) -> R<[String; 2]> {
    let f: AdminsFile = serde_json::from_str(text)
        .map_err(|e| format!("not an admin masters file (line {}, column {})", e.line(), e.column()))?;
    if f.bus_id != bus_id {
        return Err(format!(
            "it is the admin masters file of bus {}, not of {bus_id}",
            f.bus_id
        ));
    }
    for m in &f.admins {
        master_of(m).map_err(|_| "an admin master in it is not 32 bytes of hex".to_string())?;
    }
    Ok(f.admins)
}

/// Which admin masters a run holds: the `--admins` file's, the identities file's, or none. Two
/// sources that disagree are refused, since one of them is the wrong file for this bus.
fn pick_admins(in_identities: Option<&[String; 2]>, from_file: Option<[String; 2]>) -> R<Option<[String; 2]>> {
    match (in_identities, from_file) {
        (Some(a), Some(b)) if *a != b => {
            Err("the identities file and the --admins file hold different admin masters".to_string())
        }
        (_, Some(b)) => Ok(Some(b)),
        (Some(a), None) => Ok(Some(a.clone())),
        (None, None) => Ok(None),
    }
}

/// The names `bootstrap --caller` and `--auditor` may give. Each is an identity name the bus
/// will take as one, and none of them is a name that already means something else: an admin, a
/// test recipient, the audit identity, the shared owner, the admins subject or a service record.
fn check_names(caller: &str, auditor: &str) -> R<()> {
    for (flag, name) in [("--caller", caller), ("--auditor", auditor)] {
        if !plasma_core_proto::id::valid_id(name) {
            return Err(format!(
                "{flag} {name:?} is not an identity name ([a-z0-9][a-z0-9._-]{{0,62}})"
            ));
        }
        if ADMIN_NAMES.contains(&name)
            || RECIPIENTS.contains(&name)
            || name == registry::SUBJECT_ADMINS
            || name == registry::AUDIT_READER
            || name == registry::RESERVED_SHARED
            || svc::Kind::of(name).is_some()
        {
            return Err(format!("{flag} {name} is a name with another meaning on the bus"));
        }
    }
    if caller == auditor {
        return Err(format!(
            "--caller and --auditor are both {caller}: they are two identities"
        ));
    }
    Ok(())
}

/// A named identity derived from one master seed, with the COSE keys it enrols with.
struct Id {
    name: String,
    sk: SigningKey,
    kid: [u8; 16],
    sig_cose: Vec<u8>,
    kem_cose: Vec<u8>,
}

fn identity(name: &str, master: &[u8; 32]) -> Id {
    let (sig_seed, kem_seed) = registry::seeds_from_master(master);
    let sk = SigningKey::from_bytes(&sig_seed);
    let sig_cose = cose_key_ed25519(&sk.verifying_key().to_bytes());
    let (_dk, kem_pk) = Kem::keygen_derand(&kem_seed);
    Id {
        name: name.to_string(),
        kid: kid_of(&sig_cose),
        sk,
        sig_cose,
        kem_cose: cose_key_xwing(&kem_pk),
    }
}

/// A key file's identity (C5): the signing key and the KEM key come from FILE's own two seeds.
fn identity_from_keys(k: &keys::Keys) -> Id {
    let sk = SigningKey::from_bytes(k.sig.bytes());
    let sig_cose = cose_key_ed25519(&sk.verifying_key().to_bytes());
    let (dk, kem_pk) = Kem::keygen_derand(k.kem.bytes());
    drop(Zeroizing::new(dk));
    Id {
        name: k.name.clone(),
        kid: kid_of(&sig_cose),
        sk,
        sig_cose,
        kem_cose: cose_key_xwing(&kem_pk),
    }
}

/// What `keygen` and `enrol --self --keys --dry-run` both print (C5): public data only.
/// A key that does not parse is an error, never an empty line (security NIT-3).
fn public_lines(id: &Id) -> R<Vec<String>> {
    let short = |b: &[u8]| format!("{} bytes {}", b.len(), hex::encode(&b[..b.len().min(6)]));
    let sig = registry::parse_ed25519(&id.sig_cose)
        .map(|p| short(&p))
        .map_err(|e| format!("{}: sig_pk: {e}", id.name))?;
    let kem = registry::parse_xwing(&id.kem_cose)
        .map(|p| short(&p))
        .map_err(|e| format!("{}: kem_pk: {e}", id.name))?;
    Ok(vec![
        format!("{}:", id.name),
        format!("  sig_pk  {sig}"),
        format!("  kid_sig {}", hex::encode(id.kid)),
        format!("  kem_pk  {kem}"),
        format!("  kid_kem {}", hex::encode(kid_of(&id.kem_cose))),
    ])
}

/// C4: FILE's keys are NAME's current keys on the bus, and NAME is Active. A file that does not
/// match the registry never signs a call: it would be refused, or worse, be someone else.
fn bind_check(st: &SubjectState, id: &Id) -> R<()> {
    if st.status != IdentityStatus::Active {
        return Err(format!("{} is {:?} on this bus, not Active", id.name, st.status));
    }
    let sig = registry::parse_ed25519(&id.sig_cose).map_err(|e| e.to_string())?;
    let kem = registry::parse_xwing(&id.kem_cose).map_err(|e| e.to_string())?;
    let sig_ok = st.current_sig().is_some_and(|k| k.public == sig && k.kid == id.kid);
    let kem_ok = st
        .current_kem()
        .is_some_and(|k| k.public == kem && k.kid == kid_of(&id.kem_cose));
    match (sig_ok, kem_ok) {
        (true, true) => Ok(()),
        (false, _) => Err(format!(
            "the key file's signing key (kid {}) is not {}'s current one on this bus",
            hex::encode(id.kid),
            id.name
        )),
        (true, false) => Err(format!(
            "the key file's KEM key (kid {}) is not {}'s current one on this bus",
            hex::encode(kid_of(&id.kem_cose)),
            id.name
        )),
    }
}

/// `--keys FILE --as NAME`, judged before any file is opened (C7: a call or an options speaks
/// as an S1 subject, never as `audit-reader`). `None` without `--keys`.
fn as_keys_arg(args: &[String]) -> Result<Option<(String, String)>, String> {
    let Some(file) = arg(args, "--keys") else {
        return Ok(None);
    };
    let who = arg(args, "--as").ok_or("--keys needs --as NAME: the file's identity that signs")?;
    if who == keys::AUDIT_READER {
        return Err(format!("{} never makes a call or an options (C7)", keys::AUDIT_READER));
    }
    if !keys::NAMES.contains(&who.as_str()) {
        return Err("with --keys, --as must be s1-qa, s1-agent or s1-outsider".into());
    }
    Ok(Some((file, who)))
}

/// NAME's identity from a key file read under `/dev/shm`, or the run fails naming the step.
fn file_identity(file: &str, name: &str, step: &str) -> Id {
    let all = keys::read(Path::new(file), Path::new(keys::SHM)).unwrap_or_else(|e| fail(step, e));
    match all.iter().find(|k| k.name == name) {
        Some(k) => identity_from_keys(k),
        None => fail(step, format!("{file} holds no {name}")),
    }
}

/// C4 for `call` and `options`: the file's identity, bound to NAME's verified chain.
fn bound_identity(bus_call: &mut Caller, c: &Cast, ids: &Identities, file: &str, name: &str) -> Id {
    let step = "the key file is NAME's keys on this bus";
    let id = file_identity(file, name, step);
    let sets = verified_sets(bus_call, c, ids, step);
    let chain = fetch_entries(bus_call, &c.sender, name).unwrap_or_else(|e| fail(step, e));
    if chain.is_empty() {
        fail(step, format!("{name} has no entries on this bus"));
    }
    let st = registry::verify_subject_chain(name, &chain, &sets, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
    bind_check(&st, &id).unwrap_or_else(|e| fail(step, e));
    ok(step, format!("{name}, kid_sig {}", hex::encode(id.kid)));
    id
}

/// `keygen --out FILE --name NAME[,NAME..]`: one new key file, public lines on stdout.
fn keygen(args: &[String]) {
    let out = need(args, "--out");
    let names: Vec<String> = need(args, "--name").split(',').map(str::to_string).collect();
    if let Err(e) = keys::check_names(&names) {
        eprintln!("--name: {e}");
        usage()
    }
    let step = "keygen";
    let minted = keys::generate(&names).unwrap_or_else(|e| fail(step, e));
    // judged before anything is written: a key that cannot be shown is never kept
    let mut lines = Vec::new();
    for k in &minted {
        lines.extend(public_lines(&identity_from_keys(k)).unwrap_or_else(|e| fail(step, e)));
    }
    let at = keys::write_new(Path::new(&out), Path::new(keys::SHM), &minted).unwrap_or_else(|e| fail(step, e));
    println!("wrote {} (0600), {} identities:", at.display(), minted.len());
    lines.iter().for_each(|l| println!("{l}"));
}

fn master_of(hex_str: &str) -> R<[u8; 32]> {
    plasma_core_proto::hex32(hex_str).ok_or_else(|| "a master seed must be 32 bytes as hex".to_string())
}

fn admins_entry(bus_id: &str, a0: &Id, a1: &Id, ts: i64) -> R<Vec<u8>> {
    let e = RegEntry {
        op: RegOp::Admins,
        subject: registry::SUBJECT_ADMINS.into(),
        body: Body::Admins {
            roster: None,
            t: 2,
            members: vec![
                Admin {
                    id: a0.name.clone(),
                    sig_key: a0.sig_cose.clone(),
                },
                Admin {
                    id: a1.name.clone(),
                    sig_key: a1.sig_cose.clone(),
                },
            ],
        },
        prev: None,
        ts,
        by: vec![a0.name.clone(), a1.name.clone()],
    };
    sign_entry(&e, bus_id, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).map_err(|e| e.to_string())
}

/// The request a subject's own host would write for `id` — this binary holds every one of its
/// identities' seeds, so it can build one itself.
fn request_for(bus_id: &str, id: &Id, ts: i64) -> R<EnrolRequest> {
    let kid_kem = kid_of(&id.kem_cose);
    Ok(EnrolRequest {
        bus_id: bus_id.to_string(),
        subject: id.name.clone(),
        sig_key: id.sig_cose.clone(),
        kem_key: id.kem_cose.clone(),
        kid_sig: id.kid,
        kid_kem,
        att: vec![0],
        ts,
        pop: make_pop(&id.sk, &id.name, &id.kid, &kid_kem, ts, bus_id).map_err(|e| e.to_string())?,
    })
}

/// The admin half of an enrolment: a subject's request, countersigned by both admin masters
/// (§9.3 — `enrol` is `threshold && !subject_signed`). `ts` is the *request's*, because the PoP
/// is bound to it and the verifier recomputes the PoP over the entry's own `ts`.
fn enrol_entry_from_request(bus_id: &str, a0: &Id, a1: &Id, r: &EnrolRequest) -> R<Vec<u8>> {
    let e = RegEntry {
        op: RegOp::Enrol,
        subject: r.subject.clone(),
        body: Body::Enrol {
            sig_key: r.sig_key.clone(),
            kem_key: r.kem_key.clone(),
            att: r.att.clone(),
            pop: r.pop.clone(),
        },
        prev: None,
        ts: r.ts,
        by: vec![a0.name.clone(), a1.name.clone()],
    };
    sign_entry(&e, bus_id, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).map_err(|e| e.to_string())
}

/// An enrolment of one of this binary's own identities. Deliberately the same path as an
/// operator's `--request`: a tool whose own enrolments took a shortcut would be proving a code
/// path nobody uses.
fn enrol_entry(bus_id: &str, a0: &Id, a1: &Id, id: &Id, ts: i64) -> R<Vec<u8>> {
    enrol_entry_from_request(bus_id, a0, a1, &request_for(bus_id, id, ts)?)
}

// ---- bootstrap -----------------------------------------------------------------------------

fn bootstrap(args: &[String]) {
    let out = need(args, "--out");
    let bus_id = need(args, "--bus-id");
    // The caller and the auditor are bootstrap identities and stay on the bus for good, so a
    // real bus names them for what they do; only the two recipients are test entries.
    let caller_name = arg(args, "--caller").unwrap_or_else(default_caller);
    let auditor_name = arg(args, "--auditor").unwrap_or_else(default_auditor);
    if let Err(e) = check_names(&caller_name, &auditor_name) {
        eprintln!("{e}");
        usage()
    }
    let split = args.iter().any(|a| a == "--split-admins");
    let dir = Path::new(&out);
    let ts = now();

    let masters: Vec<[u8; 32]> = (0..6).map(|_| random32()).collect();
    let a0 = identity(ADMIN_NAMES[0], &masters[0]);
    let a1 = identity(ADMIN_NAMES[1], &masters[1]);
    let sender = identity(&caller_name, &masters[2]);
    // The recipients are derived here only to prove the masters are usable; they are enrolled
    // later, by `run` (one-file form) or by `enrol --self` with the admin masters file.
    let _r0 = identity(RECIPIENTS[0], &masters[3]);
    let _r1 = identity(RECIPIENTS[1], &masters[4]);
    let auditor = identity(&auditor_name, &masters[5]);

    let bootstrap_entry = admins_entry(&bus_id, &a0, &a1, ts).unwrap_or_else(|e| fail("bootstrap", e));
    let pin = entry_hash(&bootstrap_entry);
    // The sender and the auditor exist from the first request; the two recipients do not — the
    // `run` step enrols them, so "register two identities" is something the smoke really does.
    let mut entries = vec![hex::encode(&bootstrap_entry)];
    for id in [&sender, &auditor] {
        entries.push(hex::encode(
            enrol_entry(&bus_id, &a0, &a1, id, ts).unwrap_or_else(|e| fail("bootstrap", e)),
        ));
    }

    let ledger_seed = random32();
    let ledger_pub = SigningKey::from_bytes(&ledger_seed).verifying_key().to_bytes();
    let checkpoint_seed = random32();
    let checkpoint_name = format!("{bus_id}-ck");
    let checkpoint_key = checkpoint::verifier_key(&Known {
        name: checkpoint_name.clone(),
        pubkey: SigningKey::from_bytes(&checkpoint_seed).verifying_key().to_bytes(),
        sig_type: checkpoint::SIG_TYPE_ED25519,
    });
    let canary = format!("PLASMA CORE-CANARY-{}", hex::encode(&random32()[..8]));

    // The public half: Spin variables for the bus. None of this is secret — the registry is
    // public by design — and the two that are (the ledger key, the note key) go elsewhere.
    let vars = format!(
        "bus_id={bus_id}\nbootstrap_pin={}\nbootstrap_entries={}\nauditors={}\ncheckpoint_key={checkpoint_key}\n",
        hex::encode(pin),
        entries.join(","),
        auditor.name,
    );
    // Nothing is on disk yet. The public file is read back the way every later step reads it,
    // so an input it refuses (a bus id no checkpoint key can carry) stops here and leaves no
    // key of nothing behind (pair review B4).
    let public = lines::public_of(&vars).unwrap_or_else(|e| fail("bootstrap", e));
    std::fs::create_dir_all(dir).unwrap_or_else(|e| fail("bootstrap", e));
    write(dir.join("bus-vars.env"), &vars);
    // No trailing newline: these files become Secret values, and `kubectl create secret
    // --from-file` keeps every byte. A newline in the bus's ledger key refused every request on
    // the cluster until it was stripped by hand (P1, 2026-11-10); readers trim now as well, but a
    // file that is exactly the key is the thing that cannot go wrong.
    write_private(dir.join("ledger-key.hex"), &hex::encode(ledger_seed));
    write_private(dir.join("checkpoint-note-key.hex"), &hex::encode(checkpoint_seed));

    let admin_masters = [hex::encode(masters[0]), hex::encode(masters[1])];
    if split {
        let file = AdminsFile {
            bus_id: bus_id.clone(),
            admins: admin_masters.clone(),
        };
        write_private(
            dir.join(ADMINS_FILE),
            &serde_json::to_string_pretty(&file).expect("serializable"),
        );
    }
    let ids = Identities {
        bus_id: bus_id.clone(),
        pin: hex::encode(pin),
        admins: (!split).then(|| admin_masters.clone()),
        sender: hex::encode(masters[2]),
        recipients: [hex::encode(masters[3]), hex::encode(masters[4])],
        auditor: hex::encode(masters[5]),
        sender_name: caller_name,
        auditor_name,
        checkpoint_seed: hex::encode(checkpoint_seed),
        checkpoint_name,
        ledger_pub: hex::encode(ledger_pub),
        canary,
    };
    write_private(
        dir.join("smoke-identities.json"),
        &serde_json::to_string_pretty(&ids).expect("serializable"),
    );
    write_private(dir.join("auditor-master.hex"), &hex::encode(masters[5]));

    println!("wrote, in {out}:");
    println!("  bus-vars.env               the bus's public variables (ConfigMap)");
    println!("  ledger-key.hex             the bus's ledger key (Secret), mode 0600");
    println!("  checkpoint-note-key.hex    the checkpoint note key (Secret), mode 0600");
    println!("  auditor-master.hex         the auditor's identity master, for plasma-core-checkpoint");
    println!("  smoke-identities.json      everything the smoke Job needs (Secret), mode 0600");
    if split {
        println!("  {ADMINS_FILE}         the two admin masters, and their ONLY copy, mode 0600:");
        println!("                             for --admins on a verb that signs; never mounted by a Job that only");
        println!("                             sends and reads");
    }
    // What was written, read again from the files and held to the public file: the lines a
    // later Job's `key-lines` output is compared with. No key is in them.
    let reread =
        |name: &str| std::fs::read(dir.join(name)).unwrap_or_else(|e| fail("bootstrap", format!("{name}: {e}")));
    let held = lines::held(
        &lines::Files {
            identities: Some(reread("smoke-identities.json")),
            admins: split.then(|| reread(ADMINS_FILE)),
            ledger_key: Some(reread("ledger-key.hex")),
            note_key: Some(reread("checkpoint-note-key.hex")),
            auditor_master: Some(reread("auditor-master.hex")),
        },
        Some(&public),
    )
    .unwrap_or_else(|e| fail("bootstrap", e));
    println!();
    print_key_lines("bootstrap", &held, Some(&public));
    println!("\ncaller {}, auditor {}", ids.sender_name, ids.auditor_name);
    println!("canary string: {}", ids.canary);
    if split {
        println!(
            "the two recipients are NOT bootstrapped, and `run` cannot enrol them without the admin masters:\n\
             enrol each with `plasma-core-smoke enrol --self recipient-N --admins {ADMINS_FILE}` before the first run."
        );
    } else {
        println!("the two recipients are NOT bootstrapped: `plasma-core-smoke run` enrols them.");
    }
}

fn write(path: std::path::PathBuf, contents: &str) {
    std::fs::write(&path, contents).unwrap_or_else(|e| fail("bootstrap", format!("{}: {e}", path.display())));
}

/// Write a file only the owner can read. A key that lands at 0644 is a key that leaked.
fn write_private(path: std::path::PathBuf, contents: &str) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .unwrap_or_else(|e| fail("bootstrap", format!("{}: {e}", path.display())));
    f.write_all(contents.as_bytes())
        .unwrap_or_else(|e| fail("bootstrap", format!("{}: {e}", path.display())));
}

// ---- talking to the bus --------------------------------------------------------------------

struct Caller {
    link: HttpLink,
    bus_id: String,
}

impl Caller {
    fn new(url: &str, bus_id: &str) -> Caller {
        Caller {
            link: HttpLink::new(url),
            bus_id: bus_id.to_string(),
        }
    }

    /// One request, signed by `id`, and the bus's reply as `(ok, body)`.
    fn call(&mut self, id: &Id, op: &str, args: Args) -> R<(bool, Value)> {
        let identity = Identity::new(&id.name, id.sk.clone());
        let req = bus::sign_request(&identity, &self.bus_id, args, now()).map_err(|e| e.to_string())?;
        let raw = self.link.call(op, &req).map_err(|e| e.to_string())?;
        let reply = bus::parse_reply(&raw).map_err(|e| e.to_string())?;
        Ok((reply.ok, reply.body))
    }

    /// The same, requiring success — and waiting when the bus says to.
    ///
    /// A fresh database answers `store_warming` with a `retry_after` for its first minute (§7.2:
    /// the nonce epoch is the time of the loss, so nothing minted before it is accepted). A smoke
    /// test that failed on that would be testing the clock, not the deployment, so the retryable
    /// codes are honoured here exactly as a client must honour them.
    fn ok_call(&mut self, id: &Id, op: &str, args: Args) -> R<Value> {
        match self.settled_call(id, op, args)? {
            (true, body) => Ok(body),
            (false, body) => Err(format!("{op}: {}", error_of(&body))),
        }
    }

    /// One request, retried while the bus answers a retryable code (as `ok_call`), then the
    /// final `(ok, body)`: for a step that expects a particular refusal.
    fn settled_call(&mut self, id: &Id, op: &str, args: Args) -> R<(bool, Value)> {
        let deadline = now() + 180;
        loop {
            let args = args.clone();
            match self.call(id, op, args)? {
                (true, body) => return Ok((true, body)),
                (false, body) => {
                    let code = code_of(&body);
                    if !is_retryable(&code) || now() >= deadline {
                        return Ok((false, body));
                    }
                    let wait = retry_after(&body).clamp(1, 15);
                    println!("  wait {wait}s: {op} answered {code}");
                    std::thread::sleep(std::time::Duration::from_secs(wait));
                }
            }
        }
    }
}

fn is_retryable(code: &str) -> bool {
    matches!(code, "store_warming" | "store_unavailable" | "rate_limited")
}

/// `{3: retry_after}` on a retryable error (§15).
fn retry_after(body: &Value) -> u64 {
    let Value::Map(m) = body else { return 1 };
    bus::field(m, 3)
        .and_then(|v| v.as_integer())
        .and_then(|i| u64::try_from(i128::from(i)).ok())
        .unwrap_or(1)
}

fn error_of(body: &Value) -> String {
    let Value::Map(m) = body else {
        return format!("{body:?}");
    };
    let code = bus::field(m, 1)
        .and_then(|v| v.as_text().map(str::to_string))
        .unwrap_or_default();
    let detail = bus::field(m, 2)
        .and_then(|v| v.as_text().map(str::to_string))
        .unwrap_or_default();
    format!("{code}: {detail}")
}

fn code_of(body: &Value) -> String {
    let Value::Map(m) = body else { return String::new() };
    bus::field(m, 1)
        .and_then(|v| v.as_text().map(str::to_string))
        .unwrap_or_default()
}

/// A plain `ctl` message to an inbox, with a fresh envelope nonce and the smoke's canary in the
/// body: unsealed on purpose, because a sealed body would hide the very plaintext the canary
/// looks for, and the at-rest question is about the store, not the envelope.
fn ctl_message(bus_id: &str, from: &Id, to: &str, body: &[u8]) -> R<Message> {
    let mut txn = [0u8; 16];
    getrandom::fill(&mut txn).map_err(|e| e.to_string())?;
    message_in(bus_id, from, to, body, &At::open(txn, Kind::Fyi))
}

/// Where a message sits in its transaction: the header fields `ctl_message` fixes.
struct At {
    txn: [u8; 16],
    step: u64,
    seq: u64,
    kind: Kind,
    psh: Option<[u8; 32]>,
    reply_to: Option<[u8; 32]>,
}

impl At {
    /// Step 1 of a transaction: the opener's first message, no previous step.
    fn open(txn: [u8; 16], kind: Kind) -> At {
        At {
            txn,
            step: 1,
            seq: 1,
            kind,
            psh: None,
            reply_to: None,
        }
    }
}

/// The same `ctl` message, at a given place in a transaction.
fn message_in(bus_id: &str, from: &Id, to: &str, body: &[u8], at: &At) -> R<Message> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let h = Header {
        typ: Typ::Ctl,
        snd: from.name.clone(),
        rcp: Rcp::Inbox(to.to_string()),
        txn: at.txn,
        step: at.step,
        seq: at.seq,
        nonce,
        ts: now(),
        kind: at.kind,
        class: None,
        bh: plasma_core_crypto::sha256(body),
        blen: body.len() as u64,
        psh: at.psh,
        enc: None,
        bct: Some("text/plain".into()),
        refs: vec![],
        deadline: None,
        reply_to: at.reply_to,
        att: None,
        rcpt: false,
        tpc: None,
    };
    let envelope = plasma_core_crypto::sign::sign1(
        &from.sk,
        &from.kid,
        &plasma_core_crypto::sign::content_type("msg"),
        &plasma_core_crypto::domain(bus_id, "msg"),
        &h.encode().map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(Message {
        envelope,
        body: Some(body.to_vec()),
    })
}

/// `{1: [{1: msg_id, 2: delivery, 3: state, 4: message}, …]}`
fn pickup_items(body: &Value) -> R<Vec<([u8; 32], u64)>> {
    let Value::Map(m) = body else {
        return Err("pickup: not a map".into());
    };
    let Some(Value::Array(items)) = bus::field(m, 1) else {
        return Err("pickup: no items".into());
    };
    let mut out = Vec::new();
    for item in items {
        let Value::Map(f) = item else {
            return Err("pickup: item is not a map".into());
        };
        let id: [u8; 32] = bus::field(f, 1)
            .and_then(|v| v.as_bytes().cloned())
            .and_then(|b| b.try_into().ok())
            .ok_or("pickup: no msg_id")?;
        let delivery = bus::field(f, 2)
            .and_then(|v| v.as_integer())
            .and_then(|i| u64::try_from(i128::from(i)).ok())
            .ok_or("pickup: no delivery")?;
        out.push((id, delivery));
    }
    Ok(out)
}

// ---- run -----------------------------------------------------------------------------------

fn load(path: &str) -> Identities {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| fail("identities", format!("{path}: {e}")));
    // the error is a line and a column: a JSON error that quoted the value would print a seed
    lines::parse_identities(&text).unwrap_or_else(|e| fail("identities", format!("{path}: {e}")))
}

/// `key-lines`: print what the given key files hold as length, hash and key-id lines, and hold
/// them to the bus's public variables when `--vars` is given. It talks to no bus and writes
/// nothing. With `--vars` alone it prints the public side's own lines.
fn key_lines_step(args: &[String]) {
    let step = "key-lines";
    let read = |flag: &str| {
        arg(args, flag).map(|path| std::fs::read(&path).unwrap_or_else(|e| fail(step, format!("{path}: {e}"))))
    };
    let files = lines::Files {
        identities: read("--identities"),
        admins: read("--admins"),
        ledger_key: read("--ledger-key"),
        note_key: read("--note-key"),
        auditor_master: read("--auditor-master"),
    };
    let public = read("--vars").map(|bytes| {
        let text = String::from_utf8(bytes).unwrap_or_else(|_| fail(step, "the public file is not text"));
        lines::public_of(&text).unwrap_or_else(|e| fail(step, e))
    });
    let held = lines::held(&files, public.as_ref()).unwrap_or_else(|e| fail(step, e));
    if held.files.is_empty() && public.is_none() {
        usage()
    }
    print_key_lines(step, &held, public.as_ref());
}

/// `trust-apart`: from the two buses' public files (and their kid lists, when given), show that
/// the real bus trusts no key of the shadow bus. It talks to no bus and reads no key.
fn trust_apart_step(args: &[String]) {
    let step = "trust-apart";
    let text = |path: &str| std::fs::read_to_string(path).unwrap_or_else(|e| fail(step, format!("{path}: {e}")));
    let public = |flag: &str| {
        let path = need(args, flag);
        lines::public_of(&text(&path)).unwrap_or_else(|e| fail(step, format!("{path}: {e}")))
    };
    let list = |flag: &str| {
        arg(args, flag)
            .map(|path| apart::parse_kids(&text(&path)).unwrap_or_else(|e| fail(step, format!("{path}: {e}"))))
    };
    let (real, shadow) = (public("--real"), public("--shadow"));
    let (real_list, shadow_list) = (list("--real-kids"), list("--shadow-kids"));
    let (out, bad) = apart::check(&real, &shadow, real_list.as_deref(), shadow_list.as_deref());
    out.iter().for_each(|l| println!("{l}"));
    if !bad.is_empty() {
        bad.iter().for_each(|l| eprintln!("SHARED {l}"));
        fail(step, format!("{} findings: the two buses are not apart", bad.len()));
    }
    ok(
        step,
        "the real bus trusts no key of the shadow bus, as far as the files given show",
    );
}

fn print_key_lines(step: &str, held: &lines::Held, public: Option<&lines::Public>) {
    held.files.iter().for_each(|l| println!("{l}"));
    if held.files.is_empty() {
        // the public side alone: the lines a Job's log is held to
        public
            .into_iter()
            .flat_map(|p| p.facts.lines())
            .for_each(|l| println!("{l}"));
        return;
    }
    held.facts.lines().iter().for_each(|l| println!("{l}"));
    if let Some(p) = public {
        let (out, bad) = lines::compare(held, p);
        out.iter().for_each(|l| println!("{l}"));
        if !bad.is_empty() {
            bad.iter().for_each(|l| eprintln!("DIFFERS {l}"));
            fail(
                step,
                format!("{} of the key files' facts differ from the public file", bad.len()),
            );
        }
        ok(step, "every fact the public file states is the one the key files hold");
    }
}

struct Cast {
    /// The two admins, when this run holds their masters. A run that only sends and reads does
    /// not, and must not need to.
    admins: Option<(Id, Id)>,
    sender: Id,
    recipients: [Id; 2],
    auditor: Id,
}

/// What a verb that signs an admin record says when it was given no admin masters.
const NO_ADMINS: &str = "this step signs an admin record and this run holds no admin masters: \
                         give the admin masters file with --admins FILE";

impl Cast {
    fn a0(&self) -> &Id {
        match &self.admins {
            Some((a0, _)) => a0,
            None => fail("the admin masters", NO_ADMINS),
        }
    }
    fn a1(&self) -> &Id {
        match &self.admins {
            Some((_, a1)) => a1,
            None => fail("the admin masters", NO_ADMINS),
        }
    }
}

/// The cast of a run: the identities file's, with the admins of `--admins FILE` when it is given.
fn cast(ids: &Identities, args: &[String]) -> Cast {
    let step = "the admin masters file";
    let from_file = arg(args, "--admins").map(|path| {
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| fail(step, format!("{path}: {e}")));
        parse_admins(&text, &ids.bus_id).unwrap_or_else(|e| fail(step, format!("{path}: {e}")))
    });
    cast_with(ids, from_file)
}

fn cast_with(ids: &Identities, from_file: Option<[String; 2]>) -> Cast {
    let m = |s: &String| master_of(s).unwrap_or_else(|e| fail("identities", e));
    let admins = pick_admins(ids.admins.as_ref(), from_file).unwrap_or_else(|e| fail("the admin masters", e));
    Cast {
        admins: admins.map(|a| (identity(ADMIN_NAMES[0], &m(&a[0])), identity(ADMIN_NAMES[1], &m(&a[1])))),
        sender: identity(&ids.sender_name, &m(&ids.sender)),
        recipients: [
            identity(RECIPIENTS[0], &m(&ids.recipients[0])),
            identity(RECIPIENTS[1], &m(&ids.recipients[1])),
        ],
        auditor: identity(&ids.auditor_name, &m(&ids.auditor)),
    }
}

/// The roles `call --as` takes; each also by its full name, `smoke-<role>`.
const AS_ROLES: [&str; 4] = ["sender", "recipient-0", "recipient-1", "auditor"];

/// The file's identity a `--as` or `--self` names: its role, or the name it has on the bus.
fn member<'a>(c: &'a Cast, name: &str) -> Option<&'a Id> {
    match name {
        "sender" => Some(&c.sender),
        "recipient-0" => Some(&c.recipients[0]),
        "recipient-1" => Some(&c.recipients[1]),
        "auditor" => Some(&c.auditor),
        n => [&c.sender, &c.recipients[0], &c.recipients[1], &c.auditor]
            .into_iter()
            .find(|id| id.name == n),
    }
}

fn run(args: &[String]) {
    let url = need(args, "--url");
    let ids = load(&need(args, "--identities"));
    let canary_url = arg(args, "--canary");
    let c = cast(&ids, args);
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!("plasma-core-smoke run against {url} (bus {})", ids.bus_id);

    // 1. the bus is up, bootstrapped, and knows the sender.
    let step = "the bus answers the sender";
    match bus_call.ok_call(&c.sender, "inbox_summary", Args::InboxSummary) {
        Ok(_) => ok(step, "inbox_summary accepted"),
        Err(e) => fail(step, e),
    }

    // 2. register two identities at run time, each with an admin-signed enrolment.
    let step = "register two identities";
    let mut enrolled_now = 0;
    for r in &c.recipients {
        // An unenrolled identity cannot speak, and asserting that is what makes the enrolment
        // below mean something. On a re-run against a bus that already knows it, the check is
        // the other way round — a deployment smoke has to be re-runnable.
        match bus_call.call(r, "inbox_summary", Args::InboxSummary) {
            Ok((true, _)) => continue, // already enrolled by an earlier run
            Ok((false, body)) if code_of(&body) == "unknown_kid" => {}
            Ok((false, body)) if is_retryable(&code_of(&body)) => {}
            Ok((false, body)) => fail(step, format!("{}: unexpected refusal {}", r.name, error_of(&body))),
            Err(e) => fail(step, e),
        }
        if c.admins.is_none() {
            // The gate Job: it sends and reads, and holds no key that could enrol anybody.
            fail(
                step,
                format!(
                    "{} is not enrolled and this run holds no admin masters: enrol it first with \
                     `plasma-core-smoke enrol --self {} --admins FILE`",
                    r.name, r.name
                ),
            );
        }
        let entry = enrol_entry(&ids.bus_id, c.a0(), c.a1(), r, now()).unwrap_or_else(|e| fail(step, e));
        if let Err(e) = bus_call.ok_call(&c.sender, "enrol", Args::Enrol { entry }) {
            fail(step, format!("{}: {e}", r.name));
        }
        if let Err(e) = bus_call.ok_call(r, "inbox_summary", Args::InboxSummary) {
            fail(step, format!("{} still cannot speak after enrolment: {e}", r.name));
        }
        enrolled_now += 1;
    }
    ok(
        step,
        match enrolled_now {
            0 => format!(
                "{} and {} were already enrolled (a re-run; the first run is the one that registers them)",
                c.recipients[0].name, c.recipients[1].name
            ),
            n => format!("{n} enrolled at run time and speaking"),
        },
    );

    // 3. and 4. one inbox message per recipient: send, pick up, ack, and nothing left behind.
    for (n, r) in c.recipients.iter().enumerate() {
        let step = if n == 0 {
            "send, pick up and ack an inbox message"
        } else {
            "the same for the second recipient"
        };
        let body = format!("{} to {} // {}", c.sender.name, r.name, ids.canary).into_bytes();
        let message = ctl_message(&ids.bus_id, &c.sender, &r.name, &body).unwrap_or_else(|e| fail(step, e));
        let expected = plasma_core_proto::msg_id(&message.envelope);
        if let Err(e) = bus_call.ok_call(&c.sender, "send", Args::Send { message }) {
            fail(step, e);
        }
        let picked = bus_call
            .ok_call(
                r,
                "pickup",
                Args::Pickup {
                    channel: Channel::Inbox,
                    max: 8,
                    wait_ms: 0,
                },
            )
            .unwrap_or_else(|e| fail(step, e));
        let items = pickup_items(&picked).unwrap_or_else(|e| fail(step, e));
        let Some((id, delivery)) = items.iter().copied().find(|(id, _)| *id == expected) else {
            fail(
                step,
                format!("{} did not receive the message ({} other items)", r.name, items.len()),
            );
        };
        if delivery != 1 {
            fail(step, format!("first delivery should be 1, was {delivery}"));
        }
        if let Err(e) = bus_call.ok_call(
            r,
            "ack",
            Args::Ack {
                channel: Channel::Inbox,
                msg_id: id,
                delivery,
            },
        ) {
            fail(step, e);
        }
        // S3-03: a re-pickup cannot show the message is gone (the first pickup's lease hides it
        // either way), so ack it again: a deleted message is `unknown_msg`.
        let (again_ok, again) = bus_call
            .settled_call(
                r,
                "ack",
                Args::Ack {
                    channel: Channel::Inbox,
                    msg_id: id,
                    delivery,
                },
            )
            .unwrap_or_else(|e| fail(step, e));
        ack_gone(again_ok, &again).unwrap_or_else(|e| fail(step, e));
        ok(
            step,
            format!("{} received delivery 1, acked it, and the bus deleted it", r.name),
        );
    }

    // 5. topic fanout: the honest version. Subscriptions are M5, and the bus says so — so this
    // step asserts the gap instead of pretending to cover it. When M5 lands it becomes a real
    // two-subscriber check and this comment is the reason it was not one.
    let step = "topic fanout (M5: not implemented yet)";
    let body = format!("topic probe // {}", ids.canary).into_bytes();
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).expect("rng");
    let mut txn = [0u8; 16];
    getrandom::fill(&mut txn).expect("rng");
    let h = Header {
        typ: Typ::Ctl,
        snd: c.sender.name.clone(),
        rcp: Rcp::Topic("smoke.poc".into()),
        txn,
        step: 1,
        seq: 1,
        nonce,
        ts: now(),
        kind: Kind::Fyi,
        class: None,
        bh: plasma_core_crypto::sha256(&body),
        blen: body.len() as u64,
        psh: None,
        enc: None,
        bct: Some("text/plain".into()),
        refs: vec![],
        deadline: None,
        reply_to: None,
        att: None,
        rcpt: false,
        tpc: None,
    };
    let envelope = plasma_core_crypto::sign::sign1(
        &c.sender.sk,
        &c.sender.kid,
        &plasma_core_crypto::sign::content_type("msg"),
        &plasma_core_crypto::domain(&ids.bus_id, "msg"),
        &h.encode().unwrap_or_else(|e| fail(step, e)),
    )
    .unwrap_or_else(|e| fail(step, e));
    match bus_call.call(
        &c.sender,
        "send",
        Args::Send {
            message: Message {
                envelope,
                body: Some(body),
            },
        },
    ) {
        Ok((false, b)) if code_of(&b) == "acl_denied" => ok(step, "the bus refuses topics, as M5 says it should"),
        Ok((true, _)) => fail(step, "a topic send was accepted: subscriptions are supposed to be M5"),
        Ok((false, b)) => fail(step, format!("unexpected refusal: {}", error_of(&b))),
        Err(e) => fail(step, e),
    }

    // 6. the ledger, as an auditor: signatures, the hash chain, and the head.
    let step = "the ledger chain verifies";
    let page = fetch_ledger(&mut bus_call, &c.auditor).unwrap_or_else(|e| fail(step, e));
    let entries = verify_chain(&page, &ids).unwrap_or_else(|e| fail(step, e));
    ok(
        step,
        format!("{} entries, signed and linked: {}", entries.len(), summarise(&entries)),
    );

    // 7. the canary: the plaintext we just wrote must not be in the database file.
    if let Some(canary_url) = canary_url {
        let step = "the at-rest canary finds nothing";
        match canary_verdict(&canary_url) {
            Ok(text) => match canary_absent_for(&text, &ids.canary) {
                Ok(()) => ok(step, text.replace('\n', "; ")),
                Err(e) => fail(step, format!("{e}: {}", text.replace('\n', "; "))),
            },
            Err(e) => fail(step, e),
        }
    } else {
        println!("  skip the at-rest canary: no --canary URL given");
    }

    println!("\nSMOKE PASS");
}

/// One page of the ledger as the auditor sees it.
struct Page {
    raw: Vec<Vec<u8>>,
    size: u64,
    head_hash: Option<[u8; 32]>,
    note: Option<String>,
}

/// Fetch the whole ledger, a page at a time. `ledger_get` serves at most
/// [`plasma_core_proto::request::MAX_LEDGER_PAGE`] entries per request, so an auditor pages — and so
/// must anything that claims to have checked the chain.
fn fetch_ledger(c: &mut Caller, auditor: &Id) -> R<Page> {
    let page_size = plasma_core_proto::request::MAX_LEDGER_PAGE;
    let mut out = Page {
        raw: Vec::new(),
        size: 0,
        head_hash: None,
        note: None,
    };
    let mut from = 0u64;
    loop {
        let body = c.ok_call(
            auditor,
            "ledger_get",
            Args::LedgerGet {
                from,
                to: from + page_size,
            },
        )?;
        let Value::Map(m) = &body else {
            return Err("ledger_get: not a map".into());
        };
        let size = bus::field(m, 2)
            .and_then(|v| v.as_integer())
            .and_then(|i| u64::try_from(i128::from(i)).ok())
            .ok_or("ledger_get: no size")?;
        out.size = size;
        out.head_hash = bus::field(m, 3)
            .and_then(|v| v.as_bytes().cloned())
            .and_then(|b| b.try_into().ok());
        out.note = match bus::field(m, 4) {
            Some(Value::Text(t)) => Some(t.clone()),
            _ => None,
        };
        let Some(Value::Array(raw)) = bus::field(m, 1) else {
            return Err("ledger_get: no entries".into());
        };
        if raw.is_empty() {
            break;
        }
        for v in raw {
            out.raw.push(v.as_bytes().ok_or("ledger entry is not bytes")?.clone());
        }
        from = out.raw.len() as u64;
        if from >= size {
            break;
        }
    }
    if out.raw.len() as u64 != out.size {
        return Err(format!("read {} entries but the head says {}", out.raw.len(), out.size));
    }
    Ok(out)
}

/// Check every entry: the ledger key's signature, the `prev` chain, the index sequence, and that
/// the last entry is the head the bus reports.
fn verify_chain(page: &Page, ids: &Identities) -> R<Vec<ledger::Entry>> {
    let pk_bytes: [u8; 32] = hex::decode(&ids.ledger_pub)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("ledger_pub must be 32 bytes as hex")?;
    let pk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "ledger_pub is not an Ed25519 key".to_string())?;
    let mut out = Vec::new();
    let mut prev = [0u8; 32];
    let mut last_hash = None;
    for (i, bytes) in page.raw.iter().enumerate() {
        // a kind this build does not know is checked like any other and then left out of the
        // summary (contract §8.4): it never stops the walk
        let entry = ledger::read(bytes, &pk, &ids.bus_id).map_err(|e| format!("entry {i}: {e}"))?;
        let (index, link) = entry.link();
        if index != i as u64 {
            return Err(format!("entry {i} claims index {index}"));
        }
        if link != prev {
            return Err(format!("entry {i} does not link to entry {}", i.saturating_sub(1)));
        }
        prev = plasma_core_crypto::sha256(bytes);
        last_hash = Some(prev);
        match entry {
            ledger::Read::Known(e) => out.push(*e),
            ledger::Read::Unknown(_) => eprintln!("entry {i}: a kind this build does not know, verified and skipped"),
            ledger::Read::Space(e) => eprintln!(
                "entry {i}: space kind {}, verified, not in the summary",
                e.kind().as_str()
            ),
        }
    }
    if page.size > 0 && page.head_hash != last_hash {
        return Err("the head hash is not the last entry's hash".into());
    }
    Ok(out)
}

fn summarise(entries: &[ledger::Entry]) -> String {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for e in entries {
        let key = format!("{}:{}", e.ev.as_str(), e.outcome);
        match counts.iter_mut().find(|(k, _)| *k == key) {
            Some((_, n)) => *n += 1,
            None => counts.push((key, 1)),
        }
    }
    counts
        .iter()
        .map(|(k, n)| format!("{k}×{n}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn canary_verdict(url: &str) -> R<String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .build()
        .into();
    let mut resp = agent.get(url).call().map_err(|e| e.to_string())?;
    resp.body_mut().read_to_string().map_err(|e| e.to_string())
}

/// S3-02: the canary's reply proves absence only for the needle it searched for. Require
/// `verdict=absent`, at least one file scanned, and, in every scanned file, this run's needle
/// with `hits=0`. A canary that still holds another run's string, or scanned nothing, is not
/// evidence that THIS run's plaintext is absent.
fn canary_absent_for(text: &str, needle: &str) -> Result<(), String> {
    if needle.is_empty() {
        return Err("no canary string for this run".into());
    }
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    if !lines.contains(&"verdict=absent") {
        return Err("the canary did not answer verdict=absent".into());
    }
    let files: usize = lines
        .iter()
        .find_map(|l| l.strip_prefix("files="))
        .and_then(|n| n.parse().ok())
        .ok_or("the canary did not say how many files it scanned")?;
    if files == 0 {
        return Err("the canary scanned no file".into());
    }
    let prefix = format!("needle={needle} hits=");
    // per scanned file (`file=… bytes=…`): did its needle lines include ours, with no hit?
    let (mut scanned, mut clean) = (0usize, 0usize);
    let (mut in_file, mut seen) = (false, false);
    for l in &lines {
        if l.starts_with("file=") {
            clean += usize::from(in_file && seen);
            in_file = l.contains(" bytes=");
            scanned += usize::from(in_file);
            seen = false;
        } else if let Some(n) = l.strip_prefix(prefix.as_str()) {
            if n != "0" {
                return Err("this run's canary string was found".into());
            }
            seen |= in_file;
        }
    }
    clean += usize::from(in_file && seen);
    if scanned == 0 || clean != scanned || scanned != files {
        return Err(format!(
            "the canary did not search every file for this run's string ({clean} of {scanned} scanned, {files} listed)"
        ));
    }
    Ok(())
}

/// S3-03: after an ack, a second ack of the same delivery must be refused with `unknown_msg`:
/// that is the bus saying the message is deleted. Success, or any other refusal, is not.
fn ack_gone(ok: bool, body: &Value) -> Result<(), String> {
    if ok {
        return Err("a second ack succeeded: the first ack did not delete the message".into());
    }
    match code_of(body).as_str() {
        "unknown_msg" => Ok(()),
        other => Err(format!(
            "a second ack should be unknown_msg (deleted), was {}",
            if other.is_empty() { "no code" } else { other }
        )),
    }
}

// ---- checkpoint ----------------------------------------------------------------------------

/// The signed checkpoint, after `plasma-core-checkpoint once` has written one: it must verify under the
/// pinned key, name this bus, and its root must be the root of the entries the bus will hand us.
fn checkpoint_step(args: &[String]) {
    let url = need(args, "--url");
    let ids = load(&need(args, "--identities"));
    let c = cast(&ids, args);
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!("plasma-core-smoke checkpoint against {url} (bus {})", ids.bus_id);

    let step = "the bus has a checkpoint";
    let page = fetch_ledger(&mut bus_call, &c.auditor).unwrap_or_else(|e| fail(step, e));
    let Some(note) = page.note.clone() else {
        fail(
            step,
            "no checkpoint note is stored (did `plasma-core-checkpoint once` run?)",
        )
    };
    ok(
        step,
        format!("a note of {} bytes over {} entries", note.len(), page.size),
    );

    let step = "the checkpoint verifies under the pinned key";
    let seed = master_of(&ids.checkpoint_seed).unwrap_or_else(|e| fail(step, e));
    let known = Known {
        name: ids.checkpoint_name.clone(),
        pubkey: SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
        sig_type: checkpoint::SIG_TYPE_ED25519,
    };
    let (cp, verified) = checkpoint::verify(&note, &[known]).unwrap_or_else(|e| fail(step, e));
    if cp.origin != Checkpoint::origin_for(&ids.bus_id) {
        fail(step, format!("the note names {} and not this bus", cp.origin));
    }
    ok(
        step,
        format!("size {}, {} signature(s)", cp.size, verified.signers.len()),
    );

    let step = "the checkpoint's root is the ledger's root";
    if (page.raw.len() as u64) < cp.size {
        fail(
            step,
            format!(
                "the note covers {} entries, the bus returned {}",
                cp.size,
                page.raw.len()
            ),
        );
    }
    let leaves: Vec<&[u8]> = page.raw.iter().take(cp.size as usize).map(|b| b.as_slice()).collect();
    if plasma_core_crypto::hash::merkle_root(&leaves) != cp.root {
        fail(step, "the note's root is not the root of the bus's own entries");
    }
    ok(step, "recomputed over the bus's entries");

    let step = "the ledger the checkpoint covers still verifies";
    let entries = verify_chain(&page, &ids).unwrap_or_else(|e| fail(step, e));
    ok(step, format!("{} entries signed and linked", entries.len()));

    println!("\nCHECKPOINT PASS");
}

// ---- enrol: the admin side of a first enrolment, and its rollback --------------------------
//
// The bus already serves both registry writes and the entry's own
// admin signatures carry the authority — the caller only submits it (bus.rs:2112). What was
// missing was an entry *signed for a subject this binary did not invent*, and this is it.

/// The four ops this tool will sign. Everything else — a new admin set, a rotate, a recover —
/// belongs to the M5 ceremony and is deliberately not here.
///
/// `Revoke` (A-135) is the one that cannot be undone: §9.3 "revoked is final", so the NAME can
/// never be enrolled again on this bus. It is the same record shape and the same signing path as
/// a suspend (`threshold && !subject_signed`); what it adds is the guards in `revoke_guard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminOp {
    Enrol,
    Suspend,
    Reactivate,
    Revoke,
}

impl AdminOp {
    fn parse(s: &str) -> Option<AdminOp> {
        match s {
            "enrol" => Some(AdminOp::Enrol),
            "suspend" => Some(AdminOp::Suspend),
            "reactivate" => Some(AdminOp::Reactivate),
            "revoke" => Some(AdminOp::Revoke),
            _ => None,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            AdminOp::Enrol => "enrol",
            AdminOp::Suspend => "suspend",
            AdminOp::Reactivate => "reactivate",
            AdminOp::Revoke => "revoke",
        }
    }
    /// The status a subject has once this op is applied; what the read-back is held to.
    fn status_after(self) -> IdentityStatus {
        match self {
            AdminOp::Enrol | AdminOp::Reactivate => IdentityStatus::Active,
            AdminOp::Suspend => IdentityStatus::Suspended,
            AdminOp::Revoke => IdentityStatus::Revoked,
        }
    }
    /// The §7 op that carries it: `enrol` carries an enrol entry, `admin` carries any other.
    fn bus_op(self) -> &'static str {
        match self {
            AdminOp::Enrol => "enrol",
            _ => "admin",
        }
    }
}

/// A revoke is final, so two things are refused before any file is opened or any key is used:
/// a name that was not typed twice (`--subject` and `--confirm` must be the same text), and a
/// name this tool itself speaks as. The caller posts every admin record and the auditor reads
/// the ledger and the rule records; revoking either would leave the tool unable to post or to
/// check anything afterwards, and no later run could put it back.
fn revoke_guard(subject: &str, confirm: Option<&str>, own: &[&str]) -> Result<(), String> {
    match confirm {
        None => return Err("a revoke is final: name the subject a second time with --confirm NAME".into()),
        Some(c) if c != subject => {
            return Err(format!("--confirm {c} is not --subject {subject}: nothing is revoked"));
        }
        Some(_) => {}
    }
    if own.contains(&subject) {
        return Err(format!(
            "{subject} is the identity this tool posts or reads with: revoking it would lock the tool out for good"
        ));
    }
    Ok(())
}

/// What a run will do, decided from the subject's verified state before anything is signed.
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    Apply,
    /// Already in the target state: exit 0, having changed nothing. A re-run is a no-op.
    NoOp(String),
    /// Cannot be done, and not by retrying.
    Refuse(String),
}

/// What to do for `op` given the subject's state. `want` is the request's `(sig_pk, kem_pk)` for an enrol, so "already
/// enrolled with these exact keys" can be told from "enrolled with a different key".
fn plan_for(op: AdminOp, st: &SubjectState, want: Option<(&[u8], &[u8])>) -> Plan {
    let enrolled_already = |what: &str| {
        Plan::Refuse(format!(
            "{} is already enrolled ({what}); an enrol is only ever a subject's first entry (§9.3)",
            st.id
        ))
    };
    match st.status {
        IdentityStatus::Revoked if op == AdminOp::Revoke => Plan::NoOp(format!("{} is already revoked", st.id)),
        IdentityStatus::Revoked => Plan::Refuse(format!("{} is revoked, and revoked is final (§9.3)", st.id)),
        IdentityStatus::Unknown => match op {
            AdminOp::Enrol => Plan::Apply,
            _ => Plan::Refuse(format!(
                "the bus has no entries for {}: there is nothing to {}",
                st.id,
                op.as_str()
            )),
        },
        IdentityStatus::Active => match op {
            AdminOp::Enrol => {
                let Some((sig, kem)) = want else {
                    return Plan::Refuse("an enrol needs a request".into());
                };
                let sig_same = st.current_sig().is_some_and(|k| k.public == sig);
                let kem_same = st.current_kem().is_some_and(|k| k.public == kem);
                // name the key that differs (security NIT-2); either way it is refused
                let sig_kid = st
                    .current_sig()
                    .map(|k| hex::encode(k.kid))
                    .unwrap_or_else(|| "none".into());
                let kem_kid = st
                    .current_kem()
                    .map(|k| hex::encode(k.kid))
                    .unwrap_or_else(|| "none".into());
                let differs = match (sig_same, kem_same) {
                    (true, true) => {
                        return Plan::NoOp(format!("{} is already enrolled with these exact two keys", st.id));
                    }
                    (false, true) => {
                        format!("a different signing key (kid {sig_kid}): changing it is a rotate_sig or a recover")
                    }
                    (true, false) => {
                        format!("a different KEM key (kid {kem_kid}): changing it is a rotate_kem or a recover")
                    }
                    (false, false) => format!(
                        "different signing and KEM keys (kids {sig_kid} and {kem_kid}): changing both is a recover"
                    ),
                };
                Plan::Refuse(format!("{} is enrolled with {differs}, not an enrol (§9.3)", st.id))
            }
            AdminOp::Suspend | AdminOp::Revoke => Plan::Apply,
            AdminOp::Reactivate => Plan::NoOp(format!("{} is already active", st.id)),
        },
        IdentityStatus::Suspended => match op {
            AdminOp::Enrol => enrolled_already("and suspended"),
            AdminOp::Suspend => Plan::NoOp(format!("{} is already suspended", st.id)),
            AdminOp::Reactivate | AdminOp::Revoke => Plan::Apply,
        },
        // Not reachable from a chain — a freeze is bus state, not an entry — but a freeze is
        // lifted by a recover and never by a reactivate, so say that rather than match `_`.
        IdentityStatus::Frozen => match op {
            AdminOp::Enrol => enrolled_already("and frozen"),
            AdminOp::Suspend | AdminOp::Revoke => Plan::Apply,
            AdminOp::Reactivate => Plan::Refuse(format!(
                "{} is frozen: a freeze is lifted by a recover, not a reactivate (§9.3)",
                st.id
            )),
        },
    }
}

/// A suspend, a reactivate or a revoke: the reason, the subject's head as `prev`, and both admin
/// signatures (§9.3 admits `threshold && !subject_signed` for all three).
fn status_entry(
    bus_id: &str,
    (a0, a1): (&Id, &Id),
    subject: &str,
    op: AdminOp,
    reason: &str,
    prev: Option<[u8; 32]>,
    ts: i64,
) -> R<Vec<u8>> {
    let body = match op {
        AdminOp::Suspend => Body::Suspend {
            reason: reason.to_string(),
        },
        AdminOp::Reactivate => Body::Reactivate {
            reason: reason.to_string(),
        },
        AdminOp::Revoke => Body::Revoke {
            reason: reason.to_string(),
        },
        AdminOp::Enrol => return Err("status_entry is not for an enrol".into()),
    };
    let e = RegEntry {
        op: body.op(),
        subject: subject.to_string(),
        body,
        prev,
        ts,
        by: vec![a0.name.clone(), a1.name.clone()],
    };
    sign_entry(&e, bus_id, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).map_err(|e| e.to_string())
}

/// `{1: [entry, …]}` from `registry_get`, oldest first.
fn registry_entries(body: &Value) -> R<Vec<Vec<u8>>> {
    let Value::Map(m) = body else {
        return Err("registry_get: not a map".into());
    };
    let Some(Value::Array(items)) = bus::field(m, 1) else {
        return Err("registry_get: no entries field".into());
    };
    items
        .iter()
        .map(|v| {
            v.as_bytes()
                .cloned()
                .ok_or_else(|| "registry_get: an entry is not bytes".to_string())
        })
        .collect()
}

fn fetch_entries(bus_call: &mut Caller, as_who: &Id, subject: &str) -> R<Vec<Vec<u8>>> {
    let body = bus_call.ok_call(
        as_who,
        "registry_get",
        Args::RegistryGet {
            subject: subject.to_string(),
        },
    )?;
    registry_entries(&body)
}

fn enrol(args: &[String]) {
    let url = need(args, "--url");
    // Every flag is judged before a file is opened: a typo is a usage error (exit 2), and a
    // usage error that arrived as `SMOKE FAIL at identities` would send the operator looking at
    // the wrong thing.
    let identities = need(args, "--identities");
    let op = match arg(args, "--op") {
        None => AdminOp::Enrol,
        Some(s) => match AdminOp::parse(&s) {
            Some(o) => o,
            None => {
                eprintln!("--op must be enrol, suspend, reactivate or revoke");
                usage()
            }
        },
    };
    let request_path = arg(args, "--request");
    let own = arg(args, "--self");
    let key_file = arg(args, "--keys");
    if key_file.is_some() && own.is_none() {
        eprintln!("--keys is for --self NAME: the file's identity enrols itself");
        usage()
    }
    if key_file.is_some()
        && let Some(o) = &own
        && !keys::NAMES.contains(&o.as_str())
    {
        eprintln!("with --keys, --self must be s1-qa, s1-agent, s1-outsider or audit-reader");
        usage()
    }
    if let Some(o) = &own
        && key_file.is_none()
        && !matches!(
            o.as_str(),
            "recipient-0" | "recipient-1" | "smoke-recipient-0" | "smoke-recipient-1"
        )
    {
        // the sender and the auditor are bootstrapped; the admins are not identities that speak
        eprintln!("--self must be recipient-0 or recipient-1 (or its smoke- full name)");
        usage()
    }
    if own.is_some() && (request_path.is_some() || op != AdminOp::Enrol) {
        eprintln!("--self is an enrol of the file's own recipient: no --request, no --op");
        usage()
    }
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let reason = arg(args, "--reason").unwrap_or_else(|| "operator".to_string());
    let max_age: i64 = match arg(args, "--max-age") {
        None => 86_400,
        Some(s) => s.parse().unwrap_or_else(|_| {
            eprintln!("--max-age must be a number of seconds");
            usage()
        }),
    };
    if op == AdminOp::Enrol && request_path.is_none() && own.is_none() {
        eprintln!("an enrol needs --request (write it with `plasma-core-sidecar enrol request`) or --self");
        usage()
    }
    if op != AdminOp::Enrol && request_path.is_some() {
        eprintln!("--request is for an enrol; a {} names --subject", op.as_str());
        usage()
    }
    if op != AdminOp::Enrol && arg(args, "--subject").is_none() {
        eprintln!("a {} needs --subject", op.as_str());
        usage()
    }
    let confirm = arg(args, "--confirm");
    if op != AdminOp::Revoke && confirm.is_some() {
        eprintln!("--confirm is for a revoke");
        usage()
    }
    if op == AdminOp::Revoke
        && let Some(s) = arg(args, "--subject")
        && let Err(e) = revoke_guard(&s, confirm.as_deref(), &[])
    {
        eprintln!("{e}");
        usage()
    }

    let ids = load(&identities);
    let c = cast(&ids, args);
    if op == AdminOp::Revoke
        && let Some(s) = arg(args, "--subject")
        && let Err(e) = revoke_guard(&s, confirm.as_deref(), &[&c.sender.name, &c.auditor.name])
    {
        fail("a revoke that cannot lock this tool out", e);
    }
    if c.admins.is_none() {
        fail("the admin masters", NO_ADMINS);
    }
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!(
        "plasma-core-smoke enrol ({}) against {url} (bus {})",
        op.as_str(),
        ids.bus_id
    );

    // 1. the request file, before the bus is asked anything: a file that cannot be used is not
    //    a reason to go and read a registry.
    let step = "the request file";
    let from_file = request_path.as_deref().map(|p| {
        let raw = std::fs::read(p).unwrap_or_else(|e| fail(step, format!("{p}: {e}")));
        let req = EnrolRequest::parse(&raw).unwrap_or_else(|e| fail(step, e));
        req.check(&ids.bus_id, now(), max_age).unwrap_or_else(|e| fail(step, e));
        ok(
            step,
            format!(
                "{} wants kid_sig {} / kid_kem {}, ts {}",
                req.subject,
                hex::encode(req.kid_sig),
                hex::encode(req.kid_kem),
                req.ts
            ),
        );
        req
    });
    // --self: the request this binary's own identity would write for itself, judged the same way
    let request = from_file.or_else(|| {
        own.as_deref().map(|o| {
            let from_keys = key_file.as_deref().map(|f| {
                let id = file_identity(f, o, step);
                public_lines(&id)
                    .unwrap_or_else(|e| fail(step, e))
                    .iter()
                    .for_each(|l| println!("  {l}"));
                id
            });
            let id = from_keys.as_ref().or_else(|| member(&c, o)).unwrap_or_else(|| usage());
            let req = request_for(&ids.bus_id, id, now()).unwrap_or_else(|e| fail(step, e));
            req.check(&ids.bus_id, now(), max_age).unwrap_or_else(|e| fail(step, e));
            ok(
                step,
                format!("{} (--self), kid_sig {}", req.subject, hex::encode(req.kid_sig)),
            );
            req
        })
    });
    let subject = match (&request, arg(args, "--subject")) {
        (Some(r), None) => r.subject.clone(),
        (Some(r), Some(s)) if s == r.subject => s,
        (Some(r), Some(s)) => fail(
            step,
            format!("--subject {s} is not the request's subject {}", r.subject),
        ),
        (None, Some(s)) => s,
        (None, None) => {
            eprintln!("a {} needs --subject", op.as_str());
            usage()
        }
    };

    // 2. the admin set the bus actually has, verified from the pin — so an identities file for
    //    another bus is refused here and not as an opaque `threshold` after signing.
    let step = "these admin keys are this bus's admin set";
    let pin =
        plasma_core_proto::hex32(&ids.pin).unwrap_or_else(|| fail(step, "the identities file's pin is not 32 bytes"));
    let admin_chain =
        fetch_entries(&mut bus_call, &c.sender, registry::SUBJECT_ADMINS).unwrap_or_else(|e| fail(step, e));
    let sets = registry::verify_admins_chain(&admin_chain, &pin, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
    let Some(current) = sets.last() else {
        fail(step, "the bus has no admin set at all")
    };
    let mine: Vec<&Id> = [c.a0(), c.a1()]
        .into_iter()
        .filter(|a| current.members.iter().any(|(_, kid, _)| *kid == a.kid))
        .collect();
    if mine.len() < 2 {
        fail(
            step,
            format!(
                "the identities file holds {} of this bus's {} current admins (threshold {}) — wrong file for this bus",
                mine.len(),
                current.members.len(),
                current.t
            ),
        );
    }
    if current.t > 2 {
        fail(
            step,
            format!("this bus needs {} admin signatures and this file holds 2", current.t),
        );
    }
    ok(
        step,
        format!(
            "{} entries, threshold {} of {}, both masters present",
            admin_chain.len(),
            current.t,
            current.members.len()
        ),
    );

    // 3. the subject's verified state, and therefore the plan.
    let step = "the subject's current state";
    let chain = fetch_entries(&mut bus_call, &c.sender, &subject).unwrap_or_else(|e| fail(step, e));
    let state = if chain.is_empty() {
        SubjectState {
            id: subject.clone(),
            status: IdentityStatus::Unknown,
            keys: Vec::new(),
            approval: None,
            last_hash: None,
            last_ts: 0,
        }
    } else {
        registry::verify_subject_chain(&subject, &chain, &sets, &ids.bus_id).unwrap_or_else(|e| fail(step, e))
    };
    ok(step, format!("{} entries, status {:?}", chain.len(), state.status));

    let want = request.as_ref().map(|r| {
        (
            registry::parse_ed25519(&r.sig_key)
                .unwrap_or_else(|e| fail(step, e))
                .to_vec(),
            registry::parse_xwing(&r.kem_key).unwrap_or_else(|e| fail(step, e)),
        )
    });
    let step = "the plan";
    match plan_for(op, &state, want.as_ref().map(|(s, k)| (s.as_slice(), k.as_slice()))) {
        Plan::Apply => ok(step, format!("{} {subject}", op.as_str())),
        Plan::NoOp(why) => {
            ok(step, format!("nothing to do: {why}"));
            println!("\nNO CHANGE");
            return;
        }
        Plan::Refuse(why) => fail(step, why),
    }

    // A dry run stops here: it has read the chain and made the plan, and it signs nothing, so no
    // signed entry of a dry run exists anywhere (a signed revoke in a file could be posted by
    // anyone who finds it). `--out` is the signed entry, so it is refused with `--dry-run`.
    if dry_run {
        if arg(args, "--out").is_some() {
            fail(
                "the plan",
                "--out writes the signed entry and a dry run signs nothing: drop one of them",
            );
        }
        println!("\nDRY RUN: nothing was signed and nothing was posted. Re-run without --dry-run to apply it.");
        return;
    }

    // 4. sign. The irreversible step, and everything above happens first.
    let step = "sign the entry";
    let entry = match (op, &request) {
        (AdminOp::Enrol, Some(r)) => enrol_entry_from_request(&ids.bus_id, c.a0(), c.a1(), r),
        (AdminOp::Enrol, None) => Err("an enrol needs a request".to_string()),
        // A bus whose clock ran ahead of ours would otherwise refuse the entry for ts order;
        // the chain requires non-decreasing ts, not a fresh one.
        (_, _) => status_entry(
            &ids.bus_id,
            (c.a0(), c.a1()),
            &subject,
            op,
            &reason,
            state.last_hash,
            now().max(state.last_ts),
        ),
    }
    .unwrap_or_else(|e| fail(step, e));
    let hash = entry_hash(&entry);
    ok(step, format!("{} bytes, hash {}", entry.len(), hex::encode(hash)));
    if let Some(path) = arg(args, "--out") {
        std::fs::write(&path, &entry).unwrap_or_else(|e| fail("write the entry", format!("{path}: {e}")));
        ok("write the entry", path);
    }
    // 5. post it, as the already-enrolled sender. The entry's own signatures are the authority
    //    (§7 admits an enrolled caller; §9.3 decides whether the entry is allowed).
    let step = "the bus accepts it";
    let body = bus_call
        .ok_call(
            &c.sender,
            op.bus_op(),
            match op {
                AdminOp::Enrol => Args::Enrol { entry: entry.clone() },
                _ => Args::Admin { entry: entry.clone() },
            },
        )
        .unwrap_or_else(|e| fail(step, e));
    let index = match &body {
        Value::Map(m) => bus::field(m, 2).and_then(|v| v.as_integer()).map(i128::from),
        _ => None,
    };
    ok(
        step,
        match index {
            Some(i) => format!("ledger index {i}"),
            None => "accepted".to_string(),
        },
    );

    // 6. read it back. Success reported from the reply to the call that changed it would be the
    //    tool trusting the thing it just wrote.
    let step = "the registry now says so";
    let chain = fetch_entries(&mut bus_call, &c.sender, &subject).unwrap_or_else(|e| fail(step, e));
    let after = registry::verify_subject_chain(&subject, &chain, &sets, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
    if after.last_hash != Some(hash) {
        fail(
            step,
            format!(
                "the subject's head is {} and not the entry just applied",
                after.last_hash.map(hex::encode).unwrap_or_else(|| "none".into())
            ),
        );
    }
    let wanted = op.status_after();
    if after.status != wanted {
        fail(step, format!("status is {:?}, expected {wanted:?}", after.status));
    }
    ok(step, format!("{} entries, status {:?}", chain.len(), after.status));
    if op == AdminOp::Enrol {
        println!(
            "\n{subject} is enrolled.\n  kid_sig {}\n  kid_kem {}\nCompare these with what `plasma-core-sidecar enrol \
             request` printed on the subject's host.",
            after.current_sig().map(|k| hex::encode(k.kid)).unwrap_or_default(),
            after.current_kem().map(|k| hex::encode(k.kid)).unwrap_or_default(),
        );
    }
    println!("\nENROL PASS ({} {subject})", op.as_str());
}

// ---- service: the admin records of one service ---------------------------------------------

/// What a table file says beside its tools; a flag overrides each.
#[derive(Default, Debug, PartialEq)]
struct TableFile {
    subject: Option<String>,
    owner: Option<String>,
    timeout_ms: Option<u64>,
    max_answer: Option<u64>,
    audit_tool: Option<String>,
}

/// A table file in either of its two forms: the bare `tools` map (what the adaptor's
/// `tool_table` variable takes), or the whole record as the adaptor's repository keeps it,
/// `{"subject", "owner", "timeout_ms", "max_answer", "audit_tool", "tools": {…}}`. Either way
/// one file feeds both copies of the table. A member this does not know is an error: a typo in
/// `audit_tool` must not become a table without one. So is a member or a tool named twice: JSON
/// readers keep the last of the two, which is a table nobody wrote down (F-158).
fn parse_table_file(text: &str) -> R<(TableFile, Vec<(String, Tool)>)> {
    let map = match serde_json::from_str::<Strict>(text) {
        Ok(Strict(serde_json::Value::Object(m))) => m,
        Ok(_) => return Err("not a JSON object".into()),
        Err(e) => return Err(format!("not a JSON object: {e}")),
    };
    let Some(tools) = map.get("tools").filter(|t| t.is_object()) else {
        return Ok((TableFile::default(), tools_of(&map)?));
    };
    let mut f = TableFile::default();
    for (k, v) in &map {
        let text = || v.as_str().map(str::to_string).ok_or(format!("{k} is not a string"));
        let num = || v.as_u64().ok_or(format!("{k} is not a number"));
        match k.as_str() {
            "tools" => {}
            "subject" => f.subject = Some(text()?),
            "owner" => f.owner = Some(text()?),
            "timeout_ms" => f.timeout_ms = Some(num()?),
            "max_answer" => f.max_answer = Some(num()?),
            "audit_tool" if v.is_null() => {}
            "audit_tool" => f.audit_tool = Some(text()?),
            _ => return Err(format!("{k} is not a member of a table record")),
        }
    }
    Ok((f, tools_of(tools.as_object().expect("checked"))?))
}

/// A JSON value read with one rule more than `serde_json::Value`: an object that names a member
/// twice, at any depth, is an error rather than the last of the two.
struct Strict(serde_json::Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Strict, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        use serde_json::Value as J;
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Strict;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_bool<E>(self, b: bool) -> Result<Strict, E> {
                Ok(Strict(J::Bool(b)))
            }
            fn visit_i64<E>(self, n: i64) -> Result<Strict, E> {
                Ok(Strict(J::from(n)))
            }
            fn visit_u64<E>(self, n: u64) -> Result<Strict, E> {
                Ok(Strict(J::from(n)))
            }
            fn visit_f64<E>(self, n: f64) -> Result<Strict, E> {
                Ok(Strict(J::from(n)))
            }
            fn visit_str<E>(self, s: &str) -> Result<Strict, E> {
                Ok(Strict(J::String(s.into())))
            }
            fn visit_string<E>(self, s: String) -> Result<Strict, E> {
                Ok(Strict(J::String(s)))
            }
            fn visit_unit<E>(self) -> Result<Strict, E> {
                Ok(Strict(J::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                let mut v = Vec::new();
                while let Some(Strict(x)) = a.next_element()? {
                    v.push(x);
                }
                Ok(Strict(J::Array(v)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                let mut m = serde_json::Map::new();
                while let Some((k, Strict(x))) = a.next_entry::<String, Strict>()? {
                    if m.contains_key(&k) {
                        return Err(A::Error::custom(format!("{k} is named twice")));
                    }
                    m.insert(k, x);
                }
                Ok(Strict(J::Object(m)))
            }
        }
        d.deserialize_any(V)
    }
}

#[cfg(test)]
fn parse_tools(text: &str) -> R<Vec<(String, Tool)>> {
    parse_table_file(text).map(|(_, t)| t)
}

/// The `tools` map, `{"tool": [class, scope_arg or null], …}`.
fn tools_of(map: &serde_json::Map<String, serde_json::Value>) -> R<Vec<(String, Tool)>> {
    let mut tools = Vec::with_capacity(map.len());
    for (name, entry) in map {
        let [class, scope_arg] = entry.as_array().map(Vec::as_slice).unwrap_or(&[]) else {
            return Err(format!("{name} is not [class, scope_arg]"));
        };
        let class = class
            .as_str()
            .and_then(Class::parse)
            .ok_or(format!("{name} has no valid class"))?;
        let scope_arg = match scope_arg {
            serde_json::Value::Null => None,
            serde_json::Value::String(s) => Some(s.clone()),
            _ => return Err(format!("{name}: scope_arg is a string or null")),
        };
        tools.push((name.clone(), Tool { class, scope_arg }));
    }
    tools.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(tools)
}

/// Do two record bodies say the same thing? A table's tools are a map, so their order is not
/// part of what it says.
fn same_record(a: &Body, b: &Body) -> bool {
    match (a, b) {
        (Body::Svc(x), Body::Svc(y)) => {
            let sorted = |t: &SvcTable| {
                let mut v = t.tools.clone();
                v.sort_by(|a, b| a.0.cmp(&b.0));
                v
            };
            x.owner == y.owner
                && x.timeout_ms == y.timeout_ms
                && x.max_answer == y.max_answer
                && x.audit_tool == y.audit_tool
                && sorted(x) == sorted(y)
        }
        _ => a == b,
    }
}

/// One record entry, signed by both admin masters.
fn record_entry(
    bus_id: &str,
    a0: &Id,
    a1: &Id,
    subject: &str,
    body: Body,
    prev: Option<[u8; 32]>,
    ts: i64,
) -> R<Vec<u8>> {
    let e = RegEntry {
        op: body.op(),
        subject: subject.to_string(),
        body,
        prev,
        ts,
        by: vec![a0.name.clone(), a1.name.clone()],
    };
    let bytes = sign_entry(&e, bus_id, &[(&a0.sk, a0.kid), (&a1.sk, a1.kid)]).map_err(|e| e.to_string())?;
    // what the bus will run on it, run here first: a refused entry should cost no request
    registry::parse_entry(&bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// A group a rule names must be a live record: its chain verifies under the admin sets, exactly
/// as the bus verifies it, and its newest entry has members (F-159). A chain that is merely
/// there may be one the bus leaves out of its view, and a rule naming it is then refused, or
/// names a group that has been retired. Returns the member count.
fn live_group(subject: &str, chain: &[Vec<u8>], sets: &[registry::AdminSet], bus_id: &str) -> R<usize> {
    if chain.is_empty() {
        return Err(format!("{subject} has no record"));
    }
    let st = svc::verify_record_chain(subject, chain, sets, bus_id).map_err(|e| format!("{subject}: {e}"))?;
    match &st.current.body {
        Body::Group(g) if !g.retired() => Ok(g.members.len()),
        Body::Group(_) => Err(format!("{subject} is retired")),
        _ => Err(format!("{subject} is not a group")),
    }
}

fn describe(body: &Body) -> String {
    match body {
        Body::Svc(t) => format!(
            "owner {}, {} tools, timeout {} ms, answers to {} B, audit tool {}",
            t.owner,
            t.tools.len(),
            t.timeout_ms,
            t.max_answer,
            t.audit_tool.as_deref().unwrap_or("none")
        ),
        Body::Rule(r) => format!(
            "{} {} on {} for {}",
            r.effect.as_str(),
            r.classes.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(","),
            r.path,
            r.who.join(",")
        ),
        Body::Switch { on } => (if *on { "on" } else { "off" }).to_string(),
        Body::Group(g) => format!("members {} ({})", g.members.join(","), g.mode.as_str()),
        Body::Space(r) => format!(
            "{} {}, parties {}, sealed {}, retention {}, notice {}",
            r.class,
            r.name,
            r.parties
                .iter()
                .map(|(w, rs)| format!("{w}:{}", rs.join("+")))
                .collect::<Vec<_>>()
                .join(" "),
            r.sealed,
            r.retention,
            r.notice
        ),
        Body::InboxAcl(a) => format!("senders {}", a.senders.join(",")),
        _ => "not a service record".to_string(),
    }
}

/// Bring one record to `want`: read its chain, verify it, and write an entry only if the newest
/// one says something else. Returns whether anything was (or, on a dry run, would be) written.
fn converge(
    bus_call: &mut Caller,
    c: &Cast,
    ids: &Identities,
    sets: &[registry::AdminSet],
    subject: &str,
    want: Body,
    dry_run: bool,
) -> bool {
    let step = format!("record {subject}");
    let step = step.as_str();
    // a rule or a group record is an auditor's read (F-009); a table and the switch are anyone's
    let reader = match svc::Kind::of(subject) {
        Some(svc::Kind::Rule(_) | svc::Kind::Group(_) | svc::Kind::Space(_)) => &c.auditor,
        _ => &c.sender,
    };
    let chain = fetch_entries(bus_call, reader, subject).unwrap_or_else(|e| fail(step, e));
    let (prev, last_ts) = if chain.is_empty() {
        (None, 0)
    } else {
        let st = svc::verify_record_chain(subject, &chain, sets, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
        if same_record(&st.current.body, &want) {
            ok(
                step,
                format!("already so ({} entries): {}", chain.len(), describe(&want)),
            );
            return false;
        }
        (Some(st.last_hash), st.last_ts)
    };
    let said = describe(&want);
    // A bus whose clock ran ahead of ours would refuse the entry for ts order; the chain asks
    // for a non-decreasing ts, not a fresh one.
    let entry = record_entry(
        &ids.bus_id,
        c.a0(),
        c.a1(),
        subject,
        want.clone(),
        prev,
        now().max(last_ts),
    )
    .unwrap_or_else(|e| fail(step, e));
    let hash = entry_hash(&entry);
    if dry_run {
        println!(
            "  plan {step}: {} -> {said} ({} bytes, hash {})",
            if prev.is_some() { "change" } else { "create" },
            entry.len(),
            hex::encode(hash)
        );
        return true;
    }
    let body = bus_call
        .ok_call(&c.sender, "admin", Args::Admin { entry })
        .unwrap_or_else(|e| fail(step, e));
    let index = match &body {
        Value::Map(m) => bus::field(m, 2).and_then(|v| v.as_integer()).map(i128::from),
        _ => None,
    };
    // read it back: the reply to the call that changed it is not evidence
    let chain = fetch_entries(bus_call, reader, subject).unwrap_or_else(|e| fail(step, e));
    let after = svc::verify_record_chain(subject, &chain, sets, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
    if after.last_hash != hash || !same_record(&after.current.body, &want) {
        fail(step, "the record's head is not the entry just applied");
    }
    ok(
        step,
        format!(
            "written{}: {said}",
            index.map(|i| format!(" at ledger index {i}")).unwrap_or_default()
        ),
    );
    true
}

/// The admin set the bus actually has, verified from the file's pin, and proof that the file's
/// two admin keys meet its threshold. Fails the run otherwise: a record signed by keys the bus
/// does not hold costs a refused request and proves nothing.
/// The bus's admin sets, verified from the pin. It needs no admin key: a chain is checked with
/// public keys, so a run that only reads can hold a subject's chain to them.
fn verified_sets(bus_call: &mut Caller, c: &Cast, ids: &Identities, step: &str) -> Vec<registry::AdminSet> {
    let pin =
        plasma_core_proto::hex32(&ids.pin).unwrap_or_else(|| fail(step, "the identities file's pin is not 32 bytes"));
    let admin_chain = fetch_entries(bus_call, &c.sender, registry::SUBJECT_ADMINS).unwrap_or_else(|e| fail(step, e));
    let sets = registry::verify_admins_chain(&admin_chain, &pin, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
    if sets.is_empty() {
        fail(step, "the bus has no admin set at all");
    }
    sets
}

/// The same, for a verb that is about to sign: the admin masters this run holds must be two of
/// the bus's current admins.
fn admin_sets(bus_call: &mut Caller, c: &Cast, ids: &Identities) -> Vec<registry::AdminSet> {
    let step = "these admin keys are this bus's admin set";
    let sets = verified_sets(bus_call, c, ids, step);
    let Some(current) = sets.last() else {
        fail(step, "the bus has no admin set at all")
    };
    let held = [c.a0(), c.a1()]
        .into_iter()
        .filter(|a| current.members.iter().any(|(_, kid, _)| *kid == a.kid))
        .count();
    if held < 2 || current.t > 2 {
        fail(
            step,
            format!(
                "this run holds {held} of this bus's {} current admins (threshold {})",
                current.members.len(),
                current.t
            ),
        );
    }
    ok(step, format!("threshold {} of {}", current.t, current.members.len()));
    sets
}

/// Every name is an Active identity on this bus, or a group with a record. A record naming
/// nobody can never serve a call, so it is refused before it is written.
fn need_enrolled<'a>(
    bus_call: &mut Caller,
    c: &Cast,
    ids: &Identities,
    sets: &[registry::AdminSet],
    names: impl Iterator<Item = &'a str>,
    step: &str,
) {
    for subject in names {
        if subject.starts_with(svc::GROUP_SUBJECT_PREFIX) {
            // F-159: a live group record, verified as the bus verifies it (no record, a retired
            // head and a non-group head are all refused)
            let chain = fetch_entries(bus_call, &c.auditor, subject).unwrap_or_else(|e| fail(step, e));
            live_group(subject, &chain, sets, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
            continue;
        }
        let chain = fetch_entries(bus_call, &c.sender, subject).unwrap_or_else(|e| fail(step, e));
        let st = registry::verify_subject_chain(subject, &chain, sets, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
        if chain.is_empty() || st.status != IdentityStatus::Active {
            fail(step, format!("{subject} is not an active identity on this bus"));
        }
    }
}

fn number(args: &[String], name: &str, default: u64) -> u64 {
    match arg(args, name) {
        None => default,
        Some(s) => s.parse().unwrap_or_else(|_| {
            eprintln!("{name} must be a number");
            usage()
        }),
    }
}

fn service(args: &[String]) {
    let url = need(args, "--url");
    let identities = need(args, "--identities");
    let table_path = need(args, "--table");
    let owner_flag = arg(args, "--owner");
    let service = arg(args, "--service").unwrap_or_else(|| "memory".to_string());
    let ids = load(&identities);
    // with no --who the service is the caller's own: the name it has on this bus
    let who: Vec<String> = arg(args, "--who")
        .unwrap_or_else(|| ids.sender_name.clone())
        .split(',')
        .map(str::to_string)
        .collect();
    let classes: Vec<Class> = arg(args, "--classes")
        .unwrap_or_else(|| "read".to_string())
        .split(',')
        .map(|s| {
            Class::parse(s).unwrap_or_else(|| {
                eprintln!("--classes takes read, write, destroy, admin");
                usage()
            })
        })
        .collect();
    let rule_id = arg(args, "--rule-id").unwrap_or_else(|| format!("smoke-{service}"));
    let rule_path = arg(args, "--rule-path").unwrap_or_else(|| format!("/s/svc/{service}/**"));
    let dry_run = args.iter().any(|a| a == "--dry-run");
    if !svc::valid_service(&service) {
        eprintln!("--service is not a service name");
        usage()
    }

    // 1. the three records, built and judged before the bus is asked anything
    let step = "the records";
    let text = std::fs::read_to_string(&table_path).unwrap_or_else(|e| fail(step, format!("{table_path}: {e}")));
    let (file, tools) = parse_table_file(&text).unwrap_or_else(|e| fail(step, format!("{table_path}: {e}")));
    if file
        .subject
        .as_ref()
        .is_some_and(|s| *s != format!("{}{service}", svc::SVC_SUBJECT_PREFIX))
    {
        fail(
            step,
            format!("{table_path} is the table of {:?}, not of {service}", file.subject),
        );
    }
    let Some(owner) = owner_flag.or(file.owner) else {
        eprintln!("the table file names no owner: give --owner");
        usage()
    };
    let timeout_ms = number(args, "--timeout-ms", file.timeout_ms.unwrap_or(svc::MAX_TIMEOUT_MS));
    let max_answer = number(args, "--max-answer", file.max_answer.unwrap_or(svc::MAX_ANSWER));
    let audit_tool = arg(args, "--audit-tool").or(file.audit_tool);
    if tools.is_empty() {
        fail(
            step,
            "a table with no tools switches the service off; this command only brings one up",
        );
    }
    let table = SvcTable {
        owner: owner.clone(),
        tools,
        timeout_ms,
        max_answer,
        audit_tool,
    };
    if let Some(f) = table.invalid_field() {
        fail(step, format!("the table's {f} is not valid (contract §4)"));
    }
    // `--switch off` writes the switch off (QA S4: a call with the switch off is refused);
    // the default, and `--switch on`, bring the service up as before
    let switch_on = match arg(args, "--switch").as_deref() {
        None | Some("on") => true,
        Some("off") => false,
        Some(_) => {
            eprintln!("--switch is on or off");
            usage()
        }
    };
    let rule = RuleBody {
        effect: Effect::Allow,
        who,
        path: rule_path,
        classes,
    };
    let wanted = [
        (format!("{}{service}", svc::SVC_SUBJECT_PREFIX), Body::Svc(table)),
        (format!("{}{rule_id}", svc::RULE_SUBJECT_PREFIX), Body::Rule(rule)),
        (svc::SWITCH_SUBJECT.to_string(), Body::Switch { on: switch_on }),
    ];

    let c = cast(&ids, args);
    for (subject, body) in &wanted {
        // signed with a throwaway time and no prev: only the field rules are in question here
        record_entry(&ids.bus_id, c.a0(), c.a1(), subject, body.clone(), None, 1)
            .unwrap_or_else(|e| fail(step, format!("{subject}: {e}")));
    }
    ok(step, format!("{} records pass the entry rules", wanted.len()));
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!(
        "plasma-core-smoke service ({service}) against {url} (bus {})",
        ids.bus_id
    );

    // 2. the admin set the bus actually has, verified from the pin
    let sets = admin_sets(&mut bus_call, &c, &ids);

    // 3. the owner and the named callers are enrolled: a table whose owner is nobody, or a
    //    rule for a name with no key, is a record that can never serve a call
    let step = "the owner and the callers are enrolled";
    let Body::Rule(r) = &wanted[1].1 else { unreachable!() };
    need_enrolled(
        &mut bus_call,
        &c,
        &ids,
        &sets,
        std::iter::once(owner.as_str()).chain(r.who.iter().map(String::as_str)),
        step,
    );
    ok(step, format!("{owner}; {}", r.who.join(", ")));

    // 4. table, rule, switch — the switch last, so the call path opens on a complete set
    let mut changed = 0;
    for (subject, body) in wanted {
        if converge(&mut bus_call, &c, &ids, &sets, &subject, body, dry_run) {
            changed += 1;
        }
    }
    match (dry_run, changed) {
        (_, 0) => println!("\nSERVICE PASS ({service}): nothing to change"),
        (true, n) => println!("\nDRY RUN: {n} records would be written; nothing was posted."),
        (false, n) => println!("\nSERVICE PASS ({service}): {n} records written"),
    }
}

// ---- space and group: the admin-threshold records a space stands on -----------------------

/// A space record file (docs/spaces-spec.md §2): the creation record's fields, by name. `sealed`
/// has no default, so a file states it. `auditor` may be left out, and then it is this bus's
/// pinned ledger kid with the class's witness setting, the only auditor the bus accepts.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpaceFile {
    class: String,
    name: String,
    parties: Vec<(String, Vec<String>)>,
    #[serde(default)]
    auditor: Option<AuditorFile>,
    sealed: bool,
    retention: String,
    notice: String,
    #[serde(default)]
    indexer: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    time: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditorFile {
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    witness: Option<String>,
}

/// The kid of the bus's ledger key, as the bus derives it from the same public key.
fn ledger_kid_of(ids: &Identities) -> R<String> {
    let pk: [u8; 32] = hex::decode(&ids.ledger_pub)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("ledger_pub must be 32 bytes as hex")?;
    Ok(hex::encode(kid_of(&cose_key_ed25519(&pk))))
}

/// The record a space file says, judged by the rules the record can be judged by alone.
fn space_record_of(text: &str, ledger_kid: &str) -> R<SpaceRecord> {
    let f: SpaceFile = serde_json::from_str(text).map_err(|e| format!("not a space record file: {e}"))?;
    let (kid, witness) = match f.auditor {
        Some(a) => (a.kid, a.witness),
        None => (None, None),
    };
    let witness = match (witness, f.class.as_str()) {
        (Some(w), _) => w,
        // §7.6: a topic is not witnessed
        (None, "topic") => "none".to_string(),
        (None, c) => return Err(format!("auditor.witness: give it for class {c}")),
    };
    let r = SpaceRecord {
        class: f.class,
        name: f.name,
        parties: f.parties,
        auditor_kid: kid.unwrap_or_else(|| ledger_kid.to_string()),
        auditor_witness: witness,
        sealed: f.sealed,
        retention: f.retention,
        indexer: f.indexer,
        notice: f.notice,
        nonce: f.nonce,
        time: f.time,
    };
    if let Some(field) = r.invalid_field(&r.name) {
        return Err(format!("the record's {field} is not valid (spaces spec §2)"));
    }
    Ok(r)
}

/// `space` and `group` records are admin-signed: no S1 identity signs one, so neither flag means
/// anything here and a run that passed one was meant for `call`.
fn no_keys(args: &[String]) {
    if arg(args, "--keys").is_some() || arg(args, "--as").is_some() {
        eprintln!(
            "space, group, freeze and inbox records are admin-signed: no --keys, no --as (Space B's create is a `call`)"
        );
        usage()
    }
}

fn space_step(args: &[String]) {
    no_keys(args);
    let url = need(args, "--url");
    let identities = need(args, "--identities");
    let record_path = need(args, "--record");
    let dry_run = args.iter().any(|a| a == "--dry-run");

    let step = "the record";
    let ids = load(&identities);
    let c = cast(&ids, args);
    let ledger_kid = ledger_kid_of(&ids).unwrap_or_else(|e| fail(step, e));
    let text = std::fs::read_to_string(&record_path).unwrap_or_else(|e| fail(step, format!("{record_path}: {e}")));
    let record = space_record_of(&text, &ledger_kid).unwrap_or_else(|e| fail(step, format!("{record_path}: {e}")));
    let subject = format!("{}{}", space_record::SPACE_SUBJECT_PREFIX, record.name);
    let names: Vec<String> = record.parties.iter().map(|(w, _)| w.clone()).collect();
    let want = Body::Space(record);
    record_entry(&ids.bus_id, c.a0(), c.a1(), &subject, want.clone(), None, 1)
        .unwrap_or_else(|e| fail(step, format!("{subject}: {e}")));
    ok(step, format!("{subject} passes the entry rules: {}", describe(&want)));
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!("plasma-core-smoke space ({subject}) against {url} (bus {})", ids.bus_id);

    let sets = admin_sets(&mut bus_call, &c, &ids);
    let step = "the parties are enrolled";
    need_enrolled(&mut bus_call, &c, &ids, &sets, names.iter().map(String::as_str), step);
    ok(step, names.join(", "));

    match (
        dry_run,
        converge(&mut bus_call, &c, &ids, &sets, &subject, want, dry_run),
    ) {
        (_, false) => println!("\nSPACE PASS ({subject}): nothing to change"),
        (true, true) => println!("\nDRY RUN: 1 record would be written; nothing was posted."),
        (false, true) => println!("\nSPACE PASS ({subject}): 1 record written"),
    }
}

/// The group record a `--name`/`--members`/`--mode` line says.
fn group_record_of(name: &str, members: &str, mode: &str) -> R<(String, Body)> {
    if !svc::valid_group(name) {
        return Err(format!("{name:?} is not a group name"));
    }
    let mode = GroupMode::parse(mode).ok_or("--mode takes broadcast or queue")?;
    let members: Vec<String> = members
        .split(',')
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .collect();
    if members.is_empty() {
        // an empty group is a retired one: this command only brings one up
        return Err("--members names no one; a group with no members is retired".into());
    }
    if let Some((_, m)) = members.iter().enumerate().find(|(i, m)| members[..*i].contains(m)) {
        // refused, not folded: a name given twice is more likely a typo for another name
        return Err(format!("--members names {m} twice"));
    }
    Ok((
        format!("{}{name}", svc::GROUP_SUBJECT_PREFIX),
        Body::Group(GroupBody { members, mode }),
    ))
}

fn group_step(args: &[String]) {
    no_keys(args);
    let url = need(args, "--url");
    let identities = need(args, "--identities");
    let name = need(args, "--name");
    let members = need(args, "--members");
    let mode = arg(args, "--mode").unwrap_or_else(|| "broadcast".to_string());
    let dry_run = args.iter().any(|a| a == "--dry-run");

    let step = "the record";
    let (subject, want) = group_record_of(&name, &members, &mode).unwrap_or_else(|e| fail(step, e));
    let ids = load(&identities);
    let c = cast(&ids, args);
    record_entry(&ids.bus_id, c.a0(), c.a1(), &subject, want.clone(), None, 1)
        .unwrap_or_else(|e| fail(step, format!("{subject}: {e}")));
    ok(step, format!("{subject} passes the entry rules: {}", describe(&want)));
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!("plasma-core-smoke group ({subject}) against {url} (bus {})", ids.bus_id);

    let sets = admin_sets(&mut bus_call, &c, &ids);
    let step = "the members are enrolled";
    let Body::Group(g) = &want else { unreachable!() };
    // a group's members are identities; a group never holds a group
    if let Some(m) = g.members.iter().find(|m| m.contains(':')) {
        fail(step, format!("{m} is not an identity"));
    }
    need_enrolled(
        &mut bus_call,
        &c,
        &ids,
        &sets,
        g.members.iter().map(String::as_str),
        step,
    );
    ok(step, g.members.join(", "));

    match (
        dry_run,
        converge(&mut bus_call, &c, &ids, &sets, &subject, want, dry_run),
    ) {
        (_, false) => println!("\nGROUP PASS ({subject}): nothing to change"),
        (true, true) => println!("\nDRY RUN: 1 record would be written; nothing was posted."),
        (false, true) => println!("\nGROUP PASS ({subject}): 1 record written"),
    }
}

/// `freeze --switch on|off`: the bus freeze record (A-135 section 3). `on` freezes, `off`
/// thaws; the bus moves its switch with the write.
fn freeze_record_of(switch: &str) -> R<(String, Body)> {
    let on = match switch {
        "on" => true,
        "off" => false,
        _ => return Err("--switch takes on or off".into()),
    };
    Ok((svc::FREEZE_SUBJECT.to_string(), Body::Switch { on }))
}

/// `inbox --name INBOX --senders ..`: the inbox's valid senders (A-107 section 10.2), each an
/// identity or `group:<name>`.
fn inbox_record_of(name: &str, senders: &str) -> R<(String, Body)> {
    let senders: Vec<String> = senders
        .split(',')
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .collect();
    if senders.is_empty() {
        // an empty list closes the inbox to everyone but the pinned senders: never by a typo
        return Err("--senders names no one; an empty list is not written by this command".into());
    }
    if let Some((_, m)) = senders.iter().enumerate().find(|(i, m)| senders[..*i].contains(m)) {
        return Err(format!("--senders names {m} twice"));
    }
    Ok((
        format!("{}{name}", svc::INBOX_SUBJECT_PREFIX),
        Body::InboxAcl(svc::InboxAclBody { senders }),
    ))
}

/// `freeze` and `inbox`: one admin-threshold record each, brought to what the flags say.
/// Like `group`: the chain is read first, only a difference is written, `--dry-run` posts
/// nothing. The bus checks what the record names (an enrolled inbox, enrolled senders, live
/// groups) and refuses the write otherwise.
fn one_record_step(args: &[String], which: &str) {
    no_keys(args);
    let url = need(args, "--url");
    let identities = need(args, "--identities");
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let step = "the record";
    let (subject, want) = match which {
        "freeze" => freeze_record_of(&need(args, "--switch")),
        _ => inbox_record_of(&need(args, "--name"), &need(args, "--senders")),
    }
    .unwrap_or_else(|e| fail(step, e));
    let ids = load(&identities);
    let c = cast(&ids, args);
    record_entry(&ids.bus_id, c.a0(), c.a1(), &subject, want.clone(), None, 1)
        .unwrap_or_else(|e| fail(step, format!("{subject}: {e}")));
    ok(step, format!("{subject} passes the entry rules: {}", describe(&want)));
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!(
        "plasma-core-smoke {which} ({subject}) against {url} (bus {})",
        ids.bus_id
    );
    let sets = admin_sets(&mut bus_call, &c, &ids);
    let tag = which.to_uppercase();
    match (
        dry_run,
        converge(&mut bus_call, &c, &ids, &sets, &subject, want, dry_run),
    ) {
        (_, false) => println!("\n{tag} PASS ({subject}): nothing to change"),
        (true, true) => println!("\nDRY RUN: 1 record would be written; nothing was posted."),
        (false, true) => println!("\n{tag} PASS ({subject}): 1 record written"),
    }
}

// ---- call: one signed service call ---------------------------------------------------------

/// `--expect CODE`: the call must not have been answered 200, and its code must be exactly
/// `want`. Any other outcome, a pass above all, is the failure: a refusal that proves nothing is
/// one with the wrong code.
fn expected_refusal(want: &str, served: bool, status: Option<i128>, code: &str) -> Result<(), String> {
    if served && status == Some(200) {
        return Err(format!("expected a refusal {want}, and the call was served 200"));
    }
    if served && status.is_none() {
        // a service reply always carries its status; one without proves nothing either way
        return Err(format!("expected a refusal {want}, and the served reply has no status"));
    }
    if code != want {
        let c = if code.is_empty() { "none" } else { code };
        return Err(format!("expected a refusal {want}, and it was refused {c}"));
    }
    Ok(())
}

/// A code `--expect` may name. Not empty and not `ok`; and not a warm-up code, which the retry
/// waits out, so a refusal that is only a cold store can never be the evidence.
fn expect_usable(code: &str) -> bool {
    !matches!(code, "" | "ok" | "store_warming" | "store_unavailable")
}

/// What a `call` reply says, from either map: `(status, code, ledger index, rule)`.
fn call_facts(served: bool, body: &Value) -> (Option<i128>, String, Option<i128>, Option<String>) {
    let Value::Map(m) = body else {
        return (None, String::new(), None, None);
    };
    let int_at = |k| bus::field(m, k).and_then(|v| v.as_integer()).map(i128::from);
    let text_at = |k| bus::field(m, k).and_then(|v| v.as_text().map(str::to_string));
    if served {
        (int_at(1), text_at(6).unwrap_or_default(), int_at(4), text_at(5))
    } else {
        (int_at(4), text_at(1).unwrap_or_default(), int_at(5), text_at(6))
    }
}

/// `--as`, judged before the file is opened, like every other flag: a typo is a usage error.
/// Default the sender.
fn as_arg(args: &[String]) -> String {
    let who = arg(args, "--as").unwrap_or_else(|| "sender".to_string());
    if !AS_ROLES.contains(&who.as_str()) && !AS_ROLES.iter().any(|r| who == format!("smoke-{r}")) {
        eprintln!("--as must be sender, recipient-0, recipient-1 or auditor");
        usage()
    }
    who
}

/// `--expect`, judged before the file is opened.
fn expect_arg(args: &[String]) -> Option<String> {
    let expect = arg(args, "--expect");
    if expect.as_deref().is_some_and(|e| !expect_usable(e)) {
        eprintln!(
            "--expect names the refusal code the call must get: not empty, not ok (a served call \
             needs no --expect), and not a warm-up code (store_warming, store_unavailable)"
        );
        usage()
    }
    expect
}

/// One request that honours the warm-up wait, as `ok_call` does, but keeps the refusal's body:
/// it is the report. A refusal `--expect` names is never waited out.
fn warm_call(
    bus_call: &mut Caller,
    caller: &Id,
    op: &str,
    args: &Args,
    expect: Option<&str>,
    step: &str,
) -> (bool, Value) {
    let (served, reply, _) = warm_call_n(bus_call, caller, op, args, expect, step);
    (served, reply)
}

/// `warm_call`, also counting the requests it sent: a check that uses a call as a trigger
/// counts what it caused against this (gc e6538db3).
fn warm_call_n(
    bus_call: &mut Caller,
    caller: &Id,
    op: &str,
    args: &Args,
    expect: Option<&str>,
    step: &str,
) -> (bool, Value, u32) {
    let deadline = now() + 180;
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        let (served, reply) = bus_call
            .call(caller, op, args.clone())
            .unwrap_or_else(|e| fail(step, e));
        let code = code_of(&reply);
        let warming = matches!(code.as_str(), "store_warming" | "store_unavailable");
        if served || !warming || expect == Some(code.as_str()) || now() >= deadline {
            return (served, reply, attempts);
        }
        let wait = retry_after(&reply).clamp(1, 15);
        println!("  wait {wait}s: {op} answered {code}");
        std::thread::sleep(std::time::Duration::from_secs(wait));
    }
}

fn call_step(args: &[String]) {
    let url = need(args, "--url");
    let identities = need(args, "--identities");
    let path = need(args, "--path");
    let body = arg(args, "--body").unwrap_or_else(|| "{}".to_string());
    if serde_json::from_str::<serde_json::Value>(&body).is_err() {
        eprintln!("--body must be JSON");
        usage()
    }
    let keyed = as_keys_arg(args).unwrap_or_else(|e| {
        eprintln!("{e}");
        usage()
    });
    let who = if keyed.is_some() { String::new() } else { as_arg(args) };
    let expect = expect_arg(args);
    let ids = load(&identities);
    let c = cast(&ids, args);
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    let file_id = keyed.map(|(f, n)| bound_identity(&mut bus_call, &c, &ids, &f, &n));
    let caller = file_id.as_ref().or_else(|| member(&c, &who)).unwrap_or_else(|| usage());
    println!(
        "plasma-core-smoke call {path} as {} against {url} (bus {})",
        caller.name, ids.bus_id
    );

    let step = "the call";
    let call = Args::Call {
        path: path.clone(),
        body: body.into_bytes(),
        bct: CALL_BCT.to_string(),
        is_async: None,
        squire: None,
    };
    let (served, reply) = warm_call(&mut bus_call, caller, "call", &call, expect.as_deref(), step);
    let (status, code, index, rule) = call_facts(served, &reply);
    let show = |v: Option<i128>| v.map(|i| i.to_string()).unwrap_or_else(|| "none".into());
    println!(
        "  status {}  code {}  rule {}  ledger index {}",
        show(status),
        if code.is_empty() { "none" } else { &code },
        rule.as_deref().unwrap_or("none"),
        show(index)
    );
    if let Some(want) = &expect {
        match expected_refusal(want, served, status, &code) {
            Ok(()) => {
                println!("\nCALL PASS ({path}: refused {code}, as expected)");
                return;
            }
            Err(e) => fail(step, e),
        }
    }
    if !served {
        fail(step, error_of(&reply));
    }
    let answer = match &reply {
        Value::Map(m) => bus::field(m, 2).and_then(|v| v.as_bytes().cloned()).unwrap_or_default(),
        _ => Vec::new(),
    };
    let shown: String = String::from_utf8_lossy(&answer).chars().take(400).collect();
    println!("  answer ({} bytes): {shown}", answer.len());
    if status != Some(200) {
        fail(step, format!("the service answered status {}", show(status)));
    }
    println!("\nCALL PASS ({path})");
}

// ---- deliver (A-119 S3 C4) ------------------------------------------------------------------

/// Nearest-rank percentile of sorted milliseconds.
fn pct(sorted: &[u128], p: u32) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (sorted.len() * p as usize).div_ceil(100).max(1);
    sorted[rank - 1]
}

/// Picks up `want` for `who`, waiting up to `wait_ms` per poll until `deadline`. Returns the
/// delivery number, how many polls it took, and whether the first poll returned it.
fn await_one(
    c: &mut Caller,
    who: &Id,
    want: [u8; 32],
    wait_ms: u64,
    deadline: std::time::Instant,
) -> R<Option<(u64, u32)>> {
    let mut polls = 0;
    while std::time::Instant::now() < deadline {
        polls += 1;
        let got = c.ok_call(
            who,
            "pickup",
            Args::Pickup {
                channel: Channel::Inbox,
                max: 8,
                wait_ms,
            },
        )?;
        if let Some((_, d)) = pickup_items(&got)?.into_iter().find(|(i, _)| *i == want) {
            return Ok(Some((d, polls)));
        }
    }
    Ok(None)
}

fn ack(c: &mut Caller, who: &Id, msg_id: [u8; 32], delivery: u64) -> R<()> {
    c.ok_call(
        who,
        "ack",
        Args::Ack {
            channel: Channel::Inbox,
            msg_id,
            delivery,
        },
    )
    .map(|_| ())
}

/// C4: `--count` messages from the sender to recipient-0. For each one the recipient's pickup is
/// already waiting (`--wait-ms`) when the send goes out, so the time measured is send-to-wake,
/// not a store read. Prints counts and milliseconds only, never a body or an identity.
fn deliver(args: &[String]) {
    let url = need(args, "--url");
    let ids = load(&need(args, "--identities"));
    let count = number(args, "--count", 10);
    let wait_ms = number(args, "--wait-ms", 20_000);
    let c = cast(&ids, args);
    let r = &c.recipients[0];
    let step = "deliver";
    let (mut lat, mut lost, mut woke, mut redelivered) = (Vec::new(), 0u64, 0u64, 0u64);
    for n in 0..count {
        let body = format!("soak c4 {n}").into_bytes();
        let message = ctl_message(&ids.bus_id, &c.sender, &r.name, &body).unwrap_or_else(|e| fail(step, e));
        let id = {
            let m = &message;
            plasma_core_proto::msg_id(&m.envelope)
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms + 10_000);
        let (sent_at, got) = std::thread::scope(|sc| {
            let waiter = sc.spawn(|| {
                let mut rc = Caller::new(&url, &ids.bus_id);
                let got = await_one(&mut rc, r, id, wait_ms, deadline);
                (std::time::Instant::now(), got)
            });
            std::thread::sleep(std::time::Duration::from_millis(500));
            let mut sc_call = Caller::new(&url, &ids.bus_id);
            let sent_at = std::time::Instant::now();
            if let Err(e) = sc_call.ok_call(&c.sender, "send", Args::Send { message }) {
                fail(step, e);
            }
            let (back_at, got) = waiter.join().unwrap_or_else(|_| fail(step, "waiter panicked"));
            (sent_at, got.map(|g| g.map(|x| (x, back_at))))
        });
        match got.unwrap_or_else(|e| fail(step, e)) {
            None => lost += 1,
            Some(((delivery, polls), back_at)) => {
                if delivery != 1 {
                    redelivered += 1;
                }
                if polls == 1 {
                    woke += 1;
                }
                lat.push(back_at.saturating_duration_since(sent_at).as_millis());
                let mut rc = Caller::new(&url, &ids.bus_id);
                ack(&mut rc, r, id, delivery).unwrap_or_else(|e| fail(step, e));
            }
        }
    }
    lat.sort_unstable();
    println!(
        "DELIVER n={count} delivered={} lost={lost} woke_first_poll={woke} redelivered={redelivered} p50_ms={} p95_ms={} max_ms={}",
        lat.len(),
        pct(&lat, 50),
        pct(&lat, 95),
        lat.last().copied().unwrap_or(0)
    );
    if lost > 0 || redelivered > 0 {
        std::process::exit(1);
    }
}

// ---- step (A-119 S3 C5) ---------------------------------------------------------------------

/// C5: a race for a taken step. The sender opens a transaction, recipient-0 replies at step 2,
/// then the sender tries step 2 itself: the bus must refuse it with `step_taken` (another sender
/// holds the step; not a re-sign, not a fork). Step 3 must still be accepted, and every message
/// is picked up and acked, so nothing is left wedged. Prints classes only.
fn step_race(args: &[String]) {
    let url = need(args, "--url");
    let ids = load(&need(args, "--identities"));
    let c = cast(&ids, args);
    let r = &c.recipients[0];
    let mut b = Caller::new(&url, &ids.bus_id);
    let mut txn = [0u8; 16];
    getrandom::fill(&mut txn).unwrap_or_else(|e| fail("step", e.to_string()));
    let soon = || std::time::Instant::now() + std::time::Duration::from_secs(30);
    let send = |b: &mut Caller, from: &Id, to: &str, body: &str, at: At| -> (R<(bool, Value)>, [u8; 32]) {
        let m = message_in(&ids.bus_id, from, to, body.as_bytes(), &at).unwrap_or_else(|e| fail("step", e));
        let id = plasma_core_proto::msg_id(&m.envelope);
        (b.call(from, "send", Args::Send { message: m }), id)
    };
    let must = |what: &str, res: R<(bool, Value)>| match res {
        Ok((true, _)) => {}
        Ok((false, body)) => fail(what, error_of(&body)),
        Err(e) => fail(what, e),
    };
    let take = |b: &mut Caller, who: &Id, id: [u8; 32], what: &str| match await_one(b, who, id, 0, soon())
        .unwrap_or_else(|e| fail(what, e))
    {
        Some((d, _)) => ack(b, who, id, d).unwrap_or_else(|e| fail(what, e)),
        None => fail(what, "not delivered"),
    };

    let (res, id1) = send(&mut b, &c.sender, &r.name, "soak c5 open", At::open(txn, Kind::Request));
    must("step 1 opens", res);
    take(&mut b, r, id1, "step 1 delivered");
    let at2 = At {
        txn,
        step: 2,
        seq: 1,
        kind: Kind::Reply,
        psh: Some(id1),
        reply_to: Some(id1),
    };
    let (res, id2) = send(&mut b, r, &c.sender.name, "soak c5 reply", at2);
    must("step 2 reply", res);
    let race = At {
        txn,
        step: 2,
        seq: 2,
        kind: Kind::Fyi,
        psh: Some(id1),
        reply_to: None,
    };
    let (res, _) = send(&mut b, &c.sender, &r.name, "soak c5 race", race);
    let class = match res {
        Ok((true, _)) => fail("step 2 race", "accepted: two messages hold step 2"),
        Ok((false, body)) => (code_of(&body), error_of(&body).contains("re-signed")),
        Err(e) => fail("step 2 race", e),
    };
    if class.0 != "step_taken" || class.1 {
        fail(
            "step 2 race",
            format!(
                "refused as {} resign={}, want step_taken resign=false",
                class.0, class.1
            ),
        );
    }
    take(&mut b, &c.sender, id2, "step 2 delivered");
    let at3 = At {
        txn,
        step: 3,
        seq: 2,
        kind: Kind::Fyi,
        psh: Some(id2),
        reply_to: None,
    };
    let (res, id3) = send(&mut b, &c.sender, &r.name, "soak c5 close", at3);
    must("step 3 after the race (not wedged)", res);
    take(&mut b, r, id3, "step 3 delivered");
    println!("STEP race=step_taken resign=false step3=accepted wedged=0");
}

// ---- options: what a caller may do on a path ---------------------------------------------------

/// `--once` promises one request in all: `--keys` checks the key file against the bus first,
/// which is requests of its own, so the two cannot go together.
fn once_usable(once: bool, keyed: bool) -> Result<(), String> {
    if once && keyed {
        return Err(
            "--once sends exactly one request, and --keys sends its own identity check \
             first: use --as with --once"
                .into(),
        );
    }
    Ok(())
}

/// `options --expect CODE`: an `options` that was answered at all is the failure, whatever it
/// said. Unlike a call it has no status to read, so there is no served refusal to allow for.
fn expected_options_refusal(want: &str, served: bool, code: &str) -> Result<(), String> {
    if served {
        return Err(format!("expected a refusal {want}, and options was answered"));
    }
    if code != want {
        let c = if code.is_empty() { "none" } else { code };
        return Err(format!("expected a refusal {want}, and it was refused {c}"));
    }
    Ok(())
}

/// A served `options` answer as lines to print (contract §9): for a path, `{1: allow, 2:
/// methods, 3: class, 4: rules}`; for a pattern, `{4: rules, 5: more}`. Anything else is an
/// error, because an answer the smoke cannot read proves nothing.
fn options_lines(body: &Value) -> R<Vec<String>> {
    let Value::Map(m) = body else {
        return Err("the options answer is not a map".into());
    };
    let texts = |v: &Value| -> R<Vec<String>> {
        match v {
            Value::Array(a) => a
                .iter()
                .map(|x| {
                    x.as_text()
                        .map(str::to_string)
                        .ok_or_else(|| "a list entry is not text".to_string())
                })
                .collect(),
            _ => Err("expected a list".into()),
        }
    };
    let list = |v: Vec<String>| if v.is_empty() { "none".to_string() } else { v.join(",") };
    let mut out = Vec::new();
    if let Some(allow) = bus::field(m, 1) {
        out.push(format!("allow {}", list(texts(allow)?)));
        let methods = bus::field(m, 2).ok_or("a path answer has no methods (key 2)")?;
        out.push(format!("methods {}", list(texts(methods)?)));
        let class = match bus::field(m, 3) {
            Some(Value::Text(t)) => t.clone(),
            Some(Value::Null) | None => "none".into(),
            Some(_) => return Err("the class (key 3) is neither text nor null".into()),
        };
        out.push(format!("class {class}"));
    }
    let Some(Value::Array(rules)) = bus::field(m, 4) else {
        return Err("the answer has no rules list (key 4)".into());
    };
    out.push(format!("rules {}", rules.len()));
    for r in rules {
        let Value::Map(r) = r else {
            return Err("a rule is not a map".into());
        };
        let t = |k| {
            bus::field(r, k)
                .and_then(|v| v.as_text().map(str::to_string))
                .ok_or(format!("a rule has no key {k}"))
        };
        let classes = list(texts(bus::field(r, 4).ok_or("a rule has no classes (key 4)")?)?);
        out.push(format!("  {} {} {} [{classes}] via {}", t(1)?, t(2)?, t(3)?, t(5)?));
    }
    if let Some(more) = bus::field(m, 5) {
        out.push(format!("more {}", more.as_bool().ok_or("more (key 5) is not a bool")?));
    }
    Ok(out)
}

fn options_step(args: &[String]) {
    let url = need(args, "--url");
    let identities = need(args, "--identities");
    let path = need(args, "--path");
    let about = arg(args, "--identity");
    if about.as_deref() == Some("") {
        eprintln!("--identity names an identity: not empty");
        usage()
    }
    let keyed = as_keys_arg(args).unwrap_or_else(|e| {
        eprintln!("{e}");
        usage()
    });
    let who = if keyed.is_some() { String::new() } else { as_arg(args) };
    let expect = expect_arg(args);
    let once = args.iter().any(|a| a == "--once");
    if let Err(e) = once_usable(once, keyed.is_some()) {
        eprintln!("{e}");
        usage()
    }
    let ids = load(&identities);
    let c = cast(&ids, args);
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    let file_id = keyed.map(|(f, n)| bound_identity(&mut bus_call, &c, &ids, &f, &n));
    let caller = file_id.as_ref().or_else(|| member(&c, &who)).unwrap_or_else(|| usage());
    println!(
        "plasma-core-smoke options {path}{} as {} against {url} (bus {})",
        about.as_deref().map(|a| format!(" about {a}")).unwrap_or_default(),
        caller.name,
        ids.bus_id
    );

    let step = "options";
    let ask = Args::Options {
        path: path.clone(),
        identity: about,
    };
    let (served, reply, attempts) = if once {
        // exactly one request, never re-sent: the contract 8.3 fold trigger (gc e6538db3)
        let (s, r) = bus_call
            .call(caller, "options", ask.clone())
            .unwrap_or_else(|e| fail(step, e));
        (s, r, 1)
    } else {
        warm_call_n(&mut bus_call, caller, "options", &ask, expect.as_deref(), step)
    };
    let sent_code = code_of(&reply);
    println!(
        "  attempts {attempts}  last code {}",
        if served {
            "ok"
        } else if sent_code.is_empty() {
            "none"
        } else {
            &sent_code
        }
    );
    if !served {
        let (status, code, index, rule) = call_facts(false, &reply);
        let show = |v: Option<i128>| v.map(|i| i.to_string()).unwrap_or_else(|| "none".into());
        println!(
            "  refused: status {}  code {}  rule {}  ledger index {}",
            show(status),
            if code.is_empty() { "none" } else { &code },
            rule.as_deref().unwrap_or("none"),
            show(index)
        );
    }
    if let Some(want) = &expect {
        match expected_options_refusal(want, served, &code_of(&reply)) {
            Ok(()) => {
                println!("\nOPTIONS PASS ({path}: refused {want}, as expected)");
                return;
            }
            Err(e) => fail(step, e),
        }
    }
    if !served {
        fail(step, error_of(&reply));
    }
    for line in options_lines(&reply).unwrap_or_else(|e| fail(step, e)) {
        println!("  {line}");
    }
    println!("\nOPTIONS PASS ({path})");
}

/// The whole ledger as the auditor reads it (`ledger_get`), the chain verified under the
/// pinned key, every entry's raw signed bytes as hex. `--json FILE` also writes them.
fn ledger_step(args: &[String]) {
    let url = need(args, "--url");
    let ids = load(&need(args, "--identities"));
    let c = cast(&ids, args);
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!("plasma-core-smoke ledger against {url} (bus {})", ids.bus_id);
    let step = "the ledger read";
    let page = fetch_ledger(&mut bus_call, &c.auditor).unwrap_or_else(|e| fail(step, e));
    let step = "the chain verifies under ledger_pub";
    let entries = verify_chain(&page, &ids).unwrap_or_else(|e| fail(step, e));
    let head = page.head_hash.map(hex::encode).unwrap_or_else(|| "none".into());
    ok(step, format!("{} entries, head {head}", page.size));
    for (i, raw) in page.raw.iter().enumerate() {
        println!("entry {i} raw {}", hex::encode(raw));
    }
    for e in &entries {
        println!("entry {e:?}");
    }
    if let Some(out) = arg(args, "--json") {
        let j = serde_json::json!({
            "bus_id": ids.bus_id,
            "ledger_pk": ids.ledger_pub,
            "size": page.size,
            "head_hash": head,
            "entries": page.raw.iter().map(hex::encode).collect::<Vec<_>>(),
        });
        std::fs::write(&out, serde_json::to_string_pretty(&j).unwrap() + "\n")
            .unwrap_or_else(|e| fail("the json file", e.to_string()));
        println!("  wrote {out}");
    }
    println!("\nLEDGER PASS ({} entries)", page.size);
}

/// `admin-read` (A-283): a read-only admin read. Prints the auditor key id and hash from the
/// admins chain verified under the pin, writes the auditor's public key to `DIR/pk.cose`, and
/// Public values only; no write, no admin call.
fn admin_read_step(args: &[String]) {
    let url = need(args, "--url");
    let out = std::path::PathBuf::from(need(args, "--out"));
    let ids = load(&need(args, "--identities"));
    let c = cast(&ids, args);
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!("plasma-core-smoke admin-read against {url} (bus {})", ids.bus_id);

    let step = "the admin chain verifies under the pin";
    let pin =
        plasma_core_proto::hex32(&ids.pin).unwrap_or_else(|| fail(step, "the identities file's pin is not 32 bytes"));
    let entries = fetch_entries(&mut bus_call, &c.auditor, registry::SUBJECT_ADMINS).unwrap_or_else(|e| fail(step, e));
    let chain = registry::verify_admins_chain_full(&entries, &pin, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
    let Some(audit) = chain.audit else {
        fail(step, "the admins chain holds no audit_key entry")
    };
    let key = audit.current;

    let step = "pk.cose";
    let file = out.join("pk.cose");
    if file.exists() {
        fail(step, "DIR/pk.cose already exists; refusing to overwrite");
    }
    std::fs::create_dir_all(&out).unwrap_or_else(|e| fail(step, e));
    let pk_cose = cose_key_xwing(&key.pk);
    std::fs::write(&file, &pk_cose).unwrap_or_else(|e| fail(step, e));
    println!("bus_id        {}", ids.bus_id);
    println!("akid          {}", hex::encode(key.akid));
    println!("pk_hash       {}", hex::encode(key.pk_hash));
    println!("pk_cose       {} ({} bytes)", file.display(), pk_cose.len());
    println!("chain         verified from bootstrap_pin; witnessed finality not checked");
}

/// `audit-enrol` (A-283 live enrol, steps 2 and 3): turns the files `plasma-core-audit-mint
/// --gen-master` wrote (`DIR/pk.cose`, `DIR/blob_d.cbor`, `DIR/master.pk.hex`) into a pinned
/// deployment auditor key. It verifies the admins chain from the pin, builds the `audit_key`
/// entry from the files, signs it with both admin masters, posts it (`admin`), stores `blob_d`
/// (`audit_key_put`, which the bus takes only from a current admin's identity) and reads the
/// chain back. `audit_key_put` needs the caller named like a current admin; `--enrol-admin0`
/// enrols that name as an identity (same key as the admin master) when the bus has none, and
/// without the flag a bus that has none is refused. `--dry-run` signs and posts nothing. Prints
/// public values only. It does not set `audit_mode`.
fn audit_enrol_step(args: &[String]) {
    let url = need(args, "--url");
    let dir = std::path::PathBuf::from(need(args, "--dir"));
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let enrol_admin0 = args.iter().any(|a| a == "--enrol-admin0");
    let ids = load(&need(args, "--identities"));
    let c = cast(&ids, args);
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!("plasma-core-smoke audit-enrol against {url} (bus {})", ids.bus_id);

    let step = "the minted files";
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap_or_else(|e| fail(step, format!("{name}: {e}")));
    let pk_cose = read("pk.cose");
    let blob_d = read("blob_d.cbor");
    let master_pk = hex::decode(
        String::from_utf8(read("master.pk.hex"))
            .unwrap_or_else(|_| fail(step, "master.pk.hex is not text"))
            .trim(),
    )
    .unwrap_or_else(|_| fail(step, "master.pk.hex is not hex"));
    if master_pk.len() != registry::XWING_PK_LEN {
        fail(
            step,
            format!(
                "master.pk.hex is {} bytes, not the {}-byte X-Wing public key",
                master_pk.len(),
                registry::XWING_PK_LEN
            ),
        );
    }
    let akid = kid_of(&pk_cose);
    let blob_hash = plasma_core_crypto::sha256(&blob_d);
    let auditor_master = kid_of(&cose_key_xwing(&master_pk));
    ok(
        step,
        format!(
            "akid {}, blob_hash {}, auditor_master {}",
            hex::encode(akid),
            hex::encode(blob_hash),
            hex::encode(auditor_master)
        ),
    );

    let step = "the admin chain verifies under the pin";
    let pin =
        plasma_core_proto::hex32(&ids.pin).unwrap_or_else(|| fail(step, "the identities file's pin is not 32 bytes"));
    let entries = fetch_entries(&mut bus_call, &c.sender, registry::SUBJECT_ADMINS).unwrap_or_else(|e| fail(step, e));
    let chain = registry::verify_admins_chain_full(&entries, &pin, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
    ok(step, format!("{} entries", entries.len()));
    let sets = admin_sets(&mut bus_call, &c, &ids);
    let Some(last) = entries.last() else {
        fail(step, "the admins chain is empty")
    };
    let last_ts = registry::parse_entry(last)
        .map(|(_, e)| e.ts)
        .unwrap_or_else(|e| fail(step, e));

    let step = "no auditor key is pinned yet";
    let already = chain.audit.as_ref().map(|a| a.current.akid == akid);
    if let Some(a) = &chain.audit {
        if a.current.akid != akid {
            fail(
                step,
                "the chain pins a different auditor key; a rotation is not this verb",
            );
        }
        if a.current.blob_hash != blob_hash || a.current.auditor_master != auditor_master {
            fail(
                step,
                "this akid is pinned but its blob_hash or auditor_master differs from the minted files",
            );
        }
        ok(step, "this key is already pinned; the entry step is skipped");
    }

    let step = "admin0 is an identity that can call the bus";
    let admin = c.a0();
    let admin_chain = fetch_entries(&mut bus_call, &c.sender, &admin.name).unwrap_or_else(|e| fail(step, e));
    let active = !admin_chain.is_empty()
        && registry::verify_subject_chain(&admin.name, &admin_chain, &sets, &ids.bus_id)
            .map(|st| st.status == IdentityStatus::Active)
            .unwrap_or(false);
    if active {
        ok(step, "already enrolled");
    } else if !enrol_admin0 {
        fail(
            step,
            format!(
                "{} is not an enrolled identity, and audit_key_put takes only a current admin's name; \
                 give --enrol-admin0 to enrol it",
                admin.name
            ),
        );
    } else if !admin_chain.is_empty() {
        fail(
            step,
            "the name has a chain that is not Active; not this verb's to repair",
        );
    } else {
        println!("  plan {step}: enrol {} with its own admin key", admin.name);
    }

    let ts = now().max(last_ts);
    let entry = if already.is_some() {
        None
    } else {
        let e = RegEntry {
            op: RegOp::AuditKey,
            subject: registry::SUBJECT_ADMINS.into(),
            body: Body::AuditKey(registry::AuditKeyBody {
                pk: pk_cose.clone(),
                blob_hash,
                auditor_master,
                retiring: None,
            }),
            prev: Some(entry_hash(last)),
            ts,
            by: vec![c.a0().name.clone(), c.a1().name.clone()],
        };
        Some(e)
    };
    if dry_run {
        println!(
            "  plan audit_key entry: akid {}, prev {}",
            hex::encode(akid),
            hex::encode(entry_hash(last))
        );
        println!("  plan audit_key_put: blob_d {} bytes as {}", blob_d.len(), admin.name);
        println!("\nDRY RUN: nothing was signed and nothing was posted. Re-run without --dry-run to apply it.");
        return;
    }

    // The bus holds an admin change strictly after the newest registry entry (F-005 C1), and the
    // enrol below writes one stamped `enrol_ts`. The audit_key entry's ts was fixed before it, so
    // restamp it after the enrol or the bus answers stale_ts (A-283 live run).
    let mut entry = entry;
    if !active {
        let step = "enrol the admin name";
        let enrol_ts = now();
        if let Some(e) = entry.as_mut() {
            e.ts = e.ts.max(enrol_ts + 1);
        }
        let e = enrol_entry(&ids.bus_id, c.a0(), c.a1(), admin, enrol_ts).unwrap_or_else(|e| fail(step, e));
        bus_call
            .ok_call(&c.sender, "enrol", Args::Enrol { entry: e })
            .unwrap_or_else(|e| fail(step, e));
        ok(step, format!("{} is enrolled", admin.name));
    }
    if let Some(e) = entry {
        let step = "sign and post the audit_key entry";
        let signed = sign_entry(&e, &ids.bus_id, &[(&c.a0().sk, c.a0().kid), (&c.a1().sk, c.a1().kid)])
            .unwrap_or_else(|e| fail(step, e));
        bus_call
            .ok_call(&c.sender, "admin", Args::Admin { entry: signed })
            .unwrap_or_else(|e| fail(step, e));
        ok(step, "accepted");
    }
    let step = "audit_key_put";
    match bus_call.ok_call(
        admin,
        "audit_key_put",
        Args::AuditKeyPut {
            akid,
            wrapped: blob_d.clone(),
        },
    ) {
        Ok(_) => ok(step, "stored"),
        Err(e) if e.contains("conflict") => ok(step, "already stored"),
        Err(e) => fail(step, e),
    }

    let step = "read back";
    let entries = fetch_entries(&mut bus_call, &c.auditor, registry::SUBJECT_ADMINS).unwrap_or_else(|e| fail(step, e));
    let chain = registry::verify_admins_chain_full(&entries, &pin, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
    let Some(audit) = chain.audit else {
        fail(step, "the admins chain holds no audit_key entry")
    };
    if audit.current.akid != akid
        || audit.current.blob_hash != blob_hash
        || audit.current.auditor_master != auditor_master
    {
        fail(step, "the pinned key is not the one just enrolled");
    }
    println!("bus_id        {}", ids.bus_id);
    println!("akid          {}", hex::encode(audit.current.akid));
    println!("auditor_master {}", hex::encode(audit.current.auditor_master));
    println!("pk_hash       {}", hex::encode(audit.current.pk_hash));
    println!("blob_hash     {}", hex::encode(audit.current.blob_hash));
    println!("\nAUDIT ENROL PASS (audit_mode is not changed by this verb)");
}

/// `audit-first` (A-283 1b): the bus import cutoff is the ts of the first audited send. One
/// `audit_window` read as the auditor (since 0, max 1; the bus ledgers the read first). Prints a
/// unix-seconds ts and the row id only; no body, no write beyond that ledger entry. Needs the
/// auditor to be in `audit_readers`; a refusal fails the run with the bus's reason.
fn audit_first_step(args: &[String]) {
    let url = need(args, "--url");
    let ids = load(&need(args, "--identities"));
    let c = cast(&ids, args);
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!("plasma-core-smoke audit-first against {url} (bus {})", ids.bus_id);
    let step = "audit_window since 0 max 1";
    let body = bus_call
        .ok_call(
            &c.auditor,
            "audit_window",
            Args::AuditWindow {
                since: 0,
                until: u64::MAX / 2,
                max: 1,
                reason: "A-283 import cutoff: first audited send".to_string(),
            },
        )
        .unwrap_or_else(|e| fail(step, e));
    let Value::Map(m) = &body else {
        fail(step, "the reply is not a map")
    };
    let rows = match bus::field(m, 1) {
        Some(Value::Array(a)) => a.clone(),
        _ => fail(step, "the reply has no rows array"),
    };
    let truncated = matches!(bus::field(m, 2), Some(Value::Bool(true)));
    let Some(Value::Map(row)) = rows.first() else {
        println!("first_audited_ts  none (no audited send in the ledger)");
        return;
    };
    let ts = bus::field(row, 6)
        .and_then(|v| v.as_integer())
        .and_then(|i| u64::try_from(i128::from(i)).ok())
        .unwrap_or_else(|| fail(step, "the first row has no ts"));
    println!("first_audited_ts  {ts}");
    println!("more_rows         {truncated}");
}

/// `registry-count`: the size of this bus's registry, from reads only (see `count.rs`). It
/// makes `ledger_get` and `registry_get` calls as the auditor and nothing else: no registry
/// entry is built, signed or posted. It prints counts, and subject names only with `--names`;
/// never a key or a key id (`--kids FILE` writes the key ids to a file, see `count.rs`). A chain that does not verify fails the run after the counts print.
fn registry_count_step(args: &[String]) {
    let url = need(args, "--url");
    let ids = load(&need(args, "--identities"));
    let c = cast(&ids, args);
    let mut bus_call = Caller::new(&url, &ids.bus_id);
    println!("plasma-core-smoke registry-count against {url} (bus {})", ids.bus_id);

    let step = "the ledger read";
    let page = fetch_ledger(&mut bus_call, &c.auditor).unwrap_or_else(|e| fail(step, e));
    let step = "the chain verifies under ledger_pub";
    let entries = verify_chain(&page, &ids).unwrap_or_else(|e| fail(step, e));
    ok(step, format!("{} entries", page.size));
    let found = count::names_from_ledger(&entries);

    let step = "the admin chain verifies under the pin";
    let pin =
        plasma_core_proto::hex32(&ids.pin).unwrap_or_else(|| fail(step, "the identities file's pin is not 32 bytes"));
    let admin_chain =
        fetch_entries(&mut bus_call, &c.auditor, registry::SUBJECT_ADMINS).unwrap_or_else(|e| fail(step, e));
    let sets = registry::verify_admins_chain(&admin_chain, &pin, &ids.bus_id).unwrap_or_else(|e| fail(step, e));
    let Some(current) = sets.last() else {
        fail(step, "the bus has no admin set at all")
    };
    ok(step, format!("{} set(s)", sets.len()));

    // names the ledger cannot give: the bootstrap entries have no ledger entry of their own
    let mut subjects = found.named.clone();
    let from_ledger = subjects.len();
    for own in [&c.sender, &c.recipients[0], &c.recipients[1], &c.auditor] {
        subjects.insert(own.name.clone());
    }
    subjects.insert(svc::SWITCH_SUBJECT.to_string());
    subjects.insert(svc::FREEZE_SUBJECT.to_string());
    if let Some(extra) = arg(args, "--subjects") {
        subjects.extend(extra.split(',').filter(|s| !s.is_empty()).map(str::to_string));
    }
    subjects.remove(registry::SUBJECT_ADMINS);

    let mut counts = count::Counts::default();
    for subject in &subjects {
        let step = format!("registry_get {subject}");
        let chain = fetch_entries(&mut bus_call, &c.auditor, subject).unwrap_or_else(|e| fail(&step, e));
        count::count_subject(&mut counts, subject, &chain, &sets, &ids.bus_id);
    }

    println!("\nCOUNTS (bus {})", ids.bus_id);
    println!("ledger entries: {}", page.size);
    println!("subjects named by the ledger: {from_ledger}");
    println!("subjects tried: {}", subjects.len());
    println!("admin sets: {}", sets.len());
    println!("admin registry entries: {}", admin_chain.len());
    println!("admins now: {} at threshold {}", current.members.len(), current.t);
    for line in count::report(&counts, args.iter().any(|a| a == "--names")) {
        println!("{line}");
    }
    println!("NOT SEEN, names held only as a hash: {}", found.hashed.len());
    println!(
        "NOT SURE, names as long as the ledger label allows (may be cut short): {}",
        found.cut.len()
    );
    println!(
        "note: a subject written with no ledger entry is counted only if it is this file's own \
         identity or named with --subjects; so is one whose first write lost its ledger entry \
         and is not repaired yet"
    );
    if let Some(path) = arg(args, "--kids") {
        let step = "the --kids file";
        // nothing is written unless the list is whole: a file left by a failed run looks usable
        let lines = count::kids_file(&counts).unwrap_or_else(|e| fail(step, format!("{path} NOT written: {e}")));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true) // never over an older list
            .open(&path)
            .unwrap_or_else(|e| fail(step, format!("{path}: {e}")));
        std::io::Write::write_all(&mut f, (lines.join("\n") + "\n").as_bytes())
            .unwrap_or_else(|e| fail(step, format!("{path}: {e}")));
        println!(
            "kids file: {path} ({} identities; name status kid_sig kid_kem)",
            lines.len()
        );
        println!(
            "kids file: NOT complete by itself: an identity not named by the ledger or --subjects \
             has no line; a name with no line is refused or looked up by hand; read the status column"
        );
    }
    if !counts.bad.is_empty() {
        for (subject, why) in &counts.bad {
            eprintln!("  does not verify: {subject}: {why}");
        }
        fail(
            "every chain verifies",
            format!("{} chain(s) did not verify", counts.bad.len()),
        );
    }
    println!("\nREGISTRY COUNT PASS ({} subjects tried)", subjects.len());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("bootstrap") => bootstrap(&args),
        Some("keygen") => keygen(&args),
        Some("key-lines") => key_lines_step(&args),
        Some("trust-apart") => trust_apart_step(&args),
        Some("run") => run(&args),
        Some("checkpoint") => checkpoint_step(&args),
        Some("enrol") => enrol(&args),
        Some("service") => service(&args),
        Some("call") => call_step(&args),
        Some("deliver") => deliver(&args),
        Some("step") => step_race(&args),
        Some("options") => options_step(&args),
        Some("ledger") => ledger_step(&args),
        Some("registry-count") => registry_count_step(&args),
        Some("admin-read") => admin_read_step(&args),
        Some("audit-first") => audit_first_step(&args),
        Some("audit-enrol") => audit_enrol_step(&args),
        Some("space") => space_step(&args),
        Some("group") => group_step(&args),
        Some("freeze") => one_record_step(&args, "freeze"),
        Some("inbox") => one_record_step(&args, "inbox"),
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// S3-02: the canary passes only when it searched for THIS run's string, in at least one file,
    /// with no hits. A canary still holding a stale string reports `verdict=absent` too, and so
    /// does one that scanned nothing; both are false greens.
    #[test]
    fn canary_passes_only_for_this_runs_needle() {
        let ours = "PLASMA CORE-CANARY-0011223344556677";
        let good = format!("file=/d/db bytes=10\n  needle={ours} hits=0\nfiles=1\nverdict=absent\n");
        assert!(canary_absent_for(&good, ours).is_ok(), "{good}");
        let two = format!(
            "file=/d/db bytes=10\n  needle=x hits=0\n  needle={ours} hits=0\n\
             file=/d/db-wal bytes=4\n  needle=x hits=0\n  needle={ours} hits=0\nfiles=2\nverdict=absent\n"
        );
        assert!(canary_absent_for(&two, ours).is_ok(), "{two}");
        // a stale needle: absent, but not for this run's string
        let stale =
            "file=/d/db bytes=10\n  needle=PLASMA CORE-CANARY-ffffffffffffffff hits=0\nfiles=1\nverdict=absent\n";
        assert!(canary_absent_for(stale, ours).is_err());
        // a prefix of ours is not ours
        let prefix = "file=/d/db bytes=10\n  needle=PLASMA CORE-CANARY-00112233 hits=0\nfiles=1\nverdict=absent\n";
        assert!(canary_absent_for(prefix, ours).is_err());
        // nothing scanned
        assert!(canary_absent_for("files=0\nverdict=absent\n", ours).is_err());
        // ours searched in one file but not in the other
        let partial = format!(
            "file=/d/db bytes=10\n  needle={ours} hits=0\nfile=/d/db-wal bytes=4\n  needle=x hits=0\nfiles=2\nverdict=absent\n"
        );
        assert!(canary_absent_for(&partial, ours).is_err());
        // present, unknown, or no verdict at all
        let present = format!("file=/d/db bytes=10\n  needle={ours} hits=1\nfiles=1\nverdict=PRESENT\n");
        assert!(canary_absent_for(&present, ours).is_err());
        let unknown =
            format!("file=/d/db bytes=10\n  needle={ours} hits=0\nfile=/d/x error=gone\nfiles=2\nverdict=unknown\n");
        assert!(canary_absent_for(&unknown, ours).is_err());
        let none = format!("file=/d/db bytes=10\n  needle={ours} hits=0\nfiles=1\n");
        assert!(canary_absent_for(&none, ours).is_err());
        // a hit on ours with a lying verdict line still fails
        let lying = format!("file=/d/db bytes=10\n  needle={ours} hits=3\nfiles=1\nverdict=absent\n");
        assert!(canary_absent_for(&lying, ours).is_err());
        // an empty needle is refused rather than matched
        assert!(canary_absent_for("file=/d/db bytes=1\n  needle= hits=0\nfiles=1\nverdict=absent\n", "").is_err());
    }

    /// S3-03: the acked message is gone only if the bus refuses a second ack of it with
    /// `unknown_msg`. A re-pickup cannot show it: the first pickup's lease hides the message
    /// whether or not the ack deleted it.
    #[test]
    fn a_second_ack_must_be_unknown_msg() {
        let err = |code: &str| Value::Map(vec![(Value::Integer(1.into()), Value::Text(code.into()))]);
        assert!(ack_gone(false, &err("unknown_msg")).is_ok());
        assert!(
            ack_gone(true, &Value::Null).is_err(),
            "a second ack that succeeds: not deleted"
        );
        assert!(ack_gone(false, &err("stale_delivery")).is_err());
        assert!(ack_gone(false, &err("not_holder")).is_err());
        assert!(ack_gone(false, &Value::Null).is_err());
    }

    /// C4's p95 is nearest-rank: with 10 samples it is the slowest one, never an interpolation.
    #[test]
    fn pct_is_nearest_rank() {
        assert_eq!(pct(&[], 95), 0);
        let ten: Vec<u128> = (1..=10).collect();
        assert_eq!(pct(&ten, 50), 5);
        assert_eq!(pct(&ten, 95), 10);
        assert_eq!(pct(&[7], 95), 7);
        let twenty: Vec<u128> = (1..=20).collect();
        assert_eq!(pct(&twenty, 95), 19);
    }
    use plasma_core_proto::KeyKind;

    /// A subject's verified state, as `verify_subject_chain` would return it.
    fn state(status: IdentityStatus, keys: &[(&[u8], KeyKind)]) -> SubjectState {
        SubjectState {
            id: "bob".into(),
            status,
            keys: keys
                .iter()
                .enumerate()
                .map(|(n, (pk, kind))| registry::KeyState {
                    kid: [n as u8; 16],
                    kind: *kind,
                    public: pk.to_vec(),
                    valid_from: 0,
                    retired_at: None,
                    revoked_at: None,
                })
                .collect(),
            approval: None,
            last_hash: Some([9u8; 32]),
            last_ts: 100,
        }
    }

    fn unknown() -> SubjectState {
        SubjectState {
            id: "bob".into(),
            status: IdentityStatus::Unknown,
            keys: Vec::new(),
            approval: None,
            last_hash: None,
            last_ts: 0,
        }
    }

    /// The table is the whole safety argument of a re-run: the only state in
    /// which this tool signs an enrol is one where the subject has no chain at all, and every
    /// "already there" answer is a no-op rather than a second entry or a failure.
    #[test]
    fn a_tool_table_file_reads_as_the_adaptor_reads_it() {
        let tools = parse_tools(r#"{"memory_recall":["read","scope"],"mcp-tools":["read",null]}"#).unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].0, "mcp-tools");
        assert_eq!(tools[1].1.scope_arg.as_deref(), Some("scope"));
        for bad in [
            "[]",
            r#"{"a":"read"}"#,
            r#"{"a":["read"]}"#,
            r#"{"a":["peek",null]}"#,
            r#"{"a":["read",7]}"#,
        ] {
            assert!(parse_tools(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_whole_table_record_gives_the_tools_and_the_defaults() {
        let (f, tools) = parse_table_file(
            r#"{"subject":"svc:memory","owner":"svc-memory","timeout_ms":30000,"max_answer":262144,
                "audit_tool":"memory_by_ledger","tools":{"memory_by_ledger":["read","scope"],"memory_remember":["write","scope"]}}"#,
        )
        .unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(f.owner.as_deref(), Some("svc-memory"));
        assert_eq!(f.subject.as_deref(), Some("svc:memory"));
        assert_eq!((f.timeout_ms, f.max_answer), (Some(30000), Some(262144)));
        assert_eq!(f.audit_tool.as_deref(), Some("memory_by_ledger"));
        // a bare map has no defaults; a misspelt member is an error, never a dropped one
        assert_eq!(
            parse_table_file(r#"{"a":["read",null]}"#).unwrap().0,
            TableFile::default()
        );
        assert!(parse_table_file(r#"{"audit_tol":"a","tools":{"a":["read",null]}}"#).is_err());
        assert!(parse_table_file(r#"{"owner":7,"tools":{"a":["read",null]}}"#).is_err());
    }

    /// F-158: a tool or a member named twice is refused, at either level and in either form,
    /// never read as the last of the two.
    #[test]
    fn a_name_twice_in_a_table_file_is_refused() {
        let twice = [
            // a tool twice in the bare map, the same and differing
            r#"{"a":["read",null],"a":["read",null]}"#,
            r#"{"a":["read",null],"a":["write",null]}"#,
            // a tool twice in a whole record's tools
            r#"{"owner":"svc-memory","tools":{"a":["read",null],"a":["write",null]}}"#,
            // a member twice in a whole record
            r#"{"owner":"svc-memory","owner":"someone","tools":{"a":["read",null]}}"#,
            r#"{"audit_tool":"a","audit_tool":null,"tools":{"a":["read",null]}}"#,
            r#"{"tools":{"a":["read",null]},"tools":{"b":["read",null]}}"#,
            // an escaped spelling of the same name: serde unescapes keys before the visitor
            // sees them, so these are the same key twice and are refused like the rest
            r#"{"a":["read",null],"\u0061":["write",null]}"#,
            r#"{"owner":"svc-memory","\u006fwner":"someone","tools":{"a":["read",null]}}"#,
        ];
        for bad in twice {
            let e = parse_table_file(bad).unwrap_err();
            assert!(e.contains("named twice"), "{bad}: {e}");
        }
        // the strict reader still reads every JSON kind the forms use, and nested ones
        let Strict(v) = serde_json::from_str(r#"{"a":[1,-2,1.5,true,null,"s",{"b":{}}]}"#).unwrap();
        assert_eq!(v, serde_json::json!({"a":[1,-2,1.5,true,null,"s",{"b":{}}]}));
        assert!(serde_json::from_str::<Strict>(r#"{"a":[{"b":1,"b":2}]}"#).is_err());
        assert!(parse_table_file("[]").is_err());
    }

    #[test]
    fn service_records_pass_the_entry_rules_and_order_is_not_a_difference() {
        let a0 = identity("admin0", &[1; 32]);
        let a1 = identity("admin1", &[2; 32]);
        let tools = parse_tools(r#"{"memory_recall":["read","scope"],"mcp-tools":["read",null]}"#).unwrap();
        let table = SvcTable {
            owner: "memory".into(),
            tools: tools.clone(),
            timeout_ms: 30_000,
            max_answer: 262_144,
            audit_tool: None,
        };
        let rule = RuleBody {
            effect: Effect::Allow,
            who: vec!["smoke-sender".into()],
            path: "/s/svc/memory/**".into(),
            classes: vec![Class::Read],
        };
        for (subject, body) in [
            ("svc:memory", Body::Svc(table.clone())),
            ("rule:smoke-memory", Body::Rule(rule)),
            ("svc-switch", Body::Switch { on: true }),
        ] {
            let bytes = record_entry("bus", &a0, &a1, subject, body.clone(), None, 1).unwrap();
            let (_, e) = registry::parse_entry(&bytes).unwrap();
            assert!(same_record(&e.body, &body), "{subject}");
        }
        // a table the rules refuse is refused before any request
        let mut bad = table.clone();
        bad.timeout_ms = 1;
        assert!(record_entry("bus", &a0, &a1, "svc:memory", Body::Svc(bad), None, 1).is_err());
        // the same tools in another order are the same table; another owner is not
        let mut turned = table.clone();
        turned.tools.reverse();
        assert!(same_record(&Body::Svc(table.clone()), &Body::Svc(turned)));
        let mut other = table.clone();
        other.owner = "council".into();
        assert!(!same_record(&Body::Svc(table), &Body::Svc(other)));
    }

    #[test]
    fn options_expect_passes_only_on_the_named_refusal() {
        assert_eq!(expected_options_refusal("acl_denied", false, "acl_denied"), Ok(()));
        // answered at all is the failure, even with the right-looking code in it
        assert!(expected_options_refusal("acl_denied", true, "").is_err());
        assert!(expected_options_refusal("acl_denied", true, "acl_denied").is_err());
        assert!(expected_options_refusal("acl_denied", false, "bad_path").is_err());
        assert!(expected_options_refusal("acl_denied", false, "").is_err());
    }

    #[test]
    fn once_refuses_keys() {
        assert!(once_usable(true, true).is_err());
        assert!(once_usable(true, false).is_ok());
        assert!(once_usable(false, true).is_ok());
        assert!(once_usable(false, false).is_ok());
    }

    #[test]
    fn options_answers_read_for_a_path_and_for_a_pattern() {
        let t = |s: &str| Value::Text(s.into());
        let i = |n: i64| Value::Integer(n.into());
        let rule = Value::Map(vec![
            (i(1), t("r1")),
            (i(2), t("allow")),
            (i(3), t("/s/svc/memory/*/*")),
            (i(4), Value::Array(vec![t("read")])),
            (i(5), t("group:agents")),
        ]);
        let path = Value::Map(vec![
            (i(1), Value::Array(vec![t("read")])),
            (i(2), Value::Array(vec![t("GET")])),
            (i(3), t("read")),
            (i(4), Value::Array(vec![rule.clone()])),
        ]);
        assert_eq!(
            options_lines(&path).unwrap(),
            vec![
                "allow read",
                "methods GET",
                "class read",
                "rules 1",
                "  r1 allow /s/svc/memory/*/* [read] via group:agents"
            ]
        );
        let none = Value::Map(vec![
            (i(1), Value::Array(vec![])),
            (i(2), Value::Array(vec![])),
            (i(3), Value::Null),
            (i(4), Value::Array(vec![])),
        ]);
        assert_eq!(
            options_lines(&none).unwrap(),
            vec!["allow none", "methods none", "class none", "rules 0"]
        );
        let pattern = Value::Map(vec![(i(4), Value::Array(vec![rule])), (i(5), Value::Bool(false))]);
        let lines = options_lines(&pattern).unwrap();
        assert_eq!(lines.first().map(String::as_str), Some("rules 1"));
        assert_eq!(lines.last().map(String::as_str), Some("more false"));
        // unreadable answers are errors, never a pass
        assert!(options_lines(&Value::Map(vec![])).is_err());
        assert!(
            options_lines(&Value::Map(vec![
                (i(1), Value::Array(vec![])),
                (i(4), Value::Array(vec![]))
            ]))
            .is_err()
        );
        assert!(options_lines(&t("ok")).is_err());
    }

    #[test]
    fn expect_passes_only_on_the_named_refusal() {
        assert_eq!(expected_refusal("acl_denied", false, Some(403), "acl_denied"), Ok(()));
        // a refusal the service gave is as good, if the code is the one named
        assert_eq!(expected_refusal("svc_refused", true, Some(422), "svc_refused"), Ok(()));
        assert!(expected_refusal("acl_denied", true, Some(200), "ok").is_err());
        // a served 200 fails even when its code is the expected one (the guard, not the code check)
        assert!(expected_refusal("acl_denied", true, Some(200), "acl_denied").is_err());
        // a served reply with no status passes nothing (builder L4)
        assert!(expected_refusal("acl_denied", true, None, "acl_denied").is_err());
        for bad in ["", "ok", "store_warming", "store_unavailable"] {
            assert!(!expect_usable(bad), "{bad}");
        }
        for good in ["acl_denied", "svc_refused", "rate_limited"] {
            assert!(expect_usable(good), "{good}");
        }
        assert!(expected_refusal("acl_denied", false, Some(401), "unknown_kid").is_err());
        assert!(expected_refusal("acl_denied", false, None, "").is_err());
    }

    /// F-159: a group a rule names is checked as the bus checks it, not only for being there.
    #[test]
    fn a_rule_names_only_a_group_whose_chain_verifies_and_is_live() {
        use plasma_core_proto::svc::{GroupBody, GroupMode};
        let m = |i: u8| hex::encode([i; 32]);
        let ids = Identities {
            admins: Some([m(1), m(2)]),
            sender: m(3),
            recipients: [m(4), m(5)],
            auditor: m(6),
            sender_name: CALLER.into(),
            auditor_name: AUDITOR.into(),
            bus_id: "bus".into(),
            pin: m(0),
            checkpoint_seed: m(7),
            checkpoint_name: "cp".into(),
            ledger_pub: m(8),
            canary: "c".into(),
        };
        let c = cast_with(&ids, None);
        let ts = 1_800_000_000;
        let boot = admins_entry("bus", c.a0(), c.a1(), ts).unwrap();
        let sets = registry::verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), "bus").unwrap();
        let group = |members: &[&str]| {
            Body::Group(GroupBody {
                members: members.iter().map(|x| x.to_string()).collect(),
                mode: GroupMode::Broadcast,
            })
        };
        let subject = "group:agents";
        let first = record_entry("bus", c.a0(), c.a1(), subject, group(&["smoke-sender"]), None, ts + 1).unwrap();
        let check = |chain: &[Vec<u8>]| live_group(subject, chain, &sets, "bus");
        assert_eq!(check(std::slice::from_ref(&first)), Ok(1));
        let grown = record_entry(
            "bus",
            c.a0(),
            c.a1(),
            subject,
            group(&["smoke-sender", "smoke-recipient-0"]),
            Some(entry_hash(&first)),
            ts + 2,
        )
        .unwrap();
        assert_eq!(check(&[first.clone(), grown]), Ok(2));

        let refused = |chain: Vec<Vec<u8>>, why: &str| {
            let e = check(&chain).unwrap_err();
            assert!(e.starts_with(subject), "{why}: {e}");
        };
        refused(vec![], "no record");
        // retired: the newest entry has no members
        let retired = record_entry(
            "bus",
            c.a0(),
            c.a1(),
            subject,
            group(&[]),
            Some(entry_hash(&first)),
            ts + 2,
        )
        .unwrap();
        let e = check(&[first.clone(), retired]).unwrap_err();
        assert!(e.contains("retired"), "{e}");
        // an entry that does not link to the one before it
        let unlinked = record_entry("bus", c.a0(), c.a1(), subject, group(&["smoke-sender"]), None, ts + 2).unwrap();
        refused(vec![first.clone(), unlinked], "prev");
        // signed for another bus
        let other = record_entry("other", c.a0(), c.a1(), subject, group(&["smoke-sender"]), None, ts + 1).unwrap();
        refused(vec![other], "bus id");
        // one admin of a threshold of two
        let e = RegEntry {
            op: RegOp::Group,
            subject: subject.into(),
            body: group(&["smoke-sender"]),
            prev: None,
            ts: ts + 1,
            by: vec![c.a0().name.clone()],
        };
        let lone = sign_entry(&e, "bus", &[(&c.a0().sk, c.a0().kid)]).unwrap();
        refused(vec![lone], "threshold");
        // a signature byte changed
        let mut forged = first.clone();
        let n = forged.len();
        forged[n - 1] ^= 1;
        refused(vec![forged], "signature");
        // another subject's chain
        let e = live_group("group:others", std::slice::from_ref(&first), &sets, "bus").unwrap_err();
        assert!(e.starts_with("group:others"), "{e}");
    }

    #[test]
    fn member_names_each_role_and_its_full_name_and_nothing_else() {
        let m = |i: u8| hex::encode([i; 32]);
        let ids = Identities {
            admins: Some([m(1), m(2)]),
            sender: m(3),
            recipients: [m(4), m(5)],
            auditor: m(6),
            sender_name: CALLER.into(),
            auditor_name: AUDITOR.into(),
            bus_id: "bus".into(),
            pin: m(0),
            checkpoint_seed: m(7),
            checkpoint_name: "cp".into(),
            ledger_pub: m(8),
            canary: "c".into(),
        };
        let c = cast_with(&ids, None);
        for (role, full) in [
            ("sender", "smoke-sender"),
            ("recipient-0", "smoke-recipient-0"),
            ("recipient-1", "smoke-recipient-1"),
            ("auditor", "smoke-auditor"),
        ] {
            assert_eq!(member(&c, role).unwrap().name, full);
            assert_eq!(member(&c, full).unwrap().kid, member(&c, role).unwrap().kid);
        }
        assert_ne!(member(&c, "recipient-0").unwrap().kid, c.sender.kid);
        for r in AS_ROLES {
            assert!(member(&c, r).is_some(), "{r}");
        }
        for bad in ["admin0", "recipient-2", "", "Sender"] {
            assert!(member(&c, bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn call_facts_read_both_reply_maps() {
        let int = |i: i64| Value::Integer(i.into());
        let served = Value::Map(vec![
            (int(1), int(200)),
            (int(2), Value::Bytes(b"{}".to_vec())),
            (int(3), Value::Text("application/json".into())),
            (int(4), int(7)),
            (int(5), Value::Text("smoke-memory".into())),
            (int(6), Value::Text("ok".into())),
        ]);
        assert_eq!(
            call_facts(true, &served),
            (Some(200), "ok".into(), Some(7), Some("smoke-memory".into()))
        );
        let refused = Value::Map(vec![
            (int(1), Value::Text("denied".into())),
            (int(2), Value::Text("no rule".into())),
            (int(4), int(403)),
            (int(5), Value::Null),
            (int(6), Value::Null),
        ]);
        assert_eq!(call_facts(false, &refused), (Some(403), "denied".into(), None, None));
    }

    #[test]
    fn the_plan_is_decided_before_anything_is_signed() {
        let (sig, kem): (&[u8], &[u8]) = (&[1u8; 32], &[2u8; 1216]);
        let want = Some((sig, kem));
        let active = state(IdentityStatus::Active, &[(sig, KeyKind::Sig), (kem, KeyKind::Kem)]);

        // The one case that signs an enrol.
        assert_eq!(plan_for(AdminOp::Enrol, &unknown(), want), Plan::Apply);

        // The same request against the subject it already enrolled: nothing to do, exit 0.
        assert!(matches!(plan_for(AdminOp::Enrol, &active, want), Plan::NoOp(_)));

        // A *different* key under the same name is a rotate or a recover, never an enrol — and
        // saying so is the difference between a refusal and silently minting a second identity.
        let other: &[u8] = &[3u8; 32];
        let msg = match plan_for(AdminOp::Enrol, &active, Some((other, kem))) {
            Plan::Refuse(m) => m,
            p => panic!("a key change must be refused, got {p:?}"),
        };
        assert!(msg.contains("rotate_sig or a recover"), "{msg}");
        // only the KEM differs: say so, not "signing key" (security NIT-2)
        let other_kem: &[u8] = &[4u8; 1216];
        let msg = match plan_for(AdminOp::Enrol, &active, Some((sig, other_kem))) {
            Plan::Refuse(m) => m,
            p => panic!("a KEM change must be refused, got {p:?}"),
        };
        assert!(msg.contains("different KEM key") && msg.contains("rotate_kem"), "{msg}");
        let msg = match plan_for(AdminOp::Enrol, &active, Some((other, other_kem))) {
            Plan::Refuse(m) => m,
            p => panic!("a change of both must be refused, got {p:?}"),
        };
        assert!(msg.contains("signing and KEM keys"), "{msg}");

        // Status ops need a chain to attach to.
        for op in [AdminOp::Suspend, AdminOp::Reactivate, AdminOp::Revoke] {
            assert!(matches!(plan_for(op, &unknown(), None), Plan::Refuse(_)));
        }

        // Suspend / reactivate, and each one's no-op.
        assert_eq!(plan_for(AdminOp::Suspend, &active, None), Plan::Apply);
        assert!(matches!(plan_for(AdminOp::Reactivate, &active, None), Plan::NoOp(_)));
        let susp = state(IdentityStatus::Suspended, &[(sig, KeyKind::Sig), (kem, KeyKind::Kem)]);
        assert_eq!(plan_for(AdminOp::Reactivate, &susp, None), Plan::Apply);
        assert!(matches!(plan_for(AdminOp::Suspend, &susp, None), Plan::NoOp(_)));
        assert!(matches!(plan_for(AdminOp::Enrol, &susp, want), Plan::Refuse(_)));

        // Revoked is final, for every op.
        let revoked = state(IdentityStatus::Revoked, &[]);
        for op in [AdminOp::Enrol, AdminOp::Suspend, AdminOp::Reactivate] {
            match plan_for(op, &revoked, want) {
                Plan::Refuse(m) => assert!(m.contains("revoked is final"), "{m}"),
                p => panic!("{op:?} on a revoked subject must be refused, got {p:?}"),
            }
        }

        // A freeze is lifted by a recover, not by this tool.
        let frozen = state(IdentityStatus::Frozen, &[(sig, KeyKind::Sig)]);
        match plan_for(AdminOp::Reactivate, &frozen, None) {
            Plan::Refuse(m) => assert!(m.contains("lifted by a recover"), "{m}"),
            p => panic!("a frozen subject must not be reactivated, got {p:?}"),
        }
        assert_eq!(plan_for(AdminOp::Suspend, &frozen, None), Plan::Apply);

        // A revoke applies to anything that is not revoked yet, and a second run is a no-op
        // (exit 0), never a second record: the chain would refuse one anyway.
        for st in [&active, &susp, &frozen] {
            assert_eq!(plan_for(AdminOp::Revoke, st, None), Plan::Apply);
        }
        match plan_for(AdminOp::Revoke, &revoked, None) {
            Plan::NoOp(m) => assert!(m.contains("already revoked"), "{m}"),
            p => panic!("a second revoke must be a no-op, got {p:?}"),
        }
    }

    #[test]
    fn a_revoke_names_its_subject_twice_and_never_the_tools_own_identity() {
        let own = ["smoke-sender", "smoke-auditor"];
        assert!(revoke_guard("bob", Some("bob"), &own).is_ok());
        let e = revoke_guard("bob", None, &own).unwrap_err();
        assert!(e.contains("--confirm"), "{e}");
        let e = revoke_guard("bob", Some("bobby"), &own).unwrap_err();
        assert!(e.contains("nothing is revoked"), "{e}");
        // the same text, not something close to it
        assert!(revoke_guard("bob", Some("Bob"), &own).is_err());
        assert!(revoke_guard("bob", Some("bob "), &own).is_err());
        for name in own {
            let e = revoke_guard(name, Some(name), &own).unwrap_err();
            assert!(e.contains("lock the tool out"), "{e}");
        }
        // the first pass, before the identities file is opened, checks only the two flags
        assert!(revoke_guard("smoke-sender", Some("smoke-sender"), &[]).is_ok());
    }

    /// The record this tool signs is one the registry rules take, it ends the subject, and
    /// nothing can be written after it: held to `verify_subject_chain`, the bus's own check.
    #[test]
    fn a_signed_revoke_ends_the_subject_for_good() {
        let a0 = identity("admin0", &[1u8; 32]);
        let a1 = identity("admin1", &[2u8; 32]);
        let bob = identity("bob", &[3u8; 32]);
        let boot = admins_entry("bus", &a0, &a1, 10).unwrap();
        let sets = registry::verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), "bus").unwrap();
        let enrol = enrol_entry("bus", &a0, &a1, &bob, 20).unwrap();
        let revoke = status_entry(
            "bus",
            (&a0, &a1),
            "bob",
            AdminOp::Revoke,
            "test",
            Some(entry_hash(&enrol)),
            30,
        )
        .unwrap();

        let chain = vec![enrol.clone(), revoke.clone()];
        let st = registry::verify_subject_chain("bob", &chain, &sets, "bus").expect("the chain verifies");
        assert_eq!(st.status, AdminOp::Revoke.status_after());
        assert_eq!(st.status, IdentityStatus::Revoked);
        assert!(!st.keys.is_empty() && st.keys.iter().all(|k| k.revoked_at == Some(30)));
        assert!(st.current_sig().is_none() && st.current_kem().is_none());

        // revoked is final: a reactivate signed by the same two admins is refused by the chain
        let back = status_entry(
            "bus",
            (&a0, &a1),
            "bob",
            AdminOp::Reactivate,
            "test",
            Some(entry_hash(&revoke)),
            40,
        )
        .unwrap();
        let e = registry::verify_subject_chain("bob", &[enrol.clone(), revoke.clone(), back], &sets, "bus")
            .expect_err("nothing follows a revoke");
        assert!(e.to_string().contains("revoked is final"), "{e}");

        // one admin is not enough: the same body signed twice by one admin does not verify
        let lone = status_entry(
            "bus",
            (&a0, &a0),
            "bob",
            AdminOp::Revoke,
            "test",
            Some(entry_hash(&enrol)),
            30,
        )
        .unwrap();
        assert!(registry::verify_subject_chain("bob", &[enrol.clone(), lone], &sets, "bus").is_err());

        // and it is bound to its bus: the same record under another bus id does not verify
        assert!(registry::verify_subject_chain("bob", &chain, &sets, "other-bus").is_err());

        // the other ops keep their statuses
        assert_eq!(AdminOp::Suspend.status_after(), IdentityStatus::Suspended);
        assert_eq!(AdminOp::Enrol.status_after(), IdentityStatus::Active);
        assert_eq!(AdminOp::Reactivate.status_after(), IdentityStatus::Active);
        assert_eq!(AdminOp::parse("revoke"), Some(AdminOp::Revoke));
        assert_eq!(AdminOp::Revoke.bus_op(), "admin");
    }

    /// The refactor's whole point: smoke's own enrolments and an operator's `--request` take the
    /// same bytes through the same signer, so `run` exercises the path `enrol` ships.
    #[test]
    fn our_own_enrolment_is_the_same_path_as_a_request_file() {
        let a0 = identity("admin0", &[1u8; 32]);
        let a1 = identity("admin1", &[2u8; 32]);
        let bob = identity("bob", &[3u8; 32]);
        let ts = now();

        let direct = enrol_entry("test-bus", &a0, &a1, &bob, ts).expect("an enrol entry signs");
        let req = request_for("test-bus", &bob, ts).expect("and so does its request");
        let via_file = {
            let bytes = req.encode().expect("the request encodes");
            let parsed = EnrolRequest::parse(&bytes).expect("and parses back");
            enrol_entry_from_request("test-bus", &a0, &a1, &parsed).expect("the entry signs")
        };
        assert_eq!(direct, via_file, "a round trip through the file must change nothing");

        // And the request this binary writes is one it would accept from somebody else.
        req.check("test-bus", ts, 86_400)
            .expect("our own request must pass our own checks");
        assert!(
            req.check("other-bus", ts, 86_400).is_err(),
            "and be refused against another bus"
        );
    }

    /// What `bootstrap` writes has to survive `kubectl create secret --from-file`, which keeps
    /// every byte of the file. A trailing newline in the ledger key refused every request on the
    /// cluster until it was stripped by hand (P1, 2026-11-10), so this test is that defect.
    #[test]
    fn the_key_files_are_exactly_the_key() {
        // A unit test in a binary has no `CARGO_TARGET_TMPDIR`, so: the system temp directory,
        // a name of our own, and cleaned up at the end.
        let dir = std::env::temp_dir().join(format!("plasma-core-smoke-bootstrap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let args: Vec<String> = ["bootstrap", "--out", dir.to_str().unwrap(), "--bus-id", "test-bus"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        bootstrap(&args);

        for name in ["ledger-key.hex", "checkpoint-note-key.hex", "auditor-master.hex"] {
            let raw = std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                raw.len(),
                64,
                "{name} must be exactly 64 hex characters, with nothing after"
            );
            let text = String::from_utf8(raw).expect("hex is text");
            assert!(
                !text.contains(char::is_whitespace),
                "{name} must contain no whitespace at all: {text:?}"
            );
            assert!(
                plasma_core_proto::hex32(&text).is_some(),
                "{name} must parse as 32 bytes"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{name} holds a key and must be private");
            }
        }

        // And a reader must still accept the other form, because a hand-edited file will have one.
        assert!(
            plasma_core_proto::hex32(&format!(
                "{}\n",
                std::fs::read_to_string(dir.join("ledger-key.hex")).unwrap()
            ))
            .is_some(),
            "a trailing newline must be tolerated on the way in"
        );

        // The bus's public variables: present, and none of them empty or newline-terminated.
        let vars = std::fs::read_to_string(dir.join("bus-vars.env")).expect("bus-vars.env");
        for key in [
            "bus_id",
            "bootstrap_pin",
            "bootstrap_entries",
            "auditors",
            "checkpoint_key",
        ] {
            let line = vars
                .lines()
                .find(|l| l.starts_with(&format!("{key}=")))
                .unwrap_or_else(|| panic!("bus-vars.env has no {key}"));
            let value = line.split_once('=').unwrap().1;
            assert!(!value.trim().is_empty(), "{key} must have a value");
            assert_eq!(value, value.trim(), "{key} must not be padded");
        }
        assert!(
            plasma_core_proto::hex32(vars.lines().find_map(|l| l.strip_prefix("bootstrap_pin=")).unwrap()).is_some()
        );

        let ids: Identities =
            serde_json::from_str(&std::fs::read_to_string(dir.join("smoke-identities.json")).unwrap())
                .expect("smoke-identities.json parses");
        let held = ids.admins.as_ref().expect("the one-file form keeps the admin masters");
        for master in [&ids.sender, &ids.auditor, &held[0], &ids.recipients[1]] {
            assert!(
                plasma_core_proto::hex32(master).is_some(),
                "a master seed must be 32 bytes of hex"
            );
        }
        assert!(ids.canary.starts_with("PLASMA CORE-CANARY-"));

        std::fs::remove_dir_all(&dir).expect("the test cleans up its keys");
    }

    fn fixture_ids(admins: Option<[String; 2]>, caller: &str, auditor: &str) -> Identities {
        let m = |b: u8| hex::encode([b; 32]);
        Identities {
            bus_id: "bus".into(),
            pin: m(9),
            admins,
            sender: m(3),
            recipients: [m(4), m(5)],
            auditor: m(6),
            sender_name: caller.into(),
            auditor_name: auditor.into(),
            checkpoint_seed: m(7),
            checkpoint_name: "cp".into(),
            ledger_pub: m(8),
            canary: "c".into(),
        }
    }

    /// A-135 item 2: with `--split-admins` the identities file a send-and-read Job mounts holds
    /// no admin master, the masters are in a file of their own bound to the bus, and the split
    /// changes nothing the bus is given. Item 3: the caller and the auditor carry the names
    /// asked for, in the bootstrap entries and in the `auditors` variable.
    #[test]
    fn a_split_bootstrap_keeps_the_admin_masters_out_of_the_identities_file() {
        let dir = std::env::temp_dir().join(format!("plasma-core-smoke-split-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let args: Vec<String> = [
            "bootstrap",
            "--out",
            dir.to_str().unwrap(),
            "--bus-id",
            "test-bus",
            "--caller",
            "ops-caller",
            "--auditor",
            "ledger-auditor",
            "--split-admins",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        bootstrap(&args);

        let ids_text = std::fs::read_to_string(dir.join("smoke-identities.json")).unwrap();
        let admins_text = std::fs::read_to_string(dir.join(ADMINS_FILE)).unwrap();
        let ids: Identities = serde_json::from_str(&ids_text).expect("smoke-identities.json parses");
        assert!(ids.admins.is_none());
        assert!(!ids_text.contains("admins"), "not even an empty key");
        let masters = parse_admins(&admins_text, "test-bus").expect("the admin file is this bus's");
        for m in &masters {
            assert!(
                !ids_text.contains(m.as_str()),
                "an admin master is in the identities file"
            );
        }
        assert!(parse_admins(&admins_text, "other-bus").is_err());
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.join(ADMINS_FILE)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the admin masters file must be private");
        }
        assert_eq!(
            (ids.sender_name.as_str(), ids.auditor_name.as_str()),
            ("ops-caller", "ledger-auditor")
        );

        // without the file: a cast that can send and read, and holds no admin key
        let plain = cast_with(&ids, None);
        assert!(plain.admins.is_none());
        assert_eq!(plain.sender.name, "ops-caller");
        assert_eq!(plain.auditor.name, "ledger-auditor");
        // with it: the two admins the bus was bootstrapped with
        let full = cast_with(&ids, Some(masters));

        let vars = std::fs::read_to_string(dir.join("bus-vars.env")).unwrap();
        let var = |key: &str| {
            vars.lines()
                .find_map(|l| l.strip_prefix(&format!("{key}=")))
                .unwrap_or_else(|| panic!("bus-vars.env has no {key}"))
                .to_string()
        };
        assert_eq!(var("auditors"), "ledger-auditor");
        let entries: Vec<Vec<u8>> = var("bootstrap_entries")
            .split(',')
            .map(|h| hex::decode(h).unwrap())
            .collect();
        assert_eq!(
            entries.len(),
            3,
            "the admin set, the caller and the auditor: no test recipient"
        );
        let pin = plasma_core_proto::hex32(&var("bootstrap_pin")).unwrap();
        assert_eq!(hex::encode(pin), ids.pin);
        let sets = registry::verify_admins_chain(&entries[..1], &pin, "test-bus").expect("the admin entry verifies");
        let set = sets.last().unwrap();
        for a in [full.a0(), full.a1()] {
            assert!(
                set.members.iter().any(|(_, kid, _)| *kid == a.kid),
                "{} is not in the admin set",
                a.name
            );
        }
        for (name, entry, id) in [
            ("ops-caller", &entries[1], &plain.sender),
            ("ledger-auditor", &entries[2], &plain.auditor),
        ] {
            let st = registry::verify_subject_chain(name, std::slice::from_ref(entry), &sets, "test-bus")
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(st.status, IdentityStatus::Active);
            assert!(
                st.keys.iter().any(|k| k.kid == id.kid),
                "{name} is enrolled with another key"
            );
        }
        // the old names are nobody on this bus
        assert!(registry::verify_subject_chain(CALLER, &entries[1..2], &sets, "test-bus").is_err());

        std::fs::remove_dir_all(&dir).expect("the test cleans up its keys");
    }

    /// A file written before A-135 has the admin masters and no names: it reads as it always did.
    #[test]
    fn an_identities_file_from_before_the_split_still_loads() {
        let m = |b: u8| hex::encode([b; 32]);
        let old = format!(
            r#"{{"bus_id":"bus","pin":"{}","admins":["{}","{}"],"sender":"{}","recipients":["{}","{}"],
                "auditor":"{}","checkpoint_seed":"{}","checkpoint_name":"cp","ledger_pub":"{}","canary":"c"}}"#,
            m(9),
            m(1),
            m(2),
            m(3),
            m(4),
            m(5),
            m(6),
            m(7),
            m(8)
        );
        let ids: Identities = serde_json::from_str(&old).expect("the old form parses");
        assert_eq!((ids.sender_name.as_str(), ids.auditor_name.as_str()), (CALLER, AUDITOR));
        let c = cast_with(&ids, None);
        assert_eq!(c.a0().name, "admin0");
        assert_eq!(c.a1().kid, identity("admin1", &[2; 32]).kid);
        assert_eq!(c.sender.name, "smoke-sender");
        // and written back it keeps its admins, so the one-file form round-trips
        let again: Identities = serde_json::from_str(&serde_json::to_string(&ids).unwrap()).unwrap();
        assert_eq!(again.admins, ids.admins);
    }

    #[test]
    fn the_admin_masters_come_from_one_place_and_only_for_this_bus() {
        let m = |b: u8| hex::encode([b; 32]);
        let file = |bus: &str, a: u8, b: u8| format!(r#"{{"bus_id":"{bus}","admins":["{}","{}"]}}"#, m(a), m(b));
        assert_eq!(parse_admins(&file("bus", 1, 2), "bus").unwrap(), [m(1), m(2)]);
        let other = parse_admins(&file("shadow", 1, 2), "bus").unwrap_err();
        assert!(other.contains("shadow") && !other.contains(&m(1)), "{other}");
        // a file that is not one is refused without a byte of it in the error
        let junk = format!(r#"{{"bus_id":"bus","admins":["{}","SECRETSECRET"]}}"#, m(1));
        let e = parse_admins(&junk, "bus").unwrap_err();
        assert!(!e.contains("SECRET") && !e.contains(&m(1)), "{e}");
        let e = parse_admins("SECRETSECRET not json", "bus").unwrap_err();
        assert!(!e.contains("SECRET"), "{e}");
        // the identities file of the smoke Job is not an admin masters file
        let ids = serde_json::to_string(&fixture_ids(None, CALLER, AUDITOR)).unwrap();
        assert!(parse_admins(&ids, "bus").is_err());

        let a = [m(1), m(2)];
        let b = [m(1), m(3)];
        assert_eq!(pick_admins(None, None).unwrap(), None);
        assert_eq!(pick_admins(Some(&a), None).unwrap(), Some(a.clone()));
        assert_eq!(pick_admins(None, Some(a.clone())).unwrap(), Some(a.clone()));
        assert_eq!(pick_admins(Some(&a), Some(a.clone())).unwrap(), Some(a.clone()));
        let e = pick_admins(Some(&a), Some(b)).unwrap_err();
        assert!(e.contains("different") && !e.contains(&m(3)), "{e}");

        // choice A and choice C from one tool: the same masters under either pair of names
        let c_a = cast_with(&fixture_ids(None, CALLER, AUDITOR), Some(a.clone()));
        let c_c = cast_with(&fixture_ids(None, "ops-caller", "ledger-auditor"), Some(a));
        assert_eq!(c_a.a0().kid, c_c.a0().kid);
        assert_eq!(c_a.recipients[0].name, c_c.recipients[0].name);
        assert_ne!(c_a.sender.name, c_c.sender.name);
    }

    #[test]
    fn a_caller_or_auditor_name_is_an_identity_name_with_no_other_meaning() {
        assert!(check_names(CALLER, AUDITOR).is_ok());
        assert!(check_names("ops-caller", "ledger-auditor").is_ok());
        for bad in [
            "",
            "Ops",
            "has space",
            "-lead",
            "admin0",
            "admin1",
            "smoke-recipient-0",
            "smoke-recipient-1",
            registry::SUBJECT_ADMINS,
            registry::AUDIT_READER,
            registry::RESERVED_SHARED,
            "group:agents",
            "space:qa",
        ] {
            assert!(check_names(bad, "ledger-auditor").is_err(), "caller {bad:?}");
            assert!(check_names("ops-caller", bad).is_err(), "auditor {bad:?}");
        }
        assert!(check_names("same", "same").unwrap_err().contains("two identities"));
        assert!(check_names(&"a".repeat(64), "x").is_err());
    }

    #[test]
    fn a_role_or_the_name_on_the_bus_finds_the_identity() {
        let c = cast_with(&fixture_ids(None, "ops-caller", "ledger-auditor"), None);
        assert_eq!(member(&c, "sender").unwrap().name, "ops-caller");
        assert_eq!(member(&c, "ops-caller").unwrap().kid, c.sender.kid);
        assert_eq!(member(&c, "ledger-auditor").unwrap().kid, c.auditor.kid);
        assert_eq!(member(&c, "smoke-recipient-1").unwrap().kid, c.recipients[1].kid);
        // the names this bus does not use are nobody
        for bad in ["smoke-sender", "smoke-auditor", "admin0"] {
            assert!(member(&c, bad).is_none(), "{bad}");
        }
    }

    /// Stage 1's space A, as its file states it: the auditor left out comes out as the bus's
    /// ledger kid with a topic's witness setting, and the entry passes the rules the bus runs.
    #[test]
    fn a_space_file_reads_as_stage_ones_space_a() {
        let kid = hex::encode([7u8; 16]);
        let a = r#"{"class":"topic","name":"qa",
            "parties":[["group:qa",["read","write"]],["group:agents",["read","ask"]]],
            "sealed":false,"retention":"keep","notice":"parties"}"#;
        let r = space_record_of(a, &kid).expect("space A reads");
        assert_eq!(r.auditor_kid, kid);
        assert_eq!(r.auditor_witness, "none");
        assert_eq!(
            r.parties[1],
            ("group:agents".to_string(), vec!["read".to_string(), "ask".to_string()])
        );
        assert!(!r.sealed);

        let admin = identity("smoke-admin-0", &[1; 32]);
        let admin2 = identity("smoke-admin-1", &[2; 32]);
        record_entry("bus", &admin, &admin2, "space:qa", Body::Space(r.clone()), None, 1).expect("the entry passes");
        assert!(describe(&Body::Space(r)).contains("group:qa:read+write"));

        // a file states sealed; it names no field the record lacks; an auditor it gives is kept
        let unsealed = a.replace(r#""sealed":false,"#, "");
        assert!(space_record_of(&unsealed, &kid).unwrap_err().contains("sealed"));
        let extra = a.replace(r#""notice":"parties""#, r#""notice":"parties","audit_pk":"00""#);
        assert!(space_record_of(&extra, &kid).is_err());
        let given = hex::encode([9u8; 16]);
        let other = a.replace(
            r#""sealed":false"#,
            &format!(r#""auditor":{{"kid":"{given}"}},"sealed":false"#),
        );
        assert_eq!(space_record_of(&other, &kid).unwrap().auditor_kid, given);
        let short = a.replace(r#""sealed":false"#, r#""auditor":{"kid":"ab"},"sealed":false"#);
        assert!(space_record_of(&short, &kid).unwrap_err().contains("auditor"));
        // this record has no fields 11 to 13, so a sealed one is refused before the bus is asked
        let sealed = a.replace(r#""sealed":false"#, r#""sealed":true"#);
        assert!(space_record_of(&sealed, &kid).is_err());
        // a class with no default witness needs one stated
        let queue = a.replace(r#""class":"topic""#, r#""class":"queue""#);
        assert!(space_record_of(&queue, &kid).unwrap_err().contains("witness"));
    }

    #[test]
    fn a_group_line_reads_as_its_record_and_never_as_a_retired_one() {
        let (subject, body) = group_record_of("agents", "s1-qa,s1-agent", "broadcast").unwrap();
        assert_eq!(subject, "group:agents");
        let Body::Group(g) = &body else { panic!("a group body") };
        assert_eq!(g.members, ["s1-qa", "s1-agent"]);
        assert_eq!(g.mode, GroupMode::Broadcast);
        let admin = identity("smoke-admin-0", &[1; 32]);
        let admin2 = identity("smoke-admin-1", &[2; 32]);
        record_entry("bus", &admin, &admin2, &subject, body, None, 1).expect("the entry passes");

        assert!(group_record_of("agents", "", "broadcast").is_err());
        assert!(group_record_of("agents", ",", "broadcast").is_err());
        assert!(group_record_of("agents", "s1-qa", "fanout").is_err());
        assert!(
            group_record_of("agents", "s1-qa,s1-agent,s1-qa", "broadcast")
                .unwrap_err()
                .contains("twice")
        );
        assert!(group_record_of("Bad!", "s1-qa", "broadcast").is_err());
    }
}

#[cfg(test)]
mod key_file_tests {
    use super::*;
    use plasma_core_proto::KeyKind;

    fn file_keys(name: &str, sig: u8, kem: u8) -> keys::Keys {
        keys::Keys {
            name: name.into(),
            sig: keys::Seed::from_bytes([sig; 32]),
            kem: keys::Seed::from_bytes([kem; 32]),
        }
    }

    /// NAME's verified state with these two keys, as `verify_subject_chain` would build it.
    fn chain_state(status: IdentityStatus, id: &Id) -> SubjectState {
        let key = |kind, cose: &[u8], public: Vec<u8>| registry::KeyState {
            kid: kid_of(cose),
            kind,
            public,
            valid_from: 0,
            retired_at: None,
            revoked_at: None,
        };
        SubjectState {
            id: id.name.clone(),
            status,
            keys: vec![
                key(
                    KeyKind::Sig,
                    &id.sig_cose,
                    registry::parse_ed25519(&id.sig_cose).unwrap().to_vec(),
                ),
                key(KeyKind::Kem, &id.kem_cose, registry::parse_xwing(&id.kem_cose).unwrap()),
            ],
            approval: None,
            last_hash: Some([1; 32]),
            last_ts: 1,
        }
    }

    #[test]
    fn a_file_identity_uses_both_seeds_and_never_a_master_derivation() {
        let a = identity_from_keys(&file_keys("s1-qa", 7, 8));
        let b = identity_from_keys(&file_keys("s1-qa", 7, 9));
        assert_eq!(a.kid, b.kid, "the signing key is the sig seed's alone");
        assert_ne!(a.kem_cose, b.kem_cose, "the KEM key is the kem seed's");
        let m = identity("s1-qa", &[7; 32]); // the bootstrap path: both from one master
        assert_ne!(a.kid, m.kid);
        assert_ne!(a.kem_cose, m.kem_cose);
    }

    #[test]
    fn a_file_identity_signs_its_own_pop() {
        let id = identity_from_keys(&file_keys("s1-agent", 3, 4));
        let req = request_for("bus-x", &id, now()).unwrap();
        req.check("bus-x", now(), 60).unwrap();
        assert_eq!(req.subject, "s1-agent");
        assert_eq!(req.kid_sig, id.kid);
    }

    #[test]
    fn public_lines_carry_no_seed() {
        let k = file_keys("s1-qa", 0xab, 0xcd);
        let lines = public_lines(&identity_from_keys(&k)).unwrap().join("\n");
        for seed in [hex::encode([0xab; 32]), hex::encode([0xcd; 32])] {
            assert!(!lines.contains(&seed[..12]), "{lines}");
        }
        assert!(
            lines.contains("sig_pk  32 bytes ") && lines.contains("kid_kem "),
            "{lines}"
        );
        assert_eq!(lines.lines().count(), 5);
    }

    #[test]
    fn a_key_file_binds_only_to_its_names_active_current_keys() {
        let id = identity_from_keys(&file_keys("s1-qa", 1, 2));
        bind_check(&chain_state(IdentityStatus::Active, &id), &id).unwrap();
        for st in [
            IdentityStatus::Suspended,
            IdentityStatus::Revoked,
            IdentityStatus::Unknown,
            IdentityStatus::Frozen,
        ] {
            let e = bind_check(&chain_state(st, &id), &id).unwrap_err();
            assert!(e.contains("not Active"), "{e}");
        }
        // another signing key, the same KEM key
        let other_sig = identity_from_keys(&file_keys("s1-qa", 5, 2));
        let e = bind_check(&chain_state(IdentityStatus::Active, &other_sig), &id).unwrap_err();
        assert!(e.contains("signing key"), "{e}");
        // the same signing key, another KEM key (the audit-reader case: a wrong KEM kid)
        let other_kem = identity_from_keys(&file_keys("s1-qa", 1, 6));
        let e = bind_check(&chain_state(IdentityStatus::Active, &other_kem), &id).unwrap_err();
        assert!(e.contains("KEM key"), "{e}");
        // a retired signing key is not current
        let mut st = chain_state(IdentityStatus::Active, &id);
        st.keys[0].retired_at = Some(5);
        assert!(bind_check(&st, &id).unwrap_err().contains("signing key"));
        // no keys at all
        st.keys.clear();
        assert!(bind_check(&st, &id).is_err());
    }

    #[test]
    fn the_freeze_and_inbox_steps_build_the_record_the_flags_say() {
        let (s, b) = freeze_record_of("on").unwrap();
        assert!(s == svc::FREEZE_SUBJECT && b == Body::Switch { on: true });
        assert_eq!(freeze_record_of("off").unwrap().1, Body::Switch { on: false });
        assert!(freeze_record_of("yes").is_err());
        let (s, b) = inbox_record_of("bob", "alice,group:qa").unwrap();
        assert_eq!(s, "inbox:bob");
        let Body::InboxAcl(a) = &b else { panic!() };
        assert_eq!(a.senders, ["alice", "group:qa"]);
        assert_eq!(describe(&b), "senders alice,group:qa");
        // never an empty list by a typo, never a name twice
        assert!(inbox_record_of("bob", ",").is_err());
        assert!(inbox_record_of("bob", "alice,alice").is_err());
    }

    #[test]
    fn keys_needs_an_s1_as_and_never_audit_reader() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(as_keys_arg(&a(&["call", "--as", "sender"])).unwrap(), None);
        assert_eq!(
            as_keys_arg(&a(&["call", "--keys", "/dev/shm/a/f", "--as", "s1-qa"])).unwrap(),
            Some(("/dev/shm/a/f".into(), "s1-qa".into()))
        );
        assert!(as_keys_arg(&a(&["call", "--keys", "f"])).unwrap_err().contains("--as"));
        assert!(
            as_keys_arg(&a(&["call", "--keys", "f", "--as", "audit-reader"]))
                .unwrap_err()
                .contains("C7")
        );
        assert!(as_keys_arg(&a(&["call", "--keys", "f", "--as", "sender"])).is_err());
        assert!(as_keys_arg(&a(&["call", "--keys", "f", "--as", "smoke-recipient-0"])).is_err());
    }
}

#[cfg(test)]
mod count_chain_tests {
    use super::*;

    /// Real signed chains, counted as the step counts them: an Active identity with its two
    /// current keys, the same identity suspended, a live group and a retired one.
    #[test]
    fn real_chains_are_counted_by_what_they_establish() {
        let m = |i: u8| hex::encode([i; 32]);
        let ids = Identities {
            admins: Some([m(1), m(2)]),
            sender: m(3),
            recipients: [m(4), m(5)],
            auditor: m(6),
            sender_name: CALLER.into(),
            auditor_name: AUDITOR.into(),
            bus_id: "bus".into(),
            pin: m(0),
            checkpoint_seed: m(7),
            checkpoint_name: "cp".into(),
            ledger_pub: m(8),
            canary: "c".into(),
        };
        let c = cast_with(&ids, None);
        let ts = 1_800_000_000;
        let boot = admins_entry("bus", c.a0(), c.a1(), ts).unwrap();
        let sets = registry::verify_admins_chain(std::slice::from_ref(&boot), &entry_hash(&boot), "bus").unwrap();
        let group = |members: &[&str]| {
            Body::Group(GroupBody {
                members: members.iter().map(|x| x.to_string()).collect(),
                mode: GroupMode::Broadcast,
            })
        };

        let mut counts = count::Counts::default();
        let enrolled = enrol_entry("bus", c.a0(), c.a1(), &c.sender, ts + 1).unwrap();
        count::count_subject(
            &mut counts,
            &c.sender.name,
            std::slice::from_ref(&enrolled),
            &sets,
            "bus",
        );
        assert_eq!(counts.get("identities, active"), 1);
        assert_eq!(counts.get("identity keys, all"), 2);
        assert_eq!(counts.get("identity keys, current signing"), 1);
        assert_eq!(counts.get("identity keys, current sealing"), 1);
        // the --kids line is the identity's own two key ids, as its enrol request would name them
        assert_eq!(
            counts.kids[0].line(),
            format!(
                "{} active {} {}",
                c.sender.name,
                hex::encode(kid_of(&c.sender.sig_cose)),
                hex::encode(kid_of(&c.sender.kem_cose))
            )
        );

        let live = record_entry(
            "bus",
            c.a0(),
            c.a1(),
            "group:agents",
            group(&["smoke-sender"]),
            None,
            ts + 2,
        )
        .unwrap();
        count::count_subject(&mut counts, "group:agents", std::slice::from_ref(&live), &sets, "bus");
        let gone = record_entry(
            "bus",
            c.a0(),
            c.a1(),
            "group:agents",
            group(&[]),
            Some(entry_hash(&live)),
            ts + 3,
        )
        .unwrap();
        count::count_subject(&mut counts, "group:old", &[live.clone(), gone.clone()], &sets, "bus");
        assert_eq!(counts.get("groups, live"), 1);
        // a chain filed under the wrong subject does not verify, and is not counted
        assert_eq!(counts.bad.len(), 1);
        let mut again = count::Counts::default();
        count::count_subject(&mut again, "group:agents", &[live, gone], &sets, "bus");
        assert_eq!(again.get("groups, retired"), 1);
        assert_eq!(again.get("registry entries"), 2);
        assert!(again.bad.is_empty());

        // an identity chain verified under another bus id is refused, never counted
        let mut other = count::Counts::default();
        count::count_subject(&mut other, &c.sender.name, &[enrolled], &sets, "another-bus");
        assert_eq!(other.bad.len(), 1);
        assert_eq!(other.get("identities, active"), 0);
    }
}
