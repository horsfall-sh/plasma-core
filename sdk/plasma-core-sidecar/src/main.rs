// SPDX-License-Identifier: AGPL-3.0-only

//! The signer sidecar (spec/client-api.md §4.3). M4 steps 5b and 5c: the transports and the
//! command line.
//!
//! `run` serves the MCP wrapper on stdio, a `0600` Unix socket, or both. Both speak the same
//! newline-delimited JSON-RPC 2.0 and reach the same [`Service`], and the signer stays on one
//! thread: the transport threads carry *lines*, never the state machine, so there is one
//! writer to the journal however many callers there are.
//!
//! The other six subcommands live in [`plasma_core_sidecar::admin`]; this file is only the
//! dispatcher, because argument parsing is where an exit code is decided and §4.3 fixes three:
//! `0` done, `1` a refusal or a failed verdict, `2` a usage error.
//!
//! Step 6c added the ticker: one thread wakes every `TICK_PERIOD_S` and submits `Job::Tick` to
//! this same queue, so the periods are predicates over one clock and the maintenance pass runs
//! on the signer thread like everything else (D31). Still owed: the `on_item` hook (step 7).
//!
//! Who decides when this process ends (D32): if `--mcp-stdio` was asked for, stdin does. EOF on
//! it is the host that launched us leaving, and `Job::Stop` carries that fact to the signer
//! thread; a `--socket` opened alongside does not outlive it, because an orphaned sidecar
//! holding a `0600` socket and the journal with no supervisor is worse than one that exits. A
//! socket-only run has no such owner and serves until it is killed. The ticker is maintenance
//! and never a reason to stay alive -- which is the bug this rule exists to prevent, since a
//! ticker holding a `Sender` made "every sender dropped" stop meaning "every caller gone".

use plasma_core_client::bus::HttpLink;
use plasma_core_client::health::{TASK_CLASS_NONE, TICK_PERIOD_S};
use plasma_core_client::signer::{Signer, Upkeep};
use plasma_core_proto::request::Status;
use plasma_core_sidecar::admin::{self, Fail};
use plasma_core_sidecar::quiesce::{self, Gate, Lane, Staged};
use plasma_core_sidecar::readonly::ReadOnly;
use plasma_core_sidecar::rpc::{Dispatch, INTERNAL_ERROR, RpcError};
use plasma_core_sidecar::selfupdate::{self, Adopted, ExecPlan, Inherited, LOCAL_CHECK_CAP, McpResume};
use plasma_core_sidecar::settings::{self, Argv, Flags, Settings};
use plasma_core_sidecar::{Service, socket};
use std::ffi::OsString;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const USAGE: &str = "\
plasma-core-sidecar init    [--home DIR] [--id NAME] [--bus URL] [--bus-id ID] [--bootstrap HEX]
                       [--checkpoint-key K] [--witness-keys K[,K...]]
plasma-core-sidecar enrol   request [--att FILE] [--out FILE] [--ts UNIX]
plasma-core-sidecar enrol   submit  <entry.cbor>
plasma-core-sidecar run     [--id NAME] [--bus URL] [--bus-id ID] [--bootstrap HEX]
                       [--checkpoint-key K] [--witness-keys K[,K...]]
                       [--mcp-stdio] [--socket PATH]
plasma-core-sidecar decode  <message.cbor> [--body]
plasma-core-sidecar verify  <message.cbor>
plasma-core-sidecar clear-halt --by NAME   (the operator's clear of a §9.6 halt; sidecar stopped)
plasma-core-sidecar selfcheck [--mcp-resume JSON]   (a self-update's preflight; changes nothing)
plasma-core-sidecar self-update --socket PATH --file NEW --sha256 HEX --version V [--rollback]
                       (asks the running sidecar to switch to NEW, which must sit beside it)
plasma-core-sidecar status-set --socket PATH <working|idle|blocked> [<ref>]
                       (a hook sets this sidecar's own status; idle takes no ref)
plasma-core-sidecar version | help

Every subcommand takes --home (default $HOME/.plasma-core). Flags override config.toml, which
overrides the environment (PLASMA_CORE_HOME, PLASMA_CORE_ID, PLASMA_CORE_BUS_URL, PLASMA_CORE_BUS_ID,
PLASMA_CORE_BOOTSTRAP, PLASMA_CORE_CHECKPOINT_KEY,
PLASMA_CORE_WITNESS_KEYS), which overrides the defaults. `run` needs --mcp-stdio, --socket, or both.";

/// One unit of work for the signer thread. Both arms travel the same channel, so a tick
/// serialises against tool calls exactly as two tool calls serialise against each other and
/// nothing has to lock the signer or the journal (D31).
enum Job {
    /// A call from a transport, with the channel to answer on.
    Call {
        method: String,
        params: serde_json::Value,
        /// The connection's client said it is the doorbell at `initialize`: its calls are not
        /// the agent using its bus tools, so they do not move `last_tool_call_at` (S0.1).
        quiet: bool,
        reply: Sender<Result<serde_json::Value, RpcError>>,
    },
    /// The ticker's maintenance pass. No reply channel: a tick cannot fail its caller, and
    /// there is no RPC method that reaches it (D31).
    Tick,
    /// The signer thread's answer to step 5.3: no journal transaction is open. A journal that
    /// cannot say counts as busy.
    JournalIdle { reply: Sender<bool> },
    /// The last transport that owns this process's lifetime has ended: stop serving.
    ///
    /// This has to be an explicit message rather than the channel closing, because the ticker
    /// holds a [`Sender`] for as long as the process lives: once a maintenance thread exists,
    /// "every sender has dropped" stops meaning "every caller has gone" (D32).
    Stop,
}

/// A [`Dispatch`] that forwards to the signer thread and waits. Each transport thread owns
/// one; the framing, the parse errors and the writing stay local to the transport.
struct Proxy {
    jobs: Sender<Job>,
    tx: Sender<Result<serde_json::Value, RpcError>>,
    rx: Receiver<Result<serde_json::Value, RpcError>>,
    /// Set when this connection's `initialize` named the doorbell as its client.
    quiet: bool,
    /// Socket connections only: what `sidecar.update` needs.
    update: Option<Arc<UpdateCtx>>,
    /// The stdio connection only: where its negotiated MCP session is kept for a hand-over.
    session: Option<Arc<Mutex<Option<McpResume>>>>,
}

impl Proxy {
    fn new(jobs: Sender<Job>) -> Proxy {
        let (tx, rx) = mpsc::channel();
        Proxy {
            jobs,
            tx,
            rx,
            quiet: false,
            update: None,
            session: None,
        }
    }
}

/// What a socket connection thread needs to run a self-update (a139 S14). The listener and the
/// writer lock are duplicates of the live ones: they share the open file description, so the
/// `flock` and the bound socket are the same ones the successor adopts.
struct UpdateCtx {
    gate: Arc<Gate>,
    jobs: Sender<Job>,
    listen: UnixListener,
    lock: std::os::fd::OwnedFd,
    mcp: Arc<Mutex<Option<McpResume>>>,
    /// The home this process serves; the selfcheck child must check the same one.
    home: std::path::PathBuf,
}

/// `sidecar.update`, on the connection thread (not the signer thread: the signer must stay free
/// to answer step 5.3). Returns only on a refusal; a successful exec replaces the process.
#[cfg(target_os = "linux")]
fn run_update(ctx: &UpdateCtx, params: &serde_json::Value) -> RpcError {
    use plasma_core_sidecar::update;
    let refuse = |code, m: String| RpcError::new(code, m);
    let exe = match live_exe() {
        Ok(e) => e,
        Err(e) => return refuse(INTERNAL_ERROR, format!("UPDATE REFUSED: current_exe: {e}")),
    };
    let req = match update::request_from_params(params, &exe) {
        Ok(r) => r,
        Err(m) => return refuse(plasma_core_sidecar::rpc::INVALID_PARAMS, format!("UPDATE REFUSED: {m}")),
    };
    // The running inode is what /proc/self/exe is, not whatever the name points at now.
    let running = match std::fs::metadata("/proc/self/exe") {
        Ok(m) => {
            use std::os::unix::fs::MetadataExt;
            selfupdate::FileId {
                dev: m.dev(),
                ino: m.ino(),
            }
        }
        Err(e) => return refuse(INTERNAL_ERROR, format!("UPDATE REFUSED: stat /proc/self/exe: {e}")),
    };
    let host = update::Host {
        exe,
        running_version: env!("CARGO_PKG_VERSION").to_string(),
        running,
        listen: std::os::fd::AsFd::as_fd(&ctx.listen),
        lock: std::os::fd::AsFd::as_fd(&ctx.lock),
        mcp: ctx.mcp.lock().ok().and_then(|g| g.clone()),
        home: ctx.home.clone(),
        plan: ExecPlan::current(),
    };
    let plan = quiesce::Plan {
        own_socket_calls: 1,
        ..quiesce::Plan::default()
    };
    let idle = || {
        let (tx, rx) = mpsc::channel();
        ctx.jobs.send(Job::JournalIdle { reply: tx }).is_ok() && rx.recv().unwrap_or(false)
    };
    let why = update::drive(&req, &host, &ctx.gate, &plan, idle, |held, p| held.exec(p));
    eprintln!("plasma-core-sidecar: {why}");
    refuse(INTERNAL_ERROR, why.to_string())
}

/// Off Linux nothing is read, written or run: see [`plasma_core_sidecar::update::NOT_ON_THIS_OS`].
#[cfg(not(target_os = "linux"))]
fn run_update(_ctx: &UpdateCtx, _params: &serde_json::Value) -> RpcError {
    let why = plasma_core_sidecar::update::NOT_ON_THIS_OS;
    RpcError::new(INTERNAL_ERROR, format!("UPDATE REFUSED: {why}"))
}

impl Dispatch for Proxy {
    fn call(&mut self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, RpcError> {
        if method == plasma_core_sidecar::update::METHOD {
            return match &self.update {
                Some(ctx) => Err(run_update(ctx, &params)),
                None => Err(RpcError::new(
                    plasma_core_sidecar::rpc::METHOD_NOT_FOUND,
                    "UPDATE REFUSED: this connection cannot update the sidecar",
                )),
            };
        }
        if method == "initialize" {
            // Not trusted for anything that matters: a client lying about being the doorbell
            // only hides its own calls from the `last_tool_call_at` hint.
            self.quiet = plasma_core_sidecar::mcp::is_doorbell(&params);
        }
        let is_init = method == "initialize";
        let job = Job::Call {
            method: method.to_string(),
            params,
            quiet: self.quiet,
            reply: self.tx.clone(),
        };
        // A closed channel means the signer thread is gone. Say so instead of hanging.
        self.jobs
            .send(job)
            .map_err(|_| RpcError::new(INTERNAL_ERROR, "sidecar is shutting down"))?;
        let answer = self
            .rx
            .recv()
            .map_err(|_| RpcError::new(INTERNAL_ERROR, "sidecar is shutting down"))?;
        if let (true, Some(slot), Ok(v)) = (is_init, &self.session, &answer)
            && let Ok(mut g) = slot.lock()
        {
            *g = Some(McpResume {
                protocol_version: plasma_core_sidecar::mcp::PROTOCOL_VERSION.to_string(),
                capabilities: v.get("capabilities").cloned().unwrap_or(serde_json::json!({})),
            });
        }
        answer
    }
}

/// `run`'s own two settings, beside the shared ones.
struct Transports {
    socket: Option<PathBuf>,
    stdio: bool,
}

fn transports(a: &Argv) -> Result<Transports, Fail> {
    let t = Transports {
        socket: a.flag("socket").map(PathBuf::from),
        stdio: a.has("mcp-stdio"),
    };
    if !t.stdio && t.socket.is_none() {
        return Err(Fail::Usage("give --mcp-stdio, --socket <path>, or both".into()));
    }
    Ok(t)
}

/// A successor start (a139 step 7): what step 6 handed over, adopted at the top of `main`.
struct Successor {
    inherited: Inherited,
    adopted: Adopted,
    /// When step 7 began, for [`LOCAL_CHECK_CAP`].
    started: Instant,
}

/// The path of the running binary. After a failed exec restored the name, Linux still marks
/// this process's old entry " (deleted)"; the name is what step 7 and step 8 must use (M2).
fn live_exe() -> std::io::Result<PathBuf> {
    std::env::current_exe().map(strip_deleted)
}

fn strip_deleted(e: PathBuf) -> PathBuf {
    match e.to_str().and_then(|s| s.strip_suffix(" (deleted)")) {
        Some(s) => PathBuf::from(s),
        None => e,
    }
}

/// Step 7, its first half. If step 6 handed this process over ([`selfupdate::ENV_UPGRADE_FROM`]
/// is set), the fds are checked and adopted now, while the process has one thread: this runs
/// before anything in `main` can spawn one (D87). A failure here is step 8 at once.
#[cfg(target_os = "linux")]
fn successor() -> Option<Successor> {
    let env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    if selfupdate::may_migrate(&env) {
        return None;
    }
    let started = Instant::now();
    let early = live_exe()
        .map_err(|e| selfupdate::UpdateError::Inherited(format!("current_exe: {e}")))
        .and_then(|exe| selfupdate::check_upgrade_from(&env, &exe));
    if let Err(why) = early {
        step8(&why.to_string());
    }
    match Inherited::check(&env).and_then(|inherited| inherited.adopt().map(|adopted| (inherited, adopted))) {
        Ok((inherited, adopted)) => Some(Successor {
            inherited,
            adopted,
            started,
        }),
        Err(why) => step8(&why.to_string()),
    }
}

/// No process hands over to another off Linux, so no handover variable is believed there.
#[cfg(not(target_os = "linux"))]
fn successor() -> Option<Successor> {
    None
}

/// Step 7, the rest, before any thread and before the bus is called: the transports match what
/// was handed over, the config resolves **without** migrating (a rollback may still run a binary
/// that refuses schema 2), the journal opens on the handed-over writer lock, and all of it fits
/// in [`LOCAL_CHECK_CAP`]. The MCP session resumes rather than restarts: if one was handed over,
/// this binary must serve the protocol revision the old one negotiated ([`McpResume::check`]);
/// with none, a stdio client's `initialize` is taken as at a cold start. The stdin bytes the
/// old reader held past the last whole message come back from the sealed carry
/// ([`selfupdate::read_carry`]) to be read before stdin itself. On an error every adopted fd has
/// been dropped, and so closed, by the time this returns.
fn step7(a: &Argv, t: &Transports, s: Successor) -> Result<Step7, String> {
    let Successor {
        inherited,
        adopted: Adopted { listen, lock, carry },
        started,
    } = s;
    let resume = McpResume::check(&inherited.mcp_resume, plasma_core_sidecar::mcp::PROTOCOL_VERSION)
        .map_err(|e| e.to_string())?;
    // A session is stdio's, like a carry: without --mcp-stdio nothing would serve its client
    // (red-keep SHOULD-1).
    if resume.is_some() && !t.stdio {
        return Err("step 6 handed over an MCP session, but this run has no --mcp-stdio".into());
    }
    // A carry is stdin's, so it needs a stdio transport to be replayed on; without one its bytes
    // would be dropped, and the old binary, which still has them, keeps serving instead.
    let carried = match carry {
        Some(_) if !t.stdio => return Err("step 6 handed over a stdin carry, but this run has no --mcp-stdio".into()),
        Some(c) => selfupdate::read_carry(c).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let want = t
        .socket
        .as_ref()
        .ok_or("step 6 handed over a listening socket, but this run has no --socket")?;
    let at = listen
        .local_addr()
        .map_err(|e| format!("the handed-over socket: {e}"))?;
    if at.as_pathname() != Some(want.as_path()) {
        return Err(format!(
            "the handed-over socket is bound at {:?}, not at --socket {}",
            at.as_pathname(),
            want.display()
        ));
    }
    let set = Settings::resolve_with(settings::home_of(a)?, &Flags::of(a)?, false)?;
    // A refused lock (HandoverLock) ends here like every other step 7 failure: step 8 rolls
    // back and the old binary claims the lock afresh. Never a retry of the adopt, and never a
    // fresh claim by this binary (red-keep T3-b.4a).
    let signer = set.open_signer_adopted(lock)?;
    eprintln!("plasma-core-sidecar: step 7: journal open on the handed-over lock");
    // The "bad inherited state" fixture: everything adopted and the journal open, then a local
    // check fails, so the rollback must release what the successor already holds.
    plasma_core_sidecar::fault::fail("fail-step7")?;
    selfupdate::within_cap("step 7's local checks", started, LOCAL_CHECK_CAP).map_err(|e| e.to_string())?;
    Ok(Step7 {
        set,
        signer,
        listen,
        resume,
        carried,
    })
}

/// What step 7 hands to [`run`] when it passes.
struct Step7 {
    set: Settings,
    signer: Signer<HttpLink>,
    listen: UnixListener,
    /// `None` when no MCP session was handed over (`{"session": null}`).
    resume: Option<McpResume>,
    /// The carry's bytes, replayed on stdio before stdin; empty when nothing was carried.
    carried: Vec<u8>,
}

/// Step 8: step 7 failed, so roll back to the `.bak` step 6 named, with the original argv and
/// no handover variable ([`selfupdate::rollback`]). The argv is kept whole, flags this binary
/// rejects included: the old binary gets exactly what it was started with. Every fd still handed over is released
/// first, or the exec is refused. On success this never returns; if the rollback itself is
/// refused, the process exits `1` and its supervisor starts whatever is at the name.
fn step8(why: &str) -> ! {
    eprintln!("plasma-core-sidecar: step 7 failed: {why}");
    let env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    let released = selfupdate::release_handed(&env);
    if !released.is_empty() {
        eprintln!("plasma-core-sidecar: step 8: released {}", released.join(", "));
    }
    let bak = PathBuf::from(std::env::var_os(selfupdate::ENV_UPGRADE_FROM).unwrap_or_default());
    eprintln!("plasma-core-sidecar: step 8: rolling back to {}", bak.display());
    let refused = match (live_exe(), selfupdate::upgrade_digest(&env)) {
        (Ok(exe), Ok(want)) => selfupdate::rollback(&bak, &want, &exe, &ExecPlan::current()).to_string(),
        (Err(e), _) => format!("current_exe: {e}"),
        (_, Err(e)) => e.to_string(),
    };
    let line = format!("refused: step 8: rollback to {}: {refused}\n", bak.display());
    let _ = std::io::stderr().write_all(line.as_bytes());
    std::process::exit(1);
}

/// a139 §S14 step 7's signed `whoami` cap, during which the socket is served read-only.
const WHOAMI_CAP: Duration = Duration::from_secs(10);
/// How long a read-only stage client may take to accept an answer.
const STAGE_WRITE_CAP: Duration = Duration::from_millis(300);
/// Socket connections served at once.
const MAX_CONNS: usize = 16;

/// Serve the handed-over socket read-only until the signed `whoami` passes. On `Err` every
/// connection and inspector this opened on the calling thread is closed, and the caller still
/// has to drop [`Step7`] before [`step8`]. A `whoami` past its cap is left running: it holds
/// only a read-only journal and its own bus connection, and the rollback's exec ends it.
fn whoami_stage(p: &Step7) -> Result<Vec<Staged>, String> {
    let open_probe = p.set.inspector_opener();
    let mut service = ReadOnly::new(p.set.open_inspector()?);
    let (done, signal) = UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    let (answer_tx, answer_rx) = mpsc::channel();
    let (verdict_tx, verdict_rx) = mpsc::channel();
    std::thread::spawn(move || {
        plasma_core_sidecar::fault::pause("whoami-delay");
        let r = plasma_core_sidecar::fault::fail("fail-whoami")
            .and_then(|()| open_probe())
            .and_then(|mut probe| probe.preflight_whoami().map_err(|e| format!("{e:?}")));
        let _ = answer_tx.send(r);
    });
    std::thread::spawn(move || {
        let v = answer_rx
            .recv_timeout(WHOAMI_CAP)
            .unwrap_or_else(|e| Err(format!("no answer: {e}")));
        let _ = verdict_tx.send(v);
        // Hanging up is what ends the stage, so the verdict is sent first.
        drop(signal);
    });
    let staged = quiesce::serve_stage(&mut service, &p.listen, &done, MAX_CONNS, STAGE_WRITE_CAP)
        .map_err(|e| format!("the read-only stage: {e}"))?;
    verdict_rx
        .recv()
        .map_err(|e| format!("whoami verdict: {e}"))?
        .map_err(|e| format!("whoami: {e}"))?;
    Ok(staged)
}

fn run(a: &Argv, t: Transports, succ: Option<Successor>) -> Result<(), Fail> {
    let mut staged = Vec::new();
    let (set, mut signer, mut handed, carried, resumed) = match succ {
        None => {
            let set = resolved(a)?;
            let signer = set.open_signer().map_err(Fail::Usage)?;
            (set, signer, None, Vec::new(), None)
        }
        Some(s) => match step7(a, &t, s) {
            Ok(p) => {
                match whoami_stage(&p) {
                    Ok(s) => staged = s,
                    Err(why) => {
                        // Releases the writer lock and the listener before step 8.
                        drop(p);
                        step8(&why)
                    }
                }
                match &p.resume {
                    Some(r) => eprintln!(
                        "plasma-core-sidecar: resumed MCP {}, {} carried bytes",
                        r.protocol_version,
                        p.carried.len()
                    ),
                    None => eprintln!(
                        "plasma-core-sidecar: no MCP session handed over, {} carried bytes",
                        p.carried.len()
                    ),
                }
                (p.set, p.signer, Some(p.listen), p.carried, p.resume)
            }
            Err(why) => step8(&why),
        },
    };
    if handed.is_some() {
        // Step 7 passed, so there is no rollback left to protect: the deferred schema-2
        // migration runs now. A failure costs only the migration, which the next start retries.
        match plasma_core_sidecar::config::migrate_in_place(&settings::config_path(&set.home)) {
            Ok(m) => eprintln!("plasma-core-sidecar: step 7 passed; config migration: {m:?}"),
            Err(e) => eprintln!("plasma-core-sidecar: step 7 passed; config migration deferred: {e}"),
        }
    }
    // Core's values until Stage 1a returns them in the pickup response (S0.4).
    signer.lease_s = set.config.lease_s.unwrap_or(signer.lease_s);
    signer.max_deliveries = set.config.max_deliveries.unwrap_or(signer.max_deliveries);

    // The class every check-in carries until the agent declares another (client-api §3, D31).
    // A config string that is not a class token costs the class, not the start-up: `Health`
    // already holds `none`, so the complaint is logged and the sidecar runs.
    match settings::task_class(&set.config.classes) {
        Ok(c) => signer.set_task_class(c),
        Err(why) => eprintln!("plasma-core-sidecar: {why}"),
    }
    // Said at every start, not only at `init`: a sidecar whose pins are missing verifies
    // checkpoints against nothing, and every entry it stores stays provisional (§4.3.1, D33).
    eprintln!("plasma-core-sidecar: {}", set.finality_note());
    eprintln!(
        "plasma-core-sidecar: identity {}, class {}",
        set.id,
        if signer.health().task_class.is_empty() {
            TASK_CLASS_NONE
        } else {
            &signer.health().task_class
        }
    );

    // client-api §4.2: a restart reconciles what the last one left. A bus that will not answer
    // must not stop the sidecar from serving the journal (A4.7), so this is logged, not fatal.
    match signer.recover() {
        Ok(r) => {
            eprintln!(
                "plasma-core-sidecar: recovered (abandoned {}, flushed {}, refused {}, acks pending {})",
                r.abandoned.len(),
                r.flushed,
                r.refused.len(),
                r.acks_pending
            );
            if let Some(b) = &r.bus_behind {
                eprintln!(
                    "plasma-core-sidecar: warning: txn {} the bus counts {} of our envelopes, the journal {}, and nothing is pending",
                    hex::encode(b.txn),
                    b.bus_seq,
                    b.journal_seq
                );
            }
            if let Some(a) = &r.bus_ahead {
                plasma_core_sidecar::tools::warn_ahead(a);
            }
            if let Some(n) = r.bus_ahead_unreadable {
                plasma_core_sidecar::tools::warn_ahead_unreadable(n);
            }
            if r.bad_note_removed {
                eprintln!("plasma-core-sidecar: warning: a resync_bus_behind note that names no txn was removed");
            }
        }
        Err(e) => eprintln!("plasma-core-sidecar: recover deferred: {e}"),
    }

    let listener = match (handed.take(), &t.socket) {
        (Some(l), _) => Some(l),
        (None, Some(p)) => Some(socket::bind(p).map_err(|e| Fail::Refused(format!("socket {}: {e}", p.display())))?),
        (None, None) => None,
    };
    // What the path pointed at when we bound it, so shutdown cannot unlink a successor's live
    // socket (R4 finding 8).
    let bound = t.socket.as_ref().and_then(|p| socket::ident(p).ok());

    // Duplicates of the writer lock and the listener for a self-update to hand over. Without
    // both there is no update, and `sidecar.update` says so.
    let lock_dup = signer.journal().writer_lock().and_then(|b| b.try_clone_to_owned().ok());
    let mcp_session: Arc<Mutex<Option<McpResume>>> = Arc::new(Mutex::new(resumed));
    let mut service = Service::new(signer);
    let (jobs, rx) = mpsc::channel::<Job>();

    // Every transport reads through one gate, so a self-update can stop them in the order step
    // 5 needs (a139 T3-d2a). The stdio lane's buffer starts as the carry, if one was handed over.
    let gate = Arc::new(Gate::new(t.stdio.then_some(carried)));
    // M1: with no stdio lane, a dead accept loop leaves a process nobody can reach.
    let accept_failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let socket_only = !t.stdio;
    if t.stdio {
        let jobs = jobs.clone();
        let g = gate.clone();
        let session = mcp_session.clone();
        std::thread::spawn(move || {
            // Whoever launched us on stdio owns our lifetime, so EOF on stdin is the shutdown
            // signal and it is sent, not inferred (D32). `serve` returns on EOF as well as on
            // error, and both mean the same thing here: there is no MCP client any more.
            let stop = jobs.clone();
            let mut proxy = Proxy::new(jobs);
            proxy.session = Some(session);
            let out = std::io::stdout();
            // A successor's gate already holds what the old process had buffered, so that is
            // read first and then stdin where the old reader stopped (a139 step 7): the client
            // sees one unbroken stream.
            if let Err(e) = quiesce::serve_gated(&g, Lane::Stdio, &mut proxy, &std::io::stdin(), out.lock()) {
                eprintln!("plasma-core-sidecar: stdio ended: {e}");
            }
            let _ = stop.send(Job::Stop);
        });
        eprintln!("plasma-core-sidecar: MCP on stdio");
    }
    if let Some(l) = listener {
        let jobs = jobs.clone();
        let g = gate.clone();
        let ctx = match (lock_dup, l.try_clone()) {
            (Some(lock), Ok(listen)) => Some(Arc::new(UpdateCtx {
                gate: gate.clone(),
                jobs: jobs.clone(),
                listen,
                lock,
                mcp: mcp_session.clone(),
                home: set.home.clone(),
            })),
            _ => {
                eprintln!("plasma-core-sidecar: warning: no lock or listener duplicate; sidecar.update is off");
                None
            }
        };
        let accept_failed = accept_failed.clone();
        std::thread::spawn(move || {
            // Bounded concurrency (R4 finding 7). A thread per connection with no ceiling is
            // several megabytes of stack per caller for anything able to open the socket, and
            // the calls serialise at the signer thread anyway, so concurrency past a handful
            // buys nothing. Over the cap the connection is closed at once rather than queued:
            // a caller that is told no can retry, one left hanging cannot tell.
            let live = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            for c in staged {
                use std::sync::atomic::Ordering;
                live.fetch_add(1, Ordering::SeqCst);
                let jobs = jobs.clone();
                let live = live.clone();
                let g = g.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let mut proxy = Proxy::new(jobs);
                    proxy.update = ctx;
                    if let Err(e) = quiesce::serve_staged(&g, &mut proxy, &c) {
                        eprintln!("plasma-core-sidecar: socket connection ended: {e}");
                    }
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
            let accepted = quiesce::accept_gated(&g, &l, |conn| match conn {
                Ok(stream) => {
                    use std::sync::atomic::Ordering;
                    if live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
                        live.fetch_sub(1, Ordering::SeqCst);
                        eprintln!("plasma-core-sidecar: {MAX_CONNS} connections already open; refusing one");
                        drop(stream);
                        return;
                    }
                    let jobs = jobs.clone();
                    let live = live.clone();
                    let g = g.clone();
                    let ctx = ctx.clone();
                    std::thread::spawn(move || {
                        let mut proxy = Proxy::new(jobs);
                        proxy.update = ctx;
                        if let Err(e) = quiesce::serve_gated(&g, Lane::Socket, &mut proxy, &stream, &stream) {
                            eprintln!("plasma-core-sidecar: socket connection ended: {e}");
                        }
                        live.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(e) => eprintln!("plasma-core-sidecar: accept failed: {e}"),
            });
            // `accept_gated` only ever returns on a failure.
            if let Err(e) = accepted {
                eprintln!("plasma-core-sidecar: accept loop ended: {e}");
            }
            if socket_only {
                accept_failed.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = jobs.send(Job::Stop);
            }
        });
        eprintln!(
            "plasma-core-sidecar: socket at {}",
            t.socket.as_ref().unwrap().display()
        );
    }
    // One ticker for every period: `tick` asks each one whether it is due, so the check-in's
    // 60 s and the refresh's 10 min cannot drift apart and a tick with nothing due makes no bus
    // call at all (D29, D31). It ends when the signer thread does, because the send fails.
    {
        let jobs = jobs.clone();
        std::thread::spawn(move || {
            let period = std::time::Duration::from_secs(TICK_PERIOD_S as u64);
            loop {
                std::thread::sleep(period);
                if jobs.send(Job::Tick).is_err() {
                    return;
                }
            }
        });
    }

    // This thread, and only this thread, touches the signer.
    drop(jobs);
    let mut said: Option<Status> = None;
    while let Ok(job) = rx.recv() {
        match job {
            Job::Call {
                method,
                params,
                quiet,
                reply,
            } => {
                let answer = service.call_from(&method, params, quiet);
                let _ = reply.send(answer);
            }
            Job::JournalIdle { reply } => {
                let idle = service
                    .signer
                    .journal()
                    .open_txns()
                    .map(|v| v.is_empty())
                    .unwrap_or(false);
                let _ = reply.send(idle);
            }
            Job::Tick => said = report(service.tick(), said),
            Job::Stop => break,
        }
    }
    if let (Some(p), Some(bound)) = (&t.socket, bound) {
        socket::remove_if_ours(p, bound);
    }
    if accept_failed.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(Fail::Refused(
            "the socket accept loop ended; nothing can reach this process".into(),
        ));
    }
    Ok(())
}

/// Log what a tick did, and return the status to compare the next one against.
///
/// Trouble is always logged — it is the only place a failed check-in or self-watch is visible,
/// since a tick has no caller to fail. Success is logged only when it is news: the status it
/// checked in with when that changed, and the housekeeping counts when they are not zero. A
/// line a minute saying "still idle" would bury the lines that matter.
fn report(up: Upkeep, said: Option<Status>) -> Option<Status> {
    for t in &up.trouble {
        eprintln!("plasma-core-sidecar: tick: {t}");
    }
    if up.flushed > 0 || up.acks_settled > 0 {
        eprintln!(
            "plasma-core-sidecar: tick: flushed {}, acks settled {}",
            up.flushed, up.acks_settled
        );
    }
    // §9.6: an admin has acted on our own chain. `tick` has already halted the signer; this is
    // the only line that says why, so it is logged every tick that sees it, not once.
    match &up.self_watch {
        Some(plasma_core_client::registry_view::SelfWatch::StopSigning(op)) => {
            eprintln!("plasma-core-sidecar: self-watch says stop signing: an admin {op:?} is on our chain");
        }
        // F-238: not sticky; signing resumes on the tick that sees an admin reactivate
        Some(plasma_core_client::registry_view::SelfWatch::Paused) => {
            eprintln!("plasma-core-sidecar: self-watch says paused: an admin suspend is on our chain");
        }
        _ => {}
    }
    match up.checked_in {
        Some(s) if Some(s) != said => {
            eprintln!("plasma-core-sidecar: checked in as {}", s.as_str());
            Some(s)
        }
        Some(s) => Some(s),
        None => said,
    }
}

/// Exactly `n` positional arguments, or a usage error naming what was expected.
fn only(a: &Argv, n: usize, want: &str) -> Result<(), Fail> {
    if a.positional.len() == n {
        return Ok(());
    }
    Err(Fail::Usage(format!("expected {want}")))
}

fn split(args: Vec<String>, extra_values: &[&str], switches: &[&str]) -> Result<Argv, Fail> {
    let mut values: Vec<&str> = Flags::VALUE_FLAGS.to_vec();
    values.extend_from_slice(extra_values);
    settings::split(args.into_iter(), &values, switches).map_err(Fail::Usage)
}

/// The settings every bus-facing command needs, resolved once.
fn resolved(a: &Argv) -> Result<Settings, Fail> {
    let home = settings::home_of(a).map_err(Fail::Usage)?;
    Settings::resolve(home, &Flags::of(a).map_err(Fail::Usage)?).map_err(Fail::Usage)
}

fn dispatch(cmd: &str, args: Vec<String>, succ: Option<Successor>) -> Result<(), Fail> {
    match cmd {
        "init" => {
            let a = split(args, &[], &[])?;
            only(&a, 0, "no arguments beside the flags")?;
            admin::init(&a)
        }
        "enrol" => {
            let which = args.first().cloned().unwrap_or_default();
            let rest = args.into_iter().skip(1).collect::<Vec<_>>();
            match which.as_str() {
                "request" => {
                    let a = split(rest, &["att", "out", "ts"], &[])?;
                    only(&a, 0, "enrol request [--att FILE] [--out FILE] [--ts UNIX]")?;
                    admin::enrol_request(&a)
                }
                "submit" => {
                    let a = split(rest, &[], &[])?;
                    only(&a, 1, "enrol submit <entry.cbor>")?;
                    admin::enrol_submit(&a, &a.positional[0].clone())
                }
                other => Err(Fail::Usage(format!("enrol {other:?}: say request or submit"))),
            }
        }
        "run" => {
            let parsed = split(args, &["socket"], &["mcp-stdio"]).and_then(|a| {
                only(&a, 0, "no arguments beside the flags")?;
                let t = transports(&a)?;
                Ok((a, t))
            });
            match parsed {
                Ok((a, t)) => run(&a, t, succ),
                // A successor that refuses the argv it was started with (a flag renamed or
                // removed since the old binary) is a step 7 failure, not a usage error: the
                // old binary takes that argv back (red-keep T3-b.4b MUST-1). Dropping `succ`
                // closes the adopted fds first.
                Err(Fail::Usage(m) | Fail::Refused(m)) if succ.is_some() => {
                    drop(succ);
                    step8(&format!("this binary refuses the run argv: {m}"))
                }
                Err(e) => Err(e),
            }
        }
        "decode" => {
            let a = split(args, &[], &["body"])?;
            only(&a, 1, "decode <message.cbor> [--body]")?;
            admin::decode(&a, &a.positional[0].clone())
        }
        "verify" => {
            let a = split(args, &[], &[])?;
            only(&a, 1, "verify <message.cbor>")?;
            admin::verify(&a, &a.positional[0].clone())
        }
        "selfcheck" => {
            let a = split(args, &[plasma_core_sidecar::selfcheck::MCP_RESUME_FLAG], &[])?;
            only(&a, 0, "selfcheck [--mcp-resume JSON]")?;
            plasma_core_sidecar::selfcheck::selfcheck(&a)
        }
        #[cfg(not(target_os = "linux"))]
        "self-update" => Err(Fail::Refused(plasma_core_sidecar::update::NOT_ON_THIS_OS.into())),
        #[cfg(target_os = "linux")]
        "self-update" => {
            let a = split(args, &["socket", "file", "sha256", "version"], &["rollback"])?;
            only(
                &a,
                0,
                "self-update --socket PATH --file NEW --sha256 HEX --version V [--rollback]",
            )?;
            let need = |k: &str| a.flag(k).ok_or_else(|| Fail::Usage(format!("self-update needs --{k}")));
            let params = serde_json::json!({
                "file": need("file")?, "sha256": need("sha256")?, "version": need("version")?,
                "rollback": a.has("rollback"),
            });
            let sock = PathBuf::from(need("socket")?);
            match plasma_core_sidecar::update::client(&sock, &params, 6, std::time::Duration::from_secs(5)) {
                Ok(plasma_core_sidecar::update::Outcome::HandedOver) => {
                    println!("self-update: the sidecar closed the connection: it has exec'd the new binary");
                    Ok(())
                }
                Ok(plasma_core_sidecar::update::Outcome::Refused(m)) => Err(Fail::Refused(m)),
                Err(m) => Err(Fail::Refused(m)),
            }
        }
        "status-set" => {
            let a = split(args, &["socket"], &[])?;
            let want = "status-set --socket PATH <working|idle|blocked> [<ref>]";
            if !(1..=2).contains(&a.positional.len()) {
                return Err(Fail::Usage(format!("expected {want}")));
            }
            let sock = a
                .flag("socket")
                .ok_or_else(|| Fail::Usage("status-set needs --socket".into()))?;
            let r = a.positional.get(1).map(String::as_str).unwrap_or("");
            plasma_core_sidecar::status::client(&PathBuf::from(sock), &a.positional[0], r).map_err(Fail::Refused)
        }
        "clear-halt" => {
            let a = split(args, &["by"], &[])?;
            only(&a, 0, "clear-halt --by NAME")?;
            admin::clear_halt(&a)
        }
        other => Err(Fail::Usage(format!("unknown command {other:?}"))),
    }
}

fn main() {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    let cmd = if argv.is_empty() { String::new() } else { argv.remove(0) };
    plasma_core_sidecar::readback::init();
    // A `t3-faults` build refuses a bad PLASMA_CORE_T3_FAULT before anything runs; a no-op otherwise.
    plasma_core_sidecar::fault::check_env();
    // a139 step 7 starts here, ahead of everything else, while this is the only thread.
    let succ = if cmd == "run" {
        successor()
    } else {
        let set: Vec<&str> = selfupdate::HANDOVER_ENV
            .into_iter()
            .filter(|v| std::env::var_os(v).is_some())
            .collect();
        if !set.is_empty() {
            // Only `run` is a successor start; anything else ignores the handover. Say so, so
            // a supervisor that execs the wrong subcommand does not look like a silent pass.
            eprintln!(
                "plasma-core-sidecar: warning: {cmd:?} is not `run`; ignoring {}",
                set.join(", ")
            );
        }
        None
    };
    match cmd.as_str() {
        "version" => println!(
            "plasma-core-sidecar {} source {} (MCP {})",
            env!("CARGO_PKG_VERSION"),
            plasma_core_sidecar::readback::SOURCE_SHA,
            plasma_core_sidecar::PROTOCOL_VERSION
        ),
        "help" | "--help" | "-h" => println!("{USAGE}"),
        _ => match dispatch(&cmd, argv, succ) {
            Ok(()) => {}
            // §4.3: a refusal or a failed verdict is `1` and says why; a usage error is `2` and
            // shows the usage. Nothing else exits non-zero, so a caller can tell "I asked
            // wrongly" from "the answer is no".
            Err(Fail::Refused(m)) => {
                let _ = std::io::stderr().write_all(format!("refused: {m}\n").as_bytes());
                std::process::exit(1);
            }
            Err(Fail::Usage(m)) => {
                let _ = std::io::stderr().write_all(format!("plasma-core-sidecar: {m}\n\n{USAGE}\n").as_bytes());
                std::process::exit(2);
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line a minute saying "still idle" would bury the lines that matter, so `report` only
    /// hands back a status when it has changed — and never swallows a status it did not print.
    #[test]
    fn a_tick_remembers_the_status_it_last_announced() {
        let idle = Upkeep {
            checked_in: Some(Status::Idle),
            ..Upkeep::default()
        };
        let said = report(idle, None);
        assert_eq!(said, Some(Status::Idle));

        let working = Upkeep {
            checked_in: Some(Status::Working),
            ..Upkeep::default()
        };
        assert_eq!(report(working, said), Some(Status::Working));

        // A tick with nothing due does not forget what the last one said.
        assert_eq!(report(Upkeep::default(), Some(Status::Working)), Some(Status::Working));
    }

    #[test]
    fn a_deleted_marker_is_stripped_from_the_exe_path() {
        assert_eq!(
            strip_deleted(PathBuf::from("/opt/plasma-core/plasma-core-sidecar (deleted)")),
            PathBuf::from("/opt/plasma-core/plasma-core-sidecar")
        );
        assert_eq!(
            strip_deleted(PathBuf::from("/opt/plasma-core/plasma-core-sidecar")),
            PathBuf::from("/opt/plasma-core/plasma-core-sidecar")
        );
    }
}
