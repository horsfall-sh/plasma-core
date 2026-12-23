// SPDX-License-Identifier: AGPL-3.0-only

//! `plasma-core-console` — serve the read-only console over HTTP.
//!
//! The console identity is supplied by flag (`--name`, `--identity`), so moving from a locally
//! bootstrapped auditor to an identity enrolled on the cluster is a change of flags, not of code.

use plasma_core_client::enrol_request::EnrolRequest;
use plasma_core_client::keys::Keys;
use plasma_core_console::api::{ApiError, Console, KeyPin};
use plasma_core_console::asks::AskSource;
use plasma_core_console::calls::{OldDoor, RUN_WINDOW, Run};
use plasma_core_console::feed::{Feed, Place};
use plasma_core_console::http::{self, Reply, Request, Response};
use plasma_core_console::index::{Index, Live, REFRESH_PAGES, verify_page};
use plasma_core_console::reels;
use plasma_core_proto::checkpoint::parse_verifier_key;
use plasma_core_proto::registry::seeds_from_master;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
plasma-core-console — the read-only plasma-core console

  plasma-core-console serve --bus <url> --bus-id <id> --name <identity> --identity <file> \\
      --ledger-pk <hex|file> [--checkpoint-key <name+id+b64>]... [--witness-key <...>]... \\
      [--listen 127.0.0.1:8088] [--web console/web] [--web-ui console/web-ui] \\
      [--run-window-s <s>] [--builder <name>]

  --identity <file>   32-byte identity master as 64 hex chars (what `plasma-core-smoke bootstrap`
                      writes as auditor-master.hex, or the console master enrolled on the bus).
  --ledger-pk         the bus's pinned ledger public key: 32 bytes of hex, or a file holding it.
  --web-ui            the Leptos CSR build, served at /ui/ (console/build-ui.sh writes it). The
                      hand-written v0 reader stays at /; a missing build is a message, not a 404.
  --checkpoint-key    a C2SP verifier key, repeatable. Without one the browser cannot check the
                      checkpoint's signature and will say so rather than show it as good.
  --witness-key       a pinned witness key, repeatable. A checkpoint is WITNESSED only with at
                      least one; with none it is shown as unwitnessed, never as verified.
  --run-window-s      the parallel run's window in seconds, above 0 (default 604800, a week).
  --builder <name>    the identity the Factory screen's K4a and K4b count as the builder
                      (default: builder). A deployment names its own here.

  plasma-core-console enrol-request --bus-id <id> --name <identity> --identity <file> \\
      [--out <file>] [--ts <unix>]

Writes the subject half of an enrol entry for the console's own master, so an identity that was
generated inside the cluster can be enrolled without the master ever leaving the pod that holds
it. Public halves only; the seed is read and never printed.

  --out <file>        where to write the CBOR request (default: stdout is NOT used -- a path is
                      required to be explicit about what is being created).
  --ts <unix>         override the signing time. The PoP binds `ts`, so a request cannot be
                      re-dated: a stale one is re-made from the same master, which is why minting
                      the master and minting the request are separate steps.

Only four bus ops are reachable from this process: ledger_get, registry_get, verify, options.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let r = match args[0].as_str() {
        "serve" => serve(&args[1..]),
        "enrol-request" => enrol_request(&args[1..]),
        other => {
            eprintln!("plasma-core-console: unknown command {other:?}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("plasma-core-console: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Flags, parsed strictly: an unknown flag is an error, because a mistyped `--witness-key` that
/// was silently dropped would downgrade a witnessed checkpoint to an unwitnessed one and the
/// operator would never be told. (Unknown *query parameters*, on a request the browser makes, are
/// a different matter and are ignored — see `http::Request::query`.)
/// Every flag `serve` accepts, in one place. `flags` rejects anything absent from these lists
/// outright, so they and the Deployment's container args are a single contract — a flag the
/// manifest passes but a list omits is a crashloop before the port is bound, not a warning. That
/// is how `--expected` was found, after it had already shipped. The test at the bottom of this
/// file reads the real manifest and holds the two sides together.
const SERVE_MULTI: [&str; 2] = ["--checkpoint-key", "--witness-key"];
const SERVE_SINGLE: [&str; 16] = [
    "--asks-dir",
    "--plugins",
    "--bus",
    "--bus-id",
    "--name",
    "--identity",
    "--ledger-pk",
    "--listen",
    "--web",
    "--web-ui",
    "--expected",
    "--callers",
    "--old-door",
    "--reels-fixture",
    "--run-window-s",
    "--builder",
];

fn flags(argv: &[String], single: &[&str], multi: &[&str]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut i = 0;
    while i < argv.len() {
        let k = argv[i].as_str();
        if !multi.contains(&k) && !single.contains(&k) {
            return Err(format!("unknown flag {k:?}"));
        }
        let v = argv.get(i + 1).ok_or_else(|| format!("{k} needs a value"))?;
        if single.contains(&k) && out.contains_key(k) {
            return Err(format!("{k} given twice"));
        }
        out.entry(k.to_string()).or_default().push(v.clone());
        i += 2;
    }
    Ok(out)
}

fn one(f: &BTreeMap<String, Vec<String>>, k: &str) -> Result<String, String> {
    f.get(k)
        .and_then(|v| v.first())
        .cloned()
        .ok_or_else(|| format!("{k} is required"))
}

/// A hex value given directly or in a file. Trailing newlines are tolerated; nothing else is.
fn hex32(spec: &str, what: &str) -> Result<[u8; 32], String> {
    let raw = if Path::new(spec).is_file() {
        fs::read_to_string(spec).map_err(|e| format!("{what}: {spec}: {e}"))?
    } else if spec.contains('/') {
        // It was meant as a path and there is nothing there. Without this arm the path string
        // falls through to the hex decoder and the error is "not hex", which sends you looking
        // at the value instead of at the mount -- in the cluster the real cause is a Secret
        // that did not mount, and that is the message this has to give.
        return Err(format!(
            "{what}: {spec}: no such file (a path was given; nothing is mounted there)"
        ));
    } else {
        spec.to_string()
    };
    let raw = raw.trim();
    let b = hex::decode(raw).map_err(|_| format!("{what}: not hex"))?;
    b.try_into().map_err(|_| format!("{what}: not 32 bytes"))
}

fn keypins(f: &BTreeMap<String, Vec<String>>, k: &str) -> Result<Vec<KeyPin>, String> {
    let mut out = Vec::new();
    for s in f.get(k).map(|v| v.as_slice()).unwrap_or(&[]) {
        let known = parse_verifier_key(s).map_err(|e| format!("{k}: {e}"))?;
        out.push(KeyPin {
            name: known.name,
            pubkey: hex::encode(known.pubkey),
            sig_type: known.sig_type,
        });
    }
    Ok(out)
}

fn serve(argv: &[String]) -> Result<(), String> {
    let f = flags(argv, &SERVE_SINGLE, &SERVE_MULTI)?;
    let bus = one(&f, "--bus")?;
    let bus_id = one(&f, "--bus-id")?;
    let name = one(&f, "--name")?;
    let identity = one(&f, "--identity")?;
    let ledger_pk = hex32(&one(&f, "--ledger-pk")?, "--ledger-pk")?;
    let listen = f
        .get("--listen")
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:8088".to_string());
    let web = PathBuf::from(
        f.get("--web")
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_else(|| "console/web".to_string()),
    );
    let web_ui = PathBuf::from(
        f.get("--web-ui")
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_else(|| "console/web-ui".to_string()),
    );
    // The roster the operator expects to see on the bus one day. It is deliberately NOT in this
    // binary: agents are added by whoever administers the cluster, and a new name must not need a
    // console rebuild. In the cluster this path is a ConfigMap key.
    let expected = PathBuf::from(
        f.get("--expected")
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_else(|| "/etc/plasma-core-console/expected-roster".to_string()),
    );

    // The parallel run's two inputs. Neither is in this binary and neither comes from the bus:
    // the callers that must move are named by whoever administers the move, and the old door's
    // counts by whoever runs the service behind it. Absent files are the normal case.
    let path_flag = |name: &str, default: &str| {
        PathBuf::from(
            f.get(name)
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_else(|| default.to_string()),
        )
    };
    let run = RunFiles {
        callers: path_flag("--callers", "/etc/plasma-core-console/expected-callers"),
        old_door: path_flag("--old-door", "/etc/plasma-core-console/old-door.json"),
        window_s: match f.get("--run-window-s").and_then(|v| v.first()) {
            None => RUN_WINDOW,
            Some(s) => run_window(s)?,
        },
    };

    // Reels, fixture step: a JSON file of message records. Absent is the normal case; the
    // decrypt path replaces it once the auditor-sealing spec is frozen.
    let reels_fixture = f.get("--reels-fixture").and_then(|v| v.first()).map(PathBuf::from);
    let builder = match f.get("--builder").and_then(|v| v.first()) {
        Some(b) if !b.is_empty() => b.clone(),
        Some(_) => return Err("--builder must name an identity".to_string()),
        None => plasma_core_console::index::BUILDER.to_string(),
    };

    let master = hex32(&identity, "--identity")?;
    let (sig_seed, _kem_seed) = seeds_from_master(&master);
    let sk = ed25519_dalek::SigningKey::from_bytes(&sig_seed);

    let checkpoint_keys = keypins(&f, "--checkpoint-key")?;
    let witness_keys = keypins(&f, "--witness-key")?;

    let console = Console::new(
        &bus,
        &bus_id,
        &name,
        sk,
        ledger_pk,
        checkpoint_keys.clone(),
        witness_keys.clone(),
    );

    let listener = TcpListener::bind(&listen).map_err(|e| format!("listen {listen}: {e}"))?;
    println!("plasma-core-console: http://{listen} -> bus {bus} (bus {bus_id}) as {name}");
    println!(
        "  pinned: ledger key {}…, {} checkpoint key(s), {} witness key(s){}",
        &hex::encode(ledger_pk)[..12],
        checkpoint_keys.len(),
        witness_keys.len(),
        if witness_keys.is_empty() {
            " — checkpoints will read UNWITNESSED"
        } else {
            ""
        }
    );
    println!("  ops: ledger_get, registry_get, verify. Read-only by construction.");
    let roster = expected_roster(&expected);
    println!(
        "  expected roster: {}",
        if roster.configured {
            format!("{} name(s) from {}", roster.expected.len(), roster.source)
        } else {
            format!("none in place at {} — the console will say so", roster.source)
        }
    );

    let ui = ui_assets(&web_ui);
    println!(
        "  /     hand-written v0 reader ({})\n  /ui/  Leptos CSR reader ({})",
        web.display(),
        if ui.is_empty() {
            "not built — console/build-ui.sh".to_string()
        } else {
            format!("{} files from {}", ui.len(), web_ui.display())
        }
    );

    // A-132: the asks the One ask view picks from, through one adapter (two files a ConfigMap
    // mounts). Absent is the normal case before the list is set up, and answers "no source".
    let asks = plasma_core_console::asks::FileSource::new(path_flag("--asks-dir", "/etc/plasma-core-console/asks"));
    let plugins = plugins(f.get("--plugins").and_then(|v| v.first()).map(String::as_str))?;
    let sources = Sources {
        expected,
        run,
        reels_fixture,
        asks,
        plugins,
    };
    started();
    let mut live = Live::default();
    live.index.set_builder(builder.clone());
    let reader = Reader {
        console,
        live,
        web,
        ui,
        sources,
        builder,
        faults: http::refused().faults,
    };
    http::serve_events(listener, http::Pace::default(), reader).map_err(|e| e.to_string())
}

/// The console as its server sees it: the routes, and between requests the live feed.
struct Reader {
    console: Console,
    live: Live,
    web: PathBuf,
    ui: BTreeMap<String, (PathBuf, &'static str)>,
    sources: Sources,
    builder: String,
    /// The faults counted when the fold was last known whole.
    faults: u64,
}

impl Reader {
    /// A request, a tick or a stream that ended in a fault may have left the fold half
    /// changed. Nothing half changed is served: the ledger is folded again from its first
    /// entry. The feed is kept, so the pages that are open keep their places.
    fn whole(&mut self) {
        let seen = http::refused().faults;
        if seen != self.faults {
            self.faults = seen;
            let mut feed = std::mem::take(&mut self.live.feed);
            feed.restarted();
            self.live = Live::default();
            self.live.index.set_builder(self.builder.clone());
            self.live.feed = feed;
        }
    }
}

impl http::Host<Place> for Reader {
    fn answer(&mut self, req: Request) -> Reply<Place> {
        self.whole();
        if req.method == "GET" && req.path == LIVE {
            return match live_place(&self.live.feed, &req) {
                Ok(place) => Reply::Events(place),
                Err(e) => Reply::Whole(err_response(e)),
            };
        }
        Reply::Whole(route(
            &mut self.console,
            &mut self.live,
            &self.web,
            &self.ui,
            &self.sources,
            req,
        ))
    }

    /// Once a second while a page is open on [`LIVE`]: look for new entries. An error is not
    /// news for a stream. The views carry it (`refresh_error`), and a page's health step shows
    /// a bus that is away.
    fn tick(&mut self) {
        self.whole();
        let _ = refresh(&mut self.console, &mut self.live);
    }

    fn frames(&mut self, place: &mut Place) -> Vec<u8> {
        self.live.feed.frames(place).into_bytes()
    }
}

/// The live feed (A-258 section 6): server-sent events of the same body-free entry views the
/// ledger route serves, each under its ledger index. Read only, as every route here.
const LIVE: &str = "/api/live";

/// Where a page that connects to [`LIVE`] starts: after the last ledger index it drew, which
/// it names as `?after=`. A page that names none starts at the head.
fn live_place(feed: &Feed, req: &Request) -> Result<Place, ApiError> {
    Ok(feed.open(q_u64_strict(req, "after")?))
}

/// When this process started serving, in Unix seconds. A console that was stopped and started
/// again has a later time here, so a reader can tell "it stayed up" from "it came back".
fn started() -> i64 {
    static STARTED: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *STARTED.get_or_init(now)
}

/// `/api/health`: the bus as measured now, and this console's own start time.
#[derive(serde::Serialize)]
struct HealthAnswer {
    #[serde(flatten)]
    health: plasma_core_console::api::Health,
    started: i64,
}

/// What this console itself refused or doubted since it started. None of it is in the ledger:
/// these are requests that never reached the bus, and changes of the ledger behind the fold.
#[derive(serde::Serialize)]
struct ConsoleRefusals {
    /// Requests answered 400, and requests that ended in a fault and were answered 500. The
    /// page shows the two as one line, "bad request".
    #[serde(flatten)]
    http: http::Refused,
    /// Times the ledger got shorter or was replaced behind the fold (A-258, finding 39).
    ledger_changes: u64,
}

fn err_response(e: ApiError) -> Response {
    let status = e.status();
    Response::json(
        status,
        serde_json::to_string(&e).unwrap_or_else(|_| "{\"code\":\"internal\"}".into()),
    )
}

fn ok_json<T: serde::Serialize>(v: &T) -> Response {
    match serde_json::to_string(v) {
        Ok(s) => Response::json(200, s),
        Err(e) => err_response(ApiError::new("internal", e.to_string())),
    }
}

/// The "expected on the bus" roster, as the console serves it to the page.
#[derive(serde::Serialize)]
struct ExpectedRoster {
    /// False when no roster file is in place. The page then says so instead of showing an empty
    /// list, which would read as "nobody is expected" -- a different claim entirely.
    configured: bool,
    source: String,
    expected: Vec<ExpectedName>,
    /// Lines that are neither a name, a comment nor blank. A typing slip drops a name from the
    /// list, so the page must be able to say that one was dropped.
    skipped: u64,
}

#[derive(serde::Serialize)]
struct ExpectedName {
    name: String,
    note: String,
}

/// Read the expected roster.
///
/// Read on every request rather than once at startup, on purpose: in the cluster this file is a
/// ConfigMap projection, and the kubelet updates it in place. Re-reading means a name added to the
/// ConfigMap appears on the console within the refresh interval, with no rollout and no restart --
/// which is the whole point of it not being in the binary. The file is a few hundred bytes.
///
/// The format is one name per line so that it can be hand-edited inside a ConfigMap without JSON
/// escaping: `name` then optional whitespace and a free-text note; `#` starts a comment.
/// Unparseable lines are skipped, never guessed at.
fn expected_roster(path: &Path) -> ExpectedRoster {
    let source = path.display().to_string();
    let Ok(text) = std::fs::read_to_string(path) else {
        return ExpectedRoster {
            configured: false,
            source,
            expected: Vec::new(),
            skipped: 0,
        };
    };
    let mut expected = Vec::new();
    let mut skipped = 0;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (name, note) = match line.split_once(char::is_whitespace) {
            Some((n, rest)) => (n, rest.trim()),
            None => (line, ""),
        };
        // A name here is a bus identity, by the protocol's own rule. Anything else can never
        // match a caller, so it is a malformed line and is counted, not passed on.
        if !plasma_core_proto::id::valid_id(name) {
            skipped += 1;
            continue;
        }
        expected.push(ExpectedName {
            name: name.to_string(),
            note: note.to_string(),
        });
    }
    expected.sort_by(|a, b| a.name.cmp(&b.name));
    expected.dedup_by(|a, b| a.name == b.name);
    ExpectedRoster {
        configured: true,
        source,
        expected,
        skipped,
    }
}

/// Static assets, by an exact allowlist. Not a path join of anything the caller sent: the console
/// serves four files and there is no traversal to get wrong.
fn asset(web: &Path, path: &str) -> Option<Response> {
    let (name, ct) = match path {
        "/" | "/index.html" => ("index.html", "text/html; charset=utf-8"),
        "/app.js" => ("app.js", "text/javascript; charset=utf-8"),
        "/style.css" => ("style.css", "text/css; charset=utf-8"),
        "/verify.wasm" => ("verify.wasm", "application/wasm"),
        _ => return None,
    };
    match fs::read(web.join(name)) {
        Ok(b) => Some(Response::bytes(200, ct, b)),
        Err(e) => Some(Response::text(
            404,
            &format!("{name} is not in {}: {e}\n", web.display()),
        )),
    }
}

/// The Leptos UI's assets, listed ONCE at startup and then served by exact name.
///
/// trunk hashes its output filenames, so a hard-coded allowlist like `asset()` above is not
/// possible for it. This keeps the property that actually matters: the caller's path is used as a
/// **map key**, never as a path component. Nothing a caller sends is ever joined onto a directory,
/// so there is still no traversal to get wrong. The listing is not recursive and only known media
/// types are admitted — a stray file in the dist directory is not servable just for being there.
fn ui_assets(dir: &Path) -> BTreeMap<String, (PathBuf, &'static str)> {
    let mut out = BTreeMap::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        if !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let path = e.path();
        let ct = match path.extension().and_then(|x| x.to_str()) {
            Some("html") => "text/html; charset=utf-8",
            Some("js") => "text/javascript; charset=utf-8",
            Some("css") => "text/css; charset=utf-8",
            Some("wasm") => "application/wasm",
            Some("json") => "application/json",
            Some("svg") => "image/svg+xml",
            Some("ico") => "image/x-icon",
            Some("woff2") => "font/woff2",
            _ => continue,
        };
        if let Some(name) = path.file_name().and_then(|x| x.to_str()) {
            out.insert(name.to_string(), (path.clone(), ct));
        }
    }
    out
}

fn ui_asset(ui: &BTreeMap<String, (PathBuf, &'static str)>, name: &str) -> Option<Response> {
    let (path, ct) = ui.get(name)?;
    let res = match fs::read(path) {
        Ok(b) => Response::bytes(200, ct, b),
        Err(e) => Response::text(404, &format!("{name}: {e}\n")),
    };
    Some(res.with_csp(http::UI_CSP))
}

/// A query parameter that must be a whole number *if it is present at all*.
///
/// `Request::q_u64` parses with `.ok()`, so `limit=abc` arrives as "absent" and the request
/// quietly answers a different question than it was asked. An unknown parameter is still
/// ignored (http.rs, protocol §7) -- but a known one with an unusable value is an error.
fn q_u64_strict(req: &Request, k: &str) -> Result<Option<u64>, ApiError> {
    match req.q(k) {
        None => Ok(None),
        Some(v) => v
            .parse()
            .map(Some)
            .map_err(|_| ApiError::new("bad_request", format!("ledger: {k} must be a whole number, got {v:?}"))),
    }
}

/// The half-open `[from, to)` range one `/api/ledger` request asks the bus for.
///
/// `to` is the exclusive end the protocol speaks (§12: `from < to <= from+256`); `limit` is the
/// count a human usually means. Both are accepted and **never both at once**: a request carrying
/// two different answers to "how many entries" used to be resolved by dropping `limit` on the
/// floor, so `?from=70&limit=5` returned twelve entries without complaint.
fn ledger_range(req: &Request) -> Result<(u64, u64), ApiError> {
    let from = q_u64_strict(req, "from")?.unwrap_or(0);
    let to = match (q_u64_strict(req, "to")?, q_u64_strict(req, "limit")?) {
        (Some(_), Some(_)) => {
            return Err(ApiError::new(
                "bad_request",
                "ledger: give either to (the exclusive end) or limit (a count), not both",
            ));
        }
        (Some(to), None) => to,
        (None, Some(limit)) => from.saturating_add(limit),
        (None, None) => from.saturating_add(plasma_core_console::api::DEFAULT_PAGE),
    };
    Ok((from, to))
}

/// Overview's answer: the statistics, and why they may be stale.
#[derive(serde::Serialize)]
struct OverviewAnswer {
    #[serde(flatten)]
    overview: plasma_core_console::index::Overview,
    /// Set when this request could not bring the index up to date. The numbers beside it are
    /// still true of what WAS folded (the receipt says how far that got); they are not current.
    /// A latched refusal stays here until the console restarts -- see `index::Live`.
    refresh_error: Option<ApiError>,
}

/// Brings the index up to date. The error, if any, goes out beside the numbers: see `Live`.
fn refresh(console: &mut Console, live: &mut Live) -> Option<ApiError> {
    let pins = console.pins();
    live.refresh(
        |from, to| console.ledger(from, to),
        |page| verify_page(&pins, page),
        REFRESH_PAGES,
    )
    .err()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `/api/overview[?smoke=1]`. Brings the index up to date, then answers anchored to THIS
/// request's clock, never to the newest entry.
fn overview(console: &mut Console, live: &mut Live, expected: &Path, req: &Request) -> OverviewAnswer {
    let refresh_error = refresh(console, live);
    let roster = expected_roster(expected);
    let names: Vec<String> = roster.expected.into_iter().map(|n| n.name).collect();
    let expected = roster.configured.then_some(names.as_slice());
    overview_answer(&live.index, now(), expected, req.q("smoke") == Some("1"), refresh_error)
}

/// What `/api/overview` answers from this index. A function of the index alone, so that the
/// served shape can be pinned by a test (`served_shape`).
fn overview_answer(
    index: &Index,
    now: i64,
    expected: Option<&[String]>,
    include_smoke: bool,
    refresh_error: Option<ApiError>,
) -> OverviewAnswer {
    OverviewAnswer {
        overview: index.overview(now, expected, include_smoke),
        refresh_error,
    }
}

/// Security's answer: the groups, and why they may be stale (as for Overview).
#[derive(serde::Serialize)]
struct SecurityAnswer {
    #[serde(flatten)]
    security: plasma_core_console::index::Security,
    console: ConsoleRefusals,
    refresh_error: Option<ApiError>,
}

/// `/api/security`. Every refusal the ledger records, grouped. No smoke switch: a refusal is a
/// finding whoever it came from.
fn security(console: &mut Console, live: &mut Live) -> SecurityAnswer {
    let refresh_error = refresh(console, live);
    let own = ConsoleRefusals {
        http: http::refused(),
        ledger_changes: live.ledger_changes(),
    };
    security_answer(&live.index, now(), own, refresh_error)
}

/// What `/api/security` answers from this index and this console's own counts (`served_shape`).
fn security_answer(
    index: &Index,
    now: i64,
    console: ConsoleRefusals,
    refresh_error: Option<ApiError>,
) -> SecurityAnswer {
    SecurityAnswer {
        security: index.security(now),
        console,
        refresh_error,
    }
}

/// What the console re-reads from disk on every request, so a file replaced in place is seen
/// without a restart.
struct Sources {
    /// The expected roster.
    expected: PathBuf,
    /// The parallel run's files.
    run: RunFiles,
    /// The Reels fixture; none is the normal case until auditor sealing lands.
    reels_fixture: Option<PathBuf>,
    /// Where asks come from (A-132).
    asks: plasma_core_console::asks::FileSource,
    /// The plugin views switched on (A-132).
    plugins: BTreeSet<&'static str>,
}

/// The console's core views (A-132): what every install has. Generic: nothing here names this
/// homelab's crew or its runs.
const CORE_VIEWS: [&str; 3] = ["communication", "ask", "permissions"];

/// The plugin views: useful here, not part of the core. Each can be switched off, and a switched
/// off plugin's routes answer 404 `plugin_off`, so the page and a direct call agree.
const PLUGINS: [&str; 4] = ["factory", "expected", "parallel-run", "spaces"];

/// Views kept reachable by URL and left out of navigation (A-132 audit). Soak and Stage 1 were
/// removed after QA's parity check: both read only copied files, never the bus.
const HIDDEN_VIEWS: [&str; 2] = ["ui", "export"];

/// `--plugins`: a comma list from [`PLUGINS`], or `none`. Absent means all of them, the
/// homelab's default. An unknown name refuses startup rather than switch nothing on quietly.
fn plugins(flag: Option<&str>) -> Result<BTreeSet<&'static str>, String> {
    let Some(flag) = flag else {
        return Ok(PLUGINS.into_iter().collect());
    };
    if flag.trim() == "none" {
        return Ok(BTreeSet::new());
    }
    let mut on = BTreeSet::new();
    for name in flag.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        match PLUGINS.iter().find(|p| **p == name) {
            Some(p) => {
                on.insert(*p);
            }
            None => {
                return Err(format!(
                    "--plugins: unknown plugin {name:?}; known: {}, or none",
                    PLUGINS.join(", ")
                ));
            }
        }
    }
    Ok(on)
}

/// The plugin an API path belongs to, if any.
fn plugin_of(path: &str) -> Option<&'static str> {
    match path {
        "/api/factory" => Some("factory"),
        "/api/expected" => Some("expected"),
        "/api/parallel-run" => Some("parallel-run"),
        "/api/spaces" | "/api/space" | "/api/space/history" => Some("spaces"),
        _ => None,
    }
}

#[derive(serde::Serialize)]
struct ViewsAnswer {
    core: [&'static str; 3],
    plugins: Vec<&'static str>,
    hidden: [&'static str; 2],
}

#[derive(serde::Serialize)]
struct LeakageAnswer {
    #[serde(flatten)]
    leakage: plasma_core_console::measure::Leakage,
    index: plasma_core_console::index::IndexState,
    refresh_error: Option<ApiError>,
}

/// `/api/leakage`: work that went round the typed path, per day and per agent. Counts only.
fn leakage(console: &mut Console, live: &mut Live) -> LeakageAnswer {
    let refresh_error = refresh(console, live);
    leakage_answer(&live.index, now(), refresh_error)
}

/// The leakage answer from the index as it stands. No bus and no clock of its own, so the
/// served shape can be pinned by a test (`served_shape`).
fn leakage_answer(index: &Index, now: i64, refresh_error: Option<ApiError>) -> LeakageAnswer {
    LeakageAnswer {
        leakage: index.leakage(now),
        index: index.state(),
        refresh_error,
    }
}

#[derive(serde::Serialize)]
struct AsksListAnswer {
    #[serde(flatten)]
    asks: plasma_core_console::asks::AsksAnswer,
    /// Sends whose transaction came past the index's cap: the counts below leave them out.
    sends_left_out: u64,
    /// Asks named only on message labels and not shown: past `asks::LABEL_ASKS_MAX`.
    label_asks_more: u64,
    index: plasma_core_console::index::IndexState,
    refresh_error: Option<ApiError>,
}

/// `/api/asks`: the picker. Every listed ask, plus every id the map names that the list does not
/// hold (id only), each with its txn and message counts as the index has folded them, plus the
/// asks named only on message labels (A-135). Those need no list: with no source configured the
/// answer still says `none`, and carries them.
fn asks_list(console: &mut Console, live: &mut Live, src: &dyn AskSource) -> Result<AsksListAnswer, ApiError> {
    use plasma_core_console::asks;
    let refresh_error = refresh(console, live);
    let (set, source) = match src.read()? {
        Some(set) => (set, src.kind()),
        None => (asks::AskSet::default(), "none"),
    };
    Ok(asks_answer(&live.index, set, source, refresh_error))
}

/// The picker's answer from the index as it stands and the ask set as read. No bus.
fn asks_answer(
    index: &Index,
    set: plasma_core_console::asks::AskSet,
    source: &str,
    refresh_error: Option<ApiError>,
) -> AsksListAnswer {
    use plasma_core_console::asks::{self, AskRow, AsksAnswer};
    let mut rows: BTreeMap<String, AskRow> = set
        .asks
        .iter()
        .map(|a| {
            (
                a.id.clone(),
                AskRow {
                    ask: a.clone(),
                    listed: true,
                    txns: 0,
                    messages: 0,
                    last: None,
                },
            )
        })
        .collect();
    for (txn, ids) in &set.txns {
        let count = index.txn_count(txn);
        for id in ids {
            let row = rows.entry(id.clone()).or_insert_with(|| AskRow {
                ask: asks::unlisted(id),
                listed: false,
                txns: 0,
                messages: 0,
                last: None,
            });
            row.txns += 1;
            if let Some((messages, last)) = count {
                row.messages += messages;
                row.last = row.last.max(last);
            }
        }
    }
    let label_asks_more = asks::add_labelled(&mut rows, index.labelled_asks(), asks::LABEL_ASKS_MAX);
    let mut rows: Vec<AskRow> = rows.into_values().collect();
    rows.sort_by(asks::order);
    AsksListAnswer {
        asks: AsksAnswer {
            source: source.into(),
            asks: rows,
            skipped_asks: set.skipped_asks,
            skipped_txns: set.skipped_txns,
        },
        sends_left_out: index.txn_logs_left_out(),
        label_asks_more,
        index: index.state(),
        refresh_error,
    }
}

#[derive(serde::Serialize)]
struct AskOneAnswer {
    #[serde(flatten)]
    ask: plasma_core_console::asks::AskAnswer,
    /// From the sends that name the ask in a label (A-135). Empty until the bus writes labels.
    measure: plasma_core_console::measure::Measure,
    /// Labelled sends the measure could not take, over all asks.
    measure_left_out: u64,
    listed: bool,
    index: plasma_core_console::index::IndexState,
    refresh_error: Option<ApiError>,
}

/// `/api/ask?id=A-nnn`: one ask end to end, from verified ledger metadata only.
fn ask_one(
    console: &mut Console,
    live: &mut Live,
    src: &dyn AskSource,
    id: Option<&str>,
) -> Result<AskOneAnswer, ApiError> {
    use plasma_core_console::asks;
    let Some(id) = id.and_then(asks::ask_id) else {
        return Err(ApiError::new(
            "bad_request",
            "ask: id is required, as /api/ask?id=A-<1 to 5 digits>",
        ));
    };
    // No list is not a refusal: an ask named on message labels is shown without one.
    let set = src.read()?.unwrap_or_default();
    let refresh_error = refresh(console, live);
    ask_answer(&live.index, &set, &id, now(), refresh_error)
}

/// One ask's answer from the index as it stands and the ask set as read. `id` is already in
/// its one spelling (`asks::ask_id`). No bus and no clock of its own.
fn ask_answer(
    index: &Index,
    set: &plasma_core_console::asks::AskSet,
    id: &str,
    now: i64,
    refresh_error: Option<ApiError>,
) -> Result<AskOneAnswer, ApiError> {
    use plasma_core_console::asks;
    let txns = asks::txns_of(set, id);
    let listed = set.asks.iter().find(|a| a.id == id).cloned();
    if listed.is_none() && txns.is_empty() && !index.ask_is_labelled(id) {
        return Err(ApiError::new(
            "not_found",
            format!("ask: {id} is not in the list, not in the map and on no message"),
        ));
    }
    let is_listed = listed.is_some();
    let ask = listed.unwrap_or_else(|| asks::unlisted(id));
    Ok(AskOneAnswer {
        ask: asks::trail(ask, &txns, |t| index.txn_sends(t)),
        measure: index.ask_measure(id, now),
        measure_left_out: index.ask_measure_left_out(),
        listed: is_listed,
        index: index.state(),
        refresh_error,
    })
}

/// The files the console reads from disk rather than from the bus, re-read on every request like
/// the expected roster: the parallel run's two.
struct RunFiles {
    /// Every caller that must move before the old door closes, one name per line: the agents
    /// and every scheduled job, hook and machine.
    callers: PathBuf,
    /// The old door's own count of who still uses it (`calls::OldDoor`, JSON).
    old_door: PathBuf,
    /// The longest any expected caller goes between two runs, in seconds.
    window_s: i64,
}

/// The run window as the operator states it. A window of no length would call every caller
/// stale and every old-door count long enough, so it is refused at startup.
fn run_window(flag: &str) -> Result<i64, String> {
    match flag.parse::<i64>() {
        Ok(s) if s > 0 => Ok(s),
        _ => Err("--run-window-s must be a number of seconds above 0".to_string()),
    }
}

/// The old door's counts. A missing file is `Ok(None)`: no count was given. A file that is
/// there but cannot be read as counts is an error and is **not** a quiet old door.
fn old_door(path: &Path) -> Result<Option<OldDoor>, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    OldDoor::parse(&text)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[derive(serde::Serialize)]
struct CallsAnswer {
    #[serde(flatten)]
    calls: plasma_core_console::index::CallsAnswer,
    refresh_error: Option<ApiError>,
}

/// `/api/calls`. Service calls through the bus: who, which path, what the answer was, which
/// rule decided, and which writes never finished.
fn calls(console: &mut Console, live: &mut Live) -> CallsAnswer {
    let refresh_error = refresh(console, live);
    calls_answer(&live.index, now(), console.name(), refresh_error)
}

/// What `/api/calls` answers from this index for a console of this name (`served_shape`).
fn calls_answer(index: &Index, now: i64, own: &str, refresh_error: Option<ApiError>) -> CallsAnswer {
    CallsAnswer {
        calls: index.calls(now, own),
        refresh_error,
    }
}

#[derive(serde::Serialize)]
struct FactoryAnswer {
    #[serde(flatten)]
    factory: plasma_core_console::index::FactoryAnswer,
    refresh_error: Option<ApiError>,
}

/// `/api/factory`. The crew's mail as QA's KPIs measure it: pickup time, load and inbox
/// depth, lease expiries and dead letters, per agent. Names, counts and times only.
fn factory(console: &mut Console, live: &mut Live) -> FactoryAnswer {
    let refresh_error = refresh(console, live);
    factory_answer(&live.index, now(), refresh_error)
}

/// What `/api/factory` answers from this index. A function of the index alone, so that the
/// served shape can be pinned by a test (`served_shape`).
fn factory_answer(index: &Index, now: i64, refresh_error: Option<ApiError>) -> FactoryAnswer {
    FactoryAnswer {
        factory: index.factory(now),
        refresh_error,
    }
}

/// `/api/flow[?format=text]`. How work flows, from timing alone (A-243): the task, agent and
/// hand-off tables. Read-only; names, counts and times, never a body.
fn flow(console: &mut Console, live: &mut Live, req: &Request) -> Response {
    let refresh_error = refresh(console, live);
    let view = live.index.flow(now());
    if req.q("format") == Some("text") {
        return Response::text(200, &view.text());
    }
    #[derive(serde::Serialize)]
    struct FlowAnswer {
        flow: plasma_core_console::flow::FlowView,
        refresh_error: Option<ApiError>,
    }
    ok_json(&FlowAnswer {
        flow: view,
        refresh_error,
    })
}

/// `/api/flow/drift[?format=text]`. ONE line, GREEN/AMBER/RED, and the metric rows (A-243 P5).
/// Read-only over the ledger fold; names, counts and ages, never a body.
fn drift(console: &mut Console, live: &mut Live, req: &Request) -> Response {
    let refresh_error = refresh(console, live);
    let view = live.index.drift(now());
    if req.q("format") == Some("text") {
        return Response::text(200, &format!("{}\n", view.line));
    }
    #[derive(serde::Serialize)]
    struct DriftAnswer {
        #[serde(flatten)]
        drift: plasma_core_console::drift::DriftView,
        refresh_error: Option<ApiError>,
    }
    ok_json(&DriftAnswer {
        drift: view,
        refresh_error,
    })
}

#[derive(serde::Serialize)]
struct SpacesAnswer<T> {
    #[serde(flatten)]
    answer: T,
    refresh_error: Option<ApiError>,
}

/// A space route: bring the index up to date, then ask the space fold.
fn spaces<T>(
    console: &mut Console,
    live: &mut Live,
    ask: impl FnOnce(&plasma_core_console::spaces::Spaces, plasma_core_console::index::IndexState) -> Result<T, ApiError>,
) -> Result<SpacesAnswer<T>, ApiError> {
    let refresh_error = refresh(console, live);
    let answer = ask(live.index.spaces(), live.index.state())?;
    Ok(SpacesAnswer { answer, refresh_error })
}

fn space_answer<T: serde::Serialize>(a: Result<SpacesAnswer<T>, ApiError>) -> Response {
    match a {
        Ok(v) => ok_json(&v),
        Err(e) => err_response(e),
    }
}

#[derive(serde::Serialize)]
struct ParallelRunAnswer {
    #[serde(flatten)]
    run: plasma_core_console::index::ParallelRun,
    /// Where the list of expected callers came from, or that there is none.
    callers_source: String,
    /// Why the old-door file could not be used, when it is there and unreadable.
    old_door_error: Option<String>,
    refresh_error: Option<ApiError>,
}

/// `/api/parallel-run`. Old door against new door, per caller.
fn parallel_run(console: &mut Console, live: &mut Live, files: &RunFiles) -> ParallelRunAnswer {
    let refresh_error = refresh(console, live);
    let roster = expected_roster(&files.callers);
    let names: Vec<String> = roster.expected.into_iter().map(|n| n.name).collect();
    let (old, old_door_error) = match old_door(&files.old_door) {
        Ok(old) => (old, None),
        Err(e) => (None, Some(e)),
    };
    let run = Run {
        now: now(),
        window_s: files.window_s,
        expected: roster.configured.then_some(names.as_slice()),
        unread_lines: roster.skipped,
        old: old.as_ref(),
        ledger_behind: refresh_error.is_some(),
    };
    run_answer(&live.index, &run, roster.source, old_door_error, refresh_error)
}

/// What `/api/parallel-run` answers from this index for this run (`served_shape`).
fn run_answer(
    index: &Index,
    run: &Run,
    callers_source: String,
    old_door_error: Option<String>,
    refresh_error: Option<ApiError>,
) -> ParallelRunAnswer {
    ParallelRunAnswer {
        run: index.parallel_run(run),
        callers_source,
        old_door_error,
        refresh_error,
    }
}

/// The Reels answer: the conversations from the configured source, filtered by the query
/// (`agent`, `ask`, `since`, `until`). With no source configured it says so, not "nobody talked".
fn reels_answer(fixture: Option<&Path>, req: &Request) -> Result<reels::Reels, ApiError> {
    let filter = reels::Filter::parse(req.q("agent"), req.q("ask"), req.q("since"), req.q("until"))?;
    match fixture {
        None => Ok(reels::unconfigured()),
        Some(path) => reels::build("fixture", reels::load_fixture(path)?, &filter),
    }
}

/// Why this method is refused at this path with a 405, or `None` when the path decides.
///
/// The console only reads, so every method but GET and POST is refused everywhere. `/api/verify`
/// is the one POST: the envelope to verify travels in the body. A GET there is named as a wrong
/// method, because the answer "no such thing here" would read as "no such route".
fn method_refused(method: &str, path: &str) -> Option<&'static str> {
    match (method, path) {
        ("GET", "/api/verify") => Some("verify: POST the envelope as hex to this path; a GET cannot carry one\n"),
        ("GET", _) | ("POST", _) => None,
        _ => Some("the console reads; it does not write\n"),
    }
}

fn route(
    console: &mut Console,
    live: &mut Live,
    web: &Path,
    ui: &BTreeMap<String, (PathBuf, &'static str)>,
    sources: &Sources,
    req: Request,
) -> Response {
    if let Some(why) = method_refused(&req.method, &req.path) {
        return Response::text(405, why);
    }
    if let Some(p) = plugin_of(&req.path)
        && !sources.plugins.contains(p)
    {
        return err_response(ApiError::new(
            "plugin_off",
            format!("{p}: this plugin is switched off here"),
        ));
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/views") => ok_json(&ViewsAnswer {
            core: CORE_VIEWS,
            plugins: sources.plugins.iter().copied().collect(),
            hidden: HIDDEN_VIEWS,
        }),
        ("GET", "/api/asks") => match asks_list(console, live, &sources.asks) {
            Ok(v) => ok_json(&v),
            Err(e) => err_response(e),
        },
        ("GET", "/api/leakage") => ok_json(&leakage(console, live)),
        ("GET", "/api/ask") => match ask_one(console, live, &sources.asks, req.q("id")) {
            Ok(v) => ok_json(&v),
            Err(e) => err_response(e),
        },
        // The Leptos UI lives under /ui/ and the hand-written v0 reader stays at /. Both read the
        // same read ops and run the same verifier; keeping both means the rebuild can be
        // compared against what it replaced instead of being taken on trust.
        ("GET", "/ui") | ("GET", "/ui/") => ui_asset(ui, "index.html").unwrap_or_else(|| {
            Response::text(
                404,
                "no console/web-ui build here — run console/build-ui.sh (needs trunk)\n",
            )
        }),
        ("GET", p) if p.starts_with("/ui/") => {
            let name = &p["/ui/".len()..];
            ui_asset(ui, name).unwrap_or_else(|| Response::text(404, "not in the UI build\n"))
        }
        ("GET", "/api/pins") => ok_json(&console.pins()),
        ("GET", "/api/expected") => ok_json(&expected_roster(&sources.expected)),
        ("GET", "/api/health") => ok_json(&HealthAnswer {
            health: console.health(),
            started: started(),
        }),
        ("GET", "/api/overview") => ok_json(&overview(console, live, &sources.expected, &req)),
        ("GET", "/api/security") => ok_json(&security(console, live)),
        ("GET", "/api/calls") => ok_json(&calls(console, live)),
        ("GET", "/api/factory") => ok_json(&factory(console, live)),
        ("GET", "/api/flow") => flow(console, live, &req),
        ("GET", "/api/flow/drift") => drift(console, live, &req),
        ("GET", "/api/parallel-run") => ok_json(&parallel_run(console, live, &sources.run)),
        // Reels. Its own GET route, so a gate can be added without a redesign. Bodies are
        // in the answer and are never logged.
        ("GET", "/api/reels") => match reels_answer(sources.reels_fixture.as_deref(), &req) {
            Ok(v) => ok_json(&v),
            Err(e) => err_response(e),
        },
        // Spaces (spaces spec §9.6): folds over the ledger only, so they answer with the space
        // handler down. No route here calls a space or returns a body.
        ("GET", "/api/spaces") => space_answer(spaces(console, live, |s, st| Ok(s.list(st)))),
        ("GET", "/api/space") => space_answer(spaces(console, live, |s, st| s.page(req.q("space"), st))),
        ("GET", "/api/space/history") => space_answer(spaces(console, live, |s, st| {
            s.history(req.q("space"), req.q("memory"), st)
        })),
        ("GET", "/api/ledger") => match ledger_range(&req) {
            Ok((from, to)) => match console.ledger(from, to) {
                Ok(v) => ok_json(&v),
                Err(e) => err_response(e),
            },
            Err(e) => err_response(e),
        },
        ("GET", "/api/registry") => match req.q("subject") {
            Some(s) if !s.is_empty() => match console.registry(s) {
                Ok(v) => ok_json(&v),
                Err(e) => err_response(e),
            },
            _ => err_response(ApiError::new(
                "bad_request",
                "registry: subject is required, as /api/registry?subject=<name>",
            )),
        },
        // Asked only when the operator asks: a refused `options` is a ledger entry, so this is
        // never polled, and `permissions` refuses bad input before anything is sent.
        ("GET", "/api/permissions") => match req.q("path") {
            Some(p) if !p.is_empty() => match console.permissions(p, req.q("identity").unwrap_or("")) {
                Ok(v) => ok_json(&v),
                Err(e) => err_response(e),
            },
            _ => err_response(ApiError::new(
                "bad_request",
                "permissions: path is required, as /api/permissions?path=<path or pattern>&identity=<id>",
            )),
        },
        ("POST", "/api/verify") => {
            let hexed = String::from_utf8_lossy(&req.body).trim().to_string();
            match hex::decode(&hexed) {
                Ok(envelope) if !envelope.is_empty() => match console.verify(envelope) {
                    Ok(v) => ok_json(&v),
                    Err(e) => err_response(e),
                },
                _ => err_response(ApiError::new(
                    "bad_request",
                    "verify: the body must be the envelope as hex",
                )),
            }
        }
        ("GET", p) => asset(web, p).unwrap_or_else(|| Response::text(404, "no such thing here\n")),
        _ => Response::text(404, "no such thing here\n"),
    }
}

/// `enrol-request` — the subject half of an enrol entry for the console's own master.
///
/// WHY THIS LIVES HERE. The console identity is a 32-byte *master* (`seeds_from_master`), and
/// before this there was no way to turn a master into an `enrol/<subject>.request.cbor`:
/// `plasma-core-sidecar enrol request` writes the file but reads a sidecar home of two independently
/// generated seeds, and `plasma-core-checkpoint show` is master-based but only prints the material as
/// text. The admin side (`plasma-core-smoke enrol --request FILE`) needs the file. So the binary that
/// holds the master mints its own request, which is also what keeps the master in the pod: the
/// init step runs this against a mounted Secret and hands out public halves only.
///
/// It builds [`EnrolRequest`] rather than a CBOR map of its own, because that type is the one
/// codec shared with the tool that signs the entry, and two hand-written maps in two crates are
/// two chances for a field name to drift.
fn enrol_request(argv: &[String]) -> Result<(), String> {
    const SINGLE: [&str; 5] = ["--bus-id", "--name", "--identity", "--out", "--ts"];
    let f = flags(argv, &SINGLE, &[])?;
    let bus_id = one(&f, "--bus-id")?;
    let name = one(&f, "--name")?;
    let out = PathBuf::from(one(&f, "--out")?);
    let master = hex32(&one(&f, "--identity")?, "--identity")?;
    let ts = match f.get("--ts").and_then(|v| v.first()) {
        Some(s) => s.parse::<i64>().map_err(|_| "--ts must be a unix time".to_string())?,
        None => plasma_core_client::signer::system_clock(),
    };

    let keys = Keys::from_master(&master);
    // M7 replaces this with the attestation plugin's output; one byte stands in until then, and
    // the shape of the entry does not change when it arrives. Same stand-in as the sidecar's.
    let att = vec![0u8];
    let pop = keys.pop(&name, ts, &bus_id).map_err(|e| format!("pop: {e}"))?;
    let bytes = EnrolRequest {
        bus_id: bus_id.clone(),
        subject: name.clone(),
        sig_key: keys.sig_cose(),
        kem_key: keys.kem_cose(),
        kid_sig: keys.kid_sig(),
        kid_kem: keys.kid_kem(),
        att,
        ts,
        pop,
    }
    .encode()
    .map_err(|e| format!("encode: {e}"))?;
    fs::write(&out, &bytes).map_err(|e| format!("{}: {e}", out.display()))?;

    println!(
        "plasma-core-console enrol-request: {} ({} bytes)",
        out.display(),
        bytes.len()
    );
    println!("  subject   {name}");
    println!("  bus_id    {bus_id}");
    println!("  ts        {ts}");
    println!("  kid_sig   {}", hex::encode(keys.kid_sig()));
    println!("  kid_kem   {}", hex::encode(keys.kid_kem()));
    // The admin side defaults to a 24-hour window and the PoP binds `ts`, so a request cannot be
    // re-dated -- it is re-made from the same master. Say so here rather than let an expiry be
    // discovered as an unexplained refusal a day later.
    println!("Public halves only; the master was read and never printed.");
    println!("Hand this to the admin set within 24h (`plasma-core-smoke enrol --request`), or re-run");
    println!("this command -- re-running mints a new REQUEST, never a new master.");
    Ok(())
}

#[cfg(test)]
mod method_tests {
    use super::method_refused;

    #[test]
    fn a_method_that_writes_is_refused_on_every_path() {
        for method in ["PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "get", ""] {
            for path in ["/", "/api/overview", "/api/verify", "/no/such/path"] {
                let why = method_refused(method, path);
                assert_eq!(why, Some("the console reads; it does not write\n"), "{method} {path}");
            }
        }
    }

    #[test]
    fn a_get_of_verify_is_a_wrong_method_and_names_the_right_one() {
        let why = method_refused("GET", "/api/verify").expect("refused");
        assert!(why.contains("POST"), "{why}");
    }

    #[test]
    fn get_and_post_are_left_to_the_path() {
        assert_eq!(method_refused("GET", "/api/overview"), None);
        assert_eq!(method_refused("GET", "/no/such/path"), None);
        assert_eq!(method_refused("POST", "/api/verify"), None);
        assert_eq!(method_refused("POST", "/api/overview"), None);
    }
}

#[cfg(test)]
mod expected_roster_tests {
    use super::*;
    use plasma_core_console::calls::Unit;

    /// One file per caller: these tests run concurrently in one process, and a path keyed only on
    /// the pid made them race -- each passed alone while the suite failed.
    fn parse(case: &str, body: &str) -> ExpectedRoster {
        let dir = std::env::temp_dir().join(format!("wc-expected-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join(case);
        std::fs::write(&path, body).expect("write");
        let r = expected_roster(&path);
        let _ = std::fs::remove_file(&path);
        r
    }

    /// The distinction the page depends on: "no roster in place" is not "nobody is expected".
    #[test]
    fn a_missing_file_is_unconfigured_not_empty() {
        let r = expected_roster(Path::new("/nonexistent/plasma-core/expected-roster"));
        assert!(!r.configured);
        assert!(r.expected.is_empty());
        assert!(r.source.contains("expected-roster"), "the page reports where it looked");
    }

    fn old_door_file(case: &str, body: &str) -> Result<Option<OldDoor>, String> {
        let dir = std::env::temp_dir().join(format!("wc-old-door-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join(case);
        std::fs::write(&path, body).expect("write");
        let r = old_door(&path);
        let _ = std::fs::remove_file(&path);
        r
    }

    /// Three different answers, and none of them is "the old door is quiet": no file is no
    /// count, a broken file is an error, and only a file that reads is a count.
    #[test]
    fn a_missing_old_door_count_is_none_and_a_broken_one_is_an_error() {
        assert_eq!(old_door(Path::new("/nonexistent/plasma-core/old-door.json")), Ok(None));
        assert!(old_door_file("broken", "{ not json").is_err());
        assert!(old_door_file("empty", "").is_err());
        assert!(
            old_door_file("half", r#"{"as_of": 1, "callers": []}"#).is_err(),
            "a count with no window is not a count"
        );
        let good = old_door_file(
            "good",
            r#"{"as_of": 1794000000, "window_s": 3600, "calls_total": 2, "callers": [{"caller": "a", "calls": 2, "last": null}]}"#,
        )
        .expect("reads")
        .expect("is a count");
        assert_eq!((good.window_s, good.callers[0].calls), (3600, 2));
        assert_eq!(good.unit, Unit::Calls, "a file that names no unit counts calls");

        let by_connection = old_door_file(
            "connections",
            r#"{"as_of": 1, "window_s": 60, "unit": "connections", "calls_total": 0, "callers": []}"#,
        )
        .expect("reads")
        .expect("is there");
        assert_eq!(by_connection.unit, Unit::Connections);
        assert!(
            old_door_file(
                "unit",
                r#"{"as_of": 1, "window_s": 60, "unit": "bytes", "calls_total": 0, "callers": []}"#
            )
            .is_err(),
            "a unit this build does not know is an error, not a call count"
        );
    }

    #[test]
    fn an_empty_file_is_configured_and_empty() {
        let r = parse("empty", "# every expected agent has enrolled\n\n");
        assert!(r.configured);
        assert!(r.expected.is_empty());
    }

    #[test]
    fn a_name_may_carry_a_note_and_comments_are_stripped() {
        let r = parse("note", "sara   cluster administrator  # not yet enrolled\nsofia\n");
        assert_eq!(r.expected.len(), 2);
        assert_eq!(r.expected[0].name, "sara");
        assert_eq!(r.expected[0].note, "cluster administrator");
        assert_eq!(r.expected[1].name, "sofia");
        assert_eq!(r.expected[1].note, "");
    }

    #[test]
    fn a_run_window_of_no_length_is_refused() {
        assert_eq!(run_window("86400"), Ok(86_400));
        for bad in ["0", "-1", "a week", ""] {
            assert!(run_window(bad).is_err(), "{bad:?}");
        }
    }

    /// A ConfigMap is hand-edited. A malformed line is skipped, never half-read into a subject
    /// name that would then be shown to the operator as if the bus knew it.
    #[test]
    fn malformed_lines_are_skipped_not_guessed_at() {
        let r = parse(
            "malformed",
            "ok-name\ninbox:not-an-identity\n  \n#only a comment\nhas space\nUpper\nweekly.job\n",
        );
        assert_eq!(r.skipped, 2, "each dropped line is counted, so the page can say so");
        // A name is a bus identity by the protocol's rule: a dot is allowed, upper case is not.
        // "has space" is the name `has` with the note `space`, as the format says.
        let names: Vec<&str> = r.expected.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["has", "ok-name", "weekly.job"], "{names:?}");
    }

    #[test]
    fn names_are_sorted_and_deduplicated() {
        let r = parse("dedup", "trent\nsara\ntrent\nsofia\n");
        let names: Vec<&str> = r.expected.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["sara", "sofia", "trent"]);
    }

    /// Re-read per request: a name added after the first read must appear without a restart,
    /// because in the cluster the file is a ConfigMap the kubelet rewrites in place.
    #[test]
    fn the_file_is_re_read_every_time() {
        let dir = std::env::temp_dir().join(format!("wc-reread-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("expected-roster");
        std::fs::write(&path, "sara\n").expect("write");
        assert_eq!(expected_roster(&path).expected.len(), 1);
        std::fs::write(&path, "sara\nsofia\n").expect("rewrite");
        assert_eq!(expected_roster(&path).expected.len(), 2, "a restart must not be needed");
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod served_shape;

#[cfg(test)]
mod tests {
    #[test]
    fn the_plugin_flag_defaults_to_all_and_refuses_an_unknown_name() {
        assert_eq!(super::plugins(None).unwrap().len(), super::PLUGINS.len());
        assert!(super::plugins(Some("none")).unwrap().is_empty());
        assert_eq!(
            super::plugins(Some("spaces, factory"))
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            ["factory", "spaces"]
        );
        assert!(super::plugins(Some("soak")).is_err(), "a removed view is not a plugin");
    }

    #[test]
    fn every_plugin_route_belongs_to_a_known_plugin_and_core_routes_to_none() {
        for p in [
            "/api/factory",
            "/api/expected",
            "/api/parallel-run",
            "/api/spaces",
            "/api/space",
            "/api/space/history",
        ] {
            let name = super::plugin_of(p).expect(p);
            assert!(super::PLUGINS.contains(&name), "{p}");
        }
        for p in [
            "/api/asks",
            "/api/ask",
            "/api/leakage",
            "/api/overview",
            "/api/calls",
            "/api/security",
            "/api/ledger",
            "/api/flow",
            "/api/flow/drift",
            "/api/permissions",
        ] {
            assert_eq!(super::plugin_of(p), None, "{p} is core");
        }
        assert_eq!(plasma_core_console::api::ApiError::new("plugin_off", "x").status(), 404);
    }

    use super::*;

    fn get(query: &[(&str, &str)]) -> Request {
        Request {
            method: "GET".into(),
            path: "/api/ledger".into(),
            query: query.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn a_page_names_the_last_index_it_drew_and_anything_else_there_is_refused() {
        let feed = Feed::default();
        assert_eq!(
            live_place(&feed, &get(&[("after", "41")])).unwrap(),
            feed.open(Some(41))
        );
        assert_eq!(live_place(&feed, &get(&[])).unwrap(), feed.open(None));
        assert_eq!(
            live_place(&feed, &get(&[("after", "41"), ("nonsense", "1")])).unwrap(),
            feed.open(Some(41)),
            "an unknown key is ignored, as everywhere"
        );
        for bad in ["", "-1", "4.5", "last", "41 "] {
            let e = live_place(&feed, &get(&[("after", bad)])).unwrap_err();
            assert_eq!(e.code, "bad_request", "after={bad:?}");
        }
    }

    #[test]
    fn reels_without_a_source_says_so_and_a_bad_filter_is_refused_first() {
        let r = reels_answer(None, &get(&[])).unwrap();
        assert_eq!((r.source.as_str(), r.matched), ("none", 0));
        let e = reels_answer(None, &get(&[("ask", "101")])).unwrap_err();
        assert_eq!(e.status(), 400);
        let e = reels_answer(Some(Path::new("/no/such/reels.json")), &get(&[])).unwrap_err();
        assert_eq!(e.code, "reels_source");
        // The A-099 class: a flag serve reads must be one the parser accepts.
        let argv = ["--reels-fixture".to_string(), "/etc/reels.json".to_string()];
        assert!(flags(&argv, &SERVE_SINGLE, &SERVE_MULTI).is_ok());
    }

    #[test]
    fn reels_reads_the_fixture_and_applies_the_query() {
        let dir = std::env::temp_dir().join(format!("reels-route-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("reels.json");
        fs::write(
            &path,
            r#"[{"msg_id":"m1","txn":"t1","step":1,"from":"a","to":"b","kind":"request","at":10,"body":"A-7"},
                {"msg_id":"m2","txn":"t2","step":1,"from":"c","to":"d","kind":"fyi","at":20}]"#,
        )
        .unwrap();
        let all = reels_answer(Some(&path), &get(&[])).unwrap();
        assert_eq!((all.source.as_str(), all.matched, all.sealed), ("fixture", 2, 1));
        let one = reels_answer(Some(&path), &get(&[("ask", "A-7")])).unwrap();
        assert_eq!(one.conversations[0].txn, "t1");
        assert_eq!(one.ask_unread_sealed, Some(1));
        let by_agent = reels_answer(Some(&path), &get(&[("agent", "d")])).unwrap();
        assert_eq!(by_agent.conversations[0].txn, "t2");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_bare_request_gets_a_page_not_the_whole_ledger() {
        let (from, to) = ledger_range(&get(&[])).unwrap();
        assert_eq!((from, to), (0, plasma_core_console::api::DEFAULT_PAGE));
        assert!(
            to < plasma_core_console::api::MAX_PAGE,
            "the default must be under the cap"
        );
    }

    #[test]
    fn limit_is_a_count_and_to_is_an_exclusive_end() {
        // The pair a reader sends, and the pair a human sends, must mean the same thing.
        assert_eq!(ledger_range(&get(&[("from", "70"), ("limit", "5")])).unwrap(), (70, 75));
        assert_eq!(ledger_range(&get(&[("from", "70"), ("to", "75")])).unwrap(), (70, 75));
    }

    #[test]
    fn to_and_limit_together_are_refused_rather_than_silently_resolved() {
        let e = ledger_range(&get(&[("to", "81"), ("limit", "5")])).unwrap_err();
        assert_eq!(e.code, "bad_request");
    }

    #[test]
    fn a_known_parameter_that_cannot_be_a_count_is_an_error_not_a_default() {
        // `?limit=abc` previously parsed to None and answered with the default page.
        assert!(ledger_range(&get(&[("limit", "abc")])).is_err());
        assert!(ledger_range(&get(&[("from", "-1")])).is_err());
    }

    #[test]
    fn an_unknown_parameter_is_still_ignored() {
        // Forward compatibility (http.rs, protocol §7): an unknown key is not an error.
        assert_eq!(
            ledger_range(&get(&[("colour", "red")])).unwrap(),
            (0, plasma_core_console::api::DEFAULT_PAGE)
        );
    }

    #[test]
    fn a_huge_limit_saturates_instead_of_wrapping() {
        let (from, to) = ledger_range(&get(&[("from", "5"), ("limit", &u64::MAX.to_string())])).unwrap();
        assert!(
            to > from,
            "wrapping would make to <= from, which the bus rejects as bad_request"
        );
    }
}

#[cfg(test)]
mod deployment_contract {
    use super::*;

    /// The manifest itself. Read, never retyped: a copy of the deployment in a test drifts from
    /// the deployment exactly the way the flag table did.
    fn manifest() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../deploy/manifests/30-console.yaml");
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    /// A `key: <integer>` from the manifest, which must appear exactly once -- two matches mean
    /// the value this test reasons about is not the one that applies, and guessing which is worse
    /// than failing.
    fn sole_number(text: &str, key: &str) -> Option<u32> {
        let mut found: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter_map(|l| l.strip_prefix(key))
            .filter_map(|v| v.strip_prefix(':'))
            .map(|v| v.split('#').next().unwrap_or("").trim())
            .collect();
        found.dedup();
        match found.len() {
            0 => None,
            1 => {
                let raw = found[0];
                // Octal when it is written octal, which a file mode always is.
                let (digits, radix) = match raw.strip_prefix('0') {
                    Some(rest) if !rest.is_empty() => (rest, 8),
                    _ => (raw, 10),
                };
                Some(
                    u32::from_str_radix(digits, radix)
                        .unwrap_or_else(|e| panic!("{key} is {raw:?}, which is not a number: {e}")),
                )
            }
            n => panic!("{key} appears {n} times with different values: {found:?}"),
        }
    }

    /// The flags the Deployment actually passes.
    fn manifest_flags() -> Vec<String> {
        let text = manifest();
        text.lines()
            .map(str::trim)
            .filter_map(|l| l.strip_prefix("- --"))
            .map(|f| format!("--{f}"))
            .collect()
    }

    /// `flags` rejects an unknown flag and `serve` returns before binding a port, so a flag the
    /// manifest passes and the table omits is a crashloop on rollout. The gate that passed
    /// `--expected` exercised the roster file's parsing but never the accepting of the flag, so
    /// it never saw the deployment at all. This one does.
    #[test]
    fn the_parser_accepts_every_flag_the_deployment_passes() {
        let passed = manifest_flags();
        assert!(
            passed.len() >= 8,
            "read the manifest, not nothing: {passed:?} — has the args block moved?"
        );
        let argv: Vec<String> = passed.iter().flat_map(|f| [f.clone(), "value".to_string()]).collect();
        if let Err(e) = flags(&argv, &SERVE_SINGLE, &SERVE_MULTI) {
            panic!("the Deployment passes a flag the console refuses to start on: {e}");
        }
    }

    /// `serve` reading a flag the table omits is a flag nobody can pass: the parser refuses it
    /// before `serve` reads it. `--run-window-s` was read and never accepted, so its default was
    /// the only window there could be. Every `"--…"` literal in `serve` must be in a table.
    #[test]
    fn every_flag_serve_reads_is_one_the_parser_accepts() {
        let src = include_str!("main.rs");
        let start = src.find("\nfn serve(").expect("serve is in main.rs");
        let body = &src[start + 1..];
        let body = &body[..body.find("\nfn ").expect("a function follows serve")];
        let mut read = Vec::new();
        for (i, _) in body.match_indices("\"--") {
            let name: String = body[i + 1..]
                .chars()
                .take_while(|c| *c == '-' || c.is_ascii_alphanumeric())
                .collect();
            read.push(name);
        }
        assert!(read.len() >= 10, "found the flags serve reads, not nothing: {read:?}");
        for name in read {
            assert!(
                SERVE_SINGLE.contains(&name.as_str()) || SERVE_MULTI.contains(&name.as_str()),
                "serve reads {name}, which the parser refuses as an unknown flag"
            );
        }
    }

    /// The other direction, as a warning rather than a failure: a flag the console accepts but
    /// the manifest never passes is fine (it has a default, or is for local use). This test
    /// exists to say that asymmetry is deliberate, so nobody "fixes" it by requiring both.
    #[test]
    fn a_flag_the_manifest_omits_is_allowed() {
        let passed = manifest_flags();
        assert!(
            !passed.contains(&"--web-ui".to_string()),
            "if the manifest now passes --web-ui, this test documented the wrong asymmetry"
        );
        assert!(SERVE_SINGLE.contains(&"--web-ui"), "and the parser still accepts it");
    }

    /// The mounted identity must be readable by the uid the pod runs as.
    ///
    /// A Secret volume's files are owned by root, so an owner-only mode is unreadable to a
    /// non-root container and `--identity` dies with "Permission denied (os error 13)" -- another
    /// crashloop that only the real manifest can show you. `fsGroup` is what makes the kubelet set
    /// the volume's group to the pod's, which is why a tight mode and a missing `fsGroup` are only
    /// a fault together. The builder found this on the live Deployment and fixed it on their own
    /// branch; that branch was never merged, so git said one thing and the cluster did another.
    /// This asserts the property rather than either value, so a later edit may choose 0440 with an
    /// fsGroup or 0444 without one, but not an unreadable pair.
    #[test]
    fn every_mounted_file_is_readable_by_the_uid_the_pod_runs_as() {
        let text = manifest();
        let fs_group = sole_number(&text, "fsGroup");
        let run_as_user = sole_number(&text, "runAsUser");
        assert_eq!(run_as_user, Some(65532), "the pod still runs as a non-root uid");
        assert!(
            text.contains("secretName: plasma-core-console-identity"),
            "the identity Secret is still mounted -- if it was renamed, so must this test be"
        );

        // Every mounted mode, read off its own line: a manifest may hold several, and a rule that
        // checked one of them would pass the moment someone added a second.
        let modes: Vec<(usize, u32)> = text
            .lines()
            .enumerate()
            .filter_map(|(i, l)| l.trim().strip_prefix("defaultMode:").map(|v| (i + 1, v)))
            .map(|(line, v)| {
                let raw = v.split('#').next().unwrap_or("").trim();
                let mode = u32::from_str_radix(raw.trim_start_matches('0'), 8)
                    .unwrap_or_else(|e| panic!("30-console.yaml:{line}: mode {raw:?}: {e}"));
                (line, mode)
            })
            .collect();
        assert!(
            !modes.is_empty(),
            "no defaultMode in the manifest: either the volumes moved or this test went blind"
        );
        for (line, mode) in modes {
            let group_read = mode & 0o040 != 0;
            let other_read = mode & 0o004 != 0;
            assert!(
                other_read || (fs_group.is_some() && group_read),
                "30-console.yaml:{line}: defaultMode {mode:o} is unreadable to uid {} \
                 (fsGroup {:?}): the container would fail on --identity before it binds a port",
                run_as_user.unwrap_or(0),
                fs_group,
            );
        }
    }
}
