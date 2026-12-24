// SPDX-License-Identifier: AGPL-3.0-only

//! The desk's routes: sign-in, enrolment, and the pass-through of read calls to the reader.
//!
//! | route | who | what |
//! |---|---|---|
//! | `GET /desk/health` | anyone | start time, the list's number and dates, counts |
//! | `GET /desk/sign-in`, `.js`, `.css` | anyone | the sign-in page |
//! | `POST /desk/challenge` | anyone | a challenge for a passkey answer |
//! | `POST /desk/sign-in` | anyone | a passkey answer; a good one gets the cookie |
//! | `POST /desk/enrol` | anyone | a new device's key with a proof; held as pending |
//! | `GET /desk/pending?code=` | anyone | the pending entry with exactly that code |
//! | `POST /desk/sign-out` | anyone | ends the sign-in the cookie names |
//! | `GET /desk/devices` | signed in | the list in force, pending entries, recent sign-ins |
//! | `GET /desk/terminals` | signed in | the terminals the page may link to |
//! | `POST /api/verify` | signed in | passed on to the reader, body in hex |
//! | any other `GET` | signed in | passed on to the reader |
//!
//! Signed in means: the cookie is this desk's, younger than 12 hours, not signed out, and the
//! passkey it names stands on the device list in force with `read`. That is asked again on
//! every call, and once per tick for as long as a live stream is open: a device taken off the
//! list loses its page and its stream when the new list arrives.
//!
//! A list past its end date changes none of that: the desk still opens the page to read, and
//! says so wherever it shows the list. Slice 0 sends nothing; later slices refuse sends then.
//!
//! Every `POST` must carry the desk's own origin. Nothing under `/desk/` ever goes to the
//! reader, and the reader gets no cookie, no header and no byte of the page's request as it
//! came (`relay`).
//!
//! An enrolment is not a sign-in. It holds a key in memory for half an hour so that the
//! operator can fetch its line by the code the device shows, compare the two codes, and sign a
//! list that names the key. Nothing a device sends here is trusted before that.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use plasma_core_ossl_fips as ossl;
use serde::{Deserialize, Serialize};

use crate::http::{Counts, Events, Reply, Request, Response};
use crate::list::{self, Keeper, List};
use crate::passkey::{self, AnswerText, Challenges, EnrolText, Rp};
use crate::relay::{self, Reader};
use crate::session::{self, Sessions};
use crate::{b64, when};

const SIGN_IN: &str = "/desk/sign-in";
/// Where the sign-in page sends a signed-in browser.
const FIRST_SCREEN: &str = "/ui/";

const PAGE_HTML: &str = include_str!("../web/sign-in.html");
const PAGE_JS: &str = include_str!("../web/sign-in.js");
const PAGE_CSS: &str = include_str!("../web/sign-in.css");

/// An enrolment waits this long for the operator.
pub const PENDING_LIFE: i64 = 30 * 60;
/// Enrolments held at once. One more drops the oldest.
const MAX_PENDING: usize = 16;
/// Sign-ins shown on the devices page.
const MAX_RECENT: usize = 32;
const MAX_TERMINALS: usize = 32;
const MAX_TERMINALS_FILE: u64 = 64 * 1024;

const NOT_LISTED: &str = "this passkey is not on the device list in force";
const NO_LIST: &str = "the desk holds no device list";
const NO_READ: &str = "this device's line does not open the console to read";
const NOT_OURS: &str = "the passkey answer's challenge is not one this desk holds";
const FORM: &str = "the request is not in the form the sign-in page sends";

/// Unix seconds. A test sets its own.
pub type Clock = Box<dyn Fn() -> i64 + Send + Sync>;

pub struct Config {
    pub rp: Rp,
    pub reader: Reader,
    /// The folder the device list and its signature are mounted in.
    pub list_dir: PathBuf,
    /// A file that names the terminals, or none.
    pub terminals: Option<PathBuf>,
    /// How often an open live stream asks whether its page may still read.
    pub tick: Duration,
}

struct Pending {
    name: String,
    id: String,
    key: String,
    code: String,
    synced: bool,
    asked: i64,
}

struct State {
    keeper: Keeper,
    sessions: Sessions,
    challenges: Challenges,
    pending: Vec<Pending>,
    /// The last sign-ins: device and time.
    recent: Vec<(String, i64)>,
    sign_ins: u64,
    refused_sign_ins: u64,
}

pub struct Desk {
    config: Config,
    started: i64,
    counts: Arc<Counts>,
    clock: Clock,
    state: Mutex<State>,
}

#[derive(Serialize)]
struct Refusal<'a> {
    code: &'a str,
    detail: &'a str,
    retryable: bool,
}

/// What the desk says about the list in force, wherever it shows it.
#[derive(Serialize)]
struct ListState {
    number: u64,
    signed: String,
    ends: String,
    ended: bool,
    warn: bool,
    /// Set when the list has ended or ends within 7 days: what that means, in words.
    note: Option<String>,
}

#[derive(Serialize)]
struct Health {
    version: &'static str,
    started: i64,
    time: String,
    list: Option<ListState>,
    /// The highest list number this desk has accepted and stored.
    stored_number: Option<u64>,
    /// Why the list in the folder was refused, when it was.
    refusal: Option<&'static str>,
    bad_requests: u64,
    faults: u64,
    busy: u64,
    sign_ins: u64,
    refused_sign_ins: u64,
    pending: usize,
}

#[derive(Serialize)]
struct ChallengeAnswer<'a> {
    challenge: String,
    #[serde(rename = "rpId")]
    rp_id: &'a str,
    /// Seconds the challenge is good for.
    life: i64,
}

#[derive(Serialize)]
struct SignedIn {
    device: String,
    list: Option<ListState>,
    /// Where the page goes next.
    next: &'static str,
}

#[derive(Serialize)]
struct PendingView {
    name: String,
    /// The code the device shows and the Mac command computes again.
    code: String,
    /// The line the key would stand on the list with.
    line: String,
    /// The passkey says it may be synced to other devices.
    synced: bool,
    asked: String,
}

/// The answer to an enrolment: the waiting key, and what the page needs to write the operator's
/// command with nothing left to fill in.
#[derive(Serialize)]
struct EnrolView {
    #[serde(flatten)]
    pending: PendingView,
    /// The public key a list must be signed with, in base64 as its `.pub` file holds it. The
    /// command finds the file by it, so the page names no path of a key.
    signer: String,
    /// The first list's number, while this desk has never taken a list.
    first: Option<u64>,
}

#[derive(Serialize)]
struct DeviceView {
    name: String,
    opens: Vec<String>,
    devices: u32,
    /// "one key on n devices", as every page shows a passkey.
    shown: String,
    code: String,
}

#[derive(Serialize)]
struct SignInView {
    device: String,
    at: String,
}

#[derive(Serialize)]
struct DevicesAnswer {
    me: String,
    session_ends: String,
    list: Option<ListState>,
    refusal: Option<&'static str>,
    devices: Vec<DeviceView>,
    pending: Vec<PendingView>,
    recent: Vec<SignInView>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terminal {
    name: String,
    url: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terminals {
    terminals: Vec<Terminal>,
}

fn json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "{}".to_string())
}

fn refuse(status: u16, code: &str, detail: &str) -> Response {
    Response::json(
        status,
        json(&Refusal {
            code,
            detail,
            retryable: status >= 500,
        }),
    )
}

fn log(line: &str) {
    eprintln!("desk: {line}");
}

/// "one key on n devices".
fn shown(devices: u32) -> String {
    match devices {
        1 => "one key on 1 device".to_string(),
        n => format!("one key on {n} devices"),
    }
}

fn list_state(list: &List, now: i64) -> ListState {
    let (ended, warn) = (list.ended(now), list.warns(now));
    let ends = when::text(list.ends);
    let note = if ended {
        Some(format!(
            "the device list ended on {ends}: the console still opens to read; sign a new list on the Mac"
        ))
    } else if warn {
        Some(format!(
            "the device list ends on {ends}: sign a new list on the Mac before then"
        ))
    } else {
        None
    };
    ListState {
        number: list.number,
        signed: when::text(list.signed),
        ends,
        ended,
        warn,
        note,
    }
}

fn pending_view(p: &Pending) -> PendingView {
    PendingView {
        name: p.name.clone(),
        code: p.code.clone(),
        line: list::line(&p.name, &p.id, &p.key, 1),
        synced: p.synced,
        asked: when::text(p.asked),
    }
}

/// The session a cookie value names and the device it belongs to, while both hold.
fn holds(state: &State, value: &str, now: i64) -> Option<(session::Session, String)> {
    let session = state.sessions.check(value, now)?;
    let device = state.keeper.list()?.device(&session.id)?;
    if !device.reads() {
        return None;
    }
    let name = device.name.clone();
    Some((session, name))
}

fn own(path: &str) -> bool {
    path == "/desk" || path.starts_with("/desk/")
}

impl Desk {
    /// A desk with nobody signed in. The provider makes the cookie key here: without it there
    /// is no desk.
    pub fn open(config: Config, keeper: Keeper, counts: Arc<Counts>, clock: Clock) -> ossl::Result<Arc<Desk>> {
        let started = clock();
        Ok(Arc::new(Desk {
            config,
            started,
            counts,
            clock,
            state: Mutex::new(State {
                keeper,
                sessions: Sessions::new()?,
                challenges: Challenges::new(),
                pending: Vec::new(),
                recent: Vec::new(),
                sign_ins: 0,
                refused_sign_ins: 0,
            }),
        }))
    }

    pub fn counts(&self) -> Arc<Counts> {
        self.counts.clone()
    }

    /// A fault while the lock was held ends that one request (`http`). What the lock guards is
    /// changed in single steps, so the next request takes it as it stands.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Look at the list's folder. When what is there has changed: one line for the log, which
    /// names the number in force.
    pub fn look(&self) -> Option<String> {
        let mut state = self.lock();
        let outcome = state.keeper.look(&self.config.list_dir)?;
        let in_force = match state.keeper.list() {
            Some(list) => format!(
                "number={} signed={} ends={} devices={}",
                list.number,
                when::text(list.signed),
                when::text(list.ends),
                list.devices.len()
            ),
            None => "none".to_string(),
        };
        Some(match outcome {
            Ok(true) => format!("device list taken: in force {in_force}"),
            Ok(false) => format!("device list unchanged: in force {in_force}"),
            Err(why) => format!("device list refused ({why}): in force {in_force}"),
        })
    }

    /// Answer one request.
    pub fn answer(self: &Arc<Desk>, req: Request) -> Reply {
        let now = (self.clock)();
        match req.method.as_str() {
            "GET" => self.get(req, now),
            "POST" => Reply::Whole(self.post(&req, now)),
            _ => Reply::Whole(refuse(405, "method", "the desk takes GET and POST only")),
        }
    }

    /// The cookie's value and the device's name, when the request is signed in.
    fn signed_in(&self, req: &Request, now: i64) -> Option<(String, String)> {
        let value = req.cookie(session::COOKIE)?;
        let state = self.lock();
        let (_, name) = holds(&state, value, now)?;
        Some((value.to_string(), name))
    }

    fn get(self: &Arc<Desk>, req: Request, now: i64) -> Reply {
        if own(&req.path) {
            return Reply::Whole(self.own_get(&req, now));
        }
        let Some((cookie, _)) = self.signed_in(&req, now) else {
            return Reply::Whole(match req.path.as_str() {
                "/" | "/index.html" | "/ui" | "/ui/" => {
                    Response::text(303, "sign in first\n").with_header("Location", SIGN_IN.to_string())
                }
                _ => refuse(401, "sign_in", "sign in on a listed device first"),
            });
        };
        if !relay::clean_path(&req.path) {
            return Reply::Whole(refuse(400, "bad_request", "the path is not one the desk passes on"));
        }
        match self.config.reader.ask("GET", &req.path, &req.query, b"") {
            Ok(relay::Answer::Whole(res)) => Reply::Whole(res),
            Ok(relay::Answer::Events(upstream)) => {
                let desk = Arc::clone(self);
                Reply::Events(Events {
                    upstream,
                    keep: Box::new(move || {
                        let now = (desk.clock)();
                        let state = desk.lock();
                        holds(&state, &cookie, now).is_some()
                    }),
                    tick: self.config.tick,
                })
            }
            Err(why) => Reply::Whole(refuse(502, "reader", why)),
        }
    }

    fn own_get(&self, req: &Request, now: i64) -> Response {
        match req.path.as_str() {
            "/desk/health" => Response::json(200, json(&self.health(now))),
            SIGN_IN => Response::bytes(200, "text/html; charset=utf-8", PAGE_HTML.as_bytes().to_vec()),
            "/desk/sign-in.js" => Response::bytes(200, "text/javascript; charset=utf-8", PAGE_JS.as_bytes().to_vec()),
            "/desk/sign-in.css" => Response::bytes(200, "text/css; charset=utf-8", PAGE_CSS.as_bytes().to_vec()),
            "/desk/pending" => {
                let state = self.lock();
                let found = req.q("code").and_then(|code| {
                    state
                        .pending
                        .iter()
                        .find(|p| p.code == code && p.asked + PENDING_LIFE > now)
                });
                match found {
                    Some(p) => Response::json(200, json(&pending_view(p))),
                    None => refuse(404, "not_found", "no enrolment waits under that code"),
                }
            }
            "/desk/devices" => match self.devices(req, now) {
                Some(answer) => Response::json(200, json(&answer)),
                None => refuse(401, "sign_in", "sign in on a listed device first"),
            },
            "/desk/terminals" => {
                if self.signed_in(req, now).is_none() {
                    return refuse(401, "sign_in", "sign in on a listed device first");
                }
                match self.terminals() {
                    Ok(t) => Response::json(200, json(&t)),
                    Err(why) => refuse(500, "terminals", why),
                }
            }
            _ => refuse(404, "not_found", "the desk has no such page"),
        }
    }

    fn health(&self, now: i64) -> Health {
        let state = self.lock();
        Health {
            version: env!("CARGO_PKG_VERSION"),
            started: self.started,
            time: when::text(now),
            list: state.keeper.list().map(|l| list_state(l, now)),
            stored_number: state.keeper.number(),
            refusal: state.keeper.refusal(),
            bad_requests: self.counts.bad_requests.load(Ordering::Relaxed),
            faults: self.counts.faults.load(Ordering::Relaxed),
            busy: self.counts.busy.load(Ordering::Relaxed),
            sign_ins: state.sign_ins,
            refused_sign_ins: state.refused_sign_ins,
            pending: state.pending.iter().filter(|p| p.asked + PENDING_LIFE > now).count(),
        }
    }

    fn devices(&self, req: &Request, now: i64) -> Option<DevicesAnswer> {
        let value = req.cookie(session::COOKIE)?;
        let state = self.lock();
        let (session, me) = holds(&state, value, now)?;
        let list = state.keeper.list()?;
        let devices = list
            .devices
            .iter()
            .map(|d| DeviceView {
                name: d.name.clone(),
                opens: d.opens.clone(),
                devices: d.devices,
                shown: shown(d.devices),
                code: list::code(&d.id, &d.key).unwrap_or_default(),
            })
            .collect();
        Some(DevicesAnswer {
            me,
            session_ends: when::text(session.issued + session::LIFE),
            list: Some(list_state(list, now)),
            refusal: state.keeper.refusal(),
            devices,
            pending: state
                .pending
                .iter()
                .filter(|p| p.asked + PENDING_LIFE > now)
                .map(pending_view)
                .collect(),
            recent: state
                .recent
                .iter()
                .rev()
                .map(|(device, at)| SignInView {
                    device: device.clone(),
                    at: when::text(*at),
                })
                .collect(),
        })
    }

    /// The terminals file, parsed and written out again. No file is no terminal.
    fn terminals(&self) -> Result<Terminals, &'static str> {
        const BAD: &str = "the terminals file is not a list of names and https addresses";
        let Some(path) = &self.config.terminals else {
            return Ok(Terminals::default());
        };
        let bytes = match std::fs::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Terminals::default()),
            Ok(m) if m.is_file() && m.len() <= MAX_TERMINALS_FILE => {
                std::fs::read(path).map_err(|_| "the terminals file cannot be read")?
            }
            _ => return Err("the terminals file cannot be read"),
        };
        let parsed: Terminals = serde_json::from_slice(&bytes).map_err(|_| BAD)?;
        let name_ok = |n: &str| (1..=64).contains(&n.chars().count()) && !n.chars().any(char::is_control);
        let url_ok = |u: &str| {
            u.len() <= 512
                && u.len() > "https://".len()
                && u.starts_with("https://")
                && u.bytes().all(|c| c.is_ascii_graphic())
        };
        if parsed.terminals.len() > MAX_TERMINALS
            || !parsed.terminals.iter().all(|t| name_ok(&t.name) && url_ok(&t.url))
        {
            return Err(BAD);
        }
        Ok(parsed)
    }

    fn post(&self, req: &Request, now: i64) -> Response {
        if req.header("origin") != Some(self.config.rp.origin.as_str()) {
            return refuse(403, "origin", "a POST to the desk comes from the desk's own page");
        }
        match req.path.as_str() {
            "/desk/challenge" => match self.lock().challenges.issue(now) {
                Ok(challenge) => Response::json(
                    200,
                    json(&ChallengeAnswer {
                        challenge: b64::url_encode(&challenge),
                        rp_id: &self.config.rp.id,
                        life: passkey::CHALLENGE_LIFE,
                    }),
                ),
                Err(_) => refuse(500, "provider", "the provider gave no challenge"),
            },
            SIGN_IN => self.sign_in(&req.body, now),
            "/desk/enrol" => self.enrol(&req.body, now),
            "/desk/sign-out" => self.sign_out(req, now),
            "/api/verify" => self.verify(req, now),
            path if own(path) => refuse(404, "not_found", "the desk has no such page"),
            _ => refuse(405, "method", "the desk passes on one POST: /api/verify"),
        }
    }

    /// The checks of one sign-in, in the order `passkey` gives. `Ok` is the cookie's value and
    /// the device's name.
    fn try_sign_in(&self, state: &mut State, body: &[u8], now: i64) -> Result<(String, String), &'static str> {
        let text: AnswerText = serde_json::from_slice(body).map_err(|_| FORM)?;
        let answer = text.decode()?;
        let challenge = passkey::challenge_of(&self.config.rp, &answer)?;
        if !state.challenges.take(&challenge, now) {
            return Err(NOT_OURS);
        }
        let device = state.keeper.list().ok_or(NO_LIST)?.device(&text.id).ok_or(NOT_LISTED)?;
        if !device.reads() {
            return Err(NO_READ);
        }
        passkey::verify(&self.config.rp, &device.point, &answer)?;
        let name = device.name.clone();
        let cookie = state
            .sessions
            .mint(&text.id, now)
            .map_err(|_| "the provider refused to make the sign-in")?;
        Ok((cookie, name))
    }

    fn sign_in(&self, body: &[u8], now: i64) -> Response {
        let mut state = self.lock();
        match self.try_sign_in(&mut state, body, now) {
            Ok((cookie, device)) => {
                state.sign_ins += 1;
                if state.recent.len() >= MAX_RECENT {
                    state.recent.remove(0);
                }
                state.recent.push((device.clone(), now));
                log(&format!("sign-in device={device} at={}", when::text(now)));
                let list = state.keeper.list().map(|l| list_state(l, now));
                Response::json(
                    200,
                    json(&SignedIn {
                        device,
                        list,
                        next: FIRST_SCREEN,
                    }),
                )
                .with_header("Set-Cookie", session::set_cookie(&cookie))
            }
            Err(why) => {
                state.refused_sign_ins += 1;
                log(&format!("sign-in refused at={}: {why}", when::text(now)));
                // The page is told which of its own steps to take, and no more than that; the
                // exact reason is in the log.
                let told = match why {
                    NOT_LISTED | NO_LIST | NO_READ => why,
                    _ => "the passkey answer was refused",
                };
                refuse(401, "refused", told)
            }
        }
    }

    fn try_enrol(&self, state: &mut State, body: &[u8], now: i64) -> Result<PendingView, &'static str> {
        let text: EnrolText = serde_json::from_slice(body).map_err(|_| FORM)?;
        if !list::device_name(&text.name) {
            return Err("a device's name is 1 to 32 of a-z, 0-9 and -, and does not start with -");
        }
        if text.alg != passkey::ALG_ES256 {
            return Err("the passkey is not an ES256 key");
        }
        let spki = b64::url_decode(&text.public_key).ok_or(FORM)?;
        let point = passkey::point_of_spki(&spki)?;
        let id = b64::url_decode(&text.proof.id).ok_or(FORM)?;
        if id.is_empty() || id.len() > 1023 {
            return Err(FORM);
        }
        let answer = text.proof.decode()?;
        let challenge = passkey::challenge_of(&self.config.rp, &answer)?;
        if !state.challenges.take(&challenge, now) {
            return Err(NOT_OURS);
        }
        let synced = passkey::verify(&self.config.rp, point, &answer)?;
        if state.keeper.list().is_some_and(|l| l.device(&text.proof.id).is_some()) {
            return Err("this passkey is already on the device list in force");
        }
        let key = b64::url_encode(point);
        let code = list::code(&text.proof.id, &key)?;
        state
            .pending
            .retain(|p| p.asked + PENDING_LIFE > now && p.id != text.proof.id);
        if state.pending.len() >= MAX_PENDING {
            state.pending.remove(0);
        }
        let pending = Pending {
            name: text.name,
            id: text.proof.id,
            key,
            code,
            synced,
            asked: now,
        };
        let view = pending_view(&pending);
        state.pending.push(pending);
        Ok(view)
    }

    fn enrol(&self, body: &[u8], now: i64) -> Response {
        let mut state = self.lock();
        match self.try_enrol(&mut state, body, now) {
            Ok(view) => {
                log(&format!(
                    "enrolment asked name={} code={} at={}",
                    view.name,
                    view.code,
                    when::text(now)
                ));
                let view = EnrolView {
                    pending: view,
                    signer: state.keeper.signer().text().to_string(),
                    first: state.keeper.first(),
                };
                Response::json(200, json(&view))
            }
            Err(why) => {
                log(&format!("enrolment refused at={}: {why}", when::text(now)));
                refuse(400, "refused", why)
            }
        }
    }

    fn sign_out(&self, req: &Request, now: i64) -> Response {
        let mut state = self.lock();
        let session = req.cookie(session::COOKIE).and_then(|v| state.sessions.check(v, now));
        let res = match session.map(|s| state.sessions.sign_out(&s, now)) {
            Some(Err(_)) => refuse(500, "provider", "the provider refused to end the sign-in"),
            _ => Response::json(200, "{\"signed_out\":true}".to_string()),
        };
        res.with_header("Set-Cookie", session::clear_cookie())
    }

    /// The one `POST` the reader takes: an envelope to verify, in hex. The desk reads the hex
    /// and writes it out again.
    fn verify(&self, req: &Request, now: i64) -> Response {
        if self.signed_in(req, now).is_none() {
            return refuse(401, "sign_in", "sign in on a listed device first");
        }
        let envelope = std::str::from_utf8(&req.body)
            .ok()
            .and_then(|text| hex::decode(text.trim()).ok())
            .filter(|bytes| !bytes.is_empty());
        let Some(envelope) = envelope else {
            return refuse(400, "bad_request", "verify: the body must be the envelope as hex");
        };
        let none = std::collections::BTreeMap::new();
        match self
            .config
            .reader
            .ask("POST", "/api/verify", &none, hex::encode(envelope).as_bytes())
        {
            Ok(relay::Answer::Whole(res)) => res,
            Ok(relay::Answer::Events(_)) => refuse(502, "reader", "the reader answered a call with a stream"),
            Err(why) => refuse(502, "reader", why),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures as fx;
    use crate::http::tests::{send, t12_list};
    use crate::sshsig::Signer;
    use plasma_core_console::http as rd;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicI64, AtomicU64};

    /// An hour after list 7 was signed.
    const NOW: i64 = 1_798_052_400 + 3600;
    const LIST_7_ENDS: i64 = 1_798_052_400 + 30 * 86_400;

    /// A reader that says what it was asked, and whose live stream counts upward from `after`.
    struct TestReader {
        started: u64,
        asked: Arc<AtomicU64>,
    }

    impl rd::Host<u64> for TestReader {
        fn answer(&mut self, req: rd::Request) -> rd::Reply<u64> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if req.path == "/api/live" {
                return rd::Reply::Events(req.q_u64("after").unwrap_or(0));
            }
            let seen = serde_json::json!({
                "started": self.started,
                "method": req.method,
                "path": req.path,
                "query": req.query,
                "body": String::from_utf8_lossy(&req.body),
            });
            let res = rd::Response::json(200, seen.to_string());
            rd::Reply::Whole(if req.path.starts_with("/ui/") {
                res.with_csp(rd::UI_CSP)
            } else {
                res
            })
        }

        fn tick(&mut self) {}

        fn frames(&mut self, place: &mut u64) -> Vec<u8> {
            *place += 1;
            format!("event: entry\ndata: {place}\n\n").into_bytes()
        }
    }

    struct Rig {
        desk: Arc<Desk>,
        time: Arc<AtomicI64>,
        list_dir: PathBuf,
        reader: SocketAddr,
        /// How many requests reached the reader.
        asked: Arc<AtomicU64>,
    }

    fn real_reader(started: u64) -> (SocketAddr, Arc<AtomicU64>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let asked = Arc::new(AtomicU64::new(0));
        let theirs = asked.clone();
        std::thread::spawn(move || {
            let pace = rd::Pace {
                within: Duration::from_secs(2),
                every: Duration::from_millis(40),
                ..rd::Pace::default()
            };
            let _ = rd::serve_events(listener, pace, TestReader { started, asked: theirs });
        });
        (addr, asked)
    }

    /// A desk with list 7 in force (the mac, and the phone as one key on 2 devices), in front
    /// of a reader of its own.
    fn rig(name: &str) -> Rig {
        rig_with(name, fx::LIST_7, fx::LIST_7_SIG, None)
    }

    fn rig_with(name: &str, list: &str, sig: &str, terminals: Option<PathBuf>) -> Rig {
        let list_dir = fx::folder(&format!("{name}-list"));
        let store = fx::folder(&format!("{name}-store"));
        fx::put_list(&list_dir, list, sig);
        let (reader, asked) = real_reader(41);
        let time = Arc::new(AtomicI64::new(NOW));
        let theirs = time.clone();
        let keeper = Keeper::open(Signer::parse(fx::SIGNER_ED).unwrap(), 6, &store).unwrap();
        let config = Config {
            rp: Rp::new(fx::ORIGIN, fx::RP_ID).unwrap(),
            reader: Reader {
                addr: reader.to_string(),
                within: Duration::from_secs(5),
            },
            list_dir: list_dir.clone(),
            terminals,
            tick: Duration::from_millis(40),
        };
        let desk = Desk::open(
            config,
            keeper,
            Arc::new(Counts::default()),
            Box::new(move || theirs.load(Ordering::SeqCst)),
        )
        .unwrap();
        let line = desk.look().expect("the first look judges the folder");
        assert!(line.starts_with("device list taken: in force number="), "{line}");
        Rig {
            desk,
            time,
            list_dir,
            reader,
            asked,
        }
    }

    fn whole(reply: Reply) -> Response {
        match reply {
            Reply::Whole(res) => res,
            Reply::Events(_) => panic!("a whole answer, not a stream"),
        }
    }

    fn body(res: &Response) -> serde_json::Value {
        serde_json::from_slice(&res.body)
            .unwrap_or_else(|_| panic!("JSON, got {:?}", String::from_utf8_lossy(&res.body)))
    }

    fn post(path: &str, body: &str) -> Request {
        Request::new("POST", path)
            .with_header("Origin", fx::ORIGIN)
            .with_body(body.as_bytes())
    }

    fn answer_json(a: fx::Answer) -> String {
        serde_json::json!({
            "id": a.id,
            "authenticatorData": a.auth,
            "clientDataJSON": a.client,
            "signature": a.sig,
        })
        .to_string()
    }

    fn get(cookie: &str, path: &str) -> Request {
        Request::new("GET", path).with_header("Cookie", &format!("{}={cookie}", session::COOKIE))
    }

    impl Rig {
        fn plant(&self, challenge: usize) {
            let now = self.time.load(Ordering::SeqCst);
            self.desk.lock().challenges.plant(fx::CHALLENGES[challenge], now);
        }

        /// Sign in with an answer to the given challenge. The answer, and the cookie's value
        /// when one was set.
        fn sign_in(&self, challenge: usize, a: fx::Answer) -> (Response, Option<String>) {
            self.plant(challenge);
            let res = whole(self.desk.answer(post(SIGN_IN, &answer_json(a))));
            let cookie = res.extra("Set-Cookie").map(|line| {
                let value = line.split(';').next().unwrap();
                value
                    .strip_prefix("__Host-desk=")
                    .expect("the cookie's name")
                    .to_string()
            });
            (res, cookie)
        }

        fn cookie(&self, challenge: usize, a: fx::Answer) -> String {
            let (res, cookie) = self.sign_in(challenge, a);
            assert_eq!(res.status, 200, "{}", String::from_utf8_lossy(&res.body));
            cookie.expect("a cookie")
        }

        fn status(&self, req: Request) -> u16 {
            whole(self.desk.answer(req)).status
        }

        fn serve(&self) -> SocketAddr {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let desk = self.desk.clone();
            let counts = desk.counts();
            std::thread::spawn(move || {
                let _ =
                    crate::http::serve_within(listener, Duration::from_secs(2), counts, move |req| desk.answer(req));
            });
            addr
        }
    }

    #[test]
    fn with_no_sign_in_nothing_reaches_the_reader() {
        let rig = rig("no-sign-in");
        for path in ["/", "/index.html", "/ui", "/ui/"] {
            let res = whole(rig.desk.answer(Request::new("GET", path)));
            assert_eq!((res.status, res.extra("Location")), (303, Some(SIGN_IN)), "{path}");
        }
        for path in [
            "/api/overview",
            "/api/live",
            "/ui/app.js",
            "/api/../desk/health",
            "/desk/devices",
            "/desk/terminals",
        ] {
            assert_eq!(rig.status(Request::new("GET", path)), 401, "{path}");
            assert_eq!(rig.status(get("not-a-cookie", path)), 401, "{path}");
            assert_eq!(rig.status(get("AAAA.AAAA", path)), 401, "{path}");
        }
        assert_eq!(rig.status(post("/api/verify", "00ff")), 401);
        assert_eq!(rig.asked.load(Ordering::SeqCst), 0, "the reader was asked nothing");

        // What anyone may read.
        for path in [SIGN_IN, "/desk/sign-in.js", "/desk/sign-in.css", "/desk/health"] {
            assert_eq!(rig.status(Request::new("GET", path)), 200, "{path}");
        }
        for path in ["/desk", "/desk/", "/desk/nothing", "/desk/sign-in/x"] {
            assert_eq!(rig.status(Request::new("GET", path)), 404, "{path}");
            assert_eq!(rig.status(post(path, "")), 404, "{path}");
        }
        assert_eq!(rig.asked.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_listed_device_signs_in_and_reads_through_the_desk() {
        let rig = rig("sign-in");
        let (res, cookie) = rig.sign_in(0, fx::MAC_OK_0);
        assert_eq!(res.status, 200);
        let said = body(&res);
        assert_eq!(said["device"], "mac");
        assert_eq!(said["next"], "/ui/");
        assert_eq!(said["list"]["number"], 7);
        assert_eq!(said["list"]["ended"], false);
        assert_eq!(said["list"]["note"], serde_json::Value::Null);

        // The cookie: this host only, TLS only, not for scripts, never sent from another site.
        let line = res.extra("Set-Cookie").unwrap();
        assert!(line.starts_with("__Host-desk="), "{line}");
        for part in [
            "; Path=/",
            "; Secure",
            "; HttpOnly",
            "; SameSite=Strict",
            "; Max-Age=43200",
        ] {
            assert!(line.contains(part), "{part} in {line}");
        }
        assert!(!line.contains("Domain"), "{line}");
        let cookie = cookie.unwrap();

        // A read call goes to the reader, with its query written out again.
        let req = get(&cookie, "/api/ledger")
            .with_query("from", "1 2")
            .with_query("x", "100%");
        let res = whole(rig.desk.answer(req));
        assert_eq!(res.status, 200);
        let seen = body(&res);
        assert_eq!(seen["method"], "GET");
        assert_eq!(seen["path"], "/api/ledger");
        assert_eq!(seen["query"]["from"], "1 2");
        assert_eq!(seen["query"]["x"], "100%");
        assert_eq!(seen["started"], 41);
        assert_eq!(res.csp, crate::http::CSP);
        let ui = whole(rig.desk.answer(get(&cookie, "/ui/index.html")));
        assert_eq!((ui.status, ui.csp), (200, crate::http::UI_CSP));

        // The sign-in is on record: device and time.
        let devices = body(&whole(rig.desk.answer(get(&cookie, "/desk/devices"))));
        assert_eq!(devices["me"], "mac");
        assert_eq!(devices["recent"][0]["device"], "mac");
        assert_eq!(devices["recent"][0]["at"], when::text(NOW));
        assert_eq!(devices["session_ends"], when::text(NOW + session::LIFE));
        let health = body(&whole(rig.desk.answer(Request::new("GET", "/desk/health"))));
        assert_eq!(health["sign_ins"], 1);
        assert_eq!(health["refused_sign_ins"], 0);
        assert_eq!(health["list"]["number"], 7);
        assert_eq!(health["stored_number"], 7);
        assert_eq!(health["started"], NOW);
    }

    #[test]
    fn a_shared_passkey_is_shown_as_one_key_on_n_devices() {
        let rig = rig("shared");
        let cookie = rig.cookie(1, fx::PHONE_OK_1);
        let devices = body(&whole(rig.desk.answer(get(&cookie, "/desk/devices"))));
        assert_eq!(devices["me"], "phone");
        let listed = devices["devices"].as_array().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0]["name"], "mac");
        assert_eq!(listed[0]["shown"], "one key on 1 device");
        assert_eq!(listed[0]["code"], fx::MAC_CODE);
        assert_eq!(listed[1]["name"], "phone");
        assert_eq!(listed[1]["devices"], 2);
        assert_eq!(listed[1]["shown"], "one key on 2 devices");
    }

    #[test]
    fn an_answer_is_good_once() {
        let rig = rig("once");
        let (first, _) = rig.sign_in(0, fx::MAC_OK_0);
        assert_eq!(first.status, 200);
        // The same answer again: its challenge is used up.
        let again = whole(rig.desk.answer(post(SIGN_IN, &answer_json(fx::MAC_OK_0))));
        assert_eq!(again.status, 401);
        assert!(again.extra("Set-Cookie").is_none());
        // An answer to a challenge this desk never gave.
        let never = whole(rig.desk.answer(post(SIGN_IN, &answer_json(fx::MAC_OK_1))));
        assert_eq!(never.status, 401);
        // And one whose challenge has grown old.
        rig.plant(2);
        rig.time.fetch_add(passkey::CHALLENGE_LIFE, Ordering::SeqCst);
        let old = whole(rig.desk.answer(post(SIGN_IN, &answer_json(fx::MAC_OK_2))));
        assert_eq!(old.status, 401);
        let health = body(&whole(rig.desk.answer(Request::new("GET", "/desk/health"))));
        assert_eq!(
            (health["sign_ins"].as_u64(), health["refused_sign_ins"].as_u64()),
            (Some(1), Some(3))
        );
    }

    #[test]
    fn a_sign_in_that_is_wrong_in_one_thing_gets_no_cookie() {
        let rig = rig("refused");
        let general = "the passkey answer was refused";
        let cases = [
            (0, fx::MAC_NO_UV, general),
            (0, fx::MAC_NO_UP, general),
            (0, fx::MAC_OTHER_ORIGIN, general),
            (0, fx::MAC_CREATE_TYPE, general),
            (0, fx::MAC_OTHER_RP, general),
            (0, fx::MAC_CROSS_ORIGIN, general),
            (0, fx::MAC_BY_PHONE_KEY, general),
            (0, fx::TABLET_OK_0, NOT_LISTED),
        ];
        for (i, (challenge, answer, told)) in cases.into_iter().enumerate() {
            let (res, cookie) = rig.sign_in(challenge, answer);
            assert_eq!(res.status, 401, "case {i}");
            assert_eq!(body(&res)["detail"], told, "case {i}");
            assert!(cookie.is_none(), "case {i}");
        }
        for bad in ["", "{}", "[]", "not json", r#"{"id":"x"}"#] {
            let res = whole(rig.desk.answer(post(SIGN_IN, bad)));
            assert_eq!(res.status, 401, "{bad}");
            assert!(res.extra("Set-Cookie").is_none(), "{bad}");
        }
        // A field more than the page sends is not read past.
        rig.plant(0);
        let mut more: serde_json::Value = serde_json::from_str(&answer_json(fx::MAC_OK_0)).unwrap();
        more["userHandle"] = "AAAA".into();
        assert_eq!(rig.status(post(SIGN_IN, &more.to_string())), 401);
        assert_eq!(rig.asked.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_post_from_anywhere_but_the_desks_own_page_is_refused() {
        let rig = rig("origin");
        rig.plant(0);
        let good = answer_json(fx::MAC_OK_0);
        let none = Request::new("POST", SIGN_IN).with_body(good.as_bytes());
        assert_eq!(rig.status(none), 403);
        for origin in [
            "https://other.test",
            "null",
            "https://console.test.evil.test",
            "http://console.test",
            "",
        ] {
            let req = Request::new("POST", SIGN_IN)
                .with_header("Origin", origin)
                .with_body(good.as_bytes());
            assert_eq!(rig.status(req), 403, "{origin}");
        }
        let twice = post(SIGN_IN, &good).with_header("Origin", fx::ORIGIN);
        assert_eq!(rig.status(twice), 403, "an origin sent twice is not one");
        for path in [
            "/desk/challenge",
            "/desk/enrol",
            "/desk/sign-out",
            "/api/verify",
            "/api/overview",
        ] {
            assert_eq!(rig.status(Request::new("POST", path)), 403, "{path}");
        }
        // The challenge was not used up by any of them.
        assert_eq!(rig.status(post(SIGN_IN, &good)), 200);
    }

    #[test]
    fn a_challenge_is_given_to_the_desks_own_page() {
        let rig = rig("challenge");
        let res = whole(rig.desk.answer(post("/desk/challenge", "")));
        assert_eq!(res.status, 200);
        let said = body(&res);
        assert_eq!(said["rpId"], fx::RP_ID);
        assert_eq!(said["life"], 300);
        let challenge = b64::url_decode(said["challenge"].as_str().unwrap()).unwrap();
        assert_eq!(challenge.len(), passkey::CHALLENGE_LEN);
        let other = body(&whole(rig.desk.answer(post("/desk/challenge", ""))));
        assert_ne!(said["challenge"], other["challenge"]);
        assert!(rig.desk.lock().challenges.take(&challenge, NOW + 1));
    }

    #[test]
    fn a_sign_in_ends_after_twelve_hours_and_at_a_sign_out() {
        let rig = rig("ends");
        let cookie = rig.cookie(0, fx::MAC_OK_0);
        let other = rig.cookie(1, fx::MAC_OK_1);
        assert_eq!(rig.status(get(&cookie, "/api/health")), 200);

        // Sign out: that sign-in is over at once, the other one is not.
        let out = Request::new("POST", "/desk/sign-out")
            .with_header("Origin", fx::ORIGIN)
            .with_header("Cookie", &format!("__Host-desk={cookie}"));
        let res = whole(rig.desk.answer(out));
        assert_eq!(res.status, 200);
        let cleared = res.extra("Set-Cookie").unwrap();
        assert!(
            cleared.starts_with("__Host-desk=;") && cleared.contains("Max-Age=0"),
            "{cleared}"
        );
        assert_eq!(rig.status(get(&cookie, "/api/health")), 401);
        assert_eq!(rig.status(get(&other, "/api/health")), 200);
        // A sign-out with no sign-in is answered the same.
        assert_eq!(rig.status(post("/desk/sign-out", "")), 200);

        rig.time.store(NOW + session::LIFE - 1, Ordering::SeqCst);
        assert_eq!(rig.status(get(&other, "/api/health")), 200);
        rig.time.store(NOW + session::LIFE, Ordering::SeqCst);
        assert_eq!(rig.status(get(&other, "/api/health")), 401);
        assert_eq!(rig.status(get(&other, "/desk/devices")), 401);
    }

    #[test]
    fn a_device_taken_off_the_list_is_out_when_the_new_list_arrives() {
        let rig = rig("removed");
        let mac = rig.cookie(0, fx::MAC_OK_0);
        let phone = rig.cookie(1, fx::PHONE_OK_1);
        assert_eq!(rig.status(get(&phone, "/api/health")), 200);
        assert!(rig.desk.look().is_none(), "an unchanged folder is not judged again");

        // List 8 names the mac only.
        fx::put_list(&rig.list_dir, fx::LIST_8, fx::LIST_8_SIG);
        let line = rig.desk.look().unwrap();
        assert!(line.starts_with("device list taken: in force number=8 "), "{line}");
        let before = rig.asked.load(Ordering::SeqCst);
        assert_eq!(rig.status(get(&phone, "/api/health")), 401);
        assert_eq!(rig.status(get(&phone, "/desk/devices")), 401);
        assert_eq!(
            rig.asked.load(Ordering::SeqCst),
            before,
            "nothing of the phone's reached the reader"
        );
        assert_eq!(rig.status(get(&mac, "/api/health")), 200);

        // The phone cannot sign in again either, and is told why.
        let (res, cookie) = rig.sign_in(2, fx::PHONE_OK_2);
        assert_eq!(res.status, 401);
        assert_eq!(body(&res)["detail"], NOT_LISTED);
        assert!(cookie.is_none());
    }

    #[test]
    fn an_older_list_in_the_folder_is_refused_and_the_newer_one_stays() {
        let rig = rig("older");
        let mac = rig.cookie(0, fx::MAC_OK_0);
        fx::put_list(&rig.list_dir, fx::LIST_8, fx::LIST_8_SIG);
        assert!(rig.desk.look().unwrap().contains("number=8 "));

        for (list, sig, why) in [
            (fx::LIST_7, fx::LIST_7_SIG, "lower than one this desk has accepted"),
            (fx::LIST_6, fx::LIST_6_SIG, "lower than one this desk has accepted"),
            (fx::LIST_8, fx::LIST_7_SIG, "does not verify"),
            (
                fx::LIST_7,
                fx::LIST_7_SIG_STRANGER,
                "not signed with the key this desk was installed with",
            ),
        ] {
            fx::put_list(&rig.list_dir, list, sig);
            let line = rig.desk.look().unwrap();
            assert!(
                line.starts_with("device list refused (") && line.contains(why),
                "{line}"
            );
            assert!(
                line.ends_with("in force number=8 signed=2026-12-24T19:00:00Z ends=2027-01-23T19:00:00Z devices=1"),
                "{line}"
            );
            let health = body(&whole(rig.desk.answer(Request::new("GET", "/desk/health"))));
            assert_eq!(health["list"]["number"], 8);
            assert_eq!(health["stored_number"], 8);
            assert!(health["refusal"].as_str().unwrap().contains(why), "{health}");
            // The phone, which list 7 named, is not back.
            assert_eq!(rig.sign_in(1, fx::PHONE_OK_1).0.status, 401);
            assert_eq!(rig.status(get(&mac, "/api/health")), 200);
        }

        // The folder emptied: the list in force stays, and the desk says what it sees.
        std::fs::remove_file(rig.list_dir.join(list::SIG_FILE)).unwrap();
        let line = rig.desk.look().unwrap();
        assert!(line.contains("refused") && line.contains("number=8 "), "{line}");
        assert_eq!(rig.status(get(&mac, "/api/health")), 200);
    }

    #[test]
    fn past_its_end_date_the_list_still_opens_the_page_to_read_and_the_desk_says_why() {
        let rig = rig("ended");
        // Inside the last 7 days: a warning, and nothing else changes.
        rig.time.store(LIST_7_ENDS - 3 * 86_400, Ordering::SeqCst);
        let (res, _) = rig.sign_in(0, fx::MAC_OK_0);
        assert_eq!(res.status, 200);
        let said = body(&res);
        assert_eq!(
            (said["list"]["warn"].as_bool(), said["list"]["ended"].as_bool()),
            (Some(true), Some(false))
        );
        assert!(
            said["list"]["note"]
                .as_str()
                .unwrap()
                .contains("ends on 2027-01-22T19:00:00Z"),
            "{said}"
        );

        // Past the end: sign-in is not refused, reading goes on, and every place says why.
        rig.time.store(LIST_7_ENDS + 86_400, Ordering::SeqCst);
        let (res, cookie) = rig.sign_in(1, fx::MAC_OK_1);
        assert_eq!(res.status, 200);
        let said = body(&res);
        assert_eq!(
            (said["list"]["warn"].as_bool(), said["list"]["ended"].as_bool()),
            (Some(false), Some(true))
        );
        let note = said["list"]["note"].as_str().unwrap();
        assert!(
            note.contains("ended on 2027-01-22T19:00:00Z") && note.contains("still opens to read"),
            "{note}"
        );
        let cookie = cookie.unwrap();
        assert_eq!(rig.status(get(&cookie, "/api/overview")), 200);
        let health = body(&whole(rig.desk.answer(Request::new("GET", "/desk/health"))));
        assert_eq!(health["list"]["ended"], true);
        assert_eq!(health["list"]["note"], said["list"]["note"]);
        let devices = body(&whole(rig.desk.answer(get(&cookie, "/desk/devices"))));
        assert_eq!(devices["list"]["ended"], true);
    }

    #[test]
    fn a_new_device_gets_a_code_and_nothing_else_until_a_signed_list_names_it() {
        let rig = rig("enrol");
        rig.plant(3);
        let ask = serde_json::json!({
            "name": "tablet",
            "publicKey": fx::TABLET_SPKI,
            "alg": -7,
            "proof": serde_json::from_str::<serde_json::Value>(&answer_json(fx::TABLET_SYNCED_3)).unwrap(),
        });
        let res = whole(rig.desk.answer(post("/desk/enrol", &ask.to_string())));
        assert_eq!(res.status, 200, "{}", String::from_utf8_lossy(&res.body));
        assert!(res.extra("Set-Cookie").is_none(), "an enrolment is not a sign-in");
        let said = body(&res);
        // The code is the one the Mac computes from the line (the fixture's was made with
        // another program).
        assert_eq!(said["code"], fx::TABLET_CODE);
        assert_eq!(said["line"], list::line("tablet", fx::TABLET_ID, fx::TABLET_KEY, 1));
        assert_eq!(said["synced"], true);
        assert_eq!(said["name"], "tablet");
        // What the page fills the operator's command with: the public key a list must be signed
        // with, and no first number, because this desk has a list.
        assert_eq!(said["signer"], fx::SIGNER_ED.split(' ').nth(1).unwrap());
        assert!(said["first"].is_null(), "{said}");

        // The operator's command fetches the line by the whole code, and only by it.
        let by_code = Request::new("GET", "/desk/pending").with_query("code", fx::TABLET_CODE);
        let fetched = whole(rig.desk.answer(by_code));
        assert_eq!(fetched.status, 200);
        let fetched = body(&fetched);
        for field in ["name", "code", "line", "synced", "asked"] {
            assert_eq!(fetched[field], said[field], "{field}");
        }
        assert!(fetched.get("signer").is_none(), "{fetched}");
        for code in ["", &fx::TABLET_CODE[..9], fx::MAC_CODE, "0000-0000-0000-0000-0000-0000"] {
            let req = Request::new("GET", "/desk/pending").with_query("code", code);
            assert_eq!(rig.status(req), 404, "{code}");
        }
        assert_eq!(rig.status(Request::new("GET", "/desk/pending")), 404);

        // The tablet is on no list: it cannot sign in, and a signed-in device sees it waiting.
        assert_eq!(rig.sign_in(0, fx::TABLET_OK_0).0.status, 401);
        let mac = rig.cookie(1, fx::MAC_OK_1);
        let devices = body(&whole(rig.desk.answer(get(&mac, "/desk/devices"))));
        assert_eq!(devices["pending"][0]["code"], fx::TABLET_CODE);
        assert_eq!(devices["devices"].as_array().unwrap().len(), 2);

        // After half an hour the enrolment is gone.
        rig.time.fetch_add(PENDING_LIFE, Ordering::SeqCst);
        let late = Request::new("GET", "/desk/pending").with_query("code", fx::TABLET_CODE);
        assert_eq!(rig.status(late), 404);
    }

    #[test]
    fn an_enrolment_without_a_proof_by_its_own_key_is_refused() {
        let rig = rig("enrol-refused");
        let proof = |a: fx::Answer| serde_json::from_str::<serde_json::Value>(&answer_json(a)).unwrap();
        let ask = |name: &str, key: &str, alg: i64, a: fx::Answer| {
            serde_json::json!({ "name": name, "publicKey": key, "alg": alg, "proof": proof(a) }).to_string()
        };
        let mac_spki = {
            let mut spki = b64::url_decode(fx::TABLET_SPKI).unwrap();
            spki.truncate(26);
            spki.extend_from_slice(&b64::url_decode(fx::MAC_KEY).unwrap());
            b64::url_encode(&spki)
        };
        let cases = [
            // The tablet's key with an answer signed by the mac's.
            (0, ask("tablet", fx::TABLET_SPKI, -7, fx::MAC_OK_0), "does not verify"),
            // No user verification in the proof.
            (0, ask("mac2", &mac_spki, -7, fx::MAC_NO_UV), "verified"),
            // Another algorithm, a name the list could not hold, a key that is not a key.
            (3, ask("tablet", fx::TABLET_SPKI, -8, fx::TABLET_SYNCED_3), "ES256"),
            (3, ask("Tablet 1", fx::TABLET_SPKI, -7, fx::TABLET_SYNCED_3), "name"),
            (
                3,
                ask("tablet", fx::TABLET_KEY, -7, fx::TABLET_SYNCED_3),
                "P-256 key as a browser gives it",
            ),
            // A key that already stands on the list.
            (
                0,
                ask("mac2", &mac_spki, -7, fx::MAC_OK_0),
                "already on the device list",
            ),
        ];
        for (i, (challenge, text, why)) in cases.into_iter().enumerate() {
            rig.plant(challenge);
            let res = whole(rig.desk.answer(post("/desk/enrol", &text)));
            assert_eq!(res.status, 400, "case {i}");
            assert!(
                body(&res)["detail"].as_str().unwrap().contains(why),
                "case {i}: {}",
                body(&res)
            );
        }
        // A proof for a challenge this desk never gave.
        let res = whole(rig.desk.answer(post(
            "/desk/enrol",
            &ask("tablet", fx::TABLET_SPKI, -7, fx::TABLET_OK_0),
        )));
        assert_eq!(body(&res)["detail"], NOT_OURS);
        for bad in ["", "{}", r#"{"name":"tablet"}"#] {
            assert_eq!(rig.status(post("/desk/enrol", bad)), 400, "{bad}");
        }
        let health = body(&whole(rig.desk.answer(Request::new("GET", "/desk/health"))));
        assert_eq!(health["pending"], 0);
    }

    #[test]
    fn one_enrolment_more_than_the_most_drops_the_oldest() {
        let rig = rig("enrol-cap");
        let mut state = rig.desk.lock();
        for i in 0..MAX_PENDING {
            state.pending.push(Pending {
                name: format!("d{i}"),
                id: format!("id{i}"),
                key: String::new(),
                code: format!("code{i}"),
                synced: false,
                asked: NOW,
            });
        }
        state.challenges.plant(fx::CHALLENGES[3], NOW);
        let ask = serde_json::json!({
            "name": "tablet",
            "publicKey": fx::TABLET_SPKI,
            "alg": -7,
            "proof": serde_json::from_str::<serde_json::Value>(&answer_json(fx::TABLET_SYNCED_3)).unwrap(),
        });
        let view = rig.desk.try_enrol(&mut state, ask.to_string().as_bytes(), NOW).unwrap();
        assert_eq!(view.code, fx::TABLET_CODE);
        assert_eq!(state.pending.len(), MAX_PENDING);
        assert_eq!(state.pending[0].name, "d1");
        assert_eq!(state.pending[MAX_PENDING - 1].name, "tablet");
    }

    #[test]
    fn only_get_and_one_post_are_passed_on() {
        let rig = rig("methods");
        let cookie = rig.cookie(0, fx::MAC_OK_0);
        let signed = |method: &str, path: &str, body: &str| {
            Request::new(method, path)
                .with_header("Origin", fx::ORIGIN)
                .with_header("Cookie", &format!("__Host-desk={cookie}"))
                .with_body(body.as_bytes())
        };
        // The envelope to verify goes on as hex, read and written out again.
        let res = whole(rig.desk.answer(signed("POST", "/api/verify", " 00FFab\n")));
        assert_eq!(res.status, 200);
        let seen = body(&res);
        assert_eq!(
            (seen["method"].as_str(), seen["path"].as_str()),
            (Some("POST"), Some("/api/verify"))
        );
        assert_eq!(seen["body"], "00ffab");
        let asked = rig.asked.load(Ordering::SeqCst);

        for bad in ["", "zz", "0", "00 ff", "00ff\r\n00", "\u{e9}"] {
            assert_eq!(rig.status(signed("POST", "/api/verify", bad)), 400, "{bad:?}");
        }
        for path in ["/api/overview", "/api/ledger", "/", "/ui/", "/api/verify/x"] {
            assert_eq!(rig.status(signed("POST", path, "00")), 405, "{path}");
        }
        for method in ["PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "get", "CONNECT"] {
            for path in ["/api/overview", "/api/verify", "/desk/health", "/"] {
                assert_eq!(rig.status(signed(method, path, "")), 405, "{method} {path}");
            }
        }
        // A path that is not plain is not passed on, signed in or not.
        for path in ["/api/../x", "/api//x", "/a%2e", "/api/x y", "/.", "/a/./b"] {
            assert_eq!(rig.status(signed("GET", path, "")), 400, "{path}");
        }
        assert_eq!(
            rig.asked.load(Ordering::SeqCst),
            asked,
            "none of these reached the reader"
        );
    }

    #[test]
    fn the_terminals_are_read_from_a_file_and_written_out_again() {
        let dir = fx::folder("terminals");
        let file = dir.join("terminals.json");
        let rig = rig_with("terminals", fx::LIST_7, fx::LIST_7_SIG, Some(file.clone()));
        let cookie = rig.cookie(0, fx::MAC_OK_0);
        let read = |rig: &Rig| whole(rig.desk.answer(get(&cookie, "/desk/terminals")));

        // No file: no terminal.
        let none = read(&rig);
        assert_eq!(
            (none.status, none.body.as_slice()),
            (200, br#"{"terminals":[]}"#.as_slice())
        );

        std::fs::write(
            &file,
            "{ \"terminals\": [ {\"name\": \"lead\", \"url\": \"https://console.test/t/lead/\"},\n {\"url\": \"https://console.test/t/two/\", \"name\": \"two\"} ] }\n",
        )
        .unwrap();
        let some = read(&rig);
        assert_eq!(
            String::from_utf8(some.body).unwrap(),
            r#"{"terminals":[{"name":"lead","url":"https://console.test/t/lead/"},{"name":"two","url":"https://console.test/t/two/"}]}"#
        );

        for bad in [
            "",
            "[]",
            r#"{"terminals":[{"name":"x","url":"http://console.test/"}]}"#,
            r#"{"terminals":[{"name":"x","url":"javascript:alert(1)"}]}"#,
            r#"{"terminals":[{"name":"","url":"https://console.test/"}]}"#,
            r#"{"terminals":[{"name":"x","url":"https://console.test/ a"}]}"#,
            r#"{"terminals":[{"name":"x","url":"https://console.test/","more":1}]}"#,
            r#"{"terminals":[],"other":1}"#,
        ] {
            std::fs::write(&file, bad).unwrap();
            assert_eq!(read(&rig).status, 500, "{bad}");
        }
        // And with no file named at all.
        let plain = self::rig("terminals-none");
        let cookie = plain.cookie(0, fx::MAC_OK_0);
        let res = whole(plain.desk.answer(get(&cookie, "/desk/terminals")));
        assert_eq!(res.body, br#"{"terminals":[]}"#);
    }

    #[test]
    fn a_reader_that_is_not_there_is_a_502_and_the_desk_goes_on() {
        let rig = rig("no-reader");
        let cookie = rig.cookie(0, fx::MAC_OK_0);
        let gone = Desk::open(
            Config {
                rp: Rp::new(fx::ORIGIN, fx::RP_ID).unwrap(),
                reader: Reader {
                    addr: "127.0.0.1:1".to_string(),
                    within: Duration::from_secs(2),
                },
                list_dir: rig.list_dir.clone(),
                terminals: None,
                tick: Duration::from_millis(40),
            },
            Keeper::open(
                Signer::parse(fx::SIGNER_ED).unwrap(),
                6,
                &fx::folder("no-reader-store-2"),
            )
            .unwrap(),
            Arc::new(Counts::default()),
            Box::new(|| NOW),
        )
        .unwrap();
        gone.look().unwrap();
        gone.lock().challenges.plant(fx::CHALLENGES[1], NOW);
        let res = whole(gone.answer(post(SIGN_IN, &answer_json(fx::MAC_OK_1))));
        assert_eq!(res.status, 200);
        let theirs = res.extra("Set-Cookie").unwrap().split(';').next().unwrap().to_string();
        let req = Request::new("GET", "/api/health").with_header("Cookie", &theirs);
        let res = whole(gone.answer(req));
        assert_eq!(res.status, 502);
        assert_eq!(body(&res)["code"], "reader");
        assert_eq!(whole(gone.answer(Request::new("GET", "/desk/health"))).status, 200);
        // One desk's cookie is nothing to another desk: each makes its own key at start.
        assert_eq!(whole(gone.answer(get(&cookie, "/api/health"))).status, 401);
    }

    /// One request over a socket, with the sign-in cookie when there is one.
    fn raw_get(target: &str, cookie: Option<&str>) -> Vec<u8> {
        match cookie {
            Some(c) => format!("GET {target} HTTP/1.1\r\nHost: desk\r\nCookie: __Host-desk={c}\r\n\r\n").into_bytes(),
            None => format!("GET {target} HTTP/1.1\r\nHost: desk\r\n\r\n").into_bytes(),
        }
    }

    fn started_of(addr: SocketAddr, target: &str, cookie: Option<&str>) -> i64 {
        let (status, _, text) = send(addr, &raw_get(target, cookie)).expect("an answer");
        assert_eq!(status, 200, "{target}: {text}");
        serde_json::from_str::<serde_json::Value>(&text).unwrap()["started"]
            .as_i64()
            .unwrap()
    }

    /// T12 (finding 38): the fixed list of malformed requests, to the desk with no sign-in, to
    /// the desk with a sign-in on the routes it passes on, and straight to the reader. Each
    /// gets a 400 or a closed connection; a good request straight after each is answered; the
    /// desk and the reader report the start time they had before the list began.
    #[test]
    fn t12_no_malformed_request_stops_the_desk_or_the_reader() {
        let rig = rig("t12");
        let addr = rig.serve();
        let cookie = rig.cookie(0, fx::MAC_OK_0);
        let desk_started = started_of(addr, "/desk/health", None);
        let reader_started = started_of(addr, "/api/health", Some(&cookie));
        assert_eq!((desk_started, reader_started), (NOW, 41));
        let refused = |got: &Option<(u16, String, String)>| matches!(got, None | Some((400, _, _)));

        // With no sign-in.
        for (what, raw) in t12_list() {
            let got = send(addr, &raw);
            assert!(refused(&got), "no sign-in, {what}: {got:?}");
            assert_eq!(started_of(addr, "/desk/health", None), desk_started, "{what}");
        }

        // With a sign-in: the same bytes with the cookie put in as the first header, on every
        // route the desk passes on.
        let asked = rig.asked.load(Ordering::SeqCst);
        for route in ["/api/ledger", "/api/live", "/api/overview", "/ui/"] {
            for (what, raw) in t12_list() {
                let text = String::from_utf8_lossy(&raw).into_owned();
                let cut = raw.windows(2).position(|w| w == b"\r\n").expect("a request line") + 2;
                let line_end = cut - 2;
                // The request line with this route in place of the list's own path.
                let line = &raw[..line_end];
                let from = line.iter().position(|&c| c == b'/').unwrap();
                let to = line[from..]
                    .iter()
                    .position(|&c| c == b'?' || c == b' ')
                    .map_or(line.len(), |i| from + i);
                let mut signed = line[..from].to_vec();
                signed.extend_from_slice(route.as_bytes());
                signed.extend_from_slice(&line[to..]);
                signed.extend_from_slice(format!("\r\nCookie: __Host-desk={cookie}\r\n").as_bytes());
                signed.extend_from_slice(&raw[cut..]);
                let got = send(addr, &signed);
                assert!(refused(&got), "signed in, {route}, {what}: {got:?} for {text:.60}");
                assert_eq!(started_of(addr, "/desk/health", None), desk_started, "{route} {what}");
                assert_eq!(
                    started_of(addr, "/api/health", Some(&cookie)),
                    reader_started,
                    "{route} {what}"
                );
            }
        }
        // Only the good requests after each one reached the reader.
        assert_eq!(rig.asked.load(Ordering::SeqCst), asked + 4 * t12_list().len() as u64);

        // A query that is well formed for the desk and strange for a reader goes on as the
        // desk wrote it.
        let (status, _, text) = send(addr, &raw_get("/api/ledger?from=%25a%C3%A9&to=100%25", Some(&cookie))).unwrap();
        assert_eq!(status, 200);
        let seen: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(seen["query"]["from"], "%a\u{e9}");
        assert_eq!(seen["query"]["to"], "100%");

        // The same list straight to the reader: through the desk alone an unfixed reader
        // would pass, because the desk rewrites every query.
        for (what, raw) in t12_list() {
            let got = send(rig.reader, &raw);
            assert!(refused(&got), "straight to the reader, {what}: {got:?}");
            assert_eq!(started_of(rig.reader, "/api/health", None), reader_started, "{what}");
        }
        assert_eq!(started_of(addr, "/desk/health", None), desk_started);
        assert_eq!(started_of(addr, "/api/health", Some(&cookie)), reader_started);
        let health = send(addr, &raw_get("/desk/health", None)).unwrap().2;
        let health: serde_json::Value = serde_json::from_str(&health).unwrap();
        assert_eq!(health["faults"], 0);
        assert_eq!(health["bad_requests"].as_u64(), Some(5 * t12_list().len() as u64));
    }

    #[test]
    fn no_answer_of_the_desk_may_be_framed_or_stored() {
        let rig = rig("framing");
        let addr = rig.serve();
        let cookie = rig.cookie(0, fx::MAC_OK_0);
        let cases = [
            ("/desk/sign-in", None, 200),
            ("/desk/health", None, 200),
            ("/api/overview", None, 401),
            ("/", None, 303),
            ("/desk/nothing", None, 404),
            ("/api/overview", Some(cookie.as_str()), 200),
            ("/ui/index.html", Some(cookie.as_str()), 200),
            ("/api/../x", Some(cookie.as_str()), 400),
        ];
        for (target, cookie, want) in cases {
            let (status, head, _) = send(addr, &raw_get(target, cookie)).unwrap();
            assert_eq!(status, want, "{target}");
            assert!(head.contains("\r\nX-Frame-Options: DENY"), "{target}: {head}");
            assert!(head.contains("frame-ancestors 'none'"), "{target}: {head}");
            assert!(head.contains("\r\nCache-Control: no-store"), "{target}: {head}");
            assert!(head.contains("\r\nX-Content-Type-Options: nosniff"), "{target}: {head}");
            assert!(
                !head.contains("Access-Control-"),
                "{target}: no other origin is let in: {head}"
            );
        }
        // The reader's own headers do not come through, and neither does a cookie go to it.
        let (_, head, text) = send(addr, &raw_get("/api/overview", Some(&cookie))).unwrap();
        assert!(!head.contains("Set-Cookie"), "{head}");
        assert!(!text.contains(&cookie), "the reader saw no cookie: {text}");
    }

    /// Read from `s` until `want` has arrived. The bytes so far.
    fn read_until(s: &mut TcpStream, want: &str) -> String {
        // A stand-in reader that never stops sending must fail a test, not hang it.
        let end = std::time::Instant::now() + Duration::from_secs(30);
        let mut got = Vec::new();
        let mut buf = [0u8; 512];
        while !String::from_utf8_lossy(&got).contains(want) {
            assert!(std::time::Instant::now() < end, "no {want:?} within 30 s");
            match s.read(&mut buf) {
                Ok(0) | Err(_) => panic!("the stream ended before {want:?}: {:?}", String::from_utf8_lossy(&got)),
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&got).into_owned()
    }

    /// True when the far side closes the stream within five seconds. Whatever still arrives
    /// before that is read and dropped: the stand-in reader sends a frame every few
    /// milliseconds, so a plain read to the end would never return on a stream left open.
    fn ends(s: &mut TcpStream) -> bool {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        let mut buf = [0u8; 512];
        while std::time::Instant::now() < end {
            match s.read(&mut buf) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        false
    }

    fn open_stream(addr: SocketAddr, cookie: &str, after: u64) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(&raw_get(&format!("/api/live?after={after}"), Some(cookie)))
            .unwrap();
        s
    }

    #[test]
    fn a_live_stream_is_passed_on_and_ends_when_its_device_leaves_the_list() {
        let rig = rig("stream");
        let addr = rig.serve();
        let mac = rig.cookie(0, fx::MAC_OK_0);
        let phone = rig.cookie(1, fx::PHONE_OK_1);

        // With no sign-in there is no stream.
        let got = send(addr, &raw_get("/api/live?after=5", None)).unwrap();
        assert_eq!(got.0, 401);

        let mut theirs = open_stream(addr, &phone, 5);
        let mut ours = open_stream(addr, &mac, 100);
        let start = read_until(&mut theirs, "data: 8\n\n");
        assert!(start.starts_with("HTTP/1.1 200 OK\r\n"), "{start}");
        assert!(start.contains("\r\nContent-Type: text/event-stream\r\n"), "{start}");
        assert!(start.contains("\r\nX-Frame-Options: DENY\r\n"), "{start}");
        assert!(!start.contains("Content-Length"), "{start}");
        // The reader's own start of a stream, then the entries after the one the page named.
        let events = start.split_once("\r\n\r\n").unwrap().1;
        assert!(
            events.starts_with("retry: 1000\n\nevent: entry\ndata: 6\n\nevent: entry\ndata: 7\n\n"),
            "{events}"
        );
        read_until(&mut ours, "data: 102\n\n");

        // The phone leaves the list: its stream ends within a few ticks, with no further call.
        fx::put_list(&rig.list_dir, fx::LIST_8, fx::LIST_8_SIG);
        assert!(rig.desk.look().unwrap().contains("number=8 "));
        theirs.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(ends(&mut theirs), "the phone's stream was not closed");
        // The mac's goes on: an entry well past anything already read.
        let more = read_until(&mut ours, "data: 160\n\n");
        assert!(!more.is_empty());

        // A sign-out ends a stream the same way.
        let out = Request::new("POST", "/desk/sign-out")
            .with_header("Origin", fx::ORIGIN)
            .with_header("Cookie", &format!("__Host-desk={mac}"));
        assert_eq!(rig.status(out), 200);
        ours.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(ends(&mut ours), "the mac's stream was not closed");
    }

    #[test]
    fn the_sign_in_page_is_whole_and_asks_for_nothing_from_elsewhere() {
        for (name, text) in [("html", PAGE_HTML), ("js", PAGE_JS), ("css", PAGE_CSS)] {
            assert!(!text.is_empty(), "{name}");
            for other in ["http://", "https://", "//cdn", "@import", "eval(", "innerHTML"] {
                assert!(!text.contains(other), "{name} holds {other}");
            }
        }
        // The page's policy lets it load its own script and style, and no inline one.
        assert!(PAGE_HTML.contains(r#"<script src="/desk/sign-in.js""#));
        assert!(PAGE_HTML.contains(r#"href="/desk/sign-in.css""#));
        assert!(!PAGE_HTML.contains("<style") && !PAGE_HTML.contains("style=\""));
        assert!(!PAGE_HTML.contains("onclick"));
        // What the script asks a passkey for.
        for must in [
            "userVerification: \"required\"",
            "residentKey: \"required\"",
            "alg: -7",
            "attestation: \"none\"",
            "/desk/challenge",
            "/desk/sign-in",
            "/desk/enrol",
        ] {
            assert!(PAGE_JS.contains(must), "{must}");
        }
        // The page takes the code away when the desk lets the key go, not before and not after.
        let wait = format!("const WAIT_MS = {};", PENDING_LIFE * 1000);
        assert!(PAGE_JS.contains(&wait), "{wait}");
    }
}
