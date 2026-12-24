// SPDX-License-Identifier: AGPL-3.0-only

//! The first screen, drawn (A-258 section 5), and the page's end of the live feed.
//!
//! This file decides nothing. What the screen says is made in `first`, and what the page
//! does with each event of the feed is decided in `live`; both are tested natively. Here are
//! only the three things that need a browser: the reads, the event stream and the drawing.
//!
//! - **Each panel is read and drawn on its own.** A read that fails puts "this panel could
//!   not be drawn" in that panel's place, with the time; the others go on (finding 40).
//! - **The stream is opened by this page, with the last index it drew.** The browser's own
//!   retry is not used, because it cannot name that index in the address. A lost stream is
//!   closed, shown as "disconnected", and opened again after a wait that grows to a limit.
//!   A stream that says nothing for longer than the reader ever leaves one quiet is lost too:
//!   "live" is read only from a feed that gave a sign of life (review finding 4).
//! - **A read has a time limit.** One that does not answer puts "this panel could not be
//!   drawn" in its place like any failed read, and the next read is not held up by it.
//! - **No green.** `first::Look` has none, and this file names no style class of its own for
//!   one: the test at the bottom reads this source and the first screen's styles to hold it
//!   to that (finding 41, T15).
//!
//! Slice 0 is read only: there is no button here that sends anything.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::de::DeserializeOwned;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;

use crate::first::{self, Panel, Views};
use crate::live::{self, Follow, Step};
use crate::net::{READ_LIMIT_MS, get_json};
use crate::timeline::et_time;
use crate::types::{Expected, Overview, Security, Terminals};

/// How often the page looks whether its views are older than its feed, in milliseconds.
const TICK_MS: i32 = 2_000;

/// The views are read again after this many ticks with no news, so that the ages on the
/// screen move and a reader that stopped answering is noticed: one minute.
const QUIET_TICKS: u32 = 30;

/// The first screen's state: what was served, and the page's place in the live feed.
#[derive(Clone, Copy)]
pub struct Screen {
    views: RwSignal<Views>,
    follow: RwSignal<Follow>,
    /// The feed drew an entry the views do not hold yet.
    due: RwSignal<bool>,
    /// Reads of the views that have not answered yet.
    pending: RwSignal<u8>,
    /// Whether ids are shown. Off by default; one key shows them.
    ids: RwSignal<bool>,
}

/// The open stream and its listeners. Kept so that they live as long as the stream and are
/// freed when the next one takes its place.
struct Stream {
    source: web_sys::EventSource,
    _listeners: Vec<Closure<dyn FnMut(web_sys::Event)>>,
}

thread_local! {
    static STREAM: RefCell<Option<Stream>> = const { RefCell::new(None) };
    /// A next try is already waiting. One lost stream is one next try, however many of its
    /// listeners say it is lost.
    static NEXT_TRY: Cell<bool> = const { Cell::new(false) };
    /// When the feed last gave a sign of life (it opened, or sent an event), or when the try
    /// to open it began: the device's clock, in seconds.
    static SIGN: Cell<i64> = const { Cell::new(0) };
}

/// The device's clock, in seconds. Used for two things only the device can know: when a read
/// failed (the reader cannot stamp an answer it did not give), and how long the live feed has
/// said nothing. Every age on the screen is counted on the reader's clock.
fn device_now() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

/// The feed gave a sign of life, or a try to open it begins: it has until the limit to say
/// something again.
fn sign() {
    SIGN.set(device_now());
}

fn panel<T>(answer: Result<T, String>) -> Panel<T> {
    match answer {
        Ok(v) => Panel::Ready(v),
        Err(why) => Panel::Failed {
            why,
            at: et_time(device_now()),
        },
    }
}

/// End one read: put what came of it in its place. A read ends once, by its answer or by its
/// time limit, whichever is first; the other one is dropped.
fn end<T>(screen: Screen, ended: &Cell<bool>, put: fn(&mut Views, Panel<T>), answer: Result<T, String>) {
    if ended.replace(true) {
        return;
    }
    screen.views.update(|v| put(v, panel(answer)));
    screen.pending.update(|n| *n = n.saturating_sub(1));
}

/// Read one view and put it in its place, whatever the other reads do. A read that has not
/// answered within the limit is a failed read: its panel says so, and it holds up no later
/// read. An answer that comes after that is dropped; the next read brings a newer one.
fn read<T: DeserializeOwned + 'static>(screen: Screen, url: &'static str, put: fn(&mut Views, Panel<T>)) {
    screen.pending.update(|n| *n = n.saturating_add(1));
    let ended = Rc::new(Cell::new(false));
    let late = Rc::clone(&ended);
    let give_up = Closure::once_into_js(move || {
        let said = format!("{url}: no answer within {} seconds", READ_LIMIT_MS / 1000);
        end(screen, &late, put, Err(said));
    });
    if let Some(w) = web_sys::window() {
        let _ = w.set_timeout_with_callback_and_timeout_and_arguments_0(give_up.unchecked_ref(), READ_LIMIT_MS);
    }
    spawn_local(async move {
        let answer = get_json::<T>(url).await;
        end(screen, &ended, put, answer);
    });
}

/// Fetch every view whole.
fn fetch(screen: Screen) {
    screen.due.set(false);
    read::<Overview>(screen, "/api/overview", |v, p| v.overview = p);
    read::<Security>(screen, "/api/security", |v, p| v.security = p);
    read::<Expected>(screen, "/api/expected", |v, p| v.expected = p);
    read::<Terminals>(screen, "/desk/terminals", |v, p| v.terminals = p);
}

fn act(screen: Screen, step: Step) {
    match step {
        Step::Drawn => screen.due.set(true),
        Step::Nothing => {}
        Step::FetchWhole => fetch(screen),
        Step::Reconnect => lost(screen),
    }
}

/// An event's id and body, when it is a message with a text body.
fn message(ev: &web_sys::Event) -> Option<(String, String)> {
    let m = ev.dyn_ref::<web_sys::MessageEvent>()?;
    Some((m.last_event_id(), m.data().as_string()?))
}

/// The stream is gone: close it, say so, and try again after the wait `live` gives.
fn lost(screen: Screen) {
    STREAM.with(|s| {
        if let Some(stream) = s.borrow().as_ref() {
            stream.source.close();
        }
    });
    if NEXT_TRY.replace(true) {
        return;
    }
    let mut wait = 0u32;
    screen.follow.update(|f| wait = f.on_lost());
    let again = Closure::once_into_js(move || {
        NEXT_TRY.set(false);
        connect(screen);
    });
    if let Some(w) = web_sys::window() {
        let _ = w.set_timeout_with_callback_and_timeout_and_arguments_0(
            again.unchecked_ref(),
            i32::try_from(wait).unwrap_or(i32::MAX),
        );
    }
}

/// Open the live feed from the last index this page drew.
fn connect(screen: Screen) {
    // Never two streams: the one before is closed before its listeners are freed.
    STREAM.with(|s| {
        if let Some(old) = s.borrow_mut().take() {
            old.source.close();
        }
    });
    // This try has until the limit to open or to say something.
    sign();
    let url = screen.follow.get_untracked().url();
    let Ok(source) = web_sys::EventSource::new(&url) else {
        lost(screen);
        return;
    };
    let mut listeners = Vec::new();
    let mut on = |name: &str, f: Box<dyn FnMut(web_sys::Event)>| {
        let listener = Closure::wrap(f);
        let _ = source.add_event_listener_with_callback(name, listener.as_ref().unchecked_ref());
        listeners.push(listener);
    };
    on(
        "open",
        Box::new(move |_: web_sys::Event| {
            sign();
            screen.follow.update(|f| f.on_open());
        }),
    );
    on(
        "quiet",
        Box::new(move |_: web_sys::Event| {
            sign();
            // Nothing is drawn again for a quiet event unless it clears something.
            if screen.follow.with_untracked(Follow::troubled) {
                screen.follow.update(Follow::on_quiet);
            }
        }),
    );
    on(
        "entry",
        Box::new(move |ev: web_sys::Event| {
            sign();
            let Some((id, data)) = message(&ev) else {
                return;
            };
            let mut step = Step::Nothing;
            screen.follow.update(|f| step = f.on_entry(&id, &data));
            act(screen, step);
        }),
    );
    on(
        "reload",
        Box::new(move |ev: web_sys::Event| {
            sign();
            let Some((_, data)) = message(&ev) else {
                return;
            };
            let mut step = Step::Nothing;
            screen.follow.update(|f| step = f.on_reload(&data));
            act(screen, step);
        }),
    );
    on(
        "doubt",
        Box::new(move |ev: web_sys::Event| {
            sign();
            // A doubt with a body this page cannot read is still a doubt.
            let data = message(&ev).map(|(_, data)| data).unwrap_or_default();
            let mut step = Step::Nothing;
            screen.follow.update(|f| step = f.on_doubt(&data));
            act(screen, step);
        }),
    );
    on("error", Box::new(move |_: web_sys::Event| lost(screen)));
    STREAM.with(|s| {
        *s.borrow_mut() = Some(Stream {
            source,
            _listeners: listeners,
        });
    });
}

/// Start the first screen: read the views, open the feed, and keep the views no older than
/// the feed. Called once, by the app.
pub fn start() -> Screen {
    let screen = Screen {
        views: RwSignal::new(Views::default()),
        follow: RwSignal::new(Follow::default()),
        due: RwSignal::new(false),
        pending: RwSignal::new(0),
        ids: RwSignal::new(false),
    };
    fetch(screen);
    connect(screen);

    let mut quiet = 0u32;
    let tick = Closure::wrap(Box::new(move || {
        quiet += 1;
        // A feed that says nothing is not live: close it, say why, and connect again. Not
        // while a next try is waiting; that wait is `live`'s to give.
        let heard = SIGN.get();
        if !NEXT_TRY.get() && live::silent(heard, device_now()) {
            screen.follow.update(|f| f.on_silent(&et_time(heard)));
            lost(screen);
        }
        if screen.pending.get_untracked() > 0 {
            return;
        }
        if screen.due.get_untracked() || quiet >= QUIET_TICKS {
            quiet = 0;
            fetch(screen);
        }
    }) as Box<dyn FnMut()>);
    if let Some(w) = web_sys::window() {
        let _ = w.set_interval_with_callback_and_timeout_and_arguments_0(tick.as_ref().unchecked_ref(), TICK_MS);
    }
    // The page has one first screen for as long as it is open.
    tick.forget();
    screen
}

/// Run one rule of `first` on what the page holds now.
fn both<T>(screen: Screen, rule: impl Fn(&Views, &Follow) -> T) -> T {
    screen.views.with(|v| screen.follow.with(|f| rule(v, f)))
}

/// The one fixed place: "live", "behind by n", "disconnected", or the trouble that comes
/// before them. It is in the header, on every tab.
#[component]
pub fn FixedPlace(screen: Screen) -> impl IntoView {
    view! {
        <span class=move || format!("chip fixed {}", both(screen, first::fixed).look.class())>
            {move || both(screen, first::fixed).text}
        </span>
    }
}

/// A panel's heading with the age of its data, and what it says when data stopped or is
/// from before a change of the ledger.
fn heading(screen: Screen, title: &'static str, counted: bool) -> impl IntoView {
    view! {
        <h2>
            {title}
            <span class="fs-age">{move || screen.views.with(first::as_of)}</span>
            {move || {
                (counted && both(screen, first::doubt).is_some())
                    .then(|| view! { <span class="st-bad">{first::BEFORE_THE_CHANGE}</span> })
            }}
            {move || {
                screen
                    .follow
                    .with(first::stopped)
                    .map(|said| view! { <span class="st-warn">{said}</span> })
            }}
        </h2>
    }
}

/// The class of something counted from the fold: grey while a doubt stands or data stopped.
fn counted_class(screen: Screen, base: &'static str) -> String {
    let old = both(screen, first::doubt).is_some() || screen.follow.with(first::stopped).is_some();
    if old {
        format!("{base} fs-old")
    } else {
        base.to_string()
    }
}

/// The first screen.
#[component]
pub fn First(screen: Screen) -> impl IntoView {
    view! {
        <section class="first">
            {move || {
                let s = both(screen, first::sentence);
                let base = if s.look == first::Look::Grey { "fs-sentence st-grey" } else { "fs-sentence" };
                let class = counted_class(screen, base);
                view! { <p class=class>{s.text}</p> }
            }}
            {move || screen.views.with(|v| v.overview.failure()).map(|why| view! { <p class="st-bad fs-failed">{why}</p> })}

            <div class="fs-pane">
                {heading(screen, "Needs you", true)}
                {move || {
                    let needs = both(screen, first::needs);
                    if needs.is_empty() {
                        let (look, said) = screen.views.with(first::needs_empty);
                        let class = look.class();
                        view! { <p class=class>{said}</p> }.into_any()
                    } else {
                        view! {
                            <ul class="needs">
                                {needs
                                    .into_iter()
                                    .map(|n| {
                                        let class = if n.counted {
                                            counted_class(screen, n.look.class())
                                        } else {
                                            n.look.class().to_string()
                                        };
                                        view! { <li class=class>{n.text}</li> }
                                    })
                                    .collect_view()}
                            </ul>
                        }
                            .into_any()
                    }
                }}
                {move || {
                    (!both(screen, first::needs).is_empty())
                        .then(|| screen.views.with(first::needs_more))
                        .flatten()
                        .map(|said| view! { <p class="st-grey">{said}</p> })
                }}
                <p class="st-grey">{first::QUESTIONS_LATER}</p>
            </div>

            <div class="fs-pane">
                {heading(screen, "Work", false)}
                <p class="st-grey">"Not measured: there is no task list yet."</p>
            </div>

            <div class="fs-pane">
                {heading(screen, "Agents", true)}
                <div class=move || counted_class(screen, "fs-cards")>
                    {move || {
                        screen
                            .views
                            .with(first::cards)
                            .into_iter()
                            .map(|c| {
                                let look = c.look.class();
                                let light = format!("fs-light {look}");
                                view! {
                                    <article class="fs-card">
                                        <h3>
                                            <span class=light>{c.light}</span>
                                            {c.name}
                                        </h3>
                                        <p class=look>{c.line}</p>
                                        <p>{c.seen}</p>
                                        <p class="st-grey">{first::WORDS_NOT_REPORTED}</p>
                                        <p class="st-grey">{first::WAITS_NOT_REPORTED}</p>
                                        {c
                                            .terminal
                                            .map(|url| {
                                                view! {
                                                    <p>
                                                        <a href=url target="_blank" rel="noopener noreferrer">
                                                            "terminal"
                                                        </a>
                                                        " (opens outside)"
                                                    </p>
                                                }
                                            })}
                                    </article>
                                }
                            })
                            .collect_view()
                    }}
                </div>
                {move || screen.views.with(first::cards_note).map(|said| view! { <p class="st-grey">{said}</p> })}
                {move || {
                    screen
                        .views
                        .with(|v| v.expected.failure())
                        .map(|why| view! { <p class="st-bad fs-failed">"The roster: " {why}</p> })
                }}
                {move || {
                    screen
                        .views
                        .with(|v| v.terminals.failure())
                        .map(|why| view! { <p class="st-bad fs-failed">"The terminals: " {why}</p> })
                }}
            </div>

            <div class="fs-pane">
                <h2>
                    "Live"
                    {move || {
                        screen
                            .follow
                            .with(first::stopped)
                            .map(|said| view! { <span class="st-warn">{said}</span> })
                    }}
                    <button on:click=move |_| screen.ids.update(|on| *on = !*on)>
                        {move || if screen.ids.get() { "hide ids" } else { "show ids" }}
                    </button>
                </h2>
                {move || screen.follow.with(Follow::reloaded).map(|said| view! { <p class="st-warn">{said}</p> })}
                {move || {
                    screen
                        .follow
                        .with(|f| f.fault().map(str::to_string))
                        .map(|said| view! { <p class="st-bad fs-failed">{said}</p> })
                }}
                {move || {
                    let ids = screen.ids.get();
                    let tasks = screen.follow.with(first::feed);
                    if tasks.is_empty() {
                        view! { <p class="st-grey">"No entry since this page opened."</p> }.into_any()
                    } else {
                        tasks
                            .into_iter()
                            .map(|t| {
                                let id = t.id.filter(|_| ids);
                                view! {
                                    <div class="fs-task">
                                        <h3>{t.title} {id.map(|id| view! { <code>{id}</code> })}</h3>
                                        <ul>
                                            {t
                                                .lines
                                                .into_iter()
                                                .map(|l| {
                                                    let look = l.look.class();
                                                    view! {
                                                        <li class=look>
                                                            {l.text}
                                                            {ids.then(|| view! { <code>{l.index.to_string()}</code> })}
                                                        </li>
                                                    }
                                                })
                                                .collect_view()}
                                        </ul>
                                    </div>
                                }
                            })
                            .collect_view()
                            .into_any()
                    }
                }}
                <p class="st-grey">"The feed holds no message text."</p>
            </div>

            <div class="fs-pane">
                <h2>
                    "Refusals"
                    <span class="fs-age">
                        {move || {
                            screen.views.with(|v| v.security.ready().map(|s| format!("as of {}", et_time(s.now))))
                        }}
                    </span>
                    {move || {
                        both(screen, first::doubt)
                            .is_some()
                            .then(|| view! { <span class="st-bad">{first::BEFORE_THE_CHANGE}</span> })
                    }}
                </h2>
                {move || {
                    screen.views.with(|v| v.security.failure()).map(|why| view! { <p class="st-bad fs-failed">{why}</p> })
                }}
                {move || {
                    let lines = both(screen, first::refusals);
                    let nothing = screen.views.with(first::refusals_empty).filter(|_| lines.is_empty());
                    if let Some((look, said)) = nothing {
                        let class = look.class();
                        view! { <p class=class>{said}</p> }.into_any()
                    } else {
                        view! {
                            <ul class="refusals">
                                {lines
                                    .into_iter()
                                    .map(|r| {
                                        let class = if r.counted {
                                            counted_class(screen, r.look.class())
                                        } else {
                                            r.look.class().to_string()
                                        };
                                        view! { <li class=class>{r.text}</li> }
                                    })
                                    .collect_view()}
                            </ul>
                        }
                            .into_any()
                    }
                }}
                <p class="st-grey">
                    "Source: the bus, from its ledger. Not reporting here: " {first::NOT_REPORTING.join(", ")} "."
                </p>
            </div>

            <p class="st-grey">
                "Everything on this screen is the reader's answer, served and not checked by this page. "
                "This page's own check of the ledger is the strip under the header."
            </p>
        </section>
    }
}

#[cfg(test)]
mod tests {
    /// T15, the first screen's half: it draws no green mark, so its list of green marks is
    /// empty. Held here by reading what is shipped: this file up to its tests, and the first
    /// screen's part of the style sheet.
    #[test]
    fn t15_the_first_screen_draws_no_green_mark() {
        let source = include_str!("first_view.rs");
        let drawn = source.split("\n#[cfg(test)]").next().unwrap_or_default();
        assert!(drawn.contains("pub fn First("), "the view is in the part that was read");
        for green in ["\"ok\"", " ok\"", "chip ok", "--ok", "verified", "\u{2713}"] {
            let found = drawn
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .any(|l| l.contains(green));
            assert!(!found, "the first screen names a green mark: {green:?}");
        }
        let styles = include_str!("../style.css");
        let first = styles.split("/* ---- the first screen").nth(1).unwrap_or_default();
        assert!(
            first.contains(".st-plain"),
            "the first screen's styles are in the part that was read"
        );
        assert!(!first.contains("--ok"), "a first screen style uses the page's green");
        // The other way round: no style above that part belongs to the first screen.
        let above = styles.split("/* ---- the first screen").next().unwrap_or_default();
        for class in [".st-", ".fs-", ".first", ".fixed"] {
            assert!(
                !above.contains(class),
                "{class} is styled outside the first screen's part"
            );
        }
    }
}
