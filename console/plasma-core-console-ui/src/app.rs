// SPDX-License-Identifier: AGPL-3.0-only

//! The app. Leptos CSR: one wasm module, no server side, no hydration.
//!
//! The division of labour that matters: **every verdict on this page is computed in the browser
//! by `plasma-core-console-verify`**, which is a shell over this repo's own `plasma-core-proto`. The proxy
//! hands over signed bytes and pins; it is never asked for an opinion. A proxy that changes the
//! bytes is caught by the checks. The pins come from the same proxy (`/api/pins`), so a verdict
//! says that the bytes fit those pins, not that the pins are the right ones.
use leptos::prelude::*;
use leptos::task::spawn_local;
use plasma_core_console_verify::{EntryView, KeyPin, VerifyRequest, VerifyResult, verify};
use wasm_bindgen::JsCast;

use crate::draw;
use crate::first_view::{self, First, FixedPlace};
use crate::marks::{self, Mark};
use crate::net::get_json;
use crate::timeline::{self, ev_color};
use crate::types::{Health, KeyPinJson, LedgerPage, Pins};

/// One step of a derived transaction: the entry's index, its `ev` kind, its outcome.
type TxnStep = (u64, String, String);
/// A derived transaction: its id, and its steps in page order. Derived from verified
/// `ledger_get` entries only — see the note the Transactions panel renders.
type Txn = (String, Vec<TxnStep>);

fn pin(k: &KeyPinJson) -> KeyPin {
    KeyPin {
        name: k.name.clone(),
        pubkey: k.pubkey.clone(),
        sig_type: k.sig_type,
    }
}

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// How many entries a page asks for. Bounded by the bus's own `MAX_LEDGER_PAGE`, which the
/// console reports in `/api/pins` rather than this crate guessing it.
fn span_for(max_page: u64) -> u64 {
    max_page.clamp(1, 64)
}

/// The `[from, to)` range to ask `/api/ledger` for. `want_from` is the first index the reader
/// asked for; `None` means "the tail". `size` is the ledger size as last known.
///
/// The range is HALF-OPEN, matching the bus: the console's `api.rs` rejects `to <= from` and
/// reads a whole ledger of size N as `range(0, N)`. An inclusive `to` here returns one entry
/// fewer than the page claims, which both leaves a gap at every page boundary and hides the
/// newest entry in the tail view -- silently, because the page still looks full.
fn page_range(want_from: Option<u64>, size: u64, span: u64) -> (u64, u64) {
    let from = want_from.unwrap_or_else(|| size.saturating_sub(span));
    (from, from + span)
}

#[component]
pub fn App() -> impl IntoView {
    let pins = RwSignal::new(None::<Pins>);
    let health = RwSignal::new(None::<Health>);
    let page = RwSignal::new(None::<LedgerPage>);
    let result = RwSignal::new(None::<VerifyResult>);
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(true);
    // The first screen is where the page opens. Its reads and its place in the live feed are
    // started once, here, so that they go on whichever tab is shown.
    let tab = RwSignal::new("now");
    let screen = first_view::start();
    let selected = RwSignal::new(None::<u64>);

    // `want` is the first index to ask for; `None` means "the tail of the ledger".
    let want = RwSignal::new(None::<u64>);
    let reload = RwSignal::new(0u32);

    Effect::new(move |_| {
        let _ = reload.get();
        let want_from = want.get();
        spawn_local(async move {
            busy.set(true);
            err.set(None);

            let p = match get_json::<Pins>("/api/pins").await {
                Ok(v) => v,
                Err(e) => {
                    err.set(Some(e));
                    busy.set(false);
                    return;
                }
            };
            let h = get_json::<Health>("/api/health").await.ok();

            let span = span_for(p.max_page);
            let size = h.as_ref().and_then(|x| x.ledger_size).unwrap_or(0);
            // `want_from == None` means "the tail", and the tail computed here is only as
            // good as the size just read. Remember which one was asked for.
            let wanted_tail = want_from.is_none();
            let (from, to) = page_range(want_from, size, span);

            // One read op per page, and NEVER a retry on denial: `ledger_get` is auditors-only
            // and a refusal APPENDS an acl_denied entry to the ledger this page is rendering.
            let lp = match get_json::<LedgerPage>(&format!("/api/ledger?from={from}&to={to}")).await {
                Ok(v) => v,
                Err(e) => {
                    err.set(Some(e));
                    health.set(h);
                    pins.set(Some(p));
                    busy.set(false);
                    return;
                }
            };

            // The tail above comes from `/api/health`'s `ledger_size`, which is 0 when health
            // is unavailable -- aiming at the OLDEST page while the "tail" button is lit. The
            // page carries the true size, so re-aim off that rather than show the wrong end of
            // the ledger. Not a retry on denial: the read above succeeded, and the second pass
            // cannot re-aim again because `want` is set by then.
            if wanted_tail && lp.size > span && lp.from != lp.size - span {
                want.set(Some(lp.size - span));
                health.set(h);
                pins.set(Some(p));
                return;
            }

            let req = VerifyRequest {
                bus_id: p.bus_id.clone(),
                ledger_pk: p.ledger_pk.clone(),
                entries: lp.entries.clone(),
                first_index: lp.from,
                size: lp.size,
                head_hash: lp.head_hash.clone(),
                note: lp.note.clone(),
                checkpoint_keys: p.checkpoint_keys.iter().map(pin).collect(),
                witness_keys: p.witness_keys.iter().map(pin).collect(),
            };
            let r = verify(&req);

            health.set(h);
            page.set(Some(lp));
            result.set(Some(r));
            pins.set(Some(p));
            busy.set(false);
        });
    });

    let older = move |_| {
        let span = pins.with(|p| p.as_ref().map(|p| span_for(p.max_page)).unwrap_or(16));
        let cur = page.with(|p| p.as_ref().map(|p| p.from).unwrap_or(0));
        want.set(Some(cur.saturating_sub(span)));
    };
    let newer = move |_| {
        let span = pins.with(|p| p.as_ref().map(|p| span_for(p.max_page)).unwrap_or(16));
        let (cur, size) = page.with(|p| p.as_ref().map(|p| (p.from, p.size)).unwrap_or((0, 0)));
        let last = size.saturating_sub(span);
        want.set(Some((cur + span).min(last)));
    };
    let tail = move |_| want.set(None);
    let again = move |_| reload.update(|n| *n += 1);

    view! {
        <header>
            <div class="brand">
                <span class="dot"></span>
                <strong>"plasma-core console"</strong>
                <span class="muted">"read-only · verified in your browser"</span>
            </div>
            <div class="brandr">
                <FixedPlace screen=screen />
                {move || pins.with(|p| p.as_ref().map(|p| view! {
                    <span class="chip">{p.console_name.clone()}</span>
                    <span class="chip">"bus " {short(&p.bus_id, 10)}</span>
                }))}
                // A failed `/api/health` rendered nothing at all. It is how the ledger size is
                // learned, so a reader has to be told when that number is missing.
                {move || health.with(|h| match h {
                    Some(h) => {
                        // What the reader served, not something this page checked: plain when
                        // the bus is up, red when it is not, and never green.
                        let chip = marks::served_bus(&h.bus).chip();
                        view! {
                            <span class=chip title="as the reader served it; not checked by this page">
                                "bus " {h.bus.clone()}
                            </span>
                        }
                        .into_any()
                    }
                    None => view! { <span class="chip bad">"bus unknown"</span> }.into_any(),
                })}
                <button on:click=again title="re-read and re-verify">"reload"</button>
            </div>
        </header>

        <Show when=move || err.with(|e| e.is_some())>
            <div class="banner bad">
                <strong>"read failed — "</strong>
                {move || err.get().unwrap_or_default()}
                <p class="muted">
                    "A denied read is not retried here: " <code>"ledger_get"</code>
                    " is auditors-only and a refusal appends an " <code>"acl_denied"</code>
                    " entry to the very ledger this page renders."
                </p>
            </div>
        </Show>

        <Verdict result=result page=page busy=busy />

        <nav class="tabs">
            {["now", "timeline", "entries", "checkpoint", "transactions", "about"]
                .into_iter()
                .map(|t| view! {
                    <button
                        class:on=move || tab.get() == t
                        on:click=move |_| tab.set(t)
                    >{t}</button>
                })
                .collect_view()}
            <span class="grow"></span>
            // `to` is the range we ASKED for and the bus clamps it, so echoing it reads
            // "entries 0-63 of 13" on a 13-entry ledger. Report what actually came back.
            {move || page.with(|p| p.as_ref().map(|p| {
                let n = p.entries.len() as u64;
                let shown = if n == 0 {
                    "no entries".to_string()
                } else {
                    format!("entries {}–{}", p.from, p.from + n - 1)
                };
                view! {
                    <span class="muted">{shown} " of " {p.size.to_string()}</span>
                }
            }))}
            <button on:click=older>"← older"</button>
            <button on:click=newer>"newer →"</button>
            <button on:click=tail>"tail"</button>
        </nav>

        <main>
            <Show when=move || tab.get() == "now">
                <First screen=screen />
            </Show>
            <Show when=move || tab.get() == "timeline">
                <Timeline result=result selected=selected />
            </Show>
            <Show when=move || tab.get() == "entries">
                <Entries result=result selected=selected />
            </Show>
            <Show when=move || tab.get() == "checkpoint">
                <Checkpoint result=result pins=pins />
            </Show>
            <Show when=move || tab.get() == "transactions">
                <Transactions result=result />
            </Show>
            <Show when=move || tab.get() == "about">
                <About pins=pins />
            </Show>
        </main>
    }
}

/// The top strip. It is deliberately the first thing on the page and deliberately refuses to say
/// "ok" on anything it did not check.
#[component]
fn Verdict(
    result: RwSignal<Option<VerifyResult>>,
    page: RwSignal<Option<LedgerPage>>,
    busy: RwSignal<bool>,
) -> impl IntoView {
    view! {
        <section class="verdict">
            <Show when=move || busy.get()>
                <span class="chip">"verifying…"</span>
            </Show>
            {move || result.get().map(|r| {
                let n = r.entries.len() as u64;
                let cp = r.checkpoint.clone();
                let head = r.head_hash_matches;
                // Every colour in this strip is decided in `marks`, where each green has a
                // test with a case that keeps it from going green.
                let sigs_chip = marks::signatures(r.verified_count, r.failed_count, n).chip();
                // "chain intact" needs a link that was followed here: the count of entries whose
                // link was compared, not the count of entries.
                let links = r.entries.iter().filter(|e| e.prev_ok.is_some()).count() as u64;
                let chain = marks::chain(r.chain_ok, n, links);
                let chain_chip = chain.chip();
                let head_chip = marks::head(head).chip();
                let cp_chip = marks::checkpoint(&cp).chip();
                view! {
                    <span class=sigs_chip>
                        {r.verified_count.to_string()} "/" {n.to_string()} " signatures verified"
                    </span>
                    <span class=chain_chip>
                        {chain.chain_words(n)}
                    </span>
                    <span class=head_chip>
                        {match head {
                            Some(true) => "head matches".to_string(),
                            Some(false) => "HEAD MISMATCH".to_string(),
                            None => "head not checked".to_string(),
                        }}
                    </span>
                    // Signed-by-the-thing-being-checked is not evidence. A checkpoint the bus
                    // signed itself is amber and says so; it is never green.
                    <span class=cp_chip>
                        {if !cp.present {
                            "no checkpoint note".to_string()
                        } else if let Some(e) = cp.error.clone() {
                            format!("checkpoint: {e}")
                        } else if cp.root_matches == Some(false) {
                            "ROOT MISMATCH".to_string()
                        } else if cp.witnessed {
                            format!("checkpoint witnessed ×{}", cp.witnesses.len())
                        } else {
                            "checkpoint UNWITNESSED".to_string()
                        }}
                    </span>
                    {r.error.clone().map(|e| view! { <span class="chip bad">{e}</span> })}
                    {page.with(|p| p.as_ref().and_then(|p| p.head_hash.clone()).map(|h| view! {
                        <span class="chip mono" title="head hash as served">
                            "head " {short(&h, 12)}
                        </span>
                    }))}
                }
            })}
        </section>
    }
}

/// The canvas. Layout, drawing and hit-testing are all Rust; the DOM contributes a width and a
/// pointer position and nothing else.
#[component]
fn Timeline(result: RwSignal<Option<VerifyResult>>, selected: RwSignal<Option<u64>>) -> impl IntoView {
    let canvas: NodeRef<leptos::html::Canvas> = NodeRef::new();
    let stored = StoredValue::new(timeline::Layout::default());
    let hover = RwSignal::new(None::<u64>);
    let tick = RwSignal::new(0u32);

    let _ = window_event_listener(leptos::ev::resize, move |_| tick.update(|n| *n += 1));

    Effect::new(move |_| {
        let _ = tick.get();
        let hov = hover.get().or_else(|| selected.get());
        let Some(el) = canvas.get() else { return };
        let css_w = (el.client_width() as f64).max(360.0);

        let (lay, band) = result.with(|r| match r {
            Some(r) => {
                let cp = r.checkpoint.size.filter(|_| r.checkpoint.present);
                let band = if !r.checkpoint.present {
                    String::new()
                } else if r.checkpoint.witnessed {
                    format!("checkpointed ≤{} · witnessed", cp.unwrap_or(0))
                } else {
                    format!("checkpointed ≤{} · UNWITNESSED", cp.unwrap_or(0))
                };
                (timeline::layout(&r.entries, cp, css_w), band)
            }
            None => (timeline::layout(&[], None, css_w), String::new()),
        });

        // Draw at device resolution and scale the context, or every line is soft on a HiDPI
        // screen and a 1px grid rule disappears entirely.
        let dpr = window().device_pixel_ratio().max(1.0);
        el.set_width((css_w * dpr) as u32);
        el.set_height((lay.height * dpr) as u32);
        let _ = el.style(("height", format!("{}px", lay.height)));
        let Ok(Some(obj)) = el.get_context("2d") else { return };
        let ctx: web_sys::CanvasRenderingContext2d = match obj.dyn_into() {
            Ok(c) => c,
            Err(_) => return,
        };
        let _ = ctx.reset_transform();
        let _ = ctx.scale(dpr, dpr);
        draw::draw(&ctx, &lay, &band, hov);
        stored.set_value(lay);
    });

    let on_move = move |ev: web_sys::MouseEvent| {
        let (x, y) = (ev.offset_x() as f64, ev.offset_y() as f64);
        let found = stored.with_value(|l| timeline::hit(l, x, y).map(|n| n.index));
        if found != hover.get_untracked() {
            hover.set(found);
        }
    };
    let on_click = move |ev: web_sys::MouseEvent| {
        let (x, y) = (ev.offset_x() as f64, ev.offset_y() as f64);
        let found = stored.with_value(|l| timeline::hit(l, x, y).map(|n| n.index));
        if found.is_some() {
            selected.set(found);
        }
    };

    // Which zone the tick labels are in, named once for the whole axis rather than on every
    // tick. Reactive, because a window that straddles a changeover has to say both names.
    let zone_note = move || {
        result.with(|r| match r {
            Some(r) => {
                let stamps: Vec<i64> = r.entries.iter().filter_map(|e| e.ts).collect();
                timeline::zone_caption(&stamps)
            }
            None => timeline::zone_caption(&[]),
        })
    };

    view! {
        <section class="panel">
            <canvas
                node_ref=canvas
                class="tl"
                on:mousemove=on_move
                on:mouseleave=move |_| hover.set(None)
                on:click=on_click
            ></canvas>
            <p class="muted">
                "x is time, " <strong>"compressed"</strong>
                " — distinct timestamps are evenly spaced columns, and the tick labels carry the
                 real clock ("
                {zone_note}
                ", with the date and the recorded UTC instant in each row's tooltip). A dashed
                 grey link is "
                <strong>"not checked"</strong>
                " (the page starts mid-ledger); a broken link is drawn with a gap, and a failed
                 signature is crossed out as well as coloured."
            </p>
            <Legend />
        </section>
    }
}

#[component]
fn Legend() -> impl IntoView {
    // Only the kinds that actually occur. `failover` and `checkin` are defined in the protocol
    // and never emitted (D40), so a legend listing them would be inventing a vocabulary.
    let kinds = [
        "send",
        "deliver",
        "ack",
        "nack",
        "lease_expired",
        "dead",
        "deny",
        "deny_summary",
        "security",
        "registry",
        "checkpoint",
    ];
    view! {
        <div class="legend">
            {kinds.into_iter().map(|k| view! {
                <span class="lg">
                    <i style=format!("background:{}", ev_color(k))></i>{k}
                </span>
            }).collect_view()}
        </div>
    }
}

#[component]
fn Entries(result: RwSignal<Option<VerifyResult>>, selected: RwSignal<Option<u64>>) -> impl IntoView {
    view! {
        <section class="panel">
            <table class="grid">
                <thead>
                    <tr>
                        <th>"#"</th><th>"time"</th><th>"ev"</th><th>"actor → peer"</th>
                        <th>"msg"</th><th>"sig"</th><th>"prev"</th><th>"detail"</th>
                    </tr>
                </thead>
                <tbody>
                    {move || result.get().map(|r| {
                        r.entries.into_iter().map(|e| row(e, selected)).collect_view()
                    })}
                </tbody>
            </table>
        </section>
    }
}

fn row(e: EntryView, selected: RwSignal<Option<u64>>) -> impl IntoView {
    let i = e.index;
    let ev = e.ev.clone().unwrap_or_else(|| {
        if e.error.is_some() {
            "unrecognised".into()
        } else {
            "?".into()
        }
    });
    let who = match (e.actor.as_deref(), e.peer.as_deref()) {
        (Some(a), Some(p)) => format!("{a} → {p}"),
        (Some(a), None) => a.to_string(),
        (None, Some(p)) => format!("→ {p}"),
        _ => "(bus)".to_string(),
    };
    let detail = {
        let mut bits: Vec<String> = Vec::new();
        if let Some(o) = &e.outcome {
            bits.push(o.clone());
        }
        if let Some(t) = &e.txn {
            bits.push(format!("txn {}", short(t, 8)));
        }
        if let Some(s) = e.step {
            bits.push(format!("step {s}"));
        }
        if let Some(c) = e.count {
            bits.push(format!("count {c}"));
        }
        if let Some(b) = e.blen {
            bits.push(format!("{b} B body"));
        }
        for l in &e.labels {
            bits.push(l.clone());
        }
        if let Some(err) = &e.error {
            bits.push(format!("error: {err}"));
        }
        bits.join(" · ")
    };
    let sig = marks::entry_signature(e.verified);
    let link = marks::link(e.prev_ok);
    let (sig_cell, link_cell) = (sig.cell(), link.cell());
    let ts = e.ts.map(timeline::et_time).unwrap_or_else(|| "—".into());
    // Eastern on screen, and the full date plus the instant actually recorded in the tooltip:
    // an audit compares instants, and the ledger's instant is the UTC second, not a clock face.
    let ts_title =
        e.ts.map(|t| {
            format!(
                "{} · {} (UTC, as recorded)",
                timeline::et_full(t),
                timeline::utc_full(t)
            )
        })
        .unwrap_or_else(|| "this entry carries no timestamp".to_string());
    let msg = e.msg.as_deref().map(|m| short(m, 10)).unwrap_or_default();
    view! {
        <tr
            class:sel=move || selected.get() == Some(i)
            on:click=move |_| selected.set(Some(i))
        >
            <td class="mono">{i.to_string()}</td>
            <td class="mono" title=ts_title>{ts}</td>
            <td><span class="ev" style=format!("background:{}", ev_color(&ev))></span>{ev}</td>
            <td>{who}</td>
            <td class="mono">{msg}</td>
            <td class=sig_cell>{sig.word()}</td>
            // "not checked" is its own answer. The first entry of a partial page has nothing to
            // chain to, and claiming it is fine would be the exact lie this console exists against.
            <td class=link_cell>
                {match link {
                    Mark::Failed => "BROKEN",
                    other => other.word(),
                }}
            </td>
            <td class="muted">{detail}</td>
        </tr>
    }
}

#[component]
fn Checkpoint(result: RwSignal<Option<VerifyResult>>, pins: RwSignal<Option<Pins>>) -> impl IntoView {
    view! {
        <section class="panel">
            {move || result.with(|r| match r.as_ref().map(|r| r.checkpoint.clone()) {
                None => view! { <p class="muted">"nothing loaded"</p> }.into_any(),
                Some(cp) if !cp.present => view! {
                    <p class="muted">
                        "This ledger page carries " <strong>"no checkpoint note at all"</strong>
                        " — which is distinguishable from a note that does not cover the page,
                         and is reported as itself."
                    </p>
                }.into_any(),
                Some(cp) => {
                    let rm = cp.root_matches;
                    let seen_cell = marks::witnessed(cp.witnessed).cell();
                    let roots_cell = marks::roots(rm).cell();
                    view! {
                        <dl class="kv">
                            <dt>"signed by"</dt>
                            <dd>{if cp.signers.is_empty() {
                                "nobody".to_string()
                            } else {
                                cp.signers.join(", ")
                            }}</dd>
                            <dt>"witnessed"</dt>
                            <dd class=seen_cell>
                                {if cp.witnessed {
                                    cp.witnesses.iter()
                                        .map(|w| format!("{} @{}", w.name, w.ts))
                                        .collect::<Vec<_>>().join(", ")
                                } else {
                                    "NO — unwitnessed. A checkpoint signed only by the bus is \
                                     signed by the thing being checked, so it is amber here, \
                                     never green.".to_string()
                                }}
                            </dd>
                            <dt>"origin"</dt><dd class="mono">{cp.origin.unwrap_or_default()}</dd>
                            <dt>"covers size"</dt>
                            <dd class="mono">{cp.size.map(|s| s.to_string()).unwrap_or_default()}</dd>
                            <dt>"root (signed)"</dt>
                            <dd class="mono">{cp.root.clone().unwrap_or_default()}</dd>
                            <dt>"root (recomputed here)"</dt>
                            <dd class="mono">{cp.computed_root.clone().unwrap_or_default()}</dd>
                            <dt>"roots agree"</dt>
                            <dd class=roots_cell>
                                {match rm {
                                    Some(true) => "yes — the Merkle root over the entries on this \
                                                   page equals the signed root",
                                    Some(false) => "NO — the signatures can all be valid and the \
                                                    root still disagree; that is what this check \
                                                    is for",
                                    None => "not checked — this page does not cover the \
                                             checkpointed prefix",
                                }}
                            </dd>
                            {cp.error.map(|e| view! {
                                <dt>"error"</dt><dd class="bad">{e}</dd>
                            })}
                            <dt>"witness keys pinned"</dt>
                            <dd class="mono">{move || pins.with(|p| p.as_ref()
                                .map(|p| p.witness_keys.len().to_string())
                                .unwrap_or_default())}</dd>
                        </dl>
                    }.into_any()
                }
            })}
        </section>
    }
}

/// Transactions, **derived** from verified entries — not read from `txn_state`.
///
/// `txn_state` is parties-only and a refusal appends a Deny entry, so a console that polled it
/// would write noise into the record it renders. Deriving costs us the bus's own view of a
/// transaction; the label on this tab says so rather than implying authority it does not have.
#[component]
fn Transactions(result: RwSignal<Option<VerifyResult>>) -> impl IntoView {
    view! {
        <section class="panel">
            <p class="muted">
                <strong>"Derived"</strong>
                " from the verified entries on this page — not from "
                <code>"txn_state"</code>
                ", which is parties-only and whose refusal appends a Deny entry to the ledger.
                 A transaction with steps outside this page therefore looks shorter here than it is."
            </p>
            {move || result.with(|r| r.as_ref().map(|r| {
                let mut txns: Vec<Txn> = Vec::new();
                for e in &r.entries {
                    let Some(t) = e.txn.clone() else { continue };
                    let step = (
                        e.index,
                        e.ev.clone().unwrap_or_default(),
                        e.outcome.clone().unwrap_or_default(),
                    );
                    match txns.iter_mut().find(|(k, _)| *k == t) {
                        Some((_, v)) => v.push(step),
                        None => txns.push((t, vec![step])),
                    }
                }
                if txns.is_empty() {
                    return view! {
                        <p class="muted">"no entry on this page carries a txn"</p>
                    }.into_any();
                }
                txns.into_iter().map(|(t, steps)| view! {
                    <div class="txn">
                        <code>{short(&t, 24)}</code>
                        <div class="steps">
                            {steps.into_iter().map(|(i, ev, out)| view! {
                                <span class="step">
                                    <i style=format!("background:{}", ev_color(&ev))></i>
                                    {format!("#{i} {ev}")}
                                    {(!out.is_empty()).then(|| format!(" · {out}"))}
                                </span>
                            }).collect_view()}
                        </div>
                    </div>
                }).collect_view().into_any()
            }))}
        </section>
    }
}

#[component]
fn About(pins: RwSignal<Option<Pins>>) -> impl IntoView {
    view! {
        <section class="panel prose">
            <h3>"What this page is, and what it refuses to be"</h3>
            <p>
                "Every verdict above is computed here, in your browser, by "
                <code>"plasma-core-console-verify"</code>
                " — a thin shell over this repo's own " <code>"plasma-core-proto"</code>
                ", compiled to wasm. There is no second implementation of the signature, chain or
                 Merkle checks to drift from the bus's own. The proxy supplies signed bytes and
                 pinned keys; it is never asked whether they are valid. The pinned keys come from
                 the same proxy: a verdict says that the bytes fit those keys, not that the keys
                 are the right ones."
            </p>
            <p>
                "Three read ops exist and nothing else: " <code>"ledger_get"</code> ", "
                <code>"registry_get"</code> ", " <code>"verify"</code>
                ". No write op is reachable from this page, and the browser never holds a signing key."
            </p>
            <ul>
                <li>
                    <strong>"A read must not mutate the ledger."</strong>
                    " Measured: size held at 13 across repeated health, ledger, registry and
                     verify calls. That rule is why "
                    <code>"txn_state"</code> " is absent and why a denial is never retried."
                </li>
                <li>
                    <strong>"Unwitnessed is never green."</strong>
                    " This bus pins zero witness keys, so self-signed is the normal case here —
                     normal, and still not evidence."
                </li>
                <li>
                    <strong>"\"Not checked\" is never shown as \"ok\"."</strong>
                    " A page starting mid-ledger reports its first chain link as not checked."
                </li>
            </ul>
            {move || pins.with(|p| p.as_ref().map(|p| view! {
                <dl class="kv">
                    <dt>"bus"</dt><dd class="mono">{p.bus_url.clone()}</dd>
                    <dt>"bus id"</dt><dd class="mono">{p.bus_id.clone()}</dd>
                    <dt>"reading as"</dt><dd class="mono">{p.console_name.clone()}</dd>
                    <dt>"ledger key (pinned)"</dt><dd class="mono">{p.ledger_pk.clone()}</dd>
                    <dt>"checkpoint keys"</dt>
                    <dd class="mono">{p.checkpoint_keys.iter()
                        .map(|k| k.name.clone()).collect::<Vec<_>>().join(", ")}</dd>
                    <dt>"witness keys"</dt>
                    <dd class="mono">{if p.witness_keys.is_empty() {
                        "none pinned".to_string()
                    } else {
                        p.witness_keys.iter().map(|k| k.name.clone())
                            .collect::<Vec<_>>().join(", ")
                    }}</dd>
                    <dt>"max page"</dt><dd class="mono">{p.max_page.to_string()}</dd>
                    <dt>"read ops"</dt><dd class="mono">{p.read_ops.join(", ")}</dd>
                </dl>
            }))}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_asks_for_exactly_span_entries() {
        // Half-open, so the count is `to - from` and never `span - 1`.
        let (from, to) = page_range(Some(0), 82, 64);
        assert_eq!((from, to), (0, 64));
        assert_eq!(to - from, 64);
    }

    #[test]
    fn the_tail_includes_the_newest_entry() {
        // The newest entry of an 82-entry ledger is index 81, so `to` must reach 82.
        // Measured against the live bus: from=18&to=81 returns 63 entries and omits
        // index 81; from=18&to=82 returns 64.
        let (from, to) = page_range(None, 82, 64);
        assert_eq!((from, to), (18, 82));
        assert!(to > 81, "the tail must cover the last index, not stop short of it");
    }

    #[test]
    fn consecutive_pages_leave_no_gap() {
        // Paging steps by `span`, so each page must also cover `span` indices or an entry
        // falls between two full-looking pages.
        let span = 64;
        let (_, first_to) = page_range(Some(0), 500, span);
        let (second_from, _) = page_range(Some(span), 500, span);
        assert_eq!(first_to, second_from, "page boundary must meet, not skip an index");
    }

    #[test]
    fn a_ledger_shorter_than_a_page_starts_at_zero() {
        // 13 entries, span 64: ask from 0; the bus clamps `to` down to the ledger size.
        assert_eq!(page_range(None, 13, 64), (0, 64));
    }

    #[test]
    fn an_unknown_size_asks_for_the_first_page_not_an_empty_one() {
        // `/api/health` unavailable means size 0. The range must still be valid
        // (`to > from`, or the bus rejects it); the view re-aims once the real size arrives.
        let (from, to) = page_range(None, 0, 64);
        assert_eq!((from, to), (0, 64));
        assert!(to > from, "to must exceed from or the bus returns bad_request");
    }

    #[test]
    fn span_is_bounded_by_what_the_bus_reports() {
        assert_eq!(span_for(256), 64, "clamped to the reader's own page size");
        assert_eq!(span_for(10), 10, "a smaller bus page wins");
        assert_eq!(span_for(0), 1, "never a zero-width page: the bus rejects to == from");
    }
}
