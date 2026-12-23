/* The console's reader.
 *
 * Two rules shape this file.
 *
 * 1. **It verifies; it does not trust.** Every claim on screen that says "verified" was computed
 *    here, by `verify.wasm` — the bus's own plasma-core-proto, compiled for the browser. The HTTP proxy
 *    is treated as a hostile courier: it carries signed bytes and nothing it says about them is
 *    believed.
 * 2. **It reads; it does not write.** Four ops exist on the wire: ledger_get, registry_get,
 *    verify, and options (asked only when the operator presses the button on the Permissions tab;
 *    its answer is not signed). The transaction and roster views are *derived* from verified ledger entries and are
 *    labelled as such, because the one op that would answer them directly (txn_state) is limited
 *    to the parties of a transaction and makes the bus append a deny entry when it refuses — a
 *    reader that writes into the record it renders is not a reader.
 *
 * The same code serves the live proxy and the static export: when `window.PLASMA_CORE_EXPORT` is
 * present, `api()` reads from it instead of the network. One code path, so the export cannot
 * drift into a second implementation with its own bugs.
 */
'use strict';

const EXPORT = window.PLASMA_CORE_EXPORT || null;
const EV_KINDS = [
  'send', 'deliver', 'ack', 'nack', 'lease_expired', 'dead', 'failover',
  'deny', 'deny_summary', 'security', 'registry', 'checkin', 'checkpoint', 'call',
];

/* Not an agent on this bus and never listed as one: worker-1 is a separate workload in the
   cluster, out of scope for the agent platform by operator rule. The exclusion is applied to the
   *expected* roster only. The roster derived from the ledger is never filtered -- if an identity
   really is enrolled, a console that hid it would be lying about the bus, which is worse. */
const OFF_ROSTER = ['worker-1'];

const state = {
  pins: null,
  verifier: null,
  page: null,     // the raw LedgerPage the proxy served
  verdict: null,  // what the wasm made of it
  health: null,
  tab: 'overview',
  overview: null,    // the last /api/overview answer, receipt included
  overviewErr: null, // why the last one failed, if it did
  ovSmoke: false,    // the Overview's own smoke switch: the server leaves smoke out by default
  security: null,    // the last /api/security answer, receipt included
  securityErr: null, // why the last one failed, if it did
  calls: null,       // the last /api/calls answer, receipt included
  callsErr: null,
  run: null,         // the last /api/parallel-run answer, receipt included
  runErr: null,
  spaces: null,      // the last /api/spaces answer
  spacesErr: null,
  space: null,       // the last /api/space answer, for the space picked in the list
  spaceErr: null,
  history: null,     // the last /api/space/history answer, for the memory picked
  historyErr: null,
  spaceId: null,     // the space picked, as its id in hex
  memoryId: null,    // the memory picked, as its id in hex
  traffic: null,   // the sender -> recipient table derived from the window
  expected: null,  // the "expected on the bus" roster, from the console's ConfigMap
  hideSmoke: true, // the smoke test's own traffic is noise once real agents are talking
  foldAcks: true,  // a message's deliver/ack/... rows fold into its send row as ticks
  reels: null,     // the Reels answer for the filters last asked
  reelsErr: null,
  views: null,     // the /api/views answer: which plugins this console serves (A-132)
  asks: null,      // the /api/asks answer: the picker's list
  asksErr: null,
  askId: null,     // the ask picked
  ask: null,       // the /api/ask answer for it
  askErr: null,
  timer: null,
};

/* ---- plumbing ------------------------------------------------------------------------------- */

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
const short = (h, n = 8) => (h ? `${h.slice(0, n)}…` : '');

// Times are shown in Eastern, from the browser's own IANA database -- never a fixed -5/-4.
// A fixed offset looks right for most of the year and is wrong by an hour for the weeks the
// zones disagree, which is exactly when a reader is most likely to be reading a timeline to
// work out what happened. `timeZoneName: 'short'` is what prints EST or EDT, and which one it
// prints is the database's decision, not ours. `hourCycle: 'h23'` keeps midnight at 00, not 24.
const ET_FMT = new Intl.DateTimeFormat('en-US', {
  timeZone: 'America/New_York',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
  timeZoneName: 'short',
});

const noTime = (ts) => ts === null || ts === undefined;

// "2026-11-11 09:34:49 EST". Assembled from parts rather than taking the locale's own ordering,
// so the string reads the same whatever locale the reader's browser prefers.
const when = (ts) => {
  if (noTime(ts)) return '';
  const p = {};
  for (const { type, value } of ET_FMT.formatToParts(ts * 1000)) p[type] = value;
  return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second} ${p.timeZoneName}`;
};

// The instant as recorded: the ledger stores seconds since the epoch, and this is that number
// in the one spelling nobody has to reason about a zone to read. It belongs in a tooltip on
// every displayed time, because an audit compares instants, not local clock faces.
const whenUtc = (ts) =>
  noTime(ts) ? '' : new Date(ts * 1000).toISOString().replace('T', ' ').replace('.000Z', 'Z');

// Give a node the UTC tooltip that goes with the Eastern time it is showing.
const withUtc = (node, ts) => {
  if (!noTime(ts)) node.title = `${whenUtc(ts)} (UTC, as recorded)`;
  return node;
};

// A table cell holding a time: Eastern on screen, UTC in the tooltip.
const whenCell = (ts) => withUtc(el('td', 'dim', when(ts)), ts);

async function api(path, opts) {
  if (EXPORT) {
    const key = path.split('?')[0];
    const canned = EXPORT.api[key];
    if (canned === undefined) {
      throw new Error(`this static export carries no answer for ${key} — it is a snapshot, not a proxy`);
    }
    return canned;
  }
  const r = await fetch(path, opts);
  const body = await r.json().catch(() => ({ code: 'proxy', detail: `HTTP ${r.status}` }));
  // Behind the sign-in desk, 401 with this code says one thing: the device's sign-in has
  // ended. The reader itself never answers 401.
  if (r.status === 401 && body.code === 'sign_in') location.assign('/desk/sign-in');
  if (!r.ok) {
    const e = new Error(body.detail || `HTTP ${r.status}`);
    e.code = body.code;
    e.retryable = body.retryable;
    throw e;
  }
  return body;
}

/* The verifier, loaded once. No imports: the module is pure computation over buffers. */
async function loadVerifier() {
  // Live: fetch the module beside the page. Export: unpack the gzipped copy embedded in it. Same
  // bytes, same instantiation, one verifier — the export is not a second implementation.
  const bytes = EXPORT
    ? await window.PLASMA_CORE_EXPORT_UNPACK()
    : new Uint8Array(await (await fetch('verify.wasm')).arrayBuffer());
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const x = instance.exports;
  return (request) => {
    const input = new TextEncoder().encode(JSON.stringify(request));
    const ptr = x.wc_alloc(input.length);
    new Uint8Array(x.memory.buffer, ptr, input.length).set(input);
    const out = x.wc_verify(ptr, input.length);
    x.wc_free(ptr, input.length);
    const len = new DataView(x.memory.buffer).getUint32(out, true);
    const json = new TextDecoder().decode(new Uint8Array(x.memory.buffer, out + 4, len));
    x.wc_free(out, len + 4);
    return JSON.parse(json);
  };
}

/* ---- header -------------------------------------------------------------------------------- */

function renderPins() {
  const p = state.pins;
  const box = $('pins');
  box.textContent = '';
  const pill = (cls, label, value, title) => {
    const n = el('span', `pill ${cls}`);
    n.appendChild(el('span', null, `${label} `));
    n.appendChild(el('b', null, value));
    if (title) n.title = title;
    box.appendChild(n);
    return n;
  };
  pill('', 'bus', p.bus_id);
  pill('', 'at', p.bus_url);
  pill('', 'reading as', p.console_name, 'the identity the proxy signs requests with');
  pill('', 'ledger key', short(p.ledger_pk, 12), p.ledger_pk);
  if (p.checkpoint_keys.length) {
    pill('', 'checkpoint keys', p.checkpoint_keys.map((k) => k.name).join(', '));
  } else {
    pill('warn', 'checkpoint keys', 'none pinned', 'no note can be checked without one');
  }
  pill(
    p.witness_keys.length ? '' : 'warn',
    'witness keys',
    p.witness_keys.length ? p.witness_keys.map((k) => k.name).join(', ') : 'none pinned',
    p.witness_keys.length ? '' : 'checkpoints will read as unwitnessed, which is not the same as verified',
  );

  const h = state.health;
  if (h) {
    const cls = h.bus === 'ok' ? 'ok' : h.bus === 'warming' ? 'warn' : 'bad';
    const label = h.bus === 'warming' ? 'warming' : h.bus;
    pill(cls, 'bus', label, h.detail || '');
    if (h.ledger_size !== null && h.ledger_size !== undefined) {
      pill('', 'ledger', `${h.ledger_size} entries`);
    }
  }
}

/* ---- the ledger ---------------------------------------------------------------------------- */

async function loadLedger(from, count) {
  const max = state.pins.max_page;
  const want = Math.min(Math.max(1, count | 0), max);
  const f = Math.max(0, from | 0);
  $('ledger-status').textContent = 'reading…';
  try {
    const page = await api(`/api/ledger?from=${f}&to=${f + want}`);
    state.page = page;
    state.verdict = state.verifier({
      bus_id: state.pins.bus_id,
      ledger_pk: state.pins.ledger_pk,
      entries: page.entries,
      first_index: page.from,
      size: page.size,
      head_hash: page.head_hash,
      note: page.note,
      checkpoint_keys: state.pins.checkpoint_keys,
      witness_keys: state.pins.witness_keys,
    });
    $('ledger-status').textContent = '';
    state.traffic = trafficModel(state.verdict.entries || []);
    renderTraffic();
    renderLedger();
    renderTxns();
    renderRoster();
  } catch (e) {
    $('ledger-status').textContent = '';
    banner('ledger-banner', 'bad', e.code === 'acl_denied' ? 'the bus refused this read' : 'could not read the ledger', [
      e.code === 'acl_denied'
        ? 'ledger_get is auditors-only, and a refusal is itself written into the ledger as a deny ' +
          'entry — so this page will not retry it. The console identity has to be enrolled as an ' +
          'auditor on the bus.'
        : e.message,
    ]);
  }
}

function banner(id, cls, head, lines) {
  const box = $(id);
  box.textContent = '';
  const b = el('div', `banner ${cls}`);
  b.appendChild(el('div', `hd ${cls}`, head));
  for (const l of lines) if (l) b.appendChild(l instanceof Node ? l : el('div', null, l));
  box.appendChild(b);
}

/* ---- ack ticks on the send row ------------------------------------------------------------- */

/* lifecycles:begin -- test/lifecycles.mjs loads the code between these two markers. */

/* The events after a send in a message's life. Each names the recipient twice and the sender not
   at all, so, as in trafficModel below, the message id is the only way back to its send. */
const LIFECYCLE = ['deliver', 'ack', 'nack', 'lease_expired', 'dead'];

/* The hidden owner channel of typed asks, "owner:<identity>": the ask reaching or leaving its
   asker. Such an entry carries the request's message id, so joined to the send it would read as
   the recipient's pickup or ack. "owner:" names no identity of its own. */
const onOwnerChannel = (e) => typeof e.peer === 'string' && e.peer.startsWith('owner:');

/* A `deliver` is a collection only when its outcome is `ok` (or absent, as on entries written
   before outcomes). Any other outcome -- `unbuildable` today: a damaged entry the bus counted and
   leased but never put in the reply -- is a failed delivery and must never read as collected.
   The same rule as life_event in the console's index.rs. */
function deliveryFailed(e) {
  return e.ev === 'deliver' && e.outcome != null && e.outcome !== 'ok';
}

/* An entry may stand behind a tick only if it verified here and its chain link did not fail.
   A red entry keeps its own row: folding it would hide a failure. */
const trustedEntry = (e) => e.verified === true && !e.error && e.prev_ok !== false;

/* Join each message's lifecycle entries to its send, for the rows the table would draw.
 * Returns `life`, send index -> counts of what happened to its message plus the entries behind
 * them, and `folded`, the indices of the entries those counts now stand for. An entry whose send
 * is not one of `rows` is left out of both, so it keeps its own row instead of vanishing.
 * Rule and reasons: docs/design/console-audit-views.md, "Ack ticks on the send row". */
function lifecycles(rows) {
  const sendOf = new Map(); // message id -> its send entry
  for (const e of rows) {
    if (e.ev === 'send' && e.msg && trustedEntry(e)) sendOf.set(e.msg, e);
  }
  const life = new Map();
  const folded = new Set();
  for (const e of rows) {
    // An entry on the asker's owner channel keeps its own row: it is not the recipient's tick.
    if (!LIFECYCLE.includes(e.ev) || !e.msg || !trustedEntry(e) || onOwnerChannel(e)) continue;
    const send = sendOf.get(e.msg);
    if (!send) continue;
    if (!life.has(send.index)) {
      life.set(send.index, {
        deliver: 0, delivery_failed: 0, ack: 0, nack: 0, lease_expired: 0, dead: 0, events: [],
      });
    }
    const l = life.get(send.index);
    l[deliveryFailed(e) ? 'delivery_failed' : e.ev] += 1;
    l.events.push(e);
    folded.add(e.index);
  }
  return { life, folded };
}

/* What a send row says about its message: ticks as [css class, text] pairs, then notes.
   An ack and a dead on one message are both shown; that is a finding, not ours to resolve. */
function ticksOf(l) {
  const n = l || { deliver: 0, delivery_failed: 0, ack: 0, nack: 0, lease_expired: 0, dead: 0 };
  const ticks = [];
  if (n.ack) ticks.push(['v-ok', '✓✓ acked']);
  if (n.dead) ticks.push(['v-bad', '✗ dead']);
  if (!ticks.length) {
    ticks.push(n.deliver ? ['v-ok', '✓ collected'] : ['dim', 'not collected in this window']);
  }
  if (n.delivery_failed) ticks.push(['v-bad', `✗ delivery failed ×${n.delivery_failed}`]);
  const notes = [];
  if (n.deliver > 1) notes.push(`redelivered ×${n.deliver - 1}`);
  if (n.nack) notes.push(`nack ×${n.nack}`);
  if (n.lease_expired) notes.push(`lease expired ×${n.lease_expired}`);
  return { ticks, notes };
}

/* lifecycles:end */

/* The tick line under a send row's message id; its tooltip lists every entry behind it. */
function ticksCell(l) {
  const { ticks, notes } = ticksOf(l);
  const div = el('div', 'ticks');
  for (const [cls, text] of ticks) div.appendChild(el('span', cls, text));
  if (notes.length) div.appendChild(el('span', 'dim', notes.join(', ')));
  div.title = l
    ? l.events.map((e) => `#${e.index} ${e.ev}, ${when(e.ts)}`).join('\n')
    : 'No deliver, ack, nack, lease expiry or dead for this message in this window.';
  return div;
}

function renderLedger() {
  const page = state.page;
  const v = state.verdict;

  if (v.error) {
    banner('ledger-banner', 'bad', 'the verifier could not run', [v.error]);
  } else if (v.chain_ok) {
    const head =
      v.head_hash_matches === true
        ? ' and the last one is the head the bus claims'
        : v.head_hash_matches === false
          ? ' — but the head hash the bus reported does NOT match the last entry'
          : '';
    banner(
      'ledger-banner',
      v.head_hash_matches === false ? 'bad' : 'ok',
      `all ${v.verified_count} entries on screen verified${head}`,
      [
        `Signatures checked against the pinned ledger key, and every prev link in this window ` +
          `matched the hash of the entry before it. Entries ${page.from}–${page.to - 1} of ${page.size}.`,
        v.unknown_count
          ? `${v.unknown_count} of them are of a kind this page does not know. Their signature and ` +
            'chain link were checked like any other; their other fields are not read.'
          : '',
        page.from > 0
          ? 'The first row\'s chain link reads "not checked": this window does not include the ' +
            'entry before it, and this page will not assume a link it has not seen.'
          : '',
      ],
    );
  } else {
    banner('ledger-banner', 'bad', `${v.failed_count} of ${v.entries.length} entries did not verify`, [
      'A row is red because its signature, its stated index or its prev link failed here, in this ' +
        'browser. That is either tampering in transit or a bus that signed something it should not have.',
    ]);
  }

  renderCheckpoint();

  const tb = $('ledger-rows');
  tb.textContent = '';
  const rows = v.entries.filter((e) => !(state.hideSmoke && isSmokeEntry(e)));
  const suppressed = v.entries.length - rows.length;
  const { life, folded } = lifecycles(rows);
  const drawn = state.foldAcks ? rows.filter((e) => !folded.has(e.index)) : rows;
  for (const e of drawn.slice().reverse()) {
    const tr = el('tr');
    tr.appendChild(el('td', 'dim', String(e.index)));

    const vd = el('td');
    if (e.verified && !e.error) vd.appendChild(el('span', 'v-ok', '✓ verified'));
    else {
      vd.appendChild(el('span', 'v-bad', '✗ failed'));
      vd.appendChild(el('div', 'dim', e.error || ''));
    }
    tr.appendChild(vd);

    const ev = el('td');
    if (e.ev) {
      const badge = el('span', `ev ev-${e.ev}`, e.ev);
      if (!EV_KINDS.includes(e.ev)) badge.title = 'an event kind this page does not know';
      ev.appendChild(badge);
    } else ev.appendChild(el('span', 'dim', '—'));
    tr.appendChild(ev);

    tr.appendChild(whenCell(e.ts));
    tr.appendChild(el('td', null, e.actor || '—'));
    tr.appendChild(el('td', null, e.peer || ''));
    tr.appendChild(
      el('td', 'dim', e.txn ? `${short(e.txn, 8)}${e.step !== null && e.step !== undefined ? ` /${e.step}` : ''}` : ''),
    );

    const oc = el('td');
    if (e.outcome) oc.appendChild(outcomeSpan(e));
    if (e.count !== null && e.count !== undefined) oc.appendChild(el('div', 'dim', `×${e.count}`));
    if (e.labels && e.labels.length) oc.appendChild(el('div', 'dim', e.labels.join(' ')));
    tr.appendChild(oc);

    const msg = el('td', 'hash');
    if (e.msg) {
      msg.textContent = short(e.msg, 10);
      msg.title = `message id ${e.msg} — an identifier, not content`;
      if (e.blen !== null && e.blen !== undefined) msg.appendChild(el('div', 'dim', `${e.blen} B body`));
      if (e.ev === 'send' && trustedEntry(e)) msg.appendChild(ticksCell(life.get(e.index)));
    } else msg.textContent = '';
    tr.appendChild(msg);

    const ch = el('td');
    if (e.prev_ok === true) ch.appendChild(el('span', 'v-ok', '✓'));
    else if (e.prev_ok === false) ch.appendChild(el('span', 'v-bad', '✗ broken'));
    else ch.appendChild(el('span', 'dim', 'not checked'));
    tr.appendChild(ch);

    tb.appendChild(tr);
  }
  if (suppressed) {
    const tr = el('tr');
    const td = el('td', 'dim',
      `${suppressed} entr${suppressed === 1 ? 'y' : 'ies'} of the smoke test's own traffic hidden. ` +
      "Its identity also enrolled the real agents, and those enrolments are still shown.");
    td.colSpan = 10;
    tr.appendChild(td);
    tb.appendChild(tr);
  }
  if (state.foldAcks && folded.size) {
    const tr = el('tr');
    const td = el('td', 'dim',
      `${folded.size} deliver, ack, nack, lease-expiry and dead entr${folded.size === 1 ? 'y' : 'ies'} ` +
      'folded into their send rows as ticks. Uncheck "fold acks into their send" to show them.');
    td.colSpan = 10;
    tr.appendChild(td);
    tb.appendChild(tr);
  }
  if (!rows.length) {
    const tr = el('tr');
    const td = el('td', 'dim', 'no entries in this window');
    td.colSpan = 10;
    tr.appendChild(td);
    tb.appendChild(tr);
  }
}

/* ---- who is talking to whom ----------------------------------------------------------------- */

/* The ledger writes a destination as a channel, "inbox:<identity>". Only the identity reads well
   in a table of who talks to whom. */
const identityOf = (channel) => (channel ? channel.replace(/^inbox:/, '') : '');

const isSmokeName = (name) => /^smoke-/.test(identityOf(name));

/* "Is this the smoke test's traffic?" cannot be "was smoke-sender involved": that identity is also
   the registry admin that enrolled every real agent, so such a rule would hide the enrolment of
   every agent on the bus. An entry belongs to the smoke test only when *every* identity it names
   is a smoke-* one. Checkpoints are never hidden -- they are the ledger's integrity anchors, not
   traffic, and the verdict banner above is computed from the unfiltered window regardless. */
// A warn-mode summary (A-135): a check would have refused or held these messages, and the
// bus delivered them. Mirrors measure::warn_only in the console; never a refusal.
function warnOnly(e) {
  return e.ev === 'deny_summary' && (e.outcome === 'would_deny' || e.outcome === 'would_hold');
}

// The outcome word of a ledger row, as text. A warn-mode summary reads "warn, delivered".
function outcomeSpan(e) {
  if (warnOnly(e)) return el('span', 'v-unknown', `${e.outcome} (warn, delivered)`);
  if (e.outcome !== 'ok') return el('span', 'v-bad', e.outcome);
  // A-258, finding 41. Green only on an entry this page verified: the word "ok" on a row whose
  // signature or chain link failed is the bus's word alone, so it is shown plain.
  return el('span', trustedEntry(e) ? 'v-ok' : 'dim', e.outcome);
}

function isSmokeEntry(e) {
  if (e.ev === 'checkpoint') return false;
  const named = [e.actor, onOwnerChannel(e) ? e.peer.slice('owner:'.length) : identityOf(e.peer)];
  for (const l of e.labels || []) {
    if (l.startsWith('subject-')) named.push(l.slice('subject-'.length));
  }
  const names = named.filter(Boolean);
  return names.length > 0 && names.every(isSmokeName);
}

/* Build the sender -> recipient table.
 *
 * Only a `send` entry names both ends. Every later event in a message's life -- deliver, ack,
 * nack, dead, lease_expired -- is written with the *receiving* agent as its actor and that same
 * agent's own channel as its peer, so it names the recipient twice and the sender not at all.
 * (Checked against the live bus, not just the source: all 46 lifecycle entries in the ledger had
 * peer === "inbox:" + actor.) Joining on the message id is therefore the only way to attribute a
 * delivery to a pair -- there is no txn or seq on a deliver to join on instead.
 *
 * One consequence is stated rather than hidden: a message sent *before* this window cannot be
 * attributed to any pair, because the send that names its sender is not here. Those events are
 * counted and reported, so a low delivered count is never silently mistaken for a stalled peer.
 *
 * Counts are per message, never per event: the bus delivers a message again when its lease
 * expires, so counting `deliver` events would make an uncollected message disappear behind
 * another message's redeliveries. A message counts as delivered on its first delivery only.
 */
function trafficModel(entries) {
  const pairs = new Map();
  const route = new Map(); // message id -> pair key, learned from `send` entries only
  const key = (from, to) => `${from}\u0000${to}`;

  const row = (k) => {
    if (!pairs.has(k)) {
      const [from, to] = k.split('\u0000');
      pairs.set(k, { from, to, sent: 0, delivered: 0, acked: 0, failed: 0, last: null });
    }
    return pairs.get(k);
  };
  const touch = (r, ts) => {
    if (ts !== null && ts !== undefined && (r.last === null || ts > r.last)) r.last = ts;
  };

  // Each message's state: 'waiting' (never collected), 'unacked' (collected), 'acked' or 'dead'.
  const life = new Map();
  for (const e of entries) {
    if (e.ev !== 'send' || !e.msg || !e.actor) continue;
    const k = key(e.actor, identityOf(e.peer) || '(no destination)');
    const r = row(k);
    r.sent += 1;
    touch(r, e.ts);
    if (route.has(e.msg)) continue; // a message id is learned once, as in the proxy
    route.set(e.msg, k);
    life.set(e.msg, 'waiting');
  }

  let unattributed = 0;
  let ownerChannel = 0;
  const failedOnce = new Set();
  for (const e of entries) {
    if (e.ev === 'send' || !e.msg) continue;
    if (onOwnerChannel(e)) {
      // the asker's own item: no pickup, ack or failure of the pair
      ownerChannel += 1;
      continue;
    }
    const k = route.get(e.msg);
    if (!k) {
      if (['deliver', 'ack', 'nack', 'dead', 'lease_expired'].includes(e.ev)) unattributed += 1;
      continue;
    }
    const r = row(k);
    const now = life.get(e.msg);
    const open = now === 'waiting' || now === 'unacked';
    if (deliveryFailed(e)) {
      if (!failedOnce.has(e.msg)) {
        failedOnce.add(e.msg);
        r.failed += 1;
      }
    } else if (e.ev === 'deliver' && now === 'waiting') {
      life.set(e.msg, 'unacked');
      r.delivered += 1;
    } else if (e.ev === 'ack' && open) {
      life.set(e.msg, 'acked');
      r.acked += 1;
    } else if (e.ev === 'nack' || e.ev === 'dead' || e.ev === 'lease_expired') {
      // Per message, like every count here: a message redelivered four times and then dead is one
      // failed message, not five.
      if (!failedOnce.has(e.msg)) {
        failedOnce.add(e.msg);
        r.failed += 1;
      }
      if (e.ev === 'dead' && open) life.set(e.msg, 'dead');
    }
    touch(r, e.ts);
  }

  const rows = [...pairs.values()];
  for (const r of rows) Object.assign(r, { waiting: 0, unacked: 0, dead: 0 });
  for (const [msg, st] of life) {
    if (st !== 'acked') pairs.get(route.get(msg))[st] += 1;
  }
  for (const r of rows) {
    r.smoke = isSmokeName(r.from) && isSmokeName(r.to);
  }
  // Busiest first, then the ones still waiting, then alphabetically -- a stable order, so a row
  // does not jump under the cursor when the page refreshes.
  rows.sort((a, b) => b.sent - a.sent || b.waiting - a.waiting || (a.from + a.to).localeCompare(b.from + b.to));
  return { rows, unattributed, ownerChannel };
}

function renderTraffic() {
  const v = state.verdict;
  const model = state.traffic;
  const tb = $('traffic-rows');
  tb.textContent = '';
  if (!model) return;

  const shown = model.rows.filter((r) => !(state.hideSmoke && r.smoke));
  const hidden = model.rows.length - shown.length;
  const sent = shown.reduce((n, r) => n + r.sent, 0);
  const delivered = shown.reduce((n, r) => n + r.delivered, 0);
  const acked = shown.reduce((n, r) => n + r.acked, 0);
  const waiting = shown.reduce((n, r) => n + r.waiting, 0);

  const from = v && state.page ? state.page.from : 0;
  const lines = [
    `${sent} message${sent === 1 ? '' : 's'} sent between ${shown.length} pair${shown.length === 1 ? '' : 's'}, ` +
      `${delivered} picked up by the recipient, ${acked} acknowledged.`,
  ];
  if (waiting) {
    lines.push(
      `${waiting} ${waiting === 1 ? 'message is' : 'messages are'} still sitting in an inbox, never ` +
        'collected. A message is delivered when the recipient asks the bus for it, so an undelivered ' +
        'message means the recipient has not asked — most often a session that has not been restarted ' +
        'since it was enrolled, and so holds no bus tools yet.',
    );
  }
  if (hidden) lines.push(`${hidden} smoke-test pair${hidden === 1 ? '' : 's'} hidden by the checkbox above.`);
  if (model.unattributed) {
    lines.push(
      `${model.unattributed} delivery or acknowledgement in this window belongs to a message sent ` +
        `before entry ${from}, so it cannot be attributed to a pair. Load an earlier window to place it; ` +
        'this page will not guess a sender it has not seen.',
    );
  }
  if (model.ownerChannel) {
    lines.push(
      `${model.ownerChannel} entr${model.ownerChannel === 1 ? 'y is' : 'ies are'} on an asker's owner ` +
        'channel (typed asks): the asker\'s own, not a pickup or ack by the recipient, and counted in no pair.',
    );
  }
  // A-258, finding 41. These counts are read from the window's entries, so they are checked only
  // when every entry of the window verified here. A window with no message proves nothing either.
  const whole = Boolean(v && !v.error && v.chain_ok);
  if (!whole) {
    banner('traffic-banner', 'bad', 'this window did not verify, so these counts are not checked', [
      'An entry in the window failed its signature or its chain link (see the Ledger tab). The counts ' +
        'below are what the served entries say, and nothing here is shown as collected.',
      ...lines,
    ]);
  } else if (waiting) {
    banner('traffic-banner', 'warn', 'traffic is flowing, but not all of it arrives', lines);
  } else if (!sent) {
    banner('traffic-banner', 'info', 'no message was sent in this window', lines);
  } else {
    banner('traffic-banner', 'ok', 'every message in this window was collected', lines);
  }

  for (const r of shown) {
    const tr = el('tr');
    tr.appendChild(el('td', null, r.from));
    tr.appendChild(el('td', null, r.to));
    tr.appendChild(el('td', 'num', String(r.sent)));
    tr.appendChild(el('td', 'num', String(r.delivered)));
    tr.appendChild(el('td', 'num', String(r.acked)));

    const w = el('td', 'num');
    if (r.waiting) {
      const b = el('span', 'v-bad', String(r.waiting));
      b.title = `${r.waiting} sent, never collected by ${r.to}`;
      w.appendChild(b);
    } else if (r.unacked) {
      const b = el('span', 'dim', '0');
      b.title = `all collected, but ${r.unacked} not acknowledged yet`;
      w.appendChild(b);
    } else {
      w.appendChild(el('span', whole ? 'v-ok' : 'dim', '0'));
    }
    tr.appendChild(w);

    tr.appendChild(whenCell(r.last));
    tb.appendChild(tr);
  }

  if (!shown.length) {
    const tr = el('tr');
    const td = el('td', 'dim', model.rows.length
      ? 'only smoke-test traffic in this window — untick the checkbox to see it'
      : 'no messages were sent in this window');
    td.colSpan = 7;
    tr.appendChild(td);
    tb.appendChild(tr);
  }
}

/* A checkpoint that is signed but not cosigned is *not* a verified checkpoint, and this page never
   paints it green. Nothing stops a bus from signing its own fork of history; a witness is the
   whole point. */
function renderCheckpoint() {
  const cp = state.verdict.checkpoint;
  const box = $('checkpoint-banner');
  if (!cp.present) {
    banner('checkpoint-banner', 'info', 'no checkpoint note served with this page', [
      'The bus returns a note once it has checkpointed a tree. Until then there is nothing to ' +
        'prove inclusion against, and every proof in the subject view will be empty.',
    ]);
    return;
  }
  if (cp.error) {
    banner('checkpoint-banner', 'bad', 'the checkpoint note did not verify', [cp.error]);
    return;
  }
  const lines = [
    `origin ${cp.origin}, size ${cp.size}, root ${short(cp.root, 16)}`,
    cp.signers.length ? `signed by ${cp.signers.join(', ')}` : 'signed by nobody this page has pinned',
    cp.witnesses.length
      ? withUtc(
          el('div', null, `cosigned by ${cp.witnesses.map((w) => `${w.name} at ${when(w.ts)}`).join(', ')}`),
          cp.witnesses[0].ts,
        )
      : 'no witness cosignature',
    cp.root_matches === true
      ? 'The Merkle root was recomputed here from the entries on screen and matches.'
      : cp.root_matches === false
        ? 'The root recomputed here does NOT match the note. The entries and the checkpoint ' +
          'disagree about history.'
        : `The root was not recomputed: that needs entries 0–${cp.size - 1} loaded and verified in ` +
          `one window. "Not checked" is not "matches".`,
  ];
  if (cp.root_matches === false) banner('checkpoint-banner', 'bad', 'checkpoint mismatch', lines);
  else if (cp.witnessed) banner('checkpoint-banner', 'ok', 'checkpoint witnessed', lines);
  else
    banner('checkpoint-banner', 'warn', cp.signed ? 'checkpoint signed, UNWITNESSED' : 'checkpoint unverifiable', [
      cp.signed
        ? 'A note the bus signed itself says only that the bus stands behind this root. Without a ' +
          'witness cosignature nothing independent has seen it, so this is never shown as verified.'
        : 'No pinned key signed this note.',
      ...lines,
    ]);
}

/* ---- derived: transactions ----------------------------------------------------------------- */

function renderTxns() {
  const box = $('txn-body');
  box.textContent = '';
  const v = state.verdict;
  const groups = new Map();
  for (const e of v.entries) {
    if (!e.verified || !e.txn) continue;
    if (!groups.has(e.txn)) groups.set(e.txn, []);
    groups.get(e.txn).push(e);
  }
  if (!groups.size) {
    box.appendChild(el('p', 'dim', 'No verified entry in the window on screen carries a transaction id.'));
    return;
  }
  const grid = el('div', 'grid');
  const sorted = [...groups.entries()].sort((a, b) => b[1][0].index - a[1][0].index);
  for (const [txn, entries] of sorted) {
    entries.sort((a, b) => (a.step ?? 0) - (b.step ?? 0) || a.index - b.index);
    const last = entries[entries.length - 1];
    const card = el('div', 'card');
    const h = el('h3');
    h.appendChild(el('span', null, short(txn, 16)));
    card.appendChild(h);
    const dl = el('dl', 'kv');
    const row = (k, val, cls, title) => {
      dl.appendChild(el('dt', null, k));
      const dd = el('dd', cls, val);
      if (title) dd.title = title;
      dl.appendChild(dd);
    };
    row('highest step', String(last.step ?? '—'));
    row('last event', last.ev);
    const lastOutcome = outcomeSpan(last);
    row('last outcome', lastOutcome.textContent, lastOutcome.className);
    row('parties', [...new Set(entries.flatMap((e) => [e.actor, e.peer]).filter(Boolean))].join(', '));
    row('entries', entries.map((e) => `#${e.index} ${e.ev}`).join(' → '));
    row(
      'when',
      `${when(entries[0].ts)} → ${when(last.ts)}`,
      null,
      `${whenUtc(entries[0].ts)} → ${whenUtc(last.ts)} (UTC, as recorded)`,
    );
    card.appendChild(dl);
    card.appendChild(
      el('div', 'dim', 'Derived from signed entries in this window; a step outside it is not shown.'),
    );
    grid.appendChild(card);
  }
  box.appendChild(grid);
}

/* ---- derived: roster ----------------------------------------------------------------------- */

/* The agents the operator expects to see, against the ones the ledger shows.
 *
 * "Enrolled" here means "this window contains a verified registry entry for the name" -- the bus
 * has no op that lists every subject, so there is nothing more authoritative to ask without
 * naming a subject. A name can therefore read as waiting only because its enrolment is older than
 * the window on screen; the caveat is printed rather than papered over, and the Subject tab asks
 * the bus about one name directly. */
function renderExpected(enrolled) {
  const box = $('expected-body');
  box.textContent = '';
  const roster = state.expected;

  if (!roster || !roster.configured) {
    box.appendChild(
      el('p', 'dim',
        roster
          ? `No expected roster is in place (the console looked in ${roster.source}). That is not ` +
            'the same as "nobody is expected" — until one is configured this page cannot tell you ' +
            'who is missing.'
          : 'This console build does not serve an expected roster.'),
    );
    return;
  }

  const names = roster.expected.filter((x) => !OFF_ROSTER.includes(x.name));
  if (!names.length) {
    box.appendChild(el('p', 'dim', `The expected roster in ${roster.source} is empty.`));
    return;
  }

  const waiting = names.filter((x) => !enrolled.has(x.name));
  const t = el('table');
  const head = el('tr');
  for (const h of ['expected agent', 'on the bus?', 'first seen', 'what it is']) head.appendChild(el('th', null, h));
  t.appendChild(el('thead')).appendChild(head);
  const tb = el('tbody');
  for (const x of names) {
    const events = enrolled.get(x.name);
    const tr = el('tr');
    tr.appendChild(el('td', null, x.name));
    const st = el('td');
    if (events) {
      const ok = el('span', 'v-ok', '✓ enrolled');
      ok.title = `registry entry #${events[0].e.index}`;
      st.appendChild(ok);
    } else {
      const no = el('span', 'dim', '— not yet');
      no.title = 'no verified registry entry for this name in the window on screen';
      st.appendChild(no);
    }
    tr.appendChild(st);
    tr.appendChild(whenCell(events ? events[0].e.ts : null));
    tr.appendChild(el('td', 'dim', x.note || ''));
    tb.appendChild(tr);
  }
  t.appendChild(tb);
  box.appendChild(t);
  box.appendChild(
    el('p', 'dim',
      `${names.length - waiting.length} of ${names.length} expected agents are enrolled in the window ` +
      `on screen. ` +
      (waiting.length
        ? `Still waiting: ${waiting.map((x) => x.name).join(', ')}. A name here is one the operator ` +
          'expects, not one the bus has promised — and it reads as waiting if its enrolment is ' +
          'simply older than this window. '
        : '') +
      `The list itself is configuration (${roster.source}), not part of this page, so a new agent ` +
      'is added without rebuilding the console; it moves to enrolled on its own as soon as the bus ' +
      'records it.'),
  );
}

function renderRoster() {
  const box = $('roster-body');
  box.textContent = '';
  const subjects = new Map();
  for (const e of state.verdict.entries) {
    if (!e.verified) continue;
    if (e.ev !== 'registry' && e.ev !== 'security') continue;
    const sub = (e.labels || []).find((l) => l.startsWith('subject-'));
    const op = (e.labels || []).find((l) => l.startsWith('op-'));
    if (!sub) continue;
    const name = sub.slice('subject-'.length);
    if (!subjects.has(name)) subjects.set(name, []);
    subjects.get(name).push({ op: op ? op.slice(3) : '?', e });
  }
  renderExpected(subjects);
  if (!subjects.size) {
    box.appendChild(el('p', 'dim', 'No verified registry event in the window on screen.'));
    return;
  }
  const t = el('table');
  const head = el('tr');
  for (const h of ['subject', 'registry events, oldest first', 'last change', 'by']) head.appendChild(el('th', null, h));
  t.appendChild(el('thead')).appendChild(head);
  const tb = el('tbody');
  for (const [name, events] of [...subjects.entries()].sort()) {
    const tr = el('tr');
    const nd = el('td');
    nd.appendChild(el('span', null, name));
    if (name.length >= 24) {
      nd.appendChild(el('div', 'dim', 'the bus truncates this label to 24 characters — look it up on the Subject tab'));
    }
    tr.appendChild(nd);
    tr.appendChild(el('td', null, events.map((x) => `${x.op} (#${x.e.index})`).join(' → ')));
    tr.appendChild(whenCell(events[events.length - 1].e.ts));
    tr.appendChild(el('td', null, [...new Set(events.map((x) => x.e.actor))].join(', ')));
    tb.appendChild(tr);
  }
  t.appendChild(tb);
  box.appendChild(t);
  box.appendChild(
    el('p', 'dim', 'Derived from ledger labels, not from a listing op: the bus has none. Status (active, ' +
      'suspended, revoked) is a registry question — the Subject tab asks it directly.'),
  );
}

/* ---- one subject --------------------------------------------------------------------------- */

/* A null proof has three causes and they mean different things, so they get three different
   sentences. Collapsing them into "no proof" would let "the bus has never checkpointed anything"
   read like "this entry is missing from the ledger". */
function proofAbsence(view) {
  if (!view.note) {
    return [
      'no checkpointed tree yet',
      'The bus served no checkpoint note, so there is no root to prove inclusion against. Every ' +
        'proof is empty for this reason alone, and that is the normal state of a fresh bus.',
    ];
  }
  return [
    'no proof for this entry',
    'The note exists, so the cause is one of two: this entry is newer than the checkpointed ' +
      'prefix, or its hash is not in the ledger index. The reply does not say which. Compare its ' +
      'index on the Ledger tab against the checkpoint size shown there.',
  ];
}

async function loadSubject() {
  const name = $('subject').value.trim();
  const box = $('subject-body');
  box.textContent = '';
  if (!name) {
    box.appendChild(el('p', 'dim', 'Give one exact subject name. This op takes no pattern and no wildcard.'));
    return;
  }
  try {
    const view = await api(`/api/registry?subject=${encodeURIComponent(name)}`);
    const card = el('div', 'card');
    card.appendChild(el('h3', null, view.subject));
    card.appendChild(
      el('div', 'dim', `${view.entries.length} registry entr${view.entries.length === 1 ? 'y' : 'ies'}, oldest first`),
    );
    box.appendChild(card);
    const t = el('table');
    const hr = el('tr');
    for (const h of ['#', 'entry hash', 'inclusion proof']) hr.appendChild(el('th', null, h));
    t.appendChild(el('thead')).appendChild(hr);
    const tb = el('tbody');
    view.entries.forEach((hex, i) => {
      const proof = view.proofs[i] || null;
      const tr = el('tr');
      tr.appendChild(el('td', 'dim', String(i)));
      const hd = el('td', 'hash mono-wrap', short(hex, 24));
      hd.title = 'the signed registry entry as served';
      // A-258, T15. Nothing on this page checks the signature of a registry entry, so an entry
      // with a changed byte would be drawn the same. The cell says so in words.
      hd.appendChild(el('div', 'dim', 'served, not checked: this page does not check its signature'));
      tr.appendChild(hd);
      const pd = el('td');
      if (proof) {
        // A-258, finding 41. Nothing on this page checks an inclusion proof, so right or wrong
        // it is shown as served: plain text, no tick, no green.
        pd.appendChild(el('span', null, `served, not checked: leaf ${proof.index} of ${proof.size}`));
        pd.appendChild(el('div', 'dim', `${proof.path.length} hashes on the path`));
      } else {
        const [hd2, why] = proofAbsence(view);
        pd.appendChild(el('span', 'v-unknown', hd2));
        pd.appendChild(el('div', 'dim', why));
      }
      tr.appendChild(pd);
      tb.appendChild(tr);
    });
    t.appendChild(tb);
    box.appendChild(t);
    box.appendChild(
      el('p', 'dim', 'Proofs are index-aligned with the entries above them, and the chain is served ' +
        'oldest first. The subject is the enrolled id, never a key id. An entry and its proof are ' +
        'shown as the bus served them: this page checks neither, so neither carries a tick.'),
    );
  } catch (e) {
    banner('subject-body', 'bad', 'the lookup failed', [
      e.code === 'not_found' ? `The bus has no subject called "${name}".` : e.message,
    ]);
  }
}

/* ---- permissions (options) --------------------------------------------------------------- */

/* permissions:begin -- pure: the words for one options answer. No DOM; test/permissions.mjs runs it. */

/* An options answer is the bus's reading of its rules today, not a signed record. This turns one
   PermissionsView into the words the tab shows, so the same words can be tested without a page. */
function permissionsText(view) {
  const who = view.identity;
  const notes = [];
  let headline;
  let tone;
  if (view.kind === 'path') {
    const allow = view.allow || [];
    // A-258, finding 41. The answer is the bus's word and is not signed, so it is never green.
    tone = allow.length ? 'info' : 'bad';
    headline = allow.length
      ? `${who} may ${allow.join(', ')} on ${view.asked}`
      : `${who} may do nothing on ${view.asked}`;
    if (view.methods && view.methods.length) notes.push(`methods: ${view.methods.join(', ')}`);
    if (view.class) notes.push(`class: ${view.class}`);
  } else {
    tone = 'warn';
    const n = view.rules.length;
    headline = `${n} rule${n === 1 ? ' touches' : 's touch'} ${view.asked} for ${who}`;
    notes.push('A pattern answers with rules only. The bus does not expand rules into paths, so ask ' +
      'about one path to see what is allowed there.');
    if (view.more) {
      notes.push('More rules match than one answer carries (at most 256). Narrow the pattern to see the rest.');
    }
  }
  const n = view.rules_not_understood;
  if (n && view.kind === 'path') {
    // For a path the bus computed allow itself, counting every rule, so an unread rule leaves the
    // table short but does not widen the answer: amber, not red.
    if (tone === 'info') tone = 'warn';
    notes.push(`${n} rule${n === 1 ? ' is' : 's are'} not shown in the table below: this console does not understand ` +
      "their shape. The allow list above is the bus's own and already counts them.");
  } else if (n) {
    // For a pattern the rules ARE the answer, so a missing deny would make it look wider than it is.
    tone = 'bad';
    notes.push(`${n} rule${n === 1 ? '' : 's'} in the answer had a shape this console does not ` +
      `understand and ${n === 1 ? 'is' : 'are'} not listed. A missing deny would make the answer ` +
      'look wider than it is, so read the rules on the Subject tab before trusting it.');
  }
  if (view.items_not_understood) {
    if (tone === 'info') tone = 'warn';
    const m = view.items_not_understood;
    notes.push(`${m} item${m === 1 ? '' : 's'} of allow or methods ${m === 1 ? 'was' : 'were'} not ` +
      'understood and left out, so the lists above may be shorter than what the bus allows.');
  }
  notes.push('This answer is not signed: it is what the bus says its rules mean today. The signed ' +
    'rules are the registry entries, on the Subject tab.');
  notes.push('Served, not checked: nothing on this page checks this answer, so no part of it is shown green.');
  notes.push('This identity is not checked as enrolled. A name nobody holds still matches the rules ' +
    'written for everyone (via *), so a * match is not proof that anyone holds the name.');
  const rules = view.rules.map((r) => ({
    tone: r.effect === 'deny' ? 'v-bad' : r.effect === 'allow' ? '' : 'v-unknown',
    cells: [r.id, r.effect, r.pattern, r.classes.length ? r.classes.join(', ') : 'any', r.via],
  }));
  const empty = view.kind === 'path'
    ? 'No rule applies. Nothing allows it, so it is refused.'
    : 'No rule touches this pattern.';
  return { headline, tone, notes, rules, empty };
}

/* permissions:end */

async function loadPermissions() {
  const asked = $('perm-path').value.trim();
  const identity = $('perm-identity').value.trim();
  const box = $('permissions-body');
  box.textContent = '';
  if (EXPORT) {
    banner('permissions-body', 'warn', 'this view needs the live console', [
      'A static export is a snapshot of one ledger window. options is asked of the bus when you ' +
        'press the button, so there is no answer to replay.',
    ]);
    return;
  }
  if (!asked) {
    box.appendChild(el('p', 'dim', 'Give one path, or a pattern with * or **.'));
    return;
  }
  const q = `path=${encodeURIComponent(asked)}` + (identity ? `&identity=${encodeURIComponent(identity)}` : '');
  try {
    const view = await api(`/api/permissions?${q}`);
    const t = permissionsText(view);
    banner('permissions-body', t.tone, t.headline, t.notes);
    if (!t.rules.length) {
      box.appendChild(el('p', 'dim', t.empty));
      return;
    }
    const tbl = el('table');
    const hr = el('tr');
    for (const h of ['rule', 'effect', 'pattern', 'classes', 'names the identity by']) {
      hr.appendChild(el('th', null, h));
    }
    tbl.appendChild(el('thead')).appendChild(hr);
    const tb = el('tbody');
    for (const r of t.rules) {
      const tr = el('tr');
      r.cells.forEach((c, i) => tr.appendChild(el('td', i === 1 ? r.tone : null, c)));
      tb.appendChild(tr);
    }
    tbl.appendChild(tb);
    box.appendChild(tbl);
    box.appendChild(el('p', 'dim', 'Denies first, then by rule id, as the bus sorts them.'));
  } catch (e) {
    banner('permissions-body', 'bad', 'the question was not answered', [
      e.code ? `${e.code}: ${e.message}` : e.message,
      e.code === 'asked_too_often'
        ? 'The console sends a limited number of these a minute, below the bus limit, because a ' +
          'question the bus refuses is written to the ledger. Wait for the next minute.'
        : null,
      'The console checks the path and the identity before it asks, and sends nothing it would ' +
        'refuse for its shape. A bus with its services switch off answers options as it would an ' +
        'op it does not know.',
    ]);
  }
}

/* ---- one envelope ------------------------------------------------------------------------- */

async function checkEnvelope() {
  const hex = $('envelope').value.replace(/\s+/g, '');
  const box = $('envelope-body');
  box.textContent = '';
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length === 0 || hex.length % 2) {
    box.appendChild(el('p', 'v-bad', 'That is not an even-length run of hex.'));
    return;
  }
  $('envelope-status').textContent = 'asking the bus…';
  try {
    const view = await api('/api/verify', { method: 'POST', body: hex });
    $('envelope-status').textContent = '';
    const bad = view.checks.filter((c) => !c.ok);
    // A-258, finding 41. These checks are run by the bus and served. The page runs none of
    // them, so a pass is plain text ("served, not checked"); a failure the bus reports is red.
    banner(
      'envelope-body',
      bad.length ? 'bad' : 'info',
      bad.length
        ? `the bus reports ${bad.length} of ${view.checks.length} checks failed`
        : `served, not checked: the bus reports all ${view.checks.length} checks passed`,
      [
        view.index === null || view.index === undefined
          ? 'The bus has never seen this envelope. That is not an error and not a verdict about the ' +
            'envelope itself: the checks above are the verdict.'
          : `Recorded at ledger index ${view.index}.`,
      ],
    );
    const ul = el('ul', 'checks');
    for (const c of view.checks) {
      const li = el('li');
      li.appendChild(el('span', `mark ${c.ok ? 'dim' : 'v-bad'}`, c.ok ? '·' : '✗'));
      const body = el('div');
      body.appendChild(el('div', null, c.name));
      if (c.detail) body.appendChild(el('div', 'dim', c.detail));
      li.appendChild(body);
      ul.appendChild(li);
    }
    $('envelope-body').appendChild(ul);
    const dl = el('dl', 'kv');
    dl.appendChild(el('dt', null, 'message id'));
    dl.appendChild(el('dd', 'hash mono-wrap', view.msg_id || '—'));
    $('envelope-body').appendChild(dl);
    if (view.proof) {
      const p = el('p', 'dim', `inclusion proof: leaf ${view.proof.index} of ${view.proof.size}, ` +
        `${view.proof.path.length} hashes on the path`);
      $('envelope-body').appendChild(p);
    } else if (view.index !== null && view.index !== undefined) {
      const [h, why] = proofAbsence({ note: view.note });
      $('envelope-body').appendChild(el('p', 'v-unknown', h));
      $('envelope-body').appendChild(el('p', 'dim', why));
    }
  } catch (e) {
    $('envelope-status').textContent = '';
    banner('envelope-body', 'bad', 'the check could not run', [e.message]);
  }
}

/* ---- about -------------------------------------------------------------------------------- */

function renderAbout() {
  const grid = el('div', 'grid');
  const card = (title, text) => {
    const c = el('div', 'card');
    c.appendChild(el('h3', null, title));
    c.appendChild(el('p', 'dim', text));
    grid.appendChild(c);
  };
  card(
    'It verifies, it does not trust',
    'The ledger read returns signed bytes. This page checks their signatures itself with the ' +
      "bus's own plasma-core-proto compiled to wasm, so a proxy that altered a ledger entry turns a " +
      'row red instead of changing what you see. Registry and envelope reads are served, not ' +
      'checked: the page shows what the bus answered, in plain text with no tick.',
  );
  card(
    'Metadata only, by construction',
    'The ledger records that a message moved — an id, a body hash, a length — never the body. A ' +
      'test in the repo asserts the field set of every view and fails if a body-shaped field is ' +
      'ever added.',
  );
  card(
    'Unwitnessed is not verified',
    'A checkpoint the bus signed alone says only that the bus stands behind that root. This page ' +
      'shows it amber and says UNWITNESSED. Green needs a cosignature from a pinned witness key.',
  );
  card(
    'Derived views are labelled',
    'Transactions and the roster are grouped from verified ledger entries, not read from an op. ' +
      'txn_state exists but is parties-only, and a refusal appends a deny entry — so polling it ' +
      'would make this reader write into the record it renders.',
  );
  card(
    'Three ops, no writes',
    'ledger_get (auditors only), registry_get, verify. The proxy serves nothing else and rejects ' +
      'any method but GET and the one POST that carries an envelope to check.',
  );
  card(
    'The browser holds no key',
    'The console identity lives in the local proxy, which signs each request. Nothing signable ' +
      'reaches this page, so a tab left open is not a credential.',
  );
  const box = $('about-body');
  box.textContent = '';
  box.appendChild(grid);
}

/* ---- overview ----------------------------------------------------------------------------- */

/* The console keeps a verified index of the whole ledger, so these numbers are not limited to the
   window loaded on the Ledger tab. Every answer carries its own receipt (`index`): how far the
   console folded, what it refused, whether the chain verified. The receipt is shown before the
   numbers, because a number without it cannot be trusted. */

const fmtN = (n) => Number(n || 0).toLocaleString('en-US');

async function loadOverview() {
  try {
    state.overview = await api(`/api/overview${state.ovSmoke ? '?smoke=1' : ''}`);
    state.overviewErr = null;
  } catch (e) {
    state.overviewErr = e;
  }
  renderOverview();
}

/* A-258, findings 39 and 41. A green mark on one of these screens stands on the console's fold of
   the signed ledger. When that fold is in doubt the mark has nothing to stand on: the screen is
   marked here, and style.css draws every green mark inside a marked screen grey, with the reason. */
const SCREEN_OF = {
  'overview-banner': 'tab-overview', 'security-banner': 'tab-security', 'calls-banner': 'tab-calls',
  'run-banner': 'tab-run', 'spaces-banner': 'tab-spaces', 'factory-banner': 'tab-factory',
  'reels-banner': 'tab-reels', 'ask-list-banner': 'tab-ask', 'ask-receipt': 'tab-ask',
};

function markDoubt(where, doubt) {
  const id = SCREEN_OF[where];
  if (!id) return;
  const screen = $(id);
  if (!screen) return;
  if (doubt) screen.dataset.doubt = doubt;
  else delete screen.dataset.doubt;
}

function overviewReceipt(o, where = 'overview-banner') {
  const ix = o.index;
  const changed = ix.ledger_changed !== null && ix.ledger_changed !== undefined;
  markDoubt(where, changed ? 'changed' : ix.chain_ok === false ? 'chain' : null);
  // A-258, finding 39. The ledger got shorter, or the entry the fold ended on is no longer the
  // entry at its index. This comes before every other state, an error included: whatever else
  // is true, the numbers on this screen are about a ledger that is no longer the one served.
  if (ix.ledger_changed !== null && ix.ledger_changed !== undefined) {
    banner(where, 'bad', `the ledger changed behind entry ${fmtN(ix.ledger_changed)}`, [
      'the ledger got shorter or was replaced: it is no longer the one these numbers were counted from',
      'every number below is from before the change, and nothing is added to them',
      'the console is reading the ledger again from its first entry; this line stays until that is done',
      el('div', 'dim', `from before the change: folded ${fmtN(ix.folded)} of ${fmtN(ix.size)} entries`),
    ]);
    return;
  }
  // Nothing read is nothing verified: no count and no green line (the first start of a ledger).
  if (!o.refresh_error && !ix.next && !ix.size) {
    banner(where, 'info', 'the ledger has no entry yet', [
      'nothing has been read, so nothing here is verified and nothing is counted',
    ]);
    return;
  }
  const lines = [
    `folded ${fmtN(ix.folded)} of ${fmtN(ix.size)} entries`,
    ix.refused ? `entries refused because they did not verify, and not counted: ${fmtN(ix.refused)}` : null,
    ix.unknown
      ? `verified entries of a kind this console does not know, chained but shown nowhere: ${fmtN(ix.unknown)}`
      : null,
    ix.unattributed
      ? `deliveries or acks whose send was not folded, counted nowhere rather than guessed: ${fmtN(ix.unattributed)}`
      : null,
    ix.owner_channel
      ? `entries on an asker's owner channel (typed asks), counted in no pair: ${fmtN(ix.owner_channel)}`
      : null,
  ];
  if (o.refresh_error) {
    const e = o.refresh_error;
    banner(where, 'bad', 'these numbers are not current', [
      `the console could not bring its index up to date: ${e.code}: ${e.detail}`,
      e.retryable ? 'it will try again on the next refresh' : 'it will not try again until it restarts',
      'the numbers below are true of what was folded before that, and only of that',
      ...lines,
    ]);
  } else if (!ix.chain_ok) {
    banner(where, 'bad', 'the chain did not verify', [
      'somewhere in what the console folded, an entry does not link to the one before it',
      'each counted entry passed its own signature check, but the ledger as a whole is not proven: treat every number below as unproven',
      ...lines,
    ]);
  } else if (ix.behind) {
    banner(where, 'warn', `catching up: ${fmtN(ix.behind)} entries still to fold`, [
      'the counts below are short by those entries; they fill in over the next refreshes', ...lines,
    ]);
  } else {
    banner(where, 'ok', 'up to date, chain verified', lines);
  }
}

function card(title) {
  const c = el('div', 'card');
  c.appendChild(el('h3', null, title));
  return c;
}

function kvList(pairs) {
  const dl = el('dl', 'kv');
  for (const [k, v, tip] of pairs) {
    if (v === null || v === undefined) continue;
    dl.appendChild(el('dt', null, k));
    const dd = el('dd');
    if (v instanceof Node) dd.appendChild(v);
    else dd.textContent = String(v);
    if (tip) dd.title = tip;
    dl.appendChild(dd);
  }
  return dl;
}

const windowTip = (w) => `${whenUtc(w.from)} to ${whenUtc(w.to)} (UTC)`;

// A list that may have been cut short says so, with the real total: a top-10 that silently drops
// the eleventh would read as "there is no eleventh".
function nameList(ranked, empty) {
  const box = el('div');
  if (!ranked.total) {
    box.appendChild(el('span', 'dim', empty));
    return box;
  }
  const ul = el('ul', 'ov-list');
  for (const n of ranked.rows) ul.appendChild(el('li', null, n));
  box.appendChild(ul);
  if (ranked.total > ranked.rows.length) {
    box.appendChild(el('div', 'ov-more', `and ${fmtN(ranked.total - ranked.rows.length)} more`));
  }
  return box;
}

function rankedTable(title, heads, ranked, row, empty) {
  const c = card(title);
  if (!ranked.total) {
    c.appendChild(el('div', 'dim', empty));
    return c;
  }
  const t = el('table');
  const hr = el('tr');
  for (const h of heads) hr.appendChild(el('th', null, h));
  t.appendChild(el('thead')).appendChild(hr);
  const tb = el('tbody');
  for (const r of ranked.rows) tb.appendChild(row(r));
  t.appendChild(tb);
  c.appendChild(t);
  c.appendChild(el('div', 'ov-more',
    ranked.total > ranked.rows.length
      ? `top ${ranked.rows.length} of ${fmtN(ranked.total)}`
      : `all ${fmtN(ranked.total)}`));
  return c;
}

const tr = (...cells) => {
  const r = el('tr');
  for (const c of cells) r.appendChild(c);
  return r;
};
const td = (text, cls) => el('td', cls, text);

function renderOverview() {
  const cards = $('overview-cards');
  const tables = $('overview-tables');
  if (state.overviewErr && !state.overview) {
    cards.textContent = '';
    tables.textContent = '';
    $('overview-asof').textContent = '';
    banner('overview-banner', 'bad', 'the overview could not be read', [
      state.overviewErr.message,
      EXPORT ? 'a static export is a snapshot of one ledger window; the overview needs the live console' : null,
    ]);
    return;
  }
  const o = state.overview;
  if (!o) return;
  overviewReceipt(o);
  if (state.overviewErr) {
    $('overview-banner').prepend(el('div', 'banner warn',
      `the last refresh failed (${state.overviewErr.message}); showing the answer before it`));
  }
  $('overview-asof').textContent = `as of ${when(o.now)}`;
  withUtc($('overview-asof'), o.now);

  cards.textContent = '';
  const v = o.volume;

  const vol = card('Messages sent');
  vol.appendChild(kvList([
    ['last hour', el('span', 'ov-big', fmtN(v.last_hour.count)), windowTip(v.last_hour)],
    ['last 24 hours', fmtN(v.last_day.count), windowTip(v.last_day)],
    ['whole ledger', fmtN(v.total)],
    ['no timestamp', v.undated ? fmtN(v.undated) : null],
    ['smoke test, not counted', v.smoke_left_out ? fmtN(v.smoke_left_out) : null],
  ]));
  if (v.hourly && v.hourly.length) {
    const bars = el('div', 'ov-bars');
    bars.setAttribute('aria-hidden', 'true');
    const max = Math.max(1, ...v.hourly.map((b) => b.sent));
    for (const b of v.hourly) {
      const s = el('span');
      s.style.height = `${(100 * b.sent) / max}%`;
      s.title = `${when(b.start)}: ${fmtN(b.sent)} sent`;
      bars.appendChild(s);
    }
    vol.appendChild(bars);
    vol.appendChild(el('div', 'ov-more', 'one bar per hour, oldest on the left'));
  }
  if (!o.include_smoke) {
    vol.appendChild(el('div', 'ov-more', "the smoke test's own traffic is left out of these counts and the tables"));
  }
  cards.appendChild(vol);

  const en = o.enrolment;
  const enc = card('Enrolled vs expected');
  enc.appendChild(kvList([
    ['enrolled', el('span', 'ov-big', fmtN(en.enrolled))],
    ['expected', en.expected_configured ? fmtN(en.expected) : 'no expected roster is configured'],
    ['suspended', en.suspended.length ? en.suspended.join(', ') : null],
  ]));
  // With no roster there is nothing to compare against: "none unexpected" would read as a check
  // that passed, when no check was made.
  if (en.expected_configured) {
    enc.appendChild(el('div', 'ov-more', 'expected but not enrolled'));
    enc.appendChild(nameList(en.missing, 'none'));
    enc.appendChild(el('div', 'ov-more', 'enrolled but not expected'));
    enc.appendChild(nameList(en.unexpected, 'none'));
  } else {
    enc.appendChild(el('div', 'ov-more', 'with no expected roster, nothing here can be missing or unexpected: no comparison was made'));
  }
  if (en.not_expected_by_rule.length) {
    enc.appendChild(el('div', 'ov-more',
      `never expected, by operator rule: ${en.not_expected_by_rule.join(', ')} (still shown above if it enrols)`));
  }
  cards.appendChild(enc);

  const d = o.denials;
  const dc = card('Denials');
  dc.appendChild(kvList([
    ['denied requests', el('span', 'ov-big', fmtN(d.total))],
    ['last 24 hours', fmtN(d.last_day.count), windowTip(d.last_day)],
    ['security events', fmtN(d.security_events)],
    wouldRefuseRow(d.would_refuse),
  ].filter(Boolean)));
  const go = el('button', 'linkish', 'grouped and trended on the Security tab');
  go.addEventListener('click', () => selectTab('security'));
  dc.appendChild(el('div', 'ov-more')).appendChild(go);
  cards.appendChild(dc);

  const la = card('Ledger head');
  la.appendChild(kvList([
    ['newest entry, any kind', o.newest === null || o.newest === undefined ? 'no dated entry yet' : withUtc(el('span', null, when(o.newest)), o.newest)],
  ]));
  la.appendChild(el('div', 'ov-more', 'a denial counts here: this is the ledger, not any agent'));
  cards.appendChild(la);

  tables.textContent = '';
  // An empty table under a filter says so: "nothing sent" would be false when the smoke test sent.
  const hidden = o.include_smoke ? '' : " (the smoke test's own traffic is left out)";
  tables.appendChild(rankedTable('Top senders', ['sender', 'sent', 'still waiting'], o.top_senders,
    (r) => tr(td(r.name), td(fmtN(r.sent), 'num'), td(fmtN(r.waiting), 'num')), 'nothing sent' + hidden));
  tables.appendChild(rankedTable('Top pairs', ['from', 'to', 'sent', 'still waiting'], o.top_pairs,
    (r) => tr(td(r.from), td(r.to), td(fmtN(r.sent), 'num'), td(fmtN(r.waiting), 'num')), 'nothing sent' + hidden));
  // Counted per message, never per event: a redelivery does not make a message collected twice.
  // Each count carries the send time of its oldest message.
  const backlog = (n, oldest) => {
    const c = el('td', 'num', fmtN(n));
    if (n && oldest !== null && oldest !== undefined) {
      c.appendChild(el('div', 'dim', 'oldest sent ')).appendChild(withUtc(el('span', null, when(oldest)), oldest));
    }
    return c;
  };
  // When the recipient last collected anything. Kept apart from its last activity: an agent that
  // keeps sending while its own mail waits looks alive by that alone.
  const pickup = (r) => {
    if (r.last_pickup === null) return td('never, in this window', r.waiting ? 'v-bad' : 'dim');
    if (r.last_pickup === undefined) return td('not known', 'dim');
    return whenCell(r.last_pickup);
  };
  // Stuck comes first: mail that is not moving and will not move by itself. The bus works out
  // who is stuck, over every recipient, and sends its thresholds: the page states none of its own.
  const after = (s) => (s % 3600 === 0 ? `${s / 3600} h` : `${Math.round(s / 60)} min`);
  const why = {
    not_collected: `not collected ${after(o.stuck_after.not_collected)} after it was sent`,
    not_acked: `collected, not acked ${after(o.stuck_after.not_acked)} after it was sent`,
    dead: 'dead: it will not be delivered again unless resent',
  };
  // An undated message is stuck by its recipient's last pickup, and its age is said to be unknown.
  const stuckAge = (r) => {
    const c = backlog(r.count, r.oldest);
    if (r.oldest === null) c.appendChild(el('div', 'dim', 'sent: not dated in the ledger'));
    return c;
  };
  tables.appendChild(rankedTable('Stuck',
    ['recipient', 'why', 'messages', 'last pickup'], o.stuck,
    (r) => tr(td(r.name), td(why[r.reason] || `not known (${r.reason})`, 'v-bad'),
      stuckAge(r), pickup({ ...r, waiting: r.count })), 'nothing is stuck' + hidden));
  tables.appendChild(rankedTable('Waiting, by recipient',
    ['recipient', 'never collected', 'collected, not acked', 'dead', 'last pickup'], o.waiting,
    (r) => tr(td(r.name), backlog(r.waiting, r.oldest_waiting), backlog(r.unacked, r.oldest_unacked),
      backlog(r.dead, r.oldest_dead), pickup(r)), 'nothing is waiting' + hidden));
  tables.appendChild(rankedTable('Last seen', ['identity', 'last activity'], o.last_activity,
    (r) => tr(td(r.name), whenCell(r.last)), 'no activity' + hidden));
}

/* ---- security ----------------------------------------------------------------------------- */

/* Every refusal, grouped. The one rule this screen exists to keep: a name an unauthenticated
   caller gave is a claim. It is printed as text beside the word "unverified", and never matched
   against the roster, the registry or anything else that would make it look like that agent. */

async function loadSecurity() {
  try {
    state.security = await api('/api/security');
    state.securityErr = null;
  } catch (e) {
    state.securityErr = e;
  }
  renderSecurity();
}

function actorCell(g) {
  const c = td(g.actor);
  if (g.claimed !== null && g.claimed !== undefined) {
    // textContent, never markup: the claimed string is whatever the caller chose to send.
    c.appendChild(el('div', 'dim', `claimed: ${g.claimed} (unverified)`));
  }
  const kid = keyIdText(g);
  if (kid) {
    const line = el('div', 'dim', kid.text);
    line.title = kid.tip;
    c.appendChild(line);
  }
  const dropped = droppedText(g);
  if (dropped) {
    const line = el('div', 'dim', dropped.text);
    line.title = dropped.tip;
    c.appendChild(line);
  }
  return c;
}

function renderSecurity() {
  const cards = $('security-cards');
  const tables = $('security-tables');
  if (state.securityErr && !state.security) {
    cards.textContent = '';
    tables.textContent = '';
    $('security-asof').textContent = '';
    banner('security-banner', 'bad', 'the security view could not be read', [
      state.securityErr.message,
      EXPORT ? 'a static export is a snapshot of one ledger window; this view needs the live console' : null,
    ]);
    return;
  }
  const s = state.security;
  if (!s) return;
  overviewReceipt(s, 'security-banner');
  if (state.securityErr) {
    $('security-banner').prepend(el('div', 'banner warn',
      `the last refresh failed (${state.securityErr.message}); showing the answer before it`));
  }
  $('security-asof').textContent = `as of ${when(s.now)}`;
  withUtc($('security-asof'), s.now);

  cards.textContent = '';
  const d = s.denials;
  const dc = card('Denied requests');
  dc.appendChild(kvList([
    ['in all', el('span', 'ov-big', fmtN(d.total))],
    ['last 24 hours', fmtN(d.last_day.count), windowTip(d.last_day)],
    ['folded into summaries', fmtN(d.coalesced), 'the sum of the summary entries\' counts'],
    ['one entry each', fmtN(d.single)],
    wouldRefuseRow(d.would_refuse),
  ].filter(Boolean)));
  if (s.hourly && s.hourly.length) {
    const bars = el('div', 'ov-bars');
    bars.setAttribute('aria-hidden', 'true');
    const max = Math.max(1, ...s.hourly.map((b) => b.count));
    for (const b of s.hourly) {
      const x = el('span');
      x.style.height = `${(100 * b.count) / max}%`;
      x.title = `${when(b.start)}: ${fmtN(b.count)} denied`;
      bars.appendChild(x);
    }
    dc.appendChild(bars);
    dc.appendChild(el('div', 'ov-more', 'one bar per hour, oldest on the left'));
  }
  cards.appendChild(dc);

  const sc = card('Security events');
  sc.appendChild(kvList([['in all', el('span', 'ov-big', fmtN(s.security_events))]]));
  sc.appendChild(el('div', 'ov-more', 'recorded by the bus apart from refusals; grouped in the table below'));
  cards.appendChild(sc);

  tables.textContent = '';
  // The proxy says so outright. Looking for the overflow row would miss it: the list is the top
  // 100 by total, and a small overflow group ranks below that.
  const capped = groupsCapped(s);
  const t = rankedTable('Refusals, grouped', ['kind', 'actor', 'reason', 'in all', 'folded', 'one each', 'last 24 h', 'last seen'],
    s.groups,
    (g) => tr(td(g.kind === 'security' ? 'security event' : 'denied'), actorCell(g), td(g.reason || '(none given)'),
      td(fmtN(g.total), 'num'), td(fmtN(g.coalesced), 'num'), td(fmtN(g.single), 'num'), td(fmtN(g.last_day), 'num'),
      g.last === null || g.last === undefined ? td('no timestamp', 'dim') : whenCell(g.last)),
    'the ledger records no refusal and no security event');
  if (capped) {
    t.appendChild(el('div', 'ov-more',
      `more than ${fmtN(s.max_groups)} distinct unauthenticated groups: the rest are counted together under "(too many groups)". `
      + 'The totals above still include every one.'));
  }
  tables.appendChild(t);
}

/* ---- service calls and the parallel run ---------------------------------------------------- */

/* calls:begin -- the wording of the Calls and Parallel-run screens. Pure: no DOM, no state, so
   console/web/test/calls.mjs runs exactly this text. Each function returns a css class and the
   words, because the words are the claim the screen makes and are what the tests pin. */

const WRITING_CLASSES = ['write', 'destroy', 'admin'];

/* What an outcome means. `verdict` is the console's own reading of the code (calls.rs `Verdict`),
   so the bus's refusal codes are listed in one place only. A timeout on a write is the one case
   where nobody knows what happened, and it must never read as a plain failure. A code is called
   refused by the bus only when the verdict says so: an unknown code, or a row from a proxy too old
   to carry a verdict, is "not understood", never "the service never saw it". */
function outcomeText(outcome, klass, verdict) {
  if (outcome === 'ok') return ['v-ok', 'answered'];
  if (outcome === 'svc_timeout') {
    return WRITING_CLASSES.includes(klass)
      ? ['v-bad', 'no answer in time: nobody knows whether it happened']
      : ['v-warn', 'no answer in time'];
  }
  if (outcome === 'svc_refused') return ['v-warn', 'the service refused'];
  if (outcome === 'svc_error') return ['v-bad', 'the service failed'];
  if (outcome === 'store_warming') return ['v-bad', "failed: the bus's store was still starting"];
  if (outcome === 'store_unavailable') return ['v-bad', "failed: the bus's store could not be reached"];
  if (verdict === 'refused') return ['v-warn', `refused by the bus: ${outcome}`];
  if (verdict === 'failed') return ['v-bad', `failed: ${outcome}`];
  return ['v-warn', `outcome not understood: ${outcome}`];
}

/* What else the bus's labels say about a group of calls (contract 8.1), or null when nothing. */
function callDetailText(g) {
  const said = [];
  if (g.options) said.push('a refused options request: the path may be a pattern');
  if (g.squire) said.push(`through the squire ${g.squire}`);
  if (g.status) said.push(`last HTTP ${g.status}`);
  if (g.record_key) said.push(`last record ${g.record_key}`);
  if (g.key_not_valid > 0) {
    const n = g.key_not_valid;
    said.push(`${n} ${n === 1 ? 'write' : 'writes'} named a record key that is not valid`);
  }
  return said.length ? said.join('; ') : null;
}

/* How the key that signed is held. The bus reads this from its registry; the caller cannot claim it. */
function heldText(held) {
  if (held === 'sig') return 'agent key';
  if (held === 'sig-att') return 'attested key';
  if (held === 'sig-static') return 'static key (a job or a machine)';
  return held ? `unknown kind of key (${held})` : 'not recorded';
}

/* Where a caller stands in the move. `not_seen` is not a failure and not a success: it is absence. */
function movedText(row) {
  if (row.moved === 'clean') return ['v-ok', 'clean on the new door'];
  if (row.moved === 'failing') {
    const n = row.new_door || {};
    if (n.stuck > 0) return ['v-bad', `${n.stuck} write(s) stuck`];
    if (n.last_ok === null || n.last_ok === undefined) return ['v-bad', 'never succeeded on the new door'];
    return ['v-bad', 'trouble since its last success'];
  }
  if (row.moved === 'stale') return ['v-warn', 'no success inside the run window'];
  if (row.moved === 'not_seen') return ['dim', 'not seen on the new door'];
  return ['v-warn', `unknown state (${row.moved})`];
}

/* The old door's count for one caller. No count is not a count of zero, and says so. */
function oldDoorText(row, unit) {
  const o = row.old_door;
  if (o === null || o === undefined) return ['dim', 'no count'];
  const counted = unit === 'connections' ? 'connection(s)' : 'call(s)';
  const by = o.unit ? ` by ${o.unit}` : '';
  return o.calls > 0 ? ['v-warn', `${o.calls} ${counted}${by}`] : ['v-ok', 'quiet'];
}

/* What the old-door numbers count. Connections are counted at the network, not by the service. */
function oldDoorUnitText(unit) {
  if (unit === 'connections') return 'connections seen at the network, not calls: one connection may carry many calls';
  if (unit === 'calls' || unit === null || unit === undefined) return 'calls';
  return `a unit this page does not know (${unit})`;
}

/* The key id on a refusal group. On a forged sender the signature held, so the key is known. On
   anything else the caller chose it: anyone can send another agent's key id with a bad signature. */
function keyIdText(g) {
  if (g.kid === null || g.kid === undefined) return null;
  if (g.kind === 'security' && g.reason === 'forged_sender') {
    return { text: `signed by key ${g.kid}`, tip: 'the signature verified under this key; only the name was false' };
  }
  return {
    text: `key id claimed: ${g.kid} (unverified)`,
    tip: 'chosen by the caller: anyone can send another agent\'s key id with a bad signature. '
      + 'A group with no key id proves nothing either: only the 8 most frequent a minute are recorded.',
  };
}

/* Why a refusal group has no claimed name and no key id, when the bus dropped them. Without this
   line the group reads as "these callers named nobody", and the bus has said the opposite. */
function droppedText(g) {
  if (g.dropped === null || g.dropped === undefined) return null;
  if (g.dropped === 'full') {
    return {
      text: 'names not kept: the minute was full',
      tip: 'the bus keeps 256 counters a minute; refusals after that are counted without the name or key id '
        + 'they claimed. 256 requests from one sender fill a minute, so this can hide an honest caller.',
    };
  }
  if (g.dropped === 'uncounted') {
    return {
      text: 'names not kept: the store could not count the minute',
      tip: 'the bus could not tell whether the minute was full, so it kept no claim. '
        + 'This points at the store, not at a flood of requests.',
    };
  }
  return {
    text: `names not kept: a reason this page does not know (${g.dropped})`,
    tip: 'the proxy gave a reason newer than this page',
  };
}

// The line for a Calls view that has nothing to count. Without it an empty view is a row of
// zeros, which reads the same as "everything is quiet" and as "this console reads another bus".
// Null as soon as the ledger held one call entry of any sort, a broken one included.
function noCallsText(c) {
  const t = c.totals;
  const counted = t.ok + t.refused + t.failed + t.timed_out + t.not_understood + t.in_flight + t.stuck;
  const odd = c.malformed + c.done_without_intent + c.done_by_another + c.open_dropped;
  // `!== 0`, not `> 0`: a proxy that lacks one of these fields makes the sum NaN, and a view this
  // page cannot add up must not be called empty.
  if (counted + odd !== 0) return null;
  return 'No call entries yet: the ledger this console has read records no service call. '
    + 'If a call was just made, check on the Overview that this console reads the bus the call went to, and how far behind it is.';
}

// The line for the console's own `options` questions that the bus refused as `bad_path`. The
// console checks a path's shape before it asks, so the bus should never refuse one for that.
// Null when there are none.
function ownBadPathText(c) {
  const b = c.own_options_bad_path;
  if (!b) return null;
  const times = b.calls === 1 ? 'once' : `${b.calls} times`;
  return `The bus refused this console's own permissions question as a bad path ${times}, the newest at ledger entry #${b.newest_index}. `
    + 'The console checks a path with the same grammar before it asks, so either the console and the bus were built '
    + 'with different versions of it, or something other than this console is signing as it. '
    + 'In the first case, a path the Permissions page accepts may be one the bus does not.';
}

// The line for the console's own `options` questions that the bus refused as `bad_header`. The
// console builds that header itself, so this is never a fault in what was typed. Null when there
// are none.
function ownBadHeaderText(c) {
  const b = c.own_options_bad_header;
  if (!b) return null;
  const times = b.calls === 1 ? 'once' : `${b.calls} times`;
  return `The bus refused this console's own permissions question as a bad header ${times}, the newest at ledger entry #${b.newest_index}. `
    + 'The console builds that header itself, so this is not a fault in what was typed: either the console and the bus '
    + 'were built with different versions of the protocol, the console has a bug, or something other than this console '
    + 'is signing as it. If this console was not built against the bus\'s protocol, rebuild or redeploy it.';
}

// Whether the Security view's list of groups hit its cap, as the proxy says it.
// `capped` was this field's name until 6817eef, before the bus had a mark of the same name. A
// static export made before then still carries it, so both are read. Drop the old name when no
// export made before 6817eef is kept any more.
function groupsCapped(security) {
  return security.groups_capped === true || security.capped === true;
}
/* calls:end */

/* versiondiff:begin -- the difference between two versions of a memory (spaces spec §9.5).
   Pure: no DOM, no state; test/versiondiff.mjs loads the code between these two markers. Not
   wired to a screen yet. Each side has already been through the §9.2 check in verify.wasm:
   `check` is 'matches' (its `text` may be shown), 'no_body' (a tombstone), or the reason its
   content may not be shown.

   Bodies are compared by their checked text, never by `body_hash`: the hash is salted with
   fresh bytes per version (§1), so a body brought back has a new hash. No unsalted digest of a
   body is made, kept or shown.

   A final newline is not a line: "a\n" and "a" are both the one line "a", and the view says
   separately which side ends in a newline.

   Not done yet (the view is not complete without them): field by field for a structured body
   (the spec compares those fields first); the restore mark in the view's header (§7.8); a
   version lost in a restore, which must say "body lost in the restore at index M" rather than
   the general not_offered. Also cheap later: trim the common first and last lines before the
   table, so two long, nearly equal texts can still be compared. */

// Above this many line pairs the page does not compare line by line, and says so.
const DIFF_MAX_CELLS = 4000000;

// The lines of a text; a final newline ends the last line and does not start an empty one.
function linesOf(text) {
  const lines = text.split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  return lines;
}

// Lines in order, each marked 'same', 'removed' (only in a) or 'added' (only in b), from the
// longest common run of lines; where both are possible, the removed line comes first. null when
// the two texts are too long to compare.
function lineDiff(a, b) {
  const x = linesOf(a);
  const y = linesOf(b);
  if (x.length * y.length > DIFF_MAX_CELLS) return null;
  // common[i][j]: the length of the longest common run of x[i..] and y[j..].
  const common = Array.from({ length: x.length + 1 }, () => new Uint32Array(y.length + 1));
  for (let i = x.length - 1; i >= 0; i--) {
    for (let j = y.length - 1; j >= 0; j--) {
      common[i][j] = x[i] === y[j] ? common[i + 1][j + 1] + 1 : Math.max(common[i + 1][j], common[i][j + 1]);
    }
  }
  const lines = [];
  let i = 0;
  let j = 0;
  while (i < x.length || j < y.length) {
    if (i < x.length && j < y.length && x[i] === y[j]) {
      lines.push(['same', x[i]]);
      i++;
      j++;
    } else if (i < x.length && (j === y.length || common[i + 1][j] >= common[i][j + 1])) {
      lines.push(['removed', x[i]]);
      i++;
    } else {
      lines.push(['added', y[j]]);
      j++;
    }
  }
  return lines;
}

// What the difference view shows for `older` and `newer`, two versions of one memory. Each side
// is { version, author, ts, check, text }. `text` must be an exact decode of the checked body
// (TextDecoder('utf-8', { fatal: true })); a body that is not UTF-8 never reaches here, because
// a lossy decode can make two different bodies equal text. The view always states what it
// compared. A difference in lines also says, per side, whether the text ends in a newline
// (null for a tombstone), so a change to that alone still shows.
function versionDifference(older, newer) {
  const compared = [older, newer].map((v) => ({ version: v.version, author: v.author, ts: v.ts }));
  for (const [side, v] of [['older', older], ['newer', newer]]) {
    if (v.check !== 'matches' && v.check !== 'no_body') {
      return { compared, kind: 'not_offered', side, why: v.check };
    }
  }
  const deleted = (v) => v.check === 'no_body';
  if (deleted(older) && deleted(newer)) return { compared, kind: 'no_change' };
  if (!deleted(older) && !deleted(newer) && older.text === newer.text) return { compared, kind: 'no_change' };
  const finalNewline = {
    older: deleted(older) ? null : older.text.endsWith('\n'),
    newer: deleted(newer) ? null : newer.text.endsWith('\n'),
  };
  // A tombstone against a version shows the whole version as removed, or as added when the
  // tombstone is the older side: the spec's rule does not depend on the direction.
  if (deleted(newer)) return { compared, kind: 'lines', lines: linesOf(older.text).map((l) => ['removed', l]), finalNewline };
  if (deleted(older)) return { compared, kind: 'lines', lines: linesOf(newer.text).map((l) => ['added', l]), finalNewline };
  const lines = lineDiff(older.text, newer.text);
  if (lines === null) return { compared, kind: 'too_long' };
  return { compared, kind: 'lines', lines, finalNewline };
}

// For each version in `history` (oldest first, each { version, check, text }), the first older
// version with the same checked text: an agent brought that body back. It is an ordinary write
// and carries no mark; the page only names the older version. Only versions whose check is
// 'matches' take part: a tombstone has no body, and an unchecked body is not known.
function sameBodyAs(history) {
  const first = new Map();
  const equals = new Map();
  for (const v of history) {
    if (v.check !== 'matches') continue;
    if (first.has(v.text)) equals.set(v.version, first.get(v.text));
    else first.set(v.text, v.version);
  }
  return equals;
}
/* versiondiff:end */

async function loadInto(key, path, render) {
  try {
    state[key] = await api(path);
    state[`${key}Err`] = null;
  } catch (e) {
    state[`${key}Err`] = e;
  }
  render();
}

const loadCalls = () => loadInto('calls', '/api/calls', renderCalls);
const loadRun = () => loadInto('run', '/api/parallel-run', renderRun);

/* The shared top of both screens: the failure banner, the receipt and the "as of" line. Returns
   the answer to draw, or null when there is nothing to draw. */
function screenTop(key, name, what) {
  const answer = state[key];
  const err = state[`${key}Err`];
  if (err && !answer) {
    $(`${name}-asof`).textContent = '';
    banner(`${name}-banner`, 'bad', `${what} could not be read`, [
      err.message,
      EXPORT ? 'a static export is a snapshot of one ledger window; this view needs the live console' : null,
    ]);
    return null;
  }
  if (!answer) return null;
  overviewReceipt(answer, `${name}-banner`);
  if (err) {
    $(`${name}-banner`).prepend(el('div', 'banner warn',
      `the last refresh failed (${err.message}); showing the answer before it`));
  }
  $(`${name}-asof`).textContent = `as of ${when(answer.now)}`;
  withUtc($(`${name}-asof`), answer.now);
  return answer;
}

function worded([cls, text]) {
  return td(text, cls);
}

function optionalWhen(ts) {
  return ts === null || ts === undefined ? td('never', 'dim') : whenCell(ts);
}

function callGroupRow(g) {
  const detail = callDetailText(g);
  return tr(td(g.caller), td(g.path), td(g.class || 'not known', g.class ? '' : 'dim'),
    worded(outcomeText(g.outcome, g.class, g.verdict)), td(g.rule || 'none', g.rule ? '' : 'dim'),
    td(detail || 'none', detail ? '' : 'dim'), td(fmtN(g.calls), 'num'), optionalWhen(g.last));
}

function renderCalls() {
  const cards = $('calls-cards');
  const tables = $('calls-tables');
  cards.textContent = '';
  tables.textContent = '';
  const c = screenTop('calls', 'calls', 'the calls view');
  if (!c) return;

  const none = noCallsText(c);
  if (none) tables.appendChild(el('div', 'banner info', none));

  const t = c.totals;
  const answered = card('Calls');
  answered.appendChild(kvList([
    ['answered', el('span', 'ov-big', fmtN(t.ok))],
    ['refused by the bus', fmtN(t.refused), 'the service never saw these'],
    ['refused by the service, or failed', fmtN(t.failed), 'the service said no, or the service or the bus\'s store gave an error'],
    ['no answer in time', fmtN(t.timed_out), 'for a write, nobody knows whether it happened'],
    ['outcome not understood', fmtN(t.not_understood), 'a code this console does not know: a newer bus, or a broken entry. Not counted above'],
  ]));
  cards.appendChild(answered);

  const writes = card('Writes');
  writes.appendChild(kvList([
    ['stuck', el('span', t.stuck ? 'ov-big v-bad' : 'ov-big', fmtN(t.stuck)),
      `announced more than ${c.stuck_after} s ago and never finished`],
    ['in flight', fmtN(t.in_flight)],
    ['finished with no announcement', fmtN(c.done_without_intent), 'should be 0: the bus announces a write before it calls the service'],
    ['finished under another caller\'s name', fmtN(c.done_by_another), 'should be 0: the bus writes both entries of a write'],
    ['record key not valid', fmtN(c.key_not_valid),
      "should be 0: the service's adaptor named a key outside the bus's grammar (or a key spelled \"bad\", which the bus cannot yet tell apart)"],
  ]));
  cards.appendChild(writes);

  const said = [];
  if (c.groups_capped) said.push('Too many distinct paths to list each: the rest are counted per caller under "(more paths)". The totals include every call.');
  if (c.open_dropped) said.push(`${fmtN(c.open_dropped)} announced write(s) could not be tracked, so "stuck" may be short.`);
  if (c.malformed) said.push(`${fmtN(c.malformed)} call entr${c.malformed === 1 ? 'y' : 'ies'} lacked a field. One that lacked only its count is counted as one call; the others are not counted.`);
  for (const line of said) tables.appendChild(el('div', 'banner warn', line));
  for (const disagree of [ownBadPathText(c), ownBadHeaderText(c)]) {
    if (disagree) tables.appendChild(el('div', 'banner bad', disagree));
  }

  tables.appendChild(rankedTable('Stuck writes', ['ledger entry', 'caller', 'path', 'class', 'announced', 'age (s)'],
    c.stuck,
    (s) => tr(td(`#${s.index}`), td(s.caller), td(s.path), td(s.class || 'not known'), whenCell(s.since), td(fmtN(s.age), 'num')),
    'no write is stuck'));
  tables.appendChild(rankedTable('Not answered: refusals, failures and timeouts',
    ['caller', 'path', 'class', 'what happened', 'rule', 'details', 'calls', 'last seen'], c.not_ok, callGroupRow,
    'every call the ledger records was answered'));
  tables.appendChild(rankedTable('Answered', ['caller', 'path', 'class', 'what happened', 'rule', 'details', 'calls', 'last seen'],
    c.answered, callGroupRow, 'the ledger records no answered call'));
  tables.appendChild(rankedTable('Callers', ['caller', 'key', 'answered', 'refused', 'failed', 'timed out', 'stuck', 'last success'],
    c.callers,
    (r) => tr(td(r.caller), td(heldText(r.held)), td(fmtN(r.ok), 'num'), td(fmtN(r.refused), 'num'), td(fmtN(r.failed), 'num'),
      td(fmtN(r.timed_out), 'num'), td(fmtN(r.stuck), 'num'), optionalWhen(r.last_ok)),
    'nobody has called a service through this bus'));
}

function renderRun() {
  const cards = $('run-cards');
  const tables = $('run-tables');
  cards.textContent = '';
  tables.textContent = '';
  const r = screenTop('run', 'run', 'the parallel run');
  if (!r) return;

  const verdict = card('May the old door close?');
  verdict.appendChild(el('div', r.ready_to_close ? 'ov-big v-ok' : 'ov-big v-bad', r.ready_to_close ? 'nothing here says no' : 'not yet'));
  for (const b of r.blockers) verdict.appendChild(el('div', 'ov-more', b));
  verdict.appendChild(el('div', 'ov-more',
    'This screen never closes anything. It lists facts; closing the old door is the operator\'s decision.'));
  cards.appendChild(verdict);

  const inputs = card('What this is built from');
  inputs.appendChild(kvList([
    ['expected callers', r.callers_source],
    ['old-door count', r.old_door_as_of === null || r.old_door_as_of === undefined
      ? 'none given'
      : `taken ${when(r.old_door_as_of)}, covering ${fmtN(r.old_door_window_s)} s`],
    ['the old-door count is of', oldDoorUnitText(r.old_door_unit)],
    ['run window', `${fmtN(r.window_s)} s`,
      'the longest any expected caller goes between two runs: a caller is clean only with a success inside it, and the old-door count must cover all of it'],
  ]));
  inputs.appendChild(el('div', 'ov-more',
    'The old door knows a token or an address, not a bus identity. A name in its count that matches no caller here is expected: it is shown as "old door only" and only its count is judged.'));
  for (const limit of r.old_door_limits || []) {
    inputs.appendChild(el('div', 'ov-more', `limit of the old-door count, as its author states it: ${limit}`));
  }
  if (r.old_door_error) inputs.appendChild(el('div', 'banner bad', `the old-door count could not be read: ${r.old_door_error}`));
  cards.appendChild(inputs);

  const rows = { rows: r.rows, total: r.rows.length };
  tables.appendChild(rankedTable('Callers, old door against new',
    ['caller', 'expected', 'new door', 'answered', 'not answered', 'writes finished', 'last success', 'old door'], rows,
    (row) => {
      const n = row.new_door;
      const notOk = n ? n.refused + n.failed + n.timed_out + n.not_understood : 0;
      // A name only the old door knows is a token or an address. It was never going to be on
      // the list, so it is not flagged for that: its count decides.
      const listed = row.expected ? ['yes', ''] : n ? ['not on the list', 'v-warn'] : ['old door only', ''];
      return tr(td(row.caller), td(listed[0], listed[1]),
        worded(movedText(row)), td(n ? fmtN(n.ok) : '', 'num'), td(n ? fmtN(notOk) : '', 'num'),
        td(n ? fmtN(n.wrote_ok) : '', 'num'), optionalWhen(n ? n.last_ok : null), worded(oldDoorText(row, r.old_door_unit)));
    },
    'no caller is expected, none has called, and the old door named none'));
}

/* ---- factory ------------------------------------------------------------------------------ */

/* factory:begin -- the Factory screen's wording. It touches no DOM; tested in test/factory.mjs. */

// A time in seconds, exact under two minutes so a threshold of 60 s is never hidden by rounding.
function durText(s) {
  if (s === null || s === undefined) return 'none';
  if (s < 120) return `${s} s`;
  if (s < 7200) return `${Math.floor(s / 60)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}

// The UTC day a Factory row is about. Today is still going, and says so. (It had the name of
// the Leakage screen's day text below. Of two functions with one name the later one is the one
// called, so the Factory tables were handed the wrong one and never drew: A-258, finding 40.
// test/a258-page.mjs refuses a top-level name declared twice.)
function factoryDay(t) {
  const d = new Date(t.day * 1000).toISOString().slice(0, 10);
  return t.partial ? `${d} (today, partial)` : d;
}

const hasAny = (kinds, breaches) => kinds.some((k) => breaches.includes(k));

// K1 for one agent-day, as [class, words]. Mail never collected is said beside the times: the
// times count only what was collected, so a recipient that collects nothing would look fast.
function pickupText(r) {
  const l = r.pickup;
  const u = r.uncollected;
  const waiting = u.n ? `; never collected: ${u.n}, oldest ${durText(u.oldest_age)}` : '';
  if (!l.n) return [u.n ? 'v-unknown' : 'dim', u.n ? `no pickup${waiting}` : 'no mail'];
  const cls = hasAny(['pickup_p50', 'pickup_p90'], r.breaches) ? 'v-bad' : '';
  return [cls, `p50 ${durText(l.p50)} · p90 ${durText(l.p90)} · ${l.n} picked up${waiting}`];
}

function ackText(r) {
  const l = r.ack;
  return l.n ? ['', `p50 ${durText(l.p50)} · p90 ${durText(l.p90)} · ${l.n} acked`] : ['dim', 'no ack'];
}

// The K4 share: of the day's sends, those this agent was either end of.
function shareText(r, total) {
  if (!r.mail) return ['dim', 'no mail counted'];
  // One decimal, so 25.4 % (red) never reads as 25 % beside a threshold of 25 %.
  const pct = ((r.mail * 100) / total.sends).toFixed(1);
  return [r.breaches.includes('share') ? 'v-bad' : '', `${pct} % (${r.mail} of ${total.sends})`];
}

function faultText(r) {
  if (!r.lease_expired && !r.dead) return ['dim', 'none'];
  const cls = hasAny(['lease_expired', 'dead'], r.breaches) ? 'v-bad' : '';
  return [cls, `${r.lease_expired} lease expired · ${r.dead} dead`];
}

function depthText(d) {
  if (!d.samples) return ['v-unknown', 'NOT RUN: no slot sampled'];
  const cls = d.breaches.includes('depth_p90') ? 'v-bad' : '';
  return [cls, `p90 ${d.p90} · max ${d.max} over ${d.samples} slots`];
}

function oldestText(d) {
  if (!d.samples) return ['v-unknown', 'NOT RUN'];
  if (d.oldest === null) return ['dim', 'nothing waited'];
  return [d.breaches.includes('oldest') ? 'v-bad' : '', durText(d.oldest)];
}

// Every count of what could not be measured, so no statistic reads as more than it is.
function excludedLines(x) {
  const lines = [
    [x.pickup_no_send, 'pickup(s) of mail sent before the folded range: their wait is not known'],
    [x.fault_no_send, 'lease expiry or dead letter(s) of mail sent before the folded range: their recipient is not known'],
    [x.no_time, 'pickup(s), ack(s) or message(s) with a time missing'],
    [x.negative, 'pickup(s) or ack(s) that end before they start: clock skew between writers'],
    [x.smoke, "send(s) between two smoke-test identities: left out of everything"],
    [x.smoke_share, 'send(s) between a smoke-test identity and an agent: left out of the share only'],
  ];
  return lines.filter(([n]) => n).map(([n, words]) => `${n} ${words}`);
}

function notRunText(doubts) {
  return doubts.length ? `NOT RUN: the ledger these numbers come from is in doubt (${doubts.join('; ')})` : null;
}

function slotsNotRunText(v) {
  return v.slots_not_run
    ? `${v.slots_not_run} of the last ${v.slots} depth slots come after the last ledger entry: NOT RUN, not carried`
    : null;
}

function thresholdText(t) {
  return `QA's thresholds: K1 pickup p50 ≤ ${durText(t.pickup_p50_s)}, p90 ≤ ${durText(t.pickup_p90_s)}; ` +
    `K4 share ≤ ${t.share_percent} %, depth p90 ≤ ${t.depth_p90}, oldest ≤ ${durText(t.oldest_s)}; ` +
    `K8 per agent-day lease expired ≤ ${t.lease_expired}, dead ≤ ${t.dead}. Above one is red.`;
}

/* ---- the weekly report (A-128 d3.1): wording only ---- */

// Minutes to 2 places, half up, from whole seconds: integer arithmetic, so 0.005 never rounds
// the wrong way in floating point. Display only; every threshold is on the exact seconds.
function minText(s) {
  if (s === null || s === undefined) return 'none';
  const hundredths = Math.floor((s * 100 + 30) / 60);
  return `${Math.floor(hundredths / 100)}.${String(hundredths % 100).padStart(2, '0')} min`;
}

const utcMinute = (t) => new Date(t * 1000).toISOString().slice(0, 16).replace('T', ' ');

// A week runs from Sunday 21:00 UTC, not midnight, so it is named by its first second and its
// end, which is exclusive.
function weekHeadText(w) {
  const span = `week from ${utcMinute(w.start)} to before ${utcMinute(w.end)} UTC`;
  return w.partial ? `${span}, this week, still going` : span;
}

// A measure's provisional flag, said after its words: the fold does not reach the grace's end.
const provisional = (m, words) => (m.provisional ? `${words} (provisional)` : words);

// NOT RUN with the reason exactly as the server sent it.
const notRun = (m) => ['v-unknown', provisional(m, `NOT RUN: ${m.reason}`)];

// K1 or K1b over one week, as [class, words]. No threshold is sent for these, so never red.
function measureText(m) {
  if (m.status !== 'RUN') return notRun(m);
  const parts = [`p50 ${minText(m.p50_s)} · p90 ${minText(m.p90_s)} · max ${minText(m.max_s)}`, `${m.n} of ${m.messages}`];
  for (const [n, words] of [[m.open, 'open'], [m.pending, 'pending'], [m.skew, 'ended before they started (counted as 0)']]) {
    if (n) parts.push(`${n} ${words}`);
  }
  return ['', provisional(m, parts.join(' · '))];
}

// K4a: the share of the week's sends with the builder at either end, as the server wrote it.
function shareWeekText(s) {
  if (s.status !== 'RUN') return notRun(s);
  return [s.breach ? 'v-bad' : '', provisional(s, `${s.share_pct} % (${s.builder} of ${s.n})`)];
}

// K4b: Sara's inbox depth at the marks.
function depthWeekText(d) {
  const notes = [];
  if (d.count) notes.push(`${d.count} msg id(s) on more than one send to sara`);
  if (d.no_id) notes.push(`${d.no_id} send(s) to sara with no msg id`);
  const tail = notes.length ? `; ${notes.join('; ')}` : '';
  if (d.status !== 'RUN') {
    const [cls, words] = notRun(d);
    return [cls, `${words}${tail}`];
  }
  const words = `p90 ${d.p90_depth} · max ${d.max_depth} · oldest ${minText(d.oldest_age_s)} over ${d.marks} marks${tail}`;
  return [d.breach ? 'v-bad' : '', provisional(d, words)];
}

// K8 for the crew or one agent. The counts are given even when NOT RUN.
function faultsWeekText(f) {
  const counts = `${f.lease_expired} lease expired · ${f.dead} dead over ${f.agent_days} agent-day(s)`;
  if (f.status !== 'RUN') {
    const [cls, words] = notRun(f);
    return [cls, `${words}; ${counts}`];
  }
  const per = `${f.lease_expired_per_day} / ${f.dead_per_day} per agent-day`;
  return [f.breach ? 'v-bad' : '', provisional(f, `${per} (${counts})`)];
}

// The traffic table's caveats. It is never NOT RUN: it is counts, with no threshold.
function trafficNotes(t) {
  const lines = [];
  if (!t.covered) lines.push('the folded entries start inside this week: the counts start where they do');
  if (t.provisional) lines.push('provisional: the week is not over in the folded entries');
  return lines;
}

// What the weekly report could not take in, so no count reads as more than it is.
function weekExcludedLines(x) {
  const lines = [
    [x.not_inbox, 'send(s) to something other than an inbox: left out of K1 and K1b'],
    [x.no_id, 'send(s) with no msg id: no later entry can be matched to them'],
    [x.orphan_delivers, 'deliver(s) of mail sent before the folded range: not measured'],
  ];
  return lines.filter(([n]) => n).map(([n, words]) => `${n} ${words}`);
}

function weekLimitsText(v) {
  return `QA's weekly limits: K4a share ≤ ${v.share_limit_percent} %; K4b depth p90 ≤ ${v.depth_p90_limit}, ` +
    `oldest ≤ ${durText(v.oldest_limit_s)} (marks every ${durText(v.mark_s)}); K8 per agent-day lease expired ≤ ` +
    `${v.lease_expired_per_day_limit}, dead ≤ ${v.dead_per_day_limit}. Above one is red. K1 and K1b have no threshold ` +
    `here; a row is NOT RUN when over ${v.open_limit_percent} % of its messages are still open ` +
    `${durText(v.grace_s)} after the week ends.`;
}

/* factory:end */

const loadFactory = () => loadInto('factory', '/api/factory', renderFactory);

// One table per measure: an agent per row, a UTC day per column, oldest first.
function dayTable(title, f, cell, extra) {
  const c = card(title);
  if (!f.agents.length) {
    c.appendChild(el('div', 'dim', 'the folded ledger names no agent'));
    return c;
  }
  const t = el('table');
  const hr = el('tr');
  for (const h of ['agent', ...f.days.map(factoryDay), ...(extra ? extra.heads : [])]) hr.appendChild(el('th', null, h));
  t.appendChild(el('thead')).appendChild(hr);
  const tb = el('tbody');
  for (const a of f.agents) {
    const r = tr(td(a.name), ...a.days.map((d, i) => worded(cell(d, f.days[i]))));
    if (extra) for (const x of extra.cells(a)) r.appendChild(worded(x));
    tb.appendChild(r);
  }
  t.appendChild(tb);
  c.appendChild(t);
  return c;
}

function renderFactory() {
  const tables = $('factory-tables');
  tables.textContent = '';
  const f = screenTop('factory', 'factory', 'the factory view');
  if (!f) return;
  const notRun = notRunText(f.doubts);
  if (notRun) {
    tables.appendChild(el('div', 'banner bad', notRun));
    return;
  }
  tables.appendChild(el('div', 'dim', thresholdText(f.thresholds)));
  for (const line of [slotsNotRunText(f), ...excludedLines(f.excluded)]) {
    if (line) tables.appendChild(el('div', 'banner warn', line));
  }
  tables.appendChild(dayTable('K1 pickup: send to first delivery, by the send\'s UTC day', f, (d) => pickupText(d)));
  tables.appendChild(dayTable('Ack time (not a KPI): first delivery to ack, by the send\'s UTC day', f, (d) => ackText(d)));
  tables.appendChild(dayTable('K4 load: share of the day\'s sends involving the agent, and its inbox over 24 h', f,
    (d, t) => shareText(d, t),
    { heads: ['inbox depth (24 h)', 'oldest waiting (24 h)'], cells: (a) => [depthText(a.depth), oldestText(a.depth)] }));
  tables.appendChild(dayTable('K8 delivery faults: lease expiries and dead letters, per UTC day', f, (d) => faultText(d)));
  renderWeeks(tables, f.week);
}

// A table of rows, each a list of cells: a string is plain, a [class, words] pair is worded.
function rowsTable(heads, rows) {
  const t = el('table');
  const hr = el('tr');
  for (const h of heads) hr.appendChild(el('th', null, h));
  t.appendChild(el('thead')).appendChild(hr);
  const tb = el('tbody');
  for (const cells of rows) tb.appendChild(tr(...cells.map((c) => (Array.isArray(c) ? worded(c) : td(c)))));
  t.appendChild(tb);
  return t;
}

// The weekly report (A-128 d3.1), the week before first. It is the panel's view of QA's
// definitions; the report itself is the checker's.
function renderWeeks(tables, v) {
  tables.appendChild(el('div', 'banner warn', v.label));
  if (v.step1_fail) tables.appendChild(el('div', 'banner bad', `step 1 FAIL: ${v.step1_fail}`));
  tables.appendChild(el('div', 'dim', weekLimitsText(v)));
  for (const line of weekExcludedLines(v.excluded)) tables.appendChild(el('div', 'banner warn', line));
  for (const w of v.weeks) {
    const c = card(weekHeadText(w));
    c.appendChild(el('div', 'dim', `largest backward step in entry times, over the export kept: ${durText(w.backward_step_s)}`));
    const recipients = [['crew', w.crew], ...w.agents.map((a) => [a.name, a])];
    c.appendChild(rowsTable(['K1 / K1b', 'K1: send to first delivery', 'K1b: send to ack'],
      recipients.map(([name, r]) => [name, measureText(r.k1), measureText(r.k1b)])));
    c.appendChild(rowsTable(['K4', 'this week'], [
      ['K4a: share of sends with the builder at either end', shareWeekText(w.k4a)],
      ['K4b: sara\'s inbox at the marks', depthWeekText(w.k4b)],
    ]));
    const k8 = w.k8;
    const faults = [['crew', k8.crew], ...k8.agents.map((a) => [a.name, a])];
    c.appendChild(rowsTable(['K8', 'lease expired / dead per agent-day'], faults.map(([name, f]) => [name, faultsWeekText(f)])));
    if (k8.unattributed_lease_expired || k8.unattributed_dead) {
      c.appendChild(el('div', 'dim', `in the crew's counts only, with neither a recipient nor an actor: ` +
        `${k8.unattributed_lease_expired} lease expired · ${k8.unattributed_dead} dead`));
    }
    const t = w.traffic;
    c.appendChild(el('h4', null, 'Traffic per pair (counts only, no threshold)'));
    for (const line of trafficNotes(t)) c.appendChild(el('div', 'banner warn', line));
    if (!t.pairs.length) c.appendChild(el('div', 'dim', 'no sends in this week'));
    else {
      c.appendChild(rowsTable(['from', 'to', 'sends', ''],
        t.pairs.map((p) => [p.from, p.to, String(p.sends), p.smoke ? ['dim', 'smoke test'] : ''])));
    }
    tables.appendChild(c);
  }
}

/* ---- spaces ------------------------------------------------------------------------------- */

/* spaces:begin -- the Spaces screen's wording. It touches no DOM; tested in test/spaces.mjs. */

const shortId = (hex) => `${hex.slice(0, 8)}…`;

// A space created before the folded range has no record in it, so its name is unknown, not blank.
function spaceNameText(row) {
  if (row.name) return row.name;
  return row.created ? 'no name in its record' : 'unknown: made before the entries folded here';
}

function partyText(p) {
  const rights = `${p.who}: ${p.rights.join(', ') || 'no rights'}`;
  if (p.members) return `${rights} (members: ${p.members.join(', ') || 'none'})`;
  // A group whose role record was written before the folded range: its members are not known here.
  return p.who.startsWith('group:') ? `${rights} (members: not in the entries folded here)` : rights;
}

const FAULT_WORDS = {
  broken: 'broken: names a version that is not here, at',
  forked: 'forked: two versions name the same one before them, at',
  repeated: 'one version recorded twice, at',
  detached: 'detached: does not join the rest, at',
};

function findingText(f) {
  return `${FAULT_WORDS[f.fault] || f.fault} ${f.entries.map((i) => `#${i}`).join(' and ')}`;
}

// The chain of one memory, as [class, words]: a fault outranks a cap, which outranks whole.
function chainText(m) {
  if (m.findings.length) return ['v-bad', m.findings.map(findingText).join('; ')];
  if (m.not_held) {
    return ['v-unknown', `not all held: ${m.not_held} of ${m.versions} versions are past the console's cap, so no newest is picked`];
  }
  return ['v-ok', 'whole'];
}

// A null prev is the entry's own claim to be the first version. Whether the chain holds is the
// walk's to say, in the chain column, not this one's.
function prevText(prev) {
  return prev === null || prev === undefined ? 'none: says it is the first' : shortId(prev);
}

function orderText(h) {
  return h.order === 'chain'
    ? 'in chain order, first to newest'
    : 'in ledger order: the chain is not whole, or not all of it is held, so no order is claimed';
}

// Entries the console counted but did not keep. Never silent: null only when there are none.
function notHeldText(n, what) {
  return n ? `${n} ${what} past the console's cap: counted, but not held, so not listed` : null;
}

function closedText(c) {
  return c ? ['v-unknown', `closed, at #${c.i}`] : ['', 'open'];
}

// A space made before the folded range: its record is not here, so nothing it says is shown.
const notFoldedRecordText =
  'class, sealed, retention and parties: unknown, because the record that made this space is not in the entries folded here';

/* spaces:end */

const spacePath = (id) => `/api/space?space=${encodeURIComponent(id)}`;
const historyPath = (id, mid) =>
  `/api/space/history?space=${encodeURIComponent(id)}&memory=${encodeURIComponent(mid)}`;

// What an answer is about: the space page depends on the space picked only, a history on both.
const pickOf = (key) => (key === 'space' ? state.spaceId : `${state.spaceId} ${state.memoryId}`);

// Like loadInto, for an answer about what was picked: an answer that comes back after its pick
// changed is about the old pick, so it is dropped rather than drawn under the new one.
async function loadPicked(key, path) {
  const pick = pickOf(key);
  let answer = null;
  let err = null;
  try {
    answer = await api(path);
  } catch (e) {
    err = e;
  }
  if (pick !== pickOf(key)) return;
  if (answer) state[key] = answer;
  state[`${key}Err`] = err;
  renderSpaces();
}

// The list, and the space and memory picked from it, so an open page follows the ledger too.
async function loadSpaces() {
  await loadInto('spaces', '/api/spaces', renderSpaces);
  if (state.spaceId) await loadPicked('space', spacePath(state.spaceId));
  if (state.spaceId && state.memoryId) await loadPicked('history', historyPath(state.spaceId, state.memoryId));
}

async function openSpace(id) {
  state.spaceId = id;
  state.memoryId = null;
  state.space = null;
  state.history = null;
  state.historyErr = null;
  state.spaceErr = null;
  renderSpaces();
  await loadPicked('space', spacePath(id));
}

async function openMemory(mid) {
  state.memoryId = mid;
  state.history = null;
  state.historyErr = null;
  renderSpaces();
  await loadPicked('history', historyPath(state.spaceId, mid));
}

// A button that looks like a link and opens something on this screen. It reads, never writes.
function opener(text, title, go) {
  const b = el('button', 'linkish', text);
  b.title = title;
  b.addEventListener('click', go);
  return b;
}

const cellOf = (node, cls) => {
  const c = el('td', cls);
  c.appendChild(node);
  return c;
};

// The list draws the full receipt. A picked answer carries its own index state, and says so
// only when it is not sound, so a page folded under a failed refresh never reads as current.
function pickedReceipt(box, a) {
  if (a.refresh_error) {
    box.appendChild(el('div', 'banner bad',
      `folded when the index could not refresh (${a.refresh_error.code}): true only of what was folded before`));
  } else if (!a.index.chain_ok) {
    box.appendChild(el('div', 'banner bad', 'folded from a chain that did not verify: treat it as unproven'));
  }
}

const staleText = (e) => `the last refresh failed (${e.message}); showing the answer before it`;

const stampText = (s) => (s ? `${when(s.ts)} by ${s.by} (#${s.i})` : 'not in the entries folded here');

function renderSpaces() {
  const list = $('spaces-list');
  list.textContent = '';
  $('spaces-banner').textContent = '';
  const a = state.spaces;
  if (state.spacesErr && !a) {
    banner('spaces-banner', 'bad', 'the spaces could not be read', [
      state.spacesErr.message,
      EXPORT ? 'a static export is a snapshot of one ledger window; this view needs the live console' : null,
    ]);
  }
  if (a) {
    overviewReceipt(a, 'spaces-banner');
    if (state.spacesErr) {
      $('spaces-banner').prepend(el('div', 'banner warn', staleText(state.spacesErr)));
    }
    const held = notHeldText(a.not_held, 'space entries');
    if (held) $('spaces-banner').appendChild(el('div', 'banner warn', held));
    list.appendChild(rankedTable('Spaces, the latest changed first',
      ['space', 'name', 'class', 'memories', 'versions', 'last change', 'chains with a fault', 'state'], a.spaces,
      (row) => tr(
        cellOf(opener(shortId(row.space), row.space, () => openSpace(row.space))),
        td(spaceNameText(row), row.name ? '' : 'dim'), td(row.class || '', 'dim'),
        td(fmtN(row.memories), 'num'), td(fmtN(row.versions), 'num'), whenCell(row.last_change),
        td(fmtN(row.faulty), row.faulty ? 'num v-bad' : 'num'), worded(closedText(row.closed))),
      'the folded entries hold no space'));
  }
  renderSpace();
  renderHistory();
}

function renderSpace() {
  const box = $('spaces-detail');
  box.textContent = '';
  if (!state.spaceId) return;
  if (state.spaceErr && !state.space) {
    box.appendChild(el('div', 'banner bad', `space ${shortId(state.spaceId)} could not be read: ${state.spaceErr.message}`));
    return;
  }
  const p = state.space;
  if (!p) return;
  if (state.spaceErr) box.appendChild(el('div', 'banner warn', staleText(state.spaceErr)));
  pickedReceipt(box, p);
  const row = p.space;
  const about = card(`Space ${spaceNameText(row)}`);
  about.appendChild(kvList([
    ['id', row.space],
    ['made', stampText(row.created)],
    ['class', row.class],
    ['sealed', row.sealed === null || row.sealed === undefined ? null : row.sealed ? 'yes' : 'no'],
    ['retention', row.retention],
    ['state', closedText(row.closed)[1]],
    ['owner now, readable by this console, bytes kept', 'not checked yet'],
  ]));
  if (!row.created) about.appendChild(el('div', 'dim', notFoldedRecordText));
  if (row.parties.length) {
    about.appendChild(el('h4', null, 'Parties, as its record names them'));
    const ul = el('ul', 'ov-list');
    for (const party of row.parties) ul.appendChild(el('li', null, partyText(party)));
    about.appendChild(ul);
  }
  const held = notHeldText(row.not_held, 'version entries');
  if (held) about.appendChild(el('div', 'banner warn', held));
  box.appendChild(about);

  box.appendChild(rankedTable('Memories',
    ['memory', 'versions', 'newest', 'by', 'when', 'chain'], p.memories,
    (m) => tr(
      cellOf(opener(shortId(m.memory), m.memory, () => openMemory(m.memory))),
      td(fmtN(m.versions), 'num'),
      td(m.newest ? m.newest.op : 'none picked', m.newest ? '' : 'dim'),
      td(m.newest ? m.newest.by : ''), m.newest ? whenCell(m.newest.ts) : td(''),
      worded(chainText(m))),
    'no memory of this space is in the entries folded here'));

  box.appendChild(rankedTable('Leaves',
    ['when', 'by', 'rights given up', 'left it with no owner (the entry says)'], p.leaves,
    (l) => tr(whenCell(l.left.ts), td(l.left.by), td(l.rights.join(', ')), td(l.ownerless ? 'yes' : 'no', l.ownerless ? 'v-bad' : '')),
    'nobody has left this space in the entries folded here'));
}

function renderHistory() {
  const box = $('spaces-history');
  box.textContent = '';
  if (!state.memoryId) return;
  if (state.historyErr && !state.history) {
    box.appendChild(el('div', 'banner bad', `memory ${shortId(state.memoryId)} could not be read: ${state.historyErr.message}`));
    return;
  }
  const h = state.history;
  if (!h) return;
  if (state.historyErr) box.appendChild(el('div', 'banner warn', staleText(state.historyErr)));
  pickedReceipt(box, h);
  const c = rankedTable(`Memory ${shortId(h.memory)}, every version`,
    ['entry', 'when', 'by', 'op', 'version', 'the one before', 'bytes', 'answers', 'restores'], h.versions,
    (v) => tr(td(`#${v.i}`, 'num'), whenCell(v.ts), td(v.by), td(v.op), td(shortId(v.version)),
      td(prevText(v.prev), v.prev ? '' : 'dim'), td(v.blen === null ? '' : fmtN(v.blen), 'num'),
      td(v.answers ? shortId(v.answers) : ''), td(v.restores ? shortId(v.restores) : '')),
    'no version');
  c.insertBefore(el('div', h.order === 'chain' ? 'ov-more' : 'ov-more v-unknown', orderText(h)), c.children[1]);
  for (const f of h.findings) c.appendChild(el('div', 'ov-more v-bad', findingText(f)));
  const held = notHeldText(h.not_held, 'versions');
  if (held) c.appendChild(el('div', 'banner warn', held));
  box.appendChild(c);
}

/* ---- tabs and boot ------------------------------------------------------------------------ */

/* A-258, finding 40: each panel is drawn on its own. A panel whose drawing throws says so in its
   own place, with the time. Nothing after it is skipped: the other panels, the next refresh and
   its health step all still run. (One fault in the Factory tables used to end the refresh
   before its health step, with nothing on the page to say so.) */
const PANEL_PLACE = {
  overview: 'overview-banner',
  security: 'security-banner',
  calls: 'calls-banner',
  run: 'run-banner',
  spaces: 'spaces-banner',
  factory: 'factory-banner',
  reels: 'reels-banner',
  asks: 'ask-list-banner',
  ask: 'ask-banner',
};

async function drawPanel(panel, load) {
  try {
    await load();
    return true;
  } catch (e) {
    banner(PANEL_PLACE[panel], 'bad', 'this panel could not be drawn', [
      `at ${new Date().toISOString()}`,
      'the fault is in this page, not in the ledger. The other panels and the refresh go on.',
      'anything still shown in this panel is from an earlier drawing, or is not complete',
      e && e.message ? e.message : String(e),
    ]);
    return false;
  }
}

function selectTab(name) {
  state.tab = name;
  for (const b of $('tabs').querySelectorAll('button')) {
    b.setAttribute('aria-selected', String(b.dataset.tab === name));
  }
  for (const s of document.querySelectorAll('main section')) {
    s.hidden = s.id !== `tab-${name}`;
  }
  if (name === 'overview' && !EXPORT) drawPanel('overview', loadOverview);
  if (name === 'security') drawPanel('security', loadSecurity);
  if (name === 'calls') drawPanel('calls', loadCalls);
  if (name === 'run') drawPanel('run', loadRun);
  if (name === 'spaces') drawPanel('spaces', loadSpaces);
  if (name === 'factory') drawPanel('factory', loadFactory);
  if (name === 'reels' && !state.reels) drawPanel('reels', loadReels);
  if (name === 'ask' && !state.asks) drawPanel('asks', loadAsks);
  renderPlaces();
}

/* ---- reels ---------------------------------------------------------------------------- */

/* reels:begin -- the Reels screen's wording and export. It touches no DOM; tested in test/reels.mjs. */

// The ask id the server accepts: A- and 1 to 5 digits. The box is forgiving about case and space;
// what is sent is not.
const askId = (raw) => {
  const s = String(raw || '').trim().toUpperCase();
  if (s === '') return { ok: true, value: null };
  return /^A-\d{1,5}$/.test(s) ? { ok: true, value: s } : { ok: false, value: s };
};

// The query for /api/reels. `windowS` is a number of seconds back from `nowS`, or 'all'.
function reelsQuery({ agent, ask, windowS }, nowS) {
  const q = new URLSearchParams();
  const a = String(agent || '').trim();
  if (a) q.set('agent', a);
  if (ask) q.set('ask', ask);
  if (windowS !== 'all') q.set('since', String(nowS - Number(windowS)));
  const s = q.toString();
  return s ? `/api/reels?${s}` : '/api/reels';
}

const SEALED_TEXT = 'sealed: sent before auditing, so only who, when and what kind are known; it will not open';

function reelsSourceText(answer) {
  if (answer.source === 'none') {
    return 'No reel source is configured. The decrypt path waits on rachel\'s auditor-sealing spec, ' +
      'and no fixture was named (--reels-fixture). This is not "nobody talked".';
  }
  if (answer.source === 'fixture') return 'Source: a fixture file, not the live bus.';
  return `Source: ${answer.source}.`;
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function reelsSummary(answer) {
  const shown = answer.conversations.length;
  const lines = [
    `${plural(answer.matched, 'conversation', 'conversations')}` +
      (shown < answer.matched ? `, the newest ${shown} shown` : '') +
      `; ${plural(answer.messages, 'message', 'messages')}: ${answer.opened} opened, ${answer.sealed} sealed`,
  ];
  if (answer.ask_unread_sealed !== null && answer.ask_unread_sealed !== undefined && answer.ask_unread_sealed > 0) {
    lines.push(`the ask filter could not read ${plural(answer.ask_unread_sealed, 'sealed message', 'sealed messages')}; ` +
      'a conversation that names the ask only there is not listed');
  }
  if (shown < answer.matched) lines.push('export saves the conversations shown, not every match: narrow the filters to see the rest');
  return lines;
}

// One row per message, for export. `et` formats a unix second as Eastern time.
function reelsRows(answer, et) {
  const rows = [];
  for (const c of answer.conversations) {
    for (const m of c.messages) {
      rows.push({
        txn: c.txn,
        step: m.step,
        at_utc: new Date(m.at * 1000).toISOString().replace('.000Z', 'Z'),
        at_et: et(m.at),
        from: m.from,
        to: m.to,
        kind: m.kind,
        msg_id: m.msg_id,
        sealed: m.sealed,
        body: m.sealed ? null : m.body,
      });
    }
  }
  return rows;
}

const CSV_COLUMNS = ['txn', 'step', 'at_utc', 'at_et', 'from', 'to', 'kind', 'msg_id', 'sealed', 'body'];

// A body is untrusted: a cell a spreadsheet would read as a formula is prefixed with ', and
// every cell is quoted when it holds a comma, a quote or a line break. "Would read as a formula"
// means it starts with tab or CR, or its first non-space character (NBSP and the ideographic
// space count as space) is = + - @ or their fullwidth forms.
const CSV_FORMULA = /^(?:[\t\r]|\s*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20])/;
function csvCell(v) {
  let s = v === null || v === undefined ? '' : String(v);
  if (CSV_FORMULA.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function reelsCsv(rows) {
  const lines = [CSV_COLUMNS.join(',')];
  for (const r of rows) lines.push(CSV_COLUMNS.map((k) => csvCell(r[k])).join(','));
  return `${lines.join('\r\n')}\r\n`;
}

/* reels:end */

/* ---- places and the one-ask view (A-132) ----------------------------------------------------- */

/* asks:begin -- the places, the picker's filter and the ask view's wording. It touches no DOM;
   tested in test/asks.mjs. */

// The console's three core views, then the plugins and About. Each place holds the screens that
// were tabs before; a screen belongs to exactly one place. Soak and Stage 1 were removed after
// QA's parity check (A-132).
const PLACES = [
  { place: 'communication', label: 'Communication', tabs: ['overview', 'traffic', 'calls'] },
  { place: 'ask', label: 'One ask', tabs: ['ask', 'reels', 'txn', 'ledger', 'envelope'] },
  { place: 'permissions', label: 'Permissions', tabs: ['permissions', 'security', 'roster', 'subject'] },
  { place: 'plugins', label: 'Plugins', tabs: ['factory', 'run', 'spaces'] },
  { place: 'about', label: 'About', tabs: ['about'] },
];

// The screen each plugin owns. `expected` owns no screen: it feeds the Roster's expected list.
const PLUGIN_TABS = { factory: 'factory', 'parallel-run': 'run', spaces: 'spaces' };

const placeOf = (tab) => (PLACES.find((p) => p.tabs.includes(tab)) || { place: null }).place;

// The screens a place shows. `views` is the /api/views answer; without one (an older console or
// a static export) every plugin counts as on, which is the server's own default.
function placeTabs(place, views) {
  const p = PLACES.find((x) => x.place === place);
  if (!p) return [];
  if (place !== 'plugins' || !views) return p.tabs.slice();
  const on = new Set(views.plugins.map((name) => PLUGIN_TABS[name]).filter(Boolean));
  return p.tabs.filter((t) => on.has(t));
}

// Each word must be found in the id, the title or the owner, ignoring case.
function askMatches(row, query) {
  const hay = `${row.id} ${row.title || ''} ${row.owner || ''}`.toLowerCase();
  return String(query || '').toLowerCase().split(/\s+/).filter(Boolean).every((w) => hay.includes(w));
}

const askNumber = (id) => Number(String(id).slice(2)) || 0;

// Open asks first, then the newest number first. Closed asks only when asked for.
function pickAsks(rows, query, showClosed) {
  return rows
    .filter((r) => (showClosed || r.open) && askMatches(r, query))
    .sort((a, b) => (Number(b.open) - Number(a.open)) || (askNumber(b.id) - askNumber(a.id)));
}

function asksSourceText(answer) {
  if (answer.source === 'none') {
    return answer.asks && answer.asks.length
      ? 'No ask list is configured. This is not "no asks": the ones below are named on message labels, by id only.'
      : 'No ask list is configured. This is not "no asks": the console has nothing to pick from.';
  }
  return `asks from the ${answer.source} source; which messages belong to an ask is by the transaction map, until the bus labels replace it`;
}

// What the list could not read is said, never dropped quietly.
function skippedLines(answer) {
  const out = [];
  if (answer.skipped_asks) out.push(`${plural(answer.skipped_asks, 'row', 'rows')} of the ask list could not be read; left out`);
  if (answer.skipped_txns) out.push(`${plural(answer.skipped_txns, 'entry', 'entries')} of the transaction map could not be read; left out`);
  if (answer.label_asks_more) out.push(`${plural(answer.label_asks_more, 'ask', 'asks')} named only on message labels ${answer.label_asks_more === 1 ? 'is' : 'are'} not listed: past the list's cap, or not an ask id`);
  if (answer.sends_left_out) out.push(`${plural(answer.sends_left_out, 'send is', 'sends are')} in no count: the transaction came past the index's cap`);
  return out;
}

function askTitleText(row) {
  return row.listed === false ? 'not in the ask list (id only)' : row.title;
}

function askTrafficText(row) {
  if (!row.txns) return 'no transaction is mapped to this ask yet';
  if (!row.messages) return `${plural(row.txns, 'transaction', 'transactions')}, no traffic seen yet`;
  return `${plural(row.txns, 'transaction', 'transactions')}, ${plural(row.messages, 'message', 'messages')}`;
}

// One row per send across all of the ask's transactions, oldest first. `shared` lists the other
// asks the map ties the same transaction to.
function askTimeline(answer) {
  const rows = [];
  for (const t of answer.trails) {
    for (const s of t.sends) rows.push({ ...s, txn: t.txn, shared: t.also });
  }
  return rows.sort((a, b) => ((a.at ?? 0) - (b.at ?? 0)) || (a.index - b.index));
}

const WAITING_WORDS = { undelivered: 'not collected yet', unacked: 'collected, not acked' };

function waitingText(w) {
  return `${w.agent}: ${plural(w.messages, 'message', 'messages')} waiting`;
}

// What the view could not place, in words.
function askGapLines(answer) {
  const out = [];
  const over = answer.trails.reduce((n, t) => n + (t.over || 0), 0);
  if (over) out.push(`${plural(over, 'send', 'sends')} past the per-transaction cap are counted here and not listed`);
  if (answer.unseen_txns.length) {
    out.push(`${plural(answer.unseen_txns.length, 'mapped transaction has', 'mapped transactions have')} no send in the folded ledger: older than the console's start, not folded yet, or a wrong id in the map`);
  }
  return out;
}

// Node positions for the diagram: agents on a circle, in name order so a refresh does not move them.
function circleLayout(edges, size) {
  const names = [...new Set(edges.flatMap((e) => [e.from, e.to]))].sort();
  const r = size / 2 - 60;
  const pos = new Map(); // a Map: an agent name is data, never a property name
  names.forEach((n, i) => {
    const a = (2 * Math.PI * i) / names.length - Math.PI / 2;
    pos.set(n, { x: Math.round(size / 2 + r * Math.cos(a)), y: Math.round(size / 2 + r * Math.sin(a)) });
  });
  return pos;
}

// ---- the measure (A-135 cell 3): numbers from message labels and ledger entries, never a body ----

// Seconds as a short span. null is "not measured", which is never shown as 0.
function spanText(sec) {
  if (sec === null || sec === undefined) return 'not measured';
  if (sec < 0) return 'not measured (clock order)';
  if (sec < 60) return `${sec} s`;
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${sec % 60} s`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
  return `${Math.floor(sec / 86400)} d ${Math.floor((sec % 86400) / 3600)} h`;
}

// A timing over several messages: the median, the longest, and how many it rests on.
function timingText(t) {
  if (!t.measured) return t.of ? `none of ${t.of} yet` : 'not measured';
  return `${spanText(t.median)} median, ${spanText(t.max)} longest (${t.measured} of ${t.of})`;
}

// Merged or live: how long after the first send, and how many results said so.
function milestoneText(m, measured) {
  if (measured === false) return 'not measured';
  if (!m.count) return 'not seen';
  return `${spanText(m.after)} after the first send${m.count > 1 ? ` (${m.count} results)` : ''}`;
}

function sizeText(row) {
  if (row.bytes === null || row.bytes === undefined) return 'not measured';
  const n = row.bytes < 1024 ? `${row.bytes} B` : `${(row.bytes / 1024).toFixed(1)} KiB`;
  return row.bytes_measured < row.messages ? `${n} (${row.bytes_measured} of ${row.messages} sized)` : n;
}

const MEASURE_HEADS = ['cell', 'messages', 'size', 'to pickup', 'to ack', 'rounds', 'merged', 'live', 'commits'];

// One line of the table per cell, then the whole ask. Every cell of it is text.
function measureRows(measure) {
  const line = (name, r) => [
    name,
    `${r.messages}${r.held ? `, ${r.held} held` : ''}${r.flagged ? `, ${r.flagged} flagged` : ''}`,
    sizeText(r),
    timingText(r.to_pickup),
    timingText(r.to_ack),
    r.rounds === null || r.rounds === undefined ? 'not measured' : String(r.rounds),
    milestoneText(r.merged, measure.results_measured),
    milestoneText(r.live, measure.results_measured),
    r.commits.length ? r.commits.join(', ') : 'none named',
  ];
  const rows = measure.cells.map((c) => line(c.cell === null ? 'no cell named' : `cell ${c.cell}`, c));
  rows.push(line('whole ask', measure.total));
  return rows;
}

// Tokens are each agent's own latest running total, summed across agents and models.
function tokensText(t) {
  if (!t) return 'tokens: not measured (no usage report names this ask yet)';
  return `tokens: ${t.input} in, ${t.output} out, ${t.cache_read} cache read, ${t.cache_write} cache write, from ${plural(t.sources, 'running total', 'running totals')} (one per agent and model, as each agent reported its own)`;
}

// One line per reporting agent, the largest first as the console sent them, so a total that looks
// wrong can be traced to the agent that reported it. Each number is that agent's own claim.
function tokenAgentLines(t) {
  if (!t || !Array.isArray(t.by_agent)) return [];
  const lines = t.by_agent.map(
    (a) => `${a.agent}: ${a.input} in, ${a.output} out, ${a.cache_read} cache read, ${a.cache_write} cache write, from ${plural(a.sources, 'model total', 'model totals')}`,
  );
  if (t.agents_more) lines.push(`and ${plural(t.agents_more, 'more agent', 'more agents')}, in the sum but not listed`);
  return lines;
}

const STUCK_WORDS = {
  dead: 'dead: the bus gave up delivering it',
  stuck: 'not collected: the bus has flagged it',
  read_unacked: 'collected, never acked: the bus has flagged it',
  dropped: 'dropped: held, then removed at thaw because the bus could not read it back; never delivered',
  held: 'held by a rule, not released',
  ack_overdue: 'past its ack time',
};

function stuckText(s) {
  const what = STUCK_WORDS[s.why] || s.why;
  return `${s.snd} to ${s.rcp} (${s.kind}${s.cell === null || s.cell === undefined ? '' : `, cell ${s.cell}`}): ${what}`;
}

// What the measure rests on, so an empty one is not read as "nothing happened".
function measureNotes(answer) {
  const out = [];
  if (!answer.measure.total.messages) {
    out.push('no message names this ask in a label yet, so nothing is measured: not "no traffic"');
  }
  if (answer.measure.results_claimed) {
    out.push(`${plural(answer.measure.results_claimed, 'merge or apply result was', 'merge or apply results were')} sent by someone other than the merge and apply role: claimed, not counted as merged or live`);
  }
  if (answer.measure_left_out) {
    out.push(`${plural(answer.measure_left_out, 'labelled send', 'labelled sends')} are not in any measure (no time, no id, past the cap, a token report that could not be read, an agent's older token total that gave way for a newer one at its share, so an old ask can read fewer tokens than were spent, or dropped at the cap once ended; old messages that never end can hold the cap, and then new ones are the ones left out)`);
  }
  return out;
}

// ---- leakage: work that went round the typed path. Counts per day and agent, nothing else ----

function dayText(day) {
  return new Date(day * 1000).toISOString().slice(0, 10);
}

// The headline, the trend and what is not measured, as lines of text.
// Warn mode's would_deny and would_hold summaries: mail the bus DELIVERED and only flagged. Shown
// on a line of its own wherever refusals are counted, never under them.
const WOULD_REFUSE = 'would have refused (warn mode, delivered)';

function wouldRefuseRow(w) {
  return w && w.total
    ? [WOULD_REFUSE, `${fmtN(w.total)}, ${fmtN(w.last_day.count)} in the last 24 hours`, 'not in the count above: warn mode let this mail through']
    : null;
}

function leakageLines(l) {
  const out = [];
  const t = l.total;
  if (!t.sends) {
    out.push('no send is folded yet, so nothing is measured');
  } else if (!t.work && t.unjudged) {
    out.push(`not measured yet: none of ${plural(t.sends, 'send', 'sends')} carries a kind label, so work cannot be told from the rest`);
  } else {
    out.push(`${t.untyped} of ${plural(t.work, 'work message', 'work messages')} untyped (no ask ${t.no_ask}, no deadline ${t.no_deadline}, no reply-to ${t.no_reply_to}, bad deadline ${t.bad_deadline}; one message can have several)`);
    const move = l.last7 === l.prior7 ? 'level' : l.last7 < l.prior7 ? 'down' : 'up';
    out.push(`trend: ${l.last7} in the last 7 days, ${l.prior7} in the 7 before (${move})`);
    if (t.unjudged) out.push(`${plural(t.unjudged, 'send has', 'sends have')} no kind label and could not be judged`);
  }
  out.push(l.break_glass === null || l.break_glass === undefined
    ? 'break-glass steering (tmux nudges): not measured, no send carries a kind label yet'
    : `break-glass steering: ${plural(l.break_glass, 'event', 'events')} reported on the bus (as the sender declared; the steered agent is the receiver)`);
  out.push(l.direct_calls === null || l.direct_calls === undefined
    ? 'memory or council calls made off the bus: not measured, no send carries a kind label yet'
    : `memory or council calls made off the bus: ${l.direct_calls} reported by the agents' clients (memory ${t.direct_memory ?? 0}, council ${t.direct_council ?? 0})`);
  if (t.direct_unreadable) out.push(`${plural(t.direct_unreadable, 'off-bus report has', 'off-bus reports have')} no readable count and ${t.direct_unreadable === 1 ? 'is' : 'are'} not in that figure`);
  if (t.more) out.push(`${plural(t.more, 'work message has', 'work messages have')} more flags than the labels hold: the reasons undercount`);
  out.push('work sent as an fyi or a reply: not measured, the kind is what the sender declared');
  if (l.refusals) {
    out.push(l.refusals_total
      ? `refused by the bus: ${l.refusals_total} (${l.refusals.map((r) => `${r.reason} ${r.total}, ${r.last7} in the last 7 days against ${r.prior7}`).join('; ')})`
      : 'refused by the bus: none recorded');
    if (l.refusals_left_out) out.push(`${plural(l.refusals_left_out, 'refusal is', 'refusals are')} not counted by reason`);
  }
  if (l.would_refuse_total || l.would_refuse_left_out) {
    const by = (l.would_refuse || []).map((r) => `${r.reason} ${r.total}, ${r.last7} in the last 7 days against ${r.prior7}`);
    out.push(`${WOULD_REFUSE}: ${l.would_refuse_total}${by.length ? ` (${by.join('; ')})` : ''}`);
    if (l.would_refuse_left_out) out.push(`${plural(l.would_refuse_left_out, 'warn-mode flag is', 'warn-mode flags are')} not counted by outcome`);
  }
  if (l.days_dropped) out.push(`${plural(l.days_dropped, 'older day is', 'older days are')} no longer kept`);
  return out;
}

const LEAK_HEADS = ['day (UTC)', 'agent', 'work messages', 'untyped', 'not judged', 'break-glass', 'off-bus calls'];

// The newest `n` days, one line per agent with anything to show, then the day's sum.
function leakRows(l, n) {
  const off = (c) => (c.direct_memory ?? 0) + (c.direct_council ?? 0);
  const cells = (c) => [String(c.work), String(c.untyped), String(c.unjudged), String(c.break_glass ?? 0), String(off(c))];
  const rows = [];
  for (const d of l.days.slice(0, n)) {
    const day = dayText(d.day);
    for (const a of d.agents) {
      if (a.work || a.unjudged || a.break_glass || off(a)) rows.push([day, a.agent, ...cells(a)]);
    }
    rows.push([day, 'all agents', ...cells(d)]);
  }
  return rows;
}

/* asks:end */

async function loadViews() {
  if (EXPORT) return;
  // An older console has no /api/views: every plugin then counts as on.
  state.views = await api('/api/views').catch(() => null);
}

function renderPlaces() {
  const bar = $('places');
  bar.textContent = '';
  const here = placeOf(state.tab);
  for (const p of PLACES) {
    const tabs = placeTabs(p.place, state.views);
    if (!tabs.length) continue;
    const b = el('button', null, p.label);
    b.setAttribute('role', 'tab');
    b.setAttribute('aria-selected', String(p.place === here));
    b.addEventListener('click', () => selectTab(p.place === here ? state.tab : tabs[0]));
    bar.appendChild(b);
  }
  const shown = new Set(placeTabs(here, state.views));
  for (const b of $('tabs').querySelectorAll('button')) b.hidden = !shown.has(b.dataset.tab);
}

async function loadAsks() {
  try {
    state.asks = await api('/api/asks');
    state.asksErr = null;
  } catch (e) {
    state.asksErr = e;
  }
  renderAskPicker();
  loadLeakage();
}

async function loadLeakage() {
  const box = $('leakage');
  let l;
  try {
    l = await api('/api/leakage');
  } catch (e) {
    box.textContent = ''; // an older console has no such route: show nothing, not an error
    return;
  }
  box.textContent = '';
  const c = card('Leakage: work off the typed path');
  c.appendChild(el('div', 'dim', 'counts from verified ledger entries and their labels; no body is read'));
  for (const line of leakageLines(l)) c.appendChild(el('div', null, line));
  const rows = leakRows(l, 14);
  if (rows.length) {
    const table = el('table');
    table.appendChild(tr(...LEAK_HEADS.map((h) => el('th', null, h))));
    for (const r of rows) {
      const line = tr(...r.map((text) => td(text)));
      if (r[1] === 'all agents') line.className = 'sum';
      table.appendChild(line);
    }
    c.appendChild(table);
  }
  box.appendChild(c);
}

function renderAskPicker() {
  const list = $('ask-list');
  list.textContent = '';
  $('ask-list-banner').textContent = '';
  const a = state.asks;
  if (!a) {
    if (state.asksErr) banner('ask-list-banner', 'bad', 'the ask list could not be read', [state.asksErr.message]);
    return;
  }
  banner('ask-list-banner', a.source === 'none' ? 'warn' : 'info', asksSourceText(a), [
    ...skippedLines(a),
    a.refresh_error ? `the counts are not current: ${a.refresh_error.code}: ${a.refresh_error.detail}` : null,
  ]);
  const rows = pickAsks(a.asks, $('ask-search').value, $('ask-closed').checked);
  if (!rows.length && a.asks.length) list.appendChild(el('div', 'dim', 'no ask matches every word'));
  const table = el('table');
  for (const r of rows) {
    const row = tr(
      td(r.id),
      td(askTitleText(r), r.listed === false ? 'dim' : null), // text only: a title is never HTML
      td(r.status, r.open ? null : 'dim'),
      td(r.owner, 'dim'),
      td(askTrafficText(r), 'dim'),
      r.last ? whenCell(r.last) : td(''),
    );
    row.className = `pick${r.id === state.askId ? ' picked' : ''}`;
    row.addEventListener('click', () => openAsk(r.id));
    table.appendChild(row);
  }
  list.appendChild(table);
}

async function openAsk(id) {
  state.askId = id;
  renderAskPicker();
  await loadAsk();
}

async function loadAsk() {
  if (!state.askId) return;
  const id = state.askId;
  try {
    const answer = await api(`/api/ask?id=${encodeURIComponent(id)}`);
    if (state.askId !== id) return; // another ask was picked while this one was in flight
    state.ask = answer;
    state.askErr = null;
  } catch (e) {
    if (state.askId !== id) return;
    // A failed read of a different ask clears the view: one ask's answer under another's name
    // would show the wrong thing. A failed refresh of the same ask keeps it, and says so.
    if (state.ask && state.ask.ask.id !== id) state.ask = null;
    state.askErr = e;
  }
  renderAsk();
}

function renderAsk() {
  const body = $('ask-body');
  body.textContent = '';
  $('ask-banner').textContent = '';
  $('ask-receipt').textContent = '';
  const a = state.ask;
  if (!a) {
    if (state.askErr) banner('ask-banner', 'bad', `${state.askId} could not be read`, [state.askErr.message]);
    return;
  }
  overviewReceipt(a, 'ask-receipt');
  if (state.askErr) banner('ask-banner', 'warn', staleText(state.askErr), []);
  const head = el('div', 'card');
  head.appendChild(el('h3', null, `${a.ask.id} · ${a.listed ? a.ask.title : 'not in the ask list (id only)'}`));
  head.appendChild(el('div', 'dim', `${a.ask.status} · owner ${a.ask.owner} · from verified ledger metadata only; no body is read`));
  for (const line of askGapLines(a)) head.appendChild(el('div', 'dim', line));
  body.appendChild(head);
  if (a.measure) renderMeasure(a, body); // an older console sends none

  if (!a.trails.length) {
    body.appendChild(el('div', 'banner info',
      a.unseen_txns.length
        ? 'none of the transactions mapped to this ask has a send in the folded ledger yet'
        : 'no transaction is mapped to this ask yet, so there is nothing to draw: not "nobody talked"'));
    return;
  }

  const wait = card('Waiting on');
  if (!a.waiting_on.length) {
    wait.appendChild(el('div', 'dim', 'nothing sent in these transactions is waiting to be collected or acked'));
  } else {
    for (const w of a.waiting_on) {
      const line = el('div', null, waitingText(w));
      if (w.since) line.appendChild(withUtc(el('span', 'dim', ` since ${when(w.since)}`), w.since));
      wait.appendChild(line);
    }
    wait.appendChild(el('div', 'dim', 'inferred from deliver and ack entries: an agent may have answered off the bus'));
  }
  body.appendChild(wait);

  const pic = card('Who talked to whom');
  pic.appendChild(askDiagram(a.edges));
  body.appendChild(pic);

  const tl = card('Timeline');
  const table = el('table');
  table.appendChild(tr(...['when', 'from', 'to', 'transaction', 'step', 'outcome', 'waiting', 'ledger'].map((h) => el('th', null, h))));
  for (const s of askTimeline(a)) {
    const txn = td(short(s.txn, 12), 'dim');
    txn.title = s.txn;
    if (s.shared.length) txn.appendChild(el('span', 'pill', `shared with ${s.shared.join(', ')}`));
    const go = el('button', null, `#${s.index}`);
    go.title = 'open this entry in the Ledger, where it is verified';
    go.addEventListener('click', () => {
      selectTab('ledger');
      $('from').value = String(s.index);
      $('count').value = '1';
      loadLedger(s.index, 1);
    });
    const cell = el('td');
    cell.appendChild(go);
    table.appendChild(tr(
      whenCell(s.at), td(s.from), td(s.to), txn, td(s.step ?? '', 'dim'),
      td(s.outcome, s.outcome === 'ok' ? 'dim' : 'v-bad'),
      td(s.waiting ? WAITING_WORDS[s.waiting] : '', s.waiting ? 'v-unknown' : null), cell,
    ));
  }
  tl.appendChild(table);
  body.appendChild(tl);
}

function renderMeasure(a, body) {
  const m = a.measure;
  const box = card('Measure');
  box.appendChild(el('div', 'dim', 'from the labels and ledger entries of messages that name this ask; no body is read'));
  for (const line of measureNotes(a)) box.appendChild(el('div', 'warn', line));
  if (m.total.messages) {
    const table = el('table');
    table.appendChild(tr(...MEASURE_HEADS.map((h) => el('th', null, h))));
    for (const row of measureRows(m)) table.appendChild(tr(...row.map((text) => td(text))));
    box.appendChild(table);
    if (m.total.first_sent) {
      const span = el('div', 'dim', 'first send ');
      span.appendChild(withUtc(el('span', null, when(m.total.first_sent)), m.total.first_sent));
      span.appendChild(document.createTextNode(', last send '));
      span.appendChild(withUtc(el('span', null, when(m.total.last_sent)), m.total.last_sent));
      box.appendChild(span);
    }
  }
  const tokens = el('div', m.tokens ? null : 'dim', tokensText(m.tokens));
  if (m.tokens) tokens.appendChild(withUtc(el('span', 'dim', ` as of ${when(m.tokens.as_of)}`), m.tokens.as_of));
  box.appendChild(tokens);
  for (const text of tokenAgentLines(m.tokens)) box.appendChild(el('div', 'dim', text));
  body.appendChild(box);

  const stuck = card('Stuck');
  if (!m.stuck.length) {
    stuck.appendChild(el('div', 'dim', m.total.messages ? 'no message of this ask is stuck' : 'nothing to judge yet'));
  } else {
    for (const s of m.stuck) {
      const line = el('div', 'warn', stuckText(s));
      if (s.since) line.appendChild(withUtc(el('span', 'dim', ` since ${when(s.since)}`), s.since));
      line.title = s.msg;
      stuck.appendChild(line);
    }
  }
  body.appendChild(stuck);
}

// The edges as a drawing: agents on a circle, a line per pair, its width and label the count.
function askDiagram(edges) {
  const NS = 'http://www.w3.org/2000/svg';
  const size = 420;
  const pos = circleLayout(edges, size);
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
  svg.setAttribute('class', 'ask-diagram');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', edges.map((e) => `${e.from} to ${e.to}: ${e.count}`).join('; '));
  const add = (tag, attrs, text) => {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
    if (text !== undefined) n.textContent = text;
    svg.appendChild(n);
    return n;
  };
  const marker = add('defs', {}).appendChild(document.createElementNS(NS, 'marker'));
  for (const [k, v] of Object.entries({ id: 'ask-arrow', viewBox: '0 0 10 10', refX: 16, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' })) {
    marker.setAttribute(k, String(v));
  }
  marker.appendChild(document.createElementNS(NS, 'path')).setAttribute('d', 'M 0 0 L 10 5 L 0 10 z');
  const max = Math.max(...edges.map((e) => e.count), 1);
  for (const e of edges) {
    const a = pos.get(e.from);
    const b = pos.get(e.to);
    // Two directions of one pair are drawn a little apart so both counts read.
    const dx = b.y - a.y;
    const dy = a.x - b.x;
    const len = Math.hypot(dx, dy) || 1;
    const off = e.from < e.to ? 4 : -4;
    const [ox, oy] = [(dx / len) * off, (dy / len) * off];
    add('line', {
      x1: a.x + ox, y1: a.y + oy, x2: b.x + ox, y2: b.y + oy,
      class: 'edge', 'marker-end': 'url(#ask-arrow)', 'stroke-width': 1 + Math.round((4 * e.count) / max),
    }).appendChild(document.createElementNS(NS, 'title')).textContent = `${e.from} → ${e.to}: ${e.count}`;
    add('text', { x: (a.x + b.x) / 2 + ox * 3, y: (a.y + b.y) / 2 + oy * 3, class: 'edge-n' }, String(e.count));
  }
  for (const [name, p] of pos) {
    add('circle', { cx: p.x, cy: p.y, r: 6, class: 'node' });
    add('text', { x: p.x, y: p.y - 12, class: 'node-name' }, name);
  }
  return svg;
}

const reelsFilter = () => {
  const ask = askId($('reels-ask').value);
  return { agent: $('reels-agent').value, ask, windowS: $('reels-window').value };
};

async function loadReels() {
  const f = reelsFilter();
  if (!f.ask.ok) {
    state.reels = null;
    state.reelsErr = new Error(`"${f.ask.value}" is not an ask id: A- and 1 to 5 digits, such as A-501`);
    renderReels();
    return;
  }
  const path = reelsQuery({ agent: f.agent, ask: f.ask.value, windowS: f.windowS }, Math.floor(Date.now() / 1000));
  // A failed read clears the reel: an old answer under new filters would show the wrong thing.
  try {
    state.reels = await api(path);
    state.reelsErr = null;
  } catch (e) {
    state.reels = null;
    state.reelsErr = e;
  }
  renderReels();
}

function renderReels() {
  const list = $('reels-list');
  list.textContent = '';
  $('reels-summary').textContent = '';
  $('reels-banner').textContent = '';
  const a = state.reels;
  if (!a) {
    if (state.reelsErr) banner('reels-banner', 'bad', 'the reels could not be read', [state.reelsErr.message]);
    return;
  }
  banner('reels-banner', a.source === 'none' ? 'warn' : 'info', reelsSourceText(a), []);
  for (const line of reelsSummary(a)) $('reels-summary').appendChild(el('div', null, line));
  for (const c of a.conversations) list.appendChild(conversationCard(c));
}

function conversationCard(c) {
  const card = el('div', 'reel card');
  const head = el('div', 'hd', `transaction ${short(c.txn, 12)} · ${c.agents.join(', ')} · `);
  const span = el('span', null, when(c.first_at));
  withUtc(span, c.first_at);
  head.appendChild(span);
  head.title = c.txn;
  card.appendChild(head);
  for (const m of c.messages) {
    const row = el('div', 'reel-msg');
    const meta = el('div', 'reel-meta');
    const t = el('span', 'dim', when(m.at));
    withUtc(t, m.at);
    meta.append(t, el('span', null, ` ${m.from} → ${m.to} `), el('span', 'dim', `${m.kind} · step ${m.step}`));
    meta.title = m.msg_id;
    row.appendChild(meta);
    if (m.sealed) {
      row.appendChild(el('div', 'reel-sealed dim', SEALED_TEXT));
    } else {
      // Untrusted text: textContent only, in a fenced block, never HTML or markdown.
      row.appendChild(el('div', 'reel-fence-label dim', `untrusted text from ${m.from}`));
      row.appendChild(el('pre', 'reel-body', m.body));
    }
    card.appendChild(row);
  }
  return card;
}

function saveReels(kind) {
  if (!state.reels) return;
  const rows = reelsRows(state.reels, when);
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  const [text, type] = kind === 'csv'
    ? [reelsCsv(rows), 'text/csv']
    : [`${JSON.stringify(rows, null, 2)}\n`, 'application/json'];
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el('a');
  a.href = url;
  a.download = `reels-${stamp}.${kind}`;
  a.click();
  // Revoked a moment later: revoking in the same tick can cancel the download in some browsers.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* Polling is a deliberate choice of the dullest thing that works: ask for the size, and only
   re-read the page when it has actually changed. No op is called that could write. */
function startFollowing() {
  if (state.timer) clearInterval(state.timer);
  if (EXPORT) return;
  state.timer = setInterval(followOnce, 5000);
}

/* One refresh: the panel on show, then the health step. Each is on its own, so the health step
   runs whatever the panel did (drawPanel above). */
async function followOnce() {
  if (!$('live').checked || state.tab === 'envelope') return;
  if (state.tab === 'overview') await drawPanel('overview', loadOverview);
  if (state.tab === 'security') await drawPanel('security', loadSecurity);
  if (state.tab === 'calls') await drawPanel('calls', loadCalls);
  if (state.tab === 'run') await drawPanel('run', loadRun);
  if (state.tab === 'spaces') await drawPanel('spaces', loadSpaces);
  if (state.tab === 'factory') await drawPanel('factory', loadFactory);
  if (state.tab === 'ask') {
    await drawPanel('asks', loadAsks);
    await drawPanel('ask', loadAsk);
  }
  try {
    const h = await api('/api/health');
    const grew = state.health && h.ledger_size !== state.health.ledger_size;
    state.health = h;
    renderPins();
    if (grew && h.ledger_size) {
      const count = Math.min(Number($('count').value) || 256, state.pins.max_page);
      const from = Math.max(0, h.ledger_size - count);
      $('from').value = String(from);
      await loadLedger(from, count);
    }
  } catch { /* a proxy that is briefly away is not an event worth painting */ }
}

async function boot() {
  selectTab('overview');
  for (const b of $('tabs').querySelectorAll('button')) {
    b.addEventListener('click', () => selectTab(b.dataset.tab));
  }
  renderAbout();
  try {
    state.pins = await api('/api/pins');
    state.verifier = await loadVerifier();
    await loadViews();
    renderPlaces();
  } catch (e) {
    document.querySelector('main').prepend(
      (() => {
        const b = el('div', 'banner bad');
        b.appendChild(el('div', 'hd bad', 'the console could not start'));
        b.appendChild(el('div', null, e.message));
        return b;
      })(),
    );
    return;
  }
  state.health = EXPORT ? EXPORT.api['/api/health'] : await api('/api/health').catch(() => null);
  // A console build without this endpoint, or an export, simply has no expected roster. That is a
  // missing list, not a failure, and the Roster tab says which it is.
  state.expected = EXPORT
    ? EXPORT.api['/api/expected'] || null
    : await api('/api/expected').catch(() => null);
  renderPins();
  $('overview-smoke').addEventListener('change', (ev) => {
    state.ovSmoke = ev.target.checked;
    loadOverview();
  });
  if (EXPORT) loadOverview();

  $('load').addEventListener('click', () => loadLedger(Number($('from').value), Number($('count').value)));
  $('prev').addEventListener('click', () => {
    const c = Number($('count').value) || 256;
    const f = Math.max(0, (state.page ? state.page.from : 0) - c);
    $('from').value = String(f);
    loadLedger(f, c);
  });
  $('next').addEventListener('click', () => {
    const c = Number($('count').value) || 256;
    const f = state.page ? state.page.to : 0;
    $('from').value = String(f);
    loadLedger(f, c);
  });
  $('head').addEventListener('click', () => {
    const c = Number($('count').value) || 256;
    const size = (state.health && state.health.ledger_size) || (state.page && state.page.size) || 0;
    const f = Math.max(0, size - c);
    $('from').value = String(f);
    loadLedger(f, c);
  });
  for (const id of ['traffic-hide-smoke', 'ledger-hide-smoke']) {
    $(id).addEventListener('change', (ev) => {
      state.hideSmoke = ev.target.checked;
      $('traffic-hide-smoke').checked = state.hideSmoke;
      $('ledger-hide-smoke').checked = state.hideSmoke;
      if (state.verdict) {
        renderTraffic();
        renderLedger();
      }
    });
  }

  $('ledger-fold-acks').addEventListener('change', (ev) => {
    state.foldAcks = ev.target.checked;
    if (state.verdict) renderLedger();
  });

  $('subject-go').addEventListener('click', loadSubject);
  $('perm-go').addEventListener('click', loadPermissions);
  for (const id of ['perm-path', 'perm-identity']) {
    $(id).addEventListener('keydown', (e) => { if (e.key === 'Enter') loadPermissions(); });
  }
  $('subject').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadSubject(); });
  $('envelope-go').addEventListener('click', checkEnvelope);
  $('reels-apply').addEventListener('click', loadReels);
  $('reels-ask').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadReels(); });
  $('reels-agent').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadReels(); });
  $('reels-json').addEventListener('click', () => saveReels('json'));
  $('reels-csv').addEventListener('click', () => saveReels('csv'));
  $('ask-search').addEventListener('input', renderAskPicker);
  $('ask-closed').addEventListener('change', renderAskPicker);

  const size = (state.health && state.health.ledger_size) || 0;
  const c = Math.min(256, state.pins.max_page);
  const from = Math.max(0, size - c);
  $('from').value = String(from);
  $('count').value = String(c);
  await loadLedger(from, c);
  startFollowing();
}

boot();
