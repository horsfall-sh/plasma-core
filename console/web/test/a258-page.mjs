// What A-258 asks of this page after findings 39 to 41 of the deep read (tests T13 to T15).
// T15's list of every green mark of the page is here too, above the tests.
// Run: node console/web/test/a258-page.mjs   -- prints "a258-page: ok" and exits 0, or names
// every failing test and exits 1.
//
// Every test here loads the page whole, as it is shipped (page-dom.mjs), never a marked part:
// two parts that each pass alone can still break each other, and did (finding 40).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Node, fixture, loadPage, tableRows } from './page-dom.mjs';

const APP = new URL('../app.js', import.meta.url);

// A fold as the console serves it with every answer: caught up, nothing in doubt.
const fold = (over) => ({
  folded: 10, next: 10, size: 10, refused: 0, unknown: 0, unattributed: 0, owner_channel: 0,
  chain_ok: true, behind: 0, ledger_changed: null, ...over,
});

// Everything in `node` that reads as "checked and good". A banner is a box round its own head
// line, which carries the same class, so the box itself is left out.
const classes = (n) => String(n.className).split(' ');
const green = (node) =>
  [...node.byClass('ok').filter((n) => !classes(n).includes('banner')), ...node.byClass('v-ok')]
    .map((n) => n.textContent);

// ---- T15: the list of every green mark of this page -------------------------------------------
//
// Each mark names the one place in app.js that draws it (`site`), the check it stands on, a
// drawing in which that check passes (`holds`) and one in which it fails (`fails`). Both return
// the texts drawn green. The tests at the end of this file refuse a green place in app.js that
// is not on this list, and a mark that stays green when its check fails.

const PINS = {
  bus_id: 'bus', bus_url: 'http://bus', console_name: 'reader', ledger_pk: 'ab'.repeat(32),
  checkpoint_keys: [], witness_keys: [], max_page: 256,
};
const HEALTH = { bus_url: 'http://bus', bus: 'ok', detail: null, ledger_size: 10, version: '0', started: 1 };

// What a person sees green inside one screen. A screen whose fold is in doubt is drawn with no
// green at all: app.js marks the screen and style.css takes the colour away inside it.
const greenIn = (page, screen, ...nodes) => (page.$(screen).dataset.doubt ? [] : nodes.flatMap(green));

function pinsDrawn(bus) {
  const page = loadPage(APP, {}, ['renderPins']);
  page.state.pins = PINS;
  page.state.health = { ...HEALTH, bus };
  page.renderPins();
  return green(page.$('pins'));
}

// A window of one message from ann to bob: its send, then what `after` says happened to it.
// `good` is whether this page's verifier passed every entry of the window.
function ledgerScreen(good, after = ['deliver', 'ack']) {
  const page = loadPage(APP, {}, ['renderLedger', 'renderTraffic', 'trafficModel']);
  const entry = (ev, index) => ({
    index, ev, msg: 'm1', actor: index ? 'bob' : 'ann', peer: 'inbox:bob', ts: 1700000000 + index,
    txn: null, step: null, outcome: 'ok', count: null, labels: [], blen: null,
    verified: good, error: good ? null : 'the signature does not verify',
    prev_ok: index === 0 ? null : good,
  });
  const entries = ['send', ...after].map(entry);
  page.state.page = { from: 0, to: entries.length, size: entries.length };
  page.state.verdict = {
    error: null, chain_ok: good, head_hash_matches: null, unknown_count: 0,
    verified_count: good ? entries.length : 0, failed_count: good ? 0 : entries.length,
    entries, checkpoint: { present: false },
  };
  page.state.traffic = page.trafficModel(entries);
  page.state.foldAcks = false; // every entry keeps its own row, so every row mark is drawn
  return page;
}

function ledgerRows(good, after) {
  const page = ledgerScreen(good, after);
  page.renderLedger();
  return [...green(page.$('ledger-banner')), ...green(page.$('ledger-rows'))];
}

function traffic(good) {
  const page = ledgerScreen(good);
  page.renderTraffic();
  return [...green(page.$('traffic-banner')), ...green(page.$('traffic-rows'))];
}

function checkpoint(witnessed) {
  const page = loadPage(APP, {}, ['renderCheckpoint']);
  page.state.verdict = {
    checkpoint: {
      present: true, error: null, origin: 'bus', size: 3, root: 'ab'.repeat(32), signers: ['bus-key'],
      signed: true, witnessed, witnesses: witnessed ? [{ name: 'w1', ts: 1700000000 }] : [],
      root_matches: null,
    },
  };
  page.renderCheckpoint();
  return green(page.$('checkpoint-banner'));
}

function roster(good) {
  const page = loadPage(APP, {}, ['renderRoster']);
  page.state.expected = { configured: true, source: 'a file', expected: [{ name: 'quinn', note: 'an agent' }] };
  page.state.verdict = {
    entries: [{
      index: 0, ev: 'registry', labels: ['subject-quinn', 'op-enrol'], ts: 1700000000, actor: 'admin',
      verified: good, error: good ? null : 'the signature does not verify', prev_ok: null,
    }],
  };
  page.renderRoster();
  return green(page.$('expected-body'));
}

function receipt(over) {
  const page = loadPage(APP, {}, ['overviewReceipt']);
  page.overviewReceipt({ index: fold(over), refresh_error: null });
  return green(page.$('overview-banner'));
}

// The parallel-run screen, drawn whole from one answer with one caller that is clean and quiet.
function runScreen(over) {
  const page = loadPage(APP, {}, ['renderRun']);
  page.state.run = {
    index: fold(over), refresh_error: null, now: 1700000000, ready_to_close: true, blockers: [],
    callers_source: 'a list', old_door_as_of: null, old_door_window_s: 0, old_door_unit: 'calls',
    window_s: 60, old_door_limits: [], old_door_error: null,
    rows: [{
      caller: 'quinn', expected: true, moved: 'clean', old_door: { calls: 0 },
      new_door: {
        ok: 1, refused: 0, failed: 0, timed_out: 0, not_understood: 0, wrote_ok: 0, stuck: 0,
        last_ok: 1700000000,
      },
    }],
  };
  page.renderRun();
  return greenIn(page, 'tab-run', page.$('run-cards'), page.$('run-tables'));
}

// One cell of a reader screen, worded by the page and put under that screen's receipt. The Calls
// and Spaces screens have no served fixture yet, so their marks are drawn this way and not whole.
function cell(screen, place, over, words) {
  const page = loadPage(APP, {}, ['overviewReceipt', 'worded', 'outcomeText', 'chainText']);
  page.overviewReceipt({ index: fold(over), refresh_error: null }, place);
  const box = new Node('div');
  box.appendChild(page.worded(words(page)));
  return greenIn(page, screen, box);
}
const answered = (over) => cell('tab-calls', 'calls-banner', over, (p) => p.outcomeText('ok', 'read'));
const whole = (over) => cell('tab-spaces', 'spaces-banner', over,
  (p) => p.chainText({ findings: [], not_held: 0, versions: 1 }));

const CHANGED = { ledger_changed: 9 };
const FOLD = 'the console\'s fold of the signed ledger, verified whole';
const WHEN_FOLD = 'the ledger changed behind the fold';
const WHEN_WINDOW = 'no entry of the window verified';

const MARKS = [
  { mark: 'bus ok', site: "h.bus === 'ok' ? 'ok'",
    stands_on: 'the reader asked the bus for its health and was answered',
    when: 'the reader could not reach the bus', holds: () => pinsDrawn('ok'), fails: () => pinsDrawn('down') },
  { mark: '✓✓ acked', site: "'✓✓ acked'",
    stands_on: 'an ack entry that verified here', when: WHEN_WINDOW,
    holds: () => ledgerRows(true), fails: () => ledgerRows(false) },
  { mark: '✓ collected', site: "'✓ collected'",
    stands_on: 'a deliver entry that verified here', when: WHEN_WINDOW,
    holds: () => ledgerRows(true, ['deliver']), fails: () => ledgerRows(false, ['deliver']) },
  { mark: 'all 3 entries on screen verified', site: "v.head_hash_matches === false ? 'bad' : 'ok'",
    stands_on: 'every signature and chain link of the window, checked in this page', when: WHEN_WINDOW,
    holds: () => ledgerRows(true), fails: () => ledgerRows(false) },
  { mark: '✓ verified', site: "'✓ verified'",
    stands_on: 'this entry\'s signature, checked in this page', when: WHEN_WINDOW,
    holds: () => ledgerRows(true), fails: () => ledgerRows(false) },
  { mark: '✓', site: "el('span', 'v-ok', '✓')",
    stands_on: 'this entry\'s link to the one before it, checked in this page', when: WHEN_WINDOW,
    holds: () => ledgerRows(true), fails: () => ledgerRows(false) },
  { mark: 'ok', site: "trustedEntry(e) ? 'v-ok' : 'dim'",
    stands_on: 'the outcome word of an entry that verified here', when: WHEN_WINDOW,
    holds: () => ledgerRows(true), fails: () => ledgerRows(false) },
  { mark: 'every message in this window was collected', site: "'every message in this window was collected'",
    stands_on: 'a window that verified whole, with a pickup for every send in it', when: WHEN_WINDOW,
    holds: () => traffic(true), fails: () => traffic(false) },
  { mark: '0', site: "whole ? 'v-ok' : 'dim'",
    stands_on: 'a window that verified whole, with nothing of this pair left waiting', when: WHEN_WINDOW,
    holds: () => traffic(true), fails: () => traffic(false) },
  { mark: 'checkpoint witnessed', site: "'checkpoint witnessed'",
    stands_on: 'a witness cosignature on the note, checked in this page',
    when: 'no witness cosigned the note', holds: () => checkpoint(true), fails: () => checkpoint(false) },
  { mark: '✓ enrolled', site: "'✓ enrolled'",
    stands_on: 'a registry entry for the name that verified here',
    when: 'the registry entry did not verify', holds: () => roster(true), fails: () => roster(false) },
  { mark: 'up to date, chain verified', site: "'up to date, chain verified'",
    stands_on: FOLD, when: 'the chain of the fold did not verify',
    holds: () => receipt({}), fails: () => receipt({ chain_ok: false }) },
  { mark: 'answered', site: "['v-ok', 'answered']",
    stands_on: FOLD, when: WHEN_FOLD, holds: () => answered({}), fails: () => answered(CHANGED) },
  { mark: 'clean on the new door', site: "['v-ok', 'clean on the new door']",
    stands_on: FOLD, when: WHEN_FOLD, holds: () => runScreen({}), fails: () => runScreen(CHANGED) },
  { mark: 'quiet', site: "['v-ok', 'quiet']",
    stands_on: FOLD, when: WHEN_FOLD, holds: () => runScreen({}), fails: () => runScreen(CHANGED) },
  { mark: 'nothing here says no', site: "'ov-big v-ok'",
    stands_on: FOLD, when: WHEN_FOLD, holds: () => runScreen({}), fails: () => runScreen(CHANGED) },
  { mark: 'whole', site: "['v-ok', 'whole']",
    stands_on: FOLD, when: WHEN_FOLD, holds: () => whole({}), fails: () => whole(CHANGED) },
];

const tests = {
  'T13: counts from before a change of the ledger are never under the green line'() {
    const page = loadPage(APP, {}, ['overviewReceipt']);
    page.overviewReceipt({ index: fold({ ledger_changed: 9 }), refresh_error: null });
    const box = page.$('overview-banner');
    assert.deepEqual(green(box), [], 'the ledger changed behind the fold and the line is still green');
    assert.ok(box.textContent.includes('the ledger changed behind entry 9'), box.textContent);
    assert.ok(box.textContent.includes('from before the change'), box.textContent);
  },

  'T13: a ledger with no entry yet reads so, with no count and nothing green'() {
    const page = loadPage(APP, {}, ['overviewReceipt']);
    page.overviewReceipt({ index: fold({ folded: 0, next: 0, size: 0 }), refresh_error: null });
    const box = page.$('overview-banner');
    assert.deepEqual(green(box), [], 'nothing was read, so nothing was verified');
    assert.ok(box.textContent.includes('the ledger has no entry yet'), box.textContent);
    assert.ok(!/folded/.test(box.textContent), `a count is shown: ${box.textContent}`);
  },

  'T13: an unchanged ledger that is caught up keeps its green line'() {
    const page = loadPage(APP, {}, ['overviewReceipt']);
    page.overviewReceipt({ index: fold(), refresh_error: null });
    assert.deepEqual(green(page.$('overview-banner')), ['up to date, chain verified']);
  },

  'T14: no top-level name of the page is declared twice'() {
    // In a plain script the later of two functions with one name wins without a word. Read as
    // a module the same text is refused by the parser, so no list of names is kept here.
    const dir = mkdtempSync(join(tmpdir(), 'a258-page-'));
    try {
      const copy = join(dir, 'app-as-module.mjs');
      copyFileSync(fileURLToPath(APP), copy);
      const r = spawnSync(process.execPath, ['--check', copy], { encoding: 'utf8' });
      const said = String(r.stderr).split('\n').slice(0, 6).join('\n');
      assert.equal(r.status, 0, `app.js declares a top-level name twice, or does not parse:\n${said}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },

  async 'T14: with agents in the ledger the Factory screen draws its four day tables'() {
    const served = fixture('factory.json');
    assert.ok(served.agents && served.agents.length >= 1, 'the fixture names no agent');
    assert.deepEqual(served.doubts, [], 'the fixture is in doubt, so no table would be drawn');
    const page = loadPage(APP, { '/api/factory': { status: 200, body: served } }, ['loadFactory']);
    await page.loadFactory();
    const cards = page.$('factory-tables').byClass('card');
    const names = served.agents.map((a) => a.name);
    for (const title of ['K1 pickup', 'Ack time', 'K4 load', 'K8 delivery faults']) {
      const card = cards.find((c) => c.all('h3')[0].textContent.startsWith(title));
      assert.ok(card, `no "${title}" table on the Factory screen`);
      const rows = tableRows(card.all('table')[0]);
      assert.equal(rows[0][0], 'agent', title);
      assert.ok(rows[0].length >= 1 + served.days.length, `${title}: a day column is missing`);
      assert.deepEqual(rows.slice(1).map((r) => r[0]), names, `${title}: one row per agent`);
      for (const r of rows.slice(1)) assert.ok(r.slice(1).every((c) => c !== ''), `${title}: an empty cell`);
    }
  },

  async 'T14: a panel that cannot be drawn says so in its place, and the refresh goes on'() {
    // The Factory answer is made to fail on purpose: it carries no fold state, and the first
    // thing every screen draws is its receipt from that state.
    const pins = {
      bus_id: 'bus', bus_url: 'http://bus', console_name: 'reader', ledger_pk: 'ab'.repeat(32),
      checkpoint_keys: [], witness_keys: [], max_page: 256,
    };
    const health = { bus_url: 'http://bus', bus: 'ok', detail: null, ledger_size: 10, version: '0', started: 1 };
    const page = loadPage(APP, {
      '/api/factory': { status: 200, body: { index: null, refresh_error: null } },
      '/api/health': { status: 200, body: health },
    }, ['followOnce']);
    page.state.pins = pins;
    page.state.health = health;
    page.state.tab = 'factory';
    page.$('live').checked = true;
    for (const round of [1, 2]) {
      await page.followOnce();
      const place = page.$('factory-banner');
      assert.ok(place.textContent.includes('this panel could not be drawn'), `round ${round}: ${place.textContent}`);
      assert.match(place.textContent, /at \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/, 'the place says when');
      assert.deepEqual(green(place), [], 'a panel that could not be drawn shows nothing green');
      assert.deepEqual(page.asked, Array(round).fill(['/api/factory', '/api/health']).flat(),
        `round ${round}: the health step did not run after the panel that failed`);
    }
    assert.ok(page.$('pins').textContent.includes('10 entries'), 'the health step drew what it read');
  },

  async 'T15: a proof this page did not check is never green on the Subject screen'() {
    // The proof is served with one hash of its path changed. Nothing on this page checks a
    // proof, so right or wrong it may only read "served, not checked".
    const view = {
      subject: 'quinn',
      entries: ['ab'.repeat(60)],
      proofs: [{ index: 3, size: 8, path: ['00'.repeat(32), 'ff'.repeat(32), '11'.repeat(32)], leaf: '22'.repeat(32) }],
      note: 'a checkpoint note',
    };
    const page = loadPage(APP, { '/api/registry?subject=quinn': { status: 200, body: view } }, ['loadSubject']);
    page.$('subject').value = 'quinn';
    await page.loadSubject();
    const body = page.$('subject-body');
    assert.deepEqual(green(body), [], 'an unchecked proof is shown green');
    assert.ok(!body.textContent.includes('✓'), `a tick stands on an unchecked proof: ${body.textContent}`);
    assert.ok(body.textContent.includes('served, not checked'), body.textContent);
    assert.ok(body.textContent.includes('leaf 3 of 8'), 'the proof is still shown, as served');
  },

  'T15: the About screen says of registry reads only what the page does'() {
    const page = loadPage(APP, {}, ['renderAbout']);
    page.renderAbout();
    const card = page.$('about-body').byClass('card')
      .find((c) => c.all('h3')[0].textContent === 'It verifies, it does not trust');
    assert.ok(card, 'the About card on verifying is gone');
    const text = card.all('p')[0].textContent;
    assert.ok(!/ledger, registry and envelope reads[^.]*\. This page checks the signatures/.test(text),
      'the About text still says this page checks the signatures of registry and envelope reads');
    assert.match(text, /registry[^.]*served, not checked/i);
  },

  'T15: a screen whose fold is in doubt is marked, and the mark goes when the doubt does'() {
    const page = loadPage(APP, {}, ['overviewReceipt']);
    const draw = (over) => page.overviewReceipt({ index: fold(over), refresh_error: null }, 'calls-banner');
    draw({ ledger_changed: 9 });
    assert.equal(page.$('tab-calls').dataset.doubt, 'changed');
    draw({ chain_ok: false });
    assert.equal(page.$('tab-calls').dataset.doubt, 'chain');
    draw({});
    assert.equal(page.$('tab-calls').dataset.doubt, undefined, 'the doubt is gone and the screen is still marked');
    // The mark does nothing by itself: the style sheet takes the green away inside a marked screen.
    const css = readFileSync(new URL('../style.css', import.meta.url), 'utf8');
    for (const sel of ['.v-ok', '.pill.ok', '.banner .hd.ok', '.banner.ok']) {
      assert.ok(css.includes(`section[data-doubt] ${sel}`), `style.css leaves ${sel} green on a screen in doubt`);
    }
  },

  'T15: every place the page can draw green is on the list, and the list holds nothing else'() {
    // A green class in the page's code is the text 'ok' or v-ok, outside a comparison.
    const sites = readFileSync(APP, 'utf8').split('\n').map((l) => l.trim())
      .filter((l) => !/^(\/\/|\/\*|\*)/.test(l))
      .filter((l) => /'ok'|v-ok/.test(l.replace(/[!=]==\s*'ok'/g, '')));
    for (const line of sites) {
      const owners = MARKS.filter((m) => line.includes(m.site));
      assert.equal(owners.length, 1, `a green mark that is not on the list, or is on it twice: ${line}`);
    }
    for (const m of MARKS) {
      const n = sites.filter((l) => l.includes(m.site)).length;
      assert.equal(n, 1, `the list names "${m.mark}", which the page draws at ${n} places`);
    }
    // Green is the colour of these classes and of no other, and nothing in the markup is green
    // before the script has checked anything.
    const css = readFileSync(new URL('../style.css', import.meta.url), 'utf8');
    const greenRules = css.split('\n').filter((l) => l.includes('var(--ok)')).map((l) => l.split('{')[0].trim());
    assert.deepEqual(greenRules, ['.pill.ok', '.banner.ok', '.banner .hd.ok', '.v-ok']);
    const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    assert.ok(!/class="[^"]*\b(v-ok|ok)\b/.test(html), 'index.html holds a mark that is green before any check ran');
  },

  'T15: each green mark on the list is green when its check passes and not when it fails'() {
    for (const m of MARKS) {
      const good = m.holds();
      assert.ok(good.includes(m.mark),
        `"${m.mark}": not drawn green when its check passes, so this test could not see it fail (green: ${good.join(' | ')})`);
      const bad = m.fails();
      assert.ok(!bad.includes(m.mark),
        `"${m.mark}" is still green when ${m.when} (it stands on: ${m.stands_on})`);
    }
  },

  'T15: the outcome word of a row and the answer to a permissions question are not green unchecked'() {
    const page = loadPage(APP, {}, ['permissionsText']);
    // No field says this entry verified, so its word "ok" is the bus's alone.
    assert.equal(page.outcomeSpan({ ev: 'send', outcome: 'ok' }).className, 'dim');
    const t = page.permissionsText({
      identity: 'quinn', asked: 'ops/a', kind: 'path', allow: ['call'], methods: [], class: null,
      rules: [{ id: 'r1', effect: 'allow', pattern: 'ops/**', classes: [], via: '*' }],
      rules_not_understood: 0, items_not_understood: 0, more: false,
    });
    assert.equal(t.tone, 'info', 'an answer nobody checked is shown as checked');
    assert.equal(t.rules[0].tone, '');
    assert.ok(t.notes.some((n) => n.startsWith('Served, not checked')), t.notes.join(' | '));
  },
};

const failed = [];
for (const [name, fn] of Object.entries(tests)) {
  try {
    await fn();
  } catch (e) {
    failed.push(name);
    console.error(`FAILED: ${name}\n${e.stack || e}\n`);
  }
}
if (failed.length) {
  console.error(`a258-page: ${failed.length} of ${Object.keys(tests).length} tests failed`);
  process.exit(1);
}
console.log(`a258-page: ok (${Object.keys(tests).length} tests)`);
