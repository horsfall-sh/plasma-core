// What A-258 asks of this page after findings 39 to 41 of the deep read (tests T13 to T15).
// Run: node console/web/test/a258-page.mjs   -- prints "a258-page: ok" and exits 0, or names
// every failing test and exits 1.
//
// Every test here loads the page whole, as it is shipped (page-dom.mjs), never a marked part:
// two parts that each pass alone can still break each other, and did (finding 40).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fixture, loadPage, tableRows } from './page-dom.mjs';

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
