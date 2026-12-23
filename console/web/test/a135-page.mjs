// The per-ask page on A-135, run on the JSON the console serves (A-135 cell 3).
// Run: node console/web/test/a135-page.mjs   -- prints "a135-page: ok" and exits 0, or throws.
//
// The files under fixtures/served/ are written by the console's own routes: the Rust test
// `served_shape` builds a ledger, calls the same functions the routes call, and fails when a
// file differs from what they answer. This test feeds those files to the real page code
// (page-dom.mjs) and reads what a person would see. So when the console is pointed at live
// data, the only thing that changes is where the JSON comes from.
//
// Times of day are not checked here: the page prints them in the reader's own time zone.
import assert from 'node:assert/strict';
import { fixture, loadPage, tableRows } from './page-dom.mjs';

const APP = new URL('../app.js', import.meta.url);

async function open(askFile, { id = 'A-135', listFile = 'asks.json', status = 200 } = {}) {
  const page = loadPage(APP, {
    '/api/asks': { status: 200, body: fixture(listFile) },
    '/api/leakage': { status: 200, body: fixture('leakage.json') },
    [`/api/ask?id=${id}`]: { status, body: fixture(askFile) },
  });
  await page.loadAsks();
  await new Promise((r) => setTimeout(r, 10)); // the leakage card loads beside the list
  await page.openAsk(id);
  return page;
}

// The cards of the one-ask view, by heading.
const cards = (page) =>
  Object.fromEntries(page.$('ask-body').byClass('card').map((c) => [c.all('h3')[0].textContent, c]));
// The lines of a card: its direct children's text, tables left out.
const lines = (card) => card.children.filter((c) => c.tagName !== 'table' && c.tagName !== 'h3').map((c) => c.textContent);
const measureTable = (page) => tableRows(cards(page).Measure.all('table')[0]);

const tests = {
  async 'a ledger row of a warn-mode summary reads warn, delivered, and never in the refusal colour'() {
    const page = loadPage(APP, {});
    const row = (ev, outcome) => page.outcomeSpan({ ev, outcome });
    for (const o of ['would_deny', 'would_hold']) {
      const s = row('deny_summary', o);
      assert.equal(s.textContent, `${o} (warn, delivered)`);
      assert.equal(s.className, 'v-unknown');
    }
    // A plain deny stays a refusal, even when its outcome word is a would_ one.
    assert.equal(row('deny', 'would_deny').className, 'v-bad');
    assert.equal(row('deny_summary', 'denied').className, 'v-bad');
    // Green only on an entry this page verified (A-258, finding 41).
    assert.equal(row('send', 'ok').className, 'dim');
    assert.equal(page.outcomeSpan({ ev: 'send', outcome: 'ok', verified: true, error: null, prev_ok: true }).className, 'v-ok');
    // The outcome is set as text: a crafted word is shown, never parsed.
    assert.equal(row('deny_summary', '<b>x</b>').children.length, 0);
  },
  async 'the page asks the console for the list, the leakage and the one ask, and nothing else'() {
    const page = await open('ask-a135.json');
    assert.deepEqual(page.asked, ['/api/asks', '/api/leakage', '/api/ask?id=A-135']);
  },

  async 'the Measure card shows A-135 cell by cell, then the whole ask'() {
    const rows = measureTable(await open('ask-a135.json'));
    assert.deepEqual(rows[0], ['cell', 'messages', 'size', 'to pickup', 'to ack', 'rounds', 'merged', 'live', 'commits']);
    assert.deepEqual(rows.slice(1).map((r) => r[0]), ['cell 1', 'cell 2', 'cell 3', 'no cell named', 'whole ask']);
    const by = Object.fromEntries(rows.slice(1).map((r) => [r[0], r.slice(1)]));
    assert.deepEqual(by['cell 1'], [
      '10, 1 flagged', '8.5 KiB',
      '30 s median, 3 min 20 s longest (10 of 10)',
      '1 min 0 s median, 10 min 10 s longest (10 of 10)',
      '2', '2 h 8 min after the first send', '2 h 33 min after the first send',
      '1a1a1a1a1a1a1a1a1a1a1a1a, 1b1b1b1b1b1b1b1b1b1b1b1b',
    ]);
    assert.deepEqual(by['cell 2'], [
      '10, 1 held, 1 flagged', '9.3 KiB',
      '28 s median, 5 min 0 s longest (10 of 10)',
      '52 s median, 25 min 0 s longest (10 of 10)',
      '2', '5 h 25 min after the first send', 'not seen',
      '2b2b2b2b2b2b2b2b2b2b2b2b, 2a2a2a2a2a2a2a2a2a2a2a2a',
    ]);
    // Cell 3 is the one still in flight: not every message is picked up or acked yet, and the
    // page says of how many the timing is true.
    assert.deepEqual(by['cell 3'], [
      '10', '11.4 KiB',
      '21 s median, 1 min 40 s longest (8 of 10)',
      '47 s median, 15 min 0 s longest (6 of 10)',
      '3', '8 h 33 min after the first send', 'not seen',
      '3a3a3a3a3a3a3a3a3a3a3a3a, 3b3b3b3b3b3b3b3b3b3b3b3b, 3c3c3c3c3c3c3c3c3c3c3c3c',
    ]);
    // A message that names the ask and no cell is shown apart, never folded into a cell.
    assert.deepEqual(by['no cell named'].slice(0, 2), ['2', '460 B']);
    assert.deepEqual(by['no cell named'].slice(4), ['not measured', 'not seen', 'not seen', 'none named']);
    assert.deepEqual(by['whole ask'].slice(0, 7), [
      '32, 1 held, 2 flagged', '29.7 KiB',
      '30 s median, 5 min 0 s longest (29 of 32)',
      '1 min 0 s median, 25 min 0 s longest (27 of 32)',
      '3', '2 h 8 min after the first send (3 results)', '2 h 33 min after the first send',
    ]);
  },

  async 'what is left out of the measure is said, not dropped'() {
    const notes = cards(await open('ask-a135.json')).Measure.byClass('warn').map((n) => n.textContent);
    assert.equal(notes.length, 2);
    assert.match(notes[0], /^1 merge or apply result was sent by someone other than the merge and apply role: claimed, not counted/);
    assert.match(notes[1], /^1 labelled send are not in any measure/);
  },

  async 'tokens: the total, then one line per agent, largest first'() {
    const all = lines(cards(await open('ask-a135.json')).Measure);
    const total = all.find((l) => l.startsWith('tokens:'));
    assert.match(total, /^tokens: 1701000 in, 240390 out, 11740000 cache read, 786000 cache write, from 8 running totals \(one per agent and model, as each agent reported its own\)/);
    const at = all.indexOf(total);
    assert.deepEqual(all.slice(at + 1), [
      'kyle: 412500 in, 61240 out, 3180000 cache read, 201000 cache write, from 1 model total',
      'kyra: 388000 in, 54900 out, 2750000 cache read, 187400 cache write, from 1 model total',
      'quinn: 369900 in, 56750 out, 2662000 cache read, 180600 cache write, from 2 model totals',
      'rachel: 233100 in, 28450 out, 1420000 cache read, 96300 cache write, from 1 model total',
      'mallory: 146800 in, 19300 out, 870000 cache read, 58200 cache write, from 1 model total',
      'gina: 98400 in, 12650 out, 540000 cache read, 37900 cache write, from 1 model total',
      'sara: 52300 in, 7100 out, 318000 cache read, 24600 cache write, from 1 model total',
    ]);
    // The agents' lines add up to the total the page prints.
    const sum = all.slice(at + 1).reduce((n, l) => n + Number(/: (\d+) in,/.exec(l)[1]), 0);
    assert.equal(sum, 1701000);
  },

  async 'the Stuck card names each stuck message and why, oldest first'() {
    const got = cards(await open('ask-a135.json')).Stuck.byClass('warn').map((n) => n.textContent.replace(/ since .*$/, ''));
    assert.deepEqual(got, [
      'quinn to mallory (request, cell 3): collected, never acked: the bus has flagged it',
      'quinn to sara (request, cell 3): not collected: the bus has flagged it',
      'mallory to kyra (fyi): dead: the bus gave up delivering it',
      'quinn to rachel (request, cell 3): past its ack time',
    ]);
  },

  async 'with no ask list, A-135 is still shown, by id only, and the page says which it is'() {
    const page = await open('ask-a135.json');
    assert.match(page.$('ask-list-banner').textContent, /^No ask list is configured\. This is not "no asks"/);
    const rows = tableRows(page.$('ask-list'));
    assert.deepEqual(rows.map((r) => r[0]), ['A-135', 'A-132']);
    assert.equal(rows[0][1], 'not in the ask list (id only)');
    const c = cards(page);
    assert.ok(c['A-135 · not in the ask list (id only)'], Object.keys(c).join(' | '));
    assert.deepEqual(Object.keys(c).slice(1), ['Measure', 'Stuck']);
    // No map, so no drawing: the page says so and does not show an empty one.
    assert.match(page.$('ask-body').byClass('banner').at(-1).textContent, /^no transaction is mapped to this ask yet, so there is nothing to draw: not "nobody talked"/);
    assert.match(page.$('ask-receipt').textContent, /up to date, chain verified.*folded 125 of 125 entries/);
    assert.equal(page.$('ask-banner').textContent, '');
  },

  async 'with the ask list and the map, the same measure gains the title, who is waited on and the timeline'() {
    const page = await open('ask-a135-listed.json', { listFile: 'asks-listed.json' });
    const rows = tableRows(page.$('ask-list'));
    assert.deepEqual(rows[0].slice(0, 5), ['A-135', 'Hook chain and measurement', 'building', 'kyle, quinn', '5 transactions, 49 messages']);
    assert.deepEqual(rows[1].slice(0, 5), ['A-132', 'Console consolidation', 'review', 'quinn', '2 transactions, 23 messages']);
    const c = cards(page);
    assert.deepEqual(Object.keys(c), ['A-135 · Hook chain and measurement', 'Measure', 'Stuck', 'Waiting on', 'Who talked to whom', 'Timeline']);
    assert.match(lines(c['A-135 · Hook chain and measurement']).join('\n'), /building · owner kyle, quinn[\s\S]*1 mapped transaction has no send in the folded ledger/);
    // The measure comes from labels, not from the map: the list changes nothing in it.
    assert.deepEqual(measureTable(page), measureTable(await open('ask-a135.json')));
    const waiting = lines(c['Waiting on']).map((l) => l.replace(/ since .*$/, ''));
    assert.deepEqual(waiting.slice(0, 3), ['gina: 1 message waiting', 'kyra: 1 message waiting', 'mallory: 2 messages waiting']);
    assert.equal(waiting.at(-1), 'inferred from deliver and ack entries: an agent may have answered off the bus');
    const timeline = tableRows(c.Timeline.all('table')[0]);
    assert.deepEqual(timeline[0], ['when', 'from', 'to', 'transaction', 'step', 'outcome', 'waiting', 'ledger']);
    assert.deepEqual(timeline[1].slice(1, 3), ['orchestrator', 'kyle']);
    assert.ok(timeline.some((r) => r[3].includes('shared with A-132')), 'a transaction shared with another ask is marked');
  },

  async 'when the console could not refresh, the page says the numbers are not current'() {
    const page = await open('ask-a135-stale.json');
    const t = page.$('ask-receipt').textContent;
    assert.match(t, /these numbers are not current/);
    assert.match(t, /bus_unreachable: ledger: the bus did not answer/);
    assert.match(t, /true of what was folded before that, and only of that/);
    assert.doesNotMatch(t, /chain verified/);
    // What was folded is still shown.
    assert.equal(measureTable(page).length, 6);
  },

  async 'an ask no message names yet reads "not measured", never zero'() {
    const page = await open('ask-a135-unmeasured.json', { listFile: 'asks-listed.json' });
    const c = cards(page);
    const m = lines(c.Measure);
    assert.ok(m.includes('no message names this ask in a label yet, so nothing is measured: not "no traffic"'), m.join('\n'));
    assert.ok(m.includes('tokens: not measured (no usage report names this ask yet)'));
    assert.equal(c.Measure.all('table').length, 0);
    assert.deepEqual(lines(c.Stuck), ['nothing to judge yet']);
  },

  async 'an id the console does not know is refused in words, with nothing drawn'() {
    const page = await open('ask-unknown.json', { id: 'A-999', status: 404 });
    assert.match(page.$('ask-banner').textContent, /^A-999 could not be read.*A-999 is not in the list, not in the map and on no message/);
    assert.equal(page.$('ask-body').children.length, 0);
    assert.equal(page.$('ask-receipt').children.length, 0);
  },

  async 'the leakage card says what went off the typed path, with the trend'() {
    const page = await open('ask-a135.json');
    const card = page.$('leakage').byClass('card')[0];
    const l = lines(card);
    for (const want of [
      '4 of 18 work messages untyped (no ask 2, no deadline 2, no reply-to 1, bad deadline 0; one message can have several)',
      'trend: 3 in the last 7 days, 1 in the 7 before (up)',
      '1 send has no kind label and could not be judged',
      'break-glass steering: 2 events reported on the bus (as the sender declared; the steered agent is the receiver)',
      "memory or council calls made off the bus: 4 reported by the agents' clients (memory 3, council 1)",
      'refused by the bus: 3 (not_a_valid_sender 3, 3 in the last 7 days against 0)',
      'would have refused (warn mode, delivered): 6 (would_deny 4, 4 in the last 7 days against 0; would_hold 2, 2 in the last 7 days against 0)',
    ]) assert.ok(l.includes(want), `missing: ${want}\n${l.join('\n')}`);
    assert.ok(!l.some((x) => x.startsWith('refused by the bus') && /would_/.test(x)),
      `a warn-mode summary was shown as a refusal:\n${l.join('\n')}`);
    const days = tableRows(card.all('table')[0]);
    assert.deepEqual(days[0], ['day (UTC)', 'agent', 'work messages', 'untyped', 'not judged', 'break-glass', 'off-bus calls']);
    assert.deepEqual(days.filter((r) => r[1] === 'all agents'), [
      ['2026-11-18', 'all agents', '8', '2', '0', '2', '4'],
      ['2026-11-17', 'all agents', '9', '1', '1', '0', '0'],
      ['2026-11-09', 'all agents', '1', '1', '0', '0', '0'],
    ]);
  },
};

for (const [name, fn] of Object.entries(tests)) {
  try {
    await fn();
  } catch (e) {
    console.error(`FAILED: ${name}`);
    throw e;
  }
}
console.log(`a135-page: ok (${Object.keys(tests).length} tests)`);
