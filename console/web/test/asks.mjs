// Tests for the places and the one-ask view's wording in app.js (A-132).
// Run: node console/web/test/asks.mjs   -- prints "asks: ok" and exits 0, or throws.
//
// app.js boots against the DOM when it loads, so this file does not import it. It takes only the
// code between the `asks:begin` and `asks:end` markers, which touches no DOM, and runs that.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('../app.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const begin = src.indexOf('/* asks:begin');
const end = src.indexOf('/* asks:end */');
assert.ok(begin > 0 && end > begin, 'the asks markers are missing from app.js');
const names = 'PLACES, PLUGIN_TABS, placeOf, placeTabs, askMatches, pickAsks, asksSourceText, skippedLines, '
  + 'askTitleText, askTrafficText, askTimeline, WAITING_WORDS, waitingText, askGapLines, circleLayout, '
  + 'spanText, timingText, milestoneText, sizeText, MEASURE_HEADS, measureRows, tokensText, tokenAgentLines, STUCK_WORDS, stuckText, measureNotes, '
  + 'dayText, leakageLines, LEAK_HEADS, leakRows';
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`; // from the reels block
const m = new Function('plural', `${src.slice(begin, end)}; return { ${names} };`)(plural);

const row = (id, over) => ({ id, title: '', status: 'open', owner: 'none', open: true, listed: true, txns: 0, messages: 0, last: null, ...over });
const ROWS = [
  row('A-7', { title: 'Console consolidation', owner: 'quinn' }),
  row('A-120', { title: 'Stage one evidence', status: 'done', open: false, owner: 'sara' }),
  row('A-99', { title: 'Ask picker for the console', owner: 'rachel' }),
  row('A-200', { listed: false, status: 'unlisted' }),
];

const tests = {
  'every screen is in at most one place, and the removed soak and stage 1 are in none'() {
    const all = m.PLACES.flatMap((p) => p.tabs);
    assert.equal(new Set(all).size, all.length);
    assert.equal(m.placeOf('soak'), null);
    assert.equal(m.placeOf('s1'), null);
    assert.deepEqual(m.PLACES.slice(0, 3).map((p) => p.place), ['communication', 'ask', 'permissions']);
  },
  'every placed screen has a tab button and a section, and soak and stage 1 have neither'() {
    for (const t of m.PLACES.flatMap((p) => p.tabs)) {
      assert.ok(html.includes(`data-tab="${t}"`), `no button for ${t}`);
      assert.ok(html.includes(`<section id="tab-${t}"`), `no section for ${t}`);
    }
    for (const t of ['soak', 's1']) {
      assert.ok(!html.includes(`data-tab="${t}"`), `a button for removed ${t}`);
      assert.ok(!html.includes(`id="tab-${t}"`), `a section for removed ${t}`);
    }
  },
  'plugins show only what the console serves, and all of them without an answer'() {
    assert.deepEqual(m.placeTabs('plugins', null), ['factory', 'run', 'spaces']);
    assert.deepEqual(m.placeTabs('plugins', { plugins: ['spaces', 'expected'] }), ['spaces']);
    assert.deepEqual(m.placeTabs('plugins', { plugins: [] }), []);
    assert.deepEqual(m.placeTabs('ask', { plugins: [] }), ['ask', 'reels', 'txn', 'ledger', 'envelope']);
    assert.deepEqual(m.placeTabs('nowhere', null), []);
    for (const tab of Object.values(m.PLUGIN_TABS)) assert.equal(m.placeOf(tab), 'plugins');
  },
  'each word must match the id, the title or the owner, ignoring case'() {
    assert.ok(m.askMatches(ROWS[0], 'CONSOLE qui'));
    assert.ok(m.askMatches(ROWS[0], 'a-7'));
    assert.ok(!m.askMatches(ROWS[0], 'console sara'));
    assert.ok(m.askMatches(ROWS[0], '   '));
  },
  'open asks first, newest number first, closed only when asked'() {
    assert.deepEqual(m.pickAsks(ROWS, '', false).map((r) => r.id), ['A-200', 'A-99', 'A-7']);
    assert.deepEqual(m.pickAsks(ROWS, '', true).map((r) => r.id), ['A-200', 'A-99', 'A-7', 'A-120']);
    assert.deepEqual(m.pickAsks(ROWS, 'console', false).map((r) => r.id), ['A-99', 'A-7']);
    assert.deepEqual(m.pickAsks(ROWS, 'stage', false), [], 'a closed ask stays out unless asked');
  },
  'no list is said plainly, and what could not be read is counted'() {
    assert.match(m.asksSourceText({ source: 'none' }), /No ask list is configured/);
    assert.match(m.asksSourceText({ source: 'none' }), /not "no asks"/);
    assert.deepEqual(m.skippedLines({ skipped_asks: 0, skipped_txns: 0 }), []);
    assert.match(m.skippedLines({ sends_left_out: 2 })[0], /^2 sends are in no count/);
    assert.match(m.asksSourceText({ source: 'none', asks: [{ id: 'A-135' }] }), /not "no asks": the ones below are named on message labels/);
    assert.match(m.asksSourceText({ source: 'none', asks: [] }), /nothing to pick from/);
    assert.match(m.skippedLines({ label_asks_more: 3 })[0], /^3 asks named only on message labels are not listed/);
    assert.match(m.asksSourceText({ source: 'files' }), /by the transaction map/);
    assert.deepEqual(m.skippedLines({ skipped_asks: 1, skipped_txns: 2 }), [
      '1 row of the ask list could not be read; left out',
      '2 entries of the transaction map could not be read; left out',
    ]);
  },
  'an id-only ask says so, and no traffic is never called quiet'() {
    assert.match(m.askTitleText(ROWS[3]), /id only/);
    assert.equal(m.askTitleText(ROWS[0]), 'Console consolidation');
    assert.match(m.askTrafficText(row('A-1')), /no transaction is mapped/);
    assert.equal(m.askTrafficText(row('A-1', { txns: 2 })), '2 transactions, no traffic seen yet');
    assert.equal(m.askTrafficText(row('A-1', { txns: 1, messages: 3 })), '1 transaction, 3 messages');
    for (const r of ROWS) assert.doesNotMatch(m.askTrafficText(r), /quiet/);
  },
  'the timeline runs oldest first across transactions and carries the shared mark'() {
    const a = {
      trails: [
        { txn: 'b'.repeat(32), also: ['A-9'], over: 0, sends: [{ index: 5, at: 30, from: 'x', to: 'y', outcome: 'ok', waiting: null }] },
        { txn: 'a'.repeat(32), also: [], over: 2, sends: [
          { index: 3, at: 10, from: 'y', to: 'x', outcome: 'ok', waiting: 'unacked' },
          { index: 4, at: 30, from: 'x', to: 'y', outcome: 'ok', waiting: null },
        ] },
      ],
      unseen_txns: ['c'.repeat(32)],
    };
    const t = m.askTimeline(a);
    assert.deepEqual(t.map((s) => s.index), [3, 4, 5], 'a tie on time falls back to ledger order');
    assert.deepEqual(t[2].shared, ['A-9']);
    assert.equal(t[2].txn, 'b'.repeat(32));
    const gaps = m.askGapLines(a);
    assert.match(gaps[0], /^2 sends past the per-transaction cap/);
    assert.match(gaps[1], /^1 mapped transaction has no send/);
    assert.deepEqual(m.askGapLines({ trails: [], unseen_txns: [] }), []);
  },
  'waiting is worded, and every waiting state has words'() {
    assert.equal(m.waitingText({ agent: 'rachel', messages: 1 }), 'rachel: 1 message waiting');
    for (const k of ['undelivered', 'unacked']) assert.ok(m.WAITING_WORDS[k], k);
  },
  'the diagram puts each agent once, inside the box, the same way every time'() {
    const edges = [{ from: 'b', to: 'a', count: 2 }, { from: 'a', to: 'c', count: 1 }];
    const p = m.circleLayout(edges, 420);
    assert.deepEqual([...p.keys()].sort(), ['a', 'b', 'c']);
    assert.ok(m.circleLayout([{ from: '__proto__', to: 'constructor', count: 1 }], 420).get('__proto__').x >= 0);
    for (const { x, y } of p.values()) assert.ok(x >= 0 && x <= 420 && y >= 0 && y <= 420);
    assert.deepEqual(m.circleLayout([...edges].reverse(), 420), p);
  },
  'a span that was not measured is never shown as zero'() {
    assert.equal(m.spanText(null), 'not measured');
    assert.equal(m.spanText(0), '0 s');
    assert.equal(m.spanText(59), '59 s');
    assert.equal(m.spanText(61), '1 min 1 s');
    assert.equal(m.spanText(3660), '1 h 1 min');
    assert.equal(m.spanText(90000), '1 d 1 h');
    assert.match(m.spanText(-5), /clock order/);
    assert.equal(m.timingText({ measured: 0, of: 0, median: null, max: null }), 'not measured');
    assert.equal(m.timingText({ measured: 0, of: 3, median: null, max: null }), 'none of 3 yet');
    assert.equal(m.timingText({ measured: 2, of: 3, median: 40, max: 90 }), '40 s median, 1 min 30 s longest (2 of 3)');
    assert.equal(m.milestoneText({ count: 0, first: null, last: null, after: null }), 'not seen');
    assert.equal(m.milestoneText({ count: 2, first: 5, last: 9, after: 120 }), '2 min 0 s after the first send (2 results)');
  },
  'the measure table has one line per cell and one for the whole ask'() {
    const r = (over) => ({
      cell: null, messages: 2, held: 0, flagged: 0, bytes: 2048, bytes_measured: 2, first_sent: 1, last_sent: 2,
      to_pickup: { measured: 2, of: 2, median: 10, max: 20 }, to_ack: { measured: 0, of: 2, median: null, max: null },
      rounds: null, commits: [], merged: { count: 0 }, live: { count: 0 }, ...over,
    });
    const rows = m.measureRows({ cells: [r({ cell: '3', held: 1, rounds: 2, commits: ['abc'] }), r({ bytes: null, bytes_measured: 0 })], total: r({ messages: 4, bytes_measured: 2 }) });
    assert.deepEqual(rows.map((x) => x[0]), ['cell 3', 'no cell named', 'whole ask']);
    for (const x of rows) assert.equal(x.length, m.MEASURE_HEADS.length);
    assert.equal(rows[0][1], '2, 1 held');
    assert.deepEqual([rows[0][5], rows[0][8], rows[1][5], rows[1][8]], ['2', 'abc', 'not measured', 'none named']);
    assert.equal(rows[1][2], 'not measured');
    assert.equal(rows[2][2], '2.0 KiB (2 of 4 sized)');
    assert.deepEqual([rows[0][6], rows[0][7]], ['not seen', 'not seen']);
    const blind = m.measureRows({ results_measured: false, cells: [], total: r({ merged: { count: 1, after: 5 } }) });
    assert.deepEqual([blind[0][6], blind[0][7]], ['not measured', 'not measured']);
  },
  'no label and no report read as not measured, and every stuck reason has words'() {
    const empty = { measure: { total: { messages: 0 } }, measure_left_out: 0 };
    assert.match(m.measureNotes(empty)[0], /not "no traffic"/);
    assert.deepEqual(m.measureNotes({ measure: { total: { messages: 1 } }, measure_left_out: 0 }), []);
    assert.match(m.measureNotes({ measure: { total: { messages: 1 } }, measure_left_out: 2 })[0], /^2 labelled sends/);
    assert.match(m.measureNotes({ measure: { total: { messages: 1 }, results_claimed: 2 }, measure_left_out: 0 })[0], /^2 merge or apply results were sent by someone other than the merge and apply role: claimed, not counted/);
    assert.match(m.tokensText(null), /not measured/);
    assert.deepEqual(m.tokenAgentLines(null), []);
    assert.deepEqual(m.tokenAgentLines({ sources: 1 }), [], 'an answer from an older console has no rows');
    assert.deepEqual(
      m.tokenAgentLines({
        by_agent: [{ agent: 'quinn', sources: 2, input: 5, output: 6, cache_read: 7, cache_write: 8, as_of: 1 }],
        agents_more: 3,
      }),
      ['quinn: 5 in, 6 out, 7 cache read, 8 cache write, from 2 model totals', 'and 3 more agents, in the sum but not listed'],
    );
    assert.match(m.tokensText({ sources: 2, input: 5, output: 6, cache_read: 7, cache_write: 8, as_of: 1 }), /5 in, 6 out, 7 cache read, 8 cache write, from 2 running totals \(one per agent and model/);
    // The reasons the console can give (measure.rs stuck_why).
    for (const why of ['dead', 'dropped', 'stuck', 'read_unacked', 'held', 'ack_overdue']) assert.ok(m.STUCK_WORDS[why], why);
    assert.equal(m.stuckText({ snd: 'a', rcp: 'b', kind: 'request', cell: '3', why: 'held' }), 'a to b (request, cell 3): held by a rule, not released');
    assert.equal(m.stuckText({ snd: 'a', rcp: 'b', kind: 'handoff', cell: null, why: 'new_reason' }), 'a to b (handoff): new_reason');
  },
  'leakage says not measured where it cannot count, and gives the trend where it can'() {
    const c = (over) => ({ sends: 0, unjudged: 0, work: 0, untyped: 0, no_ask: 0, no_deadline: 0, no_reply_to: 0, bad_deadline: 0, ...over });
    const base = { total: c(), days: [], last7: 0, prior7: 0, break_glass: null, direct_calls: null, days_dropped: 0 };
    assert.match(m.leakageLines(base)[0], /nothing is measured/);
    const before = m.leakageLines({ ...base, total: c({ sends: 9, unjudged: 9 }) });
    assert.match(before[0], /^not measured yet: none of 9 sends carries a kind label/);
    assert.ok(!before.some((x) => x.startsWith('trend')));
    const l = { ...base, total: c({ sends: 6, unjudged: 1, work: 4, untyped: 2, no_ask: 1, no_deadline: 2 }), last7: 1, prior7: 3, break_glass: 2, days_dropped: 1 };
    const lines = m.leakageLines(l);
    assert.match(lines[0], /^2 of 4 work messages untyped \(no ask 1, no deadline 2, no reply-to 0, bad deadline 0/);
    assert.equal(lines[1], 'trend: 1 in the last 7 days, 3 in the 7 before (down)');
    assert.match(lines[2], /^1 send has no kind label/);
    assert.equal(lines[3], 'break-glass steering: 2 events reported on the bus (as the sender declared; the steered agent is the receiver)');
    assert.match(lines[4], /off the bus: not measured/);
    const counted = m.leakageLines({ ...l, direct_calls: 6, total: { ...l.total, direct_memory: 4, direct_council: 2, direct_unreadable: 1, more: 1 } });
    assert.equal(counted[4], "memory or council calls made off the bus: 6 reported by the agents' clients (memory 4, council 2)");
    assert.match(counted[5], /^1 off-bus report has no readable count and is not/);
    assert.match(counted[6], /^1 work message has more flags/);
    assert.match(lines[5], /^work sent as an fyi or a reply: not measured/);
    assert.match(lines[6], /^1 older day is/);
    const refused = m.leakageLines({ ...l, days_dropped: 0, refusals_total: 3, refusals_left_out: 1, refusals: [{ reason: 'acl_denied', total: 3, last7: 2, prior7: 1 }] });
    assert.equal(refused[6], 'refused by the bus: 3 (acl_denied 3, 2 in the last 7 days against 1)');
    assert.match(refused[7], /^1 refusal is not counted by reason/);
    assert.equal(m.leakageLines({ ...base, refusals: [], refusals_total: 0 }).at(-1), 'refused by the bus: none recorded');
    for (const x of m.leakageLines(base).slice(1)) assert.match(x, /not measured/);
  },
  'the leakage table lists the newest days, each agent with work and the day sum'() {
    const c = (work, untyped, unjudged) => ({ sends: work + unjudged, work, untyped, unjudged });
    const days = [
      { day: 86400, ...c(3, 1, 0), break_glass: 1, direct_memory: 2, direct_council: 3, agents: [{ agent: 'quinn', ...c(3, 1, 0) }, { agent: 'quiet', ...c(0, 0, 0) }, { agent: 'nudged', ...c(0, 0, 0), break_glass: 1, direct_memory: 2, direct_council: 3 }] },
      { day: 0, ...c(0, 0, 2), agents: [{ agent: 'sara', ...c(0, 0, 2) }] },
    ];
    assert.deepEqual(m.leakRows({ days }, 14), [
      ['1970-01-02', 'quinn', '3', '1', '0', '0', '0'],
      ['1970-01-02', 'nudged', '0', '0', '0', '1', '5'],
      ['1970-01-02', 'all agents', '3', '1', '0', '1', '5'],
      ['1970-01-01', 'sara', '0', '0', '2', '0', '0'],
      ['1970-01-01', 'all agents', '0', '0', '2', '0', '0'],
    ]);
    assert.equal(m.leakRows({ days }, 1).length, 3);
    assert.equal(m.LEAK_HEADS.length, 7);
    assert.ok(html.includes('id="leakage"'));
  },
  'the view never asks for or draws a body'() {
    const block = src.slice(src.indexOf('/* asks:begin'), src.indexOf('function askDiagram'));
    assert.doesNotMatch(block, /\.body\b/);
    assert.doesNotMatch(block, /innerHTML/);
  },
};

for (const [name, fn] of Object.entries(tests)) {
  try {
    fn();
  } catch (e) {
    console.error(`asks: FAILED: ${name}`);
    throw e;
  }
}
console.log('asks: ok');
