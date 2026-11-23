// Tests for the Reels screen's wording and export in app.js.
// Run: node console/web/test/reels.mjs   -- prints "reels: ok" and exits 0, or throws.
//
// app.js boots against the DOM when it loads, so this file does not import it. It takes only the
// code between the `reels:begin` and `reels:end` markers, which touches no DOM, and runs that.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('../app.js', import.meta.url), 'utf8');
const begin = src.indexOf('/* reels:begin');
const end = src.indexOf('/* reels:end */');
assert.ok(begin > 0 && end > begin, 'the reels markers are missing from app.js');
const names = 'askId, reelsQuery, SEALED_TEXT, reelsSourceText, reelsSummary, reelsRows, csvCell, reelsCsv';
const { askId, reelsQuery, SEALED_TEXT, reelsSourceText, reelsSummary, reelsRows, csvCell, reelsCsv } =
  new Function(`${src.slice(begin, end)}; return { ${names} };`)();

const answer = (over) => ({
  source: 'fixture', matched: 1, messages: 2, opened: 1, sealed: 1, ask_unread_sealed: null,
  conversations: [{
    txn: 't1', first_at: 1_794_776_895, last_at: 1_794_776_900, agents: ['quinn', 'rachel'],
    messages: [
      { msg_id: 'm1', step: 1, from: 'quinn', to: 'rachel', kind: 'request', at: 1_794_776_895, sealed: false, body: '=HYPERLINK("x")\nline 2' },
      { msg_id: 'm2', step: 2, from: 'rachel', to: 'quinn', kind: 'reply', at: 1_794_776_900, sealed: true, body: null },
    ],
  }],
  ...over,
});

const tests = {
  'an ask id is forgiving about case and space, and refuses anything else'() {
    assert.deepEqual(askId(' a-501 '), { ok: true, value: 'A-501' });
    assert.deepEqual(askId(''), { ok: true, value: null });
    assert.equal(askId('A-123456').ok, false);
    assert.equal(askId('101').ok, false);
    assert.equal(askId('A-1x').ok, false);
  },
  'the query carries only what was asked, and the window as since'() {
    assert.equal(reelsQuery({ agent: '', ask: null, windowS: 'all' }, 1000), '/api/reels');
    assert.equal(reelsQuery({ agent: ' sara ', ask: 'A-7', windowS: '3600' }, 10_000),
      '/api/reels?agent=sara&ask=A-7&since=6400');
  },
  'no source is said plainly, never as an empty reel'() {
    assert.match(reelsSourceText({ source: 'none' }), /No reel source is configured/);
    assert.match(reelsSourceText({ source: 'none' }), /not "nobody talked"/);
    assert.match(reelsSourceText({ source: 'fixture' }), /not the live bus/);
  },
  'a sealed message is said not to open'() {
    assert.match(SEALED_TEXT, /sent before auditing/);
    assert.match(SEALED_TEXT, /will not open/);
  },
  'the summary counts, names the cap, and the sealed mail the ask filter could not read'() {
    assert.deepEqual(reelsSummary(answer()), ['1 conversation; 2 messages: 1 opened, 1 sealed']);
    const capped = reelsSummary(answer({ matched: 250, ask_unread_sealed: 3 }));
    assert.match(capped[0], /^250 conversations, the newest 1 shown/);
    assert.match(capped[1], /could not read 3 sealed messages/);
    assert.match(capped[2], /export saves the conversations shown/);
    assert.equal(reelsSummary(answer({ ask_unread_sealed: 0 })).length, 1, 'nothing unread, nothing said');
  },
  'export rows carry both clocks and no body for a sealed message'() {
    const a = answer();
    a.conversations[0].messages[1].body = 'not for export'; // a sealed row never exports a body
    const rows = reelsRows(a, (s) => `ET(${s})`);
    assert.equal(rows.length, 2);
    assert.equal(rows[0].at_utc, '2026-11-15T21:08:15Z');
    assert.equal(rows[0].at_et, 'ET(1794776895)');
    assert.equal(rows[1].sealed, true);
    assert.equal(rows[1].body, null);
  },
  'a CSV cell a spreadsheet would run as a formula is defused, and quoting holds'() {
    assert.equal(csvCell('=1+1'), "'=1+1");
    for (const lead of ['+', '-', '@', '\t', '\r']) assert.ok(csvCell(`${lead}x`).includes(`'${lead}x`), JSON.stringify(lead));
    for (const lead of [' =', '\u00a0=', '\u3000+', '\uFF1D', '  \uFF20']) {
      assert.ok(csvCell(`${lead}x`).startsWith(`'${lead}`), `a formula behind ${JSON.stringify(lead)}`);
    }
    assert.equal(csvCell(' x=1'), ' x=1', 'a formula character later in the cell is left alone');
    assert.equal(csvCell('a,b'), '"a,b"');
    assert.equal(csvCell('say "hi"'), '"say ""hi"""');
    assert.equal(csvCell(null), '');
    assert.equal(csvCell(false), 'false');
  },
  'the CSV has a header and one line per message, a body kept in one cell'() {
    const csv = reelsCsv(reelsRows(answer(), String));
    const lines = csv.split('\r\n');
    assert.equal(lines[0], 'txn,step,at_utc,at_et,from,to,kind,msg_id,sealed,body');
    assert.ok(csv.includes('"\'=HYPERLINK(""x"")\nline 2"'), csv);
    assert.ok(csv.endsWith('true,\r\n'), 'the sealed row ends with an empty body');
  },
};

for (const [name, fn] of Object.entries(tests)) {
  try {
    fn();
  } catch (e) {
    console.error(`reels: FAILED: ${name}`);
    throw e;
  }
}
console.log('reels: ok');
