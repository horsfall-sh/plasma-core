// Tests for the ack-tick join in app.js (CONTRACT promise 9).
// Run: node console/web/test/lifecycles.mjs   -- prints "lifecycles: ok" and exits 0, or throws.
//
// app.js is a plain browser script that boots against the DOM when it loads, so this file does
// not import it. It takes only the code between the `lifecycles:begin` and `lifecycles:end`
// markers, which touches no DOM, and runs that.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('../app.js', import.meta.url), 'utf8');
const begin = src.indexOf('/* lifecycles:begin');
const end = src.indexOf('/* lifecycles:end */');
assert.ok(begin > 0 && end > begin, 'the lifecycles markers are missing from app.js');
const { lifecycles, ticksOf } = new Function(`${src.slice(begin, end)}; return { lifecycles, ticksOf };`)();

// A verified entry with a good chain link, unless the test says otherwise.
let next = 0;
const entry = (ev, msg, extra = {}) => ({ index: next++, ev, msg, verified: true, error: null, prev_ok: true, ...extra });

const tests = {
  'a delivered and acked message folds both entries into its send'() {
    const send = entry('send', 'm1');
    const rows = [send, entry('deliver', 'm1'), entry('ack', 'm1')];
    const { life, folded } = lifecycles(rows);
    assert.deepEqual([...folded].sort(), [rows[1].index, rows[2].index]);
    assert.deepEqual(ticksOf(life.get(send.index)).ticks, [['v-ok', '✓✓ acked']]);
  },

  'a red entry is never folded and never counts toward a tick'() {
    const send = entry('send', 'm1');
    const badAck = entry('ack', 'm1', { verified: false, error: 'bad signature' });
    const brokenLink = entry('deliver', 'm1', { prev_ok: false });
    const { life, folded } = lifecycles([send, badAck, brokenLink]);
    assert.equal(folded.size, 0);
    assert.equal(life.get(send.index), undefined);
    assert.deepEqual(ticksOf(undefined).ticks, [['dim', 'not collected in this window']]);
  },

  'an entry on the owner channel keeps its own row and is not the recipient\'s tick'() {
    // typed asks: the asker's own item carries the request's message id
    const send = entry('send', 'm1', { peer: 'inbox:quinn' });
    const mine = { peer: 'owner:sara' };
    const rows = [send, entry('deliver', 'm1', mine), entry('ack', 'm1', mine), entry('lease_expired', 'm1', mine)];
    const { life, folded } = lifecycles(rows);
    assert.equal(folded.size, 0);
    assert.equal(life.get(send.index), undefined);
    const real = entry('deliver', 'm1', { peer: 'inbox:quinn' });
    assert.deepEqual([...lifecycles([...rows, real]).folded], [real.index]);
  },

  'a lifecycle entry whose send is outside the window keeps its own row'() {
    const orphan = entry('ack', 'sent-before-this-window');
    assert.equal(lifecycles([orphan]).folded.size, 0);
  },

  'a red send gets no ticks, so its lifecycle entries keep their rows'() {
    const send = entry('send', 'm1', { verified: false, error: 'bad signature' });
    assert.equal(lifecycles([send, entry('deliver', 'm1')]).folded.size, 0);
  },

  'redeliveries, nacks and lease expiries are counted beside the tick'() {
    const send = entry('send', 'm1');
    const rows = [send, entry('deliver', 'm1'), entry('lease_expired', 'm1'), entry('deliver', 'm1'),
      entry('nack', 'm1'), entry('deliver', 'm1')];
    const t = ticksOf(lifecycles(rows).life.get(send.index));
    assert.deepEqual(t.ticks, [['v-ok', '✓ collected']]);
    assert.deepEqual(t.notes, ['redelivered ×2', 'nack ×1', 'lease expired ×1']);
  },

  'an unbuildable delivery is a failure, never a collection'() {
    const send = entry('send', 'm1');
    const rows = [send, entry('deliver', 'm1', { outcome: 'unbuildable' })];
    const t = ticksOf(lifecycles(rows).life.get(send.index));
    assert.deepEqual(t.ticks, [['dim', 'not collected in this window'], ['v-bad', '✗ delivery failed ×1']]);
    assert.deepEqual(t.notes, []);
  },

  'a delivery with outcome ok is a collection'() {
    const send = entry('send', 'm1');
    const t = ticksOf(lifecycles([send, entry('deliver', 'm1', { outcome: 'ok' })]).life.get(send.index));
    assert.deepEqual(t.ticks, [['v-ok', '✓ collected']]);
  },

  'an ack and a dead on one message are both shown'() {
    const send = entry('send', 'm1');
    const t = ticksOf(lifecycles([send, entry('ack', 'm1'), entry('dead', 'm1')]).life.get(send.index));
    assert.deepEqual(t.ticks, [['v-ok', '✓✓ acked'], ['v-bad', '✗ dead']]);
  },

  'each message folds into its own send, never a neighbour'() {
    const a = entry('send', 'ma');
    const b = entry('send', 'mb');
    const { life } = lifecycles([a, b, entry('ack', 'mb')]);
    assert.equal(life.get(a.index), undefined);
    assert.equal(life.get(b.index).ack, 1);
  },

  'events that are not part of a message life never fold'() {
    const send = entry('send', 'm1');
    const deny = entry('deny', 'm1');
    assert.equal(lifecycles([send, deny]).folded.size, 0);
  },
};

for (const [name, test] of Object.entries(tests)) {
  try {
    test();
  } catch (err) {
    console.error(`lifecycles: FAILED: ${name}`);
    throw err;
  }
}
console.log(`lifecycles: ok (${Object.keys(tests).length} tests)`);
