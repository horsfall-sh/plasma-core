// Tests for the difference between two versions of a memory in app.js (spaces spec §9.5).
// Run: node console/web/test/versiondiff.mjs   -- prints "versiondiff: ok (N tests)" and exits 0, or throws.
//
// app.js boots against the DOM when it loads, so this file takes only the code between the
// `versiondiff:begin` and `versiondiff:end` markers, which touches no DOM, and runs that.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('../app.js', import.meta.url), 'utf8');
const begin = src.indexOf('/* versiondiff:begin');
const end = src.indexOf('/* versiondiff:end */');
assert.ok(begin > 0 && end > begin, 'the versiondiff markers are missing from app.js');
const { lineDiff, versionDifference, sameBodyAs } = new Function(
  `${src.slice(begin, end)}; return { lineDiff, versionDifference, sameBodyAs };`,
)();

// A side as the page holds it after the §9.2 check. Each carries a different salted body hash,
// as real versions do (the salt is fresh per version, spec §1); the code must not use it.
let salt = 0;
const side = (version, text, extra = {}) => ({
  version,
  author: 'kyle',
  ts: 1800000000,
  bodyHash: text == null ? null : `h(salt${salt++}, ${text})`,
  check: text == null ? 'no_body' : 'matches',
  text,
  ...extra,
});

// What the two texts look like again from a diff: the 'removed' and 'same' lines give the old
// one, the 'added' and 'same' lines the new one.
const rebuilt = (lines, keep) => lines.filter(([k]) => k === 'same' || k === keep).map(([, l]) => l).join('\n');

const tests = {
  'a line diff keeps both texts whole and marks only what changed'() {
    const a = 'one\ntwo\nthree\nfour';
    const b = 'one\n2\nthree\nfour\nfive';
    const lines = lineDiff(a, b);
    assert.equal(rebuilt(lines, 'removed'), a);
    assert.equal(rebuilt(lines, 'added'), b);
    assert.deepEqual(lines.filter(([k]) => k !== 'same'), [['removed', 'two'], ['added', '2'], ['added', 'five']]);
  },

  'two equal texts are all same lines'() {
    assert.deepEqual(lineDiff('a\nb', 'a\nb'), [['same', 'a'], ['same', 'b']]);
  },

  'texts too long to compare line by line say so instead of a wrong diff'() {
    const big = Array.from({ length: 2001 }, (_, i) => `${i}`).join('\n');
    assert.equal(lineDiff(big, big), null);
    const d = versionDifference(side('v1', big), side('v2', `${big}\nmore`));
    assert.equal(d.kind, 'too_long');
  },

  'a side that did not pass the check gets no difference view, and the page says which and why'() {
    const d = versionDifference(side('v1', 'x'), side('v2', null, { check: 'content does not match the ledger' }));
    assert.equal(d.kind, 'not_offered');
    assert.equal(d.side, 'newer');
    assert.equal(d.why, 'content does not match the ledger');
    assert.equal(versionDifference(side('v1', null, { check: 'lost' }), side('v2', 'x')).side, 'older');
  },

  'a tombstone against a version shows the whole version removed'() {
    const d = versionDifference(side('v1', 'a\nb'), side('v2', null));
    assert.deepEqual(d.lines, [['removed', 'a'], ['removed', 'b']]);
  },

  'a version after a tombstone shows the whole version added'() {
    const d = versionDifference(side('v1', null), side('v2', 'a'));
    assert.deepEqual(d.lines, [['added', 'a']]);
  },

  'the same body says no change in content, though its salted hash differs'() {
    const older = side('v1', 'same');
    const newer = side('v2', 'same', { author: 'rachel' });
    assert.notEqual(older.bodyHash, newer.bodyHash);
    assert.deepEqual(Object.keys(versionDifference(older, newer)), ['compared', 'kind']);
    assert.equal(versionDifference(older, newer).kind, 'no_change');
    assert.equal(versionDifference(side('v1', null), side('v2', null)).kind, 'no_change');
  },

  'two bodies with the same hash but different text are a change'() {
    const d = versionDifference(side('v1', 'a', { bodyHash: 'h' }), side('v2', 'b', { bodyHash: 'h' }));
    assert.equal(d.kind, 'lines');
  },

  'a final newline is not an empty line, and a change to it alone still shows'() {
    assert.deepEqual(lineDiff('a\n', 'a'), [['same', 'a']]);
    assert.deepEqual(lineDiff('', 'a\n'), [['added', 'a']]);
    const d = versionDifference(side('v1', 'a\n'), side('v2', 'a'));
    assert.equal(d.kind, 'lines');
    assert.deepEqual(d.lines, [['same', 'a']]);
    assert.deepEqual(d.finalNewline, { older: true, newer: false });
    assert.deepEqual(versionDifference(side('v1', 'a\nb\n'), side('v2', null)).lines, [['removed', 'a'], ['removed', 'b']]);
    assert.deepEqual(versionDifference(side('v1', 'a\nb\n'), side('v2', null)).finalNewline, { older: true, newer: null });
  },

  'the view always states the two versions, their authors and times'() {
    const d = versionDifference(side('v1', 'a'), side('v2', 'b', { author: 'rachel', ts: 1800000009 }));
    assert.deepEqual(d.compared, [
      { version: 'v1', author: 'kyle', ts: 1800000000 },
      { version: 'v2', author: 'rachel', ts: 1800000009 },
    ]);
  },

  'a body brought back names the first older version it equals, though its salted hash differs'() {
    const equals = sameBodyAs([
      side('v1', 'one'),
      side('v2', 'two'),
      side('v3', null),
      side('v4', 'one'),
      side('v5', 'one'),
      side('v6', null),
    ]);
    assert.deepEqual([...equals], [['v4', 'v1'], ['v5', 'v1']]);
  },

  'only checked bodies take part in naming an equal older version'() {
    const equals = sameBodyAs([
      side('v1', 'one', { check: 'content does not match the ledger' }),
      side('v2', 'one'),
      side('v3', 'one', { check: 'lost' }),
    ]);
    assert.deepEqual([...equals], []);
  },

  'the block builds no markup'() {
    const block = src.slice(begin, end);
    assert.ok(!/innerHTML|insertAdjacentHTML|outerHTML|document\./.test(block));
  },
};

for (const [name, test] of Object.entries(tests)) {
  try {
    test();
  } catch (err) {
    console.error(`versiondiff: FAILED: ${name}`);
    throw err;
  }
}
console.log(`versiondiff: ok (${Object.keys(tests).length} tests)`);
