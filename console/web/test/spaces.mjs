// Tests for the wording of the Spaces screen in app.js.
// Run: node console/web/test/spaces.mjs   -- prints "spaces: ok" and exits 0, or throws.
//
// app.js boots against the DOM when it loads, so this file does not import it. It takes only the
// code between the `spaces:begin` and `spaces:end` markers, which touches no DOM, and runs that.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('../app.js', import.meta.url), 'utf8');
const begin = src.indexOf('/* spaces:begin');
const end = src.indexOf('/* spaces:end */');
assert.ok(begin > 0 && end > begin, 'the spaces markers are missing from app.js');
const names = 'shortId, spaceNameText, partyText, findingText, chainText, prevText, orderText, notHeldText, closedText, notFoldedRecordText';
const { shortId, spaceNameText, partyText, findingText, chainText, prevText, orderText, notHeldText, closedText, notFoldedRecordText } =
  new Function(`${src.slice(begin, end)}; return { ${names} };`)();

const ID = 'ab'.repeat(32);
const memory = (over) => ({ memory: ID, versions: 3, not_held: 0, newest: null, findings: [], ...over });

const tests = {
  'a short id is the first 8 hex and says it is cut'() {
    assert.equal(shortId(ID), 'abababab…');
  },
  'a space made before the folded range says its name is unknown, not blank'() {
    assert.match(spaceNameText({ name: null, created: null }), /^unknown: made before/);
    assert.equal(spaceNameText({ name: 'plans', created: { i: 1 } }), 'plans');
    assert.equal(spaceNameText({ name: null, created: { i: 1 } }), 'no name in its record');
    assert.equal(spaceNameText({ name: '', created: { i: 1 } }), 'no name in its record');
    assert.match(notFoldedRecordText, /^class, sealed, retention and parties: unknown, because/);
  },
  'a group whose members are not folded says so; an agent has no members line'() {
    assert.equal(partyText({ who: 'quinn', rights: ['read', 'write'], members: null }), 'quinn: read, write');
    assert.equal(
      partyText({ who: 'group:crew', rights: ['read'], members: null }),
      'group:crew: read (members: not in the entries folded here)',
    );
    assert.equal(
      partyText({ who: 'group:crew', rights: ['read'], members: ['sara', 'quinn'] }),
      'group:crew: read (members: sara, quinn)',
    );
    assert.equal(partyText({ who: 'group:x', rights: [], members: [] }), 'group:x: no rights (members: none)');
  },
  'each fault is said in words, with every entry it names'() {
    assert.equal(findingText({ fault: 'forked', entries: [4, 9] }),
      'forked: two versions name the same one before them, at #4 and #9');
    assert.match(findingText({ fault: 'broken', entries: [7] }), /^broken: names a version that is not here, at #7$/);
    assert.match(findingText({ fault: 'repeated', entries: [2, 3] }), /recorded twice, at #2 and #3$/);
    assert.match(findingText({ fault: 'detached', entries: [5] }), /^detached: .* at #5$/);
    assert.equal(findingText({ fault: 'newkind', entries: [1] }), 'newkind #1', 'an unknown fault is still shown');
  },
  'a fault outranks a cap, which outranks whole'() {
    assert.deepEqual(chainText(memory()), ['v-ok', 'whole']);
    const capped = chainText(memory({ not_held: 2, versions: 5 }));
    assert.equal(capped[0], 'v-unknown');
    assert.match(capped[1], /2 of 5 versions are past the console's cap, so no newest is picked/);
    const both = chainText(memory({ not_held: 2, findings: [{ fault: 'broken', entries: [3] }, { fault: 'forked', entries: [4, 5] }] }));
    assert.equal(both[0], 'v-bad');
    assert.match(both[1], /^broken: .* #3; forked: .* #4 and #5$/);
  },
  'a missing prev is the entry\'s own claim, not a verdict on the chain'() {
    assert.equal(prevText(null), 'none: says it is the first');
    assert.equal(prevText(undefined), 'none: says it is the first');
    assert.equal(prevText(ID), 'abababab…');
  },
  'ledger order says why no order is claimed'() {
    assert.equal(orderText({ order: 'chain' }), 'in chain order, first to newest');
    assert.match(orderText({ order: 'ledger' }), /^in ledger order: .* so no order is claimed$/);
  },
  'entries past the cap are said, never silent; none is null'() {
    assert.equal(notHeldText(0, 'versions'), null);
    assert.equal(notHeldText(undefined, 'versions'), null);
    assert.equal(notHeldText(12, 'space entries'), '12 space entries past the console\'s cap: counted, but not held, so not listed');
  },
  'a closed space names the entry that closed it'() {
    assert.deepEqual(closedText(null), ['', 'open']);
    assert.deepEqual(closedText({ i: 41, ts: 1, by: 'quinn' }), ['v-unknown', 'closed, at #41']);
  },
};

for (const [name, t] of Object.entries(tests)) {
  try {
    t();
  } catch (e) {
    console.error(`FAIL: ${name}`);
    throw e;
  }
}
console.log(`spaces: ok (${Object.keys(tests).length} tests)`);
