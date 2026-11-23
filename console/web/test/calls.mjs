// Tests for the wording of the Calls and Parallel-run screens in app.js.
// Run: node console/web/test/calls.mjs   -- prints "calls: ok" and exits 0, or throws.
//
// app.js boots against the DOM when it loads, so this file does not import it. It takes only the
// code between the `calls:begin` and `calls:end` markers, which touches no DOM, and runs that.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('../app.js', import.meta.url), 'utf8');
const begin = src.indexOf('/* calls:begin');
const end = src.indexOf('/* calls:end */');
assert.ok(begin > 0 && end > begin, 'the calls markers are missing from app.js');
const { outcomeText, callDetailText, heldText, movedText, oldDoorText, oldDoorUnitText, keyIdText, droppedText, noCallsText, groupsCapped, ownBadPathText, ownBadHeaderText } = new Function(
  `${src.slice(begin, end)}; return { outcomeText, callDetailText, heldText, movedText, oldDoorText, oldDoorUnitText, keyIdText, droppedText, noCallsText, groupsCapped, ownBadPathText, ownBadHeaderText };`,
)();

// A Calls view as the proxy answers it when the ledger holds no call entry.
const emptyCalls = () => ({
  totals: { ok: 0, refused: 0, failed: 0, timed_out: 0, not_understood: 0, in_flight: 0, stuck: 0 },
  malformed: 0, done_without_intent: 0, done_by_another: 0, open_dropped: 0,
});

const tests = {
  'the console\'s own bad-path refusals are said only when there are some'() {
    assert.equal(ownBadPathText(emptyCalls()), null, 'a proxy without the field');
    assert.equal(ownBadPathText({ own_options_bad_path: null }), null);
    const once = ownBadPathText({ own_options_bad_path: { calls: 1, newest_index: 42 } });
    assert.match(once, /bad path once, the newest at ledger entry #42/);
    assert.match(once, /different versions/);
    assert.match(once, /something other than this console is signing as it/);
    assert.match(ownBadPathText({ own_options_bad_path: { calls: 3, newest_index: 7 } }), /3 times/);
  },
  'the console\'s own bad-header refusals are said apart, and not as a typing fault'() {
    assert.equal(ownBadHeaderText(emptyCalls()), null, 'a proxy without the field');
    assert.equal(ownBadHeaderText({ own_options_bad_header: null }), null);
    const once = ownBadHeaderText({ own_options_bad_header: { calls: 1, newest_index: 9 } });
    assert.match(once, /bad header once, the newest at ledger entry #9/);
    assert.match(once, /not a fault in what was typed/);
    assert.match(once, /rebuild or redeploy/);
    assert.equal(ownBadPathText({ own_options_bad_header: { calls: 1, newest_index: 9 } }), null, 'one code, one line');
  },
  'the cap of the Security groups is read under its name and under its old one'() {
    assert.equal(groupsCapped({ groups_capped: true }), true);
    assert.equal(groupsCapped({ capped: true }), true, 'an export made before the rename');
    assert.equal(groupsCapped({ groups_capped: false }), false);
    assert.equal(groupsCapped({}), false);
    // Only the proxy's own `true` counts: a string is not a cap.
    assert.equal(groupsCapped({ groups_capped: 'true' }), false);
  },
  'a view with no call entry says so in words and points at the Overview'() {
    assert.match(noCallsText(emptyCalls()), /^No call entries yet/);
    assert.match(noCallsText(emptyCalls()), /Overview/);
  },

  'one call entry of any sort, a broken one included, ends the empty line'() {
    for (const total of ['ok', 'refused', 'failed', 'timed_out', 'not_understood', 'in_flight', 'stuck']) {
      const c = emptyCalls();
      c.totals[total] = 1;
      assert.equal(noCallsText(c), null, total);
    }
    for (const odd of ['malformed', 'done_without_intent', 'done_by_another', 'open_dropped']) {
      const c = emptyCalls();
      c[odd] = 1;
      assert.equal(noCallsText(c), null, odd);
    }
  },

  'a group whose names the bus dropped says so, and says which of the two reasons'() {
    assert.match(droppedText({ dropped: 'full' }).text, /^names not kept: the minute was full$/);
    assert.match(droppedText({ dropped: 'uncounted' }).text, /the store could not count/);
    assert.match(droppedText({ dropped: 'uncounted' }).tip, /not at a flood/);
  },

  'a group that kept its names, or never had any, gets no such line'() {
    assert.equal(droppedText({ dropped: null }), null);
    assert.equal(droppedText({}), null);
  },

  'a reason this page does not know is shown as unknown, never as nothing'() {
    assert.match(droppedText({ dropped: 'later' }).text, /does not know \(later\)/);
  },

  'a view this page cannot add up is not called empty'() {
    const c = emptyCalls();
    delete c.totals.in_flight;
    assert.equal(noCallsText(c), null);
  },

  'a timeout on a write says nobody knows, and is red'() {
    for (const klass of ['write', 'destroy', 'admin']) {
      const [cls, text] = outcomeText('svc_timeout', klass);
      assert.equal(cls, 'v-bad');
      assert.match(text, /nobody knows whether it happened/);
    }
  },

  'a timeout on a read is a plain timeout'() {
    assert.deepEqual(outcomeText('svc_timeout', 'read'), ['v-warn', 'no answer in time']);
  },

  'a timeout whose class is not recorded is not passed off as harmless or as a write'() {
    assert.deepEqual(outcomeText('svc_timeout', null), ['v-warn', 'no answer in time']);
  },

  'the service refusing, the service failing and the bus refusing read differently'() {
    assert.deepEqual(outcomeText('ok', 'read'), ['v-ok', 'answered']);
    assert.deepEqual(outcomeText('svc_refused', 'read'), ['v-warn', 'the service refused']);
    assert.deepEqual(outcomeText('svc_error', 'read'), ['v-bad', 'the service failed']);
    assert.deepEqual(outcomeText('policy_denied', 'write', 'refused'), ['v-warn', 'refused by the bus: policy_denied']);
  },

  'a failure of the bus store is a failure, never a refusal by the bus'() {
    for (const code of ['store_warming', 'store_unavailable']) {
      const [cls, text] = outcomeText(code, 'write', 'failed');
      assert.equal(cls, 'v-bad');
      assert.match(text, /^failed: the bus's store/);
    }
    assert.deepEqual(outcomeText('svc_new_failure', 'read', 'failed'), ['v-bad', 'failed: svc_new_failure']);
  },

  'a code this page has never seen is not understood, never refused by the bus'() {
    assert.deepEqual(outcomeText('some_new_code', 'read', 'not_understood'), ['v-warn', 'outcome not understood: some_new_code']);
    // A row from a proxy too old to carry a verdict is not passed off as a refusal either.
    assert.deepEqual(outcomeText('policy_denied', 'read', undefined), ['v-warn', 'outcome not understood: policy_denied']);
  },

  'the labels of a group are said, and a group with none says nothing'() {
    assert.equal(callDetailText({ options: false, squire: null, status: null, record_key: null, key_not_valid: 0 }), null);
    assert.equal(callDetailText({}), null, 'a proxy without these fields');
    assert.equal(
      callDetailText({ options: true, squire: 'pages', status: '403', record_key: null, key_not_valid: 0 }),
      'a refused options request: the path may be a pattern; through the squire pages; last HTTP 403');
    assert.equal(callDetailText({ record_key: 'mem:1', key_not_valid: 2 }),
      'last record mem:1; 2 writes named a record key that is not valid');
  },

  'each kind of key is named, and an unknown one is not guessed'() {
    assert.equal(heldText('sig'), 'agent key');
    assert.equal(heldText('sig-att'), 'attested key');
    assert.match(heldText('sig-static'), /^static key/);
    assert.equal(heldText('sig-new'), 'unknown kind of key (sig-new)');
    assert.equal(heldText(null), 'not recorded');
  },

  'a caller never seen on the new door is absent, not failing and not clean'() {
    assert.deepEqual(movedText({ moved: 'not_seen', new_door: null }), ['dim', 'not seen on the new door']);
  },

  'a failing caller says why: stuck first, then never succeeded, then trouble since'() {
    const row = (new_door) => ({ moved: 'failing', new_door });
    assert.deepEqual(movedText(row({ stuck: 2, last_ok: 5 })), ['v-bad', '2 write(s) stuck']);
    assert.deepEqual(movedText(row({ stuck: 0, last_ok: null })), ['v-bad', 'never succeeded on the new door']);
    assert.deepEqual(movedText(row({ stuck: 0, last_ok: 5 })), ['v-bad', 'trouble since its last success']);
  },

  'a clean caller is green, and a state this page does not know is not'() {
    assert.deepEqual(movedText({ moved: 'clean', new_door: {} }), ['v-ok', 'clean on the new door']);
    assert.deepEqual(movedText({ moved: 'stale', new_door: { last_ok: 5 } }), ['v-warn', 'no success inside the run window']);
    assert.equal(movedText({ moved: 'something_new' })[0], 'v-warn');
  },

  'no old-door count is "no count", never "quiet"'() {
    assert.deepEqual(oldDoorText({ old_door: null }), ['dim', 'no count']);
    assert.deepEqual(oldDoorText({}), ['dim', 'no count']);
    assert.deepEqual(oldDoorText({ old_door: { calls: 0 } }), ['v-ok', 'quiet']);
    assert.deepEqual(oldDoorText({ old_door: { calls: 3 } }), ['v-warn', '3 call(s)']);
    assert.deepEqual(oldDoorText({ old_door: { calls: 3, unit: 'script, cli' } }), ['v-warn', '3 call(s) by script, cli']);
    assert.deepEqual(oldDoorText({ old_door: { calls: 0, unit: 'cli' } }), ['v-ok', 'quiet']);
  },

  'a count of connections is never worded as a count of calls'() {
    assert.deepEqual(oldDoorText({ old_door: { calls: 3 } }, 'connections'), ['v-warn', '3 connection(s)']);
    assert.deepEqual(oldDoorText({ old_door: { calls: 0 } }, 'connections'), ['v-ok', 'quiet']);
    assert.match(oldDoorUnitText('connections'), /not calls/);
    assert.equal(oldDoorUnitText(undefined), 'calls');
    assert.match(oldDoorUnitText('bytes'), /does not know \(bytes\)/);
  },

  'a key id on a failed signature is a claim and says so'() {
    const k = keyIdText({ kind: 'denial', reason: 'bad_signature', kid: 'abab' });
    assert.equal(k.text, 'key id claimed: abab (unverified)');
    assert.match(k.tip, /anyone can send another agent's key id/);
    assert.match(k.tip, /no key id proves nothing/);
  },

  'a key id on a forged sender is the key that signed'() {
    const k = keyIdText({ kind: 'security', reason: 'forged_sender', kid: 'abab' });
    assert.equal(k.text, 'signed by key abab');
  },

  'a denial that happens to be called forged_sender is still only a claim'() {
    const k = keyIdText({ kind: 'denial', reason: 'forged_sender', kid: 'abab' });
    assert.match(k.text, /unverified/);
  },

  'a group with no key id shows no key line'() {
    assert.equal(keyIdText({ kind: 'denial', reason: 'bad_signature', kid: null }), null);
    assert.equal(keyIdText({ kind: 'denial', reason: 'bad_signature' }), null);
  },
};

for (const [name, test] of Object.entries(tests)) {
  try {
    test();
  } catch (err) {
    console.error(`calls: FAILED: ${name}`);
    throw err;
  }
}
console.log(`calls: ok (${Object.keys(tests).length} tests)`);
