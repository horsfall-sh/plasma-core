// Tests for the words the Permissions tab shows for one options answer.
// Run: node console/web/test/permissions.mjs   -- prints "permissions: ok" and exits 0, or throws.
//
// As in lifecycles.mjs, app.js is not imported: only the pure code between the
// `permissions:begin` and `permissions:end` markers is taken and run.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('../app.js', import.meta.url), 'utf8');
const begin = src.indexOf('/* permissions:begin');
const end = src.indexOf('/* permissions:end */');
assert.ok(begin > 0 && end > begin, 'the permissions markers are missing from app.js');
const { permissionsText } = new Function(`${src.slice(begin, end)}; return { permissionsText };`)();

const rule = (id, effect, extra = {}) => ({ id, effect, pattern: 'ops/**', classes: [], via: '*', ...extra });
const view = (extra) => ({
  asked: 'ops/a/b',
  kind: 'path',
  identity: 'smoke-sender',
  allow: null,
  methods: null,
  class: null,
  rules: [],
  rules_not_understood: 0,
  items_not_understood: 0,
  more: false,
  ...extra,
});

const tests = {
  'an allowed path names what is allowed, its methods and class'() {
    const v = view({ allow: ['call'], methods: ['get', 'put'], class: 'admin', rules: [rule('r1', 'allow')] });
    const t = permissionsText(v);
    // A-258, finding 41: the answer is the bus's word, served and not checked, so never green.
    assert.equal(t.tone, 'info');
    assert.equal(t.headline, 'smoke-sender may call on ops/a/b');
    assert.ok(t.notes.includes('methods: get, put'));
    assert.ok(t.notes.includes('class: admin'));
  },

  'a path with nothing allowed is red'() {
    const t = permissionsText(view({ allow: [], rules: [rule('r0', 'deny')] }));
    assert.equal(t.tone, 'bad');
    assert.equal(t.headline, 'smoke-sender may do nothing on ops/a/b');
    assert.equal(t.rules[0].tone, 'v-bad');
  },

  'a pattern is rules only, and more says narrow it'() {
    const t = permissionsText(view({ kind: 'pattern', asked: 'ops/**', rules: [rule('r1', 'allow')], more: true }));
    assert.equal(t.tone, 'warn');
    assert.equal(t.headline, '1 rule touches ops/** for smoke-sender');
    assert.ok(t.notes.some((n) => n.startsWith('More rules match')));
    assert.ok(!t.notes.some((n) => n.startsWith('methods:')));
  },

  'for a path, a rule not understood is amber: the table is short, the allow list is not'() {
    const t = permissionsText(view({ allow: ['call'], rules_not_understood: 2 }));
    assert.equal(t.tone, 'warn');
    assert.ok(t.notes.some((n) => n.startsWith('2 rules are not shown in the table below')));
  },

  'for a pattern, a rule not understood is red: a missing deny reads wider'() {
    const t = permissionsText(view({ kind: 'pattern', asked: 'ops/**', rules_not_understood: 1 }));
    assert.equal(t.tone, 'bad');
    const said = '1 rule in the answer had a shape this console does not understand and is not listed.';
    assert.ok(t.notes.some((n) => n.startsWith(said)));
  },

  'an allow or method item not understood is amber and said'() {
    const t = permissionsText(view({ allow: ['call'], items_not_understood: 1 }));
    assert.equal(t.tone, 'warn');
    assert.ok(t.notes.some((n) => n.startsWith('1 item of allow or methods was not understood')));
  },

  'no rules reads as refused for a path and as untouched for a pattern'() {
    assert.equal(permissionsText(view({ allow: [] })).empty, 'No rule applies. Nothing allows it, so it is refused.');
    assert.equal(permissionsText(view({ kind: 'pattern' })).empty, 'No rule touches this pattern.');
  },

  'every answer says it is unsigned and that enrolment is not checked'() {
    for (const v of [view({ allow: ['call'] }), view({ kind: 'pattern' })]) {
      const t = permissionsText(v);
      assert.ok(t.notes.some((n) => n.startsWith('This answer is not signed')));
      assert.ok(t.notes.some((n) => n.startsWith('This identity is not checked as enrolled')));
    }
  },

  'a rule row shows its fields, and no classes reads as any'() {
    const rules = [rule('r2', 'allow', { via: 'group:crew' }), rule('r3', 'allow', { classes: ['a', 'b'] })];
    const t = permissionsText(view({ rules }));
    assert.deepEqual(t.rules[0].cells, ['r2', 'allow', 'ops/**', 'any', 'group:crew']);
    assert.deepEqual(t.rules[1].cells, ['r3', 'allow', 'ops/**', 'a, b', '*']);
    assert.equal(t.rules[0].tone, '');
  },
};

for (const [name, fn] of Object.entries(tests)) {
  try {
    fn();
  } catch (e) {
    console.error(`FAIL ${name}`);
    throw e;
  }
}
console.log(`permissions: ok (${Object.keys(tests).length} tests)`);
