// The desk's sign-in page (console/plasma-core-desk/web), run as it is shipped on a small
// stand-in for the browser: a new device's name, every way an enrolment can fail, and the line
// the page gives for the Mac, which is really run here on a folder made for the test.
// Run: node console/web/test/desk-sign-in.mjs   -- prints "desk-sign-in: ok" and exits 0, or
// names every failing test and exits 1.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DESK = new URL('../../plasma-core-desk/', import.meta.url);
const HTML = readFileSync(new URL('web/sign-in.html', DESK), 'utf8');
const JS = readFileSync(new URL('web/sign-in.js', DESK), 'utf8');
const TOOL = fileURLToPath(new URL('tools/device-list.sh', DESK));
const INSTALL = readFileSync(new URL('../deploy/desk/README.md', DESK), 'utf8');
const ORIGIN = 'https://console.test:8443';
const HALF_AN_HOUR = 30 * 60 * 1000;

// Run a command and give it `typed` when it asks on the terminal. With `terminal`, it runs under
// util-linux's `script`, which gives it one; without, it is made the head of a new session,
// which has none. Its own input is closed or a pipe in both, never the terminal.
function run(command, { env, terminal, typed }) {
  const [program, args] = terminal
    ? ['script', ['-qec', command, '/dev/null']]
    : ['bash', ['-c', command]];
  return new Promise((resolve, reject) => {
    const child = spawn(program, args, {
      env: { ...env, SHELL: '/bin/sh' }, detached: true, stdio: [terminal ? 'pipe' : 'ignore', 'pipe', 'pipe'],
    });
    let said = '';
    let answered = false;
    const hear = (chunk) => {
      said += chunk;
      if (terminal && !answered && said.includes('[yes/no]')) {
        answered = true;
        child.stdin.write(`${typed}\n`);
      }
    };
    child.stdout.on('data', hear);
    child.stderr.on('data', hear);
    const late = setTimeout(() => process.kill(-child.pid, 'SIGKILL'), 30_000);
    child.on('error', reject);
    child.on('close', (status) => {
      clearTimeout(late);
      resolve({ ok: status === 0, said, asked: answered });
    });
  });
}

// ---- the stand-in ------------------------------------------------------------------------------

// Every element of the page that has an id, with its attributes as the page writes them.
function elements() {
  const found = new Map();
  for (const [, tag, rest] of HTML.matchAll(/<([a-z0-9]+)((?:\s+[a-z-]+(?:="[^"]*")?)*)\s*>/g)) {
    const attrs = {};
    for (const [, name, value] of rest.matchAll(/([a-z-]+)(?:="([^"]*)")?/g)) attrs[name] = value ?? '';
    if (!attrs.id) continue;
    const classes = new Set((attrs.class ?? '').split(' ').filter(Boolean));
    found.set(attrs.id, {
      tag, attrs, classes, listeners: {}, textContent: '', value: attrs.value ?? '',
      hidden: 'hidden' in attrs, disabled: 'disabled' in attrs,
      classList: { toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)) },
      getAttribute: (name) => attrs[name] ?? null,
      addEventListener(event, fn) { (this.listeners[event] ||= []).push(fn); },
    });
  }
  return found;
}

const settle = async () => {
  for (let i = 0; i < 40; i += 1) await new Promise((next) => setImmediate(next));
};
const named = (name, message) => Object.assign(new Error(message), { name });
const fails = (error) => () => { throw error; };
const answer = (status, body) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => {
    if (body === undefined) throw new SyntaxError('Unexpected end of JSON input');
    return body;
  },
});

const KEY = { name: 'pixel-10', ...device(1) };

// A device's key as the desk would hold it. The points are no real keys: nothing here checks a
// passkey, and the list tool looks at the form only.
function device(n) {
  const id = Buffer.alloc(20, n).toString('base64url');
  const key = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, n)]).toString('base64url');
  const hex = createHash('sha256').update(`es256 ${id} ${key}`).digest('hex').slice(0, 24);
  return { id, key, code: hex.match(/.{4}/g).join('-') };
}
const line = (d) => `device ${d.name} es256 ${d.id} ${d.key} read 1`;

// The page, open in a browser. `over` changes one part of it: the desk's answers by path (a
// function of the how-manieth call, from 1), what the passkey prompts do, or the browser.
async function open(over = {}) {
  const found = elements();
  const sent = [];
  const made = [];
  const timers = new Map();
  const copied = [];
  const desk = {
    '/desk/health': () => answer(200, { list: null, refusal: null }),
    '/desk/challenge': () => answer(200, { challenge: 'AAAA', rpId: 'console.test' }),
    '/desk/enrol': () => answer(200, {
      name: KEY.name, code: KEY.code, line: line(KEY), synced: false, asked: '2026-12-24T10:20:00Z',
      signer: 'AAAAC3NzaC1lZDI1NTE5', first: 1,
    }),
    ...over.desk,
  };
  const fetch = async (path, init) => {
    sent.push({ path, body: init.body ? JSON.parse(init.body) : null });
    return desk[path](sent.filter((s) => s.path === path).length);
  };
  const response = { getPublicKey: () => new Uint8Array(91), getPublicKeyAlgorithm: () => -7 };
  const signed = { authenticatorData: [1], clientDataJSON: [2], signature: [3] };
  const credentials = {
    create: async (options) => {
      made.push(options.publicKey);
      return over.create ? over.create(response) : { rawId: new Uint8Array(20), response };
    },
    get: async () => (over.get ? over.get() : { rawId: new Uint8Array(20), response: signed }),
  };
  const clipboard = { writeText: async (text) => { copied.push(text); } };
  const browser = {
    window: { location: { origin: ORIGIN, replace() {} }, PublicKeyCredential: class {}, ...over.window },
    document: { getElementById: (id) => found.get(id) ?? null },
    navigator: { credentials, clipboard, ...over.navigator },
    crypto: { getRandomValues: (bytes) => bytes },
    setTimeout: (fn, ms) => { timers.set(timers.size + 1, { fn, ms }); return timers.size; },
    clearTimeout: (id) => { if (timers.has(id)) timers.get(id).stopped = true; },
    fetch,
  };
  new Function(...Object.keys(browser), JS)(...Object.values(browser));
  await settle();
  const page = {
    el: (id) => found.get(id), sent, made, copied,
    timers: () => [...timers.values()].filter((t) => !t.stopped),
    enrolled: () => sent.filter((s) => s.path === '/desk/enrol').map((s) => s.body),
    said: () => found.get('enrol-said').textContent,
    async click(id) {
      if (found.get(id).disabled) return;
      for (const fn of found.get(id).listeners.click ?? []) fn({});
      await settle();
    },
    // Write into a field of the page, as a person does.
    async write(id, text) {
      found.get(id).value = text;
      for (const fn of found.get(id).listeners.input ?? []) fn({});
      await settle();
    },
    // Type a name and press the button, as a browser takes it: `maxlength` cuts what is typed,
    // and a form without `novalidate` whose field does not fit is stopped by the browser, with
    // no event for the page.
    async enrol(typed) {
      const { attrs } = found.get('name');
      const value = typed.slice(0, Number(attrs.maxlength ?? Infinity));
      found.get('name').value = value;
      const misfit = value === ''
        ? 'required' in attrs
        : attrs.pattern !== undefined && !new RegExp(`^(?:${attrs.pattern})$`, 'v').test(value);
      if (misfit && !('novalidate' in found.get('enrol-form').attrs)) return;
      if (found.get('make').disabled) return;
      for (const fn of found.get('enrol-form').listeners.submit ?? []) fn({ preventDefault() {} });
      await settle();
    },
  };
  return page;
}

// ---- the tests ---------------------------------------------------------------------------------

const tests = {
  async 'a name as people type it is taken, in the form the list can hold'() {
    const cases = [
      ['phone', 'phone'],
      ['Pixel 10', 'pixel-10'],
      ['phone ', 'phone'],
      ["Alice's iPhone", 'alices-iphone'],
      ['Alice\u2019s iPhone', 'alices-iphone'],
      ['  MacBook Pro (16) ', 'macbook-pro-16'],
      ['tab_2.0', 'tab-2-0'],
      ['T\u00e9l\u00e9phone', 'telephone'],
      ['-phone', 'phone'],
      ['a'.repeat(40), 'a'.repeat(32)],
      [`${'a'.repeat(31)} b`, 'a'.repeat(31)],
    ];
    for (const [typed, want] of cases) {
      const page = await open();
      await page.enrol(typed);
      assert.deepEqual(page.enrolled().map((e) => e.name), [want], `${typed}: ${page.said()}`);
      assert.match(want, /^[a-z0-9][a-z0-9-]{0,31}$/);
      assert.equal(page.made[0].user.name, want, 'the passkey has the name the list will have');
      assert.equal(page.el('name').value, want, 'and the person sees it');
      assert.equal(page.el('enrolled').hidden, false);
      assert.equal(page.el('code').textContent, KEY.code);
      assert.equal(page.el('enrol-said').classes.has('bad'), false);
    }
  },

  async 'a name nothing can be made of is refused in words, before any passkey is made'() {
    for (const typed of ['', '   ', '!!!', '-', '\u7535\u8bdd']) {
      const page = await open();
      await page.enrol(typed);
      assert.match(page.said(), /letter/, `"${typed}"`);
      assert.ok(page.el('enrol-said').classes.has('bad'));
      assert.equal(page.made.length, 0);
      assert.deepEqual(page.sent.map((s) => s.path), ['/desk/health']);
    }
  },

  async 'every enrolment that fails says why in words'() {
    const gone = fails(new TypeError('Failed to fetch'));
    const on = (n, other) => (call) =>
      (call === n ? other() : answer(200, { challenge: 'AAAA', rpId: 'console.test' }));
    const listed = 'this passkey is already on the device list in force';
    const cases = [
      ['the first prompt is closed', { create: fails(named('NotAllowedError', 'x')) }, /No passkey was made/],
      ['no key of that kind', { create: fails(named('NotSupportedError', 'x')) }, /ES256/],
      ['no screen lock', { create: fails(named('ConstraintError', 'x')) }, /screen lock/],
      ['a passkey is there', { create: fails(named('InvalidStateError', 'x')) }, /already holds a passkey/],
      ['another name', { create: fails(named('SecurityError', 'x')) }, /own name/],
      ['another fault', { create: fails(named('UnknownError', 'The manager is away.')) }, /The manager is away/],
      ['a fault with no text', { create: fails(named('UnknownError', '')) }, /UnknownError/],
      ['no passkey comes back', { create: () => null }, /gave no passkey/],
      ['an old browser', { create: () => ({ rawId: new Uint8Array(20), response: {} }) }, /too old/],
      ['another algorithm', {
        create: (r) => ({ rawId: new Uint8Array(20), response: { ...r, getPublicKeyAlgorithm: () => -257 } }),
      }, /ES256/],
      ['the second prompt is closed', { get: fails(named('NotAllowedError', 'x')) }, /second prompt/],
      ['no proof comes back', { get: () => null }, /gave no answer/],
      ['no desk at the first step', { desk: { '/desk/challenge': on(1, gone) } }, /does not answer/],
      ['no desk at the second step', { desk: { '/desk/challenge': on(2, gone) } }, /does not answer/],
      ['no desk at the last step', { desk: { '/desk/enrol': gone } }, /does not answer/],
      ['a refusal', { desk: { '/desk/enrol': () => answer(400, { code: 'refused', detail: listed }) } },
        new RegExp(listed)],
      ['a refusal with no reason', { desk: { '/desk/enrol': () => answer(502) } }, /502/],
      ['an answer that is none', { desk: { '/desk/enrol': () => answer(200) } }, /cannot be read/],
    ];
    for (const [what, over, want] of cases) {
      const page = await open(over);
      await page.enrol('phone');
      assert.match(page.said(), want, what);
      assert.doesNotMatch(page.said(), /undefined|null|TypeError|Failed to fetch|is not a function|Cannot read/, what);
      assert.ok(page.el('enrol-said').classes.has('bad'), what);
      assert.equal(page.el('enrolled').hidden, true, `${what}: no code is shown`);
      assert.equal(page.el('make').disabled, false, `${what}: the button works again`);
      assert.equal(page.timers().length, 0, what);
    }
  },

  async 'a browser without passkeys says so beside the button that does nothing'() {
    const page = await open({ window: { PublicKeyCredential: undefined } });
    assert.equal(page.el('make').disabled, true);
    assert.match(page.said(), /passkeys/);
    assert.match(page.el('said').textContent, /passkeys/);
  },

  async 'the code goes when the desk has let the key go'() {
    const page = await open();
    await page.enrol('phone');
    await page.enrol('phone');
    const timers = page.timers();
    assert.deepEqual(timers.map((t) => t.ms), [HALF_AN_HOUR], 'one timer: that of the last key');
    assert.equal(page.el('enrolled').hidden, false);
    timers[0].fn();
    assert.equal(page.el('enrolled').hidden, true);
    assert.match(page.said(), /half an hour/i);
    assert.ok(page.el('enrol-said').classes.has('bad'));
  },

  async 'the line for the Mac can be copied, or the page says that it could not'() {
    const page = await open();
    await page.enrol('phone');
    await page.click('copy');
    assert.deepEqual(page.copied, [page.el('command').textContent]);
    assert.match(page.el('copy-said').textContent, /Copied/);
    for (const clipboard of [undefined, { writeText: async () => { throw named('NotAllowedError', 'x'); } }]) {
      const other = await open({ navigator: { clipboard } });
      await other.enrol('phone');
      await other.click('copy');
      assert.match(other.el('copy-said').textContent, /did not copy/);
      assert.ok(other.el('copy-said').classes.has('bad'));
    }
  },

  async 'the folder on the Mac is the person\'s to choose, and the line follows it'() {
    const page = await open();
    const command = () => page.el('command').textContent;
    await page.enrol('phone');
    assert.equal(page.el('folder').value, '~/console-list', 'one is there to start with');
    const parts = (folder) => `bash ${folder}/device-list.sh add ${folder} --first 1 `;
    assert.ok(command().startsWith(parts('~/console-list')), command());
    for (const [typed, folder] of [
      ['~/.ai_console', '~/.ai_console'],
      [' ~/lists/console/ ', '~/lists/console'],
      ['/srv/console-list', '/srv/console-list'],
    ]) {
      await page.write('folder', typed);
      assert.ok(command().startsWith(parts(folder)), command());
      assert.equal(page.el('copy').disabled, false);
      await page.click('copy');
      assert.equal(page.copied.at(-1), command());
    }
    // What a shell would take apart, or not find from where the line is pasted, gives no line.
    const before = page.copied.length;
    const others = ['', 'lists', '~', '/', '~/my lists', '~/a;b', '~/$(id)', '~/a`b`', '~bob/x', '~/a"b', "~/a'b",
      '~/a\nb', '$HOME/x'];
    for (const typed of others) {
      await page.write('folder', typed);
      assert.equal(command(), '', typed);
      assert.match(page.el('copy-said').textContent, /~\/name/, typed);
      assert.ok(page.el('copy-said').classes.has('bad'), typed);
      await page.click('copy');
      assert.equal(page.copied.length, before, typed);
    }
    await page.write('folder', '~/again');
    assert.ok(command().startsWith(parts('~/again')), command());
    assert.equal(page.el('copy-said').textContent, '');
  },

  async 'the install steps name the namespace the desk runs in'() {
    // Only a kubectl step counts: the text also names a grep for the example namespace.
    assert.doesNotMatch(INSTALL, /kubectl -n plasma-core-dev\b/);
    assert.match(INSTALL, /-n plasma-trial create configmap plasma-core-desk-device-list/);
  },

  async 'the line for the Mac has nothing left to fill in, and it runs'() {
    const shown = async (d, signer, first) => {
      const said = { name: d.name, code: d.code, line: line(d), synced: false, asked: 'x', signer, first };
      const page = await open({ desk: { '/desk/enrol': () => answer(200, said) } });
      await page.enrol(d.name);
      await page.write('folder', '~/.ai_console');
      const command = page.el('command').textContent;
      assert.doesNotMatch(command, /[<>\n\\]|undefined|null/, command);
      // Signing is the person's own act: the line never answers the tool's question for them.
      assert.doesNotMatch(command, /--yes/, command);
      assert.ok(command.includes(d.code) && command.includes(ORIGIN), command);
      return command;
    };
    const phone = { name: 'phone', ...device(2) };
    const mac = { name: 'mac', ...device(3) };
    assert.match(await shown(phone, 'AAAA', 7), / --first 7 /);
    assert.doesNotMatch(await shown(phone, 'AAAA', null), /--first/);

    const home = mkdtempSync(join(tmpdir(), 'desk-sign-in-'));
    try {
      const folder = join(home, '.ai_console');
      const bin = join(home, 'bin');
      for (const dir of ['.ssh', '.ai_console', 'bin']) mkdirSync(join(home, dir), { mode: 0o700 });
      const newKey = (name) => spawnSync('ssh-keygen',
        ['-q', '-t', 'ed25519', '-N', '', '-C', 'a test key', '-f', join(home, '.ssh', name)], { stdio: 'ignore' });
      if (newKey('another').status !== 0 || newKey('the-one').status !== 0) {
        console.error('SKIPPED: no ssh-keygen here, so the line for the Mac was not run');
        return;
      }
      if (process.platform !== 'linux') {
        console.error('SKIPPED: no util-linux script here, so the line for the Mac was not run');
        return;
      }
      const publicFile = join(home, '.ssh', 'the-one.pub');
      const signer = readFileSync(publicFile, 'utf8').split(' ')[1];
      copyFileSync(TOOL, join(folder, 'device-list.sh'));
      // The desk, as the tool asks it: a `curl` that answers with the waiting key's line.
      writeFileSync(join(bin, 'curl'),
        `#!/bin/sh\nprintf '%s\\n' "$@" > '${join(home, 'asked')}'\ncat '${join(home, 'waiting')}'\n`);
      chmodSync(join(bin, 'curl'), 0o755);
      const env = { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}` };
      delete env.SSH_AUTH_SOCK;
      // The line as pasted, with its input a pipe: the answer can come only from the terminal.
      const paste = async (d, first, { typed = 'yes', terminal = true } = {}) => {
        const command = await shown(d, signer, first);
        writeFileSync(join(home, 'waiting'), JSON.stringify({ name: d.name, code: d.code, line: line(d), synced: false }));
        writeFileSync(join(home, 'pasted'), `${command}\n`);
        return run(`true | bash '${join(home, 'pasted')}'`, { env, terminal, typed });
      };
      const list = () => readFileSync(join(folder, 'device-list'), 'utf8').trimEnd().split('\n');

      // With no terminal there is nobody to ask: nothing is signed.
      let ran = await paste(phone, 5, { terminal: false });
      assert.ok(!ran.ok && /no terminal to ask on: nothing was signed/.test(ran.said), ran.said);
      assert.ok(!existsSync(join(folder, 'device-list')), ran.said);

      // Any answer but yes signs nothing.
      ran = await paste(phone, 5, { typed: 'no' });
      assert.ok(ran.asked && !ran.ok && /nothing was signed/.test(ran.said), ran.said);
      assert.ok(!existsSync(join(folder, 'device-list')), ran.said);

      // The first device: the folder holds no list, and the line brings the first number. The
      // name and the number of devices stand before the question.
      ran = await paste(phone, 5);
      assert.ok(ran.asked && ran.ok, ran.said);
      const named = ran.said.indexOf('new device: phone, one key on 1 device(s)');
      assert.ok(named >= 0 && named < ran.said.indexOf('[yes/no]'), ran.said);
      assert.deepEqual([list()[1], ...list().slice(4)], ['number 5', line(phone)]);
      assert.ok(existsSync(join(folder, 'device-list.sig')));
      const asked = readFileSync(join(home, 'asked'), 'utf8').split('\n');
      assert.ok(asked.includes(`${ORIGIN}/desk/pending`) && asked.includes(`code=${phone.code}`), asked.join(' '));

      // The next one, enrolled before the desk has the first list: its line still brings the
      // first number, and the tool goes on from the list in the folder.
      ran = await paste(mac, 5);
      assert.ok(ran.ok, ran.said);
      assert.deepEqual([list()[1], ...list().slice(4)], ['number 6', line(phone), line(mac)]);

      // The approval key's public file is not there: nothing is signed, and the tool says what
      // is missing.
      rmSync(publicFile);
      ran = await paste({ name: 'tablet', ...device(4) }, null);
      assert.ok(!ran.ok && /--key is empty/.test(ran.said), ran.said);
      assert.equal(list()[1], 'number 6');
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  },
};

const failed = [];
for (const [name, test] of Object.entries(tests)) {
  try {
    await test();
  } catch (e) {
    failed.push(name);
    console.error(`FAILED: ${name}\n${e.stack || e}\n`);
  }
}
if (failed.length) {
  console.error(`desk-sign-in: ${failed.length} of ${Object.keys(tests).length} tests failed`);
  process.exit(1);
}
console.log(`desk-sign-in: ok (${Object.keys(tests).length} tests)`);
