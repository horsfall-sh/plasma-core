// A small stand-in for the browser, enough to run the real app.js renderers under node.
//
// Not a DOM: only what the page's own code touches (text, class, children, a few attributes).
// The point is that the tests call the same loadAsk / renderAsk / renderMeasure the browser
// runs, on the JSON the console serves, and then read the text a person would see.
import { readFileSync } from 'node:fs';

export class Node {
  constructor(tag) {
    this.tagName = tag;
    this.children = [];
    this.className = '';
    this.attrs = {};
    this.dataset = {};
    this.style = {};
    this.listeners = {};
    this.title = '';
    this.hidden = false;
    this.value = '';
    this.checked = false;
    this._text = '';
  }
  get textContent() {
    return this._text + this.children.map((c) => c.textContent).join('');
  }
  set textContent(t) {
    this.children = [];
    this._text = String(t);
  }
  appendChild(n) {
    this.children.push(n);
    return n;
  }
  append(...ns) {
    for (const n of ns) this.appendChild(typeof n === 'string' ? text(n) : n);
  }
  prepend(n) {
    this.children.unshift(n);
  }
  // As the browser does it: before `ref`, at the end when `ref` is null, and a `ref` that is not
  // a child here is a fault of the caller.
  insertBefore(n, ref) {
    if (ref === null || ref === undefined) return this.appendChild(n);
    const at = this.children.indexOf(ref);
    if (at < 0) throw new Error('insertBefore: the reference node is not a child of this node');
    this.children.splice(at, 0, n);
    return n;
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
  }
  getAttribute(k) {
    return this.attrs[k] ?? null;
  }
  addEventListener(ev, fn) {
    (this.listeners[ev] ||= []).push(fn);
  }
  click() {
    for (const fn of this.listeners.click || []) fn({ target: this });
  }
  // Every descendant with this tag, in document order.
  all(tag) {
    const out = [];
    const walk = (n) => {
      for (const c of n.children) {
        if (c.tagName === tag) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelectorAll(sel) {
    return this.all(sel);
  }
  // Every descendant whose class list holds `cls`.
  byClass(cls) {
    const out = [];
    const walk = (n) => {
      for (const c of n.children) {
        if (String(c.className).split(' ').includes(cls)) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
}

const text = (t) => {
  const n = new Node('#text');
  n.textContent = t;
  return n;
};

// A table as rows of cell text.
export const tableRows = (table) => table.all('tr').map((r) => r.children.map((c) => c.textContent));

/**
 * Load the page's script with a stub document and a `fetch` that answers from `routes`
 * (path with query -> { status, body }). Returns the page's own functions and state, and any
 * further top-level names of the page the test asks for in `more`.
 */
export function loadPage(appUrl, routes, more = []) {
  const byId = new Map();
  const document = {
    getElementById(id) {
      if (!byId.has(id)) byId.set(id, new Node('div'));
      return byId.get(id);
    },
    createElement: (tag) => new Node(tag),
    createElementNS: (_ns, tag) => new Node(tag),
    createTextNode: text,
    querySelector: () => new Node('main'),
    querySelectorAll: () => [],
    addEventListener() {},
  };
  const asked = [];
  const fetch = async (path) => {
    asked.push(path);
    const hit = routes[path];
    const status = hit ? hit.status : 404;
    const body = hit ? hit.body : { code: 'not_found', detail: `no fixture for ${path}` };
    return { ok: status >= 200 && status < 300, status, json: async () => body };
  };
  const src = readFileSync(appUrl, 'utf8');
  const cut = src.lastIndexOf('\nboot();');
  if (cut < 0) throw new Error('app.js no longer ends by calling boot(): fix the page loader');
  // The page starts itself with boot(); the tests start only the part they look at.
  const page = new Function(
    'window', 'document', 'fetch', 'Node',
    `${src.slice(0, cut)}
     return { ${['state', 'loadAsks', 'loadAsk', 'openAsk', 'renderAsk', 'renderAskPicker', 'loadLeakage', 'outcomeSpan', ...more].join(', ')} };`,
  )({}, document, fetch, Node);
  return { ...page, $: (id) => document.getElementById(id), asked };
}

export const fixture = (name) =>
  JSON.parse(readFileSync(new URL(`fixtures/served/${name}`, import.meta.url), 'utf8'));
