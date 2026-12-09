#!/usr/bin/env python3
"""adr-validate: check fleet-standard YAML ADRs (W-19, schema v1). Python 3 stdlib only.

Usage:
  adr-validate.py [DIR]           validate every NNNN-NN-slug.yaml in DIR (default docs/adr) and DIR/INDEX.yaml
                                  NNNN-00 is the parent ADR; NNNN-01, -02 ... are its sub-ADRs (a plain ls sorts them together)
  adr-validate.py --show NNNN [DIR]  print the effective spec: the parent's spec plus each sub's, in order
  adr-validate.py --cites F...    warn-only: say which files cite no ADR id (always exit 0)
  adr-validate.py --file F        validate one file's own fields only (no cross-references, no index)
  adr-validate.py --index [DIR]   print the INDEX.yaml that DIR's ADRs call for
Exit 0 = clean, 1 = findings (each printed as "path: message"), 2 = usage or unreadable.

The ADR YAML is a strict subset so no YAML library is needed (the pod has none):
  - 2-space indents, no tabs; full-line comments only; one top-level mapping.
  - scalars: plain, or "double quoted" (only \\" and \\\\ escapes); null; block literal "|" for text.
  - lists: block "- item" nested 2 deeper than the key, or one-line flow "[a, b]" / "[]".
  - alternatives: block list of mappings ("- option: ..." then "  why: ...").
  - a plain scalar must not start with { & * ! | > % @ or a backtick, nor contain ": " or " #".
"""
import os
import re
import sys

KEYS = ["id", "title", "status", "superseded_by", "supersedes", "implementation",
        "date", "context", "deciders", "sources", "decision", "spec",
        "consequences", "alternatives"]
SUB_KEYS = ["id", "title", "status", "parent", "sub", "change_kind", "what_changes", "why",
            "implementation", "date", "deciders", "sources", "spec", "consequences"]
CHANGE_KINDS = ["adjustment", "drift-correction", "amendment", "extension"]
STATUSES = ["proposed", "accepted", "implemented", "partially-implemented",
            "not-implemented", "superseded", "deprecated", "rejected"]
IMPL = ["implemented", "partial", "not-implemented"]
ID_RE = re.compile(r"^ADR-[a-z0-9][a-z0-9-]*-([0-9]{4})-([0-9]{2})$")
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
FILE_RE = re.compile(r"^([0-9]{4})-([0-9]{2})-([a-z0-9][a-z0-9-]*)\.yaml$")
EVID_RE = re.compile(r"(@[0-9a-f]{7,40}\b|\bjob[= ]\S+|\bPASS (?=\S*[0-9])(?:[a-z0-9]+-)*[0-9a-f]{6,}\b)")
BAD_START = set("{&*!|>%@`")


class ParseError(Exception):
    pass


def _scalar(s):
    s = s.strip()
    if s == "" or s == "null":
        return None
    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"'):
            raise ParseError("unterminated double quote: " + s[:40])
        body = s[1:-1]
        out, i = [], 0
        while i < len(body):
            c = body[i]
            if c == "\\":
                if i + 1 >= len(body) or body[i + 1] not in '"\\':
                    raise ParseError("only \\\" and \\\\ escapes are allowed: " + s[:40])
                out.append(body[i + 1])
                i += 2
            elif c == '"':
                raise ParseError("unescaped quote inside quotes: " + s[:40])
            else:
                out.append(c)
                i += 1
        return "".join(out)
    if s[0] in BAD_START:
        raise ParseError("plain scalar may not start with %r: %s" % (s[0], s[:40]))
    if ": " in s or " #" in s or s.endswith(":"):
        raise ParseError("quote this value (contains ': ' or ' #'): " + s[:40])
    return s


def _flow(s):
    inner = s.strip()[1:-1].strip()
    if inner == "":
        return []
    items, cur, q = [], [], False
    for c in inner:
        if c == '"':
            q = not q
            cur.append(c)
        elif c == "," and not q:
            items.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    items.append("".join(cur))
    if q:
        raise ParseError("unterminated quote in flow list: " + s[:40])
    out = []
    for it in items:
        v = _scalar(it)
        if v is None:
            raise ParseError("empty item in flow list: " + s[:40])
        out.append(v)
    return out


class Lines:
    def __init__(self, text):
        self.raw = text.split("\n")
        self.i = 0

    def indent_of(self, line):
        n = len(line) - len(line.lstrip(" "))
        if "\t" in line[:n + 1]:
            raise ParseError("tab in indentation: " + line[:40])
        return n

    def skip(self):
        while self.i < len(self.raw):
            t = self.raw[self.i].strip()
            if t == "" or t.startswith("#"):
                self.i += 1
            else:
                break

    def peek(self):
        self.skip()
        if self.i >= len(self.raw):
            return None
        return self.raw[self.i]


def _block(ls, indent):
    line = ls.peek()
    if line is None:
        raise ParseError("missing nested block")
    if ls.indent_of(line) != indent:
        raise ParseError("expected indent %d: %s" % (indent, line.strip()[:40]))
    if line.lstrip(" ").startswith("- ") or line.strip() == "-":
        return _list(ls, indent)
    return _map(ls, indent)


def _list(ls, indent):
    out = []
    while True:
        line = ls.peek()
        if line is None or ls.indent_of(line) < indent:
            return out
        if ls.indent_of(line) != indent:
            raise ParseError("bad list indent: " + line.strip()[:40])
        t = line.strip()
        if not t.startswith("- "):
            return out
        rest = t[2:].strip()
        if re.match(r'^[a-z_]+:( |$)', rest) and not rest.startswith('"'):
            ls.raw[ls.i] = " " * (indent + 2) + rest
            out.append(_map(ls, indent + 2))
        else:
            ls.i += 1
            if rest.startswith("["):
                raise ParseError("a flow list may not be a list item: " + rest[:40])
            v = _scalar(rest)
            if v is None:
                raise ParseError("empty list item")
            out.append(v)


def _map(ls, indent):
    out = {}
    while True:
        line = ls.peek()
        if line is None or ls.indent_of(line) < indent:
            return out
        if ls.indent_of(line) != indent:
            raise ParseError("bad indent: " + line.strip()[:40])
        t = line.strip()
        m = re.match(r'^([a-z_]+):(?: +(.*))?$', t)
        if not m:
            return out if t.startswith("- ") else _fail("not 'key: value': " + t[:40])
        key, val = m.group(1), (m.group(2) or "").strip()
        if key in out:
            raise ParseError("duplicate key: " + key)
        ls.i += 1
        if val == "|":
            body = []
            while ls.i < len(ls.raw):
                r = ls.raw[ls.i]
                if r.strip() == "":
                    body.append("")
                    ls.i += 1
                    continue
                if ls.indent_of(r) < indent + 2:
                    break
                body.append(r[indent + 2:])
                ls.i += 1
            out[key] = "\n".join(body).strip("\n")
        elif val == "":
            nxt = ls.peek()
            if nxt is not None and ls.indent_of(nxt) > indent:
                out[key] = _block(ls, indent + 2)
            else:
                out[key] = None
        elif val.startswith("["):
            if not val.endswith("]"):
                raise ParseError("flow list must close on the same line: " + val[:40])
            out[key] = _flow(val)
        else:
            out[key] = _scalar(val)


def _fail(msg):
    raise ParseError(msg)


def parse(text):
    ls = Lines(text)
    first = ls.peek()
    if first is None:
        raise ParseError("empty file")
    d = _map(ls, 0)
    rest = ls.peek()
    if rest is not None:
        raise ParseError("unparsed content: " + rest.strip()[:40])
    return d


def _strs(v):
    return isinstance(v, list) and all(isinstance(x, str) and x.strip() for x in v)


def _text(v):
    return isinstance(v, str) and v.strip() != ""


def check_context(c):
    """context is a mapping: scope{system, component, in_scope, out_of_scope, interfaces}, purpose, backstory."""
    f = []
    if not isinstance(c, dict) or list(c.keys()) != ["scope", "purpose", "backstory"]:
        return ["context must have exactly: scope, purpose, backstory (in that order)"]
    sc = c["scope"]
    skeys = ["system", "component", "in_scope", "out_of_scope", "interfaces"]
    if not isinstance(sc, dict) or list(sc.keys()) != skeys:
        f.append("context.scope must have exactly: " + ", ".join(skeys))
    else:
        for k in ("system", "component"):
            if not _text(sc[k]) or "\n" in sc[k]:
                f.append("context.scope.%s must be one non-empty line" % k)
        for k in ("in_scope", "out_of_scope", "interfaces"):
            v = [] if sc[k] is None else sc[k]
            if not _strs(v):
                f.append("context.scope.%s must be a list of lines ([] when none)" % k)
        if _strs(sc["in_scope"] or []) and not sc["in_scope"]:
            f.append("context.scope.in_scope needs at least one line")
    if not _text(c["purpose"]):
        f.append("context.purpose must be non-empty text (why the component exists)")
    if not _text(c["backstory"]):
        f.append("context.backstory must be non-empty text (how it came to be)")
    return f


def _status_impl(d, f, allow_superseded):
    """Status, superseded_by/supersedes (parents only) and implementation checks; returns status."""
    st = d["status"]
    if st not in STATUSES or (st == "superseded" and not allow_superseded):
        f.append("status must be one of: " + " | ".join(s for s in STATUSES if allow_superseded or s != "superseded"))
    sb = d.get("superseded_by")
    if allow_superseded and sb is not None and (not isinstance(sb, str) or not ID_RE.match(sb)):
        f.append("superseded_by must be null or an ADR id")
    if allow_superseded and st == "superseded" and sb is None:
        f.append("status superseded needs superseded_by")
    if allow_superseded and st != "superseded" and sb is not None:
        f.append("superseded_by is set but status is not superseded")
    sp = d.get("supersedes", [])
    if allow_superseded and (not isinstance(sp, list) or not all(isinstance(x, str) and ID_RE.match(x) for x in sp)):
        f.append("supersedes must be a list of ADR ids ([] when none)")
    im = d["implementation"]
    if not isinstance(im, dict) or list(im.keys()) != ["status", "evidence"]:
        f.append("implementation must have exactly: status, evidence")
    else:
        ist, ev = im["status"], im["evidence"]
        if ist not in IMPL:
            f.append("implementation.status must be one of: " + " | ".join(IMPL))
        if ev is None:
            ev = []
        if not _strs(ev):
            f.append("implementation.evidence must be a list of non-empty lines")
        else:
            for e in ev:
                if not EVID_RE.search(e):
                    f.append("evidence needs a repo@sha, a job=<id> result or a PASS id: " + e[:50])
            need = {"implemented": ("implemented", True),
                    "partially-implemented": ("partial", True),
                    "not-implemented": ("not-implemented", False),
                    "proposed": ("not-implemented", False)}
            if st in need:
                want, evid = need[st]
                if ist != want:
                    f.append("status %s needs implementation.status %s" % (st, want))
                if evid and not ev:
                    f.append("status %s needs at least one evidence line" % st)
            if ist in ("implemented", "partial") and not ev:
                f.append("implementation.status %s needs at least one evidence line" % ist)
    return st


def _id_vs_file(i, fname, want_sub):
    """want_sub is "00" for a parent, "NN" for a sub-ADR."""
    f = []
    m = ID_RE.match(i)
    if m and want_sub == "00" and m.group(2) != "00":
        f.append("a parent ADR id must end -00 (subs are NNNN-01, NNNN-02, ...)")
    if m and want_sub != "00" and m.group(2) == "00":
        f.append("a sub-ADR id must end -01 or higher")
    if fname:
        fm = FILE_RE.match(fname)
        if fm and m and not i.endswith("-%s-%s" % (fm.group(1), fm.group(2))):
            f.append("id number does not match the file name %s" % fname)
    return f


def is_sub_doc(d, fname):
    fm = FILE_RE.match(fname) if fname else None
    if fm:
        return fm.group(2) != "00"
    m = ID_RE.match(str(d.get("id", "")))
    return bool(m) and m.group(2) != "00"


def check_sub(d, fname=None):
    """Own-field findings for one sub-ADR (an adjustment, drift correction, amendment or extension of a parent)."""
    f = []
    keys = list(d.keys())
    for k in keys:
        if k not in SUB_KEYS:
            f.append("unknown key: " + k)
    miss = [k for k in SUB_KEYS if k not in d and k != "consequences"]
    for k in miss:
        f.append("missing key: " + k)
    known = [k for k in keys if k in SUB_KEYS]
    if not miss and known != [k for k in SUB_KEYS if k in d]:
        f.append("keys out of order (%s)" % ", ".join(SUB_KEYS))
    if miss:
        return f
    i = d["id"]
    mi = ID_RE.match(i) if isinstance(i, str) else None
    if not mi:
        f.append("id must match ADR-<project>-NNNN-NN")
    else:
        f.extend(_id_vs_file(i, fname, "NN"))
        p = d["parent"]
        if not isinstance(p, str) or not ID_RE.match(p) or not p.endswith("-" + mi.group(1) + "-00") \
                or p[:-8] != i[:-8]:
            f.append("parent must be the parent id of this ADR: ADR-<project>-%s-00" % mi.group(1))
        if d["sub"] != mi.group(2):
            f.append("sub must equal the id's last two digits (%s)" % mi.group(2))
    if not isinstance(d["title"], str) or not d["title"].strip() or "\n" in d["title"]:
        f.append("title must be one non-empty line")
    if d["change_kind"] not in CHANGE_KINDS:
        f.append("change_kind must be one of: " + " | ".join(CHANGE_KINDS))
    for k in ("what_changes", "why"):
        if not _text(d[k]):
            f.append("%s must be non-empty text" % k)
    _status_impl(d, f, False)
    if not isinstance(d["date"], str) or not DATE_RE.match(d["date"]):
        f.append("date must be YYYY-MM-DD")
    for k in ("deciders", "sources"):
        if not _strs(d[k]) or not d[k]:
            f.append("%s must be a non-empty list" % k)
    spec = d["spec"]
    if not _strs(spec or []) or not spec:
        f.append("spec must list the MUST lines this sub adds or alters (at least one)")
    else:
        for s in spec:
            if not re.search(r"\bMUST( NOT)?\b", s):
                f.append("spec line needs MUST or MUST NOT: " + s[:50])
    if d.get("consequences") is not None and not _strs(d["consequences"]):
        f.append("consequences must be a list of lines")
    return f


def check_adr(d, fname=None):
    """Own-field findings for one parsed ADR (a parent, NNNN-00; subs go to check_sub)."""
    if is_sub_doc(d, fname):
        return check_sub(d, fname)
    f = []
    keys = list(d.keys())
    for k in keys:
        if k not in KEYS:
            f.append("unknown key: " + k)
    miss = [k for k in KEYS if k not in d]
    for k in miss:
        f.append("missing key: " + k)
    known = [k for k in keys if k in KEYS]
    if not miss and known != KEYS:
        f.append("keys out of order: the status block comes first, in schema order (%s)" % ", ".join(KEYS))
    if miss:
        return f
    i = d["id"]
    if not isinstance(i, str) or not ID_RE.match(i):
        f.append("id must match ADR-<project>-NNNN")
    else:
        f.extend(_id_vs_file(i, fname, "00"))
    if not isinstance(d["title"], str) or not d["title"].strip() or "\n" in d["title"]:
        f.append("title must be one non-empty line")
    st = _status_impl(d, f, True)
    if not isinstance(d["date"], str) or not DATE_RE.match(d["date"]):
        f.append("date must be YYYY-MM-DD")
    for k in ("deciders", "sources"):
        if not _strs(d[k]) or not d[k]:
            f.append("%s must be a non-empty list" % k)
    if not isinstance(d["decision"], str) or not d["decision"].strip():
        f.append("decision must be non-empty text")
    f.extend(check_context(d["context"]))
    spec = d["spec"]
    if spec is None:
        spec = []
    if not _strs(spec):
        f.append("spec must be a list of lines")
    else:
        if not spec and st != "rejected":
            f.append("spec needs at least one normative line (only a rejected ADR may have none)")
        for s in spec:
            if not re.search(r"\bMUST( NOT)?\b", s):
                f.append("spec line needs MUST or MUST NOT: " + s[:50])
    if d["consequences"] is not None and not _strs(d["consequences"]):
        f.append("consequences must be a list of lines")
    alts = d["alternatives"]
    if alts is not None:
        if not isinstance(alts, list) or not all(
                isinstance(a, dict) and list(a.keys()) == ["option", "why"]
                and all(isinstance(a[k], str) and a[k].strip() for k in a) for a in alts):
            f.append("alternatives must be a list of {option, why}")
    return f


def load_dir(path):
    docs, finds = {}, []
    for name in sorted(os.listdir(path)):
        if name == "INDEX.yaml" or name.startswith("0000-") or not name.endswith(".yaml"):
            continue
        p = os.path.join(path, name)
        if not FILE_RE.match(name):
            finds.append((p, "file name must be NNNN-NN-slug.yaml (NN = 00 for the parent, 01.. for subs)"))
            continue
        try:
            with open(p, encoding="utf-8") as fh:
                d = parse(fh.read())
        except (ParseError, UnicodeDecodeError) as e:
            finds.append((p, "parse: %s" % e))
            continue
        own = check_adr(d, name)
        for m in own:
            finds.append((p, m))
        if not own:  # a doc with missing or bad fields stays out of cross/index, so they never see a half-built doc
            docs[name] = d
    return docs, finds


def cross(docs):
    finds = []
    ids = {}
    for name, d in docs.items():
        i = d.get("id")
        if i in ids:
            finds.append((name, "duplicate id %s (also %s)" % (i, ids[i])))
        ids[i] = name
    for name, d in docs.items():
        sb = d.get("superseded_by")
        if isinstance(sb, str):
            if sb not in ids:
                finds.append((name, "superseded_by %s does not exist" % sb))
            elif d.get("id") not in (docs[ids[sb]].get("supersedes") or []):
                finds.append((name, "%s does not list %s in supersedes" % (sb, d.get("id"))))
        for s in d.get("supersedes") or []:
            if s not in ids:
                finds.append((name, "supersedes %s does not exist" % s))
            elif docs[ids[s]].get("superseded_by") != d.get("id"):
                finds.append((name, "%s is not marked superseded_by %s" % (s, d.get("id"))))
    # sub-ADRs: the parent exists, the numbers have no gaps
    subs = {}
    for name, d in docs.items():
        m = ID_RE.match(str(d.get("id", "")))
        if m and m.group(2) != "00":
            par = d.get("parent")
            if par not in ids:
                finds.append((name, "parent %s does not exist" % par))
            else:
                subs.setdefault(par, []).append(int(m.group(2)))
    for par, nums in subs.items():
        nums.sort()
        if nums != list(range(1, len(nums) + 1)):
            finds.append((ids[par], "sub numbers of %s must run 01..%02d with no gaps; found %s"
                          % (par, len(nums), ", ".join("%02d" % n for n in nums))))
    return finds


def _children(docs):
    """parent id -> its sub docs sorted by number."""
    out = {}
    for d in docs.values():
        m = ID_RE.match(str(d.get("id", "")))
        if m and m.group(2) != "00":
            out.setdefault(d.get("parent"), []).append(d)
    for k in out:
        out[k].sort(key=lambda d: str(d["id"]))
    return out


def _q(s):
    return '"%s"' % str(s).replace("\\", "\\\\").replace('"', '\\"')


def index_text(docs):
    kids = _children(docs)
    rows = sorted((d for d in docs.values() if not is_sub_doc(d, None)), key=lambda d: str(d.get("id")))
    out = ["# Generated list of every ADR here: each parent (id, title, status, superseded_by) with its subs. Keep in sync with adr-validate.py --index."]
    out.append("adrs:")
    for d in rows:
        sb = d["superseded_by"] if d["superseded_by"] else "null"
        out.append("  - id: %s" % d["id"])
        out.append("    title: %s" % _q(d["title"]))
        out.append("    status: %s" % d["status"])
        out.append("    superseded_by: %s" % sb)
        ks = kids.get(d["id"], [])
        if not ks:
            out.append("    subs: []")
        else:
            out.append("    subs:")
            for k in ks:
                out.append("      - id: %s" % k["id"])
                out.append("        title: %s" % _q(k["title"]))
                out.append("        status: %s" % k["status"])
                out.append("        change_kind: %s" % k["change_kind"])
    if not rows:
        out[-1] = "adrs: []"
    return "\n".join(out) + "\n"


def show(docs, num):
    """The effective spec of ADR NNNN: the parent's spec plus each live sub's, in order."""
    par = [d for n, d in docs.items() if FILE_RE.match(n) and FILE_RE.match(n).group(1) == num
           and FILE_RE.match(n).group(2) == "00"]
    if not par:
        return None
    d = par[0]
    out = ["%s  [%s]  %s" % (d["id"], d["status"], d["title"])]
    if d["status"] == "superseded":
        out.append("SUPERSEDED by %s: read that one instead." % d["superseded_by"])
    out.append("")
    out.append("spec (parent):")
    out += ["  - " + s for s in (d["spec"] or [])]
    for k in _children(docs).get(d["id"], []):
        if k["status"] in ("rejected", "deprecated"):
            out += ["", "sub %s [%s] %s: not in force, skipped" % (k["sub"], k["status"], k["change_kind"])]
            continue
        note = " (proposed: not yet in force)" if k["status"] == "proposed" else ""
        out += ["", "sub %s [%s] %s%s: %s" % (k["sub"], k["status"], k["change_kind"], note, k["title"]),
                "  changes: " + " ".join(str(k["what_changes"]).split())]
        out += ["  - " + s for s in k["spec"]]
    return "\n".join(out) + "\n"


CITE_RE = re.compile(r"\bADR-[a-z0-9][a-z0-9-]*-[0-9]{4}-[0-9]{2}\b|\b[0-9]{4}-[0-9]{2}\b")


def cites(paths):
    """Warn-only lint: a code order must cite the ADR ids it builds against. Returns warning lines."""
    out = []
    for p in paths:
        try:
            with open(p, encoding="utf-8") as fh:
                txt = fh.read()
        except OSError as e:
            out.append("%s: unreadable (%s)" % (p, e))
            continue
        if not re.search(r"\bADR-[a-z0-9][a-z0-9-]*-[0-9]{4}-[0-9]{2}\b", txt):
            out.append("%s: WARN no ADR id (ADR-<project>-NNNN-NN) cited; the Done-when should derive from that ADR's MUST lines" % p)
    return out


def check_index(path, docs):
    p = os.path.join(path, "INDEX.yaml")
    if not os.path.exists(p):
        return [(p, "INDEX.yaml is missing; generate it with --index")]
    want = index_text(docs)
    with open(p, encoding="utf-8") as fh:
        have = fh.read()
    if have != want:
        return [(p, "INDEX.yaml is not in sync with the ADR files (regenerate with --index)")]
    return []


def main(argv):
    if len(argv) >= 2 and argv[0] == "--file":
        p = argv[1]
        try:
            with open(p, encoding="utf-8") as fh:
                d = parse(fh.read())
        except (OSError, ParseError, UnicodeDecodeError) as e:
            print("%s: %s" % (p, e))
            return 1
        fs = check_adr(d, os.path.basename(p))
        for m in fs:
            print("%s: %s" % (p, m))
        return 1 if fs else 0
    if argv and argv[0] == "--cites":
        for w in cites(argv[1:]):
            print(w)
        return 0
    if len(argv) >= 2 and argv[0] == "--show":
        path = argv[2] if len(argv) > 2 else "docs/adr"
        if not re.match(r"^[0-9]{4}$", argv[1]) or not os.path.isdir(path):
            print("usage: adr-validate.py --show NNNN [DIR]")
            return 2
        docs, finds = load_dir(path)
        if finds:
            for p, m in finds:
                print("%s: %s" % (p, m))
            return 1
        s = show(docs, argv[1])
        if s is None:
            print("no parent ADR %s-00 in %s" % (argv[1], path))
            return 1
        sys.stdout.write(s)
        return 0
    want_index = bool(argv) and argv[0] == "--index"
    rest = argv[1:] if want_index else argv
    path = rest[0] if rest else "docs/adr"
    if not os.path.isdir(path):
        print("not a directory: " + path)
        return 2
    docs, finds = load_dir(path)
    if want_index:
        sys.stdout.write(index_text(docs))
        return 0
    finds += cross(docs)
    if not finds:  # the index is only meaningful over a clean set; the real findings come first
        finds += check_index(path, docs)
    for p, m in finds:
        print("%s: %s" % (p, m))
    if not finds:
        print("adr-validate: %d ADR(s) clean" % len(docs))
    return 1 if finds else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
