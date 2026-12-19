#!/usr/bin/env python3
"""adr-migrate: bring YAML ADRs written in the first W-19 layout to the amendment-2 layout. Python 3 stdlib only.

Usage:
  adr-migrate.py SRC_DIR DEST_DIR [--kind NNNN-NN=KIND ...]
SRC_DIR holds NNNN-NN-slug.yaml files (and an INDEX.yaml, which is ignored). DEST_DIR must be a different, empty or
missing directory: nothing is changed in place. Regenerate the index afterwards:
  adr-validate.py --index DEST_DIR > DEST_DIR/INDEX.yaml ; adr-validate.py DEST_DIR

What it does, and nothing else:
  - every ADR id written as ADR-<project>-NNNN (no -NN) becomes ADR-<project>-NNNN-00, in every file and every line.
  - a sub-ADR file (NN 01 or more) is rewritten to the sub layout (docs/adr/0000-01-sub-template.yaml): it gains
    parent, sub, change_kind, what_changes (the old `decision` text) and why (the old `context.backstory` text), and
    loses superseded_by, supersedes, context, decision, alternatives. Key order is the validator's.
  - change_kind defaults to "adjustment"; give --kind 0022-02=extension (adjustment, drift-correction, amendment,
    extension) per sub where the default is wrong. The text of what_changes and why is the author's old text: read it.
It never touches a file name, a spec line, a date, evidence or a status. It refuses (exit 2) on a source it cannot read
rather than guess. Exit 0 = written.
"""
import os
import re
import sys

KINDS = ["adjustment", "drift-correction", "amendment", "extension"]
FILE_RE = re.compile(r"^([0-9]{4})-([0-9]{2})-([a-z0-9][a-z0-9-]*)\.yaml$")
ID_RE = re.compile(r"\b(ADR-[a-z0-9][a-z0-9-]*?-[0-9]{4})(?![0-9]|-[0-9])")
SUB_ORDER = ["id", "title", "status", "parent", "sub", "change_kind", "what_changes", "why",
             "implementation", "date", "deciders", "sources", "spec", "consequences"]
DROP = {"superseded_by", "supersedes", "context", "decision", "alternatives"}


def fix_ids(text):
    return ID_RE.sub(lambda m: m.group(1) + "-00", text)


def blocks(lines):
    """top-level key -> its lines (the key line first), in file order; comment lines before a key stay with the previous block"""
    out, order, cur = {}, [], None
    for ln in lines:
        m = re.match(r"^([a-z_]+):", ln)
        if m:
            cur = m.group(1)
            if cur in out:
                raise ValueError("duplicate key " + cur)
            out[cur] = []
            order.append(cur)
        if cur is None:
            if ln.strip() and not ln.lstrip().startswith("#"):
                raise ValueError("text before the first key: " + ln[:40])
            continue
        out[cur].append(ln)
    return out, order


def trim(body):
    while body and not body[-1].strip():
        body.pop()
    return body


def text_of(blk, key, indent):
    """the text under `key:` (block literal or one-line scalar) as a block literal for a new top-level key"""
    first = blk[0].split(":", 1)[1].strip()
    if first in ("|", "|-"):
        body = [ln for ln in blk[1:]]
        pad = len(body[0]) - len(body[0].lstrip()) if body else indent
        return trim([("  " + ln[pad:]) if ln.strip() else "" for ln in body])
    if first[:1] in (">", "|"):
        raise ValueError("unsupported block style " + first)
    return ["  " + first.strip('"')]


def sub_text(blk_context, name):
    """the `name:` literal inside the top-level context block, dedented to a top-level literal body"""
    for i, ln in enumerate(blk_context):
        if re.match(r"^  " + name + r":\s*\|", ln):
            body = []
            for x in blk_context[i + 1:]:
                if x.strip() == "" or x.startswith("    "):
                    body.append(("  " + x[4:]) if x.strip() else "")
                else:
                    break
            return trim(body)
    return None


def migrate_sub(lines, num, sub, kind):
    b, _ = blocks(lines)
    if "parent" in b:   # already in the sub layout: leave it alone (a second run changes nothing)
        return lines
    for need in ("id", "title", "status", "implementation", "date", "deciders", "sources", "spec"):
        if need not in b:
            raise ValueError("sub-ADR has no " + need)
    parent = re.sub(r"-[0-9]{2}$", "-00", b["id"][0].split(":", 1)[1].strip())
    if "decision" not in b or "context" not in b:
        raise ValueError("sub-ADR has no decision/context to carry into what_changes/why")
    what = text_of(b["decision"], "decision", 2)
    why = sub_text(b["context"], "backstory")
    if why is None:
        raise ValueError("sub-ADR context has no backstory")
    new = {k: b[k] for k in b if k not in DROP}
    new["parent"] = ["parent: " + parent]
    new["sub"] = ['sub: "' + sub + '"']
    new["change_kind"] = ["change_kind: " + kind]
    new["what_changes"] = ["what_changes: |"] + what
    new["why"] = ["why: |"] + why
    out = []
    for k in SUB_ORDER:
        if k in new:
            out.extend(new[k])
    extra = [k for k in b if k not in DROP and k not in SUB_ORDER]
    if extra:
        raise ValueError("unexpected keys " + ",".join(extra))
    return out


def main(argv):
    kinds, args, i = {}, [], 0
    while i < len(argv):
        if argv[i] == "--kind" and i + 1 < len(argv):
            k, _, v = argv[i + 1].partition("=")
            if not re.match(r"^[0-9]{4}-[0-9]{2}$", k) or v not in KINDS:
                print("bad --kind " + argv[i + 1]); return 2
            kinds[k] = v; i += 2
        else:
            args.append(argv[i]); i += 1
    if len(args) != 2:
        print(__doc__.split("\n\n")[0]); return 2
    src, dst = args
    if os.path.realpath(src) == os.path.realpath(dst):
        print("DEST_DIR must differ from SRC_DIR (no in-place rewrite)"); return 2
    if os.path.isdir(dst) and os.listdir(dst):
        print("DEST_DIR is not empty"); return 2
    try:
        names = sorted(os.listdir(src))
    except OSError as e:
        print("cannot read " + src + ": " + str(e)); return 2
    plan = []
    for n in names:
        m = FILE_RE.match(n)
        if not m:
            continue
        try:
            with open(os.path.join(src, n), encoding="utf-8") as f:
                text = f.read()
            if "\t" in text:
                raise ValueError("tab character")
            lines = fix_ids(text).rstrip("\n").split("\n")
            if m.group(2) != "00":
                lines = migrate_sub(lines, m.group(1), m.group(2), kinds.get(m.group(1) + "-" + m.group(2), "adjustment"))
        except (ValueError, OSError, UnicodeDecodeError) as e:
            print(n + ": " + str(e)); return 2
        plan.append((n, "\n".join(lines) + "\n"))
    unused = set(kinds) - set(n[:7] for n, _ in plan)
    if unused:
        print("--kind names no file: " + ",".join(sorted(unused))); return 2
    os.makedirs(dst, exist_ok=True)
    for n, t in plan:
        with open(os.path.join(dst, n), "w", encoding="utf-8") as f:
            f.write(t)
    print("migrated %d files to %s; now run adr-validate.py --index and adr-validate.py on it" % (len(plan), dst))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
