# SPDX-License-Identifier: AGPL-3.0-only
"""The code graph lane (design §5 item 3): definitions, use/import edges and call sites.

Rust and Go, regex-based and stdlib only. Call sites are found by pattern, not
by name resolution, so every call edge is APPROXIMATE and says so. When
Universal Ctags is on PATH, definitions come from it instead; uses and calls
always come from the extractor here. Each symbol maps to a topic through the
`code` lists in kb.toml (§3) and to the notes whose `code:` field names its file.

Known limits of the regex extractor: a definition must start its line (so
`trait T { fn f(); }` on one line yields only T); raw strings r#"..."# are
only partly stripped; calls on macro_rules! lines are skipped. Symlinks are
never read, in this lane or the keyword lane.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import frontmatter, lane
from .config import Config, ConfigError

VERSION = 1
INDEX_NAME = "code.json"
EXTS = {".rs": "rust", ".go": "go"}
SKIP_DIRS = {"target", "vendor", "node_modules", "testdata"}
ENTRY_KEYS = ("defs", "uses", "calls")

# ---- comment and string stripping --------------------------------------------------------

_STR = re.compile(r'r#*"|"(?:\\.|[^"\\])*"|`[^`]*`|\'(?:\\.|[^\'\\])\'')


def _strip(text: str) -> list[str]:
    """Lines with comments blanked and string literals emptied; line numbers are kept."""
    out = []
    block = 0
    for line in text.splitlines():
        buf, i, n = [], 0, len(line)
        while i < n:
            if block:
                j = line.find("*/", i)
                if j < 0:
                    i = n
                    break
                block -= 1
                i = j + 2
                continue
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                block += 1
                i += 2
                continue
            m = _STR.match(line, i)
            if m and not m.group(0).startswith("r"):
                buf.append('""')
                i = m.end()
                continue
            buf.append(line[i])
            i += 1
        out.append("".join(buf))
    return out


# ---- extractors --------------------------------------------------------------------------

_RS_DEF = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe|default|extern(?:\s+\"[^\"]*\")?)\s+)*"
    r"(fn|struct|enum|trait|mod|type|union)\s+([A-Za-z_]\w*)")
_RS_IMPL = re.compile(
    r"^\s*(?:unsafe\s+)?impl\b(?:\s*<[^>]*(?:<[^>]*>[^>]*)*>)?\s+(?:([A-Za-z_][\w:]*)(?:<[^{]*?>)?\s+for\s+)?"
    r"&?(?:mut\s+)?([A-Za-z_][\w:]*)")
_RS_USE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+")
_GO_FUNC = re.compile(r"^func\s+(?:\(\s*(?:\w+\s+)?\*?\s*([A-Za-z_]\w*)[^)]*\)\s*)?([A-Za-z_]\w*)\s*[\[(]")
_GO_TYPE = re.compile(r"^type\s+([A-Za-z_]\w*)")
_GO_TYPE_IN_BLOCK = re.compile(r"^\s+([A-Za-z_]\w*)\s+(?:=\s*)?[\w\[*]")
_GO_IMPORT_ONE = re.compile(r'^import\s+(?:[\w.]+\s+)?"([^"]+)"')
_GO_IMPORT_LINE = re.compile(r'^\s*(?:[\w.]+\s+)?"([^"]+)"')
_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*(?:!\s*)?(?:::\s*<[^>]*>\s*)?\(")
KEYWORDS = frozenset(
    "if else while for loop match return fn func let mut pub impl struct enum trait type use mod "
    "where as in move ref self Self super crate async await unsafe dyn box go defer select switch "
    "case range chan map interface package import var const default break continue sizeof".split()
)


def _rust(raw: str) -> tuple[list[dict], list[dict], list[dict]]:
    lines = _strip(raw)
    rawlines = raw.splitlines()
    defs, uses, calls = [], [], []
    pending: tuple[int, list[str]] | None = None
    for n, line in enumerate(lines, 1):
        if pending is not None:
            pending[1].append(line)
            if ";" in line:
                uses.append({"line": pending[0], "path": _flat(" ".join(pending[1]))})
                pending = None
            continue
        if _RS_USE.match(line):
            body = _RS_USE.sub("", line, count=1)
            if ";" in body:
                uses.append({"line": n, "path": _flat(body)})
            else:
                pending = (n, [body])
            continue
        own = None
        m = _RS_DEF.match(line)
        if m:
            own = m.group(2)
            defs.append({"line": n, "kind": m.group(1), "name": own})
        else:
            m = _RS_IMPL.match(line)
            if m and m.group(2) not in KEYWORDS:
                name = m.group(2).rsplit("::", 1)[-1]
                trait = m.group(1)
                defs.append({"line": n, "kind": "impl",
                             "name": f"{trait.rsplit('::', 1)[-1]} for {name}" if trait else name})
        if rawlines[n - 1].lstrip().startswith("macro_rules!"):
            continue
        for c in _CALL.finditer(line):
            name = c.group(1)
            if name not in KEYWORDS and name != own:
                calls.append({"line": n, "name": name})
    return defs, uses, calls


def _flat(path: str) -> str:
    return re.sub(r"\s+", "", path.rstrip("; \t"))


def _go(raw: str) -> tuple[list[dict], list[dict], list[dict]]:
    lines = _strip(raw)
    defs, uses, calls = [], [], []
    block = None   # "import" or "type" while inside a parenthesised block
    for n, line in enumerate(lines, 1):
        s = line.strip()
        if block:
            if s.startswith(")"):
                block = None
            elif block == "import":
                m = _GO_IMPORT_LINE.match(raw.splitlines()[n - 1])
                if m:
                    uses.append({"line": n, "path": m.group(1)})
            else:
                m = _GO_TYPE_IN_BLOCK.match(line)
                if m:
                    defs.append({"line": n, "kind": "type", "name": m.group(1)})
            continue
        if re.match(r"^import\s*\($", s):
            block = "import"
            continue
        if re.match(r"^type\s*\($", s):
            block = "type"
            continue
        m = _GO_IMPORT_ONE.match(raw.splitlines()[n - 1])
        if m:
            uses.append({"line": n, "path": m.group(1)})
            continue
        own = None
        m = _GO_FUNC.match(line)
        if m:
            own = m.group(2)
            if m.group(1):
                defs.append({"line": n, "kind": "method", "name": f"{m.group(1)}.{own}"})
            else:
                defs.append({"line": n, "kind": "func", "name": own})
        else:
            m = _GO_TYPE.match(line)
            if m:
                defs.append({"line": n, "kind": "type", "name": m.group(1)})
        for c in _CALL.finditer(line):
            name = c.group(1)
            if name not in KEYWORDS and name != own:
                calls.append({"line": n, "name": name})
    return defs, uses, calls


def extract(name: str, raw: str) -> tuple[list[dict], list[dict], list[dict]]:
    lang = EXTS.get(Path(name).suffix)
    if lang == "rust":
        return _rust(raw)
    if lang == "go":
        return _go(raw)
    return [], [], []


# ---- ctags (optional) --------------------------------------------------------------------

CTAGS_KINDS = {
    "rust": {"function": "fn", "method": "fn", "struct": "struct", "enum": "enum",
             "interface": "trait", "module": "mod", "implementation": "impl", "typedef": "type",
             "union": "union"},
    "go": {"func": "func", "methodSpec": "method", "struct": "type", "interface": "type",
           "type": "type", "talias": "type"},
}


def ctags() -> str | None:
    """Universal Ctags on PATH, or None. Exuberant Ctags has no JSON output and is not used."""
    exe = shutil.which("ctags")
    if not exe:
        return None
    try:
        r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return exe if r.returncode == 0 and "Universal Ctags" in r.stdout else None


def ctags_defs(exe: str, root: Path, rels: list[str]) -> dict[str, list[dict]]:
    """Definitions per file from one ctags run. A failed run is an error, never an empty graph."""
    if not rels:
        return {}
    # --options=NONE must come first: it stops ctags loading ./.ctags.d/*.ctags (and
    # ~/.ctags.d), which would let the indexed repository steer the run.
    r = subprocess.run([exe, "--options=NONE", "--output-format=json", "--fields=+nK", "-f", "-", "-L", "-"],
                       cwd=root, input="\n".join(rels) + "\n", capture_output=True, text=True,
                       timeout=600)
    if r.returncode != 0:
        raise ConfigError(f"ctags failed (rc {r.returncode}): {r.stderr.strip()[:200]}")
    out: dict[str, list[dict]] = {rel: [] for rel in rels}
    for line in r.stdout.splitlines():
        try:
            t = json.loads(line)
        except ValueError:
            continue
        rel, lang = t.get("path"), EXTS.get(Path(str(t.get("path"))).suffix)
        kind = CTAGS_KINDS.get(lang or "", {}).get(t.get("kind", ""))
        if rel in out and kind and isinstance(t.get("line"), int) and t.get("name"):
            name = t["name"]
            scope = t.get("scope")
            if kind == "method" and lang == "go" and scope:
                name = f"{scope}.{name}"
            out[rel].append({"line": t["line"], "kind": kind, "name": name})
    for defs in out.values():
        defs.sort(key=lambda d: (d["line"], d["name"]))
    return out


# ---- corpus, topics and notes ------------------------------------------------------------

def corpus(cfg: Config, tracked: list[str]) -> list[str]:
    return sorted(
        rel for rel in tracked
        if Path(rel).suffix in EXTS and not SKIP_DIRS.intersection(Path(rel).parts[:-1])
        and lane.regular_file(cfg.root / rel, cfg.root)
    )


def _covers(entry: str, rel: str) -> bool:
    entry = entry.strip()
    if not entry:
        return False
    if entry.endswith("/"):
        return rel.startswith(entry)
    return rel == entry or rel.startswith(entry + "/")


def topic_of(cfg: Config, rel: str) -> str | None:
    """The topic whose `code` entry is the longest prefix of the file."""
    best, best_len = None, -1
    for name, t in cfg.topics.items():
        for entry in t.get("code", []) or []:
            if isinstance(entry, str) and _covers(entry, rel) and len(entry) > best_len:
                best, best_len = name, len(entry)
    return best


def note_code_map(cfg: Config, tracked: list[str]) -> dict[str, list[str]]:
    """Note path -> its `code:` entries, for tracked store notes."""
    store = cfg.store.relative_to(cfg.root).as_posix() + "/"
    out = {}
    for rel in tracked:
        if not (rel.startswith(store) and rel.endswith(".md")):
            continue
        try:
            fm, _ = frontmatter.split((cfg.root / rel).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, frontmatter.FrontMatterError):
            continue
        code = (fm or {}).get("code")
        if isinstance(code, list) and code:
            out[rel] = [c for c in code if isinstance(c, str)]
    return out


def notes_for(code_map: dict[str, list[str]], rel: str) -> list[str]:
    return sorted(n for n, entries in code_map.items() if any(_covers(e, rel) for e in entries))


# ---- the index ---------------------------------------------------------------------------

def index_path(cfg: Config) -> Path:
    return lane.index_path(cfg, INDEX_NAME)


def _entry(cfg: Config, rel: str, ctag: dict[str, list[dict]] | None) -> dict:
    entry, data = lane.file_entry(cfg.root / rel, "repo")
    defs, uses, calls = extract(rel, data.decode("utf-8", errors="replace"))
    if ctag is not None:
        defs = ctag.get(rel, [])
    entry.update(defs=defs, uses=uses, calls=calls)
    return entry


def _ok(f: dict) -> bool:
    def rows(xs, keys):
        return all(isinstance(x, dict) and isinstance(x.get("line"), int)
                   and all(isinstance(x.get(k), str) for k in keys) for x in xs)
    return rows(f["defs"], ("kind", "name")) and rows(f["uses"], ("path",)) and rows(f["calls"], ("name",))


def load(cfg: Config) -> dict | None:
    idx = lane.load(cfg, INDEX_NAME, VERSION, ENTRY_KEYS)
    if idx is not None:
        if idx.get("defs_from") not in ("regex", "ctags"):
            raise ConfigError(f"{lane.INDEX_DIR}/{INDEX_NAME}: malformed defs_from; run kb code build")
        for key, f in idx["files"].items():
            if not _ok(f):
                raise ConfigError(f"{lane.INDEX_DIR}/{INDEX_NAME}: malformed entry {key!r}; "
                                  "run kb code build")
    return idx


def _ctags_for(cfg: Config, rels: list[str]) -> tuple[str, dict[str, list[dict]] | None]:
    exe = ctags()
    if exe is None:
        return "regex", None
    return "ctags", ctags_defs(exe, cfg.root, rels)


def build(cfg: Config, tracked: list[str]) -> dict:
    rels = corpus(cfg, tracked)
    source, ctag = _ctags_for(cfg, rels)
    idx = {"version": VERSION, "cursor": lane.head(cfg.root), "defs_from": source,
           "files": {rel: _entry(cfg, rel, ctag) for rel in rels}}
    lane.write(cfg, INDEX_NAME, idx)
    return idx


def update(cfg: Config, tracked: list[str]) -> tuple[dict, dict[str, int]]:
    old = load(cfg)
    rels = corpus(cfg, tracked)
    if old is None or old["defs_from"] != ("ctags" if ctags() else "regex"):
        # No index, or ctags came or went: definitions must all come from one source.
        idx = build(cfg, tracked)
        return idx, {"reread": len(idx["files"]), "unchanged": 0, "removed": 0}
    todo = [rel for rel in rels if lane.changed(cfg.root / rel, "repo", old["files"].get(rel))]
    source, ctag = _ctags_for(cfg, todo)
    files, counts = {}, {"reread": len(todo), "unchanged": 0, "removed": 0}
    todo_set = set(todo)
    for rel in rels:
        if rel in todo_set:
            files[rel] = _entry(cfg, rel, ctag)
        else:
            mtime, size = lane.stat(cfg.root / rel)
            files[rel] = dict(old["files"][rel], mtime=mtime, size=size)
            counts["unchanged"] += 1
    counts["removed"] = len(set(old["files"]) - set(files))
    idx = {"version": VERSION, "cursor": lane.head(cfg.root), "defs_from": source, "files": files}
    lane.write(cfg, INDEX_NAME, idx)
    return idx, counts


def staleness(cfg: Config, tracked: list[str], idx: dict | None) -> lane.Staleness:
    return lane.staleness(cfg, "code", idx, [(r, cfg.root / r, "repo") for r in corpus(cfg, tracked)])


# ---- search ------------------------------------------------------------------------------

@dataclass
class Hit:
    path: str
    line: int
    kind: str            # a definition kind, "use", or "call"
    name: str
    score: float
    topic: str | None
    notes: list[str]

    @property
    def approximate(self) -> bool:
        return self.kind == "call"

    def label(self) -> str:
        tag = " (approximate)" if self.approximate else ""
        return f"{self.path}:{self.line} {self.kind} {self.name}{tag}"


_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def parts(name: str) -> set[str]:
    """Lower-cased word parts of a symbol: FooBar_baz -> {foo, bar, baz}."""
    out = set()
    for seg in re.split(r"[^A-Za-z0-9]+", name):
        out.update(p.lower() for p in _CAMEL.findall(seg))
    return out


def _match(name: str, terms: list[str]) -> float:
    """1.0 for the whole name (or its last path segment), 0.5 per matching word part."""
    low = name.lower()
    tail = re.split(r"[.:\s]+", low)[-1]
    if any(t == low or t == tail for t in terms):
        return 1.0
    ps = parts(name)
    hit = sum(1 for t in terms if t in ps)
    return 0.5 * hit / max(len(terms), 1)


def search(cfg: Config, idx: dict, q: str, tracked: list[str], limit: int = 20) -> list[Hit]:
    """Definitions, then use edges, then call sites (approximate) whose symbol matches the query."""
    terms = [t.lower() for t in re.findall(r"[A-Za-z_][\w:.]*", q)]
    terms = [t for t in terms if t not in KEYWORDS] or terms
    if not terms:
        return []
    code_map = note_code_map(cfg, tracked)
    weight = {"call": 0.3, "use": 0.6}
    hits = []
    for rel, f in idx["files"].items():
        rows = ([(d["line"], d["kind"], d["name"]) for d in f["defs"]]
                + [(u["line"], "use", u["path"]) for u in f["uses"]]
                + [(c["line"], "call", c["name"]) for c in f["calls"]])
        for line, kind, name in rows:
            m = _match(name, terms)
            if m > 0:
                hits.append((m * weight.get(kind, 1.0), rel, line, kind, name))
    hits.sort(key=lambda h: (-h[0], h[1], h[2]))
    out = []
    for score, rel, line, kind, name in hits[:limit]:
        out.append(Hit(rel, line, kind, name, score, topic_of(cfg, rel), notes_for(code_map, rel)))
    return out
