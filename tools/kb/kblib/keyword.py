# SPDX-License-Identifier: AGPL-3.0-only
"""The keyword lane (design §5 item 1): BM25 over heading chunks, trigram fuzzy matching.

The index is generated under .kb/, which must be gitignored, and is never
committed. It records the commit it was built at (its cursor) and a content
hash per file, so `update` re-reads only the files that changed.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import frontmatter, links
from .config import Config, ConfigError

VERSION = 1
INDEX_DIR = ".kb"
INDEX_NAME = "keyword.json"
EXTS = {".md", ".toml", ".yaml", ".yml"}
K1, B = 1.2, 0.75
FUZZY_MIN_LEN, FUZZY_MIN_SIM, FUZZY_MAX = 4, 0.45, 3

_WORD = re.compile(r"[a-z0-9]+(?:[_-][a-z0-9]+)*")
_FIELD = re.compile(r"^([a-z][a-z0-9_-]*):([a-z0-9][a-z0-9_.-]*)$")
_HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_TOML_TABLE = re.compile(r"^\s*\[\[?([^\]]+)\]\]?\s*$")
_FENCE = re.compile(r"^\s*(```|~~~)")
STOP = frozenset(
    "a an and are as at be but by for from has have in is it its not of on or that the this "
    "to was were will with".split()
)


# ---- tokeniser ---------------------------------------------------------------------------

def tokens(text: str) -> list[str]:
    """Lower-cased words. A compound (snake_case, kebab-case) yields itself and its parts."""
    out = []
    for w in _WORD.findall(text.lower()):
        if w not in STOP:
            out.append(w)
        if "_" in w or "-" in w:
            out.extend(p for p in re.split(r"[_-]", w) if p and p not in STOP)
    return out


def field_tokens(fm: dict) -> list[str]:
    """Front matter fields as their own tokens: `status:shelved`, `tags:crypto`."""
    out = []
    for key, val in fm.items():
        vals = val if isinstance(val, list) else [val]
        for v in vals:
            if isinstance(v, str) and v:
                out.append(f"{key.lower()}:{v.strip().lower()}")
    return out


# ---- chunking ----------------------------------------------------------------------------

@dataclass
class Chunk:
    line: int
    heading: str
    words: list[str]


def _chunk_lines(lines: list[str], start: int, is_heading) -> list[Chunk]:
    chunks: list[Chunk] = []
    cur = Chunk(start, "", [])
    fence = False
    for n, line in enumerate(lines, start):
        if _FENCE.match(line):
            fence = not fence
        h = None if fence else is_heading(line)
        if h is not None:
            if cur.words or cur.heading:
                chunks.append(cur)
            cur = Chunk(n, h, tokens(h))
        else:
            cur.words.extend(tokens(line))
    if cur.words or cur.heading:
        chunks.append(cur)
    return chunks


def _md_heading(line: str):
    m = _HEADING.match(line)
    return m.group(2) if m else None


def _toml_heading(line: str):
    m = _TOML_TABLE.match(line)
    return m.group(1).strip() if m else None


def chunk(name: str, text: str) -> list[Chunk]:
    """Split a file into heading chunks, each with its first line number."""
    lines = text.splitlines()
    suffix = Path(name).suffix
    if suffix == ".md":
        fields: list[str] = []
        start = 1
        try:
            fm, _ = frontmatter.split(text)
        except frontmatter.FrontMatterError:
            fm = None
        if fm is not None:
            # Skip the front matter block: its values are indexed as fields.
            end = next(i for i, l in enumerate(lines[1:], 1) if l.strip() == "---")
            fields = field_tokens(fm)
            for v in fm.values():
                for s in (v if isinstance(v, list) else [v]):
                    fields.extend(tokens(str(s)))
            start = end + 2
        chunks = _chunk_lines(lines[start - 1:], start, _md_heading)
        if fields:
            if chunks and chunks[0].line <= start + 1:
                chunks[0].words[:0] = fields
            else:
                chunks.insert(0, Chunk(1, "", fields))
        return chunks
    if suffix == ".toml":
        return _chunk_lines(lines, 1, _toml_heading)
    return _chunk_lines(lines, 1, lambda _l: None)


# ---- corpus ------------------------------------------------------------------------------

@dataclass
class Source:
    key: str      # index key: the repo path, or overlay/<n>/<path>
    path: Path    # absolute
    origin: str   # "repo" or "overlay"


def _anchor_targets(cfg: Config) -> list[Path]:
    try:
        text = cfg.anchors.read_text(encoding="utf-8")
    except OSError:
        return []
    out = []
    for _n, target in links.relative_links(text):
        p = (cfg.anchors.parent / target.split("#", 1)[0]).resolve()
        if p.is_file() and (p == cfg.root or cfg.root in p.parents):
            out.append(p)
    return out


def corpus(cfg: Config, tracked: list[str]) -> list[Source]:
    """Tracked store files, the anchored documents (§8.1) and the overlay roots (§9)."""
    seen: dict[str, Source] = {}
    store = cfg.store.relative_to(cfg.root).as_posix() + "/"
    tracked_set = set(tracked)
    for rel in tracked:
        if rel.startswith(store) and Path(rel).suffix in EXTS:
            seen[rel] = Source(rel, cfg.root / rel, "repo")
    for p in _anchor_targets(cfg):
        rel = p.relative_to(cfg.root).as_posix()
        if rel in tracked_set:
            seen.setdefault(rel, Source(rel, p, "repo"))
    for i, root in enumerate(cfg.overlay):
        if not root.is_dir():
            continue
        for p in sorted(root.rglob("*")):
            rel = p.relative_to(root)
            if p.is_file() and p.suffix in EXTS and not any(s.startswith(".") for s in rel.parts):
                key = f"overlay/{i}/{rel.as_posix()}"
                seen[key] = Source(key, p, "overlay")
    return [seen[k] for k in sorted(seen)]


# ---- the index ---------------------------------------------------------------------------

def index_path(cfg: Config) -> Path:
    return cfg.root / INDEX_DIR / INDEX_NAME


def head(root: Path) -> str | None:
    r = subprocess.run(["git", "-C", str(root), "rev-parse", "-q", "--verify", "HEAD"],
                       capture_output=True, text=True)
    return r.stdout.strip() or None if r.returncode == 0 else None


def _stat(p: Path) -> tuple[int, int]:
    s = p.stat()
    return s.st_mtime_ns, s.st_size


def _entry(src: Source) -> dict:
    data = src.path.read_bytes()
    text = data.decode("utf-8", errors="replace")
    mtime, size = _stat(src.path)
    return {
        "origin": src.origin,
        "hash": hashlib.sha256(data).hexdigest(),
        "mtime": mtime,
        "size": size,
        "chunks": [
            {"line": c.line, "heading": c.heading, "len": len(c.words), "tf": _tf(c.words)}
            for c in chunk(src.key, text)
        ],
    }


def _tf(words: list[str]) -> dict[str, int]:
    tf: dict[str, int] = {}
    for w in words:
        tf[w] = tf.get(w, 0) + 1
    return tf


def _check_ignored(cfg: Config) -> None:
    """Fail closed: never write an index git would track (it can hold overlay text)."""
    p = index_path(cfg)
    r = subprocess.run(["git", "-C", str(cfg.root), "check-ignore", "-q", str(p)])
    if r.returncode != 0:
        raise ConfigError(f"{INDEX_DIR}/ is not gitignored; refusing to write an index git would track")


def _write(cfg: Config, idx: dict) -> None:
    _check_ignored(cfg)
    p = index_path(cfg)
    p.parent.mkdir(exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(idx, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def load(cfg: Config) -> dict | None:
    p = index_path(cfg)
    try:
        idx = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise ConfigError(f"{INDEX_DIR}/{INDEX_NAME}: unreadable ({e}); run kb index build") from None
    if idx.get("version") != VERSION:
        raise ConfigError(f"{INDEX_DIR}/{INDEX_NAME}: version {idx.get('version')!r}; run kb index build")
    return idx


def build(cfg: Config, tracked: list[str]) -> dict:
    idx = {"version": VERSION, "cursor": head(cfg.root),
           "files": {s.key: _entry(s) for s in corpus(cfg, tracked)}}
    _write(cfg, idx)
    return idx


def _changed(src: Source, old: dict | None) -> bool:
    """Stat first; hash only on a stat mismatch, so an unchanged file is never re-read."""
    if old is None or old.get("origin") != src.origin:
        return True
    if list(_stat(src.path)) == [old["mtime"], old["size"]]:
        return False
    return hashlib.sha256(src.path.read_bytes()).hexdigest() != old["hash"]


def update(cfg: Config, tracked: list[str]) -> tuple[dict, dict[str, int]]:
    old = load(cfg)
    if old is None:
        idx = build(cfg, tracked)
        return idx, {"reread": len(idx["files"]), "unchanged": 0, "removed": 0}
    files, counts = {}, {"reread": 0, "unchanged": 0, "removed": 0}
    for src in corpus(cfg, tracked):
        prev = old["files"].get(src.key)
        if _changed(src, prev):
            files[src.key] = _entry(src)
            counts["reread"] += 1
        else:
            mtime, size = _stat(src.path)
            files[src.key] = dict(prev, mtime=mtime, size=size)
            counts["unchanged"] += 1
    counts["removed"] = len(set(old["files"]) - set(files))
    idx = {"version": VERSION, "cursor": head(cfg.root), "files": files}
    _write(cfg, idx)
    return idx, counts


@dataclass
class Staleness:
    present: bool
    cursor: str | None = None
    behind: int | None = None   # commits from cursor to HEAD; None if the cursor is not an ancestor
    changed: int = 0            # files added, removed or edited since the build

    def banner(self) -> str | None:
        if not self.present:
            return "keyword index missing; run /kb-reindex"
        parts = []
        if self.behind is None:
            parts.append("built at a commit not in this history")
        elif self.behind:
            parts.append(f"{self.behind} commit{'s' if self.behind != 1 else ''} behind")
        if self.changed:
            parts.append(f"{self.changed} file{'s' if self.changed != 1 else ''} changed")
        return f"keyword index {', '.join(parts)}; run /kb-reindex" if parts else None


def staleness(cfg: Config, tracked: list[str], idx: dict | None) -> Staleness:
    if idx is None:
        return Staleness(False)
    cur, now = idx.get("cursor"), head(cfg.root)
    behind: int | None = 0
    if cur != now:
        behind = None
        if cur and now:
            r = subprocess.run(["git", "-C", str(cfg.root), "rev-list", "--count", f"{cur}..{now}"],
                               capture_output=True, text=True)
            anc = subprocess.run(["git", "-C", str(cfg.root), "merge-base", "--is-ancestor", cur, now])
            if r.returncode == 0 and anc.returncode == 0:
                behind = int(r.stdout.strip())
    srcs = corpus(cfg, tracked)
    keys = {s.key for s in srcs}
    changed = len(set(idx["files"]) ^ keys)
    changed += sum(1 for s in srcs if s.key in idx["files"] and _changed(s, idx["files"][s.key]))
    return Staleness(True, cur, behind, changed)


# ---- search ------------------------------------------------------------------------------

@dataclass
class Hit:
    key: str
    line: int
    heading: str
    score: float
    origin: str

    def label(self) -> str:
        where = self.key.split("/", 2)[2] if self.origin == "overlay" else self.key
        tag = "[overlay] " if self.origin == "overlay" else ""
        return f"{tag}{where}:{self.line}"


def _trigrams(term: str) -> set[str]:
    t = f"  {term} "
    return {t[i:i + 3] for i in range(len(t) - 2)}


def fuzzy(term: str, vocab: dict[str, int]) -> list[tuple[str, float]]:
    """Vocabulary terms within trigram distance of a term the index does not hold."""
    if len(term) < FUZZY_MIN_LEN or ":" in term:
        return []
    want = _trigrams(term)
    scored = []
    for v in vocab:
        if ":" in v or abs(len(v) - len(term)) > 3:
            continue
        have = _trigrams(v)
        sim = len(want & have) / len(want | have)
        if sim >= FUZZY_MIN_SIM:
            scored.append((sim, v))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [(v, s) for s, v in scored[:FUZZY_MAX]]


def query_terms(q: str) -> list[str]:
    out = []
    for raw in q.split():
        m = _FIELD.match(raw.lower())
        out.extend([raw.lower()] if m else tokens(raw))
    return out


def search(idx: dict, q: str, limit: int = 20) -> list[Hit]:
    """BM25 over chunks. A term missing from the index is matched fuzzily, at reduced weight."""
    chunks = [(k, f["origin"], c) for k, f in idx["files"].items() for c in f["chunks"]]
    if not chunks:
        return []
    n = len(chunks)
    avg = sum(c["len"] for _k, _o, c in chunks) / n or 1.0
    df: dict[str, int] = {}
    for _k, _o, c in chunks:
        for t in c["tf"]:
            df[t] = df.get(t, 0) + 1
    weighted: dict[str, float] = {}
    for t in query_terms(q):
        if t in df:
            weighted[t] = max(weighted.get(t, 0.0), 1.0)
        else:
            for v, sim in fuzzy(t, df):
                weighted[v] = max(weighted.get(v, 0.0), sim)
    hits = []
    for key, origin, c in chunks:
        score = 0.0
        for t, w in weighted.items():
            f = c["tf"].get(t)
            if f:
                idf = math.log(1 + (n - df[t] + 0.5) / (df[t] + 0.5))
                score += w * idf * f * (K1 + 1) / (f + K1 * (1 - B + B * c["len"] / avg))
        if score > 0:
            hits.append(Hit(key, c["line"], c["heading"], score, origin))
    hits.sort(key=lambda h: (-h.score, h.key, h.line))
    return hits[:limit]
