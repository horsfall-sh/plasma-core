# SPDX-License-Identifier: AGPL-3.0-only
"""kb audit: the store's structural rules (design §4, §6, §8.1, §9, §11 items 3 and 6).

Each problem is (path, line, rule, message). The audit reports; it never fixes.
"""
from __future__ import annotations

import re
from collections import deque
from pathlib import Path, PurePosixPath

from . import frontmatter, links
from .config import Config, local_path

STORE_FILES = {"home.md": "moc", "anchors.md": "meta", "coverage.md": "meta"}
FOLDERS = {"proposed", "assessments", "lessons-learned"}
_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_BACKTICK = re.compile(r"`([^`\s]+)`")


class Problem(tuple):
    def __new__(cls, path: str, line: int, rule: str, msg: str):
        return super().__new__(cls, (path, line, rule, msg))

    def __str__(self):
        return f"{self[0]}:{self[1]}: {self[2]}: {self[3]}"


def _is_raw(parts: tuple[str, ...]) -> bool:
    return len(parts) >= 3 and parts[1] == "assessments" and parts[2] == "raw"


def note_paths(cfg: Config, tracked: list[str]) -> list[str]:
    """Tracked markdown notes under the store, raw source material excluded."""
    store = PurePosixPath(cfg.store.relative_to(cfg.root).as_posix())
    out = []
    for p in tracked:
        pp = PurePosixPath(p)
        if pp.suffix != ".md" or store not in pp.parents:
            continue
        if _is_raw(pp.relative_to(store).parts):
            continue
        out.append(p)
    return sorted(out)


def _within(p: Path, root: Path) -> bool:
    try:
        p.relative_to(root)
        return True
    except ValueError:
        return False


def _resolve(cfg: Config, note: str, target: str) -> Path:
    if target.startswith("/"):
        return (cfg.root / target.lstrip("/")).resolve()
    return (cfg.root / note).parent.joinpath(target).resolve()


def _banner_ok(body: str) -> bool:
    lines = [l for l in body.splitlines() if l.strip()]
    for i, l in enumerate(lines):
        if l.startswith("# "):
            return i + 1 < len(lines) and lines[i + 1].startswith("> **Status:")
    return False


def _check_note(cfg: Config, rel: str, text: str, probs: list) -> None:
    store_rel = PurePosixPath(rel).relative_to(PurePosixPath(cfg.store.relative_to(cfg.root).as_posix()))
    parts = store_rel.parts
    try:
        fm, body = frontmatter.split(text)
    except frontmatter.FrontMatterError as e:
        probs.append(Problem(rel, 1, "front-matter", str(e)))
        return
    if fm is None:
        probs.append(Problem(rel, 1, "front-matter", "no front matter"))
        return
    ntype = fm.get("type")
    td = cfg.types.get(ntype) if isinstance(ntype, str) else None
    if td is None:
        probs.append(Problem(rel, 1, "front-matter", f"unknown type {ntype!r}"))
        return
    for k in td.required:
        if k not in fm or fm[k] in ("", []):
            probs.append(Problem(rel, 1, "front-matter", f"missing {k!r}"))
    date = fm.get("date")
    if isinstance(date, str) and date and not _DATE.match(date):
        probs.append(Problem(rel, 1, "front-matter", f"date {date!r} is not YYYY-MM-DD"))
    tags = fm.get("tags")
    if tags not in (None, []):
        if not isinstance(tags, list) or tags[0] != ntype:
            probs.append(Problem(rel, 1, "front-matter", "tags must be a list starting with the type"))
        else:
            for t in tags[1:]:
                if t not in cfg.topics:
                    probs.append(Problem(rel, 1, "front-matter", f"tag {t!r} is not a topic in kb.toml"))
    status = fm.get("status")
    if td.statuses:
        if isinstance(status, str) and status and status not in td.statuses:
            probs.append(Problem(rel, 1, "front-matter", f"status {status!r} is not in the {ntype} vocabulary"))
    elif status not in (None, "", []):
        probs.append(Problem(rel, 1, "front-matter", f"type {ntype} takes no status"))

    # Placement (design §3, §4).
    if len(parts) == 1:
        want = STORE_FILES.get(parts[0])
        if want is None:
            probs.append(Problem(rel, 1, "placement", "a note must be in a topic folder"))
        elif ntype != want:
            probs.append(Problem(rel, 1, "placement", f"{parts[0]} must be type {want}"))
        return
    topic = parts[0]
    if topic not in cfg.topics:
        probs.append(Problem(rel, 1, "placement", f"folder {topic!r} is not a topic in kb.toml"))
    if fm.get("topic") not in (None, "", []) and fm.get("topic") != topic:
        probs.append(Problem(rel, 1, "placement", f"topic {fm.get('topic')!r} does not match folder {topic!r}"))
    if ntype in ("moc", "meta"):
        probs.append(Problem(rel, 1, "placement", f"type {ntype} belongs at the store root"))
    sub = parts[1] if len(parts) == 3 else None
    if len(parts) > 3 or (len(parts) == 3 and sub not in FOLDERS):
        probs.append(Problem(rel, 1, "placement", "notes go in <topic>/, proposed/, assessments/ or lessons-learned/"))
        return
    name = parts[-1]
    if (ntype == "lesson") != (sub == "lessons-learned"):
        probs.append(Problem(rel, 1, "placement", "lessons, and only lessons, live in lessons-learned/"))
    if td.file and sub != "assessments" and not re.match(td.file, name):
        probs.append(Problem(rel, 1, "file-name", f"{name!r} does not match the {ntype} rule"))
    if sub != "assessments" and isinstance(status, str) and status and status not in cfg.stays:
        if status in td.pending and sub != "proposed":
            probs.append(Problem(rel, 1, "placement", f"status {status!r} belongs in {topic}/proposed/"))
        elif status not in td.pending and sub == "proposed":
            probs.append(Problem(rel, 1, "placement", f"status {status!r} belongs in {topic}/, not proposed/"))
    if td.final and isinstance(status, str) and status and status != td.final and not _banner_ok(body):
        probs.append(Problem(rel, 1, "banner", f"status {status!r} needs a status banner under the title"))


def _anchors(cfg: Config, probs: list) -> None:
    rel = cfg.anchors.relative_to(cfg.root).as_posix()
    try:
        text = cfg.anchors.read_text(encoding="utf-8")
    except FileNotFoundError:
        probs.append(Problem(rel, 1, "anchors", "missing"))
        return
    for n, line in enumerate(text.splitlines(), 1):
        if not line.startswith("|"):
            continue
        cell = line.strip("|").split("|")[0].strip()
        if not cell or set(cell) <= set("-: ") or cell == "Document":
            continue
        targets = [_resolve(cfg, rel, t) for _, t in links.relative_links(cell)]
        if not targets:
            targets = [(cfg.root / t).resolve() for t in _BACKTICK.findall(cell)]
        if not targets:
            probs.append(Problem(rel, n, "anchors", "row names no path"))
        for t in targets:
            if not t.exists():
                probs.append(Problem(rel, n, "anchors", f"{cell} does not exist"))


def _holdback(cfg: Config, tracked: list[str], probs: list) -> None:
    if cfg.holdback_names is None:
        return
    try:
        words = [w.strip() for w in cfg.holdback_names.read_text(encoding="utf-8").splitlines()]
    except OSError as e:
        # Fail closed: a configured list that cannot be read is not an empty list.
        local = local_path(cfg).relative_to(cfg.root).as_posix()
        probs.append(Problem(local, 1, "holdback", f"holdback_names unreadable: {e.strerror}"))
        return
    words = [w for w in words if w and not w.startswith("#")]
    if not words:
        return
    pat = re.compile(r"(?<![A-Za-z0-9_])(?:" + "|".join(map(re.escape, words)) + r")(?![A-Za-z0-9_])", re.I)
    store = PurePosixPath(cfg.store.relative_to(cfg.root).as_posix())
    for p in tracked:
        if store not in PurePosixPath(p).parents:
            continue
        try:
            text = (cfg.root / p).read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            # Fail closed: a tracked note the scan cannot read is not a clean note.
            probs.append(Problem(p, 1, "holdback", f"unreadable, not scanned: {e.strerror}"))
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if pat.search(line):
                # Say where, never which word: the list itself is private.
                probs.append(Problem(p, n, "holdback", "contains a held-back name"))


def run(cfg: Config, tracked: list[str]) -> list[Problem]:
    probs: list[Problem] = []
    notes = note_paths(cfg, tracked)
    note_set = {(cfg.root / n).resolve() for n in notes}
    edges: dict[Path, set[Path]] = {}
    for rel in notes:
        path = (cfg.root / rel).resolve()
        text = path.read_text(encoding="utf-8")
        _check_note(cfg, rel, text, probs)
        out = edges.setdefault(path, set())
        for n, target in links.relative_links(text):
            dest = _resolve(cfg, rel, target)
            if any(_within(dest, o) for o in cfg.overlay):
                probs.append(Problem(rel, n, "overlay-link", f"links into a local overlay: {target}"))
                continue
            if not _within(dest, cfg.root):
                probs.append(Problem(rel, n, "broken-link", f"outside the repository: {target}"))
            elif not dest.exists():
                probs.append(Problem(rel, n, "broken-link", target))
            elif dest in note_set:
                out.add(dest)
    home = cfg.home.resolve()
    if home not in note_set:
        probs.append(Problem(cfg.home.relative_to(cfg.root).as_posix(), 1, "orphan", "the home map is missing"))
    else:
        seen, todo = {home}, deque([home])
        while todo:
            for d in edges.get(todo.popleft(), ()):
                if d not in seen:
                    seen.add(d)
                    todo.append(d)
        for rel in notes:
            if (cfg.root / rel).resolve() not in seen:
                probs.append(Problem(rel, 1, "orphan", "not reachable from the home map"))
    _anchors(cfg, probs)
    for name, td in cfg.types.items():
        if td.template and not (cfg.templates / td.template).is_file():
            probs.append(Problem(cfg.templates.relative_to(cfg.root).as_posix() + "/" + td.template,
                                 1, "template", f"missing template for type {name}"))
    _holdback(cfg, tracked, probs)
    return sorted(set(probs))
