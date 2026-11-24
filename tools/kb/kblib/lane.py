# SPDX-License-Identifier: AGPL-3.0-only
"""What every index lane shares (design §5): the .kb/ directory, the cursor, staleness.

An index is a JSON file under .kb/, which must be gitignored. It holds the
commit it was built at (its cursor) and, per file, a content hash plus the
stat it was read at, so an update re-reads only the files that changed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import Config, ConfigError

INDEX_DIR = ".kb"
FILE_KEYS = ("origin", "hash", "mtime", "size")
_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


def regular_file(path: Path, within: Path) -> bool:
    """A regular file that is no symlink and resolves inside `within`.

    An index reads what it lists, so a tracked or overlay symlink pointing
    elsewhere (~/.ssh, /etc) must never be read into .kb/.
    """
    try:
        if path.is_symlink() or not path.is_file():
            return False
        real = path.resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    within = within.resolve()
    return within in real.parents


def index_path(cfg: Config, name: str) -> Path:
    return cfg.root / INDEX_DIR / name


def head(root: Path) -> str | None:
    r = subprocess.run(["git", "-C", str(root), "rev-parse", "-q", "--verify", "HEAD"],
                       capture_output=True, text=True)
    out = r.stdout.strip()
    return out if r.returncode == 0 and _SHA.fullmatch(out) else None


def stat(p: Path) -> tuple[int, int]:
    s = p.stat()
    return s.st_mtime_ns, s.st_size


def file_entry(path: Path, origin: str) -> tuple[dict, bytes]:
    """The bookkeeping half of an index entry, and the bytes it was hashed from."""
    data = path.read_bytes()
    mtime, size = stat(path)
    return {"origin": origin, "hash": hashlib.sha256(data).hexdigest(),
            "mtime": mtime, "size": size}, data


def changed(path: Path, origin: str, old: dict | None) -> bool:
    """Stat first; hash only on a stat mismatch, so an unchanged file is never re-read."""
    if old is None or old.get("origin") != origin:
        return True
    if list(stat(path)) == [old["mtime"], old["size"]]:
        return False
    return hashlib.sha256(path.read_bytes()).hexdigest() != old["hash"]


def write(cfg: Config, name: str, idx: dict) -> None:
    """Fail closed: never write an index git would track (it can hold overlay text)."""
    p = index_path(cfg, name)
    r = subprocess.run(["git", "-C", str(cfg.root), "check-ignore", "-q", str(p)])
    if r.returncode != 0:
        raise ConfigError(f"{INDEX_DIR}/ is not gitignored; refusing to write an index git would track")
    p.parent.mkdir(exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(idx, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def load(cfg: Config, name: str, version: int, entry_keys: tuple[str, ...]) -> dict | None:
    """The index, None when absent. Anything unreadable or misshapen is an error, never a rebuild."""
    p = index_path(cfg, name)
    where = f"{INDEX_DIR}/{name}"
    try:
        idx = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise ConfigError(f"{where}: unreadable ({e}); run kb index build") from None
    if not isinstance(idx, dict) or idx.get("version") != version:
        got = idx.get("version") if isinstance(idx, dict) else type(idx).__name__
        raise ConfigError(f"{where}: version {got!r}, want {version}; run kb index build")
    files = idx.get("files")
    cursor = idx.get("cursor")
    bad = None
    if cursor is not None and not (isinstance(cursor, str) and _SHA.fullmatch(cursor)):
        bad = "cursor"
    elif not isinstance(files, dict):
        bad = "files"
    else:
        for key, f in files.items():
            if not isinstance(f, dict) or any(k not in f for k in FILE_KEYS + entry_keys):
                bad = f"files[{key!r}]"
                break
            if not (isinstance(f["mtime"], int) and isinstance(f["size"], int)
                    and isinstance(f["hash"], str) and f["origin"] in ("repo", "overlay")):
                bad = f"files[{key!r}]"
                break
            if any(not isinstance(f[k], list) for k in entry_keys):
                bad = f"files[{key!r}]"
                break
    if bad:
        raise ConfigError(f"{where}: malformed {bad}; run kb index build")
    return idx


@dataclass
class Staleness:
    lane: str
    present: bool
    cursor: str | None = None
    behind: int | None = None   # commits from cursor to HEAD; None if the cursor is not an ancestor
    changed: int = 0            # files added, removed or edited since the build

    def banner(self) -> str | None:
        if not self.present:
            return f"{self.lane} index missing; run /kb-reindex"
        parts = []
        if self.behind is None:
            parts.append("built at a commit not in this history")
        elif self.behind:
            parts.append(f"{self.behind} commit{'s' if self.behind != 1 else ''} behind")
        if self.changed:
            parts.append(f"{self.changed} file{'s' if self.changed != 1 else ''} changed")
        return f"{self.lane} index {', '.join(parts)}; run /kb-reindex" if parts else None


def staleness(cfg: Config, lane: str, idx: dict | None,
              sources: list[tuple[str, Path, str]]) -> Staleness:
    """Compare the cursor with HEAD, and the recorded files with (key, path, origin) sources."""
    if idx is None:
        return Staleness(lane, False)
    cur, now = idx.get("cursor"), head(cfg.root)
    behind: int | None = 0
    if cur != now:
        behind = None
        if cur and now:
            # Both are checked hex shas (load and head), so neither can read as an option.
            anc = subprocess.run(["git", "-C", str(cfg.root), "merge-base", "--is-ancestor", cur, now],
                                 capture_output=True)
            r = subprocess.run(["git", "-C", str(cfg.root), "rev-list", "--count", f"{cur}..{now}"],
                               capture_output=True, text=True)
            if anc.returncode == 0 and r.returncode == 0:
                behind = int(r.stdout.strip())
    files = idx["files"]
    keys = {k for k, _p, _o in sources}
    n = len(set(files) ^ keys)
    n += sum(1 for k, p, o in sources if k in files and changed(p, o, files[k]))
    return Staleness(lane, True, cur, behind, n)
