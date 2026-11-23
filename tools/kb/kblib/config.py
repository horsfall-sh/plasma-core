# SPDX-License-Identifier: AGPL-3.0-only
"""kb.toml, the optional kb.local.toml, and the overlay state (design §3, §4, §9)."""
from __future__ import annotations

import os
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

LOCAL_NAME = "kb.local.toml"


class ConfigError(Exception):
    pass


@dataclass
class TypeDef:
    name: str
    statuses: list[str]
    final: str | None
    pending: list[str]
    required: list[str]
    template: str | None
    file: str | None


@dataclass
class Config:
    root: Path
    store: Path
    home: Path
    anchors: Path
    templates: Path
    stays: list[str]
    topics: dict[str, dict]
    types: dict[str, TypeDef]
    overlay: list[Path] = field(default_factory=list)
    holdback_names: Path | None = None
    local_present: bool = False


def _str_list(v, where: str) -> list[str]:
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ConfigError(f"{where}: expected a list of strings")
    return v


def _inside(root: Path, value, where: str) -> Path:
    """A kb.toml path, confined to the repository: no absolute path, no ../ escape."""
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{where}: expected a relative path")
    p = Path(value)
    if p.is_absolute():
        raise ConfigError(f"{where}: {value!r} is absolute; kb.toml paths are relative to the repository")
    full = (root / p).resolve()
    if full != root and root not in full.parents:
        raise ConfigError(f"{where}: {value!r} leaves the repository")
    return full


def _store_root(root: Path, value) -> Path:
    """The store is a folder inside the repository, never the repository itself."""
    store = _inside(root, value, "store.root")
    if store == root:
        raise ConfigError(f"store.root: {value!r} is the repository root; the store must be a folder in it")
    return store


def local_path(cfg: "Config") -> Path:
    return cfg.store / LOCAL_NAME


def load(root: Path) -> Config:
    root = root.resolve()
    path = root / "knowledge" / "kb.toml"
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"{path.relative_to(root)}: missing") from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path.relative_to(root)}: {e}") from None
    st = raw.get("store", {})
    required = _str_list(st.get("required", ["date", "type", "tags", "status", "topic"]), "store.required")
    types = {}
    for name, t in raw.get("types", {}).items():
        statuses = _str_list(t.get("statuses", []), f"types.{name}.statuses")
        pending = _str_list(t.get("pending", []), f"types.{name}.pending")
        final = t.get("final")
        for s in pending + ([final] if final else []):
            if s not in statuses:
                raise ConfigError(f"types.{name}: status {s!r} is not in its vocabulary")
        types[name] = TypeDef(
            name=name,
            statuses=statuses,
            final=final,
            pending=pending,
            required=_str_list(t.get("required", required), f"types.{name}.required"),
            template=t.get("template"),
            file=t.get("file"),
        )
    topics = dict(raw.get("topics", {}))
    if not topics or not types:
        raise ConfigError("kb.toml: no topics or no types")
    cfg = Config(
        root=root,
        store=_store_root(root, st.get("root", "knowledge")),
        home=_inside(root, st.get("home", "knowledge/home.md"), "store.home"),
        anchors=_inside(root, st.get("anchors", "knowledge/anchors.md"), "store.anchors"),
        templates=_inside(root, st.get("templates", "templates"), "store.templates"),
        stays=_str_list(st.get("stays", []), "store.stays"),
        topics=topics,
        types=types,
    )
    _load_local(cfg)
    return cfg


def _load_local(cfg: Config) -> None:
    path = local_path(cfg)
    if not path.is_file():
        return
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        # A broken overlay file is an error, never a quiet "no overlay".
        raise ConfigError(f"{LOCAL_NAME}: {e}") from None
    cfg.local_present = True
    for p in _str_list(raw.get("overlay", []), "overlay"):
        cfg.overlay.append((cfg.root / p).resolve())
    if "holdback_names" in raw:
        cfg.holdback_names = (cfg.root / raw["holdback_names"]).resolve()
    for name, t in raw.get("topics", {}).items():
        if name in cfg.topics:
            raise ConfigError(f"{LOCAL_NAME}: topic {name!r} already in kb.toml")
        cfg.topics[name] = t


def overlay_line(cfg: Config) -> str:
    """The first output line of kb status and kb search (design §5, §11 item 7)."""
    if not cfg.overlay:
        return "local overlay: none"
    n = len(cfg.overlay)
    return f"local overlay: {n} root{'s' if n != 1 else ''}"


def require_overlay() -> bool:
    return os.environ.get("KB_REQUIRE_OVERLAY", "") == "1"


def tracked_files(root: Path) -> list[str]:
    """Tracked paths, relative to root. Fails closed outside a git work tree."""
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            check=True, capture_output=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        raise ConfigError(f"cannot list tracked files under {root}: {e}") from None
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]
