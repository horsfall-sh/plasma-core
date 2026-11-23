# SPDX-License-Identifier: AGPL-3.0-only
"""Front matter: the small YAML subset the templates use (design §4).

Supported: `key: value`, `key: [a, b]`, `key:` followed by `  - item` lines,
and single- or double-quoted scalars. Anything else is a parse error, so a
note never silently loses a field.
"""
from __future__ import annotations

import re

_KEY = re.compile(r"^([A-Za-z][A-Za-z0-9_-]*):(?:\s+(.*))?$")


class FrontMatterError(Exception):
    pass


def _scalar(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s


def _flow_list(s: str) -> list[str]:
    inner = s.strip()[1:-1].strip()
    if not inner:
        return []
    return [_scalar(x) for x in inner.split(",")]


def split(text: str) -> tuple[dict | None, str]:
    """Return (front matter or None when absent, body). Raises on a malformed block."""
    if not text.startswith("---\n"):
        return None, text
    end = text.find("\n---\n", 3)
    if end < 0:
        if text.endswith("\n---"):
            end = len(text) - 4
        else:
            raise FrontMatterError("front matter is not closed with ---")
    block = text[4:end + 1]
    body = text[end + 5:]
    return parse(block), body


def parse(block: str) -> dict:
    out: dict = {}
    block_key = None  # the key whose `key:` line opened a block list
    for n, line in enumerate(block.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith((" ", "\t")):
            item = line.strip()
            if block_key is None or not item.startswith("- "):
                raise FrontMatterError(f"line {n}: unexpected indented line")
            out[block_key].append(_scalar(item[2:]))
            continue
        m = _KEY.match(line)
        if not m:
            raise FrontMatterError(f"line {n}: not `key: value`")
        key, val = m.group(1), (m.group(2) or "").strip()
        if key in out:
            raise FrontMatterError(f"line {n}: duplicate key {key!r}")
        block_key = None
        if val.startswith("["):
            if not val.endswith("]"):
                raise FrontMatterError(f"line {n}: unclosed list")
            out[key] = _flow_list(val)
        elif val == "":
            out[key] = []  # empty, or a block list follows
            block_key = key
        else:
            out[key] = _scalar(val)
    return out
