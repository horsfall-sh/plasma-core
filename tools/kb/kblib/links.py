# SPDX-License-Identifier: AGPL-3.0-only
"""Relative markdown links, outside code fences and inline code (design §4)."""
from __future__ import annotations

import re

_LINK = re.compile(r"(?<!!)\[[^\]\n]*\]\(\s*(?:<([^>\n]+)>|([^)\s]+))(?:\s+\"[^\"]*\")?\s*\)")
_INLINE = re.compile(r"`[^`\n]*`")
_EXTERNAL = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def strip_code(text: str) -> str:
    out, fence = [], None
    for line in text.splitlines():
        s = line.lstrip()
        if fence:
            if s.startswith(fence):
                fence = None
            out.append("")
            continue
        if s.startswith("```") or s.startswith("~~~"):
            fence = s[:3]
            out.append("")
            continue
        out.append(_INLINE.sub("", line))
    return "\n".join(out)


def relative_links(text: str) -> list[tuple[int, str]]:
    """(line number, target without fragment) for every relative link."""
    found = []
    for n, line in enumerate(strip_code(text).splitlines(), 1):
        for m in _LINK.finditer(line):
            t = m.group(1) or m.group(2)
            if t.startswith("#") or _EXTERNAL.match(t):
                continue
            t = t.split("#", 1)[0]
            if t:
                found.append((n, t))
    return found
