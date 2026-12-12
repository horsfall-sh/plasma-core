#!/usr/bin/env python3
"""W-1: index agent knowledge notes into the memory server (artifact_index_put).

Index only, never bodies: title, path, kind, tags, status, supersedes, verified,
sha256 of the file, HEAD commit, and a <=300-char one-line summary taken from the
first body line. Notes follow .claude/memory/agents/_schema/knowledge-note.md.

  a087-index.py [--repo DIR] [--all | FILE...]     (paths relative to the repo)
  env MEM_URL (default the in-cluster memory MCP), MEM_TOKEN or ~/.claude/memory-token

Stdlib only; fails open (prints per-file results, exit 0 unless --strict).
Run it from a post-commit hook with the changed knowledge/*.md files, or --all once.
"""
import argparse, glob, hashlib, json, os, subprocess, sys, urllib.request

KINDS = {"note", "gotcha", "runbook", "decision", "journal", "ledger", "spec", "adr", "finding", "skill-signal"}


def frontmatter(text):
    if not text.startswith("---\n"):
        return {}, text
    end = text.find("\n---", 4)
    if end < 0:
        return {}, text
    fm, body = text[4:end], text[end + 4:].lstrip("\n")
    out = {}
    for line in fm.splitlines():
        if ":" not in line or line.lstrip().startswith("#"):
            continue
        k, v = line.split(":", 1)
        v = v.split(" #", 1)[0].strip()
        if v.startswith("[") and v.endswith("]"):
            v = [t.strip().strip("'\"") for t in v[1:-1].split(",") if t.strip()]
        out[k.strip()] = v
    return out, body


def summary_of(body):
    for line in body.splitlines():
        line = line.strip().lstrip("#").strip()
        if line:
            return line[:300]
    return ""


def call(url, token, name, args):
    req = urllib.request.Request(url, method="POST", data=json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}).encode(),
        headers={"Authorization": f"Bearer {token}", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        j = json.loads(r.read().decode())
    if "error" in j:
        raise RuntimeError(j["error"].get("message", "error"))
    return j["result"]["content"][0]["text"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=".")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("files", nargs="*")
    a = ap.parse_args()
    url = os.environ.get("MEM_URL", "http://claude-memory.claude-memory.svc.cluster.local/mcp")
    token = os.environ.get("MEM_TOKEN") or open(os.path.expanduser("~/.claude/memory-token")).read().strip()
    os.chdir(a.repo)
    files = sorted(glob.glob(".claude/memory/agents/*/knowledge/*.md")) if a.all else a.files
    try:
        commit = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True).stdout.strip()
    except OSError:
        commit = ""
    fails = 0
    for f in files:
        try:
            raw = open(f, "rb").read()
            fm, body = frontmatter(raw.decode("utf-8"))
            kind = fm.get("kind") if fm.get("kind") in KINDS else "note"
            args = {"path": f, "title": (fm.get("title") or os.path.basename(f))[:120], "kind": kind,
                    "tags": [t.lower() for t in (fm.get("tags") or []) if isinstance(t, str)][:8],
                    "status": fm.get("status", "current"), "hash": hashlib.sha256(raw).hexdigest(),
                    "summary": summary_of(body) or fm.get("title", f)[:300]}
            for k in ("supersedes", "verified"):
                if fm.get(k):
                    args[k] = fm[k]
            if commit:
                args["commit"] = commit
            print(f"ok   {f}: {call(url, token, 'artifact_index_put', args)}")
        except Exception as e:  # fail open, per file
            fails += 1
            print(f"FAIL {f}: {e}")
    sys.exit(1 if (a.strict and fails) else 0)


if __name__ == "__main__":
    main()
