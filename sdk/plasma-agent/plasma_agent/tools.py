"""Workspace tools the model may call.

Everything is confined to one directory (the work clone). Paths are resolved and must
stay inside it; `.git/` is read-only to the model. Commands run without a shell, from
an allowlist, with a scrubbed environment (no API keys), a timeout and capped output.

git is allowed only for a fixed set of subcommands. `git push` is allowed only as
`git push <remote> HEAD:<branch>`, where <remote> is the configured remote name
(default `origin`, never a URL or a path) and the branch ends with `push_suffix`
(for example `-agent`). `git fetch` takes no options and only that remote. The
server-side credential must enforce the same rule; this check is the agent's half
of it, not the only one. Commands such as python3 run arbitrary code, so the real
limit on where the clone can go is the runner's network egress.

Patch-out mode (`remote=None`): the clone has no git network. fetch and push are refused,
and the work leaves only as a patch: the loop calls the `mark` op at task start and the
`patch` op at the end (`git format-patch` of the commits since the mark). Ops are not
model tools: the model cannot call them, only the loop can.
"""
import json
import os
import re
import subprocess
import tempfile
import threading

MAX_OUT = 20000
PATCH_MAX = 2_000_000    # bytes; a bigger patch is refused, not cut (a cut patch does not apply)
SHA_RE = re.compile(r"[0-9a-f]{40}")
SAFE_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TERM", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
            "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_SSH_COMMAND", "GIT_CONFIG_GLOBAL",
            "PYTHONDONTWRITEBYTECODE", "CARGO_HOME", "RUSTUP_HOME", "GOPATH", "GOCACHE")
GIT_OK = {"status", "diff", "log", "show", "add", "commit", "switch", "checkout", "branch",
          "rev-parse", "fetch", "restore", "rm", "mv", "grep", "ls-files", "push"}
DEFAULT_COMMANDS = {"git", "python3", "pytest", "ruff", "black", "cargo", "go", "gofmt",
                    "rustfmt", "shellcheck", "markdownlint", "ls", "wc", "head", "tail", "diff"}


def _schema(props, required):
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


TOOL_SPECS = [
    {"name": "read_file", "description": "Read a text file in the work clone. Returns at most 20000 characters from `offset` (0-based line).",
     "input_schema": _schema({"path": {"type": "string"}, "offset": {"type": "integer"}}, ["path", "offset"])},
    {"name": "list_dir", "description": "List a directory in the work clone (one level).",
     "input_schema": _schema({"path": {"type": "string"}}, ["path"])},
    {"name": "grep", "description": "Search files under `path` for a regular expression. Returns file:line:text, at most 200 matches.",
     "input_schema": _schema({"pattern": {"type": "string"}, "path": {"type": "string"}}, ["pattern", "path"])},
    {"name": "write_file", "description": "Create or overwrite a text file in the work clone.",
     "input_schema": _schema({"path": {"type": "string"}, "content": {"type": "string"}}, ["path", "content"])},
    {"name": "edit_file", "description": "Replace one exact, unique occurrence of `old` with `new` in a file.",
     "input_schema": _schema({"path": {"type": "string"}, "old": {"type": "string"}, "new": {"type": "string"}}, ["path", "old", "new"])},
    {"name": "run", "description": "Run one allowlisted command (argv list, no shell) in the work clone. Use it for tests, formatters, linters and git.",
     "input_schema": _schema({"argv": {"type": "array", "items": {"type": "string"}}}, ["argv"])},
]


class ToolError(Exception):
    pass


class Workspace:
    def __init__(self, root, push_suffix, commands=DEFAULT_COMMANDS, remote="origin", timeout=300):
        self.root = os.path.realpath(root)
        if not push_suffix or not re.fullmatch(r"-[A-Za-z0-9._-]+", push_suffix):
            raise ValueError("push_suffix must look like -name")
        if remote is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", remote):
            raise ValueError("remote must be a remote name, not a URL or a path")
        self.commands, self.push_suffix, self.timeout = set(commands), push_suffix, timeout
        self.remote = remote          # None: patch-out mode, no fetch or push

    @property
    def patch_out(self):
        return self.remote is None

    def _path(self, p, write=False):
        full = os.path.realpath(os.path.join(self.root, p))
        if full != self.root and not full.startswith(self.root + os.sep):
            raise ToolError(f"path outside the work clone: {p}")
        rel = os.path.relpath(full, self.root)
        if write and (rel == ".git" or rel.startswith(".git" + os.sep)):
            raise ToolError(".git is read-only")
        return full

    def call(self, name, args):
        try:
            fn = getattr(self, "t_" + name)
        except AttributeError:
            return f"unknown tool {name}", True
        try:
            return fn(**args), False
        except ToolError as e:
            return str(e), True
        except (TypeError, ValueError) as e:   # ValueError covers UnicodeDecodeError and int("x")
            return f"bad arguments: {e}", True
        except OSError as e:
            return f"{type(e).__name__}: {e.strerror or e}", True

    def t_read_file(self, path, offset=0):
        with open(self._path(path), errors="replace") as f:
            lines = f.readlines()[max(int(offset), 0):]
        out = "".join(lines)
        return out[:MAX_OUT] + (f"\n[truncated at {MAX_OUT} chars]" if len(out) > MAX_OUT else "")

    def t_list_dir(self, path):
        d = self._path(path)
        return "\n".join(sorted(n + ("/" if os.path.isdir(os.path.join(d, n)) else "") for n in os.listdir(d)))

    def t_grep(self, pattern, path):
        try:
            rx = re.compile(pattern)
        except re.error as e:
            raise ToolError(f"bad regex: {e}")
        base, hits = self._path(path), []
        walk = [(os.path.dirname(base), [], [os.path.basename(base)])] if os.path.isfile(base) else os.walk(base)
        for d, dirs, files in walk:
            dirs[:] = [x for x in dirs if x != ".git"]
            for fn in files:
                fp = os.path.join(d, fn)
                try:
                    with open(fp, errors="replace") as f:
                        for n, line in enumerate(f, 1):
                            if rx.search(line):
                                hits.append(f"{os.path.relpath(fp, self.root)}:{n}:{line.rstrip()[:300]}")
                                if len(hits) >= 200:
                                    return "\n".join(hits) + "\n[200 match limit]"
                except (OSError, UnicodeError):
                    continue
        return "\n".join(hits) or "no matches"

    def t_write_file(self, path, content):
        full = self._path(path, write=True)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(content)
        return f"wrote {len(content)} chars to {os.path.relpath(full, self.root)}"

    def t_edit_file(self, path, old, new):
        full = self._path(path, write=True)
        with open(full) as f:
            txt = f.read()
        n = txt.count(old) if old else 0
        if n != 1:
            raise ToolError(f"`old` must occur exactly once; found {n}")
        with open(full, "w") as f:
            f.write(txt.replace(old, new, 1))
        return "edited"

    def check_argv(self, argv):
        if not argv or not all(isinstance(a, str) for a in argv):
            raise ToolError("argv must be a non-empty list of strings")
        cmd = argv[0]
        if "/" in cmd or cmd not in self.commands:
            raise ToolError(f"command not allowed: {cmd}; allowed: {', '.join(sorted(self.commands))}")
        if cmd == "git":
            sub = argv[1] if len(argv) > 1 else None
            if sub is None or sub.startswith("-"):
                raise ToolError("git global options are not allowed: start with the subcommand")
            if sub not in GIT_OK:
                raise ToolError(f"git {sub} not allowed; allowed: {', '.join(sorted(GIT_OK))}")
            rest = argv[2:]
            if self.remote is None and sub in ("fetch", "push"):
                raise ToolError(f"git {sub} not allowed: this clone has no git network. Commit on a branch "
                                f"ending in {self.push_suffix}; your commits are returned with your report as a patch")
            if sub == "fetch":
                if any(a.startswith("-") for a in rest) or len(rest) > 2 \
                        or (rest and rest[0] != self.remote):
                    raise ToolError(f"fetch only as: git fetch [{self.remote} [<refspec>]], no options")
            if sub == "push":
                ref = rest[1] if len(rest) == 2 else ""
                branch = ref[len("HEAD:"):] if ref.startswith("HEAD:") else ""
                branch = branch[len("refs/heads/"):] if branch.startswith("refs/heads/") else branch
                if len(rest) != 2 or rest[0] != self.remote or not branch.endswith(self.push_suffix) \
                        or not re.fullmatch(r"[A-Za-z0-9._/-]+", branch) or branch.startswith("refs/"):
                    raise ToolError(f"push only as: git push {self.remote} HEAD:<branch>{self.push_suffix}")
        return argv

    # -- ops: called by the loop, never by the model ----------------------------------------------
    def op(self, name, base=None):
        """Stateless: `mark` returns HEAD, and the loop hands that sha back to `patch`."""
        if name == "mark" and base is None:
            fn = self.op_mark
        elif name == "patch" and isinstance(base, str) and SHA_RE.fullmatch(base):
            fn = lambda: self.op_patch(base)
        elif name == "patch":
            return "patch needs base: a 40-hex commit sha from mark", True
        else:
            return f"unknown op {name}", True
        try:
            return fn(), False
        except ToolError as e:
            return str(e), True
        except OSError as e:
            return f"{type(e).__name__}: {e.strerror or e}", True

    def _git(self, *args):
        env = {k: os.environ[k] for k in SAFE_ENV if k in os.environ}
        try:
            p = subprocess.run(["git", *args], cwd=self.root, env=env, capture_output=True,
                               timeout=self.timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise ToolError(f"git {args[0]} timed out after {self.timeout}s")
        if p.returncode != 0:
            raise ToolError(f"git {args[0]} failed: exit {p.returncode}: "
                            f"{p.stderr.decode(errors='replace').strip()[:500]}")
        return p.stdout

    def _git_capped(self, cap, *args):
        """`_git`, but the output is read through a pipe and stops one byte past `cap`: a huge
        range cannot fill the agent's memory before the size check. Returns at most cap+1 bytes.
        A timer kills a git that hangs or stalls, so the read ends and `self.timeout` holds."""
        env = {k: os.environ[k] for k in SAFE_ENV if k in os.environ}
        with tempfile.TemporaryFile() as err, subprocess.Popen(
                ["git", *args], cwd=self.root, env=env, stdout=subprocess.PIPE,
                stderr=err, stdin=subprocess.DEVNULL) as p:
            fired = []

            def expire():
                fired.append(True)
                p.kill()
            timer = threading.Timer(self.timeout, expire)
            timer.start()
            try:
                out = p.stdout.read(cap + 1)
                if len(out) > cap:
                    p.kill()
                p.wait()
            finally:
                timer.cancel()
            if fired:
                raise ToolError(f"git {args[0]} timed out after {self.timeout}s")
            if len(out) <= cap and p.returncode != 0:
                err.seek(0)
                tail = err.read(500).decode(errors="replace").strip()
                raise ToolError(f"git {args[0]} failed: exit {p.returncode}: {tail}")
        return out

    def op_mark(self):
        return self._git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()

    def op_patch(self, base):
        """The commits from base to HEAD as one mbox (`git am` applies it), and a summary.
        Refused when the range holds a merge (format-patch would drop it silently)."""
        base = self._git("rev-parse", "--verify", f"{base}^{{commit}}").decode().strip()
        head = self._git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()
        anc = subprocess.run(["git", "merge-base", "--is-ancestor", base, head], cwd=self.root,
                             env={k: os.environ[k] for k in SAFE_ENV if k in os.environ},
                             capture_output=True, timeout=self.timeout, stdin=subprocess.DEVNULL)
        if anc.returncode not in (0, 1):
            raise ToolError(f"git merge-base failed: exit {anc.returncode}")
        warnings = [] if anc.returncode == 0 else \
            ["HEAD does not descend from the task start; the patch holds only base..HEAD"]
        if self._git("rev-list", "--merges", f"{base}..{head}").strip():
            raise ToolError("the commits since the task start include a merge; "
                            "a patch cannot carry it: not returned")
        commits = int(self._git("rev-list", "--count", f"{base}..{head}").decode().strip() or 0)
        dirty = bool(self._git("status", "--porcelain", "--untracked-files=normal").strip())
        patch = b""
        if commits:
            patch = self._git_capped(PATCH_MAX, "format-patch", "--stdout", "--binary", "--no-ext-diff",
                                     "--no-textconv", "--no-signature", f"{base}..{head}")
        if len(patch) > PATCH_MAX:
            raise ToolError(f"patch is over the {PATCH_MAX}-byte cap; not returned")
        return json.dumps({"base": base, "head": head, "commits": commits, "dirty": dirty,
                           "warnings": warnings, "patch": patch.decode(errors="replace")})

    def t_run(self, argv):
        self.check_argv(argv)
        env = {k: os.environ[k] for k in SAFE_ENV if k in os.environ}
        try:
            p = subprocess.run(argv, cwd=self.root, env=env, capture_output=True, text=True,
                               timeout=self.timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise ToolError(f"timed out after {self.timeout}s")
        out = f"exit {p.returncode}\n--- stdout\n{p.stdout}\n--- stderr\n{p.stderr}"
        if len(out) > MAX_OUT:
            out = out[:MAX_OUT // 2] + "\n[... cut ...]\n" + out[-MAX_OUT // 2:]
        return out
