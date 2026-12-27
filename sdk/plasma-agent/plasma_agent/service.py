"""The mail side of an agent: tasks in, async receipts and progress out, results back.

One task runs at a time, in a worker thread. The main thread owns the bus (the
bus client is not shared) and, while a task runs, keeps picking up mail so that
control words are answered at once:

  STATUS                 state, current task progress, spend and burn line (no model call)
  CANCEL <id-prefix>     stop the running task at its next turn boundary
  FETCH <id-prefix> <n>  part n of a result kept by reference

A task's first body lines may carry directives (case-insensitive):
  TIMEOUT <seconds>      shorter than the measured timeout (never longer)
  DEADLINE <ISO-8601>    absolute end; also shortens the timeout

Async semantics, as they work on the bus today:
  accepted  an fyi to the sender (its own transaction) with the ETA and the timeout
  progress  an fyi every `heartbeat_s` while the task runs: calls, elapsed, spend
  result    the reply in the task's own thread; above `inline_max` bytes it is kept by
            reference: a head, the size, a sha256, and how to FETCH the parts. In patch-out
            mode the commits ride in the result after PATCH_MARK, with a summary line
            (commits, base..head, size, sha256) right after the status
  deadline  mail the bus already marks as past its deadline is refused, not run
  timeout   measured per agent (Pace): 4 x p90 of past tasks, clamped; ETA = median
Receipts and progress are separate fyi messages, not further steps in the task's
transaction, and the pickup lease is not extended here: both need the bus core.
Dedupe is durable (Finished): a redelivered task id is answered from the stored reply,
or refused if it started before a restart and never finished; it is never run twice.
"""
import datetime as dt
import hashlib
import os
import re
import threading
import time

from .loop import log

CONTROL = re.compile(r"^(STATUS|CANCEL|FETCH)\b(.*)$", re.I)    # a one-line body starting so is never a task
CANCEL_ARGS = re.compile(r"^\s*([0-9a-f]{6,64})\s*$", re.I)
PATCH_MARK = "----- patch (git format-patch mbox) -----"
FETCH_ARGS = re.compile(r"^\s*([0-9a-f]{6,64})\s+(\d+)\s*$", re.I)
NOTE = "[plasma-mcp] "   # how a line the sidecar adds inside the fence starts
FAILED = object()   # what _safe returns when the bus call raised
DIRECTIVE = re.compile(r"^(TIMEOUT|DEADLINE)\s+(\S+)\s*$", re.I)


def inner_body(fenced):
    """The sender's text inside the bus fence: after the header line and the sidecar's own lines,
    before the end marker. Nothing else is dropped or trimmed. The sidecar quotes a body line that
    starts like one of its own, so the sender's "[ci] failed" or "[plasma-mcp] ..." stays text."""
    lines = (fenced or "").split("\n")[1:]
    while lines and lines[0].startswith(NOTE):
        lines.pop(0)
    if lines and lines[-1].startswith(">>>END"):
        lines.pop()
    return "\n".join(lines)


def directives(body, now=None):
    """(timeout_s or None, error or None) from leading TIMEOUT / DEADLINE lines."""
    now = now or dt.datetime.now(dt.timezone.utc)
    limit = None
    for ln in body.split("\n"):
        m = DIRECTIVE.match(ln.strip())
        if not m:
            if ln.strip():
                break
            continue
        word, val = m.group(1).upper(), m.group(2)
        try:
            if word == "TIMEOUT":
                s = float(val)
            else:
                d = dt.datetime.fromisoformat(val.replace("Z", "+00:00"))
                if d.tzinfo is None:
                    return None, "DEADLINE needs a UTC offset (for example 2026-11-24T06:00:00Z)"
                s = (d - now).total_seconds()
        except ValueError:
            return None, f"bad {word} value {val!r}"
        if s <= 0:
            return None, f"{word} already passed"
        limit = s if limit is None else min(limit, s)
    return limit, None


# The bus client renders at most this many bytes of a message body; a larger body reaches the
# reader only as a placeholder and its text is lost to them. Every reply must fit.
RENDER_MAX = 16 * 1024
PART_BYTES = 12000      # one FETCH part; the header and decoding slack stay well under RENDER_MAX
INLINE_MAX = 12000      # bytes; a longer result is kept by reference


def fit(text, limit=RENDER_MAX):
    """Cut `text` to at most `limit` UTF-8 bytes, keeping the head and the last line (the spend line)."""
    data = text.encode()
    if len(data) <= limit:
        return text
    tail = text.rsplit("\n", 1)[-1].encode()[-1000:]   # the spend line, which is the last line
    mark = f"\n[... {len(data)} bytes cut to fit the bus render limit of {limit} bytes]\n".encode()
    head = data[:limit - len(tail) - len(mark)]
    return (head.decode(errors="ignore") + mark.decode() + tail.decode(errors="ignore"))


def spend_line(ledger, r=None):
    head = ""
    if r is not None:
        t = r.tokens
        head = (f"task ${r.usd:.4f} ({r.turns} calls; tokens in {t['input']}, out {t['output']}, "
                f"cache read {t['cache_read']}, cache write {t['cache_write']}; {r.latency_s:.1f}s model time); ")
    return (f"spend: {head}today ${ledger.spent_day():.4f} of cap ${ledger.day_cap():.2f}, "
            f"total ${ledger.spent_total():.4f} of ${ledger.total_stop:.2f}")


class Results:
    """Results too large for one message, kept on the agent's data volume, fetched in parts."""

    def __init__(self, root, part=PART_BYTES):
        self.root, self.part = root, part
        os.makedirs(root, mode=0o700, exist_ok=True)

    def bounds(self, data):
        """Part boundaries of at most self.part bytes, never inside a UTF-8 character, so the parts
        decode strictly and rejoin byte-exact."""
        out, start = [], 0
        while start < len(data) or not out:
            end = min(start + self.part, len(data))
            while end < len(data) and end > start + 1 and data[end] & 0xC0 == 0x80:
                end -= 1
            out.append((start, end))
            start = end
        return out

    def put(self, task_id, text):
        data = text.encode()
        with open(os.path.join(self.root, task_id + ".txt"), "wb") as f:
            f.write(data)
        return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "parts": len(self.bounds(data))}

    def get(self, prefix, n):
        names = [x for x in os.listdir(self.root) if x.endswith(".txt") and x.startswith(prefix)]
        if len(names) != 1:
            return None, f"no single result matches {prefix!r} ({len(names)} found)"
        with open(os.path.join(self.root, names[0]), "rb") as f:
            data = f.read()
        b = self.bounds(data)
        if not 1 <= n <= len(b):
            return None, f"part {n} out of range 1..{len(b)}"
        chunk = data[b[n - 1][0]:b[n - 1][1]].decode(errors="replace")   # strict for UTF-8 text we stored
        return f"result {names[0][:-4]} part {n}/{len(b)}\n\n{chunk}", None


class Finished:
    """Durable record of tasks begun and answered, so a redelivery after a restart is never run twice.

    <msg_id>.started is written before the model is called; <msg_id>.reply holds the reply that
    was sent. A redelivered id with a reply gets that reply again; one that started but has no
    reply (the process died mid-task) is refused, because its side effects are unknown.
    """

    def __init__(self, root):
        self.root = root
        if root:
            os.makedirs(root, mode=0o700, exist_ok=True)

    def _path(self, mid, ext):
        if not re.fullmatch(r"[0-9a-f]{16,128}", mid or ""):
            return None
        return os.path.join(self.root, mid + ext)

    def _write(self, path, text):
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        dfd = os.open(self.root, os.O_RDONLY)      # make the rename itself durable
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def started(self, mid):
        p = self.root and self._path(mid, ".started")
        if p:
            self._write(p, "")

    def finished(self, mid, reply):
        p = self.root and self._path(mid, ".reply")
        if p:
            self._write(p, reply)

    def lookup(self, mid):
        """('reply', text), ('started', None), ('bad_id', None) or (None, None)."""
        if not self.root:
            return None, None
        if not self._path(mid, ""):
            return "bad_id", None                  # can't be recorded, so it is never run
        p = self._path(mid, ".reply")
        if os.path.exists(p):
            with open(p) as f:
                return "reply", f.read()
        if os.path.exists(self._path(mid, ".started")):
            return "started", None
        return None, None


class Service:
    def __init__(self, bus, agent, ledger, pace, results, allow_from, model="", provider="",
                 heartbeat_s=120, inline_max=INLINE_MAX, report_to=None, report_at=(0, 5),
                 report_file=None, clock=time.monotonic, utcnow=None, finished_dir=None):
        self.bus, self.agent, self.ledger, self.pace, self.results = bus, agent, ledger, pace, results
        self.allow_from, self.model, self.provider = set(allow_from), model, provider
        self.heartbeat_s, self.inline_max = heartbeat_s, inline_max
        self.report_to, self.report_at, self.report_file = report_to, report_at, report_file
        self.clock = clock
        self.utcnow = utcnow or (lambda: dt.datetime.now(dt.timezone.utc))
        self.finished = Finished(finished_dir)
        self.queue = []          # pickup items waiting for the worker (not yet bus_done)
        self.seen = set()        # msg_ids queued or running: a redelivery is not run twice
        self.running = None      # {"item", "thread", "result", "started", "last_beat"}
        self.stopping = False

    # -- helpers -------------------------------------------------------------------------------
    def _safe(self, what, fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except Exception as e:  # the bus being away must not kill a task in flight
            # The class alone hid the cause of bus-call blips (a DNS lookup refused by the network
            # policy looked the same as the bus being down), so the detail goes in too, on one line.
            log(what + "_failed", error=type(e).__name__, detail=" ".join(str(e).split())[:200])
            return FAILED

    def status_text(self):
        s = f"status: {self.agent.state}, provider {self.provider}, model {self.model}"
        if self.running:
            p = self.agent.progress or {}
            el = self.clock() - self.running["started"]
            s += (f"; task {self.running['item']['msg_id'][:12]} running {el:.0f}s, "
                  f"{p.get('turns', 0)} calls, eta {self.pace.eta()}s")
        if self.queue:
            s += f"; {len(self.queue)} queued"
        return f"{s}. {spend_line(self.ledger)}. {self.ledger.burn_line()}."

    # -- daily report --------------------------------------------------------------------------
    def maybe_report(self):
        if not self.report_file or not self.report_to:
            return
        now = self.utcnow()
        today = now.date().isoformat()
        last = ""
        if os.path.exists(self.report_file):
            with open(self.report_file) as f:
                last = f.read().strip()
        if (now.hour, now.minute) < self.report_at or last == today:
            return
        y = (now.date() - dt.timedelta(days=1)).isoformat()
        body = (f"DAILY SPEND {self.model} for {y}: ${self.ledger.spent_day(y):.4f}. "
                f"{spend_line(self.ledger)}. {self.ledger.burn_line(y)}.")
        if self._safe("daily_report", self.bus.send, self.report_to, "fyi", body) is not FAILED:
            with open(self.report_file, "w") as f:
                f.write(today)
            log("daily_report", day=y)

    # -- mail ----------------------------------------------------------------------------------
    def handle(self, it):
        mid, sender, kind = it.get("msg_id"), it.get("from"), it.get("kind")
        body = inner_body(it.get("fenced"))
        if sender not in self.allow_from or kind not in ("request", "handoff"):
            if kind in ("request", "handoff"):
                self._safe("reply", self.bus.reply, mid,
                           f"refused: this agent takes tasks only from {', '.join(sorted(self.allow_from))}")
            self._safe("done", self.bus.done, mid)
            log("refused", sender=sender, kind=kind)
            return
        m = CONTROL.match(body.strip()) if "\n" not in body.strip() else None
        if m:
            word, rest = m.group(1).upper(), m.group(2)
            if word == "STATUS":
                out = self.status_text() if not rest.strip() else "refused: STATUS takes no arguments"
            elif word == "CANCEL":
                c = CANCEL_ARGS.match(rest)
                out = self.cancel(c.group(1).lower()) if c else "refused: use CANCEL <task id, 6+ hex>"
            else:
                f = FETCH_ARGS.match(rest)
                if f:
                    out, err = self.results.get(f.group(1).lower(), int(f.group(2)))
                    out = out or f"fetch refused: {err}"
                else:
                    out = "refused: use FETCH <task id, 6+ hex> <part>"
            self._safe("reply", self.bus.reply, mid, out)
            self._safe("done", self.bus.done, mid)
            return
        if mid in self.seen:
            log("redelivery_ignored", task=mid[:12], delivery=it.get("delivery"))
            return
        state, stored = self.finished.lookup(mid)
        if state == "reply":
            log("redelivery_answered", task=mid[:12], delivery=it.get("delivery"))
            self._safe("reply", self.bus.reply, mid, fit(stored))   # stored before the render limit: may be long
            self._safe("done", self.bus.done, mid)
            return
        if state == "bad_id":
            log("task_refused_bad_id", delivery=it.get("delivery"))
            self._safe("reply", self.bus.reply, mid, "result: refused\n\nmessage id is not hex; not run")
            self._safe("done", self.bus.done, mid)
            return
        if state == "started":
            log("redelivery_refused", task=mid[:12], delivery=it.get("delivery"))
            out = ("result: refused\n\nthis task started before a restart and did not finish; its effects are "
                   "unknown, so it is not run again. Resend it to run it again.")
            self.finished.finished(mid, out)
            self._safe("reply", self.bus.reply, mid, out)
            self._safe("done", self.bus.done, mid)
            return
        passed = it.get("deadline_passed_s")
        if passed is not None and passed > 0:
            self._safe("reply", self.bus.reply, mid, f"result: refused\n\ndeadline passed {passed}s ago; not run")
            self._safe("done", self.bus.done, mid)
            return
        limit, err = directives(body, self.utcnow())
        if err:
            self._safe("reply", self.bus.reply, mid, f"result: refused\n\n{err}")
            self._safe("done", self.bus.done, mid)
            return
        it["_timeout"] = min(self.pace.timeout(), limit) if limit else self.pace.timeout()
        self.seen.add(mid)
        self.queue.append(it)
        ahead = len(self.queue) - 1 + (1 if self.running else 0)
        if ahead:
            self._safe("send", self.bus.send, sender, "fyi",
                       f"queued task {mid[:12]}: {ahead} ahead, eta {self.pace.eta() * (ahead + 1)}s")

    def cancel(self, prefix):
        hits = []
        if self.running and self.running["item"]["msg_id"].startswith(prefix):
            self.agent.cancel = f"CANCEL {prefix}"
            hits.append("running " + self.running["item"]["msg_id"][:12])
        for q in list(self.queue):
            if q["msg_id"].startswith(prefix):
                self.queue.remove(q)
                self.finished.finished(q["msg_id"], "result: cancelled\n\ncancelled before it started")
                self._safe("reply", self.bus.reply, q["msg_id"], "result: cancelled\n\ncancelled before it started")
                self._safe("done", self.bus.done, q["msg_id"])
                self.seen.discard(q["msg_id"])
                hits.append("queued " + q["msg_id"][:12])
        return f"cancel: {', '.join(hits)}" if hits else f"cancel: nothing matches {prefix}"

    # -- tasks ---------------------------------------------------------------------------------
    def start_next(self):
        it = self.queue.pop(0)
        mid, timeout = it["msg_id"], it["_timeout"]
        box = {}

        def work():
            try:
                box["r"] = self.agent.run_task(it.get("fenced") or "", task_id=mid[:12], timeout_s=timeout)
            except Exception as e:  # never leave a task without an answer
                box["err"] = type(e).__name__
        self.finished.started(mid)
        now = self.clock()
        self.running = {"item": it, "box": box, "started": now, "last_beat": now,
                        "thread": threading.Thread(target=work, daemon=True)}
        self._safe("send", self.bus.send, it["from"], "fyi",
                   f"accepted task {mid[:12]} (msg {mid}): eta {self.pace.eta()}s, timeout {int(timeout)}s, "
                   f"progress every {self.heartbeat_s}s; CANCEL {mid[:12]} to stop. {spend_line(self.ledger)}.")
        log("task_start", task=mid[:12], sender=it["from"], timeout=int(timeout))
        self.running["thread"].start()

    def beat(self):
        run = self.running
        now = self.clock()
        if now - run["last_beat"] < self.heartbeat_s:
            return
        run["last_beat"] = now
        mid = run["item"]["msg_id"]
        p = self.agent.progress or {}
        self._safe("send", self.bus.send, run["item"]["from"], "fyi",
                   f"progress task {mid[:12]}: running {now - run['started']:.0f}s, {p.get('turns', 0)} calls, "
                   f"eta {self.pace.eta()}s. {spend_line(self.ledger)}.")

    def finish(self):
        run, self.running = self.running, None
        it, box = run["item"], run["box"]
        mid = it["msg_id"]
        elapsed = self.clock() - run["started"]
        if "err" in box:
            out = f"result: agent_error\n\n{box['err']} in the agent loop\n\n{spend_line(self.ledger)}."
        else:
            r = box["r"]
            if r.status == "done":
                self.pace.add(elapsed)
            warn = f"\n\nwarnings: {'; '.join(r.warnings[:5])}." if r.warnings else ""
            text, pline = r.text, ""
            p = getattr(r, "patch", None)
            if p and p.get("commits"):
                pline = (f"patch: {p['commits']} commits {p['base'][:12]}..{p['head'][:12]}, {p['size']} bytes, "
                         f"sha256 {p['sha256']} (git am applies it)")
                text = f"{text}\n\n{PATCH_MARK}\n{p['patch']}"
            elif p:
                pline = "patch: no commits"
            if len(text.encode()) > self.inline_max:
                ref = self.results.put(mid[:12], text)
                head = text[:2000] if not pline else r.text[:2000]
                text = (f"{head}\n\n[... result kept by reference: {ref['size']} bytes, sha256 {ref['sha256']}, "
                        f"{ref['parts']} parts; send FETCH {mid[:12]} <n> for part n"
                        f"{'; the patch follows the line ' + PATCH_MARK if p and p.get('commits') else ''}]")
            pline = f"\n\n{pline}" if pline else ""
            out = f"result: {r.status}{pline}\n\n{text}{warn}\n\n{spend_line(self.ledger, r)}; wall {elapsed:.0f}s."
            log("task_end", task=mid[:12], status=r.status, usd=round(r.usd, 4), turns=r.turns)
        out = fit(out)
        self.finished.finished(mid, out)   # before the reply: a crash after it re-sends, never re-runs
        self._safe("reply", self.bus.reply, mid, out)
        self._safe("done", self.bus.done, mid)
        self.seen.discard(mid)

    # -- main loop -----------------------------------------------------------------------------
    def step(self, wait_ms=30000):
        """One pass: report, pick up (short wait while a task runs), handle, advance the task."""
        self.maybe_report()
        if self.running:
            wait_ms = min(wait_ms, 2000)
        items = self._safe("pickup", self.bus.pickup, max_items=4, wait_ms=wait_ms)
        if items is FAILED or items is None:
            time.sleep(min(wait_ms / 1000, 5)) if not self.running else None
            items = []
        for it in items:
            self.handle(it)
        if self.running:
            if self.running["thread"].is_alive():
                self.beat()
            else:
                self.finish()
        if not self.running and self.queue and not self.stopping:
            self.start_next()

    def run(self):
        while not (self.stopping and not self.running):
            self.step()
        log("stop")

