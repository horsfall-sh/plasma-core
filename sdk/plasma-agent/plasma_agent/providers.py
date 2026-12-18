"""Model providers behind one small interface.

A provider owns its conversation format, so each one can keep what its API needs
verbatim (the Anthropic provider replays response content blocks unchanged, which
keeps thinking blocks valid and the prompt cache warm). The loop only sees `Turn`.

  AnthropicProvider  the official `anthropic` SDK (Messages API, prompt caching)
  OpenAIChatProvider any OpenAI-compatible /v1/chat/completions endpoint with tool
                     calls (Ollama, vLLM, LM Studio); plain HTTP, no extra package;
                     priced at $0 unless prices are given
  OllamaChatProvider Ollama's native /api/chat (think off, num_ctx honoured, short
                     keep_alive, backoff on a busy slot, load time logged); $0
"""
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from .pricing import price_for, usage_cost


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict


@dataclass
class Turn:
    text: str
    tool_calls: list
    stop: str                 # end | tool | max_tokens | refusal | pause
    usage: dict               # input, output, cache_read, cache_write (tokens)
    cost_usd: float
    latency_s: float
    extra: dict = field(default_factory=dict)


class APIStatusFailure(Exception):
    """The API answered with an error status: not billed, the call can be settled at 0."""


class Provider:
    model = "?"
    deadline = None   # time.monotonic() by which the running task must end; set by the agent loop

    def new_conversation(self, system, tools):
        raise NotImplementedError

    def add_user(self, conv, text):
        raise NotImplementedError

    def add_tool_results(self, conv, results):
        """results: list of (tool_call_id, text, is_error)."""
        raise NotImplementedError

    def worst_case_usd(self, conv, max_tokens):
        raise NotImplementedError

    def call(self, conv, max_tokens):
        raise NotImplementedError


def _approx_tokens(obj):
    # ~3.5 characters a token for English and code; rounded up to stay conservative.
    return int(len(json.dumps(obj, default=str)) / 3) + 1


class AnthropicProvider(Provider):
    """Claude via the official SDK. `client` is an anthropic.Anthropic (injected for tests)."""

    def __init__(self, client, model="claude-sonnet-5-5", effort="medium", cache_ttl=None):
        self.client, self.model, self.effort = client, model, effort
        self.cache = {"type": "ephemeral"} if cache_ttl is None else {"type": "ephemeral", "ttl": cache_ttl}
        self.price = price_for(model)          # unknown model -> refused here, before any call
        self.last_input_tokens = 0

    def new_conversation(self, system, tools):
        return {"system": [{"type": "text", "text": system, "cache_control": self.cache}],
                "tools": [{**t, "strict": True} for t in tools], "messages": []}

    def add_user(self, conv, text):
        conv["messages"].append({"role": "user", "content": text})

    def add_tool_results(self, conv, results):
        conv["messages"].append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": i, "content": t, "is_error": bool(e)}
            for i, t, e in results]})

    def worst_case_usd(self, conv, max_tokens):
        # Input: the larger of the last measured prompt and a size estimate, all of it priced
        # at the dearest input rate this provider writes (a 5m or 1h cache write).
        est = max(self.last_input_tokens + _approx_tokens(conv["messages"][-1:]), _approx_tokens(conv))
        rate_in = max(self.price.input, self.price.cache_write_1h if self.cache.get("ttl") == "1h"
                      else self.price.cache_write_5m)
        return (est * rate_in + max_tokens * self.price.output) / 1e6

    def call(self, conv, max_tokens):
        try:  # imported here so the ledger and the tests need no SDK
            from anthropic import APIStatusError
        except ImportError:
            APIStatusError = ()
        t0 = time.monotonic()
        try:
            r = self.client.messages.create(
                model=self.model, max_tokens=max_tokens, system=conv["system"],
                tools=conv["tools"], messages=conv["messages"],
                thinking={"type": "adaptive"}, output_config={"effort": self.effort},
                cache_control=self.cache)  # automatic caching of the growing history
        except APIStatusError as e:
            raise APIStatusFailure(f"api status {e.status_code}") from None
        lat = time.monotonic() - t0
        u = r.usage
        usage = {"input": u.input_tokens or 0, "output": u.output_tokens or 0,
                 "cache_read": getattr(u, "cache_read_input_tokens", 0) or 0,
                 "cache_write": getattr(u, "cache_creation_input_tokens", 0) or 0}
        self.last_input_tokens = usage["input"] + usage["cache_read"] + usage["cache_write"]
        conv["messages"].append({"role": "assistant", "content": r.content})
        stop = {"end_turn": "end", "tool_use": "tool", "max_tokens": "max_tokens",
                "refusal": "refusal", "pause_turn": "pause", "stop_sequence": "end"}.get(r.stop_reason, "end")
        calls = [ToolCall(b.id, b.name, dict(b.input)) for b in r.content if b.type == "tool_use"]
        text = "".join(b.text for b in r.content if b.type == "text")
        return Turn(text, calls, stop, usage, usage_cost(self.model, u), lat,
                    {"request_id": getattr(r, "_request_id", None)})


def warn_plain_http_key(base_url, api_key):
    """A key sent over plain http to another host can be read on the way; say so once, at start."""
    u = urllib.parse.urlsplit(base_url)
    if api_key and u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1", "::1"):
        print(json.dumps({"event": "warning", "what": "api key sent over plain http", "host": u.hostname}),
              file=sys.stderr, flush=True)
        return True
    return False


class OpenAIChatProvider(Provider):
    """OpenAI-compatible chat completions with tool calls (Ollama: base_url http://host:11434/v1)."""

    def __init__(self, base_url, model, api_key=None, price_in=0.0, price_out=0.0, timeout=600,
                 opener=None):
        self.base_url, self.model, self.api_key = base_url.rstrip("/"), model, api_key
        self.price_in, self.price_out, self.timeout = price_in, price_out, timeout
        self.opener = opener or urllib.request.urlopen
        warn_plain_http_key(self.base_url, api_key)

    def new_conversation(self, system, tools):
        return {"messages": [{"role": "system", "content": system}],
                "tools": [{"type": "function", "function": {
                    "name": t["name"], "description": t["description"],
                    "parameters": t["input_schema"]}} for t in tools]}

    def add_user(self, conv, text):
        conv["messages"].append({"role": "user", "content": text})

    def add_tool_results(self, conv, results):
        for i, t, e in results:
            conv["messages"].append({"role": "tool", "tool_call_id": i,
                                     "content": ("ERROR: " + t) if e else t})

    def worst_case_usd(self, conv, max_tokens):
        return (_approx_tokens(conv) * self.price_in + max_tokens * self.price_out) / 1e6

    def call(self, conv, max_tokens):
        body = json.dumps({"model": self.model, "messages": conv["messages"], "tools": conv["tools"],
                           "max_tokens": max_tokens, "stream": False}).encode()
        req = urllib.request.Request(self.base_url + "/chat/completions", data=body,
                                     headers={"Content-Type": "application/json"})
        if self.api_key:
            req.add_header("Authorization", "Bearer " + self.api_key)
        t0 = time.monotonic()
        try:
            with self.opener(req, timeout=self.timeout) as resp:
                r = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            raise APIStatusFailure(f"api status {e.code}") from None
        lat = time.monotonic() - t0
        ch = (r.get("choices") or [{}])[0]
        m = ch.get("message") or {}
        calls = []
        for tc in m.get("tool_calls") or []:
            fn = tc.get("function") or {}
            args = fn.get("arguments")
            try:
                args = json.loads(args) if isinstance(args, str) else (args or {})
            except ValueError:
                args = {"_unparsed": args}
            calls.append(ToolCall(tc.get("id") or f"call_{len(calls)}", fn.get("name", "?"),
                                  args if isinstance(args, dict) else {"_unparsed": args}))
        conv["messages"].append({k: v for k, v in (("role", "assistant"), ("content", m.get("content") or ""),
                                                   ("tool_calls", m.get("tool_calls"))) if v is not None})
        u = r.get("usage") or {}
        usage = {"input": u.get("prompt_tokens", 0) or 0, "output": u.get("completion_tokens", 0) or 0,
                 "cache_read": 0, "cache_write": 0}
        fr = ch.get("finish_reason")
        stop = "tool" if calls else {"length": "max_tokens", "content_filter": "refusal"}.get(fr, "end")
        cost = (usage["input"] * self.price_in + usage["output"] * self.price_out) / 1e6
        return Turn(m.get("content") or "", calls, stop, usage, cost, lat)


class OllamaChatProvider(Provider):
    """Ollama's native /api/chat with tool calls, for a local model sharing one GPU slot.

    The native API is used because Ollama's /v1 path ignores `think` and `num_ctx`: a
    thinking model (qwen3) would otherwise reason into its replies, and the context would
    silently fall back to the server default.

    One-slot etiquette (the server may hold a single loaded model that others need):
      keep_alive   short (default 2m), so the model unloads soon after the last call and
                   the slot is never held idle;
      back off     a busy server (HTTP 503/429), a refused connection or a timeout is
                   retried after `backoff` seconds each (default 10, 30, 90, 180); then
                   the call fails as unbilled;
      load time    every call logs `load_s` (Ollama's load_duration), so the cost of each
                   model switch is measured, not guessed.

    Bounded calls (a small CPU-served model generates ~15 tokens/s, so an unbounded reply
    outlives any client timeout and then holds the slot while it is retried):
      max_predict  num_predict is min(max_tokens, max_predict) (default 1024);
      deadline     each request's timeout is min(timeout, time left to the task deadline),
                   and no backoff wait runs past it;
      timeout      a read timeout is not retried: the same request would generate as long
                   again. A refused or unreachable server still is. Nor is a 500 that comes
                   after more than half the timeout (`ollama_slow_500`): that is the server's
                   own generation limit, not a transient error. The urlopen timeout bounds
                   each socket operation, not the whole request; it acts as a total only
                   because stream=False sends nothing until the reply is complete. Turning
                   on streaming would lose that bound;
      think        a reply that carries thinking text although think is False is logged
                   (`ollama_think_ignored`): the server is not honouring the switch.
    """

    RETRY_STATUS = (429, 500, 502, 503)

    def __init__(self, base_url, model, think=False, keep_alive="2m", num_ctx=8192, timeout=300,
                 backoff=(10, 30, 90, 180), opener=None, sleep=time.sleep, logger=None,
                 max_predict=1024, clock=time.monotonic):
        self.base_url, self.model = base_url.rstrip("/"), model
        self.think, self.keep_alive, self.num_ctx, self.timeout = think, keep_alive, num_ctx, timeout
        self.backoff, self.sleep = tuple(backoff), sleep
        self.max_predict, self.clock = max_predict, clock
        self.opener = opener or urllib.request.urlopen
        self.logger = logger or (lambda event, **kw: print(json.dumps({"event": event, **kw}),
                                                           file=sys.stderr, flush=True))

    def new_conversation(self, system, tools):
        return {"messages": [{"role": "system", "content": system}], "names": {},
                "tools": [{"type": "function", "function": {
                    "name": t["name"], "description": t["description"],
                    "parameters": t["input_schema"]}} for t in tools]}

    def add_user(self, conv, text):
        conv["messages"].append({"role": "user", "content": text})

    def add_tool_results(self, conv, results):
        for i, t, e in results:
            conv["messages"].append({"role": "tool", "tool_name": conv["names"].get(i, "?"),
                                     "content": ("ERROR: " + t) if e else t})

    def worst_case_usd(self, conv, max_tokens):
        return 0.0

    def _left(self):
        return None if self.deadline is None else self.deadline - self.clock()

    def _read_within(self, resp, t0, timeout):
        """The body, read in pieces against one wall-clock limit. The urlopen timeout is per
        socket read, so a server that drips bytes would otherwise outlast `timeout` and the
        task deadline; this raises TimeoutError once `timeout` has passed since `t0`."""
        chunks = []
        # read1 returns what has arrived (one socket read) instead of waiting for a full piece,
        # so the clock is checked after every burst, not only after 64 KiB have come in.
        read = getattr(resp, "read1", None) or resp.read
        while True:
            if self.clock() - t0 > timeout:
                raise TimeoutError("ollama body not finished within the timeout")
            piece = read(65536)
            if not piece:
                return b"".join(chunks)
            chunks.append(piece)

    def _post(self, body):
        req = urllib.request.Request(self.base_url + "/api/chat", data=body,
                                     headers={"Content-Type": "application/json"})
        waits = list(self.backoff)
        while True:
            left = self._left()
            if left is not None and left < 1:
                raise APIStatusFailure("ollama not called: the task deadline has passed")
            timeout = self.timeout if left is None else min(self.timeout, left)
            t0 = self.clock()
            try:
                with self.opener(req, timeout=timeout) as resp:
                    raw = self._read_within(resp, t0, timeout)
                try:
                    r = json.loads(raw)
                except ValueError:
                    raise APIStatusFailure("ollama sent a body that is not JSON") from None
                if not isinstance(r, dict):
                    raise APIStatusFailure("ollama sent a body that is not an object")
                return r
            except urllib.error.HTTPError as e:
                lat = self.clock() - t0
                if e.code == 500 and lat > timeout / 2:  # the server's own generation timeout
                    self.logger("ollama_slow_500", latency_s=round(lat, 1), timeout_s=round(timeout, 1))
                    raise APIStatusFailure(f"ollama status 500 after {lat:.0f}s; not retried") from None
                if e.code not in self.RETRY_STATUS or not waits:
                    raise APIStatusFailure(f"ollama status {e.code}") from None
                why = f"status {e.code}"
            except TimeoutError:  # read timeout: a retry would generate just as long again
                raise APIStatusFailure(f"ollama timeout after {timeout:.0f}s (reply too long for the "
                                       f"server's speed?); not retried") from None
            except (urllib.error.URLError, ConnectionError) as e:
                if not waits:
                    raise APIStatusFailure(f"ollama unreachable: {type(e).__name__}") from None
                why = type(e).__name__
            w = waits.pop(0)
            left = self._left()
            if left is not None and w >= left:
                raise APIStatusFailure(f"ollama {why}; the next retry would pass the task deadline") from None
            self.logger("ollama_backoff", why=why, wait_s=w, left=len(waits))
            self.sleep(w)

    def call(self, conv, max_tokens):
        body = json.dumps({"model": self.model, "messages": conv["messages"], "tools": conv["tools"],
                           "stream": False, "think": self.think, "keep_alive": self.keep_alive,
                           "options": {"num_ctx": self.num_ctx,
                                       "num_predict": min(max_tokens, self.max_predict)}}).encode()
        t0 = time.monotonic()
        r = self._post(body)
        lat = time.monotonic() - t0
        m = r.get("message") or {}
        calls = []
        for tc in m.get("tool_calls") or []:
            fn = tc.get("function") or {}
            args = fn.get("arguments")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {"_unparsed": args}
            cid = tc.get("id") or f"call_{len(conv['names'])}"
            conv["names"][cid] = fn.get("name", "?")
            calls.append(ToolCall(cid, fn.get("name", "?"), args if isinstance(args, dict) else {"_unparsed": args}))
        keep = {"role": "assistant", "content": m.get("content") or ""}
        if m.get("tool_calls"):
            keep["tool_calls"] = m["tool_calls"]
        conv["messages"].append(keep)
        usage = {"input": r.get("prompt_eval_count", 0) or 0, "output": r.get("eval_count", 0) or 0,
                 "cache_read": 0, "cache_write": 0}
        load_s = round((r.get("load_duration") or 0) / 1e9, 3)
        thinking = len(m.get("thinking") or "")
        if thinking and not self.think:
            self.logger("ollama_think_ignored", model=self.model, thinking_chars=thinking)
        ev_s = (r.get("eval_duration") or 0) / 1e9
        self.logger("ollama_call", model=self.model, load_s=load_s, latency_s=round(lat, 3),
                    input=usage["input"], output=usage["output"], done_reason=r.get("done_reason"),
                    gen_tps=round(usage["output"] / ev_s, 2) if ev_s else None, thinking_chars=thinking)
        stop = "tool" if calls else {"length": "max_tokens"}.get(r.get("done_reason"), "end")
        return Turn(m.get("content") or "", calls, stop, usage, 0.0, lat, {"load_s": load_s})
