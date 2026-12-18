import contextlib
import io
import json
import os
import subprocess
import shutil
import tempfile
import threading
import types
import unittest

import urllib.error

from plasma_agent.providers import (AnthropicProvider, APIStatusFailure, OllamaChatProvider,
                                  OpenAIChatProvider)
from plasma_agent.runner import RemoteWorkspace, make_server
from plasma_agent.tools import TOOL_SPECS, Workspace


def git(root, *a):
    subprocess.run(["git", "-C", root, *a], check=True, capture_output=True)


class ToolsTest(unittest.TestCase):
    def _tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        git(self.root, "init", "-q")
        with open(os.path.join(self.root, "f.txt"), "w") as f:
            f.write("hello\n")
        self.ws = Workspace(self.root, "-agent")

    def test_confinement(self):
        for args in ({"path": "../x", "offset": 0}, {"path": "/etc/passwd", "offset": 0}):
            out, err = self.ws.call("read_file", args)
            self.assertTrue(err, args)
        os.symlink("/etc", os.path.join(self.root, "esc"))
        self.assertTrue(self.ws.call("read_file", {"path": "esc/hostname", "offset": 0})[1])
        self.assertTrue(self.ws.call("write_file", {"path": ".git/config", "content": "x"})[1])
        out, err = self.ws.call("edit_file", {"path": "f.txt", "old": "hello", "new": "bye"})
        self.assertFalse(err)
        self.assertEqual(self.ws.call("read_file", {"path": "f.txt", "offset": 0})[0].strip()[-3:], "bye")

    def test_run_rules(self):
        bad = [["bash", "-c", "id"], ["git", "-c", "core.pager=x", "log"], ["git", "config", "x"],
               ["git", "push", "origin", "main"], ["git", "push", "--force", "origin", "HEAD:x-agent"],
               ["git", "push", "origin", "HEAD:x"], ["git", "push", "https://h/x", "HEAD:x-agent"],
               ["git", "fetch", "https://h/x"], ["git", "fetch", "--upload-pack=x"],
               ["git", "push", "origin", "HEAD:x-agent", "extra"]]
        for argv in bad:
            self.assertTrue(self.ws.call("run", {"argv": argv})[1], argv)
        self.ws.check_argv(["git", "push", "origin", "HEAD:x-agent"])          # allowed shape
        self.ws.check_argv(["git", "fetch", "origin"])
        out, err = self.ws.call("run", {"argv": ["git", "status", "--short"]})
        self.assertFalse(err)
        self.assertNotIn("ANTHROPIC", self.ws.call("run", {"argv": ["python3", "-c",
                         "import os;print(sorted(os.environ))"]})[0])

    def test_specs_are_strict(self):
        for t in TOOL_SPECS:
            self.assertFalse(t["input_schema"]["additionalProperties"], t["name"])

    def test_runner_roundtrip(self):
        sock = os.path.join(self._tmp(), "t.sock")
        srv = make_server(sock, self.ws)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            rw = RemoteWorkspace(sock, "-agent")
            self.assertEqual(rw.call("list_dir", {"path": "."})[1], False)
            self.assertTrue(rw.call("run", {"argv": ["bash"]})[1])
            self.assertEqual(oct(os.stat(sock).st_mode & 0o777), "0o660")
        finally:
            srv.shutdown()
            srv.server_close()


def ns(**kw):
    return types.SimpleNamespace(**kw)


class FakeAnthropic:
    def __init__(self, responses):
        self.responses, self.kw = list(responses), []
        self.messages = ns(create=self.create)

    def create(self, **kw):
        self.kw.append(kw)
        return self.responses.pop(0)


class ProvidersTest(unittest.TestCase):
    def _tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def test_anthropic_request_shape_usage_and_cost(self):
        usage = ns(input_tokens=1000, output_tokens=100, cache_read_input_tokens=5000,
                   cache_creation_input_tokens=200, cache_creation=None)
        content = [ns(type="thinking", thinking="", signature="s"),
                   ns(type="text", text="ok "), ns(type="tool_use", id="tu1", name="list_dir", input={"path": "."})]
        c = FakeAnthropic([ns(content=content, stop_reason="tool_use", usage=usage)])
        p = AnthropicProvider(c)
        conv = p.new_conversation("sys", TOOL_SPECS)
        p.add_user(conv, "hi")
        t = p.call(conv, 1000)
        kw = c.kw[0]
        self.assertEqual(kw["thinking"], {"type": "adaptive"})
        self.assertEqual(kw["cache_control"], {"type": "ephemeral"})
        self.assertEqual(kw["output_config"], {"effort": "medium"})
        self.assertNotIn("tool_choice", kw)
        self.assertTrue(all(x["strict"] for x in kw["tools"]))
        self.assertIs(conv["messages"][-1]["content"], content)          # replayed verbatim
        self.assertEqual((t.stop, t.tool_calls[0].name, t.text), ("tool", "list_dir", "ok "))
        # 1000*2 + 100*10 + 5000*0.10 + 200*2.50 per MTok
        self.assertAlmostEqual(t.cost_usd, (2000 + 1000 + 500 + 500) / 1e6)
        self.assertGreater(p.worst_case_usd(conv, 1000), 1000 * 10 / 1e6)

    def test_unknown_model_refused(self):
        with self.assertRaises(ValueError):
            AnthropicProvider(FakeAnthropic([]), model="claude-unknown")

    def test_openai_parse_tool_calls_and_errors(self):
        reply = {"choices": [{"finish_reason": "tool_calls", "message": {"content": None, "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "read_file",
                                                          "arguments": '{"path": "a", "offset": 0}'}},
            {"id": "c2", "type": "function", "function": {"name": "grep", "arguments": "{bad"}}]}}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 7}}
        seen = []

        def opener(req, timeout):
            seen.append(json.loads(req.data))
            return io.BytesIO(json.dumps(reply).encode())
        p = OpenAIChatProvider("http://x/v1/", "qwen", opener=opener)
        conv = p.new_conversation("sys", TOOL_SPECS)
        p.add_user(conv, "hi")
        t = p.call(conv, 100)
        self.assertEqual(seen[0]["tools"][0]["type"], "function")
        self.assertEqual(t.stop, "tool")
        self.assertEqual(t.tool_calls[0].input, {"path": "a", "offset": 0})
        self.assertEqual(t.tool_calls[1].input, {"_unparsed": "{bad"})
        self.assertEqual((t.usage["input"], t.usage["output"], t.cost_usd), (50, 7, 0))
        p.add_tool_results(conv, [("c1", "x", False), ("c2", "bad args", True)])
        self.assertEqual(conv["messages"][-1]["content"], "ERROR: bad args")


    def test_ollama_native_shape_tools_and_load_time(self):
        reply = {"message": {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "read_file", "arguments": {"path": "a", "offset": 0}}}]},
            "done_reason": "stop", "prompt_eval_count": 40, "eval_count": 5, "load_duration": 2_500_000_000}
        seen, logs = [], []

        def opener(req, timeout):
            seen.append((req.full_url, json.loads(req.data)))
            return io.BytesIO(json.dumps(reply).encode())
        p = OllamaChatProvider("http://x:11434/", "qwen3:4b", opener=opener,
                               logger=lambda e, **kw: logs.append((e, kw)))
        conv = p.new_conversation("sys", TOOL_SPECS)
        p.add_user(conv, "hi")
        t = p.call(conv, 100)
        url, body = seen[0]
        self.assertEqual(url, "http://x:11434/api/chat")
        self.assertEqual((body["think"], body["keep_alive"], body["options"]["num_ctx"],
                          body["options"]["num_predict"], body["stream"]), (False, "2m", 8192, 100, False))
        self.assertEqual(t.stop, "tool")
        self.assertEqual(t.tool_calls[0].input, {"path": "a", "offset": 0})
        self.assertEqual((t.usage["input"], t.usage["output"], t.cost_usd), (40, 5, 0.0))
        self.assertEqual(t.extra["load_s"], 2.5)
        self.assertEqual(logs[-1][0], "ollama_call")
        self.assertEqual(p.worst_case_usd(conv, 100), 0.0)
        p.add_tool_results(conv, [(t.tool_calls[0].id, "x", False)])
        self.assertEqual(conv["messages"][-1], {"role": "tool", "tool_name": "read_file", "content": "x"})

    def test_ollama_backs_off_on_busy_then_gives_up_unbilled(self):
        calls, waits, logs = [], [], []

        def busy(req, timeout):
            calls.append(1)
            raise urllib.error.HTTPError(req.full_url, 503, "busy", {}, None)
        p = OllamaChatProvider("http://x:11434", "m", opener=busy, backoff=(1, 2), sleep=waits.append,
                               logger=lambda e, **kw: logs.append(e))
        conv = p.new_conversation("s", [])
        with self.assertRaises(APIStatusFailure):
            p.call(conv, 10)
        self.assertEqual((len(calls), waits, logs), (3, [1, 2], ["ollama_backoff", "ollama_backoff"]))

        def bad(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 400, "bad", {}, None)
        p.opener = bad
        with self.assertRaises(APIStatusFailure):
            p.call(conv, 10)                                            # not retried

    def test_ollama_caps_num_predict(self):
        seen = []

        def opener(req, timeout):
            seen.append(json.loads(req.data)["options"]["num_predict"])
            return io.BytesIO(json.dumps({"message": {"content": "ok"}, "done_reason": "stop"}).encode())
        p = OllamaChatProvider("http://x:11434", "m", opener=opener, max_predict=512, logger=lambda e, **kw: None)
        p.call(p.new_conversation("s", []), 8000)
        p.call(p.new_conversation("s", []), 100)
        self.assertEqual(seen, [512, 100])

    def test_ollama_timeout_bounded_by_deadline_and_read_timeout_not_retried(self):
        now, timeouts = [1000.0], []

        def slow(req, timeout):
            timeouts.append(timeout)
            raise TimeoutError("timed out")
        p = OllamaChatProvider("http://x:11434", "m", opener=slow, timeout=300, clock=lambda: now[0],
                               sleep=lambda w: self.fail("a read timeout is not retried"),
                               logger=lambda e, **kw: None)
        p.deadline = 1120.0
        with self.assertRaises(APIStatusFailure) as cm:
            p.call(p.new_conversation("s", []), 10)
        self.assertEqual(timeouts, [120.0])
        self.assertIn("not retried", str(cm.exception))
        p.deadline = None
        with self.assertRaises(APIStatusFailure):
            p.call(p.new_conversation("s", []), 10)
        self.assertEqual(timeouts[-1], 300)
        p.deadline = 1000.5                                             # under 1 s left: no call
        with self.assertRaises(APIStatusFailure) as cm:
            p.call(p.new_conversation("s", []), 10)
        self.assertEqual(len(timeouts), 2)
        self.assertIn("deadline", str(cm.exception))

    def test_ollama_slow_500_is_the_servers_timeout_and_not_retried(self):
        now, calls, logs = [0.0], [], []

        def slow_500(req, timeout):
            calls.append(timeout)
            now[0] += 200                                               # > half of the 300 s timeout
            raise urllib.error.HTTPError(req.full_url, 500, "err", {}, None)
        p = OllamaChatProvider("http://x:11434", "m", opener=slow_500, timeout=300, clock=lambda: now[0],
                               sleep=lambda w: self.fail("a slow 500 is not retried"),
                               logger=lambda e, **kw: logs.append((e, kw)))
        with self.assertRaises(APIStatusFailure) as cm:
            p.call(p.new_conversation("s", []), 10)
        self.assertEqual(len(calls), 1)
        self.assertIn("not retried", str(cm.exception))
        self.assertEqual(logs, [("ollama_slow_500", {"latency_s": 200.0, "timeout_s": 300})])

        def fast_500(req, timeout):                                     # a quick 500 is transient
            calls.append(timeout)
            now[0] += 1
            raise urllib.error.HTTPError(req.full_url, 500, "err", {}, None)
        p = OllamaChatProvider("http://x:11434", "m", opener=fast_500, backoff=(1,), sleep=lambda w: None,
                               clock=lambda: now[0], logger=lambda e, **kw: None)
        with self.assertRaises(APIStatusFailure):
            p.call(p.new_conversation("s", []), 10)
        self.assertEqual(len(calls), 3)                                 # 1 + one retry

    def test_agent_refuses_a_max_predict_below_one(self):
        import importlib.util
        here = os.path.dirname(os.path.abspath(__file__))
        spec = importlib.util.spec_from_file_location(
            "api_agent", os.path.join(here, "..", "examples", "api-agent", "agent.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        base = ["--ledger", "x", "--total-stop", "1", "--target-date", "2026-12-03", "--push-suffix=-t"]
        for bad in ("0", "-5"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit) as cm, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                mod.main(base + ["--max-predict", bad])
            self.assertEqual(cm.exception.code, 2)
            self.assertIn("--max-predict must be at least 1", err.getvalue())

    def test_ollama_drip_fed_body_is_cut_off_at_the_wall_clock_timeout(self):
        now = [0.0]

        class Drip:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                now[0] += 40.0                      # each piece arrives inside the socket timeout
                return b"x"
        p = OllamaChatProvider("http://x:11434", "m", opener=lambda req, timeout: Drip(), timeout=100,
                               clock=lambda: now[0], logger=lambda e, **kw: None)
        with self.assertRaises(APIStatusFailure) as cm:
            p.call(p.new_conversation("s", []), 10)
        self.assertIn("timeout", str(cm.exception))
        self.assertLess(now[0], 200)                # stopped near 100 s, not read forever

    def test_ollama_body_read_prefers_read1_so_a_drip_is_not_waited_out(self):
        now, calls = [0.0], []

        class Drip:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                calls.append("read")                # would block until n bytes: must not be used
                return b""

            def read1(self, n=-1):
                calls.append("read1")
                now[0] += 40.0
                return b"x"
        p = OllamaChatProvider("http://x:11434", "m", opener=lambda req, timeout: Drip(), timeout=100,
                               clock=lambda: now[0], logger=lambda e, **kw: None)
        with self.assertRaises(APIStatusFailure):
            p.call(p.new_conversation("s", []), 10)
        self.assertEqual(set(calls), {"read1"})

    def test_ollama_backoff_never_waits_past_the_deadline(self):
        now, waits = [0.0], []

        def refused(req, timeout):
            raise urllib.error.URLError(ConnectionRefusedError())

        def sleep(w):
            waits.append(w)
            now[0] += w
        p = OllamaChatProvider("http://x:11434", "m", opener=refused, backoff=(10, 30, 90), sleep=sleep,
                               clock=lambda: now[0], logger=lambda e, **kw: None)
        p.deadline = 60.0
        with self.assertRaises(APIStatusFailure) as cm:
            p.call(p.new_conversation("s", []), 10)
        self.assertEqual(waits, [10, 30])                               # the 90 s wait would pass it
        self.assertIn("deadline", str(cm.exception))

    def test_ollama_logs_thinking_when_think_is_off(self):
        logs = []
        r = {"message": {"content": "ok", "thinking": "hmm" * 10}, "done_reason": "stop",
             "eval_count": 30, "eval_duration": 2_000_000_000}
        p = OllamaChatProvider("http://x:11434", "m", opener=lambda req, timeout: io.BytesIO(json.dumps(r).encode()),
                               logger=lambda e, **kw: logs.append((e, kw)))
        p.call(p.new_conversation("s", []), 10)
        self.assertEqual(logs[0], ("ollama_think_ignored", {"model": "m", "thinking_chars": 30}))
        self.assertEqual((logs[1][1]["gen_tps"], logs[1][1]["thinking_chars"]), (15.0, 30))

    def test_ollama_non_json_body_is_an_unbilled_failure(self):
        for raw in (b"<html>proxy error</html>", b"[1, 2]"):
            p = OllamaChatProvider("http://x:11434", "m", opener=lambda req, timeout, raw=raw: io.BytesIO(raw),
                                   sleep=lambda w: self.fail("not retried"))
            with self.assertRaises(APIStatusFailure):
                p.call(p.new_conversation("s", []), 10)

    def test_plain_http_key_warning(self):
        from plasma_agent.providers import warn_plain_http_key
        self.assertTrue(warn_plain_http_key("http://ollama.x:11434/v1", "k"))
        self.assertFalse(warn_plain_http_key("http://127.0.0.1:11434/v1", "k"))
        self.assertFalse(warn_plain_http_key("https://h/v1", "k"))
        self.assertFalse(warn_plain_http_key("http://h/v1", None))


if __name__ == "__main__":
    unittest.main()


IDENT = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
         "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


class PatchOutTest(unittest.TestCase):
    def setUp(self):
        from unittest import mock
        env = mock.patch.dict(os.environ, IDENT)
        env.start()
        self.addCleanup(env.stop)
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        git(self.root, "init", "-q", "-b", "main")
        with open(os.path.join(self.root, "f.txt"), "w") as f:
            f.write("hello\n")
        git(self.root, "add", "f.txt")
        git(self.root, "commit", "-q", "-m", "base")
        self.ws = Workspace(self.root, "-agent", remote=None)

    def run_ok(self, *argv):
        out, err = self.ws.call("run", {"argv": list(argv)})
        self.assertFalse(err, out)
        self.assertTrue(out.startswith("exit 0"), out)

    def test_no_git_network(self):
        self.assertTrue(self.ws.patch_out)
        for argv in (["git", "push", "origin", "HEAD:x-agent"], ["git", "fetch"], ["git", "fetch", "origin"]):
            out, err = self.ws.call("run", {"argv": argv})
            self.assertTrue(err, argv)
            self.assertIn("no git network", out)
        self.assertFalse(Workspace(self.root, "-agent").patch_out)
        with self.assertRaises(ValueError):
            Workspace(self.root, "-agent", remote="https://h/x")

    def test_ops_are_not_model_tools(self):
        self.assertTrue(self.ws.call("mark", {})[1])
        self.assertTrue(self.ws.call("patch", {})[1])
        self.assertEqual(self.ws.op("t_run"), ("unknown op t_run", True))
        self.assertEqual(self.ws.op("patch"), ("patch needs base: a 40-hex commit sha from mark", True))
        for bad in ("HEAD", "a" * 39, "A" * 40, "a" * 40 + "\n", 7):
            self.assertTrue(self.ws.op("patch", base=bad)[1], bad)
        self.assertTrue(self.ws.op("mark", base="a" * 40)[1])
        out, err = self.ws.op("patch", base="0" * 40)   # well-formed but not a commit here
        self.assertTrue(err)
        self.assertIn("failed", out)

    def test_patch_applies_and_reports(self):
        base, err = self.ws.op("mark")
        self.assertFalse(err)
        p = json.loads(self.ws.op("patch", base=base)[0])
        self.assertEqual((p["commits"], p["patch"], p["dirty"], p["warnings"]), (0, "", False, []))
        self.run_ok("git", "switch", "-q", "-c", "fix-agent")
        self.ws.call("edit_file", {"path": "f.txt", "old": "hello", "new": "bye"})
        self.ws.call("write_file", {"path": "new.txt", "content": "n\n"})
        self.run_ok("git", "add", "-A")
        self.run_ok("git", "commit", "-q", "-m", "fix")
        self.ws.call("write_file", {"path": "left.txt", "content": "x\n"})
        # Stateless: a fresh Workspace (a restarted runner) answers from the base alone.
        out, err = Workspace(self.root, "-agent", remote=None).op("patch", base=base)
        self.assertFalse(err, out)
        p = json.loads(out)
        self.assertEqual((p["base"], p["commits"], p["dirty"]), (base, 1, True))
        self.assertNotIn("size", p)   # the loop computes size and sha256 itself
        # The patch applies on the base in a separate clone and gives the same tree.
        other = os.path.join(tempfile.mkdtemp(), "o")
        self.addCleanup(shutil.rmtree, os.path.dirname(other), True)
        git(self.root, "clone", "-q", "--no-checkout", self.root, other)
        git(other, "checkout", "-q", "--detach", base)
        subprocess.run(["git", "-C", other, "am", "-q"], input=p["patch"].encode(), check=True,
                       capture_output=True)
        tree = lambda r: subprocess.run(["git", "-C", r, "rev-parse", "HEAD^{tree}"], check=True,  # noqa: E731
                                        capture_output=True, text=True).stdout
        self.assertEqual(tree(other), tree(self.root))

    def test_patch_over_cap_is_refused_not_cut(self):
        from plasma_agent import tools
        from unittest import mock
        base = self.ws.op("mark")[0]
        self.ws.call("write_file", {"path": "big.txt", "content": "x" * 5000})
        self.run_ok("git", "add", "big.txt")
        self.run_ok("git", "commit", "-q", "-m", "big")
        with mock.patch.object(tools, "PATCH_MAX", 1000):
            out, err = self.ws.op("patch", base=base)
        self.assertTrue(err)
        self.assertIn("over the 1000-byte cap", out)

    def test_capped_git_read_stops_one_byte_past_the_cap(self):
        out = self.ws._git_capped(10, "cat-file", "-p", "HEAD")
        self.assertEqual(len(out), 11)
        small = self.ws._git_capped(10_000, "cat-file", "-p", "HEAD")
        self.assertTrue(0 < len(small) <= 10_000)
        with self.assertRaises(Exception):
            self.ws._git_capped(10_000, "cat-file", "-p", "no-such-rev")

    def test_capped_git_read_is_killed_when_git_hangs(self):
        import stat
        from unittest import mock
        from plasma_agent import tools
        bindir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, bindir, True)
        fake = os.path.join(bindir, "git")
        with open(fake, "w") as f:
            f.write("#!/bin/sh\nexec sleep 30\n")
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
        self.ws.timeout = 1
        with mock.patch.dict(os.environ, {"PATH": bindir + os.pathsep + os.environ["PATH"]}):
            with self.assertRaises(tools.ToolError) as cm:
                self.ws._git_capped(100, "format-patch")
        self.assertIn("timed out", str(cm.exception))

    def test_merge_in_range_is_refused(self):
        base = self.ws.op("mark")[0]
        self.run_ok("git", "switch", "-q", "-c", "side")
        self.ws.call("write_file", {"path": "s.txt", "content": "s\n"})
        self.run_ok("git", "add", "s.txt")
        self.run_ok("git", "commit", "-q", "-m", "side")
        self.run_ok("git", "switch", "-q", "main")
        self.ws.call("write_file", {"path": "m.txt", "content": "m\n"})
        self.run_ok("git", "add", "m.txt")
        self.run_ok("git", "commit", "-q", "-m", "main")
        # The model's tool has no `git merge`; a merge can still arrive (e.g. a crafted commit), so
        # the refusal is defence in depth: make one with raw git here.
        git(self.root, "merge", "-q", "--no-ff", "--no-edit", "side")
        out, err = self.ws.op("patch", base=base)
        self.assertTrue(err)
        self.assertIn("include a merge", out)

    def test_head_not_descending_from_base_warns(self):
        self.ws.call("write_file", {"path": "a.txt", "content": "a\n"})
        self.run_ok("git", "add", "a.txt")
        self.run_ok("git", "commit", "-q", "-m", "a")
        base = self.ws.op("mark")[0]
        self.run_ok("git", "switch", "-q", "--detach", "HEAD~1")
        self.ws.call("write_file", {"path": "b.txt", "content": "b\n"})
        self.run_ok("git", "add", "b.txt")
        self.run_ok("git", "commit", "-q", "-m", "b")
        out, err = self.ws.op("patch", base=base)
        self.assertFalse(err, out)
        p = json.loads(out)
        self.assertEqual(p["commits"], 1)
        self.assertEqual(len(p["warnings"]), 1)
        self.assertIn("does not descend", p["warnings"][0])

    def test_runner_ops_roundtrip(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        sock = os.path.join(d, "t.sock")
        srv = make_server(sock, self.ws)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            rw = RemoteWorkspace(sock, "-agent")
            base, err = rw.op("mark")
            self.assertFalse(err)
            self.assertEqual(len(base), 40)
            self.assertEqual(json.loads(rw.op("patch", base=base)[0])["commits"], 0)
            self.assertTrue(rw.op("patch")[1])
            self.assertEqual(rw._ask({"op": "patch", "base": 5}), ("bad request", True))
            self.assertTrue(rw.op("bogus")[1])
            self.assertEqual(rw._ask({"op": 3}), ("bad request", True))
            self.assertTrue(rw.call("run", {"argv": ["git", "push", "origin", "HEAD:x-agent"]})[1])
        finally:
            srv.shutdown()
            srv.server_close()
