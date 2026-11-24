import io
import json
import os
import subprocess
import tempfile
import threading
import types
import unittest

from plasma_agent.providers import AnthropicProvider, OpenAIChatProvider
from plasma_agent.runner import RemoteWorkspace, make_server
from plasma_agent.tools import TOOL_SPECS, Workspace


def git(root, *a):
    subprocess.run(["git", "-C", root, *a], check=True, capture_output=True)


class ToolsTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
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
        sock = os.path.join(tempfile.mkdtemp(), "t.sock")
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


if __name__ == "__main__":
    unittest.main()
