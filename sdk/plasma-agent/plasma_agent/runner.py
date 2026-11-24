"""Run the workspace tools in a separate process (and container, and uid).

The model's `run` tool executes code (tests, formatters). Code that runs where the API
key or the bus socket is reachable could read the key or call the bus as the agent.
So the tools live in a runner that has the work clone and nothing else:

  loop container    API key file, bus socket, spend ledger   -> RemoteWorkspace
  runner container  work clone, git push credential          -> serve()

They share only an emptyDir holding the runner's unix socket. One JSON object per line:
  -> {"name": "...", "args": {...}}      <- {"out": "...", "error": bool}    a model tool
  -> {"op": "mark" | "patch"}            <- {"out": "...", "error": bool}    a loop op

With --no-remote the clone has no git network (no fetch, no push) and the work leaves
only as the `patch` op's output, which the loop puts in the task reply.

  python3 -I -m plasma_agent.runner --sock /run/tools/sock --workspace /work/repo
"""
import argparse
import json
import os
import socket
import socketserver

from .tools import Workspace

MAX_LINE = 4 * 1024 * 1024


class RemoteWorkspace:
    def __init__(self, sock_path, push_suffix, timeout=900):
        self.path, self.push_suffix, self.timeout = sock_path, push_suffix, timeout

    def call(self, name, args):
        return self._ask({"name": name, "args": args})

    def op(self, name, base=None):
        return self._ask({"op": name} if base is None else {"op": name, "base": base})

    def _ask(self, req):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.path)
            f = s.makefile("rwb")
            f.write((json.dumps(req) + "\n").encode())
            f.flush()
            line = f.readline(MAX_LINE)
            r = json.loads(line) if line else {"out": "tool runner closed the connection", "error": True}
            return str(r.get("out", "")), bool(r.get("error", True))
        except (OSError, ValueError) as e:
            return f"tool runner unreachable: {type(e).__name__}", True
        finally:
            s.close()


def make_server(sock_path, workspace):
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    class H(socketserver.StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline(MAX_LINE)
            try:
                req = json.loads(line)
                if "op" in req:
                    base = req.get("base")
                    if not isinstance(req["op"], str) or not (base is None or isinstance(base, str)):
                        raise ValueError
                    out, err = workspace.op(req["op"], base=base)
                else:
                    name, args = req["name"], req.get("args") or {}
                    if not isinstance(name, str) or not isinstance(args, dict):
                        raise ValueError
                    out, err = workspace.call(name, args)
            except (ValueError, KeyError, TypeError):
                out, err = "bad request", True
            resp = (json.dumps({"out": out, "error": err}) + "\n").encode()
            if len(resp) > MAX_LINE:      # the client would cut it: say so instead
                resp = (json.dumps({"out": f"output is {len(resp)} bytes encoded, over the "
                                           f"{MAX_LINE}-byte line cap; not returned", "error": True}) + "\n").encode()
            self.wfile.write(resp)

    srv = socketserver.UnixStreamServer(sock_path, H)
    os.chmod(sock_path, 0o660)   # the loop's uid reaches it through the shared group
    return srv


def serve(sock_path, workspace):
    make_server(sock_path, workspace).serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--sock", required=True)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--push-suffix", required=True, help="pushes must go to branches ending in this")
    ap.add_argument("--remote", default="origin", help="the only remote push and fetch may name")
    ap.add_argument("--no-remote", action="store_true",
                    help="patch-out mode: no git fetch or push; the work leaves as a patch in the reply")
    ap.add_argument("--timeout", type=int, default=300)
    a = ap.parse_args(argv)
    remote = None if a.no_remote else a.remote
    serve(a.sock, Workspace(a.workspace, a.push_suffix, remote=remote, timeout=a.timeout))


if __name__ == "__main__":
    main()
