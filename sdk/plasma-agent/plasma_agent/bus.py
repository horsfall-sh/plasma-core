"""Minimal client for the local bus helper's MCP socket (JSON-RPC 2.0, one object per line).

The helper verifies and journals messages; this client only calls its tools:
bus_pickup, bus_reply, bus_send and bus_done. Bodies come back fenced, as untrusted
data. Nothing is acknowledged until done() is called.
"""
import json
import os
import socket


class BusError(Exception):
    pass


class Bus:
    def __init__(self, sock_path=None, client_name="plasma-agent", timeout=60):
        self.path = sock_path or os.environ.get("PLASMA_BUS_SOCK")
        if not self.path:
            raise ValueError("no bus socket: pass sock_path or set PLASMA_BUS_SOCK")
        self.client_name, self.timeout = client_name, timeout
        self._s = self._f = None
        self._id = 0

    def _connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.path)
        self._s, self._f = s, s.makefile("rwb")
        self._rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": self.client_name, "version": "1"}})
        self._f.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode())
        self._f.flush()

    def close(self):
        if self._s:
            try:
                self._s.close()
            finally:
                self._s = self._f = None

    def _rpc(self, method, params):
        self._id += 1
        self._f.write((json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method,
                                   "params": params}) + "\n").encode())
        self._f.flush()
        while True:
            line = self._f.readline()
            if not line:
                raise OSError("bus helper closed the connection")
            r = json.loads(line)
            if r.get("id") == self._id:       # skip notifications
                break
        if "error" in r:
            e = r["error"] if isinstance(r["error"], dict) else {}
            raise BusError(f"rpc error {e.get('code')}: {e.get('message', '')[:200]}")
        return r.get("result") or {}

    def tool(self, name, args):
        for attempt in (1, 2):                 # one reconnect on a dropped connection
            try:
                if self._s is None:
                    self._connect()
                res = self._rpc("tools/call", {"name": name, "arguments": args})
                break
            except (OSError, ValueError):
                self.close()
                if attempt == 2:
                    raise
        d = res.get("structuredContent")
        if d is None:
            txt = next((c.get("text") for c in res.get("content", []) if c.get("type") == "text"), "{}")
            try:
                d = json.loads(txt)
            except ValueError:
                d = {"text": txt}
        if res.get("isError"):
            raise BusError(f"{name}: {str(d.get('error', d))[:200]}")
        return d

    def pickup(self, max_items=8, wait_ms=30000):
        return self.tool("bus_pickup", {"max": max_items, "wait_ms": wait_ms}).get("items") or []

    def reply(self, to_msg, body):
        return self.tool("bus_reply", {"to_msg": to_msg, "body": body})

    def done(self, msg_id):
        return self.tool("bus_done", {"msg_id": msg_id})

    def send(self, to, kind, body, ask=None, txn=None):
        a = {"to": to, "kind": kind, "body": body}
        if ask:
            a["ask"] = ask
        if txn:
            a["txn"] = txn
        return self.tool("bus_send", a)
