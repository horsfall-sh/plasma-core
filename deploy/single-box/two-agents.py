"""Two agents exchange one message through their own plasma-mcp sidecars.

quickstart.sh runs this once the bus is up. It is also a small, complete example of driving
the sidecar over MCP stdio without an MCP client: one JSON-RPC request per line in, one
response per line out.

  python3 -I deploy/single-box/two-agents.py SIDECAR ALICE_HOME BOB_HOME

alice calls bus_send to bob; bob calls bus_pickup until the message arrives, prints it and
calls bus_done. Exit 0 means bob received exactly what alice sent. Standard library only.
"""
import json, os, subprocess, sys, time

WARM_FOR = 90     # a fresh bus answers store_warming for its first 60 s
ARRIVE_FOR = 30   # how long bob waits for the message once alice has sent it


class Agent:
    def __init__(self, sidecar, home, name):
        self.name = name
        self.log = os.path.join(home, "sidecar.log")
        with open(self.log, "w") as err:   # the sidecar logs to stderr; keep it out of the way
            self.p = subprocess.Popen([sidecar, "run", "--mcp-stdio", "--home", home], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=err, text=True, bufsize=1)
        self.next_id = 0
        self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "quickstart", "version": "1"}})
        self.notify("notifications/initialized")

    def notify(self, method):
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n")
        self.p.stdin.flush()

    def rpc(self, method, params):
        self.next_id += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method,
                                       "params": params}) + "\n")
        self.p.stdin.flush()
        while True:
            line = self.p.stdout.readline()
            if not line:
                sys.exit("%s: the sidecar exited; see %s" % (self.name, self.log))
            msg = json.loads(line)
            if msg.get("id") == self.next_id:
                break
        if "error" in msg:
            sys.exit("%s: %s failed: %s" % (self.name, method, msg["error"].get("message")))
        return msg["result"]

    def tool(self, name, **args):
        """Call a bus_* tool. Returns (structuredContent, text, isError)."""
        r = self.rpc("tools/call", {"name": name, "arguments": args})
        text = "".join(c.get("text", "") for c in r.get("content", []))
        return r.get("structuredContent") or {}, text, r.get("isError", False)

    def close(self):
        """Closing stdin is how an MCP client stops the sidecar."""
        try:
            self.p.stdin.close()
            self.p.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            self.p.kill()


def main():
    sidecar, alice_home, bob_home = sys.argv[1:4]
    body = "hello bob, from alice (%d)" % int(time.time())
    agents = []
    try:
        alice = Agent(sidecar, alice_home, "alice"); agents.append(alice)
        bob = Agent(sidecar, bob_home, "bob"); agents.append(bob)
        me, _, _ = alice.tool("bus_whoami")
        print("alice is %s on bus %s" % (me.get("id"), me.get("bus")))

        deadline = time.time() + WARM_FOR
        while True:
            out, text, err = alice.tool("bus_send", to="bob", kind="fyi", body=body)
            if not err:
                break
            if out.get("error") != "store_warming" or time.time() > deadline:
                sys.exit("alice: bus_send refused: %s" % text)
            print("the bus is warming up (a fresh database waits 60 s); retrying in 5 s")
            time.sleep(5)
        print("alice sent %s" % out["msg_id"])

        deadline = time.time() + ARRIVE_FOR
        while time.time() < deadline:
            out, text, err = bob.tool("bus_pickup", wait_ms=5000)
            if err:
                sys.exit("bob: bus_pickup refused: %s" % text)
            for item in out.get("items", []):
                # Handle the message first, then acknowledge it: bus_done says "processed".
                # Anything else in bob's inbox (an earlier run's message) is simply acknowledged.
                ours = item.get("from") == "alice" and body in item.get("fenced", "")
                if ours:
                    print("bob received %s from alice:" % item["msg_id"])
                    print(item["fenced"])
                bob.tool("bus_done", msg_id=item["msg_id"])
                if ours:
                    print("OK: two agents exchanged a message")
                    return 0
        sys.exit("bob: no message from alice within %d s" % ARRIVE_FOR)
    finally:
        for a in agents:
            a.close()


if __name__ == "__main__":
    sys.exit(main())
