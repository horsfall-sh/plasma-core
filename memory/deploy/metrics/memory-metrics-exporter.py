#!/usr/bin/env python3
"""memory-metrics-exporter — host-side Redis->TimescaleDB metrics daemon.

Sibling of the team metrics-exporter (same conventions: pure-stdlib RESP
client, psql with :'var' stdin interpolation, TimescaleDB pod IP + superuser
password resolved at runtime via kubectl). Spec:
the observability notes in this README.

Every INTERVAL (default 300 s) it snapshots three things into the isolated
`claude_memory` database:

  1. memory_snapshots — FT.AGGREGATE mem_idx GROUPBY scope/kind/entity_type
     (what the memory store contains).
  2. mcp_calls        — the mcp-proxy's hour-bucket Redis counters
     (mcpstats:{calls,lat_ms,errs}:YYYYMMDDHH, field "tool|scope"); upserted
     with GREATEST so restarts never regress monotonic counters.
  3. node_stats       — `kubectl top nodes` (metrics-server ships with k3s).

It reads only mem_idx aggregates + mcpstats:* keys, and writes only the
claude_memory database. Config via environment (same names as team's):
REDIS_ADDR, KUBECONFIG, PG_NAMESPACE, PG_POD, PG_SECRET, PG_DB, PG_USER,
PG_PORT, PGHOST, PGPASSWORD, INTERVAL.
"""

import datetime as dt
import os
import re
import socket
import subprocess
import sys
import time

REDIS_ADDR = os.environ.get("REDIS_ADDR", "192.0.2.50:6379")
KUBECONFIG = os.environ.get("KUBECONFIG", "/etc/rancher/k3s/k3s.yaml")
PG_NAMESPACE = os.environ.get("PG_NAMESPACE", "metrics")
PG_POD = os.environ.get("PG_POD", "timescaledb-0")
PG_SECRET = os.environ.get("PG_SECRET", "metrics-db-secret")
PG_DB = os.environ.get("PG_DB", "claude_memory")
PG_USER = os.environ.get("PG_USER", "postgres")
PG_PORT = os.environ.get("PG_PORT", "5432")
INTERVAL = int(os.environ.get("INTERVAL", "300"))


def log(msg):
    print("[memory-metrics-exporter] %s" % msg, flush=True)


# --- minimal RESP client (stdlib only, mirrors team metrics-exporter) ----

def redis_connect():
    host, port = REDIS_ADDR.rsplit(":", 1)
    s = socket.create_connection((host, int(port)), timeout=10)
    return s


def send_cmd(sock, *args):
    buf = [b"*%d\r\n" % len(args)]
    for a in args:
        if isinstance(a, str):
            a = a.encode()
        buf.append(b"$%d\r\n" % len(a))
        buf.append(a)
        buf.append(b"\r\n")
    sock.sendall(b"".join(buf))


def read_reply(f):
    line = f.readline()
    if not line:
        raise ConnectionError("redis connection closed")
    t, rest = line[:1], line[1:].rstrip(b"\r\n")
    if t == b"+":
        return rest.decode()
    if t == b"-":
        raise RuntimeError("redis error: %s" % rest.decode())
    if t == b":":
        return int(rest)
    if t == b"$":
        n = int(rest)
        if n == -1:
            return None
        data = f.read(n)
        f.read(2)
        return data
    if t == b"*":
        n = int(rest)
        if n == -1:
            return None
        return [read_reply(f) for _ in range(n)]
    raise ValueError("unknown RESP type %r" % t)


def redis_cmd(*args):
    """One command on a fresh connection."""
    s = redis_connect()
    try:
        f = s.makefile("rb")
        send_cmd(s, *args)
        return read_reply(f)
    finally:
        s.close()


def as_text(v):
    if v is None:
        return ""
    return v.decode() if isinstance(v, (bytes, bytearray)) else str(v)


# --- TimescaleDB via psql (kubectl-resolved pod IP + password, as team) --

_pg = {"host": None, "password": None}


def _kubectl(*args):
    env = dict(os.environ, KUBECONFIG=KUBECONFIG)
    return subprocess.run(["kubectl", *args], capture_output=True, text=True,
                          env=env, check=True).stdout.strip()


def resolve_pg(force=False):
    if _pg["host"] and _pg["password"] and not force:
        return _pg["host"], _pg["password"]
    host = os.environ.get("PGHOST") or _kubectl(
        "-n", PG_NAMESPACE, "get", "pod", PG_POD,
        "-o", "jsonpath={.status.podIP}")
    pw = os.environ.get("PGPASSWORD")
    if not pw:
        import base64
        b64 = _kubectl("-n", PG_NAMESPACE, "get", "secret", PG_SECRET,
                       "-o", "jsonpath={.data.POSTGRES_PASSWORD}")
        pw = base64.b64decode(b64).decode()
    _pg["host"], _pg["password"] = host, pw
    return host, pw


def pg_exec(sql, vars_):
    """Run one psql script with :'var' interpolation. Retries with backoff."""
    delay = 2
    for attempt in range(4):
        try:
            host, pw = resolve_pg(force=(attempt > 0))
            args = ["psql", "-h", host, "-p", PG_PORT, "-U", PG_USER,
                    "-d", PG_DB, "-v", "ON_ERROR_STOP=1", "-qtA"]
            for k, v in vars_.items():
                args += ["-v", "%s=%s" % (k, "" if v is None else str(v))]
            env = dict(os.environ, PGPASSWORD=pw)
            r = subprocess.run(args, input=sql, capture_output=True,
                               text=True, env=env)
            if r.returncode == 0:
                return True
            log("psql failed (rc=%d): %s" % (r.returncode,
                                             (r.stderr or "").strip()))
        except Exception as e:
            log("psql error: %r" % e)
        time.sleep(delay)
        delay = min(delay * 2, 20)
    return False


SNAPSHOT_SQL = (
    "INSERT INTO memory_snapshots (ts, scope, kind, entity_type, n) VALUES "
    "(:'ts'::timestamptz, :'scope', :'kind', :'entity_type', :'n'::int) "
    "ON CONFLICT DO NOTHING;"
)

CALLS_SQL = (
    "INSERT INTO mcp_calls (hour_ts, tool, scope, calls, err_calls, lat_ms_sum)"
    " VALUES (:'hour_ts'::timestamptz, :'tool', :'scope', :'calls'::bigint, "
    " :'err_calls'::bigint, :'lat_ms_sum'::bigint) "
    "ON CONFLICT (hour_ts, tool, scope) DO UPDATE SET "
    " calls = GREATEST(mcp_calls.calls, EXCLUDED.calls), "
    " err_calls = GREATEST(mcp_calls.err_calls, EXCLUDED.err_calls), "
    " lat_ms_sum = GREATEST(mcp_calls.lat_ms_sum, EXCLUDED.lat_ms_sum);"
)

NODE_SQL = (
    "INSERT INTO node_stats (ts, node, cpu_millicores, cpu_pct, mem_mib, "
    " mem_pct) VALUES (:'ts'::timestamptz, :'node', "
    " NULLIF(:'cpu_millicores','')::int, NULLIF(:'cpu_pct','')::int, "
    " NULLIF(:'mem_mib','')::int, NULLIF(:'mem_pct','')::int) "
    "ON CONFLICT DO NOTHING;"
)


# --- collectors --------------------------------------------------------------

def collect_snapshots(ts):
    reply = redis_cmd("FT.AGGREGATE", "mem_idx", "*",
                      "GROUPBY", "3", "@scope", "@kind", "@entity_type",
                      "REDUCE", "COUNT", "0", "AS", "n",
                      "LIMIT", "0", "1000")
    rows = 0
    for item in reply[1:]:
        if not isinstance(item, list):
            continue
        props = {as_text(item[i]): as_text(item[i + 1])
                 for i in range(0, len(item) - 1, 2)}
        if not props.get("n"):
            continue
        ok = pg_exec(SNAPSHOT_SQL, {
            "ts": ts, "scope": props.get("scope", ""),
            "kind": props.get("kind", ""),
            "entity_type": props.get("entity_type", ""),
            "n": props["n"]})
        rows += 1 if ok else 0
    return rows


def collect_mcp_calls(now):
    rows = 0
    for offset in (0, 1):  # current + previous hour bucket
        hour = (now - dt.timedelta(hours=offset)).replace(
            minute=0, second=0, microsecond=0)
        bucket = hour.strftime("%Y%m%d%H")
        calls = redis_cmd("HGETALL", "mcpstats:calls:%s" % bucket) or []
        if not calls:
            continue
        lat = redis_cmd("HGETALL", "mcpstats:lat_ms:%s" % bucket) or []
        errs = redis_cmd("HGETALL", "mcpstats:errs:%s" % bucket) or []

        def to_map(flat):
            return {as_text(flat[i]): int(as_text(flat[i + 1]) or 0)
                    for i in range(0, len(flat) - 1, 2)}

        cm, lm, em = to_map(calls), to_map(lat), to_map(errs)
        for field, n in cm.items():
            tool, _, scope = field.partition("|")
            ok = pg_exec(CALLS_SQL, {
                "hour_ts": hour.isoformat(), "tool": tool,
                "scope": scope or "-", "calls": n,
                "err_calls": em.get(field, 0),
                "lat_ms_sum": lm.get(field, 0)})
            rows += 1 if ok else 0
    return rows


_QTY = re.compile(r"^(\d+)([a-zA-Z%]*)$")


def _qty(s, unit):
    m = _QTY.match(s.strip())
    if not m:
        return None
    n, suffix = int(m.group(1)), m.group(2)
    if unit == "cpu_m":
        return n if suffix == "m" else n * 1000
    if unit == "mib":
        return {"Ki": n // 1024, "Mi": n, "Gi": n * 1024}.get(suffix, n)
    if unit == "pct":
        return n
    return n


def collect_nodes(ts):
    out = _kubectl("top", "nodes", "--no-headers")
    rows = 0
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        node, cpu, cpu_pct, mem, mem_pct = parts[:5]
        ok = pg_exec(NODE_SQL, {
            "ts": ts, "node": node,
            "cpu_millicores": _qty(cpu, "cpu_m"),
            "cpu_pct": _qty(cpu_pct.rstrip("%"), "pct"),
            "mem_mib": _qty(mem, "mib"),
            "mem_pct": _qty(mem_pct.rstrip("%"), "pct")})
        rows += 1 if ok else 0
    return rows


def run():
    log("starting: REDIS_ADDR=%s PG_DB=%s interval=%ss"
        % (REDIS_ADDR, PG_DB, INTERVAL))
    try:
        resolve_pg()
        log("resolved TimescaleDB host=%s" % _pg["host"])
    except Exception as e:
        log("initial PG resolve failed (%r); will retry per-insert" % e)
    while True:
        started = time.time()
        now = dt.datetime.now(dt.timezone.utc)
        ts = now.isoformat()
        try:
            s = collect_snapshots(ts)
        except Exception as e:
            s = 0
            log("snapshot collection failed: %r" % e)
        try:
            c = collect_mcp_calls(now)
        except Exception as e:
            c = 0
            log("mcp_calls collection failed: %r" % e)
        try:
            n = collect_nodes(ts)
        except Exception as e:
            n = 0
            log("node collection failed: %r" % e)
        log("cycle: memory_snapshots=%d mcp_calls=%d node_stats=%d" % (s, c, n))
        time.sleep(max(5, INTERVAL - (time.time() - started)))


if __name__ == "__main__":
    try:
        run()
    except KeyboardInterrupt:
        sys.exit(0)
