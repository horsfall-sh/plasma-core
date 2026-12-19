# claude-memory metrics (observability)

MCP usage + memory-store stats + node load in Grafana. Optional add-on; every
host, namespace, secret and address below is a placeholder to replace with your
own (the proxy's ClusterIP in particular must be your Redis Service's).

| Repo file | Live location |
|---|---|
| `10-mcp-proxy.yaml` | ns `claude-memory` (Deployment/ConfigMap/Service `mcp-proxy`) |
| `memory-metrics-exporter.py` | `/opt/memory-metrics/memory-metrics-exporter.py` (your metrics host) |
| `memory-metrics-exporter.service` | `/etc/systemd/system/memory-metrics-exporter.service` (your metrics host) |
| `schema.sql` | applied to DB `claude_memory` on `timescaledb-0` (ns `metrics`) |
| Grafana dashboard | not shipped; build one on the three tables the exporter writes |

## Data flow

```
MCP clients ── LB 192.0.2.202 ─┐
             ── svc mcp-proxy ──┤→ mcp-proxy (OpenResty) ──→ svc claude-memory (SpinApp)
                                │      │ HINCRBY mcpstats:{calls,lat_ms,errs}:YYYYMMDDHH
                                │      ▼
                                │    Redis  ←── mem:* (the store itself)
                                │      │
              memory-metrics-exporter.py (metrics host, systemd, 300 s):
                FT.AGGREGATE mem_idx        → memory_snapshots
                HGETALL mcpstats:*          → mcp_calls (GREATEST upsert)
                kubectl top nodes           → node_stats
                                │
              TimescaleDB db `claude_memory` (ro role claude_memory_ro)
                                │
              Grafana datasource `claude-memory-timescaledb` → /d/claude-memory-mcp
```

## Traffic entry points (IMPORTANT)

The ClusterIP Service `claude-memory` is **owned by the SpinApp CR** — the
spin-operator reconciles it, so it cannot be repointed at the proxy. Counting
therefore happens only on paths that traverse `mcp-proxy`:

- `http://192.0.2.202/mcp` (a load-balancer address of your own) — **selector points at mcp-proxy**;
  used by host sessions + the harvester cron. Counted.
- `http://mcp-proxy.claude-memory.svc.cluster.local/mcp` — in-cluster clients;
  point agents here to have their calls counted.
  Counted.
- `http://claude-memory.claude-memory.svc.cluster.local/mcp` — direct to the
  SpinApp, **bypasses counting**. Don't configure new clients against it.

Rollback (restore direct LB path, stop counting):

```
kubectl patch svc claude-memory-lb -n claude-memory --type=json \
  -p '[{"op":"replace","path":"/spec/selector","value":{"core.spinkube.dev/app-name":"claude-memory"}}]'
```

## Gotchas

- The proxy reaches Redis by ClusterIP `192.0.2.50` (lua cosockets bypass
  /etc/resolv.conf). If the redis Service is ever recreated, update
  `mcp-proxy-config` and bump the Deployment's `checksum/config` annotation.
- systemd unit files copied via /tmp need `restorecon` on Rocky (SELinux
  `user_tmp_t` → unit invisible to systemd).
- Grafana's PVC is Longhorn RWO: a pod reschedule to another node takes
  ~2–3 min of Multi-Attach/not-ready warnings before it starts. Normal.
- `kubectl patch` with strategic merge **merges** `spec.selector` maps —
  use a JSON patch `replace` op to swap a selector wholesale.
