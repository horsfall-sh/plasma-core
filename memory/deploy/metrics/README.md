# claude-memory metrics (observability)

MCP usage + memory-store stats + node load in Grafana. Spec:
`docs/pm/specs/claude-memory/OBSERVABILITY.md`. Companion to
`../../team/metrics/` (same exporter pattern, same TimescaleDB, same
Grafana).

| Repo file | Live location |
|---|---|
| `10-mcp-proxy.yaml` | ns `claude-memory` (Deployment/ConfigMap/Service `mcp-proxy`) |
| `memory-metrics-exporter.py` | `~/workspace/memory-metrics-exporter.py` (node-1) |
| `memory-metrics-exporter.service` | `/etc/systemd/system/memory-metrics-exporter.service` (node-1) |
| `schema.sql` | applied to DB `claude_memory` on `db-0` (ns `project-a`) |
| `../../iot/dashboard-claude-memory-mcp.json` | Grafana dashboard uid `claude-memory-mcp` (provisioned via `31-grafana-dashboards.yaml`) |

## Data flow

```
MCP clients ── LB 192.0.2.202 ─┐
             ── svc mcp-proxy ──┤→ mcp-proxy (OpenResty) ──→ svc claude-memory (SpinApp)
                                │      │ HINCRBY mcpstats:{calls,lat_ms,errs}:YYYYMMDDHH
                                │      ▼
                                │    Redis  ←── mem:* (the store itself)
                                │      │
              memory-metrics-exporter.py (node-1, systemd, 300 s):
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

- `http://192.0.2.202/mcp` (Cilium LB) — **selector points at mcp-proxy**;
  used by host sessions + the harvester cron. Counted.
- `http://mcp-proxy.claude-memory.svc.cluster.local/mcp` — in-cluster clients;
  the example-agent pod's `~/.claude.json` was repointed here (2026-07-09).
  Counted.
- `http://claude-memory.claude-memory.svc.cluster.local/mcp` — direct to the
  SpinApp, **bypasses counting**. Don't configure new clients against it.

Rollback (restore direct LB path, stop counting):

```
kubectl patch svc claude-memory-lb -n claude-memory --type=json \
  -p '[{"op":"replace","path":"/spec/selector","value":{"core.spinkube.dev/app-name":"claude-memory"}}]'
```

## Gotchas

- The proxy reaches Redis by ClusterIP `198.51.100.50` (lua cosockets bypass
  /etc/resolv.conf). If the redis Service is ever recreated, update
  `mcp-proxy-config` and bump the Deployment's `checksum/config` annotation.
- systemd unit files copied via /tmp need `restorecon` on Rocky (SELinux
  `user_tmp_t` → unit invisible to systemd).
- Grafana's PVC is Longhorn RWO: a pod reschedule to another node takes
  ~2–3 min of Multi-Attach/not-ready warnings before it starts. Normal.
- `kubectl patch` with strategic merge **merges** `spec.selector` maps —
  use a JSON patch `replace` op to swap a selector wholesale.
