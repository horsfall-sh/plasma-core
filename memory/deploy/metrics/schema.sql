-- claude_memory observability schema (spec: docs/pm/specs/claude-memory/OBSERVABILITY.md)
-- Applied to the dedicated `claude_memory` database on db-0 (ns project-a).
-- Idempotent; re-apply freely. Pass -v ro_password=... when (re)creating the ro role.

CREATE TABLE IF NOT EXISTS memory_snapshots (
  ts          timestamptz NOT NULL,
  scope       text        NOT NULL,
  kind        text        NOT NULL DEFAULT '',
  entity_type text        NOT NULL DEFAULT '',
  n           integer     NOT NULL,
  PRIMARY KEY (ts, scope, kind, entity_type)
);
SELECT create_hypertable('memory_snapshots', 'ts', if_not_exists => TRUE);

-- Hour-bucketed MCP call counters, upserted from the proxy's Redis counters.
-- calls/err_calls/lat_ms_sum are monotonic within an hour bucket -> upsert
-- with GREATEST so exporter restarts never regress values.
CREATE TABLE IF NOT EXISTS mcp_calls (
  hour_ts    timestamptz NOT NULL,
  tool       text        NOT NULL,
  scope      text        NOT NULL DEFAULT '-',
  calls      bigint      NOT NULL DEFAULT 0,
  err_calls  bigint      NOT NULL DEFAULT 0,
  lat_ms_sum bigint      NOT NULL DEFAULT 0,
  PRIMARY KEY (hour_ts, tool, scope)
);
SELECT create_hypertable('mcp_calls', 'hour_ts', if_not_exists => TRUE);

CREATE TABLE IF NOT EXISTS node_stats (
  ts             timestamptz NOT NULL,
  node           text        NOT NULL,
  cpu_millicores integer,
  cpu_pct        integer,
  mem_mib        integer,
  mem_pct        integer,
  PRIMARY KEY (ts, node)
);
SELECT create_hypertable('node_stats', 'ts', if_not_exists => TRUE);

-- Read-only role for Grafana (psql interpolates :'ro_password' outside
-- dollar-quotes only, hence the \gexec pattern instead of a DO block).
SELECT format('CREATE ROLE claude_memory_ro LOGIN PASSWORD %L', :'ro_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'claude_memory_ro')
\gexec

GRANT CONNECT ON DATABASE claude_memory TO claude_memory_ro;
GRANT USAGE ON SCHEMA public TO claude_memory_ro;
GRANT SELECT ON memory_snapshots, mcp_calls, node_stats TO claude_memory_ro;
