# ADR-0034: Observability: OpenTelemetry, Prometheus, Tempo, Grafana, Alertmanager

Status: Accepted (2026-12-07). Extends ADR-0033's production stack.

## Context
A hub runs unattended on one server (ADR-0033). Its operator has to find out, without watching it, when it stops answering, when backups stop or stop restoring, when the disk fills, or when the certificate isn't renewed. They also need enough history to see why requests slowed down. The stack must run on the same host, keep its data there, need no outside service, and send alerts wherever the operator already reads them: a chat webhook, Slack, Teams, or email.

## Decision
- **The hub speaks OpenTelemetry.** With `OTEL_EXPORTER_OTLP_ENDPOINT` set (production sets it, development leaves it off), `ax-hub serve` exports over OTLP/HTTP:
  - **metrics**: request duration by method, matched route (never the raw path), and status; MCP tool duration by tool and outcome; and every 30 s the state that should drain, such as records by status, the embedding backlog, quarantined revisions, the outbox, failing webhook deliveries, failing peers, and the database pool;
  - **traces**: one span per request, named by method and route, sampled by `AX_TRACE_SAMPLE_RATIO` (default: all). Health checks get a debug-level span so they don't bury real traces; they are still counted in the metrics.

  The standard `OTEL_*` variables tune both. No metric or span carries a record's content, a key, or a token.
- **The backup container reports too.** `ax-metrics` pushes pgBackRest's and Postgres's backup state as OTLP/JSON every minute: last backup by type, repository health and size, WAL archiving, and database size. It also records each backup attempt and each restore drill's result, so a failed or overdue backup or drill raises an alert.
- **One OpenTelemetry Collector** receives everything. It adds the host's CPU, memory, disk, and network (from the host's root, mounted read-only) and checks every 30 s both the hub's `/healthz` and the site as clients reach it through Caddy, recording status, latency, and the certificate's remaining time. It sends metrics to Prometheus (OTLP receiver) and traces to Tempo.
- **Prometheus** stores metrics (30 days or 5 GB by default) and evaluates the alert rules in `deploy/monitoring/rules/`. The rules cover:
  - availability: hub, site, certificate, missing telemetry;
  - service: error rate, search p95 over its 150 ms budget, stuck backlogs, failing webhooks and peers, pool saturation;
  - backups: failed, stale, repository unhealthy, WAL archiving failing, a missing reporter, drills failed, overdue, or never run;
  - the host: disk and memory;
  - monitoring itself: the collector down or dropping data, and notifications failing.

  The tricky rules have unit tests (`promtool test rules`).
- **Tempo** stores traces locally (7 days by default).
- **Alertmanager** sends alerts to one sink chosen in `prod.env` (`AX_ALERT_SINK`: `none`, `webhook`, `slack`, `teams`, or `email`). Its configuration is written at start, and the webhook URL or SMTP password stays in the `alert_secret` file (Alertmanager's `*_file` settings), never in the environment. `deploy/scripts/alert-test.sh` raises a labelled test alert through the whole path (backup container → collector → Prometheus → Alertmanager → sink) and checks it was delivered.
- **Grafana** is provisioned with the Prometheus and Tempo data sources and one dashboard (`deploy/monitoring/grafana/dashboards/agentexchange.json`). It covers the state now (up, firing alerts, backup and drill age, certificate), requests and MCP tools, data and queued work, storage and backups, and the host. Its UI listens on the host's loopback only (`AX_GRAFANA_LISTEN`); the operator reaches it over an SSH tunnel. Sign-up, anonymous access, telemetry, update checks, and plugin downloads are off. The admin password is a generated secret file.
- **Isolation.** The monitoring services sit on an internal network with no route out. Only Alertmanager joins an egress network (for the sink), and only the collector joins the hub's networks. Every monitoring service runs as its image's non-root user, with a read-only root filesystem, no capabilities, `no-new-privileges`, and a memory limit. Images are pinned by digest.

## Consequences
- Monitoring costs about 2.5 GB of memory limits and a few GB of disk on the hub's host. A hub with no operator watching still gets alerts as long as the host is up.
- If the whole host goes down, its own monitoring goes down with it. An outside uptime check of `/healthz` (any service) covers that. The runbook says so.
- The default sink is `none`: alerts show in Grafana only until the operator picks a sink and runs the alert test.
- Operators who already run Prometheus or an OTLP backend can point `OTEL_EXPORTER_OTLP_ENDPOINT` there instead, or federate from this Prometheus.

## Alternatives considered
- **Jaeger for traces.** Current Jaeger releases no longer serve the query API that Grafana's Jaeger data source uses, so traces could not be linked from the dashboard. Tempo is queried natively by Grafana and stores to local disk.
- **A Prometheus scrape endpoint on the hub** instead of OTLP. It would need its own exposure and a second instrumentation path for traces. OTLP sends both through one collector, and other backends accept it unchanged.
- **Hosted monitoring (Grafana Cloud, Datadog, and others).** It would send operational data off the host, and an office or air-gapped hub may have no route out. Operators who want it can point the collector there.
- **Grafana alerting instead of Alertmanager.** Prometheus rules as files are reviewable and testable in CI, and Alertmanager's sinks read secrets from files.
- **Exposing Grafana through Caddy.** It would put a second login on the hub's public name. An SSH tunnel to loopback keeps it off the network.
