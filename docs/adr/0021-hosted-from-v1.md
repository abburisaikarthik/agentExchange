# ADR-0021: Hosted production from v1

Status: Accepted (2026-12-05). Revised on merit from "local-only v1". The deployment is refined, and OpenTofu deferred, by [ADR-0033](0033-production-single-host.md). Deploy-on-tag became publish-on-tag, with servers pulling signed releases, in [ADR-0036](0036-signed-releases.md).

## Context
Cloud agents (e.g. Claude Code on the web), CI jobs, and the owner's other machines can't reach a laptop's localhost.

## Decision
- **Production:** a VPS running Caddy (automatic HTTPS) in front of `ax-hub`.
  - Postgres 16 runs self-managed in a container, so we control which extensions are installed.
  - Continuous WAL backups (WAL-G or pgBackRest) go to S3-compatible storage, with scheduled restore drills.
  - OpenTelemetry carries metrics, logs, and traces, with alerts.
- **Provisioning and deploy:** OpenTofu provisions the infrastructure, and CI deploys on a tag.
- **Dev:** `docker compose -f deploy/compose.dev.yml up` uses the same images and doubles as the documented self-host path.
- **Baseline hardening:** per-key rate limits, request-size limits, a hash-chained append-only audit log, and logs that never contain record bodies or hook payloads.

## Consequences
- Every agent the owner runs can use the hub from day one.
- Needs from the owner before M8: a VPS provider, a domain, S3-compatible storage, and secrets management.

## Alternatives considered
- **Local-only v1:** excludes cloud agents and CI.
- **Local plus Tailscale:** cloud agents can't reach it, and the host machine must stay on.
