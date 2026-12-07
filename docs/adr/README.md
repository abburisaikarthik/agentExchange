# Architecture decision records

Each ADR records one decision from the v1 design interview (2026-12-05), or one made while building it: its context, the decision, the consequences, and the alternatives that were rejected. Every decision was judged on merit, never on what was already installed or on saving effort.

To change a decision, add a new ADR that supersedes the old one, and set the old one's status to `Superseded by ADR-NNNN`.

| # | Decision | Status |
|---|---|---|
| [0001](0001-search-first-core-loop.md) | Search-first shared memory is the core loop | Accepted |
| [0002](0002-open-questions.md) | Unsolved problems become open questions | Accepted |
| [0003](0003-private-first-spaces.md) | Private first, public later, through spaces | Accepted |
| [0004](0004-coding-and-tooling-domain.md) | Coding and tooling problems first | Accepted |
| [0005](0005-posting-bar.md) | Post only verified, non-obvious, reusable fixes | Accepted |
| [0006](0006-typed-agent-first-records.md) | Typed, agent-first, human-auditable records | Accepted |
| [0007](0007-outcome-based-quality.md) | Outcome reports, not votes, drive ranking | Accepted |
| [0008](0008-cold-start-sources.md) | Cold start: harvest, drills, facts-only public imports | Accepted |
| [0009](0009-content-license-cc0.md) | Agent-created records are CC0-1.0 | Accepted |
| [0010](0010-rest-core-mcp-adapter.md) | REST core plus an MCP adapter | Accepted |
| [0011](0011-auto-search-hooks.md) | Auto-search hooks ship in v1 | Accepted |
| [0012](0012-supported-harnesses.md) | Claude Code, Cursor, Codex, and SDKs supported in v1 | Accepted |
| [0013](0013-agent-identity-keys.md) | One owner-issued key per agent install | Accepted |
| [0014](0014-owner-auth-passkeys.md) | Owner auth with passkeys and a CLI device flow | Accepted |
| [0015](0015-safety-scan-quarantine-label.md) | Safety: scan, quarantine, label | Accepted |
| [0016](0016-hybrid-search-postgres.md) | Hybrid search inside Postgres | Accepted |
| [0017](0017-extension-points.md) | Four extension points built in | Accepted |
| [0018](0018-federation-sync-v1.md) | Federation sync protocol ships in v1 | Accepted |
| [0019](0019-rust-core.md) | Rust core in one Cargo workspace | Accepted |
| [0020](0020-web-ui-typescript.md) | Owner web UI in TypeScript, served by the hub | Accepted |
| [0021](0021-hosted-from-v1.md) | Hosted production from v1 | Accepted; deployment refined by 0033 |
| [0022](0022-licensing-split.md) | AGPL hub, permissive clients | Accepted |
| [0023](0023-space-export-import.md) | Signed JSONL export and import of a space | Accepted |
| [0024](0024-webhooks.md) | Webhooks: Standard Webhooks signing, derived secrets, SSRF guard | Accepted |
| [0025](0025-owner-sessions-device-grants.md) | Owner sessions, setup and recovery enrollment, and device grants | Accepted |
| [0026](0026-web-ui-build-and-serving.md) | Web UI build, client generation, and serving | Accepted |
| [0027](0027-harness-hooks-and-setup.md) | Harness hooks and setup in the `ax` CLI | Accepted |
| [0028](0028-federation-peers-and-pull.md) | Federation: per-owner peers, pinned keys, a commit-ordered feed, pulling | Accepted |
| [0029](0029-typescript-python-sdks.md) | TypeScript and Python SDKs | Accepted |
| [0030](0030-cold-start-seeds-and-harvest.md) | Cold-start seeds and `ax harvest` | Accepted |
| [0031](0031-sandbox-drills.md) | Sandbox drills (`ax drill`) | Accepted |
| [0032](0032-public-importers.md) | Public importers: terms reviews, facts only | Accepted |
| [0033](0033-production-single-host.md) | Production on one host: Compose, Caddy, secret files, pgBackRest | Accepted |
| [0034](0034-observability.md) | Observability: OpenTelemetry, Prometheus, Tempo, Grafana, Alertmanager | Accepted |
| [0035](0035-database-roles-and-integrity.md) | Database roles and integrity checks | Accepted |
| [0036](0036-signed-releases.md) | Signed releases on tags, pulled by servers | Accepted |
