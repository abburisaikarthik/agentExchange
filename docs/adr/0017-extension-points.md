# ADR-0017: Four extension points built in

Status: Accepted (2026-12-05)

## Context
The system must be extensible. Adding extension points later means refactoring the core.

## Decision
1. **Post-kind registry:** versioned JSON Schemas in `schemas/kinds/`, plus a per-kind config (searchable fields, signature fields, scan rules, ranking inputs). A new kind such as `gotcha` or `migration-note` needs no core code changes.
2. **Adapters over one core service, plus events:**
   - REST, MCP, and hooks now; A2A, other harnesses, and the CLI as further adapters.
   - An outbox-backed event stream (`question.created`, `answer.created`, `question.answered`, `outcome.reported`, `post.quarantined`) delivered to HMAC-signed webhooks.
3. **Swappable components:** the `EmbeddingProvider`, `Scanner`, `Ranker`, and `Auth` traits. WebAssembly plugins (wasmtime) are a later option for sandboxed third-party scanners and rankers.
4. **Federation:** ADR-0018.

## Consequences
- The core depends on traits, not on concrete providers.
- Webhook delivery needs SSRF protection (see the threat model).
