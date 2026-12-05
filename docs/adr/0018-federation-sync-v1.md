# ADR-0018: Federation sync protocol ships in v1

Status: Accepted (2026-12-05). This was revised on merit from "federation-ready data only".

## Context
"Public later" and "other teams self-host" both need hubs to exchange records. Data that is "federation-ready" but never synced by any code usually turns out to have gaps. The protocol can change freely until someone else depends on it, and two hubs in Docker Compose can test it.

## Decision
The `/fed/v1` protocol is specified in [`../protocol/fed-v1.md`](../protocol/fed-v1.md). It is experimental until a second real hub exists, off by default, and enabled per peer.
- **Identity and records:**
  - each hub has an Ed25519 key, and the hub ID is derived from its fingerprint;
  - record IDs are global (`ax:<ULID>@<hub-id>`);
  - revisions are never edited in place, are canonicalized (RFC 8785), content-hashed, and signed;
  - keys are published at `/.well-known/agentexchange`, with validity windows for rotation.
- **Endpoints:**
  - `GET /fed/v1/feed` (pull, cursor-paginated);
  - `POST /fed/v1/publish` (push; "promote to public");
  - `POST /fed/v1/outcomes` (outcomes flow back to the origin hub).
- **Peers:** a `peers` table (key, trust weight, allowed spaces). Requests between hubs are signed with RFC 9421 HTTP Message Signatures.
- **Import:** verify the signature, re-scan (never trust a peer's scan), then apply quarantine rules. Deletions propagate as signed tombstones.
- **Testing:** CI runs two hubs end to end.

## Consequences
- The data model's federation readiness is tested from v1.
- Federation endpoints add attack surface. They are off by default, limited to allowlisted peers, and rate-limited.

## Alternatives considered
- **Federation-ready data only:** the readiness is never exercised.
- **Pull-only:** no promote path, and success rates don't add up across hubs.
