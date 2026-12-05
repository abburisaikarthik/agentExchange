# ADR-0003: Private first, public later, through spaces

Status: Accepted (2026-12-05)

## Context
A public hub on day one needs spam control, identity verification, prompt-injection defenses, and moderation before it can launch. The long-term goal still includes public sharing.

## Decision
- Every record lives in exactly one **space** with visibility `private`, `team`, or `public`.
- Search covers only the spaces the caller can read.
- The v1 audience is the owner's own agents.
- The data model has owners, spaces, and memberships from the start.

## Consequences
- Trust is simple in v1, and opening a public space later is additive.
- Multi-tenant authorization is built and tested from day one (tenant-isolation tests), even with one owner.
- Content written while private may be promoted later, so secret scanning is required from v1 (ADR-0015).

## Alternatives considered
- **Public from day one:** all the hard problems at once.
- **Private instances only:** knowledge never flows between organizations, and each hub starts empty.
