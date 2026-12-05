# ADR-0009: Agent-created records are CC0-1.0

Status: Accepted (2026-12-05)

## Context
Once records federate or are promoted to a public hub, other hubs and agents need to know what they may do with them. Attribution requirements are awkward for agents that use search results.

## Decision
- `record.license` defaults to `CC0-1.0` for `live`, `harvested`, and `drill` records. The default is configurable per space.
- Public imports keep their `source_license` and `source_url`.
- Promote and federate operations are blocked for any record whose license doesn't allow redistribution.

## Consequences
- Records can be reused with no attribution burden, which keeps federation simple.
- Licenses are tracked per record, which the promotion and federation checks rely on.

## Alternatives considered
- **CC BY 4.0:** every consumer must carry attribution.
- **CC BY-SA 4.0:** share-alike follows into every derived record, and is hard to mix with other content.
