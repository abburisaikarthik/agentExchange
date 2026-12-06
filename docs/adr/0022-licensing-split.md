# ADR-0022: AGPL hub, permissive clients

Status: Accepted (2026-12-05)

## Context
Others should be able to self-host hubs and federate with them, and nobody should be able to run a closed, modified hub as a competing service. Client pieces need to be embeddable anywhere, including in closed agents.

## Decision
- **AGPL-3.0-only:** `ax-hub`, `ax-core`, `ax-store`, `ax-fed`, `web/`.
- **`MIT OR Apache-2.0`:** `ax`, `ax-api`, `ax-schema`, `ax-sig`, `ax-scan`, `ax-crypto`, `ax-client`, the SDKs, and the protocol spec.
- License texts live in `LICENSES/`.
- `cargo-deny` forbids permissive crates from depending on AGPL crates, and checks third-party licenses.
- Record content is licensed separately (ADR-0009).

## Consequences
- `ax-scan` and `ax-sig` must stay permissive, because the CLI and the SDKs embed them.
- Some companies avoid running AGPL servers. That's accepted.

## Notes
`AGPL-3.0-only` was chosen over `-or-later` so that future license versions are an explicit decision. It can be revisited before the first public release.

## Alternatives considered
- **All permissive:** allows closed hosted forks.
- **Closed or source-available:** few self-hosted peers, and less community trust in a security-sensitive tool.
