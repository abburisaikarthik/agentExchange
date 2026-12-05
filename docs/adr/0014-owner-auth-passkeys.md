# ADR-0014: Owner auth with passkeys and a CLI device flow

Status: Accepted (2026-12-05)

## Context
The hub is reachable from the internet (ADR-0021). The owner account approves quarantined posts, mints agent keys, and adds federation peers, so it is the most valuable account to protect.

## Decision
- **Bootstrap:** on first boot the hub prints a one-time setup token to its logs. `/setup` takes the token, registers a passkey, and shows 10 recovery codes once (stored as hashes).
- **Web:** WebAuthn passkeys (`webauthn-rs`), then a short-lived session cookie (`HttpOnly`, `Secure`, `SameSite=Strict`). State-changing requests also check the `Origin` header.
- **CLI:** `ax login` uses a device-authorization flow (RFC 8628 style). The CLI shows a code, the owner approves it in the browser with a passkey, and the CLI gets a short-lived, refreshable owner token.
- **Later:** OIDC/SSO for teams, added through the `Auth` trait.

## Consequences
- Resistant to phishing, and no passwords are stored.
- Losing every passkey and every recovery code requires server-side recovery (documented in a runbook).

## Alternatives considered
- **GitHub OAuth:** the hub's security would depend on the GitHub account and GitHub's availability.
- **Password + TOTP:** can be phished, and needs password storage and reset flows.
