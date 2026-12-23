# ADR-0025: Owner sessions, setup and recovery enrollment, and device grants

Status: Accepted (2026-12-06)

## Context
ADR-0014 chose passkeys, recovery codes, short-lived session cookies, and an RFC 8628-style device flow for the owner, but left the mechanics open: where ceremony state lives, how long each credential lasts, what "re-authentication" means, how a hub upgraded from M3 (an owner with tokens and no passkey) gets its first passkey, and how a CLI keeps working past a short-lived token.

## Decision

### Passkeys
- `webauthn-rs` 0.6 (pure Rust since 0.6; no OpenSSL). The relying party is the hub's public URL (`--public-url`, `AX_PUBLIC_URL`; default `http://localhost:<port>`): its host is the RP ID and its origin the only origin accepted.
- Registration asks for a discoverable credential (resident key required) with user verification, and excludes the owner's existing credentials. Attestation is not checked (`none`): the owner chooses their own authenticator.
- Sign-in is discoverable: the browser picks the passkey and returns the owner ID as the user handle, so the sign-in page needs no user name and never lists credential IDs. The credential must belong to that owner. Sign counters and backup state are updated after every assertion.
- Ceremony state is kept in Postgres (`webauthn_challenges`), not in memory, so any hub process can finish a ceremony another started. Each challenge lives 5 minutes and is deleted when it is used, so it can't be replayed.

### Setup and recovery enrollment
- First boot no longer creates an owner or prints an owner token. While no owner has a passkey, `ax-hub serve` logs a setup token (`axs_…`): single use, 30 minutes, stored as a hash. A new token replaces any unused one, so restarting the hub is how to get a fresh one. `/setup` takes it, creates the owner and its `default` space, registers a passkey, shows 10 recovery codes once, and signs in.
- **Setup stays open until an owner has a passkey** (changed 2026-12-23; before, until an owner existed). `ax-hub owner token` creates an owner without one, and `smoke-test.sh` runs it, so checking a new hub locked its operator out of `/setup`. Setup then gives that owner its first passkey and the name entered, rather than creating a second one. The token is as sensitive as before: whoever reads the server's logs in those 30 minutes can become the owner.
- `ax-hub owner recover` (on the hub host) prints an enrollment token of the same shape for the existing owner. `/setup` with it registers a new passkey, replaces the recovery codes, and ends every browser session. This is the server-side recovery path of ADR-0014.
- `ax-hub owner token` stays for automation and recovery; it creates the owner if there is none.

### Recovery codes
- 10 codes of 80 random bits (`xxxx-xxxx-xxxx-xxxx`, base32), stored as BLAKE3 hashes, each usable once. A code signs in like a passkey. Regenerating replaces the whole set.

### Browser sessions
- A session is a random token (`axw_…`) in the cookie `__Host-ax_session` (`HttpOnly; Secure; SameSite=Strict; Path=/`). The hub stores only its hash.
- It ends after 1 hour without use or 12 hours after sign-in, whichever comes first, and on sign-out.
- Every state-changing request (not `GET`, `HEAD`, or `OPTIONS`) made with the cookie must carry an `Origin` header equal to the public URL's origin, or it gets 403. The browser sign-in endpoints (`/v1/auth/setup`, `/login`, `/recovery`, `/logout`) check `Origin` the same way, so another site can't sign the owner in or out.
- A bearer token wins over the cookie when both are sent, so a CLI request never rides on a browser session.

### Re-authentication
- A session is *fresh* for 5 minutes after a passkey assertion (sign-in, setup, a recovery code, or `/v1/auth/reauth`).
- These need a fresh session when made from a browser: issuing an agent key, minting an owner token, creating a webhook or rotating its secret (both show a signing secret), adding or removing a passkey, regenerating recovery codes, and approving a device code. Otherwise the hub answers 403 `reauth_required` and the web UI asks for the passkey again. Peer changes (M6) use the same guard.
- Bearer owner tokens are not asked to re-authenticate: a device-flow token is itself the result of a passkey approval and lives one hour, and other tokens are minted on the hub host or from a fresh session.
- A device-flow token can't change the owner's lasting credentials: adding or removing a passkey, replacing recovery codes, and minting owner tokens answer 403. Anything it minted would outlive both its hour and its grant, so revoking the grant would not contain a stolen token. Those changes need the web UI or a token from `ax-hub owner token`.

### Device flow (`ax login`)
- `POST /v1/auth/device` returns a device code (`axd_…`, secret, kept by the CLI) and a user code (`XXXX-XXXX` from 20 consonants, about 34 bits). One code per request; each lives 10 minutes. The CLI polls `POST /v1/auth/device/token` every 5 seconds; polling faster answers `slow_down` and adds 5 seconds.
- The approval page (`/device`) shows the user code, the client's IP address and user agent as the hub saw them when the code was requested, the CLI's label, and the time. Approving needs a fresh session; denying doesn't.
- An approved code yields a *grant*: an access token (`axo_…`, 1 hour) and a refresh token (`axr_…`). The grant lasts at most 30 days. `POST /v1/auth/token/refresh` rotates the refresh token and issues a new access token. Presenting the refresh token that was just replaced within 60 seconds answers `refresh_raced` (two CLI processes refreshed at once; the loser rereads its config); presenting it later revokes the whole grant, because someone else holds a copy. `POST /v1/auth/token/revoke` ends a grant with its refresh token.
- Grants are listed and revocable in the web UI and over `/v1/owner/grants`; revoking one ends its access tokens too.

### Client addresses and abuse
- The client IP is the TCP peer, or the rightmost value of `--client-ip-header` (`AX_CLIENT_IP_HEADER`, e.g. `X-Forwarded-For`) when the hub runs behind a proxy that sets it.
- The unauthenticated `/v1/auth/*` endpoints (all but `/v1/auth/status`) share a per-IP budget of 60 requests a minute with bursts of 20, so nobody can fill the challenge or device-code tables. A CLI polling every 5 seconds uses 12 of them.

## Consequences
- The owner can lose every passkey and still sign in with a recovery code; losing those too needs host access (`ax-hub owner recover`), as ADR-0014 intended.
- Hubs upgraded from M3 keep working with their owner tokens and get their first passkey at `/setup`, like a new hub.
- A stolen CLI access token is useful for at most an hour; a stolen refresh token is detected on the owner's next refresh.
- Expired challenges, sessions, and device codes are deleted lazily on the next write to their table.

## Alternatives considered
- **Ceremony state in a signed cookie:** stateless, but a replayed cookie could finish a ceremony twice unless a server-side record backs it anyway.
- **Non-discoverable sign-in (listing the owner's credential IDs):** works with older security keys, but needs a user name or exposes credential IDs to anyone who loads the page.
- **Long-lived device tokens without refresh:** simpler, but a stolen token would stay useful until its owner noticed.
- **Re-authentication for bearer tokens too:** would need a second browser approval for every `ax keys issue`, with little gain over a one-hour token.
