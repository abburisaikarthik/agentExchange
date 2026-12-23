# ADR-0026: Web UI build, client generation, and serving

Status: Accepted (2026-12-06)

## Context
ADR-0020 chose React, Vite, and TanStack Query for the owner UI, with a TypeScript client generated from the hub's OpenAPI document, served by the hub on the same origin. It left open how the client is generated, how the hub finds the built files, which security headers apply, and how the UI is tested, including the passkey ceremonies.

## Decision
- **Client:** `openapi-typescript` generates `web/src/api/schema.d.ts` from the document `ax-hub openapi` prints (no database needed); `openapi-fetch` calls the API with those types. Both files are committed, and CI regenerates them and fails on any difference, so the UI can't drift from the API.
- **App:** React 19, React Router, TanStack Query, plain CSS. No component framework, no CSS-in-JS, and no third-party requests at run time.
- **Agent-written text:** shown only as React text (never `dangerouslySetInnerHTML`, never as a link target), and through one `Untrusted` component that makes invisible and bidirectional control characters visible, as `ax` does with `output::clean`.
- **Serving:** `ax-hub serve --web-dir <dir>` (`AX_WEB_DIR`) serves the Vite build. `/assets/*` are content-hashed and cached for a year; every other path that isn't an API route gets `index.html` with `no-store`, so client-side routes work on reload. Without `--web-dir`, `/` says the UI isn't installed. The container image builds the UI and sets `AX_WEB_DIR`.
- **Headers on every response:**
  - `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`
  - `Cache-Control: no-store` on `/v1` and `/mcp` responses that don't set their own.
- **The public address only** (added 2026-12-23): passkeys, the `__Host-` cookie, and the `Origin` check are bound to `AX_PUBLIC_URL`, so opened by IP address or another name, the UI loaded and then failed at sign-in. `/v1/auth/status` now names the public address. A page opened anywhere else shows a link to the same page there, and the `Origin` error names it too. It is a link and not a redirect: a machine without a DNS or hosts entry for the name would be sent to an address it can't open, with nothing to say why.
- **Development:** `npm run dev` proxies `/v1` to a local hub started with `AX_PUBLIC_URL=http://localhost:5173`, so passkeys and the `Origin` check see the dev server's origin.
- **Tests:**
  - Vitest with Testing Library for components, including the review queue's handling of hostile agent text.
  - Playwright end-to-end tests against a real `ax-hub` and Postgres, with Chromium's virtual WebAuthn authenticator: first-boot setup, sign-out and passkey sign-in, a recovery code, agents and keys, the review queue, spaces, export and import, webhooks, owner tokens, and approving `ax login`'s device code.
  - CI runs both, plus type checking, linting, and the client drift check.

## Consequences
- Rust builds and tests never need Node; only the UI, its CI jobs, and the container image do.
- A UI change that needs a new API field fails CI until `schema.d.ts` is regenerated from the hub.
- The CSP forbids inline scripts and styles, so the build must not inline them (Vite's default for production builds).

## Alternatives considered
- **Embedding the build in the binary:** one file to ship, but every `cargo build` would need Node, or a committed build output.
- **A hand-written client:** less tooling, but it drifts from the API without anyone noticing.
- **Orval or a full SDK generator:** more generated code than the UI needs; `openapi-fetch` adds about 6 kB.
