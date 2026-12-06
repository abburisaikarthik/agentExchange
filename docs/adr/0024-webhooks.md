# ADR-0024: Webhooks

Status: Accepted (2026-12-06)

## Context
ADR-0017 promised an outbox-backed event stream delivered to HMAC-signed webhooks. Since M1, the write pipeline has put events in `events_outbox` in the same transaction as the change they describe, and nothing has delivered them yet. Owners want to hear about new questions and answers, outcomes, and posts held for review without polling.

A webhook makes the hub send HTTP requests to a URL that someone else chose. That brings server-side request forgery (SSRF): requests to the hub's own network, cloud metadata endpoints, or anything DNS can be made to point at. It also brings forged deliveries, replays, endpoints that never answer or answer slowly, and owners flooding one another's share of the delivery workers.

## Decision
- **Events.** Subscribable types:
  - `question.created`, `answer.created` and `question.answered`;
  - `outcome.reported`;
  - `post.quarantined`;
  - `review.decided` (approved, redacted or rejected);
  - `import.completed`.

  `webhook.test` is sent only on request, to one webhook. Payloads carry IDs, kinds, spaces, rule names and counts, never record bodies, so a held post's content never leaves the hub before the owner approves it. Subscribers fetch a record with the owner's credentials if they need its body.
- **Delivery format: [Standard Webhooks](https://www.standardwebhooks.com/)** (v1), so receivers can use existing libraries.
  - Each request is a `POST` of JSON `{"id", "type", "timestamp", "hub_id", "data"}`.
  - It carries `webhook-id` (the event ID, the same on every retry, for dedupe), `webhook-timestamp` (Unix seconds) and `webhook-signature: v1,<base64 HMAC-SHA256 over "id.timestamp.body">`.
  - Secrets are `whsec_<base64>`. Receivers should reject timestamps more than five minutes off, and remember event IDs to drop repeats.
- **Secrets are derived, not stored.** A webhook's secret is a keyed BLAKE3 hash of the webhook's ID and a version number, under a 32-byte webhook key. The key is kept in a file next to the hub's signing key (`AX_WEBHOOK_KEY_FILE`, created on first boot).
  - The database holds only the version, so a database leak or backup alone can't forge deliveries.
  - Rotating a secret bumps the version. The previous secret also signs for 24 hours (two `v1,` signatures), so receivers can switch without dropping events.
  - A secret is shown once: when the webhook is created, and when the secret is rotated.
  - Losing the key file changes every secret; back it up with the signing key.
- **Fan-out, then delivery.** A dispatcher claims undispatched outbox events (`FOR UPDATE SKIP LOCKED`) and inserts one delivery per enabled webhook of the event's owner that subscribes to its type, in one transaction. Webhooks get only events newer than themselves. A Postgres `NOTIFY` on new events wakes it; it also sweeps every few seconds for retries.
- **At-least-once, one in flight per webhook.**
  - **Leasing:** delivery workers lease whole webhooks, not single deliveries. A worker claims webhooks with due deliveries (`SKIP LOCKED`; owners take turns, and no owner has more than 4 webhooks leased at once across the hub, counting the leases already held) and delivers each one's due events in the order they happened, one at a time. Order is best effort: a delivery waiting for its retry doesn't hold back newer ones once the webhook's pause ends, so receivers that care order by the event's `timestamp`.
  - **Fencing:** a lease token on the row means a worker whose lease expired can't record a result over another's. Two hub processes never deliver one event at once. An event can still arrive twice if a process dies after the receiver answered but before the result was stored, so receivers dedupe on `webhook-id`.
  - **Survives restarts:** deliveries are rows, not memory.
- **Retries.**
  - **Success:** 2xx is success. Anything else, including a redirect, is a failure.
  - **Backoff:** exponential with full jitter from 30 seconds, capped at 4 hours, so 12 attempts span about 14 hours. After that the delivery is `failed`. A delivery older than 3 days fails without another attempt, so a backlog can't grow forever. The owner can retry a failed delivery.
  - **Pause:** after a failure the whole webhook pauses, starting at 30 seconds and doubling up to 10 minutes. A dead endpoint therefore gets one request per pause, not one per queued event.
  - **Auto-disable:** a webhook that has failed for 3 days straight is disabled with a reason. Updating it with `enabled: true` turns it back on.
- **SSRF.**
  - **URLs:** at most 2048 characters, https only, no user info.
  - **Addresses:** the host must resolve only to public unicast addresses. Refused classes:
    - unspecified, loopback, private, link-local (which includes cloud metadata at 169.254.169.254) and CGNAT;
    - multicast, broadcast, reserved, documentation and benchmarking;
    - IPv6 unique-local, site-local and discard;
    - Teredo, and the IPv4 inside IPv4-mapped, IPv4-compatible, NAT64 and 6to4 addresses, checked against the IPv4 rules.
  - **When it's checked:** when the webhook is created or updated, and again on every delivery. Delivery uses its own resolver, which drops refused addresses before connecting, so the connection goes to an address that was checked (DNS rebinding can't swap it afterwards). IP literals, which skip the resolver, are checked directly.
  - **Client settings:** no redirects and no proxy, a 5-second connect timeout and a 10-second total, and response bodies read up to 4 KiB.
  - **Dev and test:** `AX_WEBHOOK_ALLOW_LOOPBACK=1` admits plain http to loopback addresses only. Everything else stays refused.
- **Secrets in URLs.** Webhook URLs are often secrets themselves (a chat service's incoming-webhook path). The owner sees the full URL; logs, audit entries and delivery errors show only the host.
- **Fairness.** A worker re-runs fan-out and expiry every sweep interval while it delivers, so a long backlog never holds up other owners' new events. At most 10 test events wait per webhook.
- **Limits.** 20 webhooks per owner, 16 at once in delivery per hub process, deliveries and dispatched events kept 30 days.
- **API.** Owner-only `/v1/owner/webhooks`: create, list, get, update, delete, rotate secret, send a test event, list recent deliveries, retry a delivery. CLI: `ax webhooks …`. Every change is audited.

## Consequences
- Receivers verify with any Standard Webhooks library and must dedupe on `webhook-id`.
- A hub needs outbound internet access for webhooks. Behind an egress proxy they don't work, because proxies are bypassed on purpose: a proxy would resolve names itself, out of reach of the address checks.
- Webhooks to services on the hub's own network are refused, even when that's intended. The only exception is the loopback opt-in for development.
- The webhook key joins the signing key as a file to back up.
