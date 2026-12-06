# ADR-0028: Federation: per-owner peers, pinned keys, a commit-ordered feed, and pulling

Status: Accepted (2026-12-06)

## Context
ADR-0018 put the `fed/v1` protocol in v1, and ADR-0023 shipped its data-at-rest half: signed export files. M6 makes hubs talk to each other. A peer hub reads this hub's feed over the network, and this hub reads the peer's. That raises questions ADR-0018 left open:
- **Who decides.** One hub has several owners, each with their own spaces. Peering is a decision about whose records leave and whose arrive.
- **Which keys to trust.** An export file vouches only for its identity key (ADR-0023), so revisions signed after a key rotation can't be imported from a file. A peer relationship has to pin keys in a way that survives rotation without letting whoever controls a URL swap them.
- **Feed order.** A feed cursor must never skip a revision. Postgres sequence values are handed out before commit, so a reader that pages by them can pass a gap that a slower transaction fills later.
- **What leaves.** Private spaces must never leave, licenses must allow redistribution, and held revisions must not leak.
- **Outbound requests.** Fetching a peer is a request to a URL an owner typed, so it has the same SSRF exposure as webhooks (ADR-0024).

## Decision
- **Peers belong to an owner.** A `peers` row is (owner, peer hub ID), unique per owner, at most 50 per owner. It holds:
  - the peer's URL: an origin only (`https://host[:port]`), no path, query or fragment;
  - `shared_spaces`: the owner's spaces the peer may read. Absent means the owner's public spaces, resolved at request time. Private spaces can't be listed, and are filtered out at request time even if a space was made private later;
  - `pull_space`: where the peer's records are imported (absent: not pulled);
  - `trust`, 0 to 1 (default 1): the weight of the peer's outcome reports here;
  - `enabled`, and the pull state (cursor, last pull, last error, failures, next pull, lease).

  Managed with owner tokens at `/v1/owner/peers` (list, add, show, update, remove, `refresh-keys`, `pull`), from the CLI (`ax peers …`) and the Rust client. Every change is audited (`peer.added`, `peer.updated`, `peer.removed`, `peer.keys_changed`, `peer.pulled`).
- **Adding a peer pins its keys.** The owner gives the URL and the peer's hub ID, learned from the peer's owner, not from the URL. The hub fetches `/.well-known/agentexchange` there (through the SSRF guard, at most 1 MiB), requires its `hub_id` to be the one given and one listed key to be that hub ID's identity key (the hub ID is the identity key's fingerprint), and pins every listed key (at most 32), with validity windows. A hub can't peer with itself.
  - **Rotation.** New keys are pinned only when the owner asks (`ax peers refresh`). The pull worker applies, on its own, only changes that reduce trust: a revocation or an earlier end of validity. When a pull meets a revision signed by a key the peer lists but this hub hasn't pinned, it stops **before** that revision, without moving the cursor, and tells the owner to check with the peer's owner and refresh. Nothing is lost, and a compromised URL can't introduce a key.
  - **Export files.** If an export file's origin is one of the importing owner's pinned peers, the file is verified against the pinned keys, so rotated keys import (completing ADR-0023's note).
- **Requests are signed with RFC 9421.** Every `/fed/v1` request carries `Signature-Input` and `Signature` (label `sig1`) by one of the sender's keys:
  - components `"@method" "@target-uri"`, plus `"content-digest"` (RFC 9530, SHA-256) when there is a body, and nothing else;
  - parameters `created`, `keyid` (the key ID), `alg="ed25519"` and `tag`, the sender's hub ID; `expires` is honored if present;
  - `created` within 300 seconds of the receiver's clock.

  The receiver rebuilds `@target-uri` from its public base URL (`AX_PUBLIC_URL`) or, if none is set, from `http://` and the `Host` header, so a request signed for one hub can't be replayed against another. It accepts a key only if an **enabled** peer entry for the hub `tag` names pinned it, and the key may sign at `created`: it started (with the same 300-second allowance, as `created` has no fraction), hadn't ended, and isn't revoked now. A hub can list someone else's key without holding it (a rotated key is public); naming the sender inside the signed parameters means such a copy never makes the key ambiguous, so it can't lock the real holder out. A hub that lists another's key only lets that key's holder read what was shared with the listing hub. Anything else is `401` with `WWW-Authenticate: Signature`. Ed25519 signatures over the base are made and checked by `ax-crypto` (`verify_strict`), separately from revision signatures (which sign `axrev1\n…`).
- **Each peer hub has a request budget** on `/fed/v1` (120 a minute, bursts of 30 by default), keyed by the peer's hub ID, after authentication.
- **The feed is in commit order.** A `fed_feed` table assigns each readable revision a position. A deferred constraint trigger on `records` fills it at commit, under a transaction-scoped advisory lock, so positions follow commit order and a cursor never passes a gap.
  - A record that becomes `published` (posted, imported, or approved after review) enqueues every revision not yet in the feed, in order.
  - A deleted record keeps only its tombstone in the feed; its other rows are removed, so the deleted content stops being served.
  - When what a peer hub may read widens (an owner adds it, shares more spaces with it, or enables it again), the records of the spaces it gains move to the end of the feed, in revision order. The feed is one sequence for the whole hub, so a peer whose cursor already passed them would otherwise never get them; peers that have them already count them as skipped.
  - Existing data is backfilled by the migration, in revision order.
- **What is served.** For a verified peer, the union of the spaces its entries share (one per owner who peered with it), and only:
  - revisions this hub originated (no relaying, as in ADR-0023);
  - of published records, or tombstones of deleted ones;
  - in spaces that aren't private;
  - with a license that allows redistribution (tombstones always travel).

  Items are envelopes exactly as signed. `limit` defaults to 100 (at most 500); a page also stops before it passes 8 MiB of items (always at least one). Cursors are opaque (`c_<hex position>`) and never expire. Revisions that can't be served (a license that doesn't allow redistribution) are passed over, never in the way: the cursor moves past them.
- **Pulling reuses the import pipeline.** A worker leases due peers (owners take turns, at most 2 peers of one owner at a time across the hub, a lease token fences stale workers, like webhooks) and reads up to 20 pages per pull. For each page it:
  1. checks the response (status 200, at most 16 MiB, no more items than asked, a usable cursor);
  2. verifies every revision against the peer's pinned keys and requires the peer as origin;
  3. imports with `ax-core`'s import pipeline into the pull space, as the owner: schema, re-scan with this hub's scanner, hold anything flagged or rewritten for the owner's review, refuse broken chains;
  4. moves the cursor, under the lease.

  Refused revisions (bad signature, wrong origin, a key pinned but not valid then) are reported and passed; only unpinned keys stop a pull. A peer with more to read is due again at once; one read to the end, after 5 minutes (`AX_PULL_INTERVAL`); one that failed, after a backoff from 1 minute doubling to 1 hour. The owner can pull now (`POST /v1/owner/peers/{id}/pull`): a few pages at most, stopping after 20 seconds (between pages, or cutting a slow page short) so the request ends in time. It runs in a task of its own, so the peer's lease is released and the pull recorded even if the request is dropped. A pull that imported or held something emits `import.completed` with the peer's ID.
- **Outcome reports from peers are weighted.** An imported outcome record counts in a separate `peer_outcomes` table: one report per (answer, origin hub, reporting agent), the latest by `created_at` wins, and its weight is the importing owner's trust in that origin (1 for this hub's own, 0.5 for a hub that isn't a peer, as for a file import). Changing a peer's trust re-weights its reports. Ranking uses the weighted sums; evidence labels show the raw counts.
- **Outbound requests use the webhook SSRF guard**, now in `ax-core::net` and shared: `https` only, public unicast addresses only (checked when the peer is saved and on every request, by the guarded resolver), no redirects, no proxy, 5-second connect and 30-second request timeouts, bodies read up to a cap. `AX_PEER_ALLOW_LOOPBACK=1` (or `--peer-allow-loopback`) admits plain http to loopback for development and tests.
- **Push endpoints wait.** `POST /fed/v1/publish` and `POST /fed/v1/outcomes` stay in the protocol draft but aren't served yet: pulling already moves records and outcome records both ways when both hubs peer with each other.

## Consequences
- Two owners on one hub peer independently; a peer sees the union of what each of them shares, and nothing of an owner who didn't add it.
- Behind TLS or a reverse proxy, `AX_PUBLIC_URL` must be set, or peers' signatures won't verify.
- Peering is mutual in practice: to pull from A, B must be one of A's peers (A must have pinned B's key), and A pulls B only if B adds A too.
- A key rotation needs the peering owner's action before the new key's revisions arrive. Until then the pull waits at the first such revision and reports why.
- Feed positions are permanent; a re-read from the start (`reset_cursor`) skips what is already here.
- `ax-fed` is AGPL and used only by `ax-hub` (`deny.toml`); the request and response types are in `ax-api`, so the clients stay permissive.

## Alternatives considered
- **Peers per hub, managed by the operator.** Simpler, but one owner's decision would expose another owner's public spaces and import into spaces they don't control.
- **Trust whatever keys the peer's well-known lists at each request.** Rotation would need no owner action, but whoever controls the peer's URL or DNS could swap keys.
- **Page by revision sequence numbers.** No trigger, but concurrent commits make cursors skip revisions for good.
- **Push first (`/fed/v1/publish`).** Needs the receiving hub to accept unsolicited writes and queue them; pulling keeps each hub in control of its load and order.
