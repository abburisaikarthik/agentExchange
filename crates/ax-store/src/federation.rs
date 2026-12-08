//! Federation peers, their pinned keys, the feed, and pull leases
//! (ADR-0018, ADR-0028).
//!
//! Owner-facing functions take the owner's ID and see only that owner's
//! peers. The pull worker leases peers the way the webhook worker leases
//! webhooks: owners take turns, a token fences off a worker whose lease
//! expired.

use ax_crypto::{KeyId, PublicKey};
use serde_json::Value;
use sqlx::{AssertSqlSafe, Connection as _, PgConnection, Row, postgres::PgRow};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Result, StoreError, identity::HubKey, not_found};

/// A peer hub, as one owner configured it.
#[derive(Debug, Clone, PartialEq)]
pub struct Peer {
    /// Peer ID.
    pub id: Uuid,
    /// The owner who added it.
    pub owner_id: Uuid,
    /// The peer's hub ID (`h_…`).
    pub hub_id: String,
    /// The peer's base URL.
    pub url: String,
    /// The owner's note.
    pub description: String,
    /// Whether the peer may read the feed and is pulled from.
    pub enabled: bool,
    /// The owner's spaces the peer may read; `None`: the public ones.
    pub shared_spaces: Option<Vec<Uuid>>,
    /// Where pulled records go; `None`: not pulled.
    pub pull_space_id: Option<Uuid>,
    /// Weight of the peer's outcome reports.
    pub trust: f32,
    /// How far the peer's feed has been read.
    pub pull_cursor: Option<String>,
    /// The last pull.
    pub last_pull_at: Option<OffsetDateTime>,
    /// What went wrong with the last pull.
    pub last_pull_error: Option<String>,
    /// Failed pulls in a row.
    pub consecutive_failures: i32,
    /// When the peer is pulled next.
    pub next_pull_at: OffsetDateTime,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last change by the owner.
    pub updated_at: OffsetDateTime,
}

const PEER_COLUMNS: &str = "id, owner_id, hub_id, url, description, enabled, shared_spaces, \
     pull_space_id, trust, pull_cursor, last_pull_at, last_pull_error, consecutive_failures, \
     next_pull_at, created_at, updated_at";

fn peer(r: &PgRow) -> Result<Peer> {
    Ok(Peer {
        id: r.try_get("id")?,
        owner_id: r.try_get("owner_id")?,
        hub_id: r.try_get("hub_id")?,
        url: r.try_get("url")?,
        description: r.try_get("description")?,
        enabled: r.try_get("enabled")?,
        shared_spaces: r.try_get("shared_spaces")?,
        pull_space_id: r.try_get("pull_space_id")?,
        trust: r.try_get("trust")?,
        pull_cursor: r.try_get("pull_cursor")?,
        last_pull_at: r.try_get("last_pull_at")?,
        last_pull_error: r.try_get("last_pull_error")?,
        consecutive_failures: r.try_get("consecutive_failures")?,
        next_pull_at: r.try_get("next_pull_at")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

fn corrupt(e: impl std::fmt::Display) -> StoreError {
    StoreError::Corrupt(e.to_string())
}

fn peer_key(r: &PgRow, hub_id: &str) -> Result<HubKey> {
    let bytes: Vec<u8> = r.try_get("public_key")?;
    let bytes: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| corrupt("peer key length"))?;
    let public_key = PublicKey::from_bytes(&bytes).map_err(corrupt)?;
    let key_id: String = r.try_get("key_id")?;
    let key_id: KeyId = key_id.parse().map_err(corrupt)?;
    Ok(HubKey {
        identity: public_key.hub_id().as_str() == hub_id,
        key_id,
        public_key,
        valid_from: r.try_get("valid_from")?,
        valid_to: r.try_get("valid_to")?,
        revoked_at: r.try_get("revoked_at")?,
    })
}

/// A peer to add.
#[derive(Debug, Clone, Copy)]
pub struct NewPeer<'a> {
    /// Its ID.
    pub id: Uuid,
    /// The owner adding it.
    pub owner_id: Uuid,
    /// The peer's hub ID.
    pub hub_id: &'a str,
    /// Base URL, already checked.
    pub url: &'a str,
    /// The owner's note.
    pub description: &'a str,
    /// Spaces the peer may read (`None`: public ones), already checked.
    pub shared_spaces: Option<&'a [Uuid]>,
    /// Where to pull to, already checked.
    pub pull_space_id: Option<Uuid>,
    /// Outcome weight.
    pub trust: f32,
}

/// Add a peer with its keys, unless the owner already has `max` peers.
///
/// # Errors
/// [`StoreError::Conflict`] on `peers_per_owner` at `max`, or on
/// `peers_owner_id_hub_id_key` if the owner already peers with the hub;
/// database errors.
pub async fn create(
    conn: &mut PgConnection,
    p: NewPeer<'_>,
    keys: &[HubKey],
    max: i64,
) -> Result<Peer> {
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('ax.peers:' || $1::text, 0))")
        .bind(p.owner_id)
        .execute(&mut *tx)
        .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM peers WHERE owner_id = $1")
        .bind(p.owner_id)
        .fetch_one(&mut *tx)
        .await?;
    if count >= max {
        return Err(StoreError::Conflict {
            constraint: "peers_per_owner".to_owned(),
        });
    }
    let row = sqlx::query(AssertSqlSafe(format!(
        "INSERT INTO peers (id, owner_id, hub_id, url, description, shared_spaces,
                            pull_space_id, trust)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {PEER_COLUMNS}"
    )))
    .bind(p.id)
    .bind(p.owner_id)
    .bind(p.hub_id)
    .bind(p.url)
    .bind(p.description)
    .bind(p.shared_spaces)
    .bind(p.pull_space_id)
    .bind(p.trust)
    .fetch_one(&mut *tx)
    .await?;
    let created = peer(&row)?;
    pin_keys(&mut tx, created.id, keys).await?;
    tx.commit().await?;
    Ok(created)
}

/// The owner's peers, oldest first.
///
/// # Errors
/// Database errors.
pub async fn list(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<Peer>> {
    let rows = sqlx::query(AssertSqlSafe(format!(
        "SELECT {PEER_COLUMNS} FROM peers WHERE owner_id = $1 ORDER BY created_at, id"
    )))
    .bind(owner_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(peer).collect()
}

/// One of the owner's peers.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such peer.
pub async fn get(conn: &mut PgConnection, owner_id: Uuid, id: Uuid) -> Result<Peer> {
    let row = sqlx::query(AssertSqlSafe(format!(
        "SELECT {PEER_COLUMNS} FROM peers WHERE owner_id = $1 AND id = $2"
    )))
    .bind(owner_id)
    .bind(id)
    .fetch_one(conn)
    .await
    .map_err(not_found(format!("peer {id}")))?;
    peer(&row)
}

/// The owner's peer entry for `hub_id`, if any.
///
/// # Errors
/// Database errors.
pub async fn by_hub(conn: &mut PgConnection, owner_id: Uuid, hub_id: &str) -> Result<Option<Peer>> {
    let row = sqlx::query(AssertSqlSafe(format!(
        "SELECT {PEER_COLUMNS} FROM peers WHERE owner_id = $1 AND hub_id = $2"
    )))
    .bind(owner_id)
    .bind(hub_id)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(peer).transpose()
}

/// A peer's pinned keys.
///
/// # Errors
/// Database errors, or a stored key that doesn't parse.
pub async fn keys(conn: &mut PgConnection, peer: &Peer) -> Result<Vec<HubKey>> {
    let rows = sqlx::query(
        "SELECT key_id, public_key, valid_from, valid_to, revoked_at FROM peer_keys
         WHERE peer_id = $1 ORDER BY valid_from, key_id",
    )
    .bind(peer.id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(|r| peer_key(r, &peer.hub_id)).collect()
}

/// Pin keys for a peer: new ones are added, known ones take the given
/// validity. Keys not listed stay pinned (they verify older revisions).
///
/// # Errors
/// Database errors.
pub async fn pin_keys(conn: &mut PgConnection, peer_id: Uuid, keys: &[HubKey]) -> Result<()> {
    for k in keys {
        sqlx::query(
            "INSERT INTO peer_keys (peer_id, key_id, public_key, valid_from, valid_to, revoked_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (peer_id, key_id) DO UPDATE
                 SET valid_from = excluded.valid_from,
                     valid_to = excluded.valid_to,
                     revoked_at = excluded.revoked_at,
                     pinned_at = now()",
        )
        .bind(peer_id)
        .bind(k.key_id.as_str())
        .bind(k.public_key.to_bytes().as_slice())
        .bind(k.valid_from)
        .bind(k.valid_to)
        .bind(k.revoked_at)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Apply only the changes to pinned keys that reduce trust: an earlier
/// end of validity, or a revocation. Unpinned keys are ignored. Returns
/// how many keys changed.
///
/// # Errors
/// Database errors.
pub async fn restrict_keys(conn: &mut PgConnection, peer_id: Uuid, keys: &[HubKey]) -> Result<u64> {
    let mut changed = 0;
    for k in keys {
        let done = sqlx::query(
            "UPDATE peer_keys
             SET valid_to = CASE WHEN $3::timestamptz IS NULL THEN valid_to
                                 ELSE least(coalesce(valid_to, $3), $3) END,
                 revoked_at = CASE WHEN $4::timestamptz IS NULL THEN revoked_at
                                   ELSE least(coalesce(revoked_at, $4), $4) END
             WHERE peer_id = $1 AND key_id = $2
               AND (($3::timestamptz IS NOT NULL AND (valid_to IS NULL OR $3 < valid_to))
                 OR ($4::timestamptz IS NOT NULL AND (revoked_at IS NULL OR $4 < revoked_at)))",
        )
        .bind(peer_id)
        .bind(k.key_id.as_str())
        .bind(k.valid_to)
        .bind(k.revoked_at)
        .execute(&mut *conn)
        .await?;
        changed += done.rows_affected();
    }
    Ok(changed)
}

/// Changes to a peer; `None` leaves a field as it is.
#[derive(Debug, Clone, Default)]
pub struct PeerUpdate<'a> {
    /// New base URL, already checked.
    pub url: Option<&'a str>,
    /// New note.
    pub description: Option<&'a str>,
    /// Turn the peer on or off.
    pub enabled: Option<bool>,
    /// New shared spaces (`Some(None)`: back to the public ones).
    #[allow(clippy::option_option)]
    pub shared_spaces: Option<Option<&'a [Uuid]>>,
    /// New pull target (`Some(None)`: stop pulling).
    #[allow(clippy::option_option)]
    pub pull_space_id: Option<Option<Uuid>>,
    /// New outcome weight.
    pub trust: Option<f32>,
    /// Read the peer's feed from the start again.
    pub reset_cursor: bool,
}

/// Change one of the owner's peers. A new URL, turning it on, or a reset
/// clears its failure state and makes it due now.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such peer.
pub async fn update(
    conn: &mut PgConnection,
    owner_id: Uuid,
    id: Uuid,
    u: &PeerUpdate<'_>,
) -> Result<Peer> {
    let fresh = u.url.is_some() || u.enabled == Some(true) || u.reset_cursor;
    let row = sqlx::query(AssertSqlSafe(format!(
        "UPDATE peers SET
             url = coalesce($3, url),
             description = coalesce($4, description),
             enabled = coalesce($5, enabled),
             shared_spaces = CASE WHEN $6 THEN $7 ELSE shared_spaces END,
             pull_space_id = CASE WHEN $8 THEN $9 ELSE pull_space_id END,
             trust = coalesce($10, trust),
             pull_cursor = CASE WHEN $11 THEN NULL ELSE pull_cursor END,
             consecutive_failures = CASE WHEN $12 THEN 0 ELSE consecutive_failures END,
             last_pull_error = CASE WHEN $12 THEN NULL ELSE last_pull_error END,
             next_pull_at = CASE WHEN $12 THEN now() ELSE next_pull_at END,
             updated_at = now()
         WHERE owner_id = $1 AND id = $2
         RETURNING {PEER_COLUMNS}"
    )))
    .bind(owner_id)
    .bind(id)
    .bind(u.url)
    .bind(u.description)
    .bind(u.enabled)
    .bind(u.shared_spaces.is_some())
    .bind(u.shared_spaces.flatten())
    .bind(u.pull_space_id.is_some())
    .bind(u.pull_space_id.flatten())
    .bind(u.trust)
    .bind(u.reset_cursor)
    .bind(fresh)
    .fetch_one(conn)
    .await
    .map_err(not_found(format!("peer {id}")))?;
    peer(&row)
}

/// Remove one of the owner's peers and its pinned keys.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such peer.
pub async fn delete(conn: &mut PgConnection, owner_id: Uuid, id: Uuid) -> Result<()> {
    let done = sqlx::query("DELETE FROM peers WHERE owner_id = $1 AND id = $2")
        .bind(owner_id)
        .bind(id)
        .execute(conn)
        .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound(format!("peer {id}")));
    }
    Ok(())
}

/// The enabled peer entries that pinned key `key_id`, with that key:
/// whoever signed a request with it may read what these entries share.
///
/// # Errors
/// Database errors.
pub async fn by_key(conn: &mut PgConnection, key_id: &str) -> Result<Vec<(Peer, HubKey)>> {
    let rows = sqlx::query(
        "SELECT p.id, p.owner_id, p.hub_id, p.url, p.description, p.enabled, p.shared_spaces,
                p.pull_space_id, p.trust, p.pull_cursor, p.last_pull_at, p.last_pull_error,
                p.consecutive_failures, p.next_pull_at, p.created_at, p.updated_at,
                k.key_id, k.public_key, k.valid_from, k.valid_to, k.revoked_at
         FROM peer_keys k JOIN peers p ON p.id = k.peer_id
         WHERE k.key_id = $1 AND p.enabled
         ORDER BY p.created_at, p.id",
    )
    .bind(key_id)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            let p = peer(r)?;
            let k = peer_key(r, &p.hub_id)?;
            Ok((p, k))
        })
        .collect()
}

/// The spaces a peer entry lets the peer read: the listed ones (or, if
/// none are listed, the public ones) of the entry's owner, never private
/// ones, checked now, not when the entry was saved.
///
/// # Errors
/// Database errors.
pub async fn shared_spaces(conn: &mut PgConnection, peer: &Peer) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM spaces
         WHERE owner_id = $1 AND visibility <> 'private'
           AND (($2::uuid[] IS NULL AND visibility = 'public') OR id = ANY($2))
         ORDER BY id",
    )
    .bind(peer.owner_id)
    .bind(peer.shared_spaces.as_deref())
    .fetch_all(conn)
    .await?)
}

/// The spaces a peer hub may read now: the union of what its enabled
/// entries share (one entry per owner who peered with it), as
/// [`shared_spaces`] resolves each.
///
/// # Errors
/// Database errors.
pub async fn hub_spaces(conn: &mut PgConnection, hub_id: &str) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT s.id
         FROM peers p JOIN spaces s ON s.owner_id = p.owner_id
         WHERE p.hub_id = $1 AND p.enabled AND s.visibility <> 'private'
           AND ((p.shared_spaces IS NULL AND s.visibility = 'public')
                OR s.id = ANY(p.shared_spaces))
         ORDER BY s.id",
    )
    .bind(hub_id)
    .fetch_all(conn)
    .await?)
}

/// Move the feed rows of `spaces` to the end of the feed: every revision
/// of their published records this hub (`origin`) created, and the
/// tombstone of deleted ones, in revision order. For sharing that widened:
/// a peer whose cursor already passed those records reads them again, and
/// peers that have them count them as skipped. Takes the feed's lock until
/// the transaction ends, so call it last. Returns how many rows moved.
///
/// # Errors
/// Database errors.
pub async fn requeue_spaces(conn: &mut PgConnection, origin: &str, spaces: &[Uuid]) -> Result<u64> {
    if spaces.is_empty() {
        return Ok(0);
    }
    // The trigger's lock ("axfeed01"): positions follow commit order.
    sqlx::query("SELECT pg_advisory_xact_lock(7023476204563083313)")
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "DELETE FROM fed_feed f USING records r
         WHERE f.record_id = r.id AND r.origin = $1 AND r.space_id = ANY($2)",
    )
    .bind(origin)
    .bind(spaces)
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query(
        "INSERT INTO fed_feed (record_id, rev)
         SELECT v.record_id, v.rev
         FROM revisions v JOIN records r ON r.id = v.record_id
         WHERE r.origin = $1 AND r.space_id = ANY($2)
           AND (r.status = 'published'
                OR (r.status = 'deleted' AND v.rev = r.head_rev AND v.kind = 'tombstone'))
         ORDER BY v.seq",
    )
    .bind(origin)
    .bind(spaces)
    .execute(conn)
    .await?
    .rows_affected())
}

/// One revision in the feed.
#[derive(Debug, Clone, PartialEq)]
pub struct FeedItem {
    /// Its feed position.
    pub seq: i64,
    /// The signed envelope, as stored.
    pub envelope: Value,
    /// The record's license (SPDX), from the envelope.
    pub license: String,
    /// The revision's kind.
    pub kind: String,
}

/// Feed revisions after `after` that this hub (`origin`) created in
/// `spaces`: every revision of published records, and the tombstone of
/// deleted ones, in feed order. Reads `limit` rows (fewer may be readable:
/// see [`FeedPage`]).
///
/// # Errors
/// Database errors.
pub async fn feed_page(
    conn: &mut PgConnection,
    origin: &str,
    spaces: &[Uuid],
    after: i64,
    limit: i64,
) -> Result<Vec<FeedItem>> {
    let rows = sqlx::query(
        "SELECT f.seq, v.envelope, v.envelope->>'license' AS license, v.kind
         FROM fed_feed f
         JOIN records r ON r.id = f.record_id
         JOIN spaces s ON s.id = r.space_id
         JOIN revisions v ON v.record_id = f.record_id AND v.rev = f.rev
         WHERE f.seq > $3 AND r.origin = $1 AND r.space_id = ANY($2)
           AND s.visibility <> 'private'
           AND (r.status = 'published'
                OR (r.status = 'deleted' AND v.rev = r.head_rev AND v.kind = 'tombstone'))
         ORDER BY f.seq
         LIMIT $4",
    )
    .bind(origin)
    .bind(spaces)
    .bind(after)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(FeedItem {
                seq: r.try_get("seq")?,
                envelope: r.try_get("envelope")?,
                license: r
                    .try_get::<Option<String>, _>("license")?
                    .unwrap_or_default(),
                kind: r.try_get("kind")?,
            })
        })
        .collect()
}

/// The newest feed position (0 for an empty feed).
///
/// # Errors
/// Database errors.
pub async fn feed_head(conn: &mut PgConnection) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT coalesce(max(seq), 0)::bigint FROM fed_feed")
            .fetch_one(conn)
            .await?,
    )
}

/// A pull worker's lease on a peer.
#[derive(Debug, Clone, PartialEq)]
pub struct PullLease {
    /// The peer.
    pub peer: Peer,
    /// The lease token, for [`finish_pull`].
    pub token: Uuid,
}

/// Lease up to `limit` enabled peers that are due to be pulled, for
/// `lease`. Owners take turns, and no owner has more than `per_owner`
/// peers leased at once across the hub. Rows another worker holds are
/// skipped.
///
/// # Errors
/// Database errors.
pub async fn lease_pulls(
    conn: &mut PgConnection,
    limit: i64,
    per_owner: i64,
    lease: time::Duration,
) -> Result<Vec<PullLease>> {
    let available = "p.enabled AND p.pull_space_id IS NOT NULL AND p.next_pull_at <= now()
         AND (p.leased_until IS NULL OR p.leased_until < now())";
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('ax.peers.lease', 0))")
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query(AssertSqlSafe(format!(
        "WITH held AS (
             SELECT owner_id, count(*) AS n FROM peers
             WHERE leased_until >= now()
             GROUP BY owner_id
         ),
         candidates AS (
             SELECT p.id, p.next_pull_at,
                 row_number() OVER (PARTITION BY p.owner_id ORDER BY p.next_pull_at) AS turn,
                 coalesce(held.n, 0) AS held
             FROM peers p
             LEFT JOIN held ON held.owner_id = p.owner_id
             WHERE {available}
         ),
         locked AS (
             SELECT p.id FROM peers p
             WHERE p.id IN (
                 SELECT id FROM candidates WHERE held + turn <= $2
                 ORDER BY turn, next_pull_at LIMIT $1
             ) AND {available}
             FOR UPDATE SKIP LOCKED
         )
         UPDATE peers p SET lease_token = gen_random_uuid(), leased_until = now() + $3
         FROM locked WHERE p.id = locked.id
         RETURNING p.lease_token, {}",
        PEER_COLUMNS
            .split(", ")
            .map(|c| format!("p.{c}"))
            .collect::<Vec<_>>()
            .join(", ")
    )))
    .bind(limit)
    .bind(per_owner)
    .bind(lease)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.iter()
        .map(|r| {
            Ok(PullLease {
                token: r.try_get("lease_token")?,
                peer: peer(r)?,
            })
        })
        .collect()
}

/// How a pull went.
#[derive(Debug, Clone, Default)]
pub struct PullOutcome<'a> {
    /// The cursor to continue from (unchanged if `None`).
    pub cursor: Option<&'a str>,
    /// What went wrong, if the pull failed.
    pub error: Option<&'a str>,
    /// When to pull next.
    pub next_in: time::Duration,
}

/// Lease one of the owner's peers now, for a pull the owner asked for.
/// `None` if a worker (or another request) is pulling it.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such peer.
pub async fn lease_one(
    conn: &mut PgConnection,
    owner_id: Uuid,
    id: Uuid,
    lease: time::Duration,
) -> Result<Option<PullLease>> {
    let row = sqlx::query(AssertSqlSafe(format!(
        "UPDATE peers SET lease_token = gen_random_uuid(), leased_until = now() + $3
         WHERE owner_id = $1 AND id = $2
           AND (leased_until IS NULL OR leased_until < now())
         RETURNING lease_token, {PEER_COLUMNS}"
    )))
    .bind(owner_id)
    .bind(id)
    .bind(lease)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(r) = row {
        return Ok(Some(PullLease {
            token: r.try_get("lease_token")?,
            peer: peer(&r)?,
        }));
    }
    // Not leased: NotFound if there's no such peer, else it's busy.
    get(conn, owner_id, id).await?;
    Ok(None)
}

/// Record a pull's result and let go of the lease. Nothing is recorded
/// under a stale token (the lease expired and another worker took the
/// peer). Returns whether it was recorded.
///
/// # Errors
/// Database errors.
pub async fn finish_pull(
    conn: &mut PgConnection,
    id: Uuid,
    token: Uuid,
    o: &PullOutcome<'_>,
) -> Result<bool> {
    let done = sqlx::query(
        "UPDATE peers SET
             pull_cursor = coalesce($3, pull_cursor),
             last_pull_at = now(),
             last_pull_error = $4,
             consecutive_failures = CASE WHEN $4 IS NULL THEN 0 ELSE consecutive_failures + 1 END,
             next_pull_at = now() + $5,
             lease_token = NULL,
             leased_until = NULL
         WHERE id = $1 AND lease_token = $2",
    )
    .bind(id)
    .bind(token)
    .bind(o.cursor)
    .bind(o.error)
    .bind(o.next_in)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Move a peer's cursor forward after a page was imported, under its
/// lease. Returns whether the lease still held.
///
/// # Errors
/// Database errors.
pub async fn advance_cursor(
    conn: &mut PgConnection,
    id: Uuid,
    token: Uuid,
    cursor: &str,
) -> Result<bool> {
    let done = sqlx::query("UPDATE peers SET pull_cursor = $3 WHERE id = $1 AND lease_token = $2")
        .bind(id)
        .bind(token)
        .bind(cursor)
        .execute(conn)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// Every pinned key of every peer, with the peer's hub ID, for
/// re-verifying stored revisions (ADR-0035). A hub pinned by several
/// owners appears once per owner.
///
/// # Errors
/// Database errors, or a stored key that doesn't parse.
pub async fn all_pinned_keys(conn: &mut PgConnection) -> Result<Vec<(String, HubKey)>> {
    let rows = sqlx::query(
        "SELECT p.hub_id, k.key_id, k.public_key, k.valid_from, k.valid_to, k.revoked_at
         FROM peer_keys k JOIN peers p ON p.id = k.peer_id
         ORDER BY p.hub_id, k.valid_from, k.key_id",
    )
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            let hub_id: String = r.try_get("hub_id")?;
            let key = peer_key(r, &hub_id)?;
            Ok((hub_id, key))
        })
        .collect()
}
