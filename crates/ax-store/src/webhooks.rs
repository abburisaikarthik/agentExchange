//! Webhooks and their deliveries (ADR-0024).
//!
//! Owner-facing functions take the owner's ID and see only that owner's
//! webhooks. Delivery works on leases: a worker leases whole webhooks
//! ([`lease`]), delivers their due events one at a time, records each
//! attempt under its lease token ([`record_attempt`]), and lets go
//! ([`release`]). A worker whose lease expired can't record anything.

use serde_json::Value;
use sqlx::{AssertSqlSafe, Connection as _, PgConnection, Row, postgres::PgRow};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Result, StoreError};

/// A stored webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Webhook {
    /// Webhook ID.
    pub id: Uuid,
    /// Owner.
    pub owner_id: Uuid,
    /// Target URL.
    pub url: String,
    /// Subscribed event types.
    pub events: Vec<String>,
    /// The owner's note.
    pub description: String,
    /// Whether events are delivered.
    pub enabled: bool,
    /// Why the hub disabled it, if it did.
    pub disabled_reason: Option<String>,
    /// The current secret's version.
    pub secret_version: i32,
    /// Until when the previous secret also signs.
    pub previous_secret_until: Option<OffsetDateTime>,
    /// Failed attempts in a row.
    pub consecutive_failures: i32,
    /// Since when every attempt failed.
    pub failing_since: Option<OffsetDateTime>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last change by the owner.
    pub updated_at: OffsetDateTime,
}

const WEBHOOK_COLUMNS: &str = "id, owner_id, url, events, description, enabled, disabled_reason, \
     secret_version, previous_secret_until, consecutive_failures, failing_since, created_at, \
     updated_at";

fn webhook(r: &PgRow) -> Result<Webhook> {
    Ok(Webhook {
        id: r.try_get("id")?,
        owner_id: r.try_get("owner_id")?,
        url: r.try_get("url")?,
        events: r.try_get("events")?,
        description: r.try_get("description")?,
        enabled: r.try_get("enabled")?,
        disabled_reason: r.try_get("disabled_reason")?,
        secret_version: r.try_get("secret_version")?,
        previous_secret_until: r.try_get("previous_secret_until")?,
        consecutive_failures: r.try_get("consecutive_failures")?,
        failing_since: r.try_get("failing_since")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

/// A webhook to create.
#[derive(Debug, Clone, Copy)]
pub struct NewWebhook<'a> {
    /// Its ID (chosen by the caller, so the secret can be derived first).
    pub id: Uuid,
    /// Owner.
    pub owner_id: Uuid,
    /// Target URL, already checked.
    pub url: &'a str,
    /// Event types, already checked.
    pub events: &'a [String],
    /// The owner's note.
    pub description: &'a str,
}

/// Create a webhook, unless the owner already has `max` of them.
///
/// # Errors
/// [`StoreError::Conflict`] on `webhooks_per_owner` when the owner is at
/// `max`; database errors.
pub async fn create(conn: &mut PgConnection, w: NewWebhook<'_>, max: i64) -> Result<Webhook> {
    // Serialize creation per owner so two requests can't both pass the
    // count.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('ax.webhooks:' || $1::text, 0))")
        .bind(w.owner_id)
        .execute(&mut *conn)
        .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM webhooks WHERE owner_id = $1")
        .bind(w.owner_id)
        .fetch_one(&mut *conn)
        .await?;
    if count >= max {
        return Err(StoreError::Conflict {
            constraint: "webhooks_per_owner".to_owned(),
        });
    }
    let row = sqlx::query(AssertSqlSafe(format!(
        "INSERT INTO webhooks (id, owner_id, url, events, description)
         VALUES ($1, $2, $3, $4, $5) RETURNING {WEBHOOK_COLUMNS}"
    )))
    .bind(w.id)
    .bind(w.owner_id)
    .bind(w.url)
    .bind(w.events)
    .bind(w.description)
    .fetch_one(conn)
    .await?;
    webhook(&row)
}

/// The owner's webhooks, oldest first.
///
/// # Errors
/// Database errors.
pub async fn list(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<Webhook>> {
    let rows = sqlx::query(AssertSqlSafe(format!(
        "SELECT {WEBHOOK_COLUMNS} FROM webhooks WHERE owner_id = $1 ORDER BY created_at, id"
    )))
    .bind(owner_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(webhook).collect()
}

/// One of the owner's webhooks.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such webhook.
pub async fn get(conn: &mut PgConnection, owner_id: Uuid, id: Uuid) -> Result<Webhook> {
    let row = sqlx::query(AssertSqlSafe(format!(
        "SELECT {WEBHOOK_COLUMNS} FROM webhooks WHERE id = $1 AND owner_id = $2"
    )))
    .bind(id)
    .bind(owner_id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| StoreError::NotFound(format!("webhook {id}")))?;
    webhook(&row)
}

/// New settings for a webhook (all of them; the caller merges).
#[derive(Debug, Clone, Copy)]
pub struct WebhookUpdate<'a> {
    /// Target URL, already checked.
    pub url: &'a str,
    /// Event types, already checked.
    pub events: &'a [String],
    /// The owner's note.
    pub description: &'a str,
    /// Whether events are delivered.
    pub enabled: bool,
}

/// Change one of the owner's webhooks. Enabling it, or pointing it at
/// another URL, clears its failure state, so it starts afresh.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such webhook.
pub async fn update(
    conn: &mut PgConnection,
    owner_id: Uuid,
    id: Uuid,
    u: WebhookUpdate<'_>,
) -> Result<Webhook> {
    let row = sqlx::query(AssertSqlSafe(format!(
        "WITH old AS (SELECT url, enabled FROM webhooks WHERE id = $1 AND owner_id = $2 FOR UPDATE)
         UPDATE webhooks w SET
             url = $3, events = $4, description = $5, enabled = $6,
             disabled_reason = CASE WHEN $6 THEN NULL ELSE w.disabled_reason END,
             consecutive_failures = CASE WHEN (NOT old.enabled AND $6) OR old.url <> $3
                 THEN 0 ELSE w.consecutive_failures END,
             failing_since = CASE WHEN (NOT old.enabled AND $6) OR old.url <> $3
                 THEN NULL ELSE w.failing_since END,
             paused_until = CASE WHEN (NOT old.enabled AND $6) OR old.url <> $3
                 THEN NULL ELSE w.paused_until END,
             updated_at = now()
         FROM old WHERE w.id = $1 AND w.owner_id = $2
         RETURNING {}",
        WEBHOOK_COLUMNS
            .split(", ")
            .map(|c| format!("w.{}", c.trim()))
            .collect::<Vec<_>>()
            .join(", ")
    )))
    .bind(id)
    .bind(owner_id)
    .bind(u.url)
    .bind(u.events)
    .bind(u.description)
    .bind(u.enabled)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| StoreError::NotFound(format!("webhook {id}")))?;
    webhook(&row)
}

/// Delete one of the owner's webhooks and its deliveries.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such webhook.
pub async fn delete(conn: &mut PgConnection, owner_id: Uuid, id: Uuid) -> Result<()> {
    let done = sqlx::query("DELETE FROM webhooks WHERE id = $1 AND owner_id = $2")
        .bind(id)
        .bind(owner_id)
        .execute(conn)
        .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound(format!("webhook {id}")));
    }
    Ok(())
}

/// Move one of the owner's webhooks to its next secret; the previous one
/// keeps signing until `grace_until`.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such webhook.
pub async fn rotate_secret(
    conn: &mut PgConnection,
    owner_id: Uuid,
    id: Uuid,
    grace_until: OffsetDateTime,
) -> Result<Webhook> {
    let row = sqlx::query(AssertSqlSafe(format!(
        "UPDATE webhooks SET secret_version = secret_version + 1,
             previous_secret_until = $3, updated_at = now()
         WHERE id = $1 AND owner_id = $2 RETURNING {WEBHOOK_COLUMNS}"
    )))
    .bind(id)
    .bind(owner_id)
    .bind(grace_until)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| StoreError::NotFound(format!("webhook {id}")))?;
    webhook(&row)
}

/// Queue claimed outbox events (by outbox position) for every enabled
/// webhook of their owner that subscribes to their type and is older than
/// the event. Returns the deliveries queued.
///
/// # Errors
/// Database errors.
pub async fn fan_out(conn: &mut PgConnection, event_ids: &[i64]) -> Result<u64> {
    let done = sqlx::query(
        "INSERT INTO webhook_deliveries (webhook_id, event_id)
         SELECT w.id, e.event_id
         FROM events_outbox e
         JOIN webhooks w ON w.owner_id = e.owner_id AND w.enabled
             AND e.type = ANY (w.events) AND e.created_at >= w.created_at
         WHERE e.id = ANY ($1)
         -- Delivery IDs follow the events' order: deliveries go out by ID.
         ORDER BY e.id, w.id
         ON CONFLICT (webhook_id, event_id) DO NOTHING",
    )
    .bind(event_ids)
    .execute(conn)
    .await?;
    Ok(done.rows_affected())
}

/// Queue one event for one webhook (a test event, or a retry of an event
/// it never subscribed to). Returns the delivery's ID.
///
/// # Errors
/// Database errors.
pub async fn queue(conn: &mut PgConnection, webhook_id: Uuid, event_id: Uuid) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "INSERT INTO webhook_deliveries (webhook_id, event_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(webhook_id)
    .bind(event_id)
    .fetch_one(conn)
    .await?)
}

/// A worker's lease on a webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The webhook.
    pub webhook_id: Uuid,
    /// Its owner.
    pub owner_id: Uuid,
    /// The lease token, for [`record_attempt`] and [`release`].
    pub token: Uuid,
    /// Target URL.
    pub url: String,
    /// The current secret's version.
    pub secret_version: i32,
    /// Until when the previous secret also signs.
    pub previous_secret_until: Option<OffsetDateTime>,
    /// Failed attempts in a row.
    pub consecutive_failures: i32,
    /// Since when every attempt failed.
    pub failing_since: Option<OffsetDateTime>,
}

/// Lease up to `limit` enabled, unpaused webhooks that have due
/// deliveries, for `lease`. An owner never has more than `per_owner`
/// webhooks leased at once across the hub, counting the leases workers
/// already hold, and owners take turns: every owner's first candidate
/// comes before anyone's second. Rows another worker is leasing are
/// skipped.
///
/// # Errors
/// Database errors.
pub async fn lease(
    conn: &mut PgConnection,
    limit: i64,
    per_owner: i64,
    lease: time::Duration,
) -> Result<Vec<Lease>> {
    let available = "w.enabled AND (w.paused_until IS NULL OR w.paused_until <= now())
         AND (w.leased_until IS NULL OR w.leased_until < now())";
    // One leasing at a time across the hub, so concurrent workers can't
    // both count an owner's leases before either takes more.
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('ax.webhooks.lease', 0))")
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query(AssertSqlSafe(format!(
        "WITH held AS (
             SELECT owner_id, count(*) AS n FROM webhooks
             WHERE leased_until >= now()
             GROUP BY owner_id
         ),
         candidates AS (
             SELECT w.id, due.first,
                 row_number() OVER (PARTITION BY w.owner_id ORDER BY due.first) AS turn,
                 coalesce(held.n, 0) AS held
             FROM webhooks w
             LEFT JOIN held ON held.owner_id = w.owner_id
             CROSS JOIN LATERAL (
                 SELECT min(d.next_attempt_at) AS first FROM webhook_deliveries d
                 WHERE d.webhook_id = w.id AND d.state = 'pending'
                     AND d.next_attempt_at <= now()
             ) due
             WHERE due.first IS NOT NULL AND {available}
         ),
         locked AS (
             SELECT w.id FROM webhooks w
             WHERE w.id IN (
                 SELECT id FROM candidates WHERE held + turn <= $2
                 ORDER BY turn, first LIMIT $1
             ) AND {available}
             FOR UPDATE SKIP LOCKED
         )
         UPDATE webhooks w SET lease_token = gen_random_uuid(),
             leased_until = now() + $3
         FROM locked WHERE w.id = locked.id
         RETURNING w.id, w.owner_id, w.lease_token, w.url, w.secret_version,
             w.previous_secret_until, w.consecutive_failures, w.failing_since"
    )))
    .bind(limit)
    .bind(per_owner)
    .bind(lease)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.iter()
        .map(|r| {
            Ok(Lease {
                webhook_id: r.try_get("id")?,
                owner_id: r.try_get("owner_id")?,
                token: r.try_get("lease_token")?,
                url: r.try_get("url")?,
                secret_version: r.try_get("secret_version")?,
                previous_secret_until: r.try_get("previous_secret_until")?,
                consecutive_failures: r.try_get("consecutive_failures")?,
                failing_since: r.try_get("failing_since")?,
            })
        })
        .collect()
}

/// A delivery that is due, with its event.
#[derive(Debug, Clone, PartialEq)]
pub struct Due {
    /// Delivery ID.
    pub id: i64,
    /// Attempts so far.
    pub attempts: i32,
    /// When the delivery was queued.
    pub queued_at: OffsetDateTime,
    /// The event's ID (`webhook-id`).
    pub event_id: Uuid,
    /// Event type.
    pub event_type: String,
    /// Event payload.
    pub payload: Value,
    /// When the event happened.
    pub event_at: OffsetDateTime,
}

/// Up to `limit` due deliveries of a webhook, oldest first (delivery IDs
/// follow the events' order).
///
/// # Errors
/// Database errors.
pub async fn due(conn: &mut PgConnection, webhook_id: Uuid, limit: i64) -> Result<Vec<Due>> {
    let rows = sqlx::query(
        "SELECT d.id, d.attempts, d.created_at AS queued_at, e.event_id, e.type, e.payload,
             e.created_at AS event_at
         FROM webhook_deliveries d JOIN events_outbox e ON e.event_id = d.event_id
         WHERE d.webhook_id = $1 AND d.state = 'pending' AND d.next_attempt_at <= now()
         ORDER BY d.id LIMIT $2",
    )
    .bind(webhook_id)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(Due {
                id: r.try_get("id")?,
                attempts: r.try_get("attempts")?,
                queued_at: r.try_get("queued_at")?,
                event_id: r.try_get("event_id")?,
                event_type: r.try_get("type")?,
                payload: r.try_get("payload")?,
                event_at: r.try_get("event_at")?,
            })
        })
        .collect()
}

/// How an attempt went, and what follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt<'a> {
    /// The delivery.
    pub delivery_id: i64,
    /// The receiver answered 2xx.
    pub delivered: bool,
    /// The HTTP status, if there was one.
    pub status: Option<i32>,
    /// What went wrong (no secrets, no full URLs).
    pub error: Option<&'a str>,
    /// When to try again; `None` if this was the last try.
    pub retry_at: Option<OffsetDateTime>,
    /// After a failure: when the webhook may try anything again.
    pub pause_until: Option<OffsetDateTime>,
    /// After a failure: disable the webhook with this reason if it has
    /// been failing since before `disable_if_failing_before`.
    pub disable: Option<(&'a str, OffsetDateTime)>,
}

/// Record an attempt under `lease`. Returns `false`, recording nothing,
/// if the lease was lost (it expired and another worker took the
/// webhook).
///
/// # Errors
/// Database errors.
pub async fn record_attempt(
    conn: &mut PgConnection,
    lease: &Lease,
    a: &Attempt<'_>,
) -> Result<bool> {
    let held: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM webhooks WHERE id = $1 AND lease_token = $2 AND leased_until > now()
         FOR UPDATE",
    )
    .bind(lease.webhook_id)
    .bind(lease.token)
    .fetch_optional(&mut *conn)
    .await?;
    if held.is_none() {
        return Ok(false);
    }
    let state = if a.delivered {
        "delivered"
    } else if a.retry_at.is_some() {
        "pending"
    } else {
        "failed"
    };
    sqlx::query(
        "UPDATE webhook_deliveries SET state = $2, attempts = attempts + 1,
             last_status = $3, last_error = $4,
             next_attempt_at = COALESCE($5, next_attempt_at),
             finished_at = CASE WHEN $2 = 'pending' THEN NULL ELSE now() END
         WHERE id = $1 AND webhook_id = $6",
    )
    .bind(a.delivery_id)
    .bind(state)
    .bind(a.status)
    .bind(a.error)
    .bind(a.retry_at)
    .bind(lease.webhook_id)
    .execute(&mut *conn)
    .await?;
    if a.delivered {
        sqlx::query(
            "UPDATE webhooks SET consecutive_failures = 0, failing_since = NULL,
                 paused_until = NULL
             WHERE id = $1",
        )
        .bind(lease.webhook_id)
        .execute(&mut *conn)
        .await?;
    } else {
        let (reason, before) = a.disable.unzip();
        sqlx::query(
            "UPDATE webhooks SET consecutive_failures = consecutive_failures + 1,
                 failing_since = COALESCE(failing_since, now()),
                 paused_until = $2,
                 enabled = enabled AND NOT COALESCE(failing_since < $4, false),
                 disabled_reason = CASE WHEN COALESCE(failing_since < $4, false)
                     THEN $3 ELSE disabled_reason END
             WHERE id = $1",
        )
        .bind(lease.webhook_id)
        .bind(a.pause_until)
        .bind(reason)
        .bind(before)
        .execute(&mut *conn)
        .await?;
    }
    Ok(true)
}

/// Let go of a lease.
///
/// # Errors
/// Database errors.
pub async fn release(conn: &mut PgConnection, lease: &Lease) -> Result<()> {
    sqlx::query(
        "UPDATE webhooks SET lease_token = NULL, leased_until = NULL
         WHERE id = $1 AND lease_token = $2",
    )
    .bind(lease.webhook_id)
    .bind(lease.token)
    .execute(conn)
    .await?;
    Ok(())
}

/// Fail pending deliveries queued before `before`, without another
/// attempt. Returns how many.
///
/// # Errors
/// Database errors.
pub async fn expire(conn: &mut PgConnection, before: OffsetDateTime, why: &str) -> Result<u64> {
    let done = sqlx::query(
        "UPDATE webhook_deliveries SET state = 'failed', last_error = $2, finished_at = now()
         WHERE state = 'pending' AND created_at < $1",
    )
    .bind(before)
    .bind(why)
    .execute(conn)
    .await?;
    Ok(done.rows_affected())
}

/// Delete finished deliveries, and dispatched events no delivery refers
/// to, older than `before`: at most `limit` of each per call.
///
/// # Errors
/// Database errors.
pub async fn prune(conn: &mut PgConnection, before: OffsetDateTime, limit: i64) -> Result<u64> {
    let deliveries = sqlx::query(
        "DELETE FROM webhook_deliveries WHERE id IN (
             SELECT id FROM webhook_deliveries
             WHERE state <> 'pending' AND finished_at < $1 LIMIT $2)",
    )
    .bind(before)
    .bind(limit)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let events = sqlx::query(
        "DELETE FROM events_outbox WHERE id IN (
             SELECT e.id FROM events_outbox e
             WHERE e.dispatched_at < $1
                 AND NOT EXISTS (SELECT 1 FROM webhook_deliveries d WHERE d.event_id = e.event_id)
             LIMIT $2)",
    )
    .bind(before)
    .bind(limit)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(deliveries + events)
}

/// A delivery, for the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// Delivery ID.
    pub id: i64,
    /// The event's ID.
    pub event_id: Uuid,
    /// Event type.
    pub event_type: String,
    /// `pending`, `delivered`, or `failed`.
    pub state: String,
    /// Attempts so far.
    pub attempts: i32,
    /// The last HTTP status.
    pub last_status: Option<i32>,
    /// The last error.
    pub last_error: Option<String>,
    /// When it was queued.
    pub created_at: OffsetDateTime,
    /// The next attempt, while pending.
    pub next_attempt_at: Option<OffsetDateTime>,
    /// When it was delivered or given up.
    pub finished_at: Option<OffsetDateTime>,
}

fn delivery(r: &PgRow) -> Result<Delivery> {
    let state: String = r.try_get("state")?;
    let next: OffsetDateTime = r.try_get("next_attempt_at")?;
    Ok(Delivery {
        id: r.try_get("id")?,
        event_id: r.try_get("event_id")?,
        event_type: r.try_get("type")?,
        attempts: r.try_get("attempts")?,
        last_status: r.try_get("last_status")?,
        last_error: r.try_get("last_error")?,
        created_at: r.try_get("created_at")?,
        next_attempt_at: (state == "pending").then_some(next),
        finished_at: r.try_get("finished_at")?,
        state,
    })
}

const DELIVERY_COLUMNS: &str = "d.id, d.event_id, e.type, d.state, d.attempts, d.last_status, \
     d.last_error, d.created_at, d.next_attempt_at, d.finished_at";

/// The newest deliveries of one of the owner's webhooks.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such webhook.
pub async fn deliveries(
    conn: &mut PgConnection,
    owner_id: Uuid,
    webhook_id: Uuid,
    limit: i64,
) -> Result<Vec<Delivery>> {
    get(&mut *conn, owner_id, webhook_id).await?;
    let rows = sqlx::query(AssertSqlSafe(format!(
        "SELECT {DELIVERY_COLUMNS}
         FROM webhook_deliveries d JOIN events_outbox e ON e.event_id = d.event_id
         WHERE d.webhook_id = $1 ORDER BY d.id DESC LIMIT $2"
    )))
    .bind(webhook_id)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(delivery).collect()
}

/// Queue a failed delivery of one of the owner's webhooks again, with a
/// fresh set of attempts.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such delivery;
/// [`StoreError::Conflict`] on `delivery_not_failed` if it hasn't failed.
pub async fn retry(
    conn: &mut PgConnection,
    owner_id: Uuid,
    webhook_id: Uuid,
    delivery_id: i64,
) -> Result<Delivery> {
    get(&mut *conn, owner_id, webhook_id).await?;
    let state: Option<String> = sqlx::query_scalar(
        "SELECT state FROM webhook_deliveries WHERE id = $1 AND webhook_id = $2 FOR UPDATE",
    )
    .bind(delivery_id)
    .bind(webhook_id)
    .fetch_optional(&mut *conn)
    .await?;
    match state.as_deref() {
        None => return Err(StoreError::NotFound(format!("delivery {delivery_id}"))),
        Some("failed") => {}
        Some(_) => {
            return Err(StoreError::Conflict {
                constraint: "delivery_not_failed".to_owned(),
            });
        }
    }
    let row = sqlx::query(AssertSqlSafe(format!(
        "WITH d AS (
             UPDATE webhook_deliveries SET state = 'pending', attempts = 0,
                 next_attempt_at = now(), finished_at = NULL, created_at = now()
             WHERE id = $1 RETURNING *
         )
         SELECT {DELIVERY_COLUMNS} FROM d JOIN events_outbox e ON e.event_id = d.event_id"
    )))
    .bind(delivery_id)
    .fetch_one(conn)
    .await?;
    delivery(&row)
}

/// Queue a `webhook.test` event for one webhook only: the event is stored
/// as already dispatched, so no other webhook gets it. Returns the
/// delivery. At most `max_pending` test events wait per webhook.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such webhook;
/// [`StoreError::Conflict`] (`webhook_tests_pending`) if `max_pending`
/// test events are already waiting.
pub async fn queue_test(
    conn: &mut PgConnection,
    owner_id: Uuid,
    webhook_id: Uuid,
    event_type: &str,
    payload: &Value,
    max_pending: i64,
) -> Result<Delivery> {
    get(&mut *conn, owner_id, webhook_id).await?;
    // The row lock serializes tests of one webhook, so two can't both
    // pass the count.
    let waiting: i64 = sqlx::query_scalar(
        "WITH w AS (SELECT id FROM webhooks WHERE id = $1 FOR UPDATE)
         SELECT count(*) FROM webhook_deliveries d
         JOIN events_outbox e ON e.event_id = d.event_id
         WHERE d.webhook_id = (SELECT id FROM w) AND d.state = 'pending' AND e.type = $2",
    )
    .bind(webhook_id)
    .bind(event_type)
    .fetch_one(&mut *conn)
    .await?;
    if waiting >= max_pending {
        return Err(StoreError::Conflict {
            constraint: "webhook_tests_pending".into(),
        });
    }
    let event_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO events_outbox (event_id, type, owner_id, payload, dispatched_at)
         VALUES ($1, $2, $3, $4, now())",
    )
    .bind(event_id)
    .bind(event_type)
    .bind(owner_id)
    .bind(payload)
    .execute(&mut *conn)
    .await?;
    let id = queue(&mut *conn, webhook_id, event_id).await?;
    let row = sqlx::query(AssertSqlSafe(format!(
        "SELECT {DELIVERY_COLUMNS}
         FROM webhook_deliveries d JOIN events_outbox e ON e.event_id = d.event_id
         WHERE d.id = $1"
    )))
    .bind(id)
    .fetch_one(conn)
    .await?;
    delivery(&row)
}
