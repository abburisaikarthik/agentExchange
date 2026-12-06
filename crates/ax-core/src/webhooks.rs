//! Webhooks (ADR-0024): the owner's settings, the address guard that keeps
//! deliveries off private networks, and the delivery worker.
//!
//! Events reach `events_outbox` in the transaction that caused them. The
//! worker ([`Hub::run_webhooks`]) fans them out to the subscribed
//! webhooks, then leases webhooks with due deliveries and sends each one's
//! events in order, signed the Standard Webhooks way, retrying failures
//! with backoff.

use std::{future::Future, time::Duration};

use ax_api::{
    CreateWebhook, DeliveryState, DeliveryView, MAX_WEBHOOK_DESCRIPTION, MAX_WEBHOOK_URL,
    MAX_WEBHOOKS, UpdateWebhook, WebhookEvent, WebhookView, WebhookWithSecret,
};
use ax_crypto::webhook::WebhookSecret;
use ax_store::{
    StoreError,
    audit::{self, ActorKind, NewEntry},
    outbox,
    sqlx::{PgConnection, postgres::PgListener},
    webhooks::{self, Attempt, Due, Lease, NewWebhook, Webhook, WebhookUpdate},
};
use futures_util::{StreamExt as _, stream::FuturesUnordered};
use reqwest::Url;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    CoreError, Hub, OwnerCaller, Result, events,
    net::{self, clip, describe, host_of},
};

/// The Postgres channel new events are announced on.
const EVENTS_CHANNEL: &str = "ax_events";
/// Outbox events fanned out per transaction.
const DISPATCH_BATCH: i64 = 500;
/// Response bytes read (and thrown away) from a receiver.
const MAX_RESPONSE: usize = 4 << 10;
/// Test events that may wait for one webhook at once.
pub const MAX_PENDING_TESTS: i64 = 10;

/// Where webhooks may point (the hub's outbound guard).
pub type WebhookTargets = net::OutboundTargets;

/// Delivery timing and limits (ADR-0024 has the defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebhookTiming {
    /// First retry delay; it doubles per attempt, with jitter.
    pub retry_base: Duration,
    /// Longest retry delay.
    pub retry_max: Duration,
    /// Attempts before a delivery fails.
    pub max_attempts: u32,
    /// A delivery queued longer ago than this fails without another try.
    pub max_age: Duration,
    /// First pause of a webhook after a failure; it doubles per failure in
    /// a row.
    pub pause_base: Duration,
    /// Longest pause.
    pub pause_max: Duration,
    /// A webhook failing for this long is disabled.
    pub disable_after: Duration,
    /// Connecting to a receiver.
    pub connect_timeout: Duration,
    /// A whole request, response included.
    pub request_timeout: Duration,
    /// A worker's lease on a webhook. Longer than `batch` requests take.
    pub lease: Duration,
    /// How often the worker looks for retries without a signal.
    pub sweep: Duration,
    /// Webhooks delivered to at once by one worker.
    pub concurrency: usize,
    /// Webhooks of one owner leased at once by one worker.
    pub per_owner: usize,
    /// Deliveries sent per lease.
    pub batch: usize,
    /// Finished deliveries and dispatched events are kept this long.
    pub retention: Duration,
    /// How long the previous secret keeps signing after a rotation.
    pub rotation_grace: Duration,
}

impl Default for WebhookTiming {
    fn default() -> Self {
        Self {
            retry_base: Duration::from_secs(30),
            retry_max: Duration::from_hours(4),
            max_attempts: 12,
            max_age: Duration::from_hours(72),
            pause_base: Duration::from_secs(30),
            pause_max: Duration::from_mins(10),
            disable_after: Duration::from_hours(72),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            lease: Duration::from_mins(5),
            sweep: Duration::from_secs(5),
            concurrency: 16,
            per_owner: 4,
            batch: 20,
            retention: Duration::from_hours(30 * 24),
            rotation_grace: Duration::from_hours(24),
        }
    }
}

fn td(d: Duration) -> time::Duration {
    time::Duration::try_from(d).unwrap_or(time::Duration::MAX)
}

fn rfc3339(t: OffsetDateTime) -> String {
    ax_schema::Timestamp::from_datetime(t).to_string()
}

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn http_client(targets: WebhookTargets, timing: WebhookTiming) -> reqwest::Result<reqwest::Client> {
    net::guarded_client(
        targets,
        timing.connect_timeout,
        timing.request_timeout,
        concat!("agentExchange-webhooks/", env!("CARGO_PKG_VERSION")),
    )
}

/// Check a webhook URL's form (see [`net::parse_target`]).
fn parse_target(raw: &str, targets: WebhookTargets) -> Result<Url> {
    net::parse_target(raw, targets, "webhook URL", MAX_WEBHOOK_URL)
}

async fn check_resolves(url: &Url, targets: WebhookTargets) -> Result<()> {
    net::check_resolves(url, targets, "webhook URL").await
}

// ---------------------------------------------------------------------
// Retry timing.

fn random_unit() -> f64 {
    // 53 random bits, as a fraction in [0, 1).
    #[allow(clippy::cast_precision_loss)]
    getrandom::u64().map_or(0.5, |r| (r >> 11) as f64 / (1u64 << 53) as f64)
}

fn doubled(base: Duration, max: Duration, times: u32) -> Duration {
    base.checked_mul(1 << times.min(30)).unwrap_or(max).min(max)
}

/// The delay before attempt `attempts + 1`: doubling from `retry_base`,
/// capped at `retry_max`, with jitter in the upper half, so receivers
/// that come back aren't hit by every hub at once.
fn retry_delay(timing: &WebhookTiming, attempts: u32) -> Duration {
    let full = doubled(
        timing.retry_base,
        timing.retry_max,
        attempts.saturating_sub(1),
    );
    full / 2 + full.mul_f64(random_unit() / 2.0)
}

/// How long a webhook pauses after `failures` failures in a row.
fn pause(timing: &WebhookTiming, failures: u32) -> Duration {
    doubled(
        timing.pause_base,
        timing.pause_max,
        failures.saturating_sub(1),
    )
}

// ---------------------------------------------------------------------
// Owner operations.

fn view(w: &Webhook) -> WebhookView {
    WebhookView {
        id: w.id,
        url: w.url.clone(),
        events: w.events.clone(),
        description: w.description.clone(),
        enabled: w.enabled,
        disabled_reason: w.disabled_reason.clone(),
        consecutive_failures: u32::try_from(w.consecutive_failures).unwrap_or(0),
        failing_since: w.failing_since.map(rfc3339),
        previous_secret_until: w
            .previous_secret_until
            .filter(|t| *t > OffsetDateTime::now_utc())
            .map(rfc3339),
        created_at: rfc3339(w.created_at),
        updated_at: rfc3339(w.updated_at),
    }
}

fn delivery_view(d: webhooks::Delivery) -> DeliveryView {
    DeliveryView {
        id: d.id,
        event_id: d.event_id,
        event_type: d.event_type,
        state: match d.state.as_str() {
            "delivered" => DeliveryState::Delivered,
            "failed" => DeliveryState::Failed,
            _ => DeliveryState::Pending,
        },
        attempts: u32::try_from(d.attempts).unwrap_or(0),
        last_status: d.last_status.and_then(|s| u16::try_from(s).ok()),
        last_error: d.last_error,
        created_at: rfc3339(d.created_at),
        next_attempt_at: d.next_attempt_at.map(rfc3339),
        finished_at: d.finished_at.map(rfc3339),
    }
}

/// Known, subscribable event types, each once, in the order given.
fn check_events(requested: &[String]) -> Result<Vec<String>> {
    if requested.is_empty() {
        return Err(CoreError::BadRequest(format!(
            "a webhook needs at least one event type: {}",
            events::ALL.join(", ")
        )));
    }
    let mut out: Vec<String> = Vec::new();
    for e in requested {
        if !events::ALL.contains(&e.as_str()) {
            return Err(CoreError::BadRequest(format!(
                "unknown event type {e:?}; webhooks can subscribe to {}",
                events::ALL.join(", ")
            )));
        }
        if !out.contains(e) {
            out.push(e.clone());
        }
    }
    Ok(out)
}

fn check_description(d: &str) -> Result<()> {
    if d.chars().count() > MAX_WEBHOOK_DESCRIPTION || d.chars().any(char::is_control) {
        return Err(CoreError::BadRequest(format!(
            "a webhook description is up to {MAX_WEBHOOK_DESCRIPTION} characters, without \
             control characters"
        )));
    }
    Ok(())
}

async fn audit_webhook(
    conn: &mut PgConnection,
    owner: &OwnerCaller,
    action: &str,
    webhook: Uuid,
    detail: &Value,
) -> Result<()> {
    audit::append(
        conn,
        NewEntry {
            actor_kind: ActorKind::Owner,
            actor_id: &owner.owner.id.to_string(),
            action,
            target: Some(&webhook.to_string()),
            detail,
        },
    )
    .await?;
    Ok(())
}

impl Hub {
    fn webhook_secret(&self, id: Uuid, version: i32) -> WebhookSecret {
        WebhookSecret::derive(
            &self.webhooks.key,
            id.as_bytes(),
            u32::try_from(version).unwrap_or(0),
        )
    }

    /// Wake this process's delivery worker (after a commit that queued
    /// something outside the outbox's own notification).
    fn signal_webhooks(&self) {
        self.webhooks.signal.notify_one();
    }

    /// Create a webhook. Its secret is in the result and nowhere else, so a
    /// browser session must have re-authenticated in the last 5 minutes.
    ///
    /// # Errors
    /// [`crate::AuthError::ReauthRequired`] for a stale session;
    /// [`CoreError::BadRequest`] for a refused URL, unknown event types,
    /// or a bad description; [`CoreError::Conflict`] past
    /// [`MAX_WEBHOOKS`]; storage errors.
    pub async fn create_webhook(
        &self,
        owner: &OwnerCaller,
        req: CreateWebhook,
    ) -> Result<WebhookWithSecret> {
        // It shows a signing secret: a browser session must be fresh.
        owner.require_fresh()?;
        let url = parse_target(&req.url, self.webhooks.targets)?;
        let events = check_events(&req.events)?;
        check_description(&req.description)?;
        check_resolves(&url, self.webhooks.targets).await?;
        let id = Uuid::now_v7();
        let mut tx = self.store.begin().await?;
        let w = webhooks::create(
            &mut tx,
            NewWebhook {
                id,
                owner_id: owner.owner.id,
                url: url.as_str(),
                events: &events,
                description: &req.description,
            },
            count(MAX_WEBHOOKS),
        )
        .await
        .map_err(|e| match e {
            StoreError::Conflict { constraint } if constraint == "webhooks_per_owner" => {
                CoreError::Conflict(format!(
                    "an owner can have at most {MAX_WEBHOOKS} webhooks; delete one first"
                ))
            }
            e => e.into(),
        })?;
        audit_webhook(
            &mut tx,
            owner,
            events::audit::WEBHOOK_CREATED,
            id,
            &json!({ "host": host_of(&w.url), "events": w.events }),
        )
        .await?;
        tx.commit().await?;
        Ok(WebhookWithSecret {
            webhook: view(&w),
            secret: self.webhook_secret(id, w.secret_version).encode(),
        })
    }

    /// The owner's webhooks.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn webhooks(&self, owner: &OwnerCaller) -> Result<Vec<WebhookView>> {
        let mut conn = self.store.acquire().await?;
        Ok(webhooks::list(&mut conn, owner.owner.id)
            .await?
            .iter()
            .map(view)
            .collect())
    }

    /// One of the owner's webhooks.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such webhook.
    pub async fn webhook(&self, owner: &OwnerCaller, id: Uuid) -> Result<WebhookView> {
        let mut conn = self.store.acquire().await?;
        Ok(view(&webhooks::get(&mut conn, owner.owner.id, id).await?))
    }

    /// Change a webhook. A new URL is checked like a new webhook's;
    /// enabling it, or pointing it elsewhere, starts its failure count
    /// afresh.
    ///
    /// # Errors
    /// As [`Hub::create_webhook`], and [`CoreError::NotFound`].
    pub async fn update_webhook(
        &self,
        owner: &OwnerCaller,
        id: Uuid,
        req: UpdateWebhook,
    ) -> Result<WebhookView> {
        let current = {
            let mut conn = self.store.acquire().await?;
            webhooks::get(&mut conn, owner.owner.id, id).await?
        };
        let url = match &req.url {
            Some(raw) => {
                let url = parse_target(raw, self.webhooks.targets)?;
                check_resolves(&url, self.webhooks.targets).await?;
                url.to_string()
            }
            None => current.url.clone(),
        };
        let events = match &req.events {
            Some(e) => check_events(e)?,
            None => current.events.clone(),
        };
        let description = req.description.as_deref().unwrap_or(&current.description);
        check_description(description)?;
        let mut changed = Vec::new();
        for (name, set) in [
            ("url", req.url.is_some()),
            ("events", req.events.is_some()),
            ("description", req.description.is_some()),
            ("enabled", req.enabled.is_some()),
        ] {
            if set {
                changed.push(name);
            }
        }
        let mut tx = self.store.begin().await?;
        let w = webhooks::update(
            &mut tx,
            owner.owner.id,
            id,
            WebhookUpdate {
                url: &url,
                events: &events,
                description,
                enabled: req.enabled.unwrap_or(current.enabled),
            },
        )
        .await?;
        audit_webhook(
            &mut tx,
            owner,
            events::audit::WEBHOOK_UPDATED,
            id,
            &json!({ "changed": changed, "host": host_of(&w.url), "enabled": w.enabled }),
        )
        .await?;
        tx.commit().await?;
        self.signal_webhooks();
        Ok(view(&w))
    }

    /// Delete a webhook and its delivery history.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such webhook.
    pub async fn delete_webhook(&self, owner: &OwnerCaller, id: Uuid) -> Result<()> {
        let mut tx = self.store.begin().await?;
        let w = webhooks::get(&mut tx, owner.owner.id, id).await?;
        webhooks::delete(&mut tx, owner.owner.id, id).await?;
        audit_webhook(
            &mut tx,
            owner,
            events::audit::WEBHOOK_DELETED,
            id,
            &json!({ "host": host_of(&w.url) }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Give a webhook a new secret, shown in the result only. The old one
    /// keeps signing alongside it for
    /// [`WebhookTiming::rotation_grace`], so receivers can switch over. A
    /// browser session must have re-authenticated in the last 5 minutes.
    ///
    /// # Errors
    /// [`crate::AuthError::ReauthRequired`] for a stale session;
    /// [`CoreError::NotFound`] if the owner has no such webhook.
    pub async fn rotate_webhook_secret(
        &self,
        owner: &OwnerCaller,
        id: Uuid,
    ) -> Result<WebhookWithSecret> {
        owner.require_fresh()?;
        let grace = OffsetDateTime::now_utc() + td(self.webhooks.timing.rotation_grace);
        let mut tx = self.store.begin().await?;
        let w = webhooks::rotate_secret(&mut tx, owner.owner.id, id, grace).await?;
        audit_webhook(
            &mut tx,
            owner,
            events::audit::WEBHOOK_SECRET_ROTATED,
            id,
            &json!({ "version": w.secret_version, "previous_until": rfc3339(grace) }),
        )
        .await?;
        tx.commit().await?;
        Ok(WebhookWithSecret {
            webhook: view(&w),
            secret: self.webhook_secret(id, w.secret_version).encode(),
        })
    }

    /// Queue a `webhook.test` event for one webhook, enabled or not
    /// (a disabled one gets it once it's enabled).
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such webhook;
    /// [`CoreError::Conflict`] if [`MAX_PENDING_TESTS`] test events are
    /// already waiting for it.
    pub async fn test_webhook(&self, owner: &OwnerCaller, id: Uuid) -> Result<DeliveryView> {
        let mut tx = self.store.begin().await?;
        let d = webhooks::queue_test(
            &mut tx,
            owner.owner.id,
            id,
            events::WEBHOOK_TEST,
            &json!({ "webhook": id, "message": "A test event, sent because the owner asked." }),
            MAX_PENDING_TESTS,
        )
        .await
        .map_err(|e| match e {
            StoreError::Conflict { constraint } if constraint == "webhook_tests_pending" => {
                CoreError::Conflict(format!(
                    "{MAX_PENDING_TESTS} test events are already waiting for this webhook; see its deliveries"
                ))
            }
            e => e.into(),
        })?;
        audit_webhook(
            &mut tx,
            owner,
            events::audit::WEBHOOK_TESTED,
            id,
            &json!({ "event": d.event_id }),
        )
        .await?;
        tx.commit().await?;
        self.signal_webhooks();
        Ok(delivery_view(d))
    }

    /// The newest deliveries of a webhook (at most 200).
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such webhook.
    pub async fn webhook_deliveries(
        &self,
        owner: &OwnerCaller,
        id: Uuid,
        limit: Option<usize>,
    ) -> Result<Vec<DeliveryView>> {
        let limit = count(limit.unwrap_or(50).clamp(1, 200));
        let mut conn = self.store.acquire().await?;
        Ok(webhooks::deliveries(&mut conn, owner.owner.id, id, limit)
            .await?
            .into_iter()
            .map(delivery_view)
            .collect())
    }

    /// Queue a failed delivery again, with a fresh set of attempts.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such delivery;
    /// [`CoreError::Conflict`] if it hasn't failed.
    pub async fn retry_webhook_delivery(
        &self,
        owner: &OwnerCaller,
        id: Uuid,
        delivery: i64,
    ) -> Result<DeliveryView> {
        let mut tx = self.store.begin().await?;
        let d = webhooks::retry(&mut tx, owner.owner.id, id, delivery)
            .await
            .map_err(|e| match e {
                StoreError::Conflict { constraint } if constraint == "delivery_not_failed" => {
                    CoreError::Conflict(format!(
                        "delivery {delivery} hasn't failed; only failed deliveries can be retried"
                    ))
                }
                e => e.into(),
            })?;
        audit_webhook(
            &mut tx,
            owner,
            events::audit::WEBHOOK_DELIVERY_RETRIED,
            id,
            &json!({ "delivery": delivery, "event": d.event_id }),
        )
        .await?;
        tx.commit().await?;
        self.signal_webhooks();
        Ok(delivery_view(d))
    }
}

// ---------------------------------------------------------------------
// Delivery.

fn finished(r: Result<()>) {
    if let Err(e) = r {
        tracing::warn!(error = %e, "webhook delivery failed");
    }
}

/// Run `work` while the deliveries under way keep going: `work` may need
/// a pool connection that one of them holds.
async fn alongside<F, T>(running: &mut FuturesUnordered<F>, work: impl Future<Output = T>) -> T
where
    F: Future<Output = Result<()>>,
{
    tokio::pin!(work);
    loop {
        tokio::select! {
            r = &mut work => return r,
            Some(r) = running.next() => finished(r),
        }
    }
}

impl Hub {
    /// Fan claimed outbox events out to subscribed webhooks, a batch per
    /// transaction. Returns the deliveries queued.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn dispatch_events(&self) -> Result<u64> {
        let mut queued = 0;
        loop {
            let mut tx = self.store.begin().await?;
            let claimed = outbox::claim_undispatched(&mut tx, DISPATCH_BATCH).await?;
            if claimed.is_empty() {
                return Ok(queued);
            }
            let ids: Vec<i64> = claimed.iter().map(|e| e.id).collect();
            queued += webhooks::fan_out(&mut tx, &ids).await?;
            outbox::mark_dispatched(&mut tx, &ids).await?;
            tx.commit().await?;
            if count(claimed.len()) < DISPATCH_BATCH {
                return Ok(queued);
            }
        }
    }

    /// Deliver webhook events until shutdown: fan out new events, send due
    /// deliveries, retry failures, and expire and prune old ones. Wakes on
    /// new events (a Postgres notification), on this process's own
    /// signals, and every [`WebhookTiming::sweep`]. Several hub processes
    /// can run this at once; they never send the same delivery at the same
    /// time.
    pub async fn run_webhooks(&self, shutdown: impl Future<Output = ()>) {
        let timing = self.webhooks.timing;
        let client = match http_client(self.webhooks.targets, timing) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, "could not build the webhook client; webhooks are off");
                return;
            }
        };
        let mut listener = match PgListener::connect_with(self.store.pool()).await {
            Ok(mut l) => match l.listen(EVENTS_CHANNEL).await {
                Ok(()) => Some(l),
                Err(e) => {
                    tracing::warn!(error = %e, "webhooks: no event notifications; sweeping only");
                    None
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "webhooks: no event notifications; sweeping only");
                None
            }
        };
        let mut pruned_at: Option<tokio::time::Instant> = None;
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => return,
                r = self.webhook_round(&client, &mut pruned_at) => {
                    if let Err(e) = r {
                        tracing::warn!(error = %e, "webhook delivery round failed; retrying later");
                    }
                }
            }
            let notified = async {
                match listener.as_mut() {
                    Some(l) => {
                        if l.recv().await.is_err() {
                            tokio::time::sleep(timing.sweep).await;
                        }
                        // One round covers every event announced so far.
                        while l.next_buffered().is_some() {}
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = &mut shutdown => return,
                () = self.webhooks.signal.notified() => {}
                () = notified => {}
                () = tokio::time::sleep(timing.sweep) => {}
            }
        }
    }

    /// Fan out new events, expire deliveries past `max_age`, and now and
    /// then prune old ones.
    async fn housekeeping(&self, pruned_at: &mut Option<tokio::time::Instant>) -> Result<()> {
        let timing = self.webhooks.timing;
        self.dispatch_events().await?;
        let mut conn = self.store.acquire().await?;
        let now = OffsetDateTime::now_utc();
        let expired = webhooks::expire(
            &mut conn,
            now - td(timing.max_age),
            &format!(
                "gave up: queued more than {} hours ago",
                timing.max_age.as_secs() / 3600
            ),
        )
        .await?;
        if expired > 0 {
            tracing::info!(expired, "webhook deliveries expired");
        }
        if pruned_at.is_none_or(|t| t.elapsed() > Duration::from_mins(10)) {
            webhooks::prune(&mut conn, now - td(timing.retention), 1000).await?;
            *pruned_at = Some(tokio::time::Instant::now());
        }
        Ok(())
    }

    /// One pass: deliver until nothing is due, doing the housekeeping at
    /// the start and every [`WebhookTiming::sweep`] while deliveries run,
    /// so a long backlog never holds up other owners' new events.
    async fn webhook_round(
        &self,
        client: &reqwest::Client,
        pruned_at: &mut Option<tokio::time::Instant>,
    ) -> Result<()> {
        let timing = self.webhooks.timing;
        let mut running = FuturesUnordered::new();
        let mut housekept: Option<tokio::time::Instant> = None;
        loop {
            if housekept.is_none_or(|t| t.elapsed() >= timing.sweep) {
                let done = alongside(&mut running, self.housekeeping(pruned_at)).await;
                housekept = Some(tokio::time::Instant::now());
                match done {
                    Ok(()) => {}
                    Err(e) if running.is_empty() => return Err(e),
                    Err(e) => tracing::warn!(error = %e, "webhook housekeeping failed"),
                }
            }
            let room = timing.concurrency.saturating_sub(running.len());
            if room > 0 {
                let leasing = async {
                    let mut conn = self.store.acquire().await?;
                    let leases = webhooks::lease(
                        &mut conn,
                        count(room),
                        count(timing.per_owner),
                        td(timing.lease),
                    )
                    .await?;
                    Ok::<_, CoreError>(leases)
                };
                match alongside(&mut running, leasing).await {
                    Ok(leases) => {
                        for lease in leases {
                            running.push(self.deliver_lease(client, lease));
                        }
                    }
                    Err(e) if running.is_empty() => return Err(e),
                    Err(e) => tracing::warn!(
                        error = %e,
                        "could not lease webhooks; finishing the deliveries under way"
                    ),
                }
            }
            let next = housekept.unwrap_or_else(tokio::time::Instant::now) + timing.sweep;
            tokio::select! {
                r = running.next() => match r {
                    None => return Ok(()),
                    Some(r) => finished(r),
                },
                () = tokio::time::sleep_until(next) => {}
            }
        }
    }

    /// Send a leased webhook's due deliveries in order, stopping at the
    /// first failure (the webhook then pauses).
    async fn deliver_lease(&self, client: &reqwest::Client, lease: Lease) -> Result<()> {
        let timing = self.webhooks.timing;
        let due = {
            let mut conn = self.store.acquire().await?;
            webhooks::due(&mut conn, lease.webhook_id, count(timing.batch)).await?
        };
        let mut failures = u32::try_from(lease.consecutive_failures).unwrap_or(0);
        let disable_reason = format!(
            "every delivery failed for {} hours",
            timing.disable_after.as_secs() / 3600
        );
        for d in due {
            let (status, outcome) = self.send(client, &lease, &d).await;
            let now = OffsetDateTime::now_utc();
            let attempts = u32::try_from(d.attempts).unwrap_or(0) + 1;
            let attempt = match &outcome {
                Ok(()) => Attempt {
                    delivery_id: d.id,
                    delivered: true,
                    status,
                    error: None,
                    retry_at: None,
                    pause_until: None,
                    disable: None,
                },
                Err(why) => {
                    failures = failures.saturating_add(1);
                    let last =
                        attempts >= timing.max_attempts || d.queued_at < now - td(timing.max_age);
                    Attempt {
                        delivery_id: d.id,
                        delivered: false,
                        status,
                        error: Some(why),
                        retry_at: (!last).then(|| now + td(retry_delay(&timing, attempts))),
                        pause_until: Some(now + td(pause(&timing, failures))),
                        disable: Some((&disable_reason, now - td(timing.disable_after))),
                    }
                }
            };
            let mut tx = self.store.begin().await?;
            let kept = webhooks::record_attempt(&mut tx, &lease, &attempt).await?;
            tx.commit().await?;
            if !kept {
                tracing::warn!(
                    webhook = %lease.webhook_id,
                    "webhook lease expired mid-delivery; another worker has it"
                );
                return Ok(());
            }
            if let Err(why) = &outcome {
                tracing::info!(
                    webhook = %lease.webhook_id, host = %host_of(&lease.url),
                    attempt = attempts, error = %why, "webhook delivery failed"
                );
                break;
            }
        }
        let mut conn = self.store.acquire().await?;
        webhooks::release(&mut conn, &lease).await?;
        Ok(())
    }

    /// Send one delivery. Returns the HTTP status (if any) and whether it
    /// counts as delivered.
    async fn send(
        &self,
        client: &reqwest::Client,
        lease: &Lease,
        due: &Due,
    ) -> (Option<i32>, std::result::Result<(), String>) {
        // Checked again here: the hub's policy may have changed since the
        // webhook was saved, and IP literals skip the resolver.
        let url = match parse_target(&lease.url, self.webhooks.targets) {
            Ok(url) => url,
            Err(e) => return (None, Err(clip(e.to_string()))),
        };
        let event = WebhookEvent {
            id: due.event_id,
            event_type: due.event_type.clone(),
            timestamp: rfc3339(due.event_at),
            hub_id: self.identity.to_string(),
            data: due.payload.clone(),
        };
        let body = match serde_json::to_vec(&event) {
            Ok(b) => b,
            Err(e) => return (None, Err(clip(e.to_string()))),
        };
        let now = OffsetDateTime::now_utc();
        let ts = now.unix_timestamp();
        let id = due.event_id.to_string();
        let mut signature = self
            .webhook_secret(lease.webhook_id, lease.secret_version)
            .sign(&id, ts, &body);
        if lease.secret_version > 1 && lease.previous_secret_until.is_some_and(|t| t > now) {
            signature.push(' ');
            signature.push_str(
                &self
                    .webhook_secret(lease.webhook_id, lease.secret_version - 1)
                    .sign(&id, ts, &body),
            );
        }
        let sent = client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("webhook-id", &id)
            .header("webhook-timestamp", ts.to_string())
            .header("webhook-signature", signature)
            .body(body)
            .send()
            .await;
        let mut res = match sent {
            Ok(res) => res,
            Err(e) => return (None, Err(describe(e))),
        };
        let status = res.status();
        // Read a little of the body so the exchange completes, no more.
        let mut read = 0;
        while read < MAX_RESPONSE {
            match res.chunk().await {
                Ok(Some(chunk)) => read += chunk.len(),
                _ => break,
            }
        }
        let code = Some(i32::from(status.as_u16()));
        if status.is_success() {
            (code, Ok(()))
        } else if status.is_redirection() {
            (
                code,
                Err(format!(
                    "status {}: redirects are not followed",
                    status.as_u16()
                )),
            )
        } else {
            (code, Err(format!("status {}", status.as_u16())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_back_off_with_jitter_up_to_the_cap() {
        let t = WebhookTiming::default();
        for attempts in 1..=t.max_attempts {
            let full = doubled(t.retry_base, t.retry_max, attempts - 1);
            for _ in 0..20 {
                let d = retry_delay(&t, attempts);
                assert!(d >= full / 2 && d <= full, "{attempts}: {d:?} vs {full:?}");
            }
        }
        assert_eq!(doubled(t.retry_base, t.retry_max, 0), t.retry_base);
        assert_eq!(doubled(t.retry_base, t.retry_max, 40), t.retry_max);
        // Twelve attempts span hours, not minutes or days.
        let total: Duration = (1..t.max_attempts)
            .map(|a| doubled(t.retry_base, t.retry_max, a - 1))
            .sum();
        assert!(
            total > Duration::from_hours(10) && total < Duration::from_hours(24),
            "{total:?}"
        );
        assert_eq!(pause(&t, 1), t.pause_base);
        assert_eq!(pause(&t, 50), t.pause_max);
    }
}
