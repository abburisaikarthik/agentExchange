//! Webhooks (ADR-0024): the owner's settings, the address guard that keeps
//! deliveries off private networks, and the delivery worker.
//!
//! Events reach `events_outbox` in the transaction that caused them. The
//! worker ([`Hub::run_webhooks`]) fans them out to the subscribed
//! webhooks, then leases webhooks with due deliveries and sends each one's
//! events in order, signed the Standard Webhooks way, retrying failures
//! with backoff.

use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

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

use crate::{CoreError, Hub, OwnerCaller, Result, events};

/// The Postgres channel new events are announced on.
const EVENTS_CHANNEL: &str = "ax_events";
/// Outbox events fanned out per transaction.
const DISPATCH_BATCH: i64 = 500;
/// Response bytes read (and thrown away) from a receiver.
const MAX_RESPONSE: usize = 4 << 10;
/// Test events that may wait for one webhook at once.
pub const MAX_PENDING_TESTS: i64 = 10;
/// Longest stored error.
const MAX_ERROR: usize = 500;
/// How long a name may take to resolve when a webhook is saved.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Where webhooks may point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WebhookTargets {
    /// `https://` URLs whose host resolves only to public addresses.
    #[default]
    Public,
    /// Also plain `http://`, and loopback addresses, for development and
    /// tests. Every other refused address stays refused.
    AllowLoopback,
}

impl WebhookTargets {
    const fn loopback_ok(self) -> bool {
        matches!(self, Self::AllowLoopback)
    }
}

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

// ---------------------------------------------------------------------
// The address guard.

/// Why `ip` can't receive webhooks, or `None` if it can: only public
/// unicast addresses can (and loopback ones with
/// [`WebhookTargets::AllowLoopback`]). IPv4 addresses inside IPv6 ones
/// (mapped, compatible, NAT64, 6to4) are judged as IPv4.
#[must_use]
pub fn refused_address(ip: IpAddr, targets: WebhookTargets) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => refused_v4(v4, targets.loopback_ok()),
        IpAddr::V6(v6) => refused_v6(v6, targets.loopback_ok()),
    }
}

fn refused_v4(ip: Ipv4Addr, loopback_ok: bool) -> Option<&'static str> {
    let [a, b, c, _] = ip.octets();
    Some(match (a, b, c) {
        (127, ..) if loopback_ok => return None,
        (127, ..) => "a loopback address",
        (0, ..) => "an unspecified address",
        (10, ..) | (172, 16..=31, _) | (192, 168, _) => "a private address",
        (100, 64..=127, _) => "a shared (carrier-grade NAT) address",
        (169, 254, _) => "a link-local address (where cloud metadata services live)",
        (192, 0, 0) | (192, 88, 99) => "a special-purpose address",
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => "a documentation address",
        (198, 18..=19, _) => "a benchmarking address",
        (224..=239, ..) => "a multicast address",
        (240..=255, ..) => "a reserved or broadcast address",
        _ => return None,
    })
}

fn refused_v6(ip: Ipv6Addr, loopback_ok: bool) -> Option<&'static str> {
    let seg = ip.segments();
    let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    if ip.is_loopback() {
        return (!loopback_ok).then_some("a loopback address");
    }
    if ip.is_unspecified() {
        return Some("an unspecified address");
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return refused_v4(v4, loopback_ok);
    }
    // IPv4-compatible (::a.b.c.d) and NAT64 (64:ff9b::a.b.c.d).
    if seg[..6] == [0; 6] || seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return refused_v4(embedded(seg[6], seg[7]), loopback_ok);
    }
    // 6to4 (2002:a.b.c.d::/48).
    if seg[0] == 0x2002 {
        return refused_v4(embedded(seg[1], seg[2]), loopback_ok);
    }
    // Everything outside 2000::/3: unique-local, link-local, site-local,
    // multicast, discard, local-use NAT64, and the rest.
    if seg[0] & 0xe000 != 0x2000 {
        return Some("not a global unicast address");
    }
    Some(match (seg[0], seg[1]) {
        // 2001::/23: Teredo, ORCHID, and other special-purpose blocks.
        (0x2001, 0..=0x01ff) => "a special-purpose address",
        (0x2001, 0x0db8) | (0x3fff, 0..=0x0fff) => "a documentation address",
        _ => return None,
    })
}

/// Every address must be acceptable: a name that resolves to a public
/// address and a private one is refused, so the connection can't land on
/// the private one.
fn check_addresses(
    addrs: &[SocketAddr],
    targets: WebhookTargets,
) -> std::result::Result<(), String> {
    if addrs.is_empty() {
        return Err("resolves to no address".to_owned());
    }
    for a in addrs {
        if let Some(why) = refused_address(a.ip(), targets) {
            return Err(format!("resolves to {}, {why}", a.ip()));
        }
    }
    Ok(())
}

/// The host of `url` if it is an IP address. Such hosts skip the
/// resolver, so they are checked directly.
fn literal_ip(url: &Url) -> Option<IpAddr> {
    url.host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

/// The host of a webhook URL, as logs and audit entries show it (paths
/// and queries of webhook URLs are often secrets).
fn host_of(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "(unparsable URL)".to_owned())
}

/// Check a URL's form: `https://` (or `http://` with loopback allowed),
/// a host, no user info, at most [`MAX_WEBHOOK_URL`] characters.
fn parse_target(raw: &str, targets: WebhookTargets) -> Result<Url> {
    let bad = |why: String| CoreError::BadRequest(format!("webhook URL: {why}"));
    if raw.len() > MAX_WEBHOOK_URL {
        return Err(bad(format!("longer than {MAX_WEBHOOK_URL} characters")));
    }
    let url = Url::parse(raw.trim()).map_err(|e| bad(e.to_string()))?;
    match (url.scheme(), targets) {
        ("https", _) | ("http", WebhookTargets::AllowLoopback) => {}
        _ => return Err(bad("must start with https://".to_owned())),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("must not contain a user name or password".to_owned()));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(bad("has no host".to_owned()));
    }
    if let Some(ip) = literal_ip(&url)
        && let Some(why) = refused_address(ip, targets)
    {
        return Err(bad(format!("{ip} is {why}")));
    }
    Ok(url)
}

/// Check where a URL's host resolves now, so the owner hears about a
/// refused target when saving it rather than from failed deliveries.
async fn check_resolves(url: &Url, targets: WebhookTargets) -> Result<()> {
    if literal_ip(url).is_some() {
        return Ok(());
    }
    let host = url.host_str().unwrap_or_default();
    let port = url.port_or_known_default().unwrap_or(443);
    let bad = |why: String| CoreError::BadRequest(format!("webhook URL: {host} {why}"));
    let addrs: Vec<SocketAddr> =
        match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(addrs)) => addrs.collect(),
            Ok(Err(e)) => return Err(bad(format!("does not resolve ({e})"))),
            Err(_) => return Err(bad("took too long to resolve".to_owned())),
        };
    check_addresses(&addrs, targets).map_err(bad)
}

/// A resolver that refuses names resolving to refused addresses. The
/// connection then goes to the addresses it checked, so a name can't be
/// re-pointed (DNS rebinding) between the check and the connection.
#[derive(Debug, Clone, Copy)]
struct GuardedResolver(WebhookTargets);

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let targets = self.0;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            check_addresses(&addrs, targets).map_err(|why| format!("{host} {why}"))?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The client deliveries go through: the guarded resolver, no redirects,
/// no proxy (a proxy would resolve names out of the guard's reach), and
/// the timeouts.
fn http_client(targets: WebhookTargets, timing: WebhookTiming) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(targets == WebhookTargets::Public)
        .connect_timeout(timing.connect_timeout)
        .timeout(timing.request_timeout)
        .dns_resolver(GuardedResolver(targets))
        .user_agent(concat!(
            "agentExchange-webhooks/",
            env!("CARGO_PKG_VERSION")
        ))
        .build()
}

/// A delivery error without the URL (webhook URLs can be secrets).
fn describe(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut msg = if e.is_timeout() {
        "timed out".to_owned()
    } else if e.is_connect() {
        "could not connect".to_owned()
    } else {
        e.to_string()
    };
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        let s_msg = s.to_string();
        if !msg.ends_with(&s_msg) {
            msg.push_str(": ");
            msg.push_str(&s_msg);
        }
        source = s.source();
    }
    clip(msg)
}

fn clip(mut s: String) -> String {
    if s.len() > MAX_ERROR {
        let mut end = MAX_ERROR - 3;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("...");
    }
    s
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
    fn only_public_unicast_addresses_receive_webhooks() {
        let public = WebhookTargets::Public;
        for ok in [
            "93.184.215.14",
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "2a00:1450:4001:80b::200e",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            let ip: IpAddr = ok.parse().unwrap();
            assert_eq!(refused_address(ip, public), None, "{ok}");
        }
        for (bad, why) in [
            ("127.0.0.1", "loopback"),
            ("127.255.0.9", "loopback"),
            ("0.0.0.0", "unspecified"),
            ("10.1.2.3", "private"),
            ("172.16.0.1", "private"),
            ("172.31.255.255", "private"),
            ("192.168.1.1", "private"),
            ("100.64.0.1", "shared"),
            ("100.127.255.255", "shared"),
            ("169.254.169.254", "link-local"),
            ("192.0.0.170", "special-purpose"),
            ("192.0.2.1", "documentation"),
            ("198.51.100.7", "documentation"),
            ("203.0.113.9", "documentation"),
            ("198.18.0.1", "benchmarking"),
            ("224.0.0.1", "multicast"),
            ("239.255.255.250", "multicast"),
            ("240.0.0.1", "reserved"),
            ("255.255.255.255", "broadcast"),
            ("::1", "loopback"),
            ("::", "unspecified"),
            ("::ffff:127.0.0.1", "loopback"),
            ("::ffff:169.254.169.254", "link-local"),
            ("::ffff:10.0.0.1", "private"),
            ("::10.0.0.1", "private"),
            ("64:ff9b::a9fe:a9fe", "link-local"),
            ("64:ff9b:1::1", "global unicast"),
            ("2002:a00:1::1", "private"),
            ("2002:7f00:1::1", "loopback"),
            ("fc00::1", "global unicast"),
            ("fd12:3456::1", "global unicast"),
            ("fe80::1", "global unicast"),
            ("fec0::1", "global unicast"),
            ("ff02::1", "global unicast"),
            ("100::1", "global unicast"),
            ("2001::1", "special-purpose"),
            ("2001:10::1", "special-purpose"),
            ("2001:db8::1", "documentation"),
            ("3fff::1", "documentation"),
            ("5f00::1", "global unicast"),
            ("::ffff:0:a00:1", "global unicast"),
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            let got = refused_address(ip, public);
            assert!(got.is_some_and(|g| g.contains(why)), "{bad}: {got:?}");
        }
        // Loopback, and only loopback, opens up for development.
        let dev = WebhookTargets::AllowLoopback;
        for ok in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(refused_address(ok.parse().unwrap(), dev), None, "{ok}");
        }
        for bad in ["10.0.0.1", "169.254.169.254", "fd00::1", "0.0.0.0"] {
            assert!(
                refused_address(bad.parse().unwrap(), dev).is_some(),
                "{bad}"
            );
        }
    }

    #[test]
    fn webhook_urls_are_https_without_user_info_or_refused_literals() {
        let public = WebhookTargets::Public;
        parse_target("https://hooks.example.com/x?token=1", public).unwrap();
        for (bad, why) in [
            ("http://hooks.example.com/x", "https://"),
            ("ftp://hooks.example.com/x", "https://"),
            ("https://user:pw@hooks.example.com/", "user name"),
            ("https://user@hooks.example.com/", "user name"),
            ("https://127.0.0.1/", "loopback"),
            ("https://[::1]:8443/", "loopback"),
            ("https://169.254.169.254/latest/meta-data", "link-local"),
            ("https://0x7f.1/", "loopback"),
            ("https://2130706433/", "loopback"),
            ("https://[::ffff:a9fe:a9fe]/", "link-local"),
            ("not a url", "webhook URL"),
        ] {
            let err = parse_target(bad, public).unwrap_err().to_string();
            assert!(err.contains(why), "{bad}: {err}");
        }
        let long = format!("https://hooks.example.com/{}", "a".repeat(MAX_WEBHOOK_URL));
        assert!(parse_target(&long, public).is_err());
        let dev = WebhookTargets::AllowLoopback;
        parse_target("http://127.0.0.1:9/hook", dev).unwrap();
        assert!(parse_target("http://10.0.0.1/hook", dev).is_err());
    }

    #[test]
    fn names_resolving_to_any_refused_address_are_refused() {
        let addrs: Vec<SocketAddr> = vec![
            "93.184.215.14:443".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        ];
        let err = check_addresses(&addrs, WebhookTargets::Public).unwrap_err();
        assert!(err.contains("10.0.0.1") && err.contains("private"), "{err}");
        assert!(check_addresses(&[], WebhookTargets::Public).is_err());
        check_addresses(&addrs[..1], WebhookTargets::Public).unwrap();
    }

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

    #[test]
    fn delivery_errors_never_carry_the_url() {
        assert_eq!(
            host_of("https://hooks.example.com/services/T0/B0/XYZ"),
            "hooks.example.com"
        );
        assert_eq!(clip("x".repeat(600)).len(), MAX_ERROR);
    }
}
