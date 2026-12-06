//! Federation protocol `fed/v1` (ADR-0018, ADR-0028): peers, the feed,
//! signed requests between hubs, and pulling.
//!
//! - **Peers** are per owner. Adding one pins the keys its
//!   `/.well-known/agentexchange` lists, after checking the hub ID the
//!   owner gave is the fingerprint of its identity key. Requests and
//!   revisions from the peer verify only against pinned keys.
//! - **The feed** ([`Federation::feed`]) serves a peer the revisions this
//!   hub created in the spaces the peer may read: the owner's public ones
//!   by default, or the public and team ones the owner listed, never
//!   private ones; only licenses that allow redistribution.
//! - **Requests** between hubs are signed with RFC 9421 HTTP Message
//!   Signatures ([`httpsig`]) and checked by [`Federation::authenticate`].
//! - **Pulling** ([`Federation::run`], [`Federation::pull_now`]) reads a
//!   peer's feed, verifies every revision against the pinned keys, and
//!   imports it with the import pipeline of `ax_core::transfer`: schema,
//!   re-scan, and hold anything this hub's scanner flags.
//!
//! Outbound requests go through the SSRF guard of `ax_core::net`.

pub mod httpsig;

pub use reqwest::Url;

use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    sync::Arc,
    time::Duration,
};

use ax_api::{
    CreatePeer, FEED_DEFAULT_LIMIT, FEED_MAX_LIMIT, FEED_MAX_PAGE_BYTES, FEED_PATH, FeedPage,
    FeedQuery, ImportRejection, ImportSummary, MAX_PEERS, PeerView, PullState, PullSummary,
    UpdatePeer, WellKnown,
    fed::{MAX_PEER_DESCRIPTION, MAX_PEER_URL, MAX_SHARED_SPACES},
    transfer::{MAX_HEADER_KEYS, MAX_LISTED_REJECTIONS},
};
use ax_core::{
    CoreError, Hub, Incoming, OutboundTargets, OwnerCaller, Result, TrustedKeys, events,
    net::{self, clip, describe, host_of},
    parse_published_key,
    transfer::published_key,
    verify_revision,
};
use ax_crypto::{HubId, KeyId};
use ax_schema::{KindName, License, Timestamp};
use ax_store::{
    StoreError,
    audit::{self, ActorKind, NewEntry},
    federation::{self, NewPeer, Peer, PeerUpdate, PullLease, PullOutcome},
    identity::{self, HubKey, Space, Visibility},
    outbox::{self, NewEvent},
    signals,
    sqlx::PgConnection,
};
use reqwest::{StatusCode, header};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::time::Instant;
use uuid::Uuid;

/// Largest `/.well-known/agentexchange` document read from a peer.
const MAX_WELL_KNOWN: usize = 1 << 20;
/// Largest feed page read from a peer: its items' cap plus room for the
/// JSON around them.
const MAX_FEED_RESPONSE: usize = FEED_MAX_PAGE_BYTES * 2;
/// Longest feed cursor accepted from a peer.
const MAX_CURSOR: usize = 200;
/// Pages read in one pull the owner asked for (the rest is left to the
/// worker, so the request ends well inside the hub's time limit).
const OWNER_PULL_PAGES: usize = 5;

/// Pull timing and limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PullTiming {
    /// How often a peer is pulled once its feed is read to the end.
    pub interval: Duration,
    /// First wait after a failed pull; it doubles per failure in a row.
    pub retry_base: Duration,
    /// Longest wait after failures.
    pub retry_max: Duration,
    /// Connecting to a peer.
    pub connect_timeout: Duration,
    /// One request to a peer, response included.
    pub request_timeout: Duration,
    /// A worker's lease on a peer; longer than a pull takes.
    pub lease: Duration,
    /// How often the worker looks for due peers.
    pub sweep: Duration,
    /// Peers pulled at once by one worker.
    pub concurrency: usize,
    /// Peers of one owner pulled at once across the hub.
    pub per_owner: usize,
    /// Feed pages read per pull by the worker.
    pub pages: usize,
    /// Items asked for per page.
    pub page_limit: usize,
    /// How long an owner's pull now may read before it stops (between
    /// pages, or cutting a slow page short), well inside the hub's request
    /// timeout. The worker reads the rest.
    pub owner_pull: Duration,
}

impl Default for PullTiming {
    fn default() -> Self {
        Self {
            interval: Duration::from_mins(5),
            retry_base: Duration::from_mins(1),
            retry_max: Duration::from_hours(1),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
            lease: Duration::from_mins(15),
            sweep: Duration::from_secs(15),
            concurrency: 4,
            per_owner: 2,
            pages: 20,
            page_limit: FEED_DEFAULT_LIMIT,
            owner_pull: Duration::from_secs(20),
        }
    }
}

/// Why a peer's request was refused.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// No valid signature by a pinned key of an enabled peer (401).
    #[error("{0}")]
    Unauthorized(String),
    /// Something else went wrong.
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl From<StoreError> for AuthError {
    fn from(e: StoreError) -> Self {
        Self::Core(e.into())
    }
}

/// A peer whose request verified: every enabled peer entry (one per owner
/// who added the hub) for the hub the request names that pinned the key it
/// signed with.
#[derive(Debug, Clone)]
pub struct PeerCaller {
    /// The peer's hub ID, as the signature's `tag` names it.
    pub hub_id: String,
    /// The key it signed with.
    pub key_id: String,
    entries: Vec<Peer>,
}

/// The federation service over a hub.
pub struct Federation {
    hub: Arc<Hub>,
    targets: OutboundTargets,
    timing: PullTiming,
    client: reqwest::Client,
}

impl std::fmt::Debug for Federation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Federation")
            .field("hub_id", self.hub.hub_id())
            .field("targets", &self.targets)
            .finish_non_exhaustive()
    }
}

fn rfc3339(t: OffsetDateTime) -> String {
    Timestamp::from_datetime(t).to_string()
}

fn td(d: Duration) -> time::Duration {
    time::Duration::try_from(d).unwrap_or(time::Duration::MAX)
}

fn bad(m: impl Into<String>) -> CoreError {
    CoreError::BadRequest(m.into())
}

/// `c_` and the feed position in hex.
fn encode_cursor(seq: i64) -> String {
    format!("c_{seq:x}")
}

fn decode_cursor(c: &str) -> Result<i64> {
    c.strip_prefix("c_")
        .filter(|h| !h.is_empty() && h.len() <= 16)
        .and_then(|h| i64::from_str_radix(h, 16).ok())
        .filter(|n| *n >= 0)
        .ok_or_else(|| bad(format!("{c:?} is not a cursor this hub issued")))
}

/// Whether a feed cursor from a peer is fit to store and send back.
fn plausible_cursor(c: &str) -> bool {
    !c.is_empty() && c.len() <= MAX_CURSOR && c.bytes().all(|b| b.is_ascii_graphic())
}

/// Check a peer URL: the guard's form checks, and a bare origin (the
/// hub's endpoints hang off it).
fn peer_url(raw: &str, targets: OutboundTargets) -> Result<Url> {
    let url = net::parse_target(raw, targets, "peer URL", MAX_PEER_URL)?;
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(bad(
            "peer URL: give the hub's origin only, like https://hub.example",
        ));
    }
    Ok(url)
}

fn check_trust(t: f32) -> Result<f32> {
    if t.is_finite() && (0.0..=1.0).contains(&t) {
        Ok(t)
    } else {
        Err(bad("trust is a number from 0 to 1"))
    }
}

fn check_description(d: &str) -> Result<()> {
    if d.chars().count() > MAX_PEER_DESCRIPTION || d.chars().any(char::is_control) {
        return Err(bad(format!(
            "a description is at most {MAX_PEER_DESCRIPTION} characters, without control characters"
        )));
    }
    Ok(())
}

/// The keys a peer's identity document lists, checked: its hub ID must be
/// `expected`, and one of its keys the identity key (its fingerprint).
fn keys_of(doc: &WellKnown, expected: &HubId) -> std::result::Result<Vec<HubKey>, String> {
    if doc.hub_id != expected.as_str() {
        return Err(format!(
            "the hub there is {:?}, not {expected}",
            clip(doc.hub_id.clone())
        ));
    }
    if doc.keys.len() > MAX_HEADER_KEYS {
        return Err(format!("it lists more than {MAX_HEADER_KEYS} keys"));
    }
    let keys = doc
        .keys
        .iter()
        .map(parse_published_key)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if !keys.iter().any(|k| &k.public_key.hub_id() == expected) {
        return Err(format!("none of its keys is {expected}'s identity key"));
    }
    Ok(keys)
}

/// Read a response body, refusing more than `max` bytes.
async fn read_capped(
    mut res: reqwest::Response,
    max: usize,
) -> std::result::Result<Vec<u8>, String> {
    if res.content_length().is_some_and(|n| n > max as u64) {
        return Err(format!("the response is larger than {max} bytes"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(describe)? {
        if body.len() + chunk.len() > max {
            return Err(format!("the response is larger than {max} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The detail of an error response, short and escaped of nothing: it is
/// only logged and stored for the owner.
fn error_detail(status: StatusCode, body: &[u8]) -> String {
    let detail = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("detail").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default();
    let mut msg = format!("the peer answered {}", status.as_u16());
    if !detail.is_empty() {
        msg.push_str(": ");
        msg.push_str(&detail);
    }
    clip(msg)
}

/// Sums of several import summaries.
fn merge(into: &mut ImportSummary, page: ImportSummary, offset: usize) {
    into.imported += page.imported;
    into.held += page.held;
    into.skipped += page.skipped;
    into.rejected += page.rejected;
    for mut r in page.rejections {
        if into.rejections.len() < MAX_LISTED_REJECTIONS {
            r.line += offset;
            into.rejections.push(r);
        }
    }
    into.held_records.extend(page.held_records);
}

/// What one pull did, and why it stopped.
struct Pulled {
    summary: PullSummary,
    /// The cursor to store (already stored page by page).
    cursor: Option<String>,
}

/// Whether `k` may sign a request created at `created` (whole seconds,
/// within [`httpsig::MAX_SKEW_SECS`] of `now`). The start of validity
/// allows the same skew, as `created` has no fraction and clocks differ;
/// a revocation counts from the moment it is known here.
fn may_sign_request(k: &HubKey, created: OffsetDateTime, now: OffsetDateTime) -> bool {
    let skew = time::Duration::seconds(httpsig::MAX_SKEW_SECS);
    k.valid_from <= created + skew
        && k.valid_to.is_none_or(|end| created <= end)
        && k.revoked_at.is_none_or(|r| created < r && now < r)
}

/// A feed page, verified against the pinned keys.
struct Checked {
    incoming: Vec<Incoming>,
    refused: Vec<ImportRejection>,
    /// Key IDs that signed items and aren't pinned.
    unpinned: BTreeSet<String>,
}

/// Verify each item of a page; `position` is the items' offset in the
/// pull (a refusal's `line` is 1-based).
fn check_page(items: Vec<Value>, position: usize, trusted: &TrustedKeys) -> Checked {
    let mut out = Checked {
        incoming: Vec::with_capacity(items.len()),
        refused: Vec::new(),
        unpinned: BTreeSet::new(),
    };
    for (i, raw) in items.into_iter().enumerate() {
        let line = position + i + 1;
        match verify_revision(&raw, trusted) {
            Ok(envelope) => out.incoming.push(Incoming {
                line,
                raw,
                envelope,
            }),
            Err(why) => {
                let key = raw
                    .pointer("/signature/key_id")
                    .and_then(Value::as_str)
                    .and_then(|k| k.parse::<KeyId>().ok());
                if why.code == "unknown_key"
                    && let Some(k) = key.filter(|k| !trusted.knows(k))
                {
                    out.unpinned.insert(k.to_string());
                }
                out.refused.push(ImportRejection {
                    line,
                    id: raw
                        .get("id")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse().ok()),
                    rev: raw
                        .get("rev")
                        .and_then(Value::as_u64)
                        .and_then(|r| u32::try_from(r).ok()),
                    code: why.code.to_owned(),
                    reason: why.reason,
                });
            }
        }
    }
    out
}

impl Federation {
    /// Federation over `hub`, reaching peers within `targets`.
    ///
    /// # Errors
    /// [`CoreError::Internal`] if the HTTP client can't be built.
    pub fn new(hub: Arc<Hub>, targets: OutboundTargets, timing: PullTiming) -> Result<Self> {
        let client = net::guarded_client(
            targets,
            timing.connect_timeout,
            timing.request_timeout,
            concat!("agentExchange-federation/", env!("CARGO_PKG_VERSION")),
        )
        .map_err(|e| CoreError::Internal(e.to_string()))?;
        Ok(Self {
            hub,
            targets,
            timing,
            client,
        })
    }

    /// The hub.
    #[must_use]
    pub const fn hub(&self) -> &Arc<Hub> {
        &self.hub
    }

    // -----------------------------------------------------------------
    // The owner's peers.

    async fn space_names(
        &self,
        conn: &mut PgConnection,
        owner: Uuid,
    ) -> Result<HashMap<Uuid, Space>> {
        Ok(identity::spaces_of(conn, owner)
            .await?
            .into_iter()
            .map(|s| (s.id, s))
            .collect())
    }

    async fn view(&self, conn: &mut PgConnection, p: &Peer) -> Result<PeerView> {
        let spaces = self.space_names(conn, p.owner_id).await?;
        let name = |id: &Uuid| spaces.get(id).map(|s| s.name.clone());
        let keys = federation::keys(conn, p).await?;
        Ok(PeerView {
            id: p.id,
            hub_id: p.hub_id.clone(),
            url: p.url.clone(),
            description: p.description.clone(),
            enabled: p.enabled,
            shared_spaces: p
                .shared_spaces
                .as_ref()
                .map(|ids| ids.iter().filter_map(name).collect()),
            trust: p.trust,
            keys: keys.iter().map(published_key).collect(),
            pull: PullState {
                space: p.pull_space_id.as_ref().and_then(name),
                started: p.pull_cursor.is_some(),
                last_pull_at: p.last_pull_at.map(rfc3339),
                last_error: p.last_pull_error.clone(),
                consecutive_failures: u32::try_from(p.consecutive_failures).unwrap_or(0),
                next_pull_at: p.pull_space_id.map(|_| rfc3339(p.next_pull_at)),
            },
            created_at: rfc3339(p.created_at),
            updated_at: rfc3339(p.updated_at),
        })
    }

    /// The owner's spaces named `names`, for a peer to read: they must be
    /// the owner's, and not private.
    fn shared_ids(spaces: &HashMap<Uuid, Space>, names: &[String]) -> Result<Vec<Uuid>> {
        if names.len() > MAX_SHARED_SPACES {
            return Err(bad(format!(
                "a peer can be given at most {MAX_SHARED_SPACES} spaces"
            )));
        }
        let mut ids = BTreeSet::new();
        for n in names {
            let s = spaces
                .values()
                .find(|s| &s.name == n)
                .ok_or_else(|| CoreError::NotFound(format!("space {n}")))?;
            if s.visibility == Visibility::Private {
                return Err(bad(format!(
                    "space {n} is private, and private spaces never leave this hub"
                )));
            }
            ids.insert(s.id);
        }
        Ok(ids.into_iter().collect())
    }

    fn pull_id(spaces: &HashMap<Uuid, Space>, name: &str) -> Result<Uuid> {
        spaces
            .values()
            .find(|s| s.name == name)
            .map(|s| s.id)
            .ok_or_else(|| CoreError::NotFound(format!("space {name}")))
    }

    /// Fetch and check a peer's identity document: its keys, if the hub
    /// there is `hub`.
    async fn fetch_keys(
        &self,
        base: &Url,
        hub: &HubId,
    ) -> std::result::Result<Vec<HubKey>, String> {
        let url = base
            .join("/.well-known/agentexchange")
            .map_err(|e| e.to_string())?;
        // Checked again: the URL may be from the database, and IP literals
        // skip the resolver.
        net::parse_target(url.as_str(), self.targets, "peer URL", MAX_PEER_URL)
            .map_err(|e| e.to_string())?;
        let res = self
            .client
            .get(url)
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(describe)?;
        let status = res.status();
        let body = read_capped(res, MAX_WELL_KNOWN).await?;
        if status != StatusCode::OK {
            return Err(error_detail(status, &body));
        }
        let doc: WellKnown = serde_json::from_slice(&body)
            .map_err(|e| clip(format!("its /.well-known/agentexchange is not valid: {e}")))?;
        keys_of(&doc, hub)
    }

    async fn audit(
        &self,
        conn: &mut PgConnection,
        owner: &OwnerCaller,
        action: &str,
        peer: Uuid,
        detail: &Value,
    ) -> Result<()> {
        audit::append(
            conn,
            NewEntry {
                actor_kind: ActorKind::Owner,
                actor_id: &owner.owner.id.to_string(),
                action,
                target: Some(&peer.to_string()),
                detail,
            },
        )
        .await?;
        Ok(())
    }

    /// After a change to `hub`'s peer entries (in `conn`'s transaction),
    /// move the records of spaces it can read now but couldn't `before` to
    /// the end of the feed: the feed is one sequence for the whole hub, so
    /// a peer whose cursor passed them would otherwise never get them.
    /// Returns how many feed rows moved.
    async fn requeue_widened(
        &self,
        conn: &mut PgConnection,
        hub: &str,
        before: &[Uuid],
    ) -> Result<u64> {
        let gained: Vec<Uuid> = federation::hub_spaces(conn, hub)
            .await?
            .into_iter()
            .filter(|s| !before.contains(s))
            .collect();
        Ok(federation::requeue_spaces(conn, self.hub.hub_id().as_str(), &gained).await?)
    }

    /// The owner's peers.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn peers(&self, owner: &OwnerCaller) -> Result<Vec<PeerView>> {
        let mut conn = self.hub.store().acquire().await?;
        let mut out = Vec::new();
        for p in federation::list(&mut conn, owner.owner.id).await? {
            out.push(self.view(&mut conn, &p).await?);
        }
        Ok(out)
    }

    /// One of the owner's peers.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such peer.
    pub async fn peer(&self, owner: &OwnerCaller, id: Uuid) -> Result<PeerView> {
        let mut conn = self.hub.store().acquire().await?;
        let p = federation::get(&mut conn, owner.owner.id, id).await?;
        self.view(&mut conn, &p).await
    }

    /// Add a peer: check its URL against the guard, read its identity
    /// document there, check the hub ID, and pin its keys.
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] for a refused URL, a bad setting, or a
    /// hub there that isn't `hub_id`; [`CoreError::NotFound`] for an
    /// unknown space; [`CoreError::Conflict`] if the owner already peers
    /// with the hub or has [`MAX_PEERS`] peers; `reauth_required` for a
    /// browser session whose passkey check is stale.
    pub async fn create_peer(&self, owner: &OwnerCaller, req: CreatePeer) -> Result<PeerView> {
        // From a browser, peer changes need a recent passkey check (ADR-0025).
        owner.require_fresh()?;
        let hub: HubId = req
            .hub_id
            .trim()
            .parse()
            .map_err(|_| bad("hub_id is not a hub ID (h_…)"))?;
        if &hub == self.hub.hub_id() {
            return Err(bad("a hub can't peer with itself"));
        }
        check_description(&req.description)?;
        let trust = check_trust(req.trust.unwrap_or(1.0))?;
        let url = peer_url(&req.url, self.targets)?;
        net::check_resolves(&url, self.targets, "peer URL").await?;
        let (shared, pull) = {
            let mut conn = self.hub.store().acquire().await?;
            let spaces = self.space_names(&mut conn, owner.owner.id).await?;
            let shared = req
                .shared_spaces
                .as_deref()
                .map(|n| Self::shared_ids(&spaces, n))
                .transpose()?;
            let pull = req
                .pull_space
                .as_deref()
                .map(|n| Self::pull_id(&spaces, n))
                .transpose()?;
            (shared, pull)
        };
        let keys = self
            .fetch_keys(&url, &hub)
            .await
            .map_err(|why| bad(format!("peer {}: {why}", host_of(url.as_str()))))?;
        let url_text = url.origin().ascii_serialization();
        let mut tx = self.hub.store().begin().await?;
        let before = federation::hub_spaces(&mut tx, hub.as_str()).await?;
        let created = federation::create(
            &mut tx,
            NewPeer {
                id: Uuid::now_v7(),
                owner_id: owner.owner.id,
                hub_id: hub.as_str(),
                url: &url_text,
                description: &req.description,
                shared_spaces: shared.as_deref(),
                pull_space_id: pull,
                trust,
            },
            &keys,
            i64::try_from(MAX_PEERS).unwrap_or(i64::MAX),
        )
        .await
        .map_err(|e| match e {
            StoreError::Conflict { constraint } if constraint == "peers_per_owner" => {
                CoreError::Conflict(format!("you already have {MAX_PEERS} peers"))
            }
            StoreError::Conflict { .. } => {
                CoreError::Conflict(format!("{hub} is already one of your peers"))
            }
            e => e.into(),
        })?;
        let key_ids: Vec<String> = keys.iter().map(|k| k.key_id.to_string()).collect();
        self.audit(
            &mut tx,
            owner,
            events::audit::PEER_ADDED,
            created.id,
            &json!({
                "hub": hub.as_str(),
                "host": host_of(&url_text),
                "keys": key_ids,
                "shared_spaces": shared,
                "pull_space": pull,
                "trust": trust,
            }),
        )
        .await?;
        let view = self.view(&mut tx, &created).await?;
        self.requeue_widened(&mut tx, hub.as_str(), &before).await?;
        tx.commit().await?;
        Ok(view)
    }

    /// Change a peer. A new trust re-weights the outcome reports already
    /// imported from it.
    ///
    /// # Errors
    /// As [`Federation::create_peer`], and [`CoreError::NotFound`] for an
    /// unknown peer.
    pub async fn update_peer(
        &self,
        owner: &OwnerCaller,
        id: Uuid,
        req: UpdatePeer,
    ) -> Result<PeerView> {
        // From a browser, peer changes need a recent passkey check (ADR-0025).
        owner.require_fresh()?;
        if let Some(d) = &req.description {
            check_description(d)?;
        }
        let trust = req.trust.map(check_trust).transpose()?;
        let url = match &req.url {
            Some(raw) => {
                let url = peer_url(raw, self.targets)?;
                net::check_resolves(&url, self.targets, "peer URL").await?;
                Some(url.origin().ascii_serialization())
            }
            None => None,
        };
        let mut tx = self.hub.store().begin().await?;
        let before = federation::get(&mut tx, owner.owner.id, id).await?;
        let readable = federation::hub_spaces(&mut tx, &before.hub_id).await?;
        let spaces = self.space_names(&mut tx, owner.owner.id).await?;
        let shared = match &req.shared_spaces {
            Some(Some(names)) => Some(Some(Self::shared_ids(&spaces, names)?)),
            Some(None) => Some(None),
            None => None,
        };
        let pull = match &req.pull_space {
            Some(Some(name)) => Some(Some(Self::pull_id(&spaces, name)?)),
            Some(None) => Some(None),
            None => None,
        };
        let after = federation::update(
            &mut tx,
            owner.owner.id,
            id,
            &PeerUpdate {
                url: url.as_deref(),
                description: req.description.as_deref(),
                enabled: req.enabled,
                shared_spaces: shared.as_ref().map(Option::as_deref),
                pull_space_id: pull,
                trust,
                reset_cursor: req.reset_cursor,
            },
        )
        .await?;
        let mut reweighted = 0;
        if let Some(t) = trust
            && (t - before.trust).abs() > f32::EPSILON
        {
            reweighted =
                signals::reweight_peer_outcomes(&mut tx, owner.owner.id, &after.hub_id, t).await?;
        }
        let mut changed = Vec::new();
        for (name, yes) in [
            ("url", req.url.is_some()),
            ("description", req.description.is_some()),
            ("enabled", req.enabled.is_some()),
            ("shared_spaces", req.shared_spaces.is_some()),
            ("pull_space", req.pull_space.is_some()),
            ("trust", req.trust.is_some()),
            ("reset_cursor", req.reset_cursor),
        ] {
            if yes {
                changed.push(name);
            }
        }
        self.audit(
            &mut tx,
            owner,
            events::audit::PEER_UPDATED,
            id,
            &json!({
                "hub": after.hub_id,
                "changed": changed,
                "host": host_of(&after.url),
                "enabled": after.enabled,
                "shared_spaces": after.shared_spaces,
                "pull_space": after.pull_space_id,
                "trust": after.trust,
                "reweighted": reweighted,
            }),
        )
        .await?;
        let view = self.view(&mut tx, &after).await?;
        self.requeue_widened(&mut tx, &after.hub_id, &readable)
            .await?;
        tx.commit().await?;
        Ok(view)
    }

    /// Remove a peer: its requests are refused from now on, and it is no
    /// longer pulled. What was imported from it stays.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for an unknown peer.
    pub async fn delete_peer(&self, owner: &OwnerCaller, id: Uuid) -> Result<()> {
        // From a browser, peer changes need a recent passkey check (ADR-0025).
        owner.require_fresh()?;
        let mut tx = self.hub.store().begin().await?;
        let p = federation::get(&mut tx, owner.owner.id, id).await?;
        federation::delete(&mut tx, owner.owner.id, id).await?;
        self.audit(
            &mut tx,
            owner,
            events::audit::PEER_REMOVED,
            id,
            &json!({ "hub": p.hub_id, "host": host_of(&p.url) }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Read the peer's identity document again and pin what it lists now:
    /// new keys (after a rotation) and changed validity. Only the owner
    /// does this; the pull worker applies revocations and ends of
    /// validity by itself, never new keys.
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] if the document can't be read or names
    /// another hub; [`CoreError::NotFound`] for an unknown peer.
    pub async fn refresh_keys(&self, owner: &OwnerCaller, id: Uuid) -> Result<PeerView> {
        // From a browser, peer changes need a recent passkey check (ADR-0025).
        owner.require_fresh()?;
        let p = {
            let mut conn = self.hub.store().acquire().await?;
            federation::get(&mut conn, owner.owner.id, id).await?
        };
        let hub: HubId = p
            .hub_id
            .parse()
            .map_err(|_| CoreError::Internal("stored peer hub ID".into()))?;
        let url = peer_url(&p.url, self.targets)?;
        let keys = self
            .fetch_keys(&url, &hub)
            .await
            .map_err(|why| bad(format!("peer {}: {why}", host_of(&p.url))))?;
        let mut tx = self.hub.store().begin().await?;
        let p = federation::get(&mut tx, owner.owner.id, id).await?;
        let before: BTreeSet<String> = federation::keys(&mut tx, &p)
            .await?
            .iter()
            .map(|k| k.key_id.to_string())
            .collect();
        federation::pin_keys(&mut tx, p.id, &keys).await?;
        let added: Vec<String> = keys
            .iter()
            .map(|k| k.key_id.to_string())
            .filter(|k| !before.contains(k))
            .collect();
        self.audit(
            &mut tx,
            owner,
            events::audit::PEER_KEYS_CHANGED,
            id,
            &json!({
                "hub": p.hub_id,
                "by": "owner",
                "listed": keys.iter().map(|k| k.key_id.to_string()).collect::<Vec<_>>(),
                "added": added,
            }),
        )
        .await?;
        let view = self.view(&mut tx, &p).await?;
        tx.commit().await?;
        Ok(view)
    }

    // -----------------------------------------------------------------
    // Serving peers.

    /// Check a request from a peer: its RFC 9421 signature, by a key that
    /// an enabled peer entry for the hub the signature names (`tag`) pinned
    /// and that was valid when the request was signed. A hub can list
    /// another hub's key without holding it; naming the hub in the signed
    /// parameters keeps such a key from ever standing for two hubs.
    ///
    /// # Errors
    /// [`AuthError::Unauthorized`] for an unsigned or badly signed request,
    /// or one signed by a key no enabled peer entry pinned.
    pub async fn authenticate(
        &self,
        r: &httpsig::Received<'_>,
    ) -> std::result::Result<PeerCaller, AuthError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let parsed = httpsig::parse(r, now).map_err(|e| AuthError::Unauthorized(e.0))?;
        let unknown = || {
            AuthError::Unauthorized(
                "the request is not signed by a key this hub pinned for the hub it names,                  as an enabled peer"
                    .into(),
            )
        };
        if parsed.keyid.parse::<KeyId>().is_err() {
            return Err(unknown());
        }
        let created = OffsetDateTime::from_unix_timestamp(parsed.created)
            .map_err(|_| AuthError::Unauthorized("bad created time".into()))?;
        let now = OffsetDateTime::from_unix_timestamp(now)
            .map_err(|_| AuthError::Unauthorized("bad clock".into()))?;
        let entries: Vec<(Peer, HubKey)> = {
            let mut conn = self.hub.store().acquire().await?;
            federation::by_key(&mut conn, &parsed.keyid).await?
        }
        .into_iter()
        .filter(|(p, k)| p.hub_id == parsed.hub && may_sign_request(k, created, now))
        .collect();
        let Some((_, key)) = entries.first() else {
            return Err(unknown());
        };
        key.public_key
            .verify_http_message(parsed.base.as_bytes(), &parsed.signature)
            .map_err(|_| AuthError::Unauthorized("the signature does not verify".into()))?;
        let entries: Vec<Peer> = entries.into_iter().map(|(p, _)| p).collect();
        Ok(PeerCaller {
            hub_id: parsed.hub,
            key_id: parsed.keyid,
            entries,
        })
    }

    /// A page of the feed for `caller`: revisions this hub created in the
    /// spaces its peer entries share, in the order they became readable.
    /// Private spaces never appear, nor records whose license doesn't
    /// allow redistribution (their tombstones do).
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] for a cursor this hub didn't issue or a
    /// bad limit; storage errors.
    pub async fn feed(&self, caller: &PeerCaller, q: &FeedQuery) -> Result<FeedPage> {
        let after = q
            .after
            .as_deref()
            .map(decode_cursor)
            .transpose()?
            .unwrap_or(0);
        let limit = q.limit.unwrap_or(FEED_DEFAULT_LIMIT);
        if limit == 0 || limit > FEED_MAX_LIMIT {
            return Err(bad(format!("limit is 1 to {FEED_MAX_LIMIT}")));
        }
        let mut conn = self.hub.store().acquire().await?;
        let mut spaces = BTreeSet::new();
        for e in &caller.entries {
            spaces.extend(federation::shared_spaces(&mut conn, e).await?);
        }
        let spaces: Vec<Uuid> = spaces.into_iter().collect();
        if spaces.is_empty() {
            return Ok(FeedPage {
                items: Vec::new(),
                next_cursor: encode_cursor(after),
                has_more: false,
            });
        }
        let want = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = federation::feed_page(
            &mut conn,
            self.hub.hub_id().as_str(),
            &spaces,
            after,
            want + 1,
        )
        .await?;
        let mut items = Vec::new();
        let mut bytes = 0usize;
        let mut cursor = after;
        let mut examined = 0usize;
        for row in rows.iter().take(limit) {
            let tombstone = row.kind == KindName::tombstone().as_str();
            if !tombstone && !License::new(row.license.clone()).allows_redistribution() {
                // Never sent, and never in the way: the cursor moves past it.
                cursor = row.seq;
                examined += 1;
                continue;
            }
            let size = serde_json::to_vec(&row.envelope).map_or(0, |v| v.len());
            if !items.is_empty() && bytes + size > FEED_MAX_PAGE_BYTES {
                break;
            }
            bytes += size;
            items.push(row.envelope.clone());
            cursor = row.seq;
            examined += 1;
        }
        Ok(FeedPage {
            items,
            next_cursor: encode_cursor(cursor),
            has_more: rows.len() > examined,
        })
    }

    // -----------------------------------------------------------------
    // Pulling.

    /// GET `url`, signed (`fed/v1` section 4).
    async fn signed_get(&self, url: &Url) -> std::result::Result<reqwest::Response, String> {
        net::parse_target(url.as_str(), self.targets, "peer URL", MAX_PEER_URL * 2)
            .map_err(|e| e.to_string())?;
        let keyid = self.hub.signing_key_id().to_string();
        let created = OffsetDateTime::now_utc().unix_timestamp();
        let hub = self.hub.hub_id().to_string();
        let h = httpsig::sign("GET", url.as_str(), None, created, &keyid, &hub, |base| {
            self.hub.sign_http_message(base).map(|(_, sig)| sig)
        })
        .map_err(|e| e.to_string())?;
        self.client
            .get(url.clone())
            .header(header::ACCEPT, "application/json")
            .header("signature-input", h.signature_input)
            .header("signature", h.signature)
            .send()
            .await
            .map_err(describe)
    }

    /// Read one feed page from a peer.
    async fn fetch_page(
        &self,
        base: &Url,
        cursor: Option<&str>,
    ) -> std::result::Result<FeedPage, String> {
        let mut url = base.join(FEED_PATH).map_err(|e| e.to_string())?;
        {
            let mut q = url.query_pairs_mut();
            if let Some(c) = cursor {
                q.append_pair("after", c);
            }
            q.append_pair("limit", &self.timing.page_limit.to_string());
        }
        let res = self.signed_get(&url).await?;
        let status = res.status();
        let body = read_capped(res, MAX_FEED_RESPONSE).await?;
        if status != StatusCode::OK {
            return Err(error_detail(status, &body));
        }
        let page: FeedPage = serde_json::from_slice(&body)
            .map_err(|e| clip(format!("the peer's feed page is not valid: {e}")))?;
        if page.items.len() > self.timing.page_limit {
            return Err("the peer sent more items than asked for".into());
        }
        if !plausible_cursor(&page.next_cursor) {
            return Err("the peer sent an unusable cursor".into());
        }
        Ok(page)
    }

    /// Apply what a peer's identity document says about keys this hub
    /// pinned for it, if that reduces trust (a revocation, an earlier end
    /// of validity). Returns the key IDs it lists that aren't pinned.
    async fn restrict_keys(
        &self,
        peer: &Peer,
        base: &Url,
        hub: &HubId,
    ) -> std::result::Result<Vec<String>, String> {
        let listed = self.fetch_keys(base, hub).await?;
        let mut conn = self
            .hub
            .store()
            .acquire()
            .await
            .map_err(|e| e.to_string())?;
        let changed = federation::restrict_keys(&mut conn, peer.id, &listed)
            .await
            .map_err(|e| e.to_string())?;
        let pinned: BTreeSet<String> = federation::keys(&mut conn, peer)
            .await
            .map_err(|e| e.to_string())?
            .iter()
            .map(|k| k.key_id.to_string())
            .collect();
        if changed > 0 {
            audit::append(
                &mut conn,
                NewEntry {
                    actor_kind: ActorKind::Peer,
                    actor_id: &peer.hub_id,
                    action: events::audit::PEER_KEYS_CHANGED,
                    target: Some(&peer.id.to_string()),
                    detail: &json!({ "hub": peer.hub_id, "by": "peer", "restricted": changed }),
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        Ok(listed
            .iter()
            .map(|k| k.key_id.to_string())
            .filter(|k| !pinned.contains(k))
            .collect())
    }

    /// Pull a leased peer: read up to `pages` feed pages, import each, and
    /// move the cursor after each page. Stops at the end of the feed, at
    /// an error, if the lease is lost, or at `deadline`.
    async fn pull_leased(
        &self,
        lease: &PullLease,
        pages: usize,
        deadline: Option<Instant>,
    ) -> Pulled {
        let peer = &lease.peer;
        let mut summary = PullSummary {
            peer: peer.id,
            pages: 0,
            import: ImportSummary {
                hub_id: peer.hub_id.clone(),
                space: String::new(),
                imported: 0,
                held: 0,
                skipped: 0,
                rejected: 0,
                rejections: Vec::new(),
                held_records: Vec::new(),
            },
            has_more: false,
            error: None,
        };
        let mut cursor = peer.pull_cursor.clone();
        if let Err(e) = self
            .pull_pages(lease, pages, deadline, &mut summary, &mut cursor)
            .await
        {
            summary.error = Some(clip(e));
        }
        Pulled { summary, cursor }
    }

    async fn pull_pages(
        &self,
        lease: &PullLease,
        pages: usize,
        deadline: Option<Instant>,
        summary: &mut PullSummary,
        cursor: &mut Option<String>,
    ) -> std::result::Result<(), String> {
        let peer = &lease.peer;
        let owner = self
            .hub
            .owner_caller(peer.owner_id)
            .await
            .map_err(|e| e.to_string())?;
        let space_id = peer
            .pull_space_id
            .ok_or_else(|| "no space to pull into is set".to_owned())?;
        let (space, keys) = {
            let mut conn = self
                .hub
                .store()
                .acquire()
                .await
                .map_err(|e| e.to_string())?;
            let space = identity::get_space(&mut conn, space_id)
                .await
                .map_err(|e| e.to_string())?;
            let keys = federation::keys(&mut conn, peer)
                .await
                .map_err(|e| e.to_string())?;
            (space, keys)
        };
        if space.owner_id != peer.owner_id {
            return Err("the space to pull into is not the peer's owner's".into());
        }
        summary.import.space.clone_from(&space.name);
        let origin: HubId = peer
            .hub_id
            .parse()
            .map_err(|_| "stored peer hub ID".to_owned())?;
        let trusted = TrustedKeys::pinned(origin.clone(), keys);
        let base = peer_url(&peer.url, self.targets).map_err(|e| e.to_string())?;
        let mut position = 0usize;
        while summary.pages < pages {
            let page = match deadline {
                None => self.fetch_page(&base, cursor.as_deref()).await?,
                Some(d) => {
                    if summary.pages > 0 && Instant::now() >= d {
                        // Out of time between pages: the worker goes on.
                        summary.has_more = true;
                        break;
                    }
                    tokio::time::timeout_at(d, self.fetch_page(&base, cursor.as_deref()))
                        .await
                        .map_err(|_| {
                            "the peer didn't answer in time; the hub's worker will retry".to_owned()
                        })??
                }
            };
            // Verify first: a revision signed by a key this hub hasn't
            // pinned stops the pull before the cursor passes it, so a
            // rotation the owner pins later loses nothing.
            let Checked {
                incoming,
                refused,
                unpinned,
            } = check_page(page.items, position, &trusted);
            if !unpinned.is_empty() {
                return Err(self.unpinned_error(peer, &base, &origin, unpinned).await);
            }
            let count = incoming.len() + refused.len();
            let imported = self
                .hub
                .import_revisions(&owner, &space, &origin, incoming)
                .await
                .map_err(|e| e.to_string())?;
            for r in refused {
                summary.import.rejected += 1;
                if summary.import.rejections.len() < MAX_LISTED_REJECTIONS {
                    summary.import.rejections.push(r);
                }
            }
            merge(&mut summary.import, imported, 0);
            position += count;
            summary.pages += 1;
            let mut conn = self
                .hub
                .store()
                .acquire()
                .await
                .map_err(|e| e.to_string())?;
            if !federation::advance_cursor(&mut conn, peer.id, lease.token, &page.next_cursor)
                .await
                .map_err(|e| e.to_string())?
            {
                return Err("another worker took over this peer".into());
            }
            *cursor = Some(page.next_cursor);
            summary.has_more = page.has_more;
            if !page.has_more {
                break;
            }
        }
        Ok(())
    }

    /// Why a pull stopped at revisions signed by keys this hub hasn't
    /// pinned. Reading the peer's identity document also applies any
    /// revocation it publishes.
    async fn unpinned_error(
        &self,
        peer: &Peer,
        base: &Url,
        origin: &HubId,
        unpinned: BTreeSet<String>,
    ) -> String {
        let keys = unpinned.iter().cloned().collect::<Vec<_>>().join(", ");
        match self.restrict_keys(peer, base, origin).await {
            Ok(listed) if unpinned.iter().all(|k| listed.contains(k)) => format!(
                "the peer signs with {keys}, which it lists but this hub hasn't pinned; if it \
                 rotated its key, check with its owner and run: ax peers refresh {}",
                peer.id
            ),
            Ok(_) => format!(
                "the peer sent revisions signed by {keys}, which it doesn't list as its keys"
            ),
            Err(e) => format!(
                "the peer signs with {keys}, which this hub hasn't pinned, and its keys \
                 couldn't be read: {e}"
            ),
        }
    }

    /// When to pull a peer next.
    fn next_in(&self, pulled: &Pulled, failures: i32) -> Duration {
        if pulled.summary.error.is_some() {
            let times = u32::try_from(failures).unwrap_or(0).min(20);
            return self
                .timing
                .retry_base
                .saturating_mul(2u32.saturating_pow(times))
                .min(self.timing.retry_max);
        }
        if pulled.summary.has_more {
            Duration::ZERO
        } else {
            self.timing.interval
        }
    }

    /// Record a finished pull: the peer's state, the audit entry, and an
    /// `import.completed` event if anything arrived.
    async fn finish(&self, lease: &PullLease, pulled: &Pulled) -> Result<()> {
        let s = &pulled.summary;
        let peer = &lease.peer;
        let mut tx = self.hub.store().begin().await?;
        let recorded = federation::finish_pull(
            &mut tx,
            peer.id,
            lease.token,
            &PullOutcome {
                cursor: pulled.cursor.as_deref(),
                error: s.error.as_deref(),
                next_in: td(self.next_in(pulled, peer.consecutive_failures)),
            },
        )
        .await?;
        if !recorded {
            return Ok(());
        }
        let i = &s.import;
        if i.imported + i.held > 0 {
            outbox::enqueue(
                &mut tx,
                NewEvent {
                    event_type: events::IMPORT_COMPLETED,
                    owner_id: peer.owner_id,
                    record_id: None,
                    payload: &json!({
                        "origin": peer.hub_id,
                        "peer": peer.id,
                        "space": peer.pull_space_id,
                        "space_name": i.space,
                        "imported": i.imported,
                        "held": i.held,
                        "skipped": i.skipped,
                        "rejected": i.rejected,
                    }),
                },
            )
            .await?;
        }
        audit::append(
            &mut tx,
            NewEntry {
                actor_kind: ActorKind::System,
                actor_id: "federation",
                action: events::audit::PEER_PULLED,
                target: Some(&peer.id.to_string()),
                detail: &json!({
                    "hub": peer.hub_id,
                    "owner": peer.owner_id,
                    "pages": s.pages,
                    "imported": i.imported,
                    "held": i.held,
                    "skipped": i.skipped,
                    "rejected": i.rejected,
                    "error": s.error,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Pull one of the owner's peers now, for at most a few pages (the
    /// worker continues if there is more).
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for an unknown peer; [`CoreError::BadRequest`]
    /// if it is disabled or has no space to pull into;
    /// [`CoreError::Busy`] if a pull from it is already running. A failed
    /// pull is reported in the summary's `error`.
    pub async fn pull_now(self: &Arc<Self>, owner: &OwnerCaller, id: Uuid) -> Result<PullSummary> {
        // In a task of its own, from taking the lease to releasing it, so a
        // request that is dropped (a timeout, a client that went away) can
        // never strand the lease; the deadline keeps the pull inside the
        // request's time.
        let fed = Arc::clone(self);
        let owner_id = owner.owner.id;
        let deadline = Instant::now() + self.timing.owner_pull;
        tokio::spawn(async move {
            let lease = {
                let mut conn = fed.hub.store().acquire().await?;
                let p = federation::get(&mut conn, owner_id, id).await?;
                if !p.enabled {
                    return Err(bad("the peer is disabled; enable it first"));
                }
                if p.pull_space_id.is_none() {
                    return Err(bad("set a space to pull into first (--pull-space)"));
                }
                federation::lease_one(&mut conn, owner_id, id, td(fed.timing.lease))
                    .await?
                    .ok_or_else(|| {
                        CoreError::Busy("a pull from this peer is already running".into())
                    })?
            };
            let pulled = fed
                .pull_leased(&lease, OWNER_PULL_PAGES, Some(deadline))
                .await;
            fed.finish(&lease, &pulled).await?;
            Ok(pulled.summary)
        })
        .await
        .map_err(|e| CoreError::Internal(format!("the pull failed: {e}")))?
    }

    /// Lease due peers and pull them, once. Returns how many were pulled.
    ///
    /// # Errors
    /// Storage errors while leasing.
    pub async fn pull_due(&self) -> Result<usize> {
        let leases = {
            let mut conn = self.hub.store().acquire().await?;
            federation::lease_pulls(
                &mut conn,
                i64::try_from(self.timing.concurrency).unwrap_or(i64::MAX),
                i64::try_from(self.timing.per_owner).unwrap_or(i64::MAX),
                td(self.timing.lease),
            )
            .await?
        };
        let n = leases.len();
        futures_util::future::join_all(leases.iter().map(|lease| async move {
            let pulled = self.pull_leased(lease, self.timing.pages, None).await;
            if let Some(e) = &pulled.summary.error {
                tracing::info!(
                    peer = %lease.peer.id, hub = %lease.peer.hub_id, error = %e,
                    "pull from peer failed"
                );
            }
            if let Err(e) = self.finish(lease, &pulled).await {
                tracing::warn!(peer = %lease.peer.id, error = %e, "could not record a pull");
            }
        }))
        .await;
        Ok(n)
    }

    /// Pull due peers until `shutdown` completes.
    pub async fn run(&self, shutdown: impl Future<Output = ()>) {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => return,
                r = self.pull_due() => if let Err(e) = r {
                    tracing::warn!(error = %e, "federation worker failed; retrying later");
                },
            }
            tokio::select! {
                () = &mut shutdown => return,
                () = tokio::time::sleep(self.timing.sweep) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursors_round_trip_and_refuse_garbage() {
        for seq in [0, 1, 255, i64::MAX] {
            assert_eq!(decode_cursor(&encode_cursor(seq)).unwrap(), seq);
        }
        for bad in ["", "c_", "x_1", "c_zz", "c_-1", "c_10000000000000000", "1"] {
            assert!(decode_cursor(bad).is_err(), "{bad}");
        }
        assert!(plausible_cursor("c_1f"));
        assert!(!plausible_cursor(""));
        assert!(!plausible_cursor("c 1"));
        assert!(!plausible_cursor(&"c".repeat(MAX_CURSOR + 1)));
    }

    #[test]
    fn request_keys_allow_skew_at_the_start_only() {
        let key = ax_crypto::SigningKey::generate().unwrap();
        let t = |s: i64| OffsetDateTime::from_unix_timestamp(1_800_000_000 + s).unwrap();
        let k = |from, to: Option<i64>, revoked: Option<i64>| HubKey {
            key_id: key.key_id(),
            public_key: key.public_key(),
            identity: true,
            valid_from: t(from),
            valid_to: to.map(t),
            revoked_at: revoked.map(t),
        };
        // `created` has no fraction: a key valid from 0.5 s signs at 0.
        let half = k(0, None, None);
        let half = HubKey {
            valid_from: half.valid_from + time::Duration::milliseconds(500),
            ..half
        };
        assert!(may_sign_request(&half, t(0), t(1)));
        assert!(may_sign_request(&k(200, None, None), t(0), t(0)));
        assert!(!may_sign_request(&k(400, None, None), t(0), t(0)));
        // Retired before the request was made.
        assert!(!may_sign_request(&k(0, Some(10), None), t(11), t(11)));
        assert!(may_sign_request(&k(0, Some(10), None), t(10), t(12)));
        // Revoked: refused from then on, whatever the request claims.
        assert!(!may_sign_request(&k(0, None, Some(10)), t(5), t(11)));
        assert!(!may_sign_request(&k(0, None, Some(10)), t(11), t(11)));
        assert!(may_sign_request(&k(0, None, Some(10)), t(5), t(9)));
    }

    #[test]
    fn peer_urls_are_bare_origins_through_the_guard() {
        let public = OutboundTargets::Public;
        let u = peer_url("https://hub.example", public).unwrap();
        assert_eq!(u.origin().ascii_serialization(), "https://hub.example");
        peer_url("https://hub.example:8443/", public).unwrap();
        for (raw, why) in [
            ("https://hub.example/prefix", "origin only"),
            ("https://hub.example/?x=1", "origin only"),
            ("http://hub.example", "https://"),
            ("https://10.0.0.1", "private"),
            ("https://169.254.169.254", "link-local"),
            ("https://u:p@hub.example", "user name"),
        ] {
            let e = peer_url(raw, public).unwrap_err().to_string();
            assert!(e.contains(why) && e.contains("peer URL"), "{raw}: {e}");
        }
        peer_url("http://127.0.0.1:9", OutboundTargets::AllowLoopback).unwrap();
    }

    #[test]
    fn identity_documents_must_name_the_expected_hub() {
        let identity = ax_crypto::SigningKey::generate().unwrap();
        let other = ax_crypto::SigningKey::generate().unwrap();
        let hub = identity.public_key().hub_id();
        let published = |k: &ax_crypto::SigningKey| ax_api::PublishedKey {
            key_id: k.key_id().to_string(),
            alg: "ed25519".into(),
            public_key: k.public_key().to_string(),
            valid_from: "2026-01-01T00:00:00.000Z".into(),
            valid_to: None,
            revoked: false,
            revoked_at: None,
        };
        let doc = |hub_id: &str, keys: Vec<ax_api::PublishedKey>| WellKnown {
            hub_id: hub_id.into(),
            protocols: vec!["fed/v1".into()],
            keys,
            endpoints: ax_api::Endpoints {
                api: "/v1".into(),
                openapi: "/v1/openapi.json".into(),
                feed: Some(FEED_PATH.into()),
            },
        };
        // The identity key and a rotated one: both pinned.
        let keys = keys_of(
            &doc(hub.as_str(), vec![published(&identity), published(&other)]),
            &hub,
        )
        .unwrap();
        assert_eq!(keys.len(), 2);
        // Another hub's document, or one without the identity key.
        let theirs = other.public_key().hub_id();
        let e = keys_of(&doc(theirs.as_str(), vec![published(&other)]), &hub).unwrap_err();
        assert!(e.contains("not"), "{e}");
        let e = keys_of(&doc(hub.as_str(), vec![published(&other)]), &hub).unwrap_err();
        assert!(e.contains("identity key"), "{e}");
        // A key whose ID isn't its fingerprint.
        let mut lying = published(&identity);
        lying.key_id = other.key_id().to_string();
        assert!(keys_of(&doc(hub.as_str(), vec![lying]), &hub).is_err());
    }
}
