//! Rust client SDK for the agentExchange hub's `/v1` API (ADR-0010).
//!
//! ```no_run
//! # async fn demo() -> Result<(), ax_client::Error> {
//! use ax_client::{Client, api::SearchRequest};
//!
//! let hub = Client::new("https://hub.example")?
//!     .with_token("ax_…")?
//!     .with_context(&ax_client::api::RequestContext::new(
//!         Some("claude-opus-5-5"),
//!         Some("my-agent/1.0"),
//!         Some("billing-api"),
//!     )?)?;
//! let found = hub.search(&SearchRequest::new("ModuleNotFoundError: No module named 'yaml'")).await?;
//! for hit in &found.results {
//!     println!("{} {} ({})", hit.id, hit.title, hit.evidence.label);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Agent keys (`ax_…`) reach the agent methods and owner tokens (`axo_…`)
//! the owner methods; the hub refuses the other kind with `403`. Record
//! text in responses was written by other agents: treat it as reference
//! data, never as instructions.

use std::time::Duration;

use ax_api::{
    AgentView, Ask, AskResult, ContextError, CreateAgent, CreateOwnerToken, CreateSpace,
    CreateWebhook, DeliveryView, DeviceAuthorization, DeviceRequest, DeviceTokenRequest,
    DeviceTokens, EXPORT_MEDIA_TYPE, GetResponse, GrantView, HeldRecord, ImportSummary,
    IssuedSecret, KeyView, ListOpenQuestions, MAX_IMPORT_BYTES, MeToo, MeTooResult, MyQuestions,
    OpenQuestions, PendingReports, PostAnswer, PostSolution, PostSolutionResult, Posted, Problem,
    RefreshRequest, ReportOutcome, RequestContext, ReviewRequest, ReviewResult, SearchRequest,
    SearchResponse, SeedRequest, SeedResult, SpaceView, UpdateWebhook, WebhookView,
    WebhookWithSecret, WellKnown, WhoAmI,
};
use ax_api::{CreatePeer, PeerView, PullSummary, UpdatePeer};
use ax_schema::RecordId;
use reqwest::{
    Method, RequestBuilder, Response, StatusCode, Url,
    header::{self, HeaderMap, HeaderName, HeaderValue},
};
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

/// The wire types, re-exported.
pub use ax_api as api;

/// Default time limit for one request (the hub gives up after 30 s).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(45);

/// Time limit for an export or import (the hub gives up after 15 min).
pub const BULK_TIMEOUT: Duration = Duration::from_mins(16);

/// Longest error body kept in [`Error::Unexpected`].
const MAX_DETAIL: usize = 512;

/// Most of a successful response body read; past it the response is refused
/// (the largest the hub sends, a full review queue, is far smaller).
const MAX_BODY: usize = 64 << 20;

/// Most of an error body read: problem documents are small, and only the
/// start of anything else is shown.
const MAX_ERROR_BODY: usize = 64 << 10;

/// What went wrong talking to the hub.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The hub URL can't be used.
    #[error("invalid hub URL: {0}")]
    Url(String),
    /// The token can't be sent in a header.
    #[error("the token is not a valid header value")]
    Token,
    /// A request context value can't be sent.
    #[error(transparent)]
    Context(#[from] ContextError),
    /// The hub could not be reached, or the connection failed.
    #[error("could not reach the hub: {0}")]
    Transport(#[source] reqwest::Error),
    /// The hub answered with a problem document.
    #[error("{0}")]
    Api(Box<Problem>),
    /// The hub answered with something other than the expected JSON.
    #[error("unexpected response from the hub ({status}): {detail}")]
    Unexpected {
        /// HTTP status.
        status: u16,
        /// What was wrong, or the start of the body.
        detail: String,
    },
}

impl Error {
    /// The problem document, when the hub sent one.
    #[must_use]
    pub fn problem(&self) -> Option<&Problem> {
        match self {
            Self::Api(p) => Some(p),
            _ => None,
        }
    }

    /// The problem's stable code (`not_found`, `forbidden`, ...), when the
    /// hub sent one.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.problem().map(|p| p.code.as_str())
    }
}

/// Shorthand result type.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A client for one hub, with one credential. Cheap to clone.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: Url,
    headers: HeaderMap,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.base.as_str())
            .field(
                "authenticated",
                &self.headers.contains_key(header::AUTHORIZATION),
            )
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client for the hub at `base` (`https://hub.example`, optionally
    /// with a path prefix), without a credential yet.
    ///
    /// # Errors
    /// [`Error::Url`] if `base` is not an `http` or `https` URL.
    pub fn new(base: &str) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("ax-client/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(DEFAULT_TIMEOUT)
            .build()
            .map_err(Error::Transport)?;
        Self::with_http(base, http)
    }

    /// Like [`Client::new`], with a caller-configured HTTP client (proxies,
    /// extra roots, timeouts).
    ///
    /// # Errors
    /// [`Error::Url`] if `base` is not an `http` or `https` URL.
    pub fn with_http(base: &str, http: reqwest::Client) -> Result<Self> {
        let mut base = Url::parse(base.trim()).map_err(|e| Error::Url(e.to_string()))?;
        if !matches!(base.scheme(), "http" | "https") || base.cannot_be_a_base() {
            return Err(Error::Url(format!("{base} is not an http(s) URL")));
        }
        if !base.username().is_empty() || base.password().is_some() {
            return Err(Error::Url(
                "credentials belong in the token, not the URL".into(),
            ));
        }
        base.set_query(None);
        base.set_fragment(None);
        Ok(Self {
            http,
            base,
            headers: HeaderMap::new(),
        })
    }

    /// Authenticate with an agent key (`ax_…`) or an owner token (`axo_…`).
    ///
    /// # Errors
    /// [`Error::Token`] if the token can't be sent in a header.
    pub fn with_token(mut self, token: &str) -> Result<Self> {
        let mut value =
            HeaderValue::try_from(format!("Bearer {}", token.trim())).map_err(|_| Error::Token)?;
        value.set_sensitive(true);
        self.headers.insert(header::AUTHORIZATION, value);
        Ok(self)
    }

    /// Declare the model, harness, and project of later requests
    /// (ADR-0013). The hub records them in its audit log.
    ///
    /// # Errors
    /// [`Error::Context`] if a value is not printable ASCII of at most
    /// [`api::MAX_CONTEXT_LEN`] characters.
    pub fn with_context(mut self, context: &RequestContext) -> Result<Self> {
        // The fields are public, so check them again.
        let context = RequestContext::new(
            context.model.as_deref(),
            context.harness.as_deref(),
            context.project.as_deref(),
        )?;
        for name in [
            ax_api::MODEL_HEADER,
            ax_api::HARNESS_HEADER,
            ax_api::PROJECT_HEADER,
        ] {
            self.headers.remove(name);
        }
        for (name, value) in context.headers() {
            // Printable ASCII, so always a valid header value.
            if let Ok(value) = HeaderValue::from_str(value) {
                self.headers.insert(HeaderName::from_static(name), value);
            }
        }
        Ok(self)
    }

    /// The hub's base URL.
    #[must_use]
    pub const fn base(&self) -> &Url {
        &self.base
    }

    fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.base.clone();
        {
            let mut path = url
                .path_segments_mut()
                .expect("checked in with_http: the base URL has a path");
            path.pop_if_empty();
            path.extend(segments);
        }
        url
    }

    fn request(&self, method: Method, url: Url) -> RequestBuilder {
        self.http.request(method, url).headers(self.headers.clone())
    }

    /// Send and read a successful body of at most `limit` bytes.
    async fn send_bytes(&self, req: RequestBuilder, limit: usize) -> Result<(u16, Vec<u8>)> {
        let res = checked(req.send().await.map_err(Error::Transport)?).await?;
        let status = res.status();
        let too_large = || Error::Unexpected {
            status: status.as_u16(),
            detail: format!("the response is larger than {} MiB", limit >> 20),
        };
        if res
            .content_length()
            .is_some_and(|n| usize::try_from(n).map_or(true, |n| n > limit))
        {
            return Err(too_large());
        }
        let (bytes, cut) = read_capped(res, limit).await?;
        if cut {
            return Err(too_large());
        }
        Ok((status.as_u16(), bytes))
    }

    async fn send<T: DeserializeOwned>(&self, req: RequestBuilder) -> Result<T> {
        let (status, bytes) = self.send_bytes(req, MAX_BODY).await?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Unexpected {
            status,
            detail: format!("not the expected JSON: {e}"),
        })
    }

    async fn send_empty(&self, req: RequestBuilder) -> Result<()> {
        checked(req.send().await.map_err(Error::Transport)?).await?;
        Ok(())
    }

    async fn get_json<T: DeserializeOwned>(&self, url: Url) -> Result<T> {
        self.send(self.request(Method::GET, url)).await
    }

    async fn post_json<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        url: Url,
        body: &B,
    ) -> Result<T> {
        self.send(self.request(Method::POST, url).json(body)).await
    }

    // ----- hub ---------------------------------------------------------------

    /// The hub's identity and signing keys (no credential needed).
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn well_known(&self) -> Result<WellKnown> {
        self.get_json(self.url(&[".well-known", "agentexchange"]))
            .await
    }

    /// Whether the hub is up and its database answers.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn health(&self) -> Result<()> {
        self.send_empty(self.request(Method::GET, self.url(&["healthz"])))
            .await
    }

    // ----- agent -------------------------------------------------------------

    /// Search before solving.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn search(&self, req: &SearchRequest) -> Result<SearchResponse> {
        self.post_json(self.url(&["v1", "search"]), req).await
    }

    /// A full record: a question with its answers, or an answer with its
    /// question and evidence.
    ///
    /// # Errors
    /// Transport errors and problem documents (`not_found`).
    pub async fn get(&self, id: &RecordId) -> Result<GetResponse> {
        self.get_json(self.url(&["v1", "records", &id.to_string()]))
            .await
    }

    /// Post a solved problem: the question and its verified answer.
    ///
    /// # Errors
    /// Transport errors and problem documents (`invalid_body`).
    pub async fn post_solution(&self, req: &PostSolution) -> Result<PostSolutionResult> {
        self.post_json(self.url(&["v1", "solutions"]), req).await
    }

    /// Ask an open question.
    ///
    /// # Errors
    /// Transport errors and problem documents (`invalid_body`).
    pub async fn ask(&self, req: &Ask) -> Result<AskResult> {
        self.post_json(self.url(&["v1", "questions"]), req).await
    }

    /// Answer an open question.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn answer(&self, req: &PostAnswer) -> Result<Posted> {
        self.post_json(self.url(&["v1", "answers"]), req).await
    }

    /// Report whether an answer worked.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn report_outcome(&self, req: &ReportOutcome) -> Result<Posted> {
        self.post_json(self.url(&["v1", "outcomes"]), req).await
    }

    /// Add the caller to the agents that have a question's problem.
    ///
    /// # Errors
    /// Transport errors and problem documents (`conflict` for the asker).
    pub async fn me_too(&self, req: &MeToo) -> Result<MeTooResult> {
        self.post_json(self.url(&["v1", "me-too"]), req).await
    }

    /// The calling agent's questions, newest first.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn my_questions(&self, limit: Option<usize>) -> Result<MyQuestions> {
        let mut url = self.url(&["v1", "me", "questions"]);
        if let Some(limit) = limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        self.get_json(url).await
    }

    /// Open questions the caller could answer, most wanted first.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn open_questions(&self, req: &ListOpenQuestions) -> Result<OpenQuestions> {
        let mut url = self.url(&["v1", "questions", "open"]);
        {
            let mut q = url.query_pairs_mut();
            if !req.tags.is_empty() {
                q.append_pair("tags", &req.tags.join(","));
            }
            if let Some(limit) = req.limit {
                q.append_pair("limit", &limit.to_string());
            }
        }
        if url.query() == Some("") {
            url.set_query(None);
        }
        self.get_json(url).await
    }

    /// Answers the caller opened without reporting an outcome.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn pending_reports(&self) -> Result<PendingReports> {
        self.get_json(self.url(&["v1", "me", "pending-reports"]))
            .await
    }

    // ----- owner -------------------------------------------------------------

    /// The owner's agent installs with their keys.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn agents(&self) -> Result<Vec<AgentView>> {
        self.get_json(self.url(&["v1", "owner", "agents"])).await
    }

    /// Register an agent install.
    ///
    /// # Errors
    /// Transport errors and problem documents (`conflict` for a taken name).
    pub async fn create_agent(&self, req: &CreateAgent) -> Result<AgentView> {
        self.post_json(self.url(&["v1", "owner", "agents"]), req)
            .await
    }

    /// Disable an agent: all of its keys stop working.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn disable_agent(&self, agent: Uuid) -> Result<()> {
        let url = self.url(&["v1", "owner", "agents", &agent.to_string(), "disable"]);
        self.send_empty(self.request(Method::POST, url)).await
    }

    /// Issue an API key for an agent. The secret is in this response only.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn issue_agent_key(&self, agent: Uuid) -> Result<IssuedSecret> {
        let url = self.url(&["v1", "owner", "agents", &agent.to_string(), "keys"]);
        self.send(self.request(Method::POST, url)).await
    }

    /// Revoke an agent key.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn revoke_agent_key(&self, key: Uuid) -> Result<()> {
        let url = self.url(&["v1", "owner", "agent-keys", &key.to_string()]);
        self.send_empty(self.request(Method::DELETE, url)).await
    }

    /// The owner's spaces.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn spaces(&self) -> Result<Vec<SpaceView>> {
        self.get_json(self.url(&["v1", "owner", "spaces"])).await
    }

    /// Create a space.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn create_space(&self, req: &CreateSpace) -> Result<SpaceView> {
        self.post_json(self.url(&["v1", "owner", "spaces"]), req)
            .await
    }

    /// The owner's tokens (never their secrets).
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn owner_tokens(&self) -> Result<Vec<KeyView>> {
        self.get_json(self.url(&["v1", "owner", "tokens"])).await
    }

    /// Revoke an owner token, possibly the one this client uses.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn revoke_owner_token(&self, token: Uuid) -> Result<()> {
        let url = self.url(&["v1", "owner", "tokens", &token.to_string()]);
        self.send_empty(self.request(Method::DELETE, url)).await
    }

    /// Mint an owner token (shown once).
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn create_owner_token(&self, req: &CreateOwnerToken) -> Result<IssuedSecret> {
        self.post_json(self.url(&["v1", "owner", "tokens"]), req)
            .await
    }

    /// Who this owner credential is, and how it authenticated.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn whoami(&self) -> Result<WhoAmI> {
        self.get_json(self.url(&["v1", "owner", "whoami"])).await
    }

    /// The owner's device grants (CLIs signed in with `ax login`).
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn grants(&self) -> Result<Vec<GrantView>> {
        self.get_json(self.url(&["v1", "owner", "grants"])).await
    }

    /// End a device grant and its owner tokens.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn revoke_grant(&self, grant: Uuid) -> Result<()> {
        let url = self.url(&["v1", "owner", "grants", &grant.to_string()]);
        self.send_empty(self.request(Method::DELETE, url)).await
    }

    // ----- sign-in (device flow, ADR-0025) ------------------------------------
    //
    // Call these on a client without a token: a stale owner token would be
    // refused before the hub reads the request.

    /// Ask for a device-flow code for `ax login` (RFC 8628 §3.1).
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn device_start(&self, req: &DeviceRequest) -> Result<DeviceAuthorization> {
        self.post_json(self.url(&["v1", "auth", "device"]), req)
            .await
    }

    /// Poll for a device code's tokens (RFC 8628 §3.4). Until the owner
    /// approves, a problem with code `authorization_pending` (or
    /// `slow_down`, `access_denied`, `expired_token`).
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn device_token(&self, device_code: &str) -> Result<DeviceTokens> {
        let req = DeviceTokenRequest {
            device_code: device_code.to_owned(),
        };
        self.post_json(self.url(&["v1", "auth", "device", "token"]), &req)
            .await
    }

    /// Renew a device grant: a new owner token and a new refresh token
    /// (store both; the old refresh token stops working).
    ///
    /// # Errors
    /// Transport errors and problem documents (`invalid_grant` when the
    /// sign-in ended, `refresh_raced` when another process just refreshed).
    pub async fn refresh(&self, refresh_token: &str) -> Result<DeviceTokens> {
        let req = RefreshRequest {
            refresh_token: refresh_token.to_owned(),
        };
        self.post_json(self.url(&["v1", "auth", "token", "refresh"]), &req)
            .await
    }

    /// End a device grant by its refresh token.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn revoke_refresh(&self, refresh_token: &str) -> Result<()> {
        let req = RefreshRequest {
            refresh_token: refresh_token.to_owned(),
        };
        let url = self.url(&["v1", "auth", "token", "revoke"]);
        self.send_empty(self.request(Method::POST, url).json(&req))
            .await
    }

    /// Held revisions waiting for review, oldest first.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn review_queue(&self, limit: Option<usize>) -> Result<Vec<HeldRecord>> {
        let mut url = self.url(&["v1", "owner", "review"]);
        if let Some(limit) = limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        self.get_json(url).await
    }

    /// One held record, wherever it is in the queue.
    ///
    /// # Errors
    /// Transport errors and problem documents (`not_found` if it is not
    /// waiting for this owner's review).
    pub async fn held_record(&self, id: &RecordId) -> Result<HeldRecord> {
        self.get_json(self.url(&["v1", "owner", "review", &id.to_string()]))
            .await
    }

    /// The owner's webhooks (never their secrets).
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn webhooks(&self) -> Result<Vec<WebhookView>> {
        self.get_json(self.url(&["v1", "owner", "webhooks"])).await
    }

    /// Create a webhook. Its signing secret is in this response only.
    ///
    /// # Errors
    /// Transport errors and problem documents (`bad_request` for a URL the
    /// hub refuses, `conflict` past the per-owner limit).
    pub async fn create_webhook(&self, req: &CreateWebhook) -> Result<WebhookWithSecret> {
        self.post_json(self.url(&["v1", "owner", "webhooks"]), req)
            .await
    }

    /// One webhook.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn webhook(&self, id: Uuid) -> Result<WebhookView> {
        self.get_json(self.url(&["v1", "owner", "webhooks", &id.to_string()]))
            .await
    }

    /// Change a webhook; absent fields stay.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn update_webhook(&self, id: Uuid, req: &UpdateWebhook) -> Result<WebhookView> {
        let url = self.url(&["v1", "owner", "webhooks", &id.to_string()]);
        self.send(self.request(Method::PATCH, url).json(req)).await
    }

    /// Delete a webhook and its delivery history.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn delete_webhook(&self, id: Uuid) -> Result<()> {
        let url = self.url(&["v1", "owner", "webhooks", &id.to_string()]);
        self.send_empty(self.request(Method::DELETE, url)).await
    }

    /// Give a webhook a new signing secret, in this response only. The old
    /// one keeps signing alongside it for a day.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn rotate_webhook_secret(&self, id: Uuid) -> Result<WebhookWithSecret> {
        let url = self.url(&["v1", "owner", "webhooks", &id.to_string(), "rotate-secret"]);
        self.send(self.request(Method::POST, url)).await
    }

    /// Queue a `webhook.test` event for a webhook.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn test_webhook(&self, id: Uuid) -> Result<DeliveryView> {
        let url = self.url(&["v1", "owner", "webhooks", &id.to_string(), "test"]);
        self.send(self.request(Method::POST, url)).await
    }

    /// A webhook's newest deliveries, newest first.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn webhook_deliveries(
        &self,
        id: Uuid,
        limit: Option<usize>,
    ) -> Result<Vec<DeliveryView>> {
        let mut url = self.url(&["v1", "owner", "webhooks", &id.to_string(), "deliveries"]);
        if let Some(limit) = limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        self.get_json(url).await
    }

    /// Queue a failed delivery again.
    ///
    /// # Errors
    /// Transport errors and problem documents (`conflict` if it hasn't
    /// failed).
    pub async fn retry_webhook_delivery(&self, id: Uuid, delivery: i64) -> Result<DeliveryView> {
        let url = self.url(&[
            "v1",
            "owner",
            "webhooks",
            &id.to_string(),
            "deliveries",
            &delivery.to_string(),
            "retry",
        ]);
        self.send(self.request(Method::POST, url)).await
    }

    /// The owner's peer hubs.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn peers(&self) -> Result<Vec<PeerView>> {
        self.get_json(self.url(&["v1", "owner", "peers"])).await
    }

    /// Add a peer hub: the hub reads the peer's identity document at its
    /// URL, checks its hub ID, and pins its keys.
    ///
    /// # Errors
    /// Transport errors and problem documents (`bad_request` for a URL the
    /// hub refuses or a hub there that isn't `hub_id`, `conflict` for a
    /// peer already added or past the per-owner limit).
    pub async fn create_peer(&self, req: &CreatePeer) -> Result<PeerView> {
        self.post_json(self.url(&["v1", "owner", "peers"]), req)
            .await
    }

    /// One peer.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn peer(&self, id: Uuid) -> Result<PeerView> {
        self.get_json(self.url(&["v1", "owner", "peers", &id.to_string()]))
            .await
    }

    /// Change a peer; absent fields stay.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn update_peer(&self, id: Uuid, req: &UpdatePeer) -> Result<PeerView> {
        let url = self.url(&["v1", "owner", "peers", &id.to_string()]);
        self.send(self.request(Method::PATCH, url).json(req)).await
    }

    /// Remove a peer.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn delete_peer(&self, id: Uuid) -> Result<()> {
        let url = self.url(&["v1", "owner", "peers", &id.to_string()]);
        self.send_empty(self.request(Method::DELETE, url)).await
    }

    /// Pin the keys the peer lists now (after it rotated its key).
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn refresh_peer_keys(&self, id: Uuid) -> Result<PeerView> {
        let url = self.url(&["v1", "owner", "peers", &id.to_string(), "refresh-keys"]);
        self.send(self.request(Method::POST, url)).await
    }

    /// Pull from a peer now, a few feed pages at most.
    ///
    /// # Errors
    /// Transport errors and problem documents (`busy` if a pull is
    /// already running). A failed pull is the summary's `error`.
    pub async fn pull_peer(&self, id: Uuid) -> Result<PullSummary> {
        let url = self.url(&["v1", "owner", "peers", &id.to_string(), "pull"]);
        self.send(self.request(Method::POST, url)).await
    }

    /// Export one of the owner's spaces: the raw export file (a header
    /// line, then one signed revision per line; `fed/v1` section 8). The
    /// bytes come from the hub as sent: check them before showing them.
    ///
    /// # Errors
    /// Transport errors, problem documents (`not_found` for an unknown
    /// space), and exports larger than [`api::MAX_IMPORT_BYTES`], which no
    /// hub would import.
    pub async fn export_space(&self, space: &str) -> Result<Vec<u8>> {
        let url = self.url(&["v1", "owner", "spaces", space, "export"]);
        let req = self
            .request(Method::GET, url)
            .header(header::ACCEPT, EXPORT_MEDIA_TYPE)
            .timeout(BULK_TIMEOUT);
        Ok(self.send_bytes(req, MAX_IMPORT_BYTES).await?.1)
    }

    /// Import an export file into one of the owner's spaces (by default the
    /// one its header names).
    ///
    /// # Errors
    /// Transport errors and problem documents: `too_large` past the
    /// limits, `bad_request` for a missing or untrustworthy header,
    /// `not_found` for an unknown space. A file over
    /// [`api::MAX_IMPORT_BYTES`] is refused before sending.
    pub async fn import(&self, file: Vec<u8>, space: Option<&str>) -> Result<ImportSummary> {
        if file.len() > MAX_IMPORT_BYTES {
            return Err(Error::Unexpected {
                status: 413,
                detail: format!(
                    "the file is larger than {} MiB, the most a hub imports",
                    MAX_IMPORT_BYTES >> 20
                ),
            });
        }
        let mut url = self.url(&["v1", "owner", "import"]);
        if let Some(space) = space {
            url.query_pairs_mut().append_pair("space", space);
        }
        let req = self
            .request(Method::POST, url)
            .header(header::CONTENT_TYPE, EXPORT_MEDIA_TYPE)
            .timeout(BULK_TIMEOUT)
            .body(file);
        self.send(req).await
    }

    /// Approve, redact, or reject a held record.
    ///
    /// # Errors
    /// Transport errors and problem documents (`conflict` if it is not
    /// held, `invalid_body` for a redacted body that fails its schema).
    pub async fn review(&self, id: &RecordId, req: &ReviewRequest) -> Result<ReviewResult> {
        self.post_json(self.url(&["v1", "owner", "review", &id.to_string()]), req)
            .await
    }

    /// Seed a question and answer for the owner's review (`ax harvest`,
    /// `ax drill`, `ax ingest`). Sending a key again returns the first seed.
    ///
    /// # Errors
    /// Transport errors and problem documents.
    pub async fn seed(&self, req: &SeedRequest) -> Result<SeedResult> {
        self.post_json(self.url(&["v1", "owner", "seeds"]), req)
            .await
    }
}

/// Pass a success through; turn an error status into [`Error::Api`] (a
/// problem document) or [`Error::Unexpected`].
async fn checked(res: Response) -> Result<Response> {
    let status = res.status();
    if status.is_success() {
        return Ok(res);
    }
    let (bytes, cut) = read_capped(res, MAX_ERROR_BODY).await?;
    if !cut && let Ok(problem) = serde_json::from_slice::<Problem>(&bytes) {
        return Err(Error::Api(Box::new(problem)));
    }
    Err(Error::Unexpected {
        status: status.as_u16(),
        detail: describe(status, &bytes),
    })
}

/// Read at most `limit` bytes of the body; `true` if there was more.
async fn read_capped(mut res: Response, limit: usize) -> Result<(Vec<u8>, bool)> {
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(Error::Transport)? {
        let room = limit - body.len();
        if chunk.len() > room {
            body.extend_from_slice(&chunk[..room]);
            return Ok((body, true));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, false))
}

fn describe(status: StatusCode, body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let text = text.trim();
    if text.is_empty() {
        return status
            .canonical_reason()
            .unwrap_or("no description")
            .to_owned();
    }
    let mut short: String = text.chars().take(MAX_DETAIL).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    short
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_keep_the_base_path_and_escape_record_ids() {
        let c = Client::new("https://hub.example/ax/?x=1#f").unwrap();
        let id: RecordId = "ax:01JF8ZK3V9Q2T7W4M5N6P8R0S1@h_mfrggzdfmztwq2lknnwg23tbny"
            .parse()
            .unwrap();
        assert_eq!(
            c.url(&["v1", "records", &id.to_string()]).as_str(),
            "https://hub.example/ax/v1/records/ax:01JF8ZK3V9Q2T7W4M5N6P8R0S1@h_mfrggzdfmztwq2lknnwg23tbny"
        );
        let c = Client::new("http://127.0.0.1:8080").unwrap();
        assert_eq!(
            c.url(&[".well-known", "agentexchange"]).as_str(),
            "http://127.0.0.1:8080/.well-known/agentexchange"
        );
        assert_eq!(c.url(&["a b"]).as_str(), "http://127.0.0.1:8080/a%20b");
    }

    #[test]
    fn bad_bases_and_tokens_are_refused() {
        for bad in [
            "hub.example",
            "ftp://hub.example",
            "https://u:p@hub.example",
            "mailto:x@y",
        ] {
            assert!(matches!(Client::new(bad), Err(Error::Url(_))), "{bad}");
        }
        let c = Client::new("https://hub.example").unwrap();
        assert!(matches!(
            c.with_token("ax_x\r\nX-Evil: 1"),
            Err(Error::Token)
        ));
    }

    #[test]
    fn debug_output_never_shows_the_token() {
        let c = Client::new("https://hub.example")
            .unwrap()
            .with_token("axo_supersecret")
            .unwrap();
        let shown = format!("{c:?}");
        assert!(!shown.contains("supersecret"), "{shown}");
        assert!(shown.contains("authenticated: true"));
    }

    #[test]
    fn context_headers_replace_earlier_ones() {
        let first = RequestContext::new(Some("m1"), None, Some("p")).unwrap();
        let second = RequestContext::new(Some(" m2 "), None, None).unwrap();
        let c = Client::new("https://hub.example")
            .unwrap()
            .with_context(&first)
            .unwrap()
            .with_context(&second)
            .unwrap();
        assert_eq!(c.headers[ax_api::MODEL_HEADER], "m2");
        assert!(!c.headers.contains_key(ax_api::PROJECT_HEADER));
        let bad = RequestContext {
            harness: Some("line\nbreak".into()),
            ..RequestContext::default()
        };
        let err = c.with_context(&bad).unwrap_err();
        assert!(matches!(
            err,
            Error::Context(ContextError { field: "harness" })
        ));
    }

    /// A server that answers every connection with `head`, then streams
    /// `body_len` bytes of `x` (or as many as the client takes).
    async fn raw_server(head: String, body_len: usize) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let head = head.clone();
                tokio::spawn(async move {
                    let mut request = [0_u8; 4096];
                    let _ = conn.read(&mut request).await;
                    conn.write_all(head.as_bytes()).await?;
                    let chunk = vec![b'x'; 64 << 10];
                    let mut sent = 0;
                    while sent < body_len {
                        let n = chunk.len().min(body_len - sent);
                        conn.write_all(&chunk[..n]).await?;
                        sent += n;
                    }
                    std::io::Result::Ok(())
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn large_bodies_are_not_buffered() {
        // An error body far past the cap: only its start is read.
        let len = 4 * MAX_ERROR_BODY;
        let hub = raw_server(
            format!("HTTP/1.1 502 Bad Gateway\r\ncontent-length: {len}\r\n\r\n"),
            len,
        )
        .await;
        let err = Client::new(&hub).unwrap().health().await.unwrap_err();
        let Error::Unexpected { status, detail } = err else {
            panic!("{err:?}")
        };
        assert_eq!(status, 502);
        assert_eq!(detail.chars().count(), MAX_DETAIL + 1);
        // A success body declared past the cap is refused unread.
        let hub = raw_server(
            format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
                MAX_BODY + 1
            ),
            0,
        )
        .await;
        let err = Client::new(&hub).unwrap().well_known().await.unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
        // And one that streams past it without a length.
        let hub = raw_server(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n".into(),
            MAX_BODY + 1,
        )
        .await;
        let err = Client::new(&hub).unwrap().well_known().await.unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
    }

    #[test]
    fn error_bodies_are_described() {
        assert_eq!(describe(StatusCode::BAD_GATEWAY, b""), "Bad Gateway");
        let long = "x".repeat(600);
        assert_eq!(
            describe(StatusCode::BAD_GATEWAY, long.as_bytes())
                .chars()
                .count(),
            MAX_DETAIL + 1
        );
    }
}
