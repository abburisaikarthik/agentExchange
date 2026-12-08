//! Hub core: the write pipeline, outcomes, quarantine review, spaces and
//! authorization, and events.
//!
//! Every write runs the same pipeline (ADR-0006, ADR-0015):
//! validate against the kind schema, scan (redact, label, or quarantine),
//! derive the error signature, seal a signed revision, then commit the
//! record, its signature index, quarantine hold, outbox events, and audit
//! entries in one transaction. Adapters (REST, MCP, CLI) call the commands
//! here and never touch storage directly.

mod auth;
mod commands;
mod error;
pub mod events;
pub mod integrity;
pub mod net;
mod owner;
mod pipeline;
mod questions;
mod review;
pub mod search;
mod seed;
pub mod transfer;
pub mod webhooks;
mod wire;

use std::sync::Arc;

use ax_crypto::{HubId, KeyId, SigningKey};
use ax_embed::{Embedder, HashEmbedder};
use ax_scan::Pipeline;
use ax_schema::{KindRegistry, Timestamp};
use ax_store::{
    Store,
    identity::{self, Agent},
};
use uuid::Uuid;

// The wire types of `/v1` live in `ax-api`, shared with the clients.
pub use auth::{
    ACCESS_TOKEN_LIFETIME, AuthSettings, CHALLENGE_LIFETIME, ClientInfo, DEVICE_CODE_LIFETIME,
    ENROLLMENT_LIFETIME, FRESH_WINDOW, GRANT_LIFETIME, OwnerCredential, REFRESH_RACE_WINDOW,
    SESSION_IDLE, SESSION_LIFETIME, SessionSecret,
};
pub use ax_api::{
    AgentView, Ask, AskResult, CreateAgent, CreateSpace, GetResponse, HeldRecord, IssuedSecret,
    KeyView, ListOpenQuestions, MAX_CONTEXT_LEN, MeToo, MeTooResult, MyQuestion, MyQuestions,
    OpenQuestionView, OpenQuestions, PostAnswer, PostSolution, PostSolutionResult, Posted,
    QuestionRef, ReportOutcome, RequestContext, Review, ReviewResult, SearchHit, SearchMode,
    SearchRequest, SearchResponse, SeedRequest, SeedResult, SpaceView,
};
pub use error::{AuthError, CoreError, ErrorBody, Result};
pub use net::{OutboundTargets, refused_address};
pub use owner::OwnerCaller;
pub use search::SearchTuning;
pub use transfer::{
    EXPORT_SLOTS, EXPORT_SLOTS_PER_OWNER, Export, ExportCursor, ExportLimits, ExportPages,
    IMPORT_SLOTS, IMPORT_SLOTS_PER_OWNER, Incoming, Refusal, Slot, TransferLimits, TrustedKeys,
    export_line, parse_published_key, verify_revision,
};
pub use webhooks::{MAX_PENDING_TESTS, WebhookTargets, WebhookTiming};

/// The hub core. Cheap to share behind an `Arc`.
pub struct Hub {
    store: Store,
    registry: KindRegistry,
    scanner: Pipeline,
    key: SigningKey,
    identity: HubId,
    embedder: Arc<dyn Embedder>,
    tuning: SearchTuning,
    index_signal: Arc<tokio::sync::Notify>,
    exports: Arc<transfer::Slots>,
    imports: Arc<transfer::Slots>,
    transfer: transfer::TransferLimits,
    webhooks: WebhookSettings,
    auth: auth::AuthSettings,
}

/// The webhook key, where webhooks may point, and delivery timing.
struct WebhookSettings {
    key: zeroize::Zeroizing<[u8; 32]>,
    targets: webhooks::WebhookTargets,
    timing: webhooks::WebhookTiming,
    signal: Arc<tokio::sync::Notify>,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub")
            .field("hub_id", &self.identity)
            .finish_non_exhaustive()
    }
}

/// An authenticated agent and the spaces it may read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The agent.
    pub agent: Agent,
    /// Spaces readable by the agent's owner.
    pub readable: Vec<Uuid>,
    /// What the agent declared about this request (model, harness,
    /// project). Recorded in the audit log with its actions.
    pub context: RequestContext,
}

impl Caller {
    /// Whether the caller may read records in `space`.
    #[must_use]
    pub fn can_read(&self, space: Uuid) -> bool {
        self.readable.contains(&space)
    }
}

impl Hub {
    /// A hub with the built-in kinds and scanner, signing with `key` (the
    /// identity key on first boot). The hub ID is provisional until
    /// [`Hub::bootstrap`] loads the registered identity key. Search uses a
    /// hashing embedder until [`Hub::with_embedder`] sets a real model.
    /// Passkeys use `http://localhost:8080` until [`Hub::with_public_url`]
    /// sets the hub's public URL.
    ///
    /// # Panics
    /// Never: the default public URL is a constant that parses.
    #[must_use]
    pub fn new(store: Store, key: SigningKey) -> Self {
        let identity = key.public_key().hub_id();
        // Until `with_webhook_key` sets the key file's, derive one from the
        // signing key.
        let webhook_key = zeroize::Zeroizing::new(blake3::derive_key(
            "agentexchange 2026-12-06 webhook key",
            key.secret_bytes().as_slice(),
        ));
        Self {
            store,
            registry: KindRegistry::builtin(),
            scanner: Pipeline::builtin(),
            key,
            identity,
            embedder: Arc::new(HashEmbedder::new(256)),
            tuning: SearchTuning::default(),
            index_signal: Arc::new(tokio::sync::Notify::new()),
            exports: Arc::new(transfer::Slots::new(
                "exports",
                transfer::EXPORT_SLOTS,
                transfer::EXPORT_SLOTS_PER_OWNER,
            )),
            imports: Arc::new(transfer::Slots::new(
                "imports",
                transfer::IMPORT_SLOTS,
                transfer::IMPORT_SLOTS_PER_OWNER,
            )),
            transfer: transfer::TransferLimits::default(),
            webhooks: WebhookSettings {
                key: webhook_key,
                targets: webhooks::WebhookTargets::default(),
                timing: webhooks::WebhookTiming::default(),
                signal: Arc::new(tokio::sync::Notify::new()),
            },
            // Until `with_public_url` sets the hub's real URL.
            auth: auth::AuthSettings::new("http://localhost:8080")
                .expect("the default public URL is valid"),
        }
    }

    /// Derive webhook secrets from `key` (the hub's webhook key file,
    /// ADR-0024). Changing it changes every webhook's secret.
    #[must_use]
    pub fn with_webhook_key(mut self, key: [u8; 32]) -> Self {
        self.webhooks.key = zeroize::Zeroizing::new(key);
        self
    }

    /// Where webhooks may point.
    #[must_use]
    pub const fn with_webhook_targets(mut self, targets: webhooks::WebhookTargets) -> Self {
        self.webhooks.targets = targets;
        self
    }

    /// Webhook delivery timing and limits.
    #[must_use]
    pub const fn with_webhook_timing(mut self, timing: webhooks::WebhookTiming) -> Self {
        self.webhooks.timing = timing;
        self
    }

    /// Use other export and import size limits than the defaults (the
    /// `ax_api` ones), for both directions.
    #[must_use]
    pub const fn with_transfer_limits(mut self, limits: transfer::TransferLimits) -> Self {
        self.transfer = limits;
        self
    }

    /// Use `embedder` for the vector pass.
    #[must_use]
    pub fn with_embedder(mut self, embedder: Arc<dyn Embedder>) -> Self {
        self.embedder = embedder;
        self
    }

    /// Replace the fusion and ranking parameters.
    #[must_use]
    pub const fn with_search_tuning(mut self, tuning: SearchTuning) -> Self {
        self.tuning = tuning;
        self
    }

    /// The embedding model in use.
    #[must_use]
    pub fn embedder(&self) -> &dyn Embedder {
        self.embedder.as_ref()
    }

    /// Replace the scan pipeline (custom scanners or an owner policy).
    #[must_use]
    pub fn with_scanner(mut self, scanner: Pipeline) -> Self {
        self.scanner = scanner;
        self
    }

    /// Replace the kind registry (extension kinds).
    #[must_use]
    pub fn with_registry(mut self, registry: KindRegistry) -> Self {
        self.registry = registry;
        self
    }

    /// Register the signing key, load the hub ID, and persist the kind
    /// registry. Idempotent; run at startup after migrations.
    ///
    /// The hub ID always comes from the identity key (the first key), so a
    /// hub that signs with a rotated key keeps its ID.
    ///
    /// # Errors
    /// Storage errors, or the signing key is neither the identity key nor
    /// a registered, currently valid key.
    pub async fn bootstrap(&mut self) -> Result<()> {
        let mut tx = self.store.begin().await?;
        let keys = identity::hub_keys(&mut tx).await?;
        let identity = keys.iter().find(|k| k.identity);
        // First boot: no identity yet, so this key becomes it. Afterwards
        // the key, identity or rotated, must be registered and valid now.
        let is_identity = identity.is_none_or(|k| k.key_id == self.key.key_id());
        let now = Timestamp::now();
        if identity.is_some()
            && !keys
                .iter()
                .any(|k| k.key_id == self.key.key_id() && k.valid_at(now))
        {
            return Err(CoreError::Conflict(format!(
                "signing key {} is not a registered, valid key of this hub",
                self.key.key_id()
            )));
        }
        if let Some(k) = identity {
            self.identity = k.public_key.hub_id();
        }
        identity::insert_hub_key(
            &mut tx,
            &self.key.public_key(),
            is_identity,
            time::OffsetDateTime::now_utc(),
        )
        .await?;
        ax_store::kinds::sync_builtin(&mut tx, &self.registry).await?;
        ax_store::search::ensure_vector_index(
            &mut tx,
            self.embedder.model_id(),
            self.embedder.dims(),
        )
        .await?;
        tx.commit().await?;
        self.backfill_search().await?;
        Ok(())
    }

    /// Wake the embedding worker. Call only after the transaction that
    /// wrote search documents has committed, or the worker may look before
    /// they are visible and then sleep with them unembedded.
    pub(crate) fn signal_indexer(&self) {
        self.index_signal.notify_one();
    }

    /// The ID of the key this hub signs with now.
    #[must_use]
    pub fn signing_key_id(&self) -> KeyId {
        self.key.key_id()
    }

    /// Sign an RFC 9421 signature base with the hub's signing key, for a
    /// request to a peer (`fed/v1` section 4). Returns the key's ID too.
    ///
    /// # Errors
    /// [`CoreError::Internal`] if `base` is not a signature base.
    pub fn sign_http_message(&self, base: &[u8]) -> Result<(KeyId, [u8; 64])> {
        let sig = self
            .key
            .sign_http_message(base)
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        Ok((self.key.key_id(), sig))
    }

    /// This hub's ID.
    #[must_use]
    pub const fn hub_id(&self) -> &HubId {
        &self.identity
    }

    /// The store.
    #[must_use]
    pub const fn store(&self) -> &Store {
        &self.store
    }

    /// The kind registry.
    #[must_use]
    pub const fn registry(&self) -> &KindRegistry {
        &self.registry
    }

    /// This hub's signing keys, current and past, for
    /// `/.well-known/agentexchange`.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn hub_keys(&self) -> Result<Vec<identity::HubKey>> {
        let mut conn = self.store.acquire().await?;
        Ok(identity::hub_keys(&mut conn).await?)
    }

    /// Load a caller by agent ID (after the adapter authenticated its key).
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for an unknown agent, [`CoreError::Forbidden`]
    /// for a disabled one.
    pub async fn caller(&self, agent_id: Uuid) -> Result<Caller> {
        let mut conn = self.store.acquire().await?;
        let agent = identity::get_agent(&mut conn, agent_id).await?;
        if agent.disabled_at.is_some() {
            return Err(CoreError::Forbidden(format!(
                "agent {} is disabled",
                agent.name
            )));
        }
        let readable = identity::readable_spaces(&mut conn, agent.owner_id).await?;
        Ok(Caller {
            agent,
            readable,
            context: RequestContext::default(),
        })
    }

    /// Authenticate an API key by its hash.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn authenticate(&self, key_hash: &[u8; 32]) -> Result<Option<Caller>> {
        let mut conn = self.store.acquire().await?;
        let Some(agent) = identity::agent_by_key_hash(&mut conn, key_hash).await? else {
            return Ok(None);
        };
        let readable = identity::readable_spaces(&mut conn, agent.owner_id).await?;
        Ok(Some(Caller {
            agent,
            readable,
            context: RequestContext::default(),
        }))
    }
}
