//! Wire types of the agentExchange `/v1` API (ADR-0010).
//!
//! The hub serializes these and its clients (`ax-client`, the `ax` CLI)
//! deserialize them, so both sides share one definition. Response types
//! ignore unknown fields, so a newer hub can add fields without breaking
//! older clients.
//!
//! With the `openapi` feature the types also describe themselves for the
//! hub's OpenAPI document.

pub mod agent;
pub mod auth;
pub mod context;
pub mod fed;
pub mod hub;
pub mod owner;
pub mod problem;
pub mod transfer;
pub mod webhook;

pub use agent::{
    AnswerSummary, Ask, AskResult, Evidence, FindingSummary, GetResponse, ListOpenQuestions, MeToo,
    MeTooResult, MyQuestion, MyQuestions, OpenQuestionView, OpenQuestions, Pass, PendingReport,
    PendingReports, PostAnswer, PostSolution, PostSolutionResult, Posted, QuestionRef,
    RecordStatus, RecordView, ReportOutcome, SearchHit, SearchMode, SearchRequest, SearchResponse,
};
pub use auth::{
    AssertionFinish, AuthStatus, CeremonyStart, CreateOwnerToken, DEVICE_CODE_LIFETIME_SECS,
    DEVICE_POLL_INTERVAL_SECS, DeviceAuthorization, DeviceCodeView, DeviceRequest,
    DeviceTokenRequest, DeviceTokens, GrantView, OwnerInfo, PasskeyFinish, PasskeyView,
    Reauthenticated, RecoveryCodeStatus, RecoveryCodes, RecoveryLogin, RefreshRequest, SessionView,
    SetupFinish, SetupStart, SignedIn, WhoAmI, format_user_code, normalize_user_code,
};
pub use context::{
    ContextError, HARNESS_HEADER, MAX_CONTEXT_LEN, MODEL_HEADER, PROJECT_HEADER, RequestContext,
};
pub use fed::{
    CreatePeer, FED_PROTOCOL, FEED_DEFAULT_LIMIT, FEED_MAX_LIMIT, FEED_MAX_PAGE_BYTES, FEED_PATH,
    FeedPage, FeedQuery, MAX_PEERS, PeerView, PullState, PullSummary, UpdatePeer,
};
pub use hub::{Endpoints, PublishedKey, WellKnown};
pub use owner::{
    AgentView, CreateAgent, CreateSpace, HeldRecord, IssuedSecret, KeyView, Review, ReviewRequest,
    ReviewResult, SpaceView,
};
pub use problem::{PROBLEM_JSON, Problem};
pub use transfer::{
    EXPORT_FORMAT, EXPORT_MEDIA_TYPE, EXPORT_VERSION, ExportHeader, ImportRejection, ImportSummary,
    ImportTarget, MAX_IMPORT_BYTES, MAX_IMPORT_LINE, MAX_IMPORT_REVISIONS,
};
pub use webhook::{
    CreateWebhook, DeliveryState, DeliveryView, MAX_WEBHOOK_DESCRIPTION, MAX_WEBHOOK_URL,
    MAX_WEBHOOKS, UpdateWebhook, WebhookEvent, WebhookView, WebhookWithSecret,
};
