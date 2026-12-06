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
pub mod context;
pub mod hub;
pub mod owner;
pub mod problem;

pub use agent::{
    AnswerSummary, Ask, AskResult, Evidence, FindingSummary, GetResponse, ListOpenQuestions, MeToo,
    MeTooResult, MyQuestion, MyQuestions, OpenQuestionView, OpenQuestions, Pass, PendingReport,
    PendingReports, PostAnswer, PostSolution, PostSolutionResult, Posted, QuestionRef,
    RecordStatus, RecordView, ReportOutcome, SearchHit, SearchMode, SearchRequest, SearchResponse,
};
pub use context::{
    ContextError, HARNESS_HEADER, MAX_CONTEXT_LEN, MODEL_HEADER, PROJECT_HEADER, RequestContext,
};
pub use hub::{Endpoints, PublishedKey, WellKnown};
pub use owner::{
    AgentView, CreateAgent, CreateSpace, HeldRecord, IssuedSecret, KeyView, Review, ReviewRequest,
    ReviewResult, SpaceView,
};
pub use problem::{PROBLEM_JSON, Problem};
