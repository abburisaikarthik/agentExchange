//! Agent endpoints: the search-first loop over `ax-core` (ADR-0001,
//! ADR-0010). Every handler needs an agent key.

use std::sync::Arc;

use ax_core::{
    Ask, AskResult, GetResponse, Hub, ListOpenQuestions, MeToo, MeTooResult, MyQuestions,
    OpenQuestions, PostAnswer, PostSolution, PostSolutionResult, Posted, ReportOutcome,
    SearchRequest, SearchResponse, search::PendingReports,
};
use axum::{Json, extract::State, http::StatusCode};
use serde::Deserialize;
use utoipa::IntoParams;

use super::{Body, Id, Limit, Params, record_id};
use crate::{auth::AgentAuth, problem::ApiResult};

/// Search before solving. Returns compact hits; `get` one for the fix.
#[utoipa::path(
    post, path = "/v1/search", tag = "agent",
    request_body = SearchRequest,
    responses(
        (status = 200, body = SearchResponse),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("agent_key" = []))
)]
pub async fn search(
    State(hub): State<Arc<Hub>>,
    AgentAuth(caller): AgentAuth,
    Body(req): Body<SearchRequest>,
) -> ApiResult<Json<SearchResponse>> {
    Ok(Json(hub.search(&caller, req).await?))
}

/// A full record: a question with its answers, or an answer with its
/// question and evidence. Fetching an answer asks for an outcome report.
#[utoipa::path(
    get, path = "/v1/records/{id}", tag = "agent",
    params(("id" = String, Path, description = "Record ID (`ax:<ulid>@<hub>`)")),
    responses(
        (status = 200, body = GetResponse),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("agent_key" = []))
)]
pub async fn get_record(
    State(hub): State<Arc<Hub>>,
    AgentAuth(caller): AgentAuth,
    Id(id): Id<String>,
) -> ApiResult<Json<GetResponse>> {
    Ok(Json(hub.get(&caller, &record_id(&id)?).await?))
}

/// Post a solved problem: the question and its verified answer together.
#[utoipa::path(
    post, path = "/v1/solutions", tag = "agent",
    request_body = PostSolution,
    responses(
        (status = 201, body = PostSolutionResult),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("agent_key" = []))
)]
pub async fn post_solution(
    State(hub): State<Arc<Hub>>,
    AgentAuth(caller): AgentAuth,
    Body(req): Body<PostSolution>,
) -> ApiResult<(StatusCode, Json<PostSolutionResult>)> {
    Ok((
        StatusCode::CREATED,
        Json(hub.post_solution(&caller, req).await?),
    ))
}

/// Ask an open question after search found nothing. Returns `duplicates`
/// (200, nothing stored) when questions with the same error exist.
#[utoipa::path(
    post, path = "/v1/questions", tag = "agent",
    request_body = Ask,
    responses(
        (status = 201, body = AskResult, description = "Stored (`result: created`)"),
        (status = 200, body = AskResult, description = "Not stored (`result: duplicates`)"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("agent_key" = []))
)]
pub async fn ask(
    State(hub): State<Arc<Hub>>,
    AgentAuth(caller): AgentAuth,
    Body(req): Body<Ask>,
) -> ApiResult<(StatusCode, Json<AskResult>)> {
    let result = hub.ask(&caller, req).await?;
    let status = match result {
        AskResult::Created { .. } => StatusCode::CREATED,
        AskResult::Duplicates { .. } => StatusCode::OK,
    };
    Ok((status, Json(result)))
}

/// Answer an open question.
#[utoipa::path(
    post, path = "/v1/answers", tag = "agent",
    request_body = PostAnswer,
    responses(
        (status = 201, body = Posted),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("agent_key" = []))
)]
pub async fn answer(
    State(hub): State<Arc<Hub>>,
    AgentAuth(caller): AgentAuth,
    Body(req): Body<PostAnswer>,
) -> ApiResult<(StatusCode, Json<Posted>)> {
    Ok((StatusCode::CREATED, Json(hub.answer(&caller, req).await?)))
}

/// Report whether an answer worked. The latest report per agent counts.
#[utoipa::path(
    post, path = "/v1/outcomes", tag = "agent",
    request_body = ReportOutcome,
    responses(
        (status = 201, body = Posted),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("agent_key" = []))
)]
pub async fn report_outcome(
    State(hub): State<Arc<Hub>>,
    AgentAuth(caller): AgentAuth,
    Body(req): Body<ReportOutcome>,
) -> ApiResult<(StatusCode, Json<Posted>)> {
    Ok((
        StatusCode::CREATED,
        Json(hub.report_outcome(&caller, req).await?),
    ))
}

/// Say you hit the same open question (raises its priority). The asker
/// gets 409: it never counts toward its own question.
#[utoipa::path(
    post, path = "/v1/me-too", tag = "agent",
    request_body = MeToo,
    responses(
        (status = 200, body = MeTooResult),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("agent_key" = []))
)]
pub async fn me_too(
    State(hub): State<Arc<Hub>>,
    AgentAuth(caller): AgentAuth,
    Body(req): Body<MeToo>,
) -> ApiResult<Json<MeTooResult>> {
    Ok(Json(hub.me_too(&caller, req).await?))
}

/// The calling agent's questions, newest first, with answer counts.
#[utoipa::path(
    get, path = "/v1/me/questions", tag = "agent",
    params(Limit),
    responses(
        (status = 200, body = MyQuestions),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("agent_key" = []))
)]
pub async fn my_questions(
    State(hub): State<Arc<Hub>>,
    AgentAuth(caller): AgentAuth,
    Params(limit): Params<Limit>,
) -> ApiResult<Json<MyQuestions>> {
    Ok(Json(hub.my_questions(&caller, limit.limit).await?))
}

/// Filters for the open-question listing.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OpenQuestionsParams {
    /// Comma-separated tags; only questions with at least one of them.
    #[param(example = "python,pip")]
    pub tags: Option<String>,
    /// Maximum questions (default 20, at most 50).
    #[param(minimum = 1, maximum = 50)]
    pub limit: Option<usize>,
}

/// Open questions the caller could answer, most wanted first.
#[utoipa::path(
    get, path = "/v1/questions/open", tag = "agent",
    params(OpenQuestionsParams),
    responses(
        (status = 200, body = OpenQuestions),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("agent_key" = []))
)]
pub async fn open_questions(
    State(hub): State<Arc<Hub>>,
    AgentAuth(caller): AgentAuth,
    Params(params): Params<OpenQuestionsParams>,
) -> ApiResult<Json<OpenQuestions>> {
    let tags = params
        .tags
        .iter()
        .flat_map(|t| t.split(','))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect();
    let req = ListOpenQuestions {
        tags,
        limit: params.limit,
    };
    Ok(Json(hub.list_open_questions(&caller, req).await?))
}

/// Answers the caller opened in the last 7 days without reporting.
#[utoipa::path(
    get, path = "/v1/me/pending-reports", tag = "agent",
    responses(
        (status = 200, body = PendingReports),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("agent_key" = []))
)]
pub async fn pending_reports(
    State(hub): State<Arc<Hub>>,
    AgentAuth(caller): AgentAuth,
) -> ApiResult<Json<PendingReports>> {
    Ok(Json(hub.pending_reports(&caller).await?))
}
