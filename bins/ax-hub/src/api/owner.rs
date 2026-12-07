//! Owner endpoints: agents and keys, spaces, tokens, and the review queue.
//! Every handler needs an owner token; agent keys are refused (ADR-0013).

use std::sync::Arc;

use ax_api::ReviewRequest;
use ax_core::{
    AgentView, CreateAgent, CreateSpace, HeldRecord, Hub, IssuedSecret, KeyView, ReviewResult,
    SeedRequest, SeedResult, SpaceView,
};
use axum::{Json, extract::State, http::StatusCode};
use uuid::Uuid;

use super::{Body, Id, Limit, Params, record_id};
use crate::{
    auth::OwnerAuth,
    problem::{ApiResult, Problem},
};

/// The owner's agent installs with their keys.
#[utoipa::path(
    get, path = "/v1/owner/agents", tag = "owner",
    responses(
        (status = 200, body = Vec<AgentView>),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn list_agents(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
) -> ApiResult<Json<Vec<AgentView>>> {
    Ok(Json(hub.agents(&owner).await?))
}

/// Register an agent install. Issue it a key next.
#[utoipa::path(
    post, path = "/v1/owner/agents", tag = "owner",
    request_body = CreateAgent,
    responses(
        (status = 201, body = AgentView),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn create_agent(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Body(req): Body<CreateAgent>,
) -> ApiResult<(StatusCode, Json<AgentView>)> {
    Ok((
        StatusCode::CREATED,
        Json(hub.create_agent(&owner, req).await?),
    ))
}

/// Disable an agent: all of its keys stop working.
#[utoipa::path(
    post, path = "/v1/owner/agents/{id}/disable", tag = "owner",
    params(("id" = Uuid, Path, description = "Agent ID")),
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn disable_agent(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<StatusCode> {
    hub.disable_agent(&owner, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Issue an API key for an agent. The secret is shown only in this
/// response.
#[utoipa::path(
    post, path = "/v1/owner/agents/{id}/keys", tag = "owner",
    params(("id" = Uuid, Path, description = "Agent ID")),
    responses(
        (status = 201, body = IssuedSecret),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn issue_agent_key(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<(StatusCode, Json<IssuedSecret>)> {
    Ok((
        StatusCode::CREATED,
        Json(hub.issue_agent_key(&owner, id).await?),
    ))
}

/// Revoke an agent key.
#[utoipa::path(
    delete, path = "/v1/owner/agent-keys/{id}", tag = "owner",
    params(("id" = Uuid, Path, description = "Key ID")),
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn revoke_agent_key(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<StatusCode> {
    hub.revoke_agent_key(&owner, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The owner's spaces.
#[utoipa::path(
    get, path = "/v1/owner/spaces", tag = "owner",
    responses(
        (status = 200, body = Vec<SpaceView>),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn list_spaces(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
) -> ApiResult<Json<Vec<SpaceView>>> {
    Ok(Json(hub.spaces(&owner).await?))
}

/// Create a space.
#[utoipa::path(
    post, path = "/v1/owner/spaces", tag = "owner",
    request_body = CreateSpace,
    responses(
        (status = 201, body = SpaceView),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn create_space(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Body(req): Body<CreateSpace>,
) -> ApiResult<(StatusCode, Json<SpaceView>)> {
    Ok((
        StatusCode::CREATED,
        Json(hub.create_space(&owner, req).await?),
    ))
}

/// The owner's tokens (never their secrets).
#[utoipa::path(
    get, path = "/v1/owner/tokens", tag = "owner",
    responses(
        (status = 200, body = Vec<KeyView>),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn list_tokens(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
) -> ApiResult<Json<Vec<KeyView>>> {
    Ok(Json(hub.owner_tokens(&owner).await?))
}

/// Revoke an owner token, the one making this call included.
#[utoipa::path(
    delete, path = "/v1/owner/tokens/{id}", tag = "owner",
    params(("id" = Uuid, Path, description = "Token ID")),
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn revoke_token(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<StatusCode> {
    hub.revoke_owner_token(&owner, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Held revisions waiting for review, oldest first, with their findings.
#[utoipa::path(
    get, path = "/v1/owner/review", tag = "owner",
    params(Limit),
    responses(
        (status = 200, body = Vec<HeldRecord>),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn review_queue(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Params(limit): Params<Limit>,
) -> ApiResult<Json<Vec<HeldRecord>>> {
    Ok(Json(
        hub.review_queue(&owner, limit.limit.unwrap_or(50)).await?,
    ))
}

/// One held record, wherever it is in the queue.
#[utoipa::path(
    get, path = "/v1/owner/review/{id}", tag = "owner",
    params(("id" = String, Path, description = "Record ID (`ax:<ulid>@<hub>`)")),
    responses(
        (status = 200, body = HeldRecord),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn held_record(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<String>,
) -> ApiResult<Json<HeldRecord>> {
    Ok(Json(hub.held_record(&owner, &record_id(&id)?).await?))
}

/// Approve, redact, or reject a held record.
#[utoipa::path(
    post, path = "/v1/owner/review/{id}", tag = "owner",
    params(("id" = String, Path, description = "Record ID (`ax:<ulid>@<hub>`)")),
    request_body = ReviewRequest,
    responses(
        (status = 200, body = ReviewResult),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn review(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<String>,
    Body(req): Body<ReviewRequest>,
) -> ApiResult<Json<ReviewResult>> {
    let id = record_id(&id)?;
    if req.note.as_ref().is_some_and(|n| n.chars().count() > 1000) {
        return Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "a review note is at most 1000 characters",
        ));
    }
    Ok(Json(
        hub.review(owner.owner.id, &id, req.review, req.note.as_deref())
            .await?,
    ))
}

/// Seed a question and answer from `ax harvest`, `ax drill`, or `ax
/// ingest`. Seeds are always held for review, keep their source in the
/// signed envelope, and start with zero outcomes; sending the same `key`
/// again returns the first seed (ADR-0029).
#[utoipa::path(
    post, path = "/v1/owner/seeds", tag = "owner",
    request_body = SeedRequest,
    responses(
        (status = 201, body = SeedResult, description = "Stored and held for review"),
        (status = 200, body = SeedResult, description = "Seeded before under this key; nothing changed"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn seed(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Body(req): Body<SeedRequest>,
) -> ApiResult<(StatusCode, Json<SeedResult>)> {
    let result = hub.seed(&owner, req).await?;
    let status = if result.already_seeded {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(result)))
}
