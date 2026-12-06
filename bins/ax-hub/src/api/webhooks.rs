//! Webhook endpoints (ADR-0024), for owner tokens. Deliveries are signed
//! the Standard Webhooks way; a webhook's secret appears only in the
//! answers to creating it and to rotating it.

use std::sync::Arc;

use ax_api::{CreateWebhook, DeliveryView, UpdateWebhook, WebhookView, WebhookWithSecret};
use ax_core::Hub;
use axum::{Json, extract::State, http::StatusCode};
use uuid::Uuid;

use super::{Body, Id, Limit, Params};
use crate::{auth::OwnerAuth, problem::ApiResult};

/// The owner's webhooks.
#[utoipa::path(
    get, path = "/v1/owner/webhooks", tag = "owner",
    responses(
        (status = 200, body = Vec<WebhookView>),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn list(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
) -> ApiResult<Json<Vec<WebhookView>>> {
    Ok(Json(hub.webhooks(&owner).await?))
}

/// Create a webhook. The URL must be `https://` and resolve only to
/// public addresses. The signing secret is in this response only.
#[utoipa::path(
    post, path = "/v1/owner/webhooks", tag = "owner",
    request_body = CreateWebhook,
    responses(
        (status = 201, body = WebhookWithSecret),
        (status = 409, description = "`conflict`: the owner already has 20 webhooks.",
         body = ax_api::Problem, content_type = "application/problem+json"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn create(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Body(req): Body<CreateWebhook>,
) -> ApiResult<(StatusCode, Json<WebhookWithSecret>)> {
    Ok((
        StatusCode::CREATED,
        Json(hub.create_webhook(&owner, req).await?),
    ))
}

/// One webhook.
#[utoipa::path(
    get, path = "/v1/owner/webhooks/{id}", tag = "owner",
    params(("id" = Uuid, Path, description = "Webhook ID")),
    responses(
        (status = 200, body = WebhookView),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn get(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<Json<WebhookView>> {
    Ok(Json(hub.webhook(&owner, id).await?))
}

/// Change a webhook; absent fields stay. Enabling it, or giving it a new
/// URL, clears its failure state.
#[utoipa::path(
    patch, path = "/v1/owner/webhooks/{id}", tag = "owner",
    params(("id" = Uuid, Path, description = "Webhook ID")),
    request_body = UpdateWebhook,
    responses(
        (status = 200, body = WebhookView),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn update(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
    Body(req): Body<UpdateWebhook>,
) -> ApiResult<Json<WebhookView>> {
    Ok(Json(hub.update_webhook(&owner, id, req).await?))
}

/// Delete a webhook and its delivery history.
#[utoipa::path(
    delete, path = "/v1/owner/webhooks/{id}", tag = "owner",
    params(("id" = Uuid, Path, description = "Webhook ID")),
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn delete(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<StatusCode> {
    hub.delete_webhook(&owner, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Give a webhook a new signing secret, in this response only. The old
/// one keeps signing alongside it for 24 hours.
#[utoipa::path(
    post, path = "/v1/owner/webhooks/{id}/rotate-secret", tag = "owner",
    params(("id" = Uuid, Path, description = "Webhook ID")),
    responses(
        (status = 200, body = WebhookWithSecret),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn rotate_secret(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<Json<WebhookWithSecret>> {
    Ok(Json(hub.rotate_webhook_secret(&owner, id).await?))
}

/// Send a webhook a `webhook.test` event. Watch its deliveries for the
/// result.
#[utoipa::path(
    post, path = "/v1/owner/webhooks/{id}/test", tag = "owner",
    params(("id" = Uuid, Path, description = "Webhook ID")),
    responses(
        (status = 202, body = DeliveryView),
        (status = 409, description = "`conflict`: 10 test events are already waiting.",
         body = ax_api::Problem, content_type = "application/problem+json"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn test(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<(StatusCode, Json<DeliveryView>)> {
    Ok((
        StatusCode::ACCEPTED,
        Json(hub.test_webhook(&owner, id).await?),
    ))
}

/// A webhook's newest deliveries, newest first.
#[utoipa::path(
    get, path = "/v1/owner/webhooks/{id}/deliveries", tag = "owner",
    params(("id" = Uuid, Path, description = "Webhook ID"), Limit),
    responses(
        (status = 200, body = Vec<DeliveryView>),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn deliveries(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
    Params(limit): Params<Limit>,
) -> ApiResult<Json<Vec<DeliveryView>>> {
    Ok(Json(hub.webhook_deliveries(&owner, id, limit.limit).await?))
}

/// Queue a failed delivery again, with a fresh set of attempts.
#[utoipa::path(
    post, path = "/v1/owner/webhooks/{id}/deliveries/{delivery}/retry", tag = "owner",
    params(
        ("id" = Uuid, Path, description = "Webhook ID"),
        ("delivery" = i64, Path, description = "Delivery ID"),
    ),
    responses(
        (status = 202, body = DeliveryView),
        (status = 409, description = "`conflict`: the delivery hasn't failed.",
         body = ax_api::Problem, content_type = "application/problem+json"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn retry(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id((id, delivery)): Id<(Uuid, i64)>,
) -> ApiResult<(StatusCode, Json<DeliveryView>)> {
    Ok((
        StatusCode::ACCEPTED,
        Json(hub.retry_webhook_delivery(&owner, id, delivery).await?),
    ))
}
