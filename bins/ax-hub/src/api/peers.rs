//! Peer hubs (ADR-0027), for owner tokens: which hubs may read the
//! owner's feed, with which keys, and which are pulled into which space.

use std::sync::Arc;

use ax_api::{CreatePeer, PeerView, PullSummary, UpdatePeer};
use ax_fed::Federation;
use axum::{Extension, Json, http::StatusCode};
use uuid::Uuid;

use super::{Body, Id};
use crate::{auth::OwnerAuth, problem::ApiResult};

/// The owner's peers.
#[utoipa::path(
    get, path = "/v1/owner/peers", tag = "owner", operation_id = "list_peers",
    responses(
        (status = 200, body = Vec<PeerView>),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []))
)]
pub async fn list(
    Extension(fed): Extension<Arc<Federation>>,
    OwnerAuth(owner): OwnerAuth,
) -> ApiResult<Json<Vec<PeerView>>> {
    Ok(Json(fed.peers(&owner).await?))
}

/// Add a peer. The hub reads `/.well-known/agentexchange` at the URL
/// (`https://`, public addresses only), checks the hub there is `hub_id`,
/// and pins the keys it lists: from then on only those keys are accepted
/// for the peer's requests and revisions.
#[utoipa::path(
    post, path = "/v1/owner/peers", tag = "owner", operation_id = "create_peer",
    request_body = CreatePeer,
    responses(
        (status = 201, body = PeerView),
        (status = 409, description = "`conflict`: already a peer, or the owner has 50 peers.",
         body = ax_api::Problem, content_type = "application/problem+json"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []))
)]
pub async fn create(
    Extension(fed): Extension<Arc<Federation>>,
    OwnerAuth(owner): OwnerAuth,
    Body(req): Body<CreatePeer>,
) -> ApiResult<(StatusCode, Json<PeerView>)> {
    Ok((
        StatusCode::CREATED,
        Json(fed.create_peer(&owner, req).await?),
    ))
}

/// One peer.
#[utoipa::path(
    get, path = "/v1/owner/peers/{id}", tag = "owner", operation_id = "get_peer",
    params(("id" = Uuid, Path, description = "Peer ID")),
    responses(
        (status = 200, body = PeerView),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []))
)]
pub async fn get(
    Extension(fed): Extension<Arc<Federation>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<Json<PeerView>> {
    Ok(Json(fed.peer(&owner, id).await?))
}

/// Change a peer; absent fields stay. A new trust re-weights the outcome
/// reports already imported from it.
#[utoipa::path(
    patch, path = "/v1/owner/peers/{id}", tag = "owner", operation_id = "update_peer",
    params(("id" = Uuid, Path, description = "Peer ID")),
    request_body = UpdatePeer,
    responses(
        (status = 200, body = PeerView),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []))
)]
pub async fn update(
    Extension(fed): Extension<Arc<Federation>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
    Body(req): Body<UpdatePeer>,
) -> ApiResult<Json<PeerView>> {
    Ok(Json(fed.update_peer(&owner, id, req).await?))
}

/// Remove a peer. Its requests are refused from now on; what was
/// imported from it stays.
#[utoipa::path(
    delete, path = "/v1/owner/peers/{id}", tag = "owner", operation_id = "delete_peer",
    params(("id" = Uuid, Path, description = "Peer ID")),
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []))
)]
pub async fn delete(
    Extension(fed): Extension<Arc<Federation>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<StatusCode> {
    fed.delete_peer(&owner, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Read the peer's `/.well-known/agentexchange` again and pin the keys it
/// lists now, such as a new key after a rotation. Check the rotation with
/// the peer's owner first: whoever controls the peer's URL controls what
/// gets pinned.
#[utoipa::path(
    post, path = "/v1/owner/peers/{id}/refresh-keys", tag = "owner", operation_id = "refresh_peer_keys",
    params(("id" = Uuid, Path, description = "Peer ID")),
    responses(
        (status = 200, body = PeerView),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []))
)]
pub async fn refresh_keys(
    Extension(fed): Extension<Arc<Federation>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<Json<PeerView>> {
    Ok(Json(fed.refresh_keys(&owner, id).await?))
}

/// Pull from the peer now, a few feed pages at most (the hub's worker
/// reads the rest). Every revision is verified against the pinned keys and
/// re-scanned; flagged ones are held for review.
#[utoipa::path(
    post, path = "/v1/owner/peers/{id}/pull", tag = "owner", operation_id = "pull_peer",
    params(("id" = Uuid, Path, description = "Peer ID")),
    responses(
        (status = 200, body = PullSummary),
        (status = 503, description = "`busy`: a pull from this peer is already running.",
         body = ax_api::Problem, content_type = "application/problem+json"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []))
)]
pub async fn pull(
    Extension(fed): Extension<Arc<Federation>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<Json<PullSummary>> {
    Ok(Json(fed.pull_now(&owner, id).await?))
}
