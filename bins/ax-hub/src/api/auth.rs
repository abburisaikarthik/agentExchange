//! Owner sign-in (ADR-0014, ADR-0025): `/v1/auth/*` for browsers and the
//! CLI device flow, and the owner's own sign-in settings under
//! `/v1/owner/*` (passkeys, recovery codes, sessions, device grants, and
//! owner tokens).
//!
//! The browser endpoints set or clear the session cookie and check that
//! state-changing requests come from the hub's own pages (`Origin`). The
//! device-flow endpoints are for CLIs, which send no `Origin`; a request
//! that carries a foreign one is refused, so another site can't drive them
//! from a browser.

use std::sync::Arc;

use ax_api::{
    AssertionFinish, AuthStatus, CeremonyStart, CreateOwnerToken, DeviceAuthorization,
    DeviceCodeView, DeviceRequest, DeviceTokenRequest, DeviceTokens, GrantView, IssuedSecret,
    PasskeyFinish, PasskeyView, Reauthenticated, RecoveryCodeStatus, RecoveryCodes, RecoveryLogin,
    RefreshRequest, SessionView, SetupFinish, SetupStart, SignedIn, WhoAmI,
};
use ax_core::{Hub, SessionSecret};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use uuid::Uuid;

use super::{Body, Id};
use crate::{
    auth::{Client, FreshOwner, OwnerAuth, Principal, SESSION_COOKIE, origin_is},
    problem::{ApiResult, Problem},
};

/// The request must come from the hub's own pages.
fn same_origin(hub: &Hub, headers: &HeaderMap) -> ApiResult<()> {
    if origin_is(headers, hub.auth_settings().origin()) {
        Ok(())
    } else {
        Err(Problem::forbidden(&format!(
            "signing in works only at the hub's own address: open {}",
            hub.auth_settings().page("/sign-in")
        )))
    }
}

/// A CLI request: no `Origin`, or the hub's own.
fn not_cross_origin(hub: &Hub, headers: &HeaderMap) -> ApiResult<()> {
    if headers.get(header::ORIGIN).is_none() || origin_is(headers, hub.auth_settings().origin()) {
        Ok(())
    } else {
        Err(Problem::forbidden(
            "this endpoint is for the ax CLI, not for other sites",
        ))
    }
}

fn set_cookie(value: &str, max_age_secs: i64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={max_age_secs}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("__Host-ax_session=; Max-Age=0"))
}

fn signed_in(body: SignedIn, session: &SessionSecret) -> Response {
    let mut res = (StatusCode::OK, Json(body)).into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        set_cookie(&session.secret, session.max_age.whole_seconds()),
    );
    res
}

/// The session cookie on this request, if any.
fn cookie_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name == SESSION_COOKIE).then(|| value.trim().to_owned())
        })
}

/// Whether setup is needed and whether this browser is signed in.
#[utoipa::path(
    get, path = "/v1/auth/status", tag = "auth",
    responses((status = 200, body = AuthStatus))
)]
pub async fn status(
    State(hub): State<Arc<Hub>>,
    principal: Option<axum::Extension<Principal>>,
) -> ApiResult<Json<AuthStatus>> {
    let owner = match principal.as_deref() {
        Some(Principal::Owner(o)) if o.session_id().is_some() => Some(o),
        _ => None,
    };
    Ok(Json(AuthStatus {
        setup_required: hub.setup_required().await?,
        signed_in: owner.is_some(),
        owner: owner.map(|o| ax_api::OwnerInfo {
            id: o.owner.id,
            display_name: o.owner.display_name.clone(),
        }),
        fresh_until: owner.and_then(|o| hub.fresh_until(o)),
        rp_id: hub.auth_settings().rp_id().to_owned(),
        public_url: Some(hub.auth_settings().origin().to_owned()),
    }))
}

/// Start first-boot setup, or recovery enrollment, with its token.
#[utoipa::path(
    post, path = "/v1/auth/setup/start", tag = "auth",
    request_body = SetupStart,
    responses(
        (status = 200, body = CeremonyStart),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn setup_start(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    Body(req): Body<SetupStart>,
) -> ApiResult<Json<CeremonyStart>> {
    same_origin(&hub, &headers)?;
    Ok(Json(hub.setup_start(&req).await?))
}

/// Finish setup or recovery enrollment: registers the passkey, shows the
/// recovery codes once, and signs in.
#[utoipa::path(
    post, path = "/v1/auth/setup/finish", tag = "auth",
    request_body = SetupFinish,
    responses(
        (status = 200, body = SignedIn, description = "Signed in; sets the session cookie"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn setup_finish(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    Client(client): Client,
    Body(req): Body<SetupFinish>,
) -> ApiResult<Response> {
    same_origin(&hub, &headers)?;
    let (body, session) = hub.setup_finish(&req, &client).await?;
    Ok(signed_in(body, &session))
}

/// Start a passkey sign-in.
#[utoipa::path(
    post, path = "/v1/auth/login/start", tag = "auth",
    responses(
        (status = 200, body = CeremonyStart),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn login_start(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
) -> ApiResult<Json<CeremonyStart>> {
    same_origin(&hub, &headers)?;
    Ok(Json(hub.login_start().await?))
}

/// Finish a passkey sign-in.
#[utoipa::path(
    post, path = "/v1/auth/login/finish", tag = "auth",
    request_body = AssertionFinish,
    responses(
        (status = 200, body = SignedIn, description = "Signed in; sets the session cookie"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn login_finish(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    Client(client): Client,
    Body(req): Body<AssertionFinish>,
) -> ApiResult<Response> {
    same_origin(&hub, &headers)?;
    let (body, session) = hub.login_finish(&req, &client).await?;
    Ok(signed_in(body, &session))
}

/// Sign in with a recovery code (spent here).
#[utoipa::path(
    post, path = "/v1/auth/recovery", tag = "auth",
    request_body = RecoveryLogin,
    responses(
        (status = 200, body = SignedIn, description = "Signed in; sets the session cookie"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn recovery(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    Client(client): Client,
    Body(req): Body<RecoveryLogin>,
) -> ApiResult<Response> {
    same_origin(&hub, &headers)?;
    let (body, session) = hub.recovery_login(&req.code, &client).await?;
    Ok(signed_in(body, &session))
}

/// Sign out: ends the session and clears its cookie.
#[utoipa::path(
    post, path = "/v1/auth/logout", tag = "auth",
    responses(
        (status = 204, description = "Signed out; clears the session cookie"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn logout(State(hub): State<Arc<Hub>>, headers: HeaderMap) -> ApiResult<Response> {
    same_origin(&hub, &headers)?;
    if let Some(cookie) = cookie_of(&headers) {
        hub.logout(&cookie).await?;
    }
    let mut res = StatusCode::NO_CONTENT.into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, set_cookie("", 0));
    Ok(res)
}

/// Start re-authenticating this browser session with a passkey.
#[utoipa::path(
    post, path = "/v1/auth/reauth/start", tag = "auth",
    responses(
        (status = 200, body = CeremonyStart),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn reauth_start(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
) -> ApiResult<Json<CeremonyStart>> {
    Ok(Json(hub.reauth_start(&owner).await?))
}

/// Finish re-authenticating: key minting and approvals work for 5 minutes.
#[utoipa::path(
    post, path = "/v1/auth/reauth/finish", tag = "auth",
    request_body = AssertionFinish,
    responses(
        (status = 200, body = Reauthenticated),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn reauth_finish(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Body(req): Body<AssertionFinish>,
) -> ApiResult<Json<Reauthenticated>> {
    Ok(Json(hub.reauth_finish(&owner, &req).await?))
}

/// Start the device flow (`ax login`): one new code per request (RFC 8628
/// §3.1).
#[utoipa::path(
    post, path = "/v1/auth/device", tag = "auth",
    request_body = DeviceRequest,
    responses(
        (status = 200, body = DeviceAuthorization),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn device_start(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    Client(client): Client,
    Body(req): Body<DeviceRequest>,
) -> ApiResult<Json<DeviceAuthorization>> {
    not_cross_origin(&hub, &headers)?;
    Ok(Json(hub.device_start(&req, &client).await?))
}

/// Poll for a device code's tokens (RFC 8628 §3.4). Until the owner
/// approves, 400 `authorization_pending` (or `slow_down`, `access_denied`,
/// `expired_token`).
#[utoipa::path(
    post, path = "/v1/auth/device/token", tag = "auth",
    request_body = DeviceTokenRequest,
    responses(
        (status = 200, body = DeviceTokens),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn device_token(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    Body(req): Body<DeviceTokenRequest>,
) -> ApiResult<Json<DeviceTokens>> {
    not_cross_origin(&hub, &headers)?;
    Ok(Json(hub.device_poll(&req.device_code).await?))
}

/// Renew a device grant: a new owner token and a new refresh token.
#[utoipa::path(
    post, path = "/v1/auth/token/refresh", tag = "auth",
    request_body = RefreshRequest,
    responses(
        (status = 200, body = DeviceTokens),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn refresh(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    Body(req): Body<RefreshRequest>,
) -> ApiResult<Json<DeviceTokens>> {
    not_cross_origin(&hub, &headers)?;
    Ok(Json(hub.refresh_grant(&req.refresh_token).await?))
}

/// End a device grant by its refresh token (`ax logout --revoke`). Unknown
/// tokens are ignored.
#[utoipa::path(
    post, path = "/v1/auth/token/revoke", tag = "auth",
    request_body = RefreshRequest,
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    Body(req): Body<RefreshRequest>,
) -> ApiResult<StatusCode> {
    not_cross_origin(&hub, &headers)?;
    hub.revoke_refresh(&req.refresh_token).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Who this owner credential is.
#[utoipa::path(
    get, path = "/v1/owner/whoami", tag = "owner",
    responses(
        (status = 200, body = WhoAmI),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn whoami(State(hub): State<Arc<Hub>>, OwnerAuth(owner): OwnerAuth) -> Json<WhoAmI> {
    Json(hub.whoami(&owner))
}

/// The owner's passkeys.
#[utoipa::path(
    get, path = "/v1/owner/passkeys", tag = "owner",
    responses(
        (status = 200, body = Vec<PasskeyView>),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn passkeys(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
) -> ApiResult<Json<Vec<PasskeyView>>> {
    Ok(Json(hub.passkeys(&owner).await?))
}

/// Start adding a passkey (needs a fresh session).
#[utoipa::path(
    post, path = "/v1/owner/passkeys/start", tag = "owner",
    responses(
        (status = 200, body = CeremonyStart),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn passkey_start(
    State(hub): State<Arc<Hub>>,
    FreshOwner(owner): FreshOwner,
) -> ApiResult<Json<CeremonyStart>> {
    Ok(Json(hub.passkey_start(&owner).await?))
}

/// Finish adding a passkey.
#[utoipa::path(
    post, path = "/v1/owner/passkeys/finish", tag = "owner",
    request_body = PasskeyFinish,
    responses(
        (status = 201, body = PasskeyView),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn passkey_finish(
    State(hub): State<Arc<Hub>>,
    FreshOwner(owner): FreshOwner,
    Body(req): Body<PasskeyFinish>,
) -> ApiResult<(StatusCode, Json<PasskeyView>)> {
    Ok((
        StatusCode::CREATED,
        Json(hub.passkey_finish(&owner, &req).await?),
    ))
}

/// Remove a passkey (not the last one; needs a fresh session).
#[utoipa::path(
    delete, path = "/v1/owner/passkeys/{id}", tag = "owner",
    params(("id" = Uuid, Path, description = "Passkey ID")),
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn delete_passkey(
    State(hub): State<Arc<Hub>>,
    FreshOwner(owner): FreshOwner,
    Id(id): Id<Uuid>,
) -> ApiResult<StatusCode> {
    hub.delete_passkey(&owner, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// How many recovery codes are left.
#[utoipa::path(
    get, path = "/v1/owner/recovery-codes", tag = "owner",
    responses(
        (status = 200, body = RecoveryCodeStatus),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn recovery_codes(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
) -> ApiResult<Json<RecoveryCodeStatus>> {
    Ok(Json(hub.recovery_code_status(&owner).await?))
}

/// Replace the recovery codes; the new ones are shown only here.
#[utoipa::path(
    post, path = "/v1/owner/recovery-codes", tag = "owner",
    responses(
        (status = 201, body = RecoveryCodes),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn regenerate_recovery_codes(
    State(hub): State<Arc<Hub>>,
    FreshOwner(owner): FreshOwner,
) -> ApiResult<(StatusCode, Json<RecoveryCodes>)> {
    Ok((
        StatusCode::CREATED,
        Json(hub.regenerate_recovery_codes(&owner).await?),
    ))
}

/// The owner's live browser sessions.
#[utoipa::path(
    get, path = "/v1/owner/sessions", tag = "owner",
    responses(
        (status = 200, body = Vec<SessionView>),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn sessions(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
) -> ApiResult<Json<Vec<SessionView>>> {
    Ok(Json(hub.sessions(&owner).await?))
}

/// End a browser session.
#[utoipa::path(
    delete, path = "/v1/owner/sessions/{id}", tag = "owner",
    params(("id" = Uuid, Path, description = "Session ID")),
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn revoke_session(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<StatusCode> {
    hub.revoke_session(&owner, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The owner's device grants (CLIs signed in with `ax login`).
#[utoipa::path(
    get, path = "/v1/owner/grants", tag = "owner",
    responses(
        (status = 200, body = Vec<GrantView>),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn grants(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
) -> ApiResult<Json<Vec<GrantView>>> {
    Ok(Json(hub.grants(&owner).await?))
}

/// End a device grant and its owner tokens.
#[utoipa::path(
    delete, path = "/v1/owner/grants/{id}", tag = "owner",
    params(("id" = Uuid, Path, description = "Grant ID")),
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn revoke_grant(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(id): Id<Uuid>,
) -> ApiResult<StatusCode> {
    hub.revoke_grant(&owner, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Mint an owner token (needs a fresh session). The secret is shown only
/// in this response.
#[utoipa::path(
    post, path = "/v1/owner/tokens", tag = "owner",
    request_body = CreateOwnerToken,
    responses(
        (status = 201, body = IssuedSecret),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []), ("session" = []))
)]
pub async fn create_token(
    State(hub): State<Arc<Hub>>,
    FreshOwner(owner): FreshOwner,
    Body(req): Body<CreateOwnerToken>,
) -> ApiResult<(StatusCode, Json<IssuedSecret>)> {
    Ok((
        StatusCode::CREATED,
        Json(hub.create_owner_token(&owner, &req).await?),
    ))
}

/// A device code waiting for approval, with what the hub saw of the CLI
/// that asked for it.
#[utoipa::path(
    get, path = "/v1/owner/device/{code}", tag = "owner",
    params(("code" = String, Path, description = "User code (`XXXX-XXXX`)")),
    responses(
        (status = 200, body = DeviceCodeView),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("session" = []))
)]
pub async fn device_view(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(code): Id<String>,
) -> ApiResult<Json<DeviceCodeView>> {
    Ok(Json(hub.device_view(&owner, &code).await?))
}

/// Approve a device code (a browser session that re-authenticated in the
/// last 5 minutes).
#[utoipa::path(
    post, path = "/v1/owner/device/{code}/approve", tag = "owner",
    params(("code" = String, Path, description = "User code (`XXXX-XXXX`)")),
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("session" = []))
)]
pub async fn device_approve(
    State(hub): State<Arc<Hub>>,
    FreshOwner(owner): FreshOwner,
    Id(code): Id<String>,
) -> ApiResult<StatusCode> {
    hub.device_approve(&owner, &code).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deny a device code.
#[utoipa::path(
    post, path = "/v1/owner/device/{code}/deny", tag = "owner",
    params(("code" = String, Path, description = "User code (`XXXX-XXXX`)")),
    responses(
        (status = 204),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("session" = []))
)]
pub async fn device_deny(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Id(code): Id<String>,
) -> ApiResult<StatusCode> {
    hub.device_deny(&owner, &code).await?;
    Ok(StatusCode::NO_CONTENT)
}
