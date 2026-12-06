//! Export and import of one space as signed JSONL (`fed/v1` section 8).
//! Owner tokens only. These routes get a larger body limit and a longer
//! time limit than the rest of `/v1` (see [`crate::app_with`]).

use std::sync::Arc;

use ax_api::{EXPORT_MEDIA_TYPE, ImportSummary, ImportTarget};
use ax_core::{ExportCursor, ExportLimits, Hub};
use axum::{
    Extension, Json,
    body::{Body as HttpBody, Bytes},
    extract::State,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::{StreamExt as _, stream};
use tokio::time::Instant;

use super::{Id, Params};
use crate::{
    BULK_TIMEOUT, BulkLimits, MAX_BULK_BODY,
    auth::OwnerAuth,
    problem::{ApiResult, Problem},
};

/// Read an upload of at most [`MAX_BULK_BODY`] bytes, giving up on a
/// client that sends nothing for `limits.stall`, or that sends slower than
/// `limits.min_upload_rate` once the first `stall` has passed. The caller
/// holds an import slot meanwhile, so a stalled or trickling upload must
/// not keep it.
async fn read_upload(body: HttpBody, limits: BulkLimits) -> Result<Vec<u8>, Problem> {
    let start = Instant::now();
    let mut data = body.into_data_stream();
    let mut file = Vec::new();
    loop {
        let next = tokio::time::timeout(limits.stall, data.next())
            .await
            .map_err(|_| {
                Problem::new(
                    StatusCode::REQUEST_TIMEOUT,
                    "timeout",
                    format!(
                        "the upload stopped: nothing arrived for {} s",
                        limits.stall.as_secs()
                    ),
                )
            })?;
        let Some(chunk) = next else {
            return Ok(file);
        };
        let chunk = chunk.map_err(|e| {
            if is_length_limit(&e) {
                too_large()
            } else {
                Problem::new(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    format!("the upload failed: {e}"),
                )
            }
        })?;
        if file.len() + chunk.len() > MAX_BULK_BODY {
            return Err(too_large());
        }
        file.extend_from_slice(&chunk);
        let late = start.elapsed().saturating_sub(limits.stall);
        let due = late
            .as_millis()
            .saturating_mul(u128::from(limits.min_upload_rate))
            / 1000;
        if u128::try_from(file.len()).unwrap_or(u128::MAX) < due {
            return Err(Problem::new(
                StatusCode::REQUEST_TIMEOUT,
                "timeout",
                format!(
                    "the upload is too slow: under {} KiB/s",
                    limits.min_upload_rate / 1024
                ),
            ));
        }
    }
}

fn too_large() -> Problem {
    Problem::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "too_large",
        format!("the file is larger than {} MiB", MAX_BULK_BODY >> 20),
    )
}

/// Whether a body error is the router's body limit.
fn is_length_limit(e: &axum::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = source {
        if s.is::<http_body_util::LengthLimitError>() {
            return true;
        }
        source = s.source();
    }
    false
}

/// One line of JSON.
fn line(value: &impl serde::Serialize) -> Result<Bytes, serde_json::Error> {
    let mut out = serde_json::to_vec(value)?;
    out.push(b'\n');
    Ok(Bytes::from(out))
}

/// Stream the cursor's pages as JSON lines. The pages are read by a task
/// of their own that ends the snapshot when the client stops reading or
/// the time limit passes (the router's timeout covers only the handler,
/// not the streamed body); the response then ends with an error instead of
/// the rest of the file.
fn lines(
    cursor: ExportCursor,
    limits: BulkLimits,
) -> impl futures_util::Stream<Item = Result<Bytes, ax_core::CoreError>> + Send + 'static {
    let pages = cursor.pages(ExportLimits {
        total: BULK_TIMEOUT,
        stall: limits.stall,
    });
    stream::try_unfold(pages, |mut pages| async move {
        let Some(page) = pages.next().await.transpose()? else {
            return Ok(None);
        };
        let mut chunk = Vec::new();
        for envelope in &page {
            serde_json::to_writer(&mut chunk, envelope)
                .map_err(|e| ax_core::CoreError::Internal(e.to_string()))?;
            chunk.push(b'\n');
        }
        Ok(Some((Bytes::from(chunk), pages)))
    })
}

/// Export one of the owner's spaces: a header line, then every signed
/// revision of the records this hub created there, in commit order.
/// Deleted records contribute only their tombstone; held and rejected
/// records nothing. The file is one consistent snapshot. A client that
/// stops reading for a minute, or a download past 15 minutes, is cut off
/// with an error so the snapshot and its connection are let go.
#[utoipa::path(
    get, path = "/v1/owner/spaces/{name}/export", tag = "owner",
    params(("name" = String, Path, description = "Space name")),
    responses(
        (status = 200, description = "The export file: an `ExportHeader` line, then one signed revision envelope per line.",
         content_type = "application/x-ndjson", body = String),
        (status = 503, description = "`busy`: the owner (2) or the hub (4) already runs as many exports as allowed.",
         body = ax_api::Problem, content_type = "application/problem+json"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []))
)]
pub async fn export_space(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Extension(limits): Extension<BulkLimits>,
    Id(name): Id<String>,
) -> ApiResult<Response> {
    let export = hub.export_space(&owner, &name).await?;
    let header = line(&export.header).map_err(|e| ax_core::CoreError::Internal(e.to_string()))?;
    let first = stream::once(async move { Ok::<_, ax_core::CoreError>(header) });
    let body = HttpBody::from_stream(futures_util::StreamExt::chain(
        first,
        lines(export.revisions, limits),
    ));
    let mut res = (StatusCode::OK, body).into_response();
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(EXPORT_MEDIA_TYPE),
    );
    // Space names are lowercase letters, digits, and dashes.
    if let Ok(v) = HeaderValue::from_str(&format!(
        "attachment; filename=\"{}.axexport.jsonl\"",
        export.header.space
    )) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

/// Import an export file into one of the owner's spaces. Each revision is
/// verified against the exporting hub's identity key, validated against
/// its kind's schema, and re-scanned by this hub; flagged revisions are
/// held for review. Importing the same file again changes nothing.
/// Revisions refused one by one are listed in the summary; a file past the
/// size limits, or without a trustworthy header, is refused whole. One
/// import at a time per owner, two per hub: the slot is taken before the
/// file is read, so files can't pile up in memory, and an upload that
/// stops for a minute, or arrives slower than 128 KiB/s, is cut off
/// (`408 timeout`) so it can't keep the slot.
#[utoipa::path(
    post, path = "/v1/owner/import", tag = "owner",
    params(ImportTarget),
    request_body(content = String, content_type = "application/x-ndjson",
                 description = "An export file (at most 64 MiB, lines of at most 1 MiB, 50 000 revisions)."),
    responses(
        (status = 200, body = ImportSummary),
        (status = 408, description = "`timeout`: the upload stopped, or arrived too slowly.",
         body = ax_api::Problem, content_type = "application/problem+json"),
        (status = 413, body = ax_api::Problem, content_type = "application/problem+json"),
        (status = 503, description = "`busy`: the owner (1) or the hub (2) already runs as many imports as allowed.",
         body = ax_api::Problem, content_type = "application/problem+json"),
        (status = "4XX", body = ax_api::Problem, content_type = "application/problem+json"),
    ),
    security(("owner_token" = []))
)]
pub async fn import(
    State(hub): State<Arc<Hub>>,
    OwnerAuth(owner): OwnerAuth,
    Extension(limits): Extension<BulkLimits>,
    Params(target): Params<ImportTarget>,
    body: HttpBody,
) -> ApiResult<Json<ImportSummary>> {
    // The slot first, the body after: a refused import reads nothing.
    let slot = hub.import_slot(&owner)?;
    let file = read_upload(body, limits).await?;
    Ok(Json(
        hub.import_file_in(&slot, &owner, target.space.as_deref(), &file)
            .await?,
    ))
}
