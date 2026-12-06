//! The owner web UI (ADR-0020, ADR-0026): the Vite build in `--web-dir`,
//! served on the hub's own origin, and the security headers every response
//! carries.

use std::path::{Path, PathBuf};

use axum::{
    extract::Request,
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use tower::ServiceExt as _;
use tower_http::services::ServeDir;

use crate::problem::Problem;

/// The Content-Security-Policy of every response: the UI's own scripts and
/// styles only, no inline code, no third parties, no framing.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; \
    style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; \
    manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// Paths that belong to the API, never to the UI: an unknown one is a 404
/// problem, not the UI's `index.html`.
const API_PREFIXES: [&str; 5] = ["/v1/", "/mcp", "/fed/", "/.well-known/", "/healthz"];

/// The built UI.
#[derive(Debug, Clone)]
pub struct WebUi {
    dir: PathBuf,
}

impl WebUi {
    /// Serve the build in `dir` (it must hold `index.html`).
    ///
    /// # Errors
    /// The directory has no `index.html`.
    pub fn new(dir: &Path) -> std::io::Result<Self> {
        let index = dir.join("index.html");
        if !index.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "{} has no index.html; build the UI (web/) first",
                    dir.display()
                ),
            ));
        }
        Ok(Self {
            dir: dir.to_owned(),
        })
    }

    async fn index(&self) -> Response {
        match tokio::fs::read(self.dir.join("index.html")).await {
            Ok(html) => {
                let mut res = (StatusCode::OK, html).into_response();
                let h = res.headers_mut();
                h.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                res
            }
            Err(e) => {
                tracing::error!(error = %e, "reading the web UI's index.html");
                Problem::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "internal error",
                )
                .into_response()
            }
        }
    }

    async fn file(&self, req: Request) -> Response {
        let immutable = req.uri().path().starts_with("/assets/");
        let res = match ServeDir::new(&self.dir)
            .append_index_html_on_directories(false)
            .oneshot(req)
            .await
        {
            Ok(res) => res.map(axum::body::Body::new),
            Err(never) => match never {},
        };
        if res.status() == StatusCode::NOT_FOUND {
            return res;
        }
        let mut res = res;
        res.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(if immutable {
                // Content-hashed file names.
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            }),
        );
        res
    }
}

fn not_found() -> Response {
    Problem::new(StatusCode::NOT_FOUND, "not_found", "no such endpoint").into_response()
}

/// Whether `path` names a file (its last segment has an extension).
fn looks_like_file(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|last| last.contains('.'))
}

/// The router's fallback: API paths are 404 problems; other `GET`s are the
/// UI's files, or `index.html` for its client-side routes.
pub async fn fallback(ui: Option<WebUi>, req: Request) -> Response {
    let path = req.uri().path();
    if API_PREFIXES.iter().any(|p| path.starts_with(p))
        || !matches!(*req.method(), Method::GET | Method::HEAD)
    {
        return not_found();
    }
    let Some(ui) = ui else {
        return Problem::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "the web UI is not installed on this hub (start ax-hub with --web-dir)",
        )
        .into_response();
    };
    if looks_like_file(path) {
        ui.file(req).await
    } else {
        ui.index().await
    }
}

/// Security headers on every response (ADR-0026), and `no-store` on API
/// responses that don't set their own caching.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let api = {
        let path = req.uri().path();
        path.starts_with("/v1/") || path.starts_with("/mcp")
    };
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
    ] {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
    h.entry("cross-origin-opener-policy")
        .or_insert(HeaderValue::from_static("same-origin"));
    if api {
        h.entry(header::CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("no-store"));
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_and_routes_are_told_apart() {
        assert!(looks_like_file("/assets/index-abc123.js"));
        assert!(looks_like_file("/favicon.svg"));
        assert!(!looks_like_file("/agents"));
        assert!(!looks_like_file("/device"));
        assert!(!looks_like_file("/"));
    }
}
