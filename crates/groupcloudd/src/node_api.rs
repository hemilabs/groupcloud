use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use groupcloud_types::{AgentSyncRequest, EnrollRequest};
use serde_json::json;

use crate::service::{GroupcloudService, ServiceError};

fn service_error_response(err: &ServiceError) -> Response {
    let status = match err {
        ServiceError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        ServiceError::Forbidden(_) => StatusCode::FORBIDDEN,
        ServiceError::BadRequest(_) => StatusCode::BAD_REQUEST,
        ServiceError::NotFound(_) => StatusCode::NOT_FOUND,
        ServiceError::Store(_) | ServiceError::Wg(_) | ServiceError::Internal(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

async fn enroll(
    State(svc): State<Arc<GroupcloudService>>,
    Json(req): Json<EnrollRequest>,
) -> Response {
    match svc.handle_enroll(req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => service_error_response(&err),
    }
}

async fn agent_sync(
    State(svc): State<Arc<GroupcloudService>>,
    headers: HeaderMap,
    Json(req): Json<AgentSyncRequest>,
) -> Response {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing Bearer authorization header" })),
        )
            .into_response();
    };

    match svc.handle_agent_sync(token, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => service_error_response(&err),
    }
}

async fn serve_binary(info: Result<(std::path::PathBuf, String), ServiceError>) -> Response {
    let (path, sha256) = match info {
        Ok(info) => info,
        Err(err) => return service_error_response(&err),
    };
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let mut resp = (StatusCode::OK, bytes).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(val) = HeaderValue::from_str(&sha256) {
                resp.headers_mut().insert("x-groupcloud-sha256", val);
            }
            resp
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("failed reading binary: {e}") })),
        )
            .into_response(),
    }
}

async fn agent_binary(
    State(svc): State<Arc<GroupcloudService>>,
    Path(arch): Path<String>,
) -> Response {
    serve_binary(svc.read_agent_binary_info(&arch)).await
}

async fn daemon_binary(
    State(svc): State<Arc<GroupcloudService>>,
    Path(arch): Path<String>,
) -> Response {
    serve_binary(svc.read_daemon_binary_info(&arch)).await
}

/// Builds the Axum router for the `WireGuard`-only internal node API (`/healthz`, `/enroll`,
/// `/agent/sync`, `/agent/binary/{arch}`, `/daemon/binary/{arch}`).
pub fn router(service: Arc<GroupcloudService>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/enroll", post(enroll))
        .route("/agent/sync", post(agent_sync))
        .route("/agent/binary/{arch}", get(agent_binary))
        .route("/daemon/binary/{arch}", get(daemon_binary))
        .with_state(service)
}
