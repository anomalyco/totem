//! Routes for inspecting, clearing and toggling strictly local-only redacted error logs.
//!
//! The server owns the routes, owner/admin authentication and the error envelope; the
//! local log store belongs to the host behind [`ErrorLogAdmin`]. A router built without
//! a store answers every route here with `501 not_available`.

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use totem_protocol::{
    ErrorLogSettingsRequest, ErrorLogSettingsResponse, ErrorLogsClearResponse, ErrorLogsQuery,
    ErrorLogsResponse,
};

use crate::integration_admin::{AdminError, AdminResult};
use crate::{authenticate, ApiJson, ApiQuery, AppState};

/// Host-side backing store for `/v1/admin/error-logs*`.
#[async_trait]
pub trait ErrorLogAdmin: Send + Sync {
    /// Returns recent redacted error log entries and a shareable plain-text export.
    async fn read_recent(&self, limit: Option<usize>) -> AdminResult<ErrorLogsResponse>;
    /// Persists and applies the live `enabled` setting.
    async fn set_enabled(&self, enabled: bool) -> AdminResult<ErrorLogSettingsResponse>;
    /// Deletes the active and rotated local error log files.
    async fn clear(&self) -> AdminResult<ErrorLogsClearResponse>;
}

/// The routes, mounted on the hub API router.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/error-logs",
            get(handle_get_error_logs).delete(handle_clear_error_logs),
        )
        .route(
            "/v1/admin/error-logs/settings",
            put(handle_put_error_log_settings),
        )
}

fn root_only() -> AdminError {
    AdminError::new(
        StatusCode::FORBIDDEN,
        "root_only",
        "Only the hub's owner or an admin can read or change local error logs. Sign in as one, or ask the hub owner.",
    )
}

fn not_available() -> AdminError {
    AdminError::new(
        StatusCode::NOT_IMPLEMENTED,
        "not_available",
        "This hub does not expose local error logs over HTTP.",
    )
}

/// Authenticates the caller, requires the owner or an admin, and returns the error log store.
fn admin_for(state: &AppState, headers: &HeaderMap) -> Result<Arc<dyn ErrorLogAdmin>, Response> {
    let session = authenticate(state, headers).map_err(IntoResponse::into_response)?;
    if !state.ctx.acts_as_owner(session.principal()) {
        tracing::info!("refused a local error log request from a non-admin token");
        return Err(root_only().into_response());
    }
    state
        .error_logs
        .clone()
        .ok_or_else(|| not_available().into_response())
}

fn answer<T: serde::Serialize>(result: AdminResult<T>) -> Response {
    match result {
        Ok(body) => (StatusCode::OK, Json(body)).into_response(),
        Err(err) => err.into_response(),
    }
}

async fn handle_get_error_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<ApiQuery<ErrorLogsQuery>, crate::ApiError>,
) -> Response {
    let admin = match admin_for(&state, &headers) {
        Ok(admin) => admin,
        Err(response) => return response,
    };
    match query {
        Ok(ApiQuery(params)) => answer(admin.read_recent(params.limit).await),
        Err(err) => err.into_response(),
    }
}

async fn handle_put_error_log_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<ApiJson<ErrorLogSettingsRequest>, crate::ApiError>,
) -> Response {
    let admin = match admin_for(&state, &headers) {
        Ok(admin) => admin,
        Err(response) => return response,
    };
    match body {
        Ok(ApiJson(request)) => answer(admin.set_enabled(request.enabled).await),
        Err(err) => err.into_response(),
    }
}

async fn handle_clear_error_logs(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let admin = match admin_for(&state, &headers) {
        Ok(admin) => admin,
        Err(response) => return response,
    };
    answer(admin.clear().await)
}
