//! Routes for adding, changing and removing integrations from the app.
//!
//! The server owns the routes, authentication and the error envelope; what an integration
//! is and how it starts belongs to the host, behind [`IntegrationAdmin`]. A router built
//! without an admin answers every route here with `501 not_available`.
//!
//! Only the hub's own access token may use these routes: changing integrations changes
//! what the hub talks to, and there is no member permission for that yet.

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use wrath_protocol::{
    AddIntegrationRequest, ApiErrorDetail, ApiErrorEnvelope, CatalogResponse,
    ChangeIntegrationRequest, ContinuePairingRequest, FoundResponse, HomekitPairingResponse,
    IntegrationChangeResponse, IntegrationSettings, PairingResponse, RemovedIntegrationResponse,
};

use crate::{CallerAuth, ApiJson, ApiPath, AppState};

/// A refusal from [`IntegrationAdmin`], answered as the error envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminError {
    /// HTTP status.
    pub status: StatusCode,
    /// Stable `snake_case` code, for example `invalid_field`.
    pub code: String,
    /// One plain sentence: what happened and what to do next.
    pub message: String,
    /// The form field the problem is about.
    pub field: Option<String>,
}

impl AdminError {
    /// Builds an error with no field.
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            field: None,
        }
    }

    /// Names the form field the problem is about.
    #[must_use]
    pub fn with_field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }

    /// `403 root_only`.
    pub fn root_only() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "root_only",
            "Only the hub's owner or an admin can add or change integrations. Sign in as one, or ask the hub owner.",
        )
    }

    /// `501 not_available`.
    pub fn not_available() -> Self {
        Self::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_available",
            "This hub cannot add or change integrations from the app. Set them up in its wrath.toml file.",
        )
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorEnvelope {
                error: ApiErrorDetail {
                    code: self.code,
                    message: self.message,
                    field: self.field,
                },
            }),
        )
            .into_response()
    }
}

/// Result of every [`IntegrationAdmin`] call.
pub type AdminResult<T> = Result<T, AdminError>;

/// What the hub does when the app adds, changes or removes an integration.
///
/// The host (the `wrathd` hub) implements this and attaches it with
/// [`crate::ServerAdapter::with_integration_admin`] or
/// [`crate::build_router_with_integration_admin`]. Callers are already authenticated as the
/// hub's own token. Implementations serialize the operations that change anything.
#[async_trait]
pub trait IntegrationAdmin: Send + Sync {
    /// Everything addable, and the state of each.
    async fn catalog(&self) -> AdminResult<CatalogResponse>;
    /// Supported devices seen on the home network.
    async fn found(&self) -> AdminResult<FoundResponse>;
    /// Current values of an added integration, without secrets.
    async fn settings(&self, id: &str) -> AdminResult<IntegrationSettings>;
    /// Adds an integration from a form in one call.
    async fn add(&self, id: &str, request: AddIntegrationRequest)
        -> AdminResult<IntegrationChangeResponse>;
    /// Changes values, or turns an integration off or on.
    async fn change(
        &self,
        id: &str,
        request: ChangeIntegrationRequest,
    ) -> AdminResult<IntegrationChangeResponse>;
    /// Stops an integration and deletes its settings and saved secrets.
    async fn remove(&self, id: &str) -> AdminResult<RemovedIntegrationResponse>;
    /// Starts pairing.
    async fn start_pairing(&self, id: &str, request: AddIntegrationRequest)
        -> AdminResult<PairingResponse>;
    /// Where a pairing is.
    async fn pairing(&self, pairing_id: &str) -> AdminResult<PairingResponse>;
    /// Continue: the person did what the step asked.
    async fn continue_pairing(
        &self,
        pairing_id: &str,
        request: ContinuePairingRequest,
    ) -> AdminResult<PairingResponse>;
    /// Cancels a pairing.
    async fn cancel_pairing(&self, pairing_id: &str) -> AdminResult<PairingResponse>;
    /// The Apple Home pairing code and QR data.
    async fn homekit_pairing(&self) -> AdminResult<HomekitPairingResponse>;
}

/// The routes, mounted by [`crate::build_router_with_integration_admin`].
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/integrations/catalog", get(handle_catalog))
        .route("/v1/integrations/found", get(handle_found))
        .route(
            "/v1/integrations/homekit/pairing",
            get(handle_homekit_pairing).post(handle_start_homekit_pairing),
        )
        .route(
            "/v1/integrations/pairing/{pairing_id}",
            get(handle_get_pairing)
                .post(handle_continue_pairing)
                .delete(handle_cancel_pairing),
        )
        .route("/v1/integrations/{id}/settings", get(handle_settings))
        .route(
            "/v1/integrations/{id}/pairing",
            axum::routing::post(handle_start_pairing),
        )
        .route(
            "/v1/integrations/{id}",
            axum::routing::post(handle_add)
                .patch(handle_change)
                .delete(handle_remove),
        )
}

/// Require an owner or admin before exposing integration controls.
fn admin_for(state: &AppState, session: &wrath_core::PrincipalSession) -> Result<Arc<dyn IntegrationAdmin>, Response> {
    // The owner, or an admin: the hub trusts both alike.
    if !state.ctx.acts_as_owner(session.principal()) {
        tracing::info!("refused an integration change from a member token");
        return Err(AdminError::root_only().into_response());
    }
    state
        .integration_admin
        .clone()
        .ok_or_else(|| AdminError::not_available().into_response())
}

fn answer<T: serde::Serialize>(status: StatusCode, result: AdminResult<T>) -> Response {
    match result {
        Ok(body) => (status, Json(body)).into_response(),
        Err(err) => err.into_response(),
    }
}

async fn handle_catalog(State(state): State<AppState>, Extension(caller): Extension<CallerAuth>) -> Response {
    match admin_for(&state, caller.session()) {
        Ok(admin) => answer(StatusCode::OK, admin.catalog().await),
        Err(response) => response,
    }
}

async fn handle_found(State(state): State<AppState>, Extension(caller): Extension<CallerAuth>) -> Response {
    match admin_for(&state, caller.session()) {
        Ok(admin) => answer(StatusCode::OK, admin.found().await),
        Err(response) => response,
    }
}

async fn handle_settings(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    ApiPath(id): ApiPath<String>,
) -> Response {
    match admin_for(&state, caller.session()) {
        Ok(admin) => answer(StatusCode::OK, admin.settings(&id).await),
        Err(response) => response,
    }
}

async fn handle_add(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    ApiPath(id): ApiPath<String>,
    body: Result<ApiJson<AddIntegrationRequest>, crate::ApiError>,
) -> Response {
    let admin = match admin_for(&state, caller.session()) {
        Ok(admin) => admin,
        Err(response) => return response,
    };
    match body {
        Ok(ApiJson(request)) => answer(StatusCode::CREATED, admin.add(&id, request).await),
        Err(err) => err.into_response(),
    }
}

async fn handle_change(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    ApiPath(id): ApiPath<String>,
    body: Result<ApiJson<ChangeIntegrationRequest>, crate::ApiError>,
) -> Response {
    let admin = match admin_for(&state, caller.session()) {
        Ok(admin) => admin,
        Err(response) => return response,
    };
    match body {
        Ok(ApiJson(request)) => answer(StatusCode::OK, admin.change(&id, request).await),
        Err(err) => err.into_response(),
    }
}

async fn handle_remove(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    ApiPath(id): ApiPath<String>,
) -> Response {
    match admin_for(&state, caller.session()) {
        Ok(admin) => answer(StatusCode::OK, admin.remove(&id).await),
        Err(response) => response,
    }
}

async fn start_pairing_for(
    state: &AppState,
    session: &wrath_core::PrincipalSession,
    id: &str,
    body: Result<ApiJson<AddIntegrationRequest>, crate::ApiError>,
) -> Response {
    let admin = match admin_for(state, session) {
        Ok(admin) => admin,
        Err(response) => return response,
    };
    match body {
        Ok(ApiJson(request)) => answer(StatusCode::CREATED, admin.start_pairing(id, request).await),
        Err(err) => err.into_response(),
    }
}

async fn handle_start_pairing(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    ApiPath(id): ApiPath<String>,
    body: Result<ApiJson<AddIntegrationRequest>, crate::ApiError>,
) -> Response {
    start_pairing_for(&state, caller.session(), &id, body).await
}

/// `/v1/integrations/homekit/pairing` is a fixed route for `GET`, so its `POST` lands here.
async fn handle_start_homekit_pairing(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    body: Result<ApiJson<AddIntegrationRequest>, crate::ApiError>,
) -> Response {
    start_pairing_for(&state, caller.session(), "homekit", body).await
}

async fn handle_get_pairing(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    ApiPath(pairing_id): ApiPath<String>,
) -> Response {
    match admin_for(&state, caller.session()) {
        Ok(admin) => answer(StatusCode::OK, admin.pairing(&pairing_id).await),
        Err(response) => response,
    }
}

async fn handle_continue_pairing(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    ApiPath(pairing_id): ApiPath<String>,
    body: Result<ApiJson<ContinuePairingRequest>, crate::ApiError>,
) -> Response {
    let admin = match admin_for(&state, caller.session()) {
        Ok(admin) => admin,
        Err(response) => return response,
    };
    match body {
        Ok(ApiJson(request)) => answer(
            StatusCode::ACCEPTED,
            admin.continue_pairing(&pairing_id, request).await,
        ),
        Err(err) => err.into_response(),
    }
}

async fn handle_cancel_pairing(
    State(state): State<AppState>,
    Extension(caller): Extension<CallerAuth>,
    ApiPath(pairing_id): ApiPath<String>,
) -> Response {
    match admin_for(&state, caller.session()) {
        Ok(admin) => answer(StatusCode::OK, admin.cancel_pairing(&pairing_id).await),
        Err(response) => response,
    }
}

async fn handle_homekit_pairing(State(state): State<AppState>, Extension(caller): Extension<CallerAuth>) -> Response {
    match admin_for(&state, caller.session()) {
        Ok(admin) => answer(StatusCode::OK, admin.homekit_pairing().await),
        Err(response) => response,
    }
}
