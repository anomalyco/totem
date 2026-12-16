//! Adding, changing and removing integrations (`/v1/integrations/...`).
//!
//! These routes need the hub's own access token; a member token gets
//! [`crate::ClientError::Api`] with code `root_only`.
//!
//! Every call here returns [`AdminCallError`] on failure: the usual [`ClientError`] plus the
//! form field the hub said the problem is about, so a caller can show the error against it.

use wrath_protocol::routes;
use wrath_protocol::{
    AddIntegrationRequest, ApiErrorEnvelope, CatalogResponse, ChangeIntegrationRequest,
    ContinuePairingRequest, FoundResponse, HomekitPairingResponse, IntegrationChangeResponse,
    IntegrationSettings, PairingResponse, RemovedIntegrationResponse,
};

use super::{decode_api_error, sanitize_api_error_text, WrathClient};
use crate::ClientError;

/// Longest field key kept from an error answer.
const MAX_FIELD_CHARS: usize = 128;

/// A failed integration call: the error, and the form field it is about when the hub named
/// one (for example `host`, or `devices.1.host` for the second device of a group).
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct AdminCallError {
    /// What went wrong.
    #[source]
    pub error: ClientError,
    /// The form field the hub named, when it named one.
    pub field: Option<String>,
}

impl From<ClientError> for AdminCallError {
    fn from(error: ClientError) -> Self {
        Self { error, field: None }
    }
}

/// Keeps an id to one path segment, so it can never reach another route.
pub(super) fn segment(id: &str) -> Result<&str, ClientError> {
    if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        Ok(id)
    } else {
        Err(ClientError::Decode(format!("not a valid id: {id:?}")))
    }
}

/// The field named by an error answer, cleaned like the rest of the answer.
fn field_of(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<ApiErrorEnvelope>(body)
        .ok()
        .and_then(|envelope| envelope.error.field)
        .map(|field| sanitize_api_error_text(&field, MAX_FIELD_CHARS))
        .filter(|field| !field.is_empty())
}

impl WrathClient {
    pub(super) async fn admin_call<B, T>(&self, route: routes::RouteDef, id: Option<&str>, body: Option<&B>) -> Result<T, AdminCallError>
    where
        B: serde::Serialize + ?Sized,
        T: serde::de::DeserializeOwned,
    {
        let token = self.require_token()?;
        let mut request = self.request(route, id)?
            .bearer_auth(token)
            .timeout(self.request_timeout);
        if let Some(body) = body {
            request = request.json(body);
        }
        let resp = request.send().await.map_err(ClientError::from)?;
        let (status, bytes) = self.read_bounded_bytes(resp).await?;
        if !status.is_success() {
            return Err(AdminCallError {
                error: decode_api_error(status, &bytes),
                field: field_of(&bytes),
            });
        }
        // A 204 acknowledges a change without returning a JSON document.
        let body = if status == reqwest::StatusCode::NO_CONTENT { b"null".as_slice() } else { &bytes };
        serde_json::from_slice(body)
            .map_err(|e| AdminCallError::from(ClientError::Decode(e.to_string())))
    }

    /// Calls `GET /v1/integrations/catalog`.
    pub async fn integration_catalog(&self) -> Result<CatalogResponse, AdminCallError> {
        self.admin_call::<(), _>(routes::CATALOG, None, None).await
    }

    /// Calls `GET /v1/integrations/found`.
    pub async fn found_integrations(&self) -> Result<FoundResponse, AdminCallError> {
        self.admin_call::<(), _>(routes::FOUND, None, None).await
    }

    /// Calls `GET /v1/integrations/{id}/settings`.
    pub async fn integration_settings(&self, id: &str) -> Result<IntegrationSettings, AdminCallError> {
        self.admin_call::<(), _>(routes::SETTINGS, Some(id), None).await
    }

    /// Calls `POST /v1/integrations/{id}`: adds an integration from its form.
    pub async fn add_integration(
        &self,
        id: &str,
        request: &AddIntegrationRequest,
    ) -> Result<IntegrationChangeResponse, AdminCallError> {
        self.admin_call(routes::ADD, Some(id), Some(request)).await
    }

    /// Calls `PATCH /v1/integrations/{id}`: changes values, or turns it off or on.
    pub async fn change_integration(
        &self,
        id: &str,
        request: &ChangeIntegrationRequest,
    ) -> Result<IntegrationChangeResponse, AdminCallError> {
        self.admin_call(routes::CHANGE, Some(id), Some(request)).await
    }

    /// Calls `DELETE /v1/integrations/{id}`.
    pub async fn remove_integration(&self, id: &str) -> Result<RemovedIntegrationResponse, AdminCallError> {
        self.admin_call::<(), _>(routes::REMOVE, Some(id), None).await
    }

    /// Calls `POST /v1/integrations/{id}/pairing`.
    pub async fn start_pairing(
        &self,
        id: &str,
        request: &AddIntegrationRequest,
    ) -> Result<PairingResponse, AdminCallError> {
        self.admin_call(routes::START_PAIRING, Some(id), Some(request)).await
    }

    /// Calls `GET /v1/integrations/pairing/{pairing_id}`.
    pub async fn pairing(&self, pairing_id: &str) -> Result<PairingResponse, AdminCallError> {
        self.admin_call::<(), _>(routes::GET_PAIRING, Some(pairing_id), None).await
    }

    /// Calls `POST /v1/integrations/pairing/{pairing_id}` (Continue).
    pub async fn continue_pairing(
        &self,
        pairing_id: &str,
        request: &ContinuePairingRequest,
    ) -> Result<PairingResponse, AdminCallError> {
        self.admin_call(routes::CONTINUE_PAIRING, Some(pairing_id), Some(request)).await
    }

    /// Calls `DELETE /v1/integrations/pairing/{pairing_id}`.
    pub async fn cancel_pairing(&self, pairing_id: &str) -> Result<PairingResponse, AdminCallError> {
        self.admin_call::<(), _>(routes::CANCEL_PAIRING, Some(pairing_id), None).await
    }

    /// Start pairing through the dedicated Apple Home endpoint.
    pub async fn start_homekit_pairing(
        &self,
        request: &AddIntegrationRequest,
    ) -> Result<PairingResponse, AdminCallError> {
        self.admin_call(routes::START_HOMEKIT_PAIRING, None, Some(request)).await
    }

    /// Calls `GET /v1/integrations/homekit/pairing`: the Apple Home code and QR data.
    pub async fn homekit_pairing(&self) -> Result<HomekitPairingResponse, AdminCallError> {
        self.admin_call::<(), _>(routes::HOMEKIT_PAIRING, None, None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_stay_one_path_segment() {
        assert!(segment("hue").is_ok());
        assert!(segment("p_7Hc2").is_ok());
        for bad in ["", "../approvals", "a/b", "a?b", "a b"] {
            assert!(segment(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_field_of_an_error_answer_is_kept_and_cleaned() {
        let body = br#"{"error":{"code":"invalid_field","message":"Enter an address.","field":"devices.1.host"}}"#;
        assert_eq!(field_of(body).as_deref(), Some("devices.1.host"));
        assert_eq!(field_of(br#"{"error":{"code":"x","message":"y"}}"#), None);
        assert_eq!(field_of(b"not json"), None);
        let hostile = "{\"error\":{\"code\":\"x\",\"message\":\"y\",\"field\":\"host\\u001b[31m\"}}";
        let cleaned = field_of(hostile.as_bytes()).unwrap();
        assert!(!cleaned.contains('\u{1b}'), "{cleaned:?}");
    }
}
