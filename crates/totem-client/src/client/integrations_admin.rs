//! Adding, changing and removing integrations (`/v1/integrations/...`).
//!
//! These routes need the hub's own access token; a member token gets
//! [`crate::ClientError::Api`] with code `root_only`.

use reqwest::Method;
use totem_protocol::{
    AddIntegrationRequest, CatalogResponse, ChangeIntegrationRequest, ContinuePairingRequest,
    FoundResponse, HomekitPairingResponse, IntegrationChangeResponse, IntegrationSettings,
    PairingResponse, RemovedIntegrationResponse,
};

use super::TotemClient;
use crate::ClientError;

/// Keeps an id to one path segment, so it can never reach another route.
fn segment(id: &str) -> Result<&str, ClientError> {
    if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        Ok(id)
    } else {
        Err(ClientError::Decode(format!("not a valid id: {id:?}")))
    }
}

impl TotemClient {
    async fn send_json<B, T>(&self, method: Method, suffix: &str, body: Option<&B>) -> Result<T, ClientError>
    where
        B: serde::Serialize + ?Sized,
        T: serde::de::DeserializeOwned,
    {
        let token = self.require_token()?;
        let mut request = self
            .http
            .request(method, self.endpoint(suffix))
            .bearer_auth(token)
            .timeout(self.request_timeout);
        if let Some(body) = body {
            request = request.json(body);
        }
        let resp = request.send().await?;
        self.parse_json_response(resp).await
    }

    /// Calls `GET /v1/integrations/catalog`.
    pub async fn integration_catalog(&self) -> Result<CatalogResponse, ClientError> {
        self.get_json("/v1/integrations/catalog").await
    }

    /// Calls `GET /v1/integrations/found`.
    pub async fn found_integrations(&self) -> Result<FoundResponse, ClientError> {
        self.get_json("/v1/integrations/found").await
    }

    /// Calls `GET /v1/integrations/{id}/settings`.
    pub async fn integration_settings(&self, id: &str) -> Result<IntegrationSettings, ClientError> {
        self.get_json(&format!("/v1/integrations/{}/settings", segment(id)?)).await
    }

    /// Calls `POST /v1/integrations/{id}`: adds an integration from its form.
    pub async fn add_integration(
        &self,
        id: &str,
        request: &AddIntegrationRequest,
    ) -> Result<IntegrationChangeResponse, ClientError> {
        self.post_json(&format!("/v1/integrations/{}", segment(id)?), request).await
    }

    /// Calls `PATCH /v1/integrations/{id}`: changes values, or turns it off or on.
    pub async fn change_integration(
        &self,
        id: &str,
        request: &ChangeIntegrationRequest,
    ) -> Result<IntegrationChangeResponse, ClientError> {
        self.send_json(Method::PATCH, &format!("/v1/integrations/{}", segment(id)?), Some(request))
            .await
    }

    /// Calls `DELETE /v1/integrations/{id}`.
    pub async fn remove_integration(&self, id: &str) -> Result<RemovedIntegrationResponse, ClientError> {
        self.send_json::<(), _>(Method::DELETE, &format!("/v1/integrations/{}", segment(id)?), None)
            .await
    }

    /// Calls `POST /v1/integrations/{id}/pairing`.
    pub async fn start_pairing(
        &self,
        id: &str,
        request: &AddIntegrationRequest,
    ) -> Result<PairingResponse, ClientError> {
        self.post_json(&format!("/v1/integrations/{}/pairing", segment(id)?), request).await
    }

    /// Calls `GET /v1/integrations/pairing/{pairing_id}`.
    pub async fn pairing(&self, pairing_id: &str) -> Result<PairingResponse, ClientError> {
        self.get_json(&format!("/v1/integrations/pairing/{}", segment(pairing_id)?)).await
    }

    /// Calls `POST /v1/integrations/pairing/{pairing_id}` (Continue).
    pub async fn continue_pairing(
        &self,
        pairing_id: &str,
        request: &ContinuePairingRequest,
    ) -> Result<PairingResponse, ClientError> {
        self.post_json(&format!("/v1/integrations/pairing/{}", segment(pairing_id)?), request)
            .await
    }

    /// Calls `DELETE /v1/integrations/pairing/{pairing_id}`.
    pub async fn cancel_pairing(&self, pairing_id: &str) -> Result<PairingResponse, ClientError> {
        self.send_json::<(), _>(
            Method::DELETE,
            &format!("/v1/integrations/pairing/{}", segment(pairing_id)?),
            None,
        )
        .await
    }

    /// Calls `GET /v1/integrations/homekit/pairing`: the Apple Home code and QR data.
    pub async fn homekit_pairing(&self) -> Result<HomekitPairingResponse, ClientError> {
        self.get_json("/v1/integrations/homekit/pairing").await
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
}
