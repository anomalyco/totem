//! Strictly local hub error log routes (`/v1/admin/error-logs*`).
//!
//! These routes require the hub owner's token or an admin principal token.
//! Nothing here transmits logs to any third party; logs live only on the hub.

use totem_protocol::{
    ErrorLogSettingsRequest, ErrorLogSettingsResponse, ErrorLogsClearResponse, ErrorLogsResponse,
};

use super::TotemClient;
use crate::error::ClientError;

impl TotemClient {
    /// Calls `GET /v1/admin/error-logs` (with `?limit=...` when `limit` is `Some`).
    pub async fn error_logs(
        &self,
        limit: Option<usize>,
    ) -> Result<ErrorLogsResponse, ClientError> {
        let token = self.require_token()?;
        let mut url = self.endpoint("/v1/admin/error-logs");
        if let Some(limit) = limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        let resp = self
            .http
            .get(url)
            .bearer_auth(token)
            .timeout(self.request_timeout)
            .send()
            .await?;
        self.parse_json_response(resp).await
    }

    /// Calls `PUT /v1/admin/error-logs/settings` with `{ "enabled": enabled }`.
    pub async fn set_error_logs_enabled(
        &self,
        enabled: bool,
    ) -> Result<ErrorLogSettingsResponse, ClientError> {
        let token = self.require_token()?;
        let body = ErrorLogSettingsRequest { enabled };
        let resp = self
            .http
            .put(self.endpoint("/v1/admin/error-logs/settings"))
            .bearer_auth(token)
            .timeout(self.request_timeout)
            .json(&body)
            .send()
            .await?;
        self.parse_json_response(resp).await
    }

    /// Calls `DELETE /v1/admin/error-logs` to clear the hub's local error log files.
    pub async fn clear_error_logs(&self) -> Result<ErrorLogsClearResponse, ClientError> {
        let token = self.require_token()?;
        let resp = self
            .http
            .delete(self.endpoint("/v1/admin/error-logs"))
            .bearer_auth(token)
            .timeout(self.request_timeout)
            .send()
            .await?;
        self.parse_json_response(resp).await
    }
}