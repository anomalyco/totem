//! Strictly local hub error log routes (`/v1/admin/error-logs*`).
//!
//! These routes require the hub owner's token or an admin principal token.
//! Nothing here transmits logs to any third party; logs live only on the hub.

use wrath_protocol::routes;
use wrath_protocol::{
    ErrorLogSettingsRequest, ErrorLogSettingsResponse, ErrorLogsClearResponse, ErrorLogsResponse,
};

use super::WrathClient;
use crate::error::ClientError;

impl WrathClient {
    /// Calls `GET /v1/admin/error-logs` (with `?limit=...` when `limit` is `Some`).
    pub async fn error_logs(
        &self,
        limit: Option<usize>,
    ) -> Result<ErrorLogsResponse, ClientError> {
        let token = self.require_token()?;
        let resp = self.request(routes::GET_ERROR_LOGS, None)?
            .query(&[("limit", limit)])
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
        let resp = self.request(routes::PUT_ERROR_LOG_SETTINGS, None)?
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
        let resp = self.request(routes::CLEAR_ERROR_LOGS, None)?
            .bearer_auth(token)
            .timeout(self.request_timeout)
            .send()
            .await?;
        self.parse_json_response(resp).await
    }
}