//! Owner-authenticated Matter commissionable discovery route (`/v1/admin/matter/discover`).

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::TotemClient;
use crate::error::ClientError;

/// One commissionable Matter node discovered by the hub via `_matterc._udp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatterDiscoveredNode {
    /// DNS-SD service instance name.
    pub instance: String,
    /// SRV target hostname.
    #[serde(default)]
    pub host: String,
    /// Resolved local IPv4/IPv6 addresses for the node.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Matter UDP commissioning port.
    pub port: u16,
    /// 12-bit Matter discriminator advertised in TXT `D`.
    pub discriminator: u16,
    /// Vendor ID from TXT `VP`, if advertised.
    #[serde(default)]
    pub vendor_id: Option<u16>,
    /// Product ID from TXT `VP`, if advertised.
    #[serde(default)]
    pub product_id: Option<u16>,
    /// Commissioning mode (`CM` TXT key: 0 disabled, 1 basic, 2 enhanced).
    #[serde(default)]
    pub commissioning_mode: Option<u8>,
    /// Human-readable device name (`DN` TXT key), if advertised.
    #[serde(default)]
    pub device_name: Option<String>,
}

/// Response returned by `GET /v1/admin/matter/discover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatterDiscoverResponse {
    /// Commissionable Matter nodes found on the hub's local network.
    #[serde(default)]
    pub nodes: Vec<MatterDiscoveredNode>,
    /// Non-fatal discovery warnings (for example multicast send errors on an interface).
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl TotemClient {
    /// Calls `GET /v1/admin/matter/discover` with optional `?discriminator=<u16>&timeout_ms=<u64>`.
    ///
    /// Runs mDNS `_matterc._udp` discovery from the hub process, which holds Local Network
    /// permission when running under `launchd`.
    pub async fn discover_matter_commissionable(
        &self,
        discriminator: Option<u16>,
        timeout_ms: Option<u64>,
    ) -> Result<MatterDiscoverResponse, ClientError> {
        let token = self.require_token()?;
        let mut url = self.endpoint("/v1/admin/matter/discover");
        if discriminator.is_some() || timeout_ms.is_some() {
            let mut query = url.query_pairs_mut();
            if let Some(disc) = discriminator {
                query.append_pair("discriminator", &disc.to_string());
            }
            if let Some(ms) = timeout_ms {
                query.append_pair("timeout_ms", &ms.to_string());
            }
        }
        let http_timeout = timeout_ms
            .map(|ms| {
                Duration::from_millis(ms)
                    .saturating_add(self.request_deadline_grace)
                    .max(self.request_timeout)
            })
            .unwrap_or(self.request_timeout);
        let resp = self
            .http
            .get(url)
            .bearer_auth(token)
            .timeout(http_timeout)
            .send()
            .await?;
        self.parse_json_response(resp).await
    }
}