//! Owner-only bus management schemas and typed requests for [`super::NativeMatterAdapter`].
//!
//! Mounted at `{owned_prefix}/controller` (default `/matter/controller`), exposing four
//! management operations strictly to clean owner requests (`acts_as_owner` and not
//! `llm_derived` / `tainted_by_external`):
//!
//! - `matter.commission@1` - commission a pairing code at a strictly local IP/port
//! - `matter.nodes@1` - list commissioned nodes, endpoints, and session state
//! - `matter.open_window@1` - open a timed multi-admin commissioning window
//! - `matter.remove_node@1` - run `RemoveFabric` and remove local node state

use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use serde_json::json;
use wrath_adapter_sdk::wrath_core::{Origin, SafetyClass, Schema, SchemaName};
use wrath_adapter_sdk::{RequestContext, SdkError, SdkResult};
use wrath_matter::clusters::administrator_commissioning::CommissioningTimeout;
use wrath_matter::ids::{NodeId, ProductId, VendorId};
use wrath_matter::onboarding::{
    CommissioningFlow, Discriminator, ManualPairingCode, OnboardingPayload, QrPayload,
    RendezvousFlags,
};

use crate::native::adapter::LocalPeerAddr;

/// Default Matter operational/commissioning UDP port (Matter Core Specification).
pub const DEFAULT_MATTER_UDP_PORT: u16 = 5540;

/// Default duration (seconds) for an enhanced multi-admin commissioning window.
pub const DEFAULT_WINDOW_TIMEOUT_SECS: u16 = 180;

/// Canonical schema name for `matter.commission@1`.
pub fn matter_commission() -> SchemaName {
    SchemaName::parse("matter.commission@1").expect("static schema valid")
}

/// Canonical schema name for `matter.nodes@1`.
pub fn matter_nodes() -> SchemaName {
    SchemaName::parse("matter.nodes@1").expect("static schema valid")
}

/// Canonical schema name for `matter.open_window@1`.
pub fn matter_open_window() -> SchemaName {
    SchemaName::parse("matter.open_window@1").expect("static schema valid")
}

/// Canonical schema name for `matter.remove_node@1`.
pub fn matter_remove_node() -> SchemaName {
    SchemaName::parse("matter.remove_node@1").expect("static schema valid")
}

/// Schema descriptor for `matter.commission@1`.
///
/// Marked `ephemeral` (Invariant 11) so raw pairing codes are never delivered to
/// `SubscriberClass::Storage` or `SubscriberClass::Agent` observers.
pub fn matter_commission_schema() -> Schema {
    Schema::new(
        matter_commission(),
        json!({
            "type": "object",
            "required": ["code"],
            "additionalProperties": false,
            "properties": {
                "code": { "type": "string" },
                "host": { "type": "string" },
                "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                "name": { "type": "string", "minLength": 1, "maxLength": 128 }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Owner-only request to commission a Matter device at a local IP address")
}

/// Schema descriptor for `matter.nodes@1`.
pub fn matter_nodes_schema() -> Schema {
    Schema::new(
        matter_nodes(),
        json!({
            "type": "object",
            "additionalProperties": false
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Owner-only request to list commissioned Matter nodes and their status")
}

/// Schema descriptor for `matter.open_window@1`.
///
/// Marked `ephemeral` (Invariant 11) so minted multi-admin passcodes and QR payloads are
/// never delivered to `SubscriberClass::Storage` or `SubscriberClass::Agent` observers.
pub fn matter_open_window_schema() -> Schema {
    Schema::new(
        matter_open_window(),
        json!({
            "type": "object",
            "required": ["node_id"],
            "additionalProperties": false,
            "properties": {
                "node_id": { "type": "integer", "minimum": 1 },
                "timeout_secs": { "type": "integer", "minimum": 180, "maximum": 900 }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Owner-only request to open a timed multi-admin Matter commissioning window")
}

/// Schema descriptor for `matter.remove_node@1`.
pub fn matter_remove_node_schema() -> Schema {
    Schema::new(
        matter_remove_node(),
        json!({
            "type": "object",
            "required": ["node_id"],
            "additionalProperties": false,
            "properties": {
                "node_id": { "type": "integer", "minimum": 1 }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Owner-only request to remove a commissioned Matter node from this fabric")
}

/// All management schemas registered by [`super::NativeMatterAdapter`].
pub fn matter_management_schemas() -> Vec<Schema> {
    vec![
        matter_commission_schema(),
        matter_nodes_schema(),
        matter_open_window_schema(),
        matter_remove_node_schema(),
    ]
}

/// Enforces that a management request comes from a clean, non-assistant owner principal.
pub fn ensure_owner_request(req: &RequestContext) -> SdkResult<()> {
    if !req.runtime.ctx().acts_as_owner(req.emitter()) {
        return Err(SdkError::handler(
            "denied",
            "only an owner may manage Matter devices",
        ));
    }
    if req.event.provenance().llm_derived
        || req.event.provenance().origin == Origin::LlmDerived
        || req.event.provenance().tainted_by_external
    {
        return Err(SdkError::handler(
            "denied",
            "assistant-derived or externally tainted requests may not manage Matter devices",
        ));
    }
    Ok(())
}

/// Request payload for `matter.commission@1`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatterCommissionRequest {
    /// `MT:` QR payload or 11/21-digit manual pairing code.
    pub code: String,
    /// Local IP literal, optionally scoped. Omit to discover on the hub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Optional UDP port (defaults to `5540`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Optional user-assigned friendly name for the commissioned device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl fmt::Debug for MatterCommissionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatterCommissionRequest")
            .field("code", &"<redacted>")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("name", &self.name)
            .finish()
    }
}

/// Validated, parsed `matter.commission@1` request (Parse, don't validate).
#[derive(Debug, Clone)]
pub struct ParsedCommissionRequest {
    /// Parsed onboarding payload (QR or manual code) with verified Verhoeff/passcode bounds.
    pub payload: OnboardingPayload,
    /// Strictly local, non-metadata UDP peer address.
    pub address: Option<LocalPeerAddr>,
    /// Optional sanitized user-assigned friendly name.
    pub name: Option<String>,
}

impl ParsedCommissionRequest {
    /// Parses `req` into a validated [`OnboardingPayload`], [`LocalPeerAddr`], and optional label.
    pub fn parse(req: &MatterCommissionRequest) -> SdkResult<Self> {
        let payload = OnboardingPayload::parse(&req.code)
            .map_err(|err| SdkError::handler("invalid_code", format!("invalid Matter pairing code: {err}")))?;
        let port = req.port.unwrap_or(DEFAULT_MATTER_UDP_PORT);
        if port == 0 {
            return Err(SdkError::handler("invalid_port", "Matter port must be nonzero"));
        }
        let address = req.host.as_deref().map(|raw| parse_ip_literal(raw, port)).transpose()?;
        let name = match &req.name {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.len() > wrath_adapter_sdk::names::MAX_NAME_LEN {
                    return Err(SdkError::handler(
                        "invalid_name",
                        format!(
                            "device name must be between 1 and {} bytes",
                            wrath_adapter_sdk::names::MAX_NAME_LEN
                        ),
                    ));
                }
                Some(trimmed.to_string())
            }
        };
        Ok(Self {
            payload,
            address,
            name,
        })
    }
}

/// Parses a literal IPv4 or IPv6 address (allowing bracketed `[::1]` form), refusing hostnames.
fn parse_ip_literal(raw: &str, port: u16) -> SdkResult<LocalPeerAddr> {
    let raw = raw.trim();
    let host = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw);
    let addr = host.parse().map(|ip| SocketAddr::new(ip, port))
        .or_else(|_| format!("[{host}]:{port}").parse())
        .map_err(|_| SdkError::handler("invalid_address", "Give a local IPv4 or IPv6 address"))?;
    if matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() && v6.scope_id() == 0) {
        return Err(SdkError::handler("invalid_address", "Include a numeric interface index, e.g. fe80::1%4, or omit --host"));
    }
    LocalPeerAddr::parse(addr).map_err(|err| SdkError::handler("non_local_address", err.to_string()))
}

/// Response payload for `matter.commission@1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatterCommissionResponse {
    pub node_id: u64,
    pub address: String,
    pub vendor_id: u16,
    pub product_id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Request payload for `matter.nodes@1`.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatterNodesRequest {}

/// Summary of one mounted Matter endpoint on a commissioned node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatterEndpointSummary {
    pub endpoint_id: u16,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub available: bool,
    pub bridged: bool,
    pub schemas: Vec<String>,
}

/// Summary of one commissioned Matter fabric entry reported by a node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatterFabricSummary {
    pub fabric_index: u8,
    pub fabric_id: u64,
    pub node_id: u64,
    pub vendor_id: u16,
    pub label: String,
}

/// Summary of one commissioned Matter node returned by `matter.nodes@1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatterNodeSummary {
    pub node_id: u64,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_route_to: Option<String>,
    pub vendor_id: u16,
    pub product_id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub reachable: bool,
    pub subscribed: bool,
    pub endpoints: Vec<MatterEndpointSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_fabrics: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commissioned_fabrics: Option<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fabrics: Vec<MatterFabricSummary>,
}

/// Response payload for `matter.nodes@1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatterNodesResponse {
    pub nodes: Vec<MatterNodeSummary>,
}

/// Request payload for `matter.open_window@1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatterOpenWindowRequest {
    pub node_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u16>,
}

/// Validated, parsed `matter.open_window@1` request.
#[derive(Debug, Clone, Copy)]
pub struct ParsedOpenWindowRequest {
    pub node_id: NodeId,
    pub timeout: CommissioningTimeout,
}

impl ParsedOpenWindowRequest {
    /// Parses `req` into a valid operational [`NodeId`] and [`CommissioningTimeout`].
    pub fn parse(req: &MatterOpenWindowRequest) -> SdkResult<Self> {
        let node_id = parse_node_id(req.node_id)?;
        let secs = req.timeout_secs.unwrap_or(DEFAULT_WINDOW_TIMEOUT_SECS);
        let timeout = CommissioningTimeout::new(secs).ok_or_else(|| {
            SdkError::handler(
                "invalid_timeout",
                "commissioning window timeout must be between 180 and 900 seconds",
            )
        })?;
        Ok(Self { node_id, timeout })
    }
}

/// Response payload for `matter.open_window@1`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatterOpenWindowResponse {
    pub node_id: u64,
    pub manual_code: String,
    pub manual_code_digits: String,
    pub qr_payload: String,
    pub discriminator: u16,
    pub timeout_secs: u16,
}

impl fmt::Debug for MatterOpenWindowResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatterOpenWindowResponse")
            .field("node_id", &self.node_id)
            .field("manual_code", &"<redacted>")
            .field("qr_payload", &"<redacted>")
            .field("discriminator", &self.discriminator)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// Request payload for `matter.remove_node@1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatterRemoveNodeRequest {
    pub node_id: u64,
}

/// Response payload for `matter.remove_node@1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatterRemoveNodeResponse {
    pub node_id: u64,
    pub removed: bool,
}

/// Parses a raw `u64` into an operational Matter [`NodeId`].
pub fn parse_node_id(raw: u64) -> SdkResult<NodeId> {
    NodeId::new(raw).map_err(|_| {
        SdkError::handler(
            "invalid_node_id",
            format!("invalid Matter operational node id {raw}"),
        )
    })
}

/// Formats a manual pairing code with Matter's standard hyphen grouping (`XXXX-XXX-XXXX` for
/// 11 digits, `XXXX-XXX-XXXX-XXXXX-XXXXX` for 21 digits).
pub fn format_manual_code(code: &ManualPairingCode) -> String {
    let digits = code.digits();
    match digits.len() {
        11 => format!("{}-{}-{}", &digits[0..4], &digits[4..7], &digits[7..11]),
        21 => format!(
            "{}-{}-{}-{}-{}",
            &digits[0..4],
            &digits[4..7],
            &digits[7..11],
            &digits[11..16],
            &digits[16..21]
        ),
        _ => digits,
    }
}

/// Builds an on-network `MT:` [`QrPayload`] for an opened multi-admin commissioning window.
pub fn window_qr_payload(
    manual_code: &ManualPairingCode,
    discriminator: Discriminator,
    vendor_id: VendorId,
    product_id: ProductId,
) -> QrPayload {
    QrPayload {
        vendor_id,
        product_id,
        commissioning_flow: CommissioningFlow::Standard,
        rendezvous: RendezvousFlags::ON_NETWORK,
        discriminator,
        passcode: manual_code.passcode,
        extensions: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_matter::onboarding::Passcode;

    #[test]
    fn format_manual_code_uses_standard_grouping_and_round_trips() {
        let code = ManualPairingCode {
            discriminator: Discriminator::new(3840).unwrap().short(),
            passcode: Passcode::new(2020_2021).unwrap(),
            vendor_product: None,
        };
        let formatted = format_manual_code(&code);
        assert_eq!(formatted.len(), 13);
        assert_eq!(formatted.chars().filter(|&c| c == '-').count(), 2);
        assert_eq!(ManualPairingCode::parse(&formatted).unwrap(), code);
    }

    #[test]
    fn window_qr_payload_round_trips_and_matches_manual_code() {
        let disc = Discriminator::new(1234).unwrap();
        let code = ManualPairingCode {
            discriminator: disc.short(),
            passcode: Passcode::new(2020_2021).unwrap(),
            vendor_product: None,
        };
        let qr = window_qr_payload(&code, disc, VendorId::new(0xFFF1), ProductId::new(0x8000));
        let rendered = qr.to_string();
        assert!(rendered.starts_with("MT:"));
        let parsed = QrPayload::parse(&rendered).unwrap();
        assert_eq!(parsed.discriminator, disc);
        assert_eq!(parsed.passcode, code.passcode);
        assert_eq!(parsed.rendezvous, RendezvousFlags::ON_NETWORK);
        assert_eq!(parsed.manual_code(), code);
    }

    #[test]
    fn hostless_commission_request_keeps_the_pairing_code_ephemeral() {
        let req: MatterCommissionRequest = serde_json::from_value(json!({
            "code": "34970112332", "port": 5541, "name": "Lamp"
        })).unwrap();
        assert!(!format!("{req:?}").contains(&req.code));
        assert!(serde_json::to_value(&req).unwrap().get("host").is_none());
        assert!(ParsedCommissionRequest::parse(&req).is_ok());
    }

    #[test]
    fn parsed_commission_request_rejects_public_and_metadata_ips_and_bad_codes() {
        let valid_code = ManualPairingCode {
            discriminator: Discriminator::new(3840).unwrap().short(),
            passcode: Passcode::new(2020_2021).unwrap(),
            vendor_product: None,
        }
        .digits();

        for host in ["8.8.8.8", "169.254.169.254", "fd00:ec2::254", "example.com"] {
            let req = MatterCommissionRequest {
                code: valid_code.clone(),
                host: Some(host.to_string()),
                port: Some(5540),
                name: None,
            };
            assert!(ParsedCommissionRequest::parse(&req).is_err(), "must reject {host}");
        }

        let bad_code = MatterCommissionRequest {
            code: "11111111111".to_string(),
            host: Some("127.0.0.1".to_string()),
            port: Some(5540),
            name: None,
        };
        assert!(ParsedCommissionRequest::parse(&bad_code).is_err());

        let ok = MatterCommissionRequest {
            code: valid_code,
            host: Some("[::1]".to_string()),
            port: None,
            name: Some("Wohnzimmer Heizkörper".to_string()),
        };
        let parsed = ParsedCommissionRequest::parse(&ok).unwrap();
        assert_eq!(parsed.address.unwrap().socket_addr().port(), DEFAULT_MATTER_UDP_PORT);
        assert!(parse_ip_literal("fe80::2", 5540).is_err());
        let scoped = parse_ip_literal("fe80::2%7", 5555).unwrap();
        assert_eq!(scoped.socket_addr(), "[fe80::2%7]:5555".parse().unwrap());
    }
}
