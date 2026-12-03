//! Declarative discovery fingerprints for `totem-adapter-govee`.
//!
//! Govee LAN devices are not reliably mDNS/DNS-SD or SSDP advertisers. The authoritative
//! discovery mechanism is the protocol itself: a UDP multicast `scan` datagram to
//! [`GOVEE_MULTICAST_HOST`]:[`GOVEE_SCAN_PORT`], with every device answering to the adapter's
//! listening port. That is what [`crate::GoveeAdapter`] does on every discovery interval and it
//! needs no responder on the LAN.
//!
//! This module therefore ships **no** mDNS or SSDP rules. Declaring a rule that cannot match
//! would make the wiring step believe passive discovery covers Govee when it does not. What it
//! does ship is the LAN fingerprint — group, ports and scan command — as data, so the wiring
//! step can attribute a manually added or scan-discovered device to this adapter without this
//! crate depending on `totem-adapter-discovery`, plus the empty rule list in the exact JSON shape
//! [`totem-adapter-discovery`](https://github.com/anomalyco/totem)'s
//! `DiscoveryCatalog::extend_from_json` accepts.
//!
//! [`crate::GoveeAdapter`]: crate::adapter::GoveeAdapter

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Adapter id the discovery catalog should attribute a Govee match to.
pub const GOVEE_ADAPTER_ID: &str = "totem-adapter-govee";
/// Human-readable name shown for a matched candidate.
pub const GOVEE_DISPLAY_NAME: &str = "Govee Light";
/// The `msg.cmd` value of the LAN discovery probe.
pub const GOVEE_SCAN_COMMAND: &str = "scan";

pub use crate::net_policy::{
    GOVEE_COMMAND_PORT, GOVEE_LISTEN_PORT, GOVEE_MULTICAST_HOST, GOVEE_SCAN_PORT,
};

/// One declarative discovery rule, shaped like `totem-adapter-discovery`'s `CatalogRule`.
///
/// Field names and the `transport` spelling are chosen so the JSON form is accepted by
/// `DiscoveryCatalog::extend_from_json` unchanged, even though this adapter ships no rule today.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoveeDiscoveryRule {
    /// Adapter the match is attributed to.
    pub adapter_id: String,
    /// Rule name.
    pub rule_name: String,
    /// Human-readable name.
    pub display_name: String,
    /// Whether the rule belongs to a third-party adapter.
    pub third_party: bool,
    /// Discovery transport: `"mdns"` or `"ssdp"`.
    pub transport: String,
    /// Service type (mDNS) or `ST` (SSDP) to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_type: Option<String>,
    /// Optional case-insensitive instance-name prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_prefix: Option<String>,
    /// Required exact property matches.
    #[serde(default)]
    pub properties_equals: BTreeMap<String, String>,
    /// Required substring property matches.
    #[serde(default)]
    pub properties_contains: BTreeMap<String, String>,
}

/// The LAN fingerprint of the Govee local protocol, as plain data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoveeLanFingerprint {
    /// IPv4 multicast group the scan is sent to.
    pub multicast_host: String,
    /// UDP port the scan is sent to.
    pub scan_port: u16,
    /// UDP port the adapter listens on for replies.
    pub listen_port: u16,
    /// UDP port commands are sent to.
    pub command_port: u16,
    /// The `msg.cmd` value of the scan datagram.
    pub scan_command: String,
}

impl GoveeLanFingerprint {
    /// Serializes this fingerprint as a JSON object.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Every discovery rule this adapter ships.
///
/// Empty on purpose: Govee LAN devices do not reliably advertise mDNS or SSDP. Discovery is the
/// UDP multicast scan described by [`govee_lan_fingerprint`].
#[must_use]
pub fn govee_discovery_rules() -> Vec<GoveeDiscoveryRule> {
    Vec::new()
}

/// The rules as a JSON array, ready for `DiscoveryCatalog::extend_from_json`.
#[must_use]
pub fn govee_discovery_rules_json() -> String {
    serde_json::to_string(&govee_discovery_rules()).unwrap_or_else(|_| "[]".to_string())
}

/// The LAN fingerprint the wiring step can attribute a Govee device to.
#[must_use]
pub fn govee_lan_fingerprint() -> GoveeLanFingerprint {
    GoveeLanFingerprint {
        multicast_host: GOVEE_MULTICAST_HOST.to_string(),
        scan_port: GOVEE_SCAN_PORT,
        listen_port: GOVEE_LISTEN_PORT,
        command_port: GOVEE_COMMAND_PORT,
        scan_command: GOVEE_SCAN_COMMAND.to_string(),
    }
}

/// The exact bytes of the LAN discovery probe.
///
/// Kept here as a convenience for a wiring or diagnostics step; the adapter itself builds the
/// probe through [`crate::codec::encode_command`].
///
/// # Errors
///
/// [`crate::codec::CodecError`] if the fixed document cannot be serialised, which is a bug.
pub fn govee_scan_payload() -> Result<Vec<u8>, crate::codec::CodecError> {
    crate::codec::encode_command(&crate::codec::GoveeCommand::Scan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ships_no_mdns_or_ssdp_rule_because_the_protocol_is_the_fingerprint() {
        let rules = govee_discovery_rules();
        assert!(rules.is_empty());
        assert_eq!(govee_discovery_rules_json(), "[]");
        let parsed: Vec<GoveeDiscoveryRule> =
            serde_json::from_str(&govee_discovery_rules_json()).expect("round trips");
        assert!(parsed.is_empty());
    }

    #[test]
    fn the_lan_fingerprint_names_the_documented_group_and_ports() {
        let fingerprint = govee_lan_fingerprint();
        assert_eq!(fingerprint.multicast_host, "239.255.255.250");
        assert_eq!(fingerprint.scan_port, 4001);
        assert_eq!(fingerprint.listen_port, 4002);
        assert_eq!(fingerprint.command_port, 4003);
        assert_eq!(fingerprint.scan_command, "scan");
        let json = fingerprint.to_json();
        assert!(json.contains("\"scan_port\":4001"));
        let parsed: GoveeLanFingerprint = serde_json::from_str(&json).expect("round trips");
        assert_eq!(parsed, fingerprint);
    }

    #[test]
    fn the_scan_payload_is_the_documented_datagram() {
        let bytes = govee_scan_payload().expect("encodes");
        let text = String::from_utf8(bytes).expect("utf8");
        assert!(text.contains("\"cmd\":\"scan\""));
        assert!(text.contains("\"account_topic\":\"reserve\""));
    }
}
