//! Versioned Totem Schema descriptors and normalized payloads for `totem-adapter-discovery`.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::totem_core::{Schema, SchemaName};

pub fn discovery_found() -> SchemaName {
    SchemaName::parse("discovery.found@1").expect("static schema valid")
}

pub fn discovery_lost() -> SchemaName {
    SchemaName::parse("discovery.lost@1").expect("static schema valid")
}

/// Passive LAN discovery transport kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryTransport {
    Mdns,
    Ssdp,
}

/// Reason a previously discovered candidate was withdrawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LostReason {
    /// RFC 6762 mDNS goodbye packet (TTL = 0).
    Goodbye,
    /// SSDP `NTS: ssdp:byebye` notification.
    Byebye,
    /// Candidate TTL / `CACHE-CONTROL: max-age` elapsed without renewal.
    TtlExpired,
    /// Unmatched candidate evicted to make room for a recognized candidate at the active cap.
    Evicted,
}

/// A declarative catalog rule match linking a LAN fingerprint to a built-in or third-party Adapter.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CatalogMatch {
    pub adapter_id: String,
    pub rule_name: String,
    pub display_name: String,
    #[serde(default)]
    pub third_party: bool,
}

/// Normalized payload emitted under `discovery.found@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryFoundPayload {
    pub fingerprint: String,
    pub transport: DiscoveryTransport,
    pub scope: String,
    pub service_type: String,
    pub instance_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
    pub ttl_secs: u32,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub matched_adapters: Vec<CatalogMatch>,
}

/// Normalized payload emitted under `discovery.lost@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryLostPayload {
    pub fingerprint: String,
    pub transport: DiscoveryTransport,
    pub scope: String,
    pub service_type: String,
    pub instance_name: String,
    pub reason: LostReason,
    #[serde(default)]
    pub matched_adapters: Vec<CatalogMatch>,
    pub lost_at: DateTime<Utc>,
}

/// All schemas registered by `DiscoveryAdapter`.
pub fn all_discovery_schemas() -> Vec<Schema> {
    vec![
        Schema::new(
            discovery_found(),
            json!({
                "type": "object",
                "required": ["fingerprint", "transport", "service_type", "instance_name", "matched_adapters"]
            }),
        )
        .with_description("Passive LAN discovery candidate found or updated (untrusted provenance)"),
        Schema::new(
            discovery_lost(),
            json!({
                "type": "object",
                "required": ["fingerprint", "transport", "service_type", "instance_name", "reason"]
            }),
        )
        .with_description("Passive LAN discovery candidate withdrawn or expired"),
    ]
}
