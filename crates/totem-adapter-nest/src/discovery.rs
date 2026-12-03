//! Passive discovery surface.
//!
//! Google Nest SDM is a cloud API. A Nest thermostat, camera, doorbell or display is claimed by
//! the Google account that owns it, appears in that account's SDM enterprise, and is controlled
//! only through `smartdevicemanagement.googleapis.com`. There is no documented local protocol, no
//! mDNS service type and no SSDP/UPnP announcement that identifies a Nest SDM device as such.
//!
//! This adapter therefore declares **no** mDNS or SSDP fingerprint. That is deliberate: a
//! `_googlecast._tcp` announcement, for example, identifies a Cast receiver, not a Nest device,
//! and attributing every Chromecast to a thermostat adapter would be a false positive that makes
//! the discovery catalog less trustworthy. Pairing is an account-level operation: the operator
//! enables SDM in the Google Home developer console, authorises the OAuth client, and supplies
//! the project id and Pub/Sub subscription to this adapter's configuration.
//!
//! [`catalog_rules_json`] still exists so a host can feed the adapter's (empty) rule list into
//! `totem-adapter-discovery` without special-casing a cloud-only adapter.

/// Adapter identifier used in discovery catalog rules.
pub const ADAPTER_ID: &str = "totem-adapter-nest";

/// mDNS service types attributed to this adapter.
///
/// Empty: Nest SDM exposes no local mDNS surface.
pub const MDNS_SERVICE_TYPES: &[&str] = &[];

/// SSDP service types attributed to this adapter.
///
/// Empty: Nest SDM exposes no local SSDP/UPnP surface.
pub const SSDP_SERVICE_TYPES: &[&str] = &[];

/// The declarative discovery catalog rules for this adapter, as JSON.
///
/// The shape matches `totem-adapter-discovery`'s `CatalogRule` list, and the list is empty
/// because a cloud account, not a LAN announcement, is how these devices are found.
#[must_use]
pub fn catalog_rules_json() -> String {
    "[]".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cloud_only_adapter_claims_no_local_fingerprint() {
        assert!(MDNS_SERVICE_TYPES.is_empty());
        assert!(SSDP_SERVICE_TYPES.is_empty());
        assert_eq!(catalog_rules_json(), "[]");
        assert_eq!(ADAPTER_ID, "totem-adapter-nest");
    }

    #[test]
    fn the_rule_list_is_a_json_array() {
        let parsed: serde_json::Value = serde_json::from_str(&catalog_rules_json()).expect("json");
        assert_eq!(parsed, serde_json::Value::Array(Vec::new()));
    }
}
