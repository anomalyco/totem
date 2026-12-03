//! Pure discovery fingerprints for the Meross LAN adapter.
//!
//! Meross devices are found on a LAN through DHCP rather than through a service announcement:
//! the vendor publishes a set of MAC OUIs and devices ask the router for a hostname beginning
//! `Meross`. No mDNS service type or SSDP/UPnP announcement could be confirmed for the local
//! `/config` endpoint, so this adapter claims none. [`catalog_rules_json`] therefore emits an
//! empty rule list, and [`fingerprints_json`] carries the passive fingerprints a host's
//! discovery catalog can use without a privileged hook.
//!
//! Once a host has an address, the protocol identity is confirmed actively by a signed
//! `POST /config` carrying `Appliance.System.All`; the reply names the hardware type and UUID.
//! That probe is built by [`crate::codec::MerossCodec`], which is also where the device key is
//! applied, so this module stays free of credentials.
//!
//! # Sources
//!
//! - Vendor-published MAC formats `34:29:8f:xx:xx:xx`, `48:e1:e9:xx:xx:xx` and
//!   `c4:e7:ae:xx:xx:xx`: <https://www.meross.com/en-gc/faq/283.html>
//! - Meross devices appearing in DHCP as `Meross`:
//!   <https://community.home-assistant.io/t/meross-mss310-hostname/644487>
//! - The local endpoint is `POST http://<device>/config`:
//!   <https://github.com/arandall/meross/blob/main/doc/protocol.md>

/// Adapter identifier used in discovery catalog rules.
pub const ADAPTER_ID: &str = "totem-adapter-meross";

/// HTTP port of the local Meross `/config` endpoint.
pub const MEROSS_HTTP_PORT: u16 = 80;

/// Path of the local Meross JSON endpoint.
pub const MEROSS_CONFIG_PATH: &str = "/config";

/// Namespace that identifies a device and returns its hardware type, UUID and digest.
pub const MEROSS_PROBE_NAMESPACE: &str = "Appliance.System.All";

/// mDNS service types attributed to this adapter.
///
/// Deliberately empty: no Meross LAN service type could be confirmed from a public source, so
/// this adapter claims none rather than guessing.
pub const MDNS_SERVICE_TYPES: &[&str] = &[];

/// SSDP service types attributed to this adapter.
///
/// Deliberately empty for the same reason.
pub const SSDP_SERVICE_TYPES: &[&str] = &[];

/// DHCP hostname prefixes Meross devices are observed to request, lowercased.
pub const DHCP_HOSTNAME_PREFIXES: &[&str] = &["meross"];

/// MAC OUIs published by Meross for its devices, uppercase without separators.
pub const MAC_OUIS: &[&str] = &["34298F", "48E1E9", "C4E7AE"];

/// Returns `true` when a DHCP hostname looks like a Meross device name.
#[must_use]
pub fn is_meross_hostname(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    DHCP_HOSTNAME_PREFIXES.iter().any(|prefix| {
        lower.strip_prefix(prefix).is_some_and(|rest| {
            rest.chars()
                .next()
                .is_none_or(|character| !character.is_ascii_alphanumeric())
        })
    })
}

/// The declarative discovery catalog rules for this adapter, as JSON.
///
/// The shape matches `totem-adapter-discovery`'s rule list, so a host can feed the string
/// straight into its catalog. It is `[]` because no mDNS or SSDP fingerprint is verified.
#[must_use]
pub fn catalog_rules_json() -> String {
    "[]".to_string()
}

/// Passive fingerprints for a host's own discovery catalog, as JSON.
///
/// These are hints, not proof: any device can ask for a hostname beginning `Meross`, and a MAC
/// OUI is a vendor assignment rather than a model or a capability. A host that matches one
/// should still confirm the device with a signed `Appliance.System.All` probe.
#[must_use]
pub fn fingerprints_json() -> String {
    serde_json::json!({
        "adapter_id": ADAPTER_ID,
        "transport": "http",
        "port": MEROSS_HTTP_PORT,
        "path": MEROSS_CONFIG_PATH,
        "probe_namespace": MEROSS_PROBE_NAMESPACE,
        "dhcp_hostname_prefixes": DHCP_HOSTNAME_PREFIXES,
        "mac_ouis": MAC_OUIS,
        "mdns_service_types": MDNS_SERVICE_TYPES,
        "ssdp_service_types": SSDP_SERVICE_TYPES,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_prefix_is_case_insensitive_and_trimmed() {
        assert!(is_meross_hostname("Meross"));
        assert!(is_meross_hostname("  MEROSS-1A2B "));
        assert!(!is_meross_hostname("merossish"));
        assert!(!is_meross_hostname(""));
        assert!(!is_meross_hostname("tplink"));
    }

    #[test]
    fn no_service_announcement_is_claimed() {
        assert!(MDNS_SERVICE_TYPES.is_empty());
        assert!(SSDP_SERVICE_TYPES.is_empty());
        assert_eq!(catalog_rules_json(), "[]");
    }

    #[test]
    fn fingerprints_name_the_local_endpoint_and_vendor_ouis() {
        let parsed: serde_json::Value = serde_json::from_str(&fingerprints_json()).unwrap();
        assert_eq!(parsed["adapter_id"], serde_json::json!(ADAPTER_ID));
        assert_eq!(parsed["port"], serde_json::json!(MEROSS_HTTP_PORT));
        assert_eq!(parsed["path"], serde_json::json!(MEROSS_CONFIG_PATH));
        assert_eq!(
            parsed["probe_namespace"],
            serde_json::json!(MEROSS_PROBE_NAMESPACE)
        );
        assert_eq!(parsed["mac_ouis"], serde_json::json!(MAC_OUIS));
        assert_eq!(parsed["mdns_service_types"], serde_json::json!([]));
        assert_eq!(parsed["ssdp_service_types"], serde_json::json!([]));
    }
}
