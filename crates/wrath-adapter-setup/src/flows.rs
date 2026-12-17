//! Discovery classification, pluggable hardware pairing, and the built-in guided setup flows.
//!
//! # Secret discipline
//!
//! Hardware pairing (Hue link button, Lutron LAP) never puts a credential on the bus: the
//! ceremony runs locally and only the issued keys are sealed. In-band step inputs can carry a
//! credential, so `setup.flow.step@1` is registered `ephemeral` (Invariant 11) and every value
//! is trimmed into a `Zeroizing<String>` once, validated in place, and sealed straight into the
//! host-injected `Arc<VaultStore>`. Only a `secret://...` handle is retained in the flow registry
//! and returned in a [`SetupFlowSnapshot`]. If no vault is configured the flow **fails closed**
//! with [`VAULT_UNAVAILABLE`] instead of holding the credential in memory.
//!
//! Zeroization is best-effort, not a guarantee: the bus/JSON layer makes transient copies of a
//! payload before this module sees it, and the OS may move pages. What this module does
//! guarantee is that it keeps no plain `String` copy of a credential after sealing it and that
//! no credential is ever written into `config_summary`, a snapshot or an emitted event.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_discovery::{DiscoveryFoundPayload, DiscoveryTransport};
pub use wrath_adapter_hue::HueCredentials;
use wrath_adapter_hue::HuePairingConfig;
use wrath_adapter_lutron::{LapPairingConfig, LutronPairingBundle};
use wrath_adapter_vault::{
    ip_in_cidrs, is_valid_secret_name, SecretEntry, SecretKind, SecretValue, VaultStore,
};
use wrath_adapter_sdk::wrath_core::{is_strictly_local_cidr, PrincipalId};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::schemas::{
    DiscoveredFlowCandidate, FlowDescriptor, SetupFieldSpec, SetupFlowCompleted, SetupFlowKind,
    SetupFlowListRequest, SetupFlowListResponse, SetupFlowSnapshot, SetupFlowStartRequest,
    SetupFlowStatus, SetupFlowStepRequest, StepAction,
};

/// Error text returned whenever a flow would have to hold a credential without a vault.
pub const VAULT_UNAVAILABLE: &str =
    "vault_unavailable: encrypted Vault must be enabled to seal setup credentials";

/// Error text when a caller tries to seal over an existing secret without opting in.
pub const SECRET_ALREADY_EXISTS: &str =
    "secret_already_exists: set replace_existing=true to overwrite";

/// Error text when a flow belongs to a different principal than the caller.
pub const FLOW_FORBIDDEN: &str = "forbidden: flow belongs to another principal";

/// Error text when a flow already finished (completed, failed or cancelled).
pub const FLOW_ALREADY_TERMINAL: &str = "flow_already_terminal: start a new setup flow";

/// The single answer for a pre-sealed handle this flow may not use.
///
/// A malformed handle, one scoped to another adapter, one whose secret name is outside this
/// flow's instance prefix and a handle with nothing behind it are all indistinguishable: the
/// answer never reveals whether a foreign secret exists, and the step stays retryable so a
/// mistyped handle cannot destroy an otherwise healthy flow.
pub const INVALID_SECRET_HANDLE: &str = "invalid_or_unknown_secret_handle";

/// Error text when the bounded pairing task pool is saturated.
pub const TOO_MANY_PAIRINGS: &str =
    "too_many_pairings: at most 4 pairing ceremonies may run concurrently";

/// Maximum number of concurrently running hardware pairing ceremonies.
pub const MAX_CONCURRENT_PAIRINGS: usize = 4;

/// Maximum number of simultaneously active flows owned by one principal.
pub const MAX_ACTIVE_FLOWS_PER_PRINCIPAL: usize = 8;

/// Vault scope (adapter principal) credentials for the HA side-by-side mirror are sealed under.
pub const HA_BRIDGE_ADAPTER_ID: &str = "/adapters/ha-bridge";
/// Vault scope for Hue bridge credentials.
pub const HUE_ADAPTER_ID: &str = "/adapters/hue";
/// Vault scope for Lutron Caseta LEAP credentials.
pub const LUTRON_ADAPTER_ID: &str = "/adapters/lutron";
/// Vault scope for HomeKit Controller credentials.
pub const HOMEKIT_CONTROLLER_ADAPTER_ID: &str = "/adapters/homekit-controller";
/// Vault scope for ESPHome node credentials.
pub const ESPHOME_ADAPTER_ID: &str = "/adapters/esphome";
/// Vault scope for MQTT broker credentials.
pub const MQTT_ADAPTER_ID: &str = "/adapters/mqtt";

/// Instance-prefix of Home Assistant mirror vault secret names (`ha.<instance>.*`).
pub const HA_SECRET_PREFIX: &str = "ha";
/// Instance-prefix of Hue bridge vault secret names (`hue.<instance>.*`).
pub const HUE_SECRET_PREFIX: &str = "hue";
/// Instance-prefix of Lutron Caseta vault secret names (`lutron.<instance>.*`).
pub const LUTRON_SECRET_PREFIX: &str = "lutron";
/// Instance-prefix of HomeKit Controller vault secret names (`homekit.<instance>.*`).
pub const HOMEKIT_SECRET_PREFIX: &str = "homekit";
/// Instance-prefix of ESPHome node vault secret names (`esphome.<instance>.*`).
pub const ESPHOME_SECRET_PREFIX: &str = "esphome";
/// Instance-prefix of MQTT broker vault secret names (`mqtt.<instance>.*`).
pub const MQTT_SECRET_PREFIX: &str = "mqtt";

/// Secret-name suffix a Home Assistant token is sealed under.
pub const HA_TOKEN_SECRET_NAME: &str = "access_token";
/// Secret-name suffix a Hue application key is sealed under.
pub const HUE_APPLICATION_KEY_SECRET_NAME: &str = "application_key";
/// Secret-name suffix a Hue entertainment `clientkey` is sealed under.
pub const HUE_CLIENT_KEY_SECRET_NAME: &str = "client_key";
/// Secret-name suffix the bridge's TLS certificate captured while pairing is sealed under.
pub const HUE_BRIDGE_CERT_SECRET_NAME: &str = "bridge_cert_pem";
/// Secret-name suffix a HomeKit setup code is sealed under.
pub const HOMEKIT_SETUP_CODE_SECRET_NAME: &str = "setup_code";
/// Secret-name suffix an ESPHome Noise PSK is sealed under.
pub const ESPHOME_ENCRYPTION_KEY_SECRET_NAME: &str = "encryption_key";
/// Secret-name suffix an MQTT password is sealed under.
pub const MQTT_PASSWORD_SECRET_NAME: &str = "password";
/// Secret-name suffix the Lutron bridge CA is sealed under.
pub const LUTRON_CA_SECRET_NAME: &str = "leap_ca_pem";
/// Secret-name suffix the issued Lutron client certificate is sealed under.
pub const LUTRON_CLIENT_CERT_SECRET_NAME: &str = "leap_client_cert_pem";
/// Secret-name suffix the issued Lutron client private key is sealed under.
pub const LUTRON_CLIENT_KEY_SECRET_NAME: &str = "leap_client_key_pem";

/// Link-button poll interval used by the Hue pairing flow (bounded, test-friendly).
const HUE_PAIRING_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Hard attempt cap layered on top of the Hue pairing deadline.
const HUE_PAIRING_MAX_ATTEMPTS: usize = 600;
/// Longest error message echoed back to a client.
const MAX_ERROR_CHARS: usize = 512;
/// Largest accepted Home Assistant token.
const MAX_TOKEN_BYTES: usize = 4096;
/// Largest accepted destination host / URL length.
const MAX_HOST_CHARS: usize = 253;
/// Largest accepted websocket URL.
const MAX_URL_CHARS: usize = 2048;
/// Largest accepted PEM document.
const MAX_PEM_BYTES: usize = 64 * 1024;
/// Largest accepted serial device path.
const MAX_SERIAL_PATH_CHARS: usize = 128;
/// Largest accepted discovery instance name.
const MAX_INSTANCE_NAME_CHARS: usize = 128;
/// Largest accepted discovery display name.
const MAX_DISPLAY_NAME_CHARS: usize = 128;
/// Maximum number of advertised addresses retained for a candidate.
const MAX_CANDIDATE_ADDRESSES: usize = 8;
/// Longest instance slug used inside a vault secret name.
const MAX_INSTANCE_SLUG_CHARS: usize = 40;

/// Setup codes that are documented sample/testing values and must never be accepted.
const PROHIBITED_SETUP_CODES: &[&str] = &[
    "000-00-000",
    "111-11-111",
    "031-45-154",
    "123-45-678",
    "222-22-222",
    "333-33-333",
    "444-44-444",
    "555-55-555",
    "666-66-666",
    "777-77-777",
    "888-88-888",
    "999-99-999",
];

/// Pluggable Hue link-button pairing, so tests can drive a real loopback bridge or a fake.
#[async_trait]
pub trait HuePairer: Send + Sync {
    /// Polls the bridge's `POST /api` until the link button is pressed or `shutdown` fires.
    async fn pair(
        &self,
        config: HuePairingConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Result<HueCredentials, String>;
}

/// Production [`HuePairer`] delegating to `wrath-adapter-hue`'s hardened pairing loop.
pub struct RealHuePairer;

#[async_trait]
impl HuePairer for RealHuePairer {
    async fn pair(
        &self,
        config: HuePairingConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Result<HueCredentials, String> {
        wrath_adapter_hue::pair_hue_bridge_with_shutdown(config, shutdown)
            .await
            .map_err(|err| err.to_string())
    }
}

/// Pluggable Lutron LAP pairing, so tests can supply a deterministic bundle.
#[async_trait]
pub trait LutronPairer: Send + Sync {
    /// Runs the LAP pairing ceremony against a bridge whose pairing button was pressed.
    ///
    /// `shutdown` is threaded into the ceremony so a host shutdown cancels a pending pairing
    /// instead of waiting for the protocol timeout.
    async fn pair(
        &self,
        host: String,
        server_name: String,
        lap_ca_pem: Vec<u8>,
        allowed_cidrs: Vec<String>,
        config: LapPairingConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Result<LutronPairingBundle, String>;
}

/// Production [`LutronPairer`] delegating to `wrath-adapter-lutron`'s LAP pairing.
pub struct RealLutronPairer;

#[async_trait]
impl LutronPairer for RealLutronPairer {
    async fn pair(
        &self,
        host: String,
        server_name: String,
        lap_ca_pem: Vec<u8>,
        allowed_cidrs: Vec<String>,
        config: LapPairingConfig,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<LutronPairingBundle, String> {
        let cidrs = if allowed_cidrs.is_empty() {
            default_local_cidrs()
        } else {
            allowed_cidrs
        };
        if cidrs.iter().any(|cidr| !is_strictly_local_cidr(cidr)) {
            return Err("invalid_lap_cidr: every allowed CIDR must be strictly local".to_string());
        }
        // No certificate given: learn the one the bridge presents, then pin exactly it.
        let lap_ca_pem = if lap_ca_pem.is_empty() {
            let probe = wrath_adapter_lutron::lap_tls_config(&host, server_name.clone(), Vec::new(), None, None)
                .with_egress_policy(wrath_adapter_sdk::EgressPolicy::local_only(cidrs.clone()));
            wrath_adapter_sdk::tcp_json::capture_presented_certificate(&probe)
                .await
                .map_err(|err| format!("lap_certificate_unavailable: {err}"))?
        } else {
            lap_ca_pem
        };

        // The same declared CIDR list is attached to the TLS config, so the policy reported to
        // the core and the policy enforced on the dial cannot diverge.
        let tls_config =
            wrath_adapter_lutron::lap_tls_config(&host, server_name, lap_ca_pem, None, None)
                .with_egress_policy(wrath_adapter_sdk::EgressPolicy::local_only(cidrs));
        let connector = wrath_adapter_sdk::TlsConnector::new(tls_config)
            .map_err(|err| format!("invalid_lap_tls_config: {err}"))?;

        wrath_adapter_lutron::pair_lutron_bridge_with_connector_with_shutdown(
            &connector,
            config,
            &mut shutdown,
        )
        .await
        .map_err(|err| err.to_string())
    }
}

// ---------------------------------------------------------------------------------------------
// Candidate classification
// ---------------------------------------------------------------------------------------------

/// Classifies a `discovery.found@1` payload into a ready-to-pair setup candidate.
///
/// Matching is deliberately redundant: the adapter id the discovery catalog already matched,
/// the DNS-SD/SSDP service type, and (for Hue) the SSDP `IpBridge` model all count, so a
/// third-party catalog entry for the same hardware still lands in the right setup flow.
pub fn classify_candidate(payload: &DiscoveryFoundPayload) -> Option<DiscoveredFlowCandidate> {
    let service = normalize_service(&payload.service_type);
    // The bridge advertises this model even after a rename. Never offer to pair it back.
    if service_has(&service, "_hap._tcp")
        && payload.properties.iter().any(|(key, value)| {
            key.eq_ignore_ascii_case("md") && value.trim().eq_ignore_ascii_case("Wrath-Bridge")
        })
    {
        return None;
    }

    let (kind, matched_adapter, default_adapter, display, suggested) =
        classify_flow(payload, &service)?;

    let display_name = payload
        .matched_adapters
        .iter()
        .find(|m| m.adapter_id == matched_adapter)
        .map(|m| m.display_name.clone())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| display.to_string());

    let fingerprint = if payload.fingerprint.trim().is_empty() {
        format!(
            "fp-{:016x}",
            fnv1a(&format!("{}|{}", service, payload.instance_name))
        )
    } else {
        sanitize_fingerprint(&payload.fingerprint)
    };

    let instance_name = if payload.instance_name.trim().is_empty() {
        payload.service_type.clone()
    } else {
        payload.instance_name.clone()
    };

    let mut addresses: Vec<String> = payload
        .addresses
        .iter()
        .take(MAX_CANDIDATE_ADDRESSES)
        .map(|address| sanitize_text(address, MAX_HOST_CHARS))
        .filter(|address| !address.is_empty())
        .collect();
    addresses.dedup();
    let advertised = crate::advertised::advertised_identity(
        // An SSDP instance is the USN, never a display label. Keep explicit name records.
        match payload.transport {
            DiscoveryTransport::Mdns => &payload.instance_name,
            DiscoveryTransport::Ssdp => "",
        },
        &payload.service_type,
        &payload.properties,
    );

    Some(DiscoveredFlowCandidate {
        fingerprint,
        flow_kind: kind,
        adapter_id: if matched_adapter.is_empty() {
            default_adapter.to_string()
        } else {
            matched_adapter
        },
        display_name: sanitize_text(&display_name, MAX_DISPLAY_NAME_CHARS),
        instance_name: sanitize_text(&instance_name, MAX_INSTANCE_NAME_CHARS),
        advertised_name: advertised.name,
        model: advertised.model,
        host: payload
            .host
            .as_deref()
            .map(|host| sanitize_text(host, MAX_HOST_CHARS))
            .filter(|host| !host.is_empty() && !is_metadata_host(host)),
        addresses,
        port: payload.port,
        suggested_endpoint: suggested.as_deref().and_then(sanitize_suggested_endpoint),
        unverified: true,
        discovered_at: payload.last_seen,
    })
}

/// Strips control/whitespace characters and caps `raw` to `max_chars` characters.
fn sanitize_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Rejects an advertised endpoint unless it is a well-formed, local, non-metadata target.
///
/// Discovery is unauthenticated, so a candidate is only ever a *hint*: anything that fails the
/// same validation a human-entered endpoint must pass is dropped instead of pre-filled.
fn sanitize_suggested_endpoint(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.is_empty() || value.len() > MAX_URL_CHARS {
        return None;
    }
    if value.contains("://") {
        let url = Url::parse(value).ok()?;
        match url.scheme() {
            // A cleartext websocket is only a valid hint for a strictly local host.
            "ws" => validate_ws_url(value, &default_local_cidrs(), "suggested_endpoint", false)
                .ok()
                .map(|url| url.to_string()),
            // Remote TLS needs an explicit operator opt-in; never pre-fill it.
            "wss" => None,
            "http" | "https" => {
                let host = url.host_str()?;
                (!is_metadata_host(host) && host_is_local(host, &default_local_cidrs()))
                    .then(|| value.to_string())
            }
            _ => None,
        }
    } else {
        let host = bare_host_part(value)?;
        validate_local_host(host, &default_local_cidrs(), "suggested_endpoint")
            .ok()
            .map(|()| value.to_string())
    }
}

/// Extracts the host from a `host[:port]` hint (IPv6 literals keep their brackets).
fn bare_host_part(raw: &str) -> Option<&str> {
    let value = raw.trim();
    if LocalHost::parse(value).is_some() {
        return Some(value);
    }
    let (host, port) = value.rsplit_once(':')?;
    port.parse::<std::num::NonZeroU16>().ok()?;
    if host.contains(':') && !host.starts_with('[') {
        return None;
    }
    Some(host)
}

/// One classified flow: kind, matched/default adapter id, display name and suggested endpoint.
type Classification = (
    SetupFlowKind,
    String,
    &'static str,
    &'static str,
    Option<String>,
);

fn classify_flow(payload: &DiscoveryFoundPayload, service: &str) -> Option<Classification> {
    classify_hue(payload, service)
        .or_else(|| classify_lutron(payload, service))
        .or_else(|| classify_homekit(payload, service))
        .or_else(|| classify_home_assistant(payload, service))
        .or_else(|| classify_esphome(payload, service))
        .or_else(|| classify_matter(payload, service))
        .or_else(|| classify_mqtt(payload, service))
}

fn classify_hue(payload: &DiscoveryFoundPayload, service: &str) -> Option<Classification> {
    let adapter = matched_adapter_id(payload, &["wrath-adapter-hue"])
        .or_else(|| service_has(service, "_hue._tcp").then(|| "wrath-adapter-hue".to_string()))
        .or_else(|| {
            properties_contain(payload, "ipbridge").then(|| "wrath-adapter-hue".to_string())
        })?;
    let endpoint = primary_host(payload).map(|host| match payload.port {
        Some(port) if port != 443 && port != 80 => format!("https://{host}:{port}"),
        _ => format!("https://{host}"),
    });
    Some((
        SetupFlowKind::PhilipsHue,
        adapter,
        "wrath-adapter-hue",
        "Philips Hue Bridge",
        endpoint,
    ))
}

fn classify_lutron(payload: &DiscoveryFoundPayload, service: &str) -> Option<Classification> {
    let adapter = matched_adapter_id(payload, &["wrath-adapter-lutron"]).or_else(|| {
        service_has(service, "_lutron._tcp").then(|| "wrath-adapter-lutron".to_string())
    })?;
    Some((
        SetupFlowKind::LutronCaseta,
        adapter,
        "wrath-adapter-lutron",
        "Lutron Caseta Smart Bridge",
        primary_host(payload),
    ))
}

fn classify_homekit(payload: &DiscoveryFoundPayload, service: &str) -> Option<Classification> {
    let adapter = matched_adapter_id(
        payload,
        &["wrath-adapter-homekit-controller", "wrath-adapter-homekit"],
    )
    .or_else(|| {
        service_has(service, "_hap._tcp").then(|| "wrath-adapter-homekit-controller".to_string())
    })?;
    let endpoint =
        primary_host(payload).and_then(|host| payload.port.map(|port| format!("{host}:{port}")));
    Some((
        SetupFlowKind::HomeKitController,
        adapter,
        "wrath-adapter-homekit-controller",
        "HomeKit Accessory",
        endpoint,
    ))
}

fn classify_home_assistant(
    payload: &DiscoveryFoundPayload,
    service: &str,
) -> Option<Classification> {
    let adapter = matched_adapter_id(payload, &["wrath-adapter-ha-bridge"]).or_else(|| {
        service_has(service, "_home-assistant._tcp").then(|| "wrath-adapter-ha-bridge".to_string())
    })?;
    let endpoint = primary_host(payload)
        .map(|host| format!("ws://{host}:{}/api/websocket", payload.port.unwrap_or(8123)));
    Some((
        SetupFlowKind::HomeAssistantMirror,
        adapter,
        "wrath-adapter-ha-bridge",
        "Home Assistant",
        endpoint,
    ))
}

fn classify_esphome(payload: &DiscoveryFoundPayload, service: &str) -> Option<Classification> {
    let adapter = matched_adapter_id(payload, &["wrath-adapter-esphome"]).or_else(|| {
        service_has(service, "_esphomelib._tcp").then(|| "wrath-adapter-esphome".to_string())
    })?;
    let endpoint =
        primary_host(payload).map(|host| format!("{host}:{}", payload.port.unwrap_or(6053)));
    Some((
        SetupFlowKind::EsphomeNode,
        adapter,
        "wrath-adapter-esphome",
        "ESPHome Node",
        endpoint,
    ))
}

const MATTER_DEVICE_PORT: u16 = 5540;

fn is_matter_device_record(service: &str, instance_name: &str, port: Option<u16>) -> bool {
    if service_has(service, "_matter._tcp") || service_has(service, "_matterc._udp") {
        return true;
    }
    let instance = instance_name
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    instance.contains("._matter._tcp")
        || instance.contains("._matterc._udp")
        || port == Some(MATTER_DEVICE_PORT)
}

fn classify_matter(payload: &DiscoveryFoundPayload, service: &str) -> Option<Classification> {
    if is_matter_device_record(service, &payload.instance_name, payload.port) {
        return None;
    }
    let adapter = matched_adapter_id(payload, &["wrath-adapter-matter"])?;
    Some((
        SetupFlowKind::MatterSidecar,
        adapter,
        "wrath-adapter-matter",
        "Matter Sidecar",
        None,
    ))
}

fn classify_mqtt(payload: &DiscoveryFoundPayload, service: &str) -> Option<Classification> {
    let adapter = matched_adapter_id(payload, &["wrath-adapter-mqtt"])
        .or_else(|| service_has(service, "_mqtt._tcp").then(|| "wrath-adapter-mqtt".to_string()))?;
    let endpoint =
        primary_host(payload).map(|host| format!("{host}:{}", payload.port.unwrap_or(1883)));
    Some((
        SetupFlowKind::MqttBroker,
        adapter,
        "wrath-adapter-mqtt",
        "MQTT Broker",
        endpoint,
    ))
}

fn normalize_service(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    trimmed
        .strip_suffix(".local")
        .map(str::to_string)
        .unwrap_or(trimmed)
}

fn service_has(service: &str, needle: &str) -> bool {
    service == needle
        || service
            .strip_prefix(needle)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn matched_adapter_id(payload: &DiscoveryFoundPayload, wanted: &[&str]) -> Option<String> {
    payload
        .matched_adapters
        .iter()
        .find(|m| wanted.iter().any(|w| m.adapter_id == *w))
        .map(|m| m.adapter_id.clone())
}

fn properties_contain(payload: &DiscoveryFoundPayload, needle: &str) -> bool {
    let needle = needle.to_ascii_lowercase();
    payload.properties.iter().any(|(key, value)| {
        key.to_ascii_lowercase().contains(&needle) || value.to_ascii_lowercase().contains(&needle)
    })
}

/// Picks the address a flow should pre-fill: first IPv4 address, then host, then first address.
pub fn primary_host(payload: &DiscoveryFoundPayload) -> Option<String> {
    payload
        .addresses
        .iter()
        .find(|addr| addr.parse::<std::net::Ipv4Addr>().is_ok())
        .cloned()
        .or_else(|| payload.host.clone().filter(|h| !h.trim().is_empty()))
        .or_else(|| payload.addresses.first().cloned())
}

fn sanitize_fingerprint(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(128)
        .collect();
    if cleaned.is_empty() {
        format!("fp-{:016x}", fnv1a(raw))
    } else {
        cleaned
    }
}

fn fnv1a(raw: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in raw.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

// ---------------------------------------------------------------------------------------------
// Flow templates
// ---------------------------------------------------------------------------------------------

struct FieldSpec {
    name: &'static str,
    label: &'static str,
    field_type: &'static str,
    required: bool,
    secret: bool,
    default: Option<Value>,
    description: &'static str,
}

struct StepSpec {
    id: &'static str,
    title: &'static str,
    prompt: &'static str,
    fields: Vec<FieldSpec>,
}

fn field(
    name: &'static str,
    label: &'static str,
    field_type: &'static str,
    required: bool,
    secret: bool,
    default: Option<Value>,
    description: &'static str,
) -> FieldSpec {
    FieldSpec {
        name,
        label,
        field_type,
        required,
        secret,
        default,
        description,
    }
}

/// Descriptor shown in `setup.flow.list.response@1`.
pub fn flow_descriptor(kind: SetupFlowKind) -> FlowDescriptor {
    let (title, description) = match kind {
        SetupFlowKind::HomeAssistantMirror => (
            "Home Assistant Side-by-Side Mirror",
            "Mirror a Home Assistant instance into Wrath without taking it over. State flows in \
             read-only by default so both systems can run side-by-side; the long-lived token is \
             sealed straight into the encrypted vault.",
        ),
        SetupFlowKind::PhilipsHue => (
            "Philips Hue Bridge",
            "Pair with a local Hue bridge using its physical link button and seal the issued \
             application key (and entertainment client key) into the vault.",
        ),
        SetupFlowKind::LutronCaseta => (
            "Lutron Caseta Smart Bridge",
            "Run the LAP pairing ceremony against a local Smart Bridge and seal the bridge CA, \
             issued client certificate and client private key into the vault.",
        ),
        SetupFlowKind::HomeKitController => (
            "HomeKit Accessory",
            "Pair with a local HAP-IP accessory using its eight-digit setup code. The code is \
             sealed as a radio key, never echoed back.",
        ),
        SetupFlowKind::InsteonPlm => (
            "Insteon Serial PLM",
            "Attach a locally connected Insteon PLM modem over a serial device and confirm it \
             is reachable. No credential is involved.",
        ),
        SetupFlowKind::EsphomeNode => (
            "ESPHome Node",
            "Configure an ESPHome node endpoint and optionally seal its 32-byte base64 Noise PSK \
             for encrypted native API access.",
        ),
        SetupFlowKind::MatterSidecar => (
            "Matter Sidecar",
            "Point Wrath at a local Matter sidecar websocket endpoint.",
        ),
        SetupFlowKind::MqttBroker => (
            "MQTT Broker",
            "Configure an MQTT broker endpoint and optionally seal the password for its \
             username.",
        ),
    };
    FlowDescriptor {
        flow_kind: kind,
        title: title.to_string(),
        description: description.to_string(),
        total_steps: flow_steps(kind).len(),
    }
}

fn flow_steps(kind: SetupFlowKind) -> Vec<StepSpec> {
    match kind {
        SetupFlowKind::HomeAssistantMirror => vec![
            StepSpec {
                id: "configure_connection",
                title: "Connect to Home Assistant",
                prompt: "Enter the Home Assistant websocket endpoint. The mirror is read-only by \
                         default, so Wrath can run side-by-side without writing back.",
                fields: vec![
                    field(
                        "ws_url",
                        "WebSocket URL",
                        "url",
                        true,
                        false,
                        None,
                        "ws://host:8123/api/websocket for a local instance, or wss:// for TLS. \
                         Credentials in the URL are rejected.",
                    ),
                    field(
                        "allow_remote_tls",
                        "Allow remote TLS",
                        "bool",
                        false,
                        false,
                        Some(json!(false)),
                        "Required before wss:// is accepted for a host outside the local CIDRs.",
                    ),
                    field(
                        "owned_prefix",
                        "Owned prefix",
                        "string",
                        false,
                        false,
                        Some(json!("/ha")),
                        "Wrath namespace the mirrored Things are mounted under.",
                    ),
                    field(
                        "read_only",
                        "Read-only mirror",
                        "bool",
                        false,
                        false,
                        Some(json!(true)),
                        "Mirror state without sending control back to Home Assistant.",
                    ),
                ],
            },
            StepSpec {
                id: "seal_token",
                title: "Seal the long-lived token",
                prompt: "Paste a Home Assistant long-lived access token. It is sealed straight \
                         into the encrypted vault and never appears in events, logs or snapshots.",
                fields: vec![
                    field(
                        "token_handle",
                        "Existing vault handle",
                        "string",
                        false,
                        false,
                        None,
                        "Optional secret:// handle already sealed out-of-band; the token is then \
                         never sent in this step.",
                    ),
                    field(
                        "token",
                        "Long-lived access token",
                        "secret",
                        false,
                        true,
                        None,
                        "At most 4096 bytes, no control characters.",
                    ),
                    field(
                        "replace_existing",
                        "Overwrite an existing secret",
                        "bool",
                        false,
                        false,
                        Some(json!(false)),
                        "Required when a secret of this instance is already sealed.",
                    ),
                ],
            },
        ],
        SetupFlowKind::PhilipsHue => vec![
            StepSpec {
                id: "configure_bridge",
                title: "Locate the bridge",
                prompt: "Confirm the bridge address. The next step asks you to press its physical \
                         link button.",
                fields: vec![
                    field(
                        "base_url",
                        "Bridge base URL",
                        "url",
                        true,
                        false,
                        None,
                        "Bare origin such as https://192.0.2.10. Cleartext http is only accepted \
                         for loopback or after explicitly allowing it.",
                    ),
                    field(
                        "devicetype",
                        "Device type",
                        "string",
                        false,
                        false,
                        Some(json!("wrath#adapter")),
                        "<app>#<instance> reported to the bridge, printable ASCII.",
                    ),
                    field(
                        "allow_insecure_http",
                        "Allow insecure HTTP",
                        "bool",
                        false,
                        false,
                        Some(json!(false)),
                        "Permit cleartext http:// to a non-loopback bridge on a trusted LAN.",
                    ),
                    field(
                        "timeout_secs",
                        "Link-button timeout (seconds)",
                        "string",
                        false,
                        false,
                        Some(json!(30)),
                        "Whole seconds between 1 and 120.",
                    ),
                ],
            },
            StepSpec {
                id: "press_link_button",
                title: "Press the link button",
                prompt: "Press the physical link button on top of the Hue bridge, then submit to \
                         run the pairing exchange.",
                fields: vec![
                    field(
                        "confirm_link_button",
                        "Link button pressed",
                        "bool",
                        true,
                        false,
                        None,
                        "Must be true; pairing starts only after you confirm the physical press.",
                    ),
                    field(
                        "replace_existing",
                        "Overwrite an existing secret",
                        "bool",
                        false,
                        false,
                        Some(json!(false)),
                        "Required when this bridge instance already has a sealed application key.",
                    ),
                ],
            },
        ],
        SetupFlowKind::LutronCaseta => vec![
            StepSpec {
                id: "configure_bridge",
                title: "Configure the Smart Bridge",
                prompt:
                    "Confirm the bridge host, its TLS server name and the bridge CA certificate \
                         used to pin the LAP pairing connection.",
                fields: vec![
                    field(
                        "host",
                        "Bridge host",
                        "string",
                        true,
                        false,
                        None,
                        "Local IP address or .local name of the Smart Bridge.",
                    ),
                    field(
                        "server_name",
                        "TLS server name",
                        "string",
                        false,
                        false,
                        Some(json!("lutron")),
                        "Server name presented in the bridge certificate.",
                    ),
                    field(
                        "lap_ca_pem",
                        "Bridge CA certificate (PEM)",
                        "pem",
                        false,
                        false,
                        None,
                        "Optional PEM document containing a CERTIFICATE block; pins TLS trust. Without it the hub pins the certificate the bridge presents when pairing starts.",
                    ),
                    field(
                        "timeout_secs",
                        "Pairing timeout (seconds)",
                        "string",
                        false,
                        false,
                        Some(json!(60)),
                        "Whole seconds between 1 and 120.",
                    ),
                ],
            },
            StepSpec {
                id: "press_pairing_button",
                title: "Press the pairing button",
                prompt: "Put the Smart Bridge into pairing mode, then submit to run the LAP \
                         pairing ceremony.",
                fields: vec![field(
                    "confirm_button_press",
                    "Pairing button pressed",
                    "bool",
                    true,
                    false,
                    None,
                    "Must be true; pairing starts only after you confirm the physical press.",
                )],
            },
        ],
        SetupFlowKind::HomeKitController => vec![
            StepSpec {
                id: "configure_accessory",
                title: "Configure the accessory",
                prompt: "Enter the local address of the HomeKit accessory. Wrath refuses targets \
                         outside private/loopback ranges.",
                fields: vec![
                    field(
                        "target",
                        "Accessory address",
                        "socket_addr",
                        true,
                        false,
                        None,
                        "ip:port of the accessory, for example 192.0.2.20:51827.",
                    ),
                    field(
                        "accessory_label",
                        "Accessory label",
                        "string",
                        false,
                        false,
                        Some(json!("homekit-accessory")),
                        "Label stored with the learned pairing.",
                    ),
                    field(
                        "owned_prefix",
                        "Owned prefix",
                        "string",
                        false,
                        false,
                        Some(json!("/homekit")),
                        "Wrath namespace the projected Things are mounted under.",
                    ),
                ],
            },
            StepSpec {
                id: "enter_setup_code",
                title: "Enter the setup code",
                prompt: "Enter the eight-digit HomeKit setup code (XXX-XX-XXX). It is sealed as a \
                         radio key and never echoed back.",
                fields: vec![
                    field(
                        "setup_code_handle",
                        "Existing vault handle",
                        "string",
                        false,
                        false,
                        None,
                        "Optional secret:// handle already sealed out-of-band; the code is then \
                         never sent in this step.",
                    ),
                    field(
                        "setup_code",
                        "Setup code",
                        "secret",
                        false,
                        true,
                        None,
                        "Exactly XXX-XX-XXX; documented sample codes are refused.",
                    ),
                    field(
                        "replace_existing",
                        "Overwrite an existing secret",
                        "bool",
                        false,
                        false,
                        Some(json!(false)),
                        "Required when a secret of this instance is already sealed.",
                    ),
                ],
            },
        ],
        SetupFlowKind::InsteonPlm => vec![
            StepSpec {
                id: "configure_serial",
                title: "Configure the serial modem",
                prompt: "Name the serial device of the Insteon PLM modem.",
                fields: vec![
                    field(
                        "serial_port",
                        "Serial device",
                        "serial_path",
                        true,
                        false,
                        None,
                        "/dev/tty<name>, /dev/cu.<name> or /dev/serial/by-id/<name>; no '..'.",
                    ),
                    field(
                        "owned_prefix",
                        "Owned prefix",
                        "string",
                        false,
                        false,
                        Some(json!("/insteon")),
                        "Wrath namespace the modem's Things are mounted under.",
                    ),
                ],
            },
            StepSpec {
                id: "confirm_modem",
                title: "Confirm the modem",
                prompt: "Confirm the modem is connected and answering, then finish setup.",
                fields: vec![field(
                    "confirm_connected",
                    "Modem connected",
                    "bool",
                    true,
                    false,
                    None,
                    "Must be true.",
                )],
            },
        ],
        SetupFlowKind::EsphomeNode => vec![
            StepSpec {
                id: "configure_node",
                title: "Configure the node",
                prompt: "Enter the ESPHome node address and native API port.",
                fields: vec![
                    field(
                        "host",
                        "Node host",
                        "string",
                        true,
                        false,
                        None,
                        "Local IP address or .local name.",
                    ),
                    field(
                        "port",
                        "Native API port",
                        "string",
                        false,
                        false,
                        Some(json!(6053)),
                        "Decimal port between 1 and 65535.",
                    ),
                    field(
                        "owned_prefix",
                        "Owned prefix",
                        "string",
                        false,
                        false,
                        Some(json!("/esphome")),
                        "Wrath namespace the node's Things are mounted under.",
                    ),
                ],
            },
            StepSpec {
                id: "configure_encryption",
                title: "Configure encryption",
                prompt: "Optionally paste the node's 32-byte base64 Noise PSK. Leave it empty to \
                         use the plaintext native API.",
                fields: vec![
                    field(
                        "encryption_key_handle",
                        "Existing vault handle",
                        "string",
                        false,
                        false,
                        None,
                        "Optional secret:// handle already sealed out-of-band; the PSK is then \
                         never sent in this step.",
                    ),
                    field(
                        "encryption_key",
                        "Noise PSK (base64)",
                        "secret",
                        false,
                        true,
                        None,
                        "Optional; must decode to exactly 32 bytes.",
                    ),
                    field(
                        "replace_existing",
                        "Overwrite an existing secret",
                        "bool",
                        false,
                        false,
                        Some(json!(false)),
                        "Required when a secret of this instance is already sealed.",
                    ),
                ],
            },
        ],
        SetupFlowKind::MatterSidecar => vec![
            StepSpec {
                id: "configure_sidecar",
                title: "Configure the sidecar",
                prompt: "Enter the websocket endpoint of the local Matter sidecar.",
                fields: vec![
                    field(
                        "ws_url",
                        "Sidecar WebSocket URL",
                        "url",
                        true,
                        false,
                        None,
                        "ws://host:port or wss://host:port; credentials in the URL are rejected.",
                    ),
                    field(
                        "allow_remote_tls",
                        "Allow remote TLS",
                        "bool",
                        false,
                        false,
                        Some(json!(false)),
                        "Required before wss:// is accepted for a host outside the local CIDRs.",
                    ),
                    field(
                        "owned_prefix",
                        "Owned prefix",
                        "string",
                        false,
                        false,
                        Some(json!("/matter")),
                        "Wrath namespace the sidecar's Things are mounted under.",
                    ),
                ],
            },
            StepSpec {
                id: "confirm_sidecar",
                title: "Confirm the sidecar",
                prompt: "Confirm the sidecar is running and reachable, then finish setup.",
                fields: vec![field(
                    "confirm_connected",
                    "Sidecar reachable",
                    "bool",
                    true,
                    false,
                    None,
                    "Must be true.",
                )],
            },
        ],
        SetupFlowKind::MqttBroker => vec![
            StepSpec {
                id: "configure_broker",
                title: "Configure the broker",
                prompt: "Enter the MQTT broker endpoint and the client id Wrath should use.",
                fields: vec![
                    field(
                        "host",
                        "Broker host",
                        "string",
                        true,
                        false,
                        None,
                        "Local IP address or .local name.",
                    ),
                    field(
                        "port",
                        "Broker port",
                        "string",
                        false,
                        false,
                        Some(json!(1883)),
                        "Decimal port between 1 and 65535.",
                    ),
                    field(
                        "client_id",
                        "Client id",
                        "string",
                        false,
                        false,
                        Some(json!("wrath-home")),
                        "Printable ASCII, at most 64 characters.",
                    ),
                    field(
                        "owned_prefix",
                        "Owned prefix",
                        "string",
                        false,
                        false,
                        Some(json!("/mqtt")),
                        "Wrath namespace the broker's Things are mounted under.",
                    ),
                ],
            },
            StepSpec {
                id: "credentials",
                title: "Credentials",
                prompt:
                    "Optionally provide a username and password. A password is sealed into the \
                         vault and requires a username.",
                fields: vec![
                    field(
                        "username",
                        "Username",
                        "string",
                        false,
                        false,
                        None,
                        "Required when a password is supplied.",
                    ),
                    field(
                        "password_handle",
                        "Existing vault handle",
                        "string",
                        false,
                        false,
                        None,
                        "Optional secret:// handle already sealed out-of-band; the password is \
                         then never sent in this step.",
                    ),
                    field(
                        "password",
                        "Password",
                        "secret",
                        false,
                        true,
                        None,
                        "Sealed into the vault; never returned in a snapshot.",
                    ),
                    field(
                        "replace_existing",
                        "Overwrite an existing secret",
                        "bool",
                        false,
                        false,
                        Some(json!(false)),
                        "Required when a secret of this instance is already sealed.",
                    ),
                ],
            },
        ],
    }
}

// ---------------------------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------------------------

/// Bounds and policy shared by every flow in one adapter instance.
#[derive(Debug, Clone)]
pub struct FlowsConfig {
    /// Strictly local CIDRs pairing and websocket endpoints may target.
    pub allowed_cidrs: Vec<String>,
    /// Maximum number of simultaneously active flows.
    pub max_active_flows: usize,
    /// Maximum number of discovered candidates retained.
    pub max_discovered_candidates: usize,
    /// How long a flow may stay active before it is evicted.
    pub flow_ttl: Duration,
}

impl Default for FlowsConfig {
    fn default() -> Self {
        Self {
            allowed_cidrs: default_local_cidrs(),
            max_active_flows: 32,
            max_discovered_candidates: 128,
            flow_ttl: Duration::from_secs(15 * 60),
        }
    }
}

/// Default strictly-local CIDRs (RFC 1918, loopback, IPv6 loopback/ULA).
pub fn default_local_cidrs() -> Vec<String> {
    [
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    ]
    .iter()
    .map(|cidr| (*cidr).to_string())
    .collect()
}

/// Result of one start/step request: either a snapshot, or a structured non-secret error.
pub struct StepResponse {
    pub snapshot: Option<SetupFlowSnapshot>,
    pub flow_id: Option<String>,
    pub flow_kind: Option<SetupFlowKind>,
    pub error: Option<String>,
    /// Present when the request needs an `await`ed hardware pairing ceremony.
    pub pairing: Option<PairingInvocation>,
}

impl StepResponse {
    fn from_snapshot(snapshot: SetupFlowSnapshot) -> Self {
        Self {
            flow_id: Some(snapshot.flow_id.clone()),
            flow_kind: Some(snapshot.flow_kind),
            snapshot: Some(snapshot),
            error: None,
            pairing: None,
        }
    }

    /// Builds a structured, non-secret error answer for a request that produced no snapshot.
    pub fn from_error(
        flow_id: Option<String>,
        flow_kind: Option<SetupFlowKind>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            snapshot: None,
            flow_id,
            flow_kind,
            error: Some(sanitize_message(&message.into())),
            pairing: None,
        }
    }

    /// JSON payload to emit under `setup.flow.state@1`.
    pub fn to_payload(&self) -> Value {
        if let Some(snapshot) = &self.snapshot {
            if let Ok(value) = serde_json::to_value(snapshot) {
                return value;
            }
        }
        json!({
            "flow_id": self.flow_id,
            "flow_kind": self.flow_kind,
            "status": SetupFlowStatus::Failed,
            "error": self
                .error
                .clone()
                .unwrap_or_else(|| "setup_request_failed".to_string()),
        })
    }

    /// Returns the completed snapshot payload for `setup.flow.completed@1`, when finished.
    ///
    /// The MQTT username is deliberately omitted: the completed fact is the non-secret contract
    /// an adapter acts on, and a username is an account identifier, not configuration the
    /// downstream adapter needs from the bus (it is still available in the flow snapshot).
    pub fn completed_fact(&self) -> Option<SetupFlowCompleted> {
        let snapshot = self.snapshot.as_ref()?;
        if snapshot.status != SetupFlowStatus::Completed {
            return None;
        }
        let mut config_summary = snapshot.config_summary.clone();
        config_summary.remove("username");
        Some(SetupFlowCompleted {
            flow_id: snapshot.flow_id.clone(),
            flow_kind: snapshot.flow_kind,
            vault_handles: snapshot.vault_handles.clone(),
            config_summary,
        })
    }
}

/// A pairing ceremony that must run outside the registry lock.
pub struct PairingInvocation {
    pub flow_id: String,
    pub flow_kind: SetupFlowKind,
    pub call: PairingCall,
    /// Flow-local stop signal: fires `true` when the owning client cancels the flow, so the
    /// ceremony is interrupted immediately instead of parking until its own timeout.
    pub cancel_rx: watch::Receiver<bool>,
}

impl std::fmt::Debug for PairingInvocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingInvocation")
            .field("flow_id", &self.flow_id)
            .field("flow_kind", &self.flow_kind)
            .finish_non_exhaustive()
    }
}

/// The concrete pairing call a flow step wants performed.
pub enum PairingCall {
    Hue {
        config: HuePairingConfig,
        pairer: Arc<dyn HuePairer>,
    },
    Lutron {
        host: String,
        server_name: String,
        lap_ca_pem: Vec<u8>,
        allowed_cidrs: Vec<String>,
        config: LapPairingConfig,
        pairer: Arc<dyn LutronPairer>,
    },
}

/// Outcome of a pairing ceremony, including the failure text the client should see.
pub enum PairingOutcome {
    Hue(Result<HueCredentials, String>),
    Lutron(Result<LutronPairingBundle, String>),
}

/// Runs a pairing ceremony while the caller's shutdown signal is honoured by the pairer itself.
pub async fn execute_pairing(call: PairingCall, shutdown: watch::Receiver<bool>) -> PairingOutcome {
    match call {
        PairingCall::Hue { config, pairer } => {
            PairingOutcome::Hue(pairer.pair(config, shutdown).await)
        }
        PairingCall::Lutron {
            host,
            server_name,
            lap_ca_pem,
            allowed_cidrs,
            config,
            pairer,
        } => PairingOutcome::Lutron(
            pairer
                .pair(
                    host,
                    server_name,
                    lap_ca_pem,
                    allowed_cidrs,
                    config,
                    shutdown,
                )
                .await,
        ),
    }
}

/// A pinned bridge starts pairing when the caller supplies its CA, one step before
/// the physical button press. Only a running ceremony is busy and exempt from expiry.
enum PairingStage {
    AwaitingButton { error: Option<String> },
    Running,
}

enum FlowPhase {
    AwaitingInput {
        step_index: usize,
        error: Option<String>,
    },
    Pairing {
        step_index: usize,
        cancel_tx: watch::Sender<bool>,
        lap_ca_pem: Option<Zeroizing<String>>,
        stage: PairingStage,
    },
    Completed {
        vault_handles: Vec<String>,
    },
    Cancelled,
    Failed {
        message: String,
    },
}

impl FlowPhase {
    fn status(&self) -> SetupFlowStatus {
        match self {
            Self::AwaitingInput { .. }
            | Self::Pairing {
                stage: PairingStage::AwaitingButton { .. },
                ..
            } => SetupFlowStatus::AwaitingInput,
            Self::Pairing { .. } => SetupFlowStatus::Pairing,
            Self::Completed { .. } => SetupFlowStatus::Completed,
            Self::Cancelled => SetupFlowStatus::Cancelled,
            Self::Failed { .. } => SetupFlowStatus::Failed,
        }
    }

    fn step_index(&self) -> Option<usize> {
        match self {
            Self::AwaitingInput { step_index, .. } | Self::Pairing { step_index, .. } => {
                Some(*step_index)
            }
            _ => None,
        }
    }
}

struct ActiveFlow {
    flow_id: String,
    kind: SetupFlowKind,
    phase: FlowPhase,
    /// Principal that started the flow and is allowed to drive or cancel it.
    owner: PrincipalId,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    config: BTreeMap<String, Value>,
    defaults: BTreeMap<String, Value>,
}

impl ActiveFlow {
    fn snapshot(&self) -> SetupFlowSnapshot {
        let steps = flow_steps(self.kind);
        let total_steps = steps.len();
        let status = self.phase.status();
        let vault_handles = match &self.phase {
            FlowPhase::Completed { vault_handles } => vault_handles.clone(),
            _ => Vec::new(),
        };
        let error = match &self.phase {
            FlowPhase::AwaitingInput { error, .. }
            | FlowPhase::Pairing {
                stage: PairingStage::AwaitingButton { error },
                ..
            } => error.clone(),
            FlowPhase::Failed { message } => Some(message.clone()),
            _ => None,
        };
        let mut fields = Vec::new();
        let (step_id, title, prompt, step_index) = if let Some(index) = self
            .phase
            .step_index()
            .filter(|i| (1..=total_steps).contains(i))
        {
            let spec = &steps[index - 1];
            fields = self.render_fields(spec);
            (
                spec.id.to_string(),
                spec.title.to_string(),
                spec.prompt.to_string(),
                index,
            )
        } else {
            let (id, title, prompt) = match status {
                SetupFlowStatus::Completed if vault_handles.is_empty() => (
                    "completed",
                    "Setup complete",
                    "Setup flow completed with no credentials required; use the \
                         configuration summary to configure the adapter.",
                ),
                SetupFlowStatus::Completed => (
                    "completed",
                    "Setup complete",
                    "Credentials are sealed in the encrypted Vault under the listed handles; \
                         configure the corresponding adapter to use them.",
                ),
                SetupFlowStatus::Cancelled => (
                    "cancelled",
                    "Setup cancelled",
                    "No credentials were sealed for this flow.",
                ),
                _ => (
                    "failed",
                    "Setup failed",
                    "Review the error below and start the flow again if needed.",
                ),
            };
            (
                id.to_string(),
                title.to_string(),
                prompt.to_string(),
                total_steps,
            )
        };

        SetupFlowSnapshot {
            flow_id: self.flow_id.clone(),
            flow_kind: self.kind,
            status,
            step_id,
            step_index,
            total_steps,
            title,
            prompt,
            fields,
            vault_handles,
            config_summary: self.config.clone(),
            error,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    fn render_fields(&self, spec: &StepSpec) -> Vec<SetupFieldSpec> {
        spec.fields
            .iter()
            .map(|field| {
                let mut default_value = field.default.clone();
                if !field.secret {
                    if let Some(prefill) = self.defaults.get(field.name) {
                        default_value = Some(prefill.clone());
                    }
                    if let Some(current) = self.config.get(field.name) {
                        default_value = Some(current.clone());
                    }
                }
                SetupFieldSpec {
                    name: field.name.to_string(),
                    label: field.label.to_string(),
                    field_type: field.field_type.to_string(),
                    required: field.required,
                    secret: field.secret,
                    default_value,
                    description: field.description.to_string(),
                }
            })
            .collect()
    }

    fn config_str(&self, key: &str) -> Option<&str> {
        self.config.get(key).and_then(Value::as_str)
    }

    fn config_bool(&self, key: &str) -> Option<bool> {
        self.config.get(key).and_then(Value::as_bool)
    }

    fn config_u64(&self, key: &str) -> Option<u64> {
        self.config
            .get(key)
            .and_then(|value| value.as_u64().or_else(|| value.as_str()?.parse().ok()))
    }
}

/// One step's decision, produced while the flow is held outside the map.
enum StepAdvance {
    Next,
    AwaitButton(Zeroizing<String>),
    Complete(Vec<String>),
    /// Inputs rejected; the same step stays active with `error` set so the client can retry.
    Retry(String),
    /// Hard failure; the flow becomes `Failed`.
    Fail(String),
    /// A pairing ceremony must be awaited before the snapshot can be produced.
    Pair(PairingCall),
}

/// One credential a pairing ceremony wants sealed, before it becomes a vault entry.
struct PendingSecret {
    name: String,
    allowed_hosts: Vec<String>,
    kind: SecretKind,
    value: Zeroizing<String>,
}

/// In-memory registry of discovered candidates and guided setup flows.
pub struct FlowRegistry {
    config: FlowsConfig,
    vault: Option<Arc<VaultStore>>,
    hue_pairer: Arc<dyn HuePairer>,
    lutron_pairer: Arc<dyn LutronPairer>,
    flows: HashMap<String, ActiveFlow>,
    candidates: HashMap<String, DiscoveredFlowCandidate>,
}

impl FlowRegistry {
    /// Creates a registry with the given bounds, vault and pairing implementations.
    pub fn new(
        config: FlowsConfig,
        vault: Option<Arc<VaultStore>>,
        hue_pairer: Arc<dyn HuePairer>,
        lutron_pairer: Arc<dyn LutronPairer>,
    ) -> Self {
        Self {
            config,
            vault,
            hue_pairer,
            lutron_pairer,
            flows: HashMap::new(),
            candidates: HashMap::new(),
        }
    }

    /// Number of flows still accepting input.
    pub fn active_flow_count(&self) -> usize {
        self.flows
            .values()
            .filter(|f| f.phase.status().is_active())
            .count()
    }

    /// Number of discovered candidates currently retained.
    pub fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    /// Classifies and stores (or refreshes) a discovered candidate, returning it when it is
    /// ready to pair through a built-in flow.
    pub fn record_candidate(
        &mut self,
        payload: &DiscoveryFoundPayload,
    ) -> Option<DiscoveredFlowCandidate> {
        let candidate = classify_candidate(payload)?;
        if !self.candidates.contains_key(&candidate.fingerprint)
            && self.candidates.len() >= self.config.max_discovered_candidates
        {
            if let Some(oldest) = self
                .candidates
                .values()
                .min_by_key(|c| c.discovered_at)
                .map(|c| c.fingerprint.clone())
            {
                self.candidates.remove(&oldest);
            }
        }
        self.candidates
            .insert(candidate.fingerprint.clone(), candidate.clone());
        Some(candidate)
    }

    /// Forgets a candidate that disappeared from the LAN.
    ///
    /// The fingerprint is sanitized exactly like [`Self::record_candidate`] does, so a hostile
    /// or malformed `discovery.lost@1` value can never address a stored key directly.
    pub fn forget_candidate(&mut self, fingerprint: &str) {
        self.candidates.remove(&sanitize_fingerprint(fingerprint));
    }

    /// Builds the non-secret answer for `setup.flow.list@1`, scoped to the caller's flows.
    ///
    /// Every principal sees only the flows it started (and the shared candidate directory);
    /// `PrincipalId::root()` sees every flow.
    pub fn list(
        &self,
        caller: &PrincipalId,
        request: &SetupFlowListRequest,
    ) -> SetupFlowListResponse {
        let kinds: Vec<SetupFlowKind> = match request.flow_kind {
            Some(kind) => vec![kind],
            None => SetupFlowKind::all().to_vec(),
        };

        let available_flows = kinds.iter().map(|kind| flow_descriptor(*kind)).collect();

        let mut discovered_candidates: Vec<DiscoveredFlowCandidate> = self
            .candidates
            .values()
            .filter(|c| request.flow_kind.is_none_or(|kind| c.flow_kind == kind))
            .cloned()
            .collect();
        discovered_candidates.sort_by(|a, b| {
            b.discovered_at
                .cmp(&a.discovered_at)
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });

        let root = PrincipalId::root();
        let mut active_flows: Vec<SetupFlowSnapshot> = self
            .flows
            .values()
            .filter(|flow| caller == &root || &flow.owner == caller)
            .filter(|flow| request.flow_kind.is_none_or(|kind| flow.kind == kind))
            .filter(|flow| request.include_completed || flow.phase.status().is_active())
            .map(ActiveFlow::snapshot)
            .collect();
        active_flows.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.flow_id.cmp(&b.flow_id))
        });

        SetupFlowListResponse {
            available_flows,
            discovered_candidates,
            active_flows,
        }
    }

    /// Number of active flows started by `principal`.
    pub fn active_flow_count_for(&self, principal: &PrincipalId) -> usize {
        self.flows
            .values()
            .filter(|flow| flow.phase.status().is_active() && &flow.owner == principal)
            .count()
    }

    /// Starts a flow owned by `caller`, optionally from a discovered candidate.
    pub fn start(&mut self, caller: &PrincipalId, request: &SetupFlowStartRequest) -> StepResponse {
        let now = Utc::now();
        self.prune(now);

        let candidate = request
            .candidate_fingerprint
            .as_ref()
            .and_then(|fingerprint| self.candidates.get(fingerprint).cloned());

        let kind = match (request.flow_kind, candidate.as_ref()) {
            (Some(kind), _) => kind,
            (None, Some(candidate)) => candidate.flow_kind,
            (None, None) => {
                return StepResponse::from_error(
                    None,
                    None,
                    "flow_kind_required: provide flow_kind or a candidate_fingerprint",
                )
            }
        };

        if request.candidate_fingerprint.is_some() && candidate.is_none() {
            return StepResponse::from_error(
                None,
                Some(kind),
                "unknown_candidate: no discovered candidate with that fingerprint",
            );
        }

        if self.active_flow_count_for(caller) >= MAX_ACTIVE_FLOWS_PER_PRINCIPAL {
            return StepResponse::from_error(
                None,
                Some(kind),
                format!(
                    "too_many_active_flows: at most {MAX_ACTIVE_FLOWS_PER_PRINCIPAL} setup flows \
                     may be active per principal"
                ),
            );
        }

        if self.active_flow_count() >= self.config.max_active_flows.max(1) {
            return StepResponse::from_error(
                None,
                Some(kind),
                format!(
                    "too_many_active_flows: at most {} setup flows may be active",
                    self.config.max_active_flows.max(1)
                ),
            );
        }

        let mut config = BTreeMap::new();
        if let Some(label) = request.label.as_deref() {
            let label = label.trim();
            if !label.is_empty() {
                if label.len() > 128 || label.chars().any(char::is_control) {
                    return StepResponse::from_error(
                        None,
                        Some(kind),
                        "invalid_label: label must be at most 128 characters without control characters",
                    );
                }
                config.insert("label".to_string(), json!(label));
            }
        }

        let defaults = candidate
            .as_ref()
            .map(candidate_defaults)
            .unwrap_or_default();

        let flow = ActiveFlow {
            flow_id: Uuid::now_v7().to_string(),
            kind,
            phase: FlowPhase::AwaitingInput {
                step_index: 1,
                error: None,
            },
            owner: caller.clone(),
            created_at: now,
            updated_at: now,
            config,
            defaults,
        };

        let snapshot = flow.snapshot();
        self.insert_flow(flow);
        StepResponse::from_snapshot(snapshot)
    }

    /// Validates one step submission from `caller`.
    ///
    /// Pairing steps return a [`PairingInvocation`] that the caller must run through
    /// [`execute_pairing`] and then hand back to [`Self::complete_pairing`].
    pub fn begin_step(
        &mut self,
        caller: &PrincipalId,
        request: &SetupFlowStepRequest,
    ) -> StepResponse {
        let now = Utc::now();
        self.prune(now);

        let Some(mut flow) = self.flows.remove(&request.flow_id) else {
            return StepResponse::from_error(
                Some(request.flow_id.clone()),
                None,
                "unknown_flow: no setup flow with that id",
            );
        };
        let kind = flow.kind;

        if caller != &flow.owner && caller != &PrincipalId::root() {
            let flow_id = flow.flow_id.clone();
            self.insert_flow(flow);
            return StepResponse::from_error(Some(flow_id), Some(kind), FLOW_FORBIDDEN);
        }

        let Some(step_index) = flow.phase.step_index() else {
            let status = flow.phase.status();
            let flow_id = flow.flow_id.clone();
            self.insert_flow(flow);
            return StepResponse::from_error(
                Some(flow_id),
                Some(kind),
                format!("{FLOW_ALREADY_TERMINAL} (flow is {status})"),
            );
        };

        if request.action == StepAction::Cancel {
            if let FlowPhase::Pairing { cancel_tx, .. } = &flow.phase {
                let _ = cancel_tx.send(true);
            }
            flow.phase = FlowPhase::Cancelled;
            flow.updated_at = now;
            let snapshot = flow.snapshot();
            self.insert_flow(flow);
            return StepResponse::from_snapshot(snapshot);
        }

        if flow.phase.status() == SetupFlowStatus::Pairing {
            let snapshot = flow.snapshot();
            self.insert_flow(flow);
            return StepResponse::from_error(
                Some(snapshot.flow_id),
                Some(kind),
                "flow_busy: the flow is already running a pairing ceremony",
            );
        }

        flow.updated_at = now;
        match self.advance(&mut flow, step_index, &request.inputs) {
            StepAdvance::Next => {
                flow.phase = FlowPhase::AwaitingInput {
                    step_index: step_index + 1,
                    error: None,
                };
            }
            StepAdvance::AwaitButton(ca) => {
                flow.phase = FlowPhase::Pairing {
                    step_index: step_index + 1,
                    cancel_tx: watch::channel(false).0,
                    lap_ca_pem: Some(ca),
                    stage: PairingStage::AwaitingButton { error: None },
                };
            }
            StepAdvance::Complete(vault_handles) => {
                flow.phase = FlowPhase::Completed { vault_handles };
            }
            StepAdvance::Retry(message) => {
                let error = Some(sanitize_message(&message));
                if let FlowPhase::Pairing { stage, .. } = &mut flow.phase {
                    *stage = PairingStage::AwaitingButton { error };
                } else {
                    flow.phase = FlowPhase::AwaitingInput { step_index, error };
                }
            }
            StepAdvance::Fail(message) => {
                flow.phase = FlowPhase::Failed {
                    message: sanitize_message(&message),
                };
            }
            StepAdvance::Pair(call) => {
                let cancel_rx = match &mut flow.phase {
                    FlowPhase::Pairing {
                        cancel_tx, stage, ..
                    } => {
                        *stage = PairingStage::Running;
                        cancel_tx.subscribe()
                    }
                    _ => {
                        let (cancel_tx, cancel_rx) = watch::channel(false);
                        flow.phase = FlowPhase::Pairing {
                            step_index,
                            cancel_tx,
                            lap_ca_pem: None,
                            stage: PairingStage::Running,
                        };
                        cancel_rx
                    }
                };
                let flow_id = flow.flow_id.clone();
                self.insert_flow(flow);
                return StepResponse {
                    snapshot: None,
                    flow_id: Some(flow_id.clone()),
                    flow_kind: Some(kind),
                    error: None,
                    pairing: Some(PairingInvocation {
                        flow_id,
                        flow_kind: kind,
                        call,
                        cancel_rx,
                    }),
                };
            }
        }
        let snapshot = flow.snapshot();
        self.insert_flow(flow);
        StepResponse::from_snapshot(snapshot)
    }

    /// Applies the result of a pairing ceremony, sealing credentials and completing the flow.
    ///
    /// The status check comes first: if the flow was cancelled (or otherwise left `Pairing`)
    /// while the ceremony was in flight, every credential the ceremony returned is dropped
    /// without being sealed and the flow's terminal state is left untouched.
    pub fn complete_pairing(&mut self, flow_id: &str, outcome: PairingOutcome) -> StepResponse {
        let Some(mut flow) = self.flows.remove(flow_id) else {
            return StepResponse::from_error(
                Some(flow_id.to_string()),
                None,
                "unknown_flow: no setup flow with that id",
            );
        };

        if flow.phase.status() != SetupFlowStatus::Pairing {
            // Drop `outcome` (and with it any issued credentials) without a single vault write.
            drop(outcome);
            let snapshot = flow.snapshot();
            self.insert_flow(flow);
            // A non-`Completed` snapshot yields no `setup.flow.completed@1` fact.
            return StepResponse::from_snapshot(snapshot);
        }

        let result = match outcome {
            PairingOutcome::Hue(Ok(credentials)) => self.complete_hue(&mut flow, &credentials),
            PairingOutcome::Hue(Err(err)) => {
                Err(format!("hue_pairing_failed: {}", sanitize_message(&err)))
            }
            PairingOutcome::Lutron(Ok(bundle)) => self.complete_lutron(&mut flow, &bundle),
            PairingOutcome::Lutron(Err(err)) => {
                Err(format!("lutron_pairing_failed: {}", sanitize_message(&err)))
            }
        };

        flow.updated_at = Utc::now();
        flow.phase = match result {
            Ok(vault_handles) => FlowPhase::Completed { vault_handles },
            Err(message) => FlowPhase::Failed {
                message: sanitize_message(&message),
            },
        };

        let snapshot = flow.snapshot();
        self.insert_flow(flow);
        StepResponse::from_snapshot(snapshot)
    }

    /// Reverts a flow whose pairing ceremony could not be started back to `AwaitingInput`.
    ///
    /// If the pool is saturated, a pinned bridge must resubmit its CA before retrying.
    /// Never silently fall back to trusting the bridge's presented certificate.
    pub fn abort_pairing(&mut self, flow_id: &str) -> StepResponse {
        let Some(mut flow) = self.flows.remove(flow_id) else {
            return StepResponse::from_error(
                Some(flow_id.to_string()),
                None,
                "unknown_flow: no setup flow with that id",
            );
        };
        let kind = flow.kind;
        let FlowPhase::Pairing {
            step_index,
            lap_ca_pem,
            stage: PairingStage::Running,
            ..
        } = &flow.phase
        else {
            let snapshot = flow.snapshot();
            self.insert_flow(flow);
            return StepResponse::from_error(
                Some(snapshot.flow_id),
                Some(kind),
                "flow_not_pairing: the flow is not running a pairing ceremony",
            );
        };
        flow.phase = FlowPhase::AwaitingInput {
            step_index: if lap_ca_pem.is_some() { 1 } else { *step_index },
            error: None,
        };
        flow.updated_at = Utc::now();
        let snapshot = flow.snapshot();
        self.insert_flow(flow);
        StepResponse::from_snapshot(snapshot)
    }

    fn insert_flow(&mut self, flow: ActiveFlow) {
        self.flows.insert(flow.flow_id.clone(), flow);
        self.prune(Utc::now());
    }

    fn prune(&mut self, now: DateTime<Utc>) {
        let ttl = ChronoDuration::from_std(self.config.flow_ttl)
            .unwrap_or_else(|_| ChronoDuration::seconds(15 * 60));

        // Expiration is measured from `created_at`, never from `updated_at`: a principal cannot
        // keep a flow alive forever by submitting invalid steps against it. A flow that is
        // actively pairing is exempt: its own ceremony timeout (at most 120 s) bounds it, and
        // evicting it mid-ceremony would orphan the pairing task and lose its result.
        self.flows.retain(|_, flow| {
            if flow.phase.status() == SetupFlowStatus::Pairing {
                true
            } else if flow.phase.status().is_active() {
                now.signed_duration_since(flow.created_at) < ttl
            } else {
                true
            }
        });

        let max_terminal = self.config.max_active_flows.max(1);
        let mut terminal: Vec<(String, DateTime<Utc>)> = self
            .flows
            .values()
            .filter(|flow| !flow.phase.status().is_active())
            .map(|flow| (flow.flow_id.clone(), flow.updated_at))
            .collect();
        if terminal.len() > max_terminal {
            terminal.sort_by_key(|flow| flow.1);
            let excess = terminal.len() - max_terminal;
            for (flow_id, _) in terminal.into_iter().take(excess) {
                self.flows.remove(&flow_id);
            }
        }
    }

    fn require_vault(&self) -> Result<&Arc<VaultStore>, String> {
        self.vault
            .as_ref()
            .ok_or_else(|| VAULT_UNAVAILABLE.to_string())
    }

    /// Returns `true` when any of `names` is already sealed in `adapter_id`'s vault scope.
    ///
    /// Used for the pre-flight overwrite check: a pairing ceremony must never start (and so
    /// never ask a human to press a physical button) when the credentials it will issue cannot
    /// be sealed without the explicit `replace_existing` opt-in.
    fn any_secret_sealed(&self, adapter_id: &str, names: &[String]) -> Result<bool, String> {
        let Some(vault) = self.vault.as_ref() else {
            return Ok(false);
        };
        let principal =
            PrincipalId::new(adapter_id).map_err(|err| format!("invalid_vault_scope: {err}"))?;
        for name in names {
            if vault
                .get(&principal, name)
                .map_err(|err| format!("vault_read_failed: {err}"))?
                .is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Seals a ceremony's secrets as one unit.
    ///
    /// If any seal fails, every secret this call *created* is deleted again, so the vault never
    /// keeps half of a pairing bundle. A secret that already existed (only reachable with
    /// `replace_existing: true`) is left in place: deleting it would destroy the operator's
    /// previous, still-valid credential.
    fn seal_bundle(
        &self,
        adapter_id: &str,
        secrets: Vec<PendingSecret>,
        replace_existing: bool,
    ) -> Result<Vec<String>, String> {
        let principal =
            PrincipalId::new(adapter_id).map_err(|err| format!("invalid_vault_scope: {err}"))?;
        let mut handles = Vec::with_capacity(secrets.len());
        let mut created: Vec<String> = Vec::new();
        for secret in secrets {
            let existed = match self.vault.as_ref() {
                Some(vault) => vault
                    .get(&principal, &secret.name)
                    .map_err(|err| format!("vault_read_failed: {err}"))?
                    .is_some(),
                None => false,
            };
            match seal_secret(
                &self.vault,
                adapter_id,
                &secret.name,
                secret.allowed_hosts,
                secret.kind,
                secret.value,
                replace_existing,
            ) {
                Ok(handle) => {
                    if !existed {
                        created.push(secret.name);
                    }
                    handles.push(handle);
                }
                Err(message) => {
                    if let Some(vault) = self.vault.as_ref() {
                        for name in &created {
                            let _ = vault.delete(&principal, name);
                        }
                    }
                    return Err(message);
                }
            }
        }
        Ok(handles)
    }

    /// Resolves (once) and records the instance slug this flow's secrets are scoped to.
    ///
    /// The slug comes from the flow label when the caller supplied one, otherwise from the
    /// target host/port, and falls back to `default`. It is stored in `config_summary` so the
    /// operator and the downstream adapter can see exactly which instance slug was used.
    fn resolve_instance(&self, flow: &mut ActiveFlow) -> String {
        if let Some(existing) = flow.config_str("instance_id") {
            return existing.to_string();
        }
        let source = flow
            .config_str("label")
            .map(str::to_string)
            .or_else(|| instance_source(flow));
        let slug = sanitize_instance_slug(source.as_deref().unwrap_or("default"));
        flow.config.insert("instance_id".to_string(), json!(slug));
        slug
    }

    fn advance(
        &self,
        flow: &mut ActiveFlow,
        step_index: usize,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        match (flow.kind, step_index) {
            (SetupFlowKind::HomeAssistantMirror, 1) => self.ha_configure(flow, inputs),
            (SetupFlowKind::HomeAssistantMirror, 2) => self.ha_seal_token(flow, inputs),
            (SetupFlowKind::PhilipsHue, 1) => self.hue_configure(flow, inputs),
            (SetupFlowKind::PhilipsHue, 2) => self.hue_press_button(flow, inputs),
            (SetupFlowKind::LutronCaseta, 1) => self.lutron_configure(flow, inputs),
            (SetupFlowKind::LutronCaseta, 2) => self.lutron_press_button(flow, inputs),
            (SetupFlowKind::HomeKitController, 1) => self.homekit_configure(flow, inputs),
            (SetupFlowKind::HomeKitController, 2) => self.homekit_setup_code(flow, inputs),
            (SetupFlowKind::InsteonPlm, 1) => self.insteon_configure(flow, inputs),
            (SetupFlowKind::InsteonPlm, 2) => self.insteon_confirm(inputs),
            (SetupFlowKind::EsphomeNode, 1) => self.esphome_configure(flow, inputs),
            (SetupFlowKind::EsphomeNode, 2) => self.esphome_encryption(flow, inputs),
            (SetupFlowKind::MatterSidecar, 1) => self.matter_configure(flow, inputs),
            (SetupFlowKind::MatterSidecar, 2) => self.matter_confirm(inputs),
            (SetupFlowKind::MqttBroker, 1) => self.mqtt_configure(flow, inputs),
            (SetupFlowKind::MqttBroker, 2) => self.mqtt_credentials(flow, inputs),
            _ => StepAdvance::Fail(format!(
                "invalid_flow_step: {} has no step {}",
                flow.kind, step_index
            )),
        }
    }

    // -- Home Assistant ---------------------------------------------------------------------

    fn ha_configure(&self, flow: &mut ActiveFlow, inputs: &BTreeMap<String, Value>) -> StepAdvance {
        let raw = match required_string(inputs, "ws_url") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let allow_remote_tls = match optional_bool(inputs, "allow_remote_tls", false) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let url =
            match validate_ws_url(&raw, &self.config.allowed_cidrs, "ws_url", allow_remote_tls) {
                Ok(url) => url,
                Err(message) => return StepAdvance::Retry(message),
            };
        let owned_prefix = match optional_prefix(inputs, "owned_prefix", "/ha") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let read_only = match optional_bool(inputs, "read_only", true) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };

        flow.config
            .insert("ws_url".to_string(), json!(url.to_string()));
        flow.config
            .insert("allow_remote_tls".to_string(), json!(allow_remote_tls));
        if allow_remote_tls && !url_host_is_local(&url, &self.config.allowed_cidrs) {
            flow.config.insert("egress".to_string(), json!("internet"));
        }
        flow.config
            .insert("owned_prefix".to_string(), json!(owned_prefix));
        flow.config
            .insert("read_only".to_string(), json!(read_only));
        StepAdvance::Next
    }

    fn ha_seal_token(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        if let Some(handle) = match optional_string(inputs, "token_handle") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        } {
            return self.accept_sealed_handle(
                flow,
                inputs,
                "token",
                &handle,
            );
        }

        let token = match optional_secret(inputs, "token") {
            Ok(Some(value)) => value,
            Ok(None) => {
                return StepAdvance::Retry(
                    "token: supply a token or a pre-sealed token_handle".to_string(),
                )
            }
            Err(message) => return StepAdvance::Retry(message),
        };
        let replace_existing = match replace_existing_flag(inputs) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = validate_token(&token) {
            return StepAdvance::Retry(message);
        }
        if let Err(message) = self.require_vault() {
            return StepAdvance::Fail(message);
        }
        let host = flow
            .config_str("ws_url")
            .and_then(|raw| Url::parse(raw).ok())
            .and_then(|url| url.host_str().map(str::to_string))
            .unwrap_or_else(|| "localhost".to_string());
        let instance = self.resolve_instance(flow);
        let secret_name = instance_secret_name(HA_SECRET_PREFIX, &instance, HA_TOKEN_SECRET_NAME);

        match seal_secret(
            &self.vault,
            HA_BRIDGE_ADAPTER_ID,
            &secret_name,
            vec![host],
            SecretKind::StaticToken,
            token,
            replace_existing,
        ) {
            Ok(handle) => StepAdvance::Complete(vec![handle]),
            Err(message) => StepAdvance::Fail(message),
        }
    }

    /// Records a credential a caller pre-sealed out-of-band instead of accepting the value.
    ///
    /// The handle is scope-bound: it must point into the downstream adapter's own vault scope
    /// and name the exact instance and credential, so a caller cannot point this flow at another
    /// adapter's secret or probe for foreign handles. Anything else answers the one uniform
    /// [`INVALID_SECRET_HANDLE`] retry, which keeps the step (and the flow) alive.
    fn accept_sealed_handle(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
        value_field: &str,
        handle: &str,
    ) -> StepAdvance {
        if inputs
            .get(value_field)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
        {
            return StepAdvance::Retry(format!(
                "{value_field}: send either the value or the pre-sealed handle, not both"
            ));
        }
        if let Err(message) = self.require_vault() {
            return StepAdvance::Fail(message);
        }
        let instance = self.resolve_instance(flow);
        match verify_vault_handle(&self.vault, handle, flow.kind, &instance) {
            Ok(handle) => StepAdvance::Complete(vec![handle]),
            // Recoverable: a mistyped or out-of-scope handle must never fail the whole flow.
            Err(_) => StepAdvance::Retry(INVALID_SECRET_HANDLE.to_string()),
        }
    }

    // -- Philips Hue ------------------------------------------------------------------------

    fn hue_configure(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        let base_url = match required_string(inputs, "base_url") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let devicetype = match optional_string(inputs, "devicetype") {
            Ok(Some(value)) => value,
            Ok(None) => "wrath#adapter".to_string(),
            Err(message) => return StepAdvance::Retry(message),
        };
        let allow_insecure_http = match optional_bool(inputs, "allow_insecure_http", false) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let timeout_secs = match optional_u64(inputs, "timeout_secs", 30) {
            Ok(value) => value.clamp(1, 120),
            Err(message) => return StepAdvance::Retry(message),
        };

        let config = hue_pairing_config(
            &base_url,
            &devicetype,
            allow_insecure_http,
            timeout_secs,
            &self.config.allowed_cidrs,
        );
        if let Err(err) = config.validate() {
            return StepAdvance::Retry(format!("invalid_hue_pairing_config: {err}"));
        }

        flow.config
            .insert("base_url".to_string(), json!(config.base_url));
        flow.config
            .insert("devicetype".to_string(), json!(devicetype));
        flow.config.insert(
            "allow_insecure_http".to_string(),
            json!(allow_insecure_http),
        );
        flow.config
            .insert("timeout_secs".to_string(), json!(timeout_secs));
        flow.config
            .entry("owned_prefix".to_string())
            .or_insert_with(|| json!("/hue"));
        StepAdvance::Next
    }

    fn hue_press_button(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        match optional_bool(inputs, "confirm_link_button", false) {
            Ok(true) => {}
            Ok(false) => {
                return StepAdvance::Retry(
                    "confirm_link_button: press the physical link button and set this to true"
                        .to_string(),
                )
            }
            Err(message) => return StepAdvance::Retry(message),
        }
        let replace_existing = match replace_existing_flag(inputs) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = self.require_vault() {
            return StepAdvance::Fail(message);
        }
        flow.config
            .insert("replace_existing".to_string(), json!(replace_existing));

        let base_url = match flow.config_str("base_url") {
            Some(value) => value.to_string(),
            None => {
                return StepAdvance::Fail("invalid_flow_state: base_url is missing".to_string())
            }
        };
        let devicetype = flow
            .config_str("devicetype")
            .unwrap_or("wrath#adapter")
            .to_string();
        let allow_insecure_http = flow.config_bool("allow_insecure_http").unwrap_or(false);
        let timeout_secs = flow.config_u64("timeout_secs").unwrap_or(30).clamp(1, 120);

        let config = hue_pairing_config(
            &base_url,
            &devicetype,
            allow_insecure_http,
            timeout_secs,
            &self.config.allowed_cidrs,
        );
        if let Err(err) = config.validate() {
            return StepAdvance::Fail(format!("invalid_hue_pairing_config: {err}"));
        }

        // Pre-flight overwrite check: never start the ceremony (or make a human press the
        // link button) when the issued keys could not be sealed afterwards.
        let instance = self.resolve_instance(flow);
        if !replace_existing {
            let targets = [
                instance_secret_name(
                    HUE_SECRET_PREFIX,
                    &instance,
                    HUE_APPLICATION_KEY_SECRET_NAME,
                ),
                instance_secret_name(HUE_SECRET_PREFIX, &instance, HUE_CLIENT_KEY_SECRET_NAME),
                instance_secret_name(HUE_SECRET_PREFIX, &instance, HUE_BRIDGE_CERT_SECRET_NAME),
            ];
            match self.any_secret_sealed(HUE_ADAPTER_ID, &targets) {
                Ok(true) => return StepAdvance::Retry(SECRET_ALREADY_EXISTS.to_string()),
                Ok(false) => {}
                Err(message) => return StepAdvance::Fail(message),
            }
        }

        StepAdvance::Pair(PairingCall::Hue {
            config,
            pairer: Arc::clone(&self.hue_pairer),
        })
    }

    fn complete_hue(
        &self,
        flow: &mut ActiveFlow,
        credentials: &HueCredentials,
    ) -> Result<Vec<String>, String> {
        let base_url = flow.config_str("base_url").unwrap_or_default().to_string();
        let host = Url::parse(&base_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
            .unwrap_or_else(|| "localhost".to_string());
        let replace_existing = flow.config_bool("replace_existing").unwrap_or(false);
        let instance = self.resolve_instance(flow);

        let mut pending = vec![PendingSecret {
            name: instance_secret_name(
                HUE_SECRET_PREFIX,
                &instance,
                HUE_APPLICATION_KEY_SECRET_NAME,
            ),
            allowed_hosts: vec![host.clone()],
            kind: SecretKind::StaticToken,
            value: Zeroizing::new(credentials.application_key().to_string()),
        }];
        if let Some(client_key) = credentials.client_key() {
            pending.push(PendingSecret {
                name: instance_secret_name(
                    HUE_SECRET_PREFIX,
                    &instance,
                    HUE_CLIENT_KEY_SECRET_NAME,
                ),
                allowed_hosts: vec![host.clone()],
                kind: SecretKind::StaticToken,
                value: Zeroizing::new(client_key.to_string()),
            });
        }
        // The certificate is the only trust anchor for the bridge's private CA. Pairing is
        // trust-on-first-use; keeping this certificate makes every later connection pinned.
        if let Some(cert_pem) = credentials.captured_cert_pem() {
            pending.push(PendingSecret {
                name: instance_secret_name(
                    HUE_SECRET_PREFIX,
                    &instance,
                    HUE_BRIDGE_CERT_SECRET_NAME,
                ),
                allowed_hosts: vec![host],
                kind: SecretKind::StaticToken,
                value: Zeroizing::new(String::from_utf8_lossy(cert_pem).into_owned()),
            });
        }

        let handles = self.seal_bundle(HUE_ADAPTER_ID, pending, replace_existing)?;
        flow.config
            .entry("owned_prefix".to_string())
            .or_insert_with(|| json!("/hue"));
        Ok(handles)
    }

    // -- Lutron Caseta ----------------------------------------------------------------------

    fn lutron_configure(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        let host = match required_string(inputs, "host") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = validate_local_host(&host, &self.config.allowed_cidrs, "host") {
            return StepAdvance::Retry(message);
        }
        let server_name = match optional_string(inputs, "server_name") {
            Ok(Some(value)) => value,
            Ok(None) => "lutron".to_string(),
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = validate_printable_ascii("server_name", &server_name, 64) {
            return StepAdvance::Retry(message);
        }
        // Without a certificate the hub learns the one the bridge presents when pairing
        // starts (right after the person pressed its button) and pins exactly that one.
        let lap_ca_pem = match optional_string(inputs, "lap_ca_pem") {
            Ok(value) => value.filter(|pem| !pem.is_empty()).map(Zeroizing::new),
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Some(pem) = &lap_ca_pem {
            if let Err(message) = validate_pem("lap_ca_pem", pem) {
                return StepAdvance::Retry(message);
            }
        }
        let timeout_secs = match optional_u64(inputs, "timeout_secs", 60) {
            Ok(value) => value.clamp(1, 120),
            Err(message) => return StepAdvance::Retry(message),
        };

        flow.config.insert("host".to_string(), json!(host));
        flow.config
            .insert("server_name".to_string(), json!(server_name));
        flow.config
            .insert("timeout_secs".to_string(), json!(timeout_secs));
        flow.config
            .entry("owned_prefix".to_string())
            .or_insert_with(|| json!("/lutron"));
        lap_ca_pem.map_or(StepAdvance::Next, StepAdvance::AwaitButton)
    }

    fn lutron_press_button(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        match optional_bool(inputs, "confirm_button_press", false) {
            Ok(true) => {}
            Ok(false) => {
                return StepAdvance::Retry(
                    "confirm_button_press: press the bridge pairing button and set this to true"
                        .to_string(),
                )
            }
            Err(message) => return StepAdvance::Retry(message),
        }
        let replace_existing = match replace_existing_flag(inputs) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = self.require_vault() {
            return StepAdvance::Fail(message);
        }
        flow.config
            .insert("replace_existing".to_string(), json!(replace_existing));

        let host = match flow.config_str("host") {
            Some(value) => value.to_string(),
            None => return StepAdvance::Fail("invalid_flow_state: host is missing".to_string()),
        };
        let server_name = flow
            .config_str("server_name")
            .unwrap_or("lutron")
            .to_string();
        let timeout_secs = flow.config_u64("timeout_secs").unwrap_or(60).clamp(1, 120);

        // Pre-flight overwrite check: the LAP ceremony makes a human press a physical button,
        // so it must not start when the issued bundle could not be sealed afterwards.
        let instance = self.resolve_instance(flow);
        if !replace_existing {
            let targets = [
                instance_secret_name(LUTRON_SECRET_PREFIX, &instance, LUTRON_CA_SECRET_NAME),
                instance_secret_name(
                    LUTRON_SECRET_PREFIX,
                    &instance,
                    LUTRON_CLIENT_CERT_SECRET_NAME,
                ),
                instance_secret_name(
                    LUTRON_SECRET_PREFIX,
                    &instance,
                    LUTRON_CLIENT_KEY_SECRET_NAME,
                ),
            ];
            match self.any_secret_sealed(LUTRON_ADAPTER_ID, &targets) {
                Ok(true) => return StepAdvance::Retry(SECRET_ALREADY_EXISTS.to_string()),
                Ok(false) => {}
                Err(message) => return StepAdvance::Fail(message),
            }
        }

        let lap_ca_pem = match &flow.phase {
            FlowPhase::Pairing {
                lap_ca_pem: Some(ca),
                ..
            } => ca.as_bytes().to_vec(),
            _ => Vec::new(),
        };
        StepAdvance::Pair(PairingCall::Lutron {
            host,
            server_name,
            lap_ca_pem,
            allowed_cidrs: self.config.allowed_cidrs.clone(),
            config: LapPairingConfig::new()
                .with_display_name("wrath")
                .with_timeout(Duration::from_secs(timeout_secs)),
            pairer: Arc::clone(&self.lutron_pairer),
        })
    }

    fn complete_lutron(
        &self,
        flow: &mut ActiveFlow,
        bundle: &LutronPairingBundle,
    ) -> Result<Vec<String>, String> {
        let host = flow.config_str("host").unwrap_or("localhost").to_string();
        let kind = SecretKind::RadioKey {
            protocol: "lutron_leap".to_string(),
        };
        let replace_existing = flow.config_bool("replace_existing").unwrap_or(false);
        let instance = self.resolve_instance(flow);

        let pending = vec![
            PendingSecret {
                name: instance_secret_name(LUTRON_SECRET_PREFIX, &instance, LUTRON_CA_SECRET_NAME),
                allowed_hosts: vec![host.clone()],
                kind: kind.clone(),
                value: Zeroizing::new(String::from_utf8_lossy(&bundle.bridge_ca_pem).into_owned()),
            },
            PendingSecret {
                name: instance_secret_name(
                    LUTRON_SECRET_PREFIX,
                    &instance,
                    LUTRON_CLIENT_CERT_SECRET_NAME,
                ),
                allowed_hosts: vec![host.clone()],
                kind: kind.clone(),
                value: Zeroizing::new(
                    String::from_utf8_lossy(&bundle.client_cert_pem).into_owned(),
                ),
            },
            PendingSecret {
                name: instance_secret_name(
                    LUTRON_SECRET_PREFIX,
                    &instance,
                    LUTRON_CLIENT_KEY_SECRET_NAME,
                ),
                allowed_hosts: vec![host],
                kind,
                value: Zeroizing::new(String::from_utf8_lossy(&bundle.client_key_pem).into_owned()),
            },
        ];

        let handles = self.seal_bundle(LUTRON_ADAPTER_ID, pending, replace_existing)?;
        flow.config
            .entry("owned_prefix".to_string())
            .or_insert_with(|| json!("/lutron"));
        Ok(handles)
    }

    // -- HomeKit Controller -----------------------------------------------------------------

    fn homekit_configure(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        let target = match required_string(inputs, "target") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let address = match parse_socket_addr(&target) {
            Ok(address) => address,
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(err) = wrath_adapter_homekit_controller::check_target(
            &wrath_adapter_homekit_controller::local_only_policy(),
            address,
        ) {
            return StepAdvance::Retry(format!("invalid_target: {err}"));
        }
        let label = match optional_string(inputs, "accessory_label") {
            Ok(Some(value)) => value,
            Ok(None) => "homekit-accessory".to_string(),
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = validate_printable_ascii("accessory_label", &label, 128) {
            return StepAdvance::Retry(message);
        }
        let owned_prefix = match optional_prefix(inputs, "owned_prefix", "/homekit") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };

        flow.config
            .insert("target".to_string(), json!(address.to_string()));
        flow.config
            .insert("accessory_label".to_string(), json!(label));
        flow.config
            .insert("owned_prefix".to_string(), json!(owned_prefix));
        StepAdvance::Next
    }

    fn homekit_setup_code(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        if let Some(handle) = match optional_string(inputs, "setup_code_handle") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        } {
            return self.accept_sealed_handle(
                flow,
                inputs,
                "setup_code",
                &handle,
            );
        }

        let code = match optional_secret(inputs, "setup_code") {
            Ok(Some(value)) => value,
            Ok(None) => {
                return StepAdvance::Retry(
                    "setup_code: supply a code or a pre-sealed setup_code_handle".to_string(),
                )
            }
            Err(message) => return StepAdvance::Retry(message),
        };
        let replace_existing = match replace_existing_flag(inputs) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = validate_setup_code(&code) {
            return StepAdvance::Retry(message);
        }
        if let Err(message) = self.require_vault() {
            return StepAdvance::Fail(message);
        }
        let host = flow
            .config_str("target")
            .and_then(|target| parse_socket_addr(target).ok())
            .map(|address| address.ip().to_string())
            .unwrap_or_else(|| "localhost".to_string());
        let instance = self.resolve_instance(flow);

        match seal_secret(
            &self.vault,
            HOMEKIT_CONTROLLER_ADAPTER_ID,
            &instance_secret_name(
                HOMEKIT_SECRET_PREFIX,
                &instance,
                HOMEKIT_SETUP_CODE_SECRET_NAME,
            ),
            vec![host],
            SecretKind::RadioKey {
                protocol: "homekit_hap".to_string(),
            },
            code,
            replace_existing,
        ) {
            Ok(handle) => StepAdvance::Complete(vec![handle]),
            Err(message) => StepAdvance::Fail(message),
        }
    }

    // -- Insteon PLM ------------------------------------------------------------------------

    fn insteon_configure(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        let serial_port = match required_string(inputs, "serial_port") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = validate_serial_port(&serial_port) {
            return StepAdvance::Retry(message);
        }
        let owned_prefix = match optional_prefix(inputs, "owned_prefix", "/insteon") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };

        flow.config
            .insert("serial_port".to_string(), json!(serial_port));
        flow.config
            .insert("owned_prefix".to_string(), json!(owned_prefix));
        StepAdvance::Next
    }

    fn insteon_confirm(&self, inputs: &BTreeMap<String, Value>) -> StepAdvance {
        match optional_bool(inputs, "confirm_connected", false) {
            Ok(true) => StepAdvance::Complete(Vec::new()),
            Ok(false) => StepAdvance::Retry(
                "confirm_connected: confirm the PLM modem is connected".to_string(),
            ),
            Err(message) => StepAdvance::Retry(message),
        }
    }

    // -- ESPHome ----------------------------------------------------------------------------

    fn esphome_configure(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        let host = match required_string(inputs, "host") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = validate_local_host(&host, &self.config.allowed_cidrs, "host") {
            return StepAdvance::Retry(message);
        }
        let port = match optional_u64(inputs, "port", 6053) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        if !(1..=65535).contains(&port) {
            return StepAdvance::Retry("port: must be between 1 and 65535".to_string());
        }
        let owned_prefix = match optional_prefix(inputs, "owned_prefix", "/esphome") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };

        flow.config.insert("host".to_string(), json!(host));
        flow.config.insert("port".to_string(), json!(port));
        flow.config
            .insert("owned_prefix".to_string(), json!(owned_prefix));
        StepAdvance::Next
    }

    fn esphome_encryption(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        if let Some(handle) = match optional_string(inputs, "encryption_key_handle") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        } {
            return self.accept_sealed_handle(
                flow,
                inputs,
                "encryption_key",
                &handle,
            );
        }

        let key = match optional_secret(inputs, "encryption_key") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let replace_existing = match replace_existing_flag(inputs) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };

        let handles = match key {
            Some(key) => {
                if let Err(message) = decode_base64_32(&key) {
                    return StepAdvance::Retry(message);
                }
                if let Err(message) = self.require_vault() {
                    return StepAdvance::Fail(message);
                }
                let host = flow.config_str("host").unwrap_or("localhost").to_string();
                let instance = self.resolve_instance(flow);
                match seal_secret(
                    &self.vault,
                    ESPHOME_ADAPTER_ID,
                    &instance_secret_name(
                        ESPHOME_SECRET_PREFIX,
                        &instance,
                        ESPHOME_ENCRYPTION_KEY_SECRET_NAME,
                    ),
                    vec![host],
                    SecretKind::RadioKey {
                        protocol: "esphome_noise".to_string(),
                    },
                    key,
                    replace_existing,
                ) {
                    Ok(handle) => {
                        flow.config
                            .insert("encryption".to_string(), json!("noise_psk"));
                        vec![handle]
                    }
                    Err(message) => return StepAdvance::Fail(message),
                }
            }
            None => {
                // Record the instance even for a plaintext node, so `config_summary` always
                // names the instance the downstream adapter instance belongs to.
                self.resolve_instance(flow);
                flow.config
                    .insert("plaintext_mode".to_string(), json!(true));
                flow.config.insert("encryption".to_string(), json!("none"));
                Vec::new()
            }
        };
        StepAdvance::Complete(handles)
    }

    // -- Matter sidecar ---------------------------------------------------------------------

    fn matter_configure(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        let raw = match required_string(inputs, "ws_url") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let allow_remote_tls = match optional_bool(inputs, "allow_remote_tls", false) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let url =
            match validate_ws_url(&raw, &self.config.allowed_cidrs, "ws_url", allow_remote_tls) {
                Ok(url) => url,
                Err(message) => return StepAdvance::Retry(message),
            };
        let owned_prefix = match optional_prefix(inputs, "owned_prefix", "/matter") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };

        flow.config
            .insert("ws_url".to_string(), json!(url.to_string()));
        flow.config
            .insert("allow_remote_tls".to_string(), json!(allow_remote_tls));
        if allow_remote_tls && !url_host_is_local(&url, &self.config.allowed_cidrs) {
            flow.config.insert("egress".to_string(), json!("internet"));
        }
        flow.config
            .insert("owned_prefix".to_string(), json!(owned_prefix));
        StepAdvance::Next
    }

    fn matter_confirm(&self, inputs: &BTreeMap<String, Value>) -> StepAdvance {
        match optional_bool(inputs, "confirm_connected", false) {
            Ok(true) => StepAdvance::Complete(Vec::new()),
            Ok(false) => StepAdvance::Retry(
                "confirm_connected: confirm the Matter sidecar is reachable".to_string(),
            ),
            Err(message) => StepAdvance::Retry(message),
        }
    }

    // -- MQTT -------------------------------------------------------------------------------

    fn mqtt_configure(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        let host = match required_string(inputs, "host") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = validate_local_host(&host, &self.config.allowed_cidrs, "host") {
            return StepAdvance::Retry(message);
        }
        let port = match optional_u64(inputs, "port", 1883) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        if !(1..=65535).contains(&port) {
            return StepAdvance::Retry("port: must be between 1 and 65535".to_string());
        }
        let client_id = match optional_string(inputs, "client_id") {
            Ok(Some(value)) => value,
            Ok(None) => "wrath-home".to_string(),
            Err(message) => return StepAdvance::Retry(message),
        };
        if let Err(message) = validate_printable_ascii("client_id", &client_id, 64) {
            return StepAdvance::Retry(message);
        }
        let owned_prefix = match optional_prefix(inputs, "owned_prefix", "/mqtt") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };

        flow.config.insert("host".to_string(), json!(host));
        flow.config.insert("port".to_string(), json!(port));
        flow.config
            .insert("client_id".to_string(), json!(client_id));
        flow.config
            .insert("owned_prefix".to_string(), json!(owned_prefix));
        StepAdvance::Next
    }

    fn mqtt_credentials(
        &self,
        flow: &mut ActiveFlow,
        inputs: &BTreeMap<String, Value>,
    ) -> StepAdvance {
        let username = match optional_string(inputs, "username") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let handle = match optional_string(inputs, "password_handle") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let password = match optional_secret(inputs, "password") {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };
        let replace_existing = match replace_existing_flag(inputs) {
            Ok(value) => value,
            Err(message) => return StepAdvance::Retry(message),
        };

        if let Some(handle) = handle {
            // A pre-sealed password still needs a username to be usable by the broker.
            let Some(username) = username.filter(|value| !value.trim().is_empty()) else {
                return StepAdvance::Retry(
                    "username: a username is required when a password is supplied".to_string(),
                );
            };
            if let Err(message) = validate_printable_ascii("username", &username, 256) {
                return StepAdvance::Retry(message);
            }
            if password.is_some() {
                return StepAdvance::Retry(
                    "password: send either the value or the pre-sealed handle, not both"
                        .to_string(),
                );
            }
            flow.config.insert("username".to_string(), json!(username));
            return self.accept_sealed_handle(
                flow,
                inputs,
                "password",
                &handle,
            );
        }

        let Some(password) = password else {
            if let Some(username) = username {
                if let Err(message) = validate_printable_ascii("username", &username, 256) {
                    return StepAdvance::Retry(message);
                }
                flow.config.insert("username".to_string(), json!(username));
            }
            self.resolve_instance(flow);
            return StepAdvance::Complete(Vec::new());
        };

        let Some(username) = username.filter(|value| !value.trim().is_empty()) else {
            return StepAdvance::Retry(
                "username: a username is required when a password is supplied".to_string(),
            );
        };
        if let Err(message) = validate_printable_ascii("username", &username, 256) {
            return StepAdvance::Retry(message);
        }
        if let Err(message) = validate_token(&password) {
            return StepAdvance::Retry(message);
        }
        if let Err(message) = self.require_vault() {
            return StepAdvance::Fail(message);
        }
        let host = flow.config_str("host").unwrap_or("localhost").to_string();
        let instance = self.resolve_instance(flow);

        match seal_secret(
            &self.vault,
            MQTT_ADAPTER_ID,
            &instance_secret_name(MQTT_SECRET_PREFIX, &instance, MQTT_PASSWORD_SECRET_NAME),
            vec![host],
            SecretKind::StaticToken,
            password,
            replace_existing,
        ) {
            Ok(handle) => {
                flow.config.insert("username".to_string(), json!(username));
                StepAdvance::Complete(vec![handle])
            }
            Err(message) => StepAdvance::Fail(message),
        }
    }
}

fn candidate_defaults(candidate: &DiscoveredFlowCandidate) -> BTreeMap<String, Value> {
    let mut defaults = BTreeMap::new();
    let host = candidate
        .host
        .clone()
        .filter(|host| !host.trim().is_empty())
        .or_else(|| {
            candidate
                .addresses
                .iter()
                .find(|addr| addr.parse::<std::net::Ipv4Addr>().is_ok())
                .cloned()
        })
        .or_else(|| candidate.addresses.first().cloned());

    match candidate.flow_kind {
        SetupFlowKind::PhilipsHue => {
            if let Some(endpoint) = &candidate.suggested_endpoint {
                defaults.insert("base_url".to_string(), json!(endpoint));
            }
        }
        SetupFlowKind::LutronCaseta => {
            if let Some(endpoint) = &candidate.suggested_endpoint {
                defaults.insert("host".to_string(), json!(endpoint));
            }
        }
        SetupFlowKind::HomeKitController => {
            if let Some(endpoint) = &candidate.suggested_endpoint {
                defaults.insert("target".to_string(), json!(endpoint));
            }
        }
        SetupFlowKind::HomeAssistantMirror => {
            if let Some(endpoint) = &candidate.suggested_endpoint {
                defaults.insert("ws_url".to_string(), json!(endpoint));
            }
        }
        SetupFlowKind::EsphomeNode => {
            if let Some(host) = host {
                defaults.insert("host".to_string(), json!(host));
            }
            if let Some(port) = candidate.port {
                defaults.insert("port".to_string(), json!(port));
            }
        }
        SetupFlowKind::MatterSidecar => {
            if let Some(endpoint) = &candidate.suggested_endpoint {
                defaults.insert("ws_url".to_string(), json!(endpoint));
            }
        }
        SetupFlowKind::MqttBroker => {
            if let Some(host) = host {
                defaults.insert("host".to_string(), json!(host));
            }
            if let Some(port) = candidate.port {
                defaults.insert("port".to_string(), json!(port));
            }
        }
        SetupFlowKind::InsteonPlm => {}
    }
    defaults
}

// ---------------------------------------------------------------------------------------------
// Input + validation helpers
// ---------------------------------------------------------------------------------------------

fn hue_pairing_config(
    base_url: &str,
    devicetype: &str,
    allow_insecure_http: bool,
    timeout_secs: u64,
    allowed_cidrs: &[String],
) -> HuePairingConfig {
    HuePairingConfig::new(base_url)
        .with_devicetype(devicetype)
        .with_allow_insecure_http(allow_insecure_http)
        .with_timeout(Duration::from_secs(timeout_secs.clamp(1, 120)))
        .with_poll_interval(HUE_PAIRING_POLL_INTERVAL)
        .with_max_attempts(Some(HUE_PAIRING_MAX_ATTEMPTS))
        .with_allowed_cidrs(allowed_cidrs.to_vec())
}

/// Shortens an error string, strips control characters, and keeps it log/event safe.
pub fn sanitize_message(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_ERROR_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "setup_request_failed".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Seals one credential into the vault and returns its `secret://` handle.
///
/// Fails closed with [`VAULT_UNAVAILABLE`] when no vault store is configured, and refuses to
/// overwrite an existing secret unless `replace_existing` is explicitly set (so a second device
/// of the same kind can never silently clobber the first one's credentials).
pub fn seal_secret(
    vault: &Option<Arc<VaultStore>>,
    adapter_id: &str,
    secret_name: &str,
    allowed_hosts: Vec<String>,
    kind: SecretKind,
    value: Zeroizing<String>,
    replace_existing: bool,
) -> Result<String, String> {
    let Some(vault) = vault.as_ref() else {
        return Err(VAULT_UNAVAILABLE.to_string());
    };
    let principal =
        PrincipalId::new(adapter_id).map_err(|err| format!("invalid_vault_scope: {err}"))?;
    if !replace_existing
        && vault
            .get(&principal, secret_name)
            .map_err(|err| format!("vault_read_failed: {err}"))?
            .is_some()
    {
        return Err(SECRET_ALREADY_EXISTS.to_string());
    }
    let entry = SecretEntry::new(
        principal,
        secret_name,
        allowed_hosts,
        kind,
        // Sealing copies the already-trimmed bytes straight into the zeroizing container; no
        // intermediate plain `String` copy of the credential is created.
        SecretValue::new(value.as_bytes()),
        None,
    );
    vault
        .put(entry)
        .map_err(|err| format!("vault_seal_failed: {err}"))?;
    Ok(vault_handle(adapter_id, secret_name))
}

/// Resolves a caller-supplied `secret://<adapter path>/<secret name>` handle to its vault key.
///
/// This lets a client that already sealed a credential out-of-band reference it in a step
/// without ever sending the value in `setup.flow.step@1`.
pub fn parse_vault_handle(handle: &str) -> Result<(PrincipalId, String), String> {
    let rest = handle
        .trim()
        .strip_prefix("secret://")
        .ok_or_else(|| "invalid_handle: expected a secret:// handle".to_string())?;
    let (adapter, name) = rest
        .rsplit_once('/')
        .ok_or_else(|| "invalid_handle: expected secret://<adapter>/<name>".to_string())?;
    if !is_valid_secret_name(name) {
        return Err("invalid_handle: secret name must match [A-Za-z0-9._-]+".to_string());
    }
    let adapter_path = format!("/{}", adapter.trim_matches('/'));
    let principal = PrincipalId::new(&adapter_path)
        .map_err(|_| "invalid_handle: adapter scope is not a valid principal".to_string())?;
    Ok((principal, name.to_string()))
}

/// A vault key checked against the same instance and credential used for inline sealing.
struct InstanceSecretHandle {
    adapter: PrincipalId,
    name: String,
}

impl InstanceSecretHandle {
    fn parse(handle: &str, kind: SetupFlowKind, instance: &str) -> Option<Self> {
        let (expected_adapter, prefix, suffix) = match kind {
            SetupFlowKind::HomeAssistantMirror => {
                (HA_BRIDGE_ADAPTER_ID, HA_SECRET_PREFIX, HA_TOKEN_SECRET_NAME)
            }
            SetupFlowKind::HomeKitController => (
                HOMEKIT_CONTROLLER_ADAPTER_ID,
                HOMEKIT_SECRET_PREFIX,
                HOMEKIT_SETUP_CODE_SECRET_NAME,
            ),
            SetupFlowKind::EsphomeNode => (
                ESPHOME_ADAPTER_ID,
                ESPHOME_SECRET_PREFIX,
                ESPHOME_ENCRYPTION_KEY_SECRET_NAME,
            ),
            SetupFlowKind::MqttBroker => (
                MQTT_ADAPTER_ID,
                MQTT_SECRET_PREFIX,
                MQTT_PASSWORD_SECRET_NAME,
            ),
            _ => return None,
        };
        let (adapter, name) = parse_vault_handle(handle).ok()?;
        if adapter.as_str() != expected_adapter
            || name != instance_secret_name(prefix, instance, suffix)
        {
            return None;
        }
        Some(Self { adapter, name })
    }
}

/// Verify the complete expected key before any vault read. A mismatched key, missing
/// secret and read failure all produce the same retryable error.
pub fn verify_vault_handle(
    vault: &Option<Arc<VaultStore>>,
    handle: &str,
    kind: SetupFlowKind,
    instance: &str,
) -> Result<String, String> {
    let vault = vault
        .as_ref()
        .ok_or_else(|| VAULT_UNAVAILABLE.to_string())?;
    let key = InstanceSecretHandle::parse(handle, kind, instance)
        .ok_or_else(|| INVALID_SECRET_HANDLE.to_string())?;
    match vault.get(&key.adapter, &key.name) {
        Ok(Some(_)) => Ok(vault_handle(key.adapter.as_str(), &key.name)),
        _ => Err(INVALID_SECRET_HANDLE.to_string()),
    }
}

/// Builds the instance-scoped secret name a credential is sealed under.
///
/// Names match `[A-Za-z0-9._-]+` and stay within the 128-byte bound enforced by
/// `wrath_adapter_vault::is_valid_secret_name`.
pub fn instance_secret_name(prefix: &str, instance: &str, suffix: &str) -> String {
    let budget = 128usize.saturating_sub(prefix.len() + suffix.len() + 2);
    let mut instance = sanitize_instance_slug(instance);
    if instance.len() > budget {
        instance.truncate(budget);
        instance = instance.trim_end_matches('-').to_string();
    }
    if instance.is_empty() {
        instance = "default".to_string();
    }
    format!("{prefix}.{instance}.{suffix}")
}

/// Turns a label, host or working host:port into a safe instance slug.
fn sanitize_instance_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.chars() {
        if out.len() >= MAX_INSTANCE_SLUG_CHARS {
            break;
        }
        let ch = ch.to_ascii_lowercase();
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '.').to_string();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed
    }
}

/// Derives the instance slug source from the configured target of a flow.
fn instance_source(flow: &ActiveFlow) -> Option<String> {
    let url_host_port = |key: &str| {
        flow.config_str(key)
            .and_then(|raw| Url::parse(raw).ok())
            .map(|url| match url.port() {
                Some(port) => format!("{}-{port}", url.host_str().unwrap_or_default()),
                None => url.host_str().unwrap_or_default().to_string(),
            })
    };
    let host_port = |key: &str, port_key: &str| {
        flow.config_str(key)
            .map(|host| match flow.config_u64(port_key) {
                Some(port) => format!("{host}-{port}"),
                None => host.to_string(),
            })
    };

    match flow.kind {
        SetupFlowKind::HomeAssistantMirror => url_host_port("ws_url"),
        SetupFlowKind::PhilipsHue => url_host_port("base_url"),
        SetupFlowKind::LutronCaseta => flow.config_str("host").map(str::to_string),
        SetupFlowKind::HomeKitController => flow
            .config_str("target")
            .and_then(|target| parse_socket_addr(target).ok())
            .map(|address| address.ip().to_string()),
        SetupFlowKind::EsphomeNode => host_port("host", "port"),
        SetupFlowKind::MqttBroker => host_port("host", "port"),
        SetupFlowKind::InsteonPlm | SetupFlowKind::MatterSidecar => None,
    }
}

/// Builds the `secret://<adapter>/<name>` handle for a sealed credential.
pub fn vault_handle(adapter_id: &str, secret_name: &str) -> String {
    format!(
        "secret://{}/{}",
        adapter_id.trim_start_matches('/'),
        secret_name
    )
}

fn required_string(inputs: &BTreeMap<String, Value>, name: &str) -> Result<String, String> {
    match optional_string(inputs, name)? {
        Some(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => Err(format!("{name}: this field is required")),
    }
}

fn optional_string(inputs: &BTreeMap<String, Value>, name: &str) -> Result<Option<String>, String> {
    match inputs.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            // PEM documents legitimately span lines; every field has its own validator for
            // stricter shapes, so only non-whitespace control characters are rejected here.
            if value
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            {
                return Err(format!("{name}: must not contain control characters"));
            }
            Ok(Some(value.clone()))
        }
        Some(_) => Err(format!("{name}: expected a string")),
    }
}

fn optional_bool(
    inputs: &BTreeMap<String, Value>,
    name: &str,
    default: bool,
) -> Result<bool, String> {
    match inputs.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(Value::String(value)) if value.eq_ignore_ascii_case("true") => Ok(true),
        Some(Value::String(value)) if value.eq_ignore_ascii_case("false") => Ok(false),
        Some(_) => Err(format!("{name}: expected a boolean")),
    }
}

fn optional_u64(inputs: &BTreeMap<String, Value>, name: &str, default: u64) -> Result<u64, String> {
    match inputs.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(number)) => number
            .as_u64()
            .ok_or_else(|| format!("{name}: expected a non-negative integer")),
        Some(Value::String(value)) => value
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("{name}: expected a decimal integer")),
        Some(_) => Err(format!("{name}: expected an integer")),
    }
}

/// Reads one secret input, trimming it exactly once into a zeroizing container.
///
/// Every later step (validation and sealing) works on this single trimmed buffer, so no second
/// plain `String` copy of the credential is produced.
fn optional_secret(
    inputs: &BTreeMap<String, Value>,
    name: &str,
) -> Result<Option<Zeroizing<String>>, String> {
    match inputs.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if value.trim().is_empty() => Ok(None),
        Some(Value::String(value)) => Ok(Some(Zeroizing::new(value.trim().to_string()))),
        Some(_) => Err(format!("{name}: expected a string")),
    }
}

/// Reads the optional `replace_existing` opt-in that allows overwriting a sealed secret.
fn replace_existing_flag(inputs: &BTreeMap<String, Value>) -> Result<bool, String> {
    optional_bool(inputs, "replace_existing", false)
}

fn optional_prefix(
    inputs: &BTreeMap<String, Value>,
    name: &str,
    fallback: &str,
) -> Result<String, String> {
    match optional_string(inputs, name)? {
        Some(value) => validate_owned_prefix(&value),
        None => Ok(fallback.to_string()),
    }
}

/// Validates a Wrath owned prefix such as `/ha` or `/homekit/upstairs`.
pub fn validate_owned_prefix(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if !value.starts_with('/') {
        return Err("owned_prefix: must start with '/'".to_string());
    }
    if value == "/" || value.ends_with('/') {
        return Err("owned_prefix: must be a non-root path without a trailing '/'".to_string());
    }
    if value.contains("//") {
        return Err("owned_prefix: must not contain empty segments".to_string());
    }
    if value.len() > 128 {
        return Err("owned_prefix: must be at most 128 characters".to_string());
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("owned_prefix: must not contain whitespace or control characters".to_string());
    }
    let segments: Vec<&str> = value.trim_start_matches('/').split('/').collect();
    if segments.is_empty() || segments.len() > 8 {
        return Err("owned_prefix: must have between 1 and 8 segments".to_string());
    }
    for segment in segments {
        if segment.is_empty() || segment == "." || segment == ".." || segment.len() > 64 {
            return Err(
                "owned_prefix: each segment must be 1-64 characters and not '.' or '..'"
                    .to_string(),
            );
        }
        if !segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!(
                "owned_prefix: segment '{segment}' must be alphanumeric, '-', '_' or '.'"
            ));
        }
    }
    Ok(value.to_string())
}

/// Validates a `ws://` / `wss://` endpoint, refusing embedded credentials, cloud-metadata
/// targets and (unless explicitly allowed) non-local hosts.
///
/// - `ws://` is only accepted for a host inside `allowed_cidrs`.
/// - `wss://` to a host outside `allowed_cidrs` requires `allow_remote_tls` (an explicit
///   operator opt-in recorded as `egress: internet` in the flow's `config_summary`).
/// - Neither scheme may target a cloud metadata endpoint.
pub fn validate_ws_url(
    raw: &str,
    allowed_cidrs: &[String],
    field_name: &str,
    allow_remote_tls: bool,
) -> Result<Url, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(format!("{field_name}: must not be empty"));
    }
    if value.len() > MAX_URL_CHARS {
        return Err(format!(
            "{field_name}: must be at most {MAX_URL_CHARS} characters"
        ));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "{field_name}: must not contain whitespace or control characters"
        ));
    }
    let url = Url::parse(value).map_err(|err| format!("{field_name}: invalid URL ({err})"))?;
    match url.scheme() {
        "ws" | "wss" => {}
        other => {
            return Err(format!(
                "{field_name}: scheme '{other}' is not supported; use ws or wss"
            ))
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{field_name}: must not embed userinfo credentials"));
    }
    if url.query().is_some() {
        return Err(format!("{field_name}: must not contain a query string"));
    }
    if url.fragment().is_some() {
        return Err(format!("{field_name}: must not contain a fragment"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| format!("{field_name}: is missing a host"))?;
    if is_metadata_host(host) {
        return Err(format!(
            "{field_name}: cloud metadata endpoints are never a valid target"
        ));
    }
    if url_host_is_local(&url, allowed_cidrs) {
        return Ok(url);
    }
    match url.scheme() {
        "ws" => Err(format!(
            "{field_name}: cleartext ws:// is only allowed for local hosts; use wss:// for '{host}'"
        )),
        _ if !allow_remote_tls => Err(format!(
            "{field_name}: remote wss:// requires allow_remote_tls: true for '{host}'"
        )),
        _ => Ok(url),
    }
}

/// Returns `true` when the URL host is `localhost`, a `.local` name, a single-label mDNS name or
/// an IP inside `allowed_cidrs`.
fn url_host_is_local(url: &Url, allowed_cidrs: &[String]) -> bool {
    url.host_str()
        .is_some_and(|host| host_is_local(host, allowed_cidrs))
}

/// Returns `true` when `host` names a cloud metadata service.
///
/// Covers the well-known IPv4/IPv6 link-local APIs, the Alibaba metadata IP and the standard
/// DNS names, so neither `ws://` nor `wss://` can ever be pointed at instance credentials.
/// An IPv4-mapped IPv6 address (`::ffff:169.254.169.254`) is canonicalized first, so it cannot
/// smuggle a blocked IPv4 target past the check.
pub fn is_metadata_host(host: &str) -> bool {
    let bare = host.trim().trim_matches(['[', ']']);
    let lower = bare.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "metadata" | "metadata.google.internal" | "metadata.goog" | "instance-data"
    ) {
        return true;
    }
    let Ok(ip) = bare.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => is_metadata_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_metadata_v4(v4);
            }
            let segments = v6.segments();
            // fe80::/10 link-local and fd00:ec2::254 (AWS IPv6 IMDS).
            (segments[0] & 0xffc0) == 0xfe80
                || v6
                    == "fd00:ec2::254"
                        .parse::<std::net::Ipv6Addr>()
                        .expect("static IPv6 valid")
        }
    }
}

/// Returns `true` for an IPv4 link-local or Alibaba metadata address.
fn is_metadata_v4(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    // 169.254.0.0/16 link-local (AWS/GCP/Azure IMDS) and 100.100.100.200 (Alibaba).
    (octets[0] == 169 && octets[1] == 254) || v4 == std::net::Ipv4Addr::new(100, 100, 100, 200)
}

/// Validates a LAN host: a strictly local IP address, `localhost`, a `.local` name or a
/// single-label mDNS hostname. Cloud metadata targets are always refused.
pub fn validate_local_host(
    raw: &str,
    allowed_cidrs: &[String],
    field_name: &str,
) -> Result<(), String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(format!("{field_name}: must not be empty"));
    }
    if value.len() > MAX_HOST_CHARS {
        return Err(format!(
            "{field_name}: must be at most {MAX_HOST_CHARS} characters"
        ));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "{field_name}: must not contain whitespace or control characters"
        ));
    }
    let host = LocalHost::parse(value)
        .ok_or_else(|| format!("{field_name}: must be a bare host without scheme, port or path"))?;
    if is_metadata_host(value) {
        return Err(format!(
            "{field_name}: cloud metadata endpoints are never a valid target"
        ));
    }
    if !host.is_local(allowed_cidrs) {
        return Err(format!(
            "{field_name}: '{value}' is not a local address, localhost or a .local name"
        ));
    }
    Ok(())
}

enum LocalHost<'a> {
    Ip(IpAddr),
    Dns(&'a str),
}

impl<'a> LocalHost<'a> {
    fn parse(host: &'a str) -> Option<Self> {
        if let Some(bare) = host.strip_prefix('[') {
            let v6 = bare.strip_suffix(']')?.parse().ok()?;
            return Some(Self::Ip(IpAddr::V6(v6)));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(Self::Ip(ip));
        }
        let valid_label = |label: &str| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        host.split('.').all(valid_label).then_some(Self::Dns(host))
    }

    fn is_local(&self, allowed_cidrs: &[String]) -> bool {
        match self {
            Self::Ip(ip) => ip_in_cidrs(*ip, allowed_cidrs),
            Self::Dns(name) => match name.rsplit_once('.') {
                Some((_, suffix)) => suffix.eq_ignore_ascii_case("local"),
                None => !name.bytes().all(|b| b.is_ascii_digit()),
            },
        }
    }
}

fn host_is_local(host: &str, allowed_cidrs: &[String]) -> bool {
    !is_metadata_host(host)
        && LocalHost::parse(host).is_some_and(|host| host.is_local(allowed_cidrs))
}

/// Validates a PEM document that will pin TLS trust or be sealed as a radio key.
pub fn validate_pem(field_name: &str, raw: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err(format!("{field_name}: must not be empty"));
    }
    if raw.len() > MAX_PEM_BYTES {
        return Err(format!(
            "{field_name}: must be at most {MAX_PEM_BYTES} bytes"
        ));
    }
    if !raw.contains("-----BEGIN CERTIFICATE-----") {
        return Err(format!(
            "{field_name}: must contain a '-----BEGIN CERTIFICATE-----' block"
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(format!("{field_name}: contains control characters"));
    }
    Ok(())
}

/// Validates a serial device path.
///
/// Accepts only the four supported shapes and nothing else: `/dev/tty<alnum._->`,
/// `/dev/cu.<alnum._->`, `/dev/serial/by-id/<alnum._->` and `/dev/serial/by-path/<alnum._->`.
/// A bare `/dev/tty`, any `..`, a trailing/extra slash and a control character are all refused.
pub fn validate_serial_port(raw: &str) -> Result<(), String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("serial_port: must not be empty".to_string());
    }
    if value.len() > MAX_SERIAL_PATH_CHARS {
        return Err(format!(
            "serial_port: must be at most {MAX_SERIAL_PATH_CHARS} characters"
        ));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("serial_port: must not contain whitespace or control characters".to_string());
    }
    if value.contains("..") {
        return Err("serial_port: must not contain '..'".to_string());
    }

    let name_ok = |name: &str| {
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };

    let valid = value.strip_prefix("/dev/tty").is_some_and(name_ok)
        || value.strip_prefix("/dev/cu.").is_some_and(name_ok)
        || value
            .strip_prefix("/dev/serial/by-id/")
            .is_some_and(name_ok)
        || value
            .strip_prefix("/dev/serial/by-path/")
            .is_some_and(name_ok);

    if !valid {
        return Err(
            "serial_port: must be /dev/tty<name>, /dev/cu.<name>, /dev/serial/by-id/<name> or \
             /dev/serial/by-path/<name>"
                .to_string(),
        );
    }
    Ok(())
}

/// Validates a Home Assistant / MQTT credential: non-empty, bounded, no control characters.
pub fn validate_token(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("secret: must not be empty".to_string());
    }
    if raw.len() > MAX_TOKEN_BYTES {
        return Err(format!("secret: must be at most {MAX_TOKEN_BYTES} bytes"));
    }
    if raw.chars().any(char::is_control) {
        return Err("secret: must not contain control characters".to_string());
    }
    Ok(())
}

/// Validates an eight-digit `XXX-XX-XXX` HAP setup code and refuses documented sample codes.
pub fn validate_setup_code(raw: &str) -> Result<(), String> {
    let value = raw.trim();
    if value.len() != 10 {
        return Err("setup_code: expected exactly XXX-XX-XXX".to_string());
    }
    let bytes = value.as_bytes();
    if bytes[3] != b'-' || bytes[6] != b'-' {
        return Err("setup_code: expected dashes in XXX-XX-XXX".to_string());
    }
    if !bytes
        .iter()
        .enumerate()
        .all(|(index, byte)| index == 3 || index == 6 || byte.is_ascii_digit())
    {
        return Err("setup_code: only digits and dashes are allowed".to_string());
    }
    if PROHIBITED_SETUP_CODES.contains(&value) {
        return Err(
            "setup_code: this code is a documented sample value and must not be used".to_string(),
        );
    }
    let digits: String = value.chars().filter(char::is_ascii_digit).collect();
    let first = digits.as_bytes()[0];
    if digits.as_bytes().iter().all(|digit| *digit == first) {
        return Err("setup_code: trivially repeated codes are refused".to_string());
    }
    Ok(())
}

/// Whether `code` (as `XXX-XX-XXX`) is one no accessory has: a sample code from the HomeKit
/// documentation, or one digit repeated.
pub fn is_sample_setup_code(code: &str) -> bool {
    let digits: Vec<u8> = code.bytes().filter(u8::is_ascii_digit).collect();
    PROHIBITED_SETUP_CODES.contains(&code) || digits.first().is_some_and(|first| digits.iter().all(|d| d == first))
}

/// Validates printable ASCII text of bounded length.
pub fn validate_printable_ascii(
    field_name: &str,
    value: &str,
    max_len: usize,
) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{field_name}: must not be empty"));
    }
    if value.len() > max_len {
        return Err(format!(
            "{field_name}: must be at most {max_len} characters"
        ));
    }
    if !value.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        return Err(format!("{field_name}: must be printable ASCII"));
    }
    Ok(())
}

fn parse_socket_addr(raw: &str) -> Result<std::net::SocketAddr, String> {
    raw.trim()
        .parse::<std::net::SocketAddr>()
        .map_err(|_| format!("target: '{raw}' is not an ip:port socket address"))
}

/// Strictly decodes a canonical base64 string that must carry exactly 32 bytes.
pub fn decode_base64_32(raw: &str) -> Result<[u8; 32], String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("encryption_key: must not be empty".to_string());
    }
    if value.len() > 48 {
        return Err("encryption_key: must be at most 48 base64 characters".to_string());
    }
    let body = value.trim_end_matches('=');
    let padding = value.len() - body.len();
    if padding > 2 {
        return Err("encryption_key: invalid base64 padding".to_string());
    }
    let mut out = Vec::with_capacity(32);
    let mut accumulator: u32 = 0;
    let mut bits: u32 = 0;
    for byte in body.bytes() {
        let sextet = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("encryption_key: invalid base64 character".to_string()),
        };
        accumulator = (accumulator << 6) | u32::from(sextet);
        bits += 6;
        while bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1u32 << bits).wrapping_sub(1);
        }
    }
    if bits > 0 && accumulator != 0 {
        return Err("encryption_key: non-canonical base64 padding bits".to_string());
    }
    if out.len() != 32 {
        return Err(format!(
            "encryption_key: must decode to 32 bytes, got {}",
            out.len()
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::Utc;
    use serde_json::json;
    use wrath_adapter_discovery::CatalogMatch;

    use super::*;

    fn payload(service_type: &str, adapter_id: &str) -> DiscoveryFoundPayload {
        DiscoveryFoundPayload {
            fingerprint: "fp-1".to_string(),
            transport: DiscoveryTransport::Mdns,
            scope: "local".to_string(),
            service_type: service_type.to_string(),
            instance_name: "device-1".to_string(),
            host: Some("device.local".to_string()),
            addresses: vec!["192.168.1.10".to_string()],
            port: Some(80),
            location: None,
            properties: BTreeMap::new(),
            ttl_secs: 120,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            expires_at: Utc::now(),
            matched_adapters: vec![CatalogMatch {
                adapter_id: adapter_id.to_string(),
                rule_name: "rule".to_string(),
                display_name: "Device".to_string(),
                third_party: false,
            }],
        }
    }

    fn registry() -> FlowRegistry {
        FlowRegistry::new(
            FlowsConfig::default(),
            None,
            Arc::new(RealHuePairer),
            Arc::new(RealLutronPairer),
        )
    }

    #[test]
    fn skips_our_homekit_bridge_but_not_a_namesake_accessory() {
        let mut found = payload("_hap._tcp.local.", "wrath-adapter-homekit-controller");
        found.instance_name = "Wrath Home".into();
        found.properties.insert("md".into(), "Other-Bridge".into());
        assert!(classify_candidate(&found).is_some());
        found.properties.insert("md".into(), "Wrath-Bridge".into());
        assert!(classify_candidate(&found).is_none());
        found.instance_name = "Renamed".into();
        found.properties.clear();
        found.properties.insert("MD".into(), "wrath-bridge".into());
        assert!(classify_candidate(&found).is_none());
    }

    #[test]
    fn classifies_every_builtin_service_type() {
        for (service, adapter, kind) in [
            (
                "_hue._tcp.local.",
                "wrath-adapter-hue",
                SetupFlowKind::PhilipsHue,
            ),
            (
                "_lutron._tcp.local.",
                "wrath-adapter-lutron",
                SetupFlowKind::LutronCaseta,
            ),
            (
                "_hap._tcp.local.",
                "wrath-adapter-homekit-controller",
                SetupFlowKind::HomeKitController,
            ),
            (
                "_home-assistant._tcp.local.",
                "wrath-adapter-ha-bridge",
                SetupFlowKind::HomeAssistantMirror,
            ),
            (
                "_esphomelib._tcp.local.",
                "wrath-adapter-esphome",
                SetupFlowKind::EsphomeNode,
            ),
            (
                "_matter-server._tcp.local.",
                "wrath-adapter-matter",
                SetupFlowKind::MatterSidecar,
            ),
            (
                "_mqtt._tcp.local.",
                "wrath-adapter-mqtt",
                SetupFlowKind::MqttBroker,
            ),
        ] {
            let candidate = classify_candidate(&payload(service, adapter)).expect("classified");
            assert_eq!(candidate.flow_kind, kind, "service {service}");
            assert!(
                candidate.unverified,
                "discovered candidates are always unverified"
            );
        }
    }

    #[test]
    fn operational_and_commissionable_matter_devices_are_not_offered_as_matter_sidecar() {
        for (service, instance, port) in [
            (
                "_matter._tcp.local.",
                "0123456789ABCDEF-00000000000000A1._matter._tcp.local",
                Some(5540),
            ),
            (
                "_matterc._udp.local.",
                "3840._matterc._udp.local",
                Some(5540),
            ),
            (
                "_matter._tcp.local.",
                "0123456789ABCDEF-00000000000000A1._matter._tcp.local",
                None,
            ),
        ] {
            let mut with_match = payload(service, "wrath-adapter-matter");
            with_match.instance_name = instance.to_string();
            with_match.port = port;
            assert!(
                classify_candidate(&with_match).is_none(),
                "{service} (port {port:?}) with catalog match must not be offered as MatterSidecar"
            );

            let mut without_match = with_match.clone();
            without_match.matched_adapters.clear();
            assert!(
                classify_candidate(&without_match).is_none(),
                "{service} (port {port:?}) without catalog match must not be offered as MatterSidecar"
            );
        }
    }

    #[test]
    fn hue_bridge_is_classified_from_ssdp_model_even_without_a_catalog_match() {
        let mut found = payload("ssdp", "wrath-adapter-discovery");
        found.matched_adapters.clear();
        found
            .properties
            .insert("modelName".to_string(), "IpBridge".to_string());
        let candidate = classify_candidate(&found).expect("classified");
        assert_eq!(candidate.flow_kind, SetupFlowKind::PhilipsHue);
        assert_eq!(
            candidate.suggested_endpoint.as_deref(),
            Some("https://192.168.1.10")
        );
    }

    #[test]
    fn candidates_reject_metadata_endpoints_and_bound_their_strings() {
        let mut found = payload("_home-assistant._tcp.local.", "wrath-adapter-ha-bridge");
        found.addresses = vec!["169.254.169.254".to_string()];
        found.host = Some("metadata.google.internal".to_string());
        found.instance_name = "x".repeat(400);
        found.matched_adapters[0].display_name = "y".repeat(400);
        let candidate = classify_candidate(&found).expect("still classified");
        assert!(candidate.suggested_endpoint.is_none());
        assert!(candidate.host.is_none());
        assert!(candidate.instance_name.len() <= MAX_INSTANCE_NAME_CHARS);
        assert!(candidate.display_name.len() <= MAX_DISPLAY_NAME_CHARS);

        let mut many = payload("_esphomelib._tcp.local.", "wrath-adapter-esphome");
        many.addresses = (0..32).map(|last| format!("192.168.1.{last}")).collect();
        let candidate = classify_candidate(&many).expect("classified");
        assert!(candidate.addresses.len() <= MAX_CANDIDATE_ADDRESSES);
    }

    #[test]
    fn unknown_service_is_not_a_candidate() {
        let mut found = payload("_printer._tcp.local.", "wrath-adapter-unknown");
        found.matched_adapters.clear();
        assert!(classify_candidate(&found).is_none());
    }

    #[test]
    fn websocket_urls_reject_userinfo_metadata_and_remote_cleartext() {
        let cidrs = default_local_cidrs();
        assert!(validate_ws_url(
            "ws://192.168.1.10:8123/api/websocket",
            &cidrs,
            "ws_url",
            false
        )
        .is_ok());
        // Remote TLS needs an explicit opt-in.
        assert!(validate_ws_url(
            "wss://ha.example.com/api/websocket",
            &cidrs,
            "ws_url",
            false
        )
        .is_err());
        assert!(
            validate_ws_url("wss://ha.example.com/api/websocket", &cidrs, "ws_url", true).is_ok()
        );
        assert!(validate_ws_url(
            "ws://user:pass@192.168.1.10/api/websocket",
            &cidrs,
            "ws_url",
            false
        )
        .is_err());
        assert!(
            validate_ws_url("ws://203.0.113.5/api/websocket", &cidrs, "ws_url", false).is_err()
        );
        assert!(
            validate_ws_url("http://192.168.1.10/api/websocket", &cidrs, "ws_url", false).is_err()
        );
        assert!(validate_ws_url(
            "ws://192.168.1.10/api/websocket?token=1",
            &cidrs,
            "ws_url",
            false
        )
        .is_err());

        // Cloud metadata is refused for both schemes, even with the remote TLS opt-in.
        for url in [
            "ws://169.254.169.254/latest/meta-data",
            "wss://169.254.169.254/latest/meta-data",
            "ws://metadata.google.internal/computeMetadata/v1",
            "wss://metadata/computeMetadata/v1",
            "wss://100.100.100.200/latest/meta-data",
            "wss://[fd00:ec2::254]/latest/meta-data",
            "wss://[fe80::1]/api/websocket",
            // An IPv4-mapped IPv6 address must not smuggle a blocked IPv4 target past the
            // check, with or without the remote TLS opt-in.
            "wss://[::ffff:169.254.169.254]/api/websocket",
            "ws://[::ffff:169.254.169.254]/api/websocket",
            "wss://[::ffff:100.100.100.200]/latest/meta-data",
            // Instance-data is the legacy metadata alias.
            "ws://instance-data/api/websocket",
            "wss://instance-data/api/websocket",
        ] {
            assert!(
                validate_ws_url(url, &cidrs, "ws_url", true).is_err(),
                "{url} must be refused"
            );
        }
    }

    #[test]
    fn serial_paths_reject_traversal_and_foreign_devices() {
        assert!(validate_serial_port("/dev/ttyUSB0").is_ok());
        assert!(validate_serial_port("/dev/cu.usbserial-1").is_ok());
        assert!(validate_serial_port("/dev/serial/by-id/plm").is_ok());
        assert!(validate_serial_port("/dev/serial/by-path/pci-1").is_ok());
        for bad in [
            "/dev/tty../../etc/passwd",
            "/etc/passwd",
            "/dev/tty USB0",
            "/dev/tty",
            "/dev/tty/",
            "/dev/tty/..",
            "/dev/serial/",
            "/dev/serial/by-id/",
            "/dev/serial/by-id/../../etc/passwd",
            "/dev/ttyUSB0/extra",
        ] {
            assert!(validate_serial_port(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn setup_codes_reject_samples_and_accept_a_random_code() {
        for bad in [
            "000-00-000",
            "123-45-678",
            "031-45-154",
            "999-99-999",
            "12-345-678",
        ] {
            assert!(validate_setup_code(bad).is_err(), "{bad} must be rejected");
        }
        assert!(validate_setup_code("482-19-736").is_ok());
    }

    #[test]
    fn owned_prefixes_are_strictly_local_wrath_paths() {
        assert!(validate_owned_prefix("/ha").is_ok());
        assert!(validate_owned_prefix("/homekit/upstairs").is_ok());
        for bad in ["ha", "/", "/ha/", "/ha/../etc", "/ha x", "//ha"] {
            assert!(
                validate_owned_prefix(bad).is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn base64_noise_psk_must_decode_to_32_bytes() {
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let mut expected = [0u8; 32];
        for (index, byte) in expected.iter_mut().enumerate() {
            *byte = index as u8;
        }
        assert_eq!(decode_base64_32(key).expect("valid"), expected);
        assert!(decode_base64_32("AAAA").is_err());
        assert!(decode_base64_32("not base64 at all!!").is_err());
    }

    #[test]
    fn secret_sealing_fails_closed_without_a_vault() {
        let error = seal_secret(
            &None,
            HUE_ADAPTER_ID,
            HUE_APPLICATION_KEY_SECRET_NAME,
            vec!["198.51.100.4".to_string()],
            SecretKind::StaticToken,
            Zeroizing::new("must-not-leak".to_string()),
            false,
        )
        .expect_err("must fail closed");
        assert_eq!(error, VAULT_UNAVAILABLE);
        assert!(!error.contains("must-not-leak"));
    }

    #[test]
    fn vault_handles_use_the_secret_scheme_only() {
        assert_eq!(
            vault_handle(HUE_ADAPTER_ID, HUE_APPLICATION_KEY_SECRET_NAME),
            "secret://adapters/hue/application_key"
        );
    }

    #[test]
    fn instance_secret_names_are_valid_and_distinct_per_instance() {
        let a = instance_secret_name(
            ESPHOME_SECRET_PREFIX,
            "192-168-1-24-6053",
            ESPHOME_ENCRYPTION_KEY_SECRET_NAME,
        );
        let b = instance_secret_name(
            ESPHOME_SECRET_PREFIX,
            "192-168-1-25-6053",
            ESPHOME_ENCRYPTION_KEY_SECRET_NAME,
        );
        assert_ne!(a, b);
        assert_eq!(a, "esphome.192-168-1-24-6053.encryption_key");
        assert!(is_valid_secret_name(&a) && is_valid_secret_name(&b));

        // A hostile label is slugified, never copied verbatim into a secret name.
        let hostile = instance_secret_name(
            HUE_SECRET_PREFIX,
            "../../etc/passwd",
            HUE_CLIENT_KEY_SECRET_NAME,
        );
        assert!(is_valid_secret_name(&hostile), "{hostile}");
        assert!(!hostile.contains('/'));

        // Even an absurd label stays inside the vault's 128-byte bound.
        let long = instance_secret_name(
            LUTRON_SECRET_PREFIX,
            &"z".repeat(400),
            LUTRON_CLIENT_CERT_SECRET_NAME,
        );
        assert!(is_valid_secret_name(&long), "{long}");
    }

    #[test]
    fn parse_vault_handle_round_trips_a_canonical_handle() {
        let handle = vault_handle(HA_BRIDGE_ADAPTER_ID, "ha.node-1.access_token");
        let (principal, name) = parse_vault_handle(&handle).expect("valid handle");
        assert_eq!(principal.as_str(), HA_BRIDGE_ADAPTER_ID);
        assert_eq!(name, "ha.node-1.access_token");
        for bad in [
            "ha.node-1.access_token",
            "secret://",
            "secret://x/",
            "secret://x/bad name",
        ] {
            assert!(parse_vault_handle(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn starting_requires_a_kind_or_a_candidate() {
        let mut registry = registry();
        let response = registry.start(&PrincipalId::root(), &SetupFlowStartRequest::default());
        assert!(response.snapshot.is_none());
        assert!(response
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("flow_kind_required"));
    }

    #[test]
    fn active_flow_cap_is_enforced() {
        let mut registry = FlowRegistry::new(
            FlowsConfig {
                max_active_flows: 1,
                ..FlowsConfig::default()
            },
            None,
            Arc::new(RealHuePairer),
            Arc::new(RealLutronPairer),
        );
        let start = SetupFlowStartRequest {
            flow_kind: Some(SetupFlowKind::InsteonPlm),
            ..SetupFlowStartRequest::default()
        };
        let caller = PrincipalId::root();
        assert!(registry.start(&caller, &start).snapshot.is_some());
        let second = registry.start(&caller, &start);
        assert!(second
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("too_many_active_flows"));
    }

    #[test]
    fn per_principal_quota_and_ownership_are_enforced() {
        let mut registry = registry();
        let caller = PrincipalId::new("/users/alice").expect("principal");
        let other = PrincipalId::new("/users/bob").expect("principal");
        let start = SetupFlowStartRequest {
            flow_kind: Some(SetupFlowKind::InsteonPlm),
            ..SetupFlowStartRequest::default()
        };

        let first = registry.start(&caller, &start).snapshot.expect("started");
        for _ in 1..MAX_ACTIVE_FLOWS_PER_PRINCIPAL {
            assert!(registry.start(&caller, &start).snapshot.is_some());
        }
        let over = registry.start(&caller, &start);
        assert!(over
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("too_many_active_flows"));

        // Another principal neither sees, steps nor cancels the first flow.
        assert!(registry
            .list(&other, &SetupFlowListRequest::default())
            .active_flows
            .is_empty());
        assert_eq!(
            registry
                .list(&caller, &SetupFlowListRequest::default())
                .active_flows
                .len(),
            MAX_ACTIVE_FLOWS_PER_PRINCIPAL
        );

        let step = SetupFlowStepRequest {
            flow_id: first.flow_id.clone(),
            action: StepAction::Submit,
            inputs: BTreeMap::from([("serial_port".to_string(), json!("/dev/ttyUSB0"))]),
        };
        let denied = registry.begin_step(&other, &step);
        assert_eq!(denied.error.as_deref(), Some(FLOW_FORBIDDEN));

        let cancel = SetupFlowStepRequest {
            flow_id: first.flow_id.clone(),
            action: StepAction::Cancel,
            inputs: BTreeMap::new(),
        };
        let denied = registry.begin_step(&other, &cancel);
        assert_eq!(denied.error.as_deref(), Some(FLOW_FORBIDDEN));

        // root may drive any flow.
        assert!(registry
            .begin_step(&PrincipalId::root(), &step)
            .snapshot
            .is_some());
    }

    #[test]
    fn cancelling_a_terminal_flow_is_rejected() {
        let mut registry = registry();
        let caller = PrincipalId::root();
        let start = SetupFlowStartRequest {
            flow_kind: Some(SetupFlowKind::InsteonPlm),
            ..SetupFlowStartRequest::default()
        };
        let flow = registry.start(&caller, &start).snapshot.expect("started");
        let cancel = SetupFlowStepRequest {
            flow_id: flow.flow_id.clone(),
            action: StepAction::Cancel,
            inputs: BTreeMap::new(),
        };
        assert!(registry.begin_step(&caller, &cancel).snapshot.is_some());
        let again = registry.begin_step(&caller, &cancel);
        assert!(again
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("flow_already_terminal"));
    }

    #[test]
    fn step_request_debug_never_prints_inputs() {
        let request = SetupFlowStepRequest {
            flow_id: "f".to_string(),
            action: StepAction::Submit,
            inputs: BTreeMap::from([("token".to_string(), json!("leaky"))]),
        };
        let rendered = format!("{request:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("leaky"));
    }

    // -- Hardening regressions ---------------------------------------------------------------

    fn registry_with_vault(vault: Arc<VaultStore>) -> FlowRegistry {
        FlowRegistry::new(
            FlowsConfig::default(),
            Some(vault),
            Arc::new(RealHuePairer),
            Arc::new(RealLutronPairer),
        )
    }

    fn seed_secret(store: &VaultStore, adapter: &str, name: &str, value: &str) {
        store
            .put(SecretEntry::new(
                PrincipalId::new(adapter).expect("adapter principal"),
                name,
                vec!["127.0.0.1".to_string()],
                SecretKind::StaticToken,
                SecretValue::from_utf8(value),
                None,
            ))
            .expect("seed secret");
    }

    fn step(flow_id: &str, inputs: BTreeMap<String, Value>) -> SetupFlowStepRequest {
        SetupFlowStepRequest {
            flow_id: flow_id.to_string(),
            action: StepAction::Submit,
            inputs,
        }
    }

    fn cancel_step(flow_id: &str) -> SetupFlowStepRequest {
        SetupFlowStepRequest {
            flow_id: flow_id.to_string(),
            action: StepAction::Cancel,
            inputs: BTreeMap::new(),
        }
    }

    fn start_of(registry: &mut FlowRegistry, kind: SetupFlowKind) -> String {
        let request = SetupFlowStartRequest {
            flow_kind: Some(kind),
            ..SetupFlowStartRequest::default()
        };
        registry
            .start(&PrincipalId::root(), &request)
            .snapshot
            .expect("flow started")
            .flow_id
    }

    const MOCK_CA_PEM: &str =
        "-----BEGIN CERTIFICATE-----\nMOCK-BRIDGE-CA\n-----END CERTIFICATE-----\n";

    #[test]
    fn local_hosts_accept_ipv6_but_reject_ports_bad_brackets_and_metadata() {
        let cidrs = default_local_cidrs();
        for host in [
            "[::1]",
            "::1",
            "fd12:3456::1",
            "[fc00::2]",
            "192.168.1.2",
            "node.local",
            "node",
        ] {
            assert!(validate_local_host(host, &cidrs, "host").is_ok(), "{host}");
        }
        for host in [
            "[::1]:80",
            "[::1",
            "::1]",
            "[localhost]",
            "[127.0.0.1]",
            "node:80",
            "node..local",
            "https://node",
            "2001:db8::1",
            "[fd00:ec2::254]",
            "::ffff:169.254.169.254",
        ] {
            assert!(validate_local_host(host, &cidrs, "host").is_err(), "{host}");
        }
        assert!(validate_local_host("[::1]", &[], "host").is_err());
    }

    #[test]
    fn ipv4_mapped_ipv6_and_instance_data_are_metadata_hosts() {
        for host in [
            "[::ffff:169.254.169.254]",
            "::ffff:169.254.169.254",
            "[::ffff:100.100.100.200]",
            "instance-data",
            "INSTANCE-DATA",
        ] {
            assert!(is_metadata_host(host), "{host} must be a metadata host");
        }
        // A mapped private address is not metadata.
        assert!(!is_metadata_host("::ffff:192.168.1.10"));
    }

    /// S1-13: a hard step failure must always release the held Lutron CA (and stop signal).
    #[test]
    fn a_failed_step_always_releases_the_held_bridge_ca() {
        let mut registry = registry();
        let caller = PrincipalId::root();
        let flow_id = start_of(&mut registry, SetupFlowKind::LutronCaseta);

        let response = registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([
                    ("host".to_string(), json!("192.168.1.40")),
                    ("lap_ca_pem".to_string(), json!(MOCK_CA_PEM)),
                ]),
            ),
        );
        assert_eq!(
            response.snapshot.expect("snapshot").status,
            SetupFlowStatus::AwaitingInput
        );
        assert!(matches!(
            registry.flows[&flow_id].phase,
            FlowPhase::Pairing {
                lap_ca_pem: Some(_),
                stage: PairingStage::AwaitingButton { .. },
                ..
            }
        ));

        // No vault is configured and Lutron step 2 seals three secrets: it fails closed.
        let response = registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([("confirm_button_press".to_string(), json!(true))]),
            ),
        );
        let snapshot = response.snapshot.expect("snapshot");
        assert_eq!(snapshot.status, SetupFlowStatus::Failed);
        assert_eq!(snapshot.error.as_deref(), Some(VAULT_UNAVAILABLE));

        assert!(snapshot.fields.is_empty());
        assert!(matches!(
            registry.flows[&flow_id].phase,
            FlowPhase::Failed { .. }
        ));
    }

    #[test]
    fn leaving_pairing_drops_the_pin_and_closes_the_stop_channel() {
        for status in [
            SetupFlowStatus::Completed,
            SetupFlowStatus::Failed,
            SetupFlowStatus::Cancelled,
            SetupFlowStatus::AwaitingInput,
        ] {
            let mut registry = registry_with_vault(Arc::new(VaultStore::in_memory()));
            let caller = PrincipalId::root();
            let id = start_of(&mut registry, SetupFlowKind::LutronCaseta);
            registry.begin_step(
                &caller,
                &step(
                    &id,
                    BTreeMap::from([
                        ("host".to_string(), json!("192.168.1.40")),
                        ("lap_ca_pem".to_string(), json!(MOCK_CA_PEM)),
                    ]),
                ),
            );
            let invocation = registry
                .begin_step(
                    &caller,
                    &step(
                        &id,
                        BTreeMap::from([("confirm_button_press".to_string(), json!(true))]),
                    ),
                )
                .pairing
                .expect("pairing");
            assert!(matches!(
                registry.flows[&id].phase,
                FlowPhase::Pairing {
                    lap_ca_pem: Some(_),
                    stage: PairingStage::Running,
                    ..
                }
            ));
            let response = match status {
                SetupFlowStatus::Completed => registry.complete_pairing(
                    &id,
                    PairingOutcome::Lutron(Ok(LutronPairingBundle {
                        bridge_ca_pem: MOCK_CA_PEM.as_bytes().to_vec(),
                        client_cert_pem: MOCK_CA_PEM.as_bytes().to_vec(),
                        client_key_pem: MOCK_CA_PEM.as_bytes().to_vec(),
                    })),
                ),
                SetupFlowStatus::Failed => registry.complete_pairing(
                    &id,
                    PairingOutcome::Lutron(Err("pairing failed".to_string())),
                ),
                SetupFlowStatus::Cancelled => registry.begin_step(&caller, &cancel_step(&id)),
                SetupFlowStatus::AwaitingInput => registry.abort_pairing(&id),
                _ => unreachable!(),
            };
            let snapshot = response.snapshot.expect("snapshot");
            assert_eq!(snapshot.status, status);
            assert!(!matches!(
                registry.flows[&id].phase,
                FlowPhase::Pairing { .. }
            ));
            assert!(invocation.cancel_rx.has_changed().is_err());
            assert_eq!(
                *invocation.cancel_rx.borrow(),
                status == SetupFlowStatus::Cancelled
            );
            if status == SetupFlowStatus::AwaitingInput {
                assert_eq!(snapshot.step_id, "configure_bridge");
            } else {
                assert!(snapshot.fields.is_empty());
            }
        }
    }

    /// S1-20: a handle scoped to another adapter is a retryable, non-probing error.
    #[test]
    fn a_cross_scope_pre_sealed_handle_is_retryable_and_never_recorded() {
        let store = Arc::new(VaultStore::in_memory());
        seed_secret(
            &store,
            HUE_ADAPTER_ID,
            "hue.bridge-1.application_key",
            "hue-issued-key",
        );
        let mut registry = registry_with_vault(Arc::clone(&store));
        let caller = PrincipalId::root();
        let flow_id = start_of(&mut registry, SetupFlowKind::MqttBroker);
        registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([("host".to_string(), json!("192.168.1.60"))]),
            ),
        );

        // A Hue handle has no business inside an MQTT flow.
        let response = registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([
                    ("username".to_string(), json!("broker-user")),
                    (
                        "password_handle".to_string(),
                        json!("secret://adapters/hue/hue.bridge-1.application_key"),
                    ),
                ]),
            ),
        );
        let snapshot = response.snapshot.expect("snapshot");
        assert_eq!(
            snapshot.status,
            SetupFlowStatus::AwaitingInput,
            "a foreign handle must never fail the flow"
        );
        assert_eq!(snapshot.error.as_deref(), Some(INVALID_SECRET_HANDLE));
        assert!(snapshot.vault_handles.is_empty());

        // A handle inside the right scope but outside this flow's prefix is equally refused.
        seed_secret(&store, MQTT_ADAPTER_ID, "other.instance.password", "other");
        let response = registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([
                    ("username".to_string(), json!("broker-user")),
                    (
                        "password_handle".to_string(),
                        json!("secret://adapters/mqtt/other.instance.password"),
                    ),
                ]),
            ),
        );
        let snapshot = response.snapshot.expect("snapshot");
        assert_eq!(snapshot.status, SetupFlowStatus::AwaitingInput);
        assert_eq!(snapshot.error.as_deref(), Some(INVALID_SECRET_HANDLE));

        // Even existing secrets in this adapter's scope are invisible to the wrong flow.
        for name in ["mqtt.other.password", "mqtt.192-168-1-60-1883.other"] {
            seed_secret(&store, MQTT_ADAPTER_ID, name, "other");
            let response = registry.begin_step(
                &caller,
                &step(
                    &flow_id,
                    BTreeMap::from([
                        ("username".to_string(), json!("broker-user")),
                        (
                            "password_handle".to_string(),
                            json!(vault_handle(MQTT_ADAPTER_ID, name)),
                        ),
                    ]),
                ),
            );
            let snapshot = response.snapshot.expect("snapshot");
            assert_eq!(snapshot.status, SetupFlowStatus::AwaitingInput);
            assert_eq!(snapshot.error.as_deref(), Some(INVALID_SECRET_HANDLE));
            assert!(snapshot.vault_handles.is_empty());
        }

        // A hand-typed value is equally recoverable, and the flow still completes afterwards.
        for bad in [
            "not-a-handle",
            "secret://adapters/mqtt/",
            "secret://adapters/mqtt/missing",
        ] {
            let response = registry.begin_step(
                &caller,
                &step(
                    &flow_id,
                    BTreeMap::from([
                        ("username".to_string(), json!("broker-user")),
                        ("password_handle".to_string(), json!(bad)),
                    ]),
                ),
            );
            let snapshot = response.snapshot.expect("snapshot");
            assert_eq!(snapshot.status, SetupFlowStatus::AwaitingInput, "{bad}");
            assert_eq!(
                snapshot.error.as_deref(),
                Some(INVALID_SECRET_HANDLE),
                "{bad}"
            );
        }

        seed_secret(
            &store,
            MQTT_ADAPTER_ID,
            "mqtt.192-168-1-60-1883.password",
            "broker-pass",
        );
        let snapshot = registry
            .begin_step(
                &caller,
                &step(
                    &flow_id,
                    BTreeMap::from([
                        ("username".to_string(), json!("broker-user")),
                        (
                            "password_handle".to_string(),
                            json!("secret://adapters/mqtt/mqtt.192-168-1-60-1883.password"),
                        ),
                    ]),
                ),
            )
            .snapshot
            .expect("snapshot");
        assert_eq!(snapshot.status, SetupFlowStatus::Completed);
        assert_eq!(
            snapshot.vault_handles,
            vec!["secret://adapters/mqtt/mqtt.192-168-1-60-1883.password".to_string()]
        );
    }

    /// S1-19: cancelling a pairing flow stops its ceremony, and a late result seals nothing.
    #[test]
    fn cancelling_a_pairing_flow_signals_its_ceremony_and_seals_nothing_late() {
        let store = Arc::new(VaultStore::in_memory());
        let mut registry = registry_with_vault(Arc::clone(&store));
        let caller = PrincipalId::root();
        let flow_id = start_of(&mut registry, SetupFlowKind::PhilipsHue);

        registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([("base_url".to_string(), json!("https://192.0.2.10"))]),
            ),
        );
        let response = registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([("confirm_link_button".to_string(), json!(true))]),
            ),
        );
        let invocation = response.pairing.expect("pairing invocation");
        assert!(!*invocation.cancel_rx.borrow());

        let snapshot = registry
            .begin_step(&caller, &cancel_step(&flow_id))
            .snapshot
            .expect("cancel snapshot");
        assert_eq!(snapshot.status, SetupFlowStatus::Cancelled);

        let fired = invocation.cancel_rx.has_changed().unwrap_or(true);
        assert!(
            fired && *invocation.cancel_rx.borrow(),
            "cancelling a pairing flow must stop its ceremony"
        );

        // A ceremony that still returns credentials after the cancel must seal none of them.
        let late = registry.complete_pairing(
            &flow_id,
            PairingOutcome::Hue(Ok(HueCredentials::new(
                "late-application-key",
                Some("late-client-key".to_string()),
            ))),
        );
        let late_snapshot = late.snapshot.as_ref().expect("snapshot");
        assert_eq!(late_snapshot.status, SetupFlowStatus::Cancelled);
        assert!(late_snapshot.vault_handles.is_empty());
        assert!(
            late.completed_fact().is_none(),
            "a cancelled flow must never emit setup.flow.completed@1"
        );

        let hue = PrincipalId::new(HUE_ADAPTER_ID).expect("principal");
        for suffix in ["application_key", "client_key"] {
            let name = instance_secret_name(HUE_SECRET_PREFIX, "192-0-2-10", suffix);
            assert!(
                store.get(&hue, &name).expect("vault read").is_none(),
                "{name} must not be sealed after a cancel"
            );
        }
    }

    /// S1-23: the overwrite check runs before the ceremony, not after a human pressed a button.
    #[test]
    fn hue_pairing_refuses_to_start_when_the_instance_is_already_sealed() {
        let store = Arc::new(VaultStore::in_memory());
        seed_secret(
            &store,
            HUE_ADAPTER_ID,
            "hue.192-168-1-20.application_key",
            "existing-key",
        );
        let mut registry = registry_with_vault(Arc::clone(&store));
        let caller = PrincipalId::root();
        let flow_id = start_of(&mut registry, SetupFlowKind::PhilipsHue);

        registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([("base_url".to_string(), json!("https://192.168.1.20"))]),
            ),
        );
        let response = registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([("confirm_link_button".to_string(), json!(true))]),
            ),
        );
        assert!(
            response.pairing.is_none(),
            "the ceremony must not start when it cannot seal its keys"
        );
        let snapshot = response.snapshot.expect("snapshot");
        assert_eq!(snapshot.status, SetupFlowStatus::AwaitingInput);
        assert_eq!(snapshot.error.as_deref(), Some(SECRET_ALREADY_EXISTS));

        // With the explicit opt-in the ceremony is allowed to run.
        let response = registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([
                    ("confirm_link_button".to_string(), json!(true)),
                    ("replace_existing".to_string(), json!(true)),
                ]),
            ),
        );
        assert!(response.pairing.is_some());
    }

    #[test]
    fn lutron_pairing_refuses_to_start_when_the_instance_is_already_sealed() {
        let store = Arc::new(VaultStore::in_memory());
        seed_secret(
            &store,
            LUTRON_ADAPTER_ID,
            "lutron.192-168-1-40.leap_client_key_pem",
            "existing-key",
        );
        let mut registry = registry_with_vault(Arc::clone(&store));
        let caller = PrincipalId::root();
        let flow_id = start_of(&mut registry, SetupFlowKind::LutronCaseta);
        registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([
                    ("host".to_string(), json!("192.168.1.40")),
                    ("lap_ca_pem".to_string(), json!(MOCK_CA_PEM)),
                ]),
            ),
        );

        let response = registry.begin_step(
            &caller,
            &step(
                &flow_id,
                BTreeMap::from([("confirm_button_press".to_string(), json!(true))]),
            ),
        );
        assert!(response.pairing.is_none());
        let snapshot = response.snapshot.expect("snapshot");
        assert_eq!(snapshot.status, SetupFlowStatus::AwaitingInput);
        assert_eq!(snapshot.error.as_deref(), Some(SECRET_ALREADY_EXISTS));
        assert!(matches!(
            registry.flows[&flow_id].phase,
            FlowPhase::Pairing {
                lap_ca_pem: Some(_),
                stage: PairingStage::AwaitingButton { .. },
                ..
            }
        ));
    }

    /// S1-23: a multi-secret ceremony never leaves half of its bundle behind.
    #[test]
    fn a_partial_hue_seal_rolls_back_the_keys_it_already_wrote() {
        let store = Arc::new(VaultStore::in_memory());
        // Only the client key exists, so the second seal of the ceremony fails.
        seed_secret(
            &store,
            HUE_ADAPTER_ID,
            "hue.192-0-2-10.client_key",
            "existing-client-key",
        );
        let mut registry = registry_with_vault(Arc::clone(&store));
        let flow_id = start_of(&mut registry, SetupFlowKind::PhilipsHue);
        let mut flow = registry.flows.remove(&flow_id).expect("flow");
        flow.config
            .insert("base_url".to_string(), json!("https://192.0.2.10"));
        flow.config
            .insert("replace_existing".to_string(), json!(false));

        let error = registry
            .complete_hue(
                &mut flow,
                &HueCredentials::new(
                    "issued-application-key",
                    Some("issued-client-key".to_string()),
                ),
            )
            .expect_err("the second seal must fail");
        assert_eq!(error, SECRET_ALREADY_EXISTS);
        assert!(flow.snapshot().vault_handles.is_empty());

        let hue = PrincipalId::new(HUE_ADAPTER_ID).expect("principal");
        assert!(
            store
                .get(&hue, "hue.192-0-2-10.application_key")
                .expect("vault read")
                .is_none(),
            "the key written before the failure must be rolled back"
        );
        assert!(
            store
                .get(&hue, "hue.192-0-2-10.client_key")
                .expect("vault read")
                .is_some(),
            "a pre-existing secret must survive the rollback"
        );
    }

    #[test]
    fn a_partial_lutron_seal_rolls_back_every_key_it_wrote() {
        let store = Arc::new(VaultStore::in_memory());
        seed_secret(
            &store,
            LUTRON_ADAPTER_ID,
            "lutron.192-168-1-40.leap_client_key_pem",
            "existing-key",
        );
        let mut registry = registry_with_vault(Arc::clone(&store));
        let flow_id = start_of(&mut registry, SetupFlowKind::LutronCaseta);
        let mut flow = registry.flows.remove(&flow_id).expect("flow");
        flow.config
            .insert("host".to_string(), json!("192.168.1.40"));
        flow.config
            .insert("replace_existing".to_string(), json!(false));

        let bundle = LutronPairingBundle {
            bridge_ca_pem: MOCK_CA_PEM.as_bytes().to_vec(),
            client_cert_pem: MOCK_CA_PEM.as_bytes().to_vec(),
            client_key_pem: MOCK_CA_PEM.as_bytes().to_vec(),
        };
        let error = registry
            .complete_lutron(&mut flow, &bundle)
            .expect_err("the third seal must fail");
        assert_eq!(error, SECRET_ALREADY_EXISTS);
        assert!(flow.snapshot().vault_handles.is_empty());

        let lutron = PrincipalId::new(LUTRON_ADAPTER_ID).expect("principal");
        for suffix in [LUTRON_CA_SECRET_NAME, LUTRON_CLIENT_CERT_SECRET_NAME] {
            let name = instance_secret_name(LUTRON_SECRET_PREFIX, "192-168-1-40", suffix);
            assert!(
                store.get(&lutron, &name).expect("vault read").is_none(),
                "{name} must be rolled back"
            );
        }
        assert!(store
            .get(&lutron, "lutron.192-168-1-40.leap_client_key_pem")
            .expect("vault read")
            .is_some());
    }

    /// S1-23: a pairing flow is bounded by its ceremony timeout, not by the registry TTL.
    #[test]
    fn an_actively_pairing_flow_is_exempt_from_ttl_eviction() {
        let mut registry = FlowRegistry::new(
            FlowsConfig {
                flow_ttl: Duration::from_secs(60),
                ..FlowsConfig::default()
            },
            None,
            Arc::new(RealHuePairer),
            Arc::new(RealLutronPairer),
        );
        let old_pairing = start_of(&mut registry, SetupFlowKind::InsteonPlm);
        let old_active = start_of(&mut registry, SetupFlowKind::InsteonPlm);
        {
            let flow = registry.flows.get_mut(&old_pairing).expect("flow");
            flow.phase = FlowPhase::Pairing {
                step_index: 2,
                cancel_tx: watch::channel(false).0,
                lap_ca_pem: None,
                stage: PairingStage::Running,
            };
            flow.created_at = Utc::now() - ChronoDuration::seconds(3600);
        }
        {
            let flow = registry.flows.get_mut(&old_active).expect("flow");
            flow.created_at = Utc::now() - ChronoDuration::seconds(3600);
        }

        registry.prune(Utc::now());
        assert!(
            registry.flows.contains_key(&old_pairing),
            "an in-flight pairing ceremony must not be evicted"
        );
        assert!(
            !registry.flows.contains_key(&old_active),
            "an idle flow still expires"
        );
    }

    /// S1-08: completion copy is accurate for a flow that sealed nothing.
    #[test]
    fn completion_copy_matches_whether_anything_was_sealed() {
        let mut registry = registry();
        let flow_id = start_of(&mut registry, SetupFlowKind::InsteonPlm);
        registry.begin_step(
            &PrincipalId::root(),
            &step(
                &flow_id,
                BTreeMap::from([("serial_port".to_string(), json!("/dev/ttyUSB0"))]),
            ),
        );
        let snapshot = registry
            .begin_step(
                &PrincipalId::root(),
                &step(
                    &flow_id,
                    BTreeMap::from([("confirm_connected".to_string(), json!(true))]),
                ),
            )
            .snapshot
            .expect("snapshot");
        assert_eq!(snapshot.status, SetupFlowStatus::Completed);
        assert!(snapshot.vault_handles.is_empty());
        assert!(
            snapshot.prompt.contains("no credentials required"),
            "prompt was: {}",
            snapshot.prompt
        );

        let sealed = ActiveFlow {
            flow_id: "sealed".to_string(),
            kind: SetupFlowKind::PhilipsHue,
            phase: FlowPhase::Completed {
                vault_handles: vec!["secret://adapters/hue/hue.x.application_key".to_string()],
            },
            owner: PrincipalId::root(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            config: BTreeMap::new(),
            defaults: BTreeMap::new(),
        };
        let prompt = sealed.snapshot().prompt;
        assert!(
            prompt.contains("sealed in the encrypted Vault"),
            "prompt was: {prompt}"
        );
    }
}
