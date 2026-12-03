//! Pure discovery surface for the OpenSprinkler adapter: an HTTP confirmation probe, its reply
//! parser, and the declarative fingerprints a host's passive discovery catalog can match.
//!
//! # No passive fingerprint is claimed
//!
//! [`MDNS_SERVICE_TYPES`] and [`SSDP_SERVICE_TYPES`] are deliberately empty, because no
//! OpenSprinkler announcement could be confirmed from a public source:
//!
//! - the vendor states that firmware 2.1.7 answered mDNS (a `xxxxxx.local` name built from the
//!   last six MAC digits) and that the feature "has subsequently been removed from 2.1.8"
//!   (<https://opensprinkler.com/forums/topic/hostname-in-os-3-0-ac-fw-2-1-8-ap-1-7-7/>);
//! - a later vendor answer says the firmware "does not support setting host name … This can be
//!   added by modifying the firmware code and using mDNS"
//!   (<https://opensprinkler.com/forums/topic/hostname/>), and the current manual instead
//!   describes a hostname that a *router* resolves, with an optional `.lan` suffix
//!   (<https://opensprinkler.github.io/OpenSprinkler-Firmware/2.2.1/221_7_manual/>);
//! - no SSDP/UPnP announcement was found for any OpenSprinkler firmware.
//!
//! A third-party ESP RainMaker fork advertises `_esp_local_ctrl._tcp`, but that is a generic
//! RainMaker service rather than an OpenSprinkler fingerprint, so claiming it would attribute
//! unrelated devices to this adapter. [`catalog_rules_json`] therefore emits an empty rule array
//! rather than a guess: a host that observes a candidate must confirm it with the probe below.
//!
//! # The confirmation probe
//!
//! An OpenSprinkler controller is identified by its own API, not by an announcement: [`probe_request`]
//! reads `/jc` and [`parse_probe_response`] requires the documented controller variables to be
//! present. An unauthenticated probe against a password-protected controller answers
//! `{"result":2}`, which is *not* a confirmation — any JSON API can answer that — so a probe needs
//! the device password to be conclusive. `crate::adapter::probe_controller` performs the
//! authenticated round trip.
//!
//! # Sources
//!
//! - OpenSprinkler firmware 2.2.1(4) API reference, section 2 (`/jc` variables) and section 0
//!   (authentication and result codes):
//!   <https://opensprinkler.github.io/OpenSprinkler-Firmware/2.2.1/221_4_api/>

use std::fmt;

use serde_json::Value;

use crate::opensprinkler::{self, RequestPurpose, WireRequest};

/// Adapter identifier used in discovery catalog rules.
pub const ADAPTER_ID: &str = "totem-adapter-irrigation";

/// mDNS service types attributed to this adapter.
///
/// Empty on purpose: see the module documentation for what was checked and why nothing is
/// claimed.
pub const MDNS_SERVICE_TYPES: &[&str] = &[];

/// SSDP service types attributed to this adapter.
///
/// Empty on purpose: no OpenSprinkler SSDP announcement could be confirmed from a public source.
pub const SSDP_SERVICE_TYPES: &[&str] = &[];

/// The endpoint the confirmation probe reads.
pub const PROBE_PATH: &str = opensprinkler::CONTROLLER_PATH;

/// Controller variables that, taken together, identify an OpenSprinkler `/jc` document.
///
/// A probe requires at least [`MIN_PROBE_KEYS`] of these to be present. They are the documented
/// variable names from the API reference, so a document that carries several of them is very
/// unlikely to come from anything else, and a document that carries none of them is never
/// attributed to this adapter.
pub const PROBE_KEYS: &[&str] = &[
    "devt", "nbrd", "en", "sn1", "rd", "rdst", "sbits", "ps", "lrun", "lupt", "wterr", "dname",
];

/// How many of [`PROBE_KEYS`] a document must carry to be attributed to this adapter.
pub const MIN_PROBE_KEYS: usize = 3;

/// Everything that can go wrong decoding a probe reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryError {
    /// The body was not a usable controller document.
    Document(opensprinkler::OsError),
    /// The body parsed, but did not look like an OpenSprinkler controller.
    Unrecognized,
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Document(err) => write!(f, "probe reply is not a controller document: {err}"),
            Self::Unrecognized => f.write_str(
                "probe reply carries too few OpenSprinkler controller variables to identify the device",
            ),
        }
    }
}

impl std::error::Error for DiscoveryError {}

impl From<opensprinkler::OsError> for DiscoveryError {
    fn from(err: opensprinkler::OsError) -> Self {
        Self::Document(err)
    }
}

/// What a successful probe learned about a controller.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProbedController {
    /// Sanitized device name, when the controller reported one.
    pub device_name: Option<String>,
    /// Number of 8-zone groups including the main controller.
    pub board_count: Option<u32>,
    /// Zones the controller's board count implies, when it reported one.
    pub implied_station_count: Option<u32>,
    /// Whether operation is enabled.
    pub enabled: Option<bool>,
    /// Whether a rain delay is in effect.
    pub rain_delay: Option<bool>,
    /// How many of [`PROBE_KEYS`] the document carried.
    pub matched_keys: usize,
}

/// The request a confirmation probe sends.
#[must_use]
pub fn probe_request() -> WireRequest {
    WireRequest {
        purpose: RequestPurpose::ControllerVariables,
        path: PROBE_PATH,
        params: Vec::new(),
    }
}

/// Counts how many documented controller variables a document carries.
#[must_use]
pub fn matched_probe_keys(document: &Value) -> usize {
    PROBE_KEYS
        .iter()
        .filter(|key| document.get(**key).is_some())
        .count()
}

/// Returns `true` when a parsed JSON document looks like an OpenSprinkler `/jc` reply.
///
/// A document that only carries a `result` code is never enough: an unauthorized reply is
/// indistinguishable from any other JSON API's refusal.
#[must_use]
pub fn looks_like_opensprinkler(document: &Value) -> bool {
    document.is_object() && matched_probe_keys(document) >= MIN_PROBE_KEYS
}

/// Decodes one probe reply.
///
/// # Errors
///
/// [`DiscoveryError::Document`] when the body is not a usable controller document (including an
/// unauthorized reply, which is a refusal rather than a confirmation), and
/// [`DiscoveryError::Unrecognized`] when it carries too few documented controller variables.
pub fn parse_probe_response(body: &[u8]) -> Result<ProbedController, DiscoveryError> {
    let document: Value = serde_json::from_slice(body).map_err(|_| {
        DiscoveryError::Document(opensprinkler::OsError::Malformed {
            detail: "body is not JSON",
        })
    })?;
    // A refusal (including an unauthorized one) is decoded first, so a caller can tell "this is
    // not an OpenSprinkler" apart from "this is one, and it wants a password".
    let doc = opensprinkler::parse_controller(body)?;
    let matched_keys = matched_probe_keys(&document);
    if matched_keys < MIN_PROBE_KEYS {
        return Err(DiscoveryError::Unrecognized);
    }
    let board_count = doc.board_count;
    Ok(ProbedController {
        device_name: doc.device_name,
        board_count,
        implied_station_count: board_count.map(|boards| boards.saturating_mul(8)),
        enabled: doc.enabled,
        rain_delay: doc.rain_delay,
        matched_keys,
    })
}

/// The declarative discovery catalog rules for this adapter, as JSON.
///
/// The shape matches `totem-adapter-discovery`'s `CatalogRule`, so a host can feed the string
/// straight into `DiscoveryCatalog::extend_from_json`. The array is empty because this adapter
/// claims no passive fingerprint; see the module documentation. A host that wants to find
/// controllers should probe candidate addresses with [`probe_request`] and
/// [`parse_probe_response`] instead.
#[must_use]
pub fn catalog_rules_json() -> String {
    let rules: Vec<Value> = MDNS_SERVICE_TYPES
        .iter()
        .map(|service_type| {
            serde_json::json!({
                "adapter_id": ADAPTER_ID,
                "rule_name": format!(
                    "mdns-{}",
                    service_type.trim_start_matches('_').split('.').next().unwrap_or("http")
                ),
                "display_name": "OpenSprinkler irrigation controller",
                "third_party": false,
                "transport": "mdns",
                "service_type": service_type.trim_end_matches(".local"),
            })
        })
        .collect();
    Value::Array(rules).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTROLLER: &str = r#"{"devt":1700000000,"nbrd":2,"en":1,"sn1":0,"rd":0,"rdst":0,
        "sbits":[0,0],"ps":[[0,0,0,0]],"lrun":[0,0,0,0],"lupt":1699000000,"wterr":0,
        "dname":"Garden"}"#;

    #[test]
    fn no_passive_fingerprint_is_claimed() {
        assert!(MDNS_SERVICE_TYPES.is_empty());
        assert!(SSDP_SERVICE_TYPES.is_empty());
        assert_eq!(catalog_rules_json(), "[]");
    }

    #[test]
    fn the_probe_reads_the_controller_variables() {
        let request = probe_request();
        assert_eq!(request.target(), "/jc");
        assert_eq!(request.purpose, RequestPurpose::ControllerVariables);
        assert_eq!(PROBE_PATH, "/jc");
    }

    #[test]
    fn a_controller_document_is_recognized() {
        let document: Value = serde_json::from_str(CONTROLLER).unwrap();
        assert!(looks_like_opensprinkler(&document));
        assert_eq!(matched_probe_keys(&document), PROBE_KEYS.len());

        let probed = parse_probe_response(CONTROLLER.as_bytes()).unwrap();
        assert_eq!(probed.device_name.as_deref(), Some("Garden"));
        assert_eq!(probed.board_count, Some(2));
        assert_eq!(probed.implied_station_count, Some(16));
        assert_eq!(probed.enabled, Some(true));
        assert_eq!(probed.rain_delay, Some(false));
        assert_eq!(probed.matched_keys, PROBE_KEYS.len());
    }

    #[test]
    fn a_sparse_document_still_matches_when_it_carries_enough_variables() {
        let document: Value = serde_json::from_str(r#"{"devt":1,"nbrd":1,"en":1}"#).unwrap();
        assert!(looks_like_opensprinkler(&document));
        let probed = parse_probe_response(br#"{"devt":1,"nbrd":1,"en":1}"#).unwrap();
        assert_eq!(probed.matched_keys, MIN_PROBE_KEYS);
        assert_eq!(probed.implied_station_count, Some(8));
        assert_eq!(probed.device_name, None);
    }

    #[test]
    fn an_unauthorized_reply_is_not_a_confirmation() {
        assert_eq!(
            parse_probe_response(br#"{"result":2}"#),
            Err(DiscoveryError::Document(
                opensprinkler::OsError::Unauthorized
            ))
        );
        let document: Value = serde_json::from_str(r#"{"result":2}"#).unwrap();
        assert!(!looks_like_opensprinkler(&document));
    }

    #[test]
    fn an_unrelated_json_document_is_refused() {
        assert_eq!(
            parse_probe_response(br#"{"lights":[{"on":true}]}"#),
            Err(DiscoveryError::Unrecognized)
        );
        assert!(matches!(
            parse_probe_response(b"<html>nope</html>"),
            Err(DiscoveryError::Document(_))
        ));
        let array: Value = serde_json::from_str("[1,2,3]").unwrap();
        assert!(!looks_like_opensprinkler(&array));
    }

    #[test]
    fn a_rain_delay_is_reported_by_the_probe() {
        let probed =
            parse_probe_response(br#"{"devt":1,"nbrd":1,"rd":1,"rdst":100,"en":1,"sn1":1}"#)
                .unwrap();
        assert_eq!(probed.rain_delay, Some(true));
        assert_eq!(probed.board_count, Some(1));
    }
}
