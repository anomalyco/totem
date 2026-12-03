//! Pure discovery: the mDNS fingerprint of a Cast receiver and the TXT record it advertises.
//!
//! A Cast receiver announces itself over multicast DNS as `_googlecast._tcp.local.`
//! (<https://www.rfc-editor.org/rfc/rfc6762>) and serves its CastV2 connection on TCP port 8009.
//! Its TXT record carries the identifiers a discovery adapter needs to recognise it and to name
//! the thing it becomes:
//!
//! | Key | Meaning |
//! | --- | --- |
//! | `id` | the device id, which is also the thing key segment |
//! | `fn` | the friendly name the household gave it |
//! | `md` | the model name |
//! | `ca` | a capability bitmask |
//! | `rs` | the status text the receiver is showing |
//!
//! The key names are the ones a receiver advertises on the wire; nothing here is copied from any
//! third-party project.
//!
//! # Nothing is resolved or dialled
//!
//! This module turns advertised text into values. An `id` that is not one safe path segment never
//! becomes a device identifier, so a hostile or corrupted announcement cannot inject a path, and
//! a friendly name is bounded and stripped of control and bidirectional-override characters
//! before it is kept.
//!
//! # Example
//!
//! ```
//! use totem_adapter_cast::discovery;
//!
//! assert!(discovery::is_cast_service("_googlecast._tcp.local."));
//!
//! let txt = discovery::parse_txt(&[
//!     "id=abc123".to_owned(),
//!     "fn=Kitchen Speaker".to_owned(),
//!     "md=Chromecast Ultra".to_owned(),
//!     "ca=5".to_owned(),
//!     "rs=Ready To Cast".to_owned(),
//! ])?;
//!
//! assert_eq!(txt.device_id().as_deref(), Some("abc123"));
//! assert_eq!(txt.friendly_name.as_deref(), Some("Kitchen Speaker"));
//! assert_eq!(txt.capabilities, Some(5));
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use totem_adapter_media::schema::sanitize_text;
use totem_adapter_sdk::pure::AlgebraError;

use super::codec::validate_device_id;
use super::endpoint::DEFAULT_CAST_PORT;

/// The mDNS service type every Cast receiver advertises.
pub const MDNS_SERVICE_TYPE: &str = "_googlecast._tcp.local.";

/// Every mDNS service type a discovery adapter should probe for this adapter.
pub const MDNS_SERVICE_TYPES: &[&str] = &["_googlecast._tcp.local."];

/// TXT key of the device id.
pub const TXT_ID_KEY: &str = "id";
/// TXT key of the friendly name.
pub const TXT_FRIENDLY_NAME_KEY: &str = "fn";
/// TXT key of the model name.
pub const TXT_MODEL_KEY: &str = "md";
/// TXT key of the capability bitmask.
pub const TXT_CAPABILITIES_KEY: &str = "ca";
/// TXT key of the status text.
pub const TXT_STATUS_KEY: &str = "rs";

/// Every TXT key this adapter reads.
pub const TXT_KEYS: &[&str] = &[
    TXT_ID_KEY,
    TXT_FRIENDLY_NAME_KEY,
    TXT_MODEL_KEY,
    TXT_CAPABILITIES_KEY,
    TXT_STATUS_KEY,
];

/// The transport a Cast receiver's control connection uses.
pub const TRANSPORT: &str = "tcp+tls";

/// Most TXT pairs read out of one announcement.
pub const MAX_TXT_PAIRS: usize = 32;

/// Longest TXT key accepted, in bytes.
pub const MAX_TXT_KEY_BYTES: usize = 32;

/// Longest TXT value accepted, in bytes.
pub const MAX_TXT_VALUE_BYTES: usize = 256;

/// Longest mDNS instance name accepted, in bytes.
pub const MAX_INSTANCE_BYTES: usize = 256;

/// The fingerprints a discovery adapter needs to recognise a Cast receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryFingerprints {
    /// mDNS service types to probe.
    pub mdns_service_types: &'static [&'static str],
    /// TXT keys that identify the device.
    pub txt_keys: &'static [&'static str],
    /// TCP port the CastV2 connection listens on.
    pub control_port: u16,
    /// The transport that port speaks.
    pub transport: &'static str,
}

/// The fingerprints this crate publishes.
pub const FINGERPRINTS: DiscoveryFingerprints = DiscoveryFingerprints {
    mdns_service_types: MDNS_SERVICE_TYPES,
    txt_keys: TXT_KEYS,
    control_port: DEFAULT_CAST_PORT,
    transport: TRANSPORT,
};

/// One receiver's TXT record, as values.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CastTxt {
    /// The advertised device id, exactly as sent.
    pub id: Option<String>,
    /// The friendly name, sanitized.
    pub friendly_name: Option<String>,
    /// The model name, sanitized.
    pub model: Option<String>,
    /// The capability bitmask, when it is a decimal number.
    pub capabilities: Option<u64>,
    /// The status text, sanitized.
    pub status_text: Option<String>,
}

impl CastTxt {
    /// The device id, when the announcement carried one that is a safe path segment.
    #[must_use]
    pub fn device_id(&self) -> Option<String> {
        let id = self.id.as_deref()?;
        if validate_device_id(id).is_ok() {
            Some(id.to_owned())
        } else {
            None
        }
    }

    /// Whether this announcement carries a usable device id.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.device_id().is_some()
    }
}

/// Whether a service type names a Cast receiver.
///
/// Matching ignores case and a trailing dot, so `_googlecast._tcp.local` and
/// `_GOOGLECAST._TCP.LOCAL.` both answer.
#[must_use]
pub fn is_cast_service(service_type: &str) -> bool {
    let trimmed = service_type.trim().trim_end_matches('.');
    let wanted = MDNS_SERVICE_TYPE.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case(wanted)
}

/// Parses one receiver's TXT pairs, each written as `key=value`.
///
/// A pair that is not `key=value`, whose key or value is over the cap, or whose key is not one
/// this adapter reads is skipped rather than failing the whole announcement: a receiver that
/// advertises an extra key is still a receiver.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the announcement carries more than [`MAX_TXT_PAIRS`] pairs.
pub fn parse_txt(pairs: &[String]) -> Result<CastTxt, AlgebraError> {
    if pairs.len() > MAX_TXT_PAIRS {
        return Err(AlgebraError::Decode {
            message: "mdns txt record carries more pairs than this adapter reads".to_owned(),
        });
    }

    let mut txt = CastTxt::default();
    for pair in pairs {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty()
            || key.len() > MAX_TXT_KEY_BYTES
            || value.len() > MAX_TXT_VALUE_BYTES
            || key.chars().any(char::is_control)
        {
            continue;
        }

        match key {
            TXT_ID_KEY => txt.id = Some(value.to_owned()),
            TXT_FRIENDLY_NAME_KEY => txt.friendly_name = clean_text(value),
            TXT_MODEL_KEY => txt.model = clean_text(value),
            TXT_CAPABILITIES_KEY => txt.capabilities = parse_capabilities(value),
            TXT_STATUS_KEY => txt.status_text = clean_text(value),
            _ => {}
        }
    }
    Ok(txt)
}

/// The device id an mDNS instance name carries, when it carries a usable one.
///
/// A Cast instance name is the device id followed by the service type, so the leading label is
/// the id. Anything that is not one safe path segment yields `None`.
#[must_use]
pub fn instance_device_id(instance: &str) -> Option<String> {
    if instance.is_empty() || instance.len() > MAX_INSTANCE_BYTES {
        return None;
    }
    if instance.chars().any(char::is_control) {
        return None;
    }
    let label = instance.split('.').next().unwrap_or_default();
    if validate_device_id(label).is_ok() {
        Some(label.to_owned())
    } else {
        None
    }
}

/// Bounds and cleans one advertised text value.
fn clean_text(raw: &str) -> Option<String> {
    sanitize_text(Some(raw))
}

/// Reads a decimal capability bitmask.
fn parse_capabilities(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw.len() > 20 || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_txt_record_is_read_into_values() {
        let txt = parse_txt(&[
            "id=abc123".to_owned(),
            "fn=Kitchen Speaker".to_owned(),
            "md=Chromecast Ultra".to_owned(),
            "ca=5".to_owned(),
            "rs=Ready To Cast".to_owned(),
        ])
        .expect("parses");

        assert_eq!(txt.device_id().as_deref(), Some("abc123"));
        assert_eq!(txt.friendly_name.as_deref(), Some("Kitchen Speaker"));
        assert_eq!(txt.model.as_deref(), Some("Chromecast Ultra"));
        assert_eq!(txt.capabilities, Some(5));
        assert_eq!(txt.status_text.as_deref(), Some("Ready To Cast"));
        assert!(txt.is_usable());
    }

    #[test]
    fn an_empty_or_partial_txt_record_is_still_a_record() {
        let txt = parse_txt(&[]).expect("parses");
        assert_eq!(txt, CastTxt::default());
        assert!(!txt.is_usable());

        let txt = parse_txt(&["fn=Kitchen".to_owned()]).expect("parses");
        assert_eq!(txt.friendly_name.as_deref(), Some("Kitchen"));
        assert_eq!(txt.device_id(), None);
    }

    #[test]
    fn unknown_malformed_and_oversized_pairs_are_skipped() {
        let txt = parse_txt(&[
            "no-equals-sign".to_owned(),
            "=value".to_owned(),
            "unknown=1".to_owned(),
            "ca=not-a-number".to_owned(),
            "ca=".to_owned(),
            format!("fn={}", "a".repeat(MAX_TXT_VALUE_BYTES + 1)),
            "id=abc123".to_owned(),
        ])
        .expect("parses");

        assert_eq!(txt.device_id().as_deref(), Some("abc123"));
        assert_eq!(txt.friendly_name, None, "an over-long value is dropped");
        assert_eq!(txt.capabilities, None);
    }

    #[test]
    fn a_hostile_id_never_becomes_a_device_id() {
        for id in ["../etc", "a/b", "a b", "", "a\nb"] {
            let txt = parse_txt(&[format!("id={id}")]).expect("parses");
            assert_eq!(txt.device_id(), None, "{id:?} must not become a device id");
            assert!(!txt.is_usable());
        }
        let long = "a".repeat(MAX_TXT_VALUE_BYTES);
        let txt = parse_txt(&[format!("id={long}")]).expect("parses");
        assert_eq!(
            txt.device_id(),
            None,
            "an over-long id is not one safe segment"
        );
    }

    #[test]
    fn advertised_text_is_bounded_and_stripped() {
        let txt = parse_txt(&[
            "fn=Kitchen\u{0} Speaker".to_owned(),
            "rs=\u{202E}Ready".to_owned(),
        ])
        .expect("parses");
        assert_eq!(txt.friendly_name.as_deref(), Some("Kitchen Speaker"));
        assert_eq!(txt.status_text.as_deref(), Some("Ready"));
    }

    #[test]
    fn an_announcement_with_too_many_pairs_is_refused() {
        let pairs: Vec<String> = (0..MAX_TXT_PAIRS + 1).map(|n| format!("k{n}=v")).collect();
        assert!(parse_txt(&pairs).is_err());
    }

    #[test]
    fn service_types_are_matched_case_and_dot_insensitively() {
        assert!(is_cast_service("_googlecast._tcp.local."));
        assert!(is_cast_service("_googlecast._tcp.local"));
        assert!(is_cast_service(" _GOOGLECAST._TCP.LOCAL. "));
        assert!(!is_cast_service("_googlecast._udp.local."));
        assert!(!is_cast_service("_sonos._tcp.local."));
        assert!(!is_cast_service(""));
    }

    #[test]
    fn an_instance_name_yields_its_leading_label() {
        assert_eq!(
            instance_device_id("abc123._googlecast._tcp.local.").as_deref(),
            Some("abc123")
        );
        assert_eq!(instance_device_id("abc123").as_deref(), Some("abc123"));
        for bad in [
            "",
            "..",
            "a/b._googlecast._tcp.local.",
            "a b._googlecast._tcp.local.",
            "a\nb._googlecast._tcp.local.",
        ] {
            assert_eq!(instance_device_id(bad), None, "{bad:?}");
        }
        let long = format!("{}._googlecast._tcp.local.", "a".repeat(MAX_INSTANCE_BYTES));
        assert_eq!(instance_device_id(&long), None);
    }

    #[test]
    fn capability_masks_are_read_defensively() {
        assert_eq!(parse_capabilities("0"), Some(0));
        assert_eq!(parse_capabilities("18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_capabilities("99999999999999999999999"), None);
        assert_eq!(parse_capabilities("-1"), None);
        assert_eq!(parse_capabilities("0x5"), None);
        assert_eq!(parse_capabilities(""), None);
    }

    #[test]
    fn fingerprints_name_the_cast_surface() {
        assert_eq!(FINGERPRINTS.control_port, 8009);
        assert_eq!(FINGERPRINTS.transport, TRANSPORT);
        assert!(FINGERPRINTS
            .mdns_service_types
            .contains(&"_googlecast._tcp.local."));
        assert!(FINGERPRINTS.txt_keys.contains(&"id"));
        assert!(FINGERPRINTS.txt_keys.contains(&"fn"));
    }

    #[test]
    fn parsing_is_deterministic() {
        let pairs = vec!["id=abc123".to_owned(), "fn=Kitchen".to_owned()];
        assert_eq!(
            parse_txt(&pairs).expect("parses"),
            parse_txt(&pairs).expect("parses")
        );
    }
}
